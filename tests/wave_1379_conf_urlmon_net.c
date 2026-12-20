/*
 * Wave 1379: Win11 10.0.26100 Conformance Burn-Down Regression Tests
 *   1. winspool.drv: AddMonitor DLL/export validation & NULL LastError preservation,
 *      AddPort/ConfigurePort/DeletePort ERROR_NOT_SUPPORTED, AddPortEx ERROR_INVALID_PARAMETER,
 *      GetPrintProcessorDirectory RPC_S_SERVER_UNAVAILABLE, OpenPrinter DesiredAccess=-1
 *      ERROR_ACCESS_DENIED, XcvMonitor + XcvDataW (MonitorUI & PortIsValid), server-handle
 *      GetPrinterDataEx ignoring pKeyName, win.ini [windows] device seeding/sync,
 *      DeviceCapabilities DC_FIELDS parity, OpenPrinter per-handle DEVMODE vs GetPrinter/AddJob/GetJob.
 *   2. iphlpapi: GetIpNetTable / GetIpNetTable2 permanent IGMPv3 224.0.0.22 entry,
 *      IcmpCloseHandle not cancelling in-flight async IcmpSendEcho2 (event timeout + loopback event/APC).
 *   3. urlmon: BSCBHolder OnStartBinding dwReserved=0xff, NsBindSink deferred CACHEFILENAMEAVAILABLE &
 *      unverified MIMETYPEAVAILABLE, DIRECTBIND cfFormat=0, sync cache-file stream read vs async
 *      STATSTG.cbSize=0, re-entrant ReportResult inside Read, direct Start failure OnStopBinding(S_OK),
 *      ReportResult(S_FALSE) returning NULL unk, async about:blank TYMED_FILE MK_S_ASYNCHRONOUS.
 *   4. wldap32: ldap_compareA/W NULL attr -> LDAP_NO_MEMORY / (ULONG)-1,
 *      LDAPS server_cert_cb=FALSE -> LDAP_SERVER_DOWN, StartTLS server_cert_cb=FALSE -> LDAP_LOCAL_ERROR.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winspool.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <urlmon.h>
#include <objbase.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ============================================================================
 * 1. winspool.drv Win11 26100 parity
 * ============================================================================ */
typedef BOOL (WINAPI *fn_AddPortExA)(LPSTR, DWORD, LPBYTE, LPSTR);
typedef BOOL (WINAPI *fn_XcvDataW)(HANDLE, LPCWSTR, PBYTE, DWORD, PBYTE, DWORD, PDWORD, PDWORD);
typedef DWORD (WINAPI *fn_GetPrinterDataExA)(HANDLE, LPCSTR, LPCSTR, LPDWORD, LPBYTE, DWORD, LPDWORD);

static void test_winspool(void)
{
    HMODULE hws = LoadLibraryA("winspool.drv");
    CHECK(hws != NULL, "LoadLibrary(winspool.drv)");
    if (!hws) return;
    fn_AddPortExA pAddPortExA = (fn_AddPortExA)GetProcAddress(hws, "AddPortExA");
    fn_XcvDataW pXcvDataW = (fn_XcvDataW)GetProcAddress(hws, "XcvDataW");
    fn_GetPrinterDataExA pGetPrinterDataExA = (fn_GetPrinterDataExA)GetProcAddress(hws, "GetPrinterDataExA");

    /* AddMonitorA(NULL, 2, NULL) leaves LastError unchanged */
    SetLastError(0xdeadbeef);
    BOOL ok = AddMonitorA(NULL, 2, NULL);
    CHECK(!ok && GetLastError() == 0xdeadbeef, "AddMonitorA(NULL,2,NULL) ok=%d gle=%lu", ok, GetLastError());

    /* AddMonitorA DLL & print-monitor entrypoint validation */
    MONITOR_INFO_2A mi = { (LPSTR)"Wave1379Mon", (LPSTR)"Windows x64", (LPSTR)"no_such_1379.dll" };
#ifndef _WIN64
    mi.pEnvironment = (LPSTR)"Windows NT x86";
#endif
    SetLastError(0xdeadbeef);
    ok = AddMonitorA(NULL, 2, (LPBYTE)&mi);
    CHECK(!ok && GetLastError() == ERROR_MOD_NOT_FOUND, "AddMonitorA missing dll ok=%d gle=%lu", ok, GetLastError());

    mi.pDLLName = (LPSTR)"version.dll";
    SetLastError(0xdeadbeef);
    ok = AddMonitorA(NULL, 2, (LPBYTE)&mi);
    CHECK(!ok && GetLastError() == ERROR_PROC_NOT_FOUND, "AddMonitorA version.dll ok=%d gle=%lu", ok, GetLastError());

    mi.pDLLName = (LPSTR)"localspl.dll";
    SetLastError(0xdeadbeef);
    ok = AddMonitorA(NULL, 2, (LPBYTE)&mi);
    CHECK(ok && GetLastError() == ERROR_SUCCESS, "AddMonitorA localspl.dll ok=%d gle=%lu", ok, GetLastError());
    SetLastError(0xdeadbeef);
    ok = AddMonitorA(NULL, 2, (LPBYTE)&mi);
    CHECK(!ok && GetLastError() == ERROR_PRINT_MONITOR_ALREADY_INSTALLED, "AddMonitorA dup ok=%d gle=%lu", ok, GetLastError());
    DeleteMonitorA(NULL, mi.pEnvironment, mi.pName);

    /* AddPort / ConfigurePort / DeletePort unknown -> ERROR_NOT_SUPPORTED */
    SetLastError(0xdeadbeef);
    ok = AddPortA(NULL, 0, (LPSTR)"does_not_exist_1379");
    CHECK(!ok && GetLastError() == ERROR_NOT_SUPPORTED, "AddPortA unknown ok=%d gle=%lu", ok, GetLastError());
    SetLastError(0xdeadbeef);
    ok = ConfigurePortA(NULL, 0, (LPSTR)"does_not_exist_1379");
    CHECK(!ok && GetLastError() == ERROR_NOT_SUPPORTED, "ConfigurePortA unknown ok=%d gle=%lu", ok, GetLastError());
    SetLastError(0xdeadbeef);
    ok = DeletePortA(NULL, 0, (LPSTR)"does_not_exist_1379");
    CHECK(!ok && GetLastError() == ERROR_NOT_SUPPORTED, "DeletePortA unknown ok=%d gle=%lu", ok, GetLastError());

    /* AddPortExA duplicate port & unknown monitor -> ERROR_INVALID_PARAMETER */
    if (pAddPortExA) {
        PORT_INFO_1A pi1 = { (LPSTR)"TTPORT1379:" };
        DeletePortA(NULL, 0, pi1.pName);
        CHECK(pAddPortExA(NULL, 1, (LPBYTE)&pi1, (LPSTR)"Local Port"), "AddPortExA create");
        SetLastError(0xdeadbeef);
        ok = pAddPortExA(NULL, 1, (LPBYTE)&pi1, (LPSTR)"Local Port");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "AddPortExA dup ok=%d gle=%lu", ok, GetLastError());
        DeletePortA(NULL, 0, pi1.pName);
        SetLastError(0xdeadbeef);
        ok = pAddPortExA(NULL, 1, (LPBYTE)&pi1, (LPSTR)"no_mon_1379");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "AddPortExA bad mon ok=%d gle=%lu", ok, GetLastError());
    }

    /* GetPrintProcessorDirectoryA remote server -> RPC_S_SERVER_UNAVAILABLE */
    BYTE dirbuf[512];
    DWORD needed = 0;
    SetLastError(0xdeadbeef);
    ok = GetPrintProcessorDirectoryA((LPSTR)"\\\\does_not_exist_1379", NULL, 1, dirbuf, sizeof dirbuf, &needed);
    CHECK(!ok && GetLastError() == RPC_S_SERVER_UNAVAILABLE, "GetPrintProcessorDirectoryA remote ok=%d gle=%lu", ok, GetLastError());

    /* OpenPrinterA with DesiredAccess=-1 -> ERROR_ACCESS_DENIED */
    PRINTER_DEFAULTSA pd = { NULL, NULL, (DWORD)-1 };
    HANDLE hs = NULL;
    SetLastError(0xdeadbeef);
    ok = OpenPrinterA(NULL, &hs, &pd);
    CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "OpenPrinterA access=-1 ok=%d gle=%lu", ok, GetLastError());
    if (ok) ClosePrinter(hs);

    /* Default printer seeds/syncs win.ini [windows] device and preserves LastError */
    char def_prn[256] = { 0 };
    DWORD def_sz = sizeof def_prn;
    SetLastError(0x1379cafe);
    CHECK(GetDefaultPrinterA(def_prn, &def_sz) && def_prn[0] && GetLastError() == 0x1379cafe,
          "GetDefaultPrinterA gle=0x%lx", GetLastError());
    char prof[256] = { 0 };
    CHECK(GetProfileStringA("windows", "device", "", prof, sizeof prof) > 0, "win.ini [windows] device seeded: '%s'", prof);
    SetLastError(0x1379cafe);
    CHECK(SetDefaultPrinterA(def_prn) && GetLastError() == 0x1379cafe,
          "SetDefaultPrinterA preserves gle=0x%lx", GetLastError());

    /* XcvMonitor + XcvDataW */
    PRINTER_DEFAULTSA xpd = { NULL, NULL, SERVER_ACCESS_ADMINISTER };
    HANDLE hxcv = NULL;
    CHECK(OpenPrinterA((LPSTR)",XcvMonitor Local Port", &hxcv, &xpd) && hxcv != NULL, "OpenPrinterA XcvMonitor");
    if (hxcv && pXcvDataW) {
        DWORD st = 0;
        BYTE uibuf[128] = { 0 };
        SetLastError(0xdeadbeef);
        CHECK(!pXcvDataW(hxcv, L"MonitorUI", NULL, 0, uibuf, sizeof uibuf, NULL, &st) && GetLastError() == ERROR_INVALID_PARAMETER, "XcvDataW NULL needed");
        SetLastError(0xdeadbeef);
        CHECK(!pXcvDataW(hxcv, NULL, NULL, 0, uibuf, sizeof uibuf, &needed, &st) && GetLastError() == RPC_X_NULL_REF_POINTER, "XcvDataW NULL name");
        SetLastError(0xdeadbeef);
        CHECK(!pXcvDataW(hxcv, L"MonitorUI", NULL, 0, NULL, 16, &needed, &st) && GetLastError() == RPC_X_NULL_REF_POINTER, "XcvDataW NULL outData");
        SetLastError(0xdeadbeef);
        CHECK(!pXcvDataW(hxcv, L"MonitorUI", NULL, 0, uibuf, sizeof uibuf, &needed, NULL) && GetLastError() == RPC_X_NULL_REF_POINTER, "XcvDataW NULL status");
        CHECK(pXcvDataW(hxcv, L"", NULL, 0, NULL, 0, &needed, &st) && st == ERROR_INVALID_PARAMETER, "XcvDataW empty name");
        CHECK(pXcvDataW(hxcv, L"PortIsValid", (PBYTE)L"", sizeof(L""), NULL, 0, &needed, &st) && st == ERROR_FILE_NOT_FOUND, "XcvDataW PortIsValid empty");
        WCHAR tmpdir[MAX_PATH] = { 0 };
        GetTempPathW(MAX_PATH, tmpdir);
        CHECK(pXcvDataW(hxcv, L"PortIsValid", (PBYTE)tmpdir, (lstrlenW(tmpdir) + 1) * sizeof(WCHAR), NULL, 0, &needed, &st) && st == ERROR_PATH_NOT_FOUND, "XcvDataW PortIsValid dir");
        SetLastError(0x1379cafe);
        CHECK(pXcvDataW(hxcv, L"PortIsValid", (PBYTE)L"C:\\no_such_port_1379.bin", sizeof(L"C:\\no_such_port_1379.bin"), NULL, 0, &needed, &st) && st == ERROR_FILE_NOT_FOUND && GetLastError() == 0x1379cafe,
              "XcvDataW PortIsValid missing preserves gle=0x%lx", GetLastError());
        CHECK(pXcvDataW(hxcv, L"PortIsValid", (PBYTE)L"LPT1:", sizeof(L"LPT1:"), NULL, 0, &needed, &st) && st == ERROR_SUCCESS, "XcvDataW PortIsValid LPT1:");
        ClosePrinter(hxcv);
    }

    /* Server-handle GetPrinterDataExA ignores pKeyName */
    HANDLE hsrv = NULL;
    CHECK(OpenPrinterA(NULL, &hsrv, NULL) && hsrv != NULL, "OpenPrinterA server");
    if (hsrv && pGetPrinterDataExA) {
        char spdir[MAX_PATH] = { 0 };
        DWORD type = 0;
        needed = 0;
        DWORD rc = pGetPrinterDataExA(hsrv, "does_not_exist_key", "DefaultSpoolDirectory", &type, (LPBYTE)spdir, sizeof spdir, &needed);
        CHECK(rc == ERROR_SUCCESS && type == REG_SZ && spdir[0] != 0, "GetPrinterDataExA server arbitrary key rc=%lu", rc);
        ClosePrinter(hsrv);
    }

    /* DeviceCapabilities DC_FIELDS + OpenPrinter per-handle DEVMODE vs GetPrinter/AddJob/GetJob */
    HANDLE hprn = NULL;
    if (OpenPrinterA(def_prn, &hprn, NULL)) {
        needed = 0;
        GetPrinterA(hprn, 2, NULL, 0, &needed);
        PRINTER_INFO_2A *pi2 = (PRINTER_INFO_2A *)malloc(needed);
        CHECK(pi2 && GetPrinterA(hprn, 2, (LPBYTE)pi2, needed, &needed) && pi2->pDevMode, "GetPrinterA level 2");
        if (pi2 && pi2->pDevMode) {
            short def_paper = pi2->pDevMode->dmPaperSize;
            DWORD dc_fields = (DWORD)DeviceCapabilitiesA(def_prn, pi2->pPortName, DC_FIELDS, NULL, NULL);
            CHECK(dc_fields == (pi2->pDevMode->dmFields | DM_FORMNAME),
                  "DC_FIELDS=0x%lx dmFields=0x%lx", dc_fields, pi2->pDevMode->dmFields);

            DEVMODEA my_dm;
            memset(&my_dm, 0, sizeof my_dm);
            my_dm.dmSize = sizeof my_dm;
            my_dm.dmFields = DM_PAPERSIZE;
            my_dm.dmPaperSize = (def_paper == DMPAPER_A4) ? DMPAPER_LETTER : DMPAPER_A4;
            PRINTER_DEFAULTSA prn_def = { NULL, &my_dm, PRINTER_ACCESS_USE };
            HANDLE hprn2 = NULL;
            CHECK(OpenPrinterA(def_prn, &hprn2, &prn_def) && hprn2, "OpenPrinterA custom dm");
            if (hprn2) {
                DWORD n2 = 0;
                GetPrinterA(hprn2, 2, NULL, 0, &n2);
                PRINTER_INFO_2A *pi2b = (PRINTER_INFO_2A *)malloc(n2);
                CHECK(pi2b && GetPrinterA(hprn2, 2, (LPBYTE)pi2b, n2, &n2) && pi2b->pDevMode &&
                      pi2b->pDevMode->dmPaperSize == def_paper,
                      "GetPrinterA preserves default paper=%d (got %d)", def_paper, pi2b && pi2b->pDevMode ? pi2b->pDevMode->dmPaperSize : -1);
                free(pi2b);

                DWORD aj_n = 0;
                AddJobA(hprn2, 1, NULL, 0, &aj_n);
                ADDJOB_INFO_1A *aj = (ADDJOB_INFO_1A *)calloc(1, aj_n);
                if (aj && AddJobA(hprn2, 1, (LPBYTE)aj, aj_n, &aj_n)) {
                    DWORD jn = 0;
                    GetJobA(hprn2, aj->JobId, 2, NULL, 0, &jn);
                    JOB_INFO_2A *ji = (JOB_INFO_2A *)malloc(jn);
                    CHECK(ji && GetJobA(hprn2, aj->JobId, 2, (LPBYTE)ji, jn, &jn) && ji->pDevMode &&
                          ji->pDevMode->dmFields == DM_PAPERSIZE && ji->pDevMode->dmPaperSize == my_dm.dmPaperSize,
                          "GetJobA preserves handle dmFields=0x%lx paper=%d",
                          ji && ji->pDevMode ? ji->pDevMode->dmFields : 0,
                          ji && ji->pDevMode ? ji->pDevMode->dmPaperSize : -1);
                    free(ji);
                    ScheduleJob(hprn2, aj->JobId);
                }
                free(aj);

                /* StartDocPrinterA also uses handle def_dm */
                char tmpdir_a[MAX_PATH] = { 0 }, pdf_out[MAX_PATH] = { 0 };
                GetTempPathA(MAX_PATH, tmpdir_a);
                GetTempFileNameA(tmpdir_a, "w13", 0, pdf_out);
                DOC_INFO_1A di1 = { (LPSTR)"Wave1379Doc", pdf_out, (LPSTR)"RAW" };
                DWORD jid = StartDocPrinterA(hprn2, 1, (LPBYTE)&di1);
                CHECK(jid != 0, "StartDocPrinterA custom dm");
                if (jid) {
                    DWORD jn = 0;
                    GetJobA(hprn2, jid, 2, NULL, 0, &jn);
                    JOB_INFO_2A *ji = (JOB_INFO_2A *)malloc(jn);
                    CHECK(ji && GetJobA(hprn2, jid, 2, (LPBYTE)ji, jn, &jn) && ji->pDevMode &&
                          ji->pDevMode->dmFields == DM_PAPERSIZE && ji->pDevMode->dmPaperSize == my_dm.dmPaperSize,
                          "StartDocPrinterA preserves handle dmFields=0x%lx paper=%d",
                          ji && ji->pDevMode ? ji->pDevMode->dmFields : 0,
                          ji && ji->pDevMode ? ji->pDevMode->dmPaperSize : -1);
                    free(ji);
                    AbortPrinter(hprn2);
                }
                DeleteFileA(pdf_out);

                /* ResetPrinterA replacing def_dm updates subsequent jobs */
                DEVMODEA my_dm2;
                memset(&my_dm2, 0, sizeof my_dm2);
                my_dm2.dmSize = sizeof my_dm2;
                my_dm2.dmFields = DM_COPIES;
                my_dm2.dmCopies = 3;
                PRINTER_DEFAULTSA prn_def2 = { NULL, &my_dm2, PRINTER_ACCESS_USE };
                CHECK(ResetPrinterA(hprn2, &prn_def2), "ResetPrinterA custom dm2");
                aj_n = 0;
                AddJobA(hprn2, 1, NULL, 0, &aj_n);
                aj = (ADDJOB_INFO_1A *)calloc(1, aj_n);
                if (aj && AddJobA(hprn2, 1, (LPBYTE)aj, aj_n, &aj_n)) {
                    DWORD jn = 0;
                    GetJobA(hprn2, aj->JobId, 2, NULL, 0, &jn);
                    JOB_INFO_2A *ji = (JOB_INFO_2A *)malloc(jn);
                    CHECK(ji && GetJobA(hprn2, aj->JobId, 2, (LPBYTE)ji, jn, &jn) && ji->pDevMode &&
                          ji->pDevMode->dmFields == DM_COPIES && ji->pDevMode->dmCopies == 3,
                          "ResetPrinterA(dm2) job dmFields=0x%lx copies=%d",
                          ji && ji->pDevMode ? ji->pDevMode->dmFields : 0,
                          ji && ji->pDevMode ? ji->pDevMode->dmCopies : -1);
                    free(ji);
                    ScheduleJob(hprn2, aj->JobId);
                }
                free(aj);

                /* ResetPrinterA(NULL) clears def_dm back to printer default */
                CHECK(ResetPrinterA(hprn2, NULL), "ResetPrinterA(NULL)");
                aj_n = 0;
                AddJobA(hprn2, 1, NULL, 0, &aj_n);
                aj = (ADDJOB_INFO_1A *)calloc(1, aj_n);
                if (aj && AddJobA(hprn2, 1, (LPBYTE)aj, aj_n, &aj_n)) {
                    DWORD jn = 0;
                    GetJobA(hprn2, aj->JobId, 2, NULL, 0, &jn);
                    JOB_INFO_2A *ji = (JOB_INFO_2A *)malloc(jn);
                    CHECK(ji && GetJobA(hprn2, aj->JobId, 2, (LPBYTE)ji, jn, &jn) && ji->pDevMode &&
                          ji->pDevMode->dmPaperSize == def_paper && ji->pDevMode->dmCopies != 3,
                          "ResetPrinterA(NULL) clears def_dm paper=%d copies=%d",
                          ji && ji->pDevMode ? ji->pDevMode->dmPaperSize : -1,
                          ji && ji->pDevMode ? ji->pDevMode->dmCopies : -1);
                    free(ji);
                    ScheduleJob(hprn2, aj->JobId);
                }
                free(aj);
                ClosePrinter(hprn2);
            }
        }
        free(pi2);
        ClosePrinter(hprn);
    }
    FreeLibrary(hws);
}

/* ============================================================================
 * 2. iphlpapi Win11 26100 parity
 * ============================================================================ */
typedef struct {
    ULONG_PTR Status;
    ULONG_PTR Information;
} MY_IOSB;

static volatile LONG g_icmp_apc_done = 0;
static ULONG_PTR g_icmp_apc_status = 0xdeadbeef;
static ULONG_PTR g_icmp_apc_info = 0;

static void WINAPI my_icmp_apc(PVOID ctx, PVOID iosb_p, ULONG reserved)
{
    MY_IOSB *iosb = (MY_IOSB *)iosb_p;
    (void)ctx; (void)reserved;
    if (iosb) {
        g_icmp_apc_status = iosb->Status;
        g_icmp_apc_info = iosb->Information;
    }
    InterlockedExchange(&g_icmp_apc_done, 1);
}

static void test_iphlpapi(void)
{
    /* GetIpNetTable: every returned interface includes permanent IGMPv3 224.0.0.22 */
    ULONG sz = 0;
    DWORD rc = GetIpNetTable(NULL, &sz, TRUE);
    if (rc == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        MIB_IPNETTABLE *tbl = (MIB_IPNETTABLE *)malloc(sz);
        if (tbl && GetIpNetTable(tbl, &sz, TRUE) == NO_ERROR && tbl->dwNumEntries > 0) {
            DWORD igmp3 = htonl(0xE0000016u);
            DWORD prev = (DWORD)-1;
            BOOL found = FALSE;
            for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
                if (tbl->table[i].dwIndex != prev) {
                    if (prev != (DWORD)-1) CHECK(found, "224.0.0.22 present on ifindex %lu", prev);
                    prev = tbl->table[i].dwIndex;
                    found = FALSE;
                }
                if (tbl->table[i].dwAddr == igmp3) found = TRUE;
            }
            CHECK(found, "224.0.0.22 present on last ifindex %lu", prev);
        }
        free(tbl);
    }

    /* IcmpCloseHandle does NOT cancel already-submitted async IcmpSendEcho2 */
    HANDLE icmp = IcmpCreateFile();
    CHECK(icmp != INVALID_HANDLE_VALUE, "IcmpCreateFile");
    if (icmp != INVALID_HANDLE_VALUE) {
        char senddata[32];
        memset(senddata, 0x5A, sizeof senddata);
        /* Probe whether host permits unprivileged ICMP sockets */
        char probe_rep[sizeof(ICMP_ECHO_REPLY) + sizeof senddata + 16];
        DWORD pn = IcmpSendEcho(icmp, htonl(INADDR_LOOPBACK), senddata, sizeof senddata, NULL, probe_rep, sizeof probe_rep, 1000);
        if (pn == 1) {
            /* (a) Event + immediate IcmpCloseHandle on loopback */
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            char repbuf[sizeof(ICMP_ECHO_REPLY) + sizeof senddata + 16];
            memset(repbuf, 0xcc, sizeof repbuf);
            SetLastError(0);
            DWORD r = IcmpSendEcho2(icmp, ev, NULL, NULL, htonl(INADDR_LOOPBACK), senddata, sizeof senddata, NULL, repbuf, sizeof repbuf, 1000);
            CHECK(r == 0 && GetLastError() == ERROR_IO_PENDING, "IcmpSendEcho2 event pending r=%lu gle=%lu", r, GetLastError());
            CHECK(IcmpCloseHandle(icmp), "IcmpCloseHandle after async submit");
            CHECK(WaitForSingleObjectEx(ev, 2000, TRUE) == WAIT_OBJECT_0, "IcmpSendEcho2 event signaled after close");
            ICMP_ECHO_REPLY *rep = (ICMP_ECHO_REPLY *)repbuf;
            CHECK(rep->Status == IP_SUCCESS && ntohl(rep->Address) == INADDR_LOOPBACK && rep->DataSize == sizeof senddata,
                  "IcmpSendEcho2 after close st=%lu addr=0x%lx sz=%u", rep->Status, rep->Address, rep->DataSize);
            CloseHandle(ev);

            /* (b) APC + immediate IcmpCloseHandle on loopback */
            icmp = IcmpCreateFile();
            g_icmp_apc_done = 0;
            g_icmp_apc_status = 0xdeadbeef;
            g_icmp_apc_info = 0;
            memset(repbuf, 0xcc, sizeof repbuf);
            SetLastError(0);
            r = IcmpSendEcho2(icmp, NULL, (FARPROC)(void *)my_icmp_apc, (PVOID)0x1379, htonl(INADDR_LOOPBACK),
                              senddata, sizeof senddata, NULL, repbuf, sizeof repbuf, 1000);
            CHECK(r == 0 && GetLastError() == ERROR_IO_PENDING, "IcmpSendEcho2 APC pending");
            CHECK(IcmpCloseHandle(icmp), "IcmpCloseHandle after APC submit");
            for (int i = 0; i < 40 && !g_icmp_apc_done; i++) SleepEx(50, TRUE);
            CHECK(g_icmp_apc_done == 1 && g_icmp_apc_status == 0 && g_icmp_apc_info == sizeof(ICMP_ECHO_REPLY) + sizeof senddata,
                  "IcmpSendEcho2 APC after close done=%ld st=0x%lx info=%lu",
                  g_icmp_apc_done, (unsigned long)g_icmp_apc_status, (unsigned long)g_icmp_apc_info);
            icmp = INVALID_HANDLE_VALUE;
        }
        if (icmp != INVALID_HANDLE_VALUE) IcmpCloseHandle(icmp);
    }
}

/* ============================================================================
 * 3. urlmon Win11 26100 parity
 * ============================================================================ */
typedef struct {
    IBindStatusCallbackVtbl *lpVtbl;
    LONG refs;
    DWORD last_start_reserved;
    int got_mime, got_begin, got_cache, got_end, got_data, got_stop;
    int order_ok;
    HRESULT stop_hr;
    CLIPFORMAT data_cf;
    DWORD stat_cb_low;
    DWORD stat_grf_mode;
    char read_first_byte;
    IInternetProtocol *proto; /* returned on QI(IID_IInternetProtocol) when non-NULL */
    DWORD bindf;
    BOOL read_in_cb;
    BOOL stat_in_cb;
    IBinding *binding;
    int abort_on; /* 0=none, 1=BEGINDOWNLOADDATA, 2=OnDataAvailable */
} TestBsc;

static HRESULT WINAPI tbsc_QI(IBindStatusCallback *iface, REFIID riid, void **ppv)
{
    TestBsc *self = (TestBsc *)iface;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        *ppv = iface;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    if (self->proto && IsEqualIID(riid, &IID_IInternetProtocol)) {
        *ppv = self->proto;
        IInternetProtocol_AddRef(self->proto);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tbsc_AddRef(IBindStatusCallback *iface) { return InterlockedIncrement(&((TestBsc *)iface)->refs); }
static ULONG WINAPI tbsc_Release(IBindStatusCallback *iface) { return InterlockedDecrement(&((TestBsc *)iface)->refs); }
static HRESULT WINAPI tbsc_OnStartBinding(IBindStatusCallback *iface, DWORD dwRes, IBinding *pib)
{
    TestBsc *self = (TestBsc *)iface;
    self->binding = pib;
    self->last_start_reserved = dwRes;
    return S_OK;
}
static HRESULT WINAPI tbsc_GetPriority(IBindStatusCallback *iface, LONG *pn) { (void)iface; (void)pn; return E_NOTIMPL; }
static HRESULT WINAPI tbsc_OnLowResource(IBindStatusCallback *iface, DWORD r) { (void)iface; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI tbsc_OnProgress(IBindStatusCallback *iface, ULONG prog, ULONG maxp, ULONG code, LPCWSTR text)
{
    TestBsc *self = (TestBsc *)iface;
    (void)prog; (void)maxp; (void)text;
    if (code == BINDSTATUS_MIMETYPEAVAILABLE) self->got_mime++;
    else if (code == BINDSTATUS_BEGINDOWNLOADDATA) {
        self->got_begin++;
        if (self->abort_on == 1 && self->binding) IBinding_Abort(self->binding);
    } else if (code == BINDSTATUS_CACHEFILENAMEAVAILABLE) {
        if (self->got_begin == 0) self->order_ok = 0; /* must come AFTER BEGINDOWNLOADDATA */
        self->got_cache++;
    } else if (code == BINDSTATUS_ENDDOWNLOADDATA) {
        self->got_end++;
    }
    return S_OK;
}
static HRESULT WINAPI tbsc_OnStopBinding(IBindStatusCallback *iface, HRESULT hr, LPCWSTR err)
{
    TestBsc *self = (TestBsc *)iface;
    (void)err;
    self->got_stop++;
    self->stop_hr = hr;
    return S_OK;
}
static HRESULT WINAPI tbsc_GetBindInfo(IBindStatusCallback *iface, DWORD *grfBINDF, BINDINFO *pbi)
{
    TestBsc *self = (TestBsc *)iface;
    (void)pbi;
    *grfBINDF = self->bindf;
    return S_OK;
}
static HRESULT WINAPI tbsc_OnDataAvailable(IBindStatusCallback *iface, DWORD grfBSCF, DWORD dwSize, FORMATETC *pfe, STGMEDIUM *pstg)
{
    TestBsc *self = (TestBsc *)iface;
    (void)grfBSCF; (void)dwSize;
    self->got_data++;
    if (pfe) self->data_cf = pfe->cfFormat;
    if (pstg && pstg->tymed == TYMED_ISTREAM && pstg->pstm) {
        if (self->stat_in_cb) {
            STATSTG st;
            memset(&st, 0xcc, sizeof st);
            if (SUCCEEDED(IStream_Stat(pstg->pstm, &st, STATFLAG_NONAME))) {
                self->stat_cb_low = st.cbSize.LowPart;
                self->stat_grf_mode = st.grfMode;
            }
        }
        if (self->read_in_cb) {
            char buf[32] = { 0 };
            ULONG got = 0;
            if (SUCCEEDED(IStream_Read(pstg->pstm, buf, sizeof buf, &got)) && got > 0)
                self->read_first_byte = buf[0];
        }
    }
    if (self->abort_on == 2 && self->binding) IBinding_Abort(self->binding);
    return S_OK;
}
static HRESULT WINAPI tbsc_OnObjectAvailable(IBindStatusCallback *iface, REFIID riid, IUnknown *punk)
{ (void)iface; (void)riid; (void)punk; return S_OK; }

static IBindStatusCallbackVtbl g_tbsc_vtbl = {
    tbsc_QI, tbsc_AddRef, tbsc_Release, tbsc_OnStartBinding, tbsc_GetPriority,
    tbsc_OnLowResource, tbsc_OnProgress, tbsc_OnStopBinding, tbsc_GetBindInfo,
    tbsc_OnDataAvailable, tbsc_OnObjectAvailable
};

/* Mock IInternetProtocol for urlmon conformance pinning */
typedef struct {
    IInternetProtocolVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0=deferred cache+mime, 1=directbind, 2=reentrant ReportResult in Read, 3=Start fails E_FAIL, 4=ReportResult(S_FALSE), 5=abort inside Start returning E_ABORT */
    WCHAR cache_path[MAX_PATH];
    IInternetProtocolSink *sink;
    int reads;
    BOOL abort_reports_result;
} TestProto;

static HRESULT WINAPI tproto_QI(IInternetProtocol *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocol) || IsEqualIID(riid, &IID_IInternetProtocolRoot)) {
        *ppv = iface;
        InterlockedIncrement(&((TestProto *)iface)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tproto_AddRef(IInternetProtocol *iface) { return InterlockedIncrement(&((TestProto *)iface)->refs); }
static ULONG WINAPI tproto_Release(IInternetProtocol *iface) { return InterlockedDecrement(&((TestProto *)iface)->refs); }
static HRESULT WINAPI tproto_Start(IInternetProtocol *iface, LPCWSTR szUrl, IInternetProtocolSink *pSink,
                                   IInternetBindInfo *pBI, DWORD grfPI, HANDLE_PTR dwRes)
{
    TestProto *self = (TestProto *)iface;
    (void)szUrl; (void)pBI; (void)grfPI; (void)dwRes;
    self->reads = 0;
    self->sink = pSink;
    if (self->mode == 3) return E_FAIL;
    if (self->mode == 5) {
        IInternetProtocolSink_ReportData(pSink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION, 5, 5);
        return E_ABORT;
    }
    if (self->mode == 4) {
        IInternetProtocolSink_ReportResult(pSink, S_FALSE, 0, NULL);
        return S_OK;
    }
    if (self->mode == 1) {
        IInternetProtocolSink_ReportProgress(pSink, BINDSTATUS_DIRECTBIND, NULL);
        IInternetProtocolSink_ReportProgress(pSink, BINDSTATUS_MIMETYPEAVAILABLE, L"text/html");
        IInternetProtocolSink_ReportData(pSink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION, 5, 5);
        IInternetProtocolSink_ReportResult(pSink, S_OK, 0, NULL);
        return S_OK;
    }
    if (self->mode == 2) {
        IInternetProtocolSink_ReportProgress(pSink, BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE, L"text/html");
        IInternetProtocolSink_ReportData(pSink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION, 5, 5);
        return S_OK;
    }
    /* mode 0: cache file + unverified mime */
    IInternetProtocolSink_ReportProgress(pSink, BINDSTATUS_CACHEFILENAMEAVAILABLE, self->cache_path);
    IInternetProtocolSink_ReportProgress(pSink, BINDSTATUS_MIMETYPEAVAILABLE, L"text/html");
    IInternetProtocolSink_ReportData(pSink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION, 5, 5);
    IInternetProtocolSink_ReportResult(pSink, S_OK, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tproto_Continue(IInternetProtocol *i, PROTOCOLDATA *p) { (void)i; (void)p; return S_OK; }
static HRESULT WINAPI tproto_Abort(IInternetProtocol *i, HRESULT hr, DWORD o)
{
    TestProto *self = (TestProto *)i;
    (void)o;
    if (self->abort_reports_result && self->sink)
        IInternetProtocolSink_ReportResult(self->sink, hr, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tproto_Terminate(IInternetProtocol *i, DWORD o) { (void)i; (void)o; return S_OK; }
static HRESULT WINAPI tproto_Suspend(IInternetProtocol *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI tproto_Resume(IInternetProtocol *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI tproto_Read(IInternetProtocol *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    TestProto *self = (TestProto *)iface;
    if (self->reads++ > 0) { *pcbRead = 0; return S_FALSE; }
    if (self->mode == 2 && self->sink)
        IInternetProtocolSink_ReportResult(self->sink, S_OK, 0, NULL);
    ULONG n = cb < 5 ? cb : 5;
    memset(pv, '?', n);
    *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI tproto_Seek(IInternetProtocol *i, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *p) { (void)i; (void)d; (void)o; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI tproto_LockRequest(IInternetProtocol *i, DWORD o) { (void)i; (void)o; return S_OK; }
static HRESULT WINAPI tproto_UnlockRequest(IInternetProtocol *i) { (void)i; return S_OK; }

static IInternetProtocolVtbl g_tproto_vtbl = {
    tproto_QI, tproto_AddRef, tproto_Release, tproto_Start, tproto_Continue,
    tproto_Abort, tproto_Terminate, tproto_Suspend, tproto_Resume,
    tproto_Read, tproto_Seek, tproto_LockRequest, tproto_UnlockRequest
};

static void test_urlmon(void)
{
    CoInitialize(NULL);

    /* (a) BSCBHolder::OnStartBinding(0, ...) forwards 0xff */
    IBindCtx *bc = NULL;
    CHECK(SUCCEEDED(CreateBindCtx(0, &bc)) && bc, "CreateBindCtx");
    TestBsc bsc = { &g_tbsc_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 1, S_OK, 0, 0, 0, 0, NULL, 0, FALSE, FALSE, NULL, 0 };
    IBindStatusCallback *prev = NULL;
    CHECK(SUCCEEDED(RegisterBindStatusCallback(bc, (IBindStatusCallback *)&bsc, &prev, 0)), "RegisterBindStatusCallback");
    IUnknown *holder_unk = NULL;
    if (SUCCEEDED(IBindCtx_GetObjectParam(bc, (LPOLESTR)L"_BSCB_Holder_", &holder_unk)) && holder_unk) {
        IBindStatusCallback *holder = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(holder_unk, &IID_IBindStatusCallback, (void **)&holder)) && holder) {
            IBindStatusCallback_OnStartBinding(holder, 0, (IBinding *)(ULONG_PTR)0x1234);
            CHECK(bsc.last_start_reserved == 0xff, "BSCBHolder OnStartBinding forwarded 0x%lx", bsc.last_start_reserved);
            IBindStatusCallback_Release(holder);
        }
        IUnknown_Release(holder_unk);
    }
    IBindCtx_Release(bc);

    /* Create cache file filled with 'X' */
    WCHAR tmpdir[MAX_PATH] = { 0 }, cachefile[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"u13", 0, cachefile);
    HANDLE hf = CreateFileW(cachefile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        char xbuf[128];
        memset(xbuf, 'X', sizeof xbuf);
        DWORD wr = 0;
        WriteFile(hf, xbuf, sizeof xbuf, &wr, NULL);
        CloseHandle(hf);
    }

    IMoniker *mon = NULL;
    CHECK(SUCCEEDED(CreateURLMoniker(NULL, L"http://example.invalid/test.html", &mon)) && mon, "CreateURLMoniker");

    /* (b) Sync bind with cache file: deferred CACHEFILENAMEAVAILABLE order + reads 'X' from cache file */
    TestProto proto = { &g_tproto_vtbl, 1, 0, { 0 }, NULL, 0, FALSE };
    lstrcpyW(proto.cache_path, cachefile);
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.proto = (IInternetProtocol *)&proto;
    bsc.bindf = 0; /* synchronous */
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    IStream *stm = NULL;
    HRESULT hr = IMoniker_BindToStorage(mon, bc, NULL, &IID_IStream, (void **)&stm);
    CHECK(hr == S_OK && stm != NULL, "sync cache BindToStorage hr=0x%lx", hr);
    CHECK(bsc.order_ok == 1 && bsc.got_cache == 1 && bsc.got_mime == 1 && bsc.got_stop == 1,
          "sync cache callbacks order=%d cache=%d mime=%d stop=%d", bsc.order_ok, bsc.got_cache, bsc.got_mime, bsc.got_stop);
    if (stm) {
        char rb[16] = { 0 };
        ULONG got = 0;
        IStream_Read(stm, rb, sizeof rb, &got);
        CHECK(got > 0 && rb[0] == 'X', "sync cache stream first byte='%c' (expected 'X')", rb[0]);
        IStream_Release(stm);
    }
    IBindCtx_Release(bc);

    /* (c) Async bind with cache file: STATSTG.cbSize.LowPart == 0 && grfMode == 0 */
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.proto = (IInternetProtocol *)&proto;
    bsc.bindf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA;
    bsc.stat_in_cb = TRUE;
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    stm = NULL;
    hr = IMoniker_BindToStorage(mon, bc, NULL, &IID_IStream, (void **)&stm);
    CHECK(SUCCEEDED(hr) && bsc.stat_cb_low == 0 && bsc.stat_grf_mode == 0,
          "async cache Stat cbSize=%lu grfMode=0x%lx", bsc.stat_cb_low, bsc.stat_grf_mode);
    if (stm) IStream_Release(stm);
    IBindCtx_Release(bc);

    /* (d) DIRECTBIND suppresses MIMETYPEAVAILABLE and sets cfFormat == 0 */
    proto.mode = 1;
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.proto = (IInternetProtocol *)&proto;
    bsc.bindf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA;
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    stm = NULL;
    hr = IMoniker_BindToStorage(mon, bc, NULL, &IID_IStream, (void **)&stm);
    CHECK(SUCCEEDED(hr) && bsc.got_mime == 0 && bsc.data_cf == 0,
          "DIRECTBIND mime=%d cf=0x%x", bsc.got_mime, bsc.data_cf);
    if (stm) IStream_Release(stm);
    IBindCtx_Release(bc);

    /* (e) Re-entrant ReportResult inside Read still delivers ENDDOWNLOADDATA + OnDataAvailable + OnStopBinding */
    proto.mode = 2;
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.proto = (IInternetProtocol *)&proto;
    bsc.bindf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA;
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    stm = NULL;
    hr = IMoniker_BindToStorage(mon, bc, NULL, &IID_IStream, (void **)&stm);
    CHECK(hr == S_OK && stm != NULL && bsc.got_end == 1 && bsc.got_data == 1 && bsc.got_stop == 1,
          "reentrant ReportResult hr=0x%lx end=%d data=%d stop=%d", hr, bsc.got_end, bsc.got_data, bsc.got_stop);
    if (stm) IStream_Release(stm);
    IBindCtx_Release(bc);

    /* (f) Direct Protocol::Start failure returns E_FAIL with OnStopBinding(S_OK) */
    proto.mode = 3;
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.proto = (IInternetProtocol *)&proto;
    bsc.bindf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE;
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    stm = (IStream *)(ULONG_PTR)0xdeadbeef;
    hr = IMoniker_BindToStorage(mon, bc, NULL, &IID_IStream, (void **)&stm);
    CHECK(hr == E_FAIL && stm == NULL && bsc.got_stop == 1 && bsc.stop_hr == S_OK,
          "Start E_FAIL hr=0x%lx stm=%p stop=%d stop_hr=0x%lx", hr, stm, bsc.got_stop, bsc.stop_hr);
    IBindCtx_Release(bc);

    /* (g) ReportResult(S_FALSE) without ReportData returns NULL unk */
    proto.mode = 4;
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.proto = (IInternetProtocol *)&proto;
    bsc.bindf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE;
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    stm = (IStream *)(ULONG_PTR)0xdeadbeef;
    hr = IMoniker_BindToStorage(mon, bc, NULL, &IID_IStream, (void **)&stm);
    CHECK((hr == S_OK || hr == MK_S_ASYNCHRONOUS) && stm == NULL,
          "ReportResult(S_FALSE) hr=0x%lx stm=%p", hr, stm);
    IBindCtx_Release(bc);

    /* (i) IBinding::Abort() inside BEGINDOWNLOADDATA skips OnDataAvailable and delivers OnStopBinding(E_ABORT) */
    proto.mode = 0;
    proto.abort_reports_result = TRUE;
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.proto = (IInternetProtocol *)&proto;
    bsc.bindf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA;
    bsc.abort_on = 1;
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    stm = NULL;
    hr = IMoniker_BindToStorage(mon, bc, NULL, &IID_IStream, (void **)&stm);
    CHECK(bsc.got_begin == 1 && bsc.got_data == 0 && bsc.got_stop == 1 && bsc.stop_hr == E_ABORT,
          "Abort in BEGINDOWNLOADDATA hr=0x%lx begin=%d data=%d stop=%d stop_hr=0x%lx",
          hr, bsc.got_begin, bsc.got_data, bsc.got_stop, bsc.stop_hr);
    if (stm) IStream_Release(stm);
    IBindCtx_Release(bc);

    /* (j) IBinding::Abort() inside final OnDataAvailable delivers OnStopBinding(E_ABORT), never S_OK */
    proto.mode = 0;
    proto.abort_reports_result = TRUE;
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.proto = (IInternetProtocol *)&proto;
    bsc.bindf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA;
    bsc.abort_on = 2;
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    stm = NULL;
    hr = IMoniker_BindToStorage(mon, bc, NULL, &IID_IStream, (void **)&stm);
    CHECK(bsc.got_data == 1 && bsc.got_stop == 1 && bsc.stop_hr == E_ABORT,
          "Abort in final OnDataAvailable hr=0x%lx data=%d stop=%d stop_hr=0x%lx",
          hr, bsc.got_data, bsc.got_stop, bsc.stop_hr);
    if (stm) IStream_Release(stm);
    IBindCtx_Release(bc);

    /* (k) IBinding::Abort() inside Start() returning E_ABORT without ReportResult delivers OnStopBinding(E_ABORT) */
    proto.mode = 5;
    proto.abort_reports_result = FALSE;
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.proto = (IInternetProtocol *)&proto;
    bsc.bindf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA;
    bsc.abort_on = 1;
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    stm = NULL;
    hr = IMoniker_BindToStorage(mon, bc, NULL, &IID_IStream, (void **)&stm);
    CHECK(hr == E_ABORT && bsc.got_data == 0 && bsc.got_stop == 1 && bsc.stop_hr == E_ABORT,
          "Abort + Start E_ABORT hr=0x%lx data=%d stop=%d stop_hr=0x%lx",
          hr, bsc.got_data, bsc.got_stop, bsc.stop_hr);
    if (stm) IStream_Release(stm);
    IBindCtx_Release(bc);

    IMoniker_Release(mon);

    /* (h) Async about:blank BindToStorage(..., IID_IUnknown) returns MK_S_ASYNCHRONOUS + progress */
    IMoniker *amon = NULL;
    CHECK(SUCCEEDED(CreateURLMoniker(NULL, L"about:blank", &amon)) && amon, "CreateURLMoniker(about:blank)");
    memset(&bsc, 0, sizeof bsc);
    bsc.lpVtbl = &g_tbsc_vtbl; bsc.refs = 1; bsc.order_ok = 1;
    bsc.bindf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA;
    CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &bc);
    IUnknown *aunk = (IUnknown *)(ULONG_PTR)0xdeadbeef;
    hr = IMoniker_BindToStorage(amon, bc, NULL, &IID_IUnknown, (void **)&aunk);
    CHECK(hr == MK_S_ASYNCHRONOUS && aunk == NULL && bsc.got_mime == 1 && bsc.got_begin == 1 && bsc.got_end == 1 && bsc.stop_hr == INET_E_DATA_NOT_AVAILABLE,
          "async about:blank TYMED_FILE hr=0x%lx unk=%p m=%d b=%d e=%d stop=0x%lx",
          hr, aunk, bsc.got_mime, bsc.got_begin, bsc.got_end, bsc.stop_hr);
    IBindCtx_Release(bc);
    IMoniker_Release(amon);

    DeleteFileW(cachefile);
    CoUninitialize();
}

/* ============================================================================
 * 4. wldap32 Win11 26100 parity (offline loopback StartTLS + ldap_compareA/W)
 * ============================================================================ */
typedef void * (CDECL *fn_ldap_initA)(char *, ULONG);
typedef void * (CDECL *fn_ldap_sslinitA)(char *, ULONG, int);
typedef ULONG (CDECL *fn_ldap_connect)(void *, void *);
typedef ULONG (CDECL *fn_ldap_unbind)(void *);
typedef ULONG (CDECL *fn_ldap_set_optionA)(void *, int, const void *);
typedef ULONG (CDECL *fn_ldap_compareA)(void *, char *, char *, char *);
typedef ULONG (CDECL *fn_ldap_compareW)(void *, WCHAR *, WCHAR *, WCHAR *);
typedef ULONG (CDECL *fn_ldap_start_tls_sA)(void *, ULONG *, void **, void **, void **);
typedef ULONG (CDECL *fn_LdapGetLastError)(void);

static BOOLEAN CDECL reject_cert_cb(void *ld, const CERT_CONTEXT **ppCert)
{
    (void)ld;
    if (ppCert && *ppCert) CertFreeCertificateContext(*ppCert);
    return FALSE;
}

/* Minimal loopback LDAP server answering StartTLS ExtendedRequest with success, then closing on TLS handshake */
static DWORD WINAPI mock_starttls_server(LPVOID param)
{
    SOCKET ls = (SOCKET)(ULONG_PTR)param;
    SOCKET cs = accept(ls, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;
    unsigned char buf[512];
    int n = recv(cs, (char *)buf, sizeof buf, 0);
    if (n > 5) {
        /* Read LDAP message ID (assuming short 1-byte tag/len integer at buf[2..4]) */
        unsigned char msgid = (buf[2] == 0x02 && buf[3] == 1) ? buf[4] : 1;
        /* ExtendedResponse (tag 0x78) with resultCode=0, matchedDN="", diagnosticMessage="" */
        unsigned char resp[] = { 0x30, 0x0c, 0x02, 0x01, msgid, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00 };
        send(cs, (const char *)resp, sizeof resp, 0);
        /* Wait for ClientHello then close immediately to trigger TLS handshake failure */
        recv(cs, (char *)buf, sizeof buf, 0);
    }
    closesocket(cs);
    return 0;
}

static void test_wldap32(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    HMODULE hldap = LoadLibraryA("wldap32.dll");
    CHECK(hldap != NULL, "LoadLibrary(wldap32.dll)");
    if (!hldap) { WSACleanup(); return; }
    fn_ldap_initA p_initA = (fn_ldap_initA)GetProcAddress(hldap, "ldap_initA");
    fn_ldap_sslinitA p_sslinitA = (fn_ldap_sslinitA)GetProcAddress(hldap, "ldap_sslinitA");
    fn_ldap_connect p_connect = (fn_ldap_connect)GetProcAddress(hldap, "ldap_connect");
    fn_ldap_unbind p_unbind = (fn_ldap_unbind)GetProcAddress(hldap, "ldap_unbind");
    fn_ldap_set_optionA p_setoptA = (fn_ldap_set_optionA)GetProcAddress(hldap, "ldap_set_optionA");
    fn_ldap_compareA p_compareA = (fn_ldap_compareA)GetProcAddress(hldap, "ldap_compareA");
    fn_ldap_compareW p_compareW = (fn_ldap_compareW)GetProcAddress(hldap, "ldap_compareW");
    fn_ldap_start_tls_sA p_start_tls = (fn_ldap_start_tls_sA)GetProcAddress(hldap, "ldap_start_tls_sA");
    fn_LdapGetLastError p_gle = (fn_LdapGetLastError)GetProcAddress(hldap, "LdapGetLastError");
    CHECK(p_initA && p_sslinitA && p_connect && p_unbind && p_setoptA && p_compareA && p_compareW && p_start_tls && p_gle, "wldap32 exports");

    /* (a) ldap_compareA/W with NULL attr returns (ULONG)-1 with LDAP_NO_MEMORY (0x5a) */
    void *ld = p_initA((char *)"127.0.0.1", 389);
    CHECK(ld != NULL, "ldap_initA");
    if (ld) {
        ULONG r = p_compareA(ld, (char *)"", NULL, (char *)"");
        CHECK(r == (ULONG)-1 && p_gle() == 0x5a /* LDAP_NO_MEMORY */, "ldap_compareA NULL attr r=0x%lx err=0x%lx", r, p_gle());
        r = p_compareW(ld, (WCHAR *)L"", NULL, (WCHAR *)L"");
        CHECK(r == (ULONG)-1 && p_gle() == 0x5a /* LDAP_NO_MEMORY */, "ldap_compareW NULL attr r=0x%lx err=0x%lx", r, p_gle());
        p_unbind(ld);
    }

    /* (b) StartTLS TLS handshake failure returns LDAP_LOCAL_ERROR (0x52); LDAPS failure returns LDAP_SERVER_DOWN (0x51) */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        if (bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 2) == 0) {
            int sl = sizeof sa;
            getsockname(ls, (struct sockaddr *)&sa, &sl);
            ULONG port = ntohs(sa.sin_port);
            HANDLE th = CreateThread(NULL, 0, mock_starttls_server, (LPVOID)(ULONG_PTR)ls, 0, NULL);
            void *ld2 = p_initA((char *)"127.0.0.1", port);
            if (ld2) {
                ULONG ver = 3;
                p_setoptA(ld2, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &ver);
                p_setoptA(ld2, 0x81 /* LDAP_OPT_SERVER_CERTIFICATE */, (const void *)reject_cert_cb);
                CHECK(p_connect(ld2, NULL) == 0, "ldap_connect loopback");
                ULONG rc = p_start_tls(ld2, NULL, NULL, NULL, NULL);
                CHECK(rc == 0x52 /* LDAP_LOCAL_ERROR */, "ldap_start_tls_sA TLS fail expected 0x52, got 0x%lx", rc);
                p_unbind(ld2);
            }
            if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }

            /* LDAPS connect to closed/non-TLS peer returns LDAP_SERVER_DOWN (0x51) */
            void *ld3 = p_sslinitA((char *)"127.0.0.1", port, 1);
            if (ld3) {
                ULONG rc = p_connect(ld3, NULL);
                CHECK(rc == 0x51 /* LDAP_SERVER_DOWN */, "LDAPS fail expected 0x51, got 0x%lx", rc);
                p_unbind(ld3);
            }
        }
        closesocket(ls);
    }

    FreeLibrary(hldap);
    WSACleanup();
}

int main(void)
{
    test_winspool();
    test_iphlpapi();
    test_urlmon();
    test_wldap32();
    printf("wave_1379_conf_urlmon_net: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1379_CONF_URLMON_NET OK\n");
    return g_fail ? 1 : 0;
}
