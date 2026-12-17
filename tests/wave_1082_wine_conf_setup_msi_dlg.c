/* Wave 1082 (Wine conformance: setupapi, msi, cabinet, comdlg32, winspool.drv), Windows 11 26100 behaviour:
 *   - FCI: the header's iCabinet counts the context's cabinets from 0, whatever CCAB.iCab is (cabinet:fdi).
 *   - MsiViewModify VALIDATE/VALIDATE_NEW/VALIDATE_DELETE need a _Validation table (ERROR_FUNCTION_FAILED, no
 *     view error, without one); with one, an unfetched record is validated (msi:db test_viewgeterror).
 *   - winspool A functions report and need the W layout's size (info.c: EnumPrinters, GetPrinter,
 *     GetPrinterDriver, EnumPrinterDrivers; Outlook 2003 relies on it), IsValidDevmode's rule (dmSize covers
 *     the flagged fields), OpenPrinter("\\<this computer>") is the local server.
 *   - SetupDiBuildDriverInfoList on WoW64 matches .NTamd64 models (setupapi:devinst). */
#include <windows.h>
#include <winspool.h>
#include <setupapi.h>
#include <msi.h>
#include <msiquery.h>
#include <fci.h>
#include <fdi.h>
#include <io.h>
#include <fcntl.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); g_fail++; } \
} while (0)

static char g_tmp[MAX_PATH];

/* ------------------------------------------------------------------ cabinet */
static void *DIAMONDAPI c_alloc(ULONG cb) { return HeapAlloc(GetProcessHeap(), 0, cb); }
static void DIAMONDAPI c_free(void *m) { HeapFree(GetProcessHeap(), 0, m); }
static INT_PTR DIAMONDAPI fci_open(char *f, int o, int m, int *e, void *pv) { (void)pv; int r = _open(f, o, m); if (r == -1) *e = errno; return r; }
static UINT DIAMONDAPI fci_read(INT_PTR h, void *b, UINT n, int *e, void *pv) { (void)pv; int r = _read((int)h, b, n); if (r == -1) *e = errno; return (UINT)r; }
static UINT DIAMONDAPI fci_write(INT_PTR h, void *b, UINT n, int *e, void *pv) { (void)pv; int r = _write((int)h, b, n); if (r == -1) *e = errno; return (UINT)r; }
static int DIAMONDAPI fci_close(INT_PTR h, int *e, void *pv) { (void)pv; int r = _close((int)h); if (r == -1) *e = errno; return r; }
static LONG DIAMONDAPI fci_seek(INT_PTR h, LONG d, int t, int *e, void *pv) { (void)pv; LONG r = _lseek((int)h, d, t); if (r == -1) *e = errno; return r; }
static int DIAMONDAPI fci_delete(char *f, int *e, void *pv) { (void)pv; int r = remove(f); if (r == -1) *e = errno; return r; }
static BOOL DIAMONDAPI fci_temp(char *name, int cb, void *pv) { (void)pv; static int seq; snprintf(name, (size_t)cb, "%sw1082_fci_%d.tmp", g_tmp, ++seq); return TRUE; }
static int DIAMONDAPI fci_placed(PCCAB c, char *f, LONG cb, BOOL cont, void *pv) { (void)c; (void)f; (void)cb; (void)cont; (void)pv; return 0; }
static BOOL DIAMONDAPI fci_next(PCCAB c, ULONG prev, void *pv) { (void)c; (void)prev; (void)pv; return TRUE; }
static LONG DIAMONDAPI fci_status(UINT t, ULONG a, ULONG b, void *pv) { (void)t; (void)a; (void)b; (void)pv; return 0; }
static INT_PTR DIAMONDAPI fdi_open(char *f, int o, int m) { return _open(f, o, m); }
static UINT DIAMONDAPI fdi_read(INT_PTR h, void *b, UINT n) { return (UINT)_read((int)h, b, n); }
static UINT DIAMONDAPI fdi_write(INT_PTR h, void *b, UINT n) { return (UINT)_write((int)h, b, n); }
static int DIAMONDAPI fdi_close(INT_PTR h) { return _close((int)h); }
static LONG DIAMONDAPI fdi_seek(INT_PTR h, LONG d, int t) { return _lseek((int)h, d, t); }

/* an empty cabinet made with CCAB.iCab = icab: its header's iCabinet */
static int cab_index_of(int icab)
{
    CCAB cc;
    ERF erf;
    char cab[MAX_PATH];
    memset(&cc, 0, sizeof cc);
    memset(&erf, 0, sizeof erf);
    cc.cb = 0x7FFFFFFF; cc.cbFolderThresh = 0x7FFFFFFF; cc.iCab = icab; cc.setID = 0xbeef;
    snprintf(cc.szCab, sizeof cc.szCab, "w1082.cab");
    snprintf(cc.szCabPath, sizeof cc.szCabPath, "%s", g_tmp);
    snprintf(cab, sizeof cab, "%sw1082.cab", g_tmp);
    HFCI fci = FCICreate(&erf, fci_placed, c_alloc, c_free, fci_open, fci_read, fci_write, fci_close, fci_seek,
                         fci_delete, fci_temp, &cc, NULL);
    CHECK(fci != NULL, "FCICreate");
    if (!fci) return -1;
    CHECK(FCIFlushCabinet(fci, FALSE, fci_next, fci_status), "FCIFlushCabinet");
    FCIDestroy(fci);
    HFDI fdi = FDICreate(c_alloc, c_free, fdi_open, fdi_read, fdi_write, fdi_close, fdi_seek, cpuUNKNOWN, &erf);
    CHECK(fdi != NULL, "FDICreate");
    if (!fdi) return -1;
    FDICABINETINFO ci;
    memset(&ci, 0, sizeof ci);
    int fd = _open(cab, _O_BINARY | _O_RDONLY);
    int r = fd >= 0 && FDIIsCabinet(fdi, fd, &ci) && ci.setID == 0xbeef ? ci.iCabinet : -1;
    if (fd >= 0) _close(fd);
    FDIDestroy(fdi);
    DeleteFileA(cab);
    return r;
}

static void test_cabinet(void)
{
    int r = cab_index_of(0);
    CHECK(r == 0, "iCab 0: iCabinet %d", r);
    r = cab_index_of(1);
    CHECK(r == 0, "iCab 1: iCabinet %d", r);
}

/* ------------------------------------------------------------------ msi */
static UINT run_sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) r = MsiViewExecute(v, 0);
    if (v) MsiCloseHandle(v);
    return r;
}

static void test_msi_validate(void)
{
    char path[MAX_PATH], col[8];
    DWORD sz;
    snprintf(path, sizeof path, "%sw1082.msi", g_tmp);
    DeleteFileA(path);
    MSIHANDLE db = 0, view = 0, rec;
    CHECK(MsiOpenDatabaseA(path, MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS, "create db");
    if (!db) return;
    CHECK(run_sql(db, "CREATE TABLE `T` (`A` SHORT, `B` SHORT NOT NULL PRIMARY KEY `A`)") == 0, "CREATE T");
    CHECK(run_sql(db, "INSERT INTO `T` (`A`, `B`) VALUES (1, 2)") == 0, "INSERT");
    rec = MsiCreateRecord(2);
    MsiRecordSetInteger(rec, 1, 1);
    MsiRecordSetInteger(rec, 2, 2);

    /* no _Validation table: the validations fail without a view error */
    CHECK(MsiDatabaseOpenViewA(db, "SELECT * FROM `T`", &view) == 0 && MsiViewExecute(view, 0) == 0, "view");
    CHECK(MsiViewModify(view, MSIMODIFY_VALIDATE_NEW, rec) == ERROR_FUNCTION_FAILED, "VALIDATE_NEW without _Validation");
    sz = sizeof col; strcpy(col, "x");
    CHECK(MsiViewGetErrorA(view, col, &sz) == MSIDBERROR_NOERROR && !col[0], "no view error: %s", col);
    CHECK(MsiViewModify(view, MSIMODIFY_VALIDATE, rec) == ERROR_FUNCTION_FAILED, "VALIDATE without _Validation");
    CHECK(MsiViewModify(view, MSIMODIFY_VALIDATE_DELETE, rec) == ERROR_FUNCTION_FAILED, "VALIDATE_DELETE without _Validation");
    MsiViewClose(view);
    MsiCloseHandle(view);
    view = 0;

    CHECK(run_sql(db, "CREATE TABLE `_Validation` (`Table` CHAR(32) NOT NULL, `Column` CHAR(32) NOT NULL, "
                      "`Nullable` CHAR(4) NOT NULL, `MinValue` INT, `MaxValue` INT, `KeyTable` CHAR(255), "
                      "`KeyColumn` SHORT, `Category` CHAR(32), `Set` CHAR(255), `Description` CHAR(255) "
                      "PRIMARY KEY `Table`, `Column`)") == 0, "CREATE _Validation");
    CHECK(run_sql(db, "INSERT INTO `_Validation` (`Table`, `Column`, `Nullable`) VALUES ('T', 'A', 'N')") == 0, "val A");
    CHECK(run_sql(db, "INSERT INTO `_Validation` (`Table`, `Column`, `Nullable`) VALUES ('T', 'B', 'N')") == 0, "val B");

    /* with it: a record the view never fetched is checked (duplicate key) */
    CHECK(MsiDatabaseOpenViewA(db, "SELECT * FROM `T`", &view) == 0 && MsiViewExecute(view, 0) == 0, "view 2");
    CHECK(MsiViewModify(view, MSIMODIFY_VALIDATE_NEW, rec) == ERROR_INVALID_DATA, "VALIDATE_NEW duplicate");
    sz = sizeof col; strcpy(col, "x");
    CHECK(MsiViewGetErrorA(view, col, &sz) == MSIDBERROR_DUPLICATEKEY && !strcmp(col, "A") && sz == 1,
          "duplicate key error: %s %lu", col, sz);
    MsiRecordSetInteger(rec, 1, 5);
    CHECK(MsiViewModify(view, MSIMODIFY_VALIDATE_NEW, rec) == ERROR_SUCCESS, "VALIDATE_NEW of a new key");
    CHECK(MsiViewModify(view, MSIMODIFY_VALIDATE_NEW, 0) == ERROR_INVALID_HANDLE, "VALIDATE_NEW of no record");
    MsiViewClose(view);
    MsiCloseHandle(view);
    MsiCloseHandle(rec);
    MsiCloseHandle(db);
    DeleteFileA(path);
}

/* ------------------------------------------------------------------ winspool */
#define PDF "Microsoft Print to PDF"

static void test_winspool_sizes(void)
{
    static const DWORD prn_levels[] = { 1, 2, 4, 5 }, get_levels[] = { 1, 2, 4, 5, 8 }, drv_levels[] = { 1, 2, 3, 4, 5, 6, 8 };
    DWORD nA, nW, cnt, i;
    HANDLE h = NULL;
    BYTE *buf;

    for (i = 0; i < ARRAYSIZE(prn_levels); i++) {
        nA = nW = 0;
        EnumPrintersA(PRINTER_ENUM_LOCAL, NULL, prn_levels[i], NULL, 0, &nA, &cnt);
        EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, prn_levels[i], NULL, 0, &nW, &cnt);
        CHECK(nA && nA == nW, "EnumPrinters level %lu: A %lu W %lu", prn_levels[i], nA, nW);
        buf = HeapAlloc(GetProcessHeap(), 0, nA + 1);
        SetLastError(0xdeadbeef);
        CHECK(!EnumPrintersA(PRINTER_ENUM_LOCAL, NULL, prn_levels[i], buf, nA - 1, &nA, &cnt) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER, "EnumPrintersA one byte short, level %lu", prn_levels[i]);
        CHECK(EnumPrintersA(PRINTER_ENUM_LOCAL, NULL, prn_levels[i], buf, nA, &nA, &cnt) && cnt >= 1 && nA == nW,
              "EnumPrintersA level %lu", prn_levels[i]);
        HeapFree(GetProcessHeap(), 0, buf);
    }

    CHECK(OpenPrinterA((char *)PDF, &h, NULL), "OpenPrinterA");
    if (!h) return;
    for (i = 0; i < ARRAYSIZE(get_levels); i++) {
        nA = nW = 0;
        GetPrinterA(h, get_levels[i], NULL, 0, &nA);
        GetPrinterW(h, get_levels[i], NULL, 0, &nW);
        CHECK(nA && nA == nW, "GetPrinter level %lu: A %lu W %lu", get_levels[i], nA, nW);
        buf = HeapAlloc(GetProcessHeap(), 0, nA);
        CHECK(GetPrinterA(h, get_levels[i], buf, nA, &nA), "GetPrinterA level %lu", get_levels[i]);
        if (get_levels[i] == 2) {
            PRINTER_INFO_2A *pi = (PRINTER_INFO_2A *)buf;
            CHECK(!strcmp(pi->pPrinterName, PDF) && pi->pDevMode && pi->pDevMode->dmSize == sizeof(DEVMODEA),
                  "PRINTER_INFO_2A %s", pi->pPrinterName);
        }
        HeapFree(GetProcessHeap(), 0, buf);
    }
    for (i = 0; i < ARRAYSIZE(drv_levels); i++) {
        nA = nW = 0;
        GetPrinterDriverA(h, NULL, drv_levels[i], NULL, 0, &nA);
        GetPrinterDriverW(h, NULL, drv_levels[i], NULL, 0, &nW);
        CHECK(nA && nA == nW, "GetPrinterDriver level %lu: A %lu W %lu", drv_levels[i], nA, nW);
    }
    for (i = 1; i <= 3; i++) {
        nA = nW = 0;
        EnumPrinterDriversA(NULL, NULL, i, NULL, 0, &nA, &cnt);
        EnumPrinterDriversW(NULL, NULL, i, NULL, 0, &nW, &cnt);
        CHECK(nA == nW, "EnumPrinterDrivers level %lu: A %lu W %lu", i, nA, nW);
    }
    nA = nW = 0;
    EnumFormsA(h, 1, NULL, 0, &nA, &cnt);
    EnumFormsW(h, 1, NULL, 0, &nW, &cnt);
    CHECK(nA && nA == nW, "EnumForms: A %lu W %lu", nA, nW);
    nA = nW = 0;
    GetFormA(h, (char *)"A4", 1, NULL, 0, &nA);
    GetFormW(h, (WCHAR *)L"A4", 1, NULL, 0, &nW);
    CHECK(nA && nA == nW, "GetForm: A %lu W %lu", nA, nW);
    for (i = 1; i <= 2; i++) {
        nA = nW = 0;
        EnumPortsA(NULL, i, NULL, 0, &nA, &cnt);
        EnumPortsW(NULL, i, NULL, 0, &nW, &cnt);
        CHECK(nA && nA == nW, "EnumPorts level %lu: A %lu W %lu", i, nA, nW);
        nA = nW = 0;
        EnumMonitorsA(NULL, i, NULL, 0, &nA, &cnt);
        EnumMonitorsW(NULL, i, NULL, 0, &nW, &cnt);
        CHECK(nA && nA == nW, "EnumMonitors level %lu: A %lu W %lu", i, nA, nW);
    }
    nA = nW = 0;
    EnumPrintProcessorsA(NULL, NULL, 1, NULL, 0, &nA, &cnt);
    EnumPrintProcessorsW(NULL, NULL, 1, NULL, 0, &nW, &cnt);
    CHECK(nA && nA == nW, "EnumPrintProcessors: A %lu W %lu", nA, nW);
    ClosePrinter(h);
}

static void test_open_local_server(void)
{
    char name[MAX_PATH] = "\\\\", full[MAX_PATH];
    DWORD n = sizeof name - 2;
    HANDLE h = NULL;
    CHECK(GetComputerNameA(name + 2, &n), "GetComputerNameA");
    CHECK(OpenPrinterA(name, &h, NULL) && h, "OpenPrinterA(%s)", name);
    if (h) CHECK(ClosePrinter(h), "ClosePrinter server");
    CharLowerA(name);   /* the name is case-blind */
    h = NULL;
    CHECK(OpenPrinterA(name, &h, NULL) && h, "OpenPrinterA(%s)", name);
    if (h) ClosePrinter(h);
    snprintf(full, sizeof full, "%s\\" PDF, name);
    h = NULL;
    CHECK(OpenPrinterA(full, &h, NULL) && h, "OpenPrinterA(%s)", full);
    if (h) ClosePrinter(h);
    h = NULL;
    CHECK(!OpenPrinterA((char *)"\\\\w1082-no-such-host", &h, NULL) && !h, "unknown server opened");
    CHECK(!OpenPrinterA((char *)"\\\\", &h, NULL), "\\\\ alone opened");
}

/* IsValidDevmode: the cases of Wine's info.c test_IsValidDevmodeW, for W and A */
#define VALID_CASES(DM, FN) do { \
    static const struct { DWORD fields; WORD size; BOOL ret; } t[] = { \
        { 0, FIELD_OFFSET(DM, dmFields) + 0, FALSE }, { 0, FIELD_OFFSET(DM, dmFields) + 3, FALSE }, \
        { 0, FIELD_OFFSET(DM, dmFields) + 4, TRUE }, \
        { DM_ORIENTATION, FIELD_OFFSET(DM, dmOrientation) + 1, FALSE }, { DM_ORIENTATION, FIELD_OFFSET(DM, dmOrientation) + 2, TRUE }, \
        { DM_NUP, FIELD_OFFSET(DM, dmNup) + 3, FALSE }, { DM_NUP, FIELD_OFFSET(DM, dmNup) + 4, TRUE }, \
        { DM_FORMNAME, FIELD_OFFSET(DM, dmLogPixels), TRUE }, { DM_FORMNAME, FIELD_OFFSET(DM, dmLogPixels) - 1, FALSE }, \
    }; \
    static const struct { WORD size, extra; DWORD buf; BOOL ret; } s[] = { \
        { FIELD_OFFSET(DM, dmFields) + 3, 1, FIELD_OFFSET(DM, dmFields) + 4, FALSE }, \
        { FIELD_OFFSET(DM, dmFields) + 4, 4, FIELD_OFFSET(DM, dmFields) + 8, TRUE }, \
        { FIELD_OFFSET(DM, dmFields) + 4, 5, FIELD_OFFSET(DM, dmFields) + 8, FALSE }, \
    }; \
    DM dm; \
    unsigned k; \
    CHECK(!FN(NULL, sizeof(DM)), #FN "(NULL)"); \
    memset(&dm, 0, sizeof dm); \
    for (k = 0; k < ARRAYSIZE(t); k++) { \
        dm.dmSize = t[k].size; dm.dmFields = t[k].fields; \
        CHECK(FN(&dm, dm.dmSize) == t[k].ret, #FN " fields case %u", k); \
        CHECK(FN(&dm, dm.dmSize + 4) == t[k].ret, #FN " fields case %u, bigger block", k); \
    } \
    dm.dmFields = 0; \
    for (k = 0; k < ARRAYSIZE(s); k++) { \
        dm.dmSize = s[k].size; dm.dmDriverExtra = s[k].extra; \
        CHECK(FN(&dm, s[k].buf) == s[k].ret, #FN " size case %u", k); \
    } \
    dm.dmSize = sizeof(DM); dm.dmDriverExtra = 0; dm.dmFields = DM_ORIENTATION | DM_PAPERSIZE | DM_FORMNAME; \
    CHECK(FN(&dm, sizeof(DM)) && !FN(&dm, sizeof(DM) - 1), #FN " full DEVMODE"); \
} while (0)

static void test_valid_devmode(void)
{
    VALID_CASES(DEVMODEW, IsValidDevmodeW);
    VALID_CASES(DEVMODEA, IsValidDevmodeA);
}

/* ------------------------------------------------------------------ setupapi */
static void test_driver_arch(void)
{
    static const char inf[] = "[Version]\r\nSignature=\"$Chicago$\"\r\nClassGuid={6a55b5a4-3f65-11db-b704-0011955c2bdb}\r\n"
                              "[Manufacturer]\r\nmfg_x86=models_x86,NTx86\r\nmfg_amd64=models_amd64,NTamd64\r\n"
                              "[models_x86.NTx86]\r\ndesc_x86=,w1082_hwid\r\n"
                              "[models_amd64.NTamd64]\r\ndesc_amd64=,w1082_hwid\r\n";
    static const char hwid[] = "w1082_hwid\0";
    char path[MAX_PATH];
    BOOL wow64 = FALSE;
    DWORD w;
    IsWow64Process(GetCurrentProcess(), &wow64);
    snprintf(path, sizeof path, "%sw1082.inf", g_tmp);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create inf");
    if (f == INVALID_HANDLE_VALUE) return;
    WriteFile(f, inf, sizeof inf - 1, &w, NULL);
    CloseHandle(f);

    HDEVINFO set = SetupDiCreateDeviceInfoList(NULL, NULL);
    SP_DEVINFO_DATA dev = { .cbSize = sizeof dev };
    CHECK(set != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
    CHECK(SetupDiCreateDeviceInfoA(set, "Root\\W1082\\0000", &GUID_NULL, NULL, NULL, 0, &dev), "SetupDiCreateDeviceInfoA");
    CHECK(SetupDiSetDeviceRegistryPropertyA(set, &dev, SPDRP_HARDWAREID, (const BYTE *)hwid, sizeof hwid), "HARDWAREID");
    SP_DEVINSTALL_PARAMS_A params = { .cbSize = sizeof params };
    CHECK(SetupDiGetDeviceInstallParamsA(set, &dev, &params), "get install params");
    strcpy(params.DriverPath, path);
    params.Flags = DI_ENUMSINGLEINF;
    CHECK(SetupDiSetDeviceInstallParamsA(set, &dev, &params), "set install params");
    CHECK(SetupDiBuildDriverInfoList(set, &dev, SPDIT_COMPATDRIVER), "SetupDiBuildDriverInfoList");
    SP_DRVINFO_DATA_A drv = { .cbSize = sizeof drv };
    const char *want = (sizeof(void *) == 8 || wow64) ? "mfg_amd64" : "mfg_x86";
    CHECK(SetupDiEnumDriverInfoA(set, &dev, SPDIT_COMPATDRIVER, 0, &drv) && !strcmp(drv.MfgName, want),
          "driver 0: %s (want %s)", drv.MfgName, want);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiEnumDriverInfoA(set, &dev, SPDIT_COMPATDRIVER, 1, &drv) && GetLastError() == ERROR_NO_MORE_ITEMS,
          "only the native architecture's models");
    SetupDiDestroyDriverInfoList(set, &dev, SPDIT_COMPATDRIVER);
    SetupDiDestroyDeviceInfoList(set);
    DeleteFileA(path);
}

int main(void)
{
    GetTempPathA(MAX_PATH, g_tmp);
    test_cabinet();
    test_msi_validate();
    test_winspool_sizes();
    test_open_local_server();
    test_valid_devmode();
    test_driver_arch();
    printf(g_fail ? "WAVE_1082 FAILED (%d)\n" : "WAVE_1082 OK\n", g_fail);
    return g_fail ? 1 : 0;
}
