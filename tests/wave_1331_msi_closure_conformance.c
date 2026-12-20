/*
 * Wave 1331: Complete Win11 10.0.26100 msi closure (298 -> 0 BUGs, 11/11 ok)
 * Regression test pinning key fixes across msi:package, msi:msi, msi:action,
 * msi:install, services (Spooler STOP), and cabinet/cab (FCI splitting).
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define _WIN32_MSI 500
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <msidefs.h>
#include <objidl.h>
#include <winsvc.h>
#include <fci.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static UINT run_sql(MSIHANDLE db, const char *sql)
{
    MSIHANDLE view = 0;
    UINT r = MsiDatabaseOpenViewA(db, sql, &view);
    if (r != ERROR_SUCCESS) return r;
    r = MsiViewExecute(view, 0);
    MsiCloseHandle(view);
    return r;
}

static int g_ui_init = 0, g_ui_term = 0, g_ui_common = 0, g_ui_actionstart = 0;
static INT WINAPI ext_ui_cb(LPVOID ctx, UINT type, LPCSTR msg)
{
    (void)ctx; (void)msg;
    UINT kind = type & 0xFF000000u;
    if (kind == INSTALLMESSAGE_INITIALIZE) g_ui_init++;
    else if (kind == INSTALLMESSAGE_TERMINATE) g_ui_term++;
    else if (kind == INSTALLMESSAGE_COMMONDATA) g_ui_common++;
    else if (kind == INSTALLMESSAGE_ACTIONSTART) g_ui_actionstart++;
    return 0;
}

static void test_msi_api_edge_cases(void)
{
    /* MsiInstallProductA("") -> ERROR_PATH_NOT_FOUND; parent traversal -> ERROR_FILE_NOT_FOUND */
    UINT r = MsiInstallProductA("", "INSTALL=ALL");
    CHECK(r == ERROR_PATH_NOT_FOUND, "MsiInstallProductA(\"\") got %u expected 3", r);

    r = MsiInstallProductA("..\\w1331_no_such_pkg.msi", NULL);
    CHECK(r == ERROR_FILE_NOT_FOUND, "MsiInstallProductA(\"..\\\\...\") got %u expected 2", r);

    /* Bare relative nonexistent file version -> ERROR_FILE_NOT_FOUND */
    char vbuf[64] = {}, lbuf[64] = {};
    DWORD vlen = sizeof(vbuf), llen = sizeof(lbuf);
    r = MsiGetFileVersionA("w1331_bare_nonexistent.dll", vbuf, &vlen, lbuf, &llen);
    CHECK(r == ERROR_FILE_NOT_FOUND, "MsiGetFileVersionA bare nonexistent got %u", r);

    /* Nonexistent file signature -> CRYPT_E_FILE_ERROR (0x80092003) */
    PCCERT_CONTEXT cert = (PCCERT_CONTEXT)(uintptr_t)1;
    HRESULT hr = MsiGetFileSignatureInformationA("w1331_no_sig.msi", 0, &cert, NULL, NULL);
    CHECK(hr == (HRESULT)0x80092003 && cert == NULL, "MsiGetFileSignatureInformationA got 0x%08lx cert=%p", (unsigned long)hr, cert);

    /* MsiConfigureProductExA 38-char non-GUID -> ERROR_UNKNOWN_PRODUCT */
    r = MsiConfigureProductExA("12345678901234567890123456789012345678", 0, INSTALLSTATE_DEFAULT, NULL);
    CHECK(r == ERROR_UNKNOWN_PRODUCT, "MsiConfigureProductExA 38-char non-GUID got %u", r);

    /* MsiGetProductInfo empty attr -> ERROR_UNKNOWN_PROPERTY vs Ex -> ERROR_INVALID_PARAMETER */
    DWORD sz = sizeof(vbuf);
    r = MsiGetProductInfoA("{11111111-2222-3333-4444-555555555555}", "", vbuf, &sz);
    CHECK(r == ERROR_UNKNOWN_PRODUCT || r == ERROR_UNKNOWN_PROPERTY, "MsiGetProductInfo empty attr got %u", r);
    r = MsiGetProductInfoExA("{11111111-2222-3333-4444-555555555555}", NULL, MSIINSTALLCONTEXT_USERUNMANAGED, "", vbuf, &sz);
    CHECK(r == ERROR_INVALID_PARAMETER, "MsiGetProductInfoEx empty attr got %u", r);

    /* MsiQueryFeatureStateExA SetLastError parity */
    INSTALLSTATE st = (INSTALLSTATE)0xdead;
    SetLastError(0xdeadbeef);
    r = MsiQueryFeatureStateExA("{11111111-2222-3333-4444-555555555555}", NULL, MSIINSTALLCONTEXT_MACHINE, "feat", &st);
    CHECK(r == ERROR_UNKNOWN_PRODUCT && GetLastError() == 0xdeadbeef,
          "MsiQueryFeatureStateEx MACHINE r=%u gle=0x%lx", r, (unsigned long)GetLastError());

    SetLastError(0xdeadbeef);
    r = MsiQueryFeatureStateExA("{11111111-2222-3333-4444-555555555555}", NULL, MSIINSTALLCONTEXT_USERUNMANAGED, "feat", &st);
    CHECK(r == ERROR_UNKNOWN_PRODUCT && GetLastError() == ERROR_SUCCESS,
          "MsiQueryFeatureStateEx USERUNMANAGED r=%u gle=0x%lx", r, (unsigned long)GetLastError());

    /* MsiGetComponentPathExA NULL product -> INSTALLSTATE_INVALIDARG */
    typedef INSTALLSTATE (WINAPI *pMsiGetComponentPathExA_t)(LPCSTR, LPCSTR, LPCSTR, MSIINSTALLCONTEXT, LPSTR, LPDWORD);
    pMsiGetComponentPathExA_t pGetCompPathExA = (pMsiGetComponentPathExA_t)GetProcAddress(GetModuleHandleA("msi.dll"), "MsiGetComponentPathExA");
    CHECK(pGetCompPathExA != NULL, "MsiGetComponentPathExA export missing");
    if (pGetCompPathExA) {
        sz = sizeof(vbuf);
        st = pGetCompPathExA(NULL, "{11111111-2222-3333-4444-555555555555}", NULL, MSIINSTALLCONTEXT_USERUNMANAGED, vbuf, &sz);
        CHECK(st == INSTALLSTATE_INVALIDARG, "MsiGetComponentPathEx NULL product got %d", (int)st);
    }

    /* Bad guest pointers to MsiEnumProductsExW / MsiEnumPatchesExW -> ERROR_INVALID_PARAMETER (no host crash) */
    {
        WCHAR outw[40] = {};
        MSIINSTALLCONTEXT octx = 0;
        const WCHAR *bad_ptr = (const WCHAR *)(uintptr_t)0x1000;
        WCHAR *bad_wptr = (WCHAR *)(uintptr_t)0x1000;
        MSIINSTALLCONTEXT *bad_ctx = (MSIINSTALLCONTEXT *)(uintptr_t)0x1000;
        r = MsiEnumProductsExW(bad_ptr, NULL, MSIINSTALLCONTEXT_ALL, 0, outw, &octx, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumProductsExW bad code got %u", r);
        r = MsiEnumProductsExW(NULL, bad_ptr, MSIINSTALLCONTEXT_USERUNMANAGED, 0, outw, &octx, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumProductsExW bad sid got %u", r);
        r = MsiEnumProductsExW(NULL, NULL, MSIINSTALLCONTEXT_ALL, 0, bad_wptr, &octx, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumProductsExW bad out got %u", r);
        r = MsiEnumProductsExW(NULL, NULL, MSIINSTALLCONTEXT_ALL, 0, outw, bad_ctx, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumProductsExW bad octx got %u", r);

        r = MsiEnumPatchesExW(bad_ptr, NULL, MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_ALL, 0, outw, NULL, NULL, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumPatchesExW bad code got %u", r);
        r = MsiEnumPatchesExW(NULL, bad_ptr, MSIINSTALLCONTEXT_USERUNMANAGED, MSIPATCHSTATE_ALL, 0, outw, NULL, NULL, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumPatchesExW bad sid got %u", r);
        r = MsiEnumPatchesExW(NULL, NULL, MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_ALL, 0, bad_wptr, NULL, NULL, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumPatchesExW bad patch got %u", r);
        r = MsiEnumPatchesExW(NULL, NULL, MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_ALL, 0, outw, NULL, bad_ctx, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumPatchesExW bad octx got %u", r);

        /* Cold out-of-order first-call idx=1 -> ERROR_INVALID_PARAMETER */
        r = MsiEnumPatchesExW(L"{11111111-2222-3333-4444-555555555555}", NULL, MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_ALL,
                              1, outw, NULL, NULL, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumPatchesExW cold idx=1 got %u expected 87", r);
    }
}

static void test_idt_widths_and_package_lifecycle(const char *tmp)
{
    char dbpath[MAX_PATH], idtpath[MAX_PATH];
    snprintf(dbpath, sizeof(dbpath), "%s\\w1331_pkg.msi", tmp);
    snprintf(idtpath, sizeof(idtpath), "%s\\w1331_int.idt", tmp);
    DeleteFileA(dbpath);

    MSIHANDLE hdb = 0;
    UINT r = MsiOpenDatabaseA(dbpath, MSIDBOPEN_CREATE, &hdb);
    CHECK(r == ERROR_SUCCESS, "MsiOpenDatabaseA create got %u", r);
    if (r != ERROR_SUCCESS) return;

    /* i0/i1 accepted, i3/i5 rejected */
    const char *specs[] = { "i0", "i1", "i2", "i3", "i4", "i5" };
    const UINT expect[] = { ERROR_SUCCESS, ERROR_SUCCESS, ERROR_SUCCESS, ERROR_FUNCTION_FAILED, ERROR_SUCCESS, ERROR_FUNCTION_FAILED };
    for (int i = 0; i < 6; i++) {
        char idt[128];
        snprintf(idt, sizeof(idt), "c%d\n%s\nt%d\tc%d\n1\n", i, specs[i], i, i);
        HANDLE hf = CreateFileA(idtpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD w = 0;
        WriteFile(hf, idt, (DWORD)strlen(idt), &w, NULL);
        CloseHandle(hf);
        r = MsiDatabaseImportA(hdb, tmp, "w1331_int.idt");
        CHECK(r == expect[i], "MsiDatabaseImport(%s) got %u expected %u", specs[i], r, expect[i]);
        DeleteFileA(idtpath);
    }

    /* Populate minimal package tables for CostInitialize / SetFeatureAttributes / DisallowAdvertise / ValidateProductID */
    CHECK(run_sql(hdb, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)") == 0, "create Property");
    CHECK(run_sql(hdb, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)") == 0, "create Directory");
    CHECK(run_sql(hdb, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)") == 0, "create Feature");
    CHECK(run_sql(hdb, "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductCode','{A1B2C3D4-1111-2222-3333-444455556666}')") == 0, "ins ProductCode");
    CHECK(run_sql(hdb, "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductName','W1331Test')") == 0, "ins ProductName");
    CHECK(run_sql(hdb, "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductVersion','1.0.0')") == 0, "ins ProductVersion");
    CHECK(run_sql(hdb, "INSERT INTO `Property` (`Property`,`Value`) VALUES ('PIDTemplate','###-#######')") == 0, "ins PIDTemplate");
    CHECK(run_sql(hdb, "INSERT INTO `Directory` (`Directory`,`Directory_Parent`,`DefaultDir`) VALUES ('TARGETDIR','','SourceDir')") == 0, "ins TARGETDIR");
    CHECK(run_sql(hdb, "INSERT INTO `Feature` (`Feature`,`Feature_Parent`,`Title`,`Description`,`Display`,`Level`,`Directory_`,`Attributes`) VALUES ('F1','','F1','F1',1,1,'TARGETDIR',8)") == 0, "ins Feature F1");

    MSIHANDLE si = 0;
    CHECK(MsiGetSummaryInformationA(hdb, NULL, 4, &si) == 0, "GetSummaryInfo");
    CHECK(MsiSummaryInfoSetPropertyA(si, PID_TEMPLATE, VT_LPSTR, 0, NULL, "Intel;1033") == 0, "set template");
    CHECK(MsiSummaryInfoSetPropertyA(si, PID_REVNUMBER, VT_LPSTR, 0, NULL, "{B1B2C3D4-1111-2222-3333-444455556666}") == 0, "set rev");
    CHECK(MsiSummaryInfoSetPropertyA(si, PID_PAGECOUNT, VT_I4, 200, NULL, NULL) == 0, "set pagecount");
    CHECK(MsiSummaryInfoPersist(si) == 0, "persist si");
    MsiCloseHandle(si);
    CHECK(MsiDatabaseCommit(hdb) == 0, "commit");
    MsiCloseHandle(hdb);

    /* External UI sequence + SetFeatureAttributes + DisallowAdvertise + ValidateProductID */
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    INSTALLUI_HANDLERA prev_ui = MsiSetExternalUIA(ext_ui_cb, 0xFFFFFFFFu, NULL);
    g_ui_init = g_ui_term = g_ui_common = g_ui_actionstart = 0;

    MSIHANDLE hpkg = 0;
    r = MsiOpenPackageExA(dbpath, MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE, &hpkg);
    CHECK(r == ERROR_SUCCESS, "MsiOpenPackageExA got %u", r);
    if (r == ERROR_SUCCESS) {
        CHECK(g_ui_init == 1 && g_ui_common >= 2, "ext UI open init=%d common=%d", g_ui_init, g_ui_common);

        /* SetFeatureAttributes fails before CostInitialize */
        r = MsiSetFeatureAttributesA(hpkg, "F1", 0);
        CHECK(r == ERROR_FUNCTION_FAILED, "MsiSetFeatureAttributes before CostInitialize got %u", r);

        CHECK(MsiDoActionA(hpkg, "CostInitialize") == ERROR_SUCCESS, "CostInitialize");
        CHECK(MsiSetFeatureAttributesA(hpkg, "F1", 0x10 /* INSTALLFEATUREATTRIBUTE_DISALLOWADVERTISE */) == ERROR_SUCCESS, "MsiSetFeatureAttributes between CostInit/CostFinal");
        CHECK(MsiDoActionA(hpkg, "CostFinalize") == ERROR_SUCCESS, "CostFinalize");

        r = MsiSetFeatureAttributesA(hpkg, "F1", 0);
        CHECK(r == ERROR_FUNCTION_FAILED, "MsiSetFeatureAttributes after CostFinalize got %u", r);

        /* DisallowAdvertise (0x08) maps INSTALLSTATE_ADVERTISED -> INSTALLSTATE_ABSENT */
        CHECK(MsiSetFeatureStateA(hpkg, "F1", INSTALLSTATE_ADVERTISED) == ERROR_SUCCESS, "SetFeatureState ADVERTISED");
        INSTALLSTATE inst = INSTALLSTATE_UNKNOWN, act = INSTALLSTATE_UNKNOWN;
        CHECK(MsiGetFeatureStateA(hpkg, "F1", &inst, &act) == ERROR_SUCCESS, "GetFeatureState");
        CHECK(act == INSTALLSTATE_ABSENT, "DisallowAdvertise action=%d expected ABSENT(2)", (int)act);

        /* ValidateProductID sets ProductID from PIDKEY when ProductID is unset */
        CHECK(MsiSetPropertyA(hpkg, "PIDKEY", "123-1234567") == ERROR_SUCCESS, "Set PIDKEY");
        CHECK(MsiDoActionA(hpkg, "ValidateProductID") == ERROR_SUCCESS, "ValidateProductID");
        char pid[64] = {};
        DWORD pid_sz = sizeof(pid);
        CHECK(MsiGetPropertyA(hpkg, "ProductID", pid, &pid_sz) == ERROR_SUCCESS && !strcmp(pid, "123-1234567"),
              "ValidateProductID ProductID='%s'", pid);

        MsiCloseHandle(hpkg);
        CHECK(g_ui_term == 1, "ext UI TERMINATE count=%d expected 1", g_ui_term);
    }
    MsiSetExternalUIA(prev_ui, 0, NULL);

    /* Package template validation: x64 with PageCount 100 -> PACKAGE_INVALID; Intel64 -> PLATFORM_UNSUPPORTED */
    r = MsiOpenDatabaseA(dbpath, MSIDBOPEN_DIRECT, &hdb);
    CHECK(r == ERROR_SUCCESS, "reopen db direct");
    if (r == ERROR_SUCCESS) {
        CHECK(MsiGetSummaryInformationA(hdb, NULL, 2, &si) == 0, "si x64");
        CHECK(MsiSummaryInfoSetPropertyA(si, PID_TEMPLATE, VT_LPSTR, 0, NULL, "x64;0") == 0, "tmpl x64");
        CHECK(MsiSummaryInfoSetPropertyA(si, PID_PAGECOUNT, VT_I4, 100, NULL, NULL) == 0, "pg 100");
        CHECK(MsiSummaryInfoPersist(si) == 0, "persist x64");
        MsiCloseHandle(si);
        MsiCloseHandle(hdb);
        r = MsiInstallProductA(dbpath, NULL);
        CHECK(r == ERROR_INSTALL_PACKAGE_INVALID, "x64 pagecount=100 got %u expected 1620", r);
    }
    r = MsiOpenDatabaseA(dbpath, MSIDBOPEN_DIRECT, &hdb);
    if (r == ERROR_SUCCESS) {
        CHECK(MsiGetSummaryInformationA(hdb, NULL, 2, &si) == 0, "si Intel64");
        CHECK(MsiSummaryInfoSetPropertyA(si, PID_TEMPLATE, VT_LPSTR, 0, NULL, "Intel64;1033") == 0, "tmpl Intel64");
        CHECK(MsiSummaryInfoSetPropertyA(si, PID_PAGECOUNT, VT_I4, 200, NULL, NULL) == 0, "pg 200");
        CHECK(MsiSummaryInfoPersist(si) == 0, "persist Intel64");
        MsiCloseHandle(si);
        MsiCloseHandle(hdb);
        r = MsiInstallProductA(dbpath, NULL);
        CHECK(r == ERROR_INSTALL_PLATFORM_UNSUPPORTED, "Intel64 got %u expected 1633", r);
    }

    DeleteFileA(dbpath);
}

static void test_mst_suminfo_preserves_streams(const char *tmp)
{
    WCHAR mstW[MAX_PATH];
    char mstA[MAX_PATH];
    snprintf(mstA, sizeof(mstA), "%s\\w1331_test.mst", tmp);
    MultiByteToWideChar(CP_ACP, 0, mstA, -1, mstW, MAX_PATH);
    DeleteFileA(mstA);

    static const CLSID CLSID_MsiTransform = { 0x000c1082, 0, 0, { 0xc0,0,0,0,0,0,0,0x46 } };
    static const WCHAR custom_stream[] = L"W1331KeepMe";
    static const char payload[] = "preserve-mst-stream";

    IStorage *stg = NULL;
    IStream *stm = NULL;
    HRESULT hr = StgCreateDocfile(mstW, STGM_CREATE | STGM_READWRITE | STGM_DIRECT | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg, "StgCreateDocfile mst hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !stg) return;

    CHECK(IStorage_SetClass(stg, &CLSID_MsiTransform) == S_OK, "SetClass transform");
    hr = IStorage_CreateStream(stg, custom_stream, STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm, "CreateStream hr=0x%lx", (unsigned long)hr);
    if (stm) {
        DWORD w = 0;
        IStream_Write(stm, payload, (ULONG)sizeof(payload), &w);
        IStream_Release(stm);
    }
    IStorage_Release(stg);

    /* Persist SummaryInformation by path (hdb = 0): must NOT wipe custom_stream or CLSID */
    MSIHANDLE si = 0;
    CHECK(MsiGetSummaryInformationA(0, mstA, 2, &si) == ERROR_SUCCESS, "GetSumInfo by path");
    CHECK(MsiSummaryInfoSetPropertyA(si, PID_TITLE, VT_LPSTR, 0, NULL, "W1331MST") == ERROR_SUCCESS, "Set title");
    CHECK(MsiSummaryInfoPersist(si) == ERROR_SUCCESS, "Persist mst suminfo");
    MsiCloseHandle(si);

    stg = NULL; stm = NULL;
    hr = StgOpenStorage(mstW, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
    CHECK(hr == S_OK && stg, "reopen mst hr=0x%lx", (unsigned long)hr);
    if (stg) {
        STATSTG st = {};
        CHECK(IStorage_Stat(stg, &st, STATFLAG_NONAME) == S_OK && !memcmp(&st.clsid, &CLSID_MsiTransform, sizeof(CLSID)),
              "CLSID_MsiTransform preserved");
        hr = IStorage_OpenStream(stg, custom_stream, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm);
        CHECK(hr == S_OK && stm, "custom stream preserved hr=0x%lx", (unsigned long)hr);
        if (stm) {
            char buf[64] = {};
            DWORD rd = 0;
            IStream_Read(stm, buf, sizeof(buf), &rd);
            CHECK(rd == sizeof(payload) && !memcmp(buf, payload, sizeof(payload)), "stream payload matches");
            IStream_Release(stm);
        }
        IStorage_Release(stg);
    }
    DeleteFileA(mstA);
}

static void test_spooler_stop(void)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerA failed %lu", (unsigned long)GetLastError());
    if (!scm) return;
    SC_HANDLE svc = OpenServiceA(scm, "Spooler", SERVICE_ALL_ACCESS);
    CHECK(svc != NULL, "OpenServiceA(Spooler) failed %lu", (unsigned long)GetLastError());
    if (svc) {
        BOOL started = StartServiceA(svc, 0, NULL);
        DWORD gle = GetLastError();
        CHECK(started || gle == ERROR_SERVICE_ALREADY_RUNNING, "StartServiceA(Spooler) failed %lu", (unsigned long)gle);
        SERVICE_STATUS ss = {};
        BOOL stopped = ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        CHECK(stopped && ss.dwCurrentState == SERVICE_STOPPED, "ControlService(Spooler, STOP) ret=%d state=%lu gle=%lu",
              stopped, (unsigned long)ss.dwCurrentState, (unsigned long)GetLastError());
        /* Second stop must report ERROR_SERVICE_NOT_ACTIVE */
        BOOL stopped2 = ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        CHECK(!stopped2 && GetLastError() == ERROR_SERVICE_NOT_ACTIVE, "second STOP ret=%d gle=%lu",
              stopped2, (unsigned long)GetLastError());
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

/* FCI callbacks for multi-cabinet split test */
static FNFCIALLOC(fci_alloc) { return malloc(cb); }
static FNFCIFREE(fci_free) { free(memory); }
static FNFCIOPEN(fci_open) { (void)pv; int fd = _open(pszFile, oflag, pmode); if (fd == -1) *err = errno; return fd; }
static FNFCIREAD(fci_read) { (void)pv; int r = _read((int)hf, memory, cb); if (r == -1) *err = errno; return (UINT)r; }
static FNFCIWRITE(fci_write) { (void)pv; int w = _write((int)hf, memory, cb); if (w == -1) *err = errno; return (UINT)w; }
static FNFCICLOSE(fci_close) { (void)pv; int r = _close((int)hf); if (r == -1) *err = errno; return r; }
static FNFCISEEK(fci_seek) { (void)pv; long r = _lseek((int)hf, dist, seektype); if (r == -1) *err = errno; return r; }
static FNFCIDELETE(fci_del) { (void)pv; int r = _unlink(pszFile); if (r == -1) *err = errno; return r; }
static FNFCIFILEPLACED(fci_placed) { (void)pccab; (void)pszFile; (void)cbFile; (void)fContinuation; (void)pv; return 0; }
static FNFCIGETTEMPFILE(fci_temp)
{
    (void)pv;
    static int n = 0;
    char tmp[MAX_PATH];
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(pszTempName, cbTempName, "%s\\w1331_fci_%d.tmp", tmp, ++n);
    return TRUE;
}
static FNFCIGETOPENINFO(fci_openinfo)
{
    (void)pv;
    *pdate = 0; *ptime = 0; *pattribs = 0;
    int fd = _open(pszName, _O_RDONLY | _O_BINARY, 0);
    if (fd == -1) *err = errno;
    return fd;
}
static FNFCISTATUS(fci_status) { (void)typeStatus; (void)cb1; (void)cb2; (void)pv; return 0; }
static FNFCIGETNEXTCABINET(fci_nextcab)
{
    (void)cbPrevCab; (void)pv;
    snprintf(pccab->szCab, sizeof(pccab->szCab), "w1331_%d.cab", pccab->iCab);
    return TRUE;
}

static void test_fci_multi_cabinet_split(const char *tmp)
{
    char src[MAX_PATH], cab1[MAX_PATH], cab2[MAX_PATH];
    snprintf(src, sizeof(src), "%s\\w1331_big.bin", tmp);
    snprintf(cab1, sizeof(cab1), "%s\\w1331_1.cab", tmp);
    snprintf(cab2, sizeof(cab2), "%s\\w1331_2.cab", tmp);
    DeleteFileA(cab1);
    DeleteFileA(cab2);

    HANDLE hf = CreateFileA(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create big file");
    if (hf == INVALID_HANDLE_VALUE) return;
    char *buf = (char *)malloc(50000);
    memset(buf, 'A', 50000);
    DWORD w = 0;
    WriteFile(hf, buf, 50000, &w, NULL);
    CloseHandle(hf);
    free(buf);

    CCAB ccab;
    memset(&ccab, 0, sizeof(ccab));
    ccab.cb = 40000;
    ccab.cbFolderThresh = 0x7fffffff;
    ccab.iCab = 1;
    ccab.setID = 1331;
    snprintf(ccab.szCab, sizeof(ccab.szCab), "w1331_1.cab");
    snprintf(ccab.szCabPath, sizeof(ccab.szCabPath), "%s\\", tmp);

    ERF erf = {};
    HFCI hfci = FCICreate(&erf, fci_placed, fci_alloc, fci_free, fci_open, fci_read, fci_write,
                          fci_close, fci_seek, fci_del, fci_temp, &ccab, NULL);
    CHECK(hfci != NULL, "FCICreate failed");
    if (hfci) {
        CHECK(FCIAddFile(hfci, src, "big.bin", FALSE, fci_nextcab, fci_status, fci_openinfo, tcompTYPE_NONE), "FCIAddFile");
        CHECK(FCIFlushCabinet(hfci, FALSE, fci_nextcab, fci_status), "FCIFlushCabinet");
        CHECK(FCIDestroy(hfci), "FCIDestroy");
    }

    CHECK(GetFileAttributesA(cab1) != INVALID_FILE_ATTRIBUTES, "w1331_1.cab created");
    CHECK(GetFileAttributesA(cab2) != INVALID_FILE_ATTRIBUTES, "w1331_2.cab created (split)");

    /* Verify CFHEADER flags: cab1 has cfhdrNEXT_CABINET (2), cab2 has cfhdrPREV_CABINET (1) */
    unsigned char h1[36] = {}, h2[36] = {};
    hf = CreateFileA(cab1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD rd = 0; ReadFile(hf, h1, 36, &rd, NULL); CloseHandle(hf); }
    hf = CreateFileA(cab2, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD rd = 0; ReadFile(hf, h2, 36, &rd, NULL); CloseHandle(hf); }
    WORD f1 = (WORD)(h1[30] | (h1[31] << 8));
    WORD f2 = (WORD)(h2[30] | (h2[31] << 8));
    CHECK((f1 & 2) != 0, "cab1 missing cfhdrNEXT_CABINET (flags=0x%x)", f1);
    CHECK((f2 & 1) != 0, "cab2 missing cfhdrPREV_CABINET (flags=0x%x)", f2);

    DeleteFileA(src);
    DeleteFileA(cab1);
    DeleteFileA(cab2);

    /* 32 KiB block-aligned multi-cab split & MSI spanning extraction:
     * file1 = exactly 32768 bytes (block 0 in cab1), file2 = 16384 bytes (block 1 in cab2, offset 32768, folder 0) */
    char src1[MAX_PATH], src2[MAX_PATH], dbp[MAX_PATH], outdir[MAX_PATH], out1[MAX_PATH], out2[MAX_PATH];
    snprintf(src1, sizeof(src1), "%s\\w1331_32k.bin", tmp);
    snprintf(src2, sizeof(src2), "%s\\w1331_16k.bin", tmp);
    snprintf(dbp, sizeof(dbp), "%s\\w1331_span32k.msi", tmp);
    snprintf(outdir, sizeof(outdir), "C:\\w1331_span32k");
    snprintf(out1, sizeof(out1), "%s\\f1.bin", outdir);
    snprintf(out2, sizeof(out2), "%s\\f2.bin", outdir);
    DeleteFileA(out1); DeleteFileA(out2); RemoveDirectoryA(outdir);
    DeleteFileA(cab1); DeleteFileA(cab2); DeleteFileA(dbp);

    unsigned char *b1 = (unsigned char *)malloc(32768);
    unsigned char *b2 = (unsigned char *)malloc(16384);
    for (int i = 0; i < 32768; i++) b1[i] = (unsigned char)((i * 13 + 7) & 0xFF);
    for (int i = 0; i < 16384; i++) b2[i] = (unsigned char)((i * 29 + 3) & 0xFF);
    hf = CreateFileA(src1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, b1, 32768, &w, NULL); CloseHandle(hf); }
    hf = CreateFileA(src2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, b2, 16384, &w, NULL); CloseHandle(hf); }

    memset(&ccab, 0, sizeof(ccab));
    ccab.cb = 40000;
    ccab.cbFolderThresh = 0x7fffffff;
    ccab.iCab = 1;
    ccab.setID = 1332;
    snprintf(ccab.szCab, sizeof(ccab.szCab), "w1331_1.cab");
    snprintf(ccab.szCabPath, sizeof(ccab.szCabPath), "%s\\", tmp);
    memset(&erf, 0, sizeof(erf));
    hfci = FCICreate(&erf, fci_placed, fci_alloc, fci_free, fci_open, fci_read, fci_write,
                     fci_close, fci_seek, fci_del, fci_temp, &ccab, NULL);
    CHECK(hfci != NULL, "FCICreate 32k aligned failed");
    if (hfci) {
        CHECK(FCIAddFile(hfci, src1, "f1", FALSE, fci_nextcab, fci_status, fci_openinfo, tcompTYPE_NONE), "FCIAddFile f1");
        CHECK(FCIAddFile(hfci, src2, "f2", FALSE, fci_nextcab, fci_status, fci_openinfo, tcompTYPE_NONE), "FCIAddFile f2");
        CHECK(FCIFlushCabinet(hfci, FALSE, fci_nextcab, fci_status), "FCIFlushCabinet 32k");
        CHECK(FCIDestroy(hfci), "FCIDestroy 32k");
    }
    CHECK(GetFileAttributesA(cab1) != INVALID_FILE_ATTRIBUTES && GetFileAttributesA(cab2) != INVALID_FILE_ATTRIBUTES, "32k split cabs created");

    MSIHANDLE hdb = 0, si = 0;
    CHECK(MsiOpenDatabaseA(dbp, MSIDBOPEN_CREATE, &hdb) == ERROR_SUCCESS, "create span32k msi");
    if (hdb) {
        CHECK(run_sql(hdb, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)") == 0, "span Property");
        CHECK(run_sql(hdb, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)") == 0, "span Directory");
        CHECK(run_sql(hdb, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)") == 0, "span Component");
        CHECK(run_sql(hdb, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)") == 0, "span Feature");
        CHECK(run_sql(hdb, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)") == 0, "span FeatureComponents");
        CHECK(run_sql(hdb, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)") == 0, "span File");
        CHECK(run_sql(hdb, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)") == 0, "span Media");
        CHECK(run_sql(hdb, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)") == 0, "span Seq");
        CHECK(run_sql(hdb, "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductCode','{C1D2E3F4-1111-2222-3333-444455556666}')") == 0, "span pc");
        CHECK(run_sql(hdb, "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductName','W1331Span')") == 0, "span pn");
        CHECK(run_sql(hdb, "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductVersion','1.0.0')") == 0, "span pv");
        CHECK(run_sql(hdb, "INSERT INTO `Directory` (`Directory`,`Directory_Parent`,`DefaultDir`) VALUES ('TARGETDIR','','SourceDir')") == 0, "span td");
        CHECK(run_sql(hdb, "INSERT INTO `Directory` (`Directory`,`Directory_Parent`,`DefaultDir`) VALUES ('INSTDIR','TARGETDIR','w1331_span32k')") == 0, "span id");
        CHECK(run_sql(hdb, "INSERT INTO `Component` (`Component`,`ComponentId`,`Directory_`,`Attributes`,`KeyPath`) VALUES ('C1','{D1D2E3F4-1111-2222-3333-444455556666}','INSTDIR',0,'f1')") == 0, "span c1");
        CHECK(run_sql(hdb, "INSERT INTO `Feature` (`Feature`,`Level`,`Attributes`) VALUES ('F1',1,0)") == 0, "span f1");
        CHECK(run_sql(hdb, "INSERT INTO `FeatureComponents` (`Feature_`,`Component_`) VALUES ('F1','C1')") == 0, "span fc");
        CHECK(run_sql(hdb, "INSERT INTO `File` (`File`,`Component_`,`FileName`,`FileSize`,`Sequence`) VALUES ('f1','C1','f1.bin',32768,1)") == 0, "span file1");
        CHECK(run_sql(hdb, "INSERT INTO `File` (`File`,`Component_`,`FileName`,`FileSize`,`Sequence`) VALUES ('f2','C1','f2.bin',16384,2)") == 0, "span file2");
        CHECK(run_sql(hdb, "INSERT INTO `Media` (`DiskId`,`LastSequence`,`Cabinet`) VALUES (1,2,'w1331_1.cab')") == 0, "span m1");
        CHECK(run_sql(hdb, "INSERT INTO `Media` (`DiskId`,`LastSequence`,`Cabinet`) VALUES (2,2,'w1331_2.cab')") == 0, "span m2");
        CHECK(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('CostInitialize',800)") == 0, "s1");
        CHECK(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('FileCost',900)") == 0, "s2");
        CHECK(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('CostFinalize',1000)") == 0, "s3");
        CHECK(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('InstallValidate',1400)") == 0, "s4");
        CHECK(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('InstallInitialize',1500)") == 0, "s5");
        CHECK(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('InstallFiles',4000)") == 0, "s6");
        CHECK(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('InstallFinalize',6600)") == 0, "s7");
        CHECK(MsiGetSummaryInformationA(hdb, NULL, 5, &si) == 0, "span si");
        CHECK(MsiSummaryInfoSetPropertyA(si, PID_TEMPLATE, VT_LPSTR, 0, NULL, "Intel;1033") == 0, "span tmpl");
        CHECK(MsiSummaryInfoSetPropertyA(si, PID_REVNUMBER, VT_LPSTR, 0, NULL, "{E1D2E3F4-1111-2222-3333-444455556666}") == 0, "span rev");
        CHECK(MsiSummaryInfoSetPropertyA(si, PID_PAGECOUNT, VT_I4, 200, NULL, NULL) == 0, "span pg");
        CHECK(MsiSummaryInfoSetPropertyA(si, PID_WORDCOUNT, VT_I4, 2 /* compressed */, NULL, NULL) == 0, "span wc");
        CHECK(MsiSummaryInfoPersist(si) == 0, "span persist");
        MsiCloseHandle(si);
        CHECK(MsiDatabaseCommit(hdb) == 0, "span commit");
        MsiCloseHandle(hdb);

        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        UINT ir = MsiInstallProductA(dbp, "INSTDIR=C:\\w1331_span32k\\");
        CHECK(ir == ERROR_SUCCESS, "MsiInstallProductA 32k spanning cab got %u", ir);

        unsigned char *r1 = (unsigned char *)malloc(32768);
        unsigned char *r2 = (unsigned char *)malloc(16384);
        DWORD rd1 = 0, rd2 = 0;
        hf = CreateFileA(out1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) { ReadFile(hf, r1, 32768, &rd1, NULL); CloseHandle(hf); }
        hf = CreateFileA(out2, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) { ReadFile(hf, r2, 16384, &rd2, NULL); CloseHandle(hf); }
        CHECK(rd1 == 32768 && !memcmp(r1, b1, 32768), "span32k f1 extracted rd=%lu", (unsigned long)rd1);
        CHECK(rd2 == 16384 && !memcmp(r2, b2, 16384), "span32k f2 extracted rd=%lu", (unsigned long)rd2);
        free(r1); free(r2);
    }
    free(b1); free(b2);
    DeleteFileA(out1); DeleteFileA(out2); RemoveDirectoryA(outdir);
    DeleteFileA(src1); DeleteFileA(src2); DeleteFileA(cab1); DeleteFileA(cab2); DeleteFileA(dbp);
}

int main(void)
{
    CoInitialize(NULL);
    char tmp[MAX_PATH];
    GetTempPathA(sizeof(tmp), tmp);
    size_t len = strlen(tmp);
    while (len > 3 && (tmp[len - 1] == '\\' || tmp[len - 1] == '/')) tmp[--len] = 0;

    test_msi_api_edge_cases();
    test_idt_widths_and_package_lifecycle(tmp);
    test_mst_suminfo_preserves_streams(tmp);
    test_spooler_stop();
    test_fci_multi_cabinet_split(tmp);

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1331_MSI_CLOSURE_CONFORMANCE FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1331_MSI_CLOSURE_CONFORMANCE OK\n");
    return 0;
}
