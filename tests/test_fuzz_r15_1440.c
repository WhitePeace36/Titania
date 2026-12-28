/*
 * Pass-2 Wave R15 Win11 26100 parity regression test (#78-#80):
 *   #78a (msi_api.cpp):     MsiSummaryInfoPersist clears props and seals handle against subsequent SetProperty/Persist (1627)
 *   #78b (msi_package.cpp): MsiOpenPackage(Ex)W/A file-path opens require PID_REVNUMBER (9) + PID_PAGECOUNT (14) (1620)
 *   #78c (msi_ext.cpp):     MsiExtractPatchXMLDataW/A propagates Win32 file-open errors (ERROR_PATH_NOT_FOUND=3 / ERROR_FILE_NOT_FOUND=2)
 *   #79  (apphelp.cpp):     SdbOpenDatabase rejects bad major version, truncated/OOB root tags, and invalid root tag types
 *   #80  (imagehlp.cpp):    MapAndLoad rejects OOB e_lfanew and truncated/corrupt PE headers instead of mapping as fDOSImage
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

static int write_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok ? 1 : 0;
}

static int write_bytes_a(const char *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok ? 1 : 0;
}

/* ============================================================================
 * #78: MSI SummaryInfo post-persist sealing, OpenPackageEx validation, PatchXML
 * ============================================================================ */
static void test_msi_r15(const WCHAR *tmp_w, const char *tmp_a)
{
    HMODULE hm = LoadLibraryA("msi.dll");
    CHECK(hm != NULL, "LoadLibrary(msi.dll)");
    if (!hm) return;

    typedef UINT (WINAPI *open_db_w_t)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *commit_t)(DWORD);
    typedef UINT (WINAPI *close_t)(DWORD);
    typedef UINT (WINAPI *get_si_w_t)(DWORD, LPCWSTR, UINT, DWORD *);
    typedef UINT (WINAPI *si_set_w_t)(DWORD, UINT, UINT, int, FILETIME *, LPCWSTR);
    typedef UINT (WINAPI *si_set_a_t)(DWORD, UINT, UINT, int, FILETIME *, LPCSTR);
    typedef UINT (WINAPI *si_get_w_t)(DWORD, UINT, UINT *, int *, FILETIME *, LPWSTR, DWORD *);
    typedef UINT (WINAPI *si_cnt_t)(DWORD, UINT *);
    typedef UINT (WINAPI *si_per_t)(DWORD);
    typedef UINT (WINAPI *open_pkg_w_t)(LPCWSTR, DWORD *);
    typedef UINT (WINAPI *open_pkg_ex_w_t)(LPCWSTR, DWORD, DWORD *);
    typedef UINT (WINAPI *open_pkg_ex_a_t)(LPCSTR, DWORD, DWORD *);
    typedef UINT (WINAPI *get_prop_w_t)(DWORD, LPCWSTR, LPWSTR, DWORD *);
    typedef UINT (WINAPI *set_prop_w_t)(DWORD, LPCWSTR, LPCWSTR);
    typedef int  (WINAPI *eval_cond_w_t)(DWORD, LPCWSTR);
    typedef UINT (WINAPI *set_ui_t)(UINT, HWND *);
    typedef UINT (WINAPI *ext_xml_w_t)(LPCWSTR, DWORD, LPWSTR, DWORD *);
    typedef UINT (WINAPI *ext_xml_a_t)(LPCSTR, DWORD, LPSTR, DWORD *);
    typedef UINT (WINAPI *open_view_w_t)(DWORD, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *view_exec_t)(DWORD, DWORD);

    open_db_w_t     pOpenDb    = (open_db_w_t)(void *)GetProcAddress(hm, "MsiOpenDatabaseW");
    commit_t        pCommit    = (commit_t)(void *)GetProcAddress(hm, "MsiDatabaseCommit");
    close_t         pClose     = (close_t)(void *)GetProcAddress(hm, "MsiCloseHandle");
    get_si_w_t      pGetSi     = (get_si_w_t)(void *)GetProcAddress(hm, "MsiGetSummaryInformationW");
    si_set_w_t      pSiSetW    = (si_set_w_t)(void *)GetProcAddress(hm, "MsiSummaryInfoSetPropertyW");
    si_set_a_t      pSiSetA    = (si_set_a_t)(void *)GetProcAddress(hm, "MsiSummaryInfoSetPropertyA");
    si_get_w_t      pSiGetW    = (si_get_w_t)(void *)GetProcAddress(hm, "MsiSummaryInfoGetPropertyW");
    si_cnt_t        pSiCnt     = (si_cnt_t)(void *)GetProcAddress(hm, "MsiSummaryInfoGetPropertyCount");
    si_per_t        pSiPer     = (si_per_t)(void *)GetProcAddress(hm, "MsiSummaryInfoPersist");
    open_pkg_w_t    pOpenPkgW  = (open_pkg_w_t)(void *)GetProcAddress(hm, "MsiOpenPackageW");
    open_pkg_ex_w_t pOpenPkgExW = (open_pkg_ex_w_t)(void *)GetProcAddress(hm, "MsiOpenPackageExW");
    open_pkg_ex_a_t pOpenPkgExA = (open_pkg_ex_a_t)(void *)GetProcAddress(hm, "MsiOpenPackageExA");
    get_prop_w_t    pGetPropW  = (get_prop_w_t)(void *)GetProcAddress(hm, "MsiGetPropertyW");
    set_prop_w_t    pSetPropW  = (set_prop_w_t)(void *)GetProcAddress(hm, "MsiSetPropertyW");
    eval_cond_w_t   pEvalCondW = (eval_cond_w_t)(void *)GetProcAddress(hm, "MsiEvaluateConditionW");
    set_ui_t        pSetUI     = (set_ui_t)(void *)GetProcAddress(hm, "MsiSetInternalUI");
    ext_xml_w_t     pExtXmlW   = (ext_xml_w_t)(void *)GetProcAddress(hm, "MsiExtractPatchXMLDataW");
    ext_xml_a_t     pExtXmlA   = (ext_xml_a_t)(void *)GetProcAddress(hm, "MsiExtractPatchXMLDataA");
    open_view_w_t   pOpenView  = (open_view_w_t)(void *)GetProcAddress(hm, "MsiDatabaseOpenViewW");
    view_exec_t     pViewExec  = (view_exec_t)(void *)GetProcAddress(hm, "MsiViewExecute");

    CHECK(pOpenDb && pCommit && pClose && pGetSi && pSiSetW && pSiSetA && pSiGetW &&
          pSiCnt && pSiPer && pOpenPkgW && pOpenPkgExW && pOpenPkgExA &&
          pGetPropW && pSetPropW && pEvalCondW && pExtXmlW && pExtXmlA && pOpenView && pViewExec,
          "msi.dll exports missing");
    if (!(pOpenDb && pCommit && pClose && pGetSi && pSiSetW && pSiSetA && pSiGetW &&
          pSiCnt && pSiPer && pOpenPkgW && pOpenPkgExW && pOpenPkgExA &&
          pGetPropW && pSetPropW && pEvalCondW && pExtXmlW && pExtXmlA && pOpenView && pViewExec)) {
        FreeLibrary(hm);
        return;
    }
    if (pSetUI) pSetUI(2u /* INSTALLUILEVEL_NONE */, NULL);

    WCHAR db_path[MAX_PATH], db_valid[MAX_PATH], db_nopage[MAX_PATH], db_nosi[MAX_PATH];
    char  db_path_a[MAX_PATH];
    _snwprintf(db_path,   MAX_PATH, L"%ls\\r15_sum.msi",    tmp_w);
    _snwprintf(db_valid,  MAX_PATH, L"%ls\\r15_valid.msi",  tmp_w);
    _snwprintf(db_nopage, MAX_PATH, L"%ls\\r15_nopage.msi", tmp_w);
    _snwprintf(db_nosi,   MAX_PATH, L"%ls\\r15_nosi.msi",   tmp_w);
    snprintf(db_path_a, sizeof(db_path_a), "%s\\r15_sum.msi", tmp_a);
    DeleteFileW(db_path);
    DeleteFileW(db_valid);
    DeleteFileW(db_nopage);
    DeleteFileW(db_nosi);

    /* ---- #78a: MsiSummaryInfoPersist post-persist handle sealing ---- */
    DWORD hdb = 0, hsum = 0;
    CHECK(pOpenDb(db_path, (LPCWSTR)(uintptr_t)4 /* CREATEDIRECT */, &hdb) == ERROR_SUCCESS && hdb,
          "MsiOpenDatabaseW CREATEDIRECT");
    if (hdb) {
        CHECK(pGetSi(hdb, NULL, 6, &hsum) == ERROR_SUCCESS && hsum, "MsiGetSummaryInformationW");
        if (hsum) {
            WCHAR out[32] = { 0 };
            DWORD olen = 32;
            UINT pt = 99, cnt = 99;
            CHECK(pSiSetW(hsum, 2, 30, 0, NULL, L"T_100") == ERROR_SUCCESS, "1st SetPropertyW TITLE");
            CHECK(pSiSetW(hsum, 14, 3, 200, NULL, NULL) == ERROR_SUCCESS, "1st SetPropertyW PAGECOUNT");
            CHECK(pSiGetW(hsum, 2, &pt, NULL, NULL, out, &olen) == ERROR_SUCCESS &&
                  pt == 30 && olen == 5 && wcscmp(out, L"T_100") == 0,
                  "1st GetPropertyW pt=%u olen=%lu", pt, (unsigned long)olen);
            CHECK(pSiPer(hsum) == ERROR_SUCCESS, "1st MsiSummaryInfoPersist");

            /* After persist: handle is cleared and sealed (SetProperty & 2nd Persist -> 1627) */
            CHECK(pSiCnt(hsum, &cnt) == ERROR_SUCCESS && cnt == 0, "post-persist count=%u", cnt);
            pt = 99; olen = 32; out[0] = L'Z'; out[1] = 0;
            CHECK(pSiGetW(hsum, 2, &pt, NULL, NULL, out, &olen) == ERROR_SUCCESS && pt == 0 && olen == 32,
                  "post-persist GetPropertyW pt=%u olen=%lu", pt, (unsigned long)olen);
            CHECK(pSiSetW(hsum, 2, 30, 0, NULL, L"T_200") == 1627u /* ERROR_FUNCTION_FAILED */,
                  "2nd SetPropertyW must fail 1627");
            CHECK(pSiSetA(hsum, 2, 30, 0, NULL, "T_200") == 1627u,
                  "2nd SetPropertyA must fail 1627");
            CHECK(pSiSetW(hsum, 14, 3, 300, NULL, NULL) == 1627u,
                  "2nd SetPropertyW I4 must fail 1627");
            CHECK(pSiPer(hsum) == 1627u, "2nd MsiSummaryInfoPersist must fail 1627");
            pt = 99; olen = 32;
            CHECK(pSiGetW(hsum, 2, &pt, NULL, NULL, out, &olen) == ERROR_SUCCESS && pt == 0 && olen == 32,
                  "after failed 2nd SetPropertyW, GetPropertyW still empty pt=%u olen=%lu", pt, (unsigned long)olen);
            pClose(hsum);
        }

        /* Fresh handle reads back persisted properties */
        DWORD hsum2 = 0;
        CHECK(pGetSi(hdb, NULL, 0, &hsum2) == ERROR_SUCCESS && hsum2, "fresh read hsum2");
        if (hsum2) {
            WCHAR out[32] = { 0 };
            DWORD olen = 32;
            UINT pt = 0;
            CHECK(pSiGetW(hsum2, 2, &pt, NULL, NULL, out, &olen) == ERROR_SUCCESS &&
                  pt == 30 && wcscmp(out, L"T_100") == 0,
                  "fresh hsum2 TITLE=%ls", out);
            pClose(hsum2);
        }

        /* Create Property table (without ProductCode or PID_REVNUMBER) for #78b check */
        DWORD hv = 0;
        if (pOpenView(hdb, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)", &hv) == 0) {
            pViewExec(hv, 0);
            pClose(hv);
        }
        if (pOpenView(hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'R15Minimal')", &hv) == 0) {
            pViewExec(hv, 0);
            pClose(hv);
        }
        CHECK(pCommit(hdb) == ERROR_SUCCESS, "MsiDatabaseCommit db_path");
        pClose(hdb);
    }

    /* Standalone path-opened summary info handle also seals after persist */
    DWORD hsum_path = 0;
    CHECK(pGetSi(0, db_path, 4, &hsum_path) == ERROR_SUCCESS && hsum_path, "path-opened SummaryInfo");
    if (hsum_path) {
        CHECK(pSiSetW(hsum_path, 2, 30, 0, NULL, L"PathTitle") == ERROR_SUCCESS, "path SetPropertyW");
        CHECK(pSiPer(hsum_path) == ERROR_SUCCESS, "path 1st Persist");
        CHECK(pSiSetW(hsum_path, 2, 30, 0, NULL, L"PathTitle2") == 1627u, "path 2nd SetPropertyW -> 1627");
        CHECK(pSiPer(hsum_path) == 1627u, "path 2nd Persist -> 1627");
        pClose(hsum_path);
    }

    /* ---- #78b: MsiOpenPackageExW/A validation (1620 when PID_REVNUMBER or PID_PAGECOUNT missing) ---- */
    DWORD hpkg = 0xDEADu;
    UINT r_op = pOpenPkgExW(db_path, 1u, &hpkg);
    CHECK(r_op == 1620u /* ERROR_INSTALL_PACKAGE_INVALID */ && hpkg == 0,
          "MsiOpenPackageExW missing PID_REVNUMBER -> got %u (want 1620), hpkg=%lu", r_op, (unsigned long)hpkg);
    hpkg = 0xDEADu;
    r_op = pOpenPkgExA(db_path_a, 1u, &hpkg);
    CHECK(r_op == 1620u && hpkg == 0, "MsiOpenPackageExA missing PID_REVNUMBER -> got %u", r_op);

    /* DB with PID_REVNUMBER but missing PID_PAGECOUNT -> 1620 */
    hdb = 0;
    if (pOpenDb(db_nopage, (LPCWSTR)(uintptr_t)3, &hdb) == ERROR_SUCCESS && hdb) {
        DWORD si = 0;
        if (pGetSi(hdb, NULL, 4, &si) == ERROR_SUCCESS && si) {
            pSiSetW(si, 9, 30, 0, NULL, L"{14401500-0000-4000-8000-000000000001}");
            pSiPer(si);
            pClose(si);
        }
        pCommit(hdb);
        pClose(hdb);
        hpkg = 0;
        CHECK(pOpenPkgW(db_nopage, &hpkg) == 1620u && hpkg == 0,
              "MsiOpenPackageW missing PID_PAGECOUNT -> want 1620");
    }

    /* DB with no SummaryInfo at all -> 1620 */
    hdb = 0;
    if (pOpenDb(db_nosi, (LPCWSTR)(uintptr_t)3, &hdb) == ERROR_SUCCESS && hdb) {
        pCommit(hdb);
        pClose(hdb);
        hpkg = 0;
        CHECK(pOpenPkgExW(db_nosi, 0u, &hpkg) == 1620u && hpkg == 0,
              "MsiOpenPackageExW no SummaryInfo -> want 1620");
    }

    /* Valid DB with both PID_REVNUMBER (9) + PID_PAGECOUNT (14) succeeds */
    hdb = 0;
    if (pOpenDb(db_valid, (LPCWSTR)(uintptr_t)3, &hdb) == ERROR_SUCCESS && hdb) {
        DWORD si = 0;
        if (pGetSi(hdb, NULL, 4, &si) == ERROR_SUCCESS && si) {
            pSiSetW(si, 9, 30, 0, NULL, L"{14401500-0000-4000-8000-000000000002}");
            pSiSetW(si, 14, 3, 200, NULL, NULL);
            pSiPer(si);
            pClose(si);
        }
        pCommit(hdb);
        pClose(hdb);
        hpkg = 0;
        CHECK(pOpenPkgExW(db_valid, 1u, &hpkg) == ERROR_SUCCESS && hpkg != 0,
              "MsiOpenPackageExW valid package with PID_REVNUMBER+PID_PAGECOUNT");
        if (hpkg) {
            WCHAR pv[32] = { 0 };
            DWORD pl = 32;
            CHECK(pSetPropW(hpkg, L"R15K", L"42") == ERROR_SUCCESS, "MsiSetPropertyW");
            CHECK(pGetPropW(hpkg, L"R15K", pv, &pl) == ERROR_SUCCESS && wcscmp(pv, L"42") == 0, "MsiGetPropertyW");
            CHECK(pEvalCondW(hpkg, L"R15K = \"42\"") == 1 && pEvalCondW(hpkg, L"R15K = \"99\"") == 0,
                  "MsiEvaluateConditionW");
            pClose(hpkg);
        }
    }

    /* Empty string in-memory package still succeeds; nonexistent file -> ERROR_FILE_NOT_FOUND */
    hpkg = 0;
    CHECK(pOpenPkgW(L"", &hpkg) == ERROR_SUCCESS && hpkg != 0, "MsiOpenPackageW empty string");
    if (hpkg) pClose(hpkg);
    WCHAR missing_msi[MAX_PATH];
    _snwprintf(missing_msi, MAX_PATH, L"%ls\\no_such_r15.msi", tmp_w);
    hpkg = 0;
    CHECK(pOpenPkgW(missing_msi, &hpkg) == ERROR_FILE_NOT_FOUND && hpkg == 0, "MsiOpenPackageW missing file");

    /* ---- #78c: MsiExtractPatchXMLDataW/A missing path error propagation ---- */
    DWORD xc = 0;
    CHECK(pExtXmlW(L"Z:\\no_such_1440\\x.msp", 0, NULL, &xc) == ERROR_PATH_NOT_FOUND,
          "MsiExtractPatchXMLDataW missing dir -> want 3");
    CHECK(pExtXmlA("Z:\\no_such_1440\\x.msp", 0, NULL, &xc) == ERROR_PATH_NOT_FOUND,
          "MsiExtractPatchXMLDataA missing dir -> want 3");

    WCHAR nofile_msp_w[MAX_PATH];
    char  nofile_msp_a[MAX_PATH];
    _snwprintf(nofile_msp_w, MAX_PATH, L"%ls\\no_such_r15.msp", tmp_w);
    snprintf(nofile_msp_a, sizeof(nofile_msp_a), "%s\\no_such_r15.msp", tmp_a);
    CHECK(pExtXmlW(nofile_msp_w, 0, NULL, &xc) == ERROR_FILE_NOT_FOUND,
          "MsiExtractPatchXMLDataW missing file -> want 2");
    CHECK(pExtXmlA(nofile_msp_a, 0, NULL, &xc) == ERROR_FILE_NOT_FOUND,
          "MsiExtractPatchXMLDataA missing file -> want 2");

    WCHAR bad_msp_w[MAX_PATH];
    char  bad_msp_a[MAX_PATH];
    _snwprintf(bad_msp_w, MAX_PATH, L"%ls\\bad_r15.msp", tmp_w);
    snprintf(bad_msp_a, sizeof(bad_msp_a), "%s\\bad_r15.msp", tmp_a);
    CHECK(write_bytes_w(bad_msp_w, "NOT_A_PATCH", 11), "write bad_r15.msp");
    CHECK(pExtXmlW(bad_msp_w, 0, NULL, &xc) == 1636u /* ERROR_PATCH_PACKAGE_INVALID */,
          "MsiExtractPatchXMLDataW invalid patch -> want 1636");
    CHECK(pExtXmlA(bad_msp_a, 0, NULL, &xc) == 1636u,
          "MsiExtractPatchXMLDataA invalid patch -> want 1636");
    CHECK(pExtXmlW(bad_msp_w, 1, NULL, &xc) == ERROR_INVALID_PARAMETER, "reserved != 0");
    CHECK(pExtXmlW(NULL, 0, NULL, &xc) == ERROR_INVALID_PARAMETER, "NULL path");
    CHECK(pExtXmlW(bad_msp_w, 0, NULL, NULL) == ERROR_INVALID_PARAMETER, "NULL xml_cch");

    DeleteFileW(bad_msp_w);
    DeleteFileW(db_path);
    DeleteFileW(db_valid);
    DeleteFileW(db_nopage);
    DeleteFileW(db_nosi);
    FreeLibrary(hm);
}

/* ============================================================================
 * #79: apphelp!SdbOpenDatabase corrupt .sdb validation
 * ============================================================================ */
static void test_apphelp_sdb_r15(const WCHAR *tmp_w)
{
    HMODULE ha = LoadLibraryA("apphelp.dll");
    CHECK(ha != NULL, "LoadLibrary(apphelp.dll)");
    if (!ha) return;

    typedef void *PDB_;
    typedef PDB_  (WINAPI *open_t)(LPCWSTR, DWORD);
    typedef void  (WINAPI *close_t)(PDB_);
    typedef DWORD (WINAPI *first_t)(PDB_, DWORD);
    typedef DWORD (WINAPI *rddw_t)(PDB_, DWORD, DWORD);

    open_t  pOpen  = (open_t)(void *)GetProcAddress(ha, "SdbOpenDatabase");
    close_t pClose = (close_t)(void *)GetProcAddress(ha, "SdbCloseDatabase");
    first_t pFirst = (first_t)(void *)GetProcAddress(ha, "SdbGetFirstChild");
    rddw_t  pRdDw  = (rddw_t)(void *)GetProcAddress(ha, "SdbReadDWORDTag");
    CHECK(pOpen && pClose && pFirst && pRdDw, "apphelp exports");
    if (!(pOpen && pClose && pFirst && pRdDw)) { FreeLibrary(ha); return; }

    static const uint8_t kValidSdb[50] = {
        3,0,0,0, 0,0,0,0, 's','d','b','f',
        0x01,0x70, 32,0,0,0,
          0x01,0x40, 0x78,0x56,0x34,0x12,
          0x01,0x30, 0x01,0x00,
          0x07,0x90, 16,0,0,0,
            0x11,0x22,0x33,0x44, 0x55,0x66,0x77,0x88,
            0x99,0xAA,0xBB,0xCC, 0xDD,0xEE,0xFF,0x01
    };

    WCHAR p[MAX_PATH];
    _snwprintf(p, MAX_PATH, L"%ls\\r15_sdb.sdb", tmp_w);

    /* 1. Valid v3.0 SDB opens and reads DWORD tag */
    CHECK(write_bytes_w(p, kValidSdb, sizeof(kValidSdb)), "write valid v3 sdb");
    PDB_ db = pOpen(p, 0);
    CHECK(db != NULL, "valid v3.0 SDB must open");
    if (db) {
        DWORD tdb = pFirst(db, 0);
        DWORD tch = pFirst(db, tdb);
        CHECK(tdb == 12u && pRdDw(db, tch, 0) == 0x12345678u, "read valid v3.0 SDB");
        pClose(db);
    }

    /* 2. Valid v2.1 SDB opens; header-only 12B v3.0 SDB opens */
    uint8_t buf[96];
    memcpy(buf, kValidSdb, sizeof(kValidSdb));
    buf[0] = 2; buf[4] = 1;
    write_bytes_w(p, buf, sizeof(kValidSdb));
    db = pOpen(p, 0);
    CHECK(db != NULL, "valid v2.1 SDB must open");
    if (db) pClose(db);

    write_bytes_w(p, kValidSdb, 12);
    db = pOpen(p, 0);
    CHECK(db != NULL, "empty 12-byte header-only v3.0 SDB must open");
    if (db) { CHECK(pFirst(db, 0) == 0, "empty SDB has 0 children"); pClose(db); }

    /* 3. Mutated child inside valid root list still opens (Win11 st=5000 parity) */
    memcpy(buf, kValidSdb, sizeof(kValidSdb));
    buf[29] = 0x7F;
    write_bytes_w(p, buf, sizeof(kValidSdb));
    db = pOpen(p, 0);
    CHECK(db != NULL, "SDB with valid root tag and mutated inner child must open");
    if (db) pClose(db);

    /* 4. Truncated root list extending past EOF (st=5002/5007/5008) -> rejected */
    static const DWORD kTruncLens[] = { 45, 42, 21, 14 };
    for (size_t i = 0; i < sizeof(kTruncLens) / sizeof(kTruncLens[0]); i++) {
        memcpy(buf, kValidSdb, sizeof(kValidSdb));
        if (kTruncLens[i] == 14) buf[13] ^= 0x01; /* st=5015: 2-byte truncated list tag */
        write_bytes_w(p, buf, kTruncLens[i]);
        db = pOpen(p, 0);
        CHECK(db == NULL, "truncated SDB len=%lu must be rejected", (unsigned long)kTruncLens[i]);
        if (db) pClose(db);
    }

    /* 5. Unsupported major versions (0, 1, 4, 0xFFFE like st=5010) -> rejected */
    static const uint32_t kBadMaj[] = { 0u, 1u, 4u, 0xFFFEu, 0xFFFFFFFFu };
    for (size_t i = 0; i < sizeof(kBadMaj) / sizeof(kBadMaj[0]); i++) {
        memcpy(buf, kValidSdb, sizeof(kValidSdb));
        memcpy(buf, &kBadMaj[i], 4);
        write_bytes_w(p, buf, sizeof(kValidSdb));
        db = pOpen(p, 0);
        CHECK(db == NULL, "bad SDB major=%lu must be rejected", (unsigned long)kBadMaj[i]);
        if (db) pClose(db);
    }

    /* 6. Trailing corrupt/unknown root tag after valid TAG_DATABASE (st=5013) -> rejected */
    memcpy(buf, kValidSdb, sizeof(kValidSdb));
    buf[50] = 0xEA; buf[51] = 0xFA; /* invalid tag type 0xF000 */
    buf[52] = 0x00; buf[53] = 0x00;
    write_bytes_w(p, buf, 54);
    db = pOpen(p, 0);
    CHECK(db == NULL, "SDB with invalid trailing root tag type must be rejected");
    if (db) pClose(db);

    /* 7. Trailing truncated WORD root tag (2 bytes left for 4-byte WORD tag, st=5010 tail) -> rejected */
    memcpy(buf, kValidSdb, sizeof(kValidSdb));
    buf[50] = 0x08; buf[51] = 0x33; /* TAG_TYPE_WORD needs 2+2=4 bytes */
    write_bytes_w(p, buf, 52);
    db = pOpen(p, 0);
    CHECK(db == NULL, "SDB with truncated trailing root tag must be rejected");
    if (db) pClose(db);

    DeleteFileW(p);
    FreeLibrary(ha);
}

/* ============================================================================
 * #80: imagehlp!MapAndLoad corrupt PE validation
 * ============================================================================ */
typedef struct {
    char  *ModuleName;
    HANDLE hFile;
    BYTE  *MappedAddress;
    void  *FileHeader;
    void  *LastRvaSection;
    ULONG  NumberOfSections;
    void  *Sections;
    ULONG  Characteristics;
    BOOLEAN fSystemImage;
    BOOLEAN fDOSImage;
    BOOLEAN fReadOnly;
    UCHAR  Version;
    LIST_ENTRY Links;
    ULONG  SizeOfImage;
} R15_LOADED_IMAGE;

static void test_imagehlp_pe_r15(const char *tmp_a)
{
    HMODULE hi = LoadLibraryA("imagehlp.dll");
    CHECK(hi != NULL, "LoadLibrary(imagehlp.dll)");
    if (!hi) return;

    typedef BOOL  (WINAPI *map_t)(const char *, const char *, R15_LOADED_IMAGE *, BOOL, BOOL);
    typedef BOOL  (WINAPI *unmap_t)(R15_LOADED_IMAGE *);
    typedef void *(WINAPI *cksum_t)(void *, DWORD, DWORD *, DWORD *);

    map_t   pMap   = (map_t)(void *)GetProcAddress(hi, "MapAndLoad");
    unmap_t pUnmap = (unmap_t)(void *)GetProcAddress(hi, "UnMapAndLoad");
    cksum_t pCk    = (cksum_t)(void *)GetProcAddress(hi, "CheckSumMappedFile");
    CHECK(pMap && pUnmap && pCk, "imagehlp exports");
    if (!(pMap && pUnmap && pCk)) { FreeLibrary(hi); return; }

    static const uint8_t kPe[512] = {
        'M','Z', 0x90,0x00, 0x03,0x00, 0,0, 0x04,0, 0,0, 0xFF,0xFF, 0,0,
        0xB8,0, 0,0, 0,0, 0,0, 0x40,0, 0,0, 0,0, 0,0,
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
        0x80,0x00,0x00,0x00,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        'P','E',0,0,
        0x4C,0x01, 0x01,0x00, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0xE0,0x00, 0x02,0x01,
        0x0B,0x01, 14, 0,
        0x00,0x02,0,0, 0,0,0,0, 0,0,0,0,
        0x00,0x10,0,0, 0x00,0x10,0,0, 0x00,0x20,0,0,
        0x00,0x00,0x40,0x00, 0x00,0x10,0,0, 0x00,0x02,0,0,
        6,0, 0,0, 0,0, 0,0, 6,0, 0,0, 0,0, 0,0,
        0x00,0x20,0,0, 0x00,0x02,0,0, 0,0,0,0, 3,0, 0,0,
        0,0,0x10,0, 0,0x10,0,0, 0,0,0x10,0, 0,0x10,0,0,
        0,0,0,0, 16,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        '.','t','e','x','t',0,0,0,
        0x00,0x01,0,0, 0x00,0x10,0,0, 0x00,0x00,0,0, 0x00,0x02,0,0,
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0x20,0x00,0x00,0x60
    };

    char pa[MAX_PATH + 32];
    snprintf(pa, sizeof(pa), "%s\\r15_pe.exe", tmp_a);
    R15_LOADED_IMAGE li;

    /* 1. Valid PE32 maps cleanly with fDOSImage == FALSE */
    CHECK(write_bytes_a(pa, kPe, sizeof(kPe)), "write valid PE");
    memset(&li, 0, sizeof(li));
    CHECK(pMap(pa, NULL, &li, FALSE, TRUE) && !li.fDOSImage && li.FileHeader != NULL && li.NumberOfSections == 1,
          "valid PE32 must map");
    if (li.MappedAddress) CHECK(pUnmap(&li), "UnMapAndLoad valid PE");

    /* 2. OOB e_lfanew (st=5018: 77 bytes, e_lfanew=0x05bac7f3) -> FALSE + ERROR_BAD_FORMAT */
    uint8_t buf[512];
    memcpy(buf, kPe, sizeof(kPe));
    uint32_t bad_lfa = 0x05BAC7F3u;
    memcpy(buf + 60, &bad_lfa, 4);
    write_bytes_a(pa, buf, 77);
    memset(&li, 0, sizeof(li));
    SetLastError(0);
    CHECK(!pMap(pa, NULL, &li, FALSE, TRUE) && GetLastError() == ERROR_BAD_FORMAT,
          "OOB e_lfanew (st=5018) must fail ERROR_BAD_FORMAT");
    if (li.MappedAddress) pUnmap(&li);

    /* 3. Truncated before e_lfanew (st=5020: 114 bytes, e_lfanew=0x80) -> FALSE + ERROR_BAD_FORMAT */
    write_bytes_a(pa, kPe, 114);
    memset(&li, 0, sizeof(li));
    SetLastError(0);
    CHECK(!pMap(pa, NULL, &li, FALSE, TRUE) && GetLastError() == ERROR_BAD_FORMAT,
          "truncated before e_lfanew (st=5020) must fail ERROR_BAD_FORMAT");
    if (li.MappedAddress) pUnmap(&li);

    /* 4. Truncated inside OptionalHeader (st=5030: 235 bytes, valid PE sig, opt_end=376 > 235) -> FALSE */
    write_bytes_a(pa, kPe, 235);
    DWORD hs = 0, cs = 0;
    CHECK(pCk((void *)kPe, 235, &hs, &cs) != NULL, "CheckSumMappedFile still sees NT hdr at 235B");
    memset(&li, 0, sizeof(li));
    SetLastError(0);
    CHECK(!pMap(pa, NULL, &li, FALSE, TRUE) && GetLastError() == ERROR_BAD_FORMAT,
          "truncated PE OptionalHeader (st=5030) must fail ERROR_BAD_FORMAT");
    if (li.MappedAddress) pUnmap(&li);

    /* 5. Corrupt optional header magic with PE\0\0 -> FALSE */
    memcpy(buf, kPe, sizeof(kPe));
    buf[0x98] = 0x99; buf[0x99] = 0x99;
    write_bytes_a(pa, buf, sizeof(buf));
    memset(&li, 0, sizeof(li));
    CHECK(!pMap(pa, NULL, &li, FALSE, TRUE), "bad optional header magic must fail");
    if (li.MappedAddress) pUnmap(&li);

    /* 6. Non-NE/LE/PE signature at in-bounds e_lfanew -> FALSE */
    memcpy(buf, kPe, 128);
    uint32_t lfa40 = 0x40u;
    memcpy(buf + 60, &lfa40, 4);
    buf[0x40] = 'X'; buf[0x41] = 'X'; buf[0x42] = 0; buf[0x43] = 0;
    write_bytes_a(pa, buf, 128);
    memset(&li, 0, sizeof(li));
    CHECK(!pMap(pa, NULL, &li, FALSE, TRUE), "unknown sig at e_lfanew must fail");
    if (li.MappedAddress) pUnmap(&li);

    /* 7. Pure DOS MZ (e_lfanew == 0) and 16-bit NE image map as fDOSImage == TRUE */
    memset(buf, 0, 128);
    buf[0] = 'M'; buf[1] = 'Z';
    write_bytes_a(pa, buf, 64);
    memset(&li, 0, sizeof(li));
    CHECK(pMap(pa, NULL, &li, FALSE, TRUE) && li.fDOSImage == TRUE, "pure DOS MZ maps as fDOSImage");
    if (li.MappedAddress) CHECK(pUnmap(&li), "UnMapAndLoad pure DOS");

    memcpy(buf + 60, &lfa40, 4);
    buf[0x40] = 'N'; buf[0x41] = 'E';
    write_bytes_a(pa, buf, 128);
    memset(&li, 0, sizeof(li));
    CHECK(pMap(pa, NULL, &li, FALSE, TRUE) && li.fDOSImage == TRUE, "16-bit NE maps as fDOSImage");
    if (li.MappedAddress) CHECK(pUnmap(&li), "UnMapAndLoad NE");

    DeleteFileA(pa);
    FreeLibrary(hi);
}

int main(void)
{
    WCHAR base_w[MAX_PATH], tmp_w[MAX_PATH];
    char  base_a[MAX_PATH], tmp_a[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    GetTempPathW(MAX_PATH, base_w);
    GetTempPathA(MAX_PATH, base_a);
    _snwprintf(tmp_w, MAX_PATH, L"%lstt_fuzz_r15_%lu", base_w, (unsigned long)pid);
    snprintf(tmp_a, sizeof(tmp_a), "%stt_fuzz_r15_%lu", base_a, (unsigned long)pid);
    CreateDirectoryW(tmp_w, NULL);

    test_msi_r15(tmp_w, tmp_a);
    test_apphelp_sdb_r15(tmp_w);
    test_imagehlp_pe_r15(tmp_a);

    RemoveDirectoryW(tmp_w);
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_R15_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_R15_1440 OK\n");
    return 0;
}
