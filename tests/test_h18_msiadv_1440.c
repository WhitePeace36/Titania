/*
 * test_h18_msiadv_1440.c — Bug Hunt 18 Slice 5 H18E-12 regression tests:
 * Removal of artificial limits across:
 *   1. src/msi_api.cpp           (MAX_SUMINFO_STR 64 MiB, 32768 path cap)
 *   2. src/msi_db.cpp            (MAX_TABLE_ROWS 1M, MAX_EXPR_DEPTH 64, MAX_EXPR_NODES 4096)
 *   3. src/msi_ext.cpp           (MAX_IDT_BYTES 64 MiB for .idt and .ibd streams)
 *   4. src/msisip.cpp            (MAX_SIG_STREAM_BYTES 64 MiB)
 *   5. src/advapi32_etw_elf_reg.cpp (MAX_ETL_FILE_BYTES 64 MiB streaming, MAX_STR_CHARS 32768,
 *                                    MAX_TRACE_CURSORS 256, MAX_IDLE_TASKS 256, 1 MiB SD cap)
 *   6. src/advapi32_ext.cpp      (kMaxPageBytes 64 MiB, kMaxTrustedDomains 4096,
 *                                 LsaLookupNames/Sids 4096 cap, SaferSetLevelInformation 64 KiB cap,
 *                                 string 256/512/1024/32768 caps)
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef DWORD MSIHANDLE_;

/* ------------------------------------------------------------------ 1. msi_api.cpp */
static void test_msi_api_suminfo(HMODULE hMsi, const WCHAR *tmpDir)
{
    typedef UINT (WINAPI *MsiOpenDbW_t)(LPCWSTR, LPCWSTR, MSIHANDLE_ *);
    typedef UINT (WINAPI *MsiGetSumW_t)(MSIHANDLE_, LPCWSTR, UINT, MSIHANDLE_ *);
    typedef UINT (WINAPI *MsiSumSetA_t)(MSIHANDLE_, UINT, UINT, INT, FILETIME *, LPCSTR);
    typedef UINT (WINAPI *MsiSumGetA_t)(MSIHANDLE_, UINT, UINT *, INT *, FILETIME *, LPSTR, DWORD *);
    typedef UINT (WINAPI *MsiSumSetW_t)(MSIHANDLE_, UINT, UINT, INT, FILETIME *, LPCWSTR);
    typedef UINT (WINAPI *MsiSumGetW_t)(MSIHANDLE_, UINT, UINT *, INT *, FILETIME *, LPWSTR, DWORD *);
    typedef UINT (WINAPI *MsiClose_t)(MSIHANDLE_);

    MsiOpenDbW_t pOpenDb = (MsiOpenDbW_t)GetProcAddress(hMsi, "MsiOpenDatabaseW");
    MsiGetSumW_t pGetSum = (MsiGetSumW_t)GetProcAddress(hMsi, "MsiGetSummaryInformationW");
    MsiSumSetA_t pSetA   = (MsiSumSetA_t)GetProcAddress(hMsi, "MsiSummaryInfoSetPropertyA");
    MsiSumGetA_t pGetA   = (MsiSumGetA_t)GetProcAddress(hMsi, "MsiSummaryInfoGetPropertyA");
    MsiSumSetW_t pSetW   = (MsiSumSetW_t)GetProcAddress(hMsi, "MsiSummaryInfoSetPropertyW");
    MsiSumGetW_t pGetW   = (MsiSumGetW_t)GetProcAddress(hMsi, "MsiSummaryInfoGetPropertyW");
    MsiClose_t   pClose  = (MsiClose_t)GetProcAddress(hMsi, "MsiCloseHandle");
    CHECK(pOpenDb && pGetSum && pSetA && pGetA && pSetW && pGetW && pClose, "msi_api exports");
    if (!pOpenDb || !pGetSum || !pSetA || !pGetA || !pSetW || !pGetW || !pClose) return;

    WCHAR dbPath[MAX_PATH];
    swprintf(dbPath, MAX_PATH, L"%sh18_sum_%lu.msi", tmpDir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbPath);

    MSIHANDLE_ hDb = 0, hSi = 0;
    CHECK(pOpenDb(dbPath, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &hDb) == ERROR_SUCCESS, "open db");
    CHECK(pGetSum(hDb, NULL, 10, &hSi) == ERROR_SUCCESS, "get suminfo");

    /* >64 MiB ASCII SummaryInfo string (previously capped at MAX_SUMINFO_STR = 64 MiB) */
    const size_t bigLen = (64u << 20) + 4096u;
    char *bigA = (char *)VirtualAlloc(NULL, bigLen + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(bigA != NULL, "alloc 64MiB+4K");
    if (bigA) {
        memset(bigA, 'S', bigLen);
        bigA[bigLen] = '\0';
        UINT r = pSetA(hSi, 2 /* PID_TITLE */, 30 /* VT_LPSTR */, 0, NULL, bigA);
        CHECK(r == ERROR_SUCCESS, "MsiSummaryInfoSetPropertyA >64MiB got %u", r);
        UINT dt = 0;
        DWORD qlen = 0;
        r = pGetA(hSi, 2, &dt, NULL, NULL, NULL, &qlen);
        CHECK(r == ERROR_SUCCESS && dt == 30 && qlen == (DWORD)bigLen,
              "MsiSummaryInfoGetPropertyA query r=%u dt=%u len=%lu", r, dt, (unsigned long)qlen);
        VirtualFree(bigA, 0, MEM_RELEASE);
    }

    /* Reset property to small string to free RAM before next check */
    CHECK(pSetA(hSi, 2, 30, 0, NULL, "ok") == ERROR_SUCCESS, "reset title");

    /* >32768 WCHAR string on W path (and >64M WCHARs on x64) */
#ifdef _WIN64
    const size_t wLen = (64u << 20) + 1024u;
#else
    const size_t wLen = 40000u;
#endif
    WCHAR *bigW = (WCHAR *)VirtualAlloc(NULL, (wLen + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(bigW != NULL, "alloc bigW");
    if (bigW) {
        uint64_t pat = 0x0057005700570057ULL;
        uint64_t *wp = (uint64_t *)bigW;
        for (size_t i = 0; i < wLen / 4; i++) wp[i] = pat;
        for (size_t i = (wLen / 4) * 4; i < wLen; i++) bigW[i] = L'W';
        bigW[wLen] = 0;
        UINT r = pSetW(hSi, 3 /* PID_SUBJECT */, 30 /* VT_LPSTR */, 0, NULL, bigW);
        CHECK(r == ERROR_SUCCESS, "MsiSummaryInfoSetPropertyW len=%zu got %u", wLen, r);
        UINT dt = 0;
        DWORD qlen = 0;
        r = pGetW(hSi, 3, &dt, NULL, NULL, NULL, &qlen);
        CHECK(r == ERROR_SUCCESS && dt == 30 && qlen == (DWORD)wLen,
              "MsiSummaryInfoGetPropertyW query r=%u len=%lu", r, (unsigned long)qlen);
        VirtualFree(bigW, 0, MEM_RELEASE);
    }

    pClose(hSi);
    pClose(hDb);
    DeleteFileW(dbPath);
}

/* ------------------------------------------------------------------ 2. msi_db.cpp */
static void test_msi_db_caps(HMODULE hMsi, HMODULE hOle, const WCHAR *tmpDir)
{
    typedef UINT (WINAPI *MsiOpenDbW_t)(LPCWSTR, LPCWSTR, MSIHANDLE_ *);
    typedef UINT (WINAPI *MsiOpenViewW_t)(MSIHANDLE_, LPCWSTR, MSIHANDLE_ *);
    typedef UINT (WINAPI *MsiViewExec_t)(MSIHANDLE_, MSIHANDLE_);
    typedef UINT (WINAPI *MsiViewFetch_t)(MSIHANDLE_, MSIHANDLE_ *);
    typedef int  (WINAPI *MsiRecGetInt_t)(MSIHANDLE_, UINT);
    typedef UINT (WINAPI *MsiDbCommit_t)(MSIHANDLE_);
    typedef UINT (WINAPI *MsiClose_t)(MSIHANDLE_);
    typedef HRESULT (WINAPI *StgOpen_t)(const WCHAR *, IStorage *, DWORD, void *, DWORD, IStorage **);
    typedef void    (WINAPI *CoFree_t)(void *);

    MsiOpenDbW_t  pOpenDb  = (MsiOpenDbW_t)GetProcAddress(hMsi, "MsiOpenDatabaseW");
    MsiOpenViewW_t pOpenV  = (MsiOpenViewW_t)GetProcAddress(hMsi, "MsiDatabaseOpenViewW");
    MsiViewExec_t pExec    = (MsiViewExec_t)GetProcAddress(hMsi, "MsiViewExecute");
    MsiViewFetch_t pFetch  = (MsiViewFetch_t)GetProcAddress(hMsi, "MsiViewFetch");
    MsiRecGetInt_t pGetInt = (MsiRecGetInt_t)GetProcAddress(hMsi, "MsiRecordGetInteger");
    MsiDbCommit_t pCommit  = (MsiDbCommit_t)GetProcAddress(hMsi, "MsiDatabaseCommit");
    MsiClose_t    pClose   = (MsiClose_t)GetProcAddress(hMsi, "MsiCloseHandle");
    StgOpen_t     pStgOpen = (StgOpen_t)GetProcAddress(hOle, "StgOpenStorage");
    CoFree_t      pCoFree  = (CoFree_t)GetProcAddress(hOle, "CoTaskMemFree");
    CHECK(pOpenDb && pOpenV && pExec && pFetch && pGetInt && pCommit && pClose && pStgOpen && pCoFree, "msi_db exports");
    if (!pOpenDb || !pOpenV || !pExec || !pFetch || !pGetInt || !pCommit || !pClose || !pStgOpen || !pCoFree) return;

    WCHAR dbPath[MAX_PATH];
    swprintf(dbPath, MAX_PATH, L"%sh18_db_%lu.msi", tmpDir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbPath);

    /* Create a 1-column LONG table `BigT` with 1 seed row so MSI writes schema + stream name */
    MSIHANDLE_ hDb = 0, hV = 0;
    CHECK(pOpenDb(dbPath, (LPCWSTR)(uintptr_t)3 /* CREATE */, &hDb) == ERROR_SUCCESS, "create db");
    CHECK(pOpenV(hDb, L"CREATE TABLE `BigT` (`K` LONG NOT NULL PRIMARY KEY `K`)", &hV) == ERROR_SUCCESS, "create BigT");
    CHECK(pExec(hV, 0) == ERROR_SUCCESS, "exec create BigT");
    pClose(hV);
    CHECK(pOpenV(hDb, L"INSERT INTO `BigT` (`K`) VALUES (1)", &hV) == ERROR_SUCCESS, "insert seed");
    CHECK(pExec(hV, 0) == ERROR_SUCCESS, "exec insert seed");
    pClose(hV);

    /* Deep SQL WHERE nesting (> MAX_EXPR_DEPTH = 64) */
    {
        const int depth = 90;
        WCHAR sql[512];
        size_t pos = 0;
        const WCHAR *pre = L"SELECT `K` FROM `BigT` WHERE ";
        wcscpy(sql, pre);
        pos = wcslen(pre);
        for (int i = 0; i < depth; i++) sql[pos++] = L'(';
        wcscpy(sql + pos, L"`K` = 1");
        pos += 7;
        for (int i = 0; i < depth; i++) sql[pos++] = L')';
        sql[pos] = 0;
        MSIHANDLE_ hv2 = 0, hrec = 0;
        UINT r = pOpenV(hDb, sql, &hv2);
        CHECK(r == ERROR_SUCCESS, "deep WHERE (depth=%d) open r=%u", depth, r);
        if (r == ERROR_SUCCESS) {
            CHECK(pExec(hv2, 0) == ERROR_SUCCESS, "deep WHERE exec");
            CHECK(pFetch(hv2, &hrec) == ERROR_SUCCESS && pGetInt(hrec, 1) == 1, "deep WHERE fetch");
            if (hrec) pClose(hrec);
            pClose(hv2);
        }
    }

    /* Extreme SQL WHERE nesting (20000 parens) must fail cleanly via tt_stack_ends(16384), no stack overflow */
    {
        const size_t xdepth = 20000;
        WCHAR *xsql = (WCHAR *)malloc((xdepth * 2 + 64) * sizeof(WCHAR));
        CHECK(xsql != NULL, "alloc extreme SQL");
        if (xsql) {
            const WCHAR *pre = L"SELECT `K` FROM `BigT` WHERE ";
            wcscpy(xsql, pre);
            size_t pos = wcslen(pre);
            for (size_t i = 0; i < xdepth; i++) xsql[pos++] = L'(';
            wcscpy(xsql + pos, L"`K` = 1");
            pos += 7;
            for (size_t i = 0; i < xdepth; i++) xsql[pos++] = L')';
            xsql[pos] = 0;
            MSIHANDLE_ hvx = 0;
            UINT r = pOpenV(hDb, xsql, &hvx);
            CHECK(r == 1615 /* ERROR_BAD_QUERY_SYNTAX */, "extreme WHERE (depth=%zu) expected 1615 got %u", xdepth, r);
            if (hvx) pClose(hvx);
            free(xsql);
        }
    }

    /* Large SQL WHERE node count (> MAX_EXPR_NODES = 4096; 2200 OR terms -> ~8800 nodes) */
    {
        const int terms = 2200;
        size_t cap = (size_t)terms * 16 + 64;
        WCHAR *sql = (WCHAR *)malloc(cap * sizeof(WCHAR));
        CHECK(sql != NULL, "alloc large SQL");
        if (sql) {
            size_t pos = 0;
            pos += (size_t)swprintf(sql + pos, cap - pos, L"SELECT `K` FROM `BigT` WHERE `K` = 1");
            for (int i = 1; i < terms; i++)
                pos += (size_t)swprintf(sql + pos, cap - pos, L" OR `K` = 1");
            MSIHANDLE_ hv2 = 0, hrec = 0;
            UINT r = pOpenV(hDb, sql, &hv2);
            CHECK(r == ERROR_SUCCESS, "large WHERE (terms=%d) open r=%u", terms, r);
            if (r == ERROR_SUCCESS) {
                CHECK(pExec(hv2, 0) == ERROR_SUCCESS, "large WHERE exec");
                CHECK(pFetch(hv2, &hrec) == ERROR_SUCCESS && pGetInt(hrec, 1) == 1, "large WHERE fetch");
                if (hrec) pClose(hrec);
                pClose(hv2);
            }
            free(sql);
        }
    }

    CHECK(pCommit(hDb) == ERROR_SUCCESS, "commit BigT seed");
    pClose(hDb);

    /* Expand BigT stream to 1,048,577 rows (> MAX_TABLE_ROWS = 1u<<20) via CFB IStorage */
    IStorage *stg = NULL;
    HRESULT hr = pStgOpen(dbPath, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgOpenStorage hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && stg) {
        IEnumSTATSTG *en = NULL;
        WCHAR bigStreamName[64] = {0};
        hr = IStorage_EnumElements(stg, 0, NULL, 0, &en);
        CHECK(SUCCEEDED(hr) && en != NULL, "EnumElements");
        if (SUCCEEDED(hr) && en) {
            STATSTG ss;
            while (IEnumSTATSTG_Next(en, 1, &ss, NULL) == S_OK) {
                if (ss.type == STGTY_STREAM && ss.cbSize.QuadPart == 4 &&
                    ss.pwcsName && ss.pwcsName[0] == 0x4840) {
                    wcsncpy(bigStreamName, ss.pwcsName, 63);
                    bigStreamName[63] = 0;
                }
                if (ss.pwcsName) pCoFree(ss.pwcsName);
            }
            IEnumSTATSTG_Release(en);
        }
        CHECK(bigStreamName[0] != 0, "found BigT stream");
        if (bigStreamName[0] != 0) {
            IStream *stm = NULL;
            hr = IStorage_CreateStream(stg, bigStreamName,
                                       STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            CHECK(SUCCEEDED(hr) && stm != NULL, "recreate BigT stream hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && stm) {
                const uint32_t nrows = (1u << 20) + 1u; /* 1,048,577 */
                uint32_t chunk[16384];
                uint32_t written = 0;
                while (written < nrows) {
                    uint32_t cnt = nrows - written;
                    if (cnt > 16384u) cnt = 16384u;
                    for (uint32_t i = 0; i < cnt; i++)
                        chunk[i] = 0x80000000u + (written + i + 1u); /* MSI LONG bias */
                    ULONG cbw = 0;
                    hr = IStream_Write(stm, chunk, cnt * 4u, &cbw);
                    if (FAILED(hr) || cbw != cnt * 4u) break;
                    written += cnt;
                }
                CHECK(written == nrows, "wrote %u/%u rows", written, nrows);
                IStream_Release(stm);
            }
            IStorage_Commit(stg, STGC_DEFAULT);
        }
        IStorage_Release(stg);
    }

    /* Reopen MSI and query row #1,048,577 */
    hDb = 0; hV = 0;
    CHECK(pOpenDb(dbPath, (LPCWSTR)(uintptr_t)0 /* READONLY */, &hDb) == ERROR_SUCCESS, "reopen BigT db");
    if (hDb) {
        UINT r = pOpenV(hDb, L"SELECT `K` FROM `BigT` WHERE `K` = 1048577", &hV);
        CHECK(r == ERROR_SUCCESS, "open view on >1M-row BigT r=%u", r);
        if (r == ERROR_SUCCESS) {
            r = pExec(hV, 0);
            CHECK(r == ERROR_SUCCESS, "exec view on >1M-row BigT r=%u", r);
            MSIHANDLE_ hrec = 0;
            r = pFetch(hV, &hrec);
            CHECK(r == ERROR_SUCCESS && pGetInt(hrec, 1) == 1048577,
                  "fetch row 1048577 r=%u val=%d", r, hrec ? pGetInt(hrec, 1) : -1);
            if (hrec) pClose(hrec);
            pClose(hV);
        }
        pClose(hDb);
    }
    DeleteFileW(dbPath);
}

/* ------------------------------------------------------------------ 3. msi_ext.cpp */
static void test_msi_ext_idt(HMODULE hMsi, const WCHAR *tmpDir)
{
    typedef UINT (WINAPI *MsiOpenDbW_t)(LPCWSTR, LPCWSTR, MSIHANDLE_ *);
    typedef UINT (WINAPI *MsiDbImportW_t)(MSIHANDLE_, LPCWSTR, LPCWSTR);
    typedef UINT (WINAPI *MsiOpenViewW_t)(MSIHANDLE_, LPCWSTR, MSIHANDLE_ *);
    typedef UINT (WINAPI *MsiViewExec_t)(MSIHANDLE_, MSIHANDLE_);
    typedef UINT (WINAPI *MsiViewFetch_t)(MSIHANDLE_, MSIHANDLE_ *);
    typedef UINT (WINAPI *MsiRecDataSz_t)(MSIHANDLE_, UINT);
    typedef UINT (WINAPI *MsiClose_t)(MSIHANDLE_);

    MsiOpenDbW_t  pOpenDb  = (MsiOpenDbW_t)GetProcAddress(hMsi, "MsiOpenDatabaseW");
    MsiDbImportW_t pImport = (MsiDbImportW_t)GetProcAddress(hMsi, "MsiDatabaseImportW");
    MsiOpenViewW_t pOpenV  = (MsiOpenViewW_t)GetProcAddress(hMsi, "MsiDatabaseOpenViewW");
    MsiViewExec_t pExec    = (MsiViewExec_t)GetProcAddress(hMsi, "MsiViewExecute");
    MsiViewFetch_t pFetch  = (MsiViewFetch_t)GetProcAddress(hMsi, "MsiViewFetch");
    MsiRecDataSz_t pDataSz = (MsiRecDataSz_t)GetProcAddress(hMsi, "MsiRecordDataSize");
    MsiClose_t    pClose   = (MsiClose_t)GetProcAddress(hMsi, "MsiCloseHandle");
    CHECK(pOpenDb && pImport && pOpenV && pExec && pFetch && pDataSz && pClose, "msi_ext exports");
    if (!pOpenDb || !pImport || !pOpenV || !pExec || !pFetch || !pDataSz || !pClose) return;

    WCHAR idtDir[MAX_PATH], dbPath[MAX_PATH], idtPath[MAX_PATH], binIdtPath[MAX_PATH], binSubDir[MAX_PATH], ibdPath[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    swprintf(idtDir, MAX_PATH, L"%sh18_idt_%lu", tmpDir, (unsigned long)pid);
    CreateDirectoryW(idtDir, NULL);
    swprintf(dbPath, MAX_PATH, L"%s\\test.msi", idtDir);
    swprintf(idtPath, MAX_PATH, L"%s\\BigText.idt", idtDir);
    swprintf(binIdtPath, MAX_PATH, L"%s\\BigBin.idt", idtDir);
    swprintf(binSubDir, MAX_PATH, L"%s\\BigBin", idtDir);
    CreateDirectoryW(binSubDir, NULL);
    swprintf(ibdPath, MAX_PATH, L"%s\\blob.ibd", binSubDir);

    /* (a) >64 MiB .idt text file (65 rows of 1 MiB strings) */
    {
        HANDLE hf = CreateFileW(idtPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create BigText.idt");
        if (hf != INVALID_HANDLE_VALUE) {
            const char *hdr = "Key\tVal\r\ns72\ts0\r\nBigText\tKey\r\n";
            DWORD wr = 0;
            WriteFile(hf, hdr, (DWORD)strlen(hdr), &wr, NULL);
            const size_t chunkSz = 1u << 20;
            char *rowBuf = (char *)malloc(chunkSz + 32);
            if (rowBuf) {
                for (int i = 0; i < 65; i++) {
                    int n = sprintf(rowBuf, "K%04d\t", i);
                    memset(rowBuf + n, 'A' + (i % 26), chunkSz);
                    rowBuf[n + chunkSz] = '\r';
                    rowBuf[n + chunkSz + 1] = '\n';
                    WriteFile(hf, rowBuf, (DWORD)(n + chunkSz + 2), &wr, NULL);
                }
                free(rowBuf);
            }
            CloseHandle(hf);
        }

        MSIHANDLE_ hDb = 0;
        CHECK(pOpenDb(dbPath, (LPCWSTR)(uintptr_t)3 /* CREATE */, &hDb) == ERROR_SUCCESS, "open idt db");
        if (hDb) {
            UINT r = pImport(hDb, idtDir, L"BigText.idt");
            CHECK(r == ERROR_SUCCESS, "MsiDatabaseImportW >64MiB .idt r=%u", r);
            if (r == ERROR_SUCCESS) {
                MSIHANDLE_ hv = 0, hr = 0;
                CHECK(pOpenV(hDb, L"SELECT `Val` FROM `BigText` WHERE `Key` = 'K0064'", &hv) == ERROR_SUCCESS, "open BigText view");
                CHECK(pExec(hv, 0) == ERROR_SUCCESS, "exec BigText view");
                CHECK(pFetch(hv, &hr) == ERROR_SUCCESS && pDataSz(hr, 1) == (1u << 20), "fetch BigText K0064");
                if (hr) pClose(hr);
                if (hv) pClose(hv);
            }
            pClose(hDb);
        }
        DeleteFileW(dbPath);
        DeleteFileW(idtPath);
    }

    /* (b) >64 MiB binary .ibd stream referenced by IDT */
    {
        const size_t ibdSz = (64u << 20) + 4096u;
        HANDLE hf = CreateFileW(ibdPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create blob.ibd");
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER li;
            li.QuadPart = (LONGLONG)ibdSz;
            SetFilePointerEx(hf, li, NULL, FILE_BEGIN);
            SetEndOfFile(hf);
            CloseHandle(hf);
        }
        hf = CreateFileW(binIdtPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const char *txt = "Name\tData\r\ns72\tv0\r\nBigBin\tName\r\nItem1\tblob.ibd\r\n";
            DWORD wr = 0;
            WriteFile(hf, txt, (DWORD)strlen(txt), &wr, NULL);
            CloseHandle(hf);
        }

        MSIHANDLE_ hDb = 0;
        CHECK(pOpenDb(dbPath, (LPCWSTR)(uintptr_t)3 /* CREATE */, &hDb) == ERROR_SUCCESS, "open bin idt db");
        if (hDb) {
            UINT r = pImport(hDb, idtDir, L"BigBin.idt");
            CHECK(r == ERROR_SUCCESS, "MsiDatabaseImportW >64MiB .ibd r=%u", r);
            if (r == ERROR_SUCCESS) {
                MSIHANDLE_ hv = 0, hr = 0;
                CHECK(pOpenV(hDb, L"SELECT `Data` FROM `BigBin` WHERE `Name` = 'Item1'", &hv) == ERROR_SUCCESS, "open BigBin view");
                CHECK(pExec(hv, 0) == ERROR_SUCCESS, "exec BigBin view");
                CHECK(pFetch(hv, &hr) == ERROR_SUCCESS && pDataSz(hr, 1) == (UINT)ibdSz,
                      "fetch BigBin Item1 sz=%u", hr ? pDataSz(hr, 1) : 0u);
                if (hr) pClose(hr);
                if (hv) pClose(hv);
            }
            pClose(hDb);
        }
        DeleteFileW(dbPath);
        DeleteFileW(binIdtPath);
        DeleteFileW(ibdPath);
        RemoveDirectoryW(binSubDir);
        RemoveDirectoryW(idtDir);
    }
}

/* ------------------------------------------------------------------ 4. msisip.cpp */
typedef struct {
    DWORD cbSize;
    GUID *pgSubjectType;
    HANDLE hFile;
    const WCHAR *pwsFileName;
    const WCHAR *pwsDisplayName;
    DWORD dwReserved1;
    DWORD dwIntVersion;
    HANDLE hProv;
    DWORD DigestAlgorithm_cb;
    void *DigestAlgorithm_p;
    DWORD dwFlags;
    DWORD dwEncodingType;
    DWORD dwReserved2;
    DWORD fdwCAPISettings;
    DWORD fdwSecuritySettings;
    DWORD dwIndex;
    DWORD dwUnionChoice;
    void *psUnion;
    void *pClientData;
} TT_SIP_SUBJECTINFO;

static void test_msisip_cap(HMODULE hOle, const WCHAR *tmpDir)
{
    HMODULE hSip = LoadLibraryA("msisip.dll");
    CHECK(hSip != NULL, "LoadLibrary msisip.dll");
    if (!hSip) return;

    typedef struct { USHORT usVersion; USHORT reserved; ULONG ulSectorSize; } TT_STGOPT;
    typedef HRESULT (WINAPI *StgCreateEx_t)(const WCHAR *, DWORD, DWORD, DWORD, TT_STGOPT *, void *, const GUID *, void **);
    typedef BOOL (WINAPI *MsiSipGet_t)(TT_SIP_SUBJECTINFO *, DWORD *, DWORD, DWORD *, BYTE *);

    StgCreateEx_t pStgCreateEx = (StgCreateEx_t)GetProcAddress(hOle, "StgCreateStorageEx");
    MsiSipGet_t pSipGet        = (MsiSipGet_t)GetProcAddress(hSip, "MsiSIPGetSignedDataMsg");
    CHECK(pStgCreateEx && pSipGet, "msisip exports");
    if (!pStgCreateEx || !pSipGet) return;

    WCHAR sipPath[MAX_PATH];
    swprintf(sipPath, MAX_PATH, L"%sh18_sip_%lu.msi", tmpDir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(sipPath);

    /* Create CFB v4 (4096B sectors) with \5DigitalSignature > 64 MiB (64 MiB + 4096 bytes) containing valid DER SEQUENCE */
    const DWORD totalSig = (64u << 20) + 4096u;
    const DWORD derBody  = totalSig - 6u; /* 0x30 0x84 <4B BE len> + body */
    static const GUID IID_IStorage_T = { 0x0000000b, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    TT_STGOPT opt = { 1, 0, 4096 };
    IStorage *stg = NULL;
    HRESULT hr = pStgCreateEx(sipPath, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                              5 /* STGFMT_DOCFILE */, 0, &opt, NULL, &IID_IStorage_T, (void **)&stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateStorageEx hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && stg) {
        static const GUID CLSID_MSI = { 0x000C1084, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        IStorage_SetClass(stg, &CLSID_MSI);
        IStream *stm = NULL;
        hr = IStorage_CreateStream(stg, L"\005DigitalSignature",
                                   STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStream DigitalSignature");
        if (SUCCEEDED(hr) && stm) {
            BYTE chunk[65536];
            memset(chunk, 0x5A, sizeof(chunk));
            chunk[0] = 0x30;
            chunk[1] = 0x84;
            chunk[2] = (BYTE)((derBody >> 24) & 0xFF);
            chunk[3] = (BYTE)((derBody >> 16) & 0xFF);
            chunk[4] = (BYTE)((derBody >> 8) & 0xFF);
            chunk[5] = (BYTE)(derBody & 0xFF);
            DWORD off = 0;
            while (off < totalSig) {
                DWORD want = totalSig - off;
                if (want > sizeof(chunk)) want = sizeof(chunk);
                if (off > 0) memset(chunk, 0x5A, 6);
                if (off + want == totalSig) chunk[want - 1] = 0xA5;
                ULONG cbw = 0;
                hr = IStream_Write(stm, chunk, want, &cbw);
                if (FAILED(hr) || cbw != want) break;
                off += want;
            }
            CHECK(off == totalSig, "wrote sig stream %lu/%lu", (unsigned long)off, (unsigned long)totalSig);
            IStream_Release(stm);
        }
        IStorage_Commit(stg, STGC_DEFAULT);
        IStorage_Release(stg);
    }

    TT_SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof(si));
    si.cbSize = sizeof(si);
    si.pwsFileName = sipPath;

    DWORD enc = 0, cb = 0;
    BOOL ok = pSipGet(&si, &enc, 0, &cb, NULL);
    CHECK(ok && cb == totalSig, "MsiSIPGetSignedDataMsg size query ok=%d cb=%lu gle=%lu",
          ok, (unsigned long)cb, (unsigned long)GetLastError());

    BYTE *out = (BYTE *)VirtualAlloc(NULL, totalSig, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out != NULL, "alloc sig out buf");
    if (out && ok && cb == totalSig) {
        ok = pSipGet(&si, &enc, 0, &cb, out);
        CHECK(ok && cb == totalSig && out[0] == 0x30 && out[totalSig - 1] == 0xA5,
              "MsiSIPGetSignedDataMsg read >64MiB ok=%d cb=%lu tail=0x%02x",
              ok, (unsigned long)cb, out[totalSig - 1]);
        VirtualFree(out, 0, MEM_RELEASE);
    }

    DeleteFileW(sipPath);
}

/* ------------------------------------------------------------------ 5. advapi32_etw_elf_reg.cpp */
typedef struct {
    USHORT Size;
    USHORT FieldTypeFlags;
    ULONG  Version;
    ULONG  ThreadId;
    ULONG  ProcessId;
    LONGLONG TimeStamp;
    GUID   Guid;
    ULONGLONG ProcessorTime;
} TT_ETW_HDR;

typedef struct {
    TT_ETW_HDR Header;
    ULONG InstanceId;
    ULONG ParentInstanceId;
    GUID  ParentGuid;
    void *MofData;
    ULONG MofLength;
    ULONG ClientContext;
} TT_ETW_EVENT;

typedef struct {
    void *LogFileName;
    void *LoggerName;
    LONGLONG CurrentTime;
    ULONG BuffersRead;
    ULONG ProcessTraceMode;
    TT_ETW_EVENT CurrentEvent;
    BYTE LogfileHeader[sizeof(void *) == 8 ? 280 : 272];
    void *BufferCallback;
    ULONG BufferSize;
    ULONG Filled;
    ULONG EventsLost;
    void *EventCallback;
    ULONG IsKernelTrace;
    void *Context;
} TT_ETW_LOGFILE;

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } TT_US;
typedef struct { BYTE *lpSD; DWORD cbIn; DWORD cbOut; } TT_RPC_SD;
typedef struct { DWORD nLength; TT_RPC_SD sd; BOOLEAN bInherit; } TT_RPC_SA;

static void test_advapi32_etw_elf_reg(HMODULE hAdv, const WCHAR *tmpDir)
{
    typedef ULONGLONG (WINAPI *WmiOpen_t)(void *);
    typedef ULONG     (WINAPI *WmiClose_t)(ULONGLONG);
    typedef ULONG     (WINAPI *WmiGetHdr_t)(ULONGLONG, ULONG, void *);
    typedef ULONG     (WINAPI *WmiNextEv_t)(ULONGLONG, void *);
    typedef DWORD     (WINAPI *RegIdle_t)(DWORD, HANDLE *, HANDLE *, HANDLE *);
    typedef void      (WINAPI *UnregIdle_t)(HANDLE, HANDLE, HANDLE);
    typedef LONG      (WINAPI *BRCreate_t)(HKEY, const TT_US *, const TT_US *, DWORD, DWORD, const TT_RPC_SA *, HKEY *, DWORD *);
    typedef LONG      (WINAPI *BRClose_t)(HKEY *);
    typedef LONG      (WINAPI *RegDelTxA_t)(HKEY, LPCSTR, DWORD, DWORD, HANDLE, void *);

    WmiOpen_t   pWmiOpen  = (WmiOpen_t)GetProcAddress(hAdv, "WmiOpenTraceWithCursor");
    WmiClose_t  pWmiClose = (WmiClose_t)GetProcAddress(hAdv, "WmiCloseTraceWithCursor");
    WmiGetHdr_t pWmiHdr   = (WmiGetHdr_t)GetProcAddress(hAdv, "WmiGetTraceHeader");
    WmiNextEv_t pWmiNext  = (WmiNextEv_t)GetProcAddress(hAdv, "WmiGetNextEvent");
    RegIdle_t   pRegIdle  = (RegIdle_t)GetProcAddress(hAdv, "RegisterIdleTask");
    UnregIdle_t pUnregId  = (UnregIdle_t)GetProcAddress(hAdv, "UnregisterIdleTask");
    BRCreate_t  pBRCreate = (BRCreate_t)GetProcAddress(hAdv, "BaseRegCreateKey");
    BRClose_t   pBRClose  = (BRClose_t)GetProcAddress(hAdv, "BaseRegCloseKey");
    RegDelTxA_t pDelTxA   = (RegDelTxA_t)GetProcAddress(hAdv, "RegDeleteKeyTransactedA");
    CHECK(pWmiOpen && pWmiClose && pWmiHdr && pWmiNext && pRegIdle && pUnregId && pBRCreate && pBRClose && pDelTxA,
          "advapi32_etw_elf_reg exports");
    if (!pWmiOpen || !pWmiClose || !pWmiHdr || !pWmiNext || !pRegIdle || !pUnregId || !pBRCreate || !pBRClose || !pDelTxA) return;

    /* (a) >64 MiB sparse ETL file streaming via WmiOpenTraceWithCursor + WmiGetNextEvent + WmiGetTraceHeader */
    WCHAR etlPath[MAX_PATH];
    swprintf(etlPath, MAX_PATH, L"%sh18_big_%lu.etl", tmpDir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(etlPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create big .etl");
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE hdrArea[0x48 + 64];
        memset(hdrArea, 0, sizeof(hdrArea));
        TT_ETW_HDR h1;
        memset(&h1, 0, sizeof(h1));
        h1.Size = (USHORT)(sizeof(TT_ETW_HDR) + 8);
        h1.ThreadId = 777;
        h1.ProcessId = 888;
        memcpy(hdrArea + 0x48, &h1, sizeof(h1));
        memcpy(hdrArea + 0x48 + sizeof(h1), "BIGETL01", 8);
        DWORD wr = 0;
        WriteFile(hf, hdrArea, 0x48 + sizeof(h1) + 8, &wr, NULL);

        /* Put a second event past 64 MiB (offset 64 MiB + 0x100) to prove 64 KiB streaming */
        const ULONG hiOff = (64u << 20) + 0x100u;
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)hiOff;
        SetFilePointerEx(hf, li, NULL, FILE_BEGIN);
        TT_ETW_HDR h2;
        memset(&h2, 0, sizeof(h2));
        h2.Size = (USHORT)(sizeof(TT_ETW_HDR) + 4);
        h2.ThreadId = 999;
        h2.ProcessId = 1111;
        WriteFile(hf, &h2, sizeof(h2), &wr, NULL);
        WriteFile(hf, "TAIL", 4, &wr, NULL);
        CloseHandle(hf);
    }

    TT_ETW_LOGFILE lf;
    memset(&lf, 0, sizeof(lf));
    lf.LogFileName = etlPath;
    ULONGLONG hCur = pWmiOpen(&lf);
    CHECK(hCur != 0 && hCur != ~0ULL, "WmiOpenTraceWithCursor >64MiB ETL");
    if (hCur != 0 && hCur != ~0ULL) {
        TT_ETW_EVENT ev;
        memset(&ev, 0, sizeof(ev));
        ULONG st = pWmiNext(hCur, &ev);
        CHECK(st == ERROR_SUCCESS && ev.Header.ThreadId == 777 && ev.MofLength == 8 &&
              ev.MofData && memcmp(ev.MofData, "BIGETL01", 8) == 0,
              "WmiGetNextEvent >64MiB ETL st=%lu tid=%lu", (unsigned long)st, (unsigned long)ev.Header.ThreadId);
        if (ev.MofData) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            CHECK(VirtualQuery(ev.MofData, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_COMMIT,
                  "MofData is guest MEM_COMMIT");
        }
        TT_ETW_HDR hiHdr;
        memset(&hiHdr, 0, sizeof(hiHdr));
        st = pWmiHdr(hCur, (64u << 20) + 0x100u, &hiHdr);
        CHECK(st == ERROR_SUCCESS && hiHdr.ThreadId == 999 && hiHdr.ProcessId == 1111,
              "WmiGetTraceHeader >64MiB offset st=%lu tid=%lu", (unsigned long)st, (unsigned long)hiHdr.ThreadId);
        CHECK(pWmiClose(hCur) == ERROR_SUCCESS, "WmiCloseTraceWithCursor");
    }
    DeleteFileW(etlPath);

    /* (b) >32768 WCHAR LoggerName (MAX_STR_CHARS_ removed) */
    {
        WCHAR *longLog = (WCHAR *)malloc(40001 * sizeof(WCHAR));
        CHECK(longLog != NULL, "alloc longLog");
        if (longLog) {
            for (int i = 0; i < 40000; i++) longLog[i] = L'L';
            longLog[40000] = 0;
            memset(&lf, 0, sizeof(lf));
            lf.LoggerName = longLog;
            ULONGLONG hc = pWmiOpen(&lf);
            CHECK(hc != 0 && hc != ~0ULL, "WmiOpenTraceWithCursor 40k LoggerName gle=%lu", (unsigned long)GetLastError());
            if (hc != 0 && hc != ~0ULL) pWmiClose(hc);
            free(longLog);
        }
    }

    /* (c) >32768 char subkey to RegDeleteKeyTransactedA (must not fail with ERROR_INVALID_PARAMETER) */
    {
        char *longKey = (char *)malloc(40001);
        if (longKey) {
            memset(longKey, 'x', 40000);
            longKey[40000] = '\0';
            LONG r = pDelTxA(HKEY_CURRENT_USER, longKey, 0, 0, NULL, NULL);
            CHECK(r != ERROR_INVALID_PARAMETER, "RegDeleteKeyTransactedA 40k key got %ld", (long)r);
            free(longKey);
        }
    }

    /* (d) >256 concurrent WmiOpenTraceWithCursor handles (MAX_TRACE_CURSORS_ removed) */
    {
        ULONGLONG handles[270];
        int opened = 0;
        for (int i = 0; i < 270; i++) {
            memset(&lf, 0, sizeof(lf));
            handles[i] = pWmiOpen(&lf);
            if (handles[i] != 0 && handles[i] != ~0ULL) opened++;
        }
        CHECK(opened == 270, "WmiOpenTraceWithCursor 270 concurrent handles got %d", opened);
        for (int i = 0; i < 270; i++)
            if (handles[i] != 0 && handles[i] != ~0ULL) pWmiClose(handles[i]);
    }

    /* (e) >256 concurrent RegisterIdleTask handles (MAX_IDLE_TASKS_ removed) */
    {
        HANDLE it[270], ev1[270], ev2[270];
        int reg = 0;
        memset(it, 0, sizeof(it));
        for (int i = 0; i < 270; i++) {
            if (pRegIdle((DWORD)(i + 1), &it[i], &ev1[i], &ev2[i]) == ERROR_SUCCESS) reg++;
        }
        CHECK(reg == 270, "RegisterIdleTask 270 concurrent got %d", reg);
        for (int i = 0; i < 270; i++)
            if (it[i]) pUnregId(it[i], ev1[i], ev2[i]);
    }

    /* (f) BaseRegCreateKey with >1 MiB RPC_SECURITY_DESCRIPTOR (1 MiB cap removed) */
    {
        const DWORD sdSz = (1u << 20) + 64u;
        BYTE *sdBuf = (BYTE *)VirtualAlloc(NULL, sdSz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(sdBuf != NULL, "alloc >1MiB SD");
        if (sdBuf) {
            /* Minimal valid self-relative SD header (rev=1, sbz=0, control=SE_SELF_RELATIVE=0x8000) */
            sdBuf[0] = 1; sdBuf[1] = 0;
            sdBuf[2] = 0x00; sdBuf[3] = 0x80;
            WCHAR subName[64];
            swprintf(subName, 64, L"Software\\H18BigSd_%lu", (unsigned long)GetCurrentProcessId());
            TT_US usSub = { (USHORT)(wcslen(subName) * 2), (USHORT)((wcslen(subName) + 1) * 2), subName };
            TT_RPC_SA rsa;
            memset(&rsa, 0, sizeof(rsa));
            rsa.nLength = sizeof(rsa);
            rsa.sd.lpSD = sdBuf;
            rsa.sd.cbIn = sdSz;
            HKEY hk = NULL;
            LONG r = pBRCreate(HKEY_CURRENT_USER, &usSub, NULL, 0, KEY_ALL_ACCESS, &rsa, &hk, NULL);
            CHECK(r != 1338 /* ERROR_INVALID_SECURITY_DESCR */, "BaseRegCreateKey >1MiB SD got %ld", (long)r);
            if (r == ERROR_SUCCESS && hk) pBRClose(&hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, subName);
            VirtualFree(sdBuf, 0, MEM_RELEASE);
        }
    }
}

/* ------------------------------------------------------------------ 6. advapi32_ext.cpp */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } LSA_US_T;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    LSA_US_T *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} LSA_OA_T;
typedef struct {
    LSA_US_T Name;
    LSA_US_T FlatName;
    void *Sid;
    ULONG TrustDirection;
    ULONG TrustType;
    ULONG TrustAttributes;
} LSA_TDI_EX_T;

static void test_advapi32_ext(HMODULE hAdv)
{
    typedef LONG (WINAPI *LsaOpenPol_t)(LSA_US_T *, LSA_OA_T *, DWORD, HANDLE *);
    typedef LONG (WINAPI *LsaClose_t)(HANDLE);
    typedef LONG (WINAPI *LsaFree_t)(void *);
    typedef LONG (WINAPI *LsaCreateTDEx_t)(HANDLE, LSA_TDI_EX_T *, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *LsaDelTD_t)(HANDLE, void *);
    typedef LONG (WINAPI *LsaEnumTD_t)(HANDLE, ULONG *, void **, ULONG, ULONG *);
    typedef LONG (WINAPI *LsaLookupNames_t)(HANDLE, ULONG, LSA_US_T *, void **, void **);
    typedef LONG (WINAPI *LsaLookupSids_t)(HANDLE, ULONG, void **, void **, void **);
    typedef BOOL (WINAPI *SaferCreate_t)(DWORD, DWORD, DWORD, void **, void *);
    typedef BOOL (WINAPI *SaferClose_t)(void *);
    typedef BOOL (WINAPI *SaferSetInfo_t)(void *, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *SaferGetInfo_t)(void *, DWORD, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *SaferiIsExe_t)(const WCHAR *, BOOLEAN);
    typedef BOOL (WINAPI *LookupPrivDispW_t)(const WCHAR *, const WCHAR *, WCHAR *, DWORD *, DWORD *);

    LsaOpenPol_t    pOpenPol   = (LsaOpenPol_t)GetProcAddress(hAdv, "LsaOpenPolicy");
    LsaClose_t      pLsaClose  = (LsaClose_t)GetProcAddress(hAdv, "LsaClose");
    LsaFree_t       pLsaFree   = (LsaFree_t)GetProcAddress(hAdv, "LsaFreeMemory");
    LsaCreateTDEx_t pCreateTD  = (LsaCreateTDEx_t)GetProcAddress(hAdv, "LsaCreateTrustedDomainEx");
    LsaDelTD_t      pDelTD     = (LsaDelTD_t)GetProcAddress(hAdv, "LsaDeleteTrustedDomain");
    LsaEnumTD_t     pEnumTD    = (LsaEnumTD_t)GetProcAddress(hAdv, "LsaEnumerateTrustedDomains");
    LsaEnumTD_t     pEnumTDEx  = (LsaEnumTD_t)GetProcAddress(hAdv, "LsaEnumerateTrustedDomainsEx");
    LsaLookupNames_t pLookNm   = (LsaLookupNames_t)GetProcAddress(hAdv, "LsaLookupNames");
    LsaLookupSids_t pLookSid   = (LsaLookupSids_t)GetProcAddress(hAdv, "LsaLookupSids");
    SaferCreate_t   pSafCreate = (SaferCreate_t)GetProcAddress(hAdv, "SaferCreateLevel");
    SaferClose_t    pSafClose  = (SaferClose_t)GetProcAddress(hAdv, "SaferCloseLevel");
    SaferSetInfo_t  pSafSet    = (SaferSetInfo_t)GetProcAddress(hAdv, "SaferSetLevelInformation");
    SaferGetInfo_t  pSafGet    = (SaferGetInfo_t)GetProcAddress(hAdv, "SaferGetLevelInformation");
    SaferiIsExe_t   pIsExe     = (SaferiIsExe_t)GetProcAddress(hAdv, "SaferiIsExecutableFileType");
    LookupPrivDispW_t pPrivD   = (LookupPrivDispW_t)GetProcAddress(hAdv, "LookupPrivilegeDisplayNameW");
    CHECK(pOpenPol && pLsaClose && pLsaFree && pCreateTD && pDelTD && pEnumTD && pEnumTDEx &&
          pLookNm && pLookSid && pSafCreate && pSafClose && pSafSet && pSafGet && pIsExe && pPrivD,
          "advapi32_ext exports");
    if (!pOpenPol || !pLsaClose || !pLsaFree || !pCreateTD || !pDelTD || !pEnumTD || !pEnumTDEx ||
        !pLookNm || !pLookSid || !pSafCreate || !pSafClose || !pSafSet || !pSafGet || !pIsExe || !pPrivD) return;

    /* (a) SaferSetLevelInformation >64 KiB friendly name & description */
    {
        void *hLev = NULL;
        CHECK(pSafCreate(1, 0x40000, 1, &hLev, NULL) && hLev, "SaferCreateLevel");
        if (hLev) {
            const DWORD bigBytes = 100u * 1024u; /* > 65536 */
            WCHAR *buf = (WCHAR *)malloc(bigBytes);
            WCHAR *rd  = (WCHAR *)malloc(bigBytes + 4);
            if (buf && rd) {
                for (DWORD i = 0; i < bigBytes / 2; i++) buf[i] = L'F';
                CHECK(pSafSet(hLev, 3 /* FriendlyName */, buf, bigBytes),
                      "SaferSetLevelInformation FriendlyName 100KiB gle=%lu", (unsigned long)GetLastError());
                DWORD got = 0;
                CHECK(pSafGet(hLev, 3, rd, bigBytes + 4, &got) && got == bigBytes + 2 && rd[0] == L'F' && rd[bigBytes / 2 - 1] == L'F',
                      "SaferGetLevelInformation FriendlyName 100KiB got=%lu", (unsigned long)got);
                CHECK(pSafSet(hLev, 4 /* Description */, buf, bigBytes),
                      "SaferSetLevelInformation Description 100KiB gle=%lu", (unsigned long)GetLastError());
            }
            free(buf);
            free(rd);
            pSafClose(hLev);
        }
    }

    /* (b) SaferiIsExecutableFileType >32768 WCHAR path */
    {
        WCHAR *longExe = (WCHAR *)malloc(40010 * sizeof(WCHAR));
        if (longExe) {
            longExe[0] = L'C'; longExe[1] = L':'; longExe[2] = L'\\';
            for (int i = 3; i < 40000; i++) longExe[i] = L'a';
            wcscpy(longExe + 40000, L".exe");
            CHECK(pIsExe(longExe, FALSE) == TRUE, "SaferiIsExecutableFileType 40k path gle=%lu", (unsigned long)GetLastError());
            free(longExe);
        }
    }

    /* (c) LookupPrivilegeDisplayNameW >256 WCHAR name -> ERROR_NO_SUCH_PRIVILEGE (not INVALID_PARAMETER) */
    {
        WCHAR longPriv[320];
        for (int i = 0; i < 300; i++) longPriv[i] = L'P';
        longPriv[300] = 0;
        DWORD cch = 64, lang = 0;
        WCHAR disp[64];
        SetLastError(0);
        BOOL ok = pPrivD(NULL, longPriv, disp, &cch, &lang);
        CHECK(!ok && GetLastError() == ERROR_NO_SUCH_PRIVILEGE,
              "LookupPrivilegeDisplayNameW 300-char ok=%d gle=%lu", ok, (unsigned long)GetLastError());
    }

    /* (d) LSA Policy tests: LsaLookupNames/Sids >4096, kMaxTrustedDomains >4096, kMaxPageBytes >64 MiB */
    LSA_OA_T oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    HANDLE hPol = NULL;
    LONG st = pOpenPol(NULL, &oa, 0x00000801u | 0x00000008u /* LOOKUP | VIEW | TRUST_ADMIN */, &hPol);
    CHECK(st == 0 && hPol != NULL, "LsaOpenPolicy st=0x%lx", (unsigned long)st);
    if (st == 0 && hPol) {
        /* LsaLookupNames with 4200 entries (> 4096 cap) */
        const ULONG nLook = 4200;
        LSA_US_T *names = (LSA_US_T *)calloc(nLook, sizeof(LSA_US_T));
        WCHAR nmEveryone[] = L"Everyone";
        for (ULONG i = 0; i < nLook; i++) {
            names[i].Length = (USHORT)(8 * sizeof(WCHAR));
            names[i].MaximumLength = (USHORT)(9 * sizeof(WCHAR));
            names[i].Buffer = nmEveryone;
        }
        void *doms = NULL, *sids = NULL;
        st = pLookNm(hPol, nLook, names, &doms, &sids);
        CHECK(st == 0 && doms && sids, "LsaLookupNames 4200 st=0x%lx", (unsigned long)st);
        if (doms) pLsaFree(doms);
        if (sids) pLsaFree(sids);
        free(names);

        /* LsaLookupSids with 4200 entries (> 4096 cap) */
        BYTE worldSid[12] = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 }; /* S-1-1-0 */
        void **sidPtrs = (void **)malloc(nLook * sizeof(void *));
        for (ULONG i = 0; i < nLook; i++) sidPtrs[i] = worldSid;
        void *tnames = NULL;
        doms = NULL;
        st = pLookSid(hPol, nLook, sidPtrs, &doms, &tnames);
        CHECK(st == 0 && doms && tnames, "LsaLookupSids 4200 st=0x%lx", (unsigned long)st);
        if (doms) pLsaFree(doms);
        if (tnames) pLsaFree(tnames);
        free(sidPtrs);

        /* LsaEnumerateTrustedDomains / Ex >64 MiB single page (kMaxPageBytes removed):
         * Create 1100 domains with 32000-WCHAR (~64 KiB) names -> ~70.4 MiB total! */
        {
            const ULONG nBigDom = 1100;
            WCHAR *nmBuf = (WCHAR *)malloc(32001 * sizeof(WCHAR));
            if (nmBuf) {
                for (int j = 0; j < 32000; j++) nmBuf[j] = L'D';
                nmBuf[32000] = 0;
                ULONG created = 0;
                for (ULONG i = 0; i < nBigDom; i++) {
                    WCHAR pfx[16];
                    swprintf(pfx, 16, L"B%05lu_", (unsigned long)i);
                    memcpy(nmBuf, pfx, 7 * sizeof(WCHAR));
                    BYTE sid[16] = { 1, 2, 0,0,0,0,0,5, 21,0,0,0, 0,0,0,0 };
                    DWORD rid = 100000u + i;
                    memcpy(sid + 12, &rid, 4);
                    LSA_TDI_EX_T tdi;
                    memset(&tdi, 0, sizeof(tdi));
                    tdi.Name.Length = 32000 * 2;
                    tdi.Name.MaximumLength = 32000 * 2;
                    tdi.Name.Buffer = nmBuf;
                    tdi.FlatName = tdi.Name;
                    tdi.Sid = sid;
                    tdi.TrustDirection = 2;
                    tdi.TrustType = 1;
                    HANDLE hTd = NULL;
                    if (pCreateTD(hPol, &tdi, NULL, 0x000F007F, &hTd) == 0 && hTd) {
                        pLsaClose(hTd);
                        created++;
                    }
                }
                CHECK(created == nBigDom, "created %lu/%lu 64KiB trusted domains", (unsigned long)created, (unsigned long)nBigDom);

                ULONG ctx = 0, cnt = 0;
                void *ebuf = NULL;
                st = pEnumTD(hPol, &ctx, &ebuf, 0xFFFFFFFFu, &cnt);
                CHECK(st == 0 && cnt == nBigDom && ebuf != NULL,
                      "LsaEnumerateTrustedDomains >64MiB page st=0x%lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);
                if (ebuf) pLsaFree(ebuf);

                ctx = 0; cnt = 0; ebuf = NULL;
                st = pEnumTDEx(hPol, &ctx, &ebuf, 0xFFFFFFFFu, &cnt);
                CHECK(st == 0 && cnt == nBigDom && ebuf != NULL,
                      "LsaEnumerateTrustedDomainsEx >64MiB page st=0x%lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);
                if (ebuf) pLsaFree(ebuf);

                for (ULONG i = 0; i < nBigDom; i++) {
                    BYTE sid[16] = { 1, 2, 0,0,0,0,0,5, 21,0,0,0, 0,0,0,0 };
                    DWORD rid = 100000u + i;
                    memcpy(sid + 12, &rid, 4);
                    pDelTD(hPol, sid);
                }
                free(nmBuf);
            }
        }

        /* >4096 trusted domains (kMaxTrustedDomains removed) */
        {
            const ULONG nDom = 4110;
            ULONG created = 0;
            for (ULONG i = 0; i < nDom; i++) {
                WCHAR nm[32];
                int n = swprintf(nm, 32, L"Dom%lu", (unsigned long)i);
                BYTE sid[16] = { 1, 2, 0,0,0,0,0,5, 21,0,0,0, 0,0,0,0 };
                DWORD rid = 200000u + i;
                memcpy(sid + 12, &rid, 4);
                LSA_TDI_EX_T tdi;
                memset(&tdi, 0, sizeof(tdi));
                tdi.Name.Length = (USHORT)(n * 2);
                tdi.Name.MaximumLength = (USHORT)((n + 1) * 2);
                tdi.Name.Buffer = nm;
                tdi.FlatName = tdi.Name;
                tdi.Sid = sid;
                tdi.TrustDirection = 2;
                tdi.TrustType = 1;
                HANDLE hTd = NULL;
                if (pCreateTD(hPol, &tdi, NULL, 0x000F007F, &hTd) == 0 && hTd) {
                    pLsaClose(hTd);
                    created++;
                }
            }
            CHECK(created == nDom, "created %lu/%lu trusted domains (>4096)", (unsigned long)created, (unsigned long)nDom);
            for (ULONG i = 0; i < nDom; i++) {
                BYTE sid[16] = { 1, 2, 0,0,0,0,0,5, 21,0,0,0, 0,0,0,0 };
                DWORD rid = 200000u + i;
                memcpy(sid + 12, &rid, 4);
                pDelTD(hPol, sid);
            }
        }

        pLsaClose(hPol);
    }
}

int main(void)
{
    WCHAR tmpDir[MAX_PATH] = {0};
    if (!GetTempPathW(MAX_PATH, tmpDir)) {
        fprintf(stderr, "GetTempPathW failed\n");
        return 1;
    }

    HMODULE hMsi = LoadLibraryA("msi.dll");
    HMODULE hOle = LoadLibraryA("ole32.dll");
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hMsi && hOle && hAdv, "LoadLibrary msi/ole32/advapi32");
    if (hMsi && hOle && hAdv) {
        test_msi_api_suminfo(hMsi, tmpDir);
        test_msi_db_caps(hMsi, hOle, tmpDir);
        test_msi_ext_idt(hMsi, tmpDir);
        test_msisip_cap(hOle, tmpDir);
        test_advapi32_etw_elf_reg(hAdv, tmpDir);
        test_advapi32_ext(hAdv);
    }

    if (g_fail) {
        fprintf(stderr, "TEST_H18_MSIADV_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H18_MSIADV_1440 OK\n");
    return 0;
}
