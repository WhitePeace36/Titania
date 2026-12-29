/*
 * Regression test for Bug Hunt 34 P1 scaling + same-file P2 fixes:
 *   1. H34-SC-02 [P1] + H34-UNIFY-08 [P2] + H34-CIO-06 [P2] (src/msi_db.cpp):
 *      - Incremental PK maintenance without O(N^2 log N) full-table re-sorts or
 *        O(N^2) single-row deletes/PK updates across interleaved INSERT/SELECT/UPDATE/DELETE
 *        (integer PKs, string PKs, MsiViewModify INSERT/MERGE/DELETE, failed duplicate-PK UPDATE rollback)
 *      - Atomic commit via temp-file write + tt_fd_close_error + rename (reopen verifies persistence)
 *   2. H34-SC-04 [P1] (src/perflib.cpp):
 *      - O(1) hash-indexed PerfCreateInstance / PerfQueryInstance / PerfDeleteInstance / counter updates
 *        at scale (4000 instances + swap-and-pop deletes + single-instance set duplicate enforcement)
 *      - Uncapped instance names > 0x10000 WCHARs (70000 WCHARs create/query/delete)
 *   3. H34-CONT-10 [P2] (src/pdh.cpp):
 *      - Off-lock /proc collection & tt_rpc_server_start() in PdhCollectQueryData*,
 *        PdhCollectQueryDataWithTime (including empty-query PDH_NO_DATA timestamp),
 *        PdhCollectQueryDataEx background thread + clean close, and concurrent multi-threaded
 *        collect + formatted/raw read + query/counter lifecycle churn.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ================================================================== 1. MSI DB */

typedef unsigned long MSIHANDLE;
typedef UINT (WINAPI *fn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, MSIHANDLE *);
typedef UINT (WINAPI *fn_MsiDatabaseOpenViewW)(MSIHANDLE, LPCWSTR, MSIHANDLE *);
typedef UINT (WINAPI *fn_MsiViewExecute)(MSIHANDLE, MSIHANDLE);
typedef UINT (WINAPI *fn_MsiViewFetch)(MSIHANDLE, MSIHANDLE *);
typedef UINT (WINAPI *fn_MsiViewModify)(MSIHANDLE, int, MSIHANDLE);
typedef UINT (WINAPI *fn_MsiViewClose)(MSIHANDLE);
typedef MSIHANDLE (WINAPI *fn_MsiCreateRecord)(UINT);
typedef UINT (WINAPI *fn_MsiRecordSetInteger)(MSIHANDLE, UINT, int);
typedef int  (WINAPI *fn_MsiRecordGetInteger)(MSIHANDLE, UINT);
typedef UINT (WINAPI *fn_MsiRecordSetStringW)(MSIHANDLE, UINT, LPCWSTR);
typedef UINT (WINAPI *fn_MsiRecordGetStringW)(MSIHANDLE, UINT, LPWSTR, DWORD *);
typedef UINT (WINAPI *fn_MsiDatabaseCommit)(MSIHANDLE);
typedef UINT (WINAPI *fn_MsiCloseHandle)(MSIHANDLE);

static struct {
    fn_MsiOpenDatabaseW OpenDatabaseW;
    fn_MsiDatabaseOpenViewW OpenViewW;
    fn_MsiViewExecute Execute;
    fn_MsiViewFetch Fetch;
    fn_MsiViewModify Modify;
    fn_MsiViewClose ViewClose;
    fn_MsiCreateRecord CreateRecord;
    fn_MsiRecordSetInteger SetInt;
    fn_MsiRecordGetInteger GetInt;
    fn_MsiRecordSetStringW SetStrW;
    fn_MsiRecordGetStringW GetStrW;
    fn_MsiDatabaseCommit Commit;
    fn_MsiCloseHandle Close;
} g_msi;

static UINT msi_exec_simple(MSIHANDLE db, LPCWSTR sql)
{
    MSIHANDLE v = 0;
    UINT r = g_msi.OpenViewW(db, sql, &v);
    if (r != ERROR_SUCCESS) return r;
    r = g_msi.Execute(v, 0);
    g_msi.ViewClose(v);
    g_msi.Close(v);
    return r;
}

static void test_msi_scaling_and_durability(void)
{
    HMODULE m = LoadLibraryA("msi.dll");
    CHECK(m != NULL, "LoadLibrary(msi.dll)");
    if (!m) return;

    g_msi.OpenDatabaseW = (fn_MsiOpenDatabaseW)(void *)GetProcAddress(m, "MsiOpenDatabaseW");
    g_msi.OpenViewW     = (fn_MsiDatabaseOpenViewW)(void *)GetProcAddress(m, "MsiDatabaseOpenViewW");
    g_msi.Execute       = (fn_MsiViewExecute)(void *)GetProcAddress(m, "MsiViewExecute");
    g_msi.Fetch         = (fn_MsiViewFetch)(void *)GetProcAddress(m, "MsiViewFetch");
    g_msi.Modify        = (fn_MsiViewModify)(void *)GetProcAddress(m, "MsiViewModify");
    g_msi.ViewClose     = (fn_MsiViewClose)(void *)GetProcAddress(m, "MsiViewClose");
    g_msi.CreateRecord  = (fn_MsiCreateRecord)(void *)GetProcAddress(m, "MsiCreateRecord");
    g_msi.SetInt        = (fn_MsiRecordSetInteger)(void *)GetProcAddress(m, "MsiRecordSetInteger");
    g_msi.GetInt        = (fn_MsiRecordGetInteger)(void *)GetProcAddress(m, "MsiRecordGetInteger");
    g_msi.SetStrW       = (fn_MsiRecordSetStringW)(void *)GetProcAddress(m, "MsiRecordSetStringW");
    g_msi.GetStrW       = (fn_MsiRecordGetStringW)(void *)GetProcAddress(m, "MsiRecordGetStringW");
    g_msi.Commit        = (fn_MsiDatabaseCommit)(void *)GetProcAddress(m, "MsiDatabaseCommit");
    g_msi.Close         = (fn_MsiCloseHandle)(void *)GetProcAddress(m, "MsiCloseHandle");
    CHECK(g_msi.OpenDatabaseW && g_msi.OpenViewW && g_msi.Execute && g_msi.Fetch &&
          g_msi.Modify && g_msi.ViewClose && g_msi.CreateRecord && g_msi.SetInt &&
          g_msi.GetInt && g_msi.SetStrW && g_msi.GetStrW && g_msi.Commit && g_msi.Close,
          "msi exports resolved");
    if (!g_msi.OpenDatabaseW || !g_msi.OpenViewW || !g_msi.Commit) return;

    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    swprintf(dbpath, MAX_PATH, L"%sh34_sc02_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);

    DWORD t0 = GetTickCount();
    MSIHANDLE db = 0;
    UINT r = g_msi.OpenDatabaseW(dbpath, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW CREATE r=%u", r);
    if (r != ERROR_SUCCESS) return;

    r = msi_exec_simple(db, L"CREATE TABLE `IntTab` (`Id` INT NOT NULL, `Val` CHAR(64) NOT NULL PRIMARY KEY `Id`)");
    CHECK(r == ERROR_SUCCESS, "CREATE TABLE IntTab r=%u", r);
    r = msi_exec_simple(db, L"CREATE TABLE `StrTab` (`Key` CHAR(64) NOT NULL, `Num` INT NOT NULL PRIMARY KEY `Key`)");
    CHECK(r == ERROR_SUCCESS, "CREATE TABLE StrTab r=%u", r);

    /* Interleaved descending INSERT + point SELECT + periodic full scan on IntTab */
    MSIHANDLE v_ins = 0, v_pt = 0, v_upd = 0, v_del = 0, v_all = 0;
    CHECK(g_msi.OpenViewW(db, L"INSERT INTO `IntTab` (`Id`, `Val`) VALUES (?, ?)", &v_ins) == ERROR_SUCCESS, "open v_ins");
    CHECK(g_msi.OpenViewW(db, L"SELECT `Val` FROM `IntTab` WHERE `Id` = ?", &v_pt) == ERROR_SUCCESS, "open v_pt");
    CHECK(g_msi.OpenViewW(db, L"UPDATE `IntTab` SET `Id` = ? WHERE `Id` = ?", &v_upd) == ERROR_SUCCESS, "open v_upd");
    CHECK(g_msi.OpenViewW(db, L"DELETE FROM `IntTab` WHERE `Id` = ?", &v_del) == ERROR_SUCCESS, "open v_del");
    CHECK(g_msi.OpenViewW(db, L"SELECT `Id`, `Val` FROM `IntTab`", &v_all) == ERROR_SUCCESS, "open v_all");

    const int N_INT = 2000;
    MSIHANDLE rec2 = g_msi.CreateRecord(2);
    MSIHANDLE rec1 = g_msi.CreateRecord(1);
    int pt_ok = 1, order_ok = 1;
    for (int i = N_INT; i >= 1; i--) {
        WCHAR buf[64];
        swprintf(buf, 64, L"val_%d", i);
        g_msi.SetInt(rec2, 1, i);
        g_msi.SetStrW(rec2, 2, buf);
        if (g_msi.Execute(v_ins, rec2) != ERROR_SUCCESS) { pt_ok = 0; break; }
        g_msi.ViewClose(v_ins);

        /* Point SELECT immediately after non-ascending INSERT */
        g_msi.SetInt(rec1, 1, i);
        if (g_msi.Execute(v_pt, rec1) != ERROR_SUCCESS) { pt_ok = 0; break; }
        MSIHANDLE f = 0;
        if (g_msi.Fetch(v_pt, &f) != ERROR_SUCCESS) { pt_ok = 0; g_msi.ViewClose(v_pt); break; }
        WCHAR got[64];
        DWORD glen = 64;
        g_msi.GetStrW(f, 1, got, &glen);
        if (wcscmp(got, buf) != 0) pt_ok = 0;
        g_msi.Close(f);
        g_msi.ViewClose(v_pt);

        /* Periodic full scan (exercises incremental displaced merge, not full sort) */
        if ((i % 400) == 1) {
            if (g_msi.Execute(v_all, 0) == ERROR_SUCCESS) {
                MSIHANDLE rf = 0;
                int prev = -1, cnt = 0;
                while (g_msi.Fetch(v_all, &rf) == ERROR_SUCCESS) {
                    int id = g_msi.GetInt(rf, 1);
                    if (id <= prev) order_ok = 0;
                    prev = id;
                    cnt++;
                    g_msi.Close(rf);
                }
                if (cnt != (N_INT - i + 1)) order_ok = 0;
                g_msi.ViewClose(v_all);
            } else {
                order_ok = 0;
            }
        }
    }
    CHECK(pt_ok, "IntTab 2000 descending INSERT + interleaved point SELECT");
    CHECK(order_ok, "IntTab periodic full-scan PK order");

    /* Duplicate-PK UPDATE must fail cleanly AND preserve original PK + index */
    g_msi.SetInt(rec2, 1, 2);
    g_msi.SetInt(rec2, 2, 1);
    r = g_msi.Execute(v_upd, rec2);
    g_msi.ViewClose(v_upd);
    CHECK(r != ERROR_SUCCESS, "duplicate-PK UPDATE rejected");

    g_msi.SetInt(rec1, 1, 1);
    CHECK(g_msi.Execute(v_pt, rec1) == ERROR_SUCCESS, "lookup id=1 after failed UPDATE");
    {
        MSIHANDLE f = 0;
        CHECK(g_msi.Fetch(v_pt, &f) == ERROR_SUCCESS, "id=1 still exists after failed UPDATE");
        if (f) g_msi.Close(f);
        g_msi.ViewClose(v_pt);
    }

    /* 400 PK-changing UPDATEs (move 1..400 -> 10001..10400 in reverse order) */
    int upd_ok = 1;
    for (int i = 400; i >= 1; i--) {
        g_msi.SetInt(rec2, 1, 10000 + i);
        g_msi.SetInt(rec2, 2, i);
        if (g_msi.Execute(v_upd, rec2) != ERROR_SUCCESS) { upd_ok = 0; break; }
        g_msi.ViewClose(v_upd);
    }
    CHECK(upd_ok, "IntTab 400 PK-changing UPDATEs");

    /* 600 single-row SQL DELETEs (delete 401..1000) */
    int del_ok = 1;
    for (int i = 1000; i >= 401; i--) {
        g_msi.SetInt(rec1, 1, i);
        if (g_msi.Execute(v_del, rec1) != ERROR_SUCCESS) { del_ok = 0; break; }
        g_msi.ViewClose(v_del);
    }
    CHECK(del_ok, "IntTab 600 single-row SQL DELETEs");

    /* 200 MsiViewModify(MSIMODIFY_DELETE = 6) deletes + verify sorted order on full scan */
    int vmod_del = 0, prev_id = -1, rem_cnt = 0;
    CHECK(g_msi.Execute(v_all, 0) == ERROR_SUCCESS, "IntTab scan for MSIMODIFY_DELETE");
    {
        MSIHANDLE rf = 0;
        while (g_msi.Fetch(v_all, &rf) == ERROR_SUCCESS) {
            int id = g_msi.GetInt(rf, 1);
            if (id <= prev_id) order_ok = 0;
            prev_id = id;
            rem_cnt++;
            if (id >= 1001 && id <= 1200) {
                if (g_msi.Modify(v_all, 6 /* MSIMODIFY_DELETE */, rf) == ERROR_SUCCESS)
                    vmod_del++;
            }
            g_msi.Close(rf);
        }
        g_msi.ViewClose(v_all);
    }
    CHECK(order_ok && rem_cnt == 1400 && vmod_del == 200,
          "IntTab post-UPDATE/DELETE order_ok=%d rem=%d vmod_del=%d", order_ok, rem_cnt, vmod_del);

    /* Final scan of IntTab: should have 1200 rows in strictly ascending PK order (1201..2000, 10001..10400) */
    int final_cnt = 0, final_ok = 1;
    prev_id = -1;
    CHECK(g_msi.Execute(v_all, 0) == ERROR_SUCCESS, "IntTab final scan");
    {
        MSIHANDLE rf = 0;
        while (g_msi.Fetch(v_all, &rf) == ERROR_SUCCESS) {
            int id = g_msi.GetInt(rf, 1);
            if (id <= prev_id) final_ok = 0;
            prev_id = id;
            final_cnt++;
            g_msi.Close(rf);
        }
        g_msi.ViewClose(v_all);
    }
    CHECK(final_ok && final_cnt == 1200, "IntTab final scan ok=%d cnt=%d", final_ok, final_cnt);

    g_msi.Close(v_ins); g_msi.Close(v_pt); g_msi.Close(v_upd); g_msi.Close(v_del); g_msi.Close(v_all);

    /* String-PK scaling: 1000 non-ascending inserts + interleaved point SELECT + PK UPDATE + DELETE */
    MSIHANDLE sv_ins = 0, sv_pt = 0, sv_upd = 0, sv_del = 0;
    CHECK(g_msi.OpenViewW(db, L"INSERT INTO `StrTab` (`Key`, `Num`) VALUES (?, ?)", &sv_ins) == ERROR_SUCCESS, "open sv_ins");
    CHECK(g_msi.OpenViewW(db, L"SELECT `Num` FROM `StrTab` WHERE `Key` = ?", &sv_pt) == ERROR_SUCCESS, "open sv_pt");
    CHECK(g_msi.OpenViewW(db, L"UPDATE `StrTab` SET `Key` = ? WHERE `Key` = ?", &sv_upd) == ERROR_SUCCESS, "open sv_upd");
    CHECK(g_msi.OpenViewW(db, L"DELETE FROM `StrTab` WHERE `Key` = ?", &sv_del) == ERROR_SUCCESS, "open sv_del");

    int str_ok = 1;
    for (int i = 1000; i >= 1; i--) {
        WCHAR k[32];
        swprintf(k, 32, L"K_%04d", i);
        g_msi.SetStrW(rec2, 1, k);
        g_msi.SetInt(rec2, 2, i * 3);
        if (g_msi.Execute(sv_ins, rec2) != ERROR_SUCCESS) { str_ok = 0; break; }
        g_msi.ViewClose(sv_ins);

        g_msi.SetStrW(rec1, 1, k);
        if (g_msi.Execute(sv_pt, rec1) != ERROR_SUCCESS) { str_ok = 0; break; }
        MSIHANDLE f = 0;
        if (g_msi.Fetch(sv_pt, &f) != ERROR_SUCCESS || g_msi.GetInt(f, 1) != i * 3) str_ok = 0;
        if (f) g_msi.Close(f);
        g_msi.ViewClose(sv_pt);
    }
    for (int i = 1; i <= 100 && str_ok; i++) {
        WCHAR oldk[32], newk[32];
        swprintf(oldk, 32, L"K_%04d", i);
        swprintf(newk, 32, L"U_%04d", i);
        g_msi.SetStrW(rec2, 1, newk);
        g_msi.SetStrW(rec2, 2, oldk);
        if (g_msi.Execute(sv_upd, rec2) != ERROR_SUCCESS) str_ok = 0;
        g_msi.ViewClose(sv_upd);
    }
    for (int i = 101; i <= 400 && str_ok; i++) {
        WCHAR k[32];
        swprintf(k, 32, L"K_%04d", i);
        g_msi.SetStrW(rec1, 1, k);
        if (g_msi.Execute(sv_del, rec1) != ERROR_SUCCESS) str_ok = 0;
        g_msi.ViewClose(sv_del);
    }
    CHECK(str_ok, "StrTab 1000 INSERT + point SELECT + 100 PK UPDATE + 300 DELETE");
    g_msi.Close(sv_ins); g_msi.Close(sv_pt); g_msi.Close(sv_upd); g_msi.Close(sv_del);
    g_msi.Close(rec1); g_msi.Close(rec2);

    /* H34-UNIFY-08: Atomic commit (temp-file write + tt_fd_close_error + rename, KeepErrno) and reopen */
    r = g_msi.Commit(db);
    CHECK(r == ERROR_SUCCESS, "MsiDatabaseCommit r=%u", r);
    g_msi.Close(db);

    DWORD elapsed_ms = GetTickCount() - t0;
    CHECK(elapsed_ms < 15000, "MSI scaling elapsed=%lu ms (<15s)", (unsigned long)elapsed_ms);

    /* Reopen READONLY and verify committed rows survived durable commit */
    MSIHANDLE db2 = 0;
    r = g_msi.OpenDatabaseW(dbpath, (LPCWSTR)(ULONG_PTR)0 /* MSIDBOPEN_READONLY */, &db2);
    CHECK(r == ERROR_SUCCESS && db2 != 0, "reopen committed MSI r=%u", r);
    if (r == ERROR_SUCCESS) {
        MSIHANDLE v = 0;
        int cnt_i = 0, cnt_s = 0, prev = -1, asc = 1;
        if (g_msi.OpenViewW(db2, L"SELECT `Id` FROM `IntTab`", &v) == ERROR_SUCCESS &&
            g_msi.Execute(v, 0) == ERROR_SUCCESS) {
            MSIHANDLE rf = 0;
            while (g_msi.Fetch(v, &rf) == ERROR_SUCCESS) {
                int id = g_msi.GetInt(rf, 1);
                if (id <= prev) asc = 0;
                prev = id;
                cnt_i++;
                g_msi.Close(rf);
            }
            g_msi.ViewClose(v);
            g_msi.Close(v);
        }
        if (g_msi.OpenViewW(db2, L"SELECT `Key` FROM `StrTab`", &v) == ERROR_SUCCESS &&
            g_msi.Execute(v, 0) == ERROR_SUCCESS) {
            MSIHANDLE rf = 0;
            while (g_msi.Fetch(v, &rf) == ERROR_SUCCESS) {
                cnt_s++;
                g_msi.Close(rf);
            }
            g_msi.ViewClose(v);
            g_msi.Close(v);
        }
        CHECK(asc && cnt_i == 1200 && cnt_s == 700,
              "committed MSI verified asc=%d cnt_i=%d cnt_s=%d", asc, cnt_i, cnt_s);
        g_msi.Close(db2);
    }
    DeleteFileW(dbpath);
}

/* ================================================================== 2. Perflib */

typedef struct {
    GUID CounterSetGuid;
    GUID ProviderGuid;
    ULONG NumCounters;
    ULONG InstanceType;
} PERF_CS_INFO_;

typedef struct {
    ULONG CounterId;
    ULONG Type;
    ULONGLONG Attrib;
    ULONG Size;
    ULONG DetailLevel;
    LONG Scale;
    ULONG Offset;
} PERF_C_INFO_;

typedef struct {
    GUID CounterSetGuid;
    ULONG dwSize;
    ULONG InstanceId;
    ULONG InstanceNameOffset;
    ULONG InstanceNameSize;
} PERF_CS_INST_;

typedef struct {
    PERF_CS_INFO_ cs;
    PERF_C_INFO_ c0;
} ONE_COUNTER_TMPL_;

typedef ULONG (WINAPI *fn_PerfStartProvider)(LPGUID, void *, HANDLE *);
typedef ULONG (WINAPI *fn_PerfStopProvider)(HANDLE);
typedef ULONG (WINAPI *fn_PerfSetCounterSetInfo)(HANDLE, PERF_CS_INFO_ *, ULONG);
typedef PERF_CS_INST_ *(WINAPI *fn_PerfCreateInstance)(HANDLE, const GUID *, LPCWSTR, ULONG);
typedef PERF_CS_INST_ *(WINAPI *fn_PerfQueryInstance)(HANDLE, const GUID *, LPCWSTR, ULONG);
typedef ULONG (WINAPI *fn_PerfDeleteInstance)(HANDLE, PERF_CS_INST_ *);
typedef ULONG (WINAPI *fn_PerfSetULongCounterValue)(HANDLE, PERF_CS_INST_ *, ULONG, ULONG);
typedef ULONG (WINAPI *fn_PerfIncrementULongCounterValue)(HANDLE, PERF_CS_INST_ *, ULONG, ULONG);

static void test_perflib_scaling_and_long_name(void)
{
    HMODULE m = LoadLibraryA("advapi32.dll");
    CHECK(m != NULL, "LoadLibrary(advapi32.dll)");
    if (!m) return;

    fn_PerfStartProvider pStart = (fn_PerfStartProvider)(void *)GetProcAddress(m, "PerfStartProvider");
    fn_PerfStopProvider  pStop  = (fn_PerfStopProvider)(void *)GetProcAddress(m, "PerfStopProvider");
    fn_PerfSetCounterSetInfo pSetInfo = (fn_PerfSetCounterSetInfo)(void *)GetProcAddress(m, "PerfSetCounterSetInfo");
    fn_PerfCreateInstance pCreate = (fn_PerfCreateInstance)(void *)GetProcAddress(m, "PerfCreateInstance");
    fn_PerfQueryInstance  pQuery  = (fn_PerfQueryInstance)(void *)GetProcAddress(m, "PerfQueryInstance");
    fn_PerfDeleteInstance pDelete = (fn_PerfDeleteInstance)(void *)GetProcAddress(m, "PerfDeleteInstance");
    fn_PerfSetULongCounterValue pSetVal = (fn_PerfSetULongCounterValue)(void *)GetProcAddress(m, "PerfSetULongCounterValue");
    fn_PerfIncrementULongCounterValue pIncVal = (fn_PerfIncrementULongCounterValue)(void *)GetProcAddress(m, "PerfIncrementULongCounterValue");
    CHECK(pStart && pStop && pSetInfo && pCreate && pQuery && pDelete && pSetVal && pIncVal,
          "perflib exports resolved");
    if (!pStart || !pCreate || !pQuery || !pDelete) return;

    GUID prov_g  = { 0x34340001, 0x1440, 0x4000, { 0x90, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
    GUID multi_g = { 0x34340002, 0x1440, 0x4000, { 0x90, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08 } };
    GUID sing_g  = { 0x34340003, 0x1440, 0x4000, { 0x90, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x09 } };

    HANDLE hProv = NULL;
    CHECK(pStart(&prov_g, NULL, &hProv) == ERROR_SUCCESS && hProv != NULL, "PerfStartProvider");
    if (!hProv) return;

    ONE_COUNTER_TMPL_ tmpl;
    memset(&tmpl, 0, sizeof tmpl);
    tmpl.cs.CounterSetGuid = multi_g;
    tmpl.cs.ProviderGuid = prov_g;
    tmpl.cs.NumCounters = 1;
    tmpl.cs.InstanceType = 2; /* PERF_COUNTERSET_MULTI_INSTANCES */
    tmpl.c0.CounterId = 1;
    tmpl.c0.Type = 0x00010000; /* PERF_COUNTER_RAWCOUNT */
    tmpl.c0.Size = 4;
    CHECK(pSetInfo(hProv, &tmpl.cs, sizeof tmpl) == ERROR_SUCCESS, "PerfSetCounterSetInfo multi");

    tmpl.cs.CounterSetGuid = sing_g;
    tmpl.cs.InstanceType = 0; /* PERF_COUNTERSET_SINGLE_INSTANCE */
    CHECK(pSetInfo(hProv, &tmpl.cs, sizeof tmpl) == ERROR_SUCCESS, "PerfSetCounterSetInfo single");

    /* Single-instance duplicate enforcement + delete + recreate */
    PERF_CS_INST_ *si1 = pCreate(hProv, &sing_g, L"_Total", 1);
    CHECK(si1 != NULL, "single instance create #1");
    SetLastError(0);
    PERF_CS_INST_ *si2 = pCreate(hProv, &sing_g, L"Other", 2);
    CHECK(si2 == NULL && GetLastError() == ERROR_ALREADY_EXISTS,
          "single instance duplicate rejected gle=%lu", (unsigned long)GetLastError());
    CHECK(pDelete(hProv, si1) == ERROR_SUCCESS, "single instance delete");
    PERF_CS_INST_ *si3 = pCreate(hProv, &sing_g, L"_Total", 3);
    CHECK(si3 != NULL, "single instance recreate after delete");
    CHECK(pDelete(hProv, si3) == ERROR_SUCCESS, "single instance delete #2");

    /* 4000-instance scaling: create, duplicate check, query, set/inc, swap-and-pop delete */
    const int N_INST = 4000;
    PERF_CS_INST_ **insts = (PERF_CS_INST_ **)calloc(N_INST, sizeof(PERF_CS_INST_ *));
    CHECK(insts != NULL, "alloc insts array");
    DWORD t0 = GetTickCount();
    int c_ok = 1, q_ok = 1, v_ok = 1, d_ok = 1;
    for (int i = 0; i < N_INST; i++) {
        WCHAR nm[32];
        swprintf(nm, 32, L"inst_%d", i);
        insts[i] = pCreate(hProv, &multi_g, nm, (ULONG)i);
        if (!insts[i]) { c_ok = 0; break; }
    }
    CHECK(c_ok, "PerfCreateInstance 4000 instances");

    /* Duplicate (set, id, name) check */
    SetLastError(0);
    CHECK(pCreate(hProv, &multi_g, L"inst_1234", 1234) == NULL && GetLastError() == ERROR_ALREADY_EXISTS,
          "multi instance duplicate rejected gle=%lu", (unsigned long)GetLastError());

    for (int i = N_INST - 1; i >= 0; i--) {
        WCHAR nm[32];
        swprintf(nm, 32, L"inst_%d", i);
        if (pQuery(hProv, &multi_g, nm, (ULONG)i) != insts[i]) { q_ok = 0; break; }
        if (pSetVal(hProv, insts[i], 1, (ULONG)i) != ERROR_SUCCESS ||
            pIncVal(hProv, insts[i], 1, 7) != ERROR_SUCCESS) { v_ok = 0; break; }
    }
    CHECK(q_ok && v_ok, "PerfQueryInstance + PerfSet/IncULongCounterValue 4000 instances");

    /* Delete even indices (swap-and-pop), then verify odd indices still resolve & even return NOT_FOUND */
    for (int i = 0; i < N_INST; i += 2) {
        if (pDelete(hProv, insts[i]) != ERROR_SUCCESS) { d_ok = 0; break; }
        insts[i] = NULL;
    }
    CHECK(d_ok, "PerfDeleteInstance 2000 even instances");

    int after_ok = 1;
    for (int i = 0; i < N_INST; i++) {
        WCHAR nm[32];
        swprintf(nm, 32, L"inst_%d", i);
        PERF_CS_INST_ *got = pQuery(hProv, &multi_g, nm, (ULONG)i);
        if ((i & 1) == 0) {
            if (got != NULL || GetLastError() != ERROR_NOT_FOUND) { after_ok = 0; break; }
        } else {
            if (got != insts[i]) { after_ok = 0; break; }
        }
    }
    CHECK(after_ok, "PerfQueryInstance after 2000 swap-and-pop deletes");

    for (int i = N_INST - 1; i >= 1; i -= 2) {
        if (pDelete(hProv, insts[i]) != ERROR_SUCCESS) { d_ok = 0; break; }
    }
    DWORD elapsed_ms = GetTickCount() - t0;
    CHECK(d_ok && elapsed_ms < 10000, "PerfDeleteInstance remaining 2000 ok=%d elapsed=%lu ms",
          d_ok, (unsigned long)elapsed_ms);
    free(insts);

    /* Uncapped instance name > 0x10000 WCHARs (70000 chars) */
    const size_t LONG_LEN = 70000;
    WCHAR *long_name = (WCHAR *)malloc((LONG_LEN + 1) * sizeof(WCHAR));
    CHECK(long_name != NULL, "alloc 70000-WCHAR name");
    if (long_name) {
        for (size_t i = 0; i < LONG_LEN; i++) long_name[i] = (WCHAR)(L'A' + (i % 26));
        long_name[LONG_LEN] = 0;
        PERF_CS_INST_ *li = pCreate(hProv, &multi_g, long_name, 99999);
        CHECK(li != NULL, "PerfCreateInstance 70000-WCHAR name gle=%lu", (unsigned long)GetLastError());
        if (li) {
            CHECK(li->InstanceNameSize == (ULONG)((LONG_LEN + 1) * sizeof(WCHAR)),
                  "long instance InstanceNameSize=%lu", (unsigned long)li->InstanceNameSize);
            PERF_CS_INST_ *lq = pQuery(hProv, &multi_g, long_name, 99999);
            CHECK(lq == li, "PerfQueryInstance 70000-WCHAR name matches");
            CHECK(pDelete(hProv, li) == ERROR_SUCCESS, "PerfDeleteInstance 70000-WCHAR name");
        }
        free(long_name);
    }

    CHECK(pStop(hProv) == ERROR_SUCCESS, "PerfStopProvider");
}

/* ================================================================== 3. PDH */

typedef LONG PDH_STATUS_;
typedef struct {
    DWORD CStatus;
    union {
        LONG longValue;
        double doubleValue;
        LONGLONG largeValue;
        LPCSTR AnsiStringValue;
        LPCWSTR WideStringValue;
    };
} PDH_FMT_VAL_;

typedef struct {
    DWORD CStatus;
    FILETIME TimeStamp;
    LONGLONG FirstValue;
    LONGLONG SecondValue;
    DWORD MultiCount;
} PDH_RAW_VAL_;

typedef PDH_STATUS_ (WINAPI *fn_PdhOpenQueryW)(LPCWSTR, DWORD_PTR, HANDLE *);
typedef PDH_STATUS_ (WINAPI *fn_PdhCloseQuery)(HANDLE);
typedef PDH_STATUS_ (WINAPI *fn_PdhAddCounterW)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
typedef PDH_STATUS_ (WINAPI *fn_PdhRemoveCounter)(HANDLE);
typedef PDH_STATUS_ (WINAPI *fn_PdhCollectQueryData)(HANDLE);
typedef PDH_STATUS_ (WINAPI *fn_PdhCollectQueryDataWithTime)(HANDLE, LONGLONG *);
typedef PDH_STATUS_ (WINAPI *fn_PdhCollectQueryDataEx)(HANDLE, DWORD, HANDLE);
typedef PDH_STATUS_ (WINAPI *fn_PdhGetFormattedCounterValue)(HANDLE, DWORD, DWORD *, PDH_FMT_VAL_ *);
typedef PDH_STATUS_ (WINAPI *fn_PdhGetRawCounterValue)(HANDLE, DWORD *, PDH_RAW_VAL_ *);

static struct {
    fn_PdhOpenQueryW Open;
    fn_PdhCloseQuery Close;
    fn_PdhAddCounterW Add;
    fn_PdhRemoveCounter Remove;
    fn_PdhCollectQueryData Collect;
    fn_PdhCollectQueryDataWithTime CollectTime;
    fn_PdhCollectQueryDataEx CollectEx;
    fn_PdhGetFormattedCounterValue GetFmt;
    fn_PdhGetRawCounterValue GetRaw;
} g_pdh;

typedef struct {
    HANDLE q_proc;
    HANDLE q_mem;
    HANDLE c_mem;
    volatile LONG stop;
    volatile LONG errs;
    volatile LONG iters;
} pdh_ctx_t;

static DWORD WINAPI pdh_collector_thread(void *arg)
{
    pdh_ctx_t *ctx = (pdh_ctx_t *)arg;
    for (int i = 0; i < 12; i++) {
        if (g_pdh.Collect(ctx->q_proc) != 0) InterlockedIncrement(&ctx->errs);
        LONGLONG ts = 0;
        if (g_pdh.CollectTime(ctx->q_mem, &ts) != 0 || ts == 0) InterlockedIncrement(&ctx->errs);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static DWORD WINAPI pdh_reader_thread(void *arg)
{
    pdh_ctx_t *ctx = (pdh_ctx_t *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        PDH_FMT_VAL_ fv;
        PDH_RAW_VAL_ rv;
        memset(&fv, 0, sizeof fv);
        memset(&rv, 0, sizeof rv);
        if (g_pdh.GetFmt(ctx->c_mem, 0x00000200u /* PDH_FMT_DOUBLE */, NULL, &fv) != 0)
            InterlockedIncrement(&ctx->errs);
        if (g_pdh.GetRaw(ctx->c_mem, NULL, &rv) != 0)
            InterlockedIncrement(&ctx->errs);
        /* Also churn open/add/remove/close concurrently while /proc collect runs off-lock */
        HANDLE q = NULL, c = NULL;
        if (g_pdh.Open(NULL, 0, &q) == 0 && q) {
            if (g_pdh.Add(q, L"\\System\\Processes", 0, &c) == 0 && c)
                g_pdh.Remove(c);
            g_pdh.Close(q);
        } else {
            InterlockedIncrement(&ctx->errs);
        }
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_pdh_offlock_collect(void)
{
    HMODULE m = LoadLibraryA("pdh.dll");
    CHECK(m != NULL, "LoadLibrary(pdh.dll)");
    if (!m) return;

    g_pdh.Open        = (fn_PdhOpenQueryW)(void *)GetProcAddress(m, "PdhOpenQueryW");
    g_pdh.Close       = (fn_PdhCloseQuery)(void *)GetProcAddress(m, "PdhCloseQuery");
    g_pdh.Add         = (fn_PdhAddCounterW)(void *)GetProcAddress(m, "PdhAddCounterW");
    g_pdh.Remove      = (fn_PdhRemoveCounter)(void *)GetProcAddress(m, "PdhRemoveCounter");
    g_pdh.Collect     = (fn_PdhCollectQueryData)(void *)GetProcAddress(m, "PdhCollectQueryData");
    g_pdh.CollectTime = (fn_PdhCollectQueryDataWithTime)(void *)GetProcAddress(m, "PdhCollectQueryDataWithTime");
    g_pdh.CollectEx   = (fn_PdhCollectQueryDataEx)(void *)GetProcAddress(m, "PdhCollectQueryDataEx");
    g_pdh.GetFmt      = (fn_PdhGetFormattedCounterValue)(void *)GetProcAddress(m, "PdhGetFormattedCounterValue");
    g_pdh.GetRaw      = (fn_PdhGetRawCounterValue)(void *)GetProcAddress(m, "PdhGetRawCounterValue");
    CHECK(g_pdh.Open && g_pdh.Close && g_pdh.Add && g_pdh.Remove && g_pdh.Collect &&
          g_pdh.CollectTime && g_pdh.CollectEx && g_pdh.GetFmt && g_pdh.GetRaw,
          "pdh exports resolved");
    if (!g_pdh.Open || !g_pdh.Collect || !g_pdh.CollectTime || !g_pdh.CollectEx) return;

    /* Empty query: PDH_NO_DATA (0x800007D5) and CollectQueryDataWithTime still writes timestamp */
    HANDLE q_empty = NULL;
    CHECK(g_pdh.Open(NULL, 0, &q_empty) == 0 && q_empty != NULL, "open empty query");
    CHECK((DWORD)g_pdh.Collect(q_empty) == 0x800007D5u, "empty PdhCollectQueryData -> PDH_NO_DATA");
    LONGLONG empty_ts = 0;
    CHECK((DWORD)g_pdh.CollectTime(q_empty, &empty_ts) == 0x800007D5u && empty_ts != 0,
          "empty PdhCollectQueryDataWithTime writes ts=%lld", (long long)empty_ts);
    CHECK(g_pdh.Close(q_empty) == 0, "close empty query");

    /* Concurrent off-lock /proc wildcard collection + reader/lifecycle threads */
    pdh_ctx_t ctx;
    memset(&ctx, 0, sizeof ctx);
    HANDLE c_proc = NULL, c_cpu = NULL;
    CHECK(g_pdh.Open(NULL, 0, &ctx.q_proc) == 0, "open q_proc");
    CHECK(g_pdh.Add(ctx.q_proc, L"\\Process(*)\\Working Set", 0, &c_proc) == 0, "add Process(*)");
    CHECK(g_pdh.Add(ctx.q_proc, L"\\Processor(_Total)\\% Processor Time", 0, &c_cpu) == 0, "add Processor(_Total)");
    CHECK(g_pdh.Open(NULL, 0, &ctx.q_mem) == 0, "open q_mem");
    CHECK(g_pdh.Add(ctx.q_mem, L"\\Memory\\Available Bytes", 0, &ctx.c_mem) == 0, "add Memory\\Available Bytes");
    CHECK(g_pdh.Collect(ctx.q_mem) == 0, "initial collect q_mem");

    HANDLE th[4];
    th[0] = CreateThread(NULL, 0, pdh_collector_thread, &ctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, pdh_collector_thread, &ctx, 0, NULL);
    th[2] = CreateThread(NULL, 0, pdh_reader_thread, &ctx, 0, NULL);
    th[3] = CreateThread(NULL, 0, pdh_reader_thread, &ctx, 0, NULL);
    CHECK(th[0] && th[1] && th[2] && th[3], "spawn 4 PDH threads");

    WaitForMultipleObjects(2, th, TRUE, 15000);
    InterlockedExchange(&ctx.stop, 1);
    WaitForMultipleObjects(2, th + 2, TRUE, 15000);
    for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
    CHECK(ctx.errs == 0 && ctx.iters >= 24,
          "concurrent PDH collect+read errs=%ld iters=%ld", (long)ctx.errs, (long)ctx.iters);

    /* PdhCollectQueryDataEx: immediate signal + periodic bg off-lock collect + clean close */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW for CollectQueryDataEx");
    if (ev) {
        CHECK(g_pdh.CollectEx(ctx.q_mem, 1, ev) == 0, "PdhCollectQueryDataEx(1s)");
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "immediate event signaled");
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "periodic bg collect signaled");
        CloseHandle(ev);
    }
    CHECK(g_pdh.Close(ctx.q_mem) == 0, "close q_mem (joins bg thread)");
    CHECK(g_pdh.Close(ctx.q_proc) == 0, "close q_proc");
}

int main(void)
{
    test_msi_scaling_and_durability();
    test_perflib_scaling_and_long_name();
    test_pdh_offlock_collect();
    printf("test_h34_p1_sc_msi_perf_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H34_P1_SC_MSI_PERF_1440 OK\n");
    return g_fail ? 1 : 0;
}
