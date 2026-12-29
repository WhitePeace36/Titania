/*
 * Bug Hunt 32 P1/P2 Scaling regression & correctness test (w1440-h32-scale-core):
 *   1. H32-SC-01 (src/file_path.cpp): ADS open (:Zone.Identifier), FindFirstStreamW, and
 *      GetFileInformationByHandleEx(FileStreamInfo) scaling across 1000 files + case-insensitive
 *      ADS parity & sorted enumeration after creating real named streams.
 *   2. H32-SC-02 (src/esent.cpp): O(log N) incremental index maintenance across non-append
 *      interleaved Seek+Insert, key-changing Replace (incl. IgnoreNull), interleaved Move/Seek+Delete,
 *      secondary descending index, GetRecordPosition/GotoPosition/IndexRecordCount, and O(1)
 *      per-cursor JetRollback restoration across 200 cursors.
 *   3. H32-SC-07 (src/registry.cpp): O(W) single-pass compaction on watch firing (notify,
 *      notify_deleted, handle close) across 2000 simultaneous watches with unaffected watches intact.
 *   4. H32-SC-07 (src/crypt32.cpp): O(N) cert-store reg_load deduplication + O(V+E) collection
 *      store DAG cycle detection (coll_contains).
 *   5. H32-SC-08 (src/msxml.cpp): O(N) XSLPattern delimiter matching on pathological unmatched/nested
 *      brackets, parens, and built-in funcs + exact XSLPattern query parity.
 *   6. H32-SC-08 (src/propsys.cpp): O(N) PropertyChangeArrayImpl destructor across 15,000 items
 *      preserving exact front-to-back Release() order.
 */
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <msxml6.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [L%d]: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

static ULONGLONG now_ms(void) { return GetTickCount64(); }

/* ============================================================================
 * 1. H32-SC-01: file_path.cpp ADS scaling + case-insensitive parity
 * ============================================================================ */
typedef struct {
    LARGE_INTEGER StreamSize;
    WCHAR cStreamName[296];
} TT_FIND_STREAM_DATAW;

typedef HANDLE (WINAPI *pfn_FindFirstStreamW)(LPCWSTR, DWORD, LPVOID, DWORD);
typedef BOOL   (WINAPI *pfn_FindNextStreamW)(HANDLE, LPVOID);

static void test_file_path_ads_scaling(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_FindFirstStreamW pFindFirstStreamW = (pfn_FindFirstStreamW)GetProcAddress(k32, "FindFirstStreamW");
    pfn_FindNextStreamW pFindNextStreamW = (pfn_FindNextStreamW)GetProcAddress(k32, "FindNextStreamW");
    CHECK(pFindFirstStreamW && pFindNextStreamW, "FindFirstStreamW/FindNextStreamW resolved");
    if (!pFindFirstStreamW || !pFindNextStreamW) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], path[MAX_PATH + 64];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%stt_h32_ads_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW ADS dir");

    const int N = 1000;
    for (int i = 0; i < N; i++) {
        wsprintfW(path, L"%s\\f%04d.txt", dir, i);
        HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(h, "abc", 3, &w, NULL);
            CloseHandle(h);
        } else {
            CHECK(0, "create file %d", i);
            break;
        }
    }

    /* Probe :Zone.Identifier on all N files + FindFirstStreamW + FileStreamInfo on 500 files */
    ULONGLONG t0 = now_ms();
    int zone_ok = 0, ffs_ok = 0, fsi_ok = 0;
    BYTE fsi_buf[512];
    for (int i = 0; i < N; i++) {
        wsprintfW(path, L"%s\\f%04d.txt:Zone.Identifier", dir, i);
        SetLastError(0);
        HANDLE hz = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hz == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND) zone_ok++;
        else if (hz != INVALID_HANDLE_VALUE) CloseHandle(hz);

        if (i < 500) {
            wsprintfW(path, L"%s\\f%04d.txt", dir, i);
            TT_FIND_STREAM_DATAW sd;
            memset(&sd, 0, sizeof(sd));
            HANDLE hf = pFindFirstStreamW(path, 0 /* FindStreamInfoStandard */, &sd, 0);
            if (hf != INVALID_HANDLE_VALUE) {
                if (wcscmp(sd.cStreamName, L"::$DATA") == 0 && sd.StreamSize.QuadPart == 3 &&
                    !pFindNextStreamW(hf, &sd) && GetLastError() == ERROR_HANDLE_EOF)
                    ffs_ok++;
                FindClose(hf);
            }
            HANDLE hb = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (hb != INVALID_HANDLE_VALUE) {
                if (GetFileInformationByHandleEx(hb, FileStreamInfo, fsi_buf, sizeof(fsi_buf))) {
                    FILE_STREAM_INFO *si = (FILE_STREAM_INFO *)fsi_buf;
                    if (si->NextEntryOffset == 0 && si->StreamSize.QuadPart == 3 &&
                        si->StreamNameLength == 7 * sizeof(WCHAR) &&
                        memcmp(si->StreamName, L"::$DATA", 7 * sizeof(WCHAR)) == 0)
                        fsi_ok++;
                }
                CloseHandle(hb);
            }
        }
    }
    ULONGLONG dt = now_ms() - t0;
    CHECK(zone_ok == N, "Zone.Identifier probes: got %d want %d", zone_ok, N);
    CHECK(ffs_ok == 500, "FindFirstStreamW probes: got %d want 500", ffs_ok);
    CHECK(fsi_ok == 500, "FileStreamInfo probes: got %d want 500", fsi_ok);
    CHECK(dt < 5000, "ADS scan scaling took %llu ms (expected < 5000 ms)", (unsigned long long)dt);

    /* Now create real named streams on f0500.txt AFTER the directory is cached, and verify parity */
    wsprintfW(path, L"%s\\f0500.txt:MyStream", dir);
    HANDLE hs = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateFileW f0500.txt:MyStream");
    if (hs != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        CHECK(WriteFile(hs, "hello_ads", 9, &w, NULL) && w == 9, "WriteFile MyStream");
        CloseHandle(hs);
    }

    /* Case-insensitive open of existing stream */
    wsprintfW(path, L"%s\\f0500.txt:mystream", dir);
    hs = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "case-insensitive open f0500.txt:mystream");
    if (hs != INVALID_HANDLE_VALUE) {
        char buf[32] = {0};
        DWORD r = 0;
        CHECK(ReadFile(hs, buf, sizeof(buf) - 1, &r, NULL) && r == 9 && strcmp(buf, "hello_ads") == 0,
              "ReadFile mystream got '%s' len %lu", buf, (unsigned long)r);
        CloseHandle(hs);
    }

    /* Create a second stream that sorts before MyStream */
    wsprintfW(path, L"%s\\f0500.txt:AlphaStream", dir);
    hs = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateFileW f0500.txt:AlphaStream");
    if (hs != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hs, "12345", 5, &w, NULL);
        CloseHandle(hs);
    }

    /* FindFirstStreamW must enumerate ::$DATA, :AlphaStream:$DATA, :MyStream:$DATA in sorted order */
    wsprintfW(path, L"%s\\f0500.txt", dir);
    TT_FIND_STREAM_DATAW sd;
    memset(&sd, 0, sizeof(sd));
    HANDLE hf = pFindFirstStreamW(path, 0, &sd, 0);
    CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstStreamW on file with ADS");
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(wcscmp(sd.cStreamName, L"::$DATA") == 0 && sd.StreamSize.QuadPart == 3, "stream 0");
        CHECK(pFindNextStreamW(hf, &sd) && wcscmp(sd.cStreamName, L":AlphaStream:$DATA") == 0 && sd.StreamSize.QuadPart == 5,
              "stream 1 got '%ls'", sd.cStreamName);
        CHECK(pFindNextStreamW(hf, &sd) && wcscmp(sd.cStreamName, L":MyStream:$DATA") == 0 && sd.StreamSize.QuadPart == 9,
              "stream 2 got '%ls'", sd.cStreamName);
        CHECK(!pFindNextStreamW(hf, &sd) && GetLastError() == ERROR_HANDLE_EOF, "stream EOF");
        FindClose(hf);
    }

    /* FileStreamInfo must enumerate the same 3 streams */
    HANDLE hb = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hb != INVALID_HANDLE_VALUE, "open f0500.txt for FileStreamInfo");
    if (hb != INVALID_HANDLE_VALUE) {
        BYTE big_buf[1024];
        memset(big_buf, 0, sizeof(big_buf));
        CHECK(GetFileInformationByHandleEx(hb, FileStreamInfo, big_buf, sizeof(big_buf)), "FileStreamInfo with ADS");
        FILE_STREAM_INFO *si = (FILE_STREAM_INFO *)big_buf;
        int count = 0;
        const WCHAR *want_names[3] = { L"::$DATA", L":AlphaStream:$DATA", L":MyStream:$DATA" };
        LONGLONG want_sizes[3] = { 3, 5, 9 };
        for (;;) {
            if (count < 3) {
                size_t wl = wcslen(want_names[count]) * sizeof(WCHAR);
                CHECK(si->StreamNameLength == wl && memcmp(si->StreamName, want_names[count], wl) == 0 &&
                      si->StreamSize.QuadPart == want_sizes[count],
                      "FileStreamInfo entry %d mismatch", count);
            }
            count++;
            if (si->NextEntryOffset == 0) break;
            si = (FILE_STREAM_INFO *)((BYTE *)si + si->NextEntryOffset);
        }
        CHECK(count == 3, "FileStreamInfo count=%d want 3", count);
        CloseHandle(hb);
    }

    /* Cleanup */
    for (int i = 0; i < N; i++) {
        wsprintfW(path, L"%s\\f%04d.txt", dir, i);
        DeleteFileW(path);
    }
    RemoveDirectoryW(dir);
}

/* ============================================================================
 * 2. H32-SC-02: esent.cpp O(log N) incremental index & O(1) rollback cursors
 * ============================================================================ */
typedef struct {
    ULONG cbStruct, columnid, coltyp;
    USHORT wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} JCOLDEF;

typedef struct {
    ULONG cbStruct;
    ULONG centriesLT;
    ULONG centriesInRange;
    ULONG centriesTotal;
} JRECPOS;

typedef LONG (WINAPI *j_create_inst_t)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *j_init_t)(ULONG_PTR *);
typedef LONG (WINAPI *j_term_t)(ULONG_PTR);
typedef LONG (WINAPI *j_begin_ses_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *j_end_ses_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *j_create_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *j_close_db_t)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *j_create_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *j_open_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *j_close_tbl_t)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *j_add_col_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JCOLDEF *, const void *, ULONG, ULONG *);
typedef LONG (WINAPI *j_create_idx_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
typedef LONG (WINAPI *j_set_idx_t)(ULONG_PTR, ULONG_PTR, const WCHAR *);
typedef LONG (WINAPI *j_tx_t)(ULONG_PTR);
typedef LONG (WINAPI *j_commit_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *j_rollback_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *j_prep_t)(ULONG_PTR, ULONG_PTR, ULONG);
typedef LONG (WINAPI *j_set_col_t)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
typedef LONG (WINAPI *j_update_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
typedef LONG (WINAPI *j_delete_t)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *j_make_key_t)(ULONG_PTR, ULONG_PTR, const void *, ULONG, ULONG);
typedef LONG (WINAPI *j_seek_t)(ULONG_PTR, ULONG_PTR, ULONG);
typedef LONG (WINAPI *j_move_t)(ULONG_PTR, ULONG_PTR, LONG, ULONG);
typedef LONG (WINAPI *j_ret_col_t)(ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, void *);
typedef LONG (WINAPI *j_get_pos_t)(ULONG_PTR, ULONG_PTR, JRECPOS *, ULONG);
typedef LONG (WINAPI *j_goto_pos_t)(ULONG_PTR, ULONG_PTR, JRECPOS *);
typedef LONG (WINAPI *j_idx_cnt_t)(ULONG_PTR, ULONG_PTR, ULONG *, ULONG);

static void test_esent_index_and_rollback_scaling(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL, "LoadLibrary esent.dll");
    if (!m) return;

#define JP(t, n) t f_##n = (t)GetProcAddress(m, #n); CHECK(f_##n != NULL, "GetProcAddress %s", #n)
    JP(j_create_inst_t, JetCreateInstanceW);
    JP(j_init_t, JetInit);
    JP(j_term_t, JetTerm);
    JP(j_begin_ses_t, JetBeginSessionW);
    JP(j_end_ses_t, JetEndSession);
    JP(j_create_db_t, JetCreateDatabaseW);
    JP(j_close_db_t, JetCloseDatabase);
    JP(j_create_tbl_t, JetCreateTableW);
    JP(j_open_tbl_t, JetOpenTableW);
    JP(j_close_tbl_t, JetCloseTable);
    JP(j_add_col_t, JetAddColumnW);
    JP(j_create_idx_t, JetCreateIndexW);
    JP(j_set_idx_t, JetSetCurrentIndexW);
    JP(j_tx_t, JetBeginTransaction);
    JP(j_commit_t, JetCommitTransaction);
    JP(j_rollback_t, JetRollback);
    JP(j_prep_t, JetPrepareUpdate);
    JP(j_set_col_t, JetSetColumn);
    JP(j_update_t, JetUpdate);
    JP(j_delete_t, JetDelete);
    JP(j_make_key_t, JetMakeKey);
    JP(j_seek_t, JetSeek);
    JP(j_move_t, JetMove);
    JP(j_ret_col_t, JetRetrieveColumn);
    JP(j_get_pos_t, JetGetRecordPosition);
    JP(j_goto_pos_t, JetGotoPosition);
    JP(j_idx_cnt_t, JetIndexRecordCount);
#undef JP

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%stt_h32_ese_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    wsprintfW(dbpath, L"%s\\scale.edb", dir);
    DeleteFileW(dbpath);

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0;
    CHECK(f_JetCreateInstanceW(&inst, L"h32scale") == 0, "JetCreateInstanceW");
    CHECK(f_JetInit(&inst) == 0, "JetInit");
    CHECK(f_JetBeginSessionW(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");
    CHECK(f_JetCreateDatabaseW(ses, dbpath, NULL, &dbid, 0) == 0, "JetCreateDatabaseW");
    CHECK(f_JetCreateTableW(ses, dbid, L"items", 16, 100, &tbl) == 0, "JetCreateTableW");

    JCOLDEF cd = { sizeof(cd), 0, 4 /* JET_coltypLong */, 0, 0, 0, 0, 4, 0 };
    ULONG c_key = 0, c_sec = 0, c_opt = 0, c_val = 0;
    CHECK(f_JetAddColumnW(ses, tbl, L"key", &cd, NULL, 0, &c_key) == 0, "add key col");
    CHECK(f_JetAddColumnW(ses, tbl, L"sec", &cd, NULL, 0, &c_sec) == 0, "add sec col");
    CHECK(f_JetAddColumnW(ses, tbl, L"opt", &cd, NULL, 0, &c_opt) == 0, "add opt col");
    CHECK(f_JetAddColumnW(ses, tbl, L"val", &cd, NULL, 0, &c_val) == 0, "add val col");

    const WCHAR idx_pk[]  = L"+key\0";
    const WCHAR idx_sec[] = L"-sec\0";
    const WCHAR idx_opt[] = L"+opt\0";
    CHECK(f_JetCreateIndexW(ses, tbl, L"pk",  0x00000002u /* Primary */, idx_pk,  sizeof(idx_pk),  100) == 0, "create pk");
    CHECK(f_JetCreateIndexW(ses, tbl, L"sec", 0, idx_sec, sizeof(idx_sec), 100) == 0, "create sec");
    CHECK(f_JetCreateIndexW(ses, tbl, L"opt", 0x00000008u /* IgnoreNull */, idx_opt, sizeof(idx_opt), 100) == 0, "create opt");

    /* Interleaved non-append Seek + Insert across 2000 scrambled keys inside a transaction */
    const int N = 2000;
    int32_t *keys = (int32_t *)malloc(N * sizeof(int32_t));
    CHECK(keys != NULL, "alloc keys");
    ULONGLONG t0 = now_ms();
    CHECK(f_JetBeginTransaction(ses) == 0, "begin tx insert");
    for (int i = 0; i < N; i++) {
        /* Bijective permutation over [0, N) using prime step (guarantees non-monotonic keys) */
        int32_t k = (int32_t)(((uint32_t)i * 7919u + 137u) % (uint32_t)N);
        keys[i] = k;
        int32_t s = k * 3;
        int32_t v = k * 10 + 7;
        /* Interleave JetSeek on pk before every insert to trigger old O(N^2 log N) rebuild */
        f_JetMakeKey(ses, tbl, &k, sizeof(k), 1 /* NewKey */);
        LONG sr = f_JetSeek(ses, tbl, 1 /* SeekEQ */);
        CHECK(sr == -1601 /* JET_errRecordNotFound */, "pre-insert seek miss for %d (got %ld)", k, (long)sr);

        CHECK(f_JetPrepareUpdate(ses, tbl, 0 /* Insert */) == 0, "prep insert");
        f_JetSetColumn(ses, tbl, c_key, &k, sizeof(k), 0, NULL);
        f_JetSetColumn(ses, tbl, c_sec, &s, sizeof(s), 0, NULL);
        if ((k & 1) == 0) f_JetSetColumn(ses, tbl, c_opt, &k, sizeof(k), 0, NULL);
        f_JetSetColumn(ses, tbl, c_val, &v, sizeof(v), 0, NULL);
        CHECK(f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0, "JetUpdate insert");
    }
    CHECK(f_JetCommitTransaction(ses, 0) == 0, "commit tx insert");
    ULONGLONG dt_ins = now_ms() - t0;
    CHECK(dt_ins < 5000, "ESENT 2000 non-append Seek+Insert took %llu ms (< 5000)", (unsigned long long)dt_ins);

    /* Verify exact ascending order on primary index */
    CHECK(f_JetSetCurrentIndexW(ses, tbl, L"pk") == 0, "set index pk");
    ULONG cnt = 0;
    CHECK(f_JetIndexRecordCount(ses, tbl, &cnt, 0) == 0 && cnt == (ULONG)N, "pk count=%lu want %d", (unsigned long)cnt, N);
    CHECK(f_JetMove(ses, tbl, (LONG)0x80000000u /* MoveFirst */, 0) == 0, "pk MoveFirst");
    for (int i = 0; i < N; i++) {
        int32_t k = -1;
        ULONG act = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &k, sizeof(k), &act, 0, NULL) == 0 && k == i,
              "pk order[%d] got %d", i, k);
        if (i + 1 < N) CHECK(f_JetMove(ses, tbl, 1, 0) == 0, "pk MoveNext %d", i);
    }

    /* Verify Seek EQ/GE/GT/LE/LT & GetRecordPosition / GotoPosition */
    int32_t target = 1234;
    f_JetMakeKey(ses, tbl, &target, sizeof(target), 1);
    CHECK(f_JetSeek(ses, tbl, 1 /* EQ */) == 0, "SeekEQ 1234");
    JRECPOS rp = { sizeof(rp), 0, 0, 0 };
    CHECK(f_JetGetRecordPosition(ses, tbl, &rp, sizeof(rp)) == 0 && rp.centriesLT == 1234 && rp.centriesTotal == (ULONG)N,
          "GetRecordPosition LT=%lu total=%lu", (unsigned long)rp.centriesLT, (unsigned long)rp.centriesTotal);
    rp.centriesLT = 500;
    rp.centriesTotal = (ULONG)N;
    CHECK(f_JetGotoPosition(ses, tbl, &rp) == 0, "GotoPosition 500");
    int32_t got_k = -1;
    ULONG act = 0;
    CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got_k, sizeof(got_k), &act, 0, NULL) == 0 && got_k == 500,
          "GotoPosition landed on %d want 500", got_k);

    /* Verify secondary descending index order */
    CHECK(f_JetSetCurrentIndexW(ses, tbl, L"sec") == 0, "set index sec");
    CHECK(f_JetMove(ses, tbl, (LONG)0x80000000u, 0) == 0, "sec MoveFirst");
    int32_t prev_s = 0x7fffffff;
    int sec_cnt = 0;
    do {
        int32_t s = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl, c_sec, &s, sizeof(s), &act, 0, NULL) == 0 && s < prev_s,
              "sec descending %d >= %d", s, prev_s);
        prev_s = s;
        sec_cnt++;
    } while (f_JetMove(ses, tbl, 1, 0) == 0);
    CHECK(sec_cnt == N, "sec count=%d want %d", sec_cnt, N);

    /* Verify IgnoreNull index initially has N/2 rows (even keys) */
    CHECK(f_JetSetCurrentIndexW(ses, tbl, L"opt") == 0, "set index opt");
    CHECK(f_JetIndexRecordCount(ses, tbl, &cnt, 0) == 0 && cnt == (ULONG)(N / 2),
          "opt count=%lu want %d", (unsigned long)cnt, N / 2);

    /* Key-changing Replace: flip opt NULL/non-NULL and shift sec on 200 rows */
    CHECK(f_JetSetCurrentIndexW(ses, tbl, L"pk") == 0, "set pk for replace");
    CHECK(f_JetBeginTransaction(ses) == 0, "begin tx replace");
    for (int i = 0; i < 200; i++) {
        int32_t k = i;
        f_JetMakeKey(ses, tbl, &k, sizeof(k), 1);
        CHECK(f_JetSeek(ses, tbl, 1) == 0, "seek replace %d", k);
        CHECK(f_JetPrepareUpdate(ses, tbl, 2 /* Replace */) == 0, "prep replace");
        int32_t new_s = -k - 10;
        f_JetSetColumn(ses, tbl, c_sec, &new_s, sizeof(new_s), 0, NULL);
        if ((k & 1) == 0) {
            /* Clear opt (remove from IgnoreNull index) */
            f_JetSetColumn(ses, tbl, c_opt, NULL, 0, 0, NULL);
        } else {
            /* Populate opt (add into IgnoreNull index) */
            int32_t ov = k + 50000;
            f_JetSetColumn(ses, tbl, c_opt, &ov, sizeof(ov), 0, NULL);
        }
        CHECK(f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0, "commit replace %d", k);
    }
    CHECK(f_JetCommitTransaction(ses, 0) == 0, "commit tx replace");

    /* opt count stays N/2 (100 removed, 100 added), last entry is 50199 */
    CHECK(f_JetSetCurrentIndexW(ses, tbl, L"opt") == 0, "set opt after replace");
    CHECK(f_JetIndexRecordCount(ses, tbl, &cnt, 0) == 0 && cnt == (ULONG)(N / 2),
          "opt count after replace=%lu want %d", (unsigned long)cnt, N / 2);
    CHECK(f_JetMove(ses, tbl, (LONG)0x7fffffff /* MoveLast */, 0) == 0, "opt MoveLast");
    int32_t last_opt = 0;
    CHECK(f_JetRetrieveColumn(ses, tbl, c_opt, &last_opt, sizeof(last_opt), &act, 0, NULL) == 0 && last_opt == 50199,
          "opt MoveLast got %d want 50199", last_opt);

    /* Interleaved Seek + Delete across 1000 odd keys */
    CHECK(f_JetSetCurrentIndexW(ses, tbl, L"pk") == 0, "set pk for delete");
    t0 = now_ms();
    CHECK(f_JetBeginTransaction(ses) == 0, "begin tx delete");
    for (int i = 1; i < N; i += 2) {
        int32_t k = i;
        f_JetMakeKey(ses, tbl, &k, sizeof(k), 1);
        CHECK(f_JetSeek(ses, tbl, 1) == 0, "seek del %d", k);
        CHECK(f_JetDelete(ses, tbl) == 0, "delete %d", k);
        /* Verify Move(+1) from deleted cursor lands on next even key (when < N-1) */
        if (i + 1 < N) {
            CHECK(f_JetMove(ses, tbl, 1, 0) == 0, "move+1 after del %d", k);
            int32_t nk = -1;
            CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &nk, sizeof(nk), &act, 0, NULL) == 0 && nk == i + 1,
                  "after del %d move+1 got %d want %d", k, nk, i + 1);
        }
    }
    CHECK(f_JetCommitTransaction(ses, 0) == 0, "commit tx delete");
    ULONGLONG dt_del = now_ms() - t0;
    CHECK(dt_del < 5000, "ESENT 1000 interleaved Seek+Delete took %llu ms (< 5000)", (unsigned long long)dt_del);
    CHECK(f_JetMove(ses, tbl, (LONG)0x80000000u, 0) == 0, "pk MoveFirst after del");
    CHECK(f_JetIndexRecordCount(ses, tbl, &cnt, 0) == 0 && cnt == (ULONG)(N / 2),
          "pk count after del=%lu want %d", (unsigned long)cnt, N / 2);

    /* Rollback scaling + cursor restoration across 200 open cursors */
    const int NC = 200;
    ULONG_PTR curs[200];
    int32_t cur_keys[200];
    for (int i = 0; i < NC; i++) {
        CHECK(f_JetOpenTableW(ses, dbid, L"items", NULL, 0, 0, &curs[i]) == 0, "open cursor %d", i);
        int32_t k = i * 2; /* even keys are still live */
        cur_keys[i] = k;
        f_JetMakeKey(ses, curs[i], &k, sizeof(k), 1);
        CHECK(f_JetSeek(ses, curs[i], 1) == 0, "position cursor %d on key %d", i, k);
    }

    CHECK(f_JetBeginTransaction(ses) == 0, "begin rollback tx");
    /* Mutate: insert 100 rows, update 50 rows, delete 50 rows (including cursors 0..49!) */
    for (int i = 0; i < 100; i++) {
        int32_t k = 10000 + i;
        f_JetPrepareUpdate(ses, tbl, 0);
        f_JetSetColumn(ses, tbl, c_key, &k, sizeof(k), 0, NULL);
        f_JetSetColumn(ses, tbl, c_val, &k, sizeof(k), 0, NULL);
        f_JetUpdate(ses, tbl, NULL, 0, NULL);
    }
    for (int i = 0; i < 50; i++) {
        int32_t k = i * 2;
        f_JetMakeKey(ses, tbl, &k, sizeof(k), 1);
        CHECK(f_JetSeek(ses, tbl, 1) == 0, "seek pre-rb del %d", k);
        CHECK(f_JetDelete(ses, tbl) == 0, "pre-rb del %d", k);
    }
    for (int i = 50; i < 100; i++) {
        int32_t k = i * 2, nv = -9999;
        f_JetMakeKey(ses, tbl, &k, sizeof(k), 1);
        CHECK(f_JetSeek(ses, tbl, 1) == 0, "seek pre-rb rep %d", k);
        CHECK(f_JetPrepareUpdate(ses, tbl, 2) == 0, "prep pre-rb rep");
        f_JetSetColumn(ses, tbl, c_val, &nv, sizeof(nv), 0, NULL);
        CHECK(f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0, "pre-rb rep %d", k);
    }

    t0 = now_ms();
    CHECK(f_JetRollback(ses, 0) == 0, "JetRollback");
    ULONGLONG dt_rb = now_ms() - t0;
    CHECK(dt_rb < 3000, "ESENT JetRollback with 200 cursors took %llu ms (< 3000)", (unsigned long long)dt_rb);

    /* Every single cursor must be restored to its exact original key & value! */
    for (int i = 0; i < NC; i++) {
        int32_t k = -1, v = -1;
        CHECK(f_JetRetrieveColumn(ses, curs[i], c_key, &k, sizeof(k), &act, 0, NULL) == 0 && k == cur_keys[i],
              "cursor %d restored key=%d want %d", i, k, cur_keys[i]);
        CHECK(f_JetRetrieveColumn(ses, curs[i], c_val, &v, sizeof(v), &act, 0, NULL) == 0 && v == cur_keys[i] * 10 + 7,
              "cursor %d restored val=%d want %d", i, v, cur_keys[i] * 10 + 7);
        f_JetCloseTable(ses, curs[i]);
    }

    free(keys);
    f_JetCloseTable(ses, tbl);
    f_JetCloseDatabase(ses, dbid, 0);
    f_JetEndSession(ses, 0);
    f_JetTerm(inst);
    DeleteFileW(dbpath);
    RemoveDirectoryW(dir);
}

/* ============================================================================
 * 3. H32-SC-07: registry.cpp O(W) single-pass watch compaction
 * ============================================================================ */
static void test_registry_watch_compaction(void)
{
    WCHAR root_path[128], sub_path[160], other_path[160];
    wsprintfW(root_path, L"Software\\TitaniaTest_H32_Reg_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfW(sub_path, L"%s\\Sub", root_path);
    wsprintfW(other_path, L"%s\\Other", root_path);

    HKEY hRoot = NULL, hSub = NULL, hOther = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hRoot, NULL) == ERROR_SUCCESS, "create hRoot");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, sub_path,  0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hSub,  NULL) == ERROR_SUCCESS, "create hSub");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, other_path,0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hOther,NULL) == ERROR_SUCCESS, "create hOther");

    const int NW = 2000;
    const int NO = 50;
    HANDLE *ev_fire = (HANDLE *)calloc(NW, sizeof(HANDLE));
    HANDLE *ev_stay = (HANDLE *)calloc(NO, sizeof(HANDLE));
    for (int i = 0; i < NW; i++) {
        ev_fire[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        LONG rc = RegNotifyChangeKeyValue(hRoot, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev_fire[i], TRUE);
        if (rc != ERROR_SUCCESS) { CHECK(0, "RegNotifyChangeKeyValue fire[%d] rc=%ld", i, (long)rc); break; }
    }
    for (int i = 0; i < NO; i++) {
        ev_stay[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        LONG rc = RegNotifyChangeKeyValue(hOther, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev_stay[i], TRUE);
        if (rc != ERROR_SUCCESS) { CHECK(0, "RegNotifyChangeKeyValue stay[%d] rc=%ld", i, (long)rc); break; }
    }

    ULONGLONG t0 = now_ms();
    DWORD val = 42;
    CHECK(RegSetValueExW(hRoot, L"Trigger", 0, REG_DWORD, (const BYTE *)&val, sizeof(val)) == ERROR_SUCCESS, "RegSetValueExW trigger");
    ULONGLONG dt = now_ms() - t0;
    CHECK(dt < 3000, "2000 registry watches fired in %llu ms (< 3000)", (unsigned long long)dt);

    int fired_cnt = 0, stay_unsig = 0;
    for (int i = 0; i < NW; i++) {
        if (WaitForSingleObject(ev_fire[i], 0) == WAIT_OBJECT_0) fired_cnt++;
        CloseHandle(ev_fire[i]);
    }
    for (int i = 0; i < NO; i++) {
        if (WaitForSingleObject(ev_stay[i], 0) == WAIT_TIMEOUT) stay_unsig++;
    }
    CHECK(fired_cnt == NW, "fired watches=%d want %d", fired_cnt, NW);
    CHECK(stay_unsig == NO, "unrelated watches still unsignaled=%d want %d", stay_unsig, NO);

    /* Test notify_deleted compaction (500 watches on hSub) */
    const int ND = 500;
    HANDLE *ev_del = (HANDLE *)calloc(ND, sizeof(HANDLE));
    for (int i = 0; i < ND; i++) {
        ev_del[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        RegNotifyChangeKeyValue(hSub, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev_del[i], TRUE);
    }
    CHECK(RegDeleteKeyW(HKEY_CURRENT_USER, sub_path) == ERROR_SUCCESS, "RegDeleteKeyW hSub");
    int del_cnt = 0;
    for (int i = 0; i < ND; i++) {
        if (WaitForSingleObject(ev_del[i], 0) == WAIT_OBJECT_0) del_cnt++;
        CloseHandle(ev_del[i]);
    }
    CHECK(del_cnt == ND, "deleted-key watches fired=%d want %d", del_cnt, ND);

    /* Closing hOther must fire all NO remaining watches (tt_reg_key_closed compaction) */
    RegCloseKey(hOther);
    int closed_cnt = 0;
    for (int i = 0; i < NO; i++) {
        if (WaitForSingleObject(ev_stay[i], 0) == WAIT_OBJECT_0) closed_cnt++;
        CloseHandle(ev_stay[i]);
    }
    CHECK(closed_cnt == NO, "handle-close watches fired=%d want %d", closed_cnt, NO);

    free(ev_fire);
    free(ev_stay);
    free(ev_del);
    RegCloseKey(hSub);
    RegCloseKey(hRoot);
    RegDeleteKeyW(HKEY_CURRENT_USER, other_path);
    RegDeleteKeyW(HKEY_CURRENT_USER, root_path);
}

/* ============================================================================
 * 4. H32-SC-07: crypt32.cpp collection DAG cycle check + reg_load dedup
 * ============================================================================ */
static void test_crypt32_scaling(void)
{
    /* 4a: Dense 120-node collection DAG (would blow up without visited set, quadratic with vector visited) */
    const int NS = 120;
    HCERTSTORE stores[120];
    for (int i = 0; i < NS; i++) {
        stores[i] = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
        CHECK(stores[i] != NULL, "open coll %d", i);
    }
    ULONGLONG t0 = now_ms();
    for (int i = 0; i < NS - 1; i++) {
        CHECK(CertAddStoreToCollection(stores[i], stores[i + 1], 0, 0), "add edge %d->%d", i, i + 1);
        if (i + 2 < NS)
            CHECK(CertAddStoreToCollection(stores[i], stores[i + 2], 0, 0), "add diamond edge %d->%d", i, i + 2);
    }
    /* Closing cycle (leaf -> root) must be rejected with E_INVALIDARG */
    SetLastError(0);
    BOOL cyc = CertAddStoreToCollection(stores[NS - 1], stores[0], 0, 0);
    CHECK(!cyc && GetLastError() == (DWORD)E_INVALIDARG, "cycle rejected (cyc=%d gle=0x%lx)", cyc, (unsigned long)GetLastError());
    ULONGLONG dt = now_ms() - t0;
    CHECK(dt < 3000, "120-node collection DAG + cycle check took %llu ms (< 3000)", (unsigned long long)dt);
    for (int i = 0; i < NS; i++) CertCloseStore(stores[i], 0);

    /* 4b: Registry-backed cert store load with 100 distinct certs */
    BYTE name_buf[128];
    DWORD name_cb = sizeof(name_buf);
    CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=tt_h32_cert_0000", CERT_X500_NAME_STR, NULL, name_buf, &name_cb, NULL), "CertStrToNameA");
    CERT_NAME_BLOB subj = { name_cb, name_buf };
    PCCERT_CONTEXT tmpl = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(tmpl != NULL, "CertCreateSelfSignCertificate template");
    if (!tmpl) return;

    BYTE *der = (BYTE *)malloc(tmpl->cbCertEncoded);
    memcpy(der, tmpl->pbCertEncoded, tmpl->cbCertEncoded);
    DWORD der_len = tmpl->cbCertEncoded;
    /* Locate SerialNumber bytes inside DER to mutate per-cert without changing ASN.1 lengths */
    int mark_off = -1;
    DWORD sn_len = tmpl->pCertInfo->SerialNumber.cbData;
    const BYTE *sn_ptr = tmpl->pCertInfo->SerialNumber.pbData;
    if (sn_ptr && sn_len >= 4) {
        /* Note: Windows CRYPT_INTEGER_BLOB is little-endian; DER stores big-endian */
        BYTE be[4] = { sn_ptr[sn_len - 1], sn_ptr[sn_len - 2], sn_ptr[sn_len - 3], sn_ptr[sn_len - 4] };
        for (DWORD i = 0; i + 4 <= der_len; i++) {
            if (memcmp(der + i, be, 4) == 0) { mark_off = (int)i; break; }
        }
    }
    CHECK(mark_off >= 0, "found SerialNumber in DER (sn_len=%lu)", (unsigned long)sn_len);

    WCHAR reg_path[128];
    wsprintfW(reg_path, L"Software\\TitaniaTest_H32_Crypt_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, reg_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "create cert reg key");
    HCERTSTORE rstore = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, hk);
    CHECK(rstore != NULL, "CertOpenStore REG write");
    const int NCERTS = 100;
    if (rstore && mark_off >= 0) {
        for (int i = 0; i < NCERTS; i++) {
            /* Keep MSB non-zero and < 0x80 so DER INTEGER encoding remains canonical and same length */
            der[mark_off + 0] = 0x11;
            der[mark_off + 1] = 0x22;
            der[mark_off + 2] = (BYTE)((i >> 8) & 0xFF);
            der[mark_off + 3] = (BYTE)(i & 0xFF);
            CHECK(CertAddEncodedCertificateToStore(rstore, X509_ASN_ENCODING, der, der_len, CERT_STORE_ADD_REPLACE_EXISTING, NULL),
                  "add cert %d", i);
        }
        CertCloseStore(rstore, 0);

        /* Reopen from registry and verify exact count */
        HCERTSTORE rstore2 = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, CERT_STORE_READONLY_FLAG, hk);
        CHECK(rstore2 != NULL, "CertOpenStore REG reload");
        if (rstore2) {
            int loaded = 0;
            PCCERT_CONTEXT cur = NULL;
            while ((cur = CertEnumCertificatesInStore(rstore2, cur)) != NULL) loaded++;
            CHECK(loaded == NCERTS, "reloaded reg certs=%d want %d", loaded, NCERTS);
            CertCloseStore(rstore2, 0);
        }
    }
    free(der);
    CertFreeCertificateContext(tmpl);
    RegCloseKey(hk);
    RegDeleteTreeW(HKEY_CURRENT_USER, reg_path);
}

/* ============================================================================
 * 5. H32-SC-08: msxml.cpp O(N) XSLPattern delimiter matching
 * ============================================================================ */
static void test_msxml_xslpattern_scaling(void)
{
    static const GUID clsid_doc30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&clsid_doc30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument.3.0 hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    IXMLDOMDocument2_put_async(doc, VARIANT_FALSE);
    BSTR xml = SysAllocString(L"<root><item a='1'>one</item><item a='2'>two</item></root>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    CHECK(IXMLDOMDocument2_loadXML(doc, xml, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML");
    SysFreeString(xml);

    BSTR pname = SysAllocString(L"SelectionLanguage");
    VARIANT pval;
    VariantInit(&pval);
    pval.vt = VT_BSTR;
    pval.bstrVal = SysAllocString(L"XSLPattern");
    CHECK(IXMLDOMDocument2_setProperty(doc, pname, pval) == S_OK, "set SelectionLanguage=XSLPattern");
    VariantClear(&pval);
    SysFreeString(pname);

    /* Correctness parity for XSLPattern constructs */
    struct { const WCHAR *q; const WCHAR *want; } queries[] = {
        { L"root/(item)[0]", L"one" },
        { L"root/item[@a $ieq$ '2']", L"two" },
        { L"root/item[index() = 1]", L"two" },
        { L"root/item[end()]", L"two" },
    };
    for (int i = 0; i < 4; i++) {
        BSTR q = SysAllocString(queries[i].q);
        IXMLDOMNode *node = NULL;
        hr = IXMLDOMDocument2_selectSingleNode(doc, q, &node);
        SysFreeString(q);
        CHECK(hr == S_OK && node != NULL, "XSLPattern query %d failed hr=0x%lx", i, (unsigned long)hr);
        if (node) {
            BSTR txt = NULL;
            CHECK(IXMLDOMNode_get_text(node, &txt) == S_OK && txt && wcscmp(txt, queries[i].want) == 0,
                  "query %d got '%ls' want '%ls'", i, txt ? txt : L"(null)", queries[i].want);
            SysFreeString(txt);
            IXMLDOMNode_Release(node);
        }
    }

    /* Pathological scaling inputs: unmatched '[', unmatched '/(', nested matched '[[...]]', unmatched 'index(' */
    ULONGLONG t0 = now_ms();
    {
        const size_t M = 40000;
        WCHAR *buf = (WCHAR *)malloc((M + 1) * sizeof(WCHAR));
        for (size_t i = 0; i < M; i++) buf[i] = L'[';
        buf[M] = 0;
        BSTR q = SysAllocString(buf);
        IXMLDOMNodeList *nl = NULL;
        IXMLDOMDocument2_selectNodes(doc, q, &nl);
        if (nl) IXMLDOMNodeList_Release(nl);
        SysFreeString(q);
        free(buf);
    }
    {
        const size_t M = 20000;
        WCHAR *buf = (WCHAR *)malloc((M * 2 + 1) * sizeof(WCHAR));
        for (size_t i = 0; i < M; i++) { buf[i * 2] = L'/'; buf[i * 2 + 1] = L'('; }
        buf[M * 2] = 0;
        BSTR q = SysAllocString(buf);
        IXMLDOMNodeList *nl = NULL;
        IXMLDOMDocument2_selectNodes(doc, q, &nl);
        if (nl) IXMLDOMNodeList_Release(nl);
        SysFreeString(q);
        free(buf);
    }
    {
        const size_t M = 20000;
        WCHAR *buf = (WCHAR *)malloc((M * 2 + 1) * sizeof(WCHAR));
        for (size_t i = 0; i < M; i++) buf[i] = L'[';
        for (size_t i = 0; i < M; i++) buf[M + i] = L']';
        buf[M * 2] = 0;
        BSTR q = SysAllocString(buf);
        IXMLDOMNodeList *nl = NULL;
        IXMLDOMDocument2_selectNodes(doc, q, &nl);
        if (nl) IXMLDOMNodeList_Release(nl);
        SysFreeString(q);
        free(buf);
    }
    {
        const size_t M = 10000;
        WCHAR *buf = (WCHAR *)malloc((M * 6 + 1) * sizeof(WCHAR));
        for (size_t i = 0; i < M; i++) memcpy(buf + i * 6, L"index(", 6 * sizeof(WCHAR));
        buf[M * 6] = 0;
        BSTR q = SysAllocString(buf);
        IXMLDOMNodeList *nl = NULL;
        IXMLDOMDocument2_selectNodes(doc, q, &nl);
        if (nl) IXMLDOMNodeList_Release(nl);
        SysFreeString(q);
        free(buf);
    }
    /* Nested built-in call with a trailing ')' (previously O(N^2) scan + O(N^2) substr allocs) */
    {
        const size_t M = 10000;
        WCHAR *buf = (WCHAR *)malloc((M * 6 + 2) * sizeof(WCHAR));
        for (size_t i = 0; i < M; i++) memcpy(buf + i * 6, L"index(", 6 * sizeof(WCHAR));
        buf[M * 6] = L')';
        buf[M * 6 + 1] = 0;
        BSTR q = SysAllocString(buf);
        IXMLDOMNodeList *nl = NULL;
        IXMLDOMDocument2_selectNodes(doc, q, &nl);
        if (nl) IXMLDOMNodeList_Release(nl);
        SysFreeString(q);
        free(buf);
    }
    /* Nested "index(index())" must not mis-match the outer call and must still rewrite the inner one cleanly */
    {
        BSTR q = SysAllocString(L"index(index())");
        IXMLDOMNodeList *nl = NULL;
        HRESULT nhr = IXMLDOMDocument2_selectNodes(doc, q, &nl);
        CHECK(FAILED(nhr) && nl == NULL, "index(index()) rejected cleanly (hr=0x%lx)", (unsigned long)nhr);
        if (nl) IXMLDOMNodeList_Release(nl);
        SysFreeString(q);
    }
    /* Attribute/element built-ins with quoted arg must still match identically */
    {
        BSTR q = SysAllocString(L"root/element('item')/attribute('a')");
        IXMLDOMNode *node = NULL;
        HRESULT ahr = IXMLDOMDocument2_selectSingleNode(doc, q, &node);
        SysFreeString(q);
        CHECK(ahr == S_OK && node != NULL, "element('item')/attribute('a') hr=0x%lx", (unsigned long)ahr);
        if (node) {
            BSTR txt = NULL;
            CHECK(IXMLDOMNode_get_text(node, &txt) == S_OK && txt && wcscmp(txt, L"1") == 0,
                  "element/attribute got '%ls' want '1'", txt ? txt : L"(null)");
            SysFreeString(txt);
            IXMLDOMNode_Release(node);
        }
    }
    ULONGLONG dt = now_ms() - t0;
    CHECK(dt < 3000, "MSXML pathological XSLPattern suite took %llu ms (< 3000)", (unsigned long long)dt);

    IXMLDOMDocument2_Release(doc);
}

/* ============================================================================
 * 6. H32-SC-08: propsys.cpp O(N) PropertyChangeArrayImpl destructor
 * ============================================================================ */
typedef struct { GUID fmtid; DWORD pid; } TT_PKEY;

typedef struct TT_IPropertyChange TT_IPropertyChange;
typedef struct TT_IPropertyChangeVtbl {
    HRESULT (WINAPI *QueryInterface)(TT_IPropertyChange *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TT_IPropertyChange *);
    ULONG   (WINAPI *Release)(TT_IPropertyChange *);
    HRESULT (WINAPI *SetPropertyKey)(TT_IPropertyChange *, const TT_PKEY *);
    HRESULT (WINAPI *GetPropertyKey)(TT_IPropertyChange *, TT_PKEY *);
    HRESULT (WINAPI *ApplyToPropVariant)(TT_IPropertyChange *, const PROPVARIANT *, PROPVARIANT *);
} TT_IPropertyChangeVtbl;
struct TT_IPropertyChange { const TT_IPropertyChangeVtbl *lpVtbl; };

typedef struct TT_IPropertyChangeArray TT_IPropertyChangeArray;
typedef struct TT_IPropertyChangeArrayVtbl {
    HRESULT (WINAPI *QueryInterface)(TT_IPropertyChangeArray *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TT_IPropertyChangeArray *);
    ULONG   (WINAPI *Release)(TT_IPropertyChangeArray *);
    HRESULT (WINAPI *GetCount)(TT_IPropertyChangeArray *, UINT *);
    HRESULT (WINAPI *GetAt)(TT_IPropertyChangeArray *, UINT, REFIID, void **);
    HRESULT (WINAPI *InsertAt)(TT_IPropertyChangeArray *, UINT, TT_IPropertyChange *);
    HRESULT (WINAPI *Append)(TT_IPropertyChangeArray *, TT_IPropertyChange *);
    HRESULT (WINAPI *AppendOrReplace)(TT_IPropertyChangeArray *, TT_IPropertyChange *);
    HRESULT (WINAPI *RemoveAt)(TT_IPropertyChangeArray *, UINT);
    HRESULT (WINAPI *IsKeyInArray)(TT_IPropertyChangeArray *, const TT_PKEY *);
} TT_IPropertyChangeArrayVtbl;
struct TT_IPropertyChangeArray { const TT_IPropertyChangeArrayVtbl *lpVtbl; };

static const GUID TT_IID_IPropertyChange      = { 0xF917BC8A, 0x1BBA, 0x4478, { 0xA2, 0x45, 0x1B, 0xDE, 0x03, 0xEB, 0x94, 0x31 } };
static const GUID TT_IID_IPropertyChangeArray = { 0x380F5CAD, 0x1B5E, 0x42F2, { 0x80, 0x5D, 0x63, 0x7F, 0xD3, 0x92, 0xD3, 0x1E } };

typedef HRESULT (WINAPI *pfn_PSCreatePropertyChangeArray)(const TT_PKEY *, const DWORD *, const PROPVARIANT *, UINT, REFIID, void **);
typedef HRESULT (WINAPI *pfn_PSCreateSimplePropertyChange)(DWORD, const TT_PKEY *, const PROPVARIANT *, REFIID, void **);

typedef struct {
    TT_IPropertyChange iface;
    LONG refs;
    int id;
    int rel_seq;
} SpyChange;

static int g_spy_seq = 0;
static HRESULT WINAPI spy_qi(TT_IPropertyChange *s, REFIID riid, void **ppv) {
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &TT_IID_IPropertyChange)) {
        s->lpVtbl->AddRef(s);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(TT_IPropertyChange *s) { return (ULONG)InterlockedIncrement(&((SpyChange *)s)->refs); }
static ULONG WINAPI spy_release(TT_IPropertyChange *s) {
    SpyChange *sc = (SpyChange *)s;
    ULONG r = (ULONG)InterlockedDecrement(&sc->refs);
    if (r == 1) sc->rel_seq = ++g_spy_seq; /* array dropped its ref */
    return r;
}
static HRESULT WINAPI spy_setkey(TT_IPropertyChange *s, const TT_PKEY *k) { (void)s; (void)k; return S_OK; }
static HRESULT WINAPI spy_getkey(TT_IPropertyChange *s, TT_PKEY *k) {
    memset(k, 0, sizeof(*k));
    k->pid = (DWORD)((SpyChange *)s)->id;
    return S_OK;
}
static HRESULT WINAPI spy_apply(TT_IPropertyChange *s, const PROPVARIANT *in, PROPVARIANT *out) { (void)s; (void)in; memset(out, 0, sizeof(*out)); return S_OK; }
static const TT_IPropertyChangeVtbl g_spy_vtbl = { spy_qi, spy_addref, spy_release, spy_setkey, spy_getkey, spy_apply };

static void test_propsys_array_dtor_scaling(void)
{
    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ps != NULL, "LoadLibrary propsys.dll");
    if (!ps) return;
    pfn_PSCreatePropertyChangeArray pCreateArr = (pfn_PSCreatePropertyChangeArray)GetProcAddress(ps, "PSCreatePropertyChangeArray");
    pfn_PSCreateSimplePropertyChange pCreateChg = (pfn_PSCreateSimplePropertyChange)GetProcAddress(ps, "PSCreateSimplePropertyChange");
    CHECK(pCreateArr && pCreateChg, "propsys entrypoints");
    if (!pCreateArr || !pCreateChg) return;

    TT_IPropertyChangeArray *arr = NULL;
    CHECK(pCreateArr(NULL, NULL, NULL, 0, &TT_IID_IPropertyChangeArray, (void **)&arr) == S_OK && arr, "PSCreatePropertyChangeArray");
    if (!arr) return;

    SpyChange first_spy = { { &g_spy_vtbl }, 1, 1001, 0 };
    SpyChange last_spy  = { { &g_spy_vtbl }, 1, 1002, 0 };
    CHECK(arr->lpVtbl->Append(arr, &first_spy.iface) == S_OK, "Append first_spy");

    TT_PKEY pk = { { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } }, 1 };
    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_UI4;
    pv.ulVal = 77;
    TT_IPropertyChange *shared_item = NULL;
    CHECK(pCreateChg(0, &pk, &pv, &TT_IID_IPropertyChange, (void **)&shared_item) == S_OK && shared_item, "PSCreateSimplePropertyChange");
    if (shared_item) {
        const int N = 15000;
        for (int i = 0; i < N; i++) {
            HRESULT hr = arr->lpVtbl->Append(arr, shared_item);
            if (hr != S_OK) { CHECK(0, "Append %d hr=0x%lx", i, (unsigned long)hr); break; }
        }
        shared_item->lpVtbl->Release(shared_item);
    }
    CHECK(arr->lpVtbl->Append(arr, &last_spy.iface) == S_OK, "Append last_spy");

    UINT count = 0;
    CHECK(arr->lpVtbl->GetCount(arr, &count) == S_OK && count == 15002, "GetCount=%u want 15002", count);

    ULONGLONG t0 = now_ms();
    arr->lpVtbl->Release(arr);
    ULONGLONG dt = now_ms() - t0;
    CHECK(dt < 3000, "PropertyChangeArray(15002) destructor took %llu ms (< 3000)", (unsigned long long)dt);
    CHECK(first_spy.refs == 1 && last_spy.refs == 1, "spy refs restored (%ld, %ld)", (long)first_spy.refs, (long)last_spy.refs);
    CHECK(first_spy.rel_seq == 1 && last_spy.rel_seq == 2, "front-to-back release order (%d, %d)", first_spy.rel_seq, last_spy.rel_seq);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx");
    test_file_path_ads_scaling();
    test_esent_index_and_rollback_scaling();
    test_registry_watch_compaction();
    test_crypt32_scaling();
    test_msxml_xslpattern_scaling();
    test_propsys_array_dtor_scaling();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H32_SCALE_CORE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H32_SCALE_CORE_1440 OK\n");
    return 0;
}
