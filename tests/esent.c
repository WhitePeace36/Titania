/* ESENT (src/esent.cpp) persistence: committed rows survive JetTerm and reload, every save replaces the
 * database file whole (temp file + rename: nothing left beside it, never a truncated file), and the
 * JET_err values match the SDK's esent.h (bug: JET_errNotInitialized was -1022, JET_errDiskIO's value). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef struct {
    ULONG cbStruct, columnid, coltyp;
    USHORT wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} JCOLDEF;

typedef LONG (WINAPI *create_inst_t)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *init_t)(ULONG_PTR *);
typedef LONG (WINAPI *term_t)(ULONG_PTR);
typedef LONG (WINAPI *begin_ses_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *end_ses_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *create_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *attach_t)(ULONG_PTR, const WCHAR *, ULONG);
typedef LONG (WINAPI *open_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *close_db_t)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *create_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *add_col_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JCOLDEF *, const void *, ULONG, ULONG *);
typedef LONG (WINAPI *open_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *close_tbl_t)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *tx_t)(ULONG_PTR);
typedef LONG (WINAPI *commit_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *prep_t)(ULONG_PTR, ULONG_PTR, ULONG);
typedef LONG (WINAPI *set_col_t)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
typedef LONG (WINAPI *update_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
typedef LONG (WINAPI *move_t)(ULONG_PTR, ULONG_PTR, LONG, ULONG);
typedef LONG (WINAPI *ret_col_t)(ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, void *);

#define BLOB (256 * 1024)
static BYTE blob_in[BLOB], blob_out[BLOB];

/* files in the database's directory other than the database itself */
static int stray_files(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    int n = 0;
    wsprintfW(pat, L"%s\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..") || !wcscmp(fd.cFileName, L"t.edb")) continue;
        printf("stray file: %ls\n", fd.cFileName);
        n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

int main(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL);
    if (!m) return 1;
#define P(t, n) t f_##n = (t)GetProcAddress(m, #n); CHECK(f_##n != NULL)
    P(create_inst_t, JetCreateInstanceW); P(init_t, JetInit); P(term_t, JetTerm);
    P(begin_ses_t, JetBeginSessionW); P(end_ses_t, JetEndSession); P(create_db_t, JetCreateDatabaseW);
    P(attach_t, JetAttachDatabaseW); P(open_db_t, JetOpenDatabaseW); P(close_db_t, JetCloseDatabase);
    P(create_tbl_t, JetCreateTableW); P(add_col_t, JetAddColumnW); P(open_tbl_t, JetOpenTableW);
    P(close_tbl_t, JetCloseTable); P(tx_t, JetBeginTransaction); P(commit_t, JetCommitTransaction);
    P(prep_t, JetPrepareUpdate); P(set_col_t, JetSetColumn); P(update_t, JetUpdate); P(move_t, JetMove);
    P(ret_col_t, JetRetrieveColumn);
    if (fails) return fails;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], db[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%stt_esent_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL));
    wsprintfW(db, L"%s\\t.edb", dir);
    for (int i = 0; i < BLOB; i++) blob_in[i] = (BYTE)(i * 7 + (i >> 8));

    /* an instance that was created but not initialised */
    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    CHECK(f_JetCreateInstanceW(&inst, L"tt_esent_a") == 0);
    CHECK(f_JetBeginSessionW(inst, &ses, NULL, NULL) == -1029 /* JET_errNotInitialized */);
    CHECK(f_JetInit(&inst) == 0);
    CHECK(f_JetBeginSessionW(inst, &ses, NULL, NULL) == 0);
    CHECK(f_JetCommitTransaction(ses, 0) == -1054 /* JET_errNotInTransaction */);
    ULONG dbid = 0, c_id = 0, c_blob = 0;
    CHECK(f_JetCreateDatabaseW(ses, db, NULL, &dbid, 0) == 0);
    CHECK(f_JetCreateTableW(ses, dbid, L"T", 1, 80, &tbl) == 0);
    JCOLDEF cd = { sizeof cd, 0, 4 /* Long */, 0, 0, 0, 0, 0, 0 };
    CHECK(f_JetAddColumnW(ses, tbl, L"Id", &cd, NULL, 0, &c_id) == 0);
    cd.coltyp = 11 /* LongBinary */;
    CHECK(f_JetAddColumnW(ses, tbl, L"Data", &cd, NULL, 0, &c_blob) == 0);
    for (DWORD id = 1; id <= 2; id++) {   /* two commits, each rewrites the file */
        CHECK(f_JetBeginTransaction(ses) == 0);
        CHECK(f_JetPrepareUpdate(ses, tbl, 0 /* insert */) == 0);
        CHECK(f_JetSetColumn(ses, tbl, c_id, &id, sizeof id, 0, NULL) == 0);
        CHECK(f_JetSetColumn(ses, tbl, c_blob, blob_in, id == 1 ? BLOB : 3, 0, NULL) == 0);
        CHECK(f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0);
        CHECK(f_JetCommitTransaction(ses, 0) == 0);
        CHECK(stray_files(dir) == 0);
    }
    CHECK(f_JetCloseTable(ses, tbl) == 0);
    CHECK(f_JetCloseDatabase(ses, dbid, 0) == 0);
    CHECK(f_JetEndSession(ses, 0) == 0);
    CHECK(f_JetTerm(inst) == 0);
    CHECK(stray_files(dir) == 0);

    /* reload: both committed rows, the 256 KB value intact */
    inst = ses = tbl = 0; dbid = 0;
    CHECK(f_JetCreateInstanceW(&inst, L"tt_esent_b") == 0);
    CHECK(f_JetInit(&inst) == 0);
    CHECK(f_JetBeginSessionW(inst, &ses, NULL, NULL) == 0);
    CHECK(f_JetAttachDatabaseW(ses, db, 0) == 0);
    CHECK(f_JetOpenDatabaseW(ses, db, NULL, &dbid, 0) == 0);
    CHECK(f_JetOpenTableW(ses, dbid, L"T", NULL, 0, 0, &tbl) == 0);
    CHECK(f_JetMove(ses, tbl, (LONG)0x80000000u /* JET_MoveFirst */, 0) == 0);
    for (DWORD want = 1; want <= 2; want++) {
        DWORD id = 0; ULONG got = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl, c_id, &id, sizeof id, &got, 0, NULL) == 0 && id == want);
        memset(blob_out, 0, sizeof blob_out);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_blob, blob_out, sizeof blob_out, &got, 0, NULL) == 0);
        CHECK(got == (want == 1 ? BLOB : 3u) && !memcmp(blob_out, blob_in, got));
        CHECK(f_JetMove(ses, tbl, 1 /* next */, 0) == (want == 1 ? 0 : -1603 /* JET_errNoCurrentRecord */));
    }
    CHECK(f_JetCloseTable(ses, tbl) == 0);
    CHECK(f_JetEndSession(ses, 0) == 0);
    CHECK(f_JetTerm(inst) == 0);
    CHECK(stray_files(dir) == 0);
    CHECK(DeleteFileW(db));
    CHECK(RemoveDirectoryW(dir));
    if (!fails) printf("ESENT OK\n");
    return fails;
}
