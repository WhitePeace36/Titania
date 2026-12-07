/*
 * Topic 459 comprehensive dual-arch test:
 * winsqlite3.dll (294) + odbc32.dll (118) + odbccp32.dll (52) + odbccu32.dll (36)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do {                                              \
    if (!(cond)) {                                                              \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++;                                                               \
    }                                                                           \
} while (0)

/* ---- winsqlite3 types & function pointers (all non-varargs are WINAPI!) ---- */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef struct sqlite3_value sqlite3_value;
typedef struct sqlite3_context sqlite3_context;
typedef struct sqlite3_blob sqlite3_blob;
typedef struct sqlite3_backup sqlite3_backup;

#define SQLITE_OK          0
#define SQLITE_ROW         100
#define SQLITE_DONE        101
#define SQLITE_UTF8        1
#define SQLITE_STATIC      ((void (WINAPI *)(void *))0)
#define SQLITE_TRANSIENT   ((void (WINAPI *)(void *))-1)

static int g_exec_rows = 0;
static int WINAPI test_exec_cb(void *arg, int cols, char **vals, char **names)
{
    int *tag = (int *)arg;
    CHECK(tag && *tag == 0x1234, "exec cb arg mismatch");
    CHECK(cols == 2, "exec cb cols=%d", cols);
    if (cols == 2 && vals && names) {
        CHECK(strcmp(names[0], "id") == 0 && strcmp(names[1], "name") == 0,
              "exec cb names %s/%s", names[0], names[1]);
        g_exec_rows++;
    }
    return 0;
}

static int g_dtor_called = 0;
static void WINAPI test_bind_dtor(void *p)
{
    g_dtor_called++;
    free(p);
}

static int g_func_dtor_called = 0;
static void WINAPI test_func_dtor(void *p)
{
    if (p && *(int *)p == 77) g_func_dtor_called++;
}

typedef void *(WINAPI *fn_sqlite3_user_data)(sqlite3_context *);
typedef int (WINAPI *fn_sqlite3_value_int)(sqlite3_value *);
typedef void (WINAPI *fn_sqlite3_result_int)(sqlite3_context *, int);
static fn_sqlite3_user_data p_sqlite3_user_data;
static fn_sqlite3_value_int p_sqlite3_value_int;
static fn_sqlite3_result_int p_sqlite3_result_int;

static void WINAPI test_add_bias_func(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
    int *bias = (int *)p_sqlite3_user_data(ctx);
    CHECK(bias && *bias == 77, "sqlite3_user_data mismatch");
    int x = (argc >= 1) ? p_sqlite3_value_int(argv[0]) : 0;
    p_sqlite3_result_int(ctx, x + (bias ? *bias : 0));
}

static int g_coll_dtor_called = 0;
static void WINAPI test_coll_dtor(void *p)
{
    if (p && *(int *)p == 99) g_coll_dtor_called++;
}

static int g_coll_dtor_unexpected = 0;
static void WINAPI test_coll_dtor_no(void *p)
{
    (void)p;
    g_coll_dtor_unexpected++;
}

static int g_dtor_a_cnt = 0;
static int g_dtor_b_cnt = 0;
static int g_dtor_c_cnt = 0;
static void WINAPI test_dtor_a(void *p) { (void)p; g_dtor_a_cnt++; }
static void WINAPI test_dtor_b(void *p) { (void)p; g_dtor_b_cnt++; }
static void WINAPI test_dtor_c(void *p) { (void)p; g_dtor_c_cnt++; }

static int g_zombie_trace_cnt = 0;
static int WINAPI test_trace_v2_cb(unsigned mask, void *ctx, void *p, void *x)
{
    (void)mask; (void)p; (void)x;
    if (ctx && *(int *)ctx == 0x5A5A) g_zombie_trace_cnt++;
    return 0;
}

static int WINAPI test_rev_collation(void *arg, int la, const void *a, int lb, const void *b)
{
    CHECK(arg && *(int *)arg == 99, "collation arg mismatch");
    int m = la < lb ? la : lb;
    int c = memcmp(a, b, (size_t)m);
    if (c == 0) c = (la < lb) ? -1 : (la > lb ? 1 : 0);
    return -c; /* reverse order */
}

static void test_winsqlite3(void)
{
    HMODULE h = LoadLibraryA("winsqlite3.dll");
    CHECK(h != NULL, "LoadLibraryA(winsqlite3.dll) failed: %lu", GetLastError());
    if (!h) return;

#define LOAD_SQ(name, ret, ...) \
    typedef ret (WINAPI *t_##name)(__VA_ARGS__); \
    t_##name p_##name = (t_##name)(void *)GetProcAddress(h, #name); \
    CHECK(p_##name != NULL, "GetProcAddress(%s) failed", #name)

    LOAD_SQ(sqlite3_libversion, const char *, void);
    LOAD_SQ(sqlite3_libversion_number, int, void);
    LOAD_SQ(sqlite3_open, int, const char *, sqlite3 **);
    LOAD_SQ(sqlite3_open16, int, const void *, sqlite3 **);
    LOAD_SQ(sqlite3_close, int, sqlite3 *);
    LOAD_SQ(sqlite3_close_v2, int, sqlite3 *);
    LOAD_SQ(sqlite3_exec, int, sqlite3 *, const char *, int (WINAPI *)(void *, int, char **, char **), void *, char **);
    LOAD_SQ(sqlite3_prepare_v2, int, sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
    LOAD_SQ(sqlite3_bind_int, int, sqlite3_stmt *, int, int);
    LOAD_SQ(sqlite3_bind_int64, int, sqlite3_stmt *, int, int64_t);
    LOAD_SQ(sqlite3_bind_double, int, sqlite3_stmt *, int, double);
    LOAD_SQ(sqlite3_bind_text, int, sqlite3_stmt *, int, const char *, int, void (WINAPI *)(void *));
    LOAD_SQ(sqlite3_bind_zeroblob, int, sqlite3_stmt *, int, int);
    LOAD_SQ(sqlite3_step, int, sqlite3_stmt *);
    LOAD_SQ(sqlite3_column_count, int, sqlite3_stmt *);
    LOAD_SQ(sqlite3_column_int, int, sqlite3_stmt *, int);
    LOAD_SQ(sqlite3_column_int64, int64_t, sqlite3_stmt *, int);
    LOAD_SQ(sqlite3_column_double, double, sqlite3_stmt *, int);
    LOAD_SQ(sqlite3_column_text, const unsigned char *, sqlite3_stmt *, int);
    LOAD_SQ(sqlite3_column_bytes, int, sqlite3_stmt *, int);
    LOAD_SQ(sqlite3_finalize, int, sqlite3_stmt *);
    LOAD_SQ(sqlite3_free, void, void *);
    LOAD_SQ(sqlite3_errmsg, const char *, sqlite3 *);
    LOAD_SQ(sqlite3_trace_v2, int, sqlite3 *, unsigned, int (WINAPI *)(unsigned, void *, void *, void *), void *);
    LOAD_SQ(sqlite3_vfs_find, void *, const char *);
    LOAD_SQ(sqlite3_vfs_register, int, void *, int);
    LOAD_SQ(sqlite3_strnicmp, int, const char *, const char *, int);
    LOAD_SQ(sqlite3_create_filename, const char *, const char *, const char *, const char *, int, const char **);
    LOAD_SQ(sqlite3_create_function_v2, int, sqlite3 *, const char *, int, int, void *,
            void (WINAPI *)(sqlite3_context *, int, sqlite3_value **),
            void (WINAPI *)(sqlite3_context *, int, sqlite3_value **),
            void (WINAPI *)(sqlite3_context *),
            void (WINAPI *)(void *));
    LOAD_SQ(sqlite3_create_collation_v2, int, sqlite3 *, const char *, int, void *,
            int (WINAPI *)(void *, int, const void *, int, const void *),
            void (WINAPI *)(void *));
    LOAD_SQ(sqlite3_backup_init, sqlite3_backup *, sqlite3 *, const char *, sqlite3 *, const char *);
    LOAD_SQ(sqlite3_backup_step, int, sqlite3_backup *, int);
    LOAD_SQ(sqlite3_backup_remaining, int, sqlite3_backup *);
    LOAD_SQ(sqlite3_backup_pagecount, int, sqlite3_backup *);
    LOAD_SQ(sqlite3_backup_finish, int, sqlite3_backup *);
    LOAD_SQ(sqlite3_blob_open, int, sqlite3 *, const char *, const char *, const char *, int64_t, int, sqlite3_blob **);
    LOAD_SQ(sqlite3_blob_bytes, int, sqlite3_blob *);
    LOAD_SQ(sqlite3_blob_write, int, sqlite3_blob *, const void *, int, int);
    LOAD_SQ(sqlite3_blob_read, int, sqlite3_blob *, void *, int, int);
    LOAD_SQ(sqlite3_blob_close, int, sqlite3_blob *);
    LOAD_SQ(sqlite3_last_insert_rowid, int64_t, sqlite3 *);
    LOAD_SQ(sqlite3_win32_unicode_to_utf8, char *, const WCHAR *);
    LOAD_SQ(sqlite3_win32_utf8_to_unicode, WCHAR *, const char *);

    p_sqlite3_user_data = (fn_sqlite3_user_data)(void *)GetProcAddress(h, "sqlite3_user_data");
    p_sqlite3_value_int = (fn_sqlite3_value_int)(void *)GetProcAddress(h, "sqlite3_value_int");
    p_sqlite3_result_int = (fn_sqlite3_result_int)(void *)GetProcAddress(h, "sqlite3_result_int");
    CHECK(p_sqlite3_user_data && p_sqlite3_value_int && p_sqlite3_result_int, "context helpers missing");

    typedef char *(__cdecl *t_mprintf)(const char *, ...);
    typedef char *(__cdecl *t_snprintf)(int, char *, const char *, ...);
    typedef int (__cdecl *t_config)(int, ...);
    typedef int (__cdecl *t_test_control)(int, ...);
    t_mprintf p_mprintf = (t_mprintf)(void *)GetProcAddress(h, "sqlite3_mprintf");
    t_snprintf p_snprintf = (t_snprintf)(void *)GetProcAddress(h, "sqlite3_snprintf");
    t_config p_config = (t_config)(void *)GetProcAddress(h, "sqlite3_config");
    t_test_control p_test_control = (t_test_control)(void *)GetProcAddress(h, "sqlite3_test_control");
    CHECK(p_mprintf && p_snprintf && p_config && p_test_control, "varargs exports missing");

    const char *ver_data = (const char *)GetProcAddress(h, "sqlite3_version");
    CHECK(ver_data && ver_data[0] == '3', "sqlite3_version data export bad: %p", (void *)ver_data);
    CHECK(p_sqlite3_libversion() && strcmp(ver_data, p_sqlite3_libversion()) == 0,
          "sqlite3_version != sqlite3_libversion");
    CHECK(p_sqlite3_libversion_number() >= 3030000, "libversion_number=%d", p_sqlite3_libversion_number());

    /* 1. :memory: DB + CREATE / INSERT / prepared SELECT + custom bind destructor */
    sqlite3 *db = NULL;
    CHECK(p_sqlite3_open(":memory:", &db) == SQLITE_OK && db != NULL, "open(:memory:) failed");

    char *err = NULL;
    CHECK(p_sqlite3_exec(db, "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, big INT, val REAL, data BLOB);",
                         NULL, NULL, &err) == SQLITE_OK, "CREATE TABLE failed: %s", err ? err : "");
    if (err) p_sqlite3_free(err);

    sqlite3_stmt *ins = NULL;
    CHECK(p_sqlite3_prepare_v2(db, "INSERT INTO items(id, name, big, val, data) VALUES(?, ?, ?, ?, ?);", -1, &ins, NULL) == SQLITE_OK,
          "prepare INSERT failed");
    char *dyn_str = (char *)malloc(16);
    strcpy(dyn_str, "alpha");
    g_dtor_called = 0;
    CHECK(p_sqlite3_bind_int(ins, 1, 10) == SQLITE_OK, "bind_int failed");
    CHECK(p_sqlite3_bind_text(ins, 2, dyn_str, -1, test_bind_dtor) == SQLITE_OK, "bind_text(dtor) failed");
    CHECK(p_sqlite3_bind_int64(ins, 3, 0x123456789LL) == SQLITE_OK, "bind_int64 failed");
    CHECK(p_sqlite3_bind_double(ins, 4, 3.25) == SQLITE_OK, "bind_double failed");
    CHECK(p_sqlite3_bind_zeroblob(ins, 5, 16) == SQLITE_OK, "bind_zeroblob failed");
    CHECK(p_sqlite3_step(ins) == SQLITE_DONE, "step INSERT failed");
    CHECK(p_sqlite3_finalize(ins) == SQLITE_OK, "finalize INSERT failed");
    CHECK(g_dtor_called == 1, "custom bind destructor not called: %d", g_dtor_called);

    int64_t rowid = p_sqlite3_last_insert_rowid(db);
    CHECK(rowid == 10, "last_insert_rowid=%lld", (long long)rowid);

    /* 2. Incremental BLOB I/O */
    sqlite3_blob *blob = NULL;
    CHECK(p_sqlite3_blob_open(db, "main", "items", "data", rowid, 1, &blob) == SQLITE_OK && blob != NULL, "blob_open failed");
    CHECK(p_sqlite3_blob_bytes(blob) == 16, "blob_bytes=%d", p_sqlite3_blob_bytes(blob));
    const char payload[8] = "TITANIA";
    CHECK(p_sqlite3_blob_write(blob, payload, 8, 4) == SQLITE_OK, "blob_write failed");
    char rbuf[8] = {0};
    CHECK(p_sqlite3_blob_read(blob, rbuf, 8, 4) == SQLITE_OK, "blob_read failed");
    CHECK(memcmp(rbuf, payload, 8) == 0, "blob payload mismatch");
    CHECK(p_sqlite3_blob_close(blob) == SQLITE_OK, "blob_close failed");

    /* Insert second row & test sqlite3_exec with guest WINAPI callback */
    CHECK(p_sqlite3_exec(db, "INSERT INTO items(id, name, big, val) VALUES(20, 'beta', 42, 1.5);", NULL, NULL, NULL) == SQLITE_OK,
          "INSERT 2 failed");
    int tag = 0x1234;
    g_exec_rows = 0;
    CHECK(p_sqlite3_exec(db, "SELECT id, name FROM items ORDER BY id;", test_exec_cb, &tag, NULL) == SQLITE_OK,
          "SELECT exec cb failed");
    CHECK(g_exec_rows == 2, "exec_rows=%d", g_exec_rows);

    /* Prepared SELECT verify all column types */
    sqlite3_stmt *sel = NULL;
    CHECK(p_sqlite3_prepare_v2(db, "SELECT id, name, big, val FROM items WHERE id=10;", -1, &sel, NULL) == SQLITE_OK, "prepare SELECT failed");
    CHECK(p_sqlite3_step(sel) == SQLITE_ROW, "step SELECT failed");
    CHECK(p_sqlite3_column_count(sel) == 4, "col count=%d", p_sqlite3_column_count(sel));
    CHECK(p_sqlite3_column_int(sel, 0) == 10, "col0 mismatch");
    CHECK(strcmp((const char *)p_sqlite3_column_text(sel, 1), "alpha") == 0, "col1 mismatch");
    CHECK(p_sqlite3_column_bytes(sel, 1) == 5, "col1 bytes mismatch");
    CHECK(p_sqlite3_column_int64(sel, 2) == 0x123456789LL, "col2 int64 mismatch");
    CHECK(p_sqlite3_column_double(sel, 3) == 3.25, "col3 double mismatch");
    p_sqlite3_finalize(sel);

    /* 3. Custom scalar function + sqlite3_user_data + xDestroy */
    int bias = 77;
    g_func_dtor_called = 0;
    CHECK(p_sqlite3_create_function_v2(db, "add_bias", 1, SQLITE_UTF8, &bias,
          test_add_bias_func, NULL, NULL, test_func_dtor) == SQLITE_OK, "create_function_v2 failed");
    CHECK(p_sqlite3_prepare_v2(db, "SELECT add_bias(23);", -1, &sel, NULL) == SQLITE_OK, "prepare add_bias failed");
    CHECK(p_sqlite3_step(sel) == SQLITE_ROW && p_sqlite3_column_int(sel, 0) == 100, "add_bias(23) != 100");
    p_sqlite3_finalize(sel);

    /* 4. Custom collation (reverse order) + xDestroy */
    int coll_tag = 99;
    g_coll_dtor_called = 0;
    CHECK(p_sqlite3_create_collation_v2(db, "rev", SQLITE_UTF8, &coll_tag, test_rev_collation, test_coll_dtor) == SQLITE_OK,
          "create_collation_v2 failed");
    CHECK(p_sqlite3_prepare_v2(db, "SELECT name FROM items ORDER BY name COLLATE rev;", -1, &sel, NULL) == SQLITE_OK, "prepare collate failed");
    CHECK(p_sqlite3_step(sel) == SQLITE_ROW && strcmp((const char *)p_sqlite3_column_text(sel, 0), "beta") == 0,
          "rev collation first row != beta");
    CHECK(p_sqlite3_step(sel) == SQLITE_ROW && strcmp((const char *)p_sqlite3_column_text(sel, 0), "alpha") == 0,
          "rev collation second row != alpha");
    p_sqlite3_finalize(sel);

    /* 5. Backup API (:memory: -> :memory:) */
    sqlite3 *dst_db = NULL;
    CHECK(p_sqlite3_open(":memory:", &dst_db) == SQLITE_OK && dst_db != NULL, "open dst :memory: failed");
    sqlite3_backup *bk = p_sqlite3_backup_init(dst_db, "main", db, "main");
    CHECK(bk != NULL, "backup_init failed");
    if (bk) {
        CHECK(p_sqlite3_backup_step(bk, -1) == SQLITE_DONE, "backup_step failed");
        CHECK(p_sqlite3_backup_remaining(bk) == 0, "backup_remaining != 0");
        CHECK(p_sqlite3_backup_pagecount(bk) >= 1, "backup_pagecount < 1");
        CHECK(p_sqlite3_backup_finish(bk) == SQLITE_OK, "backup_finish failed");
    }
    CHECK(p_sqlite3_prepare_v2(dst_db, "SELECT COUNT(*) FROM items;", -1, &sel, NULL) == SQLITE_OK, "prepare dst count failed");
    CHECK(p_sqlite3_step(sel) == SQLITE_ROW && p_sqlite3_column_int(sel, 0) == 2, "backup count != 2");
    p_sqlite3_finalize(sel);
    CHECK(p_sqlite3_close(dst_db) == SQLITE_OK, "close dst_db failed");

    /* Closing db triggers func & collation destructors */
    CHECK(p_sqlite3_close(db) == SQLITE_OK, "close db failed");
    CHECK(g_func_dtor_called == 1, "func dtor called=%d", g_func_dtor_called);
    CHECK(g_coll_dtor_called == 1, "coll dtor called=%d", g_coll_dtor_called);

    /* 6. sqlite3_mprintf & sqlite3_snprintf (CDECL varargs + SQLite %Q/%q) */
    char *mp = p_mprintf("INSERT INTO t VALUES(%d, %Q, %q, %.2f);", 42, "O'Brien", "a'b", 1.25);
    CHECK(mp && strcmp(mp, "INSERT INTO t VALUES(42, 'O''Brien', a''b, 1.25);") == 0,
          "mprintf got: %s", mp ? mp : "(null)");
    if (mp) p_sqlite3_free(mp);

    char sn[64] = {0};
    p_snprintf((int)sizeof(sn), sn, "k=%Q n=%lld", (const char *)NULL, (long long)9876543210LL);
    CHECK(strcmp(sn, "k=NULL n=9876543210") == 0, "snprintf got: %s", sn);

    /* 7. Temp Windows-path DB (sqlite3_open & sqlite3_open16) */
    char tmp_dir[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tmp_dir);
    char db_path[MAX_PATH] = {0};
    snprintf(db_path, sizeof(db_path), "%sp4_db_459_test_%lu.sqlite", tmp_dir, GetCurrentProcessId());
    DeleteFileA(db_path);

    sqlite3 *fdb = NULL;
    CHECK(p_sqlite3_open(db_path, &fdb) == SQLITE_OK && fdb != NULL, "open(win path) failed");
    CHECK(p_sqlite3_exec(fdb, "CREATE TABLE kv(k TEXT, v INT); INSERT INTO kv VALUES('hello', 7);", NULL, NULL, NULL) == SQLITE_OK,
          "file db write failed");
    CHECK(p_sqlite3_close(fdb) == SQLITE_OK, "close file db failed");

    WCHAR wpath[MAX_PATH] = {0};
    MultiByteToWideChar(CP_ACP, 0, db_path, -1, wpath, MAX_PATH);
    fdb = NULL;
    CHECK(p_sqlite3_open16(wpath, &fdb) == SQLITE_OK && fdb != NULL, "open16(win path) failed");
    CHECK(p_sqlite3_prepare_v2(fdb, "SELECT v FROM kv WHERE k='hello';", -1, &sel, NULL) == SQLITE_OK, "file db prepare failed");
    CHECK(p_sqlite3_step(sel) == SQLITE_ROW && p_sqlite3_column_int(sel, 0) == 7, "file db read != 7");
    p_sqlite3_finalize(sel);
    CHECK(p_sqlite3_close(fdb) == SQLITE_OK, "close open16 db failed");
    CHECK(DeleteFileA(db_path), "DeleteFileA(db_path) failed");

    /* 8. Win32 helpers & error/NULL safety */
    char *u8 = p_sqlite3_win32_unicode_to_utf8(L"hello");
    CHECK(u8 && strcmp(u8, "hello") == 0, "win32_unicode_to_utf8 failed");
    if (u8) p_sqlite3_free(u8);
    WCHAR *u16 = p_sqlite3_win32_utf8_to_unicode("world");
    CHECK(u16 && wcscmp(u16, L"world") == 0, "win32_utf8_to_unicode failed");
    if (u16) p_sqlite3_free(u16);

    CHECK(p_sqlite3_open(NULL, NULL) != SQLITE_OK, "open(NULL,NULL) should fail");
    CHECK(p_sqlite3_close(NULL) == SQLITE_OK, "close(NULL) should return SQLITE_OK");

    /* 9. Regression tests (Round 1 review fixes #1, #2, #4, #5, #6, #8, #9, #15, #16) */
    /* #1 & #6: %z specifier + auto-free, NULL %z, >511-byte numeric output, INT_MIN width */
    char *z_inner = p_mprintf("inner_z");
    char *z_out = p_mprintf("a=%z b=%s", z_inner, "tail");
    CHECK(z_out && strcmp(z_out, "a=inner_z b=tail") == 0, "mprintf %%z got: %s", z_out ? z_out : "(null)");
    if (z_out) p_sqlite3_free(z_out);
    char *z_nul = p_mprintf("[%z]", (char *)NULL);
    CHECK(z_nul && strcmp(z_nul, "[]") == 0, "mprintf %%z(NULL) got: %s", z_nul ? z_nul : "(null)");
    if (z_nul) p_sqlite3_free(z_nul);
    char *big_f = p_mprintf("%.600f", 1.5);
    CHECK(big_f && strlen(big_f) >= 602 && strncmp(big_f, "1.500000", 8) == 0,
          "mprintf %%.600f len=%zu", big_f ? strlen(big_f) : 0);
    if (big_f) p_sqlite3_free(big_f);
    char *neg_w = p_mprintf("%*s", (-2147483647 - 1), "hi");
    CHECK(neg_w != NULL, "mprintf INT_MIN width returned NULL");
    if (neg_w) p_sqlite3_free(neg_w);

    /* #2: sqlite3_config(PCACHE_HDRSZ=24) & sqlite3_test_control(BYTEORDER=22, ISINIT=23) */
    int hdrsz = -1;
    CHECK(p_config(24, &hdrsz) == SQLITE_OK && hdrsz >= 0, "sqlite3_config(PCACHE_HDRSZ) failed hdrsz=%d", hdrsz);
    int bo = p_test_control(22);
    CHECK(bo == 1234 || bo == 123410, "test_control(BYTEORDER)=%d", bo);
    /* SQLITE_TESTCTRL_ISINIT returns SQLITE_OK (0) when SQLite is initialized */
    CHECK(p_test_control(23) == SQLITE_OK, "test_control(ISINIT)=%d", p_test_control(23));

    /* #8: sqlite3_vfs_register rejects fake guest VFS safely while accepting host VFS */
    char fake_vfs[256];
    memset(fake_vfs, 0, sizeof(fake_vfs));
    CHECK(p_sqlite3_vfs_register(fake_vfs, 0) != SQLITE_OK, "vfs_register should reject unknown guest vfs");
    void *host_vfs = p_sqlite3_vfs_find(NULL);
    CHECK(host_vfs != NULL, "vfs_find(NULL) returned NULL");
    if (host_vfs) CHECK(p_sqlite3_vfs_register(host_vfs, 0) == SQLITE_OK, "vfs_register(host_vfs) failed");

    /* #4 & #5 & #9 & #15 & #16: same-pointer multi-dtor out-of-order + error path,
     * collation remove/error xDestroy contract, close_v2 zombie hook, prepare_v2 nByte, strnicmp */
    sqlite3 *rdb = NULL;
    CHECK(p_sqlite3_open(":memory:", &rdb) == SQLITE_OK && rdb != NULL, "open rdb failed");
    static char shared_val[] = "shared";
    sqlite3_stmt *sa = NULL, *sb = NULL;
    CHECK(p_sqlite3_prepare_v2(rdb, "SELECT ?;", 4096, &sa, NULL) == SQLITE_OK && sa != NULL, "prepare sa with large nByte failed");
    CHECK(p_sqlite3_prepare_v2(rdb, "SELECT ?;", -1, &sb, NULL) == SQLITE_OK && sb != NULL, "prepare sb failed");
    g_dtor_a_cnt = g_dtor_b_cnt = g_dtor_c_cnt = 0;
    CHECK(p_sqlite3_bind_text(sa, 1, shared_val, 6, test_dtor_a) == SQLITE_OK, "bind sa failed");
    CHECK(p_sqlite3_bind_text(sb, 1, shared_val, 6, test_dtor_b) == SQLITE_OK, "bind sb failed");
    /* Out-of-range bind triggers synchronous dtor_c without touching dtor_a/dtor_b */
    CHECK(p_sqlite3_bind_text(sb, 99, shared_val, 6, test_dtor_c) != SQLITE_OK, "bind out-of-range should fail");
    CHECK(g_dtor_a_cnt == 0 && g_dtor_b_cnt == 0 && g_dtor_c_cnt == 1,
          "after failed bind: a=%d b=%d c=%d", g_dtor_a_cnt, g_dtor_b_cnt, g_dtor_c_cnt);
    /* Finalize sb BEFORE sa (out-of-order): only dtor_b fires! */
    CHECK(p_sqlite3_finalize(sb) == SQLITE_OK, "finalize sb failed");
    CHECK(g_dtor_a_cnt == 0 && g_dtor_b_cnt == 1, "after finalize sb: a=%d b=%d", g_dtor_a_cnt, g_dtor_b_cnt);
    CHECK(p_sqlite3_finalize(sa) == SQLITE_OK, "finalize sa failed");
    CHECK(g_dtor_a_cnt == 1 && g_dtor_b_cnt == 1, "after finalize sa: a=%d b=%d", g_dtor_a_cnt, g_dtor_b_cnt);

    /* #5: create_collation_v2 removal & error must NOT double-call or invoke passed xDestroy */
    g_coll_dtor_called = 0;
    g_coll_dtor_unexpected = 0;
    CHECK(p_sqlite3_create_collation_v2(rdb, "rev2", SQLITE_UTF8, &coll_tag, test_rev_collation, test_coll_dtor) == SQLITE_OK,
          "create_collation_v2(rev2) failed");
    CHECK(p_sqlite3_create_collation_v2(rdb, "rev2", SQLITE_UTF8, &coll_tag, NULL, test_coll_dtor_no) == SQLITE_OK,
          "remove collation rev2 failed");
    CHECK(g_coll_dtor_called == 1 && g_coll_dtor_unexpected == 0,
          "collation remove dtors: old=%d new=%d", g_coll_dtor_called, g_coll_dtor_unexpected);
    CHECK(p_sqlite3_create_collation_v2(rdb, "badc", 999, &coll_tag, test_rev_collation, test_coll_dtor_no) != SQLITE_OK,
          "create_collation_v2 invalid eTextRep should fail");
    CHECK(g_coll_dtor_unexpected == 0, "failed create_collation_v2 should NOT call xDestroy");

    /* #9: close_v2 zombie connection preserves trace_v2 hook until statement finalize */
    int ztag = 0x5A5A;
    g_zombie_trace_cnt = 0;
    CHECK(p_sqlite3_trace_v2(rdb, 1 /* SQLITE_TRACE_STMT */, test_trace_v2_cb, &ztag) == SQLITE_OK, "trace_v2 failed");
    sqlite3_stmt *zst = NULL;
    CHECK(p_sqlite3_prepare_v2(rdb, "SELECT 42;", -1, &zst, NULL) == SQLITE_OK && zst != NULL, "prepare zst failed");
    CHECK(p_sqlite3_close_v2(rdb) == SQLITE_OK, "close_v2 zombie failed");
    CHECK(p_sqlite3_step(zst) == SQLITE_ROW && p_sqlite3_column_int(zst, 0) == 42, "step on zombie db failed");
    CHECK(g_zombie_trace_cnt >= 1, "zombie trace_v2 hook did not fire: %d", g_zombie_trace_cnt);
    CHECK(p_sqlite3_finalize(zst) == SQLITE_OK, "finalize zombie stmt failed");

    /* #15 & #16: strnicmp & create_filename negative nParam */
    CHECK(p_sqlite3_strnicmp("AbCd", "aBcX", 3) == 0, "strnicmp mismatch");
    CHECK(p_sqlite3_create_filename("a", "b", "c", -1, NULL) == NULL, "create_filename(-1) should return NULL");

    FreeLibrary(h);
}

/* ---- ODBC types & tests (odbc32 + odbccp32 + odbccu32) ---- */
typedef short SQLRETURN;
typedef short SQLSMALLINT;
typedef unsigned short SQLUSMALLINT;
typedef int SQLINTEGER;
typedef unsigned int SQLUINTEGER;
typedef intptr_t SQLLEN;
typedef uintptr_t SQLULEN;
typedef void *SQLHANDLE;

#define SQL_SUCCESS           0
#define SQL_SUCCESS_WITH_INFO 1
#define SQL_NO_DATA           100
#define SQL_ERROR             (-1)
#define SQL_INVALID_HANDLE    (-2)
#define SQL_HANDLE_ENV        1
#define SQL_HANDLE_DBC        2
#define SQL_HANDLE_STMT       3
#define SQL_HANDLE_DESC       4
#define SQL_NTS               (-3)
#define SQL_ATTR_ODBC_VERSION 200
#define SQL_OV_ODBC3          ((void *)3)
#define SQL_FETCH_NEXT        1
#define SQL_FETCH_FIRST       2
#define SQL_FETCH_FIRST_USER  31
#define SQL_API_ODBC3_ALL_FUNCTIONS 999
#define SQL_API_SQLALLOCHANDLE 1001
#define SQL_ODBC_VER          10
#define SQL_DM_VER            171
#define SQL_DIAG_NUMBER       2
#define SQL_DESC_ARRAY_SIZE   20
#define ODBC_BOTH_DSN         0
#define ODBC_USER_DSN         1
#define ODBC_SYSTEM_DSN       2
#define ODBC_INSTALL_COMPLETE 2

static void test_odbc(void)
{
    HMODULE h_odbc = LoadLibraryA("odbc32.dll");
    HMODULE h_cp = LoadLibraryA("odbccp32.dll");
    HMODULE h_cu = LoadLibraryA("odbccu32.dll");
    CHECK(h_odbc && h_cp && h_cu, "LoadLibrary ODBC DLLs failed: %p %p %p", (void *)h_odbc, (void *)h_cp, (void *)h_cu);
    if (!h_odbc || !h_cp || !h_cu) return;

#define LOAD_FN(mod, name, ret, ...) \
    typedef ret (WINAPI *t_##name)(__VA_ARGS__); \
    t_##name p_##name = (t_##name)(void *)GetProcAddress(mod, #name); \
    CHECK(p_##name != NULL, "GetProcAddress(%s) failed", #name)

    LOAD_FN(h_odbc, SQLAllocHandle, SQLRETURN, SQLSMALLINT, SQLHANDLE, SQLHANDLE *);
    LOAD_FN(h_odbc, SQLFreeHandle, SQLRETURN, SQLSMALLINT, SQLHANDLE);
    LOAD_FN(h_odbc, SQLSetEnvAttr, SQLRETURN, SQLHANDLE, SQLINTEGER, void *, SQLINTEGER);
    LOAD_FN(h_odbc, SQLGetEnvAttr, SQLRETURN, SQLHANDLE, SQLINTEGER, void *, SQLINTEGER, SQLINTEGER *);
    LOAD_FN(h_odbc, SQLSetConnectAttrW, SQLRETURN, SQLHANDLE, SQLINTEGER, void *, SQLINTEGER);
    LOAD_FN(h_odbc, SQLGetConnectAttrW, SQLRETURN, SQLHANDLE, SQLINTEGER, void *, SQLINTEGER, SQLINTEGER *);
    LOAD_FN(h_odbc, SQLSetStmtAttrW, SQLRETURN, SQLHANDLE, SQLINTEGER, void *, SQLINTEGER);
    LOAD_FN(h_odbc, SQLGetStmtAttrW, SQLRETURN, SQLHANDLE, SQLINTEGER, void *, SQLINTEGER, SQLINTEGER *);
    LOAD_FN(h_odbc, SQLSetDescFieldW, SQLRETURN, SQLHANDLE, SQLSMALLINT, SQLSMALLINT, void *, SQLINTEGER);
    LOAD_FN(h_odbc, SQLGetDescFieldW, SQLRETURN, SQLHANDLE, SQLSMALLINT, SQLSMALLINT, void *, SQLINTEGER, SQLINTEGER *);
    LOAD_FN(h_odbc, SQLCopyDesc, SQLRETURN, SQLHANDLE, SQLHANDLE);
    LOAD_FN(h_odbc, SQLBindCol, SQLRETURN, SQLHANDLE, SQLUSMALLINT, SQLSMALLINT, void *, SQLLEN, SQLLEN *);
    LOAD_FN(h_odbc, SQLGetDiagRecW, SQLRETURN, SQLSMALLINT, SQLHANDLE, SQLSMALLINT, WCHAR *, SQLINTEGER *, WCHAR *, SQLSMALLINT, SQLSMALLINT *);
    LOAD_FN(h_odbc, SQLGetDiagRec, SQLRETURN, SQLSMALLINT, SQLHANDLE, SQLSMALLINT, char *, SQLINTEGER *, char *, SQLSMALLINT, SQLSMALLINT *);
    LOAD_FN(h_odbc, SQLGetDiagFieldW, SQLRETURN, SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLSMALLINT, void *, SQLSMALLINT, SQLSMALLINT *);
    LOAD_FN(h_odbc, SQLGetDiagField, SQLRETURN, SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLSMALLINT, void *, SQLSMALLINT, SQLSMALLINT *);
    LOAD_FN(h_odbc, SQLConnectW, SQLRETURN, SQLHANDLE, WCHAR *, SQLSMALLINT, WCHAR *, SQLSMALLINT, WCHAR *, SQLSMALLINT);
    LOAD_FN(h_odbc, SQLDataSourcesW, SQLRETURN, SQLHANDLE, SQLUSMALLINT, WCHAR *, SQLSMALLINT, SQLSMALLINT *, WCHAR *, SQLSMALLINT, SQLSMALLINT *);
    LOAD_FN(h_odbc, SQLDriversW, SQLRETURN, SQLHANDLE, SQLUSMALLINT, WCHAR *, SQLSMALLINT, SQLSMALLINT *, WCHAR *, SQLSMALLINT, SQLSMALLINT *);
    LOAD_FN(h_odbc, SQLGetFunctions, SQLRETURN, SQLHANDLE, SQLUSMALLINT, SQLUSMALLINT *);
    LOAD_FN(h_odbc, SQLGetInfoW, SQLRETURN, SQLHANDLE, SQLUSMALLINT, void *, SQLSMALLINT, SQLSMALLINT *);
    LOAD_FN(h_odbc, SQLGetInfo, SQLRETURN, SQLHANDLE, SQLUSMALLINT, void *, SQLSMALLINT, SQLSMALLINT *);

    LOAD_FN(h_cp, SQLValidDSNW, BOOL, LPCWSTR);
    LOAD_FN(h_cp, SQLValidDSN, BOOL, LPCSTR);
    LOAD_FN(h_cp, SQLSetConfigMode, BOOL, WORD);
    LOAD_FN(h_cp, SQLGetConfigMode, BOOL, WORD *);
    LOAD_FN(h_cp, SQLWriteDSNToIniW, BOOL, LPCWSTR, LPCWSTR);
    LOAD_FN(h_cp, SQLRemoveDSNFromIniW, BOOL, LPCWSTR);
    LOAD_FN(h_cp, SQLWritePrivateProfileStringW, BOOL, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    LOAD_FN(h_cp, SQLGetPrivateProfileStringW, int, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, int, LPCWSTR);
    LOAD_FN(h_cp, SQLInstallDriverExW, BOOL, LPCWSTR, LPCWSTR, LPWSTR, WORD, WORD *, WORD, DWORD *);
    LOAD_FN(h_cp, SQLGetInstalledDriversW, BOOL, LPWSTR, WORD, WORD *);
    LOAD_FN(h_cp, SQLRemoveDriverW, BOOL, LPCWSTR, BOOL, DWORD *);
    LOAD_FN(h_cp, SQLConfigDataSourceW, BOOL, HWND, WORD, LPCWSTR, LPCWSTR);
    LOAD_FN(h_cp, SQLPostInstallerErrorW, SQLRETURN, DWORD, LPCWSTR);
    LOAD_FN(h_cp, SQLInstallerErrorW, SQLRETURN, WORD, DWORD *, LPWSTR, WORD, WORD *);
    LOAD_FN(h_cp, SQLWriteFileDSNW, BOOL, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    LOAD_FN(h_cp, SQLReadFileDSNW, BOOL, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, WORD, WORD *);
    LOAD_FN(h_cp, SQLReadFileDSN, BOOL, LPCSTR, LPCSTR, LPCSTR, LPSTR, WORD, WORD *);

    typedef SQLRETURN (WINAPI *t_cu_set_stmt)(SQLHANDLE, SQLINTEGER, void *, SQLINTEGER);
    typedef SQLRETURN (WINAPI *t_cu_get_stmt)(SQLHANDLE, SQLINTEGER, void *, SQLINTEGER, SQLINTEGER *);
    typedef SQLRETURN (WINAPI *t_cu_free_stmt)(SQLHANDLE, SQLUSMALLINT);
    t_cu_set_stmt cu_set_stmt = (t_cu_set_stmt)(void *)GetProcAddress(h_cu, "SQLSetStmtAttr");
    t_cu_get_stmt cu_get_stmt = (t_cu_get_stmt)(void *)GetProcAddress(h_cu, "SQLGetStmtAttr");
    t_cu_free_stmt cu_free_stmt = (t_cu_free_stmt)(void *)GetProcAddress(h_cu, "SQLFreeStmt");
    CHECK(cu_set_stmt && cu_get_stmt && cu_free_stmt, "odbccu32 exports missing");

    /* 1. Handle hierarchy + ENV/DBC/STMT/DESC lifecycle & sequence checks */
    SQLHANDLE env = NULL, dbc = NULL, stmt = NULL, desc1 = NULL, desc2 = NULL;
    CHECK(p_SQLAllocHandle(SQL_HANDLE_ENV, NULL, &env) == SQL_SUCCESS && env != NULL, "AllocHandle(ENV) failed");

    /* DBC before SQL_ATTR_ODBC_VERSION must fail with HY010 */
    CHECK(p_SQLAllocHandle(SQL_HANDLE_DBC, env, &dbc) == SQL_ERROR, "AllocHandle(DBC) before version should fail");
    WCHAR state[8] = {0}, msg[256] = {0};
    SQLINTEGER nat = 0;
    SQLSMALLINT mlen = 0;
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_ENV, env, 1, state, &nat, msg, 256, &mlen) == SQL_SUCCESS, "GetDiagRecW(ENV) failed");
    CHECK(wcscmp(state, L"HY010") == 0, "expected HY010, got %ls", state);

    /* Set & get ODBC version */
    CHECK(p_SQLSetEnvAttr(env, SQL_ATTR_ODBC_VERSION, SQL_OV_ODBC3, 0) == SQL_SUCCESS, "SetEnvAttr(ODBC3) failed");
    SQLUINTEGER ver = 0;
    CHECK(p_SQLGetEnvAttr(env, SQL_ATTR_ODBC_VERSION, &ver, sizeof(ver), NULL) == SQL_SUCCESS && ver == 3,
          "GetEnvAttr(ODBC3) got %u", ver);

    /* Allocate DBC, STMT, DESC */
    CHECK(p_SQLAllocHandle(SQL_HANDLE_DBC, env, &dbc) == SQL_SUCCESS && dbc != NULL, "AllocHandle(DBC) failed");
    CHECK(p_SQLAllocHandle(SQL_HANDLE_STMT, dbc, &stmt) == SQL_SUCCESS && stmt != NULL, "AllocHandle(STMT) failed");
    CHECK(p_SQLAllocHandle(SQL_HANDLE_DESC, dbc, &desc1) == SQL_SUCCESS && desc1 != NULL, "AllocHandle(DESC1) failed");
    CHECK(p_SQLAllocHandle(SQL_HANDLE_DESC, dbc, &desc2) == SQL_SUCCESS && desc2 != NULL, "AllocHandle(DESC2) failed");

    /* Connect attr + Stmt attr (including Win64 SQLULEN/pointer attrs #20) + Desc field + CopyDesc */
    CHECK(p_SQLSetConnectAttrW(dbc, 103 /* LOGIN_TIMEOUT */, (void *)45, 0) == SQL_SUCCESS, "SetConnectAttrW failed");
    SQLUINTEGER lt = 0;
    SQLINTEGER slen = 0;
    CHECK(p_SQLGetConnectAttrW(dbc, 103, &lt, sizeof(lt), &slen) == SQL_SUCCESS && lt == 45 && slen == (SQLINTEGER)sizeof(SQLUINTEGER),
          "GetConnectAttrW got %u len=%d", lt, slen);
    CHECK(p_SQLSetConnectAttrW(dbc, 111 /* QUIET_MODE */, (void *)(uintptr_t)0x123456, 0) == SQL_SUCCESS, "SetConnectAttrW(QUIET_MODE) failed");
    uintptr_t qm = 0;
    slen = 0;
    CHECK(p_SQLGetConnectAttrW(dbc, 111, &qm, sizeof(qm), &slen) == SQL_SUCCESS && qm == 0x123456 && slen == (SQLINTEGER)sizeof(uintptr_t),
          "GetConnectAttrW(QUIET_MODE) got %p len=%d", (void *)qm, slen);

    CHECK(cu_set_stmt(stmt, 1 /* MAX_ROWS */, (void *)123, 0) == SQL_SUCCESS, "odbccu32 SQLSetStmtAttr failed");
    SQLULEN mr = 0;
    slen = 0;
    CHECK(cu_get_stmt(stmt, 1, &mr, sizeof(mr), &slen) == SQL_SUCCESS && mr == 123 && slen == (SQLINTEGER)sizeof(SQLULEN),
          "odbccu32 SQLGetStmtAttr got %lu len=%d", (unsigned long)mr, slen);

    CHECK(p_SQLSetDescFieldW(desc1, 0, SQL_DESC_ARRAY_SIZE, (void *)16, 0) == SQL_SUCCESS, "SetDescFieldW failed");
    CHECK(p_SQLCopyDesc(desc1, desc2) == SQL_SUCCESS, "SQLCopyDesc failed");
    SQLULEN arr_sz = 0;
    CHECK(p_SQLGetDescFieldW(desc2, 0, SQL_DESC_ARRAY_SIZE, &arr_sz, sizeof(arr_sz), NULL) == SQL_SUCCESS && arr_sz == 16,
          "GetDescFieldW after CopyDesc got %lu", (unsigned long)arr_sz);

    /* #21: Explicit ARD association, SQLBindCol sync, NULL revert, and SQLFreeHandle(DESC) auto-revert */
    SQLHANDLE imp_ard = NULL, cur_ard = NULL;
    CHECK(p_SQLGetStmtAttrW(stmt, 10010 /* SQL_ATTR_APP_ROW_DESC */, &imp_ard, sizeof(imp_ard), NULL) == SQL_SUCCESS && imp_ard != NULL,
          "GetStmtAttrW(ARD) failed");
    CHECK(p_SQLSetStmtAttrW(stmt, 10010, desc1, 0) == SQL_SUCCESS, "SetStmtAttrW(ARD=desc1) failed");
    int col_buf = 0;
    SQLLEN col_ind = 0;
    CHECK(p_SQLBindCol(stmt, 1, 4 /* SQL_C_LONG */, &col_buf, sizeof(col_buf), &col_ind) == SQL_SUCCESS, "SQLBindCol on explicit ARD failed");
    SQLSMALLINT dcnt = -1, icnt = -1;
    CHECK(p_SQLGetDescFieldW(desc1, 0, 1001 /* SQL_DESC_COUNT */, &dcnt, sizeof(dcnt), NULL) == SQL_SUCCESS && dcnt == 1,
          "explicit ARD desc_count=%d", dcnt);
    CHECK(p_SQLGetDescFieldW(imp_ard, 0, 1001, &icnt, sizeof(icnt), NULL) == SQL_SUCCESS && icnt == 0,
          "implicit ARD desc_count=%d", icnt);
    CHECK(p_SQLSetStmtAttrW(stmt, 10010, NULL, 0) == SQL_SUCCESS, "SetStmtAttrW(ARD=NULL) failed");
    CHECK(p_SQLGetStmtAttrW(stmt, 10010, &cur_ard, sizeof(cur_ard), NULL) == SQL_SUCCESS && cur_ard == imp_ard,
          "ARD did not revert on NULL");
    CHECK(p_SQLSetStmtAttrW(stmt, 10010, desc1, 0) == SQL_SUCCESS, "re-associate desc1 failed");
    CHECK(p_SQLFreeHandle(SQL_HANDLE_DESC, desc1) == SQL_SUCCESS, "FreeHandle(DESC1) while associated failed");
    desc1 = NULL;
    CHECK(p_SQLGetStmtAttrW(stmt, 10010, &cur_ard, sizeof(cur_ard), NULL) == SQL_SUCCESS && cur_ard == imp_ard,
          "ARD did not revert when explicit desc1 freed");

    /* SQLGetFunctions & SQLGetInfoW (including truncation 01004) */
    SQLUSMALLINT bitmap[250] = {0};
    CHECK(p_SQLGetFunctions(dbc, SQL_API_ODBC3_ALL_FUNCTIONS, bitmap) == SQL_SUCCESS, "SQLGetFunctions(ALL3) failed");
    CHECK((bitmap[SQL_API_SQLALLOCHANDLE >> 4] & (1u << (SQL_API_SQLALLOCHANDLE & 15))) != 0, "SQLAllocHandle bit not set");
    SQLUSMALLINT one = 0;
    CHECK(p_SQLGetFunctions(dbc, SQL_API_SQLALLOCHANDLE, &one) == SQL_SUCCESS && one == 1, "SQLGetFunctions(single) failed");

    WCHAR info_buf[32] = {0};
    SQLSMALLINT info_len = 0;
    CHECK(p_SQLGetInfoW(dbc, SQL_ODBC_VER, info_buf, (SQLSMALLINT)sizeof(info_buf), &info_len) == SQL_SUCCESS, "SQLGetInfoW(ODBC_VER) failed");
    CHECK(wcsncmp(info_buf, L"03.", 3) == 0, "ODBC_VER=%ls", info_buf);
    WCHAR tiny[3] = {0};
    CHECK(p_SQLGetInfoW(dbc, SQL_DM_VER, tiny, (SQLSMALLINT)sizeof(tiny), &info_len) == SQL_SUCCESS_WITH_INFO,
          "SQLGetInfoW truncation expected SQL_SUCCESS_WITH_INFO");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc, 1, state, &nat, msg, 256, &mlen) == SQL_SUCCESS && wcscmp(state, L"01004") == 0,
          "expected 01004, got %ls", state);

    /* #12: SQLGetInfo (ANSI) truncation records SQLSTATE 01004 */
    char tiny_a[4] = {0}, state_a[8] = {0}, msg_a[256] = {0};
    CHECK(p_SQLGetInfo(dbc, SQL_DM_VER, tiny_a, (SQLSMALLINT)sizeof(tiny_a), &info_len) == SQL_SUCCESS_WITH_INFO,
          "SQLGetInfo(A) truncation expected SQL_SUCCESS_WITH_INFO");
    CHECK(p_SQLGetDiagRec(SQL_HANDLE_DBC, dbc, 1, state_a, &nat, msg_a, 256, &mlen) == SQL_SUCCESS && strcmp(state_a, "01004") == 0,
          "SQLGetInfo(A) expected 01004, got %s", state_a);

    /* #11: Negative BufferLength rejected safely without writing & SQLGetDiagField(A) size query >65 chars */
    CHECK(p_SQLSetConnectAttrW(dbc, 109 /* CURRENT_CATALOG */, (void *)L"cat1", SQL_NTS) == SQL_SUCCESS, "SetConnectAttrW(CAT) failed");
    WCHAR sentinel[4] = { L'Z', L'Z', L'Z', 0 };
    CHECK(p_SQLGetConnectAttrW(dbc, 109, sentinel, -100000, &slen) == SQL_ERROR && sentinel[0] == L'Z',
          "negative BufferLength in SQLGetConnectAttrW should fail without writing");
    CHECK(p_SQLGetInfoW(dbc, SQL_DM_VER, sentinel, -100, &info_len) == SQL_ERROR && sentinel[0] == L'Z',
          "negative BufferLength in SQLGetInfoW should fail without writing");

    /* SQLConnectW to nonexistent DSN -> SQL_ERROR + IM002 */
    CHECK(p_SQLConnectW(dbc, (WCHAR *)L"NoSuchDsn_459", SQL_NTS, NULL, 0, NULL, 0) == SQL_ERROR, "Connect to missing DSN should fail");
    SQLINTEGER dnum = 0;
    CHECK(p_SQLGetDiagFieldW(SQL_HANDLE_DBC, dbc, 0, SQL_DIAG_NUMBER, &dnum, sizeof(dnum), NULL) == SQL_SUCCESS && dnum == 1,
          "SQL_DIAG_NUMBER=%d", dnum);
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_DBC, dbc, 1, state, &nat, msg, 256, &mlen) == SQL_SUCCESS && wcscmp(state, L"IM002") == 0,
          "expected IM002, got %ls", state);
    SQLSMALLINT full_msg_len = 0;
    CHECK(p_SQLGetDiagField(SQL_HANDLE_DBC, dbc, 1, 6 /* SQL_DIAG_MESSAGE_TEXT */, NULL, 0, &full_msg_len) == SQL_SUCCESS_WITH_INFO &&
          full_msg_len > 65, "SQLGetDiagField(A) size query got %d", full_msg_len);
    CHECK(p_SQLGetDiagFieldW(SQL_HANDLE_DBC, dbc, 1, 6, sentinel, -100, &mlen) == SQL_ERROR && sentinel[0] == L'Z',
          "negative BufferLength in SQLGetDiagFieldW should fail");

    /* #10: HandleType == 0 must return SQL_INVALID_HANDLE (never wildcard) */
    CHECK(p_SQLFreeHandle(0, env) == SQL_INVALID_HANDLE, "SQLFreeHandle(0, env) must return SQL_INVALID_HANDLE");
    CHECK(p_SQLGetDiagRecW(0, dbc, 1, state, &nat, msg, 256, &mlen) == SQL_INVALID_HANDLE,
          "SQLGetDiagRecW(0, dbc) must return SQL_INVALID_HANDLE");
    CHECK(p_SQLGetDiagFieldW(0, dbc, 0, SQL_DIAG_NUMBER, &dnum, sizeof(dnum), NULL) == SQL_INVALID_HANDLE,
          "SQLGetDiagFieldW(0, dbc) must return SQL_INVALID_HANDLE");

    /* 2. odbccp32: Validation, ConfigMode, Registry Driver & DSN round-trip + SQLDataSourcesW */
    CHECK(p_SQLValidDSNW(L"TitaniaTestDSN") == TRUE, "ValidDSNW valid failed");
    CHECK(p_SQLValidDSNW(L"Bad[DSN]") == FALSE, "ValidDSNW invalid char should fail");
    CHECK(p_SQLValidDSNW(L"") == FALSE, "ValidDSNW empty should fail");
    CHECK(p_SQLValidDSNW(L"012345678901234567890123456789012") == FALSE, "ValidDSNW >32 chars should fail");
    CHECK(p_SQLValidDSN("Good_DSN_1") == TRUE && p_SQLValidDSN("bad=dsn") == FALSE, "ValidDSN(A) failed");

    WORD cm = 99;
    CHECK(p_SQLSetConfigMode(ODBC_USER_DSN) == TRUE, "SQLSetConfigMode(USER) failed");
    CHECK(p_SQLGetConfigMode(&cm) == TRUE && cm == ODBC_USER_DSN, "SQLGetConfigMode got %u", cm);
    CHECK(p_SQLSetConfigMode(99) == FALSE, "SQLSetConfigMode(99) should fail");
    DWORD inst_code = 0;
    WCHAR inst_msg[128] = {0};
    WORD inst_len = 0;
    CHECK(p_SQLInstallerErrorW(1, &inst_code, inst_msg, 128, &inst_len) == SQL_SUCCESS && inst_code != 0,
          "SQLInstallerErrorW(1) failed");

    /* SQLPostInstallerErrorW round-trip */
    CHECK(p_SQLPostInstallerErrorW(12345, L"Custom installer error") == SQL_SUCCESS, "PostInstallerErrorW failed");
    CHECK(p_SQLInstallerErrorW(2, &inst_code, inst_msg, 128, &inst_len) == SQL_SUCCESS && inst_code == 12345,
          "InstallerErrorW(2) got code=%lu", (unsigned long)inst_code);
    CHECK(p_SQLInstallerErrorW(3, &inst_code, inst_msg, 128, &inst_len) == SQL_NO_DATA, "InstallerErrorW(3) should be SQL_NO_DATA");

    /* Install driver, verify in SQLGetInstalledDriversW & SQLDriversW */
    const WCHAR drv_spec[] = L"TitaniaMockDriver459\0Driver=mock459.dll\0Setup=mock459.dll\0\0";
    WCHAR drv_path[MAX_PATH] = {0};
    WORD drv_plen = 0;
    DWORD drv_usage = 0;
    CHECK(p_SQLInstallDriverExW(drv_spec, NULL, drv_path, MAX_PATH, &drv_plen, ODBC_INSTALL_COMPLETE, &drv_usage) == TRUE,
          "SQLInstallDriverExW failed");
    CHECK(drv_usage >= 1 && drv_plen > 0, "drv_usage=%lu plen=%u", (unsigned long)drv_usage, drv_plen);

    WCHAR inst_drvs[1024] = {0};
    WORD inst_drvs_len = 0;
    CHECK(p_SQLGetInstalledDriversW(inst_drvs, 1024, &inst_drvs_len) == TRUE, "SQLGetInstalledDriversW failed");
    int found_drv = 0;
    for (const WCHAR *p = inst_drvs; *p; p += wcslen(p) + 1) {
        if (wcscmp(p, L"TitaniaMockDriver459") == 0) found_drv = 1;
    }
    CHECK(found_drv == 1, "TitaniaMockDriver459 not in SQLGetInstalledDriversW");

    /* Write DSN + PrivateProfileString + verify via SQLDataSourcesW */
    CHECK(p_SQLWriteDSNToIniW(L"TitaniaDSN459", L"TitaniaMockDriver459") == TRUE, "SQLWriteDSNToIniW failed");
    CHECK(p_SQLWritePrivateProfileStringW(L"TitaniaDSN459", L"Server", L"db.local", L"ODBC.INI") == TRUE,
          "SQLWritePrivateProfileStringW failed");
    WCHAR pp_val[128] = {0};
    int pp_n = p_SQLGetPrivateProfileStringW(L"TitaniaDSN459", L"Server", L"def", pp_val, 128, L"ODBC.INI");
    CHECK(pp_n == 8 && wcscmp(pp_val, L"db.local") == 0, "GetPrivateProfileStringW got n=%d val=%ls", pp_n, pp_val);

    int found_dsn = 0;
    WCHAR ds_name[128] = {0}, ds_desc[128] = {0};
    SQLSMALLINT dn1 = 0, dn2 = 0;
    SQLRETURN dsr = p_SQLDataSourcesW(env, SQL_FETCH_FIRST_USER, ds_name, 128, &dn1, ds_desc, 128, &dn2);
    while (dsr == SQL_SUCCESS || dsr == SQL_SUCCESS_WITH_INFO) {
        if (wcscmp(ds_name, L"TitaniaDSN459") == 0 && wcscmp(ds_desc, L"TitaniaMockDriver459") == 0) {
            found_dsn = 1;
        }
        dsr = p_SQLDataSourcesW(env, SQL_FETCH_NEXT, ds_name, 128, &dn1, ds_desc, 128, &dn2);
    }
    CHECK(found_dsn == 1, "TitaniaDSN459 not returned by SQLDataSourcesW");

    /* #13: ODBC_BOTH_DSN reads HKLM System DSNs even when HKCU User DSN exists */
    CHECK(p_SQLSetConfigMode(ODBC_SYSTEM_DSN) == TRUE, "SQLSetConfigMode(SYSTEM) failed");
    CHECK(p_SQLWriteDSNToIniW(L"TitaniaSysDSN459", L"TitaniaMockDriver459") == TRUE, "SQLWriteDSNToIniW(Sys) failed");
    CHECK(p_SQLWritePrivateProfileStringW(L"TitaniaSysDSN459", L"Server", L"sys.local", L"ODBC.INI") == TRUE,
          "SQLWritePrivateProfileStringW(Sys) failed");
    CHECK(p_SQLSetConfigMode(ODBC_BOTH_DSN) == TRUE, "SQLSetConfigMode(BOTH) failed");
    pp_n = p_SQLGetPrivateProfileStringW(L"TitaniaSysDSN459", L"Server", L"def", pp_val, 128, L"ODBC.INI");
    CHECK(pp_n == 9 && wcscmp(pp_val, L"sys.local") == 0, "ODBC_BOTH_DSN SysDSN Server got n=%d val=%ls", pp_n, pp_val);
    pp_n = p_SQLGetPrivateProfileStringW(L"ODBC Data Sources", L"TitaniaSysDSN459", L"def", pp_val, 128, L"ODBC.INI");
    CHECK(wcscmp(pp_val, L"TitaniaMockDriver459") == 0, "ODBC_BOTH_DSN ODBC Data Sources SysDSN got val=%ls", pp_val);
    WCHAR enum_buf[512] = {0};
    int en = p_SQLGetPrivateProfileStringW(L"ODBC Data Sources", NULL, L"", enum_buf, 512, L"ODBC.INI");
    int saw_user = 0, saw_sys = 0;
    for (const WCHAR *ep = enum_buf; en > 0 && *ep; ep += wcslen(ep) + 1) {
        if (wcscmp(ep, L"TitaniaDSN459") == 0) saw_user = 1;
        if (wcscmp(ep, L"TitaniaSysDSN459") == 0) saw_sys = 1;
    }
    CHECK(saw_user == 1 && saw_sys == 1, "ODBC_BOTH_DSN enum missed user=%d sys=%d", saw_user, saw_sys);

    /* #23: SQLConfigDataSourceW accepts ODBC_REMOVE_DEFAULT_DSN (7) */
    CHECK(p_SQLConfigDataSourceW(NULL, 7 /* ODBC_REMOVE_DEFAULT_DSN */, NULL, NULL) == TRUE,
          "SQLConfigDataSourceW(ODBC_REMOVE_DEFAULT_DSN) failed");

    /* Cleanup DSNs & driver */
    CHECK(p_SQLSetConfigMode(ODBC_USER_DSN) == TRUE, "SQLSetConfigMode(USER) cleanup failed");
    CHECK(p_SQLRemoveDSNFromIniW(L"TitaniaDSN459") == TRUE, "SQLRemoveDSNFromIniW failed");
    CHECK(p_SQLSetConfigMode(ODBC_SYSTEM_DSN) == TRUE, "SQLSetConfigMode(SYSTEM) cleanup failed");
    CHECK(p_SQLRemoveDSNFromIniW(L"TitaniaSysDSN459") == TRUE, "SQLRemoveDSNFromIniW(Sys) failed");
    CHECK(p_SQLRemoveDriverW(L"TitaniaMockDriver459", FALSE, &drv_usage) == TRUE, "SQLRemoveDriverW failed");
    CHECK(p_SQLSetConfigMode(ODBC_BOTH_DSN) == TRUE, "SQLSetConfigMode(BOTH) failed");

    /* File DSN round-trip + #3 long >300-char value via ANSI SQLReadFileDSN */
    WCHAR wtmp[MAX_PATH] = {0}, fdsn[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, wtmp);
    wsprintfW(fdsn, L"%sp4_db_459_%lu.dsn", wtmp, GetCurrentProcessId());
    DeleteFileW(fdsn);
    CHECK(p_SQLWriteFileDSNW(fdsn, L"ODBC", L"DRIVER", L"SQLite3") == TRUE, "SQLWriteFileDSNW failed");
    WCHAR long_val[321];
    for (int i = 0; i < 320; ++i) long_val[i] = (WCHAR)(L'A' + (i % 26));
    long_val[320] = 0;
    CHECK(p_SQLWriteFileDSNW(fdsn, L"ODBC", L"LONGVAL", long_val) == TRUE, "SQLWriteFileDSNW(LONGVAL) failed");
    WCHAR fval[64] = {0};
    WORD flen = 0;
    CHECK(p_SQLReadFileDSNW(fdsn, L"ODBC", L"DRIVER", fval, 64, &flen) == TRUE && wcscmp(fval, L"SQLite3") == 0,
          "SQLReadFileDSNW got %ls", fval);
    char fdsn_a[MAX_PATH] = {0};
    WideCharToMultiByte(CP_ACP, 0, fdsn, -1, fdsn_a, MAX_PATH, NULL, NULL);
    flen = 0;
    CHECK(p_SQLReadFileDSN(fdsn_a, "ODBC", "LONGVAL", NULL, 0, &flen) == TRUE && flen == 320,
          "SQLReadFileDSN(A) size query got %u", flen);
    char small_a[16] = {0};
    flen = 0;
    CHECK(p_SQLReadFileDSN(fdsn_a, "ODBC", "LONGVAL", small_a, 16, &flen) == TRUE && flen == 320 &&
          strlen(small_a) == 15 && strncmp(small_a, "ABCDEFGHIJKLMNO", 15) == 0,
          "SQLReadFileDSN(A) small buf got len=%u str=%s", flen, small_a);
    DeleteFileW(fdsn);

    /* Free handles in proper order + invalid handle safety */
    CHECK(cu_free_stmt(stmt, 1 /* SQL_DROP */) == SQL_SUCCESS, "odbccu32 SQLFreeStmt(DROP) failed");
    if (desc1) CHECK(p_SQLFreeHandle(SQL_HANDLE_DESC, desc1) == SQL_SUCCESS, "FreeHandle(DESC1) failed");
    CHECK(p_SQLFreeHandle(SQL_HANDLE_DESC, desc2) == SQL_SUCCESS, "FreeHandle(DESC2) failed");
    CHECK(p_SQLFreeHandle(SQL_HANDLE_DBC, dbc) == SQL_SUCCESS, "FreeHandle(DBC) failed");
    CHECK(p_SQLFreeHandle(SQL_HANDLE_ENV, env) == SQL_SUCCESS, "FreeHandle(ENV) failed");

    /* Double-free / invalid handle must return SQL_INVALID_HANDLE */
    CHECK(p_SQLFreeHandle(SQL_HANDLE_ENV, env) == SQL_INVALID_HANDLE, "double-free ENV should be INVALID_HANDLE");
    CHECK(p_SQLFreeHandle(SQL_HANDLE_DBC, NULL) == SQL_INVALID_HANDLE, "NULL DBC should be INVALID_HANDLE");
    CHECK(p_SQLGetDiagRecW(SQL_HANDLE_ENV, NULL, 1, state, &nat, msg, 256, &mlen) == SQL_INVALID_HANDLE,
          "NULL handle GetDiagRecW should be INVALID_HANDLE");

    FreeLibrary(h_cu);
    FreeLibrary(h_cp);
    FreeLibrary(h_odbc);
}

int main(void)
{
    test_winsqlite3();
    test_odbc();
    if (g_fail == 0) {
        printf("P4_DB_459 OK\n");
        return 0;
    }
    fprintf(stderr, "P4_DB_459 FAILED (%d failures)\n", g_fail);
    return 1;
}
