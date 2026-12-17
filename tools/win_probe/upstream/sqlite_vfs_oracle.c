/* SQLite win32 VFS oracle (docs: tools/win_probe/run_upstream.py, Blueprint #6): several processes share one
 * database through SQLite's real os_win.c, so cross-process LockFileEx byte-range locks, the WAL index in a shared
 * file mapping (CreateFileMapping/MapViewOfFile), mmap reads, FlushFileBuffers (synchronous=FULL) and SetEndOfFile
 * (wal_checkpoint(TRUNCATE)) all run as on Windows. The children are this exe ("child OP N").
 * Prints oracle-TSV v2 rows "sqlite.vfs.<case>\tPASS|FAIL\t-\t-\t<detail>"; every detail is deterministic, so the
 * Windows and the Titania run of the same exe compare. Exit 1 when a case failed.
 * Build: cl /O2 /MD sqlite_vfs_oracle.c sqlite3.c (MSVC), or x86_64/i686-w64-mingw32-gcc -O2 ... sqlite3.c
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

#define DB "vfs.db"
#define KIDS 4
#define ROWS 100
#define CHILD_WAIT_MS 60000
#define DETAIL 256

static int failures;

static void row(const char *name, int ok, const char *detail)
{
    printf("sqlite.vfs.%s\t%s\t-\t-\t%s\n", name, ok ? "PASS" : "FAIL", detail);
    fflush(stdout);
    failures += !ok;
}

/* the first column of the first row as an integer; -1 on error or no row */
static sqlite3_int64 one(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *st = NULL;
    sqlite3_int64 v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* the first column of the first row as text into buf ("(error)" on failure) */
static const char *one_text(sqlite3 *db, const char *sql, char *buf, int size)
{
    sqlite3_stmt *st = NULL;
    sqlite3_snprintf(size, buf, "(error)");
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
        sqlite3_snprintf(size, buf, "%s", (const char *)sqlite3_column_text(st, 0));
    sqlite3_finalize(st);
    return buf;
}

static sqlite3 *open_db(int busy_ms)
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(DB, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return NULL;
    }
    sqlite3_busy_timeout(db, busy_ms);
    return db;
}

/* insert: ROWS single-row write transactions, waiting for the lock; try: take the write lock without waiting;
 * tryins: one insert without waiting. -> the SQLite result code (SQLITE_BUSY = 5), the child's exit code */
static int child(const char *op, int n)
{
    int nowait = !strcmp(op, "try") || !strcmp(op, "tryins");
    sqlite3 *db = open_db(nowait ? 0 : 20000);
    char sql[128];
    int rc = 0, i;
    if (!db)
        return 100;
    if (!strcmp(op, "insert")) {
        rc = sqlite3_exec(db, "PRAGMA mmap_size=67108864", NULL, NULL, NULL);
        for (i = 0; i < ROWS && rc == SQLITE_OK; i++) {
            sqlite3_snprintf((int)sizeof(sql), sql, "BEGIN IMMEDIATE; INSERT INTO t VALUES(%d, %d, randomblob(300)); COMMIT",
                             n, i);
            rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
        }
    } else if (!strcmp(op, "try")) {
        rc = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
        if (rc == SQLITE_OK)
            rc = sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    } else if (!strcmp(op, "tryins") || !strcmp(op, "one")) {
        rc = sqlite3_exec(db, "INSERT INTO t VALUES(-1, 0, NULL)", NULL, NULL, NULL);
    } else {
        rc = 101;
    }
    sqlite3_close(db);
    return rc;
}

/* starts "this.exe child OP N"; NULL on failure */
static HANDLE spawn(const char *op, int n)
{
    char exe[MAX_PATH * 4], cmd[MAX_PATH * 4 + 64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD len = GetModuleFileNameA(NULL, exe, (DWORD)sizeof(exe));
    if (!len || len >= sizeof(exe))
        return NULL;
    sqlite3_snprintf((int)sizeof(cmd), cmd, "\"%s\" child %s %d", exe, op, n);
    memset(&si, 0, sizeof(si));
    si.cb = (DWORD)sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

/* runs `count` children OP 0..count-1 to completion; codes[i] = exit code, or 0x10000 + GetLastError() when one
 * did not start, or WAIT_TIMEOUT when the wait timed out or failed (then they are terminated and reaped).
 * -> 1 when all exited 0 */
static int run_children(const char *op, int count, DWORD *codes)
{
    HANDLE h[KIDS];
    int who[KIDS], i, started = 0, ok = 1, done;
    DWORD w;
    for (i = 0; i < count; i++) {
        HANDLE p = spawn(op, i);
        if (!p) {
            codes[i] = 0x10000 + GetLastError();
            ok = 0;
        } else {
            h[started] = p;
            who[started++] = i;
        }
    }
    w = started ? WaitForMultipleObjects((DWORD)started, h, TRUE, CHILD_WAIT_MS) : WAIT_OBJECT_0;
    done = w - WAIT_OBJECT_0 < (DWORD)started;
    for (i = 0; i < started; i++) {
        DWORD *code = &codes[who[i]];
        if (!done) {
            /* TerminateProcess is asynchronous: wait until the child is gone, so it no longer holds vfs.db open or
             * locked when the next case deletes it */
            TerminateProcess(h[i], WAIT_TIMEOUT);
            WaitForSingleObject(h[i], 10000);
        }
        if (!done || !GetExitCodeProcess(h[i], code))
            *code = WAIT_TIMEOUT;
        ok &= *code == 0;
        CloseHandle(h[i]);
    }
    return ok;
}

static DWORD run_child(const char *op)
{
    DWORD code = 0;
    run_children(op, 1, &code);
    return code;
}

/* a fresh database in journal mode `mode`, kept open by the parent for the whole case */
static sqlite3 *setup(const char *mode, char *detail)
{
    static const char *const files[] = {DB, DB "-wal", DB "-shm", DB "-journal"};
    char sql[64], got[32];
    sqlite3 *db;
    size_t i;
    for (i = 0; i < sizeof(files) / sizeof(*files); i++) {
        /* a file left by an earlier case (a child that could not be killed) would fail this case misleadingly */
        if (!DeleteFileA(files[i]) && GetLastError() != ERROR_FILE_NOT_FOUND) {
            sqlite3_snprintf(DETAIL, detail, "setup failed: DeleteFileA(%s): error %lu", files[i], GetLastError());
            return NULL;
        }
    }
    db = open_db(20000);
    if (!db) {
        sqlite3_snprintf(DETAIL, detail, "open failed");
        return NULL;
    }
    sqlite3_snprintf((int)sizeof(sql), sql, "PRAGMA journal_mode=%s", mode);
    if (strcmp(one_text(db, sql, got, (int)sizeof(got)), mode)
        || sqlite3_exec(db, "PRAGMA synchronous=FULL; PRAGMA mmap_size=67108864;"
                            "CREATE TABLE t(p INTEGER, i INTEGER, v BLOB)", NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_snprintf(DETAIL, detail, "setup failed: journal_mode=%s: %s", got, sqlite3_errmsg(db));
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

/* KIDS processes write ROWS transactions each, at the same time; nothing may be lost or corrupted */
static void multiproc_insert(sqlite3 *db, const char *name)
{
    DWORD codes[KIDS];
    char detail[DETAIL], ic[64];
    sqlite3_int64 n, distinct;
    if (!run_children("insert", KIDS, codes)) {
        sqlite3_snprintf((int)sizeof(detail), detail, "child exit codes %lu %lu %lu %lu",
                         codes[0], codes[1], codes[2], codes[3]);
        row(name, 0, detail);
        return;
    }
    n = one(db, "SELECT count(*) FROM t");
    distinct = one(db, "SELECT count(DISTINCT p * 1000 + i) FROM t");
    one_text(db, "PRAGMA integrity_check", ic, (int)sizeof(ic));
    sqlite3_snprintf((int)sizeof(detail), detail, "rows=%lld distinct=%lld integrity=%s", n, distinct, ic);
    row(name, n == KIDS * ROWS && distinct == n && !strcmp(ic, "ok"), detail);
}

static void wal_cases(void)
{
    char detail[DETAIL];
    sqlite3_stmt *st = NULL;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    long long wal = -1;
    int busy = -1, log = -1, ckpt = -1;
    sqlite3_int64 before, during, after;
    DWORD code;
    sqlite3 *db = setup("wal", detail);
    if (!db) {
        row("wal.multiproc_insert", 0, detail);
        return;
    }
    multiproc_insert(db, "wal.multiproc_insert");

    /* a reader's snapshot stays while another process commits (the WAL index is shared memory) */
    sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
    before = one(db, "SELECT count(*) FROM t");
    code = run_child("one");
    during = one(db, "SELECT count(*) FROM t");
    sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
    after = one(db, "SELECT count(*) FROM t");
    sqlite3_snprintf((int)sizeof(detail), detail, "writer=%lu before=%lld during=%lld after=%lld",
                     code, before, during, after);
    row("wal.snapshot_isolation", code == 0 && before >= 0 && during == before && after == before + 1, detail);

    /* everything copied back, the -wal file cut to 0 bytes */
    if (sqlite3_prepare_v2(db, "PRAGMA wal_checkpoint(TRUNCATE)", -1, &st, NULL) == SQLITE_OK
        && sqlite3_step(st) == SQLITE_ROW) {
        busy = sqlite3_column_int(st, 0);
        log = sqlite3_column_int(st, 1);
        ckpt = sqlite3_column_int(st, 2);
    }
    sqlite3_finalize(st);
    if (GetFileAttributesExA(DB "-wal", GetFileExInfoStandard, &fa))
        wal = ((long long)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
    sqlite3_snprintf((int)sizeof(detail), detail, "busy=%d log=%d checkpointed=%d wal_size=%lld", busy, log, ckpt, wal);
    row("wal.checkpoint_truncate", !busy && !log && !ckpt && !wal, detail);
    sqlite3_close(db);
}

static void rollback_cases(void)
{
    char detail[DETAIL];
    DWORD locked, unlocked;
    sqlite3 *db = setup("delete", detail);
    if (!db) {
        row("rollback.multiproc_insert", 0, detail);
        return;
    }
    multiproc_insert(db, "rollback.multiproc_insert");

    /* an EXCLUSIVE lock held here makes another process's write lock fail at once, and not after COMMIT */
    sqlite3_exec(db, "BEGIN EXCLUSIVE", NULL, NULL, NULL);
    locked = run_child("try");
    sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
    unlocked = run_child("try");
    sqlite3_snprintf((int)sizeof(detail), detail, "locked=%lu unlocked=%lu", locked, unlocked);
    row("rollback.exclusive_busy", locked == SQLITE_BUSY && unlocked == SQLITE_OK, detail);

    /* a SHARED lock held here (open read transaction) keeps another process from committing */
    sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
    one(db, "SELECT count(*) FROM t");
    locked = run_child("tryins");
    sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
    unlocked = run_child("tryins");
    sqlite3_snprintf((int)sizeof(detail), detail, "reading=%lu idle=%lu", locked, unlocked);
    row("rollback.shared_blocks_writer", locked == SQLITE_BUSY && unlocked == SQLITE_OK, detail);
    sqlite3_close(db);
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "child"))
        return child(argv[2], atoi(argv[3]));
    if (argc != 1) {
        fprintf(stderr, "usage: %s   (runs in the current directory, which it fills with " DB "*)\n", argv[0]);
        return 2;
    }
    wal_cases();
    rollback_cases();
    return failures != 0;
}
