/* SQLite 3 Win32 VFS conformance and stress driver (Blueprint #15), linked against the pinned upstream amalgamation.
 *
 *   sqlite_vfs_test.exe --list-tests        every test name, one per line
 *   sqlite_vfs_test.exe --test NAME         runs one test in the current directory: "PASS NAME", exit 0, or
 *                                           "FAIL NAME: line N: what -- detail", exit 1
 *   sqlite_vfs_test.exe --child DB STEP...  helper process for the multi-process tests (see child_main)
 *
 * The tests go through SQLite's real os_win.c: byte-range locks (LockFileEx/UnlockFileEx on the PENDING, RESERVED
 * and SHARED bytes), the WAL index (CreateFileMappingW/MapViewOfFile on -shm), memory-mapped I/O, journals
 * (FlushFileBuffers, DeleteFileW, SetEndOfFile), Unicode and \\?\ paths, temp files, URIs, backup, ATTACH and
 * threads; the win_* tests pin the bare Win32 behaviour os_win.c relies on. Every test is deterministic: other
 * connections, threads and processes are sequenced with events and pipes, never with timing alone.
 * tools/win_probe/replay_sqlite.py runs one process per test, on Windows (the oracle) and under Titania.
 * Strict C11 that MSVC accepts too: no compiler extensions, all output through sqlite3_snprintf. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

#define MAXW 2048
#define WHY 300
#define QERR (-424242)
#define RW_CREATE (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)
#define SUM "SELECT sum(id*31+length(v)+unicode(v)) FROM t"
#define COUNT "SELECT count(*) FROM t"
/* os_win.c's lock bytes (PENDING_BYTE, RESERVED_BYTE, SHARED_FIRST, SHARED_SIZE) */
#define PENDING 0x40000000u
#define RESERVED (PENDING + 1)
#define SHARED_FIRST (PENDING + 2)
#define SHARED_SIZE 510u

static const char *g_test = "";
static char g_detail[WHY];

static void out(const char *s)
{
    fputs(s, stdout);
    fflush(stdout);
}

static int fail_at(int line, const char *what)
{
    char buf[1024];
    sqlite3_snprintf(sizeof buf, buf, "FAIL %s: line %d: %s%s%s\n", g_test, line, what, g_detail[0] ? " -- " : "",
                     g_detail);
    out(buf);
    return 1;
}

static int fail_eq(int line, const char *a, const char *b, long long x, long long y)
{
    char buf[400];
    sqlite3_snprintf(sizeof buf, buf, "%s == %s (got %lld, want %lld)", a, b, x, y);
    return fail_at(line, buf);
}

#define CHECK(c) do { if (!(c)) return fail_at(__LINE__, #c); } while (0)
#define CHECK_EQ(a, b) do { long long a_ = (long long)(a), b_ = (long long)(b); \
    if (a_ != b_) return fail_eq(__LINE__, #a, #b, a_, b_); } while (0)
#define CALL(x) do { if (x) return 1; } while (0)     /* an h_* helper failed and said why */

/* ---- SQL helpers ---- */

static int exw(sqlite3 *db, const char *sql, char *why)
{
    char *err = 0;
    int rc = sqlite3_exec(db, sql, 0, 0, &err);
    if (rc != SQLITE_OK)
        sqlite3_snprintf(WHY, why, "rc %d from \"%.120s\": %s", rc, sql, err ? err : sqlite3_errstr(rc));
    else
        why[0] = 0;
    sqlite3_free(err);
    return rc;
}

static int ex(sqlite3 *db, const char *sql)
{
    return exw(db, sql, g_detail);
}

/* the first column of the first row as an integer, QERR on error or no row */
static sqlite3_int64 qiw(sqlite3 *db, const char *sql, char *why)
{
    sqlite3_stmt *st = 0;
    sqlite3_int64 v = QERR;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, 0);
    if (rc == SQLITE_OK) {
        rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            v = sqlite3_column_int64(st, 0);
            rc = SQLITE_OK;
        }
    }
    if (rc != SQLITE_OK)
        sqlite3_snprintf(WHY, why, "rc %d from \"%.120s\": %s", rc, sql, sqlite3_errmsg(db));
    else
        why[0] = 0;
    sqlite3_finalize(st);
    return v;
}

static sqlite3_int64 qi(sqlite3 *db, const char *sql)
{
    return qiw(db, sql, g_detail);
}

/* the first column of the first row as text ("" on error) */
static const char *qs(sqlite3 *db, const char *sql)
{
    static char buf[256];
    sqlite3_stmt *st = 0;
    buf[0] = 0;
    if (sqlite3_prepare_v2(db, sql, -1, &st, 0) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_text(st, 0))
        sqlite3_snprintf(sizeof buf, buf, "%s", (const char *)sqlite3_column_text(st, 0));
    else
        sqlite3_snprintf(WHY, g_detail, "\"%.120s\": %s", sql, sqlite3_errmsg(db));
    sqlite3_finalize(st);
    return buf;
}

static sqlite3 *opv(const char *name, int flags, const char *vfs)
{
    sqlite3 *db = 0;
    int rc = sqlite3_open_v2(name, &db, flags, vfs);
    if (rc != SQLITE_OK) {
        sqlite3_snprintf(WHY, g_detail, "open %.200s: rc %d %s", name, rc, db ? sqlite3_errmsg(db) : "");
        sqlite3_close(db);
        return 0;
    }
    return db;
}

static sqlite3 *op(const char *name)
{
    return opv(name, RW_CREATE, 0);
}

static int open_rc(const char *name, int flags)
{
    sqlite3 *db = 0;
    int rc = sqlite3_open_v2(name, &db, flags, 0);
    sqlite3_close(db);
    return rc;
}

/* table TBL(id INTEGER PRIMARY KEY, v TEXT) gets N rows: v is WIDTH lowercase 'a's and the id */
static int fill(sqlite3 *db, const char *tbl, int n, int width)
{
    char *sql = sqlite3_mprintf("CREATE TABLE IF NOT EXISTS \"%w\"(id INTEGER PRIMARY KEY, v TEXT);"
                                "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<%d) "
                                "INSERT INTO \"%w\"(v) SELECT replace(hex(zeroblob(%d)),'0','a')||i FROM c;",
                                tbl, n, tbl, width / 2);
    int rc = ex(db, sql);
    sqlite3_free(sql);
    return rc;
}

static int h_mkdb(const char *name, int n, int width)
{
    sqlite3 *db = op(name);
    CHECK(db);
    CHECK_EQ(fill(db, "t", n, width), SQLITE_OK);
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    return 0;
}

static int h_mkwal(const char *name, int n)
{
    sqlite3 *db = op(name);
    CHECK(db);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=WAL"), "wal") == 0);
    CHECK_EQ(fill(db, "t", n, 20), SQLITE_OK);
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    return 0;
}

static const char *side(const char *db, const char *suffix)
{
    static char ring[4][MAXW];
    static int k;
    char *b = ring[k++ & 3];
    sqlite3_snprintf(MAXW, b, "%s%s", db, suffix);
    return b;
}

static int integrity_ok(sqlite3 *db)
{
    return strcmp(qs(db, "PRAGMA integrity_check"), "ok") == 0;
}

/* ---- Win32 helpers (UTF-8 names) ---- */

static WCHAR *wide(const char *u8, WCHAR *w)
{
    if (!MultiByteToWideChar(CP_UTF8, 0, u8, -1, w, MAXW))
        w[0] = 0;
    return w;
}

static char *utf8(const WCHAR *w, char *u8)
{
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, u8, MAXW, 0, 0))
        u8[0] = 0;
    return u8;
}

static int weq(const WCHAR *a, const WCHAR *b)
{
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

static long long fsize(const char *u8)
{
    WCHAR w[MAXW];
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExW(wide(u8, w), GetFileExInfoStandard, &a))
        return -1;
    return ((long long)a.nFileSizeHigh << 32) | a.nFileSizeLow;
}

static int exists(const char *u8)
{
    WCHAR w[MAXW];
    return GetFileAttributesW(wide(u8, w)) != INVALID_FILE_ATTRIBUTES;
}

static HANDLE raw_open(const char *u8, DWORD access)
{
    WCHAR w[MAXW];
    return CreateFileW(wide(u8, w), access, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, 0);
}

static HANDLE raw_create(const char *u8)
{
    WCHAR w[MAXW];
    return CreateFileW(wide(u8, w), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0,
                       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
}

/* a LockFileEx that never waits: 0 or the Win32 error */
static DWORD lock_err(HANDLE h, DWORD off, DWORD len, int excl)
{
    OVERLAPPED o;
    memset(&o, 0, sizeof o);
    o.Offset = off;
    if (LockFileEx(h, LOCKFILE_FAIL_IMMEDIATELY | (excl ? LOCKFILE_EXCLUSIVE_LOCK : 0), 0, len, 0, &o))
        return 0;
    return GetLastError();
}

static DWORD unlock_err(HANDLE h, DWORD off, DWORD len)
{
    OVERLAPPED o;
    memset(&o, 0, sizeof o);
    o.Offset = off;
    return UnlockFileEx(h, 0, len, 0, &o) ? 0 : GetLastError();
}

/* could a foreign handle take this lock now? 0 (taken and given back) or the error */
static DWORD probe(HANDLE h, DWORD off, DWORD len, int excl)
{
    DWORD e = lock_err(h, off, len, excl);
    if (!e)
        unlock_err(h, off, len);
    return e;
}

static DWORD io_err(HANDLE h, DWORD off, void *buf, DWORD n, int write)
{
    OVERLAPPED o;
    DWORD got = 0;
    BOOL ok;
    memset(&o, 0, sizeof o);
    o.Offset = off;
    ok = write ? WriteFile(h, buf, n, &got, &o) : ReadFile(h, buf, n, &got, &o);
    if (!ok)
        return GetLastError();
    return got == n ? 0 : ERROR_HANDLE_EOF;
}

/* N bytes at OFF of a file anybody may hold open: 0 or the Win32 error */
static DWORD read_at(const char *u8, DWORD off, void *buf, DWORD n)
{
    WCHAR w[MAXW];
    DWORD e;
    HANDLE h = CreateFileW(wide(u8, w), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0,
                           OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GetLastError();
    e = io_err(h, off, buf, n, 0);
    CloseHandle(h);
    return e;
}

static int write_new(const char *u8, const void *data, DWORD n)
{
    DWORD got = 0;
    HANDLE h = raw_create(u8);
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    ok = WriteFile(h, data, n, &got, 0) && got == n;
    CloseHandle(h);
    return ok;
}

/* a copy of a file SQLite holds open (CopyFileW asks for a share mode SQLite does not grant) */
static int copy_file(const char *src, const char *dst)
{
    long long n = fsize(src);
    char *buf;
    int ok;
    if (n < 0 || n > (64 << 20))
        return 0;
    buf = (char *)malloc((size_t)n + 1);
    ok = buf && read_at(src, 0, buf, (DWORD)n) == 0 && write_new(dst, buf, (DWORD)n);
    free(buf);
    return ok;
}

static int count_w(const WCHAR *pattern)
{
    WIN32_FIND_DATAW fd;
    int n = 0;
    HANDLE f = FindFirstFileW(pattern, &fd);
    if (f == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : -1;
    do
        n++;
    while (FindNextFileW(f, &fd));
    FindClose(f);
    return n;
}

static int count_files(const char *pattern)
{
    WCHAR w[MAXW];
    return count_w(wide(pattern, w));
}

/* SQLite's temp files (SQLITE_TEMP_FILE_PREFIX) in GetTempPathW */
static int count_temp(void)
{
    WCHAR w[MAXW];
    DWORD n = GetTempPathW(MAXW - 16, w);
    if (!n || n >= MAXW - 16)
        return -1;
    lstrcatW(w, L"etilqs_*");
    return count_w(w);
}

static int mkdir_u8(const char *u8)
{
    WCHAR w[MAXW];
    return CreateDirectoryW(wide(u8, w), 0) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static int ends_with(const char *s, const char *tail)
{
    size_t a = strlen(s), b = strlen(tail);
    return a >= b && strcmp(s + a - b, tail) == 0;
}

static ULONGLONG ms_now(void)
{
    return GetTickCount64();
}

/* ---- threads ---- */

typedef struct job {
    int id, n, flags, bad;
    const char *db, *expr;
    char why[WHY];
    HANDLE ready, go;
    DWORD delay;
    volatile LONG *done;
    void *ctx;
} job_t;

#define TCHECK(j, c) do { if (!(c)) { (j)->bad = __LINE__; (j)->expr = #c; goto done; } } while (0)

static HANDLE spawn(LPTHREAD_START_ROUTINE fn, job_t *j)
{
    return CreateThread(0, 0, fn, j, 0, 0);
}

/* waits for N threads (25 s, below the harness's 30 s): 1, or 0 with g_detail saying which failed */
static int join(HANDLE *h, job_t *j, int n)
{
    int i, made = 0;
    DWORD w;
    for (i = 0; i < n; i++)
        made += h[i] != 0;
    if (made < n) {
        sqlite3_snprintf(WHY, g_detail, "CreateThread failed: %lu", (unsigned long)GetLastError());
        return 0;
    }
    w = WaitForMultipleObjects((DWORD)n, h, TRUE, 25000);
    for (i = 0; i < n; i++)
        CloseHandle(h[i]);
    if (w >= (DWORD)n) {
        sqlite3_snprintf(WHY, g_detail, "threads did not finish (wait %lu)", (unsigned long)w);
        return 0;
    }
    for (i = 0; i < n; i++)
        if (j[i].bad) {
            sqlite3_snprintf(WHY, g_detail, "thread %d line %d: %s (%s)", j[i].id, j[i].bad, j[i].expr, j[i].why);
            return 0;
        }
    return 1;
}

static int run_jobs(LPTHREAD_START_ROUTINE fn, job_t *j, int n)
{
    HANDLE h[16];
    int i;
    for (i = 0; i < n; i++)
        h[i] = spawn(fn, &j[i]);
    return join(h, j, n);
}

static void jobs_init(job_t *j, int n, const char *db, int per, int flags)
{
    int i;
    memset(j, 0, sizeof(job_t) * (size_t)n);
    for (i = 0; i < n; i++) {
        j[i].id = i;
        j[i].db = db;
        j[i].n = per;
        j[i].flags = flags;
    }
}

/* ---- child processes ---- */

typedef struct {
    HANDLE proc, to, from;
    char val[64];
} child_t;

/* the running child's process, so main() can kill it when a CHECK returns early (tests run one at a time) */
static HANDLE g_child;

static void say(const char *s)
{
    DWORD got;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s), &got, 0);
}

static int child_row(void *val, int n, char **col, char **names)
{
    (void)names;
    if (n > 0)
        sqlite3_snprintf(64, (char *)val, "%s", col[0] ? col[0] : "NULL");
    return 0;
}

/* --child DB STEP...: opens DB, then per step: SQL (prints "<rc> <first column of the last row or ->"),
 * "@wait" (reads one byte from stdin; EOF: exit 3), "@busy=MS" (busy timeout, prints "0 -") or "@kill"
 * (TerminateProcess without closing anything, exit 9: a crash) */
static int child_main(int argc, char **argv)
{
    sqlite3 *db = 0;
    char val[64], line[128];
    int i, rc = sqlite3_open_v2(argv[2], &db, RW_CREATE, 0);
    if (rc != SQLITE_OK) {
        sqlite3_snprintf(sizeof line, line, "%d open\n", rc);
        say(line);
        return 2;
    }
    for (i = 3; i < argc; i++) {
        const char *s = argv[i];
        if (strcmp(s, "@wait") == 0) {
            char b;
            DWORD got = 0;
            if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &b, 1, &got, 0) || got != 1)
                return 3;
            continue;
        }
        if (strcmp(s, "@kill") == 0)
            TerminateProcess(GetCurrentProcess(), 9);
        if (strncmp(s, "@busy=", 6) == 0) {
            sqlite3_busy_timeout(db, atoi(s + 6));
            say("0 -\n");
            continue;
        }
        val[0] = '-';
        val[1] = 0;
        rc = sqlite3_exec(db, s, child_row, val, 0);
        sqlite3_snprintf(sizeof line, line, "%d %s\n", rc, val);
        say(line);
    }
    return sqlite3_close(db) == SQLITE_OK ? 0 : 4;
}

/* starts this exe as --child DB STEPS... (STEPS ends with 0) in the current directory, stdin/stdout piped */
static int h_child(child_t *c, const char *db, const char *const *steps)
{
    static WCHAR cmd[16384];
    WCHAR exe[MAXW], w[MAXW];
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE in_r, out_w;
    const char *arg;
    BOOL ok;
    int i;
    DWORD n = GetModuleFileNameW(0, exe, MAXW);
    CHECK(n > 0 && n < MAXW);
    cmd[0] = 0;
    lstrcatW(cmd, L"\"");
    lstrcatW(cmd, exe);
    lstrcatW(cmd, L"\" --child");
    for (i = -1; i < 0 || steps[i]; i++) {
        arg = i < 0 ? db : steps[i];
        CHECK(!strchr(arg, '"') && !ends_with(arg, "\\"));     /* plain quoting is enough */
        CHECK((size_t)lstrlenW(cmd) + strlen(arg) + 4 < sizeof cmd / sizeof cmd[0]);
        lstrcatW(cmd, L" \"");
        lstrcatW(cmd, wide(arg, w));
        lstrcatW(cmd, L"\"");
    }
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = 0;
    sa.bInheritHandle = TRUE;
    CHECK(CreatePipe(&in_r, &c->to, &sa, 0));
    CHECK(CreatePipe(&c->from, &out_w, &sa, 0));
    SetHandleInformation(c->to, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(c->from, HANDLE_FLAG_INHERIT, 0);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = out_w;
    memset(&pi, 0, sizeof pi);
    ok = CreateProcessW(exe, cmd, 0, 0, TRUE, 0, 0, 0, &si, &pi);
    sqlite3_snprintf(WHY, g_detail, "CreateProcessW: %lu", (unsigned long)GetLastError());
    CloseHandle(in_r);
    CloseHandle(out_w);
    CHECK(ok);
    g_detail[0] = 0;
    CloseHandle(pi.hThread);
    c->proc = g_child = pi.hProcess;
    return 0;
}

/* the child's next step said rc WANT (its value in c->val) */
static int child_expect(child_t *c, int want)
{
    char line[128], *sp;
    int k = 0;
    DWORD got;
    char ch;
    line[0] = 0;
    while (k < (int)sizeof line - 1 && ReadFile(c->from, &ch, 1, &got, 0) && got == 1 && ch != '\n')
        if (ch != '\r')
            line[k++] = ch;
    line[k] = 0;
    sp = strchr(line, ' ');
    sqlite3_snprintf(sizeof c->val, c->val, "%s", sp ? sp + 1 : "");
    if (!sp || atoi(line) != want) {
        sqlite3_snprintf(WHY, g_detail, "child said \"%s\", wanted rc %d", line, want);
        return 0;
    }
    return 1;
}

static void child_go(child_t *c)
{
    DWORD got;
    WriteFile(c->to, "g", 1, &got, 0);
}

/* closes the child's stdin and waits for it: its exit code (998: hung, killed) */
static long child_end(child_t *c)
{
    DWORD code = 999;
    CloseHandle(c->to);
    if (WaitForSingleObject(c->proc, 20000) != WAIT_OBJECT_0) {
        TerminateProcess(c->proc, code = 998);
        WaitForSingleObject(c->proc, 5000);
    } else {
        GetExitCodeProcess(c->proc, &code);
    }
    CloseHandle(c->from);
    CloseHandle(c->proc);
    g_child = 0;
    return (long)code;
}

static DWORD WINAPI th_child_go(LPVOID p)
{
    job_t *j = (job_t *)p;
    Sleep(j->delay);
    child_go((child_t *)j->ctx);
    return 0;
}

/* ---- a VFS shim over "win32": fault injection and call counts ---- */

typedef struct {
    sqlite3_file base;
    sqlite3_file *real;
    int flags;
} shim_file;

static sqlite3_vfs g_shim, *g_real;
static int g_fault;     /* SQLITE_OPEN_* file kinds whose xWrite fails with SQLITE_IOERR_WRITE */
static int g_syncs, g_super_opens;
#define SHIM_OFF ((int)((sizeof(shim_file) + 7) & ~(size_t)7))
#define REAL(f) (((shim_file *)(f))->real)

static int sh_close(sqlite3_file *f) { return REAL(f)->pMethods->xClose(REAL(f)); }
static int sh_read(sqlite3_file *f, void *b, int n, sqlite3_int64 o) { return REAL(f)->pMethods->xRead(REAL(f), b, n, o); }
static int sh_write(sqlite3_file *f, const void *b, int n, sqlite3_int64 o)
{
    if (((shim_file *)f)->flags & g_fault)
        return SQLITE_IOERR_WRITE;
    return REAL(f)->pMethods->xWrite(REAL(f), b, n, o);
}
static int sh_truncate(sqlite3_file *f, sqlite3_int64 s) { return REAL(f)->pMethods->xTruncate(REAL(f), s); }
static int sh_sync(sqlite3_file *f, int fl)
{
    g_syncs++;
    return REAL(f)->pMethods->xSync(REAL(f), fl);
}
static int sh_size(sqlite3_file *f, sqlite3_int64 *s) { return REAL(f)->pMethods->xFileSize(REAL(f), s); }
static int sh_lock(sqlite3_file *f, int l) { return REAL(f)->pMethods->xLock(REAL(f), l); }
static int sh_unlock(sqlite3_file *f, int l) { return REAL(f)->pMethods->xUnlock(REAL(f), l); }
static int sh_reserved(sqlite3_file *f, int *r) { return REAL(f)->pMethods->xCheckReservedLock(REAL(f), r); }
static int sh_fcntl(sqlite3_file *f, int op, void *a) { return REAL(f)->pMethods->xFileControl(REAL(f), op, a); }
static int sh_sector(sqlite3_file *f) { return REAL(f)->pMethods->xSectorSize(REAL(f)); }
static int sh_devchar(sqlite3_file *f) { return REAL(f)->pMethods->xDeviceCharacteristics(REAL(f)); }
static int sh_shmmap(sqlite3_file *f, int i, int sz, int ext, void volatile **pp)
{
    return REAL(f)->pMethods->xShmMap(REAL(f), i, sz, ext, pp);
}
static int sh_shmlock(sqlite3_file *f, int off, int n, int fl) { return REAL(f)->pMethods->xShmLock(REAL(f), off, n, fl); }
static void sh_shmbarrier(sqlite3_file *f) { REAL(f)->pMethods->xShmBarrier(REAL(f)); }
static int sh_shmunmap(sqlite3_file *f, int del) { return REAL(f)->pMethods->xShmUnmap(REAL(f), del); }
static int sh_fetch(sqlite3_file *f, sqlite3_int64 o, int n, void **pp) { return REAL(f)->pMethods->xFetch(REAL(f), o, n, pp); }
static int sh_unfetch(sqlite3_file *f, sqlite3_int64 o, void *p) { return REAL(f)->pMethods->xUnfetch(REAL(f), o, p); }

static const sqlite3_io_methods SHIM_IO = {
    3, sh_close, sh_read, sh_write, sh_truncate, sh_sync, sh_size, sh_lock, sh_unlock, sh_reserved, sh_fcntl,
    sh_sector, sh_devchar, sh_shmmap, sh_shmlock, sh_shmbarrier, sh_shmunmap, sh_fetch, sh_unfetch
};

static int sh_open(sqlite3_vfs *v, sqlite3_filename name, sqlite3_file *f, int flags, int *out_flags)
{
    shim_file *p = (shim_file *)f;
    int rc;
    (void)v;
    p->real = (sqlite3_file *)((char *)f + SHIM_OFF);
    p->flags = flags;
    if (flags & SQLITE_OPEN_SUPER_JOURNAL)
        g_super_opens++;
    rc = g_real->xOpen(g_real, name, p->real, flags, out_flags);
    if (rc != SQLITE_OK && p->real->pMethods)
        p->real->pMethods->xClose(p->real);
    p->base.pMethods = rc == SQLITE_OK ? &SHIM_IO : 0;
    return rc;
}

/* registers "shim": "win32" with every file wrapped; its other methods take the copied pAppData/mxPathname */
static int h_shim(void)
{
    g_fault = g_syncs = g_super_opens = 0;
    if (sqlite3_vfs_find("shim"))
        return 0;
    g_real = sqlite3_vfs_find("win32");
    CHECK(g_real);
    g_shim = *g_real;
    g_shim.zName = "shim";
    g_shim.szOsFile = SHIM_OFF + g_real->szOsFile;
    g_shim.xOpen = sh_open;
    g_shim.pNext = 0;
    CHECK_EQ(sqlite3_vfs_register(&g_shim, 0), SQLITE_OK);
    return 0;
}

/* ================================ tests ================================ */

/* ---- open ---- */

static int t_open_create(void)
{
    sqlite3 *db = op("a.db");
    CHECK(db);
    CHECK_EQ(fsize("a.db"), 0);     /* created empty at open */
    CHECK_EQ(ex(db, "CREATE TABLE t(x); INSERT INTO t VALUES(1)"), SQLITE_OK);
    CHECK_EQ(fsize("a.db"), qi(db, "PRAGMA page_count") * qi(db, "PRAGMA page_size"));
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    CHECK(!exists("a.db-journal"));
    db = op("a.db");
    CHECK(db);
    CHECK_EQ(qi(db, "SELECT x FROM t"), 1);
    sqlite3_close(db);
    return 0;
}

static int t_open_missing(void)
{
    CHECK_EQ(open_rc("none.db", SQLITE_OPEN_READONLY), SQLITE_CANTOPEN);
    CHECK_EQ(open_rc("none.db", SQLITE_OPEN_READWRITE), SQLITE_CANTOPEN);
    CHECK(!exists("none.db"));
    CHECK_EQ(open_rc("nodir/x.db", RW_CREATE), SQLITE_CANTOPEN);
    return 0;
}

static int t_open_directory(void)
{
    CHECK(mkdir_u8("d.db"));
    CHECK_EQ(open_rc("d.db", RW_CREATE) & 0xff, SQLITE_CANTOPEN);
    CHECK_EQ(open_rc("d.db", SQLITE_OPEN_READONLY) & 0xff, SQLITE_CANTOPEN);
    return 0;
}

/* ---- paths ---- */

/* NAME (UTF-8) as a database: created under exactly that name (FindFirstFileW), reopened with sqlite3_open16 */
static int h_unicode_db(const char *name)
{
    WCHAR w[MAXW], *base;
    WIN32_FIND_DATAW fd;
    HANDLE f;
    sqlite3 *db = op(name);
    CHECK(db);
    CHECK_EQ(ex(db, "CREATE TABLE t(x); INSERT INTO t VALUES('ok')"), SQLITE_OK);
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    wide(name, w);
    f = FindFirstFileW(w, &fd);
    CHECK(f != INVALID_HANDLE_VALUE);
    FindClose(f);
    for (base = w + lstrlenW(w); base > w && base[-1] != L'\\' && base[-1] != L'/'; base--)
        ;
    CHECK(weq(fd.cFileName, base));
    db = 0;
    CHECK_EQ(sqlite3_open16(w, &db), SQLITE_OK);
    CHECK(strcmp(qs(db, "SELECT x FROM t"), "ok") == 0);
    CHECK(ends_with(sqlite3_db_filename(db, "main"), base == w ? name : strrchr(name, '/') + 1));
    sqlite3_close(db);
    return 0;
}

static int t_path_umlaut(void)
{
    return h_unicode_db("\xc3\xa4\xc3\xb6\xc3\xbc\xc3\x9f.db");     /* a-umlaut o-umlaut u-umlaut sharp-s .db */
}

static int t_path_cjk(void)
{
    return h_unicode_db("\xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88.db");     /* katakana "tesuto" .db */
}

static int t_path_spaces(void)
{
    CHECK(mkdir_u8("dir with spaces"));
    return h_unicode_db("dir with spaces/my data base.db");
}

static int t_path_unicode_dir(void)
{
    const char *dir = "Ordner \xc3\xa4\xc3\xb6\xc3\xbc";                 /* "Ordner " + three umlauts */
    const char *db = "Ordner \xc3\xa4\xc3\xb6\xc3\xbc/\xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88 x.db";
    sqlite3 *h;
    CHECK(mkdir_u8(dir));
    CALL(h_unicode_db(db));
    h = op(db);
    CHECK(h);
    CHECK_EQ(ex(h, "BEGIN; INSERT INTO t VALUES('x')"), SQLITE_OK);
    CHECK(exists(side(db, "-journal")));
    CHECK_EQ(ex(h, "COMMIT"), SQLITE_OK);
    CHECK(!exists(side(db, "-journal")));
    sqlite3_close(h);
    return 0;
}

static int t_path_unicode_wal(void)
{
    const char *db = "\xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88 wal \xc3\x9f.db";     /* katakana " wal " sharp-s .db */
    sqlite3 *h = op(db);
    CHECK(h);
    CHECK(strcmp(qs(h, "PRAGMA journal_mode=WAL"), "wal") == 0);
    CHECK_EQ(fill(h, "t", 100, 20), SQLITE_OK);
    CHECK(exists(side(db, "-wal")) && exists(side(db, "-shm")));
    CHECK_EQ(sqlite3_close(h), SQLITE_OK);
    CHECK(!exists(side(db, "-wal")) && !exists(side(db, "-shm")));
    h = op(db);
    CHECK(h);
    CHECK_EQ(qi(h, COUNT), 100);
    sqlite3_close(h);
    return 0;
}

/* \\?\ + the current directory + LEVELS directories of 50 characters; the database is DB in the deepest */
static int h_long_path(int levels, const char *vfs)
{
    WCHAR cwd[MAXW];
    char base[MAXW], path[MAXW], name[MAXW], seg[64];
    sqlite3 *db;
    int i;
    DWORD n = GetCurrentDirectoryW(MAXW - 8, cwd);
    CHECK(n > 0 && n < MAXW - 8);
    sqlite3_snprintf(sizeof seg, seg, "%s", "segment_0123456789_0123456789_0123456789_012345678");
    sqlite3_snprintf(MAXW, base, "\\\\?\\%s", utf8(cwd, path));
    sqlite3_snprintf(MAXW, path, "%s", base);
    for (i = 0; i < levels; i++) {
        size_t k = strlen(path);
        sqlite3_snprintf(MAXW - (int)k, path + k, "\\%s", seg);
        path[k + 1 + 8] = (char)('a' + i % 26);
        CHECK(mkdir_u8(path));
    }
    sqlite3_snprintf(MAXW, name, "%s\\long.db", path);
    CHECK(strlen(name) > (levels > 10 ? 1040u : 300u));
    db = opv(name, RW_CREATE, vfs);
    CHECK(db);
    CHECK_EQ(fill(db, "t", 200, 20), SQLITE_OK);
    CHECK_EQ(ex(db, "BEGIN; UPDATE t SET v=upper(v)"), SQLITE_OK);
    CHECK(exists(side(name, "-journal")));
    CHECK_EQ(ex(db, "COMMIT"), SQLITE_OK);
    CHECK(strcmp(sqlite3_db_filename(db, "main"), name) == 0);
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    CHECK(fsize(name) > 0 && !exists(side(name, "-journal")));
    db = opv(name, SQLITE_OPEN_READONLY, vfs);
    CHECK(db);
    CHECK_EQ(qi(db, COUNT), 200);
    sqlite3_close(db);
    {   /* best effort: the harness's cleanup may not take paths this long */
        WCHAR w[MAXW];
        DeleteFileW(wide(name, w));
        for (i = levels; i > 0; i--) {
            RemoveDirectoryW(wide(path, w));
            *strrchr(path, '\\') = 0;
        }
    }
    return 0;
}

static int t_path_long_verbatim(void)
{
    return h_long_path(7, 0);       /* ~400 characters: "win32" (MAX_PATH*4 bytes) takes it with \\?\ */
}

static int t_path_long_vfs(void)
{
    return h_long_path(22, "win32-longpath");     /* over 1040 bytes: only the long-path VFS */
}

static int t_path_fullname(void)
{
    WCHAR w[MAXW], full[MAXW];
    char u8[MAXW];
    sqlite3 *db = op("rel.db");
    CHECK(db);
    CHECK(GetFullPathNameW(wide("rel.db", w), MAXW, full, 0) > 0);
    CHECK(strcmp(sqlite3_db_filename(db, "main"), utf8(full, u8)) == 0);
    CHECK(u8[1] == ':' && u8[2] == '\\');
    CHECK(ends_with(sqlite3_db_filename(db, "main"), "\\rel.db"));
    CHECK(ends_with(sqlite3_filename_journal(sqlite3_db_filename(db, "main")), "\\rel.db-journal"));
    sqlite3_close(db);
    return 0;
}

static int t_path_forward_slash(void)
{
    sqlite3 *db;
    CHECK(mkdir_u8("sub") && mkdir_u8("sub/dir"));
    db = op("sub/dir/../dir/./x.db");
    CHECK(db);
    CHECK(ends_with(sqlite3_db_filename(db, "main"), "\\sub\\dir\\x.db"));
    CHECK_EQ(ex(db, "CREATE TABLE t(a)"), SQLITE_OK);
    sqlite3_close(db);
    CHECK(fsize("sub\\dir\\x.db") > 0);
    return 0;
}

static int t_path_trailing_dot(void)
{
    WIN32_FIND_DATAW fd;
    WCHAR w[MAXW];
    HANDLE f;
    sqlite3 *db = op("td.db.");     /* GetFullPathNameW drops a trailing dot */
    CHECK(db);
    CHECK(ends_with(sqlite3_db_filename(db, "main"), "\\td.db"));
    CHECK_EQ(ex(db, "CREATE TABLE t(a)"), SQLITE_OK);
    sqlite3_close(db);
    f = FindFirstFileW(wide("td.db*", w), &fd);
    CHECK(f != INVALID_HANDLE_VALUE);
    FindClose(f);
    CHECK(weq(fd.cFileName, wide("td.db", w)));
    CHECK_EQ(count_files("td.db*"), 1);
    return 0;
}

static int t_path_case_insensitive(void)
{
    sqlite3 *a, *b;
    CALL(h_mkdb("CaseDb.db", 10, 20));
    a = op("CaseDb.db");
    b = op("CASEDB.DB");
    CHECK(a && b);
    CHECK(ends_with(sqlite3_db_filename(b, "main"), "\\CASEDB.DB"));
    CHECK_EQ(qi(b, COUNT), 10);
    CHECK_EQ(ex(a, "BEGIN EXCLUSIVE"), SQLITE_OK);     /* one file: the other name sees its locks */
    CHECK_EQ(ex(b, COUNT), SQLITE_BUSY);
    CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES('x'); COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(b, COUNT), 11);
    CHECK_EQ(count_files("*.db"), 1);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

/* ---- URIs ---- */

static int t_uri_mode_ro(void)
{
    sqlite3 *db;
    CALL(h_mkdb("u.db", 10, 20));
    db = opv("file:u.db?mode=ro", RW_CREATE | SQLITE_OPEN_URI, 0);
    CHECK(db);
    CHECK_EQ(sqlite3_db_readonly(db, "main"), 1);
    CHECK_EQ(qi(db, COUNT), 10);
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('x')"), SQLITE_READONLY);
    sqlite3_close(db);
    return 0;
}

static int t_uri_mode_rw(void)
{
    sqlite3 *db = 0;
    CHECK_EQ(sqlite3_open_v2("file:nx.db?mode=rw", &db, RW_CREATE | SQLITE_OPEN_URI, 0), SQLITE_CANTOPEN);
    sqlite3_close(db);
    CHECK(!exists("nx.db"));
    db = opv("file:sp%20ace.db?mode=rwc", RW_CREATE | SQLITE_OPEN_URI, 0);
    CHECK(db);
    CHECK_EQ(ex(db, "CREATE TABLE t(a)"), SQLITE_OK);
    sqlite3_close(db);
    CHECK(fsize("sp ace.db") > 0);
    return 0;
}

static int t_uri_memory_shared(void)
{
    sqlite3 *a = opv("file:memdb1?mode=memory&cache=shared", RW_CREATE | SQLITE_OPEN_URI, 0);
    sqlite3 *b = opv("file:memdb1?mode=memory&cache=shared", RW_CREATE | SQLITE_OPEN_URI, 0);
    CHECK(a && b);
    CHECK_EQ(fill(a, "t", 50, 20), SQLITE_OK);
    CHECK_EQ(qi(b, COUNT), 50);
    CHECK_EQ(count_files("memdb1*"), 0);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_uri_immutable(void)
{
    sqlite3 *a, *b;
    CALL(h_mkdb("i.db", 30, 20));
    a = op("i.db");
    CHECK(a);
    CHECK_EQ(ex(a, "BEGIN EXCLUSIVE"), SQLITE_OK);
    b = opv("file:i.db?immutable=1", SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, 0);     /* takes no locks */
    CHECK(b);
    CHECK_EQ(qi(b, COUNT), 30);
    sqlite3_close(b);
    b = opv("file:i.db?nolock=1", SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, 0);
    CHECK(b);
    CHECK_EQ(qi(b, COUNT), 30);
    sqlite3_close(b);
    sqlite3_close(a);
    return 0;
}

/* ---- read-only ---- */

static int t_ro_attribute(void)
{
    WCHAR w[MAXW];
    HANDLE h;
    sqlite3 *db;
    CALL(h_mkdb("ro.db", 10, 20));
    CHECK(SetFileAttributesW(wide("ro.db", w), FILE_ATTRIBUTE_READONLY));
    h = CreateFileW(w, GENERIC_WRITE, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    CHECK_EQ(h == INVALID_HANDLE_VALUE ? GetLastError() : 0, ERROR_ACCESS_DENIED);
    db = op("ro.db");       /* os_win.c falls back to a read-only handle */
    CHECK(db);
    CHECK_EQ(sqlite3_db_readonly(db, "main"), 1);
    CHECK_EQ(qi(db, COUNT), 10);
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('x')"), SQLITE_READONLY);
    sqlite3_close(db);
    CHECK(SetFileAttributesW(w, FILE_ATTRIBUTE_NORMAL));
    return 0;
}

static int t_ro_open_flag(void)
{
    sqlite3 *db;
    CALL(h_mkdb("r.db", 10, 20));
    db = opv("r.db", SQLITE_OPEN_READONLY, 0);
    CHECK(db);
    CHECK_EQ(sqlite3_db_readonly(db, "main"), 1);
    CHECK_EQ(ex(db, "DELETE FROM t"), SQLITE_READONLY);
    CHECK_EQ(qi(db, COUNT), 10);
    sqlite3_close(db);
    return 0;
}

/* ---- temp files ---- */

static int t_temp_file_sort(void)
{
    sqlite3_stmt *st = 0;
    sqlite3_int64 last = -1, n = 0;
    sqlite3 *db = op("s.db");
    int before = count_temp();
    CHECK(db && before >= 0);
    CHECK_EQ(ex(db, "PRAGMA temp_store=FILE; PRAGMA cache_size=-64; CREATE TABLE s(k, v);"
                    "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<20000) "
                    "INSERT INTO s SELECT (i*7919)%20011, hex(zeroblob(100))||i FROM c"), SQLITE_OK);
    CHECK_EQ(sqlite3_prepare_v2(db, "SELECT k FROM s ORDER BY k, v", -1, &st, 0), SQLITE_OK);
    while (sqlite3_step(st) == SQLITE_ROW) {
        CHECK(sqlite3_column_int64(st, 0) >= last);
        last = sqlite3_column_int64(st, 0);
        n++;
    }
    sqlite3_finalize(st);
    CHECK_EQ(n, 20000);
    CHECK_EQ(qi(db, "SELECT count(DISTINCT v) FROM (SELECT v FROM s ORDER BY v)"), 20000);
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    CHECK_EQ(count_temp(), before);
    return 0;
}

static int t_temp_file_visible(void)
{
    sqlite3 *db = op("tv.db");
    int before = count_temp();
    CHECK(db && before >= 0);
    CHECK_EQ(ex(db, "PRAGMA temp_store=FILE; PRAGMA temp.cache_size=10; CREATE TEMP TABLE x(v);"
                    "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<5000) "
                    "INSERT INTO x SELECT hex(zeroblob(200))||i FROM c"), SQLITE_OK);
    CHECK_EQ(qi(db, "SELECT count(*) FROM x"), 5000);
    /* FILE_FLAG_DELETE_ON_CLOSE: listed in %TEMP% until closed */
    CHECK(count_temp() > before);
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    CHECK_EQ(count_temp(), before);
    return 0;
}

static int t_temp_vacuum_into(void)
{
    sqlite3 *db, *c;
    sqlite3_int64 sum;
    CALL(h_mkdb("vi.db", 2000, 100));
    db = op("vi.db");
    CHECK(db);
    sum = qi(db, SUM);
    CHECK_EQ(ex(db, "DELETE FROM t WHERE id%2=0; VACUUM INTO 'copy.db'"), SQLITE_OK);
    CHECK_EQ(ex(db, "VACUUM INTO 'copy.db'") & 0xff, SQLITE_ERROR);     /* output file already exists */
    c = op("copy.db");
    CHECK(c);
    CHECK_EQ(qi(c, COUNT), 1000);
    CHECK(qi(c, SUM) < sum && integrity_ok(c));
    CHECK(fsize("copy.db") < fsize("vi.db"));
    sqlite3_close(c);
    sqlite3_close(db);
    return 0;
}

/* ---- locks: connections in one process (each its own handle, so its own LockFileEx owner) ---- */

static int t_lock_two_readers(void)
{
    sqlite3 *a, *b;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    b = op("l.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(ex(b, "COMMIT"), SQLITE_OK);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_lock_immediate_busy(void)
{
    sqlite3 *a, *b;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    b = op("l.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN IMMEDIATE"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN IMMEDIATE"), SQLITE_BUSY);
    CHECK_EQ(ex(b, "BEGIN EXCLUSIVE"), SQLITE_BUSY);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN IMMEDIATE"), SQLITE_OK);
    CHECK_EQ(ex(b, "COMMIT"), SQLITE_OK);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_lock_reserved_allows_readers(void)
{
    sqlite3 *a, *b;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    b = op("l.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN IMMEDIATE; INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK_EQ(qi(b, COUNT), 10);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(b, COUNT), 11);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_lock_exclusive_blocks_readers(void)
{
    sqlite3 *a, *b;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    b = op("l.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN EXCLUSIVE"), SQLITE_OK);
    CHECK_EQ(ex(b, COUNT), SQLITE_BUSY);
    CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES('x'); COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(b, COUNT), 11);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_lock_pending_blocks_new_readers(void)
{
    sqlite3 *a, *b, *c;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    b = op("l.db");
    c = op("l.db");
    CHECK(a && b && c);
    CHECK_EQ(ex(a, "BEGIN; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN; INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK_EQ(ex(b, "COMMIT"), SQLITE_BUSY);     /* a's SHARED: b stays at PENDING */
    CHECK_EQ(ex(c, COUNT), SQLITE_BUSY);        /* PENDING keeps new readers out */
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(ex(b, "COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(c, COUNT), 11);
    sqlite3_close(a);
    sqlite3_close(b);
    sqlite3_close(c);
    return 0;
}

static int t_lock_deferred_upgrade(void)
{
    sqlite3 *a, *b;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    b = op("l.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES('a')"), SQLITE_OK);
    CHECK_EQ(ex(b, "INSERT INTO t(v) VALUES('b')"), SQLITE_BUSY);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_BUSY);
    CHECK_EQ(ex(b, "ROLLBACK"), SQLITE_OK);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(b, COUNT), 11);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static DWORD WINAPI th_holder(LPVOID p)
{
    job_t *j = (job_t *)p;
    sqlite3 *db = 0;
    TCHECK(j, sqlite3_open_v2(j->db, &db, RW_CREATE, 0) == SQLITE_OK);
    TCHECK(j, exw(db, "BEGIN EXCLUSIVE", j->why) == SQLITE_OK);
    SetEvent(j->ready);
    WaitForSingleObject(j->go, 10000);     /* the hold starts after the main thread's t0 */
    Sleep(j->delay);
    TCHECK(j, exw(db, "COMMIT", j->why) == SQLITE_OK);
done:
    SetEvent(j->ready);
    sqlite3_close(db);
    return 0;
}

static int t_lock_busy_timeout_wait(void)
{
    static job_t j;     /* a thread may outlive an early return */
    HANDLE h;
    ULONGLONG t0;
    sqlite3 *b;
    CALL(h_mkdb("l.db", 10, 20));
    b = op("l.db");
    CHECK(b);
    jobs_init(&j, 1, "l.db", 0, 0);
    j.delay = 400;
    j.ready = CreateEventW(0, TRUE, FALSE, 0);
    j.go = CreateEventW(0, TRUE, FALSE, 0);
    CHECK(j.ready && j.go);
    h = spawn(th_holder, &j);
    CHECK(h && WaitForSingleObject(j.ready, 10000) == WAIT_OBJECT_0);
    sqlite3_busy_timeout(b, 10000);
    t0 = ms_now();
    SetEvent(j.go);
    CHECK_EQ(qi(b, COUNT), 10);
    CHECK(ms_now() - t0 >= 250);
    CHECK(join(&h, &j, 1));
    CloseHandle(j.ready);
    CloseHandle(j.go);
    sqlite3_close(b);
    return 0;
}

static int t_lock_busy_timeout_expire(void)
{
    sqlite3 *a, *b;
    ULONGLONG t0, dt;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    b = op("l.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN EXCLUSIVE"), SQLITE_OK);
    sqlite3_busy_timeout(b, 400);
    t0 = ms_now();
    CHECK_EQ(ex(b, COUNT), SQLITE_BUSY);
    dt = ms_now() - t0;
    CHECK(dt >= 300 && dt < 10000);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int busy_calls(void *arg, int n)
{
    ++*(int *)arg;
    return n < 3;
}

static int t_lock_busy_handler(void)
{
    sqlite3 *a, *b;
    int calls = 0;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    b = op("l.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN EXCLUSIVE"), SQLITE_OK);
    sqlite3_busy_handler(b, busy_calls, &calls);
    CHECK_EQ(ex(b, COUNT), SQLITE_BUSY);
    CHECK_EQ(calls, 4);     /* counts 0, 1, 2 retry, 3 gives up */
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_lock_locking_mode_exclusive(void)
{
    sqlite3 *a, *b;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    b = op("l.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "PRAGMA locking_mode=EXCLUSIVE; INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK_EQ(ex(b, COUNT), SQLITE_BUSY);        /* kept after the commit */
    CHECK_EQ(ex(a, "PRAGMA locking_mode=NORMAL; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(qi(b, COUNT), 11);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

/* os_win.c's lock layout seen from a raw handle of our own */
static int t_lock_raw_shared(void)
{
    sqlite3 *a;
    HANDLE h;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    CHECK(a);
    h = raw_open("l.db", GENERIC_READ | GENERIC_WRITE);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_EQ(probe(h, SHARED_FIRST, SHARED_SIZE, 1), 0);
    CHECK_EQ(ex(a, "BEGIN; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(probe(h, SHARED_FIRST, SHARED_SIZE, 1), ERROR_LOCK_VIOLATION);
    CHECK_EQ(probe(h, SHARED_FIRST + 100, 1, 1), ERROR_LOCK_VIOLATION);
    CHECK_EQ(probe(h, SHARED_FIRST, SHARED_SIZE, 0), 0);
    CHECK_EQ(probe(h, RESERVED, 1, 1), 0);
    CHECK_EQ(probe(h, PENDING, 1, 1), 0);       /* only held while the shared lock is taken */
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(probe(h, SHARED_FIRST, SHARED_SIZE, 1), 0);
    CloseHandle(h);
    sqlite3_close(a);
    return 0;
}

static int t_lock_raw_reserved(void)
{
    sqlite3 *a;
    HANDLE h;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    CHECK(a);
    h = raw_open("l.db", GENERIC_READ | GENERIC_WRITE);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_EQ(ex(a, "BEGIN IMMEDIATE"), SQLITE_OK);
    CHECK_EQ(probe(h, RESERVED, 1, 1), ERROR_LOCK_VIOLATION);
    CHECK_EQ(probe(h, RESERVED, 1, 0), ERROR_LOCK_VIOLATION);
    CHECK_EQ(probe(h, SHARED_FIRST, SHARED_SIZE, 0), 0);
    CHECK_EQ(probe(h, PENDING, 1, 1), 0);
    CHECK_EQ(ex(a, "ROLLBACK"), SQLITE_OK);
    CHECK_EQ(probe(h, RESERVED, 1, 1), 0);
    CloseHandle(h);
    sqlite3_close(a);
    return 0;
}

static int t_lock_raw_exclusive(void)
{
    sqlite3 *a;
    HANDLE h;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    CHECK(a);
    h = raw_open("l.db", GENERIC_READ | GENERIC_WRITE);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_EQ(ex(a, "BEGIN EXCLUSIVE"), SQLITE_OK);
    CHECK_EQ(probe(h, SHARED_FIRST, SHARED_SIZE, 0), ERROR_LOCK_VIOLATION);
    CHECK_EQ(probe(h, SHARED_FIRST + SHARED_SIZE - 1, 1, 0), ERROR_LOCK_VIOLATION);
    CHECK_EQ(probe(h, PENDING, 1, 1), ERROR_LOCK_VIOLATION);
    CHECK_EQ(probe(h, RESERVED, 1, 1), ERROR_LOCK_VIOLATION);
    CHECK_EQ(probe(h, SHARED_FIRST + SHARED_SIZE, 1, 1), 0);     /* just past the range */
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(probe(h, PENDING, 1, 1), 0);
    CHECK_EQ(probe(h, SHARED_FIRST, SHARED_SIZE, 1), 0);
    CloseHandle(h);
    sqlite3_close(a);
    return 0;
}

/* a lock SQLite did not take still keeps it out */
static int t_lock_raw_foreign(void)
{
    sqlite3 *a;
    HANDLE h;
    CALL(h_mkdb("l.db", 10, 20));
    a = op("l.db");
    CHECK(a);
    h = raw_open("l.db", GENERIC_READ | GENERIC_WRITE);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_EQ(lock_err(h, PENDING, 1, 1), 0);
    CHECK_EQ(ex(a, COUNT), SQLITE_BUSY);                  /* no new SHARED under a PENDING */
    CHECK_EQ(unlock_err(h, PENDING, 1), 0);
    CHECK_EQ(lock_err(h, RESERVED, 1, 1), 0);
    CHECK_EQ(qi(a, COUNT), 10);
    CHECK_EQ(ex(a, "BEGIN IMMEDIATE"), SQLITE_BUSY);
    CHECK_EQ(unlock_err(h, RESERVED, 1), 0);
    CHECK_EQ(lock_err(h, SHARED_FIRST, SHARED_SIZE, 0), 0);
    CHECK_EQ(ex(a, "BEGIN; INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_BUSY);               /* EXCLUSIVE needs the whole SHARED range */
    CHECK_EQ(unlock_err(h, SHARED_FIRST, SHARED_SIZE), 0);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(a, COUNT), 11);
    CloseHandle(h);
    sqlite3_close(a);
    return 0;
}

static int t_lock_vfs_none(void)
{
    sqlite3 *a, *b;
    HANDLE h;
    CALL(h_mkdb("n.db", 10, 20));
    a = opv("n.db", SQLITE_OPEN_READWRITE, "win32-none");
    b = opv("n.db", SQLITE_OPEN_READWRITE, "win32-none");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN EXCLUSIVE"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN EXCLUSIVE"), SQLITE_OK);
    h = raw_open("n.db", GENERIC_READ | GENERIC_WRITE);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_EQ(probe(h, PENDING, 2 + SHARED_SIZE, 1), 0);
    CloseHandle(h);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(ex(b, "COMMIT"), SQLITE_OK);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

/* ---- locks across processes ---- */

static int t_lock_mp_immediate(void)
{
    static const char *const steps[] = {"BEGIN IMMEDIATE", "INSERT INTO t(v) VALUES('c')", "@wait", "@busy=5000",
                                        "COMMIT", 0};
    child_t c;
    sqlite3 *db;
    CALL(h_mkdb("m.db", 10, 20));
    CALL(h_child(&c, "m.db", steps));
    CHECK(child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK));
    db = op("m.db");
    CHECK(db);
    CHECK_EQ(ex(db, "BEGIN IMMEDIATE"), SQLITE_BUSY);
    CHECK_EQ(qi(db, COUNT), 10);
    child_go(&c);
    CHECK(child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 0);
    CHECK_EQ(ex(db, "BEGIN IMMEDIATE"), SQLITE_OK);
    CHECK_EQ(qi(db, COUNT), 11);
    CHECK_EQ(ex(db, "COMMIT"), SQLITE_OK);
    sqlite3_close(db);
    return 0;
}

static int t_lock_mp_exclusive_blocks_reader(void)
{
    static const char *const steps[] = {"BEGIN EXCLUSIVE", "@wait", "COMMIT", 0};
    child_t c;
    sqlite3 *db;
    CALL(h_mkdb("m.db", 10, 20));
    CALL(h_child(&c, "m.db", steps));
    CHECK(child_expect(&c, SQLITE_OK));
    db = op("m.db");
    CHECK(db);
    CHECK_EQ(ex(db, COUNT), SQLITE_BUSY);
    child_go(&c);
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 0);
    CHECK_EQ(qi(db, COUNT), 10);
    sqlite3_close(db);
    return 0;
}

static int t_lock_mp_reader_blocks_commit(void)
{
    static const char *const steps[] = {"BEGIN", "SELECT count(*) FROM t", "@wait", "COMMIT", 0};
    child_t c;
    sqlite3 *db;
    CALL(h_mkdb("m.db", 10, 20));
    CALL(h_child(&c, "m.db", steps));
    CHECK(child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK));
    CHECK(strcmp(c.val, "10") == 0);
    db = op("m.db");
    CHECK(db);
    CHECK_EQ(ex(db, "BEGIN; INSERT INTO t(v) VALUES('p')"), SQLITE_OK);
    CHECK_EQ(ex(db, "COMMIT"), SQLITE_BUSY);
    child_go(&c);
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 0);
    CHECK_EQ(ex(db, "COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(db, COUNT), 11);
    sqlite3_close(db);
    return 0;
}

static int t_lock_mp_busy_wait(void)
{
    static const char *const steps[] = {"BEGIN EXCLUSIVE", "@wait", "COMMIT", 0};
    static child_t c;
    static job_t j;     /* a thread may outlive an early return */
    HANDLE h;
    ULONGLONG t0;
    sqlite3 *db;
    CALL(h_mkdb("m.db", 10, 20));
    CALL(h_child(&c, "m.db", steps));
    CHECK(child_expect(&c, SQLITE_OK));
    db = op("m.db");
    CHECK(db);
    sqlite3_busy_timeout(db, 10000);
    jobs_init(&j, 1, 0, 0, 0);
    j.ctx = &c;
    j.delay = 400;
    t0 = ms_now();
    h = spawn(th_child_go, &j);
    CHECK_EQ(qi(db, COUNT), 10);
    CHECK(ms_now() - t0 >= 250);
    CHECK(join(&h, &j, 1));
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 0);
    sqlite3_close(db);
    return 0;
}

static int t_lock_mp_crash_releases(void)
{
    static const char *const steps[] = {"BEGIN EXCLUSIVE", "@kill", 0};
    child_t c;
    sqlite3 *db;
    CALL(h_mkdb("m.db", 10, 20));
    CALL(h_child(&c, "m.db", steps));
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 9);
    db = op("m.db");
    CHECK(db);
    sqlite3_busy_timeout(db, 5000);     /* the system drops a dead process's locks, maybe not at once */
    CHECK_EQ(ex(db, "BEGIN EXCLUSIVE; INSERT INTO t(v) VALUES('p'); COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(db, COUNT), 11);
    sqlite3_close(db);
    return 0;
}

/* ---- WAL ---- */

static int t_wal_enable(void)
{
    unsigned char hdr[2];
    sqlite3 *db;
    CALL(h_mkdb("w.db", 10, 20));
    db = op("w.db");
    CHECK(db);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=WAL"), "wal") == 0);
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK(fsize("w.db-wal") > 0 && fsize("w.db-shm") >= 32768);
    CHECK_EQ(read_at("w.db", 18, hdr, 2), 0);
    CHECK(hdr[0] == 2 && hdr[1] == 2);      /* file format: WAL */
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    db = op("w.db");
    CHECK(db);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode"), "wal") == 0);
    CHECK_EQ(qi(db, COUNT), 11);
    sqlite3_close(db);
    return 0;
}

static int t_wal_sidecars_removed(void)
{
    sqlite3 *a, *b;
    CALL(h_mkwal("w.db", 10));
    CHECK(!exists("w.db-wal") && !exists("w.db-shm"));
    a = op("w.db");
    b = op("w.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK_EQ(qi(b, COUNT), 11);
    CHECK_EQ(sqlite3_close(a), SQLITE_OK);
    CHECK(exists("w.db-wal") && exists("w.db-shm"));     /* b still uses them */
    CHECK_EQ(sqlite3_close(b), SQLITE_OK);
    CHECK(!exists("w.db-wal") && !exists("w.db-shm"));
    return 0;
}

static int t_wal_snapshot_isolation(void)
{
    sqlite3 *a, *b;
    CALL(h_mkwal("w.db", 10));
    a = op("w.db");
    b = op("w.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(ex(b, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);    /* no SQLITE_BUSY in WAL */
    CHECK_EQ(qi(a, COUNT), 10);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(a, COUNT), 11);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_wal_writer_busy(void)
{
    sqlite3 *a, *b;
    CALL(h_mkwal("w.db", 10));
    a = op("w.db");
    b = op("w.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "BEGIN IMMEDIATE; INSERT INTO t(v) VALUES('a')"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN IMMEDIATE"), SQLITE_BUSY);
    CHECK_EQ(qi(b, COUNT), 10);
    CHECK_EQ(ex(a, "COMMIT"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN; SELECT count(*) FROM t; INSERT INTO t(v) VALUES('b'); COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(a, COUNT), 12);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_wal_checkpoint_passive(void)
{
    sqlite3 *a, *b;
    int log = -1, ck = -1;
    CALL(h_mkwal("w.db", 10));
    a = op("w.db");
    b = op("w.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "PRAGMA wal_autocheckpoint=0; INSERT INTO t(v) VALUES('1')"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES('2'); INSERT INTO t(v) VALUES('3')"), SQLITE_OK);
    CHECK_EQ(sqlite3_wal_checkpoint_v2(a, "main", SQLITE_CHECKPOINT_PASSIVE, &log, &ck), SQLITE_OK);
    CHECK(ck > 0 && ck < log);      /* b's snapshot pins the later frames */
    CHECK_EQ(ex(b, "COMMIT"), SQLITE_OK);
    CHECK_EQ(sqlite3_wal_checkpoint_v2(a, "main", SQLITE_CHECKPOINT_PASSIVE, &log, &ck), SQLITE_OK);
    CHECK_EQ(ck, log);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_wal_checkpoint_full(void)
{
    sqlite3 *a, *b;
    int log = -1, ck = -1;
    CALL(h_mkwal("w.db", 10));
    a = op("w.db");
    b = op("w.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "PRAGMA wal_autocheckpoint=0; INSERT INTO t(v) VALUES('1')"), SQLITE_OK);
    CHECK_EQ(ex(b, "BEGIN; SELECT count(*) FROM t"), SQLITE_OK);
    CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES('2')"), SQLITE_OK);
    CHECK_EQ(sqlite3_wal_checkpoint_v2(a, "main", SQLITE_CHECKPOINT_FULL, &log, &ck), SQLITE_BUSY);
    CHECK_EQ(ex(b, "COMMIT"), SQLITE_OK);
    CHECK_EQ(sqlite3_wal_checkpoint_v2(a, "main", SQLITE_CHECKPOINT_FULL, &log, &ck), SQLITE_OK);
    CHECK(log > 0 && ck == log);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_wal_checkpoint_restart(void)
{
    sqlite3 *a;
    int log = -1, ck = -1, log2 = -1;
    CALL(h_mkwal("w.db", 10));
    a = op("w.db");
    CHECK(a);
    CHECK_EQ(ex(a, "PRAGMA wal_autocheckpoint=0"), SQLITE_OK);
    CHECK_EQ(fill(a, "t", 2000, 40), SQLITE_OK);
    CHECK_EQ(sqlite3_wal_checkpoint_v2(a, "main", SQLITE_CHECKPOINT_RESTART, &log, &ck), SQLITE_OK);
    CHECK(log > 10 && ck == log);
    CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);    /* writes from the start of the -wal again */
    CHECK_EQ(sqlite3_wal_checkpoint_v2(a, "main", SQLITE_CHECKPOINT_PASSIVE, &log2, &ck), SQLITE_OK);
    CHECK(log2 > 0 && log2 < log);
    sqlite3_close(a);
    return 0;
}

static int t_wal_checkpoint_truncate(void)
{
    sqlite3 *a;
    int log = -1, ck = -1;
    CALL(h_mkwal("w.db", 10));
    a = op("w.db");
    CHECK(a);
    CHECK_EQ(ex(a, "PRAGMA wal_autocheckpoint=0"), SQLITE_OK);
    CHECK_EQ(fill(a, "t", 2000, 40), SQLITE_OK);
    CHECK(fsize("w.db-wal") > 100000);
    CHECK_EQ(sqlite3_wal_checkpoint_v2(a, "main", SQLITE_CHECKPOINT_TRUNCATE, &log, &ck), SQLITE_OK);
    CHECK_EQ(fsize("w.db-wal"), 0);
    CHECK_EQ(qi(a, COUNT), 2010);
    CHECK(integrity_ok(a));
    sqlite3_close(a);
    return 0;
}

static int t_wal_autocheckpoint(void)
{
    sqlite3 *a, *b;
    int i;
    CALL(h_mkwal("a.db", 10));
    CALL(h_mkwal("b.db", 10));
    a = op("a.db");
    b = op("b.db");
    CHECK(a && b);
    CHECK_EQ(ex(a, "PRAGMA wal_autocheckpoint=0"), SQLITE_OK);
    CHECK_EQ(ex(b, "PRAGMA wal_autocheckpoint=10"), SQLITE_OK);
    for (i = 0; i < 200; i++) {
        CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES(hex(zeroblob(500)))"), SQLITE_OK);
        CHECK_EQ(ex(b, "INSERT INTO t(v) VALUES(hex(zeroblob(500)))"), SQLITE_OK);
    }
    CHECK(fsize("b.db-wal") * 4 < fsize("a.db-wal"));
    CHECK_EQ(qi(b, COUNT), 210);
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static unsigned rd_le32(const unsigned char *p)
{
    return p[0] | (unsigned)p[1] << 8 | (unsigned)p[2] << 16 | (unsigned)p[3] << 24;
}

static unsigned rd_be32(const unsigned char *p)
{
    return (unsigned)p[0] << 24 | (unsigned)p[1] << 16 | (unsigned)p[2] << 8 | p[3];
}

/* the wal-index header SQLite writes through MapViewOfFile, read back with ReadFile (coherent on Windows) */
static int t_wal_headers(void)
{
    unsigned char shm[96], wal[32];
    sqlite3 *db;
    CALL(h_mkwal("w.db", 10));
    db = op("w.db");
    CHECK(db);
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK_EQ(read_at("w.db-shm", 0, shm, sizeof shm), 0);
    CHECK_EQ(rd_le32(shm), 3007000);            /* WalIndexHdr.iVersion */
    CHECK_EQ(shm[12], 1);                       /* isInit */
    CHECK_EQ(shm[14] | shm[15] << 8, 4096);     /* szPage */
    CHECK(rd_le32(shm + 16) > 0);               /* mxFrame */
    CHECK(memcmp(shm, shm + 48, 48) == 0);      /* both copies */
    CHECK_EQ(read_at("w.db-wal", 0, wal, sizeof wal), 0);
    CHECK((rd_be32(wal) & ~1u) == 0x377f0682u);
    CHECK_EQ(rd_be32(wal + 4), 3007000);
    CHECK_EQ(rd_be32(wal + 8), 4096);
    sqlite3_close(db);
    return 0;
}

static int t_wal_exclusive_no_shm(void)
{
    sqlite3 *db = op("x.db");
    CHECK(db);
    CHECK_EQ(ex(db, "PRAGMA locking_mode=EXCLUSIVE"), SQLITE_OK);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=WAL"), "wal") == 0);
    CHECK_EQ(fill(db, "t", 100, 20), SQLITE_OK);
    CHECK(exists("x.db-wal") && !exists("x.db-shm"));     /* heap-memory wal-index */
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    CHECK(!exists("x.db-wal"));
    return 0;
}

static int t_wal_back_to_delete(void)
{
    sqlite3 *db;
    CALL(h_mkwal("w.db", 10));
    db = op("w.db");
    CHECK(db);
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK(exists("w.db-wal") && exists("w.db-shm"));
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=DELETE"), "delete") == 0);
    CHECK(!exists("w.db-wal") && !exists("w.db-shm"));
    CHECK_EQ(ex(db, "BEGIN; INSERT INTO t(v) VALUES('y')"), SQLITE_OK);
    CHECK(exists("w.db-journal"));
    CHECK_EQ(ex(db, "COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(db, COUNT), 12);
    sqlite3_close(db);
    return 0;
}

static int t_wal_readonly_conn(void)
{
    sqlite3 *a, *r;
    CALL(h_mkwal("w.db", 10));
    a = op("w.db");
    CHECK(a);
    CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    r = opv("w.db", SQLITE_OPEN_READONLY, 0);
    CHECK(r);
    CHECK_EQ(qi(r, COUNT), 11);
    CHECK_EQ(ex(r, "INSERT INTO t(v) VALUES('r')"), SQLITE_READONLY);
    CHECK_EQ(ex(a, "INSERT INTO t(v) VALUES('y')"), SQLITE_OK);
    CHECK_EQ(qi(r, COUNT), 12);
    sqlite3_close(r);
    sqlite3_close(a);
    return 0;
}

static int t_wal_large_txn(void)
{
    sqlite3 *db = op("big.db");
    int log = -1, ck = -1;
    CHECK(db);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=WAL"), "wal") == 0);
    CHECK_EQ(ex(db, "BEGIN"), SQLITE_OK);
    CHECK_EQ(fill(db, "t", 50000, 200), SQLITE_OK);
    CHECK_EQ(ex(db, "COMMIT"), SQLITE_OK);
    CHECK(fsize("big.db-wal") > 10000000);
    CHECK_EQ(sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE, &log, &ck), SQLITE_OK);
    CHECK_EQ(fsize("big.db-wal"), 0);
    CHECK(fsize("big.db") > 10000000);
    CHECK_EQ(qi(db, COUNT), 50000);
    CHECK(integrity_ok(db));
    sqlite3_close(db);
    return 0;
}

/* ---- WAL across processes: -shm mapped in both, read marks are LockFileEx locks on it ---- */

static int t_wal_mp_snapshot(void)
{
    static const char *const steps[] = {"BEGIN", "SELECT count(*) FROM t", "@wait", "SELECT count(*) FROM t",
                                        "COMMIT", "SELECT count(*) FROM t", 0};
    child_t c;
    sqlite3 *db;
    CALL(h_mkwal("w.db", 10));
    db = op("w.db");
    CHECK(db);
    CALL(h_child(&c, "w.db", steps));
    CHECK(child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK) && strcmp(c.val, "10") == 0);
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('p')"), SQLITE_OK);
    child_go(&c);
    CHECK(child_expect(&c, SQLITE_OK) && strcmp(c.val, "10") == 0);
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK(child_expect(&c, SQLITE_OK) && strcmp(c.val, "11") == 0);
    CHECK_EQ(child_end(&c), 0);
    sqlite3_close(db);
    return 0;
}

static int t_wal_mp_writer_visible(void)
{
    static const char *const steps[] = {"INSERT INTO t(v) VALUES('c')", "@wait",
                                        "INSERT INTO t(v) VALUES('d')", 0};
    child_t c;
    sqlite3 *db;
    CALL(h_mkwal("w.db", 10));
    db = op("w.db");
    CHECK(db);
    CHECK_EQ(qi(db, COUNT), 10);
    CALL(h_child(&c, "w.db", steps));
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(qi(db, COUNT), 11);
    child_go(&c);
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 0);
    CHECK_EQ(qi(db, COUNT), 12);
    CHECK(exists("w.db-wal"));      /* we still have it open */
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    CHECK(!exists("w.db-wal"));
    return 0;
}

static int t_wal_mp_writer_busy(void)
{
    static const char *const steps[] = {"BEGIN IMMEDIATE", "INSERT INTO t(v) VALUES('c')", "@wait", "COMMIT", 0};
    child_t c;
    sqlite3 *db;
    CALL(h_mkwal("w.db", 10));
    CALL(h_child(&c, "w.db", steps));
    CHECK(child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK));
    db = op("w.db");
    CHECK(db);
    CHECK_EQ(ex(db, "BEGIN IMMEDIATE"), SQLITE_BUSY);
    CHECK_EQ(qi(db, COUNT), 10);
    child_go(&c);
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 0);
    CHECK_EQ(ex(db, "BEGIN IMMEDIATE; INSERT INTO t(v) VALUES('p'); COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(db, COUNT), 12);
    sqlite3_close(db);
    return 0;
}

static int t_wal_mp_crash_recovery(void)
{
    static const char *const steps[] = {"PRAGMA wal_autocheckpoint=0", "INSERT INTO t(v) SELECT v FROM t",
                                        "BEGIN", "INSERT INTO t(v) SELECT v FROM t", "@kill", 0};
    child_t c;
    sqlite3 *db;
    CALL(h_mkwal("w.db", 10));
    CALL(h_child(&c, "w.db", steps));
    CHECK(child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK));
    CHECK(child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 9);
    CHECK(fsize("w.db-wal") > 0 && exists("w.db-shm"));
    db = op("w.db");
    CHECK(db);
    sqlite3_busy_timeout(db, 5000);
    CHECK_EQ(qi(db, COUNT), 20);        /* the committed frames, not the open transaction */
    CHECK(integrity_ok(db));
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    CHECK(!exists("w.db-wal"));
    return 0;
}

static int t_wal_mp_checkpoint_reader(void)
{
    static const char *const steps[] = {"BEGIN", "SELECT count(*) FROM t", "@wait", "COMMIT", 0};
    child_t c;
    sqlite3 *db;
    int log = -1, ck = -1, i;
    CALL(h_mkwal("w.db", 10));
    db = op("w.db");
    CHECK(db);
    CHECK_EQ(ex(db, "PRAGMA wal_autocheckpoint=0"), SQLITE_OK);
    CALL(h_child(&c, "w.db", steps));
    CHECK(child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK));
    for (i = 0; i < 10; i++)
        CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES(hex(zeroblob(300)))"), SQLITE_OK);
    CHECK_EQ(sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_PASSIVE, &log, &ck), SQLITE_OK);
    CHECK(log > 0 && ck == 0);      /* the child reads the database file itself (read mark 0) */
    child_go(&c);
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 0);
    CHECK_EQ(sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_PASSIVE, &log, &ck), SQLITE_OK);
    CHECK(log > 0 && ck == log);
    sqlite3_close(db);
    return 0;
}

/* ---- memory-mapped I/O ---- */

static int t_mmap_scan(void)
{
    sqlite3 *db;
    sqlite3_int64 s0;
    CALL(h_mkdb("mm.db", 40000, 200));
    db = op("mm.db");
    CHECK(db);
    s0 = qi(db, SUM);
    CHECK_EQ(qi(db, "PRAGMA mmap_size=67108864"), 67108864);
    CHECK_EQ(qi(db, SUM), s0);
    CHECK_EQ(qi(db, "SELECT sum(length(v)) FROM t WHERE id%7=0"),
             qi(db, "SELECT sum(length(v)) FROM t WHERE id IN (SELECT id FROM t WHERE id%7=0)"));
    CHECK_EQ(qi(db, "PRAGMA mmap_size=1073741824"), 268435456);     /* SQLITE_MAX_MMAP_SIZE */
    CHECK(integrity_ok(db));
    sqlite3_close(db);
    return 0;
}

static int t_mmap_coherent_writes(void)
{
    sqlite3 *a, *b;
    sqlite3_int64 s0;
    CALL(h_mkdb("mm.db", 20000, 200));
    a = op("mm.db");
    b = op("mm.db");
    CHECK(a && b);
    CHECK_EQ(qi(a, "PRAGMA mmap_size=67108864"), 67108864);
    s0 = qi(a, SUM);
    CHECK_EQ(ex(a, "UPDATE t SET v=upper(v) WHERE id<=1000"), SQLITE_OK);    /* WriteFile under the view */
    CHECK_EQ(qi(a, SUM), s0 - 1000 * 32);
    CHECK_EQ(qi(b, SUM), s0 - 1000 * 32);
    CHECK_EQ(ex(b, "UPDATE t SET v=lower(v) WHERE id<=500"), SQLITE_OK);     /* the other handle writes */
    CHECK_EQ(qi(a, SUM), s0 - 500 * 32);
    CHECK(integrity_ok(a));
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_mmap_grow(void)
{
    sqlite3 *a, *b;
    CALL(h_mkdb("mm.db", 100, 200));
    a = op("mm.db");
    b = op("mm.db");
    CHECK(a && b);
    CHECK_EQ(qi(a, "PRAGMA mmap_size=1048576"), 1048576);
    CHECK_EQ(qi(a, COUNT), 100);
    CHECK_EQ(fill(a, "t", 40000, 200), SQLITE_OK);     /* well past the 1 MiB window */
    CHECK(fsize("mm.db") > 8000000);
    CHECK_EQ(qi(a, COUNT), 40100);
    CHECK_EQ(qi(a, SUM), qi(b, SUM));
    CHECK(integrity_ok(a));
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_mmap_vacuum_shrink(void)
{
    sqlite3 *db;
    long long before;
    CALL(h_mkdb("mm.db", 40000, 200));
    before = fsize("mm.db");
    db = op("mm.db");
    CHECK(db);
    CHECK_EQ(qi(db, "PRAGMA mmap_size=67108864"), 67108864);
    CHECK_EQ(qi(db, COUNT), 40000);
    CHECK_EQ(ex(db, "DELETE FROM t WHERE id>4000; VACUUM"), SQLITE_OK);    /* unmap, SetEndOfFile, remap */
    CHECK(fsize("mm.db") < before / 4);
    CHECK_EQ(fsize("mm.db"), qi(db, "PRAGMA page_count") * qi(db, "PRAGMA page_size"));
    CHECK_EQ(qi(db, COUNT), 4000);
    CHECK(integrity_ok(db));
    sqlite3_close(db);
    return 0;
}

static int t_mmap_wal(void)
{
    sqlite3 *a, *b;
    int log = -1, ck = -1;
    CALL(h_mkwal("mw.db", 10));
    a = op("mw.db");
    b = op("mw.db");
    CHECK(a && b);
    CHECK_EQ(qi(a, "PRAGMA mmap_size=67108864"), 67108864);
    CHECK_EQ(fill(a, "t", 20000, 200), SQLITE_OK);
    CHECK_EQ(ex(a, "UPDATE t SET v=upper(v) WHERE id%3=0"), SQLITE_OK);
    CHECK_EQ(qi(a, SUM), qi(b, SUM));
    CHECK_EQ(sqlite3_wal_checkpoint_v2(a, "main", SQLITE_CHECKPOINT_TRUNCATE, &log, &ck), SQLITE_OK);
    CHECK_EQ(fsize("mw.db-wal"), 0);
    CHECK_EQ(qi(a, SUM), qi(b, SUM));
    CHECK(integrity_ok(a));
    sqlite3_close(a);
    sqlite3_close(b);
    return 0;
}

static int t_mmap_mp_child_writes(void)
{
    static const char *const steps[] = {"UPDATE t SET v=upper(v) WHERE id<=100", 0};
    child_t c;
    sqlite3 *db;
    sqlite3_int64 s0;
    CALL(h_mkdb("mm.db", 2000, 200));
    db = op("mm.db");
    CHECK(db);
    CHECK_EQ(qi(db, "PRAGMA mmap_size=67108864"), 67108864);
    s0 = qi(db, SUM);
    CALL(h_child(&c, "mm.db", steps));
    CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 0);
    CHECK_EQ(qi(db, SUM), s0 - 100 * 32);     /* the other process's WriteFile shows in our view */
    sqlite3_close(db);
    return 0;
}

/* ---- the bare Win32 behaviour os_win.c relies on ---- */

static HANDLE mkfile(const char *name, DWORD size)
{
    LARGE_INTEGER li;
    HANDLE h = raw_create(name);
    li.QuadPart = size;
    if (h != INVALID_HANDLE_VALUE && (!SetFilePointerEx(h, li, 0, FILE_BEGIN) || !SetEndOfFile(h))) {
        CloseHandle(h);
        h = INVALID_HANDLE_VALUE;
    }
    return h;
}

static DWORD set_eof(HANDLE h, LONGLONG size)
{
    LARGE_INTEGER li;
    li.QuadPart = size;
    if (!SetFilePointerEx(h, li, 0, FILE_BEGIN) || !SetEndOfFile(h))
        return GetLastError();
    return 0;
}

static int t_win_mapped_truncate(void)
{
    HANDLE h = mkfile("m.bin", 1 << 20), m;
    void *view;
    CHECK(h != INVALID_HANDLE_VALUE);
    m = CreateFileMappingW(h, 0, PAGE_READWRITE, 0, 0, 0);
    CHECK(m);
    view = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(view);
    CHECK_EQ(set_eof(h, 65536), ERROR_USER_MAPPED_FILE);     /* why winTruncate unmaps first */
    CHECK_EQ(fsize("m.bin"), 1 << 20);
    CHECK_EQ(set_eof(h, 2 << 20), 0);                        /* growing is fine */
    CHECK(UnmapViewOfFile(view));
    CHECK(CloseHandle(m));
    CHECK_EQ(set_eof(h, 65536), 0);
    CHECK_EQ(fsize("m.bin"), 65536);
    CloseHandle(h);
    return 0;
}

static int t_win_mapping_coherent(void)
{
    char buf[8];
    HANDLE h = mkfile("c.bin", 131072), h2, m, m2;
    char *v, *v2;
    CHECK(h != INVALID_HANDLE_VALUE);
    m = CreateFileMappingW(h, 0, PAGE_READWRITE, 0, 0, 0);
    CHECK(m);
    v = (char *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(v);
    CHECK_EQ(io_err(h, 100, "hello", 5, 1), 0);
    CHECK(memcmp(v + 100, "hello", 5) == 0);             /* WriteFile -> view */
    memcpy(v + 70000, "world", 5);
    CHECK_EQ(io_err(h, 70000, buf, 5, 0), 0);
    CHECK(memcmp(buf, "world", 5) == 0);                 /* view -> ReadFile, no flush */
    h2 = raw_open("c.bin", GENERIC_READ | GENERIC_WRITE);
    CHECK(h2 != INVALID_HANDLE_VALUE);
    m2 = CreateFileMappingW(h2, 0, PAGE_READONLY, 0, 0, 0);
    CHECK(m2);
    v2 = (char *)MapViewOfFile(m2, FILE_MAP_READ, 0, 65536, 65536);
    CHECK(v2);
    CHECK(memcmp(v2 + 70000 - 65536, "world", 5) == 0);  /* another handle's mapping, at an offset */
    memcpy(v + 80000, "again", 5);
    CHECK(memcmp(v2 + 80000 - 65536, "again", 5) == 0);
    CHECK(FlushViewOfFile(v, 0));
    CHECK(UnmapViewOfFile(v2) && UnmapViewOfFile(v));
    CloseHandle(m2);
    CloseHandle(m);
    CloseHandle(h2);
    CloseHandle(h);
    return 0;
}

static int t_win_lock_handles(void)
{
    HANDLE a = mkfile("k.bin", 4096), b;
    CHECK(a != INVALID_HANDLE_VALUE);
    b = raw_open("k.bin", GENERIC_READ | GENERIC_WRITE);
    CHECK(b != INVALID_HANDLE_VALUE);
    CHECK_EQ(lock_err(a, 100, 10, 1), 0);
    CHECK_EQ(lock_err(b, 105, 10, 1), ERROR_LOCK_VIOLATION);
    CHECK_EQ(lock_err(b, 109, 1, 0), ERROR_LOCK_VIOLATION);
    CHECK_EQ(probe(b, 110, 10, 1), 0);                  /* adjacent, no overlap */
    CHECK_EQ(unlock_err(a, 100, 5), ERROR_NOT_LOCKED);  /* unlock takes the exact range */
    CHECK_EQ(unlock_err(a, 100, 10), 0);
    CHECK_EQ(probe(b, 100, 10, 1), 0);
    CHECK_EQ(lock_err(a, 200, 5, 0), 0);
    CHECK_EQ(lock_err(b, 200, 5, 0), 0);                /* shared + shared */
    CHECK_EQ(lock_err(b, 202, 1, 1), ERROR_LOCK_VIOLATION);
    CHECK_EQ(unlock_err(b, 200, 5), 0);
    CHECK_EQ(unlock_err(a, 200, 5), 0);
    CHECK_EQ(lock_err(a, PENDING, 1, 1), 0);            /* past the end of the file */
    CHECK_EQ(lock_err(b, PENDING, 1, 0), ERROR_LOCK_VIOLATION);
    CloseHandle(a);                                     /* closing the handle drops its locks */
    CHECK_EQ(probe(b, PENDING, 1, 1), 0);
    CloseHandle(b);
    return 0;
}

static int t_win_lock_blocks_io(void)
{
    char buf[16];
    HANDLE a = mkfile("k.bin", 4096), b;
    CHECK(a != INVALID_HANDLE_VALUE);
    b = raw_open("k.bin", GENERIC_READ | GENERIC_WRITE);
    CHECK(b != INVALID_HANDLE_VALUE);
    CHECK_EQ(lock_err(a, 0, 100, 1), 0);
    CHECK_EQ(io_err(b, 10, buf, 4, 0), ERROR_LOCK_VIOLATION);   /* byte-range locks are mandatory */
    CHECK_EQ(io_err(b, 10, buf, 4, 1), ERROR_LOCK_VIOLATION);
    CHECK_EQ(io_err(b, 200, buf, 4, 0), 0);
    CHECK_EQ(io_err(a, 10, buf, 4, 0), 0);
    CHECK_EQ(io_err(a, 10, buf, 4, 1), 0);
    CHECK_EQ(unlock_err(a, 0, 100), 0);
    CHECK_EQ(lock_err(a, 0, 100, 0), 0);
    CHECK_EQ(io_err(b, 10, buf, 4, 0), 0);
    CHECK_EQ(io_err(b, 10, buf, 4, 1), ERROR_LOCK_VIOLATION);
    CHECK_EQ(io_err(a, 10, buf, 4, 1), ERROR_LOCK_VIOLATION);   /* a shared lock stops its owner too */
    CloseHandle(a);
    CloseHandle(b);
    return 0;
}

static int t_win_unlock_not_locked(void)
{
    HANDLE a = mkfile("k.bin", 4096);
    CHECK(a != INVALID_HANDLE_VALUE);
    CHECK_EQ(unlock_err(a, 0, 10), ERROR_NOT_LOCKED);
    CHECK_EQ(unlock_err(a, SHARED_FIRST, SHARED_SIZE), ERROR_NOT_LOCKED);
    CHECK_EQ(lock_err(a, SHARED_FIRST, SHARED_SIZE, 0), 0);
    CHECK_EQ(unlock_err(a, SHARED_FIRST, SHARED_SIZE), 0);
    CHECK_EQ(unlock_err(a, SHARED_FIRST, SHARED_SIZE), ERROR_NOT_LOCKED);
    CloseHandle(a);
    return 0;
}

static int t_win_flush_readonly(void)
{
    HANDLE a = mkfile("f.bin", 4096), r;
    CHECK(a != INVALID_HANDLE_VALUE);
    CHECK(FlushFileBuffers(a));
    r = raw_open("f.bin", GENERIC_READ);
    CHECK(r != INVALID_HANDLE_VALUE);
    CHECK_EQ(FlushFileBuffers(r) ? 0 : GetLastError(), ERROR_ACCESS_DENIED);
    CloseHandle(r);
    CloseHandle(a);
    return 0;
}

static int t_win_delete_open_db(void)
{
    WCHAR w[MAXW], w2[MAXW];
    sqlite3 *db = op("del.db");
    CHECK(db);
    CHECK_EQ(ex(db, "CREATE TABLE t(a)"), SQLITE_OK);
    /* SQLite's handle shares read and write, not delete */
    CHECK_EQ(DeleteFileW(wide("del.db", w)) ? 0 : GetLastError(), ERROR_SHARING_VIOLATION);
    CHECK_EQ(MoveFileExW(w, wide("moved.db", w2), 0) ? 0 : GetLastError(), ERROR_SHARING_VIOLATION);
    CHECK(exists("del.db") && !exists("moved.db"));
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    CHECK(MoveFileExW(w, w2, 0));
    db = op("moved.db");
    CHECK(db);
    CHECK_EQ(qi(db, "SELECT count(*) FROM t"), 0);
    sqlite3_close(db);
    CHECK(DeleteFileW(w2));
    CHECK(!exists("moved.db"));
    return 0;
}

/* ---- rollback journals ---- */

static int t_journal_delete(void)
{
    sqlite3 *db;
    CALL(h_mkdb("j.db", 10, 20));
    db = op("j.db");
    CHECK(db);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode"), "delete") == 0);
    CHECK_EQ(ex(db, "BEGIN; INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK(fsize("j.db-journal") > 0);
    CHECK_EQ(ex(db, "COMMIT"), SQLITE_OK);
    CHECK(!exists("j.db-journal"));
    sqlite3_close(db);
    return 0;
}

static int t_journal_truncate(void)
{
    sqlite3 *db;
    CALL(h_mkdb("j.db", 10, 20));
    db = op("j.db");
    CHECK(db);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=TRUNCATE"), "truncate") == 0);
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK_EQ(fsize("j.db-journal"), 0);
    CHECK_EQ(ex(db, "BEGIN; UPDATE t SET v=upper(v)"), SQLITE_OK);
    CHECK(fsize("j.db-journal") > 0);
    CHECK_EQ(ex(db, "ROLLBACK"), SQLITE_OK);
    CHECK_EQ(fsize("j.db-journal"), 0);
    sqlite3_close(db);
    return 0;
}

static int t_journal_persist(void)
{
    unsigned char hdr[28], zero[28];
    sqlite3 *db;
    CALL(h_mkdb("j.db", 10, 20));
    db = op("j.db");
    CHECK(db);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=PERSIST"), "persist") == 0);
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK(fsize("j.db-journal") > 0);
    CHECK_EQ(read_at("j.db-journal", 0, hdr, sizeof hdr), 0);
    memset(zero, 0, sizeof zero);
    CHECK(memcmp(hdr, zero, sizeof hdr) == 0);     /* header zeroed: not hot */
    CHECK_EQ(ex(db, "PRAGMA journal_size_limit=0; INSERT INTO t(v) VALUES('y')"), SQLITE_OK);
    CHECK_EQ(fsize("j.db-journal"), 0);
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    db = op("j.db");
    CHECK(db);
    CHECK_EQ(qi(db, COUNT), 12);
    sqlite3_close(db);
    return 0;
}

static int t_journal_memory(void)
{
    sqlite3 *db;
    sqlite3_int64 s0;
    CALL(h_mkdb("j.db", 100, 20));
    db = op("j.db");
    CHECK(db);
    s0 = qi(db, SUM);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=MEMORY"), "memory") == 0);
    CHECK_EQ(ex(db, "BEGIN; UPDATE t SET v=upper(v); DELETE FROM t WHERE id>50"), SQLITE_OK);
    CHECK(!exists("j.db-journal"));
    CHECK_EQ(ex(db, "ROLLBACK"), SQLITE_OK);
    CHECK_EQ(qi(db, SUM), s0);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=OFF"), "off") == 0);
    CHECK_EQ(ex(db, "BEGIN; INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK(!exists("j.db-journal"));
    CHECK_EQ(ex(db, "COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(db, COUNT), 101);
    sqlite3_close(db);
    return 0;
}

static int t_journal_rollback(void)
{
    sqlite3 *db;
    sqlite3_int64 s0;
    CALL(h_mkdb("j.db", 3000, 200));
    db = op("j.db");
    CHECK(db);
    s0 = qi(db, SUM);
    CHECK_EQ(ex(db, "PRAGMA cache_size=10; BEGIN; UPDATE t SET v=upper(v); DELETE FROM t WHERE id%2=0;"
                    "INSERT INTO t(v) SELECT v FROM t"), SQLITE_OK);    /* spills into the database file */
    CHECK(qi(db, SUM) != s0);
    CHECK_EQ(ex(db, "ROLLBACK"), SQLITE_OK);
    CHECK_EQ(qi(db, SUM), s0);
    CHECK(integrity_ok(db) && !exists("j.db-journal"));
    sqlite3_close(db);
    return 0;
}

/* a crash image made while the transaction has written to the database file: the copy rolls back */
static int t_journal_hot_copy(void)
{
    sqlite3 *db;
    sqlite3_int64 s0;
    CALL(h_mkdb("h.db", 2000, 200));
    db = op("h.db");
    CHECK(db);
    s0 = qi(db, SUM);
    CHECK_EQ(ex(db, "PRAGMA cache_size=5; BEGIN; UPDATE t SET v=upper(v)"), SQLITE_OK);
    CHECK(fsize("h.db-journal") > 0);
    CHECK(copy_file("h.db", "c.db") && copy_file("h.db-journal", "c.db-journal"));
    CHECK_EQ(ex(db, "ROLLBACK"), SQLITE_OK);
    sqlite3_close(db);
    db = op("c.db");
    CHECK(db);
    CHECK_EQ(qi(db, SUM), s0);
    CHECK(integrity_ok(db));
    CHECK(!exists("c.db-journal"));
    sqlite3_close(db);
    return 0;
}

static int t_journal_hot_invalid(void)
{
    unsigned char junk[512];
    sqlite3 *db;
    CALL(h_mkdb("h.db", 100, 20));
    memset(junk, 0xab, sizeof junk);
    CHECK(write_new("h.db-journal", junk, sizeof junk));     /* not a journal header: nothing to play back */
    db = op("h.db");
    CHECK(db);
    CHECK_EQ(qi(db, COUNT), 100);
    CHECK(integrity_ok(db));
    CHECK(!exists("h.db-journal"));
    sqlite3_close(db);
    return 0;
}

static int t_journal_hot_zero(void)
{
    unsigned char zero[512];
    sqlite3 *db;
    CALL(h_mkdb("h.db", 100, 20));
    memset(zero, 0, sizeof zero);
    CHECK(write_new("h.db-journal", zero, sizeof zero));     /* first byte 0: never hot */
    db = op("h.db");
    CHECK(db);
    CHECK_EQ(qi(db, COUNT), 100);
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK(!exists("h.db-journal"));
    CHECK_EQ(qi(db, COUNT), 101);
    sqlite3_close(db);
    return 0;
}

static int t_journal_hot_mp(void)
{
    static const char *const steps[] = {"PRAGMA cache_size=5", "BEGIN", "UPDATE t SET v=upper(v)", "@kill", 0};
    child_t c;
    sqlite3 *db;
    sqlite3_int64 s0;
    CALL(h_mkdb("h.db", 2000, 200));
    db = op("h.db");
    CHECK(db);
    s0 = qi(db, SUM);
    sqlite3_close(db);
    CALL(h_child(&c, "h.db", steps));
    CHECK(child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK) && child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 9);
    CHECK(fsize("h.db-journal") > 0);
    db = op("h.db");
    CHECK(db);
    sqlite3_busy_timeout(db, 5000);
    CHECK_EQ(qi(db, SUM), s0);
    CHECK(integrity_ok(db));
    CHECK(!exists("h.db-journal"));
    sqlite3_close(db);
    return 0;
}

/* SQLITE_IOERR on the Nth kind of write, then a clean database after reopening through "win32" */
static int h_ioerr(const char *name, int wal, int fault, const char *sql_before, const char *sql_fail)
{
    sqlite3 *db;
    sqlite3_int64 s0;
    CALL(h_shim());
    CALL(wal ? h_mkwal(name, 500) : h_mkdb(name, 500, 100));
    db = opv(name, SQLITE_OPEN_READWRITE, "shim");
    CHECK(db);
    s0 = qi(db, SUM);
    CHECK_EQ(ex(db, sql_before), SQLITE_OK);
    g_fault = fault;
    CHECK_EQ(ex(db, sql_fail) & 0xff, SQLITE_IOERR);
    g_fault = 0;
    ex(db, "ROLLBACK");
    sqlite3_close(db);
    db = op(name);
    CHECK(db);
    CHECK_EQ(qi(db, SUM), s0);
    CHECK(integrity_ok(db));
    CHECK_EQ(ex(db, "UPDATE t SET v=upper(v) WHERE id=1"), SQLITE_OK);
    CHECK_EQ(qi(db, SUM), s0 - 32);
    sqlite3_close(db);
    return 0;
}

static int t_journal_ioerr_db(void)
{
    CALL(h_ioerr("e.db", 0, SQLITE_OPEN_MAIN_DB, "BEGIN; UPDATE t SET v=upper(v)", "COMMIT"));
    CHECK(!exists("e.db-journal"));
    return 0;
}

static int t_journal_ioerr_journal(void)
{
    return h_ioerr("e.db", 0, SQLITE_OPEN_MAIN_JOURNAL, "BEGIN", "UPDATE t SET v=upper(v)");
}

static int t_journal_ioerr_wal(void)
{
    return h_ioerr("e.db", 1, SQLITE_OPEN_WAL, "BEGIN; UPDATE t SET v=upper(v)", "COMMIT");
}

static int t_journal_sync_counts(void)
{
    sqlite3 *db;
    CALL(h_shim());
    CALL(h_mkdb("y.db", 10, 20));
    db = opv("y.db", SQLITE_OPEN_READWRITE, "shim");
    CHECK(db);
    CHECK_EQ(ex(db, "PRAGMA synchronous=OFF"), SQLITE_OK);
    g_syncs = 0;
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('x')"), SQLITE_OK);
    CHECK_EQ(g_syncs, 0);
    CHECK_EQ(ex(db, "PRAGMA synchronous=FULL"), SQLITE_OK);
    g_syncs = 0;
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('y')"), SQLITE_OK);     /* journal, then database: FlushFileBuffers */
    CHECK(g_syncs >= 2);
    CHECK(strcmp(qs(db, "PRAGMA journal_mode=WAL"), "wal") == 0);
    g_syncs = 0;
    CHECK_EQ(ex(db, "INSERT INTO t(v) VALUES('z')"), SQLITE_OK);
    CHECK(g_syncs >= 1);
    CHECK_EQ(qi(db, COUNT), 13);
    sqlite3_close(db);
    return 0;
}

/* ---- ATTACH ---- */

static int t_attach_superjournal(void)
{
    sqlite3 *db;
    CALL(h_shim());
    CALL(h_mkdb("m0.db", 10, 20));
    CALL(h_mkdb("m1.db", 10, 20));
    CALL(h_mkdb("m2.db", 10, 20));
    db = opv("m0.db", SQLITE_OPEN_READWRITE, "shim");
    CHECK(db);
    CHECK_EQ(ex(db, "ATTACH 'm1.db' AS a1; ATTACH 'm2.db' AS a2"), SQLITE_OK);
    g_super_opens = 0;
    CHECK_EQ(ex(db, "BEGIN; INSERT INTO main.t(v) VALUES('0'); INSERT INTO a1.t(v) VALUES('1');"
                    "INSERT INTO a2.t(v) VALUES('2'); COMMIT"), SQLITE_OK);
    CHECK_EQ(g_super_opens, 1);                 /* a multi-file commit goes through a super-journal */
    CHECK_EQ(count_files("m0.db-mj*"), 0);      /* and deletes it */
    CHECK(!exists("m0.db-journal") && !exists("m1.db-journal") && !exists("m2.db-journal"));
    CHECK_EQ(qi(db, "SELECT (SELECT count(*) FROM main.t)+(SELECT count(*) FROM a1.t)+(SELECT count(*) FROM a2.t)"),
             33);
    sqlite3_close(db);
    return 0;
}

static int t_attach_hot_mp(void)
{
    static const char *const steps[] = {"ATTACH 'b.db' AS b", "PRAGMA cache_size=5", "PRAGMA b.cache_size=5",
                                        "BEGIN", "UPDATE t SET v=upper(v)", "UPDATE b.t SET v=upper(v)", "@kill", 0};
    child_t c;
    sqlite3 *db;
    sqlite3_int64 s0;
    int i;
    CALL(h_mkdb("a.db", 2000, 200));
    CALL(h_mkdb("b.db", 2000, 200));
    db = op("a.db");
    CHECK(db);
    s0 = qi(db, SUM);
    sqlite3_close(db);
    CALL(h_child(&c, "a.db", steps));
    for (i = 0; i < 6; i++)
        CHECK(child_expect(&c, SQLITE_OK));
    CHECK_EQ(child_end(&c), 9);
    CHECK(fsize("a.db-journal") > 0 && fsize("b.db-journal") > 0);
    db = op("a.db");
    CHECK(db);
    sqlite3_busy_timeout(db, 5000);
    CHECK_EQ(ex(db, "ATTACH 'b.db' AS b"), SQLITE_OK);
    CHECK_EQ(qi(db, SUM), s0);
    CHECK_EQ(qi(db, "SELECT sum(id*31+length(v)+unicode(v)) FROM b.t"), s0);
    CHECK(integrity_ok(db));
    CHECK(!exists("a.db-journal") && !exists("b.db-journal"));
    sqlite3_close(db);
    return 0;
}

static int t_attach_unicode(void)
{
    sqlite3 *db = op("main.db");
    CHECK(db);
    CHECK_EQ(ex(db, "ATTACH '\xc3\xa4\xc3\xb6\xc3\xbc \xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88.db' AS u;"
                    "CREATE TABLE u.x(a); INSERT INTO u.x VALUES(42); CREATE TABLE main.y(b);"
                    "BEGIN; INSERT INTO u.x VALUES(43); INSERT INTO main.y VALUES(1); COMMIT"), SQLITE_OK);
    CHECK_EQ(ex(db, "BEGIN; SELECT count(*) FROM u.x; DETACH u") & 0xff, SQLITE_ERROR);     /* in use */
    CHECK_EQ(ex(db, "COMMIT; DETACH u"), SQLITE_OK);
    sqlite3_close(db);
    CHECK(fsize("\xc3\xa4\xc3\xb6\xc3\xbc \xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88.db") > 0);
    db = op("\xc3\xa4\xc3\xb6\xc3\xbc \xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88.db");
    CHECK(db);
    CHECK_EQ(qi(db, "SELECT sum(a) FROM x"), 85);
    sqlite3_close(db);
    return 0;
}

/* ---- backup ---- */

static int h_backup(sqlite3 *src, const char *dst_name, int pages)
{
    sqlite3 *dst = op(dst_name);
    sqlite3_backup *b;
    int rc, steps = 0;
    CHECK(dst);
    b = sqlite3_backup_init(dst, "main", src, "main");
    CHECK(b);
    while ((rc = sqlite3_backup_step(b, pages)) == SQLITE_OK)
        steps++;
    CHECK_EQ(rc, SQLITE_DONE);
    CHECK(pages < 0 || steps > 1);
    CHECK_EQ(sqlite3_backup_finish(b), SQLITE_OK);
    CHECK_EQ(qi(dst, SUM), qi(src, SUM));
    CHECK(integrity_ok(dst));
    sqlite3_close(dst);
    return 0;
}

static int t_backup_file(void)
{
    sqlite3 *src;
    CALL(h_mkdb("src.db", 5000, 100));
    src = op("src.db");
    CHECK(src);
    CALL(h_backup(src, "dst.db", -1));
    CALL(h_backup(src, "dst2.db", 10));
    CHECK_EQ(fsize("dst.db"), fsize("src.db"));
    sqlite3_close(src);
    return 0;
}

static int t_backup_restart_on_write(void)
{
    sqlite3 *src, *w, *dst;
    sqlite3_backup *b;
    CALL(h_mkdb("src.db", 5000, 100));
    src = op("src.db");
    w = op("src.db");
    dst = op("dst.db");
    CHECK(src && w && dst);
    b = sqlite3_backup_init(dst, "main", src, "main");
    CHECK(b);
    CHECK_EQ(sqlite3_backup_step(b, 5), SQLITE_OK);
    CHECK(sqlite3_backup_pagecount(b) > 5 && sqlite3_backup_remaining(b) > 0);
    CHECK_EQ(ex(w, "UPDATE t SET v=upper(v) WHERE id%10=0; INSERT INTO t(v) VALUES('late')"), SQLITE_OK);
    CHECK_EQ(sqlite3_backup_step(b, -1), SQLITE_DONE);     /* restarted: another connection wrote */
    CHECK_EQ(sqlite3_backup_finish(b), SQLITE_OK);
    CHECK_EQ(qi(dst, SUM), qi(src, SUM));
    CHECK_EQ(qi(dst, COUNT), 5001);
    sqlite3_close(dst);
    sqlite3_close(w);
    sqlite3_close(src);
    return 0;
}

static int t_backup_wal_source(void)
{
    sqlite3 *src, *mem, *dst;
    sqlite3_backup *b;
    CALL(h_mkwal("ws.db", 3000));
    src = op("ws.db");
    CHECK(src);
    CHECK_EQ(ex(src, "UPDATE t SET v=upper(v) WHERE id<100"), SQLITE_OK);     /* in the -wal only */
    mem = op(":memory:");
    CHECK(mem);
    b = sqlite3_backup_init(mem, "main", src, "main");
    CHECK(b && sqlite3_backup_step(b, -1) == SQLITE_DONE);
    CHECK_EQ(sqlite3_backup_finish(b), SQLITE_OK);
    CHECK_EQ(qi(mem, SUM), qi(src, SUM));
    dst = op("wd.db");
    CHECK(dst);
    b = sqlite3_backup_init(dst, "main", mem, "main");
    CHECK(b && sqlite3_backup_step(b, -1) == SQLITE_DONE);
    CHECK_EQ(sqlite3_backup_finish(b), SQLITE_OK);
    CHECK_EQ(qi(dst, SUM), qi(src, SUM));
    sqlite3_close(dst);
    sqlite3_close(mem);
    sqlite3_close(src);
    return 0;
}

static int t_backup_dest_busy(void)
{
    sqlite3 *src, *dst, *x;
    sqlite3_backup *b;
    CALL(h_mkdb("src.db", 1000, 100));
    CALL(h_mkdb("dst.db", 10, 20));
    src = op("src.db");
    dst = op("dst.db");
    x = op("dst.db");
    CHECK(src && dst && x);
    CHECK_EQ(ex(x, "BEGIN EXCLUSIVE"), SQLITE_OK);
    b = sqlite3_backup_init(dst, "main", src, "main");
    CHECK(b);
    CHECK_EQ(sqlite3_backup_step(b, -1), SQLITE_BUSY);     /* another connection holds the destination */
    CHECK_EQ(ex(x, "COMMIT"), SQLITE_OK);
    CHECK_EQ(sqlite3_backup_step(b, -1), SQLITE_DONE);
    CHECK_EQ(sqlite3_backup_finish(b), SQLITE_OK);
    CHECK_EQ(qi(x, COUNT), 1000);
    sqlite3_close(x);
    sqlite3_close(dst);
    sqlite3_close(src);
    return 0;
}

/* ---- threads ---- */

static DWORD WINAPI th_writer(LPVOID p)
{
    job_t *j = (job_t *)p;
    sqlite3 *db = 0;
    sqlite3_stmt *ins = 0;
    int i;
    TCHECK(j, sqlite3_open_v2(j->db, &db, SQLITE_OPEN_READWRITE | j->flags, 0) == SQLITE_OK);
    sqlite3_busy_timeout(db, 20000);
    TCHECK(j, exw(db, "PRAGMA synchronous=OFF", j->why) == SQLITE_OK);
    TCHECK(j, sqlite3_prepare_v2(db, "INSERT INTO w(tid, n) VALUES(?1, ?2)", -1, &ins, 0) == SQLITE_OK);
    for (i = 0; i < j->n; i++) {
        TCHECK(j, exw(db, "BEGIN IMMEDIATE", j->why) == SQLITE_OK);
        sqlite3_bind_int(ins, 1, j->id);
        sqlite3_bind_int(ins, 2, i);
        TCHECK(j, sqlite3_step(ins) == SQLITE_DONE);
        sqlite3_reset(ins);
        TCHECK(j, exw(db, "COMMIT", j->why) == SQLITE_OK);
        if (i % 10 == 9) {
            char sql[80];
            sqlite3_snprintf(sizeof sql, sql, "SELECT count(*) FROM w WHERE tid=%d", j->id);
            TCHECK(j, qiw(db, sql, j->why) == i + 1);
        }
    }
done:
    sqlite3_finalize(ins);
    sqlite3_close(db);
    return 0;
}

static int h_writers(const char *mode, int flags, int per)
{
    static job_t j[8];     /* a thread may outlive an early return */
    char sql[120];
    sqlite3 *db = op("mt.db");
    CHECK(db);
    sqlite3_snprintf(sizeof sql, sql, "PRAGMA journal_mode=%s; CREATE TABLE w(tid, n)", mode);
    CHECK_EQ(ex(db, sql), SQLITE_OK);
    jobs_init(j, 8, "mt.db", per, flags);
    CHECK(run_jobs(th_writer, j, 8));
    CHECK_EQ(qi(db, "SELECT count(*) FROM w"), 8 * per);
    CHECK_EQ(qi(db, "SELECT count(DISTINCT tid*1000+n) FROM w"), 8 * per);
    CHECK(integrity_ok(db));
    sqlite3_close(db);
    return 0;
}

static int t_mt_wal_writers(void)
{
    return h_writers("WAL", SQLITE_OPEN_FULLMUTEX, 100);
}

static int t_mt_rollback_writers(void)
{
    return h_writers("DELETE", SQLITE_OPEN_NOMUTEX, 25);
}

static DWORD WINAPI th_shared_insert(LPVOID p)
{
    job_t *j = (job_t *)p;
    sqlite3_stmt *ins = 0;
    int i;
    TCHECK(j, sqlite3_prepare_v2((sqlite3 *)j->ctx, "INSERT INTO s(tid, n) VALUES(?1, ?2)", -1, &ins, 0) ==
                  SQLITE_OK);
    for (i = 0; i < j->n; i++) {
        sqlite3_bind_int(ins, 1, j->id);
        sqlite3_bind_int(ins, 2, i);
        TCHECK(j, sqlite3_step(ins) == SQLITE_DONE);
        sqlite3_reset(ins);
    }
done:
    sqlite3_finalize(ins);
    return 0;
}

/* one connection, serialized mode, eight threads */
static int t_mt_shared_fullmutex(void)
{
    static job_t j[8];     /* a thread may outlive an early return */
    int i;
    sqlite3 *db, *nm;
    CHECK_EQ(sqlite3_threadsafe(), 1);
    db = opv("sh.db", RW_CREATE | SQLITE_OPEN_FULLMUTEX, 0);
    nm = opv("sh.db", RW_CREATE | SQLITE_OPEN_NOMUTEX, 0);
    CHECK(db && nm);
    CHECK(sqlite3_db_mutex(db) != 0 && sqlite3_db_mutex(nm) == 0);
    sqlite3_close(nm);
    CHECK_EQ(ex(db, "PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF; CREATE TABLE s(tid, n)"), SQLITE_OK);
    jobs_init(j, 8, 0, 200, 0);
    for (i = 0; i < 8; i++)
        j[i].ctx = db;
    CHECK(run_jobs(th_shared_insert, j, 8));
    CHECK_EQ(qi(db, "SELECT count(*) FROM s"), 1600);
    CHECK_EQ(qi(db, "SELECT count(DISTINCT tid) FROM s"), 8);
    sqlite3_close(db);
    return 0;
}

static DWORD WINAPI th_kwriter(LPVOID p)
{
    job_t *j = (job_t *)p;
    sqlite3 *db = 0;
    int i;
    TCHECK(j, sqlite3_open_v2(j->db, &db, SQLITE_OPEN_READWRITE, 0) == SQLITE_OK);
    sqlite3_busy_timeout(db, 20000);
    TCHECK(j, exw(db, "PRAGMA synchronous=NORMAL", j->why) == SQLITE_OK);
    for (i = 0; i < j->n; i++)
        TCHECK(j, exw(db, "BEGIN IMMEDIATE; UPDATE k SET a=a+1 WHERE id=1; UPDATE k SET a=a-1 WHERE id=2;"
                          "COMMIT", j->why) == SQLITE_OK);
done:
    InterlockedExchange(j->done, 1);
    sqlite3_close(db);
    return 0;
}

static DWORD WINAPI th_kreader(LPVOID p)
{
    job_t *j = (job_t *)p;
    sqlite3 *db = 0;
    sqlite3_int64 last = -1, a;
    ULONGLONG end = ms_now() + 20000;
    TCHECK(j, sqlite3_open_v2(j->db, &db, SQLITE_OPEN_READWRITE, 0) == SQLITE_OK);
    sqlite3_busy_timeout(db, 20000);
    do {
        TCHECK(j, qiw(db, "SELECT sum(a) FROM k", j->why) == 0);    /* never half a transaction */
        a = qiw(db, "SELECT a FROM k WHERE id=1", j->why);
        TCHECK(j, a >= last);
        last = a;
        j->flags++;
    } while (!InterlockedCompareExchange(j->done, 0, 0) && ms_now() < end);
done:
    sqlite3_close(db);
    return 0;
}

static int t_mt_readers_writer(void)
{
    static job_t j[8];     /* a thread may outlive an early return */
    static volatile LONG done;
    int i;
    sqlite3 *db;
    done = 0;
    CALL(h_mkwal("rw.db", 1));
    db = op("rw.db");
    CHECK(db);
    CHECK_EQ(ex(db, "CREATE TABLE k(id INTEGER PRIMARY KEY, a); INSERT INTO k VALUES(1,0),(2,0)"), SQLITE_OK);
    jobs_init(j, 8, "rw.db", 300, 0);
    for (i = 0; i < 8; i++)
        j[i].done = &done;
    {
        HANDLE h[8];
        h[0] = spawn(th_kwriter, &j[0]);
        for (i = 1; i < 8; i++)
            h[i] = spawn(th_kreader, &j[i]);
        CHECK(join(h, j, 8));
    }
    CHECK_EQ(qi(db, "SELECT a FROM k WHERE id=1"), 300);
    for (i = 1; i < 8; i++)
        CHECK(j[i].flags > 0);
    sqlite3_close(db);
    return 0;
}

static CRITICAL_SECTION g_cs;

static DWORD WINAPI th_cs_counter(LPVOID p)
{
    job_t *j = (job_t *)p;
    sqlite3 *db = 0;
    sqlite3_int64 v;
    char sql[64];
    int i, rc;
    TCHECK(j, sqlite3_open_v2(j->db, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, 0) == SQLITE_OK);
    sqlite3_busy_timeout(db, 20000);
    TCHECK(j, exw(db, "PRAGMA synchronous=NORMAL", j->why) == SQLITE_OK);
    for (i = 0; i < j->n; i++) {
        EnterCriticalSection(&g_cs);    /* the read-modify-write is ours to serialize */
        v = qiw(db, "SELECT v FROM c", j->why);
        sqlite3_snprintf(sizeof sql, sql, "UPDATE c SET v=%lld", v + 1);
        rc = exw(db, sql, j->why);
        LeaveCriticalSection(&g_cs);
        TCHECK(j, v >= 0 && rc == SQLITE_OK);
    }
done:
    sqlite3_close(db);
    return 0;
}

static int t_mt_cs_counter(void)
{
    static job_t j[8];     /* a thread may outlive an early return */
    sqlite3 *db;
    CALL(h_mkwal("cs.db", 1));
    db = op("cs.db");
    CHECK(db);
    CHECK_EQ(ex(db, "CREATE TABLE c(v); INSERT INTO c VALUES(0)"), SQLITE_OK);
    InitializeCriticalSection(&g_cs);
    jobs_init(j, 8, "cs.db", 50, 0);
    CHECK(run_jobs(th_cs_counter, j, 8));
    DeleteCriticalSection(&g_cs);
    CHECK_EQ(qi(db, "SELECT v FROM c"), 400);
    sqlite3_close(db);
    return 0;
}

#define RTREE_Q "SELECT count(*) FROM r WHERE x0<=10.5 AND x1>=5.5 AND y0<=3.5 AND y1>=1.5"

static int h_mkext(sqlite3 *db)
{
    CHECK_EQ(ex(db, "CREATE VIRTUAL TABLE f USING fts5(body);"
                    "CREATE VIRTUAL TABLE r USING rtree(id, x0, x1, y0, y1);"
                    "WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i<999) "
                    "INSERT INTO r SELECT i+1, i%40, i%40+1, i/40, i/40+1 FROM c;"
                    "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<250) "
                    "INSERT INTO f SELECT CASE WHEN i<=200 THEN 'alpha doc '||i ELSE 'beta doc '||i END FROM c"),
             SQLITE_OK);
    return 0;
}

static DWORD WINAPI th_ext_reader(LPVOID p)
{
    job_t *j = (job_t *)p;
    sqlite3 *db = 0;
    int i;
    TCHECK(j, sqlite3_open_v2(j->db, &db, SQLITE_OPEN_READWRITE, 0) == SQLITE_OK);
    sqlite3_busy_timeout(db, 20000);
    for (i = 0; i < j->n; i++) {
        TCHECK(j, qiw(db, "SELECT count(*) FROM f WHERE f MATCH 'beta'", j->why) == 50);
        TCHECK(j, qiw(db, RTREE_Q, j->why) == 18);
    }
done:
    sqlite3_close(db);
    return 0;
}

static DWORD WINAPI th_ext_writer(LPVOID p)
{
    job_t *j = (job_t *)p;
    sqlite3 *db = 0;
    char sql[200];
    int i;
    TCHECK(j, sqlite3_open_v2(j->db, &db, SQLITE_OPEN_READWRITE, 0) == SQLITE_OK);
    sqlite3_busy_timeout(db, 20000);
    TCHECK(j, exw(db, "PRAGMA synchronous=NORMAL", j->why) == SQLITE_OK);
    for (i = 0; i < j->n; i++) {
        sqlite3_snprintf(sizeof sql, sql, "BEGIN; INSERT INTO f VALUES('gamma %d'); "
                         "INSERT INTO r VALUES(%d, 1000, 1001, %d, %d); COMMIT", i, 5000 + i, i, i + 1);
        TCHECK(j, exw(db, sql, j->why) == SQLITE_OK);
    }
done:
    sqlite3_close(db);
    return 0;
}

static int t_mt_fts_rtree(void)
{
    static job_t j[5];     /* a thread may outlive an early return */
    HANDLE h[5];
    int i;
    sqlite3 *db;
    CALL(h_mkwal("ext.db", 1));
    db = op("ext.db");
    CHECK(db);
    CALL(h_mkext(db));
    jobs_init(j, 5, "ext.db", 100, 0);
    j[0].n = 200;
    h[0] = spawn(th_ext_writer, &j[0]);
    for (i = 1; i < 5; i++)
        h[i] = spawn(th_ext_reader, &j[i]);
    CHECK(join(h, j, 5));
    CHECK_EQ(qi(db, "SELECT count(*) FROM f WHERE f MATCH 'gamma'"), 200);
    CHECK_EQ(qi(db, "SELECT count(*) FROM r"), 1200);
    sqlite3_close(db);
    return 0;
}

static DWORD WINAPI th_mutex_try(LPVOID p)
{
    job_t *j = (job_t *)p;
    j->n = sqlite3_mutex_try((sqlite3_mutex *)j->ctx);
    if (j->n == SQLITE_OK)
        sqlite3_mutex_leave((sqlite3_mutex *)j->ctx);
    return 0;
}

static int try_elsewhere(sqlite3_mutex *m)
{
    static job_t j;     /* a thread may outlive an early return */
    jobs_init(&j, 1, 0, -1, 0);
    j.ctx = m;
    return run_jobs(th_mutex_try, &j, 1) ? j.n : -1;
}

/* sqlite3_mutex_try: TryAcquireSRWLockExclusive (fast) and TryEnterCriticalSection (recursive) */
static int t_mt_mutex_try(void)
{
    sqlite3_mutex *f = sqlite3_mutex_alloc(SQLITE_MUTEX_FAST), *r = sqlite3_mutex_alloc(SQLITE_MUTEX_RECURSIVE);
    CHECK(f && r);
    sqlite3_mutex_enter(f);
    CHECK_EQ(try_elsewhere(f), SQLITE_BUSY);
    sqlite3_mutex_leave(f);
    CHECK_EQ(try_elsewhere(f), SQLITE_OK);
    sqlite3_mutex_enter(r);
    CHECK_EQ(sqlite3_mutex_try(r), SQLITE_OK);      /* recursion */
    CHECK_EQ(try_elsewhere(r), SQLITE_BUSY);
    sqlite3_mutex_leave(r);
    CHECK_EQ(try_elsewhere(r), SQLITE_BUSY);
    sqlite3_mutex_leave(r);
    CHECK_EQ(try_elsewhere(r), SQLITE_OK);
    sqlite3_mutex_free(f);
    sqlite3_mutex_free(r);
    return 0;
}

static DWORD WINAPI th_churn(LPVOID p)
{
    job_t *j = (job_t *)p;
    sqlite3 *db = 0;
    char sql[80];
    int i;
    for (i = 0; i < j->n; i++) {
        TCHECK(j, sqlite3_open_v2(j->db, &db, SQLITE_OPEN_READWRITE, 0) == SQLITE_OK);
        sqlite3_busy_timeout(db, 20000);
        sqlite3_snprintf(sizeof sql, sql, "PRAGMA synchronous=NORMAL; INSERT INTO oc VALUES(%d, %d)", j->id, i);
        TCHECK(j, exw(db, sql, j->why) == SQLITE_OK);
        TCHECK(j, sqlite3_close(db) == SQLITE_OK);
        db = 0;
    }
done:
    sqlite3_close(db);
    return 0;
}

/* opens and last-closes racing: -shm mapping, recovery and -wal/-shm deletion */
static int t_mt_open_close_churn(void)
{
    static job_t j[8];     /* a thread may outlive an early return */
    sqlite3 *db;
    CALL(h_mkwal("oc.db", 1));
    db = op("oc.db");
    CHECK(db);
    CHECK_EQ(ex(db, "CREATE TABLE oc(tid, n)"), SQLITE_OK);
    CHECK_EQ(sqlite3_close(db), SQLITE_OK);
    jobs_init(j, 8, "oc.db", 30, 0);
    CHECK(run_jobs(th_churn, j, 8));
    db = op("oc.db");
    CHECK(db);
    CHECK_EQ(qi(db, "SELECT count(*) FROM oc"), 240);
    CHECK(integrity_ok(db));
    sqlite3_close(db);
    return 0;
}

static int t_stmt_persistent_cache(void)
{
    sqlite3_stmt *st = 0;
    int i;
    sqlite3 *db = op("ps.db");
    CHECK(db);
    CHECK_EQ(ex(db, "CREATE TABLE p(a, b); BEGIN"), SQLITE_OK);
    CHECK_EQ(sqlite3_prepare_v3(db, "INSERT INTO p VALUES(?1, ?1 * 2) RETURNING b", -1, SQLITE_PREPARE_PERSISTENT,
                                &st, 0), SQLITE_OK);
    for (i = 0; i < 20000; i++) {
        sqlite3_bind_int(st, 1, i);
        CHECK_EQ(sqlite3_step(st), SQLITE_ROW);
        CHECK_EQ(sqlite3_column_int(st, 0), 2 * i);
        CHECK_EQ(sqlite3_step(st), SQLITE_DONE);
        sqlite3_reset(st);
    }
    CHECK_EQ(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_RUN, 0), 20000);
    CHECK_EQ(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_REPREPARE, 0), 0);
    sqlite3_finalize(st);
    CHECK_EQ(ex(db, "COMMIT"), SQLITE_OK);
    CHECK_EQ(qi(db, "SELECT sum(b) - 2*sum(a) + count(*) FROM p"), 20000);
    sqlite3_close(db);
    return 0;
}

/* ---- FTS5, R-Tree, JSON ---- */

static int t_ext_fts5(void)
{
    sqlite3 *db = op("fts.db");
    CHECK(db);
    CHECK_EQ(ex(db, "CREATE VIRTUAL TABLE f USING fts5(title, body);"
                    "INSERT INTO f VALUES('sqlite on windows', 'locking with LockFileEx and shared memory'),"
                    "('wayland', 'compositor protocol'), ('wal mode', 'write ahead log with shm index')"), SQLITE_OK);
    CHECK_EQ(qi(db, "SELECT count(*) FROM f WHERE f MATCH 'shm OR LockFileEx'"), 2);
    CHECK_EQ(qi(db, "SELECT count(*) FROM f WHERE f MATCH 'lock*'"), 1);
    CHECK_EQ(qi(db, "SELECT count(*) FROM f WHERE f MATCH '\"shared memory\"'"), 1);
    CHECK(strcmp(qs(db, "SELECT title FROM f WHERE f MATCH 'wal' ORDER BY rank"), "wal mode") == 0);
    CHECK(strcmp(qs(db, "SELECT highlight(f, 0, '[', ']') FROM f WHERE f MATCH 'title:wayland'"), "[wayland]") == 0);
    CHECK_EQ(ex(db, "INSERT INTO f(f) VALUES('optimize'); INSERT INTO f(f) VALUES('integrity-check')"), SQLITE_OK);
    sqlite3_close(db);
    return 0;
}

static int t_ext_fts5_unicode(void)
{
    sqlite3 *db = op("fts.db");
    CHECK(db);
    CHECK_EQ(ex(db, "CREATE VIRTUAL TABLE u USING fts5(x, tokenize='unicode61 remove_diacritics 2');"
                    "INSERT INTO u VALUES('\xc3\x9c" "ber die Br\xc3\xbc" "cke'),"           /* "Ueber die Bruecke" with umlauts */
                    "('\xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88 data')"), SQLITE_OK);           /* katakana " data" */
    CHECK_EQ(qi(db, "SELECT count(*) FROM u WHERE u MATCH 'uber'"), 1);
    CHECK_EQ(qi(db, "SELECT count(*) FROM u WHERE u MATCH '\xc3\x9c" "BER'"), 1);
    CHECK_EQ(qi(db, "SELECT count(*) FROM u WHERE u MATCH 'brucke'"), 1);
    CHECK_EQ(qi(db, "SELECT count(*) FROM u WHERE u MATCH '\xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88'"), 1);
    sqlite3_close(db);
    return 0;
}

static int t_ext_rtree(void)
{
    sqlite3 *db = op("rt.db");
    CHECK(db);
    CALL(h_mkext(db));
    CHECK_EQ(qi(db, RTREE_Q), 18);
    CHECK_EQ(qi(db, "SELECT count(*) FROM r WHERE x0>=39"), 25);
    CHECK_EQ(ex(db, "DELETE FROM r WHERE id%2=0"), SQLITE_OK);
    CHECK_EQ(qi(db, RTREE_Q), 9);
    CHECK(strcmp(qs(db, "SELECT rtreecheck('r')"), "ok") == 0);
    sqlite3_close(db);
    return 0;
}

static int t_ext_json(void)
{
    sqlite3 *db = op(":memory:");
    CHECK(db);
    CHECK(strcmp(qs(db, "SELECT json_extract('{\"a\":[1,2,{\"b\":\"x\"}]}', '$.a[2].b')"), "x") == 0);
    CHECK_EQ(qi(db, "SELECT json_array_length('[1,2,3,[4]]')"), 4);
    CHECK_EQ(qi(db, "SELECT sum(value) FROM json_each('[10,20,30]')"), 60);
    CHECK(strcmp(qs(db, "SELECT json(jsonb('{\"k\": [true, null]}'))"), "{\"k\":[true,null]}") == 0);
    CHECK(strcmp(qs(db, "SELECT json_set('{}', '$.\xc3\xa4', '\xe3\x83\x86')"), "{\"\xc3\xa4\":\"\xe3\x83\x86\"}") == 0);
    CHECK_EQ(qi(db, "SELECT json_valid('{bad')"), 0);
    sqlite3_close(db);
    return 0;
}

/* ---- the rest of the OS layer ---- */

static int t_os_time(void)
{
    FILETIME ft;
    TIME_ZONE_INFORMATION tz;
    ULARGE_INTEGER u;
    long long now, bias;
    DWORD id;
    sqlite3 *db = op(":memory:");
    CHECK(db);
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    now = (long long)((u.QuadPart - 116444736000000000ULL) / 10000000);
    CHECK(llabs(qi(db, "SELECT unixepoch('now')") - now) <= 2);
    CHECK(llabs(qi(db, "SELECT CAST((julianday('now') - 2440587.5) * 86400 AS INTEGER)") - now) <= 2);
    id = GetTimeZoneInformation(&tz);
    CHECK(id != TIME_ZONE_ID_INVALID);
    bias = tz.Bias + (id == TIME_ZONE_ID_DAYLIGHT ? tz.DaylightBias : id == TIME_ZONE_ID_STANDARD ? tz.StandardBias : 0);
    /* 'localtime' goes through the CRT: the same offset Windows reports */
    CHECK_EQ(qi(db, "SELECT unixepoch(datetime('now', 'localtime')) - unixepoch('now')") / 60, -bias);
    sqlite3_close(db);
    return 0;
}

static int t_vfs_names(void)
{
    sqlite3_vfs *d = sqlite3_vfs_find(0), *l = sqlite3_vfs_find("win32-longpath");
    CHECK(d && l && strcmp(d->zName, "win32") == 0);
    CHECK(sqlite3_vfs_find("win32-none") && sqlite3_vfs_find("win32-longpath-none"));
    CHECK(l->mxPathname > d->mxPathname);
    CHECK_EQ(d->iVersion, 3);
    return 0;
}

static int t_page_size_64k(void)
{
    sqlite3 *db = op("p.db");
    CHECK(db);
    CHECK_EQ(ex(db, "PRAGMA page_size=65536"), SQLITE_OK);
    CHECK_EQ(fill(db, "t", 2000, 200), SQLITE_OK);
    CHECK_EQ(fsize("p.db"), qi(db, "PRAGMA page_count") * 65536);
    sqlite3_close(db);
    db = op("p.db");
    CHECK(db);
    CHECK_EQ(qi(db, "PRAGMA page_size"), 65536);
    CHECK(integrity_ok(db));
    sqlite3_close(db);
    return 0;
}

static int t_chunk_size(void)
{
    int chunk = 1 << 20;
    sqlite3 *db = op("ch.db");
    CHECK(db);
    CHECK_EQ(sqlite3_file_control(db, "main", SQLITE_FCNTL_CHUNK_SIZE, &chunk), SQLITE_OK);
    CHECK_EQ(fill(db, "t", 100, 20), SQLITE_OK);
    CHECK_EQ(fsize("ch.db"), 1 << 20);      /* grown in whole chunks (SetEndOfFile) */
    CHECK_EQ(fill(db, "t", 6000, 200), SQLITE_OK);
    CHECK(fsize("ch.db") > (1 << 20) && fsize("ch.db") % (1 << 20) == 0);
    CHECK(integrity_ok(db));
    sqlite3_close(db);
    return 0;
}

static int t_large_db_integrity(void)
{
    sqlite3 *db;
    CALL(h_mkdb("large.db", 80000, 200));
    db = op("large.db");
    CHECK(db);
    CHECK(fsize("large.db") > 16000000);
    CHECK_EQ(fsize("large.db"), qi(db, "PRAGMA page_count") * qi(db, "PRAGMA page_size"));
    CHECK_EQ(qi(db, COUNT), 80000);
    CHECK_EQ(qi(db, "SELECT max(id) FROM t"), 80000);
    CHECK(integrity_ok(db));
    sqlite3_close(db);
    return 0;
}

/* ================================ table ================================ */

typedef int (*test_fn)(void);
static const struct {
    const char *name;
    test_fn fn;
} TESTS[] = {
#define T(n) {#n, t_##n}
    T(open_create), T(open_missing), T(open_directory),
    T(path_umlaut), T(path_cjk), T(path_spaces), T(path_unicode_dir), T(path_unicode_wal), T(path_long_verbatim),
    T(path_long_vfs), T(path_fullname), T(path_forward_slash), T(path_trailing_dot), T(path_case_insensitive),
    T(uri_mode_ro), T(uri_mode_rw), T(uri_memory_shared), T(uri_immutable),
    T(ro_attribute), T(ro_open_flag),
    T(temp_file_sort), T(temp_file_visible), T(temp_vacuum_into),
    T(lock_two_readers), T(lock_immediate_busy), T(lock_reserved_allows_readers), T(lock_exclusive_blocks_readers),
    T(lock_pending_blocks_new_readers), T(lock_deferred_upgrade), T(lock_busy_timeout_wait),
    T(lock_busy_timeout_expire), T(lock_busy_handler), T(lock_locking_mode_exclusive), T(lock_raw_shared),
    T(lock_raw_reserved), T(lock_raw_exclusive), T(lock_raw_foreign), T(lock_vfs_none),
    T(lock_mp_immediate), T(lock_mp_exclusive_blocks_reader), T(lock_mp_reader_blocks_commit), T(lock_mp_busy_wait),
    T(lock_mp_crash_releases),
    T(wal_enable), T(wal_sidecars_removed), T(wal_snapshot_isolation), T(wal_writer_busy), T(wal_checkpoint_passive),
    T(wal_checkpoint_full), T(wal_checkpoint_restart), T(wal_checkpoint_truncate), T(wal_autocheckpoint),
    T(wal_headers), T(wal_exclusive_no_shm), T(wal_back_to_delete), T(wal_readonly_conn), T(wal_large_txn),
    T(wal_mp_snapshot), T(wal_mp_writer_visible), T(wal_mp_writer_busy), T(wal_mp_crash_recovery),
    T(wal_mp_checkpoint_reader),
    T(mmap_scan), T(mmap_coherent_writes), T(mmap_grow), T(mmap_vacuum_shrink), T(mmap_wal), T(mmap_mp_child_writes),
    T(win_mapped_truncate), T(win_mapping_coherent), T(win_lock_handles), T(win_lock_blocks_io),
    T(win_unlock_not_locked), T(win_flush_readonly), T(win_delete_open_db),
    T(journal_delete), T(journal_truncate), T(journal_persist), T(journal_memory), T(journal_rollback),
    T(journal_hot_copy), T(journal_hot_invalid), T(journal_hot_zero), T(journal_hot_mp), T(journal_ioerr_db),
    T(journal_ioerr_journal), T(journal_ioerr_wal), T(journal_sync_counts),
    T(attach_superjournal), T(attach_hot_mp), T(attach_unicode),
    T(backup_file), T(backup_restart_on_write), T(backup_wal_source), T(backup_dest_busy),
    T(mt_wal_writers), T(mt_rollback_writers), T(mt_shared_fullmutex), T(mt_readers_writer), T(mt_cs_counter),
    T(mt_fts_rtree), T(mt_mutex_try), T(mt_open_close_churn), T(stmt_persistent_cache),
    T(ext_fts5), T(ext_fts5_unicode), T(ext_rtree), T(ext_json),
    T(os_time), T(vfs_names), T(page_size_64k), T(chunk_size), T(large_db_integrity),
#undef T
};

int main(int argc, char **argv)
{
    size_t i;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);     /* a crash ends the process, no dialog */
    if (argc == 2 && strcmp(argv[1], "--list-tests") == 0) {
        for (i = 0; i < sizeof TESTS / sizeof TESTS[0]; i++) {
            out(TESTS[i].name);
            out("\n");
        }
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "--child") == 0)
        return child_main(argc, argv);
    if (argc == 3 && strcmp(argv[1], "--test") == 0) {
        for (i = 0; i < sizeof TESTS / sizeof TESTS[0]; i++)
            if (strcmp(argv[2], TESTS[i].name) == 0) {
                char line[200];
                int bad;
                g_test = TESTS[i].name;
                if (sqlite3_initialize() != SQLITE_OK) {
                    out("FAIL sqlite3_initialize\n");
                    return 1;
                }
                bad = TESTS[i].fn();
                if (g_child) {     /* a CHECK returned before child_end: no orphan holding the db */
                    TerminateProcess(g_child, 997);
                    WaitForSingleObject(g_child, 5000);
                    CloseHandle(g_child);
                }
                if (bad)
                    return 1;
                sqlite3_snprintf(sizeof line, line, "PASS %s\n", g_test);
                out(line);
                return 0;
            }
        fputs("unknown test\n", stderr);
        return 2;
    }
    fputs("usage: sqlite_vfs_test --list-tests | --test NAME | --child DB STEP...\n", stderr);
    return 2;
}
