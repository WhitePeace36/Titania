/* A file that is there stays as it is, and others are kept from it, as recorded on Windows 11 26100 (sweep152, q1440.*):
 *   icm   OpenColorProfile: a file that is no profile is not touched, a new one has 132 bytes
 *   ini   WritePrivateProfileString waits while another handle has a range of the file locked
 *   msi   an open installer database: what others can do with its file, what a close without a commit leaves; the package is
 *         free again after an installation, a repair and an uninstallation; exports, transforms and logs over a held file
 *   others that write a file by its name leave one alone that another program keeps to itself (not recorded; as CreateFile)
 * argv: (none)            all of it
 *       bench [N]         N times OpenColorProfile, WritePrivateProfileString, and a database with 100 queries
 *       pending 1|2|3|4   an installer over files in use, and what the next start of Windows does; one prefix, in this order
 *       stages            what a commit of a transaction does with its staged files; with LD_PRELOAD=held_sync.so
 *       db FILE MODE      child process: has the database open until the event is set
 *       lock FILE         child process: has a byte of the file locked, then exits without unlocking
 *       commit DIR 0|1    child process: commits (0: MsiDatabaseCommit, 1: MsiSummaryInfoPersist) until it is killed
 *       count FILE N      child process: adds one to the number in the database N times, each time with an open and a commit
 *       put FILE TEXT     child process: writes the file
 *       wait FILE         child process: waits in WritePrivateProfileString */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <icm.h>
#include <mfidl.h>
#include <msi.h>
#include <msiquery.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail, g_checks;
#define CHECK(cond, fmt, ...) do { DWORD gle_ = GetLastError(); g_checks++; if (!(cond)) { g_fail++; \
    fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)gle_); } } while (0)
#define SEED 0xDEADBEEF

static WCHAR g_dir[MAX_PATH], g_self[MAX_PATH];
static const WCHAR *in_dir(WCHAR *p, const WCHAR *n) { swprintf(p, MAX_PATH, L"%ls\\%ls", g_dir, n); return p; }
static BOOL put(const WCHAR *p, const void *d, DWORD n)
{
    DWORD w = 0;
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, d, n, &w, NULL) && w == n;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}
static BYTE *slurp(const WCHAR *p, DWORD *n)
{
    HANDLE h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    *n = 0;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(h, NULL);
    BYTE *b = calloc(1, sz + 1);
    ReadFile(h, b, sz, n, NULL);
    CloseHandle(h);
    return b;
}
static BOOL holds(const WCHAR *p, const void *d, DWORD n)
{
    DWORD got; BYTE *b = slurp(p, &got);
    BOOL same = b && got == n && !memcmp(b, d, n);
    free(b);
    return same;
}
static LONGLONG size_of(const WCHAR *p)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    return GetFileAttributesExW(p, GetFileExInfoStandard, &a) ? (LONGLONG)a.nFileSizeHigh << 32 | a.nFileSizeLow : -1;
}
static BOOL there(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static int names(const WCHAR *all)   /* in a folder, . and .. too */
{
    WIN32_FIND_DATAW fd; int n = 0; HANDLE d = FindFirstFileW(all, &fd);
    if (d == INVALID_HANDLE_VALUE) return 0;
    do n++; while (FindNextFileW(d, &fd));
    FindClose(d);
    return n;
}
static void *proc(const char *dll, const char *fn)
{
    void *p = (void *)GetProcAddress(LoadLibraryA(dll), fn);
    if (!p) { printf("no %s!%s\n", dll, fn); exit(3); }
    return p;
}
static HANDLE spawn(const WCHAR *args)
{
    WCHAR c[2 * MAX_PATH + 80]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    swprintf(c, 2 * MAX_PATH + 80, L"\"%ls\" %ls", g_self, args);
    CHECK(CreateProcessW(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "child %ls", args);
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

/* ---- colour profiles ---- */
static HPROFILE icm_open(const WCHAR *f, DWORD acc, DWORD share, DWORD disp)
{
    PROFILE p = { PROFILE_FILENAME, (void *)f, (DWORD)(2 * wcslen(f) + 2) };
    SetLastError(SEED);
    return OpenColorProfileW(&p, acc, share, disp);
}
static void test_icm(void)
{
    static const struct { const char *row; int size; DWORD disp, acc, share, err; LONGLONG after; } c[] = {
        { "OPEN_ALWAYS.5_bytes.READWRITE", 5, OPEN_ALWAYS, PROFILE_READWRITE, 0, 2011, 5 },
        { "OPEN_ALWAYS.5_bytes.READ", 5, OPEN_ALWAYS, PROFILE_READ, FILE_SHARE_READ, 2011, 5 },
        { "OPEN_EXISTING.5_bytes.READWRITE", 5, OPEN_EXISTING, PROFILE_READWRITE, 0, 2011, 5 },
        { "OPEN_EXISTING.empty.READWRITE", 0, OPEN_EXISTING, PROFILE_READWRITE, 0, 2011, 0 },
        { "OPEN_ALWAYS.empty.READWRITE", 0, OPEN_ALWAYS, PROFILE_READWRITE, 0, 2011, 0 },
        { "CREATE_ALWAYS.5_bytes.READWRITE", 5, CREATE_ALWAYS, PROFILE_READWRITE, 0, 2012, 132 },
        { "OPEN_ALWAYS.no_file.READWRITE", -1, OPEN_ALWAYS, PROFILE_READWRITE, 0, 2012, 132 },
        { "TRUNCATE_EXISTING.5_bytes.READWRITE", 5, TRUNCATE_EXISTING, PROFILE_READWRITE, 0, 2012, 132 },
        { "OPEN_EXISTING.no_file.READ", -1, OPEN_EXISTING, PROFILE_READ, FILE_SHARE_READ, 2, -1 },
    };
    WCHAR f[MAX_PATH];
    in_dir(f, L"c.icm");
    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        DeleteFileW(f);
        if (c[i].size >= 0) put(f, "notes", (DWORD)c[i].size);
        HPROFILE h = icm_open(f, c[i].acc, c[i].share, c[i].disp);
        DWORD e = GetLastError();
        CHECK(!h == (c[i].err != 2012) && e == c[i].err, "misc.OpenColorProfileW.%s: %d, error %lu", c[i].row, h != NULL, (unsigned long)e);
        if (h) {
            BOOL valid = 9;
            IsColorProfileValid(h, &valid);
            CHECK(valid == FALSE, "misc.OpenColorProfileW.%s: valid %d", c[i].row, valid);
            SetLastError(SEED);
            BOOL cl = CloseColorProfile(h);
            e = GetLastError();
            CHECK(cl == TRUE && e == SEED, "misc.OpenColorProfileW.%s: CloseColorProfile %d, error %lu", c[i].row, cl, (unsigned long)e);
        }
        CHECK(size_of(f) == c[i].after, "misc.OpenColorProfileW.%s: %lld bytes afterwards", c[i].row, size_of(f));
        if (c[i].size > 0 && c[i].err == 2011) CHECK(holds(f, "notes", 5), "misc.OpenColorProfileW.%s: the content changed", c[i].row);
    }
    /* a new profile takes elements */
    DWORD off = 0, n = 5; BYTE got[8] = { 0 }; BOOL ref;
    DeleteFileW(f);
    HPROFILE h = icm_open(f, PROFILE_READWRITE, 0, CREATE_NEW);
    CHECK(h && SetColorProfileElementSize(h, 0x54657374, 5) && SetColorProfileElement(h, 0x54657374, 0, &n, "hello"), "element of a new profile");
    CHECK(CloseColorProfile(h) && size_of(f) > 132, "a new profile with an element: %lld bytes", size_of(f));
    h = icm_open(f, PROFILE_READ, FILE_SHARE_READ, OPEN_EXISTING);
    n = sizeof got;
    CHECK(h && GetColorProfileElement(h, 0x54657374, off, &n, got, &ref) && !memcmp(got, "hello", 5), "the element again: \"%s\"", (char *)got);
    CloseColorProfile(h);
    DeleteFileW(f);
}

/* ---- .ini files ---- */
static WCHAR g_ini[MAX_PATH];
static BOOL g_ok; static DWORD g_err;
static DWORD WINAPI ini_writer(void *v) { SetLastError(SEED); g_ok = WritePrivateProfileStringW(L"s", L"k", v, g_ini); g_err = GetLastError(); return 0; }
static DWORD WINAPI section_writer(void *v) { SetLastError(SEED); g_ok = WritePrivateProfileSectionW(L"s", v, g_ini); g_err = GetLastError(); return 0; }
static BOOL ini_is(const WCHAR *want) { WCHAR v[32]; GetPrivateProfileStringW(L"s", L"k", L"(none)", v, 32, g_ini); return !wcscmp(v, want); }
static HANDLE lock_range(const WCHAR *f, DWORD at, DWORD len)
{
    OVERLAPPED o = { 0 }; o.Offset = at;
    HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, len, 0, &o), "LockFileEx");
    return h;
}
static void test_ini(void)
{
    static const struct { const char *row; DWORD share, at, len; } c[] = {
        { "whole_file", 7, 0, 1000 }, { "first_byte", 7, 0, 1 }, { "beyond_the_end", 7, 100000, 1 },
        { "none_share_0", 0, 0, 0 }, { "none_share_read", FILE_SHARE_READ, 0, 0 },
    };
    in_dir(g_ini, L"p.ini");
    for (int i = 0; i < 5; i++) {
        put(g_ini, "[s]\r\nk=old\r\n", 12);
        HANDLE h = c[i].len ? lock_range(g_ini, c[i].at, c[i].len) : CreateFileW(g_ini, GENERIC_READ, c[i].share, NULL, OPEN_EXISTING, 0, NULL);
        g_ok = 9; g_err = 0;
        HANDLE t = CreateThread(NULL, 0, ini_writer, (void *)L"a_new_value", 0, NULL);
        DWORD w = WaitForSingleObject(t, c[i].len ? 150 : 10000);
        /* it waits without a lock of the runtime: another file and other handles can be used meanwhile */
        if (c[i].len) {
            WCHAR other[MAX_PATH];
            CHECK(WritePrivateProfileStringW(L"s", L"k", L"v", in_dir(other, L"other.ini")) && DeleteFileW(other), "another .ini meanwhile");
        }
        CloseHandle(h);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "misc.WritePrivateProfileStringW.another_handle.%s hangs", c[i].row);
        CloseHandle(t);
        CHECK(w == (c[i].len ? WAIT_TIMEOUT : WAIT_OBJECT_0), "misc.WritePrivateProfileStringW.another_handle.%s: at once %d", c[i].row, w == WAIT_OBJECT_0);
        CHECK(g_ok == (c[i].len ? TRUE : FALSE) && g_err == (c[i].len ? SEED : ERROR_SHARING_VIOLATION), "misc.WritePrivateProfileStringW.another_handle.%s: %d, error %lu",
              c[i].row, g_ok, (unsigned long)g_err);
        CHECK(ini_is(c[i].len ? L"a_new_value" : L"old"), "misc.WritePrivateProfileStringW.another_handle.%s: the value", c[i].row);
    }
    /* a section, and a second range that is locked before the first one is free */
    HANDLE h = lock_range(g_ini, 0, 1), h2 = lock_range(g_ini, 3, 1), t = CreateThread(NULL, 0, section_writer, (void *)L"k=sect\0", 0, NULL);
    CHECK(WaitForSingleObject(t, 100) == WAIT_TIMEOUT, "WritePrivateProfileSection does not wait");
    CloseHandle(h);
    CHECK(WaitForSingleObject(t, 100) == WAIT_TIMEOUT, "WritePrivateProfileSection does not wait for the second range");
    CloseHandle(h2);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && g_ok && ini_is(L"sect"), "WritePrivateProfileSection after the wait");
    CloseHandle(t);
    /* two writers wait for one lock */
    h = lock_range(g_ini, 0, 1);
    HANDLE w[2] = { CreateThread(NULL, 0, ini_writer, (void *)L"both", 0, NULL), CreateThread(NULL, 0, ini_writer, (void *)L"both", 0, NULL) };
    CHECK(WaitForMultipleObjects(2, w, FALSE, 100) == WAIT_TIMEOUT, "two writers do not wait");
    CloseHandle(h);
    CHECK(WaitForMultipleObjects(2, w, TRUE, 10000) == WAIT_OBJECT_0 && ini_is(L"both"), "two writers after the wait");
    CloseHandle(w[0]); CloseHandle(w[1]);
    /* a lock of another process, which ends without giving it back */
    WCHAR a[MAX_PATH + 16];
    HANDLE up = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesUp"), go = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesGo");
    swprintf(a, MAX_PATH + 16, L"lock \"%ls\"", g_ini);
    HANDLE pr = spawn(a);
    CHECK(WaitForSingleObject(up, 30000) == WAIT_OBJECT_0, "the locking process");
    t = CreateThread(NULL, 0, ini_writer, (void *)L"cross", 0, NULL);
    CHECK(WaitForSingleObject(t, 150) == WAIT_TIMEOUT, "a lock of another process: no wait");
    SetEvent(go);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && g_ok && ini_is(L"cross"), "a lock of another process that ended");
    CloseHandle(t); WaitForSingleObject(pr, 10000); CloseHandle(pr);
    /* the wait ends with its thread and with its process: nothing is written and the file is free again */
    h = lock_range(g_ini, 0, 1);
    swprintf(a, MAX_PATH + 16, L"wait \"%ls\"", g_ini);
    pr = spawn(a);
    CHECK(WaitForSingleObject(up, 30000) == WAIT_OBJECT_0 && WaitForSingleObject(pr, 100) == WAIT_TIMEOUT, "the waiting process");
    CHECK(TerminateProcess(pr, 7) && WaitForSingleObject(pr, 5000) == WAIT_OBJECT_0, "TerminateProcess of a waiting writer");
    CloseHandle(pr); CloseHandle(h);
    CHECK(ini_is(L"cross") && WritePrivateProfileStringW(L"s", L"k", L"last", g_ini) && ini_is(L"last"), "the file after a writer ended while it waited");
    CloseHandle(up); CloseHandle(go);
    DeleteFileW(g_ini);
}

/* ---- installer databases ---- */
static UINT sql(MSIHANDLE db, const WCHAR *q)
{
    MSIHANDLE v = 0;
    UINT e = MsiDatabaseOpenViewW(db, q, &v);
    if (e) return e;
    e = MsiViewExecute(v, 0);
    MsiCloseHandle(v);
    return e;
}
static UINT table(MSIHANDLE db, const WCHAR *name)
{
    WCHAR q[200];
    swprintf(q, 200, L"CREATE TABLE `%ls` (`A` SHORT NOT NULL, `B` CHAR(72) PRIMARY KEY `A`)", name);
    return sql(db, q);
}
#define MODE(m) ((LPCWSTR)(ULONG_PTR)(m))
static void new_db(const WCHAR *f, const WCHAR *t)
{
    MSIHANDLE db = 0;
    DeleteFileW(f);
    CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_CREATE, &db) && !table(db, t) && !MsiDatabaseCommit(db), "new database");
    MsiCloseHandle(db);
}
static int has(const WCHAR *f, const WCHAR *t)   /* -1: cannot be opened */
{
    MSIHANDLE db = 0; WCHAR q[100];
    if (MsiOpenDatabaseW(f, MSIDBOPEN_READONLY, &db)) return -1;
    swprintf(q, 100, L"SELECT * FROM `%ls`", t);
    int r = !sql(db, q);
    MsiCloseHandle(db);
    return r;
}
static DWORD opens(const WCHAR *f, DWORD acc, DWORD share)
{
    SetLastError(0);
    HANDLE h = CreateFileW(f, acc, share, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    CloseHandle(h);
    return 0;
}
static const char *const mode[] = { "READONLY", "TRANSACT", "DIRECT", "CREATE", "CREATEDIRECT" };
static void what_others_can_do(const WCHAR *f, int i, const char *when, int copy_old)
{
    WCHAR g[MAX_PATH], m[MAX_PATH]; MSIHANDLE db2 = 0;
    in_dir(g, L"copy.msi"); in_dir(m, L"moved.msi");
    DWORD a = opens(f, GENERIC_READ, 7), b = opens(f, GENERIC_READ, 1), c = opens(f, GENERIC_READ, 0), d = opens(f, GENERIC_WRITE, 7), cp, mv, del;
    UINT o = MsiOpenDatabaseW(f, MSIDBOPEN_READONLY, &db2);
    if (!o) MsiCloseHandle(db2);
    DeleteFileW(g);
    SetLastError(0); cp = CopyFileW(f, g, FALSE) ? 0 : GetLastError();
    SetLastError(0); mv = MoveFileExW(f, m, MOVEFILE_REPLACE_EXISTING) ? 0 : GetLastError();
    if (!mv) MoveFileW(m, f);
    SetLastError(0); del = DeleteFileW(f) ? 0 : GetLastError();
    CHECK(a == 0 && b == (i ? 32u : 0u) && c == 32 && d == 32, "msi.open_%s.%s: CreateFileW %lu %lu %lu, to write %lu", mode[i], when,
          (unsigned long)a, (unsigned long)b, (unsigned long)c, (unsigned long)d);
    CHECK(o == (i ? 110u : 0u), "msi.open_%s.%s: MsiOpenDatabase_again %u", mode[i], when, o);
    int old = cp ? -2 : has(g, L"Old");
    CHECK(cp == 0 && old == copy_old && mv == 32 && del == 32, "msi.open_%s.%s: CopyFile %lu, copy_has_Old %d, MoveFile %lu, DeleteFile %lu", mode[i], when,
          (unsigned long)cp, old, (unsigned long)mv, (unsigned long)del);
    DeleteFileW(g);
}
static void test_msi_open(void)
{
    static const char *const when[] = { "just_opened", "after_a_table", "after_a_commit" };
    WCHAR f[MAX_PATH];
    in_dir(f, L"a.msi");
    for (int i = 0; i < 5; i++) for (int k = 0; k < (i ? 3 : 1); k++) {
        MSIHANDLE db = 0; DWORD n;
        new_db(f, L"Old");
        BYTE *old = slurp(f, &n);
        UINT r = MsiOpenDatabaseW(f, MODE(i), &db), e1 = k ? table(db, L"New") : 0, e2 = k > 1 ? MsiDatabaseCommit(db) : 0;
        CHECK(!r && !e1 && !e2, "msi.open_%s.%s: %u, table %u, commit %u", mode[i], when[k], r, e1, e2);
        what_others_can_do(f, i, when[k], i < 3 ? 1 : k == 2 ? 0 : i == 3 ? 1 : -1);
        CHECK(holds(f, old, n) == (i != 4 && k < 2), "msi.open_%s.%s: size_same_as_before", mode[i], when[k]);
        free(old);
        MsiCloseHandle(db);
        SetLastError(0);
        CHECK(DeleteFileW(f) || GetLastError() == ERROR_FILE_NOT_FOUND, "msi.open_%s.%s: the file is still held after the close", mode[i], when[k]);
    }
    for (int i = 1; i < 5; i++) for (int k = 0; k < 3; k++) {
        static const char *const w[] = { "nothing_done", "table", "table_and_commit" };
        MSIHANDLE db = 0; DWORD n;
        new_db(f, L"Old");
        BYTE *old = slurp(f, &n);
        CHECK(!MsiOpenDatabaseW(f, MODE(i), &db), "msi.existing_file.%s.%s", mode[i], w[k]);
        CHECK(size_of(f) == n, "msi.existing_file.%s.%s: size_while_open %lld, not %lu", mode[i], w[k], size_of(f), (unsigned long)n);
        UINT e1 = k ? table(db, L"New") : 0, e2 = k > 1 ? MsiDatabaseCommit(db) : 0;
        MsiCloseHandle(db);
        BOOL same = holds(f, old, n);
        int o = has(f, L"Old"), ne = has(f, L"New"), direct = i < 3;
        /* on purpose not as recorded, where the direct modes damage what has no commit (win26100 DIRECT.table: New is lost;
         * CREATEDIRECT.nothing_done and .table: a file that MsiOpenDatabase refuses): everything is kept */
        int keeps = i == 2 || i == 4;
        CHECK(!e1 && !e2 && same == (direct && k < (keeps ? 1 : 2)) && o == (direct ? 1 : k == 2 || keeps ? 0 : -1) && ne == (k == 2 || (k && keeps) ? 1 : direct || keeps ? 0 : -1),
              "msi.existing_file.%s.%s: table %u, commit %u, bytes_as_before %d, has_Old %d, has_New %d", mode[i], w[k], e1, e2, same, o, ne);
        free(old);
        DeleteFileW(f);
    }
}
static void test_msi_held(void)
{
    static const char *const w[] = { "held_share_all", "held_share_read", "held_share_0", "read_only_file", "held_since_before_the_open" };
    static const DWORD sh[] = { 7, 1, 0 };
    WCHAR f[MAX_PATH];
    in_dir(f, L"a.msi");
    for (int i = 1; i < 4; i++) for (int k = 0; k < 5; k++) {
        MSIHANDLE db = 0; HANDLE h = INVALID_HANDLE_VALUE; DWORD he = 0;
        if (i == 3 && (k == 1 || k == 2)) continue;
        new_db(f, L"Old");
        PSECURITY_DESCRIPTOR sd = NULL; BYTE s0[512], s1[512]; DWORD l0 = 0, l1 = 0;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)", 1, &sd, NULL) && SetFileSecurityW(f, DACL_SECURITY_INFORMATION, sd) &&
              GetFileSecurityW(f, DACL_SECURITY_INFORMATION, s0, sizeof s0, &l0), "a descriptor of its own");
        LocalFree(sd);
        if (k == 4) h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        UINT r = MsiOpenDatabaseW(f, MODE(i), &db), e1 = table(db, L"New");
        if (k < 3) { h = CreateFileW(f, GENERIC_READ, sh[k], NULL, OPEN_EXISTING, 0, NULL); he = h == INVALID_HANDLE_VALUE ? GetLastError() : 0; }
        if (k == 3) SetFileAttributesW(f, FILE_ATTRIBUTE_READONLY);
        UINT e2 = MsiDatabaseCommit(db);
        MsiCloseHandle(db);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        int o = has(f, L"Old"), n = has(f, L"New");
        CHECK(!r && !e1 && !e2 && he == (k == 1 || k == 2 ? 32u : 0u) && o == (i < 3) && n == 1,
              "msi.commit.%s.%s: %u, open %u, table %u, holder's_open %lu, has_Old %d, has_New %d", mode[i], w[k], e2, r, e1, (unsigned long)he, o, n);
        CHECK(GetFileAttributesW(f) == (k == 3 ? FILE_ATTRIBUTE_READONLY : FILE_ATTRIBUTE_ARCHIVE), "the attributes of the file after a commit: %#lx", (unsigned long)GetFileAttributesW(f));
        CHECK(GetFileSecurityW(f, DACL_SECURITY_INFORMATION, s1, sizeof s1, &l1) && l0 == l1 && !memcmp(s0, s1, l0), "the descriptor of the file after a commit");
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f);
    }
    for (int i = 0; i < 5; i++) for (int k = 0; k < 4; k++) {
        UINT want = k == 0 ? 0 : i == 0 ? (k == 2 ? 110 : 0) : i < 3 ? 110 : 1631;
        MSIHANDLE db = 0; HANDLE h = INVALID_HANDLE_VALUE; DWORD n;
        new_db(f, L"Old");
        BYTE *old = slurp(f, &n);
        if (k < 3) h = CreateFileW(f, GENERIC_READ, sh[k], NULL, OPEN_EXISTING, 0, NULL); else SetFileAttributesW(f, FILE_ATTRIBUTE_READONLY);
        UINT r = MsiOpenDatabaseW(f, MODE(i), &db);
        if (!r) MsiCloseHandle(db);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        CHECK(r == want, "msi.MsiOpenDatabaseW.%s.%s: %u", mode[i], w[k], r);
        CHECK(!r || holds(f, old, n), "msi.MsiOpenDatabaseW.%s.%s: the file changed", mode[i], w[k]);
        free(old);
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f);
    }
    /* the same between two processes */
    HANDLE up = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesUp"), go = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesGo");
    for (int i = 0; i < 2; i++) {
        WCHAR a[MAX_PATH + 16];
        new_db(f, L"Old");
        swprintf(a, MAX_PATH + 16, L"db \"%ls\" %d", f, i);
        HANDLE pr = spawn(a);
        CHECK(WaitForSingleObject(up, 30000) == WAIT_OBJECT_0, "the other process");
        what_others_can_do(f, i, "just_opened", 1);
        SetEvent(go);
        CHECK(WaitForSingleObject(pr, 30000) == WAIT_OBJECT_0, "the other process ends");
        CloseHandle(pr);
        CHECK(DeleteFileW(f), "the database of a process that ended without closing it");
    }
    CloseHandle(up); CloseHandle(go);
}
/* what is left open after MsiCloseHandle of the database holds its file, or not (win26100 sweep175 q1440.left.*) */
static void test_msi_left(void)
{
    static const char *const w[] = { "nothing", "view", "view_not_executed", "view_half_fetched", "record", "summary_reading", "summary_changing", "summary_of_the_file_itself", "database_still_open" };
    WCHAR f[MAX_PATH];
    in_dir(f, L"l.msi");
    for (int m = 0; m < 3; m++) for (int k = 0; k < 9; k++) {
        MSIHANDLE db = 0, x = 0, r = 0, q = 0;
        new_db(f, L"Old");
        CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_TRANSACT, &db) && !sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (1, 'one')") && !sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (2, 'two')") &&
              !MsiDatabaseCommit(db) && !MsiCloseHandle(db) && !MsiOpenDatabaseW(f, MODE(m), &db), "%s", mode[m]);
        UINT e = 0;
        if (k >= 1 && k <= 4) { e = MsiDatabaseOpenViewW(db, L"SELECT * FROM `Old`", &x); if (k != 2) MsiViewExecute(x, 0); if (k >= 3) MsiViewFetch(x, &r); if (k == 4) { MsiCloseHandle(x); x = r; r = 0; } }
        if (k == 5) e = MsiGetSummaryInformationW(db, NULL, 0, &x);
        if (k == 6) { e = MsiGetSummaryInformationW(db, NULL, 3, &x); if (!e) MsiSummaryInfoSetPropertyW(x, 4, VT_LPSTR, 0, NULL, L"me"); }
        if (k == 7) { MsiCloseHandle(db); db = 0; e = MsiGetSummaryInformationW(0, f, m ? 3 : 0, &x); }
        UINT c = db && k != 8 ? MsiCloseHandle(db) : 0;
        int held = (k >= 1 && k <= 3) || k == 8 || (m && k >= 6);
        DWORD a[] = { opens(f, GENERIC_READ, 1), opens(f, GENERIC_READ, 7), opens(f, GENERIC_READ, 0), opens(f, GENERIC_WRITE, 7) };
        CHECK(!e && !c && a[0] == (held && m ? 32u : 0u) && a[1] == 0 && a[2] == (held ? 32u : 0u) && a[3] == (held ? 32u : 0u),
              "left.%s.%s: %u, close %u, read/1 %lu, read/7 %lu, read/0 %lu, write/7 %lu", mode[m], w[k], e, c, (unsigned long)a[0], (unsigned long)a[1], (unsigned long)a[2], (unsigned long)a[3]);
        if (k == 1 || k == 3) { CHECK(!MsiViewFetch(x, &q), "left.%s.%s: MsiViewFetch", mode[m], w[k]); MsiCloseHandle(q); }
        if (!m && k == 6) CHECK(MsiSummaryInfoPersist(x), "MsiSummaryInfoPersist to a database that is open to read");
        SetLastError(0);
        BOOL gone = DeleteFileW(f);
        CHECK(gone == !held && (gone || GetLastError() == 32), "left.%s.%s: DeleteFileW %d, %lu", mode[m], w[k], gone, (unsigned long)GetLastError());
        if (x) MsiCloseHandle(x);
        if (r) MsiCloseHandle(r);
        if (k == 8) MsiCloseHandle(db);
        CHECK(gone || DeleteFileW(f), "left.%s.%s: DeleteFileW after the last handle: %lu", mode[m], w[k], (unsigned long)GetLastError());
    }
}
/* DIRECT without a commit: a row that is added, changed or deleted stays (win26100 sweep63 fuzz.msi_db.073-075, 096).
 * A package's own database takes nothing. A summary handle that only reads holds no file */
static int count(const WCHAR *f, const WCHAR *q)
{
    MSIHANDLE db = 0, v = 0, r = 0; int n = 0;
    CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_READONLY, &db) && !MsiDatabaseOpenViewW(db, q, &v) && !MsiViewExecute(v, 0), "%ls", q);
    for (; !MsiViewFetch(v, &r); n++) MsiCloseHandle(r);
    MsiCloseHandle(v); MsiCloseHandle(db);
    return n;
}
static void test_msi_direct(void)
{
    static const struct { const WCHAR *q, *then; int n; } c[] = {
        { L"INSERT INTO `Old` (`A`, `B`) VALUES (5, 'five')", L"SELECT * FROM `Old` WHERE `A` = 5", 1 },
        { L"INSERT INTO `Old` (`A`, `B`) VALUES (4, 'four')", L"SELECT * FROM `Old`", 2 },
        { L"DELETE FROM `Old` WHERE `A` = 4", L"SELECT * FROM `Old`", 1 },
        { L"UPDATE `Old` SET `B` = 'six' WHERE `A` = 5", L"SELECT * FROM `Old` WHERE `B` = 'six'", 1 },
    };
    WCHAR f[MAX_PATH], s[64]; MSIHANDLE db = 0, si = 0; DWORD n = 64; UINT t = 0; INT i; FILETIME ft;
    in_dir(f, L"a.msi");
    new_db(f, L"Old");
    for (int k = 0; k < (int)(sizeof c / sizeof *c); k++) for (int m = 1; m < 3; m++) {   /* first in TRANSACT: nothing stays */
        int before = count(f, c[k].then);
        CHECK(!MsiOpenDatabaseW(f, MODE(m), &db) && !sql(db, c[k].q) && !MsiCloseHandle(db), "%s: %ls", mode[m], c[k].q);
        int after = count(f, c[k].then);
        CHECK(after == (m == 2 ? c[k].n : before), "%s without a commit: %ls: %d rows", mode[m], c[k].q, after);
    }
    /* a file with two names keeps both, and what is not read yet is still there after a commit */
    WCHAR g[MAX_PATH];
    CHECK(CreateHardLinkW(in_dir(g, L"b.msi"), f, NULL) && !MsiOpenDatabaseW(f, MSIDBOPEN_TRANSACT, &db) && !table(db, L"New") && !MsiDatabaseCommit(db) &&
          !sql(db, L"INSERT INTO `New` (`A`, `B`) VALUES (1, 'one')") && !MsiDatabaseCommit(db) && !MsiCloseHandle(db), "commits to a file with two names");
    CHECK(count(g, L"SELECT * FROM `New`") == 1 && count(g, L"SELECT * FROM `Old` WHERE `B` = 'six'") == 1 && DeleteFileW(g), "the other name after commits");
    CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_TRANSACT, &db) && !MsiGetSummaryInformationW(db, NULL, 1, &si) && !MsiSummaryInfoSetPropertyW(si, 2, VT_LPSTR, 0, NULL, L"title") &&
          !MsiSummaryInfoPersist(si) && !MsiDatabaseCommit(db), "a title");
    MsiCloseHandle(si); MsiCloseHandle(db);
    CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_READONLY, &db) && !MsiGetSummaryInformationW(db, NULL, 0, &si), "a summary to read");
    MsiCloseHandle(db);
    CHECK(opens(f, GENERIC_WRITE, 0) == 0 && DeleteFileW(f), "the summary holds the file of a closed database");
    CHECK(!MsiSummaryInfoGetPropertyW(si, 2, &t, &i, &ft, s, &n) && t == VT_LPSTR && !wcscmp(s, L"title"), "the summary after that: \"%ls\"", s);
    MsiCloseHandle(si);
}
/* a program killed (SIGKILL) while it commits: one whole generation is there, the last one or the one before. k0.msi: a row
 * whose text and stream have one letter; k1.msi: a summary with a long text of one letter */
#define LETTERS (16 << 20)
static int child_commits(const WCHAR *dir, int what)
{
    WCHAR f[MAX_PATH], big[2][MAX_PATH]; MSIHANDLE db = 0, v = 0, r = MsiCreateRecord(2), si = 0; char *b = malloc(LETTERS + 1); BOOL new;
    HANDLE up = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesUp"); ULONGLONG t0 = GetTickCount64();
    wcscpy(g_dir, dir);
    in_dir(big[0], L"a.bin"); in_dir(big[1], L"b.bin");
    new = !there(in_dir(f, what ? L"k1.msi" : L"k0.msi"));
    if (new) {
        CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_CREATE, &db) && !sql(db, L"CREATE TABLE `G` (`K` SHORT NOT NULL, `N` CHAR(8), `D` OBJECT PRIMARY KEY `K`)") && !MsiDatabaseCommit(db), "new database");
        MsiCloseHandle(db);
    }
    if (!what) {
        for (int k = 0; k < 2; k++) { memset(b, 'a' + k, LETTERS); CHECK(put(big[k], b, LETTERS), "stream"); }
        CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_TRANSACT, &db) && (!new || !sql(db, L"INSERT INTO `G` (`K`, `N`) VALUES (1, '')")) &&
              !MsiDatabaseOpenViewW(db, L"UPDATE `G` SET `N` = ?, `D` = ? WHERE `K` = 1", &v), "database");
    }
    for (int k = 0; !g_fail && GetTickCount64() - t0 < 10000; k++) {
        if (what) {
            memset(b, 'a' + k % 2, LETTERS); b[LETTERS] = 0;
            CHECK(!MsiGetSummaryInformationW(0, f, 1, &si) && !MsiSummaryInfoSetPropertyA(si, 6, VT_LPSTR, 0, NULL, b) && !MsiSummaryInfoPersist(si), "MsiSummaryInfoPersist %d", k);
            MsiCloseHandle(si); si = 0;
        } else CHECK(!MsiRecordSetStringA(r, 1, k % 2 ? "b" : "a") && !MsiRecordSetStreamW(r, 2, big[k % 2]) && !MsiViewExecute(v, r) && !MsiViewClose(v) && !MsiDatabaseCommit(db), "commit %d", k);
        if (k == 1) SetEvent(up);
    }
    return 1;
}
static void test_msi_killed(void)
{
    WCHAR f[MAX_PATH], a[MAX_PATH + 16]; char t[8], *b = malloc(LETTERS + 1); DWORD n, got; UINT type; INT i; FILETIME ft;
    HANDLE up = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesUp");
    for (int k = 0; k < 6; k++) {
        MSIHANDLE db = 0, v = 0, r = 0, si = 0; OVERLAPPED o[2] = { 0 }; char c[2] = "";
        swprintf(a, MAX_PATH + 16, L"commit \"%ls\" %d", g_dir, k % 2);
        HANDLE pr = spawn(a);
        CHECK(WaitForSingleObject(up, 30000) == WAIT_OBJECT_0, "the committing process");
        HANDLE h = CreateFileW(in_dir(f, k % 2 ? L"k1.msi" : L"k0.msi"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "the file during commits");
        /* killed as soon as the file holds two letters, or at some moment */
        o[0].Offset = LETTERS / 8; o[1].Offset = LETTERS / 8 * 7;
        ULONGLONG end = GetTickCount64() + 60 + 7 * k;
        do for (int j = 0; j < 2; j++) ReadFile(h, &c[j], 1, &n, &o[j]); while (c[0] == c[1] && GetTickCount64() < end);
        CHECK(TerminateProcess(pr, 9) && WaitForSingleObject(pr, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pr, &n) && n == 9, "killed: %lu", (unsigned long)n);
        CloseHandle(pr); CloseHandle(h);
        memset(b, 0, LETTERS + 1); memset(t, 0, sizeof t);
        n = sizeof t; got = LETTERS + 1; type = 0;
        if (k % 2) {
            CHECK(has(f, L"G") == 1 && !MsiGetSummaryInformationW(0, f, 0, &si) && !MsiSummaryInfoGetPropertyA(si, 6, &type, &i, &ft, b, &got) && type == VT_LPSTR, "the summary after a kill");
            MsiCloseHandle(si);
        } else {
            CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_READONLY, &db) && !MsiDatabaseOpenViewW(db, L"SELECT `N`, `D` FROM `G`", &v) && !MsiViewExecute(v, 0) && !MsiViewFetch(v, &r) &&
                  !MsiRecordGetStringA(r, 1, t, &n) && !MsiRecordReadStream(r, 2, b, &got) && t[0] == b[0], "the database after a kill: '%s'", t);
            MsiCloseHandle(r); MsiCloseHandle(v); MsiCloseHandle(db);
        }
        CHECK(got == LETTERS && !memcmp(b, b + 1, LETTERS - 1), "%s after a kill: %lu bytes, '%c' to '%c'", k % 2 ? "the summary" : "the database", (unsigned long)got, b[0], b[LETTERS - 1]);
    }
    free(b); CloseHandle(up);
    /* a killed program leaves its unfinished new file */
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(in_dir(a, L"*"), &fd);
    do if (wcsstr(fd.cFileName, L".tt-tmp.")) DeleteFileW(in_dir(f, fd.cFileName)); while (FindNextFileW(h, &fd));
    FindClose(h);
    DeleteFileW(in_dir(f, L"k0.msi")); DeleteFileW(in_dir(f, L"k1.msi")); DeleteFileW(in_dir(f, L"a.bin")); DeleteFileW(in_dir(f, L"b.bin"));
}
/* the number in a database, -1 if there is none */
static int number(MSIHANDLE db)
{
    MSIHANDLE v = 0, r = 0; int n = -1;
    if (!MsiDatabaseOpenViewW(db, L"SELECT `N` FROM `T` WHERE `K` = 1", &v) && !MsiViewExecute(v, 0) && !MsiViewFetch(v, &r)) n = MsiRecordGetInteger(r, 1);
    MsiCloseHandle(r); MsiCloseHandle(v);
    return n;
}
static int child_count(const WCHAR *f, int n)
{
    ULONGLONG end = GetTickCount64() + 60000;
    while (n && GetTickCount64() < end) {
        MSIHANDLE db = 0; WCHAR q[80];
        UINT e = MsiOpenDatabaseW(f, MSIDBOPEN_TRANSACT, &db);
        if (e == ERROR_OPEN_FAILED) { Sleep(0); continue; }   /* another one has it */
        swprintf(q, 80, L"UPDATE `T` SET `N` = %d WHERE `K` = 1", number(db) + 1);
        if (e || (e = sql(db, q)) || (e = MsiDatabaseCommit(db))) { printf("count: %u\n", e); return 1; }
        MsiCloseHandle(db);
        n--;
    }
    return n != 0;
}
/* three processes open, change and commit one database: no commit that succeeded is lost (1: a file with two names) */
static void test_msi_counted(int which)
{
    enum { N = 200 };
    WCHAR f[MAX_PATH], g[MAX_PATH], a[MAX_PATH + 16];
    in_dir(f, L"n.msi"); in_dir(g, L"n2.msi");
    swprintf(a, MAX_PATH + 16, L"count \"%ls\" %d", f, N);
    for (int two = (which < 0 ? 0 : which); two < (which < 0 ? 2 : which + 1); two++) {
        MSIHANDLE db = 0; HANDLE p[3]; DWORD e; int n;
        CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_CREATE, &db) && !sql(db, L"CREATE TABLE `T` (`K` SHORT NOT NULL, `N` LONG PRIMARY KEY `K`)") &&
              !sql(db, L"INSERT INTO `T` (`K`, `N`) VALUES (1, 0)") && !MsiDatabaseCommit(db), "a database with a number");
        MsiCloseHandle(db);
        if (two) CHECK(CreateHardLinkW(g, f, NULL), "a second name");
        for (int i = 0; i < 3; i++) p[i] = spawn(a);
        for (int i = 0; i < 3; i++) {
            CHECK(WaitForSingleObject(p[i], 90000) == WAIT_OBJECT_0 && GetExitCodeProcess(p[i], &e) && !e, "a counting process: %lu", (unsigned long)e);
            CloseHandle(p[i]);
        }
        CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_READONLY, &db), "the database after all");
        n = number(db);
        MsiCloseHandle(db);
        CHECK(n == 3 * N, "%s: %d of %d commits are in the file", two ? "two names" : "one name", n, 3 * N);
        DeleteFileW(f); if (two) DeleteFileW(g);
    }
}
/* a file that another process makes: 1, or 0 if it cannot */
static BOOL other_puts(const WCHAR *f, const WCHAR *text)
{
    WCHAR a[MAX_PATH + 40]; DWORD e = 9;
    swprintf(a, MAX_PATH + 40, L"put \"%ls\" %ls", f, text);
    HANDLE p = spawn(a);
    CHECK(WaitForSingleObject(p, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(p, &e) && e < 2, "the other process: %lu", (unsigned long)e);
    CloseHandle(p);
    return !e;
}
/* a commit that fails says so and loses nothing: something else has the place of the new file meanwhile */
static void test_ktm(void)
{
    HANDLE (WINAPI *create)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR) = proc("ktmw32", "CreateTransaction");
    BOOL (WINAPI *commit)(HANDLE) = proc("ktmw32", "CommitTransaction"), (WINAPI *rollback)(HANDLE) = proc("ktmw32", "RollbackTransaction");
    LONG (WINAPI *nt_commit)(HANDLE, BOOLEAN) = proc("ntdll", "NtCommitTransaction"), (WINAPI *en_commit)(HANDLE, LARGE_INTEGER *) = proc("ntdll", "NtCommitEnlistment");
    LONG (WINAPI *new_tm)(HANDLE *, DWORD, void *, void *, ULONG, ULONG) = proc("ntdll", "NtCreateTransactionManager");
    LONG (WINAPI *new_rm)(HANDLE *, DWORD, HANDLE, void *, void *, ULONG, void *) = proc("ntdll", "NtCreateResourceManager");
    LONG (WINAPI *enlist)(HANDLE *, DWORD, HANDLE, HANDLE, void *, ULONG, ULONG, void *) = proc("ntdll", "NtCreateEnlistment");
    HANDLE (WINAPI *open)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, void *, void *) = proc("kernel32", "CreateFileTransactedW");
    BOOL (WINAPI *del)(LPCWSTR, HANDLE) = proc("kernel32", "DeleteFileTransactedW");
    BOOL (WINAPI *move)(LPCWSTR, LPCWSTR, void *, void *, DWORD, HANDLE) = proc("kernel32", "MoveFileTransactedW");
    WCHAR f[MAX_PATH], g[MAX_PATH]; DWORD w;
    in_dir(f, L"tx.dat"); in_dir(g, L"gone.dat");
    HANDLE tm = NULL, rm = NULL, en = NULL;
    CHECK(new_tm(&tm, 0x1F003F, NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0) >= 0 && new_rm(&rm, 0x1F007F, tm, NULL, NULL, 1 /* RESOURCE_MANAGER_VOLATILE */, NULL) >= 0, "managers");
    for (int i = 0; i < 4; i++) {   /* committed at the second attempt, by the other functions too (3: by its superior enlistment); or rolled back (2) */
        put(g, "g", 1);
        HANDLE t = create(NULL, NULL, 0, 0, 0, 0, NULL), h = open(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL, t, NULL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "staged", 6, &w, NULL) && CloseHandle(h) && del(g, t), "a new file and a deletion in a transaction");
        CHECK(CreateDirectoryW(f, NULL), "a folder in its place");
        SetLastError(0);
        if (i == 3) CHECK(enlist(&en, 0x1F001F, rm, t, NULL, 1 /* ENLISTMENT_SUPERIOR */, 0xFF, NULL) >= 0, "enlistment");
        BOOL ok = i == 3 ? en_commit(en, NULL) >= 0 : i == 1 ? nt_commit(t, TRUE) >= 0 : commit(t);
        CHECK(!ok && (i & 1 || GetLastError() == ERROR_ACCESS_DENIED), "a commit that cannot place its file: %d", ok);
        CHECK(there(g), "the deletion of a failed commit");
        CHECK(RemoveDirectoryW(f), "the folder goes");
        if (i == 2) CHECK(rollback(t) && !there(f) && there(g), "RollbackTransaction after a failed commit");
        else CHECK((i == 3 ? en_commit(en, NULL) >= 0 : i ? nt_commit(t, TRUE) >= 0 : commit(t)) && holds(f, "staged", 6) && !there(g), "the second commit: the file %d", there(f));
        CloseHandle(t);
        DeleteFileW(f); DeleteFileW(g);
    }
    CloseHandle(en); CloseHandle(rm); CloseHandle(tm);
    /* another program takes the new name before the commit. Windows lets this process not do it (test_hunt6_sibs_batch3_1438);
     * whether it lets the other one and what the commit says then is question 215, so: no success where the other one could */
    for (int i = 0; i < 3; i++) {   /* a moved file; a new one; a moved one, and the transaction is given up */
        HANDLE t = create(NULL, NULL, 0, 0, 0, 0, NULL), h;
        if (i == 1) CHECK((h = open(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && WriteFile(h, "the only copy", 13, &w, NULL) && CloseHandle(h), "a new file");
        else CHECK(put(g, "the only copy", 13) && move(g, f, NULL, NULL, 0, t), "a moved file");
        BOOL took = other_puts(f, L"other"), ok = commit(t);
        CHECK(ok == !took && holds(f, took ? "other" : "the only copy", took ? 5 : 13), "%d: another program could take the name: %d, commit: %d", i, took, ok);
        if (took) {
            CHECK(i == 1 || holds(g, "the only copy", 13), "%d: the file after the failed commit", i);
            CHECK(DeleteFileW(f), "the other file goes");
            if (i == 2) CHECK(rollback(t) && holds(g, "the only copy", 13) && !there(f), "RollbackTransaction");
            else CHECK(commit(t) && holds(f, "the only copy", 13) && !there(g), "%d: the second commit", i);
        }
        CloseHandle(t);
        DeleteFileW(f); DeleteFileW(g);
    }
    /* eight files get a new content, one is deleted, one is new; one of them cannot be placed */
    for (int i = 0; i < 6; i++) {
        WCHAR n[10][MAX_PATH], x[8]; int old = 0, gone, made, left;
        HANDLE t = create(NULL, NULL, 0, 0, 0, 0, NULL), h;
        for (int k = 0; k < 10; k++) {
            swprintf(x, 8, L"r%d.dat", k);
            in_dir(n[k], x);
            if (k < 9) put(n[k], "old", 3);
            if (k == 8) CHECK(del(n[k], t), "a deletion");
            else CHECK((h = open(n[k], GENERIC_WRITE, 0, NULL, k == 9 ? CREATE_NEW : CREATE_ALWAYS, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && WriteFile(h, "NEW", 3, &w, NULL) && CloseHandle(h), "file %d", k);
        }
        CHECK(DeleteFileW(n[i]) && CreateDirectoryW(n[i], NULL), "a folder in the place of one");
        CHECK(!commit(t), "the commit cannot place it");
        for (int again = 0; again < 2; again++) {   /* after the commit, and after RollbackTransaction */
            for (int k = old = 0; k < 8; k++) old += k != i && holds(n[k], "old", 3);
            gone = holds(n[8], "old", 3); made = there(n[9]);
            CHECK(old == 7 && gone && !made, "%s: %d of 7 files are the old ones, the deleted one %d, the new one %d", again ? "RollbackTransaction" : "the failed commit", old, gone, made);
            if (i == 5) break;   /* once: the second commit does all of it */
            if (!again) CHECK(rollback(t), "RollbackTransaction");
        }
        CHECK(RemoveDirectoryW(n[i]), "the folder goes");
        if (i == 5) {
            CHECK(commit(t), "the second commit");
            for (int k = old = 0; k < 10; k++) old += holds(n[k], "NEW", 3);
            CHECK(old == 9 && !there(n[8]), "the second commit: %d of 9 files", old);
        }
        CloseHandle(t);
        for (int k = 0; k < 10; k++) DeleteFileW(n[k]);
        left = names(in_dir(n[0], L".tt_ktm*"));
        CHECK(!left, "%d files left in the folder", left);
    }
}
/* the staged files of a transaction. held_sync.so prints when one is synced and when one gets a name (run_tests.sh looks at the
 * order in the folder "order"), and in the folder "nosync" the disk fails */
static void test_stages(void)
{
    HANDLE (WINAPI *create)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR) = proc("ktmw32", "CreateTransaction");
    BOOL (WINAPI *commit)(HANDLE) = proc("ktmw32", "CommitTransaction"), (WINAPI *rollback)(HANDLE) = proc("ktmw32", "RollbackTransaction");
    HANDLE (WINAPI *open)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, void *, void *) = proc("kernel32", "CreateFileTransactedW");
    BOOL (WINAPI *move)(LPCWSTR, LPCWSTR, void *, void *, DWORD, HANDLE) = proc("kernel32", "MoveFileTransactedW");
    WCHAR top[MAX_PATH], f[4][MAX_PATH], x[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h, t; DWORD w; int n;
    wcscpy(top, g_dir);
    for (int bad = 0; bad < 2; bad++) {
        swprintf(g_dir, MAX_PATH, L"%ls\\%ls", top, bad ? L"nosync" : L"order");
        CHECK(CreateDirectoryW(g_dir, NULL), "folder");
        t = create(NULL, NULL, 0, 0, 0, 0, NULL);
        for (int k = 0; k < 3; k++) {
            swprintf(x, MAX_PATH, L"s%d.dat", k);
            CHECK(put(in_dir(f[k], x), "old", 3), "old file");
            CHECK((h = open(f[k], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && WriteFile(h, "NEW", 3, &w, NULL) && CloseHandle(h), "staged file");
        }
        BOOL ok = commit(t);
        for (int k = n = 0; k < 3; k++) n += holds(f[k], bad ? "old" : "NEW", 3);
        CHECK(ok == !bad && n == 3, "commit%s: %d, %d of 3 files as they should be", bad ? " on a disk that fails" : "", ok, n);
        CloseHandle(t);
        for (int k = 0; k < 3; k++) DeleteFileW(f[k]);
        CHECK(RemoveDirectoryW(g_dir), "the folder is empty");
    }
    /* a folder that cannot be synced, after the names have changed: what they replaced is kept beside them */
    swprintf(g_dir, MAX_PATH, L"%ls\\badfolder", top);
    in_dir(f[0], L"a.dat");
    t = create(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(CreateDirectoryW(g_dir, NULL) && put(f[0], "old", 3), "old file");
    CHECK((h = open(f[0], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && WriteFile(h, "NEW", 3, &w, NULL) && CloseHandle(h), "staged file");
    CHECK(commit(t) && holds(f[0], "NEW", 3), "the commit");
    h = FindFirstFileW(in_dir(x, L".tt_ktm*"), &fd);
    CHECK(h != INVALID_HANDLE_VALUE && FindClose(h) && holds(in_dir(x, fd.cFileName), "old", 3) && DeleteFileW(x), "the old content is kept");
    CloseHandle(t); DeleteFileW(f[0]);
    /* the same for what a file moved there leaves in a folder that can be synced: the only copy that is surely on the disk */
    swprintf(f[1], MAX_PATH, L"%ls\\src", top);
    swprintf(f[2], MAX_PATH, L"%ls\\a.dat", f[1]);
    t = create(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(CreateDirectoryW(f[1], NULL) && put(f[2], "the only copy", 13) && move(f[2], f[0], NULL, NULL, 0, t), "a moved file");
    CHECK(commit(t) && holds(f[0], "the only copy", 13) && !there(f[2]), "the commit of the move");
    swprintf(x, MAX_PATH, L"%ls\\.tt_ktm*", f[1]);
    h = FindFirstFileW(x, &fd);
    CHECK(h != INVALID_HANDLE_VALUE && FindClose(h), "the source is kept");
    swprintf(x, MAX_PATH, L"%ls\\%ls", f[1], fd.cFileName);
    CHECK(holds(x, "the only copy", 13) && DeleteFileW(x), "the content of the source is kept");
    CloseHandle(t); DeleteFileW(f[0]);
    CHECK(RemoveDirectoryW(f[1]), "the folder of the source is empty");
    CHECK(RemoveDirectoryW(g_dir), "the folder is empty");
    /* a program that does not ask Titania takes the new name while the commit runs (held_sync.so, once for a file "arm"), as in test_ktm */
    swprintf(g_dir, MAX_PATH, L"%ls\\taken", top);
    CHECK(CreateDirectoryW(g_dir, NULL), "folder");
    in_dir(f[0], L"tx.dat"); in_dir(f[1], L"gone.dat"); in_dir(f[2], L"arm");
    for (int i = 0; i < 4; i++) {   /* a moved file; a new one; a moved one, and the transaction is given up (3: with the other file there) */
        t = create(NULL, NULL, 0, 0, 0, 0, NULL);
        if (i == 1) CHECK((h = open(f[0], GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && WriteFile(h, "the only copy", 13, &w, NULL) && CloseHandle(h), "a new file");
        else CHECK(put(f[1], "the only copy", 13) && move(f[1], f[0], NULL, NULL, 0, t), "a moved file");
        CHECK(put(f[2], "", 0), "the name will be taken");
        CHECK(!commit(t) && !there(f[2]) && holds(f[0], "other", 5), "%d: the commit whose name was taken: %d", i, there(f[2]));
        CHECK(i == 1 || holds(f[1], "the only copy", 13), "%d: the file after the failed commit", i);
        if (i < 3) CHECK(DeleteFileW(f[0]), "%d: the other file goes: %lu", i, (unsigned long)GetLastError());
        if (i == 2) CHECK(rollback(t) && holds(f[1], "the only copy", 13) && !there(f[0]), "RollbackTransaction");
        else if (i == 3) CHECK(rollback(t) && holds(f[1], "the only copy", 13) && holds(f[0], "other", 5), "RollbackTransaction, the other file is there");
        else CHECK(commit(t) && holds(f[0], "the only copy", 13) && !there(f[1]), "%d: the second commit", i);
        CloseHandle(t);
        DeleteFileW(f[0]); DeleteFileW(f[1]);
    }
    CHECK(RemoveDirectoryW(g_dir), "the folder is empty");
    wcscpy(g_dir, top);
    /* something else deleted the staged copy of a moved file */
    in_dir(f[0], L"a.dat"); in_dir(f[1], L"b.dat");
    t = create(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(put(f[0], "the only copy", 13) && move(f[0], f[1], NULL, NULL, 0, t), "a moved file");
    n = 0;
    h = FindFirstFileW(in_dir(x, L".tt_ktm*"), &fd);
    if (h != INVALID_HANDLE_VALUE) { do n += DeleteFileW(in_dir(x, fd.cFileName)); while (FindNextFileW(h, &fd)); FindClose(h); }
    CHECK(n == 1, "%d staged files deleted", n);
    CHECK(!commit(t) && holds(f[0], "the only copy", 13) && !there(f[1]), "a commit without the staged file: the source is there: %d", there(f[0]));
    CHECK(rollback(t) && holds(f[0], "the only copy", 13), "RollbackTransaction");
    CloseHandle(t); DeleteFileW(f[0]);
    /* the program itself did (0: with the first open, 1: with the second one): the others are committed */
    for (int i = 0; i < 2; i++) {
        t = create(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK((h = open(f[0], GENERIC_WRITE | DELETE, 0, NULL, CREATE_NEW, i ? 0 : FILE_FLAG_DELETE_ON_CLOSE, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "a file");
        if (i) CHECK((h = open(f[0], GENERIC_WRITE | DELETE, 0, NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "opened again");
        CHECK((h = open(f[1], GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && WriteFile(h, "NEW", 3, &w, NULL) && CloseHandle(h), "another file");
        CHECK(commit(t) && !there(f[0]) && holds(f[1], "NEW", 3), "a file deleted on close, %d: there %d, the other one %d", i, there(f[0]), there(f[1]));
        CloseHandle(t); DeleteFileW(f[0]); DeleteFileW(f[1]);
    }
    /* or through a handle, or it gave the file another name with one */
    static const char *const ways[] = { "FileDispositionInfo", "FileDispositionInfoEx 1", "FileDispositionInfoEx 3", "FileDispositionInfoEx 9",
                                        "NtSetInformationFile", "ReOpenFile", "OpenFileById", "FileRenameInfo",
                                        "FileDispositionInfoEx 9, then FALSE", "NtOpenFile of the handle", "NtDeleteFile of the handle",
                                        "ReOpenFile, then FileDispositionInfoEx 8 on the first handle",
                                        "NtDeleteFile of the handle, then FileDispositionInfoEx 8", "FileRenameInfo, then FileDispositionInfoEx 8 on another handle" };
    static const DWORD ex[] = { 0, 1 /* DELETE */, 3 /* and POSIX_SEMANTICS */, 9 /* and ON_CLOSE */ };
    LONG (WINAPI *nt_set)(HANDLE, void *, void *, ULONG, int) = proc("ntdll", "NtSetInformationFile");
    LONG (WINAPI *nt_open)(HANDLE *, DWORD, void *, void *, ULONG, ULONG) = proc("ntdll", "NtOpenFile"), (WINAPI *nt_delete)(void *) = proc("ntdll", "NtDeleteFile");
    BOOLEAN yes = TRUE, no = FALSE;
    DWORD keep = 8 /* ON_CLOSE without DELETE */;   /* rows 3, 8, 11-13: Ex 8/9 on a handle without DELETE_ON_CLOSE is not recorded, question 231 */
    in_dir(f[2], L"c.dat");
    for (int i = 0; i < (int)ARRAYSIZE(ways); i++) {
        BOOL ok = FALSE; HANDLE k = INVALID_HANDLE_VALUE; void *io[2]; BY_HANDLE_FILE_INFORMATION bi; FILE_ID_DESCRIPTOR id = { sizeof id };
        union { FILE_RENAME_INFO r; BYTE room[sizeof(FILE_RENAME_INFO) + sizeof f[2]]; } to = { 0 };
        t = create(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK((h = open(f[0], GENERIC_WRITE | DELETE, 7, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE, "a file");
        struct { USHORT len, max; const WCHAR *buf; } none = { 0, 0, L"" };
        struct { ULONG len; HANDLE root; void *name; ULONG attrs; void *sd, *qos; } self = { sizeof self, h, &none, 0, NULL, NULL };   /* the file of the handle */
        if (!i) ok = SetFileInformationByHandle(h, FileDispositionInfo, &yes, sizeof yes);
        else if (i == 8) ok = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21, (void *)&ex[3], sizeof ex[3]) && SetFileInformationByHandle(h, FileDispositionInfo, &no, sizeof no);
        else if (i == 9) ok = !nt_open(&k, DELETE, &self, io, 7, 0x1000 /* FILE_DELETE_ON_CLOSE */) && CloseHandle(k);
        else if (i == 10) ok = !nt_delete(&self);
        else if (i == 11) {
            k = ReOpenFile(h, DELETE, 7, FILE_FLAG_DELETE_ON_CLOSE);
            ok = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21, &keep, sizeof keep);
            ok = ok && k != INVALID_HANDLE_VALUE && CloseHandle(k);
        }
        else if (i == 12) ok = !nt_delete(&self) && SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21, &keep, sizeof keep);
        else if (i == 13) {
            to.r.FileNameLength = (DWORD)(wcslen(f[2]) * sizeof(WCHAR)); wcscpy(to.r.FileName, f[2]);
            ok = (k = ReOpenFile(h, DELETE, 7, 0)) != INVALID_HANDLE_VALUE && SetFileInformationByHandle(h, FileRenameInfo, &to, sizeof to)
                 && SetFileInformationByHandle(k, (FILE_INFO_BY_HANDLE_CLASS)21, &keep, sizeof keep) && CloseHandle(k);
        }
        else if (i == 2) ok = !SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21, (void *)&ex[i], sizeof ex[i]) && GetLastError() == 6800;   /* sweep309 q1440.stage.*.handle_Ex_POSIX.* */
        else if (i < 4) ok = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21 /* FileDispositionInfoEx */, (void *)&ex[i], sizeof ex[i]);
        else if (i == 4) ok = !nt_set(h, io, &yes, sizeof yes, 13 /* FileDispositionInformation */);
        else if (i == 5) ok = (k = ReOpenFile(h, DELETE, 7, FILE_FLAG_DELETE_ON_CLOSE)) != INVALID_HANDLE_VALUE && CloseHandle(k);
        else if (i == 6) {
            ok = GetFileInformationByHandle(h, &bi);
            id.FileId.QuadPart = (LONGLONG)((ULONGLONG)bi.nFileIndexHigh << 32 | bi.nFileIndexLow);
            ok = ok && (k = OpenFileById(h, &id, DELETE, 7, NULL, FILE_FLAG_DELETE_ON_CLOSE)) != INVALID_HANDLE_VALUE && CloseHandle(k);
        } else {
            to.r.FileNameLength = (DWORD)(wcslen(f[2]) * sizeof(WCHAR)); wcscpy(to.r.FileName, f[2]);
            ok = SetFileInformationByHandle(h, FileRenameInfo, &to, sizeof to);
        }
        CHECK(ok && CloseHandle(h), "%s", ways[i]);
        CHECK((h = open(f[1], GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && WriteFile(h, "NEW", 3, &w, NULL) && CloseHandle(h), "another file");
        ok = commit(t);
        CHECK(ok && there(f[0]) == (i == 2) && holds(f[1], "NEW", 3) && there(f[2]) == (i == 7 || i == 13), "%s, then a commit: %d, there %d, the other one %d, the new name %d",
              ways[i], ok, there(f[0]), there(f[1]), there(f[2]));
        CloseHandle(t); DeleteFileW(f[0]); DeleteFileW(f[1]); DeleteFileW(f[2]);
    }
    /* deleted by the program, but there again (0: made again, 1: not deleted after all) when something else deletes it: an error */
    for (int i = 0; i < 2; i++) {
        t = create(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK((h = open(f[0], GENERIC_WRITE | DELETE, 7, NULL, CREATE_NEW, i ? 0 : FILE_FLAG_DELETE_ON_CLOSE, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE, "a file");
        if (i) CHECK(SetFileInformationByHandle(h, FileDispositionInfo, &yes, sizeof yes) && SetFileInformationByHandle(h, FileDispositionInfo, &no, sizeof no), "deleted and kept");
        CHECK(CloseHandle(h), "CloseHandle");
        if (!i) CHECK((h = open(f[0], GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "made again");
        CHECK((h = FindFirstFileW(in_dir(x, L".tt_ktm*"), &fd)) != INVALID_HANDLE_VALUE && FindClose(h) && DeleteFileW(in_dir(x, fd.cFileName)), "the staged file deleted");
        CHECK((h = open(f[1], GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "another file");
        BOOL ok = commit(t);
        CHECK(!ok && !there(f[0]) && !there(f[1]), "a commit without a file that was %s: %d, the other one %d", i ? "kept" : "made again", ok, there(f[1]));
        rollback(t); CloseHandle(t); DeleteFileW(f[0]); DeleteFileW(f[1]);
    }
    /* or FILE_FLAG_DELETE_ON_CLOSE was taken back */
    t = create(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK((h = open(f[0], GENERIC_WRITE | DELETE, 7, NULL, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE, "a file");
    CHECK(SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21, &keep, sizeof keep) && CloseHandle(h), "FileDispositionInfoEx 8");
    CHECK((h = FindFirstFileW(in_dir(x, L".tt_ktm*"), &fd)) != INVALID_HANDLE_VALUE && FindClose(h) && DeleteFileW(in_dir(x, fd.cFileName)), "the staged file deleted");
    CHECK((h = open(f[1], GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "another file");
    CHECK(!commit(t) && !there(f[0]) && !there(f[1]), "a commit without a file that was kept with FileDispositionInfoEx 8: the other one %d", there(f[1]));
    rollback(t); CloseHandle(t); DeleteFileW(f[0]); DeleteFileW(f[1]);
    /* or a second handle deleted the file at its close, and the first one keeps it */
    t = create(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK((h = open(f[0], GENERIC_WRITE | DELETE, 7, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE, "a file");
    HANDLE second = ReOpenFile(h, DELETE, 7, FILE_FLAG_DELETE_ON_CLOSE);
    CHECK(second != INVALID_HANDLE_VALUE && CloseHandle(second) && SetFileInformationByHandle(h, FileDispositionInfo, &no, sizeof no) && CloseHandle(h), "deleted by the second handle, kept by the first");
    CHECK((h = FindFirstFileW(in_dir(x, L".tt_ktm*"), &fd)) != INVALID_HANDLE_VALUE && FindClose(h) && DeleteFileW(in_dir(x, fd.cFileName)), "the staged file deleted");
    CHECK((h = open(f[1], GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "another file");
    CHECK(!commit(t) && !there(f[0]) && !there(f[1]), "a commit without a file that the first handle kept: the other one %d", there(f[1]));
    rollback(t); CloseHandle(t); DeleteFileW(f[0]); DeleteFileW(f[1]);
}
/* ---- the names of a transaction ---- */
typedef HANDLE (WINAPI *tx_create_t)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
typedef BOOL (WINAPI *tx_end_t)(HANDLE);
typedef HANDLE (WINAPI *tx_open_t)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, void *, void *);
typedef BOOL (WINAPI *tx_del_t)(LPCWSTR, HANDLE);
typedef BOOL (WINAPI *tx_move_t)(LPCWSTR, LPCWSTR, void *, void *, DWORD, HANDLE);
static tx_create_t tx_create; static tx_end_t tx_commit, tx_rollback; static tx_open_t tx_open; static tx_del_t tx_del; static tx_move_t tx_move;
static void tx_procs(void)
{
    tx_create = (tx_create_t)proc("ktmw32", "CreateTransaction"); tx_commit = (tx_end_t)proc("ktmw32", "CommitTransaction"); tx_rollback = (tx_end_t)proc("ktmw32", "RollbackTransaction");
    tx_open = (tx_open_t)proc("kernel32", "CreateFileTransactedW"); tx_del = (tx_del_t)proc("kernel32", "DeleteFileTransactedW"); tx_move = (tx_move_t)proc("kernel32", "MoveFileTransactedW");
}
static BOOL tx_put(HANDLE t, const WCHAR *f, const char *text, DWORD disp)
{
    DWORD w; HANDLE h = tx_open(f, GENERIC_WRITE, 0, NULL, disp, 0, NULL, t, NULL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    BOOL ok = WriteFile(h, text, (DWORD)strlen(text), &w, NULL);
    return CloseHandle(h) && ok;
}
/* what another process gets for the names of a moved (source: g) or new file f before the end of the transaction (sweep193, q1440.ktm.*) */
static int child_others(const WCHAR *f, const WCHAR *g)
{
    WCHAR o[MAX_PATH]; HANDLE h;
    swprintf(o, MAX_PATH, L"%ls.other", f);
    CHECK(put(o, "other", 5), "a file of its own");
    if (*g != L'-') {   /* the source is still there: these answers are the ordinary ones (main's, not recorded) */
        SetLastError(0);
        CHECK(CreateFileW(g, GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS, "CREATE_NEW of the source: %lu", (unsigned long)GetLastError());
        CHECK((h = CreateFileW(g, MAXIMUM_ALLOWED, 7, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "MAXIMUM_ALLOWED of the source: %lu", (unsigned long)GetLastError());
        CHECK(!MoveFileExW(o, g, 0) && GetLastError() == ERROR_ALREADY_EXISTS, "a file moved to the source: %lu", (unsigned long)GetLastError());
    }
#define REFUSED(call, what) do { SetLastError(0); BOOL done_ = (call); DWORD e_ = GetLastError(); CHECK(!done_ && e_ == 6800, "%s: %d, error %lu", what, done_, (unsigned long)e_); } while (0)
    REFUSED((h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "CREATE_NEW of the target");
    REFUSED((h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "CREATE_ALWAYS of the target");
    REFUSED(CreateDirectoryW(f, NULL), "CreateDirectory of the target");
    REFUSED(MoveFileExW(o, f, 0), "a file moved there");
    REFUSED(MoveFileExW(o, f, MOVEFILE_REPLACE_EXISTING), "a file moved there, REPLACE_EXISTING");
    CHECK(!there(f) && GetLastError() == ERROR_FILE_NOT_FOUND, "asking for the target: %lu", (unsigned long)GetLastError());
    CHECK(holds(o, "other", 5) && DeleteFileW(o), "its own file is where it was");
    if (*g != L'-') {
        REFUSED(DeleteFileW(g), "deleting the source");
        REFUSED((h = CreateFileW(g, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE && CloseHandle(h), "writing to the source");
        CHECK(holds(g, "the only copy", 13), "the source reads as before");
    }
    const WCHAR *leaf = wcsrchr(f, L'\\');
    if (leaf) {   /* the same with relative names */
        WCHAR d[MAX_PATH];
        swprintf(d, MAX_PATH, L"%.*ls", (int)(leaf - f), f);
        CHECK(SetCurrentDirectoryW(d), "SetCurrentDirectory");
        printf("relative names:\n");
        child_others(leaf + 1, *g == L'-' ? g : wcsrchr(g, L'\\') + 1);
        SetCurrentDirectoryW(L"C:\\");
    }
    return g_fail;
}
static HANDLE slow_commit_done;
static DWORD WINAPI slow_commit(void *t) { return tx_commit(t); }
static void test_names(void)
{
    WCHAR f[MAX_PATH], g[MAX_PATH], x[MAX_PATH], a[2 * MAX_PATH + 40]; DWORD e; HANDLE t, p;
    tx_procs();
    in_dir(f, L"f.dat"); in_dir(g, L"g.dat"); in_dir(x, L"x.dat");
    /* KTM-2: a name that only the transaction used, and not any more: what somebody else puts there is not the commit's */
    static const char *const ways[] = { "CREATE_NEW, deleted", "CREATE_ALWAYS, deleted", "moved to, deleted", "moved to with REPLACE_EXISTING, deleted", "CREATE_NEW, moved on", "moved to, moved on" };
    for (int i = 0; i < (int)ARRAYSIZE(ways); i++) {
        BOOL ok = TRUE, moved = i == 2 || i == 3 || i == 5, on = i >= 4;
        t = tx_create(NULL, NULL, 0, 0, 0, 0, NULL);
        if (moved) ok = put(g, "moved", 5) && tx_move(g, f, NULL, NULL, i == 3 ? MOVEFILE_REPLACE_EXISTING : 0, t);
        else ok = tx_put(t, f, "moved", i == 1 ? CREATE_ALWAYS : CREATE_NEW);
        CHECK(ok && (on ? tx_move(f, x, NULL, NULL, 0, t) : tx_del(f, t)), "%s", ways[i]);
        SetLastError(0);
        CHECK(!tx_del(f, t) && GetLastError() == ERROR_FILE_NOT_FOUND, "%s: nothing is there in the transaction", ways[i]);
        CHECK(put(f, "foreign", 7), "%s: the name is free: %lu", ways[i], (unsigned long)GetLastError());
        CHECK(tx_commit(t), "%s: CommitTransaction %lu", ways[i], (unsigned long)GetLastError());
        CHECK(holds(f, "foreign", 7), "%s: the commit deleted the file of somebody else", ways[i]);
        CHECK(there(g) == FALSE && (on ? holds(x, "moved", 5) : !there(x)), "%s: the rest of the commit", ways[i]);
        CloseHandle(t); DeleteFileW(f); DeleteFileW(g); DeleteFileW(x);
    }
    /* what was there before goes, also when the transaction wrote it anew in between */
    t = tx_create(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(put(f, "old", 3) && put(g, "old", 3) && tx_put(t, f, "new", CREATE_ALWAYS) && tx_del(f, t) && tx_del(g, t) && tx_put(t, g, "new", CREATE_NEW) && tx_del(g, t), "files that are there");
    CHECK(tx_commit(t) && !there(f) && !there(g), "they are deleted: %d %d", there(f), there(g));
    CloseHandle(t);
    /* KTM-1: the names are taken for other processes until the end of the transaction */
    for (int i = 0; i < 3; i++) {
        t = tx_create(NULL, NULL, 0, 0, 0, 0, NULL);
        if (i == 2) CHECK(tx_put(t, f, "the only copy", CREATE_NEW), "a new file");
        else CHECK(put(g, "the only copy", 13) && tx_move(g, f, NULL, NULL, i ? MOVEFILE_REPLACE_EXISTING : 0, t), "a moved file");
        swprintf(a, 2 * MAX_PATH + 40, L"others \"%ls\" %ls", f, i == 2 ? L"-" : g);
        p = spawn(a);
        CHECK(WaitForSingleObject(p, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(p, &e) && !e, "%d: another process: %lu", i, (unsigned long)e);
        CloseHandle(p);
        CHECK(i == 1 ? tx_rollback(t) : i ? CloseHandle(t) : tx_commit(t), "%d: the end", i);
        CHECK(there(f) == !i && there(g) == (i == 1) && holds(i ? g : f, "the only copy", 13) == (i < 2), "%d: the files after it: %d %d", i, there(f), there(g));
        if (i < 2) CloseHandle(t);
        DeleteFileW(f); DeleteFileW(g);
        CHECK(other_puts(f, L"free") && DeleteFileW(f) && CreateDirectoryW(g, NULL) && RemoveDirectoryW(g), "%d: the names are free again", i);
    }
    /* KTM-6: and while the commit runs (held_sync.so holds it up in the folder "slow") */
    WCHAR top[MAX_PATH];
    wcscpy(top, g_dir);
    wcscat(g_dir, L"\\slow");
    CHECK(CreateDirectoryW(g_dir, NULL), "folder");
    in_dir(f, L"f.dat"); in_dir(g, L"syncing"); in_dir(x, L"go");
    t = tx_create(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(tx_put(t, f, "staged", CREATE_NEW), "a new file");
    slow_commit_done = CreateThread(NULL, 0, slow_commit, t, 0, NULL);
    for (int ms = 0; ms < 10000 && !there(g); ms++) Sleep(1);
    CHECK(there(g), "the commit has begun");
    SetLastError(0);
    BOOL took = put(f, "foreign", 7);
    e = GetLastError();
    CHECK(!took && e == 6800, "CREATE_ALWAYS during the commit: %d, error %lu", took, (unsigned long)e);
    CHECK(put(x, "", 0), "go on");
    WaitForSingleObject(slow_commit_done, INFINITE);
    CHECK(GetExitCodeThread(slow_commit_done, &e) && e && holds(f, "staged", 6), "CommitTransaction: %lu", (unsigned long)e);
    CloseHandle(slow_commit_done); CloseHandle(t);
    DeleteFileW(f); DeleteFileW(g); DeleteFileW(x);
    CHECK(RemoveDirectoryW(g_dir), "the folder is empty");
    wcscpy(g_dir, top);
}
/* exports and transforms over a file another program has open (each is a save) */
static void test_msi_savers(void)
{
    static const char OLD[] = "the old content";
    WCHAR f[MAX_PATH], g[MAX_PATH], t[MAX_PATH], i[MAX_PATH]; MSIHANDLE a = 0, b = 0;
    in_dir(f, L"a.msi"); in_dir(g, L"b.msi"); in_dir(t, L"t.mst"); in_dir(i, L"Old.idt");
    new_db(f, L"Old"); new_db(g, L"New");
    put(t, OLD, sizeof OLD - 1); put(i, OLD, sizeof OLD - 1);
    CHECK(!MsiOpenDatabaseW(f, MSIDBOPEN_READONLY, &a) && !MsiOpenDatabaseW(g, MSIDBOPEN_READONLY, &b), "two databases");
    HANDLE h = CreateFileW(t, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL), k = CreateFileW(i, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    UINT rt = MsiDatabaseGenerateTransformW(b, a, t, 0, 0), ri = MsiDatabaseExportW(a, L"Old", g_dir, L"Old.idt");
    CloseHandle(h); CloseHandle(k);
    CHECK(rt && holds(t, OLD, sizeof OLD - 1), "MsiDatabaseGenerateTransform over a held file: %u", rt);
    CHECK(ri && holds(i, OLD, sizeof OLD - 1), "MsiDatabaseExport over a held file: %u", ri);
    CHECK(!MsiDatabaseGenerateTransformW(b, a, t, 0, 0) && !holds(t, OLD, sizeof OLD - 1), "MsiDatabaseGenerateTransform");
    CHECK(!MsiDatabaseExportW(a, L"Old", g_dir, L"Old.idt") && !holds(i, OLD, sizeof OLD - 1), "MsiDatabaseExport");
    MsiCloseHandle(a); MsiCloseHandle(b);
    DeleteFileW(f); DeleteFileW(g); DeleteFileW(t); DeleteFileW(i);
}

/* ---- installations: a component with a registry value and a custom action that never closes its database handle ---- */
#ifdef _WIN64
#define BITS L"260"   /* the 64-bit view of the registry */
#else
#define BITS L"4"
#endif
#define PRODUCT L"{7C1E9A40-2B3D-4F5E-8A6B-1440DA7A1055}"
static void write_package(const WCHAR *p, const WCHAR *value)
{
    static const WCHAR *const q[] = {
        L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)",
        L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)",
        L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
        L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
        L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
        L"CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` LONGCHAR LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)",
        L"CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)",
        L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
        L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '" PRODUCT L"')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Held files')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')",
        L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
        L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C', '{7C1E9A40-2B3D-4F5E-8A6B-1440DA7A1056}', 'TARGETDIR', " BITS L", 'r')",
        L"INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)",
        L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'C')",
        L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('Leak', 1, 'Dll', 'CaLeakDatabase')",
    };
    static const struct { const WCHAR *a; int s; } seq[] = {
        { L"CostInitialize", 800 }, { L"FileCost", 900 }, { L"CostFinalize", 1000 }, { L"Leak", 1010 }, { L"InstallValidate", 1400 }, { L"InstallInitialize", 1500 },
        { L"ProcessComponents", 1600 }, { L"RemoveRegistryValues", 2600 }, { L"WriteRegistryValues", 5000 }, { L"RegisterUser", 6000 }, { L"RegisterProduct", 6100 },
        { L"PublishFeatures", 6300 }, { L"PublishProduct", 6400 }, { L"InstallFinalize", 6600 } };
    MSIHANDLE db = 0, v = 0, rec = MsiCreateRecord(1), si = 0; WCHAR s[400], dll[MAX_PATH];
    DeleteFileW(p);
    CHECK(!MsiOpenDatabaseW(p, MSIDBOPEN_CREATE, &db), "package");
    for (int i = 0; i < (int)(sizeof q / sizeof *q); i++) { UINT e = sql(db, q[i]); CHECK(!e, "%u from %ls", e, q[i]); }
    swprintf(s, 400, L"INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r', 2, 'Software\\TitaniaHeldFiles', 'V', '%ls', 'C')", value);
    CHECK(!sql(db, s), "registry row");
    for (int i = 0; i < (int)(sizeof seq / sizeof *seq); i++) {
        swprintf(s, 400, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%ls', %d)", seq[i].a, seq[i].s);
        CHECK(!sql(db, s), "sequence");
    }
    wcscpy(dll, g_self);
    wcscpy(wcsrchr(dll, L'\\') + 1, sizeof(void *) == 8 ? L"msi_ca64.dll" : L"msi_ca32.dll");
    CHECK(!MsiRecordSetStreamW(rec, 1, dll) && !MsiDatabaseOpenViewW(db, L"INSERT INTO `Binary` (`Name`, `Data`) VALUES ('Dll', ?)", &v) && !MsiViewExecute(v, rec), "%ls", dll);
    MsiCloseHandle(v); MsiCloseHandle(rec);
    CHECK(!MsiGetSummaryInformationW(db, NULL, 5, &si) && !MsiSummaryInfoSetPropertyW(si, 7, VT_LPSTR, 0, NULL, sizeof(void *) == 8 ? L"x64;1033" : L"Intel;1033") &&
          !MsiSummaryInfoSetPropertyW(si, 9, VT_LPSTR, 0, NULL, L"{7C1E9A40-2B3D-4F5E-8A6B-1440DA7A1057}") && !MsiSummaryInfoSetPropertyW(si, 14, VT_I4, 200, NULL, NULL) &&
          !MsiSummaryInfoSetPropertyW(si, 15, VT_I4, 0, NULL, NULL) && !MsiSummaryInfoPersist(si), "summary information");
    MsiCloseHandle(si);
    CHECK(!MsiDatabaseCommit(db), "commit of the package");
    MsiCloseHandle(db);
}
static BOOL reg_is(const WCHAR *want)
{
    WCHAR v[32] = L""; DWORD n = sizeof v;
    return !RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\TitaniaHeldFiles", L"V", RRF_RT_REG_SZ, NULL, v, &n) ? !wcscmp(v, want) : !want[0];
}
static void test_msi_install(void)
{
    WCHAR p[MAX_PATH], q[MAX_PATH], log[MAX_PATH], cached[MAX_PATH] = L""; DWORD n = MAX_PATH; MSIHANDLE db = 0;
    in_dir(p, L"pkg.msi"); in_dir(q, L"away.msi"); in_dir(log, L"msi.log");
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    write_package(p, L"one");
    /* another program reads the package meanwhile, as its own database */
    CHECK(!MsiOpenDatabaseW(p, MSIDBOPEN_READONLY, &db), "the package as a database");
    UINT r = MsiInstallProductW(p, L"");
    CHECK(!r && reg_is(L"one"), "installation: %u", r);
    MsiCloseHandle(db);
    CHECK(MoveFileW(p, q) && MoveFileW(q, p), "the package is held after the installation");
    CHECK(!MsiGetProductInfoW(PRODUCT, INSTALLPROPERTY_LOCALPACKAGE, cached, &n) && there(cached), "the cached package \"%ls\"", cached);
    CHECK(opens(cached, GENERIC_READ | GENERIC_WRITE, 0) == 0, "the cached package is held after the installation");
    /* a repair that takes the package again (REINSTALLMODE=v), while a program reads the old cached one */
    write_package(p, L"two");
    CHECK(!MsiOpenDatabaseW(cached, MSIDBOPEN_READONLY, &db), "the cached package as a database");
    r = MsiInstallProductW(p, L"REINSTALL=ALL REINSTALLMODE=vomus");
    CHECK(!r && reg_is(L"two"), "repair: %u", r);
    MsiCloseHandle(db);
    n = MAX_PATH;
    CHECK(!MsiGetProductInfoW(PRODUCT, INSTALLPROPERTY_LOCALPACKAGE, cached, &n) && there(cached), "the cached package after the repair");
    CHECK(!MsiOpenDatabaseW(cached, MSIDBOPEN_READONLY, &db) && !sql(db, L"SELECT * FROM `Registry` WHERE `Value` = 'two'"), "the cached package is the new one");
    MsiCloseHandle(db);
    CHECK(DeleteFileW(p), "the package is held after the repair");
    /* the log file of another program that holds it */
    put(log, "mine", 4);
    HANDLE h = CreateFileW(log, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    MsiEnableLogW(INSTALLLOGMODE_VERBOSE, log, 0);
    CloseHandle(h);
    CHECK(holds(log, "mine", 4), "MsiEnableLog cut a file another program holds");
    MsiEnableLogW(0, NULL, 0);
    /* the uninstallation runs from the cached package and removes it */
    r = MsiConfigureProductW(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT);
    CHECK(!r && reg_is(L""), "uninstallation: %u", r);
    CHECK(!there(cached), "the cached package stayed: %ls", cached);
    CHECK(MsiQueryProductStateW(PRODUCT) == INSTALLSTATE_UNKNOWN, "the product is still installed");
    DeleteFileW(log);
    /* msiexec started twice for one package: one installs, the other does too or reports the running one, neither finds the file held */
    write_package(p, L"three");
    HANDLE m[2]; DWORD c[2];
    for (int i = 0; i < 2; i++) {
        WCHAR cl[MAX_PATH + 40]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        swprintf(cl, MAX_PATH + 40, L"msiexec.exe /i \"%ls\" /qn", p);
        CHECK(CreateProcessW(NULL, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "msiexec");
        CloseHandle(pi.hThread); m[i] = pi.hProcess;
    }
    CHECK(WaitForMultipleObjects(2, m, TRUE, 60000) == WAIT_OBJECT_0, "two msiexec");
    for (int i = 0; i < 2; i++) { GetExitCodeProcess(m[i], &c[i]); CloseHandle(m[i]); }
    CHECK((!c[0] || !c[1]) && (!c[0] || c[0] == ERROR_INSTALL_ALREADY_RUNNING) && (!c[1] || c[1] == ERROR_INSTALL_ALREADY_RUNNING) && reg_is(L"three"),
          "two msiexec: %lu, %lu", (unsigned long)c[0], (unsigned long)c[1]);
    CHECK(DeleteFileW(p), "the package is held after msiexec");
    CHECK(!MsiConfigureProductW(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT) && reg_is(L""), "uninstallation after msiexec");
}

/* ---- an installer that meets files in use, with other programs' operations waiting for the next start of Windows: four
 * runs of this program in one prefix, each the first one there, so that it carries out what the last one left ---- */
#define PEND L"C:\\heldpending"
#define NT L"\\??\\"
static void add_files(const WCHAR *p, const WCHAR *cab)
{
    static const WCHAR *const q[] = {
        L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)",
        L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)",
        L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('u.dat', 'C', 'u.dat', 5, 8192, 1)",
        L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('w.dat', 'C', 'w.dat', 5, 16384, 2)",
        L"INSERT INTO `Media` (`DiskId`, `LastSequence`) VALUES (1, 1)",
        L"INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (2, 2, 'w.cab')",
        L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('Fail', 1025, 'Dll', 'CaFail')",
        L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RemoveFiles', 3500)",
        L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFiles', 4000)",
        L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('Fail', 'FAILIT', 4100)",
    };
    /* one folder, one file "w.dat", stored */
    static const BYTE c[] = { 'M','S','C','F', 0,0,0,0, 80,0,0,0, 0,0,0,0, 44,0,0,0, 0,0,0,0, 3,1, 1,0, 1,0, 0,0, 0,0, 0,0,
        67,0,0,0, 1,0, 0,0,   5,0,0,0, 0,0,0,0, 0,0, 0x21,0x58, 0,0, 0x20,0, 'w','.','d','a','t',0,   0,0,0,0, 5,0, 5,0, 'n','e','w',' ','w' };
    BYTE b[sizeof c]; MSIHANDLE db = 0;
    memcpy(b, c, sizeof c);
    b[8] = sizeof c; b[36] = sizeof c - 13;   /* the size, and where the data block is */
    CHECK(put(cab, b, sizeof b) && !MsiOpenDatabaseW(p, MSIDBOPEN_TRANSACT, &db), "the package with files");
    for (int i = 0; i < (int)(sizeof q / sizeof *q); i++) { UINT e = sql(db, q[i]); CHECK(!e, "%u from %ls", e, q[i]); }
    CHECK(!MsiDatabaseCommit(db), "commit of the package with files");
    MsiCloseHandle(db);
}
/* the strings of the list, also the empty ones; how many */
static int pending(WCHAR (*s)[MAX_PATH], int max)
{
    static WCHAR b[4096]; DWORD n = sizeof b; int k = 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", L"PendingFileRenameOperations", RRF_RT_REG_MULTI_SZ | RRF_SUBKEY_WOW6464KEY, NULL, b, &n)) return 0;
    for (DWORD i = 0; i + 1 < n / 2 && k < max; i += (DWORD)wcslen(b + i) + 1) wcscpy(s[k++], b + i);
    return k;
}
/* a list so long that it cannot be read (Windows: whatever it does with it): a new entry comes to it or fails, the old ones stay */
static void test_long_list(void)
{
    static const WCHAR sm[] = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", v[] = L"PendingFileRenameOperations";
    static const WCHAR one[] = L"\\??\\C:\\none";   /* and an empty string: a deletion */
    enum { LEN = sizeof one / sizeof *one + 1, N = (17 << 20) / 2 / LEN };
    HKEY k = NULL; DWORD n = (N * LEN + 1) * sizeof(WCHAR), after = 0;
    WCHAR *b = calloc(1, n);
    for (int i = 0; i < N; i++) wcscpy(b + i * LEN, one);
    CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, sm, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k) && !RegSetValueExW(k, v, 0, REG_MULTI_SZ, (BYTE *)b, n), "a long list");
    BOOL ok = MoveFileExW(L"C:\\none too", NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    CHECK(!RegQueryValueExW(k, v, NULL, NULL, NULL, &after) && (ok ? after > n : after == n), "a long list of %lu bytes has %lu after MoveFileEx = %d", (unsigned long)n, (unsigned long)after, ok);
    CHECK(!RegDeleteValueW(k, v), "the long list goes");
    RegCloseKey(k); free(b);
}
#define TARGET L"TARGETDIR=" PEND L"\\to"
/* old files that are in use, and an installation over them: its files wait for the next start */
static void install_in_use(const WCHAR *msi, const WCHAR *u, const WCHAR *w)
{
    CreateDirectoryW(PEND L"\\to", NULL);   /* (an uninstallation removes it) */
    CHECK(put(u, "old u", 5) && put(w, "old w", 5), "old files");
    HANDLE h = CreateFileW(u, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL), k = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    UINT r = MsiInstallProductW(msi, TARGET L" REBOOT=ReallySuppress");
    CloseHandle(h); CloseHandle(k);
    CHECK(r == ERROR_SUCCESS_REBOOT_REQUIRED && holds(u, "old u", 5) && holds(w, "old w", 5) && names(PEND L"\\to\\*.*") == 6, "installation over files in use: %u, %d names", r, names(PEND L"\\to\\*.*"));
}
static void test_pending(int run)
{
    static const WCHAR msi[] = PEND L"\\from\\p.msi", u[] = PEND L"\\to\\u.dat", w[] = PEND L"\\to\\w.dat", del[] = PEND L"\\del", from[] = PEND L"\\ren", to[] = PEND L"\\ren.to";
    static WCHAR s[16][MAX_PATH];
    HANDLE h[2]; UINT r;
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    if (run == 1) {
        test_long_list();
        CHECK(CreateDirectoryW(PEND, NULL) && CreateDirectoryW(PEND L"\\from", NULL) && CreateDirectoryW(PEND L"\\to", NULL), "folders");
        write_package(msi, L"files");
        add_files(msi, PEND L"\\from\\w.cab");
        put(PEND L"\\from\\u.dat", "new u", 5);
        put(u, "old u", 5); put(w, "old w", 5);
    } else {
        /* what the last run left has been carried out, in the order it was asked for */
        if (run < 4) CHECK(!there(del) && !there(from) && holds(to, "ren", 3), "run %d: the other program's delete %d and rename %d, %d", run, !there(del), !there(from), holds(to, "ren", 3));
        CHECK(run == 2 ? holds(u, "old u", 5) && holds(w, "old w", 5) : run == 3 ? holds(u, "new u", 5) && holds(w, "new w", 5) : holds(u, "NEW U", 5) && holds(w, "NEW W", 5),
              "run %d: the installed files", run);
        int n = names(PEND L"\\to\\*.*");
        CHECK(n == 4, "run %d: %d names in the folder of the installation", run, n);
        CHECK(pending(s, 16) == 0, "run %d: the list is still there", run);
        CHECK(DeleteFileW(to) == (run < 4), "delete");
    }
    if (run >= 3) {
        r = MsiConfigureProductExW(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT, TARGET);
        CHECK(!r && !there(u) && !there(w), "uninstallation: %u", r);
    }
    if (run == 3) {
        /* what waits for the next start goes with its product: nothing is there to come back */
        install_in_use(msi, u, w);
        r = MsiConfigureProductExW(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT, TARGET);
        CHECK(!r && names(PEND L"\\to\\*.*") <= 2, "uninstallation before the next start: %u, %d names left", r, names(PEND L"\\to\\*.*"));
        /* and it does not replace a newer file that was installed since: run 4 looks */
        install_in_use(msi, u, w);
        DWORD n; BYTE *cab = slurp(PEND L"\\from\\w.cab", &n);
        memcpy(cab + n - 5, "NEW W", 5);
        CHECK(put(PEND L"\\from\\w.cab", cab, n) && put(PEND L"\\from\\u.dat", "NEW U", 5), "newer files");
        free(cab);
        r = MsiInstallProductW(msi, L"REINSTALL=ALL REINSTALLMODE=amus " TARGET);
        CHECK(!r && holds(u, "NEW U", 5) && holds(w, "NEW W", 5) && names(PEND L"\\to\\*.*") == 4, "newer files over free ones: %u, %d names", r, names(PEND L"\\to\\*.*"));
        return;
    }
    if (run == 4) {
        DeleteFileW(PEND L"\\from\\u.dat"); DeleteFileW(PEND L"\\from\\w.cab"); DeleteFileW(msi);
        RemoveDirectoryW(PEND L"\\from"); RemoveDirectoryW(PEND L"\\to");
        CHECK(RemoveDirectoryW(PEND), "something is left in the folder");
        return;
    }
    put(del, "del", 3); put(from, "ren", 3);
    CHECK(MoveFileExW(del, NULL, MOVEFILE_DELAY_UNTIL_REBOOT) && MoveFileExW(from, to, MOVEFILE_DELAY_UNTIL_REBOOT), "MoveFileEx at the next start");
    h[0] = CreateFileW(u, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    h[1] = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    /* the first run rolls back after the files, the second goes through */
    r = MsiInstallProductW(msi, run == 1 ? TARGET L" REBOOT=ReallySuppress FAILIT=1" : TARGET L" REBOOT=ReallySuppress");
    CHECK(r == (run == 1 ? ERROR_INSTALL_FAILURE : ERROR_SUCCESS_REBOOT_REQUIRED), "run %d: installation over files in use: %u", run, r);
    CHECK(holds(u, "old u", 5) && holds(w, "old w", 5), "run %d: files in use were changed", run);
    CloseHandle(h[0]); CloseHandle(h[1]);
    int n = pending(s, 16);
    CHECK(n >= 4 && !wcscmp(s[0], NT PEND L"\\del") && !s[1][0] && !wcscmp(s[2], NT PEND L"\\ren") && !wcscmp(s[3], NT PEND L"\\ren.to"),
          "run %d: the other program's entries: %d, \"%ls\" \"%ls\" \"%ls\" \"%ls\"", run, n, s[0], s[1], s[2], s[3]);
    if (run == 2)
        CHECK(n == 8 && s[4][0] && !wcscmp(s[5], L"!" NT PEND L"\\to\\u.dat") && s[6][0] && !wcscmp(s[7], L"!" NT PEND L"\\to\\w.dat"),
              "the installer's entries: %d, \"%ls\" \"%ls\" \"%ls\" \"%ls\"", n, s[4], s[5], s[6], s[7]);
}

/* ---- other functions that write a file the program names: one that another program keeps to itself stays as it is ---- */
static BOOL save_extract(const WCHAR *f)
{
    HRESULT (WINAPI *extract)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, DWORD) = proc("advpack", "ExtractFilesW");
    WCHAR cab[MAX_PATH];
    wcscpy(cab, g_self);
    wcscpy(wcsrchr(cab, L'\\') + 1, L"msi_store.cab");   /* holds one file, f_ext */
    return SUCCEEDED(extract(cab, g_dir, 0, NULL, NULL, 0));
}
static BOOL save_perf(const WCHAR *f) { DWORD (WINAPI *b)(LPCWSTR, LPCWSTR) = proc("loadperf", "BackupPerfRegistryToFileW"); return !b(f, L""); }
static BOOL mf_create(const WCHAR *f, DWORD m)
{
    HRESULT (WINAPI *create)(DWORD, DWORD, DWORD, LPCWSTR, IUnknown **) = proc("mfplat", "MFCreateFile");
    IUnknown *s = NULL;
    if (FAILED(create(2 /* MF_ACCESSMODE_WRITE */, m, 0, f, &s))) return FALSE;
    s->lpVtbl->Release(s);
    return TRUE;
}
/* sweep176: what = 0 READ, 1 READ.ALLOW_WRITE_SHARING, 2 WRITE, 3 WRITE.ALLOW_WRITE_SHARING, 4 READWRITE, 5 CreateObjectFromURL.BYTESTREAM */
static IUnknown *mf_open(int what, const WCHAR *f, HRESULT *hr)
{
    HRESULT (WINAPI *create)(DWORD, DWORD, DWORD, LPCWSTR, IUnknown **) = proc("mfplat", "MFCreateFile");
    HRESULT (WINAPI *resolver)(IMFSourceResolver **) = proc("mfplat", "MFCreateSourceResolver");
    IUnknown *u = NULL; IMFSourceResolver *sr = NULL; MF_OBJECT_TYPE t;
    if (what < 5) { *hr = create(what < 2 ? 1 : what < 4 ? 2 : 3, 0, what == 1 || what == 3 ? MF_FILEFLAGS_ALLOW_WRITE_SHARING : 0, f, &u); return u; }
    *hr = resolver(&sr);
    if (*hr) return NULL;
    *hr = sr->lpVtbl->CreateObjectFromURL(sr, f, MF_RESOLUTION_BYTESTREAM, NULL, &t, &u);
    sr->lpVtbl->Release(sr);
    return u;
}
static BOOL save_mf_reset(const WCHAR *f) { return mf_create(f, 2 /* MF_OPENMODE_RESET_IF_EXIST */); }
static BOOL save_mf_delete(const WCHAR *f) { return mf_create(f, 4 /* MF_OPENMODE_DELETE_IF_EXIST */); }
static BOOL save_dsn(const WCHAR *f) { BOOL (WINAPI *w)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR) = proc("odbccp32", "SQLWriteFileDSNW"); return w(f, L"ODBC", L"DRIVER", L"x"); }
static BOOL save_wim(const WCHAR *f)
{
    HANDLE (WINAPI *create)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD *) = proc("wimgapi", "WIMCreateFile");
    BOOL (WINAPI *cl)(HANDLE) = proc("wimgapi", "WIMCloseHandle");
    DWORD made;
    HANDLE h = create(f, GENERIC_WRITE, CREATE_ALWAYS, 0, 0, &made);
    return h && cl(h);
}
static BOOL save_setup_log(const WCHAR *f)
{
    BOOL (WINAPI *o)(BOOL) = proc("setupapi", "SetupOpenLog"); void (WINAPI *c)(void) = proc("setupapi", "SetupCloseLog");
    if (!o(TRUE)) return FALSE;
    c();
    return TRUE;
}
static BOOL save_pcap(const WCHAR *f)
{
    void *(__cdecl *dead)(int, int) = proc("wpcap", "pcap_open_dead"), *(__cdecl *dump)(void *, const char *) = proc("wpcap", "pcap_dump_open");
    void (__cdecl *dc)(void *) = proc("wpcap", "pcap_dump_close"), (__cdecl *pc)(void *) = proc("wpcap", "pcap_close");
    char a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, f, -1, a, MAX_PATH, NULL, NULL);
    void *p = dead(1, 65535), *d = dump(p, a);
    if (d) dc(d);
    pc(p);
    return d != NULL;
}
static BOOL save_version(const WCHAR *f)
{
    WCHAR src[MAX_PATH], tmp[MAX_PATH] = L""; UINT n = MAX_PATH;
    put(in_dir(src, L"src.txt"), "new", 3);
    DWORD r = VerInstallFileW(VIFF_FORCEINSTALL, L"src.txt", wcsrchr(f, L'\\') + 1, g_dir, g_dir, g_dir, tmp, &n);
    /* a held file: the new one waits under a temporary name (win26100 sweep208 q1440.verinst.VerInstallFileW.held_share_none.FORCEINSTALL) */
    CHECK(!r || (r == (VIF_TEMPFILE | VIF_FILEINUSE) && holds(in_dir(src, tmp), "new", 3) && DeleteFileW(src)), "VerInstallFile: %#lx, '%ls'", (unsigned long)r, tmp);
    DeleteFileW(in_dir(src, L"src.txt"));
    return !r;
}
static BOOL save_phonebook(const WCHAR *f) { DWORD (WINAPI *d)(LPCWSTR, LPCWSTR) = proc("rasapi32", "RasDeleteEntryW"); return !d(f, L"s"); }
static void test_siblings(void)
{
    static const char OLD[] = "[s]\r\nk=old\r\n";
    static const struct { const char *what; BOOL (*save)(const WCHAR *); const WCHAR *file; } c[] = {
        { "ExtractFiles", save_extract, L"f_ext" }, { "BackupPerfRegistryToFile", save_perf, L"perf.bak" },
        { "MFCreateFile RESET_IF_EXIST", save_mf_reset, L"a.mp4" }, { "MFCreateFile DELETE_IF_EXIST", save_mf_delete, L"a.mp4" },
        { "SQLWriteFileDSN", save_dsn, L"a.dsn" }, { "WIMCreateFile", save_wim, L"a.wim" }, { "SetupOpenLog", save_setup_log, NULL },
        { "pcap_dump_open", save_pcap, L"a.pcap" }, { "VerInstallFile", save_version, L"a.txt" }, { "RasDeleteEntry", save_phonebook, L"a.pbk" },
    };
    WCHAR f[MAX_PATH], g[MAX_PATH];
    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        if (c[i].file) in_dir(f, c[i].file);
        else { GetWindowsDirectoryW(f, MAX_PATH); wcscat(f, L"\\setupapi.log"); }
        CHECK(put(f, OLD, sizeof OLD - 1), "%s", c[i].what);
        HANDLE h = CreateFileW(f, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        BOOL ok = c[i].save(f);
        CloseHandle(h);
        CHECK(!ok, "%s over a held file: success", c[i].what);
        CHECK(holds(f, OLD, sizeof OLD - 1), "%s over a held file: the file changed", c[i].what);
        CHECK(c[i].save(f) && !holds(f, OLD, sizeof OLD - 1), "%s once the file is free", c[i].what);
        DeleteFileW(f);
    }
    /* resources of a file that something else has open (win26100 sweep175 q1440.res.EndUpdateResourceW.*, without
     * .LoadLibraryEx_IMAGE_RESOURCE, 5 there: Titania's loader does not keep others from such a file yet) */
    WCHAR dll[MAX_PATH]; DWORD n;
    wcscpy(dll, g_self);
    wcscpy(wcsrchr(dll, L'\\') + 1, L"msi_ca64.dll");
    in_dir(f, L"res.dll");
    CHECK(CopyFileW(dll, f, FALSE), "copy of a DLL");
    BYTE *old = slurp(f, &n);
    for (int held = 1; held >= 0; held--) {
        HANDLE u = BeginUpdateResourceW(f, FALSE), h = INVALID_HANDLE_VALUE;
        CHECK(u && UpdateResourceW(u, (LPCWSTR)RT_RCDATA, MAKEINTRESOURCEW(7), 0, (void *)OLD, sizeof OLD), "UpdateResource");
        if (held) h = CreateFileW(f, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        BOOL ok = EndUpdateResourceW(u, FALSE);
        if (held) CloseHandle(h);
        CHECK(ok == !held && holds(f, old, n) == held, "EndUpdateResource, held %d: %d", held, ok);
    }
    static const struct { const char *n; DWORD acc, share; int before, after; } rs[] = {   /* the error of EndUpdateResource; -1: no BeginUpdateResource */
        { "nobody", 0, 0, 0, 0 }, { "read_share_all", GENERIC_READ, 7, 110, 110 }, { "read_share_read_write", GENERIC_READ, 3, 110, 110 }, { "read_share_read_delete", GENERIC_READ, 5, 110, 110 },
        { "read_share_read", GENERIC_READ, 1, 110, 110 }, { "read_share_0", GENERIC_READ, 0, -1, 110 }, { "write_share_all", GENERIC_READ | GENERIC_WRITE, 7, -1, 110 }, { "write_share_read", GENERIC_READ | GENERIC_WRITE, 1, -1, 110 },
        { "LoadLibraryEx_DATAFILE", 1, 0, 0, 0 }, { "mapped_view", 3, 0, 0, 0 }, { "read_only_attribute", 4, 0, -1, 5 }, { "deleted", 5, 0, 0, 110 } };
    for (int k = 0; k < 12; k++) for (int late = 0; late < 2; late++) for (int drop = 0; drop < 2; drop++) {
        if ((drop && k != 0 && k != 4) || (k == 11 && !late)) continue;
        HANDLE h = NULL, u = NULL; HMODULE m = NULL; void *view = NULL;
        CHECK(CopyFileW(dll, f, FALSE), "copy of a DLL"); SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL);
        if (late) u = BeginUpdateResourceW(f, FALSE);
        if (rs[k].acc > 5) { h = CreateFileW(f, rs[k].acc, rs[k].share, NULL, OPEN_EXISTING, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE, "%s", rs[k].n); }
        if (rs[k].acc == 1) CHECK((m = LoadLibraryExW(f, NULL, LOAD_LIBRARY_AS_DATAFILE)) != NULL, "%s", rs[k].n);
        if (rs[k].acc == 3) {
            HANDLE q = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL), map = CreateFileMappingW(q, NULL, PAGE_READONLY, 0, 0, NULL);
            CHECK((view = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0)) != NULL, "%s", rs[k].n); CloseHandle(map); CloseHandle(q);
        }
        if (rs[k].acc == 4) SetFileAttributesW(f, FILE_ATTRIBUTE_READONLY);
        if (rs[k].acc == 5) CHECK(DeleteFileW(f), "%s", rs[k].n);
        if (!late) u = BeginUpdateResourceW(f, FALSE);
        int want = drop ? 0 : late ? rs[k].after : rs[k].before;
        BOOL up = u && UpdateResourceW(u, (LPCWSTR)RT_RCDATA, MAKEINTRESOURCEW(7), 0, (void *)OLD, sizeof OLD);
        SetLastError(0);
        BOOL ok = u && EndUpdateResourceW(u, drop);
        int e = u ? ok ? 0 : (int)GetLastError() : -1;
        CHECK(up == (u != NULL) && e == want, "EndUpdateResourceW%s.%s.held_%s: %d, not %d", drop ? "_discard" : "", rs[k].n, late ? "after_Begin" : "before_Begin", e, want);
        if (h) CloseHandle(h);
        if (m) FreeLibrary(m);
        if (view) UnmapViewOfFile(view);
        CHECK(k == 11 ? !there(f) : holds(f, old, n) == (drop || want), "EndUpdateResourceW%s.%s.held_%s: bytes as before", drop ? "_discard" : "", rs[k].n, late ? "after_Begin" : "before_Begin");
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f);
    }
    /* what BeginUpdateResource refuses (win26100 sweep191 q1440.begin.BeginUpdateResourceA|W.*[.delete_existing]) */
    static const struct { const char *n; const WCHAR *file; DWORD at; int held; DWORD e; } bs[] = {
        { "a_file", L"u.dll", 0, 0, 0 }, { "read_only", L"u.dll", FILE_ATTRIBUTE_READONLY, 0, 19 }, { "hidden", L"u.dll", FILE_ATTRIBUTE_HIDDEN, 0, 19 }, { "held_read.share_0", L"u.dll", 0, 1, 32 },
        { "held_read.share_read", L"u.dll", 0, 2, 0 }, { "held_read.share_read_write", L"u.dll", 0, 3, 0 }, { "held_read.share_all", L"u.dll", 0, 4, 0 }, { "held_write.share_all", L"u.dll", 0, 5, 32 },
        { "held_attributes_only.share_0", L"u.dll", 0, 6, 0 }, { "missing", L"none.dll", 0, 0, 2 }, { "missing_folder", L"missing\\u.dll", 0, 0, 3 }, { "a_folder", L"", 0, 0, 19 }, { "empty_name", NULL, 0, 0, 87 }, { "NULL_name", NULL, 1, 0, 87 },
        { "text_file", L"u.txt", 0, 0, 193 }, { "empty_file", L"e.txt", 0, 0, 1006 }, { "drive_root", L"C:\\", 0, 0, 19 }, { "bad_character", L"a*b.dll", 0, 0, 123 }, { "NUL", L"NUL", 0, 0, 2 }, { "read_only_and_held.share_0", L"u.dll", FILE_ATTRIBUTE_READONLY, 1, 19 } };
    static const DWORD share[] = { 0, 0, 1, 3, 7, 7, 0 };
    for (int k = 0; k < 20 * 4; k++) {
        WCHAR p[MAX_PATH] = L""; char a[MAX_PATH]; HANDLE h = NULL; int i = k / 4;
        CHECK(CopyFileW(dll, in_dir(f, L"u.dll"), FALSE) && put(in_dir(p, L"u.txt"), "hello", 5) && put(in_dir(p, L"e.txt"), "", 0), "files");
        if (!bs[i].file) p[0] = 0; else if (i == 16 || i == 18) wcscpy(p, bs[i].file); else if (i == 11) wcscpy(p, g_dir); else in_dir(p, bs[i].file);
        SetFileAttributesW(f, bs[i].at ? bs[i].at : FILE_ATTRIBUTE_NORMAL);
        if (bs[i].held) CHECK((h = CreateFileW(p, bs[i].held == 5 ? GENERIC_WRITE : bs[i].held == 6 ? FILE_READ_ATTRIBUTES : GENERIC_READ, share[bs[i].held], NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE, "%s", bs[i].n);
        WideCharToMultiByte(CP_ACP, 0, p, -1, a, MAX_PATH, NULL, NULL);
        SetLastError(0);
        HANDLE u = k & 1 ? BeginUpdateResourceA(i == 13 ? NULL : a, k & 2) : BeginUpdateResourceW(i == 13 ? NULL : p, k & 2);
        DWORD e = GetLastError();
        CHECK(!u == !!bs[i].e && e == bs[i].e, "BeginUpdateResource%c.%s%s: %lu, not %lu", k & 1 ? 'A' : 'W', bs[i].n, k & 2 ? ".delete_existing" : "", (unsigned long)e, (unsigned long)bs[i].e);
        if (u) CHECK(EndUpdateResourceW(u, TRUE), "%s: discard", bs[i].n);
        if (h) CloseHandle(h);
        CHECK(holds(f, old, n), "%s: the file stays as it is", bs[i].n);
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(f); DeleteFileW(in_dir(p, L"u.txt")); DeleteFileW(in_dir(p, L"e.txt"));
    }
    free(old);
    /* a byte stream keeps its file as Windows does (it passes mfplat:mfplat, mfplat.c:3436-3492) */
    HRESULT (WINAPI *create)(DWORD, DWORD, DWORD, LPCWSTR, IUnknown **) = proc("mfplat", "MFCreateFile");
    IUnknown *s1 = NULL, *s2 = NULL;
    const HRESULT held32 = HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION);
    in_dir(f, L"s.bin"); put(f, OLD, sizeof OLD - 1);
    CHECK(create(1, 0, 0, f, &s1) == S_OK && opens(f, GENERIC_READ, 7) == 0 && opens(f, GENERIC_WRITE, 0) == 32, "a stream that reads: others may read");
    HRESULT h1 = create(1, 0, 0, f, &s2);
    if (h1 == S_OK) s2->lpVtbl->Release(s2);
    HRESULT h2 = create(2, 0, 0, f, &s2), h3 = create(3, 0, 0, f, &s2);
    CHECK(h1 == S_OK && h2 == held32 && h3 == held32, "MFCreateFile again, to read %#lx, to write %#lx, both %#lx", (unsigned long)h1, (unsigned long)h2, (unsigned long)h3);
    CHECK(DeleteFileW(f), "DeleteFile while a stream reads");
    s1->lpVtbl->Release(s1);
    CHECK(create(2, 1 /* MF_OPENMODE_FAIL_IF_EXIST */, 0, f, &s1) == S_OK && opens(f, GENERIC_READ, 7) == 0 && opens(f, GENERIC_READ, 1) == 32, "a stream that writes: others may read if they share writing");
    h1 = create(1, 0, 0, f, &s2); h2 = create(2, 0, MF_FILEFLAGS_ALLOW_WRITE_SHARING, f, &s2);
    CHECK(h1 == held32 && h2 == held32, "MFCreateFile again, to read %#lx, to write %#lx", (unsigned long)h1, (unsigned long)h2);
    s1->lpVtbl->Release(s1);
    CHECK(create(1, 0, 0, f, &s1) == S_OK, "MFCreateFile once the stream is gone");
    s1->lpVtbl->Release(s1);
    swprintf(g, MAX_PATH, L"file://%ls", f);
    CHECK(FAILED(create(1, 0, 0, g, &s1)), "MFCreateFile of a file: URL");
    /* win26100 sweep176 q1440.mf.*: per holder the last digit of the error; then what others can do */
    static const struct { const char *n, *held, *others; } mf[] = {
        { "MFCreateFile.READ", "0002222200220", "0002222200" }, { "MFCreateFile.READ.ALLOW_WRITE_SHARING", "0002000200000", "0002222200" },
        { "MFCreateFile.WRITE", "0022222222225", "2002222200" }, { "MFCreateFile.WRITE.ALLOW_WRITE_SHARING", "0022002222225", "2002222200" },
        { "MFCreateFile.READWRITE", "0022222222225", "2002222200" }, { "CreateObjectFromURL.BYTESTREAM", "0002000200000", "0002222200" } };
    static const struct { const char *n; DWORD acc, share; } mh[] = { { "nobody", 0, 0 }, { "read_share_all", GENERIC_READ, 7 }, { "read_share_read", GENERIC_READ, 1 }, { "read_share_0", GENERIC_READ, 0 },
        { "write_share_all", GENERIC_WRITE, 7 }, { "write_share_read_write", GENERIC_WRITE, 3 }, { "write_share_read", GENERIC_WRITE, 1 }, { "write_share_0", GENERIC_WRITE, 0 },
        { "MFCreateFile_READ", 1, 0 }, { "MFCreateFile_READ_ALLOW", 1, 1 }, { "MFCreateFile_WRITE", 1, 2 }, { "MFCreateFile_WRITE_ALLOW", 1, 3 }, { "read_only_file", 2, 0 } };
    static const struct { DWORD acc, share; } mo[] = { { GENERIC_READ, 1 }, { GENERIC_READ, 3 }, { GENERIC_READ, 7 }, { GENERIC_READ, 0 }, { GENERIC_WRITE, 1 }, { GENERIC_WRITE, 2 }, { GENERIC_WRITE, 3 }, { GENERIC_WRITE, 7 }, { DELETE, 7 }, { DELETE, 3 } };
    for (int k = 0; k < 6; k++) for (int i = 0; i < 13; i++) {
        HANDLE q = INVALID_HANDLE_VALUE; IUnknown *o = NULL; HRESULT oh = 0, hr = 0;
        if (mh[i].acc > 2) { q = CreateFileW(f, mh[i].acc, mh[i].share, NULL, OPEN_EXISTING, 0, NULL); CHECK(q != INVALID_HANDLE_VALUE, "%s", mh[i].n); }
        else if (mh[i].acc == 1) { o = mf_open((int)mh[i].share, f, &oh); CHECK(!oh, "%s: %#lx", mh[i].n, (unsigned long)oh); }
        else if (mh[i].acc == 2) SetFileAttributesW(f, FILE_ATTRIBUTE_READONLY);
        IUnknown *u = mf_open(k, f, &hr);
        HRESULT want = mf[k].held[i] == '0' ? S_OK : mf[k].held[i] == '2' ? held32 : E_ACCESSDENIED;
        CHECK(hr == want, "%s.file_held_by_%s: %#lx, not %#lx", mf[k].n, mh[i].n, (unsigned long)hr, (unsigned long)want);
        for (int j = 0; !i && u && j < 10; j++) {
            DWORD e = opens(f, mo[j].acc, mo[j].share);
            CHECK(e == (mf[k].others[j] == '2' ? 32u : 0u), "%s: others while it is open: %#lx/%lu: %lu", mf[k].n, (unsigned long)mo[j].acc, (unsigned long)mo[j].share, (unsigned long)e);
        }
        if (u) u->lpVtbl->Release(u);
        if (o) o->lpVtbl->Release(o);
        if (q != INVALID_HANDLE_VALUE) CloseHandle(q);
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL);
    }
    DeleteFileW(f);
    /* a held file keeps its name */
    UINT (WINAPI *ren)(LPCWSTR, LPCWSTR, void *, DWORD) = proc("winmm", "mmioRenameW");
    in_dir(f, L"a.wav"); in_dir(g, L"b.wav");
    put(f, OLD, sizeof OLD - 1);
    HANDLE h = CreateFileW(f, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    UINT r = ren(f, g, NULL, 0);
    CloseHandle(h);
    CHECK(r && there(f) && !there(g), "mmioRename of a held file: %u", r);
    CHECK(!ren(f, g, NULL, 0) && !there(f) && there(g), "mmioRename");
    DeleteFileW(f); DeleteFileW(g);
}

static int child_db(const WCHAR *f, int m)
{
    MSIHANDLE db = 0;
    HANDLE up = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesUp"), go = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesGo");
    if (MsiOpenDatabaseW(f, MODE(m), &db)) return 1;
    SetEvent(up);
    WaitForSingleObject(go, 30000);
    ExitProcess(0);
}
static int child_lock(const WCHAR *f)
{
    HANDLE up = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesUp"), go = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesGo");
    lock_range(f, 2, 1);
    SetEvent(up);
    WaitForSingleObject(go, 30000);
    ExitProcess(0);
}
static int child_wait(const WCHAR *f)   /* a waiting thread is terminated; then this one waits */
{
    HANDLE up = CreateEventW(NULL, FALSE, FALSE, L"HeldFilesUp");
    wcscpy(g_ini, f);
    HANDLE t = CreateThread(NULL, 0, ini_writer, (void *)L"never", 0, NULL);
    if (WaitForSingleObject(t, 100) != WAIT_TIMEOUT || !TerminateThread(t, 7) || WaitForSingleObject(t, 5000) != WAIT_OBJECT_0) return 1;
    SetEvent(up);
    return WritePrivateProfileStringW(L"s", L"k", L"never", f);
}
static void bench(int what, int n)
{
    WCHAR f[MAX_PATH];
    LARGE_INTEGER q, a, b;
    QueryPerformanceFrequency(&q);
    if (what == 0) {   /* a profile of 60 KB */
        in_dir(f, L"b.icm");
        HPROFILE h = icm_open(f, PROFILE_READWRITE, 0, CREATE_ALWAYS);
        SetColorProfileElementSize(h, 0x54657374, 60000);
        CloseColorProfile(h);
    } else if (what == 1) { in_dir(g_ini, L"b.ini"); put(g_ini, "[s]\r\nk=old\r\n", 12); }
    else {
        MSIHANDLE db = 0;
        in_dir(f, L"b.msi");
        MsiOpenDatabaseW(f, MSIDBOPEN_CREATE, &db); table(db, L"T");
        for (int i = 0; i < 100; i++) { WCHAR s[100]; swprintf(s, 100, L"INSERT INTO `T` (`A`, `B`) VALUES (%d, 'v%d')", i, i); sql(db, s); }
        MsiDatabaseCommit(db); MsiCloseHandle(db);
    }
    QueryPerformanceCounter(&a);
    for (int i = 0; i < n; i++) {
        if (what == 0) CloseColorProfile(icm_open(f, PROFILE_READ, FILE_SHARE_READ, OPEN_EXISTING));
        else if (what == 1) WritePrivateProfileStringW(L"s", L"k", i & 1 ? L"one" : L"two", g_ini);
        else {
            MSIHANDLE db = 0;
            MsiOpenDatabaseW(f, MSIDBOPEN_READONLY, &db);
            for (int k = 0; k < 100; k++) { WCHAR s[100]; swprintf(s, 100, L"SELECT `B` FROM `T` WHERE `A` = %d", k); sql(db, s); }
            MsiCloseHandle(db);
        }
    }
    QueryPerformanceCounter(&b);
    printf("%s x %d: %.2f ms\n", what == 0 ? "OpenColorProfile" : what == 1 ? "WritePrivateProfileString" : "MsiOpenDatabase and 100 queries", n,
           (double)(b.QuadPart - a.QuadPart) * 1000 / (double)q.QuadPart);
    DeleteFileW(what == 1 ? g_ini : f);
}

int wmain(int argc, WCHAR **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc > 3 && !wcscmp(argv[1], L"db")) return child_db(argv[2], _wtoi(argv[3]));
    if (argc > 2 && !wcscmp(argv[1], L"lock")) return child_lock(argv[2]);
    if (argc > 3 && !wcscmp(argv[1], L"commit")) return child_commits(argv[2], _wtoi(argv[3]));
    if (argc > 2 && !wcscmp(argv[1], L"wait")) return child_wait(argv[2]);
    if (argc > 3 && !wcscmp(argv[1], L"count")) return child_count(argv[2], _wtoi(argv[3]));
    if (argc > 3 && !wcscmp(argv[1], L"put")) { char t[80]; return !put(argv[2], t, sprintf(t, "%ls", argv[3])); }
    if (argc > 3 && !wcscmp(argv[1], L"others")) return child_others(argv[2], argv[3]);
    if (argc > 2 && !wcscmp(argv[1], L"pending")) {
        test_pending(_wtoi(argv[2]));
        if (!g_fail) printf("TEST_HELD_FILES_1440 PENDING %ls OK\n", argv[2]);
        return g_fail != 0;
    }
    swprintf(g_dir, MAX_PATH, L"C:\\heldfiles%lu", (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(g_dir, NULL), "folder");
    if (argc > 3 && !wcscmp(argv[1], L"bench")) bench(_wtoi(argv[2]), _wtoi(argv[3]));
    else if (argc > 1 && !wcscmp(argv[1], L"stages")) test_stages();
    else if (argc > 1 && !wcscmp(argv[1], L"names")) test_names();
    else if (argc > 1 && !wcscmp(argv[1], L"core")) {
        test_icm();
        test_ini();
        test_siblings();
        test_ktm();
    } else if (argc > 1 && !wcscmp(argv[1], L"msi_db")) {
        test_msi_open();
        test_msi_held();
        test_msi_left();
        test_msi_direct();
        test_msi_savers();
    } else if (argc > 1 && !wcscmp(argv[1], L"msi_kill")) {
        test_msi_killed();
        test_msi_install();
    } else if (argc > 1 && !wcscmp(argv[1], L"msi_count1")) {
        test_msi_counted(0);
    } else if (argc > 1 && !wcscmp(argv[1], L"msi_count2")) {
        test_msi_counted(1);
    } else {
        test_icm();
        test_ini();
        test_msi_open();
        test_msi_held();
        test_msi_left();
        test_msi_direct();
        test_msi_killed();
        test_msi_counted(-1);
        test_msi_savers();
        test_msi_install();
        test_siblings();
        test_ktm();
    }
    if (!RemoveDirectoryW(g_dir)) {
        WCHAR all[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(in_dir(all, L"*"), &fd);
        do CHECK(fd.cFileName[0] == L'.', "left in the folder: %ls", fd.cFileName); while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (g_fail) printf("TEST_HELD_FILES_1440 FAILED: %d of %d\n", g_fail, g_checks);
    else printf("TEST_HELD_FILES_1440 OK (%d checks)\n", g_checks);
    return g_fail != 0;
}
