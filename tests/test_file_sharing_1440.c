/* Share modes of files between processes (src/share.cpp, src/spawn.cpp).
 * argv: calls     opening and closing a file that nobody else has open, while another process runs: host calls per file
 *                 (tests/file_calls.c counts them)
 *       rules     every access and share mode in one process against every one in another, as IoCheckShareAccess decides;
 *                 the locks of a killed process are gone
 *       errors    a move that the host refuses gives the Windows error of its reason
 *       inherit   an inherited handle keeps its file busy from CreateProcess on, whatever the parent closes, and no longer
 *                 than the child has it; a program file cannot be deleted or written from CreateProcess on
 *       undo      who takes a deletion back: two handles, in one and in two processes, as recorded (sweep309 q1440.undo.*)
 *       stage     a file of a transaction that an open handle is to delete, as recorded (sweep309 q1440.stage.*)
 *       child ... the other process */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "linux_id.h"

static int g_fail;
#define CHECK(cond, fmt, ...) do { DWORD gle_ = GetLastError(); if (!(cond)) { if (g_fail++ < 20) \
    fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)gle_); } } while (0)

static WCHAR g_dir[MAX_PATH], g_self[MAX_PATH];
static const WCHAR *in_dir(WCHAR *p, const WCHAR *n) { swprintf(p, MAX_PATH, L"%ls\\%ls", g_dir, n); return p; }
static BOOL put(const WCHAR *p)
{
    DWORD w = 0;
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, "data", 4, &w, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}
/* the error of an open, 0: it can be opened */
static DWORD try_open(const WCHAR *p, DWORD access, DWORD share)
{
    HANDLE h = CreateFileW(p, access, share, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    CloseHandle(h);
    return 0;
}
static HANDLE start(const WCHAR *exe, const WCHAR *args, BOOL inherit, DWORD flags)
{
    WCHAR cmd[2 * MAX_PATH];
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" child %ls", exe, args);
    if (!CreateProcessW(exe, cmd, NULL, NULL, inherit, flags, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static void ends(HANDLE p, DWORD want)
{
    DWORD code = 0;
    CHECK(WaitForSingleObject(p, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(p, &code) && code == want, "child ended with %lu, not %lu", code, want);
    CloseHandle(p);
}
/* the other process has set the event, or has ended without it */
static BOOL came(HANDLE ev, HANDLE process)
{
    HANDLE h[2] = { ev, process };
    return WaitForMultipleObjects(2, h, FALSE, 20000) == WAIT_OBJECT_0;
}
static HANDLE event(const WCHAR *what)
{
    WCHAR n[64];
    swprintf(n, 64, L"Local\\tt_fshare_%ls_%lu", what, GetCurrentProcessId());
    return CreateEventW(NULL, FALSE, FALSE, n);
}
/* the same event in the child, by the parent's process id */
static HANDLE event_of(const WCHAR *what, const WCHAR *pid)
{
    WCHAR n[64];
    swprintf(n, 64, L"Local\\tt_fshare_%ls_%ls", what, pid);
    return OpenEventW(EVENT_ALL_ACCESS, FALSE, n);
}

static void calls(void)
{
    enum { N = 600 };
    static HANDLE h[N];
    WCHAR p[MAX_PATH], n[32], args[64];
    char to[MAX_PATH], win[MAX_PATH + 32];
    volatile LONG *count = NULL;
    HANDLE up = event(L"up"), go = event(L"go");
    swprintf(args, 64, L"wait %lu", GetCurrentProcessId());
    HANDLE other = start(g_self, args, FALSE, 0);   /* (a session has its service processes: never alone) */
    CHECK(other && came(up, other), "the other process");
    if (GetEnvironmentVariableA("TT_FILE_CALLS", to, sizeof to)) {
        snprintf(win, sizeof win, "Z:%s.%lu", to, linux_id(GetCurrentProcessId())   /* file_calls.c names it by getpid() */);
        HANDLE f = CreateFileA(win, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, NULL);
        count = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    }
    CHECK(count, "TT_FILE_CALLS and LD_PRELOAD=file_calls.so");
    if (!count) return;
    for (int i = 0; i < N; i++) { swprintf(n, 32, L"f%03d", i); CHECK(put(in_dir(p, n)), "%ls", p); }
    LONG a = *count;
    CHECK(a != 0, "nothing is counted");
    for (int i = 0; i < N; i++) { swprintf(n, 32, L"f%03d", i); CHECK(!try_open(in_dir(p, n), GENERIC_READ, FILE_SHARE_READ), "%ls", p); }
    LONG each = *count - a;
    /* open, stat and close of the file, and six for its share mode: lock, ask, enter, unlock; lock, all gone */
    CHECK(each <= 10 * N, "one after another: %.1f host calls for each file", (double)each / N);
    a = *count;
    for (int i = 0; i < N; i++) { swprintf(n, 32, L"f%03d", i); h[i] = CreateFileW(in_dir(p, n), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); }
    for (int i = 0; i < N; i++) CHECK(h[i] != INVALID_HANDLE_VALUE && CloseHandle(h[i]), "file %d", i);
    LONG together = *count - a;
    CHECK(together <= 10 * N, "all open: %.1f host calls for each file", (double)together / N);
    HANDLE keep = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    a = *count;
    for (int i = 0; i < N; i++) CHECK(!try_open(p, GENERIC_READ, FILE_SHARE_READ), "%ls again", p);
    LONG again = *count - a;
    CHECK(again <= 5 * N, "open here already: %.1f host calls for each file", (double)again / N);
    CloseHandle(keep);
    printf("host calls for an open and a close: %.1f, with %d files open %.1f, of a file that is open %.1f\n",
           (double)each / N, N, (double)together / N, (double)again / N);
    SetEvent(go);
    ends(other, 0);
}

static const DWORD RIGHTS[3] = { FILE_READ_DATA, FILE_WRITE_DATA, DELETE };
static DWORD access_of(int bits)
{
    DWORD a = FILE_READ_ATTRIBUTES;
    for (int b = 0; b < 3; b++) if (bits >> b & 1) a |= RIGHTS[b];
    return a;
}
static int refused(int acc, int share, int acc2, int share2)   /* an open with no such right neither blocks nor is blocked */
{
    return acc && acc2 && ((acc & ~share2) || (acc2 & ~share));
}
static void rules(void)
{
    WCHAR p[MAX_PATH], args[2 * MAX_PATH];
    HANDLE up = event(L"up"), go = event(L"go");
    CHECK(put(in_dir(p, L"rules")), "%ls", p);
    swprintf(args, 2 * MAX_PATH, L"modes %lu \"%ls\"", GetCurrentProcessId(), p);
    HANDLE other = start(g_self, args, FALSE, 0);
    for (int i = 0; i < 64; i++) {
        CHECK(came(up, other), "mode %d", i);
        for (int j = 0; j < 64; j++) {
            DWORD e = try_open(p, access_of(j >> 3), j & 7), want = refused(i >> 3, i & 7, j >> 3, j & 7) ? ERROR_SHARING_VIOLATION : 0;
            CHECK(e == want, "there access %d share %d, here access %d share %d: error %lu, not %lu", i >> 3, i & 7, j >> 3, j & 7, e, want);
        }
        SetEvent(go);
    }
    /* now it has the file to itself and is killed */
    CHECK(came(up, other), "the last mode");
    CHECK(try_open(p, GENERIC_READ, 7) == ERROR_SHARING_VIOLATION, "%ls is the other process' alone", p);
    TerminateProcess(other, 7);
    ends(other, 7);
    CHECK(!try_open(p, GENERIC_READ | GENERIC_WRITE | DELETE, 0), "%ls after its process was killed", p);
}

static void errors(void)
{
    static const struct { int host; DWORD win; } E[] = {   /* the numbers of x86 Linux */
        { 28 /* ENOSPC */, ERROR_DISK_FULL }, { 122 /* EDQUOT */, ERROR_DISK_FULL }, { 13 /* EACCES */, ERROR_ACCESS_DENIED },
        { 1 /* EPERM */, ERROR_ACCESS_DENIED }, { 30 /* EROFS */, ERROR_ACCESS_DENIED }, { 5 /* EIO */, ERROR_IO_DEVICE },
        { 12 /* ENOMEM */, ERROR_NOT_ENOUGH_MEMORY }, { 31 /* EMLINK */, ERROR_TOO_MANY_LINKS }, { 18 /* EXDEV */, ERROR_NOT_SAME_DEVICE },
        { 16 /* EBUSY */, ERROR_SHARING_VIOLATION }, { 2 /* ENOENT */, ERROR_PATH_NOT_FOUND },
    };
    WCHAR a[MAX_PATH], b[MAX_PATH], n[32];
    CHECK(put(in_dir(a, L"from")), "%ls", a);
    for (int over = 0; over < 2; over++)
        for (size_t i = 0; i < sizeof E / sizeof *E; i++) {
            swprintf(n, 32, L"hosterr%d.txt", E[i].host);
            in_dir(b, n);
            if (over) CHECK(put(b), "%ls", b);
            SetLastError(0);
            BOOL r = MoveFileExW(a, b, over ? MOVEFILE_REPLACE_EXISTING : 0);
            CHECK(!r && GetLastError() == E[i].win, "MoveFileEx, host error %d, over %d: %d, not %lu", E[i].host, over, r, E[i].win);
            HANDLE h = CreateFileW(a, DELETE, 7, NULL, OPEN_EXISTING, 0, NULL);
            struct { FILE_RENAME_INFO i; WCHAR more[MAX_PATH]; } ri = { 0 };
            ri.i.ReplaceIfExists = over;
            ri.i.FileNameLength = (DWORD)wcslen(b) * 2;
            memcpy(ri.i.FileName, b, ri.i.FileNameLength);
            r = SetFileInformationByHandle(h, FileRenameInfo, &ri, sizeof ri);
            CHECK(!r && GetLastError() == E[i].win, "FileRenameInfo, host error %d, over %d: %d, not %lu", E[i].host, over, r, E[i].win);
            CloseHandle(h);
            CHECK(GetFileAttributesW(a) != INVALID_FILE_ATTRIBUTES, "%ls is gone", a);
            if (over) { CHECK(GetFileAttributesW(b) != INVALID_FILE_ATTRIBUTES, "%ls is gone", b); DeleteFileW(b); }
        }
}

/* p is open in a process that has just been made, for reading and shared for reading; exe is its program */
static void busy(const WCHAR *p, const WCHAR *exe, const char *when)
{
    CHECK(try_open(p, GENERIC_WRITE, 7) == ERROR_SHARING_VIOLATION, "%s: its file written", when);
    CHECK(try_open(p, GENERIC_READ, 0) == ERROR_SHARING_VIOLATION, "%s: its file opened by one alone", when);
    CHECK(!DeleteFileW(p) && GetLastError() == ERROR_SHARING_VIOLATION, "%s: its file deleted", when);
    CHECK(!try_open(p, GENERIC_READ, FILE_SHARE_READ), "%s: its file read", when);
    CHECK(!DeleteFileW(exe) && GetLastError() == ERROR_ACCESS_DENIED, "%s: its program file deleted", when);   /* (sweep215) */
    CHECK(try_open(exe, GENERIC_WRITE, 7) == ERROR_SHARING_VIOLATION, "%s: its program file written", when);
}
static void inherit(void)
{
    WCHAR p[MAX_PATH], exe[MAX_PATH], args[2 * MAX_PATH];
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE up = event(L"up"), go = event(L"go");
    CHECK(put(in_dir(p, L"held")), "%ls", p);
    CHECK(CopyFileW(g_self, in_dir(exe, L"prog.exe"), FALSE), "%ls", exe);

    /* the child's is the only handle from here on */
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, 0, NULL);
    swprintf(args, 64, L"handle %lu %lu", GetCurrentProcessId(), (unsigned long)(ULONG_PTR)h);
    HANDLE c = start(exe, args, TRUE, 0);
    CHECK(c, "%ls", exe);
    CloseHandle(h);
    busy(p, exe, "a process that has just started");
    CHECK(came(up, c), "the child has its handle");
    busy(p, exe, "a process that runs");
    SetEvent(go);
    CHECK(came(up, c), "the child has closed it");
    CHECK(!try_open(p, GENERIC_READ | GENERIC_WRITE | DELETE, 0), "the child runs and has closed its handle");
    SetEvent(go);
    ends(c, 0);

    /* DELETE_ON_CLOSE: the file goes with the last handle, the child's */
    h = CreateFileW(p, GENERIC_READ | DELETE, 7, &sa, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "delete on close");
    swprintf(args, 64, L"handle %lu %lu", GetCurrentProcessId(), (unsigned long)(ULONG_PTR)h);
    c = start(exe, args, TRUE, 0);
    CloseHandle(h);
    CHECK(came(up, c), "the child could read its handle");
    SetEvent(go);
    CHECK(came(up, c), "the child has closed it");
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES, "%ls is still there", p);
    SetEvent(go);
    ends(c, 0);

    /* a child that is killed before it could do anything leaves nothing locked */
    CHECK(put(p), "%ls", p);
    h = CreateFileW(p, GENERIC_READ, 0, &sa, OPEN_EXISTING, 0, NULL);
    c = start(exe, L"none", TRUE, 0);
    CloseHandle(h);
    TerminateProcess(c, 9);
    ends(c, 9);
    CHECK(!try_open(p, GENERIC_READ | GENERIC_WRITE | DELETE, 0), "a file whose process was killed at its start");

    /* a launcher that ends at once; what it started never runs */
    swprintf(args, 2 * MAX_PATH, L"launch %lu \"%ls\" \"%ls\"", GetCurrentProcessId(), p, exe);
    c = start(g_self, args, FALSE, 0);
    DWORD pid = 0;
    CHECK(WaitForSingleObject(c, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(c, &pid) && pid, "the launcher ended with %lu", pid);
    CloseHandle(c);
    c = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    CHECK(c, "the process %lu", pid);
    busy(p, exe, "a suspended process whose parent has ended");
    TerminateProcess(c, 9);
    WaitForSingleObject(c, 20000);
    CloseHandle(c);
    CHECK(!try_open(p, GENERIC_READ | GENERIC_WRITE | DELETE, 0), "a file whose suspended process was killed");
    CHECK(DeleteFileW(exe), "the program file after its processes have ended");
}

/* ---- undo. The second handle, here or in the other process */
enum { OPEN, SET_TRUE, SET_FALSE, EX_0, EX_DELETE, EX_POSIX, PENDING, CLOSE, QUIT };
struct order { int op; WCHAR path[MAX_PATH]; int r; };
static BOOL set(HANDLE h, int op)
{
    BOOLEAN on = op == SET_TRUE;
    DWORD ex = op == EX_DELETE ? 1 : op == EX_POSIX ? 3 : 0;
    return op <= SET_FALSE ? SetFileInformationByHandle(h, FileDispositionInfo, &on, sizeof on)
                           : SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21 /* FileDispositionInfoEx */, &ex, sizeof ex);
}
static void perform(struct order *o)
{
    static HANDLE h;
    FILE_STANDARD_INFO si = { 0 };
    if (o->op == OPEN) o->r = (h = CreateFileW(o->path, GENERIC_READ | DELETE, 7, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE;
    else if (o->op == PENDING) o->r = GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si) ? si.DeletePending : -1;
    else o->r = o->op == CLOSE ? CloseHandle(h) : set(h, o->op);
}
static struct order *g_order;
static HANDLE g_up, g_go, g_other;   /* g_other NULL: this process does it */
static int second(int op)
{
    g_order->op = op;
    if (!g_other) perform(g_order);
    else { SetEvent(g_go); if (op != QUIT) CHECK(came(g_up, g_other), "the other process"); }
    return g_order->r;
}
static int there(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static HANDLE first_of_two(const WCHAR *p, int del)   /* the second handle is open too then */
{
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, del ? 0 : FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%ls", p);
    wcscpy(g_order->path, p);
    CHECK(second(OPEN), "%ls again", p);
    if (del) CHECK(set(h, del), "deletion %d", del);
    return h;
}
static void undo(void)
{
    static const int del[4] = { SET_TRUE, EX_DELETE, EX_POSIX, 0 /* FILE_FLAG_DELETE_ON_CLOSE */ };
    static const char *const then[6] = { "nothing", "second FALSE", "second Ex 0", "first FALSE", "first Ex 0", "second Ex DELETE then FALSE" };
    WCHAR p[MAX_PATH], args[64], n[32];
    HANDLE m, h;
    g_up = event(L"up"); g_go = event(L"go");
    swprintf(n, 32, L"tt_fshare_%lu", GetCurrentProcessId());
    m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *g_order, n);
    g_order = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    swprintf(args, 64, L"orders %lu", GetCurrentProcessId());
    for (int two = 0; two < 2; two++) {
        if (two) g_other = start(g_self, args, FALSE, 0);
        for (int i = 0; i < 4; i++) for (int k = 0; k < 6; k++) for (int c = 0; c < 2; c++) {
            swprintf(n, 32, L"u%d%d%d%d", two, i, k, c);
            h = first_of_two(in_dir(p, n), del[i]);
            CHECK(k == 0 || (k == 1 ? second(SET_FALSE) : k == 2 ? second(EX_0) : k == 3 ? set(h, SET_FALSE) : k == 4 ? set(h, EX_0)
                             : second(EX_DELETE) && second(SET_FALSE)), "%ls: %s", n, then[k]);
            const int goes = i < 3 && !k, one = i < 3 ? !goes : c, both = i < 3 && !goes;   /* DELETE_ON_CLOSE cannot be taken back */
            const int pending = second(PENDING), e = (int)try_open(p, GENERIC_READ, 7);
            if (c) second(CLOSE); else CloseHandle(h);
            const int after_one = there(p);
            if (c) CloseHandle(h); else second(CLOSE);
            CHECK(pending == goes && e == (goes ? 5 : 0) && after_one == one && there(p) == both,
                  "%s, deletion %d, then %s, the %s closes first: DeletePending %d, a new open %d, there %d and %d; not %d, %d, %d and %d", two ? "two processes" : "one process",
                  i, then[k], c ? "second" : "first", pending, e, after_one, there(p), goes, goes ? 5 : 0, one, both);
        }
        /* the state is the file's: what was taken back does not come again with a later deletion, nor after the first handle is gone
         * (no recording for these orders; they follow from the rows above) */
        h = first_of_two(in_dir(p, two ? L"later1" : L"later0"), EX_POSIX);
        CHECK(second(SET_FALSE) && second(SET_TRUE) && CloseHandle(h) && second(SET_FALSE) && second(CLOSE), "POSIX, FALSE, TRUE, the first closes, FALSE: %lu", GetLastError());
        CHECK(there(p), "%d: POSIX, FALSE, TRUE, the first closes, FALSE: the file is gone", two);
        h = first_of_two(in_dir(p, two ? L"closed1" : L"closed0"), 0);
        CHECK(CloseHandle(h) && second(SET_FALSE) && second(CLOSE), "DELETE_ON_CLOSE closed, FALSE: %lu", GetLastError());
        CHECK(there(p), "%d: DELETE_ON_CLOSE closed, FALSE: the file is gone", two);
    }
    second(QUIT);
    ends(g_other, 0);
}

/* ---- stage: DELETE of a transacted handle, MoveFileTransacted, and the end of both in either order */
static void stage(void)
{
    HMODULE ktm = LoadLibraryW(L"ktmw32.dll"), k32 = GetModuleHandleW(L"kernel32.dll");
    HANDLE (WINAPI *create)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR) = (void *)GetProcAddress(ktm, "CreateTransaction");
    BOOL (WINAPI *commit)(HANDLE) = (void *)GetProcAddress(ktm, "CommitTransaction"), (WINAPI *rollback)(HANDLE) = (void *)GetProcAddress(ktm, "RollbackTransaction");
    HANDLE (WINAPI *open)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, void *, void *) = (void *)GetProcAddress(k32, "CreateFileTransactedW");
    BOOL (WINAPI *move)(LPCWSTR, LPCWSTR, void *, void *, DWORD, HANDLE) = (void *)GetProcAddress(k32, "MoveFileTransactedW");
    BOOL (WINAPI *attrs)(LPCWSTR, int, void *, HANDLE) = (void *)GetProcAddress(k32, "GetFileAttributesTransactedW");
    static const char *const how[4] = { "nothing open", "DELETE_ON_CLOSE", "FileDispositionInfo", "Ex POSIX" }, *const end[3] = { "closed, commit", "commit, closed", "closed, rollback" };
    /* inside after the move, inside after the close, outside after the end, outside after the close: 1 the old name, 2 the new one, - not asked */
    static const char *const want[2][4][3] = {
        { { "2-2-", "2-2-", "2-0-" }, { "200-", "2-22", "200-" }, { "000-", "0-11", "000-" }, { "222-", "2-22", "220-" } },
        { { "2-2-", "2-2-", "2-1-" }, { "200-", "2-22", "201-" }, { "000-", "0-11", "001-" }, { "222-", "2-22", "221-" } } };
    WCHAR a[MAX_PATH], b[MAX_PATH];
    in_dir(a, L"sa"); in_dir(b, L"sb");
    for (int made = 0; made < 2; made++) for (int i = 0; i < 4; i++) for (int c = 0; c < 3; c++) {
        WIN32_FILE_ATTRIBUTE_DATA d;
        char got[5] = "----";
        if (made) CHECK(put(a), "%ls", a);
        HANDLE t = create(NULL, NULL, 0, 0, 0, 0, NULL), h = open(a, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, OPEN_ALWAYS, i == 1 ? FILE_FLAG_DELETE_ON_CLOSE : 0, NULL, t, NULL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileTransactedW");
        if (!i) { CloseHandle(h); h = NULL; }
        if (i == 2) CHECK(set(h, SET_TRUE), "FileDispositionInfo");
        if (i == 3) CHECK(!set(h, EX_POSIX) && GetLastError() == 6800 /* ERROR_TRANSACTIONAL_CONFLICT */, "FileDispositionInfoEx with POSIX semantics");
        SetLastError(0);
        BOOL ok = move(a, b, NULL, NULL, 0, t);
        CHECK(ok == (i != 2) && (ok || GetLastError() == 5), "%d %s, %s: MoveFileTransacted %d", made, how[i], end[c], ok);
        got[0] = (char)('0' + attrs(a, 0, &d, t) + 2 * attrs(b, 0, &d, t));
        if (h && c != 1) { CHECK(CloseHandle(h), "CloseHandle"); h = NULL; got[1] = (char)('0' + attrs(a, 0, &d, t) + 2 * attrs(b, 0, &d, t)); }
        CHECK(c == 2 ? rollback(t) : commit(t), "%d %s, %s: the end of the transaction", made, how[i], end[c]);
        got[2] = (char)('0' + there(a) + 2 * there(b));
        if (h) { CHECK(CloseHandle(h), "CloseHandle"); got[3] = (char)('0' + there(a) + 2 * there(b)); }
        CHECK(!strcmp(got, want[made][i][c]), "%d %s, %s: %s, not %s", made, how[i], end[c], got, want[made][i][c]);
        CloseHandle(t); DeleteFileW(a); DeleteFileW(b);
    }
}

static int child(int argc, WCHAR **argv)
{
    if (argc < 4) return 0;
    if (!wcscmp(argv[2], L"launch")) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        CreateFileW(argv[4], GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, 0, NULL);
        HANDLE c = start(argv[5], L"none", TRUE, CREATE_SUSPENDED);
        return c ? (int)GetProcessId(c) : 0;
    }
    HANDLE up = event_of(L"up", argv[3]), go = event_of(L"go", argv[3]);
    if (!up || !go) return 50;
    if (!wcscmp(argv[2], L"wait")) {
        SetEvent(up);
        return WaitForSingleObject(go, 20000) ? 51 : 0;
    }
    if (!wcscmp(argv[2], L"orders")) {
        WCHAR n[32];
        swprintf(n, 32, L"tt_fshare_%ls", argv[3]);
        struct order *o = MapViewOfFile(OpenFileMappingW(FILE_MAP_WRITE, FALSE, n), FILE_MAP_WRITE, 0, 0, 0);
        while (o) {
            if (WaitForSingleObject(go, 20000)) return 57;
            if (o->op == QUIT) return 0;
            perform(o);
            SetEvent(up);
        }
        return 58;
    }
    if (!wcscmp(argv[2], L"modes")) {
        for (int i = 0; i <= 64; i++) {
            HANDLE h = CreateFileW(argv[4], i < 64 ? access_of(i >> 3) : GENERIC_READ, i & 7, NULL, OPEN_EXISTING, 0, NULL);
            if (h == INVALID_HANDLE_VALUE) return 100 + i;
            SetEvent(up);
            if (WaitForSingleObject(go, 20000)) return 52;
            CloseHandle(h);
        }
        return 0;
    }
    HANDLE h = (HANDLE)(ULONG_PTR)wcstoul(argv[4], NULL, 10);
    char b[4]; DWORD n = 0;
    if (!ReadFile(h, b, 4, &n, NULL) || n != 4) return 53;
    SetEvent(up);
    if (WaitForSingleObject(go, 20000)) return 54;
    if (!CloseHandle(h)) return 55;
    SetEvent(up);
    return WaitForSingleObject(go, 20000) ? 56 : 0;
}

int wmain(int argc, WCHAR **argv)
{
    WCHAR t[MAX_PATH], p[MAX_PATH];
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc > 2 && !wcscmp(argv[1], L"child")) return child(argc, argv);
    static const struct { const WCHAR *name; void (*run)(void); } PARTS[] = { { L"calls", calls }, { L"rules", rules }, { L"errors", errors }, { L"inherit", inherit }, { L"undo", undo }, { L"stage", stage } };
    GetTempPathW(MAX_PATH, t);
    swprintf(g_dir, MAX_PATH, L"%lstt_fshare_%lu", t, GetCurrentProcessId());
    if (!CreateDirectoryW(g_dir, NULL)) return 2;
    int ran = 0;
    for (size_t i = 0; i < sizeof PARTS / sizeof *PARTS; i++)
        if (argc > 1 && !wcscmp(argv[1], PARTS[i].name)) { PARTS[i].run(); ran = 1; }
    WIN32_FIND_DATAW f;
    HANDLE d = FindFirstFileW(in_dir(p, L"*"), &f);
    if (d != INVALID_HANDLE_VALUE) {
        do if (!(f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW(in_dir(p, f.cFileName)); while (FindNextFileW(d, &f));
        FindClose(d);
    }
    CHECK(RemoveDirectoryW(g_dir), "%ls", g_dir);
    if (ran && !g_fail) printf("FILE SHARING %ls OK\n", argv[1]);
    return ran && !g_fail ? 0 : 1;
}
