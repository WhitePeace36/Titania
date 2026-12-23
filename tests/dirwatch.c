/* Directory change notifications: ReadDirectoryChangesW (sync, event, completion port, completion
 * routine, subtree, renames, cancel, close) and FindFirst/NextChangeNotification. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
static volatile int at;   /* line of the last check begun */
#define CHECK(c) do { at = __LINE__; if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static WCHAR root[MAX_PATH];
static void path(WCHAR *out, const WCHAR *rel) { swprintf(out, MAX_PATH, L"%ls\\%ls", root, rel); }
static void touch(const WCHAR *rel, const char *data)
{
    WCHAR p[MAX_PATH]; path(p, rel);
    HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w; if (data) WriteFile(f, data, (DWORD)strlen(data), &w, NULL);
    CloseHandle(f);
}
/* does the record chain contain (action, name)? */
static int has(const BYTE *buf, DWORD n, DWORD act, const WCHAR *name)
{
    if (!n) return 0;
    for (const FILE_NOTIFY_INFORMATION *r = (const void *)buf;; r = (const void *)((const BYTE *)r + r->NextEntryOffset)) {
        if (r->Action == act && r->FileNameLength == wcslen(name) * 2 && !memcmp(r->FileName, name, r->FileNameLength)) return 1;
        if (!r->NextEntryOffset) return 0;
    }
}
static HANDLE open_dir(BOOL overlapped)
{
    return CreateFileW(root, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS | (overlapped ? FILE_FLAG_OVERLAPPED : 0), NULL);
}

static volatile LONG routine_calls; static DWORD routine_err, routine_bytes;
static void WINAPI routine(DWORD err, DWORD bytes, OVERLAPPED *ov)
{ (void)ov; routine_err = err; routine_bytes = bytes; InterlockedIncrement(&routine_calls); }

static DWORD WINAPI make_later(void *p) { Sleep(100); touch((const WCHAR *)p, "x"); return 0; }

static DWORD WINAPI cancel_io_thread(void *d) { return !CancelIo((HANDLE)d); }

/* name changes in the whole tree, record by record */
static struct { HANDLE d; OVERLAPPED ov; BOOL armed; const BYTE *next; BYTE buf[131072] __attribute__((aligned(8))); } rd;   /* its size is that of the buffer between requests, too */
static void arm(void)
{
    if (rd.armed) return;
    rd.armed = ReadDirectoryChangesW(rd.d, rd.buf, sizeof rd.buf, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME, NULL, &rd.ov, NULL);
    CHECK(rd.armed);
}
static DWORD next_record(WCHAR *name)   /* the action; 0: none within 5 s, or records were lost */
{
    name[0] = 0;
    if (!rd.next) {
        DWORD n = 0;
        arm();
        if (WaitForSingleObject(rd.ov.hEvent, 5000) != WAIT_OBJECT_0) CancelIoEx(rd.d, &rd.ov);
        BOOL ok = GetOverlappedResult(rd.d, &rd.ov, &n, TRUE);
        rd.armed = FALSE;
        if (!ok || !n) return 0;
        rd.next = rd.buf;
    }
    const FILE_NOTIFY_INFORMATION *r = (const void *)rd.next;
    memcpy(name, r->FileName, r->FileNameLength);
    name[r->FileNameLength / 2] = 0;
    rd.next = r->NextEntryOffset ? rd.next + r->NextEntryOffset : NULL;
    return r->Action;
}
static int expect(DWORD act, const WCHAR *name)
{
    WCHAR got[MAX_PATH];
    DWORD a = next_record(got);
    if (a == act && !wcscmp(got, name)) return 1;
    printf("got action %lu \"%ls\", want %lu \"%ls\"\n", a, got, act, name);
    return 0;
}

#define RENAMES 300
static DWORD WINAPI churn(void *unused)
{
    WCHAR p[MAX_PATH]; path(p, L"sub\\churn");
    (void)unused;
    for (int i = 0; i < RENAMES; i++) { touch(L"sub\\churn", NULL); DeleteFileW(p); }
    return 0;
}
static void test_renames(const WCHAR *out)   /* out: a directory outside the watched tree, same volume */
{
    WCHAR a[MAX_PATH], b[MAX_PATH], o[MAX_PATH], got[MAX_PATH];
    /* inotify queues a rename as two events: 32 and 48 bytes for these names, so that no power-of-two read
     * buffer full of pairs ends between two of them. Bug: a pair was only seen inside one read(), any other
     * rename was REMOVED + ADDED. The other thread's events may even lie between the two. */
    static const WCHAR *const nm[2] = { L"s", L"twenty-characters-ab" };
    rd.d = open_dir(TRUE);
    rd.ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    arm();
    touch(nm[0], NULL);
    CHECK(expect(FILE_ACTION_ADDED, nm[0]));
    path(a, nm[0]); path(b, nm[1]);
    HANDLE t = CreateThread(NULL, 0, churn, NULL, 0, NULL);
    int moved = 0;
    for (int i = 0; i < RENAMES; i++) moved += MoveFileW(i & 1 ? b : a, i & 1 ? a : b);
    CHECK(moved == RENAMES);
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    int churned = 0, renamed = 0, good = 1;
    while (good && (churned < 2 * RENAMES || renamed < RENAMES)) {
        DWORD act = next_record(got);
        if (!wcscmp(got, L"sub\\churn")) good = act == (churned++ & 1 ? FILE_ACTION_REMOVED : FILE_ACTION_ADDED);
        else {
            good = act == FILE_ACTION_RENAMED_OLD_NAME && !wcscmp(got, nm[renamed & 1]) && expect(FILE_ACTION_RENAMED_NEW_NAME, nm[~renamed & 1]);
            renamed++;
        }
        if (!good) printf("after %d renames, %d other changes: action %lu \"%ls\"\n", renamed, churned, act, got);
    }
    CHECK(good);
    if (!good) return;   /* unread records left: the checks below would only repeat the failure */

    /* out of the tree: REMOVED at once and in order, also when no request is pending; back in: ADDED */
    arm();
    CHECK(CancelIoEx(rd.d, &rd.ov));
    DWORD n;
    CHECK(!GetOverlappedResult(rd.d, &rd.ov, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
    rd.armed = FALSE;
    swprintf(o, MAX_PATH, L"%ls\\s", out);
    CHECK(MoveFileW(a, o));
    touch(L"z", NULL);
    CHECK(MoveFileW(o, a));
    CHECK(expect(FILE_ACTION_REMOVED, L"s") && expect(FILE_ACTION_ADDED, L"z") && expect(FILE_ACTION_ADDED, L"s"));
    CHECK(DeleteFileW(a) && expect(FILE_ACTION_REMOVED, L"s"));

    /* a renamed directory: its files are reported under the new name; moved out: not at all (bug: under the old one) */
    path(a, L"d1"); path(b, L"d2");
    CHECK(CreateDirectoryW(a, NULL));
    touch(L"d1\\x", NULL);
    CHECK(MoveFileW(a, b));
    touch(L"d2\\y", NULL);
    CHECK(expect(FILE_ACTION_ADDED, L"d1") && expect(FILE_ACTION_ADDED, L"d1\\x") && expect(FILE_ACTION_RENAMED_OLD_NAME, L"d1")
          && expect(FILE_ACTION_RENAMED_NEW_NAME, L"d2") && expect(FILE_ACTION_ADDED, L"d2\\y"));
    swprintf(o, MAX_PATH, L"%ls\\d3", out);
    CHECK(MoveFileW(b, o));
    swprintf(a, MAX_PATH, L"%ls\\y", o); CHECK(DeleteFileW(a));
    swprintf(a, MAX_PATH, L"%ls\\x", o); CHECK(DeleteFileW(a));
    path(a, L"z"); CHECK(DeleteFileW(a));
    CHECK(expect(FILE_ACTION_REMOVED, L"d2") && expect(FILE_ACTION_REMOVED, L"z"));
    CHECK(RemoveDirectoryW(o));
    CloseHandle(rd.d);
    CloseHandle(rd.ov.hEvent);
}

/* files leave two directories in turn; a directory leaves and comes straight back */
static void test_moves(const WCHAR *out)
{
    WCHAR a[MAX_PATH], b[MAX_PATH], rel[32];
    path(a, L"m0"); CHECK(CreateDirectoryW(a, NULL));
    path(a, L"m1"); CHECK(CreateDirectoryW(a, NULL));
    for (int i = 0; i < 600; i++) { swprintf(rel, 32, L"m%d\\%03d", i & 1, i); touch(rel, NULL); }
    rd.d = open_dir(TRUE);
    rd.ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    arm();
    for (int i = 0; i < 600; i++) {
        swprintf(rel, 32, L"m%d\\%03d", i & 1, i); path(a, rel);
        swprintf(b, MAX_PATH, L"%ls\\%03d", out, i);
        CHECK(MoveFileW(a, b) && DeleteFileW(b));
    }
    int seen = 0;
    for (; seen < 600; seen++) { swprintf(rel, 32, L"m%d\\%03d", seen & 1, seen); if (!expect(FILE_ACTION_REMOVED, rel)) break; }
    CHECK(seen == 600);

    /* bug: what the program did in the directory before the watcher had got to its return was not reported */
    path(a, L"m0"); swprintf(b, MAX_PATH, L"%ls\\m0", out);
    for (seen = 0; seen < 100; seen++) {
        WCHAR f[MAX_PATH]; path(f, L"m0\\x");
        CHECK(MoveFileW(a, b) && MoveFileW(b, a));
        touch(L"m0\\x", NULL);
        CHECK(DeleteFileW(f));
        if (!expect(FILE_ACTION_REMOVED, L"m0") || !expect(FILE_ACTION_ADDED, L"m0") || !expect(FILE_ACTION_ADDED, L"m0\\x") || !expect(FILE_ACTION_REMOVED, L"m0\\x")) break;
    }
    CHECK(seen == 100);

    /* a new directory moved into the tree. Bug: it was watched some time after MoveFileW had returned */
    for (seen = 0; seen < 100; seen++) {
        WCHAR f[MAX_PATH]; path(f, L"m2\\x"); path(a, L"m2");
        CHECK(CreateDirectoryW(b, NULL) && MoveFileW(b, a));
        touch(L"m2\\x", NULL);
        CHECK(DeleteFileW(f) && RemoveDirectoryW(a));
        if (!expect(FILE_ACTION_ADDED, L"m2") || !expect(FILE_ACTION_ADDED, L"m2\\x") || !expect(FILE_ACTION_REMOVED, L"m2\\x") || !expect(FILE_ACTION_REMOVED, L"m2")) break;
    }
    CHECK(seen == 100);
    path(a, L"m0");
    CloseHandle(rd.d);
    CloseHandle(rd.ov.hEvent);
    CHECK(RemoveDirectoryW(a));
    path(a, L"m1"); CHECK(RemoveDirectoryW(a));
}

/* What Windows reports, recorded on 10.0.26100 x64 and x86 (sweep111 q1440.dirwatch.*): "ACTION:name;" for all changes before
 * zz_end. In t1: a.txt b.txt s1\\c.txt s1\\d.txt s2\\d.txt; beside it: o\\o.txt */
static void put(const WCHAR *rel, BOOL dir)
{
    WCHAR p[MAX_PATH]; path(p, rel);
    if (dir) CHECK(CreateDirectoryW(p, NULL)); else touch(rel, "text");
}
enum { MOVE, REPLACE, INFO, POSIX, BACKUP, MKDIR };
static BOOL change(int op, const WCHAR *from, const WCHAR *to)
{
    static union { FILE_RENAME_INFO ri; DWORD flags; BYTE b[sizeof(FILE_RENAME_INFO) + 2 * MAX_PATH]; } u;
    WCHAR a[MAX_PATH], b[MAX_PATH], c[MAX_PATH];
    path(a, from); path(b, to); path(c, L"t1\\bak.txt");
    if (op == BACKUP) return ReplaceFileW(b, a, c, 0, NULL, NULL);
    if (op == MKDIR) return CreateDirectoryW(a, NULL) && MoveFileExW(a, b, 0);
    if (op < INFO) return MoveFileExW(a, b, op == REPLACE ? MOVEFILE_REPLACE_EXISTING : 0);
    HANDLE h = CreateFileW(a, DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    memset(&u, 0, sizeof u);
    if (op == POSIX) u.flags = 3; else u.ri.ReplaceIfExists = TRUE;
    u.ri.FileNameLength = (DWORD)(wcslen(b) * 2);
    memcpy(u.ri.FileName, b, u.ri.FileNameLength);
    BOOL r = SetFileInformationByHandle(h, op == POSIX ? (FILE_INFO_BY_HANDLE_CLASS)22 : FileRenameInfo, &u, sizeof u);
    CloseHandle(h);
    return r;
}
static void sequence(int line, BOOL tree, DWORD filter, int op, const WCHAR *from, const WCHAR *to, const char *want)
{
    static const WCHAR *const all[] = { L"t1", L"t1\\s1", L"t1\\s2", L"o", L"t1\\a.txt", L"t1\\b.txt", L"t1\\s1\\c.txt", L"t1\\s1\\d.txt", L"t1\\s2\\d.txt", L"o\\o.txt" };
    static const char *const act[] = { "?", "ADDED", "REMOVED", "MODIFIED", "OLD", "NEW" };
    static DWORD buf[4096];
    char got[1024] = "";
    WCHAR p[MAX_PATH], base[MAX_PATH];
    wcscpy(base, root); path(root, L"seq");
    CHECK(CreateDirectoryW(root, NULL));
    for (int i = 0; i < 10; i++) put(all[i], i < 4);
    path(p, L"t1");
    HANDLE d = CreateFileW(p, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    OVERLAPPED ov = { .hEvent = CreateEventW(NULL, TRUE, FALSE, NULL) };
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, tree, filter, NULL, &ov, NULL));
    CHECK(change(op, from, to));
    put(L"t1\\zz_end", TRUE);
    for (BOOL end = FALSE; !end;) {
        DWORD n = 0;
        if (WaitForSingleObject(ov.hEvent, 5000) != WAIT_OBJECT_0) { CancelIo(d); GetOverlappedResult(d, &ov, &n, TRUE); strcat(got, "NO END"); break; }
        if (!GetOverlappedResult(d, &ov, &n, FALSE) || !n) { strcat(got, "LOST"); break; }
        for (const BYTE *q = (const BYTE *)buf; q && !end;) {
            const FILE_NOTIFY_INFORMATION *r = (const void *)q;
            int len = (int)(r->FileNameLength / 2);
            end = len == 6 && !memcmp(r->FileName, L"zz_end", 12);
            if (!end && strlen(got) < 900) sprintf(got + strlen(got), "%s:%.*ls;", act[r->Action], len, r->FileName);
            q = r->NextEntryOffset ? q + r->NextEntryOffset : NULL;
        }
        if (!end) CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, tree, filter, NULL, &ov, NULL));
    }
    CloseHandle(d); CloseHandle(ov.hEvent);
    if (strcmp(got, want)) { printf("FAIL line %d: %ls -> %ls (tree %d, filter %lx)\n  got  %s\n  want %s\n", line, from, to, tree, filter, got, want); fails++; }
    static const WCHAR *const left[] = { L"t1\\s2\\s1", L"t1\\n1", L"t1\\s1", L"t1\\s2", L"t1", L"o", L"." };   /* (one level each) */
    for (int i = 0; i < 7; i++) {
        WIN32_FIND_DATAW fd;
        WCHAR dir[MAX_PATH], q[MAX_PATH];
        path(dir, left[i]); swprintf(q, MAX_PATH, L"%ls\\*", dir);
        HANDLE h = FindFirstFileW(q, &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do { swprintf(q, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName); if (fd.cFileName[0] != '.' && !DeleteFileW(q)) RemoveDirectoryW(q); } while (FindNextFileW(h, &fd));
        FindClose(h);
        if (i < 6) RemoveDirectoryW(dir);
    }
    CHECK(RemoveDirectoryW(root));
    wcscpy(root, base);
}
static void test_recorded(void)
{
    enum { NAMES = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
           ALL = NAMES | FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE };
#define SEQ(...) sequence(__LINE__, __VA_ARGS__)
    for (int i = 0; i < 4; i++) {   /* these are the same for the directory and the tree, for names and all changes */
        BOOL t = i & 1; DWORD f = i & 2 ? ALL : NAMES;
        SEQ(t, f, MOVE, L"t1\\a.txt", L"t1\\n.txt", "OLD:a.txt;NEW:n.txt;");
        SEQ(t, f, REPLACE, L"t1\\a.txt", L"t1\\b.txt", "REMOVED:b.txt;OLD:a.txt;NEW:b.txt;");
        SEQ(t, f, INFO, L"t1\\a.txt", L"t1\\b.txt", "REMOVED:b.txt;OLD:a.txt;NEW:b.txt;");
        SEQ(t, f, POSIX, L"t1\\a.txt", L"t1\\b.txt", "REMOVED:b.txt;OLD:a.txt;NEW:b.txt;");
        SEQ(t, f, BACKUP, L"t1\\a.txt", L"t1\\b.txt", "OLD:b.txt;NEW:bak.txt;OLD:a.txt;NEW:b.txt;");
        SEQ(t, f, MOVE, L"t1\\a.txt", L"t1\\A.TXT", "REMOVED:a.txt;OLD:a.txt;NEW:A.TXT;");
        SEQ(t, f, MOVE, L"t1\\a.txt", L"t1\\a.txt", "");
        SEQ(t, f, MOVE, L"t1\\a.txt", L"o\\a.txt", "REMOVED:a.txt;");
        SEQ(t, f, MOVE, L"o\\o.txt", L"t1\\o.txt", "ADDED:o.txt;");
        SEQ(t, f, REPLACE, L"o\\o.txt", L"t1\\b.txt", "REMOVED:b.txt;ADDED:b.txt;");
        SEQ(t, f, MKDIR, L"t1\\nd", L"t1\\nd2", "ADDED:nd;OLD:nd;NEW:nd2;");
        SEQ(t, f, MOVE, L"t1\\s1\\c.txt", L"t1\\c.txt", t ? "REMOVED:s1\\c.txt;ADDED:c.txt;" : "ADDED:c.txt;");
    }
    SEQ(FALSE, NAMES, MOVE, L"t1\\s1", L"t1\\n1", "OLD:s1;NEW:n1;");
    SEQ(TRUE, NAMES, MOVE, L"t1\\s1", L"t1\\n1", "OLD:s1;NEW:n1;");
    SEQ(FALSE, NAMES, MOVE, L"t1\\s1", L"t1\\s2\\s1", "REMOVED:s1;");
    SEQ(TRUE, NAMES, MOVE, L"t1\\s1", L"t1\\s2\\s1", "REMOVED:s1;ADDED:s2\\s1;");
    SEQ(TRUE, NAMES, MOVE, L"t1\\s1\\c.txt", L"t1\\s2\\c.txt", "REMOVED:s1\\c.txt;ADDED:s2\\c.txt;");
    SEQ(TRUE, NAMES, REPLACE, L"t1\\s1\\c.txt", L"t1\\s2\\d.txt", "REMOVED:s2\\d.txt;REMOVED:s1\\c.txt;ADDED:s2\\d.txt;");
    SEQ(TRUE, NAMES, MOVE, L"t1\\a.txt", L"t1\\s1\\a.txt", "REMOVED:a.txt;ADDED:s1\\a.txt;");
    SEQ(TRUE, NAMES, MOVE, L"t1\\s1\\c.txt", L"t1\\s1\\n.txt", "OLD:s1\\c.txt;NEW:s1\\n.txt;");
    SEQ(TRUE, NAMES, REPLACE, L"t1\\s1\\c.txt", L"t1\\s1\\d.txt", "REMOVED:s1\\d.txt;OLD:s1\\c.txt;NEW:s1\\d.txt;");
    SEQ(TRUE, NAMES, MKDIR, L"t1\\nd", L"t1\\s1\\nd", "ADDED:nd;REMOVED:nd;ADDED:s1\\nd;");
    /* the folder that gets the name is MODIFIED before and after */
    SEQ(TRUE, ALL, MOVE, L"t1\\s1\\c.txt", L"t1\\s2\\c.txt", "MODIFIED:s2;REMOVED:s1\\c.txt;ADDED:s2\\c.txt;MODIFIED:s2;");
    SEQ(TRUE, ALL, REPLACE, L"t1\\s1\\c.txt", L"t1\\s2\\d.txt", "MODIFIED:s2;REMOVED:s2\\d.txt;REMOVED:s1\\c.txt;ADDED:s2\\d.txt;MODIFIED:s2;");
    SEQ(TRUE, ALL, MOVE, L"t1\\a.txt", L"t1\\s1\\a.txt", "MODIFIED:s1;REMOVED:a.txt;ADDED:s1\\a.txt;MODIFIED:s1;");
    SEQ(TRUE, ALL, MOVE, L"t1\\s1\\c.txt", L"t1\\s1\\n.txt", "MODIFIED:s1;OLD:s1\\c.txt;NEW:s1\\n.txt;MODIFIED:s1;");
    SEQ(TRUE, ALL, REPLACE, L"t1\\s1\\c.txt", L"t1\\s1\\d.txt", "MODIFIED:s1;REMOVED:s1\\d.txt;OLD:s1\\c.txt;NEW:s1\\d.txt;MODIFIED:s1;");
    SEQ(TRUE, ALL, MKDIR, L"t1\\nd", L"t1\\s1\\nd", "ADDED:nd;MODIFIED:s1;REMOVED:nd;ADDED:s1\\nd;MODIFIED:s1;");

    /* the first request waits: it gets one change; the others are more than its size, which the buffer has from then on */
    static const DWORD sizes[] = { 64, 256, 1024 };
    static DWORD buf[1024];
    WCHAR f[MAX_PATH], rel[32];
    for (int k = 0; k < 3; k++) {
        OVERLAPPED ov = { .hEvent = CreateEventW(NULL, TRUE, FALSE, NULL) };
        DWORD n[3] = { 9, 9, 9 };
        HANDLE d = open_dir(TRUE);
        CHECK(ReadDirectoryChangesW(d, buf, sizes[k], FALSE, NAMES, NULL, &ov, NULL));
        for (int i = 0; i < 100; i++) { swprintf(rel, 32, L"many_%d_%03d", k, i); touch(rel, NULL); }
        for (int i = 0; i < 3; i++) {
            CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0 && GetOverlappedResult(d, &ov, &n[i], FALSE));
            if (i < 2) CHECK(ReadDirectoryChangesW(d, buf, sizes[k], FALSE, NAMES, NULL, &ov, NULL));
            if (i == 1) touch(L"after", NULL);
        }
        if (n[0] != 32 || n[1] != 0 || n[2] != 22) printf("%lu bytes: got %lu, %lu, %lu\n", sizes[k], n[0], n[1], n[2]);
        CHECK(n[0] == 32 && n[1] == 0 && n[2] == 22);
        CloseHandle(d);
        path(f, L"after"); CHECK(DeleteFileW(f));
        for (int i = 0; i < 100; i++) { swprintf(rel, 32, L"many_%d_%03d", k, i); path(f, rel); CHECK(DeleteFileW(f)); }

        /* a misaligned buffer: an overlapped call succeeds, but nothing was started; a small first buffer does not limit
         * what a request that waits gets */
        d = open_dir(TRUE);
        ResetEvent(ov.hEvent);
        SetLastError(0xDEAD);
        CHECK(ReadDirectoryChangesW(d, (BYTE *)buf + 1, sizes[k], FALSE, NAMES, NULL, &ov, NULL) && GetLastError() == 0xDEAD);
        touch(L"after", NULL);
        CHECK(WaitForSingleObject(ov.hEvent, 200) == WAIT_TIMEOUT);
        CloseHandle(d);
        d = open_dir(TRUE);
        CHECK(ReadDirectoryChangesW(d, buf, k ? 11 : 1, FALSE, NAMES, NULL, &ov, NULL));
        path(f, L"after"); CHECK(DeleteFileW(f));
        CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0 && GetOverlappedResult(d, &ov, &n[0], FALSE) && n[0] == 0);
        CHECK(ReadDirectoryChangesW(d, buf, 1024, FALSE, NAMES, NULL, &ov, NULL));
        touch(L"after", NULL);
        CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0 && GetOverlappedResult(d, &ov, &n[0], FALSE) && n[0] == 22);
        CloseHandle(d); CloseHandle(ov.hEvent);
        CHECK(DeleteFileW(f));
    }
}

/* dirwatch.exe print DIR REQUEST (tests/dirwatch_ext.py): prints each name change in the tree ("action name"; "lost" for a
 * request that ends with 0 bytes) until a file "quit" appears. Whenever the file REQUEST appears: one directory
 * elsewhere created and removed, then "mkdir" */
static DWORD WINAPI mkdir_on_request(void *request)
{
    char d[MAX_PATH]; snprintf(d, sizeof d, "%s.d", (const char *)request);
    for (;; Sleep(1)) {
        if (!DeleteFileA(request)) continue;
        printf(CreateDirectoryA(d, NULL) && RemoveDirectoryA(d) ? "mkdir\n" : "mkdir FAILED\n");
        fflush(stdout);
    }
}
static int print_changes(const char *dir, char *request)
{
    rd.d = CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    rd.ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, mkdir_on_request, request, 0, NULL));
    arm();
    printf("ready\n");
    for (;;) {
        DWORD n = 0;
        fflush(stdout);
        arm();
        if (!GetOverlappedResult(rd.d, &rd.ov, &n, TRUE)) { printf("error %lu\n", GetLastError()); return 1; }
        rd.armed = FALSE;
        if (!n) printf("lost\n");
        for (const BYTE *p = n ? rd.buf : NULL; p;) {
            const FILE_NOTIFY_INFORMATION *r = (const void *)p;
            printf("%lu %.*ls\n", r->Action, (int)(r->FileNameLength / 2), r->FileName);
            if (r->FileNameLength == 8 && !memcmp(r->FileName, L"quit", 8)) return 0;
            p = r->NextEntryOffset ? p + r->NextEntryOffset : NULL;
        }
    }
}

/* a call that never returns must say where */
static DWORD WINAPI watchdog(void *unused)
{
    (void)unused;
    Sleep(40000);
    printf("FAIL hung at or after line %d\n", at);
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 3);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "print")) return print_changes(argv[2], argv[3]);
    CloseHandle(CreateThread(NULL, 0, watchdog, NULL, 0, NULL));
    WCHAR tmp[MAX_PATH], p[MAX_PATH], q[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(root, MAX_PATH, L"%lsttdw%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(root, NULL));
    static BYTE buf[8192] __attribute__((aligned(8)));
    DWORD n = 0;
    const DWORD all = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE;

    /* synchronous: blocks until something changes */
    HANDLE d = open_dir(FALSE);
    CHECK(d != INVALID_HANDLE_VALUE);
    HANDLE t = CreateThread(NULL, 0, make_later, (void *)L"a.txt", 0, NULL);
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, all, &n, NULL, NULL) && n > 0 && has(buf, n, FILE_ACTION_ADDED, L"a.txt"));
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    Sleep(50);
    /* events between calls are kept (the MODIFIED of the write above, at least) */
    path(p, L"a.txt"); path(q, L"b.txt");
    CHECK(MoveFileW(p, q));
    Sleep(50);
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, all, &n, NULL, NULL) && n > 0);
    int found = has(buf, n, FILE_ACTION_RENAMED_OLD_NAME, L"a.txt") && has(buf, n, FILE_ACTION_RENAMED_NEW_NAME, L"b.txt");
    if (!found) {   /* the MODIFIED may come first, in its own completion */
        CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, all, &n, NULL, NULL) && n > 0);
        found = has(buf, n, FILE_ACTION_RENAMED_OLD_NAME, L"a.txt") && has(buf, n, FILE_ACTION_RENAMED_NEW_NAME, L"b.txt");
    }
    CHECK(found);
    /* a buffer too small for one record: 0 bytes, "enumerate again" */
    CHECK(DeleteFileW(q));
    Sleep(50);
    CHECK(ReadDirectoryChangesW(d, buf, 8, FALSE, all, &n, NULL, NULL) && n == 0);
    CHECK(!ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, 0, &n, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(d);

    /* overlapped with an event; subtree; a directory created later is watched too */
    d = open_dir(TRUE);
    OVERLAPPED ov = {0}; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, TRUE, all, NULL, &ov, NULL));
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT);
    path(p, L"sub"); CHECK(CreateDirectoryW(p, NULL));
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(d, &ov, &n, FALSE) && has(buf, n, FILE_ACTION_ADDED, L"sub"));
    ResetEvent(ov.hEvent);
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, TRUE, all, NULL, &ov, NULL));
    touch(L"sub\\deep.txt", NULL);
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(d, &ov, &n, FALSE) && has(buf, n, FILE_ACTION_ADDED, L"sub\\deep.txt"));
    /* CancelIoEx ends a pending request */
    ResetEvent(ov.hEvent);
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, TRUE, all, NULL, &ov, NULL));
    CHECK(CancelIoEx(d, &ov));
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult(d, &ov, &n, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);
    /* CancelIo from another thread leaves this thread's request alone; this thread's CancelIo
     * ends it (bug: CancelIo cancelled every thread's request) */
    ResetEvent(ov.hEvent);
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, TRUE, all, NULL, &ov, NULL));
    HANDLE ct = CreateThread(NULL, 0, cancel_io_thread, d, 0, NULL);
    CHECK(WaitForSingleObject(ct, 5000) == WAIT_OBJECT_0); CloseHandle(ct);
    CHECK(WaitForSingleObject(ov.hEvent, 100) == WAIT_TIMEOUT);
    CHECK(CancelIo(d));
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult(d, &ov, &n, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);
    CloseHandle(d);

    /* completion port */
    d = open_dir(TRUE);
    HANDLE port = CreateIoCompletionPort(d, NULL, 77, 0);
    OVERLAPPED ov2 = {0};
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, TRUE, all, NULL, &ov2, NULL));
    path(p, L"sub\\deep.txt"); CHECK(DeleteFileW(p));
    ULONG_PTR key = 0; OVERLAPPED *got = NULL;
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, 2000) && key == 77 && got == &ov2 && has(buf, n, FILE_ACTION_REMOVED, L"sub\\deep.txt"));
    /* closing the handle completes the pending request */
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, TRUE, all, NULL, &ov2, NULL));
    CloseHandle(d);
    got = NULL;
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &got, 2000) && got == &ov2 && GetLastError() == ERROR_OPERATION_ABORTED);
    CloseHandle(port);

    /* completion routine: an APC to the issuing thread + H1 GetOverlappedResult(wait=TRUE) wake */
    d = open_dir(TRUE);
    OVERLAPPED ov3 = {0};
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, all, NULL, &ov3, routine));
    touch(L"c.txt", NULL);
    DWORD n3 = 0;
    CHECK(GetOverlappedResult(d, &ov3, &n3, TRUE) && has(buf, n3, FILE_ACTION_ADDED, L"c.txt"));
    for (int i = 0; i < 40 && !routine_calls; i++) SleepEx(50, TRUE);
    CHECK(routine_calls == 1 && routine_err == 0 && has(buf, routine_bytes, FILE_ACTION_ADDED, L"c.txt"));
    /* H1: ReadDirectoryChangesW must reset a previously signaled manual-reset ov.hEvent */
    OVERLAPPED ov4 = {0};
    ov4.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL); /* starts signaled! */
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, all, NULL, &ov4, NULL));
    CHECK(WaitForSingleObject(ov4.hEvent, 50) == WAIT_TIMEOUT);
    touch(L"c2.txt", NULL);
    CHECK(WaitForSingleObject(ov4.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(d, &ov4, &n3, FALSE) && has(buf, n3, FILE_ACTION_ADDED, L"c2.txt"));
    CloseHandle(ov4.hEvent);
    CloseHandle(d);
    path(p, L"c2.txt"); DeleteFileW(p);
    SleepEx(100, TRUE);

    /* FindFirstChangeNotification */
    HANDLE cn = FindFirstChangeNotificationW(root, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    CHECK(cn != INVALID_HANDLE_VALUE);
    CHECK(WaitForSingleObject(cn, 0) == WAIT_TIMEOUT);
    touch(L"d.txt", NULL);
    CHECK(WaitForSingleObject(cn, 2000) == WAIT_OBJECT_0);
    /* the low two bits of a handle value are tag bits. Bug: the notification was looked up by the raw value, so
     * a tagged handle failed with ERROR_INVALID_HANDLE */
    CHECK(FindNextChangeNotification((HANDLE)((ULONG_PTR)cn | 1)));
    Sleep(100);
    CHECK(WaitForSingleObject(cn, 0) == WAIT_TIMEOUT);
    path(p, L"d.txt"); DeleteFileW(p);
    CHECK(WaitForSingleObject(cn, 2000) == WAIT_OBJECT_0);
    CHECK(FindCloseChangeNotification((HANDLE)((ULONG_PTR)cn | 2)));
    SetLastError(0xdeadbeef);
    CHECK(!FindNextChangeNotification(cn) && GetLastError() == ERROR_INVALID_HANDLE);    /* closed */
    SetLastError(0xdeadbeef);
    CHECK(!FindCloseChangeNotification(cn) && GetLastError() == ERROR_INVALID_HANDLE);
    path(p, L"nope\\x");
    CHECK(FindFirstChangeNotificationW(p, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME) == INVALID_HANDLE_VALUE);

    path(p, L"c.txt"); DeleteFileW(p);
    swprintf(q, MAX_PATH, L"%lsttdwout%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(q, NULL));
    test_renames(q);
    test_moves(q);
    test_recorded();
    CHECK(RemoveDirectoryW(q));
    path(p, L"sub"); RemoveDirectoryW(p);
    RemoveDirectoryW(root);
    if (!fails) printf("DIRWATCH OK\n");
    return fails != 0;
}
