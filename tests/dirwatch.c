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
static DWORD WINAPI cancel_sync(void *thread) { while (!CancelSynchronousIo((HANDLE)thread)) Sleep(1); return 0; }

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

/* How much a request gets, recorded on 10.0.26100 x64 and x86 (sweep119 q1440.dwburst.* and q1440.dwrename.*, "bytes/error:
 * action=name,...records r;", "waits;": no answer): a request that waits gets one change, and both names of a rename are
 * one; what is kept between requests has the size of the first one; a later request gets all of that, or 0 bytes. */
static struct { HANDLE d; OVERLAPPED ov; DWORD buf[16384]; char log[1200]; const char *want; BOOL names; } rq;
static void rq_path(WCHAR *out, const WCHAR *rel) { swprintf(out, 600, L"\\\\?\\%ls\\%ls", root, rel); }
static void rq_make(const WCHAR *rel)
{
    WCHAR p[600]; rq_path(p, rel);
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && CloseHandle(h));
}
static void rq_ask(DWORD size)
{
    ResetEvent(rq.ov.hEvent);
    CHECK(ReadDirectoryChangesW(rq.d, rq.buf, size, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &rq.ov, NULL));
}
static int rq_get(void)   /* the number of ADDED, -1: it waits */
{
    size_t u = strlen(rq.log);
    BOOL quiet = !strncmp(rq.log, rq.want, u) && !strncmp(rq.want + u, "waits;", 6);
    DWORD n = 0;
    int records = 0, added = 0;
    if (WaitForSingleObject(rq.ov.hEvent, quiet ? 20 : 2000) != WAIT_OBJECT_0) { strcat(rq.log, "waits;"); return -1; }
    DWORD err = GetOverlappedResult(rq.d, &rq.ov, &n, FALSE) ? 0 : GetLastError();
    u += sprintf(rq.log + u, "%lu/%lu:", n, err);
    for (const BYTE *p = n ? (const BYTE *)rq.buf : NULL; p; records++) {
        const FILE_NOTIFY_INFORMATION *r = (const void *)p;
        added += r->Action == FILE_ACTION_ADDED;
        if (rq.names && u < 1000) u += sprintf(rq.log + u, "%lu=%.*ls,", r->Action, (int)(r->FileNameLength / 2), r->FileName);
        p = r->NextEntryOffset ? p + r->NextEntryOffset : NULL;
    }
    sprintf(rq.log + u, "%dr;", records);
    return added;
}
static void rq_open(const char *want, BOOL names)
{
    memset(&rq, 0, sizeof rq);
    rq.ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    rq.want = want; rq.names = names;
    rq.d = open_dir(TRUE);
}
static void rq_close(int line, DWORD first, DWORD size)
{
    CancelIo(rq.d); CloseHandle(rq.d); CloseHandle(rq.ov.hEvent);
    if (strcmp(rq.log, rq.want)) { printf("FAIL line %d: first %lu, then %lu bytes\n  got  %s\n  want %s\n", line, first, size, rq.log, rq.want); fails++; }
}
static void burst(int line, DWORD first, DWORD later, int files, DWORD wait, const char *want)
{
    WCHAR f[32], p[600];
    rq_open(want, files < 10);
    rq_ask(first);
    for (int i = 0; i < files; i++) { swprintf(f, 32, L"item_%03d.txt", i); rq_make(f); }
    Sleep(wait);
    for (int r = 0, added = 0; r < 80 && added < files; r++) {
        if (r) rq_ask(later);
        int n = rq_get();
        if (n < 0) break;
        added += n;
    }
    DWORD n;
    if (CancelIo(rq.d)) GetOverlappedResult(rq.d, &rq.ov, &n, TRUE);
    strcat(rq.log, " | ");
    rq_ask(4096);
    rq_make(L"after");
    rq.names = FALSE;
    rq_get();
    rq_close(line, first, later);
    for (int i = 0; i < files; i++) { swprintf(f, 32, L"item_%03d.txt", i); rq_path(p, f); CHECK(DeleteFileW(p)); }
    rq_path(p, L"after"); CHECK(DeleteFileW(p));
}
enum { RENAME, REPL, LONG20, AWAY, RECREATE };
static void one_change(int line, BOOL after_4096, int op, const WCHAR *from, const WCHAR *to, DWORD size, const char *want)
{
    WCHAR a[600], b[600], p[600];
    rq_path(a, from); rq_path(b, to);
    rq_make(from);
    if (op == REPL) rq_make(to);
    rq_open(want, wcslen(from) <= 20);
    if (after_4096) { rq_ask(4096); rq_make(L"z"); rq_get(); strcat(rq.log, " | "); }
    rq_ask(size);
    if (op == RECREATE) { CHECK(DeleteFileW(a)); rq_make(to); }
    else CHECK(MoveFileExW(a, b, op == REPL ? MOVEFILE_REPLACE_EXISTING : 0));
    for (int i = 0; i < 4 && rq_get() >= 0; i++) rq_ask(size);
    rq_close(line, after_4096 ? 4096 : size, size);
    CHECK(DeleteFileW(b));
    if (after_4096) { rq_path(p, L"z"); CHECK(DeleteFileW(p)); }
}
static void test_request_sizes(void)
{
    static const struct { DWORD first, later; int files; DWORD wait; const char *want; } bursts[] = {
        { 128, 128, 60, 0, "36/0:1r;0/0:0r;waits; | 22/0:1r;" },   /* wave_1392.first_128.later_128 (3 rounds) */
        { 4096, 128, 60, 0, "36/0:1r;0/0:0r;waits; | 22/0:1r;" },   /* wave_1392.first_4096.later_128 (3 rounds) */
        { 4096, 4096, 60, 0, "36/0:1r;2124/0:59r; | 22/0:1r;" },   /* first_4096.later_4096 */
        { 128, 4096, 60, 0, "36/0:1r;0/0:0r;waits; | 22/0:1r;" },   /* first_128.later_4096 */
        { 65536, 128, 60, 0, "36/0:1r;0/0:0r;waits; | 22/0:1r;" },   /* first_65536.later_128 */
        { 128, 128, 60, 100, "36/0:1r;0/0:0r;waits; | 22/0:1r;" },   /* wave_1392.first_128.later_128.wait_100ms */
        { 4096, 128, 60, 100, "36/0:1r;0/0:0r;waits; | 22/0:1r;" },   /* wave_1392.first_4096.later_128.wait_100ms */
        { 128, 128, 4, 50, "36/0:1=item_000.txt,1r;108/0:1=item_001.txt,1=item_002.txt,1=item_003.txt,3r; | 22/0:1r;" },   /* 4_files.first_128.later_128 */
        { 128, 128, 5, 50, "36/0:1=item_000.txt,1r;0/0:0r;waits; | 22/0:1r;" },   /* 5_files.first_128.later_128 */
        { 4096, 128, 6, 50, "36/0:1=item_000.txt,1r;0/0:0r;waits; | 22/0:1r;" },   /* 6_files.first_4096.later_128 */
        { 4096, 16, 6, 50, "36/0:1=item_000.txt,1r;0/0:0r;waits; | 22/0:1r;" },   /* kept_180.second_16 */
        { 4096, 36, 6, 50, "36/0:1=item_000.txt,1r;0/0:0r;waits; | 22/0:1r;" },   /* kept_180.second_36 */
        { 4096, 64, 6, 50, "36/0:1=item_000.txt,1r;0/0:0r;waits; | 22/0:1r;" },   /* kept_180.second_64 */
        { 4096, 176, 6, 50, "36/0:1=item_000.txt,1r;0/0:0r;waits; | 22/0:1r;" },   /* kept_180.second_176 */
        { 4096, 180, 6, 50, "36/0:1=item_000.txt,1r;180/0:1=item_001.txt,1=item_002.txt,1=item_003.txt,1=item_004.txt,1=item_005.txt,5r; | 22/0:1r;" },   /* kept_180.second_180 */
        { 4096, 4096, 6, 50, "36/0:1=item_000.txt,1r;180/0:1=item_001.txt,1=item_002.txt,1=item_003.txt,1=item_004.txt,1=item_005.txt,5r; | 22/0:1r;" },   /* kept_180.second_4096 */
    };
    static const struct { BOOL after_4096; int op; DWORD size[10]; const char *want; } changes[] = {
        { 0, RENAME, { 16, 36, 52, 64, 71 }, "0/0:0r;waits;" },
        { 0, RENAME, { 72, 104, 128, 256, 4096 }, "72/0:4=item_000.txt,5=item_001.txt,2r;waits;" },
        { 0, REPL, { 16 }, "0/0:0r;0/0:0r;waits;" },
        { 0, REPL, { 36, 52, 64, 71 }, "36/0:2=item_001.txt,1r;0/0:0r;waits;" },
        { 0, REPL, { 72, 104, 128, 256, 4096 }, "36/0:2=item_001.txt,1r;72/0:4=item_000.txt,5=item_001.txt,2r;waits;" },
        { 0, LONG20, { 16, 36, 52, 64, 71, 72 }, "0/0:0r;waits;" },
        { 0, LONG20, { 104, 128, 256, 4096 }, "104/0:4=old_name_20_char.txt,5=new_name_20_char.txt,2r;waits;" },
        { 0, AWAY, { 16 }, "0/0:0r;waits;" },
        { 0, AWAY, { 36, 52, 64, 71, 72, 104, 128, 256, 4096 }, "36/0:2=item_000.txt,1r;waits;" },
        { 0, RECREATE, { 16 }, "0/0:0r;0/0:0r;waits;" },
        { 0, RECREATE, { 36, 52, 64, 71, 72, 104, 128, 256, 4096 }, "36/0:2=item_000.txt,1r;36/0:1=item_001.txt,1r;waits;" },
        { 1, RENAME, { 36, 64 }, "14/0:1=z,1r; | 0/0:0r;waits;" },
        { 1, RENAME, { 128 }, "14/0:1=z,1r; | 72/0:4=item_000.txt,5=item_001.txt,2r;waits;" },
        { 1, REPL, { 36, 64 }, "14/0:1=z,1r; | 36/0:2=item_001.txt,1r;0/0:0r;waits;" },
        { 1, REPL, { 128 }, "14/0:1=z,1r; | 36/0:2=item_001.txt,1r;72/0:4=item_000.txt,5=item_001.txt,2r;waits;" },
        { 1, LONG20, { 36, 64 }, "14/0:1=z,1r; | 0/0:0r;waits;" },
        { 1, LONG20, { 128 }, "14/0:1=z,1r; | 104/0:4=old_name_20_char.txt,5=new_name_20_char.txt,2r;waits;" },
        { 1, AWAY, { 36, 64, 128 }, "14/0:1=z,1r; | 36/0:2=item_000.txt,1r;waits;" },
        { 1, RECREATE, { 36, 64, 128 }, "14/0:1=z,1r; | 36/0:2=item_000.txt,1r;36/0:1=item_001.txt,1r;waits;" },
    };
    static const WCHAR *const names[][2] = { { L"item_000.txt", L"item_001.txt" }, { L"item_000.txt", L"item_001.txt" },
        { L"old_name_20_char.txt", L"new_name_20_char.txt" }, { L"item_000.txt", L"dir\\item_000.txt" }, { L"item_000.txt", L"item_001.txt" } };
    WCHAR p[600], a[256], b[256];
    for (int i = 0; i < (int)(sizeof bursts / sizeof *bursts); i++)
        burst(__LINE__, bursts[i].first, bursts[i].later, bursts[i].files, bursts[i].wait, bursts[i].want);
    rq_path(p, L"dir"); CHECK(CreateDirectoryW(p, NULL));
    for (int i = 0; i < (int)(sizeof changes / sizeof *changes); i++)
        for (int k = 0; k < 10 && changes[i].size[k]; k++)
            one_change(__LINE__, changes[i].after_4096, changes[i].op, names[changes[i].op][0], names[changes[i].op][1], changes[i].size[k], changes[i].want);
    rq_path(p, L"dir"); CHECK(RemoveDirectoryW(p));
    /* longer names, by the same rule. Bug: the records of a rename were taken together, and all of them were lost */
    static const struct { int op, len; DWORD size; const char *want; } lengths[] = {
        { RENAME, 130, 536, "0/0:0r;waits;" }, { RENAME, 130, 544, "544/0:2r;waits;" },
        { REPL, 130, 536, "272/0:1r;0/0:0r;waits;" }, { REPL, 240, 1024, "492/0:1r;984/0:2r;waits;" } };
    for (int i = 0; i < 4; i++) {
        for (int k = 0; k < lengths[i].len; k++) { a[k] = L'a'; b[k] = L'b'; }
        a[lengths[i].len] = b[lengths[i].len] = 0;
        one_change(__LINE__, FALSE, lengths[i].op, a, b, lengths[i].size, lengths[i].want);
    }
}

/* What ends a waiting request without a change. Recorded on 10.0.26100 x64 and x86: the last CloseHandle ends it with success
 * and 0 bytes (sweep120 q1440.lastclose.ReadDirectoryChangesW.event, .iocp, .no_event), not while another handle is left
 * (.event.other_handle_left); CancelIoEx with 995. How a completion routine sees it is inferred. */
enum { EVENT, PORT, OTHER_HANDLE, NO_EVENT, ROUTINE };
static void test_last_close(int how, BOOL cancel)
{
    static OVERLAPPED o;
    static DWORD buf[256];
    HANDLE d = open_dir(TRUE), port = NULL, dup = NULL, ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    const ULONG_PTR status = how == OTHER_HANDLE && !cancel ? 0x103 : cancel ? 0xC0000120 : 0x10B;
    const DWORD err = cancel ? ERROR_OPERATION_ABORTED : 0;
    OVERLAPPED *got = NULL;
    ULONG_PTR key = 0;
    DWORD n = 0x5555;
    memset(&o, 0, sizeof o);
    if (how == EVENT || how == OTHER_HANDLE) o.hEvent = ev;
    if (how == PORT) port = CreateIoCompletionPort(d, NULL, 77, 0);
    if (how == OTHER_HANDLE) CHECK(DuplicateHandle(GetCurrentProcess(), d, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    routine_calls = 0; routine_err = routine_bytes = 0x5555;
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &o, how == ROUTINE ? routine : NULL));
    CHECK((DWORD)o.Internal == 0x103);
    if (cancel) CHECK(CancelIoEx(d, &o));
    CHECK(CloseHandle(d));
    if (how == PORT) {
        SetLastError(0);
        CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, 5000) == !cancel && GetLastError() == err && got == &o && key == 77 && n == 0);
        CHECK(!GetQueuedCompletionStatus(port, &n, &key, &got, 0) && !got);   /* one packet */
    } else if (status == 0x103) CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT);
    else if (o.hEvent) {
        SetLastError(0);
        CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
        CHECK(GetOverlappedResult(GetCurrentProcess(), &o, &n, FALSE) == !cancel && GetLastError() == err && n == 0);
    } else if (how == ROUTINE) {
        for (int i = 0; i < 100 && !routine_calls; i++) SleepEx(50, TRUE);
        CHECK(routine_calls == 1 && routine_err == err && routine_bytes == 0);
    }
    if ((DWORD)o.Internal != (DWORD)status || o.InternalHigh) printf("how %d, cancel %d: status %lx\n", how, cancel, (DWORD)o.Internal);
    CHECK((DWORD)o.Internal == (DWORD)status && o.InternalHigh == 0);
    if (dup) { CHECK(CloseHandle(dup) && WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0); }
    if (port) CloseHandle(port);
    CloseHandle(ev);
    routine_calls = 0;
}

/* The last CloseHandle comes while ReadDirectoryChangesW is under way: the request ends. Bug: queued after that, a
 * synchronous one waited for ever. first: the call that makes the watch; tree: that takes long */
static struct { HANDLE d; OVERLAPPED ov; BOOL sync, tree, r; DWORD err; BYTE buf[1024] __attribute__((aligned(8))); } late;
static volatile LONG late_go, late_in, late_done;
static void spin_until(volatile LONG *v, LONG want)
{
    for (int n = 1; *v < want; n++) if (n % 256) YieldProcessor(); else SwitchToThread();
}
static DWORD WINAPI late_thread(void *rounds)
{
    for (LONG i = 1; ; i++) {
        DWORD n;
        spin_until(&late_go, i);
        if (late_go > (LONG)(LONG_PTR)rounds) return 0;
        InterlockedExchange(&late_in, i);
        late.r = ReadDirectoryChangesW(late.d, late.buf, sizeof late.buf, late.tree, FILE_NOTIFY_CHANGE_FILE_NAME, &n, late.sync ? NULL : &late.ov, NULL);
        late.err = late.r ? 0 : GetLastError();
        InterlockedExchange(&late_done, i);
    }
}
static void test_late(int want, BOOL sync, BOOL first, BOOL tree)   /* until the close came in time that often */
{
    const LONG rounds = 5000;
    int pending = 0, ended = 0, waits = 0;
    late_go = late_in = late_done = 0;
    HANDLE t = CreateThread(NULL, 0, late_thread, (void *)(LONG_PTR)rounds, 0, NULL);
    for (LONG i = 1; i <= rounds && ended < want; i++) {
        OVERLAPPED ov = { 0 };
        DWORD n;
        late.d = open_dir(TRUE);
        late.sync = sync;
        late.tree = tree;
        memset(&late.ov, 0, sizeof late.ov);
        if (!first) {
            CHECK(ReadDirectoryChangesW(late.d, late.buf, sizeof late.buf, tree, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL) && CancelIo(late.d));
            CHECK(!GetOverlappedResult(late.d, &ov, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
        }
        InterlockedExchange(&late_go, i);
        spin_until(&late_in, i);
        if (tree) Sleep(1); else for (volatile int s = 0; s < i * 37 % 6000; s++) {}
        CloseHandle(late.d);
        ULONGLONG end = GetTickCount64() + 3000;
        while (late_done < i && GetTickCount64() < end) SwitchToThread();
        if (late_done < i) {   /* a change ends it */
            WCHAR p[MAX_PATH];
            waits++;
            path(p, L"late"); CloseHandle(CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL));
            spin_until(&late_done, i);
            break;
        }
        /* (a call that came too late altogether did not start) */
        if (late.r) { ended++; pending += *(volatile ULONG_PTR *)&late.ov.Internal == 0x103; }
        else if (sync && late.err == ERROR_OPERATION_ABORTED) ended++;
        else CHECK(late.err == ERROR_INVALID_HANDLE);
    }
    if (pending || waits) printf("%d requests wait after CloseHandle, %d ended (sync %d, first %d, tree %d)\n", pending + waits, ended, sync, first, tree);
    CHECK(!pending && !waits);
    CHECK(ended == want || waits);
    InterlockedExchange(&late_go, rounds + 1);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
}
static void test_close_races(void)
{
    WCHAR p[MAX_PATH], rel[32];
    for (int first = 0; first < 2; first++) { test_late(50, FALSE, first, FALSE); test_late(50, TRUE, first, FALSE); }
    path(p, L"big"); CHECK(CreateDirectoryW(p, NULL));
    for (int i = 0; i < 500; i++) { swprintf(rel, 32, L"big\\%d", i); path(p, rel); CHECK(CreateDirectoryW(p, NULL)); }
    test_late(5, FALSE, TRUE, TRUE);
    test_late(5, TRUE, TRUE, TRUE);
    for (int i = 0; i < 500; i++) { swprintf(rel, 32, L"big\\%d", i); path(p, rel); CHECK(RemoveDirectoryW(p)); }
    path(p, L"big"); CHECK(RemoveDirectoryW(p));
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

/* dirwatch.exe calls DIR REQUEST: calls for another directory from the time the file REQUESTn appears until the changes in
 * DIR were too many: "longest call, all calls (ms)", three times */
static int calls_meanwhile(const char *dir, const char *request)
{
    LARGE_INTEGER hz, begin, a, b;
    char tmp[MAX_PATH], name[MAX_PATH];
    static DWORD buf[256];
    OVERLAPPED ov = { .hEvent = CreateEventW(NULL, TRUE, FALSE, NULL) };
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED;
    GetTempPathA(MAX_PATH, tmp);
    QueryPerformanceFrequency(&hz);
    rd.d = CreateFileA(dir, FILE_LIST_DIRECTORY, share, NULL, OPEN_EXISTING, flags, NULL);
    rd.ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE d = CreateFileA(tmp, FILE_LIST_DIRECTORY, share, NULL, OPEN_EXISTING, flags, NULL);
    for (int i = 0; i < 3; i++) {
        DWORD n = 1;
        LONGLONG longest = 0;
        arm();
        printf("ready\n"); fflush(stdout);
        snprintf(name, sizeof name, "%s%d", request, i);
        while (GetFileAttributesA(name) == INVALID_FILE_ATTRIBUTES) Sleep(1);
        QueryPerformanceCounter(&begin);
        for (b = begin; WaitForSingleObject(rd.ov.hEvent, 0) == WAIT_TIMEOUT;) {
            a = b;
            CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL) && CancelIo(d));
            QueryPerformanceCounter(&b);
            if (b.QuadPart - a.QuadPart > longest) longest = b.QuadPart - a.QuadPart;
        }
        CHECK(GetOverlappedResult(rd.d, &rd.ov, &n, TRUE) && n == 0);
        rd.armed = FALSE;
        printf("%.3f %.3f\n", longest * 1e3 / hz.QuadPart, (b.QuadPart - begin.QuadPart) * 1e3 / hz.QuadPart); fflush(stdout);
    }
    return fails != 0;
}

static int replace_in_root(void)   /* prints the first change */
{
    static DWORD buf[1024];
    const FILE_NOTIFY_INFORMATION *r = (const void *)buf;
    OVERLAPPED ov = { .hEvent = CreateEventW(NULL, TRUE, FALSE, NULL) };
    DWORD n = 0;
    CHECK(CreateDirectoryW(L"Z:\\t", NULL));
    wcscpy(root, L"Z:\\t"); touch(L"a.txt", "a"); touch(L"b.txt", "b");
    HANDLE d = CreateFileW(L"Z:\\", FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ReadDirectoryChangesW(d, buf, sizeof buf, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL));
    CHECK(MoveFileExW(L"Z:\\t\\a.txt", L"Z:\\t\\b.txt", MOVEFILE_REPLACE_EXISTING));
    CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0 && GetOverlappedResult(d, &ov, &n, FALSE) && n);
    printf("%lu %.*ls\n", r->Action, (int)(r->FileNameLength / 2), r->FileName);
    return fails;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "root")) return replace_in_root();
    if (argc == 4 && !strcmp(argv[1], "calls")) return calls_meanwhile(argv[2], argv[3]);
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
    /* the first call makes the watch: what changes before is not reported, and make_later's file would never come */
    HANDLE self, c;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self, 0, FALSE, DUPLICATE_SAME_ACCESS));
    c = CreateThread(NULL, 0, cancel_sync, self, 0, NULL);
    CHECK(!ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, all, &n, NULL, NULL) && GetLastError() == ERROR_OPERATION_ABORTED);
    CHECK(WaitForSingleObject(c, 5000) == WAIT_OBJECT_0); CloseHandle(c); CloseHandle(self);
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
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, 2000) && got == &ov2 && key == 77 && n == 0 && ov2.Internal == 0x10B);   /* (recorded: test_last_close) */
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
    for (int how = EVENT; how <= ROUTINE; how++) { test_last_close(how, FALSE); test_last_close(how, TRUE); }
    test_close_races();
    test_request_sizes();
    CHECK(RemoveDirectoryW(q));
    path(p, L"sub"); RemoveDirectoryW(p);
    RemoveDirectoryW(root);
    if (!fails) printf("DIRWATCH OK\n");
    return fails != 0;
}
