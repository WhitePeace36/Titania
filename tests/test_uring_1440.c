/* Asynchronous requests that end with an error nobody caused, and errors that nobody was told of.
 * argv: share    a pipe read is pending; another thread gives the pipe to a child process and ends (bug ASY-1: the first data
 *                completed the read with ERROR_OPERATION_ABORTED: io_uring gives up a poll whose submitting task has gone)
 *       order F  two reads of such a pipe, and of the FIFO F, are pending: the first gets the first data
 *       rights   ReadFileEx, WriteFileEx, ReadFileScatter on a handle without the right (ASY-2); Internal after a refused call (ASY-10)
 *       errors   a disk error after the first part of a read (ASY-6)
 *       half DIR the same on a tmpfs (DIR) with TITANIA_TEST_SHORT_READ=fail + TITANIA_TEST_HOOKS=1: the first half, then EIO
 *       watch    a folder watch is not woken for changes that its filter leaves out (ASY-8) */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fflush(stdout); } } while (0)
static ULONG_PTR status_of(const OVERLAPPED *ov) { return *(volatile const ULONG_PTR *)&ov->Internal; }
static DWORD number_in(const char *path, const char *field)
{
    char b[4096]; DWORD n = 0;
    HANDLE f = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, b, sizeof b - 1, &n, NULL) && n, "%s", path);
    CloseHandle(f);
    b[n] = 0;
    char *p = strstr(b, field);
    CHECK(p != NULL, "no %s in %s", field, path);
    return p ? strtoul(p + strlen(field), NULL, 10) : 0;
}

/* ---- share ---- */
typedef struct { HANDLE pipe, child; char cmd[MAX_PATH + 40]; int by_handle; DWORD tid; HANDLE shared, stay; } Share;
static DWORD WINAPI sharer(void *arg)
{
    Share *s = arg;
    s->tid = number_in("Z:\\proc\\thread-self\\status", "\nPid:");
    if (s->by_handle) {
        HANDLE there;
        CHECK(DuplicateHandle(GetCurrentProcess(), s->pipe, s->child, &there, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
        SetEvent(s->shared);
        if (s->stay) WaitForSingleObject(s->stay, 20000);
        return 0;
    }
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = si.hStdOutput = si.hStdError = s->pipe;
    CHECK(CreateProcessA(NULL, s->cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess");
    s->child = pi.hProcess;
    CloseHandle(pi.hThread);
    SetEvent(s->shared);
    if (s->stay) WaitForSingleObject(s->stay, 20000);
    return 0;
}
/* the sharing thread has ended, for Linux too: only then is what it submitted without a task. stay: it waits for that */
static HANDLE share(Share *s)
{
    char task[64];
    s->shared = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, sharer, s, 0, NULL);
    CHECK(WaitForSingleObject(s->shared, 10000) == WAIT_OBJECT_0, "the pipe is not shared");
    CloseHandle(s->shared);
    if (s->stay) return t;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "the sharing thread");
    CloseHandle(t);
    snprintf(task, sizeof task, "Z:\\proc\\self\\task\\%lu", s->tid);
    int i = 0;
    while (i < 500 && GetFileAttributesA(task) != INVALID_FILE_ATTRIBUTES) { Sleep(2); i++; }
    CHECK(s->tid && i < 500, "the sharing thread %lu is still there", s->tid);
    return NULL;
}
enum { BY_EVENT, BY_PORT, CANCEL, CLOSE, TWO, TWO_ALIVE, HOWS };
static const char *const hows[HOWS] = { "event", "port", "cancel", "close", "two reads", "two reads, the sharing thread lives" };
static void share_case(int by_handle, int how, HANDLE child, HANDLE go, const char *exe)
{
    char name[80], b[3][8] = { { 0 } };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    OVERLAPPED ov[2] = { { 0 } }, *got = NULL;
    DWORD n = 0, e;
    ULONG_PTR key = 0;
    BOOL ok;
    Share s = { .by_handle = by_handle, .child = child };
    const char *const what = hows[how], *const way = by_handle ? "DuplicateHandle" : "CreateProcess";
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_uring_%lu_%d_%d", GetCurrentProcessId(), by_handle, how);
    snprintf(s.cmd, sizeof s.cmd, "\"%s\" child %llu", exe, (unsigned long long)(uintptr_t)go);
    s.pipe = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 4096, 4096, 0, &sa);
    HANDLE c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL), port = NULL;
    CHECK(s.pipe != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "a pipe");
    if (how == BY_PORT) CHECK((port = CreateIoCompletionPort(s.pipe, NULL, 7, 1)) != NULL, "a port");
    for (int i = 0; i < (how >= TWO ? 2 : 1); i++) {
        if (how != BY_PORT) ov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(!ReadFile(s.pipe, b[i], sizeof b[i], NULL, &ov[i]) && GetLastError() == ERROR_IO_PENDING, "%s, %s: ReadFile", way, what);
    }
    if (how == TWO_ALIVE) s.stay = CreateEventW(NULL, TRUE, FALSE, NULL);
    const HANDLE t = share(&s);
    CHECK(status_of(&ov[0]) == STATUS_PENDING, "%s, %s: status %lx before any data", way, what, (DWORD)status_of(&ov[0]));
    if (how == CANCEL) {
        CHECK(CancelIoEx(s.pipe, &ov[0]), "%s: CancelIoEx", way);
        SetLastError(0);
        ok = GetOverlappedResult(s.pipe, &ov[0], &n, TRUE);
        CHECK(!ok && GetLastError() == ERROR_OPERATION_ABORTED, "%s: a cancelled read = %d", way, ok);
    } else if (how == CLOSE) {
        CloseHandle(s.pipe);
        s.pipe = NULL;
        CHECK(WaitForSingleObject(ov[0].hEvent, 5000) == WAIT_OBJECT_0 && status_of(&ov[0]) != STATUS_PENDING, "%s: CloseHandle leaves the read pending", way);
    }
    if (how != CLOSE) CHECK(WriteFile(c, "abcd", 4, &n, NULL) && n == 4, "%s, %s: WriteFile", way, what);
    if (how == CANCEL) {   /* the data is for the next read, the cancelled one's buffer is the program's */
        ResetEvent(ov[0].hEvent);
        ok = ReadFile(s.pipe, b[2], sizeof b[2], NULL, &ov[0]) || GetLastError() == ERROR_IO_PENDING;
        CHECK(ok && GetOverlappedResult(s.pipe, &ov[0], &n, TRUE) && n == 4 && !memcmp(b[2], "abcd", 4) && !b[0][0], "%s: the read after a cancelled one: %lu bytes", way, n);
    } else if (how == BY_PORT) {
        SetLastError(0);
        ok = GetQueuedCompletionStatus(port, &n, &key, &got, 5000);
        CHECK(ok && n == 4 && key == 7 && got == &ov[0] && !memcmp(b[0], "abcd", 4), "%s, port: %d, %lu bytes, status %lx", way, ok, n, (DWORD)status_of(&ov[0]));
    } else if (how != CLOSE) {
        n = 0; SetLastError(0);
        e = WaitForSingleObject(ov[0].hEvent, 5000);
        ok = GetOverlappedResult(s.pipe, &ov[0], &n, FALSE);
        CHECK(!e && ok && n == 4 && !memcmp(b[0], "abcd", 4), "%s, %s: wait %lu, result %d, %lu bytes, status %lx", way, what, e, ok, n, (DWORD)status_of(&ov[0]));
        if (how >= TWO) {
            CHECK(status_of(&ov[1]) == STATUS_PENDING, "%s, %s: the second read ended with the first message, status %lx", way, what, (DWORD)status_of(&ov[1]));
            CHECK(WriteFile(c, "xyz", 3, &n, NULL) && n == 3, "%s: the second message", way);
            CHECK(!WaitForSingleObject(ov[1].hEvent, 5000) && GetOverlappedResult(s.pipe, &ov[1], &n, FALSE) && n == 3 && !memcmp(b[1], "xyz", 3), "%s, %s: the second read: %lu bytes, status %lx", way, what, n, (DWORD)status_of(&ov[1]));
        }
    }
    if (t) { SetEvent(s.stay); WaitForSingleObject(t, 10000); CloseHandle(t); CloseHandle(s.stay); }
    if (!by_handle) CloseHandle(s.child);
    for (int i = 0; i < 2; i++) if (ov[i].hEvent) CloseHandle(ov[i].hEvent);
    if (s.pipe) CloseHandle(s.pipe);
    if (port) CloseHandle(port);
    CloseHandle(c);
}
static void test_share(int from, int to)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 40];
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    HANDLE go = CreateEventW(&sa, TRUE, FALSE, NULL);   /* the children live until it is set */
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child %llu", exe, (unsigned long long)(uintptr_t)go);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess");
    for (int how = from; how < to; how++) share_case(1, how, pi.hProcess, go, exe);
    for (int how = from; how < to; how++) share_case(0, how, NULL, go, exe);
    SetEvent(go);
    CHECK(!WaitForSingleObject(pi.hProcess, 10000), "the child");
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(go);
}

static void test_fifo(const char *fifo)
{
    char b[2][8] = { { 0 } };
    OVERLAPPED ov[2] = { { 0 } };
    DWORD n = 0;
    HANDLE r = CreateFileA(fifo, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE w = CreateFileA(fifo, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(r != INVALID_HANDLE_VALUE && w != INVALID_HANDLE_VALUE, "open %s", fifo);
    for (int i = 0; i < 2; i++) {
        ov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(!ReadFile(r, b[i], sizeof b[i], NULL, &ov[i]) && GetLastError() == ERROR_IO_PENDING, "FIFO: ReadFile");
    }
    CHECK(WriteFile(w, "abcd", 4, &n, NULL) && n == 4, "FIFO: WriteFile");
    CHECK(!WaitForSingleObject(ov[0].hEvent, 5000) && GetOverlappedResult(r, &ov[0], &n, FALSE) && n == 4 && !memcmp(b[0], "abcd", 4), "FIFO: the first read: %lu bytes, status %lx", n, (DWORD)status_of(&ov[0]));
    CHECK(status_of(&ov[1]) == STATUS_PENDING, "FIFO: the second read ended with the first data, status %lx", (DWORD)status_of(&ov[1]));
    CHECK(WriteFile(w, "xyz", 3, &n, NULL) && n == 3, "FIFO: WriteFile");
    CHECK(!WaitForSingleObject(ov[1].hEvent, 5000) && GetOverlappedResult(r, &ov[1], &n, FALSE) && n == 3 && !memcmp(b[1], "xyz", 3), "FIFO: the second read: %lu bytes, status %lx", n, (DWORD)status_of(&ov[1]));
    /* the one that waits behind another is cancelled, the other goes on */
    for (int i = 0; i < 2; i++) CHECK(!ReadFile(r, b[i], sizeof b[i], NULL, &ov[i]) && GetLastError() == ERROR_IO_PENDING, "FIFO: ReadFile");
    CHECK(CancelIoEx(r, &ov[1]) && !GetOverlappedResult(r, &ov[1], &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED, "FIFO: CancelIoEx of the second read");
    CHECK(status_of(&ov[0]) == STATUS_PENDING && WriteFile(w, "12", 2, &n, NULL), "FIFO: the first read after that, status %lx", (DWORD)status_of(&ov[0]));
    CHECK(GetOverlappedResult(r, &ov[0], &n, TRUE) && n == 2 && !memcmp(b[0], "12", 2), "FIFO: the first read after that: %lu bytes", n);
    for (int i = 0; i < 2; i++) CloseHandle(ov[i].hEvent);
    CloseHandle(r); CloseHandle(w);
}

/* ---- rights ---- */
static int routine_ran;
static void CALLBACK routine(DWORD e, DWORD n, OVERLAPPED *ov) { (void)e; (void)n; (void)ov; routine_ran++; }
static HANDLE with_right(HANDLE f, DWORD access)
{
    HANDLE h = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), f, GetCurrentProcess(), &h, access, FALSE, 0), "DuplicateHandle %lx", access);
    return h;
}
static void test_rights(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    BYTE *page = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FILE_SEGMENT_ELEMENT seg[2] = { { 0 } };
    DWORD n;
    BOOL ok;
    seg[0].Buffer = PtrToPtr64(page);
    GetTempPathA(sizeof dir, dir);
    snprintf(path, sizeof path, "%stt_uring_%lu.bin", dir, GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    OVERLAPPED ov = { 0 };
    memset(page, 'a', 4096);
    CHECK((WriteFile(f, page, 4096, NULL, &ov) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(f, &ov, &n, TRUE) && n == 4096, "the file");
    const HANDLE w = with_right(f, FILE_WRITE_DATA | SYNCHRONIZE), r = with_right(f, FILE_READ_DATA | SYNCHRONIZE), a = with_right(f, FILE_APPEND_DATA | SYNCHRONIZE);
#define REFUSED(call, err, internal) do { \
        memset(&ov, 0, sizeof ov); routine_ran = 0; SetLastError(0); ok = (call); DWORD e_ = GetLastError(); SleepEx(0, TRUE); \
        CHECK(!ok && e_ == (err) && !routine_ran && status_of(&ov) == (internal), #call ": %d, error %lu, routine %d, Internal %lx", ok, e_, routine_ran, (DWORD)status_of(&ov)); \
    } while (0)
    REFUSED(ReadFileEx(w, page, 4096, &ov, routine), ERROR_ACCESS_DENIED, 0);
    REFUSED(ReadFileEx(a, page, 4096, &ov, routine), ERROR_ACCESS_DENIED, 0);
    REFUSED(ReadFileScatter(w, seg, 4096, NULL, &ov), ERROR_ACCESS_DENIED, status_of(&ov));
    REFUSED(WriteFileEx(r, page, 4096, &ov, routine), ERROR_ACCESS_DENIED, 0);
    REFUSED(WriteFileGather(r, seg, 4096, NULL, &ov), ERROR_ACCESS_DENIED, status_of(&ov));
    /* RUN4-ANSWERS.md line 15 (10.0.26100.34034): a refused ReadFile leaves Internal at 103h, ReadFileEx at 0;
     * RUN3-ANSWERS.md line 75: a WriteFile refused with 112 leaves 103h, so WriteFile stores it before it asks, too */
    REFUSED(ReadFile(w, page, 4096, NULL, &ov), ERROR_ACCESS_DENIED, STATUS_PENDING);
    REFUSED(ReadFile(f, page, 100, NULL, &ov), ERROR_INVALID_PARAMETER, STATUS_PENDING);
    SetLastError(0);
    CHECK(!GetOverlappedResult(f, &ov, &n, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE, "GetOverlappedResult after a refused read");
    REFUSED(ReadFile(f, (void *)16, 4096, NULL, &ov), ERROR_NOACCESS, STATUS_PENDING);
    REFUSED(ReadFileEx(f, page, 100, &ov, routine), ERROR_INVALID_PARAMETER, 0);
    REFUSED(WriteFile(r, page, 4096, NULL, &ov), ERROR_ACCESS_DENIED, STATUS_PENDING);
    REFUSED(WriteFile(f, page, 100, NULL, &ov), ERROR_INVALID_PARAMETER, STATUS_PENDING);
    /* with the right, and to append only, they work as before */
    memset(&ov, 0, sizeof ov); memset(page, 0, 4096);
    CHECK(ReadFileEx(r, page, 4096, &ov, routine) && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION && routine_ran == 1 && ov.InternalHigh == 4096 && page[4095] == 'a', "ReadFileEx with the right");
    memset(&ov, 0, sizeof ov); memset(page, 0, 4096);
    CHECK((ReadFileScatter(r, seg, 4096, NULL, &ov) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(r, &ov, &n, TRUE) && n == 4096 && page[4095] == 'a', "ReadFileScatter with the right");
    memset(&ov, 0, sizeof ov); routine_ran = 0;
    CHECK(WriteFileEx(w, page, 4096, &ov, routine) && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION && routine_ran == 1, "WriteFileEx with the right");
    memset(&ov, 0, sizeof ov); routine_ran = 0; ov.Offset = ov.OffsetHigh = ~0u;
    CHECK(WriteFileEx(a, page, 4096, &ov, routine) && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION && routine_ran == 1, "WriteFileEx with FILE_APPEND_DATA");
    CloseHandle(w); CloseHandle(r); CloseHandle(a); CloseHandle(f);
    DeleteFileA(path);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- errors: /proc/self/mem is a regular file whose bytes are this process' memory: a read that runs into addresses where
 * nothing is mapped gets the part before them, and the rest is an EIO ---- */
static unsigned long long last_page_before_a_gap(void)
{
    static char maps[1 << 20];
    unsigned long long end = 0, from, to;
    DWORD n = 0, got;
    HANDLE f = CreateFileA("Z:\\proc\\self\\maps", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    while (n < sizeof maps - 1 && ReadFile(f, maps + n, sizeof maps - 1 - n, &got, NULL) && got) n += got;
    CloseHandle(f);
    for (char *l = maps; l && *l; l = strchr(l, '\n'), l = l ? l + 1 : l) {
        char *p;
        from = _strtoui64(l, &p, 16); to = _strtoui64(p + 1, &p, 16);
        if (end && from > end) break;
        end = p[1] == 'r' ? to : 0;
    }
    CHECK(end, "no gap in the address space");
    return end - 4096;
}
static void test_errors(void)
{
    BYTE buf[8192];
    HANDLE f = CreateFileA("Z:\\proc\\self\\mem", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER at, now, none = { { 0 } };
    DWORD n = 77;
    at.QuadPart = (LONGLONG)last_page_before_a_gap();
    CHECK(f != INVALID_HANDLE_VALUE && SetFilePointerEx(f, at, NULL, FILE_BEGIN), "/proc/self/mem");
    CHECK(ReadFile(f, buf, 4096, &n, NULL) && n == 4096, "the part that is there: %lu bytes", n);
    SetFilePointerEx(f, at, NULL, FILE_BEGIN);
    SetLastError(0);
    BOOL ok = ReadFile(f, buf, 8192, &n, NULL);
    CHECK(!ok && n == 0 && GetLastError() == ERROR_IO_DEVICE, "a read that fails halfway = %d, %lu bytes", ok, n);
    CHECK(SetFilePointerEx(f, none, &now, FILE_CURRENT) && now.QuadPart == at.QuadPart, "the file pointer moved by %lld", now.QuadPart - at.QuadPart);
    CloseHandle(f);
}
static void test_half(const char *dir)
{
    enum { PAGES = 80, SIZE = PAGES * 4096 };   /* more than one preadv of ReadFileScatter takes */
    char path[MAX_PATH];
    BYTE *buf = VirtualAlloc(NULL, SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    static FILE_SEGMENT_ELEMENT seg[PAGES + 1];
    DWORD n = 77;
    BOOL ok;
    for (int i = 0; i < PAGES; i++) seg[i].Buffer = PtrToPtr64(buf + i * 4096);
    snprintf(path, sizeof path, "%s\\half.bin", dir);
    memset(buf, 'h', SIZE);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(WriteFile(f, buf, SIZE, &n, NULL) && n == SIZE, "the file");
    CloseHandle(f);
#define FAILS(what, handle, call) do { \
        OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); n = 0; SetLastError(0); ok = (call); \
        if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(handle, &ov, &n, TRUE); \
        CHECK(!ok && GetLastError() == ERROR_IO_DEVICE, what " that fails halfway = %d, %lu bytes", ok, n); \
        CloseHandle(ov.hEvent); } while (0)
    f = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    FAILS("a ReadFile", f, ReadFile(f, buf, SIZE, &n, NULL));
    CHECK(SetFilePointer(f, 0, NULL, FILE_CURRENT) == 0, "the file pointer");
    FAILS("a ReadFile at an offset", f, ReadFile(f, buf, SIZE, &n, &ov));
    CloseHandle(f);
    f = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    FAILS("an overlapped ReadFile", f, ReadFile(f, buf, SIZE, NULL, &ov));
    FAILS("a ReadFileScatter", f, ReadFileScatter(f, seg, SIZE, NULL, &ov));
    CloseHandle(f);
    DeleteFileA(path);
    VirtualFree(buf, 0, MEM_RELEASE);
}

/* ---- watch ---- */
typedef struct { HANDLE dir; OVERLAPPED ov; DWORD_PTR buf[512]; } Watch;
static void ask(Watch *w, DWORD filter, BOOL tree)
{
    ResetEvent(w->ov.hEvent);
    CHECK(ReadDirectoryChangesW(w->dir, w->buf, sizeof w->buf, tree, filter, NULL, &w->ov, NULL), "ReadDirectoryChangesW");
}
static void watch(Watch *w, const char *dir, DWORD filter, BOOL tree)
{
    memset(w, 0, sizeof *w);
    w->dir = CreateFileA(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(w->dir != INVALID_HANDLE_VALUE, "open %s", dir);
    w->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ask(w, filter, tree);
}
/* the first change that the watch tells is `action` of `name`; it is asked again, and what follows of it is taken */
static void told(Watch *w, DWORD action, const WCHAR *name, int line)
{
    DWORD n = 0;
    const FILE_NOTIFY_INFORMATION *i = (const FILE_NOTIFY_INFORMATION *)w->buf;
    BOOL ok = WaitForSingleObject(w->ov.hEvent, 5000) == WAIT_OBJECT_0 && GetOverlappedResult(w->dir, &w->ov, &n, FALSE) && n;
    CHECK(ok && i->Action == action && i->FileNameLength == wcslen(name) * 2 && !memcmp(i->FileName, name, i->FileNameLength),
          "called in line %d: wait %d, %lu bytes, action %lu, wanted %lu %ls", line, ok, n, ok ? i->Action : 0, action, name);
}
#define TOLD(w, action, name) told(w, action, name, __LINE__)
static BOOL quiet(Watch *w) { return WaitForSingleObject(w->ov.hEvent, 0) == WAIT_TIMEOUT && status_of(&w->ov) == STATUS_PENDING; }
static void done(Watch *w) { CancelIoEx(w->dir, NULL); DWORD n; GetOverlappedResult(w->dir, &w->ov, &n, TRUE); CloseHandle(w->dir); CloseHandle(w->ov.hEvent); }
static void put(HANDLE f, int times) { DWORD n; for (int i = 0; i < times; i++) CHECK(WriteFile(f, "x", 1, &n, NULL) && n == 1, "WriteFile"); }
static void test_watch(void)
{
    enum { WRITES = 1000 };
    static Watch names, sizes, attr, tree;
    char dir[MAX_PATH], sub[MAX_PATH + 8], file[MAX_PATH + 8], file2[MAX_PATH + 8], deep[MAX_PATH + 16];
    GetTempPathA(sizeof dir, dir);
    snprintf(dir + strlen(dir), sizeof dir - strlen(dir), "tt_uring_%lu", GetCurrentProcessId());
    snprintf(sub, sizeof sub, "%s\\sub", dir);
    snprintf(file, sizeof file, "%s\\a.txt", dir);
    snprintf(file2, sizeof file2, "%s\\b.txt", dir);
    snprintf(deep, sizeof deep, "%s\\c.txt", sub);
    CHECK(CreateDirectoryA(dir, NULL), "CreateDirectory");
    HANDLE f = CreateFileA(file, GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL);
    watch(&names, dir, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
    watch(&attr, dir, FILE_NOTIFY_CHANGE_ATTRIBUTES, FALSE);
    put(f, 10);
    DWORD before = number_in("Z:\\proc\\self\\io", "syscr:");
    put(f, WRITES);
    Sleep(50);
    DWORD reads = number_in("Z:\\proc\\self\\io", "syscr:") - before;
    printf("watch: %lu read calls for %d writes that no watch is about\n", reads, WRITES);
    CHECK(reads < 20, "%lu read calls of the process for %d writes that no watch is about", reads, WRITES);
    CHECK(quiet(&names) && quiet(&attr), "a watch for names or attributes ended with a write");
    /* a second and third watch of the folder, one with the tree, are told of the same writes */
    watch(&sizes, dir, FILE_NOTIFY_CHANGE_SIZE, FALSE);
    watch(&tree, dir, FILE_NOTIFY_CHANGE_LAST_WRITE, TRUE);
    put(f, 1);
    TOLD(&sizes, FILE_ACTION_MODIFIED, L"a.txt");
    TOLD(&tree, FILE_ACTION_MODIFIED, L"a.txt");
    CHECK(quiet(&names) && quiet(&attr), "a watch for names or attributes ended with a write next to another watch");
    done(&sizes);
    /* each filter still gets what it is for */
    CHECK(SetFileAttributesA(file, FILE_ATTRIBUTE_READONLY), "SetFileAttributes");
    TOLD(&attr, FILE_ACTION_MODIFIED, L"a.txt");
    CHECK(SetFileAttributesA(file, FILE_ATTRIBUTE_NORMAL) && quiet(&names), "a watch for names ended with an attribute");
    done(&attr);
    done(&tree);
    HANDLE g = CreateFileA(file2, GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL);
    TOLD(&names, FILE_ACTION_ADDED, L"b.txt");
    /* the filter of the handle's first request stays */
    ask(&names, FILE_NOTIFY_CHANGE_SIZE, FALSE);
    put(g, 5);
    Sleep(50);
    CHECK(quiet(&names), "a second filter counts");
    CloseHandle(g);
    DeleteFileA(file2);
    TOLD(&names, FILE_ACTION_REMOVED, L"b.txt");
    done(&names);
    /* a folder that is new in the tree */
    watch(&tree, dir, FILE_NOTIFY_CHANGE_SIZE, TRUE);
    CHECK(CreateDirectoryA(sub, NULL), "CreateDirectory");
    g = CreateFileA(deep, GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL);
    CHECK(quiet(&tree), "a watch for sizes ended with new names");
    for (int i = 0; i < 200; i++) { put(g, 1); if (WaitForSingleObject(tree.ov.hEvent, 10) == WAIT_OBJECT_0) break; }   /* the new folder is watched a moment later */
    TOLD(&tree, FILE_ACTION_MODIFIED, L"sub\\c.txt");
    done(&tree);
    CloseHandle(g); CloseHandle(f);
    DeleteFileA(deep); RemoveDirectoryA(sub); DeleteFileA(file);
    CHECK(RemoveDirectoryA(dir), "RemoveDirectory");
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "child")) return WaitForSingleObject((HANDLE)(uintptr_t)_strtoui64(argv[2], NULL, 10), 20000) != WAIT_OBJECT_0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "share")) test_share(0, TWO);
        else if (!strcmp(argv[i], "order") && i + 1 < argc) { test_share(TWO, HOWS); test_fifo(argv[++i]); }
        else if (!strcmp(argv[i], "rights")) test_rights();
        else if (!strcmp(argv[i], "errors")) test_errors();
        else if (!strcmp(argv[i], "half") && i + 1 < argc) test_half(argv[++i]);
        else if (!strcmp(argv[i], "watch")) test_watch();
        else CHECK(0, "unknown case %s", argv[i]);
    }
    if (argc < 2) CHECK(0, "no case");
    if (fails) { printf("TEST_URING_1440: %d failures\n", fails); return 1; }
    printf("TEST_URING_1440 OK\n");
    return 0;
}
