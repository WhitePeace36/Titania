/* Asynchronous requests that end with an error nobody caused, and errors that nobody was told of.
 * argv: share    a pipe read is pending; another thread gives the pipe to a child process and ends (bug ASY-1: the first data
 *                completed the read with ERROR_OPERATION_ABORTED: io_uring gives up a poll whose submitting task has gone)
 *       order F  two reads of such a pipe, and of the FIFO F, are pending: the first gets the first data; three of them, when the
 *                oldest is cancelled, its thread ends, a message is longer than a read, the other end or the pipe is closed;
 *                ReadFileEx waits and gets a part of a message (OVR-1)
 *       turn     a read or write that is issued while older ones wait has its turn after them, also when the data or the room for
 *                the oldest is there already (URING-2, URR-4); TITANIA_TEST_IO_PAUSE places 0 and 13 make that moment last
 *       rights   ReadFileEx, WriteFileEx, ReadFileScatter on a handle without the right (ASY-2); Internal after a refused call
 *                (ASY-10, OVL-1); what the file system refuses to read, a folder or a locked range, is pending and ends with an
 *                error (URR-1, URR-2); a full disk and NtWriteFile (OVL-6); mailslots and
 *                CreatePipe (OVR-2, OVR-3)
 *       errors   a disk error after the first part of a read (ASY-6)
 *       half DIR the same on a tmpfs (DIR) with TITANIA_TEST_SHORT_READ=fail + TITANIA_TEST_HOOKS=1: the first half, then EIO
 *       watch    a folder watch is not woken for changes that its filter leaves out (ASY-8) */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <winternl.h>
#include <ntstatus.h>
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
/* three reads of a pipe that the child has, too: what the oldest leaves behind, however it ends, is for the next one */
typedef struct { HANDLE pipe; OVERLAPPED *ov; char *b; HANDLE asked, end; } Oldest;
static DWORD WINAPI ask_and_end(void *arg)
{
    Oldest *a = arg;
    CHECK(!ReadFile(a->pipe, a->b, 8, NULL, a->ov) && GetLastError() == ERROR_IO_PENDING, "ReadFile of the thread");
    SetEvent(a->asked);
    WaitForSingleObject(a->end, 10000);
    return 0;
}
enum { THREE, CANCEL_OLDEST, THREAD_ENDS, PART, OTHER_END, CLOSE_PIPE, ORDERS };
static void order_case(int how, HANDLE child)
{
    static const char *const names[ORDERS] = { "three reads", "the oldest is cancelled", "the oldest one's thread ends", "part of a message", "the other end closes", "CloseHandle" };
    const char *const what = names[how];
    char name[80], b[3][8] = { { 0 } };
    OVERLAPPED ov[3] = { { 0 } };
    DWORD n = 0;
    HANDLE there, t = NULL;
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_uring_order_%lu_%d", GetCurrentProcessId(), how);
    HANDLE p = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 4096, 4096, 0, NULL);
    HANDLE c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(p != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "a pipe");
    /* (CLOSE_PIPE without it: on Windows the reads end with the last handle, URS-3) */
    if (how != CLOSE_PIPE) CHECK(DuplicateHandle(GetCurrentProcess(), p, child, &there, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
    for (int i = 0; i < 3; i++) ov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    Oldest a = { p, &ov[0], b[0], CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    if (how == THREAD_ENDS) {
        t = CreateThread(NULL, 0, ask_and_end, &a, 0, NULL);
        CHECK(!WaitForSingleObject(a.asked, 5000), "the thread");
    }
    for (int i = t ? 1 : 0; i < 3; i++) CHECK(!ReadFile(p, b[i], sizeof b[i], NULL, &ov[i]) && GetLastError() == ERROR_IO_PENDING, "%s: ReadFile", what);
#define WAITS(i) CHECK(status_of(&ov[i]) == STATUS_PENDING, "%s: read %d ended too early, status %lx", what, i, (DWORD)status_of(&ov[i]))
#define SEND(data) CHECK(WriteFile(c, data, sizeof data - 1, &n, NULL) && n == sizeof data - 1, "%s: WriteFile", what)
#define ENDS(i, err, data) do { \
        DWORD w_ = WaitForSingleObject(ov[i].hEvent, 5000); n = 0; SetLastError(0); \
        BOOL ok_ = GetOverlappedResult(p, &ov[i], &n, FALSE); DWORD e_ = ok_ ? 0 : GetLastError(); \
        CHECK(!w_ && e_ == (err) && n == sizeof data - 1 && !memcmp(b[i], data, sizeof data - 1), "%s: read %d: wait %lu, error %lu, %lu bytes", what, i, w_, e_, n); \
    } while (0)
    switch (how) {
    case THREE:         SEND("1"); ENDS(0, 0, "1"); WAITS(1); WAITS(2); break;
    case CANCEL_OLDEST: CHECK(CancelIoEx(p, &ov[0]), "CancelIoEx"); ENDS(0, ERROR_OPERATION_ABORTED, ""); break;
    case THREAD_ENDS:   SetEvent(a.end); CHECK(!WaitForSingleObject(t, 5000), "the thread ends"); ENDS(0, ERROR_OPERATION_ABORTED, ""); break;
    case PART:          SEND("abcdefgh1234"); ENDS(0, ERROR_MORE_DATA, "abcdefgh"); ENDS(1, 0, "1234"); WAITS(2); break;
    case OTHER_END:     CloseHandle(c); c = NULL; for (int i = 0; i < 3; i++) ENDS(i, ERROR_BROKEN_PIPE, ""); break;
    case CLOSE_PIPE:
        CloseHandle(p); p = NULL;
        for (int i = 0; i < 3; i++) CHECK(!WaitForSingleObject(ov[i].hEvent, 5000) && status_of(&ov[i]) != STATUS_PENDING, "%s: read %d is still pending", what, i);
        break;
    }
    if (how < PART) { WAITS(1); WAITS(2); SEND("22"); ENDS(1, 0, "22"); }
    if (how <= PART) { WAITS(2); SEND("333"); ENDS(2, 0, "333"); }
    for (int i = 0; i < 3; i++) CloseHandle(ov[i].hEvent);
    if (t) CloseHandle(t);
    CloseHandle(a.asked); CloseHandle(a.end);
    if (p) CloseHandle(p);
    if (c) CloseHandle(c);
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
    if (from == TWO) for (int how = 0; how < ORDERS; how++) order_case(how, pi.hProcess);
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

/* ---- turn ---- */
static HANDLE turn_child;
static void turn_pipe(DWORD type, HANDLE *p, HANDLE *c)
{
    static int serial;
    char name[80];
    HANDLE there;
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_uring_turn_%lu_%d", GetCurrentProcessId(), serial++);
    *p = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, type, 1, 4096, 4096, 0, NULL);
    *c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(*p != INVALID_HANDLE_VALUE && *c != INVALID_HANDLE_VALUE, "a pipe");
    CHECK(DuplicateHandle(GetCurrentProcess(), *p, turn_child, &there, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
}
typedef struct { HANDLE h, t; const char *b; DWORD n; } Sender;
static DWORD WINAPI sends(void *arg)   /* (the call may wait for the reader's completion, which the hook delays) */
{
    Sender *s = arg;
    DWORD n = 0;
    OVERLAPPED ov = { .hEvent = CreateEventW(NULL, TRUE, FALSE, NULL) };
    CHECK((WriteFile(s->h, s->b, s->n, NULL, &ov) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(s->h, &ov, &n, TRUE) && n == s->n, "WriteFile: %lu bytes", n);
    CloseHandle(ov.hEvent);
    return 0;
}
static void send_beside(Sender *s, HANDLE h, const char *b) { *s = (Sender){ h, NULL, b, (DWORD)strlen(b) }; s->t = CreateThread(NULL, 0, sends, s, 0, NULL); }
static void sent(Sender *s) { CHECK(!WaitForSingleObject(s->t, 5000), "the writing thread"); CloseHandle(s->t); }
/* the oldest read has its data, `left` bytes are still there: it has not completed yet (the hook) */
static void oldest_served(const char *what, HANDLE p, DWORD left, const OVERLAPPED *oldest)
{
    DWORD avail = 0;
    for (ULONGLONG end = GetTickCount64() + 5000; GetTickCount64() < end; ) if (!PeekNamedPipe(p, NULL, 0, NULL, &avail, NULL) || avail == left) break;
    CHECK(avail == left && status_of(oldest) == STATUS_PENDING, "%s: %lu bytes are left, status %lx", what, avail, (DWORD)status_of(oldest));
}
static void turn_reads(int msg)
{
    const char *const what = msg ? "parts of a message" : "bytes", *const data = msg ? "aaaabbbbcccc" : "123";
    const DWORD k = msg ? 4 : 1;
    char b[3][8] = { { 0 } };
    OVERLAPPED ov[3] = { { 0 } };
    DWORD n;
    HANDLE p, c;
    Sender s;
    turn_pipe(msg ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : 0, &p, &c);
    for (int i = 0; i < 3; i++) {
        ov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (i == 2) { send_beside(&s, c, data); oldest_served(what, p, 2 * k, &ov[0]); }
        CHECK(!ReadFile(p, b[i], k, NULL, &ov[i]) && GetLastError() == ERROR_IO_PENDING, "%s: read %d does not wait for the older ones", what, i);
    }
    for (int i = 0; i < 3; i++) {
        n = 0;
        BOOL ok = !WaitForSingleObject(ov[i].hEvent, 5000) && GetOverlappedResult(p, &ov[i], &n, FALSE);
        CHECK(ok == (!msg || i == 2) && n == k && !memcmp(b[i], data + i * k, k), "%s: read %d: %d, %lu bytes, %.4s", what, i, ok, n, b[i]);
        CloseHandle(ov[i].hEvent);
    }
    sent(&s);
    CloseHandle(p); CloseHandle(c);
}
/* the only read has its data but has not completed: the next one, for which data is there too, is not seen before it */
static void turn_packets(void)
{
    char b[2] = { 0 };
    OVERLAPPED ov[2] = { { 0 } }, *got;
    DWORD n;
    ULONG_PTR key;
    HANDLE p, c;
    Sender s;
    turn_pipe(0, &p, &c);
    HANDLE port = CreateIoCompletionPort(p, NULL, 7, 1);
    CHECK(!ReadFile(p, &b[0], 1, NULL, &ov[0]) && GetLastError() == ERROR_IO_PENDING, "ReadFile");
    send_beside(&s, c, "12");
    oldest_served("packets", p, 1, &ov[0]);
    CHECK(ReadFile(p, &b[1], 1, NULL, &ov[1]) || GetLastError() == ERROR_IO_PENDING, "the second ReadFile");
    for (int i = 0; i < 2; i++) {
        got = NULL;
        CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, 5000) && got == &ov[i] && n == 1 && b[i] == '1' + i, "packet %d: of read %d", i, got == &ov[1]);
    }
    sent(&s);
    CloseHandle(p); CloseHandle(c); CloseHandle(port);
}
/* the older read ends while the new one is on its way to the list; then comes a write that nothing in the pipe tells of */
static char big[8192], got_big[sizeof big];
typedef struct { HANDLE p; OVERLAPPED ov; } Late;
static DWORD WINAPI late_read(void *arg)
{
    Late *l = arg;
    CHECK(ReadFile(l->p, got_big, sizeof big, NULL, &l->ov) || GetLastError() == ERROR_IO_PENDING, "ReadFile");
    WaitForSingleObject(l->ov.hEvent, 4000);   /* (the read would end with its thread) */
    return 0;
}
static void turn_late(void)
{
    char b = 0;
    OVERLAPPED ov = { 0 }, wo = { 0 };
    DWORD n = 0;
    HANDLE c;
    Late l = { 0 };
    Sender s;
    turn_pipe(0, &l.p, &c);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); wo.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); l.ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!ReadFile(l.p, &b, 1, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "ReadFile");
    HANDLE t = CreateThread(NULL, 0, late_read, &l, 0, NULL);
    Sleep(30);
    send_beside(&s, c, "1");
    CHECK(!WaitForSingleObject(ov.hEvent, 5000) && b == '1', "the older read: %d", b);
    sent(&s);
    memset(big, 'B', sizeof big);
    CHECK(WriteFile(c, big, sizeof big, NULL, &wo) || GetLastError() == ERROR_IO_PENDING, "a write larger than the buffer");
    CHECK(!WaitForSingleObject(l.ov.hEvent, 3000) && GetOverlappedResult(l.p, &l.ov, &n, FALSE) && n && got_big[0] == 'B', "the late read is woken: %lu bytes, status %lx", n, (DWORD)status_of(&l.ov));
    CHECK(!WaitForSingleObject(t, 5000), "the reading thread");
    CloseHandle(t); CloseHandle(l.p); CloseHandle(c); CloseHandle(ov.hEvent); CloseHandle(wo.hEvent); CloseHandle(l.ov.hEvent);
}
/* what is there, without a read that waits */
static DWORD take(HANDLE c, char *to, DWORD want)
{
    DWORD at = 0, avail, n;
    OVERLAPPED ov = { .hEvent = CreateEventW(NULL, TRUE, FALSE, NULL) };
    for (ULONGLONG end = GetTickCount64() + 5000; at < want && GetTickCount64() < end; ) {
        if (!PeekNamedPipe(c, NULL, 0, NULL, &avail, NULL)) break;
        if (!avail) continue;
        n = 0;
        if (!ReadFile(c, to + at, avail < want - at ? avail : want - at, NULL, &ov) && GetLastError() != ERROR_IO_PENDING) break;
        if (!GetOverlappedResult(c, &ov, &n, TRUE)) break;
        at += n;
    }
    CloseHandle(ov.hEvent);
    return at;
}
static void turn_writes(DWORD third)
{
    enum { CHUNK = 4096, MOST = 500 };
    static char all[CHUNK * (MOST + 1)], x[100];
    OVERLAPPED ov[3] = { { 0 } };
    DWORD n = 0, k = 0;
    HANDLE p, c;
    turn_pipe(0, &p, &c);
    memset(all, 'A', CHUNK); memset(x, 'X', sizeof x); memset(big, 'Y', sizeof big);
    for (int i = 0; i < 3; i++) ov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    while (k < MOST && WriteFile(p, all, CHUNK, NULL, &ov[0])) k++;
    CHECK(k < MOST && GetLastError() == ERROR_IO_PENDING, "no write waits after %lu", k);
    CHECK(!WriteFile(p, x, sizeof x, NULL, &ov[1]) && GetLastError() == ERROR_IO_PENDING, "the second write waits");
    k = (k + 1) * CHUNK;
    CHECK(take(c, all, k) == k && status_of(&ov[0]) == STATUS_PENDING, "the oldest write is read, status %lx", (DWORD)status_of(&ov[0]));
    CHECK(!WriteFile(p, big, third, NULL, &ov[2]) && GetLastError() == ERROR_IO_PENDING, "a write of %lu bytes does not wait for the older ones", third);
    CHECK(take(c, all, sizeof x) == sizeof x && all[0] == 'X' && all[sizeof x - 1] == 'X', "behind the oldest write comes %c, not the second one", all[0]);
    CHECK(take(c, all, third) == third && all[0] == 'Y' && all[third - 1] == 'Y', "then the third, %lu bytes", third);
    for (int i = 0; i < 3; i++) {
        CHECK(!WaitForSingleObject(ov[i].hEvent, 5000) && GetOverlappedResult(p, &ov[i], &n, FALSE) && n == (i == 2 ? third : i ? sizeof x : CHUNK), "write %d: %lu bytes, status %lx", i, n, (DWORD)status_of(&ov[i]));
        CloseHandle(ov[i].hEvent);
    }
    CloseHandle(p); CloseHandle(c);
}
/* two connects wait, the client completes one: the one that is left is no older read (ASV-1) */
static void turn_connects(int before)
{
    char name[80], b = 0;
    OVERLAPPED co[2] = { { 0 } }, ov = { .hEvent = CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE ev[2], there;
    DWORD n = 0;
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_uring_connects_%lu_%d", GetCurrentProcessId(), before);
    HANDLE p = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, NULL);
    for (int i = 0; i < 2; i++) {
        ev[i] = co[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(!ConnectNamedPipe(p, &co[i]) && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe %d", i);
    }
    HANDLE c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD left = !WaitForMultipleObjects(2, ev, FALSE, 5000);
    CHECK(c != INVALID_HANDLE_VALUE && status_of(&co[left]) == STATUS_PENDING, "a client: connect %lu has status %lx", left, (DWORD)status_of(&co[left]));
    CHECK(DuplicateHandle(GetCurrentProcess(), p, turn_child, &there, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
    if (before) CHECK(WriteFile(c, "1", 1, &n, NULL), "WriteFile");
    BOOL ok = ReadFile(p, &b, 1, NULL, &ov);
    CHECK(ok == before && (ok || GetLastError() == ERROR_IO_PENDING), "a connect waits, data %s: ReadFile %d, error %lu", before ? "is there" : "comes", ok, GetLastError());
    if (!before) CHECK(WriteFile(c, "1", 1, &n, NULL), "WriteFile");
    n = 0;
    CHECK(!WaitForSingleObject(ov.hEvent, 2000) && GetOverlappedResult(p, &ov, &n, FALSE) && n == 1 && b == '1', "a connect waits, data %s: %lu bytes, status %lx", before ? "is there" : "comes", n, (DWORD)status_of(&ov));
    CHECK(CancelIoEx(p, &co[left]) && !GetOverlappedResult(p, &co[left], &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED, "CancelIoEx of the connect that is left");
    CloseHandle(p); CloseHandle(c); CloseHandle(ev[0]); CloseHandle(ev[1]); CloseHandle(ov.hEvent);
}
/* the older reads end after a read of 0 bytes has found them (hook place 14): the rest of the message is there for it (ASV-2) */
static void turn_rest(void)
{
    char b[3][4];
    OVERLAPPED ov[3] = { { 0 } };
    DWORD n = 0;
    HANDLE p, c;
    Sender s;
    turn_pipe(PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, &p, &c);
    for (int i = 0; i < 3; i++) ov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 2; i++) CHECK(!ReadFile(p, b[i], 4, NULL, &ov[i]) && GetLastError() == ERROR_IO_PENDING, "read %d", i);
    send_beside(&s, c, "aaaabbbbcccc");
    oldest_served("a rest", p, 8, &ov[0]);
    CHECK(!ReadFile(p, b[2], 0, NULL, &ov[2]), "a read of 0 bytes gets a whole message");
    CHECK(!WaitForSingleObject(ov[2].hEvent, 2000) && status_of(&ov[2]) == (DWORD)STATUS_BUFFER_OVERFLOW, "a read of 0 bytes with a rest there: status %lx", (DWORD)status_of(&ov[2]));
    CHECK(!WaitForSingleObject(ov[1].hEvent, 5000) && !memcmp(b[1], "bbbb", 4), "the second read: %.4s", b[1]);
    CHECK(PeekNamedPipe(p, NULL, 0, NULL, &n, NULL) && n == 4, "%lu bytes are left", n);
    sent(&s);
    CloseHandle(p); CloseHandle(c);
    for (int i = 0; i < 3; i++) CloseHandle(ov[i].hEvent);
}
static void test_turn(int rest)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 40];
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    HANDLE go = CreateEventW(&sa, TRUE, FALSE, NULL);
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child %llu", exe, (unsigned long long)(uintptr_t)go);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess");
    turn_child = pi.hProcess;
    if (rest) {
        turn_rest();
        turn_connects(1); turn_connects(0);
        turn_writes(sizeof big);
    } else {
        turn_reads(0); turn_reads(1);
        turn_packets();
        turn_late();
        turn_writes(100);
    }
    SetEvent(go);
    CHECK(!WaitForSingleObject(pi.hProcess, 10000), "the child");
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(go);
}

/* ---- rights ---- */
static int routine_ran;
static DWORD routine_err;
static void CALLBACK routine(DWORD e, DWORD n, OVERLAPPED *ov) { (void)n; (void)ov; routine_err = e; routine_ran++; }
static HANDLE with_right(HANDLE f, DWORD access)
{
    HANDLE h = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), f, GetCurrentProcess(), &h, access, FALSE, 0), "DuplicateHandle %lx", access);
    return h;
}
#define REFUSED(call, err, internal) do { \
        memset(&ov, 0, sizeof ov); ov.OffsetHigh = high; routine_ran = 0; SetLastError(0); ok = (call); DWORD e_ = GetLastError(); SleepEx(0, TRUE); \
        CHECK(!ok && e_ == (err) && !routine_ran && status_of(&ov) == (internal), #call ": %d, error %lu, routine %d, Internal %lx", ok, e_, routine_ran, (DWORD)status_of(&ov)); \
    } while (0)
/* ReadFileEx succeeds and the routine gets the error */
#define TOLD_LATER(handle, offset, err, status) do { \
        memset(&ov, 0, sizeof ov); ov.Offset = (offset); routine_ran = 0; routine_err = 77; SetLastError(77); ok = ReadFileEx(handle, page, 4096, &ov, routine); \
        CHECK(ok && GetLastError() == 77 && !routine_ran, "ReadFileEx, " #err ": %d", ok); \
        if (ok) CHECK(SleepEx(5000, TRUE) == WAIT_IO_COMPLETION && routine_ran == 1 && routine_err == (err) && !ov.InternalHigh && status_of(&ov) == (DWORD)(status), \
                      "the routine: %d times, error %lu, Internal %lx", routine_ran, routine_err, (DWORD)status_of(&ov)); \
    } while (0)
/* rows rights.*.folder of RUN23: a read is taken and fails later; a write fails for the right, scattered ones for the handle */
static void test_folder(const char *dir, BYTE *page, FILE_SEGMENT_ELEMENT *seg, HANDLE event)
{
    OVERLAPPED ov, *got = NULL;
    BOOL ok;
    DWORD n = 77, high = 0;
    ULONG_PTR key = 0;
    HANDLE d = CreateFileA(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL), port;
    CHECK(d != INVALID_HANDLE_VALUE, "open %s", dir);
    REFUSED(WriteFile(d, page, 4096, NULL, &ov), ERROR_ACCESS_DENIED, STATUS_PENDING);
    REFUSED(WriteFileEx(d, page, 4096, &ov, routine), ERROR_ACCESS_DENIED, 0);
    REFUSED(ReadFileScatter(d, seg, 4096, NULL, &ov), ERROR_INVALID_PARAMETER, STATUS_PENDING);
    REFUSED(WriteFileGather(d, seg, 4096, NULL, &ov), ERROR_INVALID_PARAMETER, STATUS_PENDING);
    REFUSED(ReadFile(d, page, 4096, NULL, &ov), ERROR_IO_PENDING, (DWORD)STATUS_INVALID_DEVICE_REQUEST);
    memset(&ov, 0, sizeof ov); ov.hEvent = event; SetLastError(0);
    CHECK(!ReadFile(d, page, 4096, &n, &ov) && GetLastError() == ERROR_IO_PENDING && !n && !WaitForSingleObject(event, 5000), "ReadFile of a folder with an event: %lu bytes", n);
    CHECK(status_of(&ov) == (DWORD)STATUS_INVALID_DEVICE_REQUEST, "Internal of a folder's read: %lx", (DWORD)status_of(&ov));
    if (status_of(&ov) != STATUS_PENDING) CHECK(!GetOverlappedResult(d, &ov, &n, TRUE) && GetLastError() == ERROR_INVALID_FUNCTION && !n, "GetOverlappedResult of a folder's read");
    TOLD_LATER(d, 0, ERROR_INVALID_FUNCTION, STATUS_INVALID_DEVICE_REQUEST);
    port = CreateIoCompletionPort(d, NULL, 7, 1);
    memset(&ov, 0, sizeof ov); SetLastError(0);
    CHECK(!ReadFile(d, page, 4096, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "ReadFile of a folder on a port");
    SetLastError(0);
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &got, 1000) && GetLastError() == ERROR_INVALID_FUNCTION && got == &ov && key == 7, "the packet of a folder's read: %p", (void *)got);
    CloseHandle(d); CloseHandle(port);
}
/* sweep371 q1440.ovl.locked.*: a read is taken and fails later, a write is refused */
static void test_locked(const char *path, BYTE *page, HANDLE event)
{
    OVERLAPPED ov;
    BOOL ok;
    DWORD n = 77, high = 0;
    HANDLE owner = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL), g = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(LockFile(owner, 0, 0, 4096, 0), "LockFile");
    REFUSED(ReadFile(g, page, 64, NULL, &ov), ERROR_IO_PENDING, (DWORD)STATUS_FILE_LOCK_CONFLICT);
    memset(&ov, 0, sizeof ov); ov.hEvent = event; ResetEvent(event); SetLastError(0);
    CHECK(!ReadFile(g, page, 64, &n, &ov) && GetLastError() == ERROR_IO_PENDING && !n && !WaitForSingleObject(event, 5000), "ReadFile of a locked range with an event: %lu bytes", n);
    CHECK(!GetOverlappedResult(g, &ov, &n, FALSE) && GetLastError() == ERROR_LOCK_VIOLATION && !n, "GetOverlappedResult of a locked range");
    TOLD_LATER(g, 0, ERROR_LOCK_VIOLATION, STATUS_FILE_LOCK_CONFLICT);
    REFUSED(WriteFile(g, page, 64, NULL, &ov), ERROR_LOCK_VIOLATION, STATUS_PENDING);
    REFUSED(WriteFileEx(g, page, 64, &ov, routine), ERROR_LOCK_VIOLATION, 0);
    memset(&ov, 0, sizeof ov); ov.hEvent = event; SetEvent(event);
    CHECK(!WriteFile(g, page, 64, &n, &ov) && GetLastError() == ERROR_LOCK_VIOLATION && !n && WaitForSingleObject(event, 0) == WAIT_TIMEOUT, "WriteFile of a locked range with an event: %lu bytes", n);
    CloseHandle(g); CloseHandle(owner);
}
/* sweep411 q1440.over.ReadFile.*, WriteFile.*, q1440.sync.WriteFile.output_buffer_unreadable */
static void test_pipe_refused(BYTE *page)
{
    static const DWORD access[3] = { PIPE_ACCESS_DUPLEX, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND };
    OVERLAPPED ov;
    BOOL ok;
    DWORD n, high = 0;
    char name[80];
    for (int i = 0; i < 3; i++) {
        snprintf(name, sizeof name, "\\\\.\\pipe\\tt_uring_refused_%lu_%d", GetCurrentProcessId(), i);
        HANDLE p = CreateNamedPipeA(name, access[i] | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 4096, 4096, 0, NULL);
        HANDLE c = CreateFileA(name, i == 1 ? GENERIC_WRITE : i == 2 ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(p != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "pipe %d", i);
        if (i == 1) REFUSED(WriteFile(p, page, 5, NULL, &ov), ERROR_ACCESS_DENIED, STATUS_PENDING);
        if (i == 2) REFUSED(ReadFile(p, page, 5, NULL, &ov), ERROR_ACCESS_DENIED, STATUS_PENDING);
        if (!i) {
            REFUSED(ReadFile(p, (void *)16, 5, NULL, &ov), ERROR_NOACCESS, STATUS_PENDING);
            REFUSED(WriteFile(p, (void *)16, 5, NULL, &ov), ERROR_NOACCESS, STATUS_PENDING);
            n = 99; SetLastError(0);
            CHECK(!WriteFile(c, (void *)16, 5, &n, NULL) && GetLastError() == ERROR_NOACCESS && !n, "a synchronous handle: %lu bytes", n);
        }
        CloseHandle(c); CloseHandle(p);
    }
}
/* a ReadFileEx that waits (in io_uring: the other end is in another process) and gets a part of a message: a warning is no error for
 * the routine (sweep430 q1440.ovl.call.ReadFileEx partial: e:0 b=4 I=80000005); the rest is for the next read, 0 */
static void test_routine_waits(void)
{
    char name[80], exe[MAX_PATH], cmd[MAX_PATH + 120], b[16] = { 0 };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    OVERLAPPED ov = { 0 };
    DWORD n = 0;
    HANDLE go = CreateEventA(&sa, TRUE, FALSE, NULL);
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_uring_routine_%lu", GetCurrentProcessId());
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" say %llu %s", exe, (unsigned long long)(uintptr_t)go, name);
    HANDLE p = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 4096, 4096, 0, NULL);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(!ConnectNamedPipe(p, &ov) && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe");
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess");
    CHECK(WaitForSingleObject(ov.hEvent, 10000) == WAIT_OBJECT_0, "the other process does not connect");
    CloseHandle(ov.hEvent);
    memset(&ov, 0, sizeof ov); routine_ran = 0; routine_err = 77;
    CHECK(ReadFileEx(p, b, 4, &ov, routine) && !SleepEx(0, TRUE) && status_of(&ov) == STATUS_PENDING, "ReadFileEx waits, Internal %lx", (DWORD)status_of(&ov));
    SetEvent(go);
    CHECK(SleepEx(10000, TRUE) == WAIT_IO_COMPLETION && routine_ran == 1 && !routine_err && ov.InternalHigh == 4 && status_of(&ov) == (DWORD)STATUS_BUFFER_OVERFLOW && !memcmp(b, "0123", 4),
          "a part of a message: %d times, error %lu, %lu bytes, Internal %lx", routine_ran, routine_err, (DWORD)ov.InternalHigh, (DWORD)status_of(&ov));
    memset(&ov, 0, sizeof ov); routine_ran = 0; routine_err = 77;
    CHECK(ReadFileEx(p, b, 16, &ov, routine) && SleepEx(10000, TRUE) == WAIT_IO_COMPLETION && routine_ran == 1 && !routine_err && ov.InternalHigh == 8 && !status_of(&ov) && !memcmp(b, "456789ab", 8),
          "the rest: %d times, error %lu, %lu bytes", routine_ran, routine_err, (DWORD)ov.InternalHigh);
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &n) && !n, "the other process: %lu", n);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(p); CloseHandle(go);
}
/* the other process: connects, waits for the event, writes one message of 12 bytes */
static int say(HANDLE go, const char *name)
{
    DWORD n = 0;
    HANDLE c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    return c == INVALID_HANDLE_VALUE || WaitForSingleObject(go, 20000) || !WriteFile(c, "0123456789ab", 12, &n, NULL) || n != 12 || !FlushFileBuffers(c);
}
/* RUN2-ANSWERS.md, a full disk: C000007F, the IO_STATUS_BLOCK untouched */
static void test_full(BYTE *page)
{
    typedef NTSTATUS (NTAPI *Write)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
    const Write nt_write = (Write)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWriteFile");
    IO_STATUS_BLOCK io;
    memset(&io, 0x55, sizeof io);
    HANDLE f = CreateFileA("Z:\\dev\\full", GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    const NTSTATUS st = nt_write(f, NULL, NULL, NULL, &io, page, 4, NULL, NULL);
    CHECK(st == STATUS_DISK_FULL && io.Status == 0x55555555 && (DWORD)io.Information == 0x55555555, "NtWriteFile on a full disk = %lx, %lx/%lx", st, io.Status, (DWORD)io.Information);
    CloseHandle(f);
}
/* mailslots: 121 as recorded (sweep387 q1440.slot.timeout_0, timeout_200: the status after the limit). Kinds without a recording leave
 * Internal alone until Windows is asked (OVA-1): 122 of a mailslot, the synchronous ends of CreatePipe */
static void test_kept(BYTE *page)
{
    OVERLAPPED ov;
    BOOL ok;
    DWORD n = 77, high = 0;
    char name[80];
    HANDLE r, w;
    snprintf(name, sizeof name, "\\\\.\\mailslot\\tt_uring_%lu", GetCurrentProcessId());
    HANDLE slot = CreateMailslotA(name, 0, 0, NULL), c = CreateFileA(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(slot != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "a mailslot");
    REFUSED(ReadFile(slot, page, 8, NULL, &ov), ERROR_SEM_TIMEOUT, STATUS_PENDING);
    SetLastError(0);
    CHECK(!GetOverlappedResult(slot, &ov, &n, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE && n == 77, "no time limit: GetOverlappedResult, %lu bytes", n);
    CHECK(SetMailslotInfo(slot, 30), "SetMailslotInfo");
    REFUSED(ReadFile(slot, page, 8, NULL, &ov), ERROR_SEM_TIMEOUT, 0xC00000B5);
    SetLastError(0);
    CHECK(!GetOverlappedResultEx(slot, &ov, &n, 5000, FALSE) && GetLastError() == ERROR_SEM_TIMEOUT && !n, "after the time limit: GetOverlappedResult, %lu bytes", n);
    CHECK(WriteFile(c, page, 16, &n, NULL) && n == 16, "WriteFile to the mailslot");
    REFUSED(ReadFile(slot, page, 8, NULL, &ov), ERROR_INSUFFICIENT_BUFFER, 0);
    REFUSED(WriteFile(slot, page, 8, NULL, &ov), ERROR_ACCESS_DENIED, 0);
    CHECK(ReadFile(slot, page, 16, &n, &ov) && n == 16 && !status_of(&ov) && ov.InternalHigh == 16, "a message: Internal %lx", (DWORD)status_of(&ov));
    CloseHandle(c); CloseHandle(slot);
    CHECK(CreatePipe(&r, &w, NULL, 0), "CreatePipe");
    REFUSED(ReadFile(w, page, 8, NULL, &ov), ERROR_ACCESS_DENIED, 0);
    REFUSED(ReadFile(r, (void *)16, 8, NULL, &ov), ERROR_NOACCESS, 0);
    CloseHandle(r);
    REFUSED(WriteFile(w, page, 8, NULL, &ov), ERROR_NO_DATA, 0);
    CloseHandle(w);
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
    DWORD high = 0;   /* OffsetHigh */
    REFUSED(ReadFileEx(w, page, 4096, &ov, routine), ERROR_ACCESS_DENIED, 0);
    REFUSED(ReadFileEx(a, page, 4096, &ov, routine), ERROR_ACCESS_DENIED, 0);
    REFUSED(ReadFileScatter(w, seg, 4096, NULL, &ov), ERROR_ACCESS_DENIED, STATUS_PENDING);
    REFUSED(WriteFileEx(r, page, 4096, &ov, routine), ERROR_ACCESS_DENIED, 0);
    REFUSED(WriteFileGather(r, seg, 4096, NULL, &ov), ERROR_ACCESS_DENIED, STATUS_PENDING);
    /* RUN23-ANSWERS.md GK 3 and 4, rows rights.* and offset.* (10.0.26100): refused with 5, 6 or 87, ReadFile, WriteFile, Scatter
     * and Gather leave Internal at 103h, ReadFileEx and WriteFileEx at 0 */
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 2; i++) {
        const HANDLE bad = i ? event : (HANDLE)(ULONG_PTR)0x1440;
        REFUSED(ReadFile(bad, page, 4096, NULL, &ov), ERROR_INVALID_HANDLE, STATUS_PENDING);
        REFUSED(WriteFile(bad, page, 4096, NULL, &ov), ERROR_INVALID_HANDLE, STATUS_PENDING);
        REFUSED(ReadFileScatter(bad, seg, 4096, NULL, &ov), ERROR_INVALID_HANDLE, STATUS_PENDING);
        REFUSED(WriteFileGather(bad, seg, 4096, NULL, &ov), ERROR_INVALID_HANDLE, STATUS_PENDING);
        REFUSED(ReadFileEx(bad, page, 4096, &ov, routine), ERROR_INVALID_HANDLE, 0);
        REFUSED(WriteFileEx(bad, page, 4096, &ov, routine), ERROR_INVALID_HANDLE, 0);
    }
    for (int i = 0; i < 2; i++) {   /* a negative offset, on an overlapped and a synchronous handle; one that is too large is found by the read itself */
        HANDLE g = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, i ? 0 : FILE_FLAG_OVERLAPPED, NULL);
        high = 0x80000000u;
        REFUSED(ReadFile(g, page, 4, NULL, &ov), ERROR_INVALID_PARAMETER, STATUS_PENDING);
        REFUSED(WriteFile(g, page, 4, NULL, &ov), ERROR_INVALID_PARAMETER, STATUS_PENDING);
        high = 0;
        memset(&ov, 0, sizeof ov); ov.Offset = ~0u; ov.OffsetHigh = 0x7FFFFFFF; SetLastError(0);
        CHECK(!ReadFile(g, page, 4, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER && status_of(&ov) == (DWORD)STATUS_INVALID_PARAMETER, "ReadFile at 7FFFFFFF:FFFFFFFF, handle %d: Internal %lx", i, (DWORD)status_of(&ov));
        CloseHandle(g);
    }
    test_locked(path, page, event);
    test_pipe_refused(page);
    test_full(page);
    test_kept(page);
    test_folder(dir, page, seg, event);
    CloseHandle(event);
    /* the OVERLAPPED of a read that worked is used again: the old count is no result of the new call (OVL-1) */
    memset(&ov, 0, sizeof ov);
    CHECK((ReadFile(f, page, 4096, NULL, &ov) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(f, &ov, &n, TRUE) && n == 4096, "a read that works");
    SetLastError(0);
    CHECK(!ReadFile(f, page, 100, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER, "a read of 100 bytes");
    n = 99; SetLastError(0);
    CHECK(!GetOverlappedResult(f, &ov, &n, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE && n == 99 && ov.InternalHigh == 4096, "used again: %lu bytes", n);
    /* sweep371 q1440.ovl.unbuffered.* */
    REFUSED(ReadFile(f, page, 100, NULL, &ov), ERROR_INVALID_PARAMETER, STATUS_PENDING);
    REFUSED(ReadFile(w, page, 4096, NULL, &ov), ERROR_ACCESS_DENIED, STATUS_PENDING);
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
    /* a gap of its own: the one there used to be lay behind ICU's data, which a start does not open any more (R2) */
    /* On x64 at an address between 6 and 8 TB: everywhere else what is not allocated stays reserved in the host, so nothing readable has a
     * gap behind it (kernel32_vm.cpp vm_pool; only the first start in a prefix had one, behind a host file) */
    BYTE *own = VirtualAlloc((void *)(sizeof(void *) == 8 ? (ULONG_PTR)0x68000000000ull : 0), 0x30000, MEM_RESERVE, PAGE_NOACCESS);
    VirtualFree(own, 0, MEM_RELEASE);
    CHECK(own && VirtualAlloc(own, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == own, "memory before a gap");
    at.QuadPart = (LONGLONG)last_page_before_a_gap();
    CHECK(sizeof(void *) == 4 || at.QuadPart == (LONGLONG)(ULONG_PTR)own + 0xF000, "not the test's own gap: %llx", at.QuadPart);
    CHECK(f != INVALID_HANDLE_VALUE && SetFilePointerEx(f, at, NULL, FILE_BEGIN), "/proc/self/mem");
    CHECK(ReadFile(f, buf, 4096, &n, NULL) && n == 4096, "the part that is there: %lu bytes", n);
    SetFilePointerEx(f, at, NULL, FILE_BEGIN);
    SetLastError(0);
    BOOL ok = ReadFile(f, buf, 8192, &n, NULL);
    CHECK(!ok && n == 0 && GetLastError() == ERROR_IO_DEVICE, "a read that fails halfway = %d, %lu bytes", ok, n);
    CHECK(SetFilePointerEx(f, none, &now, FILE_CURRENT) && now.QuadPart == at.QuadPart, "the file pointer moved by %lld", now.QuadPart - at.QuadPart);
    /* one that fails at once: GetOverlappedResult says neither that it worked nor that it is pending */
    OVERLAPPED ov = { 0 };
    at.QuadPart = 1LL << 47;   /* above the addresses a process has; by the file pointer, this file has no size and takes no offset */
    CHECK(SetFilePointerEx(f, at, NULL, FILE_BEGIN), "SetFilePointerEx");
    SetLastError(0);
    ok = ReadFile(f, buf, 4096, &n, &ov);
    CHECK(!ok && !n && GetLastError() == ERROR_IO_DEVICE, "a read that fails at once = %d, %lu bytes", ok, n);
    SetLastError(0);
    CHECK(!GetOverlappedResult(f, &ov, &n, FALSE) && GetLastError() == ERROR_IO_DEVICE, "its result: Internal %lx", (DWORD)status_of(&ov));
    CloseHandle(f);
    VirtualFree(own, 0, MEM_RELEASE);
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
    if (argc > 3 && !strcmp(argv[1], "say")) return say((HANDLE)(uintptr_t)_strtoui64(argv[2], NULL, 10), argv[3]);
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "share")) test_share(0, TWO);
        else if (!strcmp(argv[i], "order") && i + 1 < argc) { test_share(TWO, HOWS); test_fifo(argv[++i]); test_routine_waits(); }
        else if (!strcmp(argv[i], "turn")) test_turn(0);
        else if (!strcmp(argv[i], "rest")) test_turn(1);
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
