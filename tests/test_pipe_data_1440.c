/*
 * Named pipes between two processes: what a write has begun arrives, also when its own handle is closed (wave 1440).
 *
 *  closed   PIP-1b: an overlapped WriteFile that waits when its own handle is closed goes on, and the other process reads the data (bug: it
 *           ended with C000014B, the data was lost; within one process it was right: test_ports_1440 closed). It ends when the other end
 *           closes, with its thread, or with its process, and then nothing of it is left. Win11 26100: q1440.broken.write.*.overlapped.
 *           own_handle_closed, recorded in one process; a pipe does not know in which process its ends are.
 *           Writes of the other end, which nobody will read, end with 109 or C000014B at once, also when a part of one has been read (PDX-1).
 *           `closed one`: a single write waits in each socket, for the run without io_uring, where several have no order yet (URR-5).
 *  place    the same while a new instance is made in the place of the closed one, or a new pipe of the name.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define SOON 2000
#define QUOTA 4096
#define BROKEN 0xC000014B
#define CANCELLED 0xC0000120
static BYTE data[400000];

/* ---- the same calls here (at[0]) or in the other process (at[1]) */
enum { SERVER, CLIENT, PEEK, READ, WRITE, CONNECT, CLOSE, BEGIN, STATE, BLOCK, BLOCKED };
typedef struct { int op, h; DWORD a, b; char name[80]; } ask;
typedef struct { BOOL ok; DWORD err, n; ULONGLONG x; } answer;
static HANDLE ends[4], to, from, other;
static struct { OVERLAPPED ov[60]; int used; } begun;
static BYTE buf[sizeof data];
static DWORD overlapped = FILE_FLAG_OVERLAPPED;   /* the other process: ends[3] is not */
static struct { HANDLE h, thread; DWORD size; answer r; } block;
static DWORD WINAPI blocks(void *p) { (void)p; block.r.ok = WriteFile(block.h, data, block.size, &block.r.n, NULL); block.r.err = GetLastError(); return 0; }
static answer act(const ask *q)
{
    answer r = { 0 }; DWORD m = PIPE_READMODE_MESSAGE; HANDLE *h = &ends[q->h];
    SetLastError(0);
    switch (q->op) {
    case SERVER:   /* a: message pipe, b: instances */
        *h = CreateNamedPipeA(q->name, PIPE_ACCESS_DUPLEX | (q->h == 3 ? overlapped : FILE_FLAG_OVERLAPPED), q->a ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : 0, q->b, QUOTA, QUOTA, 0, NULL);
        r.ok = *h != INVALID_HANDLE_VALUE; break;
    case CLIENT:   /* a: message pipe */
        *h = CreateFileA(q->name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, q->h == 3 ? overlapped : FILE_FLAG_OVERLAPPED, NULL);
        r.ok = *h != INVALID_HANDLE_VALUE && (!q->a || SetNamedPipeHandleState(*h, &m, NULL, NULL)); break;
    case PEEK: r.ok = PeekNamedPipe(*h, NULL, 0, NULL, &r.n, NULL); break;
    case READ: case WRITE: {   /* a: bytes. To the end, but not for ever */
        OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        r.ok = q->op == READ ? ReadFile(*h, buf, q->a, NULL, &ov) : WriteFile(*h, data, q->a, NULL, &ov);
        if (!r.ok && GetLastError() == ERROR_IO_PENDING) {
            r.x = 1;   /* (it waited) */
            if (WaitForSingleObject(ov.hEvent, SOON)) { CancelIoEx(*h, &ov); WaitForSingleObject(ov.hEvent, SOON); }
        }
        if (r.ok || r.x || GetLastError() == ERROR_MORE_DATA) r.ok = GetOverlappedResult(*h, &ov, &r.n, FALSE);
        r.err = GetLastError(); CloseHandle(ov.hEvent);
        return r;
    }
    case CONNECT: r.ok = ConnectNamedPipe(*h, &begun.ov[59]); break;
    case CLOSE: r.ok = CloseHandle(*h); break;
    case BEGIN: {   /* a: bytes, b: from here in data */
        OVERLAPPED *ov = &begun.ov[r.x = begun.used++];
        ov->hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        r.ok = WriteFile(*h, data + q->b, q->a, NULL, ov); break;
    }
    case STATE: r.ok = TRUE; r.x = begun.ov[q->a].Internal; r.n = (DWORD)begun.ov[q->a].InternalHigh; break;
    case BLOCK:   /* a: bytes, in a thread, until it waits */
        block.h = *h; block.size = q->a; memset(&block.r, 0, sizeof block.r); block.thread = CreateThread(NULL, 0, blocks, NULL, 0, NULL);
        r.ok = WaitForSingleObject(block.thread, 50) == WAIT_TIMEOUT; break;
    case BLOCKED: {
        BOOL hung = WaitForSingleObject(block.thread, SOON);
        if (hung) { CancelSynchronousIo(block.thread); WaitForSingleObject(block.thread, SOON); }
        CloseHandle(block.thread); block.r.x = hung;
        return block.r;
    }
    }
    r.err = GetLastError();
    return r;
}
static BOOL all(HANDLE h, void *p, DWORD n, BOOL write)
{
    for (DWORD k, at = 0; at < n; at += k)
        if (!(write ? WriteFile(h, (char *)p + at, n - at, &k, NULL) : ReadFile(h, (char *)p + at, n - at, &k, NULL)) || !k) return FALSE;
    return TRUE;
}
static answer at(int there, int op, int h, DWORD a, DWORD b, const char *name)
{
    ask q = { op, h, a, b, "" }; answer r = { 0 };
    if (name) strcpy(q.name, name);
    if (!there) return act(&q);
    BOOL ok = all(to, &q, sizeof q, TRUE) && all(from, &r, sizeof r, FALSE) && (op != READ || all(from, buf, r.n, FALSE));
    CHECK(ok, "the other process: %lu", GetLastError());
    return r;
}
static int child(void)
{
    ask q; HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_ERROR_HANDLE);
    while (all(in, &q, sizeof q, FALSE)) {
        answer r = act(&q);
        if (!all(out, &r, sizeof r, TRUE) || (q.op == READ && !all(out, buf, r.n, TRUE))) return 1;
    }
    return 0;
}
static void start_other(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 20]; HANDLE in, out; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    CHECK(CreatePipe(&in, &to, &sa, 0) && CreatePipe(&from, &out, &sa, 0), "CreatePipe");
    SetHandleInformation(to, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(from, HANDLE_FLAG_INHERIT, 0);
    GetModuleFileNameA(NULL, self, sizeof self); sprintf(cmd, "\"%s\" child", self);
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = in; si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE); si.hStdError = out;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
    other = pi.hProcess; CloseHandle(pi.hThread); CloseHandle(in); CloseHandle(out);
}
static void end_other(BOOL kill)
{
    if (kill) TerminateProcess(other, 0);
    CloseHandle(to);
    CHECK(!WaitForSingleObject(other, 5000), "the other process ends");
    CloseHandle(from); CloseHandle(other);
}

/* ---- */
static int serial;
static char name[80];
static const char *t;
static void pair(int msg, int writer_there, int client_writes, int h, DWORD instances)   /* ends[h] here and there */
{
    int server_there = writer_there ^ client_writes;
    answer r = at(server_there, SERVER, h, msg, instances, name);
    CHECK(r.ok, "%s: CreateNamedPipe: %lu", t, r.err);
    r = at(!server_there, CLIENT, h, msg, 0, name);
    CHECK(r.ok, "%s: the client: %lu", t, r.err);
}
static void new_name(void) { sprintf(name, "\\\\.\\pipe\\tt_data_%lu_%d", GetCurrentProcessId(), serial++); }
static int begin(int there, int h, DWORD n, DWORD from_here)
{
    answer r = at(there, BEGIN, h, n, from_here, NULL);
    CHECK(!r.ok && r.err == ERROR_IO_PENDING, "%s: the write of %lu bytes waits: %d, %lu", t, n, r.ok, r.err);
    return (int)r.x;
}
static BOOL is(int there, int i, DWORD state, DWORD n)   /* soon */
{
    answer r = { 0 };
    for (int k = 0; k < SOON; k += 2) {
        r = at(there, STATE, 0, i, 0, NULL);
        if (r.x == state || state == 0x103 || r.x != 0x103) break;
        Sleep(2);
    }
    if (r.x == state && r.n == n) return TRUE;
    printf("  %s: write %d: %I64x, %lu bytes\n", t, i, r.x, r.n);
    return FALSE;
}
static void take(int there, int h, DWORD n, DWORD from_here, const char *what)   /* n bytes, in pieces */
{
    DWORD got = 0, e = 0; int same = 1;
    while (got < n) {
        answer r = at(there, READ, h, n - got < 60000 ? n - got : 60000, 0, NULL);
        same &= !memcmp(buf, data + from_here + got, r.n);
        got += r.n; e = r.err;
        if (!r.ok && r.err != ERROR_MORE_DATA) break;
    }
    CHECK(got == n && same, "%s: %s: %lu of %lu bytes, %lu, %s", t, what, got, n, e, same ? "right" : "foreign bytes");
}
static void finished(int there, int h)
{
    answer r = at(there, READ, h, 1, 0, NULL);
    CHECK(!r.ok && r.err == ERROR_BROKEN_PIPE && !r.n, "%s: then the end: %d, %lu, %lu bytes", t, r.ok, r.err, r.n);
    r = at(there, PEEK, h, 0, 0, NULL);
    CHECK(!r.ok && r.err == ERROR_BROKEN_PIPE, "%s: PeekNamedPipe at the end: %d, %lu, %lu bytes", t, r.ok, r.err, r.n);
}
static void reset(void)
{
    for (int i = 0; i < begun.used; i++) CloseHandle(begun.ov[i].hEvent);
    memset(&begun, 0, sizeof begun);
}
static DWORD ex_err, ex_n; static int ex_calls;
static VOID CALLBACK ex_done(DWORD err, DWORD n, OVERLAPPED *ov) { (void)ov; ex_err = err; ex_n = n; ex_calls++; }
static HANDLE go;
static DWORD WINAPI writes_closes(void *p)
{
    begin(0, 0, (DWORD)(DWORD_PTR)p, 0);
    CHECK(CloseHandle(ends[0]), "%s: CloseHandle: %lu", t, GetLastError());
    CHECK(begun.ov[0].Internal == 0x103, "%s: the write waits after CloseHandle: %Ix", t, begun.ov[0].Internal);
    WaitForSingleObject(go, SOON);
    return 0;
}
static int entries(const char *what)   /* of this process in /proc */
{
    char p[100]; WIN32_FIND_DATAA f; int n = 0;
    sprintf(p, "Z:\\proc\\%lu\\%s\\*", linux_id(GetCurrentProcessId()), what);
    HANDLE h = FindFirstFileA(p, &f);
    if (h != INVALID_HANDLE_VALUE) { do n++; while (FindNextFileA(h, &f)); FindClose(h); }
    return n;
}
static void test_closed(int one)
{
    char title[100]; answer r; int files = 0, threads = 0;
    t = title;
    for (int turn = 0; turn < 2; turn++) for (int msg = 0; msg < 2; msg++) for (int cl = 0; cl < 2; cl++) {
        const char *type = msg ? "message" : "byte", *who = cl ? "client" : "server";
        /* the other process reads everything; the first write waits beside the socket, the second one behind it */
        sprintf(title, "%s, %s writes", type, who);
        new_name(); pair(msg, 0, cl, 0, 1);
        HANDLE port = CreateIoCompletionPort(ends[0], NULL, 5, 0); DWORD n; ULONG_PTR key; OVERLAPPED *got;
        begin(0, 0, QUOTA * 2, 0); begin(0, 0, 100, QUOTA * 2);
        CHECK(CloseHandle(ends[0]), "%s: CloseHandle: %lu", t, GetLastError());
        CHECK(is(0, 0, 0x103, 0) && is(0, 1, 0x103, 0) && WaitForSingleObject(begun.ov[0].hEvent, 0) == WAIT_TIMEOUT, "%s: both wait after CloseHandle", t);
        r = at(1, PEEK, 0, 0, 0, NULL);
        CHECK(r.ok && r.n >= QUOTA * 2, "%s: PeekNamedPipe: %d, %lu, %lu bytes", t, r.ok, r.err, r.n);
        for (ULONGLONG k = 0; k < 2; k++) {   /* nobody would read it. Above the quota it pends first, as before (what Windows does is not recorded) */
            r = at(1, WRITE, 0, k ? QUOTA * 2 : 5, 0, NULL);
            CHECK(!r.ok && r.err == (k ? ERROR_BROKEN_PIPE : ERROR_NO_DATA) && r.x == k, "%s: the other end writes %d: %d, %lu, waited %I64u", t, (int)k, r.ok, r.err, r.x);
        }
        if (cl) { r = at(1, CONNECT, 0, 0, 0, NULL); CHECK(!r.ok && r.err == ERROR_NO_DATA, "%s: ConnectNamedPipe: %d, %lu", t, r.ok, r.err); }
        take(1, 0, QUOTA * 2, 0, "the first write"); take(1, 0, 100, QUOTA * 2, "the second one");
        CHECK(is(0, 0, 0, QUOTA * 2) && is(0, 1, 0, 100), "%s: both have ended", t);
        for (int i = 0; i < 2; i++) CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, SOON) && got == &begun.ov[i] && key == 5, "%s: packet %d: %lu", t, i, GetLastError());
        finished(1, 0); at(1, CLOSE, 0, 0, 0, NULL); CloseHandle(port); reset();
        /* the other process closes its end */
        sprintf(title, "%s, %s writes, the other end closes", type, who);
        new_name(); pair(msg, 0, cl, 0, 1);
        begin(0, 0, QUOTA * 2, 0); begin(0, 0, 100, QUOTA * 2); CloseHandle(ends[0]);
        at(1, CLOSE, 0, 0, 0, NULL);
        CHECK(is(0, 0, BROKEN, 0) && is(0, 1, BROKEN, 0), "%s: both end", t);
        reset();
        /* both have a write that waits: the one of the end that lives on ends at once */
        sprintf(title, "%s, %s writes, both ends", type, who);
        new_name(); pair(msg, 0, cl, 0, 1);
        int theirs = begin(1, 0, QUOTA * 2, 0);
        for (int i = 0; i < 40 && !at(0, BEGIN, 0, QUOTA, i * QUOTA, NULL).err; i++) {}
        CloseHandle(ends[0]);
        CHECK(is(1, theirs, BROKEN, 0), "%s: the write of the other end", t);
        take(1, 0, begun.used * QUOTA, 0, "all that was written");
        CHECK(is(0, begun.used - 1, 0, QUOTA), "%s: the last write", t);
        finished(1, 0); at(1, CLOSE, 0, 0, 0, NULL); reset();
        /* the same with a long message of the other end that is read in part, once a blocking write */
        for (int blocking = 0; msg && blocking < 2; blocking++) {
            int h = blocking ? 3 : 0;
            sprintf(title, "%s, %s writes, %s of the other end is read in part", type, who, blocking ? "a blocking write" : "an overlapped write");
            new_name(); pair(msg, 0, cl, h, 1);
            r = at(1, WRITE, h, 100, 0, NULL); CHECK(r.ok, "%s: a short one before it: %lu", t, r.err);
            if (blocking) { r = at(1, BLOCK, h, sizeof data, 0, NULL); CHECK(r.ok, "%s: it waits", t); }
            else theirs = begin(1, h, sizeof data, 0);
            take(0, h, 100, 0, "the short one");
            r = at(0, READ, h, 100, 0, NULL);
            CHECK(!r.ok && r.err == ERROR_MORE_DATA && r.n == 100, "%s: a part: %d, %lu, %lu bytes", t, r.ok, r.err, r.n);
            CHECK(!WriteFile(ends[h], data, QUOTA * 2, NULL, &begun.ov[0]) && GetLastError() == ERROR_IO_PENDING, "%s: a write of this end waits: %lu", t, GetLastError());
            CloseHandle(ends[h]);
            if (blocking) { r = at(1, BLOCKED, 0, 0, 0, NULL); CHECK(!r.x && !r.ok && r.err == ERROR_BROKEN_PIPE && !r.n, "%s: it ends: hung %I64u, %d, %lu, %lu bytes", t, r.x, r.ok, r.err, r.n); }
            else CHECK(is(1, theirs, BROKEN, 0), "%s: it ends", t);
            take(1, h, QUOTA * 2, 0, "what this end wrote");
            CHECK(is(0, 0, 0, QUOTA * 2), "%s: the write of this end", t);
            finished(1, h); at(1, CLOSE, h, 0, 0, NULL); reset();
        }
        /* writes that fill the socket: the last two wait for room in it */
        sprintf(title, "%s, %s writes, pieces", type, who);
        new_name(); pair(msg, 0, cl, 0, 1);
        for (int i = 0; i < 40 && !at(0, BEGIN, 0, QUOTA, i * QUOTA, NULL).err; i++) {}
        if (!one) begin(0, 0, QUOTA, begun.used * QUOTA);
        CloseHandle(ends[0]);
        CHECK((one || is(0, begun.used - 2, 0x103, 0)) && is(0, begun.used - 1, 0x103, 0), "%s: the last two wait after CloseHandle", t);
        take(1, 0, begun.used * QUOTA, 0, "all pieces");
        CHECK(is(0, begun.used - 2, 0, QUOTA) && is(0, begun.used - 1, 0, QUOTA), "%s: the last two have ended", t);
        finished(1, 0); at(1, CLOSE, 0, 0, 0, NULL); reset();
        /* WriteFileEx, more than a socket takes */
        sprintf(title, "%s, %s writes, WriteFileEx", type, who);
        new_name(); pair(msg, 0, cl, 0, 1);
        ex_calls = 0; begun.used = 1;
        CHECK(WriteFileEx(ends[0], data, sizeof data, &begun.ov[0], ex_done), "%s: %lu", t, GetLastError());
        CloseHandle(ends[0]);
        CHECK(!SleepEx(0, TRUE) && is(0, 0, 0x103, 0), "%s: it waits after CloseHandle", t);
        take(1, 0, sizeof data, 0, "all of it");
        CHECK(SleepEx(SOON, TRUE) == WAIT_IO_COMPLETION && ex_calls == 1 && !ex_err && ex_n == sizeof data, "%s: the routine: %d calls, %lu, %lu bytes", t, ex_calls, ex_err, ex_n);
        finished(1, 0); at(1, CLOSE, 0, 0, 0, NULL); reset();
        /* the thread that wrote ends */
        sprintf(title, "%s, %s writes, the thread ends", type, who);
        new_name(); pair(msg, 0, cl, 0, 1);
        HANDLE th = CreateThread(NULL, 0, writes_closes, (void *)(DWORD_PTR)(QUOTA * 2), 0, NULL);
        SetEvent(go);
        CHECK(!WaitForSingleObject(th, SOON), "%s", t);
        CHECK(is(0, 0, CANCELLED, 0), "%s: so does the write", t);
        finished(1, 0); at(1, CLOSE, 0, 0, 0, NULL); CloseHandle(th); reset();
        if (!turn && !(msg && cl)) continue;
        for (int i = 0; ; i++) {   /* nothing stays behind */
            int f = entries("fd"), k = entries("task");
            if (!turn) { files = f; threads = k; break; }
            if (f <= files && k <= threads) break;
            if (i > 200) { CHECK(0, "%s: %d descriptors and %d threads, before %d and %d", t, f, k, files, threads); break; }
            Sleep(5);
        }
    }
    /* the process that wrote ends */
    for (int msg = 0; msg < 2; msg++) {
        sprintf(title, "%s, the process ends", msg ? "message" : "byte");
        end_other(FALSE); start_other();
        new_name(); pair(msg, 1, 1, 0, 1);
        begin(1, 0, QUOTA * 2, 0); at(1, CLOSE, 0, 0, 0, NULL);
        CHECK(is(1, 0, 0x103, 0), "%s: the write waits after CloseHandle", t);
        take(0, 0, 100, 0, "a part");
        end_other(TRUE);
        finished(0, 0); CloseHandle(ends[0]);
        start_other();
    }
}
static void test_place(void)
{
    char title[100]; t = title;
    for (int msg = 0; msg < 2; msg++) for (int kept = 0; kept < 2; kept++) for (int pieces = 0; pieces < 2; pieces++) {
        sprintf(title, "%s, %s, %s", msg ? "message" : "byte", kept ? "a new instance" : "a new pipe of the name", pieces ? "pieces" : "one write");
        new_name(); pair(msg, 0, 0, 0, 3);
        if (kept) { answer r = at(0, SERVER, 2, msg, 3, name); CHECK(r.ok, "%s: the instance that keeps the name: %lu", t, r.err); }
        int k = 1;
        if (pieces) { for (k = 0; k < 40 && !at(0, BEGIN, 0, QUOTA, k * QUOTA, NULL).err; k++) {} k++; }
        else begin(0, 0, QUOTA * 2, 0);
        DWORD size = pieces ? k * QUOTA : QUOTA * 2;
        CloseHandle(ends[0]);
        if (kept) { answer r = at(1, CLIENT, 2, msg, 0, name); CHECK(r.ok, "%s: a client of the instance that keeps the name: %lu", t, r.err); }
        pair(msg, 0, 0, 1, 3);
        begin(0, 1, QUOTA * 2, QUOTA);
        CHECK(is(0, k - 1, 0x103, 0), "%s: the write of the closed one waits", t);
        take(1, 1, QUOTA * 2, QUOTA, "the new one");
        CHECK(is(0, k, 0, QUOTA * 2), "%s: its write has ended", t);
        begin(0, 1, QUOTA * 2, QUOTA); DisconnectNamedPipe(ends[1]);   /* not that of the closed one */
        take(1, 0, size, 0, "the closed one");
        CHECK(is(0, k - 1, 0, pieces ? QUOTA : QUOTA * 2), "%s: the write of the closed one has ended", t);
        finished(1, 0);
        for (int i = 0; i <= 1 + kept; i++) at(1, CLOSE, i, 0, 0, NULL);
        CloseHandle(ends[1]); if (kept) CloseHandle(ends[2]);
        reset();
    }
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    for (DWORD i = 0; i < sizeof data; i++) data[i] = (BYTE)(i * 7 + i / 256);
    if (!strcmp(what, "child")) { overlapped = 0; return child(); }
    go = CreateEventA(NULL, FALSE, FALSE, NULL);
    start_other();
    if (!strcmp(what, "closed")) test_closed(argc > 2);
    else if (!strcmp(what, "place")) test_place();
    else fails = printf("which test?\n");
    end_other(FALSE);
    printf(fails ? "PIPE DATA FAIL (%d)\n" : "PIPE DATA OK\n", fails);
    return fails != 0;
}
