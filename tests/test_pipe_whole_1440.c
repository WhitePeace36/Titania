/*
 * Named pipes between processes: a message arrives whole or not at all, and a call that waits is woken (wave 1440).
 *
 *  mixed    PCP-2: a message above 64 KB that waits for room, and short ones of another thread or of another process with the same
 *           end: each arrives as it was written (bug: one message of 1048585 bytes with the short one in it).
 *  cancel   PCP-3: a long write that is cancelled, or whose thread is ended, leaves nothing behind, also when a part has been read (bug:
 *           the next messages were swallowed as its rest). PCP-16: a writer killed in the middle of one: 109 at once, also after a part.
 *           Windows 11 26100: run 25, HO 4.
 *  given    PCP-4: the listening server end goes to a child, this process opens the client end (bug: a write above the quota never ended).
 *  wake     PCP-5: an overlapped request above the quota to a reader that waits (bug: 5 ms each); a read that waits does not look around.
 *  peek     PCN-21: PeekNamedPipe gives all of a long message (bug: 65536 bytes).
 *  killed   PCP-12: what a killed writer still had to write goes with the pipe (bug: it stayed in memory until logout).
 *  transact PIB-5: a TransactNamedPipe that fails leaves the count alone (bug: 0 when the question had been written).
 *  old      PBR-1, PBR-2: the other end is a program that an older Titania runs (tests/pipe_old_peer.py plays it on the raw socket and the
 *           page of the pipe): it is woken, and long messages fail on both sides instead of giving foreign bytes.
 *  full     PBR-3, PBR-5: no descriptor is free (prlimit --nofile): a long message stays for the next read, a rest wakes the other read.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define LONG_MSG 1048576u
#define SOON 2000
static BYTE *big, *in;
static DWORD parent; static const char *self_id = "";   /* names of events: the parent's process id */

static HANDLE event(const char *what)
{
    char n[80]; sprintf(n, "tt_whole_%lu_%s%s", parent, what, self_id);
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, n);
    CHECK(e, "CreateEvent: %lu", GetLastError());
    return e;
}
static void tell(const char *what) { HANDLE e = event(what); SetEvent(e); Sleep(0); }   /* (left open: the other side may come later) */
static void await(const char *what) { HANDLE e = event(what); CHECK(!WaitForSingleObject(e, 10000), "waited for \"%s\"", what); CloseHandle(e); }

enum { WRITE, FLUSH };
typedef struct { HANDLE h, thread; int what; DWORD tid, size, n, err; const void *data; BOOL ok; } call;
static DWORD WINAPI call_thread(void *p)
{
    call *c = p;
    SetLastError(0);
    if (c->what == WRITE) {
        c->ok = WriteFile(c->h, c->data, c->size, &c->n, NULL);
    } else c->ok = FlushFileBuffers(c->h);
    c->err = GetLastError();
    return 0;
}
static BOOL over(call *c, DWORD ms) { return WaitForSingleObject(c->thread, ms) == WAIT_OBJECT_0; }
static ULONGLONG sleeps(DWORD tid, char *state)
{
    char p[100], l[256]; ULONGLONG n = 0;
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\status", linux_id(GetCurrentProcessId()), linux_id(tid));
    FILE *f = fopen(p, "r");
    while (f && fgets(l, sizeof l, f)) {
        if (!strncmp(l, "State:", 6)) sscanf(l + 6, " %c", state);
        if (!strncmp(l, "voluntary_ctxt_switches:", 24)) n = _strtoui64(l + 24, NULL, 10);
    }
    if (f) fclose(f);
    return n;
}
static void settle(HANDLE thread, DWORD tid)   /* until it waits or is over */
{
    for (int i = 0, slept = 0; i < 2000 && slept < 3 && WaitForSingleObject(thread, 0); i++) {
        char s = '?'; sleeps(tid, &s); slept = s == 'S' ? slept + 1 : 0; Sleep(1);
    }
}
static void start(call *c, HANDLE h, int what, const void *data, DWORD size)
{
    memset(c, 0, sizeof *c); c->h = h; c->what = what; c->data = data; c->size = size;
    c->thread = CreateThread(NULL, 0, call_thread, c, 0, &c->tid);
    settle(c->thread, c->tid);
}
static HANDLE server(const char *name, DWORD flags, BOOL messages, DWORD quota, BOOL inherit)
{
    char p[100]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, inherit };
    sprintf(p, "\\\\.\\pipe\\tt_whole_%lu_%s", parent, name);
    HANDLE h = CreateNamedPipeA(p, PIPE_ACCESS_DUPLEX | flags, messages ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : 0, 1, quota, quota, 0, &sa);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateNamedPipe: %lu", GetLastError());
    return h;
}
static HANDLE client(const char *name, DWORD flags, BOOL messages, BOOL inherit)
{
    char p[100]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, inherit }; DWORD m = PIPE_READMODE_MESSAGE; HANDLE h = INVALID_HANDLE_VALUE;
    sprintf(p, "\\\\.\\pipe\\tt_whole_%lu_%s", parent, name);
    for (int i = 0; i < 3000 && h == INVALID_HANDLE_VALUE; i++) {
        h = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, flags, NULL);
        if (h == INVALID_HANDLE_VALUE) Sleep(1);
    }
    CHECK(h != INVALID_HANDLE_VALUE, "the client: %lu", GetLastError());
    if (messages) CHECK(SetNamedPipeHandleState(h, &m, NULL, NULL), "SetNamedPipeHandleState: %lu", GetLastError());
    return h;
}
static void connected(HANDLE s) { CHECK(ConnectNamedPipe(s, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe: %lu", GetLastError()); }
static HANDLE run(const char *args, HANDLE std_in)
{
    char self[MAX_PATH], cmd[MAX_PATH + 200]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    GetModuleFileNameA(NULL, self, sizeof self); snprintf(cmd, sizeof cmd, "\"%s\" %s %lu", self, args, parent);
    if (std_in) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = std_in; si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE); si.hStdError = GetStdHandle(STD_ERROR_HANDLE); }
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static void ended(HANDLE p, const char *what)
{
    DWORD code = 99;
    if (WaitForSingleObject(p, 10000)) TerminateProcess(p, 98);
    GetExitCodeProcess(p, &code); CloseHandle(p);
    CHECK(!code, "%s: the child: %lu", what, code);
}
/* one message, read in pieces; its length, or -1 at the end of the pipe. bad: bytes that are not `want` */
static int message(HANDLE s, DWORD piece, char want, int *bad)
{
    DWORD got = 0, n, e;
    for (;;) {
        n = 0;
        BOOL ok = ReadFile(s, in + got, piece, &n, NULL);
        e = GetLastError();
        got += n;
        if (ok) break;
        if (e != ERROR_MORE_DATA) return got ? -2 : -1;   /* (-2: ended in the middle, and told so) */
        if (got > 3 * LONG_MSG) return -3;
    }
    *bad = 0;
    for (DWORD i = 0; i < got; i++) *bad += in[i] != want;
    return (int)got;
}
static void expect(HANDLE s, const char *t, DWORD size, char want)
{
    int bad = 0, n = message(s, 60000, want, &bad);
    CHECK(n == (int)size && !bad, "%s: a message of %d bytes, %d of them foreign, not %lu of '%c'", t, n, bad, size, want);
}

/* ---- mixed */
static int child_mixed(void)
{
    /* two threads */
    HANDLE h = client("mixed", 0, TRUE, TRUE); call a, b, c; DWORD n;
    memset(big, 'A', LONG_MSG);
    start(&a, h, WRITE, big, LONG_MSG);
    CHECK(!over(&a, 0), "a long message that nobody reads is written: %d, %lu", a.ok, a.n);
    start(&b, h, WRITE, "bbbbb", 5);
    tell("written"); await("more");
    CHECK(over(&a, SOON) && a.ok && a.n == LONG_MSG, "the long one: %d, %lu, %lu bytes", a.ok, a.err, a.n);
    CHECK(over(&b, SOON) && b.ok && b.n == 5, "the short one: %d, %lu, %lu bytes", b.ok, b.err, b.n);
    /* another process that has the end too */
    start(&a, h, WRITE, big, LONG_MSG);
    HANDLE p = run("child_short", h);
    await("tried");
    tell("written"); await("more");
    CHECK(over(&a, SOON) && a.ok && a.n == LONG_MSG, "the long one, beside a process: %d, %lu, %lu bytes", a.ok, a.err, a.n);
    ended(p, "the second writer");
    CloseHandle(h);
    /* overlapped, behind a message that nobody has read yet: no sidecar */
    h = client("mixed", FILE_FLAG_OVERLAPPED, TRUE, FALSE);
    OVERLAPPED o[4] = { { 0 } }; static const char *data[] = { "cc", NULL, "ddd", "eeee" };
    for (int i = 0; i < 4; i++) {
        o[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL ok = WriteFile(h, i == 1 ? (void *)big : data[i], i == 1 ? LONG_MSG : (DWORD)strlen(data[i]), NULL, &o[i]);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING, "overlapped write %d: %lu", i, GetLastError());
        if (i == 1) CHECK(!ok && !HasOverlappedIoCompleted(&o[i]), "the long one pends");
    }
    tell("written");
    for (int i = 0; i < 4; i++) CHECK(GetOverlappedResultEx(h, &o[i], &n, 5000, FALSE) && n == (i == 1 ? LONG_MSG : strlen(data[i])), "overlapped write %d: %lu, %lu bytes", i, GetLastError(), n);
    await("more");
    (void)c;
    return fails;
}
static int child_short(void)
{
    call a, b; HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    start(&a, h, WRITE, "bbbbb", 5); start(&b, h, WRITE, "bbbb", 4);
    tell("tried");
    CHECK(over(&a, 10000) && a.ok && over(&b, 10000) && b.ok, "%lu, %lu", a.err, b.err);
    return fails;
}
static void test_mixed(void)
{
    HANDLE s = server("mixed", 0, TRUE, 4096, FALSE), p = run("child_mixed", NULL);
    connected(s); await("written");
    expect(s, "two threads", LONG_MSG, 'A'); expect(s, "two threads, the short one", 5, 'b');
    tell("more"); await("written");
    expect(s, "two processes", LONG_MSG, 'A'); expect(s, "two processes, the short one", 5, 'b'); expect(s, "two processes, the next one", 4, 'b');
    tell("more");
    CHECK(message(s, 100, 'x', &(int){ 0 }) == -1 && GetLastError() == ERROR_BROKEN_PIPE, "the end: %lu", GetLastError());
    DisconnectNamedPipe(s); connected(s); await("written");
    expect(s, "overlapped, the first", 2, 'c'); expect(s, "overlapped, the long one", LONG_MSG, 'A');
    expect(s, "overlapped, the next", 3, 'd'); expect(s, "overlapped, the last", 4, 'e');
    tell("more"); ended(p, "mixed"); CloseHandle(s);
}

/* ---- cancel */
static int child_cancel(void)
{
    call a, f; DWORD n; HANDLE h = client("cancel", 0, TRUE, FALSE);
    memset(big, 'A', LONG_MSG);
    start(&a, h, WRITE, big, LONG_MSG);
    CHECK(!over(&a, 0) && CancelSynchronousIo(a.thread), "CancelSynchronousIo: %lu", GetLastError());
    CHECK(over(&a, SOON) && !a.ok && a.err == ERROR_OPERATION_ABORTED, "the cancelled write: %d, %lu, %lu bytes", a.ok, a.err, a.n);
    start(&f, h, FLUSH, NULL, 0);
    CHECK(over(&f, SOON) && f.ok, "nothing is unread: FlushFileBuffers: %d, %lu", f.ok, f.err);
    tell("cancelled"); await("looked");
    start(&a, h, WRITE, big, LONG_MSG);
    CHECK(!over(&a, 0) && CancelIoEx(h, NULL), "CancelIoEx: %lu", GetLastError());
    CHECK(over(&a, SOON) && !a.ok && a.err == ERROR_OPERATION_ABORTED, "the write that CancelIoEx ends: %d, %lu", a.ok, a.err);
    CHECK(WriteFile(h, "bbbbb", 5, &n, NULL) && n == 5, "after the cancel: %lu", GetLastError());
    start(&a, h, WRITE, big, LONG_MSG);
    TerminateThread(a.thread, 0);
    CHECK(over(&a, SOON), "TerminateThread");
    CHECK(WriteFile(h, "ccc", 3, &n, NULL) && n == 3, "after the end of the thread: %lu", GetLastError());
    tell("two short ones");
    /* the server has read a part of it: the rest is gone */
    start(&a, h, WRITE, big, LONG_MSG);
    tell("part"); await("have part");
    CancelSynchronousIo(a.thread);
    CHECK(over(&a, SOON) && !a.ok && !a.n && a.err == ERROR_OPERATION_ABORTED, "cancelled when a part is read: %d, %lu, %lu bytes", a.ok, a.err, a.n);
    start(&f, h, FLUSH, NULL, 0);
    CHECK(over(&f, SOON) && f.ok, "the rest is gone: FlushFileBuffers: %d, %lu", f.ok, f.err);
    CHECK(WriteFile(h, "eee", 3, &n, NULL) && n == 3, "after it: %lu", GetLastError());
    tell("part cancelled"); await("read");
    CloseHandle(h);
    /* overlapped */
    h = client("cancel", FILE_FLAG_OVERLAPPED, TRUE, FALSE);
    OVERLAPPED o[3] = { { 0 } };
    for (int i = 0; i < 3; i++) o[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(WriteFile(h, "f", 1, NULL, &o[0]), "the first: %lu", GetLastError());
    CHECK(!WriteFile(h, big, LONG_MSG, NULL, &o[1]) && GetLastError() == ERROR_IO_PENDING, "the long one: %lu", GetLastError());
    Sleep(20);
    CHECK(CancelIoEx(h, &o[1]), "CancelIoEx: %lu", GetLastError());
    CHECK(!GetOverlappedResultEx(h, &o[1], &n, SOON, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED, "the cancelled one: %lu", GetLastError());
    CHECK(WriteFile(h, "gg", 2, NULL, &o[2]) || GetLastError() == ERROR_IO_PENDING, "the next: %lu", GetLastError());
    CHECK(GetOverlappedResultEx(h, &o[2], &n, SOON, FALSE) && n == 2, "the next: %lu", GetLastError());
    tell("overlapped"); await("read");
    return fails;
}
static int child_killed(void)
{
    call a; HANDLE h = client("cancel", 0, TRUE, FALSE);
    memset(big, 'A', LONG_MSG);
    start(&a, h, WRITE, big, LONG_MSG);
    CHECK(!over(&a, 0), "it waits");
    tell("waits"); Sleep(20000);
    return 1;
}
static void test_cancel(void)
{
    HANDLE s = server("cancel", 0, TRUE, 4096, FALSE), p = run("child_cancel", NULL); DWORD n = 0, avail = 99, left = 99; int bad = 0;
    connected(s); await("cancelled");
    CHECK(PeekNamedPipe(s, in, 10, &n, &avail, &left) && !n && !avail && !left, "PeekNamedPipe after the cancel: %lu, %lu bytes, %lu there, %lu left", GetLastError(), n, avail, left);
    tell("looked"); await("two short ones");
    expect(s, "after CancelSynchronousIo and CancelIoEx", 5, 'b'); expect(s, "after TerminateThread", 3, 'c');
    await("part");
    CHECK(!ReadFile(s, in, 100, &n, NULL) && GetLastError() == ERROR_MORE_DATA && n == 100, "a part: %lu, %lu bytes", GetLastError(), n);
    tell("have part"); await("part cancelled");
    CHECK(PeekNamedPipe(s, in, 10, &n, &avail, &left) && n == 3 && avail == 3 && !left, "PeekNamedPipe after a part: %lu, %lu bytes, %lu there, %lu left", GetLastError(), n, avail, left);
    expect(s, "after a part of a cancelled one", 3, 'e');
    tell("read");
    CHECK(message(s, 100, 'x', &bad) == -1, "the end: %lu", GetLastError());
    DisconnectNamedPipe(s); connected(s); await("overlapped");
    expect(s, "overlapped, the first", 1, 'f'); expect(s, "overlapped, after CancelIoEx", 2, 'g');
    tell("read"); ended(p, "cancel");
    /* a writer that is killed: once unread, once when a part has been read */
    for (int part = 0; part < 2; part++) {
        DisconnectNamedPipe(s); p = run("child_killed", NULL); connected(s); await("waits");
        DWORD had = 0;
        if (part) CHECK(!ReadFile(s, in, 100, &had, NULL) && had == 100, "a part: %lu", GetLastError());
        TerminateProcess(p, 0); WaitForSingleObject(p, 10000); CloseHandle(p);
        SetLastError(0);
        CHECK(!PeekNamedPipe(s, NULL, 0, NULL, &avail, NULL) && GetLastError() == ERROR_BROKEN_PIPE, "the writer was killed (%lu read): PeekNamedPipe: %lu, %lu there", had, GetLastError(), avail);
        int k = message(s, 60000, 'A', &bad);
        CHECK(k == -1 && GetLastError() == ERROR_BROKEN_PIPE, "the writer was killed (%lu read): a message of %d bytes, %lu", had, k, GetLastError());
    }
    CloseHandle(s);
}

/* ---- given */
static BOOL io(HANDLE h, BOOL write, BYTE *b, DWORD size, DWORD *n)   /* overlapped, with a limit */
{
    OVERLAPPED o = { 0 }; o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL ok = write ? WriteFile(h, b, size, NULL, &o) : ReadFile(h, b, size, NULL, &o);
    if (!ok && GetLastError() != ERROR_IO_PENDING && GetLastError() != ERROR_MORE_DATA) { DWORD e = GetLastError(); CloseHandle(o.hEvent); SetLastError(e); *n = 0; return FALSE; }
    ok = GetOverlappedResultEx(h, &o, n, 4000, FALSE) || GetLastError() == ERROR_MORE_DATA;
    CloseHandle(o.hEvent);
    return ok;
}
enum { MUCH = 100000 };
static int child_given(void)
{
    HANDLE s = GetStdHandle(STD_INPUT_HANDLE); DWORD n;
    for (int round = 0; round < 2; round++) {
        OVERLAPPED o = { 0 }; o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ConnectNamedPipe(s, &o) || GetLastError() == ERROR_PIPE_CONNECTED || (GetLastError() == ERROR_IO_PENDING && GetOverlappedResultEx(s, &o, &n, 5000, FALSE)), "ConnectNamedPipe: %lu", GetLastError());
        DWORD got = 0;
        while (got < MUCH) { if (!io(s, FALSE, in + got, 4096, &n)) break; got += n; }
        CHECK(got == MUCH, "round %d: the child has read %lu bytes: %lu", round, got, GetLastError());
        CHECK(io(s, TRUE, in, got, &n) && n == got, "round %d: the answer: %lu, %lu bytes", round, GetLastError(), n);
        FlushFileBuffers(s); DisconnectNamedPipe(s);
    }
    return fails;
}
static void test_given(void)
{
    for (int messages = 0; messages < 2; messages++) {
        const char *name = messages ? "given_m" : "given_b";
        HANDLE s = server(name, FILE_FLAG_OVERLAPPED, messages, 4096, TRUE), p = run("child_given", s);
        CloseHandle(s);
        for (int round = 0; round < 2; round++) {
            HANDLE c = client(name, 0, messages, FALSE); call w; DWORD got = 0, n;
            for (int i = 0; i < MUCH; i++) big[i] = (BYTE)(i * 7 + round);
            start(&w, c, WRITE, big, MUCH);
            BOOL done = over(&w, 4000);
            CHECK(done && w.ok && w.n == MUCH, "%s, client %d: the write of %d bytes: %s, %lu", name, round, MUCH, done ? "failed" : "has not returned", w.err);
            if (!done) { TerminateProcess(p, 0); return; }
            memset(in, 0, MUCH);
            while (got < MUCH && (ReadFile(c, in + got, MUCH - got, &n, NULL) || GetLastError() == ERROR_MORE_DATA) && n) got += n;
            CHECK(got == MUCH && !memcmp(in, big, MUCH), "%s, client %d: the answer: %lu bytes, %lu", name, round, got, GetLastError());
            CloseHandle(c);
        }
        ended(p, name);
    }
}

/* ---- wake */
static int cmp(const void *a, const void *b) { double x = *(double *)a - *(double *)b; return x < 0 ? -1 : x > 0; }
static int child_wake(void)
{
    HANDLE h = client("wake", FILE_FLAG_OVERLAPPED, TRUE, FALSE); LARGE_INTEGER f, t0, t1; double ms[2][50]; DWORD n; BYTE x[8];
    QueryPerformanceFrequency(&f);
    await("asleep");
    for (int k = 0; k < 2; k++) {
        for (int i = 0; i < 50; i++) {
            QueryPerformanceCounter(&t0);
            CHECK(io(h, TRUE, big, k ? 8000 : 4000, &n), "the request: %lu", GetLastError());
            CHECK(io(h, FALSE, x, sizeof x, &n) && n == 4, "the answer: %lu", GetLastError());
            QueryPerformanceCounter(&t1);
            ms[k][i] = (double)(t1.QuadPart - t0.QuadPart) * 1000 / (double)f.QuadPart;
        }
        qsort(ms[k], 50, sizeof(double), cmp);
    }
    printf("a request of 4000 bytes %.3f ms, of 8000 %.3f ms\n", ms[0][25], ms[1][25]);
    CHECK(ms[1][25] < 2, "a request above the quota takes %.3f ms", ms[1][25]);
    return fails;
}
static DWORD WINAPI wake_server(void *s)
{
    static BYTE b[8000]; DWORD n;
    for (int i = 0; i < 100; i++) {
        if (!ReadFile(s, b, sizeof b, &n, NULL)) return GetLastError();
        if (!WriteFile(s, "yes!", 4, &n, NULL)) return GetLastError();
    }
    return 0;
}
static void test_wake(void)
{
    HANDLE s = server("wake", 0, TRUE, 4096, FALSE), p = run("child_wake", NULL); DWORD tid, code; char st = '?';
    connected(s);
    HANDLE t = CreateThread(NULL, 0, wake_server, s, 0, &tid);
    settle(t, tid);
    ULONGLONG was = sleeps(tid, &st);
    Sleep(60);
    CHECK(sleeps(tid, &st) - was <= 2, "a read that waits woke %d times in 60 ms", (int)(sleeps(tid, &st) - was));
    tell("asleep");
    ended(p, "wake");
    CHECK(!WaitForSingleObject(t, SOON) && GetExitCodeThread(t, &code) && !code, "the server: %lu", code);
    CloseHandle(s);
}

/* ---- peek */
static int child_peek(void)
{
    HANDLE h = client("peek", 0, TRUE, FALSE); DWORD n;
    for (int i = 0; i < MUCH; i++) big[i] = (BYTE)(i * 7);
    CHECK(WriteFile(h, big, MUCH, &n, NULL) && n == MUCH, "WriteFile: %lu", GetLastError());
    tell("written"); await("more");
    return fails;
}
static void test_peek(void)
{
    for (int i = 0; i < MUCH; i++) big[i] = (BYTE)(i * 7);
    for (int other = 1; other >= 0; other--) {
        HANDLE s = server("peek", 0, TRUE, 4 * MUCH, FALSE), c = NULL, p = NULL; DWORD n = 0, avail = 0, left = 99;
        const char *t = other ? "another process" : "this process";
        if (other) { p = run("child_peek", NULL); connected(s); await("written"); }
        else { c = client("peek", 0, TRUE, FALSE); CHECK(WriteFile(c, big, MUCH, &n, NULL), "WriteFile: %lu", GetLastError()); }
        for (int part = 0; part < 2; part++) {   /* then with a part of it read */
            const DWORD rest = MUCH - (part ? 100 : 0);
            memset(in, 0, MUCH);
            CHECK(PeekNamedPipe(s, in, MUCH, &n, &avail, &left) && n == rest && avail == rest && !left && !memcmp(in, big + MUCH - rest, rest),
                  "%s: %lu bytes, %lu there, %lu left", t, n, avail, left);
            CHECK(PeekNamedPipe(s, in, 70000, &n, &avail, &left) && n == 70000 && avail == rest && left == rest - 70000, "%s: 70000 bytes: %lu, %lu there, %lu left", t, n, avail, left);
            if (!part) CHECK(!ReadFile(s, in, 100, &n, NULL) && GetLastError() == ERROR_MORE_DATA && n == 100 && !memcmp(in, big, 100), "%s: a part: %lu", t, GetLastError());
        }
        CHECK(ReadFile(s, in, MUCH, &n, NULL) && n == MUCH - 100 && !memcmp(in, big + 100, n), "%s: the rest: %lu, %lu bytes", t, GetLastError(), n);
        if (p) { tell("more"); ended(p, t); }
        if (c) CloseHandle(c);
        CloseHandle(s);
    }
}

/* ---- killed */
static int files(const char *dir)
{
    char pat[MAX_PATH]; WIN32_FIND_DATAA d; int n = 0;
    snprintf(pat, sizeof pat, "%s\\*", dir);
    HANDLE f = FindFirstFileA(pat, &d);
    CHECK(f != INVALID_HANDLE_VALUE, "%s: %lu", dir, GetLastError());
    if (f == INVALID_HANDLE_VALUE) return -1;
    do n += strstr(d.cFileName, ".pw.") != NULL; while (FindNextFileA(f, &d));
    FindClose(f);
    return n;
}
static int child_pending(const char *who)
{
    const BOOL srv = who[0] == 's'; DWORD n;
    HANDLE h = srv ? server("killed", FILE_FLAG_OVERLAPPED, TRUE, 4096, FALSE) : client("killed", FILE_FLAG_OVERLAPPED, TRUE, FALSE);
    static OVERLAPPED o, oc;
    if (srv && !ConnectNamedPipe(h, &oc) && GetLastError() == ERROR_IO_PENDING) GetOverlappedResultEx(h, &oc, &n, 10000, FALSE);
    CHECK(!WriteFile(h, big, 300000, NULL, &o) && GetLastError() == ERROR_IO_PENDING, "the write pends: %lu", GetLastError());
    tell("pends"); Sleep(20000);
    return 1;
}
static void test_killed(const char *dir)
{
    for (int srv = 0; srv < 2; srv++) {   /* the client is killed, or the server */
        const char *t = srv ? "a killed server" : "a killed client"; DWORD n;
        HANDLE h = NULL, p;
        if (srv) { p = run("child_pending s", NULL); h = client("killed", 0, TRUE, FALSE); }
        else { h = server("killed", 0, TRUE, 4096, FALSE); p = run("child_pending c", NULL); connected(h); }
        await("pends");
        CHECK(files(dir) == 1, "%s: its data is in %s: %d files", t, dir, files(dir));
        TerminateProcess(p, 0); WaitForSingleObject(p, 10000); CloseHandle(p);
        CHECK(!ReadFile(h, in, LONG_MSG, &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE, "%s: the read: %lu", t, GetLastError());
        CloseHandle(h);
        CHECK(files(dir) == 0, "%s: %d files left in %s", t, files(dir), dir);
    }
}

/* ---- transact */
static DWORD WINAPI question(void *s)   /* the other end reads the question and answers, or goes */
{
    char b[8]; DWORD n;
    if (!ReadFile(s, b, sizeof b, &n, NULL)) return 1;
    if (b[0] == 'c') { CloseHandle(s); return 0; }
    return !WriteFile(s, b[0] == 'l' ? "a long one" : "reply", b[0] == 'l' ? 10 : 5, &n, NULL);
}
static void test_transact(void)
{
    /* Windows 11 26100, run 26, p58_sweep411_win26100_x64.tsv and _x86.tsv, q1440.sync.TransactNamedPipe. and q1440.over.TransactNamedPipe.:
     * the count is written by success and by 234 only */
    static const struct { const char *name, *send; DWORD err, n; } rows[] = {
        { "all_is_well", "well", 0, 5 }, { "reply_longer_than_the_buffer", "long", ERROR_MORE_DATA, 5 },
        { "other_end_closed_while_it_waits", "close", ERROR_BROKEN_PIPE, 99 },
    };
    char out[5]; DWORD n, mode = PIPE_READMODE_BYTE;
    for (int i = 0; i < 3; i++) for (int over = 0; over < 2; over++) {
        HANDLE s = server("transact", 0, TRUE, 4096, FALSE), h = client("transact", over ? FILE_FLAG_OVERLAPPED : 0, TRUE, FALSE);
        HANDLE t; OVERLAPPED o = { 0 }; BOOL ok; DWORD e;
        connected(s); n = 99; o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (over) {   /* it pends: the other end begins only then */
            ok = TransactNamedPipe(h, (void *)rows[i].send, 5, out, sizeof out, &n, &o); e = GetLastError();
            CHECK(!ok && e == ERROR_IO_PENDING && n == 99, "over.%s: %d, %lu, %lu bytes", rows[i].name, ok, e, n);
        }
        t = CreateThread(NULL, 0, question, s, 0, NULL);
        if (over) {
            DWORD count = 0;
            ok = GetOverlappedResultEx(h, &o, &count, SOON, FALSE); e = ok ? 0 : GetLastError();
            CHECK(e == rows[i].err && count == (rows[i].n == 99 ? 0 : 5) && n == 99, "over.%s later: %lu, %lu bytes, %lu", rows[i].name, e, count, n);
        } else {
            ok = TransactNamedPipe(h, (void *)rows[i].send, 5, out, sizeof out, &n, NULL); e = ok ? 0 : GetLastError();
            CHECK(e == rows[i].err && n == rows[i].n, "sync.%s: %lu, %lu bytes", rows[i].name, e, n);
        }
        WaitForSingleObject(t, SOON); CloseHandle(t); CloseHandle(o.hEvent); CloseHandle(h);
        if (i < 2) CloseHandle(s);
    }
    HANDLE s = server("transact", 0, TRUE, 4096, FALSE), h = client("transact", 0, FALSE, FALSE);
    connected(s); n = 99;
    CHECK(SetNamedPipeHandleState(h, &mode, NULL, NULL) && !TransactNamedPipe(h, (void *)"x", 1, out, sizeof out, &n, NULL) && GetLastError() == ERROR_BAD_PIPE && n == 99,
          "sync.byte_read_mode: %lu, %lu bytes", GetLastError(), n);
    mode = PIPE_READMODE_MESSAGE; SetNamedPipeHandleState(h, &mode, NULL, NULL);
    CloseHandle(s); n = 99;
    CHECK(!TransactNamedPipe(h, (void *)"x", 1, out, sizeof out, &n, NULL) && n == 99, "sync.other_end_closed_before: %lu, %lu bytes", GetLastError(), n);   /* (its error: PIPE-C) */
    CloseHandle(h);
}

/* ---- old: tests/pipe_old_peer.py plays the other end */
static void test_old(const char *dir)
{
    DWORD n = 99, avail; int bad; char ready[MAX_PATH];
    /* a read of an older Titania sleeps: it hears of data beside the socket only through the file of the pipe */
    HANDLE s = server("old_wake", FILE_FLAG_OVERLAPPED, TRUE, 4096, FALSE); OVERLAPPED o = { 0 };
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ConnectNamedPipe(s, &o) && GetLastError() == ERROR_IO_PENDING) CHECK(GetOverlappedResultEx(s, &o, &n, 5000, FALSE), "the old client: %lu", GetLastError());
    CHECK(!WriteFile(s, big, 8000, NULL, &o) && GetLastError() == ERROR_IO_PENDING, "8000 bytes: %lu", GetLastError());
    CHECK(!GetOverlappedResultEx(s, &o, &n, 5000, FALSE) && GetLastError() != WAIT_TIMEOUT, "the client has gone: %lu", GetLastError());
    CloseHandle(s);
    /* it cannot read our long messages */
    s = server("old_read", 0, TRUE, 4096, FALSE); connected(s);
    CHECK(!WriteFile(s, big, MUCH, &n, NULL) && GetLastError() == ERROR_NO_SYSTEM_RESOURCES && !n, "a long message to an old client: %lu, %lu bytes", GetLastError(), n);
    n = 99;   /* (a call that fails leaves the count: test_transact) */
    CHECK(!TransactNamedPipe(s, big, MUCH, in, 100, &n, NULL) && GetLastError() == ERROR_NO_SYSTEM_RESOURCES && n == 99, "TransactNamedPipe: %lu, %lu bytes", GetLastError(), n);
    CHECK(WriteFile(s, "bbbbb", 5, &n, NULL) && n == 5, "a short message to an old client: %lu", GetLastError());
    CHECK(message(s, 100, 'x', &bad) == -1 && GetLastError() == ERROR_BROKEN_PIPE, "its end: %lu", GetLastError());
    CloseHandle(s);
    /* nor we its */
    s = server("old_write", 0, TRUE, 4096, FALSE);
    for (int peek = 0; peek < 2; peek++) {
        connected(s);
        if (peek) {
            BOOL ok = FALSE;
            for (int i = 0; i < 2000 && (ok = PeekNamedPipe(s, in, 200, &n, &avail, NULL)) && !avail; i++) Sleep(1);
            CHECK(!ok && GetLastError() == ERROR_BROKEN_PIPE, "PeekNamedPipe of a long message of an old client: %d, %lu, %lu bytes", ok, GetLastError(), n);
        }
        for (int i = 0; i < 2; i++) {
            n = 99;
            CHECK(!ReadFile(s, in, 200, &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE && !n, "read %d of a long message of an old client: %lu, %lu bytes", i, GetLastError(), n);
        }
        DisconnectNamedPipe(s);
    }
    CloseHandle(s);
    /* the server is an old one (the peer takes our mark from the page) */
    s = server("old_server", 0, TRUE, 4096, FALSE);
    snprintf(ready, sizeof ready, "%s\\ready", dir);
    for (int i = 0; i < 5000 && GetFileAttributesA(ready) == INVALID_FILE_ATTRIBUTES; i++) Sleep(1);
    HANDLE p = run("child_old", NULL); connected(s);
    expect(s, "from a client of an old server", 5, 'b');
    ended(p, "child_old"); CloseHandle(s);
}
static int child_old(void)
{
    HANDLE h = client("old_server", 0, TRUE, FALSE); DWORD n = 99;
    CHECK(!WriteFile(h, big, MUCH, &n, NULL) && GetLastError() == ERROR_NO_SYSTEM_RESOURCES && !n, "a long message to an old server: %lu, %lu bytes", GetLastError(), n);
    CHECK(WriteFile(h, "bbbbb", 5, &n, NULL), "a short message to an old server: %lu", GetLastError());
    return fails;
}

/* ---- full */
enum { ROUNDS = 100 };
struct one { HANDLE s, go, done, thread; int got; };
static DWORD WINAPI one_byte(void *p)   /* one each round */
{
    struct one *o = p; BYTE b; DWORD n;
    for (int i = 0; i < ROUNDS; i++) {
        WaitForSingleObject(o->go, INFINITE);
        b = 0;
        o->got += (ReadFile(o->s, &b, 1, &n, NULL) || GetLastError() == ERROR_MORE_DATA) && n == 1 && b == 'b';
        SetEvent(o->done);
    }
    return 0;
}
static int child_full(void)
{
    HANDLE h = client("full", 0, TRUE, FALSE); DWORD n;
    memset(big, 'A', MUCH);
    HANDLE full = event("full");
    for (int i = 0; i < ROUNDS; i++) CHECK(!WaitForSingleObject(full, 5000) && WriteFile(h, "bb", 2, &n, NULL), "message %d: %lu", i, GetLastError());
    CHECK(!WaitForSingleObject(full, 5000) && WriteFile(h, big, MUCH, &n, NULL) && n == MUCH, "WriteFile: %lu", GetLastError());
    tell("written"); await("read");
    return fails;
}
static void test_full(void)
{
    static HANDLE f[4096]; char self[MAX_PATH]; int k = 0; DWORD n, avail = 0, e; struct one r[2]; BOOL both = TRUE;
    HANDLE s = server("full", 0, TRUE, 4 * MUCH, FALSE), p = run("child_full", NULL), full = event("full"), written = event("written");
    connected(s); GetModuleFileNameA(NULL, self, sizeof self);
    for (int i = 0; i < 2; i++) {
        r[i] = (struct one){ s, CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), NULL, 0 };
        r[i].thread = CreateThread(NULL, 0, one_byte, &r[i], 0, NULL);
    }
    while (k < 4096 && (f[k] = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) k++;
    e = GetLastError();
    CHECK(k > 0 && k < 4096 && e == ERROR_TOO_MANY_OPEN_FILES, "no descriptor is free: %d files, %lu (prlimit --nofile is missing?)", k, e);
    /* (the read that is woken when the other has already taken the message, and left a rest, must hear of the rest) */
    for (int i = 0; both && i < ROUNDS; i++) {
        HANDLE d[2] = { r[0].done, r[1].done };
        SetEvent(r[0].go); SetEvent(r[1].go); Sleep(1); SetEvent(full);
        both = WaitForMultipleObjects(2, d, TRUE, SOON) == WAIT_OBJECT_0;
        CHECK(both, "two reads of one byte, message %d of two: one waits on", i);
    }
    CHECK(r[0].got == ROUNDS && r[1].got == ROUNDS, "bytes: %d, %d", r[0].got, r[1].got);
    SetEvent(full);
    CHECK(!WaitForSingleObject(written, SOON), "the long message");
    for (int i = 0; i < 2; i++) {
        n = 99;
        CHECK(!ReadFile(s, in, MUCH, &n, NULL) && GetLastError() == ERROR_NO_SYSTEM_RESOURCES && !n, "ReadFile %d without a descriptor: %lu, %lu bytes", i, GetLastError(), n);
        n = 99;
        CHECK(!PeekNamedPipe(s, in, MUCH, &n, NULL, NULL) && GetLastError() == ERROR_NO_SYSTEM_RESOURCES, "PeekNamedPipe without a descriptor: %lu, %lu bytes", GetLastError(), n);
    }
    CHECK(PeekNamedPipe(s, NULL, 0, NULL, &avail, NULL) && avail == MUCH, "it is still there: %lu, %lu bytes", GetLastError(), avail);
    while (k) CloseHandle(f[--k]);
    expect(s, "after the files are closed", MUCH, 'A');
    tell("read"); ended(p, "full"); CloseHandle(s);
}

static DWORD WINAPI too_long(void *p) { (void)p; Sleep(20000); printf("FAIL: hangs\nPIPE WHOLE FAIL (%d)\n", fails + 1); TerminateProcess(GetCurrentProcess(), 1); return 0; }
int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : ""; const BOOL child = !strncmp(what, "child_", 6);
    parent = child ? strtoul(argv[argc - 1], NULL, 10) : GetCurrentProcessId();
    big = calloc(1, LONG_MSG + 64); in = calloc(1, 4 * LONG_MSG);
    setvbuf(stdout, NULL, _IONBF, 0);
    CreateThread(NULL, 0, too_long, NULL, 0, NULL);
    DWORD t0 = GetTickCount();
    if (!strcmp(what, "mixed")) test_mixed();
    else if (!strcmp(what, "cancel")) test_cancel();
    else if (!strcmp(what, "given")) test_given();
    else if (!strcmp(what, "wake")) test_wake();
    else if (!strcmp(what, "peek")) test_peek();
    else if (!strcmp(what, "killed")) test_killed(argv[2]);
    else if (!strcmp(what, "transact")) test_transact();
    else if (!strcmp(what, "old")) test_old(argv[2]);
    else if (!strcmp(what, "full")) test_full();
    else if (!strcmp(what, "child_old")) child_old();
    else if (!strcmp(what, "child_full")) child_full();
    else if (!strcmp(what, "child_mixed")) child_mixed();
    else if (!strcmp(what, "child_short")) child_short();
    else if (!strcmp(what, "child_cancel")) child_cancel();
    else if (!strcmp(what, "child_killed")) child_killed();
    else if (!strcmp(what, "child_given")) child_given();
    else if (!strcmp(what, "child_wake")) child_wake();
    else if (!strcmp(what, "child_peek")) child_peek();
    else if (!strcmp(what, "child_pending")) child_pending(argv[2]);
    else fails = printf("which test?\n");
    if (!child) printf("%s: %lu ms\n", what, GetTickCount() - t0);
    if (!child) printf(fails ? "PIPE WHOLE FAIL (%d)\n" : "PIPE WHOLE OK\n", fails);
    TerminateProcess(GetCurrentProcess(), fails != 0);   /* (a call that never returned would keep CloseHandle at the end) */
}
