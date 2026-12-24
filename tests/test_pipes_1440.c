/*
 * Pipes and byte-range locks: calls that wait, and what ends them (wave 1440).
 *
 *  close    CloseHandle and DisconnectNamedPipe during a synchronous call on the same handle wait for it; the call goes on as
 *           if nothing had happened (bug: they came back at once, the call ended with 109, 233 or 995, and one on an
 *           anonymous pipe never ended). A blocking write whose reader goes away: 109, nothing transferred (bug: 232, or TRUE
 *           for the part an anonymous pipe had taken). Win11 26100: sweep116_win26100_{x64,x86}.tsv q1440.broken.*,
 *           RUN14-ANSWERS.md (LockFileEx).
 *  race     with pauses at the places where the runtime lost: a blocking write on a message pipe closed its eventfd while the
 *           reader was about to write to it (8 bytes landed in the file that got the number); ConnectNamedPipe on a
 *           disconnected instance failed when a client came, wrote and closed meanwhile.
 *  others   two processes that hold the same end: CancelIoEx of a write that waits behind the other process' one; an
 *           overlapped write whose reader goes away; CloseHandle does not wait when the other process has the pipe too.
 *  idle     a write that waits for the reader sleeps (bug: 200 looks a second).
 *  ended    a thread that TerminateThread ends in such a call gives back what the call held.
 *  unlock   the same for LockFileEx: no wake-up call for each later UnlockFile (run_tests.sh counts them).
 *  order    with pauses: CancelIoEx slept for ever when one thread had just completed a request and another began to; a
 *           thread ended while its cancelled write left the queue never ended.
 *  files    CloseHandle of an ordinary file asks nothing about the file while a thread waits in a pipe call (pipes_wakes.sh).
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define SOON 5000
#define QUOTA 4096
#define BIG 200000

/* ---- a call in a thread of its own */
enum { READ, WRITE, CONNECT, LOCK, CLOSE, DISCONNECT, FLUSH, WAIT, SEND, CANCEL, END };
typedef struct { HANDLE h; int what; DWORD size; HANDLE thread; DWORD tid; volatile LONG entered; BOOL ok; DWORD err, n; OVERLAPPED ov; } call;
static BYTE big[BIG];
static DWORD WINAPI call_thread(void *p)
{
    call *c = p;
    static __thread BYTE in[16];
    SetLastError(0);
    c->entered = 1;
    switch (c->what) {
    case READ: c->ok = ReadFile(c->h, in, sizeof in, &c->n, NULL); break;
    case WRITE: c->ok = WriteFile(c->h, big, c->size, &c->n, NULL); break;
    case CONNECT: c->ok = ConnectNamedPipe(c->h, NULL); break;
    case LOCK: c->ok = LockFileEx(c->h, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &c->ov); break;
    case CLOSE: c->ok = CloseHandle(c->h); break;
    case DISCONNECT: c->ok = DisconnectNamedPipe(c->h); break;
    case WAIT: c->ok = WaitForSingleObject(c->h, INFINITE) == WAIT_OBJECT_0; break;
    case FLUSH: c->ok = FlushFileBuffers(c->h); break;
    case SEND: c->ok = WriteFile(c->h, big, c->size, NULL, &c->ov); break;
    case CANCEL: c->ok = CancelIoEx(c->h, NULL); break;
    case END: c->ok = TerminateThread(c->h, 0); break;
    }
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}
/* Linux' state letter of a thread and how often it went to sleep */
static char thread_state(DWORD tid, ULONGLONG *sleeps)
{
    char p[100], l[256]; char s = '?';
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\status", linux_id(GetCurrentProcessId()), linux_id(tid));
    FILE *f = fopen(p, "r");
    while (f && fgets(l, sizeof l, f)) {
        if (!strncmp(l, "State:", 6)) sscanf(l + 6, " %c", &s);
        if (sleeps && !strncmp(l, "voluntary_ctxt_switches:", 24)) *sleeps = _strtoui64(l + 24, NULL, 10);
    }
    if (f) fclose(f);
    return s;
}
static void start_size(call *c, HANDLE h, int what, DWORD size)
{
    memset(c, 0, sizeof *c);
    c->h = h; c->what = what; c->size = size;
    c->thread = CreateThread(NULL, 0, call_thread, c, 0, &c->tid);
    while (!c->entered) Sleep(1);
    for (int i = 0, slept = 0; i < 2000 && slept < 3; i++) { slept = thread_state(c->tid, NULL) == 'S' ? slept + 1 : 0; Sleep(1); }
}
static void start(call *c, HANDLE h, int what) { start_size(c, h, what, BIG); }
static BOOL over(call *c, DWORD ms) { return WaitForSingleObject(c->thread, ms) == WAIT_OBJECT_0; }

/* ---- the pipes: mine makes the call, other is the other end */
enum { ANON, BYTES, MESSAGES };
static const char *const types[] = { "CreatePipe", "named byte", "named message" };
static int serial;
static void pipe_name(char *n) { sprintf(n, "\\\\.\\pipe\\tt_pipes_%lu_%d", GetCurrentProcessId(), serial); }
static HANDLE server(int type, DWORD flags, SECURITY_ATTRIBUTES *sa)
{
    char n[64]; serial++; pipe_name(n);
    HANDLE h = CreateNamedPipeA(n, PIPE_ACCESS_DUPLEX | flags, type == MESSAGES ? PIPE_TYPE_MESSAGE : 0, 1, QUOTA, QUOTA, 0, sa);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateNamedPipe: %lu", GetLastError());
    return h;
}
static HANDLE client(DWORD flags)
{
    char n[64]; pipe_name(n);
    HANDLE h = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, flags, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "the client: %lu", GetLastError());
    return h;
}
static void make(int type, int what, HANDLE *mine, HANDLE *other)
{
    if (type == ANON) CHECK(what == READ ? CreatePipe(mine, other, NULL, 0) : CreatePipe(other, mine, NULL, 0), "CreatePipe");
    else { *mine = server(type, 0, NULL); *other = client(0); }
}
/* the other end lets the call go on to its end; may_miss: what a DisconnectNamedPipe right after the write throws away unread */
static BOOL serve(HANDLE other, int what, DWORD may_miss)
{
    static BYTE b[BIG]; DWORD n = 0, k;
    if (what == READ) return WriteFile(other, "x", 1, &n, NULL) && n == 1;
    while (n < BIG && ReadFile(other, b, BIG - n, &k, NULL) && k) n += k;
    return n >= BIG - may_miss;
}

static void test_close(void)
{
    for (int type = ANON; type <= MESSAGES; type++) for (int what = READ; what <= WRITE; what++) {
        const char *t = types[type], *w = what == READ ? "ReadFile" : "WriteFile";
        HANDLE mine, other; call c, by;
        BYTE b; DWORD n;
        /* .own_handle_closed and .DisconnectNamedPipe: close_waits=1 ends=0 */
        for (int dis = 0; dis < (type == ANON ? 1 : 2); dis++) {
            make(type, what, &mine, &other);
            start(&c, mine, what); start(&by, mine, dis ? DISCONNECT : CLOSE);
            CHECK(!over(&by, 10) && !over(&c, 0), "%s, %s: %s waits (%d), the call goes on (%d, error %lu)", t, w, dis ? "DisconnectNamedPipe" : "CloseHandle", over(&by, 0), over(&c, 0), c.err);
            if (!over(&c, 0)) CHECK(serve(other, what, dis ? QUOTA : 0), "%s, %s: the other end: %lu", t, w, GetLastError());
            CHECK(over(&c, SOON) && c.ok && c.n == (what == READ ? 1 : BIG), "%s, %s: the call ends well: %d, %lu, %lu bytes", t, w, c.ok, c.err, c.n);
            CHECK(over(&by, SOON) && by.ok, "%s, %s: then the other one does: %lu", t, w, by.err);
            CHECK(!(what == READ ? WriteFile(other, "x", 1, &n, NULL) : ReadFile(other, &b, 1, &n, NULL)), "%s, %s: the pipe is closed", t, w);
            if (dis) CloseHandle(mine);
            CloseHandle(other);
        }
        /* the close waits and the other end goes: both end */
        make(type, what, &mine, &other);
        start(&c, mine, what); start(&by, mine, CLOSE);
        CloseHandle(other);
        CHECK(over(&c, SOON) && over(&by, SOON) && !c.ok && c.err == ERROR_BROKEN_PIPE && !c.n, "%s, %s, CloseHandle and the other end closes: %d, %lu, %lu bytes", t, w, c.ok, c.err, c.n);
        /* .other_end_closed: 0/109 transferred=0 */
        make(type, what, &mine, &other);
        start(&c, mine, what);
        CloseHandle(other);
        CHECK(over(&c, SOON) && !c.ok && c.err == ERROR_BROKEN_PIPE && !c.n, "%s, %s, the other end closes: %d, %lu, %lu bytes", t, w, c.ok, c.err, c.n);
        CloseHandle(mine);
        /* .CancelIoEx, .CancelSynchronousIo: 0/995 transferred=0; also while a CloseHandle waits */
        for (int sync = 0; sync < 2; sync++) {
            make(type, what, &mine, &other);
            start(&c, mine, what);
            if (sync) start(&by, mine, CLOSE);
            CHECK(sync ? CancelSynchronousIo(c.thread) : CancelIoEx(mine, NULL), "%s, %s: cancel: %lu", t, w, GetLastError());
            CHECK(over(&c, SOON) && !c.ok && c.err == ERROR_OPERATION_ABORTED && !c.n, "%s, %s, cancelled (%d): %d, %lu, %lu bytes", t, w, sync, c.ok, c.err, c.n);
            if (sync) CHECK(over(&by, SOON) && by.ok, "%s, %s: CloseHandle after the cancel", t, w); else CloseHandle(mine);
            CloseHandle(other);
        }
        /* nobody waits for a thread that was ended */
        make(type, what, &mine, &other);
        start(&c, mine, what); start(&by, mine, CLOSE);
        TerminateThread(c.thread, 0);
        CHECK(over(&by, SOON) && by.ok, "%s, %s: CloseHandle after TerminateThread", t, w);
        CloseHandle(other);
    }
}
static void test_close_other(void)
{
    call c, by, l; DWORD n;
    /* q1440.broken.ConnectNamedPipe.own_handle_closed: close_waits=1 */
    HANDLE s = server(BYTES, 0, NULL);
    start(&c, s, CONNECT); start(&by, s, CLOSE);
    CHECK(!over(&by, 10) && !over(&c, 0), "ConnectNamedPipe: CloseHandle waits; %lu", c.err);
    HANDLE cl = client(0);
    CHECK(over(&c, SOON) && c.ok && over(&by, SOON) && by.ok, "ConnectNamedPipe: %d %lu, then CloseHandle", c.ok, c.err);
    CHECK(!WriteFile(cl, "x", 1, &n, NULL), "the server's end is closed");
    CloseHandle(cl);

    /* LockFileEx: CloseHandle waits, the request is granted (TRUE); CancelSynchronousIo: 0/995, Internal C0000120; the range is
     * free afterwards */
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, dir); GetTempFileNameA(dir, "ttp", 0, path);
    for (int how = 0; how < 3; how++) {
        HANDLE f[2]; OVERLAPPED ov = { 0 };
        for (int i = 0; i < 2; i++) f[i] = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(LockFileEx(f[0], LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &ov), "LockFileEx: %lu", GetLastError());
        start(&l, f[1], LOCK);
        if (how != 1) start(&by, f[1], CLOSE);
        CHECK(!over(&l, 10) && (how == 1 || !over(&by, 0)), "LockFileEx: CloseHandle waits; %d %lu", l.ok, l.err);
        if (how == 0) {
            CHECK(UnlockFile(f[0], 0, 0, 10, 0), "UnlockFile");
            CHECK(over(&l, SOON) && l.ok, "LockFileEx during CloseHandle gets the range: %lu", l.err);
        } else if (how == 1) {
            CHECK(CancelSynchronousIo(l.thread), "CancelSynchronousIo: %lu", GetLastError());
            CHECK(over(&l, SOON) && !l.ok && l.err == ERROR_OPERATION_ABORTED && (DWORD)l.ov.Internal == 0xC0000120, "LockFileEx, CancelSynchronousIo: %d %lu, Internal %Ix", l.ok, l.err, l.ov.Internal);
            CloseHandle(f[1]);
        } else TerminateThread(l.thread, 0);
        if (how != 1) CHECK(over(&by, SOON) && by.ok, "CloseHandle after LockFileEx (%d)", how);
        if (how) CHECK(UnlockFile(f[0], 0, 0, 10, 0), "UnlockFile");
        CHECK(LockFileEx(f[0], LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov), "the range is free (%d): %lu", how, GetLastError());
        CloseHandle(f[0]);
    }
    CHECK(DeleteFileA(path), "DeleteFile: %lu", GetLastError());
}

/* ---- race: TITANIA_TEST_IO_PAUSE=0,0,0,0,20,60,60 (src/iocp.cpp tt_test_io_pause; places 4 and 5: UAF-2, 6: PI-1) */
static DWORD WINAPI race_reader(void *h)
{
    static BYTE b[BIG]; DWORD n = 0;
    while (PeekNamedPipe(h, NULL, 0, NULL, &n, NULL) && !n) { }   /* at once when the write is there: it has not gone to sleep */
    return ReadFile(h, b, sizeof b, &n, NULL) && n == QUOTA * 2;
}
static DWORD WINAPI race_client(void *arg)
{
    char n[64]; pipe_name(n); (void)arg;
    HANDLE h; DWORD k;
    while ((h = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL)) == INVALID_HANDLE_VALUE) if (!WaitNamedPipeA(n, 1000)) return 1;
    WriteFile(h, "hello", 5, &k, NULL);
    CloseHandle(h);
    return 0;
}
static void test_race(void)
{
    char dir[MAX_PATH], path[8][MAX_PATH]; HANDLE f[8], s, c, t; DWORD n, code = 0;
    GetTempPathA(MAX_PATH, dir);
    for (int i = 0; i < 8; i++) GetTempFileNameA(dir, "ttp", 0, path[i]);
    s = server(MESSAGES, 0, NULL); c = client(0);
    t = CreateThread(NULL, 0, race_reader, c, 0, NULL);
    CHECK(WriteFile(s, big, QUOTA * 2, &n, NULL) && n == QUOTA * 2, "the blocking write: %lu", GetLastError());
    for (int i = 0; i < 8; i++) f[i] = CreateFileA(path[i], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code, "the read");
    for (int i = 0; i < 8; i++) {
        CHECK(f[i] != INVALID_HANDLE_VALUE && !GetFileSize(f[i], NULL), "file %d opened after the write: %lu bytes nobody wrote", i, GetFileSize(f[i], NULL));
        CloseHandle(f[i]); DeleteFileA(path[i]);
    }
    CloseHandle(t); CloseHandle(s); CloseHandle(c);

    for (int ovl = 0; ovl < 2; ovl++) {
        OVERLAPPED ov = { 0 }; char b[8] = "";
        s = server(BYTES, ovl ? FILE_FLAG_OVERLAPPED : 0, NULL); c = client(0);
        CHECK(DisconnectNamedPipe(s), "DisconnectNamedPipe: %lu", GetLastError());
        CloseHandle(c);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        t = CreateThread(NULL, 0, race_client, NULL, 0, NULL);
        BOOL ok = ConnectNamedPipe(s, ovl ? &ov : NULL);
        if (!ok && ovl && GetLastError() == ERROR_IO_PENDING) ok = WaitForSingleObject(ov.hEvent, SOON) == WAIT_OBJECT_0 && GetOverlappedResult(s, &ov, &n, FALSE);
        CHECK(ok, "ConnectNamedPipe (overlapped %d) after DisconnectNamedPipe, the client has come and gone: %lu", ovl, GetLastError());
        ResetEvent(ov.hEvent);
        ok = ReadFile(s, b, 5, &n, ovl ? &ov : NULL) || (ovl && GetOverlappedResult(s, &ov, &n, TRUE));
        CHECK(ok && n == 5 && !memcmp(b, "hello", 5), "what the client wrote: %lu, %lu bytes", GetLastError(), n);
        CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0, "the client");
        CloseHandle(t); CloseHandle(s); CloseHandle(ov.hEvent);
    }
}

/* ---- others: a child with the same handles */
static HANDLE child(const char *args, HANDLE *in, HANDLE *out)   /* in: tell it, out: hear from it */
{
    char me[MAX_PATH], cmd[600]; HANDLE r, w;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", me, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    CHECK(CreatePipe(&r, in, &sa, 0) && CreatePipe(out, &w, &sa, 0), "CreatePipe");
    SetHandleInformation(*in, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(*out, HANDLE_FLAG_INHERIT, 0);
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = r; si.hStdOutput = w; si.hStdError = w;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
    CloseHandle(pi.hThread); CloseHandle(r); CloseHandle(w);
    return pi.hProcess;
}
static BOOL hear(HANDLE out, char want)
{
    char c = 0; DWORD n;
    return ReadFile(out, &c, 1, &n, NULL) && c == want;
}
static void tell(HANDLE h, char c) { DWORD n; WriteFile(h, &c, 1, &n, NULL); }
static OVERLAPPED queued; static HANDLE queued_on;
static DWORD WINAPI queued_result(void *p) { DWORD n; (void)p; return GetOverlappedResult(queued_on, &queued, &n, TRUE) ? 1 : GetLastError(); }
static int child_queued(HANDLE h)   /* its write waits behind the parent's */
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
    queued_on = h;
    for (int ev = 1; ev >= 0; ev--) {
        DWORD code = 0;
        memset(&queued, 0, sizeof queued);
        if (ev) queued.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        tell(out, !WriteFile(h, big, QUOTA * 2, NULL, &queued) && GetLastError() == ERROR_IO_PENDING ? 'p' : '-');
        Sleep(150);   /* (it has settled down to wait) */
        tell(out, CancelIoEx(h, &queued) ? 'c' : '-');
        HANDLE t = CreateThread(NULL, 0, queued_result, NULL, 0, NULL);
        tell(out, WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == ERROR_OPERATION_ABORTED ? 'e' : '-');
    }
    hear(in, 'x');
    return 0;
}
static int child_client(const char *name)   /* reads what the parent says it shall */
{
    static BYTE b[BIG]; DWORD n; char c;
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE h = CreateFileA(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    tell(out, h != INVALID_HANDLE_VALUE ? 'o' : '-');
    while (ReadFile(in, &c, 1, &n, NULL) && n) {
        if (c == 'c') { CloseHandle(h); tell(out, 'c'); }
        if (c == 'r') { DWORD k = 0; while (k < QUOTA * 2 && ReadFile(h, b, QUOTA * 2 - k, &n, NULL)) k += n; tell(out, k == QUOTA * 2 ? 'r' : '-'); }
    }
    return 0;
}
static void test_others(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    OVERLAPPED ov = { 0 }; DWORD n = 0; char args[100], name[64]; HANDLE in, out, p, in2, out2, p2;
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    /* a write waits in this process, the child's behind it on the same end; the child cancels its own */
    HANDLE s = server(BYTES, FILE_FLAG_OVERLAPPED, &sa);
    pipe_name(name);
    sprintf(args, "client %s", name);
    p2 = child(args, &in2, &out2);
    CHECK(hear(out2, 'o'), "the child opens the pipe");
    if (!ConnectNamedPipe(s, &ov) && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(s, &ov, &n, TRUE);
    ResetEvent(ov.hEvent);
    CHECK(!WriteFile(s, big, QUOTA * 2, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "the first write waits: %lu", GetLastError());
    sprintf(args, "queued %Iu", (SIZE_T)s);
    p = child(args, &in, &out);
    for (int ev = 1; ev >= 0; ev--) {
        CHECK(hear(out, 'p'), "the child's write waits behind it");
        CHECK(hear(out, 'c'), "CancelIoEx in the child");
        CHECK(hear(out, 'e'), "the cancelled write (event %d) ends with ERROR_OPERATION_ABORTED while the first still waits", ev);
    }
    tell(in2, 'r');
    CHECK(hear(out2, 'r') && WaitForSingleObject(ov.hEvent, SOON) == WAIT_OBJECT_0 && GetOverlappedResult(s, &ov, &n, FALSE) && n == QUOTA * 2, "the first write: %lu bytes, %lu", n, GetLastError());
    tell(in, 'x');
    WaitForSingleObject(p, SOON); CloseHandle(p); CloseHandle(in); CloseHandle(out);
    /* q1440.broken.write.named_byte.overlapped.other_end_closed: C000014B, 0/109; the second waits behind the first */
    OVERLAPPED ov2 = { 0 };
    ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ResetEvent(ov.hEvent);
    CHECK(!WriteFile(s, big, QUOTA * 2, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "a write waits: %lu", GetLastError());
    CHECK(!WriteFile(s, big, 10, NULL, &ov2) && GetLastError() == ERROR_IO_PENDING, "and another behind it: %lu", GetLastError());
    tell(in2, 'c');
    CHECK(hear(out2, 'c') && WaitForSingleObject(ov.hEvent, SOON) == WAIT_OBJECT_0 && !GetOverlappedResult(s, &ov, &n, FALSE) && GetLastError() == ERROR_BROKEN_PIPE && (DWORD)ov.Internal == 0xC000014B,
          "a write whose reader in another process goes away: %lu, Internal %Ix", GetLastError(), ov.Internal);
    CHECK(WaitForSingleObject(ov2.hEvent, SOON) == WAIT_OBJECT_0 && !GetOverlappedResult(s, &ov2, &n, FALSE) && GetLastError() == ERROR_BROKEN_PIPE && (DWORD)ov2.Internal == 0xC000014B,
          "the one behind it: %lu, Internal %Ix", GetLastError(), ov2.Internal);
    CloseHandle(ov2.hEvent);
    CloseHandle(s); CloseHandle(in2); CloseHandle(out2);
    WaitForSingleObject(p2, SOON); CloseHandle(p2);
    /* not the last handle: CloseHandle does not wait */
    HANDLE r, w; call c, by;
    CHECK(CreatePipe(&r, &w, &sa, 0), "CreatePipe");
    SetHandleInformation(w, HANDLE_FLAG_INHERIT, 0);
    p = child("hold", &in, &out);
    CHECK(hear(out, 'h'), "the child holds the read end");
    start(&c, r, READ); start(&by, r, CLOSE);
    CHECK(over(&by, SOON) && by.ok && !over(&c, 0), "CloseHandle of a pipe that another process has too comes back, the read goes on");
    CHECK(WriteFile(w, "x", 1, &n, NULL) && over(&c, SOON) && c.ok && c.n == 1, "the read: %d %lu", c.ok, c.err);
    CloseHandle(in); CloseHandle(out); CloseHandle(w);
    WaitForSingleObject(p, SOON); CloseHandle(p); CloseHandle(ov.hEvent);
}

/* ---- idle */
struct count { DWORD tid; ULONGLONG n; };
static int counts(struct count *c)
{
    char p[MAX_PATH]; WIN32_FIND_DATAA fd; int k = 0;
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\*", linux_id(GetCurrentProcessId()));
    HANDLE f = FindFirstFileA(p, &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "%s", p);
    do {
        DWORD tid = windows_id(strtoul(fd.cFileName, NULL, 10)); char name[64] = "";
        if (!tid || tid == GetCurrentThreadId() || k == 64) continue;
        snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\comm", linux_id(GetCurrentProcessId()), linux_id(tid));
        FILE *n = fopen(p, "r"); if (n) { fgets(name, sizeof name, n); fclose(n); }
        if (!strncmp(name, "tt-kuser", 8)) continue;   /* the clock */
        c[k].tid = tid; c[k].n = 0; thread_state(tid, &c[k].n); k++;
    } while (FindNextFileA(f, &fd));
    FindClose(f);
    return k;
}
static void check_idle(const char *what)
{
    struct count a[64], b[64];
    Sleep(200);   /* (it looks for 100 ms before it settles) */
    int na = counts(a); Sleep(300); int nb = counts(b);
    for (int i = 0; i < nb; i++) for (int j = 0; j < na; j++)
        if (a[j].tid == b[i].tid) CHECK(b[i].n - a[j].n <= 3, "%s: thread %lu woke %llu times in 300 ms", what, b[i].tid, b[i].n - a[j].n);
}
static void test_idle(void)
{
    HANDLE s, c, in, out, p; call w; OVERLAPPED ov = { 0 }; char args[100], name[64]; DWORD n;
    s = server(BYTES, 0, NULL); c = client(0);
    start(&w, s, WRITE);
    check_idle("a blocking write whose reader is in this process");
    CHECK(!over(&w, 0) && serve(c, WRITE, 0) && over(&w, SOON) && w.ok && w.n == BIG, "it goes on: %d %lu, %lu bytes", w.ok, w.err, w.n);
    start(&w, s, WRITE); Sleep(30);   /* (it sleeps for good) */
    CloseHandle(c);
    CHECK(over(&w, SOON) && !w.ok && w.err == ERROR_BROKEN_PIPE, "the reader closes: %lu", w.err);
    CHECK(DisconnectNamedPipe(s), "DisconnectNamedPipe");
    CloseHandle(s);

    s = server(BYTES, FILE_FLAG_OVERLAPPED, NULL);
    pipe_name(name); sprintf(args, "client %s", name);
    p = child(args, &in, &out);
    CHECK(hear(out, 'o'), "the child opens the pipe");
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ConnectNamedPipe(s, &ov) && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(s, &ov, &n, TRUE);
    ResetEvent(ov.hEvent);
    CHECK(!WriteFile(s, big, QUOTA * 2, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "the write waits: %lu", GetLastError());
    start_size(&w, s, WRITE, 10);   /* waits behind it */
    check_idle("writes whose reader is in another process");
    CHECK(!over(&w, 0) && WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT, "both wait");
    tell(in, 'r');
    CHECK(hear(out, 'r') && WaitForSingleObject(ov.hEvent, SOON) == WAIT_OBJECT_0 && over(&w, SOON) && w.ok && w.n == 10, "the reader reads: %d %lu", w.ok, w.err);
    CloseHandle(s); CloseHandle(in); CloseHandle(out); CloseHandle(ov.hEvent);
    WaitForSingleObject(p, SOON); CloseHandle(p);
}

/* ---- ended */
static int descriptors(void)
{
    char p[MAX_PATH]; WIN32_FIND_DATAA fd; int k = 0;
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\fd\\*", linux_id(GetCurrentProcessId()));
    HANDLE f = FindFirstFileA(p, &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "%s", p);
    do k += fd.cFileName[0] != '.'; while (FindNextFileA(f, &fd));
    FindClose(f);
    return k;
}
typedef LONG (WINAPI *ntopen)(HANDLE *, ACCESS_MASK, void *, void *, ULONG, ULONG);
struct ustr { USHORT len, max; WCHAR *s; };
struct oattr { ULONG len; HANDLE root; struct ustr *name; ULONG attr; void *sd, *qos; };
static HANDLE alertable_client(void)   /* FILE_SYNCHRONOUS_IO_ALERT */
{
    WCHAR n[80]; HANDLE h = NULL; ULONG_PTR io[2];
    swprintf(n, 80, L"\\??\\pipe\\tt_pipes_%lu_%d", GetCurrentProcessId(), serial);
    struct ustr u = { (USHORT)(wcslen(n) * 2), sizeof n, n }; struct oattr oa = { sizeof oa, NULL, &u, 0x40, NULL, NULL };
    LONG st = ((ntopen)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtOpenFile"))(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, io, 0, 0x10);
    CHECK(!st, "NtOpenFile: %lx", st);
    return h;
}
static void listen_again(HANDLE s)   /* ConnectNamedPipe without a wait for the client */
{
    DWORD nowait = PIPE_NOWAIT, wait = PIPE_WAIT;
    SetNamedPipeHandleState(s, &nowait, NULL, NULL); ConnectNamedPipe(s, NULL); SetNamedPipeHandleState(s, &wait, NULL, NULL);
}
/* thread_state opens a file of /proc for each thread. The first open that has to do with one of the lock files for a device's share
 * modes opens that lock file for good (src/share.cpp: the inode number modulo 64): all of them are opened here, before descriptors
 * are counted (bug: a descriptor more now and then, when a thread's file was the first one of its lock file) */
static DWORD WINAPI waits_for(void *ev) { WaitForSingleObject(ev, INFINITE); return 0; }
static void open_lock_files(void)
{
    static const char *const names[] = { "status", "stat", "statm", "maps", "comm", "limits", "cmdline", "io", "mountinfo", "mounts", "sched", "schedstat", "cgroup", "cpuset", "oom_score", "oom_adj", "loginuid", "sessionid", "wchan", "environ" };
    BYTE seen[64] = { 0 }; int left = 64;
    for (int i = 0; i < 2000 && left; i++) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL); DWORD tid;
        HANDLE t = CreateThread(NULL, 0, waits_for, ev, 0, &tid);
        /* (one name less in every second round: the numbers go up by the files opened, and with the same step in each round some of the 64 are never met) */
        for (int k = i & 1; k < (int)(sizeof names / sizeof *names); k++) {
            char p[100]; BY_HANDLE_FILE_INFORMATION bi;
            snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\%s", linux_id(GetCurrentProcessId()), linux_id(tid), names[k]);
            HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (f == INVALID_HANDLE_VALUE) continue;   /* (not every kernel has them all) */
            if (GetFileInformationByHandle(f, &bi) && !seen[bi.nFileIndexLow & 63]) { seen[bi.nFileIndexLow & 63] = 1; left--; }
            CloseHandle(f);
        }
        SetEvent(ev); WaitForSingleObject(t, SOON); CloseHandle(t); CloseHandle(ev);
    }
    CHECK(!left, "%d lock files not opened", left);
}
static void end_thread(call *c) { TerminateThread(c->thread, 0); CHECK(over(c, SOON), "TerminateThread"); CloseHandle(c->thread); }
static void test_ended(void)
{
    static const char *const names[] = { "a read", "a blocking write (bytes)", "a blocking write (message)", "a flush", "an alertable read", "a wait for an event" };
    call c; DWORD n; int other = 0; HANDLE never = CreateEventA(NULL, TRUE, FALSE, NULL);
    open_lock_files();
    /* the server's thread is ended in its call; the instance goes on with other clients, whose descriptors are closed again */
    for (int k = 5; k >= 0; k--) {
        int type = k == 2 ? MESSAGES : BYTES, before = 0, after = 0;
        HANDLE s = server(type, 0, NULL);
        for (int i = 0; i < 6; i++) {
            HANDLE cl = NULL, h = k == 5 ? never : s;
            if (k == 4) h = alertable_client(); else cl = client(0);
            if (k == 3) WriteFile(s, "x", 1, &n, NULL);
            start(&c, h, k == 0 || k == 4 ? READ : k == 3 ? FLUSH : k == 5 ? WAIT : WRITE);
            CHECK(!over(&c, 0), "%s waits: %lu", names[k], c.err);
            end_thread(&c);
            if (k == 4) CHECK(CloseHandle(h), "CloseHandle"); else CloseHandle(cl);
            CHECK(DisconnectNamedPipe(s), "%s: DisconnectNamedPipe: %lu", names[k], GetLastError());
            listen_again(s);
            if (i == 1) before = descriptors();
            if (i == 5) after = descriptors();
            /* a client that nobody was ended with */
            HANDLE x = client(0);
            CHECK(WriteFile(x, "x", 1, &n, NULL), "%s: the next client: %lu", names[k], GetLastError());
            CloseHandle(x);
            CHECK(DisconnectNamedPipe(s), "%s: DisconnectNamedPipe: %lu", names[k], GetLastError());
            listen_again(s);
        }
        /* the same without a pipe call (k == 5). An ended thread keeps its reference on the handle's object: with k == 4 its own end of the pipe
         * (a socket, and an eventfd of the connection for the next read) */
        if (k == 5) { other = after - before; CHECK(other <= 0, "4 ended threads without a pipe call: %d descriptors more", other); }
        CHECK(after - before <= other + (k == 4 ? 8 : 0), "%s in which 4 threads were ended: %d descriptors more (%d without a pipe call)", names[k], after - before, other);
        CloseHandle(s);
    }
    CloseHandle(never);
    /* a handle whose ConnectNamedPipe was ended is idle again: signaled */
    HANDLE s = server(BYTES, 0, NULL);
    start(&c, s, CONNECT);
    CHECK(WaitForSingleObject(s, 0) == WAIT_TIMEOUT, "ConnectNamedPipe waits: the handle is busy");
    end_thread(&c);
    CHECK(WaitForSingleObject(s, 0) == WAIT_OBJECT_0, "its thread was ended: the handle is idle");
    HANDLE cl = client(0);
    CHECK(WriteFile(cl, "x", 1, &n, NULL) && WaitForSingleObject(s, 0) == WAIT_OBJECT_0, "with a client too");
    CloseHandle(cl); CloseHandle(s);
}
static void test_unlock(void)
{
    char dir[MAX_PATH], path[MAX_PATH]; HANDLE f[2]; OVERLAPPED ov = { 0 }; call l;
    GetTempPathA(MAX_PATH, dir); GetTempFileNameA(dir, "ttp", 0, path);
    for (int i = 0; i < 2; i++) f[i] = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(LockFileEx(f[0], LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &ov), "LockFileEx: %lu", GetLastError());
    start(&l, f[1], LOCK);
    CHECK(!over(&l, 0), "LockFileEx waits");
    end_thread(&l);
    CHECK(UnlockFile(f[0], 0, 0, 10, 0), "UnlockFile");
    for (int i = 0; i < 500; i++) CHECK(LockFile(f[0], 100, 0, 10, 0) && UnlockFile(f[0], 100, 0, 10, 0), "LockFile, UnlockFile: %lu", GetLastError());
    CloseHandle(f[0]); CloseHandle(f[1]); DeleteFileA(path);
}

/* ---- order: TITANIA_TEST_IO_PAUSE=0,0,0,0,0,0,0,400,200,300 (src/iocp.cpp tt_test_io_pause, places 7 to 9) */
static void test_order(void)
{
    call w, a, b, k; DWORD n; char in[2][8]; OVERLAPPED ov[2] = { { 0 } };
    /* a has completed a read and is about to look for sleepers when b begins to complete one; CancelIoEx, which waits for both, has
     * seen b's count but does not sleep yet when a looks. b is the one that has to wake it */
    HANDLE s = server(BYTES, FILE_FLAG_OVERLAPPED, NULL), c = client(FILE_FLAG_OVERLAPPED);
    CHECK(!ReadFile(s, in[0], 1, NULL, &ov[0]) && GetLastError() == ERROR_IO_PENDING, "the server's read: %lu", GetLastError());
    CHECK(!ReadFile(c, in[1], 1, NULL, &ov[1]) && GetLastError() == ERROR_IO_PENDING, "the client's read: %lu", GetLastError());
    start_size(&a, c, SEND, 1);
    Sleep(450);
    CHECK(!over(&a, 0), "a pauses (place 8)");
    start_size(&b, s, SEND, 1);
    Sleep(40);
    start(&k, s, CANCEL);
    CHECK(over(&a, SOON) && a.ok && over(&b, SOON) && b.ok, "the writes: %lu, %lu", a.err, b.err);
    CHECK(over(&k, SOON), "CancelIoEx sleeps although nothing is being completed any more");
    CHECK(GetOverlappedResult(s, &ov[0], &n, FALSE) && n == 1 && GetOverlappedResult(c, &ov[1], &n, FALSE) && n == 1, "the reads: %lu", GetLastError());
    CloseHandle(a.thread); CloseHandle(b.thread); CloseHandle(k.thread); CloseHandle(c); CloseHandle(s);
    /* a blocking write is cancelled, and its thread ended when the write has just left the queue */
    s = server(MESSAGES, 0, NULL); c = client(0);
    start(&w, s, WRITE);
    CHECK(!over(&w, 0), "the write waits: %lu", w.err);
    CHECK(CancelSynchronousIo(w.thread), "CancelSynchronousIo: %lu", GetLastError());
    CHECK(!over(&w, 50), "the write pauses (place 9)");
    start(&k, w.thread, END);
    CHECK(over(&k, SOON) && k.ok && over(&w, SOON), "TerminateThread");
    CloseHandle(k.thread); CloseHandle(w.thread);
    CHECK(WaitForSingleObject(s, 0) == WAIT_OBJECT_0, "the handle is idle");
    CHECK(PeekNamedPipe(c, NULL, 0, NULL, &n, NULL) && !n, "nothing is left of the write: %lu bytes", n);
    CloseHandle(c); CloseHandle(s);
}
/* ---- files: under strace (tests/pipes_wakes.sh): what CloseHandle of a file does while another thread waits in a pipe call */
static void test_files(void)
{
    static HANDLE f[200]; char dir[MAX_PATH], path[MAX_PATH]; HANDLE rd, wr; call r; DWORD n;
    GetTempPathA(MAX_PATH, dir); GetTempFileNameA(dir, "ttp", 0, path);
    for (int i = 0; i < 200; i++) {
        f[i] = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f[i] != INVALID_HANDLE_VALUE, "CreateFile: %lu", GetLastError());
    }
    CHECK(CreatePipe(&rd, &wr, NULL, 0), "CreatePipe");
    start(&r, rd, READ);
    CHECK(!over(&r, 0), "the read waits");
    printf("closing\n");   /* pipes_wakes.sh looks at what follows */
    for (int i = 0; i < 200; i++) CHECK(CloseHandle(f[i]), "CloseHandle: %lu", GetLastError());
    CHECK(!over(&r, 0), "the read still waits");
    CHECK(WriteFile(wr, "x", 1, &n, NULL) && over(&r, SOON) && r.ok, "the read: %lu", r.err);
    CloseHandle(r.thread); CloseHandle(rd); CloseHandle(wr); DeleteFileA(path);
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 3 && !strcmp(what, "queued")) return child_queued((HANDLE)(SIZE_T)_strtoui64(argv[2], NULL, 10));
    if (argc == 3 && !strcmp(what, "client")) return child_client(argv[2]);
    if (!strcmp(what, "hold")) { tell(GetStdHandle(STD_OUTPUT_HANDLE), 'h'); hear(GetStdHandle(STD_INPUT_HANDLE), 'x'); return 0; }
    DWORD t0 = GetTickCount();
    if (!strcmp(what, "close")) { test_close(); test_close_other(); }
    else if (!strcmp(what, "race")) test_race();
    else if (!strcmp(what, "others")) test_others();
    else if (!strcmp(what, "idle")) test_idle();
    else if (!strcmp(what, "ended")) test_ended();
    else if (!strcmp(what, "unlock")) test_unlock();
    else if (!strcmp(what, "order")) test_order();
    else if (!strcmp(what, "files")) test_files();
    else fails = printf("which test?\n");
    printf("%s: %lu ms\n", what, GetTickCount() - t0);
    printf(fails ? "PIPES 1440 FAIL (%d)\n" : "PIPES 1440 OK\n", fails);
    return fails != 0;
}
