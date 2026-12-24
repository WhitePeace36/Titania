/*
 * Three rules of pipe ends (wave 1440).
 *
 *  nowait   PCN-1: PIPE_NOWAIT on an end of CreatePipe is kept and used (bug: TRUE and ignored, the next ReadFile of the empty pipe
 *           or WriteFile into the full one never returned). Empty: ERROR_NO_DATA. A write without room: TRUE and 0 bytes at once,
 *           whole or not at all, as for named pipes. The state belongs to the pipe end: duplicates, a child process, the C
 *           runtime. A call that waits already goes on waiting. With a path: a FIFO made by Linux, which knows no RWF_NOWAIT.
 *  flush    PCP-1: FlushFileBuffers waits until the client has read everything, not only a part of a message (bug: the
 *           DisconnectNamedPipe after it threw the rest away: 233). PCN-7: the last read wakes it (bug: looks up to 16 ms apart).
 *  raw      PAR-1: the same when the reader is no ReadFile: the pipe is the input of a pseudo console, or _getch reads it as the
 *           standard input. All is read and the reader lives on: the flush returns (bug: never).
 */
#include <windows.h>
#include <errno.h>
#include <fcntl.h>
#include <conio.h>
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define SOON 1000
#define EMPTY ((LONG)0xC00000D9)   /* STATUS_PIPE_EMPTY */
typedef struct { LONG_PTR status; ULONG_PTR info; } iosb;
typedef LONG (NTAPI *nt_read)(HANDLE, HANDLE, void *, void *, iosb *, void *, ULONG, LONGLONG *, ULONG *);
typedef LONG (NTAPI *nt_info)(HANDLE, iosb *, void *, ULONG, int);
static nt_read NtRead; static nt_info NtQuery, NtSet;

/* ---- a call in a thread of its own: one that never returns is a failure, not a hang */
enum { READ, WRITE, READ_OV, READ_NT, CRT_READ, CRT_WRITE, CLOSE, FLUSH, FLUSH_DISCONNECT };
typedef struct { HANDLE h; int what, fd; DWORD size; HANDLE thread; DWORD tid; BOOL ok; DWORD err, n; LONG st; int ret, eno; OVERLAPPED ov; } call;
static BYTE big[200000];
static DWORD WINAPI call_thread(void *p)
{
    call *c = p; static __thread BYTE in[16]; iosb io = { 0x77, 0x77 };
    SetLastError(0);
    switch (c->what) {
    case READ: c->ok = ReadFile(c->h, in, sizeof in, &c->n, NULL); break;
    case WRITE: c->ok = WriteFile(c->h, big, c->size, &c->n, NULL); break;
    case READ_OV: c->ok = ReadFile(c->h, in, sizeof in, &c->n, &c->ov); break;
    case READ_NT: c->st = NtRead(c->h, NULL, NULL, NULL, &io, in, sizeof in, NULL, NULL); break;
    case CRT_READ: errno = 0; c->ret = _read(c->fd, in, sizeof in); c->eno = errno; break;
    case CRT_WRITE: errno = 0; c->ret = _write(c->fd, big, c->size); c->eno = errno; break;
    case CLOSE: c->ok = CloseHandle(c->h); break;
    case FLUSH: c->ok = FlushFileBuffers(c->h); break;
    case FLUSH_DISCONNECT: c->ok = FlushFileBuffers(c->h); c->n = DisconnectNamedPipe(c->h); break;
    }
    c->err = GetLastError();
    return 0;
}
static BOOL over(call *c, DWORD ms) { return WaitForSingleObject(c->thread, ms) == WAIT_OBJECT_0; }
static void sleeps(DWORD tid, ULONGLONG *n, char *state)
{
    char p[100], l[256];
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\status", linux_id(GetCurrentProcessId()), linux_id(tid));
    FILE *f = fopen(p, "r");
    while (f && fgets(l, sizeof l, f)) {
        if (!strncmp(l, "State:", 6)) sscanf(l + 6, " %c", state);
        if (!strncmp(l, "voluntary_ctxt_switches:", 24)) *n = _strtoui64(l + 24, NULL, 10);
    }
    if (f) fclose(f);
}
static void begin(call *c, HANDLE h, int what, DWORD size)
{
    memset(c, 0, sizeof *c); c->h = h; c->what = what; c->size = size;
    c->thread = CreateThread(NULL, 0, call_thread, c, 0, &c->tid);
}
static void start(call *c, HANDLE h, int what)   /* until it waits or is over */
{
    begin(c, h, what, 0);
    for (int i = 0, slept = 0; i < 1000 && slept < 3 && !over(c, 0); i++) {
        ULONGLONG n; char s = '?';
        sleeps(c->tid, &n, &s); slept = s == 'S' ? slept + 1 : 0; Sleep(1);
    }
}
static call done(HANDLE h, int what, DWORD size)   /* a call that has to return */
{
    static call c[64]; static int k;   /* (one that does not keeps its own) */
    call *x = &c[k++ % 64];
    begin(x, h, what, size);
    if (!over(x, SOON)) { x->err = x->n = 0xDEAD; x->ok = -1; x->ret = -99; printf("  a call has not returned\n"); }
    return *x;
}

/* ---- nowait */
static DWORD mode_of(HANDLE h) { DWORD m = 99; CHECK(GetNamedPipeHandleStateW(h, &m, NULL, NULL, NULL, NULL, 0), "GetNamedPipeHandleState: %lu", GetLastError()); return m; }
static void mode(HANDLE h, DWORD m) { CHECK(SetNamedPipeHandleState(h, &m, NULL, NULL), "SetNamedPipeHandleState(%lu): %lu", m, GetLastError()); }
static void empty(HANDLE rd)
{
    call c = done(rd, READ, 0);
    CHECK(!c.ok && c.err == ERROR_NO_DATA && !c.n, "ReadFile of the empty pipe: %d, %lu, %lu bytes", c.ok, c.err, c.n);
}
static void put(HANDLE wr, DWORD n, DWORD want)
{
    call c = done(wr, WRITE, n);
    CHECK(c.ok == TRUE && c.n == want, "WriteFile of %lu bytes: %d, %lu, %lu bytes, not %lu", n, c.ok, c.err, c.n, want);
}
static void take(HANDLE rd, DWORD n)
{
    static BYTE b[8192]; DWORD k, got = 0;
    while (got < n && ReadFile(rd, b, n - got, &k, NULL) && k) got += k;
    CHECK(got == n, "ReadFile: %lu of %lu bytes: %lu", got, n, GetLastError());
}
static int child_nowait(void)
{
    HANDLE rd = GetStdHandle(STD_INPUT_HANDLE), wr = GetStdHandle(STD_ERROR_HANDLE);
    CHECK(mode_of(rd) == PIPE_NOWAIT && mode_of(wr) == PIPE_NOWAIT, "the modes: %lu, %lu", mode_of(rd), mode_of(wr));
    empty(rd); put(wr, 8192, 8192); put(wr, 1, 0);
    return fails;
}
static DWORD run(const char *args, HANDLE in, HANDLE out, HANDLE err, HANDLE *process)
{
    char self[MAX_PATH], cmd[MAX_PATH + 200]; DWORD code = 99;
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    GetModuleFileNameA(NULL, self, sizeof self); snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = in; si.hStdOutput = out; si.hStdError = err;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
    CloseHandle(pi.hThread);
    if (process) { *process = pi.hProcess; return 0; }
    if (WaitForSingleObject(pi.hProcess, 20000)) TerminateProcess(pi.hProcess, 98);
    GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess);
    return code;
}
static void test_nowait(const char *fifo)
{
    HANDLE rd, wr, twin; call c, d; ULONG v[2]; iosb io; DWORD n;
    /* reading */
    CHECK(CreatePipe(&rd, &wr, NULL, 0) && mode_of(rd) == PIPE_WAIT && mode_of(wr) == PIPE_WAIT, "CreatePipe");
    mode(rd, PIPE_NOWAIT);
    CHECK(mode_of(rd) == PIPE_NOWAIT && mode_of(wr) == PIPE_WAIT, "the read end's own mode: %lu, %lu", mode_of(rd), mode_of(wr));
    empty(rd);
    c = done(rd, READ_OV, 0);
    CHECK(!c.ok && c.err == ERROR_NO_DATA && (LONG)c.ov.Internal == EMPTY, "ReadFile with an OVERLAPPED: %d, %lu, Internal %lx", c.ok, c.err, (long)c.ov.Internal);
    c = done(rd, READ_NT, 0);
    CHECK(c.st == EMPTY, "NtReadFile: %lx", c.st);
    put(wr, 20, 20); take(rd, 20); empty(rd);
    /* a duplicate is the same end */
    CHECK(DuplicateHandle(GetCurrentProcess(), rd, GetCurrentProcess(), &twin, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
    CHECK(mode_of(twin) == PIPE_NOWAIT, "the duplicate: %lu", mode_of(twin));
    empty(twin); mode(twin, PIPE_WAIT);
    CHECK(mode_of(rd) == PIPE_WAIT, "set through the duplicate: %lu", mode_of(rd));
    CloseHandle(twin);
    /* a read that waits goes on, whatever the mode becomes; the next one follows the mode; CloseHandle still waits for the first */
    start(&c, rd, READ); mode(rd, PIPE_NOWAIT);
    CHECK(!over(&c, 30), "the read that waits already: %lu", c.err);
    empty(rd); mode(rd, PIPE_WAIT);
    CHECK(!over(&c, 30), "back to PIPE_WAIT: %lu", c.err);
    mode(rd, PIPE_NOWAIT); start(&d, rd, CLOSE);
    CHECK(!over(&d, 30), "CloseHandle waits for the read");
    CHECK(WriteFile(wr, "x", 1, &n, NULL) && over(&c, SOON) && c.ok && c.n == 1 && over(&d, SOON) && d.ok, "the read and CloseHandle: %lu, %lu", c.err, d.err);
    CloseHandle(wr);
    /* NtSetInformationFile, NtQueryInformationFile: FilePipeInformation */
    CreatePipe(&rd, &wr, NULL, 0);
    v[0] = 0; v[1] = 1;
    LONG st = NtSet(rd, &io, v, sizeof v, 23);
    CHECK(!st && mode_of(rd) == PIPE_NOWAIT, "NtSetInformationFile: %lx", st);
    if (!st) empty(rd);
    v[1] = 9; st = NtQuery(rd, &io, v, sizeof v, 23);
    CHECK(!st && !v[0] && v[1] == 1, "NtQueryInformationFile: %lx, %lu, %lu", st, v[0], v[1]);
    v[1] = 2; st = NtSet(rd, &io, v, sizeof v, 23);
    CHECK(st == (LONG)0xC000000D && mode_of(rd) == PIPE_NOWAIT, "a mode that does not exist: %lx", st);
    /* the writer has gone */
    put(wr, 3, 3); CloseHandle(wr); take(rd, 3);
    c = done(rd, READ, 0);
    CHECK(!c.ok && c.err == ERROR_BROKEN_PIPE, "ReadFile without a writer: %d, %lu", c.ok, c.err);
    CloseHandle(rd);
    /* writing: whole or not at all */
    CreatePipe(&rd, &wr, NULL, 0); mode(wr, PIPE_NOWAIT);
    put(wr, sizeof big, 0); put(wr, 4000, 4000); put(wr, 97, 0); put(wr, 96, 96); put(wr, 1, 0);
    take(rd, 10); put(wr, 11, 0); put(wr, 10, 10); take(rd, 4096);
    mode(wr, PIPE_WAIT); put(wr, 5000, 5000); take(rd, 5000);
    mode(wr, PIPE_NOWAIT); CloseHandle(rd);
    for (DWORD size = 1; size <= sizeof big; size += sizeof big - 1) {
        c = done(wr, WRITE, size);
        CHECK(!c.ok && c.err == ERROR_NO_DATA, "WriteFile of %lu bytes without a reader: %d, %lu", size, c.ok, c.err);
    }
    CloseHandle(wr);
    /* more than a Linux pipe holds: what fits */
    CreatePipe(&rd, &wr, NULL, 200000); mode(wr, PIPE_NOWAIT);
    c = done(wr, WRITE, 200000);
    CHECK(c.ok == TRUE && c.n, "a pipe of 200000 bytes: %d, %lu, %lu bytes", c.ok, c.err, c.n);
    CloseHandle(rd); CloseHandle(wr);
    /* a child: it gets the modes and the size (bug: 4096) with the handles */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE rd2, wr2; char b[4096];
    CreatePipe(&rd, &wr, &sa, 0); CreatePipe(&rd2, &wr2, &sa, 8192);
    HANDLE out, in; CreatePipe(&out, &in, &sa, 65536);
    mode(rd, PIPE_NOWAIT); mode(wr2, PIPE_NOWAIT);
    DWORD code = run("child_nowait", rd, in, wr2, NULL);
    CloseHandle(in);
    if (code) while (ReadFile(out, b, sizeof b, &n, NULL) && n) printf("  child: %.*s", (int)n, b);
    CHECK(!code, "the child: %lu failures", code);
    CloseHandle(out); CloseHandle(rd); CloseHandle(wr); CloseHandle(rd2); CloseHandle(wr2);
    /* the C runtime: 232 has no errno of its own (EINVAL), nothing written is ENOSPC: what gnulib's nonblocking pipes look for */
    int fd[2];
    CHECK(!_pipe(fd, 4096, _O_BINARY), "_pipe");
    mode((HANDLE)_get_osfhandle(fd[0]), PIPE_NOWAIT); mode((HANDLE)_get_osfhandle(fd[1]), PIPE_NOWAIT);
    for (int i = 0; i < 2; i++) {
        memset(&c, 0, sizeof c); c.fd = fd[i]; c.what = i ? CRT_WRITE : CRT_READ; c.size = 5000;
        c.thread = CreateThread(NULL, 0, call_thread, &c, 0, NULL);
        const BOOL o = over(&c, SOON);
        CHECK(o && c.ret == -1 && c.eno == (i ? ENOSPC : EINVAL), "%s: returned %d, %d, errno %d", i ? "_write" : "_read", o, c.ret, c.eno);
        if (!o) TerminateThread(c.thread, 0);
    }
    if (fifo) {
        rd = CreateFileA(fifo, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(rd != INVALID_HANDLE_VALUE, "%s: %lu", fifo, GetLastError());
        mode(rd, PIPE_NOWAIT);
        empty(rd); put(rd, 4096, 4096); put(rd, 1, 0); take(rd, 4096); empty(rd);
        CloseHandle(rd);
    }
}

/* ---- flush */
static int serial;
static HANDLE server(BOOL messages, char *name)
{
    sprintf(name, "\\\\.\\pipe\\tt_ends_%lu_%d", GetCurrentProcessId(), ++serial);
    HANDLE h = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX, messages ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : 0, 1, 4096, 4096, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateNamedPipe: %lu", GetLastError());
    return h;
}
static HANDLE client(const char *name, DWORD m, BOOL inherit)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, inherit };
    HANDLE h = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "the client: %lu", GetLastError());
    if (m) mode(h, m);
    return h;
}
static BOOL part(HANDLE h, DWORD m, DWORD size, DWORD want)
{
    BYTE b[200]; DWORD n = 0;
    BOOL ok = ReadFile(h, b, size, &n, NULL);
    CHECK((ok || (m && GetLastError() == ERROR_MORE_DATA)) && n == want, "read of %lu bytes: %d, %lu, %lu bytes", size, ok, GetLastError(), n);
    return n == want;
}
static int child_client(const char *name, DWORD m)   /* reads 4 bytes, tells, and the rest when it is told */
{
    HANDLE h = client(name, m, FALSE); char x = 'r'; DWORD n;
    part(h, m, 4, 4);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &x, 1, &n, NULL);
    ReadFile(GetStdHandle(STD_INPUT_HANDLE), &x, 1, &n, NULL);
    freopen("CONOUT$", "w", stdout);
    return part(h, m, 200, 96) && !fails ? 0 : 1;
}
static void test_flush(void)
{
    char name[80], args[160], x; call c, f[5]; DWORD n; BYTE b[200];
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    /* the client reads a part, then the rest: message and byte read mode, in another process and in this one */
    for (int other = 1; other >= 0; other--) for (DWORD m = 0; m <= PIPE_READMODE_MESSAGE; m += PIPE_READMODE_MESSAGE) {
        const char *t = m ? "message read mode" : "byte read mode", *w = other ? "another process" : "this process";
        HANDLE s = server(TRUE, name), cl = NULL, in[2], out[2], p = NULL;
        if (other) {
            CreatePipe(&in[0], &in[1], &sa, 0); CreatePipe(&out[0], &out[1], &sa, 0);
            SetHandleInformation(in[1], HANDLE_FLAG_INHERIT, 0); SetHandleInformation(out[0], HANDLE_FLAG_INHERIT, 0);
            sprintf(args, "child_client %s %lu", name, m);
            run(args, in[0], out[1], GetStdHandle(STD_ERROR_HANDLE), &p);
            CloseHandle(in[0]); CloseHandle(out[1]);
            CHECK(ConnectNamedPipe(s, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe: %lu", GetLastError());
        } else cl = client(name, m, FALSE);
        CHECK(WriteFile(s, big, 100, &n, NULL) && n == 100, "WriteFile: %lu", GetLastError());
        if (other) CHECK(ReadFile(out[0], &x, 1, &n, NULL) && n == 1, "the child has read 4 bytes"); else part(cl, m, 4, 4);
        start(&c, s, FLUSH_DISCONNECT);
        CHECK(!over(&c, 50), "%s, %s: FlushFileBuffers returned (%d, %lu) with 96 bytes unread", w, t, c.ok, c.err);
        if (other) {
            WriteFile(in[1], "g", 1, &n, NULL);
            CHECK(!WaitForSingleObject(p, 20000) && GetExitCodeProcess(p, &n) && !n, "%s, %s: the rest", w, t);
            CloseHandle(p); CloseHandle(in[1]); CloseHandle(out[0]);
        } else CHECK(part(cl, m, 200, 96), "%s, %s: the rest", w, t);
        CHECK(over(&c, SOON) && c.ok && c.n, "%s, %s: then it returns: %d, %lu", w, t, c.ok, c.err);
        if (cl) CloseHandle(cl);
        CloseHandle(s);
    }
    /* the client reads a part and goes: the flush ends, as with a message nobody has begun to read */
    HANDLE s = server(TRUE, name), cl = client(name, PIPE_READMODE_MESSAGE, FALSE);
    WriteFile(s, big, 100, &n, NULL); part(cl, 1, 4, 4);
    start(&c, s, FLUSH);
    CHECK(!over(&c, 0), "a part is unread");
    CloseHandle(cl);
    CHECK(over(&c, SOON) && !c.ok && c.err == ERROR_BROKEN_PIPE, "the client has gone: %d, %lu", c.ok, c.err);
    CloseHandle(s);
    /* the same while a child has the client end too: the rest went with the handle, nobody can read it any more */
    s = server(TRUE, name); cl = client(name, PIPE_READMODE_MESSAGE, TRUE);
    HANDLE hold[2], p; CreatePipe(&hold[0], &hold[1], &sa, 0); SetHandleInformation(hold[1], HANDLE_FLAG_INHERIT, 0);
    run("hold", hold[0], GetStdHandle(STD_OUTPUT_HANDLE), GetStdHandle(STD_ERROR_HANDLE), &p);
    CloseHandle(hold[0]);
    WriteFile(s, big, 100, &n, NULL); part(cl, 1, 4, 4);
    start(&c, s, FLUSH);
    CHECK(!over(&c, 0), "a part is unread");
    CloseHandle(cl);
    CHECK(over(&c, SOON) && c.ok, "the reader's handle is closed, the child has the end: %d, %lu", c.ok, c.err);
    CloseHandle(hold[1]); WaitForSingleObject(p, 20000); CloseHandle(p); CloseHandle(s);

    /* The last read wakes the flush. While nobody reads it sleeps (the looks that are left: 16, 48, 112, 240, 496, 1008 ms after it
     * began), so what ends it between 540 and 940 ms is the read. bytes, messages, the client's end, an empty message, two at once */
    HANDLE e[4], o[4]; ULONGLONG was[5], now; char state;
    for (int i = 0; i < 4; i++) {
        e[i] = server(i & 1, name); o[i] = client(name, i & 1 ? PIPE_READMODE_MESSAGE : 0, FALSE);
        if (i == 2) { HANDLE t = e[i]; e[i] = o[i]; o[i] = t; }
        CHECK(WriteFile(e[i], big, i == 3 ? 0 : 10, &n, NULL), "WriteFile: %lu", GetLastError());
    }
    for (int i = 0; i < 5; i++) start(&f[i], e[i & 3], FLUSH);
    for (int i = 0; i < 5; i++) sleeps(f[i].tid, &was[i], &state);
    Sleep(540);
    for (int i = 0; i < 5; i++) {
        sleeps(f[i].tid, &now, &state);
        CHECK(!over(&f[i], 0) && now - was[i] <= 8, "flush %d woke %d times in 540 ms", i, (int)(now - was[i]));
    }
    ReadFile(o[0], b, 4, &n, NULL);
    CHECK(!over(&f[0], 20) && !over(&f[4], 0), "4 of 10 bytes are read");
    for (int i = 0; i < 4; i++) ReadFile(o[i], b, sizeof b, &n, NULL);
    const DWORD t0 = GetTickCount();
    for (int i = 0; i < 5; i++) CHECK(over(&f[i], 300) && f[i].ok, "flush %d after the last read: %lu", i, f[i].err);
    printf("woken after %lu ms\n", GetTickCount() - t0);
    for (int i = 0; i < 4; i++) { CloseHandle(e[i]); CloseHandle(o[i]); }
}

/* ---- raw */
static int child_raw(const char *read_all, const char *end)
{
    HANDLE e = OpenEventA(EVENT_MODIFY_STATE, FALSE, read_all), q = OpenEventA(SYNCHRONIZE, FALSE, end);
    for (int i = 0; i < 5; i++) if (_getch() != "hello"[i]) return 1;
    SetEvent(e);
    return WaitForSingleObject(q, 20000);
}
static void test_raw(void)
{
    typedef HRESULT (WINAPI *create_t)(COORD, HANDLE, HANDLE, DWORD, void **); typedef void (WINAPI *close_t)(void *);
    create_t create = (create_t)(void *)GetProcAddress(GetModuleHandleA("kernel32"), "CreatePseudoConsole");
    close_t destroy = (close_t)(void *)GetProcAddress(GetModuleHandleA("kernel32"), "ClosePseudoConsole");
    for (int pcon = 0; pcon < 2; pcon++) {
        const char *t = pcon ? "a pseudo console" : "_getch";
        char name[80], self[MAX_PATH], cmd[MAX_PATH + 200], ev[2][60]; DWORD n; call c; HANDLE e[2], or, ow; void *pc = NULL;
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        ULONGLONG room[32]; SIZE_T size = sizeof room; LPPROC_THREAD_ATTRIBUTE_LIST at = (void *)room;
        STARTUPINFOEXA si = { { sizeof si } }; PROCESS_INFORMATION pi = { 0 };
        for (int i = 0; i < 2; i++) { sprintf(ev[i], "tt_ends_%lu_%d_%d", GetCurrentProcessId(), pcon, i); e[i] = CreateEventA(NULL, TRUE, FALSE, ev[i]); }
        HANDLE s = server(FALSE, name), cl = client(name, 0, TRUE);
        CreatePipe(&or, &ow, &sa, 0);
        GetModuleFileNameA(NULL, self, sizeof self); sprintf(cmd, "\"%s\" child_raw %s %s", self, ev[0], ev[1]);
        if (pcon) {
            CHECK(create((COORD){ 80, 25 }, cl, ow, 0, &pc) == S_OK, "CreatePseudoConsole");
            CHECK(InitializeProcThreadAttributeList(at, 1, 0, &size) &&
                  UpdateProcThreadAttribute(at, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, pc, sizeof pc, NULL, NULL), "the attribute: %lu", GetLastError());
            si.lpAttributeList = at;
        } else {
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = cl; si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = ow;
        }
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, !pcon, pcon ? EXTENDED_STARTUPINFO_PRESENT : DETACHED_PROCESS, NULL, NULL, &si.StartupInfo, &pi), "%s: CreateProcess: %lu", t, GetLastError());
        CHECK(WriteFile(s, "hello", 5, &n, NULL) && n == 5, "WriteFile: %lu", GetLastError());
        start(&c, s, FLUSH);
        CHECK(!WaitForSingleObject(e[0], 10000), "%s: the child reads all", t);
        CHECK(over(&c, SOON) && c.ok, "%s: FlushFileBuffers after the last read: %d, %lu", t, c.ok, c.err);
        c = done(s, FLUSH, 0);
        CHECK(c.ok == TRUE, "%s: another one: %d, %lu", t, c.ok, c.err);
        CHECK(WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT, "%s: the child is there", t);
        SetEvent(e[1]);
        CHECK(!WaitForSingleObject(pi.hProcess, 10000) && GetExitCodeProcess(pi.hProcess, &n) && !n, "%s: the child: %lu", t, n);
        if (pc) destroy(pc);
        CloseHandle(s); CloseHandle(cl); CloseHandle(or); CloseHandle(ow);
    }
}

static DWORD WINAPI too_long(void *p)   /* a call of the main thread that never returns */
{
    (void)p; Sleep(15000); printf("FAIL: hangs\nPIPE ENDS FAIL (%d)\n", fails + 1); TerminateProcess(GetCurrentProcess(), 1); return 0;
}
int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : ""; HMODULE nt = GetModuleHandleA("ntdll"); DWORD n; char x;
    NtRead = (nt_read)(void *)GetProcAddress(nt, "NtReadFile");
    NtQuery = (nt_info)(void *)GetProcAddress(nt, "NtQueryInformationFile"); NtSet = (nt_info)(void *)GetProcAddress(nt, "NtSetInformationFile");
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(what, "child_nowait")) return child_nowait();
    if (!strcmp(what, "child_client")) return child_client(argv[2], strtoul(argv[3], NULL, 10));
    if (!strcmp(what, "child_raw")) return child_raw(argv[2], argv[3]);
    if (!strcmp(what, "hold")) { ReadFile(GetStdHandle(STD_INPUT_HANDLE), &x, 1, &n, NULL); return 0; }
    DWORD t0 = GetTickCount();
    CreateThread(NULL, 0, too_long, NULL, 0, NULL);
    if (!strcmp(what, "nowait")) test_nowait(argc > 2 ? argv[2] : NULL);
    else if (!strcmp(what, "flush")) test_flush();
    else if (!strcmp(what, "raw")) test_raw();
    else fails = printf("which test?\n");
    printf("%s: %lu ms\n", what, GetTickCount() - t0);
    printf(fails ? "PIPE ENDS FAIL (%d)\n" : "PIPE ENDS OK\n", fails);
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), fails != 0);   /* (a call that never returned would keep CloseHandle at the end) */
}
