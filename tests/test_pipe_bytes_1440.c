/*
 * Named and anonymous pipes: nothing is lost or mixed, the recorded answers (wave 1440, topic PIPE-C). The helpers are those of
 * test_pipe_whole_1440.c.
 *
 *  full     PBS-1: no descriptor is free (prlimit --nofile) while a write above the quota waits beside the socket: it stays for the next
 *           read (bug: thrown away, and the writer was told that it had been read). A long write to a byte pipe: the same.
 *  bytes    PIB-3: a byte pipe between processes: a long write is in one piece also beside a second writer; one that is cancelled or whose
 *           process is killed leaves nothing, also after a part was read (Windows 11 26100: run 25 HO 4). Both ends in one process, too.
 *  given    what a process has not read of a long write is read by the next one that has the end: a child with the handle, or with the end
 *           as its standard input. A long write with PIPE_NOWAIT: whole or nothing.
 *  two      PIB-2: two processes read the same end of a message pipe at the same moment: no message loses its end.
 *  keys     PIB-4: _getch reads a message pipe: the bytes of the messages, not their lengths. PCR2-1: the same for _getch and the input of a
 *           pseudo console when another process has written much before the end was given, byte and message pipe (bug: the bytes were lost).
 *  counts   PCR2-2: PeekNamedPipe shows every byte that waits, also after _cputs into the pipe, which counts nothing (bug: 0).
 *  state    HM, IO, JB: who may set the mode, FSCTL_PIPE_PEEK, reads of 0 bytes, TransactNamedPipe with a closed end or a bad buffer.
 */
#define main whole_main
#include "test_pipe_whole_1440.c"
#undef main
#include <conio.h>
#include <winternl.h>

/* the bytes of a long write: at each place another one, so that a missing piece shows */
static BYTE at(DWORD i) { return (BYTE)(i * 7 + (i >> 8) * 31 + (i >> 16) * 13); }
static void pattern(DWORD size) { for (DWORD i = 0; i < size; i++) big[i] = at(i); }
static void more_of(HANDLE h, const char *t, DWORD from, DWORD to, DWORD piece)
{
    DWORD n, bad = 0, i = from;
    while (i < to) {
        n = 0;
        if (!ReadFile(h, in, min(piece, to - i), &n, NULL) || !n) break;
        for (DWORD k = 0; k < n; k++) bad += in[k] != at(i + k);
        i += n;
    }
    CHECK(i == to && !bad, "%s: read up to %lu of %lu (error %lu), %lu wrong bytes", t, i, to, GetLastError(), bad);
}

/* ---- full */
static int child_beside(void)
{
    HANDLE h = client("beside", FILE_FLAG_OVERLAPPED, TRUE, FALSE); OVERLAPPED o = { 0 }; DWORD n = 0;
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    memset(big, 'A', 8000);
    CHECK(!WriteFile(h, big, 8000, NULL, &o) && GetLastError() == ERROR_IO_PENDING, "8000 bytes into 4096: %lu", GetLastError());
    tell("written"); await("refused");
    CHECK(WaitForSingleObject(o.hEvent, 0) == WAIT_TIMEOUT, "nobody has read it, and it is done: Internal %lx, %lu bytes", (long)o.Internal, (DWORD)o.InternalHigh);
    tell("asked");
    CHECK(GetOverlappedResultEx(h, &o, &n, 5000, FALSE) && n == 8000, "the write: %lu, %lu bytes", GetLastError(), n);
    CloseHandle(h);
    call a;
    h = client("beside_bytes", 0, FALSE, FALSE);
    pattern(300000);
    start(&a, h, WRITE, big, 300000);
    tell("written");
    CHECK(over(&a, 5000) && a.ok && a.n == 300000, "a long write: %d, %lu, %lu bytes", a.ok, a.err, a.n);
    await("read");
    return fails;
}
static int fill(HANDLE *f, int most)   /* until no descriptor is free */
{
    char self[MAX_PATH]; int k = 0; GetModuleFileNameA(NULL, self, sizeof self);
    while (k < most && (f[k] = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) k++;
    CHECK(k && k < most && GetLastError() == ERROR_TOO_MANY_OPEN_FILES, "no descriptor is free: %d files, %lu (prlimit --nofile is missing?)", k, GetLastError());
    return k;
}
static void test_beside(void)
{
    static HANDLE f[4096]; DWORD n = 99, avail = 0;
    HANDLE s = server("beside", 0, TRUE, 4096, FALSE), b = server("beside_bytes", 0, FALSE, 4096, FALSE), p = run("child_beside", NULL);
    connected(s); await("written");
    HANDLE refused = event("refused"), asked = event("asked");
    int k = fill(f, 4096);
    CHECK(!PeekNamedPipe(s, NULL, 0, NULL, &avail, NULL) && GetLastError() == ERROR_NO_SYSTEM_RESOURCES, "PeekNamedPipe without a descriptor: %lu, %lu there", GetLastError(), avail);
    HANDLE w = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)SetEvent, refused, 0, NULL);   /* (should the read wait, it is told) */
    CHECK(!ReadFile(s, in, 8000, &n, NULL) && GetLastError() == ERROR_NO_SYSTEM_RESOURCES && !n, "ReadFile without a descriptor: %lu, %lu bytes", GetLastError(), n);
    CHECK(!WaitForSingleObject(asked, SOON), "the writer has looked");
    while (k) CloseHandle(f[--k]);
    expect(s, "after the files are closed", 8000, 'A');
    connected(b); CloseHandle(event("written")); await("written");
    CHECK(ReadFile(b, in, 1, &n, NULL) && n == 1 && in[0] == at(0), "the first byte: %lu", GetLastError());
    k = fill(f, 4096);
    more_of(b, "the file of the long write is open already", 1, 200000, 60000);
    while (k) CloseHandle(f[--k]);
    more_of(b, "its rest", 200000, 300000, 60000);
    tell("read"); ended(p, "beside"); CloseHandle(w); CloseHandle(s); CloseHandle(b);
}

/* ---- bytes */
static DWORD unread(HANDLE h) { DWORD n = 0xBAD; return PeekNamedPipe(h, NULL, 0, NULL, &n, NULL) ? n : 0xBAD; }
static int child_bytes(void)
{
    /* two writers: another process with the end of its own cannot be, so another thread and an overlapped handle's twin */
    HANDLE h = client("bytes", 0, FALSE, TRUE); call a, b[4]; DWORD n;
    memset(big, 'A', LONG_MSG);
    start(&a, h, WRITE, big, LONG_MSG);
    CHECK(!over(&a, 0), "1 MB that nobody reads is written: %d, %lu", a.ok, a.n);
    for (int i = 0; i < 4; i++) start(&b[i], h, WRITE, "bbbbb", 5);
    HANDLE p = run("child_bytes_2", h); await("tried");
    tell("written");
    CHECK(over(&a, 5000) && a.ok && a.n == LONG_MSG, "the long one: %d, %lu, %lu bytes", a.ok, a.err, a.n);
    for (int i = 0; i < 4; i++) CHECK(over(&b[i], SOON) && b[i].ok && b[i].n == 5, "short one %d: %d, %lu", i, b[i].ok, b[i].err);
    ended(p, "the second writer"); await("counted");
    /* cancelled, when 0, 100 and 4096 bytes were read */
    for (int i = 0; i < 3; i++) {
        start(&a, h, WRITE, big, LONG_MSG);
        tell("waits"); await("part");
        CHECK(!over(&a, 0) && CancelSynchronousIo(a.thread), "CancelSynchronousIo: %lu", GetLastError());
        CHECK(over(&a, SOON) && !a.ok && a.err == ERROR_OPERATION_ABORTED && !a.n, "the cancelled write: %d, %lu, %lu bytes", a.ok, a.err, a.n);
        start(&a, h, FLUSH, NULL, 0);
        CHECK(over(&a, SOON) && a.ok, "nothing is unread: FlushFileBuffers: %d, %lu", a.ok, a.err);
        tell("cancelled"); await("looked");
        CHECK(WriteFile(h, "hello", 5, &n, NULL) && n == 5, "after it: %lu", GetLastError());
        await("next");
    }
    start(&a, h, WRITE, big, LONG_MSG); TerminateThread(a.thread, 0); over(&a, SOON);
    CHECK(WriteFile(h, "ccc", 3, &n, NULL) && n == 3, "after the end of the thread: %lu", GetLastError());
    tell("ended");
    await("next");
    /* the bytes of long writes and short ones in a row, and a flush that waits for the last */
    pattern(LONG_MSG);
    CHECK(WriteFile(h, big, 1000, &n, NULL), "%lu", GetLastError());
    start(&a, h, WRITE, big + 1000, 500000); tell("row");
    CHECK(over(&a, 5000) && a.ok && a.n == 500000, "%lu", a.err);
    CHECK(WriteFile(h, big + 501000, LONG_MSG - 501000, &n, NULL) && n == LONG_MSG - 501000, "%lu", GetLastError());
    CHECK(FlushFileBuffers(h), "FlushFileBuffers: %lu", GetLastError());
    tell("flushed"); await("read");
    return fails;
}
static int child_bytes_2(void)
{
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE); call b[4];
    for (int i = 0; i < 4; i++) start(&b[i], h, WRITE, "bbbbb", 5);
    tell("tried");
    for (int i = 0; i < 4; i++) CHECK(over(&b[i], 5000) && b[i].ok, "%lu", b[i].err);
    return fails;
}
static int child_bytes_killed(void)
{
    call a; HANDLE h = client("bytes", 0, FALSE, FALSE);
    start(&a, h, WRITE, big, LONG_MSG);
    CHECK(!over(&a, 0), "it waits");
    tell("waits"); Sleep(20000);
    return 1;
}
static void test_bytes(void)
{
    HANDLE s = server("bytes", 0, FALSE, 4096, FALSE), p = run("child_bytes", NULL); DWORD n, got = 0, longs = 0, runs = 0; BYTE was = 0;
    connected(s); await("written");
    while (got < LONG_MSG + 40) {
        if (!ReadFile(s, in, 777, &n, NULL)) break;
        for (DWORD i = 0; i < n; i++) { longs += in[i] == 'A'; runs += in[i] == 'A' && was != 'A'; was = in[i]; }
        got += n;
    }
    CHECK(got == LONG_MSG + 40 && longs == LONG_MSG && runs == 1, "two writers: %lu bytes, %lu of the long write, in %lu pieces", got, longs, runs);
    tell("counted");
    static const DWORD part[] = { 0, 100, 4096 };
    for (int i = 0; i < 3; i++) {
        await("waits");
        CHECK(unread(s) == LONG_MSG, "the waiting write is there: %lu", unread(s));
        if (part[i]) CHECK(ReadFile(s, in, part[i], &n, NULL) && n == part[i], "a part: %lu, %lu bytes", GetLastError(), n);
        tell("part"); await("cancelled");
        CHECK(!unread(s), "%lu read, cancelled: %lu bytes stay", part[i], unread(s));
        tell("looked"); n = 0;
        CHECK(ReadFile(s, in, 50, &n, NULL) && n == 5 && !memcmp(in, "hello", 5), "%lu read, cancelled, the next write: %lu, %lu bytes, %02x", part[i], GetLastError(), n, in[0]);
        tell("next");
    }
    await("ended");
    CHECK(ReadFile(s, in, 50, &n, NULL) && n == 3 && !memcmp(in, "ccc", 3), "after TerminateThread: %lu, %lu bytes, %02x", GetLastError(), n, in[0]);
    tell("next"); await("row");
    n = 0;
    CHECK(PeekNamedPipe(s, in, 3000, &n, NULL, NULL) && n == 3000 && in[999] == at(999) && in[1000] == at(1000) && in[2999] == at(2999), "PeekNamedPipe over the edge: %lu, %lu bytes", GetLastError(), n);
    CHECK(ReadFile(s, in, 3000, &n, NULL) && n == 3000 && in[999] == at(999) && in[1000] == at(1000) && in[2999] == at(2999), "ReadFile over the edge: %lu, %lu bytes", GetLastError(), n);
    more_of(s, "in a row", 3000, LONG_MSG - 1, 60000);
    HANDLE f = event("flushed");
    CHECK(WaitForSingleObject(f, 20) == WAIT_TIMEOUT, "FlushFileBuffers with one byte unread");
    more_of(s, "the last one", LONG_MSG - 1, LONG_MSG, 10);
    CHECK(!WaitForSingleObject(f, SOON), "FlushFileBuffers after the last byte");
    tell("read"); ended(p, "bytes");
    for (int i = 0; i < 2; i++) {
        DisconnectNamedPipe(s); p = run("child_bytes_killed", NULL); connected(s); await("waits");
        if (i) CHECK(ReadFile(s, in, 100, &n, NULL) && n == 100, "a part: %lu", GetLastError());
        TerminateProcess(p, 0); WaitForSingleObject(p, 10000); CloseHandle(p);
        n = 99; SetLastError(0);
        CHECK(!ReadFile(s, in, 50, &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE && !n, "the writer was killed (%d read): %lu, %lu bytes", 100 * i, GetLastError(), n);
    }
    CloseHandle(s);
    /* both ends here */
    s = server("bytes_here", 0, FALSE, 4096, FALSE); HANDLE h = client("bytes_here", 0, FALSE, FALSE); call a;
    connected(s);
    for (int i = 0; i < 3; i++) {
        start(&a, h, WRITE, big, LONG_MSG);
        if (part[i]) CHECK(ReadFile(s, in, part[i], &n, NULL) && n == part[i], "one process, a part: %lu, %lu bytes", GetLastError(), n);
        CHECK(!over(&a, 0) && CancelSynchronousIo(a.thread) && over(&a, SOON) && !a.ok && a.err == ERROR_OPERATION_ABORTED && !a.n, "one process, cancelled: %d, %lu, %lu bytes", a.ok, a.err, a.n);
        CHECK(!unread(s), "one process, %lu read, cancelled: %lu bytes stay", part[i], unread(s));
        CHECK(WriteFile(h, "hello", 5, &n, NULL) && ReadFile(s, in, 50, &n, NULL) && n == 5 && !memcmp(in, "hello", 5), "one process, %lu read, the next write: %lu bytes", part[i], n);
    }
    pattern(LONG_MSG);
    start(&a, h, WRITE, big, LONG_MSG); more_of(s, "one process", 0, LONG_MSG, 60000);
    CHECK(over(&a, SOON) && a.ok && a.n == LONG_MSG, "one process: %d, %lu", a.ok, a.err);
    CloseHandle(h); CloseHandle(s);
}

/* ---- given */
static int child_part(const char *how, HANDLE h)
{
    if (!h) h = GetStdHandle(STD_INPUT_HANDLE);
    more_of(h, how, 1000, 150000, 5000);
    return fails;
}
static int child_writes(void)
{
    pattern(300000);
    for (int i = 0; i < 2; i++) {
        call a; HANDLE h = client("given", 0, FALSE, FALSE);
        start(&a, h, WRITE, big, 300000); tell("written");
        CHECK(over(&a, 5000) && a.ok && a.n == 300000, "round %d: %d, %lu, %lu bytes", i, a.ok, a.err, a.n);
        await("read"); CloseHandle(h);
    }
    /* PIPE_NOWAIT: exactly full is written whole, one byte more not at all (run 25, HW 5) */
    HANDLE h = client("room", 0, FALSE, FALSE); DWORD m = PIPE_NOWAIT, n;
    CHECK(SetNamedPipeHandleState(h, &m, NULL, NULL), "PIPE_NOWAIT: %lu", GetLastError());
    CHECK(WriteFile(h, big, 65537, &n, NULL) && !n, "one byte more than the room: %lu, %lu bytes", GetLastError(), n);
    CHECK(WriteFile(h, big, 65536, &n, NULL) && n == 65536, "exactly the room: %lu, %lu bytes", GetLastError(), n);
    CHECK(WriteFile(h, big, 1, &n, NULL) && !n, "it is full: %lu, %lu bytes", GetLastError(), n);
    tell("written"); await("read"); CloseHandle(h);
    return fails;
}
static void test_part(void)
{
    HANDLE s = server("given", 0, FALSE, 4096, TRUE), p = run("child_writes", NULL); char args[80];
    for (int i = 0; i < 2; i++) {
        connected(s); await("written");
        more_of(s, "this process", 0, 1000, 1000);
        sprintf(args, "child_part %llu", i ? 0ull : (unsigned long long)(ULONG_PTR)s);
        ended(run(args, i ? s : NULL), i ? "the next reader, standard input" : "the next reader, the handle");
        more_of(s, "this process again", 150000, 300000, 60000);
        tell("read"); DisconnectNamedPipe(s);
    }
    CloseHandle(s);
    s = server("room", 0, FALSE, 65536, FALSE); connected(s); await("written");
    CHECK(unread(s) == 65536, "the room is full: %lu", unread(s));
    more_of(s, "PIPE_NOWAIT", 0, 65536, 60000);
    tell("read"); ended(p, "given"); CloseHandle(s);
}

/* ---- two */
enum { PAIRS = 6000 };
static DWORD take_all(HANDLE h, int *bad)
{
    DWORD sum = 0, n;
    for (;;) {
        BYTE b[4000]; BOOL ok = ReadFile(h, b, sizeof b, &n, NULL);
        if (!ok && GetLastError() != ERROR_MORE_DATA) return sum;
        if (n == 1 && b[0] == 'q') return sum;
        *bad += n != 10 && n != 3000;
        sum += n;
    }
}
static int child_takes(void)
{
    int bad = 0; DWORD sum = take_all(GetStdHandle(STD_INPUT_HANDLE), &bad); char t[20];
    sprintf(t, "sum%lu", parent); HANDLE m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, t); DWORD *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    if (v) { v[0] = sum; v[1] = (DWORD)bad; }
    return !v;
}
static void test_two(void)
{
    char t[20]; sprintf(t, "sum%lu", parent);
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, t); volatile DWORD *v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    HANDLE s = server("two", 0, TRUE, 65536, FALSE), h = client("two", 0, TRUE, TRUE), p[2]; DWORD n, sum = 0; int bad = 0;
    connected(s);
    for (int i = 0; i < 2; i++) p[i] = run("child_takes", h);   /* (the first stores its sum before the second gets its end) */
    for (int i = 0; i < PAIRS; i++) { WriteFile(s, big, 10, &n, NULL); WriteFile(s, big, 3000, &n, NULL); }
    WriteFile(s, "q", 1, &n, NULL); WaitForMultipleObjects(2, p, FALSE, 10000); sum = v[0]; bad = (int)v[1]; v[0] = v[1] = 0;
    WriteFile(s, "q", 1, &n, NULL); WaitForMultipleObjects(2, p, TRUE, 10000); sum += v[0]; bad += (int)v[1];
    CHECK(sum == PAIRS * 3010u && !bad, "two readers have %lu of %u bytes, %d messages cut", sum, PAIRS * 3010u, bad);
    ended(p[0], "two"); ended(p[1], "two"); CloseHandle(h); CloseHandle(s);
}

/* ---- keys */
static int child_keys(void) { for (int i = 0; i < 10; i++) if (_getch() != "helloworld"[i]) return 10 + i; for (int i = 0; i < 70000; i++) if (_getch() != 'k') return 30; return 0; }
static void test_keys(void)
{
    HANDLE s = server("keys", 0, TRUE, 4096, FALSE), h = client("keys", 0, TRUE, TRUE); DWORD n; call a; char self[MAX_PATH], cmd[MAX_PATH + 50];
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    connected(s); memset(big, 'k', 70000);
    CHECK(WriteFile(s, "hello", 5, &n, NULL) && WriteFile(s, "world", 5, &n, NULL), "WriteFile: %lu", GetLastError());
    start(&a, s, WRITE, big, 70000);
    GetModuleFileNameA(NULL, self, sizeof self); sprintf(cmd, "\"%s\" child_keys %lu", self, parent);
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = h; si.hStdOutput = si.hStdError = GetStdHandle(STD_OUTPUT_HANDLE);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, DETACHED_PROCESS, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
    CloseHandle(pi.hThread); ended(pi.hProcess, "_getch (10 to 19: which key was wrong, 30: of the long message)");
    CHECK(over(&a, SOON) && a.ok, "the long message: %lu", a.err);
    CloseHandle(h); CloseHandle(s);
}

/* the pipe is full of another process' bytes when a child gets the end */
enum { TYPED = 60000 };
static int child_types(const char *messages)
{
    HANDLE h = client("typed", 0, messages[0] == '1', FALSE); DWORD n;
    memset(big, 'k', TYPED); memcpy(big, "helloworld", 10);
    CHECK(WriteFile(h, big, 5, &n, NULL) && WriteFile(h, big + 5, TYPED - 5, &n, NULL) && n == TYPED - 5, "WriteFile: %lu", GetLastError());
    tell("typed"); await("keyed");
    return fails;
}
static int child_typed(void)
{
    int i = 0;
    while (i < TYPED && _getch() == (i < 10 ? "helloworld"[i] : 'k')) i++;
    HANDLE m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, "tt_typed"); int *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    if (v) *v = i;
    return i != TYPED;
}
static void test_typed(void)
{
    typedef HRESULT (WINAPI *create_t)(COORD, HANDLE, HANDLE, DWORD, void **); typedef void (WINAPI *close_t)(void *);
    create_t create = (create_t)(void *)GetProcAddress(GetModuleHandleA("kernel32"), "CreatePseudoConsole");
    close_t destroy = (close_t)(void *)GetProcAddress(GetModuleHandleA("kernel32"), "ClosePseudoConsole");
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "tt_typed"); int *v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    for (int k = 0; k < 4; k++) {
        const BOOL messages = k & 1, pcon = k >> 1; char self[MAX_PATH], cmd[MAX_PATH + 50], args[40], t[60]; HANDLE or, ow, w, s; void *pc = NULL;
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; ULONGLONG room[32]; SIZE_T size = sizeof room; LPPROC_THREAD_ATTRIBUTE_LIST list = (void *)room;
        STARTUPINFOEXA si = { { sizeof si } }; PROCESS_INFORMATION pi = { 0 };
        sprintf(t, "%s, a %s pipe", pcon ? "a pseudo console" : "_getch", messages ? "message" : "byte"); *v = -1;
        s = server("typed", 0, messages, 65536, TRUE); sprintf(args, "child_types %d", messages); w = run(args, NULL);
        connected(s); await("typed"); CreatePipe(&or, &ow, &sa, 0);
        GetModuleFileNameA(NULL, self, sizeof self); sprintf(cmd, "\"%s\" child_typed %lu", self, parent);
        if (pcon) {
            CHECK(create((COORD){ 80, 25 }, s, ow, 0, &pc) == S_OK && InitializeProcThreadAttributeList(list, 1, 0, &size) &&
                  UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, pc, sizeof pc, NULL, NULL), "%s: %lu", t, GetLastError());
            si.lpAttributeList = list;
        } else { si.StartupInfo.dwFlags = STARTF_USESTDHANDLES; si.StartupInfo.hStdInput = s; si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = ow; }
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, !pcon, pcon ? EXTENDED_STARTUPINFO_PRESENT : DETACHED_PROCESS, NULL, NULL, &si.StartupInfo, &pi), "%s: CreateProcess: %lu", t, GetLastError());
        CloseHandle(pi.hThread); if (WaitForSingleObject(pi.hProcess, 5000)) TerminateProcess(pi.hProcess, 97);
        CHECK(*v == TYPED, "%s: %d of %d keys", t, *v, TYPED);
        tell("keyed"); ended(w, t); if (pc) destroy(pc);
        CloseHandle(pi.hProcess); CloseHandle(s); CloseHandle(or); CloseHandle(ow);
    }
}

/* ---- counts */
static int child_prints(void)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD n; BOOL ok = !_cputs("helloworld");
    memset(big, 'x', TYPED);
    ok &= WriteFile(h, big, TYPED, &n, NULL) && n == TYPED;
    HANDLE e = event("drained"); WaitForSingleObject(e, 10000);
    return !(ok && WriteFile(h, "last", 4, &n, NULL) && n == 4);
}
static void test_counts(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 50]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 }; DWORD got = 0, n;
    HANDLE s = server("counts", 0, FALSE, 65536, FALSE), h = client("counts", 0, FALSE, TRUE);
    connected(s); GetModuleFileNameA(NULL, self, sizeof self); sprintf(cmd, "\"%s\" child_prints %lu", self, parent);
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = h;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, DETACHED_PROCESS, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
    CloseHandle(h); CloseHandle(pi.hThread);
    for (DWORD t0 = GetTickCount(); got < TYPED + 14 && GetTickCount() - t0 < 3000;) {
        if (!(n = unread(s))) { Sleep(1); continue; }
        if (!ReadFile(s, in, min(n, 50000), &n, NULL)) break;
        got += n;
        if (got == TYPED + 10) tell("drained");
    }
    CHECK(got == TYPED + 14, "a reader that asks PeekNamedPipe got %lu of %d bytes, %lu wait", got, TYPED + 14, unread(s));
    ended(pi.hProcess, "counts"); CloseHandle(s);
}

/* ---- state */
#define FSCTL_PEEK 0x11400C
typedef NTSTATUS (NTAPI *fsctl_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *set_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
static fsctl_t fsctl; static set_t set_info;
static void looks(const char *t, HANDLE h, ULONG room, ULONG status, ULONG avail, ULONG messages, ULONG length, ULONG info)
{
    ULONG b[40]; IO_STATUS_BLOCK io = { 0 }; memset(b, 0xCC, sizeof b);
    ULONG st = (ULONG)fsctl(h, NULL, NULL, NULL, &io, FSCTL_PEEK, NULL, 0, b, 16 + room);
    CHECK(st == status && b[0] == 3 && b[1] == avail && b[2] == messages && b[3] == length && io.Information == info,
          "%s, room %lu: %lx state=%lu available=%lu messages=%lu length=%lu info=%lu", t, room, st, b[0], b[1], b[2], b[3], (ULONG)io.Information);
}
static DWORD WINAPI zero_read(void *p) { call *c = p; c->n = 99; SetLastError(0); c->ok = ReadFile(c->h, in, 0, &c->n, NULL); c->err = GetLastError(); return 0; }
static void test_state(void)
{
    static const struct { DWORD access; BOOL may; } who[] = {
        { GENERIC_READ, FALSE }, { GENERIC_READ | FILE_WRITE_ATTRIBUTES, TRUE }, { GENERIC_WRITE, TRUE }, { GENERIC_READ | GENERIC_WRITE, TRUE },
        { FILE_READ_DATA | SYNCHRONIZE, FALSE }, { FILE_WRITE_DATA | SYNCHRONIZE, FALSE }, { FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, TRUE } };
    DWORD n, avail, left; char name[100]; call a; IO_STATUS_BLOCK io;
    fsctl = (fsctl_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtFsControlFile"); set_info = (set_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtSetInformationFile");
    /* run 25, HM 4 (sweep387 mode) */
    for (int messages = 0; messages < 2; messages++) for (int i = 0; i < 7; i++) {
        HANDLE s = server("mode", 0, messages, 4096, FALSE), h; sprintf(name, "\\\\.\\pipe\\tt_whole_%lu_mode", parent);
        h = CreateFileA(name, who[i].access, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "client %d: %lu", i, GetLastError());
        for (DWORD m = 0; m < 3; m++) {   /* byte, PIPE_NOWAIT, message */
            const DWORD want = !who[i].may ? ERROR_ACCESS_DENIED : m == 2 && !messages ? ERROR_INVALID_PARAMETER : 0;
            SetLastError(0);
            BOOL ok = SetNamedPipeHandleState(h, &m, NULL, NULL);
            CHECK(ok == !want && GetLastError() == want, "access %lx, messages %d, mode %lu: %d, %lu", who[i].access, messages, m, ok, GetLastError());
        }
        ULONG v[2] = { 0, 0 };
        NTSTATUS st = set_info(h, &io, v, sizeof v, 23);
        CHECK((ULONG)st == (who[i].may ? 0u : 0xC0000022u), "access %lx, messages %d: NtSetInformationFile %lx", who[i].access, messages, (ULONG)st);
        CloseHandle(h); CloseHandle(s);
    }
    /* run 25, HM 5 (sweep387 peek) */
    for (int k = 0; k < 3; k++) {
        static const char *kind[] = { "an anonymous pipe", "a byte pipe", "a message pipe" }; const char *t = kind[k];
        HANDLE r, w; const BOOL m = k == 2;
        if (k) { r = server("peek", 0, m, 4096, FALSE); w = client("peek", 0, FALSE, FALSE); connected(r); } else CreatePipe(&r, &w, NULL, 0);
        looks(t, r, 100, 0, 0, 0, 0, 16);
        for (int i = 0; i < 3; i++) CHECK(WriteFile(w, "12345", 5, &n, NULL), "WriteFile: %lu", GetLastError());
        looks(t, r, 100, 0, 15, m ? 3 : 0, m ? 5 : 0, m ? 21 : 31);
        looks(t, r, 0, 0x80000005, 15, m ? 3 : 0, m ? 5 : 0, 16);
        looks(t, r, 3, m ? 0x80000005 : 0, 15, m ? 3 : 0, m ? 5 : 0, 19);
        n = avail = left = 99;
        CHECK(PeekNamedPipe(r, in, 3, &n, &avail, &left) && n == 3 && avail == 15 && left == (m ? 2u : 4294967293u), "%s: PeekNamedPipe: %lu, %lu, %lu", t, n, avail, left);
        BOOL ok = ReadFile(r, in, 2, &n, NULL);
        CHECK(ok == !m && n == 2, "%s: ReadFile of 2: %d, %lu", t, ok, n);
        looks(t, r, 100, 0, 13, m ? 3 : 0, m ? 3 : 0, m ? 19 : 29);
        if (m) {
            CHECK(ReadFile(r, in, 50, &n, NULL) && n == 3, "the rest: %lu", n);
            looks(t, r, 100, 0, 10, 2, 5, 21);
            CHECK(ReadFile(r, in, 50, &n, NULL) && ReadFile(r, in, 50, &n, NULL) && WriteFile(w, "", 0, &n, NULL), "an empty one: %lu", GetLastError());
            looks("an empty message", r, 100, 0, 0, 1, 0, 16);
            CHECK(ReadFile(r, in, 50, &n, NULL) && !n, "the empty one: %lu", n);
        } else CHECK(ReadFile(r, in, 50, &n, NULL) && n == 13, "%s: the rest: %lu", t, n);
        /* a read of 0 bytes waits, and takes nothing (HM 2, HW 2) */
        memset(&a, 0, sizeof a);
        a.h = r; a.thread = CreateThread(NULL, 0, zero_read, &a, 0, &a.tid); settle(a.thread, a.tid);
        CHECK(!over(&a, 0), "%s: ReadFile of 0 bytes does not wait: %d, %lu", t, a.ok, a.err);
        CHECK(WriteFile(w, "123", 3, &n, NULL) && over(&a, SOON) && !a.n && (m ? a.err == ERROR_MORE_DATA : a.ok), "%s: ReadFile of 0 bytes: %d, %lu, %lu bytes", t, a.ok, a.err, a.n);
        n = 0;
        CHECK(ReadFile(r, in, 50, &n, NULL) && n == 3, "%s: it took nothing: %lu", t, n);
        CloseHandle(w); CloseHandle(r);
    }
    /* run 26 IO, run 27 JB: TransactNamedPipe */
    for (int i = 0; i < 4; i++) {
        static const char *what[] = { "the other end closed", "closed, data left", "a bad buffer", "a bad buffer, data waiting" };
        static const DWORD want[] = { ERROR_BAD_PIPE, ERROR_BAD_PIPE, ERROR_NOACCESS, ERROR_NOACCESS };
        for (int ov = 0; ov < 2; ov++) {
            HANDLE s = server("ask", 0, TRUE, 4096, FALSE), h = client("ask", ov ? FILE_FLAG_OVERLAPPED : 0, TRUE, FALSE); OVERLAPPED o = { 0 };
            o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL); connected(s);
            if (i & 1) CHECK(WriteFile(s, "data", 4, &n, NULL), "WriteFile: %lu", GetLastError());
            if (i < 2) CloseHandle(s);
            n = 99; SetLastError(0);
            BOOL ok = TransactNamedPipe(h, "ask", 3, i < 2 ? (void *)in : (void *)(ULONG_PTR)0x10, 10, &n, ov ? &o : NULL);
            DWORD e = GetLastError(), k = 99;
            if (ov) { CHECK(!ok && e == ERROR_IO_PENDING, "%s, overlapped: %d, %lu", what[i], ok, e); ok = GetOverlappedResultEx(h, &o, &k, SOON, FALSE); e = GetLastError(); }
            CHECK(!ok && e == want[i] && n == 99, "%s%s: %d, %lu, count %lu", what[i], ov ? ", overlapped" : "", ok, e, n);
            CloseHandle(h); if (i >= 2) CloseHandle(s);
            CloseHandle(o.hEvent);
        }
    }
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : ""; const BOOL child = !strncmp(what, "child_", 6);
    parent = child ? strtoul(argv[argc - 1], NULL, 10) : GetCurrentProcessId();
    big = calloc(1, LONG_MSG + 64); in = calloc(1, 4 * LONG_MSG);
    setvbuf(stdout, NULL, _IONBF, 0);
    CreateThread(NULL, 0, too_long, NULL, 0, NULL);
    DWORD t0 = GetTickCount();
    if (!strcmp(what, "full")) test_beside();
    else if (!strcmp(what, "bytes")) test_bytes();
    else if (!strcmp(what, "given")) test_part();
    else if (!strcmp(what, "two")) test_two();
    else if (!strcmp(what, "keys")) { test_keys(); test_typed(); }
    else if (!strcmp(what, "counts")) test_counts();
    else if (!strcmp(what, "state")) test_state();
    else if (!strcmp(what, "child_beside")) child_beside();
    else if (!strcmp(what, "child_bytes")) child_bytes();
    else if (!strcmp(what, "child_bytes_2")) child_bytes_2();
    else if (!strcmp(what, "child_bytes_killed")) child_bytes_killed();
    else if (!strcmp(what, "child_writes")) child_writes();
    else if (!strcmp(what, "child_part")) child_part(atoll(argv[2]) ? "the handle" : "standard input", (HANDLE)(ULONG_PTR)_strtoui64(argv[2], NULL, 10));
    else if (!strcmp(what, "child_takes")) TerminateProcess(GetCurrentProcess(), (UINT)child_takes());
    else if (!strcmp(what, "child_types")) child_types(argv[2]);
    else if (!strcmp(what, "child_typed")) TerminateProcess(GetCurrentProcess(), (UINT)child_typed());
    else if (!strcmp(what, "child_prints")) TerminateProcess(GetCurrentProcess(), (UINT)child_prints());
    else if (!strcmp(what, "child_keys")) TerminateProcess(GetCurrentProcess(), (UINT)child_keys());
    else fails = printf("which test?\n");
    if (!child) printf("%s: %lu ms\n", what, GetTickCount() - t0);
    if (!child) printf(fails ? "PIPE BYTES FAIL (%d)\n" : "PIPE BYTES OK\n", fails);
    TerminateProcess(GetCurrentProcess(), fails != 0);
}
