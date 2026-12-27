/* Named pipes: overlapped server with a completion port, message boundaries, pending and cancelled
 * reads, broken pipes, byte pipes, a client in another process; partial message reads, read modes,
 * peeks, instances (also across processes), WaitNamedPipe, the listening/disconnected states,
 * TransactNamedPipe/CallNamedPipe, FlushFileBuffers. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

#ifndef STATUS_CANCELLED
#define STATUS_CANCELLED ((DWORD)0xC0000120L)
#endif
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#define PIPE_A L"\\\\.\\pipe\\titania_test_msg"
#define PIPE_B L"\\\\.\\pipe\\Titania_Test_Bytes"

static HANDLE go;   /* the client thread writes its second message when this is set */
static DWORD WINAPI client(void *arg)
{
    (void)arg;
    if (!WaitNamedPipeW(PIPE_A, 5000)) return 1;
    HANDLE c = CreateFileW(PIPE_A, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (c == INVALID_HANDLE_VALUE) return 2;
    DWORD mode = PIPE_READMODE_MESSAGE, n;
    SetNamedPipeHandleState(c, &mode, NULL, NULL);
    WriteFile(c, "hello", 5, &n, NULL);
    WriteFile(c, "world", 5, &n, NULL);
    WaitForSingleObject(go, 5000);
    WriteFile(c, "late", 4, &n, NULL);
    WaitForSingleObject(go, 5000);   /* reset by the server, set again when it wants the client gone */
    Sleep(100);
    CloseHandle(c);
    return 0;
}
static DWORD WINAPI byte_client(void *arg)
{
    (void)arg;
    Sleep(50);
    HANDLE c = CreateFileW(L"\\\\.\\PIPE\\titania_test_bytes", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);   /* names ignore case */
    if (c == INVALID_HANDLE_VALUE) return 1;
    DWORD n;
    WriteFile(c, "ab", 2, &n, NULL); WriteFile(c, "cd", 2, &n, NULL);
    CloseHandle(c);
    return 0;
}

/* many pending reads at once (they wait on io_uring polls, not on a thread each), each completed with
 * its own data; cancel and broken pipe on pending reads; ReadFileEx on pipes */
static volatile LONG ex_calls; static DWORD ex_err, ex_bytes;
static void WINAPI ex_done(DWORD e, DWORD b, OVERLAPPED *o) { (void)o; ex_err = e; ex_bytes = b; InterlockedIncrement(&ex_calls); }
static void test_many_pending(void)
{
    enum { NP = 64 };
    HANDLE srv[NP], cli[NP], ev[NP]; OVERLAPPED ov[NP]; char buf[NP][16];
    int ok = 1;
    for (int i = 0; i < NP; i++) {
        WCHAR name[64]; wsprintfW(name, L"\\\\.\\pipe\\titania_many_%d_%lu", i, GetCurrentProcessId());
        srv[i] = CreateNamedPipeW(name, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
        cli[i] = CreateFileW(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (srv[i] == INVALID_HANDLE_VALUE || cli[i] == INVALID_HANDLE_VALUE) ok = 0;
        OVERLAPPED co = { 0 }; co.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ConnectNamedPipe(srv[i], &co) && GetLastError() != ERROR_PIPE_CONNECTED) ok = 0;   /* the client is already there */
        CloseHandle(co.hEvent);
        ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        memset(&ov[i], 0, sizeof ov[i]); ov[i].hEvent = ev[i];
        if (ReadFile(srv[i], buf[i], 16, NULL, &ov[i]) || GetLastError() != ERROR_IO_PENDING) ok = 0;
    }
    CHECK(ok);
    /* each completes when its client writes, with its own data */
    int data_ok = 1;
    for (int i = 0; i < NP; i++) { char m[16]; int l = wsprintfA(m, "msg%d", i); DWORD w; WriteFile(cli[i], m, (DWORD)l, &w, NULL); }
    for (int i = 0; i < NP; i++) {
        DWORD got = 0; char m[16]; int l = wsprintfA(m, "msg%d", i);
        if (WaitForSingleObject(ev[i], 5000) != WAIT_OBJECT_0 || !GetOverlappedResult(srv[i], &ov[i], &got, FALSE) || got != (DWORD)l || memcmp(buf[i], m, l)) data_ok = 0;
    }
    CHECK(data_ok);
    /* a pending read cancelled: ERROR_OPERATION_ABORTED */
    ResetEvent(ev[0]);
    CHECK(!ReadFile(srv[0], buf[0], 16, NULL, &ov[0]) && GetLastError() == ERROR_IO_PENDING);
    CHECK(CancelIoEx(srv[0], &ov[0]));
    DWORD got = 0;
    CHECK(!GetOverlappedResult(srv[0], &ov[0], &got, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
    /* the writer goes away: a pending read ends with ERROR_BROKEN_PIPE */
    ResetEvent(ev[1]);
    CHECK(!ReadFile(srv[1], buf[1], 16, NULL, &ov[1]) && GetLastError() == ERROR_IO_PENDING);
    CloseHandle(cli[1]); cli[1] = NULL;
    CHECK(!GetOverlappedResult(srv[1], &ov[1], &got, TRUE) && GetLastError() == ERROR_BROKEN_PIPE);
    /* ReadFileEx on a pipe: the routine runs as an APC once data arrives, never before (bug: it was
     * called at once with ERROR_IO_PENDING) */
    OVERLAPPED xo = { 0 }; ex_calls = 0;
    CHECK(ReadFileEx(srv[2], buf[2], 16, &xo, ex_done));
    CHECK(SleepEx(50, TRUE) == 0 && ex_calls == 0);   /* nothing to read yet */
    DWORD w; CHECK(WriteFile(cli[2], "late", 4, &w, NULL));
    while (ex_calls == 0 && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION) {}
    CHECK(ex_calls == 1 && ex_err == 0 && ex_bytes == 4 && !memcmp(buf[2], "late", 4));
    /* data already there: still an APC, not a call before ReadFileEx returns */
    CHECK(WriteFile(cli[3], "now", 3, &w, NULL));
    memset(&xo, 0, sizeof xo); ex_calls = 0;
    CHECK(ReadFileEx(srv[3], buf[3], 16, &xo, ex_done));
    CHECK(ex_calls == 0);
    CHECK(SleepEx(1000, TRUE) == WAIT_IO_COMPLETION && ex_calls == 1 && ex_bytes == 3);
    for (int i = 0; i < NP; i++) { CloseHandle(srv[i]); if (cli[i]) CloseHandle(cli[i]); CloseHandle(ev[i]); }
}

/* a connected overlapped byte pipe: server end on *srv, synchronous client on *cli */
static void make_pair(const char *tag, HANDLE *srv, HANDLE *cli)
{
    WCHAR name[96]; wsprintfW(name, L"\\\\.\\pipe\\titania_%hs_%lu", tag, GetCurrentProcessId());
    *srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    *cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(*srv != INVALID_HANDLE_VALUE && *cli != INVALID_HANDLE_VALUE);
    OVERLAPPED co = { 0 };
    CHECK(!ConnectNamedPipe(*srv, &co) && GetLastError() == ERROR_PIPE_CONNECTED);
}

/* an overlapped ReadFile/WriteFile that fails at once queues no completion packet (bug: the failure
 * was also posted to the port, so an IOCP server that cleans up after the failed call got the same
 * OVERLAPPED again from the port); a write to a pipe whose other end is gone fails with
 * ERROR_NO_DATA (bug: ERROR_BROKEN_PIPE) */
static void test_immediate_failure(void)
{
    HANDLE srv, cli;
    make_pair("immfail", &srv, &cli);
    HANDLE port = CreateIoCompletionPort(srv, NULL, 7, 0);
    CHECK(port != NULL);
    CloseHandle(cli);
    OVERLAPPED o = { 0 }; char buf[8]; DWORD n = 1234, bytes; ULONG_PTR key; OVERLAPPED *got = &o;
    o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(!ReadFile(srv, buf, sizeof buf, &n, &o) && GetLastError() == ERROR_BROKEN_PIPE);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 0) && GetLastError() == WAIT_TIMEOUT && got == NULL);
    CHECK(WaitForSingleObject(o.hEvent, 0) == WAIT_TIMEOUT);
    memset(&o.Internal, 0, sizeof o - sizeof o.hEvent);
    SetLastError(0);
    CHECK(!WriteFile(srv, "x", 1, &n, &o) && GetLastError() == ERROR_NO_DATA);
    got = &o;
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 0) && GetLastError() == WAIT_TIMEOUT && got == NULL);
    CloseHandle(o.hEvent); CloseHandle(srv); CloseHandle(port);
}

/* ReadFile/WriteFile/ConnectNamedPipe reset the OVERLAPPED's event when they start (bug: an event
 * still signalled from an earlier operation made a wait on the pending one return at once) */
static void test_event_reset(void)
{
    HANDLE srv, cli;
    make_pair("evreset", &srv, &cli);
    OVERLAPPED o = { 0 }; char buf[8] = { 0 }; DWORD n;
    o.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL);   /* manual-reset, signalled */
    CHECK(!ReadFile(srv, buf, sizeof buf, &n, &o) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(o.hEvent, 0) == WAIT_TIMEOUT);
    CHECK(WriteFile(cli, "z", 1, &n, NULL) && n == 1);
    CHECK(WaitForSingleObject(o.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(srv, &o, &n, FALSE) && n == 1 && buf[0] == 'z');
    /* failing case: a pending read that is cancelled still signals the (reset) event */
    SetEvent(o.hEvent);
    CHECK(!ReadFile(srv, buf, sizeof buf, &n, &o) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(o.hEvent, 0) == WAIT_TIMEOUT);
    CHECK(CancelIoEx(srv, &o));
    CHECK(WaitForSingleObject(o.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult(srv, &o, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
    CloseHandle(o.hEvent); CloseHandle(cli); CloseHandle(srv);
}

/* PeekNamedPipe on an anonymous pipe copies the data without consuming it (bug: it reported the
 * bytes available but copied none) */
static void test_peek_anonymous(void)
{
    HANDLE r, w; char buf[16] = { 0 }; DWORD got = 99, avail = 0, left = 99, n;
    CHECK(CreatePipe(&r, &w, NULL, 0));
    CHECK(WriteFile(w, "peekaboo", 8, &n, NULL) && n == 8);
    /* left is 0 minus what was copied, as of a byte pipe (26100, run 25, sweep387 q1440.peek.anonymous.three_writes: 3 of 15: 4294967293; it was expected 0) */
    CHECK(PeekNamedPipe(r, buf, 4, &got, &avail, &left) && got == 4 && avail == 8 && left == (DWORD)-4 && !memcmp(buf, "peek", 4));
    memset(buf, 0, sizeof buf);
    CHECK(PeekNamedPipe(r, buf, sizeof buf, &got, &avail, NULL) && got == 8 && avail == 8 && !memcmp(buf, "peekaboo", 8));
    SetLastError(0);
    CHECK(!PeekNamedPipe(r, (void *)1, 4, &got, &avail, NULL) && GetLastError() == ERROR_NOACCESS);   /* a bad buffer */
    SetLastError(0);
    CHECK(!PeekNamedPipe(r, buf, 4, &got, (DWORD *)1, NULL) && GetLastError() == ERROR_NOACCESS);
    memset(buf, 0, sizeof buf);
    CHECK(ReadFile(r, buf, sizeof buf, &n, NULL) && n == 8 && !memcmp(buf, "peekaboo", 8));   /* still all there */
    /* failing cases: a bad handle; the writer gone and the pipe drained */
    SetLastError(0);
    CHECK(!PeekNamedPipe((HANDLE)(ULONG_PTR)0xdead0, buf, 4, &got, &avail, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(w);
    SetLastError(0);
    CHECK(!PeekNamedPipe(r, buf, 4, &got, &avail, NULL) && GetLastError() == ERROR_BROKEN_PIPE);
    CloseHandle(r);
}

/* ConnectNamedPipe when the client already came and went: ERROR_NO_DATA (Wine's pipe tests; bug:
 * ERROR_PIPE_CONNECTED, so servers treated the dead connection as a live one) */
static void test_connect_gone_client(void)
{
    WCHAR name[96]; wsprintfW(name, L"\\\\.\\pipe\\titania_gone_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE);
    CloseHandle(cli);
    OVERLAPPED o = { 0 }; o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(!ConnectNamedPipe(srv, &o) && GetLastError() == ERROR_NO_DATA);
    SetLastError(0);
    CHECK(!ConnectNamedPipe(srv, &o) && GetLastError() == ERROR_NO_DATA);   /* still the dead connection */
    CHECK(DisconnectNamedPipe(srv));
    /* a disconnected instance takes no client until ConnectNamedPipe (bug: it took one at once) */
    SetLastError(0);
    CHECK(CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY);
    /* the next client is a live connection again */
    SetLastError(0);
    CHECK(!ConnectNamedPipe(srv, &o) && GetLastError() == ERROR_IO_PENDING);
    cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE);
    DWORD n = 1;
    CHECK(GetOverlappedResult(srv, &o, &n, TRUE) && n == 0);
    SetLastError(0);
    CHECK(!ConnectNamedPipe(srv, &o) && GetLastError() == ERROR_PIPE_CONNECTED);
    CloseHandle(cli); CloseHandle(o.hEvent); CloseHandle(srv);
}

/* CloseHandle of the last handle ends the object's pending operations: STATUS_PIPE_BROKEN (Win11 26100, Sweep 53
 * fuzz.cb_pipe_iocp iopipe:1, as NPFS's closing state) to the OVERLAPPED, its event, the port and a ReadFileEx routine, and nothing lands in the buffers later
 * (bug: the pending operations kept the object alive and never completed, so an IOCP server that
 * closes a connection and waits for the aborted packet hung, and late data could be written into
 * buffers the program had freed). Closing one of two handles cancels nothing. */
static void test_close_cancels(void)
{
    HANDLE srv, cli, dup;
    make_pair("closecancel", &srv, &cli);
    HANDLE port = CreateIoCompletionPort(srv, NULL, 0x77, 0);
    CHECK(port != NULL);
    OVERLAPPED o = { 0 }; char buf[8]; DWORD n = 1234, bytes; ULONG_PTR key; OVERLAPPED *got;
    o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    memset(buf, 0x55, sizeof buf);
    CHECK(!ReadFile(srv, buf, sizeof buf, &n, &o) && GetLastError() == ERROR_IO_PENDING);
    /* another handle of the same object: closing the first one cancels nothing */
    CHECK(DuplicateHandle(GetCurrentProcess(), srv, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(CloseHandle(srv));
    got = NULL;
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 100) && GetLastError() == WAIT_TIMEOUT && got == NULL);
    CHECK(o.Internal == STATUS_PENDING && WaitForSingleObject(o.hEvent, 0) == WAIT_TIMEOUT);
    /* the last one: the read ends with ERROR_BROKEN_PIPE on the port, the event, the OVERLAPPED */
    CHECK(CloseHandle(dup));
    bytes = 99; key = 0; got = NULL;
    SetLastError(0);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 2000) && GetLastError() == ERROR_BROKEN_PIPE);
    CHECK(got == &o && key == 0x77 && bytes == 0);
    CHECK(o.Internal == (ULONG_PTR)0xC000014B /* STATUS_PIPE_BROKEN */ && o.InternalHigh == 0);
    CHECK(WaitForSingleObject(o.hEvent, 0) == WAIT_OBJECT_0);
    /* the client writes now: nothing reaches the cancelled read's buffer */
    WriteFile(cli, "late", 4, &n, NULL);
    Sleep(50);
    CHECK(buf[0] == 0x55 && buf[3] == 0x55);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 50) && GetLastError() == WAIT_TIMEOUT);
    CloseHandle(cli); CloseHandle(o.hEvent); CloseHandle(port);

    /* ReadFileEx: the routine gets ERROR_BROKEN_PIPE in the next alertable wait */
    make_pair("closecancel_ex", &srv, &cli);
    memset(&o, 0, sizeof o);
    ex_calls = 0;
    CHECK(ReadFileEx(srv, buf, sizeof buf, &o, ex_done));
    CHECK(CloseHandle(srv));
    for (int i = 0; i < 100 && !ex_calls; i++) SleepEx(20, TRUE);
    CHECK(ex_calls == 1 && ex_err == ERROR_BROKEN_PIPE && ex_bytes == 0);
    CloseHandle(cli);

    /* a pending ConnectNamedPipe ends the same way */
    WCHAR name[96]; wsprintfW(name, L"\\\\.\\pipe\\titania_closeconn_%lu", GetCurrentProcessId());
    srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    memset(&o, 0, sizeof o); o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!ConnectNamedPipe(srv, &o) && GetLastError() == ERROR_IO_PENDING);
    CHECK(CloseHandle(srv));
    CHECK(WaitForSingleObject(o.hEvent, 2000) == WAIT_OBJECT_0 && o.Internal == (ULONG_PTR)0xC000014B /* STATUS_PIPE_BROKEN */);
    CloseHandle(o.hEvent);
}

/* CancelIoEx matches operations by object, not by handle value (bug: a closed handle's pending
 * operation stayed matched by its old value, so CancelIoEx on an unrelated object that later got the
 * same handle value cancelled it) */
static void test_cancel_reused_handle(void)
{
    HANDLE a, ac, a2, b, bc;
    make_pair("reuse_a", &a, &ac);
    make_pair("reuse_b", &b, &bc);
    OVERLAPPED o = { 0 }; char buf[8]; DWORD n;
    o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!ReadFile(a, buf, sizeof buf, &n, &o) && GetLastError() == ERROR_IO_PENDING);
    HANDLE old = a;
    CHECK(DuplicateHandle(GetCurrentProcess(), a, GetCurrentProcess(), &a2, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(CloseHandle(a));   /* a2 keeps the object and its read */
    /* duplicates of b until one gets the old value of a */
    HANDLE hb = NULL;
    for (int i = 0; i < 70000 && !hb; i++) {
        HANDLE d;
        if (!DuplicateHandle(GetCurrentProcess(), b, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) break;
        if (d == old) hb = d; else CloseHandle(d);
    }
    CHECK(hb == old);
    if (hb) {
        SetLastError(0xdeadbeef);
        CHECK(!CancelIoEx(hb, NULL) && GetLastError() == ERROR_NOT_FOUND);   /* nothing pending on b */
        CHECK(WaitForSingleObject(o.hEvent, 100) == WAIT_TIMEOUT && o.Internal == STATUS_PENDING);
        CloseHandle(hb);
    }
    CHECK(WriteFile(ac, "abc", 3, &n, NULL));
    CHECK(GetOverlappedResult(a2, &o, &n, TRUE) && n == 3 && !memcmp(buf, "abc", 3));
    CloseHandle(a2); CloseHandle(ac); CloseHandle(b); CloseHandle(bc); CloseHandle(o.hEvent);
}

/* CancelIo cancels only the operations the calling thread issued; CancelIoEx(h, NULL) those of every
 * thread (bug: CancelIo cancelled every thread's operations on the handle) */
static HANDLE ct_srv, ct_go, ct_done, ct_exit; static OVERLAPPED ct_ov; static char ct_buf[8];
static DWORD WINAPI ct_reader(void *arg)
{
    DWORD n;
    if (ReadFile(ct_srv, ct_buf, sizeof ct_buf, &n, &ct_ov) || GetLastError() != ERROR_IO_PENDING) return 1;
    SetEvent(ct_done);
    WaitForSingleObject(ct_go, 5000);
    if (arg) { if (!CancelIo(ct_srv)) return 2; }   /* its own CancelIo */
    SetEvent(ct_done);
    /* Stay alive until parent finishes CancelIoEx check; exiting cancels pending I/O (IoCancelThreadIo). */
    WaitForSingleObject(ct_exit, 5000);
    return 0;
}
static void test_cancelio_thread(void)
{
    HANDLE cli; DWORD n;
    make_pair("cancelio_thread", &ct_srv, &cli);
    ct_go = CreateEventW(NULL, FALSE, FALSE, NULL); ct_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    ct_exit = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int own = 0; own < 2; own++) {
        memset(&ct_ov, 0, sizeof ct_ov); ct_ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, ct_reader, (void *)(ULONG_PTR)own, 0, NULL);
        CHECK(WaitForSingleObject(ct_done, 5000) == WAIT_OBJECT_0);
        CHECK(CancelIo(ct_srv));   /* not this thread's read: nothing happens */
        CHECK(WaitForSingleObject(ct_ov.hEvent, 100) == WAIT_TIMEOUT && ct_ov.Internal == STATUS_PENDING);
        SetEvent(ct_go);
        CHECK(WaitForSingleObject(ct_done, 5000) == WAIT_OBJECT_0);
        if (own) CHECK(WaitForSingleObject(ct_ov.hEvent, 2000) == WAIT_OBJECT_0 && ct_ov.Internal == (ULONG_PTR)STATUS_CANCELLED);
        else {
            /* the thread is still running: CancelIoEx(h, NULL) reaches its read */
            CHECK(WaitForSingleObject(ct_ov.hEvent, 100) == WAIT_TIMEOUT);
            CHECK(CancelIoEx(ct_srv, NULL));
            CHECK(!GetOverlappedResult(ct_srv, &ct_ov, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
        }
        SetEvent(ct_exit);
        WaitForSingleObject(th, 5000); CloseHandle(th); CloseHandle(ct_ov.hEvent);
    }
    CloseHandle(cli); CloseHandle(ct_srv); CloseHandle(ct_go); CloseHandle(ct_done); CloseHandle(ct_exit);
}

/* CancelIoEx racing a readiness completion: two reads pend on one pipe, one byte arrives, and the
 * second read is cancelled at once. Whichever read took the byte, the cancelled one must complete
 * (bug: with io_uring, when the cancel came while the reaper held the poll completion and the other
 * read had taken the data, the cancel matched nothing, the poll was armed again and the read never
 * completed) */
static void test_cancel_ready_race(void)
{
    HANDLE srv, cli;
    make_pair("cancelrace", &srv, &cli);
    int stuck = 0;
    for (int i = 0; i < 400 && !stuck; i++) {
        OVERLAPPED o1 = { 0 }, o2 = { 0 }; char b1[4], b2[4]; DWORD n;
        o1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); o2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL r1 = ReadFile(srv, b1, 1, &n, &o1), r2 = ReadFile(srv, b2, 1, &n, &o2);
        if (r1 || r2 || GetLastError() != ERROR_IO_PENDING) { stuck = 2; break; }
        WriteFile(cli, "z", 1, &n, NULL);
        CancelIoEx(srv, &o2);
        if (WaitForSingleObject(o2.hEvent, 2000) != WAIT_OBJECT_0) stuck = 1;
        if (!stuck && o2.Internal == STATUS_CANCELLED && (CancelIoEx(srv, &o2) || GetLastError() != ERROR_NOT_FOUND)) stuck = 3;   /* cancelled once only */
        CancelIoEx(srv, &o1);
        if (WaitForSingleObject(o1.hEvent, 2000) != WAIT_OBJECT_0) stuck = 1;
        GetOverlappedResult(srv, &o1, &n, FALSE); GetOverlappedResult(srv, &o2, &n, FALSE);
        DWORD avail = 0;   /* both cancelled before the byte was taken: read it now */
        if (PeekNamedPipe(srv, NULL, 0, NULL, &avail, NULL) && avail) {
            OVERLAPPED d = { 0 }; d.hEvent = o1.hEvent; ResetEvent(d.hEvent);
            if (!ReadFile(srv, b1, 1, &n, &d)) GetOverlappedResult(srv, &d, &n, TRUE);
        }
        CloseHandle(o1.hEvent); CloseHandle(o2.hEvent);
    }
    if (stuck) printf("cancel race: %s\n", stuck == 1 ? "a cancelled read never completed" : stuck == 3 ? "a second CancelIoEx found the cancelled read" : "setup failed");
    CHECK(!stuck);
    CloseHandle(cli); CloseHandle(srv);
}

/* DisconnectNamedPipe while a read is pending and data is arriving, then a new client: the old
 * (cancelled) read must not take the new connection's data (bug: the pending read transferred from
 * whatever fd the object had when it got to run, which could be the next client's) */
static void test_disconnect_reuse(void)
{
    WCHAR name[96]; wsprintfW(name, L"\\\\.\\pipe\\titania_discreuse_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    int stolen = 0;
    for (int i = 0; i < 300 && !stolen; i++) {
        OVERLAPPED co = { 0 }; ConnectNamedPipe(srv, &co);   /* the loop's last DisconnectNamedPipe: listen again first */
        HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        OVERLAPPED o = { 0 }; char b[4] = { 0 }; DWORD n;
        o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ReadFile(srv, b, 1, &n, &o);
        WriteFile(cli, "a", 1, &n, NULL);
        DisconnectNamedPipe(srv);
        CloseHandle(cli);
        memset(&co, 0, sizeof co); ConnectNamedPipe(srv, &co);   /* a disconnected instance takes a client only after this */
        HANDLE c2 = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        WriteFile(c2, "b", 1, &n, NULL);
        WaitForSingleObject(o.hEvent, 2000);
        if (b[0] == 'b') stolen = 1;
        OVERLAPPED r = { 0 }; r.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); char c = 0;
        if (!stolen) {
            if (!ReadFile(srv, &c, 1, &n, &r)) GetOverlappedResult(srv, &r, &n, TRUE);
            if (c != 'b') stolen = 2;
        }
        CloseHandle(r.hEvent); CloseHandle(o.hEvent);
        DisconnectNamedPipe(srv);
        CloseHandle(c2);
    }
    if (stolen) printf("disconnect reuse: %s\n", stolen == 1 ? "the old read took the new client's data" : "the new client's data went missing");
    CHECK(!stolen);
    CloseHandle(srv);
}

/* A pending overlapped ConnectNamedPipe completes when the client opens the pipe, so it is done when
 * a ReadFile on the server end that follows has returned (Windows completes it inside the client's
 * CreateFile). Bug: with a worker thread per operation (TITANIA_IO_URING=0) the ReadFile often came
 * first and accepted the client itself; the connect stayed pending until DisconnectNamedPipe
 * cancelled it, asynchronously, and test_disconnect_reuse's last cancelled connect wrote
 * STATUS_CANCELLED into its OVERLAPPED after the function had returned: into the stack frame of the
 * next test, which crashed. */
static void test_connect_then_read(void)
{
    WCHAR name[96]; wsprintfW(name, L"\\\\.\\pipe\\titania_connread_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE);
    int bad = 0, i;
    for (i = 0; i < 200 && !bad; i++) {
        OVERLAPPED co = { 0 }, ro = { 0 }; char c = 0; DWORD n;
        co.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); ro.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ConnectNamedPipe(srv, &co) || GetLastError() != ERROR_IO_PENDING) bad = 4;
        HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (cli == INVALID_HANDLE_VALUE) bad = 5;
        if (!bad && (ReadFile(srv, &c, 1, &n, &ro) || GetLastError() != ERROR_IO_PENDING)) bad = 6;
        if (!bad && !HasOverlappedIoCompleted(&co)) bad = 1;
        else if (!bad && (co.Internal != 0 || WaitForSingleObject(co.hEvent, 0) != WAIT_OBJECT_0)) bad = 2;
        if (cli != INVALID_HANDLE_VALUE) WriteFile(cli, "q", 1, &n, NULL);
        if (!bad && (!GetOverlappedResult(srv, &ro, &n, TRUE) || n != 1 || c != 'q')) bad = 3;
        DisconnectNamedPipe(srv);
        if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
        WaitForSingleObject(co.hEvent, 2000); WaitForSingleObject(ro.hEvent, 2000);   /* nothing pends on co/ro now */
        CloseHandle(co.hEvent); CloseHandle(ro.hEvent);
    }
    if (bad) printf("connect then read (round %d): %s\n", i, bad == 1 ? "the connect was still pending after the read" :
                    bad == 2 ? "the connect did not complete with success" : bad == 3 ? "the read got no data" : "setup failed");
    CHECK(!bad);

    /* two pending connects: the client completes one with success, a transfer then works at once
     * (it must not wait for the other connect), and DisconnectNamedPipe ends the other one.
     * (Wine's server completes every pending connect when a client comes; Titania only the first.) */
    {
        OVERLAPPED c1 = { 0 }, c2 = { 0 }, ro = { 0 }; DWORD n; char c = 0;
        c1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); c2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ro.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(!ConnectNamedPipe(srv, &c1) && GetLastError() == ERROR_IO_PENDING);
        CHECK(!ConnectNamedPipe(srv, &c2) && GetLastError() == ERROR_IO_PENDING);
        HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE);
        CHECK(WriteFile(cli, "2", 1, &n, NULL));
        BOOL r = ReadFile(srv, &c, 1, &n, &ro);
        CHECK((r || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(srv, &ro, &n, TRUE) && n == 1 && c == '2');
        CHECK((WaitForSingleObject(c1.hEvent, 0) == WAIT_OBJECT_0 && c1.Internal == 0) ||
              (WaitForSingleObject(c2.hEvent, 0) == WAIT_OBJECT_0 && c2.Internal == 0));
        CHECK(DisconnectNamedPipe(srv));
        CHECK(c1.Internal != STATUS_PENDING && WaitForSingleObject(c1.hEvent, 0) == WAIT_OBJECT_0);
        CHECK(c2.Internal != STATUS_PENDING && WaitForSingleObject(c2.hEvent, 0) == WAIT_OBJECT_0);
        CloseHandle(cli); CloseHandle(c1.hEvent); CloseHandle(c2.hEvent); CloseHandle(ro.hEvent);
    }

    /* DisconnectNamedPipe ends a pending connect before it returns: OVERLAPPED and event are written,
     * with STATUS_PIPE_DISCONNECTED as on Windows */
    OVERLAPPED co = { 0 }; co.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!ConnectNamedPipe(srv, &co) && GetLastError() == ERROR_IO_PENDING);
    CHECK(DisconnectNamedPipe(srv));
    CHECK(co.Internal == (ULONG_PTR)0xC00000B0 /* STATUS_PIPE_DISCONNECTED */ && WaitForSingleObject(co.hEvent, 0) == WAIT_OBJECT_0);
    SetLastError(0xdeadbeef);
    CHECK(!DisconnectNamedPipe(srv) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);   /* twice: nothing to end */
    CloseHandle(co.hEvent);
    CloseHandle(srv);
}

/* The last CloseHandle of a server end removes its instance at once, also right after a pending
 * operation completed (bug: the operation's worker still held the object for a moment after the
 * completion, the instance lived on, and a CreateFile right after the CloseHandle failed with
 * ERROR_PIPE_BUSY instead of ERROR_FILE_NOT_FOUND) */
static void test_close_after_completion(void)
{
    WCHAR name[96]; wsprintfW(name, L"\\\\.\\pipe\\titania_closedone_%lu", GetCurrentProcessId());
    int bad = 0, i; DWORD err = 0;
    for (i = 0; i < 200 && !bad; i++) {
        HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
        HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE) { bad = 3; break; }
        OVERLAPPED o = { 0 }; char c; DWORD n;
        o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ReadFile(srv, &c, 1, &n, &o) || GetLastError() != ERROR_IO_PENDING) bad = 3;
        CloseHandle(cli);   /* the read ends with ERROR_BROKEN_PIPE */
        if (!bad && (GetOverlappedResult(srv, &o, &n, TRUE) || GetLastError() != ERROR_BROKEN_PIPE)) bad = 2;
        CloseHandle(srv); CloseHandle(o.hEvent);
        HANDLE again = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        err = GetLastError();
        if (again != INVALID_HANDLE_VALUE) { CloseHandle(again); bad = 1; }
        else if (err != ERROR_FILE_NOT_FOUND) bad = 1;
    }
    if (bad) printf("close after completion (round %d): %s (error %lu)\n", i, bad == 1 ? "the closed instance could still be opened or was busy" :
                    bad == 2 ? "the read did not end with ERROR_BROKEN_PIPE" : "setup failed", err);
    CHECK(!bad);

    /* a new pipe of the name while a client end of the closed one is still open (bug: the new
     * CreateNamedPipe reused the removed namespace and failed with ERROR_NO_SYSTEM_RESOURCES) */
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    HANDLE old = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && old != INVALID_HANDLE_VALUE);
    CloseHandle(srv);
    SetLastError(0xdeadbeef);
    srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && GetLastError() == 0);
    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE);
    DWORD n; char c = 0;
    CHECK(WriteFile(cli, "n", 1, &n, NULL) && ReadFile(srv, &c, 1, &n, NULL) && n == 1 && c == 'n');   /* the new pipe works */
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(old, &c, 1, &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE);   /* the old client is not part of it */
    CloseHandle(cli); CloseHandle(srv); CloseHandle(old);
    SetLastError(0xdeadbeef);
    CHECK(CreateFileW(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
}

/* Once an operation is seen complete, the program may reuse its OVERLAPPED: the completion has
 * read everything it needs from it (bug: the event was taken from ov->hEvent after Internal was
 * written; test_cancelio_thread reuses its static OVERLAPPED with a new event right after the
 * first round's read completed, and the late completion set the second round's event) */
static void test_event_after_result(void)
{
    HANDLE srv, cli;
    make_pair("evafter", &srv, &cli);
    int bad = 0, i;
    for (i = 0; i < 500 && !bad; i++) {
        static OVERLAPPED o; char c; DWORD n;
        memset(&o, 0, sizeof o);
        HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL), ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        o.hEvent = ev1;
        if (ReadFile(srv, &c, 1, &n, &o) || GetLastError() != ERROR_IO_PENDING) { bad = 3; CloseHandle(ev1); CloseHandle(ev2); break; }
        CancelIoEx(srv, &o);
        DWORD t0 = GetTickCount();
        while (!HasOverlappedIoCompleted((volatile OVERLAPPED *)&o) && GetTickCount() - t0 < 2000) YieldProcessor();   /* see it at once */
        DWORD st = (DWORD)o.Internal;
        o.hEvent = ev2;   /* the OVERLAPPED is the program's again */
        Sleep(1);
        if (WaitForSingleObject(ev2, 0) != WAIT_TIMEOUT) bad = 1;
        else if (st != STATUS_CANCELLED || WaitForSingleObject(ev1, 0) != WAIT_OBJECT_0) bad = 2;
        CloseHandle(ev1); CloseHandle(ev2);
    }
    if (bad) printf("event after result (round %d): %s\n", i, bad == 1 ? "the completion set the event of the reused OVERLAPPED" :
                    bad == 2 ? "the cancelled read did not end with STATUS_CANCELLED and its event" : "setup failed");
    CHECK(!bad);
    CloseHandle(cli); CloseHandle(srv);
}

/* GetNamedPipeClientProcessId right after an overlapped ConnectNamedPipe completed knows the client
 * (bug: the connect could complete between the client's connect and its marking of the instance,
 * and the call failed) */
static WCHAR pid_name[96];
static DWORD WINAPI pid_client(void *arg)
{
    HANDLE c = CreateFileW(pid_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    *(HANDLE *)arg = c;
    return c != INVALID_HANDLE_VALUE;
}
static void test_client_pid_after_connect(void)
{
    wsprintfW(pid_name, L"\\\\.\\pipe\\titania_cpid_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pid_name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE);
    int bad = 0, i;
    for (i = 0; i < 200 && !bad; i++) {
        OVERLAPPED co = { 0 }; co.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ConnectNamedPipe(srv, &co) || GetLastError() != ERROR_IO_PENDING) { bad = 3; CloseHandle(co.hEvent); break; }
        HANDLE cli = INVALID_HANDLE_VALUE;
        HANDLE th = CreateThread(NULL, 0, pid_client, &cli, 0, NULL);
        ULONG pid = 0;
        if (WaitForSingleObject(co.hEvent, 5000) != WAIT_OBJECT_0 || co.Internal != 0) bad = 2;
        else if (!GetNamedPipeClientProcessId(srv, &pid) || pid != GetCurrentProcessId()) bad = 1;
        WaitForSingleObject(th, 5000); CloseHandle(th);
        DisconnectNamedPipe(srv);
        if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
        CloseHandle(co.hEvent);
    }
    if (bad) printf("client pid after connect (round %d): %s\n", i, bad == 1 ? "GetNamedPipeClientProcessId did not know the client" :
                    bad == 2 ? "the connect did not complete" : "setup failed");
    CHECK(!bad);
    CloseHandle(srv);
}

/* ---- the Windows pipe model (src/pipe.cpp) ---- */
static void pname(WCHAR *out, const WCHAR *tag) { wsprintfW(out, L"\\\\.\\pipe\\titania_%s_%lu", tag, GetCurrentProcessId()); }
static HANDLE client_of(const WCHAR *name) { return CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); }

/* a message read into a smaller buffer: ERROR_MORE_DATA with what fits, the rest on the next read;
 * a byte-mode read of a message pipe joins messages (bug: the rest of the message was lost) */
static void test_message_reads(void)
{
    WCHAR name[96]; pname(name, L"msgread");
    HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 1024, 1024, 0, NULL);
    HANDLE c = client_of(name);
    CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE);
    DWORD n, avail, left; char b[32];
    CHECK(WriteFile(c, "0123456789", 10, &n, NULL) && n == 10);
    SetLastError(0);
    CHECK(!ReadFile(s, b, 4, &n, NULL) && GetLastError() == ERROR_MORE_DATA && n == 4 && !memcmp(b, "0123", 4));
    CHECK(PeekNamedPipe(s, NULL, 0, NULL, &avail, &left) && avail == 6 && left == 6);
    /* bad caller pointers while a message part is left over: FALSE + ERROR_NOACCESS and the pipe stays usable
     * (bug: an unprobed memcpy under the read lock; a fault there left the lock held) */
    SetLastError(0);
    CHECK(!PeekNamedPipe(s, (void *)1, 4, &n, &avail, &left) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!PeekNamedPipe(s, b, 4, (DWORD *)1, &avail, &left) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!PeekNamedPipe(s, NULL, 0, NULL, (DWORD *)1, NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!PeekNamedPipe(s, NULL, 0, NULL, NULL, (DWORD *)1) && GetLastError() == ERROR_NOACCESS);
    CHECK(PeekNamedPipe(s, b, 4, &n, &avail, &left) && n == 4 && avail == 6 && left == 2 && !memcmp(b, "4567", 4));
    SetLastError(0);
    CHECK(!ReadFile(s, b, 4, &n, NULL) && GetLastError() == ERROR_MORE_DATA && n == 4 && !memcmp(b, "4567", 4));
    CHECK(ReadFile(s, b, sizeof b, &n, NULL) && n == 2 && !memcmp(b, "89", 2));
    /* with an OVERLAPPED on a synchronous handle: the call reports 0 bytes, the OVERLAPPED the part */
    OVERLAPPED ov = { 0 };
    CHECK(WriteFile(c, "abcdef", 6, &n, NULL));
    n = 99; SetLastError(0);
    CHECK(!ReadFile(s, b, 2, &n, &ov) && GetLastError() == ERROR_MORE_DATA && n == 0);
    CHECK(ov.Internal == (ULONG_PTR)0x80000005 /* STATUS_BUFFER_OVERFLOW */ && ov.InternalHigh == 2);
    SetLastError(0);
    CHECK(!GetOverlappedResult(s, &ov, &n, FALSE) && GetLastError() == ERROR_MORE_DATA && n == 2);
    CHECK(ReadFile(s, b, sizeof b, &n, NULL) && n == 4 && !memcmp(b, "cdef", 4));
    /* the client reads in byte mode until it asks for messages: reads join messages */
    CHECK(WriteFile(s, "abc", 3, &n, NULL) && WriteFile(s, "defg", 4, &n, NULL));
    CHECK(PeekNamedPipe(c, b, 2, &n, &avail, &left) && n == 2 && avail == 7 && left == 1);
    CHECK(PeekNamedPipe(c, b, sizeof b, &n, &avail, &left) && n == 3 && left == 0);   /* a peek stops at the message */
    CHECK(ReadFile(c, b, 2, &n, NULL) && n == 2);                                       /* byte mode: no ERROR_MORE_DATA */
    CHECK(ReadFile(c, b, sizeof b, &n, NULL) && n == 5 && !memcmp(b, "cdefg", 5));
    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(c, &mode, NULL, NULL));
    CHECK(WriteFile(s, "xy", 2, &n, NULL) && WriteFile(s, "z", 1, &n, NULL));
    CHECK(ReadFile(c, b, sizeof b, &n, NULL) && n == 2 && ReadFile(c, b, sizeof b, &n, NULL) && n == 1);
    /* NtReadFile: STATUS_BUFFER_OVERFLOW with the part (bug: STATUS_UNSUCCESSFUL) */
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
    typedef LONG (WINAPI *ntread_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);
    ntread_t ntread = (ntread_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtReadFile");
    IOSB_ io = { 0 };
    CHECK(WriteFile(s, "12345", 5, &n, NULL));
    CHECK(ntread(c, NULL, NULL, NULL, &io, b, 3, NULL, NULL) == (LONG)0x80000005 && io.Information == 3);
    CHECK(ntread(c, NULL, NULL, NULL, &io, b, sizeof b, NULL, NULL) == 0 && io.Information == 2);
    /* an empty message is a message */
    CHECK(WriteFile(c, "", 0, &n, NULL) && n == 0 && WriteFile(c, "q", 1, &n, NULL));
    n = 5;
    CHECK(ReadFile(s, b, sizeof b, &n, NULL) && n == 0);
    CHECK(ReadFile(s, b, sizeof b, &n, NULL) && n == 1 && b[0] == 'q');
    CloseHandle(c); CloseHandle(s);

    /* an overlapped handle: a pending read completes with STATUS_BUFFER_OVERFLOW */
    s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL);
    c = client_of(name);
    memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!ReadFile(s, b, 3, &n, &ov) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WriteFile(c, "hello", 5, &n, NULL));
    SetLastError(0);
    CHECK(!GetOverlappedResult(s, &ov, &n, TRUE) && GetLastError() == ERROR_MORE_DATA && n == 3 && !memcmp(b, "hel", 3));
    memset(b, 0, sizeof b); ResetEvent(ov.hEvent);
    CHECK((ReadFile(s, b, sizeof b, &n, &ov) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(s, &ov, &n, TRUE) && n == 2 && !memcmp(b, "lo", 2));
    CHECK(WriteFile(c, "0123456789", 10, &n, NULL));
    Sleep(50);
    SetLastError(0);
    CHECK(!ReadFile(s, b, 4, &n, &ov) && GetLastError() == ERROR_MORE_DATA);   /* data there: at once */
    CHECK(!GetOverlappedResult(s, &ov, &n, FALSE) && GetLastError() == ERROR_MORE_DATA && n == 4);
    CHECK(ReadFile(s, b, sizeof b, &n, &ov) && GetOverlappedResult(s, &ov, &n, FALSE) && n == 6);
    CloseHandle(ov.hEvent); CloseHandle(c); CloseHandle(s);

    /* byte pipes: no message mode, peeks report 0 minus what they read as "left" */
    s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    SetLastError(0);
    CHECK(CreateNamedPipeW(L"\\\\.\\pipe\\titania_badmode", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    c = client_of(name);
    mode = PIPE_READMODE_MESSAGE; SetLastError(0);
    CHECK(!SetNamedPipeHandleState(c, &mode, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetNamedPipeHandleState(s, &mode, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(WriteFile(c, "abcdef", 6, &n, NULL));
    CHECK(PeekNamedPipe(s, b, 4, &n, &avail, &left) && n == 4 && avail == 6 && left == (DWORD)-4);
    CHECK(ReadFile(s, b, 4, &n, NULL) && n == 4);
    CloseHandle(c); CloseHandle(s);
}

/* instances: nMaxInstances, ERROR_PIPE_BUSY for servers and clients, the access mode of the first
 * instance, WaitNamedPipe (bug: one listening socket took any number of clients, so CreateFile
 * never failed with ERROR_PIPE_BUSY and WaitNamedPipe never waited) */
static HANDLE wait_server;
static DWORD WINAPI reconnect_later(void *arg)
{
    Sleep(150);
    DisconnectNamedPipe(wait_server);
    ConnectNamedPipe(wait_server, NULL);   /* listens again; a client connects */
    (void)arg;
    return 0;
}
static void test_instances(void)
{
    WCHAR name[96]; pname(name, L"inst");
    HANDLE s1 = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 2, 512, 256, 300, NULL);
    CHECK(s1 != INVALID_HANDLE_VALUE);
    SetLastError(0);
    CHECK(CreateNamedPipeW(name, PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE, 2, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    HANDLE s2 = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 2, 0, 0, 0, NULL);
    CHECK(s2 != INVALID_HANDLE_VALUE);
    SetLastError(0);
    CHECK(CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 2, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY);
    DWORD state, cur, flags, out, in, max;
    CHECK(GetNamedPipeHandleStateW(s1, &state, &cur, NULL, NULL, NULL, 0) && state == 0 && cur == 2);
    CHECK(GetNamedPipeInfo(s1, &flags, &out, &in, &max) && flags == PIPE_SERVER_END && out == 512 && in == 256 && max == 2);
    CHECK(WaitNamedPipeW(name, 0));                                     /* an instance listens */
    HANDLE c1 = client_of(name), c2 = client_of(name);
    CHECK(c1 != INVALID_HANDLE_VALUE && c2 != INVALID_HANDLE_VALUE);
    CHECK(GetNamedPipeInfo(c1, &flags, &out, &in, &max) && flags == 0 && max == 2);
    SetLastError(0);
    CHECK(client_of(name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY);
    /* WaitNamedPipe: the timeout, NMPWAIT_USE_DEFAULT_WAIT (the server's 300 ms) */
    DWORD t0 = GetTickCount();
    SetLastError(0);
    CHECK(!WaitNamedPipeW(name, 100) && GetLastError() == ERROR_SEM_TIMEOUT);
    DWORD t1 = GetTickCount();
    CHECK(t1 - t0 >= 90 && t1 - t0 < 1000);
    SetLastError(0);
    CHECK(!WaitNamedPipeW(name, NMPWAIT_USE_DEFAULT_WAIT) && GetLastError() == ERROR_SEM_TIMEOUT);
    CHECK(GetTickCount() - t1 >= 280);
    /* a client's close does not free the instance; DisconnectNamedPipe + ConnectNamedPipe does */
    CloseHandle(c1);
    SetLastError(0);
    CHECK(client_of(name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY);
    wait_server = s1;
    HANDLE th = CreateThread(NULL, 0, reconnect_later, NULL, 0, NULL);
    CHECK(WaitNamedPipeW(name, NMPWAIT_WAIT_FOREVER));
    c1 = client_of(name);
    CHECK(c1 != INVALID_HANDLE_VALUE);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    CloseHandle(c1); CloseHandle(c2); CloseHandle(s2); CloseHandle(s1);
    SetLastError(0);
    CHECK(!WaitNamedPipeW(name, NMPWAIT_WAIT_FOREVER) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* the access mode decides what a client may open */
    HANDLE in_only = CreateNamedPipeW(name, PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    SetLastError(0);
    CHECK(client_of(name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    HANDLE w = CreateFileW(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(w != INVALID_HANDLE_VALUE);
    DWORD n; char b[4];
    SetLastError(0);
    CHECK(!WriteFile(in_only, "x", 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(w); CloseHandle(in_only);
    /* names: any character, case-insensitive, "a/b" and "a\b" are different pipes */
    HANDLE p1 = CreateNamedPipeW(L"\\\\.\\pipe\\titania/sep", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    HANDLE p2 = CreateNamedPipeW(L"\\\\.\\pipe\\titania\\sep", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    CHECK(p1 != INVALID_HANDLE_VALUE && p2 != INVALID_HANDLE_VALUE);
    HANDLE p3 = CreateNamedPipeW(L"\\\\.\\pipe\\titania\\sep\\", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    CHECK(p3 != INVALID_HANDLE_VALUE);   /* a trailing backslash is part of the name */
    w = CreateFileW(L"\\\\.\\pipe\\TITANIA/SEP", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(w != INVALID_HANDLE_VALUE);
    CHECK(ConnectNamedPipe(p1, NULL) || GetLastError() == ERROR_PIPE_CONNECTED);
    CloseHandle(w); CloseHandle(p1); CloseHandle(p2); CloseHandle(p3);
    SetLastError(0);
    CHECK(CreateNamedPipeW(NULL, PIPE_ACCESS_DUPLEX, 0, 1, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0);
    CHECK(CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, 0, 0, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    (void)b;
}

/* the states: listening (ERROR_PIPE_LISTENING, peeks ERROR_BAD_PIPE), disconnected
 * (ERROR_PIPE_NOT_CONNECTED on both ends, the client's unread data gone) (bug: the client of a
 * disconnected pipe read the old data and then ERROR_BROKEN_PIPE) */
static void test_states(void)
{
    WCHAR name[96]; pname(name, L"states");
    HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    DWORD n, avail; char b[16];
    CHECK(GetFileType(s) == FILE_TYPE_PIPE);   /* also without a client (bug: FILE_TYPE_UNKNOWN) */
    SetLastError(0);
    CHECK(!WriteFile(s, "x", 1, &n, NULL) && GetLastError() == ERROR_PIPE_LISTENING);
    SetLastError(0);
    CHECK(!ReadFile(s, b, 1, &n, NULL) && GetLastError() == ERROR_PIPE_LISTENING);
    SetLastError(0);
    CHECK(!PeekNamedPipe(s, NULL, 0, NULL, &avail, NULL) && GetLastError() == ERROR_BAD_PIPE);
    ULONG pid = 0;
    SetLastError(0);
    CHECK(!GetNamedPipeClientProcessId(s, &pid) && GetLastError() == ERROR_NOT_FOUND);
    CHECK(GetNamedPipeServerProcessId(s, &pid) && pid == GetCurrentProcessId());
    HANDLE c = client_of(name);
    SetLastError(0);
    CHECK(!ConnectNamedPipe(c, NULL) && GetLastError() == ERROR_INVALID_FUNCTION);
    SetLastError(0);
    CHECK(!ConnectNamedPipe(s, NULL) && GetLastError() == ERROR_PIPE_CONNECTED);
    pid = 0;
    CHECK(GetNamedPipeClientProcessId(s, &pid) && pid == GetCurrentProcessId());
    CHECK(GetNamedPipeServerProcessId(c, &pid) && pid == GetCurrentProcessId());
    ULONG sess = 7;
    CHECK(GetNamedPipeServerSessionId(c, &sess) && sess == 1 && GetNamedPipeClientSessionId(s, &sess) && sess == 1);
    CHAR host[64];
    SetLastError(0);
    CHECK(!GetNamedPipeClientComputerNameA(s, host, sizeof host) && GetLastError() == ERROR_PIPE_LOCAL);
    CHECK(WriteFile(c, "pending", 7, &n, NULL));
    CHECK(DisconnectNamedPipe(s));
    SetLastError(0);
    CHECK(!ReadFile(c, b, sizeof b, &n, NULL) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    SetLastError(0);
    CHECK(!WriteFile(c, "x", 1, &n, NULL) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    SetLastError(0);
    CHECK(!PeekNamedPipe(c, NULL, 0, NULL, &avail, NULL) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    SetLastError(0);
    CHECK(!GetNamedPipeServerProcessId(c, &pid) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    SetLastError(0);
    CHECK(!ReadFile(s, b, sizeof b, &n, NULL) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    SetLastError(0);
    CHECK(!WriteFile(s, "x", 1, &n, NULL) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    SetLastError(0);
    CHECK(!PeekNamedPipe(s, NULL, 0, NULL, &avail, NULL) && GetLastError() == ERROR_BAD_PIPE);
    SetLastError(0);
    CHECK(!DisconnectNamedPipe(s) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    SetLastError(0);
    CHECK(!GetNamedPipeClientProcessId(s, &pid) && GetLastError() == ERROR_NOT_FOUND);
    CloseHandle(c);
    /* a closed server: the client reads what is left, then ERROR_BROKEN_PIPE */
    CloseHandle(s);
    s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    c = client_of(name);
    CHECK(WriteFile(s, "end", 3, &n, NULL));
    CloseHandle(s);
    CHECK(ReadFile(c, b, sizeof b, &n, NULL) && n == 3);
    SetLastError(0);
    CHECK(!ReadFile(c, b, sizeof b, &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE);
    SetLastError(0);
    CHECK(!WriteFile(c, "x", 1, &n, NULL) && GetLastError() == ERROR_NO_DATA);
    CloseHandle(c);
    /* PIPE_NOWAIT: nothing to read is ERROR_NO_DATA, no client ERROR_PIPE_LISTENING */
    s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_NOWAIT, 1, 0, 0, 0, NULL);
    SetLastError(0);
    CHECK(!ConnectNamedPipe(s, NULL) && GetLastError() == ERROR_PIPE_LISTENING);
    DWORD state = 0;
    CHECK(GetNamedPipeHandleStateW(s, &state, NULL, NULL, NULL, NULL, 0) && state == PIPE_NOWAIT);
    c = client_of(name);
    SetLastError(0);
    CHECK(!ReadFile(s, b, sizeof b, &n, NULL) && GetLastError() == ERROR_NO_DATA);
    DWORD coll = 0, to = 0; WCHAR user[64];
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateW(s, &state, NULL, &coll, &to, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateW(s, NULL, NULL, NULL, NULL, user, 64) && GetLastError() == ERROR_CANNOT_IMPERSONATE);
    CHECK(WriteFile(c, "u", 1, &n, NULL) && ReadFile(s, b, 1, &n, NULL) && n == 1);
    CHECK(GetNamedPipeHandleStateW(s, NULL, NULL, NULL, NULL, user, 64) && user[0]);
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateW(c, NULL, NULL, NULL, NULL, user, 64) && GetLastError() == ERROR_INVALID_FUNCTION);
    CloseHandle(c); CloseHandle(s);
}

/* a blocking read does not hold up PeekNamedPipe or a write on the same end from another thread
 * (bug: the read kept the end's read lock while it waited) */
static DWORD WINAPI blocking_read(void *arg)
{
    char b[8]; DWORD n;
    return ReadFile((HANDLE)arg, b, sizeof b, &n, NULL) && n == 2 ? 0 : 1;
}
static void test_peek_during_read(void)
{
    WCHAR name[96]; pname(name, L"peekread");
    HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL);
    HANDLE c = client_of(name);
    HANDLE th = CreateThread(NULL, 0, blocking_read, s, 0, NULL);
    Sleep(100);
    DWORD avail = 99, t0 = GetTickCount(), n;
    CHECK(PeekNamedPipe(s, NULL, 0, NULL, &avail, NULL) && avail == 0);
    CHECK(GetTickCount() - t0 < 500);
    CHECK(WriteFile(c, "ok", 2, &n, NULL));
    DWORD code = 1;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 0);
    CloseHandle(th); CloseHandle(c); CloseHandle(s);
}

/* FlushFileBuffers on a pipe waits until the other end has read everything (bug: it returned
 * FALSE for a server end without a descriptor and did not wait) */
static DWORD WINAPI slow_reader(void *arg)
{
    char b[8]; DWORD n;
    Sleep(200);
    return ReadFile((HANDLE)arg, b, sizeof b, &n, NULL) && n == 4 ? 0 : 1;
}
static void test_flush(void)
{
    WCHAR name[96]; pname(name, L"flush");
    HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    SetLastError(0);
    CHECK(FlushFileBuffers(s));   /* Win11 26100: listening server flush succeeds (ntdll:pipe:2408) */
    HANDLE c = client_of(name);
    DWORD n;
    CHECK(WriteFile(s, "data", 4, &n, NULL));
    HANDLE th = CreateThread(NULL, 0, slow_reader, c, 0, NULL);
    DWORD t0 = GetTickCount();
    CHECK(FlushFileBuffers(s));
    CHECK(GetTickCount() - t0 >= 150);
    DWORD code = 1;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 0);
    CHECK(FlushFileBuffers(s));   /* nothing unread: at once */
    CloseHandle(th); CloseHandle(c); CloseHandle(s);
}

/* TransactNamedPipe and CallNamedPipe (bug: TransactNamedPipe ran in byte read mode and with
 * unread data in the pipe; no CallNamedPipeA) */
static WCHAR call_name[96];
static DWORD WINAPI call_server(void *arg)
{
    HANDLE s = (HANDLE)arg;
    char b[64]; DWORD n;
    for (int i = 0; i < 2; i++) {
        if (!ConnectNamedPipe(s, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) return 1;
        if (!ReadFile(s, b, sizeof b, &n, NULL)) return 2;
        b[n] = 0; strcat(b, " pong");
        WriteFile(s, b, (DWORD)strlen(b), &n, NULL);
        FlushFileBuffers(s);
        Sleep(50);
        DisconnectNamedPipe(s);
    }
    return 0;
}
static void test_transact(void)
{
    pname(call_name, L"call");
    HANDLE s = CreateNamedPipeW(call_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL);
    HANDLE th = CreateThread(NULL, 0, call_server, s, 0, NULL);
    char out[64] = { 0 }; DWORD n = 0;
    CHECK(CallNamedPipeW(call_name, "ping", 4, out, sizeof out, &n, NMPWAIT_WAIT_FOREVER) && n == 9 && !memcmp(out, "ping pong", 9));
    char an[96]; WideCharToMultiByte(CP_ACP, 0, call_name, -1, an, sizeof an, NULL, NULL);
    memset(out, 0, sizeof out);
    SetLastError(0);
    CHECK(!CallNamedPipeA(an, "pi", 2, out, 4, &n, NMPWAIT_WAIT_FOREVER) && GetLastError() == ERROR_MORE_DATA && n == 4 && !memcmp(out, "pi p", 4));
    WaitForSingleObject(th, 5000); CloseHandle(th); CloseHandle(s);
    SetLastError(0);
    CHECK(!CallNamedPipeW(call_name, "x", 1, out, sizeof out, &n, 0) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* byte read mode: ERROR_BAD_PIPE; unread data: ERROR_PIPE_BUSY */
    s = CreateNamedPipeW(call_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE, 1, 0, 0, 0, NULL);
    HANDLE c = client_of(call_name);
    SetLastError(0);
    CHECK(!TransactNamedPipe(c, "x", 1, out, sizeof out, &n, NULL) && GetLastError() == ERROR_BAD_PIPE);
    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(c, &mode, NULL, NULL));
    CHECK(WriteFile(s, "early", 5, &n, NULL));
    SetLastError(0);
    CHECK(!TransactNamedPipe(c, "x", 1, out, sizeof out, &n, NULL) && GetLastError() == ERROR_PIPE_BUSY);
    CHECK(ReadFile(c, out, sizeof out, &n, NULL) && n == 5);
    CHECK(WriteFile(s, "answer", 6, &n, NULL));   /* the answer is there before the question: fine */
    CloseHandle(c); CloseHandle(s);
    /* FSCTL_PIPE_TRANSCEIVE needs read and write access: a write-only (or read-only) end fails before it writes
     * anything (bug: a write-only end sent the question, then failed) */
    s = CreateNamedPipeW(call_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 2, 0, 0, 0, NULL);
    c = CreateFileW(call_name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE);
    CHECK(SetNamedPipeHandleState(c, &mode, NULL, NULL));
    SetLastError(0);
    CHECK(!TransactNamedPipe(c, "q", 1, out, sizeof out, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    DWORD avail = 99;
    CHECK(PeekNamedPipe(s, NULL, 0, NULL, &avail, NULL) && avail == 0);
    CloseHandle(c);
    HANDLE s2 = CreateNamedPipeW(call_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 2, 0, 0, 0, NULL);
    c = CreateFileW(call_name, GENERIC_READ | FILE_WRITE_ATTRIBUTES, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE);
    CHECK(SetNamedPipeHandleState(c, &mode, NULL, NULL));
    SetLastError(0);
    CHECK(!TransactNamedPipe(c, "q", 1, out, sizeof out, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(c); CloseHandle(s2); CloseHandle(s);
    /* the I/O manager checks the access before the pipe checks the read mode (bug: a write-only end in byte read
     * mode got ERROR_BAD_PIPE) */
    s = CreateNamedPipeW(call_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL);
    HANDLE c3 = CreateFileW(call_name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    CHECK(c3 != INVALID_HANDLE_VALUE);
    CHECK(!TransactNamedPipe(c3, "q", 1, out, sizeof out, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(c3); CloseHandle(s);
}

/* An answer written while the client waits in TransactNamedPipe (or ReadFile) is the client's even when the server
 * disconnects right after it, without FlushFileBuffers: Windows completes the pending read at the write. Crashpad's
 * handler serves its registration pipe that way (WriteFile, DisconnectNamedPipe); bug: the waiting client woke up to
 * find the instance disconnected and failed with ERROR_PIPE_NOT_CONNECTED, so Chromium's child processes ran
 * unregistered ("TransactNamedPipe: No process is on the other end of the pipe"). Data that arrives with no read
 * pending is still dropped by the disconnect. */
static DWORD WINAPI hasty_server(void *arg)
{
    HANDLE s = (HANDLE)arg;
    char b[64]; DWORD n;
    for (int i = 0; i < 50; i++) {
        if (!ConnectNamedPipe(s, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) return 1;
        if (!ReadFile(s, b, sizeof b, &n, NULL)) return 2;
        b[n] = '!';
        if (!WriteFile(s, b, n + 1, &n, NULL)) return 3;
        DisconnectNamedPipe(s);
    }
    return 0;
}
static void test_transact_disconnect(void)
{
    WCHAR name[96]; pname(name, L"hasty");
    HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE);
    HANDLE th = CreateThread(NULL, 0, hasty_server, s, 0, NULL);
    int ok = 0;
    for (int i = 0; i < 50; i++) {
        HANDLE c;
        while ((c = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL)) == INVALID_HANDLE_VALUE &&
               GetLastError() == ERROR_PIPE_BUSY) WaitNamedPipeW(name, 1000);
        if (c == INVALID_HANDLE_VALUE) break;
        DWORD mode = PIPE_READMODE_MESSAGE, n = 0;
        char q[8], out[16] = { 0 };
        snprintf(q, sizeof q, "q%d", i);
        SetNamedPipeHandleState(c, &mode, NULL, NULL);
        if (TransactNamedPipe(c, q, (DWORD)strlen(q), out, sizeof out, &n, NULL) && n == strlen(q) + 1 && !memcmp(out, q, n - 1) && out[n - 1] == '!') ok++;
        else printf("  transact %d: %lu, %lu bytes\n", i, GetLastError(), n);
        /* the instance is (or is about to be) disconnected: the next read fails, as on Windows (bug: a read waiting when
         * DisconnectNamedPipe closed the connection said ERROR_BROKEN_PIPE, the end of a closed server) */
        SetLastError(0);
        BOOL rd = ReadFile(c, out, sizeof out, &n, NULL);
        DWORD err = GetLastError();
        CHECK(!rd && err == ERROR_PIPE_NOT_CONNECTED);
        if (rd || err != ERROR_PIPE_NOT_CONNECTED) printf("  read after %d: %d %lu\n", i, rd, err);
        CloseHandle(c);
    }
    CHECK(ok == 50);
    DWORD code = 9;
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 0);
    CloseHandle(th);
    /* no read pending: what the server wrote before DisconnectNamedPipe is dropped (a fresh instance: the disconnected
     * one takes no client before ConnectNamedPipe) */
    CloseHandle(s);
    s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL);
    HANDLE c = client_of(name);
    CHECK(c != INVALID_HANDLE_VALUE);
    DWORD n;
    char out[16];
    CHECK(!ConnectNamedPipe(s, NULL) && GetLastError() == ERROR_PIPE_CONNECTED);
    CHECK(WriteFile(s, "lost", 4, &n, NULL));
    CHECK(DisconnectNamedPipe(s));
    SetLastError(0);
    CHECK(!ReadFile(c, out, sizeof out, &n, NULL) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    CloseHandle(c); CloseHandle(s);
}

/* A pending read gets the answer even when the server had unread data when it disconnected or closed: Linux AF_UNIX
 * reports ECONNRESET for a peer that closes with data still in its queue, and a SOCK_SEQPACKET socket reports it
 * before the data queued for us (bug: the read failed with ERROR_PIPE_NOT_CONNECTED/ERROR_BROKEN_PIPE and the
 * answer was lost; on Windows the pending read gets it) */
static void test_unread_disconnect(void)
{
    WCHAR name[96]; pname(name, L"unread");
    for (int close_it = 0; close_it < 2; close_it++)
        for (int msg = 0; msg < 2; msg++) {
            DWORD type = msg ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : PIPE_TYPE_BYTE;
            HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, type, 1, 0, 0, 0, NULL);
            HANDLE c = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE);
            OVERLAPPED ow = { 0 }, orr = { 0 };
            ow.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            orr.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD n = 0;
            char in[16] = { 0 }, out[16] = { 0 };
            /* two requests; the server reads only the first */
            CHECK(WriteFile(c, "req1", 4, &n, &ow) || GetLastError() == ERROR_IO_PENDING);
            CHECK(GetOverlappedResult(c, &ow, &n, TRUE) && n == 4);
            CHECK(WriteFile(c, "req2", 4, &n, &ow) || GetLastError() == ERROR_IO_PENDING);
            CHECK(GetOverlappedResult(c, &ow, &n, TRUE) && n == 4);
            BOOL r = ReadFile(c, out, sizeof out, &n, &orr);
            CHECK(!r && GetLastError() == ERROR_IO_PENDING);
            CHECK(!ConnectNamedPipe(s, NULL) && GetLastError() == ERROR_PIPE_CONNECTED);
            CHECK(ReadFile(s, in, 4, &n, NULL) && n == 4 && !memcmp(in, "req1", 4));
            CHECK(WriteFile(s, "answer", 6, &n, NULL) && n == 6);
            if (close_it) CloseHandle(s);
            else CHECK(DisconnectNamedPipe(s));
            n = 0;
            r = GetOverlappedResult(c, &orr, &n, TRUE);
            CHECK(r && n == 6 && !memcmp(out, "answer", 6));
            if (!r || n != 6) printf("  unread %s/%s: %d %lu, %lu bytes\n", msg ? "msg" : "byte", close_it ? "close" : "disconnect", r, GetLastError(), n);
            /* then the end: the client was dropped, or the server end is gone */
            SetLastError(0);
            r = ReadFile(c, out, sizeof out, &n, &orr);
            if (!r && GetLastError() == ERROR_IO_PENDING) r = GetOverlappedResult(c, &orr, &n, TRUE);
            CHECK(!r && GetLastError() == (close_it ? ERROR_BROKEN_PIPE : ERROR_PIPE_NOT_CONNECTED));
            CloseHandle(c);
            if (!close_it) CloseHandle(s);
            CloseHandle(ow.hEvent); CloseHandle(orr.hEvent);
        }
}

/* A client dropped by DisconnectNamedPipe stays disconnected after the server closes its end, also when a new instance
 * takes the slot: ERROR_PIPE_NOT_CONNECTED, not ERROR_BROKEN_PIPE (bug: releasing the instance forgot the drop) */
static void test_disconnect_then_close(void)
{
    WCHAR name[96]; pname(name, L"discclose");
    for (int keep = 0; keep < 2; keep++) {
        HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 4, 0, 0, 0, NULL);
        HANDLE c = client_of(name);
        CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE);
        HANDLE other = keep ? CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 4, 0, 0, 0, NULL) : NULL;
        CHECK(DisconnectNamedPipe(s));
        CloseHandle(s);
        HANDLE again = keep ? CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 4, 0, 0, 0, NULL) : NULL;
        char b[8]; DWORD n = 5;
        SetLastError(0);
        CHECK(!ReadFile(c, b, sizeof b, &n, NULL) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
        SetLastError(0);
        CHECK(!WriteFile(c, "x", 1, &n, NULL) && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
        CloseHandle(c);
        if (keep) { CloseHandle(other); CloseHandle(again); }
    }
}

/* instances of one pipe in two processes, and a process that dies takes its instance along (bug:
 * the second process got ERROR_ACCESS_DENIED) */
static int pipe_child(int argc, char **argv)
{
    WCHAR name[96]; MultiByteToWideChar(CP_ACP, 0, argv[2], -1, name, 96);
    if (!strcmp(argv[1], "inst-child") && argc >= 4) {
        HANDLE first = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_MESSAGE, 2, 0, 0, 0, NULL);
        if (first != INVALID_HANDLE_VALUE || GetLastError() != ERROR_ACCESS_DENIED) return 20;
        HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 2, 0, 0, 0, NULL);
        if (s == INVALID_HANDLE_VALUE) return 21;
        HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[3]);
        SetEvent(ev);
        if (!ConnectNamedPipe(s, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) return 22;
        char b[16]; DWORD n;
        if (!ReadFile(s, b, sizeof b, &n, NULL)) return 23;
        WriteFile(s, "child", 5, &n, NULL);
        Sleep(200);
        return 0;
    }
    if (!strcmp(argv[1], "hold-child") && argc >= 4) {
        HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
        HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[3]);
        if (s == INVALID_HANDLE_VALUE || !ev) return 30;
        SetEvent(ev);
        Sleep(60000);
        return 0;
    }
    return 99;
}
static void test_cross_process_instances(void)
{
    WCHAR name[96]; pname(name, L"xproc");
    char an[96]; WideCharToMultiByte(CP_ACP, 0, name, -1, an, sizeof an, NULL, NULL);
    HANDLE mine = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 2, 0, 0, 0, NULL);
    CHECK(mine != INVALID_HANDLE_VALUE);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, "titania_pipe_inst");
    char self[MAX_PATH], cmd[2 * MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" inst-child %s titania_pipe_inst", self, an);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(ev, 20000) == WAIT_OBJECT_0);
    DWORD cur = 0;
    CHECK(GetNamedPipeHandleStateW(mine, NULL, &cur, NULL, NULL, NULL, 0) && cur == 2);
    HANDLE c1 = client_of(name), c2 = client_of(name);   /* one instance each */
    CHECK(c1 != INVALID_HANDLE_VALUE && c2 != INVALID_HANDLE_VALUE);
    ULONG pid1 = 0, pid2 = 0;
    CHECK(GetNamedPipeServerProcessId(c1, &pid1) && GetNamedPipeServerProcessId(c2, &pid2));
    CHECK((pid1 == GetCurrentProcessId() && pid2 == pi.dwProcessId) || (pid2 == GetCurrentProcessId() && pid1 == pi.dwProcessId));
    HANDLE theirs = pid1 == pi.dwProcessId ? c1 : c2;
    DWORD n, mode = PIPE_READMODE_MESSAGE; char b[16] = { 0 };
    SetNamedPipeHandleState(theirs, &mode, NULL, NULL);
    CHECK(WriteFile(theirs, "hi", 2, &n, NULL) && ReadFile(theirs, b, sizeof b, &n, NULL) && n == 5 && !memcmp(b, "child", 5));
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CloseHandle(c1); CloseHandle(c2); CloseHandle(mine);
    /* the instance of a killed process is gone */
    ResetEvent(ev);
    snprintf(cmd, sizeof cmd, "\"%s\" hold-child %s titania_pipe_inst", self, an);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(ev, 20000) == WAIT_OBJECT_0);
    SetLastError(0);
    CHECK(CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY);
    CHECK(WaitNamedPipeW(name, 0));
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(ev);
    SetLastError(0);
    CHECK(client_of(name) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    mine = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    CHECK(mine != INVALID_HANDLE_VALUE);
    CloseHandle(mine);
}

/* the NT layer: \Device\NamedPipe\ as a directory, NtCreateNamedPipeFile (also unnamed pipes, opened
 * relative to the server end), FSCTL_PIPE_*, FilePipe(Local)Information (bug: all missing) */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; void *sd, *sqos; } OA_;
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB2_;
typedef LONG (WINAPI *ntcnp_t)(HANDLE *, ULONG, OA_ *, IOSB2_ *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef LONG (WINAPI *ntopen_t)(HANDLE *, ULONG, OA_ *, IOSB2_ *, ULONG, ULONG);
typedef LONG (WINAPI *ntfsctl_t)(HANDLE, HANDLE, void *, void *, IOSB2_ *, ULONG, void *, ULONG, void *, ULONG);
typedef LONG (WINAPI *ntqi_t)(HANDLE, IOSB2_ *, void *, ULONG, int);
static void ustr(USTR_ *u, const WCHAR *s) { u->Buffer = (WCHAR *)s; u->Length = u->MaximumLength = (USHORT)(wcslen(s) * 2); }
static void test_nt_layer(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ntcnp_t cnp = (ntcnp_t)GetProcAddress(nt, "NtCreateNamedPipeFile");
    ntopen_t nopen = (ntopen_t)GetProcAddress(nt, "NtOpenFile");
    ntfsctl_t fsctl = (ntfsctl_t)GetProcAddress(nt, "NtFsControlFile");
    ntqi_t qi = (ntqi_t)GetProcAddress(nt, "NtQueryInformationFile"), si = (ntqi_t)GetProcAddress(nt, "NtSetInformationFile");
    CHECK(cnp && nopen && fsctl && qi && si);
    if (!cnp || !nopen || !fsctl || !qi || !si) return;
    USTR_ us; OA_ oa = { sizeof oa, NULL, &us, 0x40, NULL, NULL }; IOSB2_ io;
    HANDLE dir = NULL, srv = NULL, cli = NULL;
    ustr(&us, L"\\Device\\NamedPipe\\");
    CHECK(nopen(&dir, GENERIC_READ | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0) == 0 && dir);
    /* an unnamed pipe: created relative to the directory, its client relative to the server end */
    LARGE_INTEGER to; to.QuadPart = -500000;   /* 50 ms */
    ustr(&us, L""); oa.RootDirectory = dir;
    CHECK(cnp(&srv, GENERIC_READ | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 2 /* FILE_CREATE */,
              0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, 0, 0, 0, 1, 4096, 4096, &to) == 0 && srv && io.Information == 2);
    oa.RootDirectory = srv;
    CHECK(nopen(&cli, GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ, 0x20) == 0 && cli);
    DWORD n; char b[16] = { 0 };
    CHECK(WriteFile(cli, "unnamed", 7, &n, NULL) && ReadFile(srv, b, sizeof b, &n, NULL) && n == 7 && !memcmp(b, "unnamed", 7));
    struct { ULONG type, config, max, cur, inq, avail, outq, wq, state, end; } local;
    CHECK(qi(srv, &io, &local, sizeof local, 24) == 0 && io.Information == 40 && local.type == 0 && local.config == 2 /* full duplex: the share mode, not the access */ &&
          local.max == 1 && local.cur == 1 && local.state == 3 /* connected */ && local.end == 1);
    SetLastError(0);
    CHECK(!WriteFile(srv, "x", 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);   /* the server end's access */
    CHECK(qi(cli, &io, &local, sizeof local, 24) == 0 && local.end == 0);
    CHECK(qi(srv, &io, &local, 8, 24) == (LONG)0xC0000004);   /* STATUS_INFO_LENGTH_MISMATCH */
    CloseHandle(cli); CloseHandle(srv);
    /* a named message pipe: FILE_CREATE twice is STATUS_ACCESS_DENIED; read mode through FilePipeInformation */
    WCHAR full[96]; wsprintfW(full, L"\\Device\\NamedPipe\\titania_nt_%lu", GetCurrentProcessId());
    ustr(&us, full); oa.RootDirectory = NULL;
    CHECK(cnp(&srv, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 2, 0x20, 1, 1, 0, 2, 0, 0, &to) == 0);
    HANDLE again = NULL;
    CHECK(cnp(&again, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 2, 0x20, 1, 1, 0, 2, 0, 0, &to) == (LONG)0xC0000022);
    struct { ULONG read_mode, completion; } pi;
    CHECK(qi(srv, &io, &pi, sizeof pi, 23) == 0 && pi.read_mode == 1 && pi.completion == 0);
    WCHAR win[96]; wsprintfW(win, L"\\\\.\\pipe\\titania_nt_%lu", GetCurrentProcessId());
    cli = CreateFileW(win, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE);
    pi.read_mode = 1; pi.completion = 0;
    CHECK(si(cli, &io, &pi, sizeof pi, 23) == 0);
    DWORD state = 0;
    CHECK(GetNamedPipeHandleStateW(cli, &state, NULL, NULL, NULL, NULL, 0) && state == PIPE_READMODE_MESSAGE);
    /* FSCTL_PIPE_PEEK: FILE_PIPE_PEEK_BUFFER with the state, the bytes and the message */
    CHECK(WriteFile(srv, "message", 7, &n, NULL));
    struct { ULONG state, avail, msgs, msglen; char data[4]; } pk;
    CHECK(fsctl(cli, NULL, NULL, NULL, &io, 0x11400C, NULL, 0, &pk, sizeof pk) == (LONG)0x80000005 && io.Information == 20 &&
          pk.state == 3 && pk.avail == 7 && pk.msgs == 1 && pk.msglen == 7 && !memcmp(pk.data, "mess", 4));
    CHECK(ReadFile(cli, b, sizeof b, &n, NULL) && n == 7);
    /* FSCTL_PIPE_WAIT on the directory: the instance is busy, the wait times out */
    struct { LARGE_INTEGER t; ULONG len; BOOLEAN specified; WCHAR name[64]; } wt;
    WCHAR rel[64]; wsprintfW(rel, L"titania_nt_%lu", GetCurrentProcessId());
    wt.t.QuadPart = -1000000; wt.len = (ULONG)wcslen(rel) * 2; wt.specified = TRUE; memcpy(wt.name, rel, wt.len);
    CHECK(fsctl(dir, NULL, NULL, NULL, &io, 0x110018, &wt, 14 + wt.len, NULL, 0) == (LONG)0xC00000B5);   /* STATUS_IO_TIMEOUT */
    /* FSCTL_PIPE_DISCONNECT, then the state; FSCTL_PIPE_LISTEN on a disconnected instance waits for a client */
    CHECK(fsctl(srv, NULL, NULL, NULL, &io, 0x110004, NULL, 0, NULL, 0) == 0);
    CHECK(qi(srv, &io, &local, sizeof local, 24) == 0 && local.state == 1 /* disconnected */);
    CHECK(fsctl(cli, NULL, NULL, NULL, &io, 0x11400C, NULL, 0, &pk, sizeof pk) == (LONG)0xC00000B0);   /* STATUS_PIPE_DISCONNECTED */
    CloseHandle(cli);
    /* not on the directory: STATUS_ILLEGAL_FUNCTION (Wine ntdll pipe.c subtest_empty_name_pipe_operations; 41648048) */
    CHECK(fsctl(dir, NULL, NULL, NULL, &io, 0x110008, NULL, 0, NULL, 0) == (LONG)0xC00000AF);
    CloseHandle(srv);
    ustr(&us, L"\\Device\\NamedPipe\\titania_no_such_pipe");
    CHECK(nopen(&cli, GENERIC_READ | SYNCHRONIZE, &oa, &io, 0, 0x20) == (LONG)0xC0000034);   /* STATUS_OBJECT_NAME_NOT_FOUND */
    CloseHandle(dir);
}

/* GetNamedPipeInfo on what is not a named pipe: an anonymous pipe answers (its read end is the server end of a
 * one-instance byte pipe); a disk file fails with ERROR_INVALID_PARAMETER and leaves the outputs alone (bug: TRUE
 * with made-up sizes, so programs took files for pipes); a handle that is no file object, ERROR_INVALID_HANDLE */
static void test_GetNamedPipeInfo_nonpipe(void)
{
    DWORD flags = 0xdeadbeef, out = 0xdeadbeef, in = 0xdeadbeef, max = 0xdeadbeef;
    HANDLE r, w;
    CHECK(CreatePipe(&r, &w, NULL, 0));
    CHECK(GetNamedPipeInfo(r, &flags, NULL, NULL, &max) && flags == PIPE_SERVER_END && max == 1);
    CHECK(GetNamedPipeInfo(w, &flags, NULL, NULL, &max) && flags == 0 && max == 1);
    CloseHandle(r); CloseHandle(w);
    char path[MAX_PATH]; GetTempPathA(sizeof path, path); strcat(path, "nmpinfo.tmp");
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    flags = out = in = max = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(!GetNamedPipeInfo(f, &flags, &out, &in, &max) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(flags == 0xdeadbeef && out == 0xdeadbeef && in == 0xdeadbeef && max == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!GetNamedPipeInfo(f, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(f);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!GetNamedPipeInfo(ev, &flags, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ev);
    SetLastError(0xdeadbeef);
    CHECK(!GetNamedPipeInfo(NULL, &flags, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetNamedPipeInfo(f, &flags, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);   /* closed */
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* a hang shows how far it got */
    if (argc > 3 && strstr(argv[1], "-child")) return pipe_child(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "child")) {   /* the other process: say hello with our pid */
        HANDLE c = CreateFileW(PIPE_B, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (c == INVALID_HANDLE_VALUE) return 10;
        char msg[32]; DWORD n; snprintf(msg, sizeof msg, "pid %lu", GetCurrentProcessId());
        WriteFile(c, msg, (DWORD)strlen(msg), &n, NULL);
        char reply[16] = { 0 };
        BOOL ok = ReadFile(c, reply, sizeof reply - 1, &n, NULL);
        CloseHandle(c);
        return ok && !strcmp(reply, "bye") ? 0 : 11;
    }

    test_GetNamedPipeInfo_nonpipe();
    /* ---- overlapped message pipe on a completion port ---- */
    HANDLE s = CreateNamedPipeW(PIPE_A, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE);
    CHECK(CreateNamedPipeW(PIPE_A, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_MESSAGE, 1, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_PIPE_BUSY);
    DWORD flags = 0, n;
    CHECK(GetNamedPipeInfo(s, &flags, NULL, NULL, NULL) && flags == (PIPE_SERVER_END | PIPE_TYPE_MESSAGE));
    char tmp[8];
    CHECK(!ReadFile(s, tmp, sizeof tmp, &n, NULL) && GetLastError() == ERROR_PIPE_LISTENING);
    HANDLE port = CreateIoCompletionPort(s, NULL, 0xAB, 0);
    CHECK(port != NULL);
    OVERLAPPED cov = { 0 };
    BOOL r = ConnectNamedPipe(s, &cov);
    CHECK(!r && GetLastError() == ERROR_IO_PENDING);
    go = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, client, NULL, 0, NULL);
    DWORD bytes; ULONG_PTR key; OVERLAPPED *ov;
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 5000) && key == 0xAB && ov == &cov);   /* the connect completed */
    ULONG cpid = 0;
    CHECK(GetNamedPipeClientProcessId(s, &cpid) && cpid == GetCurrentProcessId());

    /* two messages arrive as two reads */
    char buf[64]; OVERLAPPED ro = { 0 };
    for (int i = 0; i < 2; i++) {
        memset(buf, 0, sizeof buf); memset(&ro, 0, sizeof ro);
        r = ReadFile(s, buf, sizeof buf, &n, &ro);
        CHECK(r || GetLastError() == ERROR_IO_PENDING);
        CHECK(GetOverlappedResult(s, &ro, &n, TRUE) && n == 5 && !memcmp(buf, i ? "world" : "hello", 5));
        CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &ro && bytes == 5);
    }
    /* a read with nothing to read pends until the client writes */
    memset(buf, 0, sizeof buf); memset(&ro, 0, sizeof ro);
    CHECK(!ReadFile(s, buf, sizeof buf, &n, &ro) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!HasOverlappedIoCompleted(&ro));
    CHECK(!GetOverlappedResult(s, &ro, &n, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE);
    SetEvent(go);
    CHECK(GetOverlappedResult(s, &ro, &n, TRUE) && n == 4 && !memcmp(buf, "late", 4));
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &ro);
    /* cancel a pending read */
    memset(&ro, 0, sizeof ro);
    CHECK(!ReadFile(s, buf, sizeof buf, &n, &ro) && GetLastError() == ERROR_IO_PENDING);
    CHECK(CancelIoEx(s, &ro));
    CHECK(!GetOverlappedResult(s, &ro, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &ro && GetLastError() == ERROR_OPERATION_ABORTED);
    /* the client goes away: a pending read ends with ERROR_BROKEN_PIPE */
    memset(&ro, 0, sizeof ro);
    CHECK(!ReadFile(s, buf, sizeof buf, &n, &ro) && GetLastError() == ERROR_IO_PENDING);
    SetEvent(go);
    CHECK(!GetOverlappedResult(s, &ro, &n, TRUE) && GetLastError() == ERROR_BROKEN_PIPE);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) || GetLastError() == ERROR_BROKEN_PIPE);
    CHECK(DisconnectNamedPipe(s));
    CloseHandle(s); CloseHandle(port); CloseHandle(go);
    CHECK(CreateFileW(PIPE_A, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!WaitNamedPipeW(PIPE_A, 0) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* a pipe that does not exist fails at once whatever the timeout (bug: it polled for the whole timeout) */
    DWORD t0 = GetTickCount();
    CHECK(!WaitNamedPipeW(PIPE_A, 3000) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(GetTickCount() - t0 < 1000);

    /* ---- synchronous byte pipe ---- */
    HANDLE b = CreateNamedPipeW(PIPE_B, PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE | PIPE_WAIT, PIPE_UNLIMITED_INSTANCES, 0, 0, 0, NULL);
    CHECK(b != INVALID_HANDLE_VALUE);
    th = CreateThread(NULL, 0, byte_client, NULL, 0, NULL);
    r = ConnectNamedPipe(b, NULL);
    CHECK(r || GetLastError() == ERROR_PIPE_CONNECTED);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    char all[8] = { 0 }; DWORD got = 0;
    while (got < 4 && ReadFile(b, all + got, sizeof all - 1 - got, &n, NULL) && n) got += n;
    CHECK(got == 4 && !memcmp(all, "abcd", 4));
    CHECK(!ReadFile(b, all, 4, &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE);
    CHECK(DisconnectNamedPipe(b));
    CloseHandle(b);

    /* ---- a client in another process ---- */
    b = CreateNamedPipeW(PIPE_B, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL);
    CHECK(b != INVALID_HANDLE_VALUE);
    char self[MAX_PATH], cmd[MAX_PATH + 16]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    r = ConnectNamedPipe(b, NULL);
    CHECK(r || GetLastError() == ERROR_PIPE_CONNECTED);
    memset(buf, 0, sizeof buf);
    CHECK(ReadFile(b, buf, sizeof buf - 1, &n, NULL));
    char expect[32]; snprintf(expect, sizeof expect, "pid %lu", pi.dwProcessId);
    CHECK(!strcmp(buf, expect));
    CHECK(GetNamedPipeClientProcessId(b, &cpid) && cpid == pi.dwProcessId);
    CHECK(WriteFile(b, "bye", 3, &n, NULL));
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CloseHandle(b);

    printf("many_pending\n"); test_many_pending();
    printf("immediate_failure\n"); test_immediate_failure();
    test_event_reset();
    test_peek_anonymous();
    printf("connect_gone\n"); test_connect_gone_client();
    printf("close_cancels\n"); test_close_cancels();
    test_cancel_reused_handle();
    test_cancelio_thread();
    test_cancel_ready_race();
    printf("disconnect_reuse\n"); test_disconnect_reuse();
    printf("connect_then_read\n"); test_connect_then_read();
    printf("close_after_completion\n"); test_close_after_completion();
    printf("event_after_result\n"); test_event_after_result();
    printf("client_pid_after_connect\n"); test_client_pid_after_connect();
    printf("message_reads\n"); test_message_reads();
    printf("instances\n"); test_instances();
    printf("states\n"); test_states();
    printf("peek_during_read\n"); test_peek_during_read();
    printf("flush\n"); test_flush();
    printf("transact\n"); test_transact();
    printf("transact_disconnect\n"); test_transact_disconnect();
    printf("unread_disconnect\n"); test_unread_disconnect();
    printf("disconnect_then_close\n"); test_disconnect_then_close();
    printf("cross_process_instances\n"); test_cross_process_instances();
    printf("nt_layer\n"); test_nt_layer();
    if (!fails) printf("PIPE OK\n");
    return fails;
}
