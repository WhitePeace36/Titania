/* I/O completion ports: posting, overlapped file I/O packets, notification modes, job messages. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include "test_hooks.h"
#ifndef STATUS_USER_APC
#define STATUS_USER_APC ((LONG)0xC0)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((LONG)0xC0000008)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((LONG)0xC000000D)
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HANDLE port;
static DWORD WINAPI poster(void *arg) { Sleep(100); PostQueuedCompletionStatus(port, 42, (ULONG_PTR)arg, NULL); return 0; }

/* ---- overlapped file I/O that may pend (io_uring: cold data, or TITANIA_IO_URING=always) ---- */

/* start an overlapped transfer and wait for it; returns the GetOverlappedResult outcome */
static BOOL ov_io(HANDLE f, void *buf, DWORD n, DWORD off, BOOL write, DWORD *done, DWORD *err, int *pended)
{
    OVERLAPPED o = { 0 }; o.Offset = off; o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD d = 0;
    BOOL ok = write ? WriteFile(f, buf, n, &d, &o) : ReadFile(f, buf, n, &d, &o);
    *err = ok ? 0 : GetLastError();
    if (pended) *pended = !ok && *err == ERROR_IO_PENDING;
    if (!ok && *err == ERROR_IO_PENDING) {
        CHECK(WaitForSingleObject(o.hEvent, 10000) == WAIT_OBJECT_0);
        ok = GetOverlappedResult(f, &o, &d, TRUE);
        *err = ok ? 0 : GetLastError();
    }
    *done = d;
    CloseHandle(o.hEvent);
    return ok;
}

static volatile LONG ex_calls; static DWORD ex_err, ex_bytes; static OVERLAPPED *ex_ov;
static void WINAPI ex_done(DWORD err, DWORD bytes, OVERLAPPED *o) { ex_err = err; ex_bytes = bytes; ex_ov = o; InterlockedIncrement(&ex_calls); }

static void test_async_files(void)
{
    static unsigned char wbuf[1 << 20], rbuf[1 << 20];
    for (int i = 0; i < (int)sizeof wbuf; i++) wbuf[i] = (unsigned char)(i * 7 + (i >> 9));
    HANDLE f = CreateFileA("iocp_async.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    DWORD done, err; int pended;
    /* writes and reads in 64 KiB pieces, completed by event and GetOverlappedResult */
    int ok = 1;
    for (DWORD off = 0; off < sizeof wbuf; off += 65536)
        if (!ov_io(f, wbuf + off, 65536, off, TRUE, &done, &err, NULL) || done != 65536) ok = 0;
    CHECK(ok);
    ok = 1;
    for (DWORD off = 0; off < sizeof rbuf; off += 65536)
        if (!ov_io(f, rbuf + off, 65536, off, FALSE, &done, &err, NULL) || done != 65536) ok = 0;
    CHECK(ok && !memcmp(wbuf, rbuf, sizeof wbuf));
    /* a read across the end is short; at the end it fails with ERROR_HANDLE_EOF (at once or on completion) */
    CHECK(ov_io(f, rbuf, 4096, sizeof wbuf - 100, FALSE, &done, &err, NULL) && done == 100 && !memcmp(rbuf, wbuf + sizeof wbuf - 100, 100));
    CHECK(!ov_io(f, rbuf, 4096, sizeof wbuf + 4096, FALSE, &done, &err, &pended) && err == ERROR_HANDLE_EOF && done == 0 && pended);

    /* 16 reads in flight on a completion port: every packet arrives with its key and size */
    HANDLE p = CreateIoCompletionPort(f, NULL, 0xA5, 0);
    CHECK(p != NULL);
    OVERLAPPED ovs[16]; static unsigned char bufs[16][32768];
    int started = 1;
    for (int i = 0; i < 16; i++) {
        memset(&ovs[i], 0, sizeof ovs[i]); ovs[i].Offset = (DWORD)(i * 65536 + 1000);
        if (!ReadFile(f, bufs[i], 32768, NULL, &ovs[i]) && GetLastError() != ERROR_IO_PENDING) started = 0;
    }
    CHECK(started);
    int got = 0, data_ok = 1;
    for (int i = 0; i < 16; i++) {
        DWORD b; ULONG_PTR k; OVERLAPPED *o;
        if (!GetQueuedCompletionStatus(p, &b, &k, &o, 10000) || k != 0xA5 || b != 32768) continue;
        int idx = (int)(o - ovs);
        if (idx < 0 || idx >= 16 || memcmp(bufs[idx], wbuf + idx * 65536 + 1000, 32768)) data_ok = 0;
        got++;
    }
    CHECK(got == 16 && data_ok);
    DWORD b; ULONG_PTR k; OVERLAPPED *o;
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 0) && GetLastError() == WAIT_TIMEOUT);   /* exactly one packet each */
    /* io_uring burst I/O exceeding SQ (256) and CQ (512) ring capacity: must never deadlock (audit Critical #3) */
    {
        enum { NBURST = 600 };
        OVERLAPPED *bovs = (OVERLAPPED *)calloc(NBURST, sizeof *bovs);
        unsigned char *bbufs = (unsigned char *)malloc(NBURST * 512);
        CHECK(bovs && bbufs);
        if (bovs && bbufs) {
            int bstart = 1;
            for (int i = 0; i < NBURST; i++) {
                bovs[i].Offset = (DWORD)((i * 1024) % (sizeof wbuf - 512));
                if (!ReadFile(f, bbufs + i * 512, 512, NULL, &bovs[i]) && GetLastError() != ERROR_IO_PENDING) bstart = 0;
            }
            CHECK(bstart);
            int bgot = 0, bdata = 1;
            for (int i = 0; i < NBURST; i++) {
                DWORD nb; ULONG_PTR bk; OVERLAPPED *bo;
                if (!GetQueuedCompletionStatus(p, &nb, &bk, &bo, 15000) || bk != 0xA5 || nb != 512) break;
                int idx = (int)(bo - bovs);
                if (idx < 0 || idx >= NBURST || memcmp(bbufs + idx * 512, wbuf + bovs[idx].Offset, 512)) bdata = 0;
                bgot++;
            }
            CHECK(bgot == NBURST && bdata);
        }
        free(bbufs); free(bovs);
    }
    /* the end of file arrives as a failed packet */
    OVERLAPPED eo = { 0 }; eo.Offset = sizeof wbuf * 2;
    BOOL r = ReadFile(f, rbuf, 100, NULL, &eo);
    CHECK(!r && GetLastError() == ERROR_IO_PENDING);
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 10000) && o == &eo && GetLastError() == ERROR_HANDLE_EOF);

    /* CancelIoEx: a pending read ends cancelled or completed; nothing pending: ERROR_NOT_FOUND */
    OVERLAPPED co = { 0 }; co.Offset = 4096;
    r = ReadFile(f, rbuf, 65536, NULL, &co);
    DWORD e = r ? 0 : GetLastError();
    if (e == ERROR_IO_PENDING) {
        CancelIoEx(f, &co);
        BOOL res = GetOverlappedResult(f, &co, &done, TRUE);
        CHECK(res ? done == 65536 : GetLastError() == ERROR_OPERATION_ABORTED);
    } else CHECK(r);
    while (GetQueuedCompletionStatus(p, &b, &k, &o, 100) || o) {}   /* drop its packet */
    SetLastError(0xdeadbeef); CHECK(!CancelIoEx(f, &co) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!CancelIoEx((HANDLE)0xdeadbee0, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(CancelIo(f));
    CloseHandle(p);
    CloseHandle(f);

    /* ReadFileEx/WriteFileEx: the routine runs as an APC in an alertable wait, never before;
     * hEvent is the program's (bug: the routine was called before ReadFileEx returned, and
     * hEvent was signaled as an event) */
    f = CreateFileA("iocp_ex.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    OVERLAPPED xo = { 0 }; xo.hEvent = (HANDLE)0x1234;   /* program data */
    ex_calls = 0;
    CHECK(WriteFileEx(f, wbuf, 8192, &xo, ex_done));
    CHECK(ex_calls == 0);
    while (ex_calls == 0 && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION) {}
    CHECK(ex_calls == 1 && ex_err == 0 && ex_bytes == 8192 && ex_ov == &xo && xo.hEvent == (HANDLE)0x1234);
    memset(rbuf, 0, 8192); memset(&xo, 0, sizeof xo); xo.Offset = 4096; ex_calls = 0;
    CHECK(ReadFileEx(f, rbuf, 8192, &xo, ex_done));
    CHECK(ex_calls == 0);
    while (ex_calls == 0 && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION) {}
    CHECK(ex_calls == 1 && ex_err == 0 && ex_bytes == 4096 && !memcmp(rbuf, wbuf + 4096, 4096));   /* short: the file is 8 KiB */
    /* failures: no APC queued */
    memset(&xo, 0, sizeof xo); xo.Offset = 1 << 20; ex_calls = 0;
    BOOL er = ReadFileEx(f, rbuf, 100, &xo, ex_done);   /* past the end: the routine gets ERROR_HANDLE_EOF */
    CHECK(er);
    while (ex_calls == 0 && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION) {}
    CHECK(ex_calls == 1 && ex_err == ERROR_HANDLE_EOF && ex_bytes == 0);
    SetLastError(0xdeadbeef); CHECK(!ReadFileEx((HANDLE)0xdeadbee0, rbuf, 100, &xo, ex_done) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!ReadFileEx(f, rbuf, 100, NULL, ex_done) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SleepEx(0, TRUE) == 0);
    CloseHandle(f);

    /* a handle without FILE_FLAG_OVERLAPPED stays synchronous: the call itself returns the data */
    f = CreateFileA("iocp_sync.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    OVERLAPPED so = { 0 };
    CHECK(WriteFile(f, wbuf, 4096, &done, &so) && done == 4096);
    memset(&so, 0, sizeof so); memset(rbuf, 0, 4096);
    CHECK(ReadFile(f, rbuf, 4096, &done, &so) && done == 4096 && !memcmp(rbuf, wbuf, 4096));
    CloseHandle(f);
}

/* closing the last handle of a port wakes the threads waiting on it with ERROR_ABANDONED_WAIT_0
 * (bug: they slept for ever, the port object kept alive by their own references) */
static HANDLE close_port; static volatile LONG close_ready;
static DWORD WINAPI port_waiter(void *arg)
{
    DWORD b; ULONG_PTR k; OVERLAPPED *o = (OVERLAPPED *)1;
    InterlockedIncrement(&close_ready);
    SetLastError(0);
    BOOL r = arg ? FALSE : GetQueuedCompletionStatus(close_port, &b, &k, &o, 5000);
    if (arg) { OVERLAPPED_ENTRY e[2]; ULONG n = 9; r = GetQueuedCompletionStatusEx(close_port, e, 2, &n, 5000, FALSE); if (n) return 98; o = NULL; }
    return !r && GetLastError() == ERROR_ABANDONED_WAIT_0 && o == NULL ? 0 : 99;
}
static void test_close_port(void)
{
    for (int ex = 0; ex < 2; ex++) {
        close_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        close_ready = 0;
        HANDLE th = CreateThread(NULL, 0, port_waiter, (void *)(ULONG_PTR)ex, 0, NULL);
        while (!close_ready) Sleep(1);
        Sleep(50);
        CHECK(CloseHandle(close_port));
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
        DWORD code = 1; GetExitCodeThread(th, &code);
        CHECK(code == 0);
        CloseHandle(th);
    }
    /* one of two handles: the waiter keeps waiting */
    close_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    HANDLE dup; CHECK(DuplicateHandle(GetCurrentProcess(), close_port, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CloseHandle(close_port);
    DWORD b; ULONG_PTR k; OVERLAPPED *o;
    CHECK(!GetQueuedCompletionStatus(dup, &b, &k, &o, 20) && GetLastError() == WAIT_TIMEOUT);
    CHECK(PostQueuedCompletionStatus(dup, 1, 2, NULL) && GetQueuedCompletionStatus(dup, &b, &k, &o, 0) && k == 2);
    CloseHandle(dup);
}

/* Alertable GetQueuedCompletionStatusEx: queued packets come first; with none, queued APCs run and
 * it fails with WAIT_IO_COMPLETION, also when the APC comes while it sleeps; non-alertable waits
 * leave APCs queued (bug: the port waited on a condition variable, so APCs never ran and an
 * alertable wait never returned WAIT_IO_COMPLETION) */
static volatile LONG apc_runs;
static void CALLBACK count_apc(ULONG_PTR p) { (void)p; InterlockedIncrement(&apc_runs); }
static HANDLE apc_target;
static DWORD WINAPI apc_later(void *p) { (void)p; Sleep(100); QueueUserAPC(count_apc, apc_target, 0); return 0; }
static void test_alertable(void)
{
    HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    OVERLAPPED_ENTRY e[4]; ULONG n; OVERLAPPED ov;
    apc_runs = 0;
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 0));
    /* not alertable: the APC stays queued */
    n = 9; SetLastError(0);
    CHECK(!GetQueuedCompletionStatusEx(p, e, 4, &n, 0, FALSE) && GetLastError() == WAIT_TIMEOUT && n == 0 && apc_runs == 0);
    n = 9; SetLastError(0);
    CHECK(!GetQueuedCompletionStatusEx(p, e, 4, &n, 20, FALSE) && GetLastError() == WAIT_TIMEOUT && n == 0 && apc_runs == 0);
    /* a packet is there: it comes first, the APC still waits */
    CHECK(PostQueuedCompletionStatus(p, 5, 6, &ov));
    n = 0;
    CHECK(GetQueuedCompletionStatusEx(p, e, 4, &n, 0, TRUE) && n == 1 && e[0].lpCompletionKey == 6 && e[0].lpOverlapped == &ov && e[0].dwNumberOfBytesTransferred == 5 && apc_runs == 0);
    /* nothing queued: the APC runs, WAIT_IO_COMPLETION (timeout 0 and INFINITE alike) */
    n = 9; SetLastError(0);
    CHECK(!GetQueuedCompletionStatusEx(p, e, 4, &n, 0, TRUE) && GetLastError() == WAIT_IO_COMPLETION && n == 0 && apc_runs == 1);
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 0));
    n = 9; SetLastError(0);
    CHECK(!GetQueuedCompletionStatusEx(p, e, 4, &n, INFINITE, TRUE) && GetLastError() == WAIT_IO_COMPLETION && n == 0 && apc_runs == 2);
    /* an APC queued by another thread while this one sleeps on the port */
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &apc_target, 0, FALSE, DUPLICATE_SAME_ACCESS);
    HANDLE th = CreateThread(NULL, 0, apc_later, NULL, 0, NULL);
    n = 9; SetLastError(0);
    DWORD t0 = GetTickCount();
    CHECK(!GetQueuedCompletionStatusEx(p, e, 4, &n, 5000, TRUE) && GetLastError() == WAIT_IO_COMPLETION && n == 0 && apc_runs == 3);
    CHECK(GetTickCount() - t0 < 4000);
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    /* non-alertable sleep: the APC does not end it; it runs at the next alertable wait */
    th = CreateThread(NULL, 0, apc_later, NULL, 0, NULL);
    n = 9; SetLastError(0);
    CHECK(!GetQueuedCompletionStatusEx(p, e, 4, &n, 300, FALSE) && GetLastError() == WAIT_TIMEOUT && apc_runs == 3);
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && apc_runs == 4);
    CloseHandle(apc_target);
    /* several packets in one call */
    for (int i = 0; i < 3; i++) PostQueuedCompletionStatus(p, i, 10 + i, NULL);
    n = 0;
    CHECK(GetQueuedCompletionStatusEx(p, e, 2, &n, 0, TRUE) && n == 2 && e[0].lpCompletionKey == 10 && e[1].lpCompletionKey == 11);
    CHECK(GetQueuedCompletionStatusEx(p, e, 4, &n, 0, TRUE) && n == 1 && e[0].lpCompletionKey == 12);
    /* failures */
    SetLastError(0); CHECK(!GetQueuedCompletionStatusEx(p, e, 0, &n, 0, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!GetQueuedCompletionStatusEx((HANDLE)0xdeadbee0, e, 1, &n, 0, TRUE) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(p);
}

/* NtRemoveIoCompletion(Ex): packets, STATUS_TIMEOUT, STATUS_USER_APC for an alertable wait with an APC */
typedef struct { ULONG_PTR CompletionKey, CompletionValue; IO_STATUS_BLOCK IoStatusBlock; } FIOCI;
static DWORD WINAPI post_later(void *p) { Sleep(100); PostQueuedCompletionStatus(p, 0, 77, NULL); return 0; }
static void test_nt_remove(void)
{
    LONG (WINAPI *pNtSetIoCompletion)(HANDLE, ULONG_PTR, void *, LONG, ULONG_PTR) =
        (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetIoCompletion");
    LONG (WINAPI *pNtRemoveIoCompletion)(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK *, LARGE_INTEGER *) =
        (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtRemoveIoCompletion");
    LONG (WINAPI *pNtRemoveIoCompletionEx)(HANDLE, FIOCI *, ULONG, ULONG *, LARGE_INTEGER *, BOOLEAN) =
        (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtRemoveIoCompletionEx");
    CHECK(pNtSetIoCompletion && pNtRemoveIoCompletion && pNtRemoveIoCompletionEx);
    if (!pNtSetIoCompletion || !pNtRemoveIoCompletion || !pNtRemoveIoCompletionEx) return;
    HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    LARGE_INTEGER zero = { 0 }, short_to; short_to.QuadPart = -200000;   /* 20 ms */
    ULONG_PTR key; void *ctx; IO_STATUS_BLOCK io; FIOCI fi[4]; ULONG n;
    CHECK(pNtRemoveIoCompletion(p, &key, &ctx, &io, &zero) == STATUS_TIMEOUT);
    CHECK(pNtRemoveIoCompletion(p, &key, &ctx, &io, &short_to) == STATUS_TIMEOUT);
    PostQueuedCompletionStatus(p, 33, 44, (OVERLAPPED *)0x55);
    CHECK(pNtRemoveIoCompletion(p, &key, &ctx, &io, &zero) == 0 && key == 44 && ctx == (void *)0x55 && io.Information == 33 && io.Status == 0);
    PostQueuedCompletionStatus(p, 1, 2, NULL); PostQueuedCompletionStatus(p, 3, 4, NULL);
    n = 0;
    CHECK(pNtRemoveIoCompletionEx(p, fi, 4, &n, &zero, FALSE) == 0 && n == 2 && fi[0].CompletionKey == 2 && fi[1].CompletionKey == 4 && fi[1].IoStatusBlock.Information == 3);
    CHECK(pNtRemoveIoCompletionEx(p, fi, 4, &n, &zero, FALSE) == STATUS_TIMEOUT && n == 0);
    apc_runs = 0;
    QueueUserAPC(count_apc, GetCurrentThread(), 0);
    CHECK(pNtRemoveIoCompletionEx(p, fi, 4, &n, &short_to, FALSE) == STATUS_TIMEOUT && apc_runs == 0);
    CHECK(pNtRemoveIoCompletionEx(p, fi, 4, &n, NULL, TRUE) == STATUS_USER_APC && n == 0 && apc_runs == 1);
    CHECK(pNtRemoveIoCompletionEx((HANDLE)0xdeadbee0, fi, 4, &n, &zero, FALSE) == STATUS_INVALID_HANDLE);
    CHECK(pNtRemoveIoCompletionEx(p, fi, 0, &n, &zero, FALSE) == STATUS_INVALID_PARAMETER);
    CHECK(pNtRemoveIoCompletion((HANDLE)0xdeadbee0, &key, &ctx, &io, &zero) == STATUS_INVALID_HANDLE);
    /* Pseudo-handles (-1, -2, -4, -5, -6) and non-IOCP handles return STATUS_OBJECT_TYPE_MISMATCH (0xC0000024) */
    {
        LONG (WINAPI *pNtCancelIoFile)(HANDLE, IO_STATUS_BLOCK *) =
            (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCancelIoFile");
        LONG (WINAPI *pNtCancelIoFileEx)(HANDLE, IO_STATUS_BLOCK *, IO_STATUS_BLOCK *) =
            (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCancelIoFileEx");
        LONG (WINAPI *pNtCancelSynchronousIoFile)(HANDLE, void *, IO_STATUS_BLOCK *) =
            (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCancelSynchronousIoFile");
        HANDLE phs[] = { (HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-2, (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-5, (HANDLE)(INT_PTR)-6 };
        for (int pi = 0; pi < 5; pi++) {
            CHECK(pNtSetIoCompletion(phs[pi], 1, NULL, 0, 0) == (LONG)0xC0000024);
            CHECK(pNtRemoveIoCompletion(phs[pi], &key, &ctx, &io, &zero) == (LONG)0xC0000024);
            CHECK(pNtRemoveIoCompletionEx(phs[pi], fi, 1, &n, &zero, FALSE) == (LONG)0xC0000024);
            if (pNtCancelIoFile) CHECK(pNtCancelIoFile(phs[pi], &io) == (LONG)0xC0000024);
            if (pNtCancelIoFileEx) CHECK(pNtCancelIoFileEx(phs[pi], NULL, &io) == (LONG)0xC0000024);
            if (pNtCancelSynchronousIoFile && phs[pi] != (HANDLE)(INT_PTR)-2)
                CHECK(pNtCancelSynchronousIoFile(phs[pi], NULL, &io) == (LONG)0xC0000024);
        }
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(ev != NULL);
        if (ev) {
            CHECK(pNtSetIoCompletion(ev, 1, NULL, 0, 0) == (LONG)0xC0000024);
            CHECK(pNtRemoveIoCompletion(ev, &key, &ctx, &io, &zero) == (LONG)0xC0000024);
            CHECK(pNtRemoveIoCompletionEx(ev, fi, 1, &n, &zero, FALSE) == (LONG)0xC0000024);
            if (pNtCancelSynchronousIoFile) CHECK(pNtCancelSynchronousIoFile(ev, NULL, &io) == (LONG)0xC0000024);
            CloseHandle(ev);
        }
    }
    /* an absolute timeout waits until then (bug, audit2 9.14: any absolute time timed out at once); a past one and
     * the absolute 0 at once */
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    LARGE_INTEGER abs_to; abs_to.QuadPart = (LONGLONG)(((ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime) + 1500000);   /* +150 ms */
    DWORD t0 = GetTickCount();
    CHECK(pNtRemoveIoCompletion(p, &key, &ctx, &io, &abs_to) == STATUS_TIMEOUT);
    DWORD dt = GetTickCount() - t0;
    CHECK(dt >= 120 && dt < 2000);
    t0 = GetTickCount();
    CHECK(pNtRemoveIoCompletionEx(p, fi, 4, &n, &abs_to, FALSE) == STATUS_TIMEOUT && n == 0);   /* (now past) */
    abs_to.QuadPart = 1;
    CHECK(pNtRemoveIoCompletion(p, &key, &ctx, &io, &abs_to) == STATUS_TIMEOUT);
    CHECK(GetTickCount() - t0 < 100);
    /* INT64_MIN ("forever", -INT64_MIN overflowed) and INT64_MAX block until a packet comes */
    LARGE_INTEGER forever[2]; forever[0].QuadPart = (LONGLONG)0x8000000000000000ULL; forever[1].QuadPart = 0x7FFFFFFFFFFFFFFFLL;
    for (int i = 0; i < 2; i++) {
        HANDLE th = CreateThread(NULL, 0, post_later, p, 0, NULL);
        t0 = GetTickCount();
        CHECK(pNtRemoveIoCompletion(p, &key, &ctx, &io, &forever[i]) == 0 && key == 77);
        dt = GetTickCount() - t0;
        CHECK(dt >= 80);   /* waited for post_later's packet */
        WaitForSingleObject(th, 5000); CloseHandle(th);
    }
    /* Fault-safe probing of timeout & output pointers BEFORE dequeuing packets */
    {
        const LARGE_INTEGER *bad_to = (const LARGE_INTEGER *)(INT_PTR)-10000;
        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        CHECK(ro != NULL);
        PostQueuedCompletionStatus(p, 91, 92, (OVERLAPPED *)0x93);
        CHECK(pNtRemoveIoCompletion(p, &key, &ctx, &io, (LARGE_INTEGER *)bad_to) == (LONG)0xC0000005);
        CHECK(pNtRemoveIoCompletion(p, (ULONG_PTR *)(ULONG_PTR)0x100, &ctx, &io, &zero) == (LONG)0xC0000005);
        if (ro) {
            CHECK(pNtRemoveIoCompletion(p, (ULONG_PTR *)ro, &ctx, &io, &zero) == (LONG)0xC0000005);
            CHECK(pNtRemoveIoCompletion(p, &key, (void **)ro, &io, &zero) == (LONG)0xC0000005);
            CHECK(pNtRemoveIoCompletion(p, &key, &ctx, (IO_STATUS_BLOCK *)ro, &zero) == (LONG)0xC0000005);
        }
        CHECK(pNtRemoveIoCompletion(p, &key, &ctx, &io, &zero) == 0 && key == 92 && ctx == (void *)0x93 && io.Information == 91);

        PostQueuedCompletionStatus(p, 94, 95, (OVERLAPPED *)0x96);
        CHECK(pNtRemoveIoCompletionEx(p, fi, 4, &n, (LARGE_INTEGER *)bad_to, FALSE) == (LONG)0xC0000005);
        CHECK(pNtRemoveIoCompletionEx(p, NULL, 4, &n, &zero, FALSE) == (LONG)0xC0000005);
        CHECK(pNtRemoveIoCompletionEx(p, fi, 4, NULL, &zero, FALSE) == (LONG)0xC0000005);
        if (ro) {
            CHECK(pNtRemoveIoCompletionEx(p, (FIOCI *)ro, 1, &n, &zero, FALSE) == (LONG)0xC0000005);
            CHECK(pNtRemoveIoCompletionEx(p, fi, 1, (ULONG *)ro, &zero, FALSE) == (LONG)0xC0000005);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        n = 0;
        CHECK(pNtRemoveIoCompletionEx(p, fi, 4, &n, &zero, FALSE) == 0 && n == 1 && fi[0].CompletionKey == 95 && fi[0].IoStatusBlock.Information == 94);

        /* M1: PAGE_GUARD output buffers return STATUS_GUARD_PAGE_VIOLATION (0x80000001) without dequeuing,
         * and consume the guard page so a retry succeeds; kernel-space output pointers fail without faulting. */
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(gp != NULL);
        if (gp) {
            DWORD oldp = 0;
            PostQueuedCompletionStatus(p, 97, 98, (OVERLAPPED *)0x99);
            CHECK(pNtRemoveIoCompletion(p, (ULONG_PTR *)(INT_PTR)-10000, &ctx, &io, &zero) == (LONG)0xC0000005);
            CHECK(VirtualProtect(gp, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
            CHECK(pNtRemoveIoCompletion(p, (ULONG_PTR *)gp, &ctx, &io, &zero) == (LONG)0x80000001);
            CHECK(pNtRemoveIoCompletion(p, (ULONG_PTR *)gp, &ctx, &io, &zero) == 0 && *(ULONG_PTR *)gp == 98 && ctx == (void *)0x99 && io.Information == 97);

            /* Multi-page info straddling into PAGE_GUARD on page 1 */
            PostQueuedCompletionStatus(p, 101, 102, (OVERLAPPED *)0x103);
            CHECK(VirtualProtect(gp + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
            FIOCI *gfi = (FIOCI *)(gp + 0x1000 - sizeof(FIOCI));
            n = 0;
            CHECK(pNtRemoveIoCompletionEx(p, gfi, 2, &n, &zero, FALSE) == (LONG)0x80000001);
            CHECK(pNtRemoveIoCompletionEx(p, gfi, 2, &n, &zero, FALSE) == 0 && n == 1 && gfi[0].CompletionKey == 102 && gfi[0].IoStatusBlock.Information == 101);
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }
    CloseHandle(p);
}

/* two threads waiting on a port: the one that started waiting last gets the first packet (LIFO, as
 * Windows: the hot thread keeps running) */
static HANDLE lifo_port; static volatile LONG lifo_order[2], lifo_n;
static DWORD WINAPI lifo_waiter(void *arg)
{
    DWORD b; ULONG_PTR k; OVERLAPPED *o;
    if (!GetQueuedCompletionStatus(lifo_port, &b, &k, &o, 5000)) return 1;
    lifo_order[InterlockedIncrement(&lifo_n) - 1] = (LONG)(ULONG_PTR)arg * 10 + (LONG)k;
    return 0;
}
static void test_lifo(void)
{
    lifo_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    lifo_n = 0;
    HANDLE a = CreateThread(NULL, 0, lifo_waiter, (void *)1, 0, NULL);
    Sleep(100);
    HANDLE b = CreateThread(NULL, 0, lifo_waiter, (void *)2, 0, NULL);
    Sleep(100);
    PostQueuedCompletionStatus(lifo_port, 0, 1, NULL);
    Sleep(100);
    PostQueuedCompletionStatus(lifo_port, 0, 2, NULL);
    WaitForSingleObject(a, 5000); WaitForSingleObject(b, 5000);
    CHECK(lifo_n == 2 && lifo_order[0] == 21 && lifo_order[1] == 12);   /* thread 2 took packet 1 */
    CloseHandle(a); CloseHandle(b); CloseHandle(lifo_port);
}

/* ---- overlapped file I/O on tmpfs (/dev/shm), whatever file system the build lives on ----
 * Bug: tmpfs has no RWF_NOWAIT for reads (EOPNOTSUPP), and io_uring's file path then sent every
 * read to the ring: an overlapped ReadFile of data just written returned ERROR_IO_PENDING on tmpfs
 * while btrfs/ext4 completed it at once (main's check below failed when the tests ran on tmpfs). */
static void test_tmpfs_files(void)
{
    if (GetFileAttributesA("Z:\\dev\\shm") == INVALID_FILE_ATTRIBUTES) { printf("no /dev/shm: tmpfs checks skipped\n"); return; }
    char path[MAX_PATH]; snprintf(path, sizeof path, "Z:\\dev\\shm\\titania-iocp-%lu.bin", GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f == INVALID_HANDLE_VALUE) return;
    HANDLE p = CreateIoCompletionPort(f, NULL, 0x7F5, 0);
    CHECK(p != NULL);
    DWORD done, b; ULONG_PTR k; OVERLAPPED *o;
    /* the sequence that failed: a write at offset 10, then a read of it */
    OVERLAPPED wo = { 0 }; wo.Offset = 10;
    CHECK(WriteFile(f, "completion", 10, &done, &wo) && done == 10);
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && k == 0x7F5 && o == &wo && b == 10);
    char buf[128] = { 0 }; OVERLAPPED ro = { 0 }; ro.Offset = 10; done = 0;
    SetLastError(0xdeadbeef);
    BOOL r = ReadFile(f, buf, 10, &done, &ro);
    if (!r) printf("tmpfs ReadFile: FALSE, error %lu\n", GetLastError());
    CHECK(r && done == 10 && !memcmp(buf, "completion", 10));   /* the tmpfs bug: FALSE, ERROR_IO_PENDING */
    CHECK(ro.Internal == 0 && ro.InternalHigh == 10);
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && o == &ro && b == 10);
    /* across the end: short, at once; NULL byte count is allowed with an OVERLAPPED */
    memset(&ro, 0, sizeof ro); ro.Offset = 15; memset(buf, 0, sizeof buf);
    CHECK(ReadFile(f, buf, sizeof buf, NULL, &ro) && !memcmp(buf, "etion", 5) && ro.InternalHigh == 5);
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && o == &ro && b == 5);
    /* at the end: pending, the packet carries ERROR_HANDLE_EOF (as on every file system) */
    OVERLAPPED eo = { 0 }; eo.Offset = 20; done = 7;
    CHECK(!ReadFile(f, buf, 4, &done, &eo) && GetLastError() == ERROR_IO_PENDING && done == 0);
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && o == &eo && GetLastError() == ERROR_HANDLE_EOF);
    eo.Offset = 0; eo.OffsetHigh = 1;   /* far past the end (4 GiB) */
    CHECK(!ReadFile(f, buf, 4, &done, &eo) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && o == &eo && GetLastError() == ERROR_HANDLE_EOF);
    /* zero bytes: TRUE at once and a packet */
    memset(&ro, 0, sizeof ro); done = 7;
    CHECK(ReadFile(f, buf, 0, &done, &ro) && done == 0);
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && o == &ro && b == 0);
    /* a bad buffer fails at once with ERROR_NOACCESS and queues nothing */
    memset(&ro, 0, sizeof ro); ro.Offset = 10;
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(f, (void *)(ULONG_PTR)16, 10, &done, &ro) && GetLastError() == ERROR_NOACCESS);
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 50) && GetLastError() == WAIT_TIMEOUT && o == NULL);
    memset(&wo, 0, sizeof wo); wo.Offset = 10;
    SetLastError(0xdeadbeef);
    CHECK(!WriteFile(f, (const void *)(ULONG_PTR)16, 10, &done, &wo) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 50) && GetLastError() == WAIT_TIMEOUT && o == NULL);
    /* a hole (never written) reads as zeros, at once */
    OVERLAPPED ho = { 0 }; ho.Offset = 1 << 20;
    CHECK(WriteFile(f, "z", 1, &done, &ho) && done == 1);
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && o == &ho);
    static char big[1 << 20], big2[1 << 20];
    memset(big, 0x55, 4096); memset(&ro, 0, sizeof ro); ro.Offset = 65536;
    CHECK(ReadFile(f, big, 4096, &done, &ro) && done == 4096 && big[0] == 0 && big[4095] == 0);
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && o == &ro && b == 4096);
    /* 1 MiB written and read back in one call each: both complete at once */
    for (int i = 0; i < (int)sizeof big; i++) big[i] = (char)(i * 13 + (i >> 11));
    memset(&wo, 0, sizeof wo); wo.Offset = 4096;
    CHECK(WriteFile(f, big, sizeof big, &done, &wo) && done == sizeof big);
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && o == &wo && b == sizeof big);
    memset(&ro, 0, sizeof ro); ro.Offset = 4096;
    CHECK(ReadFile(f, big2, sizeof big2, &done, &ro) && done == sizeof big2 && !memcmp(big, big2, sizeof big));
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 1000) && o == &ro && b == sizeof big2);
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 0) && GetLastError() == WAIT_TIMEOUT);   /* one packet each */
    /* ReadFileEx: the routine runs in an alertable wait with the data */
    OVERLAPPED xo = { 0 }; xo.Offset = 10; memset(buf, 0, sizeof buf); ex_calls = 0;
    CHECK(ReadFileEx(f, buf, 10, &xo, ex_done));
    CHECK(ex_calls == 0);
    while (ex_calls == 0 && SleepEx(5000, TRUE) == WAIT_IO_COMPLETION) {}
    CHECK(ex_calls == 1 && ex_err == 0 && ex_bytes == 10 && ex_ov == &xo && !memcmp(buf, "completion", 10));
    CloseHandle(f);
    CloseHandle(p);
    CHECK(GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES);   /* FILE_FLAG_DELETE_ON_CLOSE */
}

/* ---- a port is a waitable object: signaled while packets are queued; the wait takes none. Bug: always signaled,
 * so DirectStorage's worker (WaitForMultipleObjects on its port and events, then a zero-timeout dequeue) spun ---- */
static HANDLE wport;
static DWORD WINAPI wport_poster(void *arg) { (void)arg; Sleep(100); PostQueuedCompletionStatus(wport, 5, 77, NULL); return 0; }
static void test_waitable_port(void)
{
    wport = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(wport != NULL);
    DWORD b; ULONG_PTR k; OVERLAPPED *o;
    CHECK(WaitForSingleObject(wport, 0) == WAIT_TIMEOUT);           /* empty */
    CHECK(WaitForSingleObject(wport, 30) == WAIT_TIMEOUT);
    CHECK(PostQueuedCompletionStatus(wport, 1, 11, NULL));
    CHECK(WaitForSingleObject(wport, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(wport, 0) == WAIT_OBJECT_0);          /* still queued: a wait does not take it */
    CHECK(GetQueuedCompletionStatus(wport, &b, &k, &o, 0) && k == 11 && b == 1);
    CHECK(WaitForSingleObject(wport, 0) == WAIT_TIMEOUT);           /* taken */
    /* a blocked WaitForMultipleObjects wakes for a post from another thread */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL), hs[2] = { ev, wport };
    HANDLE th = CreateThread(NULL, 0, wport_poster, NULL, 0, NULL);
    DWORD t0 = GetTickCount();
    CHECK(WaitForMultipleObjects(2, hs, FALSE, 5000) == WAIT_OBJECT_0 + 1);
    CHECK(GetTickCount() - t0 >= 50);
    CHECK(GetQueuedCompletionStatus(wport, &b, &k, &o, 0) && k == 77 && b == 5);
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    /* a packet handed to a thread blocked in GetQueuedCompletionStatus is never queued: waits stay unsignaled */
    th = CreateThread(NULL, 0, wport_poster, NULL, 0, NULL);
    CHECK(GetQueuedCompletionStatus(wport, &b, &k, &o, 5000) && k == 77);
    CHECK(WaitForSingleObject(wport, 0) == WAIT_TIMEOUT);
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    /* two packets, GetQueuedCompletionStatusEx takes both */
    PostQueuedCompletionStatus(wport, 1, 1, NULL); PostQueuedCompletionStatus(wport, 2, 2, NULL);
    OVERLAPPED_ENTRY e[4]; ULONG n = 0;
    CHECK(WaitForSingleObject(wport, 0) == WAIT_OBJECT_0);
    CHECK(GetQueuedCompletionStatusEx(wport, e, 4, &n, 0, FALSE) && n == 2);
    CHECK(WaitForSingleObject(wport, 0) == WAIT_TIMEOUT);
    CloseHandle(ev);
    CloseHandle(wport);
}

/* ---- FILE_FLAG_NO_BUFFERING: an overlapped transfer never completes inside the call (Windows sends it to the disk),
 * so ReadFile returns ERROR_IO_PENDING and the one completion comes from the port; offsets and lengths are whole
 * sectors, else ERROR_INVALID_PARAMETER. Bug: a read of cached data returned TRUE at once; DirectStorage, which
 * counts on pending, handled it there and again from its packet, and freed its request twice ---- */
static void test_unbuffered(void)
{
    enum { N = 64 << 10 };
    unsigned char *wb = VirtualAlloc(NULL, N, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), *rb = VirtualAlloc(NULL, N, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    for (int i = 0; i < N; i++) wb[i] = (unsigned char)(i * 13 + 1);
    HANDLE w = CreateFileA("iocp_unbuf.bin", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD done = 0;
    CHECK(w != INVALID_HANDLE_VALUE && WriteFile(w, wb, N, &done, NULL) && done == N);
    CloseHandle(w);   /* the data is in the page cache now: a buffered read would complete at once */
    HANDLE f = CreateFileA("iocp_unbuf.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    HANDLE p = CreateIoCompletionPort(f, NULL, 0x55, 0);
    DWORD b; ULONG_PTR k; OVERLAPPED *o;
    int pending = 1, packets = 0;
    for (int i = 0; i < 16; i++) {
        OVERLAPPED ro = { 0 }; ro.Offset = (DWORD)(i * 4096);
        done = 77;
        SetLastError(0xdeadbeef);
        BOOL r = ReadFile(f, rb + i * 4096, 4096, &done, &ro);
        if (r || GetLastError() != ERROR_IO_PENDING) pending = 0;
        if (GetQueuedCompletionStatus(p, &b, &k, &o, 5000) && o == &ro && k == 0x55 && b == 4096) packets++;
        if (GetQueuedCompletionStatus(p, &b, &k, &o, 0)) packets += 100;   /* exactly one */
    }
    CHECK(pending);
    CHECK(packets == 16);
    CHECK(!memcmp(rb, wb, N));
    /* writes pend too, and land */
    OVERLAPPED wo = { 0 }; wo.Offset = 8192;
    memset(wb, 0x3C, 512);
    SetLastError(0xdeadbeef);
    CHECK(!WriteFile(f, wb, 512, &done, &wo) && GetLastError() == ERROR_IO_PENDING);
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 5000) && o == &wo && b == 512);
    OVERLAPPED ro = { 0 }; ro.Offset = 8192; memset(rb, 0, 512);
    CHECK(!ReadFile(f, rb, 512, &done, &ro) && GetLastError() == ERROR_IO_PENDING);
    CHECK(GetQueuedCompletionStatus(p, &b, &k, &o, 5000) && o == &ro && b == 512 && rb[0] == 0x3C && rb[511] == 0x3C);
    /* misaligned offset or length: ERROR_INVALID_PARAMETER at once, no packet, OVERLAPPED untouched */
    memset(&ro, 0, sizeof ro); ro.Offset = 100; ro.Internal = 0x1234;
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(f, rb, 512, &done, &ro) && GetLastError() == ERROR_INVALID_PARAMETER);
    memset(&ro, 0, sizeof ro);
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(f, rb, 100, &done, &ro) && GetLastError() == ERROR_INVALID_PARAMETER);
    memset(&wo, 0, sizeof wo); wo.Offset = 512;
    SetLastError(0xdeadbeef);
    CHECK(!WriteFile(f, wb, 1000, &done, &wo) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 50) && GetLastError() == WAIT_TIMEOUT);
    /* at the end of the file: pending, then ERROR_HANDLE_EOF */
    memset(&ro, 0, sizeof ro); ro.Offset = N;
    CHECK(!ReadFile(f, rb, 512, &done, &ro) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 5000) && o == &ro && GetLastError() == ERROR_HANDLE_EOF);
    /* NtReadFile/NtWriteFile at an offset on this handle: they pend, the handle is signaled at the end, no packet
     * without an ApcContext (bug: the transfer pended on an OVERLAPPED in NtReadFile's frame, which returned
     * STATUS_UNSUCCESSFUL; the completion later wrote into the dead frame and crashed) */
#define NTWAIT(call) ({ LONG st_ = (call); if (st_ == 0x103) st_ = WaitForSingleObject(f, 5000) ? -1 : io.Status; st_; })
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } KIOSB;
    typedef LONG (WINAPI *ntrw_fn)(HANDLE, HANDLE, void *, void *, KIOSB *, void *, ULONG, LARGE_INTEGER *, ULONG *);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ntrw_fn ntread = (ntrw_fn)GetProcAddress(nt, "NtReadFile"), ntwrite = (ntrw_fn)GetProcAddress(nt, "NtWriteFile");
    for (int i = 0; i < 8; i++) {
        KIOSB io = { { 0x1234 }, 77 }; LARGE_INTEGER at; at.QuadPart = (i & 1) ? 16384 : 4096;
        memset(rb, 0, 4096);
        LONG st = NTWAIT(ntread(f, NULL, NULL, NULL, &io, rb, 4096, &at, NULL));
        CHECK(st == 0 && io.Status == 0 && io.Information == 4096);
        int bad = 0;
        for (int j = 0; j < 4096; j++) if (rb[j] != (unsigned char)((at.QuadPart + j) * 13 + 1)) bad++;
        CHECK(!bad);
    }
    {
        KIOSB io = { { 0x1234 }, 77 }; LARGE_INTEGER at; at.QuadPart = 12288;
        memset(wb, 0x5A, 4096);
        CHECK(NTWAIT(ntwrite(f, NULL, NULL, NULL, &io, wb, 4096, &at, NULL)) == 0 && io.Status == 0 && io.Information == 4096);
        memset(rb, 0, 4096);
        CHECK(NTWAIT(ntread(f, NULL, NULL, NULL, &io, rb, 4096, &at, NULL)) == 0 && io.Information == 4096 && !memcmp(rb, wb, 4096));
        at.QuadPart = N;   /* the end of the file */
        CHECK(NTWAIT(ntread(f, NULL, NULL, NULL, &io, rb, 4096, &at, NULL)) == (LONG)0xC0000011 && io.Status == (LONG)0xC0000011 && io.Information == 0);
        at.QuadPart = 100;   /* misaligned */
        CHECK(ntread(f, NULL, NULL, NULL, &io, rb, 512, &at, NULL) == (LONG)0xC000000D);
    }
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 50) && GetLastError() == WAIT_TIMEOUT);   /* no packets */
    /* ReadFileEx/WriteFileEx: the same sector rule (bug: unchecked, a misaligned ReadFileEx succeeded) */
    memset(&ro, 0, sizeof ro); ro.Offset = 100;
    ex_calls = 0;
    SetLastError(0xdeadbeef);
    CHECK(!ReadFileEx(f, rb, 512, &ro, ex_done) && GetLastError() == ERROR_INVALID_PARAMETER);
    memset(&ro, 0, sizeof ro);
    SetLastError(0xdeadbeef);
    CHECK(!WriteFileEx(f, wb, 100, &ro, ex_done) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SleepEx(0, TRUE) == 0 && ex_calls == 0);
    memset(&ro, 0, sizeof ro); ro.Offset = 4096;
    CHECK(ReadFileEx(f, rb, 512, &ro, ex_done));
    CHECK(SleepEx(5000, TRUE) == WAIT_IO_COMPLETION && ex_calls == 1 && ex_bytes == 512 && ex_err == 0);
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 0));   /* ReadFileEx: the routine, no packet */
    CloseHandle(f); CloseHandle(p);
    /* a synchronous unbuffered handle: the file pointer must sit on a sector too */
    w = CreateFileA("iocp_unbuf2.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_NO_BUFFERING | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(w != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(w, wb, 1024, &done, NULL) && done == 1024);
    SetLastError(0xdeadbeef);
    CHECK(!WriteFile(w, wb, 10, &done, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetFilePointer(w, 10, NULL, FILE_BEGIN) == 10);
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(w, rb, 512, &done, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetFilePointer(w, 512, NULL, FILE_BEGIN) == 512);
    CHECK(ReadFile(w, rb, 512, &done, NULL) && done == 512);
    CloseHandle(w);
    VirtualFree(wb, 0, MEM_RELEASE); VirtualFree(rb, 0, MEM_RELEASE);
}

/* ---- CancelSynchronousIo / NtCancelSynchronousIoFile: a thread blocked in synchronous I/O ---- */
typedef NTSTATUS (WINAPI *ntcsio_fn)(HANDLE, IO_STATUS_BLOCK *, IO_STATUS_BLOCK *);
typedef NTSTATUS (WINAPI *ntread_fn)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (WINAPI *ntfsctl_fn)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
enum { SIO_READ, SIO_WRITE, SIO_CONNECT, SIO_TRANSACT, SIO_NTREAD, SIO_NTLISTEN, SIO_WAIT, SIO_READ2 };
typedef struct { HANDLE h; int kind; volatile LONG started, phase; BOOL ok, ok2; DWORD err, n, n2; NTSTATUS st; IO_STATUS_BLOCK iosb; } sio_ctx;
static char sio_big[4 << 20];
static DWORD WINAPI sio_thread(void *a)
{
    sio_ctx *c = a; char buf[64];
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    InterlockedExchange(&c->started, 1);
    SetLastError(0xdeadbeef);
    switch (c->kind) {
    case SIO_READ: c->ok = ReadFile(c->h, buf, sizeof buf, &c->n, NULL); break;
    case SIO_WRITE: for (int i = 0; i < 64 && (c->ok = WriteFile(c->h, sio_big, sizeof sio_big, &c->n, NULL)); i++) {} break;   /* until it waits for room */
    case SIO_CONNECT: c->ok = ConnectNamedPipe(c->h, NULL); break;
    case SIO_TRANSACT: c->ok = TransactNamedPipe(c->h, "q", 1, buf, sizeof buf, &c->n, NULL); break;
    case SIO_NTREAD: c->st = ((ntread_fn)GetProcAddress(nt, "NtReadFile"))(c->h, NULL, NULL, NULL, &c->iosb, buf, sizeof buf, NULL, NULL); break;
    case SIO_NTLISTEN: c->st = ((ntfsctl_fn)GetProcAddress(nt, "NtFsControlFile"))(c->h, NULL, NULL, NULL, &c->iosb, 0x110008 /* FSCTL_PIPE_LISTEN */, NULL, 0, NULL, 0); break;
    case SIO_WAIT: c->ok = WaitForSingleObject(c->h, 5000) == WAIT_OBJECT_0; break;
    case SIO_READ2:   /* cancelled, then a second read on the same thread waits for its data as usual */
        c->ok = ReadFile(c->h, buf, sizeof buf, &c->n, NULL);
        c->err = GetLastError();
        InterlockedExchange(&c->phase, 1);
        c->ok2 = ReadFile(c->h, buf, sizeof buf, &c->n2, NULL);
        return 0;
    }
    c->err = GetLastError();
    return 0;
}
static HANDLE sio_start(sio_ctx *c, HANDLE h, int kind)
{
    memset(c, 0, sizeof *c); c->h = h; c->kind = kind; c->st = -1;
    HANDLE t = CreateThread(NULL, 0, sio_thread, c, 0, NULL);
    while (!c->started) Sleep(1);
    return t;
}
/* cancel t once its call blocks (until then there is nothing to cancel: ERROR_NOT_FOUND); TRUE if it did */
static BOOL sio_cancel(HANDLE t)
{
    DWORD t0 = GetTickCount();
    for (;;) {
        SetLastError(0xdeadbeef);
        if (CancelSynchronousIo(t)) { CHECK(GetLastError() == 0xdeadbeef); return TRUE; }   /* success leaves the error alone */
        if (GetLastError() != ERROR_NOT_FOUND || GetTickCount() - t0 > 5000) { printf("FAIL: CancelSynchronousIo error %lu\n", GetLastError()); fails++; return FALSE; }
        Sleep(1);
    }
}
static void sio_finish(HANDLE t) { CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0); CloseHandle(t); }
#define SIO_PIPE "\\\\.\\pipe\\titania-cancel-sync"
static void test_cancel_sync(void)
{
    sio_ctx c; HANDLE t; DWORD n; char buf[64];
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ntcsio_fn ntcancel = (ntcsio_fn)GetProcAddress(nt, "NtCancelSynchronousIoFile");
    CHECK(ntcancel != NULL);
    if (!ntcancel) return;

    /* failing cases: a bad handle, the calling thread, a thread in a kernel-object wait (not I/O) */
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo((HANDLE)0xdeadbeef) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo(GetCurrentThread()) && GetLastError() == ERROR_NOT_FOUND);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    t = sio_start(&c, ev, SIO_WAIT);
    Sleep(50);
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo(t) && GetLastError() == ERROR_NOT_FOUND);
    /* a handle without THREAD_TERMINATE fails with ERROR_ACCESS_DENIED */
    {
        HANDLE hq = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetThreadId(t));
        CHECK(hq != NULL);
        if (hq) {
            SetLastError(0xdeadbeef);
            CHECK(!CancelSynchronousIo(hq) && GetLastError() == ERROR_ACCESS_DENIED);
            CloseHandle(hq);
        }
    }
    SetEvent(ev); sio_finish(t); CHECK(c.ok);
    CloseHandle(ev);
    /* an ended thread: nothing pending */
    t = sio_start(&c, NULL, -1); sio_finish(t);
    t = sio_start(&c, NULL, -1); WaitForSingleObject(t, 5000);
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo(t) && GetLastError() == ERROR_NOT_FOUND);
    CloseHandle(t);

    /* NtCancelSynchronousIoFile's argument checks (Wine's ntdll pipe tests) */
    IO_STATUS_BLOCK st;
    CHECK(ntcancel((HANDLE)0xdeadbeef, NULL, &st) == STATUS_INVALID_HANDLE);
    CHECK(ntcancel(NULL, NULL, &st) == STATUS_INVALID_HANDLE);
    CHECK(ntcancel(GetCurrentThread(), NULL, NULL) == (NTSTATUS)0xC0000005);   /* STATUS_ACCESS_VIOLATION */
    CHECK(ntcancel(GetCurrentThread(), NULL, (IO_STATUS_BLOCK *)0xdeadbeef) == (NTSTATUS)0xC0000005);
    memset(&st, 0x55, sizeof st);
    CHECK(ntcancel(GetCurrentThread(), (IO_STATUS_BLOCK *)0xdeadbeef, &st) == (NTSTATUS)0xC0000225 && st.Status == (NTSTATUS)0xC0000225 && st.Information == 0);

    /* a named pipe, synchronous handles: ConnectNamedPipe, ReadFile, WriteFile, TransactNamedPipe */
    HANDLE srv = CreateNamedPipeA(SIO_PIPE, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE);
    t = sio_start(&c, srv, SIO_CONNECT);
    CHECK(sio_cancel(t)); sio_finish(t);
    CHECK(!c.ok && c.err == ERROR_OPERATION_ABORTED);
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo(GetCurrentThread()) && GetLastError() == ERROR_NOT_FOUND);
    HANDLE cli = CreateFileA(SIO_PIPE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE);
    CHECK(ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED);   /* still usable */
    DWORD mode = PIPE_READMODE_MESSAGE; CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL));
    t = sio_start(&c, srv, SIO_READ);
    CHECK(sio_cancel(t)); sio_finish(t);
    CHECK(!c.ok && c.err == ERROR_OPERATION_ABORTED && c.n == 0);
    CHECK(WriteFile(cli, "abc", 3, &n, NULL) && n == 3);
    CHECK(ReadFile(srv, buf, sizeof buf, &n, NULL) && n == 3 && !memcmp(buf, "abc", 3));   /* the read after it gets the data */
    t = sio_start(&c, cli, SIO_TRANSACT);   /* the question goes out, the answer never comes */
    CHECK(sio_cancel(t)); sio_finish(t);
    CHECK(!c.ok && c.err == ERROR_OPERATION_ABORTED);
    CHECK(ReadFile(srv, buf, sizeof buf, &n, NULL) && n == 1 && buf[0] == 'q');
    CHECK(WriteFile(srv, "ok", 2, &n, NULL) && ReadFile(cli, buf, sizeof buf, &n, NULL) && n == 2);
    /* NtReadFile: only its own IO_STATUS_BLOCK names it; the call ends with STATUS_CANCELLED */
    t = sio_start(&c, cli, SIO_NTREAD);
    DWORD t0 = GetTickCount(); NTSTATUS r;
    while ((r = ntcancel(t, &c.iosb, &st)) == (NTSTATUS)0xC0000225 && GetTickCount() - t0 < 5000) {
        IO_STATUS_BLOCK other; memset(&st, 0x55, sizeof st);
        CHECK(ntcancel(t, &other, &st) == (NTSTATUS)0xC0000225 && st.Status == (NTSTATUS)0xC0000225);   /* another IO_STATUS_BLOCK */
        Sleep(1);
    }
    CHECK(r == 0 && st.Status == 0 && st.Information == 0);
    sio_finish(t);
    CHECK(c.st == (NTSTATUS)0xC0000120 && c.iosb.Status == (NTSTATUS)0xC0000120 && c.iosb.Information == 0);
    CloseHandle(cli);
    DisconnectNamedPipe(srv);
    /* FSCTL_PIPE_LISTEN on a synchronous handle */
    t = sio_start(&c, srv, SIO_NTLISTEN);
    t0 = GetTickCount();
    while ((r = ntcancel(t, NULL, &st)) == (NTSTATUS)0xC0000225 && GetTickCount() - t0 < 5000) Sleep(1);
    CHECK(r == 0);
    sio_finish(t);
    CHECK(c.st == (NTSTATUS)0xC0000120);
    CloseHandle(srv);

    /* byte mode: a WriteFile that waits for room */
    srv = CreateNamedPipeA(SIO_PIPE, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    cli = CreateFileA(SIO_PIPE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE);
    t = sio_start(&c, cli, SIO_WRITE);
    CHECK(sio_cancel(t)); sio_finish(t);
    if (c.ok || c.err != ERROR_OPERATION_ABORTED) { printf("FAIL byte pipe write: ok %d error %lu written %lu\n", c.ok, c.err, c.n); fails++; }
    CloseHandle(cli); CloseHandle(srv);

    /* an overlapped handle: its I/O is not synchronous (ERROR_NOT_FOUND, Wine's kernel32 pipe tests) */
    srv = CreateNamedPipeA(SIO_PIPE, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
    OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!ConnectNamedPipe(srv, &ov) && GetLastError() == ERROR_IO_PENDING);
    t = sio_start(&c, ov.hEvent, SIO_WAIT);
    Sleep(50);
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo(t) && GetLastError() == ERROR_NOT_FOUND);
    memset(&st, 0x55, sizeof st);
    CHECK(ntcancel(GetCurrentThread(), NULL, &st) == (NTSTATUS)0xC0000225 && st.Status == (NTSTATUS)0xC0000225);
    cli = CreateFileA(SIO_PIPE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    sio_finish(t); CHECK(c.ok);
    CloseHandle(cli); CloseHandle(srv); CloseHandle(ov.hEvent);

    /* an anonymous pipe: ReadFile, then WriteFile on a full pipe */
    HANDLE rd, wr;
    CHECK(CreatePipe(&rd, &wr, NULL, 0));
    t = sio_start(&c, rd, SIO_READ);
    CHECK(sio_cancel(t)); sio_finish(t);
    CHECK(!c.ok && c.err == ERROR_OPERATION_ABORTED && c.n == 0);
    CHECK(WriteFile(wr, "xyz", 3, &n, NULL) && ReadFile(rd, buf, sizeof buf, &n, NULL) && n == 3 && !memcmp(buf, "xyz", 3));
    t = sio_start(&c, wr, SIO_WRITE);
    CHECK(sio_cancel(t)); sio_finish(t);
    CHECK(!c.ok && c.err == ERROR_OPERATION_ABORTED);
    CloseHandle(rd);
    CHECK(!WriteFile(wr, "x", 1, &n, NULL) && GetLastError() == ERROR_NO_DATA);   /* still the same pipe: its reader is gone */
    CloseHandle(wr);
    /* the cancel ends one call: the thread's next synchronous read waits as usual */
    CHECK(CreatePipe(&rd, &wr, NULL, 0));
    t = sio_start(&c, rd, SIO_READ2);
    CHECK(sio_cancel(t));
    while (!c.phase) Sleep(1);
    Sleep(100);
    CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT);   /* (bug guard: a cancel left behind would end this read too) */
    CHECK(WriteFile(wr, "late", 4, &n, NULL));
    sio_finish(t);
    CHECK(!c.ok && c.err == ERROR_OPERATION_ABORTED && c.ok2 && c.n2 == 4);
    CloseHandle(wr); CloseHandle(rd);
}

/* thread-pool I/O: CreateThreadpoolIo & co and BindIoCompletionCallback (Wine's kernel32/ntdll threadpool tests as
 * the reference for the counting rules) */
#define TP_PIPE "\\\\.\\pipe\\titania_iocp_tpio"
static volatile LONG tp_calls; static void *tp_ov; static ULONG tp_res; static ULONG_PTR tp_bytes; static PTP_IO tp_io_seen;
static void *tp_ctx; static DWORD tp_thread; static HANDLE tp_sem;
static void CALLBACK tp_io_cb(PTP_CALLBACK_INSTANCE in, void *ctx, void *ov, ULONG res, ULONG_PTR bytes, PTP_IO io)
{
    (void)in;
    tp_ctx = ctx; tp_ov = ov; tp_res = res; tp_bytes = bytes; tp_io_seen = io; tp_thread = GetCurrentThreadId();
    InterlockedIncrement(&tp_calls);
    ReleaseSemaphore(tp_sem, 1, NULL);
}
static DWORD WINAPI tp_waiter(void *io) { WaitForThreadpoolIoCallbacks((PTP_IO)io, FALSE); return 0; }
static volatile LONG bind_calls; static DWORD bind_err, bind_bytes; static OVERLAPPED *bind_ov; static DWORD bind_thread;
static void WINAPI bind_cb(DWORD err, DWORD bytes, OVERLAPPED *ov)
{
    bind_err = err; bind_bytes = bytes; bind_ov = ov; bind_thread = GetCurrentThreadId();
    InterlockedIncrement(&bind_calls);
    ReleaseSemaphore(tp_sem, 1, NULL);
}
static void tp_pipe(HANDLE *srv, HANDLE *cli)
{
    char name[64]; sprintf(name, TP_PIPE "_%lu", GetCurrentProcessId());   /* (the plain and io_uring runs go in parallel) */
    *srv = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
    *cli = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(*srv != INVALID_HANDLE_VALUE && *cli != INVALID_HANDLE_VALUE);
}
/* a per-process file name (the plain and io_uring runs go in parallel in one directory) */
static const char *tp_name(const char *base)
{
    static char names[4][64]; static int k;
    char *b = names[k++ & 3]; sprintf(b, "%s_%lu.bin", base, GetCurrentProcessId()); return b;
}
/* a 1-byte overlapped read on the server end that pends */
static void tp_read(HANDLE srv, OVERLAPPED *ov, char *buf)
{
    memset(ov, 0, sizeof *ov);
    CHECK(!ReadFile(srv, buf, 1, NULL, ov) && GetLastError() == ERROR_IO_PENDING);
}
static void test_threadpool_io(void)
{
    tp_sem = CreateSemaphoreA(NULL, 0, 100, NULL);
    DWORD n; char buf[16]; OVERLAPPED ov;
    /* argument checks */
    SetLastError(0xdeadbeef); CHECK(!CreateThreadpoolIo(INVALID_HANDLE_VALUE, tp_io_cb, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!CreateThreadpoolIo(NULL, tp_io_cb, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!CreateThreadpoolIo(GetCurrentProcess(), tp_io_cb, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE srv, cli; tp_pipe(&srv, &cli);
    SetLastError(0xdeadbeef); CHECK(!CreateThreadpoolIo(srv, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    PTP_IO io = CreateThreadpoolIo(srv, tp_io_cb, (void *)0x1234, NULL);
    CHECK(io != NULL);
    /* a handle is bound once: another TP_IO, a port or BindIoCompletionCallback fail */
    SetLastError(0xdeadbeef); CHECK(!CreateThreadpoolIo(srv, tp_io_cb, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!CreateIoCompletionPort(srv, NULL, 1, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!BindIoCompletionCallback(srv, bind_cb, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* nothing started: WaitForThreadpoolIoCallbacks returns at once, CancelThreadpoolIo does not go below 0 */
    CancelThreadpoolIo(io);
    WaitForThreadpoolIoCallbacks(io, FALSE);

    /* a started read: the wait blocks until its callback has run; the callback gets the OVERLAPPED, NO_ERROR, the
     * byte count, the TP_IO and the context on a pool thread */
    StartThreadpoolIo(io);
    tp_read(srv, &ov, buf);
    HANDLE th = CreateThread(NULL, 0, tp_waiter, io, 0, NULL);
    CHECK(WaitForSingleObject(th, 200) == WAIT_TIMEOUT);
    CHECK(WriteFile(cli, "x", 1, &n, NULL) && n == 1);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0); CloseHandle(th);
    CHECK(tp_calls == 1 && tp_ov == &ov && tp_res == NO_ERROR && tp_bytes == 1 && tp_io_seen == io && tp_ctx == (void *)0x1234);
    CHECK(tp_thread && tp_thread != GetCurrentThreadId() && buf[0] == 'x');
    WaitForSingleObject(tp_sem, 0);

    /* a completion nothing was started for runs no callback */
    tp_read(srv, &ov, buf);
    CHECK(WriteFile(cli, "y", 1, &n, NULL));
    CHECK(GetOverlappedResult(srv, &ov, &n, TRUE) && n == 1);
    CHECK(WaitForSingleObject(tp_sem, 200) == WAIT_TIMEOUT && tp_calls == 1);

    /* a failed operation: the result is the Win32 error (CancelIoEx: ERROR_OPERATION_ABORTED, 0 bytes) */
    StartThreadpoolIo(io);
    tp_read(srv, &ov, buf);
    CHECK(CancelIoEx(srv, &ov));
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0);
    CHECK(tp_calls == 2 && tp_ov == &ov && tp_res == ERROR_OPERATION_ABORTED && tp_bytes == 0);

    /* StartThreadpoolIo then a synchronous failure: CancelThreadpoolIo takes the count back, the wait returns */
    StartThreadpoolIo(io);
    CancelThreadpoolIo(io);
    th = CreateThread(NULL, 0, tp_waiter, io, 0, NULL);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0); CloseHandle(th);

    /* WaitForThreadpoolIoCallbacks(TRUE): a started operation's callback never runs; the next one's does */
    StartThreadpoolIo(io);
    tp_read(srv, &ov, buf);
    WaitForThreadpoolIoCallbacks(io, TRUE);
    CHECK(WriteFile(cli, "z", 1, &n, NULL));
    CHECK(GetOverlappedResult(srv, &ov, &n, TRUE) && n == 1 && buf[0] == 'z');
    CHECK(WaitForSingleObject(tp_sem, 200) == WAIT_TIMEOUT && tp_calls == 2);
    StartThreadpoolIo(io);
    tp_read(srv, &ov, buf);
    CHECK(WriteFile(cli, "w", 1, &n, NULL));
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0 && tp_calls == 3 && tp_bytes == 1);

    /* two started at once: two callbacks */
    OVERLAPPED ov2; char buf2[4];
    StartThreadpoolIo(io); StartThreadpoolIo(io);
    tp_read(srv, &ov, buf); tp_read(srv, &ov2, buf2);
    CHECK(WriteFile(cli, "ab", 2, &n, NULL) && n == 2);
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0 && WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0);
    WaitForThreadpoolIoCallbacks(io, FALSE);
    CHECK(tp_calls == 5);

    /* CloseThreadpoolIo with a started read: asynchronous, its callback still runs */
    StartThreadpoolIo(io);
    tp_read(srv, &ov, buf);
    CloseThreadpoolIo(io);
    CHECK(WriteFile(cli, "c", 1, &n, NULL));
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0 && tp_calls == 6 && tp_io_seen == io);
    /* the handle stays bound after the close: a stray completion is dropped (no use of the freed TP_IO) */
    Sleep(50);
    tp_read(srv, &ov, buf);
    CHECK(WriteFile(cli, "d", 1, &n, NULL) && GetOverlappedResult(srv, &ov, &n, TRUE));
    CHECK(WaitForSingleObject(tp_sem, 100) == WAIT_TIMEOUT && tp_calls == 6);
    CloseHandle(cli); CloseHandle(srv);

    /* a file: a write and a read at exactly the end (ERROR_HANDLE_EOF, as a pended failure or at once) */
    HANDLE f = CreateFileA(tp_name("iocp_tpio"), GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    io = CreateThreadpoolIo(f, tp_io_cb, NULL, NULL);
    CHECK(io != NULL);
    static char data[4096];
    memset(data, 7, sizeof data);
    StartThreadpoolIo(io);
    memset(&ov, 0, sizeof ov);
    CHECK(WriteFile(f, data, sizeof data, NULL, &ov) || GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0 && tp_calls == 7 && tp_res == NO_ERROR && tp_bytes == sizeof data);
    StartThreadpoolIo(io);
    memset(&ov, 0, sizeof ov); ov.Offset = sizeof data;
    if (ReadFile(f, data, 16, NULL, &ov)) CHECK(!"read at the end succeeded");
    else if (GetLastError() == ERROR_IO_PENDING) {
        CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0 && tp_calls == 8 && tp_res == ERROR_HANDLE_EOF && tp_bytes == 0);
    } else { CHECK(GetLastError() == ERROR_HANDLE_EOF); CancelThreadpoolIo(io); InterlockedIncrement(&tp_calls); }
    WaitForThreadpoolIoCallbacks(io, FALSE);
    CloseThreadpoolIo(io);
    CloseHandle(f);

    /* a cleanup group with cancel: the started operation is dropped and the call does not wait for it */
    tp_pipe(&srv, &cli);
    TP_CALLBACK_ENVIRON env; InitializeThreadpoolEnvironment(&env);
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
    SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
    io = CreateThreadpoolIo(srv, tp_io_cb, NULL, &env);
    CHECK(io != NULL);
    StartThreadpoolIo(io);
    tp_read(srv, &ov, buf);
    DWORD t0 = GetTickCount();
    CloseThreadpoolCleanupGroupMembers(g, TRUE, NULL);
    CHECK(GetTickCount() - t0 < 2000);
    CHECK(WriteFile(cli, "e", 1, &n, NULL) && GetOverlappedResult(srv, &ov, &n, TRUE));
    CHECK(WaitForSingleObject(tp_sem, 100) == WAIT_TIMEOUT && tp_calls == 8);
    CloseThreadpoolCleanupGroup(g);
    CloseHandle(cli); CloseHandle(srv);

    /* BindIoCompletionCallback: every completion of the handle calls back (error, bytes, OVERLAPPED) on a pool thread */
    SetLastError(0xdeadbeef); CHECK(!BindIoCompletionCallback(INVALID_HANDLE_VALUE, bind_cb, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!BindIoCompletionCallback(NULL, bind_cb, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    f = CreateFileA(tp_name("iocp_bind"), GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(BindIoCompletionCallback(f, bind_cb, 0));
    SetLastError(0xdeadbeef); CHECK(!BindIoCompletionCallback(f, bind_cb, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!BindIoCompletionCallback(f, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!CreateIoCompletionPort(f, NULL, 1, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    memset(&ov, 0, sizeof ov);
    CHECK(WriteFile(f, data, 100, NULL, &ov) || GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0);
    CHECK(bind_calls == 1 && bind_err == 0 && bind_bytes == 100 && bind_ov == &ov && bind_thread != GetCurrentThreadId());
    memset(&ov, 0, sizeof ov); ov.Offset = 100;   /* exactly at the end */
    if (!ReadFile(f, data, 16, NULL, &ov) && GetLastError() == ERROR_IO_PENDING) {
        CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0);
        CHECK(bind_calls == 2 && bind_err == ERROR_HANDLE_EOF && bind_bytes == 0 && bind_ov == &ov);
    }
    CloseHandle(f);
    /* a handle without FILE_FLAG_OVERLAPPED takes no port (Windows; Wine's kernel32 file tests, CreateFile2) */
    f = CreateFileA(tp_name("iocp_bind2"), GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef); CHECK(!BindIoCompletionCallback(f, bind_cb, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(f);
    CloseHandle(tp_sem);
}

/* review 251 lows: counting races, the bind lock, skip-on-success, legacy bindings of closed handles */
static PTP_IO race_io; static volatile LONG race_stop;
static DWORD WINAPI tp_cancel_waiter(void *arg) { (void)arg; while (!race_stop) WaitForThreadpoolIoCallbacks(race_io, TRUE); return 0; }
/* L3: the other side of a bind race (a TP_IO or a second port), started when gen moves */
static volatile HANDLE race_file; static volatile LONG race_gen, race_done, race_ok, race_mode; static PTP_IO race_tp; static HANDLE race_port;
static DWORD WINAPI bind_racer(void *arg)
{
    (void)arg;
    for (LONG seen = 0;;) {
        LONG g; while ((g = race_gen) == seen) YieldProcessor();
        if (g < 0) return 0;
        seen = g;
        if (race_mode == 0) { race_tp = CreateThreadpoolIo(race_file, tp_io_cb, NULL, NULL); race_ok = race_tp != NULL; }
        else { race_port = CreateIoCompletionPort(race_file, NULL, 2, 0); race_ok = race_port != NULL; }
        InterlockedIncrement(&race_done);
    }
}
static void test_bind_race(void)
{
    char race_name[64]; sprintf(race_name, "iocp_race_%lu.bin", GetCurrentProcessId());
    HANDLE th = CreateThread(NULL, 0, bind_racer, NULL, 0, NULL);
    int both = 0, none = 0;
    for (int mode = 0; mode < 2; mode++) {
        race_mode = mode;
        for (int i = 0; i < 3000; i++) {
            HANDLE f = CreateFileA(race_name, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
            CHECK(f != INVALID_HANDLE_VALUE);
            race_file = f; race_tp = NULL; race_port = NULL;
            LONG done = race_done;
            InterlockedIncrement(&race_gen);
            HANDLE p = CreateIoCompletionPort(f, NULL, 1, 0);
            while (race_done == done) YieldProcessor();
            if (p && race_ok) both++;
            if (!p && !race_ok) none++;
            if (!p) CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
            if (race_tp) CloseThreadpoolIo(race_tp);
            if (race_port) CloseHandle(race_port);
            if (p) CloseHandle(p);
            CloseHandle(f);
        }
    }
    race_gen = -1;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0); CloseHandle(th);
    DeleteFileA(race_name);
    if (both || none) printf("FAIL: bind race: %d times both bound, %d times neither\n", both, none);
    CHECK(both == 0 && none == 0);
}
/* WaitForThreadpoolIoCallbacks(FALSE) that must return: a hang is a failure, and the started ones are cancelled */
static void tp_wait_bounded(PTP_IO io)
{
    HANDLE th = CreateThread(NULL, 0, tp_waiter, io, 0, NULL);
    DWORD r = WaitForSingleObject(th, 5000);
    CHECK(r == WAIT_OBJECT_0);
    if (r != WAIT_OBJECT_0) { WaitForThreadpoolIoCallbacks(io, TRUE); WaitForSingleObject(th, 5000); }
    CloseHandle(th);
}
static void test_threadpool_io_lows(void)
{
    tp_sem = CreateSemaphoreA(NULL, 0, 100, NULL);
    DWORD n; char buf[16]; OVERLAPPED ov;
    HANDLE srv, cli; tp_pipe(&srv, &cli);
    PTP_IO io = CreateThreadpoolIo(srv, tp_io_cb, NULL, NULL);
    CHECK(io != NULL);
    LONG base = tp_calls;
    /* L1: Start, a cancelling wait, then the Cancel of the synchronous failure: the next real completion still calls
     * back. Bug: the Cancel found nothing started and did nothing, the skip the wait left ate the next completion */
    StartThreadpoolIo(io);
    WaitForThreadpoolIoCallbacks(io, TRUE);
    CancelThreadpoolIo(io);
    CancelThreadpoolIo(io);   /* one more: nothing started or skipped, nothing changes */
    StartThreadpoolIo(io);
    tp_read(srv, &ov, buf);
    CHECK(WriteFile(cli, "a", 1, &n, NULL) && n == 1);
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0 && tp_calls == base + 1 && tp_ov == &ov && tp_bytes == 1);
    tp_wait_bounded(io);
    /* the same as a race: one thread Starts and Cancels (synchronous failures), another waits with cancel */
    race_io = io; race_stop = 0;
    HANDLE th = CreateThread(NULL, 0, tp_cancel_waiter, NULL, 0, NULL);
    for (int i = 0; i < 20000; i++) { StartThreadpoolIo(io); if (!(i & 63)) SwitchToThread(); CancelThreadpoolIo(io); }
    race_stop = 1;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0); CloseHandle(th);
    StartThreadpoolIo(io);
    tp_read(srv, &ov, buf);
    CHECK(WriteFile(cli, "b", 1, &n, NULL) && n == 1);
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0 && tp_calls == base + 2 && buf[0] == 'b');
    tp_wait_bounded(io);
    CloseThreadpoolIo(io);
    CloseHandle(cli); CloseHandle(srv);

    /* L4: FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (the mode of .NET- and Chromium-style socket code): a read that succeeds
     * at once queues no packet, so no callback runs; the app's CancelThreadpoolIo takes the started count back (MS
     * docs: required "if the operation completed immediately with success" on such a handle) and the wait returns */
    tp_pipe(&srv, &cli);
    io = CreateThreadpoolIo(srv, tp_io_cb, NULL, NULL);
    CHECK(io != NULL);
    CHECK(SetFileCompletionNotificationModes(srv, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS));
    base = tp_calls;
    int sync_ok = 0;
    for (int i = 0; i < 3; i++) {
        CHECK(WriteFile(cli, "s", 1, &n, NULL) && n == 1);
        StartThreadpoolIo(io);
        memset(&ov, 0, sizeof ov); buf[0] = 0;
        if (ReadFile(srv, buf, 1, &n, &ov)) { sync_ok++; CHECK(n == 1 && buf[0] == 's' && ov.Internal == 0 && ov.InternalHigh == 1); CancelThreadpoolIo(io); }
        else { CHECK(GetLastError() == ERROR_IO_PENDING); CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0); base++; }
    }
    CHECK(sync_ok == 3);   /* data was there: Windows completes a pipe read at once */
    tp_wait_bounded(io);
    CHECK(WaitForSingleObject(tp_sem, 200) == WAIT_TIMEOUT && tp_calls == base);
    /* a read that pends still calls back once; a synchronous failure (the client gone: ERROR_BROKEN_PIPE) does not */
    StartThreadpoolIo(io);
    tp_read(srv, &ov, buf);
    CHECK(WriteFile(cli, "p", 1, &n, NULL) && n == 1);
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0 && tp_calls == base + 1 && tp_ov == &ov && tp_bytes == 1 && buf[0] == 'p');
    tp_wait_bounded(io);
    CloseHandle(cli);
    StartThreadpoolIo(io);
    memset(&ov, 0, sizeof ov);
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(srv, buf, 1, &n, &ov) && GetLastError() == ERROR_BROKEN_PIPE);
    CancelThreadpoolIo(io);
    tp_wait_bounded(io);
    CHECK(WaitForSingleObject(tp_sem, 200) == WAIT_TIMEOUT && tp_calls == base + 1);
    CloseThreadpoolIo(io);
    CloseHandle(srv);
    test_bind_race();

    /* L2: a BindIoCompletionCallback binding goes with the handle's last close. Bug: every bound socket kept one
     * binding for the life of the process (TITANIA_TEST_HOOKS=1: TitaniaTestIoBindings counts them) */
    LONG (WINAPI *bindings)(void) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestIoBindings");
    WSADATA wd; CHECK(!WSAStartup(MAKEWORD(2, 2), &wd));
    LONG n0 = bindings ? bindings() : -1;
    if (n0 < 0) { CHECK(!test_hooks_on()); printf("skip: TitaniaTestIoBindings needs TITANIA_TEST_HOOKS=1\n"); }
    for (int i = 0; i < 1000; i++) {
        SOCKET s = socket(AF_INET, i & 1 ? SOCK_DGRAM : SOCK_STREAM, 0);
        CHECK(s != INVALID_SOCKET && BindIoCompletionCallback((HANDLE)s, bind_cb, 0));
        if (n0 >= 0 && i == 0) CHECK(bindings() == n0 + 1);
        CHECK(!closesocket(s));
    }
    if (n0 >= 0) CHECK(bindings() == n0);
    /* a file: a duplicate keeps the binding until it is closed too; the bound handle still calls back through it */
    HANDLE f = CreateFileA(tp_name("iocp_bind3"), GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && BindIoCompletionCallback(f, bind_cb, 0));
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), f, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CloseHandle(f);
    if (n0 >= 0) CHECK(bindings() == n0 + 1);
    static char wdata[64];
    LONG calls = bind_calls;
    memset(&ov, 0, sizeof ov);
    CHECK(WriteFile(dup, wdata, sizeof wdata, NULL, &ov) || GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(tp_sem, 5000) == WAIT_OBJECT_0 && bind_calls == calls + 1 && bind_bytes == sizeof wdata && bind_ov == &ov);
    CloseHandle(dup);
    if (n0 >= 0) CHECK(bindings() == n0);
    /* a TP_IO's binding stays while the TP_IO lives (closing the handle first is allowed), goes with CloseThreadpoolIo */
    tp_pipe(&srv, &cli);
    io = CreateThreadpoolIo(srv, tp_io_cb, NULL, NULL);
    CHECK(io != NULL);
    CloseHandle(cli); CloseHandle(srv);
    if (n0 >= 0) CHECK(bindings() == n0 + 1);
    CloseThreadpoolIo(io);
    if (n0 >= 0) CHECK(bindings() == n0);
    WSACleanup();
    CloseHandle(tp_sem);
}

/* ---- Topic 371: IOCP/Overlapped/Object parity & perf regressions (H2, M3, A12, A15, A24, B9, B16, C12) ---- */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } T371_USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; T371_USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } T371_OA;
typedef struct { HANDLE ev_ready; HANDLE pipe_wr; } T371_OV_CTX;
static DWORD WINAPI t371_ov_writer(void *arg)
{
    T371_OV_CTX *c = (T371_OV_CTX *)arg;
    WaitForSingleObject(c->ev_ready, 5000);
    Sleep(35);
    DWORD w = 0;
    WriteFile(c->pipe_wr, "wake", 4, &w, NULL);
    return 0;
}
typedef struct { NTSTATUS (WINAPI *wait_alert)(const void *, const LARGE_INTEGER *); HANDLE ready; NTSTATUS st; } T371_ALERT_CTX;
static DWORD WINAPI t371_alert_waiter(void *arg)
{
    T371_ALERT_CTX *c = (T371_ALERT_CTX *)arg;
    SetEvent(c->ready);
    LARGE_INTEGER to; to.QuadPart = -50000000LL; /* 5 s */
    c->st = c->wait_alert(NULL, &to);
    return 0;
}
typedef struct { NTSTATUS (WINAPI *rel_keyed)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *); HANDLE ke; const void *key; NTSTATUS st; } T371_KEYED_CTX;
static DWORD WINAPI t371_keyed_releaser(void *arg)
{
    T371_KEYED_CTX *c = (T371_KEYED_CTX *)arg;
    Sleep(20);
    LARGE_INTEGER to; to.QuadPart = -50000000LL;
    c->st = c->rel_keyed(c->ke, c->key, FALSE, &to);
    return 0;
}
static void test_iocp_parity_371(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pNtCreateIocp)(HANDLE *, DWORD, void *, ULONG) = (void *)GetProcAddress(nt, "NtCreateIoCompletion");
    NTSTATUS (WINAPI *pNtSetIocp)(HANDLE, ULONG_PTR, void *, LONG, ULONG_PTR) = (void *)GetProcAddress(nt, "NtSetIoCompletion");
    NTSTATUS (WINAPI *pNtRemIocp)(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK *, LARGE_INTEGER *) = (void *)GetProcAddress(nt, "NtRemoveIoCompletion");
    NTSTATUS (WINAPI *pNtRemIocpEx)(HANDLE, void *, ULONG, ULONG *, LARGE_INTEGER *, BOOLEAN) = (void *)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    NTSTATUS (WINAPI *pNtCancelIo)(HANDLE, IO_STATUS_BLOCK *) = (void *)GetProcAddress(nt, "NtCancelIoFile");
    NTSTATUS (WINAPI *pNtCancelIoEx)(HANDLE, IO_STATUS_BLOCK *, IO_STATUS_BLOCK *) = (void *)GetProcAddress(nt, "NtCancelIoFileEx");
    NTSTATUS (WINAPI *pNtCancelSync)(HANDLE, IO_STATUS_BLOCK *, IO_STATUS_BLOCK *) = (void *)GetProcAddress(nt, "NtCancelSynchronousIoFile");
    NTSTATUS (WINAPI *pNtCreateEvent)(HANDLE *, DWORD, T371_OA *, int, BOOLEAN) = (void *)GetProcAddress(nt, "NtCreateEvent");
    NTSTATUS (WINAPI *pNtSetEvent)(HANDLE, LONG *) = (void *)GetProcAddress(nt, "NtSetEvent");
    NTSTATUS (WINAPI *pNtQueryEvent)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryEvent");
    NTSTATUS (WINAPI *pNtCreateMutant)(HANDLE *, DWORD, T371_OA *, BOOLEAN) = (void *)GetProcAddress(nt, "NtCreateMutant");
    NTSTATUS (WINAPI *pNtReleaseMutant)(HANDLE, LONG *) = (void *)GetProcAddress(nt, "NtReleaseMutant");
    NTSTATUS (WINAPI *pNtCreateSem)(HANDLE *, DWORD, T371_OA *, LONG, LONG) = (void *)GetProcAddress(nt, "NtCreateSemaphore");
    NTSTATUS (WINAPI *pNtReleaseSem)(HANDLE, LONG, LONG *) = (void *)GetProcAddress(nt, "NtReleaseSemaphore");
    NTSTATUS (WINAPI *pNtCreateTimer)(HANDLE *, DWORD, T371_OA *, int) = (void *)GetProcAddress(nt, "NtCreateTimer");
    NTSTATUS (WINAPI *pNtCancelTimer)(HANDLE, BOOLEAN *) = (void *)GetProcAddress(nt, "NtCancelTimer");
    NTSTATUS (WINAPI *pNtCreateKeyed)(HANDLE *, DWORD, T371_OA *, ULONG) = (void *)GetProcAddress(nt, "NtCreateKeyedEvent");
    NTSTATUS (WINAPI *pNtWaitKeyed)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *) = (void *)GetProcAddress(nt, "NtWaitForKeyedEvent");
    NTSTATUS (WINAPI *pNtRelKeyed)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *) = (void *)GetProcAddress(nt, "NtReleaseKeyedEvent");
    NTSTATUS (WINAPI *pNtAlertTid)(HANDLE) = (void *)GetProcAddress(nt, "NtAlertThreadByThreadId");
    NTSTATUS (WINAPI *pNtWaitAlert)(const void *, const LARGE_INTEGER *) = (void *)GetProcAddress(nt, "NtWaitForAlertByThreadId");
    CHECK(pNtCreateIocp && pNtSetIocp && pNtRemIocp && pNtRemIocpEx && pNtCancelIo && pNtCancelIoEx && pNtCancelSync);
    CHECK(pNtCreateEvent && pNtSetEvent && pNtQueryEvent && pNtCreateMutant && pNtReleaseMutant && pNtCreateSem && pNtReleaseSem && pNtCreateTimer && pNtCancelTimer);
    CHECK(pNtCreateKeyed && pNtWaitKeyed && pNtRelKeyed && pNtAlertTid && pNtWaitAlert);
    if (!pNtCreateIocp || !pNtSetIocp || !pNtRemIocp || !pNtRemIocpEx || !pNtCancelIo || !pNtCancelIoEx || !pNtCancelSync) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && guard && bad);
    if (!ro || !guard || !bad) {
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        if (guard) VirtualFree(guard, 0, MEM_RELEASE);
        if (bad) VirtualFree(bad, 0, MEM_RELEASE);
        return;
    }
    DWORD oldp = 0;

    /* A15: NtCreateIoCompletion zero-syscall probes & OA validation */
    CHECK(pNtCreateIocp(NULL, 0x1F0003, NULL, 0) == (NTSTATUS)0xC0000005);
    CHECK(pNtCreateIocp((HANDLE *)ro, 0x1F0003, NULL, 0) == (NTSTATUS)0xC0000005);
    CHECK(pNtCreateIocp((HANDLE *)guard, 0x1F0003, NULL, 0) == (NTSTATUS)0x80000001);
    VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    HANDLE h = NULL;
    CHECK(pNtCreateIocp(&h, 0x1F0003, bad, 0) == (NTSTATUS)0xC0000005);
    T371_OA bad_len = { 4, NULL, NULL, 0, NULL, NULL };
    CHECK(pNtCreateIocp(&h, 0x1F0003, &bad_len, 0) == (NTSTATUS)0xC000000D);
    T371_OA bad_us = { sizeof(T371_OA), NULL, (T371_USTR *)bad, 0, NULL, NULL };
    CHECK(pNtCreateIocp(&h, 0x1F0003, &bad_us, 0) == (NTSTATUS)0xC0000005);
    /* B9: OBJ_INHERIT + IO_COMPLETION_MODIFY_STATE access enforcement */
    T371_OA oa_inh = { sizeof(T371_OA), NULL, NULL, 0x2 /* OBJ_INHERIT */, NULL, NULL };
    CHECK(pNtCreateIocp(&h, 0x1F0003, &oa_inh, 0) == 0 && h != NULL);
    DWORD hflags = 0;
    CHECK(GetHandleInformation(h, &hflags) && (hflags & HANDLE_FLAG_INHERIT));
    CloseHandle(h);
    HANDLE h_qonly = NULL, h_zero = NULL;
    CHECK(pNtCreateIocp(&h_qonly, 0x1 /* IO_COMPLETION_QUERY_STATE */, NULL, 0) == 0 && h_qonly);
    CHECK(pNtCreateIocp(&h_zero, 0, NULL, 0) == 0 && h_zero);
    ULONG_PTR k = 0; void *ctx = NULL; IO_STATUS_BLOCK iosb; LARGE_INTEGER zt = { 0 };
    BYTE fioci[64]; ULONG written = 0; DWORD bytes = 0; OVERLAPPED *pov = NULL;
    CHECK(pNtSetIocp(h_qonly, 1, NULL, 0, 0) == (NTSTATUS)0xC0000022);
    CHECK(pNtRemIocp(h_qonly, &k, &ctx, &iosb, &zt) == (NTSTATUS)0xC0000022);
    CHECK(pNtRemIocpEx(h_qonly, fioci, 1, &written, &zt, FALSE) == (NTSTATUS)0xC0000022);
    CHECK(!PostQueuedCompletionStatus(h_qonly, 0, 1, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!GetQueuedCompletionStatus(h_qonly, &bytes, &k, &pov, 0) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(pNtSetIocp(h_zero, 1, NULL, 0, 0) == (NTSTATUS)0xC0000022);
    CHECK(pNtRemIocp(h_zero, &k, &ctx, &iosb, &zt) == (NTSTATUS)0xC0000022);
    CloseHandle(h_qonly); CloseHandle(h_zero);

    /* A24: zero-syscall RO/PAGE_GUARD probing on NtCancel* */
    HANDLE dummy_f = CreateFileA(tp_name("iocp_a24"), GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(dummy_f != INVALID_HANDLE_VALUE);
    CHECK(pNtCancelIo(dummy_f, (IO_STATUS_BLOCK *)ro) == (NTSTATUS)0xC0000005);
    CHECK(pNtCancelIo(dummy_f, (IO_STATUS_BLOCK *)guard) == (NTSTATUS)0x80000001);
    VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    CHECK(pNtCancelIoEx(dummy_f, NULL, (IO_STATUS_BLOCK *)ro) == (NTSTATUS)0xC0000005);
    CHECK(pNtCancelIoEx(dummy_f, NULL, (IO_STATUS_BLOCK *)guard) == (NTSTATUS)0x80000001);
    VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    CHECK(pNtCancelSync(GetCurrentThread(), NULL, (IO_STATUS_BLOCK *)ro) == (NTSTATUS)0xC0000005);
    CHECK(pNtCancelSync(GetCurrentThread(), NULL, (IO_STATUS_BLOCK *)guard) == (NTSTATUS)0x80000001);
    VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    CloseHandle(dummy_f);

    /* H2: GetOverlappedResultEx fast path, timeout, and gated FUTEX_WAKE wakeup */
    {
        HANDLE srv, cli; tp_pipe(&srv, &cli);
        char rb[16] = { 0 }; DWORD got = 0; OVERLAPPED ov = { 0 };
        CHECK(!ReadFile(srv, rb, 4, NULL, &ov) && GetLastError() == ERROR_IO_PENDING);
        SetLastError(0);
        CHECK(!GetOverlappedResultEx(srv, &ov, &got, 0, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE);
        SetLastError(0);
        CHECK(!GetOverlappedResultEx(srv, &ov, &got, 25, FALSE) && GetLastError() == WAIT_TIMEOUT);
        T371_OV_CTX octx = { CreateEventA(NULL, TRUE, FALSE, NULL), cli };
        HANDLE wt = CreateThread(NULL, 0, t371_ov_writer, &octx, 0, NULL);
        SetEvent(octx.ev_ready);
        CHECK(GetOverlappedResultEx(srv, &ov, &got, 5000, FALSE) && got == 4 && !memcmp(rb, "wake", 4));
        /* Already-completed fast path (0 XMM spills) */
        got = 0;
        CHECK(GetOverlappedResultEx(srv, &ov, &got, 0, FALSE) && got == 4);
        WaitForSingleObject(wt, 5000); CloseHandle(wt); CloseHandle(octx.ev_ready);
        CloseHandle(cli); CloseHandle(srv);
    }

    /* M3: NtAlertThreadByThreadId / NtWaitForAlertByThreadId (3-state alert_word) */
    if (pNtAlertTid && pNtWaitAlert) {
        HANDLE self_tid = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
        CHECK(pNtWaitAlert(NULL, &zt) == (NTSTATUS)0x102 /* STATUS_TIMEOUT */);
        CHECK(pNtAlertTid(self_tid) == 0);
        CHECK(pNtWaitAlert(NULL, &zt) == (NTSTATUS)0x101 /* STATUS_ALERTED */);
        CHECK(pNtWaitAlert(NULL, &zt) == (NTSTATUS)0x102);   /* consumed once */
        LARGE_INTEGER short_to; short_to.QuadPart = -150000LL; /* 15 ms */
        CHECK(pNtWaitAlert(NULL, &short_to) == (NTSTATUS)0x102);
        T371_ALERT_CTX ac = { pNtWaitAlert, CreateEventA(NULL, TRUE, FALSE, NULL), -1 };
        HANDLE at = CreateThread(NULL, 0, t371_alert_waiter, &ac, 0, NULL);
        WaitForSingleObject(ac.ready, 5000);
        Sleep(25);
        CHECK(pNtAlertTid((HANDLE)(ULONG_PTR)GetThreadId(at)) == 0);
        CHECK(WaitForSingleObject(at, 5000) == WAIT_OBJECT_0 && ac.st == (NTSTATUS)0x101);
        CloseHandle(at); CloseHandle(ac.ready);
    }

    /* M3 + B16: Sharded keyed events (multi-key wake-outside-lock + 0-timeout + atomic access) */
    if (pNtCreateKeyed && pNtWaitKeyed && pNtRelKeyed) {
        HANDLE ke = NULL;
        CHECK(pNtCreateKeyed(&ke, 0xF0003, NULL, 0) == 0 && ke);
        CHECK(pNtWaitKeyed(ke, (void *)0x100, FALSE, &zt) == (NTSTATUS)0x102);
        T371_KEYED_CTX kc[4]; HANDLE kt[4];
        for (int i = 0; i < 4; i++) {
            kc[i].rel_keyed = pNtRelKeyed; kc[i].ke = ke; kc[i].key = (void *)(ULONG_PTR)(0x200 + i * 16); kc[i].st = -1;
            kt[i] = CreateThread(NULL, 0, t371_keyed_releaser, &kc[i], 0, NULL);
        }
        LARGE_INTEGER to5; to5.QuadPart = -50000000LL;
        for (int i = 3; i >= 0; i--)
            CHECK(pNtWaitKeyed(ke, (void *)(ULONG_PTR)(0x200 + i * 16), FALSE, &to5) == 0);
        for (int i = 0; i < 4; i++) {
            CHECK(WaitForSingleObject(kt[i], 5000) == WAIT_OBJECT_0 && kc[i].st == 0);
            CloseHandle(kt[i]);
        }
        CloseHandle(ke);
    }

    /* A12 + C12: ntdll_obj.cpp zero-syscall probes & pseudo-handle RootDirectory */
    if (pNtCreateEvent && pNtSetEvent && pNtQueryEvent && pNtCreateMutant && pNtReleaseMutant && pNtCreateSem && pNtReleaseSem && pNtCreateTimer && pNtCancelTimer) {
        CHECK(pNtCreateEvent((HANDLE *)ro, EVENT_ALL_ACCESS, NULL, 0, FALSE) == (NTSTATUS)0xC0000005);
        CHECK(pNtCreateEvent((HANDLE *)guard, EVENT_ALL_ACCESS, NULL, 0, FALSE) == (NTSTATUS)0x80000001);
        VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        HANDLE ev = NULL;
        CHECK(pNtCreateEvent(&ev, EVENT_ALL_ACCESS, (T371_OA *)bad, 0, FALSE) == (NTSTATUS)0xC0000005);
        T371_OA bad_sd = { sizeof(T371_OA), NULL, NULL, 0, bad, NULL };
        CHECK(pNtCreateEvent(&ev, EVENT_ALL_ACCESS, &bad_sd, 0, FALSE) == (NTSTATUS)0xC0000005);
        /* M1: valid SD with SE_DACL_PRESENT/SE_SACL_PRESENT clear must ignore stale Dacl/Sacl pointers;
         * with SE_DACL_PRESENT set, bogus Dacl pointer must return STATUS_ACCESS_VIOLATION. */
        SECURITY_DESCRIPTOR sd_unpresent;
        memset(&sd_unpresent, 0, sizeof sd_unpresent);
        sd_unpresent.Revision = SECURITY_DESCRIPTOR_REVISION;
        sd_unpresent.Control = 0;   /* neither SE_DACL_PRESENT nor SE_SACL_PRESENT */
        sd_unpresent.Sacl = (PACL)bad;
        sd_unpresent.Dacl = (PACL)bad;
        T371_OA oa_sd_ok = { sizeof(T371_OA), NULL, NULL, 0, &sd_unpresent, NULL };
        CHECK(pNtCreateEvent(&ev, EVENT_ALL_ACCESS, &oa_sd_ok, 0, FALSE) == 0 && ev != NULL);
        if (ev) { CloseHandle(ev); ev = NULL; }
        sd_unpresent.Control = SE_DACL_PRESENT;
        CHECK(pNtCreateEvent(&ev, EVENT_ALL_ACCESS, &oa_sd_ok, 0, FALSE) == (NTSTATUS)0xC0000005);
        /* L3: NtCreateKeyedEvent probes oa->SecurityDescriptor symmetrically */
        if (pNtCreateKeyed) {
            HANDLE ke_sd = NULL;
            CHECK(pNtCreateKeyed(&ke_sd, 0xF0003, &bad_sd, 0) == (NTSTATUS)0xC0000005);
            CHECK(pNtCreateKeyed(&ke_sd, 0xF0003, &oa_sd_ok, 0) == (NTSTATUS)0xC0000005);
            sd_unpresent.Control = 0;
            CHECK(pNtCreateKeyed(&ke_sd, 0xF0003, &oa_sd_ok, 0) == 0 && ke_sd != NULL);
            if (ke_sd) CloseHandle(ke_sd);
        }
        WCHAR nm[] = L"ev_pseudo"; T371_USTR u = { sizeof nm - 2, sizeof nm, nm };
        const LONG_PTR pseudos[] = { -1, -2, -4, -5, -6 };
        for (size_t i = 0; i < sizeof pseudos / sizeof pseudos[0]; i++) {
            T371_OA poa = { sizeof(T371_OA), (HANDLE)pseudos[i], &u, 0, NULL, NULL };
            CHECK(pNtCreateEvent(&ev, EVENT_ALL_ACCESS, &poa, 0, FALSE) == (NTSTATUS)0xC0000024);
        }
        CHECK(pNtCreateEvent(&ev, EVENT_ALL_ACCESS, NULL, 0, FALSE) == 0 && ev);
        /* Bad prev pointer must fail BEFORE mutating event state */
        CHECK(pNtSetEvent(ev, (LONG *)ro) == (NTSTATUS)0xC0000005);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
        CHECK(pNtQueryEvent(ev, 0, ro, 8, NULL) == (NTSTATUS)0xC0000005);
        LONG qbuf[2] = { 0 };
        CHECK(pNtQueryEvent(ev, 0, qbuf, 8, (ULONG *)ro) == (NTSTATUS)0xC0000005);
        CloseHandle(ev);

        HANDLE mx = NULL;
        CHECK(pNtCreateMutant(&mx, MUTANT_ALL_ACCESS, NULL, TRUE) == 0 && mx);
        CHECK(pNtReleaseMutant(mx, (LONG *)ro) == (NTSTATUS)0xC0000005);
        CHECK(pNtReleaseMutant(mx, NULL) == 0);   /* still owned -> succeeds */
        CloseHandle(mx);

        HANDLE sm = NULL;
        CHECK(pNtCreateSem(&sm, SEMAPHORE_ALL_ACCESS, NULL, 0, 2) == 0 && sm);
        CHECK(pNtReleaseSem(sm, 1, (LONG *)ro) == (NTSTATUS)0xC0000005);
        CHECK(WaitForSingleObject(sm, 0) == WAIT_TIMEOUT);   /* not mutated */
        CloseHandle(sm);

        HANDLE tm = NULL;
        CHECK(pNtCreateTimer(&tm, TIMER_ALL_ACCESS, NULL, 0) == 0 && tm);
        CHECK(pNtCancelTimer(tm, (BOOLEAN *)ro) == (NTSTATUS)0xC0000005);
        CloseHandle(tm);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(guard, 0, MEM_RELEASE);
    VirtualFree(bad, 0, MEM_RELEASE);
}

/* The packet ring grows by doubling with the port lock held (bug: an unchecked allocation; a failed one now fails
 * the post with ERROR_NO_SYSTEM_RESOURCES / STATUS_INSUFFICIENT_RESOURCES instead of crashing the poster). Growth
 * with the head wrapped around keeps every packet, in order. */
static void test_ring_growth(void)
{
    HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(p != NULL);
    if (!p) return;
    ULONG_PTR next_post = 0, next_get = 0;
    int bad = 0, failed = 0;
    for (int round = 0; round < 2000; round++) {   /* 50 in, 30 out: the head moves while the ring doubles */
        for (int i = 0; i < 50; i++, next_post++) if (!PostQueuedCompletionStatus(p, (DWORD)next_post, next_post, (OVERLAPPED *)(next_post * 8))) failed++;
        for (int i = 0; i < 30; i++, next_get++) {
            DWORD b; ULONG_PTR k; OVERLAPPED *o;
            if (!GetQueuedCompletionStatus(p, &b, &k, &o, 0) || k != next_get || b != (DWORD)next_get || o != (OVERLAPPED *)(next_get * 8)) bad++;
        }
    }
    OVERLAPPED_ENTRY e[256]; ULONG n;
    while (next_get < next_post && GetQueuedCompletionStatusEx(p, e, 256, &n, 0, FALSE))
        for (ULONG i = 0; i < n; i++, next_get++) if (e[i].lpCompletionKey != next_get) bad++;
    CHECK(!failed && !bad && next_get == next_post);
    DWORD b; ULONG_PTR k; OVERLAPPED *o;
    CHECK(!GetQueuedCompletionStatus(p, &b, &k, &o, 0) && GetLastError() == WAIT_TIMEOUT);
    CloseHandle(p);
}
int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "tpio")) { test_threadpool_io(); test_threadpool_io_lows(); if (!fails) printf("IOCP TPIO OK\n"); return fails != 0; }
    if (argc > 1 && !strcmp(argv[1], "child")) return 3;
    if (argc > 1 && !strcmp(argv[1], "unbuffered")) { test_unbuffered(); if (!fails) printf("IOCP UNBUFFERED OK\n"); return fails != 0; }
    if (argc > 1 && !strcmp(argv[1], "async")) { test_async_files(); if (!fails) printf("IOCP ASYNC OK\n"); return fails != 0; }
    if (argc > 2 && !strcmp(argv[1], "partial")) {
        /* an overlapped read of a file only partly in the page cache (tests/run_tests.sh evicts it and reads its start
         * back): the read completes whole. Bug: RWF_NOWAIT read the cached start, the ReadFile completed with only
         * those bytes and the rest of the buffer kept what was there before (Polygon: pak chunk checksum errors) */
        HANDLE f = CreateFileA(argv[2], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        DWORD size = GetFileSize(f, NULL), got = 0;
        unsigned char *buf = malloc(size);
        memset(buf, 0xAA, size);
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL ok = ReadFile(f, buf, size, NULL, &ov);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING);
        CHECK(GetOverlappedResult(f, &ov, &got, TRUE));
        if (got != size) { printf("FAIL partial: %lu of %lu bytes\n", got, size); fails++; }
        DWORD bad = 0;
        for (DWORD i = 0; i < size; i++) if (buf[i]) { bad = i + 1; break; }
        if (bad) { printf("FAIL partial: byte %lu is not the file's\n", bad - 1); fails++; }
        CloseHandle(ov.hEvent); CloseHandle(f); free(buf);
        if (!fails) printf("IOCP PARTIAL OK\n");
        return fails != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "cancelpart")) {
        /* CancelIoEx after part of an overlapped read was done (TITANIA_IO_URING=short + TITANIA_TEST_HOOKS=1: 64 KiB ring
         * requests, a pause after each for a cancel): the read fails with ERROR_OPERATION_ABORTED and reports the
         * bytes that were read, as on Windows. Bug: it completed successfully with a short count (65536 of 262144),
         * which a program takes for the whole read or for the end of the file */
        const DWORD size = 256 << 10;
        unsigned char *buf = malloc(size);
        memset(buf, 0x5A, size);
        HANDLE w = CreateFileA("iocp_cancelpart.bin", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD wr = 0;
        CHECK(w != INVALID_HANDLE_VALUE && WriteFile(w, buf, size, &wr, NULL) && wr == size);
        CloseHandle(w);
        HANDLE f = CreateFileA("iocp_cancelpart.bin", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        memset(buf, 0xAA, size);
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD got = 12345;
        BOOL ok = ReadFile(f, buf, size, NULL, &ov);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING);
        volatile unsigned char *v = buf;
        for (int i = 0; i < 5000 && v[65535] != 0x5A; i++) Sleep(1);   /* the first part is in */
        CHECK(v[65535] == 0x5A);
        CHECK(CancelIoEx(f, &ov));
        SetLastError(0xdeadbeef);
        ok = GetOverlappedResult(f, &ov, &got, TRUE);
        DWORD e = GetLastError();
        if (ok || e != ERROR_OPERATION_ABORTED || got != 65536 || ov.Internal != (ULONG_PTR)0xC0000120 /* STATUS_CANCELLED */) {
            printf("FAIL cancelpart: ok %d error %lu bytes %lu status 0x%lx (want 0, 995, 65536, 0xc0000120)\n", ok, e, got, (unsigned long)ov.Internal);
            fails++;
        }
        CHECK(buf[65536] == 0xAA);   /* nothing after the cancel */
        SetLastError(0xdeadbeef);
        CHECK(!CancelIoEx(f, &ov) && GetLastError() == ERROR_NOT_FOUND);   /* nothing left to cancel */
        CloseHandle(ov.hEvent); CloseHandle(f); free(buf);
        if (!fails) printf("IOCP CANCELPART OK\n");
        return fails != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "wfail")) {
        /* an overlapped write whose rest fails after a part went in (TITANIA_IO_URING=wfail + TITANIA_TEST_HOOKS=1: the
         * first half is written, the rest fails with ENOSPC): WriteFile fails with ERROR_DISK_FULL, as on Windows.
         * Bug (review 117 L2 follow-up): it succeeded with the half */
        const DWORD size = 8192;
        unsigned char *buf = malloc(size);
        memset(buf, 0x5A, size);
        HANDLE f = CreateFileA("iocp_wfail.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD wr = 12345;
        SetLastError(0xdeadbeef);
        BOOL ok = WriteFile(f, buf, size, &wr, &ov);
        DWORD e = GetLastError();
        if (!ok && e == ERROR_IO_PENDING) { ok = GetOverlappedResult(f, &ov, &wr, TRUE); e = GetLastError(); }
        if (ok || e != ERROR_DISK_FULL) { printf("FAIL wfail: ok %d error %lu bytes %lu (want 0, 112)\n", ok, e, wr); fails++; }
        CloseHandle(ov.hEvent); CloseHandle(f);
        /* ... and a synchronous one (bug: it succeeded with the half) */
        f = CreateFileA("iocp_wfail2.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        wr = 12345;
        SetLastError(0xdeadbeef);
        ok = WriteFile(f, buf, size, &wr, NULL);
        e = GetLastError();
        if (ok || e != ERROR_DISK_FULL || wr) { printf("FAIL wfail sync: ok %d error %lu bytes %lu (want 0, 112, 0)\n", ok, e, wr); fails++; }
        CloseHandle(f); free(buf);
        if (!fails) printf("IOCP WFAIL OK\n");
        return fails != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "tmpfs")) { test_tmpfs_files(); if (!fails) printf("IOCP TMPFS OK\n"); return fails != 0; }
    DWORD bytes; ULONG_PTR key; OVERLAPPED *ov;

    /* posting and waiting */
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 0) && GetLastError() == WAIT_TIMEOUT && ov == NULL);
    CHECK(PostQueuedCompletionStatus(port, 7, 0x1234, (OVERLAPPED *)0x5678));
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 0) && bytes == 7 && key == 0x1234 && ov == (OVERLAPPED *)0x5678);
    HANDLE th = CreateThread(NULL, 0, poster, (void *)99, 0, NULL);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 5000) && bytes == 42 && key == 99);   /* wakes on a post from another thread */
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    for (int i = 0; i < 3; i++) PostQueuedCompletionStatus(port, i, i, NULL);
    OVERLAPPED_ENTRY e[8]; ULONG n = 0;
    CHECK(GetQueuedCompletionStatusEx(port, e, 8, &n, 0, FALSE) && n == 3 && e[0].lpCompletionKey == 0 && e[2].dwNumberOfBytesTransferred == 2);
    CHECK(!GetQueuedCompletionStatusEx(port, e, 8, &n, 10, FALSE) && GetLastError() == WAIT_TIMEOUT && n == 0);

    /* overlapped file I/O completes synchronously and still queues a packet */
    HANDLE f = CreateFileA("iocp_test.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(CreateIoCompletionPort(f, port, 0xF11E, 0) == port);
    CHECK(CreateIoCompletionPort(f, port, 0xF11E, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);   /* one port per handle */
    OVERLAPPED wo = { 0 }; wo.Offset = 10;
    DWORD done = 0;
    CHECK(WriteFile(f, "completion", 10, &done, &wo) && done == 10);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && key == 0xF11E && ov == &wo && bytes == 10);
    CHECK(GetOverlappedResult(f, &wo, &done, FALSE) && done == 10 && HasOverlappedIoCompleted(&wo));
    char buf[32] = { 0 }; OVERLAPPED ro = { 0 }; ro.Offset = 10;
    CHECK(ReadFile(f, buf, 10, &done, &ro) && !memcmp(buf, "completion", 10));
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &ro && bytes == 10);
    /* reading past the end: pending (Windows 8+), the packet carries ERROR_HANDLE_EOF */
    OVERLAPPED eo = { 0 }; eo.Offset = 100;
    CHECK(!ReadFile(f, buf, 4, &done, &eo) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &eo && GetLastError() == ERROR_HANDLE_EOF);
    CHECK(!GetOverlappedResult(f, &eo, &done, TRUE) && GetLastError() == ERROR_HANDLE_EOF);
    /* the low bit of hEvent keeps an operation off the port; the event itself is still set */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    OVERLAPPED qo = { 0 }; qo.hEvent = (HANDLE)((ULONG_PTR)ev | 1);
    CHECK(WriteFile(f, "x", 1, &done, &qo));
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 50) && GetLastError() == WAIT_TIMEOUT);
    /* FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: synchronous successes queue nothing */
    CHECK(SetFileCompletionNotificationModes(f, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS));
    OVERLAPPED so = { 0 };
    CHECK(WriteFile(f, "y", 1, &done, &so));
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 50) && GetLastError() == WAIT_TIMEOUT);
    CHECK(!CancelIoEx(f, NULL) && GetLastError() == ERROR_NOT_FOUND);   /* nothing pending */
    CloseHandle(ev); CloseHandle(f);

    /* a job reports its processes to its port */
    HANDLE job = CreateJobObjectA(NULL, NULL);
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp = { (void *)0xBEEF, port };
    CHECK(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &acp, sizeof acp));
    char self[MAX_PATH], cmd[MAX_PATH + 16]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
    CHECK(AssignProcessToJobObject(job, pi.hProcess));
    ResumeThread(pi.hThread);
    int seen_new = 0, seen_exit = 0, seen_zero = 0;
    for (int i = 0; i < 3; i++) {
        if (!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 10000)) break;
        CHECK(key == 0xBEEF);
        if (bytes == JOB_OBJECT_MSG_NEW_PROCESS && (DWORD)(ULONG_PTR)ov == pi.dwProcessId) seen_new++;
        if (bytes == JOB_OBJECT_MSG_EXIT_PROCESS && (DWORD)(ULONG_PTR)ov == pi.dwProcessId) seen_exit++;
        if (bytes == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) seen_zero++;
    }
    CHECK(seen_new == 1 && seen_exit == 1 && seen_zero == 1);
    DWORD code = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 3);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(job);
    CloseHandle(port);

    test_close_port();
    test_cancel_sync();
    test_alertable();
    test_nt_remove();
    test_lifo();
    test_waitable_port();
    test_unbuffered();
    test_async_files();
    test_tmpfs_files();
    test_iocp_parity_371();
    test_ring_growth();
    if (!fails) printf("IOCP OK\n");
    return fails;
}
