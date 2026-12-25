/* Regression tests for Hunt-8 Wave 4 Batch 4B:
 *   - H8HP-8: refcounted PipeConnFd (zero per-op fcntl(F_DUPFD_CLOEXEC)+close on overlapped pipe I/O,
 *             concurrent CancelIoEx / DisconnectNamedPipe / reconnect / CloseHandle stress, zero FD leak)
 *   - H8U-8:  i386 RtlWalkFrameChain, RtlCaptureStackBackTrace, and RtlGetCallersAddress resolve
 *             tt_real_return on outer frames i >= 1 holding the pending stack-overflow trampoline
 *   - H8U-14: unified tt_vdso_exec_range (syscall/vDSO + SEH32 host-range sanity)
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        LONG _n = InterlockedIncrement(&g_fail); \
        if (_n <= 32) { \
            fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                    __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
            fflush(stderr); \
        } \
    } \
} while (0)

typedef ULONG (WINAPI *pRtlWalkFrameChain)(PVOID *, ULONG, ULONG);
typedef USHORT (WINAPI *pRtlCaptureStackBackTrace)(ULONG, ULONG, PVOID *, PULONG);
typedef void (WINAPI *pRtlGetCallersAddress)(PVOID *, PVOID *);
typedef LONG (WINAPI *pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

/* ============================================================================
 * Helpers
 * ============================================================================ */

static int count_open_fds(void)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    do {
        if (fd.cFileName[0] != '.') n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

/* ============================================================================
 * H8HP-8: Overlapped named pipe hot path + concurrent disconnect/cancel/close
 * ============================================================================ */

static volatile LONG g_apc_done = 0;
static volatile DWORD g_apc_err = 0;
static volatile DWORD g_apc_bytes = 0;

static void WINAPI pipe_apc_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    g_apc_err = err;
    g_apc_bytes = bytes;
    InterlockedIncrement(&g_apc_done);
}

/* Cross-process client helper mode: connects to the parent's named pipe so in-process
 * pipe_conn is bypassed and EVERY pending overlapped ReadFile/ReadFileEx hits tt_async_io
 * (io_uring + PipeConnFd fast path). */
static int run_h8hp8_xproc_child(const char *pname, int n_iocp, int n_apc)
{
    HANDLE cli = INVALID_HANDLE_VALUE;
    for (int tries = 0; tries < 200; tries++) {
        cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (cli != INVALID_HANDLE_VALUE) break;
        if (GetLastError() == ERROR_PIPE_BUSY) WaitNamedPipeA(pname, 50);
        else Sleep(5);
    }
    if (cli == INVALID_HANDLE_VALUE) return 2;

    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    /* Phase 1: child echoes 1-byte ack-driven writes to parent's pending overlapped reads */
    for (int i = 0; i < n_iocp; i++) {
        DWORD tx[4] = { (DWORD)i, ~(DWORD)i, 0x58505243u, (DWORD)(i ^ 0xA5A5u) };
        DWORD wr = 0;
        ResetEvent(ov.hEvent);
        BOOL ok = WriteFile(cli, tx, sizeof(tx), &wr, &ov);
        if (!ok) {
            if (GetLastError() != ERROR_IO_PENDING || !GetOverlappedResult(cli, &ov, &wr, TRUE)) {
                CloseHandle(ov.hEvent); CloseHandle(cli); return 3;
            }
        }
        if (wr != sizeof(tx)) { CloseHandle(ov.hEvent); CloseHandle(cli); return 4; }
        /* Wait for parent's 4-byte ack so parent posts its next pending ReadFile BEFORE we write */
        DWORD ack = 0, rd = 0;
        ResetEvent(ov.hEvent);
        ok = ReadFile(cli, &ack, sizeof(ack), &rd, &ov);
        if (!ok) {
            if (GetLastError() != ERROR_IO_PENDING || !GetOverlappedResult(cli, &ov, &rd, TRUE)) {
                CloseHandle(ov.hEvent); CloseHandle(cli); return 5;
            }
        }
        if (rd != sizeof(ack) || ack != (DWORD)i) { CloseHandle(ov.hEvent); CloseHandle(cli); return 6; }
    }
    /* Phase 2: child reads via ReadFileEx APC from parent */
    for (int i = 0; i < n_apc; i++) {
        DWORD rx[4] = { 0, 0, 0, 0 };
        OVERLAPPED aov = { 0 };
        g_apc_done = 0; g_apc_err = 9999; g_apc_bytes = 0;
        if (!ReadFileEx(cli, rx, sizeof(rx), &aov, pipe_apc_cb)) {
            CloseHandle(ov.hEvent); CloseHandle(cli); return 7;
        }
        for (int spin = 0; spin < 400 && !InterlockedCompareExchange(&g_apc_done, 0, 0); spin++)
            SleepEx(25, TRUE);
        if (g_apc_done != 1 || g_apc_err != 0 || g_apc_bytes != sizeof(rx) || rx[0] != (DWORD)(i + 20000)) {
            CloseHandle(ov.hEvent); CloseHandle(cli); return 8;
        }
        DWORD ack = (DWORD)(i + 20000), wr = 0;
        ResetEvent(ov.hEvent);
        BOOL ok = WriteFile(cli, &ack, sizeof(ack), &wr, &ov);
        if (!ok && (GetLastError() != ERROR_IO_PENDING || !GetOverlappedResult(cli, &ov, &wr, TRUE))) {
            CloseHandle(ov.hEvent); CloseHandle(cli); return 9;
        }
    }
    CloseHandle(ov.hEvent);
    CloseHandle(cli);
    return 0;
}

static void test_h8hp8_xproc_overlapped_hotpath(const char *self_exe)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\titania_h8hp8_xp_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE srv = CreateNamedPipeA(
        pname,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        1, 65536, 65536, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA xproc");
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE iocp = CreateIoCompletionPort(srv, NULL, 0x1441u, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort xproc");

    OVERLAPPED cov = { 0 };
    cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL cok = ConnectNamedPipe(srv, &cov);
    CHECK(!cok && GetLastError() == ERROR_IO_PENDING, "xproc ConnectNamedPipe pending");

    const int N_IOCP = 1200;
    const int N_APC = 400;
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "\"%s\" h8hp8-child %s %d %d", self_exe, pname, N_IOCP, N_APC);
    STARTUPINFOA si = { 0 };
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = { 0 };
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "xproc CreateProcessA");
    if (!spawned) {
        CloseHandle(cov.hEvent); CloseHandle(srv); CloseHandle(iocp);
        return;
    }

    DWORD dummy = 0;
    CHECK(GetOverlappedResult(srv, &cov, &dummy, TRUE), "xproc ConnectNamedPipe GOR");
    {
        DWORD got = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
        (void)GetQueuedCompletionStatus(iocp, &got, &key, &pov, 0);
    }
    CloseHandle(cov.hEvent);

    OVERLAPPED rov = { 0 }, wov = { 0 };
    rov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < N_IOCP; i++) {
        DWORD rx[4] = { 0, 0, 0, 0 };
        DWORD got = 0;
        ResetEvent(rov.hEvent);
        BOOL rok = ReadFile(srv, rx, sizeof(rx), &got, &rov);
        if (!rok) CHECK(GetLastError() == ERROR_IO_PENDING, "xproc ReadFile pending iter=%d", i);
        ULONG_PTR key = 0; LPOVERLAPPED pov = NULL; DWORD cbytes = 0;
        CHECK(GetQueuedCompletionStatus(iocp, &cbytes, &key, &pov, 5000), "xproc GQCS iter=%d", i);
        CHECK(key == 0x1441u && pov == &rov && cbytes == sizeof(rx), "xproc GQCS mismatch iter=%d", i);
        CHECK(rx[0] == (DWORD)i && rx[1] == ~(DWORD)i && rx[2] == 0x58505243u,
              "xproc payload mismatch iter=%d", i);

        DWORD ack = (DWORD)i, wr = 0;
        ResetEvent(wov.hEvent);
        BOOL wok = WriteFile(srv, &ack, sizeof(ack), &wr, &wov);
        if (!wok) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "xproc ack pending iter=%d", i);
            CHECK(GetOverlappedResult(srv, &wov, &wr, TRUE), "xproc ack GOR iter=%d", i);
        }
        CHECK(GetQueuedCompletionStatus(iocp, &cbytes, &key, &pov, 5000), "xproc ack GQCS iter=%d", i);
    }
    for (int i = 0; i < N_APC; i++) {
        DWORD tx[4] = { (DWORD)(i + 20000), ~(DWORD)(i + 20000), 0x41504358u, (DWORD)i };
        DWORD wr = 0, cbytes = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
        ResetEvent(wov.hEvent);
        BOOL wok = WriteFile(srv, tx, sizeof(tx), &wr, &wov);
        if (!wok) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "xproc apc write pending iter=%d", i);
            CHECK(GetOverlappedResult(srv, &wov, &wr, TRUE), "xproc apc write GOR iter=%d", i);
        }
        CHECK(GetQueuedCompletionStatus(iocp, &cbytes, &key, &pov, 5000), "xproc apc write GQCS iter=%d", i);

        DWORD ack = 0, rd = 0;
        ResetEvent(rov.hEvent);
        BOOL rok = ReadFile(srv, &ack, sizeof(ack), &rd, &rov);
        if (!rok) CHECK(GetLastError() == ERROR_IO_PENDING, "xproc apc ack read pending iter=%d", i);
        CHECK(GetQueuedCompletionStatus(iocp, &cbytes, &key, &pov, 5000), "xproc apc ack GQCS iter=%d", i);
        CHECK(cbytes == sizeof(ack) && ack == (DWORD)(i + 20000), "xproc apc ack mismatch iter=%d", i);
    }

    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "xproc child wait");
    DWORD ec = 999;
    CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0, "xproc child exit=%lu", (unsigned long)ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(rov.hEvent);
    CloseHandle(wov.hEvent);
    CloseHandle(srv);
    CloseHandle(iocp);
}

static void test_h8hp8_overlapped_hotpath(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\titania_h8hp8_hot_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE srv = CreateNamedPipeA(
        pname,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        1, 65536, 65536, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA hotpath");
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE iocp = CreateIoCompletionPort(srv, NULL, 0x1440u, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort hotpath");

    OVERLAPPED cov = { 0 };
    cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL cok = ConnectNamedPipe(srv, &cov);
    CHECK(!cok && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe pending cok=%d", (int)cok);

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA client hotpath");

    DWORD dummy = 0;
    CHECK(GetOverlappedResult(srv, &cov, &dummy, TRUE), "ConnectNamedPipe GOR");
    /* Drain ConnectNamedPipe IOCP completion if queued */
    {
        DWORD got = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED pov = NULL;
        (void)GetQueuedCompletionStatus(iocp, &got, &key, &pov, 0);
    }
    CloseHandle(cov.hEvent);

    /* 1500 pending overlapped reads on server (io_uring fast path): issue ReadFile BEFORE WriteFile */
    const int N_IOCP = 1500;
    OVERLAPPED rov = { 0 };
    rov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    OVERLAPPED wov = { 0 };
    wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    int pending_count = 0;
    for (int i = 0; i < N_IOCP; i++) {
        DWORD rx[4] = { 0, 0, 0, 0 };
        DWORD got = 0;
        ResetEvent(rov.hEvent);
        BOOL rok = ReadFile(srv, rx, sizeof(rx), &got, &rov);
        if (!rok) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "ReadFile pending iter=%d", i);
            pending_count++;
        }

        DWORD tx[4] = { (DWORD)i, ~(DWORD)i, 0x48384850u, (DWORD)(i ^ 0x5A5Au) };
        DWORD wr = 0;
        ResetEvent(wov.hEvent);
        BOOL wok = WriteFile(cli, tx, sizeof(tx), &wr, &wov);
        if (!wok) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "WriteFile pending iter=%d", i);
            CHECK(GetOverlappedResult(cli, &wov, &wr, TRUE), "WriteFile GOR iter=%d", i);
        }
        CHECK(wr == sizeof(tx), "WriteFile bytes=%lu iter=%d", (unsigned long)wr, i);

        ULONG_PTR key = 0;
        LPOVERLAPPED pov = NULL;
        DWORD cbytes = 0;
        CHECK(GetQueuedCompletionStatus(iocp, &cbytes, &key, &pov, 5000), "GQCS iter=%d", i);
        CHECK(key == 0x1440u && pov == &rov && cbytes == sizeof(rx),
              "GQCS mismatch iter=%d key=%#lx bytes=%lu", i, (unsigned long)key, (unsigned long)cbytes);
        CHECK(rx[0] == tx[0] && rx[1] == tx[1] && rx[2] == tx[2] && rx[3] == tx[3],
              "payload mismatch iter=%d", i);
    }
    CHECK(pending_count == N_IOCP, "expected all %d reads to pend, got %d", N_IOCP, pending_count);

    /* 500 pending ReadFileEx APC reads on client */
    const int N_APC = 500;
    for (int i = 0; i < N_APC; i++) {
        DWORD rx[4] = { 0, 0, 0, 0 };
        OVERLAPPED aov = { 0 };
        g_apc_done = 0;
        g_apc_err = 9999;
        g_apc_bytes = 0;
        CHECK(ReadFileEx(cli, rx, sizeof(rx), &aov, pipe_apc_cb), "ReadFileEx iter=%d", i);

        DWORD tx[4] = { (DWORD)(i + 10000), ~(DWORD)(i + 10000), 0x41504338u, (DWORD)i };
        DWORD wr = 0;
        ResetEvent(wov.hEvent);
        BOOL wok = WriteFile(srv, tx, sizeof(tx), &wr, &wov);
        if (!wok) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "srv WriteFile pending iter=%d", i);
            CHECK(GetOverlappedResult(srv, &wov, &wr, TRUE), "srv WriteFile GOR iter=%d", i);
        }
        /* Drain srv IOCP write completion */
        {
            DWORD cbytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED pov = NULL;
            CHECK(GetQueuedCompletionStatus(iocp, &cbytes, &key, &pov, 5000), "srv write GQCS iter=%d", i);
        }
        for (int spin = 0; spin < 200 && !InterlockedCompareExchange(&g_apc_done, 0, 0); spin++)
            SleepEx(25, TRUE);
        CHECK(g_apc_done == 1 && g_apc_err == 0 && g_apc_bytes == sizeof(rx),
              "APC iter=%d done=%ld err=%lu bytes=%lu",
              i, (long)g_apc_done, (unsigned long)g_apc_err, (unsigned long)g_apc_bytes);
        CHECK(rx[0] == tx[0] && rx[1] == tx[1] && rx[2] == tx[2] && rx[3] == tx[3],
              "APC payload mismatch iter=%d", i);
    }

    CloseHandle(rov.hEvent);
    CloseHandle(wov.hEvent);
    CloseHandle(cli);
    CloseHandle(srv);
    CloseHandle(iocp);
}

typedef struct {
    HANDLE srv;
    HANDLE go_ev;
    int mode; /* 0 = CancelIoEx + DisconnectNamedPipe, 1 = DisconnectNamedPipe only */
} RaceDisconnArgs;

static DWORD WINAPI race_disconn_thread(LPVOID param)
{
    RaceDisconnArgs *a = (RaceDisconnArgs *)param;
    WaitForSingleObject(a->go_ev, 5000);
    if (a->mode == 0)
        (void)CancelIoEx(a->srv, NULL);
    (void)DisconnectNamedPipe(a->srv);
    return 0;
}

typedef struct {
    HANDLE h;
    HANDLE go_ev;
} RaceCloseArgs;

static DWORD WINAPI race_close_thread(LPVOID param)
{
    RaceCloseArgs *a = (RaceCloseArgs *)param;
    WaitForSingleObject(a->go_ev, 5000);
    CloseHandle(a->h);
    return 0;
}

static void test_h8hp8_disconnect_cancel_close_stress(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\titania_h8hp8_race_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE srv = CreateNamedPipeA(
        pname,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        1, 16384, 16384, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA stress");
    if (srv == INVALID_HANDLE_VALUE) return;

    int fd_before = count_open_fds();

    HANDLE ev0 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    /* 120 disconnect/reconnect cycles with concurrent pending overlapped reads + CancelIoEx + DisconnectNamedPipe */
    const int CYCLES = 120;
    for (int k = 0; k < CYCLES; k++) {
        OVERLAPPED cov = { 0 };
        cov.hEvent = ev0;
        ResetEvent(ev0);
        BOOL cok = ConnectNamedPipe(srv, &cov);
        DWORD cerr = cok ? 0 : GetLastError();
        CHECK(cok || cerr == ERROR_IO_PENDING || cerr == ERROR_PIPE_CONNECTED,
              "cycle %d ConnectNamedPipe err=%lu", k, (unsigned long)cerr);

        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "cycle %d CreateFileA", k);
        if (cli == INVALID_HANDLE_VALUE) break;

        if (!cok && cerr == ERROR_IO_PENDING) {
            DWORD tmp = 0;
            CHECK(GetOverlappedResult(srv, &cov, &tmp, TRUE), "cycle %d Connect GOR", k);
        }

        /* Issue 2 pending overlapped reads on Client k */
        DWORD rbuf0 = 0, rbuf1 = 0;
        DWORD got0 = 0, got1 = 0;
        OVERLAPPED ov0 = { 0 }, ov1 = { 0 };
        ov0.hEvent = ev0;
        ov1.hEvent = ev1;
        ResetEvent(ev0);
        ResetEvent(ev1);
        BOOL r0 = ReadFile(srv, &rbuf0, sizeof(rbuf0), &got0, &ov0);
        DWORD e0 = r0 ? 0 : GetLastError();
        BOOL r1 = ReadFile(srv, &rbuf1, sizeof(rbuf1), &got1, &ov1);
        DWORD e1 = r1 ? 0 : GetLastError();
        CHECK(!r0 && e0 == ERROR_IO_PENDING, "cycle %d r0 pending e0=%lu", k, (unsigned long)e0);
        CHECK(!r1 && e1 == ERROR_IO_PENDING, "cycle %d r1 pending e1=%lu", k, (unsigned long)e1);

        if ((k % 3) == 0) {
            /* Concurrent CancelIoEx/DisconnectNamedPipe from another thread */
            ResetEvent(go_ev);
            RaceDisconnArgs rda = { srv, go_ev, (k & 1) };
            HANDLE th = CreateThread(NULL, 0, race_disconn_thread, &rda, 0, NULL);
            CHECK(th != NULL, "cycle %d CreateThread race_disconn", k);
            SetEvent(go_ev);
            if (k & 2) {
                DWORD marker = 0xAAAA0000u | (DWORD)k;
                DWORD wr = 0;
                (void)WriteFile(cli, &marker, sizeof(marker), &wr, NULL);
            }
            if (th) {
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "cycle %d join race_disconn", k);
                CloseHandle(th);
            }
        } else {
            if ((k % 3) == 1) (void)CancelIoEx(srv, &ov0);
            CHECK(DisconnectNamedPipe(srv), "cycle %d DisconnectNamedPipe", k);
        }

        /* Both pending reads from Client k must complete promptly (no hang) */
        CHECK(WaitForSingleObject(ev0, 5000) == WAIT_OBJECT_0, "cycle %d ov0 wait", k);
        CHECK(WaitForSingleObject(ev1, 5000) == WAIT_OBJECT_0, "cycle %d ov1 wait", k);
        DWORD fin0 = 0, fin1 = 0;
        BOOL ok0 = GetOverlappedResult(srv, &ov0, &fin0, FALSE);
        BOOL ok1 = GetOverlappedResult(srv, &ov1, &fin1, FALSE);
        if (ok0 && fin0 == sizeof(DWORD))
            CHECK(rbuf0 == (0xAAAA0000u | (DWORD)k), "cycle %d stale data rbuf0=%#lx", k, (unsigned long)rbuf0);
        if (ok1 && fin1 == sizeof(DWORD))
            CHECK(rbuf1 == (0xAAAA0000u | (DWORD)k), "cycle %d stale data rbuf1=%#lx", k, (unsigned long)rbuf1);
        CloseHandle(cli);

        /* Reconnect Client k+1 and verify clean isolated data delivery */
        ResetEvent(ev0);
        memset(&cov, 0, sizeof(cov));
        cov.hEvent = ev0;
        cok = ConnectNamedPipe(srv, &cov);
        cerr = cok ? 0 : GetLastError();
        CHECK(cok || cerr == ERROR_IO_PENDING || cerr == ERROR_PIPE_CONNECTED,
              "cycle %d reconnect ConnectNamedPipe err=%lu", k, (unsigned long)cerr);

        HANDLE cli2 = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli2 != INVALID_HANDLE_VALUE, "cycle %d reconnect CreateFileA", k);
        if (cli2 == INVALID_HANDLE_VALUE) break;
        if (!cok && cerr == ERROR_IO_PENDING) {
            DWORD tmp = 0;
            CHECK(GetOverlappedResult(srv, &cov, &tmp, TRUE), "cycle %d reconnect GOR", k);
        }

        DWORD expect = 0xBBBB0000u | (DWORD)k;
        DWORD wr = 0;
        CHECK(WriteFile(cli2, &expect, sizeof(expect), &wr, NULL) && wr == sizeof(expect),
              "cycle %d cli2 WriteFile", k);
        DWORD got_val = 0, got_n = 0;
        ResetEvent(ev0);
        memset(&ov0, 0, sizeof(ov0));
        ov0.hEvent = ev0;
        BOOL rk = ReadFile(srv, &got_val, sizeof(got_val), &got_n, &ov0);
        if (!rk) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "cycle %d cli2 read pending", k);
            CHECK(GetOverlappedResult(srv, &ov0, &got_n, TRUE), "cycle %d cli2 read GOR", k);
        }
        CHECK(got_n == sizeof(expect) && got_val == expect,
              "cycle %d cross-client bleed got=%#lx expect=%#lx n=%lu",
              k, (unsigned long)got_val, (unsigned long)expect, (unsigned long)got_n);

        CHECK(DisconnectNamedPipe(srv), "cycle %d second DisconnectNamedPipe", k);
        CloseHandle(cli2);
    }

    /* Concurrent CloseHandle while overlapped reads are pending (20 cycles) */
    for (int j = 0; j < 20; j++) {
        char cname[128];
        snprintf(cname, sizeof(cname), "\\\\.\\pipe\\titania_h8hp8_cls_%lu_%d",
                 (unsigned long)GetCurrentProcessId(), j);
        HANDLE s = CreateNamedPipeA(
            cname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        CHECK(s != INVALID_HANDLE_VALUE, "close-race %d CreateNamedPipeA", j);
        if (s == INVALID_HANDLE_VALUE) break;
        OVERLAPPED cov = { 0 };
        cov.hEvent = ev0;
        ResetEvent(ev0);
        BOOL cok = ConnectNamedPipe(s, &cov);
        HANDLE c = CreateFileA(cname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(c != INVALID_HANDLE_VALUE, "close-race %d CreateFileA", j);
        if (!cok && GetLastError() == ERROR_IO_PENDING) {
            DWORD tmp = 0;
            (void)GetOverlappedResult(s, &cov, &tmp, TRUE);
        }
        DWORD buf = 0, got = 0;
        OVERLAPPED rov = { 0 };
        rov.hEvent = ev1;
        ResetEvent(ev1);
        BOOL rok = ReadFile(s, &buf, sizeof(buf), &got, &rov);
        CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "close-race %d ReadFile pending", j);

        ResetEvent(go_ev);
        RaceCloseArgs rca = { s, go_ev };
        HANDLE th = CreateThread(NULL, 0, race_close_thread, &rca, 0, NULL);
        SetEvent(go_ev);
        CHECK(WaitForSingleObject(ev1, 5000) == WAIT_OBJECT_0, "close-race %d ov wait", j);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "close-race %d join", j);
            CloseHandle(th);
        }
        CloseHandle(c);
    }

    int fd_after = count_open_fds();
    if (fd_before > 0 && fd_after > 0) {
        CHECK(fd_after <= fd_before + 6,
              "H8HP-8 FD leak across 140 cycles: before=%d after=%d", fd_before, fd_after);
    }

    CloseHandle(ev0);
    CloseHandle(ev1);
    CloseHandle(go_ev);
    CloseHandle(srv);
}

/* ============================================================================
 * H8U-8: i386 RtlWalkFrameChain / RtlCaptureStackBackTrace / RtlGetCallersAddress
 *        resolve tt_real_return on outer frame i >= 1 holding stack-overflow trampoline
 * ============================================================================ */

static pRtlWalkFrameChain g_walk_chain = NULL;
static pRtlCaptureStackBackTrace g_capture_bt = NULL;
static pRtlGetCallersAddress g_get_callers = NULL;

#ifndef _WIN64

typedef struct {
    void **ret_slot;
    void *orig_ret;
    void *parent_ebp;
    int triggered;
    ULONG wfc_n;
    void *wfc_frames[16];
    USHORT bt_n;
    void *bt_frames[16];
    ULONG bt_hash;
    void *gca_caller;
    void *gca_callers_caller;
} H8U8State;

static H8U8State g_h8u8;

/* Invoked with a synthetic guest frame chained directly to (ret_slot - 4), where
 * [ret_slot - 4] = parent_ebp and [ret_slot] = tt_so_magic (armed by real so_pend).
 * Inside this function we call RtlWalkFrameChain, RtlCaptureStackBackTrace, and
 * RtlGetCallersAddress so frame 0 is this guest helper, frame 1 (i == 1) is the
 * return slot holding tt_so_magic, and frame 2 (i == 2) is parent_ebp's caller. */
__attribute__((noinline, used, optimize("no-omit-frame-pointer")))
static void h8u8_walk_inner(void)
{
    g_h8u8.wfc_n = g_walk_chain(g_h8u8.wfc_frames, 16, 0);
    g_h8u8.bt_hash = 0;
    g_h8u8.bt_n = g_capture_bt(0, 16, g_h8u8.bt_frames, &g_h8u8.bt_hash);
    if (g_get_callers)
        g_get_callers(&g_h8u8.gca_caller, &g_h8u8.gca_callers_caller);
}

/* Builds an i386 EBP frame pointing directly to `outer_ebp` (which is ret_slot - 4)
 * and invokes h8u8_walk_inner() so that:
 *   frame 0 = return address inside h8u8_call_with_ebp (real guest code)
 *   frame 1 = *(outer_ebp + 4) == *ret_slot == tt_so_magic (t->so_slot!)
 *   frame 2 = *(parent_ebp + 4) == real caller above parent_ebp */
__attribute__((noinline, optimize("no-omit-frame-pointer")))
static void h8u8_call_with_ebp(void *outer_ebp)
{
    void (*fn)(void) = h8u8_walk_inner;
    __asm__ volatile(
        "pushl %%ebp\n\t"
        "movl %0, %%ebp\n\t"
        "call *%1\n\t"
        "popl %%ebp\n\t"
        :
        : "r"(outer_ebp), "r"(fn)
        : "eax", "ecx", "edx", "cc", "memory"
    );
}

static int CALLBACK h8u8_font_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type; (void)lp;
    if (g_h8u8.ret_slot && *g_h8u8.ret_slot != g_h8u8.orig_ret) {
        /* so_pend genuinely armed *ret_slot with tt_so_magic! */
        void **slot = g_h8u8.ret_slot;
        void **fake_ebp = slot - 1;
        void *saved_word = *fake_ebp;
        /* Chain [slot - 4] -> parent_ebp (strictly higher on the stack than slot - 4) */
        *fake_ebp = g_h8u8.parent_ebp;
        h8u8_call_with_ebp((void *)fake_ebp);
        *fake_ebp = saved_word;
        g_h8u8.triggered = 1;
    }
    return 0; /* stop after first font */
}

static HDC g_h8u8_dc = NULL;
static LOGFONTA g_h8u8_lf;

/* Calls EnumFontFamiliesExA(dc, &lf, h8u8_font_cb, 0, 0), recording the exact
 * stack address of the return slot pushed by `call` AND the exact real return address. */
__attribute__((noinline, optimize("no-omit-frame-pointer")))
static void h8u8_probe_at_depth(void *parent_ebp)
{
    typedef int (WINAPI *pEnumFontFamiliesExA)(HDC, LPLOGFONTA, FONTENUMPROCA, LPARAM, DWORD);
    static pEnumFontFamiliesExA fn_enum = NULL;
    if (!fn_enum) fn_enum = EnumFontFamiliesExA;

    g_h8u8.parent_ebp = parent_ebp;
    struct {
        H8U8State *st;
        void *cb;
        HDC dc;
        LPLOGFONTA lf;
        pEnumFontFamiliesExA fn;
    } a = { &g_h8u8, (void *)h8u8_font_cb, g_h8u8_dc, &g_h8u8_lf, fn_enum };

    __asm__ volatile(
        "pushl $0\n\t"
        "pushl $0\n\t"
        "pushl 4(%0)\n\t"
        "pushl 12(%0)\n\t"
        "pushl 8(%0)\n\t"
        "movl 0(%0), %%ecx\n\t"
        "leal -4(%%esp), %%eax\n\t"
        "movl %%eax, 0(%%ecx)\n\t"
        "movl $1f, 4(%%ecx)\n\t"
        "call *16(%0)\n\t"
        "1:\n\t"
        :
        : "r"(&a)
        : "eax", "ecx", "edx", "cc", "memory"
    );
}

/* Recurse down toward TEB.DeallocationStack, calling EnumFontFamiliesExA near the
 * stack end in small 256-byte steps so its host stack frame crosses the stack end
 * and arms so_pend on the return slot before guest code overflows. */
__attribute__((noinline, optimize("no-omit-frame-pointer")))
static int h8u8_recurse(int depth, uintptr_t stack_low, void *caller_ebp)
{
    volatile char pad[256];
    pad[0] = (char)depth;
    uintptr_t cur = (uintptr_t)&pad[0];
    if (cur <= stack_low + 0x10000u) {
        h8u8_probe_at_depth(caller_ebp);
        if (g_h8u8.triggered) return depth;
    }
    if (cur <= stack_low + 0x1000u || depth > 4096) return 0;
    void *my_ebp = __builtin_frame_address(0);
    return h8u8_recurse(depth + 1, stack_low, my_ebp) + (pad[0] == 127 ? 1 : 0);
}

static volatile DWORD g_h8u8_tid = 0;

static LONG CALLBACK h8u8_so_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_STACK_OVERFLOW &&
        GetCurrentThreadId() == g_h8u8_tid) {
        ExitThread(0);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI h8u8_thread_proc(LPVOID param)
{
    (void)param;
    g_h8u8_tid = GetCurrentThreadId();
    g_h8u8_dc = GetDC(NULL);
    memset(&g_h8u8_lf, 0, sizeof(g_h8u8_lf));
    g_h8u8_lf.lfCharSet = DEFAULT_CHARSET;
    uintptr_t stack_low = (uintptr_t)__readfsdword(0xE0C); /* TEB.DeallocationStack */
    void *my_ebp = __builtin_frame_address(0);
    memset(&g_h8u8, 0, sizeof(g_h8u8));
    (void)h8u8_recurse(0, stack_low, my_ebp);
    if (g_h8u8_dc) { ReleaseDC(NULL, g_h8u8_dc); g_h8u8_dc = NULL; }
    return 0;
}

static void test_h8u8_i386_real_return_outer_frame(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h8u8_so_veh);
    /* 256 KiB reserved stack so recursion reaches near DeallocationStack quickly (~200 frames) */
    HANDLE th = CreateThread(NULL, 256 * 1024, h8u8_thread_proc, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "H8U-8 CreateThread");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H8U-8 thread join");
        CloseHandle(th);
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
    g_h8u8_tid = 0;

    CHECK(g_h8u8.triggered == 1, "H8U-8 expected so_pend trampoline to arm on i386");
    if (!g_h8u8.triggered) return;

    /* Frame 0 = h8u8_walk_inner, frame 1 = h8u8_call_with_ebp, frame 2 (i >= 1) = *ret_slot (tt_so_magic),
     * frame 3 = outer caller above parent_ebp. Both walkers must recover orig_ret at frame 2 and continue. */
    CHECK(g_h8u8.wfc_n >= 4,
          "H8U-8 RtlWalkFrameChain truncated at %lu frames (expected >= 4)",
          (unsigned long)g_h8u8.wfc_n);
    CHECK(g_h8u8.wfc_n >= 3 && g_h8u8.wfc_frames[2] == g_h8u8.orig_ret,
          "H8U-8 RtlWalkFrameChain frame[2]=%p expected orig_ret=%p",
          g_h8u8.wfc_n >= 3 ? g_h8u8.wfc_frames[2] : NULL, g_h8u8.orig_ret);

    /* RtlCaptureStackBackTrace must also walk PAST frame 2 (tt_so_magic) */
    CHECK(g_h8u8.bt_n >= 4,
          "H8U-8 RtlCaptureStackBackTrace truncated at %u frames (expected >= 4)",
          (unsigned)g_h8u8.bt_n);
    CHECK(g_h8u8.bt_n >= 3 && g_h8u8.bt_frames[2] == g_h8u8.orig_ret,
          "H8U-8 RtlCaptureStackBackTrace frame[2]=%p expected orig_ret=%p",
          g_h8u8.bt_n >= 3 ? g_h8u8.bt_frames[2] : NULL, g_h8u8.orig_ret);

    /* RtlGetCallersAddress (walk_frame_chain_from_impl skip=1): caller=frame[1], callers_caller=frame[2] (orig_ret) */
    if (g_get_callers) {
        CHECK(g_h8u8.gca_caller != NULL && g_h8u8.gca_callers_caller == g_h8u8.orig_ret,
              "H8U-8 RtlGetCallersAddress caller=%p callers_caller=%p (expect %p)",
              g_h8u8.gca_caller, g_h8u8.gca_callers_caller, g_h8u8.orig_ret);
    }
}

#else

__attribute__((noinline))
static void test_h8u8_x64_walk_sanity(void)
{
    void *frames[16] = { 0 };
    ULONG wn = g_walk_chain(frames, 16, 0);
    CHECK(wn >= 2, "x64 RtlWalkFrameChain wn=%lu", (unsigned long)wn);
    ULONG hash = 0;
    USHORT bn = g_capture_bt(0, 16, frames, &hash);
    CHECK(bn >= 2 && hash != 0, "x64 RtlCaptureStackBackTrace bn=%u", (unsigned)bn);
}

#endif

/* ============================================================================
 * H8U-14: vDSO / syscall / SEH sanity (exercises unified tt_vdso_exec_range)
 * ============================================================================ */

static volatile LONG g_veh_hits = 0;
static void *g_av_page = NULL;

static LONG CALLBACK h8u14_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION && g_av_page) {
        DWORD old = 0;
        if (VirtualProtect(g_av_page, 4096, PAGE_READWRITE, &old)) {
            InterlockedIncrement(&g_veh_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h8u14_vdso_syscall_seh_sanity(void)
{
    /* vDSO-backed time/QPC calls */
    LARGE_INTEGER f = { 0 }, q0 = { 0 }, q1 = { 0 };
    CHECK(QueryPerformanceFrequency(&f) && f.QuadPart > 0, "QPF");
    CHECK(QueryPerformanceCounter(&q0) && QueryPerformanceCounter(&q1) && q1.QuadPart >= q0.QuadPart,
          "QPC monotonic");

    /* Direct ntdll syscall path */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtQuerySystemInformation pQsi = ntdll ? (pNtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation") : NULL;
    CHECK(pQsi != NULL, "GetProcAddress NtQuerySystemInformation");
    if (pQsi) {
#ifdef _WIN64
        BYTE buf[64];
#else
        BYTE buf[44];
#endif
        ULONG ret_len = 0;
        LONG st = pQsi(0 /* SystemBasicInformation */, buf, sizeof(buf), &ret_len);
        CHECK(st == 0 && ret_len == sizeof(buf), "NtQuerySystemInformation st=%#lx len=%lu",
              (unsigned long)st, (unsigned long)ret_len);
    }

    /* SEH/VEH fault dispatch + stack walk (exercises host_ranges_init / vdso_lo..vdso_len) */
    g_av_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_av_page != NULL, "VirtualAlloc AV page");
    if (g_av_page) {
        PVOID vh = AddVectoredExceptionHandler(1, h8u14_veh);
        CHECK(vh != NULL, "AddVectoredExceptionHandler");
        g_veh_hits = 0;
        *(volatile DWORD *)g_av_page = 0x1440CAFEu;
        CHECK(g_veh_hits == 1 && *(volatile DWORD *)g_av_page == 0x1440CAFEu,
              "VEH AV recovery hits=%ld val=%#lx",
              (long)g_veh_hits, (unsigned long)*(volatile DWORD *)g_av_page);
        if (vh) RemoveVectoredExceptionHandler(vh);
        VirtualFree(g_av_page, 0, MEM_RELEASE);
        g_av_page = NULL;
    }
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "h8hp8-child") == 0) {
        return run_h8hp8_xproc_child(argv[2], atoi(argv[3]), atoi(argv[4]));
    }
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA ntdll");
    g_walk_chain = (pRtlWalkFrameChain)GetProcAddress(ntdll, "RtlWalkFrameChain");
    g_capture_bt = (pRtlCaptureStackBackTrace)GetProcAddress(ntdll, "RtlCaptureStackBackTrace");
    g_get_callers = (pRtlGetCallersAddress)GetProcAddress(ntdll, "RtlGetCallersAddress");
    CHECK(g_walk_chain != NULL && g_capture_bt != NULL, "walk/bt exports");

    test_h8hp8_overlapped_hotpath();
    test_h8hp8_xproc_overlapped_hotpath(argv[0]);
    test_h8hp8_disconnect_cancel_close_stress();
#ifndef _WIN64
    test_h8u8_i386_real_return_outer_frame();
#else
    test_h8u8_x64_walk_sanity();
#endif
    test_h8u14_vdso_syscall_seh_sanity();

    if (g_fail) {
        fprintf(stderr, "TEST_H8_W4B_PIPE_VDSO_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_H8_W4B_PIPE_VDSO_1440 OK\n");
    return 0;
}
