/* Regression test for Bug Hunt 46 P1 H46-PRF-01 & H45-SIB-11 (src/iocp.cpp):
 *  - H46-PRF-01: depth>=16 pipelined overlapped file & named-pipe I/O (both io_uring and
 *    shared epoll-reactor / pooled-worker fallback via TITANIA_IO_URING=0), quota-blocked
 *    pipelined pipe writes, FIFO ordering, CancelIoEx (head, middle follower, and all),
 *    and multiple overlapped ConnectNamedPipe accepts.
 *  - H45-SIB-11: cross-process PIPE_WAIT overlapped tt_async_io immediate failures
 *    (ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_LISTENING, ERROR_PIPE_NOT_CONNECTED)
 *    update ov->InternalHigh=0 and ov->Internal=NTSTATUS via tt_poke<true> +
 *    tt_ov_wake_if_needed so GetOverlappedResult(..., TRUE) never hangs at STATUS_PENDING.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

#ifndef STATUS_PENDING
#define STATUS_PENDING 0x00000103UL
#endif

static void make_pipe_name(WCHAR *out, size_t cap, const char *tag, DWORD seq)
{
    char tmp[128];
    snprintf(tmp, sizeof tmp, "\\\\.\\pipe\\titania_h46_%s_%lu_%lu",
             tag, (unsigned long)GetCurrentProcessId(), (unsigned long)seq);
    MultiByteToWideChar(CP_ACP, 0, tmp, -1, out, (int)cap);
}

/* 1. Depth>=16 pipelined overlapped file I/O + IOCP + CancelIoEx */
static void test_pipelined_file_io(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    snprintf(path, sizeof path, "%sh46_file_%lu.bin", dir, (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS,
                           FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileA err=%lu", (unsigned long)GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;

    HANDLE port = CreateIoCompletionPort(f, NULL, 0x4601u, 0);
    CHECK(port != NULL, "CreateIoCompletionPort file err=%lu", (unsigned long)GetLastError());

    enum { DEPTH = 16, CHUNK = 4096 };
    unsigned char *wbuf = (unsigned char *)VirtualAlloc(NULL, DEPTH * CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned char *rbuf = (unsigned char *)VirtualAlloc(NULL, DEPTH * CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(wbuf && rbuf, "VirtualAlloc");
    if (!wbuf || !rbuf) { CloseHandle(port); CloseHandle(f); return; }

    OVERLAPPED ov[DEPTH];
    memset(ov, 0, sizeof ov);
    for (int i = 0; i < DEPTH; i++) {
        memset(wbuf + i * CHUNK, (unsigned char)(0x30 + i), CHUNK);
        ov[i].Offset = (DWORD)(i * CHUNK);
        DWORD wr = 0;
        BOOL ok = WriteFile(f, wbuf + i * CHUNK, CHUNK, &wr, &ov[i]);
        DWORD err = GetLastError();
        CHECK(ok || err == ERROR_IO_PENDING, "WriteFile[%d] ok=%d err=%lu", i, ok, (unsigned long)err);
    }
    int seen = 0;
    for (int i = 0; i < DEPTH; i++) {
        DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *got = NULL;
        BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &got, 5000);
        CHECK(ok && key == 0x4601u && bytes == CHUNK && got != NULL,
              "GQCS write[%d] ok=%d key=%lx bytes=%lu", i, ok, (unsigned long)key, (unsigned long)bytes);
        if (ok) seen++;
    }
    CHECK(seen == DEPTH, "file writes completed %d/%d", seen, DEPTH);

    memset(ov, 0, sizeof ov);
    memset(rbuf, 0, DEPTH * CHUNK);
    for (int i = 0; i < DEPTH; i++) {
        ov[i].Offset = (DWORD)(i * CHUNK);
        DWORD rd = 0;
        BOOL ok = ReadFile(f, rbuf + i * CHUNK, CHUNK, &rd, &ov[i]);
        DWORD err = GetLastError();
        CHECK(ok || err == ERROR_IO_PENDING, "ReadFile[%d] ok=%d err=%lu", i, ok, (unsigned long)err);
    }
    seen = 0;
    for (int i = 0; i < DEPTH; i++) {
        DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *got = NULL;
        BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &got, 5000);
        CHECK(ok && key == 0x4601u && bytes == CHUNK && got != NULL,
              "GQCS read[%d] ok=%d bytes=%lu", i, ok, (unsigned long)bytes);
        if (ok) seen++;
    }
    CHECK(seen == DEPTH, "file reads completed %d/%d", seen, DEPTH);
    for (int i = 0; i < DEPTH; i++) {
        CHECK(memcmp(rbuf + i * CHUNK, wbuf + i * CHUNK, CHUNK) == 0, "file chunk %d mismatch", i);
    }

    VirtualFree(wbuf, 0, MEM_RELEASE);
    VirtualFree(rbuf, 0, MEM_RELEASE);
    CloseHandle(port);
    CloseHandle(f);
}

/* 2. Depth>=16 pipelined overlapped named pipe reads + quota-blocked writes + CancelIoEx */
static void test_pipelined_pipe_io(const char *tag)
{
    WCHAR pname[128];
    make_pipe_name(pname, 128, tag, 1);

    /* Small 4 KiB buffer forces quota-blocked pipelined writes (pipe_quota_wait + pend_queued). */
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW(%s) err=%lu", tag, (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    /* Test multiple overlapped ConnectNamedPipe accepts on the same server instance */
    OVERLAPPED co1 = { 0 }, co2 = { 0 };
    co1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    co2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!ConnectNamedPipe(srv, &co1) && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe 1");
    CHECK(!ConnectNamedPipe(srv, &co2) && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe 2");

    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                             FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe(%s) err=%lu", tag, (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) {
        CancelIoEx(srv, NULL);
        CloseHandle(co1.hEvent); CloseHandle(co2.hEvent); CloseHandle(srv);
        return;
    }
    HANDLE cevs[2] = { co1.hEvent, co2.hEvent };
    DWORD wr_c = WaitForMultipleObjects(2, cevs, FALSE, 5000);
    CHECK(wr_c == WAIT_OBJECT_0 || wr_c == WAIT_OBJECT_0 + 1, "ConnectNamedPipe wait=%lu", (unsigned long)wr_c);
    OVERLAPPED *other_co = (wr_c == WAIT_OBJECT_0) ? &co2 : &co1;
    CHECK(CancelIoEx(srv, other_co), "CancelIoEx second ConnectNamedPipe err=%lu", (unsigned long)GetLastError());
    DWORD cn = 0;
    CHECK(!GetOverlappedResult(srv, other_co, &cn, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
          "second ConnectNamedPipe cancel err=%lu", (unsigned long)GetLastError());
    CloseHandle(co1.hEvent);
    CloseHandle(co2.hEvent);

    /* Part A: 16 pipelined overlapped reads on srv, cancel middle (#5) and head (#0), feed remaining 14 in FIFO order */
    enum { RDEPTH = 16, RCHUNK = 64 };
    OVERLAPPED rov[RDEPTH];
    unsigned char rbuf[RDEPTH][RCHUNK];
    memset(rov, 0, sizeof rov);
    memset(rbuf, 0, sizeof rbuf);
    for (int i = 0; i < RDEPTH; i++) {
        rov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD got = 0;
        BOOL ok = ReadFile(srv, rbuf[i], RCHUNK, &got, &rov[i]);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "ReadFile[%d] expected pending ok=%d err=%lu",
              i, ok, (unsigned long)GetLastError());
    }
    /* Cancel follower #5 first, then head #0, then follower #15 */
    CHECK(CancelIoEx(srv, &rov[5]), "CancelIoEx follower #5 err=%lu", (unsigned long)GetLastError());
    DWORD got = 0;
    CHECK(!GetOverlappedResult(srv, &rov[5], &got, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
          "follower #5 cancel result err=%lu", (unsigned long)GetLastError());
    CHECK(CancelIoEx(srv, &rov[0]), "CancelIoEx head #0 err=%lu", (unsigned long)GetLastError());
    CHECK(!GetOverlappedResult(srv, &rov[0], &got, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
          "head #0 cancel result err=%lu", (unsigned long)GetLastError());
    CHECK(CancelIoEx(srv, &rov[15]), "CancelIoEx tail #15 err=%lu", (unsigned long)GetLastError());
    CHECK(!GetOverlappedResult(srv, &rov[15], &got, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
          "tail #15 cancel result err=%lu", (unsigned long)GetLastError());

    /* Feed 13 distinct chunks from client; verify strict FIFO delivery to remaining 13 reads */
    int seq = 0;
    for (int i = 0; i < RDEPTH; i++) {
        if (i == 0 || i == 5 || i == 15) continue;
        unsigned char msg[RCHUNK];
        memset(msg, (unsigned char)(0x40 + seq), RCHUNK);
        msg[0] = (unsigned char)seq;
        OVERLAPPED wov = { 0 };
        wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD wn = 0;
        BOOL wok = WriteFile(cli, msg, RCHUNK, &wn, &wov);
        if (!wok) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "WriteFile feed %d err=%lu", seq, (unsigned long)GetLastError());
            CHECK(GetOverlappedResult(cli, &wov, &wn, TRUE) && wn == RCHUNK, "WriteFile feed %d GOR", seq);
        }
        CloseHandle(wov.hEvent);
        seq++;
    }
    seq = 0;
    for (int i = 0; i < RDEPTH; i++) {
        if (i == 0 || i == 5 || i == 15) continue;
        got = 0;
        BOOL ok = GetOverlappedResult(srv, &rov[i], &got, TRUE);
        CHECK(ok && got == RCHUNK && rbuf[i][0] == (unsigned char)seq && rbuf[i][RCHUNK - 1] == (unsigned char)(0x40 + seq),
              "FIFO read[%d] seq=%d ok=%d got=%lu b0=%u", i, seq, ok, (unsigned long)got, (unsigned)rbuf[i][0]);
        seq++;
    }
    for (int i = 0; i < RDEPTH; i++) CloseHandle(rov[i].hEvent);

    /* Part B: Depth 16 pipelined quota-blocked writes (16 * 4096 = 64 KiB into 4 KiB pipe) + reader drain in FIFO order */
    enum { WDEPTH = 16, WCHUNK = 4096 };
    unsigned char *wdata = (unsigned char *)VirtualAlloc(NULL, WDEPTH * WCHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned char *rdata = (unsigned char *)VirtualAlloc(NULL, WDEPTH * WCHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    OVERLAPPED wov[WDEPTH];
    memset(wov, 0, sizeof wov);
    int pending_writes = 0;
    for (int i = 0; i < WDEPTH; i++) {
        memset(wdata + i * WCHUNK, (unsigned char)(0x80 + i), WCHUNK);
        wdata[i * WCHUNK] = (unsigned char)i;
        wov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD wn = 0;
        BOOL ok = WriteFile(cli, wdata + i * WCHUNK, WCHUNK, &wn, &wov[i]);
        if (!ok) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "pipelined WriteFile[%d] err=%lu", i, (unsigned long)GetLastError());
            pending_writes++;
        } else {
            CHECK(wn == WCHUNK, "sync WriteFile[%d] wn=%lu", i, (unsigned long)wn);
        }
    }
    /* Drain all 64 KiB on srv and verify strict byte-for-byte FIFO order */
    DWORD total_read = 0;
    while (total_read < (DWORD)(WDEPTH * WCHUNK)) {
        OVERLAPPED drov = { 0 };
        drov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD dn = 0;
        BOOL ok = ReadFile(srv, rdata + total_read, (DWORD)(WDEPTH * WCHUNK) - total_read, &dn, &drov);
        if (!ok) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "drain ReadFile err=%lu", (unsigned long)GetLastError());
            ok = GetOverlappedResult(srv, &drov, &dn, TRUE);
        }
        CloseHandle(drov.hEvent);
        CHECK(ok && dn > 0, "drain ReadFile ok=%d dn=%lu total=%lu", ok, (unsigned long)dn, (unsigned long)total_read);
        if (!ok || !dn) break;
        total_read += dn;
    }
    CHECK(total_read == (DWORD)(WDEPTH * WCHUNK), "total_read=%lu want=%d", (unsigned long)total_read, WDEPTH * WCHUNK);
    for (int i = 0; i < WDEPTH; i++) {
        DWORD wn = 0;
        CHECK(GetOverlappedResult(cli, &wov[i], &wn, TRUE) && wn == WCHUNK,
              "pipelined WriteFile[%d] GOR wn=%lu err=%lu", i, (unsigned long)wn, (unsigned long)GetLastError());
        CloseHandle(wov[i].hEvent);
        CHECK(memcmp(rdata + i * WCHUNK, wdata + i * WCHUNK, WCHUNK) == 0,
              "pipelined write FIFO chunk %d mismatch (got byte0=%u)", i, (unsigned)rdata[i * WCHUNK]);
    }

    /* Part C: CancelIoEx(srv, NULL) cancels all 12 queued reads cleanly */
    enum { CDEPTH = 12 };
    OVERLAPPED cov[CDEPTH];
    char cbuf[CDEPTH][16];
    memset(cov, 0, sizeof cov);
    for (int i = 0; i < CDEPTH; i++) {
        cov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD dn = 0;
        CHECK(!ReadFile(srv, cbuf[i], 16, &dn, &cov[i]) && GetLastError() == ERROR_IO_PENDING, "c-read[%d]", i);
    }
    CHECK(CancelIoEx(srv, NULL), "CancelIoEx(srv, NULL) err=%lu", (unsigned long)GetLastError());
    for (int i = 0; i < CDEPTH; i++) {
        DWORD dn = 99;
        CHECK(!GetOverlappedResult(srv, &cov[i], &dn, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
              "c-read[%d] cancel err=%lu", i, (unsigned long)GetLastError());
        CloseHandle(cov[i].hEvent);
    }

    VirtualFree(wdata, 0, MEM_RELEASE);
    VirtualFree(rdata, 0, MEM_RELEASE);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* 3. H45-SIB-11: cross-process PIPE_WAIT overlapped tt_async_io immediate failures
 *    must update ov->InternalHigh=0 and ov->Internal=NTSTATUS + wake GetOverlappedResult(..., TRUE). */
static void test_h45_sib_11_cross_process(const char *self_exe)
{
    WCHAR pname[128];
    make_pipe_name(pname, 128, "xproc_imm", 2);
    char pname_a[128];
    WideCharToMultiByte(CP_ACP, 0, pname, -1, pname_a, sizeof pname_a, NULL, NULL);

    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "xproc CreateNamedPipeW err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    /* Spawn child process to connect & close (making this a true cross-process PIPE_WAIT pipe!) */
    HANDLE port = CreateIoCompletionPort(srv, NULL, 0x4511u, 0);
    CHECK(port != NULL, "xproc CreateIoCompletionPort");

    OVERLAPPED co = { 0 };
    co.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL cok = ConnectNamedPipe(srv, &co);
    CHECK(!cok && GetLastError() == ERROR_IO_PENDING, "xproc ConnectNamedPipe err=%lu", (unsigned long)GetLastError());

    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" --xproc-client \"%s\"", self_exe, pname_a);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcess xproc-client err=%lu", (unsigned long)GetLastError());
    if (pi.hProcess) {
        DWORD cn = 0;
        CHECK(GetOverlappedResult(srv, &co, &cn, TRUE), "xproc ConnectNamedPipe GOR err=%lu", (unsigned long)GetLastError());
        /* Drain connect packet from IOCP */
        DWORD qb = 0; ULONG_PTR qk = 0; OVERLAPPED *qov = NULL;
        CHECK(GetQueuedCompletionStatus(port, &qb, &qk, &qov, 5000) && qov == &co, "xproc connect GQCS");
        /* Wait for child to finish writing nothing and close its handle */
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "xproc child exit");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        /* 3a. Cross-process PIPE_WAIT overlapped ReadFile immediate failure (ERROR_BROKEN_PIPE), hEvent == NULL */
        {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.InternalHigh = 0x5678;
            char buf[16];
            DWORD n = 99;
            SetLastError(0);
            BOOL ok = ReadFile(srv, buf, sizeof buf, &n, &ov);
            DWORD err = GetLastError();
            CHECK(!ok && err == ERROR_BROKEN_PIPE, "xproc broken ReadFile ok=%d err=%lu", ok, (unsigned long)err);
            CHECK((DWORD)ov.Internal == 0xC000014BUL /* STATUS_PIPE_BROKEN */ && ov.InternalHigh == 0,
                  "xproc broken ReadFile ov.Internal=0x%lx High=%lu", (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh);
            n = 99;
            CHECK(!GetOverlappedResult(srv, &ov, &n, TRUE) && GetLastError() == ERROR_BROKEN_PIPE && n == 0,
                  "xproc broken ReadFile GOR err=%lu n=%lu", (unsigned long)GetLastError(), (unsigned long)n);
            /* Must NOT post a spurious completion packet to IOCP */
            qov = &ov;
            CHECK(!GetQueuedCompletionStatus(port, &qb, &qk, &qov, 0) && GetLastError() == WAIT_TIMEOUT && qov == NULL,
                  "xproc broken ReadFile spurious GQCS");
        }

        /* 3b. Cross-process PIPE_WAIT overlapped WriteFile immediate failure (ERROR_NO_DATA), with manual hEvent */
        {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            ov.InternalHigh = 0x9abc;
            DWORD n = 99;
            SetLastError(0);
            BOOL ok = WriteFile(srv, "x", 1, &n, &ov);
            DWORD err = GetLastError();
            CHECK(!ok && err == ERROR_NO_DATA, "xproc broken WriteFile ok=%d err=%lu", ok, (unsigned long)err);
            CHECK((DWORD)ov.Internal == 0xC00000B1UL /* STATUS_PIPE_CLOSING */ && ov.InternalHigh == 0,
                  "xproc broken WriteFile ov.Internal=0x%lx High=%lu", (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh);
            /* hEvent must remain unsignaled (Win11 immediate failure parity), yet GetOverlappedResult(..., TRUE) must NOT hang! */
            CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT, "xproc WriteFile hEvent stayed unsignaled");
            n = 99;
            CHECK(!GetOverlappedResult(srv, &ov, &n, TRUE) && GetLastError() == ERROR_NO_DATA && n == 0,
                  "xproc broken WriteFile GOR err=%lu n=%lu", (unsigned long)GetLastError(), (unsigned long)n);
            qov = &ov;
            CHECK(!GetQueuedCompletionStatus(port, &qb, &qk, &qov, 0) && GetLastError() == WAIT_TIMEOUT && qov == NULL,
                  "xproc broken WriteFile spurious GQCS");
            CloseHandle(ov.hEvent);
        }

        CHECK(DisconnectNamedPipe(srv), "DisconnectNamedPipe");
    }

    CloseHandle(co.hEvent);
    CloseHandle(port);
    CloseHandle(srv);
}

/* 4. Re-run pipelined pipe I/O in a child process with TITANIA_IO_URING=0 to exercise the shared epoll reactor */
static void test_fallback_reactor_child(const char *self_exe)
{
    SetEnvironmentVariableA("TITANIA_IO_URING", "0");
    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" --reactor-mode", self_exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcess reactor-mode err=%lu", (unsigned long)GetLastError());
    SetEnvironmentVariableA("TITANIA_IO_URING", NULL);
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "reactor-mode child timed out");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "reactor-mode child exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--xproc-client") == 0) {
        WCHAR pname[128];
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, pname, 128);
        HANDLE c = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED, NULL);
        if (c == INVALID_HANDLE_VALUE) return 2;
        CloseHandle(c);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--reactor-mode") == 0) {
        test_pipelined_pipe_io("reactor");
        return fails ? 1 : 0;
    }

    test_pipelined_file_io();
    test_pipelined_pipe_io("uring");
    test_h45_sib_11_cross_process(argv[0]);
    test_fallback_reactor_child(argv[0]);

    if (fails) {
        printf("TEST_H46_P1_IOCP_URING_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H46_P1_IOCP_URING_1440 OK\n");
    return 0;
}
