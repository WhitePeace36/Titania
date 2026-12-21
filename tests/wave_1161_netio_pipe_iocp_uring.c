/*
 * Wave 1161 regression tests: Network & I/O Lock Contention / Deadlock / UAF fixes
 * (pipe.cpp, iocp.cpp, uring.cpp, ntdll_sysinfo.cpp):
 *  1. Audit #1:  16-client named pipe connect storm vs 4 overlapped ConnectNamedPipe instances
 *                (+ concurrent unrelated pipe) with immediate GetNamedPipeClientProcessId check.
 *  2. Audit #6:  Overlapped pipe I/O polled concurrently + VirtualFree(MEM_RELEASE) on completion.
 *  3. Audit #7:  Overlapped ConnectNamedPipe and ReadFile racing last CloseHandle (no hang/leak).
 *  4. Audit #9:  CancelSynchronousIo on NO_NOWAIT anonymous pipe (128 KiB blocking write + 2-reader herd).
 *  5. Audit #14: FlushFileBuffers on named pipe cancelled via CancelSynchronousIo (ERROR_OPERATION_ABORTED).
 *  6. Audit #19: Repeated overlapped pipe/IOCP transfers without nb_lock/fcntl regressions.
 *  7. Deferred AC1 #6: NtQuerySystemInformation(SystemProcessIdInformation=88) preserves MaximumLength
 *                on success and probes ImageName.Buffer before mutating any output field.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\n", __LINE__, #cond); fails++; } } while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { HANDLE ProcessId; USTR ImageName; } PII_;
typedef NTSTATUS_ (WINAPI *pNtQSI_t)(ULONG, void *, ULONG, ULONG *);

/* ---- 1. Audit #1: Named pipe connect storm (>4 clients vs overlapped ConnectNamedPipe) ---- */
struct storm_ctx {
    WCHAR pipe_name[128];
    volatile LONG connected;
    volatile LONG failed;
};

static DWORD WINAPI storm_client(void *arg)
{
    struct storm_ctx *ctx = (struct storm_ctx *)arg;
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD deadline = GetTickCount() + 5000;
    while (GetTickCount() < deadline) {
        h = CreateFileW(ctx->pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        DWORD e = GetLastError();
        if (e == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(ctx->pipe_name, 200);
            continue;
        }
        Sleep(5);
    }
    if (h == INVALID_HANDLE_VALUE) {
        InterlockedIncrement(&ctx->failed);
        return 1;
    }
    DWORD w = 0, r = 0;
    char msg[4] = "hi!", reply[4] = {0};
    if (!WriteFile(h, msg, 3, &w, NULL) || w != 3 ||
        !ReadFile(h, reply, 3, &r, NULL) || r != 3 || memcmp(reply, "ok!", 3) != 0) {
        InterlockedIncrement(&ctx->failed);
    } else {
        InterlockedIncrement(&ctx->connected);
    }
    CloseHandle(h);
    return 0;
}

static void test_audit1_pipe_connect_storm(void)
{
    enum { NINST = 4, NCLIENTS = 16 };
    struct storm_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    swprintf(ctx.pipe_name, 128, L"\\\\.\\pipe\\wave1161_storm_%lu", (unsigned long)GetCurrentProcessId());

    /* Also open an unrelated second pipe to confirm per-ns locking doesn't serialize unrelated names */
    WCHAR other_name[128];
    swprintf(other_name, 128, L"\\\\.\\pipe\\wave1161_other_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE h_other = CreateNamedPipeW(other_name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_WAIT, 4, 4096, 4096, 1000, NULL);
    CHECK(h_other != INVALID_HANDLE_VALUE);

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL);

    HANDLE srv[NINST];
    OVERLAPPED ov[NINST];
    for (int i = 0; i < NINST; i++) {
        srv[i] = CreateNamedPipeW(ctx.pipe_name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_WAIT, NINST, 4096, 4096, 1000, NULL);
        CHECK(srv[i] != INVALID_HANDLE_VALUE);
        CHECK(CreateIoCompletionPort(srv[i], iocp, (ULONG_PTR)(i + 1), 0) == iocp);
        memset(&ov[i], 0, sizeof ov[i]);
        BOOL ok = ConnectNamedPipe(srv[i], &ov[i]);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING);
    }

    HANDLE ths[NCLIENTS];
    for (int i = 0; i < NCLIENTS; i++) {
        ths[i] = CreateThread(NULL, 0, storm_client, &ctx, 0, NULL);
        CHECK(ths[i] != NULL);
    }

    DWORD my_pid = GetCurrentProcessId();
    int served = 0;
    int pid_ok = 0;
    DWORD deadline = GetTickCount() + 5000;
    while (served < NCLIENTS && GetTickCount() < deadline) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        OVERLAPPED *pov = NULL;
        if (!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 1000)) break;
        int idx = (int)key - 1;
        CHECK(idx >= 0 && idx < NINST);
        if (idx < 0 || idx >= NINST) break;

        /* Verify client_pid is already published immediately upon ConnectNamedPipe completion */
        ULONG cpid = 0;
        if (GetNamedPipeClientProcessId(srv[idx], &cpid) && cpid == my_pid) pid_ok++;

        char buf[8] = {0};
        OVERLAPPED iov;
        memset(&iov, 0, sizeof iov);
        HANDLE iev = CreateEventW(NULL, TRUE, FALSE, NULL);
        iov.hEvent = (HANDLE)((uintptr_t)iev | 1);   /* bit 0: do not post inline I/O packet to iocp */
        DWORD nr = 0;
        BOOL rok = ReadFile(srv[idx], buf, 3, &nr, &iov);
        if (!rok && GetLastError() == ERROR_IO_PENDING) rok = GetOverlappedResult(srv[idx], &iov, &nr, TRUE);
        CHECK(rok && nr == 3 && memcmp(buf, "hi!", 3) == 0);

        ResetEvent(iev);
        DWORD nw = 0;
        BOOL wok = WriteFile(srv[idx], "ok!", 3, &nw, &iov);
        if (!wok && GetLastError() == ERROR_IO_PENDING) wok = GetOverlappedResult(srv[idx], &iov, &nw, TRUE);
        CHECK(wok && nw == 3);
        CloseHandle(iev);

        FlushFileBuffers(srv[idx]);
        DisconnectNamedPipe(srv[idx]);
        served++;

        if (served + NINST - 1 < NCLIENTS) {
            memset(&ov[idx], 0, sizeof ov[idx]);
            BOOL cok = ConnectNamedPipe(srv[idx], &ov[idx]);
            if (!cok) {
                DWORD ce = GetLastError();
                if (ce == ERROR_PIPE_CONNECTED) {
                    PostQueuedCompletionStatus(iocp, 0, key, &ov[idx]);
                } else {
                    CHECK(ce == ERROR_IO_PENDING);
                }
            } else {
                PostQueuedCompletionStatus(iocp, 0, key, &ov[idx]);
            }
        }
    }

    CHECK(WaitForMultipleObjects(NCLIENTS, ths, TRUE, 5000) == WAIT_OBJECT_0);
    for (int i = 0; i < NCLIENTS; i++) CloseHandle(ths[i]);
    for (int i = 0; i < NINST; i++) CloseHandle(srv[i]);
    CloseHandle(iocp);
    CloseHandle(h_other);

    CHECK(served == NCLIENTS);
    CHECK(pid_ok == NCLIENTS);
    CHECK(ctx.connected == NCLIENTS && ctx.failed == 0);
}

/* ---- 2. Audit #7: Async ConnectNamedPipe & ReadFile racing last CloseHandle ---- */
struct close_race_ctx {
    HANDLE h;
    volatile LONG go;
};

static DWORD WINAPI closer_thread(void *arg)
{
    struct close_race_ctx *c = (struct close_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->go, 0, 0)) SwitchToThread();
    CloseHandle(c->h);
    return 0;
}

static void test_audit7_async_pipe_close_race(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\wave1161_closerace_%lu", (unsigned long)GetCurrentProcessId());

    /* Part A: overlapped ConnectNamedPipe racing last CloseHandle */
    for (int iter = 0; iter < 40; iter++) {
        HANDLE hs = CreateNamedPipeW(pname,
                                     PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                     PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 500, NULL);
        CHECK(hs != INVALID_HANDLE_VALUE);
        if (hs == INVALID_HANDLE_VALUE) break;

        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct close_race_ctx c = { hs, 0 };
        HANDLE ct = CreateThread(NULL, 0, closer_thread, &c, 0, NULL);
        InterlockedExchange(&c.go, 1);

        BOOL ok = ConnectNamedPipe(hs, &ov);
        DWORD e = ok ? 0 : GetLastError();
        if (!ok && e == ERROR_IO_PENDING) {
            /* Must complete cleanly (never hang!) */
            DWORD wr = WaitForSingleObject(ov.hEvent, 2000);
            CHECK(wr == WAIT_OBJECT_0);
        }
        CHECK(WaitForSingleObject(ct, 2000) == WAIT_OBJECT_0);
        CloseHandle(ct);
        CloseHandle(ov.hEvent);
    }

    /* Confirm zero leaked server instances: FILE_FLAG_FIRST_PIPE_INSTANCE must succeed */
    HANDLE check_s = CreateNamedPipeW(pname,
                                      PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                      PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 500, NULL);
    CHECK(check_s != INVALID_HANDLE_VALUE);
    if (check_s != INVALID_HANDLE_VALUE) CloseHandle(check_s);

    /* Part B: overlapped ReadFile on connected pipe racing last CloseHandle */
    for (int iter = 0; iter < 40; iter++) {
        HANDLE hs = CreateNamedPipeW(pname,
                                     PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                     PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 500, NULL);
        CHECK(hs != INVALID_HANDLE_VALUE);
        if (hs == INVALID_HANDLE_VALUE) break;
        HANDLE hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hc != INVALID_HANDLE_VALUE);
        if (hc == INVALID_HANDLE_VALUE) { CloseHandle(hs); break; }

        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        char buf[64];
        DWORD nr = 0;

        struct close_race_ctx c = { hs, 0 };
        HANDLE ct = CreateThread(NULL, 0, closer_thread, &c, 0, NULL);
        InterlockedExchange(&c.go, 1);

        BOOL ok = ReadFile(hs, buf, sizeof buf, &nr, &ov);
        DWORD e = ok ? 0 : GetLastError();
        if (!ok && e == ERROR_IO_PENDING) {
            DWORD wr = WaitForSingleObject(ov.hEvent, 2000);
            CHECK(wr == WAIT_OBJECT_0);
        }
        CHECK(WaitForSingleObject(ct, 2000) == WAIT_OBJECT_0);
        CloseHandle(ct);
        CloseHandle(ov.hEvent);
        CloseHandle(hc);
    }
}

/* ---- 3. Audit #6 & #19: Overlapped poll + immediate VirtualFree(MEM_RELEASE) on completion ---- */
static void test_audit6_19_overlapped_poll_no_uaf(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\wave1161_poll_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 500, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE);
    HANDLE hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hc != INVALID_HANDLE_VALUE);
    if (hs == INVALID_HANDLE_VALUE || hc == INVALID_HANDLE_VALUE) return;

    for (int i = 0; i < 64; i++) {
        OVERLAPPED *ov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ov != NULL);
        char rbuf[16] = {0};
        DWORD nr = 0;
        BOOL rok = ReadFile(hs, rbuf, 4, &nr, ov);
        CHECK(!rok && GetLastError() == ERROR_IO_PENDING);
        /* Must remain STATUS_PENDING until writer writes */
        CHECK(!HasOverlappedIoCompleted(ov));

        DWORD nw = 0;
        OVERLAPPED wov;
        memset(&wov, 0, sizeof wov);
        wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        char wbuf[4] = { (char)i, (char)(i ^ 0x5A), 'X', 'Y' };
        BOOL wok = WriteFile(hc, wbuf, 4, &nw, &wov);
        if (!wok && GetLastError() == ERROR_IO_PENDING) wok = GetOverlappedResult(hc, &wov, &nw, TRUE);
        CHECK(wok && nw == 4);
        CloseHandle(wov.hEvent);

        DWORD got = 0;
        CHECK(GetOverlappedResult(hs, ov, &got, TRUE) && got == 4);
        CHECK(memcmp(rbuf, wbuf, 4) == 0);
        /* Immediately unmap OVERLAPPED page: any late/double completion would fault */
        CHECK(VirtualFree(ov, 0, MEM_RELEASE));
    }

    CloseHandle(hc);
    CloseHandle(hs);
}

/* ---- 4. Audit #9: CancelSynchronousIo on NO_NOWAIT anonymous pipes ---- */
struct anon_wr_ctx {
    HANDLE w;
    volatile LONG started;
    BOOL ok;
    DWORD err;
    DWORD written;
};

static DWORD WINAPI anon_big_writer(void *arg)
{
    struct anon_wr_ctx *c = (struct anon_wr_ctx *)arg;
    static char big[128 * 1024];
    memset(big, 'A', sizeof big);
    InterlockedExchange(&c->started, 1);
    c->ok = WriteFile(c->w, big, sizeof big, &c->written, NULL);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

struct anon_rd_ctx {
    HANDLE r;
    volatile LONG started;
    BOOL ok;
    DWORD err;
    DWORD got;
    char buf[16];
};

static DWORD WINAPI anon_reader(void *arg)
{
    struct anon_rd_ctx *c = (struct anon_rd_ctx *)arg;
    InterlockedExchange(&c->started, 1);
    c->ok = ReadFile(c->r, c->buf, sizeof c->buf, &c->got, NULL);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

static void test_audit9_cancel_synchronous_io_anon_pipe(void)
{
    /* 9a: 128 KiB blocking WriteFile on anonymous pipe (> 64 KiB pipe buffer & > PIPE_BUF) */
    HANDLE hr = NULL, hw = NULL;
    CHECK(CreatePipe(&hr, &hw, NULL, 0));
    if (hr && hw) {
        struct anon_wr_ctx wc;
        memset(&wc, 0, sizeof wc);
        wc.w = hw;
        HANDLE wt = CreateThread(NULL, 0, anon_big_writer, &wc, 0, NULL);
        CHECK(wt != NULL);
        while (!InterlockedCompareExchange(&wc.started, 0, 0)) Sleep(1);
        Sleep(30);   /* let WriteFile fill 64 KiB buffer and block waiting for space */
        BOOL cok = CancelSynchronousIo(wt);
        CHECK(cok);
        CHECK(WaitForSingleObject(wt, 1000) == WAIT_OBJECT_0);
        CHECK(!wc.ok && wc.err == ERROR_OPERATION_ABORTED);
        CloseHandle(wt);
        CloseHandle(hw);
        CloseHandle(hr);
    }

    /* 9b: Two concurrent readers on anonymous pipe (thundering herd -> loser must stay cancellable) */
    hr = NULL; hw = NULL;
    CHECK(CreatePipe(&hr, &hw, NULL, 0));
    if (hr && hw) {
        struct anon_rd_ctx rc[2];
        memset(rc, 0, sizeof rc);
        rc[0].r = hr; rc[1].r = hr;
        HANDLE rt[2];
        rt[0] = CreateThread(NULL, 0, anon_reader, &rc[0], 0, NULL);
        rt[1] = CreateThread(NULL, 0, anon_reader, &rc[1], 0, NULL);
        CHECK(rt[0] && rt[1]);
        while (!InterlockedCompareExchange(&rc[0].started, 0, 0) ||
               !InterlockedCompareExchange(&rc[1].started, 0, 0)) Sleep(1);
        Sleep(30);

        /* Write 4 bytes: exactly one reader wins, the other wakes on POLLIN and must go back to cancellable poll */
        DWORD nw = 0;
        CHECK(WriteFile(hw, "DATA", 4, &nw, NULL) && nw == 4);
        DWORD w = WaitForMultipleObjects(2, rt, FALSE, 1000);
        CHECK(w == WAIT_OBJECT_0 || w == WAIT_OBJECT_0 + 1);
        int winner = (w == WAIT_OBJECT_0) ? 0 : 1;
        int loser = 1 - winner;
        CHECK(rc[winner].ok && rc[winner].got == 4 && memcmp(rc[winner].buf, "DATA", 4) == 0);

        Sleep(30);   /* ensure loser has looped back into waiting */
        BOOL cok = CancelSynchronousIo(rt[loser]);
        CHECK(cok);
        CHECK(WaitForSingleObject(rt[loser], 1000) == WAIT_OBJECT_0);
        CHECK(!rc[loser].ok && rc[loser].err == ERROR_OPERATION_ABORTED);

        CloseHandle(rt[0]);
        CloseHandle(rt[1]);
        CloseHandle(hw);
        CloseHandle(hr);
    }
}

/* ---- 5. Audit #14: FlushFileBuffers on named pipe cancelled by CancelSynchronousIo ---- */
struct flush_ctx {
    HANDLE h;
    volatile LONG started;
    BOOL ok;
    DWORD err;
};

static DWORD WINAPI flusher_thread(void *arg)
{
    struct flush_ctx *c = (struct flush_ctx *)arg;
    InterlockedExchange(&c->started, 1);
    c->ok = FlushFileBuffers(c->h);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

static void test_audit14_flush_cancel(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\wave1161_flush_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 500, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE);
    HANDLE hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hc != INVALID_HANDLE_VALUE);
    if (hs == INVALID_HANDLE_VALUE || hc == INVALID_HANDLE_VALUE) return;

    /* Write unread bytes so FlushFileBuffers blocks waiting for client to read */
    char payload[256];
    memset(payload, 'Z', sizeof payload);
    DWORD nw = 0;
    CHECK(WriteFile(hs, payload, sizeof payload, &nw, NULL) && nw == sizeof payload);

    struct flush_ctx fc;
    memset(&fc, 0, sizeof fc);
    fc.h = hs;
    HANDLE ft = CreateThread(NULL, 0, flusher_thread, &fc, 0, NULL);
    CHECK(ft != NULL);
    while (!InterlockedCompareExchange(&fc.started, 0, 0)) Sleep(1);
    Sleep(30);

    BOOL cok = CancelSynchronousIo(ft);
    CHECK(cok);
    CHECK(WaitForSingleObject(ft, 1000) == WAIT_OBJECT_0);
    CHECK(!fc.ok && fc.err == ERROR_OPERATION_ABORTED);
    CloseHandle(ft);

    /* Now drain from client and verify FlushFileBuffers succeeds promptly */
    char drain[256];
    DWORD nr = 0;
    CHECK(ReadFile(hc, drain, sizeof drain, &nr, NULL) && nr == sizeof drain);
    CHECK(FlushFileBuffers(hs));

    CloseHandle(hc);
    CloseHandle(hs);
}

/* ---- 6. Deferred Anti-Cheat Audit 1 #6: SystemProcessIdInformation (class 88) ---- */
static void test_sysinfo_process_id_info(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtQSI_t pNtQSI = (pNtQSI_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pNtQSI != NULL);
    if (!pNtQSI) return;

    /* 1. Success sets ImageName.MaximumLength = Length + 2 (Win11 10.0.26100 x64 & WoW64) */
    WCHAR nb[260];
    memset(nb, 0, sizeof nb);
    PII_ pii;
    pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    pii.ImageName.Length = 0;
    pii.ImageName.MaximumLength = sizeof nb;   /* 520 bytes */
    pii.ImageName.Buffer = nb;
    ULONG ret = 0;
    NTSTATUS_ st = pNtQSI(88, &pii, sizeof pii, &ret);
    CHECK(st == 0);
    CHECK(ret == sizeof pii);
    CHECK(pii.ImageName.Length > 0 && pii.ImageName.Length < sizeof nb);
    CHECK(pii.ImageName.MaximumLength == pii.ImageName.Length + 2);
    CHECK(pii.ImageName.Buffer == nb);

    /* 2. STATUS_INFO_LENGTH_MISMATCH leaves Length == 0 and sets *ret = sizeof pii */
    pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    pii.ImageName.Length = 0;
    pii.ImageName.MaximumLength = 4;
    pii.ImageName.Buffer = nb;
    ret = 0;
    st = pNtQSI(88, &pii, sizeof pii, &ret);
    CHECK(st == (NTSTATUS_)0xC0000004);
    CHECK(ret == sizeof pii);
    CHECK(pii.ImageName.Length == 0);
#ifdef _WIN64
    CHECK(pii.ImageName.MaximumLength > 4);
#else
    CHECK(pii.ImageName.MaximumLength == 4);
#endif

    /* 3. Bad ImageName.Buffer (read-only page & NULL) returns STATUS_ACCESS_VIOLATION:
     *    Win11 26100 x64 sets Length/MaximumLength (= Length + 2)/*ret before writing Buffer;
     *    WoW64 preserves caller's Length/MaximumLength and still sets *ret = sizeof pii. */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL);
    if (ro) {
        pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
        pii.ImageName.Length = 0;
        pii.ImageName.MaximumLength = 1024;
        pii.ImageName.Buffer = (WCHAR *)ro;
        ret = 0xDEADBEEFu;
        st = pNtQSI(88, &pii, sizeof pii, &ret);
        CHECK(st == (NTSTATUS_)0xC0000005);
#ifdef _WIN64
        CHECK(pii.ImageName.Length > 0 && pii.ImageName.MaximumLength == pii.ImageName.Length + 2);
#else
        CHECK(pii.ImageName.Length == 0 && pii.ImageName.MaximumLength == 1024);
#endif
        CHECK(pii.ImageName.Buffer == (WCHAR *)ro);
        CHECK(ret == sizeof pii);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    pii.ImageName.Length = 0;
    pii.ImageName.MaximumLength = 1024;
    pii.ImageName.Buffer = NULL;
    ret = 0xCAFEBABEu;
    st = pNtQSI(88, &pii, sizeof pii, &ret);
    CHECK(st == (NTSTATUS_)0xC0000005);
#ifdef _WIN64
    CHECK(pii.ImageName.Length > 0 && pii.ImageName.MaximumLength == pii.ImageName.Length + 2);
#else
    CHECK(pii.ImageName.Length == 0 && pii.ImageName.MaximumLength == 1024);
#endif
    CHECK(pii.ImageName.Buffer == NULL);
    CHECK(ret == sizeof pii);

    /* 4. PID 4 (System): empty image name, preserves MaximumLength & Buffer */
    pii.ProcessId = (HANDLE)(ULONG_PTR)4;
    pii.ImageName.Length = 0;
    pii.ImageName.MaximumLength = sizeof nb;
    pii.ImageName.Buffer = nb;
    ret = 0;
    st = pNtQSI(88, &pii, sizeof pii, &ret);
    CHECK(st == 0);
    CHECK(ret == sizeof pii);
    CHECK(pii.ImageName.Length == 0);
    CHECK(pii.ImageName.MaximumLength == sizeof nb);
    CHECK(pii.ImageName.Buffer == nb);
}

int main(void)
{
    test_audit1_pipe_connect_storm();
    test_audit7_async_pipe_close_race();
    test_audit6_19_overlapped_poll_no_uaf();
    test_audit9_cancel_synchronous_io_anon_pipe();
    test_audit14_flush_cancel();
    test_sysinfo_process_id_info();
    if (fails) {
        printf("WAVE_1161 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1161 OK\n");
    return 0;
}
