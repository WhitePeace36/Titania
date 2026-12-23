/*
 * Wave 1274: Verified sibling fixes for NtFsControlFile/NtDeviceIoControlFile sync completions,
 * DeviceIoControl OVERLAPPED STATUS_BUFFER_OVERFLOW (file_fsctl, reparse, diskdev), and Steam registry parity.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fails++; \
        printf("FAIL line %d (%s): ", __LINE__, #cond); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;
typedef void (WINAPI *PIO_APC_ROUTINE_)(void *ApcContext, IO_STATUS_BLOCK_ *IoStatusBlock, ULONG Reserved);

typedef NTSTATUS (WINAPI *NtFsControlFile_t)(HANDLE, HANDLE, PIO_APC_ROUTINE_, void *, IO_STATUS_BLOCK_ *,
                                             ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *NtDeviceIoControlFile_t)(HANDLE, HANDLE, PIO_APC_ROUTINE_, void *, IO_STATUS_BLOCK_ *,
                                                   ULONG, void *, ULONG, void *, ULONG);

#ifndef IOCTL_MOUNTDEV_QUERY_DEVICE_NAME
#define IOCTL_MOUNTDEV_QUERY_DEVICE_NAME 0x004D0008u
#endif
#ifndef FSCTL_PIPE_PEEK
#define FSCTL_PIPE_PEEK 0x0011400Cu
#endif
#ifndef FSCTL_PIPE_TRANSCEIVE
#define FSCTL_PIPE_TRANSCEIVE 0x0011C017u
#endif
#ifndef FSCTL_SET_SPARSE
#define FSCTL_SET_SPARSE 0x000900C4u
#endif
#ifndef FSCTL_QUERY_ALLOCATED_RANGES
#define FSCTL_QUERY_ALLOCATED_RANGES 0x000940CFu
#endif
#ifndef FSCTL_GET_REPARSE_POINT
#define FSCTL_GET_REPARSE_POINT 0x000900A8u
#endif
#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT 0x000900A4u
#endif
#ifndef FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
#define FILE_SKIP_COMPLETION_PORT_ON_SUCCESS 0x1
#endif

static NtFsControlFile_t pNtFsControlFile;
static NtDeviceIoControlFile_t pNtDevIoCtl;

static int g_apc_hits;
static void *g_apc_ctx;
static IO_STATUS_BLOCK_ *g_apc_iosb;
static NTSTATUS g_apc_st;
static ULONG_PTR g_apc_info;

static void WINAPI test_io_apc(void *ctx, IO_STATUS_BLOCK_ *iosb, ULONG res)
{
    (void)res;
    g_apc_hits++;
    g_apc_ctx = ctx;
    g_apc_iosb = iosb;
    g_apc_st = iosb ? iosb->Status : (NTSTATUS)0xdeadbeef;
    g_apc_info = iosb ? iosb->Information : 0;
}

static void reset_apc(void)
{
    g_apc_hits = 0;
    g_apc_ctx = NULL;
    g_apc_iosb = NULL;
    g_apc_st = (NTSTATUS)0xdeadbeef;
    g_apc_info = 0;
}

typedef struct {
    HANDLE srv;
} pipe_reply_arg;

static DWORD WINAPI pipe_reply_thread(void *arg)
{
    pipe_reply_arg *a = (pipe_reply_arg *)arg;
    char req[32];
    DWORD n = 0;
    if (ReadFile(a->srv, req, sizeof req, &n, NULL))
        WriteFile(a->srv, "REPLY_123456", 12, &n, NULL);
    return 0;
}

static void test_sync_pipe_fsctl(void)
{
    WCHAR pname[96];
    wsprintfW(pname, L"\\\\.\\pipe\\w1274_sync_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW err=%lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW(pipe) err=%lu", GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL), "SetNamedPipeHandleState err=%lu", GetLastError());

    DWORD wn = 0;
    CHECK(WriteFile(srv, "hello_world_123", 15, &wn, NULL) && wn == 15, "WriteFile pipe");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");

    /* 1a: FSCTL_PIPE_PEEK returning STATUS_BUFFER_OVERFLOW signals Event and queues APC */
    struct { ULONG state, avail, msgs, msglen; char data[4]; } pk;
    memset(&pk, 0, sizeof pk);
    IO_STATUS_BLOCK_ io;
    io.Pointer = (void *)(ULONG_PTR)0xdeadbeef;
    io.Information = 0;
    reset_apc();
    NTSTATUS st = pNtFsControlFile(cli, ev, test_io_apc, (void *)(ULONG_PTR)0x1111, &io,
                                   FSCTL_PIPE_PEEK, NULL, 0, &pk, sizeof pk);
    CHECK(st == (NTSTATUS)0x80000005 && io.Status == (NTSTATUS)0x80000005 && io.Information == 20,
          "PIPE_PEEK overflow st=0x%08lx iosb=0x%08lx info=%lu",
          (unsigned long)st, (unsigned long)io.Status, (unsigned long)io.Information);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "PIPE_PEEK overflow did not signal Event");
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 1 && g_apc_ctx == (void *)(ULONG_PTR)0x1111 && g_apc_iosb == &io &&
          g_apc_st == (NTSTATUS)0x80000005 && g_apc_info == 20,
          "PIPE_PEEK overflow APC hits=%d ctx=%p st=0x%08lx info=%lu",
          g_apc_hits, g_apc_ctx, (unsigned long)g_apc_st, (unsigned long)g_apc_info);

    /* Drain peeked message */
    char drain[32];
    DWORD rn = 0;
    CHECK(ReadFile(cli, drain, sizeof drain, &rn, NULL) && rn == 15, "drain pipe");

    /* 1b: FSCTL_PIPE_TRANSCEIVE returning STATUS_BUFFER_OVERFLOW signals Event and queues APC */
    pipe_reply_arg targ = { srv };
    HANDLE th = CreateThread(NULL, 0, pipe_reply_thread, &targ, 0, NULL);
    CHECK(th != NULL, "CreateThread");
    ResetEvent(ev);
    reset_apc();
    char rbuf[4] = { 0 };
    io.Pointer = (void *)(ULONG_PTR)0xdeadbeef;
    io.Information = 0;
    st = pNtFsControlFile(cli, ev, test_io_apc, (void *)(ULONG_PTR)0x2222, &io,
                          FSCTL_PIPE_TRANSCEIVE, (void *)"REQ", 3, rbuf, sizeof rbuf);
    CHECK(st == (NTSTATUS)0x80000005 && io.Status == (NTSTATUS)0x80000005 && io.Information == 4 &&
          !memcmp(rbuf, "REPL", 4),
          "PIPE_TRANSCEIVE overflow st=0x%08lx iosb=0x%08lx info=%lu",
          (unsigned long)st, (unsigned long)io.Status, (unsigned long)io.Information);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "PIPE_TRANSCEIVE overflow did not signal Event");
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 1 && g_apc_ctx == (void *)(ULONG_PTR)0x2222 && g_apc_st == (NTSTATUS)0x80000005 && g_apc_info == 4,
          "PIPE_TRANSCEIVE overflow APC hits=%d ctx=%p", g_apc_hits, g_apc_ctx);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    ReadFile(cli, drain, sizeof drain, &rn, NULL);

    /* 1c: NT_ERROR on sync pipe resets Event, does NOT signal it, does NOT queue APC, leaves IOSB */
    DisconnectNamedPipe(srv);
    SetEvent(ev);
    reset_apc();
    io.Status = (NTSTATUS)0x12345678;
    io.Information = 0x777;
    st = pNtFsControlFile(cli, ev, test_io_apc, (void *)(ULONG_PTR)0x3333, &io,
                          FSCTL_PIPE_PEEK, NULL, 0, &pk, sizeof pk);
    CHECK(((ULONG)st >> 30) == 3, "disconnected PIPE_PEEK expected NT_ERROR got 0x%08lx", (unsigned long)st);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "NT_ERROR left Event signaled");
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 0 && io.Information == 0x777, "NT_ERROR APC=%d info=%lu", g_apc_hits, (unsigned long)io.Information);

    CloseHandle(ev);
    CloseHandle(cli);
    CloseHandle(srv);
}

static void test_diskdev_and_nsi_nt_iocp(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");

    /* 2a: \\.\C: overlapped handle: Event + APC before binding to IOCP */
    HANDLE hvol = CreateFileW(L"\\\\.\\C:", GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                              FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hvol != INVALID_HANDLE_VALUE, "CreateFileW(\\\\.\\C:, OVERLAPPED) err=%lu", GetLastError());
    if (hvol != INVALID_HANDLE_VALUE) {
        BYTE small4[4] = { 0 };
        BYTE full[256] = { 0 };
        IO_STATUS_BLOCK_ io;

        /* Overflow -> Event + APC */
        ResetEvent(ev);
        reset_apc();
        io.Pointer = (void *)(ULONG_PTR)0xdead;
        io.Information = 0;
        NTSTATUS st = pNtDevIoCtl(hvol, ev, test_io_apc, (void *)(ULONG_PTR)0x4101, &io,
                                  IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, small4, sizeof small4);
        CHECK(st == (NTSTATUS)0x80000005 && io.Status == (NTSTATUS)0x80000005 && io.Information == 4,
              "diskdev NT overflow st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)io.Information);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "diskdev NT overflow Event");
        SleepEx(0, TRUE);
        CHECK(g_apc_hits == 1 && g_apc_ctx == (void *)(ULONG_PTR)0x4101 && g_apc_st == (NTSTATUS)0x80000005,
              "diskdev NT overflow APC hits=%d", g_apc_hits);

        /* Success -> Event + APC */
        ResetEvent(ev);
        reset_apc();
        io.Pointer = (void *)(ULONG_PTR)0xdead;
        io.Information = 0;
        st = pNtDevIoCtl(hvol, ev, test_io_apc, (void *)(ULONG_PTR)0x4102, &io,
                         IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, full, sizeof full);
        CHECK(st == 0 && io.Status == 0 && io.Information > 4,
              "diskdev NT success st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)io.Information);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "diskdev NT success Event");
        SleepEx(0, TRUE);
        CHECK(g_apc_hits == 1 && g_apc_ctx == (void *)(ULONG_PTR)0x4102 && g_apc_st == 0,
              "diskdev NT success APC hits=%d", g_apc_hits);

        /* NT_ERROR (2-byte buffer -> STATUS_INVALID_PARAMETER) -> Event reset & NOT signaled, no APC */
        SetEvent(ev);
        reset_apc();
        io.Information = 0x555;
        st = pNtDevIoCtl(hvol, ev, test_io_apc, (void *)(ULONG_PTR)0x4103, &io,
                         IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, small4, 2);
        CHECK(st == (NTSTATUS)0xC000000D, "diskdev NT err st=0x%08lx", (unsigned long)st);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "diskdev NT_ERROR left Event signaled");
        SleepEx(0, TRUE);
        CHECK(g_apc_hits == 0 && io.Information == 0x555, "diskdev NT_ERROR APC=%d info=%lu", g_apc_hits, (unsigned long)io.Information);

        /* 2b: Bind \\.\C: to IOCP */
        HANDLE iocp = CreateIoCompletionPort(hvol, NULL, (ULONG_PTR)0xCAFE, 1);
        CHECK(iocp != NULL, "CreateIoCompletionPort(hvol) err=%lu", GetLastError());
        if (iocp) {
            /* APC on IOCP-bound handle must fail with STATUS_INVALID_PARAMETER */
            st = pNtDevIoCtl(hvol, ev, test_io_apc, (void *)(ULONG_PTR)0x4200, &io,
                             IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, full, sizeof full);
            CHECK(st == (NTSTATUS)0xC000000D, "APC on IOCP handle st=0x%08lx", (unsigned long)st);

            /* Normal sync success posts to IOCP when ctx != NULL */
            ResetEvent(ev);
            st = pNtDevIoCtl(hvol, ev, NULL, (void *)(ULONG_PTR)0x4201, &io,
                             IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, full, sizeof full);
            CHECK(st == 0 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "diskdev IOCP success");
            DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
            CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) &&
                  key == (ULONG_PTR)0xCAFE && pov == (OVERLAPPED *)(ULONG_PTR)0x4201 && bytes == (DWORD)io.Information,
                  "diskdev GQCS success key=%lx pov=%p bytes=%lu", (unsigned long)key, pov, bytes);

            /* NULL ApcContext does not post to IOCP */
            ResetEvent(ev);
            st = pNtDevIoCtl(hvol, ev, NULL, NULL, &io,
                             IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, full, sizeof full);
            CHECK(st == 0 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "diskdev NULL ctx");
            CHECK(!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT,
                  "diskdev NULL ctx unexpectedly queued IOCP");

            /* Enable FILE_SKIP_COMPLETION_PORT_ON_SUCCESS */
            CHECK(SetFileCompletionNotificationModes(hvol, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
                  "SetFileCompletionNotificationModes(hvol) err=%lu", GetLastError());

            /* Sync success skips IOCP */
            ResetEvent(ev);
            st = pNtDevIoCtl(hvol, ev, NULL, (void *)(ULONG_PTR)0x4202, &io,
                             IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, full, sizeof full);
            CHECK(st == 0 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "diskdev skip-on-success NT");
            CHECK(!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT,
                  "diskdev skip-on-success NT did not skip IOCP");

            /* STATUS_BUFFER_OVERFLOW MUST still queue IOCP even with FILE_SKIP_COMPLETION_PORT_ON_SUCCESS */
            ResetEvent(ev);
            st = pNtDevIoCtl(hvol, ev, NULL, (void *)(ULONG_PTR)0x4203, &io,
                             IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, small4, sizeof small4);
            CHECK(st == (NTSTATUS)0x80000005 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "diskdev skip-on-success NT overflow");
            SetLastError(0);
            BOOL gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0);
            CHECK(!gq && GetLastError() == ERROR_MORE_DATA && key == (ULONG_PTR)0xCAFE &&
                  pov == (OVERLAPPED *)(ULONG_PTR)0x4203 && bytes == 4,
                  "diskdev NT overflow GQCS ok=%d err=%lu key=%lx pov=%p bytes=%lu",
                  gq, GetLastError(), (unsigned long)key, pov, bytes);

            /* 2c: Win32 DeviceIoControl with OVERLAPPED on diskdev.cpp:329 (sync_success=false on ERROR_MORE_DATA) */
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            ResetEvent(ev);
            DWORD got = 0;
            SetLastError(0);
            BOOL ok = DeviceIoControl(hvol, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, small4, sizeof small4, &got, &ov);
            CHECK(!ok && GetLastError() == ERROR_MORE_DATA && got == 4,
                  "diskdev Win32 overflow ok=%d err=%lu got=%lu", ok, GetLastError(), got);
            CHECK((DWORD)ov.Internal == 0x80000005u && ov.InternalHigh == 4 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                  "diskdev Win32 overflow ov Internal=0x%lx High=%lu", (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh);
            SetLastError(0);
            gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0);
            CHECK(!gq && GetLastError() == ERROR_MORE_DATA && key == (ULONG_PTR)0xCAFE && pov == &ov && bytes == 4,
                  "diskdev Win32 overflow GQCS ok=%d err=%lu pov=%p bytes=%lu", gq, GetLastError(), pov, bytes);

            /* Win32 DeviceIoControl success with FILE_SKIP_COMPLETION_PORT_ON_SUCCESS skips IOCP */
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            ResetEvent(ev);
            ok = DeviceIoControl(hvol, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, full, sizeof full, &got, &ov);
            CHECK(ok && (DWORD)ov.Internal == 0 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "diskdev Win32 success");
            CHECK(!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT,
                  "diskdev Win32 success did not skip IOCP");

            CloseHandle(iocp);
        }
        CloseHandle(hvol);
    }

    /* 2d: \\.\Nsi overlapped handle bound to IOCP */
    HANDLE hnsi = CreateFileW(L"\\\\.\\Nsi", GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                              FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hnsi != INVALID_HANDLE_VALUE, "CreateFileW(\\\\.\\Nsi, OVERLAPPED) err=%lu", GetLastError());
    if (hnsi != INVALID_HANDLE_VALUE) {
        HANDLE iocp = CreateIoCompletionPort(hnsi, NULL, (ULONG_PTR)0xBEEF, 1);
        CHECK(iocp != NULL, "CreateIoCompletionPort(hnsi) err=%lu", GetLastError());
        if (iocp) {
            typedef struct { USHORT Length; ULONG Type; GUID Guid; } MY_NPI_MODULEID_;
            static const MY_NPI_MODULEID_ mod_ndis = {
                sizeof(MY_NPI_MODULEID_), 1, { 0xeb004a11, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } }
            };
            struct { MY_NPI_MODULEID_ mod; UINT a1, a2, table, ks, rws, ds, ss, cnt; } ea;
            memset(&ea, 0, sizeof ea);
            ea.mod = mod_ndis; ea.a1 = 1;
            UINT nout = 0;

            IO_STATUS_BLOCK_ io;
            NTSTATUS st = pNtDevIoCtl(hnsi, ev, test_io_apc, (void *)(ULONG_PTR)0x5100, &io,
                                      0x00121000u, &ea, sizeof ea, &nout, sizeof nout);
            CHECK(st == (NTSTATUS)0xC000000D, "NSI APC on IOCP st=0x%08lx", (unsigned long)st);

            ResetEvent(ev);
            io.Pointer = (void *)(ULONG_PTR)0xdead;
            io.Information = 0;
            st = pNtDevIoCtl(hnsi, ev, NULL, (void *)(ULONG_PTR)0x5101, &io,
                             0x00121000u, &ea, sizeof ea, &nout, sizeof nout);
            CHECK(st == 0 && io.Status == 0 && io.Information == sizeof nout && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                  "NSI NT IOCP st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)io.Information);
            DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
            CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) &&
                  key == (ULONG_PTR)0xBEEF && pov == (OVERLAPPED *)(ULONG_PTR)0x5101 && bytes == sizeof nout,
                  "NSI GQCS key=%lx pov=%p bytes=%lu", (unsigned long)key, pov, bytes);

            /* NSI STATUS_BUFFER_OVERFLOW with FILE_SKIP_COMPLETION_PORT_ON_SUCCESS still queues IOCP + Event */
            CHECK(SetFileCompletionNotificationModes(hnsi, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
                  "SetFileCompletionNotificationModes(hnsi) err=%lu", GetLastError());
            ea.ks = 8; ea.cnt = 0;
            ResetEvent(ev);
            io.Pointer = (void *)(ULONG_PTR)0xdead;
            io.Information = 0;
            st = pNtDevIoCtl(hnsi, ev, NULL, (void *)(ULONG_PTR)0x5103, &io,
                             0x00121000u, &ea, sizeof ea, &nout, sizeof nout);
            CHECK(st == (NTSTATUS)0x80000005 && io.Status == (NTSTATUS)0x80000005 && io.Information == 4 &&
                  WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                  "NSI NT overflow st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)io.Information);
            SetLastError(0);
            BOOL gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0);
            CHECK(!gq && GetLastError() == ERROR_MORE_DATA && key == (ULONG_PTR)0xBEEF &&
                  pov == (OVERLAPPED *)(ULONG_PTR)0x5103 && bytes == 4,
                  "NSI overflow GQCS ok=%d err=%lu key=%lx pov=%p bytes=%lu",
                  gq, GetLastError(), (unsigned long)key, pov, bytes);

            /* Invalid NSI IOCTL -> NT_ERROR: Event reset & unsignaled, no IOCP packet */
            SetEvent(ev);
            st = pNtDevIoCtl(hnsi, ev, NULL, (void *)(ULONG_PTR)0x5102, &io,
                             0x00129999u, NULL, 0, NULL, 0);
            CHECK(((ULONG)st >> 30) == 3 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
                  "NSI NT_ERROR st=0x%08lx", (unsigned long)st);
            CHECK(!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT,
                  "NSI NT_ERROR queued IOCP");

            CloseHandle(iocp);
        }
        CloseHandle(hnsi);
    }

    CloseHandle(ev);
}

static void test_fsctl_overlapped_overflow(void)
{
    WCHAR base[MAX_PATH];
    DWORD len = GetCurrentDirectoryW(MAX_PATH, base);
    CHECK(len > 0 && len < MAX_PATH - 64, "GetCurrentDirectoryW");
    if (!len) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");

    /* 3a: FSCTL_QUERY_ALLOCATED_RANGES with OVERLAPPED + IOCP + FILE_SKIP_COMPLETION_PORT_ON_SUCCESS */
    WCHAR spath[MAX_PATH];
    wsprintfW(spath, L"%ls\\w1274_sparse_%lu.bin", base, GetCurrentProcessId());
    HANDLE hf = CreateFileW(spath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(sparse) err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD got = 0;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        BOOL set_sp = DeviceIoControl(hf, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &got, &ov);
        CHECK(set_sp && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "FSCTL_SET_SPARSE err=%lu", GetLastError());

        BYTE block[4096];
        memset(block, 0x5A, sizeof block);
        memset(&ov, 0, sizeof ov);
        ov.Offset = 0;
        ov.hEvent = ev;
        ResetEvent(ev);
        if (!WriteFile(hf, block, sizeof block, &got, &ov) && GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(hf, &ov, &got, TRUE);
        memset(&ov, 0, sizeof ov);
        ov.Offset = 256 * 1024;
        ov.hEvent = ev;
        ResetEvent(ev);
        if (!WriteFile(hf, block, sizeof block, &got, &ov) && GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(hf, &ov, &got, TRUE);

        HANDLE iocp = CreateIoCompletionPort(hf, NULL, (ULONG_PTR)0xA110, 1);
        CHECK(iocp != NULL, "CreateIoCompletionPort(sparse) err=%lu", GetLastError());
        if (iocp) {
            CHECK(SetFileCompletionNotificationModes(hf, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
                  "SetFileCompletionNotificationModes(sparse) err=%lu", GetLastError());

            FILE_ALLOCATED_RANGE_BUFFER query;
            query.FileOffset.QuadPart = 0;
            query.Length.QuadPart = 512 * 1024;
            FILE_ALLOCATED_RANGE_BUFFER out2[4];
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            ResetEvent(ev);
            BOOL q2 = DeviceIoControl(hf, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof query,
                                      out2, sizeof out2, &got, &ov);
            CHECK(q2 && (DWORD)ov.Internal == 0 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                  "QUERY_ALLOCATED_RANGES full ok=%d err=%lu got=%lu", q2, GetLastError(), got);
            DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
            CHECK(!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT,
                  "QUERY_ALLOCATED_RANGES success did not skip IOCP");

            /* If the host FS supports user.DOSATTRIB xattr, we have >= 2 ranges -> 1-entry buffer overflows */
            if (q2 && got >= 2 * sizeof(FILE_ALLOCATED_RANGE_BUFFER)) {
                FILE_ALLOCATED_RANGE_BUFFER out1[1];
                memset(&ov, 0, sizeof ov);
                ov.hEvent = ev;
                ResetEvent(ev);
                got = 0;
                SetLastError(0);
                BOOL q1 = DeviceIoControl(hf, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof query,
                                          out1, sizeof out1, &got, &ov);
                /* sweep126_win26100_{x64,x86}.tsv 61 (port.QUERY_ALLOCATED_RANGES.16_room_for_1.port.skip_on_success.event): 0/997 */
                CHECK(!q1 && GetLastError() == ERROR_IO_PENDING && got == sizeof out1,
                      "QUERY_ALLOCATED_RANGES overflow ok=%d err=%lu got=%lu", q1, GetLastError(), got);
                CHECK((DWORD)ov.Internal == 0x80000005u && ov.InternalHigh == sizeof out1 &&
                      WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                      "QUERY_ALLOCATED_RANGES ov Internal=0x%lx High=%lu",
                      (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh);
                SetLastError(0);
                BOOL gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0);
                CHECK(!gq && GetLastError() == ERROR_MORE_DATA && key == (ULONG_PTR)0xA110 &&
                      pov == &ov && bytes == sizeof out1,
                      "QUERY_ALLOCATED_RANGES overflow GQCS ok=%d err=%lu pov=%p bytes=%lu",
                      gq, GetLastError(), pov, bytes);

                /* Same overflow via NtFsControlFile -> Event + IOCP */
                IO_STATUS_BLOCK_ io;
                ResetEvent(ev);
                NTSTATUS st = pNtFsControlFile(hf, ev, NULL, (void *)(ULONG_PTR)0x6101, &io,
                                               FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof query,
                                               out1, sizeof out1);
                /* sweep130_win26100_{x64,x86}.tsv fsctl.wave_1274.port.* and the run of this test (line 481: st=0x00000103) */
                CHECK(st == (NTSTATUS)0x103 && io.Status == (NTSTATUS)0x80000005 &&
                      io.Information == sizeof out1 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                      "NtFsControlFile(QUERY_ALLOCATED_RANGES) st=0x%08lx info=%lu",
                      (unsigned long)st, (unsigned long)io.Information);
                SetLastError(0);
                gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0);
                CHECK(!gq && GetLastError() == ERROR_MORE_DATA && key == (ULONG_PTR)0xA110 &&
                      pov == (OVERLAPPED *)(ULONG_PTR)0x6101 && bytes == sizeof out1,
                      "NtFsControlFile(QUERY_ALLOCATED_RANGES) GQCS ok=%d err=%lu", gq, GetLastError());
                /* without a context: the same, and no packet (sweep130 fsctl.wave_1274.port.*) */
                ResetEvent(ev);
                memset(&io, 0, sizeof io);
                st = pNtFsControlFile(hf, ev, NULL, NULL, &io, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof query, out1, sizeof out1);
                CHECK(st == (NTSTATUS)0x103 && io.Status == (NTSTATUS)0x80000005 && io.Information == sizeof out1 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                      "NtFsControlFile(QUERY_ALLOCATED_RANGES, no context) st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)io.Information);
                pov = NULL;
                SetLastError(0);
                gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0);
                CHECK(!gq && !pov && GetLastError() == WAIT_TIMEOUT, "a packet without a context ok=%d err=%lu", gq, GetLastError());
            }
            CloseHandle(iocp);
        }
        CloseHandle(hf);
        DeleteFileW(spath);
    }

    /* 3b: FSCTL_GET_REPARSE_POINT with OVERLAPPED + IOCP + FILE_SKIP_COMPLETION_PORT_ON_SUCCESS */
    WCHAR tdir[MAX_PATH], jdir[MAX_PATH];
    wsprintfW(tdir, L"%ls\\w1274_tgt_%lu", base, GetCurrentProcessId());
    wsprintfW(jdir, L"%ls\\w1274_junc_%lu", base, GetCurrentProcessId());
    CreateDirectoryW(tdir, NULL);
    CreateDirectoryW(jdir, NULL);

    HANDLE hj = CreateFileW(jdir, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hj != INVALID_HANDLE_VALUE, "CreateFileW(junc) err=%lu", GetLastError());
    if (hj != INVALID_HANDLE_VALUE) {
        WCHAR subname[MAX_PATH + 8];
        wsprintfW(subname, L"\\??\\%ls", tdir);
        USHORT sublen = (USHORT)(wcslen(subname) * sizeof(WCHAR));
        USHORT prnlen = (USHORT)(wcslen(tdir) * sizeof(WCHAR));
        BYTE setbuf[1024];
        memset(setbuf, 0, sizeof setbuf);
        ULONG tag = 0xA0000003u; /* IO_REPARSE_TAG_MOUNT_POINT */
        USHORT datalen = (USHORT)(8 + sublen + 2 + prnlen + 2);
        USHORT suboff = 0, prnoff = (USHORT)(sublen + 2);
        memcpy(setbuf + 0, &tag, 4);
        memcpy(setbuf + 4, &datalen, 2);
        memcpy(setbuf + 8, &suboff, 2);
        memcpy(setbuf + 10, &sublen, 2);
        memcpy(setbuf + 12, &prnoff, 2);
        memcpy(setbuf + 14, &prnlen, 2);
        memcpy(setbuf + 16 + suboff, subname, sublen);
        memcpy(setbuf + 16 + prnoff, tdir, prnlen);

        DWORD got = 0;
        BOOL srok = DeviceIoControl(hj, FSCTL_SET_REPARSE_POINT, setbuf, 8 + datalen, NULL, 0, &got, NULL);
        CHECK(srok, "FSCTL_SET_REPARSE_POINT err=%lu", GetLastError());

        HANDLE iocp = CreateIoCompletionPort(hj, NULL, (ULONG_PTR)0x7E9A, 1);
        CHECK(iocp != NULL, "CreateIoCompletionPort(junc) err=%lu", GetLastError());
        if (srok && iocp) {
            CHECK(SetFileCompletionNotificationModes(hj, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
                  "SetFileCompletionNotificationModes(junc) err=%lu", GetLastError());

            BYTE rp[1024];
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            ResetEvent(ev);
            /* recorded on 10.0.26100: sweep111 q1440.reparse.junction.get.{DeviceIoControl,NtFsControlFile}_iocp.{24,27,28}:
             * below sizeof(REPARSE_GUID_DATA_BUFFER), 28, the call fails and nothing completes; from there on the data is cut
             * off, the call pends and the completion says so */
            DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
            got = 0x5555;
            SetLastError(0);
            BOOL ok = DeviceIoControl(hj, FSCTL_GET_REPARSE_POINT, NULL, 0, rp, 24, &got, &ov);
            CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && got == 0x5555,
                  "GET_REPARSE_POINT 24 ok=%d err=%lu got=%lu", ok, GetLastError(), got);
            CHECK((DWORD)ov.Internal == 0x103u && ov.InternalHigh == 0 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
                  "GET_REPARSE_POINT 24 ov Internal=0x%lx High=%lu", (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh);
            CHECK(!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT && !pov,
                  "GET_REPARSE_POINT 24 queued a completion");

            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            ResetEvent(ev);
            got = 0;
            SetLastError(0);
            ok = DeviceIoControl(hj, FSCTL_GET_REPARSE_POINT, NULL, 0, rp, 28, &got, &ov);
            CHECK(!ok && GetLastError() == ERROR_IO_PENDING && got == 28,
                  "GET_REPARSE_POINT overflow ok=%d err=%lu got=%lu", ok, GetLastError(), got);
            CHECK((DWORD)ov.Internal == 0x80000005u && ov.InternalHigh == 28 &&
                  WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                  "GET_REPARSE_POINT ov Internal=0x%lx High=%lu",
                  (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh);
            SetLastError(0);
            BOOL gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0);
            CHECK(!gq && GetLastError() == ERROR_MORE_DATA && key == (ULONG_PTR)0x7E9A && pov == &ov && bytes == 28,
                  "GET_REPARSE_POINT overflow GQCS ok=%d err=%lu pov=%p bytes=%lu", gq, GetLastError(), pov, bytes);

            /* Full read succeeds and skips IOCP */
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            ResetEvent(ev);
            ok = DeviceIoControl(hj, FSCTL_GET_REPARSE_POINT, NULL, 0, rp, sizeof rp, &got, &ov);
            CHECK(ok && got > 28 && (DWORD)ov.Internal == 0 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                  "GET_REPARSE_POINT full ok=%d err=%lu got=%lu", ok, GetLastError(), got);
            CHECK(!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT,
                  "GET_REPARSE_POINT success did not skip IOCP");

            /* NtFsControlFile(FSCTL_GET_REPARSE_POINT) overflow queues IOCP + Event */
            IO_STATUS_BLOCK_ io;
            ResetEvent(ev);
            NTSTATUS st = pNtFsControlFile(hj, ev, NULL, (void *)(ULONG_PTR)0x7101, &io,
                                           FSCTL_GET_REPARSE_POINT, NULL, 0, rp, 28);
            CHECK(st == (NTSTATUS)0x103 && io.Status == (NTSTATUS)0x80000005 &&
                  io.Information == 28 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                  "NtFsControlFile(GET_REPARSE_POINT) st=0x%08lx info=%lu",
                  (unsigned long)st, (unsigned long)io.Information);
            SetLastError(0);
            gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0);
            CHECK(!gq && GetLastError() == ERROR_MORE_DATA && key == (ULONG_PTR)0x7E9A &&
                  pov == (OVERLAPPED *)(ULONG_PTR)0x7101 && bytes == 28,
                  "NtFsControlFile(GET_REPARSE_POINT) GQCS ok=%d err=%lu", gq, GetLastError());

            for (ULONG small = 24; small <= 27; small += 3) {
                ResetEvent(ev);
                io.Status = io.Information = 0x5555;
                st = pNtFsControlFile(hj, ev, NULL, (void *)(ULONG_PTR)0x7101, &io, FSCTL_GET_REPARSE_POINT, NULL, 0, rp, small);
                CHECK(st == (NTSTATUS)0xC0000023 && io.Status == 0x5555 && io.Information == 0x5555 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
                      "NtFsControlFile(GET_REPARSE_POINT, %lu) st=0x%08lx info=%lu", small, (unsigned long)st, (unsigned long)io.Information);
                CHECK(!GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT,
                      "NtFsControlFile(GET_REPARSE_POINT, %lu) queued a completion", small);
            }
        }
        if (iocp) CloseHandle(iocp);
        CloseHandle(hj);
    }
    RemoveDirectoryW(jdir);
    RemoveDirectoryW(tdir);
    CloseHandle(ev);
}

/* a result that does not fit, with and without a completion port: Windows Server 2025 10.0.26100.34034,
 * sweep126_win26100_{x64,x86}.tsv, q1440.port.* rows 6-75 (each case: no port, port, port with SKIP_ON_SUCCESS; the event
 * reset, set, none) */
static void test_ioctl_port(void)
{
    static LONGLONG range[2] = { 0, 0x1000000 };
    static const struct { const char *name; int file; DWORD out, err, count; } c[] = {   /* count 0: whatever there is */
        { "GET_REPARSE_POINT.4096 6-12", 0, 4096, 0, 0 }, { "GET_REPARSE_POINT.28 13-19", 0, 28, ERROR_MORE_DATA, 28 },
        { "GET_REPARSE_POINT.27 20-26", 0, 27, ERROR_INSUFFICIENT_BUFFER, 0x5555 }, { "GET_REPARSE_POINT.24 27-33", 0, 24, ERROR_INSUFFICIENT_BUFFER, 0x5555 },
        { "QUERY_ALLOCATED_RANGES.4096 34-40", 1, 4096, 0, 48 }, { "QUERY_ALLOCATED_RANGES.32 41-47", 1, 32, ERROR_MORE_DATA, 32 },
        { "QUERY_ALLOCATED_RANGES.24 48-54", 1, 24, ERROR_MORE_DATA, 16 }, { "QUERY_ALLOCATED_RANGES.16 55-61", 1, 16, ERROR_MORE_DATA, 16 },
        { "QUERY_ALLOCATED_RANGES.8 62-68", 1, 8, ERROR_INSUFFICIENT_BUFFER, 0x5555 }, { "QUERY_ALLOCATED_RANGES.0 69-75", 1, 0, ERROR_INSUFFICIENT_BUFFER, 0x5555 },
    };
    static BYTE data[65536], out[4096];
    WCHAR dir[MAX_PATH], path[2][MAX_PATH], sub[MAX_PATH + 8];
    DWORD n = 0;
    GetCurrentDirectoryW(MAX_PATH - 40, dir);
    wsprintfW(path[0], L"%ls\\w1274_port_dir_%lu", dir, GetCurrentProcessId());
    wsprintfW(path[1], L"%ls\\w1274_port_file_%lu", dir, GetCurrentProcessId());
    CreateDirectoryW(path[0], NULL);
    HANDLE h = CreateFileW(path[0], GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    USHORT sl = (USHORT)(wsprintfW(sub, L"\\??\\%ls", dir) * 2), pl = (USHORT)(sl - 8), w[4] = { 0, sl, (USHORT)(sl + 2), pl }, len = (USHORT)(sl + pl + 12);
    ULONG tag = 0xA0000003u;
    memset(out, 0, sizeof out);
    memcpy(out, &tag, 4); memcpy(out + 4, &len, 2); memcpy(out + 8, w, 8); memcpy(out + 16, sub, sl); memcpy(out + 18 + sl, dir, pl);
    CHECK(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, out, 8 + len, NULL, 0, &n, NULL), "set junction err=%lu", GetLastError());
    CloseHandle(h);
    h = CreateFileW(path[1], GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL), "set sparse err=%lu", GetLastError());
    for (int i = 0; i < 3; i++) {   /* three ranges, too far apart for one 2 MB page of a tmpfs, which would fill the holes */
        SetFilePointer(h, i * 0x400000, NULL, FILE_BEGIN);
        CHECK(WriteFile(h, data, sizeof data, &n, NULL), "write err=%lu", GetLastError());
    }
    CloseHandle(h);

    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) for (int port = 0; port < 3; port++) for (int m = 0; m < 3; m++) {
        if (port == 2 && m) continue;   /* (recorded with an event only) */
        BOOL fits = !c[i].err, cut = c[i].err == ERROR_MORE_DATA;
        h = CreateFileW(path[c[i].file], GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        HANDLE cp = port ? CreateIoCompletionPort(h, NULL, 0x77, 1) : NULL;
        CHECK(h != INVALID_HANDLE_VALUE && (!port || cp) && (port < 2 || SetFileCompletionNotificationModes(h, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)), "open err=%lu", GetLastError());
        OVERLAPPED ov = { .Internal = 0x7777, .InternalHigh = 0x7777, .hEvent = m == 2 ? NULL : CreateEventW(NULL, TRUE, m == 1, NULL) };
        n = 0x5555;
        SetLastError(0xDEAD);
        BOOL ok = DeviceIoControl(h, c[i].file ? FSCTL_QUERY_ALLOCATED_RANGES : FSCTL_GET_REPARSE_POINT, c[i].file ? range : NULL, c[i].file ? sizeof range : 0,
                                  c[i].out ? out : NULL, c[i].out, &n, &ov);
        DWORD err = GetLastError(), count = c[i].count ? c[i].count : n, want = fits ? 0xDEAD : cut && port ? ERROR_IO_PENDING : c[i].err;
        BOOL sig = ov.hEvent && WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0;
        CHECK(ok == fits && err == want && n == count && n > 27 - 12 * c[i].file && (DWORD)ov.Internal == (fits ? 0 : cut ? 0x80000005u : 0x103u) &&
              ov.InternalHigh == (fits || cut ? count : 0x7777) && sig == ((fits || cut) && ov.hEvent), "%s, port %d, event %d: ok=%d err=%lu got=%lx Internal=%lx High=%lx event=%d",
              c[i].name, port, m, ok, err, n, (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh, sig);
        if (cp) {
            DWORD bytes = 0x5555; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
            SetLastError(0);
            BOOL q = GetQueuedCompletionStatus(cp, &bytes, &key, &pov, 0);
            DWORD qe = GetLastError();
            if (cut || (fits && port == 1)) CHECK(q == fits && (fits || qe == ERROR_MORE_DATA) && pov == &ov && bytes == count && key == 0x77, "%s, port %d, event %d: packet %d/%lu bytes=%lx", c[i].name, port, m, q, qe, bytes);
            else CHECK(!q && qe == WAIT_TIMEOUT && !pov, "%s, port %d, event %d: packet %d/%lu", c[i].name, port, m, q, qe);
            CloseHandle(cp);
        }
        DWORD got = 0x5555;
        if (fits || cut || (DWORD)ov.Internal == 0x103) {
            SetLastError(0);
            ok = GetOverlappedResult(h, &ov, &got, FALSE);
            err = GetLastError();
            CHECK(ok == fits && (fits || err == (cut ? ERROR_MORE_DATA : ERROR_IO_INCOMPLETE)) && got == count, "%s, port %d, event %d: GetOverlappedResult=%d/%lu %lx", c[i].name, port, m, ok, err, got);
        }
        if (ov.hEvent) CloseHandle(ov.hEvent);
        CloseHandle(h);
    }
    RemoveDirectoryW(path[0]);
    DeleteFileW(path[1]);
}

/* DeviceIoControl that fails: the OVERLAPPED says pending for good, its count and the byte count stay, its event is reset.
 * Windows Server 2025 10.0.26100.34034, sweep118_win26100_{x64,x86}.tsv, q1440.fsctl.* rows as given (GENERIC_READ handles) */
static void test_ioctl_errors(void)
{
    static LONGLONG range[2] = { 0, 0x400000 };
    static const struct { const char *name; DWORD code; BOOL in; DWORD out, err; } c[] = {
        { "GET_REPARSE_POINT.no_link 341-346", FSCTL_GET_REPARSE_POINT, FALSE, 4096, ERROR_NOT_A_REPARSE_POINT },
        { "QUERY_ALLOCATED_RANGES.room_for_0 359-364", FSCTL_QUERY_ALLOCATED_RANGES, TRUE, 8, ERROR_INSUFFICIENT_BUFFER },
        { "QUERY_ALLOCATED_RANGES.no_buffer 365-370", FSCTL_QUERY_ALLOCATED_RANGES, TRUE, 0, ERROR_INSUFFICIENT_BUFFER },
        { "QUERY_ALLOCATED_RANGES.no_input 371-376", FSCTL_QUERY_ALLOCATED_RANGES, FALSE, 4096, ERROR_INVALID_PARAMETER },
        { "GET_DRIVE_LAYOUT_EX.on_a_file 449-454", 0x00070050, FALSE, 4096, ERROR_INVALID_PARAMETER },
        { "unknown_code.on_a_file 455-460", 0x0009FFFC, FALSE, 64, ERROR_ACCESS_DENIED },   /* asks for write access: its event stays set */
    };
    static BYTE out[4096];
    WCHAR path[MAX_PATH];
    wsprintfW(path, L"w1274_err_%lu.bin", GetCurrentProcessId());
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, out, sizeof out, &n, NULL), "create err=%lu", GetLastError());
    CloseHandle(h);
    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) for (int m = 0; m < 4; m++) {   /* event reset, set, none; a synchronous handle */
        h = CreateFileW(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, m < 3 ? FILE_FLAG_OVERLAPPED : 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "open err=%lu", GetLastError());
        OVERLAPPED ov = { .Internal = 0x7777, .InternalHigh = 0x7777, .hEvent = m == 2 ? NULL : CreateEventW(NULL, TRUE, m == 1, NULL) };
        n = 0x5555;
        SetLastError(0xDEAD);
        BOOL ok = DeviceIoControl(h, c[i].code, c[i].in ? range : NULL, c[i].in ? sizeof range : 0, c[i].out ? out : NULL, c[i].out, &n, &ov);
        DWORD err = GetLastError(), signaled = ov.hEvent && WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0, n2 = 0x5555;
        CHECK(!ok && err == c[i].err && n == 0x5555 && (DWORD)ov.Internal == 0x103 && ov.InternalHigh == 0x7777 && signaled == (m == 1 && c[i].code == 0x9FFFC),
              "%s, mode %d: ok=%d err=%lu got=%lx Internal=%lx High=%lx event=%lu", c[i].name, m, ok, err, n, (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh, signaled);
        if ((DWORD)ov.Internal == 0x103) {
            SetLastError(0);
            CHECK(!GetOverlappedResult(h, &ov, &n2, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE && n2 == 0x5555, "%s, mode %d: GetOverlappedResult err=%lu got=%lx", c[i].name, m, GetLastError(), n2);
        }
        if (ov.hEvent) CloseHandle(ov.hEvent);
        CloseHandle(h);
    }
    DeleteFileW(path);
}

/* DeviceIoControl through an NtFsControlFile that a program has replaced: a warning that comes back as pending has its count
 * (sweep111_win26100_x64.tsv 725, 726, _x86.tsv 761, 762: DeviceIoControl gives 28 bytes with 997, NtFsControlFile 103) */
static BOOL free_ov;   /* the program's completion has freed the OVERLAPPED by the time the call returns */
static NTSTATUS WINAPI warning_fsctl(HANDLE h, HANDLE ev, PIO_APC_ROUTINE_ apc, void *ctx, IO_STATUS_BLOCK_ *io, ULONG code, void *in, ULONG inl, void *out, ULONG outl)
{
    (void)h; (void)ev; (void)apc; (void)ctx; (void)code; (void)in; (void)inl; (void)out;
    io->Status = (NTSTATUS)0x80000005;
    io->Information = outl;
    if (free_ov) VirtualFree(io, 0, MEM_RELEASE);
    return 0x103;
}
static void test_ioctl_hooked(void)
{
    BYTE *f = (BYTE *)(void *)pNtFsControlFile, saved[12], jmp[12];
    ULONG_PTR to = (ULONG_PTR)(void *)warning_fsctl;
#ifdef _WIN64
    static const BYTE mov[2] = { 0x48, 0xB8 };   /* mov rax, to; jmp rax */
#else
    static const BYTE mov[1] = { 0xB8 };         /* mov eax, to; jmp eax */
#endif
    memcpy(jmp, mov, sizeof mov);
    memcpy(jmp + sizeof mov, &to, sizeof to);
    memcpy(jmp + sizeof mov + sizeof to, "\xFF\xE0", 2);
    const SIZE_T len = sizeof mov + sizeof to + 2;
    HANDLE h = CreateFileW(L".", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open . err=%lu", GetLastError());
    DWORD prot = 0;
    BOOL w = VirtualProtect(f, len, PAGE_EXECUTE_READWRITE, &prot);
    CHECK(w, "VirtualProtect err=%lu", GetLastError());
    if (w) {
        BYTE out[28];
        OVERLAPPED ov = { 0 };
        DWORD n = 0x5555;
        memcpy(saved, f, len);
        memcpy(f, jmp, len);
        FlushInstructionCache(GetCurrentProcess(), f, len);
        SetLastError(0);
        BOOL ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, out, sizeof out, &n, &ov);
        DWORD err = GetLastError(), n2 = 0x5555;
        OVERLAPPED *gone = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        free_ov = TRUE;
        SetLastError(0);
        BOOL ok2 = gone && DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, out, sizeof out, &n2, gone);   /* (bug: it read the freed OVERLAPPED) */
        DWORD err2 = GetLastError();
        free_ov = FALSE;
        memcpy(f, saved, len);
        FlushInstructionCache(GetCurrentProcess(), f, len);
        VirtualProtect(f, len, prot, &prot);
        CHECK(!ok && err == ERROR_IO_PENDING && (DWORD)ov.Internal == 0x80000005u && n == sizeof out,
              "hooked: ok=%d err=%lu Internal=%lx got=%lx", ok, err, (unsigned long)ov.Internal, n);
        CHECK(gone && !ok2 && err2 == ERROR_IO_PENDING && n2 == 0x5555, "hooked, OVERLAPPED freed: ok=%d err=%lu got=%lx", ok2, err2, n2);
    }
    CloseHandle(h);
}

static int reg_get_sz(HKEY root, const WCHAR *sub, const WCHAR *val, WCHAR *out, DWORD bytes)
{
    HKEY k = NULL;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
    DWORD t = 0, cb = bytes;
    LONG r = RegQueryValueExW(k, val, NULL, &t, (BYTE *)out, &cb);
    RegCloseKey(k);
    return r == ERROR_SUCCESS && t == REG_SZ && cb >= 2;
}

static int reg_get_dw(HKEY root, const WCHAR *sub, const WCHAR *val, DWORD *out)
{
    HKEY k = NULL;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
    DWORD t = 0, cb = sizeof *out;
    LONG r = RegQueryValueExW(k, val, NULL, &t, (BYTE *)out, &cb);
    RegCloseKey(k);
    return r == ERROR_SUCCESS && t == REG_DWORD && cb == sizeof *out;
}

static int run_steam_check(int argc, char **argv)
{
    if (!strcmp(argv[1], "--steam-preset-win")) {
        CreateDirectoryW(L"C:\\WinSteam", NULL);
        HANDLE f = CreateFileW(L"C:\\WinSteam\\steam.exe", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "create C:\\WinSteam\\steam.exe err=%lu", GetLastError());
        if (f != INVALID_HANDLE_VALUE) { DWORD n = 0; WriteFile(f, "MZ", 2, &n, NULL); CloseHandle(f); }
        HKEY k = NULL, ap = NULL;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "create Steam key");
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ap, NULL) == 0, "create ActiveProcess key");
        if (k) {
            const WCHAR *exe = L"C:\\WinSteam\\steam.exe";
            CHECK(RegSetValueExW(k, L"SteamExe", 0, REG_SZ, (const BYTE *)exe, (DWORD)(wcslen(exe) + 1) * 2) == 0, "set SteamExe");
            RegCloseKey(k);
        }
        if (ap) {
            DWORD uid = 123456;
            CHECK(RegSetValueExW(ap, L"ActiveUser", 0, REG_DWORD, (const BYTE *)&uid, sizeof uid) == 0, "set ActiveUser");
            RegCloseKey(ap);
        }
        return fails ? 1 : 0;
    }
    if (!strcmp(argv[1], "--steam-check") && argc >= 4) {
        DWORD appid = (DWORD)strtoul(argv[2], NULL, 10);
        WCHAR want_lang[64] = { 0 }, got[256] = { 0 };
        MultiByteToWideChar(CP_ACP, 0, argv[3], -1, want_lang, 64);
        CHECK(reg_get_sz(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"Language", got, sizeof got) && !wcscmp(got, want_lang),
              "Language='%ls' want='%ls'", got, want_lang);
        CHECK(reg_get_sz(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", L"Universe", got, sizeof got) && !wcscmp(got, L"Public"),
              "Universe='%ls' want='Public'", got);
        DWORD want_uid = argc >= 5 ? (DWORD)strtoul(argv[4], NULL, 10) : 0;
        DWORD uid = 0xdeadbeef;
        CHECK(reg_get_dw(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", L"ActiveUser", &uid) && uid == want_uid,
              "ActiveUser=%lu want=%lu", uid, want_uid);
        if (argc >= 6 && !strcmp(argv[5], "--win-steam")) {
            CHECK(reg_get_sz(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamExe", got, sizeof got) &&
                  !wcscmp(got, L"C:\\WinSteam\\steam.exe"),
                  "win_steam SteamExe clobbered: '%ls'", got);
        }
        if (appid) {
            DWORD ra = 0, inst = 0, run = 0, upd = 99;
            WCHAR appkey[96];
            wsprintfW(appkey, L"Software\\Valve\\Steam\\Apps\\%lu", appid);
            CHECK(reg_get_dw(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"RunningAppID", &ra) && ra == appid,
                  "RunningAppID=%lu want=%lu", ra, appid);
            CHECK(reg_get_dw(HKEY_CURRENT_USER, appkey, L"Installed", &inst) && inst == 1, "Apps Installed=%lu", inst);
            CHECK(reg_get_dw(HKEY_CURRENT_USER, appkey, L"Running", &run) && run == 1, "Apps Running=%lu", run);
            CHECK(reg_get_dw(HKEY_CURRENT_USER, appkey, L"Updating", &upd) && upd == 0, "Apps Updating=%lu", upd);
        }
        return fails ? 1 : 0;
    }
    if (!strcmp(argv[1], "--steam-check-stopped") && argc >= 3) {
        DWORD appid = (DWORD)strtoul(argv[2], NULL, 10);
        DWORD ra = 99, inst = 0, run = 99, upd = 99;
        WCHAR appkey[96];
        wsprintfW(appkey, L"Software\\Valve\\Steam\\Apps\\%lu", appid);
        CHECK(reg_get_dw(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"RunningAppID", &ra) && ra == 0,
              "stopped RunningAppID=%lu want=0", ra);
        CHECK(reg_get_dw(HKEY_CURRENT_USER, appkey, L"Installed", &inst) && inst == 1, "stopped Installed=%lu", inst);
        CHECK(reg_get_dw(HKEY_CURRENT_USER, appkey, L"Running", &run) && run == 0, "stopped Running=%lu", run);
        CHECK(reg_get_dw(HKEY_CURRENT_USER, appkey, L"Updating", &upd) && upd == 0, "stopped Updating=%lu", upd);
        return fails ? 1 : 0;
    }
    return 2;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strncmp(argv[1], "--steam-", 8))
        return run_steam_check(argc, argv);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtFsControlFile = (NtFsControlFile_t)(void *)GetProcAddress(nt, "NtFsControlFile");
    pNtDevIoCtl = (NtDeviceIoControlFile_t)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    CHECK(pNtFsControlFile && pNtDevIoCtl, "missing ntdll exports");
    if (pNtFsControlFile && pNtDevIoCtl) {
        test_sync_pipe_fsctl();
        test_diskdev_and_nsi_nt_iocp();
        test_fsctl_overlapped_overflow();
        test_ioctl_port();
        test_ioctl_errors();
        test_ioctl_hooked();
    }

    if (fails) {
        printf("WAVE_1274_IOCTL_STEAM_SIBS FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1274_IOCTL_STEAM_SIBS OK\n");
    return 0;
}
