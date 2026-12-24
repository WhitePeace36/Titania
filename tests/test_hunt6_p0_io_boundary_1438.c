/*
 * Wave 1438 Hunt-6 P0/P1/P2 I/O & Boundary Hardening Regression Test (dual-arch):
 *   1. Cross-process xpw named pipe ReadFileEx + ERROR_MORE_DATA returns TRUE and fires APC (no UAF)
 *   2. Mailslot: async read thread-exit cancellation, TerminateThread during sync ReadFile + CloseHandle/WriteFile,
 *      and past-UTC positive NtCreateMailslotFile ReadTimeout immediate timeout
 *   3. File locks: TerminateThread during sync LockFileEx + CancelIoEx/CloseHandle, and overlapped LockFileEx
 *      error/cancel path OVERLAPPED::Internal not stuck at STATUS_PENDING
 *   4. NtCreateNamedPipeFile with INT64_MIN DefaultTimeout (clean clamp, no UB/wrap)
 *   5. HID: HidD_Hello / HidD_GetHidGuid bad guest pointer safety + HidD_GetFeature invalid/non-HID handle errors
 *   6. shobj: AddSIDToBoundaryDescriptor valid + read-only bd pointer + named CreateEventW/CreateFileMappingW
 *      with bad SECURITY_ATTRIBUTES / bad lpSecurityDescriptor (no host fatal fault under NoSuspend)
 *   7. MprInfoBlockFind / MprInfoBlockAdd valid + tight/malformed header boundary checks
 *   8. IcmpSendEcho2 async loopback reply + concurrent VirtualFree of reply buffer (no TEB-less SIGSEGV)
 *   9. FatalExit full 32-bit exit code preservation via tt_spawn_claim_exit
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef NTSTATUS (WINAPI *pNtCreateNamedPipeFile_t)(
    HANDLE *, ULONG, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *,
    ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtCreateMailslotFile_t)(
    HANDLE *, ULONG, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *,
    ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtReadFile_t)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG, LARGE_INTEGER *, PULONG);

static void init_ustr(UNICODE_STRING_ *u, const WCHAR *s)
{
    USHORT len = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = len;
    u->MaximumLength = (USHORT)(len + sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(OBJECT_ATTRIBUTES_ *oa, UNICODE_STRING_ *u)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = u;
    oa->Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
}

/* ---- Child process helpers ---- */

static int run_child_xpw_writer(const char *pipe_name)
{
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 100; i++) {
        h = CreateFileA(pipe_name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        Sleep(20);
    }
    if (h == INVALID_HANDLE_VALUE) return 2;
    DWORD msg_len = 16384;
    BYTE *buf = (BYTE *)malloc(msg_len);
    if (!buf) { CloseHandle(h); return 3; }
    for (DWORD i = 0; i < msg_len; i++) buf[i] = (BYTE)((i * 7 + 3) & 0xFF);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, buf, msg_len, &wrote, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ov.hEvent, 10000) == WAIT_OBJECT_0)
            ok = GetOverlappedResult(h, &ov, &wrote, FALSE);
    }
    CloseHandle(ov.hEvent);
    free(buf);
    CloseHandle(h);
    return (ok && wrote == msg_len) ? 0 : 4;
}

static int run_child_fatal_exit(void)
{
    FatalExit(0x12345678);
    return 1;
}

/* ---- Test 1: Cross-process xpw ReadFileEx + ERROR_MORE_DATA returns TRUE and fires APC ---- */

static volatile int g_apc_fired = 0;
static volatile DWORD g_apc_err = 0;
static volatile DWORD g_apc_bytes = 0;
static LPOVERLAPPED g_apc_ov = NULL;

static void WINAPI xpw_read_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    g_apc_err = err;
    g_apc_bytes = bytes;
    g_apc_ov = ov;
    g_apc_fired++;
}

static void test_xpw_readfileex_more_data(const char *exe_path)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\titania_hunt6_xpw_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(
        pname,
        PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 5000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED cov;
    memset(&cov, 0, sizeof cov);
    cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL cok = ConnectNamedPipe(srv, &cov);
    DWORD cerr = GetLastError();
    CHECK(cok || cerr == ERROR_IO_PENDING || cerr == ERROR_PIPE_CONNECTED,
          "ConnectNamedPipe err=%lu", (unsigned long)cerr);

    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" child_xpw_writer \"%s\"", exe_path, pname);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "spawn child_xpw_writer failed err=%lu", (unsigned long)GetLastError());
    if (!spawned) { CloseHandle(cov.hEvent); CloseHandle(srv); return; }

    if (!cok && cerr == ERROR_IO_PENDING) {
        DWORD wr = WaitForSingleObject(cov.hEvent, 5000);
        CHECK(wr == WAIT_OBJECT_0, "ConnectNamedPipe wait=%lu", (unsigned long)wr);
    }
    CloseHandle(cov.hEvent);

    /* Give child a moment to publish the 16 KiB oversized xpw sidecar (> 4 KiB buffer) */
    Sleep(80);

    /* ReadFileEx with 128-byte buffer must return TRUE (even on immediate ERROR_MORE_DATA) and queue APC */
    BYTE rbuf[128];
    memset(rbuf, 0, sizeof rbuf);
    OVERLAPPED rov;
    memset(&rov, 0, sizeof rov);
    g_apc_fired = 0; g_apc_err = 0; g_apc_bytes = 0; g_apc_ov = NULL;
    BOOL rok = ReadFileEx(srv, rbuf, sizeof rbuf, &rov, xpw_read_apc);
    CHECK(rok, "ReadFileEx on xpw partial message returned FALSE err=%lu", (unsigned long)GetLastError());
    if (rok) {
        DWORD sw = SleepEx(5000, TRUE);
        CHECK(sw == WAIT_IO_COMPLETION, "SleepEx did not deliver APC: %lu", (unsigned long)sw);
        CHECK(g_apc_fired == 1, "APC count=%d", g_apc_fired);
        /* a warning is no error for the routine (10.0.26100, own-tests of this line: 0); Internal has it */
        CHECK(g_apc_err == 0 && (DWORD)rov.Internal == 0x80000005, "APC err=%lu expected 0, Internal=%#lx", (unsigned long)g_apc_err, (unsigned long)rov.Internal);
        CHECK(g_apc_bytes == sizeof rbuf, "APC bytes=%lu expected %lu", (unsigned long)g_apc_bytes, (unsigned long)sizeof rbuf);
        CHECK(g_apc_ov == &rov, "APC ov mismatch");
        int bad = 0;
        for (DWORD i = 0; i < sizeof rbuf; i++)
            if (rbuf[i] != (BYTE)((i * 7 + 3) & 0xFF)) bad++;
        CHECK(bad == 0, "first chunk payload mismatch (%d bytes)", bad);
    }

    /* Drain remaining 16384 - 128 bytes so child WriteFile completes cleanly */
    BYTE *rest = (BYTE *)malloc(16384);
    if (rest) {
        OVERLAPPED dov;
        memset(&dov, 0, sizeof dov);
        dov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD got = 0;
        BOOL dok = ReadFile(srv, rest, 16384, &got, &dov);
        if (!dok && GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(dov.hEvent, 5000) == WAIT_OBJECT_0)
                dok = GetOverlappedResult(srv, &dov, &got, FALSE);
        }
        CHECK(dok && got == 16384 - 128, "drain rest ok=%d got=%lu", (int)dok, (unsigned long)got);
        CloseHandle(dov.hEvent);
        free(rest);
    }

    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child_xpw_writer timeout");
    DWORD ccode = 99;
    GetExitCodeProcess(pi.hProcess, &ccode);
    CHECK(ccode == 0, "child_xpw_writer exit=%lu", (unsigned long)ccode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(srv);
}

/* ---- Test 2: Mailslot past-UTC timeout, async thread-exit cancel, TerminateThread sync wait ---- */

struct ms_async_arg {
    HANDLE slot;
    pNtReadFile_t pNtReadFile;
    HANDLE ready_ev;
};

static DWORD WINAPI ms_async_reader_thread(LPVOID p)
{
    struct ms_async_arg *a = (struct ms_async_arg *)p;
    BYTE stack_buf[64];
    IO_STATUS_BLOCK_ iosb;
    memset(&iosb, 0, sizeof iosb);
    NTSTATUS st = a->pNtReadFile(a->slot, NULL, NULL, NULL, &iosb, stack_buf, sizeof stack_buf, NULL, NULL);
    SetEvent(a->ready_ev);
    return (DWORD)st;
}

struct ms_sync_arg {
    HANDLE slot;
    HANDLE started_ev;
};

static DWORD WINAPI ms_sync_reader_thread(LPVOID p)
{
    struct ms_sync_arg *a = (struct ms_sync_arg *)p;
    BYTE stack_buf[64];
    DWORD got = 0;
    SetEvent(a->started_ev);
    ReadFile(a->slot, stack_buf, sizeof stack_buf, &got, NULL);
    return 0;
}

static void test_mailslot_thread_gone_and_past_timeout(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateMailslotFile_t pCreateMS = (pNtCreateMailslotFile_t)(void *)GetProcAddress(nt, "NtCreateMailslotFile");
    pNtReadFile_t pNtRead = (pNtReadFile_t)(void *)GetProcAddress(nt, "NtReadFile");
    CHECK(pCreateMS && pNtRead, "missing NtCreateMailslotFile/NtReadFile");
    if (!pCreateMS || !pNtRead) return;

    /* 2a: Positive UTC ReadTimeout in the past (year 1601) must time out immediately, not sleep 424 years */
    WCHAR wname[128];
    swprintf(wname, 128, L"\\Device\\Mailslot\\titania_hunt6_past_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_ us;
    OBJECT_ATTRIBUTES_ oa;
    IO_STATUS_BLOCK_ iosb;
    init_ustr(&us, wname);
    init_oa(&oa, &us);
    memset(&iosb, 0, sizeof iosb);
    HANDLE ms_past = NULL;
    LARGE_INTEGER past_to;
    past_to.QuadPart = 10000000LL; /* 1 second after 1601-01-01 UTC -> strictly in the past */
    NTSTATUS st = pCreateMS(&ms_past, GENERIC_READ | SYNCHRONIZE, &oa, &iosb,
                            0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, 0, 0, &past_to);
    CHECK(st == 0 && ms_past != NULL, "NtCreateMailslotFile(past) st=0x%lx", (unsigned long)st);
    if (st == 0 && ms_past) {
        BYTE b[32];
        DWORD got = 0;
        DWORD t0 = GetTickCount();
        BOOL ok = ReadFile(ms_past, b, sizeof b, &got, NULL);
        DWORD dt = GetTickCount() - t0;
        CHECK(!ok && GetLastError() == ERROR_SEM_TIMEOUT, "past-UTC ReadFile ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());
        CHECK(dt < 1000, "past-UTC ReadFile took %lu ms (should be immediate)", (unsigned long)dt);
        CloseHandle(ms_past);
    }

    /* 2b: Async NtReadFile on mailslot from thread that exits -> tt_mailslot_thread_gone cancels cleanly */
    swprintf(wname, 128, L"\\Device\\Mailslot\\titania_hunt6_async_%lu", (unsigned long)GetCurrentProcessId());
    init_ustr(&us, wname);
    init_oa(&oa, &us);
    memset(&iosb, 0, sizeof iosb);
    HANDLE ms_async = NULL;
    LARGE_INTEGER inf_to;
    inf_to.QuadPart = -1LL;
    st = pCreateMS(&ms_async, GENERIC_READ, &oa, &iosb, 0 /* async */, 0, 0, &inf_to);
    CHECK(st == 0 && ms_async != NULL, "NtCreateMailslotFile(async) st=0x%lx", (unsigned long)st);
    if (st == 0 && ms_async) {
        struct ms_async_arg arg = { ms_async, pNtRead, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, ms_async_reader_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread ms_async failed");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "ms_async thread exit wait");
            DWORD trc = 0;
            GetExitCodeThread(th, &trc);
            CHECK(trc == 0x00000103u /* STATUS_PENDING */, "ms_async thread rc=0x%lx", (unsigned long)trc);
            CloseHandle(th);
        }
        CloseHandle(arg.ready_ev);

        /* Write to mailslot now; if exited thread's read wasn't cancelled it would write to unmapped stack or steal msg */
        char cname[128];
        snprintf(cname, sizeof cname, "\\\\.\\mailslot\\titania_hunt6_async_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE cli = CreateFileA(cname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "open mailslot client err=%lu", (unsigned long)GetLastError());
        if (cli != INVALID_HANDLE_VALUE) {
            const char msg[] = "after-exit";
            DWORD wr = 0;
            CHECK(WriteFile(cli, msg, (DWORD)sizeof msg, &wr, NULL) && wr == sizeof msg,
                  "WriteFile mailslot after thread exit failed err=%lu", (unsigned long)GetLastError());
            /* Message must still be queued for a subsequent reader (not stolen by exited thread's pending read) */
            BYTE rbuf[64];
            IO_STATUS_BLOCK_ riosb;
            memset(&riosb, 0, sizeof riosb);
            NTSTATUS rst = pNtRead(ms_async, NULL, NULL, NULL, &riosb, rbuf, sizeof rbuf, NULL, NULL);
            CHECK(rst == 0 && riosb.Information == sizeof msg && memcmp(rbuf, msg, sizeof msg) == 0,
                  "post-exit mailslot read rst=0x%lx info=%lu", (unsigned long)rst, (unsigned long)riosb.Information);
            CloseHandle(cli);
        }
        CloseHandle(ms_async);
    }

    /* 2d: IOCP-bound mailslot async NtReadFile from exited thread must also be cancelled on thread exit */
    swprintf(wname, 128, L"\\Device\\Mailslot\\titania_hunt6_iocp_%lu", (unsigned long)GetCurrentProcessId());
    init_ustr(&us, wname);
    init_oa(&oa, &us);
    memset(&iosb, 0, sizeof iosb);
    HANDLE ms_iocp = NULL;
    st = pCreateMS(&ms_iocp, GENERIC_READ, &oa, &iosb, 0 /* async */, 0, 0, &inf_to);
    CHECK(st == 0 && ms_iocp != NULL, "NtCreateMailslotFile(iocp) st=0x%lx", (unsigned long)st);
    if (st == 0 && ms_iocp) {
        HANDLE iocp = CreateIoCompletionPort(ms_iocp, NULL, 0xCAFE, 0);
        CHECK(iocp != NULL, "CreateIoCompletionPort(ms_iocp) failed err=%lu", (unsigned long)GetLastError());
        if (iocp) {
            struct ms_async_arg arg = { ms_iocp, pNtRead, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, ms_async_reader_thread, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread ms_iocp failed");
            if (th) {
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "ms_iocp thread exit wait");
                DWORD trc = 0;
                GetExitCodeThread(th, &trc);
                CHECK(trc == 0x00000103u /* STATUS_PENDING */, "ms_iocp thread rc=0x%lx", (unsigned long)trc);
                CloseHandle(th);
            }
            CloseHandle(arg.ready_ev);

            char cname[128];
            snprintf(cname, sizeof cname, "\\\\.\\mailslot\\titania_hunt6_iocp_%lu", (unsigned long)GetCurrentProcessId());
            HANDLE cli = CreateFileA(cname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(cli != INVALID_HANDLE_VALUE, "open IOCP mailslot client err=%lu", (unsigned long)GetLastError());
            if (cli != INVALID_HANDLE_VALUE) {
                const char msg[] = "after-iocp-exit";
                DWORD wr = 0;
                CHECK(WriteFile(cli, msg, (DWORD)sizeof msg, &wr, NULL) && wr == sizeof msg,
                      "WriteFile IOCP mailslot after thread exit failed err=%lu", (unsigned long)GetLastError());
                BYTE rbuf[64];
                IO_STATUS_BLOCK_ riosb;
                memset(&riosb, 0, sizeof riosb);
                NTSTATUS rst = pNtRead(ms_iocp, NULL, NULL, NULL, &riosb, rbuf, sizeof rbuf, NULL, NULL);
                CHECK(rst == 0 && riosb.Information == sizeof msg && memcmp(rbuf, msg, sizeof msg) == 0,
                      "post-exit IOCP mailslot read rst=0x%lx info=%lu", (unsigned long)rst, (unsigned long)riosb.Information);
                CloseHandle(cli);
            }
            CloseHandle(iocp);
        }
        CloseHandle(ms_iocp);
    }

    /* 2c: TerminateThread during blocking synchronous mailslot ReadFile -> zero dangling sync_waits crash */
    char sname[128];
    snprintf(sname, sizeof sname, "\\\\.\\mailslot\\titania_hunt6_term_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ms_term = CreateMailslotA(sname, 0, MAILSLOT_WAIT_FOREVER, NULL);
    CHECK(ms_term != INVALID_HANDLE_VALUE, "CreateMailslotA err=%lu", (unsigned long)GetLastError());
    if (ms_term != INVALID_HANDLE_VALUE) {
        struct ms_sync_arg sarg = { ms_term, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, ms_sync_reader_thread, &sarg, 0, NULL);
        CHECK(th != NULL, "CreateThread ms_sync failed");
        if (th) {
            WaitForSingleObject(sarg.started_ev, 5000);
            Sleep(60); /* ensure thread is parked inside c->sync_waits */
            CHECK(TerminateThread(th, 0), "TerminateThread ms_sync err=%lu", (unsigned long)GetLastError());
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated ms_sync wait");
            CloseHandle(th);
        }
        CloseHandle(sarg.started_ev);

        /* Trigger CancelIoEx + WriteFile + CloseHandle which walk c->sync_waits */
        CancelIoEx(ms_term, NULL);
        HANDLE cli = CreateFileA(sname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (cli != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            CHECK(WriteFile(cli, "alive", 5, &wr, NULL) && wr == 5, "WriteFile post-TerminateThread failed");
            BYTE rbuf[16];
            DWORD got = 0;
            CHECK(ReadFile(ms_term, rbuf, sizeof rbuf, &got, NULL) && got == 5 && memcmp(rbuf, "alive", 5) == 0,
                  "ReadFile post-TerminateThread failed");
            CloseHandle(cli);
        }
        CloseHandle(ms_term);
    }
}

/* ---- Test 3: File lock TerminateThread dangling sync_waits + overlapped LockFileEx status ---- */

struct fl_sync_arg {
    HANDLE h;
    HANDLE started_ev;
};

static DWORD WINAPI fl_sync_waiter_thread(LPVOID p)
{
    struct fl_sync_arg *a = (struct fl_sync_arg *)p;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    SetEvent(a->started_ev);
    LockFileEx(a->h, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &ov);
    return 0;
}

static void test_flocks_thread_gone_and_ov_error(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof tmpdir, tmpdir);
    snprintf(path, sizeof path, "%shunt6_fl_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());

    HANDLE h1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "CreateFileA flocks tmp failed");
    if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov1;
        memset(&ov1, 0, sizeof ov1);
        CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &ov1), "LockFileEx(h1) failed");

        /* Park worker thread in synchronous flocks_sync_waits, then TerminateThread it */
        struct fl_sync_arg farg = { h2, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, fl_sync_waiter_thread, &farg, 0, NULL);
        CHECK(th != NULL, "CreateThread fl_sync failed");
        if (th) {
            WaitForSingleObject(farg.started_ev, 5000);
            Sleep(60);
            CHECK(TerminateThread(th, 0), "TerminateThread fl_sync err=%lu", (unsigned long)GetLastError());
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated fl_sync wait");
            CloseHandle(th);
        }
        CloseHandle(farg.started_ev);

        /* Walk flocks_sync_waits via CancelIoEx + CloseHandle(h2): must not crash on dangling stack ptr */
        CancelIoEx(h2, NULL);
        CloseHandle(h2);

        /* Overlapped handle LockFileEx pend + cancel: ov.Internal must leave STATUS_PENDING */
        HANDLE hov = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hov != INVALID_HANDLE_VALUE, "CreateFileA(overlapped) failed");
        if (hov != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov_p;
            memset(&ov_p, 0, sizeof ov_p);
            ov_p.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            BOOL ok = LockFileEx(hov, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &ov_p);
            CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "overlapped LockFileEx ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());
            CHECK(CancelIoEx(hov, &ov_p), "CancelIoEx(hov) failed err=%lu", (unsigned long)GetLastError());
            CHECK(WaitForSingleObject(ov_p.hEvent, 5000) == WAIT_OBJECT_0, "cancelled LockFileEx event wait");
            CHECK((DWORD)ov_p.Internal == 0xC0000120u /* STATUS_CANCELLED */,
                  "cancelled LockFileEx ov.Internal=0x%lx", (unsigned long)ov_p.Internal);
            CloseHandle(ov_p.hEvent);
            CloseHandle(hov);
        }

        CHECK(UnlockFileEx(h1, 0, 16, 0, &ov1), "UnlockFileEx(h1) failed");
        CloseHandle(h1);
    } else {
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    }
    DeleteFileA(path);
}

/* ---- Test 4: NtCreateNamedPipeFile with INT64_MIN DefaultTimeout ---- */

static void test_nt_create_named_pipe_int64_min(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateNamedPipeFile_t pCNP = (pNtCreateNamedPipeFile_t)(void *)GetProcAddress(nt, "NtCreateNamedPipeFile");
    CHECK(pCNP != NULL, "missing NtCreateNamedPipeFile");
    if (!pCNP) return;

    WCHAR wname[128];
    swprintf(wname, 128, L"\\Device\\NamedPipe\\titania_hunt6_i64min_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_ us;
    OBJECT_ATTRIBUTES_ oa;
    IO_STATUS_BLOCK_ iosb;
    init_ustr(&us, wname);
    init_oa(&oa, &us);
    memset(&iosb, 0, sizeof iosb);
    HANDLE h = NULL;
    LARGE_INTEGER to;
    to.QuadPart = (LONGLONG)0x8000000000000000ULL; /* INT64_MIN */
    NTSTATUS st = pCNP(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, 2 /* FILE_CREATE */, 0,
                       1 /* message */, 1 /* message */, 0 /* blocking */,
                       1, 4096, 4096, &to);
    CHECK(st == 0 && h != NULL, "NtCreateNamedPipeFile(INT64_MIN) st=0x%lx", (unsigned long)st);
    if (h) CloseHandle(h);
}

/* ---- Test 5: HID bad guest pointer / handle boundaries ---- */

static void test_hid_boundary(void)
{
    HMODULE hid = LoadLibraryA("hid.dll");
    CHECK(hid != NULL, "LoadLibrary(hid.dll) failed");
    if (!hid) return;

    typedef void (WINAPI *pGetHidGuid_t)(GUID *);
    typedef ULONG (WINAPI *pHello_t)(char *, ULONG);
    typedef BOOLEAN (WINAPI *pGetFeature_t)(HANDLE, PVOID, ULONG);
    pGetHidGuid_t pGuid = (pGetHidGuid_t)(void *)GetProcAddress(hid, "HidD_GetHidGuid");
    pHello_t pHello = (pHello_t)(void *)GetProcAddress(hid, "HidD_Hello");
    pGetFeature_t pGetFeat = (pGetFeature_t)(void *)GetProcAddress(hid, "HidD_GetFeature");
    CHECK(pGuid && pHello && pGetFeat, "missing HidD_* exports");
    if (!pGuid || !pHello || !pGetFeat) { FreeLibrary(hid); return; }

    GUID g;
    memset(&g, 0, sizeof g);
    pGuid(&g);
    CHECK(g.Data1 == 0x4D1E55B2u, "HidD_GetHidGuid Data1=0x%lx", (unsigned long)g.Data1);
    /* Bad guest pointer must not SIGSEGV host */
    pGuid((GUID *)(ULONG_PTR)0x1000);

    char hb[16];
    memset(hb, 'X', sizeof hb);
    ULONG hn = pHello(hb, 4);
    CHECK(hn == 7 && strcmp(hb, "Hel") == 0, "HidD_Hello valid hn=%lu s='%s'", (unsigned long)hn, hb);
    /* Bad guest pointer must not SIGSEGV host */
    CHECK(pHello((char *)(ULONG_PTR)0x1000, 16) == 7, "HidD_Hello bad ptr failed");

    /* Invalid handle & non-HID handle with bad buffer pointer must fail cleanly */
    SetLastError(0);
    CHECK(!pGetFeat(INVALID_HANDLE_VALUE, (void *)(ULONG_PTR)0x1000, 16) &&
          GetLastError() == ERROR_INVALID_HANDLE,
          "HidD_GetFeature(INVALID_HANDLE) err=%lu", (unsigned long)GetLastError());

    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (ev) {
        SetLastError(0);
        CHECK(!pGetFeat(ev, (void *)(ULONG_PTR)0x1000, 16), "HidD_GetFeature(event) unexpectedly succeeded");
        CloseHandle(ev);
    }
    FreeLibrary(hid);
}

/* ---- Test 6: shobj BoundaryDescriptor + named CreateEventW/CreateFileMappingW bad & valid SA ---- */

static jmp_buf g_av_jmp;
static volatile int g_av_armed = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK hunt6_veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_av_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        g_av_armed = 0;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_shobj_bd_and_bad_sa(void)
{
    typedef HANDLE (WINAPI *pCreateBD_t)(LPCWSTR, ULONG);
    typedef BOOL (WINAPI *pAddSID_t)(HANDLE *, PSID);
    typedef VOID (WINAPI *pDeleteBD_t)(HANDLE);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pCreateBD_t pCreateBD = (pCreateBD_t)(void *)GetProcAddress(k32, "CreateBoundaryDescriptorW");
    pAddSID_t pAddSID = (pAddSID_t)(void *)GetProcAddress(k32, "AddSIDToBoundaryDescriptor");
    pDeleteBD_t pDeleteBD = (pDeleteBD_t)(void *)GetProcAddress(k32, "DeleteBoundaryDescriptor");
    CHECK(pCreateBD && pAddSID && pDeleteBD, "missing BoundaryDescriptor APIs");
    if (pCreateBD && pAddSID && pDeleteBD) {
        HANDLE bd = pCreateBD(L"TitaniaHunt6BD", 0);
        CHECK(bd != NULL, "CreateBoundaryDescriptorW failed");
        if (bd) {
            /* World SID S-1-1-0: rev=1, sub_cnt=1, auth=1, sub0=0 */
            BYTE world_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
            CHECK(pAddSID(&bd, world_sid), "AddSIDToBoundaryDescriptor valid failed err=%lu", (unsigned long)GetLastError());

            /* Read-only pointer-to-bd must fail cleanly without host fault */
            HANDLE *ro_slot = (HANDLE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ro_slot) {
                *ro_slot = bd;
                DWORD oldp = 0;
                VirtualProtect(ro_slot, 4096, PAGE_READONLY, &oldp);
                CHECK(!pAddSID(ro_slot, world_sid), "AddSIDToBoundaryDescriptor(RO slot) unexpectedly succeeded");
                VirtualFree(ro_slot, 0, MEM_RELEASE);
            }
            pDeleteBD(bd);
        }
    }

    /* Named CreateEventW & CreateFileMappingW with valid SA+SD (exercises tt_sa_build_sd_for_type before NoSuspend) */
    WCHAR ev_ok_name[96], fm_ok_name[96];
    swprintf(ev_ok_name, 96, L"Local\\TitaniaHunt6OkSAEv_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(fm_ok_name, 96, L"Local\\TitaniaHunt6OkSAFm_%lu", (unsigned long)GetCurrentProcessId());
    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor failed");
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE), "SetSecurityDescriptorDacl failed");
    SECURITY_ATTRIBUTES ok_sa = { sizeof ok_sa, &sd, FALSE };
    HANDLE hev_ok = CreateEventW(&ok_sa, FALSE, FALSE, ev_ok_name);
    CHECK(hev_ok != NULL, "CreateEventW(valid SD) failed err=%lu", (unsigned long)GetLastError());
    if (hev_ok) CloseHandle(hev_ok);
    HANDLE hfm_ok = CreateFileMappingW(INVALID_HANDLE_VALUE, &ok_sa, PAGE_READWRITE, 0, 4096, fm_ok_name);
    CHECK(hfm_ok != NULL, "CreateFileMappingW(valid SD) failed err=%lu", (unsigned long)GetLastError());
    if (hfm_ok) CloseHandle(hfm_ok);

    /* Named CreateEventW & CreateFileMappingW with bad lpSecurityDescriptor / bad SA must dispatch guest AV or fail (never tt_host_fault_fatal) */
    WCHAR ev_name[96], fm_name[96];
    swprintf(ev_name, 96, L"Local\\TitaniaHunt6BadSAEv_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(fm_name, 96, L"Local\\TitaniaHunt6BadSAFm_%lu", (unsigned long)GetCurrentProcessId());

    SECURITY_ATTRIBUTES bad_sd_sa;
    bad_sd_sa.nLength = sizeof bad_sd_sa;
    bad_sd_sa.lpSecurityDescriptor = (LPVOID)(ULONG_PTR)0x1000;
    bad_sd_sa.bInheritHandle = FALSE;

    PVOID veh = AddVectoredExceptionHandler(1, hunt6_veh_handler);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");
    if (veh) {
        for (int c = 0; c < 4; c++) {
            HANDLE h = NULL;
            g_av_code = 0;
            if (setjmp(g_av_jmp) == 0) {
                g_av_armed = 1;
                if (c == 0) h = CreateEventW(&bad_sd_sa, FALSE, FALSE, ev_name);
                else if (c == 1) h = CreateFileMappingW(INVALID_HANDLE_VALUE, &bad_sd_sa, PAGE_READWRITE, 0, 4096, fm_name);
                else if (c == 2) h = CreateEventW((LPSECURITY_ATTRIBUTES)(ULONG_PTR)0x1000, FALSE, FALSE, ev_name);
                else h = CreateFileMappingW(INVALID_HANDLE_VALUE, (LPSECURITY_ATTRIBUTES)(ULONG_PTR)0x1000, PAGE_READWRITE, 0, 4096, fm_name);
                g_av_armed = 0;
            }
            CHECK(h == NULL, "bad SA case %d unexpectedly returned handle %p", c, h);
            if (h) CloseHandle(h);
        }
        RemoveVectoredExceptionHandler(veh);
    }
}

/* ---- Test 7: MprInfoBlockFind / MprInfoBlockAdd boundary checks ---- */

typedef struct {
    DWORD InfoType;
    DWORD InfoSize;
    DWORD Count;
    DWORD Offset;
} RTR_TOC_ENTRY_T;

typedef struct {
    DWORD Version;
    DWORD Size;
    DWORD TocEntriesCount;
    RTR_TOC_ENTRY_T TocEntry[1];
} RTR_INFO_BLOCK_HEADER_T;

static void test_mpr_info_boundary(void)
{
    HMODULE mpr = LoadLibraryA("mprapi.dll");
    CHECK(mpr != NULL, "LoadLibrary(mprapi.dll) failed");
    if (!mpr) return;

    typedef DWORD (WINAPI *pMprCreate_t)(DWORD, void **);
    typedef DWORD (WINAPI *pMprDelete_t)(void *);
    typedef DWORD (WINAPI *pMprAdd_t)(void *, DWORD, DWORD, DWORD, BYTE *, void **);
    typedef DWORD (WINAPI *pMprFind_t)(void *, DWORD, DWORD *, DWORD *, BYTE **);
    typedef DWORD (WINAPI *pMprRemove_t)(void *, DWORD, void **);

    pMprCreate_t pCreate = (pMprCreate_t)(void *)GetProcAddress(mpr, "MprInfoCreate");
    pMprDelete_t pDelete = (pMprDelete_t)(void *)GetProcAddress(mpr, "MprInfoDelete");
    pMprAdd_t    pAdd    = (pMprAdd_t)(void *)GetProcAddress(mpr, "MprInfoBlockAdd");
    pMprFind_t   pFind   = (pMprFind_t)(void *)GetProcAddress(mpr, "MprInfoBlockFind");
    pMprRemove_t pRemove = (pMprRemove_t)(void *)GetProcAddress(mpr, "MprInfoBlockRemove");
    CHECK(pCreate && pDelete && pAdd && pFind && pRemove, "missing MprInfo* exports");
    if (!pCreate || !pDelete || !pAdd || !pFind || !pRemove) { FreeLibrary(mpr); return; }

    /* Valid round-trip */
    void *hdr = NULL, *hdr2 = NULL, *hdr3 = NULL;
    CHECK(pCreate(1, &hdr) == ERROR_SUCCESS && hdr != NULL, "MprInfoCreate failed");
    if (hdr) {
        BYTE payload[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
        CHECK(pAdd(hdr, 0x42, 4, 2, payload, &hdr2) == ERROR_SUCCESS && hdr2 != NULL, "MprInfoBlockAdd failed");
        if (hdr2) {
            DWORD isz = 0, icnt = 0;
            BYTE *idata = NULL;
            CHECK(pFind(hdr2, 0x42, &isz, &icnt, &idata) == ERROR_SUCCESS &&
                  isz == 4 && icnt == 2 && idata != NULL && memcmp(idata, payload, 8) == 0,
                  "MprInfoBlockFind mismatch sz=%lu cnt=%lu", (unsigned long)isz, (unsigned long)icnt);
            CHECK(pRemove(hdr2, 0x42, &hdr3) == ERROR_SUCCESS && hdr3 != NULL, "MprInfoBlockRemove failed");
            if (hdr3) {
                CHECK(pFind(hdr3, 0x42, &isz, &icnt, &idata) == ERROR_NOT_FOUND, "removed block still found");
                pDelete(hdr3);
            }
            pDelete(hdr2);
        }
        pDelete(hdr);
    }

    /* Malformed / tight buffers at end of page (next page unmapped) */
    BYTE *region = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    if (region) {
        VirtualAlloc(region, 4096, MEM_COMMIT, PAGE_READWRITE);
        /* Case A: Size < 12 */
        RTR_INFO_BLOCK_HEADER_T *bad1 = (RTR_INFO_BLOCK_HEADER_T *)(region + 4096 - sizeof(RTR_INFO_BLOCK_HEADER_T));
        bad1->Version = 1; bad1->Size = 8; bad1->TocEntriesCount = 0;
        CHECK(pFind(bad1, 1, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "MprInfoBlockFind(Size<12)");

        /* Case B: TocEntriesCount exceeds Size */
        bad1->Size = sizeof(RTR_INFO_BLOCK_HEADER_T);
        bad1->TocEntriesCount = 10;
        CHECK(pFind(bad1, 1, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "MprInfoBlockFind(TocCnt>Size)");

        /* Case C: Size claims more than mapped page (reaches unmapped guard page) */
        bad1->Size = 128;
        bad1->TocEntriesCount = 1;
        CHECK(pFind(bad1, 1, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "MprInfoBlockFind(unmapped tail)");

        /* Case D: Valid header size but TOC entry Offset+Size overflows Size on rebuild */
        bad1->Size = sizeof(RTR_INFO_BLOCK_HEADER_T);
        bad1->TocEntriesCount = 1;
        bad1->TocEntry[0].InfoType = 0x10;
        bad1->TocEntry[0].InfoSize = 64;
        bad1->TocEntry[0].Count = 1;
        bad1->TocEntry[0].Offset = sizeof(RTR_INFO_BLOCK_HEADER_T);
        void *out_bad = NULL;
        BYTE extra[4] = { 1, 2, 3, 4 };
        CHECK(pAdd(bad1, 0x20, 4, 1, extra, &out_bad) == ERROR_INVALID_PARAMETER && out_bad == NULL,
              "MprInfoBlockAdd(OOB TOC entry)");
        VirtualFree(region, 0, MEM_RELEASE);
    }

    FreeLibrary(mpr);
}

/* ---- Test 8: IcmpSendEcho2 loopback + concurrent VirtualFree safety ---- */

typedef struct {
    DWORD Address;
    ULONG Status;
    ULONG RoundTripTime;
    USHORT DataSize;
    USHORT Reserved;
    PVOID Data;
    struct { UCHAR Ttl; UCHAR Tos; UCHAR Flags; UCHAR OptionsSize; PUCHAR OptionsData; } Options;
} ICMP_ECHO_REPLY_T;

static void test_icmp_send_echo2_loopback(void)
{
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    CHECK(iph != NULL, "LoadLibrary(iphlpapi.dll) failed");
    if (!iph) return;

    typedef HANDLE (WINAPI *pIcmpCreateFile_t)(void);
    typedef BOOL   (WINAPI *pIcmpCloseHandle_t)(HANDLE);
    typedef DWORD  (WINAPI *pIcmpSendEcho2_t)(HANDLE, HANDLE, PVOID, PVOID, DWORD, PVOID, WORD, PVOID, PVOID, DWORD, DWORD);
    typedef DWORD  (WINAPI *pIcmpParseReplies_t)(PVOID, DWORD);

    pIcmpCreateFile_t   pCreate = (pIcmpCreateFile_t)(void *)GetProcAddress(iph, "IcmpCreateFile");
    pIcmpCloseHandle_t  pClose  = (pIcmpCloseHandle_t)(void *)GetProcAddress(iph, "IcmpCloseHandle");
    pIcmpSendEcho2_t    pSend2  = (pIcmpSendEcho2_t)(void *)GetProcAddress(iph, "IcmpSendEcho2");
    pIcmpParseReplies_t pParse  = (pIcmpParseReplies_t)(void *)GetProcAddress(iph, "IcmpParseReplies");
    CHECK(pCreate && pClose && pSend2 && pParse, "missing Icmp* exports");
    if (!pCreate || !pClose || !pSend2 || !pParse) { FreeLibrary(iph); return; }

    HANDLE ih = pCreate();
    CHECK(ih != INVALID_HANDLE_VALUE, "IcmpCreateFile failed err=%lu", (unsigned long)GetLastError());
    if (ih != INVALID_HANDLE_VALUE) {
        /* 8a: Async loopback echo (127.0.0.1 in network byte order = 0x0100007F) */
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        char req[] = "hunt6-ping";
        DWORD rsz = (DWORD)(sizeof(ICMP_ECHO_REPLY_T) + sizeof(req) + 64);
        BYTE *rbuf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ev && rbuf, "alloc icmp echo resources failed");
        if (ev && rbuf) {
            memset(rbuf, 0xCC, rsz);
            DWORD rc = pSend2(ih, ev, NULL, NULL, 0x0100007Fu, req, (WORD)sizeof(req), NULL, rbuf, rsz, 1000);
            CHECK(rc == 0 && GetLastError() == ERROR_IO_PENDING,
                  "IcmpSendEcho2(async) rc=%lu err=%lu", (unsigned long)rc, (unsigned long)GetLastError());
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "IcmpSendEcho2 event wait");
            ICMP_ECHO_REPLY_T *rep = (ICMP_ECHO_REPLY_T *)rbuf;
            /* Even in sandboxed namespaces without raw/dgram ICMP perms, reply header must be safely formatted */
            CHECK(rep->Data == (PVOID)(rbuf + sizeof(ICMP_ECHO_REPLY_T)),
                  "ICMP_ECHO_REPLY.Data=%p expected %p", rep->Data, (void *)(rbuf + sizeof(ICMP_ECHO_REPLY_T)));
            DWORD parsed = pParse(rbuf, rsz);
            if (rep->Status == 0) {
                CHECK(parsed == 1 && rep->DataSize == sizeof(req) && memcmp(rep->Data, req, sizeof(req)) == 0,
                      "loopback echo reply mismatch parsed=%lu dsz=%u", (unsigned long)parsed, (unsigned)rep->DataSize);
            }

            /* 8b: Unmap reply buffer concurrently while TEB-less echo_thread is running -> must NOT host-SIGSEGV */
            ResetEvent(ev);
            BYTE *vanish = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (vanish) {
                /* 192.0.2.1 (TEST-NET-1, non-routable) with 60 ms timeout so echo_thread writes after VirtualFree */
                DWORD rc2 = pSend2(ih, ev, NULL, NULL, 0x010200C0u, req, (WORD)sizeof(req), NULL, vanish, rsz, 60);
                VirtualFree(vanish, 0, MEM_RELEASE);
                if (rc2 == 0 && GetLastError() == ERROR_IO_PENDING)
                    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "IcmpSendEcho2(unmapped reply) event wait");
            }
            VirtualFree(rbuf, 0, MEM_RELEASE);
        }
        if (ev) CloseHandle(ev);
        pClose(ih);
    }
    FreeLibrary(iph);
}

/* ---- Test 9: FatalExit full 32-bit exit code ---- */

static void test_fatal_exit_code(const char *exe_path)
{
    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" child_fatal_exit", exe_path);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn child_fatal_exit failed err=%lu", (unsigned long)GetLastError());
    if (!ok) return;
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child_fatal_exit wait");
    DWORD code = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &code), "GetExitCodeProcess failed");
    CHECK(code == 0x12345678u, "FatalExit code=0x%08lx expected 0x12345678", (unsigned long)code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "child_xpw_writer") == 0)
        return run_child_xpw_writer(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "child_fatal_exit") == 0)
        return run_child_fatal_exit();

    char exe_path[MAX_PATH];
    GetModuleFileNameA(NULL, exe_path, sizeof exe_path);

    test_xpw_readfileex_more_data(exe_path);
    test_mailslot_thread_gone_and_past_timeout();
    test_flocks_thread_gone_and_ov_error();
    test_nt_create_named_pipe_int64_min();
    test_hid_boundary();
    test_shobj_bd_and_bad_sa();
    test_mpr_info_boundary();
    test_icmp_send_echo2_loopback();
    test_fatal_exit_code(exe_path);

    if (g_fails == 0) {
        printf("TEST_HUNT6_P0_IO_BOUNDARY_1438 OK\n");
        return 0;
    }
    printf("TEST_HUNT6_P0_IO_BOUNDARY_1438 FAILED (%d failures)\n", g_fails);
    return 1;
}
