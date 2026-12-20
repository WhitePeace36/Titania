/*
 * Wave 1321 regression test: Unified Object Manager, Named Pipes & Sync Win11 10.0.26100 parity
 * (kernel32:sync, ntdll:om, ntdll:pipe, kernel32:pipe).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                   ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_BUFFER_OVERFLOW
#define STATUS_BUFFER_OVERFLOW           ((NTSTATUS)0x80000005L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE            ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER         ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED             ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_TYPE_MISMATCH
#define STATUS_OBJECT_TYPE_MISMATCH      ((NTSTATUS)0xC0000024L)
#endif
#ifndef STATUS_OBJECT_NAME_INVALID
#define STATUS_OBJECT_NAME_INVALID       ((NTSTATUS)0xC0000033L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND     ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_PATH_INVALID
#define STATUS_OBJECT_PATH_INVALID       ((NTSTATUS)0xC0000039L)
#endif
#ifndef STATUS_INSTANCE_NOT_AVAILABLE
#define STATUS_INSTANCE_NOT_AVAILABLE    ((NTSTATUS)0xC00000ABL)
#endif
#ifndef STATUS_ILLEGAL_FUNCTION
#define STATUS_ILLEGAL_FUNCTION          ((NTSTATUS)0xC00000AFL)
#endif
#ifndef STATUS_PIPE_DISCONNECTED
#define STATUS_PIPE_DISCONNECTED         ((NTSTATUS)0xC00000B0L)
#endif
#ifndef STATUS_CANCELLED
#define STATUS_CANCELLED                 ((NTSTATUS)0xC0000120L)
#endif
#ifndef STATUS_THREAD_IS_TERMINATING
#define STATUS_THREAD_IS_TERMINATING     ((NTSTATUS)0xC000004BL)
#endif
#ifndef STATUS_PENDING
#define STATUS_PENDING                   ((NTSTATUS)0x00000103L)
#endif

typedef struct {
    ULONG ReadMode;
    ULONG CompletionMode;
} MY_FILE_PIPE_INFO;

typedef struct {
    ULONG NamedPipeType;
    ULONG NamedPipeConfiguration;
    ULONG MaximumInstances;
    ULONG CurrentInstances;
    ULONG InboundQuota;
    ULONG ReadDataAvailable;
    ULONG OutboundQuota;
    ULONG WriteQuotaAvailable;
    ULONG NamedPipeState;
    ULONG NamedPipeEnd;
} MY_FILE_PIPE_LOCAL_INFO;

typedef struct {
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG NumberOfLinks;
    BOOLEAN DeletePending;
    BOOLEAN Directory;
} MY_FILE_STD_INFO;

typedef struct {
    ULONG Flags;
} MY_FILE_IOCP_NOTIF_INFO;

typedef struct {
    LARGE_INTEGER Timeout;
    ULONG NameLength;
    BOOLEAN TimeoutSpecified;
    WCHAR Name[1];
} MY_PIPE_WAIT_BUF;

typedef NTSTATUS (NTAPI *pNtWaitForSingleObject_t)(HANDLE, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *pNtWaitForMultipleObjects_t)(ULONG, const HANDLE *, ULONG, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *pNtQueueApcThreadEx_t)(HANDLE, HANDLE, PVOID, PVOID, PVOID, PVOID);
typedef NTSTATUS (NTAPI *pNtAllocateReserveObject_t)(PHANDLE, POBJECT_ATTRIBUTES, ULONG);
typedef NTSTATUS (NTAPI *pNtCreateDebugObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG);
typedef NTSTATUS (NTAPI *pNtCreateNamedPipeFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *pNtCreateFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *pNtQueryInformationFile_t)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
typedef NTSTATUS (NTAPI *pNtSetInformationFile_t)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
typedef NTSTATUS (NTAPI *pNtReadFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *pNtWriteFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *pNtFsControlFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *pNtFlushBuffersFile_t)(HANDLE, PIO_STATUS_BLOCK);
typedef NTSTATUS (NTAPI *pNtCancelIoFileEx_t)(HANDLE, PIO_STATUS_BLOCK, PIO_STATUS_BLOCK);
typedef NTSTATUS (NTAPI *pNtQueryObject_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtQuerySecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtSetSecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef NTSTATUS (NTAPI *pNtCreateDirectoryObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (NTAPI *pNtCreateEvent_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, BOOLEAN);
typedef NTSTATUS (NTAPI *pNtMakeTemporaryObject_t)(HANDLE);
typedef NTSTATUS (NTAPI *pNtCreateKey_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, PUNICODE_STRING, ULONG, PULONG);

static pNtWaitForSingleObject_t pNtWaitForSingleObject;
static pNtWaitForMultipleObjects_t pNtWaitForMultipleObjects;
static pNtQueueApcThreadEx_t pNtQueueApcThreadEx;
static pNtAllocateReserveObject_t pNtAllocateReserveObject;
static pNtCreateDebugObject_t pNtCreateDebugObject;
static pNtCreateNamedPipeFile_t pNtCreateNamedPipeFile;
static pNtCreateFile_t pNtCreateFile;
static pNtQueryInformationFile_t pNtQueryInformationFile;
static pNtSetInformationFile_t pNtSetInformationFile;
static pNtReadFile_t pNtReadFile;
static pNtWriteFile_t pNtWriteFile;
static pNtFsControlFile_t pNtFsControlFile;
static pNtFlushBuffersFile_t pNtFlushBuffersFile;
static pNtCancelIoFileEx_t pNtCancelIoFileEx;
static pNtQueryObject_t pNtQueryObject;
static pNtQuerySecurityObject_t pNtQuerySecurityObject;
static pNtSetSecurityObject_t pNtSetSecurityObject;
static pNtCreateDirectoryObject_t pNtCreateDirectoryObject;
static pNtCreateEvent_t pNtCreateEvent;
static pNtMakeTemporaryObject_t pNtMakeTemporaryObject;
static pNtCreateKey_t pNtCreateKey;

static void init_us(UNICODE_STRING *us, const WCHAR *s)
{
    size_t len = wcslen(s) * sizeof(WCHAR);
    us->Length = (USHORT)len;
    us->MaximumLength = (USHORT)(len + sizeof(WCHAR));
    us->Buffer = (PWSTR)s;
}

static BOOL is_sig(HANDLE h) { return WaitForSingleObject(h, 0) == WAIT_OBJECT_0; }

/* 1. kernel32:sync regressions */
static BOOL CALLBACK init_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once; (void)param;
    CHECK(ctx && *ctx == (PVOID)(uintptr_t)0x1234, "InitOnce initial *ctx=%p", ctx ? *ctx : NULL);
    *ctx = (PVOID)(uintptr_t)0x5678;
    return TRUE;
}

static volatile LONG g_timer_fires = 0;
static HANDLE g_timer_ev = NULL;
static VOID CALLBACK timer_cb(PVOID param, BOOLEAN fired)
{
    (void)param; (void)fired;
    InterlockedIncrement(&g_timer_fires);
    SetEvent(g_timer_ev);
}

static DWORD WINAPI noop_thread(LPVOID p) { (void)p; return 0; }

static void test_sync(void)
{
    LARGE_INTEGER z = {{ 0 }};
    HANDLE toks[3] = { (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6 };
    for (int i = 0; i < 3; i++) {
        NTSTATUS st = pNtWaitForSingleObject(toks[i], FALSE, &z);
        CHECK(st == STATUS_INVALID_HANDLE, "wait token %d st=%#lx", i, (unsigned long)st);
        st = pNtWaitForMultipleObjects(1, &toks[i], 1, FALSE, &z);
        CHECK(st == STATUS_INVALID_HANDLE, "waitmulti token %d st=%#lx", i, (unsigned long)st);
    }

    INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    PVOID ctx = (PVOID)(uintptr_t)0x1234;
    CHECK(InitOnceExecuteOnce(&once, init_once_cb, NULL, &ctx), "InitOnceExecuteOnce failed");
    CHECK(ctx == (PVOID)(uintptr_t)0x5678, "InitOnce final ctx=%p", ctx);

    g_timer_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE tq = CreateTimerQueue();
    HANDLE tm = NULL;
    CHECK(CreateTimerQueueTimer(&tm, tq, timer_cb, NULL, 10, 0, WT_EXECUTEONLYONCE), "CreateTimerQueueTimer");
    CHECK(WaitForSingleObject(g_timer_ev, 2000) == WAIT_OBJECT_0, "timer did not fire");
    Sleep(20);
    LONG before = g_timer_fires;
    CHECK(ChangeTimerQueueTimer(tq, tm, 10, 0), "ChangeTimerQueueTimer after one-shot");
    Sleep(50);
    CHECK(g_timer_fires == before, "one-shot timer re-armed (%ld -> %ld)", before, g_timer_fires);
    DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE);
    CloseHandle(g_timer_ev);

    HANDLE th = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
    WaitForSingleObject(th, 2000);
    NTSTATUS st = pNtQueueApcThreadEx(GetCurrentThread(), NULL, NULL, NULL, NULL, NULL);
    CHECK(st == STATUS_SUCCESS, "NtQueueApcThreadEx(NULL fn, live) st=%#lx", (unsigned long)st);
    st = pNtQueueApcThreadEx(th, NULL, NULL, NULL, NULL, NULL);
    CHECK(st == (NTSTATUS)0xC0000001L /* STATUS_UNSUCCESSFUL */, "NtQueueApcThreadEx(NULL fn, dead) st=%#lx", (unsigned long)st);
    CloseHandle(th);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"Local\\w1321_sync_acc_ev");
    CHECK(ev != NULL, "CreateEventW");
    SetLastError(0);
    HANDLE ev2 = OpenEventW(0x00200000u, FALSE, L"Local\\w1321_sync_acc_ev");
    CHECK(!ev2 && GetLastError() == ERROR_ACCESS_DENIED, "OpenEvent reserved bit h=%p err=%lu", ev2, GetLastError());
    CloseHandle(ev);
}

/* 2. ntdll:om regressions */
static void test_om(void)
{
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    HANDLE h = NULL;
    init_us(&us, L"\\BaseNamedObjects\\w1321_bad_resv");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = pNtAllocateReserveObject(&h, &oa, 0);
    CHECK(st == STATUS_OBJECT_NAME_INVALID, "named reserve st=%#lx", (unsigned long)st);

    InitializeObjectAttributes(&oa, NULL, 0, NULL, NULL);
    st = pNtAllocateReserveObject(&h, &oa, 0);
    CHECK(st == STATUS_SUCCESS && h, "anon UserApcReserve st=%#lx", (unsigned long)st);
    BYTE tbuf[256] = {};
    st = pNtQueryObject(h, ObjectTypeInformation, tbuf, sizeof tbuf, NULL);
    UNICODE_STRING *tn = (UNICODE_STRING *)tbuf;
    CHECK(st == STATUS_SUCCESS && tn->Buffer && wcscmp(tn->Buffer, L"UserApcReserve") == 0, "reserve type name");
    CloseHandle(h);

    init_us(&us, L"\\BaseNamedObjects\\w1321_dbg_obj");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = pNtCreateDebugObject(&h, 0x001F000Fu, &oa, 0);
    CHECK(st == STATUS_SUCCESS && h, "named DebugObject st=%#lx", (unsigned long)st);
    BYTE nbuf[512] = {};
    st = pNtQueryObject(h, 1 /* ObjectNameInformation */, nbuf, sizeof nbuf, NULL);
    CHECK(st == STATUS_SUCCESS && ((UNICODE_STRING *)nbuf)->Length > 0, "named DebugObject name st=%#lx", (unsigned long)st);
    CloseHandle(h);

    /* Overlapped ReadFile on \Device\Null -> ERROR_HANDLE_EOF synchronously; \\.\Device\Null -> ERROR_PATH_NOT_FOUND */
    HANDLE nul = CreateFileA("\\\\.\\Device\\Null", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(nul == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "\\\\.\\Device\\Null err=%lu", GetLastError());
    IO_STATUS_BLOCK iosb = {};
    init_us(&us, L"\\Device\\Null");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = pNtCreateFile(&nul, GENERIC_READ | GENERIC_WRITE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, NULL, 0);
    CHECK(st == STATUS_SUCCESS && nul, "open \\Device\\Null st=%#lx", (unsigned long)st);
    OVERLAPPED ov = {};
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    char b[8]; DWORD nr = 0;
    SetLastError(0);
    BOOL ok = ReadFile(nul, b, sizeof b, &nr, &ov);
    CHECK(!ok && GetLastError() == ERROR_HANDLE_EOF, "overlapped /dev/null ok=%d err=%lu", ok, GetLastError());
    CloseHandle(ov.hEvent);
    CloseHandle(nul);

    /* NtCreateNamedPipeFile FILE_OPEN on missing pipe -> STATUS_OBJECT_NAME_NOT_FOUND, max_inst -> 0xC00000AB */
    init_us(&us, L"\\Device\\NamedPipe\\w1321_om_pipe");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    LARGE_INTEGER to; to.QuadPart = -10000000;
    SetLastError(0x1337);
    st = pNtCreateNamedPipeFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb,
        FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, 1, 0, 0, 1, 256, 256, &to);
    CHECK(st == STATUS_OBJECT_NAME_NOT_FOUND && GetLastError() == 0x1337, "FILE_OPEN missing st=%#lx gle=%lu", (unsigned long)st, GetLastError());
    st = pNtCreateNamedPipeFile(&h, FILE_READ_ATTRIBUTES | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
        FILE_SHARE_READ, FILE_OPEN_IF, 0, 1, 0, 0, 1, 100, 200, &to);
    CHECK(st == STATUS_SUCCESS && iosb.Information == 2 /* FILE_CREATED */, "FILE_OPEN_IF create st=%#lx info=%Iu", (unsigned long)st, iosb.Information);
    HANDLE h2 = NULL;
    st = pNtCreateNamedPipeFile(&h2, FILE_READ_ATTRIBUTES | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
        FILE_SHARE_READ, FILE_OPEN_IF, 0, 1, 0, 0, 1, 100, 200, &to);
    CHECK(st == STATUS_INSTANCE_NOT_AVAILABLE, "max_inst st=%#lx", (unsigned long)st);
    CloseHandle(h);
}

/* 3. ntdll:pipe regressions */
static int g_apc_hits = 0;
static void WINAPI my_io_apc(PVOID ctx, PIO_STATUS_BLOCK iosb, ULONG res)
{
    (void)ctx; (void)iosb; (void)res;
    g_apc_hits++;
}

static void test_ntdll_pipe(void)
{
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb = {}, iosb2 = {};
    LARGE_INTEGER to; to.QuadPart = -10000000;
    HANDLE srv = NULL, cli = NULL;

    /* Exact NT access rights: SYNCHRONIZE-only cannot query FilePipeLocalInformation */
    init_us(&us, L"\\Device\\NamedPipe\\w1321_nt_pipe");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = pNtCreateNamedPipeFile(&srv, FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        &oa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_CREATE, 0, 1, 1, 0, 2, 100, 200, &to);
    CHECK(st == STATUS_SUCCESS, "create nt pipe st=%#lx", (unsigned long)st);
    st = pNtCreateFile(&cli, SYNCHRONIZE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, NULL, 0);
    CHECK(st == STATUS_SUCCESS, "open sync-only client st=%#lx", (unsigned long)st);
    MY_FILE_PIPE_LOCAL_INFO li = {};
    st = pNtQueryInformationFile(cli, &iosb, &li, sizeof li, 24 /* FilePipeLocalInformation */);
    CHECK(st == STATUS_ACCESS_DENIED, "sync-only PipeLocalInfo st=%#lx", (unsigned long)st);
    CloseHandle(cli);

    /* Reconnect with full rights: WriteQuotaAvailable, FileStandardInformation, CLOSING & DISCONNECTED states */
    DisconnectNamedPipe(srv);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    pNtFsControlFile(srv, ev, NULL, NULL, &iosb, 0x110008 /* FSCTL_PIPE_LISTEN */, NULL, 0, NULL, 0);
    cli = CreateFileW(L"\\\\.\\pipe\\w1321_nt_pipe", GENERIC_READ | GENERIC_WRITE | WRITE_OWNER | READ_CONTROL, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "reopen cli err=%lu", GetLastError());
    WaitForSingleObject(ev, 1000);
    st = pNtQueryInformationFile(cli, &iosb, &li, sizeof li, 24);
    CHECK(st == STATUS_SUCCESS && li.WriteQuotaAvailable == 100 && li.NamedPipeState == 3,
          "cli PipeLocal st=%#lx wq=%lu state=%lu", (unsigned long)st, li.WriteQuotaAvailable, li.NamedPipeState);
    MY_FILE_STD_INFO si = {};
    st = pNtQueryInformationFile(cli, &iosb, &si, sizeof si, 5 /* FileStandardInformation */);
    CHECK(st == STATUS_SUCCESS && si.AllocationSize.QuadPart == 300 && si.DeletePending,
          "pipe stdinfo st=%#lx alloc=%lld del=%d", (unsigned long)st, (long long)si.AllocationSize.QuadPart, si.DeletePending);

    /* Shared pipe SD across server & client + STATUS_PIPE_DISCONNECTED on disconnected client */
    BYTE world_sid[16] = {};
    DWORD sid_sz = sizeof world_sid;
    CreateWellKnownSid(WinWorldSid, NULL, world_sid, &sid_sz);
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorGroup(&sd, world_sid, FALSE);
    st = pNtSetSecurityObject(cli, GROUP_SECURITY_INFORMATION, &sd);
    CHECK(st == STATUS_SUCCESS, "NtSetSecurityObject cli st=%#lx", (unsigned long)st);
    BYTE qsd[256] = {}; ULONG need = 0;
    st = pNtQuerySecurityObject(srv, GROUP_SECURITY_INFORMATION, qsd, sizeof qsd, &need);
    PSID grp = NULL; BOOL def = FALSE;
    CHECK(st == STATUS_SUCCESS && GetSecurityDescriptorGroup(qsd, &grp, &def) && EqualSid(grp, world_sid),
          "shared pipe SD mismatch st=%#lx", (unsigned long)st);

    DisconnectNamedPipe(srv);
    st = pNtQueryInformationFile(cli, &iosb, &li, sizeof li, 24);
    CHECK(st == STATUS_PIPE_DISCONNECTED, "disc cli PipeLocal st=%#lx", (unsigned long)st);
    st = pNtQuerySecurityObject(cli, GROUP_SECURITY_INFORMATION, NULL, 0, &need);
    CHECK(st == STATUS_PIPE_DISCONNECTED, "disc cli QuerySecurity st=%#lx", (unsigned long)st);
    CloseHandle(cli);
    CloseHandle(srv);

    /* \Device\NamedPipe vs \Device\NamedPipe\ + unnamed pipe ObjectNameInformation */
    HANDLE dev = NULL, root = NULL, un = NULL;
    init_us(&us, L"\\Device\\NamedPipe");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = pNtCreateFile(&dev, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, NULL, 0);
    CHECK(st == STATUS_SUCCESS, "open \\Device\\NamedPipe st=%#lx", (unsigned long)st);
    BYTE wbuf[64] = {};
    MY_PIPE_WAIT_BUF *pw = (MY_PIPE_WAIT_BUF *)wbuf;
    pw->NameLength = 4; memcpy(pw->Name, L"xx", 4);
    st = pNtFsControlFile(dev, NULL, NULL, NULL, &iosb, 0x110018 /* FSCTL_PIPE_WAIT */, wbuf, 18, NULL, 0);
    CHECK(st == STATUS_ILLEGAL_FUNCTION, "FSCTL_PIPE_WAIT on dev st=%#lx", (unsigned long)st);
    char rbuf[8];
    st = pNtReadFile(dev, NULL, NULL, NULL, &iosb, rbuf, sizeof rbuf, NULL, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER, "NtReadFile on dev st=%#lx", (unsigned long)st);
    CloseHandle(dev);

    init_us(&us, L"\\Device\\NamedPipe\\");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = pNtCreateDirectoryObject(&root, GENERIC_READ | SYNCHRONIZE, &oa);
    CHECK(st == STATUS_OBJECT_TYPE_MISMATCH, "CreateDir on NamedPipe\\ st=%#lx", (unsigned long)st);
    st = pNtCreateFile(&root, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, NULL, 0);
    CHECK(st == STATUS_SUCCESS, "open NamedPipe\\ st=%#lx", (unsigned long)st);
    UNICODE_STRING empty = { 0, 0, NULL };
    InitializeObjectAttributes(&oa, &empty, OBJ_CASE_INSENSITIVE, root, NULL);
    st = pNtCreateNamedPipeFile(&un, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_CREATE, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, 0, 0, 0, 1, 256, 256, &to);
    CHECK(st == STATUS_SUCCESS, "unnamed pipe create st=%#lx", (unsigned long)st);
    BYTE obuf[256] = {};
    st = pNtQueryObject(un, 1 /* ObjectNameInformation */, obuf, sizeof obuf, NULL);
    CHECK(st == STATUS_OBJECT_PATH_INVALID, "unnamed pipe ObjectName st=%#lx", (unsigned long)st);
    CloseHandle(un);
    CloseHandle(root);

    /* Explicit-event signaling + FILE_SKIP_SET_EVENT_ON_HANDLE + duplicate-IOSB NtCancelIoFileEx */
    srv = CreateNamedPipeA("\\\\.\\pipe\\w1321_sig_pipe", FILE_FLAG_OVERLAPPED | PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    cli = CreateFileA("\\\\.\\pipe\\w1321_sig_pipe", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    ResetEvent(ev);
    g_apc_hits = 0;
    st = pNtReadFile(cli, ev, (PVOID)my_io_apc, NULL, &iosb, rbuf, 1, NULL, NULL);
    CHECK(st == STATUS_PENDING && !is_sig(cli), "pending read with ev");
    DWORD nw = 0;
    WriteFile(srv, "x", 1, &nw, NULL);
    CHECK(is_sig(ev) && !is_sig(cli), "explicit ev must NOT signal pipe handle");
    SleepEx(1, TRUE);
    CHECK(g_apc_hits == 1, "apc hits=%d", g_apc_hits);

    /* Duplicate IOSB cancel cancels BOTH pending reads */
    g_apc_hits = 0;
    st = pNtReadFile(cli, ev, (PVOID)my_io_apc, NULL, &iosb, rbuf, 1, NULL, NULL);
    CHECK(st == STATUS_PENDING, "dup iosb read 1");
    st = pNtReadFile(cli, ev, (PVOID)my_io_apc, NULL, &iosb, rbuf, 1, NULL, NULL);
    CHECK(st == STATUS_PENDING, "dup iosb read 2");
    st = pNtCancelIoFileEx(cli, &iosb, &iosb2);
    CHECK(st == STATUS_SUCCESS, "NtCancelIoFileEx dup iosb st=%#lx", (unsigned long)st);
    SleepEx(1, TRUE);
    CHECK(g_apc_hits == 2, "dup iosb apc hits=%d (expected 2)", g_apc_hits);

    /* FILE_SKIP_SET_EVENT_ON_HANDLE keeps handle unsignaled */
    MY_FILE_IOCP_NOTIF_INFO ni = { 2 /* FILE_SKIP_SET_EVENT_ON_HANDLE */ };
    st = pNtSetInformationFile(cli, &iosb, &ni, sizeof ni, 41 /* FileIoCompletionNotificationInformation */);
    CHECK(st == STATUS_SUCCESS && !is_sig(cli), "skip-set-event clears handle");
    WriteFile(cli, "a", 1, &nw, NULL);
    CHECK(!is_sig(cli), "skip-set-event stays unsignaled");

    CloseHandle(ev);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* 4. kernel32:pipe regressions: InternalHigh, write quota, FIFO reads, CancelIoEx, ImpersonateNamedPipeClient */
static void test_kernel32_pipe(void)
{
    HANDLE srv = CreateNamedPipeA("\\\\.\\pipe\\w1321_k32_pipe", FILE_FLAG_OVERLAPPED | PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 512, 512, 0, NULL);
    HANDLE cli = CreateFileA("\\\\.\\pipe\\w1321_k32_pipe", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    DWORD rm = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(cli, &rm, NULL, NULL), "SetNamedPipeHandleState");

    /* 0-byte pending read preserves InternalHigh == -1 + FIFO order with 2nd read */
    OVERLAPPED r1 = {}, r2 = {};
    r1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    r2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    r1.Internal = (ULONG_PTR)-1; r1.InternalHigh = (ULONG_PTR)-1;
    char rb[1024]; DWORD got = 0;
    BOOL ok = ReadFile(cli, rb, 0, &got, &r1);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING && r1.InternalHigh == (ULONG_PTR)-1,
          "0-byte pend InternalHigh=%Iu err=%lu", r1.InternalHigh, GetLastError());
    ok = ReadFile(cli, rb, 64, &got, &r2);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "2nd pend read");
    DWORD nw = 0;
    CHECK(WriteFile(srv, "hello", 5, &nw, NULL) && nw == 5, "write 5B");
    CHECK(WaitForSingleObject(r1.hEvent, 0) == WAIT_OBJECT_0, "r1 signaled first");
    CHECK(!GetOverlappedResult(cli, &r1, &got, FALSE) && GetLastError() == ERROR_MORE_DATA && got == 0, "r1 MORE_DATA");
    CHECK(WaitForSingleObject(r2.hEvent, 0) == WAIT_OBJECT_0, "r2 signaled second");
    CHECK(GetOverlappedResult(cli, &r2, &got, FALSE) && got == 5 && memcmp(rb, "hello", 5) == 0, "r2 got 5B");
    CloseHandle(r1.hEvent);
    CloseHandle(r2.hEvent);

    /* Write exceeding quota (512B) pends, visible in PeekNamedPipe, completes when drained, CancelIoEx discards */
    static char big[800];
    memset(big, 'Z', sizeof big);
    OVERLAPPED w1 = {}, w2 = {};
    w1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    w2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ok = WriteFile(srv, big, 800, NULL, &w1);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "oversized write pends ok=%d err=%lu", ok, GetLastError());
    DWORD av = 0, lf = 0;
    CHECK(PeekNamedPipe(cli, rb, 10, &got, &av, &lf) && av == 800 && got == 10 && lf == 790,
          "peek pending write av=%lu got=%lu lf=%lu", av, got, lf);
    ok = ReadFile(cli, rb, 287, &got, NULL);
    CHECK(!ok && GetLastError() == ERROR_MORE_DATA && got == 287, "partial read 287");
    CHECK(WaitForSingleObject(w1.hEvent, 0) == WAIT_TIMEOUT, "w1 still pending (513 > 512)");
    ok = ReadFile(cli, rb, 1, &got, NULL);
    CHECK(!ok && GetLastError() == ERROR_MORE_DATA && got == 1, "partial read 1");
    CHECK(WaitForSingleObject(w1.hEvent, 0) == WAIT_OBJECT_0 && GetOverlappedResult(srv, &w1, &got, FALSE) && got == 800,
          "w1 completed once remaining <= 512");
    CHECK(ReadFile(cli, rb, sizeof rb, &got, NULL) && got == 512, "drain remaining 512");

    /* CancelIoEx discards unread bytes of cancelled pending write and lets w2 succeed */
    ResetEvent(w1.hEvent);
    ok = WriteFile(srv, big, 800, NULL, &w1);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "w1 pend 2");
    ok = WriteFile(srv, "Q", 1, NULL, &w2);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "w2 pend behind w1");
    CHECK(CancelIoEx(srv, &w1), "CancelIoEx w1");
    CHECK(!GetOverlappedResult(srv, &w1, &got, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED, "w1 aborted");
    CHECK(PeekNamedPipe(cli, rb, 10, &got, &av, &lf) && av == 1 && got == 1 && rb[0] == 'Q',
          "w1 discarded, w2 remains av=%lu", av);
    CHECK(ReadFile(cli, rb, 10, &got, NULL) && got == 1 && rb[0] == 'Q', "read w2");
    CHECK(GetOverlappedResult(srv, &w2, &got, FALSE) && got == 1, "w2 done");
    CloseHandle(w1.hEvent);
    CloseHandle(w2.hEvent);

    /* CloseHandle(cli) fails pending server write with ERROR_BROKEN_PIPE */
    OVERLAPPED w3 = {};
    w3.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ok = WriteFile(srv, big, 800, NULL, &w3);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "w3 pend");
    CloseHandle(cli);
    CHECK(WaitForSingleObject(w3.hEvent, 1000) == WAIT_OBJECT_0, "w3 signaled on peer close");
    CHECK(!GetOverlappedResult(srv, &w3, &got, FALSE) && GetLastError() == ERROR_BROKEN_PIPE, "w3 broken pipe err=%lu", GetLastError());
    CloseHandle(w3.hEvent);
    CloseHandle(srv);

    /* ImpersonateNamedPipeClient: default (no SQOS) has EffectiveOnly=TRUE (strips disabled privs) */
    HANDLE ptok = NULL, ctok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok), "OpenProcessToken");
    CHECK(DuplicateTokenEx(ptok, TOKEN_IMPERSONATE | TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &ctok), "DuplicateTokenEx");
    CHECK(AdjustTokenPrivileges(ctok, TRUE, NULL, 0, NULL, NULL), "disable all privs on ctok");
    srv = CreateNamedPipeA("\\\\.\\pipe\\w1321_imp_pipe", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 256, 256, 0, NULL);
    CHECK(SetThreadToken(NULL, ctok), "SetThreadToken");
    cli = CreateFileA("\\\\.\\pipe\\w1321_imp_pipe", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE && WriteFile(cli, "a", 1, &nw, NULL), "client write under ctok");
    RevertToSelf();
    CHECK(ReadFile(srv, rb, 1, &got, NULL) && ImpersonateNamedPipeClient(srv), "ImpersonateNamedPipeClient");
    HANDLE itok = NULL;
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &itok), "OpenThreadToken");
    TOKEN_STATISTICS ts = {}; DWORD sz = sizeof ts;
    CHECK(GetTokenInformation(itok, TokenStatistics, &ts, sz, &sz) && ts.PrivilegeCount == 0,
          "default EffectiveOnly stripped disabled privs (got %lu)", ts.PrivilegeCount);
    CloseHandle(itok);
    RevertToSelf();
    CloseHandle(cli);
    CloseHandle(srv);
    CloseHandle(ctok);
    CloseHandle(ptok);
}

/* 5. Independent review pins (#2 >256KiB out_size==0 + bad buf, #3 sync write > Q w/ smaller async read,
 *    #8 permanent named Event/KeyedEvent survives close+reopen, #13 WriteQuotaAvailable == 0 while pending) */
typedef NTSTATUS (WINAPI *pNtCreateKeyedEvent_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG);
typedef NTSTATUS (WINAPI *pNtOpenKeyedEvent_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (WINAPI *pRtlAdjustPrivilege_t)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);

struct sync_wr_arg { HANDLE srv; const char *buf; DWORD len; BOOL ok; DWORD written; };
static DWORD WINAPI sync_wr_thread(LPVOID p)
{
    struct sync_wr_arg *a = (struct sync_wr_arg *)p;
    a->ok = WriteFile(a->srv, a->buf, a->len, &a->written, NULL);
    return 0;
}

static void test_review_pins(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateKeyedEvent_t pCreateKE = (pNtCreateKeyedEvent_t)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtOpenKeyedEvent_t pOpenKE = (pNtOpenKeyedEvent_t)GetProcAddress(nt, "NtOpenKeyedEvent");

    /* #2: >256 KiB overlapped write on out_size == 0 pipe + bad guest buffer -> ERROR_NOACCESS */
    char pname[96];
    DWORD pid = GetCurrentProcessId();
    sprintf(pname, "\\\\.\\pipe\\w1321_zeroq_%lu", (unsigned long)pid);
    HANDLE srv = CreateNamedPipeA(pname,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        1, 0, 0, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "zeroq srv err=%lu", GetLastError());
    HANDLE cli = CreateFileA(pname,
        GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "zeroq cli err=%lu", GetLastError());

    DWORD bigsz = 384 * 1024;
    unsigned char *wbuf = (unsigned char *)malloc(bigsz);
    unsigned char *rbuf = (unsigned char *)malloc(bigsz);
    for (DWORD i = 0; i < bigsz; i++) wbuf[i] = (unsigned char)((i * 37u + 11u) & 0xFFu);
    OVERLAPPED ow = {}; ow.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD nw = 0;
    BOOL ok = WriteFile(srv, wbuf, bigsz, &nw, &ow);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "zeroq >256KiB write ok=%d err=%lu", ok, GetLastError());
    DWORD tot = 0;
    while (tot < bigsz) {
        OVERLAPPED orv = {}; orv.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD chunk = bigsz - tot > 32768 ? 32768 : bigsz - tot;
        DWORD got = 0;
        BOOL rok = ReadFile(cli, rbuf + tot, chunk, &got, &orv);
        if (!rok) {
            DWORD re = GetLastError();
            CHECK(re == ERROR_IO_PENDING, "zeroq read err=%lu", re);
            if (re != ERROR_IO_PENDING) { CloseHandle(orv.hEvent); break; }
            BOOL gor = GetOverlappedResult(cli, &orv, &got, TRUE);
            CHECK(gor, "zeroq read GOR err=%lu", GetLastError());
            if (!gor) { CloseHandle(orv.hEvent); break; }
        }
        CloseHandle(orv.hEvent);
        if (!got) break;
        tot += got;
    }
    if (!ok) CHECK(GetOverlappedResult(srv, &ow, &nw, TRUE) && nw == bigsz, "zeroq write GOR nw=%lu", nw);
    CHECK(memcmp(wbuf, rbuf, bigsz) == 0, "zeroq >256KiB data integrity");
    /* Bad guest buffer -> ERROR_NOACCESS (998) or ERROR_INVALID_USER_BUFFER (1784), never ERROR_NO_DATA */
    void *badp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    ResetEvent(ow.hEvent);
    SetLastError(0);
    ok = WriteFile(srv, badp, 64, &nw, &ow);
    DWORD berr = GetLastError();
    CHECK(!ok && (berr == ERROR_NOACCESS || berr == ERROR_INVALID_USER_BUFFER), "bad guest buf write err=%lu", berr);
    VirtualFree(badp, 0, MEM_RELEASE);
    CloseHandle(ow.hEvent);
    CloseHandle(cli);
    CloseHandle(srv);
    free(wbuf);
    free(rbuf);

    /* #3: Sync write > Q with smaller pending async read does not duplicate bytes */
    sprintf(pname, "\\\\.\\pipe\\w1321_syncdup_%lu", (unsigned long)pid);
    srv = CreateNamedPipeA(pname,
        PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        1, 64, 64, 0, NULL);
    cli = CreateFileA(pname,
        GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "syncdup pair");
    unsigned char head[16] = {};
    OVERLAPPED or1 = {}; or1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD got1 = 0;
    CHECK(!ReadFile(cli, head, 16, &got1, &or1) && GetLastError() == ERROR_IO_PENDING, "syncdup pend read 16");
    unsigned char src[200];
    for (int i = 0; i < 200; i++) src[i] = (unsigned char)(i + 1);
    struct sync_wr_arg wa = { srv, (const char *)src, 200, FALSE, 0 };
    HANDLE th = CreateThread(NULL, 0, sync_wr_thread, &wa, 0, NULL);
    CHECK(GetOverlappedResult(cli, &or1, &got1, TRUE) && got1 == 16, "syncdup head got=%lu", got1);
    unsigned char tail[200] = {};
    DWORD tgot = 0;
    while (tgot < 184) {
        OVERLAPPED or2 = {}; or2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD g = 0;
        if (!ReadFile(cli, tail + tgot, 184 - tgot, &g, &or2)) {
            DWORD re = GetLastError();
            CHECK(re == ERROR_IO_PENDING, "syncdup tail err=%lu", re);
            if (re != ERROR_IO_PENDING) { CloseHandle(or2.hEvent); break; }
            BOOL gor = GetOverlappedResult(cli, &or2, &g, TRUE);
            CHECK(gor, "syncdup tail GOR err=%lu", GetLastError());
            if (!gor) { CloseHandle(or2.hEvent); break; }
        }
        CloseHandle(or2.hEvent);
        if (!g) break;
        tgot += g;
    }
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CHECK(wa.ok && wa.written == 200, "syncdup writer ok=%d written=%lu", wa.ok, wa.written);
    CHECK(memcmp(head, src, 16) == 0 && memcmp(tail, src + 16, 184) == 0, "syncdup no duplicate bytes");
    CloseHandle(or1.hEvent);
    CloseHandle(cli);
    CloseHandle(srv);

    /* #13: WriteQuotaAvailable == 0 while pending writes exist */
    sprintf(pname, "\\\\.\\pipe\\w1321_wqa_%lu", (unsigned long)pid);
    srv = CreateNamedPipeA(pname,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        1, 128, 128, 0, NULL);
    cli = CreateFileA(pname,
        GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "wqa pair");
    char b256[256]; memset(b256, 'Z', sizeof b256);
    OVERLAPPED owq = {}; owq.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!WriteFile(srv, b256, sizeof b256, NULL, &owq) && GetLastError() == ERROR_IO_PENDING, "wqa pend write");
    MY_FILE_PIPE_LOCAL_INFO li = {}; IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = pNtQueryInformationFile(srv, &iosb, &li, sizeof li, 24);
    CHECK(st == STATUS_SUCCESS && li.WriteQuotaAvailable == 0, "wqa pending WriteQuotaAvailable=%lu", li.WriteQuotaAvailable);
    CancelIoEx(srv, &owq);
    WaitForSingleObject(owq.hEvent, 1000);
    CloseHandle(owq.hEvent);
    CloseHandle(cli);
    CloseHandle(srv);

    /* #8: OBJ_PERMANENT requires SeCreatePermanentPrivilege (0xC0000061) on non-SYSTEM tokens,
     * and named Event / KeyedEvent stay registered until last handle close */
    UNICODE_STRING us; OBJECT_ATTRIBUTES oa; HANDLE h1 = NULL, h2 = NULL, hdup = NULL;
    init_us(&us, L"\\BaseNamedObjects\\w1321_perm_ev");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    st = pNtCreateEvent(&h1, EVENT_ALL_ACCESS, &oa, 0, FALSE);
    CHECK(st == (NTSTATUS)0xC0000061L, "OBJ_PERMANENT event without priv st=%#lx", (unsigned long)st);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = pNtCreateEvent(&h1, EVENT_ALL_ACCESS, &oa, 0, FALSE);
    CHECK(st == STATUS_SUCCESS && h1, "create named event st=%#lx", (unsigned long)st);
    CHECK(DuplicateHandle(GetCurrentProcess(), h1, GetCurrentProcess(), &hdup, 0, FALSE, DUPLICATE_SAME_ACCESS), "dup event");
    CloseHandle(h1);
    h2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"Global\\w1321_perm_ev");
    CHECK(h2 != NULL, "reopen named event while dup open err=%lu", GetLastError());
    CloseHandle(h2);
    CloseHandle(hdup);
    SetLastError(0);
    h2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"Global\\w1321_perm_ev");
    CHECK(!h2 && GetLastError() == ERROR_FILE_NOT_FOUND, "named event gone after last close h=%p err=%lu", h2, GetLastError());

    if (pCreateKE && pOpenKE) {
        init_us(&us, L"\\BaseNamedObjects\\w1321_perm_ke");
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
        st = pCreateKE(&h1, MAXIMUM_ALLOWED, &oa, 0);
        CHECK(st == (NTSTATUS)0xC0000061L, "OBJ_PERMANENT keyed event without priv st=%#lx", (unsigned long)st);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        st = pCreateKE(&h1, MAXIMUM_ALLOWED, &oa, 0);
        CHECK(st == STATUS_SUCCESS && h1, "create named keyed event st=%#lx", (unsigned long)st);
        h2 = NULL;
        st = pOpenKE(&h2, MAXIMUM_ALLOWED, &oa);
        CHECK(st == STATUS_SUCCESS && h2, "open named keyed event st=%#lx", (unsigned long)st);
        CloseHandle(h1);
        CloseHandle(h2);
        h2 = NULL;
        st = pOpenKE(&h2, MAXIMUM_ALLOWED, &oa);
        CHECK(st == STATUS_OBJECT_NAME_NOT_FOUND, "named keyed event gone after last close st=%#lx", (unsigned long)st);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtWaitForSingleObject = (pNtWaitForSingleObject_t)GetProcAddress(nt, "NtWaitForSingleObject");
    pNtWaitForMultipleObjects = (pNtWaitForMultipleObjects_t)GetProcAddress(nt, "NtWaitForMultipleObjects");
    pNtQueueApcThreadEx = (pNtQueueApcThreadEx_t)GetProcAddress(nt, "NtQueueApcThreadEx");
    pNtAllocateReserveObject = (pNtAllocateReserveObject_t)GetProcAddress(nt, "NtAllocateReserveObject");
    pNtCreateDebugObject = (pNtCreateDebugObject_t)GetProcAddress(nt, "NtCreateDebugObject");
    pNtCreateNamedPipeFile = (pNtCreateNamedPipeFile_t)GetProcAddress(nt, "NtCreateNamedPipeFile");
    pNtCreateFile = (pNtCreateFile_t)GetProcAddress(nt, "NtCreateFile");
    pNtQueryInformationFile = (pNtQueryInformationFile_t)GetProcAddress(nt, "NtQueryInformationFile");
    pNtSetInformationFile = (pNtSetInformationFile_t)GetProcAddress(nt, "NtSetInformationFile");
    pNtReadFile = (pNtReadFile_t)GetProcAddress(nt, "NtReadFile");
    pNtWriteFile = (pNtWriteFile_t)GetProcAddress(nt, "NtWriteFile");
    pNtFsControlFile = (pNtFsControlFile_t)GetProcAddress(nt, "NtFsControlFile");
    pNtFlushBuffersFile = (pNtFlushBuffersFile_t)GetProcAddress(nt, "NtFlushBuffersFile");
    pNtCancelIoFileEx = (pNtCancelIoFileEx_t)GetProcAddress(nt, "NtCancelIoFileEx");
    pNtQueryObject = (pNtQueryObject_t)GetProcAddress(nt, "NtQueryObject");
    pNtQuerySecurityObject = (pNtQuerySecurityObject_t)GetProcAddress(nt, "NtQuerySecurityObject");
    pNtSetSecurityObject = (pNtSetSecurityObject_t)GetProcAddress(nt, "NtSetSecurityObject");
    pNtCreateDirectoryObject = (pNtCreateDirectoryObject_t)GetProcAddress(nt, "NtCreateDirectoryObject");
    pNtCreateEvent = (pNtCreateEvent_t)GetProcAddress(nt, "NtCreateEvent");
    pNtMakeTemporaryObject = (pNtMakeTemporaryObject_t)GetProcAddress(nt, "NtMakeTemporaryObject");
    pNtCreateKey = (pNtCreateKey_t)GetProcAddress(nt, "NtCreateKey");

    test_sync();
    test_om();
    test_ntdll_pipe();
    test_kernel32_pipe();
    test_review_pins();

    if (g_fail) {
        printf("WAVE_1321_OM_PIPE_SYNC_CONFORMANCE FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1321_OM_PIPE_SYNC_CONFORMANCE OK\n");
    return 0;
}
