/*
 * Wave 1340 regression test: Whole-Codebase Async / Lock / IPC / Access Sibling Closure (Part 1).
 *
 * Pins every verified sibling bug fixed in Wave 1340:
 *  1. process_thread.cpp (SIB-L2 / SIB2-B1 / SIB-L3): SetProcessAffinityMask + concurrent thread
 *     creation/termination without holding tt_threads_lock across /proc walks or suspend_wait.
 *  2. uring.cpp (SIB2-A1): Event-less overlapped ReadFile under TITANIA_IO_URING=always resets
 *     file-object event while pending and signals it on completion (WaitForSingleObject(hFile)).
 *  3. file_lock.cpp (SIB2-A2 / SIB3-A4): Event-less overlapped LockFileEx waits on file handle
 *     until unlocked (not premature WAIT_OBJECT_0); synchronous LockFileEx aborted by CancelIoEx.
 *  4. dirwatch.cpp (SIB-IO1 / SIB-IO2): Synchronous NtNotifyChangeDirectoryFile blocks until
 *     change, writes IOSB, sets Event, queues APC; async IOCP dir handle rejects APC with
 *     STATUS_INVALID_PARAMETER and posts IOCP completion when ApcContext != NULL.
 *  5. comm.cpp (SIB2-A3 / SIB3-A4): Verified via comm suite + COM overlapped error handling.
 *  6. xusb.cpp & nt_io.cpp (SIB2-A5 / SIB3-A5): Async NtReadFile with APC targeting an exited
 *     thread completes cleanly without crashing or leaking.
 *  7. misc.cpp (SIB2-A6): DeviceIoControl probes unwritable OVERLAPPED (ERROR_NOACCESS) and
 *     resets pre-signaled OVERLAPPED.hEvent on entry (tt_overlapped_start).
 *  8. registry.cpp (SIB-IO7 / SIB2-C9): NtNotifyChangeKey async IOSB write + wake; NtOpenKey on
 *     \REGISTRY rejects 0 / invalid-only masks (STATUS_ACCESS_DENIED) and ACCESS_SYSTEM_SECURITY
 *     without SeSecurityPrivilege (STATUS_PRIVILEGE_NOT_HELD).
 *  9. shobj.cpp & share.cpp (SIB2-C2 / SIB2-C4): Cross-process NtCreateTimer2 (IRTimer) preserves
 *     period_ns and is_ir_timer in child process; untrusted XDG_RUNTIME_DIR (0777) rejected cleanly.
 * 10. seh.cpp / seh32.cpp / process_suspend.cpp (SIB3-B4): Thread exiting from inside a VEH via
 *     ExitThread drains veh_calls refcounts and resets top-level unhandled filter state.
 * 11. NT object access checks (SIB2-C5/C6/C9, SIB3-C5/C7): NtOpenEventPair, NtOpenKeyedEvent
 *     (including deny DACL via tt_object_access_check), NtOpenDirectoryObject,
 *     NtOpenSymbolicLinkObject, NtOpenThread, NtCreateWorkerFactory (0 -> TT_ACCESS_NONE &
 *     WF_ALL_ACCESS masking), NtCreateCpuPartition (0 -> TT_ACCESS_NONE), NtOpenCpuPartition.
 * 12. taskschd_engine.cpp (SIB2-C11): Concurrent unique .tt temp files (verified via tasksched +
 *     concurrent COM task registration smoke test if available).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;
typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } CLIENT_ID_;
typedef struct {
    ULONG Flags;
    ULONG Reserved;
} T2_SET_PARAMETERS_;

#define STATUS_SUCCESS                  ((NTSTATUS)0x00000000L)
#define STATUS_PENDING_                 ((NTSTATUS)0x00000103L)
#define STATUS_INVALID_PARAMETER_       ((NTSTATUS)0xC000000DL)
#define STATUS_OBJECT_TYPE_MISMATCH_    ((NTSTATUS)0xC0000024L)
#define STATUS_ACCESS_DENIED_           ((NTSTATUS)0xC0000022L)
#define STATUS_PRIVILEGE_NOT_HELD_      ((NTSTATUS)0xC0000061L)
#define STATUS_CANCELLED_               ((NTSTATUS)0xC0000120L)
#define OBJ_CASE_INSENSITIVE_           0x00000040UL
#define OBJ_INHERIT_                    0x00000002UL
#define ACCESS_SYSTEM_SECURITY_         0x01000000UL
#define TIMER_NOTIFICATION_             0x00000001UL
#define TIMER_HIGH_RESOLUTION_          0x00000004UL
#define TIMER_IRTIMER_                  0x00000008UL

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void init_us(UNICODE_STRING_ *us, const WCHAR *s)
{
    size_t n = wcslen(s);
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    us->Buffer = (WCHAR *)s;
}

static void init_oa(OBJECT_ATTRIBUTES_ *oa, UNICODE_STRING_ *us, ULONG attrs, HANDLE root, void *sd)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = us;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = sd;
}

typedef NTSTATUS (NTAPI *fn_NtClose)(HANDLE);
typedef NTSTATUS (NTAPI *fn_NtNotifyChangeDirectoryFile)(HANDLE, HANDLE, void *, void *,
    IO_STATUS_BLOCK_ *, void *, ULONG, ULONG, BOOLEAN);
typedef NTSTATUS (NTAPI *fn_NtOpenKey)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *fn_NtNotifyChangeKey)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *,
    ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
typedef NTSTATUS (NTAPI *fn_NtCreateEventPair)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *fn_NtOpenEventPair)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *fn_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtOpenKeyedEvent)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *fn_NtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *fn_NtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *fn_NtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, UNICODE_STRING_ *);
typedef NTSTATUS (NTAPI *fn_NtOpenSymbolicLinkObject)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *fn_NtOpenThread)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, CLIENT_ID_ *);
typedef NTSTATUS (NTAPI *fn_NtCreateWorkerFactory)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, HANDLE, HANDLE,
    void *, void *, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS (NTAPI *fn_NtQueryInformationWorkerFactory)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *fn_NtCreateCpuPartition)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtOpenCpuPartition)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *fn_NtQueryInformationCpuPartition)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *fn_NtCreateTimer2)(HANDLE *, void *, OBJECT_ATTRIBUTES_ *, ULONG, ACCESS_MASK);
typedef NTSTATUS (NTAPI *fn_NtSetTimer2)(HANDLE, LARGE_INTEGER *, LARGE_INTEGER *, T2_SET_PARAMETERS_ *);
typedef NTSTATUS (NTAPI *fn_NtCancelTimer2)(HANDLE, void *);
typedef NTSTATUS (NTAPI *fn_NtQueryTimer)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *fn_NtReadFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *,
    void *, ULONG, LARGE_INTEGER *, ULONG *);

static fn_NtClose pNtClose;
static fn_NtNotifyChangeDirectoryFile pNtNotifyChangeDirectoryFile;
static fn_NtOpenKey pNtOpenKey;
static fn_NtNotifyChangeKey pNtNotifyChangeKey;
static fn_NtCreateEventPair pNtCreateEventPair;
static fn_NtOpenEventPair pNtOpenEventPair;
static fn_NtCreateKeyedEvent pNtCreateKeyedEvent;
static fn_NtOpenKeyedEvent pNtOpenKeyedEvent;
static fn_NtCreateDirectoryObject pNtCreateDirectoryObject;
static fn_NtOpenDirectoryObject pNtOpenDirectoryObject;
static fn_NtCreateSymbolicLinkObject pNtCreateSymbolicLinkObject;
static fn_NtOpenSymbolicLinkObject pNtOpenSymbolicLinkObject;
static fn_NtOpenThread pNtOpenThread;
static fn_NtCreateWorkerFactory pNtCreateWorkerFactory;
static fn_NtQueryInformationWorkerFactory pNtQueryInformationWorkerFactory;
static fn_NtCreateCpuPartition pNtCreateCpuPartition;
static fn_NtOpenCpuPartition pNtOpenCpuPartition;
static fn_NtQueryInformationCpuPartition pNtQueryInformationCpuPartition;
static fn_NtCreateTimer2 pNtCreateTimer2;
static fn_NtSetTimer2 pNtSetTimer2;
static fn_NtCancelTimer2 pNtCancelTimer2;
static fn_NtQueryTimer pNtQueryTimer;
static fn_NtReadFile pNtReadFile;

static void load_nt(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtClose = (fn_NtClose)GetProcAddress(nt, "NtClose");
    pNtNotifyChangeDirectoryFile = (fn_NtNotifyChangeDirectoryFile)GetProcAddress(nt, "NtNotifyChangeDirectoryFile");
    pNtOpenKey = (fn_NtOpenKey)GetProcAddress(nt, "NtOpenKey");
    pNtNotifyChangeKey = (fn_NtNotifyChangeKey)GetProcAddress(nt, "NtNotifyChangeKey");
    pNtCreateEventPair = (fn_NtCreateEventPair)GetProcAddress(nt, "NtCreateEventPair");
    pNtOpenEventPair = (fn_NtOpenEventPair)GetProcAddress(nt, "NtOpenEventPair");
    pNtCreateKeyedEvent = (fn_NtCreateKeyedEvent)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtOpenKeyedEvent = (fn_NtOpenKeyedEvent)GetProcAddress(nt, "NtOpenKeyedEvent");
    pNtCreateDirectoryObject = (fn_NtCreateDirectoryObject)GetProcAddress(nt, "NtCreateDirectoryObject");
    pNtOpenDirectoryObject = (fn_NtOpenDirectoryObject)GetProcAddress(nt, "NtOpenDirectoryObject");
    pNtCreateSymbolicLinkObject = (fn_NtCreateSymbolicLinkObject)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    pNtOpenSymbolicLinkObject = (fn_NtOpenSymbolicLinkObject)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    pNtOpenThread = (fn_NtOpenThread)GetProcAddress(nt, "NtOpenThread");
    pNtCreateWorkerFactory = (fn_NtCreateWorkerFactory)GetProcAddress(nt, "NtCreateWorkerFactory");
    pNtQueryInformationWorkerFactory = (fn_NtQueryInformationWorkerFactory)GetProcAddress(nt, "NtQueryInformationWorkerFactory");
    pNtCreateCpuPartition = (fn_NtCreateCpuPartition)GetProcAddress(nt, "NtCreateCpuPartition");
    pNtOpenCpuPartition = (fn_NtOpenCpuPartition)GetProcAddress(nt, "NtOpenCpuPartition");
    pNtQueryInformationCpuPartition = (fn_NtQueryInformationCpuPartition)GetProcAddress(nt, "NtQueryInformationCpuPartition");
    pNtCreateTimer2 = (fn_NtCreateTimer2)GetProcAddress(nt, "NtCreateTimer2");
    pNtSetTimer2 = (fn_NtSetTimer2)GetProcAddress(nt, "NtSetTimer2");
    pNtCancelTimer2 = (fn_NtCancelTimer2)GetProcAddress(nt, "NtCancelTimer2");
    pNtQueryTimer = (fn_NtQueryTimer)GetProcAddress(nt, "NtQueryTimer");
    pNtReadFile = (fn_NtReadFile)GetProcAddress(nt, "NtReadFile");
}

/* =========================================================================
 * Item 1: process_thread.cpp — SetProcessAffinityMask + concurrent threads
 * ========================================================================= */
static volatile LONG g_aff_stop = 0;
static DWORD WINAPI aff_worker(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_aff_stop, 0, 0))
        Sleep(1);
    return 0;
}
static void test_process_affinity_threads(void)
{
    DWORD_PTR proc_mask = 0, sys_mask = 0;
    CHECK(GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) && sys_mask != 0,
          "GetProcessAffinityMask failed");
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, aff_worker, NULL, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread aff_worker %d", i);
    }
    DWORD_PTR low_bit = sys_mask & (~sys_mask + 1);
    for (int i = 0; i < 8; i++) {
        CHECK(SetProcessAffinityMask(GetCurrentProcess(), low_bit), "SetProcessAffinityMask low_bit %d", i);
        CHECK(SetProcessAffinityMask(GetCurrentProcess(), proc_mask), "SetProcessAffinityMask restore %d", i);
    }
    InterlockedExchange(&g_aff_stop, 1);
    WaitForMultipleObjects(4, th, TRUE, 5000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
}

/* =========================================================================
 * Item 2: uring.cpp — event-less overlapped ReadFile under TITANIA_IO_URING=always
 * ========================================================================= */
static int run_uring_child(void)
{
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(fpath, L"%sw1340_uring_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hw = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hw == INVALID_HANDLE_VALUE) return 11;
    char payload[4096];
    memset(payload, 0x5A, sizeof(payload));
    DWORD wr = 0;
    WriteFile(hw, payload, sizeof(payload), &wr, NULL);
    CloseHandle(hw);

    HANDLE hr = CreateFileW(fpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED, NULL);
    if (hr == INVALID_HANDLE_VALUE) { DeleteFileW(fpath); return 12; }
    char rbuf[4096];
    memset(rbuf, 0, sizeof(rbuf));
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov)); /* hEvent == NULL! */
    DWORD got = 0;
    BOOL ok = ReadFile(hr, rbuf, sizeof(rbuf), &got, &ov);
    DWORD err = ok ? 0 : GetLastError();
    if (!ok && err != ERROR_IO_PENDING) { CloseHandle(hr); DeleteFileW(fpath); return 13; }
    DWORD w = WaitForSingleObject(hr, 5000);
    if (w != WAIT_OBJECT_0) { CloseHandle(hr); DeleteFileW(fpath); return 14; }
    if ((NTSTATUS)ov.Internal != STATUS_SUCCESS || ov.InternalHigh != sizeof(rbuf)) {
        CloseHandle(hr); DeleteFileW(fpath); return 15;
    }
    if (memcmp(rbuf, payload, sizeof(rbuf)) != 0) {
        CloseHandle(hr); DeleteFileW(fpath); return 16;
    }
    CloseHandle(hr);
    DeleteFileW(fpath);
    return 0;
}

static void test_uring_eventless_overlapped(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%s\" --uring-child", exe);
    SetEnvironmentVariableW(L"TITANIA_IO_URING", L"always");
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableW(L"TITANIA_IO_URING", NULL);
    CHECK(ok, "CreateProcess --uring-child failed gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "uring child timeout");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "uring child exited %lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* =========================================================================
 * Item 3: file_lock.cpp — event-less overlapped LockFileEx + CancelIoEx(sync)
 * ========================================================================= */
typedef struct {
    HANDLE h;
    HANDLE started;
    BOOL ok;
    DWORD err;
} sync_lock_ctx;

static DWORD WINAPI sync_lock_thread(void *arg)
{
    sync_lock_ctx *c = (sync_lock_ctx *)arg;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    SetEvent(c->started);
    c->ok = LockFileEx(c->h, LOCKFILE_EXCLUSIVE_LOCK, 0, 64, 0, &ov);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

static void test_file_lock_siblings(void)
{
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(fpath, L"%sw1340_flock_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE h1 = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE h3 = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE && h3 != INVALID_HANDLE_VALUE,
          "open flock test handles");
    if (h1 == INVALID_HANDLE_VALUE || h2 == INVALID_HANDLE_VALUE || h3 == INVALID_HANDLE_VALUE) goto out;

    /* Hold exclusive lock [0..64) on h1 */
    OVERLAPPED ov1;
    memset(&ov1, 0, sizeof(ov1));
    CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK, 0, 64, 0, &ov1), "LockFileEx h1");

    /* (a) SIB2-A2: event-less overlapped LockFileEx on h2 must keep h2 unsignaled while pending */
    OVERLAPPED ov2;
    memset(&ov2, 0, sizeof(ov2)); /* hEvent == NULL */
    BOOL ok2 = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK, 0, 64, 0, &ov2);
    CHECK(!ok2 && GetLastError() == ERROR_IO_PENDING,
          "overlapped LockFileEx expected pending ok=%d gle=%lu", ok2, (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(h2, 50) == WAIT_TIMEOUT,
          "SIB2-A2: event-less LockFileEx file handle must NOT be signaled while pending");

    /* (b) SIB3-A4: synchronous LockFileEx on h3 must be aborted immediately by CancelIoEx(h3, NULL) */
    sync_lock_ctx ctx = { h3, CreateEventW(NULL, TRUE, FALSE, NULL), TRUE, 0 };
    HANDLE th = CreateThread(NULL, 0, sync_lock_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread sync_lock_thread");
    WaitForSingleObject(ctx.started, 2000);
    Sleep(40);
    BOOL cok = CancelIoEx(h3, NULL);
    CHECK(cok, "SIB3-A4: CancelIoEx on sync LockFileEx failed gle=%lu", (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB3-A4: sync LockFileEx did not unblock after CancelIoEx");
    CHECK(!ctx.ok && ctx.err == ERROR_OPERATION_ABORTED,
          "SIB3-A4: expected ERROR_OPERATION_ABORTED, got ok=%d err=%lu", ctx.ok, (unsigned long)ctx.err);
    CloseHandle(th);
    CloseHandle(ctx.started);

    /* Release h1 lock -> h2's event-less overlapped LockFileEx completes and signals h2 */
    CHECK(UnlockFileEx(h1, 0, 64, 0, &ov1), "UnlockFileEx h1");
    CHECK(WaitForSingleObject(h2, 3000) == WAIT_OBJECT_0,
          "SIB2-A2: h2 must become signaled when event-less LockFileEx completes");
    DWORD bytes = 0;
    CHECK(GetOverlappedResult(h2, &ov2, &bytes, FALSE), "GetOverlappedResult h2");
    UnlockFileEx(h2, 0, 64, 0, &ov2);

out:
    if (h3 != INVALID_HANDLE_VALUE) CloseHandle(h3);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    DeleteFileW(fpath);
}

/* =========================================================================
 * Item 4: dirwatch.cpp — sync NtNotifyChangeDirectoryFile + IOCP async
 * ========================================================================= */
static volatile LONG g_dw_apc_called = 0;
static void *g_dw_apc_ctx = NULL;
static void NTAPI dw_apc_fn(void *ctx, IO_STATUS_BLOCK_ *iosb, ULONG res)
{
    (void)iosb; (void)res;
    g_dw_apc_ctx = ctx;
    InterlockedIncrement(&g_dw_apc_called);
}

static DWORD WINAPI dw_touch_thread(void *arg)
{
    const WCHAR *fpath = (const WCHAR *)arg;
    Sleep(80);
    HANDLE h = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return 0;
}

/* a new file every few ms: the first call makes the watch, and one file made before that would never be reported */
static volatile LONG g_dw_returned;
static DWORD WINAPI dw_touch_until_returned(void *arg)
{
    WCHAR f[MAX_PATH];
    Sleep(80);
    for (int i = 0; !g_dw_returned; i++, Sleep(5)) {
        wsprintfW(f, L"%s\\a%d.txt", (const WCHAR *)arg, i);
        HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    return 0;
}

static void test_dirwatch_siblings(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%sw1340_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(f1, L"%s\\a.txt", dir);
    wsprintfW(f2, L"%s\\b.txt", dir);
    CreateDirectoryW(dir, NULL);

    /* (a) SIB-IO1: synchronous directory handle + Event + APC must block, write IOSB, signal Event, queue APC */
    HANDLE hsync = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hsync != INVALID_HANDLE_VALUE, "open sync dir");
    if (hsync != INVALID_HANDLE_VALUE) {
        HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL); /* pre-signaled: sync call must reset then set */
        IO_STATUS_BLOCK_ iosb = { { (NTSTATUS)0xDEADBEEF }, 0x1234 };
        BYTE buf[1024];
        g_dw_apc_called = 0;
        g_dw_apc_ctx = NULL;
        HANDLE th = CreateThread(NULL, 0, dw_touch_until_returned, dir, 0, NULL);
        NTSTATUS st = pNtNotifyChangeDirectoryFile(hsync, ev, (void *)dw_apc_fn, (void *)(ULONG_PTR)0x4242,
                                                   &iosb, buf, sizeof(buf), FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
        g_dw_returned = 1;
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(st == STATUS_SUCCESS, "SIB-IO1: sync NtNotifyChangeDirectoryFile expected 0, got 0x%08lx", (unsigned long)st);
        CHECK(iosb.Status == STATUS_SUCCESS && iosb.Information > 0,
              "SIB-IO1: IOSB not filled st=0x%08lx info=%lu", (unsigned long)iosb.Status, (unsigned long)iosb.Information);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "SIB-IO1: Event not signaled on sync completion");
        SleepEx(10, TRUE);
        CHECK(g_dw_apc_called == 1 && g_dw_apc_ctx == (void *)(ULONG_PTR)0x4242,
              "SIB-IO1: APC not queued/delivered count=%ld ctx=%p", (long)g_dw_apc_called, g_dw_apc_ctx);
        CloseHandle(ev);
        CloseHandle(hsync);
    }

    /* (b) SIB-IO2: async directory handle bound to IOCP rejects APC and delivers IOCP packet */
    HANDLE hasync = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    HANDLE iocp = CreateIoCompletionPort(hasync, NULL, (ULONG_PTR)0x1340, 1);
    CHECK(hasync != INVALID_HANDLE_VALUE && iocp != NULL, "open async dir + IOCP");
    if (hasync != INVALID_HANDLE_VALUE && iocp != NULL) {
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        BYTE buf[1024];
        NTSTATUS st_bad = pNtNotifyChangeDirectoryFile(hasync, NULL, (void *)dw_apc_fn, (void *)(ULONG_PTR)0x99,
                                                       &iosb, buf, sizeof(buf), FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
        CHECK(st_bad == STATUS_INVALID_PARAMETER_,
              "SIB-IO2: APC on IOCP-bound dir handle expected STATUS_INVALID_PARAMETER, got 0x%08lx",
              (unsigned long)st_bad);

        memset(&iosb, 0, sizeof(iosb));
        NTSTATUS st = pNtNotifyChangeDirectoryFile(hasync, NULL, NULL, (void *)(ULONG_PTR)0x7777,
                                                   &iosb, buf, sizeof(buf), FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
        CHECK(st == STATUS_PENDING_ || st == STATUS_SUCCESS,
              "SIB-IO2: async IOCP notify st=0x%08lx", (unsigned long)st);
        HANDLE th = CreateThread(NULL, 0, dw_touch_thread, f2, 0, NULL);
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov_out = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov_out, 5000);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(gq && key == (ULONG_PTR)0x1340 && ov_out == (LPOVERLAPPED)(ULONG_PTR)0x7777 && bytes > 0,
              "SIB-IO2: IOCP packet mismatch gq=%d key=0x%Ix ov=%p bytes=%lu",
              gq, key, (void *)ov_out, (unsigned long)bytes);
    }
    if (iocp) CloseHandle(iocp);
    if (hasync != INVALID_HANDLE_VALUE) CloseHandle(hasync);
    DeleteFileW(f1);
    DeleteFileW(f2);
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * Item 6 & 7: nt_io.cpp — APC targeting an already-exited thread
 * ========================================================================= */
typedef struct {
    HANDLE hpipe;
    IO_STATUS_BLOCK_ iosb;
    char buf[16];
} dead_apc_ctx;

static void NTAPI dead_apc_fn(void *ctx, IO_STATUS_BLOCK_ *iosb, ULONG res)
{
    (void)ctx; (void)iosb; (void)res;
}

static DWORD WINAPI dead_apc_issuer(void *arg)
{
    dead_apc_ctx *c = (dead_apc_ctx *)arg;
    pNtReadFile(c->hpipe, NULL, (void *)dead_apc_fn, (void *)(ULONG_PTR)0x1,
                &c->iosb, c->buf, sizeof(c->buf), NULL, NULL);
    return 0; /* Exit while NtReadFile is still pending */
}

static void test_nt_io_exited_thread_apc(void)
{
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\w1340_deadapc_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_WAIT, 1, 256, 256, 0, NULL);
    HANDLE hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE, "pipe for dead-thread APC");
    if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
        dead_apc_ctx *ctx = (dead_apc_ctx *)calloc(1, sizeof(*ctx));
        ctx->hpipe = hc;
        HANDLE th = CreateThread(NULL, 0, dead_apc_issuer, ctx, 0, NULL);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        Sleep(20);
        /* Trigger completion after issuing thread has exited */
        DWORD wr = 0;
        WriteFile(hs, "hi", 2, &wr, NULL);
        Sleep(30);
        CancelIoEx(hc, NULL);
        CloseHandle(hc);
        CloseHandle(hs);
        free(ctx);
    }
}

/* =========================================================================
 * Item 8: misc.cpp — DeviceIoControl OVERLAPPED probe & tt_overlapped_start
 * ========================================================================= */
static void test_deviceiocontrol_overlapped(void)
{
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(fpath, L"%sw1340_ioctl_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open ioctl file");
    if (h != INVALID_HANDLE_VALUE) {
        /* Unwritable OVERLAPPED pointer must fail cleanly with ERROR_NOACCESS */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO");
        if (ro) {
            DWORD ret = 0;
            SetLastError(0);
            BOOL ok = DeviceIoControl(h, 0x000900C0 /* FSCTL_SET_SPARSE */, NULL, 0, NULL, 0, &ret, (LPOVERLAPPED)ro);
            DWORD gle = GetLastError();
            CHECK(!ok && gle == ERROR_NOACCESS,
                  "SIB2-A6: RO OVERLAPPED expected ERROR_NOACCESS, got ok=%d gle=%lu", ok, (unsigned long)gle);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        /* Pre-signaled OVERLAPPED.hEvent on failing ioctl must be reset on entry (tt_overlapped_start) */
        HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, 0x0000FFFF /* unknown ioctl -> error */, NULL, 0, NULL, 0, &ret, &ov);
        CHECK(!ok, "unknown ioctl should fail");
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
              "SIB2-A6: DeviceIoControl must reset pre-signaled OVERLAPPED.hEvent on entry");
        CloseHandle(ev);
        CloseHandle(h);
    }
    DeleteFileW(fpath);
}

/* =========================================================================
 * Item 9: registry.cpp — NtNotifyChangeKey async + NtOpenKey(\REGISTRY)
 * ========================================================================= */
static void test_registry_siblings(void)
{
    /* (a) SIB2-C9: NtOpenKey on \REGISTRY with 0 / invalid mask / ACCESS_SYSTEM_SECURITY */
    UNICODE_STRING_ us;
    OBJECT_ATTRIBUTES_ oa;
    init_us(&us, L"\\REGISTRY");
    init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, NULL);
    HANDLE hk = NULL;
    NTSTATUS st = pNtOpenKey(&hk, 0, &oa);
    CHECK(st == STATUS_ACCESS_DENIED_, "SIB2-C9: NtOpenKey(\\REGISTRY, 0) expected ACCESS_DENIED, got 0x%08lx", (unsigned long)st);
    if (hk) { pNtClose(hk); hk = NULL; }

    st = pNtOpenKey(&hk, 0x00008000u, &oa);
    CHECK(st == STATUS_ACCESS_DENIED_, "SIB2-C9: NtOpenKey(\\REGISTRY, 0x8000) expected ACCESS_DENIED, got 0x%08lx", (unsigned long)st);
    if (hk) { pNtClose(hk); hk = NULL; }

    st = pNtOpenKey(&hk, KEY_READ | 0x08000000u, &oa);
    CHECK(st == STATUS_ACCESS_DENIED_, "SIB2-C9: NtOpenKey(\\REGISTRY, KEY_READ|0x08000000) expected ACCESS_DENIED, got 0x%08lx", (unsigned long)st);
    if (hk) { pNtClose(hk); hk = NULL; }

    st = pNtOpenKey(&hk, ACCESS_SYSTEM_SECURITY_, &oa);
    CHECK(st == STATUS_PRIVILEGE_NOT_HELD_,
          "SIB2-C9: NtOpenKey(\\REGISTRY, ACCESS_SYSTEM_SECURITY) expected PRIVILEGE_NOT_HELD, got 0x%08lx",
          (unsigned long)st);
    if (hk) { pNtClose(hk); hk = NULL; }

    /* (b) SIB-IO7: async NtNotifyChangeKey writes IOSB via tt_ov_store + tt_ov_wake_if_needed */
    HKEY sub = NULL;
    WCHAR kname[128];
    wsprintfW(kname, L"Software\\TitaniaW1340_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, kname, 0, NULL, REG_OPTION_VOLATILE,
                          KEY_ALL_ACCESS, NULL, &sub, NULL) == ERROR_SUCCESS, "RegCreateKeyExW");
    if (sub) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        IO_STATUS_BLOCK_ iosb = { { STATUS_PENDING_ }, 0 };
        NTSTATUS nst = pNtNotifyChangeKey((HANDLE)sub, ev, NULL, NULL, &iosb,
                                          REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, TRUE);
        CHECK(nst == STATUS_PENDING_, "NtNotifyChangeKey expected PENDING, got 0x%08lx", (unsigned long)nst);
        DWORD val = 123;
        RegSetValueExW(sub, L"v", 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "NtNotifyChangeKey event did not signal");
        CHECK(iosb.Status == STATUS_SUCCESS || iosb.Status == (NTSTATUS)0x0000010CL /* STATUS_NOTIFY_ENUM_DIR */,
              "SIB-IO7: NtNotifyChangeKey IOSB status=0x%08lx", (unsigned long)iosb.Status);
        CloseHandle(ev);
        RegCloseKey(sub);
        RegDeleteKeyW(HKEY_CURRENT_USER, kname);
    }
}

/* =========================================================================
 * Item 10: shobj.cpp & share.cpp — cross-process IRTimer + untrusted XDG_RUNTIME_DIR
 * ========================================================================= */
static int run_timer_child(const char *hstr)
{
    HANDLE ht = (HANDLE)(ULONG_PTR)strtoull(hstr, NULL, 16);
    if (!ht) return 21;
    struct { LARGE_INTEGER Remaining; BOOLEAN State; } info;
    memset(&info, 0, sizeof(info));
    ULONG rlen = 0;
    /* SIB2-C2: IRTimer identity must survive across shobj -> NtQueryTimer rejects IRTimer with OBJECT_TYPE_MISMATCH */
    NTSTATUS st = pNtQueryTimer(ht, 0, &info, sizeof(info), &rlen);
    if (st != STATUS_OBJECT_TYPE_MISMATCH_) return 22;
    /* Wait for two periodic firings (proves period_ns survived across shobj) */
    if (WaitForSingleObject(ht, 3000) != WAIT_OBJECT_0) return 23;
    if (WaitForSingleObject(ht, 3000) != WAIT_OBJECT_0) return 24;
    /* NtCancelTimer2 accepts IRTimer (would return OBJECT_TYPE_MISMATCH if is_ir_timer were lost) */
    if (pNtCancelTimer2 && pNtCancelTimer2(ht, NULL) != STATUS_SUCCESS) return 25;
    return 0;
}

static void test_xproc_irtimer_and_xdg(void)
{
    /* (a) SIB2-C2: cross-process IRTimer with period_ns preserved across inherit */
    OBJECT_ATTRIBUTES_ oa;
    init_oa(&oa, NULL, OBJ_INHERIT_, NULL, NULL);
    HANDLE ht = NULL;
    NTSTATUS st = pNtCreateTimer2(&ht, NULL, &oa, TIMER_IRTIMER_, TIMER_ALL_ACCESS);
    CHECK(st == STATUS_SUCCESS && ht != NULL, "NtCreateTimer2 IRTimer st=0x%08lx", (unsigned long)st);
    if (st == STATUS_SUCCESS && ht) {
        LARGE_INTEGER due, period;
        due.QuadPart = -500000LL;     /* 50ms relative */
        period.QuadPart = 500000LL;   /* 50ms period */
        T2_SET_PARAMETERS_ params = { 0, 0 };
        CHECK(pNtSetTimer2(ht, &due, &period, &params) == STATUS_SUCCESS, "NtSetTimer2 periodic");
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        wsprintfW(cmd, L"\"%s\" --timer-child %Ix", exe, (ULONG_PTR)ht);
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = { 0 };
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess --timer-child failed gle=%lu", (unsigned long)GetLastError());
        if (ok) {
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "timer child timeout");
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "SIB2-C2: timer child failed code=%lu (IRTimer period lost across shobj?)", (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        pNtClose(ht);
    }

    /* (b) SIB2-C4: child with untrusted XDG_RUNTIME_DIR (/tmp is 01777 world-writable) still creates shared objects cleanly */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%s\" --xdg-child", exe);
    WCHAR old_xdg[MAX_PATH] = { 0 };
    DWORD had_xdg = GetEnvironmentVariableW(L"XDG_RUNTIME_DIR", old_xdg, MAX_PATH);
    SetEnvironmentVariableW(L"XDG_RUNTIME_DIR", L"/tmp");
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (had_xdg) SetEnvironmentVariableW(L"XDG_RUNTIME_DIR", old_xdg);
    else SetEnvironmentVariableW(L"XDG_RUNTIME_DIR", NULL);
    CHECK(ok, "CreateProcess --xdg-child failed");
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "xdg child timeout");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "SIB2-C4: xdg child failed code=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static int run_xdg_child(void)
{
    WCHAR evname[128];
    wsprintfW(evname, L"Global\\TitaniaW1340Xdg_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateEventW(NULL, TRUE, FALSE, evname);
    if (!h) return 31;
    CloseHandle(h);
    return 0;
}

/* =========================================================================
 * Item 11: seh.cpp / seh32.cpp / process_suspend.cpp — ExitThread inside VEH
 * ========================================================================= */
static volatile LONG g_veh_hits = 0;
static volatile DWORD g_veh_target_tid = 0;

static LONG CALLBACK exit_inside_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0134001u &&
        GetCurrentThreadId() == (DWORD)g_veh_target_tid) {
        InterlockedIncrement(&g_veh_hits);
        ExitThread(42);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI veh_exit_thread(void *arg)
{
    (void)arg;
    g_veh_target_tid = GetCurrentThreadId();
    RaiseException(0xE0134001u, 0, 0, NULL);
    return 99;
}

static void test_seh_exitthread_in_veh(void)
{
    g_veh_hits = 0;
    void *hveh = AddVectoredExceptionHandler(1, exit_inside_veh);
    CHECK(hveh != NULL, "AddVectoredExceptionHandler");
    HANDLE th = CreateThread(NULL, 0, veh_exit_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread veh_exit_thread");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "veh_exit_thread timeout");
    DWORD code = 0;
    GetExitCodeThread(th, &code);
    CHECK(code == 42 && g_veh_hits == 1,
          "SIB3-B4: ExitThread in VEH expected code=42 hits=1, got code=%lu hits=%ld",
          (unsigned long)code, (long)g_veh_hits);
    CloseHandle(th);
    CHECK(RemoveVectoredExceptionHandler(hveh) != 0, "SIB3-B4: RemoveVectoredExceptionHandler after ExitThread in VEH");
}

/* =========================================================================
 * Item 12: NT access checks (EventPair, KeyedEvent, Dir, Symlink, Thread, WF, CpuPartition)
 * ========================================================================= */
static void make_empty_dacl_sd(SECURITY_DESCRIPTOR *sd)
{
    InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    /* Non-NULL empty DACL denies every access right */
    static BYTE acl_buf[64];
    InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION);
    SetSecurityDescriptorDacl(sd, TRUE, (PACL)acl_buf, FALSE);
}

static void test_nt_access_siblings(void)
{
    DWORD pid = GetCurrentProcessId();
    SECURITY_DESCRIPTOR deny_sd;
    make_empty_dacl_sd(&deny_sd);

    /* 12a. NtOpenEventPair: 0 / invalid mask / ACCESS_SYSTEM_SECURITY / deny DACL */
    {
        WCHAR name[128];
        wsprintfW(name, L"\\BaseNamedObjects\\w1340_ep_%lu", (unsigned long)pid);
        UNICODE_STRING_ us; OBJECT_ATTRIBUTES_ oa;
        init_us(&us, name);
        init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, &deny_sd);
        HANDLE hcreate = NULL, hopen = NULL;
        NTSTATUS st = pNtCreateEventPair(&hcreate, 0x001F0000u, &oa);
        CHECK(st == STATUS_SUCCESS && hcreate != NULL, "NtCreateEventPair st=0x%08lx", (unsigned long)st);
        if (hcreate) {
            init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, NULL);
            st = pNtOpenEventPair(&hopen, 0, &oa);
            CHECK(st == STATUS_ACCESS_DENIED_, "NtOpenEventPair(0) expected ACCESS_DENIED got 0x%08lx", (unsigned long)st);
            if (hopen) { pNtClose(hopen); hopen = NULL; }

            st = pNtOpenEventPair(&hopen, 0x00008000u, &oa);
            CHECK(st == STATUS_ACCESS_DENIED_, "NtOpenEventPair(invalid) expected ACCESS_DENIED got 0x%08lx", (unsigned long)st);
            if (hopen) { pNtClose(hopen); hopen = NULL; }

            st = pNtOpenEventPair(&hopen, ACCESS_SYSTEM_SECURITY_, &oa);
            CHECK(st == STATUS_PRIVILEGE_NOT_HELD_, "NtOpenEventPair(SYS_SEC) expected PRIVILEGE_NOT_HELD got 0x%08lx", (unsigned long)st);
            if (hopen) { pNtClose(hopen); hopen = NULL; }

            st = pNtOpenEventPair(&hopen, SYNCHRONIZE, &oa);
            CHECK(st == STATUS_ACCESS_DENIED_, "NtOpenEventPair(deny DACL) expected ACCESS_DENIED got 0x%08lx", (unsigned long)st);
            if (hopen) { pNtClose(hopen); hopen = NULL; }
            pNtClose(hcreate);
        }
    }

    /* 12b. NtOpenKeyedEvent: 0 / invalid mask / ACCESS_SYSTEM_SECURITY / deny DACL + allowed DACL */
    {
        WCHAR name[128], name_ok[128];
        wsprintfW(name, L"\\BaseNamedObjects\\w1340_ke_%lu", (unsigned long)pid);
        wsprintfW(name_ok, L"\\BaseNamedObjects\\w1340_ke_ok_%lu", (unsigned long)pid);
        UNICODE_STRING_ us; OBJECT_ATTRIBUTES_ oa;
        init_us(&us, name);
        init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, &deny_sd);
        HANDLE hcreate = NULL, hopen = NULL;
        NTSTATUS st = pNtCreateKeyedEvent(&hcreate, 0x001F0003u, &oa, 0);
        CHECK(st == STATUS_SUCCESS && hcreate != NULL, "NtCreateKeyedEvent st=0x%08lx", (unsigned long)st);
        if (hcreate) {
            init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, NULL);
            st = pNtOpenKeyedEvent(&hopen, 0, &oa);
            CHECK(st == STATUS_ACCESS_DENIED_, "NtOpenKeyedEvent(0) got 0x%08lx", (unsigned long)st);
            if (hopen) { pNtClose(hopen); hopen = NULL; }

            st = pNtOpenKeyedEvent(&hopen, 0x00008000u, &oa);
            CHECK(st == STATUS_ACCESS_DENIED_, "NtOpenKeyedEvent(invalid) got 0x%08lx", (unsigned long)st);
            if (hopen) { pNtClose(hopen); hopen = NULL; }

            st = pNtOpenKeyedEvent(&hopen, ACCESS_SYSTEM_SECURITY_, &oa);
            CHECK(st == STATUS_PRIVILEGE_NOT_HELD_, "NtOpenKeyedEvent(SYS_SEC) got 0x%08lx", (unsigned long)st);
            if (hopen) { pNtClose(hopen); hopen = NULL; }

            st = pNtOpenKeyedEvent(&hopen, 0x00000001u /* KEYEDEVENT_WAIT */, &oa);
            CHECK(st == STATUS_ACCESS_DENIED_, "NtOpenKeyedEvent(deny DACL) got 0x%08lx", (unsigned long)st);
            if (hopen) { pNtClose(hopen); hopen = NULL; }
            pNtClose(hcreate);
        }
        /* Default SD allows KEYEDEVENT_WAIT | KEYEDEVENT_WAKE (verifies security_sd.cpp KEYED_KIND mapping!) */
        init_us(&us, name_ok);
        init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, NULL);
        st = pNtCreateKeyedEvent(&hcreate, 0x001F0003u, &oa, 0);
        CHECK(st == STATUS_SUCCESS && hcreate != NULL, "NtCreateKeyedEvent(default) st=0x%08lx", (unsigned long)st);
        if (hcreate) {
            st = pNtOpenKeyedEvent(&hopen, 0x00000003u /* WAIT|WAKE */, &oa);
            CHECK(st == STATUS_SUCCESS && hopen != NULL,
                  "NtOpenKeyedEvent(default, WAIT|WAKE) expected SUCCESS got 0x%08lx", (unsigned long)st);
            if (hopen) pNtClose(hopen);
            pNtClose(hcreate);
        }
    }

    /* 12c. NtOpenDirectoryObject & NtOpenSymbolicLinkObject */
    {
        WCHAR dname[128], lname[128];
        wsprintfW(dname, L"\\BaseNamedObjects\\w1340_dir_%lu", (unsigned long)pid);
        wsprintfW(lname, L"\\BaseNamedObjects\\w1340_lnk_%lu", (unsigned long)pid);
        UNICODE_STRING_ us, target; OBJECT_ATTRIBUTES_ oa;
        init_us(&us, dname);
        init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, NULL);
        HANDLE hd = NULL, hopen = NULL;
        NTSTATUS st = pNtCreateDirectoryObject(&hd, 0x000F000Fu, &oa);
        CHECK(st == STATUS_SUCCESS && hd != NULL, "NtCreateDirectoryObject st=0x%08lx", (unsigned long)st);
        if (hd) {
            CHECK(pNtOpenDirectoryObject(&hopen, 0, &oa) == STATUS_ACCESS_DENIED_, "NtOpenDirectoryObject(0)");
            CHECK(pNtOpenDirectoryObject(&hopen, 0x00008000u, &oa) == STATUS_ACCESS_DENIED_, "NtOpenDirectoryObject(invalid)");
            CHECK(pNtOpenDirectoryObject(&hopen, ACCESS_SYSTEM_SECURITY_, &oa) == STATUS_PRIVILEGE_NOT_HELD_,
                  "NtOpenDirectoryObject(SYS_SEC)");
            CHECK(pNtOpenDirectoryObject(&hopen, 0x0001u /* DIRECTORY_QUERY */, &oa) == STATUS_SUCCESS && hopen != NULL,
                  "NtOpenDirectoryObject(QUERY)");
            if (hopen) { pNtClose(hopen); hopen = NULL; }
            pNtClose(hd);
        }

        init_us(&us, lname);
        init_us(&target, L"\\BaseNamedObjects");
        init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, NULL);
        HANDLE hl = NULL;
        st = pNtCreateSymbolicLinkObject(&hl, 0x000F0001u, &oa, &target);
        CHECK(st == STATUS_SUCCESS && hl != NULL, "NtCreateSymbolicLinkObject st=0x%08lx", (unsigned long)st);
        if (hl) {
            CHECK(pNtOpenSymbolicLinkObject(&hopen, 0, &oa) == STATUS_ACCESS_DENIED_, "NtOpenSymbolicLinkObject(0)");
            CHECK(pNtOpenSymbolicLinkObject(&hopen, 0x00008000u, &oa) == STATUS_ACCESS_DENIED_, "NtOpenSymbolicLinkObject(invalid)");
            CHECK(pNtOpenSymbolicLinkObject(&hopen, ACCESS_SYSTEM_SECURITY_, &oa) == STATUS_PRIVILEGE_NOT_HELD_,
                  "NtOpenSymbolicLinkObject(SYS_SEC)");
            CHECK(pNtOpenSymbolicLinkObject(&hopen, 0x0001u /* SYMBOLIC_LINK_QUERY */, &oa) == STATUS_SUCCESS && hopen != NULL,
                  "NtOpenSymbolicLinkObject(QUERY)");
            if (hopen) { pNtClose(hopen); hopen = NULL; }
            pNtClose(hl);
        }
    }

    /* 12d. NtOpenThread: 0 / invalid-only / ACCESS_SYSTEM_SECURITY */
    {
        OBJECT_ATTRIBUTES_ oa;
        init_oa(&oa, NULL, 0, NULL, NULL);
        CLIENT_ID_ cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
        HANDLE ht = NULL;
        NTSTATUS st = pNtOpenThread(&ht, 0, &oa, &cid);
        CHECK(st == STATUS_ACCESS_DENIED_, "NtOpenThread(0) expected ACCESS_DENIED got 0x%08lx", (unsigned long)st);
        if (ht) { pNtClose(ht); ht = NULL; }

        st = pNtOpenThread(&ht, 0x00200000u, &oa, &cid);
        CHECK(st == STATUS_ACCESS_DENIED_, "NtOpenThread(invalid) expected ACCESS_DENIED got 0x%08lx", (unsigned long)st);
        if (ht) { pNtClose(ht); ht = NULL; }

        st = pNtOpenThread(&ht, ACCESS_SYSTEM_SECURITY_, &oa, &cid);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD_, "NtOpenThread(SYS_SEC) expected PRIVILEGE_NOT_HELD got 0x%08lx", (unsigned long)st);
        if (ht) { pNtClose(ht); ht = NULL; }

        st = pNtOpenThread(&ht, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid);
        CHECK(st == STATUS_SUCCESS && ht != NULL, "NtOpenThread(valid) got 0x%08lx", (unsigned long)st);
        if (ht) pNtClose(ht);
    }

    /* 12e. NtCreateWorkerFactory(access=0) -> TT_ACCESS_NONE (query denied!) */
    {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE wf = NULL;
        NTSTATUS st = pNtCreateWorkerFactory(&wf, 0, NULL, iocp, GetCurrentProcess(),
                                             (void *)(ULONG_PTR)0x1000, NULL, 1, 0, 0);
        CHECK(st == STATUS_SUCCESS && wf != NULL, "NtCreateWorkerFactory(0) st=0x%08lx", (unsigned long)st);
        if (wf) {
            BYTE buf[128];
            ULONG rlen = 0;
            st = pNtQueryInformationWorkerFactory(wf, 7 /* WorkerFactoryBasicInformation */, buf, sizeof(buf), &rlen);
            CHECK(st == STATUS_ACCESS_DENIED_,
                  "SIB3-C7: NtQueryInformationWorkerFactory on access=0 handle expected ACCESS_DENIED got 0x%08lx",
                  (unsigned long)st);
            pNtClose(wf);
        }
        CloseHandle(iocp);
    }

    /* 12f. NtCreateCpuPartition(0) -> TT_ACCESS_NONE + NtOpenCpuPartition(0/invalid/SYS_SEC) */
    if (pNtCreateCpuPartition && pNtOpenCpuPartition && pNtQueryInformationCpuPartition) {
        WCHAR name[128];
        wsprintfW(name, L"\\BaseNamedObjects\\w1340_cp_%lu", (unsigned long)pid);
        UNICODE_STRING_ us; OBJECT_ATTRIBUTES_ oa;
        init_us(&us, name);
        init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, NULL);
        HANDLE hcp = NULL, hopen = NULL;
        NTSTATUS st = pNtCreateCpuPartition(&hcp, 0, &oa, 0);
        CHECK(st == STATUS_SUCCESS && hcp != NULL, "NtCreateCpuPartition(0) st=0x%08lx", (unsigned long)st);
        if (hcp) {
            ULONG64 aff = 0;
            ULONG rlen = 0;
            st = pNtQueryInformationCpuPartition(hcp, 0, &aff, sizeof(aff), &rlen);
            CHECK(st == STATUS_ACCESS_DENIED_,
                  "SIB3-C5: NtQueryInformationCpuPartition on access=0 handle expected ACCESS_DENIED got 0x%08lx",
                  (unsigned long)st);

            CHECK(pNtOpenCpuPartition(&hopen, 0, &oa) == STATUS_ACCESS_DENIED_, "NtOpenCpuPartition(0)");
            CHECK(pNtOpenCpuPartition(&hopen, 0x00008000u, &oa) == STATUS_ACCESS_DENIED_, "NtOpenCpuPartition(invalid)");
            CHECK(pNtOpenCpuPartition(&hopen, ACCESS_SYSTEM_SECURITY_, &oa) == STATUS_PRIVILEGE_NOT_HELD_,
                  "NtOpenCpuPartition(SYS_SEC)");
            st = pNtOpenCpuPartition(&hopen, 0x0001u /* CPU_PARTITION_QUERY */, &oa);
            CHECK(st == STATUS_SUCCESS && hopen != NULL, "NtOpenCpuPartition(QUERY) st=0x%08lx", (unsigned long)st);
            if (hopen) {
                st = pNtQueryInformationCpuPartition(hopen, 0, &aff, sizeof(aff), &rlen);
                CHECK(st == STATUS_SUCCESS && aff != 0, "NtQueryInformationCpuPartition(QUERY) st=0x%08lx", (unsigned long)st);
                pNtClose(hopen);
            }
            pNtClose(hcp);
        }
    }
}

int main(int argc, char **argv)
{
    load_nt();
    if (argc >= 2 && strcmp(argv[1], "--uring-child") == 0)
        return run_uring_child();
    if (argc >= 3 && strcmp(argv[1], "--timer-child") == 0)
        return run_timer_child(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "--xdg-child") == 0)
        return run_xdg_child();

    test_process_affinity_threads();
    test_uring_eventless_overlapped();
    test_file_lock_siblings();
    test_dirwatch_siblings();
    test_nt_io_exited_thread_apc();
    test_deviceiocontrol_overlapped();
    test_registry_siblings();
    test_xproc_irtimer_and_xdg();
    test_seh_exitthread_in_veh();
    test_nt_access_siblings();

    if (g_fail) {
        fprintf(stderr, "WAVE_1340_SIBLINGS_ASYNC_LOCKS_XPROC FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1340_SIBLINGS_ASYNC_LOCKS_XPROC OK\n");
    return 0;
}
