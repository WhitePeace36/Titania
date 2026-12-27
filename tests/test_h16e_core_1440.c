/* Regression tests for Hunt-16 Priority #3A Core Runtime fixes:
 *   H16E-1:       keyed_wait_slow heap-allocated waiter + UnwindUndo (fiber TerminateThread + SetThreadContext)
 *   H16E-2:       RtlUpdateClonedSRWLock & RtlUpdateClonedCriticalSection held state preservation
 *   H16E-3:       RtlRcuReadLock / RtlRcuReadUnlock / RtlRcuSynchronize 2-epoch grace period
 *   H16E-4:       Guest VM-tracked allocations for RtlQueryTagHeap, RtlRcuAllocate,
 *                 RtlAllocateActivationContextStack, RtlCommitDebugInfo, LdrCreateOutOfProcessImage
 *   H16E-5:       i386 fiber_park_sys32_after cross-thread fiber migration reclaim
 *   H16E-7:       RtlGetPersistedStateLocation >=4096-WCHAR no-OOB + NUL + pointer probes
 *   SIB-H16SA-12: tt_sa_copy single-snapshot SD in NtCreateDirectoryObjectEx,
 *                 NtCreateSymbolicLinkObject, NtCreateKeyedEvent
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        if (g_fails <= 40) { \
            printf("FAIL line %d: ", __LINE__); \
            printf(__VA_ARGS__); \
            printf("\n"); \
            fflush(stdout); \
        } \
    } \
} while (0)

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_TIMEOUT
#define STATUS_TIMEOUT ((NTSTATUS)0x00000102L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} MY_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    MY_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} MY_OBJECT_ATTRIBUTES;

typedef struct {
    ULONG NumberOfAllocations;
    ULONG NumberOfFrees;
    SIZE_T BytesAllocated;
} MY_RTL_HEAP_TAG_INFO;

typedef struct {
    PVOID Buffer;
    SIZE_T Size;
    SIZE_T ReservedForAllocatedSize;
    BYTE StaticBuffer[32];
} MY_RTL_BUFFER;

typedef struct {
    MY_RTL_BUFFER HeadersBuffer;
    HANDLE ProcessHandle;
    ULONGLONG DllHandle;
    ULONG Flags;
    ULONG Reserved;
} MY_LDR_OOP_IMAGE;

typedef NTSTATUS (WINAPI *fn_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, const MY_OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (WINAPI *fn_NtWaitForKeyedEvent)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *fn_NtReleaseKeyedEvent)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *fn_NtCreateDirectoryObjectEx)(HANDLE *, ACCESS_MASK, const MY_OBJECT_ATTRIBUTES *, HANDLE, ULONG);
typedef NTSTATUS (WINAPI *fn_NtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, const MY_OBJECT_ATTRIBUTES *, const MY_UNICODE_STRING *);
typedef NTSTATUS (WINAPI *fn_NtQuerySecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *fn_NtReadVirtualMemory)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *fn_NtClose)(HANDLE);
typedef void     (WINAPI *fn_RtlUpdateClonedSRWLock)(SRWLOCK *, ULONG);
typedef void     (WINAPI *fn_RtlUpdateClonedCriticalSection)(CRITICAL_SECTION *);
typedef void    *(WINAPI *fn_RtlRcuAllocate)(SIZE_T);
typedef void     (WINAPI *fn_RtlRcuFree)(void *);
typedef void    *(WINAPI *fn_RtlRcuReadLock)(void *);
typedef void     (WINAPI *fn_RtlRcuReadUnlock)(void *, void *);
typedef void     (WINAPI *fn_RtlRcuSynchronize)(void *);
typedef ULONG    (WINAPI *fn_RtlCreateTagHeap)(HANDLE, ULONG, const WCHAR *, const WCHAR *);
typedef WCHAR   *(WINAPI *fn_RtlQueryTagHeap)(HANDLE, ULONG, USHORT, BOOLEAN, MY_RTL_HEAP_TAG_INFO *);
typedef NTSTATUS (WINAPI *fn_RtlAllocateActivationContextStack)(void **);
typedef void     (WINAPI *fn_RtlFreeActivationContextStack)(void *);
typedef void    *(WINAPI *fn_RtlCommitDebugInfo)(void *, SIZE_T);
typedef void     (WINAPI *fn_RtlDeCommitDebugInfo)(void *, void *, SIZE_T);
typedef NTSTATUS (WINAPI *fn_LdrCreateOutOfProcessImage)(ULONG, HANDLE, ULONGLONG, MY_LDR_OOP_IMAGE *);
typedef void     (WINAPI *fn_LdrDestroyOutOfProcessImage)(MY_LDR_OOP_IMAGE *);
typedef NTSTATUS (WINAPI *fn_RtlGetPersistedStateLocation)(const WCHAR *, const WCHAR *, const WCHAR *, ULONG, WCHAR *, ULONG, ULONG *);

static fn_NtCreateKeyedEvent pNtCreateKeyedEvent;
static fn_NtWaitForKeyedEvent pNtWaitForKeyedEvent;
static fn_NtReleaseKeyedEvent pNtReleaseKeyedEvent;
static fn_NtCreateDirectoryObjectEx pNtCreateDirectoryObjectEx;
static fn_NtCreateSymbolicLinkObject pNtCreateSymbolicLinkObject;
static fn_NtQuerySecurityObject pNtQuerySecurityObject;
static fn_NtReadVirtualMemory pNtReadVirtualMemory;
static fn_NtClose pNtClose;
static fn_RtlUpdateClonedSRWLock pRtlUpdateClonedSRWLock;
static fn_RtlUpdateClonedCriticalSection pRtlUpdateClonedCriticalSection;
static fn_RtlRcuAllocate pRtlRcuAllocate;
static fn_RtlRcuFree pRtlRcuFree;
static fn_RtlRcuReadLock pRtlRcuReadLock;
static fn_RtlRcuReadUnlock pRtlRcuReadUnlock;
static fn_RtlRcuSynchronize pRtlRcuSynchronize;
static fn_RtlCreateTagHeap pRtlCreateTagHeap;
static fn_RtlQueryTagHeap pRtlQueryTagHeap;
static fn_RtlAllocateActivationContextStack pRtlAllocateActivationContextStack;
static fn_RtlFreeActivationContextStack pRtlFreeActivationContextStack;
static fn_RtlCommitDebugInfo pRtlCommitDebugInfo;
static fn_RtlDeCommitDebugInfo pRtlDeCommitDebugInfo;
static fn_LdrCreateOutOfProcessImage pLdrCreateOutOfProcessImage;
static fn_LdrDestroyOutOfProcessImage pLdrDestroyOutOfProcessImage;
static fn_RtlGetPersistedStateLocation pRtlGetPersistedStateLocation;

/* ================================================================== H16E-1 */
static HANDLE g_h16e1_ke;
static HANDLE g_h16e1_ready;
static LPVOID volatile g_h16e1_fiber;

static void WINAPI h16e1_fiber_entry(void *arg)
{
    (void)arg;
    SetEvent(g_h16e1_ready);
    pNtWaitForKeyedEvent(g_h16e1_ke, (void *)(uintptr_t)0x2000, FALSE, NULL);
    /* Should be terminated before returning */
    ExitThread(0);
}

static DWORD WINAPI h16e1_fiber_thread(void *arg)
{
    (void)arg;
    if (!ConvertThreadToFiber(NULL)) return 1;
    LPVOID f = CreateFiber(0, h16e1_fiber_entry, NULL);
    if (!f) return 2;
    g_h16e1_fiber = f;
    SwitchToFiber(f);
    return 0;
}

static CONTEXT __attribute__((aligned(16))) g_h16e1_ctx;
static volatile LONG g_h16e1_after_ok;
static HANDLE g_h16e1_ctx_ready;
static HANDLE g_h16e1_ctx_ke;

__attribute__((noinline)) static void h16e1_clobber_stack(void)
{
    volatile BYTE buf[4096];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = 0xDD;
}

static void h16e1_landed(void)
{
    h16e1_clobber_stack();
    LARGE_INTEGER z = { 0 };
    NTSTATUS st = pNtReleaseKeyedEvent(g_h16e1_ctx_ke, (void *)(uintptr_t)0x4000, FALSE, &z);
    if (st == STATUS_TIMEOUT) InterlockedExchange(&g_h16e1_after_ok, 1);
    ExitThread(0);
}

static DWORD WINAPI h16e1_setctx_thread(void *arg)
{
    (void)arg;
    LARGE_INTEGER to;
    to.QuadPart = -600000LL; /* 60 ms relative timeout */
    SetEvent(g_h16e1_ctx_ready);
    pNtWaitForKeyedEvent(g_h16e1_ctx_ke, (void *)(uintptr_t)0x4000, FALSE, &to);
    return 1;
}

static jmp_buf g_h16e1_jmp;
static volatile LONG g_h16e1_apc_ok;
static HANDLE g_h16e1_apc_ready;
static HANDLE g_h16e1_apc_ke;

static void CALLBACK h16e1_apc_longjmp(ULONG_PTR param)
{
    (void)param;
    longjmp(g_h16e1_jmp, 1);
}

static DWORD WINAPI h16e1_apc_thread(void *arg)
{
    (void)arg;
    if (setjmp(g_h16e1_jmp) == 0) {
        SetEvent(g_h16e1_apc_ready);
        pNtWaitForKeyedEvent(g_h16e1_apc_ke, (void *)(uintptr_t)0x5000, TRUE, NULL);
        return 1;
    }
    h16e1_clobber_stack();
    LARGE_INTEGER z = { 0 };
    NTSTATUS st = pNtReleaseKeyedEvent(g_h16e1_apc_ke, (void *)(uintptr_t)0x5000, FALSE, &z);
    if (st == STATUS_TIMEOUT) InterlockedExchange(&g_h16e1_apc_ok, 1);
    return 0;
}

static HANDLE g_h16e1_pair_ke;
static HANDLE g_h16e1_pair_ready;
static DWORD WINAPI h16e1_pair_waiter(void *arg)
{
    (void)arg;
    SetEvent(g_h16e1_pair_ready);
    NTSTATUS st = pNtWaitForKeyedEvent(g_h16e1_pair_ke, (void *)(uintptr_t)0x6000, FALSE, NULL);
    return (DWORD)st;
}

static void test_h16e1_keyed_event(void)
{
    /* 1a: Fiber-stack TerminateThread + DeleteFiber must unlink/free waiter node without UAF */
    g_h16e1_ke = NULL;
    NTSTATUS st = pNtCreateKeyedEvent(&g_h16e1_ke, 0x001F0003u, NULL, 0);
    CHECK(st == STATUS_SUCCESS && g_h16e1_ke != NULL, "H16E-1a NtCreateKeyedEvent st=0x%lx", (unsigned long)st);
    g_h16e1_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_h16e1_fiber = NULL;
    HANDLE th = CreateThread(NULL, 0, h16e1_fiber_thread, NULL, 0, NULL);
    CHECK(th != NULL, "H16E-1a CreateThread");
    CHECK(WaitForSingleObject(g_h16e1_ready, 5000) == WAIT_OBJECT_0, "H16E-1a ready");
    Sleep(20);
    CHECK(TerminateThread(th, 0), "H16E-1a TerminateThread");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H16E-1a wait terminated");
    CloseHandle(th);
    CloseHandle(g_h16e1_ready);
    if (g_h16e1_fiber) DeleteFiber(g_h16e1_fiber);
    /* Traverse the bucket after fiber stack is unmapped */
    LARGE_INTEGER z = { 0 };
    st = pNtReleaseKeyedEvent(g_h16e1_ke, (void *)(uintptr_t)0x2000, FALSE, &z);
    CHECK(st == STATUS_TIMEOUT, "H16E-1a release after fiber TerminateThread+DeleteFiber st=0x%lx", (unsigned long)st);
    pNtClose(g_h16e1_ke);

    /* 1b: Deferred SetThreadContext during NtWaitForKeyedEvent */
    g_h16e1_ctx_ke = NULL;
    st = pNtCreateKeyedEvent(&g_h16e1_ctx_ke, 0x001F0003u, NULL, 0);
    CHECK(st == STATUS_SUCCESS && g_h16e1_ctx_ke != NULL, "H16E-1b NtCreateKeyedEvent st=0x%lx", (unsigned long)st);
    g_h16e1_ctx_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_h16e1_after_ok = 0;
    th = CreateThread(NULL, 0, h16e1_setctx_thread, NULL, 0, NULL);
    CHECK(th != NULL, "H16E-1b CreateThread");
    CHECK(WaitForSingleObject(g_h16e1_ctx_ready, 5000) == WAIT_OBJECT_0, "H16E-1b ready");
    Sleep(15);
    CHECK(SuspendThread(th) != (DWORD)-1, "H16E-1b SuspendThread");
    memset(&g_h16e1_ctx, 0, sizeof(g_h16e1_ctx));
    g_h16e1_ctx.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(th, &g_h16e1_ctx), "H16E-1b GetThreadContext");
#ifdef _WIN64
    g_h16e1_ctx.Rip = (ULONG_PTR)h16e1_landed;
    g_h16e1_ctx.Rsp = ((g_h16e1_ctx.Rsp - 0x100) & ~(ULONG_PTR)15) - sizeof(void *);
#else
    g_h16e1_ctx.Eip = (ULONG_PTR)h16e1_landed;
    g_h16e1_ctx.Esp = ((g_h16e1_ctx.Esp - 0x100) & ~(ULONG_PTR)15) - sizeof(void *);
#endif
    CHECK(SetThreadContext(th, &g_h16e1_ctx), "H16E-1b SetThreadContext");
    CHECK(ResumeThread(th) != (DWORD)-1, "H16E-1b ResumeThread");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H16E-1b thread finished");
    CHECK(g_h16e1_after_ok == 1, "H16E-1b post-redirect NtReleaseKeyedEvent must return STATUS_TIMEOUT without UAF");
    CloseHandle(th);
    CloseHandle(g_h16e1_ctx_ready);
    pNtClose(g_h16e1_ctx_ke);

    /* 1c: Alertable NtWaitForKeyedEvent + QueueUserAPC longjmp unwind */
    g_h16e1_apc_ke = NULL;
    st = pNtCreateKeyedEvent(&g_h16e1_apc_ke, 0x001F0003u, NULL, 0);
    CHECK(st == STATUS_SUCCESS && g_h16e1_apc_ke != NULL, "H16E-1c-apc NtCreateKeyedEvent");
    g_h16e1_apc_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_h16e1_apc_ok = 0;
    th = CreateThread(NULL, 0, h16e1_apc_thread, NULL, 0, NULL);
    CHECK(th != NULL, "H16E-1c-apc CreateThread");
    CHECK(WaitForSingleObject(g_h16e1_apc_ready, 5000) == WAIT_OBJECT_0, "H16E-1c-apc ready");
    Sleep(15);
    CHECK(QueueUserAPC(h16e1_apc_longjmp, th, 0) != 0, "H16E-1c-apc QueueUserAPC");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H16E-1c-apc thread finished");
    CHECK(g_h16e1_apc_ok == 1, "H16E-1c-apc post-longjmp NtReleaseKeyedEvent must return STATUS_TIMEOUT");
    CloseHandle(th);
    CloseHandle(g_h16e1_apc_ready);
    pNtClose(g_h16e1_apc_ke);

    /* 1c: Normal waiter/releaser handshake still succeeds */
    g_h16e1_pair_ke = NULL;
    st = pNtCreateKeyedEvent(&g_h16e1_pair_ke, 0x001F0003u, NULL, 0);
    CHECK(st == STATUS_SUCCESS && g_h16e1_pair_ke != NULL, "H16E-1c NtCreateKeyedEvent");
    g_h16e1_pair_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    th = CreateThread(NULL, 0, h16e1_pair_waiter, NULL, 0, NULL);
    CHECK(WaitForSingleObject(g_h16e1_pair_ready, 5000) == WAIT_OBJECT_0, "H16E-1c ready");
    st = pNtReleaseKeyedEvent(g_h16e1_pair_ke, (void *)(uintptr_t)0x6000, FALSE, NULL);
    CHECK(st == STATUS_SUCCESS, "H16E-1c release st=0x%lx", (unsigned long)st);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H16E-1c waiter join");
    DWORD ec = 1;
    GetExitCodeThread(th, &ec);
    CHECK(ec == (DWORD)STATUS_SUCCESS, "H16E-1c waiter ec=0x%lx", (unsigned long)ec);
    CloseHandle(th);
    CloseHandle(g_h16e1_pair_ready);
    pNtClose(g_h16e1_pair_ke);
}

/* ================================================================== H16E-2 */
static DWORD WINAPI h16e2_try_enter_cs(void *arg)
{
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)arg;
    if (TryEnterCriticalSection(cs)) {
        LeaveCriticalSection(cs);
        return 1;
    }
    return 0;
}

static void test_h16e2_cloned_locks(void)
{
    /* 2a: RtlUpdateClonedSRWLock(shared=1) -> held shared by 1 reader */
    SRWLOCK srw = SRWLOCK_INIT;
    pRtlUpdateClonedSRWLock(&srw, 1);
    CHECK(!TryAcquireSRWLockExclusive(&srw), "H16E-2a cloned shared SRW must reject exclusive");
    CHECK(TryAcquireSRWLockShared(&srw), "H16E-2a cloned shared SRW must allow 2nd shared");
    ReleaseSRWLockShared(&srw);
    ReleaseSRWLockShared(&srw);
    CHECK(TryAcquireSRWLockExclusive(&srw), "H16E-2a SRW after releasing both shared must allow exclusive (no underflow)");
    ReleaseSRWLockExclusive(&srw);

    /* 2b: RtlUpdateClonedSRWLock(shared=0) -> held exclusive */
    srw = (SRWLOCK)SRWLOCK_INIT;
    pRtlUpdateClonedSRWLock(&srw, 0);
    CHECK(!TryAcquireSRWLockExclusive(&srw), "H16E-2b cloned exclusive SRW must reject exclusive");
    CHECK(!TryAcquireSRWLockShared(&srw), "H16E-2b cloned exclusive SRW must reject shared");
    ReleaseSRWLockExclusive(&srw);
    CHECK(TryAcquireSRWLockExclusive(&srw), "H16E-2b SRW after ReleaseExclusive must be free");
    ReleaseSRWLockExclusive(&srw);

    /* 2c: RtlUpdateClonedCriticalSection -> held once by current thread, preserving SpinCount */
    CRITICAL_SECTION cs;
    InitializeCriticalSectionAndSpinCount(&cs, 1234);
    pRtlUpdateClonedCriticalSection(&cs);
    CHECK(cs.RecursionCount == 1, "H16E-2c RecursionCount=%ld (expected 1)", (long)cs.RecursionCount);
    CHECK(cs.LockCount == -2, "H16E-2c LockCount=%ld (expected -2)", (long)cs.LockCount);
    CHECK(cs.OwningThread == (HANDLE)(uintptr_t)GetCurrentThreadId(), "H16E-2c OwningThread mismatch");
    CHECK((cs.SpinCount & 0xFFFFFFu) == 1234u, "H16E-2c SpinCount=%lu (expected 1234)", (unsigned long)cs.SpinCount);

    /* Another thread must see it locked */
    HANDLE th = CreateThread(NULL, 0, h16e2_try_enter_cs, &cs, 0, NULL);
    WaitForSingleObject(th, 5000);
    DWORD entered = 99;
    GetExitCodeThread(th, &entered);
    CloseHandle(th);
    CHECK(entered == 0, "H16E-2c peer TryEnterCriticalSection must fail while cloned CS held (got %lu)", (unsigned long)entered);

    /* Leave once -> RecursionCount becomes 0 and peer can now enter */
    LeaveCriticalSection(&cs);
    CHECK(cs.RecursionCount == 0, "H16E-2c RecursionCount after Leave=%ld (expected 0)", (long)cs.RecursionCount);
    th = CreateThread(NULL, 0, h16e2_try_enter_cs, &cs, 0, NULL);
    WaitForSingleObject(th, 5000);
    entered = 99;
    GetExitCodeThread(th, &entered);
    CloseHandle(th);
    CHECK(entered == 1, "H16E-2c peer TryEnterCriticalSection must succeed after Leave (got %lu)", (unsigned long)entered);
    DeleteCriticalSection(&cs);
}

/* ================================================================== H16E-3 */
static int g_rcu_domain_anchor;
static HANDLE g_rcu_reader_in;
static HANDLE g_rcu_reader_go;
static HANDLE g_rcu_sync_done;
static volatile LONG g_rcu_synced;

static DWORD WINAPI h16e3_reader(void *arg)
{
    void *dom = arg;
    void *tok1 = pRtlRcuReadLock(dom);
    void *tok2 = pRtlRcuReadLock(dom); /* nested read lock */
    SetEvent(g_rcu_reader_in);
    WaitForSingleObject(g_rcu_reader_go, 5000);
    pRtlRcuReadUnlock(dom, tok2);
    pRtlRcuReadUnlock(dom, tok1);
    return 0;
}

static DWORD WINAPI h16e3_syncer(void *arg)
{
    pRtlRcuSynchronize(arg);
    InterlockedExchange(&g_rcu_synced, 1);
    SetEvent(g_rcu_sync_done);
    return 0;
}

static void test_h16e3_rcu(void)
{
    for (int round = 0; round < 3; round++) {
        g_rcu_reader_in = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_rcu_reader_go = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_rcu_sync_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_rcu_synced = 0;

        HANDLE rth = CreateThread(NULL, 0, h16e3_reader, &g_rcu_domain_anchor, 0, NULL);
        CHECK(WaitForSingleObject(g_rcu_reader_in, 5000) == WAIT_OBJECT_0, "H16E-3 round %d reader in", round);

        HANDLE sth = CreateThread(NULL, 0, h16e3_syncer, &g_rcu_domain_anchor, 0, NULL);
        DWORD wr = WaitForSingleObject(g_rcu_sync_done, 60);
        CHECK(wr == WAIT_TIMEOUT && g_rcu_synced == 0,
              "H16E-3 round %d RtlRcuSynchronize returned while reader active (wr=%lu synced=%ld)",
              round, (unsigned long)wr, (long)g_rcu_synced);

        SetEvent(g_rcu_reader_go);
        CHECK(WaitForSingleObject(g_rcu_sync_done, 5000) == WAIT_OBJECT_0 && g_rcu_synced == 1,
              "H16E-3 round %d RtlRcuSynchronize must finish after reader unlocks", round);

        WaitForSingleObject(rth, 5000);
        WaitForSingleObject(sth, 5000);
        CloseHandle(rth);
        CloseHandle(sth);
        CloseHandle(g_rcu_reader_in);
        CloseHandle(g_rcu_reader_go);
        CloseHandle(g_rcu_sync_done);
    }

    /* R1 review regression: terminating W1 while blocked in RtlRcuSynchronize must NOT allow
     * W2 to flip past R1's unfinished epoch and return while R1 still holds the read lock. */
    g_rcu_reader_in = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_rcu_reader_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_rcu_sync_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_rcu_synced = 0;

    HANDLE r1 = CreateThread(NULL, 0, h16e3_reader, &g_rcu_domain_anchor, 0, NULL);
    CHECK(WaitForSingleObject(g_rcu_reader_in, 5000) == WAIT_OBJECT_0, "H16E-3-term R1 in");

    HANDLE w1 = CreateThread(NULL, 0, h16e3_syncer, &g_rcu_domain_anchor, 0, NULL);
    CHECK(WaitForSingleObject(g_rcu_sync_done, 40) == WAIT_TIMEOUT && g_rcu_synced == 0,
          "H16E-3-term W1 must block while R1 active");
    CHECK(TerminateThread(w1, 0), "H16E-3-term TerminateThread(W1)");
    CHECK(WaitForSingleObject(w1, 5000) == WAIT_OBJECT_0, "H16E-3-term join W1");
    CloseHandle(w1);

    HANDLE w2 = CreateThread(NULL, 0, h16e3_syncer, &g_rcu_domain_anchor, 0, NULL);
    DWORD wr2 = WaitForSingleObject(g_rcu_sync_done, 60);
    CHECK(wr2 == WAIT_TIMEOUT && g_rcu_synced == 0,
          "H16E-3-term W2 bypassed unfinished epoch after W1 TerminateThread (wr=%lu synced=%ld)",
          (unsigned long)wr2, (long)g_rcu_synced);

    SetEvent(g_rcu_reader_go);
    CHECK(WaitForSingleObject(g_rcu_sync_done, 5000) == WAIT_OBJECT_0 && g_rcu_synced == 1,
          "H16E-3-term W2 must complete after R1 unlocks");
    WaitForSingleObject(r1, 5000);
    WaitForSingleObject(w2, 5000);
    CloseHandle(r1);
    CloseHandle(w2);
    CloseHandle(g_rcu_reader_in);
    CloseHandle(g_rcu_reader_go);
    CloseHandle(g_rcu_sync_done);
}

/* ================================================================== H16E-4 */
static void check_guest_ptr(void *p, const char *what, SIZE_T min_sz)
{
    CHECK(p != NULL, "H16E-4 %s returned NULL", what);
    if (!p) return;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T q = VirtualQuery(p, &mbi, sizeof(mbi));
    CHECK(q != 0 && mbi.State == MEM_COMMIT,
          "H16E-4 %s ptr=%p VirtualQuery failed (q=%lu state=0x%lx)",
          what, p, (unsigned long)q, (unsigned long)mbi.State);
    SIZE_T hsz = HeapSize(GetProcessHeap(), 0, p);
    CHECK(hsz != (SIZE_T)-1 && hsz >= min_sz,
          "H16E-4 %s ptr=%p not in guest process heap (HeapSize=%lu min=%lu)",
          what, p, (unsigned long)hsz, (unsigned long)min_sz);
    BYTE b = 0;
    SIZE_T got = 0;
    NTSTATUS st = pNtReadVirtualMemory(GetCurrentProcess(), p, &b, 1, &got);
    CHECK(st == STATUS_SUCCESS && got == 1,
          "H16E-4 %s ptr=%p NtReadVirtualMemory st=0x%lx got=%lu",
          what, p, (unsigned long)st, (unsigned long)got);
}

static void test_h16e4_guest_ptrs(void)
{
    /* 1. RtlCreateTagHeap / RtlQueryTagHeap */
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "H16E-4 HeapCreate");
    ULONG tag = pRtlCreateTagHeap(h, 0, L"H16_", L"Alpha\0Beta\0");
    CHECK(tag != 0, "H16E-4 RtlCreateTagHeap");
    MY_RTL_HEAP_TAG_INFO ti = { 0 };
    WCHAR *tn = pRtlQueryTagHeap(h, 0, (USHORT)(tag >> 18), FALSE, &ti);
    check_guest_ptr(tn, "RtlQueryTagHeap", 25 * sizeof(WCHAR));
    if (tn) CHECK(wcscmp(tn, L"H16_Alpha") == 0, "H16E-4 RtlQueryTagHeap name mismatch");
    CHECK(HeapDestroy(h), "H16E-4 HeapDestroy");

    /* 2. RtlRcuAllocate / RtlRcuFree (small + >128 KiB glibc mmap threshold) */
    void *rcu_p = pRtlRcuAllocate(64);
    check_guest_ptr(rcu_p, "RtlRcuAllocate(64)", 64);
    pRtlRcuFree(rcu_p);
    void *rcu_big = pRtlRcuAllocate(256 * 1024);
    check_guest_ptr(rcu_big, "RtlRcuAllocate(256K)", 256 * 1024);
    pRtlRcuFree(rcu_big);

    /* 3. RtlAllocateActivationContextStack + probe */
    void *acs = NULL;
    NTSTATUS st = pRtlAllocateActivationContextStack(&acs);
    CHECK(st == STATUS_SUCCESS, "H16E-4 RtlAllocateActivationContextStack st=0x%lx", (unsigned long)st);
    check_guest_ptr(acs, "RtlAllocateActivationContextStack", 64);
    if (acs && pRtlFreeActivationContextStack) pRtlFreeActivationContextStack(acs);
    st = pRtlAllocateActivationContextStack((void **)(uintptr_t)0x10);
    CHECK(st == STATUS_ACCESS_VIOLATION, "H16E-4 RtlAllocateActivationContextStack bad ptr st=0x%lx", (unsigned long)st);

    /* 4. RtlCommitDebugInfo / RtlDeCommitDebugInfo (small + >128 KiB) */
    void *dbg = pRtlCommitDebugInfo(NULL, 128);
    check_guest_ptr(dbg, "RtlCommitDebugInfo(128)", 128);
    pRtlDeCommitDebugInfo(NULL, dbg, 128);
    void *dbg_big = pRtlCommitDebugInfo(NULL, 256 * 1024);
    check_guest_ptr(dbg_big, "RtlCommitDebugInfo(256K)", 256 * 1024);
    pRtlDeCommitDebugInfo(NULL, dbg_big, 256 * 1024);

    /* 5. LdrCreateOutOfProcessImage / LdrDestroyOutOfProcessImage */
    MY_LDR_OOP_IMAGE oop;
    memset(&oop, 0, sizeof(oop));
    HMODULE self = GetModuleHandleW(NULL);
    st = pLdrCreateOutOfProcessImage(0, GetCurrentProcess(), (ULONGLONG)(uintptr_t)self, &oop);
    CHECK(st == STATUS_SUCCESS, "H16E-4 LdrCreateOutOfProcessImage st=0x%lx", (unsigned long)st);
    check_guest_ptr(oop.HeadersBuffer.Buffer, "LdrCreateOutOfProcessImage", 64);
    pLdrDestroyOutOfProcessImage(&oop);
}

/* ================================================================== H16E-5 */
static LPVOID volatile g_mig_f1;
static LPVOID volatile g_mig_f2;
static LPVOID volatile g_mig_t1_main;
static LPVOID volatile g_mig_t2_main;
static HANDLE g_mig_ev1, g_mig_ev2;
static volatile LONG g_mig_steps;

static void WINAPI h16e5_fiber1(void *arg)
{
    (void)arg;
    /* Step 1: runs on T1, switches back to T1 main */
    InterlockedIncrement(&g_mig_steps);
    SwitchToFiber(g_mig_t1_main);
    /* Step 3: resumed on T2 (cross-thread migration!), switches back to T2 main */
    InterlockedIncrement(&g_mig_steps);
    SwitchToFiber(g_mig_t2_main);
}

static void WINAPI h16e5_fiber2(void *arg)
{
    (void)arg;
    InterlockedIncrement(&g_mig_steps);
    SwitchToFiber(g_mig_t2_main);
    InterlockedIncrement(&g_mig_steps);
    SwitchToFiber(g_mig_t1_main);
}

static DWORD WINAPI h16e5_t2(void *arg)
{
    (void)arg;
    g_mig_t2_main = ConvertThreadToFiber(NULL);
    g_mig_f2 = CreateFiber(0, h16e5_fiber2, NULL);
    SwitchToFiber(g_mig_f2); /* parks f2 on T2 */
    SetEvent(g_mig_ev1);
    WaitForSingleObject(g_mig_ev2, 5000);
    /* Resume f1 (parked on T1) on T2! */
    SwitchToFiber(g_mig_f1);
    ConvertFiberToThread();
    return 0;
}

static void test_h16e5_fiber_migration(void)
{
    g_mig_steps = 0;
    g_mig_ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mig_ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mig_t1_main = ConvertThreadToFiber(NULL);
    g_mig_f1 = CreateFiber(0, h16e5_fiber1, NULL);
    SwitchToFiber(g_mig_f1); /* parks f1 on T1 */

    HANDLE t2 = CreateThread(NULL, 0, h16e5_t2, NULL, 0, NULL);
    WaitForSingleObject(g_mig_ev1, 5000);
    /* Resume f2 (parked on T2) on T1 while T2 resumes f1 (parked on T1) on T2 */
    SetEvent(g_mig_ev2);
    SwitchToFiber(g_mig_f2);
    WaitForSingleObject(t2, 5000);
    CloseHandle(t2);
    DeleteFiber(g_mig_f1);
    DeleteFiber(g_mig_f2);
    ConvertFiberToThread();
    CloseHandle(g_mig_ev1);
    CloseHandle(g_mig_ev2);
    CHECK(g_mig_steps == 4, "H16E-5 fiber migration steps=%ld (expected 4)", (long)g_mig_steps);
}

/* ================================================================== H16E-7 */
static void test_h16e7_persisted_state(void)
{
    /* 4096 non-NUL WCHARs ending right at a PAGE_NOACCESS guard page:
     * H19A-8 (74d416781) lifted the artificial 4096-WCHAR cap to Win11's 32768 UNICODE_STRING bound,
     * so scanning past 4096 must catch the PAGE_NOACCESS fault and return STATUS_ACCESS_VIOLATION. */
    BYTE *reg = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(reg != NULL, "H16E-7 VirtualAlloc reserve");
    void *committed = VirtualAlloc(reg, 2 * 4096, MEM_COMMIT, PAGE_READWRITE);
    CHECK(committed == reg, "H16E-7 VirtualAlloc commit");
    WCHAR *def_path = (WCHAR *)reg;
    for (int i = 0; i < 4096; i++) def_path[i] = L'A';

    WCHAR *out = (WCHAR *)calloc(5002, sizeof(WCHAR));
    for (int i = 0; i < 5002; i++) out[i] = 0x5555;
    ULONG req = 0;
    NTSTATUS st = pRtlGetPersistedStateLocation(L"SrcId", NULL, def_path, 0, out, 4097 * sizeof(WCHAR), &req);
    CHECK(st == STATUS_ACCESS_VIOLATION, "H16E-7 4096 non-NUL -> AV st=0x%lx", (unsigned long)st);
    VirtualFree(reg, 0, MEM_RELEASE);

    /* 5000 NUL-terminated WCHARs (> old 4096 cap) ending flush against PAGE_NOACCESS -> STATUS_SUCCESS */
    BYTE *reg5k = (BYTE *)VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(reg5k != NULL, "H16E-7 VirtualAlloc 5k reserve");
    if (reg5k && VirtualAlloc(reg5k, 3 * 4096, MEM_COMMIT, PAGE_READWRITE) == reg5k) {
        WCHAR *p5k = (WCHAR *)(reg5k + 3 * 4096) - 5001;
        for (int i = 0; i < 5000; i++) p5k[i] = L'A';
        p5k[5000] = 0;
        req = 0;
        st = pRtlGetPersistedStateLocation(L"SrcId", NULL, p5k, 0, out, 5001 * sizeof(WCHAR), &req);
        CHECK(st == STATUS_SUCCESS, "H16E-7 5000-WCHAR st=0x%lx", (unsigned long)st);
        CHECK(req == 5001 * sizeof(WCHAR), "H16E-7 5000-WCHAR req=%lu (expected %lu)", (unsigned long)req, (unsigned long)(5001 * sizeof(WCHAR)));
        CHECK(out[0] == L'A' && out[4999] == L'A' && out[5000] == 0,
              "H16E-7 5000-WCHAR content/NUL mismatch out[4999]=0x%x out[5000]=0x%x", (unsigned)out[4999], (unsigned)out[5000]);
    }
    if (reg5k) VirtualFree(reg5k, 0, MEM_RELEASE);

    /* 32768 non-NUL WCHARs (>= UNICODE_STRING 32768-WCHAR bound) -> STATUS_INVALID_PARAMETER */
    WCHAR *p32k = (WCHAR *)malloc(32769 * sizeof(WCHAR));
    if (p32k) {
        for (int i = 0; i < 32768; i++) p32k[i] = L'B';
        p32k[32768] = 0;
        req = 0;
        st = pRtlGetPersistedStateLocation(L"SrcId", NULL, p32k, 0, out, 5001 * sizeof(WCHAR), &req);
        CHECK(st == STATUS_INVALID_PARAMETER, "H16E-7 32768 non-NUL -> STATUS_INVALID_PARAMETER st=0x%lx", (unsigned long)st);
        free(p32k);
    }
    free(out);

    /* Unprobed guest pointers must return STATUS_ACCESS_VIOLATION, never crash */
    WCHAR small[64];
    st = pRtlGetPersistedStateLocation(L"SrcId", NULL, (const WCHAR *)(uintptr_t)0x10, 0, small, sizeof(small), &req);
    CHECK(st == STATUS_ACCESS_VIOLATION, "H16E-7 bad def_path st=0x%lx", (unsigned long)st);
    st = pRtlGetPersistedStateLocation(L"SrcId", NULL, L"C:\\OK", 0, small, sizeof(small), (ULONG *)(uintptr_t)0x10);
    CHECK(st == STATUS_ACCESS_VIOLATION, "H16E-7 bad req_bytes st=0x%lx", (unsigned long)st);
    st = pRtlGetPersistedStateLocation(L"SrcId", NULL, L"C:\\OK", 0, (WCHAR *)(uintptr_t)0x10, 64, &req);
    CHECK(st == STATUS_ACCESS_VIOLATION, "H16E-7 bad out_buf st=0x%lx", (unsigned long)st);

    /* Normal short path */
    req = 0;
    st = pRtlGetPersistedStateLocation(L"SrcId", NULL, L"C:\\OK", 0, small, sizeof(small), &req);
    CHECK(st == STATUS_SUCCESS && req == 12 && wcscmp(small, L"C:\\OK") == 0,
          "H16E-7 normal st=0x%lx req=%lu", (unsigned long)st, (unsigned long)req);
}

/* ================================================================== SIB-H16SA-12 */
static volatile BYTE *g_sa_flip_byte;
static volatile LONG g_sa_flip_stop;

static DWORD WINAPI sib_sa_flipper(void *arg)
{
    (void)arg;
    for (unsigned n = 0; !g_sa_flip_stop; n++) {
        *g_sa_flip_byte = 99; /* invalid ACL revision */
        for (unsigned i = n & 7; i; i--) YieldProcessor();
        *g_sa_flip_byte = ACL_REVISION;
        for (unsigned i = (n >> 3) & 7; i; i--) YieldProcessor();
    }
    *g_sa_flip_byte = ACL_REVISION;
    return 0;
}

static int check_handle_dacl_not_empty(HANDLE h, const char *what)
{
    BYTE buf[512];
    ULONG need = 0;
    NTSTATUS st = pNtQuerySecurityObject(h, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)buf, sizeof(buf), &need);
    if (st != STATUS_SUCCESS) return 0;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)buf, &present, &dacl, &defaulted)) return 0;
    /* If tt_sa_check saw valid ACL_REVISION=2 and then tt_sa_build_sd_for_type/tt_object_created
     * re-read mutated ACL_REVISION=99, creation_sd substitutes an empty nobody-DACL (AceCount == 0)! */
    if (!present || !dacl || dacl->AceCount == 0) {
        CHECK(0, "SIB-H16SA-12 %s TOCTOU produced empty nobody-DACL (present=%d dacl=%p aces=%u)",
              what, (int)present, (void *)dacl, dacl ? (unsigned)dacl->AceCount : 0u);
        return 0;
    }
    return 1;
}

static void test_sib_h16sa12_sa_toctou(void)
{
    static const BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1 };
    BYTE acl_buf[64];
    memset(acl_buf, 0, sizeof(acl_buf));
    ACL *dacl = (ACL *)acl_buf;
    dacl->AclRevision = ACL_REVISION;
    dacl->AclSize = 28;
    dacl->AceCount = 1;
    /* ACCESS_ALLOWED_ACE: type=0, flags=0, size=20, mask=GENERIC_ALL, sid=Everyone */
    acl_buf[8] = 0; acl_buf[9] = 0;
    WORD ace_sz = 20; DWORD mask = GENERIC_ALL;
    memcpy(acl_buf + 10, &ace_sz, 2);
    memcpy(acl_buf + 12, &mask, 4);
    memcpy(acl_buf + 16, everyone, 12);

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE);

    g_sa_flip_byte = &dacl->AclRevision;
    g_sa_flip_stop = 0;
    HANDLE fl = CreateThread(NULL, 0, sib_sa_flipper, NULL, 0, NULL);

    /* 1. NtCreateDirectoryObjectEx */
    ULONGLONG end = GetTickCount64() + 80;
    int ok_dir = 0;
    while (GetTickCount64() < end) {
        MY_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, NULL, 0, &sd, NULL };
        HANDLE h = NULL;
        NTSTATUS st = pNtCreateDirectoryObjectEx(&h, 0x000F000Fu | READ_CONTROL, &oa, NULL, 0);
        if (st == STATUS_SUCCESS && h) {
            ok_dir++;
            if (!check_handle_dacl_not_empty(h, "NtCreateDirectoryObjectEx")) { pNtClose(h); break; }
            pNtClose(h);
        }
    }

    /* 2. NtCreateSymbolicLinkObject */
    WCHAR tgt_buf[] = L"\\Device\\Null";
    MY_UNICODE_STRING tgt = { (USHORT)(wcslen(tgt_buf) * 2), (USHORT)(sizeof(tgt_buf)), tgt_buf };
    end = GetTickCount64() + 80;
    int ok_sym = 0;
    while (GetTickCount64() < end) {
        MY_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, NULL, 0, &sd, NULL };
        HANDLE h = NULL;
        NTSTATUS st = pNtCreateSymbolicLinkObject(&h, 0x000F0001u | READ_CONTROL, &oa, &tgt);
        if (st == STATUS_SUCCESS && h) {
            ok_sym++;
            if (!check_handle_dacl_not_empty(h, "NtCreateSymbolicLinkObject")) { pNtClose(h); break; }
            pNtClose(h);
        }
    }

    /* 3. NtCreateKeyedEvent */
    end = GetTickCount64() + 80;
    int ok_ke = 0;
    while (GetTickCount64() < end) {
        MY_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, NULL, 0, &sd, NULL };
        HANDLE h = NULL;
        NTSTATUS st = pNtCreateKeyedEvent(&h, 0x001F0003u, &oa, 0);
        if (st == STATUS_SUCCESS && h) {
            ok_ke++;
            if (!check_handle_dacl_not_empty(h, "NtCreateKeyedEvent")) { pNtClose(h); break; }
            pNtClose(h);
        }
    }

    g_sa_flip_stop = 1;
    WaitForSingleObject(fl, 5000);
    CloseHandle(fl);
    CHECK(ok_dir > 0 && ok_sym > 0 && ok_ke > 0,
          "SIB-H16SA-12 expected >=1 creation each (dir=%d sym=%d ke=%d)", ok_dir, ok_sym, ok_ke);
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtCreateKeyedEvent = (fn_NtCreateKeyedEvent)(void *)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtWaitForKeyedEvent = (fn_NtWaitForKeyedEvent)(void *)GetProcAddress(nt, "NtWaitForKeyedEvent");
    pNtReleaseKeyedEvent = (fn_NtReleaseKeyedEvent)(void *)GetProcAddress(nt, "NtReleaseKeyedEvent");
    pNtCreateDirectoryObjectEx = (fn_NtCreateDirectoryObjectEx)(void *)GetProcAddress(nt, "NtCreateDirectoryObjectEx");
    pNtCreateSymbolicLinkObject = (fn_NtCreateSymbolicLinkObject)(void *)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    pNtQuerySecurityObject = (fn_NtQuerySecurityObject)(void *)GetProcAddress(nt, "NtQuerySecurityObject");
    pNtReadVirtualMemory = (fn_NtReadVirtualMemory)(void *)GetProcAddress(nt, "NtReadVirtualMemory");
    pNtClose = (fn_NtClose)(void *)GetProcAddress(nt, "NtClose");
    pRtlUpdateClonedSRWLock = (fn_RtlUpdateClonedSRWLock)(void *)GetProcAddress(nt, "RtlUpdateClonedSRWLock");
    pRtlUpdateClonedCriticalSection = (fn_RtlUpdateClonedCriticalSection)(void *)GetProcAddress(nt, "RtlUpdateClonedCriticalSection");
    pRtlRcuAllocate = (fn_RtlRcuAllocate)(void *)GetProcAddress(nt, "RtlRcuAllocate");
    pRtlRcuFree = (fn_RtlRcuFree)(void *)GetProcAddress(nt, "RtlRcuFree");
    pRtlRcuReadLock = (fn_RtlRcuReadLock)(void *)GetProcAddress(nt, "RtlRcuReadLock");
    pRtlRcuReadUnlock = (fn_RtlRcuReadUnlock)(void *)GetProcAddress(nt, "RtlRcuReadUnlock");
    pRtlRcuSynchronize = (fn_RtlRcuSynchronize)(void *)GetProcAddress(nt, "RtlRcuSynchronize");
    pRtlCreateTagHeap = (fn_RtlCreateTagHeap)(void *)GetProcAddress(nt, "RtlCreateTagHeap");
    pRtlQueryTagHeap = (fn_RtlQueryTagHeap)(void *)GetProcAddress(nt, "RtlQueryTagHeap");
    pRtlAllocateActivationContextStack = (fn_RtlAllocateActivationContextStack)(void *)GetProcAddress(nt, "RtlAllocateActivationContextStack");
    pRtlFreeActivationContextStack = (fn_RtlFreeActivationContextStack)(void *)GetProcAddress(nt, "RtlFreeActivationContextStack");
    pRtlCommitDebugInfo = (fn_RtlCommitDebugInfo)(void *)GetProcAddress(nt, "RtlCommitDebugInfo");
    pRtlDeCommitDebugInfo = (fn_RtlDeCommitDebugInfo)(void *)GetProcAddress(nt, "RtlDeCommitDebugInfo");
    pLdrCreateOutOfProcessImage = (fn_LdrCreateOutOfProcessImage)(void *)GetProcAddress(nt, "LdrCreateOutOfProcessImage");
    pLdrDestroyOutOfProcessImage = (fn_LdrDestroyOutOfProcessImage)(void *)GetProcAddress(nt, "LdrDestroyOutOfProcessImage");
    pRtlGetPersistedStateLocation = (fn_RtlGetPersistedStateLocation)(void *)GetProcAddress(nt, "RtlGetPersistedStateLocation");

    if (!only || strcmp(only, "2") == 0) test_h16e2_cloned_locks();
    if (!only || strcmp(only, "3") == 0) test_h16e3_rcu();
    if (!only || strcmp(only, "4") == 0) test_h16e4_guest_ptrs();
    if (!only || strcmp(only, "5") == 0) test_h16e5_fiber_migration();
    if (!only || strcmp(only, "7") == 0) test_h16e7_persisted_state();
    if (!only || strcmp(only, "sa") == 0) test_sib_h16sa12_sa_toctou();
    if (!only || strcmp(only, "1") == 0) test_h16e1_keyed_event();

    if (g_fails) {
        printf("TEST_H16E_CORE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16E_CORE_1440 OK\n");
    return 0;
}
