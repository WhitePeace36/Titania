/*
 * test_h39_p0_iocp_ws2_ac_1440.c — Bug Hunt 39 / 38 / 37 regression tests (dual-arch x64 + i386):
 *   1. H39-UNW-02: UnwindRef / UnwindNtPins always_inline + heap-boxed NT pin unwind safety
 *                  (NtReadFile + CancelIoEx / NtCancelIoFileEx + TerminateThread stress).
 *   2. H39-AIO-01: PF_LIMITED IOCP finish_take() looker handoff (no waiter starvation/deadlock).
 *   3. H39-AIO-07: WaitCompletionPacket on cross-process shared IOCP (wcp_tag propagation,
 *                  STATUS_PENDING, STATUS_INVALID_PARAMETER, RemoveSignaledPacket=TRUE FIFO
 *                  preservation, and cross-process dequeue -> STATUS_CANCELLED).
 *   4. H38-KERN-03: InitOnceBeginInitialize with NULL / PAGE_READONLY / RW->RO boundary pending
 *                  raises AV without mutating once->Ptr (no permanent deadlock, zero clobber).
 *   5. H38-KERN-09: SRWLOCK ReleaseSRWLockShared on win_shared (SRW_EXCL | count<<16) clears
 *                  SRW_EXCL cleanly (direct release, nested Acquire/TryAcquire, waiting writer).
 *   6. H39-AIO-04: afd_poll_ioctl under tt::NoSuspend (SuspendThread/ResumeThread + TerminateThread
 *                  stress during IOCTL_AFD_POLL registration/arming/completion).
 *   7. H39-GAME-03: tt_anticheat_launcher matches EasyAntiCheat, easyanticheat, EasyAntiCheat_EOS,
 *                  easyanticheat_eos, and mixed-case dirs (plus >520-char path), negative when absent.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails  = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_TIMEOUT              ((NTSTATUS)0x00000102)
#define ST_PENDING              ((NTSTATUS)0x00000103)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define ST_CANCELLED            ((NTSTATUS)0xC0000120)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

typedef NTSTATUS (WINAPI *pNtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtAssociateWaitCompletionPacket)(HANDLE, HANDLE, HANDLE, void *, void *, NTSTATUS, ULONG_PTR, BOOLEAN *);
typedef NTSTATUS (WINAPI *pNtCancelWaitCompletionPacket)(HANDLE, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtReadFile)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (WINAPI *pNtCancelIoFileEx)(HANDLE, IOSB_ *, IOSB_ *);
typedef NTSTATUS (WINAPI *pNtCreateFile)(HANDLE *, ACCESS_MASK, OA_ *, IOSB_ *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pNtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IOSB_ *, ULONG, void *, ULONG, void *, ULONG);

static pNtCreateWaitCompletionPacket    fnCreateWcp;
static pNtAssociateWaitCompletionPacket fnAssocWcp;
static pNtCancelWaitCompletionPacket    fnCancelWcp;
static pNtReadFile                      fnNtReadFile;
static pNtCancelIoFileEx                fnNtCancelIoFileEx;
static pNtCreateFile                    fnNtCreateFile;
static pNtDeviceIoControlFile           fnNtDeviceIoControlFile;

/* ---- VEH harness for EXPECT_AV ---- */
static volatile LONG  g_veh_armed;
static volatile DWORD g_veh_code;
static DWORD          g_main_tid;
static jmp_buf        g_veh_jb;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || GetCurrentThreadId() != g_main_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jb, 1);
}

#define EXPECT_AV(desc, stmt) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        stmt; \
        g_veh_armed = 0; \
        CHECK(0, "%s did not raise ACCESS_VIOLATION", (desc)); \
    } else { \
        CHECK(g_veh_code == STATUS_ACCESS_VIOLATION, "%s raised %#lx, want ACCESS_VIOLATION", (desc), (unsigned long)g_veh_code); \
    } \
} while (0)

/* ---- 1. H39-UNW-02: UnwindRef & UnwindNtPins ---- */
typedef struct {
    HANDLE pipe;
    IOSB_ *iosb;
    volatile LONG stop;
} unw_cancel_arg;

static DWORD WINAPI unw_cancel_worker(void *arg)
{
    unw_cancel_arg *a = (unw_cancel_arg *)arg;
    IOSB_ ciosb;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        fnNtCancelIoFileEx(a->pipe, a->iosb, &ciosb);
        CancelIoEx(a->pipe, (LPOVERLAPPED)a->iosb);
        Sleep(0);
    }
    return 0;
}

static void test_h39_unw_02(void)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_h39_unw02_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED ovc = { 0 };
    ovc.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL cc = ConnectNamedPipe(srv, &ovc);
    DWORD ce = cc ? 0 : GetLastError();
    CHECK(cc || ce == ERROR_IO_PENDING || ce == ERROR_PIPE_CONNECTED, "ConnectNamedPipe err=%lu", (unsigned long)ce);

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe err=%lu", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(ovc.hEvent); CloseHandle(srv); return; }
    if (!cc && ce == ERROR_IO_PENDING) {
        DWORD tr = 0;
        CHECK(GetOverlappedResult(srv, &ovc, &tr, TRUE), "ConnectNamedPipe Wait");
    }
    CloseHandle(ovc.hEvent);

    /* Multi-pin UnwindNtPins: two pending NtReadFile calls sharing one IOSB address */
    IOSB_ shared_iosb = { 0 };
    BYTE buf1[64], buf2[64];
    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    NTSTATUS st1 = fnNtReadFile(srv, ev1, NULL, NULL, &shared_iosb, buf1, sizeof buf1, NULL, NULL);
    NTSTATUS st2 = fnNtReadFile(srv, ev2, NULL, NULL, &shared_iosb, buf2, sizeof buf2, NULL, NULL);
    CHECK(st1 == ST_PENDING && st2 == ST_PENDING, "NtReadFile pending st1=%#lx st2=%#lx", (unsigned long)st1, (unsigned long)st2);

    IOSB_ cancel_iosb = { 0 };
    NTSTATUS cst = fnNtCancelIoFileEx(srv, &shared_iosb, &cancel_iosb);
    CHECK(cst == ST_SUCCESS, "NtCancelIoFileEx multi-pin st=%#lx", (unsigned long)cst);
    CHECK(WaitForSingleObject(ev1, 2000) == WAIT_OBJECT_0, "ev1 signaled after multi-pin cancel");
    CHECK(WaitForSingleObject(ev2, 2000) == WAIT_OBJECT_0, "ev2 signaled after multi-pin cancel");

    /* CancelIoEx path on NtReadFile IOSB */
    ResetEvent(ev1);
    st1 = fnNtReadFile(srv, ev1, NULL, NULL, &shared_iosb, buf1, sizeof buf1, NULL, NULL);
    CHECK(st1 == ST_PENDING, "NtReadFile pending 2 st=%#lx", (unsigned long)st1);
    CHECK(CancelIoEx(srv, (LPOVERLAPPED)&shared_iosb), "CancelIoEx on NT IOSB err=%lu", (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(ev1, 2000) == WAIT_OBJECT_0, "ev1 signaled after CancelIoEx");

    /* TerminateThread stress while worker runs CancelIoEx/NtCancelIoFileEx (exercises UnwindRef/UnwindNtPins) */
    for (int round = 0; round < 6; round++) {
        ResetEvent(ev1);
        fnNtReadFile(srv, ev1, NULL, NULL, &shared_iosb, buf1, sizeof buf1, NULL, NULL);
        unw_cancel_arg arg = { srv, &shared_iosb, 0 };
        HANDLE th = CreateThread(NULL, 0, unw_cancel_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread unw_cancel_worker");
        if (th) {
            Sleep(2);
            TerminateThread(th, 7);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "terminated unw_cancel_worker");
            CloseHandle(th);
        }
        CancelIoEx(srv, NULL);
        WaitForSingleObject(ev1, 1000);
    }

    CloseHandle(ev1);
    CloseHandle(ev2);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* ---- 2. H39-AIO-01: PF_LIMITED IOCP finish_take() looker handoff ---- */
typedef struct {
    HANDLE iocp;
    HANDLE ev_ready[2];
    HANDLE ev_second_got;
    HANDLE ev_release_first;
    volatile LONG first_claimed;
    volatile LONG got_count;
} lim_ctx;

typedef struct { lim_ctx *c; int idx; } lim_arg;

static DWORD WINAPI lim_worker(void *vp)
{
    lim_arg *a = (lim_arg *)vp;
    lim_ctx *c = a->c;
    SetEvent(c->ev_ready[a->idx]);
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *ov = NULL;
    BOOL ok = GetQueuedCompletionStatus(c->iocp, &bytes, &key, &ov, 5000);
    if (!ok) return 1;
    InterlockedIncrement(&c->got_count);
    if (InterlockedCompareExchange(&c->first_claimed, 1, 0) == 0) {
        /* First worker blocks until the SECOND worker dequeues packet #2 */
        DWORD w = WaitForSingleObject(c->ev_second_got, 4000);
        if (w != WAIT_OBJECT_0) return 2;
        SetEvent(c->ev_release_first);
    } else {
        /* Second worker wakes the first */
        SetEvent(c->ev_second_got);
    }
    return 0;
}

static void test_h39_aio_01(void)
{
    for (int iter = 0; iter < 5; iter++) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1 /* PF_LIMITED: concurrency=1 */);
        CHECK(iocp != NULL, "CreateIoCompletionPort(limit=1) iter=%d", iter);
        if (!iocp) return;

        lim_ctx ctx = { 0 };
        ctx.iocp = iocp;
        ctx.ev_ready[0] = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.ev_ready[1] = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.ev_second_got = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.ev_release_first = CreateEventA(NULL, TRUE, FALSE, NULL);

        lim_arg a0 = { &ctx, 0 }, a1 = { &ctx, 1 };
        HANDLE t0 = CreateThread(NULL, 0, lim_worker, &a0, 0, NULL);
        HANDLE t1 = CreateThread(NULL, 0, lim_worker, &a1, 0, NULL);
        CHECK(t0 && t1, "CreateThread lim_worker iter=%d", iter);

        WaitForMultipleObjects(2, ctx.ev_ready, TRUE, 3000);
        Sleep(15); /* let both workers park on p->waiters */

        CHECK(PostQueuedCompletionStatus(iocp, 11, 0xA1, NULL), "post 1 iter=%d", iter);
        CHECK(PostQueuedCompletionStatus(iocp, 22, 0xA2, NULL), "post 2 iter=%d", iter);

        HANDLE ts[2] = { t0, t1 };
        DWORD w = WaitForMultipleObjects(2, ts, TRUE, 4500);
        CHECK(w == WAIT_OBJECT_0, "PF_LIMITED handoff iter=%d timed out / starved (w=%lu got=%ld)",
              iter, (unsigned long)w, (long)ctx.got_count);
        DWORD rc0 = 99, rc1 = 99;
        GetExitCodeThread(t0, &rc0);
        GetExitCodeThread(t1, &rc1);
        CHECK(rc0 == 0 && rc1 == 0 && ctx.got_count == 2,
              "PF_LIMITED workers iter=%d rc0=%lu rc1=%lu got=%ld",
              iter, (unsigned long)rc0, (unsigned long)rc1, (long)ctx.got_count);

        CloseHandle(t0); CloseHandle(t1);
        CloseHandle(ctx.ev_ready[0]); CloseHandle(ctx.ev_ready[1]);
        CloseHandle(ctx.ev_second_got); CloseHandle(ctx.ev_release_first);
        CloseHandle(iocp);
    }
}

/* ---- 3. H39-AIO-07: WaitCompletionPacket on cross-process shared IOCP ---- */
static int run_wcp_shared_child(const char *iocp_s, const char *ev_go_s, const char *ev_done_s)
{
    HANDLE iocp = (HANDLE)(uintptr_t)strtoull(iocp_s, NULL, 16);
    HANDLE ev_go = (HANDLE)(uintptr_t)strtoull(ev_go_s, NULL, 16);
    HANDLE ev_done = (HANDLE)(uintptr_t)strtoull(ev_done_s, NULL, 16);
    if (WaitForSingleObject(ev_go, 5000) != WAIT_OBJECT_0) return 11;
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *ov = NULL;
    if (!GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 5000)) return 12;
    if (key != 0xC0FFEE || ov != (OVERLAPPED *)(uintptr_t)0xBEEF0 || bytes != 0x77) return 13;
    SetEvent(ev_done);
    return 0;
}

static void test_h39_aio_07(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (!iocp) return;
    CHECK(SetHandleInformation(iocp, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "SetHandleInformation iocp");

    HANDLE ev_go = CreateEventA(&sa, TRUE, FALSE, NULL);
    HANDLE ev_done = CreateEventA(&sa, TRUE, FALSE, NULL);
    CHECK(ev_go && ev_done, "CreateEvent inheritable");

    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, sizeof self);
    char cmd[MAX_PATH + 128];
    snprintf(cmd, sizeof cmd, "\"%s\" --wcp-child %llx %llx %llx",
             self, (unsigned long long)(uintptr_t)iocp,
             (unsigned long long)(uintptr_t)ev_go,
             (unsigned long long)(uintptr_t)ev_done);

    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "CreateProcessA wcp-child err=%lu", (unsigned long)GetLastError());
    if (!spawned) { CloseHandle(ev_go); CloseHandle(ev_done); CloseHandle(iocp); return; }

    /* iocp is now a cross-process shared port (p->sh != nullptr) */
    HANDLE wcp = NULL;
    CHECK(fnCreateWcp(&wcp, 0x001F0001u, NULL) == ST_SUCCESS && wcp, "NtCreateWaitCompletionPacket");
    HANDLE ev_sig = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_aux = CreateEventA(NULL, TRUE, FALSE, NULL);

    /* Post sentinel BEFORE, WCP packet in MIDDLE, sentinel AFTER */
    CHECK(PostQueuedCompletionStatus(iocp, 10, 0x1111, (OVERLAPPED *)(uintptr_t)0x1010), "post before");
    BOOLEAN already = FALSE;
    NTSTATUS st = fnAssocWcp(wcp, iocp, ev_sig, (void *)(uintptr_t)0x2222, (void *)(uintptr_t)0x2020, 0, 20, &already);
    CHECK(st == ST_SUCCESS && !already, "assoc unsignaled st=%#lx already=%u", (unsigned long)st, already);
    SetEvent(ev_sig);
    CHECK(PostQueuedCompletionStatus(iocp, 30, 0x3333, (OVERLAPPED *)(uintptr_t)0x3030), "post after");

    /* Inspect without removing: must return STATUS_PENDING (not STATUS_CANCELLED!) */
    st = fnCancelWcp(wcp, FALSE);
    CHECK(st == ST_PENDING, "shared IOCP NtCancelWcp(FALSE) = %#lx, want STATUS_PENDING", (unsigned long)st);

    /* Re-associate while still queued in shared pipe: must return STATUS_INVALID_PARAMETER */
    st = fnAssocWcp(wcp, iocp, ev_aux, (void *)(uintptr_t)0x4444, NULL, 0, 0, &already);
    CHECK(st == ST_INVALID_PARAMETER, "shared IOCP re-assoc while queued = %#lx, want INVALID_PARAMETER", (unsigned long)st);

    /* Remove signaled packet from shared pipe: must return STATUS_SUCCESS */
    st = fnCancelWcp(wcp, TRUE);
    CHECK(st == ST_SUCCESS, "shared IOCP NtCancelWcp(TRUE) = %#lx, want STATUS_SUCCESS", (unsigned long)st);

    /* Second cancel: must now return STATUS_CANCELLED */
    st = fnCancelWcp(wcp, TRUE);
    CHECK(st == ST_CANCELLED, "shared IOCP 2nd NtCancelWcp = %#lx, want STATUS_CANCELLED", (unsigned long)st);

    /* Verify surrounding sentinel packets survive in exact FIFO order and WCP packet is gone */
    DWORD b = 0; ULONG_PTR k = 0; OVERLAPPED *ov = NULL;
    CHECK(GetQueuedCompletionStatus(iocp, &b, &k, &ov, 1000) && k == 0x1111 && b == 10 && ov == (OVERLAPPED *)(uintptr_t)0x1010,
          "dequeued before sentinel k=%#lx b=%lu", (unsigned long)k, (unsigned long)b);
    CHECK(GetQueuedCompletionStatus(iocp, &b, &k, &ov, 1000) && k == 0x3333 && b == 30 && ov == (OVERLAPPED *)(uintptr_t)0x3030,
          "dequeued after sentinel k=%#lx b=%lu", (unsigned long)k, (unsigned long)b);
    CHECK(!GetQueuedCompletionStatus(iocp, &b, &k, &ov, 0) && GetLastError() == WAIT_TIMEOUT,
          "shared IOCP empty after removing WCP");

    /* Single WCP packet removed -> port object transitions back to unsignaled */
    st = fnAssocWcp(wcp, iocp, ev_sig, (void *)(uintptr_t)0x5555, NULL, 0, 55, &already);
    CHECK(st == ST_SUCCESS && already, "assoc already-signaled st=%#lx already=%u", (unsigned long)st, already);
    CHECK(WaitForSingleObject(iocp, 0) == WAIT_OBJECT_0, "shared IOCP signaled while WCP queued");
    CHECK(fnCancelWcp(wcp, TRUE) == ST_SUCCESS, "remove sole WCP packet");
    CHECK(WaitForSingleObject(iocp, 0) == WAIT_TIMEOUT, "shared IOCP unsignaled after removing sole WCP packet");

    /* Cross-process dequeue by child: parent then sees STATUS_CANCELLED */
    st = fnAssocWcp(wcp, iocp, ev_sig, (void *)(uintptr_t)0xC0FFEE, (void *)(uintptr_t)0xBEEF0, 0, 0x77, &already);
    CHECK(st == ST_SUCCESS && already, "assoc for child dequeue st=%#lx", (unsigned long)st);
    SetEvent(ev_go);
    CHECK(WaitForSingleObject(ev_done, 5000) == WAIT_OBJECT_0, "child dequeued WCP packet");
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child exited");
    DWORD crc = 99;
    GetExitCodeProcess(pi.hProcess, &crc);
    CHECK(crc == 0, "wcp-child exit code=%lu", (unsigned long)crc);
    st = fnCancelWcp(wcp, FALSE);
    CHECK(st == ST_CANCELLED, "after child dequeue NtCancelWcp(FALSE) = %#lx, want STATUS_CANCELLED", (unsigned long)st);

    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CloseHandle(ev_sig); CloseHandle(ev_aux); CloseHandle(wcp);
    CloseHandle(ev_go); CloseHandle(ev_done); CloseHandle(iocp);
}

/* ---- 4. H38-KERN-03: InitOnceBeginInitialize invalid pending must not deadlock INIT_ONCE ---- */
static void test_h38_kern_03(void)
{
    /* NULL pending on uninitialized sync INIT_ONCE */
    INIT_ONCE io1 = INIT_ONCE_STATIC_INIT;
    EXPECT_AV("InitOnceBeginInitialize(0, NULL pending)", (void)InitOnceBeginInitialize(&io1, 0, NULL, NULL));
    CHECK(io1.Ptr == NULL, "io1.Ptr stayed NULL after NULL pending AV (got %p)", io1.Ptr);
    BOOL pend = FALSE;
    CHECK(InitOnceBeginInitialize(&io1, 0, &pend, NULL) && pend == TRUE, "io1 recoverable after NULL pending AV");
    CHECK(InitOnceComplete(&io1, 0, (void *)(uintptr_t)0x12340u), "io1 InitOnceComplete");

    /* PAGE_READONLY pending */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        memset(pages, 0xA5, 8192);
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect page 1 RO");

        INIT_ONCE io2 = INIT_ONCE_STATIC_INIT;
        EXPECT_AV("InitOnceBeginInitialize(0, RO pending)", (void)InitOnceBeginInitialize(&io2, 0, (BOOL *)(pages + 4096), NULL));
        CHECK(io2.Ptr == NULL, "io2.Ptr stayed NULL after RO pending AV (got %p)", io2.Ptr);
        pend = FALSE;
        CHECK(InitOnceBeginInitialize(&io2, 0, &pend, NULL) && pend == TRUE, "io2 recoverable after RO pending AV");
        CHECK(InitOnceComplete(&io2, 0, (void *)(uintptr_t)0x23450u), "io2 InitOnceComplete");

        /* RW->RO boundary pending: 2 bytes on RW page + 2 bytes on RO page -> zero partial clobber + no deadlock */
        INIT_ONCE io3 = INIT_ONCE_STATIC_INIT;
        EXPECT_AV("InitOnceBeginInitialize(0, RW->RO pending)", (void)InitOnceBeginInitialize(&io3, 0, (BOOL *)(pages + 4094), NULL));
        CHECK(io3.Ptr == NULL, "io3.Ptr stayed NULL after RW->RO AV (got %p)", io3.Ptr);
        CHECK(pages[4094] == 0xA5 && pages[4095] == 0xA5, "no RW->RO partial clobber (%02x %02x)", pages[4094], pages[4095]);
        pend = FALSE;
        CHECK(InitOnceBeginInitialize(&io3, 0, &pend, NULL) && pend == TRUE, "io3 recoverable after RW->RO AV");
        CHECK(InitOnceComplete(&io3, 0, NULL), "io3 InitOnceComplete");

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* INIT_ONCE_ASYNC with NULL pending must not mutate once->Ptr to 3 */
    INIT_ONCE io4 = INIT_ONCE_STATIC_INIT;
    EXPECT_AV("InitOnceBeginInitialize(ASYNC, NULL pending)", (void)InitOnceBeginInitialize(&io4, INIT_ONCE_ASYNC, NULL, NULL));
    CHECK(io4.Ptr == NULL, "io4.Ptr stayed NULL after ASYNC NULL pending AV (got %p)", io4.Ptr);
    pend = FALSE;
    CHECK(InitOnceBeginInitialize(&io4, 0, &pend, NULL) && pend == TRUE, "io4 sync works after ASYNC NULL pending AV");
    CHECK(InitOnceComplete(&io4, 0, NULL), "io4 InitOnceComplete");

    /* CHECK_ONLY on uninitialized with NULL pending returns FALSE + ERROR_GEN_FAILURE (no AV) */
    INIT_ONCE io5 = INIT_ONCE_STATIC_INIT;
    SetLastError(0);
    CHECK(!InitOnceBeginInitialize(&io5, INIT_ONCE_CHECK_ONLY, NULL, NULL) && GetLastError() == ERROR_GEN_FAILURE,
          "CHECK_ONLY uninit NULL pending -> FALSE + GEN_FAILURE");
}

/* ---- 5. H38-KERN-09: SRWLOCK ReleaseSRWLockShared on win_shared ---- */
typedef struct { SRWLOCK *lock; volatile LONG acquired; } srw_w_arg;
static DWORD WINAPI srw_writer_thread(void *vp)
{
    srw_w_arg *a = (srw_w_arg *)vp;
    AcquireSRWLockExclusive(a->lock);
    InterlockedExchange(&a->acquired, 1);
    ReleaseSRWLockExclusive(a->lock);
    return 0;
}

static void test_h38_kern_09(void)
{
    /* Case A: direct ReleaseSRWLockShared on win_shared word (SRW_EXCL | 1<<16) */
    SRWLOCK l1;
    l1.Ptr = (void *)(uintptr_t)0x00010001u;
    CHECK(!TryAcquireSRWLockExclusive(&l1), "win_shared blocks TryAcquireSRWLockExclusive");
    ReleaseSRWLockShared(&l1);
    CHECK(l1.Ptr == NULL, "l1.Ptr cleared to 0 after ReleaseSRWLockShared (got %p)", l1.Ptr);
    CHECK(TryAcquireSRWLockExclusive(&l1), "TryAcquireSRWLockExclusive succeeds after win_shared release");
    ReleaseSRWLockExclusive(&l1);

    /* Case B: TryAcquireSRWLockShared + AcquireSRWLockShared on win_shared, then 3 releases */
    SRWLOCK l2;
    l2.Ptr = (void *)(uintptr_t)0x00010001u;
    CHECK(TryAcquireSRWLockShared(&l2), "TryAcquireSRWLockShared on win_shared");
    AcquireSRWLockShared(&l2);
    ReleaseSRWLockShared(&l2);
    ReleaseSRWLockShared(&l2);
    CHECK(!TryAcquireSRWLockExclusive(&l2), "still held by 1 reader");
    ReleaseSRWLockShared(&l2);
    CHECK(TryAcquireSRWLockExclusive(&l2), "TryAcquireSRWLockExclusive after 3 shared releases");
    ReleaseSRWLockExclusive(&l2);

    /* Case C: writer waiting on win_shared word wakes cleanly when last reader releases */
    SRWLOCK l3;
    l3.Ptr = (void *)(uintptr_t)0x00010001u;
    srw_w_arg wa = { &l3, 0 };
    HANDLE wt = CreateThread(NULL, 0, srw_writer_thread, &wa, 0, NULL);
    CHECK(wt != NULL, "CreateThread srw_writer_thread");
    Sleep(15);
    CHECK(InterlockedCompareExchange(&wa.acquired, 0, 0) == 0, "writer blocked while win_shared held");
    ReleaseSRWLockShared(&l3);
    CHECK(WaitForSingleObject(wt, 3000) == WAIT_OBJECT_0 && InterlockedCompareExchange(&wa.acquired, 0, 0) == 1,
          "waiting writer woke and acquired exclusive after win_shared ReleaseSRWLockShared");
    CloseHandle(wt);
}

/* ---- 6. H39-AIO-04: afd_poll_ioctl under tt::NoSuspend ---- */
#pragma pack(push, 4)
typedef struct { ULONG_PTR socket; int flags, status; } afd_poll_sock;
typedef struct { int64_t timeout; ULONG count; BYTE exclusive, pad[3]; afd_poll_sock s; } afd_poll_req;
#pragma pack(pop)

typedef struct {
    HANDLE afd;
    SOCKET sock;
    volatile LONG stop;
    volatile LONG polls;
} afd_stress_arg;

static DWORD WINAPI afd_poll_worker(void *vp)
{
    afd_stress_arg *a = (afd_stress_arg *)vp;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        afd_poll_req req;
        memset(&req, 0, sizeof req);
        req.timeout = -5000000LL; /* 500 ms */
        req.count = 1;
        req.s.socket = (ULONG_PTR)a->sock;
        req.s.flags = 1; /* AFD_POLL_RECEIVE */
        afd_poll_req out = req;
        IOSB_ iosb = { 0 };
        ResetEvent(ev);
        NTSTATUS st = fnNtDeviceIoControlFile(a->afd, ev, NULL, NULL, &iosb, 0x00012024u /* IOCTL_AFD_POLL */,
                                              &req, sizeof req, &out, sizeof out);
        if (st == ST_PENDING) {
            CancelIoEx(a->afd, (LPOVERLAPPED)&iosb);
            WaitForSingleObject(ev, 1000);
        }
        InterlockedIncrement(&a->polls);
    }
    CloseHandle(ev);
    return 0;
}

static void test_h39_aio_04(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    WCHAR afd_name[] = L"\\Device\\Afd\\H39Test";
    US_ us = { (USHORT)(wcslen(afd_name) * 2), (USHORT)((wcslen(afd_name) + 1) * 2), afd_name };
    OA_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    IOSB_ iosb = { 0 };
    HANDLE afd = NULL;
    NTSTATUS st = fnNtCreateFile(&afd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                                 NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0, NULL, 0);
    CHECK(st == ST_SUCCESS && afd, "NtCreateFile(\\Device\\Afd) st=%#lx", (unsigned long)st);
    if (st != ST_SUCCESS || !afd) { WSACleanup(); return; }

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket()");
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sin, sizeof sin) == 0 && listen(ls, 4) == 0, "bind+listen");

    /* Suspend/Resume + TerminateThread stress while workers register IOCTL_AFD_POLL */
    for (int round = 0; round < 6; round++) {
        afd_stress_arg arg = { afd, ls, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, afd_poll_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread afd_poll_worker round=%d", round);
        if (!th) continue;
        for (int s = 0; s < 5; s++) {
            Sleep(1);
            if (SuspendThread(th) != (DWORD)-1) {
                Sleep(1);
                ResumeThread(th);
            }
        }
        if (round & 1) {
            TerminateThread(th, 9);
        } else {
            InterlockedExchange(&arg.stop, 1);
        }
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "afd_poll_worker exited cleanly round=%d", round);
        CloseHandle(th);
    }

    /* Post-stress sanity: fresh IOCTL_AFD_POLL completes & cancels cleanly with zero hang */
    afd_poll_req req;
    memset(&req, 0, sizeof req);
    req.timeout = -1000000LL; /* 100 ms */
    req.count = 1;
    req.s.socket = (ULONG_PTR)ls;
    req.s.flags = 0x80; /* AFD_POLL_ACCEPT */
    afd_poll_req out = req;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    IOSB_ pi = { 0 };
    st = fnNtDeviceIoControlFile(afd, ev, NULL, NULL, &pi, 0x00012024u, &req, sizeof req, &out, sizeof out);
    CHECK(st == ST_PENDING, "post-stress AFD_POLL pending st=%#lx", (unsigned long)st);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && pi.Status == ST_TIMEOUT,
          "post-stress AFD_POLL timed out cleanly st=%#lx", (unsigned long)pi.Status);

    CloseHandle(ev);
    closesocket(ls);
    CloseHandle(afd);
    WSACleanup();
}

/* ---- 7. H39-GAME-03: tt_anticheat_launcher EOS / case-insensitive dir detection ---- */
static size_t ver_align4(BYTE *buf, size_t pos)
{
    while (pos & 3) buf[pos++] = 0;
    return pos;
}

static size_t ver_begin(BYTE *buf, size_t pos, WORD vlen, WORD type, const WCHAR *key)
{
    size_t start = pos;
    WORD hdr[3] = { 0, vlen, type };
    memcpy(buf + pos, hdr, 6);
    pos += 6;
    size_t klen = (wcslen(key) + 1) * 2;
    memcpy(buf + pos, key, klen);
    pos += klen;
    return ver_align4(buf, pos) - start;
}

static size_t build_eos_version_blob(BYTE *buf)
{
    static const WCHAR kVal[] = L"Easy Anti-Cheat Bootstrapper (EOS)";
    size_t p_root = 0;
    size_t pos = p_root + ver_begin(buf, p_root, 0, 0, L"VS_VERSION_INFO");
    size_t p_sfi = pos;
    pos = p_sfi + ver_begin(buf, p_sfi, 0, 1, L"StringFileInfo");
    size_t p_tbl = pos;
    pos = p_tbl + ver_begin(buf, p_tbl, 0, 1, L"040904b0");
    size_t p_str = pos;
    WORD vchars = (WORD)(wcslen(kVal) + 1);
    pos = p_str + ver_begin(buf, p_str, vchars, 1, L"ProductName");
    memcpy(buf + pos, kVal, vchars * 2);
    pos += vchars * 2;
    WORD l_str = (WORD)(pos - p_str); memcpy(buf + p_str, &l_str, 2);
    pos = ver_align4(buf, pos);
    WORD l_tbl = (WORD)(pos - p_tbl); memcpy(buf + p_tbl, &l_tbl, 2);
    WORD l_sfi = (WORD)(pos - p_sfi); memcpy(buf + p_sfi, &l_sfi, 2);
    WORD l_root = (WORD)(pos - p_root); memcpy(buf + p_root, &l_root, 2);
    return pos;
}

static void rm_tree_a(const char *dir)
{
    char pat[1024];
    snprintf(pat, sizeof pat, "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
            char sub[1024];
            snprintf(sub, sizeof sub, "%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rm_tree_a(sub);
            else DeleteFileA(sub);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(dir);
}

static int run_eos_probe_child(void)
{
    char exe[1024], cwd[1024];
    DWORD el = GetModuleFileNameA(NULL, exe, sizeof exe);
    DWORD cl = GetCurrentDirectoryA(sizeof cwd, cwd);
    if (!el || !cl) return 30;
    char *sl = strrchr(exe, '\\');
    if (sl) *sl = '\0';
    return _stricmp(exe, cwd) == 0 ? 20 : 10;
}

static void check_ac_case(const char *base_dir, const char *self_exe, const BYTE *ver_blob, size_t ver_len,
                          const char *tag, const char *sub_dir, int want_eos)
{
    char dir[1024], exe[1024], eacdir[1024];
    snprintf(dir, sizeof dir, "%s\\%s", base_dir, tag);
    CreateDirectoryA(dir, NULL);
    snprintf(exe, sizeof exe, "%s\\custom_boot.exe", dir);
    CHECK(CopyFileA(self_exe, exe, FALSE), "CopyFileA %s err=%lu", tag, (unsigned long)GetLastError());

    HANDLE upd = BeginUpdateResourceA(exe, FALSE);
    CHECK(upd != NULL, "BeginUpdateResourceA %s err=%lu", tag, (unsigned long)GetLastError());
    if (upd) {
        BOOL ok = UpdateResourceA(upd, RT_VERSION, MAKEINTRESOURCEA(1), 0x0409, (LPVOID)ver_blob, (DWORD)ver_len);
        CHECK(ok, "UpdateResourceA %s err=%lu", tag, (unsigned long)GetLastError());
        CHECK(EndUpdateResourceA(upd, FALSE), "EndUpdateResourceA %s err=%lu", tag, (unsigned long)GetLastError());
    }

    if (sub_dir) {
        snprintf(eacdir, sizeof eacdir, "%s\\%s", dir, sub_dir);
        CHECK(CreateDirectoryA(eacdir, NULL), "CreateDirectoryA %s\\%s", tag, sub_dir);
    }

    char cmd[1200];
    snprintf(cmd, sizeof cmd, "\"%s\" --check-eos", exe);
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA %s err=%lu", tag, (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "wait %s", tag);
        DWORD rc = 0;
        GetExitCodeProcess(pi.hProcess, &rc);
        DWORD want = want_eos ? 20u : 10u;
        CHECK(rc == want, "ac_launcher case=%s dir=%s rc=%lu want=%lu", tag, sub_dir ? sub_dir : "(none)",
              (unsigned long)rc, (unsigned long)want);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static void test_h39_game_03(void)
{
    char tmp[MAX_PATH], root[MAX_PATH], self[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(root, sizeof root, "%stt_h39_game03_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(root, NULL);

    BYTE ver_blob[512];
    memset(ver_blob, 0, sizeof ver_blob);
    size_t ver_len = build_eos_version_blob(ver_blob);

    check_ac_case(root, self, ver_blob, ver_len, "c1_exact",      "EasyAntiCheat",     1);
    check_ac_case(root, self, ver_blob, ver_len, "c2_lower",      "easyanticheat",     1);
    check_ac_case(root, self, ver_blob, ver_len, "c3_eos",        "EasyAntiCheat_EOS", 1);
    check_ac_case(root, self, ver_blob, ver_len, "c4_eos_lower",  "easyanticheat_eos", 1);
    check_ac_case(root, self, ver_blob, ver_len, "c5_mixed_eos",  "EaSyAnTiChEaT_EoS", 1);
    check_ac_case(root, self, ver_blob, ver_len, "c6_mixed_leg",  "EASYANTICHEAT",     1);
    check_ac_case(root, self, ver_blob, ver_len, "c7_none",       NULL,                0);

    rm_tree_a(root);
}

int main(int argc, char **argv)
{
    if (argc == 5 && !strcmp(argv[1], "--wcp-child"))
        return run_wcp_shared_child(argv[2], argv[3], argv[4]);
    if (argc == 2 && !strcmp(argv[1], "--check-eos"))
        return run_eos_probe_child();

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fnCreateWcp             = (pNtCreateWaitCompletionPacket)(void *)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    fnAssocWcp              = (pNtAssociateWaitCompletionPacket)(void *)GetProcAddress(nt, "NtAssociateWaitCompletionPacket");
    fnCancelWcp             = (pNtCancelWaitCompletionPacket)(void *)GetProcAddress(nt, "NtCancelWaitCompletionPacket");
    fnNtReadFile            = (pNtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
    fnNtCancelIoFileEx      = (pNtCancelIoFileEx)(void *)GetProcAddress(nt, "NtCancelIoFileEx");
    fnNtCreateFile          = (pNtCreateFile)(void *)GetProcAddress(nt, "NtCreateFile");
    fnNtDeviceIoControlFile = (pNtDeviceIoControlFile)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    CHECK(fnCreateWcp && fnAssocWcp && fnCancelWcp && fnNtReadFile && fnNtCancelIoFileEx && fnNtCreateFile && fnNtDeviceIoControlFile,
          "resolve ntdll functions");

    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);

    test_h39_unw_02();
    test_h39_aio_01();
    test_h39_aio_07();
    test_h38_kern_03();
    test_h38_kern_09();
    test_h39_aio_04();
    test_h39_game_03();

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails == 0) {
        printf("TEST_H39_P0_IOCP_WS2_AC_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H39_P0_IOCP_WS2_AC_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
