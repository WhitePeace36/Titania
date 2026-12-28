/*
 * Regression test for Hunt-10 Wave 1F (core I/O & kernel ABI):
 *   - H10K-6:  IOCP limited-port looker handoff on NtShutdownWorkerFactory cancel
 *   - H10K-7:  Mailslot async NtReadFile IOCP completion, NT APC delivery, and watcher-fail rollback
 *   - H10K-8:  KTM NtGetNotificationResourceManager fault-safe buffer writes (async & sync unmap)
 *   - H10K-9:  NtSetInformationIoRing(3) handle validation + refcount (no close+reuse ABA)
 *   - H10K-10: RtlGetAcesBufferSize/RtlAdd*Ace invalid ACL header rejection; RtlCreateVirtualAccountSid 15-subauth
 *   - H10K-14: NtSetInformationResourceManager IOCP IO_COMPLETION_MODIFY_STATE access check
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

#define ST_OK                    ((NTSTATUS)0x00000000L)
#define ST_TIMEOUT               ((NTSTATUS)0x00000102L)
#define ST_PENDING               ((NTSTATUS)0x00000103L)
#define ST_ACCESS_VIOLATION      ((NTSTATUS)0xC0000005L)
#define ST_INVALID_HANDLE        ((NTSTATUS)0xC0000008L)
#define ST_INVALID_PARAMETER     ((NTSTATUS)0xC000000DL)
#define ST_ACCESS_DENIED         ((NTSTATUS)0xC0000022L)
#define ST_BUFFER_TOO_SMALL      ((NTSTATUS)0xC0000023L)
#define ST_OBJECT_TYPE_MISMATCH  ((NTSTATUS)0xC0000024L)
#define ST_INVALID_ACL           ((NTSTATUS)0xC0000077L)
#define ST_INVALID_SID           ((NTSTATUS)0xC0000078L)
#define ST_INSUFFICIENT_RES      ((NTSTATUS)0xC000009AL)

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void init_us(US_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

/* ================================================================== H10K-6 */
typedef NTSTATUS (WINAPI *fn_NtCreateWorkerFactory)(HANDLE *, DWORD, const void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS (WINAPI *fn_NtShutdownWorkerFactory)(HANDLE, LONG *);
typedef NTSTATUS (WINAPI *fn_NtWaitForWorkViaWorkerFactory)(HANDLE, void *, ULONG, ULONG *, void *);

struct h10k6_busy_ctx {
    HANDLE iocp;
    HANDLE busy_ev;
    HANDLE done_ev;
    volatile LONG hold_busy;
};

static DWORD WINAPI h10k6_busy_thread(void *arg)
{
    struct h10k6_busy_ctx *c = (struct h10k6_busy_ctx *)arg;
    DWORD cb = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
    if (GetQueuedCompletionStatus(c->iocp, &cb, &key, &ov, 2000)) {
        SetEvent(c->busy_ev);
        /* Stay actively running ('R') so limited port concurrency=1 is saturated */
        while (InterlockedCompareExchange(&c->hold_busy, 0, 0) != 0) {
            for (volatile int i = 0; i < 1000; i++) {}
        }
    }
    /* Block off the port (not running, and not re-entering IOCP) */
    WaitForSingleObject(c->done_ev, 5000);
    return 0;
}

struct h10k6_waiter_ctx {
    HANDLE iocp;
    HANDLE started;
    BOOL ok;
    DWORD err;
    DWORD cb;
    ULONG_PTR key;
    LPOVERLAPPED ov;
};

static DWORD WINAPI h10k6_normal_waiter(void *arg)
{
    struct h10k6_waiter_ctx *c = (struct h10k6_waiter_ctx *)arg;
    SetEvent(c->started);
    c->ok = GetQueuedCompletionStatus(c->iocp, &c->cb, &c->key, &c->ov, INFINITE);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

struct h10k6_wf_ctx {
    HANDLE wf;
    fn_NtWaitForWorkViaWorkerFactory wait_fn;
    HANDLE started;
    HANDLE wait_done;
    HANDLE allow_exit;
    NTSTATUS st;
    ULONG got;
};

static DWORD WINAPI h10k6_wf_waiter(void *arg)
{
    struct h10k6_wf_ctx *c = (struct h10k6_wf_ctx *)arg;
    struct { ULONG_PTR key, apc; IOSB_ iosb; } pk[2];
    memset(pk, 0, sizeof pk);
    c->got = 99;
    SetEvent(c->started);
    c->st = c->wait_fn(c->wf, pk, 2, &c->got, NULL);
    SetEvent(c->wait_done);
    /* Stay alive until normal waiter check finishes so thread-exit member_leave doesn't mask cancel handoff */
    WaitForSingleObject(c->allow_exit, 5000);
    return 0;
}

static void test_h10k6_iocp_cancel_looker_handoff(HMODULE ntdll)
{
    fn_NtCreateWorkerFactory pCreateWF = (fn_NtCreateWorkerFactory)GetProcAddress(ntdll, "NtCreateWorkerFactory");
    fn_NtShutdownWorkerFactory pShutWF = (fn_NtShutdownWorkerFactory)GetProcAddress(ntdll, "NtShutdownWorkerFactory");
    fn_NtWaitForWorkViaWorkerFactory pWaitWF = (fn_NtWaitForWorkViaWorkerFactory)GetProcAddress(ntdll, "NtWaitForWorkViaWorkerFactory");
    CHECK(pCreateWF && pShutWF && pWaitWF, "WorkerFactory exports missing");
    if (!pCreateWF || !pShutWF || !pWaitWF) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort(1) failed");
    if (!iocp) return;

    struct h10k6_busy_ctx bctx = { iocp, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 1 };
    HANDLE th_busy = CreateThread(NULL, 0, h10k6_busy_thread, &bctx, 0, NULL);
    CHECK(th_busy != NULL, "busy thread create");
    CHECK(PostQueuedCompletionStatus(iocp, 1, 1, NULL), "warmup post");
    CHECK(WaitForSingleObject(bctx.busy_ev, 2000) == WAIT_OBJECT_0, "busy thread took warmup packet");

    /* Normal waiter enters first when p->count == 0 -> looking == 0 */
    struct h10k6_waiter_ctx wctx;
    memset(&wctx, 0, sizeof wctx);
    wctx.iocp = iocp;
    wctx.started = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th_norm = CreateThread(NULL, 0, h10k6_normal_waiter, &wctx, 0, NULL);
    CHECK(WaitForSingleObject(wctx.started, 2000) == WAIT_OBJECT_0, "normal waiter started");
    Sleep(25);

    /* WorkerFactory waiter enters second (LIFO head of p->waiters) */
    HANDLE wf = NULL;
    CHECK(pCreateWF(&wf, 0xF00FF, NULL, iocp, GetCurrentProcess(), (void *)(uintptr_t)0x1000, NULL, 2, 0, 0) == ST_OK,
          "NtCreateWorkerFactory");
    struct h10k6_wf_ctx wfctx = {
        wf, pWaitWF, CreateEventW(NULL, TRUE, FALSE, NULL),
        CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), -1, 99
    };
    HANDLE th_wf = CreateThread(NULL, 0, h10k6_wf_waiter, &wfctx, 0, NULL);
    CHECK(WaitForSingleObject(wfctx.started, 2000) == WAIT_OBJECT_0, "wf waiter started");
    Sleep(25);

    /* Post packet while concurrency=1 is saturated: ms_post_special promotes head waiter (wf) to looking=1 */
    CHECK(PostQueuedCompletionStatus(iocp, 42, (ULONG_PTR)0x1234, (LPOVERLAPPED)(uintptr_t)0x5678), "post target packet");
    Sleep(20);

    /* Cancel wf waiter via NtShutdownWorkerFactory -> must hand off looking to normal waiter */
    LONG pend = -1;
    CHECK(pShutWF(wf, &pend) == ST_OK, "NtShutdownWorkerFactory");
    CHECK(WaitForSingleObject(wfctx.wait_done, 2000) == WAIT_OBJECT_0, "wf wait returned");
    CHECK(wfctx.st == ST_TIMEOUT && wfctx.got == 0, "wf wait expected ST_TIMEOUT/0 got 0x%08lx/%lu",
          (unsigned long)wfctx.st, (unsigned long)wfctx.got);

    /* Stop spinning busy thread so concurrency slot opens */
    InterlockedExchange(&bctx.hold_busy, 0);

    DWORD norm_w = WaitForSingleObject(th_norm, 400);
    CHECK(norm_w == WAIT_OBJECT_0, "H10K-6 normal waiter starved (wait=%lu) after WF looker cancel", (unsigned long)norm_w);
    if (norm_w == WAIT_OBJECT_0) {
        CHECK(wctx.ok && wctx.cb == 42 && wctx.key == (ULONG_PTR)0x1234 && wctx.ov == (LPOVERLAPPED)(uintptr_t)0x5678,
              "H10K-6 normal waiter wrong packet: ok=%d err=%lu cb=%lu key=%p ov=%p",
              wctx.ok, (unsigned long)wctx.err, (unsigned long)wctx.cb, (void *)wctx.key, (void *)wctx.ov);
    } else {
        /* Unblock starved thread cleanly before closing */
        PostQueuedCompletionStatus(iocp, 0, 0, NULL);
        WaitForSingleObject(th_norm, 1000);
    }

    SetEvent(wfctx.allow_exit);
    WaitForSingleObject(th_wf, 2000);
    SetEvent(bctx.done_ev);
    WaitForSingleObject(th_busy, 2000);
    CloseHandle(th_busy);
    CloseHandle(th_norm);
    CloseHandle(th_wf);
    CloseHandle(bctx.busy_ev);
    CloseHandle(bctx.done_ev);
    CloseHandle(wctx.started);
    CloseHandle(wfctx.started);
    CloseHandle(wfctx.wait_done);
    CloseHandle(wfctx.allow_exit);
    CloseHandle(wf);
    CloseHandle(iocp);
}

/* ================================================================== H10K-7 */
typedef NTSTATUS (WINAPI *fn_NtCreateMailslotFile)(HANDLE *, ULONG, const OA_ *, IOSB_ *, ULONG, ULONG, ULONG, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *fn_NtReadFile)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);

static volatile LONG g_apc_count = 0;
static void *g_apc_ctx = NULL;
static void *g_apc_iosb = NULL;
static void WINAPI h10k7_nt_apc(void *ctx, void *iosb, ULONG reserved)
{
    (void)reserved;
    g_apc_ctx = ctx;
    g_apc_iosb = iosb;
    InterlockedIncrement(&g_apc_count);
}

static void test_h10k7_mailslot_nt_async(HMODULE ntdll)
{
    fn_NtCreateMailslotFile pCreateSlot = (fn_NtCreateMailslotFile)GetProcAddress(ntdll, "NtCreateMailslotFile");
    fn_NtReadFile pNtReadFile = (fn_NtReadFile)GetProcAddress(ntdll, "NtReadFile");
    CHECK(pCreateSlot && pNtReadFile, "mailslot/NtReadFile exports missing");
    if (!pCreateSlot || !pNtReadFile) return;

    DWORD pid = GetCurrentProcessId();
    WCHAR nt_name1[128], win_name1[128];
    swprintf(nt_name1, 128, L"\\??\\mailslot\\h10k7_iocp_%lu", (unsigned long)pid);
    swprintf(win_name1, 128, L"\\\\.\\mailslot\\h10k7_iocp_%lu", (unsigned long)pid);

    US_ us1; init_us(&us1, nt_name1);
    OA_ oa1 = { sizeof(OA_), NULL, &us1, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    IOSB_ create_io = { {0}, 0 };
    LARGE_INTEGER to_inf; to_inf.QuadPart = -1;
    HANDLE srv1 = NULL;
    NTSTATUS st = pCreateSlot(&srv1, GENERIC_READ | SYNCHRONIZE, &oa1, &create_io, 0 /* async! */, 0, 0, &to_inf);
    CHECK(st == ST_OK && srv1 != NULL, "NtCreateMailslotFile(1) st=0x%08lx", (unsigned long)st);
    if (st != ST_OK || !srv1) return;

    HANDLE iocp = CreateIoCompletionPort(srv1, NULL, (ULONG_PTR)0xCAFEu, 1);
    CHECK(iocp != NULL, "bind mailslot to IOCP failed err=%lu", (unsigned long)GetLastError());

    /* 7a: Async NtReadFile pending -> write from client -> IOCP must receive completion */
    char rbuf[64];
    IOSB_ io1 = { { ST_PENDING }, 0 };
    memset(rbuf, 0, sizeof rbuf);
    st = pNtReadFile(srv1, NULL, NULL, (void *)(uintptr_t)0xBEEFu, &io1, rbuf, sizeof rbuf, NULL, NULL);
    CHECK(st == ST_PENDING, "async NtReadFile(1) expected STATUS_PENDING got 0x%08lx", (unsigned long)st);

    HANDLE cli1 = CreateFileW(win_name1, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli1 != INVALID_HANDLE_VALUE, "open client1 err=%lu", (unsigned long)GetLastError());
    DWORD nw = 0;
    CHECK(WriteFile(cli1, "hello-iocp", 10, &nw, NULL) && nw == 10, "WriteFile(1)");

    DWORD cb = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
    BOOL gq = GetQueuedCompletionStatus(iocp, &cb, &key, &ov, 500);
    CHECK(gq && cb == 10 && key == (ULONG_PTR)0xCAFEu && ov == (LPOVERLAPPED)(uintptr_t)0xBEEFu,
          "H10K-7a async mailslot IOCP missed/bad: ok=%d err=%lu cb=%lu key=%p ov=%p",
          gq, gq ? 0UL : (unsigned long)GetLastError(), (unsigned long)cb, (void *)key, (void *)ov);
    CHECK(io1.Status == ST_OK && io1.Information == 10 && memcmp(rbuf, "hello-iocp", 10) == 0,
          "H10K-7a payload/iosb mismatch: st=0x%08lx info=%lu", (unsigned long)io1.Status, (unsigned long)io1.Information);

    /* 7a-sync: Sync-ready NtReadFile on IOCP-bound handle must also post IOCP when skip-on-success not set */
    CHECK(WriteFile(cli1, "sync-iocp", 9, &nw, NULL) && nw == 9, "WriteFile(1-sync)");
    IOSB_ io1s = { { ST_PENDING }, 0 };
    memset(rbuf, 0, sizeof rbuf);
    st = pNtReadFile(srv1, NULL, NULL, (void *)(uintptr_t)0xBEE2u, &io1s, rbuf, sizeof rbuf, NULL, NULL);
    CHECK(st == ST_OK && io1s.Information == 9 && memcmp(rbuf, "sync-iocp", 9) == 0,
          "sync-ready NtReadFile st=0x%08lx", (unsigned long)st);
    cb = 0; key = 0; ov = NULL;
    gq = GetQueuedCompletionStatus(iocp, &cb, &key, &ov, 500);
    CHECK(gq && cb == 9 && key == (ULONG_PTR)0xCAFEu && ov == (LPOVERLAPPED)(uintptr_t)0xBEE2u,
          "H10K-7a sync-ready mailslot IOCP missed: ok=%d cb=%lu key=%p ov=%p",
          gq, (unsigned long)cb, (void *)key, (void *)ov);

    /* APC + IOCP on same handle must be rejected with STATUS_INVALID_PARAMETER */
    IOSB_ bad_io = { {0}, 0 };
    st = pNtReadFile(srv1, NULL, (void *)h10k7_nt_apc, (void *)(uintptr_t)0x1111, &bad_io, rbuf, sizeof rbuf, NULL, NULL);
    CHECK(st == ST_INVALID_PARAMETER, "NtReadFile(apc+iocp) expected 0xC000000D got 0x%08lx", (unsigned long)st);

    CloseHandle(cli1);
    CloseHandle(srv1);
    CloseHandle(iocp);

    /* 7b: Async NtReadFile pending with NT APC -> write from client -> APC must fire with (ctx, &iosb, 0) */
    WCHAR nt_name2[128], win_name2[128];
    swprintf(nt_name2, 128, L"\\??\\mailslot\\h10k7_apc_%lu", (unsigned long)pid);
    swprintf(win_name2, 128, L"\\\\.\\mailslot\\h10k7_apc_%lu", (unsigned long)pid);
    US_ us2; init_us(&us2, nt_name2);
    OA_ oa2 = { sizeof(OA_), NULL, &us2, 0x40, NULL, NULL };
    HANDLE srv2 = NULL;
    st = pCreateSlot(&srv2, GENERIC_READ | SYNCHRONIZE, &oa2, &create_io, 0, 0, 0, &to_inf);
    CHECK(st == ST_OK && srv2 != NULL, "NtCreateMailslotFile(2) st=0x%08lx", (unsigned long)st);
    if (st != ST_OK || !srv2) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IOSB_ io2 = { { ST_PENDING }, 0 };
    memset(rbuf, 0, sizeof rbuf);
    g_apc_count = 0; g_apc_ctx = NULL; g_apc_iosb = NULL;
    st = pNtReadFile(srv2, ev, (void *)h10k7_nt_apc, (void *)(uintptr_t)0xDEADu, &io2, rbuf, sizeof rbuf, NULL, NULL);
    CHECK(st == ST_PENDING, "async NtReadFile(2) expected STATUS_PENDING got 0x%08lx", (unsigned long)st);

    HANDLE cli2 = CreateFileW(win_name2, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli2 != INVALID_HANDLE_VALUE, "open client2 err=%lu", (unsigned long)GetLastError());
    CHECK(WriteFile(cli2, "hello-apc", 9, &nw, NULL) && nw == 9, "WriteFile(2)");

    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "event2 signaled");
    /* Because tt_apc_hold links the APC before setting ev, SleepEx(0, TRUE) must deliver it immediately */
    DWORD sl = SleepEx(0, TRUE);
    CHECK(sl == WAIT_IO_COMPLETION && g_apc_count == 1 && g_apc_ctx == (void *)(uintptr_t)0xDEADu && g_apc_iosb == &io2,
          "H10K-7b async mailslot NT APC missed/bad: sl=%lu cnt=%ld ctx=%p iosb=%p (exp %p)",
          (unsigned long)sl, (long)g_apc_count, g_apc_ctx, g_apc_iosb, (void *)&io2);
    CHECK(io2.Status == ST_OK && io2.Information == 9 && memcmp(rbuf, "hello-apc", 9) == 0,
          "H10K-7b payload/iosb mismatch");

    CloseHandle(cli2);
    CloseHandle(srv2);
    CloseHandle(ev);
}

static void test_h10k7_watcher_fail(HMODULE ntdll)
{
    fn_NtCreateMailslotFile pCreateSlot = (fn_NtCreateMailslotFile)GetProcAddress(ntdll, "NtCreateMailslotFile");
    fn_NtReadFile pNtReadFile = (fn_NtReadFile)GetProcAddress(ntdll, "NtReadFile");
    WCHAR nt_name[128];
    swprintf(nt_name, 128, L"\\??\\mailslot\\h10k7_wfail_%lu", (unsigned long)GetCurrentProcessId());
    US_ us; init_us(&us, nt_name);
    OA_ oa = { sizeof(OA_), NULL, &us, 0x40, NULL, NULL };
    IOSB_ cio = { {0}, 0 };
    LARGE_INTEGER to_inf; to_inf.QuadPart = -1;
    HANDLE srv = NULL;
    CHECK(pCreateSlot(&srv, GENERIC_READ | SYNCHRONIZE, &oa, &cio, 0, 0, 0, &to_inf) == ST_OK && srv, "create slot wfail");
    if (!srv) return;
    IOSB_ rio = { {0}, 0 };
    char buf[32];
    NTSTATUS st = pNtReadFile(srv, NULL, NULL, NULL, &rio, buf, sizeof buf, NULL, NULL);
    CHECK(st == ST_INSUFFICIENT_RES, "H10K-7 watcher fail expected 0xC000009A got 0x%08lx", (unsigned long)st);
    /* Wait on file handle must NOT hang (nt_busy was rolled back to 0) */
    CHECK(WaitForSingleObject(srv, 0) == WAIT_OBJECT_0, "H10K-7 watcher fail leaked nt_busy");
    CloseHandle(srv);
}

/* ================================================================== H10K-8 & H10K-14 */
typedef NTSTATUS (WINAPI *fn_NtCreateTransactionManager)(HANDLE *, DWORD, const OA_ *, const US_ *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_NtCreateResourceManager)(HANDLE *, DWORD, HANDLE, const GUID *, const OA_ *, ULONG, const US_ *);
typedef NTSTATUS (WINAPI *fn_NtSetInformationResourceManager)(HANDLE, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *fn_NtGetNotificationResourceManager)(HANDLE, void *, ULONG, const LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR);
typedef NTSTATUS (WINAPI *fn_NtCreateTransaction)(HANDLE *, DWORD, const OA_ *, const GUID *, HANDLE, ULONG, ULONG, ULONG, const LARGE_INTEGER *, const US_ *);
typedef NTSTATUS (WINAPI *fn_NtCreateEnlistment)(HANDLE *, DWORD, HANDLE, HANDLE, const OA_ *, ULONG, ULONG, void *);
typedef NTSTATUS (WINAPI *fn_NtCommitTransaction)(HANDLE, BOOLEAN);

struct h10k8_sync_ctx {
    fn_NtGetNotificationResourceManager get_notif;
    HANDLE rm;
    void *buf;
    ULONG buf_len;
    HANDLE started;
    NTSTATUS st;
    ULONG rlen;
};

static DWORD WINAPI h10k8_sync_waiter(void *arg)
{
    struct h10k8_sync_ctx *c = (struct h10k8_sync_ctx *)arg;
    LARGE_INTEGER to; to.QuadPart = -20000000LL; /* 2s */
    SetEvent(c->started);
    c->st = c->get_notif(c->rm, c->buf, c->buf_len, &to, &c->rlen, 0, 0);
    return 0;
}

static void test_h10k8_and_h10k14_ktm(HMODULE ntdll)
{
    fn_NtCreateTransactionManager pCreateTM = (fn_NtCreateTransactionManager)GetProcAddress(ntdll, "NtCreateTransactionManager");
    NTSTATUS (WINAPI *pRecoverTM)(HANDLE) = (NTSTATUS (WINAPI *)(HANDLE))(void *)GetProcAddress(ntdll, "NtRecoverTransactionManager");
    fn_NtCreateResourceManager pCreateRM = (fn_NtCreateResourceManager)GetProcAddress(ntdll, "NtCreateResourceManager");
    fn_NtSetInformationResourceManager pSetRM = (fn_NtSetInformationResourceManager)GetProcAddress(ntdll, "NtSetInformationResourceManager");
    fn_NtGetNotificationResourceManager pGetNotif = (fn_NtGetNotificationResourceManager)GetProcAddress(ntdll, "NtGetNotificationResourceManager");
    fn_NtCreateTransaction pCreateTx = (fn_NtCreateTransaction)GetProcAddress(ntdll, "NtCreateTransaction");
    fn_NtCreateEnlistment pCreateEn = (fn_NtCreateEnlistment)GetProcAddress(ntdll, "NtCreateEnlistment");
    fn_NtCommitTransaction pCommitTx = (fn_NtCommitTransaction)GetProcAddress(ntdll, "NtCommitTransaction");
    CHECK(pCreateTM && pRecoverTM && pCreateRM && pSetRM && pGetNotif && pCreateTx && pCreateEn && pCommitTx, "KTM exports missing");
    if (!pCreateTM || !pRecoverTM || !pCreateRM || !pSetRM || !pGetNotif || !pCreateTx || !pCreateEn || !pCommitTx) return;

    HANDLE tm = NULL, rm = NULL;
    CHECK(pCreateTM(&tm, 0x001F003Fu, NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0) == ST_OK && tm, "CreateTM");
    CHECK(pRecoverTM(tm) == ST_OK, "RecoverTM");
    GUID rm_guid = { 0x10101010, 0x2020, 0x3030, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    CHECK(pCreateRM(&rm, 0x001F007Fu, tm, &rm_guid, NULL, 1 /* RESOURCE_MANAGER_VOLATILE */, NULL) == ST_OK && rm, "CreateRM");
    if (!tm || !rm) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");

    /* H10K-14: Duplicate IOCP with IO_COMPLETION_QUERY_STATE (0x1) only -> must fail with STATUS_ACCESS_DENIED */
    HANDLE iocp_ro = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), iocp, GetCurrentProcess(), &iocp_ro, 0x0001 /* QUERY_STATE */, FALSE, 0), "DupHandle ro");
    struct { HANDLE port; ULONG_PTR key; } rm_ci = { iocp_ro, (ULONG_PTR)0x4242u };
    NTSTATUS st = pSetRM(rm, 1, &rm_ci, sizeof rm_ci);
    CHECK(st == ST_ACCESS_DENIED, "H10K-14 SetInfoRM(ro iocp) expected 0xC0000022 got 0x%08lx", (unsigned long)st);
    CloseHandle(iocp_ro);

    /* Duplicate IOCP with IO_COMPLETION_MODIFY_STATE (0x2) -> must succeed */
    HANDLE iocp_mod = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), iocp, GetCurrentProcess(), &iocp_mod, 0x0002 /* MODIFY_STATE */, FALSE, 0), "DupHandle mod");
    rm_ci.port = iocp_mod;
    st = pSetRM(rm, 1, &rm_ci, sizeof rm_ci);
    CHECK(st == ST_OK, "H10K-14 SetInfoRM(modify iocp) expected ST_OK got 0x%08lx", (unsigned long)st);
    CloseHandle(iocp_mod);

    /* H10K-8a: Async waiter whose buffer is unmapped/noaccess before commit -> STATUS_ACCESS_VIOLATION (no crash) */
    void *p1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p1 != NULL, "VirtualAlloc p1");
    HANDLE tx1 = NULL, en1 = NULL;
    CHECK(pCreateTx(&tx1, 0x001F003Fu, NULL, NULL, tm, 0, 0, 0, NULL, NULL) == ST_OK, "CreateTx1");
    CHECK(pCreateEn(&en1, 0x001F001Fu, rm, tx1, NULL, 0, 0x00000004 /* COMMIT */, (void *)(uintptr_t)0xAA11) == ST_OK, "CreateEn1");
    ULONG rlen1 = 0;
    st = pGetNotif(rm, p1, 128, NULL, &rlen1, 1, (ULONG_PTR)0x7701u);
    CHECK(st == ST_PENDING, "async GetNotif(1) expected PENDING got 0x%08lx", (unsigned long)st);
    DWORD oldp = 0;
    CHECK(VirtualProtect(p1, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect p1 NOACCESS");
    CHECK(pCommitTx(tx1, TRUE) == ST_OK, "CommitTx1");
    DWORD cb = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
    BOOL ok = GetQueuedCompletionStatus(iocp, &cb, &key, &ov, 1000);
    DWORD err = ok ? 0 : GetLastError();
    CHECK(!ok && ov == (LPOVERLAPPED)(uintptr_t)0x7701u && key == (ULONG_PTR)0x4242u && err == ERROR_NOACCESS,
          "H10K-8a async unmapped buf expected ERROR_NOACCESS: ok=%d err=%lu ov=%p key=%p",
          ok, (unsigned long)err, (void *)ov, (void *)key);
    VirtualFree(p1, 0, MEM_RELEASE);
    CloseHandle(en1);
    CloseHandle(tx1);

    /* H10K-8b: Sync waiter whose buffer is made PAGE_NOACCESS while blocked -> STATUS_ACCESS_VIOLATION (no SIGSEGV) */
    void *p2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p2 != NULL, "VirtualAlloc p2");
    HANDLE tx2 = NULL, en2 = NULL;
    CHECK(pCreateTx(&tx2, 0x001F003Fu, NULL, NULL, tm, 0, 0, 0, NULL, NULL) == ST_OK, "CreateTx2");
    CHECK(pCreateEn(&en2, 0x001F001Fu, rm, tx2, NULL, 0, 0x00000004 /* COMMIT */, (void *)(uintptr_t)0xAA22) == ST_OK, "CreateEn2");
    struct h10k8_sync_ctx sctx = { pGetNotif, rm, p2, 128, CreateEventW(NULL, TRUE, FALSE, NULL), -1, 0 };
    HANDLE th = CreateThread(NULL, 0, h10k8_sync_waiter, &sctx, 0, NULL);
    CHECK(WaitForSingleObject(sctx.started, 2000) == WAIT_OBJECT_0, "sync waiter started");
    Sleep(25);
    CHECK(VirtualProtect(p2, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect p2 NOACCESS");
    CHECK(pCommitTx(tx2, TRUE) == ST_OK, "CommitTx2");
    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "sync waiter finished");
    CHECK(sctx.st == ST_ACCESS_VIOLATION, "H10K-8b sync unmapped buf expected 0xC0000005 got 0x%08lx", (unsigned long)sctx.st);
    CloseHandle(th);
    CloseHandle(sctx.started);
    VirtualFree(p2, 0, MEM_RELEASE);
    CloseHandle(en2);
    CloseHandle(tx2);

    CloseHandle(iocp);
    CloseHandle(rm);
    CloseHandle(tm);
}

/* ================================================================== H10K-9 */
typedef NTSTATUS (WINAPI *fn_NtCreateIoRing)(HANDLE *, ULONG, const void *, ULONG, void *);
typedef NTSTATUS (WINAPI *fn_NtSetInformationIoRing)(HANDLE, ULONG, ULONG, void *);
typedef NTSTATUS (WINAPI *fn_NtSubmitIoRing)(HANDLE, ULONG, ULONG, const LARGE_INTEGER *);

static void test_h10k9_ioring_event_aba(HMODULE ntdll)
{
    fn_NtCreateIoRing pCreate = (fn_NtCreateIoRing)GetProcAddress(ntdll, "NtCreateIoRing");
    fn_NtSetInformationIoRing pSet = (fn_NtSetInformationIoRing)GetProcAddress(ntdll, "NtSetInformationIoRing");
    fn_NtSubmitIoRing pSubmit = (fn_NtSubmitIoRing)GetProcAddress(ntdll, "NtSubmitIoRing");
    CHECK(pCreate && pSet && pSubmit, "IoRing exports missing");
    if (!pCreate || !pSet || !pSubmit) return;

    HANDLE ring = NULL;
    ULONG ver = 300;
    NTSTATUS st = pCreate(&ring, sizeof ver, &ver, 0, NULL);
    CHECK(st == ST_OK && ring != NULL, "NtCreateIoRing st=0x%08lx", (unsigned long)st);
    if (st != ST_OK || !ring) return;

    /* 9a: Invalid handle, pseudo-handle, wrong object type, and missing EVENT_MODIFY_STATE must be rejected */
    HANDLE bad = (HANDLE)(uintptr_t)0x77770;
    CHECK(pSet(ring, 3, sizeof bad, &bad) == ST_INVALID_HANDLE, "H10K-9 bad handle");
    HANDLE pseudo = (HANDLE)(LONG_PTR)-1;
    CHECK(pSet(ring, 3, sizeof pseudo, &pseudo) == ST_OBJECT_TYPE_MISMATCH, "H10K-9 pseudo handle");
    HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
    CHECK(pSet(ring, 3, sizeof mtx, &mtx) == ST_OBJECT_TYPE_MISMATCH, "H10K-9 mutex handle");
    CloseHandle(mtx);

    HANDLE ev_full = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_ro = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev_full, GetCurrentProcess(), &ev_ro, SYNCHRONIZE, FALSE, 0), "DupEvent ro");
    CHECK(pSet(ring, 3, sizeof ev_ro, &ev_ro) == ST_ACCESS_DENIED, "H10K-9 read-only event");
    CloseHandle(ev_ro);
    CloseHandle(ev_full);

    /* 9b: Handle-slot ABA: register ev1, close ev1, flush 64-slot FIFO quarantine so ev2 reuses ev1's slot */
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev1 != NULL, "CreateEvent ev1");
    CHECK(pSet(ring, 3, sizeof ev1, &ev1) == ST_OK, "SetInfoIoRing(ev1)");
    HANDLE ev1_val = ev1;
    CloseHandle(ev1);

    HANDLE reused = NULL;
    for (int i = 0; i < 256; i++) {
        HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (e == ev1_val) { reused = e; break; }
        CloseHandle(e);
    }
    CHECK(reused != NULL, "failed to observe handle slot reuse for ABA test");
    if (reused) {
        CHECK(WaitForSingleObject(reused, 0) == WAIT_TIMEOUT, "ev2 initially unsignaled");
        CHECK(pSubmit(ring, 0, 0, NULL) == ST_OK, "NtSubmitIoRing");
        CHECK(WaitForSingleObject(reused, 0) == WAIT_TIMEOUT,
              "H10K-9 ABA: NtSubmitIoRing signaled unrelated reused event handle!");
        /* Legitimately registering ev2 must signal it on SubmitIoRing */
        CHECK(pSet(ring, 3, sizeof reused, &reused) == ST_OK, "SetInfoIoRing(ev2)");
        CHECK(pSubmit(ring, 0, 0, NULL) == ST_OK, "NtSubmitIoRing(ev2)");
        CHECK(WaitForSingleObject(reused, 0) == WAIT_OBJECT_0, "registered ev2 was not signaled");
        /* Clearing with NULL must stop signaling ev2 */
        ResetEvent(reused);
        HANDLE null_h = NULL;
        CHECK(pSet(ring, 3, sizeof null_h, &null_h) == ST_OK, "SetInfoIoRing(NULL)");
        CHECK(pSubmit(ring, 0, 0, NULL) == ST_OK, "NtSubmitIoRing(NULL)");
        CHECK(WaitForSingleObject(reused, 0) == WAIT_TIMEOUT, "cleared event still signaled");
        CloseHandle(reused);
    }
    CloseHandle(ring);
}

/* ================================================================== H10K-10 */
typedef NTSTATUS (WINAPI *fn_RtlGetAcesBufferSize)(const void *, ULONG *);
typedef NTSTATUS (WINAPI *fn_RtlAddScopedPolicyIDAce)(void *, ULONG, ULONG, DWORD, const void *);
typedef void *(WINAPI *fn_RtlFindAceByType)(const void *, BYTE, ULONG *);
typedef NTSTATUS (WINAPI *fn_RtlCreateVirtualAccountSid)(const US_ *, const void *, void *, ULONG *);

static void test_h10k10_acl_and_virtual_sid(HMODULE ntdll)
{
    fn_RtlGetAcesBufferSize pGetAcesSz = (fn_RtlGetAcesBufferSize)GetProcAddress(ntdll, "RtlGetAcesBufferSize");
    fn_RtlAddScopedPolicyIDAce pAddScoped = (fn_RtlAddScopedPolicyIDAce)GetProcAddress(ntdll, "RtlAddScopedPolicyIDAce");
    fn_RtlFindAceByType pFindAce = (fn_RtlFindAceByType)GetProcAddress(ntdll, "RtlFindAceByType");
    fn_RtlCreateVirtualAccountSid pVirtSid = (fn_RtlCreateVirtualAccountSid)GetProcAddress(ntdll, "RtlCreateVirtualAccountSid");
    CHECK(pGetAcesSz && pAddScoped && pFindAce && pVirtSid, "sec exports missing");
    if (!pGetAcesSz || !pAddScoped || !pFindAce || !pVirtSid) return;

    BYTE valid_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */

    /* 10a: Corrupt ACL headers (AclSize < 8, or AclRevision outside 2..4) */
    ACL bad_sz = { 2, 0, 4, 0, 0 };
    ULONG sz = 0xDEADu;
    CHECK(pGetAcesSz(&bad_sz, &sz) == ST_INVALID_ACL, "H10K-10a GetAcesBufferSize(AclSize=4) expected INVALID_ACL");
    CHECK(pAddScoped(&bad_sz, 2, 0, 0, valid_sid) == ST_INVALID_ACL, "H10K-10a AddScoped(AclSize=4) expected INVALID_ACL");

    /* Read-only page with AclSize = 0 must return STATUS_INVALID_ACL (not STATUS_BUFFER_TOO_SMALL) */
    ACL *ro_acl = (ACL *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_acl != NULL, "VirtualAlloc ro_acl");
    ro_acl->AclRevision = 2; ro_acl->AclSize = 0; ro_acl->AceCount = 0;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_acl, 4096, PAGE_READONLY, &oldp), "VirtualProtect ro_acl");
    CHECK(pAddScoped(ro_acl, 2, 0, 0, valid_sid) == ST_INVALID_ACL, "H10K-10a AddScoped(ro, AclSize=0) expected INVALID_ACL");
    CHECK(pGetAcesSz(ro_acl, &sz) == ST_INVALID_ACL, "H10K-10a GetAcesBufferSize(ro, AclSize=0) expected INVALID_ACL");
    VirtualFree(ro_acl, 0, MEM_RELEASE);

    /* Invalid AclRevision (0 and 5) */
    BYTE bad_rev_buf[64];
    memset(bad_rev_buf, 0, sizeof bad_rev_buf);
    ACL *bad_rev = (ACL *)bad_rev_buf;
    bad_rev->AclRevision = 0; bad_rev->AclSize = 64; bad_rev->AceCount = 0;
    CHECK(pGetAcesSz(bad_rev, &sz) == ST_INVALID_ACL, "H10K-10a GetAcesBufferSize(rev=0)");
    CHECK(pAddScoped(bad_rev, 2, 0, 0, valid_sid) == ST_INVALID_ACL, "H10K-10a AddScoped(rev=0)");
    CHECK(pFindAce(bad_rev, 0, NULL) == NULL, "H10K-10a FindAce(rev=0)");
    bad_rev->AclRevision = 5;
    CHECK(pGetAcesSz(bad_rev, &sz) == ST_INVALID_ACL, "H10K-10a GetAcesBufferSize(rev=5)");
    CHECK(pAddScoped(bad_rev, 2, 0, 0, valid_sid) == ST_INVALID_ACL, "H10K-10a AddScoped(rev=5)");

    /* Valid ACL still works (Win11 requires S-1-17-* SECURITY_SCOPED_POLICY_ID_AUTHORITY) */
    BYTE scoped_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 17, 1, 0, 0, 0 }; /* S-1-17-1 */
    bad_rev->AclRevision = 2; bad_rev->AclSize = 64; bad_rev->AceCount = 0;
    CHECK(pAddScoped(bad_rev, 2, 0, 0, valid_sid) == (NTSTATUS)0xC000000Du, "non-S-1-17 AddScoped -> INVALID_PARAMETER");
    CHECK(pAddScoped(bad_rev, 2, 0, 0, scoped_sid) == ST_OK, "valid AddScoped(S-1-17-1)");
    CHECK(pGetAcesSz(bad_rev, &sz) == ST_OK && sz > 0, "valid GetAcesBufferSize sz=%lu", (unsigned long)sz);

    /* 10b: RtlCreateVirtualAccountSid with 15-subauthority base_sid must fail with STATUS_INVALID_SID */
    BYTE sid15[68];
    memset(sid15, 0, sizeof sid15);
    sid15[0] = 1; sid15[1] = 15; sid15[7] = 5;
    US_ uname; init_us(&uname, L"VirtSvc");
    BYTE out_sid[128];
    ULONG out_len = sizeof out_sid;
    NTSTATUS st = pVirtSid(&uname, sid15, out_sid, &out_len);
    CHECK(st == ST_INVALID_SID, "H10K-10b RtlCreateVirtualAccountSid(15 subs) expected 0xC0000078 got 0x%08lx (len=%lu)",
          (unsigned long)st, (unsigned long)out_len);
    ULONG qlen = 0;
    st = pVirtSid(&uname, sid15, NULL, &qlen);
    CHECK(st == ST_INVALID_SID, "H10K-10b RtlCreateVirtualAccountSid(15 subs, query) expected 0xC0000078 got 0x%08lx", (unsigned long)st);

    /* Valid 14-subauthority base_sid -> 15 subauthorities (68 bytes) */
    BYTE sid14[64];
    memset(sid14, 0, sizeof sid14);
    sid14[0] = 1; sid14[1] = 14; sid14[7] = 5;
    out_len = sizeof out_sid;
    st = pVirtSid(&uname, sid14, out_sid, &out_len);
    CHECK(st == ST_OK && out_len == 68 && out_sid[1] == 15,
          "valid 14-sub VirtualAccountSid: st=0x%08lx len=%lu subs=%u", (unsigned long)st, (unsigned long)out_len, out_sid[1]);

    /* NULL base_sid -> 6 subauthorities (32 bytes) */
    out_len = sizeof out_sid;
    st = pVirtSid(&uname, NULL, out_sid, &out_len);
    CHECK(st == ST_OK && out_len == 32 && out_sid[1] == 6,
          "valid NULL-base VirtualAccountSid: st=0x%08lx len=%lu subs=%u", (unsigned long)st, (unsigned long)out_len, out_sid[1]);
}

int main(int argc, char **argv)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) { fprintf(stderr, "no ntdll\n"); return 1; }

    if (argc > 1 && strcmp(argv[1], "watcher_fail") == 0) {
        test_h10k7_watcher_fail(ntdll);
        if (g_fail) return 1;
        printf("TEST_H10_W1F_WATCHER_FAIL OK\n");
        return 0;
    }

    test_h10k6_iocp_cancel_looker_handoff(ntdll);
    test_h10k7_mailslot_nt_async(ntdll);
    test_h10k9_ioring_event_aba(ntdll);
    test_h10k10_acl_and_virtual_sid(ntdll);
    test_h10k8_and_h10k14_ktm(ntdll);

    if (g_fail) {
        fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    printf("TEST_H10_W1F_CORE_IO_1440 OK\n");
    return 0;
}
