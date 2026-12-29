/*
 * Regression tests for Bug Hunt 31 File / Pipe / DirWatch / Threadpool / State / Misc fixes:
 *  - H31-NFP-02: TerminateThread during blocking ReadFile on anonymous pipe releases TT_OBJ_FILE
 *                ref & Linux FD (peer WriteFile promptly fails with ERROR_NO_DATA/ERROR_BROKEN_PIPE),
 *                TerminateThread during ConnectNamedPipe/CallNamedPipeW and ReadDirectoryChangesW.
 *  - H31-NFP-03: TerminateThread during blocking DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE)
 *                and AcquireStateLock does not leak event/queue/StateRepo or crash on callback finish.
 *  - H31-NFP-04: TpAlloc*, RegisterWaitForSingleObject, SubscribeStateChangeNotification, Bem*
 *                reject unwritable/read-only output pointers cleanly without crashing or leaking.
 *  - H31-NFP-06: PublishStateChangeNotification delivers callbacks cleanly.
 *  - H31-NFP-07: FSCTL_QUERY_ALLOCATED_RANGES & GetCompressedFileSizeW on sparse file.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        InterlockedIncrement(&fails); \
    } \
} while (0)

/* ---- 1. H31-NFP-02: TerminateThread during blocking anonymous pipe ReadFile ---- */
struct pipe_rd_arg {
    HANDLE hRead;
    HANDLE started;
};
static DWORD WINAPI anon_pipe_reader(void *p)
{
    struct pipe_rd_arg *a = (struct pipe_rd_arg *)p;
    char buf[64];
    DWORD n = 0;
    SetEvent(a->started);
    ReadFile(a->hRead, buf, sizeof(buf), &n, NULL);
    return 0;
}

static void test_anon_pipe_terminate_read(void)
{
    /* Order A: TerminateThread first, then CloseHandle(hRead) -> peer WriteFile fails promptly. */
    HANDLE hRead = NULL, hWrite = NULL;
    CHECK(CreatePipe(&hRead, &hWrite, NULL, 0), "CreatePipe A err=%lu", GetLastError());
    HANDLE started = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct pipe_rd_arg arg = { hRead, started };
    HANDLE th = CreateThread(NULL, 0, anon_pipe_reader, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread A err=%lu", GetLastError());
    CHECK(WaitForSingleObject(started, 3000) == WAIT_OBJECT_0, "reader started A");
    Sleep(40);
    CHECK(TerminateThread(th, 1), "TerminateThread A err=%lu", GetLastError());
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "wait terminated reader A");
    CloseHandle(th);
    CloseHandle(started);
    CloseHandle(hRead);

    DWORD nw = 0;
    BOOL wok = WriteFile(hWrite, "hello", 5, &nw, NULL);
    DWORD werr = GetLastError();
    CHECK(!wok && (werr == ERROR_NO_DATA || werr == ERROR_BROKEN_PIPE),
          "peer WriteFile after TerminateThread+CloseHandle: ok=%d err=%lu (expected 232 or 109)",
          (int)wok, (unsigned long)werr);
    CloseHandle(hWrite);

    /* Order B: Repeat across 8 iterations to ensure no retire-list corruption or FD leak. */
    for (int i = 0; i < 8; i++) {
        HANDLE r2 = NULL, w2 = NULL;
        CHECK(CreatePipe(&r2, &w2, NULL, 0), "CreatePipe loop %d", i);
        HANDLE st2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct pipe_rd_arg a2 = { r2, st2 };
        HANDLE t2 = CreateThread(NULL, 0, anon_pipe_reader, &a2, 0, NULL);
        CHECK(t2 != NULL, "CreateThread loop %d", i);
        WaitForSingleObject(st2, 3000);
        Sleep(15);
        CHECK(TerminateThread(t2, 1), "TerminateThread loop %d", i);
        WaitForSingleObject(t2, 3000);
        CloseHandle(t2);
        CloseHandle(st2);
        CloseHandle(r2);
        DWORD nw2 = 0;
        BOOL wok2 = WriteFile(w2, "z", 1, &nw2, NULL);
        DWORD we2 = GetLastError();
        CHECK(!wok2 && (we2 == ERROR_NO_DATA || we2 == ERROR_BROKEN_PIPE),
              "loop %d peer WriteFile ok=%d err=%lu", i, (int)wok2, (unsigned long)we2);
        CloseHandle(w2);
    }
}

/* ---- 2. H31-NFP-02: TerminateThread during blocking ConnectNamedPipe & CallNamedPipeW ---- */
struct np_arg {
    HANDLE hPipe;
    const WCHAR *name;
    HANDLE started;
};
static DWORD WINAPI np_connect_thread(void *p)
{
    struct np_arg *a = (struct np_arg *)p;
    SetEvent(a->started);
    ConnectNamedPipe(a->hPipe, NULL);
    return 0;
}
static DWORD WINAPI np_call_thread(void *p)
{
    struct np_arg *a = (struct np_arg *)p;
    char out[32];
    DWORD got = 0;
    SetEvent(a->started);
    CallNamedPipeW(a->name, "ping", 4, out, sizeof(out), &got, 5000);
    return 0;
}

static void test_named_pipe_terminate(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_h31_np_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                   1, 4096, 4096, 1000, NULL);
    CHECK(hSrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW err=%lu", GetLastError());
    if (hSrv == INVALID_HANDLE_VALUE) return;

    HANDLE started = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct np_arg a = { hSrv, pname, started };
    HANDLE th = CreateThread(NULL, 0, np_connect_thread, &a, 0, NULL);
    CHECK(th != NULL, "CreateThread ConnectNamedPipe");
    WaitForSingleObject(started, 3000);
    Sleep(40);
    CHECK(TerminateThread(th, 1), "TerminateThread ConnectNamedPipe err=%lu", GetLastError());
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(started);
    CloseHandle(hSrv);

    /* Now create a server that connects but never replies, and terminate a client in CallNamedPipeW. */
    WCHAR pname2[128];
    swprintf(pname2, 128, L"\\\\.\\pipe\\tt_h31_cnp_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hSrv2 = CreateNamedPipeW(pname2, PIPE_ACCESS_DUPLEX,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                    1, 4096, 4096, 1000, NULL);
    CHECK(hSrv2 != INVALID_HANDLE_VALUE, "CreateNamedPipeW 2 err=%lu", GetLastError());
    if (hSrv2 != INVALID_HANDLE_VALUE) {
        HANDLE st2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct np_arg a2 = { NULL, pname2, st2 };
        HANDLE th2 = CreateThread(NULL, 0, np_call_thread, &a2, 0, NULL);
        CHECK(th2 != NULL, "CreateThread CallNamedPipeW");
        WaitForSingleObject(st2, 3000);
        BOOL cok = ConnectNamedPipe(hSrv2, NULL) || GetLastError() == ERROR_PIPE_CONNECTED;
        CHECK(cok, "ConnectNamedPipe 2 err=%lu", GetLastError());
        Sleep(40);
        CHECK(TerminateThread(th2, 1), "TerminateThread CallNamedPipeW err=%lu", GetLastError());
        WaitForSingleObject(th2, 3000);
        CloseHandle(th2);
        CloseHandle(st2);
        /* Because CallNamedPipeW closed its client handle on teardown, server ReadFile should drain/see broken pipe. */
        char buf[32];
        DWORD got = 0;
        ReadFile(hSrv2, buf, sizeof(buf), &got, NULL); /* drain "ping" if present */
        BOOL rok = ReadFile(hSrv2, buf, sizeof(buf), &got, NULL);
        DWORD rerr = GetLastError();
        CHECK(!rok && (rerr == ERROR_BROKEN_PIPE || rerr == ERROR_PIPE_NOT_CONNECTED),
              "server ReadFile after CallNamedPipeW TerminateThread: ok=%d err=%lu",
              (int)rok, (unsigned long)rerr);
        CloseHandle(hSrv2);
    }
}

/* ---- 3. H31-NFP-02: TerminateThread during blocking ReadDirectoryChangesW ---- */
struct dw_arg {
    HANDLE hDir;
    HANDLE started;
};
static DWORD WINAPI dw_wait_thread(void *p)
{
    struct dw_arg *a = (struct dw_arg *)p;
    DWORD buf[64];
    DWORD ret = 0;
    SetEvent(a->started);
    ReadDirectoryChangesW(a->hDir, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &ret, NULL, NULL);
    return 0;
}

static void test_dirwatch_terminate(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%stt_h31_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    RemoveDirectoryW(dir);
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW err=%lu", GetLastError());
    HANDLE hDir = CreateFileW(dir, FILE_LIST_DIRECTORY,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hDir != INVALID_HANDLE_VALUE, "CreateFileW dir err=%lu", GetLastError());
    if (hDir != INVALID_HANDLE_VALUE) {
        HANDLE started = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct dw_arg a = { hDir, started };
        HANDLE th = CreateThread(NULL, 0, dw_wait_thread, &a, 0, NULL);
        CHECK(th != NULL, "CreateThread dirwatch");
        WaitForSingleObject(started, 3000);
        Sleep(40);
        CHECK(TerminateThread(th, 1), "TerminateThread dirwatch err=%lu", GetLastError());
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CloseHandle(started);
        CloseHandle(hDir);
    }
    CHECK(RemoveDirectoryW(dir), "RemoveDirectoryW after dirwatch TerminateThread err=%lu", GetLastError());
}

/* ---- 4. H31-NFP-03: TerminateThread during blocking DeleteTimerQueueEx ---- */
static HANDLE g_tq_entered, g_tq_release, g_tq_done;
static void CALLBACK tq_hold_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    SetEvent(g_tq_entered);
    WaitForSingleObject(g_tq_release, 5000);
    SetEvent(g_tq_done);
}
struct tq_del_arg {
    HANDLE q;
    HANDLE started;
};
static DWORD WINAPI tq_deleter_thread(void *p)
{
    struct tq_del_arg *a = (struct tq_del_arg *)p;
    SetEvent(a->started);
    DeleteTimerQueueEx(a->q, INVALID_HANDLE_VALUE);
    return 0;
}

static void test_delete_timer_queue_terminate(void)
{
    g_tq_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tq_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tq_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE q = CreateTimerQueue();
    CHECK(q != NULL, "CreateTimerQueue err=%lu", GetLastError());
    HANDLE tm = NULL;
    CHECK(CreateTimerQueueTimer(&tm, q, tq_hold_cb, NULL, 1, 0, 0), "CreateTimerQueueTimer err=%lu", GetLastError());
    CHECK(WaitForSingleObject(g_tq_entered, 3000) == WAIT_OBJECT_0, "timer callback entered");

    HANDLE started = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct tq_del_arg a = { q, started };
    HANDLE th = CreateThread(NULL, 0, tq_deleter_thread, &a, 0, NULL);
    CHECK(th != NULL, "CreateThread DeleteTimerQueueEx");
    WaitForSingleObject(started, 3000);
    Sleep(40);
    CHECK(TerminateThread(th, 1), "TerminateThread DeleteTimerQueueEx err=%lu", GetLastError());
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(started);

    /* Release the blocked timer callback and ensure queue cleanup completes without crash. */
    SetEvent(g_tq_release);
    CHECK(WaitForSingleObject(g_tq_done, 3000) == WAIT_OBJECT_0, "timer callback exited cleanly");
    Sleep(30);
    CloseHandle(g_tq_entered);
    CloseHandle(g_tq_release);
    CloseHandle(g_tq_done);
}

/* ---- 5. H31-NFP-04 & H31-NFP-06: TpAlloc*, RegisterWait, State, Bem bad out ptrs ---- */
static void CALLBACK dummy_work_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; }
static void CALLBACK dummy_timer_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)c; (void)t; }
static void CALLBACK dummy_wait_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; }
static void CALLBACK dummy_io_cb(PTP_CALLBACK_INSTANCE i, void *c, void *o, ULONG r, ULONG_PTR n, PTP_IO io) { (void)i; (void)c; (void)o; (void)r; (void)n; (void)io; }
static void CALLBACK dummy_regwait_cb(void *c, BOOLEAN f) { (void)c; (void)f; }

static volatile LONG g_state_cb_hits;
static void WINAPI state_change_cb(void *ctx)
{
    if (ctx == (void *)(uintptr_t)0x1234) InterlockedIncrement(&g_state_cb_hits);
}
typedef BOOL (WINAPI *pAcquireStateLock_fn)(HANDLE, DWORD);
struct sl_wait_arg {
    pAcquireStateLock_fn fn;
    HANDLE lk;
    HANDLE started;
};
static DWORD WINAPI state_lock_waiter(void *p)
{
    struct sl_wait_arg *a = (struct sl_wait_arg *)p;
    SetEvent(a->started);
    a->fn(a->lk, INFINITE);
    return 0;
}

static void test_bad_out_ptrs_and_state(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY err=%lu", GetLastError());
    if (!ro) return;

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef LONG (WINAPI *pTpAllocPool_t)(void **, void *);
    typedef LONG (WINAPI *pTpAllocWork_t)(void **, PTP_WORK_CALLBACK, void *, void *);
    typedef LONG (WINAPI *pTpAllocTimer_t)(void **, PTP_TIMER_CALLBACK, void *, void *);
    typedef LONG (WINAPI *pTpAllocWait_t)(void **, PTP_WAIT_CALLBACK, void *, void *);
    typedef LONG (WINAPI *pTpAllocCG_t)(void **);
    typedef LONG (WINAPI *pTpAllocIo_t)(void **, HANDLE, PTP_WIN32_IO_CALLBACK, void *, void *);

    pTpAllocPool_t pPool = (pTpAllocPool_t)(void *)GetProcAddress(nt, "TpAllocPool");
    pTpAllocWork_t pWork = (pTpAllocWork_t)(void *)GetProcAddress(nt, "TpAllocWork");
    pTpAllocTimer_t pTimer = (pTpAllocTimer_t)(void *)GetProcAddress(nt, "TpAllocTimer");
    pTpAllocWait_t pWait = (pTpAllocWait_t)(void *)GetProcAddress(nt, "TpAllocWait");
    pTpAllocCG_t pCG = (pTpAllocCG_t)(void *)GetProcAddress(nt, "TpAllocCleanupGroup");
    pTpAllocIo_t pIo = (pTpAllocIo_t)(void *)GetProcAddress(nt, "TpAllocIoCompletion");

    if (pPool) CHECK(pPool((void **)ro, NULL) < 0, "TpAllocPool RO out");
    if (pWork) CHECK(pWork((void **)ro, dummy_work_cb, NULL, NULL) < 0, "TpAllocWork RO out");
    if (pTimer) CHECK(pTimer((void **)ro, dummy_timer_cb, NULL, NULL) < 0, "TpAllocTimer RO out");
    if (pWait) CHECK(pWait((void **)ro, dummy_wait_cb, NULL, NULL) < 0, "TpAllocWait RO out");
    if (pCG) CHECK(pCG((void **)ro) < 0, "TpAllocCleanupGroup RO out");
    if (pIo) {
        WCHAR tmp[MAX_PATH], fn[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(fn, MAX_PATH, L"%stt_h31_io_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(pIo((void **)ro, hf, dummy_io_cb, NULL, NULL) < 0, "TpAllocIoCompletion RO out");
            CloseHandle(hf);
        }
    }

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!RegisterWaitForSingleObject((HANDLE *)ro, ev, dummy_regwait_cb, NULL, 100, WT_EXECUTEONLYONCE),
          "RegisterWaitForSingleObject RO out");
    CloseHandle(ev);

    /* KernelBase State & Bem checks */
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (kb) {
        typedef HANDLE (WINAPI *pOpenStateExplicit_t)(const WCHAR *, const WCHAR *);
        typedef BOOL (WINAPI *pCloseState_t)(HANDLE);
        typedef HANDLE (WINAPI *pCreateStateLock_t)(HANDLE, const WCHAR *);
        typedef BOOL (WINAPI *pAcquireStateLock_t)(HANDLE, DWORD);
        typedef BOOL (WINAPI *pReleaseStateLock_t)(HANDLE);
        typedef BOOL (WINAPI *pCloseStateLock_t)(HANDLE);
        typedef HANDLE (WINAPI *pCreateStateChangeNotification_t)(HANDLE, const WCHAR *);
        typedef BOOL (WINAPI *pCloseStateChangeNotification_t)(HANDLE);
        typedef BOOL (WINAPI *pSubscribe_t)(HANDLE, void (WINAPI *)(void *), void *, HANDLE *);
        typedef BOOL (WINAPI *pUnsubscribe_t)(HANDLE);
        typedef BOOL (WINAPI *pPublish_t)(HANDLE);
        typedef HRESULT (WINAPI *pBemCreateRef_t)(const GUID *, void *, void (WINAPI *)(void *), void **);
        typedef HRESULT (WINAPI *pBemCopyRef_t)(void *, void **);
        typedef void (WINAPI *pBemFreeRef_t)(void *);

        pOpenStateExplicit_t pOpenState = (pOpenStateExplicit_t)(void *)GetProcAddress(kb, "OpenStateExplicit");
        pCloseState_t pCloseState = (pCloseState_t)(void *)GetProcAddress(kb, "CloseState");
        pCreateStateLock_t pCreateLock = (pCreateStateLock_t)(void *)GetProcAddress(kb, "CreateStateLock");
        pAcquireStateLock_t pAcquireLock = (pAcquireStateLock_t)(void *)GetProcAddress(kb, "AcquireStateLock");
        pReleaseStateLock_t pReleaseLock = (pReleaseStateLock_t)(void *)GetProcAddress(kb, "ReleaseStateLock");
        pCloseStateLock_t pCloseLock = (pCloseStateLock_t)(void *)GetProcAddress(kb, "CloseStateLock");
        pCreateStateChangeNotification_t pCreateNotif = (pCreateStateChangeNotification_t)(void *)GetProcAddress(kb, "CreateStateChangeNotification");
        pCloseStateChangeNotification_t pCloseNotif = (pCloseStateChangeNotification_t)(void *)GetProcAddress(kb, "CloseStateChangeNotification");
        pSubscribe_t pSub = (pSubscribe_t)(void *)GetProcAddress(kb, "SubscribeStateChangeNotification");
        pUnsubscribe_t pUnsub = (pUnsubscribe_t)(void *)GetProcAddress(kb, "UnsubscribeStateChangeNotification");
        pPublish_t pPub = (pPublish_t)(void *)GetProcAddress(kb, "PublishStateChangeNotification");
        pBemCreateRef_t pBemCreate = (pBemCreateRef_t)(void *)GetProcAddress(kb, "BemCreateReference");
        pBemCopyRef_t pBemCopy = (pBemCopyRef_t)(void *)GetProcAddress(kb, "BemCopyReference");
        pBemFreeRef_t pBemFree = (pBemFreeRef_t)(void *)GetProcAddress(kb, "BemFreeReference");

        if (pOpenState && pCloseState && pCreateNotif && pCloseNotif && pSub && pUnsub && pPub) {
            HANDLE st = pOpenState(L"S-1-5-21-1-2-3-1000", L"TestPkg_h31_1440");
            CHECK(st != NULL, "OpenStateExplicit err=%lu", GetLastError());
            if (st) {
                HANDLE nf = pCreateNotif(st, L"h31_notif");
                CHECK(nf != NULL, "CreateStateChangeNotification err=%lu", GetLastError());
                if (nf) {
                    CHECK(!pSub(nf, state_change_cb, (void *)(uintptr_t)0x1234, (HANDLE *)ro) &&
                          GetLastError() == ERROR_NOACCESS,
                          "SubscribeStateChangeNotification RO out err=%lu", GetLastError());
                    HANDLE sub = NULL;
                    CHECK(pSub(nf, state_change_cb, (void *)(uintptr_t)0x1234, &sub) && sub != NULL,
                          "SubscribeStateChangeNotification valid err=%lu", GetLastError());
                    g_state_cb_hits = 0;
                    CHECK(pPub(nf), "PublishStateChangeNotification err=%lu", GetLastError());
                    CHECK(g_state_cb_hits == 1, "PublishStateChangeNotification hits=%ld", (long)g_state_cb_hits);
                    if (sub) pUnsub(sub);
                    pCloseNotif(nf);
                }
                if (pCreateLock && pAcquireLock && pReleaseLock && pCloseLock) {
                    HANDLE lk = pCreateLock(st, L"h31_lock");
                    CHECK(lk != NULL, "CreateStateLock err=%lu", GetLastError());
                    if (lk) {
                        CHECK(pAcquireLock(lk, 1000), "AcquireStateLock main err=%lu", GetLastError());
                        HANDLE sl_st = CreateEventW(NULL, TRUE, FALSE, NULL);
                        struct sl_wait_arg sla = { pAcquireLock, lk, sl_st };
                        HANDLE sl_th = CreateThread(NULL, 0, state_lock_waiter, &sla, 0, NULL);
                        CHECK(sl_th != NULL, "CreateThread AcquireStateLock");
                        WaitForSingleObject(sl_st, 3000);
                        Sleep(40);
                        CHECK(TerminateThread(sl_th, 1), "TerminateThread AcquireStateLock err=%lu", GetLastError());
                        WaitForSingleObject(sl_th, 3000);
                        CloseHandle(sl_th);
                        CloseHandle(sl_st);
                        CHECK(pReleaseLock(lk), "ReleaseStateLock main err=%lu", GetLastError());
                        CHECK(pCloseLock(lk), "CloseStateLock err=%lu", GetLastError());
                    }
                }
                pCloseState(st);
            }
        }
        if (pBemCreate && pBemCopy && pBemFree) {
            GUID g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            int dummy = 42;
            CHECK(pBemCreate(&g, &dummy, NULL, (void **)ro) == E_POINTER, "BemCreateReference RO out");
            void *ref = NULL;
            CHECK(pBemCreate(&g, &dummy, NULL, &ref) == S_OK && ref != NULL, "BemCreateReference valid");
            if (ref) {
                CHECK(pBemCopy(ref, (void **)ro) == E_POINTER, "BemCopyReference RO out");
                pBemFree(ref);
            }
        }
    }

    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- 6. H31-NFP-07: FSCTL_QUERY_ALLOCATED_RANGES sparse file sanity ---- */
static void test_sparse_ranges(void)
{
    WCHAR tmp[MAX_PATH], fn[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(fn, MAX_PATH, L"%stt_h31_sparse_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW sparse err=%lu", GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    DWORD br = 0;
    CHECK(DeviceIoControl(hf, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL),
          "FSCTL_SET_SPARSE err=%lu", GetLastError());

    char blk[4096];
    memset(blk, 'A', sizeof(blk));
    DWORD nw = 0;
    CHECK(WriteFile(hf, blk, sizeof(blk), &nw, NULL) && nw == sizeof(blk), "write sparse head");
    LARGE_INTEGER pos;
    pos.QuadPart = 256 * 1024;
    CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN), "seek sparse tail");
    CHECK(WriteFile(hf, blk, sizeof(blk), &nw, NULL) && nw == sizeof(blk), "write sparse tail");

    FILE_ALLOCATED_RANGE_BUFFER q = {};
    q.FileOffset.QuadPart = 0;
    q.Length.QuadPart = 512 * 1024;
    FILE_ALLOCATED_RANGE_BUFFER out[8] = {};
    DWORD out_bytes = 0;
    CHECK(DeviceIoControl(hf, FSCTL_QUERY_ALLOCATED_RANGES, &q, sizeof(q), out, sizeof(out), &out_bytes, NULL),
          "FSCTL_QUERY_ALLOCATED_RANGES err=%lu", GetLastError());
    DWORD n_ranges = out_bytes / (DWORD)sizeof(out[0]);
    CHECK(n_ranges >= 1 && n_ranges <= 8, "sparse n_ranges=%lu", (unsigned long)n_ranges);
    CloseHandle(hf);

    DWORD hi = 0;
    DWORD lo = GetCompressedFileSizeW(fn, &hi);
    CHECK(lo != INVALID_FILE_SIZE || GetLastError() == NO_ERROR,
          "GetCompressedFileSizeW err=%lu", GetLastError());
    DeleteFileW(fn);
}

/* ---- 7. Review Fix #1: ObjRetireGuard always_inline nested normal I/O ---- */
struct echo_srv_arg {
    const WCHAR *name;
    HANDLE ready;
    int iters;
};
static DWORD WINAPI np_echo_server(void *p)
{
    struct echo_srv_arg *a = (struct echo_srv_arg *)p;
    HANDLE hSrv = CreateNamedPipeW(a->name, PIPE_ACCESS_DUPLEX,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                   1, 4096, 4096, 2000, NULL);
    if (hSrv == INVALID_HANDLE_VALUE) { SetEvent(a->ready); return 1; }
    SetEvent(a->ready);
    for (int i = 0; i < a->iters; i++) {
        if (ConnectNamedPipe(hSrv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED) {
            char buf[32];
            DWORD nr = 0, nw = 0;
            if (ReadFile(hSrv, buf, sizeof(buf), &nr, NULL))
                WriteFile(hSrv, buf, nr, &nw, NULL);
            FlushFileBuffers(hSrv);
            DisconnectNamedPipe(hSrv);
        }
    }
    CloseHandle(hSrv);
    return 0;
}

static void test_obj_retire_guard_inline_nested(void)
{
    /* CallNamedPipeW -> TransactNamedPipe -> pipe_io_on nests multiple ObjRetireGuards on one thread.
     * Without always_inline on ObjRetireGuard ctor/dtor, UnwindUndo records the ctor's dead frame and
     * prematurely retires the live handle/object on subsequent nested guards. */
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_h31_inline_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct echo_srv_arg a = { pname, ready, 16 };
    HANDLE srv = CreateThread(NULL, 0, np_echo_server, &a, 0, NULL);
    CHECK(srv != NULL, "CreateThread echo srv");
    WaitForSingleObject(ready, 3000);
    for (int i = 0; i < 16; i++) {
        char req[16], rep[16];
        DWORD got = 0;
        int n = snprintf(req, sizeof(req), "msg-%02d", i);
        BOOL ok = CallNamedPipeW(pname, req, (DWORD)n, rep, sizeof(rep), &got, 3000);
        CHECK(ok && got == (DWORD)n && memcmp(req, rep, (size_t)n) == 0,
              "CallNamedPipeW nested iter %d ok=%d got=%lu err=%lu", i, (int)ok, (unsigned long)got, GetLastError());
    }
    CHECK(WaitForSingleObject(srv, 5000) == WAIT_OBJECT_0, "echo srv join");
    CloseHandle(srv);
    CloseHandle(ready);
}

/* ---- 8. Review Fix #2: rundown_terminated defer window + immediate post-TerminateThread drain ---- */
static volatile LONG g_drain_stop;
static DWORD WINAPI concurrent_drainer_thread(void *p)
{
    (void)p;
    HANDLE r = NULL, w = NULL;
    if (!CreatePipe(&r, &w, NULL, 0)) return 1;
    char c = 'x';
    while (!InterlockedCompareExchange(&g_drain_stop, 0, 0)) {
        DWORD n = 0;
        WriteFile(w, &c, 1, &n, NULL);
        ReadFile(r, &c, 1, &n, NULL);
    }
    CloseHandle(r);
    CloseHandle(w);
    return 0;
}

struct srv_read_arg {
    HANDLE hSrv;
    HANDLE blocked;
    BOOL ok;
    DWORD err;
};
static DWORD WINAPI np_blocked_server_reader(void *p)
{
    struct srv_read_arg *a = (struct srv_read_arg *)p;
    char buf[32];
    DWORD got = 0;
    /* Drain initial "ping" sent by CallNamedPipeW, then block waiting for EOF/data. */
    ReadFile(a->hSrv, buf, sizeof(buf), &got, NULL);
    SetEvent(a->blocked);
    a->ok = ReadFile(a->hSrv, buf, sizeof(buf), &got, NULL);
    a->err = GetLastError();
    return 0;
}

struct close_arg {
    HANDLE h;
    HANDLE started;
};
static DWORD WINAPI async_closer_thread(void *p)
{
    struct close_arg *a = (struct close_arg *)p;
    SetEvent(a->started);
    CloseHandle(a->h);
    return 0;
}

static void test_rundown_defer_and_immediate_drain(void)
{
    /* 8a. CloseHandle(r) races concurrently with TerminateThread (holding r's last handle while
     * sio_close_wait waits for the blocked reader) while a concurrent drainer hammers tt_retire_obj_drain()
     * during rundown_terminated. */
    InterlockedExchange(&g_drain_stop, 0);
    HANDLE drainer = CreateThread(NULL, 0, concurrent_drainer_thread, NULL, 0, NULL);
    CHECK(drainer != NULL, "CreateThread drainer");

    for (int i = 0; i < 8; i++) {
        HANDLE r = NULL, w = NULL;
        CHECK(CreatePipe(&r, &w, NULL, 0), "CreatePipe defer %d", i);
        HANDLE st = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct pipe_rd_arg a = { r, st };
        HANDLE th = CreateThread(NULL, 0, anon_pipe_reader, &a, 0, NULL);
        CHECK(th != NULL, "CreateThread defer reader %d", i);
        WaitForSingleObject(st, 3000);
        Sleep(15);
        /* Start CloseHandle(r) concurrently before TerminateThread so last-close races rundown_terminated. */
        HANDLE cl_st = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct close_arg ca = { r, cl_st };
        HANDLE cl_th = CreateThread(NULL, 0, async_closer_thread, &ca, 0, NULL);
        CHECK(cl_th != NULL, "CreateThread defer closer %d", i);
        WaitForSingleObject(cl_st, 3000);
        Sleep(5);
        CHECK(TerminateThread(th, 1), "TerminateThread defer %d err=%lu", i, GetLastError());
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "wait defer reader %d", i);
        CHECK(WaitForSingleObject(cl_th, 3000) == WAIT_OBJECT_0, "wait defer closer %d", i);
        CloseHandle(cl_th);
        CloseHandle(cl_st);
        CloseHandle(th);
        CloseHandle(st);
        DWORD nw = 0;
        BOOL wok = WriteFile(w, "z", 1, &nw, NULL);
        DWORD werr = GetLastError();
        CHECK(!wok && (werr == ERROR_NO_DATA || werr == ERROR_BROKEN_PIPE),
              "defer %d peer WriteFile ok=%d err=%lu", i, (int)wok, (unsigned long)werr);
        CloseHandle(w);
    }

    /* 8b. CloseHandle(hDir) races TerminateThread during ReadDirectoryChangesW, then RemoveDirectoryW
     * succeeds immediately with no intervening file ops. */
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%stt_h31_dw_pre_%lu", tmp, (unsigned long)GetCurrentProcessId());
    RemoveDirectoryW(dir);
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW pre-close err=%lu", GetLastError());
    HANDLE hDir = CreateFileW(dir, FILE_LIST_DIRECTORY,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hDir != INVALID_HANDLE_VALUE, "CreateFileW dir pre-close err=%lu", GetLastError());
    if (hDir != INVALID_HANDLE_VALUE) {
        HANDLE st = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct dw_arg a = { hDir, st };
        HANDLE th = CreateThread(NULL, 0, dw_wait_thread, &a, 0, NULL);
        CHECK(th != NULL, "CreateThread dw pre-close");
        WaitForSingleObject(st, 3000);
        Sleep(30);
        HANDLE cl_st = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct close_arg ca = { hDir, cl_st };
        HANDLE cl_th = CreateThread(NULL, 0, async_closer_thread, &ca, 0, NULL);
        CHECK(cl_th != NULL, "CreateThread dw closer");
        WaitForSingleObject(cl_st, 3000);
        Sleep(5);
        CHECK(TerminateThread(th, 1), "TerminateThread dw pre-close err=%lu", GetLastError());
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "wait dw pre-close");
        CHECK(WaitForSingleObject(cl_th, 3000) == WAIT_OBJECT_0, "wait dw closer");
        CloseHandle(cl_th);
        CloseHandle(cl_st);
        CloseHandle(th);
        CloseHandle(st);
    }
    CHECK(RemoveDirectoryW(dir), "RemoveDirectoryW after pre-close TerminateThread err=%lu", GetLastError());

    InterlockedExchange(&g_drain_stop, 1);
    if (drainer) { WaitForSingleObject(drainer, 3000); CloseHandle(drainer); }

    /* 8c. Server is ALREADY blocked in ReadFile when client in CallNamedPipeW is terminated.
     * Main performs NO file/pipe/close call after TerminateThread — TerminateThread itself must
     * drain retired handles off-NoSuspend so the already-blocked server wakes immediately with BROKEN_PIPE. */
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_h31_immdrain_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                   1, 4096, 4096, 1000, NULL);
    CHECK(hSrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW immdrain err=%lu", GetLastError());
    if (hSrv != INVALID_HANDLE_VALUE) {
        HANDLE st = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct np_arg na = { NULL, pname, st };
        HANDLE cli = CreateThread(NULL, 0, np_call_thread, &na, 0, NULL);
        CHECK(cli != NULL, "CreateThread immdrain cli");
        WaitForSingleObject(st, 3000);
        CHECK(ConnectNamedPipe(hSrv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe immdrain");
        HANDLE blocked = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct srv_read_arg sa = { hSrv, blocked, TRUE, 0 };
        HANDLE srv_rd = CreateThread(NULL, 0, np_blocked_server_reader, &sa, 0, NULL);
        CHECK(srv_rd != NULL, "CreateThread immdrain srv_rd");
        CHECK(WaitForSingleObject(blocked, 3000) == WAIT_OBJECT_0, "srv_rd blocked");
        Sleep(30);
        CHECK(TerminateThread(cli, 1), "TerminateThread immdrain cli err=%lu", GetLastError());
        /* Wait for srv_rd WITHOUT touching any file/pipe handles on main thread! */
        DWORD wr = WaitForSingleObject(srv_rd, 3000);
        CHECK(wr == WAIT_OBJECT_0, "already-blocked server woke immediately after TerminateThread (wr=%lu)", (unsigned long)wr);
        CHECK(!sa.ok && (sa.err == ERROR_BROKEN_PIPE || sa.err == ERROR_PIPE_NOT_CONNECTED),
              "already-blocked server ReadFile ok=%d err=%lu", (int)sa.ok, (unsigned long)sa.err);
        WaitForSingleObject(cli, 3000);
        CloseHandle(srv_rd);
        CloseHandle(blocked);
        CloseHandle(cli);
        CloseHandle(st);
        CloseHandle(hSrv);
    }
}

/* ---- 9. Review Fix #3: wait_set clear_handle_under_lock() (no leaked obj ref, no closed w->handle) ---- */
static volatile LONG g_tp_wait_fired;
static HANDLE g_tp_wait_done;
static void CALLBACK tp_wait_fire_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WAIT w, TP_WAIT_RESULT res)
{
    (void)inst; (void)ctx; (void)w;
    if (res == WAIT_OBJECT_0) InterlockedIncrement(&g_tp_wait_fired);
    if (g_tp_wait_done) SetEvent(g_tp_wait_done);
}

struct tp_arm_arg {
    PTP_WAIT w;
    HANDLE ev;
    HANDLE started;
};
static DWORD WINAPI tp_wait_arm_loop(void *p)
{
    struct tp_arm_arg *a = (struct tp_arm_arg *)p;
    SetEvent(a->started);
    for (int i = 0; i < 400; i++)
        SetThreadpoolWait(a->w, a->ev, NULL);
    return 0;
}

static volatile LONG g_tp_churn_stop;
struct tp_churn_arg {
    PTP_WAIT w;
    HANDLE ev_alt;
};
static DWORD WINAPI tp_wait_churn_thread(void *p)
{
    struct tp_churn_arg *a = (struct tp_churn_arg *)p;
    while (!InterlockedCompareExchange(&g_tp_churn_stop, 0, 0)) {
        SetThreadpoolWait(a->w, a->ev_alt, NULL);
        SetThreadpoolWait(a->w, NULL, NULL);
    }
    return 0;
}

static void test_wait_set_clear_handle_under_lock(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef LONG (WINAPI *pNtQueryObject_t)(HANDLE, int, void *, ULONG, ULONG *);
    pNtQueryObject_t pQo = (pNtQueryObject_t)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(pQo != NULL, "NtQueryObject present");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_alt = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL && ev_alt != NULL, "CreateEventW wait_set");
    if (!ev || !ev_alt) return;

    ULONG base_obi[14] = {0};
    ULONG ret = 0;
    CHECK(pQo && pQo(ev, 0, base_obi, sizeof(base_obi), &ret) == 0, "NtQueryObject base");
    ULONG base_hcnt = base_obi[2], base_pcnt = base_obi[3];

    PTP_WAIT w = CreateThreadpoolWait(tp_wait_fire_cb, NULL, NULL);
    CHECK(w != NULL, "CreateThreadpoolWait");
    if (w) {
        InterlockedExchange(&g_tp_churn_stop, 0);
        struct tp_churn_arg ca = { w, ev_alt };
        HANDLE churn = CreateThread(NULL, 0, tp_wait_churn_thread, &ca, 0, NULL);
        CHECK(churn != NULL, "CreateThread tp churn");

        for (int i = 0; i < 16; i++) {
            HANDLE st = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct tp_arm_arg aa = { w, ev, st };
            HANDLE th = CreateThread(NULL, 0, tp_wait_arm_loop, &aa, 0, NULL);
            CHECK(th != NULL, "CreateThread tp arm %d", i);
            WaitForSingleObject(st, 3000);
            Sleep(3);
            TerminateThread(th, 1);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
            CloseHandle(st);
        }

        InterlockedExchange(&g_tp_churn_stop, 1);
        if (churn) { WaitForSingleObject(churn, 3000); CloseHandle(churn); }

        /* Verify arming w on ev still fires cleanly (w->handle was NOT closed by h_guard). */
        g_tp_wait_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        InterlockedExchange(&g_tp_wait_fired, 0);
        SetThreadpoolWait(w, ev, NULL);
        SetEvent(ev);
        CHECK(WaitForSingleObject(g_tp_wait_done, 3000) == WAIT_OBJECT_0,
              "TP_WAIT callback signaled done after wait_set terminate stress");
        WaitForThreadpoolWaitCallbacks(w, FALSE);
        CHECK(InterlockedCompareExchange(&g_tp_wait_fired, 0, 0) == 1,
              "TP_WAIT fired after wait_set terminate stress: hits=%ld", (long)g_tp_wait_fired);
        CloseHandle(g_tp_wait_done);
        g_tp_wait_done = NULL;

        SetThreadpoolWait(w, NULL, NULL);
        WaitForThreadpoolWaitCallbacks(w, TRUE);
        CloseThreadpoolWait(w);

        /* Poll briefly for waiter thread to close stale dup handle; verify zero handle/ref leaks! */
        ULONG cur_obi[14] = {0};
        for (int tries = 0; tries < 200; tries++) {
            if (pQo && pQo(ev, 0, cur_obi, sizeof(cur_obi), &ret) == 0 &&
                cur_obi[2] == base_hcnt && cur_obi[3] == base_pcnt)
                break;
            Sleep(10);
        }
        CHECK(cur_obi[2] == base_hcnt && cur_obi[3] == base_pcnt,
              "ev leak check: hcnt=%lu (base %lu) pcnt=%lu (base %lu)",
              (unsigned long)cur_obi[2], (unsigned long)base_hcnt,
              (unsigned long)cur_obi[3], (unsigned long)base_pcnt);
    }
    CloseHandle(ev_alt);
    CloseHandle(ev);
}

/* ---- 10. Review Fix #4: BemCopyReference rollback invokes BemFreeReference(h) ---- */
static volatile LONG g_bem_free_hits;
static void * volatile g_bem_free_last_iface;
static void WINAPI bem_free_track_cb(void *iface)
{
    g_bem_free_last_iface = iface;
    InterlockedIncrement(&g_bem_free_hits);
}

typedef HRESULT (WINAPI *pBemCopyRef_race_t)(void *, void **);
typedef void (WINAPI *pBemFreeRef_race_t)(void *);
struct bem_race_arg {
    pBemCopyRef_race_t pCopy;
    pBemFreeRef_race_t pFree;
    void *ref;
    void **slot;
    HANDLE go;
    HRESULT hr;
    void *copied;
};
static DWORD WINAPI bem_race_copier(void *p)
{
    struct bem_race_arg *a = (struct bem_race_arg *)p;
    WaitForSingleObject(a->go, 3000);
    a->hr = a->pCopy(a->ref, a->slot);
    if (a->hr == S_OK) a->copied = *a->slot;
    return 0;
}
static DWORD WINAPI bem_race_freer(void *p)
{
    struct bem_race_arg *a = (struct bem_race_arg *)p;
    DWORD old = 0;
    WaitForSingleObject(a->go, 3000);
    VirtualProtect(a->slot, 4096, PAGE_READONLY, &old);
    a->pFree(a->ref);
    return 0;
}

static void test_bem_copy_rollback_free_cb(void)
{
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (!kb) return;
    typedef HRESULT (WINAPI *pBemCreateRef_t)(const GUID *, void *, void (WINAPI *)(void *), void **);
    pBemCreateRef_t pBemCreate = (pBemCreateRef_t)(void *)GetProcAddress(kb, "BemCreateReference");
    pBemCopyRef_race_t pBemCopy = (pBemCopyRef_race_t)(void *)GetProcAddress(kb, "BemCopyReference");
    pBemFreeRef_race_t pBemFree = (pBemFreeRef_race_t)(void *)GetProcAddress(kb, "BemFreeReference");
    if (!pBemCreate || !pBemCopy || !pBemFree) return;

    void **page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc bem race page");
    if (!page) return;

    GUID g = { 0x22334455, 0x6677, 0x8899, { 9, 8, 7, 6, 5, 4, 3, 2 } };
    int dummy = 99;

    /* Deterministic RO check with real free_cb: failed copy must not leak ref or skip free_cb. */
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &old);
    InterlockedExchange(&g_bem_free_hits, 0);
    g_bem_free_last_iface = NULL;
    void *ref = NULL;
    CHECK(pBemCreate(&g, &dummy, bem_free_track_cb, &ref) == S_OK && ref != NULL, "BemCreateReference cb");
    if (ref) {
        CHECK(pBemCopy(ref, page) == E_POINTER, "BemCopyReference RO with cb");
        CHECK(InterlockedCompareExchange(&g_bem_free_hits, 0, 0) == 0, "free_cb not called while original ref live");
        pBemFree(ref);
        CHECK(InterlockedCompareExchange(&g_bem_free_hits, 0, 0) == 1 && g_bem_free_last_iface == &dummy,
              "free_cb called once with exact iface after BemFreeReference (hits=%ld)", (long)g_bem_free_hits);
    }

    /* Concurrent race: BemCopyReference vs VirtualProtect(PAGE_READONLY) + BemFreeReference(ref).
     * Across every interleaving (including failing the final tt_poke_copy after ref was freed),
     * free_cb must fire EXACTLY ONCE (never 0 = leaked callback, never 2 = double free). */
    for (int i = 0; i < 64; i++) {
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        *page = NULL;
        InterlockedExchange(&g_bem_free_hits, 0);
        void *r = NULL;
        CHECK(pBemCreate(&g, &dummy, bem_free_track_cb, &r) == S_OK && r != NULL, "BemCreate race %d", i);
        if (!r) break;
        HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct bem_race_arg ra = { pBemCopy, pBemFree, r, page, go, E_FAIL, NULL };
        HANDLE t1 = CreateThread(NULL, 0, bem_race_copier, &ra, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, bem_race_freer, &ra, 0, NULL);
        SetEvent(go);
        HANDLE hs[2] = { t1, t2 };
        WaitForMultipleObjects(2, hs, TRUE, 3000);
        CloseHandle(t1);
        CloseHandle(t2);
        CloseHandle(go);
        if (ra.hr == S_OK) {
            CHECK(ra.copied != NULL, "BemCopy race %d S_OK non-null", i);
            if (ra.copied) pBemFree(ra.copied);
        } else {
            CHECK(ra.hr == E_POINTER || ra.hr == E_INVALIDARG,
                  "BemCopy race %d unexpected hr=0x%08lx", i, (unsigned long)ra.hr);
        }
        LONG hits = InterlockedCompareExchange(&g_bem_free_hits, 0, 0);
        CHECK(hits == 1, "BemCopy race %d free_cb hits=%ld (expected 1)", i, (long)hits);
    }

    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 11. Review Fix #5: wait_arm drop_dup ABA double-close + leak stress on signaled shared event ---- */
static volatile LONG g_aba_stop;
static volatile LONG g_aba_bad_handle;
static volatile LONG g_aba_dups;
static DWORD WINAPI dup_shared_event_thread(void *p)
{
    HANDLE ev = (HANDLE)p;
    HANDLE self = GetCurrentProcess();
    while (!InterlockedCompareExchange(&g_aba_stop, 0, 0)) {
        HANDLE ds[4] = { NULL, NULL, NULL, NULL };
        int got = 0;
        for (int k = 0; k < 4; k++) {
            if (DuplicateHandle(self, ev, self, &ds[k], 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                got++;
                InterlockedIncrement(&g_aba_dups);
            }
        }
        SwitchToThread();
        for (int k = 0; k < got; k++) {
            if (WaitForSingleObject(ds[k], 0) != WAIT_OBJECT_0)
                InterlockedIncrement(&g_aba_bad_handle);
            if (!CloseHandle(ds[k]))
                InterlockedIncrement(&g_aba_bad_handle);
        }
    }
    return 0;
}

static void test_wait_arm_signaled_aba_terminate(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef LONG (WINAPI *pNtQueryObject_t)(HANDLE, int, void *, ULONG, ULONG *);
    pNtQueryObject_t pQo = (pNtQueryObject_t)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(pQo != NULL, "NtQueryObject present for ABA test");

    /* Already-signaled event forces wait_set fired_now -> handed=false -> wait_arm drop_dup(). */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(ev != NULL, "CreateEventW signaled ABA");
    if (!ev) return;

    ULONG base_obi[14] = {0};
    ULONG ret = 0;
    CHECK(pQo && pQo(ev, 0, base_obi, sizeof(base_obi), &ret) == 0, "NtQueryObject base ABA");
    ULONG base_hcnt = base_obi[2], base_pcnt = base_obi[3];

    PTP_WAIT w = CreateThreadpoolWait(tp_wait_fire_cb, NULL, NULL);
    CHECK(w != NULL, "CreateThreadpoolWait ABA");
    if (w) {
        InterlockedExchange(&g_aba_stop, 0);
        InterlockedExchange(&g_aba_bad_handle, 0);
        InterlockedExchange(&g_aba_dups, 0);
        HANDLE duper = CreateThread(NULL, 0, dup_shared_event_thread, ev, 0, NULL);
        CHECK(duper != NULL, "CreateThread dup_shared_event_thread");

        for (int i = 0; i < 24; i++) {
            HANDLE st = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct tp_arm_arg aa = { w, ev, st };
            HANDLE th = CreateThread(NULL, 0, tp_wait_arm_loop, &aa, 0, NULL);
            CHECK(th != NULL, "CreateThread tp signaled arm %d", i);
            WaitForSingleObject(st, 3000);
            Sleep(2);
            TerminateThread(th, 1);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
            CloseHandle(st);
        }

        InterlockedExchange(&g_aba_stop, 1);
        if (duper) { WaitForSingleObject(duper, 3000); CloseHandle(duper); }

        CHECK(InterlockedCompareExchange(&g_aba_dups, 0, 0) > 0, "dup_shared_event_thread ran");
        CHECK(InterlockedCompareExchange(&g_aba_bad_handle, 0, 0) == 0,
              "concurrent DuplicateHandle live handle closed by ABA: bad=%ld",
              (long)InterlockedCompareExchange(&g_aba_bad_handle, 0, 0));

        SetThreadpoolWait(w, NULL, NULL);
        WaitForThreadpoolWaitCallbacks(w, TRUE);
        CloseThreadpoolWait(w);

        ULONG cur_obi[14] = {0};
        for (int tries = 0; tries < 200; tries++) {
            if (pQo && pQo(ev, 0, cur_obi, sizeof(cur_obi), &ret) == 0 &&
                cur_obi[2] == base_hcnt && cur_obi[3] == base_pcnt)
                break;
            Sleep(10);
        }
        CHECK(cur_obi[2] == base_hcnt && cur_obi[3] == base_pcnt,
              "signaled ev ABA leak check: hcnt=%lu (base %lu) pcnt=%lu (base %lu)",
              (unsigned long)cur_obi[2], (unsigned long)base_hcnt,
              (unsigned long)cur_obi[3], (unsigned long)base_pcnt);
    }
    CloseHandle(ev);
}

int main(void)
{
    test_anon_pipe_terminate_read();
    test_named_pipe_terminate();
    test_dirwatch_terminate();
    test_delete_timer_queue_terminate();
    test_bad_out_ptrs_and_state();
    test_sparse_ranges();
    test_obj_retire_guard_inline_nested();
    test_rundown_defer_and_immediate_drain();
    test_wait_set_clear_handle_under_lock();
    test_bem_copy_rollback_free_cb();
    test_wait_arm_signaled_aba_terminate();
    if (fails) {
        printf("TEST_H31_FILE_PIPE_TP_1440 FAILED (%ld)\n", (long)fails);
        return 1;
    }
    printf("TEST_H31_FILE_PIPE_TP_1440 OK\n");
    return 0;
}
