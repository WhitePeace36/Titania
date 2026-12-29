/* Bug Hunt 33 P1/P2/P3 Wave 4 regression test:
 *   1. H33-AV-05 + H33-CONT-08 (rtworkq.cpp):
 *      - SEH/longjmp unwind safety inside RtwqShutdown / destroy_queue when a queued
 *        IRtwqAsyncResult::Release() unwinds (all remaining queued results released,
 *        no hang or queue ref leak)
 *      - Concurrent periodic callbacks (Add/Remove/Shutdown races, ctx Release completes
 *        before RtwqShutdown returns, zero UAF/hang)
 *      - Concurrent user/serial work-queue dispatch (rwlock + hash map user_queues)
 *   2. H33-CONT-07 + H33-PERF-07 + H33-PERF-15 (threadpool.cpp):
 *      - Concurrent TP_IO StartThreadpoolIo / CancelThreadpoolIo / real async completions /
 *        WaitForThreadpoolIoCallbacks / CloseThreadpoolIo across 64 sharded io_shards
 *      - SetThreadpoolWait / SetThreadpoolWaitEx / QueueUserWorkItem / TrySubmitThreadpoolCallback
 *        fast-path splits (valid + invalid/NULL params)
 *   3. H33-PERF-08 (file_map.cpp):
 *      - CreateFileMappingW RO vs RW handle checks, second mapping on same file (gen <= gen0),
 *        SEC_IMAGE mapping of self exe, MapViewOfFile{,Ex} / FlushViewOfFile / UnmapViewOfFile{,Ex}
 *   4. H33-PERF-10 (rtl.cpp, rtl_sync.cpp):
 *      - All 13 Rtl*Bits exports (multi-word + non-32-aligned tail + wrap hint + count==0 + NULL)
 *      - RtlInitializeResource / Acquire / Convert / Release / DeleteResource (including NULL & MT)
 *   5. H33-PERF-12 (crt_locale.cpp):
 *      - msvcrt.dll + ucrtbase.dll strtod/strtof/atof/wcstod/wcstof/_wtof/_l + wcstol
 *        (valid, invalid, overflow/ERANGE, NULL, C locale)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define __WINESRC__
#include <windows.h>
#include <rtworkq.h>
#include <mfobjects.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <errno.h>
#include <setjmp.h>
#include <locale.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s: ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ================================================================ 1. rtworkq */

#define EXC_RTWQ_UNWIND 0xE0001440u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK rtwq_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXC_RTWQ_UNWIND &&
        InterlockedCompareExchange(&g_seh_armed, 0, 1) == 1) {
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    IMFAsyncCallbackVtbl *lpVtbl;
    LONG refs;
    volatile LONG invoked;
    HANDLE block_ev;
    HANDLE entered_ev;
} TestCb;

static HRESULT STDMETHODCALLTYPE cb_qi(IMFAsyncCallback *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *out = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cb_addref(IMFAsyncCallback *self)
{
    return (ULONG)InterlockedIncrement(&((TestCb *)self)->refs);
}
static ULONG STDMETHODCALLTYPE cb_release(IMFAsyncCallback *self)
{
    return (ULONG)InterlockedDecrement(&((TestCb *)self)->refs);
}
static HRESULT STDMETHODCALLTYPE cb_getparams(IMFAsyncCallback *self, DWORD *flags, DWORD *queue)
{
    (void)self;
    if (flags) *flags = 0;
    if (queue) *queue = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cb_invoke(IMFAsyncCallback *self, IMFAsyncResult *res)
{
    TestCb *c = (TestCb *)self;
    (void)res;
    if (c->entered_ev) SetEvent(c->entered_ev);
    if (c->block_ev) WaitForSingleObject(c->block_ev, 5000);
    InterlockedIncrement(&c->invoked);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_cb_vtbl = { cb_qi, cb_addref, cb_release, cb_getparams, cb_invoke };

/* Custom foreign MFASYNCRESULT whose Release() can raise EXC_RTWQ_UNWIND */
typedef struct {
    IMFAsyncResultVtbl *lpVtbl;
    OVERLAPPED ov;
    IMFAsyncCallback *pCallback;
    HRESULT hrStatusResult;
    DWORD dwBytesTransferred;
    HANDLE hEvent;
    LONG refs;
    LONG release_calls;
    BOOL throw_on_release;
} CustomResult;

static HRESULT STDMETHODCALLTYPE res_qi(IMFAsyncResult *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncResult)) {
        *out = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE res_addref(IMFAsyncResult *self)
{
    return (ULONG)InterlockedIncrement(&((CustomResult *)self)->refs);
}
static ULONG STDMETHODCALLTYPE res_release(IMFAsyncResult *self)
{
    CustomResult *r = (CustomResult *)self;
    InterlockedIncrement(&r->release_calls);
    ULONG n = (ULONG)InterlockedDecrement(&r->refs);
    if (r->throw_on_release) {
        r->throw_on_release = FALSE;
        RaiseException(EXC_RTWQ_UNWIND, 0, 0, NULL);
    }
    return n;
}
static HRESULT STDMETHODCALLTYPE res_get_state(IMFAsyncResult *self, IUnknown **out)
{
    (void)self;
    if (out) *out = NULL;
    return E_POINTER;
}
static HRESULT STDMETHODCALLTYPE res_get_status(IMFAsyncResult *self)
{
    return ((CustomResult *)self)->hrStatusResult;
}
static HRESULT STDMETHODCALLTYPE res_set_status(IMFAsyncResult *self, HRESULT hr)
{
    ((CustomResult *)self)->hrStatusResult = hr;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE res_get_object(IMFAsyncResult *self, IUnknown **out)
{
    (void)self;
    if (out) *out = NULL;
    return E_POINTER;
}
static IUnknown *STDMETHODCALLTYPE res_get_state_noaddref(IMFAsyncResult *self)
{
    (void)self;
    return NULL;
}
static IMFAsyncResultVtbl g_res_vtbl = {
    res_qi, res_addref, res_release, res_get_state, res_get_status, res_set_status, res_get_object, res_get_state_noaddref
};

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    volatile LONG ticks;
} PeriodicCtx;

static HRESULT STDMETHODCALLTYPE pctx_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = self; self->lpVtbl->AddRef(self); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE pctx_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((PeriodicCtx *)self)->refs);
}
static ULONG STDMETHODCALLTYPE pctx_release(IUnknown *self)
{
    return (ULONG)InterlockedDecrement(&((PeriodicCtx *)self)->refs);
}
static IUnknownVtbl g_pctx_vtbl = { pctx_qi, pctx_addref, pctx_release };

static void CALLBACK test_periodic_cb(IUnknown *ctx)
{
    if (ctx) InterlockedIncrement(&((PeriodicCtx *)ctx)->ticks);
}

static HANDLE g_pexit_ev = NULL;
static volatile LONG g_pexit_count = 0;
static void CALLBACK test_periodic_exit_cb(IUnknown *ctx)
{
    (void)ctx;
    if (InterlockedIncrement(&g_pexit_count) == 1) {
        if (g_pexit_ev) SetEvent(g_pexit_ev);
        ExitThread(0);
    }
}

static HANDLE g_pblock_entered = NULL;
static HANDLE g_pblock_release = NULL;
static volatile LONG g_pblock_done = 0;
static void CALLBACK test_periodic_block_cb(IUnknown *ctx)
{
    if (ctx) InterlockedIncrement(&((PeriodicCtx *)ctx)->ticks);
    if (g_pblock_entered) SetEvent(g_pblock_entered);
    if (g_pblock_release) WaitForSingleObject(g_pblock_release, 5000);
    InterlockedIncrement(&g_pblock_done);
}

static HRESULT (WINAPI *pRtwqStartup)(void);
static HRESULT (WINAPI *pRtwqShutdown)(void);
static HRESULT (WINAPI *pRtwqAllocateWorkQueue)(RTWQ_WORKQUEUE_TYPE, DWORD *);
static HRESULT (WINAPI *pRtwqAllocateSerialWorkQueue)(DWORD, DWORD *);
static HRESULT (WINAPI *pRtwqUnlockWorkQueue)(DWORD);
static HRESULT (WINAPI *pRtwqPutWorkItem)(DWORD, LONG, IRtwqAsyncResult *);
static HRESULT (WINAPI *pRtwqCreateAsyncResult)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **);
static HRESULT (WINAPI *pRtwqAddPeriodicCallback)(RTWQPERIODICCALLBACK, IUnknown *, DWORD *);
static HRESULT (WINAPI *pRtwqRemovePeriodicCallback)(DWORD);

typedef struct {
    DWORD qid;
    TestCb *cb;
    int count;
} RtwqThreadArg;

static DWORD WINAPI rtwq_put_worker(void *arg)
{
    RtwqThreadArg *a = (RtwqThreadArg *)arg;
    for (int i = 0; i < a->count; i++) {
        IRtwqAsyncResult *res = NULL;
        HRESULT hr = pRtwqCreateAsyncResult(NULL, (IRtwqAsyncCallback *)a->cb, NULL, &res);
        if (SUCCEEDED(hr) && res) {
            pRtwqPutWorkItem(a->qid, 0, res);
            res->lpVtbl->Release(res);
        }
    }
    return 0;
}

static void test_rtworkq(void)
{
    HMODULE mod = LoadLibraryA("rtworkq.dll");
    CHECK(mod != NULL, "LoadLibraryA(rtworkq.dll) failed err=%lu", GetLastError());
    if (!mod) return;
    pRtwqStartup = (void *)GetProcAddress(mod, "RtwqStartup");
    pRtwqShutdown = (void *)GetProcAddress(mod, "RtwqShutdown");
    pRtwqAllocateWorkQueue = (void *)GetProcAddress(mod, "RtwqAllocateWorkQueue");
    pRtwqAllocateSerialWorkQueue = (void *)GetProcAddress(mod, "RtwqAllocateSerialWorkQueue");
    pRtwqUnlockWorkQueue = (void *)GetProcAddress(mod, "RtwqUnlockWorkQueue");
    pRtwqPutWorkItem = (void *)GetProcAddress(mod, "RtwqPutWorkItem");
    pRtwqCreateAsyncResult = (void *)GetProcAddress(mod, "RtwqCreateAsyncResult");
    pRtwqAddPeriodicCallback = (void *)GetProcAddress(mod, "RtwqAddPeriodicCallback");
    pRtwqRemovePeriodicCallback = (void *)GetProcAddress(mod, "RtwqRemovePeriodicCallback");
    CHECK(pRtwqStartup && pRtwqShutdown && pRtwqAllocateWorkQueue && pRtwqPutWorkItem &&
          pRtwqAddPeriodicCallback && pRtwqRemovePeriodicCallback, "missing rtworkq exports");
    if (!pRtwqStartup) return;

    /* 1a. H33-AV-05: SEH unwind inside destroy_queue when queued item Release() raises */
    PVOID veh = AddVectoredExceptionHandler(1, rtwq_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");
    CHECK(SUCCEEDED(pRtwqStartup()), "RtwqStartup #1 failed");

    DWORD std_q = 0;
    CHECK(SUCCEEDED(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &std_q)), "RtwqAllocateWorkQueue failed");

    HANDLE block_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE entered_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    TestCb blocker_cb = { &g_cb_vtbl, 1, 0, block_ev, entered_ev };
    TestCb nop_cb = { &g_cb_vtbl, 1, 0, NULL, NULL };

    IRtwqAsyncResult *blocker_res = NULL;
    CHECK(SUCCEEDED(pRtwqCreateAsyncResult(NULL, (IRtwqAsyncCallback *)&blocker_cb, NULL, &blocker_res)), "CreateAsyncResult blocker");
    CHECK(SUCCEEDED(pRtwqPutWorkItem(std_q, 0, blocker_res)), "PutWorkItem blocker");
    blocker_res->lpVtbl->Release(blocker_res);
    CHECK(WaitForSingleObject(entered_ev, 5000) == WAIT_OBJECT_0, "blocker callback did not start");

    /* Queue 3 foreign results behind the blocked item: #0 raises on Release(), #1 and #2 must STILL be released by Box unwind */
    CustomResult cr[3];
    memset(cr, 0, sizeof(cr));
    for (int i = 0; i < 3; i++) {
        cr[i].lpVtbl = &g_res_vtbl;
        cr[i].pCallback = (IMFAsyncCallback *)&nop_cb;
        cr[i].refs = 1;
        cr[i].throw_on_release = (i == 0);
        CHECK(SUCCEEDED(pRtwqPutWorkItem(std_q, 0, (IRtwqAsyncResult *)&cr[i])), "PutWorkItem cr[%d]", i);
        CHECK(cr[i].refs == 2, "cr[%d].refs=%ld expected 2", i, cr[i].refs);
    }

    g_seh_caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        InterlockedExchange(&g_seh_armed, 1);
        pRtwqShutdown();
        InterlockedExchange(&g_seh_armed, 0);
    }
    SetEvent(block_ev);
    CHECK(g_seh_caught == 1, "expected SEH unwind caught=1 got %ld", g_seh_caught);
    /* Every queued result (cr[0], cr[1], cr[2]) MUST have been released despite cr[0]::Release() unwinding! */
    for (int i = 0; i < 3; i++) {
        CHECK(cr[i].refs == 1, "cr[%d].refs=%ld leaked after SEH unwind (release_calls=%ld)", i, cr[i].refs, cr[i].release_calls);
    }
    /* Wait briefly for blocker_cb to finish and verify platform can start & shut down cleanly again */
    Sleep(30);
    CloseHandle(block_ev);
    CloseHandle(entered_ev);
    RemoveVectoredExceptionHandler(veh);

    /* 1b. H33-CONT-08: Concurrent multi-queue dispatch + periodic callbacks + rapid Shutdown */
    CHECK(SUCCEEDED(pRtwqStartup()), "RtwqStartup #3");
    DWORD queues[8];
    DWORD serials[4];
    for (int i = 0; i < 8; i++) {
        CHECK(SUCCEEDED(pRtwqAllocateWorkQueue((i & 1) ? RTWQ_MULTITHREADED_WORKQUEUE : RTWQ_STANDARD_WORKQUEUE, &queues[i])), "alloc q %d", i);
    }
    for (int i = 0; i < 4; i++) {
        CHECK(SUCCEEDED(pRtwqAllocateSerialWorkQueue(queues[i], &serials[i])), "alloc serial %d", i);
    }

    PeriodicCtx pctx[4];
    DWORD pkeys[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        pctx[i].lpVtbl = &g_pctx_vtbl;
        pctx[i].refs = 1;
        pctx[i].ticks = 0;
        CHECK(SUCCEEDED(pRtwqAddPeriodicCallback(test_periodic_cb, (IUnknown *)&pctx[i], &pkeys[i])), "AddPeriodic %d", i);
    }

    TestCb stress_cb = { &g_cb_vtbl, 1, 0, NULL, NULL };
    HANDLE threads[8];
    RtwqThreadArg args[8];
    for (int i = 0; i < 8; i++) {
        args[i].qid = (i < 4) ? serials[i] : queues[i];
        args[i].cb = &stress_cb;
        args[i].count = 40;
        threads[i] = CreateThread(NULL, 0, rtwq_put_worker, &args[i], 0, NULL);
        CHECK(threads[i] != NULL, "CreateThread rtwq %d", i);
    }
    WaitForMultipleObjects(8, threads, TRUE, 10000);
    for (int i = 0; i < 8; i++) CloseHandle(threads[i]);

    /* Wait for all 320 items + periodic ticks */
    for (int tries = 0; tries < 200 && stress_cb.invoked < 320; tries++) Sleep(10);
    CHECK(stress_cb.invoked == 320, "stress_cb.invoked=%ld expected 320", stress_cb.invoked);

    for (int tries = 0; tries < 100 && (pctx[0].ticks < 2 || pctx[1].ticks < 2); tries++) Sleep(10);
    CHECK(pctx[0].ticks >= 2 && pctx[1].ticks >= 2, "periodic ticks too low: %ld, %ld", pctx[0].ticks, pctx[1].ticks);

    /* Remove half before Shutdown, leave half for Shutdown to stop */
    CHECK(SUCCEEDED(pRtwqRemovePeriodicCallback(pkeys[0])), "RemovePeriodic 0");
    CHECK(SUCCEEDED(pRtwqRemovePeriodicCallback(pkeys[1])), "RemovePeriodic 1");

    for (int i = 0; i < 4; i++) CHECK(SUCCEEDED(pRtwqUnlockWorkQueue(serials[i])), "Unlock serial %d", i);
    for (int i = 0; i < 8; i++) CHECK(SUCCEEDED(pRtwqUnlockWorkQueue(queues[i])), "Unlock q %d", i);

    CHECK(SUCCEEDED(pRtwqShutdown()), "RtwqShutdown #3");
    /* All periodic ctx refs MUST be back to 1 right after RtwqShutdown returns! */
    for (int i = 0; i < 4; i++) {
        CHECK(pctx[i].refs == 1, "pctx[%d].refs=%ld expected 1 after RtwqShutdown", i, pctx[i].refs);
    }

    /* 1c. Un-unlocked private queues left alive across RtwqShutdown() (exercises destroy_queue(q, true)
     *     with tt_undo_left_below() without popping same-frame q_undo -> no UAF / double-unref). */
    CHECK(SUCCEEDED(pRtwqStartup()), "RtwqStartup #4");
    DWORD leaked_std = 0, leaked_mt = 0, leaked_ser = 0;
    CHECK(SUCCEEDED(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &leaked_std)), "alloc leaked_std");
    CHECK(SUCCEEDED(pRtwqAllocateWorkQueue(RTWQ_MULTITHREADED_WORKQUEUE, &leaked_mt)), "alloc leaked_mt");
    CHECK(SUCCEEDED(pRtwqAllocateSerialWorkQueue(leaked_mt, &leaked_ser)), "alloc leaked_ser");
    TestCb leak_cb = { &g_cb_vtbl, 1, 0, NULL, NULL };
    IRtwqAsyncResult *lr = NULL;
    CHECK(SUCCEEDED(pRtwqCreateAsyncResult(NULL, (IRtwqAsyncCallback *)&leak_cb, NULL, &lr)), "CreateAsyncResult leak");
    CHECK(SUCCEEDED(pRtwqPutWorkItem(leaked_std, 0, lr)), "PutWorkItem leaked_std");
    CHECK(SUCCEEDED(pRtwqPutWorkItem(leaked_ser, 0, lr)), "PutWorkItem leaked_ser");
    lr->lpVtbl->Release(lr);
    for (int tries = 0; tries < 100 && leak_cb.invoked < 2; tries++) Sleep(10);
    CHECK(leak_cb.invoked == 2, "leak_cb.invoked=%ld expected 2", leak_cb.invoked);
    /* Intentionally do NOT unlock leaked_std / leaked_mt / leaked_ser before RtwqShutdown() */
    CHECK(SUCCEEDED(pRtwqShutdown()), "RtwqShutdown #4 with un-unlocked queues");

    /* 1d. Periodic callback calling ExitThread + RemovePeriodicCallback while callback is blocked:
     *     periodic_cb disassociates from TP_TIMER before guest code, so RtwqShutdown never hangs
     *     after ExitThread and RtwqRemovePeriodicCallback never deadlocks on caller locks. */
    CHECK(SUCCEEDED(pRtwqStartup()), "RtwqStartup #5");
    g_pexit_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    PeriodicCtx exit_ctx = { &g_pctx_vtbl, 1, 0 };
    DWORD exit_key = 0;
    CHECK(SUCCEEDED(pRtwqAddPeriodicCallback(test_periodic_exit_cb, (IUnknown *)&exit_ctx, &exit_key)), "AddPeriodic exit");
    CHECK(WaitForSingleObject(g_pexit_ev, 3000) == WAIT_OBJECT_0, "periodic exit cb did not fire");
    Sleep(20);
    CHECK(SUCCEEDED(pRtwqShutdown()), "RtwqShutdown #5 after periodic ExitThread");
    CHECK(exit_ctx.refs == 1, "exit_ctx.refs=%ld expected 1 after Shutdown", exit_ctx.refs);
    CloseHandle(g_pexit_ev);
    g_pexit_ev = NULL;

    CHECK(SUCCEEDED(pRtwqStartup()), "RtwqStartup #6");
    g_pblock_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_pblock_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_pblock_done = 0;
    PeriodicCtx blk_ctx = { &g_pctx_vtbl, 1, 0 };
    DWORD blk_key = 0;
    CHECK(SUCCEEDED(pRtwqAddPeriodicCallback(test_periodic_block_cb, (IUnknown *)&blk_ctx, &blk_key)), "AddPeriodic block");
    CHECK(WaitForSingleObject(g_pblock_entered, 3000) == WAIT_OBJECT_0, "periodic block cb did not enter");
    /* Must NOT deadlock while callback is blocked on g_pblock_release */
    CHECK(SUCCEEDED(pRtwqRemovePeriodicCallback(blk_key)), "RemovePeriodic while blocked");
    CHECK(blk_ctx.refs >= 2, "blk_ctx.refs=%ld expected >=2 while blocked", blk_ctx.refs);
    SetEvent(g_pblock_release);
    CHECK(SUCCEEDED(pRtwqShutdown()), "RtwqShutdown #6 waits for removed blocked periodic");
    CHECK(g_pblock_done >= 1, "g_pblock_done=%ld expected >=1", g_pblock_done);
    CHECK(blk_ctx.refs == 1, "blk_ctx.refs=%ld expected 1 after Shutdown #6", blk_ctx.refs);
    CloseHandle(g_pblock_entered);
    CloseHandle(g_pblock_release);
    g_pblock_entered = g_pblock_release = NULL;
}

/* ================================================================ 2. threadpool */

static volatile LONG g_tp_io_done = 0;
static volatile LONG g_tp_wait_done = 0;
static volatile LONG g_tp_quwi_done = 0;
static volatile LONG g_tp_simple_done = 0;

static void CALLBACK tp_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov, ULONG res, ULONG_PTR bytes, PTP_IO io)
{
    (void)inst; (void)ov; (void)io;
    if (res == 0 && bytes == 4) InterlockedIncrement(&g_tp_io_done);
    if (ctx) SetEvent((HANDLE)ctx);
}

static void CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait;
    if (res == WAIT_OBJECT_0) InterlockedIncrement(&g_tp_wait_done);
    if (ctx) SetEvent((HANDLE)ctx);
}

static DWORD WINAPI tp_quwi_cb(PVOID ctx)
{
    InterlockedIncrement(&g_tp_quwi_done);
    if (ctx) SetEvent((HANDLE)ctx);
    return 0;
}

static void CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst;
    InterlockedIncrement(&g_tp_simple_done);
    if (ctx) SetEvent((HANDLE)ctx);
}

static DWORD WINAPI tp_io_worker(void *arg)
{
    int idx = (int)(INT_PTR)arg;
    WCHAR name[128];
    swprintf(name, 128, L"\\\\.\\pipe\\tt_h33_tpio_%lu_%d", GetCurrentProcessId(), idx);
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    if (srv == INVALID_HANDLE_VALUE) { CHECK(0, "CreateNamedPipeW failed %lu", GetLastError()); return 1; }
    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); CHECK(0, "CreateFileW pipe failed %lu", GetLastError()); return 1; }

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_IO io = CreateThreadpoolIo(srv, tp_io_cb, ev, NULL);
    CHECK(io != NULL, "CreateThreadpoolIo %d failed %lu", idx, GetLastError());
    if (io) {
        /* 1) CancelThreadpoolIo single-lock fast path (no pending I/O issued) */
        for (int i = 0; i < 64; i++) {
            StartThreadpoolIo(io);
            CancelThreadpoolIo(io);
        }
        /* 2) Real async overlapped completions across sharded io_shards */
        for (int i = 0; i < 16; i++) {
            OVERLAPPED rov;
            memset(&rov, 0, sizeof(rov));
            DWORD got = 0, wrote = 0;
            char rbuf[4] = { 0 }, wbuf[4] = { 'A', 'B', 'C', (char)('0' + (i & 7)) };
            StartThreadpoolIo(io);
            BOOL ok = ReadFile(srv, rbuf, 4, &got, &rov);
            if (!ok && GetLastError() != ERROR_IO_PENDING) {
                CancelThreadpoolIo(io);
                CHECK(0, "ReadFile failed %lu", GetLastError());
            } else {
                OVERLAPPED wov;
                memset(&wov, 0, sizeof(wov));
                wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (!WriteFile(cli, wbuf, 4, &wrote, &wov) && GetLastError() == ERROR_IO_PENDING)
                    GetOverlappedResult(cli, &wov, &wrote, TRUE);
                CloseHandle(wov.hEvent);
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "TP_IO completion timeout idx=%d i=%d", idx, i);
            }
        }
        WaitForThreadpoolIoCallbacks(io, FALSE);
        CloseThreadpoolIo(io);
    }
    CloseHandle(ev);
    CloseHandle(cli);
    CloseHandle(srv);
    return 0;
}

static void test_threadpool(void)
{
    /* Invalid/NULL fast-path guards (0-XMM entry paths) */
    StartThreadpoolIo(NULL);
    CancelThreadpoolIo(NULL);
    SetThreadpoolWait(NULL, NULL, NULL);
    CHECK(SetThreadpoolWaitEx(NULL, NULL, NULL, NULL) == FALSE, "SetThreadpoolWaitEx(NULL)");
    CHECK(QueueUserWorkItem(NULL, NULL, 0) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "QUWI(NULL)");
    CHECK(TrySubmitThreadpoolCallback(NULL, NULL, NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "TrySubmit(NULL)");

    /* Valid SetThreadpoolWait / SetThreadpoolWaitEx / QueueUserWorkItem / TrySubmitThreadpoolCallback */
    HANDLE wev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE wdone = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_WAIT w = CreateThreadpoolWait(tp_wait_cb, wdone, NULL);
    CHECK(w != NULL, "CreateThreadpoolWait");
    SetThreadpoolWait(w, wev, NULL);
    SetEvent(wev);
    CHECK(WaitForSingleObject(wdone, 5000) == WAIT_OBJECT_0, "SetThreadpoolWait callback");
    CHECK(SetThreadpoolWaitEx(w, wev, NULL, NULL) == FALSE, "SetThreadpoolWaitEx arm after fire");
    SetEvent(wev);
    CHECK(WaitForSingleObject(wdone, 5000) == WAIT_OBJECT_0, "SetThreadpoolWaitEx callback");
    WaitForThreadpoolWaitCallbacks(w, TRUE);
    CloseThreadpoolWait(w);
    CloseHandle(wev);
    CloseHandle(wdone);
    CHECK(g_tp_wait_done == 2, "g_tp_wait_done=%ld expected 2", g_tp_wait_done);

    HANDLE qev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(QueueUserWorkItem(tp_quwi_cb, qev, 0) == TRUE, "QueueUserWorkItem");
    CHECK(WaitForSingleObject(qev, 5000) == WAIT_OBJECT_0, "QueueUserWorkItem cb");
    CHECK(TrySubmitThreadpoolCallback(tp_simple_cb, qev, NULL) == TRUE, "TrySubmitThreadpoolCallback");
    CHECK(WaitForSingleObject(qev, 5000) == WAIT_OBJECT_0, "TrySubmitThreadpoolCallback cb");
    CloseHandle(qev);
    CHECK(g_tp_quwi_done == 1 && g_tp_simple_done == 1, "quwi=%ld simple=%ld", g_tp_quwi_done, g_tp_simple_done);

    /* Concurrent TP_IO across 8 threads (128 async completions + 512 start/cancel pairs) */
    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, tp_io_worker, (void *)(INT_PTR)i, 0, NULL);
    CHECK(WaitForMultipleObjects(8, th, TRUE, 15000) == WAIT_OBJECT_0, "tp_io workers timed out");
    for (int i = 0; i < 8; i++) CloseHandle(th[i]);
    CHECK(g_tp_io_done == 128, "g_tp_io_done=%ld expected 128", g_tp_io_done);
}

/* ================================================================ 3. file_map */

static void test_file_map(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW");
    swprintf(path, MAX_PATH, L"%stt_h33_fm_%lu.dat", tmpdir, GetCurrentProcessId());

    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW data failed %lu", GetLastError());
    if (f != INVALID_HANDLE_VALUE) {
        BYTE buf[4096];
        memset(buf, 0x5A, sizeof(buf));
        DWORD wr = 0;
        CHECK(WriteFile(f, buf, sizeof(buf), &wr, NULL) && wr == sizeof(buf), "WriteFile");

        /* First RW mapping + view + Flush + Unmap */
        HANDLE m1 = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, NULL);
        CHECK(m1 != NULL, "CreateFileMappingW RW #1 failed %lu", GetLastError());
        /* Second mapping on already-mapped file (exercises gen <= gen0 skip-restat fast path) */
        HANDLE m2 = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
        CHECK(m2 != NULL, "CreateFileMappingW RO #2 failed %lu", GetLastError());

        BYTE *v1 = (BYTE *)MapViewOfFile(m1, FILE_MAP_WRITE, 0, 0, 4096);
        CHECK(v1 != NULL && v1[0] == 0x5A && v1[4095] == 0x5A, "MapViewOfFile v1");
        if (v1) {
            v1[123] = 0xA5;
            CHECK(FlushViewOfFile(v1, 4096) == TRUE, "FlushViewOfFile");
        }
        BYTE *v2 = (BYTE *)MapViewOfFileEx(m2, FILE_MAP_READ, 0, 0, 4096, NULL);
        CHECK(v2 != NULL && v2[123] == 0xA5, "MapViewOfFileEx v2");
        if (v1) CHECK(UnmapViewOfFile(v1) == TRUE, "UnmapViewOfFile v1");
        if (v2) CHECK(UnmapViewOfFileEx(v2, 0) == TRUE, "UnmapViewOfFileEx v2");
        CloseHandle(m2);
        CloseHandle(m1);
        CloseHandle(f);
    }

    /* Read-only handle: PAGE_READONLY must succeed (no fcntl(F_GETFL)), PAGE_READWRITE must fail ACCESS_DENIED */
    HANDLE fro = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fro != INVALID_HANDLE_VALUE, "CreateFileW RO failed %lu", GetLastError());
    if (fro != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        HANDLE mbad = CreateFileMappingW(fro, NULL, PAGE_READWRITE, 0, 0, NULL);
        CHECK(mbad == NULL && GetLastError() == ERROR_ACCESS_DENIED, "RO handle RW map: h=%p err=%lu", mbad, GetLastError());
        HANDLE mok = CreateFileMappingW(fro, NULL, PAGE_READONLY, 0, 0, NULL);
        CHECK(mok != NULL, "RO handle RO map failed %lu", GetLastError());
        if (mok) {
            BYTE *vro = (BYTE *)MapViewOfFile(mok, FILE_MAP_READ, 0, 0, 4096);
            CHECK(vro != NULL && vro[123] == 0xA5, "RO view mismatch");
            if (vro) CHECK(UnmapViewOfFile(vro) == TRUE, "UnmapViewOfFile RO");
            CloseHandle(mok);
        }
        CloseHandle(fro);
    }
    DeleteFileW(path);

    /* SEC_IMAGE mapping of self exe (exercises map_image_view -> loaded_module_base(&vst) single fstat) */
    WCHAR exe[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, exe, MAX_PATH) > 0, "GetModuleFileNameW");
    HANDLE fimg = CreateFileW(exe, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fimg != INVALID_HANDLE_VALUE, "CreateFileW exe failed %lu", GetLastError());
    if (fimg != INVALID_HANDLE_VALUE) {
        HANDLE mimg = CreateFileMappingW(fimg, NULL, PAGE_EXECUTE_READ | SEC_IMAGE, 0, 0, NULL);
        CHECK(mimg != NULL, "CreateFileMappingW SEC_IMAGE failed %lu", GetLastError());
        if (mimg) {
            BYTE *vimg = (BYTE *)MapViewOfFile(mimg, FILE_MAP_READ, 0, 0, 0);
            CHECK(vimg != NULL && vimg[0] == 'M' && vimg[1] == 'Z', "SEC_IMAGE MZ header");
            if (vimg) CHECK(UnmapViewOfFile(vimg) == TRUE, "UnmapViewOfFile SEC_IMAGE");
            CloseHandle(mimg);
        }
        CloseHandle(fimg);
    }

    /* Invalid unmap error paths */
    SetLastError(0);
    CHECK(UnmapViewOfFile(NULL) == FALSE && GetLastError() == ERROR_INVALID_ADDRESS, "UnmapViewOfFile(NULL)");
    SetLastError(0);
    CHECK(UnmapViewOfFileEx((void *)0x10000, 0xFF) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "UnmapViewOfFileEx bad flags");
}

/* ================================================================ 4. rtl + rtl_sync */

typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } RTL_BITMAP_;
typedef struct {
    CRITICAL_SECTION rtlCS;
    HANDLE hSharedReleaseSemaphore;
    UINT uSharedWaiters;
    HANDLE hExclusiveReleaseSemaphore;
    UINT uExclusiveWaiters;
    INT iNumberActive;
    HANDLE hOwningThreadId;
    DWORD dwTimeoutBoost;
    void *DebugInfo;
} RTL_RESOURCE_;

static void test_rtl_and_sync(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll");
    if (!nt) return;

    void (WINAPI *pInitBM)(RTL_BITMAP_ *, ULONG *, ULONG) = (void *)GetProcAddress(nt, "RtlInitializeBitMap");
    void (WINAPI *pSetAll)(RTL_BITMAP_ *) = (void *)GetProcAddress(nt, "RtlSetAllBits");
    void (WINAPI *pClrAll)(RTL_BITMAP_ *) = (void *)GetProcAddress(nt, "RtlClearAllBits");
    void (WINAPI *pSetBits)(RTL_BITMAP_ *, ULONG, ULONG) = (void *)GetProcAddress(nt, "RtlSetBits");
    void (WINAPI *pClrBits)(RTL_BITMAP_ *, ULONG, ULONG) = (void *)GetProcAddress(nt, "RtlClearBits");
    BOOLEAN (WINAPI *pAreSet)(const RTL_BITMAP_ *, ULONG, ULONG) = (void *)GetProcAddress(nt, "RtlAreBitsSet");
    BOOLEAN (WINAPI *pAreClr)(const RTL_BITMAP_ *, ULONG, ULONG) = (void *)GetProcAddress(nt, "RtlAreBitsClear");
    ULONG (WINAPI *pFindSet)(const RTL_BITMAP_ *, ULONG, ULONG) = (void *)GetProcAddress(nt, "RtlFindSetBits");
    ULONG (WINAPI *pFindClr)(const RTL_BITMAP_ *, ULONG, ULONG) = (void *)GetProcAddress(nt, "RtlFindClearBits");
    ULONG (WINAPI *pFindSetClr)(RTL_BITMAP_ *, ULONG, ULONG) = (void *)GetProcAddress(nt, "RtlFindSetBitsAndClear");
    ULONG (WINAPI *pFindClrSet)(RTL_BITMAP_ *, ULONG, ULONG) = (void *)GetProcAddress(nt, "RtlFindClearBitsAndSet");
    ULONG (WINAPI *pNumSet)(const RTL_BITMAP_ *) = (void *)GetProcAddress(nt, "RtlNumberOfSetBits");
    ULONG (WINAPI *pNumClr)(const RTL_BITMAP_ *) = (void *)GetProcAddress(nt, "RtlNumberOfClearBits");
    CHECK(pInitBM && pSetAll && pClrAll && pSetBits && pClrBits && pAreSet && pAreClr &&
          pFindSet && pFindClr && pFindSetClr && pFindClrSet && pNumSet && pNumClr, "missing Rtl*Bits exports");

    ULONG raw[6];
    memset(raw, 0xAA, sizeof(raw));
    RTL_BITMAP_ bm;
    pInitBM(&bm, raw, 100);   /* 3 full words + 4 tail bits */
    pClrAll(&bm);
    CHECK(pNumSet(&bm) == 0 && pNumClr(&bm) == 100, "after ClearAll: set=%lu clr=%lu", pNumSet(&bm), pNumClr(&bm));
    CHECK(pAreClr(&bm, 0, 100) && !pAreSet(&bm, 0, 1), "AreClear full");

    pSetAll(&bm);
    CHECK(pNumSet(&bm) == 100 && pNumClr(&bm) == 0, "after SetAll: set=%lu clr=%lu", pNumSet(&bm), pNumClr(&bm));
    CHECK(pAreSet(&bm, 0, 100) && !pAreClr(&bm, 99, 1), "AreSet full");

    /* Clear a run spanning word boundary [28..43] (16 bits) + tail [96..99] (4 bits) */
    pClrBits(&bm, 28, 16);
    pClrBits(&bm, 96, 4);
    CHECK(pNumSet(&bm) == 80 && pNumClr(&bm) == 20, "after ClrBits: set=%lu clr=%lu", pNumSet(&bm), pNumClr(&bm));
    CHECK(pAreClr(&bm, 28, 16) && pAreSet(&bm, 0, 28) && pAreSet(&bm, 44, 52), "mixed ranges");
    CHECK(pFindClr(&bm, 16, 0) == 28, "FindClearBits(16, 0)=%lu", pFindClr(&bm, 16, 0));
    CHECK(pFindClr(&bm, 4, 50) == 96, "FindClearBits(4, 50)=%lu", pFindClr(&bm, 4, 50));
    CHECK(pFindClr(&bm, 16, 50) == 28, "FindClearBits wrap=%lu", pFindClr(&bm, 16, 50));
    CHECK(pFindClr(&bm, 17, 0) == ~0u, "FindClearBits(17) none");
    CHECK(pFindClr(&bm, 0, 50) == 0, "FindClearBits(0, 50) == 0");

    ULONG pos = pFindClrSet(&bm, 16, 0);
    CHECK(pos == 28 && pAreSet(&bm, 28, 16) && pNumSet(&bm) == 96, "FindClearBitsAndSet pos=%lu set=%lu", pos, pNumSet(&bm));
    pos = pFindSetClr(&bm, 10, 80);
    CHECK(pos == 80 && pAreClr(&bm, 80, 10) && pNumSet(&bm) == 86, "FindSetBitsAndClear pos=%lu set=%lu", pos, pNumSet(&bm));
    CHECK(pFindSet(&bm, 50, 0) == 0, "FindSetBits(50, 0)=%lu", pFindSet(&bm, 50, 0));

    /* NULL safety */
    pSetAll(NULL);
    pClrAll(NULL);
    CHECK(pNumClr(NULL) == 0, "NumberOfClearBits(NULL)");

    /* Rtl*Resource including RtlDeleteResource (0-XMM) */
    void (WINAPI *pInitRes)(RTL_RESOURCE_ *) = (void *)GetProcAddress(nt, "RtlInitializeResource");
    void (WINAPI *pDelRes)(RTL_RESOURCE_ *) = (void *)GetProcAddress(nt, "RtlDeleteResource");
    BOOLEAN (WINAPI *pAcqEx)(RTL_RESOURCE_ *, BOOLEAN) = (void *)GetProcAddress(nt, "RtlAcquireResourceExclusive");
    BOOLEAN (WINAPI *pAcqSh)(RTL_RESOURCE_ *, BOOLEAN) = (void *)GetProcAddress(nt, "RtlAcquireResourceShared");
    void (WINAPI *pRelRes)(RTL_RESOURCE_ *) = (void *)GetProcAddress(nt, "RtlReleaseResource");
    CHECK(pInitRes && pDelRes && pAcqEx && pAcqSh && pRelRes, "missing Rtl*Resource exports");
    if (pInitRes && pDelRes) {
        pDelRes(NULL);
        for (int i = 0; i < 32; i++) {
            RTL_RESOURCE_ res;
            memset(&res, 0, sizeof(res));
            pInitRes(&res);
            CHECK(pAcqEx(&res, TRUE) == TRUE, "AcqEx");
            CHECK(pAcqSh(&res, FALSE) == TRUE, "AcqSh nested under Ex");
            pRelRes(&res);
            pRelRes(&res);
            CHECK(pAcqSh(&res, TRUE) == TRUE, "AcqSh");
            pRelRes(&res);
            pDelRes(&res);
            CHECK(res.hSharedReleaseSemaphore == NULL && res.hExclusiveReleaseSemaphore == NULL, "DelRes cleared sems");
        }
    }
}

/* ================================================================ 5. crt_locale */

static volatile LONG g_ip_hits = 0;
static void __cdecl test_ip_handler(const wchar_t *expr, const wchar_t *func, const wchar_t *file, unsigned int line, uintptr_t res)
{
    (void)expr; (void)func; (void)file; (void)line; (void)res;
    InterlockedIncrement(&g_ip_hits);
}

static void check_crt_dll(const char *dll_name, BOOL is_ucrt)
{
    HMODULE m = LoadLibraryA(dll_name);
    CHECK(m != NULL, "LoadLibraryA(%s) failed %lu", dll_name, GetLastError());
    if (!m) return;

    double (__cdecl *p_strtod)(const char *, char **) = (void *)GetProcAddress(m, "strtod");
    float (__cdecl *p_strtof)(const char *, char **) = (void *)GetProcAddress(m, "strtof");
    double (__cdecl *p_atof)(const char *) = (void *)GetProcAddress(m, "atof");
    double (__cdecl *p_wcstod)(const wchar_t *, wchar_t **) = (void *)GetProcAddress(m, "wcstod");
    float (__cdecl *p_wcstof)(const wchar_t *, wchar_t **) = (void *)GetProcAddress(m, "wcstof");
    double (__cdecl *p_wtof)(const wchar_t *) = (void *)GetProcAddress(m, "_wtof");
    double (__cdecl *p_strtod_l)(const char *, char **, void *) = (void *)GetProcAddress(m, "_strtod_l");
    float (__cdecl *p_strtof_l)(const char *, char **, void *) = (void *)GetProcAddress(m, "_strtof_l");
    double (__cdecl *p_strtold_l)(const char *, char **, void *) = (void *)GetProcAddress(m, "_strtold_l");
    double (__cdecl *p_wcstod_l)(const wchar_t *, wchar_t **, void *) = (void *)GetProcAddress(m, "_wcstod_l");
    float (__cdecl *p_wcstof_l)(const wchar_t *, wchar_t **, void *) = (void *)GetProcAddress(m, "_wcstof_l");
    long (__cdecl *p_wcstol)(const wchar_t *, wchar_t **, int) = (void *)GetProcAddress(m, "wcstol");
    void *(__cdecl *p_create_loc)(int, const char *) = (void *)GetProcAddress(m, "_create_locale");
    void (__cdecl *p_free_loc)(void *) = (void *)GetProcAddress(m, "_free_locale");
    void *(__cdecl *p_set_iph)(void *) = (void *)GetProcAddress(m, "_set_invalid_parameter_handler");

    CHECK(p_strtod && p_atof && p_wcstod && p_wtof && p_strtod_l && p_wcstod_l && p_wcstol, "%s core exports", dll_name);

    /* Keep live doubles in registers across calls to also sanity-check XMM6-15 preservation */
    volatile double guard_a = 12345.6789;
    volatile double guard_b = -98765.4321;

    char *ep = NULL;
    double d = p_strtod("  -3.25e2xyz", &ep);
    CHECK(fabs(d - (-325.0)) < 1e-12 && ep && strcmp(ep, "xyz") == 0, "%s strtod=%g ep=%s", dll_name, d, ep ? ep : "null");

    ep = NULL;
    d = p_strtod("not_a_number", &ep);
    CHECK(d == 0.0 && ep && strcmp(ep, "not_a_number") == 0, "%s strtod invalid=%g", dll_name, d);

    if (p_strtof) {
        ep = NULL;
        float f = p_strtof(" 1.5e1!", &ep);
        CHECK(fabsf(f - 15.0f) < 1e-6f && ep && *ep == '!', "%s strtof=%g", dll_name, f);
    }

    CHECK(fabs(p_atof("42.125") - 42.125) < 1e-12, "%s atof", dll_name);
    CHECK(fabs(p_wtof(L"-0.75") - (-0.75)) < 1e-12, "%s _wtof", dll_name);

    wchar_t *wep = NULL;
    double wd = p_wcstod(L"  6.5e-1Q", &wep);
    CHECK(fabs(wd - 0.65) < 1e-12 && wep && *wep == L'Q', "%s wcstod=%g", dll_name, wd);

    if (p_wcstof) {
        wep = NULL;
        float wf = p_wcstof(L"-2.25Z", &wep);
        CHECK(fabsf(wf - (-2.25f)) < 1e-6f && wep && *wep == L'Z', "%s wcstof=%g", dll_name, wf);
    }

    wep = NULL;
    long wl = p_wcstol(L"  -0x1fG", &wep, 0);
    CHECK(wl == -31 && wep && *wep == L'G', "%s wcstol=%ld", dll_name, wl);

    if (p_create_loc && p_free_loc) {
        void *cloc = p_create_loc(LC_ALL, "C");
        CHECK(cloc != NULL, "%s _create_locale(C)", dll_name);
        if (cloc) {
            ep = NULL;
            CHECK(fabs(p_strtod_l("7.25!", &ep, cloc) - 7.25) < 1e-12 && ep && *ep == '!', "%s _strtod_l", dll_name);
            if (p_strtof_l) {
                ep = NULL;
                CHECK(fabsf(p_strtof_l("3.5!", &ep, cloc) - 3.5f) < 1e-6f && ep && *ep == '!', "%s _strtof_l", dll_name);
            }
            if (p_strtold_l) {
                ep = NULL;
                CHECK(fabs(p_strtold_l("9.5!", &ep, cloc) - 9.5) < 1e-12 && ep && *ep == '!', "%s _strtold_l", dll_name);
            }
            wep = NULL;
            CHECK(fabs(p_wcstod_l(L"11.5!", &wep, cloc) - 11.5) < 1e-12 && wep && *wep == L'!', "%s _wcstod_l", dll_name);
            if (p_wcstof_l) {
                wep = NULL;
                CHECK(fabsf(p_wcstof_l(L"2.5!", &wep, cloc) - 2.5f) < 1e-6f && wep && *wep == L'!', "%s _wcstof_l", dll_name);
            }
            p_free_loc(cloc);
        }
    }

    /* NULL safety with custom invalid parameter handler (no abort!) */
    if (p_set_iph) {
        void *prev = p_set_iph((void *)test_ip_handler);
        LONG before = g_ip_hits;
        ep = (char *)0x1234;
        double nr = p_strtod(NULL, &ep);
        CHECK(nr == 0.0 && ep == NULL, "%s strtod(NULL) nr=%g ep=%p", dll_name, nr, ep);
        if (is_ucrt) CHECK(g_ip_hits > before, "%s strtod(NULL) ip_handler not called", dll_name);
        p_set_iph(prev);
    }

    /* UCRT hex float & inf/nan */
    if (is_ucrt) {
        ep = NULL;
        double hx = p_strtod("0x1.8p3", &ep);
        CHECK(fabs(hx - 12.0) < 1e-12, "ucrt hex float=%g", hx);
        double infv = p_strtod("inf", &ep);
        CHECK(isinf(infv) && infv > 0, "ucrt inf");
    }

    CHECK(guard_a == 12345.6789 && guard_b == -98765.4321, "%s XMM guard clobbered", dll_name);
}

static void test_crt_locale(void)
{
    check_crt_dll("msvcrt.dll", FALSE);
    check_crt_dll("ucrtbase.dll", TRUE);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_rtworkq();
    test_threadpool();
    test_file_map();
    test_rtl_and_sync();
    test_crt_locale();
    if (g_fails) {
        printf("TEST_H33_P1_PERF_TP_RTL_1440 FAILED (%ld failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H33_P1_PERF_TP_RTL_1440 OK\n");
    return 0;
}
