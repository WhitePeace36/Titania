/* Real-Time Work Queue (rtworkq.dll): builtin load check, platform lifecycle & events,
 * standard/multithreaded/window/serial/shared work queues, waiting/scheduled/periodic items,
 * MMCSS async register/query/unregister, JoinWorkQueue/UnjoinWorkQueue, SetDeadline/CancelDeadline. */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define __WINESRC__   /* mingw's rtworkq.h uses C++ inheritance for RTWQASYNCRESULT without this */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <rtworkq.h>
#include <mfobjects.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

enum {
    WQ_CB_UNDEFINED     = 0,
    WQ_CB_STANDARD      = 1,
    WQ_CB_RT            = 2,
    WQ_CB_IO            = 3,
    WQ_CB_TIMER         = 4,
    WQ_CB_MULTITHREADED = 5,
    WQ_CB_LONG_FUNCTION = 7,
};

/* Dynamic function pointers resolved directly from rtworkq.dll */
static HRESULT (WINAPI *pRtwqStartup)(void);
static HRESULT (WINAPI *pRtwqShutdown)(void);
static HRESULT (WINAPI *pRtwqLockPlatform)(void);
static HRESULT (WINAPI *pRtwqUnlockPlatform)(void);
static HRESULT (WINAPI *pRtwqCreateAsyncResult)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **);
static HRESULT (WINAPI *pRtwqInvokeCallback)(IRtwqAsyncResult *);
static HRESULT (WINAPI *pRtwqPutWorkItem)(DWORD, LONG, IRtwqAsyncResult *);
static HRESULT (WINAPI *pRtwqAllocateWorkQueue)(RTWQ_WORKQUEUE_TYPE, DWORD *);
static HRESULT (WINAPI *pRtwqAllocateSerialWorkQueue)(DWORD, DWORD *);
static HRESULT (WINAPI *pRtwqLockWorkQueue)(DWORD);
static HRESULT (WINAPI *pRtwqUnlockWorkQueue)(DWORD);
static HRESULT (WINAPI *pRtwqLockSharedWorkQueue)(const WCHAR *, LONG, DWORD *, DWORD *);
static HRESULT (WINAPI *pRtwqScheduleWorkItem)(IRtwqAsyncResult *, INT64, RTWQWORKITEM_KEY *);
static HRESULT (WINAPI *pRtwqPutWaitingWorkItem)(HANDLE, LONG, IRtwqAsyncResult *, RTWQWORKITEM_KEY *);
static HRESULT (WINAPI *pRtwqCancelWorkItem)(RTWQWORKITEM_KEY);
static HRESULT (WINAPI *pRtwqAddPeriodicCallback)(RTWQPERIODICCALLBACK, IUnknown *, DWORD *);
static HRESULT (WINAPI *pRtwqRemovePeriodicCallback)(DWORD);
static HRESULT (WINAPI *pRtwqJoinWorkQueue)(DWORD, HANDLE, HANDLE *);
static HRESULT (WINAPI *pRtwqUnjoinWorkQueue)(DWORD, HANDLE);
static HRESULT (WINAPI *pRtwqGetWorkQueueMMCSSClass)(DWORD, WCHAR *, DWORD *);
static HRESULT (WINAPI *pRtwqGetWorkQueueMMCSSPriority)(DWORD, LONG *);
static HRESULT (WINAPI *pRtwqGetWorkQueueMMCSSTaskId)(DWORD, DWORD *);
static HRESULT (WINAPI *pRtwqBeginRegisterWorkQueueWithMMCSS)(DWORD, const WCHAR *, DWORD, LONG, IRtwqAsyncCallback *, IUnknown *);
static HRESULT (WINAPI *pRtwqEndRegisterWorkQueueWithMMCSS)(IRtwqAsyncResult *, DWORD *);
static HRESULT (WINAPI *pRtwqBeginUnregisterWorkQueueWithMMCSS)(DWORD, IRtwqAsyncCallback *, IUnknown *);
static HRESULT (WINAPI *pRtwqEndUnregisterWorkQueueWithMMCSS)(IRtwqAsyncResult *);
static HRESULT (WINAPI *pRtwqRegisterPlatformWithMMCSS)(const WCHAR *, DWORD *, LONG);
static HRESULT (WINAPI *pRtwqUnregisterPlatformFromMMCSS)(void);
static HRESULT (WINAPI *pRtwqSetDeadline)(DWORD, LONGLONG, HANDLE *);
static HRESULT (WINAPI *pRtwqSetDeadline2)(DWORD, LONGLONG, LONGLONG, HANDLE *);
static HRESULT (WINAPI *pRtwqCancelDeadline)(HANDLE);
static HRESULT (WINAPI *pRtwqSetLongRunning)(DWORD, BOOL);
static HRESULT (WINAPI *pRtwqRegisterPlatformEvents)(IRtwqPlatformEvents *);
static HRESULT (WINAPI *pRtwqUnregisterPlatformEvents)(IRtwqPlatformEvents *);

/* ---- simple IUnknown state token ---- */
typedef struct { IUnknown iface; volatile LONG ref; int value; } Token;
static HRESULT WINAPI tok_qi(IUnknown *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = t; IUnknown_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tok_addref(IUnknown *t) { return InterlockedIncrement(&((Token *)t)->ref); }
static ULONG WINAPI tok_release(IUnknown *t) { return InterlockedDecrement(&((Token *)t)->ref); }
static IUnknownVtbl tok_vtbl = { tok_qi, tok_addref, tok_release };

/* ---- simple async callback capturing result + signaling event ---- */
typedef struct {
    IRtwqAsyncCallback iface;
    volatile LONG ref;
    HANDLE ev;
    IRtwqAsyncResult *last_res;
    HRESULT last_status;
    DWORD target_queue;
} SimpleCb;

static HRESULT WINAPI scb_qi(IRtwqAsyncCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqAsyncCallback)) {
        *out = t; IRtwqAsyncCallback_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI scb_addref(IRtwqAsyncCallback *t) { return InterlockedIncrement(&((SimpleCb *)t)->ref); }
static ULONG WINAPI scb_release(IRtwqAsyncCallback *t) { return InterlockedDecrement(&((SimpleCb *)t)->ref); }
static HRESULT WINAPI scb_params(IRtwqAsyncCallback *t, DWORD *flags, DWORD *q)
{
    SimpleCb *c = (SimpleCb *)t;
    *flags = 0;
    if (!c->target_queue) return E_NOTIMPL;
    *q = c->target_queue;
    return S_OK;
}
static HRESULT WINAPI scb_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *r)
{
    SimpleCb *c = (SimpleCb *)t;
    if (c->last_res) IRtwqAsyncResult_Release(c->last_res);
    c->last_res = r;
    if (r) { IRtwqAsyncResult_AddRef(r); c->last_status = IRtwqAsyncResult_GetStatus(r); }
    SetEvent(c->ev);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl scb_vtbl = { scb_qi, scb_addref, scb_release, scb_params, scb_invoke };

/* ---- platform events listener ---- */
typedef struct {
    IRtwqPlatformEvents iface;
    volatile LONG ref;
    volatile LONG init_cnt, shut_start_cnt, shut_done_cnt;
} PlatEv;

static HRESULT WINAPI pev_qi(IRtwqPlatformEvents *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqPlatformEvents)) {
        *out = t; IRtwqPlatformEvents_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pev_addref(IRtwqPlatformEvents *t) { return InterlockedIncrement(&((PlatEv *)t)->ref); }
static ULONG WINAPI pev_release(IRtwqPlatformEvents *t) { return InterlockedDecrement(&((PlatEv *)t)->ref); }
static HRESULT WINAPI pev_init(IRtwqPlatformEvents *t) { InterlockedIncrement(&((PlatEv *)t)->init_cnt); return S_OK; }
static HRESULT WINAPI pev_sstart(IRtwqPlatformEvents *t) { InterlockedIncrement(&((PlatEv *)t)->shut_start_cnt); return S_OK; }
static HRESULT WINAPI pev_sdone(IRtwqPlatformEvents *t) { InterlockedIncrement(&((PlatEv *)t)->shut_done_cnt); return S_OK; }
static IRtwqPlatformEventsVtbl pev_vtbl = { pev_qi, pev_addref, pev_release, pev_init, pev_sstart, pev_sdone };

/* ---- serial queue strict FIFO & re-entrancy test ---- */
#define NSERIAL 128
static Token ser_tokens[NSERIAL];
static volatile LONG ser_inside, ser_overlap, ser_ran, ser_bad_order, ser_next;
static volatile LONG ser_reentrant_ran, ser_self_unlock_hr;
static DWORD ser_queue_id;
static HANDLE ser_gate, ser_entered;

static HRESULT WINAPI ser_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *r)
{
    Token *tok = (Token *)IRtwqAsyncResult_GetStateNoAddRef(r);
    int idx = tok ? tok->value : -1;
    if (InterlockedIncrement(&ser_inside) != 1) InterlockedIncrement(&ser_overlap);
    if (idx >= 0 && idx < NSERIAL) {
        if (InterlockedExchange(&ser_next, idx + 1) > idx) InterlockedIncrement(&ser_bad_order);
    }
    if (idx == 0 && ser_gate) {
        SetEvent(ser_entered);
        WaitForSingleObject(ser_gate, 5000);
    }
    if (idx == 1000) {
        /* Re-entrant submission from inside callback onto the same serial queue */
        IRtwqAsyncResult *r2 = NULL;
        static Token re_tok = { { &tok_vtbl }, 1, 1001 };
        re_tok.ref = 1;
        CHECK(pRtwqCreateAsyncResult(NULL, t, &re_tok.iface, &r2) == S_OK);
        CHECK(pRtwqPutWorkItem(ser_queue_id, 0, r2) == S_OK);
        IRtwqAsyncResult_Release(r2);
        Sleep(20);
        CHECK(ser_reentrant_ran == 0);   /* must NOT run until this callback returns */
    }
    if (idx == 1001) {
        InterlockedIncrement(&ser_reentrant_ran);
    }
    if (idx == 2000) {
        ser_self_unlock_hr = pRtwqUnlockWorkQueue(ser_queue_id);
    }
    SwitchToThread();
    InterlockedDecrement(&ser_inside);
    InterlockedIncrement(&ser_ran);
    return S_OK;
}
static HRESULT WINAPI ser_params(IRtwqAsyncCallback *t, DWORD *f, DWORD *q) { (void)t; (void)f; (void)q; return E_NOTIMPL; }
static IRtwqAsyncCallbackVtbl ser_vtbl = { scb_qi, scb_addref, scb_release, ser_params, ser_invoke };
static SimpleCb ser_cb = { { &ser_vtbl }, 1, NULL, NULL, S_OK, 0 };

static BOOL wait_long(volatile LONG *p, LONG target)
{
    DWORD t0 = GetTickCount();
    while (*p < target && GetTickCount() - t0 < 5000) Sleep(1);
    return *p >= target;
}

static DWORD WINAPI unlock_wq_thread(void *p) { return (DWORD)pRtwqUnlockWorkQueue((DWORD)(UINT_PTR)p); }

/* ---- periodic callback (WINAPI / stdcall on i386!) ---- */
static volatile LONG rtwq_periodic_calls;
static volatile LONG rtwq_periodic_ctx_seen;
static void WINAPI rtwq_periodic_fn(IUnknown *ctx)
{
    InterlockedIncrement(&rtwq_periodic_calls);
    if (ctx) InterlockedIncrement(&rtwq_periodic_ctx_seen);
}

static void load_exports(void)
{
    HMODULE m = LoadLibraryW(L"rtworkq.dll");
    CHECK(m != NULL);
    if (!m) return;
    WCHAR path[MAX_PATH] = { 0 };
    DWORD n = GetModuleFileNameW(m, path, MAX_PATH);
    CHECK(n > 0);
    /* Verify it resolved to Titania's builtin system path, not an external Wine directory */
    CHECK(wcsstr(path, L"wine") == NULL && wcsstr(path, L"proton") == NULL);

#define LOAD(fn) do { p##fn = (void *)GetProcAddress(m, #fn); CHECK(p##fn != NULL); } while (0)
    LOAD(RtwqStartup); LOAD(RtwqShutdown); LOAD(RtwqLockPlatform); LOAD(RtwqUnlockPlatform);
    LOAD(RtwqCreateAsyncResult); LOAD(RtwqInvokeCallback); LOAD(RtwqPutWorkItem);
    LOAD(RtwqAllocateWorkQueue); LOAD(RtwqAllocateSerialWorkQueue);
    LOAD(RtwqLockWorkQueue); LOAD(RtwqUnlockWorkQueue); LOAD(RtwqLockSharedWorkQueue);
    LOAD(RtwqScheduleWorkItem); LOAD(RtwqPutWaitingWorkItem); LOAD(RtwqCancelWorkItem);
    LOAD(RtwqAddPeriodicCallback); LOAD(RtwqRemovePeriodicCallback);
    LOAD(RtwqJoinWorkQueue); LOAD(RtwqUnjoinWorkQueue);
    LOAD(RtwqGetWorkQueueMMCSSClass); LOAD(RtwqGetWorkQueueMMCSSPriority); LOAD(RtwqGetWorkQueueMMCSSTaskId);
    LOAD(RtwqBeginRegisterWorkQueueWithMMCSS); LOAD(RtwqEndRegisterWorkQueueWithMMCSS);
    LOAD(RtwqBeginUnregisterWorkQueueWithMMCSS); LOAD(RtwqEndUnregisterWorkQueueWithMMCSS);
    LOAD(RtwqRegisterPlatformWithMMCSS); LOAD(RtwqUnregisterPlatformFromMMCSS);
    LOAD(RtwqSetDeadline); LOAD(RtwqSetDeadline2); LOAD(RtwqCancelDeadline);
    LOAD(RtwqSetLongRunning); LOAD(RtwqRegisterPlatformEvents); LOAD(RtwqUnregisterPlatformEvents);
#undef LOAD
}

static void test_platform_and_events(void)
{
    DWORD q = 0;
    /* Before startup: AllocateWorkQueue returns RTWQ_E_SHUTDOWN, CreateAsyncResult still works */
    CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q) == RTWQ_E_SHUTDOWN);

    SimpleCb cb = { { &scb_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL, S_OK, 0 };
    IRtwqAsyncResult *ar = NULL;
    CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &ar) == S_OK && ar);
    /* Verify both IID_IRtwqAsyncResult and IID_IMFAsyncResult QI succeed */
    void *q1 = NULL, *q2 = NULL;
    CHECK(IRtwqAsyncResult_QueryInterface(ar, &IID_IRtwqAsyncResult, &q1) == S_OK && q1);
    CHECK(IRtwqAsyncResult_QueryInterface(ar, &IID_IMFAsyncResult, &q2) == S_OK && q2);
    IUnknown_Release((IUnknown *)q1);
    IUnknown_Release((IUnknown *)q2);
    IRtwqAsyncResult_Release(ar);
    CloseHandle(cb.ev);

    /* Platform events */
    PlatEv pev = { { &pev_vtbl }, 1, 0, 0, 0 };
    CHECK(pRtwqRegisterPlatformEvents(NULL) == E_INVALIDARG);
    CHECK(pRtwqUnregisterPlatformEvents(NULL) == E_INVALIDARG);
    CHECK(pRtwqRegisterPlatformEvents(&pev.iface) == S_OK && pev.ref == 2);
    CHECK(pRtwqStartup() == S_OK);
    CHECK(pev.init_cnt == 1 && pev.shut_start_cnt == 0 && pev.shut_done_cnt == 0);
    /* Nested startup/shutdown must not re-fire events */
    CHECK(pRtwqStartup() == S_OK && pev.init_cnt == 1);
    CHECK(pRtwqShutdown() == S_OK && pev.shut_start_cnt == 0 && pev.shut_done_cnt == 0);
    CHECK(pRtwqShutdown() == S_OK && pev.shut_start_cnt == 1 && pev.shut_done_cnt == 1);
    CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q) == RTWQ_E_SHUTDOWN);

    /* Platform lock/unlock interaction */
    CHECK(pRtwqStartup() == S_OK && pev.init_cnt == 2);
    CHECK(pRtwqLockPlatform() == S_OK);
    CHECK(pRtwqUnlockPlatform() == S_OK);
    CHECK(pRtwqUnlockPlatform() == S_OK);   /* drops lock count to 0 */
    CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q) == RTWQ_E_SHUTDOWN);
    CHECK(pRtwqLockPlatform() == S_OK);     /* restores lock count to 1 */
    CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q) == S_OK && q);
    CHECK(pRtwqUnlockWorkQueue(q) == S_OK);

    CHECK(pRtwqUnregisterPlatformEvents(&pev.iface) == S_OK && pev.ref == 1);
    CHECK(pRtwqUnregisterPlatformEvents(&pev.iface) == RTWQ_E_NOT_FOUND);
}

static void test_serial_and_shared_queues(void)
{
    DWORD mq = 0, sq = 0;
    CHECK(pRtwqAllocateSerialWorkQueue(0x9999, &sq) == RTWQ_E_INVALID_WORKQUEUE);
    CHECK(pRtwqAllocateSerialWorkQueue(WQ_CB_STANDARD, NULL) == E_INVALIDARG);

    CHECK(pRtwqAllocateWorkQueue(RTWQ_MULTITHREADED_WORKQUEUE, &mq) == S_OK && mq);
    CHECK(pRtwqAllocateSerialWorkQueue(mq, &sq) == S_OK && sq && sq != mq);
    /* Serial queue holds a lock on mq: unlocking caller's ref on mq keeps mq alive! */
    CHECK(pRtwqUnlockWorkQueue(mq) == S_OK);

    /* Submit NSERIAL items onto sq: must run strictly serialized in FIFO order */
    ser_inside = ser_overlap = ser_ran = ser_bad_order = ser_next = 0;
    ser_gate = ser_entered = NULL;
    for (int i = 0; i < NSERIAL; i++) {
        ser_tokens[i].iface.lpVtbl = &tok_vtbl;
        ser_tokens[i].ref = 1;
        ser_tokens[i].value = i;
        IRtwqAsyncResult *r = NULL;
        CHECK(pRtwqCreateAsyncResult(NULL, &ser_cb.iface, &ser_tokens[i].iface, &r) == S_OK);
        CHECK(pRtwqPutWorkItem(sq, 0, r) == S_OK);
        IRtwqAsyncResult_Release(r);
    }
    CHECK(wait_long(&ser_ran, NSERIAL));
    CHECK(ser_overlap == 0 && ser_bad_order == 0 && ser_next == NSERIAL);
    Sleep(20);
    int leaked = 0;
    for (int i = 0; i < NSERIAL; i++) leaked += (ser_tokens[i].ref != 1);
    CHECK(leaked == 0);

    /* Re-entrant submission from inside callback on serial queue */
    ser_ran = ser_reentrant_ran = ser_overlap = 0;
    ser_queue_id = sq;
    Token re_start = { { &tok_vtbl }, 1, 1000 };
    IRtwqAsyncResult *r = NULL;
    CHECK(pRtwqCreateAsyncResult(NULL, &ser_cb.iface, &re_start.iface, &r) == S_OK);
    CHECK(pRtwqPutWorkItem(sq, 0, r) == S_OK);
    IRtwqAsyncResult_Release(r);
    CHECK(wait_long(&ser_ran, 2) && ser_reentrant_ran == 1 && ser_overlap == 0);

    /* Concurrent UnlockWorkQueue waits for running item and drops pending items */
    ser_ran = ser_overlap = ser_bad_order = ser_next = 0;
    ser_gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    ser_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 3; i++) {
        ser_tokens[i].ref = 1;
        ser_tokens[i].value = i;
        CHECK(pRtwqCreateAsyncResult(NULL, &ser_cb.iface, &ser_tokens[i].iface, &r) == S_OK);
        CHECK(pRtwqPutWorkItem(sq, 0, r) == S_OK);
        IRtwqAsyncResult_Release(r);
    }
    CHECK(WaitForSingleObject(ser_entered, 5000) == WAIT_OBJECT_0);
    HANDLE th = CreateThread(NULL, 0, unlock_wq_thread, (void *)(UINT_PTR)sq, 0, NULL);
    CHECK(WaitForSingleObject(th, 100) == WAIT_TIMEOUT);
    CHECK(ser_tokens[1].ref == 1 && ser_tokens[2].ref == 1);
    SetEvent(ser_gate);
    DWORD code = 1;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == S_OK);
    CloseHandle(th);
    CloseHandle(ser_gate); CloseHandle(ser_entered);
    ser_gate = ser_entered = NULL;
    CHECK(ser_ran == 1);
    CHECK(pRtwqUnlockWorkQueue(sq) == RTWQ_E_INVALID_WORKQUEUE);
    /* And now mq's last lock (held by sq) was released too! */
    CHECK(pRtwqUnlockWorkQueue(mq) == RTWQ_E_INVALID_WORKQUEUE);

    /* Self-unlock from inside a serial queue callback must not deadlock */
    DWORD sq2 = 0;
    CHECK(pRtwqAllocateWorkQueue(RTWQ_MULTITHREADED_WORKQUEUE, &mq) == S_OK);
    CHECK(pRtwqAllocateSerialWorkQueue(mq, &sq2) == S_OK);
    CHECK(pRtwqUnlockWorkQueue(mq) == S_OK);   /* sq2 holds the sole lock on mq */
    ser_ran = 0; ser_self_unlock_hr = E_FAIL; ser_queue_id = sq2;
    Token su_tok = { { &tok_vtbl }, 1, 2000 };
    CHECK(pRtwqCreateAsyncResult(NULL, &ser_cb.iface, &su_tok.iface, &r) == S_OK);
    CHECK(pRtwqPutWorkItem(sq2, 0, r) == S_OK);
    IRtwqAsyncResult_Release(r);
    CHECK(wait_long(&ser_ran, 1) && ser_self_unlock_hr == S_OK);
    CHECK(pRtwqLockWorkQueue(sq2) == RTWQ_E_INVALID_WORKQUEUE);

    /* Shared work queues */
    DWORD sh1 = 0, sh2 = 0, sh3 = 0, sh4 = 0;
    DWORD tid1 = 0, tid2 = 0, tid3 = 0;
    CHECK(pRtwqLockSharedWorkQueue(NULL, 0, &tid1, &sh1) == E_POINTER);
    CHECK(pRtwqLockSharedWorkQueue(L"Playback", 0, &tid1, NULL) == E_POINTER);
    CHECK(pRtwqLockSharedWorkQueue(L"", 0, &tid1, &sh1) == E_INVALIDARG);
    CHECK(pRtwqLockSharedWorkQueue(L"", 0, NULL, &sh4) == S_OK && sh4);
    CHECK(pRtwqUnlockWorkQueue(sh4) == S_OK);

    CHECK(pRtwqLockSharedWorkQueue(L"Playback", 0, &tid1, &sh1) == S_OK && sh1 && tid1 != 0);
    CHECK(pRtwqLockSharedWorkQueue(L"playback", 0, &tid2, &sh2) == S_OK && sh2 == sh1 && tid2 == tid1);
    CHECK(pRtwqLockSharedWorkQueue(L"Audio", 0, &tid3, &sh3) == S_OK && sh3 != sh1 && tid3 != 0);
    CHECK(pRtwqUnlockWorkQueue(sh1) == S_OK);
    CHECK(pRtwqLockWorkQueue(sh1) == S_OK && pRtwqUnlockWorkQueue(sh1) == S_OK);   /* still alive (sh2 holds lock) */
    CHECK(pRtwqUnlockWorkQueue(sh2) == S_OK);
    CHECK(pRtwqUnlockWorkQueue(sh1) == RTWQ_E_INVALID_WORKQUEUE);
    CHECK(pRtwqUnlockWorkQueue(sh3) == S_OK);
}

static void test_waiting_scheduled_periodic(void)
{
    SimpleCb cb = { { &scb_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL, S_OK, 0 };
    IRtwqAsyncResult *ar = NULL;
    CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &ar) == S_OK);

    /* Schedule + fire */
    RTWQWORKITEM_KEY key = 0;
    ResetEvent(cb.ev);
    CHECK(pRtwqScheduleWorkItem(NULL, -10, &key) == E_INVALIDARG);
    CHECK(pRtwqScheduleWorkItem(ar, -20, &key) == S_OK && key != 0);
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last_status == S_OK);
    CHECK(pRtwqCancelWorkItem(key) == RTWQ_E_NOT_FOUND);

    /* Schedule + cancel */
    ResetEvent(cb.ev);
    CHECK(pRtwqScheduleWorkItem(ar, -5000, &key) == S_OK);
    CHECK(pRtwqCancelWorkItem(key) == S_OK);
    CHECK(pRtwqCancelWorkItem(key) == RTWQ_E_NOT_FOUND);
    CHECK(WaitForSingleObject(cb.ev, 100) == WAIT_TIMEOUT);

    /* Waiting work item: event signaled */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ResetEvent(cb.ev);
    CHECK(pRtwqPutWaitingWorkItem(ev, 0, NULL, &key) == E_INVALIDARG);
    CHECK(pRtwqPutWaitingWorkItem(ev, 0, ar, &key) == S_OK && key != 0);
    CHECK(WaitForSingleObject(cb.ev, 80) == WAIT_TIMEOUT);
    SetEvent(ev);
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last_status == S_OK);

    /* Waiting work item: canceled completes with RTWQ_E_OPERATION_CANCELLED */
    ResetEvent(ev);
    ResetEvent(cb.ev);
    CHECK(pRtwqPutWaitingWorkItem(ev, 0, ar, &key) == S_OK);
    CHECK(pRtwqCancelWorkItem(key) == S_OK);
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last_status == RTWQ_E_OPERATION_CANCELLED);
    CloseHandle(ev);

    /* Waiting work item with NULL handle: succeeds and completes on cancel */
    ResetEvent(cb.ev);
    CHECK(pRtwqPutWaitingWorkItem(NULL, 0, ar, &key) == S_OK);
    CHECK(WaitForSingleObject(cb.ev, 60) == WAIT_TIMEOUT);
    CHECK(pRtwqCancelWorkItem(key) == S_OK);
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last_status == RTWQ_E_OPERATION_CANCELLED);

    /* Closing waitable timer immediately after PutWaitingWorkItem still fires */
    IRtwqAsyncResult_SetStatus(ar, S_OK);
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    LARGE_INTEGER due; due.QuadPart = -500000LL;   /* 50 ms */
    CHECK(SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE));
    ResetEvent(cb.ev);
    CHECK(pRtwqPutWaitingWorkItem(tm, 0, ar, NULL) == S_OK);
    CloseHandle(tm);
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last_status == S_OK);

    /* Periodic callback (WINAPI stdcall on i386!) with context refcount */
    Token ctx = { { &tok_vtbl }, 1, 77 };
    DWORD pk = 0;
    rtwq_periodic_calls = rtwq_periodic_ctx_seen = 0;
    CHECK(pRtwqAddPeriodicCallback(NULL, NULL, &pk) == E_INVALIDARG);
    CHECK(pRtwqAddPeriodicCallback(rtwq_periodic_fn, &ctx.iface, &pk) == S_OK && pk != 0);
    CHECK(ctx.ref >= 2);
    Sleep(120);
    CHECK(pRtwqRemovePeriodicCallback(pk) == S_OK);
    CHECK(rtwq_periodic_calls >= 2 && rtwq_periodic_ctx_seen >= 2);
    Sleep(80);
    CHECK(ctx.ref == 1);
    CHECK(pRtwqRemovePeriodicCallback(pk) == RTWQ_E_NOT_FOUND);

    if (cb.last_res) IRtwqAsyncResult_Release(cb.last_res);
    IRtwqAsyncResult_Release(ar);
    CloseHandle(cb.ev);
}

static void test_mmcss_join_deadline(void)
{
    DWORD q = 0;
    CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q) == S_OK);
    CHECK(pRtwqSetLongRunning(q, TRUE) == S_OK);
    CHECK(pRtwqSetLongRunning(0x9999, TRUE) == RTWQ_E_INVALID_WORKQUEUE);

    /* MMCSS async register + query + buffer validation + unregister */
    SimpleCb cb = { { &scb_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL, S_OK, 0 };
    CHECK(pRtwqBeginRegisterWorkQueueWithMMCSS(q, NULL, 0, 0, &cb.iface, NULL) == E_INVALIDARG);
    CHECK(pRtwqBeginRegisterWorkQueueWithMMCSS(q, L"Pro Audio", 0, 0, NULL, NULL) == E_INVALIDARG);
    CHECK(pRtwqBeginRegisterWorkQueueWithMMCSS(0x9999, L"Pro Audio", 0, 0, &cb.iface, NULL) == RTWQ_E_INVALID_WORKQUEUE);

    ResetEvent(cb.ev);
    CHECK(pRtwqBeginRegisterWorkQueueWithMMCSS(q, L"Pro Audio", 0, 2, &cb.iface, NULL) == S_OK);
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last_res != NULL);
    DWORD tid = 0;
    CHECK(pRtwqEndRegisterWorkQueueWithMMCSS(NULL, &tid) == E_INVALIDARG);
    CHECK(pRtwqEndRegisterWorkQueueWithMMCSS(cb.last_res, &tid) == S_OK && tid != 0);

    /* Query class (probe, too small, exact), priority, task id */
    DWORD clen = 0;
    CHECK(pRtwqGetWorkQueueMMCSSClass(q, NULL, NULL) == E_POINTER);
    CHECK(pRtwqGetWorkQueueMMCSSClass(0x9999, NULL, &clen) == RTWQ_E_INVALID_WORKQUEUE);
    CHECK(pRtwqGetWorkQueueMMCSSClass(q, NULL, &clen) == S_OK && clen == 10);   /* wcslen("Pro Audio") + 1 */
    WCHAR small_buf[4] = { 0 };
    DWORD slen = 4;
    CHECK(pRtwqGetWorkQueueMMCSSClass(q, small_buf, &slen) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && slen == 10);
    WCHAR full_buf[16] = { 0 };
    DWORD flen = 16;
    CHECK(pRtwqGetWorkQueueMMCSSClass(q, full_buf, &flen) == S_OK && flen == 10 && !wcscmp(full_buf, L"Pro Audio"));

    LONG prio = -99; DWORD qtid = 0;
    CHECK(pRtwqGetWorkQueueMMCSSPriority(q, NULL) == E_POINTER);
    CHECK(pRtwqGetWorkQueueMMCSSPriority(q, &prio) == S_OK && prio == 2);
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(q, NULL) == E_POINTER);
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(q, &qtid) == S_OK && qtid == tid);

    /* Unregister */
    ResetEvent(cb.ev);
    CHECK(pRtwqBeginUnregisterWorkQueueWithMMCSS(q, NULL, NULL) == E_INVALIDARG);
    CHECK(pRtwqBeginUnregisterWorkQueueWithMMCSS(q, &cb.iface, NULL) == S_OK);
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last_res != NULL);
    CHECK(pRtwqEndUnregisterWorkQueueWithMMCSS(NULL) == E_INVALIDARG);
    CHECK(pRtwqEndUnregisterWorkQueueWithMMCSS(cb.last_res) == S_OK);
    flen = 16;
    CHECK(pRtwqGetWorkQueueMMCSSClass(q, full_buf, &flen) == S_OK && flen == 1 && full_buf[0] == 0);
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(q, &qtid) == S_OK && qtid == 0);

    /* Platform MMCSS */
    DWORD ptid = 0;
    CHECK(pRtwqRegisterPlatformWithMMCSS(NULL, &ptid, 0) == E_INVALIDARG);
    CHECK(pRtwqRegisterPlatformWithMMCSS(L"Playback", NULL, 0) == E_INVALIDARG);
    CHECK(pRtwqRegisterPlatformWithMMCSS(L"Playback", &ptid, 1) == S_OK && ptid != 0);
    flen = 16;
    CHECK(pRtwqGetWorkQueueMMCSSClass(WQ_CB_STANDARD, full_buf, &flen) == S_OK && !wcscmp(full_buf, L"Playback"));
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(WQ_CB_STANDARD, &qtid) == S_OK && qtid == ptid);
    CHECK(pRtwqUnregisterPlatformFromMMCSS() == S_OK);
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(WQ_CB_STANDARD, &qtid) == S_OK && qtid == 0);

    /* JoinWorkQueue / UnjoinWorkQueue */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE cookie = NULL;
    CHECK(pRtwqJoinWorkQueue(q, NULL, &cookie) == E_INVALIDARG);
    CHECK(pRtwqJoinWorkQueue(q, INVALID_HANDLE_VALUE, &cookie) == E_INVALIDARG);
    CHECK(pRtwqJoinWorkQueue(q, ev, NULL) == E_INVALIDARG);
    CHECK(pRtwqJoinWorkQueue(0x9999, ev, &cookie) == RTWQ_E_INVALID_WORKQUEUE);
    CHECK(pRtwqJoinWorkQueue(q, ev, &cookie) == S_OK && cookie != NULL);
    CHECK(pRtwqUnjoinWorkQueue(q, NULL) == E_INVALIDARG);
    CHECK(pRtwqUnjoinWorkQueue(q, cookie) == S_OK);
    CHECK(pRtwqUnjoinWorkQueue(q, cookie) == E_INVALIDARG);
    CloseHandle(ev);

    /* SetDeadline / SetDeadline2 / CancelDeadline */
    HANDLE dl1 = NULL, dl2 = NULL;
    CHECK(pRtwqSetDeadline(q, 100000, NULL) == E_POINTER);
    CHECK(pRtwqSetDeadline(q, -1, &dl1) == E_INVALIDARG);
    CHECK(pRtwqSetDeadline(0x9999, 100000, &dl1) == RTWQ_E_INVALID_WORKQUEUE);
    CHECK(pRtwqSetDeadline(q, 100000, &dl1) == S_OK && dl1 != NULL);
    CHECK(pRtwqSetDeadline2(q, 200000, 50000, &dl2) == S_OK && dl2 != NULL && dl2 != dl1);
    CHECK(pRtwqCancelDeadline(NULL) == E_INVALIDARG);
    CHECK(pRtwqCancelDeadline(dl1) == S_OK);
    CHECK(pRtwqCancelDeadline(dl1) == E_INVALIDARG);
    CHECK(pRtwqCancelDeadline(dl2) == S_OK);

    CHECK(pRtwqUnlockWorkQueue(q) == S_OK);
    if (cb.last_res) IRtwqAsyncResult_Release(cb.last_res);
    CloseHandle(cb.ev);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    load_exports();
    if (!fails) {
        test_platform_and_events();
        test_serial_and_shared_queues();
        test_waiting_scheduled_periodic();
        test_mmcss_join_deadline();
        CHECK(pRtwqShutdown() == S_OK);
    }
    if (!fails) printf("RTWORKQ OK\n");
    return fails;
}
