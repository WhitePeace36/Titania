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

static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); InterlockedIncrement(&fails); } } while (0)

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

/* ---- a waiting item on a bad handle ---- */
static void *bad_jb[5];
static DWORD bad_tid, bad_exc;
static HRESULT bad_hr;
static HANDLE bad_handle;
static IRtwqAsyncResult *bad_ar;
static RTWQWORKITEM_KEY *bad_key;
static LONG CALLBACK bad_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != bad_tid) return EXCEPTION_CONTINUE_SEARCH;
    bad_exc = ep->ExceptionRecord->ExceptionCode;
    __builtin_longjmp(bad_jb, 1);
    return 0;
}
static DWORD WINAPI put_bad(void *p)
{
    bad_tid = GetCurrentThreadId(); bad_exc = 0;
    void *v = AddVectoredExceptionHandler(1, bad_veh);
    if (!__builtin_setjmp(bad_jb)) bad_hr = p ? pRtwqScheduleWorkItem(bad_ar, -60000, bad_key) : pRtwqPutWaitingWorkItem(bad_handle, 0, bad_ar, bad_key);
    RemoveVectoredExceptionHandler(v);
    return 0;
}
static DWORD WINAPI abandon(void *m) { return WaitForSingleObject(m, 0); }
static DWORD WINAPI schedule_far(void *ar)
{
    RTWQWORKITEM_KEY k = 0;
    CHECK(pRtwqScheduleWorkItem(ar, -60000, &k) == S_OK && k != 0 && pRtwqCancelWorkItem(k) == S_OK);
    return 0;
}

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
static Token ser_re_tok = { { &tok_vtbl }, 1, 1001 };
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
        ser_re_tok.ref = 1;
        CHECK(pRtwqCreateAsyncResult(NULL, t, &ser_re_tok.iface, &r2) == S_OK);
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

static BOOL wait_eq(volatile LONG *p, LONG target)
{
    DWORD t0 = GetTickCount();
    while (*p != target && GetTickCount() - t0 < 5000) Sleep(1);
    return *p == target;
}

static DWORD WINAPI unlock_wq_thread(void *p) { return (DWORD)pRtwqUnlockWorkQueue((DWORD)(UINT_PTR)p); }

/* ---- periodic callbacks: BOTH WINAPI (__stdcall) and __cdecl on i386 ---- */
static volatile LONG rtwq_periodic_calls;
static volatile LONG rtwq_periodic_ctx_seen;
static void WINAPI rtwq_periodic_fn(IUnknown *ctx)
{
    InterlockedIncrement(&rtwq_periodic_calls);
    if (ctx) InterlockedIncrement(&rtwq_periodic_ctx_seen);
}
static volatile LONG rtwq_periodic_cdecl_calls;
static volatile LONG rtwq_periodic_cdecl_ctx_seen;
static void __cdecl rtwq_periodic_cdecl_fn(IUnknown *ctx)
{
    InterlockedIncrement(&rtwq_periodic_cdecl_calls);
    if (ctx) InterlockedIncrement(&rtwq_periodic_cdecl_ctx_seen);
}

/* ---- H2 concurrent Shutdown vs Startup & re-entrancy test helpers ---- */
typedef struct {
    IRtwqPlatformEvents iface;
    volatile LONG ref;
    volatile LONG seq;
    volatile LONG sstart_seq, sdone_seq, init_seq;
    HANDLE ev_in_shutdown, ev_resume;
    BOOL reenter_startup_on_done;
    HRESULT reenter_hr;
} RaceEv;

static HRESULT WINAPI rev_qi(IRtwqPlatformEvents *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqPlatformEvents)) {
        *out = t; IRtwqPlatformEvents_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rev_addref(IRtwqPlatformEvents *t) { return InterlockedIncrement(&((RaceEv *)t)->ref); }
static ULONG WINAPI rev_release(IRtwqPlatformEvents *t) { return InterlockedDecrement(&((RaceEv *)t)->ref); }
static HRESULT WINAPI rev_init(IRtwqPlatformEvents *t)
{
    RaceEv *e = (RaceEv *)t;
    e->init_seq = InterlockedIncrement(&e->seq);
    return S_OK;
}
static HRESULT WINAPI rev_sstart(IRtwqPlatformEvents *t)
{
    RaceEv *e = (RaceEv *)t;
    e->sstart_seq = InterlockedIncrement(&e->seq);
    if (e->ev_in_shutdown) SetEvent(e->ev_in_shutdown);
    if (e->ev_resume) WaitForSingleObject(e->ev_resume, 5000);
    return S_OK;
}
static HRESULT WINAPI rev_sdone(IRtwqPlatformEvents *t)
{
    RaceEv *e = (RaceEv *)t;
    e->sdone_seq = InterlockedIncrement(&e->seq);
    if (e->reenter_startup_on_done) {
        e->reenter_startup_on_done = FALSE;
        e->reenter_hr = pRtwqStartup();
    }
    return S_OK;
}
static IRtwqPlatformEventsVtbl rev_vtbl = { rev_qi, rev_addref, rev_release, rev_init, rev_sstart, rev_sdone };

typedef struct {
    IRtwqAsyncResult *timer_ar;
    DWORD mmcss_tid;
    HRESULT startup_hr, mmcss_hr, sched_hr;
} RaceStartupCtx;

static DWORD WINAPI race_shutdown_thread(void *p) { (void)p; return (DWORD)pRtwqShutdown(); }
static DWORD WINAPI race_startup_thread(void *p)
{
    RaceStartupCtx *c = (RaceStartupCtx *)p;
    c->startup_hr = pRtwqStartup();
    c->mmcss_tid = 0;
    c->mmcss_hr = pRtwqRegisterPlatformWithMMCSS(L"Audio", &c->mmcss_tid, 1);
    c->sched_hr = pRtwqScheduleWorkItem(c->timer_ar, -20, NULL);
    return 0;
}
static DWORD WINAPI stress_cycle_thread(void *p)
{
    (void)p;
    for (int i = 0; i < 20; i++) {
        if (pRtwqStartup() != S_OK) return 1;
        Sleep(0);
        if (pRtwqShutdown() != S_OK) return 2;
    }
    return 0;
}

static void load_exports(void)
{
    /* Verify stub PE image exists on disk in System32 (M1) */
    CHECK(GetFileAttributesW(L"C:\\Windows\\System32\\rtworkq.dll") != INVALID_FILE_ATTRIBUTES);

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
    CHECK(pRtwqRegisterPlatformEvents(NULL) == E_POINTER);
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

    /* H2: concurrent RtwqShutdown() vs RtwqStartup() must serialize cleanup & event order */
    SimpleCb rcb = { { &scb_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL, S_OK, 0 };
    IRtwqAsyncResult *rar = NULL;
    CHECK(pRtwqCreateAsyncResult(NULL, &rcb.iface, NULL, &rar) == S_OK);
    RaceEv rev = { { &rev_vtbl }, 1, 0, 0, 0, 0,
                   CreateEventW(NULL, TRUE, FALSE, NULL),
                   CreateEventW(NULL, TRUE, FALSE, NULL),
                   FALSE, E_FAIL };
    CHECK(pRtwqRegisterPlatformEvents(&rev.iface) == E_UNEXPECTED); /* Win11: rejected while platform active */
    CHECK(pRtwqShutdown() == S_OK);
    CHECK(pRtwqRegisterPlatformEvents(&rev.iface) == S_OK);
    CHECK(pRtwqStartup() == S_OK);
    rev.init_seq = 0; /* reset before the concurrent shutdown/startup race */
    HANDLE tshut = CreateThread(NULL, 0, race_shutdown_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(rev.ev_in_shutdown, 5000) == WAIT_OBJECT_0);
    RaceStartupCtx rctx = { rar, 0, E_FAIL, E_FAIL, E_FAIL };
    HANDLE tstart = CreateThread(NULL, 0, race_startup_thread, &rctx, 0, NULL);
    Sleep(30);   /* let tstart block on the in-flight shutdown */
    CHECK(rev.init_seq == 0);   /* Startup must NOT fire InitializationComplete before ShutdownComplete */
    SetEvent(rev.ev_resume);
    CHECK(WaitForSingleObject(tshut, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(tstart, 5000) == WAIT_OBJECT_0);
    CloseHandle(tshut); CloseHandle(tstart);
    CHECK(rctx.startup_hr == S_OK && rctx.mmcss_hr == S_OK && rctx.mmcss_tid != 0 && rctx.sched_hr == S_OK);
    CHECK(rev.sstart_seq > 0 && rev.sdone_seq > rev.sstart_seq && rev.init_seq > rev.sdone_seq);
    /* New session's MMCSS registration and scheduled timer must survive the previous shutdown */
    WCHAR mcls[32] = { 0 }; DWORD mlen = 32;
    CHECK(pRtwqGetWorkQueueMMCSSClass(WQ_CB_STANDARD, mcls, &mlen) == S_OK && !wcscmp(mcls, L"Audio"));
    CHECK(WaitForSingleObject(rcb.ev, 3000) == WAIT_OBJECT_0 && rcb.last_status == S_OK);
    CHECK(pRtwqUnregisterPlatformFromMMCSS() == S_OK);

    /* Re-entrant RtwqStartup() inside ShutdownComplete() on the same thread must not deadlock */
    CloseHandle(rev.ev_in_shutdown); CloseHandle(rev.ev_resume);
    rev.ev_in_shutdown = rev.ev_resume = NULL;
    rev.reenter_startup_on_done = TRUE;
    rev.reenter_hr = E_FAIL;
    CHECK(pRtwqShutdown() == S_OK);
    CHECK(rev.reenter_hr == S_OK);
    CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q) == S_OK && q);
    CHECK(pRtwqUnlockWorkQueue(q) == S_OK);
    CHECK(pRtwqUnregisterPlatformEvents(&rev.iface) == S_OK && rev.ref == 1);

    /* Concurrent startup/shutdown stress across two threads (while main holds 1 startup ref) */
    HANDLE s1 = CreateThread(NULL, 0, stress_cycle_thread, NULL, 0, NULL);
    HANDLE s2 = CreateThread(NULL, 0, stress_cycle_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(s1, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(s2, 5000) == WAIT_OBJECT_0);
    DWORD ec1 = 1, ec2 = 1;
    CHECK(GetExitCodeThread(s1, &ec1) && ec1 == 0);
    CHECK(GetExitCodeThread(s2, &ec2) && ec2 == 0);
    CloseHandle(s1); CloseHandle(s2);

    if (rcb.last_res) IRtwqAsyncResult_Release(rcb.last_res);
    IRtwqAsyncResult_Release(rar);
    CHECK(wait_eq(&rcb.ref, 1));
    CloseHandle(rcb.ev);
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
    int leaked = 0;
    for (int i = 0; i < NSERIAL; i++) leaked += !wait_eq(&ser_tokens[i].ref, 1);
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
    CHECK(wait_eq(&re_start.ref, 1) && wait_eq(&ser_re_tok.ref, 1));

    /* Concurrent UnlockWorkQueue returns S_OK immediately and drains already-queued items (Windows/Wine parity) */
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
    DWORD code = 1;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == S_OK);
    CloseHandle(th);
    CHECK(pRtwqUnlockWorkQueue(sq) == RTWQ_E_INVALID_WORKQUEUE);
    SetEvent(ser_gate);
    CHECK(wait_long(&ser_ran, 3) && ser_overlap == 0 && ser_bad_order == 0);
    CHECK(wait_eq(&ser_tokens[0].ref, 1) && wait_eq(&ser_tokens[1].ref, 1) && wait_eq(&ser_tokens[2].ref, 1));
    CloseHandle(ser_gate); CloseHandle(ser_entered);
    ser_gate = ser_entered = NULL;
    /* And once sq finishes draining, mq's last lock (held by sq) is released too! */
    Sleep(50);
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
    CHECK(wait_eq(&su_tok.ref, 1));   /* must wait before leaving stack frame */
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

    /* L2: shared queue class names >127 WCHARs must match identically without truncation mismatch */
    WCHAR long1[145], long2[145];
    for (int i = 0; i < 139; i++) { long1[i] = L'A'; long2[i] = L'A'; }
    long1[139] = L'1'; long1[140] = 0;
    long2[139] = L'2'; long2[140] = 0;
    DWORD lq1 = 0, lq2 = 0, lq3 = 0, ltid1 = 0, ltid2 = 0, ltid3 = 0;
    CHECK(pRtwqLockSharedWorkQueue(long1, 0, &ltid1, &lq1) == S_OK && lq1);
    CHECK(pRtwqLockSharedWorkQueue(long1, 0, &ltid2, &lq2) == S_OK && lq2 == lq1 && ltid2 == ltid1);
    CHECK(pRtwqLockSharedWorkQueue(long2, 0, &ltid3, &lq3) == S_OK && lq3 != lq1);
    CHECK(pRtwqUnlockWorkQueue(lq1) == S_OK && pRtwqUnlockWorkQueue(lq2) == S_OK && pRtwqUnlockWorkQueue(lq3) == S_OK);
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
    key = 0x5555;
    CHECK(pRtwqPutWaitingWorkItem(ev, 0, NULL, &key) == E_POINTER && key == 0x5555);   /* (Windows 26100, sweep157 regwait.MFPutWaitingWorkItem.*) */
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

    /* Waiting work item on a mutex (not recorded; SetThreadpoolWait raises for one, sweep145 waits.*): free, abandoned, owned
     * and cancelled: one callback, and the mutex is there for the next owner */
    for (int i = 0; i < 3; i++) {
        HANDLE m = CreateMutexW(NULL, i == 2, NULL);
        if (i == 1) { HANDLE t = CreateThread(NULL, 0, abandon, m, 0, NULL); WaitForSingleObject(t, INFINITE); CloseHandle(t); }
        ResetEvent(cb.ev);
        IRtwqAsyncResult_SetStatus(ar, S_OK);
        CHECK(pRtwqPutWaitingWorkItem(m, 0, ar, &key) == S_OK);
        if (i == 2) { CHECK(pRtwqCancelWorkItem(key) == S_OK); ReleaseMutex(m); }
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last_status == (i == 2 ? RTWQ_E_OPERATION_CANCELLED : S_OK));
        CHECK(WaitForSingleObject(m, 2000) == WAIT_OBJECT_0 && ReleaseMutex(m) && !ReleaseMutex(m));
        CloseHandle(m);
    }

    /* Waiting work item on a handle SetThreadpoolWait raises for (no SYNCHRONIZE, closed): succeeds, never signals, and the
     * call leaves no lock behind (it raised with the lock of all timed items held) */
    for (int i = 0; i < 2; i++) {
        HANDLE all = CreateEventW(NULL, TRUE, TRUE, NULL), bad = NULL, t;
        CHECK(DuplicateHandle(GetCurrentProcess(), all, GetCurrentProcess(), &bad, EVENT_MODIFY_STATE, FALSE, 0));
        if (i) CloseHandle(bad);
        ResetEvent(cb.ev);
        key = 0;
        bad_ar = ar; bad_handle = bad; bad_key = &key; bad_hr = 0xDEAD;
        t = CreateThread(NULL, 0, put_bad, NULL, 0, NULL);
        CHECK(WaitForSingleObject(t, INFINITE) == WAIT_OBJECT_0 && bad_exc == 0 && bad_hr == S_OK && key != 0);
        CloseHandle(t);
        t = CreateThread(NULL, 0, schedule_far, ar, 0, NULL);
        if (WaitForSingleObject(t, 10000) != WAIT_OBJECT_0) { printf("FAIL line %d: the lock of the timed items is held\n", __LINE__); fflush(stdout); TerminateProcess(GetCurrentProcess(), 1); }
        CloseHandle(t);
        CHECK(WaitForSingleObject(cb.ev, 60) == WAIT_TIMEOUT);
        CHECK(pRtwqCancelWorkItem(key) == S_OK);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last_status == RTWQ_E_OPERATION_CANCELLED);
        if (!i) CloseHandle(bad);
        CloseHandle(all);
    }

    /* A bad key pointer raises in the caller, waiting and scheduled: the process goes on, no lock and no reference stay behind
     * (written with the lock of the timed items held, it ended the process) */
    for (int i = 0; i < 3; i++) {
        HANDLE unset = CreateEventW(NULL, TRUE, FALSE, NULL), t;
        bad_ar = ar; bad_handle = i == 1 ? NULL : unset; bad_key = (RTWQWORKITEM_KEY *)0x10; bad_hr = 0xDEAD;
        t = CreateThread(NULL, 0, put_bad, (void *)(ULONG_PTR)(i == 2), 0, NULL);
        CHECK(WaitForSingleObject(t, INFINITE) == WAIT_OBJECT_0 && bad_exc == EXCEPTION_ACCESS_VIOLATION && bad_hr == (HRESULT)0xDEAD);
        CloseHandle(t);
        t = CreateThread(NULL, 0, schedule_far, ar, 0, NULL);
        if (WaitForSingleObject(t, 10000) != WAIT_OBJECT_0) { printf("FAIL line %d: the lock of the timed items is held\n", __LINE__); fflush(stdout); TerminateProcess(GetCurrentProcess(), 1); }
        CloseHandle(t);
        CloseHandle(unset);
    }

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

    /* Periodic callbacks: BOTH WINAPI (__stdcall) and __cdecl must work across multiple ticks (H1, M4) */
    Token ctx = { { &tok_vtbl }, 1, 77 };
    DWORD pk = 0;
    rtwq_periodic_calls = rtwq_periodic_ctx_seen = 0;
    CHECK(pRtwqAddPeriodicCallback(NULL, NULL, &pk) == E_POINTER);
    CHECK(pRtwqAddPeriodicCallback(rtwq_periodic_fn, &ctx.iface, &pk) == S_OK && pk != 0);
    CHECK(ctx.ref >= 2);
    CHECK(wait_long(&rtwq_periodic_calls, 5));
    CHECK(pRtwqRemovePeriodicCallback(pk) == S_OK);
    CHECK(rtwq_periodic_calls >= 5 && rtwq_periodic_ctx_seen >= 5);
    CHECK(wait_eq(&ctx.ref, 1));
    CHECK(pRtwqRemovePeriodicCallback(pk) == RTWQ_E_NOT_FOUND);

    rtwq_periodic_cdecl_calls = rtwq_periodic_cdecl_ctx_seen = 0;
    CHECK(pRtwqAddPeriodicCallback((RTWQPERIODICCALLBACK)(void *)rtwq_periodic_cdecl_fn, &ctx.iface, &pk) == S_OK && pk != 0);
    CHECK(wait_long(&rtwq_periodic_cdecl_calls, 5));
    CHECK(pRtwqRemovePeriodicCallback(pk) == S_OK);
    CHECK(rtwq_periodic_cdecl_calls >= 5 && rtwq_periodic_cdecl_ctx_seen >= 5);
    CHECK(wait_eq(&ctx.ref, 1));

    if (cb.last_res) IRtwqAsyncResult_Release(cb.last_res);
    IRtwqAsyncResult_Release(ar);
    CHECK(wait_eq(&cb.ref, 1));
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
    CHECK(pRtwqEndRegisterWorkQueueWithMMCSS(NULL, &tid) == E_POINTER);
    /* L2: unregister cannot accept a register result */
    CHECK(pRtwqEndUnregisterWorkQueueWithMMCSS(cb.last_res) == E_INVALIDARG);
    CHECK(pRtwqEndRegisterWorkQueueWithMMCSS(cb.last_res, &tid) == S_OK && tid != 0);

    /* Query class (probe, too small, exact), priority, task id */
    DWORD clen = 0;
    CHECK(pRtwqGetWorkQueueMMCSSClass(q, NULL, NULL) == E_POINTER);
    CHECK(pRtwqGetWorkQueueMMCSSClass(0x9999, NULL, &clen) == RTWQ_E_INVALID_WORKQUEUE);
    CHECK(pRtwqGetWorkQueueMMCSSClass(q, NULL, &clen) == S_OK && clen == 10);   /* wcslen("Pro Audio") + 1 */
    WCHAR small_buf[4] = { 0 };
    DWORD slen = 4;
    CHECK(pRtwqGetWorkQueueMMCSSClass(q, small_buf, &slen) == RTWQ_E_BUFFERTOOSMALL && slen == 10);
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
    CHECK(pRtwqEndUnregisterWorkQueueWithMMCSS(NULL) == E_POINTER);
    /* L2: register cannot accept an unregister result */
    CHECK(pRtwqEndRegisterWorkQueueWithMMCSS(cb.last_res, &tid) == E_INVALIDARG);
    CHECK(pRtwqEndUnregisterWorkQueueWithMMCSS(cb.last_res) == S_OK);
    flen = 16;
    CHECK(pRtwqGetWorkQueueMMCSSClass(q, full_buf, &flen) == S_OK && flen == 1 && full_buf[0] == 0);
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(q, &qtid) == E_FAIL);

    /* Win11 26100: empty MMCSS class fails with HRESULT_FROM_WIN32(ERROR_INVALID_TASK_NAME) */
    CHECK(pRtwqBeginRegisterWorkQueueWithMMCSS(q, L"", 77, 2, &cb.iface, NULL) == (HRESULT)0x8007060Eu);
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(q, &qtid) == E_FAIL);

    /* Platform MMCSS */
    DWORD ptid = 0;
    CHECK(pRtwqRegisterPlatformWithMMCSS(NULL, &ptid, 0) == E_INVALIDARG);
    CHECK(pRtwqRegisterPlatformWithMMCSS(L"Playback", NULL, 0) == E_INVALIDARG);
    CHECK(pRtwqRegisterPlatformWithMMCSS(L"Playback", &ptid, 1) == S_OK && ptid != 0);
    flen = 16;
    CHECK(pRtwqGetWorkQueueMMCSSClass(WQ_CB_STANDARD, full_buf, &flen) == S_OK && !wcscmp(full_buf, L"Playback"));
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(WQ_CB_STANDARD, &qtid) == S_OK && qtid == ptid);
    /* L2: empty platform MMCSS class clears task_id */
    ptid = 88;
    CHECK(pRtwqRegisterPlatformWithMMCSS(L"", &ptid, 2) == S_OK && ptid == 0);
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(WQ_CB_STANDARD, &qtid) == E_FAIL);
    CHECK(pRtwqUnregisterPlatformFromMMCSS() == S_OK);
    CHECK(pRtwqGetWorkQueueMMCSSTaskId(WQ_CB_STANDARD, &qtid) == E_FAIL);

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
    CHECK(pRtwqSetDeadline(0x99999, 100000, &dl1) == RTWQ_E_INVALID_WORKQUEUE);
    CHECK(pRtwqSetDeadline(0x9999, 100000, &dl1) == S_OK && dl1 != NULL);
    CHECK(pRtwqCancelDeadline(dl1) == S_OK);
    dl1 = NULL;
    CHECK(pRtwqSetDeadline(q, 100000, &dl1) == S_OK && dl1 != NULL);
    CHECK(pRtwqSetDeadline2(q, 200000, 50000, &dl2) == S_OK && dl2 != NULL && dl2 != dl1);
    CHECK(pRtwqCancelDeadline(NULL) == E_INVALIDARG);
    CHECK(pRtwqCancelDeadline(dl1) == S_OK);
    CHECK(pRtwqCancelDeadline(dl1) == E_INVALIDARG);
    CHECK(pRtwqCancelDeadline(dl2) == S_OK);

    CHECK(pRtwqUnlockWorkQueue(q) == S_OK);
    if (cb.last_res) IRtwqAsyncResult_Release(cb.last_res);
    CHECK(wait_eq(&cb.ref, 1));
    CloseHandle(cb.ev);
}

/* ---- Audit-A4b regression tests: High #15 (periodic sync + shutdown cleanup) & Arch #4 (priorities + MMCSS) ---- */

typedef struct {
    IUnknown iface;
    volatile LONG ref;
    HANDLE entered;
    volatile LONG inside;
    volatile LONG completed;
    volatile LONG freed;
} PeriodicSyncCtx;

static HRESULT WINAPI ps_qi(IUnknown *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = t; IUnknown_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ps_addref(IUnknown *t) { return InterlockedIncrement(&((PeriodicSyncCtx *)t)->ref); }
static ULONG WINAPI ps_release(IUnknown *t) { return InterlockedDecrement(&((PeriodicSyncCtx *)t)->ref); }
static IUnknownVtbl ps_vtbl = { ps_qi, ps_addref, ps_release };

static void WINAPI periodic_sync_cb(IUnknown *ctx)
{
    PeriodicSyncCtx *c = (PeriodicSyncCtx *)ctx;
    if (!c) return;
    if (InterlockedExchange(&c->inside, 1) == 0) {
        SetEvent(c->entered);
        Sleep(60);
        CHECK(InterlockedCompareExchange(&c->freed, 0, 0) == 0);
        InterlockedIncrement(&c->completed);
    }
}

static volatile DWORD self_rem_key;
static volatile LONG self_rem_calls;
static volatile HRESULT self_rem_hr = E_FAIL;
static HANDLE self_rem_done;

static void WINAPI periodic_self_remove_cb(IUnknown *ctx)
{
    (void)ctx;
    LONG n = InterlockedIncrement(&self_rem_calls);
    if (n == 1) {
        DWORD k;
        while ((k = (DWORD)InterlockedCompareExchange((volatile LONG *)&self_rem_key, 0, 0)) == 0) Sleep(1);
        self_rem_hr = pRtwqRemovePeriodicCallback(k);
        SetEvent(self_rem_done);
    }
}

/* H1: RtwqShutdown() called from inside periodic callback A while periodic callback B is running */
static HANDLE h1_b_entered, h1_a_done;
static volatile LONG h1_a_ran, h1_b_ran, h1_b_done;
static volatile HRESULT h1_shut_hr = E_FAIL;
static volatile DWORD h1_b_key;

static void WINAPI h1_cb_b(IUnknown *ctx)
{
    (void)ctx;
    if (InterlockedExchange(&h1_b_ran, 1) == 0) {
        SetEvent(h1_b_entered);
        Sleep(80);
        InterlockedExchange(&h1_b_done, 1);
    }
}
static void WINAPI h1_cb_a(IUnknown *ctx)
{
    (void)ctx;
    if (InterlockedExchange(&h1_a_ran, 1) == 0) {
        WaitForSingleObject(h1_b_entered, 3000);
        DWORD kb = (DWORD)InterlockedCompareExchange((volatile LONG *)&h1_b_key, 0, 0);
        if (kb) pRtwqRemovePeriodicCallback(kb);   /* B is still in flight; active_periodic == 2, mine == 1 */
        h1_shut_hr = pRtwqShutdown();              /* must wake when B finishes (2 -> 1 == mine), not deadlock! */
        SetEvent(h1_a_done);
    }
}

typedef struct {
    IRtwqAsyncCallback iface;
    volatile LONG ref;
    HANDLE gate;
    HANDLE blocked_ev;
    HANDLE done_ev;
    int expected;
    volatile LONG count;
    int order[16];
} PrioCb;

static HRESULT WINAPI pcb_qi(IRtwqAsyncCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqAsyncCallback)) {
        *out = t; IRtwqAsyncCallback_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pcb_addref(IRtwqAsyncCallback *t) { return InterlockedIncrement(&((PrioCb *)t)->ref); }
static ULONG WINAPI pcb_release(IRtwqAsyncCallback *t) { return InterlockedDecrement(&((PrioCb *)t)->ref); }
static HRESULT WINAPI pcb_params(IRtwqAsyncCallback *t, DWORD *f, DWORD *q) { (void)t; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI pcb_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *r)
{
    PrioCb *c = (PrioCb *)t;
    Token *tok = (Token *)IRtwqAsyncResult_GetStateNoAddRef(r);
    int v = tok ? tok->value : -999;
    if (v == -100) {
        SetEvent(c->blocked_ev);
        WaitForSingleObject(c->gate, 5000);
        return S_OK;
    }
    LONG idx = InterlockedIncrement(&c->count) - 1;
    if (idx >= 0 && idx < 16) c->order[idx] = v;
    if (idx + 1 >= c->expected) SetEvent(c->done_ev);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl pcb_vtbl = { pcb_qi, pcb_addref, pcb_release, pcb_params, pcb_invoke };

static void check_queue_priority_order(DWORD q)
{
    PrioCb cb = { { &pcb_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL),
                  CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL),
                  7, 0, { 0 } };
    Token blocker = { { &tok_vtbl }, 1, -100 };
    static const LONG prios[7] = { -1, 0, 1, 0, 2, 1, -2 };
    static const int ids[7]    = { 10, 20, 30, 21, 40, 31, 50 };
    static const int expect[7] = { 40, 30, 31, 20, 21, 10, 50 };
    Token toks[7];
    IRtwqAsyncResult *res = NULL;

    CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, &blocker.iface, &res) == S_OK);
    CHECK(pRtwqPutWorkItem(q, 0, res) == S_OK);
    IRtwqAsyncResult_Release(res);
    CHECK(WaitForSingleObject(cb.blocked_ev, 3000) == WAIT_OBJECT_0);

    for (int i = 0; i < 7; i++) {
        toks[i].iface.lpVtbl = &tok_vtbl;
        toks[i].ref = 1;
        toks[i].value = ids[i];
        CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, &toks[i].iface, &res) == S_OK);
        CHECK(pRtwqPutWorkItem(q, prios[i], res) == S_OK);
        IRtwqAsyncResult_Release(res);
    }
    SetEvent(cb.gate);
    CHECK(WaitForSingleObject(cb.done_ev, 5000) == WAIT_OBJECT_0);
    for (int i = 0; i < 7; i++) CHECK(cb.order[i] == expect[i]);
    CHECK(wait_eq(&cb.ref, 1));
    CloseHandle(cb.gate);
    CloseHandle(cb.blocked_ev);
    CloseHandle(cb.done_ev);
}

static void test_audit_regressions(void)
{
    /* High #15a: RemovePeriodicCallback keeps IUnknown ctx alive across in-flight callback (no UAF),
     * RtwqShutdown waits for even a previously-removed in-flight callback, and self-removal works */
    {
        PeriodicSyncCtx *ctx = (PeriodicSyncCtx *)calloc(1, sizeof *ctx);
        ctx->iface.lpVtbl = &ps_vtbl;
        ctx->ref = 1;
        ctx->entered = CreateEventW(NULL, FALSE, FALSE, NULL);
        DWORD key = 0;
        CHECK(pRtwqAddPeriodicCallback(periodic_sync_cb, &ctx->iface, &key) == S_OK && key != 0);
        CHECK(WaitForSingleObject(ctx->entered, 3000) == WAIT_OBJECT_0);
        /* Per Windows MSDN, RemovePeriodicCallback does not deadlock against a lock held by caller,
         * and holds a COM ref on ctx until the in-flight callback finishes; RtwqShutdown waits for it. */
        CHECK(pRtwqRemovePeriodicCallback(key) == S_OK);
        CHECK(pRtwqShutdown() == S_OK);
        CHECK(InterlockedCompareExchange(&ctx->completed, 0, 0) == 1);
        InterlockedExchange(&ctx->freed, 1);
        CHECK(ctx->ref == 1);
        CHECK(pRtwqStartup() == S_OK);
        Sleep(25);   /* verify callback never runs again after remove + restart */
        CHECK(InterlockedCompareExchange(&ctx->completed, 0, 0) == 1);
        CloseHandle(ctx->entered);
        free(ctx);
    }
    {
        self_rem_key = 0;
        self_rem_calls = 0;
        self_rem_hr = E_FAIL;
        self_rem_done = CreateEventW(NULL, FALSE, FALSE, NULL);
        DWORD key = 0;
        CHECK(pRtwqAddPeriodicCallback(periodic_self_remove_cb, NULL, &key) == S_OK && key != 0);
        InterlockedExchange((volatile LONG *)&self_rem_key, (LONG)key);
        CHECK(WaitForSingleObject(self_rem_done, 3000) == WAIT_OBJECT_0);
        CHECK(self_rem_hr == S_OK);
        Sleep(30);
        CHECK(InterlockedCompareExchange(&self_rem_calls, 0, 0) == 1);
        CloseHandle(self_rem_done);
    }
    /* H1: RtwqShutdown() from periodic callback A while periodic callback B is running */
    {
        h1_b_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        h1_a_done = CreateEventW(NULL, FALSE, FALSE, NULL);
        h1_a_ran = h1_b_ran = h1_b_done = 0;
        h1_shut_hr = E_FAIL;
        h1_b_key = 0;
        DWORD ka = 0, kb = 0;
        CHECK(pRtwqAddPeriodicCallback(h1_cb_b, NULL, &kb) == S_OK && kb != 0);
        InterlockedExchange((volatile LONG *)&h1_b_key, (LONG)kb);
        CHECK(WaitForSingleObject(h1_b_entered, 3000) == WAIT_OBJECT_0);
        CHECK(pRtwqAddPeriodicCallback(h1_cb_a, NULL, &ka) == S_OK && ka != 0);
        CHECK(WaitForSingleObject(h1_a_done, 5000) == WAIT_OBJECT_0);
        CHECK(h1_shut_hr == S_OK);
        CHECK(InterlockedCompareExchange(&h1_b_done, 0, 0) == 1);
        CHECK(pRtwqStartup() == S_OK);
        CloseHandle(h1_b_entered);
        CloseHandle(h1_a_done);
    }

    /* Arch #4: Priority-ordered dispatch on standard, window, and serial queues */
    {
        DWORD qstd = 0, qwin = 0, qser = 0;
        CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &qstd) == S_OK);
        check_queue_priority_order(qstd);
        CHECK(pRtwqUnlockWorkQueue(qstd) == S_OK);

        CHECK(pRtwqAllocateWorkQueue(RTWQ_WINDOW_WORKQUEUE, &qwin) == S_OK);
        check_queue_priority_order(qwin);
        CHECK(pRtwqUnlockWorkQueue(qwin) == S_OK);

        CHECK(pRtwqAllocateWorkQueue(RTWQ_MULTITHREADED_WORKQUEUE, &qstd) == S_OK);
        CHECK(pRtwqAllocateSerialWorkQueue(qstd, &qser) == S_OK);
        check_queue_priority_order(qser);
        CHECK(pRtwqUnlockWorkQueue(qser) == S_OK);
        CHECK(pRtwqUnlockWorkQueue(qstd) == S_OK);
    }

    /* Arch #4: MMCSS-registered private, shared, and platform queues execute items cleanly */
    {
        DWORD q = 0, tid = 0, sq = 0, stid = 0;
        SimpleCb cb = { { &scb_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL, E_FAIL, 0 };
        CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q) == S_OK);
        CHECK(pRtwqBeginRegisterWorkQueueWithMMCSS(q, L"Pro Audio", 0, 2, &cb.iface, NULL) == S_OK);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
        CHECK(pRtwqEndRegisterWorkQueueWithMMCSS(cb.last_res, &tid) == S_OK && tid != 0);

        ResetEvent(cb.ev);
        IRtwqAsyncResult *res = NULL;
        CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &res) == S_OK);
        CHECK(pRtwqPutWorkItem(q, 1, res) == S_OK);
        IRtwqAsyncResult_Release(res);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
        CHECK(pRtwqUnlockWorkQueue(q) == S_OK);

        CHECK(pRtwqLockSharedWorkQueue(L"Playback", 1, &stid, &sq) == S_OK && stid != 0);
        ResetEvent(cb.ev);
        CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &res) == S_OK);
        CHECK(pRtwqPutWorkItem(sq, 0, res) == S_OK);
        IRtwqAsyncResult_Release(res);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
        CHECK(pRtwqUnlockWorkQueue(sq) == S_OK);

        DWORD ptid = 0;
        CHECK(pRtwqRegisterPlatformWithMMCSS(L"Audio", &ptid, 1) == S_OK && ptid != 0);
        ResetEvent(cb.ev);
        CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &res) == S_OK);
        CHECK(pRtwqPutWorkItem(WQ_CB_STANDARD, 0, res) == S_OK);
        IRtwqAsyncResult_Release(res);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
        CHECK(pRtwqUnregisterPlatformFromMMCSS() == S_OK);

        if (cb.last_res) IRtwqAsyncResult_Release(cb.last_res);
        CHECK(wait_eq(&cb.ref, 1));
        CloseHandle(cb.ev);
    }

    /* High #15b: RtwqShutdown drains leaked open queues (including window thread), joins & deadlines */
    {
        DWORD qstd = 0, qwin = 0, qser = 0;
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE cookie = NULL, dl = NULL;
        CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &qstd) == S_OK);
        CHECK(pRtwqAllocateWorkQueue(RTWQ_WINDOW_WORKQUEUE, &qwin) == S_OK);
        CHECK(pRtwqAllocateSerialWorkQueue(qstd, &qser) == S_OK);
        CHECK(pRtwqJoinWorkQueue(qstd, ev, &cookie) == S_OK && cookie != NULL);
        CHECK(pRtwqSetDeadline(qstd, 100000, &dl) == S_OK && dl != NULL);

        /* Shutdown without unlocking/unjoining/cancelling */
        CHECK(pRtwqShutdown() == S_OK);
        CHECK(pRtwqStartup() == S_OK);

        /* Old queue IDs, join cookies, and deadline handles must all be gone */
        CHECK(pRtwqUnlockWorkQueue(qstd) == RTWQ_E_INVALID_WORKQUEUE);
        CHECK(pRtwqUnlockWorkQueue(qwin) == RTWQ_E_INVALID_WORKQUEUE);
        CHECK(pRtwqUnlockWorkQueue(qser) == RTWQ_E_INVALID_WORKQUEUE);
        CHECK(pRtwqCancelDeadline(dl) == E_INVALIDARG);
        CloseHandle(ev);

        /* New queues work cleanly after shutdown/startup cycle */
        DWORD qnew = 0;
        SimpleCb cb = { { &scb_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL, E_FAIL, 0 };
        IRtwqAsyncResult *res = NULL;
        CHECK(pRtwqAllocateWorkQueue(RTWQ_WINDOW_WORKQUEUE, &qnew) == S_OK);
        CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &res) == S_OK);
        CHECK(pRtwqPutWorkItem(qnew, 0, res) == S_OK);
        IRtwqAsyncResult_Release(res);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
        CHECK(pRtwqUnlockWorkQueue(qnew) == S_OK);
        if (cb.last_res) IRtwqAsyncResult_Release(cb.last_res);
        CHECK(wait_eq(&cb.ref, 1));
        CloseHandle(cb.ev);
    }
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
        test_audit_regressions();
        CHECK(pRtwqShutdown() == S_OK);
    }
    if (!fails) printf("RTWORKQ OK\n");
    return fails;
}
