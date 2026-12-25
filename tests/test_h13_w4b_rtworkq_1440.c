/*
 * Hunt-13 Wave 4B — RTWorkQ regression test (H13M-3, H13M-13, H13M-14, H13M-19):
 *   - H13M-19: tt_probe_com_slots + AppCall on IRtwqPlatformEvents, AsyncResult::GetState/GetObject,
 *              RtwqScheduleWorkItem, RtwqPutWaitingWorkItem, RtwqAddPeriodicCallback; work_thunk free-before-call
 *   - H13M-14: lock-free keyed AsyncResult identification rejecting spoofed vtables (both guard-page
 *              truncated and full byte-for-byte stack clones), foreign RTWQASYNCRESULT_, and hot-path stress
 *   - H13M-3:  active_queues/periodic_frames/mmcss/platform-transition unwind & thread-exit recovery
 *   - H13M-13: nothrow paths across work queues, timers, waits, periodic callbacks, and MMCSS
 */
#define COBJMACROS
#define INITGUID
#define __WINESRC__
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>
#include <windows.h>
#include <rtworkq.h>

static int g_pass, g_fail;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, msg, (unsigned long)GetLastError()); fflush(stdout); g_fail++; } \
} while (0)

#ifndef RTWQ_E_SHUTDOWN
#define RTWQ_E_SHUTDOWN ((HRESULT)0xC00D3E85u)
#endif
#ifndef RTWQ_E_OPERATION_CANCELLED
#define RTWQ_E_OPERATION_CANCELLED ((HRESULT)0xC00D36EDu)
#endif

static HRESULT (WINAPI *pRtwqStartup)(void);
static HRESULT (WINAPI *pRtwqShutdown)(void);
static HRESULT (WINAPI *pRtwqCreateAsyncResult)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **);
static HRESULT (WINAPI *pRtwqInvokeCallback)(IRtwqAsyncResult *);
static HRESULT (WINAPI *pRtwqPutWorkItem)(DWORD, LONG, IRtwqAsyncResult *);
static HRESULT (WINAPI *pRtwqAllocateWorkQueue)(RTWQ_WORKQUEUE_TYPE, DWORD *);
static HRESULT (WINAPI *pRtwqAllocateSerialWorkQueue)(DWORD, DWORD *);
static HRESULT (WINAPI *pRtwqLockWorkQueue)(DWORD);
static HRESULT (WINAPI *pRtwqUnlockWorkQueue)(DWORD);
static HRESULT (WINAPI *pRtwqLockSharedWorkQueue)(PCWSTR, LONG, DWORD *, DWORD *);
static HRESULT (WINAPI *pRtwqScheduleWorkItem)(IRtwqAsyncResult *, INT64, RTWQWORKITEM_KEY *);
static HRESULT (WINAPI *pRtwqPutWaitingWorkItem)(HANDLE, LONG, IRtwqAsyncResult *, RTWQWORKITEM_KEY *);
static HRESULT (WINAPI *pRtwqCancelWorkItem)(RTWQWORKITEM_KEY);
static HRESULT (WINAPI *pRtwqAddPeriodicCallback)(RTWQPERIODICCALLBACK, IUnknown *, DWORD *);
static HRESULT (WINAPI *pRtwqRemovePeriodicCallback)(DWORD);
static HRESULT (WINAPI *pRtwqRegisterPlatformEvents)(IRtwqPlatformEvents *);
static HRESULT (WINAPI *pRtwqUnregisterPlatformEvents)(IRtwqPlatformEvents *);
static HRESULT (WINAPI *pRtwqBeginRegisterWorkQueueWithMMCSS)(DWORD, PCWSTR, DWORD, LONG, IRtwqAsyncCallback *, IUnknown *);
static HRESULT (WINAPI *pRtwqEndRegisterWorkQueueWithMMCSS)(IRtwqAsyncResult *, DWORD *);
static HRESULT (WINAPI *pRtwqBeginUnregisterWorkQueueWithMMCSS)(DWORD, IRtwqAsyncCallback *, IUnknown *);
static HRESULT (WINAPI *pRtwqEndUnregisterWorkQueueWithMMCSS)(IRtwqAsyncResult *);

/* ---- VEH + __builtin_setjmp guard (thread-filtered) ---- */
static void *g_jb[5];
static volatile DWORD g_veh_tid;
static volatile DWORD g_veh_exc;
static LONG CALLBACK guard_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_veh_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_exc = ep->ExceptionRecord->ExceptionCode;
    __builtin_longjmp(g_jb, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}

#define GUARD_CALL(hr_out, exc_out, expr) do { \
    g_veh_exc = 0; \
    g_veh_tid = GetCurrentThreadId(); \
    void *_vh = AddVectoredExceptionHandler(1, guard_veh); \
    HRESULT _hr = (HRESULT)0xDEADBEEFu; \
    if (!__builtin_setjmp(g_jb)) _hr = (expr); \
    RemoveVectoredExceptionHandler(_vh); \
    g_veh_tid = 0; \
    (hr_out) = _hr; \
    (exc_out) = g_veh_exc; \
} while (0)

/* ---- basic IUnknown token ---- */
typedef struct { IUnknown iface; volatile LONG ref; int tag; } MockUnk;
static HRESULT WINAPI mu_qi(IUnknown *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = t; IUnknown_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mu_addref(IUnknown *t) { return (ULONG)InterlockedIncrement(&((MockUnk *)t)->ref); }
static ULONG WINAPI mu_release(IUnknown *t) { return (ULONG)InterlockedDecrement(&((MockUnk *)t)->ref); }
static IUnknownVtbl g_mu_vtbl = { mu_qi, mu_addref, mu_release };

/* ---- basic IRtwqAsyncCallback ---- */
typedef struct {
    IRtwqAsyncCallback iface;
    volatile LONG ref;
    volatile LONG invoked;
    HANDLE ev;
    IRtwqAsyncResult *last;
} MockCb;
static HRESULT WINAPI mc_qi(IRtwqAsyncCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqAsyncCallback)) {
        *out = t; IRtwqAsyncCallback_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mc_addref(IRtwqAsyncCallback *t) { return (ULONG)InterlockedIncrement(&((MockCb *)t)->ref); }
static ULONG WINAPI mc_release(IRtwqAsyncCallback *t) { return (ULONG)InterlockedDecrement(&((MockCb *)t)->ref); }
static HRESULT WINAPI mc_params(IRtwqAsyncCallback *t, DWORD *f, DWORD *q)
{
    (void)t; if (f) *f = 0; if (q) *q = 1; return S_OK;
}
static HRESULT WINAPI mc_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *r)
{
    MockCb *c = (MockCb *)t;
    if (c->last) IRtwqAsyncResult_Release(c->last);
    c->last = r;
    if (r) IRtwqAsyncResult_AddRef(r);
    InterlockedIncrement(&c->invoked);
    if (c->ev) SetEvent(c->ev);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl g_mc_vtbl = { mc_qi, mc_addref, mc_release, mc_params, mc_invoke };

/* ---- 1. H13M-19: COM slot probes & AppCall ---- */
typedef struct { IRtwqPlatformEvents iface; volatile LONG ref, init_n, sstart_n, sdone_n; } BadEv;
static HRESULT WINAPI bev_qi(IRtwqPlatformEvents *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqPlatformEvents)) {
        *out = t; IRtwqPlatformEvents_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bev_addref(IRtwqPlatformEvents *t) { return (ULONG)InterlockedIncrement(&((BadEv *)t)->ref); }
static ULONG WINAPI bev_release(IRtwqPlatformEvents *t) { return (ULONG)InterlockedDecrement(&((BadEv *)t)->ref); }
static HRESULT WINAPI bev_init(IRtwqPlatformEvents *t) { InterlockedIncrement(&((BadEv *)t)->init_n); return S_OK; }
static HRESULT WINAPI bev_sstart(IRtwqPlatformEvents *t) { InterlockedIncrement(&((BadEv *)t)->sstart_n); return S_OK; }
static HRESULT WINAPI bev_sdone(IRtwqPlatformEvents *t) { InterlockedIncrement(&((BadEv *)t)->sdone_n); return S_OK; }

static void test_h13m19_com_probes(void)
{
    HRESULT hr;
    DWORD exc;

    /* 1A. Bad IRtwqPlatformEvents pointers (platform is stopped here) */
    struct { void *vtbl; } raw_null_vtbl = { NULL };
    struct { void *vtbl; } raw_unmapped_vtbl = { (void *)(uintptr_t)0xdead0000u };
    GUARD_CALL(hr, exc, pRtwqRegisterPlatformEvents((IRtwqPlatformEvents *)&raw_null_vtbl));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: RegisterPlatformEvents NULL vtbl -> E_INVALIDARG");
    GUARD_CALL(hr, exc, pRtwqRegisterPlatformEvents((IRtwqPlatformEvents *)&raw_unmapped_vtbl));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: RegisterPlatformEvents unmapped vtbl -> E_INVALIDARG");

    IRtwqPlatformEventsVtbl partial_vtbl = { bev_qi, NULL, bev_release, bev_init, bev_sstart, bev_sdone };
    BadEv partial_ev = { { &partial_vtbl }, 1, 0, 0, 0 };
    GUARD_CALL(hr, exc, pRtwqRegisterPlatformEvents(&partial_ev.iface));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: RegisterPlatformEvents NULL AddRef -> E_INVALIDARG");

    partial_vtbl.AddRef = bev_addref;
    partial_vtbl.InitializationComplete = NULL;
    GUARD_CALL(hr, exc, pRtwqRegisterPlatformEvents(&partial_ev.iface));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: RegisterPlatformEvents NULL InitComplete -> E_INVALIDARG");

    partial_vtbl.InitializationComplete = bev_init;
    partial_vtbl.ShutdownStart = (HRESULT (WINAPI *)(IRtwqPlatformEvents *))(uintptr_t)0xdead0000u;
    GUARD_CALL(hr, exc, pRtwqRegisterPlatformEvents(&partial_ev.iface));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: RegisterPlatformEvents unmapped ShutdownStart -> E_INVALIDARG");

    /* Register valid listener, then null out its notification slots before Startup/Shutdown */
    IRtwqPlatformEventsVtbl mut_vtbl = { bev_qi, bev_addref, bev_release, bev_init, bev_sstart, bev_sdone };
    BadEv mut_ev = { { &mut_vtbl }, 1, 0, 0, 0 };
    CHECK(pRtwqRegisterPlatformEvents(&mut_ev.iface) == S_OK, "H13M-19: RegisterPlatformEvents valid");
    mut_vtbl.InitializationComplete = NULL;
    mut_vtbl.ShutdownStart = NULL;
    mut_vtbl.ShutdownComplete = NULL;
    GUARD_CALL(hr, exc, pRtwqStartup());
    CHECK(exc == 0 && hr == S_OK, "H13M-19: Startup with mutated NULL InitComplete does not fault");

    /* 1B. Bad IMFAsyncResult passed to ScheduleWorkItem & PutWaitingWorkItem */
    RTWQWORKITEM_KEY k = 0;
    GUARD_CALL(hr, exc, pRtwqScheduleWorkItem((IRtwqAsyncResult *)&raw_null_vtbl, -100, &k));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: ScheduleWorkItem NULL vtbl -> E_INVALIDARG");
    GUARD_CALL(hr, exc, pRtwqScheduleWorkItem((IRtwqAsyncResult *)&raw_unmapped_vtbl, -100, &k));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: ScheduleWorkItem unmapped vtbl -> E_INVALIDARG");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    GUARD_CALL(hr, exc, pRtwqPutWaitingWorkItem(ev, 0, (IRtwqAsyncResult *)&raw_null_vtbl, &k));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: PutWaitingWorkItem NULL vtbl -> E_INVALIDARG");
    GUARD_CALL(hr, exc, pRtwqPutWaitingWorkItem(ev, 0, (IRtwqAsyncResult *)&raw_unmapped_vtbl, &k));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: PutWaitingWorkItem unmapped vtbl -> E_INVALIDARG");
    CloseHandle(ev);

    /* Bad ctx passed to AddPeriodicCallback */
    DWORD pk = 0;
    GUARD_CALL(hr, exc, pRtwqAddPeriodicCallback((RTWQPERIODICCALLBACK)(void *)bev_init, (IUnknown *)&raw_null_vtbl, &pk));
    CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-19: AddPeriodicCallback NULL ctx vtbl -> E_INVALIDARG");

    /* 1C. AsyncResult::GetState & GetObject when guest corrupts state/object vtable */
    MockUnk st = { { &g_mu_vtbl }, 1, 11 };
    MockUnk ob = { { &g_mu_vtbl }, 1, 22 };
    IRtwqAsyncResult *ar = NULL;
    CHECK(pRtwqCreateAsyncResult(&ob.iface, NULL, &st.iface, &ar) == S_OK && ar != NULL, "H13M-19: CreateAsyncResult");
    if (ar) {
        st.iface.lpVtbl = NULL;
        ob.iface.lpVtbl = (IUnknownVtbl *)(uintptr_t)0xdead0000u;
        IUnknown *out_s = (IUnknown *)(uintptr_t)0x1234, *out_o = (IUnknown *)(uintptr_t)0x1234;
        GUARD_CALL(hr, exc, IRtwqAsyncResult_GetState(ar, &out_s));
        CHECK(exc == 0 && hr == E_INVALIDARG && out_s == NULL, "H13M-19: GetState NULL vtbl -> E_INVALIDARG");
        GUARD_CALL(hr, exc, IRtwqAsyncResult_GetObject(ar, &out_o));
        CHECK(exc == 0 && hr == E_INVALIDARG && out_o == NULL, "H13M-19: GetObject unmapped vtbl -> E_INVALIDARG");
        st.iface.lpVtbl = &g_mu_vtbl;
        ob.iface.lpVtbl = &g_mu_vtbl;
        CHECK(IRtwqAsyncResult_GetState(ar, &out_s) == S_OK && out_s == &st.iface, "H13M-19: GetState restored ok");
        if (out_s) IUnknown_Release(out_s);
        CHECK(IRtwqAsyncResult_GetObject(ar, &out_o) == S_OK && out_o == &ob.iface, "H13M-19: GetObject restored ok");
        if (out_o) IUnknown_Release(out_o);
        IRtwqAsyncResult_Release(ar);
    }
    CHECK(st.ref == 1 && ob.ref == 1, "H13M-19: state/object refcounts balanced");

    /* 1D. R1-3: Sparse IRtwqAsyncCallback mock (QueryInterface == NULL, GetParameters == NULL) */
    IRtwqAsyncCallbackVtbl sparse_vtbl = { NULL, mc_addref, mc_release, NULL, mc_invoke };
    MockCb sparse_cb = { { &sparse_vtbl }, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    IRtwqAsyncResult *sparse_ar = NULL;
    CHECK(pRtwqCreateAsyncResult(NULL, &sparse_cb.iface, NULL, &sparse_ar) == S_OK && sparse_ar != NULL, "H13M-19(R1-3): CreateAsyncResult sparse cb");
    if (sparse_ar) {
        CHECK(pRtwqPutWorkItem(1, 0, sparse_ar) == S_OK, "H13M-19(R1-3): PutWorkItem accepts sparse cb (QI=NULL, GetParameters=NULL)");
        CHECK(WaitForSingleObject(sparse_cb.ev, 3000) == WAIT_OBJECT_0 && sparse_cb.invoked == 1, "H13M-19(R1-3): PutWorkItem invoked sparse cb");
        ResetEvent(sparse_cb.ev);
        GUARD_CALL(hr, exc, pRtwqInvokeCallback(sparse_ar));
        CHECK(exc == 0 && hr == S_OK, "H13M-19(R1-3): InvokeCallback accepts sparse cb (falls back to queue 1 on NULL GetParameters)");
        CHECK(WaitForSingleObject(sparse_cb.ev, 3000) == WAIT_OBJECT_0 && sparse_cb.invoked == 2, "H13M-19(R1-3): InvokeCallback invoked sparse cb");
        if (sparse_cb.last) { IRtwqAsyncResult_Release(sparse_cb.last); sparse_cb.last = NULL; }
        IRtwqAsyncResult_Release(sparse_ar);
    }
    for (int i = 0; i < 200 && sparse_cb.ref != 1; i++) Sleep(2);
    CHECK(sparse_cb.ref == 1, "H13M-19(R1-3): sparse cb refcount balanced");
    CloseHandle(sparse_cb.ev);

    GUARD_CALL(hr, exc, pRtwqShutdown());
    CHECK(exc == 0 && hr == S_OK, "H13M-19: Shutdown with mutated NULL ShutdownStart/Complete does not fault");
    CHECK(pRtwqUnregisterPlatformEvents(&mut_ev.iface) == S_OK && mut_ev.ref == 1, "H13M-19: UnregisterPlatformEvents balanced");
}

/* ---- 2. H13M-14: Spoofed AsyncResult vtable rejection + foreign RTWQASYNCRESULT + hot-path stress ---- */
typedef struct {
    IRtwqAsyncResult iface;
    OVERLAPPED ov;
    IRtwqAsyncCallback *pCallback;
    HRESULT hrStatusResult;
    DWORD dwBytesTransferred;
    HANDLE hEvent;
    volatile LONG ref;
} ForeignAr;
static HRESULT WINAPI far_qi(IRtwqAsyncResult *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqAsyncResult)) {
        *out = t; IRtwqAsyncResult_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI far_addref(IRtwqAsyncResult *t) { return (ULONG)InterlockedIncrement(&((ForeignAr *)t)->ref); }
static ULONG WINAPI far_release(IRtwqAsyncResult *t) { return (ULONG)InterlockedDecrement(&((ForeignAr *)t)->ref); }
static HRESULT WINAPI far_getstate(IRtwqAsyncResult *t, IUnknown **s) { (void)t; if (s) *s = NULL; return E_POINTER; }
static HRESULT WINAPI far_getstatus(IRtwqAsyncResult *t) { return ((ForeignAr *)t)->hrStatusResult; }
static HRESULT WINAPI far_setstatus(IRtwqAsyncResult *t, HRESULT hr) { ((ForeignAr *)t)->hrStatusResult = hr; return S_OK; }
static HRESULT WINAPI far_getobj(IRtwqAsyncResult *t, IUnknown **o) { (void)t; if (o) *o = NULL; return E_POINTER; }
static IUnknown *WINAPI far_getstate_no(IRtwqAsyncResult *t) { (void)t; return NULL; }
static IRtwqAsyncResultVtbl g_far_vtbl = {
    far_qi, far_addref, far_release, far_getstate, far_getstatus, far_setstatus, far_getobj, far_getstate_no
};

static HRESULT WINAPI stress_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *r)
{
    (void)r;
    InterlockedIncrement(&((MockCb *)t)->invoked);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl g_stress_vtbl = { mc_qi, mc_addref, mc_release, mc_params, stress_invoke };

#define H14_THREADS 4
#define H14_ITERS 300
static MockCb g_stress_cb = { { &g_stress_vtbl }, 1, 0, NULL, NULL };
static volatile LONG g_stress_submitted;
static DWORD WINAPI h14_worker(void *arg)
{
    DWORD q = (DWORD)(uintptr_t)arg;
    for (int i = 0; i < H14_ITERS; i++) {
        CHECK(pRtwqLockWorkQueue(1) == S_OK && pRtwqUnlockWorkQueue(1) == S_OK, "H13M-14: Lock/Unlock system queue");
        IRtwqAsyncResult *r = NULL;
        if (pRtwqCreateAsyncResult(NULL, &g_stress_cb.iface, NULL, &r) == S_OK && r) {
            HRESULT hr = (i & 1) ? pRtwqPutWorkItem(q, 0, r) : pRtwqInvokeCallback(r);
            if (hr == S_OK) InterlockedIncrement(&g_stress_submitted);
            IRtwqAsyncResult_Release(r);
        }
    }
    return 0;
}

/* 2E. R1-1: Concurrent Release() vs InvokeCallback/PutWorkItem race stress (sharded rwlock UAF fence) */
#define H14_RACE_ITERS 400
static IRtwqAsyncResult *volatile g_race_slot;
static volatile LONG g_race_done;
static volatile LONG g_race_accepted;
static DWORD WINAPI h14_race_caller(void *arg)
{
    int use_put = (int)(uintptr_t)arg;
    while (!InterlockedCompareExchange(&g_race_done, 0, 0)) {
        IRtwqAsyncResult *r = (IRtwqAsyncResult *)InterlockedCompareExchangePointer((PVOID volatile *)&g_race_slot, NULL, NULL);
        if (!r) continue;
        HRESULT hr = use_put ? pRtwqPutWorkItem(5, 0, r) : pRtwqInvokeCallback(r);
        if (hr == S_OK) InterlockedIncrement(&g_race_accepted);
    }
    return 0;
}

static void test_h13m14_spoofed_ar_and_hotpath(void)
{
    CHECK(pRtwqStartup() == S_OK, "H13M-14: RtwqStartup");

    MockCb cb = { { &g_mc_vtbl }, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    IRtwqAsyncResult *real_ar = NULL;
    CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &real_ar) == S_OK && real_ar != NULL, "H13M-14: CreateAsyncResult");

    /* 2A. Spoofed vtable placed at end of page right before PAGE_NOACCESS guard page */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD ps = si.dwPageSize;
    BYTE *region = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(region != NULL, "H13M-14: VirtualAlloc 2 pages");
    if (region && real_ar) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(region + ps, ps, PAGE_NOACCESS, &oldp), "H13M-14: PAGE_NOACCESS guard page");
        typedef struct {
            void *vtbl;
            OVERLAPPED ov;
            IRtwqAsyncCallback *pCallback;
            HRESULT hrStatusResult;
            DWORD dwBytesTransferred;
            HANDLE hEvent;
        } RawAr;
        RawAr *fake = (RawAr *)(region + ps - sizeof(RawAr));
        memset(fake, 0, sizeof(*fake));
        fake->vtbl = *(void **)real_ar;
        fake->pCallback = &cb.iface;
        HRESULT hr;
        DWORD exc;
        GUARD_CALL(hr, exc, pRtwqInvokeCallback((IRtwqAsyncResult *)fake));
        CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-14: InvokeCallback rejects guard-page spoofed vtable");
        GUARD_CALL(hr, exc, pRtwqPutWorkItem(1, 0, (IRtwqAsyncResult *)fake));
        CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-14: PutWorkItem rejects guard-page spoofed vtable");
        CHECK(cb.invoked == 0, "H13M-14: spoofed vtable never invoked callback");

        /* 2B. Full byte-for-byte stack clone of real_ar (including any tag bytes!) */
        unsigned char clone[sizeof(RawAr) + 96];
        memcpy(clone, real_ar, sizeof(clone));
        GUARD_CALL(hr, exc, pRtwqInvokeCallback((IRtwqAsyncResult *)clone));
        CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-14: InvokeCallback rejects full byte-clone of live AsyncResult");
        GUARD_CALL(hr, exc, pRtwqPutWorkItem(1, 0, (IRtwqAsyncResult *)clone));
        CHECK(exc == 0 && hr == E_INVALIDARG, "H13M-14: PutWorkItem rejects full byte-clone of live AsyncResult");
        CHECK(cb.invoked == 0, "H13M-14: byte-clone never invoked callback");

        VirtualFree(region, 0, MEM_RELEASE);
    }

    /* 2C. Valid foreign guest-allocated RTWQASYNCRESULT_ still works */
    ForeignAr far_obj;
    memset(&far_obj, 0, sizeof(far_obj));
    far_obj.iface.lpVtbl = &g_far_vtbl;
    far_obj.pCallback = &cb.iface;
    far_obj.ref = 1;
    ResetEvent(cb.ev);
    CHECK(pRtwqInvokeCallback(&far_obj.iface) == S_OK, "H13M-14: InvokeCallback valid foreign RTWQASYNCRESULT");
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.invoked == 1, "H13M-14: foreign callback invoked");
    if (cb.last) { IRtwqAsyncResult_Release(cb.last); cb.last = NULL; }
    for (int i = 0; i < 200 && far_obj.ref != 1; i++) Sleep(5);
    CHECK(far_obj.ref == 1, "H13M-14: foreign AsyncResult refcount balanced");

    /* 2D. Multi-threaded hot-path stress */
    g_stress_cb.ref = 1;
    g_stress_cb.invoked = 0;
    g_stress_cb.ev = NULL;
    g_stress_cb.last = NULL;
    g_stress_submitted = 0;
    HANDLE th[H14_THREADS];
    for (int i = 0; i < H14_THREADS; i++)
        th[i] = CreateThread(NULL, 0, h14_worker, (void *)(uintptr_t)((i & 1) ? 5 : 1), 0, NULL);
    CHECK(WaitForMultipleObjects(H14_THREADS, th, TRUE, 10000) == WAIT_OBJECT_0, "H13M-14: stress workers joined");
    for (int i = 0; i < H14_THREADS; i++) CloseHandle(th[i]);
    for (int i = 0; i < 1000 && (g_stress_cb.invoked < g_stress_submitted || g_stress_cb.ref != 1); i++) Sleep(2);
    CHECK(g_stress_submitted == H14_THREADS * H14_ITERS, "H13M-14: all stress ops accepted");
    CHECK(g_stress_cb.invoked == g_stress_submitted, "H13M-14: all stress callbacks invoked");
    if (g_stress_cb.last) { IRtwqAsyncResult_Release(g_stress_cb.last); g_stress_cb.last = NULL; }
    for (int i = 0; i < 200 && g_stress_cb.ref != 1; i++) Sleep(2);
    CHECK(g_stress_cb.ref == 1, "H13M-14: stress callback refcount balanced");

    /* 2E. R1-1: Concurrent Release() vs InvokeCallback/PutWorkItem race stress */
    g_stress_cb.invoked = 0;
    g_race_slot = NULL;
    g_race_done = 0;
    g_race_accepted = 0;
    HANDLE rth[2];
    rth[0] = CreateThread(NULL, 0, h14_race_caller, (void *)0, 0, NULL);
    rth[1] = CreateThread(NULL, 0, h14_race_caller, (void *)1, 0, NULL);
    for (int i = 0; i < H14_RACE_ITERS; i++) {
        IRtwqAsyncResult *r = NULL;
        if (pRtwqCreateAsyncResult(NULL, &g_stress_cb.iface, NULL, &r) == S_OK && r) {
            InterlockedExchangePointer((PVOID volatile *)&g_race_slot, r);
            if ((i & 7) == 0) Sleep(0);
            InterlockedExchangePointer((PVOID volatile *)&g_race_slot, NULL);
            IRtwqAsyncResult_Release(r);   /* races concurrent InvokeCallback/PutWorkItem */
        }
    }
    InterlockedExchange(&g_race_done, 1);
    CHECK(WaitForMultipleObjects(2, rth, TRUE, 10000) == WAIT_OBJECT_0, "H13M-14(R1-1): concurrent Release race threads joined");
    CloseHandle(rth[0]);
    CloseHandle(rth[1]);
    for (int i = 0; i < 1000 && (g_stress_cb.invoked < g_race_accepted || g_stress_cb.ref != 1); i++) Sleep(2);
    CHECK(g_stress_cb.invoked == g_race_accepted && g_stress_cb.ref == 1, "H13M-14(R1-1): concurrent Release race balanced with 0 crashes");

    if (real_ar) IRtwqAsyncResult_Release(real_ar);
    CloseHandle(cb.ev);
    CHECK(cb.ref == 1, "H13M-14: cb refcount balanced");
    CHECK(pRtwqShutdown() == S_OK, "H13M-14: RtwqShutdown");
}

/* ---- 3. H13M-13: Exercise all converted new (std::nothrow) API paths ---- */
static void test_h13m13_api_paths(void)
{
    CHECK(pRtwqStartup() == S_OK, "H13M-13: RtwqStartup");
    DWORD qstd = 0, qmt = 0, qser = 0, qsh = 0, tid = 0;
    CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &qstd) == S_OK && qstd >= 0x10000, "H13M-13: AllocateWorkQueue std");
    CHECK(pRtwqAllocateWorkQueue(RTWQ_MULTITHREADED_WORKQUEUE, &qmt) == S_OK && qmt >= 0x10000, "H13M-13: AllocateWorkQueue mt");
    CHECK(pRtwqAllocateSerialWorkQueue(qstd, &qser) == S_OK && qser >= 0x10000, "H13M-13: AllocateSerialWorkQueue");
    CHECK(pRtwqLockSharedWorkQueue(L"Playback", 0, &tid, &qsh) == S_OK && qsh >= 0x10000 && tid != 0, "H13M-13: LockSharedWorkQueue");

    MockCb cb = { { &g_mc_vtbl }, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    CHECK(pRtwqBeginRegisterWorkQueueWithMMCSS(qstd, L"Audio", 0, 1, &cb.iface, NULL) == S_OK, "H13M-13: BeginRegisterMMCSS");
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last != NULL, "H13M-13: MMCSS reg callback");
    DWORD rtid = 0;
    if (cb.last) {
        CHECK(pRtwqEndRegisterWorkQueueWithMMCSS(cb.last, &rtid) == S_OK && rtid != 0, "H13M-13: EndRegisterMMCSS");
        IRtwqAsyncResult_Release(cb.last); cb.last = NULL;
    }

    ResetEvent(cb.ev);
    CHECK(pRtwqBeginUnregisterWorkQueueWithMMCSS(qstd, &cb.iface, NULL) == S_OK, "H13M-13: BeginUnregisterMMCSS");
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.last != NULL, "H13M-13: MMCSS unreg callback");
    if (cb.last) {
        CHECK(pRtwqEndUnregisterWorkQueueWithMMCSS(cb.last) == S_OK, "H13M-13: EndUnregisterMMCSS");
        IRtwqAsyncResult_Release(cb.last); cb.last = NULL;
    }

    CHECK(pRtwqUnlockWorkQueue(qsh) == S_OK, "H13M-13: Unlock shared");
    CHECK(pRtwqUnlockWorkQueue(qser) == S_OK, "H13M-13: Unlock serial");
    CHECK(pRtwqUnlockWorkQueue(qmt) == S_OK, "H13M-13: Unlock mt");
    CHECK(pRtwqUnlockWorkQueue(qstd) == S_OK, "H13M-13: Unlock std");
    CloseHandle(cb.ev);
    CHECK(pRtwqShutdown() == S_OK, "H13M-13: RtwqShutdown");
}

/* ---- 4. H13M-3: Unwind & thread-exit safety (active_queues, periodic_frames, mmcss, platform transition) ---- */
static DWORD WINAPI shutdown_helper(void *p) { (void)p; return (DWORD)pRtwqShutdown(); }

/* 4A: periodic_cb where ctx->Release() calls ExitThread(0) after self-remove */
static volatile DWORD g_per_key;
static HANDLE g_per_entered;
static void CALLBACK per_self_remove_cb(IUnknown *ctx)
{
    (void)ctx;
    DWORD k = g_per_key;
    if (k) pRtwqRemovePeriodicCallback(k);
    SetEvent(g_per_entered);
}
typedef struct { IUnknown iface; volatile LONG ref; } ExitOnZeroUnk;
static HRESULT WINAPI eoz_qi(IUnknown *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = t; IUnknown_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI eoz_addref(IUnknown *t) { return (ULONG)InterlockedIncrement(&((ExitOnZeroUnk *)t)->ref); }
static ULONG WINAPI eoz_release(IUnknown *t)
{
    LONG r = InterlockedDecrement(&((ExitOnZeroUnk *)t)->ref);
    if (r == 1) ExitThread(0);   /* final release from periodic_cb's free_item(it) exits the thread! */
    return (ULONG)r;
}
static IUnknownVtbl g_eoz_vtbl = { eoz_qi, eoz_addref, eoz_release };

/* 4B: IRtwqPlatformEvents::InitializationComplete unwinds via real longjmp (RtlUnwind) or silent __builtin_longjmp */
typedef struct { IRtwqPlatformEvents iface; volatile LONG ref; int mode; } ThrowEv;
static jmp_buf g_startup_jb;
static HRESULT WINAPI tev_qi(IRtwqPlatformEvents *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqPlatformEvents)) {
        *out = t; IRtwqPlatformEvents_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tev_addref(IRtwqPlatformEvents *t) { return (ULONG)InterlockedIncrement(&((ThrowEv *)t)->ref); }
static ULONG WINAPI tev_release(IRtwqPlatformEvents *t) { return (ULONG)InterlockedDecrement(&((ThrowEv *)t)->ref); }
static HRESULT WINAPI tev_init(IRtwqPlatformEvents *t)
{
    int mode = ((ThrowEv *)t)->mode;
    if (mode == 1) longjmp(g_startup_jb, 1);
    if (mode == 2) RaiseException(0xE0134201u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tev_noop(IRtwqPlatformEvents *t) { (void)t; return S_OK; }
static IRtwqPlatformEventsVtbl g_tev_vtbl = { tev_qi, tev_addref, tev_release, tev_init, tev_noop, tev_noop };

/* 4C: MMCSS standard queue + serial queue: internal caught SEH + ExitThread(0) + next item continues */
static HANDLE g_q_item2_ev;
static volatile LONG g_q_calls;
static DWORD g_q_mmcss_id;
static HRESULT WINAPI mm_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *r)
{
    (void)t; (void)r;
    LONG n = InterlockedIncrement(&g_q_calls);
    if (n == 1) {
        /* Raise and catch SEH inside Invoke, verifying AppCall + active_queues stay coherent */
        HRESULT hr; DWORD exc;
        GUARD_CALL(hr, exc, (RaiseException(0xE0134202u, 0, 0, NULL), S_OK));
        (void)hr;
        CHECK(exc == 0xE0134202u, "H13M-3: internal SEH caught inside MMCSS queue Invoke");
        ExitThread(0);   /* exits thread mid-drain; replacement worker must run item 2 and mmcss_tok freed */
    }
    SetEvent(g_q_item2_ev);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl g_mm_vtbl = { mc_qi, mc_addref, mc_release, mc_params, mm_invoke };

static void test_h13m3_unwind_and_exit(void)
{
    /* 4C first (clean startup/shutdown) */
    CHECK(pRtwqStartup() == S_OK, "H13M-3(4C): RtwqStartup");
    g_q_mmcss_id = 0;
    CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &g_q_mmcss_id) == S_OK, "H13M-3(4C): Alloc std queue");
    MockCb reg_cb = { { &g_mc_vtbl }, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    CHECK(pRtwqBeginRegisterWorkQueueWithMMCSS(g_q_mmcss_id, L"Pro Audio", 0, 1, &reg_cb.iface, NULL) == S_OK, "H13M-3(4C): MMCSS reg");
    CHECK(WaitForSingleObject(reg_cb.ev, 3000) == WAIT_OBJECT_0, "H13M-3(4C): MMCSS reg done");
    if (reg_cb.last) { IRtwqAsyncResult_Release(reg_cb.last); reg_cb.last = NULL; }
    CloseHandle(reg_cb.ev);

    g_q_item2_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_q_calls = 0;
    MockCb mm_cb = { { &g_mm_vtbl }, 1, 0, NULL, NULL };
    for (int i = 0; i < 2; i++) {
        IRtwqAsyncResult *r = NULL;
        CHECK(pRtwqCreateAsyncResult(NULL, &mm_cb.iface, NULL, &r) == S_OK && r != NULL, "H13M-3(4C): CreateAsyncResult");
        if (r) {
            CHECK(pRtwqPutWorkItem(g_q_mmcss_id, 0, r) == S_OK, "H13M-3(4C): PutWorkItem");
            IRtwqAsyncResult_Release(r);
        }
    }
    CHECK(WaitForSingleObject(g_q_item2_ev, 3000) == WAIT_OBJECT_0, "H13M-3(4C): item 2 ran after item 1 ExitThread");
    CloseHandle(g_q_item2_ev);
    CHECK(pRtwqUnlockWorkQueue(g_q_mmcss_id) == S_OK, "H13M-3(4C): Unlock queue");
    HANDLE sd_t = CreateThread(NULL, 0, shutdown_helper, NULL, 0, NULL);
    CHECK(WaitForSingleObject(sd_t, 3000) == WAIT_OBJECT_0, "H13M-3(4C): RtwqShutdown completes after MMCSS ExitThread");
    CloseHandle(sd_t);

    /* 4A: periodic_cb ctx->Release() calls ExitThread(0) -> RtwqShutdown must NOT hang! */
    CHECK(pRtwqStartup() == S_OK, "H13M-3(4A): RtwqStartup");
    g_per_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_per_key = 0;
    ExitOnZeroUnk eoz = { { &g_eoz_vtbl }, 1 };
    DWORD pk = 0;
    CHECK(pRtwqAddPeriodicCallback(per_self_remove_cb, &eoz.iface, &pk) == S_OK && pk != 0, "H13M-3(4A): AddPeriodicCallback");
    g_per_key = pk;
    CHECK(WaitForSingleObject(g_per_entered, 3000) == WAIT_OBJECT_0, "H13M-3(4A): periodic callback ran");
    Sleep(30);   /* let ctx->Release() execute ExitThread(0) */
    sd_t = CreateThread(NULL, 0, shutdown_helper, NULL, 0, NULL);
    DWORD w = WaitForSingleObject(sd_t, 2500);
    CHECK(w == WAIT_OBJECT_0, "H13M-3(4A): RtwqShutdown does not hang when periodic ctx->Release exits thread");
    if (w == WAIT_OBJECT_0) CloseHandle(sd_t);
    CloseHandle(g_per_entered);
    if (w != WAIT_OBJECT_0) return;   /* platform stuck on golden; skip 4B */

    /* 4B: IRtwqPlatformEvents::InitializationComplete unwinds via real longjmp -> other thread's RtwqShutdown must NOT hang! */
    ThrowEv tev = { { &g_tev_vtbl }, 1, 1 };
    CHECK(pRtwqRegisterPlatformEvents(&tev.iface) == S_OK, "H13M-3(4B): RegisterPlatformEvents");
    int jumped = 0;
    if (!setjmp(g_startup_jb)) (void)pRtwqStartup();
    else jumped = 1;
    CHECK(jumped == 1, "H13M-3(4B): Startup unwound via longjmp in InitializationComplete");
    tev.mode = 0;
    sd_t = CreateThread(NULL, 0, shutdown_helper, NULL, 0, NULL);
    w = WaitForSingleObject(sd_t, 2500);
    CHECK(w == WAIT_OBJECT_0, "H13M-3(4B): RtwqShutdown on another thread does not hang after longjmp unwind");
    if (w == WAIT_OBJECT_0) {
        CloseHandle(sd_t);
        /* 4B2: Silent __builtin_longjmp out of InitializationComplete -> same thread's RtwqShutdown cleans up via tt_undo_left */
        tev.mode = 2;
        HRESULT hr;
        DWORD exc;
        GUARD_CALL(hr, exc, pRtwqStartup());
        CHECK(exc == 0xE0134201u, "H13M-3(4B2): Startup unwound via silent __builtin_longjmp");
        tev.mode = 0;
        CHECK(pRtwqShutdown() == S_OK, "H13M-3(4B2): same-thread RtwqShutdown cleans up after silent jump");
        CHECK(pRtwqUnregisterPlatformEvents(&tev.iface) == S_OK, "H13M-3(4B): UnregisterPlatformEvents");
    }
}

int main(void)
{
    HMODULE m = LoadLibraryW(L"rtworkq.dll");
    CHECK(m != NULL, "LoadLibraryW(rtworkq.dll)");
    if (!m) return 1;

#define LOAD(fn) do { p##fn = (void *)GetProcAddress(m, #fn); CHECK(p##fn != NULL, "GetProcAddress(" #fn ")"); } while (0)
    LOAD(RtwqStartup); LOAD(RtwqShutdown);
    LOAD(RtwqCreateAsyncResult); LOAD(RtwqInvokeCallback); LOAD(RtwqPutWorkItem);
    LOAD(RtwqAllocateWorkQueue); LOAD(RtwqAllocateSerialWorkQueue);
    LOAD(RtwqLockWorkQueue); LOAD(RtwqUnlockWorkQueue); LOAD(RtwqLockSharedWorkQueue);
    LOAD(RtwqScheduleWorkItem); LOAD(RtwqPutWaitingWorkItem); LOAD(RtwqCancelWorkItem);
    LOAD(RtwqAddPeriodicCallback); LOAD(RtwqRemovePeriodicCallback);
    LOAD(RtwqRegisterPlatformEvents); LOAD(RtwqUnregisterPlatformEvents);
    LOAD(RtwqBeginRegisterWorkQueueWithMMCSS); LOAD(RtwqEndRegisterWorkQueueWithMMCSS);
    LOAD(RtwqBeginUnregisterWorkQueueWithMMCSS); LOAD(RtwqEndUnregisterWorkQueueWithMMCSS);
#undef LOAD

    if (g_fail) return 1;

    test_h13m19_com_probes();
    test_h13m14_spoofed_ar_and_hotpath();
    test_h13m13_api_paths();
    test_h13m3_unwind_and_exit();

    printf("test_h13_w4b_rtworkq_1440: %d passed, %d failed\n", g_pass, g_fail);
    fflush(stdout);
    if (g_fail == 0) {
        printf("TEST_H13_W4B_RTWORKQ_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    ExitProcess(1);
    return 1;
}
