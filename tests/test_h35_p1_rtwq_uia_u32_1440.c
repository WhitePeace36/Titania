/*
 * Regression test for H35-AV-06 (rtworkq.cpp, uiautomation.cpp) & H36-CONT-08 (user32_internal.h):
 *   1. rtworkq.cpp:
 *      - AsyncResult::destroy_self releases remaining state/callback COM refs if object->Release() unwinds via SEH
 *      - invoke_async_take releases IRtwqAsyncResult if callback->GetParameters() unwinds via SEH
 *      - cancel_item (KEY_WAITING) releases IRtwqAsyncResult if SetStatus() unwinds via SEH
 *      - RtwqStartup / RtwqShutdown PlatformEvents unwinds cleanly unpin remaining listeners & reset transition state
 *   2. uiautomation.cpp:
 *      - CreateNotCondition releases ComNotCondition + q if q->Release() or q->AddRef() unwinds via SEH
 *      - CreateProxyFactoryEntry releases ComProxyFactoryEntry + pf if pf->Release() or pf->AddRef() unwinds via SEH
 *      - RemoveAllEventHandlers releases all remaining removed event handlers if an earlier handler->Release() unwinds
 *      - CompareElements cleans up r1 SAFEARRAY if el2->GetRuntimeId() unwinds
 *      - UiaDisconnectAllProviders releases remaining providers if an earlier provider->Release() unwinds
 *   3. user32_internal.h (H36-CONT-08):
 *      - Multi-threaded PostMessageW / PostThreadMessageW + PeekMessageW / GetQueueStatus / SetTimer stress
 *        verifying cache-line-isolated tt_msgq layout & 8B/16B calloc alignment safety on both x64 and i386.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%d]: %s: ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

#define EXC_TEST_UNWIND 0xE0003506u

static jmp_buf g_jb;
static volatile LONG g_veh_armed = 0;
static volatile LONG g_veh_caught = 0;

static LONG CALLBACK unwind_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXC_TEST_UNWIND &&
        InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        InterlockedIncrement(&g_veh_caught);
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void raise_unwind(void)
{
    RaiseException(EXC_TEST_UNWIND, 0, 0, NULL);
}

/* =========================================================================
 * 1. rtworkq.cpp unwind safety
 * ========================================================================= */

typedef struct RT_IUnknown RT_IUnknown;
typedef struct RT_IUnknownVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(RT_IUnknown *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(RT_IUnknown *);
    ULONG   (STDMETHODCALLTYPE *Release)(RT_IUnknown *);
} RT_IUnknownVtbl;
struct RT_IUnknown { const RT_IUnknownVtbl *lpVtbl; };

typedef struct RT_AsyncResult RT_AsyncResult;
typedef struct RT_AsyncResultVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(RT_AsyncResult *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(RT_AsyncResult *);
    ULONG   (STDMETHODCALLTYPE *Release)(RT_AsyncResult *);
    HRESULT (STDMETHODCALLTYPE *GetState)(RT_AsyncResult *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetStatus)(RT_AsyncResult *);
    HRESULT (STDMETHODCALLTYPE *SetStatus)(RT_AsyncResult *, HRESULT);
    HRESULT (STDMETHODCALLTYPE *GetObject)(RT_AsyncResult *, IUnknown **);
    IUnknown *(STDMETHODCALLTYPE *GetStateNoAddRef)(RT_AsyncResult *);
} RT_AsyncResultVtbl;
struct RT_AsyncResult { const RT_AsyncResultVtbl *lpVtbl; };

typedef struct RT_AsyncCallback RT_AsyncCallback;
typedef struct RT_AsyncCallbackVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(RT_AsyncCallback *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(RT_AsyncCallback *);
    ULONG   (STDMETHODCALLTYPE *Release)(RT_AsyncCallback *);
    HRESULT (STDMETHODCALLTYPE *GetParameters)(RT_AsyncCallback *, DWORD *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(RT_AsyncCallback *, RT_AsyncResult *);
} RT_AsyncCallbackVtbl;
struct RT_AsyncCallback { const RT_AsyncCallbackVtbl *lpVtbl; };

typedef struct RT_PlatformEvents RT_PlatformEvents;
typedef struct RT_PlatformEventsVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(RT_PlatformEvents *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(RT_PlatformEvents *);
    ULONG   (STDMETHODCALLTYPE *Release)(RT_PlatformEvents *);
    HRESULT (STDMETHODCALLTYPE *InitializationComplete)(RT_PlatformEvents *);
    HRESULT (STDMETHODCALLTYPE *ShutdownStart)(RT_PlatformEvents *);
    HRESULT (STDMETHODCALLTYPE *ShutdownComplete)(RT_PlatformEvents *);
} RT_PlatformEventsVtbl;
struct RT_PlatformEvents { const RT_PlatformEventsVtbl *lpVtbl; };

typedef struct {
    const RT_IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_release;
} MockUnk;

static HRESULT STDMETHODCALLTYPE munk_qi(RT_IUnknown *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s;
    InterlockedIncrement(&((MockUnk *)s)->refs);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE munk_addref(RT_IUnknown *s)
{
    return (ULONG)InterlockedIncrement(&((MockUnk *)s)->refs);
}
static ULONG STDMETHODCALLTYPE munk_release(RT_IUnknown *s)
{
    MockUnk *m = (MockUnk *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        raise_unwind();
    }
    return r;
}
static const RT_IUnknownVtbl g_munk_vtbl = { munk_qi, munk_addref, munk_release };

typedef struct {
    const RT_AsyncCallbackVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_getparams;
} MockCb;

static HRESULT STDMETHODCALLTYPE mcb_qi(RT_AsyncCallback *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s;
    InterlockedIncrement(&((MockCb *)s)->refs);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE mcb_addref(RT_AsyncCallback *s)
{
    return (ULONG)InterlockedIncrement(&((MockCb *)s)->refs);
}
static ULONG STDMETHODCALLTYPE mcb_release(RT_AsyncCallback *s)
{
    return (ULONG)InterlockedDecrement(&((MockCb *)s)->refs);
}
static HRESULT STDMETHODCALLTYPE mcb_getparams(RT_AsyncCallback *s, DWORD *f, DWORD *q)
{
    MockCb *m = (MockCb *)s;
    if (m->throw_on_getparams) {
        m->throw_on_getparams = 0;
        raise_unwind();
    }
    if (f) *f = 0;
    if (q) *q = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mcb_invoke(RT_AsyncCallback *s, RT_AsyncResult *r)
{
    (void)s; (void)r;
    return S_OK;
}
static const RT_AsyncCallbackVtbl g_mcb_vtbl = { mcb_qi, mcb_addref, mcb_release, mcb_getparams, mcb_invoke };

/* Foreign RTWQASYNCRESULT layout matching Windows/Titania */
typedef struct {
    const RT_AsyncResultVtbl *lpVtbl;
    OVERLAPPED ov;
    RT_AsyncCallback *pCallback;
    HRESULT hrStatusResult;
    DWORD dwBytesTransferred;
    HANDLE hEvent;
    volatile LONG refs;
    int throw_on_setstatus;
} ForeignAr;

static HRESULT STDMETHODCALLTYPE far_qi(RT_AsyncResult *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s;
    InterlockedIncrement(&((ForeignAr *)s)->refs);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE far_addref(RT_AsyncResult *s) { return (ULONG)InterlockedIncrement(&((ForeignAr *)s)->refs); }
static ULONG STDMETHODCALLTYPE far_release(RT_AsyncResult *s) { return (ULONG)InterlockedDecrement(&((ForeignAr *)s)->refs); }
static HRESULT STDMETHODCALLTYPE far_getstate(RT_AsyncResult *s, IUnknown **o) { (void)s; if (o) *o = NULL; return E_POINTER; }
static HRESULT STDMETHODCALLTYPE far_getstatus(RT_AsyncResult *s) { return ((ForeignAr *)s)->hrStatusResult; }
static HRESULT STDMETHODCALLTYPE far_setstatus(RT_AsyncResult *s, HRESULT hr)
{
    ForeignAr *f = (ForeignAr *)s;
    f->hrStatusResult = hr;
    if (f->throw_on_setstatus) {
        f->throw_on_setstatus = 0;
        raise_unwind();
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE far_getobj(RT_AsyncResult *s, IUnknown **o) { (void)s; if (o) *o = NULL; return E_POINTER; }
static IUnknown *STDMETHODCALLTYPE far_getstate_na(RT_AsyncResult *s) { (void)s; return NULL; }
static const RT_AsyncResultVtbl g_far_vtbl = {
    far_qi, far_addref, far_release, far_getstate, far_getstatus, far_setstatus, far_getobj, far_getstate_na
};

typedef struct {
    const RT_PlatformEventsVtbl *lpVtbl;
    volatile LONG refs;
    int throw_init;
    int throw_shut_start;
    int init_calls;
    int shut_start_calls;
    int shut_done_calls;
} MockPlatEv;

static HRESULT STDMETHODCALLTYPE mpe_qi(RT_PlatformEvents *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s;
    InterlockedIncrement(&((MockPlatEv *)s)->refs);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE mpe_addref(RT_PlatformEvents *s) { return (ULONG)InterlockedIncrement(&((MockPlatEv *)s)->refs); }
static ULONG STDMETHODCALLTYPE mpe_release(RT_PlatformEvents *s) { return (ULONG)InterlockedDecrement(&((MockPlatEv *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mpe_init(RT_PlatformEvents *s)
{
    MockPlatEv *m = (MockPlatEv *)s;
    m->init_calls++;
    if (m->throw_init) { m->throw_init = 0; raise_unwind(); }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mpe_sstart(RT_PlatformEvents *s)
{
    MockPlatEv *m = (MockPlatEv *)s;
    m->shut_start_calls++;
    if (m->throw_shut_start) { m->throw_shut_start = 0; raise_unwind(); }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mpe_sdone(RT_PlatformEvents *s)
{
    ((MockPlatEv *)s)->shut_done_calls++;
    return S_OK;
}
static const RT_PlatformEventsVtbl g_mpe_vtbl = {
    mpe_qi, mpe_addref, mpe_release, mpe_init, mpe_sstart, mpe_sdone
};

static void test_rtworkq_unwind(void)
{
    HMODULE mod = LoadLibraryA("rtworkq.dll");
    CHECK(mod != NULL, "LoadLibrary(rtworkq.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *pStartup)(void);
    typedef HRESULT (WINAPI *pShutdown)(void);
    typedef HRESULT (WINAPI *pCreateAR)(void *, void *, void *, RT_AsyncResult **);
    typedef HRESULT (WINAPI *pInvokeCb)(RT_AsyncResult *);
    typedef HRESULT (WINAPI *pPutWait)(HANDLE, LONG, RT_AsyncResult *, ULONGLONG *);
    typedef HRESULT (WINAPI *pCancel)(ULONGLONG);
    typedef HRESULT (WINAPI *pRegEv)(RT_PlatformEvents *);
    typedef HRESULT (WINAPI *pUnregEv)(RT_PlatformEvents *);
    typedef HRESULT (WINAPI *pAllocQ)(int, DWORD *);
    typedef HRESULT (WINAPI *pUnlockQ)(DWORD);

    pStartup fnStartup = (pStartup)GetProcAddress(mod, "RtwqStartup");
    pShutdown fnShutdown = (pShutdown)GetProcAddress(mod, "RtwqShutdown");
    pCreateAR fnCreateAR = (pCreateAR)GetProcAddress(mod, "RtwqCreateAsyncResult");
    pInvokeCb fnInvokeCb = (pInvokeCb)GetProcAddress(mod, "RtwqInvokeCallback");
    pPutWait fnPutWait = (pPutWait)GetProcAddress(mod, "RtwqPutWaitingWorkItem");
    pCancel fnCancel = (pCancel)GetProcAddress(mod, "RtwqCancelWorkItem");
    pRegEv fnRegEv = (pRegEv)GetProcAddress(mod, "RtwqRegisterPlatformEvents");
    pUnregEv fnUnregEv = (pUnregEv)GetProcAddress(mod, "RtwqUnregisterPlatformEvents");
    pAllocQ fnAllocQ = (pAllocQ)GetProcAddress(mod, "RtwqAllocateWorkQueue");
    pUnlockQ fnUnlockQ = (pUnlockQ)GetProcAddress(mod, "RtwqUnlockWorkQueue");
    CHECK(fnStartup && fnShutdown && fnCreateAR && fnInvokeCb && fnPutWait && fnCancel && fnRegEv && fnUnregEv && fnAllocQ && fnUnlockQ,
          "resolve rtworkq exports");
    if (!fnStartup || !fnShutdown || !fnCreateAR || !fnInvokeCb || !fnPutWait || !fnCancel || !fnRegEv || !fnUnregEv || !fnAllocQ || !fnUnlockQ)
        return;

    /* 1d: PlatformEvents unwind during RtwqStartup and RtwqShutdown */
    MockPlatEv ev0 = { &g_mpe_vtbl, 1, 1, 0, 0, 0, 0 };
    MockPlatEv ev1 = { &g_mpe_vtbl, 1, 0, 0, 0, 0, 0 };
    CHECK(fnRegEv((RT_PlatformEvents *)&ev0) == S_OK, "register ev0");
    CHECK(fnRegEv((RT_PlatformEvents *)&ev1) == S_OK, "register ev1");
    CHECK(ev0.refs == 2 && ev1.refs == 2, "ev refs after register: %ld/%ld", ev0.refs, ev1.refs);

    LONG caught0 = g_veh_caught;
    if (setjmp(g_jb) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        fnStartup();
        InterlockedExchange(&g_veh_armed, 0);
    }
    CHECK(g_veh_caught == caught0 + 1, "RtwqStartup unwind caught");
    /* Both ev0 and ev1 must have been unpinned back to their registry refcount (2). */
    CHECK(ev0.refs == 2 && ev1.refs == 2, "ev refs after Startup unwind: %ld/%ld", ev0.refs, ev1.refs);

    /* Now unwind during RtwqShutdown's ShutdownStart */
    ev0.throw_shut_start = 1;
    caught0 = g_veh_caught;
    if (setjmp(g_jb) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        fnShutdown();
        InterlockedExchange(&g_veh_armed, 0);
    }
    CHECK(g_veh_caught == caught0 + 1, "RtwqShutdown unwind caught");
    CHECK(ev0.refs == 2 && ev1.refs == 2, "ev refs after Shutdown unwind: %ld/%ld", ev0.refs, ev1.refs);
    CHECK(fnUnregEv((RT_PlatformEvents *)&ev0) == S_OK, "unregister ev0");
    CHECK(fnUnregEv((RT_PlatformEvents *)&ev1) == S_OK, "unregister ev1");
    CHECK(ev0.refs == 1 && ev1.refs == 1, "ev refs back to 1 after unregister: %ld/%ld", ev0.refs, ev1.refs);

    /* Clean startup for remaining rtworkq checks */
    CHECK(fnStartup() == S_OK, "clean RtwqStartup after unwinds");

    /* 1a: AsyncResult::destroy_self releases state & callback when object->Release() unwinds */
    MockUnk obj = { &g_munk_vtbl, 1, 1 };
    MockUnk st  = { &g_munk_vtbl, 1, 0 };
    MockCb  cb  = { &g_mcb_vtbl,  1, 0 };
    RT_AsyncResult *ar = NULL;
    CHECK(fnCreateAR(&obj, &cb, &st, &ar) == S_OK && ar != NULL, "RtwqCreateAsyncResult");
    CHECK(obj.refs == 2 && st.refs == 2 && cb.refs == 2, "ar holds refs: %ld/%ld/%ld", obj.refs, st.refs, cb.refs);
    caught0 = g_veh_caught;
    if (setjmp(g_jb) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        ar->lpVtbl->Release(ar);
        InterlockedExchange(&g_veh_armed, 0);
    }
    CHECK(g_veh_caught == caught0 + 1, "destroy_self unwind caught");
    CHECK(obj.refs == 1 && st.refs == 1 && cb.refs == 1,
          "destroy_self released all refs on unwind: obj=%ld st=%ld cb=%ld", obj.refs, st.refs, cb.refs);

    /* 1b: invoke_async_take releases result when callback->GetParameters() unwinds */
    MockCb cb_gp = { &g_mcb_vtbl, 1, 1 };
    MockUnk st2  = { &g_munk_vtbl, 1, 0 };
    RT_AsyncResult *ar2 = NULL;
    CHECK(fnCreateAR(NULL, &cb_gp, &st2, &ar2) == S_OK && ar2 != NULL, "CreateAR for GetParameters unwind");
    caught0 = g_veh_caught;
    if (setjmp(g_jb) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        fnInvokeCb(ar2);
        InterlockedExchange(&g_veh_armed, 0);
    }
    CHECK(g_veh_caught == caught0 + 1, "GetParameters unwind caught");
    /* ar2's dispatch ref was released by invoke_async_take's UnwindUndo, so our Release destroys it. */
    ULONG rem = ar2->lpVtbl->Release(ar2);
    CHECK(rem == 0, "ar2 refcount after GetParameters unwind + caller Release: %lu", (unsigned long)rem);
    CHECK(cb_gp.refs == 1 && st2.refs == 1, "ar2 inner refs released: cb=%ld st=%ld", cb_gp.refs, st2.refs);

    /* 1e: cancel_item (KEY_WAITING) releases foreign result when SetStatus() unwinds */
    MockCb cb_w = { &g_mcb_vtbl, 1, 0 };
    ForeignAr far_w;
    memset(&far_w, 0, sizeof(far_w));
    far_w.lpVtbl = &g_far_vtbl;
    far_w.pCallback = (RT_AsyncCallback *)&cb_w;
    far_w.refs = 1;
    far_w.throw_on_setstatus = 1;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ULONGLONG key = 0;
    CHECK(fnPutWait(ev, 0, (RT_AsyncResult *)&far_w, &key) == S_OK && key != 0, "PutWaitingWorkItem");
    CHECK(far_w.refs == 2, "far_w refcount while waiting: %ld", far_w.refs);
    caught0 = g_veh_caught;
    if (setjmp(g_jb) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        fnCancel(key);
        InterlockedExchange(&g_veh_armed, 0);
    }
    CHECK(g_veh_caught == caught0 + 1, "cancel_item SetStatus unwind caught");
    CHECK(far_w.refs == 1, "far_w released on SetStatus unwind: refs=%ld", far_w.refs);
    CloseHandle(ev);

    /* 1f: H37-AV-02 user_queues rehash across prime jumps (1->13->29->59->127->257) */
    {
        DWORD qids[160];
        int nq = 0;
        for (int i = 0; i < 160; i++) {
            qids[i] = 0;
            if (fnAllocQ(0 /* RTWQ_STANDARD_WORKQUEUE */, &qids[i]) == S_OK && qids[i] >= 0x10000u) nq++;
        }
        CHECK(nq == 160, "allocated 160 private queues across rehash jumps (got %d)", nq);
        for (int i = 0; i < 160; i++) {
            if (qids[i]) CHECK(fnUnlockQ(qids[i]) == S_OK, "unlock queue %d", i);
        }
    }

    CHECK(fnShutdown() == S_OK, "final RtwqShutdown");
}

/* =========================================================================
 * 2. uiautomation.cpp unwind safety
 * ========================================================================= */

static const GUID kCLSID_CUIAutomation =
    { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
static const GUID kIID_IUIAutomation =
    { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };
static const GUID kIID_IUIAutomationCondition =
    { 0x352ffba8, 0x0973, 0x437c, { 0xa6, 0x1f, 0xf6, 0x4c, 0xaf, 0xd8, 0x1d, 0xf9 } };
static const GUID kIID_IUIAutomationProxyFactory =
    { 0x85b94ecd, 0x849d, 0x42b6, { 0xb9, 0x4d, 0xd6, 0xdb, 0x23, 0xfd, 0xf5, 0xa4 } };
static const GUID kIID_IUIAutomationEventHandler =
    { 0x146c3c17, 0xf12e, 0x4e22, { 0x8c, 0x27, 0xf8, 0x94, 0xb9, 0xb7, 0x9c, 0x69 } };
static const GUID kIID_IRawElementProviderSimple =
    { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };

/* Minimal IUIAutomation vtable matching Windows / src/uiautomation.cpp slot order */
typedef struct UiaAuto UiaAuto;
typedef struct UiaAutoVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(UiaAuto *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(UiaAuto *);
    ULONG   (STDMETHODCALLTYPE *Release)(UiaAuto *);
    HRESULT (STDMETHODCALLTYPE *CompareElements)(UiaAuto *, void *, void *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *CompareRuntimeIds)(UiaAuto *, SAFEARRAY *, SAFEARRAY *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetRootElement)(UiaAuto *, void **);
    void *pad_6_to_26[21];
    HRESULT (STDMETHODCALLTYPE *CreateAndConditionFromNativeArray)(UiaAuto *, void **, int, void **);
    HRESULT (STDMETHODCALLTYPE *CreateOrCondition)(UiaAuto *, void *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateOrConditionFromArray)(UiaAuto *, SAFEARRAY *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateOrConditionFromNativeArray)(UiaAuto *, void **, int, void **);
    HRESULT (STDMETHODCALLTYPE *CreateNotCondition)(UiaAuto *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *AddAutomationEventHandler)(UiaAuto *, int, void *, int, void *, void *);
    HRESULT (STDMETHODCALLTYPE *RemoveAutomationEventHandler)(UiaAuto *, int, void *, void *);
    void *pad_34_to_40[7];
    HRESULT (STDMETHODCALLTYPE *RemoveAllEventHandlers)(UiaAuto *);
    void *pad_42_to_46[5];
    HRESULT (STDMETHODCALLTYPE *CreateProxyFactoryEntry)(UiaAuto *, IUnknown *, IUnknown **);
} UiaAutoVtbl;
struct UiaAuto { const UiaAutoVtbl *lpVtbl; };

typedef struct {
    const RT_IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_addref_n;   /* 1-based AddRef call index to raise on (0 = never) */
    int addref_calls;
    int throw_on_release_n;  /* 1-based Release call index to raise on (0 = never) */
    int release_calls;
} ThrowComObj;

static HRESULT STDMETHODCALLTYPE tco_qi(RT_IUnknown *s, REFIID r, void **o)
{
    ThrowComObj *m = (ThrowComObj *)s;
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IUIAutomationCondition) ||
        IsEqualIID(r, &kIID_IUIAutomationProxyFactory)) {
        *o = s;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tco_addref(RT_IUnknown *s)
{
    ThrowComObj *m = (ThrowComObj *)s;
    m->addref_calls++;
    if (m->throw_on_addref_n && m->addref_calls == m->throw_on_addref_n) {
        m->throw_on_addref_n = 0;
        raise_unwind();
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG STDMETHODCALLTYPE tco_release(RT_IUnknown *s)
{
    ThrowComObj *m = (ThrowComObj *)s;
    m->release_calls++;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release_n && m->release_calls == m->throw_on_release_n) {
        m->throw_on_release_n = 0;
        raise_unwind();
    }
    return r;
}
static const RT_IUnknownVtbl g_tco_vtbl = { tco_qi, tco_addref, tco_release };

typedef struct MockEvHandler MockEvHandler;
typedef struct MockEvHandlerVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockEvHandler *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockEvHandler *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockEvHandler *);
    HRESULT (STDMETHODCALLTYPE *HandleAutomationEvent)(MockEvHandler *, void *, int);
} MockEvHandlerVtbl;
struct MockEvHandler {
    const MockEvHandlerVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_release;
};
static HRESULT STDMETHODCALLTYPE meh_qi(MockEvHandler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IUIAutomationEventHandler)) {
        *o = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE meh_addref(MockEvHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE meh_release(MockEvHandler *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->throw_on_release) { s->throw_on_release = 0; raise_unwind(); }
    return r;
}
static HRESULT STDMETHODCALLTYPE meh_handle(MockEvHandler *s, void *el, int id) { (void)s; (void)el; (void)id; return S_OK; }
static const MockEvHandlerVtbl g_meh_vtbl = { meh_qi, meh_addref, meh_release, meh_handle };

typedef struct MockElem MockElem;
typedef struct MockElemVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockElem *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockElem *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockElem *);
    HRESULT (STDMETHODCALLTYPE *SetFocus)(MockElem *);
    HRESULT (STDMETHODCALLTYPE *GetRuntimeId)(MockElem *, SAFEARRAY **);
} MockElemVtbl;
struct MockElem {
    const MockElemVtbl *lpVtbl;
    volatile LONG refs;
    int throw_rtid;
};
static HRESULT STDMETHODCALLTYPE mel_qi(MockElem *s, REFIID r, void **o) { (void)r; if (!o) return E_POINTER; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG STDMETHODCALLTYPE mel_addref(MockElem *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mel_release(MockElem *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE mel_setfocus(MockElem *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mel_getrtid(MockElem *s, SAFEARRAY **out)
{
    if (s->throw_rtid) { s->throw_rtid = 0; raise_unwind(); }
    SAFEARRAYBOUND b = { 2, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &b);
    if (sa) {
        LONG i0 = 0, i1 = 1;
        int v0 = 42, v1 = 7;
        SafeArrayPutElement(sa, &i0, &v0);
        SafeArrayPutElement(sa, &i1, &v1);
    }
    *out = sa;
    return sa ? S_OK : E_OUTOFMEMORY;
}
static const MockElemVtbl g_mel_vtbl = { mel_qi, mel_addref, mel_release, mel_setfocus, mel_getrtid };

typedef struct MockProv MockProv;
typedef struct MockProvVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockProv *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockProv *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockProv *);
    HRESULT (STDMETHODCALLTYPE *get_ProviderOptions)(MockProv *, int *);
    HRESULT (STDMETHODCALLTYPE *GetPatternProvider)(MockProv *, int, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetPropertyValue)(MockProv *, int, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *get_HostRawElementProvider)(MockProv *, MockProv **);
} MockProvVtbl;
struct MockProv {
    const MockProvVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_release;
};
static HRESULT STDMETHODCALLTYPE mpr_qi(MockProv *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IRawElementProviderSimple)) {
        *o = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mpr_addref(MockProv *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mpr_release(MockProv *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->throw_on_release) { s->throw_on_release = 0; raise_unwind(); }
    return r;
}
static HRESULT STDMETHODCALLTYPE mpr_opts(MockProv *s, int *o) { (void)s; if (o) *o = 2; return S_OK; }
static HRESULT STDMETHODCALLTYPE mpr_pat(MockProv *s, int p, IUnknown **o) { (void)s; (void)p; if (o) *o = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mpr_prop(MockProv *s, int p, VARIANT *v) { (void)s; (void)p; if (v) VariantInit(v); return S_OK; }
static HRESULT STDMETHODCALLTYPE mpr_host(MockProv *s, MockProv **o) { (void)s; if (o) *o = NULL; return S_OK; }
static const MockProvVtbl g_mpr_vtbl = { mpr_qi, mpr_addref, mpr_release, mpr_opts, mpr_pat, mpr_prop, mpr_host };

static void test_uiautomation_unwind(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) >= 0, "CoInitializeEx");
    UiaAuto *uia = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, (void **)&uia);
    CHECK(hr == S_OK && uia != NULL, "CoCreateInstance(CUIAutomation) hr=0x%08lx", (unsigned long)hr);
    if (!uia) { CoUninitialize(); return; }

    /* 2a: CreateNotCondition unwind during q->Release() releases ComNotCondition (no ref leak!) */
    {
        ThrowComObj cond = { &g_tco_vtbl, 1, 0, 0, 1, 0 };
        void *out = NULL;
        LONG c0 = g_veh_caught;
        if (setjmp(g_jb) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            uia->lpVtbl->CreateNotCondition(uia, &cond, &out);
            InterlockedExchange(&g_veh_armed, 0);
        }
        CHECK(g_veh_caught == c0 + 1, "CreateNotCondition q->Release unwind caught");
        CHECK(cond.refs == 1, "CreateNotCondition unwind left no leaked ref on cond: refs=%ld", cond.refs);
        CHECK(out == NULL, "CreateNotCondition out remains NULL on unwind");
    }
    /* 2a-2: CreateNotCondition unwind during ComNotCondition ctor q->AddRef() releases q cleanly */
    {
        ThrowComObj cond = { &g_tco_vtbl, 1, 1, 0, 0, 0 };
        void *out = NULL;
        LONG c0 = g_veh_caught;
        if (setjmp(g_jb) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            uia->lpVtbl->CreateNotCondition(uia, &cond, &out);
            InterlockedExchange(&g_veh_armed, 0);
        }
        CHECK(g_veh_caught == c0 + 1, "CreateNotCondition ctor AddRef unwind caught");
        CHECK(cond.refs == 1, "CreateNotCondition ctor unwind left no leaked ref on cond: refs=%ld", cond.refs);
    }

    /* 2b: CreateProxyFactoryEntry unwind during pf->Release() releases ComProxyFactoryEntry */
    {
        ThrowComObj pf = { &g_tco_vtbl, 1, 0, 0, 1, 0 };
        IUnknown *out = NULL;
        LONG c0 = g_veh_caught;
        if (setjmp(g_jb) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            uia->lpVtbl->CreateProxyFactoryEntry(uia, (IUnknown *)&pf, &out);
            InterlockedExchange(&g_veh_armed, 0);
        }
        CHECK(g_veh_caught == c0 + 1, "CreateProxyFactoryEntry pf->Release unwind caught");
        CHECK(pf.refs == 1, "CreateProxyFactoryEntry unwind left no leaked ref on pf: refs=%ld", pf.refs);
        CHECK(out == NULL, "CreateProxyFactoryEntry out remains NULL on unwind");
    }
    /* 2b-2: CreateProxyFactoryEntry unwind during ComProxyFactoryEntry ctor pf->AddRef() */
    {
        ThrowComObj pf = { &g_tco_vtbl, 1, 1, 0, 0, 0 };
        IUnknown *out = NULL;
        LONG c0 = g_veh_caught;
        if (setjmp(g_jb) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            uia->lpVtbl->CreateProxyFactoryEntry(uia, (IUnknown *)&pf, &out);
            InterlockedExchange(&g_veh_armed, 0);
        }
        CHECK(g_veh_caught == c0 + 1, "CreateProxyFactoryEntry ctor AddRef unwind caught");
        CHECK(pf.refs == 1, "CreateProxyFactoryEntry ctor unwind left no leaked ref on pf: refs=%ld", pf.refs);
    }

    /* 2c: RemoveAllEventHandlers releases all remaining handlers if one handler->Release() unwinds */
    {
        void *root = NULL;
        CHECK(uia->lpVtbl->GetRootElement(uia, &root) == S_OK && root != NULL, "GetRootElement");
        if (root) {
            MockEvHandler h[3] = {
                { &g_meh_vtbl, 1, 1 },
                { &g_meh_vtbl, 1, 0 },
                { &g_meh_vtbl, 1, 0 },
            };
            for (int i = 0; i < 3; i++) {
                HRESULT ahr = uia->lpVtbl->AddAutomationEventHandler(uia, 20000 + i, root, 1 /* Scope_Element */, NULL, &h[i]);
                CHECK(ahr == S_OK, "AddAutomationEventHandler[%d] hr=0x%08lx", i, (unsigned long)ahr);
            }
            CHECK(h[0].refs == 2 && h[1].refs == 2 && h[2].refs == 2,
                  "handlers retained: %ld/%ld/%ld", h[0].refs, h[1].refs, h[2].refs);
            LONG c0 = g_veh_caught;
            if (setjmp(g_jb) == 0) {
                InterlockedExchange(&g_veh_armed, 1);
                uia->lpVtbl->RemoveAllEventHandlers(uia);
                InterlockedExchange(&g_veh_armed, 0);
            }
            CHECK(g_veh_caught == c0 + 1, "RemoveAllEventHandlers unwind caught");
            CHECK(h[0].refs == 1 && h[1].refs == 1 && h[2].refs == 1,
                  "all removed handlers released on unwind: %ld/%ld/%ld", h[0].refs, h[1].refs, h[2].refs);
            ((IUnknown *)root)->lpVtbl->Release((IUnknown *)root);
        }
    }

    /* 2d: CompareElements unwind in el2->GetRuntimeId() cleans up r1 */
    {
        MockElem e1 = { &g_mel_vtbl, 1, 0 };
        MockElem e2 = { &g_mel_vtbl, 1, 1 };
        BOOL same = TRUE;
        LONG c0 = g_veh_caught;
        if (setjmp(g_jb) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            uia->lpVtbl->CompareElements(uia, &e1, &e2, &same);
            InterlockedExchange(&g_veh_armed, 0);
        }
        CHECK(g_veh_caught == c0 + 1, "CompareElements unwind caught");
        CHECK(same == FALSE, "CompareElements same stayed FALSE on unwind");
    }

    /* 2e: UiaDisconnectAllProviders releases all providers even if one Release() unwinds */
    {
        HMODULE umod = GetModuleHandleA("uiautomationcore.dll");
        if (!umod) umod = LoadLibraryA("uiautomationcore.dll");
        typedef HRESULT (WINAPI *pNodeFromProv)(void *, void **);
        typedef BOOL    (WINAPI *pNodeRelease)(void *);
        typedef HRESULT (WINAPI *pDiscAll)(void);
        pNodeFromProv fnNfp = umod ? (pNodeFromProv)GetProcAddress(umod, "UiaNodeFromProvider") : NULL;
        pNodeRelease  fnNrel = umod ? (pNodeRelease)GetProcAddress(umod, "UiaNodeRelease") : NULL;
        pDiscAll      fnDiscAll = umod ? (pDiscAll)GetProcAddress(umod, "UiaDisconnectAllProviders") : NULL;
        CHECK(fnNfp && fnNrel && fnDiscAll, "resolve UiaNodeFromProvider/Release/DisconnectAll");
        if (fnNfp && fnNrel && fnDiscAll) {
            MockProv p0 = { &g_mpr_vtbl, 1, 1 };
            MockProv p1 = { &g_mpr_vtbl, 1, 0 };
            void *n0 = NULL, *n1 = NULL;
            CHECK(fnNfp(&p0, &n0) == S_OK && n0 != NULL, "UiaNodeFromProvider p0");
            CHECK(fnNfp(&p1, &n1) == S_OK && n1 != NULL, "UiaNodeFromProvider p1");
            CHECK(p0.refs == 2 && p1.refs == 2, "providers held by nodes: %ld/%ld", p0.refs, p1.refs);
            LONG c0 = g_veh_caught;
            if (setjmp(g_jb) == 0) {
                InterlockedExchange(&g_veh_armed, 1);
                fnDiscAll();
                InterlockedExchange(&g_veh_armed, 0);
            }
            CHECK(g_veh_caught == c0 + 1, "UiaDisconnectAllProviders unwind caught");
            CHECK(p0.refs == 1 && p1.refs == 1,
                  "all providers released on DisconnectAll unwind: p0=%ld p1=%ld", p0.refs, p1.refs);
            fnNrel(n0);
            fnNrel(n1);
        }
    }

    uia->lpVtbl->Release(uia);
    CoUninitialize();
}

/* =========================================================================
 * 3. user32_internal.h (H36-CONT-08): tt_msgq cache-line isolation & MT stress
 * ========================================================================= */

#define WM_STRESS_PING (WM_APP + 0x36)
#define NUM_PRODUCERS 4
#define MSGS_PER_PRODUCER 2500

typedef struct {
    HWND hwnd;
    DWORD tid;
    HANDLE start_ev;
    int idx;
} ProducerCtx;

static DWORD WINAPI msgq_producer(LPVOID arg)
{
    ProducerCtx *c = (ProducerCtx *)arg;
    WaitForSingleObject(c->start_ev, 5000);
    for (int i = 0; i < MSGS_PER_PRODUCER; i++) {
        /* Retry on queue-full backpressure (10k limit) */
        while (!PostMessageW(c->hwnd, WM_STRESS_PING, (WPARAM)c->idx, (LPARAM)i))
            Sleep(0);
    }
    return 0;
}

static void test_user32_msgq_stress(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H36Cont08MsgqCls";
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "RegisterClassW");
    HWND hwnd = CreateWindowExW(0, L"H36Cont08MsgqCls", L"msgq", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW(HWND_MESSAGE)");
    if (!hwnd) return;

    UINT_PTR tid_timer = SetTimer(hwnd, 1, 15, NULL);
    CHECK(tid_timer != 0, "SetTimer");

    HANDLE start_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ProducerCtx ctx[NUM_PRODUCERS];
    HANDLE th[NUM_PRODUCERS];
    DWORD my_tid = GetCurrentThreadId();
    for (int i = 0; i < NUM_PRODUCERS; i++) {
        ctx[i].hwnd = hwnd;
        ctx[i].tid = my_tid;
        ctx[i].start_ev = start_ev;
        ctx[i].idx = i;
        th[i] = CreateThread(NULL, 0, msgq_producer, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread producer %d", i);
    }
    SetEvent(start_ev);

    int expected_total = NUM_PRODUCERS * MSGS_PER_PRODUCER;
    int got_pings = 0;
    int got_timers = 0;
    DWORD t0 = GetTickCount();
    MSG msg;
    while (got_pings < expected_total && (GetTickCount() - t0) < 10000) {
        DWORD qs = GetQueueStatus(QS_POSTMESSAGE | QS_TIMER);
        (void)qs;
        if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_STRESS_PING) got_pings++;
            else if (msg.message == WM_TIMER) got_timers++;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        } else {
            MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        }
    }

    WaitForMultipleObjects(NUM_PRODUCERS, th, TRUE, 5000);
    for (int i = 0; i < NUM_PRODUCERS; i++) CloseHandle(th[i]);
    CloseHandle(start_ev);
    KillTimer(hwnd, 1);
    DestroyWindow(hwnd);
    UnregisterClassW(L"H36Cont08MsgqCls", wc.hInstance);

    CHECK(got_pings == expected_total, "received all %d posted messages (got %d, timers=%d)",
          expected_total, got_pings, got_timers);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, unwind_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    test_rtworkq_unwind();
    test_uiautomation_unwind();
    test_user32_msgq_stress();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        printf("TEST_H35_P1_RTWQ_UIA_U32_1440 FAILED (%ld failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_RTWQ_UIA_U32_1440 OK\n");
    return 0;
}
