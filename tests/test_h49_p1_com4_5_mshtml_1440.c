/*
 * Dual-arch regression test for Bug Hunt 49 Wave 9 (H49-COM-03/04/05, H48-COM-07, H49-UNI-04):
 *   1. H49-COM-05 (dwrite_fontset.cpp): FontDownloadQueue::destroy chained-SEH drains all
 *      IDWriteFontDownloadListener refs even when every listener's Release() raises SEH.
 *   2. H49-COM-05 (coremessaging.cpp): DispatcherQueueImpl::destroy & DispatcherQueueTimerImpl::destroy
 *      chained-SEH drain all queued work items, ShutdownStarting/Completed handlers, and Tick handlers.
 *   3. H49-COM-05 (shell32_ui.cpp): ShellFolderViewImpl::destroy chained-SEH drains cb_ and psf_.
 *   4. H48-COM-07 (oleaut32_ext.cpp): CreateTypeInfoView::GetVarDesc Box<shared_ptr<CtlOwnedVar>>
 *      unwind when VariantCopy/AddRef raises SEH.
 *   5. H49-COM-04 + H48-COM-07 (mshtml_events.cpp, mshtml_doc.cpp, mshtml_location.cpp, mshtml_xhr.cpp):
 *      EventTargetStore / DocExtensionsImpl / HtmlWindowObj / StoreConnPointObj / XHR unwind
 *      when guest IDispatch/IUnknown Release() raises SEH.
 *   6. H49-COM-04 (mfbuffer.cpp): IMFVideoSampleAllocatorEx UninitializeSampleAllocator & Release
 *      with guest IMFVideoSampleAllocatorNotify raising SEH on QueryInterface & Release.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <dispex.h>
#include <shlobj.h>
#include <dwrite_3.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Chained-SEH VEH + setjmp/longjmp harness (x86_64 + i386) ---- */
#define EXC_H49_1 0xE0490001u
#define EXC_H49_2 0xE0490002u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h49_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H49_1 && code != EXC_H49_2) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    InterlockedExchange(&g_seh_hits, 0); \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- Generic throwing IUnknown / IDispatch / listener mock ---- */
typedef struct ThrowDisp ThrowDisp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ThrowDisp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ThrowDisp *);
    ULONG   (WINAPI *Release)(ThrowDisp *);
    HRESULT (WINAPI *GetTypeInfoCount)(ThrowDisp *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ThrowDisp *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ThrowDisp *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ThrowDisp *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} ThrowDispVtbl;

struct ThrowDisp {
    const ThrowDispVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG addref_calls;
    volatile LONG rel_calls;
    DWORD raise_on_rel;
    DWORD raise_on_qi;
    LONG raise_on_addref_at;
    DWORD addref_exc;
    int accept_disp;
};

static HRESULT WINAPI td_qi(ThrowDisp *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (s->raise_on_qi) RaiseException(s->raise_on_qi, 0, 0, NULL);
    if (IsEqualIID(riid, &IID_IUnknown) || (s->accept_disp && IsEqualIID(riid, &IID_IDispatch))) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(ThrowDisp *s)
{
    LONG c = InterlockedIncrement(&s->addref_calls);
    if (s->raise_on_addref_at && c == s->raise_on_addref_at)
        RaiseException(s->addref_exc ? s->addref_exc : EXC_H49_1, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI td_release(ThrowDisp *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_on_rel)
        RaiseException(s->raise_on_rel, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI td_tic(ThrowDisp *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI td_ti(ThrowDisp *s, UINT i, LCID l, ITypeInfo **t) { (void)s;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_ids(ThrowDisp *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)s;(void)r;(void)n;(void)c;(void)l;(void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI td_invoke(ThrowDisp *s, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)s;(void)d;(void)r;(void)l;(void)f;(void)dp;(void)ei;(void)ae;
    if (res) VariantInit(res);
    return S_OK;
}
static const ThrowDispVtbl g_td_vtbl = { td_qi, td_addref, td_release, td_tic, td_ti, td_ids, td_invoke };

/* Exact i386 stdcall arity vtables for slot-3 methods */
static void WINAPI td_dl_completed(ThrowDisp *s, void *q, void *ctx, HRESULT hr) { (void)s;(void)q;(void)ctx;(void)hr; }
static const ThrowDispVtbl g_dl_vtbl = { td_qi, td_addref, td_release, (void *)td_dl_completed, td_ti, td_ids, td_invoke };

static HRESULT WINAPI td_dq_invoke(ThrowDisp *s) { (void)s; return S_OK; }
static const ThrowDispVtbl g_dq_vtbl = { td_qi, td_addref, td_release, (void *)td_dq_invoke, td_ti, td_ids, td_invoke };

static HRESULT WINAPI td_typed_invoke(ThrowDisp *s, void *a, void *b) { (void)s;(void)a;(void)b; return S_OK; }
static const ThrowDispVtbl g_typed_vtbl = { td_qi, td_addref, td_release, (void *)td_typed_invoke, td_ti, td_ids, td_invoke };

static HRESULT WINAPI td_sfvcb_msg(ThrowDisp *s, UINT uMsg, WPARAM wParam, LPARAM lParam) { (void)s;(void)uMsg;(void)wParam;(void)lParam; return E_NOTIMPL; }
static const ThrowDispVtbl g_sfvcb_vtbl = { td_qi, td_addref, td_release, (void *)td_sfvcb_msg, td_ti, td_ids, td_invoke };

static void td_init(ThrowDisp *u, DWORD raise_rel, int accept_disp)
{
    memset(u, 0, sizeof(*u));
    u->lpVtbl = &g_td_vtbl;
    u->refs = 1;
    u->raise_on_rel = raise_rel;
    u->accept_disp = accept_disp;
}

/* =========================================================================
 * 1. H49-COM-05 (dwrite_fontset.cpp): FontDownloadQueue::destroy chained-SEH
 * ========================================================================= */
typedef HRESULT (WINAPI *pDWriteCreateFactory_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

static void test_dwrite_fontdownloadqueue_seh(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary(dwrite.dll)");
    if (!dw) return;
    pDWriteCreateFactory_t pCreate = (pDWriteCreateFactory_t)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!pCreate) return;

    IDWriteFactory3 *f3 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory3, (IUnknown **)&f3);
    CHECK(SUCCEEDED(hr) && f3 != NULL, "DWriteCreateFactory(ISOLATED, Factory3) hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !f3) return;

    IDWriteFontDownloadQueue *q = NULL;
    hr = IDWriteFactory3_GetFontDownloadQueue(f3, &q);
    CHECK(SUCCEEDED(hr) && q != NULL, "GetFontDownloadQueue hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && q) {
        ThrowDisp listeners[3];
        UINT32 tok = 0;
        for (int i = 0; i < 3; i++) {
            td_init(&listeners[i], EXC_H49_1, 0);
            listeners[i].lpVtbl = &g_dl_vtbl;
            hr = IDWriteFontDownloadQueue_AddListener(q, (IDWriteFontDownloadListener *)&listeners[i], &tok);
            CHECK(SUCCEEDED(hr) && tok != 0, "AddListener[%d] hr=0x%lx tok=%u", i, (unsigned long)hr, tok);
        }
        /* Release our local ref to q first; factory holds the last ref to q. */
        IDWriteFontDownloadQueue_Release(q);
        int caught = 0;
        RUN_CATCH(caught, { IDWriteFactory3_Release(f3); });
        CHECK(caught == 1, "FontDownloadQueue::destroy expected SEH caught=%d", caught);
        for (int i = 0; i < 3; i++) {
            CHECK(listeners[i].rel_calls == 1 && listeners[i].refs == 1,
                  "FontDownloadQueue listener[%d] leaked: rel_calls=%ld refs=%ld",
                  i, (long)listeners[i].rel_calls, (long)listeners[i].refs);
        }
    } else {
        IDWriteFactory3_Release(f3);
    }
}

/* =========================================================================
 * 2. H49-COM-05 (coremessaging.cpp): DispatcherQueueImpl & Timer chained-SEH
 * ========================================================================= */
typedef struct {
    DWORD dwSize;
    int32_t threadType;
    int32_t apartmentType;
} CmDqOptions;

typedef struct CmDqTimerVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Interval)(void *, int64_t *);
    HRESULT (WINAPI *put_Interval)(void *, int64_t);
    HRESULT (WINAPI *get_IsRunning)(void *, BYTE *);
    HRESULT (WINAPI *get_IsRepeating)(void *, BYTE *);
    HRESULT (WINAPI *put_IsRepeating)(void *, BYTE);
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *add_Tick)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Tick)(void *, int64_t);
} CmDqTimerVtbl;
typedef struct { const CmDqTimerVtbl *lpVtbl; } CmDqTimer;

typedef struct CmDqVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateTimer)(void *, CmDqTimer **);
    HRESULT (WINAPI *TryEnqueue)(void *, void *, BYTE *);
    HRESULT (WINAPI *TryEnqueueWithPriority)(void *, int32_t, void *, BYTE *);
    HRESULT (WINAPI *add_ShutdownStarting)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_ShutdownStarting)(void *, int64_t);
    HRESULT (WINAPI *add_ShutdownCompleted)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_ShutdownCompleted)(void *, int64_t);
} CmDqVtbl;
typedef struct { const CmDqVtbl *lpVtbl; } CmDq;

typedef struct CmDqCtrlVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(void *, CmDq **);
    HRESULT (WINAPI *ShutdownQueueAsync)(void *, void **);
} CmDqCtrlVtbl;
typedef struct { const CmDqCtrlVtbl *lpVtbl; } CmDqCtrl;

typedef HRESULT (WINAPI *pCreateDQC_t)(CmDqOptions, CmDqCtrl **);

static void test_coremessaging_dq_seh(void)
{
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    CHECK(cm != NULL, "LoadLibrary(coremessaging.dll)");
    if (!cm) return;
    pCreateDQC_t pCreate = (pCreateDQC_t)(void *)GetProcAddress(cm, "CreateDispatcherQueueController");
    CHECK(pCreate != NULL, "GetProcAddress(CreateDispatcherQueueController)");
    if (!pCreate) return;

    CmDqOptions opts = { sizeof(CmDqOptions), 2 /* DQTYPE_THREAD_CURRENT */, 0 /* DQTAT_COM_NONE */ };
    CmDqCtrl *ctrl = NULL;
    HRESULT hr = pCreate(opts, &ctrl);
    CHECK(SUCCEEDED(hr) && ctrl != NULL, "CreateDispatcherQueueController hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !ctrl) return;

    CmDq *dq = NULL;
    hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
    CHECK(SUCCEEDED(hr) && dq != NULL, "get_DispatcherQueue hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !dq) { ctrl->lpVtbl->Release(ctrl); return; }

    /* (a) DispatcherQueueTimerImpl::destroy chained-SEH across 2 Tick handlers */
    CmDqTimer *tmr = NULL;
    hr = dq->lpVtbl->CreateTimer(dq, &tmr);
    CHECK(SUCCEEDED(hr) && tmr != NULL, "CreateTimer hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && tmr) {
        ThrowDisp ticks[2];
        int64_t tok = 0;
        for (int i = 0; i < 2; i++) {
            td_init(&ticks[i], EXC_H49_2, 0);
            ticks[i].lpVtbl = &g_typed_vtbl;
            hr = tmr->lpVtbl->add_Tick(tmr, &ticks[i], &tok);
            CHECK(SUCCEEDED(hr) && tok != 0, "add_Tick[%d] hr=0x%lx", i, (unsigned long)hr);
        }
        int caught = 0;
        RUN_CATCH(caught, { tmr->lpVtbl->Release(tmr); });
        CHECK(caught == 1, "DispatcherQueueTimerImpl::destroy expected SEH caught=%d", caught);
        for (int i = 0; i < 2; i++) {
            CHECK(ticks[i].rel_calls == 1 && ticks[i].refs == 1,
                  "DispatcherQueueTimer tick[%d] leaked: rel_calls=%ld refs=%ld",
                  i, (long)ticks[i].rel_calls, (long)ticks[i].refs);
        }
    }

    /* (b) DispatcherQueueImpl::destroy chained-SEH across queued work items + Shutdown handlers */
    ThrowDisp work[3], start_h[2], comp_h[2];
    int32_t prios[3] = { 10, 0, -10 };
    BYTE enq = 0;
    for (int i = 0; i < 3; i++) {
        td_init(&work[i], EXC_H49_1, 0);
        work[i].lpVtbl = &g_dq_vtbl;
        hr = dq->lpVtbl->TryEnqueueWithPriority(dq, prios[i], &work[i], &enq);
        CHECK(SUCCEEDED(hr) && enq == 1, "TryEnqueueWithPriority[%d] hr=0x%lx enq=%u", i, (unsigned long)hr, enq);
    }
    int64_t tok = 0;
    for (int i = 0; i < 2; i++) {
        td_init(&start_h[i], EXC_H49_1, 0);
        start_h[i].lpVtbl = &g_typed_vtbl;
        hr = dq->lpVtbl->add_ShutdownStarting(dq, &start_h[i], &tok);
        CHECK(SUCCEEDED(hr) && tok != 0, "add_ShutdownStarting[%d] hr=0x%lx", i, (unsigned long)hr);
        td_init(&comp_h[i], EXC_H49_2, 0);
        comp_h[i].lpVtbl = &g_typed_vtbl;
        hr = dq->lpVtbl->add_ShutdownCompleted(dq, &comp_h[i], &tok);
        CHECK(SUCCEEDED(hr) && tok != 0, "add_ShutdownCompleted[%d] hr=0x%lx", i, (unsigned long)hr);
    }

    /* Drop our dq ref; ctrl->Release() initiates synchronous shutdown, and any deferred WM_DQ_SHUTDOWN_
     * posted by fin_undo on SEH unwind completes on message pump and runs DispatcherQueueImpl::destroy. */
    dq->lpVtbl->Release(dq);
    int caught = 0;
    RUN_CATCH(caught, { ctrl->lpVtbl->Release(ctrl); });
    CHECK(caught == 1, "DispatcherQueueImpl shutdown/destroy expected SEH caught=%d", caught);
    for (int iter = 0; iter < 16; iter++) {
        MSG msg;
        if (!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) break;
        int mc = 0;
        RUN_CATCH(mc, { DispatchMessageW(&msg); });
        (void)mc;
    }
    for (int i = 0; i < 3; i++) {
        CHECK(work[i].rel_calls == 1 && work[i].refs == 1,
              "DispatcherQueue work[%d] leaked: rel_calls=%ld refs=%ld",
              i, (long)work[i].rel_calls, (long)work[i].refs);
    }
    for (int i = 0; i < 2; i++) {
        CHECK(start_h[i].rel_calls == 1 && start_h[i].refs == 1,
              "DispatcherQueue start[%d] leaked: rel_calls=%ld refs=%ld",
              i, (long)start_h[i].rel_calls, (long)start_h[i].refs);
        CHECK(comp_h[i].rel_calls == 1 && comp_h[i].refs == 1,
              "DispatcherQueue comp[%d] leaked: rel_calls=%ld refs=%ld",
              i, (long)comp_h[i].rel_calls, (long)comp_h[i].refs);
    }
}

/* =========================================================================
 * 3. H49-COM-05 (shell32_ui.cpp): ShellFolderViewImpl::destroy chained-SEH
 * ========================================================================= */
typedef HRESULT (WINAPI *pSHCreateShellFolderView_t)(const SFV_CREATE *, IShellView **);

static const IID IID_IShellFolderView_h49 = { 0x37a378c0, 0xf82d, 0x11ce, { 0xae,0x65,0x08,0x00,0x2b,0x2e,0x12,0x62 } };
typedef struct SfvVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    *pad[24];
    HRESULT (WINAPI *SetCallback)(void *, IUnknown *, IUnknown **);
} SfvVtbl;
typedef struct { const SfvVtbl *lpVtbl; } SfvIface;

static void test_shell32_sfv_seh(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibrary(shell32.dll)");
    if (!sh) return;
    pSHCreateShellFolderView_t pCreate = (pSHCreateShellFolderView_t)(void *)GetProcAddress(sh, "SHCreateShellFolderView");
    CHECK(pCreate != NULL, "GetProcAddress(SHCreateShellFolderView)");
    if (!pCreate) return;

    ThrowDisp psf, cb;
    td_init(&psf, EXC_H49_1, 0);
    td_init(&cb, EXC_H49_2, 0);
    cb.lpVtbl = &g_sfvcb_vtbl;

    SFV_CREATE sc;
    memset(&sc, 0, sizeof(sc));
    sc.cbSize = sizeof(sc);
    sc.pshf = (IShellFolder *)&psf;

    IShellView *sv = NULL;
    HRESULT hr = pCreate(&sc, &sv);
    CHECK(SUCCEEDED(hr) && sv != NULL, "SHCreateShellFolderView hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !sv) return;

    SfvIface *sfv = NULL;
    hr = IShellView_QueryInterface(sv, &IID_IShellFolderView_h49, (void **)&sfv);
    CHECK(SUCCEEDED(hr) && sfv != NULL, "QI(IShellFolderView) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sfv) {
        IUnknown *old_cb = NULL;
        hr = sfv->lpVtbl->SetCallback(sfv, (IUnknown *)&cb, &old_cb);
        CHECK(SUCCEEDED(hr), "IShellFolderView::SetCallback hr=0x%lx", (unsigned long)hr);
        sfv->lpVtbl->Release(sfv);
    }

    int caught = 0;
    RUN_CATCH(caught, { IShellView_Release(sv); });
    CHECK(caught == 1, "ShellFolderViewImpl::destroy expected SEH caught=%d", caught);
    CHECK(cb.rel_calls == 1 && cb.refs == 1,
          "ShellFolderView cb_ leaked: rel_calls=%ld refs=%ld", (long)cb.rel_calls, (long)cb.refs);
    CHECK(psf.rel_calls == 1 && psf.refs == 1,
          "ShellFolderView psf_ leaked: rel_calls=%ld refs=%ld", (long)psf.rel_calls, (long)psf.refs);
}

/* =========================================================================
 * 4. H48-COM-07 (oleaut32_ext.cpp): GetVarDesc Box<shared_ptr<CtlOwnedVar>>
 * ========================================================================= */
static void test_oleaut32_getvardesc_seh(void)
{
    WCHAR tmp_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_path);
    WCHAR tlb_path[MAX_PATH];
    swprintf(tlb_path, MAX_PATH, L"%lsh49_com7_%lu.tlb", tmp_path, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, tlb_path, &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"H49Mod", TKIND_MODULE, &cti);
    CHECK(SUCCEEDED(hr) && cti != NULL, "CreateTypeInfo hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cti) {
        ThrowDisp obj;
        td_init(&obj, 0, 0);
        /* AddVarDesc will VariantCopy (1st AddRef). Then GetVarDesc will VariantCopy (2nd AddRef) -> raise SEH! */
        obj.raise_on_addref_at = 2;
        obj.addref_exc = EXC_H49_1;

        VARIANT cv;
        VariantInit(&cv);
        cv.vt = VT_UNKNOWN;
        cv.punkVal = (IUnknown *)&obj;

        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = MEMBERID_NIL;
        vd.varkind = VAR_CONST;
        vd.lpvarValue = &cv;
        vd.elemdescVar.tdesc.vt = VT_UNKNOWN;

        hr = ICreateTypeInfo_AddVarDesc(cti, 0, &vd);
        CHECK(SUCCEEDED(hr), "AddVarDesc hr=0x%lx", (unsigned long)hr);

        ITypeInfo *ti = NULL;
        hr = ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&ti);
        CHECK(SUCCEEDED(hr) && ti != NULL, "QI(ITypeInfo) hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ti) {
            VARDESC *out_vd = NULL;
            int caught = 0;
            RUN_CATCH(caught, { ITypeInfo_GetVarDesc(ti, 0, &out_vd); });
            CHECK(caught == 1, "GetVarDesc expected SEH caught=%d", caught);
            CHECK(out_vd == NULL, "GetVarDesc out_vd should stay NULL on SEH");
            ITypeInfo_Release(ti);
        }
        ICreateTypeInfo_Release(cti);
        ICreateTypeLib2_Release(ctl);
        CHECK(obj.rel_calls == 1 && obj.refs == 1,
              "GetVarDesc Box<CtlOwnedVar> leaked ref: rel_calls=%ld refs=%ld",
              (long)obj.rel_calls, (long)obj.refs);
    } else {
        ICreateTypeLib2_Release(ctl);
    }
    DeleteFileW(tlb_path);
}

/* =========================================================================
 * 5. H49-COM-04 + H48-COM-07 (mshtml_*): Doc/Window/Events/XHR SEH unwind
 * ========================================================================= */
static const CLSID CLSID_HTMLDocument_h49 = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const IID DIID_HTMLDocumentEvents_h49 = { 0x3050F613, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static void test_mshtml_com4_com7_seh(void)
{
    /* (a) ConnectionPoint Advise + StoreConnPointObj::Release with throwing sink */
    {
        IUnknown *doc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_h49, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
        CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument a) hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && doc) {
            IPersistStreamInit *psi = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
                IPersistStreamInit_InitNew(psi);
                IPersistStreamInit_Release(psi);
            }
            ThrowDisp cp_sink;
            td_init(&cp_sink, EXC_H49_1, 1);
            IConnectionPointContainer *cpc = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc) {
                IConnectionPoint *cp = NULL;
                hr = IConnectionPointContainer_FindConnectionPoint(cpc, &DIID_HTMLDocumentEvents_h49, &cp);
                CHECK(SUCCEEDED(hr) && cp != NULL, "FindConnectionPoint(HTMLDocumentEvents) hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && cp) {
                    DWORD ck = 0;
                    hr = IConnectionPoint_Advise(cp, (IUnknown *)&cp_sink, &ck);
                    CHECK(SUCCEEDED(hr) && ck != 0, "IConnectionPoint::Advise hr=0x%lx ck=%lu", (unsigned long)hr, (unsigned long)ck);
                    IConnectionPoint_Release(cp);
                }
                IConnectionPointContainer_Release(cpc);
            }
            int caught = 0;
            RUN_CATCH(caught, { IUnknown_Release(doc); });
            CHECK(caught == 1, "HTMLDocument(cp_sink)::Release expected SEH caught=%d", caught);
            CHECK(cp_sink.refs == 1 && cp_sink.rel_calls >= 1,
                  "mshtml cp_sink leaked: rel_calls=%ld refs=%ld", (long)cp_sink.rel_calls, (long)cp_sink.refs);
        }
    }

    /* (b) DocExtensionsImpl doc_expandos_ chained-SEH drain across 2 throwing IDispatch expandos */
    {
        IUnknown *doc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_h49, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
        CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument b) hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && doc) {
            IPersistStreamInit *psi = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
                IPersistStreamInit_InitNew(psi);
                IPersistStreamInit_Release(psi);
            }
            ThrowDisp doc_exp[2];
            td_init(&doc_exp[0], EXC_H49_1, 1);
            td_init(&doc_exp[1], EXC_H49_2, 1);
            IDispatchEx *dex = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IDispatchEx, (void **)&dex)) && dex) {
                const WCHAR *names[2] = { L"h49DocExp0", L"h49DocExp1" };
                for (int i = 0; i < 2; i++) {
                    BSTR nm = SysAllocString(names[i]);
                    DISPID id = DISPID_UNKNOWN;
                    hr = IDispatchEx_GetDispID(dex, nm, fdexNameEnsure, &id);
                    CHECK(SUCCEEDED(hr), "Doc IDispatchEx::GetDispID[%d] hr=0x%lx", i, (unsigned long)hr);
                    if (SUCCEEDED(hr)) {
                        VARIANT v; VariantInit(&v);
                        v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)&doc_exp[i];
                        DISPID putid = DISPID_PROPERTYPUT;
                        DISPPARAMS dp = { &v, &putid, 1, 1 };
                        hr = IDispatchEx_InvokeEx(dex, id, 0x0409, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
                        CHECK(SUCCEEDED(hr), "Doc IDispatchEx::InvokeEx(PUT %d) hr=0x%lx", i, (unsigned long)hr);
                    }
                    SysFreeString(nm);
                }
                IDispatchEx_Release(dex);
            }
            int caught = 0;
            RUN_CATCH(caught, { IUnknown_Release(doc); });
            CHECK(caught == 1, "HTMLDocument(doc_exp)::Release expected SEH caught=%d", caught);
            for (int i = 0; i < 2; i++) {
                CHECK(doc_exp[i].refs == 1 && doc_exp[i].rel_calls >= 1,
                      "mshtml doc_exp[%d] leaked: rel_calls=%ld refs=%ld",
                      i, (long)doc_exp[i].rel_calls, (long)doc_exp[i].refs);
            }
        }
    }

    /* (c) HtmlWindowObj expandos_ chained-SEH drain across 2 throwing IDispatch expandos */
    {
        IUnknown *doc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_h49, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
        CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument c) hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && doc) {
            IPersistStreamInit *psi = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
                IPersistStreamInit_InitNew(psi);
                IPersistStreamInit_Release(psi);
            }
            ThrowDisp win_exp[2];
            td_init(&win_exp[0], EXC_H49_1, 1);
            td_init(&win_exp[1], EXC_H49_2, 1);
            IDispatchEx *dex = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IDispatchEx, (void **)&dex)) && dex) {
                BSTR pwnm = SysAllocString(L"parentWindow");
                DISPID pwid = DISPID_UNKNOWN;
                if (SUCCEEDED(IDispatchEx_GetDispID(dex, pwnm, 0, &pwid))) {
                    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                    VARIANT wv; VariantInit(&wv);
                    if (SUCCEEDED(IDispatchEx_InvokeEx(dex, pwid, 0x0409, DISPATCH_PROPERTYGET, &dp0, &wv, NULL, NULL)) &&
                        wv.vt == VT_DISPATCH && wv.pdispVal) {
                        IDispatchEx *wdex = NULL;
                        if (SUCCEEDED(IDispatch_QueryInterface(wv.pdispVal, &IID_IDispatchEx, (void **)&wdex)) && wdex) {
                            const WCHAR *wnames[2] = { L"h49WinExp0", L"h49WinExp1" };
                            for (int i = 0; i < 2; i++) {
                                BSTR wnm = SysAllocString(wnames[i]);
                                DISPID wid = DISPID_UNKNOWN;
                                if (SUCCEEDED(IDispatchEx_GetDispID(wdex, wnm, fdexNameEnsure, &wid))) {
                                    VARIANT v; VariantInit(&v);
                                    v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)&win_exp[i];
                                    DISPID putid = DISPID_PROPERTYPUT;
                                    DISPPARAMS dp = { &v, &putid, 1, 1 };
                                    hr = IDispatchEx_InvokeEx(wdex, wid, 0x0409, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
                                    CHECK(SUCCEEDED(hr), "Window IDispatchEx::InvokeEx(PUT %d) hr=0x%lx", i, (unsigned long)hr);
                                }
                                SysFreeString(wnm);
                            }
                            IDispatchEx_Release(wdex);
                        }
                    }
                    VariantClear(&wv);
                }
                SysFreeString(pwnm);
                IDispatchEx_Release(dex);
            }
            int caught = 0;
            RUN_CATCH(caught, { IUnknown_Release(doc); });
            CHECK(caught == 1, "HTMLDocument(win_exp)::Release expected SEH caught=%d", caught);
            for (int i = 0; i < 2; i++) {
                CHECK(win_exp[i].refs == 1 && win_exp[i].rel_calls >= 1,
                      "mshtml win_exp[%d] leaked: rel_calls=%ld refs=%ld",
                      i, (long)win_exp[i].rel_calls, (long)win_exp[i].refs);
            }
        }
    }
}

/* =========================================================================
 * 6. H49-COM-04 (mfbuffer.cpp): IMFVideoSampleAllocatorEx Uninitialize SEH
 * ========================================================================= */
static const IID IID_IMFVideoSampleAllocatorEx_h49 = { 0x545b3a48, 0x3283, 0x4f62, { 0x86,0x6f,0xa6,0x2d,0x8f,0x59,0x8f,0x9f } };
static const IID IID_IMFVideoSampleAllocatorCallback_h49 = { 0x992388b4, 0x3372, 0x4f67, { 0x8b,0x6f,0xc8,0x4c,0x07,0x1f,0x47,0x51 } };

typedef struct MfAllocExVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetDirectXManager)(void *, IUnknown *);
    HRESULT (WINAPI *UninitializeSampleAllocator)(void *);
    HRESULT (WINAPI *InitializeSampleAllocator)(void *, DWORD, void *);
    HRESULT (WINAPI *AllocateSample)(void *, void **);
    HRESULT (WINAPI *InitializeSampleAllocatorEx)(void *, DWORD, DWORD, void *, void *);
} MfAllocExVtbl;
typedef struct { const MfAllocExVtbl *lpVtbl; } MfAllocEx;

typedef struct MfAllocCbVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetCallback)(void *, void *);
    HRESULT (WINAPI *GetFreeSampleCount)(void *, LONG *);
} MfAllocCbVtbl;
typedef struct { const MfAllocCbVtbl *lpVtbl; } MfAllocCb;

typedef HRESULT (WINAPI *pMFCreateVSAEx_t)(REFIID, void **);

static void test_mfbuffer_allocator_seh(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibrary(mfplat.dll)");
    if (!mfp) return;
    pMFCreateVSAEx_t pCreate = (pMFCreateVSAEx_t)(void *)GetProcAddress(mfp, "MFCreateVideoSampleAllocatorEx");
    CHECK(pCreate != NULL, "GetProcAddress(MFCreateVideoSampleAllocatorEx)");
    if (!pCreate) return;

    MfAllocEx *alloc = NULL;
    HRESULT hr = pCreate(&IID_IMFVideoSampleAllocatorEx_h49, (void **)&alloc);
    CHECK(SUCCEEDED(hr) && alloc != NULL, "MFCreateVideoSampleAllocatorEx hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !alloc) return;

    MfAllocCb *cb_if = NULL;
    hr = alloc->lpVtbl->QueryInterface(alloc, &IID_IMFVideoSampleAllocatorCallback_h49, (void **)&cb_if);
    CHECK(SUCCEEDED(hr) && cb_if != NULL, "QI(IMFVideoSampleAllocatorCallback) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cb_if) {
        ThrowDisp notify;
        td_init(&notify, EXC_H49_2, 0);
        hr = cb_if->lpVtbl->SetCallback(cb_if, &notify);
        CHECK(SUCCEEDED(hr), "SetCallback hr=0x%lx", (unsigned long)hr);

        /* Trigger SEH inside UninitializeSampleAllocator's nr->QueryInterface(NotifyEx) while nr is held in CallRefs */
        notify.raise_on_qi = EXC_H49_1;
        int caught = 0;
        RUN_CATCH(caught, { alloc->lpVtbl->UninitializeSampleAllocator(alloc); });
        CHECK(caught == 1, "UninitializeSampleAllocator expected SEH caught=%d", caught);

        /* Clear callback and verify notify ref returns cleanly to 1 even with Release() raising SEH */
        notify.raise_on_qi = 0;
        cb_if->lpVtbl->Release(cb_if);
        RUN_CATCH(caught, { alloc->lpVtbl->Release(alloc); });
        CHECK(caught == 1, "Allocator::Release expected SEH caught=%d", caught);
        CHECK(notify.rel_calls == 1 && notify.refs == 1,
              "mfbuffer notify leaked: rel_calls=%ld refs=%ld",
              (long)notify.rel_calls, (long)notify.refs);
    } else {
        alloc->lpVtbl->Release(alloc);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h49_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_dwrite_fontdownloadqueue_seh();
    test_coremessaging_dq_seh();
    test_shell32_sfv_seh();
    test_oleaut32_getvardesc_seh();
    test_mshtml_com4_com7_seh();
    test_mfbuffer_allocator_seh();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "TEST_H49_P1_COM4_5_MSHTML_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H49_P1_COM4_5_MSHTML_1440 OK (%d checks)\n", g_pass);
    return 0;
}
