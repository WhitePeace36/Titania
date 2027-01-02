/*
 * Regression test for remaining Hunt-14 sibling scan findings (h14-p114-sib-rem):
 *   - SIB-H14B-1:  non-LAA i386 DispatchMessageW GuestScratch in combase, comdlg, coremessaging, oledrag
 *   - SIB-H14B-10: non-LAA i386 GetMonitorInfoW GuestScratch in GraphicsCaptureItemInterop::CreateForMonitor
 *   - SIB-H14D-1:  ntdll!RtlTlsAlloc / RtlTlsFree / RtlTlsSetValue preserve TEB LastError
 *   - SIB-H14D-8:  ntdll!NtRaiseHardError preserves TEB LastError across MessageBoxTimeoutW
 *   - SIB-H14D-9:  ntdll!RtlDestroyProcessParameters & nt_heap_alloc (RtlAllocateAndInitializeSidEx) preserve TEB LastError
 *   - SIB-H14A-4:  at_end=true UnwindUndo plain-lock teardown on TerminateThread (CoreMessaging drain_undo)
 *   - SIB-P6-14:   non-throwing UMS list/context & BoundaryDescriptor allocs in ntdll
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL: " fmt "\n", ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_;

static const WCHAR g_wnd_cls[] = L"TitaniaH14SibRemWnd";
static volatile LONG g_modal_hits = 0;
static volatile LONG g_dq_hits = 0;
static volatile LONG g_browse_hits = 0;
static volatile LONG g_drag_hits = 0;
static HWND g_main_hwnd = NULL;

static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 1) {
        InterlockedIncrement(&g_modal_hits);
        return 1;
    }
    if (msg == WM_APP + 2) {
        InterlockedIncrement(&g_dq_hits);
        if (lp) SetEvent((HANDLE)(uintptr_t)lp);
        if (wp == 1) DestroyWindow(hwnd);
        return 1;
    }
    if (msg == WM_APP + 3) {
        InterlockedIncrement(&g_browse_hits);
        return 1;
    }
    if (msg == WM_APP + 4) {
        InterlockedIncrement(&g_drag_hits);
        return 1;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* ---- 1. SIB-H14B-1: combase!InternalOleModalLoopBlockFn ---- */

static void test_combase_modal_loop(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (!cb) return;
    typedef HRESULT (WINAPI *fn_t)(void);
    fn_t fn = (fn_t)(void *)GetProcAddress(cb, "InternalOleModalLoopBlockFn");
    CHECK(fn != NULL, "GetProcAddress(InternalOleModalLoopBlockFn)");
    if (!fn) return;

    g_modal_hits = 0;
    CHECK(PostMessageW(g_main_hwnd, WM_APP + 1, 0, 0), "PostMessageW for combase modal loop");
    HRESULT hr = fn();
    CHECK(hr == S_OK, "InternalOleModalLoopBlockFn hr=0x%08lx", (unsigned long)hr);
    CHECK(g_modal_hits == 1, "InternalOleModalLoopBlockFn dispatched msg (got %ld)", (long)g_modal_hits);
}

/* ---- 2. SIB-H14B-1 + SIB-H14A-4: CoreMessaging DispatcherQueue ---- */

typedef struct {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} DQ_OPTIONS_;

typedef struct IDqHandler_ IDqHandler_;
typedef struct {
    HRESULT (WINAPI *QI)(IDqHandler_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDqHandler_ *);
    ULONG   (WINAPI *Release)(IDqHandler_ *);
    HRESULT (WINAPI *Invoke)(IDqHandler_ *);
} IDqHandlerVtbl_;
struct IDqHandler_ {
    const IDqHandlerVtbl_ *lpVtbl;
    LONG refs;
    int mode; /* 0 = create window & post WM_APP+2, 1 = expose thread & block */
    HANDLE ev_done;
    HANDLE ev_ready;
    HANDLE thread_dup;
};

static HRESULT WINAPI dq_h_qi(IDqHandler_ *s, const GUID *riid, void **ppv)
{
    (void)riid;
    InterlockedIncrement(&s->refs);
    *ppv = s;
    return S_OK;
}
static ULONG WINAPI dq_h_addref(IDqHandler_ *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dq_h_release(IDqHandler_ *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI dq_h_invoke(IDqHandler_ *s)
{
    if (s->mode == 0) {
        HWND w = CreateWindowExW(0, g_wnd_cls, L"dq", 0, 0, 0, 0, 0, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (w) PostMessageW(w, WM_APP + 2, 1, (LPARAM)(uintptr_t)s->ev_done);
        return S_OK;
    }
    HANDLE dup = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                    GetCurrentProcess(), &dup, THREAD_TERMINATE | SYNCHRONIZE, FALSE, 0);
    s->thread_dup = dup;
    SetEvent(s->ev_ready);
    Sleep(30000);
    return S_OK;
}
static const IDqHandlerVtbl_ g_dq_h_vtbl = { dq_h_qi, dq_h_addref, dq_h_release, dq_h_invoke };

typedef struct IDq_ IDq_;
typedef struct {
    HRESULT (WINAPI *QI)(IDq_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDq_ *);
    ULONG   (WINAPI *Release)(IDq_ *);
    HRESULT (WINAPI *GetIids)(IDq_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDq_ *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IDq_ *, int *);
    HRESULT (WINAPI *CreateTimer)(IDq_ *, void **);
    HRESULT (WINAPI *TryEnqueue)(IDq_ *, IDqHandler_ *, BYTE *);
} IDqVtbl_;
struct IDq_ { const IDqVtbl_ *lpVtbl; };

typedef struct IDqCtrl_ IDqCtrl_;
typedef struct {
    HRESULT (WINAPI *QI)(IDqCtrl_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDqCtrl_ *);
    ULONG   (WINAPI *Release)(IDqCtrl_ *);
    HRESULT (WINAPI *GetIids)(IDqCtrl_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDqCtrl_ *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IDqCtrl_ *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(IDqCtrl_ *, IDq_ **);
    HRESULT (WINAPI *ShutdownQueueAsync)(IDqCtrl_ *, IUnknown **);
} IDqCtrlVtbl_;
struct IDqCtrl_ { const IDqCtrlVtbl_ *lpVtbl; };

static void test_coremessaging_dq(void)
{
    HMODULE cm = LoadLibraryA("CoreMessaging.dll");
    CHECK(cm != NULL, "LoadLibrary(CoreMessaging.dll)");
    if (!cm) return;
    typedef HRESULT (WINAPI *cdqc_t)(DQ_OPTIONS_, IDqCtrl_ **);
    cdqc_t cdqc = (cdqc_t)(void *)GetProcAddress(cm, "CreateDispatcherQueueController");
    CHECK(cdqc != NULL, "GetProcAddress(CreateDispatcherQueueController)");
    if (!cdqc) return;

    /* Part A: SIB-H14B-1 DispatchMessageW on non-LAA i386 */
    DQ_OPTIONS_ opts = { sizeof(opts), 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
    IDqCtrl_ *ctrl = NULL;
    HRESULT hr = cdqc(opts, &ctrl);
    CHECK(SUCCEEDED(hr) && ctrl != NULL, "CreateDispatcherQueueController hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ctrl) {
        IDq_ *dq = NULL;
        hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
        CHECK(SUCCEEDED(hr) && dq != NULL, "get_DispatcherQueue hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && dq) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            IDqHandler_ h = { &g_dq_h_vtbl, 1, 0, ev, NULL, NULL };
            BYTE enq = 0;
            g_dq_hits = 0;
            hr = dq->lpVtbl->TryEnqueue(dq, &h, &enq);
            CHECK(SUCCEEDED(hr) && enq, "TryEnqueue hr=0x%08lx enq=%u", (unsigned long)hr, (unsigned)enq);
            DWORD wr = WaitForSingleObject(ev, 1500);
            CHECK(wr == WAIT_OBJECT_0 && g_dq_hits == 1,
                  "CoreMessaging DQ DispatchMessageW wr=%lu hits=%ld", (unsigned long)wr, (long)g_dq_hits);
            CloseHandle(ev);
            dq->lpVtbl->Release(dq);
        }
        IUnknown *op = NULL;
        ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &op);
        if (op) op->lpVtbl->Release(op);
        ctrl->lpVtbl->Release(ctrl);
    }

    /* Part B: SIB-H14A-4 TerminateThread inside drain_work_items exercises plain-lock drain_undo */
    IDqCtrl_ *ctrl2 = NULL;
    hr = cdqc(opts, &ctrl2);
    CHECK(SUCCEEDED(hr) && ctrl2 != NULL, "CreateDispatcherQueueController #2 hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ctrl2) {
        IDq_ *dq2 = NULL;
        hr = ctrl2->lpVtbl->get_DispatcherQueue(ctrl2, &dq2);
        if (SUCCEEDED(hr) && dq2) {
            HANDLE ev_r = CreateEventW(NULL, TRUE, FALSE, NULL);
            IDqHandler_ h2 = { &g_dq_h_vtbl, 1, 1, NULL, ev_r, NULL };
            BYTE enq = 0;
            dq2->lpVtbl->TryEnqueue(dq2, &h2, &enq);
            DWORD wr = WaitForSingleObject(ev_r, 1500);
            CHECK(wr == WAIT_OBJECT_0 && h2.thread_dup != NULL, "DQ worker entered handler wr=%lu", (unsigned long)wr);
            if (h2.thread_dup) {
                CHECK(TerminateThread(h2.thread_dup, 0x42), "TerminateThread DQ worker");
                DWORD tw = WaitForSingleObject(h2.thread_dup, 1500);
                CHECK(tw == WAIT_OBJECT_0, "DQ worker terminated cleanly tw=%lu", (unsigned long)tw);
                CloseHandle(h2.thread_dup);
            }
            CloseHandle(ev_r);
            dq2->lpVtbl->Release(dq2);
        }
        ctrl2->lpVtbl->Release(ctrl2);
    }
}

/* ---- 3. SIB-H14B-1: comdlg SHBrowseForFolderW modal loop ---- */

static int CALLBACK browse_cb(HWND hwnd, UINT msg, LPARAM lp, LPARAM data)
{
    (void)lp;
    (void)data;
    if (msg == BFFM_INITIALIZED) {
        PostMessageW(g_main_hwnd, WM_APP + 3, 0, 0);
        PostMessageW(hwnd, WM_COMMAND, IDOK, 0);
    }
    return 0;
}

static void test_comdlg_browse_loop(void)
{
    BROWSEINFOW bi;
    memset(&bi, 0, sizeof(bi));
    bi.lpszTitle = L"SibRemTest";
    bi.lpfn = browse_cb;
    g_browse_hits = 0;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    CHECK(pidl != NULL, "SHBrowseForFolderW returned non-NULL PIDL via IDOK");
    CHECK(g_browse_hits == 1, "SHBrowseForFolderW modal loop dispatched WM_APP+3 (got %ld)", (long)g_browse_hits);
    if (pidl) CoTaskMemFree(pidl);
}

/* ---- 4. SIB-H14B-1: oledrag DoDragDrop modal loop ---- */

typedef struct MiniDataObj_ MiniDataObj_;
typedef struct {
    HRESULT (WINAPI *QI)(MiniDataObj_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MiniDataObj_ *);
    ULONG   (WINAPI *Release)(MiniDataObj_ *);
    HRESULT (WINAPI *GetData)(MiniDataObj_ *, void *, void *);
    HRESULT (WINAPI *GetDataHere)(MiniDataObj_ *, void *, void *);
    HRESULT (WINAPI *QueryGetData)(MiniDataObj_ *, void *);
    HRESULT (WINAPI *GetCanonicalFormatEtc)(MiniDataObj_ *, void *, void *);
    HRESULT (WINAPI *SetData)(MiniDataObj_ *, void *, void *, BOOL);
    HRESULT (WINAPI *EnumFormatEtc)(MiniDataObj_ *, DWORD, void **);
    HRESULT (WINAPI *DAdvise)(MiniDataObj_ *, void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *DUnadvise)(MiniDataObj_ *, DWORD);
    HRESULT (WINAPI *EnumDAdvise)(MiniDataObj_ *, void **);
} MiniDataObjVtbl_;
struct MiniDataObj_ { const MiniDataObjVtbl_ *lpVtbl; LONG refs; };

static HRESULT WINAPI mdo_qi(MiniDataObj_ *s, REFIID riid, void **ppv)
{
    (void)riid;
    s->refs++;
    *ppv = s;
    return S_OK;
}
static ULONG WINAPI mdo_addref(MiniDataObj_ *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mdo_release(MiniDataObj_ *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mdo_e_notimpl2(MiniDataObj_ *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mdo_e_notimpl1(MiniDataObj_ *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mdo_setdata(MiniDataObj_ *s, void *a, void *b, BOOL c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enumfmt(MiniDataObj_ *s, DWORD d, void **o) { (void)s; (void)d; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdo_dadv(MiniDataObj_ *s, void *a, DWORD b, void *c, DWORD *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mdo_dunadv(MiniDataObj_ *s, DWORD a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enumdadv(MiniDataObj_ *s, void **a) { (void)s; if (a) *a = NULL; return E_NOTIMPL; }
static const MiniDataObjVtbl_ g_mdo_vtbl = {
    mdo_qi, mdo_addref, mdo_release,
    mdo_e_notimpl2, mdo_e_notimpl2, mdo_e_notimpl1, mdo_e_notimpl2,
    mdo_setdata, mdo_enumfmt, mdo_dadv, mdo_dunadv, mdo_enumdadv
};

typedef struct MiniDropSrc_ MiniDropSrc_;
typedef struct {
    HRESULT (WINAPI *QI)(MiniDropSrc_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MiniDropSrc_ *);
    ULONG   (WINAPI *Release)(MiniDropSrc_ *);
    HRESULT (WINAPI *QueryContinueDrag)(MiniDropSrc_ *, BOOL, DWORD);
    HRESULT (WINAPI *GiveFeedback)(MiniDropSrc_ *, DWORD);
} MiniDropSrcVtbl_;
struct MiniDropSrc_ { const MiniDropSrcVtbl_ *lpVtbl; LONG refs; int step; };

static HRESULT WINAPI mds_qi(MiniDropSrc_ *s, REFIID riid, void **ppv)
{
    (void)riid;
    s->refs++;
    *ppv = s;
    return S_OK;
}
static ULONG WINAPI mds_addref(MiniDropSrc_ *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mds_release(MiniDropSrc_ *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mds_qcd(MiniDropSrc_ *s, BOOL esc, DWORD grf)
{
    (void)esc;
    (void)grf;
    if (s->step++ == 0) {
        PostMessageW(g_main_hwnd, WM_APP + 4, 0, 0);
        return S_OK;
    }
    return DRAGDROP_S_CANCEL;
}
static HRESULT WINAPI mds_gf(MiniDropSrc_ *s, DWORD eff) { (void)s; (void)eff; return DRAGDROP_S_USEDEFAULTCURSORS; }
static const MiniDropSrcVtbl_ g_mds_vtbl = { mds_qi, mds_addref, mds_release, mds_qcd, mds_gf };

static void test_oledrag_loop(void)
{
    typedef HRESULT (WINAPI *ddd_t)(void *, void *, DWORD, DWORD *);
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32.dll)");
    if (!ole) return;
    ddd_t pDoDragDrop = (ddd_t)(void *)GetProcAddress(ole, "DoDragDrop");
    CHECK(pDoDragDrop != NULL, "GetProcAddress(DoDragDrop)");
    if (!pDoDragDrop) return;

    MiniDataObj_ obj = { &g_mdo_vtbl, 1 };
    MiniDropSrc_ src = { &g_mds_vtbl, 1, 0 };
    DWORD eff = 0;
    g_drag_hits = 0;
    HRESULT hr = pDoDragDrop(&obj, &src, DROPEFFECT_COPY, &eff);
    CHECK(hr == DRAGDROP_S_CANCEL, "DoDragDrop hr=0x%08lx", (unsigned long)hr);
    CHECK(g_drag_hits == 1, "DoDragDrop modal loop dispatched WM_APP+4 (got %ld)", (long)g_drag_hits);
}

/* ---- 5. SIB-H14B-10: GraphicsCaptureItemInterop::CreateForMonitor ---- */

static const GUID IID_IGraphicsCaptureItemInterop_t =
    { 0x3628e81b, 0x3cac, 0x4c60, { 0xb7,0xf4, 0x23,0xce,0x0e,0x0c,0x33,0x56 } };
static const GUID IID_IGraphicsCaptureItem_t =
    { 0x79c3f95b, 0x31f7, 0x4ec2, { 0xa4,0x64, 0x63,0x2e,0xf5,0xd3,0x07,0x60 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateForWindow)(void *, HWND, const GUID *, void **);
    HRESULT (WINAPI *CreateForMonitor)(void *, HMONITOR, const GUID *, void **);
} WgcInteropVtbl_;
typedef struct { const WgcInteropVtbl_ *lpVtbl; } WgcInterop_;

static void test_wgc_create_for_monitor(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    if (!cb) return;
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *wds_t)(void *);
    typedef HRESULT (WINAPI *rgaf_t)(void *, const GUID *, void **);
    wcs_t pWcs = (wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    wds_t pWds = (wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    rgaf_t pRgaf = (rgaf_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(pWcs && pWds && pRgaf, "combase WinRT exports present");
    if (!pWcs || !pWds || !pRgaf) return;

    const WCHAR cls[] = L"Windows.Graphics.Capture.GraphicsCaptureItem";
    void *hstr = NULL;
    HRESULT hr = pWcs(cls, (UINT32)(sizeof(cls) / sizeof(cls[0]) - 1), &hstr);
    CHECK(SUCCEEDED(hr) && hstr != NULL, "WindowsCreateString hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !hstr) return;

    WgcInterop_ *interop = NULL;
    hr = pRgaf(hstr, &IID_IGraphicsCaptureItemInterop_t, (void **)&interop);
    pWds(hstr);
    CHECK(SUCCEEDED(hr) && interop != NULL, "RoGetActivationFactory WGC interop hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !interop) return;

    POINT pt = { 0, 0 };
    HMONITOR mon = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    CHECK(mon != NULL, "MonitorFromPoint returned non-NULL");
    if (mon) {
        IUnknown *item = NULL;
        hr = interop->lpVtbl->CreateForMonitor(interop, mon, &IID_IGraphicsCaptureItem_t, (void **)&item);
        CHECK(SUCCEEDED(hr) && item != NULL, "CreateForMonitor hr=0x%08lx", (unsigned long)hr);
        if (item) item->lpVtbl->Release(item);
    }
    interop->lpVtbl->Release(interop);
}

/* ---- 6..10. SIB-H14D-1 / D-8 / D-9 & SIB-P6-14: ntdll LastError & allocs ---- */

static void test_ntdll_last_error_and_allocs(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll)");
    if (!nt) return;

    /* SIB-H14D-1: RtlTlsAlloc / RtlTlsFree / RtlTlsSetValue */
    typedef LONG    (WINAPI *rtl_tls_alloc_t)(ULONG *);
    typedef BOOLEAN (WINAPI *rtl_tls_free_t)(ULONG);
    typedef BOOLEAN (WINAPI *rtl_tls_set_t)(ULONG, void *);
    rtl_tls_alloc_t pTlsAlloc = (rtl_tls_alloc_t)(void *)GetProcAddress(nt, "RtlTlsAlloc");
    rtl_tls_free_t  pTlsFree  = (rtl_tls_free_t)(void *)GetProcAddress(nt, "RtlTlsFree");
    rtl_tls_set_t   pTlsSet   = (rtl_tls_set_t)(void *)GetProcAddress(nt, "RtlTlsSetValue");
    CHECK(pTlsAlloc && pTlsFree && pTlsSet, "ntdll RtlTls* exports present");
    if (pTlsAlloc && pTlsFree && pTlsSet) {
        SetLastError(0x13572468u);
        BOOLEAN r = pTlsFree(0xDEAD1234u);
        CHECK(!r, "RtlTlsFree(invalid) returned FALSE");
        CHECK(GetLastError() == 0x13572468u, "RtlTlsFree preserved LastError (got 0x%lx)", (unsigned long)GetLastError());

        SetLastError(0x13572469u);
        r = pTlsSet(0xDEAD1234u, (void *)1);
        CHECK(!r, "RtlTlsSetValue(invalid) returned FALSE");
        CHECK(GetLastError() == 0x13572469u, "RtlTlsSetValue preserved LastError (got 0x%lx)", (unsigned long)GetLastError());

        SetLastError(0x1357246Au);
        ULONG idx = 0xFFFFFFFFu;
        LONG ast = pTlsAlloc(&idx);
        CHECK(ast == 0 && idx != 0xFFFFFFFFu, "RtlTlsAlloc succeeded (st=0x%lx idx=%lu)", (unsigned long)ast, (unsigned long)idx);
        CHECK(GetLastError() == 0x1357246Au, "RtlTlsAlloc preserved LastError (got 0x%lx)", (unsigned long)GetLastError());
        if (ast == 0 && idx != 0xFFFFFFFFu) {
            SetLastError(0x1357246Bu);
            CHECK(pTlsSet(idx, (void *)(uintptr_t)0x55), "RtlTlsSetValue(valid)");
            CHECK(GetLastError() == 0x1357246Bu, "RtlTlsSetValue(valid) preserved LastError");
            SetLastError(0x1357246Cu);
            CHECK(pTlsFree(idx), "RtlTlsFree(valid)");
            CHECK(GetLastError() == 0x1357246Cu, "RtlTlsFree(valid) preserved LastError");
        }
    }

    /* SIB-H14D-9: RtlDestroyProcessParameters */
    typedef NTSTATUS (WINAPI *rdpp_t)(void *);
    rdpp_t pRdpp = (rdpp_t)(void *)GetProcAddress(nt, "RtlDestroyProcessParameters");
    CHECK(pRdpp != NULL, "GetProcAddress(RtlDestroyProcessParameters)");
    if (pRdpp) {
        char bogus[64];
        memset(bogus, 0, sizeof(bogus));
        SetLastError(0x24681357u);
        pRdpp(bogus);
        CHECK(GetLastError() == 0x24681357u,
              "RtlDestroyProcessParameters preserved LastError (got 0x%lx)", (unsigned long)GetLastError());
    }

    /* SIB-H14D-8: NtRaiseHardError across MessageBoxTimeoutW */
    typedef NTSTATUS (WINAPI *nrhe_t)(NTSTATUS, ULONG, ULONG, ULONG_PTR *, ULONG, ULONG *);
    nrhe_t pNrhe = (nrhe_t)(void *)GetProcAddress(nt, "NtRaiseHardError");
    CHECK(pNrhe != NULL, "GetProcAddress(NtRaiseHardError)");
    if (pNrhe) {
        UINT old_em = SetErrorMode(0);
        WCHAR txt[] = L"T";
        WCHAR cap[] = L"C";
        USTR_ u_txt = { 2, 4, txt };
        USTR_ u_cap = { 2, 4, cap };
        ULONG_PTR params[4] = { (ULONG_PTR)&u_txt, (ULONG_PTR)&u_cap, 0 /* MB_OK */, 1 /* 1ms timeout */ };
        ULONG resp = 0;
        SetLastError(0x35792468u);
        NTSTATUS st = pNrhe((NTSTATUS)0x50000018u /* STATUS_SERVICE_NOTIFICATION | HARDERROR_OVERRIDE_ERRORMODE */,
                            4, 3, params, 0, &resp);
        DWORD le = GetLastError();
        SetErrorMode(old_em);
        CHECK(st == 0, "NtRaiseHardError st=0x%08lx", (unsigned long)st);
        CHECK(le == 0x35792468u, "NtRaiseHardError preserved LastError (got 0x%lx)", (unsigned long)le);
    }

    /* SIB-H14D-9: nt_heap_alloc via RtlAllocateAndInitializeSidEx */
    typedef NTSTATUS (WINAPI *raasx_t)(SID_IDENTIFIER_AUTHORITY *, UCHAR, DWORD *, void **);
    typedef void *(WINAPI *rfs_t)(void *);
    raasx_t pRaasx = (raasx_t)(void *)GetProcAddress(nt, "RtlAllocateAndInitializeSidEx");
    rfs_t pRfs = (rfs_t)(void *)GetProcAddress(nt, "RtlFreeSid");
    if (pRaasx && pRfs) {
        SID_IDENTIFIER_AUTHORITY auth = { { 0, 0, 0, 0, 0, 5 } };
        DWORD subs[2] = { 32, 544 };
        void *sid = NULL;
        SetLastError(0x46801357u);
        NTSTATUS st = pRaasx(&auth, 2, subs, &sid);
        CHECK(st == 0 && sid != NULL, "RtlAllocateAndInitializeSidEx st=0x%08lx", (unsigned long)st);
        CHECK(GetLastError() == 0x46801357u, "RtlAllocateAndInitializeSidEx preserved LastError (got 0x%lx)", (unsigned long)GetLastError());
        if (sid) pRfs(sid);
    }

    /* SIB-P6-14: UMS list/context & BoundaryDescriptor create/delete */
    typedef NTSTATUS (WINAPI *c_ums_t)(void **);
    typedef NTSTATUS (WINAPI *d_ums_t)(void *);
    c_ums_t pCul = (c_ums_t)(void *)GetProcAddress(nt, "RtlCreateUmsCompletionList");
    d_ums_t pDul = (d_ums_t)(void *)GetProcAddress(nt, "RtlDeleteUmsCompletionList");
    c_ums_t pCuc = (c_ums_t)(void *)GetProcAddress(nt, "RtlCreateUmsThreadContext");
    d_ums_t pDuc = (d_ums_t)(void *)GetProcAddress(nt, "RtlDeleteUmsThreadContext");
    if (pCul && pDul && pCuc && pDuc) {
        void *ul = NULL, *uc = NULL;
        CHECK(pCul(&ul) == 0 && ul != NULL, "RtlCreateUmsCompletionList");
        CHECK(pDul(ul) == 0, "RtlDeleteUmsCompletionList");
        CHECK(pCuc(&uc) == 0 && uc != NULL, "RtlCreateUmsThreadContext");
        CHECK(pDuc(uc) == 0, "RtlDeleteUmsThreadContext");
    }

    typedef void *(WINAPI *cbd_t)(const USTR_ *, ULONG);
    typedef void  (WINAPI *dbd_t)(void *);
    cbd_t pCbd = (cbd_t)(void *)GetProcAddress(nt, "RtlCreateBoundaryDescriptor");
    dbd_t pDbd = (dbd_t)(void *)GetProcAddress(nt, "RtlDeleteBoundaryDescriptor");
    if (pCbd && pDbd) {
        WCHAR bdn[] = L"SibRemBD";
        USTR_ u = { (USHORT)((sizeof(bdn) - sizeof(WCHAR))), (USHORT)sizeof(bdn), bdn };
        void *bd = pCbd(&u, 0);
        CHECK(bd != NULL, "RtlCreateBoundaryDescriptor");
        if (bd) pDbd(bd);
    }
}

/* ---- 11. R1 #3: AviMux IPropertyBag DsRefPtr<OwnedVar> re-entrant Release on overwrite ---- */

static const GUID CLSID_AviDest_t =
    { 0xe2510970, 0xf137, 0x11ce, { 0x8b,0x67, 0x00,0xaa,0x00,0xa3,0xf1,0xa6 } };
static const GUID IID_IBaseFilter_t =
    { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a, 0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID IID_IPropertyBag_t =
    { 0x55272a00, 0x42cb, 0x11ce, { 0x81,0x35, 0x00,0xaa,0x00,0x4b,0xb8,0x51 } };

typedef struct IPropBag_t IPropBag_t;
typedef struct {
    HRESULT (WINAPI *QI)(IPropBag_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IPropBag_t *);
    ULONG   (WINAPI *Release)(IPropBag_t *);
    HRESULT (WINAPI *Read)(IPropBag_t *, const WCHAR *, VARIANT *, IUnknown *);
    HRESULT (WINAPI *Write)(IPropBag_t *, const WCHAR *, VARIANT *);
} IPropBagVtbl_t;
struct IPropBag_t { const IPropBagVtbl_t *lpVtbl; };

typedef struct IEnumPins_t IEnumPins_t;
typedef struct {
    HRESULT (WINAPI *QI)(IEnumPins_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IEnumPins_t *);
    ULONG   (WINAPI *Release)(IEnumPins_t *);
    HRESULT (WINAPI *Next)(IEnumPins_t *, ULONG, IUnknown **, ULONG *);
} IEnumPinsVtbl_t;
struct IEnumPins_t { const IEnumPinsVtbl_t *lpVtbl; };

typedef struct IBaseFilter_t IBaseFilter_t;
typedef struct {
    HRESULT (WINAPI *QI)(IBaseFilter_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IBaseFilter_t *);
    ULONG   (WINAPI *Release)(IBaseFilter_t *);
    HRESULT (WINAPI *GetClassID)(IBaseFilter_t *, GUID *);
    HRESULT (WINAPI *Stop)(IBaseFilter_t *);
    HRESULT (WINAPI *Pause)(IBaseFilter_t *);
    HRESULT (WINAPI *Run)(IBaseFilter_t *, LONGLONG);
    HRESULT (WINAPI *GetState)(IBaseFilter_t *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(IBaseFilter_t *, void *);
    HRESULT (WINAPI *GetSyncSource)(IBaseFilter_t *, void **);
    HRESULT (WINAPI *EnumPins)(IBaseFilter_t *, IEnumPins_t **);
} IBaseFilterVtbl_t;
struct IBaseFilter_t { const IBaseFilterVtbl_t *lpVtbl; };

typedef struct ReentUnk_ ReentUnk_;
typedef struct {
    HRESULT (WINAPI *QI)(ReentUnk_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ReentUnk_ *);
    ULONG   (WINAPI *Release)(ReentUnk_ *);
} ReentUnkVtbl_;
struct ReentUnk_ {
    const ReentUnkVtbl_ *lpVtbl;
    LONG refs;
    IPropBag_t *bag;
    LONG released;
    LONG reent_ok;
};

static HRESULT WINAPI ru_qi(ReentUnk_ *s, REFIID riid, void **ppv)
{
    (void)riid;
    InterlockedIncrement(&s->refs);
    *ppv = s;
    return S_OK;
}
static ULONG WINAPI ru_addref(ReentUnk_ *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ru_release(ReentUnk_ *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 1 && s->bag) {
        InterlockedIncrement(&s->released);
        VARIANT rv;
        VariantInit(&rv);
        if (SUCCEEDED(s->bag->lpVtbl->Read(s->bag, L"ReentKey", &rv, NULL)) && rv.vt == VT_I4 && rv.lVal == 42)
            InterlockedIncrement(&s->reent_ok);
        VariantClear(&rv);
    }
    return (ULONG)r;
}
static const ReentUnkVtbl_ g_ru_vtbl = { ru_qi, ru_addref, ru_release };

static void test_avimux_propbag_reentrant_release(void)
{
    IBaseFilter_t *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AviDest_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_t, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(CLSID_AviDest) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !flt) return;

    IEnumPins_t *ep = NULL;
    hr = flt->lpVtbl->EnumPins(flt, &ep);
    CHECK(SUCCEEDED(hr) && ep != NULL, "AviDest::EnumPins hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ep) {
        IPropBag_t *bag = NULL;
        IUnknown *pin = NULL;
        ULONG got = 0;
        while (ep->lpVtbl->Next(ep, 1, &pin, &got) == S_OK && got == 1 && pin) {
            if (!bag && SUCCEEDED(pin->lpVtbl->QueryInterface(pin, &IID_IPropertyBag_t, (void **)&bag))) {
                pin->lpVtbl->Release(pin);
                break;
            }
            pin->lpVtbl->Release(pin);
        }
        CHECK(bag != NULL, "AviDest input pin exposes IPropertyBag");
        if (bag) {
            ReentUnk_ obj = { &g_ru_vtbl, 1, bag, 0, 0 };
            VARIANT v1, v2, vr;
            VariantInit(&v1); v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)&obj;
            hr = bag->lpVtbl->Write(bag, L"ReentKey", &v1);
            CHECK(SUCCEEDED(hr), "IPropertyBag::Write(VT_UNKNOWN) hr=0x%08lx", (unsigned long)hr);
            CHECK(obj.refs == 2, "IPropertyBag::Write AddRef'd obj (refs=%ld)", (long)obj.refs);

            VariantInit(&v2); v2.vt = VT_I4; v2.lVal = 42;
            hr = bag->lpVtbl->Write(bag, L"ReentKey", &v2);
            CHECK(SUCCEEDED(hr), "IPropertyBag::Write overwrite hr=0x%08lx", (unsigned long)hr);
            CHECK(obj.released == 1 && obj.reent_ok == 1 && obj.refs == 1,
                  "DsRefPtr<OwnedVar> re-entrant Release clean (rel=%ld reent=%ld refs=%ld)",
                  (long)obj.released, (long)obj.reent_ok, (long)obj.refs);

            VariantInit(&vr);
            hr = bag->lpVtbl->Read(bag, L"ReentKey", &vr, NULL);
            CHECK(SUCCEEDED(hr) && vr.vt == VT_I4 && vr.lVal == 42,
                  "IPropertyBag::Read after overwrite hr=0x%08lx vt=%u val=%ld",
                  (unsigned long)hr, (unsigned)vr.vt, (long)vr.lVal);
            VariantClear(&vr);
            bag->lpVtbl->Release(bag);
        }
        ep->lpVtbl->Release(ep);
    }
    flt->lpVtbl->Release(flt);
}

int main(void)
{
    OleInitialize(NULL);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = g_wnd_cls;
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    g_main_hwnd = CreateWindowExW(0, g_wnd_cls, L"main", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_main_hwnd != NULL, "CreateWindowExW main");

    if (g_main_hwnd) {
        test_combase_modal_loop();
        test_coremessaging_dq();
        test_comdlg_browse_loop();
        test_oledrag_loop();
    }
    test_wgc_create_for_monitor();
    test_ntdll_last_error_and_allocs();
    test_avimux_propbag_reentrant_release();

    if (g_main_hwnd) DestroyWindow(g_main_hwnd);
    OleUninitialize();

    if (g_fail == 0) {
        printf("TEST_H14_SIB_REM_1440 OK\n");
        return 0;
    }
    printf("TEST_H14_SIB_REM_1440 FAILED (%d)\n", g_fail);
    return 1;
}
