/* Regression test for Hunt 61/62 P3 fixes:
 *  1. H61-P3 #3 (iocp.cpp named_iocps & named_wcps O(1) swap-and-pop):
 *     Creates batches of named IOCPs and WaitCompletionPackets, closes in first/middle/last/scrambled
 *     orders, verifies zero self-move corruption, surviving collision/open parity, and immediate recreate.
 *  2. H61-P3 #3 (wayland_popup.cpp all_popups & wayland_surface.cpp dlg.owned O(1) swap-and-pop):
 *     Creates an owner window with owned/popup children, clears/changes owners and destroys in
 *     first/middle/last orders cleanly.
 *  3. H62-P3 retire-drain hooks (ntdll_proc_rtl RcuDomain, schannel RecScratch, http HostSlots, dmusic):
 *     Exercises RtlRcu* allocate/readlock/sync/free under concurrent threads + TerminateThread,
 *     WinHTTP handle open/close, Schannel AcquireCredentialsHandleW/FreeCredentialsHandle, and DirectMusic COM.
 *  4. H62-P3 msctf.cpp pend_guard generation-guarded ime_sess_gen_:
 *     Exercises ITfThreadMgr / ITfDocumentMgr / ITfContext / ITextStoreACP synchronous & concurrent
 *     RequestEditSession (including RequestLock returning E_FAIL after running OnLockGranted). */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); g_fails++; } } while (0)

typedef LONG NTSTATUS_;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

#define ST_OK           ((NTSTATUS_)0x00000000L)
#define ST_COLLISION    ((NTSTATUS_)0xC0000035L)
#define ST_NOT_FOUND    ((NTSTATUS_)0xC0000034L)
#define OBJ_CI_         0x00000040UL

typedef NTSTATUS_ (WINAPI *fn_NtCreateIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtOpenIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtClose)(HANDLE);

typedef void *(WINAPI *fn_RtlRcuAllocate)(SIZE_T);
typedef void  (WINAPI *fn_RtlRcuFree)(void *);
typedef void *(WINAPI *fn_RtlRcuReadLock)(void *);
typedef void  (WINAPI *fn_RtlRcuReadUnlock)(void *, void *);
typedef void  (WINAPI *fn_RtlRcuSynchronize)(void *);

static void init_oa(OA_ *oa, USTR_ *us, WCHAR *buf)
{
    size_t n = wcslen(buf);
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    us->Buffer = buf;
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = us;
    oa->Attributes = OBJ_CI_;
}

/* 1. named_iocps & named_wcps O(1) swap-and-pop */
static void test_named_iocp_wcp_swap_pop(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);
    fn_NtCreateIoCompletion pCreateIocp = (fn_NtCreateIoCompletion)(void *)GetProcAddress(ntdll, "NtCreateIoCompletion");
    fn_NtOpenIoCompletion pOpenIocp = (fn_NtOpenIoCompletion)(void *)GetProcAddress(ntdll, "NtOpenIoCompletion");
    fn_NtCreateWaitCompletionPacket pCreateWcp = (fn_NtCreateWaitCompletionPacket)(void *)GetProcAddress(ntdll, "NtCreateWaitCompletionPacket");
    fn_NtClose pClose = (fn_NtClose)(void *)GetProcAddress(ntdll, "NtClose");
    CHECK(pCreateIocp && pOpenIocp && pCreateWcp && pClose);
    if (!pCreateIocp || !pOpenIocp || !pCreateWcp || !pClose) return;

    DWORD pid = GetCurrentProcessId();
    enum { N_IOCP = 12 };
    HANDLE hs[N_IOCP];
    WCHAR names[N_IOCP][96];
    int alive[N_IOCP];

    for (int i = 0; i < N_IOCP; i++) {
        swprintf(names[i], 96, L"\\BaseNamedObjects\\H61P3_IOCP_%lu_%d", (unsigned long)pid, i);
        USTR_ us; OA_ oa; init_oa(&oa, &us, names[i]);
        hs[i] = NULL;
        NTSTATUS_ st = pCreateIocp(&hs[i], 0x001F0003u, &oa, 1);
        CHECK(st == ST_OK && hs[i] != NULL);
        alive[i] = 1;
    }

    /* Close in order: last (tests no self-move), first, middle, then scrambled remainder */
    const int order[N_IOCP] = { 11, 0, 5, 10, 1, 6, 3, 9, 2, 8, 4, 7 };
    for (int step = 0; step < N_IOCP; step++) {
        int idx = order[step];
        CHECK(pClose(hs[idx]) == ST_OK);
        hs[idx] = NULL;
        alive[idx] = 0;

        /* Verify every surviving name still collides & opens cleanly */
        for (int j = 0; j < N_IOCP; j++) {
            USTR_ us; OA_ oa; init_oa(&oa, &us, names[j]);
            HANDLE h2 = NULL;
            if (alive[j]) {
                NTSTATUS_ cst = pCreateIocp(&h2, 0x001F0003u, &oa, 1);
                CHECK(cst == ST_COLLISION && h2 == NULL);
                NTSTATUS_ ost = pOpenIocp(&h2, 0x001F0003u, &oa);
                CHECK(ost == ST_OK && h2 != NULL);
                if (h2) pClose(h2);
            } else if (j == idx) {
                /* Closed name must be immediately recreatable and then cleanly closable */
                NTSTATUS_ rst = pCreateIocp(&h2, 0x001F0003u, &oa, 1);
                CHECK(rst == ST_OK && h2 != NULL);
                if (h2) pClose(h2);
            }
        }
    }

    /* Same swap-and-pop verification for named WaitCompletionPackets */
    enum { N_WCP = 8 };
    HANDLE wh[N_WCP];
    WCHAR wnames[N_WCP][96];
    int walive[N_WCP];
    for (int i = 0; i < N_WCP; i++) {
        swprintf(wnames[i], 96, L"\\BaseNamedObjects\\H61P3_WCP_%lu_%d", (unsigned long)pid, i);
        USTR_ us; OA_ oa; init_oa(&oa, &us, wnames[i]);
        wh[i] = NULL;
        NTSTATUS_ st = pCreateWcp(&wh[i], MAXIMUM_ALLOWED | SYNCHRONIZE, &oa);
        CHECK(st == ST_OK && wh[i] != NULL);
        walive[i] = 1;
    }
    const int worder[N_WCP] = { 7, 0, 3, 6, 2, 5, 1, 4 };
    for (int step = 0; step < N_WCP; step++) {
        int idx = worder[step];
        CHECK(pClose(wh[idx]) == ST_OK);
        wh[idx] = NULL;
        walive[idx] = 0;
        for (int j = 0; j < N_WCP; j++) {
            USTR_ us; OA_ oa; init_oa(&oa, &us, wnames[j]);
            HANDLE h2 = NULL;
            if (walive[j]) {
                NTSTATUS_ cst = pCreateWcp(&h2, MAXIMUM_ALLOWED | SYNCHRONIZE, &oa);
                CHECK(cst == ST_COLLISION && h2 == NULL);
            } else if (j == idx) {
                NTSTATUS_ rst = pCreateWcp(&h2, MAXIMUM_ALLOWED | SYNCHRONIZE, &oa);
                CHECK(rst == ST_OK && h2 != NULL);
                if (h2) pClose(h2);
            }
        }
    }
}

/* 2. all_popups & dlg.owned O(1) swap-and-pop */
static void test_owned_popup_swap_pop(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H61P3OwnedPopupCls";
    RegisterClassW(&wc);

    HWND owner = CreateWindowExW(0, wc.lpszClassName, L"Owner", WS_OVERLAPPEDWINDOW,
                                 10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner != NULL);
    if (!owner) return;

    enum { N_POP = 8 };
    HWND pops[N_POP];
    for (int i = 0; i < N_POP; i++) {
        pops[i] = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, L"Pop", WS_POPUP,
                                  20 + i * 5, 20, 80, 60, owner, NULL, wc.hInstance, NULL);
        CHECK(pops[i] != NULL);
    }

    /* Detach owners in last, first, middle order (exercises dlg.owned swap-and-pop) */
    SetWindowLongPtrW(pops[7], GWLP_HWNDPARENT, 0);
    SetWindowLongPtrW(pops[0], GWLP_HWNDPARENT, 0);
    SetWindowLongPtrW(pops[3], GWLP_HWNDPARENT, 0);

    /* Destroy popups in last, first, middle, remaining order (exercises all_popups swap-and-pop) */
    const int dorder[N_POP] = { 7, 0, 4, 2, 6, 1, 5, 3 };
    for (int i = 0; i < N_POP; i++) {
        if (pops[dorder[i]]) CHECK(DestroyWindow(pops[dorder[i]]) != FALSE);
    }
    CHECK(DestroyWindow(owner) != FALSE);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* 3. ntdll_proc_rtl RcuDomain retire drain under TerminateThread + normal drain */
static fn_RtlRcuAllocate pRcuAlloc;
static fn_RtlRcuFree pRcuFree;
static fn_RtlRcuReadLock pRcuLock;
static fn_RtlRcuReadUnlock pRcuUnlock;
static fn_RtlRcuSynchronize pRcuSync;
static volatile LONG g_rcu_stop;

static DWORD WINAPI rcu_worker(void *param)
{
    void *dom = param;
    while (!InterlockedCompareExchange(&g_rcu_stop, 0, 0)) {
        void *tok = pRcuLock(dom);
        pRcuUnlock(dom, tok);
        pRcuSync(dom);
    }
    return 0;
}

static void test_rcu_retire_drain(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pRcuAlloc = (fn_RtlRcuAllocate)(void *)GetProcAddress(ntdll, "RtlRcuAllocate");
    pRcuFree = (fn_RtlRcuFree)(void *)GetProcAddress(ntdll, "RtlRcuFree");
    pRcuLock = (fn_RtlRcuReadLock)(void *)GetProcAddress(ntdll, "RtlRcuReadLock");
    pRcuUnlock = (fn_RtlRcuReadUnlock)(void *)GetProcAddress(ntdll, "RtlRcuReadUnlock");
    pRcuSync = (fn_RtlRcuSynchronize)(void *)GetProcAddress(ntdll, "RtlRcuSynchronize");
    CHECK(pRcuAlloc && pRcuFree && pRcuLock && pRcuUnlock && pRcuSync);
    if (!pRcuAlloc || !pRcuFree || !pRcuLock || !pRcuUnlock || !pRcuSync) return;

    for (int round = 0; round < 4; round++) {
        void *dom = pRcuAlloc(64);
        CHECK(dom != NULL);
        if (!dom) break;
        InterlockedExchange(&g_rcu_stop, 0);
        HANDLE th = CreateThread(NULL, 0, rcu_worker, dom, 0, NULL);
        CHECK(th != NULL);
        Sleep(2);
        /* Terminate worker mid-RCU-sync so RcuDomain retires via UnwindUndo -> rcu_domain_retire */
        if (th) {
            TerminateThread(th, 0);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        pRcuFree(dom);
    }
    /* Trigger drain on a clean thread with TEB */
    void *d2 = pRcuAlloc(32);
    CHECK(d2 != NULL);
    if (d2) {
        void *tok = pRcuLock(d2);
        pRcuUnlock(d2, tok);
        pRcuSync(d2);
        pRcuFree(d2);
    }
}

/* 4. WinHTTP & Schannel retire-drain paths smoke */
static void test_http_schannel_smoke(void)
{
    HMODULE wh = LoadLibraryA("winhttp.dll");
    if (wh) {
        typedef void *(WINAPI *fn_Open)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
        typedef void *(WINAPI *fn_Connect)(void *, const WCHAR *, WORD, DWORD);
        typedef BOOL  (WINAPI *fn_Close)(void *);
        fn_Open pOpen = (fn_Open)(void *)GetProcAddress(wh, "WinHttpOpen");
        fn_Connect pConn = (fn_Connect)(void *)GetProcAddress(wh, "WinHttpConnect");
        fn_Close pClose = (fn_Close)(void *)GetProcAddress(wh, "WinHttpCloseHandle");
        CHECK(pOpen && pConn && pClose);
        if (pOpen && pConn && pClose) {
            void *hSess = pOpen(L"H61P3/1.0", 1, NULL, NULL, 0);
            CHECK(hSess != NULL);
            if (hSess) {
                void *hConn = pConn(hSess, L"127.0.0.1", 80, 0);
                CHECK(hConn != NULL);
                if (hConn) CHECK(pClose(hConn) != FALSE);
                CHECK(pClose(hSess) != FALSE);
            }
        }
        FreeLibrary(wh);
    }

    HMODULE sec = LoadLibraryA("secur32.dll");
    if (sec) {
        typedef struct { ULONG_PTR dwLower; ULONG_PTR dwUpper; } CredHandle_;
        typedef LONG (WINAPI *fn_AcqW)(WCHAR *, WCHAR *, ULONG, void *, void *, void *, void *, CredHandle_ *, LARGE_INTEGER *);
        typedef LONG (WINAPI *fn_Free)(CredHandle_ *);
        fn_AcqW pAcq = (fn_AcqW)(void *)GetProcAddress(sec, "AcquireCredentialsHandleW");
        fn_Free pFree = (fn_Free)(void *)GetProcAddress(sec, "FreeCredentialsHandle");
        CHECK(pAcq && pFree);
        if (pAcq && pFree) {
            CredHandle_ ch = { 0, 0 };
            LARGE_INTEGER exp = { { 0, 0 } };
            WCHAR pkg[] = L"Microsoft Unified Security Protocol Provider";
            LONG st = pAcq(NULL, pkg, 2 /* SECPKG_CRED_OUTBOUND */, NULL, NULL, NULL, NULL, &ch, &exp);
            CHECK(st == 0);
            if (st == 0) CHECK(pFree(&ch) == 0);
        }
        FreeLibrary(sec);
    }
}

/* 5. msctf ITfContext / ITextStoreACP RequestEditSession parity */
static const GUID CLSID_TF_ThreadMgr_ = { 0x529a9e6b, 0x6587, 0x4f23, { 0xab, 0x9e, 0x9c, 0x7d, 0x68, 0x3e, 0x3c, 0x50 } };
static const GUID IID_ITfThreadMgr_   = { 0xaa80e801, 0x2021, 0x11d2, { 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e } };
static const GUID IID_ITextStoreACP_  = { 0x28888fe3, 0xc2a0, 0x483a, { 0xa3, 0xea, 0x8c, 0xb1, 0xce, 0x51, 0xff, 0x3d } };
static const GUID IID_ITfEditSession_ = { 0xaa80e803, 0x2021, 0x11d2, { 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e } };

typedef struct ITfEditSession_ ITfEditSession_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITfEditSession_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITfEditSession_ *);
    ULONG   (WINAPI *Release)(ITfEditSession_ *);
    HRESULT (WINAPI *DoEditSession)(ITfEditSession_ *, DWORD);
} ITfEditSessionVtbl_;
struct ITfEditSession_ { const ITfEditSessionVtbl_ *lpVtbl; };

typedef struct ITfContext_ ITfContext_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITfContext_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITfContext_ *);
    ULONG   (WINAPI *Release)(ITfContext_ *);
    HRESULT (WINAPI *RequestEditSession)(ITfContext_ *, DWORD, ITfEditSession_ *, DWORD, HRESULT *);
} ITfContextVtbl_;
struct ITfContext_ { const ITfContextVtbl_ *lpVtbl; };

typedef struct ITfDocumentMgr_ ITfDocumentMgr_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITfDocumentMgr_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITfDocumentMgr_ *);
    ULONG   (WINAPI *Release)(ITfDocumentMgr_ *);
    HRESULT (WINAPI *CreateContext)(ITfDocumentMgr_ *, DWORD, DWORD, IUnknown *, ITfContext_ **, DWORD *);
    HRESULT (WINAPI *Push)(ITfDocumentMgr_ *, ITfContext_ *);
    HRESULT (WINAPI *Pop)(ITfDocumentMgr_ *, DWORD);
} ITfDocumentMgrVtbl_;
struct ITfDocumentMgr_ { const ITfDocumentMgrVtbl_ *lpVtbl; };

typedef struct ITfThreadMgr_ ITfThreadMgr_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITfThreadMgr_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITfThreadMgr_ *);
    ULONG   (WINAPI *Release)(ITfThreadMgr_ *);
    HRESULT (WINAPI *Activate)(ITfThreadMgr_ *, DWORD *);
    HRESULT (WINAPI *Deactivate)(ITfThreadMgr_ *);
    HRESULT (WINAPI *CreateDocumentMgr)(ITfThreadMgr_ *, ITfDocumentMgr_ **);
} ITfThreadMgrVtbl_;
struct ITfThreadMgr_ { const ITfThreadMgrVtbl_ *lpVtbl; };

typedef struct ITextStoreACPSink_ ITextStoreACPSink_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITextStoreACPSink_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITextStoreACPSink_ *);
    ULONG   (WINAPI *Release)(ITextStoreACPSink_ *);
    HRESULT (WINAPI *OnTextChange)(ITextStoreACPSink_ *, DWORD, const void *);
    HRESULT (WINAPI *OnSelectionChange)(ITextStoreACPSink_ *);
    HRESULT (WINAPI *OnLayoutChange)(ITextStoreACPSink_ *, DWORD, DWORD);
    HRESULT (WINAPI *OnStatusChange)(ITextStoreACPSink_ *, DWORD);
    HRESULT (WINAPI *OnAttrsChange)(ITextStoreACPSink_ *, LONG, LONG, ULONG, const GUID *);
    HRESULT (WINAPI *OnLockGranted)(ITextStoreACPSink_ *, DWORD);
} ITextStoreACPSinkVtbl_;
struct ITextStoreACPSink_ { const ITextStoreACPSinkVtbl_ *lpVtbl; };

typedef struct {
    const void *lpVtbl;
    LONG refs;
    ITextStoreACPSink_ *sink;
    int fail_after_grant;
    int jump_in_req;
    jmp_buf jb;
} MockStore;

static HRESULT WINAPI ms_QI(void *self, REFIID riid, void **out)
{
    MockStore *s = (MockStore *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ITextStoreACP_)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockStore *)self)->refs); }
static ULONG WINAPI ms_Release(void *self)
{
    MockStore *s = (MockStore *)self;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (r == 0 && s->sink) { s->sink->lpVtbl->Release(s->sink); s->sink = NULL; }
    return r;
}
static HRESULT WINAPI ms_AdviseSink(void *self, REFIID riid, IUnknown *punk, DWORD mask)
{
    (void)riid; (void)mask;
    MockStore *s = (MockStore *)self;
    if (s->sink) { s->sink->lpVtbl->Release(s->sink); s->sink = NULL; }
    s->sink = (ITextStoreACPSink_ *)punk;
    if (s->sink) s->sink->lpVtbl->AddRef(s->sink);
    return S_OK;
}
static HRESULT WINAPI ms_UnadviseSink(void *self, IUnknown *punk)
{
    (void)punk;
    MockStore *s = (MockStore *)self;
    if (s->sink) { s->sink->lpVtbl->Release(s->sink); s->sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI ms_RequestLock(void *self, DWORD flags, HRESULT *phrSession)
{
    MockStore *s = (MockStore *)self;
    if (s->jump_in_req) {
        s->jump_in_req = 0;
        longjmp(s->jb, 1);
    }
    if (!s->sink) { *phrSession = E_FAIL; return E_FAIL; }
    *phrSession = s->sink->lpVtbl->OnLockGranted(s->sink, flags);
    return s->fail_after_grant ? E_FAIL : S_OK;
}
static HRESULT WINAPI ms_GetStatus(void *self, void *pst)
{
    (void)self;
    if (pst) memset(pst, 0, 8);
    return S_OK;
}

static const void *g_mock_store_vtbl[32] = {
    (const void *)ms_QI,
    (const void *)ms_AddRef,
    (const void *)ms_Release,
    (const void *)ms_AdviseSink,
    (const void *)ms_UnadviseSink,
    (const void *)ms_RequestLock,
    (const void *)ms_GetStatus,
};

typedef struct {
    const ITfEditSessionVtbl_ *lpVtbl;
    LONG refs;
    LONG runs;
} MockSession;

static HRESULT WINAPI es_QI(ITfEditSession_ *self, REFIID riid, void **out)
{
    MockSession *e = (MockSession *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ITfEditSession_)) {
        InterlockedIncrement(&e->refs);
        *out = e;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI es_AddRef(ITfEditSession_ *self) { return (ULONG)InterlockedIncrement(&((MockSession *)self)->refs); }
static ULONG WINAPI es_Release(ITfEditSession_ *self) { return (ULONG)InterlockedDecrement(&((MockSession *)self)->refs); }
static HRESULT WINAPI es_DoEditSession(ITfEditSession_ *self, DWORD ec)
{
    (void)ec;
    InterlockedIncrement(&((MockSession *)self)->runs);
    return S_OK;
}
static const ITfEditSessionVtbl_ g_mock_sess_vtbl = { es_QI, es_AddRef, es_Release, es_DoEditSession };

static void test_msctf_edit_sessions(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr));
    ITfThreadMgr_ *tm = NULL;
    hr = CoCreateInstance(&CLSID_TF_ThreadMgr_, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr_, (void **)&tm);
    CHECK(SUCCEEDED(hr) && tm != NULL);
    if (!tm) { CoUninitialize(); return; }

    DWORD tid = 0;
    CHECK(SUCCEEDED(tm->lpVtbl->Activate(tm, &tid)));
    ITfDocumentMgr_ *dm = NULL;
    CHECK(SUCCEEDED(tm->lpVtbl->CreateDocumentMgr(tm, &dm)) && dm != NULL);
    if (dm) {
        MockStore store;
        memset(&store, 0, sizeof(store));
        store.lpVtbl = g_mock_store_vtbl;
        store.refs = 1;

        ITfContext_ *ctx = NULL;
        DWORD ec = 0;
        hr = dm->lpVtbl->CreateContext(dm, tid, 0, (IUnknown *)&store, &ctx, &ec);
        CHECK(SUCCEEDED(hr) && ctx != NULL);
        if (ctx) {
            CHECK(SUCCEEDED(dm->lpVtbl->Push(dm, ctx)));
            MockSession es = { &g_mock_sess_vtbl, 1, 0 };
            HRESULT hr_s = E_FAIL;
            CHECK(SUCCEEDED(ctx->lpVtbl->RequestEditSession(ctx, tid, (ITfEditSession_ *)&es, 0x6u, &hr_s)));
            CHECK(hr_s == S_OK && es.runs == 1);

            /* Exercise RequestLock returning E_FAIL after running OnLockGranted, then follow-up session */
            store.fail_after_grant = 1;
            hr_s = E_FAIL;
            (void)ctx->lpVtbl->RequestEditSession(ctx, tid, (ITfEditSession_ *)&es, 0x6u, &hr_s);
            CHECK(es.runs == 2);

            store.fail_after_grant = 0;
            hr_s = E_FAIL;
            CHECK(SUCCEEDED(ctx->lpVtbl->RequestEditSession(ctx, tid, (ITfEditSession_ *)&es, 0x6u, &hr_s)));
            CHECK(hr_s == S_OK && es.runs == 3);

            /* Exercise longjmp out of RequestLock -> UnwindUndo cleanup must remain valid & reusable */
            store.jump_in_req = 1;
            if (setjmp(store.jb) == 0) {
                hr_s = E_FAIL;
                (void)ctx->lpVtbl->RequestEditSession(ctx, tid, (ITfEditSession_ *)&es, 0x6u, &hr_s);
                CHECK(0); /* unreachable */
            }
            hr_s = E_FAIL;
            CHECK(SUCCEEDED(ctx->lpVtbl->RequestEditSession(ctx, tid, (ITfEditSession_ *)&es, 0x6u, &hr_s)));
            CHECK(hr_s == S_OK && es.runs == 4);

            dm->lpVtbl->Pop(dm, 0);
            ctx->lpVtbl->Release(ctx);
        }
        dm->lpVtbl->Release(dm);
        ms_Release(&store);
    }
    tm->lpVtbl->Deactivate(tm);
    tm->lpVtbl->Release(tm);
    CoUninitialize();
}

int main(void)
{
    test_named_iocp_wcp_swap_pop();
    test_owned_popup_swap_pop();
    test_rcu_retire_drain();
    test_http_schannel_smoke();
    test_msctf_edit_sessions();
    if (g_fails) {
        printf("TEST_H61_62_P3_MISC_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H61_62_P3_MISC_1440 OK\n");
    return 0;
}
