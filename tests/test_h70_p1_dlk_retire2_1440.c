/*
 * Regression test for Bug Hunt 70 Domain-1 Retire-Drain P1 fixes:
 *   - H70-DLK-10: Deferred MTA drop (TerminateThread on last MTA thread with CoRegisterClassObject)
 *                 must NOT invoke class factory Release() or unload COM servers inside unrelated
 *                 CloseHandle/ReadFile; unlocked COM entry points drain & revoke cleanly.
 *   - H70-DLK-07: DeviceWatcherImpl & Direct3D11CaptureFramePoolImpl must NOT invoke guest COM
 *                 Release() or blocking wfso(INFINITE) inside unrelated CloseHandle/ReadFile;
 *                 unlocked WinRT entry points drain retired cores/pools cleanly.
 *   - H70-DLK-04: WsdDiscoveryPublisherImpl must NOT block in wfso(INFINITE) or invoke guest
 *                 IWSDiscoveryPublisherNotify::Release() inside unrelated CloseHandle/ReadFile;
 *                 unlocked WSD entry points drain cleanly.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
static DWORD g_tls_io = TLS_OUT_OF_INDEXES;
static volatile LONG g_reentrant_release_in_io = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* Trigger global tt_retire_obj_drain() via unrelated CloseHandle + ReadFile on a pipe. */
static void pump_unrelated_io(void)
{
    TlsSetValue(g_tls_io, (void *)(uintptr_t)1);
    for (int i = 0; i < 4; i++) {
        HANDLE r = NULL, w = NULL;
        if (CreatePipe(&r, &w, NULL, 0)) {
            char tx = 'x', rx = 0;
            DWORD nw = 0, nr = 0;
            WriteFile(w, &tx, 1, &nw, NULL);
            ReadFile(r, &rx, 1, &nr, NULL);
            CloseHandle(w);
            CloseHandle(r);
        }
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        if (ev) CloseHandle(ev);
    }
    TlsSetValue(g_tls_io, NULL);
}

/* ============================================================================
 * 1. H70-DLK-10: Last MTA thread terminated -> CloseHandle/ReadFile must NOT
 *    revoke MTA class factory; unlocked COM calls drain & revoke cleanly.
 * ============================================================================ */

typedef struct TestCF {
    const IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile DWORD last_release_tid;
} TestCF;

static HRESULT WINAPI cf_qi(IClassFactory *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = iface;
        iface->lpVtbl->AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI cf_addref(IClassFactory *iface)
{
    TestCF *cf = (TestCF *)iface;
    return (ULONG)InterlockedIncrement(&cf->refs);
}

static ULONG WINAPI cf_release(IClassFactory *iface)
{
    TestCF *cf = (TestCF *)iface;
    if (TlsGetValue(g_tls_io) != NULL)
        InterlockedIncrement(&g_reentrant_release_in_io);
    cf->last_release_tid = GetCurrentThreadId();
    InterlockedIncrement(&cf->release_calls);
    return (ULONG)InterlockedDecrement(&cf->refs);
}

static HRESULT WINAPI cf_create(IClassFactory *iface, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)iface; (void)outer; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOTIMPL;
}

static HRESULT WINAPI cf_lock(IClassFactory *iface, BOOL lock)
{
    (void)iface; (void)lock;
    return S_OK;
}

static const IClassFactoryVtbl g_cf_vtbl = {
    cf_qi, cf_addref, cf_release, cf_create, cf_lock
};

typedef struct MtaRegArg {
    GUID clsid;
    TestCF *cf;
    HANDLE ev_ready;
    HRESULT hr_init;
    HRESULT hr_reg;
    DWORD cookie;
} MtaRegArg;

static DWORD WINAPI mta_reg_worker(void *param)
{
    MtaRegArg *a = (MtaRegArg *)param;
    a->hr_init = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(a->hr_init)) {
        a->hr_reg = CoRegisterClassObject(&a->clsid, (IUnknown *)a->cf,
                                          CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &a->cookie);
    }
    SetEvent(a->ev_ready);
    Sleep(INFINITE);
    return 0;
}

static void test_h70_dlk_10(void)
{
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    if (!ole32) ole32 = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *co_get_apt_t)(int *, int *);
    typedef HRESULT (WINAPI *co_inc_mta_t)(void **);
    typedef HRESULT (WINAPI *co_dec_mta_t)(void *);
    co_get_apt_t pCoGetApt = ole32 ? (co_get_apt_t)(void *)GetProcAddress(ole32, "CoGetApartmentType") : NULL;
    co_inc_mta_t pCoIncMta = ole32 ? (co_inc_mta_t)(void *)GetProcAddress(ole32, "CoIncrementMTAUsage") : NULL;
    co_dec_mta_t pCoDecMta = ole32 ? (co_dec_mta_t)(void *)GetProcAddress(ole32, "CoDecrementMTAUsage") : NULL;
    CHECK(pCoGetApt && pCoIncMta && pCoDecMta, "H70-DLK-10: ole32 exports");
    if (!pCoGetApt || !pCoIncMta || !pCoDecMta) return;

    /* 1a. TerminateThread on last MTA thread -> CloseHandle/ReadFile must NOT call CF::Release;
     *     CoGetApartmentType drains & revokes cleanly and returns CO_E_NOTINITIALIZED. */
    {
        TestCF cf = { &g_cf_vtbl, 1, 0, 0 };
        MtaRegArg arg;
        memset(&arg, 0, sizeof(arg));
        arg.clsid = (GUID){ 0x70100001, 0x1440, 0x4001, { 0x81, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
        arg.cf = &cf;
        arg.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, mta_reg_worker, &arg, 0, NULL);
        CHECK(th != NULL, "H70-DLK-10a: CreateThread");
        CHECK(WaitForSingleObject(arg.ev_ready, 5000) == WAIT_OBJECT_0, "H70-DLK-10a: worker ready");
        CHECK(SUCCEEDED(arg.hr_init) && SUCCEEDED(arg.hr_reg) && cf.refs == 2,
              "H70-DLK-10a: worker init=%#lx reg=%#lx refs=%ld",
              (unsigned long)arg.hr_init, (unsigned long)arg.hr_reg, (long)cf.refs);

        CHECK(TerminateThread(th, 1), "H70-DLK-10a: TerminateThread");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H70-DLK-10a: wait terminated");
        CloseHandle(th);
        CloseHandle(arg.ev_ready);

        pump_unrelated_io();
        CHECK(cf.release_calls == 0 && cf.refs == 2,
              "H70-DLK-10a: CloseHandle/ReadFile must NOT revoke MTA CF (release_calls=%ld refs=%ld)",
              (long)cf.release_calls, (long)cf.refs);

        int apt = 0, qual = 0;
        HRESULT hr = pCoGetApt(&apt, &qual);
        CHECK(hr == CO_E_NOTINITIALIZED, "H70-DLK-10a: CoGetApartmentType after drain hr=%#lx", (unsigned long)hr);
        CHECK(cf.release_calls == 1 && cf.refs == 1 && cf.last_release_tid == GetCurrentThreadId(),
              "H70-DLK-10a: unlocked COM call drained & revoked CF (calls=%ld refs=%ld)",
              (long)cf.release_calls, (long)cf.refs);
    }

    /* 1b. Same trigger drained by CoInitializeEx + CoUninitialize. */
    {
        TestCF cf = { &g_cf_vtbl, 1, 0, 0 };
        MtaRegArg arg;
        memset(&arg, 0, sizeof(arg));
        arg.clsid = (GUID){ 0x70100002, 0x1440, 0x4002, { 0x81, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08 } };
        arg.cf = &cf;
        arg.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, mta_reg_worker, &arg, 0, NULL);
        WaitForSingleObject(arg.ev_ready, 5000);
        TerminateThread(th, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CloseHandle(arg.ev_ready);

        pump_unrelated_io();
        CHECK(cf.release_calls == 0 && cf.refs == 2,
              "H70-DLK-10b: CloseHandle/ReadFile kept CF unrevoked (calls=%ld refs=%ld)",
              (long)cf.release_calls, (long)cf.refs);

        HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        CHECK(hr == S_OK, "H70-DLK-10b: CoInitializeEx hr=%#lx", (unsigned long)hr);
        CHECK(cf.release_calls == 1 && cf.refs == 1,
              "H70-DLK-10b: CoInitializeEx drained & revoked prior MTA CF (calls=%ld refs=%ld)",
              (long)cf.release_calls, (long)cf.refs);
        CoUninitialize();
    }

    /* 1c. CoIncrementMTAUsage + CoDecrementMTAUsage drains after terminated MTA thread. */
    {
        void *mta_cookie = NULL;
        CHECK(pCoIncMta(&mta_cookie) == S_OK && mta_cookie != NULL, "H70-DLK-10c: CoIncrementMTAUsage");

        TestCF cf = { &g_cf_vtbl, 1, 0, 0 };
        MtaRegArg arg;
        memset(&arg, 0, sizeof(arg));
        arg.clsid = (GUID){ 0x70100003, 0x1440, 0x4003, { 0x81, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x09 } };
        arg.cf = &cf;
        arg.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, mta_reg_worker, &arg, 0, NULL);
        WaitForSingleObject(arg.ev_ready, 5000);
        TerminateThread(th, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CloseHandle(arg.ev_ready);

        pump_unrelated_io();
        CHECK(cf.release_calls == 0 && cf.refs == 2,
              "H70-DLK-10c: CloseHandle/ReadFile kept CF alive while cookie held");

        CHECK(pCoDecMta(mta_cookie) == S_OK, "H70-DLK-10c: CoDecrementMTAUsage");
        CHECK(cf.release_calls == 1 && cf.refs == 1,
              "H70-DLK-10c: CoDecrementMTAUsage drained & revoked CF (calls=%ld refs=%ld)",
              (long)cf.release_calls, (long)cf.refs);
    }
}

/* ============================================================================
 * 2. H70-DLK-07: Direct3D11CaptureFramePool & DeviceWatcher retired drains
 * ============================================================================ */

typedef void *HSTRING_;
typedef struct { int64_t value; } EventRegistrationToken_;
typedef struct { int32_t Width, Height; } WgcSizeInt32_;

static const GUID kIID_ID3D11CapFramePoolStatics =
    { 0x7784056a, 0x67aa, 0x4d53, { 0xae, 0x54, 0x10, 0x88, 0xd5, 0xa8, 0xca, 0x21 } };
static const GUID kIID_IDevInfoStatics =
    { 0xc17f100e, 0x3a46, 0x4a78, { 0x80, 0x13, 0x76, 0x9d, 0xc9, 0xb9, 0x73, 0x90 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Create)(void *, void *, int32_t, int32_t, WgcSizeInt32_, void **);
} FramePoolStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Recreate)(void *, void *, int32_t, int32_t, WgcSizeInt32_);
    HRESULT (WINAPI *TryGetNextFrame)(void *, void **);
    HRESULT (WINAPI *add_FrameArrived)(void *, void *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_FrameArrived)(void *, EventRegistrationToken_);
    HRESULT (WINAPI *CreateCaptureSession)(void *, void *, void **);
    HRESULT (WINAPI *get_DispatcherQueue)(void *, void **);
} FramePoolVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *StartCapture)(void *);
} CapSessionVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_DisplayName)(void *, HSTRING_ *);
    HRESULT (WINAPI *get_Size)(void *, WgcSizeInt32_ *);
} FakeCapItemVtbl;

typedef struct {
    const void *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
} FakeWgcObj;

static HRESULT WINAPI wgc_qi(void *s, const GUID *r, void **p)
{
    (void)r;
    if (!p) return E_POINTER;
    *p = s;
    InterlockedIncrement(&((FakeWgcObj *)s)->refs);
    return S_OK;
}
static ULONG WINAPI wgc_addref(void *s) { return (ULONG)InterlockedIncrement(&((FakeWgcObj *)s)->refs); }
static ULONG WINAPI wgc_release(void *s)
{
    FakeWgcObj *o = (FakeWgcObj *)s;
    if (TlsGetValue(g_tls_io) != NULL)
        InterlockedIncrement(&g_reentrant_release_in_io);
    InterlockedIncrement(&o->release_calls);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI wgc_getiids(void *s, ULONG *c, GUID **g) { (void)s; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI wgc_getname(void *s, HSTRING_ *n) { (void)s; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI wgc_gettrust(void *s, int *l) { (void)s; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI wgc_getdisp(void *s, HSTRING_ *v) { (void)s; if (v) *v = NULL; return S_OK; }
static HRESULT WINAPI wgc_getsize(void *s, WgcSizeInt32_ *v) { (void)s; v->Width = 64; v->Height = 64; return S_OK; }

static const FakeCapItemVtbl g_wgc_item_vtbl = {
    wgc_qi, wgc_addref, wgc_release, wgc_getiids, wgc_getname, wgc_gettrust, wgc_getdisp, wgc_getsize
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Invoke)(void *, void *, void *);
} DelegateVtbl;

typedef struct {
    const DelegateVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile DWORD worker_tid;
    HANDLE ev_in_cb;
    HANDLE ev_hold;
} BlockingDelegate;

static HRESULT WINAPI del_qi(void *s, const GUID *r, void **p)
{
    (void)r;
    if (!p) return E_POINTER;
    *p = s;
    InterlockedIncrement(&((BlockingDelegate *)s)->refs);
    return S_OK;
}
static ULONG WINAPI del_addref(void *s) { return (ULONG)InterlockedIncrement(&((BlockingDelegate *)s)->refs); }
static ULONG WINAPI del_release(void *s)
{
    BlockingDelegate *d = (BlockingDelegate *)s;
    if (TlsGetValue(g_tls_io) != NULL)
        InterlockedIncrement(&g_reentrant_release_in_io);
    InterlockedIncrement(&d->release_calls);
    return (ULONG)InterlockedDecrement(&d->refs);
}
static HRESULT WINAPI del_invoke(void *s, void *sender, void *arg)
{
    BlockingDelegate *d = (BlockingDelegate *)s;
    (void)sender; (void)arg;
    d->worker_tid = GetCurrentThreadId();
    SetEvent(d->ev_in_cb);
    WaitForSingleObject(d->ev_hold, 5000);
    return S_OK;
}
static const DelegateVtbl g_del_vtbl = { del_qi, del_addref, del_release, del_invoke };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *add_Added)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Added)(void *, int64_t);
    HRESULT (WINAPI *add_Updated)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Updated)(void *, int64_t);
    HRESULT (WINAPI *add_Removed)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Removed)(void *, int64_t);
    HRESULT (WINAPI *add_EnumerationCompleted)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_EnumerationCompleted)(void *, int64_t);
    HRESULT (WINAPI *add_Stopped)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Stopped)(void *, int64_t);
    HRESULT (WINAPI *get_Status)(void *, int32_t *);
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
} DevWatcherVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    void *pad[6];
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
} DevInfoStaticsVtbl;

static void test_h70_dlk_07(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    typedef HRESULT (WINAPI *ro_init_t)(int);
    typedef void    (WINAPI *ro_uninit_t)(void);
    typedef HRESULT (WINAPI *mk_hstr_t)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *del_hstr_t)(HSTRING_);
    typedef HRESULT (WINAPI *ro_get_af_t)(HSTRING_, const GUID *, void **);
    ro_init_t   pRoInit   = combase ? (ro_init_t)(void *)GetProcAddress(combase, "RoInitialize") : NULL;
    ro_uninit_t pRoUninit = combase ? (ro_uninit_t)(void *)GetProcAddress(combase, "RoUninitialize") : NULL;
    mk_hstr_t   pMkHstr   = combase ? (mk_hstr_t)(void *)GetProcAddress(combase, "WindowsCreateString") : NULL;
    del_hstr_t  pDelHstr  = combase ? (del_hstr_t)(void *)GetProcAddress(combase, "WindowsDeleteString") : NULL;
    ro_get_af_t pRoGetAF  = combase ? (ro_get_af_t)(void *)GetProcAddress(combase, "RoGetActivationFactory") : NULL;
    CHECK(pRoInit && pRoUninit && pMkHstr && pDelHstr && pRoGetAF, "H70-DLK-07: combase WinRT exports");
    if (!pRoInit || !pRoUninit || !pMkHstr || !pDelHstr || !pRoGetAF) return;

    CHECK(SUCCEEDED(pRoInit(1 /* RO_INIT_MULTITHREADED */)), "H70-DLK-07: RoInitialize");

    /* 2a. Direct3D11CaptureFramePool retired pool with guest dev + FrameArrived delegate */
    {
        const WCHAR *cn = L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
        HSTRING_ hcn = NULL;
        pMkHstr(cn, (UINT32)wcslen(cn), &hcn);
        void *statics = NULL;
        HRESULT hr = pRoGetAF(hcn, &kIID_ID3D11CapFramePoolStatics, &statics);
        pDelHstr(hcn);
        CHECK(hr == S_OK && statics != NULL, "H70-DLK-07a: get CaptureFramePool statics hr=%#lx", (unsigned long)hr);
        if (statics) {
            FakeWgcObj fake_dev = { &g_wgc_item_vtbl, 1, 0 };
            FakeWgcObj fake_item = { &g_wgc_item_vtbl, 1, 0 };
            BlockingDelegate handler = {
                &g_del_vtbl, 1, 0, 0,
                CreateEventA(NULL, TRUE, FALSE, NULL),
                CreateEventA(NULL, TRUE, FALSE, NULL)
            };
            void *pool = NULL;
            WgcSizeInt32_ sz = { 64, 64 };
            hr = (*(FramePoolStaticsVtbl **)statics)->Create(statics, &fake_dev, 87, 2, sz, &pool);
            CHECK(hr == S_OK && pool != NULL && fake_dev.refs == 2,
                  "H70-DLK-07a: Create pool hr=%#lx dev.refs=%ld", (unsigned long)hr, (long)fake_dev.refs);

            EventRegistrationToken_ tok = { 0 };
            hr = (*(FramePoolVtbl **)pool)->add_FrameArrived(pool, &handler, &tok);
            CHECK(hr == S_OK && handler.refs == 2, "H70-DLK-07a: add_FrameArrived hr=%#lx", (unsigned long)hr);

            void *sess = NULL;
            hr = (*(FramePoolVtbl **)pool)->CreateCaptureSession(pool, &fake_item, &sess);
            CHECK(hr == S_OK && sess != NULL, "H70-DLK-07a: CreateCaptureSession hr=%#lx", (unsigned long)hr);
            hr = (*(CapSessionVtbl **)sess)->StartCapture(sess);
            CHECK(hr == S_OK, "H70-DLK-07a: StartCapture hr=%#lx", (unsigned long)hr);

            /* Wait until dispatch_worker_proc enters guest FrameArrived::Invoke */
            CHECK(WaitForSingleObject(handler.ev_in_cb, 5000) == WAIT_OBJECT_0 && handler.worker_tid != 0,
                  "H70-DLK-07a: dispatch worker entered FrameArrived");

            /* Register a second FrameArrived delegate AFTER dispatch_frame_arrived took its snapshot
             * so its delegate box refcount is 1 (not pinned by the terminated dispatcher's CallRefs). */
            BlockingDelegate handler2 = { &g_del_vtbl, 1, 0, 0, NULL, NULL };
            EventRegistrationToken_ tok2 = { 0 };
            hr = (*(FramePoolVtbl **)pool)->add_FrameArrived(pool, &handler2, &tok2);
            CHECK(hr == S_OK && handler2.refs == 2, "H70-DLK-07a: add_FrameArrived(handler2) hr=%#lx", (unsigned long)hr);

            /* Release session so pool refcount is solely held by us + dispatch worker's active call */
            (*(CapSessionVtbl **)sess)->Release(sess);

            HANDLE hDisp = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, handler.worker_tid);
            CHECK(hDisp != NULL, "H70-DLK-07a: OpenThread(dispatch_worker)");

            /* Drop main's ref while dispatch worker is blocked in Invoke (refs_ 2->1), then terminate
             * dispatch worker so ref_undo + life_undo drop life_refs_ 2->0 and retire pool onto
             * retired_pools_ with fake_dev (refs==2) and handler2 (refs==2) still attached. */
            ULONG r_main = (*(FramePoolVtbl **)pool)->Release(pool);
            CHECK(r_main >= 1, "H70-DLK-07a: pool->Release while worker in Invoke returned %lu", (unsigned long)r_main);

            CHECK(TerminateThread(hDisp, 1), "H70-DLK-07a: TerminateThread(dispatch_worker)");
            CHECK(WaitForSingleObject(hDisp, 5000) == WAIT_OBJECT_0, "H70-DLK-07a: wait dispatch_worker");
            CloseHandle(hDisp);

            /* Unrelated CloseHandle / ReadFile MUST NOT drain retired_pools_ or run guest COM Release! */
            pump_unrelated_io();
            CHECK(fake_dev.release_calls == 0 && fake_dev.refs == 2,
                  "H70-DLK-07a: CloseHandle/ReadFile must NOT release WGC dev (calls=%ld refs=%ld)",
                  (long)fake_dev.release_calls, (long)fake_dev.refs);
            CHECK(handler2.release_calls == 0 && handler2.refs == 2,
                  "H70-DLK-07a: CloseHandle/ReadFile must NOT release WGC FrameArrived (calls=%ld refs=%ld)",
                  (long)handler2.release_calls, (long)handler2.refs);

            /* Unlocked WinRT call (Create) MUST drain retired_pools_ cleanly! */
            void *pool2 = NULL;
            hr = (*(FramePoolStaticsVtbl **)statics)->Create(statics, NULL, 87, 1, sz, &pool2);
            CHECK(hr == S_OK && pool2 != NULL, "H70-DLK-07a: second Create hr=%#lx", (unsigned long)hr);
            CHECK(fake_dev.refs == 1 && fake_dev.release_calls == 1,
                  "H70-DLK-07a: unlocked WinRT call drained retired pool dev (refs=%ld calls=%ld)",
                  (long)fake_dev.refs, (long)fake_dev.release_calls);
            CHECK(handler2.refs == 1 && handler2.release_calls == 1,
                  "H70-DLK-07a: unlocked WinRT call drained retired pool handler2 (refs=%ld calls=%ld)",
                  (long)handler2.refs, (long)handler2.release_calls);

            if (pool2) (*(FramePoolVtbl **)pool2)->Release(pool2);
            (*(FramePoolStaticsVtbl **)statics)->Release(statics);
            CloseHandle(handler.ev_in_cb);
            CloseHandle(handler.ev_hold);
        }
    }

    /* 2b. DeviceWatcher worker terminated -> CloseHandle/ReadFile must NOT run guest delegate Release;
     *     unlocked WinRT calls drain cleanly. */
    {
        const WCHAR *cn = L"Windows.Devices.Enumeration.DeviceInformation";
        HSTRING_ hcn = NULL;
        pMkHstr(cn, (UINT32)wcslen(cn), &hcn);
        void *statics = NULL;
        HRESULT hr = pRoGetAF(hcn, &kIID_IDevInfoStatics, &statics);
        pDelHstr(hcn);
        CHECK(hr == S_OK && statics != NULL, "H70-DLK-07b: get DeviceInformation statics hr=%#lx", (unsigned long)hr);
        if (statics) {
            void *watcher = NULL;
            hr = (*(DevInfoStaticsVtbl **)statics)->CreateWatcher(statics, &watcher);
            CHECK(hr == S_OK && watcher != NULL, "H70-DLK-07b: CreateWatcher hr=%#lx", (unsigned long)hr);

            BlockingDelegate dh = {
                &g_del_vtbl, 1, 0, 0,
                CreateEventA(NULL, TRUE, FALSE, NULL),
                CreateEventA(NULL, TRUE, FALSE, NULL)
            };
            int64_t tok = 0;
            hr = (*(DevWatcherVtbl **)watcher)->add_EnumerationCompleted(watcher, &dh, &tok);
            CHECK(hr == S_OK && dh.refs == 2, "H70-DLK-07b: add_EnumerationCompleted hr=%#lx", (unsigned long)hr);
            hr = (*(DevWatcherVtbl **)watcher)->Start(watcher);
            CHECK(hr == S_OK, "H70-DLK-07b: DeviceWatcher::Start hr=%#lx", (unsigned long)hr);

            CHECK(WaitForSingleObject(dh.ev_in_cb, 5000) == WAIT_OBJECT_0 && dh.worker_tid != 0,
                  "H70-DLK-07b: DeviceWatcher worker entered callback");
            HANDLE hW = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, dh.worker_tid);
            CHECK(hW != NULL, "H70-DLK-07b: OpenThread(DeviceWatcher worker)");
            CHECK(TerminateThread(hW, 1), "H70-DLK-07b: TerminateThread(DeviceWatcher worker)");
            CHECK(WaitForSingleObject(hW, 5000) == WAIT_OBJECT_0, "H70-DLK-07b: wait DeviceWatcher worker");
            CloseHandle(hW);

            /* Unrelated CloseHandle / ReadFile must NOT release guest delegate or crash */
            pump_unrelated_io();
            CHECK(g_reentrant_release_in_io == 0,
                  "H70-DLK-07b: no reentrant Release during unrelated IO");

            /* Unlocked WinRT calls clean up cleanly */
            (*(DevWatcherVtbl **)watcher)->remove_EnumerationCompleted(watcher, tok);
            (*(DevWatcherVtbl **)watcher)->Release(watcher);
            void *watcher2 = NULL;
            hr = (*(DevInfoStaticsVtbl **)statics)->CreateWatcher(statics, &watcher2);
            CHECK(hr == S_OK && watcher2 != NULL, "H70-DLK-07b: second CreateWatcher hr=%#lx", (unsigned long)hr);
            if (watcher2) (*(DevWatcherVtbl **)watcher2)->Release(watcher2);
            (*(DevInfoStaticsVtbl **)statics)->Release(statics);
            CloseHandle(dh.ev_in_cb);
            CloseHandle(dh.ev_hold);
        }
    }

    pRoUninit();
}

/* ============================================================================
 * 3. H70-DLK-04: WsdDiscoveryPublisherImpl retired StartCleanup must NOT block
 *    or run guest IWSDiscoveryPublisherNotify::Release inside CloseHandle/ReadFile
 * ============================================================================ */

typedef struct TestWsdNotify TestWsdNotify;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestWsdNotify *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestWsdNotify *);
    ULONG   (WINAPI *Release)(TestWsdNotify *);
    HRESULT (WINAPI *ProbeHandler)(TestWsdNotify *, const void *, void *);
    HRESULT (WINAPI *ResolveHandler)(TestWsdNotify *, const void *, void *);
} TestWsdNotifyVtbl;

struct TestWsdNotify {
    const TestWsdNotifyVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
};

static HRESULT WINAPI wsd_qi(TestWsdNotify *t, REFIID r, void **p)
{
    (void)r; *p = t; InterlockedIncrement(&t->refs); return S_OK;
}
static ULONG WINAPI wsd_addref(TestWsdNotify *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI wsd_release(TestWsdNotify *t)
{
    if (TlsGetValue(g_tls_io) != NULL)
        InterlockedIncrement(&g_reentrant_release_in_io);
    InterlockedIncrement(&t->release_calls);
    return (ULONG)InterlockedDecrement(&t->refs);
}
static HRESULT WINAPI wsd_probe(TestWsdNotify *t, const void *soap, void *params)
{
    (void)t; (void)soap; (void)params; return S_OK;
}
static HRESULT WINAPI wsd_resolve(TestWsdNotify *t, const void *soap, void *params)
{
    (void)t; (void)soap; (void)params; return S_OK;
}
static const TestWsdNotifyVtbl g_wsd_notify_vtbl = { wsd_qi, wsd_addref, wsd_release, wsd_probe, wsd_resolve };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAddressFamily)(void *, DWORD);
    HRESULT (WINAPI *RegisterNotificationSink)(void *, void *);
    HRESULT (WINAPI *UnRegisterNotificationSink)(void *, void *);
    HRESULT (WINAPI *Publish)(void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *);
    HRESULT (WINAPI *UnPublish)(void *, LPCWSTR, ULONGLONG, ULONGLONG, LPCWSTR, const void *);
} TestWsdPubVtbl;

typedef struct {
    void *pub;
    TestWsdNotify *sink;
    HANDLE ev_go;
} WsdRaceArg;

static DWORD WINAPI wsd_reg_thread(void *p)
{
    WsdRaceArg *a = (WsdRaceArg *)p;
    SetEvent(a->ev_go);
    (*(TestWsdPubVtbl **)a->pub)->RegisterNotificationSink(a->pub, a->sink);
    return 0;
}

static void test_h70_dlk_04(void)
{
    HMODULE wsd = LoadLibraryA("wsdapi.dll");
    CHECK(wsd != NULL, "H70-DLK-04: LoadLibrary(wsdapi.dll)");
    if (!wsd) return;
    typedef HRESULT (WINAPI *create_pub_t)(void *, void **);
    create_pub_t pCreatePub = (create_pub_t)(void *)GetProcAddress(wsd, "WSDCreateDiscoveryPublisher");
    CHECK(pCreatePub != NULL, "H70-DLK-04: WSDCreateDiscoveryPublisher export");
    if (!pCreatePub) { FreeLibrary(wsd); return; }

    /* Race RegisterNotificationSink + TerminateThread across several rounds so retired StartCleanup
     * nodes are exercised, verifying CloseHandle/ReadFile never runs guest sink->Release() or hangs,
     * and unlocked WSDCreateDiscoveryPublisher drains cleanly. */
    TestWsdNotify sink = { &g_wsd_notify_vtbl, 1, 0 };
    for (int i = 0; i < 12; i++) {
        void *pub = NULL;
        HRESULT hr = pCreatePub(NULL, &pub);
        CHECK(hr == S_OK && pub != NULL, "H70-DLK-04: iter %d WSDCreateDiscoveryPublisher hr=%#lx", i, (unsigned long)hr);
        if (!pub) break;

        WsdRaceArg a = { pub, &sink, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, wsd_reg_thread, &a, 0, NULL);
        WaitForSingleObject(a.ev_go, 2000);
        if (i & 1) Sleep(0);
        TerminateThread(th, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CloseHandle(a.ev_go);

        /* Release publisher while any retired StartCleanup may still hold a ref */
        (*(TestWsdPubVtbl **)pub)->Release(pub);

        /* Unrelated CloseHandle / ReadFile must NEVER invoke guest sink->Release() or block */
        pump_unrelated_io();
    }

    /* Unlocked WSD entry point drains any remaining retired starts cleanly */
    void *pub_drain = NULL;
    CHECK(pCreatePub(NULL, &pub_drain) == S_OK && pub_drain != NULL, "H70-DLK-04: drain WSDCreateDiscoveryPublisher");
    if (pub_drain) (*(TestWsdPubVtbl **)pub_drain)->Release(pub_drain);

    CHECK(g_reentrant_release_in_io == 0,
          "H70-DLK-04: zero reentrant guest Release during CloseHandle/ReadFile (got %ld)",
          (long)g_reentrant_release_in_io);
    FreeLibrary(wsd);
}

int main(void)
{
    g_tls_io = TlsAlloc();
    CHECK(g_tls_io != TLS_OUT_OF_INDEXES, "TlsAlloc");

    test_h70_dlk_10();
    test_h70_dlk_07();
    test_h70_dlk_04();

    CHECK(g_reentrant_release_in_io == 0,
          "Global check: zero guest COM Release inside unrelated CloseHandle/ReadFile (got %ld)",
          (long)g_reentrant_release_in_io);

    TlsFree(g_tls_io);
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H70_P1_DLK_RETIRE2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H70_P1_DLK_RETIRE2_1440 OK\n");
    return 0;
}
