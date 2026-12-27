/*
 * Wave 1166: P3 stub/export burndown regression test across:
 *   - dciman32.dll (authentic DCISURFACEINFO/DCIOFFSCREEN callback dispatch)
 *   - comsvcs.dll  (16 missing COM+ runtime exports + ordinal #24 + CServiceConfig)
 *   - xpsprint.dll (new builtin: StartXpsPrintJob, StartXpsPrintJob1 + COM job/stream/target/writer)
 *   - xpssvcs.dll  (new builtin: 9 XPS services stream/container/buffer/log exports)
 *
 * Tests positive paths, NULL/NOACCESS/RO pointer probes, and authentic Win11 26100
 * error codes on both x86_64 and i386 ABIs.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <dciman.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *gpa(HMODULE m, const char *name)
{
    void *p = (void *)GetProcAddress(m, name);
    CHECK(p != NULL, "GetProcAddress(%s) == NULL", name);
    return p;
}

/* ================================================================ 1. dciman32.dll */

static int g_dci_begin_calls = 0;
static int g_dci_end_calls = 0;
static int g_dci_destroy_calls = 0;
static int g_dci_draw_calls = 0;
static int g_dci_clip_calls = 0;
static int g_dci_dest_calls = 0;
static RECT g_dci_last_rect = {0, 0, 0, 0};

static DCIRVAL CALLBACK test_dci_begin(LPVOID surf, LPRECT rc)
{
    (void)surf;
    g_dci_begin_calls++;
    if (rc) g_dci_last_rect = *rc;
    return DCI_OK;
}
static void CALLBACK test_dci_end(LPVOID surf) { (void)surf; g_dci_end_calls++; }
static void CALLBACK test_dci_destroy(LPVOID surf) { (void)surf; g_dci_destroy_calls++; }
static DCIRVAL CALLBACK test_dci_draw(LPVOID surf) { (void)surf; g_dci_draw_calls++; return DCI_OK; }
static DCIRVAL CALLBACK test_dci_clip(LPVOID surf, LPRGNDATA rgn) { (void)surf; (void)rgn; g_dci_clip_calls++; return DCI_OK; }
static DCIRVAL CALLBACK test_dci_dest(LPVOID surf, LPRECT dst, LPRECT src) { (void)surf; (void)dst; (void)src; g_dci_dest_calls++; return DCI_OK; }

static void test_dciman32(void *noaccess)
{
    HMODULE m = LoadLibraryW(L"dciman32.dll");
    CHECK(m != NULL, "LoadLibraryW(dciman32.dll)");
    if (!m) return;

    typedef DCIRVAL (WINAPI *pBegin)(LPDCISURFACEINFO, int, int, int, int);
    typedef void    (WINAPI *pEnd)(LPDCISURFACEINFO);
    typedef void    (WINAPI *pDestroy)(LPDCISURFACEINFO);
    typedef DCIRVAL (WINAPI *pDraw)(LPDCIOFFSCREEN);
    typedef DCIRVAL (WINAPI *pClip)(LPDCIOFFSCREEN, LPRGNDATA);
    typedef DCIRVAL (WINAPI *pDest)(LPDCIOFFSCREEN, LPRECT, LPRECT);
    typedef DCIRVAL (WINAPI *pSDC)(LPDCIOFFSCREEN, LPRECT, LPRECT, LPRGNDATA);

    pBegin   fBegin   = (pBegin)gpa(m, "DCIBeginAccess");
    pEnd     fEnd     = (pEnd)gpa(m, "DCIEndAccess");
    pDestroy fDestroy = (pDestroy)gpa(m, "DCIDestroy");
    pDraw    fDraw    = (pDraw)gpa(m, "DCIDraw");
    pClip    fClip    = (pClip)gpa(m, "DCISetClipList");
    pDest    fDest    = (pDest)gpa(m, "DCISetDestination");
    pSDC     fSDC     = (pSDC)gpa(m, "DCISetSrcDestClip");
    if (!fBegin || !fEnd || !fDestroy || !fDraw || !fClip || !fDest || !fSDC) return;

    /* NULL / NOACCESS / truncated dwSize safety */
    CHECK(fBegin(NULL, 0, 0, 10, 10) == DCI_FAIL_GENERIC, "DCIBeginAccess(NULL)");
    CHECK(fBegin((LPDCISURFACEINFO)noaccess, 0, 0, 10, 10) == DCI_FAIL_INVALIDSURFACE, "DCIBeginAccess(noaccess)");
    fEnd(NULL);
    fEnd((LPDCISURFACEINFO)noaccess);
    fDestroy(NULL);
    fDestroy((LPDCISURFACEINFO)noaccess);
    CHECK(fDraw(NULL) == DCI_FAIL_GENERIC, "DCIDraw(NULL)");
    CHECK(fDraw((LPDCIOFFSCREEN)noaccess) == DCI_FAIL_INVALIDSURFACE, "DCIDraw(noaccess)");

    DCISURFACEINFO small_surf;
    memset(&small_surf, 0, sizeof(small_surf));
    small_surf.dwSize = 16;
    CHECK(fBegin(&small_surf, 0, 0, 10, 10) == DCI_FAIL_INVALIDSURFACE, "DCIBeginAccess(small dwSize)");

    /* Valid surface without callbacks -> DCI_FAIL_UNSUPPORTED */
    DCISURFACEINFO empty_surf;
    memset(&empty_surf, 0, sizeof(empty_surf));
    empty_surf.dwSize = sizeof(empty_surf);
    CHECK(fBegin(&empty_surf, 1, 2, 10, 20) == DCI_FAIL_UNSUPPORTED, "DCIBeginAccess(no cb)");
    CHECK(fBegin(&empty_surf, 1, 2, -5, 20) == DCI_ERR_INVALIDRECT, "DCIBeginAccess(neg dx)");
    CHECK(fBegin(&empty_surf, 0x7FFFFFF0, 0, 100, 10) == DCI_ERR_INVALIDRECT, "DCIBeginAccess(overflow)");

    /* Valid offscreen surface with all callbacks installed */
    DCIOFFSCREEN off;
    memset(&off, 0, sizeof(off));
    off.dciInfo.dwSize = sizeof(off);
    off.dciInfo.BeginAccess = test_dci_begin;
    off.dciInfo.EndAccess = test_dci_end;
    off.dciInfo.DestroySurface = test_dci_destroy;
    off.Draw = test_dci_draw;
    off.SetClipList = test_dci_clip;
    off.SetDestination = test_dci_dest;

    CHECK(fBegin(&off.dciInfo, 10, 20, 30, 40) == DCI_OK, "DCIBeginAccess(cb)");
    CHECK(g_dci_begin_calls == 1 && g_dci_last_rect.left == 10 && g_dci_last_rect.top == 20 &&
          g_dci_last_rect.right == 40 && g_dci_last_rect.bottom == 60, "DCIBeginAccess rect");
    fEnd(&off.dciInfo);
    CHECK(g_dci_end_calls == 1, "DCIEndAccess callback invoked");
    CHECK(fDraw(&off) == DCI_OK && g_dci_draw_calls == 1, "DCIDraw callback");
    CHECK(fClip(&off, NULL) == DCI_OK && g_dci_clip_calls == 1, "DCISetClipList callback");
    RECT r1 = {0, 0, 10, 10};
    CHECK(fDest(&off, &r1, &r1) == DCI_OK && g_dci_dest_calls == 1, "DCISetDestination callback");
    CHECK(fSDC(&off, &r1, &r1, NULL) == DCI_OK && g_dci_clip_calls == 2 && g_dci_dest_calls == 2, "DCISetSrcDestClip");
    fDestroy(&off.dciInfo);
    CHECK(g_dci_destroy_calls == 1, "DCIDestroy callback invoked");

    /* Unmapped guest callback pointers must fail safely without SIGSEGV */
    DCIOFFSCREEN bad_cb;
    memset(&bad_cb, 0, sizeof(bad_cb));
    bad_cb.dciInfo.dwSize = sizeof(bad_cb);
    bad_cb.dciInfo.BeginAccess = (DCIRVAL (CALLBACK *)(LPVOID, LPRECT))noaccess;
    bad_cb.dciInfo.EndAccess = (void (CALLBACK *)(LPVOID))noaccess;
    bad_cb.dciInfo.DestroySurface = (void (CALLBACK *)(LPVOID))noaccess;
    bad_cb.Draw = (DCIRVAL (CALLBACK *)(LPVOID))noaccess;
    bad_cb.SetClipList = (DCIRVAL (CALLBACK *)(LPVOID, LPRGNDATA))noaccess;
    bad_cb.SetDestination = (DCIRVAL (CALLBACK *)(LPVOID, LPRECT, LPRECT))noaccess;
    CHECK(fBegin(&bad_cb.dciInfo, 0, 0, 10, 10) == DCI_FAIL_INVALIDSURFACE, "DCIBeginAccess(bad cb)");
    fEnd(&bad_cb.dciInfo);
    fDestroy(&bad_cb.dciInfo);
    CHECK(fDraw(&bad_cb) == DCI_FAIL_INVALIDSURFACE, "DCIDraw(bad cb)");
    CHECK(fClip(&bad_cb, NULL) == DCI_FAIL_INVALIDSURFACE, "DCISetClipList(bad cb)");
    CHECK(fDest(&bad_cb, &r1, &r1) == DCI_FAIL_INVALIDSURFACE, "DCISetDestination(bad cb)");
    CHECK(fSDC(&bad_cb, &r1, &r1, NULL) == DCI_FAIL_INVALIDSURFACE, "DCISetSrcDestClip(bad cb)");
}

/* ================================================================ 2. comsvcs.dll */

static const GUID kCLSID_CServiceConfig   = { 0xecabb0c8, 0x7f19, 0x11d2, { 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a } };
static const GUID kIID_IObjectContext     = { 0x51372ae0, 0xcae7, 0x11cf, { 0xbe, 0x81, 0x00, 0xaa, 0x00, 0xa2, 0xfa, 0x25 } };
static const GUID kIID_IMTSActivity       = { 0x51372aeb, 0xcae7, 0x11cf, { 0xbe, 0x81, 0x00, 0xaa, 0x00, 0xa2, 0xfa, 0x25 } };
static const GUID kIID_IContextState      = { 0x3c05e54b, 0xa42a, 0x11d2, { 0xaf, 0xc4, 0x00, 0xc0, 0x4f, 0x8e, 0xe1, 0xc4 } };
static const GUID kIID_ITransactionStatus = { 0x594be71a, 0x4bc4, 0x438b, { 0x91, 0x97, 0xcf, 0xd1, 0x76, 0x24, 0x8b, 0x09 } };
static const GUID kIID_IServiceActivity   = { 0x67532e0c, 0x9e2f, 0x4450, { 0xa3, 0x54, 0x03, 0x56, 0x33, 0x94, 0x4e, 0x17 } };
static const GUID kIID_DummyUnknown       = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

typedef struct IObjectContext_t IObjectContext_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObjectContext_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObjectContext_t *);
    ULONG   (WINAPI *Release)(IObjectContext_t *);
    HRESULT (WINAPI *CreateInstance)(IObjectContext_t *, REFCLSID, REFIID, void **);
    HRESULT (WINAPI *SetComplete)(IObjectContext_t *);
    HRESULT (WINAPI *SetAbort)(IObjectContext_t *);
    HRESULT (WINAPI *EnableCommit)(IObjectContext_t *);
    HRESULT (WINAPI *DisableCommit)(IObjectContext_t *);
    BOOL    (WINAPI *IsInTransaction)(IObjectContext_t *);
    BOOL    (WINAPI *IsSecurityEnabled)(IObjectContext_t *);
    HRESULT (WINAPI *IsCallerInRole)(IObjectContext_t *, WCHAR *, BOOL *);
} IObjectContext_vtbl;
struct IObjectContext_t { const IObjectContext_vtbl *lpVtbl; };

typedef struct IContextState_t IContextState_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IContextState_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IContextState_t *);
    ULONG   (WINAPI *Release)(IContextState_t *);
    HRESULT (WINAPI *SetDeactivateOnReturn)(IContextState_t *, SHORT);
    HRESULT (WINAPI *GetDeactivateOnReturn)(IContextState_t *, SHORT *);
    HRESULT (WINAPI *SetMyTransactionVote)(IContextState_t *, int);
    HRESULT (WINAPI *GetMyTransactionVote)(IContextState_t *, int *);
} IContextState_vtbl;
struct IContextState_t { const IContextState_vtbl *lpVtbl; };

typedef struct IServiceCall_t IServiceCall_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IServiceCall_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IServiceCall_t *);
    ULONG   (WINAPI *Release)(IServiceCall_t *);
    HRESULT (WINAPI *OnCall)(IServiceCall_t *);
} IServiceCall_vtbl;
struct IServiceCall_t { const IServiceCall_vtbl *lpVtbl; };

typedef struct IServiceActivity_t IServiceActivity_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IServiceActivity_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IServiceActivity_t *);
    ULONG   (WINAPI *Release)(IServiceActivity_t *);
    HRESULT (WINAPI *SynchronousCall)(IServiceActivity_t *, IServiceCall_t *);
    HRESULT (WINAPI *AsynchronousCall)(IServiceActivity_t *, IServiceCall_t *);
    HRESULT (WINAPI *BindToCurrentThread)(IServiceActivity_t *);
    HRESULT (WINAPI *UnbindFromThread)(IServiceActivity_t *);
} IServiceActivity_vtbl;
struct IServiceActivity_t { const IServiceActivity_vtbl *lpVtbl; };

typedef struct IMTSActivity_t IMTSActivity_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMTSActivity_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMTSActivity_t *);
    ULONG   (WINAPI *Release)(IMTSActivity_t *);
    HRESULT (WINAPI *SynchronousCall)(IMTSActivity_t *, IServiceCall_t *);
    HRESULT (WINAPI *AsyncCall)(IMTSActivity_t *, IServiceCall_t *);
    void    (WINAPI *Reserved1)(IMTSActivity_t *);
    HRESULT (WINAPI *BindToCurrentThread)(IMTSActivity_t *);
    HRESULT (WINAPI *UnbindFromThread)(IMTSActivity_t *);
} IMTSActivity_vtbl;
struct IMTSActivity_t { const IMTSActivity_vtbl *lpVtbl; };

typedef struct {
    const void *lpVtbl;
    LONG        refs;
    HRESULT     last_status;
    int         set_calls;
} TestTxStatus;

static HRESULT WINAPI txstatus_qi(void *self, REFIID riid, void **out)
{
    TestTxStatus *t = (TestTxStatus *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ITransactionStatus)) {
        InterlockedIncrement(&t->refs);
        *out = t;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI txstatus_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestTxStatus *)self)->refs); }
static ULONG WINAPI txstatus_release(void *self) { return (ULONG)InterlockedDecrement(&((TestTxStatus *)self)->refs); }
static HRESULT WINAPI txstatus_set(void *self, HRESULT hr)
{
    TestTxStatus *t = (TestTxStatus *)self;
    t->last_status = hr;
    t->set_calls++;
    return S_OK;
}
static HRESULT WINAPI txstatus_get(void *self, HRESULT *phr)
{
    if (!phr) return E_POINTER;
    *phr = ((TestTxStatus *)self)->last_status;
    return S_OK;
}
static const struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetTransactionStatus)(void *, HRESULT);
    HRESULT (WINAPI *GetTransactionStatus)(void *, HRESULT *);
} kTxStatusVtbl = { txstatus_qi, txstatus_addref, txstatus_release, txstatus_set, txstatus_get };

typedef HRESULT (WINAPI *pGetObjectContext_t)(void **);
static pGetObjectContext_t g_fn_GetObjectContext = NULL;

typedef struct {
    const IServiceCall_vtbl *lpVtbl;
    LONG   refs;
    LONG   calls;
    BOOL   had_ctx;
    HRESULT ret_hr;
    HANDLE ev;
} TestServiceCall;

static HRESULT WINAPI svccall_qi(IServiceCall_t *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((TestServiceCall *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI svccall_addref(IServiceCall_t *self) { return (ULONG)InterlockedIncrement(&((TestServiceCall *)self)->refs); }
static ULONG WINAPI svccall_release(IServiceCall_t *self)
{
    TestServiceCall *c = (TestServiceCall *)self;
    LONG r = InterlockedDecrement(&c->refs);
    if (r == 1 && c->ev) SetEvent(c->ev);
    return (ULONG)r;
}
static HRESULT WINAPI svccall_oncall(IServiceCall_t *self)
{
    TestServiceCall *c = (TestServiceCall *)self;
    InterlockedIncrement(&c->calls);
    if (g_fn_GetObjectContext) {
        IObjectContext_t *ctx = NULL;
        if (g_fn_GetObjectContext((void **)&ctx) == S_OK && ctx) {
            c->had_ctx = TRUE;
            ctx->lpVtbl->Release(ctx);
        }
    }
    return c->ret_hr;
}
static const IServiceCall_vtbl kServiceCallVtbl = { svccall_qi, svccall_addref, svccall_release, svccall_oncall };

static void test_comsvcs(void *noaccess, void *ro_page)
{
    HMODULE m = LoadLibraryW(L"comsvcs.dll");
    CHECK(m != NULL, "LoadLibraryW(comsvcs.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *pCoCreateActivity)(IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *pCoEnterServiceDomain)(IUnknown *);
    typedef void    (WINAPI *pCoLeaveServiceDomain)(IUnknown *);
    typedef HRESULT (WINAPI *pGetManagedExtensions)(DWORD *);
    typedef HRESULT (WINAPI *pMTSCreateActivity)(REFIID, void **);
    typedef HRESULT (__cdecl *pRecycleSurrogate)(LONG);
    typedef void *  (__cdecl *pSafeRef)(REFIID, IUnknown *);
    typedef HRESULT (WINAPI *pCoLoadServices)(REFCLSID, void *, REFIID, void **);
    typedef LONG    (WINAPI *pExceptionFilter)(EXCEPTION_POINTERS *, LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *pLogError)(HRESULT, int, LPCWSTR, BOOL);
    typedef HRESULT (WINAPI *pCosGetCallContext)(REFIID, void **);
    typedef HRESULT (WINAPI *pDispManGetContext)(ULONG_PTR *, DWORD *);
    typedef HRESULT (WINAPI *pGetMTAMetrics)(void *);
    typedef HRESULT (WINAPI *pGetTrkSvr)(REFIID, void **);
    typedef void    (WINAPI *pMiniDumpW)(HWND, HINSTANCE, LPWSTR, int);

    pCoCreateActivity     fCreateAct = (pCoCreateActivity)gpa(m, "CoCreateActivity");
    pCoEnterServiceDomain fEnterDom  = (pCoEnterServiceDomain)gpa(m, "CoEnterServiceDomain");
    pCoLeaveServiceDomain fLeaveDom  = (pCoLeaveServiceDomain)gpa(m, "CoLeaveServiceDomain");
    pGetManagedExtensions fManaged   = (pGetManagedExtensions)gpa(m, "GetManagedExtensions");
    pGetObjectContext_t   fGetObjCtx = (pGetObjectContext_t)gpa(m, "GetObjectContext");
    pMTSCreateActivity    fMtsAct    = (pMTSCreateActivity)gpa(m, "MTSCreateActivity");
    pRecycleSurrogate     fRecycle   = (pRecycleSurrogate)gpa(m, "RecycleSurrogate");
    pSafeRef              fSafeRef   = (pSafeRef)gpa(m, "SafeRef");
    pCoLoadServices       fLoadSvc   = (pCoLoadServices)gpa(m, "CoLoadServices");
    pExceptionFilter      fExFilter  = (pExceptionFilter)gpa(m, "ComSvcsExceptionFilter");
    pLogError             fLogErr    = (pLogError)gpa(m, "ComSvcsLogError");
    pCosGetCallContext    fCosCtx    = (pCosGetCallContext)gpa(m, "CosGetCallContext");
    pDispManGetContext    fDispCtx   = (pDispManGetContext)gpa(m, "DispManGetContext");
    pGetMTAMetrics        fMtaMet    = (pGetMTAMetrics)gpa(m, "GetMTAThreadPoolMetrics");
    pGetTrkSvr            fTrkSvr    = (pGetTrkSvr)gpa(m, "GetTrkSvrObject");
    pMiniDumpW            fMiniDump  = (pMiniDumpW)gpa(m, "MiniDumpW");
    void                 *fCosOrd5   = (void *)GetProcAddress(m, MAKEINTRESOURCEA(5));
    void                 *fMiniOrd24 = (void *)GetProcAddress(m, MAKEINTRESOURCEA(24));
    CHECK(fCosOrd5 != NULL, "comsvcs ordinal #5 (CosGetCallContext)");
    CHECK(fMiniOrd24 != NULL, "comsvcs ordinal #24 (MiniDumpW)");
    g_fn_GetObjectContext = fGetObjCtx;
    if (!fCreateAct || !fEnterDom || !fLeaveDom || !fManaged || !fGetObjCtx || !fMtsAct ||
        !fRecycle || !fSafeRef || !fLoadSvc || !fExFilter || !fLogErr || !fCosCtx ||
        !fDispCtx || !fMtaMet || !fTrkSvr || !fMiniDump)
        return;

    /* GetManagedExtensions */
    DWORD exts = 0;
    CHECK(fManaged(NULL) == E_POINTER, "GetManagedExtensions(NULL)");
    CHECK(fManaged((DWORD *)ro_page) == E_POINTER, "GetManagedExtensions(RO)");
    CHECK(fManaged(&exts) == S_OK && exts == 1, "GetManagedExtensions -> 1 (got %lu)", exts);

    /* GetObjectContext outside service domain -> CONTEXT_E_NOCONTEXT */
    void *ctx_raw = (void *)(uintptr_t)0xdead;
    CHECK(fGetObjCtx(NULL) == E_POINTER, "GetObjectContext(NULL)");
    CHECK(fGetObjCtx((void **)ro_page) == E_POINTER, "GetObjectContext(RO)");
    CHECK(fGetObjCtx(&ctx_raw) == (HRESULT)0x8004E004u && ctx_raw == NULL, "GetObjectContext outside domain");

    /* RecycleSurrogate outside dllhost -> CONTEXT_E_NOCONTEXT */
    CHECK(fRecycle(0) == (HRESULT)0x8004E004u, "RecycleSurrogate(0)");

    /* Create CServiceConfig via CoCreateInstance and CoLoadServices */
    IUnknown *cfg = NULL;
    CHECK(CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&cfg) == S_OK && cfg,
          "CoCreateInstance(CLSID_CServiceConfig)");
    IUnknown *cfg2 = NULL;
    CHECK(fLoadSvc(&kCLSID_CServiceConfig, NULL, &IID_IUnknown, (void **)&cfg2) == S_OK && cfg2, "CoLoadServices(CServiceConfig)");
    if (cfg2) IUnknown_Release(cfg2);
    CHECK(fLoadSvc(&kIID_DummyUnknown, NULL, &IID_IUnknown, (void **)&cfg2) == REGDB_E_CLASSNOTREG && cfg2 == NULL,
          "CoLoadServices(unknown CLSID)");
    CHECK(fLoadSvc(&kCLSID_CServiceConfig, NULL, &IID_IUnknown, NULL) == E_POINTER, "CoLoadServices(NULL out)");
    CHECK(fLoadSvc(NULL, NULL, &IID_IUnknown, (void **)&cfg2) == E_INVALIDARG, "CoLoadServices(NULL clsid)");

    /* SafeRef */
    CHECK(fSafeRef(NULL, cfg) == NULL, "SafeRef(NULL iid)");
    CHECK(fSafeRef(&IID_IUnknown, NULL) == NULL, "SafeRef(NULL unk)");
    CHECK(fSafeRef(&IID_IUnknown, (IUnknown *)noaccess) == NULL, "SafeRef(noaccess)");
    if (cfg) {
        IUnknown *sr = (IUnknown *)fSafeRef(&IID_IUnknown, cfg);
        CHECK(sr != NULL, "SafeRef(valid)");
        if (sr) IUnknown_Release(sr);
        CHECK(fSafeRef(&kIID_DummyUnknown, cfg) == NULL, "SafeRef(unsupported iid)");
    }

    /* CoEnterServiceDomain / GetObjectContext / IContextState / CoLeaveServiceDomain */
    CHECK(fEnterDom(NULL) == E_INVALIDARG, "CoEnterServiceDomain(NULL)");
    CHECK(fEnterDom((IUnknown *)noaccess) == E_INVALIDARG, "CoEnterServiceDomain(noaccess)");
    if (cfg) {
        CHECK(fEnterDom(cfg) == S_OK, "CoEnterServiceDomain(cfg)");
        IObjectContext_t *oc = NULL;
        CHECK(fGetObjCtx((void **)&oc) == S_OK && oc != NULL, "GetObjectContext inside domain");
        if (oc) {
            CHECK(oc->lpVtbl->IsInTransaction(oc) == FALSE, "IsInTransaction");
            CHECK(oc->lpVtbl->IsSecurityEnabled(oc) == FALSE, "IsSecurityEnabled");
            BOOL in_role = FALSE;
            CHECK(oc->lpVtbl->IsCallerInRole(oc, L"Users", &in_role) == S_OK && in_role == TRUE, "IsCallerInRole"); /* Win11 26100 S150-RP-28: TRUE when security disabled */
            IContextState_t *cs = NULL;
            CHECK(oc->lpVtbl->QueryInterface(oc, &kIID_IContextState, (void **)&cs) == S_OK && cs != NULL, "QI IContextState");
            if (cs) {
                int vote = -1;
                SHORT deact = 0;
                CHECK(cs->lpVtbl->SetMyTransactionVote(cs, 1) == S_OK, "SetMyTransactionVote(TxAbort)");
                CHECK(cs->lpVtbl->GetMyTransactionVote(cs, &vote) == S_OK && vote == 1, "GetMyTransactionVote");
                CHECK(cs->lpVtbl->SetDeactivateOnReturn(cs, -1) == S_OK, "SetDeactivateOnReturn");
                CHECK(cs->lpVtbl->GetDeactivateOnReturn(cs, &deact) == S_OK && deact == -1, "GetDeactivateOnReturn");
                cs->lpVtbl->Release(cs);
            }
            oc->lpVtbl->Release(oc);
        }

        /* CosGetCallContext & DispManGetContext inside service domain */
        IObjectContext_t *cos_oc = NULL;
        CHECK(fCosCtx(&kIID_IObjectContext, (void **)&cos_oc) == S_OK && cos_oc != NULL, "CosGetCallContext inside domain");
        if (cos_oc) cos_oc->lpVtbl->Release(cos_oc);

        ULONG_PTR dcid = 0;
        DWORD dflags = 0x1234;
        CHECK(fDispCtx(&dcid, &dflags) == S_OK && dcid != 0 && dflags == 0, "DispManGetContext inside domain");

        TestTxStatus tx = { &kTxStatusVtbl, 1, S_OK, 0 };
        fLeaveDom((IUnknown *)&tx);
        CHECK(tx.set_calls == 1 && tx.last_status == (HRESULT)0x8004E002u,
              "CoLeaveServiceDomain aborted status=0x%lx", (unsigned long)tx.last_status);

        /* Re-enter and commit -> S_OK */
        CHECK(fEnterDom(cfg) == S_OK, "CoEnterServiceDomain(commit)");
        oc = NULL;
        if (fGetObjCtx((void **)&oc) == S_OK && oc) {
            CHECK(oc->lpVtbl->SetComplete(oc) == S_OK, "SetComplete");
            oc->lpVtbl->Release(oc);
        }
        tx.set_calls = 0;
        tx.last_status = E_FAIL;
        fLeaveDom((IUnknown *)&tx);
        CHECK(tx.set_calls == 1 && tx.last_status == S_OK, "CoLeaveServiceDomain commit status=0x%lx", (unsigned long)tx.last_status);

        /* Outside again -> CONTEXT_E_NOCONTEXT */
        ctx_raw = NULL;
        CHECK(fGetObjCtx(&ctx_raw) == (HRESULT)0x8004E004u && ctx_raw == NULL, "GetObjectContext after leave");
    }

    /* CoCreateActivity + SynchronousCall + AsynchronousCall */
    IServiceActivity_t *act = NULL;
    CHECK(fCreateAct(NULL, &kIID_IServiceActivity, (void **)&act) == E_INVALIDARG, "CoCreateActivity(NULL cfg)");
    CHECK(fCreateAct(cfg, &kIID_IServiceActivity, NULL) == E_POINTER, "CoCreateActivity(NULL out)");
    CHECK(fCreateAct(cfg, &kIID_DummyUnknown, (void **)&act) == E_NOINTERFACE && act == NULL, "CoCreateActivity(bad iid)");
    if (cfg && fCreateAct(cfg, &kIID_IServiceActivity, (void **)&act) == S_OK && act) {
        CHECK(act->lpVtbl->BindToCurrentThread(act) == S_OK, "IServiceActivity::BindToCurrentThread");
        TestServiceCall sc = { &kServiceCallVtbl, 1, 0, FALSE, (HRESULT)0x00001234, NULL };
        CHECK(act->lpVtbl->SynchronousCall(act, (IServiceCall_t *)&sc) == (HRESULT)0x00001234 && sc.calls == 1 && sc.had_ctx,
              "IServiceActivity::SynchronousCall");
        CHECK(act->lpVtbl->SynchronousCall(act, NULL) == E_INVALIDARG, "IServiceActivity::SynchronousCall(NULL)");

        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        TestServiceCall asc = { &kServiceCallVtbl, 1, 0, FALSE, S_OK, ev };
        CHECK(act->lpVtbl->AsynchronousCall(act, (IServiceCall_t *)&asc) == S_OK, "IServiceActivity::AsynchronousCall");
        if (ev) {
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0 && asc.calls == 1 && asc.had_ctx,
                  "IServiceActivity::AsynchronousCall completed");
            CloseHandle(ev);
        }
        CHECK(act->lpVtbl->UnbindFromThread(act) == S_OK, "IServiceActivity::UnbindFromThread");
        act->lpVtbl->Release(act);
    }

    /* MTSCreateActivity */
    IMTSActivity_t *mts = NULL;
    CHECK(fMtsAct(NULL, (void **)&mts) == E_INVALIDARG, "MTSCreateActivity(NULL iid)");
    CHECK(fMtsAct(&kIID_IMTSActivity, NULL) == E_POINTER, "MTSCreateActivity(NULL out)");
    CHECK(fMtsAct(&kIID_IMTSActivity, (void **)&mts) == S_OK && mts != NULL, "MTSCreateActivity(IMTSActivity)");
    if (mts) {
        TestServiceCall mc = { &kServiceCallVtbl, 1, 0, FALSE, (HRESULT)0x00005678, NULL };
        CHECK(mts->lpVtbl->SynchronousCall(mts, (IServiceCall_t *)&mc) == (HRESULT)0x00005678 && mc.calls == 1 && mc.had_ctx,
              "IMTSActivity::SynchronousCall");
        mts->lpVtbl->Release(mts);
    }

    /* GetMTAThreadPoolMetrics / GetTrkSvrObject / ComSvcsExceptionFilter / ComSvcsLogError / DispManGetContext */
    DWORD mta[6] = {0};
    CHECK(fMtaMet(NULL) == E_POINTER, "GetMTAThreadPoolMetrics(NULL)");
    CHECK(fMtaMet(ro_page) == E_POINTER, "GetMTAThreadPoolMetrics(RO)");
    CHECK(fMtaMet(mta) == S_OK && mta[0] >= mta[1] && mta[2] >= 1, "GetMTAThreadPoolMetrics valid");

    void *trk = (void *)(uintptr_t)1;
    CHECK(fTrkSvr(&IID_IUnknown, NULL) == E_POINTER, "GetTrkSvrObject(NULL out)");
    CHECK(fTrkSvr(NULL, &trk) == E_INVALIDARG && trk == NULL, "GetTrkSvrObject(NULL iid)");
    CHECK(fTrkSvr(&IID_IUnknown, &trk) == CLASS_E_CLASSNOTAVAILABLE && trk == NULL, "GetTrkSvrObject -> CLASS_E_CLASSNOTAVAILABLE");

    EXCEPTION_RECORD er = {0};
    er.ExceptionCode = 0xC0000005u;
    EXCEPTION_POINTERS ep = { &er, NULL };
    CHECK(fExFilter(NULL, NULL, NULL) == EXCEPTION_CONTINUE_SEARCH, "ComSvcsExceptionFilter(NULL)");
    CHECK(fExFilter((EXCEPTION_POINTERS *)noaccess, NULL, NULL) == EXCEPTION_CONTINUE_SEARCH, "ComSvcsExceptionFilter(noaccess)");
    CHECK(fExFilter(&ep, L"TestMethod", L"TestObj") == EXCEPTION_CONTINUE_SEARCH, "ComSvcsExceptionFilter(valid)");

    CHECK(fLogErr(E_FAIL, 100, (LPCWSTR)noaccess, FALSE) == E_INVALIDARG, "ComSvcsLogError(noaccess)");
    CHECK(fLogErr(E_FAIL, 100, L"test error", FALSE) == S_OK, "ComSvcsLogError(valid)");
    CHECK(fDispCtx(NULL, NULL) == E_POINTER, "DispManGetContext(NULL)");
    CHECK(fCosCtx(NULL, &trk) == E_INVALIDARG, "CosGetCallContext(NULL iid)");

    /* MiniDumpW: invalid args safe + real dump of current process */
    fMiniDump(NULL, NULL, NULL, 0);
    fMiniDump(NULL, NULL, (LPWSTR)noaccess, 0);
    fMiniDump(NULL, NULL, L"notapid", 0);
    {
        WCHAR tmpdir[MAX_PATH], dmp[MAX_PATH], cmd[MAX_PATH + 64];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(dmp, L"%swave1166_comsvcs_%lu.dmp", tmpdir, (unsigned long)GetCurrentProcessId());
        wsprintfW(cmd, L"%lu \"%s\" full", (unsigned long)GetCurrentProcessId(), dmp);
        fMiniDump(NULL, NULL, cmd, 0);
        HANDLE hf = CreateFileW(dmp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "MiniDumpW created dump file");
        if (hf != INVALID_HANDLE_VALUE) {
            char sig[4] = {0};
            DWORD rd = 0;
            CHECK(ReadFile(hf, sig, 4, &rd, NULL) && rd == 4 && memcmp(sig, "MDMP", 4) == 0,
                  "MiniDumpW header MDMP");
            CloseHandle(hf);
            DeleteFileW(dmp);
        }
    }

    if (cfg) IUnknown_Release(cfg);
}

/* ================================================================ 3. xpsprint.dll */

typedef struct {
    UINT32  jobId;
    INT32   currentDocument;
    INT32   currentPage;
    INT32   currentPageTotal;
    INT32   completion;
    HRESULT jobStatus;
} XPS_JOB_STATUS_t;

typedef struct IXpsPrintJob_t IXpsPrintJob_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXpsPrintJob_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXpsPrintJob_t *);
    ULONG   (WINAPI *Release)(IXpsPrintJob_t *);
    HRESULT (WINAPI *Cancel)(IXpsPrintJob_t *);
    HRESULT (WINAPI *GetJobStatus)(IXpsPrintJob_t *, XPS_JOB_STATUS_t *);
} IXpsPrintJob_vtbl;
struct IXpsPrintJob_t { const IXpsPrintJob_vtbl *lpVtbl; };

typedef struct IXpsPrintJobStream_t IXpsPrintJobStream_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXpsPrintJobStream_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXpsPrintJobStream_t *);
    ULONG   (WINAPI *Release)(IXpsPrintJobStream_t *);
    HRESULT (WINAPI *Read)(IXpsPrintJobStream_t *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(IXpsPrintJobStream_t *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Close)(IXpsPrintJobStream_t *);
} IXpsPrintJobStream_vtbl;
struct IXpsPrintJobStream_t { const IXpsPrintJobStream_vtbl *lpVtbl; };

typedef struct IXpsOMPackageWriter_t IXpsOMPackageWriter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXpsOMPackageWriter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXpsOMPackageWriter_t *);
    ULONG   (WINAPI *Release)(IXpsOMPackageWriter_t *);
    HRESULT (WINAPI *StartNewDocument)(IXpsOMPackageWriter_t *, void *, void *, void *, void *, void *);
    HRESULT (WINAPI *AddPage)(IXpsOMPackageWriter_t *, void *, const void *, void *, void *, void *, void *);
    HRESULT (WINAPI *AddResource)(IXpsOMPackageWriter_t *, void *);
    HRESULT (WINAPI *Close)(IXpsOMPackageWriter_t *);
    HRESULT (WINAPI *IsClosed)(IXpsOMPackageWriter_t *, BOOL *);
} IXpsOMPackageWriter_vtbl;
struct IXpsOMPackageWriter_t { const IXpsOMPackageWriter_vtbl *lpVtbl; };

typedef struct IXpsOMPackageTarget_t IXpsOMPackageTarget_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXpsOMPackageTarget_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXpsOMPackageTarget_t *);
    ULONG   (WINAPI *Release)(IXpsOMPackageTarget_t *);
    HRESULT (WINAPI *CreateXpsOMPackageWriter)(IXpsOMPackageTarget_t *, void *, void *, void *, IXpsOMPackageWriter_t **);
} IXpsOMPackageTarget_vtbl;
struct IXpsOMPackageTarget_t { const IXpsOMPackageTarget_vtbl *lpVtbl; };

static void test_xpsprint(void *noaccess, void *ro_page)
{
    HMODULE m = LoadLibraryW(L"xpsprint.dll");
    CHECK(m != NULL, "LoadLibraryW(xpsprint.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *pStartJob)(LPCWSTR, LPCWSTR, LPCWSTR, HANDLE, HANDLE, BYTE *, UINT32,
                                        IXpsPrintJob_t **, IXpsPrintJobStream_t **, IXpsPrintJobStream_t **);
    typedef HRESULT (WINAPI *pStartJob1)(LPCWSTR, LPCWSTR, LPCWSTR, HANDLE, HANDLE,
                                         IXpsPrintJob_t **, IXpsOMPackageTarget_t **);

    pStartJob  fJob  = (pStartJob)gpa(m, "StartXpsPrintJob");
    pStartJob1 fJob1 = (pStartJob1)gpa(m, "StartXpsPrintJob1");
    if (!fJob || !fJob1) return;

    IXpsPrintJob_t *job = NULL;
    IXpsPrintJobStream_t *doc = NULL, *ticket = NULL;
    IXpsOMPackageTarget_t *target = NULL;

    /* Invalid parameter / probe checks */
    CHECK(fJob(L"Printer", NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL) == E_POINTER, "StartXpsPrintJob(NULL doc)");
    CHECK(fJob(L"Printer", NULL, NULL, NULL, NULL, NULL, 0, NULL, (IXpsPrintJobStream_t **)ro_page, NULL) == E_POINTER,
          "StartXpsPrintJob(RO doc)");
    CHECK(fJob(NULL, NULL, NULL, NULL, NULL, NULL, 0, &job, &doc, NULL) == E_INVALIDARG && !job && !doc,
          "StartXpsPrintJob(NULL printer)");
    CHECK(fJob(L"", NULL, NULL, NULL, NULL, NULL, 0, &job, &doc, NULL) == (HRESULT)0x80070709u,
          "StartXpsPrintJob(empty printer)");
    CHECK(fJob(L"NonExistent_XPS_Printer_1166", NULL, NULL, NULL, NULL, NULL, 0, &job, &doc, NULL) == (HRESULT)0x80070709u,
          "StartXpsPrintJob(unknown printer)");
    CHECK(fJob(L"Printer", NULL, NULL, NULL, NULL, (BYTE *)noaccess, 4, &job, &doc, NULL) == E_INVALIDARG,
          "StartXpsPrintJob(noaccess pages)");
    CHECK(fJob1(L"Printer", NULL, NULL, NULL, NULL, NULL, NULL) == E_POINTER, "StartXpsPrintJob1(NULL target)");
    CHECK(fJob1(NULL, NULL, NULL, NULL, NULL, &job, &target) == E_INVALIDARG && !job && !target,
          "StartXpsPrintJob1(NULL printer)");

    /* Positive path: StartXpsPrintJob to file with events + stream write + close */
    WCHAR tmpdir[MAX_PATH], xpspath[MAX_PATH], xpspath2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(xpspath, L"%swave1166_job_%lu.xps", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(xpspath2, L"%swave1166_job1_%lu.xps", tmpdir, (unsigned long)GetCurrentProcessId());

    HANDLE ev_prog = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HRESULT hr = fJob(L"XPS Writer", L"TestDoc", xpspath, ev_prog, ev_done, NULL, 0, &job, &doc, &ticket);
    CHECK(hr == S_OK && job && doc && ticket, "StartXpsPrintJob(file) hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && job && doc && ticket) {
        XPS_JOB_STATUS_t st = {0};
        CHECK(job->lpVtbl->GetJobStatus(job, NULL) == E_POINTER, "GetJobStatus(NULL)");
        CHECK(job->lpVtbl->GetJobStatus(job, &st) == S_OK && st.jobId != 0 && st.completion == 0 && st.jobStatus == S_OK,
              "GetJobStatus IN_PROGRESS");
        ULONG rd = 99;
        BYTE dummy[8];
        CHECK(doc->lpVtbl->Read(doc, dummy, sizeof(dummy), &rd) == E_NOTIMPL && rd == 0, "IXpsPrintJobStream::Read");
        const char payload[] = "XPS-DATA-WAVE-1166";
        ULONG wr = 0;
        CHECK(doc->lpVtbl->Write(doc, payload, (ULONG)strlen(payload), &wr) == S_OK && wr == strlen(payload),
              "IXpsPrintJobStream::Write(doc)");
        CHECK(WaitForSingleObject(ev_prog, 1000) == WAIT_OBJECT_0, "progressEvent signaled");
        const char pt[] = "<PrintTicket/>";
        CHECK(ticket->lpVtbl->Write(ticket, pt, (ULONG)strlen(pt), &wr) == S_OK && wr == strlen(pt),
              "IXpsPrintJobStream::Write(ticket)");
        CHECK(ticket->lpVtbl->Close(ticket) == S_OK, "Close(ticket)");
        CHECK(doc->lpVtbl->Close(doc) == S_OK, "Close(doc)");
        CHECK(WaitForSingleObject(ev_done, 1000) == WAIT_OBJECT_0, "completionEvent signaled");
        CHECK(job->lpVtbl->GetJobStatus(job, &st) == S_OK && st.completion == 1 && st.currentDocument == 1 && st.jobStatus == S_OK,
              "GetJobStatus COMPLETED");
        doc->lpVtbl->Release(doc);
        ticket->lpVtbl->Release(ticket);
        job->lpVtbl->Release(job);

        HANDLE hf = CreateFileW(xpspath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open written xps file");
        if (hf != INVALID_HANDLE_VALUE) {
            char buf[64] = {0};
            DWORD n = 0;
            CHECK(ReadFile(hf, buf, sizeof(buf) - 1, &n, NULL) && n == strlen(payload) && strcmp(buf, payload) == 0,
                  "xps file bytes match");
            CloseHandle(hf);
        }
        DeleteFileW(xpspath);
    }

    /* Cancel path */
    ResetEvent(ev_done);
    job = NULL; doc = NULL;
    hr = fJob(L"XPS Writer", L"CancelDoc", xpspath, NULL, ev_done, NULL, 0, &job, &doc, NULL);
    CHECK(hr == S_OK && job && doc, "StartXpsPrintJob(cancel test)");
    if (hr == S_OK && job && doc) {
        CHECK(job->lpVtbl->Cancel(job) == S_OK, "IXpsPrintJob::Cancel");
        CHECK(WaitForSingleObject(ev_done, 1000) == WAIT_OBJECT_0, "cancel signaled completionEvent");
        XPS_JOB_STATUS_t st = {0};
        CHECK(job->lpVtbl->GetJobStatus(job, &st) == S_OK && st.completion == 2 && st.jobStatus == (HRESULT)0x800704C7u,
              "GetJobStatus CANCELLED");
        ULONG wr = 0;
        CHECK(doc->lpVtbl->Write(doc, "abc", 3, &wr) == (HRESULT)0x800704C7u, "Write after Cancel fails");
        doc->lpVtbl->Release(doc);
        job->lpVtbl->Release(job);
        DeleteFileW(xpspath);
    }

    /* StartXpsPrintJob1 + IXpsOMPackageTarget + IXpsOMPackageWriter */
    ResetEvent(ev_done);
    job = NULL; target = NULL;
    hr = fJob1(L"XPS Writer", L"OMDoc", xpspath2, ev_prog, ev_done, &job, &target);
    CHECK(hr == S_OK && job && target, "StartXpsPrintJob1(file)");
    if (hr == S_OK && job && target) {
        IXpsOMPackageWriter_t *writer = NULL;
        DWORD fake_uri = 1, fake_page = 2, fake_res = 3;
        CHECK(target->lpVtbl->CreateXpsOMPackageWriter(target, &fake_uri, NULL, NULL, NULL) == E_POINTER,
              "CreateXpsOMPackageWriter(NULL out)");
        CHECK(target->lpVtbl->CreateXpsOMPackageWriter(target, NULL, NULL, NULL, &writer) == E_POINTER,
              "CreateXpsOMPackageWriter(NULL uri)");
        CHECK(target->lpVtbl->CreateXpsOMPackageWriter(target, &fake_uri, NULL, NULL, &writer) == S_OK && writer,
              "CreateXpsOMPackageWriter(valid)");
        if (writer) {
            BOOL closed = TRUE;
            CHECK(writer->lpVtbl->IsClosed(writer, &closed) == S_OK && closed == FALSE, "writer IsClosed==FALSE");
            CHECK(writer->lpVtbl->StartNewDocument(writer, &fake_uri, NULL, NULL, NULL, NULL) == S_OK, "StartNewDocument");
            CHECK(writer->lpVtbl->AddPage(writer, &fake_page, NULL, NULL, NULL, NULL, NULL) == S_OK, "AddPage");
            CHECK(writer->lpVtbl->AddResource(writer, &fake_res) == S_OK, "AddResource");
            CHECK(writer->lpVtbl->Close(writer) == S_OK, "writer Close");
            CHECK(writer->lpVtbl->IsClosed(writer, &closed) == S_OK && closed == TRUE, "writer IsClosed==TRUE");
            CHECK(WaitForSingleObject(ev_done, 1000) == WAIT_OBJECT_0, "StartXpsPrintJob1 completionEvent");
            XPS_JOB_STATUS_t st = {0};
            CHECK(job->lpVtbl->GetJobStatus(job, &st) == S_OK && st.currentDocument == 1 &&
                  st.currentPage == 1 && st.currentPageTotal == 1 && st.completion == 1,
                  "StartXpsPrintJob1 final status");
            writer->lpVtbl->Release(writer);
        }
        target->lpVtbl->Release(target);
        job->lpVtbl->Release(job);
        DeleteFileW(xpspath2);
    }

    if (ev_prog) CloseHandle(ev_prog);
    if (ev_done) CloseHandle(ev_done);
}

/* ================================================================ 4. xpssvcs.dll */

static void test_xpssvcs(void *noaccess, void *ro_page)
{
    HMODULE m = LoadLibraryW(L"xpssvcs.dll");
    CHECK(m != NULL, "LoadLibraryW(xpssvcs.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *pCreate2)(void *, void **);
    typedef HRESULT (WINAPI *pCreate3)(void *, void *, void **);
    typedef HRESULT (WINAPI *pCreateFH)(HANDLE, void **);
    typedef HRESULT (WINAPI *pDDLog)(LPCWSTR);

    pCreate2  fCons  = (pCreate2)gpa(m, "CreateContainerConsumer");
    pCreate2  fProd  = (pCreate2)gpa(m, "CreateContainerProducer");
    pCreate3  fRRecv = (pCreate3)gpa(m, "CreateReachPackageReceiver");
    pCreate3  fRSend = (pCreate3)gpa(m, "CreateReachPackageSender");
    pCreate2  fSeek  = (pCreate2)gpa(m, "CreateSeekableBuffer");
    pCreateFH fFRecv = (pCreateFH)gpa(m, "CreateStreamReceiverOnFileHandle");
    pCreateFH fFSend = (pCreateFH)gpa(m, "CreateStreamSenderOnFileHandle");
    pCreate2  fISend = (pCreate2)gpa(m, "CreateStreamSenderOnIStream");
    pDDLog    fLog   = (pDDLog)gpa(m, "DDLogHelper");
    if (!fCons || !fProd || !fRRecv || !fRSend || !fSeek || !fFRecv || !fFSend || !fISend || !fLog) return;

    /* CreateSeekableBuffer: round-trip Write / Seek / Read / Stat / Clone */
    IStream *sb = NULL;
    CHECK(fSeek(NULL, NULL) == E_POINTER, "CreateSeekableBuffer(NULL out)");
    CHECK(fSeek(NULL, (void **)ro_page) == E_POINTER, "CreateSeekableBuffer(RO out)");
    CHECK(fSeek(noaccess, (void **)&sb) == E_INVALIDARG && !sb, "CreateSeekableBuffer(noaccess stream)");
    CHECK(fSeek(NULL, (void **)&sb) == S_OK && sb != NULL, "CreateSeekableBuffer(valid)");
    if (sb) {
        const char msg[] = "SeekableXPS";
        ULONG wr = 0, rd = 0;
        CHECK(IStream_Write(sb, msg, (ULONG)strlen(msg), &wr) == S_OK && wr == strlen(msg), "SeekableBuffer Write");
        LARGE_INTEGER zero = { .QuadPart = 0 };
        ULARGE_INTEGER np = { .QuadPart = 99 };
        CHECK(IStream_Seek(sb, zero, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0, "SeekableBuffer Seek");
        char out[32] = {0};
        CHECK(IStream_Read(sb, out, (ULONG)strlen(msg), &rd) == S_OK && rd == strlen(msg) && strcmp(out, msg) == 0,
              "SeekableBuffer Read");
        STATSTG st = {0};
        CHECK(IStream_Stat(sb, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == strlen(msg), "SeekableBuffer Stat");
        IStream *cl = NULL;
        CHECK(IStream_Clone(sb, &cl) == S_OK && cl != NULL, "SeekableBuffer Clone");
        if (cl) IStream_Release(cl);

        /* CreateStreamSenderOnIStream wrapping SeekableBuffer */
        ISequentialStream *ss = NULL;
        CHECK(fISend(NULL, (void **)&ss) == E_INVALIDARG, "CreateStreamSenderOnIStream(NULL)");
        CHECK(fISend(sb, NULL) == E_POINTER, "CreateStreamSenderOnIStream(NULL out)");
        CHECK(fISend(sb, (void **)&ss) == S_OK && ss != NULL, "CreateStreamSenderOnIStream(valid)");
        if (ss) {
            CHECK(ISequentialStream_Write(ss, "!", 1, &wr) == S_OK && wr == 1, "StreamSenderOnIStream Write");
            ISequentialStream_Release(ss);
        }

        /* Container & Reach package consumer/producer/receiver/sender */
        IUnknown *u = NULL;
        CHECK(fCons(NULL, (void **)&u) == E_INVALIDARG, "CreateContainerConsumer(NULL)");
        CHECK(fCons(sb, NULL) == E_POINTER, "CreateContainerConsumer(NULL out)");
        CHECK(fCons(sb, (void **)&u) == S_OK && u, "CreateContainerConsumer(valid)");
        if (u) { IUnknown_Release(u); u = NULL; }

        CHECK(fProd(NULL, (void **)&u) == E_INVALIDARG, "CreateContainerProducer(NULL)");
        CHECK(fProd(sb, (void **)&u) == S_OK && u, "CreateContainerProducer(valid)");
        if (u) { IUnknown_Release(u); u = NULL; }

        CHECK(fRRecv(NULL, NULL, (void **)&u) == E_INVALIDARG, "CreateReachPackageReceiver(NULL)");
        CHECK(fRRecv(sb, NULL, (void **)&u) == S_OK && u, "CreateReachPackageReceiver(valid)");
        if (u) { IUnknown_Release(u); u = NULL; }

        CHECK(fRSend(NULL, NULL, (void **)&u) == E_INVALIDARG, "CreateReachPackageSender(NULL)");
        CHECK(fRSend(sb, NULL, (void **)&u) == S_OK && u, "CreateReachPackageSender(valid)");
        if (u) { IUnknown_Release(u); u = NULL; }

        IStream_Release(sb);
    }

    /* CreateStreamSenderOnFileHandle + CreateStreamReceiverOnFileHandle */
    IStream *fstm = NULL;
    CHECK(fFSend(NULL, (void **)&fstm) == E_INVALIDARG, "CreateStreamSenderOnFileHandle(NULL)");
    CHECK(fFSend(INVALID_HANDLE_VALUE, (void **)&fstm) == E_INVALIDARG, "CreateStreamSenderOnFileHandle(INVALID)");
    CHECK(fFRecv(NULL, (void **)&fstm) == E_INVALIDARG, "CreateStreamReceiverOnFileHandle(NULL)");
    {
        WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(fpath, L"%swave1166_xpssvcs_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "xpssvcs temp file");
        if (hf != INVALID_HANDLE_VALUE) {
            IStream *snd = NULL, *rcv = NULL;
            CHECK(fFSend(hf, (void **)&snd) == S_OK && snd, "CreateStreamSenderOnFileHandle(valid)");
            CHECK(fFRecv(hf, (void **)&rcv) == S_OK && rcv, "CreateStreamReceiverOnFileHandle(valid)");
            if (snd && rcv) {
                ULONG wr = 0, rd = 0;
                CHECK(IStream_Write(snd, "FILE-XPS", 8, &wr) == S_OK && wr == 8, "FileHandleSender Write");
                CHECK(IStream_Commit(snd, 0) == S_OK, "FileHandleSender Commit");
                LARGE_INTEGER z = { .QuadPart = 0 };
                CHECK(IStream_Seek(rcv, z, STREAM_SEEK_SET, NULL) == S_OK, "FileHandleReceiver Seek");
                char buf[16] = {0};
                CHECK(IStream_Read(rcv, buf, 8, &rd) == S_OK && rd == 8 && strcmp(buf, "FILE-XPS") == 0,
                      "FileHandleReceiver Read");
                CHECK(IStream_Read(snd, buf, 4, &rd) == STG_E_ACCESSDENIED, "Sender Read denied");
                CHECK(IStream_Write(rcv, "x", 1, &wr) == STG_E_ACCESSDENIED, "Receiver Write denied");
            }
            if (snd) IStream_Release(snd);
            if (rcv) IStream_Release(rcv);
            CloseHandle(hf);
            DeleteFileW(fpath);
        }
    }

    /* DDLogHelper */
    CHECK(fLog(NULL) == E_INVALIDARG, "DDLogHelper(NULL)");
    CHECK(fLog((LPCWSTR)noaccess) == E_INVALIDARG, "DDLogHelper(noaccess)");
    CHECK(fLog(L"xpssvcs trace message") == S_OK, "DDLogHelper(valid)");
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noaccess != NULL && ro_page != NULL, "VirtualAlloc probe pages");

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_dciman32(noaccess);
    test_comsvcs(noaccess, ro_page);
    test_xpsprint(noaccess, ro_page);
    test_xpssvcs(noaccess, ro_page);
    CoUninitialize();

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (ro_page)  VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        puts("WAVE_1166 OK");
        return 0;
    }
    fprintf(stderr, "WAVE_1166 FAILED (%d failures)\n", g_fails);
    return 1;
}
