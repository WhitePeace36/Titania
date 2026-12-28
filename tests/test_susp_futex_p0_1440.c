/* Regression test for P0 CallRefs double-free under TerminateThread (test_h7_susp_sec_misc_1440 susp_futex)
 * and whole-codebase unwind-entry pop/release siblings:
 *   1. NullRenderer Pause/Stop + TerminateThread (CallRefs 0-ref path + Renderer::on_stop stopping_ underflow/leak)
 *   2. IBindCtx::GetObjectParam + TerminateThread (CallRefs active Refs heap alloc + NoStop pop/delete)
 *   3. IEnumMoniker::Next(8) + TerminateThread (CallRefs Refs::push >4 realloc growth under NoStop)
 *   4. Multi-threaded ID2D1Factory FLock + TerminateThread (atomic lock + unwind entry push/pop, no deadlock)
 *   5. SafeArraySetRecordInfo re-entrant destroy + TerminateThread (SaMark::end() disarms unwind entry before free)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fflush(stdout); g_fails++; } } while (0)

/* ---- Minimal COM interfaces ---- */
DEFINE_GUID(CLSID_NullRenderer_P0,      0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(IID_IBaseFilter_P0,         0x56a86895, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(IID_ID2D1Factory_P0,        0x06152247, 0x6f50, 0x465a, 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07);
DEFINE_GUID(IID_IMFFinalizableSink_P0,  0xeaecb74a, 0x9a50, 0x42ce, 0x95, 0x41, 0x6a, 0x7f, 0x57, 0xaa, 0x4a, 0xd7);

typedef struct IBaseFilter_P0 IBaseFilter_P0;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBaseFilter_P0 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IBaseFilter_P0 *);
    ULONG   (WINAPI *Release)(IBaseFilter_P0 *);
    HRESULT (WINAPI *GetClassID)(IBaseFilter_P0 *, CLSID *);
    HRESULT (WINAPI *Stop)(IBaseFilter_P0 *);
    HRESULT (WINAPI *Pause)(IBaseFilter_P0 *);
    HRESULT (WINAPI *Run)(IBaseFilter_P0 *, LONGLONG);
    HRESULT (WINAPI *GetState)(IBaseFilter_P0 *, DWORD, DWORD *);
} IBaseFilter_P0Vtbl;
struct IBaseFilter_P0 { const IBaseFilter_P0Vtbl *lpVtbl; };

typedef struct {
    DWORD antialiasMode;
    DWORD transformAntialiasMode;
    UINT64 tag1;
    UINT64 tag2;
    float m[6];
} D2D1_DRAWING_STATE_DESC_P0;
typedef struct ID2D1DrawingStateBlock_P0 ID2D1DrawingStateBlock_P0;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ID2D1DrawingStateBlock_P0 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ID2D1DrawingStateBlock_P0 *);
    ULONG   (WINAPI *Release)(ID2D1DrawingStateBlock_P0 *);
    void    (WINAPI *GetFactory)(ID2D1DrawingStateBlock_P0 *, void **);
    void    (WINAPI *GetDescription)(ID2D1DrawingStateBlock_P0 *, D2D1_DRAWING_STATE_DESC_P0 *);
    void    (WINAPI *SetDescription)(ID2D1DrawingStateBlock_P0 *, const D2D1_DRAWING_STATE_DESC_P0 *);
} ID2D1DrawingStateBlock_P0Vtbl;
struct ID2D1DrawingStateBlock_P0 { const ID2D1DrawingStateBlock_P0Vtbl *lpVtbl; };

typedef struct ID2D1Factory_P0 ID2D1Factory_P0;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ID2D1Factory_P0 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ID2D1Factory_P0 *);
    ULONG   (WINAPI *Release)(ID2D1Factory_P0 *);
    HRESULT (WINAPI *ReloadSystemMetrics)(ID2D1Factory_P0 *);
    void    (WINAPI *GetDesktopDpi)(ID2D1Factory_P0 *, float *, float *);
    void   *CreateRectangleGeometry;
    void   *CreateRoundedRectangleGeometry;
    void   *CreateEllipseGeometry;
    void   *CreateGeometryGroup;
    void   *CreateTransformedGeometry;
    void   *CreatePathGeometry;
    void   *CreateStrokeStyle;
    HRESULT (WINAPI *CreateDrawingStateBlock)(ID2D1Factory_P0 *, const D2D1_DRAWING_STATE_DESC_P0 *, IUnknown *, ID2D1DrawingStateBlock_P0 **);
} ID2D1Factory_P0Vtbl;
struct ID2D1Factory_P0 { const ID2D1Factory_P0Vtbl *lpVtbl; };

/* ---- Dummy thread-safe IUnknown ---- */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
} DummyUnk;

static HRESULT WINAPI dummy_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((DummyUnk *)self)->refs);
}
static ULONG WINAPI dummy_release(IUnknown *self)
{
    return (ULONG)InterlockedDecrement(&((DummyUnk *)self)->refs);
}
static const IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

/* ---- 1. NullRenderer Pause/Stop + TerminateThread ---- */
typedef struct {
    IBaseFilter_P0 *flt;
    volatile LONG stop;
    volatile LONG iters;
} RenderCtx;

static DWORD WINAPI render_worker(LPVOID arg)
{
    RenderCtx *ctx = (RenderCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->flt->lpVtbl->Pause(ctx->flt);
        ctx->flt->lpVtbl->Stop(ctx->flt);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_null_renderer_terminate(void)
{
    typedef HRESULT (WINAPI *pCoCreate_t)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL);
    if (!ole) return;
    pCoCreate_t pCoCreate = (pCoCreate_t)(void *)GetProcAddress(ole, "CoCreateInstance");
    CHECK(pCoCreate != NULL);
    if (!pCoCreate) return;

    IBaseFilter_P0 *flt = NULL;
    HRESULT hr = pCoCreate(&CLSID_NullRenderer_P0, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_P0, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL);
    if (!flt) return;

    RenderCtx ca = { flt, 0, 0 }, cb = { flt, 0, 0 }, cc = { flt, 0, 0 };
    HANDLE ta = CreateThread(NULL, 0, render_worker, &ca, 0, NULL);
    HANDLE tc = CreateThread(NULL, 0, render_worker, &cc, 0, NULL);
    CHECK(ta && tc);
    if (ta && tc) {
        for (int i = 0; i < 100; i++) {
            HANDLE tb = CreateThread(NULL, 0, render_worker, &cb, 0, NULL);
            if (!tb) { printf("FAIL line %d: CreateThread round %d err=%lu\n", __LINE__, i, (unsigned long)GetLastError()); fflush(stdout); g_fails++; break; }
            LONG b0 = InterlockedCompareExchange(&cb.iters, 0, 0);
            for (int spin = 0; spin < 300 && InterlockedCompareExchange(&cb.iters, 0, 0) == b0; spin++)
                SwitchToThread();
            TerminateThread(tb, 1);
            CHECK(WaitForSingleObject(tb, 2000) == WAIT_OBJECT_0);
            CloseHandle(tb);
        }
        InterlockedExchange(&ca.stop, 1);
        InterlockedExchange(&cc.stop, 1);
        CHECK(WaitForSingleObject(ta, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(tc, 2000) == WAIT_OBJECT_0);
        CloseHandle(ta);
        CloseHandle(tc);
    }
    /* Verify filter lock and stopping_ counter are intact (no deadlock / underflow) */
    CHECK(SUCCEEDED(flt->lpVtbl->Pause(flt)));
    DWORD st = 99;
    CHECK(SUCCEEDED(flt->lpVtbl->GetState(flt, 100, &st)) && st == 1 /* State_Paused */);
    CHECK(SUCCEEDED(flt->lpVtbl->Stop(flt)));
    CHECK(SUCCEEDED(flt->lpVtbl->GetState(flt, 100, &st)) && st == 0 /* State_Stopped */);
    flt->lpVtbl->Release(flt);
}

/* ---- 2. CallRefs active heap alloc + TerminateThread (IBindCtx::GetObjectParam) ---- */
typedef struct {
    IBindCtx *bc;
    volatile LONG stop;
    volatile LONG iters;
} BindCtxStress;

static DWORD WINAPI bindctx_worker(LPVOID arg)
{
    BindCtxStress *ctx = (BindCtxStress *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        IUnknown *u = NULL;
        if (SUCCEEDED(IBindCtx_GetObjectParam(ctx->bc, (LPOLESTR)L"p0key", &u)) && u)
            IUnknown_Release(u);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_call_refs_active_terminate(void)
{
    typedef HRESULT (WINAPI *pCreateBindCtx_t)(DWORD, LPBC *);
    HMODULE ole = GetModuleHandleA("ole32.dll");
    pCreateBindCtx_t pCreateBindCtx = ole ? (pCreateBindCtx_t)(void *)GetProcAddress(ole, "CreateBindCtx") : NULL;
    CHECK(pCreateBindCtx != NULL);
    if (!pCreateBindCtx) return;

    IBindCtx *bc = NULL;
    CHECK(SUCCEEDED(pCreateBindCtx(0, &bc)) && bc != NULL);
    if (!bc) return;

    DummyUnk dummy = { &g_dummy_vtbl, 1 };
    CHECK(SUCCEEDED(IBindCtx_RegisterObjectParam(bc, (LPOLESTR)L"p0key", (IUnknown *)&dummy)));

    BindCtxStress ca = { bc, 0, 0 }, cb = { bc, 0, 0 };
    HANDLE ta = CreateThread(NULL, 0, bindctx_worker, &ca, 0, NULL);
    CHECK(ta != NULL);
    if (ta) {
        for (int i = 0; i < 80; i++) {
            HANDLE tb = CreateThread(NULL, 0, bindctx_worker, &cb, 0, NULL);
            if (!tb) { printf("FAIL line %d: CreateThread round %d err=%lu\n", __LINE__, i, (unsigned long)GetLastError()); fflush(stdout); g_fails++; break; }
            LONG b0 = InterlockedCompareExchange(&cb.iters, 0, 0);
            for (int spin = 0; spin < 300 && InterlockedCompareExchange(&cb.iters, 0, 0) == b0; spin++)
                SwitchToThread();
            TerminateThread(tb, 1);
            CHECK(WaitForSingleObject(tb, 2000) == WAIT_OBJECT_0);
            CloseHandle(tb);
        }
        InterlockedExchange(&ca.stop, 1);
        CHECK(WaitForSingleObject(ta, 2000) == WAIT_OBJECT_0);
        CloseHandle(ta);
    }
    IUnknown *u = NULL;
    CHECK(SUCCEEDED(IBindCtx_GetObjectParam(bc, (LPOLESTR)L"p0key", &u)) && u == (IUnknown *)&dummy);
    if (u) IUnknown_Release(u);
    CHECK(SUCCEEDED(IBindCtx_RevokeObjectParam(bc, (LPOLESTR)L"p0key")));
    IBindCtx_Release(bc);
}

/* ---- 3. CallRefs >4 inline realloc growth + TerminateThread (IEnumMoniker::Next(8)) ---- */
typedef struct {
    IMoniker *comp;
    volatile LONG stop;
    volatile LONG iters;
} EnumMkStress;

static DWORD WINAPI enummk_worker(LPVOID arg)
{
    EnumMkStress *ctx = (EnumMkStress *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        IEnumMoniker *em = NULL;
        if (SUCCEEDED(IMoniker_Enum(ctx->comp, TRUE, &em)) && em) {
            IMoniker *arr[8] = { 0 };
            ULONG got = 0;
            if (SUCCEEDED(IEnumMoniker_Next(em, 8, arr, &got))) {
                for (ULONG j = 0; j < got; j++)
                    if (arr[j]) IMoniker_Release(arr[j]);
            }
            IEnumMoniker_Release(em);
        }
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_call_refs_realloc_terminate(void)
{
    typedef HRESULT (WINAPI *pCreateItemMoniker_t)(LPCOLESTR, LPCOLESTR, LPMONIKER *);
    typedef HRESULT (WINAPI *pCreateGenericComposite_t)(LPMONIKER, LPMONIKER, LPMONIKER *);
    HMODULE ole = GetModuleHandleA("ole32.dll");
    pCreateItemMoniker_t pItem = ole ? (pCreateItemMoniker_t)(void *)GetProcAddress(ole, "CreateItemMoniker") : NULL;
    pCreateGenericComposite_t pComp = ole ? (pCreateGenericComposite_t)(void *)GetProcAddress(ole, "CreateGenericComposite") : NULL;
    CHECK(pItem && pComp);
    if (!pItem || !pComp) return;

    /* Build an 8-element composite moniker so IEnumMoniker::Next(8) pushes >4 entries into CallRefs (hitting realloc) */
    IMoniker *comp = NULL;
    for (int i = 0; i < 8; i++) {
        WCHAR nm[16];
        swprintf(nm, 16, L"item%d", i);
        IMoniker *m = NULL;
        CHECK(SUCCEEDED(pItem(L"!", nm, &m)) && m != NULL);
        if (!m) break;
        if (!comp) {
            comp = m;
        } else {
            IMoniker *next = NULL;
            CHECK(SUCCEEDED(pComp(comp, m, &next)) && next != NULL);
            IMoniker_Release(comp);
            IMoniker_Release(m);
            comp = next;
        }
    }
    CHECK(comp != NULL);
    if (!comp) return;

    EnumMkStress cb = { comp, 0, 0 };
    for (int i = 0; i < 60; i++) {
        HANDLE tb = CreateThread(NULL, 0, enummk_worker, &cb, 0, NULL);
        if (!tb) { printf("FAIL line %d: CreateThread round %d err=%lu\n", __LINE__, i, (unsigned long)GetLastError()); fflush(stdout); g_fails++; break; }
        LONG b0 = InterlockedCompareExchange(&cb.iters, 0, 0);
        for (int spin = 0; spin < 300 && InterlockedCompareExchange(&cb.iters, 0, 0) == b0; spin++)
            SwitchToThread();
        TerminateThread(tb, 1);
        CHECK(WaitForSingleObject(tb, 2000) == WAIT_OBJECT_0);
        CloseHandle(tb);
    }
    IEnumMoniker *em = NULL;
    CHECK(SUCCEEDED(IMoniker_Enum(comp, TRUE, &em)) && em != NULL);
    if (em) {
        IMoniker *arr[8] = { 0 };
        ULONG got = 0;
        CHECK(SUCCEEDED(IEnumMoniker_Next(em, 8, arr, &got)) && got == 8);
        for (ULONG j = 0; j < got; j++) if (arr[j]) IMoniker_Release(arr[j]);
        IEnumMoniker_Release(em);
    }
    IMoniker_Release(comp);
}

/* ---- 4. Multi-threaded ID2D1Factory FLock + TerminateThread (StateBlock::Get/SetDescription takes FLock) ---- */
typedef struct {
    ID2D1DrawingStateBlock_P0 *sb;
    volatile LONG stop;
    volatile LONG iters;
} D2dStress;

static DWORD WINAPI d2d_worker(LPVOID arg)
{
    D2dStress *ctx = (D2dStress *)arg;
    D2D1_DRAWING_STATE_DESC_P0 d;
    memset(&d, 0, sizeof d);
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->sb->lpVtbl->GetDescription(ctx->sb, &d);
        d.tag1++;
        ctx->sb->lpVtbl->SetDescription(ctx->sb, &d);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_d2d1_mt_flock_terminate(void)
{
    typedef HRESULT (WINAPI *pD2D1CreateFactory_t)(DWORD, REFIID, const void *, void **);
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL);
    if (!d2d) return;
    pD2D1CreateFactory_t pCreate = (pD2D1CreateFactory_t)(void *)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL);
    if (!pCreate) { FreeLibrary(d2d); return; }

    ID2D1Factory_P0 *fac = NULL;
    HRESULT hr = pCreate(1 /* D2D1_FACTORY_TYPE_MULTI_THREADED */, &IID_ID2D1Factory_P0, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL);
    if (!fac) { FreeLibrary(d2d); return; }

    ID2D1DrawingStateBlock_P0 *sb = NULL;
    CHECK(SUCCEEDED(fac->lpVtbl->CreateDrawingStateBlock(fac, NULL, NULL, &sb)) && sb != NULL);
    if (!sb) { fac->lpVtbl->Release(fac); FreeLibrary(d2d); return; }

    D2dStress ca = { sb, 0, 0 }, cb = { sb, 0, 0 };
    HANDLE ta = CreateThread(NULL, 0, d2d_worker, &ca, 0, NULL);
    CHECK(ta != NULL);
    if (ta) {
        for (int i = 0; i < 60; i++) {
            HANDLE tb = CreateThread(NULL, 0, d2d_worker, &cb, 0, NULL);
            if (!tb) { printf("FAIL line %d: CreateThread round %d err=%lu\n", __LINE__, i, (unsigned long)GetLastError()); fflush(stdout); g_fails++; break; }
            LONG b0 = InterlockedCompareExchange(&cb.iters, 0, 0);
            for (int spin = 0; spin < 300 && InterlockedCompareExchange(&cb.iters, 0, 0) == b0; spin++)
                SwitchToThread();
            TerminateThread(tb, 1);
            CHECK(WaitForSingleObject(tb, 2000) == WAIT_OBJECT_0);
            CloseHandle(tb);
        }
        InterlockedExchange(&ca.stop, 1);
        CHECK(WaitForSingleObject(ta, 2000) == WAIT_OBJECT_0);
        CloseHandle(ta);
    }
    /* Verify factory FLock did not leak (GetDescription/SetDescription acquire FLock and must complete immediately) */
    D2D1_DRAWING_STATE_DESC_P0 d;
    memset(&d, 0, sizeof d);
    d.tag1 = 0x12345678u;
    sb->lpVtbl->SetDescription(sb, &d);
    memset(&d, 0, sizeof d);
    sb->lpVtbl->GetDescription(sb, &d);
    CHECK(d.tag1 == 0x12345678u);
    sb->lpVtbl->Release(sb);
    fac->lpVtbl->Release(fac);
    FreeLibrary(d2d);
}

/* ---- 5. SafeArraySetRecordInfo re-entrant destroy + TerminateThread (SaMark::end) ---- */
typedef SAFEARRAY *(WINAPI *pSafeArrayCreateEx_t)(VARTYPE, UINT, SAFEARRAYBOUND *, PVOID);
typedef HRESULT (WINAPI *pSafeArraySetRecordInfo_t)(SAFEARRAY *, IUnknown *);
typedef HRESULT (WINAPI *pSafeArrayDestroyDescriptor_t)(SAFEARRAY *);
static pSafeArrayCreateEx_t g_pSACreateEx;
static pSafeArraySetRecordInfo_t g_pSASetRI;
static pSafeArrayDestroyDescriptor_t g_pSADestroyDesc;

typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    SAFEARRAY *volatile target;
} SelfDestroyingRI;

static ULONG WINAPI ri_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((SelfDestroyingRI *)self)->refs);
}
static ULONG WINAPI ri_release(IUnknown *self)
{
    SelfDestroyingRI *r = (SelfDestroyingRI *)self;
    SAFEARRAY *psa = r->target;
    if (psa) {
        r->target = NULL;
        g_pSADestroyDesc(psa);
    }
    return (ULONG)InterlockedDecrement(&r->refs);
}
static const IUnknownVtbl g_ri_vtbl = { dummy_qi, ri_addref, ri_release };

typedef struct {
    volatile LONG iters;
} SaStress;

static DWORD WINAPI sa_worker(LPVOID arg)
{
    SaStress *ctx = (SaStress *)arg;
    SelfDestroyingRI ri1 = { &g_ri_vtbl, 1000, NULL };
    SelfDestroyingRI ri2 = { &g_ri_vtbl, 1000, NULL };
    SAFEARRAYBOUND b = { 1, 0 };
    for (;;) {
        SAFEARRAY *psa = g_pSACreateEx(VT_RECORD, 1, &b, &ri1);
        if (psa) {
            ri1.target = psa;
            g_pSASetRI(psa, (IUnknown *)&ri2);
            /* psa descriptor was deferred-freed inside SafeArraySetRecordInfo when ri1::Release destroyed it */
        }
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_safearray_recordinfo_terminate(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL);
    if (!oa) return;
    g_pSACreateEx = (pSafeArrayCreateEx_t)(void *)GetProcAddress(oa, "SafeArrayCreateEx");
    g_pSASetRI = (pSafeArraySetRecordInfo_t)(void *)GetProcAddress(oa, "SafeArraySetRecordInfo");
    g_pSADestroyDesc = (pSafeArrayDestroyDescriptor_t)(void *)GetProcAddress(oa, "SafeArrayDestroyDescriptor");
    CHECK(g_pSACreateEx && g_pSASetRI && g_pSADestroyDesc);
    if (!g_pSACreateEx || !g_pSASetRI || !g_pSADestroyDesc) { FreeLibrary(oa); return; }

    SaStress st = { 0 };
    for (int i = 0; i < 60; i++) {
        HANDLE tb = CreateThread(NULL, 0, sa_worker, &st, 0, NULL);
        if (!tb) { printf("FAIL line %d: CreateThread round %d err=%lu\n", __LINE__, i, (unsigned long)GetLastError()); fflush(stdout); g_fails++; break; }
        LONG b0 = InterlockedCompareExchange(&st.iters, 0, 0);
        for (int spin = 0; spin < 200 && InterlockedCompareExchange(&st.iters, 0, 0) == b0; spin++)
            SwitchToThread();
        TerminateThread(tb, 1);
        CHECK(WaitForSingleObject(tb, 2000) == WAIT_OBJECT_0);
        CloseHandle(tb);
    }
    CHECK(InterlockedCompareExchange(&st.iters, 0, 0) > 0);
    FreeLibrary(oa);
}

/* ---- 6. ArchiveMediaSink::BeginFinalize wait + TerminateThread (io_unwound(nullptr) guard) ---- */
typedef struct BlockingByteStream BlockingByteStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(BlockingByteStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(BlockingByteStream *);
    ULONG   (WINAPI *Release)(BlockingByteStream *);
    HRESULT (WINAPI *GetCapabilities)(BlockingByteStream *, DWORD *);
    HRESULT (WINAPI *GetLength)(BlockingByteStream *, ULONGLONG *);
    HRESULT (WINAPI *SetLength)(BlockingByteStream *, ULONGLONG);
    HRESULT (WINAPI *GetCurrentPosition)(BlockingByteStream *, ULONGLONG *);
    HRESULT (WINAPI *SetCurrentPosition)(BlockingByteStream *, ULONGLONG);
    HRESULT (WINAPI *IsEndOfStream)(BlockingByteStream *, BOOL *);
    HRESULT (WINAPI *Read)(BlockingByteStream *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(BlockingByteStream *, BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndRead)(BlockingByteStream *, void *, ULONG *);
    HRESULT (WINAPI *Write)(BlockingByteStream *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(BlockingByteStream *, const BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(BlockingByteStream *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(BlockingByteStream *, int, LONGLONG, DWORD, ULONGLONG *);
    HRESULT (WINAPI *Flush)(BlockingByteStream *);
    HRESULT (WINAPI *Close)(BlockingByteStream *);
} BlockingByteStreamVtbl;
struct BlockingByteStream {
    const BlockingByteStreamVtbl *lpVtbl;
    volatile LONG refs;
    HANDLE ev_in_flush;
    HANDLE ev_release;
};

static HRESULT WINAPI bbs_qi(BlockingByteStream *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s;
    InterlockedIncrement(&s->refs);
    return S_OK;
}
static ULONG WINAPI bbs_addref(BlockingByteStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI bbs_release(BlockingByteStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI bbs_caps(BlockingByteStream *s, DWORD *c) { (void)s; if (c) *c = 7; return S_OK; }
static HRESULT WINAPI bbs_get_u64(BlockingByteStream *s, ULONGLONG *v) { (void)s; if (v) *v = 0; return S_OK; }
static HRESULT WINAPI bbs_set_u64(BlockingByteStream *s, ULONGLONG v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI bbs_eos(BlockingByteStream *s, BOOL *e) { (void)s; if (e) *e = FALSE; return S_OK; }
static HRESULT WINAPI bbs_rw(BlockingByteStream *s, BYTE *b, ULONG n, ULONG *g) { (void)s; (void)b; if (g) *g = n; return S_OK; }
static HRESULT WINAPI bbs_wr(BlockingByteStream *s, const BYTE *b, ULONG n, ULONG *g) { (void)s; (void)b; if (g) *g = n; return S_OK; }
static HRESULT WINAPI bbs_async(BlockingByteStream *s, BYTE *b, ULONG n, void *c, IUnknown *st) { (void)s; (void)b; (void)n; (void)c; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI bbs_async_w(BlockingByteStream *s, const BYTE *b, ULONG n, void *c, IUnknown *st) { (void)s; (void)b; (void)n; (void)c; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI bbs_end(BlockingByteStream *s, void *r, ULONG *g) { (void)s; (void)r; if (g) *g = 0; return E_NOTIMPL; }
static HRESULT WINAPI bbs_seek(BlockingByteStream *s, int o, LONGLONG off, DWORD f, ULONGLONG *p) { (void)s; (void)o; (void)off; (void)f; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI bbs_flush(BlockingByteStream *s)
{
    SetEvent(s->ev_in_flush);
    WaitForSingleObject(s->ev_release, 3000);
    return S_OK;
}
static HRESULT WINAPI bbs_close(BlockingByteStream *s) { (void)s; return S_OK; }
static const BlockingByteStreamVtbl g_bbs_vtbl = {
    bbs_qi, bbs_addref, bbs_release, bbs_caps, bbs_get_u64, bbs_set_u64, bbs_get_u64, bbs_set_u64,
    bbs_eos, bbs_rw, bbs_async, bbs_end, bbs_wr, bbs_async_w, bbs_end, bbs_seek, bbs_flush, bbs_close
};

typedef struct SimpleAsyncCb SimpleAsyncCb;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(SimpleAsyncCb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(SimpleAsyncCb *);
    ULONG   (WINAPI *Release)(SimpleAsyncCb *);
    HRESULT (WINAPI *GetParameters)(SimpleAsyncCb *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(SimpleAsyncCb *, IUnknown *);
} SimpleAsyncCbVtbl;
struct SimpleAsyncCb {
    const SimpleAsyncCbVtbl *lpVtbl;
    volatile LONG refs;
    HANDLE ev_done;
};
static HRESULT WINAPI sac_qi(SimpleAsyncCb *s, REFIID r, void **o) { (void)r; if (!o) return E_POINTER; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI sac_addref(SimpleAsyncCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI sac_release(SimpleAsyncCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI sac_params(SimpleAsyncCb *s, DWORD *f, DWORD *q) { (void)s; if (f) *f = 0; if (q) *q = 0; return S_OK; }
static HRESULT WINAPI sac_invoke(SimpleAsyncCb *s, IUnknown *res) { (void)res; SetEvent(s->ev_done); return S_OK; }
static const SimpleAsyncCbVtbl g_sac_vtbl = { sac_qi, sac_addref, sac_release, sac_params, sac_invoke };

typedef struct IMFFinalizableSink_P0 IMFFinalizableSink_P0;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFFinalizableSink_P0 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFFinalizableSink_P0 *);
    ULONG   (WINAPI *Release)(IMFFinalizableSink_P0 *);
    void   *GetCharacteristics;
    void   *AddStreamSink;
    void   *RemoveStreamSink;
    void   *GetStreamSinkCount;
    void   *GetStreamSinkByIndex;
    void   *GetStreamSinkById;
    void   *SetPresentationClock;
    void   *GetPresentationClock;
    HRESULT (WINAPI *Shutdown)(IMFFinalizableSink_P0 *);
    HRESULT (WINAPI *BeginFinalize)(IMFFinalizableSink_P0 *, SimpleAsyncCb *, IUnknown *);
    HRESULT (WINAPI *EndFinalize)(IMFFinalizableSink_P0 *, IUnknown *);
} IMFFinalizableSink_P0Vtbl;
struct IMFFinalizableSink_P0 { const IMFFinalizableSink_P0Vtbl *lpVtbl; };

typedef struct {
    IMFFinalizableSink_P0 *fin;
    SimpleAsyncCb *cb;
    HRESULT hr;
} FinWorkerArg;

static DWORD WINAPI fin_worker(LPVOID arg)
{
    FinWorkerArg *a = (FinWorkerArg *)arg;
    a->hr = a->fin->lpVtbl->BeginFinalize(a->fin, a->cb, NULL);
    return 0;
}

static void test_archive_sink_wait_terminate(void)
{
    typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown_t)(void);
    typedef HRESULT (WINAPI *pMFCreateMP3MediaSink_t)(void *, IUnknown **);
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mfp && mf);
    if (!mfp || !mf) return;
    pMFStartup_t pStart = (pMFStartup_t)(void *)GetProcAddress(mfp, "MFStartup");
    pMFShutdown_t pShut = (pMFShutdown_t)(void *)GetProcAddress(mfp, "MFShutdown");
    pMFCreateMP3MediaSink_t pCreate = (pMFCreateMP3MediaSink_t)(void *)GetProcAddress(mf, "MFCreateMP3MediaSink");
    CHECK(pStart && pShut && pCreate);
    if (!pStart || !pShut || !pCreate) return;
    CHECK(SUCCEEDED(pStart(0x00020070u, 0)));

    BlockingByteStream bs = { &g_bbs_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    SimpleAsyncCb cb = { &g_sac_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL) };
    IUnknown *sink = NULL;
    CHECK(SUCCEEDED(pCreate(&bs, &sink)) && sink != NULL);
    if (sink) {
        IMFFinalizableSink_P0 *fin = NULL;
        CHECK(SUCCEEDED(IUnknown_QueryInterface(sink, &IID_IMFFinalizableSink_P0, (void **)&fin)) && fin != NULL);
        if (fin) {
            FinWorkerArg a = { fin, &cb, E_FAIL };
            HANDLE ta = CreateThread(NULL, 0, fin_worker, &a, 0, NULL);
            CHECK(ta != NULL);
            CHECK(WaitForSingleObject(bs.ev_in_flush, 2000) == WAIT_OBJECT_0);
            /* Thread A now holds io_busy_ == true inside Flush(). Spawn Thread B calling BeginFinalize so it
             * blocks in tt_cond_wait_look(&io_cond_, &lock_) with CallEntry u.obj == nullptr, then terminate B! */
            for (int i = 0; i < 8; i++) {
                FinWorkerArg b = { fin, &cb, E_FAIL };
                HANDLE tb = CreateThread(NULL, 0, fin_worker, &b, 0, NULL);
                CHECK(tb != NULL);
                if (tb) {
                    Sleep(15);
                    TerminateThread(tb, 1);
                    CHECK(WaitForSingleObject(tb, 2000) == WAIT_OBJECT_0);
                    CloseHandle(tb);
                }
            }
            SetEvent(bs.ev_release);
            if (ta) {
                CHECK(WaitForSingleObject(ta, 2000) == WAIT_OBJECT_0);
                CloseHandle(ta);
            }
            CHECK(SUCCEEDED(a.hr));
            CHECK(WaitForSingleObject(cb.ev_done, 2000) == WAIT_OBJECT_0);
            fin->lpVtbl->Shutdown(fin);
            fin->lpVtbl->Release(fin);
        }
        IUnknown_Release(sink);
    }
    CloseHandle(bs.ev_in_flush);
    CloseHandle(bs.ev_release);
    CloseHandle(cb.ev_done);
    pShut();
}

int main(void)
{
    typedef HRESULT (WINAPI *pCoInitEx_t)(LPVOID, DWORD);
    typedef void (WINAPI *pCoUninit_t)(void);
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL);
    pCoInitEx_t pCoInitEx = ole ? (pCoInitEx_t)(void *)GetProcAddress(ole, "CoInitializeEx") : NULL;
    pCoUninit_t pCoUninit = ole ? (pCoUninit_t)(void *)GetProcAddress(ole, "CoUninitialize") : NULL;
    CHECK(pCoInitEx && pCoUninit);
    if (!pCoInitEx || !pCoUninit) return 1;

    CHECK(SUCCEEDED(pCoInitEx(NULL, COINIT_MULTITHREADED)));

    test_null_renderer_terminate();
    test_call_refs_active_terminate();
    test_call_refs_realloc_terminate();
    test_d2d1_mt_flock_terminate();
    test_safearray_recordinfo_terminate();
    test_archive_sink_wait_terminate();

    pCoUninit();
    if (g_fails) {
        printf("TEST_SUSP_FUTEX_P0_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SUSP_FUTEX_P0_1440 OK\n");
    return 0;
}
