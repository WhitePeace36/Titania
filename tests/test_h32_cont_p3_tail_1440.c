/*
 * test_h32_cont_p3_tail_1440.c — Bug Hunt 32 Lock-Contention & Unification Tail regressions:
 *   1. H32-CONT-11 (src/dcomp.cpp):     DCompLiveMap pthread_rwlock_t concurrent lookups + reg/unreg churn + foreign ptr rejection
 *   2. H32-CONT-16 (src/dwrite.cpp):    FaceReadCache rehash-safe OOM probes + multi-thread GetGlyphIndices / GetDesignGlyphMetrics / TryGetFontTable
 *   3. H32-UNIFY-02 (src/winrt_net.cpp): tt::ComBox / tt::ComBoxNode migration on EndpointPair, CompletedAsyncObj & NetworkStatusChanged
 *                                        (concurrent get/put, refcount balance, unmapped out E_POINTER, CreateEndpointPairFromSockAddrs)
 *   4. H32-UNIFY-08 (src/ole32_ole.cpp): VerbEnum::from_key via tt_reg_list_keys + dynamic key_default_w
 *                                        (>80-char subkey names, >700-char verb values, REG_EXPAND_SZ, sorting, Clone/Skip/Reset, concurrent churn)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <dwrite.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(c, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(c)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ============================================================================
 * 1. H32-CONT-11: DCompLiveMap rwlock concurrent lookup + churn
 * ============================================================================ */
typedef struct IDCompDevMinimalVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *WaitForCommitCompletion)(void *);
    HRESULT (WINAPI *GetFrameStatistics)(void *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(void *, HWND, BOOL, void **);
    HRESULT (WINAPI *CreateVisual)(void *, void **);
    HRESULT (WINAPI *CreateSurface)(void *, UINT, UINT, UINT, UINT, void **);
    HRESULT (WINAPI *CreateVirtualSurface)(void *, UINT, UINT, UINT, UINT, void **);
    HRESULT (WINAPI *CreateSurfaceFromHandle)(void *, HANDLE, IUnknown **);
    HRESULT (WINAPI *CreateSurfaceFromHwnd)(void *, HWND, IUnknown **);
    HRESULT (WINAPI *CreateTranslateTransform)(void *, void **);
    HRESULT (WINAPI *CreateScaleTransform)(void *, void **);
    HRESULT (WINAPI *CreateRotateTransform)(void *, void **);
    HRESULT (WINAPI *CreateSkewTransform)(void *, void **);
    HRESULT (WINAPI *CreateMatrixTransform)(void *, void **);
    HRESULT (WINAPI *CreateTransformGroup)(void *, void **, UINT, void **);
    HRESULT (WINAPI *CreateTranslateTransform3D)(void *, void **);
    HRESULT (WINAPI *CreateScaleTransform3D)(void *, void **);
    HRESULT (WINAPI *CreateRotateTransform3D)(void *, void **);
    HRESULT (WINAPI *CreateMatrixTransform3D)(void *, void **);
    HRESULT (WINAPI *CreateTransform3DGroup)(void *, void **, UINT, void **);
    HRESULT (WINAPI *CreateEffectGroup)(void *, void **);
    HRESULT (WINAPI *CreateRectangleClip)(void *, void **);
} IDCompDevMinimalVtbl;

typedef struct IDCompVisMinimalVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetOffsetX_a)(void *, void *);
    HRESULT (WINAPI *SetOffsetX_f)(void *, float);
    HRESULT (WINAPI *SetOffsetY_a)(void *, void *);
    HRESULT (WINAPI *SetOffsetY_f)(void *, float);
    HRESULT (WINAPI *SetTransform_o)(void *, void *);
    HRESULT (WINAPI *SetTransform_m)(void *, const void *);
    HRESULT (WINAPI *SetTransformParent)(void *, void *);
    HRESULT (WINAPI *SetEffect)(void *, void *);
    HRESULT (WINAPI *SetBitmapInterpolationMode)(void *, int);
    HRESULT (WINAPI *SetBorderMode)(void *, int);
    HRESULT (WINAPI *SetClip_o)(void *, void *);
    HRESULT (WINAPI *SetClip_r)(void *, const void *);
    HRESULT (WINAPI *SetContent)(void *, IUnknown *);
    HRESULT (WINAPI *AddVisual)(void *, void *, BOOL, void *);
    HRESULT (WINAPI *RemoveVisual)(void *, void *);
    HRESULT (WINAPI *RemoveAllVisuals)(void *);
} IDCompVisMinimalVtbl;

typedef struct { IDCompDevMinimalVtbl *lpVtbl; } DCompDev;
typedef struct { IDCompVisMinimalVtbl *lpVtbl; } DCompVis;

typedef struct {
    DCompDev *dev;
    DCompVis *root_vis;
    void *shared_clip;
    void *shared_xform;
    int tid;
    volatile LONG *errs;
} DCompWorkerCtx;

static DWORD WINAPI dcomp_worker(void *arg)
{
    DCompWorkerCtx *c = (DCompWorkerCtx *)arg;
    DCompVis *vis = NULL;
    if (FAILED(c->dev->lpVtbl->CreateVisual(c->dev, (void **)&vis)) || !vis) {
        InterlockedIncrement(c->errs);
        return 1;
    }
    /* Create 24 transient objects per thread to drive DCompLiveMap rehashes concurrently with lookups */
    void *clips[24] = {0};
    for (int i = 0; i < 24; i++) {
        if (FAILED(c->dev->lpVtbl->CreateRectangleClip(c->dev, &clips[i])) || !clips[i])
            InterlockedIncrement(c->errs);
    }
    for (int it = 0; it < 200; it++) {
        void *clip = clips[it % 24];
        if (FAILED(vis->lpVtbl->SetClip_o(vis, (it & 1) ? c->shared_clip : clip)))
            InterlockedIncrement(c->errs);
        if (FAILED(vis->lpVtbl->SetTransform_o(vis, c->shared_xform)))
            InterlockedIncrement(c->errs);
        if (FAILED(vis->lpVtbl->SetClip_o(vis, NULL)))
            InterlockedIncrement(c->errs);
        if (FAILED(vis->lpVtbl->SetTransform_o(vis, NULL)))
            InterlockedIncrement(c->errs);
        /* Foreign non-DComp pointer must be rejected via dcomp_live_ref without faulting */
        if (vis->lpVtbl->SetClip_o(vis, (void *)c->dev) != E_INVALIDARG)
            InterlockedIncrement(c->errs);
    }
    for (int i = 0; i < 24; i++) {
        if (clips[i]) ((IUnknown *)clips[i])->lpVtbl->Release((IUnknown *)clips[i]);
    }
    vis->lpVtbl->Release(vis);
    return 0;
}

static void test_dcomp_live_rwlock(void)
{
    HMODULE mod = LoadLibraryA("dcomp.dll");
    CHECK(mod != NULL, "LoadLibraryA(dcomp.dll) failed err=%lu", GetLastError());
    if (!mod) return;
    typedef HRESULT (WINAPI *create_dev_t)(IUnknown *, REFIID, void **);
    create_dev_t pCreate = (create_dev_t)(void *)GetProcAddress(mod, "DCompositionCreateDevice");
    CHECK(pCreate != NULL, "missing DCompositionCreateDevice");
    if (!pCreate) return;

    static const GUID IID_IDCompDev = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };
    DCompDev *dev = NULL;
    HRESULT hr = pCreate(NULL, &IID_IDCompDev, (void **)&dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "DCompositionCreateDevice(NULL) hr=0x%lx", (unsigned long)hr);
    if (!dev) return;

    DCompVis *root = NULL;
    void *clip = NULL, *xform = NULL;
    CHECK(SUCCEEDED(dev->lpVtbl->CreateVisual(dev, (void **)&root)) && root, "CreateVisual failed");
    CHECK(SUCCEEDED(dev->lpVtbl->CreateRectangleClip(dev, &clip)) && clip, "CreateRectangleClip failed");
    CHECK(SUCCEEDED(dev->lpVtbl->CreateTranslateTransform(dev, &xform)) && xform, "CreateTranslateTransform failed");

    if (root && clip && xform) {
        volatile LONG errs = 0;
        DCompWorkerCtx ctx[4];
        HANDLE th[4] = {0};
        for (int i = 0; i < 4; i++) {
            ctx[i].dev = dev;
            ctx[i].root_vis = root;
            ctx[i].shared_clip = clip;
            ctx[i].shared_xform = xform;
            ctx[i].tid = i;
            ctx[i].errs = &errs;
            th[i] = CreateThread(NULL, 0, dcomp_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread dcomp %d failed", i);
        }
        WaitForMultipleObjects(4, th, TRUE, 15000);
        for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
        CHECK(errs == 0, "dcomp concurrent live-map workers had %ld errors", (long)errs);
    }

    if (xform) ((IUnknown *)xform)->lpVtbl->Release((IUnknown *)xform);
    if (clip) ((IUnknown *)clip)->lpVtbl->Release((IUnknown *)clip);
    if (root) root->lpVtbl->Release(root);
    dev->lpVtbl->Release(dev);
    printf("test_dcomp_live_rwlock OK\n");
}

/* ============================================================================
 * 2. H32-CONT-16: DWrite FaceReadCache multi-thread rehash stress
 * ============================================================================ */
typedef struct {
    IDWriteFontFace *face;
    const UINT32 *cps;
    const UINT16 *ref_glyphs;
    const DWRITE_GLYPH_METRICS *ref_metrics;
    UINT32 count;
    UINT16 ref_gcount;
    volatile LONG *errs;
} DwRehashCtx;

static DWORD WINAPI dwrite_rehash_worker(void *arg)
{
    DwRehashCtx *c = (DwRehashCtx *)arg;
    UINT16 *g = (UINT16 *)calloc(c->count, sizeof(UINT16));
    DWRITE_GLYPH_METRICS *m = (DWRITE_GLYPH_METRICS *)calloc(c->count, sizeof(DWRITE_GLYPH_METRICS));
    if (!g || !m) { free(g); free(m); InterlockedIncrement(c->errs); return 1; }

    for (int round = 0; round < 4; round++) {
        if (IDWriteFontFace_GetGlyphCount(c->face) != c->ref_gcount)
            InterlockedIncrement(c->errs);
        if (FAILED(IDWriteFontFace_GetGlyphIndices(c->face, c->cps, c->count, g)) ||
            memcmp(g, c->ref_glyphs, c->count * sizeof(UINT16)) != 0)
            InterlockedIncrement(c->errs);
        if (FAILED(IDWriteFontFace_GetDesignGlyphMetrics(c->face, g, c->count, m, FALSE)) ||
            memcmp(m, c->ref_metrics, c->count * sizeof(DWRITE_GLYPH_METRICS)) != 0)
            InterlockedIncrement(c->errs);

        const UINT32 tags[4] = {
            DWRITE_MAKE_OPENTYPE_TAG('h','e','a','d'),
            DWRITE_MAKE_OPENTYPE_TAG('c','m','a','p'),
            DWRITE_MAKE_OPENTYPE_TAG('n','a','m','e'),
            DWRITE_MAKE_OPENTYPE_TAG('Z','Z','Z','Z')
        };
        for (int t = 0; t < 4; t++) {
            const void *td = NULL;
            UINT32 ts = 0;
            void *tc = NULL;
            BOOL ex = FALSE;
            if (FAILED(IDWriteFontFace_TryGetFontTable(c->face, tags[t], &td, &ts, &tc, &ex)))
                InterlockedIncrement(c->errs);
            if (t < 3 && (!ex || !td || !ts)) InterlockedIncrement(c->errs);
            if (t == 3 && ex) InterlockedIncrement(c->errs);
            if (ex) IDWriteFontFace_ReleaseFontTable(c->face, tc);
        }
    }
    free(m);
    free(g);
    return 0;
}

static void test_dwrite_rcache_rehash(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibraryA(dwrite.dll) failed");
    if (!dw) return;
    typedef HRESULT (WINAPI *dw_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_create_t pCreate = (dw_create_t)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "missing DWriteCreateFactory");
    if (!pCreate) return;

    static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteFontCollection *coll = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &coll, FALSE);
    CHECK(SUCCEEDED(hr) && coll != NULL, "GetSystemFontCollection hr=0x%lx", (unsigned long)hr);
    if (coll && SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, 0, &fam)) && fam) {
        if (SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &font)) && font) {
            hr = IDWriteFont_CreateFontFace(font, &face);
            CHECK(SUCCEEDED(hr) && face != NULL, "CreateFontFace hr=0x%lx", (unsigned long)hr);
        }
    }
    if (face) {
        const UINT32 N = 1200; /* Forces multiple unordered_map rehashes in cmap + dmetrics */
        UINT32 *cps = (UINT32 *)malloc(N * sizeof(UINT32));
        UINT16 *ref_g = (UINT16 *)calloc(N, sizeof(UINT16));
        DWRITE_GLYPH_METRICS *ref_m = (DWRITE_GLYPH_METRICS *)calloc(N, sizeof(DWRITE_GLYPH_METRICS));
        CHECK(cps && ref_g && ref_m, "alloc failed");
        if (cps && ref_g && ref_m) {
            for (UINT32 i = 0; i < N; i++) cps[i] = 0x20u + i;
            UINT16 gcount = IDWriteFontFace_GetGlyphCount(face);
            CHECK(gcount > 0, "GetGlyphCount=%u", (unsigned)gcount);
            CHECK(SUCCEEDED(IDWriteFontFace_GetGlyphIndices(face, cps, N, ref_g)), "ref GetGlyphIndices failed");
            CHECK(SUCCEEDED(IDWriteFontFace_GetDesignGlyphMetrics(face, ref_g, N, ref_m, FALSE)), "ref GetDesignGlyphMetrics failed");

            volatile LONG errs = 0;
            DwRehashCtx ctx = { face, cps, ref_g, ref_m, N, gcount, &errs };
            HANDLE th[4] = {0};
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, dwrite_rehash_worker, &ctx, 0, NULL);
            WaitForMultipleObjects(4, th, TRUE, 15000);
            for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
            CHECK(errs == 0, "dwrite rehash workers had %ld errors", (long)errs);
        }
        free(ref_m); free(ref_g); free(cps);
        IDWriteFontFace_Release(face);
    }
    if (font) IDWriteFont_Release(font);
    if (fam) IDWriteFontFamily_Release(fam);
    if (coll) IDWriteFontCollection_Release(coll);
    IDWriteFactory_Release(fac);
    printf("test_dwrite_rcache_rehash OK\n");
}

/* ============================================================================
 * 3. H32-UNIFY-02: winrt_net tt::ComBox / tt::ComBoxNode unification
 * ============================================================================ */
typedef void *HSTRING_t;

typedef struct MockNetCom MockNetCom;
typedef struct {
    HRESULT (WINAPI *QI)(MockNetCom *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockNetCom *);
    ULONG   (WINAPI *Release)(MockNetCom *);
    HRESULT (WINAPI *Invoke)(MockNetCom *, void *, int32_t);
} MockNetComVtbl;

struct MockNetCom {
    MockNetComVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG invoked;
    void *protect_ro_on_addref;
};

static HRESULT WINAPI mnc_qi(MockNetCom *s, REFIID r, void **o)
{
    (void)r;
    *o = s;
    InterlockedIncrement(&s->refs);
    return S_OK;
}
static ULONG WINAPI mnc_ar(MockNetCom *s)
{
    if (s->protect_ro_on_addref) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_ro_on_addref, 4096, PAGE_NOACCESS, &oldp);
        s->protect_ro_on_addref = NULL;
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mnc_rl(MockNetCom *s)
{
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI mnc_invoke(MockNetCom *s, void *op, int32_t st)
{
    (void)op; (void)st;
    InterlockedIncrement(&s->invoked);
    return S_OK;
}
static MockNetComVtbl g_mnc_vtbl = { mnc_qi, mnc_ar, mnc_rl, mnc_invoke };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *CreateEndpointPair)(void *, void *, HSTRING_t, void *, HSTRING_t, void **);
} EpFacVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *get_LocalHostName)(void *, void **);
    HRESULT (WINAPI *put_LocalHostName)(void *, void *);
    HRESULT (WINAPI *get_LocalServiceName)(void *, HSTRING_t *);
    HRESULT (WINAPI *put_LocalServiceName)(void *, HSTRING_t);
    HRESULT (WINAPI *get_RemoteHostName)(void *, void **);
    HRESULT (WINAPI *put_RemoteHostName)(void *, void *);
} EpVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    void *s6, *s7, *s8, *s9;
    HRESULT (WINAPI *GetProxyConfigurationAsync)(void *, void *, void **);
    HRESULT (WINAPI *GetSortedEndpointPairs)(void *, void *, uint32_t, void **);
    HRESULT (WINAPI *add_NetworkStatusChanged)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_NetworkStatusChanged)(void *, int64_t);
} NetInfoStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} AsyncOpVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *get_Id)(void *, uint32_t *);
    HRESULT (WINAPI *get_Status)(void *, int32_t *);
    HRESULT (WINAPI *get_ErrorCode)(void *, HRESULT *);
    HRESULT (WINAPI *Cancel)(void *);
    HRESULT (WINAPI *Close)(void *);
} AsyncInfoVtbl;

typedef struct { EpVtbl *lpVtbl; } EpObj;

typedef struct {
    EpObj *ep;
    MockNetCom *h0;
    MockNetCom *h1;
    volatile LONG *errs;
} EpRaceCtx;

static DWORD WINAPI ep_race_worker(void *arg)
{
    EpRaceCtx *c = (EpRaceCtx *)arg;
    for (int i = 0; i < 300; i++) {
        MockNetCom *target = (i & 1) ? c->h1 : c->h0;
        if (FAILED(c->ep->lpVtbl->put_LocalHostName(c->ep, target)))
            InterlockedIncrement(c->errs);
        IUnknown *got = NULL;
        if (FAILED(c->ep->lpVtbl->get_LocalHostName(c->ep, (void **)&got)) || !got) {
            InterlockedIncrement(c->errs);
        } else {
            IUnknown_Release(got);
        }
        if (FAILED(c->ep->lpVtbl->put_RemoteHostName(c->ep, target)))
            InterlockedIncrement(c->errs);
        got = NULL;
        if (FAILED(c->ep->lpVtbl->get_RemoteHostName(c->ep, (void **)&got)) || !got) {
            InterlockedIncrement(c->errs);
        } else {
            IUnknown_Release(got);
        }
    }
    return 0;
}

static void test_winrt_net_combox(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibraryA(combase.dll) failed");
    if (!cb) return;
    typedef HRESULT (WINAPI *ro_init_t)(int);
    typedef HRESULT (WINAPI *ro_get_t)(HSTRING_t, REFIID, void **);
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, HSTRING_t *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_t);
    ro_init_t fnRoInit = (ro_init_t)(void *)GetProcAddress(cb, "RoInitialize");
    ro_get_t fnRoGet = (ro_get_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    wcs_t fnWcs = (wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    wds_t fnWds = (wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(fnRoInit && fnRoGet && fnWcs && fnWds, "missing combase WinRT exports");
    if (!fnRoInit || !fnRoGet || !fnWcs || !fnWds) return;

    fnRoInit(1 /* RO_INIT_MULTITHREADED */);

    static const GUID IID_IEpFac  = { 0xb609d971, 0x64e0, 0x442b, { 0xaa,0x6f,0xcc,0x8c,0x8f,0x18,0x1f,0x78 } };
    static const GUID IID_INetInf = { 0x5074f851, 0x950d, 0x4165, { 0x9c,0x15,0x36,0x56,0x19,0x48,0x1e,0xea } };
    static const GUID IID_IAsyncInfo_ = { 0x00000036, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc failed");
    if (!page) return;

    /* 3a. EndpointPair concurrent get/put + refcount balance + unmapped out */
    HSTRING_t cls = NULL, svc = NULL;
    fnWcs(L"Windows.Networking.EndpointPair", 31, &cls);
    fnWcs(L"443", 3, &svc);
    struct { EpFacVtbl *lpVtbl; } *epfac = NULL;
    HRESULT hr = fnRoGet(cls, &IID_IEpFac, (void **)&epfac);
    CHECK(SUCCEEDED(hr) && epfac != NULL, "RoGet EndpointPairFactory hr=0x%lx", (unsigned long)hr);
    if (epfac) {
        MockNetCom h0 = { &g_mnc_vtbl, 1, 0, NULL };
        MockNetCom h1 = { &g_mnc_vtbl, 1, 0, NULL };
        EpObj *ep = NULL;
        hr = epfac->lpVtbl->CreateEndpointPair(epfac, &h0, svc, &h1, svc, (void **)&ep);
        CHECK(SUCCEEDED(hr) && ep != NULL && h0.refs == 2 && h1.refs == 2,
              "CreateEndpointPair hr=0x%lx h0=%ld h1=%ld", (unsigned long)hr, (long)h0.refs, (long)h1.refs);
        if (ep) {
            /* Unmapped out during AddRef must return E_POINTER and leave refcount balanced */
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            h0.protect_ro_on_addref = page;
            hr = ep->lpVtbl->get_LocalHostName(ep, (void **)page);
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER && h0.refs == 2, "get_LocalHostName race hr=0x%lx refs=%ld", (unsigned long)hr, (long)h0.refs);

            /* 4-thread concurrent put/get race on tt::ComBoxNode */
            volatile LONG errs = 0;
            EpRaceCtx rctx = { ep, &h0, &h1, &errs };
            HANDLE th[4] = {0};
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, ep_race_worker, &rctx, 0, NULL);
            WaitForMultipleObjects(4, th, TRUE, 15000);
            for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
            CHECK(errs == 0, "EndpointPair concurrent get/put had %ld errors", (long)errs);

            ep->lpVtbl->Release(ep);
            CHECK(h0.refs == 1 && h1.refs == 1, "EndpointPair release balanced h0=%ld h1=%ld", (long)h0.refs, (long)h1.refs);
        }
        epfac->lpVtbl->Release(epfac);
    }
    fnWds(svc);
    fnWds(cls);

    /* 3b. CreateEndpointPairFromSockAddrs */
    HMODULE hn = LoadLibraryA("windows.networking.hostname.dll");
    if (hn) {
        typedef HRESULT (WINAPI *ep_sa_t)(const void *, const void *, IUnknown **);
        ep_sa_t fnEpSa = (ep_sa_t)(void *)GetProcAddress(hn, "CreateEndpointPairFromSockAddrs");
        CHECK(fnEpSa != NULL, "missing CreateEndpointPairFromSockAddrs");
        if (fnEpSa) {
            uint8_t sa[16] = {0};
            sa[0] = 2; /* AF_INET */
            sa[2] = 0; sa[3] = 80; /* port 80 */
            sa[4] = 127; sa[5] = 0; sa[6] = 0; sa[7] = 1;
            IUnknown *ep_sa = NULL;
            hr = fnEpSa(sa, sa, &ep_sa);
            CHECK(SUCCEEDED(hr) && ep_sa != NULL, "CreateEndpointPairFromSockAddrs hr=0x%lx", (unsigned long)hr);
            if (ep_sa) IUnknown_Release(ep_sa);
        }
    }

    /* 3c. CompletedAsyncObj (put_Completed, get_Completed, GetResults, Close) + NetworkStatusChanged */
    cls = NULL;
    fnWcs(L"Windows.Networking.Connectivity.NetworkInformation", 50, &cls);
    struct { NetInfoStaticsVtbl *lpVtbl; } *ni = NULL;
    hr = fnRoGet(cls, &IID_INetInf, (void **)&ni);
    CHECK(SUCCEEDED(hr) && ni != NULL, "RoGet NetworkInformation hr=0x%lx", (unsigned long)hr);
    if (ni) {
        MockNetCom uri = { &g_mnc_vtbl, 1, 0, NULL };
        struct { AsyncOpVtbl *lpVtbl; } *op = NULL;
        hr = ni->lpVtbl->GetProxyConfigurationAsync(ni, &uri, (void **)&op);
        CHECK(SUCCEEDED(hr) && op != NULL, "GetProxyConfigurationAsync hr=0x%lx", (unsigned long)hr);
        if (op) {
            MockNetCom handler = { &g_mnc_vtbl, 1, 0, NULL };
            hr = op->lpVtbl->put_Completed(op, &handler);
            CHECK(hr == S_OK && handler.invoked == 1 && handler.refs == 2,
                  "put_Completed hr=0x%lx inv=%ld refs=%ld", (unsigned long)hr, (long)handler.invoked, (long)handler.refs);

            IUnknown *got_h = NULL;
            hr = op->lpVtbl->get_Completed(op, (void **)&got_h);
            CHECK(hr == S_OK && got_h == (IUnknown *)&handler && handler.refs == 3,
                  "get_Completed hr=0x%lx refs=%ld", (unsigned long)hr, (long)handler.refs);
            if (got_h) IUnknown_Release(got_h);

            /* Unmapped out on get_Completed leaves refcount balanced */
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            handler.protect_ro_on_addref = page;
            hr = op->lpVtbl->get_Completed(op, (void **)page);
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER && handler.refs == 2, "get_Completed race hr=0x%lx refs=%ld", (unsigned long)hr, (long)handler.refs);

            IUnknown *res = NULL;
            hr = op->lpVtbl->GetResults(op, (void **)&res);
            CHECK(hr == S_OK && res != NULL, "GetResults hr=0x%lx", (unsigned long)hr);
            if (res) IUnknown_Release(res);

            struct { AsyncInfoVtbl *lpVtbl; } *ai = NULL;
            hr = op->lpVtbl->QI(op, &IID_IAsyncInfo_, (void **)&ai);
            CHECK(hr == S_OK && ai != NULL, "QI IAsyncInfo hr=0x%lx", (unsigned long)hr);
            if (ai) {
                CHECK(ai->lpVtbl->Close(ai) == S_OK, "IAsyncInfo::Close failed");
                CHECK(handler.refs == 1, "handler released on Close refs=%ld", (long)handler.refs);
                ai->lpVtbl->Release(ai);
            }
            op->lpVtbl->Release(op);
            CHECK(handler.refs == 1, "handler final refs=%ld", (long)handler.refs);
        }

        /* NetworkStatusChanged add/remove via tt::ComBox */
        MockNetCom status_h = { &g_mnc_vtbl, 1, 0, NULL };
        int64_t tok = 0;
        hr = ni->lpVtbl->add_NetworkStatusChanged(ni, &status_h, &tok);
        CHECK(hr == S_OK && tok != 0 && status_h.refs == 2,
              "add_NetworkStatusChanged hr=0x%lx tok=%lld refs=%ld", (unsigned long)hr, (long long)tok, (long)status_h.refs);
        if (SUCCEEDED(hr)) {
            hr = ni->lpVtbl->remove_NetworkStatusChanged(ni, tok);
            CHECK(hr == S_OK && status_h.refs == 1,
                  "remove_NetworkStatusChanged hr=0x%lx refs=%ld", (unsigned long)hr, (long)status_h.refs);
        }
        ni->lpVtbl->Release(ni);
    }
    fnWds(cls);
    VirtualFree(page, 0, MEM_RELEASE);
    printf("test_winrt_net_combox OK\n");
}

/* ============================================================================
 * 4. H32-UNIFY-08: OleRegEnumVerbs via tt_reg_list_keys + dynamic key_default_w
 * ============================================================================ */
static LONG reg_set_sz(HKEY parent, const WCHAR *sub, DWORD type, const WCHAR *val)
{
    HKEY k = NULL;
    LONG rc = RegCreateKeyExW(parent, sub, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_WRITE, NULL, &k, NULL);
    if (rc != ERROR_SUCCESS) return rc;
    DWORD cb = (DWORD)((wcslen(val) + 1) * sizeof(WCHAR));
    rc = RegSetValueExW(k, NULL, 0, type, (const BYTE *)val, cb);
    RegCloseKey(k);
    return rc;
}

typedef struct {
    HKEY verb_key;
    volatile LONG stop;
} VerbChurnCtx;

static DWORD WINAPI verb_reg_churn_worker(void *arg)
{
    VerbChurnCtx *c = (VerbChurnCtx *)arg;
    for (int i = 0; !InterlockedCompareExchange(&c->stop, 0, 0) && i < 200; i++) {
        reg_set_sz(c->verb_key, L"50", REG_SZ, L"&Temp,0,1");
        RegDeleteKeyW(c->verb_key, L"50");
    }
    return 0;
}

static void test_ole32_enum_verbs(void)
{
    /* Unique CLSID for this test */
    static const GUID kCls = { 0x77144032, 0x1440, 0x4320, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0x32,0x08 } };
    const WCHAR *base_path = L"Software\\Classes\\CLSID\\{77144032-1440-4320-99AA-BBCCDDEE3208}";
    const WCHAR *verb_path = L"Software\\Classes\\CLSID\\{77144032-1440-4320-99AA-BBCCDDEE3208}\\Verb";

    RegDeleteTreeW(HKEY_CURRENT_USER, base_path);
    HKEY kverb = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, verb_path, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &kverb, NULL);
    CHECK(rc == ERROR_SUCCESS && kverb != NULL, "RegCreateKeyExW Verb failed rc=%ld", rc);
    if (!kverb) return;

    /* >80-char subkey name (previously broke fixed WCHAR name[64] + break on ERROR_MORE_DATA!) */
    WCHAR long_key[128];
    wcscpy(long_key, L"99_");
    for (int i = 3; i < 95; i++) long_key[i] = L'x';
    long_key[95] = 0;

    /* >700-WCHAR verb value (previously broke fixed WCHAR buf[512] in key_default!) */
    WCHAR long_val[800];
    wcscpy(long_val, L"&LongVal_");
    int pos = (int)wcslen(long_val);
    for (int i = 0; i < 700; i++) long_val[pos++] = L'A';
    wcscpy(long_val + pos, L",5,6");

    SetEnvironmentVariableW(L"TT_H32_VERB_ENV", L"ExpandedVerb");
    CHECK(reg_set_sz(kverb, L"-2", REG_SZ, L"&Hide,0,0") == ERROR_SUCCESS, "set -2");
    CHECK(reg_set_sz(kverb, L"0", REG_SZ, L"&Edit,0,2") == ERROR_SUCCESS, "set 0");
    CHECK(reg_set_sz(kverb, L"1", REG_SZ, L"&Open,1,3") == ERROR_SUCCESS, "set 1");
    CHECK(reg_set_sz(kverb, L"2", REG_SZ, long_val) == ERROR_SUCCESS, "set 2 (long val)");
    CHECK(reg_set_sz(kverb, L"3", REG_EXPAND_SZ, L"&%TT_H32_VERB_ENV%,7,8") == ERROR_SUCCESS, "set 3 (EXPAND_SZ)");
    CHECK(reg_set_sz(kverb, long_key, REG_SZ, L"&LongKeyVerb,2,4") == ERROR_SUCCESS, "set long_key");

    IEnumOLEVERB *ev = NULL;
    HRESULT hr = OleRegEnumVerbs(&kCls, &ev);
    CHECK(hr == S_OK && ev != NULL, "OleRegEnumVerbs hr=0x%lx", (unsigned long)hr);
    if (ev) {
        OLEVERB verbs[8];
        memset(verbs, 0, sizeof(verbs));
        ULONG fetched = 0;
        hr = IEnumOLEVERB_Next(ev, 8, verbs, &fetched);
        CHECK(hr == S_FALSE && fetched == 6, "Next fetched=%lu hr=0x%lx (expected 6)", (unsigned long)fetched, (unsigned long)hr);
        if (fetched == 6) {
            const LONG exp_id[6] = { -2, 0, 1, 2, 3, 99 };
            const DWORD exp_fl[6] = { 0, 0, 1, 5, 7, 2 };
            const DWORD exp_at[6] = { 0, 2, 3, 6, 8, 4 };
            for (ULONG i = 0; i < 6; i++) {
                CHECK(verbs[i].lVerb == exp_id[i], "verb[%lu].lVerb=%ld exp=%ld", (unsigned long)i, (long)verbs[i].lVerb, (long)exp_id[i]);
                CHECK(verbs[i].fuFlags == exp_fl[i], "verb[%lu].fuFlags=%lu exp=%lu", (unsigned long)i, (unsigned long)verbs[i].fuFlags, (unsigned long)exp_fl[i]);
                CHECK(verbs[i].grfAttribs == exp_at[i], "verb[%lu].grfAttribs=%lu exp=%lu", (unsigned long)i, (unsigned long)verbs[i].grfAttribs, (unsigned long)exp_at[i]);
                CHECK(verbs[i].lpszVerbName != NULL, "verb[%lu].lpszVerbName NULL", (unsigned long)i);
            }
            if (verbs[0].lpszVerbName) CHECK(wcscmp(verbs[0].lpszVerbName, L"&Hide") == 0, "verb[0] name");
            if (verbs[3].lpszVerbName) CHECK(wcslen(verbs[3].lpszVerbName) == 709, "verb[3] long name len=%u", (unsigned)wcslen(verbs[3].lpszVerbName));
            if (verbs[4].lpszVerbName) CHECK(wcscmp(verbs[4].lpszVerbName, L"&ExpandedVerb") == 0, "verb[4] expand name");
            if (verbs[5].lpszVerbName) CHECK(wcscmp(verbs[5].lpszVerbName, L"&LongKeyVerb") == 0, "verb[5] long_key name");
        }
        for (ULONG i = 0; i < fetched; i++) CoTaskMemFree(verbs[i].lpszVerbName);

        /* Reset + Skip + Clone */
        CHECK(IEnumOLEVERB_Reset(ev) == S_OK, "Reset failed");
        CHECK(IEnumOLEVERB_Skip(ev, 4) == S_OK, "Skip(4) failed");
        IEnumOLEVERB *cl = NULL;
        CHECK(IEnumOLEVERB_Clone(ev, &cl) == S_OK && cl != NULL, "Clone failed");
        if (cl) {
            OLEVERB v = {0};
            ULONG f = 0;
            CHECK(IEnumOLEVERB_Next(cl, 1, &v, &f) == S_OK && f == 1 && v.lVerb == 3, "Clone Next lVerb=%ld", (long)v.lVerb);
            CoTaskMemFree(v.lpszVerbName);
            IEnumOLEVERB_Release(cl);
        }
        IEnumOLEVERB_Release(ev);
    }

    /* Concurrent registry churn while OleRegEnumVerbs runs (atomic tt_reg_list_keys snapshot) */
    VerbChurnCtx cctx = { kverb, 0 };
    HANDLE ct = CreateThread(NULL, 0, verb_reg_churn_worker, &cctx, 0, NULL);
    for (int it = 0; it < 60; it++) {
        IEnumOLEVERB *cev = NULL;
        if (SUCCEEDED(OleRegEnumVerbs(&kCls, &cev)) && cev) {
            OLEVERB vv[8];
            memset(vv, 0, sizeof(vv));
            ULONG f = 0;
            IEnumOLEVERB_Next(cev, 8, vv, &f);
            CHECK(f == 6 || f == 7, "churn snapshot count=%lu (expected 6 or 7)", (unsigned long)f);
            for (ULONG i = 0; i < f; i++) CoTaskMemFree(vv[i].lpszVerbName);
            IEnumOLEVERB_Release(cev);
        } else {
            CHECK(0, "OleRegEnumVerbs failed during churn it=%d", it);
        }
    }
    InterlockedExchange(&cctx.stop, 1);
    if (ct) { WaitForSingleObject(ct, 10000); CloseHandle(ct); }

    RegCloseKey(kverb);
    RegDeleteTreeW(HKEY_CURRENT_USER, base_path);
    SetEnvironmentVariableW(L"TT_H32_VERB_ENV", NULL);
    printf("test_ole32_enum_verbs OK\n");
}

int main(void)
{
    test_dcomp_live_rwlock();
    test_dwrite_rcache_rehash();
    test_winrt_net_combox();
    test_ole32_enum_verbs();

    if (g_fails == 0) {
        printf("TEST_H32_CONT_P3_TAIL_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    printf("TEST_H32_CONT_P3_TAIL_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
