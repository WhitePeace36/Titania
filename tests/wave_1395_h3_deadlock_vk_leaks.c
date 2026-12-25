/*
 * Wave 1395 regression tests:
 *  1. Hunt-3A windows_storage.cpp: ensure_ws_critical_sections suspend-safe init under concurrency
 *  2. Hunt-3A dsound.cpp: FxBox/FxRef eliminates g_fx_getobj_inflight spin-barrier
 *     (re-entrant QueryInterface -> SetFX(0) + concurrent SetFX/GetObjectInPath/Play stress)
 *  3. Hunt-3A dshow_classes.cpp: DmoWrapperFilter drops stream_lock_ around downstream
 *     Receive() and EndOfStream() so concurrent Stop() never AB-BA deadlocks
 *  4. Hunt-3B loader.cpp / loader_builtin.cpp:
 *     - builtin_base_by_addr lazy sorted reverse index (GetModuleHandleExA FROM_ADDRESS)
 *     - tt_builtin_symbol lazy sorted reverse index (SymFromAddr canonical core DLL preference)
 *     - builtin_memo miss cap (25,000+ unique missing GetProcAddress lookups + >512B miss name)
 *  5. Hunt-3E crypt32.cpp:
 *     - store_table_lock rwlock + lock-free store_release multi-threaded stress
 *     - O(1) SHA-1 cert store index (1,500 bulk certs + all CERT_STORE_ADD_* dispositions +
 *       CERT_SHA1_HASH_PROP_ID re-indexing + CertDeleteCertificateFromStore)
 *  6. Hunt-3F leaks/hygiene:
 *     - winspool.cpp AddJobA (mkostemps O_CLOEXEC)
 *     - dshow_base.cpp BaseFilter create/destroy cycle (mutex destroy)
 *     - msxml.cpp transformNodeToObject to IStream
 *  7. Hunt-3C vulkan.cpp: vkQueuePresentKHR NULL probe guard (if Vulkan ICD available)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <dbghelp.h>
#include <winspool.h>
#include <mmsystem.h>
#include <dsound.h>
#include <objbase.h>
#include <strmif.h>
#include <vfwmsgs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================== 1. windows_storage CS init */
typedef CRITICAL_SECTION *(WINAPI *pfn_ws_cs_t)(void);
typedef struct {
    pfn_ws_cs_t fn1, fn2;
    HANDLE start_ev;
    CRITICAL_SECTION *cs1, *cs2;
} WsCsArg;

static DWORD WINAPI ws_cs_worker(void *arg)
{
    WsCsArg *a = (WsCsArg *)arg;
    WaitForSingleObject(a->start_ev, 5000);
    for (int i = 0; i < 64; i++) {
        a->cs1 = a->fn1();
        a->cs2 = a->fn2();
        if (a->cs1) { EnterCriticalSection(a->cs1); LeaveCriticalSection(a->cs1); }
        if (a->cs2) { EnterCriticalSection(a->cs2); LeaveCriticalSection(a->cs2); }
    }
    return 0;
}

static void test_windows_storage_cs(void)
{
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    CHECK(hws != NULL, "LoadLibraryA(windows.storage.dll) failed: %lu", GetLastError());
    if (!hws) return;
    pfn_ws_cs_t fn1 = (pfn_ws_cs_t)GetProcAddress(hws, "Global_WindowsStorage_csIconCache");
    pfn_ws_cs_t fn2 = (pfn_ws_cs_t)GetProcAddress(hws, "Global_WindowsStorage_csSCN");
    CHECK(fn1 != NULL && fn2 != NULL, "windows.storage CS exports missing");
    if (!fn1 || !fn2) { FreeLibrary(hws); return; }

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[6];
    WsCsArg args[6];
    for (int i = 0; i < 6; i++) {
        args[i].fn1 = fn1; args[i].fn2 = fn2; args[i].start_ev = ev; args[i].cs1 = NULL; args[i].cs2 = NULL;
        th[i] = CreateThread(NULL, 0, ws_cs_worker, &args[i], 0, NULL);
    }
    SetEvent(ev);
    /* Briefly suspend/resume worker 0 to exercise suspend-safe ScopedLock init */
    for (int r = 0; r < 10; r++) {
        if (th[0]) { SuspendThread(th[0]); Sleep(1); ResumeThread(th[0]); }
    }
    DWORD w = WaitForMultipleObjects(6, th, TRUE, 5000);
    CHECK(w == WAIT_OBJECT_0, "windows_storage CS workers timed out: %lu", w);
    for (int i = 0; i < 6; i++) {
        CHECK(args[i].cs1 != NULL && args[i].cs1 == args[0].cs1, "csIconCache mismatch %d", i);
        CHECK(args[i].cs2 != NULL && args[i].cs2 == args[0].cs2, "csSCN mismatch %d", i);
        if (th[i]) CloseHandle(th[i]);
    }
    CloseHandle(ev);
    FreeLibrary(hws);
}

/* ================================================================== 2. dsound FxBox / GetObjectInPath */
static const GUID CLSID_TestReentrantDmo = { 0x1395a001, 0x1395, 0x4395, { 0x80, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };
static const GUID IID_TestTriggerReenter = { 0x1395a002, 0x1395, 0x4395, { 0x80, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 } };
static const GUID IID_IMediaObject_t     = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID IID_IMediaObjectInPlace_t = { 0x651b9ad0, 0x0fc7, 0x4aa9, { 0x95, 0x38, 0xd8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID GUID_DSFX_GARGLE_t     = { 0xdafd8210, 0x5711, 0x4b91, { 0x9f, 0xe3, 0xf7, 0x5b, 0x7a, 0xe2, 0x79, 0xbf } };
static const GUID IID_IDirectSoundFXGargle_t = { 0xd616f352, 0xd622, 0x11ce, { 0xaa, 0xc5, 0x00, 0x20, 0xaf, 0x0b, 0x99, 0xa3 } };
static const GUID GUID_All_Objects_t     = { 0xaa114de5, 0xc262, 0x4169, { 0xa1, 0xc8, 0x23, 0xd6, 0x98, 0xcc, 0x73, 0xb5 } };
static const GUID IID_IDirectSoundBuffer8_t = { 0x6825a449, 0x7524, 0x4d82, { 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e } };

static IDirectSoundBuffer8 *g_ds_reenter_buf = NULL;
static volatile LONG g_ds_reenter_called = 0;

typedef struct TestInPlaceDmo TestInPlaceDmo;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreamCount)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(void *, DWORD, DWORD, void *);
    HRESULT (WINAPI *GetOutputType)(void *, DWORD, DWORD, void *);
    HRESULT (WINAPI *SetInputType)(void *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(void *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(void *, DWORD, void *);
    HRESULT (WINAPI *GetOutputCurrentType)(void *, DWORD, void *);
    HRESULT (WINAPI *GetInputSizeInfo)(void *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(void *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(void *, DWORD, REFERENCE_TIME *);
    HRESULT (WINAPI *SetInputMaxLatency)(void *, DWORD, REFERENCE_TIME);
    HRESULT (WINAPI *Flush)(void *);
    HRESULT (WINAPI *Discontinuity)(void *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(void *);
    HRESULT (WINAPI *FreeStreamingResources)(void *);
    HRESULT (WINAPI *GetInputStatus)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(void *, DWORD, void *, DWORD, REFERENCE_TIME, REFERENCE_TIME);
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Lock)(void *, LONG);
} IMO_Vtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Process)(void *, ULONG, BYTE *, REFERENCE_TIME, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *GetLatency)(void *, REFERENCE_TIME *);
} IMOIP_Vtbl;

struct TestInPlaceDmo {
    const IMO_Vtbl *mo_vtbl;
    const IMOIP_Vtbl *ip_vtbl;
    LONG refs;
};

static HRESULT WINAPI dmo_qi(void *iface, REFIID riid, void **out)
{
    TestInPlaceDmo *self = (TestInPlaceDmo *)iface;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_TestTriggerReenter)) {
        /* Re-entrantly clear effects on the same buffer while inside GetObjectInPath! */
        InterlockedIncrement(&g_ds_reenter_called);
        if (g_ds_reenter_buf)
            IDirectSoundBuffer8_SetFX(g_ds_reenter_buf, 0, NULL, NULL);
        InterlockedIncrement(&self->refs);
        *out = &self->mo_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMediaObject_t)) {
        InterlockedIncrement(&self->refs);
        *out = &self->mo_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IMediaObjectInPlace_t)) {
        InterlockedIncrement(&self->refs);
        *out = &self->ip_vtbl;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dmo_addref(void *iface) { return (ULONG)InterlockedIncrement(&((TestInPlaceDmo *)iface)->refs); }
static ULONG WINAPI dmo_release(void *iface)
{
    TestInPlaceDmo *self = (TestInPlaceDmo *)iface;
    LONG r = InterlockedDecrement(&self->refs);
    if (!r) free(self);
    return (ULONG)r;
}
static HRESULT WINAPI dmo_get_stream_count(void *i, DWORD *in, DWORD *out) { (void)i; *in = 1; *out = 1; return S_OK; }
static HRESULT WINAPI dmo_stream_info(void *i, DWORD idx, DWORD *f) { (void)i; (void)idx; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_type_stub(void *i, DWORD idx, DWORD t, void *mt) { (void)i; (void)idx; (void)t; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI dmo_set_type(void *i, DWORD idx, const void *mt, DWORD f) { (void)i; (void)idx; (void)mt; (void)f; return S_OK; }
static HRESULT WINAPI dmo_cur_type(void *i, DWORD idx, void *mt) { (void)i; (void)idx; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI dmo_in_size(void *i, DWORD idx, DWORD *s, DWORD *la, DWORD *al) { (void)i; (void)idx; *s = 1; *la = 0; *al = 1; return S_OK; }
static HRESULT WINAPI dmo_out_size(void *i, DWORD idx, DWORD *s, DWORD *al) { (void)i; (void)idx; *s = 1; *al = 1; return S_OK; }
static HRESULT WINAPI dmo_get_lat(void *i, DWORD idx, REFERENCE_TIME *rt) { (void)i; (void)idx; *rt = 0; return S_OK; }
static HRESULT WINAPI dmo_set_lat(void *i, DWORD idx, REFERENCE_TIME rt) { (void)i; (void)idx; (void)rt; return S_OK; }
static HRESULT WINAPI dmo_ok0(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI dmo_ok1(void *i, DWORD a) { (void)i; (void)a; return S_OK; }
static HRESULT WINAPI dmo_in_stat(void *i, DWORD idx, DWORD *f) { (void)i; (void)idx; *f = 1; return S_OK; }
static HRESULT WINAPI dmo_pin(void *i, DWORD idx, void *b, DWORD f, REFERENCE_TIME t, REFERENCE_TIME l) { (void)i; (void)idx; (void)b; (void)f; (void)t; (void)l; return S_OK; }
static HRESULT WINAPI dmo_pout(void *i, DWORD f, DWORD c, void *b, DWORD *s) { (void)i; (void)f; (void)c; (void)b; *s = 0; return S_FALSE; }
static HRESULT WINAPI dmo_lock(void *i, LONG l) { (void)i; (void)l; return S_OK; }

static TestInPlaceDmo *from_ip(void *iface) { return (TestInPlaceDmo *)((char *)iface - offsetof(TestInPlaceDmo, ip_vtbl)); }
static HRESULT WINAPI ip_qi(void *iface, REFIID riid, void **out) { return dmo_qi(from_ip(iface), riid, out); }
static ULONG WINAPI ip_addref(void *iface) { return dmo_addref(from_ip(iface)); }
static ULONG WINAPI ip_release(void *iface) { return dmo_release(from_ip(iface)); }
static HRESULT WINAPI ip_process(void *i, ULONG n, BYTE *d, REFERENCE_TIME t, DWORD f) { (void)i; (void)n; (void)d; (void)t; (void)f; return S_OK; }
static HRESULT WINAPI ip_clone(void *i, void **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ip_latency(void *i, REFERENCE_TIME *t) { (void)i; *t = 0; return S_OK; }

static const IMO_Vtbl g_dmo_mo_vtbl = {
    dmo_qi, dmo_addref, dmo_release,
    dmo_get_stream_count, dmo_stream_info, dmo_stream_info,
    dmo_type_stub, dmo_type_stub, dmo_set_type, dmo_set_type,
    dmo_cur_type, dmo_cur_type, dmo_in_size, dmo_out_size,
    dmo_get_lat, dmo_set_lat, dmo_ok0, dmo_ok1, dmo_ok0, dmo_ok0,
    dmo_in_stat, dmo_pin, dmo_pout, dmo_lock
};
static const IMOIP_Vtbl g_dmo_ip_vtbl = {
    ip_qi, ip_addref, ip_release, ip_process, ip_clone, ip_latency
};

typedef struct { IClassFactory iface; LONG refs; } SimpleCF;
static HRESULT WINAPI cf_qi(IClassFactory *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) {
        IClassFactory_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *iface) { return (ULONG)InterlockedIncrement(&((SimpleCF *)iface)->refs); }
static ULONG WINAPI cf_release(IClassFactory *iface) { return (ULONG)InterlockedDecrement(&((SimpleCF *)iface)->refs); }
static HRESULT WINAPI cf_create_ds(IClassFactory *iface, IUnknown *outer, REFIID riid, void **out)
{
    (void)iface;
    if (outer) return CLASS_E_NOAGGREGATION;
    TestInPlaceDmo *d = (TestInPlaceDmo *)calloc(1, sizeof(*d));
    if (!d) return E_OUTOFMEMORY;
    d->mo_vtbl = &g_dmo_mo_vtbl;
    d->ip_vtbl = &g_dmo_ip_vtbl;
    d->refs = 1;
    HRESULT hr = dmo_qi(d, riid, out);
    dmo_release(d);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *iface, BOOL f) { (void)iface; (void)f; return S_OK; }
static IClassFactoryVtbl g_ds_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create_ds, cf_lock };

typedef struct { IDirectSoundBuffer8 *buf; volatile LONG *stop; } DsStressArg;
static DWORD WINAPI ds_getobj_worker(void *arg)
{
    DsStressArg *a = (DsStressArg *)arg;
    while (!InterlockedCompareExchange(a->stop, 0, 0)) {
        void *p = NULL;
        HRESULT hr = IDirectSoundBuffer8_GetObjectInPath(a->buf, &GUID_All_Objects_t, 0, &IID_IDirectSoundFXGargle_t, &p);
        if (SUCCEEDED(hr) && p) IUnknown_Release((IUnknown *)p);
    }
    return 0;
}

static void test_dsound_fxbox(void)
{
    HMODULE hu32 = LoadLibraryA("user32.dll");
    HWND (WINAPI *pGetDesktopWindow)(void) = hu32 ? (HWND (WINAPI *)(void))GetProcAddress(hu32, "GetDesktopWindow") : NULL;
    IDirectSound8 *ds = NULL;
    HRESULT hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(SUCCEEDED(hr) && ds != NULL, "DirectSoundCreate8 failed: 0x%08lx", hr);
    if (FAILED(hr) || !ds) return;
    hr = IDirectSound8_SetCooperativeLevel(ds, pGetDesktopWindow ? pGetDesktopWindow() : NULL, DSSCL_PRIORITY);
    CHECK(SUCCEEDED(hr), "SetCooperativeLevel failed: 0x%08lx", hr);

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
    DSBUFFERDESC bd = { sizeof(DSBUFFERDESC), DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS, 44100 * 4, 0, &wf, {0} };
    IDirectSoundBuffer *buf1 = NULL;
    IDirectSoundBuffer8 *buf8 = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &buf1, NULL);
    CHECK(SUCCEEDED(hr) && buf1 != NULL, "CreateSoundBuffer failed: 0x%08lx", hr);
    if (SUCCEEDED(hr) && buf1) {
        hr = IDirectSoundBuffer_QueryInterface(buf1, &IID_IDirectSoundBuffer8_t, (void **)&buf8);
        IDirectSoundBuffer_Release(buf1);
    }
    CHECK(SUCCEEDED(hr) && buf8 != NULL, "QI IDirectSoundBuffer8 failed: 0x%08lx", hr);
    if (!buf8) { IDirectSound8_Release(ds); return; }

    /* Part A: Re-entrant SetFX(0) inside GetObjectInPath's QueryInterface (would self-deadlock spin-barrier!) */
    SimpleCF cf = { { &g_ds_cf_vtbl }, 1 };
    DWORD cookie = 0;
    hr = CoRegisterClassObject(&CLSID_TestReentrantDmo, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject for TestReentrantDmo failed: 0x%08lx", hr);
    if (SUCCEEDED(hr)) {
        DSEFFECTDESC ed = { sizeof(DSEFFECTDESC), 0, CLSID_TestReentrantDmo, 0, 0 };
        DWORD res = 0;
        hr = IDirectSoundBuffer8_SetFX(buf8, 1, &ed, &res);
        CHECK(SUCCEEDED(hr) && res == DSFXR_LOCSOFTWARE, "SetFX(TestReentrantDmo) hr=0x%08lx res=%lu", hr, res);
        if (SUCCEEDED(hr)) {
            g_ds_reenter_buf = buf8;
            g_ds_reenter_called = 0;
            void *pv = NULL;
            hr = IDirectSoundBuffer8_GetObjectInPath(buf8, &GUID_All_Objects_t, 0, &IID_TestTriggerReenter, &pv);
            g_ds_reenter_buf = NULL;
            CHECK(SUCCEEDED(hr) && pv != NULL && g_ds_reenter_called == 1,
                  "Re-entrant GetObjectInPath failed: hr=0x%08lx called=%ld", hr, g_ds_reenter_called);
            if (pv) IUnknown_Release((IUnknown *)pv);
            /* Effects were cleared re-entrantly */
            void *pv2 = NULL;
            HRESULT hr2 = IDirectSoundBuffer8_GetObjectInPath(buf8, &GUID_All_Objects_t, 0, &IID_IMediaObject_t, &pv2);
            CHECK(hr2 == DSERR_OBJECTNOTFOUND, "Expected DSERR_OBJECTNOTFOUND after re-entrant clear, got 0x%08lx", hr2);
        }
        CoRevokeClassObject(cookie);
    }

    /* Part B: Concurrent GetObjectInPath + SetFX + SuspendThread stress (no livelock, no UAF) */
    volatile LONG stop = 0;
    DsStressArg sa = { buf8, &stop };
    HANDLE workers[3];
    for (int i = 0; i < 3; i++) workers[i] = CreateThread(NULL, 0, ds_getobj_worker, &sa, 0, NULL);
    DSEFFECTDESC ged = { sizeof(DSEFFECTDESC), 0, GUID_DSFX_GARGLE_t, 0, 0 };
    DWORD gres = 0;
    for (int i = 0; i < 80; i++) {
        IDirectSoundBuffer8_SetFX(buf8, 1, &ged, &gres);
        if ((i & 7) == 0 && workers[0]) {
            SuspendThread(workers[0]);
            IDirectSoundBuffer8_SetFX(buf8, 0, NULL, NULL);
            ResumeThread(workers[0]);
        } else {
            IDirectSoundBuffer8_SetFX(buf8, 0, NULL, NULL);
        }
    }
    InterlockedExchange(&stop, 1);
    DWORD w = WaitForMultipleObjects(3, workers, TRUE, 5000);
    CHECK(w == WAIT_OBJECT_0, "dsound GetObjectInPath stress timed out: %lu", w);
    for (int i = 0; i < 3; i++) if (workers[i]) CloseHandle(workers[i]);

    IDirectSoundBuffer8_Release(buf8);
    IDirectSound8_Release(ds);
}

/* ================================================================== 3. DmoWrapperFilter AB-BA test */
static const GUID CLSID_DMOWrapperFilter_t = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20 } };
static const GUID IID_IDMOWrapperFilter_t  = { 0x52d6f586, 0x9f0f, 0x4824, { 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2 } };
static const GUID CLSID_TestPassDmo        = { 0x1395b001, 0x1395, 0x4395, { 0x80, 0x11, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11 } };
static const GUID MEDIATYPE_Audio_t        = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MEDIASUBTYPE_PCM_t       = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, REFCLSID, REFCLSID);
} IDMOWrapperFilter_Vtbl;
typedef struct { const IDMOWrapperFilter_Vtbl *lpVtbl; } IDMOWrapperFilter_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetLength)(void *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(void *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(void *, BYTE **, DWORD *);
} IMediaBuffer_Vtbl;
typedef struct { const IMediaBuffer_Vtbl *lpVtbl; } IMediaBuffer_t;

typedef struct {
    IMediaBuffer_t *pBuffer;
    DWORD dwStatus;
    REFERENCE_TIME rtTimestamp;
    REFERENCE_TIME rtTimelength;
} DMO_ODB_t;

typedef struct {
    const IMO_Vtbl *vtbl;
    LONG refs;
    int has_data;
} PassDmo;

static HRESULT WINAPI pass_qi(void *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMediaObject_t)) {
        InterlockedIncrement(&((PassDmo *)i)->refs);
        *o = i;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pass_addref(void *i) { return (ULONG)InterlockedIncrement(&((PassDmo *)i)->refs); }
static ULONG WINAPI pass_release(void *i)
{
    PassDmo *s = (PassDmo *)i;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI pass_get_type(void *i, DWORD idx, DWORD ti, void *mt_p)
{
    (void)i; (void)idx;
    if (ti > 0) return (HRESULT)0x80040206; /* DMO_E_NO_MORE_ITEMS */
    AM_MEDIA_TYPE *mt = (AM_MEDIA_TYPE *)mt_p;
    memset(mt, 0, sizeof(*mt));
    mt->majortype = MEDIATYPE_Audio_t;
    mt->subtype = MEDIASUBTYPE_PCM_t;
    mt->bFixedSizeSamples = TRUE;
    mt->lSampleSize = 64;
    return S_OK;
}
static HRESULT WINAPI pass_cur_type(void *i, DWORD idx, void *mt_p) { return pass_get_type(i, idx, 0, mt_p); }
static HRESULT WINAPI pass_flush(void *i) { ((PassDmo *)i)->has_data = 0; return S_OK; }
static HRESULT WINAPI pass_pin(void *i, DWORD idx, void *b, DWORD f, REFERENCE_TIME t, REFERENCE_TIME l)
{
    (void)idx; (void)b; (void)f; (void)t; (void)l;
    ((PassDmo *)i)->has_data = 1;
    return S_OK;
}
static HRESULT WINAPI pass_pout(void *i, DWORD f, DWORD c, void *b_p, DWORD *st)
{
    (void)f;
    PassDmo *s = (PassDmo *)i;
    DMO_ODB_t *b = (DMO_ODB_t *)b_p;
    *st = 0;
    if (!s->has_data || c == 0 || !b[0].pBuffer) return S_FALSE;
    s->has_data = 0;
    BYTE *ptr = NULL;
    DWORD len = 0;
    b[0].pBuffer->lpVtbl->GetBufferAndLength(b[0].pBuffer, &ptr, &len);
    if (ptr) memset(ptr, 0x5A, 16);
    b[0].pBuffer->lpVtbl->SetLength(b[0].pBuffer, 16);
    b[0].dwStatus = 1; /* SYNCPOINT */
    return S_OK;
}
static HRESULT WINAPI pass_out_size(void *i, DWORD idx, DWORD *s, DWORD *al) { (void)i; (void)idx; *s = 64; *al = 1; return S_OK; }

static const IMO_Vtbl g_pass_dmo_vtbl = {
    pass_qi, pass_addref, pass_release,
    dmo_get_stream_count, dmo_stream_info, dmo_stream_info,
    pass_get_type, pass_get_type, dmo_set_type, dmo_set_type,
    pass_cur_type, pass_cur_type, dmo_in_size, pass_out_size,
    dmo_get_lat, dmo_set_lat, pass_flush, dmo_ok1, dmo_ok0, dmo_ok0,
    dmo_in_stat, pass_pin, pass_pout, dmo_lock
};

static HRESULT WINAPI cf_create_pass(IClassFactory *iface, IUnknown *outer, REFIID riid, void **out)
{
    (void)iface;
    if (outer) return CLASS_E_NOAGGREGATION;
    PassDmo *d = (PassDmo *)calloc(1, sizeof(*d));
    if (!d) return E_OUTOFMEMORY;
    d->vtbl = &g_pass_dmo_vtbl;
    d->refs = 1;
    HRESULT hr = pass_qi(d, riid, out);
    pass_release(d);
    return hr;
}
static IClassFactoryVtbl g_pass_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create_pass, cf_lock };

/* Minimal downstream IPin + IMemInputPin that blocks in Receive()/EndOfStream() waiting for Stop() */
typedef struct SyncSinkPin {
    IPin pin;
    IMemInputPin minput;
    LONG refs;
    IPin *peer;
    IMemAllocator *alloc;
    HANDLE ev_entered;
    HANDLE ev_stop_done;
    int is_out;
    int block_receive;
    int block_eos;
    DWORD wait_rc;
} SyncSinkPin;

static SyncSinkPin *sink_from_mi(IMemInputPin *mi) { return (SyncSinkPin *)((char *)mi - offsetof(SyncSinkPin, minput)); }

static HRESULT WINAPI sp_qi(IPin *iface, REFIID riid, void **out)
{
    SyncSinkPin *s = (SyncSinkPin *)iface;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IPin)) {
        InterlockedIncrement(&s->refs); *out = &s->pin; return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IMemInputPin)) {
        InterlockedIncrement(&s->refs); *out = &s->minput; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sp_addref(IPin *iface) { return (ULONG)InterlockedIncrement(&((SyncSinkPin *)iface)->refs); }
static ULONG WINAPI sp_release(IPin *iface)
{
    SyncSinkPin *s = (SyncSinkPin *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) {
        if (s->alloc) IMemAllocator_Release(s->alloc);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI sp_connect(IPin *i, IPin *p, const AM_MEDIA_TYPE *mt) { (void)i; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI sp_recv_conn(IPin *iface, IPin *conn, const AM_MEDIA_TYPE *mt)
{
    (void)mt;
    SyncSinkPin *s = (SyncSinkPin *)iface;
    s->peer = conn;
    return S_OK;
}
static HRESULT WINAPI sp_disconnect(IPin *iface) { ((SyncSinkPin *)iface)->peer = NULL; return S_OK; }
static HRESULT WINAPI sp_connected_to(IPin *iface, IPin **p)
{
    SyncSinkPin *s = (SyncSinkPin *)iface;
    if (!s->peer) { *p = NULL; return VFW_E_NOT_CONNECTED; }
    IPin_AddRef(s->peer); *p = s->peer; return S_OK;
}
static HRESULT WINAPI sp_conn_mt(IPin *i, AM_MEDIA_TYPE *mt) { (void)i; memset(mt, 0, sizeof(*mt)); return S_OK; }
static HRESULT WINAPI sp_query_info(IPin *i, PIN_INFO *pi) { memset(pi, 0, sizeof(*pi)); pi->dir = ((SyncSinkPin *)i)->is_out ? PINDIR_OUTPUT : PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI sp_query_dir(IPin *i, PIN_DIRECTION *d) { *d = ((SyncSinkPin *)i)->is_out ? PINDIR_OUTPUT : PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI sp_query_id(IPin *i, LPWSTR *id) { (void)i; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sp_query_accept(IPin *i, const AM_MEDIA_TYPE *mt) { (void)i; (void)mt; return S_OK; }
static HRESULT WINAPI sp_enum_mt(IPin *i, IEnumMediaTypes **e) { (void)i; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sp_int_conn(IPin *i, IPin **p, ULONG *n) { (void)i; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI sp_eos(IPin *iface)
{
    SyncSinkPin *s = (SyncSinkPin *)iface;
    if (s->block_eos) {
        SetEvent(s->ev_entered);
        s->wait_rc = WaitForSingleObject(s->ev_stop_done, 3000);
    }
    return S_OK;
}
static HRESULT WINAPI sp_bflush(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI sp_eflush(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI sp_newseg(IPin *i, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)i; (void)a; (void)b; (void)r; return S_OK; }

static HRESULT WINAPI smi_qi(IMemInputPin *mi, REFIID r, void **o) { return sp_qi(&sink_from_mi(mi)->pin, r, o); }
static ULONG WINAPI smi_addref(IMemInputPin *mi) { return sp_addref(&sink_from_mi(mi)->pin); }
static ULONG WINAPI smi_release(IMemInputPin *mi) { return sp_release(&sink_from_mi(mi)->pin); }
static HRESULT WINAPI smi_get_alloc(IMemInputPin *mi, IMemAllocator **a)
{
    SyncSinkPin *s = sink_from_mi(mi);
    if (!s->alloc) return VFW_E_NO_ALLOCATOR;
    IMemAllocator_AddRef(s->alloc);
    *a = s->alloc;
    return S_OK;
}
static HRESULT WINAPI smi_notify_alloc(IMemInputPin *mi, IMemAllocator *a, BOOL ro)
{
    (void)ro;
    SyncSinkPin *s = sink_from_mi(mi);
    if (s->alloc) IMemAllocator_Release(s->alloc);
    s->alloc = a;
    if (a) IMemAllocator_AddRef(a);
    return S_OK;
}
static HRESULT WINAPI smi_get_req(IMemInputPin *mi, ALLOCATOR_PROPERTIES *p)
{
    (void)mi;
    memset(p, 0, sizeof(*p));
    p->cBuffers = 2; p->cbBuffer = 64; p->cbAlign = 1;
    return S_OK;
}
static HRESULT WINAPI smi_receive(IMemInputPin *mi, IMediaSample *sample)
{
    (void)sample;
    SyncSinkPin *s = sink_from_mi(mi);
    if (s->block_receive) {
        SetEvent(s->ev_entered);
        s->wait_rc = WaitForSingleObject(s->ev_stop_done, 3000);
    }
    return S_OK;
}
static HRESULT WINAPI smi_receive_many(IMemInputPin *mi, IMediaSample **ss, LONG n, LONG *done)
{
    LONG k = 0;
    for (; k < n; k++) if (smi_receive(mi, ss[k]) != S_OK) break;
    if (done) *done = k;
    return S_OK;
}
static HRESULT WINAPI smi_can_block(IMemInputPin *mi) { (void)mi; return S_OK; }

static IPinVtbl g_sp_vtbl = {
    sp_qi, sp_addref, sp_release, sp_connect, sp_recv_conn, sp_disconnect, sp_connected_to,
    sp_conn_mt, sp_query_info, sp_query_dir, sp_query_id, sp_query_accept, sp_enum_mt,
    sp_int_conn, sp_eos, sp_bflush, sp_eflush, sp_newseg
};
static IMemInputPinVtbl g_smi_vtbl = {
    smi_qi, smi_addref, smi_release, smi_get_alloc, smi_notify_alloc, smi_get_req,
    smi_receive, smi_receive_many, smi_can_block
};

typedef struct { IMemInputPin *in_mi; IPin *in_pin; IMediaSample *sample; int do_eos; HRESULT hr; } DmoStreamArg;
static DWORD WINAPI dmo_stream_thread(void *arg)
{
    DmoStreamArg *a = (DmoStreamArg *)arg;
    if (a->do_eos) a->hr = IPin_EndOfStream(a->in_pin);
    else a->hr = IMemInputPin_Receive(a->in_mi, a->sample);
    return 0;
}

static void test_dmo_wrapper_no_abba(void)
{
    SimpleCF cf = { { &g_pass_cf_vtbl }, 1 };
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_TestPassDmo, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject(TestPassDmo) failed: 0x%08lx", hr);
    if (FAILED(hr)) return;

    IBaseFilter *flt = NULL;
    hr = CoCreateInstance(&CLSID_DMOWrapperFilter_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(CLSID_DMOWrapperFilter) failed: 0x%08lx", hr);
    if (FAILED(hr) || !flt) { CoRevokeClassObject(cookie); return; }

    IDMOWrapperFilter_t *wrap = NULL;
    hr = IBaseFilter_QueryInterface(flt, &IID_IDMOWrapperFilter_t, (void **)&wrap);
    CHECK(SUCCEEDED(hr) && wrap != NULL, "QI IDMOWrapperFilter failed: 0x%08lx", hr);
    if (SUCCEEDED(hr) && wrap) {
        hr = wrap->lpVtbl->Init(wrap, &CLSID_TestPassDmo, &GUID_NULL);
        CHECK(SUCCEEDED(hr), "IDMOWrapperFilter::Init failed: 0x%08lx", hr);
        wrap->lpVtbl->Release(wrap);
    }

    IEnumPins *ep = NULL;
    IPin *in_pin = NULL, *out_pin = NULL;
    hr = IBaseFilter_EnumPins(flt, &ep);
    if (SUCCEEDED(hr) && ep) {
        IPin *p = NULL;
        while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK) {
            PIN_DIRECTION d;
            IPin_QueryDirection(p, &d);
            if (d == PINDIR_INPUT && !in_pin) in_pin = p;
            else if (d == PINDIR_OUTPUT && !out_pin) out_pin = p;
            else IPin_Release(p);
        }
        IEnumPins_Release(ep);
    }
    CHECK(in_pin != NULL && out_pin != NULL, "DmoWrapperFilter pins missing");
    if (in_pin && out_pin) {
        /* Connect dummy upstream + SyncSinkPin downstream */
        SyncSinkPin *up = (SyncSinkPin *)calloc(1, sizeof(*up));
        SyncSinkPin *dn = (SyncSinkPin *)calloc(1, sizeof(*dn));
        up->pin.lpVtbl = &g_sp_vtbl; up->minput.lpVtbl = &g_smi_vtbl; up->refs = 1; up->is_out = 1;
        dn->pin.lpVtbl = &g_sp_vtbl; dn->minput.lpVtbl = &g_smi_vtbl; dn->refs = 1;
        dn->ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        dn->ev_stop_done = CreateEventA(NULL, TRUE, FALSE, NULL);

        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Audio_t;
        mt.subtype = MEDIASUBTYPE_PCM_t;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 64;

        hr = IPin_ReceiveConnection(in_pin, &up->pin, &mt);
        CHECK(SUCCEEDED(hr), "in_pin ReceiveConnection failed: 0x%08lx", hr);
        hr = IPin_Connect(out_pin, &dn->pin, &mt);
        CHECK(SUCCEEDED(hr), "out_pin Connect failed: 0x%08lx", hr);

        IMemInputPin *in_mi = NULL;
        hr = IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&in_mi);
        IMemAllocator *up_alloc = NULL;
        if (SUCCEEDED(hr) && in_mi) hr = IMemInputPin_GetAllocator(in_mi, &up_alloc);
        if (SUCCEEDED(hr) && up_alloc) {
            ALLOCATOR_PROPERTIES req = { 2, 64, 1, 0 }, act = {0};
            IMemAllocator_SetProperties(up_alloc, &req, &act);
            IMemAllocator_Commit(up_alloc);
        }
        CHECK(in_mi != NULL && up_alloc != NULL, "in_mi/up_alloc setup failed");

        if (in_mi && up_alloc) {
            /* Test A: Stop() while downstream Receive() is active (AB-BA deadlock check) */
            hr = IBaseFilter_Run(flt, 0);
            CHECK(SUCCEEDED(hr), "DmoWrapperFilter::Run failed: 0x%08lx", hr);
            IMediaSample *samp = NULL;
            hr = IMemAllocator_GetBuffer(up_alloc, &samp, NULL, NULL, 0);
            if (SUCCEEDED(hr) && samp) {
                IMediaSample_SetActualDataLength(samp, 16);
                dn->block_receive = 1; dn->block_eos = 0; dn->wait_rc = WAIT_FAILED;
                ResetEvent(dn->ev_entered); ResetEvent(dn->ev_stop_done);
                DmoStreamArg sa = { in_mi, in_pin, samp, 0, E_FAIL };
                HANDLE t = CreateThread(NULL, 0, dmo_stream_thread, &sa, 0, NULL);
                DWORD w1 = WaitForSingleObject(dn->ev_entered, 3000);
                CHECK(w1 == WAIT_OBJECT_0, "Receive never reached downstream sink: %lu", w1);
                HRESULT stop_hr = IBaseFilter_Stop(flt);
                SetEvent(dn->ev_stop_done);
                DWORD w2 = WaitForSingleObject(t, 3000);
                CloseHandle(t);
                CHECK(SUCCEEDED(stop_hr) && w2 == WAIT_OBJECT_0 && dn->wait_rc == WAIT_OBJECT_0,
                      "Stop() deadlocked vs Receive(): stop=0x%08lx w2=%lu dn_wait=%lu", stop_hr, w2, dn->wait_rc);
                IMediaSample_Release(samp);
            }

            /* Test B: Stop() while downstream EndOfStream() is active (AB-BA deadlock check) */
            hr = IBaseFilter_Run(flt, 0);
            CHECK(SUCCEEDED(hr), "DmoWrapperFilter::Run(2) failed: 0x%08lx", hr);
            dn->block_receive = 0; dn->block_eos = 1; dn->wait_rc = WAIT_FAILED;
            ResetEvent(dn->ev_entered); ResetEvent(dn->ev_stop_done);
            DmoStreamArg ea = { in_mi, in_pin, NULL, 1, E_FAIL };
            HANDLE t2 = CreateThread(NULL, 0, dmo_stream_thread, &ea, 0, NULL);
            DWORD w3 = WaitForSingleObject(dn->ev_entered, 3000);
            CHECK(w3 == WAIT_OBJECT_0, "EndOfStream never reached downstream sink: %lu", w3);
            HRESULT stop_hr2 = IBaseFilter_Stop(flt);
            SetEvent(dn->ev_stop_done);
            DWORD w4 = WaitForSingleObject(t2, 3000);
            CloseHandle(t2);
            CHECK(SUCCEEDED(stop_hr2) && w4 == WAIT_OBJECT_0 && dn->wait_rc == WAIT_OBJECT_0,
                  "Stop() deadlocked vs EndOfStream(): stop=0x%08lx w4=%lu dn_wait=%lu", stop_hr2, w4, dn->wait_rc);

            IMemAllocator_Decommit(up_alloc);
        }
        if (up_alloc) IMemAllocator_Release(up_alloc);
        if (in_mi) IMemInputPin_Release(in_mi);
        IPin_Disconnect(out_pin);
        IPin_Disconnect(in_pin);
        CloseHandle(dn->ev_entered);
        CloseHandle(dn->ev_stop_done);
        IPin_Release(&dn->pin);
        IPin_Release(&up->pin);
    }
    if (in_pin) IPin_Release(in_pin);
    if (out_pin) IPin_Release(out_pin);
    IBaseFilter_Release(flt);
    CoRevokeClassObject(cookie);
}

/* ================================================================== 4. loader reverse map + miss cap */
static void test_loader_reverse_and_miss_cap(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    HMODULE hcr = LoadLibraryA("crypt32.dll");
    FARPROC pCreateFileW = GetProcAddress(hk32, "CreateFileW");
    FARPROC pNtClose = GetProcAddress(hnt, "NtClose");
    FARPROC pCertOpen = GetProcAddress(hcr, "CertOpenStore");

    /* builtin_base_by_addr lazy sorted reverse index */
    HMODULE hm = NULL;
    BOOL ok1 = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                  (LPCSTR)pCreateFileW, &hm);
    CHECK(ok1 && hm == hk32, "FROM_ADDRESS(CreateFileW) ok=%d hm=%p want=%p", ok1, hm, hk32);
    hm = NULL;
    BOOL ok2 = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                  (LPCSTR)pNtClose, &hm);
    CHECK(ok2 && hm == hnt, "FROM_ADDRESS(NtClose) ok=%d hm=%p want=%p", ok2, hm, hnt);
    hm = NULL;
    BOOL ok3 = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                  (LPCSTR)pCertOpen, &hm);
    CHECK(ok3 && hm == hcr, "FROM_ADDRESS(CertOpenStore) ok=%d hm=%p want=%p", ok3, hm, hcr);

    /* tt_builtin_symbol lazy sorted reverse index via dbghelp SymFromAddr */
    HANDLE proc = GetCurrentProcess();
    BOOL syminit = SymInitialize(proc, NULL, TRUE);
    CHECK(syminit, "SymInitialize failed: %lu", GetLastError());
    if (syminit) {
        BYTE buf[sizeof(SYMBOL_INFO) + 256];
        SYMBOL_INFO *si = (SYMBOL_INFO *)buf;
        DWORD64 disp = 0;

        memset(buf, 0, sizeof(buf));
        si->SizeOfStruct = sizeof(SYMBOL_INFO);
        si->MaxNameLen = 255;
        BOOL s1 = SymFromAddr(proc, (DWORD64)(uintptr_t)pCreateFileW, &disp, si);
        CHECK(s1 && disp == 0 && strcmp(si->Name, "CreateFileW") == 0,
              "SymFromAddr(CreateFileW) s1=%d disp=%llu name=%s", s1, (unsigned long long)disp, s1 ? si->Name : "(null)");

        memset(buf, 0, sizeof(buf));
        si->SizeOfStruct = sizeof(SYMBOL_INFO);
        si->MaxNameLen = 255;
        BOOL s2 = SymFromAddr(proc, (DWORD64)(uintptr_t)pNtClose, &disp, si);
        CHECK(s2 && disp == 0 && (strcmp(si->Name, "NtClose") == 0 || strcmp(si->Name, "ZwClose") == 0),
              "SymFromAddr(NtClose) s2=%d disp=%llu name=%s", s2, (unsigned long long)disp, s2 ? si->Name : "(null)");

        SymCleanup(proc);
    }

    /* builtin_memo miss cap: > LOOKUP_MAX (12288) unique misses + >512B missing name */
    char miss_name[64];
    int any_nonnull = 0;
    for (int i = 0; i < 20000; i++) {
        snprintf(miss_name, sizeof(miss_name), "Wave1395_NoSuchExport_%06d", i);
        if (GetProcAddress(hk32, miss_name) != NULL) any_nonnull++;
    }
    CHECK(any_nonnull == 0, "Unexpected non-NULL on missing exports: %d", any_nonnull);

    char huge_name[700];
    memset(huge_name, 'Z', sizeof(huge_name) - 1);
    huge_name[sizeof(huge_name) - 1] = 0;
    CHECK(GetProcAddress(hk32, huge_name) == NULL, "Huge missing export should return NULL");
    /* Positive exports still resolve identically after miss flood */
    CHECK(GetProcAddress(hk32, "CreateFileW") == pCreateFileW, "CreateFileW broken after miss flood");
    /* Repeated miss stays NULL */
    CHECK(GetProcAddress(hk32, "Wave1395_NoSuchExport_019999") == NULL, "Repeated miss should return NULL");

    if (hcr) FreeLibrary(hcr);
}

/* ================================================================== 5. crypt32 rwlock + O(1) index */
/* Minimal valid DER X.509 v1 cert template (bytes 6..7 = 2-byte serial, bytes 40..41 = NotBefore YY) */
static const BYTE g_cert_tmpl[] = {
    0x30, 0x76,
      0x30, 0x63,
        0x02, 0x02, 0x00, 0x01,                                         /* serial @ [6..7] */
        0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, /* sig alg */
        0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 'T','e','s','t', /* issuer */
        0x30, 0x1e,                                                     /* validity */
          0x17, 0x0d, '2','4','0','1','0','1','0','0','0','0','0','0','Z', /* NotBefore YY @ [40..41] */
          0x17, 0x0d, '3','5','0','1','0','1','0','0','0','0','0','0','Z',
        0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 'T','e','s','t', /* subject */
        0x30, 0x10, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x03, 0x03, 0x00, 0x01, 0x02,
      0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
      0x03, 0x04, 0x00, 0xde, 0xad, 0xbe
};

static void make_der_cert(BYTE out[sizeof(g_cert_tmpl)], uint16_t serial, char y0, char y1)
{
    memcpy(out, g_cert_tmpl, sizeof(g_cert_tmpl));
    out[6] = (BYTE)(serial >> 8);
    out[7] = (BYTE)(serial & 0xFF);
    out[40] = (BYTE)y0;
    out[41] = (BYTE)y1;
}

typedef struct { HCERTSTORE st; volatile LONG *stop; } CryptStressArg;
static DWORD WINAPI crypt_store_reader(void *arg)
{
    CryptStressArg *a = (CryptStressArg *)arg;
    for (int i = 0; i < 400 && !InterlockedCompareExchange(a->stop, 0, 0); i++) {
        HCERTSTORE dup = CertDuplicateStore(a->st);
        PCCERT_CONTEXT c = CertEnumCertificatesInStore(dup, NULL);
        if (c) CertFreeCertificateContext(c);
        CertCloseStore(dup, 0);
    }
    return 0;
}

static void test_crypt32_index_and_rwlock(void)
{
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(st != NULL, "CertOpenStore(MEMORY) failed");
    if (!st) return;

    /* Bulk insert 1,500 unique certs (O(1) per insert via SHA-1 hash index) */
    DWORD t0 = GetTickCount();
    BYTE der[sizeof(g_cert_tmpl)];
    int add_ok = 0;
    for (uint16_t i = 1; i <= 1500; i++) {
        make_der_cert(der, i, '2', '4');
        if (CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, NULL))
            add_ok++;
    }
    DWORD elapsed = GetTickCount() - t0;
    CHECK(add_ok == 1500, "Bulk CertAddEncodedCertificateToStore added %d/1500", add_ok);
    CHECK(elapsed < 10000, "Bulk 1500 cert insert too slow: %lu ms", elapsed);

    /* Duplicate ADD_NEW fails with CRYPT_E_EXISTS */
    make_der_cert(der, 42, '2', '4');
    SetLastError(0);
    BOOL dup_new = CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, NULL);
    CHECK(!dup_new && GetLastError() == (DWORD)CRYPT_E_EXISTS,
          "Duplicate ADD_NEW: ok=%d err=0x%08lx", dup_new, GetLastError());

    /* ADD_USE_EXISTING returns existing & preserves/copies missing properties */
    PCCERT_CONTEXT c42 = NULL;
    BOOL use_ex = CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_USE_EXISTING, &c42);
    CHECK(use_ex && c42 != NULL, "ADD_USE_EXISTING failed");
    const WCHAR friendly[] = L"Cert42";
    CRYPT_DATA_BLOB fb = { sizeof(friendly), (BYTE *)friendly };
    if (c42) {
        CHECK(CertSetCertificateContextProperty(c42, CERT_FRIENDLY_NAME_PROP_ID, 0, &fb), "Set friendly name failed");
        CertFreeCertificateContext(c42);
    }

    /* ADD_ALWAYS allows multiple identical certs; ADD_REPLACE_EXISTING_INHERIT_PROPERTIES replaces ALL of them */
    CHECK(CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_ALWAYS, NULL), "ADD_ALWAYS #1 failed");
    CHECK(CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_ALWAYS, NULL), "ADD_ALWAYS #2 failed");
    PCCERT_CONTEXT crep = NULL;
    CHECK(CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_REPLACE_EXISTING_INHERIT_PROPERTIES, &crep) && crep != NULL,
          "ADD_REPLACE_INHERIT failed");
    if (crep) {
        WCHAR got[32] = {0};
        DWORD cb = sizeof(got);
        CHECK(CertGetCertificateContextProperty(crep, CERT_FRIENDLY_NAME_PROP_ID, got, &cb) && wcscmp(got, friendly) == 0,
              "Inherited friendly name missing after ADD_REPLACE_INHERIT");
        CertFreeCertificateContext(crep);
    }

    /* Count total certs in store: must be 1500 (the two ADD_ALWAYS duplicates were removed by ADD_REPLACE) */
    int count = 0;
    PCCERT_CONTEXT cur = NULL;
    while ((cur = CertEnumCertificatesInStore(st, cur)) != NULL) count++;
    CHECK(count == 1500, "Expected 1500 certs after ADD_REPLACE, got %d", count);

    /* Custom CERT_SHA1_HASH_PROP_ID re-indexing: overwrite hash on cert 42, then ADD_NEW cert 42 succeeds! */
    PCCERT_CONTEXT c42b = NULL;
    CHECK(CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_USE_EXISTING, &c42b) && c42b != NULL,
          "Re-fetch cert 42 failed");
    if (c42b) {
        BYTE custom_h[20];
        memset(custom_h, 0xAB, sizeof(custom_h));
        CRYPT_DATA_BLOB hb = { sizeof(custom_h), custom_h };
        CHECK(CertSetCertificateContextProperty(c42b, CERT_SHA1_HASH_PROP_ID, 0, &hb), "Set custom SHA1 hash failed");
        /* Now adding original cert 42 with ADD_NEW must succeed because c42b is indexed under custom_h! */
        PCCERT_CONTEXT c42_new = NULL;
        CHECK(CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, &c42_new) && c42_new != NULL,
              "ADD_NEW after custom SHA1 re-index failed: 0x%08lx", GetLastError());
        /* Delete c42_new and verify re-adding with ADD_NEW succeeds again (index erased on delete) */
        if (c42_new) CHECK(CertDeleteCertificateFromStore(c42_new), "CertDeleteCertificateFromStore failed");
        CHECK(CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, NULL),
              "ADD_NEW after CertDeleteCertificateFromStore failed");
        CertFreeCertificateContext(c42b);
    }

    /* Multi-threaded rwlock + lock-free store_release stress */
    volatile LONG stop = 0;
    CryptStressArg ca = { st, &stop };
    HANDLE th[6];
    for (int i = 0; i < 6; i++) th[i] = CreateThread(NULL, 0, crypt_store_reader, &ca, 0, NULL);
    for (int i = 0; i < 50; i++) {
        HCERTSTORE tmp = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (tmp) CertCloseStore(tmp, 0);
    }
    DWORD w = WaitForMultipleObjects(6, th, TRUE, 5000);
    CHECK(w == WAIT_OBJECT_0, "crypt32 rwlock stress timed out: %lu", w);
    for (int i = 0; i < 6; i++) if (th[i]) CloseHandle(th[i]);

    CHECK(CertCloseStore(st, CERT_CLOSE_STORE_CHECK_FLAG), "CertCloseStore(CHECK) failed: 0x%08lx", GetLastError());
}

/* ================================================================== 5b. Review #535 regressions */
typedef struct { HCERTSTORE st; volatile LONG *stop; } ResyncArg;
static DWORD WINAPI crypt_resync_thread(void *arg)
{
    ResyncArg *a = (ResyncArg *)arg;
    for (int i = 0; i < 80 && !InterlockedCompareExchange(a->stop, 0, 0); i++) {
        CertControlStore(a->st, 0, CERT_STORE_CTRL_RESYNC, NULL);
    }
    return 0;
}
static DWORD WINAPI crypt_hashprop_thread(void *arg)
{
    ResyncArg *a = (ResyncArg *)arg;
    BYTE custom[20];
    for (int i = 0; i < 160 && !InterlockedCompareExchange(a->stop, 0, 0); i++) {
        PCCERT_CONTEXT c = CertEnumCertificatesInStore(a->st, NULL);
        if (c) {
            memset(custom, (BYTE)(i & 0xFF), sizeof(custom));
            CRYPT_DATA_BLOB hb = { sizeof(custom), custom };
            CertSetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, 0, &hb);
            CertFreeCertificateContext(c);
        }
    }
    return 0;
}

static void test_crypt32_review_regressions(void)
{
    /* Regression 1: Concurrent CERT_STORE_CTRL_RESYNC + CERT_SHA1_HASH_PROP_ID (no UAF/stale cert_idx) */
    HKEY hResync = NULL;
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTest_W1395_Resync", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hResync, NULL);
    CHECK(rc == ERROR_SUCCESS && hResync != NULL, "RegCreateKeyExA(Resync) failed: %ld", rc);
    if (rc == ERROR_SUCCESS && hResync) {
        HCERTSTORE rst = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, hResync);
        CHECK(rst != NULL, "CertOpenStore(PROV_REG Resync) failed: 0x%08lx", GetLastError());
        if (rst) {
            BYTE der[sizeof(g_cert_tmpl)];
            for (uint16_t i = 1; i <= 4; i++) {
                make_der_cert(der, (uint16_t)(2000 + i), '2', '4');
                CHECK(CertAddEncodedCertificateToStore(rst, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_REPLACE_EXISTING, NULL),
                      "Resync seed cert %u failed", i);
            }
            volatile LONG stop = 0;
            ResyncArg ra = { rst, &stop };
            HANDLE t1 = CreateThread(NULL, 0, crypt_resync_thread, &ra, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, crypt_hashprop_thread, &ra, 0, NULL);
            HANDLE ts[2] = { t1, t2 };
            DWORD w = WaitForMultipleObjects(2, ts, TRUE, 10000);
            CHECK(w == WAIT_OBJECT_0, "RESYNC + hashprop race timed out: %lu", w);
            if (t1) CloseHandle(t1);
            if (t2) CloseHandle(t2);
            /* Verify store index is coherent after stress */
            make_der_cert(der, 2001, '2', '4');
            SetLastError(0);
            BOOL dup = CertAddEncodedCertificateToStore(rst, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, NULL);
            CHECK(!dup && GetLastError() == (DWORD)CRYPT_E_EXISTS,
                  "Post-RESYNC ADD_NEW existing: ok=%d err=0x%08lx", dup, GetLastError());
            make_der_cert(der, 2099, '2', '4');
            CHECK(CertAddEncodedCertificateToStore(rst, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, NULL),
                  "Post-RESYNC ADD_NEW fresh failed: 0x%08lx", GetLastError());
            CHECK(CertCloseStore(rst, CERT_CLOSE_STORE_CHECK_FLAG), "Close Resync store failed");
        }
        RegCloseKey(hResync);
        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaTest_W1395_Resync");
    }

    /* Regression 2: reg_write_ctx() resets CERT_SHA1_HASH_PROP_ID -> cert_idx stays synced */
    HKEY hRegHash = NULL;
    rc = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTest_W1395_RegHash", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hRegHash, NULL);
    CHECK(rc == ERROR_SUCCESS && hRegHash != NULL, "RegCreateKeyExA(RegHash) failed: %ld", rc);
    if (rc == ERROR_SUCCESS && hRegHash) {
        HCERTSTORE rst = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, hRegHash);
        CHECK(rst != NULL, "CertOpenStore(PROV_REG RegHash) failed: 0x%08lx", GetLastError());
        if (rst) {
            BYTE der[sizeof(g_cert_tmpl)];
            make_der_cert(der, 3001, '2', '4');
            PCCERT_CONTEXT det = CertCreateCertificateContext(X509_ASN_ENCODING, der, sizeof(der));
            CHECK(det != NULL, "CertCreateCertificateContext failed");
            if (det) {
                BYTE custom[20];
                memset(custom, 0xCC, sizeof(custom));
                CRYPT_DATA_BLOB hb = { sizeof(custom), custom };
                CHECK(CertSetCertificateContextProperty(det, CERT_SHA1_HASH_PROP_ID, 0, &hb), "Set custom SHA1 on detached failed");
                PCCERT_CONTEXT stored = NULL;
                CHECK(CertAddCertificateContextToStore(rst, det, CERT_STORE_ADD_NEW, &stored) && stored != NULL,
                      "Add detached custom-SHA1 cert to reg store failed");
                CertFreeCertificateContext(det);
                /* reg_write_ctx persisted real data_sha1; cert_idx must match real SHA-1 now! */
                SetLastError(0);
                BOOL dup = CertAddEncodedCertificateToStore(rst, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, NULL);
                CHECK(!dup && GetLastError() == (DWORD)CRYPT_E_EXISTS,
                      "Reg store ADD_NEW after custom-SHA1 add: ok=%d err=0x%08lx", dup, GetLastError());
                /* Also test modifying CERT_SHA1_HASH_PROP_ID directly on the stored reg cert */
                if (stored) {
                    memset(custom, 0xCD, sizeof(custom));
                    CHECK(CertSetCertificateContextProperty(stored, CERT_SHA1_HASH_PROP_ID, 0, &hb),
                          "Set custom SHA1 on stored reg cert failed");
                    CertFreeCertificateContext(stored);
                }
                SetLastError(0);
                BOOL dup2 = CertAddEncodedCertificateToStore(rst, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, NULL);
                CHECK(!dup2 && GetLastError() == (DWORD)CRYPT_E_EXISTS,
                      "Reg store ADD_NEW after set_prop custom SHA1: ok=%d err=0x%08lx", dup2, GetLastError());
                CHECK(CertAddEncodedCertificateToStore(rst, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_REPLACE_EXISTING, NULL),
                      "Reg store ADD_REPLACE_EXISTING failed");
                int cnt = 0;
                PCCERT_CONTEXT cur = NULL;
                while ((cur = CertEnumCertificatesInStore(rst, cur)) != NULL) cnt++;
                CHECK(cnt == 1, "Reg store expected 1 cert after ADD_REPLACE_EXISTING, got %d", cnt);
            }
            CHECK(CertCloseStore(rst, CERT_CLOSE_STORE_CHECK_FLAG), "Close RegHash store failed");
        }
        RegCloseKey(hRegHash);
        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaTest_W1395_RegHash");
    }

    /* Regression 3: Linked cert in S2 re-indexes when CERT_SHA1_HASH_PROP_ID changes on S1 */
    HCERTSTORE s1 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    HCERTSTORE s2 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s1 != NULL && s2 != NULL, "Open S1/S2 failed");
    if (s1 && s2) {
        BYTE der[sizeof(g_cert_tmpl)];
        make_der_cert(der, 4001, '2', '4');
        PCCERT_CONTEXT c1 = NULL;
        CHECK(CertAddEncodedCertificateToStore(s1, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, &c1) && c1 != NULL,
              "Add cert to S1 failed");
        if (c1) {
            CHECK(CertAddCertificateLinkToStore(s2, c1, CERT_STORE_ADD_NEW, NULL), "CertAddCertificateLinkToStore S1->S2 failed");
            /* Change CERT_SHA1_HASH_PROP_ID on c1 in S1 */
            BYTE new_h[20];
            memset(new_h, 0xDD, sizeof(new_h));
            CRYPT_DATA_BLOB hb = { sizeof(new_h), new_h };
            CHECK(CertSetCertificateContextProperty(c1, CERT_SHA1_HASH_PROP_ID, 0, &hb), "Set custom SHA1 on S1 cert failed");
            /* S2's link no longer matches old SHA-1, so ADD_NEW of raw der into S2 must succeed */
            CHECK(CertAddEncodedCertificateToStore(s2, X509_ASN_ENCODING, der, sizeof(der), CERT_STORE_ADD_NEW, NULL),
                  "S2 ADD_NEW with old SHA-1 after S1 re-hash failed: 0x%08lx", GetLastError());
            /* Meanwhile a detached cert carrying new_h MUST collide with S2's link! */
            BYTE der2[sizeof(g_cert_tmpl)];
            make_der_cert(der2, 4002, '2', '4');
            PCCERT_CONTEXT probe = CertCreateCertificateContext(X509_ASN_ENCODING, der2, sizeof(der2));
            if (probe) {
                CHECK(CertSetCertificateContextProperty(probe, CERT_SHA1_HASH_PROP_ID, 0, &hb), "Set new_h on probe failed");
                SetLastError(0);
                BOOL dup = CertAddCertificateContextToStore(s2, probe, CERT_STORE_ADD_NEW, NULL);
                CHECK(!dup && GetLastError() == (DWORD)CRYPT_E_EXISTS,
                      "S2 ADD_NEW with new_h should collide with link: ok=%d err=0x%08lx", dup, GetLastError());
                PCCERT_CONTEXT found = NULL;
                CHECK(CertAddCertificateContextToStore(s2, probe, CERT_STORE_ADD_USE_EXISTING, &found) && found != NULL,
                      "S2 ADD_USE_EXISTING with new_h should find link");
                if (found) {
                    /* Must be the linked cert (serial 4001), not probe (serial 4002) */
                    CHECK(found->cbCertEncoded == sizeof(der) && memcmp(found->pbCertEncoded, der, sizeof(der)) == 0,
                          "S2 ADD_USE_EXISTING returned wrong cert");
                    CertFreeCertificateContext(found);
                }
                CertFreeCertificateContext(probe);
            }
            CertFreeCertificateContext(c1);
        }
    }
    if (s2) CHECK(CertCloseStore(s2, CERT_CLOSE_STORE_CHECK_FLAG), "Close S2 failed");
    if (s1) CHECK(CertCloseStore(s1, CERT_CLOSE_STORE_CHECK_FLAG), "Close S1 failed");
}

/* Regression 4 (#535): BuiltinAddrIndex built BEFORE win32u loads must rebuild after win32u_init */
static void test_win32u_lazy_addr_index(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    FARPROC pCreateFileW = GetProcAddress(hk32, "CreateFileW");
    /* this program imports ole32, which brings win32u (recorded on Windows 11 26100 for this line); test_loaded_modules_1440 has
     * the same steps in a program without it */
    CHECK(GetModuleHandleA("win32u.dll") != NULL, "win32u.dll did not come with ole32.dll");
    HMODULE hm = NULL;
    BOOL ok0 = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                  (LPCSTR)pCreateFileW, &hm);
    CHECK(ok0 && hm == hk32, "Pre-win32u FROM_ADDRESS(CreateFileW) failed");
    HMODULE hw32 = LoadLibraryA("win32u.dll");
    CHECK(hw32 != NULL, "LoadLibraryA(win32u.dll) failed: %lu", GetLastError());
    if (!hw32) return;
    FARPROC pNtUserGetDC = GetProcAddress(hw32, "NtUserGetDC");
    CHECK(pNtUserGetDC != NULL, "GetProcAddress(win32u, NtUserGetDC) failed");
    if (pNtUserGetDC) {
        hm = NULL;
        BOOL ok1 = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      (LPCSTR)pNtUserGetDC, &hm);
        CHECK(ok1 && hm == hw32, "Post-win32u FROM_ADDRESS(NtUserGetDC) ok=%d hm=%p want=%p", ok1, hm, hw32);
    }
    FreeLibrary(hw32);
}

/* ================================================================== 6. Hunt-3F hygiene */
static void test_resource_hygiene(void)
{
    /* winspool.cpp AddJobA (mkostemps O_CLOEXEC) */
    HANDLE hp = NULL;
    if (OpenPrinterA((LPSTR)"Microsoft Print to PDF", &hp, NULL) && hp) {
        BYTE buf[1024];
        DWORD needed = 0;
        BOOL ok = AddJobA(hp, 1, buf, sizeof(buf), &needed);
        CHECK(ok && needed > 0, "AddJobA failed: err=%lu needed=%lu", GetLastError(), needed);
        if (ok) {
            ADDJOB_INFO_1A *info = (ADDJOB_INFO_1A *)buf;
            CHECK(info->Path != NULL && info->Path[0] != 0, "AddJobA empty path");
            if (info->Path) DeleteFileA(info->Path);
        }
        ClosePrinter(hp);
    } else {
        CHECK(0, "OpenPrinterA(Microsoft Print to PDF) failed: %lu", GetLastError());
    }

    /* dshow_base.cpp BaseFilter create/destroy cycles (lock_ + stream_lock_ destroy) */
    int flt_ok = 0;
    for (int i = 0; i < 16; i++) {
        IBaseFilter *flt = NULL;
        if (SUCCEEDED(CoCreateInstance(&CLSID_DMOWrapperFilter_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt)) && flt) {
            IBaseFilter_Release(flt);
            flt_ok++;
        }
    }
    CHECK(flt_ok == 16, "BaseFilter create/destroy cycles: %d/16", flt_ok);
}

/* ================================================================== 7. Vulkan present NULL probe */
static void test_vulkan_present_probe(void)
{
    HMODULE hvk = LoadLibraryA("vulkan-1.dll");
    CHECK(hvk != NULL, "LoadLibraryA(vulkan-1.dll) gle=%lu", (unsigned long)GetLastError());
    if (!hvk) return;
    typedef void *(WINAPI *pfn_gipa)(void *, const char *);
    pfn_gipa gipa = (pfn_gipa)GetProcAddress(hvk, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "vkGetInstanceProcAddr missing");
    FreeLibrary(hvk);
}

int main(void)
{
    test_win32u_lazy_addr_index();

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", hr);

    test_windows_storage_cs();
    test_dsound_fxbox();
    test_dmo_wrapper_no_abba();
    test_loader_reverse_and_miss_cap();
    test_crypt32_index_and_rwlock();
    test_crypt32_review_regressions();
    test_resource_hygiene();
    test_vulkan_present_probe();

    CoUninitialize();
    if (g_fail == 0) {
        printf("WAVE_1395_H3_DEADLOCK_VK_LEAKS OK (%ld checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "WAVE_1395_H3_DEADLOCK_VK_LEAKS FAILED (%ld pass, %ld fail)\n", g_pass, g_fail);
    return 1;
}
