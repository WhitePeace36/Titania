/*
 * Regression tests for Push 227 pre-existing baseline guardrail fixes:
 *   1. src/orpc.cpp: ChannelBase::GetDestCtx zeroes *pv before failing on bad ctx
 *      (com-outparam-stale-on-fail).
 *   2. src/gdiplus.cpp/.h: gp_save_add pins multi-frame encoder via refcounted GpEncHold
 *      instead of calling COM e->AddRef() under g_live_img_mu (com-release-under-lock),
 *      including concurrent GdipSaveAddImage + GdipSaveAdd(Flush) lifetime safety.
 *   3. src/wic_codecs.cpp: Decoder::GetThumbnail & Frame::GetThumbnail reject NULL/RO
 *      out-params with E_INVALIDARG and zero *out on failure via fault-safe tt_poke.
 *   4. src/xwindow.cpp: bumped "hwnd2" shared HWND table (65536 slots = 1 MiB) isolates
 *      from pre-expansion 16384-slot "hwnd" tables (shared-layout).
 *   5. src/loader_api.cpp: tt_gpa_via_hooked_ldr preserves 16-bit ordinal extraction
 *      ((ULONG)((uintptr_t)lpProcName & 0xFFFFu)) through hooked ntdll!LdrGetProcedureAddress.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. orpc ChannelBase::GetDestCtx */

static const IID IID_IGbTest = { 0x6b6b0001, 0x1440, 0x4001, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
static const CLSID CLSID_GbPS = { 0x6b6b0002, 0x1440, 0x4002, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

static void *g_ro_page;
static LONG g_connect_ran;

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} GbServerObj;

static HRESULT WINAPI srv_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IGbTest)) {
        *ppv = self;
        InterlockedIncrement(&((GbServerObj *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI srv_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((GbServerObj *)self)->refs); }
static ULONG WINAPI srv_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((GbServerObj *)self)->refs); }
static const IUnknownVtbl g_srv_vtbl = { srv_qi, srv_addref, srv_release };

typedef struct {
    const IRpcProxyBufferVtbl *lpVtbl;
    LONG refs;
    IRpcChannelBuffer *chan;
} GbProxyBuf;

static HRESULT WINAPI pb_qi(IRpcProxyBuffer *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcProxyBuffer) || IsEqualIID(riid, &IID_IGbTest)) {
        *ppv = self;
        InterlockedIncrement(&((GbProxyBuf *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pb_addref(IRpcProxyBuffer *self) { return (ULONG)InterlockedIncrement(&((GbProxyBuf *)self)->refs); }
static ULONG WINAPI pb_release(IRpcProxyBuffer *self)
{
    GbProxyBuf *p = (GbProxyBuf *)self;
    LONG r = InterlockedDecrement(&p->refs);
    if (r == 0) {
        if (p->chan) IRpcChannelBuffer_Release(p->chan);
        free(p);
    }
    return (ULONG)r;
}
static HRESULT WINAPI pb_connect(IRpcProxyBuffer *self, IRpcChannelBuffer *ch)
{
    GbProxyBuf *p = (GbProxyBuf *)self;
    if (!ch) return E_INVALIDARG;
    if (p->chan) IRpcChannelBuffer_Release(p->chan);
    p->chan = ch;
    IRpcChannelBuffer_AddRef(ch);

    /* Exercise Titania's real ChannelBase::GetDestCtx! */
    DWORD *ro_dw = (DWORD *)g_ro_page;
    void **ro_pv = (void **)g_ro_page;

    /* Core regression: valid pv with stale sentinel + unwritable ctx -> E_POINTER AND *pv == NULL */
    void *pv = (void *)(uintptr_t)0xDEAD;
    HRESULT hr = IRpcChannelBuffer_GetDestCtx(ch, ro_dw, &pv);
    CHECK(hr == E_POINTER, "GetDestCtx(ro_ctx, &pv) hr=0x%08lx want E_POINTER", (unsigned long)hr);
    CHECK(pv == NULL, "GetDestCtx(ro_ctx, &pv) left stale *pv=%p (want NULL)", pv);

    /* Unwritable pv + valid ctx -> E_POINTER, ctx untouched */
    DWORD ctx = 0x12345678u;
    hr = IRpcChannelBuffer_GetDestCtx(ch, &ctx, ro_pv);
    CHECK(hr == E_POINTER, "GetDestCtx(&ctx, ro_pv) hr=0x%08lx want E_POINTER", (unsigned long)hr);
    CHECK(ctx == 0x12345678u, "GetDestCtx(&ctx, ro_pv) clobbered ctx=0x%08lx", (unsigned long)ctx);

    /* Both valid */
    ctx = 0x77777777u;
    pv = (void *)(uintptr_t)0xBEEF;
    hr = IRpcChannelBuffer_GetDestCtx(ch, &ctx, &pv);
    CHECK(hr == S_OK && ctx == 0 && pv == NULL,
          "GetDestCtx(&ctx, &pv) hr=0x%08lx ctx=%lu pv=%p", (unsigned long)hr, (unsigned long)ctx, pv);

    /* Optional NULLs */
    pv = (void *)(uintptr_t)0xCAFE;
    hr = IRpcChannelBuffer_GetDestCtx(ch, NULL, &pv);
    CHECK(hr == S_OK && pv == NULL, "GetDestCtx(NULL, &pv) hr=0x%08lx pv=%p", (unsigned long)hr, pv);

    ctx = 0x9999u;
    hr = IRpcChannelBuffer_GetDestCtx(ch, &ctx, NULL);
    CHECK(hr == S_OK && ctx == 0, "GetDestCtx(&ctx, NULL) hr=0x%08lx ctx=%lu", (unsigned long)hr, (unsigned long)ctx);

    InterlockedIncrement(&g_connect_ran);
    return S_OK;
}
static void WINAPI pb_disconnect(IRpcProxyBuffer *self)
{
    GbProxyBuf *p = (GbProxyBuf *)self;
    if (p->chan) { IRpcChannelBuffer_Release(p->chan); p->chan = NULL; }
}
static const IRpcProxyBufferVtbl g_pb_vtbl = { pb_qi, pb_addref, pb_release, pb_connect, pb_disconnect };

typedef struct {
    const IPSFactoryBufferVtbl *lpVtbl;
    LONG refs;
} GbPSFactory;

static HRESULT WINAPI psf_qi(IPSFactoryBuffer *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPSFactoryBuffer)) {
        *ppv = self;
        InterlockedIncrement(&((GbPSFactory *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI psf_addref(IPSFactoryBuffer *self) { return (ULONG)InterlockedIncrement(&((GbPSFactory *)self)->refs); }
static ULONG WINAPI psf_release(IPSFactoryBuffer *self) { return (ULONG)InterlockedDecrement(&((GbPSFactory *)self)->refs); }
static HRESULT WINAPI psf_create_proxy(IPSFactoryBuffer *self, IUnknown *outer, REFIID riid, IRpcProxyBuffer **ppProxy, void **ppv)
{
    (void)self; (void)outer;
    if (!ppProxy || !ppv) return E_POINTER;
    *ppProxy = NULL; *ppv = NULL;
    if (!IsEqualIID(riid, &IID_IGbTest)) return E_NOINTERFACE;
    GbProxyBuf *p = (GbProxyBuf *)calloc(1, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->lpVtbl = &g_pb_vtbl;
    p->refs = 2; /* one for *ppProxy, one for *ppv */
    *ppProxy = (IRpcProxyBuffer *)p;
    *ppv = (void *)p;
    return S_OK;
}
static HRESULT WINAPI psf_create_stub(IPSFactoryBuffer *self, REFIID riid, IUnknown *srv, IRpcStubBuffer **ppStub)
{
    (void)self; (void)riid; (void)srv;
    if (ppStub) *ppStub = NULL;
    return E_NOTIMPL;
}
static const IPSFactoryBufferVtbl g_psf_vtbl = { psf_qi, psf_addref, psf_release, psf_create_proxy, psf_create_stub };
static GbPSFactory g_psf = { &g_psf_vtbl, 1 };

static DWORD WINAPI orpc_worker(void *arg)
{
    IStream *stm = (IStream *)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "worker CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    DWORD cookie = 0;
    hr = CoRegisterClassObject(&CLSID_GbPS, (IUnknown *)&g_psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "worker CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);
    IUnknown *u = NULL;
    hr = CoUnmarshalInterface(stm, &IID_IUnknown, (void **)&u);
    CHECK(hr == S_OK && u != NULL, "worker CoUnmarshalInterface hr=0x%08lx u=%p", (unsigned long)hr, (void *)u);
    if (u) {
        IUnknown *t = NULL;
        hr = IUnknown_QueryInterface(u, &IID_IGbTest, (void **)&t);
        CHECK(hr == S_OK && t != NULL, "worker QI(IID_IGbTest) hr=0x%08lx t=%p", (unsigned long)hr, (void *)t);
        if (t) IUnknown_Release(t);
        IUnknown_Release(u);
    }
    if (cookie) CoRevokeClassObject(cookie);
    CoUninitialize();
    return 0;
}

static void test_orpc_getdestctx(void)
{
    GbServerObj srv = { &g_srv_vtbl, 1 };
    IStream *stm = NULL;
    CHECK(CoRegisterPSClsid(&IID_IGbTest, &CLSID_GbPS) == S_OK, "CoRegisterPSClsid");
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
    HRESULT hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&srv, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == S_OK, "CoMarshalInterface hr=0x%08lx", (unsigned long)hr);
    LARGE_INTEGER z = { { 0 } };
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

    HANDLE th = CreateThread(NULL, 0, orpc_worker, stm, 0, NULL);
    CHECK(th != NULL, "CreateThread orpc_worker");
    if (th) {
        for (;;) {
            DWORD r = MsgWaitForMultipleObjects(1, &th, FALSE, 4000, QS_ALLINPUT);
            if (r == WAIT_OBJECT_0) break;
            if (r == WAIT_OBJECT_0 + 1) {
                MSG m;
                while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                    TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
            } else {
                CHECK(0, "orpc_worker timed out (r=%lu)", (unsigned long)r);
                break;
            }
        }
        CloseHandle(th);
    }
    IStream_Release(stm);
    CHECK(g_connect_ran == 1, "expected ClientChannel Connect to run once (got %ld)", (long)g_connect_ran);
}

/* ================================================================== 2. gdiplus GpEncHold / gp_save_add */

typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN;
typedef struct { GUID Guid; ULONG NumberOfValues; ULONG Type; void *Value; } GP_ENC_PARAM;
typedef struct { UINT Count; GP_ENC_PARAM Parameter[1]; } GP_ENC_PARAMS;

static const GUID GP_CLSID_TIFF = { 0x557cf405, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID GP_ENC_SAVEFLAG = { 0x292266fc, 0xac40, 0x47bf, { 0x8c, 0xfc, 0xa8, 0x5b, 0x89, 0xa6, 0x55, 0xde } };
static const GUID GP_FRAMEDIM_PAGE = { 0x7462dc86, 0x6180, 0x4c7e, { 0x8e, 0x3f, 0xee, 0x73, 0x33, 0xa7, 0xa4, 0x83 } };

typedef int (WINAPI *fn_gp_startup)(ULONG_PTR *, const GP_IN *, void *);
typedef void (WINAPI *fn_gp_shutdown)(ULONG_PTR);
typedef int (WINAPI *fn_gp_create_bm)(INT, INT, INT, INT, BYTE *, void **);
typedef int (WINAPI *fn_gp_load_stm)(IStream *, void **);
typedef int (WINAPI *fn_gp_save_stm)(void *, IStream *, const GUID *, const GP_ENC_PARAMS *);
typedef int (WINAPI *fn_gp_save_add_img)(void *, void *, const GP_ENC_PARAMS *);
typedef int (WINAPI *fn_gp_save_add)(void *, const GP_ENC_PARAMS *);
typedef int (WINAPI *fn_gp_frame_cnt)(void *, const GUID *, UINT *);
typedef int (WINAPI *fn_gp_dispose)(void *);

typedef struct {
    fn_gp_save_add_img fn;
    void *bmp1;
    void *bmp2;
    const GP_ENC_PARAMS *ep;
    HANDLE go;
} GpRaceCtx;

static DWORD WINAPI gp_race_thread(void *arg)
{
    GpRaceCtx *c = (GpRaceCtx *)arg;
    WaitForSingleObject(c->go, 2000);
    int st = c->fn(c->bmp1, c->bmp2, c->ep);
    /* Either Ok (0) if added before flush, or Win32Error (7) if after flush */
    CHECK(st == 0 || st == 7, "concurrent SaveAddImage unexpected status=%d", st);
    return 0;
}

static void test_gdiplus_save_add_refhold(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibraryA(gdiplus.dll)");
    if (!gp) return;

    fn_gp_startup GdiplusStartup = (fn_gp_startup)(void *)GetProcAddress(gp, "GdiplusStartup");
    fn_gp_shutdown GdiplusShutdown = (fn_gp_shutdown)(void *)GetProcAddress(gp, "GdiplusShutdown");
    fn_gp_create_bm GdipCreateBitmapFromScan0 = (fn_gp_create_bm)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    fn_gp_load_stm GdipLoadImageFromStream = (fn_gp_load_stm)(void *)GetProcAddress(gp, "GdipLoadImageFromStream");
    fn_gp_save_stm GdipSaveImageToStream = (fn_gp_save_stm)(void *)GetProcAddress(gp, "GdipSaveImageToStream");
    fn_gp_save_add_img GdipSaveAddImage = (fn_gp_save_add_img)(void *)GetProcAddress(gp, "GdipSaveAddImage");
    fn_gp_save_add GdipSaveAdd = (fn_gp_save_add)(void *)GetProcAddress(gp, "GdipSaveAdd");
    fn_gp_frame_cnt GdipImageGetFrameCount = (fn_gp_frame_cnt)(void *)GetProcAddress(gp, "GdipImageGetFrameCount");
    fn_gp_dispose GdipDisposeImage = (fn_gp_dispose)(void *)GetProcAddress(gp, "GdipDisposeImage");
    CHECK(GdiplusStartup && GdiplusShutdown && GdipCreateBitmapFromScan0 && GdipLoadImageFromStream &&
          GdipSaveImageToStream && GdipSaveAddImage && GdipSaveAdd && GdipImageGetFrameCount && GdipDisposeImage,
          "resolve gdiplus exports");

    ULONG_PTR tok = 0;
    GP_IN in = { 1, NULL, FALSE, FALSE };
    CHECK(GdiplusStartup(&tok, &in, NULL) == 0, "GdiplusStartup");

    void *b1 = NULL, *b2 = NULL;
    CHECK(GdipCreateBitmapFromScan0(4, 4, 0, 0x26200A, NULL, &b1) == 0 && b1, "CreateBitmap b1");
    CHECK(GdipCreateBitmapFromScan0(4, 4, 0, 0x26200A, NULL, &b2) == 0 && b2, "CreateBitmap b2");

    ULONG v_mf = 18, v_pg = 23, v_fl = 20;
    GP_ENC_PARAMS p_mf = { 1, { { GP_ENC_SAVEFLAG, 1, 4, &v_mf } } };
    GP_ENC_PARAMS p_pg = { 1, { { GP_ENC_SAVEFLAG, 1, 4, &v_pg } } };
    GP_ENC_PARAMS p_fl = { 1, { { GP_ENC_SAVEFLAG, 1, 4, &v_fl } } };

    /* 2a. Multi-frame TIFF round-trip */
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "TIFF IStream");
    CHECK(GdipSaveImageToStream(b1, stm, &GP_CLSID_TIFF, &p_mf) == 0, "TIFF MultiFrame start");
    CHECK(GdipSaveAddImage(b1, b2, &p_pg) == 0, "TIFF SaveAddImage frame 2");
    CHECK(GdipSaveAddImage(b1, b2, &p_pg) == 0, "TIFF SaveAddImage frame 3");
    CHECK(GdipSaveAdd(b1, &p_fl) == 0, "TIFF SaveAdd Flush");
    CHECK(GdipSaveAddImage(b1, b2, &p_pg) == 7 /* Win32Error */, "TIFF SaveAddImage post-flush -> Win32Error");

    LARGE_INTEGER z = { { 0 } };
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    void *reloaded = NULL;
    CHECK(GdipLoadImageFromStream(stm, &reloaded) == 0 && reloaded, "reload multi-frame TIFF");
    if (reloaded) {
        UINT fc = 0;
        CHECK(GdipImageGetFrameCount(reloaded, &GP_FRAMEDIM_PAGE, &fc) == 0 && fc == 3,
              "multi-frame TIFF frame count=%u (want 3)", fc);
        CHECK(GdipDisposeImage(reloaded) == 0, "dispose reloaded TIFF");
    }
    IStream_Release(stm);

    /* 2b. Concurrent GdipSaveAddImage + GdipSaveAdd(Flush) must stay UAF/deadlock-free via GpEncHold */
    for (int iter = 0; iter < 6; iter++) {
        IStream *rstm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &rstm) == S_OK && rstm, "race IStream");
        CHECK(GdipSaveImageToStream(b1, rstm, &GP_CLSID_TIFF, &p_mf) == 0, "race start %d", iter);
        HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
        GpRaceCtx ctx = { GdipSaveAddImage, b1, b2, &p_pg, go };
        HANDLE th = CreateThread(NULL, 0, gp_race_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "race thread %d", iter);
        SetEvent(go);
        int fst = GdipSaveAdd(b1, &p_fl);
        CHECK(fst == 0, "race flush %d st=%d", iter, fst);
        if (th) { WaitForSingleObject(th, 4000); CloseHandle(th); }
        CloseHandle(go);
        IStream_Release(rstm);
    }

    CHECK(GdipDisposeImage(b1) == 0, "dispose b1");
    CHECK(GdipDisposeImage(b2) == 0, "dispose b2");
    GdiplusShutdown(tok);
}

/* ================================================================== 3. wic_codecs GetThumbnail */

static const CLSID CLSID_WicFac = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const IID IID_WicFac = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID GUID_ContPng = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };

/* Minimal valid 1x1 RGB PNG (67 bytes, no thumbnail) */
static const BYTE kPng1x1[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE,
    0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54,
    0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00,
    0x18, 0xDD, 0x8D, 0xB0,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82
};

static void test_wic_getthumbnail_poke(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WicFac, NULL, CLSCTX_INPROC_SERVER, &IID_WicFac, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(WICImagingFactory) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* 3a. Uninitialized decoder: NULL, RO, and stale sentinel zeroed on WINCODEC_ERR_WRONGSTATE */
    IWICBitmapDecoder *udec = NULL;
    hr = IWICImagingFactory_CreateDecoder(fac, &GUID_ContPng, NULL, &udec);
    CHECK(hr == S_OK && udec != NULL, "CreateDecoder(PNG) hr=0x%08lx", (unsigned long)hr);
    if (udec) {
        CHECK(IWICBitmapDecoder_GetThumbnail(udec, NULL) == E_INVALIDARG, "uninit Decoder::GetThumbnail(NULL)");
        CHECK(IWICBitmapDecoder_GetThumbnail(udec, (IWICBitmapSource **)g_ro_page) == E_INVALIDARG,
              "uninit Decoder::GetThumbnail(RO)");
        IWICBitmapSource *th = (IWICBitmapSource *)(uintptr_t)0xDEAD;
        hr = IWICBitmapDecoder_GetThumbnail(udec, &th);
        CHECK(hr == WINCODEC_ERR_WRONGSTATE && th == NULL,
              "uninit Decoder::GetThumbnail(&th) hr=0x%08lx th=%p", (unsigned long)hr, (void *)th);
        IWICBitmapDecoder_Release(udec);
    }

    /* 3b. Initialized 1x1 PNG decoder + frame: NULL, RO, and stale sentinel zeroed on CODECNOTHUMBNAIL */
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "PNG IStream");
    ULONG wr = 0;
    CHECK(IStream_Write(stm, kPng1x1, sizeof(kPng1x1), &wr) == S_OK && wr == sizeof(kPng1x1), "write 1x1 PNG");
    LARGE_INTEGER z = { { 0 } };
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

    IWICBitmapDecoder *dec = NULL;
    hr = IWICImagingFactory_CreateDecoderFromStream(fac, stm, NULL, WICDecodeMetadataCacheOnDemand, &dec);
    CHECK(hr == S_OK && dec != NULL, "CreateDecoderFromStream(PNG) hr=0x%08lx", (unsigned long)hr);
    if (dec) {
        CHECK(IWICBitmapDecoder_GetThumbnail(dec, NULL) == E_INVALIDARG, "Decoder::GetThumbnail(NULL)");
        CHECK(IWICBitmapDecoder_GetThumbnail(dec, (IWICBitmapSource **)g_ro_page) == E_INVALIDARG,
              "Decoder::GetThumbnail(RO)");
        IWICBitmapSource *th = (IWICBitmapSource *)(uintptr_t)0xDEAD;
        hr = IWICBitmapDecoder_GetThumbnail(dec, &th);
        CHECK(hr == WINCODEC_ERR_CODECNOTHUMBNAIL && th == NULL,
              "Decoder::GetThumbnail(&th) hr=0x%08lx th=%p", (unsigned long)hr, (void *)th);

        IWICBitmapFrameDecode *fr = NULL;
        hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
        CHECK(hr == S_OK && fr != NULL, "Decoder::GetFrame(0) hr=0x%08lx", (unsigned long)hr);
        if (fr) {
            CHECK(IWICBitmapFrameDecode_GetThumbnail(fr, NULL) == E_INVALIDARG, "Frame::GetThumbnail(NULL)");
            CHECK(IWICBitmapFrameDecode_GetThumbnail(fr, (IWICBitmapSource **)g_ro_page) == E_INVALIDARG,
                  "Frame::GetThumbnail(RO)");
            th = (IWICBitmapSource *)(uintptr_t)0xBEEF;
            hr = IWICBitmapFrameDecode_GetThumbnail(fr, &th);
            CHECK(hr == WINCODEC_ERR_CODECNOTHUMBNAIL && th == NULL,
                  "Frame::GetThumbnail(&th) hr=0x%08lx th=%p", (unsigned long)hr, (void *)th);
            IWICBitmapFrameDecode_Release(fr);
        }
        IWICBitmapDecoder_Release(dec);
    }
    IStream_Release(stm);
    IWICImagingFactory_Release(fac);
}

/* ================================================================== 4. xwindow "hwnd2" shared table */

static void test_xwindow_hwnd2(void)
{
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"GbHwnd2Cls" };
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, wc.lpszClassName, L"gb", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(w != NULL && IsWindow(w), "CreateWindowExW failed (w=%p)", (void *)w);

    WIN32_FIND_DATAA fd;
    HANDLE ff = FindFirstFileA("Z:\\dev\\shm\\titania-*-hwnd2", &fd);
    int found_1mib = 0;
    if (ff != INVALID_HANDLE_VALUE) {
        do {
            if (fd.nFileSizeHigh == 0 && fd.nFileSizeLow == 65536u * 16u)
                found_1mib = 1;
        } while (FindNextFileA(ff, &fd));
        FindClose(ff);
    }
    CHECK(found_1mib, "expected /dev/shm/titania-*-hwnd2 of size 1048576 (65536*16)");
    if (w) DestroyWindow(w);
}

/* ================================================================== 5. loader_api hooked LdrGetProcedureAddress ordinal */

typedef struct { USHORT Length; USHORT MaximumLength; char *Buffer; } TT_ANSI_STR;
typedef LONG (WINAPI *ldr_gpa_fn)(HMODULE, const TT_ANSI_STR *, ULONG, void **);

typedef struct {
    BYTE *addr;
    BYTE orig[16];
    size_t len;
    DWORD old_prot;
    int active;
} InlineHook;

static InlineHook g_ldr_hk;
static int g_ldr_hits;
static int g_ldr_saw_null_name;
static ULONG g_ldr_saw_ord;
static const FARPROC kOrdSentinel = (FARPROC)(uintptr_t)0x51440;

static LONG WINAPI hk_ldr_gpa(HMODULE mod, const TT_ANSI_STR *name, ULONG ord, void **out)
{
    (void)mod;
    g_ldr_hits++;
    g_ldr_saw_null_name = (name == NULL);
    g_ldr_saw_ord = ord;
    if (out) *out = (void *)kOrdSentinel;
    return 0;
}

static int install_hook(void *target, void *detour, InlineHook *h)
{
    memset(h, 0, sizeof(*h));
    if (!target) return 0;
    h->addr = (BYTE *)target;
#ifdef _WIN64
    h->len = 14;
    BYTE jmp[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dst = (uint64_t)(uintptr_t)detour;
    memcpy(jmp + 6, &dst, 8);
#else
    h->len = 5;
    BYTE jmp[5] = { 0xE9 };
    int32_t rel = (int32_t)((uintptr_t)detour - ((uintptr_t)h->addr + 5));
    memcpy(jmp + 1, &rel, 4);
#endif
    if (!VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &h->old_prot)) return 0;
    memcpy(h->orig, h->addr, h->len);
    memcpy(h->addr, jmp, h->len);
    __builtin___clear_cache((char *)h->addr, (char *)h->addr + h->len);
    h->active = 1;
    return 1;
}

static void remove_hook(InlineHook *h)
{
    if (!h->active) return;
    DWORD dummy = 0;
    VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &dummy);
    memcpy(h->addr, h->orig, h->len);
    __builtin___clear_cache((char *)h->addr, (char *)h->addr + h->len);
    VirtualProtect(h->addr, h->len, h->old_prot, &dummy);
    h->active = 0;
}

static void test_loader_hooked_ldr_ordinal(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    void *target = (void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    CHECK(nt && k32 && target, "resolve ntdll!LdrGetProcedureAddress");
    if (!target) return;

    CHECK(install_hook(target, (void *)hk_ldr_gpa, &g_ldr_hk), "install LdrGetProcedureAddress hook");
    if (g_ldr_hk.active) {
        g_ldr_hits = 0; g_ldr_saw_null_name = 0; g_ldr_saw_ord = 0;
        FARPROC r1 = GetProcAddress(k32, (LPCSTR)(uintptr_t)42u);
        CHECK(g_ldr_hits == 1 && g_ldr_saw_null_name && g_ldr_saw_ord == 42u && r1 == kOrdSentinel,
              "hooked ordinal #42: hits=%d null=%d ord=%lu r=%p",
              g_ldr_hits, g_ldr_saw_null_name, (unsigned long)g_ldr_saw_ord, (void *)r1);

        g_ldr_hits = 0; g_ldr_saw_null_name = 0; g_ldr_saw_ord = 0;
        FARPROC r2 = GetProcAddress(k32, (LPCSTR)(uintptr_t)0xFFFFu);
        CHECK(g_ldr_hits == 1 && g_ldr_saw_null_name && g_ldr_saw_ord == 0xFFFFu && r2 == kOrdSentinel,
              "hooked ordinal #0xFFFF: hits=%d null=%d ord=0x%lx r=%p",
              g_ldr_hits, g_ldr_saw_null_name, (unsigned long)g_ldr_saw_ord, (void *)r2);

        remove_hook(&g_ldr_hk);
    }
    CHECK(GetProcAddress(k32, "GetTickCount") != NULL, "post-unhook GetProcAddress(GetTickCount)");
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_ro_page != NULL, "VirtualAlloc PAGE_READONLY");

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_orpc_getdestctx();
    test_gdiplus_save_add_refhold();
    test_wic_getthumbnail_poke();
    test_xwindow_hwnd2();
    test_loader_hooked_ldr_ordinal();

    CoUninitialize();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_GUARDRAILS_BASE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_GUARDRAILS_BASE_1440 OK\n");
    return 0;
}
