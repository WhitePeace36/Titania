/*
 * Wave 1373 regression test: Hunt-2A deadlocks, lock contention, suspend-safety,
 * hot-path 0-XMM-spill fast paths (HeapReAlloc, CRT FLS wrappers, GDI DC state getters),
 * DmoWrapperFilter recursive state_lock_ re-entrancy, and pruned U6/U7/U9/U10 unifications.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do {                                              \
    if (!(cond)) {                                                              \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++;                                                               \
    }                                                                           \
} while (0)

/* ---- 1. tt_HeapReAlloc LFH fast path + edge cases ---- */
static void test_heap_realloc(void)
{
    HANDLE h = GetProcessHeap();
    CHECK(h != NULL, "GetProcessHeap");

    /* NULL ptr -> NULL, last error 0 */
    SetLastError(12345);
    void *r0 = HeapReAlloc(h, 0, NULL, 32);
    CHECK(r0 == NULL && GetLastError() == 0, "HeapReAlloc(NULL) -> NULL, err=%lu", (unsigned long)GetLastError());

    /* Invalid unmapped pointer -> NULL, ERROR_NOACCESS (+64 so header peek at p-8 stays inside PAGE_NOACCESS) */
    void *bad_heap = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_heap != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (bad_heap) {
        SetLastError(0);
        void *rbad = HeapReAlloc(h, 0, (char *)bad_heap + 64, 32);
        CHECK(rbad == NULL && GetLastError() == ERROR_NOACCESS, "HeapReAlloc(bad) -> NULL, err=%lu", (unsigned long)GetLastError());
        VirtualFree(bad_heap, 0, MEM_RELEASE);
    }

    /* LFH in-place grow + HEAP_ZERO_MEMORY tail zeroing */
    unsigned char *p = (unsigned char *)HeapAlloc(h, 0, 20);
    CHECK(p != NULL, "HeapAlloc(20)");
    memset(p, 0xA5, 20);
    /* Write non-zero bytes past requested size? No, only touch valid range; shrink then regrow with ZERO_MEMORY! */
    unsigned char *p_shrunk = (unsigned char *)HeapReAlloc(h, 0, p, 8);
    CHECK(p_shrunk == p && HeapSize(h, 0, p_shrunk) == 8, "LFH in-place shrink 20->8");
    unsigned char *p_grown = (unsigned char *)HeapReAlloc(h, HEAP_ZERO_MEMORY, p_shrunk, 16);
    CHECK(p_grown == p && HeapSize(h, 0, p_grown) == 16, "LFH in-place grow 8->16");
    int ok_head = 1, ok_tail = 1;
    for (int i = 0; i < 8; i++) if (p_grown[i] != 0xA5) ok_head = 0;
    for (int i = 8; i < 16; i++) if (p_grown[i] != 0) ok_tail = 0;
    CHECK(ok_head && ok_tail, "LFH in-place HEAP_ZERO_MEMORY preserved head and zeroed tail");

    /* HEAP_REALLOC_IN_PLACE_ONLY exceeding slab capacity fails cleanly and keeps old block intact */
    void *p_fail = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p_grown, 65536);
    CHECK(p_fail == NULL && HeapSize(h, 0, p_grown) == 16, "IN_PLACE_ONLY > cap fails without mutating block");
    CHECK(p_grown[0] == 0xA5 && p_grown[7] == 0xA5 && p_grown[15] == 0, "block contents intact after failed IN_PLACE_ONLY");

    /* Large LFH block shrink: IN_PLACE_ONLY stays in place, normal shrink by >4x migrates */
    unsigned char *big = (unsigned char *)HeapAlloc(h, 0, 1024);
    CHECK(big != NULL, "HeapAlloc(1024)");
    for (int i = 0; i < 64; i++) big[i] = (unsigned char)(i + 1);
    unsigned char *big_ip = (unsigned char *)HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, big, 64);
    CHECK(big_ip == big && HeapSize(h, 0, big_ip) == 64, "large LFH IN_PLACE_ONLY shrink stays in place");
    unsigned char *big_grow = (unsigned char *)HeapReAlloc(h, HEAP_ZERO_MEMORY, big_ip, 512);
    CHECK(big_grow == big && HeapSize(h, 0, big_grow) == 512, "large LFH regrow in place");
    CHECK(big_grow[0] == 1 && big_grow[63] == 64 && big_grow[64] == 0 && big_grow[511] == 0, "large LFH regrow zeroed tail");
    unsigned char *big_mig = (unsigned char *)HeapReAlloc(h, 0, big_grow, 32);
    CHECK(big_mig != NULL && HeapSize(h, 0, big_mig) == 32 && big_mig[0] == 1 && big_mig[31] == 32, "large LFH >4x shrink preserves data");

    /* Grow across slab boundary with HEAP_ZERO_MEMORY (slow path) */
    unsigned char *moved = (unsigned char *)HeapReAlloc(h, HEAP_ZERO_MEMORY, p_grown, 2048);
    CHECK(moved != NULL && HeapSize(h, 0, moved) == 2048, "grow across slab boundary");
    CHECK(moved[0] == 0xA5 && moved[7] == 0xA5 && moved[16] == 0 && moved[2047] == 0, "slow-path grow zeroed tail");

    CHECK(HeapFree(h, 0, big_mig), "HeapFree(big_mig)");
    CHECK(HeapFree(h, 0, moved), "HeapFree(moved)");
}

/* ---- 2. Cached CRT FLS / Sleep / InitializeCriticalSectionEx wrappers ---- */
static void test_crt_fls_cached(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibraryA(msvcrt.dll)");
    if (!crt) return;

    typedef DWORD (__cdecl *pFlsAlloc)(void *);
    typedef BOOL  (__cdecl *pFlsFree)(DWORD);
    typedef void *(__cdecl *pFlsGetValue)(DWORD);
    typedef BOOL  (__cdecl *pFlsSetValue)(DWORD, void *);
    typedef void  (__cdecl *pSleep)(DWORD);
    typedef BOOL  (__cdecl *pInitCSEx)(CRITICAL_SECTION *, DWORD, DWORD);

    pFlsAlloc fnAlloc = (pFlsAlloc)GetProcAddress(crt, "__crtFlsAlloc");
    pFlsFree fnFree = (pFlsFree)GetProcAddress(crt, "__crtFlsFree");
    pFlsGetValue fnGet = (pFlsGetValue)GetProcAddress(crt, "__crtFlsGetValue");
    pFlsSetValue fnSet = (pFlsSetValue)GetProcAddress(crt, "__crtFlsSetValue");
    pSleep fnSleep = (pSleep)GetProcAddress(crt, "__crtSleep");
    pInitCSEx fnInitCS = (pInitCSEx)GetProcAddress(crt, "__crtInitializeCriticalSectionEx");
    CHECK(fnAlloc && fnFree && fnGet && fnSet && fnSleep && fnInitCS, "resolve __crt* wrappers");
    if (!(fnAlloc && fnFree && fnGet && fnSet && fnSleep && fnInitCS)) return;

    DWORD idx = fnAlloc(NULL);
    CHECK(idx != FLS_OUT_OF_INDEXES, "__crtFlsAlloc");
    for (uintptr_t i = 1; i <= 64; i++) {
        CHECK(fnSet(idx, (void *)(i * 17)), "__crtFlsSetValue iter %u", (unsigned)i);
        CHECK(fnGet(idx) == (void *)(i * 17), "__crtFlsGetValue iter %u", (unsigned)i);
    }
    CHECK(fnFree(idx), "__crtFlsFree");

    fnSleep(0);
    fnSleep(0);

    CRITICAL_SECTION cs;
    CHECK(fnInitCS(&cs, 4000, 0), "__crtInitializeCriticalSectionEx #1");
    EnterCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);

    CHECK(fnInitCS(&cs, 2000, 0), "__crtInitializeCriticalSectionEx #2 (cached)");
    DeleteCriticalSection(&cs);
}

/* ---- 3. GDI lock-free DC state getters + SaveDC/RestoreDC/DeleteDC/SetLayoutWidth ---- */
struct dc_race_ctx {
    HDC dc;
    volatile LONG stop;
    volatile LONG bad;
};

static DWORD WINAPI dc_reader_thread(void *arg)
{
    struct dc_race_ctx *c = (struct dc_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        int bm = GetBkMode(c->dc);
        if (bm != OPAQUE && bm != TRANSPARENT) InterlockedIncrement(&c->bad);
        COLORREF tc = GetTextColor(c->dc);
        if (tc != RGB(0x11, 0x22, 0x33) && tc != RGB(0x44, 0x55, 0x66)) InterlockedIncrement(&c->bad);
        int rop = GetROP2(c->dc);
        if (rop != R2_COPYPEN && rop != R2_XORPEN) InterlockedIncrement(&c->bad);
        int mm = GetMapMode(c->dc);
        if (mm != MM_TEXT && mm != MM_LOENGLISH) InterlockedIncrement(&c->bad);
    }
    return 0;
}

static void test_gdi_dc_fast_getters(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    /* Initial defaults (miss -> populate -> hit) */
    for (int pass = 0; pass < 3; pass++) {
        CHECK(GetBkMode(dc) == OPAQUE, "default GetBkMode pass %d", pass);
        CHECK(GetMapMode(dc) == MM_TEXT, "default GetMapMode pass %d", pass);
        CHECK(GetTextColor(dc) == RGB(0, 0, 0), "default GetTextColor pass %d", pass);
        CHECK(GetBkColor(dc) == RGB(255, 255, 255), "default GetBkColor pass %d", pass);
        CHECK(GetTextAlign(dc) == (TA_LEFT | TA_TOP | TA_NOUPDATECP), "default GetTextAlign pass %d", pass);
        CHECK(GetROP2(dc) == R2_COPYPEN, "default GetROP2 pass %d", pass);
        CHECK(GetPolyFillMode(dc) == ALTERNATE, "default GetPolyFillMode pass %d", pass);
        CHECK(GetStretchBltMode(dc) == BLACKONWHITE, "default GetStretchBltMode pass %d", pass);
        CHECK(GetGraphicsMode(dc) == GM_COMPATIBLE, "default GetGraphicsMode pass %d", pass);
        CHECK(GetLayout(dc) == 0, "default GetLayout pass %d", pass);
    }

    int sv = SaveDC(dc);
    CHECK(sv > 0, "SaveDC");

    SetBkMode(dc, TRANSPARENT);
    SetMapMode(dc, MM_ANISOTROPIC);
    SetTextColor(dc, RGB(0x12, 0x34, 0x56));
    SetBkColor(dc, RGB(0xAB, 0xCD, 0xEF));
    SetTextAlign(dc, TA_CENTER | TA_BOTTOM);
    SetROP2(dc, R2_NOTXORPEN);
    SetPolyFillMode(dc, WINDING);
    SetStretchBltMode(dc, HALFTONE);
    SetGraphicsMode(dc, GM_ADVANCED);
    SetLayout(dc, LAYOUT_RTL);

    for (int pass = 0; pass < 2; pass++) {
        CHECK(GetBkMode(dc) == TRANSPARENT, "mutated GetBkMode");
        CHECK(GetMapMode(dc) == MM_ANISOTROPIC, "mutated GetMapMode");
        CHECK(GetTextColor(dc) == RGB(0x12, 0x34, 0x56), "mutated GetTextColor");
        CHECK(GetBkColor(dc) == RGB(0xAB, 0xCD, 0xEF), "mutated GetBkColor");
        CHECK(GetTextAlign(dc) == (TA_CENTER | TA_BOTTOM), "mutated GetTextAlign");
        CHECK(GetROP2(dc) == R2_NOTXORPEN, "mutated GetROP2");
        CHECK(GetPolyFillMode(dc) == WINDING, "mutated GetPolyFillMode");
        CHECK(GetStretchBltMode(dc) == HALFTONE, "mutated GetStretchBltMode");
        CHECK(GetGraphicsMode(dc) == GM_ADVANCED, "mutated GetGraphicsMode");
        CHECK(GetLayout(dc) == LAYOUT_RTL, "mutated GetLayout");
    }

    /* RestoreDC must immediately refresh cache */
    CHECK(RestoreDC(dc, sv), "RestoreDC");
    CHECK(GetBkMode(dc) == OPAQUE, "restored GetBkMode");
    CHECK(GetMapMode(dc) == MM_TEXT, "restored GetMapMode");
    CHECK(GetTextColor(dc) == RGB(0, 0, 0), "restored GetTextColor");
    CHECK(GetBkColor(dc) == RGB(255, 255, 255), "restored GetBkColor");
    CHECK(GetTextAlign(dc) == 0, "restored GetTextAlign");
    CHECK(GetROP2(dc) == R2_COPYPEN, "restored GetROP2");
    CHECK(GetPolyFillMode(dc) == ALTERNATE, "restored GetPolyFillMode");
    CHECK(GetStretchBltMode(dc) == BLACKONWHITE, "restored GetStretchBltMode");
    CHECK(GetGraphicsMode(dc) == GM_COMPATIBLE, "restored GetGraphicsMode");
    CHECK(GetLayout(dc) == 0, "restored GetLayout");

    /* SetLayout(LAYOUT_RTL) also flips mapmode -> MM_ANISOTROPIC */
    SetLayout(dc, LAYOUT_RTL);
    CHECK(GetMapMode(dc) == MM_ANISOTROPIC && GetLayout(dc) == LAYOUT_RTL, "SetLayout(LAYOUT_RTL) updates mapmode");
    SetLayout(dc, 0);
    SetMapMode(dc, MM_TEXT);

    /* External layout mutation via SetLayoutWidth must still be seen by GetLayout */
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef DWORD (WINAPI *pSetLayoutWidth)(HDC, LONG, DWORD);
    pSetLayoutWidth fnSLW = gdi ? (pSetLayoutWidth)GetProcAddress(gdi, "SetLayoutWidth") : NULL;
    if (fnSLW) {
        CHECK(fnSLW(dc, 100, LAYOUT_RTL) == 0 && GetLayout(dc) == LAYOUT_RTL, "SetLayoutWidth visible to GetLayout");
        CHECK(fnSLW(dc, 0, 0) == LAYOUT_RTL && GetLayout(dc) == 0, "SetLayoutWidth restore visible to GetLayout");
    }

    /* Concurrent reader/writer seqlock stress */
    SetBkMode(dc, OPAQUE);
    SetTextColor(dc, RGB(0x11, 0x22, 0x33));
    SetROP2(dc, R2_COPYPEN);
    SetMapMode(dc, MM_TEXT);
    struct dc_race_ctx rctx = { dc, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, dc_reader_thread, &rctx, 0, NULL);
    CHECK(th != NULL, "CreateThread dc_reader");
    for (int i = 0; i < 4000; i++) {
        SetBkMode(dc, (i & 1) ? TRANSPARENT : OPAQUE);
        SetTextColor(dc, (i & 1) ? RGB(0x44, 0x55, 0x66) : RGB(0x11, 0x22, 0x33));
        SetROP2(dc, (i & 1) ? R2_XORPEN : R2_COPYPEN);
        SetMapMode(dc, (i & 1) ? MM_LOENGLISH : MM_TEXT);
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(rctx.bad == 0, "seqlock DC getter saw 0 torn values (bad=%ld)", (long)rctx.bad);

    /* DeleteDC must invalidate cache so stale handle fails cleanly */
    CHECK(DeleteDC(dc), "DeleteDC");
    CHECK(GetBkMode(dc) == 0, "deleted DC GetBkMode == 0");
    CHECK(GetTextColor(dc) == CLR_INVALID, "deleted DC GetTextColor == CLR_INVALID");
    CHECK(GetBkColor(dc) == CLR_INVALID, "deleted DC GetBkColor == CLR_INVALID");
    CHECK(GetTextAlign(dc) == GDI_ERROR, "deleted DC GetTextAlign == GDI_ERROR");
    CHECK(GetROP2(dc) == 0, "deleted DC GetROP2 == 0");
    CHECK(GetPolyFillMode(dc) == 0, "deleted DC GetPolyFillMode == 0");
    CHECK(GetStretchBltMode(dc) == 0, "deleted DC GetStretchBltMode == 0");
    CHECK(GetGraphicsMode(dc) == 0, "deleted DC GetGraphicsMode == 0");
    CHECK(GetLayout(dc) == GDI_ERROR, "deleted DC GetLayout == GDI_ERROR");
    SetLastError(0);
    CHECK(GetMapMode(dc) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "deleted DC GetMapMode sets ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(GetMapMode(NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "NULL DC GetMapMode sets ERROR_INVALID_PARAMETER");
}

/* ---- 4. DmoWrapperFilter recursive state_lock_ re-entrancy ---- */
static const GUID CLSID_DMOWrapperFilter_t = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20 } };
static const GUID IID_IDMOWrapperFilter_t  = { 0x52d6f586, 0x9f0f, 0x4824, { 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2 } };
static const GUID IID_IBaseFilter_t        = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMediaObject_t       = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID CLSID_TestReentrantDmo   = { 0x7a371373, 0x1111, 0x4222, { 0x93, 0x33, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };

struct IBaseFilterVtbl_t;
struct IBaseFilter_t { const struct IBaseFilterVtbl_t *lpVtbl; };
struct IBaseFilterVtbl_t {
    HRESULT (WINAPI *QueryInterface)(struct IBaseFilter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(struct IBaseFilter_t *);
    ULONG   (WINAPI *Release)(struct IBaseFilter_t *);
    HRESULT (WINAPI *GetClassID)(struct IBaseFilter_t *, CLSID *);
    HRESULT (WINAPI *Stop)(struct IBaseFilter_t *);
    HRESULT (WINAPI *Pause)(struct IBaseFilter_t *);
    HRESULT (WINAPI *Run)(struct IBaseFilter_t *, LONGLONG);
    HRESULT (WINAPI *GetState)(struct IBaseFilter_t *, DWORD, DWORD *);
};

struct IDMOWrapperFilterVtbl_t;
struct IDMOWrapperFilter_t { const struct IDMOWrapperFilterVtbl_t *lpVtbl; };
struct IDMOWrapperFilterVtbl_t {
    HRESULT (WINAPI *QueryInterface)(struct IDMOWrapperFilter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(struct IDMOWrapperFilter_t *);
    ULONG   (WINAPI *Release)(struct IDMOWrapperFilter_t *);
    HRESULT (WINAPI *Init)(struct IDMOWrapperFilter_t *, const GUID *, const GUID *);
};

static struct IBaseFilter_t *g_reentrant_filter = NULL;
static int g_reentered_pause = 0;
static int g_reentered_stop = 0;

struct FakeDmoVtbl {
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
    HRESULT (WINAPI *GetInputMaxLatency)(void *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(void *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(void *);
    HRESULT (WINAPI *Discontinuity)(void *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(void *);
    HRESULT (WINAPI *FreeStreamingResources)(void *);
    HRESULT (WINAPI *GetInputStatus)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(void *, DWORD, void *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Lock)(void *, LONG);
};
struct FakeDmo { const struct FakeDmoVtbl *lpVtbl; LONG refs; };

static HRESULT WINAPI fdmo_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMediaObject_t)) {
        InterlockedIncrement(&((struct FakeDmo *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fdmo_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct FakeDmo *)self)->refs); }
static ULONG WINAPI fdmo_release(void *self)
{
    ULONG r = (ULONG)InterlockedDecrement(&((struct FakeDmo *)self)->refs);
    if (!r) HeapFree(GetProcessHeap(), 0, self);
    return r;
}
static HRESULT WINAPI fdmo_get_stream_count(void *s, DWORD *in, DWORD *out) { (void)s; *in = 0; *out = 0; return S_OK; }
static HRESULT WINAPI fdmo_stub2(void *s, DWORD a, DWORD *b) { (void)s; (void)a; if (b) *b = 0; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_stub3(void *s, DWORD a, DWORD b, void *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_settype(void *s, DWORD a, const void *b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_curtype(void *s, DWORD a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_insz(void *s, DWORD a, DWORD *b, DWORD *c, DWORD *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_outsz(void *s, DWORD a, DWORD *b, DWORD *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_getlat(void *s, DWORD a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_setlat(void *s, DWORD a, LONGLONG b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_disc(void *s, DWORD a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI fdmo_free_res(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fdmo_proc_in(void *s, DWORD a, void *b, DWORD c, LONGLONG d, LONGLONG e) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_proc_out(void *s, DWORD a, DWORD b, void *c, DWORD *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI fdmo_lock(void *s, LONG a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI fdmo_alloc_res(void *s)
{
    (void)s;
    if (g_reentrant_filter && !g_reentered_pause) {
        g_reentered_pause = 1;
        /* Re-enter Pause() while DmoWrapperFilter::state_lock_ is held! */
        g_reentrant_filter->lpVtbl->Pause(g_reentrant_filter);
    }
    return S_OK;
}
static HRESULT WINAPI fdmo_flush(void *s)
{
    (void)s;
    if (g_reentrant_filter && !g_reentered_stop) {
        g_reentered_stop = 1;
        /* Re-enter Stop() while DmoWrapperFilter::state_lock_ is held! */
        g_reentrant_filter->lpVtbl->Stop(g_reentrant_filter);
    }
    return S_OK;
}

static const struct FakeDmoVtbl g_fdmo_vtbl = {
    fdmo_qi, fdmo_addref, fdmo_release,
    fdmo_get_stream_count, fdmo_stub2, fdmo_stub2,
    fdmo_stub3, fdmo_stub3, fdmo_settype, fdmo_settype,
    fdmo_curtype, fdmo_curtype, fdmo_insz, fdmo_outsz,
    fdmo_getlat, fdmo_setlat,
    fdmo_flush, fdmo_disc, fdmo_alloc_res, fdmo_free_res,
    fdmo_stub2, fdmo_proc_in, fdmo_proc_out, fdmo_lock
};

struct FakeCF { const IClassFactoryVtbl *lpVtbl; LONG refs; };
static HRESULT WINAPI fcf_qi(IClassFactory *self, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) {
        InterlockedIncrement(&((struct FakeCF *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fcf_addref(IClassFactory *self) { return (ULONG)InterlockedIncrement(&((struct FakeCF *)self)->refs); }
static ULONG WINAPI fcf_release(IClassFactory *self) { return (ULONG)InterlockedDecrement(&((struct FakeCF *)self)->refs); }
static HRESULT WINAPI fcf_create(IClassFactory *self, IUnknown *outer, REFIID iid, void **out)
{
    (void)self;
    if (outer) return CLASS_E_NOAGGREGATION;
    struct FakeDmo *d = (struct FakeDmo *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*d));
    if (!d) return E_OUTOFMEMORY;
    d->lpVtbl = &g_fdmo_vtbl;
    d->refs = 1;
    HRESULT hr = fdmo_qi(d, iid, out);
    fdmo_release(d);
    return hr;
}
static HRESULT WINAPI fcf_lock(IClassFactory *self, BOOL f) { (void)self; (void)f; return S_OK; }
static const IClassFactoryVtbl g_fcf_vtbl = { fcf_qi, fcf_addref, fcf_release, fcf_create, fcf_lock };

static void test_dmo_wrapper_reentrant_lock(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    struct FakeCF cf = { &g_fcf_vtbl, 1 };
    DWORD cookie = 0;
    hr = CoRegisterClassObject(&CLSID_TestReentrantDmo, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    struct IBaseFilter_t *flt = NULL;
    hr = CoCreateInstance(&CLSID_DMOWrapperFilter_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_t, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(CLSID_DMOWrapperFilter) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && flt) {
        struct IDMOWrapperFilter_t *wrap = NULL;
        hr = flt->lpVtbl->QueryInterface(flt, &IID_IDMOWrapperFilter_t, (void **)&wrap);
        CHECK(SUCCEEDED(hr) && wrap != NULL, "QI(IDMOWrapperFilter) hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && wrap) {
            GUID cat = { 0 };
            hr = wrap->lpVtbl->Init(wrap, &CLSID_TestReentrantDmo, &cat);
            CHECK(SUCCEEDED(hr), "IDMOWrapperFilter::Init hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                g_reentrant_filter = flt;
                hr = flt->lpVtbl->Pause(flt);
                CHECK(SUCCEEDED(hr) && g_reentered_pause == 1, "re-entrant Pause() succeeded without deadlock (hr=0x%lx re=%d)", (unsigned long)hr, g_reentered_pause);
                hr = flt->lpVtbl->Run(flt, 0);
                CHECK(SUCCEEDED(hr), "Run() hr=0x%lx", (unsigned long)hr);
                hr = flt->lpVtbl->Stop(flt);
                CHECK(SUCCEEDED(hr) && g_reentered_stop == 1, "re-entrant Stop() succeeded without deadlock (hr=0x%lx re=%d)", (unsigned long)hr, g_reentered_stop);
                g_reentrant_filter = NULL;
            }
            wrap->lpVtbl->Release(wrap);
        }
        flt->lpVtbl->Release(flt);
    }
    CoRevokeClassObject(cookie);
    CoUninitialize();
}

/* ---- 5. U6/U7/U9/U10 exact-behavior spot checks (msdmo, activeds, oleaut32, msvcrt_time) ---- */
static void test_unification_parity(void)
{
    /* U6 + U7: msdmo DMOStrToGuidW/A */
    HMODULE msdmo = LoadLibraryA("msdmo.dll");
    CHECK(msdmo != NULL, "LoadLibraryA(msdmo.dll)");
    if (msdmo) {
        typedef HRESULT (WINAPI *pStrToGuidW)(const WCHAR *, GUID *);
        typedef HRESULT (WINAPI *pStrToGuidA)(const char *, GUID *);
        pStrToGuidW fnW = (pStrToGuidW)GetProcAddress(msdmo, "DMOStrToGuidW");
        pStrToGuidA fnA = (pStrToGuidA)GetProcAddress(msdmo, "DMOStrToGuidA");
        CHECK(fnW && fnA, "resolve DMOStrToGuidW/A");
        if (fnW && fnA) {
            GUID g1 = { 0 }, g2 = { 0 };
            CHECK(fnW(L"{12345678-9ABC-DEF0-1122-334455667788}", &g1) == S_OK, "DMOStrToGuidW braced");
            CHECK(fnA("12345678-9abc-def0-1122-334455667788", &g2) == S_OK, "DMOStrToGuidA bare");
            CHECK(memcmp(&g1, &g2, sizeof(GUID)) == 0 && g1.Data1 == 0x12345678u && g1.Data2 == 0x9ABCu && g1.Data3 == 0xDEF0u, "DMOStrToGuid values match");
            CHECK(fnW(L"not-a-guid-and-way-longer-than-thirty-nine-characters-total-0123456789", &g1) == E_INVALIDARG, "DMOStrToGuidW long invalid -> E_INVALIDARG");
            CHECK(fnA("not-a-guid-and-way-longer-than-thirty-nine-characters-total-0123456789", &g2) == E_INVALIDARG, "DMOStrToGuidA long invalid -> E_INVALIDARG");
            void *bad_dmo = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
            CHECK(bad_dmo != NULL, "VirtualAlloc PAGE_NOACCESS");
            if (bad_dmo) {
                CHECK(fnW((const WCHAR *)bad_dmo, &g1) == E_POINTER, "DMOStrToGuidW bad ptr -> E_POINTER");
                CHECK(fnA((const char *)bad_dmo, &g2) == E_POINTER, "DMOStrToGuidA bad ptr -> E_POINTER");
                VirtualFree(bad_dmo, 0, MEM_RELEASE);
            }
        }
    }

    /* U6: activeds ADsEncodeBinaryData / ADsDecodeBinaryData */
    HMODULE ads = LoadLibraryA("activeds.dll");
    if (ads) {
        typedef HRESULT (WINAPI *pEnc)(const BYTE *, DWORD, WCHAR **);
        typedef HRESULT (WINAPI *pDec)(const WCHAR *, BYTE **, ULONG *);
        typedef BOOL (WINAPI *pFree)(void *);
        pEnc fnEnc = (pEnc)GetProcAddress(ads, "ADsEncodeBinaryData");
        pDec fnDec = (pDec)GetProcAddress(ads, "ADsDecodeBinaryData");
        pFree fnFree = (pFree)GetProcAddress(ads, "FreeADsMem");
        if (fnEnc && fnDec && fnFree) {
            static const BYTE src[4] = { 0x00, 0x41, 0xAB, 0xFF };
            WCHAR *enc = NULL;
            BYTE *dec = NULL;
            ULONG dlen = 0;
            CHECK(fnEnc(src, 4, &enc) == S_OK && enc != NULL, "ADsEncodeBinaryData");
            if (enc) {
                CHECK(fnDec(enc, &dec, &dlen) == S_OK && dlen == 4 && memcmp(dec, src, 4) == 0, "ADsDecodeBinaryData round-trip");
                if (dec) fnFree(dec);
                fnFree(enc);
            }
            dec = NULL; dlen = 0;
            CHECK(fnDec(L"\\ZZ", &dec, &dlen) == S_OK && dec != NULL && dlen == 1 && dec[0] == 0x00,
                  "ADsDecodeBinaryData decodes non-hex escape as 0");
            if (dec) { fnFree(dec); dec = NULL; }
            void *bad_ads = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
            CHECK(bad_ads != NULL, "VirtualAlloc PAGE_NOACCESS");
            if (bad_ads) {
                CHECK(fnDec((const WCHAR *)bad_ads, &dec, &dlen) != S_OK, "ADsDecodeBinaryData rejects unmapped ptr");
                VirtualFree(bad_ads, 0, MEM_RELEASE);
            }
        }
    }

    /* U10: oleaut32 SystemTimeToVariantTime / VariantTimeToSystemTime leap & epoch edge cases */
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "LoadLibraryA(oleaut32.dll)");
    if (oa) {
        typedef INT (WINAPI *pSt2Vt)(const SYSTEMTIME *, double *);
        typedef INT (WINAPI *pVt2St)(double, SYSTEMTIME *);
        pSt2Vt fnSt2Vt = (pSt2Vt)GetProcAddress(oa, "SystemTimeToVariantTime");
        pVt2St fnVt2St = (pVt2St)GetProcAddress(oa, "VariantTimeToSystemTime");
        CHECK(fnSt2Vt && fnVt2St, "resolve VariantTime APIs");
        if (fnSt2Vt && fnVt2St) {
            static const struct { WORD y, m, d; double expected; } cases[] = {
                { 1899, 12, 30, 0.0 },
                { 1899, 12, 29, -1.0 },
                { 1970,  1,  1, 25569.0 },
                { 2000,  2, 29, 36585.0 },
                { 2024,  2, 29, 45351.0 },
            };
            for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                SYSTEMTIME st = { 0 }, rt = { 0 };
                st.wYear = cases[i].y; st.wMonth = cases[i].m; st.wDay = cases[i].d;
                double vt = 0.0;
                CHECK(fnSt2Vt(&st, &vt) != 0 && vt == cases[i].expected,
                      "St2Vt %u-%02u-%02u got %.1f want %.1f", cases[i].y, cases[i].m, cases[i].d, vt, cases[i].expected);
                CHECK(fnVt2St(vt, &rt) != 0 && rt.wYear == cases[i].y && rt.wMonth == cases[i].m && rt.wDay == cases[i].d,
                      "Vt2St %.1f got %u-%02u-%02u", vt, rt.wYear, rt.wMonth, rt.wDay);
            }
        }
    }

    /* U10: msvcrt _gmtime64 past 2038 & leap day */
    HMODULE crt = GetModuleHandleA("msvcrt.dll");
    if (crt) {
        typedef struct tm *(__cdecl *pGm64)(const __int64 *);
        pGm64 fnGm64 = (pGm64)GetProcAddress(crt, "_gmtime64");
        if (fnGm64) {
            __int64 t2024 = 1709164800LL; /* 2024-02-29 00:00:00 UTC */
            struct tm *tm1 = fnGm64(&t2024);
            CHECK(tm1 && tm1->tm_year == 124 && tm1->tm_mon == 1 && tm1->tm_mday == 29, "_gmtime64 2024-02-29");
            __int64 t2099 = 4102358400LL; /* 2099-12-31 00:00:00 UTC */
            struct tm *tm2 = fnGm64(&t2099);
            CHECK(tm2 && tm2->tm_year == 199 && tm2->tm_mon == 11 && tm2->tm_mday == 31, "_gmtime64 2099-12-31");
        }
    }
}

int main(void)
{
    test_heap_realloc();
    test_crt_fls_cached();
    test_gdi_dc_fast_getters();
    test_dmo_wrapper_reentrant_lock();
    test_unification_parity();
    if (g_fail) {
        printf("WAVE_1373_HUNT2_PERF_LOCKS FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1373_HUNT2_PERF_LOCKS OK\n");
    return 0;
}
