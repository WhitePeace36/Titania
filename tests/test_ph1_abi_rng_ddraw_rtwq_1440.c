/* Regression test for PH1-ABI-05, H68-PRF-04, H68-PRF-05, H68-PRF-02:
 *  - PH1-ABI-05: bcryptprimitives!ProcessPrng via 0-spill tt_getrandom_full_ms
 *    (0-len, NULL/unwritable, PAGE_WRITECOPY CoW materialization, large/unaligned buffers,
 *     LastError preservation, Win64 XMM6-15 preservation).
 *  - H68-PRF-04: ddraw.dll lazy atomic live_surfs/texs/pals/clips + TT_NOSP
 *    (empty-table lookups, Clipper AddRef/Release, SetClipper, SetPalette,
 *     Tex1/Tex2::Load, IDirect3DDevice7::CaptureStateBlock, concurrent lazy init, XMM6-15).
 *  - H68-PRF-05 + H68-PRF-02: rtworkq.dll guard-free statics & pooled QueueRunTok
 *    (standard/serial queue 200+ item burst exceeding NodePool<QueueRunTok, 128>,
 *     TerminateThread unwind token retirement & drain recycling, scheduled/waiting/periodic
 *     callbacks, shutdown drain + second startup cycle).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define __WINESRC__
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <rtworkq.h>
#include <mfobjects.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val;
static __attribute__((noinline)) void xmm_seed_begin(xmm_val out[10])
{
    for (int i = 0; i < 10; i++) {
        out[i].lo = 0x13579BDF2468ACE0ULL + (uint64_t)i * 0x0102030405060708ULL;
        out[i].hi = 0xFEDCBA9876543210ULL ^ ((uint64_t)(i + 1) * 0x1111222233334444ULL);
    }
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n"
        "movdqu 0x10(%0), %%xmm7\n"
        "movdqu 0x20(%0), %%xmm8\n"
        "movdqu 0x30(%0), %%xmm9\n"
        "movdqu 0x40(%0), %%xmm10\n"
        "movdqu 0x50(%0), %%xmm11\n"
        "movdqu 0x60(%0), %%xmm12\n"
        "movdqu 0x70(%0), %%xmm13\n"
        "movdqu 0x80(%0), %%xmm14\n"
        "movdqu 0x90(%0), %%xmm15\n"
        :: "r"(out) : "memory");
}
static __attribute__((noinline)) int xmm_seed_end(const xmm_val expect[10])
{
    xmm_val got[10];
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n"
        "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n"
        "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n"
        "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n"
        "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n"
        "movdqu %%xmm15, 0x90(%0)\n"
        :: "r"(got) : "memory");
    return memcmp(expect, got, sizeof(got)) == 0;
}
static xmm_val g_xmm_exp[10];
#define XMM_GUARD_BEGIN() xmm_seed_begin(g_xmm_exp)
#define XMM_GUARD_END(tag) CHECK(xmm_seed_end(g_xmm_exp), "XMM6-15 clobbered in " tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* ---- 1. PH1-ABI-05: bcryptprimitives!ProcessPrng ---- */
static void test_process_prng(void)
{
    HMODULE h = LoadLibraryA("bcryptprimitives.dll");
    CHECK(h != NULL, "LoadLibraryA(bcryptprimitives.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *fn_ProcessPrng)(BYTE *, SIZE_T);
    fn_ProcessPrng pProcessPrng = (fn_ProcessPrng)(void *)GetProcAddress(h, "ProcessPrng");
    CHECK(pProcessPrng != NULL, "GetProcAddress(ProcessPrng)");
    if (!pProcessPrng) { FreeLibrary(h); return; }

    /* Zero-length calls succeed even with NULL */
    SetLastError(0x12345u);
    XMM_GUARD_BEGIN();
    BOOL ok0 = pProcessPrng(NULL, 0);
    XMM_GUARD_END("ProcessPrng(NULL, 0)");
    CHECK(ok0 == TRUE, "ProcessPrng(NULL, 0) == TRUE");
    CHECK(GetLastError() == 0x12345u, "ProcessPrng(NULL, 0) preserved LastError");

    /* NULL non-zero fails */
    XMM_GUARD_BEGIN();
    BOOL ok_null = pProcessPrng(NULL, 16);
    XMM_GUARD_END("ProcessPrng(NULL, 16)");
    CHECK(ok_null == FALSE, "ProcessPrng(NULL, 16) == FALSE");

    /* Read-only page fails cleanly */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc RO test page");
    if (ro) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");
        XMM_GUARD_BEGIN();
        BOOL ok_ro = pProcessPrng(ro, 64);
        XMM_GUARD_END("ProcessPrng(RO, 64)");
        CHECK(ok_ro == FALSE, "ProcessPrng(RO, 64) == FALSE");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Normal sizes + unaligned + XMM6-15 + distinctness */
    BYTE buf1[64], buf2[64];
    memset(buf1, 0, sizeof(buf1));
    memset(buf2, 0, sizeof(buf2));
    SetLastError(0x54321u);
    XMM_GUARD_BEGIN();
    BOOL r1 = pProcessPrng(buf1, sizeof(buf1));
    BOOL r2 = pProcessPrng(buf2, sizeof(buf2));
    XMM_GUARD_END("ProcessPrng(64B x2)");
    CHECK(r1 == TRUE && r2 == TRUE, "ProcessPrng(64B) succeeded");
    CHECK(GetLastError() == 0x54321u, "ProcessPrng preserved LastError");
    CHECK(memcmp(buf1, buf2, sizeof(buf1)) != 0, "ProcessPrng distinct outputs");

    const SIZE_T sizes[] = { 1, 7, 15, 16, 31, 32, 33, 255 };
    BYTE unaligned[300];
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        XMM_GUARD_BEGIN();
        BOOL r = pProcessPrng(unaligned + (i & 7), sizes[i]);
        XMM_GUARD_END("ProcessPrng(unaligned)");
        CHECK(r == TRUE, "ProcessPrng(unaligned) succeeded");
    }

    /* Large multi-page buffer (64 KiB) */
    BYTE *big = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc 64KiB");
    if (big) {
        memset(big, 0, 65536);
        XMM_GUARD_BEGIN();
        BOOL rb = pProcessPrng(big, 65536);
        XMM_GUARD_END("ProcessPrng(64KiB)");
        CHECK(rb == TRUE, "ProcessPrng(64KiB) succeeded");
        int nz = 0;
        for (int i = 0; i < 65536; i++) if (big[i]) { nz = 1; break; }
        CHECK(nz, "ProcessPrng(64KiB) non-zero");
        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* Copy-on-Write (FILE_MAP_COPY / PAGE_WRITECOPY) page */
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192, NULL);
    CHECK(hmap != NULL, "CreateFileMappingW for CoW");
    if (hmap) {
        BYTE *rw = (BYTE *)MapViewOfFile(hmap, FILE_MAP_WRITE, 0, 0, 8192);
        if (rw) { memset(rw, 0xAA, 8192); UnmapViewOfFile(rw); }
        BYTE *cow = (BYTE *)MapViewOfFile(hmap, FILE_MAP_COPY, 0, 0, 8192);
        CHECK(cow != NULL, "MapViewOfFile(FILE_MAP_COPY)");
        if (cow) {
            XMM_GUARD_BEGIN();
            BOOL rc = pProcessPrng(cow, 8192);
            XMM_GUARD_END("ProcessPrng(CoW)");
            CHECK(rc == TRUE, "ProcessPrng(CoW) succeeded");
            int changed = 0;
            for (int i = 0; i < 8192; i++) if (cow[i] != 0xAA) { changed = 1; break; }
            CHECK(changed, "ProcessPrng(CoW) modified buffer");
            UnmapViewOfFile(cow);
        }
        CloseHandle(hmap);
    }

    FreeLibrary(h);
}

/* ---- 2. H68-PRF-04: ddraw lazy live tables + TT_NOSP methods ---- */
typedef HRESULT (WINAPI *fn_DirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);
typedef HRESULT (WINAPI *fn_DirectDrawCreateClipper)(DWORD, LPDIRECTDRAWCLIPPER *, IUnknown *);

static fn_DirectDrawCreateClipper pDirectDrawCreateClipper;

static DWORD WINAPI clipper_race_thread(LPVOID arg)
{
    HANDLE start_ev = (HANDLE)arg;
    WaitForSingleObject(start_ev, 5000);
    for (int i = 0; i < 32; i++) {
        IDirectDrawClipper *c = NULL;
        if (pDirectDrawCreateClipper(0, &c, NULL) == DD_OK && c) {
            IDirectDrawClipper_AddRef(c);
            IDirectDrawClipper_Release(c);
            IDirectDrawClipper_Release(c);
        } else {
            InterlockedIncrement(&g_fail);
        }
    }
    return 0;
}

static void test_ddraw_lazy_and_nosp(void)
{
    HMODULE h = LoadLibraryA("ddraw.dll");
    CHECK(h != NULL, "LoadLibraryA(ddraw.dll)");
    if (!h) return;
    fn_DirectDrawCreateEx pCreateEx = (fn_DirectDrawCreateEx)(void *)GetProcAddress(h, "DirectDrawCreateEx");
    pDirectDrawCreateClipper = (fn_DirectDrawCreateClipper)(void *)GetProcAddress(h, "DirectDrawCreateClipper");
    CHECK(pCreateEx != NULL && pDirectDrawCreateClipper != NULL, "ddraw exports");
    if (!pCreateEx || !pDirectDrawCreateClipper) { FreeLibrary(h); return; }

    IDirectDraw7 *dd7 = NULL;
    HRESULT hr = pCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "DirectDrawCreateEx(IDirectDraw7)");
    if (hr != DD_OK || !dd7) { FreeLibrary(h); return; }
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_NORMAL) == DD_OK, "SetCooperativeLevel");

    /* Create two 8-bit palettized offscreen surfaces before any clipper/palette exists */
    DDSURFACEDESC2 dsd;
    memset(&dsd, 0, sizeof(dsd));
    dsd.dwSize = sizeof(dsd);
    dsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    dsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    dsd.dwWidth = 32;
    dsd.dwHeight = 32;
    dsd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    dsd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
    dsd.ddpfPixelFormat.dwRGBBitCount = 8;

    IDirectDrawSurface7 *s1 = NULL, *s2 = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &dsd, &s1, NULL) == DD_OK && s1, "CreateSurface s1");
    CHECK(IDirectDraw7_CreateSurface(dd7, &dsd, &s2, NULL) == DD_OK && s2, "CreateSurface s2");

    if (s1 && s2) {
        /* Empty lazy table probes (no clippers or palettes published yet!) */
        XMM_GUARD_BEGIN();
        HRESULT hr_bad_clip = IDirectDrawSurface7_SetClipper(s1, (IDirectDrawClipper *)(uintptr_t)0x12340);
        HRESULT hr_bad_pal  = IDirectDrawSurface7_SetPalette(s1, (IDirectDrawPalette *)(uintptr_t)0x12340);
        XMM_GUARD_END("SetClipper/SetPalette empty-table reject");
        CHECK(hr_bad_clip == DDERR_INVALIDPARAMS, "SetClipper(bogus) == DDERR_INVALIDPARAMS");
        CHECK(hr_bad_pal == DDERR_INVALIDPARAMS, "SetPalette(bogus) == DDERR_INVALIDPARAMS");

        /* Concurrent clipper lazy-init race */
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, clipper_race_thread, ev, 0, NULL);
        SetEvent(ev);
        WaitForMultipleObjects(4, th, TRUE, 10000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CloseHandle(ev);

        /* Clipper AddRef/Release + SetClipper with XMM6-15 check */
        IDirectDrawClipper *clip = NULL;
        CHECK(IDirectDraw7_CreateClipper(dd7, 0, &clip, NULL) == DD_OK && clip, "CreateClipper");
        if (clip) {
            XMM_GUARD_BEGIN();
            ULONG r_add = IDirectDrawClipper_AddRef(clip);
            ULONG r_rel = IDirectDrawClipper_Release(clip);
            HRESULT hr_sc1 = IDirectDrawSurface7_SetClipper(s1, clip);
            HRESULT hr_sc0 = IDirectDrawSurface7_SetClipper(s1, NULL);
            XMM_GUARD_END("Clipper AddRef/Release + SetClipper");
            CHECK(r_add == 2 && r_rel == 1, "Clipper AddRef/Release counts");
            CHECK(hr_sc1 == DD_OK && hr_sc0 == DD_OK, "SetClipper attach/detach");
            IDirectDrawClipper_Release(clip);
        }

        /* Palette + SetPalette + Blt (to_surface_raw) with XMM6-15 check */
        PALETTEENTRY pe[256];
        for (int i = 0; i < 256; i++) {
            pe[i].peRed = (BYTE)i;
            pe[i].peGreen = (BYTE)(255 - i);
            pe[i].peBlue = (BYTE)(i ^ 0x55);
            pe[i].peFlags = 0;
        }
        IDirectDrawPalette *pal = NULL;
        CHECK(IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pal, NULL) == DD_OK && pal, "CreatePalette");
        if (pal) {
            XMM_GUARD_BEGIN();
            HRESULT hr_sp1 = IDirectDrawSurface7_SetPalette(s1, pal);
            HRESULT hr_blt = IDirectDrawSurface7_Blt(s2, NULL, s1, NULL, DDBLT_WAIT, NULL);
            HRESULT hr_sp0 = IDirectDrawSurface7_SetPalette(s1, NULL);
            XMM_GUARD_END("SetPalette + Blt");
            CHECK(hr_sp1 == DD_OK && hr_sp0 == DD_OK, "SetPalette attach/detach");
            CHECK(hr_blt == DD_OK, "Surface Blt (to_surface_raw)");
            IDirectDrawPalette_Release(pal);
        }
    }
    if (s1) IDirectDrawSurface7_Release(s1);
    if (s2) IDirectDrawSurface7_Release(s2);

    /* Texture1/2::Load (32-bit RGB texture surfaces) */
    DDSURFACEDESC2 tdsd;
    memset(&tdsd, 0, sizeof(tdsd));
    tdsd.dwSize = sizeof(tdsd);
    tdsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    tdsd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY;
    tdsd.dwWidth = 16;
    tdsd.dwHeight = 16;
    tdsd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    tdsd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    tdsd.ddpfPixelFormat.dwRGBBitCount = 32;
    tdsd.ddpfPixelFormat.dwRBitMask = 0x00FF0000;
    tdsd.ddpfPixelFormat.dwGBitMask = 0x0000FF00;
    tdsd.ddpfPixelFormat.dwBBitMask = 0x000000FF;

    IDirectDrawSurface7 *ts1 = NULL, *ts2 = NULL;
    if (IDirectDraw7_CreateSurface(dd7, &tdsd, &ts1, NULL) == DD_OK &&
        IDirectDraw7_CreateSurface(dd7, &tdsd, &ts2, NULL) == DD_OK) {
        IDirect3DTexture *t1a = NULL, *t1b = NULL;
        IDirect3DTexture2 *t2a = NULL, *t2b = NULL;
        if (IDirectDrawSurface7_QueryInterface(ts1, &IID_IDirect3DTexture, (void **)&t1a) == DD_OK &&
            IDirectDrawSurface7_QueryInterface(ts2, &IID_IDirect3DTexture, (void **)&t1b) == DD_OK) {
            XMM_GUARD_BEGIN();
            HRESULT hr_l1 = IDirect3DTexture_Load(t1a, t1b);
            HRESULT hr_l1_bad = IDirect3DTexture_Load(t1a, NULL);
            XMM_GUARD_END("Tex1Iface::Load");
            CHECK(hr_l1 == DD_OK, "IDirect3DTexture::Load == DD_OK");
            CHECK(hr_l1_bad == DDERR_INVALIDPARAMS, "IDirect3DTexture::Load(NULL)");
        }
        if (t1a) IDirect3DTexture_Release(t1a);
        if (t1b) IDirect3DTexture_Release(t1b);

        if (IDirectDrawSurface7_QueryInterface(ts1, &IID_IDirect3DTexture2, (void **)&t2a) == DD_OK &&
            IDirectDrawSurface7_QueryInterface(ts2, &IID_IDirect3DTexture2, (void **)&t2b) == DD_OK) {
            XMM_GUARD_BEGIN();
            HRESULT hr_l2 = IDirect3DTexture2_Load(t2a, t2b);
            HRESULT hr_l2_bad = IDirect3DTexture2_Load(t2a, NULL);
            XMM_GUARD_END("Tex2Iface::Load");
            CHECK(hr_l2 == DD_OK, "IDirect3DTexture2::Load == DD_OK");
            CHECK(hr_l2_bad == DDERR_INVALIDPARAMS, "IDirect3DTexture2::Load(NULL)");
        }
        if (t2a) IDirect3DTexture2_Release(t2a);
        if (t2b) IDirect3DTexture2_Release(t2b);
    }
    if (ts1) IDirectDrawSurface7_Release(ts1);
    if (ts2) IDirectDrawSurface7_Release(ts2);

    /* IDirect3DDevice7::CaptureStateBlock with XMM6-15 check */
    IDirect3D7 *d3d7 = NULL;
    if (IDirectDraw7_QueryInterface(dd7, &IID_IDirect3D7, (void **)&d3d7) == DD_OK && d3d7) {
        DDSURFACEDESC2 rtd;
        memset(&rtd, 0, sizeof(rtd));
        rtd.dwSize = sizeof(rtd);
        rtd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
        rtd.ddsCaps.dwCaps = DDSCAPS_3DDEVICE | DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        rtd.dwWidth = 32;
        rtd.dwHeight = 32;
        rtd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
        rtd.ddpfPixelFormat.dwFlags = DDPF_RGB;
        rtd.ddpfPixelFormat.dwRGBBitCount = 32;
        rtd.ddpfPixelFormat.dwRBitMask = 0x00FF0000;
        rtd.ddpfPixelFormat.dwGBitMask = 0x0000FF00;
        rtd.ddpfPixelFormat.dwBBitMask = 0x000000FF;
        IDirectDrawSurface7 *rt = NULL;
        if (IDirectDraw7_CreateSurface(dd7, &rtd, &rt, NULL) == DD_OK && rt) {
            IDirect3DDevice7 *dev = NULL;
            if (IDirect3D7_CreateDevice(d3d7, &IID_IDirect3DRGBDevice, rt, &dev) == DD_OK && dev) {
                DWORD sb = 0;
                CHECK(IDirect3DDevice7_CreateStateBlock(dev, D3DSBT_ALL, &sb) == DD_OK && sb != 0, "CreateStateBlock");
                if (sb) {
                    XMM_GUARD_BEGIN();
                    HRESULT hr_cap = IDirect3DDevice7_CaptureStateBlock(dev, sb);
                    HRESULT hr_bad = IDirect3DDevice7_CaptureStateBlock(dev, 0xDEADBEEFu);
                    XMM_GUARD_END("Device7::CaptureStateBlock");
                    CHECK(hr_cap == DD_OK, "CaptureStateBlock(valid) == DD_OK");
                    CHECK(hr_bad == DDERR_INVALIDPARAMS, "CaptureStateBlock(invalid) == DDERR_INVALIDPARAMS");
                    CHECK(IDirect3DDevice7_DeleteStateBlock(dev, sb) == DD_OK, "DeleteStateBlock");
                }
                IDirect3DDevice7_Release(dev);
            }
            IDirectDrawSurface7_Release(rt);
        }
        IDirect3D7_Release(d3d7);
    }

    IDirectDraw7_Release(dd7);
    FreeLibrary(h);
}

/* ---- 3. H68-PRF-05 + H68-PRF-02: rtworkq guard-free statics + QueueRunTok pool ---- */
typedef struct {
    IRtwqAsyncCallback iface;
    volatile LONG ref;
    volatile LONG count;
    LONG target;
    HANDLE done_ev;
    int check_seq;
    LONG last_seq;
    int seq_bad;
    int terminate_self;
    HANDLE term_ev;
} WorkCb;

static HRESULT WINAPI wcb_qi(IRtwqAsyncCallback *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRtwqAsyncCallback)) {
        *out = self;
        IRtwqAsyncCallback_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wcb_addref(IRtwqAsyncCallback *self)
{
    WorkCb *c = (WorkCb *)self;
    return (ULONG)InterlockedIncrement(&c->ref);
}
static ULONG WINAPI wcb_release(IRtwqAsyncCallback *self)
{
    WorkCb *c = (WorkCb *)self;
    return (ULONG)InterlockedDecrement(&c->ref);
}
static HRESULT WINAPI wcb_getparams(IRtwqAsyncCallback *self, DWORD *flags, DWORD *queue)
{
    (void)self;
    if (flags) *flags = 0;
    if (queue) *queue = 1;
    return S_OK;
}
static HRESULT WINAPI wcb_invoke(IRtwqAsyncCallback *self, IRtwqAsyncResult *res)
{
    WorkCb *c = (WorkCb *)self;
    if (c->terminate_self) {
        if (c->term_ev) SetEvent(c->term_ev);
        TerminateThread(GetCurrentThread(), 0);
    }
    if (c->check_seq && res) {
        LONG v = (LONG)IRtwqAsyncResult_GetStatus(res);
        if (v != c->last_seq + 1) c->seq_bad = 1;
        c->last_seq = v;
    }
    LONG n = InterlockedIncrement(&c->count);
    if (c->done_ev && n >= c->target) SetEvent(c->done_ev);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl g_wcb_vtbl = {
    wcb_qi, wcb_addref, wcb_release, wcb_getparams, wcb_invoke
};

static volatile LONG g_periodic_ticks = 0;
static HANDLE g_periodic_ev = NULL;
static void CALLBACK periodic_tick_cb(IUnknown *ctx)
{
    (void)ctx;
    if (InterlockedIncrement(&g_periodic_ticks) >= 2 && g_periodic_ev)
        SetEvent(g_periodic_ev);
}

static volatile LONG g_allow_tp_term_exc = 0;
static LONG CALLBACK tp_term_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xC000071Cu &&
        InterlockedCompareExchange(&g_allow_tp_term_exc, 0, 0))
        return EXCEPTION_CONTINUE_EXECUTION;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_rtworkq(void)
{
    HMODULE h = LoadLibraryA("rtworkq.dll");
    CHECK(h != NULL, "LoadLibraryA(rtworkq.dll)");
    if (!h) return;

    HRESULT (WINAPI *pStartup)(void) = (void *)GetProcAddress(h, "RtwqStartup");
    HRESULT (WINAPI *pShutdown)(void) = (void *)GetProcAddress(h, "RtwqShutdown");
    HRESULT (WINAPI *pCreateAR)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **) = (void *)GetProcAddress(h, "RtwqCreateAsyncResult");
    HRESULT (WINAPI *pAllocWQ)(RTWQ_WORKQUEUE_TYPE, DWORD *) = (void *)GetProcAddress(h, "RtwqAllocateWorkQueue");
    HRESULT (WINAPI *pAllocSerial)(DWORD, DWORD *) = (void *)GetProcAddress(h, "RtwqAllocateSerialWorkQueue");
    HRESULT (WINAPI *pPutItem)(DWORD, LONG, IRtwqAsyncResult *) = (void *)GetProcAddress(h, "RtwqPutWorkItem");
    HRESULT (WINAPI *pUnlockWQ)(DWORD) = (void *)GetProcAddress(h, "RtwqUnlockWorkQueue");
    HRESULT (WINAPI *pSchedule)(IRtwqAsyncResult *, INT64, RTWQWORKITEM_KEY *) = (void *)GetProcAddress(h, "RtwqScheduleWorkItem");
    HRESULT (WINAPI *pPutWait)(HANDLE, LONG, IRtwqAsyncResult *, RTWQWORKITEM_KEY *) = (void *)GetProcAddress(h, "RtwqPutWaitingWorkItem");
    HRESULT (WINAPI *pAddPeriodic)(RTWQPERIODICCALLBACK, IUnknown *, DWORD *) = (void *)GetProcAddress(h, "RtwqAddPeriodicCallback");
    HRESULT (WINAPI *pRemPeriodic)(DWORD) = (void *)GetProcAddress(h, "RtwqRemovePeriodicCallback");
    CHECK(pStartup && pShutdown && pCreateAR && pAllocWQ && pAllocSerial && pPutItem && pUnlockWQ &&
          pSchedule && pPutWait && pAddPeriodic && pRemPeriodic, "rtworkq exports");
    if (!pStartup || !pShutdown) { FreeLibrary(h); return; }

    CHECK(pStartup() == S_OK, "RtwqStartup #1");

    /* 3a. Standard queue: 200 items (> 128 NodePool<QueueRunTok, 128> capacity) */
    DWORD std_q = 0;
    CHECK(pAllocWQ(RTWQ_STANDARD_WORKQUEUE, &std_q) == S_OK && std_q != 0, "RtwqAllocateWorkQueue(STANDARD)");
    WorkCb std_cb;
    memset(&std_cb, 0, sizeof(std_cb));
    std_cb.iface.lpVtbl = &g_wcb_vtbl;
    std_cb.ref = 1;
    std_cb.target = 200;
    std_cb.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 200; i++) {
        IRtwqAsyncResult *ar = NULL;
        CHECK(pCreateAR(NULL, &std_cb.iface, NULL, &ar) == S_OK && ar, "CreateAsyncResult std");
        if (ar) {
            CHECK(pPutItem(std_q, 0, ar) == S_OK, "PutWorkItem std");
            IRtwqAsyncResult_Release(ar);
        }
    }
    CHECK(WaitForSingleObject(std_cb.done_ev, 10000) == WAIT_OBJECT_0, "200 std queue items completed");
    CHECK(std_cb.count == 200, "std queue count == 200");
    CloseHandle(std_cb.done_ev);

    /* 3b. Serial queue: 200 items in strict FIFO order (exercises SerialStepCallback::Invoke + run_tok_pool) */
    DWORD ser_q = 0;
    CHECK(pAllocSerial(std_q, &ser_q) == S_OK && ser_q != 0, "RtwqAllocateSerialWorkQueue");
    WorkCb ser_cb;
    memset(&ser_cb, 0, sizeof(ser_cb));
    ser_cb.iface.lpVtbl = &g_wcb_vtbl;
    ser_cb.ref = 1;
    ser_cb.target = 200;
    ser_cb.check_seq = 1;
    ser_cb.last_seq = 0;
    ser_cb.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 1; i <= 200; i++) {
        IRtwqAsyncResult *ar = NULL;
        CHECK(pCreateAR(NULL, &ser_cb.iface, NULL, &ar) == S_OK && ar, "CreateAsyncResult serial");
        if (ar) {
            IRtwqAsyncResult_SetStatus(ar, (HRESULT)i);
            CHECK(pPutItem(ser_q, 0, ar) == S_OK, "PutWorkItem serial");
            IRtwqAsyncResult_Release(ar);
        }
    }
    CHECK(WaitForSingleObject(ser_cb.done_ev, 10000) == WAIT_OBJECT_0, "200 serial queue items completed");
    CHECK(ser_cb.count == 200 && !ser_cb.seq_bad, "serial queue FIFO count & order");
    CloseHandle(ser_cb.done_ev);

    /* 3c. TerminateThread inside std & serial callbacks -> retire_run_tok + drain_retired_run_toks recycle */
    PVOID veh = AddVectoredExceptionHandler(1, tp_term_veh);
    InterlockedExchange(&g_allow_tp_term_exc, 1);
    WorkCb term_cb;
    memset(&term_cb, 0, sizeof(term_cb));
    term_cb.iface.lpVtbl = &g_wcb_vtbl;
    term_cb.ref = 1;
    term_cb.terminate_self = 1;
    term_cb.term_ev = CreateEventW(NULL, FALSE, FALSE, NULL);

    IRtwqAsyncResult *tar1 = NULL, *tar2 = NULL;
    CHECK(pCreateAR(NULL, &term_cb.iface, NULL, &tar1) == S_OK && tar1, "CreateAR term std");
    if (tar1) {
        CHECK(pPutItem(std_q, 0, tar1) == S_OK, "PutWorkItem term std");
        IRtwqAsyncResult_Release(tar1);
        CHECK(WaitForSingleObject(term_cb.term_ev, 5000) == WAIT_OBJECT_0, "std term cb fired");
    }
    CHECK(pCreateAR(NULL, &term_cb.iface, NULL, &tar2) == S_OK && tar2, "CreateAR term serial");
    if (tar2) {
        CHECK(pPutItem(ser_q, 0, tar2) == S_OK, "PutWorkItem term serial");
        IRtwqAsyncResult_Release(tar2);
        CHECK(WaitForSingleObject(term_cb.term_ev, 5000) == WAIT_OBJECT_0, "serial term cb fired");
    }

    /* Post follow-up items on both queues to prove neither deadlocked and retired tokens drain/recycle cleanly */
    WorkCb post_cb;
    memset(&post_cb, 0, sizeof(post_cb));
    post_cb.iface.lpVtbl = &g_wcb_vtbl;
    post_cb.ref = 1;
    post_cb.target = 2;
    post_cb.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IRtwqAsyncResult *par1 = NULL, *par2 = NULL;
    if (pCreateAR(NULL, &post_cb.iface, NULL, &par1) == S_OK && par1) {
        CHECK(pPutItem(std_q, 0, par1) == S_OK, "PutWorkItem post-term std");
        IRtwqAsyncResult_Release(par1);
    }
    if (pCreateAR(NULL, &post_cb.iface, NULL, &par2) == S_OK && par2) {
        CHECK(pPutItem(ser_q, 0, par2) == S_OK, "PutWorkItem post-term serial");
        IRtwqAsyncResult_Release(par2);
    }
    CHECK(WaitForSingleObject(post_cb.done_ev, 10000) == WAIT_OBJECT_0, "post-term items completed");
    CloseHandle(post_cb.done_ev);
    CloseHandle(term_cb.term_ev);
    InterlockedExchange(&g_allow_tp_term_exc, 0);
    if (veh) RemoveVectoredExceptionHandler(veh);

    CHECK(pUnlockWQ(ser_q) == S_OK, "UnlockWorkQueue(serial)");
    CHECK(pUnlockWQ(std_q) == S_OK, "UnlockWorkQueue(std)");

    /* 3d. Scheduled, waiting, and periodic callbacks (exercises ar_secret/w32/tp/queue_work_raw) */
    WorkCb sched_cb;
    memset(&sched_cb, 0, sizeof(sched_cb));
    sched_cb.iface.lpVtbl = &g_wcb_vtbl;
    sched_cb.ref = 1;
    sched_cb.target = 2;
    sched_cb.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wait_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IRtwqAsyncResult *sar = NULL, *war = NULL;
    RTWQWORKITEM_KEY skey = 0, wkey = 0;
    CHECK(pCreateAR(NULL, &sched_cb.iface, NULL, &sar) == S_OK && sar, "CreateAR sched");
    CHECK(pCreateAR(NULL, &sched_cb.iface, NULL, &war) == S_OK && war, "CreateAR wait");
    if (sar) {
        CHECK(pSchedule(sar, -10, &skey) == S_OK, "RtwqScheduleWorkItem");
        IRtwqAsyncResult_Release(sar);
    }
    if (war) {
        CHECK(pPutWait(wait_ev, 0, war, &wkey) == S_OK, "RtwqPutWaitingWorkItem");
        IRtwqAsyncResult_Release(war);
        SetEvent(wait_ev);
    }
    CHECK(WaitForSingleObject(sched_cb.done_ev, 5000) == WAIT_OBJECT_0, "sched+wait items completed");
    CloseHandle(wait_ev);
    CloseHandle(sched_cb.done_ev);

    g_periodic_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD pkey = 0;
    CHECK(pAddPeriodic(periodic_tick_cb, NULL, &pkey) == S_OK && pkey != 0, "RtwqAddPeriodicCallback");
    CHECK(WaitForSingleObject(g_periodic_ev, 5000) == WAIT_OBJECT_0, "periodic ticks fired");
    CHECK(pRemPeriodic(pkey) == S_OK, "RtwqRemovePeriodicCallback");
    CloseHandle(g_periodic_ev);
    g_periodic_ev = NULL;

    /* Shutdown drains run_tok_pool; second startup+work+shutdown proves clean re-init */
    CHECK(pShutdown() == S_OK, "RtwqShutdown #1");
    CHECK(pStartup() == S_OK, "RtwqStartup #2");
    DWORD q2 = 0;
    CHECK(pAllocWQ(RTWQ_STANDARD_WORKQUEUE, &q2) == S_OK && q2 != 0, "AllocWQ after restart");
    WorkCb cb2;
    memset(&cb2, 0, sizeof(cb2));
    cb2.iface.lpVtbl = &g_wcb_vtbl;
    cb2.ref = 1;
    cb2.target = 1;
    cb2.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IRtwqAsyncResult *ar2 = NULL;
    if (pCreateAR(NULL, &cb2.iface, NULL, &ar2) == S_OK && ar2) {
        CHECK(pPutItem(q2, 0, ar2) == S_OK, "PutWorkItem after restart");
        IRtwqAsyncResult_Release(ar2);
    }
    CHECK(WaitForSingleObject(cb2.done_ev, 5000) == WAIT_OBJECT_0, "post-restart item completed");
    CloseHandle(cb2.done_ev);
    CHECK(pUnlockWQ(q2) == S_OK, "UnlockWQ #2");
    CHECK(pShutdown() == S_OK, "RtwqShutdown #2");

    FreeLibrary(h);
}

int main(void)
{
    test_process_prng();
    test_ddraw_lazy_and_nosp();
    test_rtworkq();
    if (g_fail) {
        printf("TEST_PH1_ABI_RNG_DDRAW_RTWQ_1440 FAILED (%ld)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PH1_ABI_RNG_DDRAW_RTWQ_1440 OK\n");
    return 0;
}
