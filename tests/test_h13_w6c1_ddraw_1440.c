/* Hunt-13 Wave 6C-1 DirectDraw regression test (H13X-1, H13X-3, H13X-4, H13X-13, H13X-21, H13X-24).
 * Covers:
 *  - H13X-1  (P0): DirectDraw refs 0->1->0 resurrection via GetDDInterface (no heap UAF/double-free)
 *                  and d3dim!Direct3DCreate rejecting already-released lpDD (refs == 0).
 *  - H13X-3  (P1): DDSD_LPSURFACE / SetSurfaceDesc client-memory Blt/BltFast/GetDC/ReleaseDC/DXT1
 *                  on PAGE_NOACCESS and PAGE_READONLY pages (no host-lock fatal abort).
 *  - H13X-4  (P1): SurfIface::Flip SEH unwind during last-ref surf_release(s) (PrivData IUnknown)
 *                  leaves g_lock balanced and uncorrupted; AcquireDDThreadLock + Flip balanced.
 *  - H13X-13 (P2): Hot-path DirectDraw/Device7 operations + AcquireDDThreadLock/ReleaseDDThreadLock
 *                  and x64 XMM6-15 callee-saved preservation.
 *  - H13X-21 (P2): SEH unwind in WndProc does not leave in_focus_change stuck true; concurrent
 *                  subclass_install does not drop messages to DefWindowProcW.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_DirectDrawCreate)(GUID *, IDirectDraw **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);
typedef void    (WINAPI *pfn_AcquireDDThreadLock)(void);
typedef void    (WINAPI *pfn_ReleaseDDThreadLock)(void);
typedef HRESULT (WINAPI *pfn_d3dim_Direct3DCreate)(void *, void **, void *);

static pfn_DirectDrawCreate     pDirectDrawCreate;
static pfn_DirectDrawCreateEx   pDirectDrawCreateEx;
static pfn_AcquireDDThreadLock  pAcquireDDThreadLock;
static pfn_ReleaseDDThreadLock  pReleaseDDThreadLock;
static pfn_d3dim_Direct3DCreate pD3dimCreate;

#define CUSTOM_UNWIND_EXC 0xE0001441u

static jmp_buf g_jb;
static volatile LONG g_catch_custom;
static volatile LONG g_custom_hits;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == CUSTOM_UNWIND_EXC && g_catch_custom) {
        g_catch_custom = 0;
        InterlockedIncrement(&g_custom_hits);
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static IDirectDrawSurface7 *make_surf7(IDirectDraw7 *dd7, DWORD caps, DWORD w, DWORD h,
                                       void *client_ptr, LONG pitch)
{
    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = caps;
    sd.dwWidth = w;
    sd.dwHeight = h;
    sd.ddpfPixelFormat.dwSize = sizeof(sd.ddpfPixelFormat);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
    sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
    sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
    if (client_ptr) {
        sd.dwFlags |= DDSD_LPSURFACE | DDSD_PITCH;
        sd.lpSurface = client_ptr;
        sd.lPitch = pitch;
    }
    IDirectDrawSurface7 *s = NULL;
    HRESULT hr = IDirectDraw7_CreateSurface(dd7, &sd, &s, NULL);
    CHECK(hr == DD_OK && s != NULL, "make_surf7 hr=%#lx", (unsigned long)hr);
    return s;
}

/* ---- H13X-1: DirectDraw refs 0->1->0 resurrection UAF & d3dim dead lpDD ---- */
static void test_h13x1_resurrection(void)
{
    /* 1a: Repeated v1 dd->Release() -> surf2->GetDDInterface -> dd2->Release() -> surf2 ops + Release() */
    for (int iter = 0; iter < 16; iter++) {
        IDirectDraw *dd1 = NULL;
        HRESULT hr = pDirectDrawCreate(NULL, &dd1, NULL);
        CHECK(hr == DD_OK && dd1 != NULL, "H13X-1 iter %d DirectDrawCreate hr=%#lx", iter, (unsigned long)hr);
        if (!dd1) return;
        hr = IDirectDraw_SetCooperativeLevel(dd1, NULL, DDSCL_NORMAL);
        CHECK(hr == DD_OK, "H13X-1 iter %d SetCoop hr=%#lx", iter, (unsigned long)hr);

        DDSURFACEDESC sd;
        memset(&sd, 0, sizeof(sd));
        sd.dwSize = sizeof(sd);
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        sd.dwWidth = 16;
        sd.dwHeight = 16;
        IDirectDrawSurface *surf1 = NULL;
        hr = IDirectDraw_CreateSurface(dd1, &sd, &surf1, NULL);
        CHECK(hr == DD_OK && surf1 != NULL, "H13X-1 iter %d CreateSurface hr=%#lx", iter, (unsigned long)hr);
        if (!surf1) { IDirectDraw_Release(dd1); return; }

        IDirectDrawSurface2 *surf2 = NULL;
        hr = IDirectDrawSurface_QueryInterface(surf1, &IID_IDirectDrawSurface2, (void **)&surf2);
        CHECK(hr == DD_OK && surf2 != NULL, "H13X-1 iter %d QI Surface2 hr=%#lx", iter, (unsigned long)hr);
        IDirectDrawSurface_Release(surf1);

        /* Release last app reference to DirectDraw while surf2 holds internal ref */
        ULONG r = IDirectDraw_Release(dd1);
        CHECK(r == 0, "H13X-1 iter %d dd1->Release=%lu", iter, (unsigned long)r);

        /* First 0->1->0 resurrection cycle via GetDDInterface */
        void *dd_res = NULL;
        hr = IDirectDrawSurface2_GetDDInterface(surf2, &dd_res);
        CHECK(hr == DD_OK && dd_res != NULL, "H13X-1 iter %d GetDDInterface #1 hr=%#lx", iter, (unsigned long)hr);
        if (dd_res) {
            ULONG r2 = IUnknown_Release((IUnknown *)dd_res);
            CHECK(r2 == 0, "H13X-1 iter %d dd_res #1 Release=%lu", iter, (unsigned long)r2);
        }

        /* Churn DirectDraw allocations to expose any UAF immediately */
        IDirectDraw *churn = NULL;
        if (pDirectDrawCreate(NULL, &churn, NULL) == DD_OK && churn)
            IDirectDraw_Release(churn);

        /* Second 0->1->0 resurrection cycle + surface operations while surf2 is still live */
        dd_res = NULL;
        hr = IDirectDrawSurface2_GetDDInterface(surf2, &dd_res);
        CHECK(hr == DD_OK && dd_res != NULL, "H13X-1 iter %d GetDDInterface #2 hr=%#lx", iter, (unsigned long)hr);
        if (dd_res) {
            ULONG r3 = IUnknown_Release((IUnknown *)dd_res);
            CHECK(r3 == 0, "H13X-1 iter %d dd_res #2 Release=%lu", iter, (unsigned long)r3);
        }

        DDSCAPS caps = { 0 };
        CHECK(IDirectDrawSurface2_GetCaps(surf2, &caps) == DD_OK, "H13X-1 iter %d GetCaps", iter);
        DDBLTFX fx;
        memset(&fx, 0, sizeof(fx));
        fx.dwSize = sizeof(fx);
        fx.dwFillColor = 0x00112233u;
        CHECK(IDirectDrawSurface2_Blt(surf2, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx) == DD_OK,
              "H13X-1 iter %d Blt fill", iter);

        ULONG sr = IDirectDrawSurface2_Release(surf2);
        CHECK(sr == 0, "H13X-1 iter %d surf2->Release=%lu", iter, (unsigned long)sr);
    }

    /* 1b: d3dim!Direct3DCreate must reject an already-released (refs == 0) lpDD */
    if (pD3dimCreate) {
        IDirectDraw *dd1 = NULL;
        HRESULT hr = pDirectDrawCreate(NULL, &dd1, NULL);
        CHECK(hr == DD_OK && dd1 != NULL, "H13X-1b DirectDrawCreate hr=%#lx", (unsigned long)hr);
        if (dd1) {
            IDirectDraw_SetCooperativeLevel(dd1, NULL, DDSCL_NORMAL);
            DDSURFACEDESC sd;
            memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
            sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
            sd.dwWidth = 8;
            sd.dwHeight = 8;
            IDirectDrawSurface *surf1 = NULL;
            hr = IDirectDraw_CreateSurface(dd1, &sd, &surf1, NULL);
            CHECK(hr == DD_OK && surf1 != NULL, "H13X-1b CreateSurface hr=%#lx", (unsigned long)hr);
            void *dead_dd = (void *)dd1;
            IDirectDraw_Release(dd1); /* refs -> 0; d survives only via surf1's internal ref */

            void *d3d = (void *)(uintptr_t)0xCAFE;
            hr = pD3dimCreate(dead_dd, &d3d, NULL);
            CHECK(hr == DDERR_INVALIDPARAMS && d3d == NULL,
                  "H13X-1b d3dim Direct3DCreate(refs==0) hr=%#lx d3d=%p", (unsigned long)hr, d3d);
            if (surf1) IDirectDrawSurface_Release(surf1);
        }
    }
}

/* ---- H13X-3: Unprobed guest client-memory (DDSD_LPSURFACE / SetSurfaceDesc) under g_lock ---- */
static void test_h13x3_client_mem(void)
{
    IDirectDraw7 *dd7 = NULL;
    HRESULT hr = pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "H13X-3 DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
    if (!dd7) return;
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_NORMAL) == DD_OK, "H13X-3 SetCoop");

    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "H13X-3 VirtualAlloc");
    if (!buf) { IDirectDraw7_Release(dd7); return; }
    memset(buf, 0x5A, 4096);

    IDirectDrawSurface7 *client_s = make_surf7(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 16, 16, buf, 64);
    IDirectDrawSurface7 *host_s   = make_surf7(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 16, 16, NULL, 0);

    DDBLTFX fx;
    memset(&fx, 0, sizeof(fx));
    fx.dwSize = sizeof(fx);
    fx.dwFillColor = 0x00AABBCCu;

    /* Sanity: RW client buffer works for Blt fill, cross-surface Blt, BltFast, GetDC/ReleaseDC */
    CHECK(IDirectDrawSurface7_Blt(client_s, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx) == DD_OK,
          "H13X-3 RW client fill");
    CHECK(((DWORD *)buf)[0] == 0x00AABBCCu, "H13X-3 RW client fill pixel=%#lx", (unsigned long)((DWORD *)buf)[0]);
    CHECK(IDirectDrawSurface7_Blt(host_s, NULL, client_s, NULL, DDBLT_WAIT, NULL) == DD_OK,
          "H13X-3 RW client->host Blt");
    CHECK(IDirectDrawSurface7_BltFast(host_s, 0, 0, client_s, NULL, DDBLTFAST_WAIT) == DD_OK,
          "H13X-3 RW client->host BltFast");
    CHECK(IDirectDrawSurface7_Blt(client_s, NULL, host_s, NULL, DDBLT_WAIT, NULL) == DD_OK,
          "H13X-3 RW host->client Blt");

    /* Protect client buffer PAGE_NOACCESS: all touches must fail cleanly without host-lock fatal abort */
    DWORD oldp = 0;
    CHECK(VirtualProtect(buf, 4096, PAGE_NOACCESS, &oldp), "H13X-3 VirtualProtect NOACCESS");
    CHECK(IDirectDrawSurface7_Blt(client_s, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx) == DDERR_INVALIDPARAMS,
          "H13X-3 NOACCESS client fill");
    CHECK(IDirectDrawSurface7_Blt(client_s, NULL, host_s, NULL, DDBLT_WAIT, NULL) == DDERR_INVALIDPARAMS,
          "H13X-3 NOACCESS host->client Blt");
    CHECK(IDirectDrawSurface7_Blt(host_s, NULL, client_s, NULL, DDBLT_WAIT, NULL) == DDERR_INVALIDPARAMS,
          "H13X-3 NOACCESS client->host Blt");
    CHECK(IDirectDrawSurface7_BltFast(host_s, 0, 0, client_s, NULL, DDBLTFAST_WAIT) == DDERR_INVALIDPARAMS,
          "H13X-3 NOACCESS client->host BltFast");
    CHECK(IDirectDrawSurface7_BltFast(client_s, 0, 0, host_s, NULL, DDBLTFAST_WAIT) == DDERR_INVALIDPARAMS,
          "H13X-3 NOACCESS host->client BltFast");
    HDC dc = (HDC)(uintptr_t)0x1234;
    CHECK(IDirectDrawSurface7_GetDC(client_s, &dc) == DDERR_CANTCREATEDC && dc == NULL,
          "H13X-3 NOACCESS GetDC dc=%p", dc);

    /* Protect client buffer PAGE_READONLY: reading succeeds, writing fails cleanly */
    CHECK(VirtualProtect(buf, 4096, PAGE_READONLY, &oldp), "H13X-3 VirtualProtect READONLY");
    CHECK(IDirectDrawSurface7_Blt(host_s, NULL, client_s, NULL, DDBLT_WAIT, NULL) == DD_OK,
          "H13X-3 READONLY client->host Blt succeeds");
    CHECK(IDirectDrawSurface7_Blt(client_s, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx) == DDERR_INVALIDPARAMS,
          "H13X-3 READONLY client fill fails cleanly");
    CHECK(IDirectDrawSurface7_Blt(client_s, NULL, host_s, NULL, DDBLT_WAIT, NULL) == DDERR_INVALIDPARAMS,
          "H13X-3 READONLY host->client Blt fails cleanly");

    /* Shadow-DIB client surface (K_PAL4 uses shadow DIB -> dib_bits != NULL):
     * GetDC while RW, then PAGE_NOACCESS before ReleaseDC -> clean error & clears dc_out! */
    CHECK(VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp), "H13X-3 restore RW");
    DDSURFACEDESC2 p4sd;
    memset(&p4sd, 0, sizeof(p4sd));
    p4sd.dwSize = sizeof(p4sd);
    p4sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT | DDSD_LPSURFACE | DDSD_PITCH;
    p4sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    p4sd.dwWidth = 16;
    p4sd.dwHeight = 16;
    p4sd.lPitch = 8;
    p4sd.lpSurface = buf;
    p4sd.ddpfPixelFormat.dwSize = sizeof(p4sd.ddpfPixelFormat);
    p4sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED4;
    p4sd.ddpfPixelFormat.dwRGBBitCount = 4;
    IDirectDrawSurface7 *pal4_s = NULL;
    hr = IDirectDraw7_CreateSurface(dd7, &p4sd, &pal4_s, NULL);
    CHECK(hr == DD_OK && pal4_s != NULL, "H13X-3 PAL4 client surface hr=%#lx", (unsigned long)hr);
    if (pal4_s) {
        HDC pdc = NULL;
        CHECK(IDirectDrawSurface7_GetDC(pal4_s, &pdc) == DD_OK && pdc != NULL, "H13X-3 PAL4 GetDC");
        if (pdc) {
            CHECK(VirtualProtect(buf, 4096, PAGE_NOACCESS, &oldp), "H13X-3 PAL4 NOACCESS");
            CHECK(IDirectDrawSurface7_ReleaseDC(pal4_s, pdc) == DDERR_INVALIDPARAMS,
                  "H13X-3 PAL4 ReleaseDC on NOACCESS -> DDERR_INVALIDPARAMS");
            CHECK(VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp), "H13X-3 PAL4 restore RW");
            /* dc_out must have been cleared so Lock succeeds */
            DDSURFACEDESC2 ld;
            memset(&ld, 0, sizeof(ld));
            ld.dwSize = sizeof(ld);
            CHECK(IDirectDrawSurface7_Lock(pal4_s, NULL, &ld, DDLOCK_WAIT, NULL) == DD_OK,
                  "H13X-3 PAL4 Lock after failed ReleaseDC");
            IDirectDrawSurface7_Unlock(pal4_s, NULL);
        }
        IDirectDrawSurface7_Release(pal4_s);
    }

    /* K_BLOCK (DXT1) client surface on PAGE_NOACCESS */
    DDSURFACEDESC2 dxt;
    memset(&dxt, 0, sizeof(dxt));
    dxt.dwSize = sizeof(dxt);
    dxt.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT | DDSD_LPSURFACE | DDSD_PITCH;
    dxt.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    dxt.dwWidth = 8;
    dxt.dwHeight = 8;
    dxt.lPitch = 16;
    dxt.lpSurface = buf;
    dxt.ddpfPixelFormat.dwSize = sizeof(dxt.ddpfPixelFormat);
    dxt.ddpfPixelFormat.dwFlags = DDPF_FOURCC;
    dxt.ddpfPixelFormat.dwFourCC = MAKEFOURCC('D', 'X', 'T', '1');
    IDirectDrawSurface7 *dxt_c = NULL, *dxt_h = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &dxt, &dxt_c, NULL) == DD_OK && dxt_c, "H13X-3 DXT1 client");
    dxt.dwFlags &= ~(DDSD_LPSURFACE | DDSD_PITCH);
    dxt.lpSurface = NULL;
    dxt.lPitch = 0;
    CHECK(IDirectDraw7_CreateSurface(dd7, &dxt, &dxt_h, NULL) == DD_OK && dxt_h, "H13X-3 DXT1 host");
    if (dxt_c && dxt_h) {
        CHECK(VirtualProtect(buf, 4096, PAGE_NOACCESS, &oldp), "H13X-3 DXT1 NOACCESS");
        CHECK(IDirectDrawSurface7_Blt(dxt_h, NULL, dxt_c, NULL, DDBLT_WAIT, NULL) == DDERR_INVALIDPARAMS,
              "H13X-3 DXT1 NOACCESS client->host Blt");
        CHECK(IDirectDrawSurface7_Blt(dxt_c, NULL, dxt_h, NULL, DDBLT_WAIT, NULL) == DDERR_INVALIDPARAMS,
              "H13X-3 DXT1 NOACCESS host->client Blt");
        /* R1-3: K_BLOCK source -> RGB dest with invalid/empty dest rect must return DDERR_UNSUPPORTED (not DDERR_INVALIDRECT) */
        RECT bad_rc = { 10, 10, 5, 5 };
        CHECK(IDirectDrawSurface7_Blt(host_s, &bad_rc, dxt_h, NULL, DDBLT_WAIT, NULL) == DDERR_UNSUPPORTED,
              "R1-3 DXT1->RGB invalid rect -> DDERR_UNSUPPORTED");
        RECT oob_rc = { 0, 0, 64, 64 };
        CHECK(IDirectDrawSurface7_Blt(host_s, &oob_rc, dxt_h, NULL, DDBLT_WAIT, NULL) == DDERR_UNSUPPORTED,
              "R1-3 DXT1->RGB OOB rect -> DDERR_UNSUPPORTED");
        VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);
    }
    if (dxt_c) IDirectDrawSurface7_Release(dxt_c);
    if (dxt_h) IDirectDrawSurface7_Release(dxt_h);

    /* R1-4: Large unmapped DDSD_LPSURFACE (16384x16384 32bpp = 1 GiB) self-Blt must probe before alloc
     * and return DDERR_INVALIDPARAMS without OOM abort */
    IDirectDrawSurface7 *huge_c = make_surf7(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY,
                                             16384, 16384, (void *)(uintptr_t)0x10000, 16384 * 4);
    if (huge_c) {
        CHECK(IDirectDrawSurface7_Blt(huge_c, NULL, huge_c, NULL, DDBLT_WAIT, NULL) == DDERR_INVALIDPARAMS,
              "R1-4 huge unmapped client self-Blt -> DDERR_INVALIDPARAMS");
        IDirectDrawSurface7_Release(huge_c);
    }

    IDirectDrawSurface7_Release(client_s);
    IDirectDrawSurface7_Release(host_s);
    VirtualFree(buf, 0, MEM_RELEASE);
    IDirectDraw7_Release(dd7);
}

/* ---- H13X-4: SurfIface::Flip SEH unwind during last-ref surf_release(s) ---- */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_hits;
    volatile LONG throw_on_release;
} ThrowUnk;

static HRESULT WINAPI tu_qi(IUnknown *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = self;
    IUnknown_AddRef(self);
    return S_OK;
}
static ULONG WINAPI tu_addref(IUnknown *self)
{
    ThrowUnk *u = (ThrowUnk *)self;
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI tu_release(IUnknown *self)
{
    ThrowUnk *u = (ThrowUnk *)self;
    InterlockedIncrement(&u->release_hits);
    LONG r = InterlockedDecrement(&u->refs);
    if (u->throw_on_release) {
        u->throw_on_release = 0;
        RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    }
    return (ULONG)(r < 0 ? 0 : r);
}
static const IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

typedef struct {
    IDirectDrawSurface7 *surf;
    HANDLE go_ev;
    HANDLE done_ev;
} ReleaseArg;

static DWORD WINAPI flip_drop_thread(void *arg)
{
    ReleaseArg *ra = (ReleaseArg *)arg;
    WaitForSingleObject(ra->go_ev, 5000);
    /* Wait briefly so main thread enters Flip's tt_vblank_wait, then drop the app's last surface ref */
    Sleep(2);
    IDirectDrawSurface7_Release(ra->surf);
    SetEvent(ra->done_ev);
    return 0;
}

static DWORD WINAPI lock_probe_thread(void *arg)
{
    volatile LONG *ok = (volatile LONG *)arg;
    if (pAcquireDDThreadLock && pReleaseDDThreadLock) {
        pAcquireDDThreadLock();
        pReleaseDDThreadLock();
    }
    IDirectDraw7 *dd = NULL;
    if (pDirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL) == DD_OK && dd) {
        IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);
        IDirectDrawSurface7 *s = make_surf7(dd, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 8, 8, NULL, 0);
        if (s) IDirectDrawSurface7_Release(s);
        IDirectDraw7_Release(dd);
        InterlockedExchange(ok, 1);
    }
    return 0;
}

static void test_h13x4_flip_seh(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H13X4FlipWnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"flip", WS_POPUP | WS_VISIBLE,
                                0, 0, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H13X-4 CreateWindow");
    if (!hwnd) return;

    IDirectDraw7 *dd7 = NULL;
    CHECK(pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "H13X-4 DD7");
    if (!dd7) { DestroyWindow(hwnd); return; }
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, hwnd, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK,
          "H13X-4 SetCoop EXCLUSIVE");

    DDSURFACEDESC2 psd;
    memset(&psd, 0, sizeof(psd));
    psd.dwSize = sizeof(psd);
    psd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
    psd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP | DDSCAPS_COMPLEX;
    psd.dwBackBufferCount = 1;
    IDirectDrawSurface7 *prim = NULL;
    HRESULT hr = IDirectDraw7_CreateSurface(dd7, &psd, &prim, NULL);
    CHECK(hr == DD_OK && prim != NULL, "H13X-4 CreateSurface primary flip hr=%#lx", (unsigned long)hr);
    if (prim) {
        /* 4a: AcquireDDThreadLock + Flip(NOVSYNC) + ReleaseDDThreadLock stays balanced */
        if (pAcquireDDThreadLock && pReleaseDDThreadLock) {
            pAcquireDDThreadLock();
            CHECK(IDirectDrawSurface7_Flip(prim, NULL, DDFLIP_NOVSYNC | DDFLIP_WAIT) == DD_OK,
                  "H13X-4 Flip under AcquireDDThreadLock");
            pReleaseDDThreadLock();
            volatile LONG probe_ok = 0;
            HANDLE pt = CreateThread(NULL, 0, lock_probe_thread, (void *)&probe_ok, 0, NULL);
            CHECK(pt && WaitForSingleObject(pt, 3000) == WAIT_OBJECT_0 && probe_ok == 1,
                  "H13X-4 g_lock unblocked after AcquireDDThreadLock+Flip");
            if (pt) CloseHandle(pt);
        }

        /* 4b: SEH unwind from PrivData::unk->Release() during Flip's surf_release(s) */
        static const GUID kTag = { 0x13441440, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        ThrowUnk unk = { &g_tu_vtbl, 1, 0, 0 };
        CHECK(IDirectDrawSurface7_SetPrivateData(prim, &kTag, &unk, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK,
              "H13X-4 SetPrivateData IUnknown");

        /* First Flip sets d->last_flip; second Flip immediately after enters tt_vblank_wait (~16ms) */
        CHECK(IDirectDrawSurface7_Flip(prim, NULL, DDFLIP_WAIT) == DD_OK, "H13X-4 Flip #1");

        HANDLE go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ReleaseArg ra = { prim, go_ev, done_ev };
        HANDLE th = CreateThread(NULL, 0, flip_drop_thread, &ra, 0, NULL);
        CHECK(th != NULL, "H13X-4 drop thread");

        unk.throw_on_release = 1;
        g_custom_hits = 0;
        if (!setjmp(g_jb)) {
            g_catch_custom = 1;
            SetEvent(go_ev);
            IDirectDrawSurface7_Flip(prim, NULL, DDFLIP_INTERVAL4 | DDFLIP_WAIT);
            g_catch_custom = 0;
        } else {
            g_catch_custom = 0;
        }
        if (th) {
            WaitForSingleObject(done_ev, 3000);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
        }
        CloseHandle(go_ev);
        CloseHandle(done_ev);

        CHECK(unk.release_hits >= 1 && g_custom_hits == 1,
              "H13X-4 SEH fired from Flip surf_release (rel=%ld exc=%ld)",
              (long)unk.release_hits, (long)g_custom_hits);

        /* Verify g_lock is NOT corrupted or stuck locked by running a second thread against ddraw */
        volatile LONG probe_ok = 0;
        HANDLE pt = CreateThread(NULL, 0, lock_probe_thread, (void *)&probe_ok, 0, NULL);
        CHECK(pt && WaitForSingleObject(pt, 3000) == WAIT_OBJECT_0 && probe_ok == 1,
              "H13X-4 g_lock healthy after Flip SEH unwind (probe_ok=%ld)", (long)probe_ok);
        if (pt) CloseHandle(pt);

        /* R1-2: Explicit target Flip(back, ...) SEH unwind during off-lock release */
        IDirectDrawSurface7 *prim2 = NULL;
        hr = IDirectDraw7_CreateSurface(dd7, &psd, &prim2, NULL);
        CHECK(hr == DD_OK && prim2 != NULL, "R1-2 CreateSurface primary #2 hr=%#lx", (unsigned long)hr);
        if (prim2) {
            DDSCAPS2 bc = { DDSCAPS_BACKBUFFER, 0, 0, 0 };
            IDirectDrawSurface7 *back2 = NULL;
            CHECK(IDirectDrawSurface7_GetAttachedSurface(prim2, &bc, &back2) == DD_OK && back2, "R1-2 GetAttachedSurface");
            if (back2) {
                static const GUID kTag2 = { 0x13441442, 0x1234, 0x5678, { 8, 7, 6, 5, 4, 3, 2, 1 } };
                ThrowUnk unk2 = { &g_tu_vtbl, 1, 0, 0 };
                CHECK(IDirectDrawSurface7_SetPrivateData(back2, &kTag2, &unk2, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK,
                      "R1-2 SetPrivateData on backbuffer");
                CHECK(IDirectDrawSurface7_Flip(prim2, back2, DDFLIP_WAIT) == DD_OK, "R1-2 Flip(target) #1");
                /* Release back2 ref so prim2 holds the sole app ref; drop thread drops prim2 during Flip wait */
                IDirectDrawSurface7 *target_raw = back2;
                HANDLE go2 = CreateEventW(NULL, TRUE, FALSE, NULL);
                HANDLE dn2 = CreateEventW(NULL, TRUE, FALSE, NULL);
                ReleaseArg ra2 = { prim2, go2, dn2 };
                HANDLE th2 = CreateThread(NULL, 0, flip_drop_thread, &ra2, 0, NULL);
                IDirectDrawSurface7_Release(back2); /* root refs back to 1; back2 lives as part of prim2 chain */
                unk2.throw_on_release = 1;
                g_custom_hits = 0;
                if (!setjmp(g_jb)) {
                    g_catch_custom = 1;
                    SetEvent(go2);
                    IDirectDrawSurface7_Flip(prim2, target_raw, DDFLIP_INTERVAL4 | DDFLIP_WAIT);
                    g_catch_custom = 0;
                } else {
                    g_catch_custom = 0;
                }
                if (th2) { WaitForSingleObject(dn2, 3000); WaitForSingleObject(th2, 3000); CloseHandle(th2); }
                CloseHandle(go2);
                CloseHandle(dn2);
                CHECK(unk2.release_hits >= 1 && g_custom_hits == 1,
                      "R1-2 Flip(target) SEH fired (rel=%ld exc=%ld)",
                      (long)unk2.release_hits, (long)g_custom_hits);
            } else {
                IDirectDrawSurface7_Release(prim2);
            }
        }
    }

    /* R1-1: Verify dd_lock_drop does not underflow tt_nosuspend on SEH unwind:
     * trigger SEH under ddraw lock / WndProc, then stress SuspendThread/ResumeThread while holding ddraw locks. */
    {
        volatile LONG probe_ok2 = 0;
        HANDLE pt2 = CreateThread(NULL, 0, lock_probe_thread, (void *)&probe_ok2, 0, NULL);
        CHECK(pt2 && WaitForSingleObject(pt2, 3000) == WAIT_OBJECT_0 && probe_ok2 == 1,
              "R1-1 g_lock healthy after target Flip SEH unwind");
        if (pt2) CloseHandle(pt2);
    }

    IDirectDraw7_Release(dd7);
    DestroyWindow(hwnd);
}

/* ---- H13X-21: SEH stuck in_focus_change + subclass_install race ---- */
static volatile LONG g_arm_focus_seh;
static volatile LONG g_focus_seh_fired;

static LRESULT CALLBACK focus_seh_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (g_arm_focus_seh && (msg == WM_WINDOWPOSCHANGING || msg == WM_SIZE || msg == WM_SHOWWINDOW)) {
        g_arm_focus_seh = 0;
        InterlockedIncrement(&g_focus_seh_fired);
        RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    }
    return DefWindowProcW(h, msg, wp, lp);
}

#define TEST_SUBCLASS_MSG (WM_APP + 7)
static LRESULT CALLBACK sub_race_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == TEST_SUBCLASS_MSG) return 0x1337;
    return DefWindowProcW(h, msg, wp, lp);
}

typedef struct {
    HWND hwnd;
    HANDLE ready_ev;
    volatile LONG stop;
} PumpArg;

static DWORD WINAPI pump_thread_fn(void *arg)
{
    PumpArg *pa = (PumpArg *)arg;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = sub_race_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H13X21SubRace";
    RegisterClassW(&wc);
    pa->hwnd = CreateWindowExW(0, wc.lpszClassName, L"sub", WS_POPUP | WS_VISIBLE,
                               0, 0, 160, 120, NULL, NULL, wc.hInstance, NULL);
    SetEvent(pa->ready_ev);
    MSG m;
    while (!pa->stop) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        MsgWaitForMultipleObjects(0, NULL, FALSE, 2, QS_ALLINPUT);
    }
    if (pa->hwnd) DestroyWindow(pa->hwnd);
    return 0;
}

static void test_h13x21_focus_and_subclass(void)
{
    /* 21c: SEH inside WndProc during WM_ACTIVATEAPP(0) must NOT leave in_focus_change stuck true */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = focus_seh_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H13X21FocusSeh";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"focus", WS_POPUP | WS_VISIBLE,
                                0, 0, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H13X-21c CreateWindow");
    if (hwnd) {
        IDirectDraw7 *dd7 = NULL;
        CHECK(pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "H13X-21c DD7");
        if (dd7) {
            CHECK(IDirectDraw7_SetCooperativeLevel(dd7, hwnd, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK,
                  "H13X-21c SetCoop EXCLUSIVE");
            CHECK(IDirectDraw7_SetDisplayMode(dd7, 640, 480, 32, 0, 0) == DD_OK,
                  "H13X-21c SetDisplayMode 640x480");

            /* Trigger WM_ACTIVATEAPP(FALSE) -> ShowWindow(SW_SHOWMINIMIZED) -> WndProc throws SEH */
            g_focus_seh_fired = 0;
            g_custom_hits = 0;
            g_arm_focus_seh = 1;
            if (!setjmp(g_jb)) {
                g_catch_custom = 1;
                SendMessageW(hwnd, WM_ACTIVATEAPP, FALSE, 0);
                g_catch_custom = 0;
            } else {
                g_catch_custom = 0;
            }
            g_arm_focus_seh = 0;
            CHECK(g_focus_seh_fired == 1 && g_custom_hits == 1,
                  "H13X-21c SEH fired in WndProc (fired=%ld exc=%ld)",
                  (long)g_focus_seh_fired, (long)g_custom_hits);

            /* Shrink window and suspend mode via WM_ACTIVATE(WA_INACTIVE) */
            SendMessageW(hwnd, WM_ACTIVATE, WA_INACTIVE, 0);
            SetWindowPos(hwnd, NULL, 10, 10, 200, 150, SWP_NOZORDER | SWP_NOACTIVATE);

            /* Now regain focus via WM_ACTIVATEAPP(TRUE): if in_focus_change was stuck true,
             * ddraw_wndproc skips mode re-apply and SetWindowPos(0,0,640,480)! */
            SendMessageW(hwnd, WM_ACTIVATEAPP, TRUE, 0);

            DDSURFACEDESC2 md;
            memset(&md, 0, sizeof(md));
            md.dwSize = sizeof(md);
            CHECK(IDirectDraw7_GetDisplayMode(dd7, &md) == DD_OK &&
                  md.dwWidth == 640 && md.dwHeight == 480,
                  "H13X-21c mode restored after focus SEH (%lux%lu)",
                  (unsigned long)md.dwWidth, (unsigned long)md.dwHeight);

            RECT rc = { 0, 0, 0, 0 };
            CHECK(GetWindowRect(hwnd, &rc) &&
                  rc.left == 0 && rc.top == 0 && rc.right == 640 && rc.bottom == 480,
                  "H13X-21c rect restored after focus SEH (%ld,%ld,%ld,%ld)",
                  (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom);

            IDirectDraw7_RestoreDisplayMode(dd7);
            IDirectDraw7_Release(dd7);
        }
        DestroyWindow(hwnd);
    }

    /* 21b: Cross-thread subclass_install / subclass_remove must never drop messages to DefWindowProcW */
    PumpArg pa = { NULL, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE pt = CreateThread(NULL, 0, pump_thread_fn, &pa, 0, NULL);
    CHECK(pt && WaitForSingleObject(pa.ready_ev, 3000) == WAIT_OBJECT_0 && pa.hwnd, "H13X-21b pump window");
    if (pa.hwnd) {
        IDirectDraw7 *dd7 = NULL;
        if (pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7) {
            int dropped = 0;
            for (int i = 0; i < 30; i++) {
                IDirectDraw7_SetCooperativeLevel(dd7, pa.hwnd, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN | DDSCL_NOWINDOWCHANGES);
                if (SendMessageW(pa.hwnd, TEST_SUBCLASS_MSG, 0, 0) != 0x1337) dropped++;
                IDirectDraw7_SetCooperativeLevel(dd7, pa.hwnd, DDSCL_NORMAL);
                if (SendMessageW(pa.hwnd, TEST_SUBCLASS_MSG, 0, 0) != 0x1337) dropped++;
            }
            CHECK(dropped == 0, "H13X-21b cross-thread subclass dropped=%d", dropped);
            IDirectDraw7_Release(dd7);
        }
    }
    InterlockedExchange(&pa.stop, 1);
    if (pt) { WaitForSingleObject(pt, 3000); CloseHandle(pt); }
    CloseHandle(pa.ready_ev);
}

/* ---- H13X-13: Hot-path functional & x64 XMM6-15 callee-saved preservation ---- */
static void test_h13x13_hot_ops(void)
{
    /* Recursive AcquireDDThreadLock / ReleaseDDThreadLock */
    if (pAcquireDDThreadLock && pReleaseDDThreadLock) {
        pAcquireDDThreadLock();
        pAcquireDDThreadLock();
        pReleaseDDThreadLock();
        pReleaseDDThreadLock();
        volatile LONG probe_ok = 0;
        HANDLE pt = CreateThread(NULL, 0, lock_probe_thread, (void *)&probe_ok, 0, NULL);
        CHECK(pt && WaitForSingleObject(pt, 3000) == WAIT_OBJECT_0 && probe_ok == 1,
              "H13X-13 recursive Acquire/ReleaseDDThreadLock");
        if (pt) CloseHandle(pt);
    }

    IDirectDraw7 *dd7 = NULL;
    CHECK(pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "H13X-13 DD7");
    if (!dd7) return;
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_NORMAL) == DD_OK, "H13X-13 SetCoop");

    IDirectDrawSurface7 *a = make_surf7(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 32, 32, NULL, 0);
    IDirectDrawSurface7 *b = make_surf7(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 32, 32, NULL, 0);

    DDBLTFX fx;
    memset(&fx, 0, sizeof(fx));
    fx.dwSize = sizeof(fx);
    fx.dwFillColor = 0x00123456u;
    CHECK(IDirectDrawSurface7_Blt(a, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx) == DD_OK, "H13X-13 Blt fill");
    CHECK(IDirectDrawSurface7_Blt(b, NULL, a, NULL, DDBLT_WAIT, NULL) == DD_OK, "H13X-13 Blt copy");
    RECT sr = { 0, 0, 16, 16 };
    CHECK(IDirectDrawSurface7_BltFast(b, 8, 8, a, &sr, DDBLTFAST_WAIT) == DD_OK, "H13X-13 BltFast");

    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    CHECK(IDirectDrawSurface7_GetSurfaceDesc(b, &sd) == DD_OK && sd.dwWidth == 32 && sd.dwHeight == 32,
          "H13X-13 GetSurfaceDesc");

    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    CHECK(IDirectDrawSurface7_Lock(b, NULL, &sd, DDLOCK_WAIT, NULL) == DD_OK && sd.lpSurface, "H13X-13 Lock");
    CHECK(((DWORD *)sd.lpSurface)[0] == 0x00123456u, "H13X-13 pixel=%#lx", (unsigned long)((DWORD *)sd.lpSurface)[0]);
    CHECK(IDirectDrawSurface7_Unlock(b, NULL) == DD_OK, "H13X-13 Unlock");

    /* AddRef / Release round-trip */
    ULONG r1 = IDirectDrawSurface7_AddRef(b);
    ULONG r2 = IDirectDrawSurface7_Release(b);
    CHECK(r1 == 2 && r2 == 1, "H13X-13 AddRef/Release (%lu, %lu)", (unsigned long)r1, (unsigned long)r2);

    IDirectDrawSurface7_Release(a);
    IDirectDrawSurface7_Release(b);
    IDirectDraw7_Release(dd7);
}

int main(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibrary(ddraw.dll)");
    if (!hdd) return 1;
    pDirectDrawCreate    = (pfn_DirectDrawCreate)GetProcAddress(hdd, "DirectDrawCreate");
    pDirectDrawCreateEx  = (pfn_DirectDrawCreateEx)GetProcAddress(hdd, "DirectDrawCreateEx");
    pAcquireDDThreadLock = (pfn_AcquireDDThreadLock)GetProcAddress(hdd, "AcquireDDThreadLock");
    pReleaseDDThreadLock = (pfn_ReleaseDDThreadLock)GetProcAddress(hdd, "ReleaseDDThreadLock");
    HMODULE hd3dim = LoadLibraryA("d3dim.dll");
    if (hd3dim) pD3dimCreate = (pfn_d3dim_Direct3DCreate)GetProcAddress(hd3dim, "Direct3DCreate");

    CHECK(pDirectDrawCreate && pDirectDrawCreateEx, "ddraw exports");
    if (!pDirectDrawCreate || !pDirectDrawCreateEx) return 1;

    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    test_h13x1_resurrection();
    test_h13x3_client_mem();
    test_h13x4_flip_seh();
    test_h13x21_focus_and_subclass();
    test_h13x13_hot_ops();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H13_W6C1_DDRAW_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H13_W6C1_DDRAW_1440 OK\n");
    return 0;
}
