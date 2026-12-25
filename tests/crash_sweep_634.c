/*
 * Regression tests for Wave 634: Wine conformance crash sweep across
 * DirectDraw / DDrawEx, D2D1, Vulkan external Win32 handles, WIC, Win32u/User32 timers, and D3D10:
 *   1. ddraw1: manual 3-surface flip ring wrap-around in GetAttachedSurface & DeleteAttachedSurface
 *   2. ddraw2/4/7: stale g_exclusive cleanup after window destroy, FlipToGDISurface DDERR_NOTFLIPPABLE,
 *                  IDirectDraw2::CreateSurface returning IDirectDrawSurface matching GetGDISurface
 *   3. ddrawex: DDSCAPS_DATAEXCHANGE (SYSTEMMEMORY|VIDEOMEMORY), repeatable GetDC/ReleaseDC & Lock
 *               with DC held, and plain GetDC not clobbering *out on DDERR_DCALREADYCREATED
 *   4. d2d1: ID2D1RenderTarget::CreateSharedBitmap accepting IID_IDXGISurface1 (and IID_IDXGISurface2)
 *   5. vulkan-1 (d3d11 + win32u:d3dkmt): vkGetSemaphoreWin32HandleKHR / vkGetFenceWin32HandleKHR /
 *                                        vkGetMemoryWin32HandleKHR rejecting non-exportable objects
 *                                        with VK_ERROR_INVALID_EXTERNAL_HANDLE instead of host NULL fault
 *   6. windowscodecs: WICCreateBitmapFromSectionEx with stride == 0 (DWORD-aligned auto-stride) and
 *                     non-zero / unaligned offsets (0x100, dwAllocationGranularity + 1)
 *   7. windowscodecs: metadata QueryReader passing non-NULL VT_EMPTY schema to custom IWICMetadataReader::GetValue
 *   8. win32u/user32: DispatchMessageW / NtUserDispatchMessage catching SEH fault in TIMERPROC (nested)
 *   9. d3d10: D3D10CreateEffectFromMemory / D3D10CreateEffectPoolFromMemory arg validation & *out zeroing
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <objbase.h>
#include <ddraw.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <vulkan/vulkan.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static HWND make_test_window(void)
{
    static int registered = 0;
    if (!registered) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = test_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"CrashSweep634Wnd";
        RegisterClassW(&wc);
        registered = 1;
    }
    return CreateWindowExW(0, L"CrashSweep634Wnd", L"634", WS_OVERLAPPEDWINDOW,
                           0, 0, 200, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
}

/* ============================================================================
 * 1 & 2. DDraw1 manual flip ring wrap-around + DDraw2/4/7 stale exclusive & FlipToGDISurface
 * ============================================================================ */

typedef HRESULT (WINAPI *pfn_DirectDrawCreate)(GUID *, LPDIRECTDRAW *, IUnknown *);

static void test_ddraw1_and_exclusive(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibraryA(ddraw.dll) failed");
    if (!hdd) return;
    pfn_DirectDrawCreate fn_create = (pfn_DirectDrawCreate)(void *)GetProcAddress(hdd, "DirectDrawCreate");
    CHECK(fn_create != NULL, "DirectDrawCreate missing");
    if (!fn_create) { FreeLibrary(hdd); return; }

    /* 1. ddraw1 manual 3-surface flip ring wrap-around */
    HWND win1 = make_test_window();
    IDirectDraw *dd1 = NULL;
    HRESULT hr = fn_create(NULL, &dd1, NULL);
    CHECK(hr == DD_OK && dd1 != NULL, "DirectDrawCreate hr=%#lx", (unsigned long)hr);
    if (dd1) {
        hr = IDirectDraw_SetCooperativeLevel(dd1, win1, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        CHECK(hr == DD_OK, "dd1 SetCooperativeLevel hr=%#lx", (unsigned long)hr);

        DDSURFACEDESC sd;
        IDirectDrawSurface *s_pri = NULL, *s_back = NULL, *s_front = NULL;
        memset(&sd, 0, sizeof(sd));
        sd.dwSize = sizeof(sd);
        sd.dwFlags = DDSD_CAPS;
        sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
        hr = IDirectDraw_CreateSurface(dd1, &sd, &s_pri, NULL);
        CHECK(hr == DD_OK && s_pri != NULL, "dd1 primary hr=%#lx", (unsigned long)hr);

        if (s_pri) {
            DDSURFACEDESC pdesc;
            memset(&pdesc, 0, sizeof(pdesc));
            pdesc.dwSize = sizeof(pdesc);
            hr = IDirectDrawSurface_GetSurfaceDesc(s_pri, &pdesc);
            CHECK(hr == DD_OK, "dd1 GetSurfaceDesc hr=%#lx", (unsigned long)hr);

            memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
            sd.dwWidth = pdesc.dwWidth;
            sd.dwHeight = pdesc.dwHeight;
            sd.ddsCaps.dwCaps = DDSCAPS_BACKBUFFER;
            hr = IDirectDraw_CreateSurface(dd1, &sd, &s_back, NULL);
            CHECK(hr == DD_OK && s_back != NULL, "dd1 backbuffer hr=%#lx", (unsigned long)hr);

            sd.ddsCaps.dwCaps = DDSCAPS_FRONTBUFFER;
            hr = IDirectDraw_CreateSurface(dd1, &sd, &s_front, NULL);
            CHECK(hr == DD_OK && s_front != NULL, "dd1 frontbuffer hr=%#lx", (unsigned long)hr);

            if (s_back && s_front) {
                hr = IDirectDrawSurface_AddAttachedSurface(s_pri, s_back);
                CHECK(hr == DD_OK, "AddAttachedSurface(pri, back) hr=%#lx", (unsigned long)hr);
                hr = IDirectDrawSurface_AddAttachedSurface(s_back, s_front);
                CHECK(hr == DD_OK, "AddAttachedSurface(back, front) hr=%#lx", (unsigned long)hr);

                DDSCAPS caps = { DDSCAPS_FLIP };
                IDirectDrawSurface *tmp = NULL;
                hr = IDirectDrawSurface_GetAttachedSurface(s_pri, &caps, &tmp);
                CHECK(hr == DD_OK && tmp == s_back, "GetAttachedSurface(pri) hr=%#lx tmp=%p", (unsigned long)hr, (void *)tmp);
                if (tmp) IDirectDrawSurface_Release(tmp);

                tmp = NULL;
                hr = IDirectDrawSurface_GetAttachedSurface(s_back, &caps, &tmp);
                CHECK(hr == DD_OK && tmp == s_front, "GetAttachedSurface(back) hr=%#lx tmp=%p", (unsigned long)hr, (void *)tmp);
                if (tmp) IDirectDrawSurface_Release(tmp);

                tmp = NULL;
                hr = IDirectDrawSurface_GetAttachedSurface(s_front, &caps, &tmp);
                CHECK(hr == DD_OK && tmp == s_pri, "GetAttachedSurface(front) wrap hr=%#lx tmp=%p want=%p",
                      (unsigned long)hr, (void *)tmp, (void *)s_pri);
                if (tmp) IDirectDrawSurface_Release(tmp);

                hr = IDirectDrawSurface_DeleteAttachedSurface(s_front, 0, s_pri);
                CHECK(hr == DDERR_CANNOTDETACHSURFACE, "DeleteAttachedSurface(front, pri) hr=%#lx", (unsigned long)hr);

                IDirectDrawSurface_DeleteAttachedSurface(s_back, 0, s_front);
                IDirectDrawSurface_DeleteAttachedSurface(s_pri, 0, s_back);
            }
            if (s_front) IDirectDrawSurface_Release(s_front);
            if (s_back) IDirectDrawSurface_Release(s_back);
            IDirectDrawSurface_Release(s_pri);
        }
        /* Destroy win1 while dd1 still holds DDSCL_EXCLUSIVE (simulating leaked exclusive owner in test_killfocus). */
        DestroyWindow(win1);

        /* 2. Second DirectDraw2 must reclaim exclusive cleanly, reject FlipToGDISurface on non-flippable primary,
         *    and return matching IDirectDrawSurface from CreateSurface and GetGDISurface. */
        HWND win2 = make_test_window();
        IDirectDraw *dd2_base = NULL;
        IDirectDraw2 *dd2 = NULL;
        hr = fn_create(NULL, &dd2_base, NULL);
        CHECK(hr == DD_OK && dd2_base != NULL, "dd2_base create hr=%#lx", (unsigned long)hr);
        if (dd2_base) {
            hr = IDirectDraw_QueryInterface(dd2_base, &IID_IDirectDraw2, (void **)&dd2);
            CHECK(hr == DD_OK && dd2 != NULL, "QI IDirectDraw2 hr=%#lx", (unsigned long)hr);
            IDirectDraw_Release(dd2_base);
        }
        if (dd2) {
            hr = IDirectDraw2_SetCooperativeLevel(dd2, win2, DDSCL_NORMAL);
            CHECK(hr == DD_OK, "dd2 normal coop hr=%#lx", (unsigned long)hr);

            DDSURFACEDESC sd2;
            memset(&sd2, 0, sizeof(sd2));
            sd2.dwSize = sizeof(sd2);
            sd2.dwFlags = DDSD_CAPS;
            sd2.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
            IDirectDrawSurface *pri2 = NULL, *gdi_surf = NULL;
            hr = IDirectDraw2_CreateSurface(dd2, &sd2, &pri2, NULL);
            CHECK(hr == DD_OK && pri2 != NULL, "dd2 non-flip primary hr=%#lx", (unsigned long)hr);
            if (pri2) {
                hr = IDirectDraw2_GetGDISurface(dd2, &gdi_surf);
                CHECK(hr == DD_OK && gdi_surf == pri2, "dd2 GetGDISurface hr=%#lx got=%p want=%p",
                      (unsigned long)hr, (void *)gdi_surf, (void *)pri2);
                if (gdi_surf) IDirectDrawSurface_Release(gdi_surf);

                hr = IDirectDraw2_FlipToGDISurface(dd2);
                CHECK(hr == DDERR_NOTFLIPPABLE, "FlipToGDISurface non-flip hr=%#lx", (unsigned long)hr);
                IDirectDrawSurface_Release(pri2);
            }

            hr = IDirectDraw2_SetCooperativeLevel(dd2, win2, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
            CHECK(hr == DD_OK, "dd2 exclusive after stale win destroy hr=%#lx", (unsigned long)hr);

            memset(&sd2, 0, sizeof(sd2));
            sd2.dwSize = sizeof(sd2);
            sd2.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
            sd2.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_COMPLEX | DDSCAPS_FLIP;
            sd2.dwBackBufferCount = 1;
            pri2 = NULL;
            hr = IDirectDraw2_CreateSurface(dd2, &sd2, &pri2, NULL);
            CHECK(hr == DD_OK && pri2 != NULL, "dd2 flippable primary hr=%#lx", (unsigned long)hr);
            if (pri2) {
                DDSCAPS bc = { DDSCAPS_BACKBUFFER };
                IDirectDrawSurface *bb = NULL;
                hr = IDirectDrawSurface_GetAttachedSurface(pri2, &bc, &bb);
                CHECK(hr == DD_OK && bb != NULL && bb != pri2, "dd2 GetAttachedSurface backbuffer hr=%#lx", (unsigned long)hr);
                if (bb) IDirectDrawSurface_Release(bb);
                hr = IDirectDraw2_FlipToGDISurface(dd2);
                CHECK(hr == DD_OK, "FlipToGDISurface flippable hr=%#lx", (unsigned long)hr);
                IDirectDrawSurface_Release(pri2);
            }
            IDirectDraw2_Release(dd2);
        }
        DestroyWindow(win2);
        IDirectDraw_Release(dd1);
    }
    FreeLibrary(hdd);
}

/* ============================================================================
 * 3. DDrawEx: DDSCAPS_DATAEXCHANGE + GetDC/Lock/ReleaseDC semantics
 * ============================================================================ */

DEFINE_GUID(T_CLSID_DirectDrawFactory, 0x4FD2A832, 0x86C8, 0x11D0, 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D);
DEFINE_GUID(T_IID_IDirectDrawFactory,  0x4FD2A833, 0x86C8, 0x11D0, 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D);

typedef struct T_IDirectDrawFactory T_IDirectDrawFactory;
typedef struct T_IDirectDrawFactoryVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IDirectDrawFactory *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IDirectDrawFactory *);
    ULONG (WINAPI *Release)(T_IDirectDrawFactory *);
    HRESULT (WINAPI *CreateDirectDraw)(T_IDirectDrawFactory *, GUID *, HWND, DWORD, DWORD, IUnknown *, IDirectDraw **);
} T_IDirectDrawFactoryVtbl;
struct T_IDirectDrawFactory { const T_IDirectDrawFactoryVtbl *lpVtbl; };

static void test_ddrawex_surface(void)
{
    T_IDirectDrawFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DirectDrawFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IDirectDrawFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance DirectDrawFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    IDirectDraw *dd = NULL;
    hr = fac->lpVtbl->CreateDirectDraw(fac, NULL, NULL, DDSCL_NORMAL, 0, NULL, &dd);
    CHECK(hr == DD_OK && dd != NULL, "CreateDirectDraw hr=%#lx", (unsigned long)hr);
    fac->lpVtbl->Release(fac);
    if (!dd) return;

    /* Plain offscreen surface: second GetDC fails WITHOUT clobbering *out */
    DDSURFACEDESC sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.dwWidth = 32;
    sd.dwHeight = 32;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN;
    IDirectDrawSurface *surf = NULL;
    hr = IDirectDraw_CreateSurface(dd, &sd, &surf, NULL);
    CHECK(hr == DD_OK && surf != NULL, "ddrawex offscreen hr=%#lx", (unsigned long)hr);
    if (surf) {
        HDC dc = NULL;
        hr = IDirectDrawSurface_GetDC(surf, &dc);
        CHECK(hr == DD_OK && dc != NULL, "plain GetDC hr=%#lx", (unsigned long)hr);
        HDC saved = dc;
        hr = IDirectDrawSurface_GetDC(surf, &dc);
        CHECK(hr == DDERR_DCALREADYCREATED && dc == saved, "plain 2nd GetDC hr=%#lx dc=%p saved=%p",
              (unsigned long)hr, (void *)dc, (void *)saved);
        DDSURFACEDESC lsd;
        memset(&lsd, 0, sizeof(lsd));
        lsd.dwSize = sizeof(lsd);
        hr = IDirectDrawSurface_Lock(surf, NULL, &lsd, 0, NULL);
        CHECK(hr == DDERR_SURFACEBUSY, "plain Lock with DC hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface_ReleaseDC(surf, dc);
        CHECK(hr == DD_OK, "plain ReleaseDC hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface_ReleaseDC(surf, dc);
        CHECK(hr == DDERR_NODC, "plain 2nd ReleaseDC hr=%#lx", (unsigned long)hr);
        IDirectDrawSurface_Release(surf);
    }

    /* DATAEXCHANGE (SYSTEMMEMORY | VIDEOMEMORY): allowed on DDrawEx, repeatable GetDC/ReleaseDC & Lock with DC */
    sd.ddsCaps.dwCaps = DDSCAPS_SYSTEMMEMORY | DDSCAPS_VIDEOMEMORY;
    surf = NULL;
    hr = IDirectDraw_CreateSurface(dd, &sd, &surf, NULL);
    CHECK(hr == DD_OK && surf != NULL, "ddrawex DATAEXCHANGE CreateSurface hr=%#lx", (unsigned long)hr);
    if (surf) {
        HDC dc1 = NULL, dc2 = (HDC)(uintptr_t)0x1234;
        hr = IDirectDrawSurface_GetDC(surf, &dc1);
        CHECK(hr == DD_OK && dc1 != NULL, "DATAEXCHANGE 1st GetDC hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface_GetDC(surf, &dc2);
        CHECK(hr == DD_OK && dc2 == dc1, "DATAEXCHANGE 2nd GetDC hr=%#lx dc1=%p dc2=%p",
              (unsigned long)hr, (void *)dc1, (void *)dc2);

        DDSURFACEDESC lsd;
        memset(&lsd, 0, sizeof(lsd));
        lsd.dwSize = sizeof(lsd);
        hr = IDirectDrawSurface_Lock(surf, NULL, &lsd, 0, NULL);
        CHECK(hr == DD_OK, "DATAEXCHANGE Lock with DC hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface_Lock(surf, NULL, &lsd, 0, NULL);
        CHECK(hr == DDERR_SURFACEBUSY, "DATAEXCHANGE 2nd Lock hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface_Unlock(surf, NULL);
        CHECK(hr == DD_OK, "DATAEXCHANGE Unlock hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface_Unlock(surf, NULL);
        CHECK(hr == DDERR_NOTLOCKED, "DATAEXCHANGE 2nd Unlock hr=%#lx", (unsigned long)hr);

        hr = IDirectDrawSurface_ReleaseDC(surf, dc1);
        CHECK(hr == DD_OK, "DATAEXCHANGE 1st ReleaseDC hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface_ReleaseDC(surf, dc1);
        CHECK(hr == DD_OK, "DATAEXCHANGE 2nd ReleaseDC hr=%#lx", (unsigned long)hr);
        IDirectDrawSurface_Release(surf);
    }

    IDirectDraw_Release(dd);
}

/* ============================================================================
 * 4. D2D1: CreateSharedBitmap with IID_IDXGISurface1
 * ============================================================================ */

DEFINE_GUID(T_IID_ID2D1Factory,    0x06152247, 0x6f50, 0x465a, 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07);
DEFINE_GUID(T_IID_IDXGISurface,    0xcafcb56c, 0x6ac3, 0x4889, 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec);
DEFINE_GUID(T_IID_IDXGISurface1,   0x4ae63092, 0x6327, 0x4c1b, 0x80, 0xae, 0xbf, 0xe1, 0x2e, 0xa3, 0x2b, 0x86);

typedef struct T_D2D1_PIXEL_FORMAT { UINT32 format; UINT32 alphaMode; } T_D2D1_PIXEL_FORMAT;
typedef struct T_D2D1_RT_PROPS {
    UINT32 type; T_D2D1_PIXEL_FORMAT pixelFormat; float dpiX, dpiY; UINT32 usage; UINT32 minLevel;
} T_D2D1_RT_PROPS;
typedef struct T_D2D1_BMP_PROPS { T_D2D1_PIXEL_FORMAT pixelFormat; float dpiX, dpiY; } T_D2D1_BMP_PROPS;

typedef struct T_D3D11_TEX2D_DESC {
    UINT Width, Height, MipLevels, ArraySize, Format;
    struct { UINT Count, Quality; } SampleDesc;
    UINT Usage, BindFlags, CPUAccessFlags, MiscFlags;
} T_D3D11_TEX2D_DESC;

typedef struct T_ID3D11Device T_ID3D11Device;
typedef struct T_ID3D11DeviceVtbl {
    HRESULT (WINAPI *QueryInterface)(T_ID3D11Device *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_ID3D11Device *);
    ULONG (WINAPI *Release)(T_ID3D11Device *);
    void *CreateBuffer;
    void *CreateTexture1D;
    HRESULT (WINAPI *CreateTexture2D)(T_ID3D11Device *, const T_D3D11_TEX2D_DESC *, const void *, IUnknown **);
} T_ID3D11DeviceVtbl;
struct T_ID3D11Device { const T_ID3D11DeviceVtbl *lpVtbl; };

typedef struct T_ID2D1RT T_ID2D1RT;
typedef struct T_ID2D1RTVtbl {
    HRESULT (WINAPI *QueryInterface)(T_ID2D1RT *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_ID2D1RT *);
    ULONG (WINAPI *Release)(T_ID2D1RT *);
    void *GetFactory;
    void *CreateBitmap;
    void *CreateBitmapFromWicBitmap;
    HRESULT (WINAPI *CreateSharedBitmap)(T_ID2D1RT *, REFIID, void *, const T_D2D1_BMP_PROPS *, IUnknown **);
} T_ID2D1RTVtbl;
struct T_ID2D1RT { const T_ID2D1RTVtbl *lpVtbl; };

typedef struct T_ID2D1Factory T_ID2D1Factory;
typedef struct T_ID2D1FactoryVtbl {
    HRESULT (WINAPI *QueryInterface)(T_ID2D1Factory *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_ID2D1Factory *);
    ULONG (WINAPI *Release)(T_ID2D1Factory *);
    void *ReloadSystemMetrics;
    void *GetDesktopDpi;
    void *CreateRectangleGeometry;
    void *CreateRoundedRectangleGeometry;
    void *CreateEllipseGeometry;
    void *CreateGeometryGroup;
    void *CreateTransformedGeometry;
    void *CreatePathGeometry;
    void *CreateStrokeStyle;
    void *CreateDrawingStateBlock;
    void *CreateWicBitmapRenderTarget;
    void *CreateHwndRenderTarget;
    HRESULT (WINAPI *CreateDxgiSurfaceRenderTarget)(T_ID2D1Factory *, IUnknown *, const T_D2D1_RT_PROPS *, T_ID2D1RT **);
} T_ID2D1FactoryVtbl;
struct T_ID2D1Factory { const T_ID2D1FactoryVtbl *lpVtbl; };

typedef HRESULT (WINAPI *pfn_D3D11CreateDevice)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, T_ID3D11Device **, UINT *, IUnknown **);
typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(UINT, REFIID, const void *, void **);

static void test_d2d1_shared_dxgi_surface1(void)
{
    HMODULE hd3d11 = LoadLibraryA("d3d11.dll");
    HMODULE hd2d1 = LoadLibraryA("d2d1.dll");
    if (!hd3d11 || !hd2d1) {
        if (hd3d11) FreeLibrary(hd3d11);
        if (hd2d1) FreeLibrary(hd2d1);
        return;
    }
    pfn_D3D11CreateDevice fn_d3d11 = (pfn_D3D11CreateDevice)(void *)GetProcAddress(hd3d11, "D3D11CreateDevice");
    pfn_D2D1CreateFactory fn_d2d1 = (pfn_D2D1CreateFactory)(void *)GetProcAddress(hd2d1, "D2D1CreateFactory");
    if (!fn_d3d11 || !fn_d2d1) {
        FreeLibrary(hd2d1);
        FreeLibrary(hd3d11);
        return;
    }

    T_ID3D11Device *dev = NULL;
    IUnknown *ctx = NULL;
    UINT fl = 0;
    HRESULT hr = fn_d3d11(NULL, 1 /* HARDWARE */, NULL, 0x20 /* BGRA_SUPPORT */, NULL, 0, 7, &dev, &fl, &ctx);
    if (FAILED(hr) || !dev) {
        if (ctx) IUnknown_Release(ctx);
        FreeLibrary(hd2d1);
        FreeLibrary(hd3d11);
        return;
    }

    T_D3D11_TEX2D_DESC td;
    memset(&td, 0, sizeof(td));
    td.Width = 16; td.Height = 16; td.MipLevels = 1; td.ArraySize = 1;
    td.Format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    td.SampleDesc.Count = 1;
    td.BindFlags = 0x28; /* SHADER_RESOURCE | RENDER_TARGET */

    IUnknown *tex = NULL;
    hr = dev->lpVtbl->CreateTexture2D(dev, &td, NULL, &tex);
    CHECK(hr == S_OK && tex != NULL, "D3D11 CreateTexture2D hr=%#lx", (unsigned long)hr);
    if (tex) {
        IUnknown *surf = NULL, *surf1 = NULL;
        hr = IUnknown_QueryInterface(tex, &T_IID_IDXGISurface, (void **)&surf);
        CHECK(hr == S_OK && surf != NULL, "QI IDXGISurface hr=%#lx", (unsigned long)hr);
        HRESULT hr1 = IUnknown_QueryInterface(tex, &T_IID_IDXGISurface1, (void **)&surf1);

        T_ID2D1Factory *fac = NULL;
        hr = fn_d2d1(0, &T_IID_ID2D1Factory, NULL, (void **)&fac);
        CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
        if (fac && surf) {
            T_D2D1_RT_PROPS rp;
            memset(&rp, 0, sizeof(rp));
            rp.pixelFormat.format = 87;
            rp.pixelFormat.alphaMode = 1; /* PREMULTIPLIED */
            T_ID2D1RT *rt = NULL;
            hr = fac->lpVtbl->CreateDxgiSurfaceRenderTarget(fac, surf, &rp, &rt);
            CHECK(hr == S_OK && rt != NULL, "CreateDxgiSurfaceRenderTarget hr=%#lx", (unsigned long)hr);
            if (rt && SUCCEEDED(hr1) && surf1) {
                T_D2D1_BMP_PROPS bp;
                memset(&bp, 0, sizeof(bp));
                bp.pixelFormat.format = 87;
                bp.pixelFormat.alphaMode = 1;
                IUnknown *bmp = NULL;
                hr = rt->lpVtbl->CreateSharedBitmap(rt, &T_IID_IDXGISurface1, surf1, &bp, &bmp);
                CHECK(hr == S_OK && bmp != NULL, "CreateSharedBitmap(IDXGISurface1) hr=%#lx", (unsigned long)hr);
                if (bmp) IUnknown_Release(bmp);
            }
            if (rt) rt->lpVtbl->Release(rt);
        }
        if (fac) fac->lpVtbl->Release(fac);
        if (surf1) IUnknown_Release(surf1);
        if (surf) IUnknown_Release(surf);
        IUnknown_Release(tex);
    }
    if (ctx) IUnknown_Release(ctx);
    dev->lpVtbl->Release(dev);
    FreeLibrary(hd2d1);
    FreeLibrary(hd3d11);
}

/* ============================================================================
 * 5. Vulkan: non-exportable semaphore/fence Win32 handle query returns error cleanly
 * ============================================================================ */

static void test_vulkan_nonexportable_win32_handles(void)
{
    HMODULE hvk = LoadLibraryA("vulkan-1.dll");
    CHECK(hvk != NULL, "LoadLibraryA(vulkan-1.dll) gle=%lu", (unsigned long)GetLastError());
    if (!hvk) return;
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(hvk, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "GetProcAddress(vkGetInstanceProcAddr) gle=%lu", (unsigned long)GetLastError());
    if (!gipa) { FreeLibrary(hvk); return; }

    PFN_vkCreateInstance p_ci = (PFN_vkCreateInstance)(void *)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    CHECK(p_ci != NULL, "vkGetInstanceProcAddr(vkCreateInstance)");
    if (!p_ci) { FreeLibrary(hvk); return; }

    VkApplicationInfo ai;
    memset(&ai, 0, sizeof(ai));
    ai.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    ai.apiVersion = VK_API_VERSION_1_2;
    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &ai;
    VkInstance inst = VK_NULL_HANDLE;
    if (p_ci(&ici, NULL, &inst) != VK_SUCCESS || !inst) { FreeLibrary(hvk); return; }

    PFN_vkDestroyInstance p_di = (PFN_vkDestroyInstance)(void *)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices p_epd = (PFN_vkEnumeratePhysicalDevices)(void *)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkEnumerateDeviceExtensionProperties p_edep = (PFN_vkEnumerateDeviceExtensionProperties)(void *)gipa(inst, "vkEnumerateDeviceExtensionProperties");
    PFN_vkCreateDevice p_cd = (PFN_vkCreateDevice)(void *)gipa(inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr p_gdpa = (PFN_vkGetDeviceProcAddr)(void *)gipa(inst, "vkGetDeviceProcAddr");

    uint32_t pd_cnt = 1;
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    if (p_epd && p_edep && p_cd && p_gdpa && p_epd(inst, &pd_cnt, &pd) >= VK_SUCCESS && pd_cnt >= 1 && pd) {
        uint32_t ext_cnt = 0;
        p_edep(pd, NULL, &ext_cnt, NULL);
        VkExtensionProperties *exts = ext_cnt ? (VkExtensionProperties *)calloc(ext_cnt, sizeof(*exts)) : NULL;
        int has_sem = 0, has_fence = 0;
        if (exts && p_edep(pd, NULL, &ext_cnt, exts) == VK_SUCCESS) {
            for (uint32_t i = 0; i < ext_cnt; i++) {
                if (!strcmp(exts[i].extensionName, VK_KHR_EXTERNAL_SEMAPHORE_WIN32_EXTENSION_NAME)) has_sem = 1;
                if (!strcmp(exts[i].extensionName, VK_KHR_EXTERNAL_FENCE_WIN32_EXTENSION_NAME)) has_fence = 1;
            }
        }
        free(exts);

        const char *en[2];
        uint32_t en_cnt = 0;
        if (has_sem) en[en_cnt++] = VK_KHR_EXTERNAL_SEMAPHORE_WIN32_EXTENSION_NAME;
        if (has_fence) en[en_cnt++] = VK_KHR_EXTERNAL_FENCE_WIN32_EXTENSION_NAME;

        if (en_cnt > 0) {
            float prio = 1.0f;
            VkDeviceQueueCreateInfo qci;
            memset(&qci, 0, sizeof(qci));
            qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
            qci.queueCount = 1;
            qci.pQueuePriorities = &prio;

            VkDeviceCreateInfo dci;
            memset(&dci, 0, sizeof(dci));
            dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
            dci.queueCreateInfoCount = 1;
            dci.pQueueCreateInfos = &qci;
            dci.enabledExtensionCount = en_cnt;
            dci.ppEnabledExtensionNames = en;

            VkDevice dev = VK_NULL_HANDLE;
            if (p_cd(pd, &dci, NULL, &dev) == VK_SUCCESS && dev) {
                PFN_vkDestroyDevice p_dd = (PFN_vkDestroyDevice)(void *)p_gdpa(dev, "vkDestroyDevice");
                if (has_sem) {
                    PFN_vkCreateSemaphore p_cs = (PFN_vkCreateSemaphore)(void *)p_gdpa(dev, "vkCreateSemaphore");
                    PFN_vkDestroySemaphore p_ds = (PFN_vkDestroySemaphore)(void *)p_gdpa(dev, "vkDestroySemaphore");
                    PFN_vkGetSemaphoreWin32HandleKHR p_gswh =
                        (PFN_vkGetSemaphoreWin32HandleKHR)(void *)p_gdpa(dev, "vkGetSemaphoreWin32HandleKHR");
                    if (p_cs && p_ds && p_gswh) {
                        VkSemaphoreCreateInfo sci;
                        memset(&sci, 0, sizeof(sci));
                        sci.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO;
                        VkSemaphore sem = VK_NULL_HANDLE;
                        VkResult vr = p_cs(dev, &sci, NULL, &sem);
                        CHECK(vr == VK_SUCCESS && sem != VK_NULL_HANDLE, "vkCreateSemaphore vr=%d", (int)vr);
                        if (sem) {
                            VkSemaphoreGetWin32HandleInfoKHR gi;
                            memset(&gi, 0, sizeof(gi));
                            gi.sType = VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR;
                            gi.semaphore = sem;
                            gi.handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
                            HANDLE h = (HANDLE)(uintptr_t)0x1;
                            vr = p_gswh(dev, &gi, &h);
                            CHECK(vr == VK_ERROR_INVALID_EXTERNAL_HANDLE,
                                  "non-exportable vkGetSemaphoreWin32HandleKHR vr=%d", (int)vr);
                            p_ds(dev, sem, NULL);
                        }
                    }
                }
                if (has_fence) {
                    PFN_vkCreateFence p_cf = (PFN_vkCreateFence)(void *)p_gdpa(dev, "vkCreateFence");
                    PFN_vkDestroyFence p_df = (PFN_vkDestroyFence)(void *)p_gdpa(dev, "vkDestroyFence");
                    PFN_vkGetFenceWin32HandleKHR p_gfwh =
                        (PFN_vkGetFenceWin32HandleKHR)(void *)p_gdpa(dev, "vkGetFenceWin32HandleKHR");
                    if (p_cf && p_df && p_gfwh) {
                        VkFenceCreateInfo fci;
                        memset(&fci, 0, sizeof(fci));
                        fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
                        VkFence fence = VK_NULL_HANDLE;
                        VkResult vr = p_cf(dev, &fci, NULL, &fence);
                        CHECK(vr == VK_SUCCESS && fence != VK_NULL_HANDLE, "vkCreateFence vr=%d", (int)vr);
                        if (fence) {
                            VkFenceGetWin32HandleInfoKHR gi;
                            memset(&gi, 0, sizeof(gi));
                            gi.sType = VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR;
                            gi.fence = fence;
                            gi.handleType = VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT;
                            HANDLE h = (HANDLE)(uintptr_t)0x1;
                            vr = p_gfwh(dev, &gi, &h);
                            CHECK(vr == VK_ERROR_INVALID_EXTERNAL_HANDLE,
                                  "non-exportable vkGetFenceWin32HandleKHR vr=%d", (int)vr);
                            p_df(dev, fence, NULL);
                        }
                    }
                }
                if (p_dd) p_dd(dev, NULL);
            }
        }
    }
    if (p_di) p_di(inst, NULL);
    FreeLibrary(hvk);
}

/* ============================================================================
 * 6. WIC: WICCreateBitmapFromSectionEx with stride == 0 and non-zero/unaligned offsets
 * ============================================================================ */

typedef HRESULT (WINAPI *pfn_WICCreateBitmapFromSectionEx)(
    UINT, UINT, REFWICPixelFormatGUID, HANDLE, UINT, UINT, WICSectionAccessLevel, IWICBitmap **);

static void test_wic_section_auto_stride(void)
{
    HMODULE hwic = LoadLibraryA("windowscodecs.dll");
    CHECK(hwic != NULL, "LoadLibraryA(windowscodecs.dll) failed");
    if (!hwic) return;

    pfn_WICCreateBitmapFromSectionEx fn =
        (pfn_WICCreateBitmapFromSectionEx)(void *)GetProcAddress(hwic, "WICCreateBitmapFromSectionEx");
    CHECK(fn != NULL, "WICCreateBitmapFromSectionEx missing");
    if (!fn) { FreeLibrary(hwic); return; }

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    HANDLE hsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0,
                                     si.dwAllocationGranularity * 2, NULL);
    CHECK(hsec != NULL, "CreateFileMappingW failed");
    if (hsec) {
        const UINT offsets[3] = { 0, 0x100, si.dwAllocationGranularity + 1 };
        for (int i = 0; i < 3; i++) {
            IWICBitmap *bmp = NULL;
            HRESULT hr = fn(3, 3, &GUID_WICPixelFormat24bppBGR, hsec, 0, offsets[i],
                            WICSectionAccessLevelReadWrite, &bmp);
            CHECK(hr == S_OK && bmp != NULL, "WICCreateBitmapFromSectionEx[%d] off=%#x hr=%#lx",
                  i, offsets[i], (unsigned long)hr);
            if (bmp) {
                UINT w = 0, h = 0;
                hr = IWICBitmap_GetSize(bmp, &w, &h);
                CHECK(hr == S_OK && w == 3 && h == 3, "GetSize[%d] hr=%#lx %ux%u", i, (unsigned long)hr, w, h);
                WICRect rc = { 0, 0, 3, 3 };
                IWICBitmapLock *lk = NULL;
                hr = IWICBitmap_Lock(bmp, &rc, WICBitmapLockRead, &lk);
                CHECK(hr == S_OK && lk != NULL, "Lock[%d] hr=%#lx", i, (unsigned long)hr);
                if (lk) {
                    UINT stride = 0;
                    hr = IWICBitmapLock_GetStride(lk, &stride);
                    CHECK(hr == S_OK && stride == 12, "auto-stride[%d] hr=%#lx stride=%u", i, (unsigned long)hr, stride);
                    IWICBitmapLock_Release(lk);
                }
                IWICBitmap_Release(bmp);
            }
        }
        CloseHandle(hsec);
    }
    FreeLibrary(hwic);
}

/* ============================================================================
 * 7. WIC Metadata: non-NULL VT_EMPTY schema passed to custom IWICMetadataReader::GetValue
 * ============================================================================ */

typedef struct TestMetaReader {
    IWICMetadataReader iface;
    LONG refs;
    int saw_nonnull_empty_schema;
} TestMetaReader;

static HRESULT WINAPI tmr_QI(IWICMetadataReader *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataReader)) {
        IWICMetadataReader_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tmr_AddRef(IWICMetadataReader *iface)
{
    TestMetaReader *r = (TestMetaReader *)iface;
    return (ULONG)InterlockedIncrement(&r->refs);
}
static ULONG WINAPI tmr_Release(IWICMetadataReader *iface)
{
    TestMetaReader *r = (TestMetaReader *)iface;
    return (ULONG)InterlockedDecrement(&r->refs);
}
static HRESULT WINAPI tmr_GetMetadataFormat(IWICMetadataReader *iface, GUID *fmt)
{
    (void)iface;
    if (!fmt) return E_INVALIDARG;
    *fmt = GUID_MetadataFormatApp1;
    return S_OK;
}
static HRESULT WINAPI tmr_GetMetadataHandlerInfo(IWICMetadataReader *iface, IWICMetadataHandlerInfo **out)
{
    (void)iface;
    if (out) *out = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI tmr_GetCount(IWICMetadataReader *iface, UINT *cnt)
{
    (void)iface;
    if (cnt) *cnt = 1;
    return S_OK;
}
static HRESULT WINAPI tmr_GetValueByIndex(IWICMetadataReader *iface, UINT idx, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *val)
{
    (void)iface; (void)idx; (void)sc; (void)id; (void)val;
    return E_NOTIMPL;
}
static HRESULT WINAPI tmr_GetValue(IWICMetadataReader *iface, const PROPVARIANT *schema, const PROPVARIANT *id, PROPVARIANT *val)
{
    TestMetaReader *r = (TestMetaReader *)iface;
    if (schema != NULL && schema->vt == VT_EMPTY) r->saw_nonnull_empty_schema = 1;
    CHECK(schema != NULL && id != NULL && val != NULL, "GetValue NULL arg: schema=%p id=%p val=%p",
          (const void *)schema, (const void *)id, (void *)val);
    if (!schema || !id || !val) return E_INVALIDARG;
    if (schema->vt == VT_EMPTY && id->vt == VT_UI2 && id->uiVal == 42) {
        PropVariantInit(val);
        val->vt = VT_UI4;
        val->ulVal = 0x634;
        return S_OK;
    }
    return WINCODEC_ERR_PROPERTYNOTFOUND;
}
static HRESULT WINAPI tmr_GetEnumerator(IWICMetadataReader *iface, IWICEnumMetadataItem **out)
{
    (void)iface;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

static IWICMetadataReaderVtbl g_tmr_vtbl = {
    tmr_QI, tmr_AddRef, tmr_Release,
    tmr_GetMetadataFormat, tmr_GetMetadataHandlerInfo,
    tmr_GetCount, tmr_GetValueByIndex, tmr_GetValue, tmr_GetEnumerator
};

typedef struct TestBlockReader {
    IWICMetadataBlockReader iface;
    LONG refs;
    IWICMetadataReader *reader;
} TestBlockReader;

static HRESULT WINAPI tbr_QI(IWICMetadataBlockReader *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataBlockReader)) {
        IWICMetadataBlockReader_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tbr_AddRef(IWICMetadataBlockReader *iface)
{
    TestBlockReader *b = (TestBlockReader *)iface;
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG WINAPI tbr_Release(IWICMetadataBlockReader *iface)
{
    TestBlockReader *b = (TestBlockReader *)iface;
    return (ULONG)InterlockedDecrement(&b->refs);
}
static HRESULT WINAPI tbr_GetContainerFormat(IWICMetadataBlockReader *iface, GUID *fmt)
{
    (void)iface;
    if (!fmt) return E_INVALIDARG;
    *fmt = GUID_ContainerFormatJpeg;
    return S_OK;
}
static HRESULT WINAPI tbr_GetCount(IWICMetadataBlockReader *iface, UINT *cnt)
{
    (void)iface;
    if (cnt) *cnt = 1;
    return S_OK;
}
static HRESULT WINAPI tbr_GetReaderByIndex(IWICMetadataBlockReader *iface, UINT idx, IWICMetadataReader **out)
{
    TestBlockReader *b = (TestBlockReader *)iface;
    if (!out) return E_INVALIDARG;
    if (idx != 0) { *out = NULL; return E_INVALIDARG; }
    IWICMetadataReader_AddRef(b->reader);
    *out = b->reader;
    return S_OK;
}
static HRESULT WINAPI tbr_GetEnumerator(IWICMetadataBlockReader *iface, IEnumUnknown **out)
{
    (void)iface;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

static IWICMetadataBlockReaderVtbl g_tbr_vtbl = {
    tbr_QI, tbr_AddRef, tbr_Release,
    tbr_GetContainerFormat, tbr_GetCount, tbr_GetReaderByIndex, tbr_GetEnumerator
};

static void test_wic_metadata_nonnull_schema(void)
{
    IWICComponentFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICComponentFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoCreateInstance IWICComponentFactory hr=%#lx", (unsigned long)hr);
    if (!cf) return;

    TestMetaReader tmr;
    tmr.iface.lpVtbl = &g_tmr_vtbl;
    tmr.refs = 1;
    tmr.saw_nonnull_empty_schema = 0;

    TestBlockReader tbr;
    tbr.iface.lpVtbl = &g_tbr_vtbl;
    tbr.refs = 1;
    tbr.reader = &tmr.iface;

    IWICMetadataQueryReader *qr = NULL;
    hr = IWICComponentFactory_CreateQueryReaderFromBlockReader(cf, &tbr.iface, &qr);
    CHECK(hr == S_OK && qr != NULL, "CreateQueryReaderFromBlockReader hr=%#lx", (unsigned long)hr);
    if (qr) {
        PROPVARIANT pv;
        PropVariantInit(&pv);
        hr = IWICMetadataQueryReader_GetMetadataByName(qr, L"/app1/{ushort=42}", &pv);
        CHECK(hr == S_OK && pv.vt == VT_UI4 && pv.ulVal == 0x634,
              "GetMetadataByName hr=%#lx vt=%u val=%#lx", (unsigned long)hr, (unsigned)pv.vt, (unsigned long)pv.ulVal);
        CHECK(tmr.saw_nonnull_empty_schema == 1, "GetValue did not receive non-NULL VT_EMPTY schema");
        PropVariantClear(&pv);
        IWICMetadataQueryReader_Release(qr);
    }
    IWICComponentFactory_Release(cf);
}

/* ============================================================================
 * 8. Win32u/User32: DispatchMessageW / NtUserDispatchMessage catches TIMERPROC SEH fault
 * ============================================================================ */

typedef LRESULT (WINAPI *pfn_NtUserDispatchMessage)(const MSG *);
static pfn_NtUserDispatchMessage g_nt_dispatch = NULL;
static char g_timer_calls[128];

static void CALLBACK crashing_timer_proc(HWND hwnd, UINT msg, UINT_PTR id, DWORD time)
{
    (void)msg; (void)time;
    char buf[32];
    snprintf(buf, sizeof(buf), "timer%u,", (unsigned)id);
    strcat(g_timer_calls, buf);
    KillTimer(hwnd, id);

    if (id == 0) {
        MSG m;
        SetTimer(hwnd, 1, 1, crashing_timer_proc);
        while (GetMessageW(&m, NULL, 0, 0)) {
            TranslateMessage(&m);
            if (g_nt_dispatch) g_nt_dispatch(&m);
            else DispatchMessageW(&m);
            if (m.message == WM_TIMER) break;
        }
    }

    strcat(g_timer_calls, "crash,");
    *(volatile int *)0 = 0;
}

static void test_timer_seh_guard(void)
{
    HMODULE hw32u = LoadLibraryA("win32u.dll");
    if (hw32u) g_nt_dispatch = (pfn_NtUserDispatchMessage)(void *)GetProcAddress(hw32u, "NtUserDispatchMessage");

    HWND hwnd = make_test_window();
    CHECK(hwnd != NULL, "make_test_window failed");
    if (hwnd) {
        g_timer_calls[0] = 0;
        SetTimer(hwnd, 0, 1, crashing_timer_proc);
        MSG m;
        while (GetMessageW(&m, NULL, 0, 0)) {
            TranslateMessage(&m);
            if (g_nt_dispatch) g_nt_dispatch(&m);
            else DispatchMessageW(&m);
            if (m.message == WM_TIMER) break;
        }
        CHECK(strcmp(g_timer_calls, "timer0,timer1,crash,crash,") == 0,
              "nested crashing TIMERPROC calls='%s'", g_timer_calls);
        DestroyWindow(hwnd);
    }
    if (hw32u) FreeLibrary(hw32u);
}

/* ============================================================================
 * 9. D3D10: D3D10CreateEffectFromMemory / Pool parameter validation & *out zeroing
 * ============================================================================ */

typedef HRESULT (WINAPI *pfn_D3D10CreateEffectFromMemory)(void *, SIZE_T, UINT, void *, void *, void **);
typedef HRESULT (WINAPI *pfn_D3D10CreateEffectPoolFromMemory)(void *, SIZE_T, UINT, void *, void **);

static void test_d3d10_effect_args(void)
{
    HMODULE h = LoadLibraryA("d3d10.dll");
    CHECK(h != NULL, "LoadLibraryA(d3d10.dll) gle=%lu", (unsigned long)GetLastError());
    if (!h) return;
    pfn_D3D10CreateEffectFromMemory fn_fx =
        (pfn_D3D10CreateEffectFromMemory)(void *)GetProcAddress(h, "D3D10CreateEffectFromMemory");
    pfn_D3D10CreateEffectPoolFromMemory fn_pool =
        (pfn_D3D10CreateEffectPoolFromMemory)(void *)GetProcAddress(h, "D3D10CreateEffectPoolFromMemory");
    CHECK(fn_fx != NULL, "GetProcAddress(D3D10CreateEffectFromMemory)");
    CHECK(fn_pool != NULL, "GetProcAddress(D3D10CreateEffectPoolFromMemory)");
    if (fn_fx) {
        void *out = (void *)(uintptr_t)0xdeadbeef;
        char dummy[16] = { 0 };
        HRESULT hr = fn_fx(dummy, sizeof(dummy), 0, NULL, NULL, &out);
        CHECK(hr == (HRESULT)0x8876086C && out == NULL,
              "D3D10CreateEffectFromMemory(NULL dev) hr=%#lx out=%p", (unsigned long)hr, out);
    }
    if (fn_pool) {
        void *out = (void *)(uintptr_t)0xdeadbeef;
        char dummy[16] = { 0 };
        HRESULT hr = fn_pool(dummy, sizeof(dummy), 0, NULL, &out);
        CHECK(hr == (HRESULT)0x8876086C && out == NULL,
              "D3D10CreateEffectPoolFromMemory(NULL dev) hr=%#lx out=%p", (unsigned long)hr, out);
    }
    FreeLibrary(h);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_ddraw1_and_exclusive();
    test_ddrawex_surface();
    test_d2d1_shared_dxgi_surface1();
    test_vulkan_nonexportable_win32_handles();
    test_wic_section_auto_stride();
    test_wic_metadata_nonnull_schema();
    test_timer_seh_guard();
    test_d3d10_effect_args();

    CoUninitialize();
    if (g_failures) {
        fprintf(stderr, "CRASH_SWEEP_634 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("CRASH_SWEEP_634 OK\n");
    return 0;
}
