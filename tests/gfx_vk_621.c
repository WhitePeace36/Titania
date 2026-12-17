/*
 * Regression tests for Wave 621: graphics / D2D1 / D3DRM / DDrawEx / D3D10 / Vulkan / DXCore
 * conformance crash fixes:
 *   1. d2d1: ID2D1GdiInteropRenderTarget (GetDC/ReleaseDC, COPY/CLEAR, error codes)
 *   2. d3drm: IDirect3DRMMeshBuilder::Load (text + binary X-file, normals, materials -> CreateMesh groups),
 *             IDirect3DRM::Load (Frame/Mesh multi-group materials), IDirect3DRMFrame::Load
 *   3. ddrawex: IDirectDraw3 QI on ddrawex DirectDraw (CreateSurface, GetSurfaceFromDC) vs E_NOINTERFACE on plain ddraw
 *   4. d3d10: D3D10CreateStateBlock + ID3D10StateBlock (Capture, Apply, ReleaseAllDeviceObjects, GetDevice, error codes)
 *   5. d3d10_1 / d3d10: D3D10CompileEffectFromMemory (fx_4_0 compile success, error handling, invalid args)
 *   6. vulkan-1: vkCreateWin32SurfaceKHR with hwnd == NULL -> headless surface, SurfaceFormats OK, Caps SURFACE_LOST
 *   7. d3d12 / vulkan-1 / dxcore: Vulkan physical device LUID valid and matches DXCore adapter LUID
 */
#define COBJMACROS
#define INITGUID
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <objbase.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vulkan/vulkan.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ============================================================================
 * 1. D2D1: ID2D1GdiInteropRenderTarget
 * ============================================================================ */

DEFINE_GUID(T_IID_ID2D1Factory,                 0x06152247, 0x6f50, 0x465a, 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07);
DEFINE_GUID(T_IID_ID2D1RenderTarget,            0x2cd90694, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
DEFINE_GUID(T_IID_ID2D1DCRenderTarget,          0x1c51bc64, 0xde61, 0x46fd, 0x98, 0x99, 0x63, 0xa5, 0xd8, 0xf0, 0x39, 0x50);
DEFINE_GUID(T_IID_ID2D1HwndRenderTarget,        0x2cd90698, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
DEFINE_GUID(T_IID_ID2D1GdiInteropRenderTarget,  0xe0db51c3, 0x6f77, 0x4bae, 0xb3, 0xd5, 0xe4, 0x75, 0x09, 0xb3, 0x58, 0x38);

#define T_D2DERR_WRONG_STATE              ((HRESULT)0x88990001)
#define T_D2DERR_TARGET_NOT_GDI_COMPAT    ((HRESULT)0x8899001A)
#define T_D2D1_DC_INIT_COPY               0u
#define T_D2D1_DC_INIT_CLEAR              1u
#define T_D2D1_RT_USAGE_NONE              0u
#define T_D2D1_RT_USAGE_GDI_COMPATIBLE    2u

typedef struct { UINT32 format; UINT32 alphaMode; } T_D2D1_PIXEL_FORMAT;
typedef struct { UINT32 type; T_D2D1_PIXEL_FORMAT pixelFormat; float dpiX, dpiY; UINT32 usage, minLevel; } T_D2D1_RT_PROPS;
typedef struct { UINT32 width, height; } T_D2D1_SIZE_U;
typedef struct { HWND hwnd; T_D2D1_SIZE_U pixelSize; UINT32 presentOptions; } T_D2D1_HWND_RT_PROPS;

typedef struct T_GdiInterop T_GdiInterop;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_GdiInterop *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_GdiInterop *);
    ULONG   (WINAPI *Release)(T_GdiInterop *);
    HRESULT (WINAPI *GetDC)(T_GdiInterop *, UINT32, HDC *);
    HRESULT (WINAPI *ReleaseDC)(T_GdiInterop *, const RECT *);
} T_GdiInteropVtbl;
struct T_GdiInterop { T_GdiInteropVtbl *vtbl; };

/* vtable slot helpers for ID2D1Factory / ID2D1RenderTarget / ID2D1DCRenderTarget */
static HRESULT d2d_create_dc_rt(void *fac, const T_D2D1_RT_PROPS *p, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, const T_D2D1_RT_PROPS *, void **);
    return ((fn_t *)(*(void ***)fac))[16](fac, p, out);
}
static HRESULT d2d_create_hwnd_rt(void *fac, const T_D2D1_RT_PROPS *p, const T_D2D1_HWND_RT_PROPS *hp, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, const T_D2D1_RT_PROPS *, const T_D2D1_HWND_RT_PROPS *, void **);
    return ((fn_t *)(*(void ***)fac))[14](fac, p, hp, out);
}
static void d2d_rt_begin(void *rt)
{
    typedef void (WINAPI *fn_t)(void *);
    ((fn_t *)(*(void ***)rt))[48](rt);
}
static HRESULT d2d_rt_end(void *rt, UINT64 *t1, UINT64 *t2)
{
    typedef HRESULT (WINAPI *fn_t)(void *, UINT64 *, UINT64 *);
    return ((fn_t *)(*(void ***)rt))[49](rt, t1, t2);
}
static HRESULT d2d_dcrt_bind(void *rt, HDC dc, const RECT *rc)
{
    typedef HRESULT (WINAPI *fn_t)(void *, HDC, const RECT *);
    return ((fn_t *)(*(void ***)rt))[57](rt, dc, rc);
}

static void test_d2d1_gdi_interop(void)
{
    HMODULE mod = LoadLibraryA("d2d1.dll");
    CHECK(mod != NULL, "LoadLibrary(d2d1.dll) failed");
    if (!mod) return;

    typedef HRESULT (WINAPI *create_fac_t)(UINT32, REFIID, const void *, void **);
    create_fac_t pCreateFactory = (create_fac_t)(void *)GetProcAddress(mod, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "GetProcAddress(D2D1CreateFactory) failed");
    if (!pCreateFactory) return;

    IUnknown *fac = NULL;
    HRESULT hr = pCreateFactory(0, &T_IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    T_D2D1_RT_PROPS props;
    memset(&props, 0, sizeof(props));
    props.pixelFormat.format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    props.pixelFormat.alphaMode = 1; /* PREMULTIPLIED */
    props.dpiX = 96.0f;
    props.dpiY = 96.0f;
    props.usage = T_D2D1_RT_USAGE_NONE;

    IUnknown *dcrt = NULL;
    hr = d2d_create_dc_rt(fac, &props, (void **)&dcrt);
    if (FAILED(hr) || !dcrt) {
        printf("[skip] d2d1 GPU render target unavailable (hr=%#lx, likely no DXVK)\n", (unsigned long)hr);
        IUnknown_Release(fac);
        return;
    }

    T_GdiInterop *interop = NULL;
    hr = IUnknown_QueryInterface(dcrt, &T_IID_ID2D1GdiInteropRenderTarget, (void **)&interop);
    CHECK(hr == S_OK && interop != NULL, "QI(ID2D1GdiInteropRenderTarget) on DCRT hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && interop) {
        /* Round-trip QI back to ID2D1RenderTarget and ID2D1DCRenderTarget */
        IUnknown *rt2 = NULL;
        hr = interop->vtbl->QueryInterface(interop, &T_IID_ID2D1RenderTarget, (void **)&rt2);
        CHECK(hr == S_OK && rt2 == dcrt, "interop->QI(RT) hr=%#lx rt2=%p dcrt=%p", (unsigned long)hr, rt2, dcrt);
        if (rt2) IUnknown_Release(rt2);
        rt2 = NULL;
        hr = interop->vtbl->QueryInterface(interop, &T_IID_ID2D1DCRenderTarget, (void **)&rt2);
        CHECK(hr == S_OK && rt2 == dcrt, "interop->QI(DCRT) hr=%#lx", (unsigned long)hr);
        if (rt2) IUnknown_Release(rt2);

        /* Error codes: NULL out-ptr, invalid mode, unbound DC target */
        hr = interop->vtbl->GetDC(interop, T_D2D1_DC_INIT_COPY, NULL);
        CHECK(hr == E_POINTER, "GetDC(NULL) hr=%#lx expected E_POINTER", (unsigned long)hr);

        HDC hdc = (HDC)(uintptr_t)0xdeadbeef;
        hr = interop->vtbl->GetDC(interop, 99u, &hdc);
        CHECK(hr == E_INVALIDARG && hdc == NULL, "GetDC(bad mode) hr=%#lx hdc=%p", (unsigned long)hr, hdc);

        d2d_rt_begin(dcrt);
        hdc = (HDC)(uintptr_t)0xdeadbeef;
        hr = interop->vtbl->GetDC(interop, T_D2D1_DC_INIT_COPY, &hdc);
        CHECK(hr == T_D2DERR_WRONG_STATE && hdc == NULL, "GetDC(unbound DCRT) hr=%#lx hdc=%p", (unsigned long)hr, hdc);
        hr = d2d_rt_end(dcrt, NULL, NULL);
        CHECK(hr == T_D2DERR_WRONG_STATE, "EndDraw(unbound DCRT) hr=%#lx", (unsigned long)hr);

        /* Bind a real memory DC + DIB and test COPY, CLEAR, double GetDC, double ReleaseDC */
        HDC memdc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(bmi.bmiHeader);
        bmi.bmiHeader.biWidth = 16;
        bmi.bmiHeader.biHeight = -16;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        void *bits = NULL;
        HBITMAP dib = CreateDIBSection(memdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        HGDIOBJ oldb = SelectObject(memdc, dib);
        RECT rc = { 0, 0, 16, 16 };
        hr = d2d_dcrt_bind(dcrt, memdc, &rc);
        CHECK(hr == S_OK, "BindDC hr=%#lx", (unsigned long)hr);

        /* Outside BeginDraw -> WRONG_STATE */
        hdc = (HDC)(uintptr_t)0xdeadbeef;
        hr = interop->vtbl->GetDC(interop, T_D2D1_DC_INIT_COPY, &hdc);
        CHECK(hr == T_D2DERR_WRONG_STATE && hdc == NULL, "GetDC(before BeginDraw) hr=%#lx", (unsigned long)hr);

        /* Inside BeginDraw -> COPY succeeds, second GetDC fails, ReleaseDC succeeds, second fails */
        d2d_rt_begin(dcrt);
        hdc = NULL;
        hr = interop->vtbl->GetDC(interop, T_D2D1_DC_INIT_COPY, &hdc);
        CHECK(hr == S_OK && hdc != NULL, "GetDC(COPY) hr=%#lx hdc=%p", (unsigned long)hr, hdc);
        HDC hdc2 = (HDC)(uintptr_t)0xdeadbeef;
        hr = interop->vtbl->GetDC(interop, T_D2D1_DC_INIT_COPY, &hdc2);
        CHECK(hr == T_D2DERR_WRONG_STATE && hdc2 == NULL, "GetDC(nested) hr=%#lx", (unsigned long)hr);
        hr = interop->vtbl->ReleaseDC(interop, NULL);
        CHECK(hr == S_OK, "ReleaseDC(NULL) hr=%#lx", (unsigned long)hr);
        hr = interop->vtbl->ReleaseDC(interop, NULL);
        CHECK(hr == T_D2DERR_WRONG_STATE, "ReleaseDC(twice) hr=%#lx", (unsigned long)hr);

        /* CLEAR + partial update rect */
        hdc = NULL;
        hr = interop->vtbl->GetDC(interop, T_D2D1_DC_INIT_CLEAR, &hdc);
        CHECK(hr == S_OK && hdc != NULL, "GetDC(CLEAR) hr=%#lx", (unsigned long)hr);
        RECT upd = { 2, 2, 10, 10 };
        hr = interop->vtbl->ReleaseDC(interop, &upd);
        CHECK(hr == S_OK, "ReleaseDC(rect) hr=%#lx", (unsigned long)hr);
        hr = d2d_rt_end(dcrt, NULL, NULL);
        CHECK(hr == S_OK, "EndDraw(DCRT) hr=%#lx", (unsigned long)hr);

        SelectObject(memdc, oldb);
        DeleteObject(dib);
        DeleteDC(memdc);
        interop->vtbl->Release(interop);
    }
    IUnknown_Release(dcrt);

    /* Non-GDI-compatible vs GDI-compatible HWND render target */
    HWND hwnd = CreateWindowA("STATIC", "d2d621", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    if (hwnd) {
        T_D2D1_HWND_RT_PROPS hp = { hwnd, { 32, 32 }, 0 };
        IUnknown *hrt = NULL;
        props.usage = T_D2D1_RT_USAGE_NONE;
        hr = d2d_create_hwnd_rt(fac, &props, &hp, (void **)&hrt);
        if (SUCCEEDED(hr) && hrt) {
            interop = NULL;
            hr = IUnknown_QueryInterface(hrt, &T_IID_ID2D1GdiInteropRenderTarget, (void **)&interop);
            CHECK(hr == S_OK && interop != NULL, "HwndRT QI(GdiInterop) hr=%#lx", (unsigned long)hr);
            if (interop) {
                d2d_rt_begin(hrt);
                HDC hdc = (HDC)(uintptr_t)0xdeadbeef;
                hr = interop->vtbl->GetDC(interop, T_D2D1_DC_INIT_COPY, &hdc);
                CHECK(hr == T_D2DERR_TARGET_NOT_GDI_COMPAT && hdc == NULL,
                      "non-GDI HwndRT GetDC hr=%#lx", (unsigned long)hr);
                hr = d2d_rt_end(hrt, NULL, NULL);
                CHECK(hr == S_OK, "non-GDI HwndRT EndDraw hr=%#lx", (unsigned long)hr);
                interop->vtbl->Release(interop);
            }
            IUnknown_Release(hrt);
        }

        hrt = NULL;
        props.usage = T_D2D1_RT_USAGE_GDI_COMPATIBLE;
        hr = d2d_create_hwnd_rt(fac, &props, &hp, (void **)&hrt);
        if (SUCCEEDED(hr) && hrt) {
            interop = NULL;
            hr = IUnknown_QueryInterface(hrt, &T_IID_ID2D1GdiInteropRenderTarget, (void **)&interop);
            CHECK(hr == S_OK && interop != NULL, "GDI HwndRT QI(GdiInterop) hr=%#lx", (unsigned long)hr);
            if (interop) {
                d2d_rt_begin(hrt);
                HDC hdc = NULL;
                hr = interop->vtbl->GetDC(interop, T_D2D1_DC_INIT_COPY, &hdc);
                CHECK(hr == S_OK && hdc != NULL, "GDI HwndRT GetDC hr=%#lx", (unsigned long)hr);
                hr = interop->vtbl->ReleaseDC(interop, NULL);
                CHECK(hr == S_OK, "GDI HwndRT ReleaseDC hr=%#lx", (unsigned long)hr);
                hr = d2d_rt_end(hrt, NULL, NULL);
                CHECK(hr == S_OK, "GDI HwndRT EndDraw hr=%#lx", (unsigned long)hr);
                /* M1: Resize must preserve GDI_COMPATIBLE */
                typedef HRESULT (WINAPI *resize_t)(void *, const T_D2D1_SIZE_U *);
                T_D2D1_SIZE_U newsz = { 48, 48 };
                hr = ((resize_t *)(*(void ***)hrt))[58](hrt, &newsz);
                CHECK(hr == S_OK, "GDI HwndRT Resize hr=%#lx", (unsigned long)hr);
                d2d_rt_begin(hrt);
                hdc = NULL;
                hr = interop->vtbl->GetDC(interop, T_D2D1_DC_INIT_COPY, &hdc);
                CHECK(hr == S_OK && hdc != NULL, "GDI HwndRT GetDC after Resize hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) CHECK(interop->vtbl->ReleaseDC(interop, NULL) == S_OK, "ReleaseDC after Resize");
                CHECK(d2d_rt_end(hrt, NULL, NULL) == S_OK, "EndDraw after Resize");
                interop->vtbl->Release(interop);
            }
            IUnknown_Release(hrt);
        }
        DestroyWindow(hwnd);
    }

    IUnknown_Release(fac);
}

/* ============================================================================
 * 2. D3DRM: IDirect3DRMMeshBuilder::Load, IDirect3DRM::Load, IDirect3DRMFrame::Load
 * ============================================================================ */

DEFINE_GUID(T_IID_IDirect3DRMFrame,       0xeb16cb03, 0xd271, 0x11ce, 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1);
DEFINE_GUID(T_IID_IDirect3DRMMeshBuilder, 0xa3a80d02, 0x6e12, 0x11cf, 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1);

#define T_D3DRM_OK           ((HRESULT)0)
#define T_D3DRMERR_NOTFOUND  ((HRESULT)(0x88760000u | 785u))
#define T_D3DRMERR_BADFILE   ((HRESULT)(0x88760000u | 788u))
#define T_D3DRMERR_BADVALUE  ((HRESULT)(0x88760000u | 790u))
#define T_D3DRMLOAD_MEMORY   0x002u

typedef struct { float x, y, z; } T_D3DVEC;
typedef struct { void *lpMemory; DWORD dSize; } T_D3DRMLOADMEM;

static IUnknown *g_loaded_mb = NULL;
static int g_load_cb_count = 0;

static void __cdecl frame_load_cb(IUnknown *obj, const GUID *guid, void *arg)
{
    CHECK(obj != NULL && guid != NULL && arg == (void *)(uintptr_t)0xdeadbeef,
          "frame_load_cb args bad");
    g_load_cb_count++;
    if (guid && IsEqualGUID(guid, &T_IID_IDirect3DRMFrame)) {
        /* IDirect3DRMFrame::GetVisuals (slot 32) */
        typedef HRESULT (WINAPI *get_vis_t)(void *, void **);
        IUnknown *arr = NULL;
        HRESULT hr = ((get_vis_t *)(*(void ***)obj))[32](obj, (void **)&arr);
        CHECK(hr == T_D3DRM_OK && arr != NULL, "Frame::GetVisuals hr=%#lx", (unsigned long)hr);
        if (arr) {
            typedef DWORD (WINAPI *get_sz_t)(void *);
            typedef HRESULT (WINAPI *get_el_t)(void *, DWORD, IUnknown **);
            DWORD sz = ((get_sz_t *)(*(void ***)arr))[3](arr);
            CHECK(sz == 1, "VisualArray size=%lu expected 1", (unsigned long)sz);
            IUnknown *vis = NULL;
            if (sz >= 1) {
                hr = ((get_el_t *)(*(void ***)arr))[4](arr, 0, &vis);
                if (SUCCEEDED(hr) && vis) {
                    IUnknown_QueryInterface(vis, &T_IID_IDirect3DRMMeshBuilder, (void **)&g_loaded_mb);
                    IUnknown_Release(vis);
                }
            }
            IUnknown_Release(arr);
        }
    }
}

/* Helpers for D3DRM vtable calls */
static HRESULT d3drm_create_mb(void *rm, void **out) { typedef HRESULT (WINAPI *f)(void *, void **); return ((f *)(*(void ***)rm))[6](rm, out); }
static HRESULT d3drm_create_frame(void *rm, void *parent, void **out) { typedef HRESULT (WINAPI *f)(void *, void *, void **); return ((f *)(*(void ***)rm))[4](rm, parent, out); }
static HRESULT d3drm_load(void *rm, void *src, void *oid, const GUID **iids, DWORD ni, DWORD fl, void *lcb, void *la, void *tcb, void *ta, void *pf)
{ typedef HRESULT (WINAPI *f)(void *, void *, void *, const GUID **, DWORD, DWORD, void *, void *, void *, void *, void *); return ((f *)(*(void ***)rm))[33](rm, src, oid, iids, ni, fl, lcb, la, tcb, ta, pf); }
static HRESULT obj_get_name(void *o, DWORD *sz, char *buf) { typedef HRESULT (WINAPI *f)(void *, DWORD *, char *); return ((f *)(*(void ***)o))[9](o, sz, buf); }
static HRESULT mb_load(void *mb, void *src, void *oid, DWORD fl, void *cb, void *ctx) { typedef HRESULT (WINAPI *f)(void *, void *, void *, DWORD, void *, void *); return ((f *)(*(void ***)mb))[11](mb, src, oid, fl, cb, ctx); }
static HRESULT mb_get_verts(void *mb, DWORD *vc, T_D3DVEC *v, DWORD *nc, T_D3DVEC *n, DWORD *fsz, DWORD *fd) { typedef HRESULT (WINAPI *f)(void *, DWORD *, T_D3DVEC *, DWORD *, T_D3DVEC *, DWORD *, DWORD *); return ((f *)(*(void ***)mb))[38](mb, vc, v, nc, n, fsz, fd); }
static HRESULT mb_get_uv(void *mb, DWORD i, float *u, float *v) { typedef HRESULT (WINAPI *f)(void *, DWORD, float *, float *); return ((f *)(*(void ***)mb))[39](mb, i, u, v); }
static int mb_get_fcount(void *mb) { typedef int (WINAPI *f)(void *); return ((f *)(*(void ***)mb))[45](mb); }
static int mb_get_vcount(void *mb) { typedef int (WINAPI *f)(void *); return ((f *)(*(void ***)mb))[46](mb); }
static HRESULT mb_create_mesh(void *mb, void **out) { typedef HRESULT (WINAPI *f)(void *, void **); return ((f *)(*(void ***)mb))[48](mb, out); }
static unsigned mesh_group_count(void *m) { typedef unsigned (WINAPI *f)(void *); return ((f *)(*(void ***)m))[22](m); }
static HRESULT mesh_get_group(void *m, LONG id, unsigned *vc, unsigned *fc, unsigned *vpf, DWORD *fdsz, unsigned *fd) { typedef HRESULT (WINAPI *f)(void *, LONG, unsigned *, unsigned *, unsigned *, DWORD *, unsigned *); return ((f *)(*(void ***)m))[23](m, id, vc, fc, vpf, fdsz, fd); }
static DWORD mesh_group_color(void *m, LONG id) { typedef DWORD (WINAPI *f)(void *, LONG); return ((f *)(*(void ***)m))[25](m, id); }
static HRESULT mesh_group_mat(void *m, LONG id, void **out) { typedef HRESULT (WINAPI *f)(void *, LONG, void **); return ((f *)(*(void ***)m))[28](m, id, out); }
static HRESULT mesh_group_tex(void *m, LONG id, void **out) { typedef HRESULT (WINAPI *f)(void *, LONG, void **); return ((f *)(*(void ***)m))[29](m, id, out); }
static float mat_get_power(void *m) { typedef float (WINAPI *f)(void *); return ((f *)(*(void ***)m))[14](m); }
static HRESULT mat_get_spec(void *m, float *r, float *g, float *b) { typedef HRESULT (WINAPI *f)(void *, float *, float *, float *); return ((f *)(*(void ***)m))[15](m, r, g, b); }
static HRESULT mat_get_emis(void *m, float *r, float *g, float *b) { typedef HRESULT (WINAPI *f)(void *, float *, float *, float *); return ((f *)(*(void ***)m))[16](m, r, g, b); }
static HRESULT frame_load(void *fr, void *src, void *oid, DWORD fl, void *cb, void *ctx) { typedef HRESULT (WINAPI *f)(void *, void *, void *, DWORD, void *, void *); return ((f *)(*(void ***)fr))[35](fr, src, oid, fl, cb, ctx); }

static void put_u16(BYTE **p, uint16_t v) { memcpy(*p, &v, 2); *p += 2; }
static void put_u32(BYTE **p, uint32_t v) { memcpy(*p, &v, 4); *p += 4; }
static void put_f32(BYTE **p, float v) { memcpy(*p, &v, 4); *p += 4; }
static void put_name(BYTE **p, const char *s)
{
    uint32_t n = (uint32_t)strlen(s);
    put_u16(p, 1); put_u32(p, n); memcpy(*p, s, n); *p += n;
}

static void test_d3drm_load(void)
{
    HMODULE mod = LoadLibraryA("d3drm.dll");
    CHECK(mod != NULL, "LoadLibrary(d3drm.dll) failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *create_t)(void **);
    create_t pCreate = (create_t)(void *)GetProcAddress(mod, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "GetProcAddress(Direct3DRMCreate) failed");
    if (!pCreate) return;

    IUnknown *rm = NULL;
    HRESULT hr = pCreate((void **)&rm);
    CHECK(hr == T_D3DRM_OK && rm != NULL, "Direct3DRMCreate hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !rm) return;

    IUnknown *mb = NULL;
    hr = d3drm_create_mb(rm, (void **)&mb);
    CHECK(hr == T_D3DRM_OK && mb != NULL, "CreateMeshBuilder hr=%#lx", (unsigned long)hr);
    if (!mb) { IUnknown_Release(rm); return; }

    /* Error cases */
    static char data_bad_ver[] = "xof 0302txt 0064\nHeader Object { 1; 2; 3; }\n";
    static char data_no_mesh[] = "xof 0302txt 0064\nHeader Object { 1; 0; 1; }\n";
    static char data_ok[] =
        "xof 0302txt 0064\nHeader Object { 1; 0; 1; }\n"
        "Mesh Object {\n"
        " 4;\n 1.0; 0.0; 0.0;,\n 0.0; 1.0; 0.0;,\n 0.0; 0.0; 1.0;,\n 1.0; 1.0; 1.0;;\n"
        " 3;\n 3; 0, 1, 2;,\n 3; 1, 2, 3;,\n 3; 3, 1, 2;;\n}\n";
    static char data_full[] =
        "xof 0302txt 0064\nHeader { 1; 0; 1; }\n"
        "Mesh {\n"
        " 3;\n 0.1; 0.2; 0.3;,\n 0.4; 0.5; 0.6;,\n 0.7; 0.8; 0.9;;\n"
        " 1;\n 3; 0, 1, 2;;\n"
        " MeshMaterialList {\n  1; 1; 0;\n  Material {\n"
        "   0.0; 1.0; 0.0; 1.0;;\n   30.0;\n   1.0; 0.0; 0.0;;\n   0.5; 0.5; 0.5;;\n"
        "   TextureFileName { \"Texture.bmp\"; }\n  }\n }\n"
        " MeshNormals {\n  3;\n  1.1; 1.2; 1.3;,\n  1.4; 1.5; 1.6;,\n  1.7; 1.8; 1.9;;\n  1; 3; 0, 1, 2;;\n }\n"
        " MeshTextureCoords {\n  3;\n  0.13; 0.17;,\n  0.23; 0.27;,\n  0.33; 0.37;;\n }\n}\n";
    static char data_frame_mats[] =
        "xof 0302txt 0064\nHeader { 1; 0; 1; }\n"
        "Frame {\n Mesh mesh1 {\n  5;\n"
        "  0.1; 0.2; 0.3;,\n  0.4; 0.5; 0.6;,\n  0.7; 0.8; 0.9;,\n  1.1; 1.2; 1.3;,\n  1.4; 1.5; 1.6;;\n"
        "  6;\n  3; 0, 1, 2;,\n  3; 0, 2, 1;,\n  3; 1, 2, 3;,\n  3; 1, 3, 2;,\n  3; 2, 3, 4;,\n  3; 2, 4, 3;;\n"
        "  MeshMaterialList {\n   3; 6; 0, 1, 1, 2, 2, 2;\n"
        "   Material mat1 { 1.0; 0.0; 0.0; 0.1;; 10.0; 0.11; 0.12; 0.13;; 0.14; 0.15; 0.16;; }\n"
        "   Material mat2 { 0.0; 1.0; 0.0; 0.2;; 20.0; 0.21; 0.22; 0.23;; 0.24; 0.25; 0.26;; }\n"
        "   Material mat3 { 0.0; 0.0; 1.0; 0.3;; 30.0; 0.31; 0.32; 0.33;; 0.34; 0.35; 0.36;; }\n"
        "  }\n }\n}\n";

    T_D3DRMLOADMEM mem = { NULL, 0 };
    hr = mb_load(mb, NULL, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "Load(NULL) hr=%#lx", (unsigned long)hr);
    hr = mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "Load(NULL lpMemory) hr=%#lx", (unsigned long)hr);

    mem.lpMemory = data_bad_ver; mem.dSize = (DWORD)strlen(data_bad_ver);
    hr = mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL);
    CHECK(hr == T_D3DRMERR_BADFILE, "Load(bad_ver) hr=%#lx expected BADFILE", (unsigned long)hr);

    mem.lpMemory = data_no_mesh; mem.dSize = (DWORD)strlen(data_no_mesh);
    hr = mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL);
    CHECK(hr == T_D3DRMERR_NOTFOUND, "Load(no_mesh) hr=%#lx expected NOTFOUND", (unsigned long)hr);

    /* H1/H3/L1: NaN count, amplified nfaces count, bad xof version bytes must fail BADFILE cleanly */
    static char data_nan[] = "xof 0302txt 0032 Mesh { 0; +nan; }";
    mem.lpMemory = data_nan; mem.dSize = (DWORD)strlen(data_nan);
    CHECK(mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL) == T_D3DRMERR_BADFILE, "Load(+nan)");
    static char data_amp[] = "xof 0302txt 0032 Mesh { 0; 1048576; }";
    mem.lpMemory = data_amp; mem.dSize = (DWORD)strlen(data_amp);
    CHECK(mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL) == T_D3DRMERR_BADFILE, "Load(1M faces)");
    static char data_badhdr[] = "xof XXXXtxt 0032 Mesh { 0; 0; }";
    mem.lpMemory = data_badhdr; mem.dSize = (DWORD)strlen(data_badhdr);
    CHECK(mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL) == T_D3DRMERR_BADFILE, "Load(bad xof ver)");
    /* H2: binary template token with wraparound string length 0xFFFFFFF0 must reject cleanly */
    BYTE bin_wrap[40];
    memcpy(bin_wrap, "xof 0302bin 0032", 16);
    BYTE *bwp = bin_wrap + 16;
    put_u16(&bwp, 31); put_u16(&bwp, 10); put_u16(&bwp, 1); put_u32(&bwp, 0xFFFFFFF0u); put_u16(&bwp, 11);
    mem.lpMemory = bin_wrap; mem.dSize = (DWORD)(bwp - bin_wrap);
    CHECK(mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL) == T_D3DRMERR_BADFILE, "Load(bin wrap)");

    mem.lpMemory = data_ok; mem.dSize = (DWORD)strlen(data_ok);
    hr = mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL);
    CHECK(hr == T_D3DRM_OK, "Load(data_ok) hr=%#lx", (unsigned long)hr);
    char name[32] = ""; DWORD nsz = sizeof(name);
    CHECK(obj_get_name(mb, &nsz, name) == T_D3DRM_OK && strcmp(name, "Object") == 0, "mb name=%s", name);
    CHECK(mb_get_vcount(mb) == 4 && mb_get_fcount(mb) == 3, "vcount=%d fcount=%d", mb_get_vcount(mb), mb_get_fcount(mb));
    DWORD vc = 0, nc = 0, fsz = 0;
    hr = mb_get_verts(mb, &vc, NULL, &nc, NULL, &fsz, NULL);
    CHECK(hr == T_D3DRM_OK && vc == 4 && nc == 4 && fsz == 22, "get_verts counts %lu/%lu/%lu", (unsigned long)vc, (unsigned long)nc, (unsigned long)fsz);
    T_D3DVEC norms[4];
    hr = mb_get_verts(mb, NULL, NULL, &nc, norms, NULL, NULL);
    CHECK(hr == T_D3DRM_OK && fabsf(norms[0].x - 0.577350f) < 0.001f && fabsf(norms[1].x - (-0.229416f)) < 0.001f,
          "default normals n0=(%.4f,%.4f,%.4f) n1=(%.4f,%.4f,%.4f)",
          norms[0].x, norms[0].y, norms[0].z, norms[1].x, norms[1].y, norms[1].z);
    float u = 1.0f, v = 1.0f;
    CHECK(mb_get_uv(mb, 0, &u, &v) == T_D3DRM_OK && u == 0.0f && v == 0.0f, "default uv");
    CHECK(mb_get_uv(mb, 4, &u, &v) == T_D3DRMERR_BADVALUE, "oob uv");
    /* H5: repeated Load appends consistently across verts/faces/CreateMesh */
    mem.lpMemory = data_ok; mem.dSize = (DWORD)strlen(data_ok);
    CHECK(mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL) == T_D3DRM_OK, "second Load(data_ok)");
    CHECK(mb_get_vcount(mb) == 8 && mb_get_fcount(mb) == 6, "repeat Load v=%d f=%d", mb_get_vcount(mb), mb_get_fcount(mb));
    IUnknown_Release(mb);

    /* M4: MeshMaterialList with nfi == 0 defaults faces to material 0 instead of dropping them */
    static char data_nfi0[] =
        "xof 0302txt 0064\nHeader { 1; 0; 1; }\nMesh {\n"
        " 3;\n 0.0; 0.0; 0.0;,\n 1.0; 0.0; 0.0;,\n 0.0; 1.0; 0.0;;\n"
        " 1;\n 3; 0, 1, 2;;\n"
        " MeshMaterialList { 1; 0; Material { 1.0; 0.0; 0.0; 1.0;; 5.0; 0.0; 0.0; 0.0;; 0.0; 0.0; 0.0;; } }\n}\n";
    mb = NULL;
    if (SUCCEEDED(d3drm_create_mb(rm, (void **)&mb)) && mb) {
        mem.lpMemory = data_nfi0; mem.dSize = (DWORD)strlen(data_nfi0);
        CHECK(mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL) == T_D3DRM_OK, "Load(nfi=0)");
        IUnknown *mesh = NULL;
        CHECK(mb_create_mesh(mb, (void **)&mesh) == T_D3DRM_OK && mesh != NULL && mesh_group_count(mesh) == 1,
              "nfi=0 CreateMesh group_count=%u", mesh ? mesh_group_count(mesh) : 0u);
        if (mesh) IUnknown_Release(mesh);
        IUnknown_Release(mb);
    }

    /* data_full + CreateMesh + GetGroupMaterial */
    mb = NULL;
    hr = d3drm_create_mb(rm, (void **)&mb);
    CHECK(hr == T_D3DRM_OK && mb != NULL, "CreateMeshBuilder 2");
    if (mb) {
        IUnknown *mesh = NULL;
        hr = mb_create_mesh(mb, (void **)&mesh);
        CHECK(hr == T_D3DRM_OK && mesh != NULL && mesh_group_count(mesh) == 0, "empty CreateMesh groups");
        if (mesh) IUnknown_Release(mesh);

        mem.lpMemory = data_full; mem.dSize = (DWORD)strlen(data_full);
        hr = mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL);
        CHECK(hr == T_D3DRM_OK, "Load(data_full) hr=%#lx", (unsigned long)hr);

        T_D3DVEC vv[3], nn[3]; DWORD ff[8];
        vc = 3; nc = 3; fsz = 8;
        CHECK(mb_get_verts(mb, NULL, vv, &nc, nn, &fsz, ff) == T_D3DRMERR_BADVALUE, "GetVertices NULL vc");
        CHECK(mb_get_verts(mb, &vc, vv, NULL, nn, &fsz, ff) == T_D3DRMERR_BADVALUE, "GetVertices NULL nc");
        CHECK(mb_get_verts(mb, &vc, vv, &nc, nn, NULL, ff) == T_D3DRMERR_BADVALUE, "GetVertices NULL fsz");

        mesh = NULL;
        hr = mb_create_mesh(mb, (void **)&mesh);
        CHECK(hr == T_D3DRM_OK && mesh != NULL, "CreateMesh(data_full) hr=%#lx", (unsigned long)hr);
        if (mesh) {
            CHECK(mesh_group_count(mesh) == 1, "group_count=%u", mesh_group_count(mesh));
            unsigned gvc = 0, gfc = 0, gvpf = 0; DWORD gfdsz = 0;
            hr = mesh_get_group(mesh, 0, &gvc, &gfc, &gvpf, &gfdsz, NULL);
            CHECK(hr == T_D3DRM_OK && gvc == 3 && gfc == 1 && gvpf == 3 && gfdsz == 3,
                  "GetGroup(0) %u/%u/%u/%lu", gvc, gfc, gvpf, (unsigned long)gfdsz);
            CHECK(mesh_group_color(mesh, 0) == 0xff00ff00u, "group color=%#lx", (unsigned long)mesh_group_color(mesh, 0));
            IUnknown *tex = (IUnknown *)(uintptr_t)0xdeadbeef;
            hr = mesh_group_tex(mesh, 0, (void **)&tex);
            CHECK(hr == T_D3DRM_OK && tex == NULL, "group tex hr=%#lx tex=%p", (unsigned long)hr, tex);
            IUnknown *mat = (IUnknown *)(uintptr_t)0xdeadbeef;
            hr = mesh_group_mat(mesh, 0, (void **)&mat);
            CHECK(hr == T_D3DRM_OK && mat != NULL, "group mat hr=%#lx mat=%p", (unsigned long)hr, mat);
            if (hr == T_D3DRM_OK && mat) {
                float r = 0, g = 0, b = 0;
                CHECK(mat_get_emis(mat, &r, &g, &b) == T_D3DRM_OK && r == 0.5f && g == 0.5f && b == 0.5f, "emis");
                CHECK(mat_get_spec(mat, &r, &g, &b) == T_D3DRM_OK && r == 1.0f && g == 0.0f && b == 0.0f, "spec");
                CHECK(mat_get_power(mat) == 30.0f, "power=%.2f", mat_get_power(mat));
                IUnknown_Release(mat);
            }
            IUnknown_Release(mesh);
        }
        IUnknown_Release(mb);
    }

    /* Binary X-file (xof 0302bin 0032) */
    BYTE bin[256];
    memcpy(bin, "xof 0302bin 0032", 16);
    BYTE *bp = bin + 16;
    put_name(&bp, "Header"); put_u16(&bp, 10); put_u16(&bp, 6); put_u32(&bp, 3); put_u32(&bp, 1); put_u32(&bp, 0); put_u32(&bp, 1); put_u16(&bp, 11);
    put_name(&bp, "Mesh"); put_name(&bp, "BinObj"); put_u16(&bp, 10);
    put_u16(&bp, 6); put_u32(&bp, 1); put_u32(&bp, 3);
    put_u16(&bp, 7); put_u32(&bp, 9);
    put_f32(&bp, 0.0f); put_f32(&bp, 0.0f); put_f32(&bp, 0.0f);
    put_f32(&bp, 1.0f); put_f32(&bp, 0.0f); put_f32(&bp, 0.0f);
    put_f32(&bp, 0.0f); put_f32(&bp, 1.0f); put_f32(&bp, 0.0f);
    put_u16(&bp, 6); put_u32(&bp, 5); put_u32(&bp, 1); put_u32(&bp, 3); put_u32(&bp, 0); put_u32(&bp, 1); put_u32(&bp, 2);
    put_u16(&bp, 11);
    mb = NULL;
    hr = d3drm_create_mb(rm, (void **)&mb);
    if (SUCCEEDED(hr) && mb) {
        mem.lpMemory = bin; mem.dSize = (DWORD)(bp - bin);
        hr = mb_load(mb, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL);
        CHECK(hr == T_D3DRM_OK, "Load(binary X) hr=%#lx", (unsigned long)hr);
        nsz = sizeof(name); name[0] = 0;
        CHECK(obj_get_name(mb, &nsz, name) == T_D3DRM_OK && strcmp(name, "BinObj") == 0, "bin name=%s", name);
        CHECK(mb_get_vcount(mb) == 3 && mb_get_fcount(mb) == 1, "bin v=%d f=%d", mb_get_vcount(mb), mb_get_fcount(mb));
        IUnknown_Release(mb);
    }

    /* IDirect3DRM::Load with multi-material Frame -> 3 groups in CreateMesh */
    g_loaded_mb = NULL;
    g_load_cb_count = 0;
    const GUID *req_iids[1] = { &T_IID_IDirect3DRMFrame };
    mem.lpMemory = data_frame_mats; mem.dSize = (DWORD)strlen(data_frame_mats);
    hr = d3drm_load(rm, &mem, NULL, req_iids, 1, T_D3DRMLOAD_MEMORY, (void *)frame_load_cb, (void *)(uintptr_t)0xdeadbeef, NULL, NULL, NULL);
    CHECK(hr == T_D3DRM_OK && g_load_cb_count == 1 && g_loaded_mb != NULL, "IDirect3DRM::Load hr=%#lx cb=%d", (unsigned long)hr, g_load_cb_count);
    if (g_loaded_mb) {
        IUnknown *mesh = NULL;
        hr = mb_create_mesh(g_loaded_mb, (void **)&mesh);
        CHECK(hr == T_D3DRM_OK && mesh != NULL, "multi-mat CreateMesh hr=%#lx", (unsigned long)hr);
        if (mesh) {
            CHECK(mesh_group_count(mesh) == 3, "multi-mat group_count=%u", mesh_group_count(mesh));
            static const DWORD exp_col[3] = { 0x4c0000ffu, 0x3300ff00u, 0x19ff0000u };
            static const float exp_pow[3] = { 30.0f, 20.0f, 10.0f };
            static const unsigned exp_fc[3] = { 3, 2, 1 };
            for (int i = 0; i < 3; i++) {
                unsigned gvc = 0, gfc = 0, gvpf = 0; DWORD gfdsz = 0;
                CHECK(mesh_get_group(mesh, i, &gvc, &gfc, &gvpf, &gfdsz, NULL) == T_D3DRM_OK && gfc == exp_fc[i] && gvpf == 3,
                      "group %d fc=%u", i, gfc);
                CHECK(mesh_group_color(mesh, i) == exp_col[i], "group %d col=%#lx", i, (unsigned long)mesh_group_color(mesh, i));
                IUnknown *mat = NULL;
                CHECK(mesh_group_mat(mesh, i, (void **)&mat) == T_D3DRM_OK && mat != NULL && mat_get_power(mat) == exp_pow[i],
                      "group %d mat", i);
                if (mat) IUnknown_Release(mat);
            }
            IUnknown_Release(mesh);
        }
        IUnknown_Release(g_loaded_mb);
        g_loaded_mb = NULL;
    }

    /* IDirect3DRMFrame::Load sibling */
    IUnknown *fr = NULL;
    if (SUCCEEDED(d3drm_create_frame(rm, NULL, (void **)&fr)) && fr) {
        mem.lpMemory = data_ok; mem.dSize = (DWORD)strlen(data_ok);
        hr = frame_load(fr, &mem, NULL, T_D3DRMLOAD_MEMORY, NULL, NULL);
        CHECK(hr == T_D3DRM_OK, "IDirect3DRMFrame::Load hr=%#lx", (unsigned long)hr);
        IUnknown_Release(fr);
    }

    IUnknown_Release(rm);
}

/* ============================================================================
 * 3. DDrawEx: IID_IDirectDraw3 (CreateSurface, GetSurfaceFromDC) vs plain ddraw
 * ============================================================================ */

DEFINE_GUID(T_CLSID_DirectDrawFactory,    0x4FD2A832, 0x86C8, 0x11D0, 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D);
DEFINE_GUID(T_IID_IDirectDrawFactory,     0x4FD2A833, 0x86C8, 0x11D0, 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D);
DEFINE_GUID(T_IID_IDirectDraw2,           0xB3A6F3E0, 0x2B43, 0x11CF, 0xA2, 0xDE, 0x00, 0xAA, 0x00, 0xB9, 0x33, 0x56);
DEFINE_GUID(T_IID_IDirectDraw3,           0x618f8ad4, 0x8b7a, 0x11d0, 0x8f, 0xcc, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(T_IID_IDirectDrawSurface3,    0xDA044E00, 0x69B2, 0x11D0, 0xA1, 0xD5, 0x00, 0xAA, 0x00, 0xB8, 0xDF, 0xBB);

#define T_DDERR_NOTFOUND ((HRESULT)0x887600ff)

typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth, lPitch, dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ck1[2], ck2[2], ck3[2], ck4[2];
    DWORD pf[8];
    DWORD dwCaps;
} T_DDSD1;

static void test_ddrawex_dd3(void)
{
    /* Plain ddraw DirectDrawCreate: IID_IDirectDraw3 MUST return E_NOINTERFACE */
    HMODULE ddm = LoadLibraryA("ddraw.dll");
    CHECK(ddm != NULL, "LoadLibrary(ddraw.dll)");
    if (ddm) {
        typedef HRESULT (WINAPI *ddc_t)(GUID *, IUnknown **, IUnknown *);
        ddc_t pCreate = (ddc_t)(void *)GetProcAddress(ddm, "DirectDrawCreate");
        CHECK(pCreate != NULL, "GetProcAddress(DirectDrawCreate)");
        if (pCreate) {
            IUnknown *dd = NULL;
            HRESULT hr = pCreate(NULL, &dd, NULL);
            CHECK(hr == S_OK && dd != NULL, "DirectDrawCreate hr=%#lx", (unsigned long)hr);
            if (dd) {
                IUnknown *dd3 = (IUnknown *)(uintptr_t)0xdeadbeef;
                hr = IUnknown_QueryInterface(dd, &T_IID_IDirectDraw3, (void **)&dd3);
                CHECK(hr == E_NOINTERFACE && dd3 == NULL, "plain ddraw QI(IDirectDraw3) hr=%#lx dd3=%p", (unsigned long)hr, dd3);
                if (SUCCEEDED(hr) && dd3) IUnknown_Release(dd3);
                IUnknown_Release(dd);
            }
        }
    }

    /* ddrawex IDirectDrawFactory::CreateDirectDraw: IID_IDirectDraw3 MUST succeed */
    IUnknown *fac = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DirectDrawFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IDirectDrawFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(DirectDrawFactory) hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    typedef HRESULT (WINAPI *cdf_t)(void *, GUID *, HWND, DWORD, DWORD, IUnknown *, IUnknown **);
    IUnknown *dd1 = NULL;
    hr = ((cdf_t *)(*(void ***)fac))[3](fac, NULL, NULL, 8 /* DDSCL_NORMAL */, 0, NULL, &dd1);
    CHECK(hr == S_OK && dd1 != NULL, "CreateDirectDraw hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dd1) {
        IUnknown *dd2 = NULL, *dd3 = NULL;
        hr = IUnknown_QueryInterface(dd1, &T_IID_IDirectDraw2, (void **)&dd2);
        CHECK(hr == S_OK && dd2 != NULL, "ddrawex QI(IDirectDraw2) hr=%#lx", (unsigned long)hr);
        hr = IUnknown_QueryInterface(dd1, &T_IID_IDirectDraw3, (void **)&dd3);
        CHECK(hr == S_OK && dd3 != NULL, "ddrawex QI(IDirectDraw3) hr=%#lx", (unsigned long)hr);
        if (dd3) {
            /* IDirectDraw3::CreateSurface (slot 6) & GetSurfaceFromDC (slot 24) */
            T_DDSD1 sd;
            memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.dwFlags = 1u | 2u | 4u; /* CAPS | HEIGHT | WIDTH */
            sd.dwWidth = 32;
            sd.dwHeight = 32;
            sd.dwCaps = 0x40u; /* DDSCAPS_OFFSCREENPLAIN */

            typedef HRESULT (WINAPI *cs_t)(void *, T_DDSD1 *, IUnknown **, void *);
            typedef HRESULT (WINAPI *gdc_t)(void *, HDC *);
            typedef HRESULT (WINAPI *rdc_t)(void *, HDC);
            typedef HRESULT (WINAPI *gsfdc_t)(void *, HDC, IUnknown **);
            IUnknown *surf = NULL;
            hr = ((cs_t *)(*(void ***)dd3))[6](dd3, &sd, &surf, NULL);
            CHECK(hr == S_OK && surf != NULL, "IDirectDraw3::CreateSurface hr=%#lx", (unsigned long)hr);
            if (surf) {
                IUnknown *surf3 = NULL;
                hr = IUnknown_QueryInterface(surf, &T_IID_IDirectDrawSurface3, (void **)&surf3);
                CHECK(hr == S_OK && surf3 != NULL, "QI(IDirectDrawSurface3) hr=%#lx", (unsigned long)hr);
                if (surf3) IUnknown_Release(surf3);

                HDC sdc = NULL;
                hr = ((gdc_t *)(*(void ***)surf))[17](surf, &sdc);
                CHECK(hr == S_OK && sdc != NULL, "Surface::GetDC hr=%#lx", (unsigned long)hr);
                if (sdc) {
                    /* M2: IDirectDraw3::GetSurfaceFromDC(dc, NULL) -> E_POINTER */
                    hr = ((gsfdc_t *)(*(void ***)dd3))[24](dd3, sdc, NULL);
                    CHECK(hr == E_POINTER, "IDirectDraw3::GetSurfaceFromDC(NULL) hr=%#lx expected E_POINTER", (unsigned long)hr);

                    IUnknown *found = NULL;
                    hr = ((gsfdc_t *)(*(void ***)dd3))[24](dd3, sdc, &found);
                    CHECK(hr == S_OK && found != NULL, "IDirectDraw3::GetSurfaceFromDC hr=%#lx", (unsigned long)hr);
                    if (found) IUnknown_Release(found);

                    hr = ((rdc_t *)(*(void ***)surf))[26](surf, sdc);
                    CHECK(hr == S_OK, "Surface::ReleaseDC hr=%#lx", (unsigned long)hr);

                    found = (IUnknown *)(uintptr_t)0xdeadbeef;
                    hr = ((gsfdc_t *)(*(void ***)dd3))[24](dd3, sdc, &found);
                    CHECK(hr == T_DDERR_NOTFOUND && found == NULL, "GetSurfaceFromDC after release hr=%#lx", (unsigned long)hr);
                }
                IUnknown_Release(surf);
            }
            IUnknown_Release(dd3);
        }
        if (dd2) IUnknown_Release(dd2);
        IUnknown_Release(dd1);
    }
    IUnknown_Release(fac);
}

/* ============================================================================
 * 4 & 5. D3D10 / D3D10_1: D3D10CreateStateBlock + D3D10CompileEffectFromMemory
 * ============================================================================ */

DEFINE_GUID(T_IID_ID3D10StateBlock, 0x0803425a, 0x57f5, 0x4dd6, 0x94, 0x65, 0xa8, 0x75, 0x70, 0x83, 0x4a, 0x08);
DEFINE_GUID(T_IID_RandomUnused,     0x11111111, 0x2222, 0x3333, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb);

typedef struct { BYTE data[76]; } T_SB_MASK;
typedef struct { INT x, y; UINT w, h; float zmin, zmax; } T_D3D10_VP;

typedef struct T_StateBlock T_StateBlock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_StateBlock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_StateBlock *);
    ULONG   (WINAPI *Release)(T_StateBlock *);
    HRESULT (WINAPI *Capture)(T_StateBlock *);
    HRESULT (WINAPI *Apply)(T_StateBlock *);
    HRESULT (WINAPI *ReleaseAllDeviceObjects)(T_StateBlock *);
    HRESULT (WINAPI *GetDevice)(T_StateBlock *, IUnknown **);
} T_StateBlockVtbl;
struct T_StateBlock { T_StateBlockVtbl *vtbl; };

typedef struct T_Blob T_Blob;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_Blob *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_Blob *);
    ULONG   (WINAPI *Release)(T_Blob *);
    void *  (WINAPI *GetBufferPointer)(T_Blob *);
    SIZE_T  (WINAPI *GetBufferSize)(T_Blob *);
} T_BlobVtbl;
struct T_Blob { T_BlobVtbl *vtbl; };

/* Minimal counting dummy COM object for captured shader/state objects */
typedef struct {
    IUnknownVtbl *vtbl;
    LONG refs;
} DummyObj;

static HRESULT WINAPI dummy_qi(IUnknown *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dummy_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyObj *)s)->refs); }
static ULONG WINAPI dummy_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyObj *)s)->refs); }
static IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_ar, dummy_rel };

/* Mock ID3D10Device (64 vtable slots) for standalone StateBlock verification */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *vs, *ps, *ib, *blend;
    UINT ib_fmt, ib_off, topology, sample_mask;
    float blend_factor[4];
    UINT n_vp;
    T_D3D10_VP vp[16];
} MockD3D10Dev;

static HRESULT WINAPI mdev_qi(MockD3D10Dev *d, REFIID r, void **o) { (void)d; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mdev_ar(MockD3D10Dev *d) { return (ULONG)InterlockedIncrement(&d->refs); }
static ULONG WINAPI mdev_rel(MockD3D10Dev *d) { return (ULONG)InterlockedDecrement(&d->refs); }
static void WINAPI mdev_nop_slot(MockD3D10Dev *d, UINT s, UINT n, IUnknown **p) { (void)d; (void)s; (void)n; (void)p; }
static void WINAPI mdev_get_slot(MockD3D10Dev *d, UINT s, UINT n, IUnknown **p) { (void)d; (void)s; for (UINT i = 0; i < n; i++) p[i] = NULL; }
static void WINAPI mdev_set_vb(MockD3D10Dev *d, UINT s, UINT n, IUnknown **b, const UINT *st, const UINT *of) { (void)d; (void)s; (void)n; (void)b; (void)st; (void)of; }
static void WINAPI mdev_get_vb(MockD3D10Dev *d, UINT s, UINT n, IUnknown **b, UINT *st, UINT *of) { (void)d; (void)s; for (UINT i = 0; i < n; i++) { b[i] = NULL; st[i] = 0; of[i] = 0; } }
static void WINAPI mdev_set_vs(MockD3D10Dev *d, IUnknown *v) { d->vs = v; }
static void WINAPI mdev_get_vs(MockD3D10Dev *d, IUnknown **v) { *v = d->vs; if (*v) IUnknown_AddRef(*v); }
static void WINAPI mdev_set_ps(MockD3D10Dev *d, IUnknown *p) { d->ps = p; }
static void WINAPI mdev_get_ps(MockD3D10Dev *d, IUnknown **p) { *p = d->ps; if (*p) IUnknown_AddRef(*p); }
static void WINAPI mdev_set_ptr(MockD3D10Dev *d, IUnknown *p) { (void)d; (void)p; }
static void WINAPI mdev_get_ptr(MockD3D10Dev *d, IUnknown **p) { (void)d; *p = NULL; }
static void WINAPI mdev_set_ib(MockD3D10Dev *d, IUnknown *b, UINT f, UINT o) { d->ib = b; d->ib_fmt = f; d->ib_off = o; }
static void WINAPI mdev_get_ib(MockD3D10Dev *d, IUnknown **b, UINT *f, UINT *o) { *b = d->ib; if (*b) IUnknown_AddRef(*b); *f = d->ib_fmt; *o = d->ib_off; }
static void WINAPI mdev_set_topo(MockD3D10Dev *d, UINT t) { d->topology = t; }
static void WINAPI mdev_get_topo(MockD3D10Dev *d, UINT *t) { *t = d->topology; }
static void WINAPI mdev_set_pred(MockD3D10Dev *d, IUnknown *p, BOOL v) { (void)d; (void)p; (void)v; }
static void WINAPI mdev_get_pred(MockD3D10Dev *d, IUnknown **p, BOOL *v) { (void)d; *p = NULL; *v = FALSE; }
static void WINAPI mdev_set_rtv(MockD3D10Dev *d, UINT n, IUnknown **r, IUnknown *ds) { (void)d; (void)n; (void)r; (void)ds; }
static void WINAPI mdev_get_rtv(MockD3D10Dev *d, UINT n, IUnknown **r, IUnknown **ds) { (void)d; for (UINT i = 0; i < n; i++) r[i] = NULL; if (ds) *ds = NULL; }
static void WINAPI mdev_set_blend(MockD3D10Dev *d, IUnknown *b, const float f[4], UINT m) { d->blend = b; if (f) memcpy(d->blend_factor, f, 16); d->sample_mask = m; }
static void WINAPI mdev_get_blend(MockD3D10Dev *d, IUnknown **b, float f[4], UINT *m) { if (b) { *b = d->blend; if (*b) IUnknown_AddRef(*b); } if (f) memcpy(f, d->blend_factor, 16); if (m) *m = d->sample_mask; }
static void WINAPI mdev_set_dss(MockD3D10Dev *d, IUnknown *s, UINT r) { (void)d; (void)s; (void)r; }
static void WINAPI mdev_get_dss(MockD3D10Dev *d, IUnknown **s, UINT *r) { (void)d; *s = NULL; *r = 0; }
static void WINAPI mdev_set_so(MockD3D10Dev *d, UINT n, IUnknown **b, const UINT *o) { (void)d; (void)n; (void)b; (void)o; }
static void WINAPI mdev_get_so(MockD3D10Dev *d, UINT n, IUnknown **b, UINT *o) { (void)d; for (UINT i = 0; i < n; i++) { b[i] = NULL; o[i] = 0; } }
static void WINAPI mdev_set_vp(MockD3D10Dev *d, UINT n, const T_D3D10_VP *vp) { d->n_vp = n > 16 ? 16 : n; if (d->n_vp && vp) memcpy(d->vp, vp, d->n_vp * sizeof(*vp)); }
static void WINAPI mdev_get_vp(MockD3D10Dev *d, UINT *n, T_D3D10_VP *vp) { if (!vp) { *n = d->n_vp; return; } UINT c = *n < d->n_vp ? *n : d->n_vp; if (c) memcpy(vp, d->vp, c * sizeof(*vp)); *n = c; }
static void WINAPI mdev_set_sc(MockD3D10Dev *d, UINT n, const RECT *r) { (void)d; (void)n; (void)r; }
static void WINAPI mdev_get_sc(MockD3D10Dev *d, UINT *n, RECT *r) { (void)d; (void)r; *n = 0; }

static void test_d3d10_stateblock_and_effect(void)
{
    HMODULE m10 = LoadLibraryA("d3d10.dll");
    HMODULE m101 = LoadLibraryA("d3d10_1.dll");
    CHECK(m10 != NULL && m101 != NULL, "LoadLibrary d3d10/d3d10_1");
    if (!m10 || !m101) return;

    typedef HRESULT (WINAPI *en_all_t)(T_SB_MASK *);
    typedef HRESULT (WINAPI *dis_cap_t)(T_SB_MASK *, UINT, UINT, UINT);
    typedef HRESULT (WINAPI *create_sb_t)(void *, T_SB_MASK *, T_StateBlock **);
    typedef HRESULT (WINAPI *compile_fx_t)(void *, SIZE_T, const char *, void *, void *, UINT, UINT, T_Blob **, T_Blob **);

    en_all_t pEnableAll = (en_all_t)(void *)GetProcAddress(m10, "D3D10StateBlockMaskEnableAll");
    dis_cap_t pDisableCap = (dis_cap_t)(void *)GetProcAddress(m10, "D3D10StateBlockMaskDisableCapture");
    create_sb_t pCreateSB = (create_sb_t)(void *)GetProcAddress(m10, "D3D10CreateStateBlock");
    compile_fx_t pCompileFX1 = (compile_fx_t)(void *)GetProcAddress(m101, "D3D10CompileEffectFromMemory");
    compile_fx_t pCompileFX0 = (compile_fx_t)(void *)GetProcAddress(m10, "D3D10CompileEffectFromMemory");
    CHECK(pEnableAll && pDisableCap && pCreateSB && pCompileFX1 && pCompileFX0, "d3d10 exports missing");
    if (!pEnableAll || !pDisableCap || !pCreateSB || !pCompileFX1 || !pCompileFX0) return;

    /* StateBlock error codes */
    T_SB_MASK mask;
    pEnableAll(&mask);
    T_StateBlock *sb = (T_StateBlock *)(uintptr_t)0xdeadbeef;
    CHECK(pCreateSB(NULL, &mask, NULL) == E_POINTER, "CreateSB NULL out");
    CHECK(pCreateSB(NULL, &mask, &sb) == E_INVALIDARG && sb == NULL, "CreateSB NULL dev");

    /* Build mock ID3D10Device */
    void *vtbl[64];
    memset(vtbl, 0, sizeof(vtbl));
    vtbl[0] = (void *)mdev_qi; vtbl[1] = (void *)mdev_ar; vtbl[2] = (void *)mdev_rel;
    vtbl[3] = (void *)mdev_nop_slot; vtbl[4] = (void *)mdev_nop_slot; vtbl[5] = (void *)mdev_set_ps;
    vtbl[6] = (void *)mdev_nop_slot; vtbl[7] = (void *)mdev_set_vs; vtbl[10] = (void *)mdev_nop_slot;
    vtbl[11] = (void *)mdev_set_ptr; vtbl[12] = (void *)mdev_set_vb; vtbl[13] = (void *)mdev_set_ib;
    vtbl[16] = (void *)mdev_nop_slot; vtbl[17] = (void *)mdev_set_ptr; vtbl[18] = (void *)mdev_set_topo;
    vtbl[19] = (void *)mdev_nop_slot; vtbl[20] = (void *)mdev_nop_slot; vtbl[21] = (void *)mdev_set_pred;
    vtbl[22] = (void *)mdev_nop_slot; vtbl[23] = (void *)mdev_nop_slot; vtbl[24] = (void *)mdev_set_rtv;
    vtbl[25] = (void *)mdev_set_blend; vtbl[26] = (void *)mdev_set_dss; vtbl[27] = (void *)mdev_set_so;
    vtbl[29] = (void *)mdev_set_ptr; vtbl[30] = (void *)mdev_set_vp; vtbl[31] = (void *)mdev_set_sc;
    vtbl[39] = (void *)mdev_get_slot; vtbl[40] = (void *)mdev_get_slot; vtbl[41] = (void *)mdev_get_ps;
    vtbl[42] = (void *)mdev_get_slot; vtbl[43] = (void *)mdev_get_vs; vtbl[44] = (void *)mdev_get_slot;
    vtbl[45] = (void *)mdev_get_ptr; vtbl[46] = (void *)mdev_get_vb; vtbl[47] = (void *)mdev_get_ib;
    vtbl[48] = (void *)mdev_get_slot; vtbl[49] = (void *)mdev_get_ptr; vtbl[50] = (void *)mdev_get_topo;
    vtbl[51] = (void *)mdev_get_slot; vtbl[52] = (void *)mdev_get_slot; vtbl[53] = (void *)mdev_get_pred;
    vtbl[54] = (void *)mdev_get_slot; vtbl[55] = (void *)mdev_get_slot; vtbl[56] = (void *)mdev_get_rtv;
    vtbl[57] = (void *)mdev_get_blend; vtbl[58] = (void *)mdev_get_dss; vtbl[59] = (void *)mdev_get_so;
    vtbl[60] = (void *)mdev_get_ptr; vtbl[61] = (void *)mdev_get_vp; vtbl[62] = (void *)mdev_get_sc;

    DummyObj d_vs = { &g_dummy_vtbl, 1 }, d_ps = { &g_dummy_vtbl, 1 }, d_ib = { &g_dummy_vtbl, 1 }, d_bl = { &g_dummy_vtbl, 1 };
    MockD3D10Dev mdev;
    memset(&mdev, 0, sizeof(mdev));
    mdev.vtbl = vtbl;
    mdev.refs = 1;
    mdev.vs = (IUnknown *)&d_vs;
    mdev.ps = (IUnknown *)&d_ps;
    mdev.ib = (IUnknown *)&d_ib;
    mdev.blend = (IUnknown *)&d_bl;
    mdev.blend_factor[0] = 0.25f;
    mdev.sample_mask = 0x55aa;
    mdev.topology = 4; /* TRIANGLELIST */
    mdev.n_vp = 1;
    mdev.vp[0] = (T_D3D10_VP){ 10, 20, 640, 480, 0.0f, 1.0f };

    sb = (T_StateBlock *)(uintptr_t)0xdeadbeef;
    CHECK(pCreateSB(&mdev, NULL, &sb) == E_INVALIDARG && sb == NULL, "CreateSB NULL mask");

    /* Disable VS (5) and IA_INDEX_BUFFER (18); keep PS (13), OM_BLEND_STATE (4), IA_PRIMITIVE_TOPOLOGY (20), RS_VIEWPORTS (21) */
    pDisableCap(&mask, 5, 0, 1);
    pDisableCap(&mask, 18, 0, 1);

    HRESULT hr = pCreateSB(&mdev, &mask, &sb);
    CHECK(hr == S_OK && sb != NULL && mdev.refs == 2, "CreateSB hr=%#lx refs=%ld", (unsigned long)hr, mdev.refs);
    if (sb) {
        void *qi_out = NULL;
        CHECK(sb->vtbl->QueryInterface(sb, &T_IID_ID3D10StateBlock, &qi_out) == S_OK && qi_out == sb, "SB QI(ID3D10StateBlock)");
        if (qi_out) sb->vtbl->Release(sb);
        CHECK(sb->vtbl->QueryInterface(sb, &T_IID_RandomUnused, &qi_out) == E_NOINTERFACE && qi_out == NULL, "SB QI(bad)");
        CHECK(sb->vtbl->GetDevice(sb, NULL) == E_POINTER, "SB GetDevice(NULL)");
        IUnknown *dev_out = NULL;
        CHECK(sb->vtbl->GetDevice(sb, &dev_out) == S_OK && dev_out == (IUnknown *)&mdev && mdev.refs == 3, "SB GetDevice");
        if (dev_out) IUnknown_Release(dev_out);

        /* L5: Apply before Capture writes D3D10 default sample_mask (0xffffffff) and blend_factor (1,1,1,1) */
        CHECK(sb->vtbl->Apply(sb) == S_OK, "SB Apply before Capture");
        CHECK(mdev.sample_mask == 0xffffffffu && mdev.blend_factor[0] == 1.0f, "SB default blend state");
        mdev.ps = (IUnknown *)&d_ps; mdev.blend = (IUnknown *)&d_bl;
        mdev.blend_factor[0] = 0.25f; mdev.sample_mask = 0x55aa; mdev.topology = 4; mdev.n_vp = 1;
        mdev.vp[0] = (T_D3D10_VP){ 10, 20, 640, 480, 0.0f, 1.0f };

        CHECK(sb->vtbl->Capture(sb) == S_OK, "SB Capture");
        CHECK(d_vs.refs == 1 && d_ib.refs == 1 && d_ps.refs == 2 && d_bl.refs == 2,
              "Capture refs vs=%ld ib=%ld ps=%ld bl=%ld", d_vs.refs, d_ib.refs, d_ps.refs, d_bl.refs);

        /* Mutate device state, then Apply */
        mdev.vs = NULL; mdev.ps = NULL; mdev.ib = NULL; mdev.blend = NULL;
        mdev.blend_factor[0] = 0.9f; mdev.sample_mask = 0; mdev.topology = 1; mdev.n_vp = 0;

        CHECK(sb->vtbl->Apply(sb) == S_OK, "SB Apply");
        CHECK(mdev.vs == NULL && mdev.ib == NULL, "Apply kept masked-out VS/IB untouched");
        CHECK(mdev.ps == (IUnknown *)&d_ps && mdev.blend == (IUnknown *)&d_bl, "Apply restored PS & Blend");
        CHECK(mdev.blend_factor[0] == 0.25f && mdev.sample_mask == 0x55aa && mdev.topology == 4 &&
              mdev.n_vp == 1 && mdev.vp[0].w == 640, "Apply restored scalar/viewport state");

        CHECK(sb->vtbl->ReleaseAllDeviceObjects(sb) == S_OK, "SB ReleaseAllDeviceObjects");
        CHECK(d_ps.refs == 1 && d_bl.refs == 1, "ReleaseAllDeviceObjects dropped refs ps=%ld bl=%ld", d_ps.refs, d_bl.refs);

        sb->vtbl->Release(sb);
        CHECK(mdev.refs == 1, "SB final release dropped device ref=%ld", mdev.refs);
    }

    /* D3D10CompileEffectFromMemory */
    static char ok_fx[] = "BlendState default_blend_state {};";
    static char bad_fx[] = "BlendState blend_state { srcblend[0] = zero; };";
    T_Blob *blob = (T_Blob *)(uintptr_t)0xdeadbeef;
    T_Blob *err = (T_Blob *)(uintptr_t)0xdeadbeef;

    /* fx_4_0 through D3DCompile: a NULL source is E_FAIL on Windows 10.0.26100 (golden p4.gfx.d3dcompiler.Compile.null_src; 7ea3f923) */
    hr = pCompileFX1(NULL, 0, NULL, NULL, NULL, 0, 0, &blob, &err);
    CHECK(hr == E_FAIL && blob == NULL && err == NULL, "CompileEffect(NULL) hr=%#lx", (unsigned long)hr);
    /* ... and a NULL source with a size is D3DERR_INVALIDCALL, D3DCompile's answer too (the D3D10 pre-check, Wave 928,
     * answered both before D3DCompile saw them) */
    blob = err = (T_Blob *)(uintptr_t)0xdeadbeef;
    hr = pCompileFX1(NULL, 16, NULL, NULL, NULL, 0, 0, &blob, &err);
    CHECK(hr == (HRESULT)0x8876086c && blob == NULL && err == NULL, "CompileEffect(NULL, 16) hr=%#lx", (unsigned long)hr);

    blob = NULL;
    hr = pCompileFX1(ok_fx, strlen(ok_fx), NULL, NULL, NULL, 0, 0, &blob, NULL);
    if (hr == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND)) {
        printf("[skip] D3D10CompileEffectFromMemory skipped (no libvkd3d-utils for this arch)\n");
        return;
    }
    CHECK(hr == S_OK && blob != NULL && blob->vtbl->GetBufferSize(blob) > 0,
          "d3d10_1 CompileEffect(ok_fx) hr=%#lx blob=%p", (unsigned long)hr, blob);
    if (blob) blob->vtbl->Release(blob);

    blob = (T_Blob *)(uintptr_t)0xdeadbeef;
    hr = pCompileFX1(bad_fx, strlen(bad_fx), NULL, NULL, NULL, 0, 0, &blob, NULL);
    CHECK(FAILED(hr) && blob == NULL, "d3d10_1 CompileEffect(bad_fx) hr=%#lx blob=%p", (unsigned long)hr, blob);

    /* Sibling: d3d10.dll D3D10CompileEffectFromMemory */
    blob = NULL;
    hr = pCompileFX0(ok_fx, strlen(ok_fx), NULL, NULL, NULL, 0, 0, &blob, NULL);
    CHECK(hr == S_OK && blob != NULL && blob->vtbl->GetBufferSize(blob) > 0,
          "d3d10 CompileEffect(ok_fx) hr=%#lx", (unsigned long)hr);
    if (blob) blob->vtbl->Release(blob);
}

/* ============================================================================
 * 6 & 7. Vulkan NULL-HWND surface & Vulkan/DXCore LUID agreement
 * ============================================================================ */

DEFINE_GUID(T_IID_IDXCoreAdapterFactory, 0x78ee5945, 0xc36e, 0x4b13, 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06);
DEFINE_GUID(T_IID_IDXCoreAdapter,        0xf0db4c7f, 0xfe5a, 0x42a2, 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e);

static void test_vulkan_and_luid(void)
{
    HMODULE vkm = LoadLibraryA("vulkan-1.dll");
    CHECK(vkm != NULL, "LoadLibrary(vulkan-1.dll)");
    if (!vkm) return;

    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vkm, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "vkGetInstanceProcAddr");
    if (!gipa) return;

    PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    CHECK(pCreateInst != NULL, "vkCreateInstance");
    if (!pCreateInst) return;

    static const char *const exts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai;
    memset(&ai, 0, sizeof(ai));
    ai.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    ai.apiVersion = VK_MAKE_VERSION(1, 1, 0);

    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &ai;
    ici.enabledExtensionCount = 2;
    ici.ppEnabledExtensionNames = exts;

    VkInstance inst = VK_NULL_HANDLE;
    VkResult vr = pCreateInst(&ici, NULL, &inst);
    if (vr != VK_SUCCESS || !inst) {
        printf("[skip] Vulkan instance unavailable (vr=%d)\n", (int)vr);
        return;
    }

    PFN_vkDestroyInstance pDestroyInst = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices pEnumPD = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkGetPhysicalDeviceProperties2 pGetProps2 = (PFN_vkGetPhysicalDeviceProperties2)gipa(inst, "vkGetPhysicalDeviceProperties2");
    PFN_vkCreateWin32SurfaceKHR pCreateWin32 = (PFN_vkCreateWin32SurfaceKHR)gipa(inst, "vkCreateWin32SurfaceKHR");
    PFN_vkDestroySurfaceKHR pDestroySurf = (PFN_vkDestroySurfaceKHR)gipa(inst, "vkDestroySurfaceKHR");
    PFN_vkGetPhysicalDeviceSurfaceFormatsKHR pGetFmts = (PFN_vkGetPhysicalDeviceSurfaceFormatsKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR pGetCaps = (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");

    uint32_t npd = 0;
    vr = pEnumPD(inst, &npd, NULL);
    CHECK(vr == VK_SUCCESS && npd > 0, "vkEnumeratePhysicalDevices vr=%d npd=%u", (int)vr, npd);
    if (vr == VK_SUCCESS && npd > 0) {
        VkPhysicalDevice pds[8];
        if (npd > 8) npd = 8;
        vr = pEnumPD(inst, &npd, pds);
        CHECK(vr == VK_SUCCESS && npd > 0, "vkEnumeratePhysicalDevices fetch vr=%d", (int)vr);

        /* Test 6: vkCreateWin32SurfaceKHR with hwnd == NULL */
        VkWin32SurfaceCreateInfoKHR sci;
        memset(&sci, 0, sizeof(sci));
        sci.sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR;
        sci.hwnd = NULL;
        VkSurfaceKHR surf = (VkSurfaceKHR)(uintptr_t)0xdeadbeef;
        vr = pCreateWin32(inst, &sci, NULL, &surf);
        CHECK(vr == VK_SUCCESS && surf != (VkSurfaceKHR)(uintptr_t)0xdeadbeef && surf != VK_NULL_HANDLE,
              "vkCreateWin32SurfaceKHR(hwnd=NULL) vr=%d", (int)vr);
        if (vr == VK_SUCCESS && surf) {
            uint32_t nf = 0;
            vr = pGetFmts(pds[0], surf, &nf, NULL);
            CHECK(vr == VK_SUCCESS && nf > 0, "SurfaceFormats(NULL-hwnd surf) vr=%d nf=%u", (int)vr, nf);
            VkSurfaceCapabilitiesKHR caps;
            memset(&caps, 0, sizeof(caps));
            vr = pGetCaps(pds[0], surf, &caps);
            CHECK(vr == VK_ERROR_SURFACE_LOST_KHR, "SurfaceCaps(NULL-hwnd surf) vr=%d expected SURFACE_LOST", (int)vr);
            pDestroySurf(inst, surf, NULL);
        }

        /* Test 7: Vulkan LUID valid & matches DXCore adapter LUID */
        if (pGetProps2) {
            int matched_dxcore = 0;
            HMODULE dxcm = LoadLibraryA("dxcore.dll");
            IUnknown *dxc_fac = NULL;
            if (dxcm) {
                typedef HRESULT (WINAPI *dxc_create_t)(REFIID, void **);
                dxc_create_t pDxc = (dxc_create_t)(void *)GetProcAddress(dxcm, "DXCoreCreateAdapterFactory");
                if (pDxc) pDxc(&T_IID_IDXCoreAdapterFactory, (void **)&dxc_fac);
            }
            for (uint32_t i = 0; i < npd; i++) {
                VkPhysicalDeviceIDProperties idp;
                memset(&idp, 0, sizeof(idp));
                idp.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES;
                VkPhysicalDeviceProperties2 p2;
                memset(&p2, 0, sizeof(p2));
                p2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
                p2.pNext = &idp;
                pGetProps2(pds[i], &p2);
                if (idp.deviceLUIDValid == VK_TRUE) {
                    CHECK(idp.deviceNodeMask == 1u, "deviceNodeMask=%#x", idp.deviceNodeMask);
                    if (dxc_fac) {
                        LUID luid;
                        memcpy(&luid, idp.deviceLUID, sizeof(luid));
                        typedef HRESULT (WINAPI *get_by_luid_t)(void *, const LUID *, REFIID, void **);
                        IUnknown *ad = NULL;
                        HRESULT hr = ((get_by_luid_t *)(*(void ***)dxc_fac))[4](dxc_fac, &luid, &T_IID_IDXCoreAdapter, (void **)&ad);
                        if (SUCCEEDED(hr) && ad) {
                            matched_dxcore++;
                            IUnknown_Release(ad);
                        }
                    }
                }
            }
            CHECK(matched_dxcore > 0, "Expected >=1 Vulkan device LUID matching DXCore adapter");
            if (dxc_fac) IUnknown_Release(dxc_fac);
        }
    }

    pDestroyInst(inst, NULL);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_d2d1_gdi_interop();
    test_d3drm_load();
    test_ddrawex_dd3();
    test_d3d10_stateblock_and_effect();
    test_vulkan_and_luid();

    CoUninitialize();
    if (g_failures) {
        fprintf(stderr, "GFX_VK_621 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("GFX_VK_621 OK\n");
    return 0;
}
