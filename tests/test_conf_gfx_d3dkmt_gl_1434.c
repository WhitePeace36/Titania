/* Wave 1434 regression test: Win11 26100 Wine conformance fixes across
 * d2d1 (shader GUID reload, non-uniform DPI curve stroke), ddraw (v1 flip-chain
 * per-surface interface refcounts, x64 IDirectDraw7 DDSCAPS_TEXTURE/16bpp parity),
 * opengl32 (Core Profile implicit EXT FBO/RBO & legacy ARB/ATI entry points,
 * GL_EXT_memory_object_win32 & GL_EXT_semaphore_win32 interop, foreign-process GetDC),
 * and win32u:d3dkmt / vulkan / devenum (DEVPKEY_Device_MatchingDeviceId, Vulkan
 * compatibleHandleTypes & maxTimelineSemaphoreValueDifference, external semaphore
 * export/import, and named NT shared memory lifetime across CloseHandle). */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <ddraw.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"

typedef struct ID2D1Image ID2D1Image;
#define REL(o) IUnknown_Release((IUnknown *)(o))

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS                ((NTSTATUS)0x00000000)
#define ST_OBJECT_NAME_NOT_FOUND  ((NTSTATUS)0xC0000034)

/* ---- 1. DevEnum: DEVPKEY_Device_MatchingDeviceId ---- */
typedef struct { GUID fmtid; ULONG pid; } DEVPROPKEY_;
typedef struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } SP_DEVINFO_DATA_;
typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } SP_DEVICE_INTERFACE_DATA_;
typedef struct { DWORD cbSize; WCHAR DevicePath[512]; } SP_DEVICE_INTERFACE_DETAIL_DATA_W_;

static void test_devenum_matching_id(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "LoadLibrary setupapi.dll");
    if (!sa) return;
    typedef HANDLE (WINAPI *pGetClassDevsW)(const GUID *, LPCWSTR, HWND, DWORD);
    typedef BOOL (WINAPI *pEnumIf)(HANDLE, void *, const GUID *, DWORD, SP_DEVICE_INTERFACE_DATA_ *);
    typedef BOOL (WINAPI *pGetDetailW)(HANDLE, SP_DEVICE_INTERFACE_DATA_ *, SP_DEVICE_INTERFACE_DETAIL_DATA_W_ *, DWORD, DWORD *, SP_DEVINFO_DATA_ *);
    typedef BOOL (WINAPI *pGetPropW)(HANDLE, SP_DEVINFO_DATA_ *, const DEVPROPKEY_ *, ULONG *, BYTE *, DWORD, DWORD *, DWORD);
    typedef BOOL (WINAPI *pDestroy)(HANDLE);
    pGetClassDevsW fn_devs = (pGetClassDevsW)(void *)GetProcAddress(sa, "SetupDiGetClassDevsW");
    pEnumIf fn_enum = (pEnumIf)(void *)GetProcAddress(sa, "SetupDiEnumDeviceInterfaces");
    pGetDetailW fn_det = (pGetDetailW)(void *)GetProcAddress(sa, "SetupDiGetDeviceInterfaceDetailW");
    pGetPropW fn_prop = (pGetPropW)(void *)GetProcAddress(sa, "SetupDiGetDevicePropertyW");
    pDestroy fn_des = (pDestroy)(void *)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList");
    CHECK(fn_devs && fn_enum && fn_det && fn_prop && fn_des, "setupapi exports");
    if (!fn_devs || !fn_enum || !fn_det || !fn_prop || !fn_des) return;

    static const GUID GUID_DEVINTERFACE_DISPLAY_ADAPTER_ = { 0x5b45201d, 0xf2f2, 0x4f3b, { 0x85, 0xbb, 0x30, 0xff, 0x1f, 0x95, 0x35, 0x99 } };
    static const DEVPROPKEY_ DEVPKEY_MatchingDeviceId_ = { { 0xa8b865dd, 0x2e3d, 0x4094, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } }, 8 };
    SendMessageW(GetDesktopWindow(), WM_NULL, 0, 0);
    HANDLE set = fn_devs(&GUID_DEVINTERFACE_DISPLAY_ADAPTER_, NULL, NULL, 0x10 /* DIGCF_DEVICEINTERFACE */ | 0x02 /* DIGCF_PRESENT */);
    CHECK(set != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW display adapter");
    if (set == INVALID_HANDLE_VALUE) return;
    SP_DEVICE_INTERFACE_DATA_ ifd = { sizeof(ifd) };
    int count = 0;
    for (DWORD i = 0; fn_enum(set, NULL, &GUID_DEVINTERFACE_DISPLAY_ADAPTER_, i, &ifd); i++) {
        SP_DEVICE_INTERFACE_DETAIL_DATA_W_ det = { 0 };
        det.cbSize = sizeof(void *) == 8 ? 8 : 6;
        SP_DEVINFO_DATA_ dev = { sizeof(dev) };
        BOOL ok = fn_det(set, &ifd, &det, sizeof(det), NULL, &dev);
        CHECK(ok, "SetupDiGetDeviceInterfaceDetailW[%lu]", (unsigned long)i);
        if (!ok) continue;
        ULONG ptype = 0;
        WCHAR buf[256] = { 0 };
        ok = fn_prop(set, &dev, &DEVPKEY_MatchingDeviceId_, &ptype, (BYTE *)buf, sizeof(buf), NULL, 0);
        CHECK(ok && ptype == 18 /* DEVPROP_TYPE_STRING */ && buf[0] != 0,
              "DEVPKEY_Device_MatchingDeviceId ok=%d type=%lu len=%zu", ok, (unsigned long)ptype, wcslen(buf));
        count++;
    }
    CHECK(count > 0, "expected >= 1 display adapter interface");
    fn_des(set);
}

/* ---- 2. DirectDraw: v1 per-surface refcounts & x64 DD7 parity ---- */
static void test_ddraw_parity(void)
{
    HMODULE dd = LoadLibraryA("ddraw.dll");
    CHECK(dd != NULL, "LoadLibrary ddraw.dll");
    if (!dd) return;
    typedef HRESULT (WINAPI *pDDCreate)(GUID *, LPDIRECTDRAW *, IUnknown *);
    pDDCreate fn_create = (pDDCreate)(void *)GetProcAddress(dd, "DirectDrawCreate");
    CHECK(fn_create != NULL, "ddraw DirectDrawCreate export");
    if (!fn_create) return;

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"dd1434", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowW for ddraw");

    /* v1 complex flipping chain: primary and attached backbuffer have independent interface refcounts */
    LPDIRECTDRAW dd1 = NULL;
    HRESULT hr = fn_create(NULL, &dd1, NULL);
    CHECK(hr == DD_OK && dd1, "DirectDrawCreate hr=%#lx", (unsigned long)hr);
    if (dd1) {
        hr = IDirectDraw_SetCooperativeLevel(dd1, hwnd, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        CHECK(hr == DD_OK, "SetCooperativeLevel hr=%#lx", (unsigned long)hr);
        DDSURFACEDESC sd = { 0 };
        sd.dwSize = sizeof(sd);
        sd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
        sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP | DDSCAPS_COMPLEX;
        sd.dwBackBufferCount = 1;
        LPDIRECTDRAWSURFACE prim = NULL;
        hr = IDirectDraw_CreateSurface(dd1, &sd, &prim, NULL);
        CHECK(hr == DD_OK && prim, "CreateSurface complex primary hr=%#lx", (unsigned long)hr);
        if (prim) {
            DDSCAPS bc = { DDSCAPS_BACKBUFFER };
            LPDIRECTDRAWSURFACE back = NULL;
            hr = IDirectDrawSurface_GetAttachedSurface(prim, &bc, &back);
            CHECK(hr == DD_OK && back, "GetAttachedSurface hr=%#lx", (unsigned long)hr);
            if (back) {
                /* Win11 ddraw1.c:6378/6421/6444: backbuffer has 1 implicit complex ref + 1 GetAttachedSurface ref (= 2),
                 * while primary remains at 1. */
                ULONG r_back_add = IDirectDrawSurface_AddRef(back);
                CHECK(r_back_add == 3, "back AddRef=%lu want 3", (unsigned long)r_back_add);
                ULONG r_back_rel1 = IDirectDrawSurface_Release(back);
                CHECK(r_back_rel1 == 2, "back Release1=%lu want 2", (unsigned long)r_back_rel1);
                ULONG r_prim_add = IDirectDrawSurface_AddRef(prim);
                CHECK(r_prim_add == 2, "prim AddRef=%lu want 2", (unsigned long)r_prim_add);
                ULONG r_prim_rel1 = IDirectDrawSurface_Release(prim);
                CHECK(r_prim_rel1 == 1, "prim Release1=%lu want 1", (unsigned long)r_prim_rel1);
                ULONG r_back_rel2 = IDirectDrawSurface_Release(back);
                CHECK(r_back_rel2 == 1, "back Release2=%lu want 1", (unsigned long)r_back_rel2);
            }
            ULONG r_prim_final = IDirectDrawSurface_Release(prim);
            CHECK(r_prim_final == 0, "prim final Release=%lu want 0", (unsigned long)r_prim_final);
        }
        /* QI IDirectDraw7 from DirectDrawCreate: DDSCAPS_TEXTURE still succeeds */
        IDirectDraw7 *dd7_qi = NULL;
        hr = IDirectDraw_QueryInterface(dd1, &IID_IDirectDraw7, (void **)&dd7_qi);
        CHECK(hr == S_OK && dd7_qi, "QI IID_IDirectDraw7 hr=%#lx", (unsigned long)hr);
        if (dd7_qi) {
            DDSURFACEDESC2 sd2 = { 0 };
            sd2.dwSize = sizeof(sd2);
            sd2.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
            sd2.dwWidth = 32; sd2.dwHeight = 32;
            sd2.ddsCaps.dwCaps = DDSCAPS_TEXTURE;
            LPDIRECTDRAWSURFACE7 ts = NULL;
            hr = IDirectDraw7_CreateSurface(dd7_qi, &sd2, &ts, NULL);
            CHECK(hr == DD_OK && ts, "QI'd DD7 DDSCAPS_TEXTURE hr=%#lx", (unsigned long)hr);
            if (ts) IDirectDrawSurface7_Release(ts);
            IDirectDraw7_Release(dd7_qi);
        }
        IDirectDraw_Release(dd1);
    }
    if (hwnd) DestroyWindow(hwnd);
}

/* ---- 3. D2D1: LoadVertexShader existing-GUID fast path & non-uniform DPI curve stroke ---- */
typedef struct D2D1EffectContext_ D2D1EffectContext_;
struct D2D1EffectContext_ {
    struct {
        HRESULT (WINAPI *QueryInterface)(D2D1EffectContext_ *, REFIID, void **);
        ULONG (WINAPI *AddRef)(D2D1EffectContext_ *);
        ULONG (WINAPI *Release)(D2D1EffectContext_ *);
        void (WINAPI *GetDpi)(D2D1EffectContext_ *, float *, float *);
        HRESULT (WINAPI *CreateEffect)(D2D1EffectContext_ *, REFCLSID, void **);
        HRESULT (WINAPI *GetMaximumSupportedFeatureLevel)(D2D1EffectContext_ *, const void *, UINT32, void *);
        HRESULT (WINAPI *CreateTransformNodeFromEffect)(D2D1EffectContext_ *, void *, void **);
        HRESULT (WINAPI *CreateBlendTransform)(D2D1EffectContext_ *, UINT32, const void *, void **);
        HRESULT (WINAPI *CreateBorderTransform)(D2D1EffectContext_ *, UINT32, UINT32, void **);
        HRESULT (WINAPI *CreateOffsetTransform)(D2D1EffectContext_ *, POINT, void **);
        HRESULT (WINAPI *CreateBoundsAdjustmentTransform)(D2D1EffectContext_ *, const RECT *, void **);
        HRESULT (WINAPI *LoadPixelShader)(D2D1EffectContext_ *, REFGUID, const BYTE *, UINT32);
        HRESULT (WINAPI *LoadVertexShader)(D2D1EffectContext_ *, REFGUID, const BYTE *, UINT32);
        HRESULT (WINAPI *LoadComputeShader)(D2D1EffectContext_ *, REFGUID, const BYTE *, UINT32);
        BOOL (WINAPI *IsShaderLoaded)(D2D1EffectContext_ *, REFGUID);
    } *v;
};
typedef struct D2D1EffectImpl_ D2D1EffectImpl_;
typedef struct D2D1EffectImplVtbl_ {
    HRESULT (WINAPI *QueryInterface)(D2D1EffectImpl_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(D2D1EffectImpl_ *);
    ULONG (WINAPI *Release)(D2D1EffectImpl_ *);
    HRESULT (WINAPI *Initialize)(D2D1EffectImpl_ *, D2D1EffectContext_ *, void *);
    HRESULT (WINAPI *PrepareForRender)(D2D1EffectImpl_ *, UINT32);
    HRESULT (WINAPI *SetGraph)(D2D1EffectImpl_ *, void *);
} D2D1EffectImplVtbl_;
struct D2D1EffectImpl_ {
    D2D1EffectImplVtbl_ *v;
    LONG refs;
};
static D2D1EffectContext_ *g_fx_ctx;
static HRESULT WINAPI fx_qi(D2D1EffectImpl_ *s, REFIID iid, void **out) { (void)iid; *out = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI fx_add(D2D1EffectImpl_ *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fx_rel(D2D1EffectImpl_ *s) { ULONG n = (ULONG)InterlockedDecrement(&s->refs); if (!n) free(s); return n; }
static HRESULT WINAPI fx_init(D2D1EffectImpl_ *s, D2D1EffectContext_ *ec, void *g)
{
    (void)s; (void)g;
    if (ec) { ec->v->AddRef(ec); g_fx_ctx = ec; }
    return S_OK;
}
static HRESULT WINAPI fx_prep(D2D1EffectImpl_ *s, UINT32 t) { (void)s; (void)t; return S_OK; }
static HRESULT WINAPI fx_setg(D2D1EffectImpl_ *s, void *g) { (void)s; (void)g; return S_OK; }
static D2D1EffectImplVtbl_ g_fx_vtbl = { fx_qi, fx_add, fx_rel, fx_init, fx_prep, fx_setg };
static HRESULT WINAPI fx_create(IUnknown **out)
{
    D2D1EffectImpl_ *p = (D2D1EffectImpl_ *)calloc(1, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->v = &g_fx_vtbl; p->refs = 1;
    *out = (IUnknown *)p;
    return S_OK;
}

static void test_d2d1_fixes(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibrary d2d1.dll");
    if (!d2d) return;
    typedef HRESULT (WINAPI *pD2DCreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pD2DCreateFactory fn_fac = (pD2DCreateFactory)(void *)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(fn_fac != NULL, "D2D1CreateFactory export");
    if (!fn_fac) return;

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = fn_fac(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* Non-uniform DPI rounded-rect stroke flattening & smooth join (no miter spike overshoot) */
    ID2D1RoundedRectangleGeometry *rr = NULL;
    D2D1_ROUNDED_RECT rrect = { { 10.0f, 10.0f, 50.0f, 50.0f }, 12.0f, 12.0f };
    hr = ID2D1Factory_CreateRoundedRectangleGeometry((ID2D1Factory *)fac, &rrect, &rr);
    CHECK(hr == S_OK && rr, "CreateRoundedRectangleGeometry hr=%#lx", (unsigned long)hr);
    if (rr) {
        D2D1_RECT_F b = { 0 };
        D2D1_MATRIX_3X2_F m = { 2.0f, 0.0f, 0.0f, 0.5f, 0.0f, 0.0f };
        hr = ID2D1Geometry_GetWidenedBounds((ID2D1Geometry *)rr, 4.0f, NULL, &m, 0.25f, &b);
        CHECK(hr == S_OK && b.left >= 15.0f && b.right <= 105.0f && b.top >= 3.0f && b.bottom <= 27.0f,
              "GetWidenedBounds non-uniform scale [%g,%g,%g,%g]", b.left, b.top, b.right, b.bottom);
        REL(rr);
    }

    /* Check D3D11 + D2D1Device + D2D1DeviceContext (shader GUID reload + non-uniform DPI render) */
    HMODULE d3d11_mod = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                 const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                 ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pD3D11CreateDevice fn_d3d11 = d3d11_mod ? (pD3D11CreateDevice)(void *)GetProcAddress(d3d11_mod, "D3D11CreateDevice") : NULL;
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = fn_d3d11 ? fn_d3d11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                             &fl, 1, D3D11_SDK_VERSION, &d3d_dev, NULL, &d3d_ctx) : E_FAIL;
    if (SUCCEEDED(hr) && d3d_dev) {
        IDXGIDevice *dxgi_dev = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)d3d_dev, &IID_IDXGIDevice, (void **)&dxgi_dev);
        if (SUCCEEDED(hr) && dxgi_dev) {
            ID2D1Device *d2d_dev = NULL;
            hr = ID2D1Factory1_CreateDevice(fac, dxgi_dev, &d2d_dev);
            CHECK(hr == S_OK && d2d_dev, "CreateDevice hr=%#lx", (unsigned long)hr);
            if (d2d_dev) {
                ID2D1DeviceContext *dc = NULL;
                hr = ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
                CHECK(hr == S_OK && dc, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
                if (dc) {
                    /* Shader reload on already-loaded GUID returns S_OK before DXBC stage check */
                    static const GUID CLSID_T1434 = { 0x14340001, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };
                    static const GUID GUID_VS1434 = { 0x14340002, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xbb } };
                    static const WCHAR xml[] =
                        L"<?xml version='1.0'?><Effect>"
                        L"<Property name='DisplayName' type='string' value='T1434'/>"
                        L"<Property name='Author' type='string' value='T'/>"
                        L"<Property name='Category' type='string' value='T'/>"
                        L"<Property name='Description' type='string' value='T'/>"
                        L"<Inputs/></Effect>";
                    g_fx_ctx = NULL;
                    if (SUCCEEDED(ID2D1Factory1_RegisterEffectFromString(fac, &CLSID_T1434, xml, NULL, 0, fx_create))) {
                        ID2D1Effect *fx = NULL;
                        if (SUCCEEDED(ID2D1DeviceContext_CreateEffect(dc, &CLSID_T1434, &fx)) && fx) {
                            if (g_fx_ctx) {
                                HMODULE comp = LoadLibraryA("d3dcompiler_47.dll");
                                typedef HRESULT (WINAPI *pD3DCompile)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, ID3DBlob **, ID3DBlob **);
                                pD3DCompile fn_comp = comp ? (pD3DCompile)(void *)GetProcAddress(comp, "D3DCompile") : NULL;
                                if (fn_comp) {
                                    static const char vs_src[] = "float4 main(float4 p : POSITION) : SV_POSITION { return p; }";
                                    static const char ps_src[] = "float4 main() : SV_TARGET { return float4(1,1,1,1); }";
                                    ID3DBlob *vsb = NULL, *psb = NULL;
                                    if (SUCCEEDED(fn_comp(vs_src, sizeof(vs_src) - 1, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &vsb, NULL)) &&
                                        SUCCEEDED(fn_comp(ps_src, sizeof(ps_src) - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &psb, NULL)) &&
                                        vsb && psb) {
                                        hr = g_fx_ctx->v->LoadVertexShader(g_fx_ctx, &GUID_VS1434,
                                            (const BYTE *)ID3D10Blob_GetBufferPointer(psb), (UINT32)ID3D10Blob_GetBufferSize(psb));
                                        CHECK(hr == E_INVALIDARG, "LoadVertexShader(PS) before load hr=%#lx want E_INVALIDARG", (unsigned long)hr);
                                        hr = g_fx_ctx->v->LoadVertexShader(g_fx_ctx, &GUID_VS1434,
                                            (const BYTE *)ID3D10Blob_GetBufferPointer(vsb), (UINT32)ID3D10Blob_GetBufferSize(vsb));
                                        CHECK(hr == S_OK && g_fx_ctx->v->IsShaderLoaded(g_fx_ctx, &GUID_VS1434),
                                              "LoadVertexShader(VS) hr=%#lx", (unsigned long)hr);
                                        /* Reloading same GUID with mismatched PS blob must succeed (Win11 checks GUID first) */
                                        hr = g_fx_ctx->v->LoadVertexShader(g_fx_ctx, &GUID_VS1434,
                                            (const BYTE *)ID3D10Blob_GetBufferPointer(psb), (UINT32)ID3D10Blob_GetBufferSize(psb));
                                        CHECK(hr == S_OK, "LoadVertexShader(same GUID, PS) hr=%#lx want S_OK", (unsigned long)hr);
                                    }
                                    if (vsb) ID3D10Blob_Release(vsb);
                                    if (psb) ID3D10Blob_Release(psb);
                                }
                                g_fx_ctx->v->Release(g_fx_ctx);
                                g_fx_ctx = NULL;
                            }
                            REL(fx);
                        }
                        ID2D1Factory1_UnregisterEffect(fac, &CLSID_T1434);
                    }
                    D3D11_TEXTURE2D_DESC td = { 0 };
                    td.Width = 64; td.Height = 64; td.MipLevels = 1; td.ArraySize = 1;
                    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM; td.SampleDesc.Count = 1;
                    td.Usage = D3D11_USAGE_DEFAULT; td.BindFlags = D3D11_BIND_RENDER_TARGET;
                    ID3D11Texture2D *tex = NULL;
                    if (SUCCEEDED(ID3D11Device_CreateTexture2D(d3d_dev, &td, NULL, &tex)) && tex) {
                        IDXGISurface *surf = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)tex, &IID_IDXGISurface, (void **)&surf)) && surf) {
                            D2D1_BITMAP_PROPERTIES1 bp = { 0 };
                            bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
                            bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
                            bp.dpiX = 96.0f; bp.dpiY = 96.0f;
                            bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
                            ID2D1Bitmap1 *bmp = NULL;
                            hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, surf, &bp, &bmp);
                            CHECK(hr == S_OK && bmp, "CreateBitmapFromDxgiSurface hr=%#lx", (unsigned long)hr);
                            if (bmp) {
                                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp);
                                ID2D1RenderTarget_SetDpi((ID2D1RenderTarget *)dc, 192.0f, 48.0f);
                                ID2D1SolidColorBrush *br = NULL;
                                D2D1_COLOR_F white = { 1.0f, 1.0f, 1.0f, 1.0f };
                                D2D1_COLOR_F black = { 0.0f, 0.0f, 0.0f, 1.0f };
                                ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &white, NULL, &br);
                                if (br) {
                                    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                                    ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &black);
                                    D2D1_ROUNDED_RECT rr2 = { { 4.0f, 16.0f, 28.0f, 112.0f }, 8.0f, 32.0f };
                                    ID2D1RenderTarget_DrawRoundedRectangle((ID2D1RenderTarget *)dc, &rr2, (ID2D1Brush *)br, 2.0f, NULL);
                                    hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                                    CHECK(hr == S_OK, "EndDraw non-uniform DPI rounded rect hr=%#lx", (unsigned long)hr);
                                    ID2D1SolidColorBrush_Release(br);
                                }
                                /* Read back pixel at (0,0) - must remain black (no miter spike overshoot!) */
                                D3D11_TEXTURE2D_DESC sd_st = td;
                                sd_st.Usage = D3D11_USAGE_STAGING; sd_st.BindFlags = 0; sd_st.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                                ID3D11Texture2D *stg = NULL;
                                if (SUCCEEDED(ID3D11Device_CreateTexture2D(d3d_dev, &sd_st, NULL, &stg)) && stg) {
                                    ID3D11DeviceContext_CopyResource(d3d_ctx, (ID3D11Resource *)stg, (ID3D11Resource *)tex);
                                    D3D11_MAPPED_SUBRESOURCE map = { 0 };
                                    if (SUCCEEDED(ID3D11DeviceContext_Map(d3d_ctx, (ID3D11Resource *)stg, 0, D3D11_MAP_READ, 0, &map))) {
                                        UINT32 corner = *(const UINT32 *)map.pData;
                                        CHECK((corner & 0x00FFFFFFu) == 0, "corner pixel should be black, got %#x", corner);
                                        ID3D11DeviceContext_Unmap(d3d_ctx, (ID3D11Resource *)stg, 0);
                                    }
                                    ID3D11Texture2D_Release(stg);
                                }
                                REL(bmp);
                            }
                            IDXGISurface_Release(surf);
                        }
                        ID3D11Texture2D_Release(tex);
                    }
                    REL(dc);
                }
                REL(d2d_dev);
            }
            IDXGIDevice_Release(dxgi_dev);
        }
        ID3D11DeviceContext_Release(d3d_ctx);
        ID3D11Device_Release(d3d_dev);
    }
    REL(fac);
}

/* ---- 4. OpenGL: Core implicit EXT FBO/RBO, ARB/ATI legacy, GL_EXT_memory_object_win32 / semaphore_win32, foreign-process GetDC ---- */
#define WGL_CONTEXT_MAJOR_VERSION_ARB 0x2091
#define WGL_CONTEXT_MINOR_VERSION_ARB 0x2092
#define WGL_CONTEXT_PROFILE_MASK_ARB  0x9126
#define WGL_CONTEXT_CORE_PROFILE_BIT_ARB 0x00000001
#define GL_FRAMEBUFFER_EXT 0x8D40
#define GL_RENDERBUFFER_EXT 0x8D41
#define GL_VERTEX_PROGRAM_ARB 0x8620
#define GL_PROGRAM_FORMAT_ASCII_ARB 0x8875
#define GL_HANDLE_TYPE_OPAQUE_WIN32_EXT     0x9587
#define GL_HANDLE_TYPE_OPAQUE_WIN32_KMT_EXT 0x9588

typedef struct { WCHAR DeviceName[32]; UINT hAdapter; struct { DWORD lo; LONG hi; } Luid; UINT VidPnSourceId; } KMT_OPENADAPTERFROMGDIDISPLAYNAME_;
typedef struct { union { UINT hAdapter; void *pAdapter; }; UINT Flags; UINT hDevice; void *pCmd; UINT CmdSz; void *pAlloc; UINT AllocSz; void *pPatch; UINT PatchSz; } KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct { UINT64 FenceValue; } Fence;
        BYTE pad[64];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2_;
typedef struct { UINT hDevice; UINT hSyncObject; KMT_SYNCINFO2_ Info; } KMT_CREATESYNC2_;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;

static int has_ext_tok(const char *exts, const char *tok)
{
    if (!exts || !tok) return 0;
    size_t n = strlen(tok);
    for (const char *p = exts; (p = strstr(p, tok)); p += n) {
        if ((p == exts || p[-1] == ' ') && (p[n] == '\0' || p[n] == ' ')) return 1;
    }
    return 0;
}

static void test_opengl_and_foreign_dc(const char *exe_path)
{
    /* Foreign-process GetDC(hwnd) */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    CHECK(CreatePipe(&rd, &wr, &sa, 0), "CreatePipe");
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-hwnd %llu", exe_path, (unsigned long long)(uintptr_t)wr);
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    CHECK(spawned, "spawn child for foreign HWND");
    if (spawned) {
        UINT64 raw_hwnd = 0;
        DWORD got = 0;
        if (ReadFile(rd, &raw_hwnd, sizeof(raw_hwnd), &got, NULL) && got == sizeof(raw_hwnd) && raw_hwnd) {
            HWND fhwnd = (HWND)(uintptr_t)raw_hwnd;
            HDC fdc = GetDC(fhwnd);
            CHECK(fdc != NULL, "GetDC(foreign_hwnd) returned NULL (err=%lu)", (unsigned long)GetLastError());
            if (fdc) CHECK(ReleaseDC(fhwnd, fdc) != 0, "ReleaseDC(foreign_hwnd)");
        } else {
            CHECK(0, "failed to read child HWND (got=%lu)", (unsigned long)got);
        }
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(rd);

    /* OpenGL Core Profile + EXT_memory_object_win32 + EXT_semaphore_win32 */
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"gl1434", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowW for GL");
    HDC hdc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
                                  PFD_TYPE_RGBA, 32 };
    int pf = ChoosePixelFormat(hdc, &pfd);
    CHECK(pf > 0 && SetPixelFormat(hdc, pf, &pfd), "Choose/SetPixelFormat");
    HGLRC rc = wglCreateContext(hdc);
    CHECK(rc && wglMakeCurrent(hdc, rc), "wglCreateContext/MakeCurrent");
    if (rc) {
        const char *exts = (const char *)glGetString(GL_EXTENSIONS);
        CHECK(exts != NULL && glGetError() == GL_NO_ERROR, "glGetString(GL_EXTENSIONS)");
        int has_mem = has_ext_tok(exts, "GL_EXT_memory_object_win32");
        int has_sem = has_ext_tok(exts, "GL_EXT_semaphore_win32");
        CHECK(has_mem, "GL_EXT_memory_object_win32 advertised");
        CHECK(has_sem, "GL_EXT_semaphore_win32 advertised");

        typedef void (WINAPI *pGenSem)(GLsizei, GLuint *);
        typedef void (WINAPI *pDelSem)(GLsizei, const GLuint *);
        typedef GLboolean (WINAPI *pIsSem)(GLuint);
        typedef void (WINAPI *pImpSemH)(GLuint, GLenum, void *);
        pGenSem fn_gsem = (pGenSem)(void *)wglGetProcAddress("glGenSemaphoresEXT");
        pDelSem fn_dsem = (pDelSem)(void *)wglGetProcAddress("glDeleteSemaphoresEXT");
        pIsSem fn_issem = (pIsSem)(void *)wglGetProcAddress("glIsSemaphoreEXT");
        pImpSemH fn_impsem = (pImpSemH)(void *)wglGetProcAddress("glImportSemaphoreWin32HandleEXT");
        CHECK(fn_gsem && fn_dsem && fn_issem && fn_impsem, "GL_EXT_semaphore_win32 procs");

        /* Import native D3DKMT fence via implicit semaphore name (1) and verify glIsSemaphoreEXT */
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        typedef NTSTATUS (WINAPI *pKmt)(void *);
        pKmt fn_oa = (pKmt)(void *)GetProcAddress(gdi, "D3DKMTOpenAdapterFromGdiDisplayName");
        pKmt fn_cd = (pKmt)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
        pKmt fn_cs2 = (pKmt)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
        pKmt fn_ds = (pKmt)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
        pKmt fn_dd = (pKmt)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
        pKmt fn_ca = (pKmt)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
        if (fn_impsem && fn_oa && fn_cd && fn_cs2 && fn_ds && fn_dd && fn_ca) {
            KMT_OPENADAPTERFROMGDIDISPLAYNAME_ oa = { 0 };
            wcscpy(oa.DeviceName, L"\\\\.\\DISPLAY1");
            if (fn_oa(&oa) == ST_SUCCESS) {
                KMT_CREATEDEVICE_ cd = { 0 }; cd.hAdapter = oa.hAdapter;
                if (fn_cd(&cd) == ST_SUCCESS) {
                    KMT_CREATESYNC2_ cs = { 0 };
                    cs.hDevice = cd.hDevice;
                    cs.Info.Type = 3; /* D3DDDI_FENCE */
                    cs.Info.Flags = 1; /* Shared */
                    if (fn_cs2(&cs) == ST_SUCCESS) {
                        fn_impsem(0, GL_HANDLE_TYPE_OPAQUE_WIN32_KMT_EXT, (void *)(uintptr_t)cs.Info.SharedHandle);
                        CHECK(glGetError() == GL_INVALID_VALUE, "glImportSemaphoreWin32HandleEXT(0) -> GL_INVALID_VALUE");
                        GLuint imp_id = 42;
                        fn_impsem(imp_id, GL_HANDLE_TYPE_OPAQUE_WIN32_KMT_EXT, (void *)(uintptr_t)cs.Info.SharedHandle);
                        CHECK(glGetError() == GL_NO_ERROR, "glImportSemaphoreWin32HandleEXT(D3DDDI_FENCE) err");
                        CHECK(fn_issem(imp_id) == GL_TRUE, "glIsSemaphoreEXT(42) == GL_TRUE");
                        fn_dsem(1, &imp_id);
                        CHECK(fn_issem(imp_id) == GL_FALSE, "glIsSemaphoreEXT(42) after delete");
                        KMT_DESTROYSYNC_ ds = { cs.hSyncObject };
                        fn_ds(&ds);
                    }
                    KMT_DESTROYDEVICE_ dd2 = { cd.hDevice };
                    fn_dd(&dd2);
                }
                KMT_CLOSEADAPTER_ ca2 = { oa.hAdapter };
                fn_ca(&ca2);
            }
        }

        /* Core Profile 3.3: implicit glBindFramebufferEXT / glBindRenderbufferEXT + ARB/ATI legacy */
        typedef HGLRC (WINAPI *pCreateCtxAttribs)(HDC, HGLRC, const int *);
        pCreateCtxAttribs fn_cca = (pCreateCtxAttribs)(void *)wglGetProcAddress("wglCreateContextAttribsARB");
        if (fn_cca) {
            const int attrs[] = { WGL_CONTEXT_MAJOR_VERSION_ARB, 3, WGL_CONTEXT_MINOR_VERSION_ARB, 3,
                                  WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_CORE_PROFILE_BIT_ARB, 0 };
            HGLRC crc = fn_cca(hdc, NULL, attrs);
            CHECK(crc && wglMakeCurrent(hdc, crc), "3.3 Core Profile context");
            if (crc) {
                typedef void (WINAPI *pGenFB)(GLsizei, GLuint *);
                typedef void (WINAPI *pBindFB)(GLenum, GLuint);
                typedef void (WINAPI *pDelFB)(GLsizei, const GLuint *);
                typedef GLboolean (WINAPI *pIsFB)(GLuint);
                typedef void (WINAPI *pBindRB)(GLenum, GLuint);
                typedef void (WINAPI *pDelRB)(GLsizei, const GLuint *);
                typedef void (WINAPI *pGenProgARB)(GLsizei, GLuint *);
                typedef void (WINAPI *pBindProgARB)(GLenum, GLuint);
                typedef void (WINAPI *pProgStrARB)(GLenum, GLenum, GLsizei, const void *);
                typedef void (WINAPI *pDelProgARB)(GLsizei, const GLuint *);
                typedef GLuint (WINAPI *pGenFSATI)(GLuint);
                typedef void (WINAPI *pBindFSATI)(GLuint);
                typedef void (WINAPI *pDelFSATI)(GLuint);
                pGenFB fn_gfb = (pGenFB)(void *)wglGetProcAddress("glGenFramebuffers");
                pBindFB fn_bfb_core = (pBindFB)(void *)wglGetProcAddress("glBindFramebuffer");
                pDelFB fn_dfb_core = (pDelFB)(void *)wglGetProcAddress("glDeleteFramebuffers");
                pIsFB fn_isfb = (pIsFB)(void *)wglGetProcAddress("glIsFramebuffer");
                pBindFB fn_bfb = (pBindFB)(void *)wglGetProcAddress("glBindFramebufferEXT");
                pDelFB fn_dfb = (pDelFB)(void *)wglGetProcAddress("glDeleteFramebuffersEXT");
                pBindRB fn_brb = (pBindRB)(void *)wglGetProcAddress("glBindRenderbufferEXT");
                pDelRB fn_drb = (pDelRB)(void *)wglGetProcAddress("glDeleteRenderbuffersEXT");
                pGenProgARB fn_gparb = (pGenProgARB)(void *)wglGetProcAddress("glGenProgramsARB");
                pBindProgARB fn_bparb = (pBindProgARB)(void *)wglGetProcAddress("glBindProgramARB");
                pProgStrARB fn_psarb = (pProgStrARB)(void *)wglGetProcAddress("glProgramStringARB");
                pDelProgARB fn_dparb = (pDelProgARB)(void *)wglGetProcAddress("glDeleteProgramsARB");
                pGenFSATI fn_gfsati = (pGenFSATI)(void *)wglGetProcAddress("glGenFragmentShadersATI");
                pBindFSATI fn_bfsati = (pBindFSATI)(void *)wglGetProcAddress("glBindFragmentShaderATI");
                pDelFSATI fn_dfsati = (pDelFSATI)(void *)wglGetProcAddress("glDeleteFragmentShaderATI");
                if (fn_bfb && fn_dfb && fn_gfb && fn_bfb_core && fn_dfb_core && fn_isfb) {
                    GLuint fid = 2;
                    fn_bfb(GL_FRAMEBUFFER_EXT, fid);
                    CHECK(glGetError() == GL_NO_ERROR, "Core glBindFramebufferEXT(2) implicit 1st bind");
                    fn_bfb(GL_FRAMEBUFFER_EXT, 0);
                    fn_bfb(GL_FRAMEBUFFER_EXT, fid);
                    CHECK(glGetError() == GL_NO_ERROR, "Core glBindFramebufferEXT(2) implicit 2nd bind");
                    fn_bfb(GL_FRAMEBUFFER_EXT, 0);

                    /* Generate real host FBOs (typically {2,3,4,5}); deleting implicit guest ID 2 must
                     * delete only its mapped host ID (1) and NOT clobber real host FBO 2. */
                    GLuint gen_fbs[4] = { 0 };
                    fn_gfb(4, gen_fbs);
                    CHECK(glGetError() == GL_NO_ERROR && gen_fbs[3] != 0, "Core glGenFramebuffers(4)");
                    fn_bfb_core(GL_FRAMEBUFFER_EXT, gen_fbs[3]);
                    CHECK(glGetError() == GL_NO_ERROR && fn_isfb(gen_fbs[3]) == GL_TRUE, "Core bind generated FBO");
                    fn_bfb_core(GL_FRAMEBUFFER_EXT, 0);

                    fn_dfb(1, &fid);
                    CHECK(glGetError() == GL_NO_ERROR, "Core glDeleteFramebuffersEXT(2)");
                    CHECK(fn_isfb(gen_fbs[3]) == GL_TRUE, "generated FBO still live after implicit delete");

                    GLuint gen_fbs2[4] = { 0 };
                    fn_gfb(4, gen_fbs2);
                    int clobbered = 0;
                    for (int i = 0; i < 4; i++) {
                        for (int j = 0; j < 4; j++) {
                            if (gen_fbs2[i] && gen_fbs2[i] == gen_fbs[j]) clobbered = 1;
                        }
                    }
                    CHECK(!clobbered, "deleting implicit FBO must not free/clobber glGenFramebuffers ID");
                    fn_dfb_core(4, gen_fbs);
                    fn_dfb_core(4, gen_fbs2);
                }
                if (fn_brb && fn_drb) {
                    GLuint rid = 9;
                    fn_brb(GL_RENDERBUFFER_EXT, rid);
                    CHECK(glGetError() == GL_NO_ERROR, "Core glBindRenderbufferEXT(9) implicit 1st bind");
                    fn_brb(GL_RENDERBUFFER_EXT, 0);
                    fn_brb(GL_RENDERBUFFER_EXT, rid);
                    CHECK(glGetError() == GL_NO_ERROR, "Core glBindRenderbufferEXT(9) implicit 2nd bind");
                    fn_brb(GL_RENDERBUFFER_EXT, 0);
                    fn_drb(1, &rid);
                    CHECK(glGetError() == GL_NO_ERROR, "Core glDeleteRenderbuffersEXT(9)");
                }
                CHECK(fn_gparb && fn_bparb && fn_psarb && fn_dparb && fn_gfsati && fn_bfsati && fn_dfsati,
                      "Core Profile legacy ARB/ATI program entry points exported");
                if (fn_gparb && fn_bparb && fn_psarb && fn_dparb) {
                    GLuint progs[2] = { 0, 0 };
                    fn_gparb(2, progs);
                    CHECK(glGetError() == GL_NO_ERROR && progs[0] != 0 && progs[1] != 0 && progs[0] != progs[1],
                          "Core glGenProgramsARB -> %u, %u", progs[0], progs[1]);
                    fn_bparb(GL_VERTEX_PROGRAM_ARB, progs[0]);
                    fn_psarb(GL_VERTEX_PROGRAM_ARB, GL_PROGRAM_FORMAT_ASCII_ARB, 0, "");
                    fn_bparb(GL_VERTEX_PROGRAM_ARB, 0);
                    fn_dparb(2, progs);
                    CHECK(glGetError() == GL_NO_ERROR, "Core ARB program bind/string/delete");
                }
                if (fn_gfsati && fn_bfsati && fn_dfsati) {
                    GLuint ati = fn_gfsati(2);
                    CHECK(glGetError() == GL_NO_ERROR && ati != 0, "Core glGenFragmentShadersATI -> %u", ati);
                    fn_bfsati(ati);
                    fn_bfsati(0);
                    fn_dfsati(ati);
                    CHECK(glGetError() == GL_NO_ERROR, "Core ATI fragment shader bind/delete");
                }
                wglMakeCurrent(NULL, NULL);
                wglDeleteContext(crc);
            }
        }
        wglMakeCurrent(NULL, NULL);
        wglDeleteContext(rc);
    }
    ReleaseDC(hwnd, hdc);
    DestroyWindow(hwnd);
}

/* ---- 5. Vulkan / D3DKMT: compatibleHandleTypes, maxTimelineSemaphoreValueDifference, ext semaphores, NT lifetime ---- */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OBJECT_ATTRIBUTES_;
typedef struct { DWORD dwDesiredAccess; OBJECT_ATTRIBUTES_ *pObjAttrib; HANDLE hNtHandle; } KMT_OPENNTHANDLEFROMNAME_;

static int child_import_timeline_sem(HANDLE sh)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return 2;
    PFN_vkGetInstanceProcAddr fn_gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    PFN_vkCreateInstance fn_ci = fn_gipa ? (PFN_vkCreateInstance)fn_gipa(NULL, "vkCreateInstance") : NULL;
    if (!fn_gipa || !fn_ci) return 3;
    const char *inst_exts[] = { "VK_KHR_get_physical_device_properties2", "VK_KHR_external_semaphore_capabilities" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "t1434c", 1, "t1434c", 1, VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, inst_exts };
    VkInstance inst = VK_NULL_HANDLE;
    if (fn_ci(&ici, NULL, &inst) != VK_SUCCESS || !inst) return 4;
    PFN_vkDestroyInstance fn_di = (PFN_vkDestroyInstance)fn_gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices fn_epd = (PFN_vkEnumeratePhysicalDevices)fn_gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkCreateDevice fn_cdev = (PFN_vkCreateDevice)fn_gipa(inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr fn_gdpa = (PFN_vkGetDeviceProcAddr)fn_gipa(inst, "vkGetDeviceProcAddr");
    uint32_t pd_cnt = 1;
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    int rc = 5;
    if (fn_epd && fn_epd(inst, &pd_cnt, &pd) == VK_SUCCESS && pd) {
        float prio = 1.0f;
        VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
        VkPhysicalDeviceTimelineSemaphoreFeatures tlf = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES, NULL, VK_TRUE };
        const char *dev_exts[] = { "VK_KHR_external_semaphore", "VK_KHR_external_semaphore_win32" };
        VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &tlf, 0, 1, &qci, 0, NULL, 2, dev_exts, NULL };
        VkDevice dev = VK_NULL_HANDLE;
        if (fn_cdev && fn_gdpa && fn_cdev(pd, &dci, NULL, &dev) == VK_SUCCESS && dev) {
            typedef VkResult (VKAPI_PTR *pImpSemH)(VkDevice, const void *);
            PFN_vkDestroyDevice fn_ddev = (PFN_vkDestroyDevice)fn_gdpa(dev, "vkDestroyDevice");
            PFN_vkCreateSemaphore fn_csem = (PFN_vkCreateSemaphore)fn_gdpa(dev, "vkCreateSemaphore");
            PFN_vkDestroySemaphore fn_dsem = (PFN_vkDestroySemaphore)fn_gdpa(dev, "vkDestroySemaphore");
            pImpSemH fn_ish = (pImpSemH)fn_gdpa(dev, "vkImportSemaphoreWin32HandleKHR");
            VkSemaphoreTypeCreateInfo stci = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
            VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &stci, 0 };
            VkSemaphore sem = VK_NULL_HANDLE;
            if (fn_csem && fn_dsem && fn_ish && fn_csem(dev, &sci, NULL, &sem) == VK_SUCCESS && sem) {
                struct { VkStructureType sType; const void *pNext; VkSemaphore sem; VkSemaphoreImportFlags flags; VkExternalSemaphoreHandleTypeFlagBits ht; HANDLE h; LPCWSTR name; } ihi =
                    { (VkStructureType)1000078000, NULL, sem, 0, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, sh, NULL };
                if (fn_ish(dev, &ihi) == VK_SUCCESS) rc = 0;
                else rc = 6;
                fn_dsem(dev, sem, NULL);
            }
            if (fn_ddev) fn_ddev(dev, NULL);
        }
    }
    if (fn_di) fn_di(inst, NULL);
    CloseHandle(sh);
    return rc;
}

static void test_vulkan_d3dkmt_fixes(const char *exe_path)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL, "LoadLibraryA(vulkan-1.dll) gle=%lu", (unsigned long)GetLastError());
    if (!vk) {
        printf("INFO: vulkan-1.dll unavailable, skipping Vulkan subtests\n");
        return;
    }
    PFN_vkGetInstanceProcAddr fn_gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    PFN_vkCreateInstance fn_ci = fn_gipa ? (PFN_vkCreateInstance)fn_gipa(NULL, "vkCreateInstance") : NULL;
    CHECK(fn_gipa != NULL && fn_ci != NULL, "vulkan-1.dll vkGetInstanceProcAddr/vkCreateInstance");
    if (!fn_gipa || !fn_ci) return;

    const char *inst_exts[] = { "VK_KHR_get_physical_device_properties2", "VK_KHR_external_memory_capabilities",
                                "VK_KHR_external_semaphore_capabilities" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "t1434", 1, "t1434", 1, VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 3, inst_exts };
    VkInstance inst = VK_NULL_HANDLE;
    if (fn_ci(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        printf("INFO: vkCreateInstance failed, skipping Vulkan subtests\n");
        return;
    }
    PFN_vkDestroyInstance fn_di = (PFN_vkDestroyInstance)fn_gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices fn_epd = (PFN_vkEnumeratePhysicalDevices)fn_gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkCreateDevice fn_cdev = (PFN_vkCreateDevice)fn_gipa(inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr fn_gdpa = (PFN_vkGetDeviceProcAddr)fn_gipa(inst, "vkGetDeviceProcAddr");
    uint32_t pd_cnt = 1;
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    if (!fn_epd || fn_epd(inst, &pd_cnt, &pd) != VK_SUCCESS || !pd) {
        if (fn_di) fn_di(inst, NULL);
        return;
    }

    /* 5a. maxTimelineSemaphoreValueDifference <= 0xffffffff */
    PFN_vkGetPhysicalDeviceProperties2 fn_gp2 = (PFN_vkGetPhysicalDeviceProperties2)fn_gipa(inst, "vkGetPhysicalDeviceProperties2");
    if (fn_gp2) {
        VkPhysicalDeviceTimelineSemaphoreProperties tlp = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_PROPERTIES, NULL, 0 };
        VkPhysicalDeviceVulkan12Properties v12 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES, &tlp };
        VkPhysicalDeviceProperties2 p2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, &v12 };
        fn_gp2(pd, &p2);
        CHECK(tlp.maxTimelineSemaphoreValueDifference <= 0xffffffffull, "tlp maxTimelineDiff=%llu", (unsigned long long)tlp.maxTimelineSemaphoreValueDifference);
        CHECK(v12.maxTimelineSemaphoreValueDifference <= 0xffffffffull, "v12 maxTimelineDiff=%llu", (unsigned long long)v12.maxTimelineSemaphoreValueDifference);
    }

    /* 5b. vkGetPhysicalDeviceImageFormatProperties2 compatibleHandleTypes == queried handleType */
    PFN_vkGetPhysicalDeviceImageFormatProperties2 fn_ifp2 = (PFN_vkGetPhysicalDeviceImageFormatProperties2)fn_gipa(inst, "vkGetPhysicalDeviceImageFormatProperties2");
    if (fn_ifp2) {
        VkPhysicalDeviceExternalImageFormatInfo eif = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, NULL,
                                                        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkPhysicalDeviceImageFormatInfo2 ifi = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2, &eif,
                                                 VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_OPTIMAL,
                                                 VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT, 0 };
        VkExternalImageFormatProperties efp = { VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES };
        VkImageFormatProperties2 ifp = { VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2, &efp };
        VkResult vr = fn_ifp2(pd, &ifi, &ifp);
        CHECK(vr == VK_SUCCESS, "ImageFormatProperties2 vr=%d", vr);
        if (vr == VK_SUCCESS) {
            CHECK(efp.externalMemoryProperties.compatibleHandleTypes == VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT,
                  "image compatibleHandleTypes=%#x want %#x", efp.externalMemoryProperties.compatibleHandleTypes,
                  VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT);
        }
    }

    /* 5c. vkGetPhysicalDeviceExternalSemaphoreProperties: EXPORTABLE | IMPORTABLE & exact compatibleHandleTypes */
    PFN_vkGetPhysicalDeviceExternalSemaphoreProperties fn_esp =
        (PFN_vkGetPhysicalDeviceExternalSemaphoreProperties)fn_gipa(inst, "vkGetPhysicalDeviceExternalSemaphoreProperties");
    if (fn_esp) {
        static const VkExternalSemaphoreHandleTypeFlagBits sem_hts[] = {
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE_BIT,
        };
        for (size_t i = 0; i < sizeof(sem_hts) / sizeof(sem_hts[0]); i++) {
            VkPhysicalDeviceExternalSemaphoreInfo esi = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_SEMAPHORE_INFO, NULL, sem_hts[i] };
            VkExternalSemaphoreProperties esp = { VK_STRUCTURE_TYPE_EXTERNAL_SEMAPHORE_PROPERTIES };
            fn_esp(pd, &esi, &esp);
            CHECK((esp.externalSemaphoreFeatures & (VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT)) ==
                  (VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT),
                  "sem features[%zu]=%#x", i, esp.externalSemaphoreFeatures);
            CHECK(esp.compatibleHandleTypes == sem_hts[i], "sem compat[%zu]=%#x want %#x", i, esp.compatibleHandleTypes, sem_hts[i]);
        }
    }

    /* 5d. Create Vulkan device with external memory + semaphore win32 + timeline semaphore */
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkPhysicalDeviceTimelineSemaphoreFeatures tlf = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES, NULL, VK_TRUE };
    const char *dev_exts[] = { "VK_KHR_external_memory", "VK_KHR_external_memory_win32",
                               "VK_KHR_external_semaphore", "VK_KHR_external_semaphore_win32" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &tlf, 0, 1, &qci, 0, NULL, 4, dev_exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (fn_cdev && fn_gdpa && fn_cdev(pd, &dci, NULL, &dev) == VK_SUCCESS && dev) {
        typedef VkResult (VKAPI_PTR *pGetSemH)(VkDevice, const void *, HANDLE *);
        typedef VkResult (VKAPI_PTR *pImpSemH)(VkDevice, const void *);
        typedef VkResult (VKAPI_PTR *pGetMemH)(VkDevice, const void *, HANDLE *);
        PFN_vkDestroyDevice fn_ddev = (PFN_vkDestroyDevice)fn_gdpa(dev, "vkDestroyDevice");
        PFN_vkCreateSemaphore fn_csem = (PFN_vkCreateSemaphore)fn_gdpa(dev, "vkCreateSemaphore");
        PFN_vkDestroySemaphore fn_dsem = (PFN_vkDestroySemaphore)fn_gdpa(dev, "vkDestroySemaphore");
        PFN_vkAllocateMemory fn_amem = (PFN_vkAllocateMemory)fn_gdpa(dev, "vkAllocateMemory");
        PFN_vkFreeMemory fn_fmem = (PFN_vkFreeMemory)fn_gdpa(dev, "vkFreeMemory");
        pGetSemH fn_gsh = (pGetSemH)fn_gdpa(dev, "vkGetSemaphoreWin32HandleKHR");
        pImpSemH fn_ish = (pImpSemH)fn_gdpa(dev, "vkImportSemaphoreWin32HandleKHR");
        pGetMemH fn_gmh = (pGetMemH)fn_gdpa(dev, "vkGetMemoryWin32HandleKHR");

        /* Export & import timeline NT semaphore */
        if (fn_csem && fn_dsem && fn_gsh && fn_ish) {
            VkExportSemaphoreCreateInfo esci = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            VkSemaphoreTypeCreateInfo stci = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, &esci, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
            VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &stci, 0 };
            VkSemaphore sem_exp = VK_NULL_HANDLE, sem_imp = VK_NULL_HANDLE;
            VkResult vr = fn_csem(dev, &sci, NULL, &sem_exp);
            CHECK(vr == VK_SUCCESS && sem_exp, "vkCreateSemaphore timeline export vr=%d", vr);
            if (vr == VK_SUCCESS) {
                struct { VkStructureType sType; const void *pNext; VkSemaphore sem; VkExternalSemaphoreHandleTypeFlagBits ht; } ghi =
                    { (VkStructureType)1000078004, NULL, sem_exp, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                HANDLE sh = NULL;
                vr = fn_gsh(dev, &ghi, &sh);
                CHECK(vr == VK_SUCCESS && sh != NULL, "vkGetSemaphoreWin32HandleKHR timeline NT vr=%d", vr);
                if (vr == VK_SUCCESS && sh) {
                    VkSemaphoreTypeCreateInfo stci2 = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
                    VkSemaphoreCreateInfo sci2 = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &stci2, 0 };
                    if (fn_csem(dev, &sci2, NULL, &sem_imp) == VK_SUCCESS) {
                        struct { VkStructureType sType; const void *pNext; VkSemaphore sem; VkSemaphoreImportFlags flags; VkExternalSemaphoreHandleTypeFlagBits ht; HANDLE h; LPCWSTR name; } ihi =
                            { (VkStructureType)1000078000, NULL, sem_imp, 0, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, sh, NULL };
                        vr = fn_ish(dev, &ihi);
                        CHECK(vr == VK_SUCCESS, "vkImportSemaphoreWin32HandleKHR timeline NT vr=%d", vr);
                        fn_dsem(dev, sem_imp, NULL);
                    }
                    /* Cross-process NT handle transfer must preserve sw_sem flag across bundle export/import */
                    if (SetHandleInformation(sh, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
                        char cmd[MAX_PATH + 64];
                        snprintf(cmd, sizeof(cmd), "\"%s\" --child-sem %llu", exe_path, (unsigned long long)(uintptr_t)sh);
                        STARTUPINFOA si = { sizeof(si) };
                        PROCESS_INFORMATION pi = { 0 };
                        BOOL sp = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
                        CHECK(sp, "spawn child for cross-process timeline NT semaphore import");
                        if (sp) {
                            DWORD wr = WaitForSingleObject(pi.hProcess, 10000);
                            DWORD ec = 99;
                            GetExitCodeProcess(pi.hProcess, &ec);
                            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "child timeline NT sem import wr=%lu ec=%lu",
                                  (unsigned long)wr, (unsigned long)ec);
                            CloseHandle(pi.hThread);
                            CloseHandle(pi.hProcess);
                        }
                    }
                    CloseHandle(sh);
                }
                fn_dsem(dev, sem_exp, NULL);
            }
        }

        /* Named NT shared VkDeviceMemory lifetime across CloseHandle */
        if (fn_amem && fn_fmem && fn_gmh) {
            WCHAR obj_name[64];
            WCHAR full_path[128];
            swprintf(obj_name, 64, L"__t1434_vk_mem_%lu", (unsigned long)GetCurrentProcessId());
            swprintf(full_path, 128, L"\\Sessions\\1\\BaseNamedObjects\\%s", obj_name);
            VkExportMemoryAllocateInfo emai = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            struct { VkStructureType sType; const void *pNext; const SECURITY_ATTRIBUTES *pAttr; DWORD dwAccess; LPCWSTR name; } emwh =
                { (VkStructureType)1000073001, &emai, NULL, GENERIC_ALL, obj_name };
            VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &emwh, 4096, 0 };
            VkDeviceMemory mem_exp = VK_NULL_HANDLE, mem_imp = VK_NULL_HANDLE;
            if (fn_amem(dev, &mai, NULL, &mem_exp) == VK_SUCCESS && mem_exp) {
                struct { VkStructureType sType; const void *pNext; VkDeviceMemory mem; VkExternalMemoryHandleTypeFlagBits ht; } gmhi =
                    { (VkStructureType)1000073004, NULL, mem_exp, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                HANDLE mh = NULL;
                if (fn_gmh(dev, &gmhi, &mh) == VK_SUCCESS && mh) {
                    fn_fmem(dev, mem_exp, NULL);
                    mem_exp = VK_NULL_HANDLE;

                    struct { VkStructureType sType; const void *pNext; VkExternalMemoryHandleTypeFlagBits ht; HANDLE h; LPCWSTR name; } imwh =
                        { (VkStructureType)1000073000, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, obj_name };
                    VkMemoryAllocateInfo mai2 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imwh, 4096, 0 };
                    DWORD hc_before = 0, hc_after = 0;
                    BOOL hc_ok1 = GetProcessHandleCount(GetCurrentProcess(), &hc_before);
                    VkResult vr = fn_amem(dev, &mai2, NULL, &mem_imp);
                    BOOL hc_ok2 = GetProcessHandleCount(GetCurrentProcess(), &hc_after);
                    CHECK(vr == VK_SUCCESS && mem_imp, "import named VkDeviceMemory vr=%d", vr);
                    CHECK(hc_ok1 && hc_ok2 && hc_after == hc_before,
                          "vkAllocateMemory NT import must not leak/add guest handle slot (%lu -> %lu)",
                          (unsigned long)hc_before, (unsigned long)hc_after);
                    CloseHandle(mh);

                    typedef NTSTATUS (WINAPI *pOpenName)(void *);
                    pOpenName fn_on = (pOpenName)(void *)GetProcAddress(GetModuleHandleA("gdi32.dll"), "D3DKMTOpenNtHandleFromName");
                    if (fn_on && mem_imp) {
                        UNICODE_STRING_ us = { (USHORT)(wcslen(full_path) * sizeof(WCHAR)), (USHORT)((wcslen(full_path) + 1) * sizeof(WCHAR)), full_path };
                        OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x80 /* OBJ_OPENIF */, NULL, NULL };
                        KMT_OPENNTHANDLEFROMNAME_ op = { GENERIC_ALL, &oa, NULL };
                        NTSTATUS st = fn_on(&op);
                        CHECK(st == ST_SUCCESS && op.hNtHandle != NULL, "OpenNtHandleFromName while imported mem alive st=%#lx", (unsigned long)st);
                        fn_fmem(dev, mem_imp, NULL);
                        mem_imp = VK_NULL_HANDLE;
                        if (op.hNtHandle) CloseHandle(op.hNtHandle);
                        op.hNtHandle = NULL;
                        st = fn_on(&op);
                        CHECK(st == ST_OBJECT_NAME_NOT_FOUND, "OpenNtHandleFromName after free+close st=%#lx", (unsigned long)st);
                    }
                    if (mem_imp) fn_fmem(dev, mem_imp, NULL);
                }
                if (mem_exp) fn_fmem(dev, mem_exp, NULL);
            }
        }
        if (fn_ddev) fn_ddev(dev, NULL);
    }
    if (fn_di) fn_di(inst, NULL);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--child-hwnd")) {
        HANDLE wr = (HANDLE)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        HWND h = CreateWindowExW(0, L"STATIC", L"child1434", WS_POPUP, 0, 0, 32, 32, NULL, NULL, GetModuleHandleW(NULL), NULL);
        UINT64 val = (UINT64)(uintptr_t)h;
        DWORD nw = 0;
        WriteFile(wr, &val, sizeof(val), &nw, NULL);
        CloseHandle(wr);
        Sleep(300);
        if (h) DestroyWindow(h);
        return 0;
    }

    if (argc >= 3 && !strcmp(argv[1], "--child-sem")) {
        HANDLE sh = (HANDLE)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        return child_import_timeline_sem(sh);
    }

    test_devenum_matching_id();
    test_ddraw_parity();
    test_d2d1_fixes();
    test_opengl_and_foreign_dc(argv[0]);
    test_vulkan_d3dkmt_fixes(argv[0]);

    if (fails) {
        printf("TEST_CONF_GFX_D3DKMT_GL_1434 FAILED (%d/%d)\n", fails, checks);
        return 1;
    }
    printf("TEST_CONF_GFX_D3DKMT_GL_1434 OK (%d checks)\n", checks);
    return 0;
}
