/*
 * Phase 2 Wave 2Q (w1440-p2-com-notimpl-w4) dual-arch regression test:
 * Exercises newly implemented COM methods + invalid-arg/NULL edge cases across:
 *   1. src/ddraw.cpp         (IDirect3DDevice7 43 methods)
 *   2. src/p2_web_ifaces.cpp (SimpleSaxTypeInfo 15 ITypeInfo methods + TypeComp/TypeLib)
 *   3. src/shell32_pidl.cpp  (ITransferSource/Destination, IShellItem2/Array, GetDataHere, WinRT bridges)
 *   4. src/shell32_ui.cpp    (IImageList2, IShellView2/IFolderView2/IShellFolderView, SHOpenOrGetFolderView, adorner)
 *   5. src/shell_ext.cpp     (SHCreateAssociationRegistration, SHOpenWithDialog, StdAccessible IDispatch, SHELL32_*, oleacc)
 *   6. src/dmusic.cpp        (Win11-required E_NOTIMPL parity checks)
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================== 1. ddraw.cpp (IDirect3DDevice7) */

static const GUID kIID_IDirectDraw7          = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9,0x2f,0x00,0x60,0x97,0x97,0xea,0x5b } };
static const GUID kIID_IDirect3D7            = { 0xf5049e77, 0x4861, 0x11d2, { 0xa4,0x07,0x00,0xa0,0xc9,0x06,0x29,0xa8 } };
static const GUID kIID_IDirect3DHALDevice    = { 0x84e63de0, 0x46aa, 0x11cf, { 0x81,0x6f,0x00,0x00,0xc0,0x20,0x15,0x6e } };
static const GUID kIID_IDirect3DDevice7      = { 0xf5049e79, 0x4861, 0x11d2, { 0xa4,0x07,0x00,0xa0,0xc9,0x06,0x29,0xa8 } };

typedef struct { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; } DD_PF;
typedef struct { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; } DD_CAPS2;
typedef struct { DWORD lo, hi; } DD_CK;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DD_CK ckDestOverlay, ckDestBlt, ckSrcOverlay, ckSrcBlt;
    DD_PF ddpfPixelFormat;
    DD_CAPS2 ddsCaps;
    DWORD dwTextureStage;
} DD_SD2;

typedef struct { DWORD dwX, dwY, dwWidth, dwHeight; float dvMinZ, dvMaxZ; } D3D_VP7;
typedef struct { float diffuse[4], ambient[4], specular[4], emissive[4], power; } D3D_MAT7;
typedef struct {
    DWORD dltType;
    float diffuse[4], specular[4], ambient[4];
    float pos[3], dir[3];
    float range, falloff, atten0, atten1, atten2, theta, phi;
} D3D_LIGHT7;
typedef struct { DWORD dwFlags, dwStatus; float minx, maxx, miny, maxy, minz, maxz; } D3D_CLIPSTATUS;
typedef struct { DWORD dwSize, misc, raster, zcmp, srcb, dstb, acmp, shade, texcaps, texflt, texbld, texaddr, sw, sh; } D3D_PCAPS;
typedef struct {
    DWORD dwDevCaps;
    D3D_PCAPS dpcLineCaps, dpcTriCaps;
    DWORD dwDeviceRenderBitDepth, dwDeviceZBufferBitDepth;
    DWORD dwMinTextureWidth, dwMinTextureHeight, dwMaxTextureWidth, dwMaxTextureHeight;
    DWORD dwMaxTextureRepeat, dwMaxTextureAspectRatio, dwMaxAnisotropy;
    float dvGuardBandLeft, dvGuardBandTop, dvGuardBandRight, dvGuardBandBottom, dvExtentsAdjust;
    DWORD dwStencilCaps, dwFVFCaps, dwTextureOpCaps;
    WORD wMaxTextureBlendStages, wMaxSimultaneousTextures;
    DWORD dwMaxActiveLights;
    float dvMaxVertexW;
    GUID deviceGUID;
    WORD wMaxUserClipPlanes, wMaxVertexBlendMatrices;
    DWORD dwVertexProcessingCaps;
    DWORD dwReserved1, dwReserved2, dwReserved3, dwReserved4;
} D3D_DESC7;
#pragma pack(push, 4)
typedef struct { void *lpvData; DWORD dwStride; } D3D_STRIDE;
typedef struct { D3D_STRIDE pos, norm, diff, spec, tex[8]; } D3D_STRIDED;
#pragma pack(pop)

typedef struct IDD7Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[3];
    HRESULT (WINAPI *CreateSurface)(void *, DD_SD2 *, void **, void *);
    void   *pad2[13];
    HRESULT (WINAPI *SetCooperativeLevel)(void *, HWND, DWORD);
} IDD7Vtbl;
typedef struct { IDD7Vtbl *v; } IDD7;

typedef struct IDDS7Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[22];
    HRESULT (WINAPI *Lock)(void *, RECT *, DD_SD2 *, DWORD, HANDLE);
    void   *pad2[5];
    HRESULT (WINAPI *Unlock)(void *, RECT *);
} IDDS7Vtbl;
typedef struct { IDDS7Vtbl *v; } IDDS7;

typedef struct ID3D7Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *EnumDevices)(void *, void *, void *);
    HRESULT (WINAPI *CreateDevice)(void *, const GUID *, void *, void **);
} ID3D7Vtbl;
typedef struct { ID3D7Vtbl *v; } ID3D7;

typedef struct IDev7Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCaps)(void *, D3D_DESC7 *);
    HRESULT (WINAPI *EnumTextureFormats)(void *, void *, void *);
    HRESULT (WINAPI *BeginScene)(void *);
    HRESULT (WINAPI *EndScene)(void *);
    HRESULT (WINAPI *GetDirect3D)(void *, void **);
    HRESULT (WINAPI *SetRenderTarget)(void *, void *, DWORD);
    HRESULT (WINAPI *GetRenderTarget)(void *, void **);
    HRESULT (WINAPI *Clear)(void *, DWORD, RECT *, DWORD, DWORD, float, DWORD);
    HRESULT (WINAPI *SetTransform)(void *, DWORD, const float *);
    HRESULT (WINAPI *GetTransform)(void *, DWORD, float *);
    HRESULT (WINAPI *SetViewport)(void *, const D3D_VP7 *);
    HRESULT (WINAPI *MultiplyTransform)(void *, DWORD, const float *);
    HRESULT (WINAPI *GetViewport)(void *, D3D_VP7 *);
    HRESULT (WINAPI *SetMaterial)(void *, const D3D_MAT7 *);
    HRESULT (WINAPI *GetMaterial)(void *, D3D_MAT7 *);
    HRESULT (WINAPI *SetLight)(void *, DWORD, const D3D_LIGHT7 *);
    HRESULT (WINAPI *GetLight)(void *, DWORD, D3D_LIGHT7 *);
    HRESULT (WINAPI *SetRenderState)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetRenderState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *BeginStateBlock)(void *);
    HRESULT (WINAPI *EndStateBlock)(void *, DWORD *);
    HRESULT (WINAPI *PreLoad)(void *, void *);
    HRESULT (WINAPI *DrawPrimitive)(void *, DWORD, DWORD, void *, DWORD, DWORD);
    HRESULT (WINAPI *DrawIndexedPrimitive)(void *, DWORD, DWORD, void *, DWORD, WORD *, DWORD, DWORD);
    HRESULT (WINAPI *SetClipStatus)(void *, const D3D_CLIPSTATUS *);
    HRESULT (WINAPI *GetClipStatus)(void *, D3D_CLIPSTATUS *);
    HRESULT (WINAPI *DrawPrimitiveStrided)(void *, DWORD, DWORD, const D3D_STRIDED *, DWORD, DWORD);
    HRESULT (WINAPI *DrawIndexedPrimitiveStrided)(void *, DWORD, DWORD, const D3D_STRIDED *, DWORD, WORD *, DWORD, DWORD);
    HRESULT (WINAPI *DrawPrimitiveVB)(void *, DWORD, void *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *DrawIndexedPrimitiveVB)(void *, DWORD, void *, DWORD, DWORD, WORD *, DWORD, DWORD);
    HRESULT (WINAPI *ComputeSphereVisibility)(void *, const float *, const float *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *GetTexture)(void *, DWORD, void **);
    HRESULT (WINAPI *SetTexture)(void *, DWORD, void *);
    HRESULT (WINAPI *GetTextureStageState)(void *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *SetTextureStageState)(void *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *ValidateDevice)(void *, DWORD *);
    HRESULT (WINAPI *ApplyStateBlock)(void *, DWORD);
    HRESULT (WINAPI *CaptureStateBlock)(void *, DWORD);
    HRESULT (WINAPI *DeleteStateBlock)(void *, DWORD);
    HRESULT (WINAPI *CreateStateBlock)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *Load)(void *, void *, POINT *, void *, RECT *, DWORD);
    HRESULT (WINAPI *LightEnable)(void *, DWORD, BOOL);
    HRESULT (WINAPI *GetLightEnable)(void *, DWORD, BOOL *);
    HRESULT (WINAPI *SetClipPlane)(void *, DWORD, const float *);
    HRESULT (WINAPI *GetClipPlane)(void *, DWORD, float *);
    HRESULT (WINAPI *GetInfo)(void *, DWORD, void *, DWORD);
} IDev7Vtbl;
typedef struct { IDev7Vtbl *v; } IDev7;

static HRESULT WINAPI enum_tex_cb(DD_PF *pf, void *ctx)
{
    int *cnt = (int *)ctx;
    if (pf && pf->dwSize == sizeof(DD_PF)) (*cnt)++;
    return 1; /* D3DENUMRET_OK */
}

static HRESULT WINAPI enum_tex_cancel_cb(DD_PF *pf, void *ctx)
{
    int *cnt = (int *)ctx;
    (void)pf;
    (*cnt)++;
    return 0; /* D3DENUMRET_CANCEL */
}

static void test_ddraw_device7(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibrary ddraw.dll");
    if (!hdd) return;
    typedef HRESULT (WINAPI *ddce_t)(GUID *, void **, const GUID *, IUnknown *);
    ddce_t pDDCE = (ddce_t)GetProcAddress(hdd, "DirectDrawCreateEx");
    CHECK(pDDCE != NULL, "GetProcAddress DirectDrawCreateEx");
    if (!pDDCE) return;

    IDD7 *dd = NULL;
    HRESULT hr = pDDCE(NULL, (void **)&dd, &kIID_IDirectDraw7, NULL);
    CHECK(hr == S_OK && dd != NULL, "DirectDrawCreateEx hr=0x%08lx", (unsigned long)hr);
    if (!dd) return;

    hr = dd->v->SetCooperativeLevel(dd, NULL, 0x8 /* DDSCL_NORMAL */);
    CHECK(hr == S_OK, "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    DD_SD2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = 0x1 | 0x2 | 0x4 | 0x1000; /* CAPS|HEIGHT|WIDTH|PIXELFORMAT */
    sd.dwWidth = 64;
    sd.dwHeight = 64;
    sd.ddsCaps.dwCaps = 0x40 | 0x2000 | 0x800; /* OFFSCREENPLAIN|3DDEVICE|SYSTEMMEMORY */
    sd.ddpfPixelFormat.dwSize = sizeof(DD_PF);
    sd.ddpfPixelFormat.dwFlags = 0x40; /* DDPF_RGB */
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
    sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
    sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;

    IDDS7 *rt1 = NULL, *rt2 = NULL;
    hr = dd->v->CreateSurface(dd, &sd, (void **)&rt1, NULL);
    CHECK(hr == S_OK && rt1 != NULL, "CreateSurface rt1 hr=0x%08lx", (unsigned long)hr);
    hr = dd->v->CreateSurface(dd, &sd, (void **)&rt2, NULL);
    CHECK(hr == S_OK && rt2 != NULL, "CreateSurface rt2 hr=0x%08lx", (unsigned long)hr);

    HMODULE hd3d = LoadLibraryA("d3dim700.dll");
    CHECK(hd3d != NULL, "LoadLibrary d3dim700.dll");
    typedef HRESULT (WINAPI *d3dcd_t)(const GUID *, void *, void *, void **, IUnknown *);
    d3dcd_t pD3DCD = hd3d ? (d3dcd_t)GetProcAddress(hd3d, "Direct3DCreateDevice") : NULL;
    CHECK(pD3DCD != NULL, "GetProcAddress d3dim700!Direct3DCreateDevice");
    if (!pD3DCD || !rt1 || !rt2) return;

    IDev7 *dev = NULL;
    hr = pD3DCD(&kIID_IDirect3DHALDevice, NULL, rt1, (void **)&dev, NULL);
    CHECK(hr == S_OK && dev != NULL, "Direct3DCreateDevice hr=0x%08lx", (unsigned long)hr);
    if (!dev) return;

    /* GetCaps */
    D3D_DESC7 caps;
    memset(&caps, 0, sizeof(caps));
    CHECK(dev->v->GetCaps(dev, NULL) == E_INVALIDARG, "GetCaps NULL -> INVALIDPARAMS");
    hr = dev->v->GetCaps(dev, &caps);
    CHECK(hr == S_OK && caps.dwMaxActiveLights == 8 && caps.wMaxUserClipPlanes == 6 &&
          memcmp(&caps.deviceGUID, &kIID_IDirect3DHALDevice, sizeof(GUID)) == 0,
          "GetCaps hr=0x%08lx lights=%lu", (unsigned long)hr, (unsigned long)caps.dwMaxActiveLights);

    /* EnumTextureFormats */
    int tf_cnt = 0, tf_cancel = 0;
    CHECK(dev->v->EnumTextureFormats(dev, NULL, &tf_cnt) == E_INVALIDARG, "EnumTextureFormats NULL");
    CHECK(dev->v->EnumTextureFormats(dev, (void *)enum_tex_cb, &tf_cnt) == S_OK && tf_cnt >= 4, "EnumTextureFormats cnt=%d", tf_cnt);
    CHECK(dev->v->EnumTextureFormats(dev, (void *)enum_tex_cancel_cb, &tf_cancel) == S_OK && tf_cancel == 1, "EnumTextureFormats cancel=%d", tf_cancel);

    /* BeginScene / EndScene */
    CHECK(dev->v->EndScene(dev) != S_OK, "EndScene before BeginScene fails");
    CHECK(dev->v->BeginScene(dev) == S_OK, "BeginScene");
    CHECK(dev->v->BeginScene(dev) != S_OK, "nested BeginScene fails");
    CHECK(dev->v->EndScene(dev) == S_OK, "EndScene");

    /* SetRenderTarget / GetRenderTarget */
    CHECK(dev->v->SetRenderTarget(dev, NULL, 0) == E_INVALIDARG, "SetRenderTarget NULL");
    CHECK(dev->v->SetRenderTarget(dev, rt2, 1) == E_INVALIDARG, "SetRenderTarget bad flags");
    CHECK(dev->v->SetRenderTarget(dev, rt2, 0) == S_OK, "SetRenderTarget rt2");
    void *cur_rt = NULL;
    CHECK(dev->v->GetRenderTarget(dev, &cur_rt) == S_OK && cur_rt == rt2, "GetRenderTarget == rt2");
    if (cur_rt) ((IDDS7 *)cur_rt)->v->Release(cur_rt);

    /* Clear target pixel fill + missing zbuf exact DX7 D3DERR_ZBUFFER_NOTPRESENT (0x88760816) */
    CHECK(dev->v->Clear(dev, 0, NULL, 0, 0, 1.0f, 0) == E_INVALIDARG, "Clear flags=0");
    CHECK(dev->v->Clear(dev, 0, NULL, 2 /* ZBUFFER */, 0, 1.0f, 0) == (HRESULT)0x88760816u,
          "Clear ZBUFFER without zbuf -> D3DERR_ZBUFFER_NOTPRESENT (0x88760816)");
    hr = dev->v->Clear(dev, 0, NULL, 1 /* TARGET */, 0x00123456u, 1.0f, 0);
    CHECK(hr == S_OK, "Clear TARGET hr=0x%08lx", (unsigned long)hr);
    DD_SD2 lsd;
    memset(&lsd, 0, sizeof(lsd));
    lsd.dwSize = sizeof(lsd);
    if (rt2->v->Lock(rt2, NULL, &lsd, 1 /* DDLOCK_WAIT */, NULL) == S_OK && lsd.lpSurface) {
        DWORD px = *(DWORD *)lsd.lpSurface;
        CHECK((px & 0x00FFFFFFu) == 0x00123456u, "Clear wrote pixel 0x%08lx", (unsigned long)px);
        rt2->v->Unlock(rt2, NULL);
    } else {
        CHECK(0, "Lock rt2 after Clear");
    }

    /* Transforms + MultiplyTransform */
    float m[16], m2[16];
    CHECK(dev->v->GetTransform(dev, 1, m) == S_OK && m[0] == 1.0f && m[15] == 1.0f, "GetTransform identity");
    memset(m, 0, sizeof(m));
    m[0] = 2.0f; m[5] = 3.0f; m[10] = 4.0f; m[15] = 1.0f;
    CHECK(dev->v->SetTransform(dev, 1, m) == S_OK, "SetTransform");
    CHECK(dev->v->MultiplyTransform(dev, 1, m) == S_OK, "MultiplyTransform");
    CHECK(dev->v->GetTransform(dev, 1, m2) == S_OK && m2[0] == 4.0f && m2[5] == 9.0f && m2[10] == 16.0f,
          "MultiplyTransform result %.1f %.1f %.1f", m2[0], m2[5], m2[10]);

    /* Viewport & Material */
    D3D_VP7 vp = { 4, 8, 32, 24, 0.1f, 0.9f }, vp2;
    CHECK(dev->v->SetViewport(dev, &vp) == S_OK, "SetViewport");
    CHECK(dev->v->GetViewport(dev, &vp2) == S_OK && vp2.dwX == 4 && vp2.dwWidth == 32, "GetViewport");
    D3D_MAT7 mat, mat2;
    memset(&mat, 0, sizeof(mat));
    mat.diffuse[0] = 0.75f; mat.power = 42.0f;
    CHECK(dev->v->SetMaterial(dev, &mat) == S_OK, "SetMaterial");
    CHECK(dev->v->GetMaterial(dev, &mat2) == S_OK && mat2.power == 42.0f && mat2.diffuse[0] == 0.75f, "GetMaterial");

    /* Lights + Win11 defaults + validation */
    D3D_LIGHT7 lt, lt2;
    memset(&lt, 0, sizeof(lt));
    CHECK(dev->v->SetLight(dev, 0, &lt) == E_INVALIDARG, "SetLight invalid type=0");
    lt.dltType = 2 /* SPOT */; lt.atten0 = -1.0f;
    CHECK(dev->v->SetLight(dev, 0, &lt) == E_INVALIDARG, "SetLight negative atten");
    lt.dltType = 3 /* DIRECTIONAL */; lt.diffuse[1] = 0.5f; lt.dir[1] = 1.0f;
    CHECK(dev->v->SetLight(dev, 5, &lt) == S_OK, "SetLight idx 5");
    CHECK(dev->v->GetLight(dev, 99, &lt2) == E_INVALIDARG, "GetLight unset -> INVALIDPARAMS");
    CHECK(dev->v->GetLight(dev, 5, &lt2) == S_OK && lt2.diffuse[1] == 0.5f, "GetLight idx 5");
    BOOL en = FALSE;
    CHECK(dev->v->LightEnable(dev, 20, TRUE) == S_OK, "LightEnable auto-init idx 20");
    CHECK(dev->v->GetLightEnable(dev, 20, &en) == S_OK && en == TRUE, "GetLightEnable idx 20");
    CHECK(dev->v->GetLight(dev, 20, &lt2) == S_OK && lt2.dltType == 3 && lt2.dir[2] == 1.0f && lt2.diffuse[0] == 1.0f,
          "LightEnable default directional light");

    /* RenderState, Texture, TextureStageState, StateBlock (exact DX7 HRESULTs + default restoration) */
    DWORD val = 0, sb = 0;
    CHECK(dev->v->EndStateBlock(dev, &sb) == (HRESULT)0x88760836u, "EndStateBlock outside -> D3DERR_NOTINBEGINSTATEBLOCK");
    CHECK(dev->v->SetRenderState(dev, 22 /* CULLMODE */, 1 /* NONE */) == S_OK, "SetRenderState");
    CHECK(dev->v->GetRenderState(dev, 22, &val) == S_OK && val == 1, "GetRenderState == 1");
    CHECK(dev->v->BeginStateBlock(dev) == S_OK, "BeginStateBlock");
    CHECK(dev->v->BeginStateBlock(dev) == (HRESULT)0x88760835u, "nested BeginStateBlock -> D3DERR_INBEGINSTATEBLOCK");
    CHECK(dev->v->CreateStateBlock(dev, 1, &sb) == (HRESULT)0x88760835u, "CreateStateBlock while recording -> D3DERR_INBEGINSTATEBLOCK");
    CHECK(dev->v->SetRenderState(dev, 22, 2 /* CW */) == S_OK, "record SetRenderState");
    CHECK(dev->v->EndStateBlock(dev, &sb) == S_OK && sb != 0, "EndStateBlock sb=%lu", (unsigned long)sb);
    CHECK(dev->v->GetRenderState(dev, 22, &val) == S_OK && val == 1, "recorded RS did not mutate live state");
    CHECK(dev->v->ApplyStateBlock(dev, sb) == S_OK, "ApplyStateBlock");
    CHECK(dev->v->GetRenderState(dev, 22, &val) == S_OK && val == 2, "ApplyStateBlock applied RS==2");
    CHECK(dev->v->SetRenderState(dev, 22, 3) == S_OK && dev->v->CaptureStateBlock(dev, sb) == S_OK, "CaptureStateBlock");
    CHECK(dev->v->SetRenderState(dev, 22, 1) == S_OK && dev->v->ApplyStateBlock(dev, sb) == S_OK, "re-apply captured");
    CHECK(dev->v->GetRenderState(dev, 22, &val) == S_OK && val == 3, "captured RS==3");
    CHECK(dev->v->DeleteStateBlock(dev, sb) == S_OK && dev->v->DeleteStateBlock(dev, sb) == E_INVALIDARG, "DeleteStateBlock");
    DWORD sb2 = 0;
    CHECK(dev->v->CreateStateBlock(dev, 1 /* ALL */, &sb2) == S_OK && sb2 != 0, "CreateStateBlock ALL");
    /* Mutate previously untouched default RS (26 DITHERENABLE, default 0) and TSS (stage 0 MAGFILTER 16, default 1) */
    CHECK(dev->v->SetRenderState(dev, 26, 1) == S_OK && dev->v->SetTextureStageState(dev, 0, 16, 2) == S_OK, "mutate untouched defaults");
    CHECK(dev->v->ApplyStateBlock(dev, sb2) == S_OK, "ApplyStateBlock ALL restores defaults");
    CHECK(dev->v->GetRenderState(dev, 26, &val) == S_OK && val == 0, "CreateStateBlock restored default RS 26 == 0 (got %lu)", (unsigned long)val);
    CHECK(dev->v->GetTextureStageState(dev, 0, 16, &val) == S_OK && val == 1, "CreateStateBlock restored default TSS 16 == 1 (got %lu)", (unsigned long)val);
    CHECK(dev->v->DeleteStateBlock(dev, sb2) == S_OK, "DeleteStateBlock sb2");

    CHECK(dev->v->SetTexture(dev, 0, rt1) == S_OK, "SetTexture stage 0");
    void *tex_out = NULL;
    CHECK(dev->v->GetTexture(dev, 0, &tex_out) == S_OK && tex_out == rt1, "GetTexture stage 0");
    if (tex_out) ((IDDS7 *)tex_out)->v->Release(tex_out);
    CHECK(dev->v->SetTexture(dev, 8, NULL) == E_INVALIDARG, "SetTexture stage 8 invalid");
    CHECK(dev->v->SetTextureStageState(dev, 0, 1, 2) == S_OK, "SetTSS");
    CHECK(dev->v->GetTextureStageState(dev, 0, 1, &val) == S_OK && val == 2, "GetTSS");

    /* ClipStatus, ClipPlane, ComputeSphereVisibility, PreLoad, ValidateDevice, GetInfo, Draw* */
    D3D_CLIPSTATUS cs = { 1, 0x15, 0, 10, 0, 10, 0, 1 }, cs2;
    CHECK(dev->v->SetClipStatus(dev, &cs) == S_OK && dev->v->GetClipStatus(dev, &cs2) == S_OK && cs2.dwStatus == 0x15, "ClipStatus");
    float pl[4] = { 1.0f, 0.0f, 0.0f, -2.0f }, pl2[4] = { 0 };
    CHECK(dev->v->SetClipPlane(dev, 0, pl) == S_OK && dev->v->GetClipPlane(dev, 0, pl2) == S_OK && pl2[3] == -2.0f, "ClipPlane");
    CHECK(dev->v->SetClipPlane(dev, 6, pl) == E_INVALIDARG, "ClipPlane idx 6 invalid");

    /* Reset transforms to identity for exact D3DVIS_* sphere visibility test (plus unaligned buffers) */
    float idm[16] = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1 };
    dev->v->SetTransform(dev, 1, idm);
    float centers[12] = {
        0.0f, 0.0f, 0.5f,   /* inside frustum */
        1.0f, 0.0f, 0.5f,   /* intersecting right plane */
       -5.0f, 0.0f, 0.5f,   /* outside left plane */
        5.0f, 0.0f, 0.5f,   /* outside right plane */
    };
    float radii[4] = { 0.1f, 0.2f, 0.1f, 0.1f };
    DWORD vis[4] = { 0xFF, 0, 0, 0 };
    CHECK(dev->v->ComputeSphereVisibility(dev, centers, radii, 4, 0, vis) == S_OK, "ComputeSphereVisibility");
    CHECK(vis[0] == 0x00u, "D3DVIS inside == 0 (got 0x%lx)", (unsigned long)vis[0]);
    CHECK(vis[1] == (1u | (1u << 4)), "D3DVIS intersect right == 0x11 (got 0x%lx)", (unsigned long)vis[1]);
    CHECK(vis[2] == (2u | (2u << 2)), "D3DVIS outside left == 0x0A (got 0x%lx)", (unsigned long)vis[2]);
    CHECK(vis[3] == (2u | (2u << 4)), "D3DVIS outside right == 0x22 (got 0x%lx)", (unsigned long)vis[3]);
    /* Unaligned guest buffers */
    BYTE u_c[16], u_r[8], u_v[8];
    memcpy(u_c + 1, &centers[6], 12);
    memcpy(u_r + 1, &radii[2], 4);
    memset(u_v, 0, sizeof(u_v));
    CHECK(dev->v->ComputeSphereVisibility(dev, (const float *)(u_c + 1), (const float *)(u_r + 1), 1, 0, (DWORD *)(u_v + 1)) == S_OK,
          "ComputeSphereVisibility unaligned");
    DWORD uvis = 0;
    memcpy(&uvis, u_v + 1, 4);
    CHECK(uvis == (2u | (2u << 2)), "ComputeSphereVisibility unaligned result 0x%lx", (unsigned long)uvis);
    CHECK(sizeof(D3D_STRIDE) == sizeof(void *) + sizeof(DWORD), "D3D_STRIDE packed size=%u", (unsigned)sizeof(D3D_STRIDE));

    DWORD passes = 0;
    CHECK(dev->v->PreLoad(dev, rt1) == S_OK && dev->v->PreLoad(dev, NULL) == E_INVALIDARG, "PreLoad");
    CHECK(dev->v->ValidateDevice(dev, &passes) == S_OK && passes == 1, "ValidateDevice passes=%lu", (unsigned long)passes);
    BYTE info_buf[32];
    CHECK(dev->v->GetInfo(dev, 1, info_buf, sizeof(info_buf)) == S_OK && dev->v->GetInfo(dev, 99, info_buf, sizeof(info_buf)) == S_FALSE, "GetInfo");

    float verts[9] = { 0,0,0, 1,0,0, 0,1,0 };
    WORD idx[3] = { 0, 1, 2 };
    D3D_STRIDED strd;
    memset(&strd, 0, sizeof(strd));
    strd.pos.lpvData = verts;
    strd.pos.dwStride = 12;
    CHECK(dev->v->DrawPrimitive(dev, 4 /* TRIANGLELIST */, 0x02 /* XYZ */, verts, 3, 0) == S_OK, "DrawPrimitive");
    CHECK(dev->v->DrawPrimitive(dev, 99, 0x02, verts, 3, 0) != S_OK, "DrawPrimitive bad ptype");
    CHECK(dev->v->DrawIndexedPrimitive(dev, 4, 0x02, verts, 3, idx, 3, 0) == S_OK, "DrawIndexedPrimitive");
    CHECK(dev->v->DrawPrimitiveStrided(dev, 4, 0x02, &strd, 3, 0) == S_OK, "DrawPrimitiveStrided");
    CHECK(dev->v->DrawIndexedPrimitiveStrided(dev, 4, 0x02, &strd, 3, idx, 3, 0) == S_OK, "DrawIndexedPrimitiveStrided");
    CHECK(dev->v->DrawPrimitiveVB(dev, 4, NULL, 0, 3, 0) == E_INVALIDARG, "DrawPrimitiveVB NULL");
    CHECK(dev->v->DrawIndexedPrimitiveVB(dev, 4, NULL, 0, 3, idx, 3, 0) == E_INVALIDARG, "DrawIndexedPrimitiveVB NULL");

    dev->v->Release(dev);
    rt2->v->Release(rt2);
    rt1->v->Release(rt1);
    dd->v->Release(dd);
}

/* ================================================================== 2. p2_web_ifaces.cpp (SimpleSaxTypeInfo) */

static const GUID kCLSID_SAXXMLReader60  = { 0x88d96a0c, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID kIID_IVBSAXXMLReader   = { 0x8c033caa, 0x6cd6, 0x4f73, { 0xb7,0x28,0x45,0x31,0xaf,0x74,0x94,0x5f } };

static void test_sax_typeinfo(void)
{
    IDispatch *rdr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_IVBSAXXMLReader, (void **)&rdr);
    CHECK(hr == S_OK && rdr != NULL, "CoCreateInstance SAXXMLReader60 IVBSAXXMLReader hr=0x%08lx", (unsigned long)hr);
    if (!rdr) return;

    UINT tic = 0;
    CHECK(IDispatch_GetTypeInfoCount(rdr, &tic) == S_OK && tic == 1, "VBSAX GetTypeInfoCount=%u", tic);
    ITypeInfo *ti = NULL;
    CHECK(IDispatch_GetTypeInfo(rdr, 1, 0, &ti) == DISP_E_BADINDEX && ti == NULL, "GetTypeInfo bad idx");
    CHECK(IDispatch_GetTypeInfo(rdr, 0, 0, &ti) == S_OK && ti != NULL, "GetTypeInfo(0)");
    if (ti) {
        TYPEATTR *ta = NULL;
        CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta != NULL && ta->cFuncs == 18, "GetTypeAttr cFuncs=%u", ta ? ta->cFuncs : 0);
        if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);

        FUNCDESC *fd = NULL;
        CHECK(ITypeInfo_GetFuncDesc(ti, 0, &fd) == S_OK && fd != NULL && fd->memid == 0x502, "GetFuncDesc(0)");
        if (fd) ITypeInfo_ReleaseFuncDesc(ti, fd);
        CHECK(ITypeInfo_GetFuncDesc(ti, 999, &fd) == TYPE_E_ELEMENTNOTFOUND && fd == NULL, "GetFuncDesc OOB");

        VARDESC *vd = NULL;
        CHECK(ITypeInfo_GetVarDesc(ti, 0, &vd) == TYPE_E_ELEMENTNOTFOUND && vd == NULL, "GetVarDesc");

        BSTR nm = NULL; UINT nc = 0;
        CHECK(ITypeInfo_GetNames(ti, 0x507, &nm, 1, &nc) == S_OK && nc == 1 && nm && wcscmp(nm, L"contentHandler") == 0, "GetNames 0x507");
        if (nm) SysFreeString(nm);
        nm = NULL; nc = 99;
        CHECK(ITypeInfo_GetNames(ti, 0x507, &nm, 0x40000000u, &nc) == E_POINTER && nc == 0, "GetNames mul-overflow -> E_POINTER");

        LPOLESTR qn = L"contentHandler", badn = L"noSuchMember";
        MEMBERID mid = -1;
        CHECK(ITypeInfo_GetIDsOfNames(ti, &qn, 1, &mid) == S_OK && mid == 0x507, "ITypeInfo GetIDsOfNames mid=0x%lx", (unsigned long)mid);
        CHECK(ITypeInfo_GetIDsOfNames(ti, &badn, 1, &mid) == DISP_E_UNKNOWNNAME, "ITypeInfo GetIDsOfNames unknown");
        DISPID did = -1;
        CHECK(IDispatch_GetIDsOfNames(rdr, &GUID_NULL, &qn, 1, 0, &did) == S_OK && did == 0x507, "IDispatch GetIDsOfNames");
        CHECK(IDispatch_GetIDsOfNames(rdr, (const GUID *)(uintptr_t)0x1000, &qn, 1, 0, &did) == E_POINTER, "IDispatch GetIDsOfNames bad REFIID");

        BSTR doc = NULL;
        CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &doc, NULL, NULL, NULL) == S_OK && doc && wcscmp(doc, L"IVBSAXXMLReader") == 0, "GetDocumentation(-1)");
        if (doc) SysFreeString(doc);
        doc = NULL;
        CHECK(ITypeInfo_GetDocumentation(ti, 0x507, &doc, NULL, NULL, NULL) == S_OK && doc && wcscmp(doc, L"contentHandler") == 0, "GetDocumentation(0x507)");
        if (doc) SysFreeString(doc);

        HREFTYPE hrt = 99; INT impl_f = 99; ITypeInfo *refti = (ITypeInfo *)0x1;
        CHECK(ITypeInfo_GetRefTypeOfImplType(ti, 0, &hrt) == TYPE_E_ELEMENTNOTFOUND && hrt == 0, "GetRefTypeOfImplType");
        CHECK(ITypeInfo_GetImplTypeFlags(ti, 0, &impl_f) == TYPE_E_ELEMENTNOTFOUND && impl_f == 0, "GetImplTypeFlags");
        CHECK(ITypeInfo_GetRefTypeInfo(ti, 0, &refti) == TYPE_E_ELEMENTNOTFOUND && refti == NULL, "GetRefTypeInfo");

        void *addr = (void *)0x1, *inst = (void *)0x1; BSTR mops = (BSTR)0x1;
        CHECK(ITypeInfo_GetDllEntry(ti, 0x502, INVOKE_FUNC, NULL, NULL, NULL) == TYPE_E_BADMODULEKIND, "GetDllEntry");
        CHECK(ITypeInfo_AddressOfMember(ti, 0x502, INVOKE_FUNC, &addr) == TYPE_E_BADMODULEKIND && addr == NULL, "AddressOfMember");
        CHECK(ITypeInfo_CreateInstance(ti, NULL, &IID_IUnknown, &inst) == TYPE_E_BADMODULEKIND && inst == NULL, "CreateInstance");
        CHECK(ITypeInfo_GetMops(ti, 0x502, &mops) == S_OK && mops == NULL, "GetMops");

        DISPPARAMS dp; memset(&dp, 0, sizeof(dp));
        VARIANT vr; VariantInit(&vr);
        CHECK(ITypeInfo_Invoke(ti, rdr, 0x507, DISPATCH_PROPERTYGET, &dp, &vr, NULL, NULL) == S_OK, "ITypeInfo Invoke get contentHandler");
        VariantClear(&vr);

        ITypeComp *tc = NULL;
        CHECK(ITypeInfo_GetTypeComp(ti, &tc) == S_OK && tc != NULL, "GetTypeComp");
        if (tc) {
            ITypeInfo *bti = NULL; DESCKIND dk = DESCKIND_NONE; BINDPTR bp;
            CHECK(ITypeComp_Bind(tc, L"contentHandler", 0, INVOKE_PROPERTYGET, &bti, &dk, &bp) == S_OK &&
                  dk == DESCKIND_FUNCDESC && bti != NULL && bp.lpfuncdesc != NULL, "ITypeComp Bind");
            if (bti && bp.lpfuncdesc) ITypeInfo_ReleaseFuncDesc(bti, bp.lpfuncdesc);
            if (bti) ITypeInfo_Release(bti);
            ITypeComp_Release(tc);
        }

        ITypeLib *tl = NULL; UINT idx = 99;
        CHECK(ITypeInfo_GetContainingTypeLib(ti, &tl, &idx) == S_OK && tl != NULL && idx == 0, "GetContainingTypeLib");
        if (tl) {
            CHECK(ITypeLib_GetTypeInfoCount(tl) == 1, "TypeLib GetTypeInfoCount");
            BOOL is_nm = FALSE;
            CHECK(ITypeLib_IsName(tl, L"contentHandler", 0, &is_nm) == S_OK && is_nm == TRUE, "TypeLib IsName");
            TLIBATTR *tla = NULL;
            CHECK(ITypeLib_GetLibAttr(tl, &tla) == S_OK && tla != NULL, "TypeLib GetLibAttr");
            if (tla) ITypeLib_ReleaseTLibAttr(tl, tla);
            ITypeInfo *bad_ti = (ITypeInfo *)0x1;
            CHECK(ITypeLib_GetTypeInfoOfGuid(tl, (const GUID *)(uintptr_t)0x1000, &bad_ti) == E_POINTER && bad_ti == NULL,
                  "TypeLib GetTypeInfoOfGuid bad REFIID");
            ITypeLib_Release(tl);
        }
        ITypeInfo_Release(ti);
    }
    IDispatch_Release(rdr);
}

/* ================================================================== 3. shell32_pidl.cpp */

static const GUID kBHID_Transfer               = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4,0x03,0x45,0x74,0x80,0x0e,0x24,0x98 } };
static const GUID kBHID_EnumItems              = { 0x94f60519, 0x2850, 0x4924, { 0xaa,0x5a,0xd1,0x5e,0x84,0x86,0x80,0x39 } };
static const GUID kBHID_DataObject             = { 0xb8c0bd9f, 0xed24, 0x455c, { 0x83,0xe6,0xd5,0x39,0x0c,0x4f,0xe8,0xc4 } };
static const GUID kIID_ITransferSource         = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e,0x29,0xd0,0x9f,0x93,0x53,0xe1,0x08 } };
static const GUID kIID_ITransferDestination    = { 0x48addd32, 0x3ca5, 0x4124, { 0xab,0xe3,0xb5,0xa7,0x25,0x31,0xb2,0x07 } };
static const GUID kIID_IPropertyDescriptionList = { 0x1F9FC1D0, 0xC39B, 0x4B26, { 0x81,0x7F,0x01,0x19,0x67,0xD3,0x44,0x0E } };
static const GUID kIID_IStorageItemAccessList  = { 0x2caff6ad, 0xde90, 0x47f5, { 0xb2,0xc3,0xdd,0x36,0xc9,0xfd,0xd4,0x53 } };
static const GUID kIID_IStorageItem            = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd,0xe8,0x8b,0x10,0x45,0x7a,0x7f,0x30 } };

typedef struct ITransferSrcVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Advise)(void *, void *, DWORD *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD);
    HRESULT (WINAPI *SetProperties)(void *, void *);
    HRESULT (WINAPI *OpenItem)(void *, void *, DWORD, const GUID *, void **);
    HRESULT (WINAPI *MoveItem)(void *, void *, void *, const WCHAR *, DWORD, void **);
    HRESULT (WINAPI *RecycleItem)(void *, void *, void *, DWORD, void **);
    HRESULT (WINAPI *RemoveItem)(void *, void *, DWORD);
    HRESULT (WINAPI *RenameItem)(void *, void *, const WCHAR *, DWORD, void **);
    HRESULT (WINAPI *LinkItem)(void *, void *, void *, const WCHAR *, DWORD, void **);
    HRESULT (WINAPI *ApplyPropertiesToItem)(void *, void *, void **);
    HRESULT (WINAPI *GetDefaultDestinationName)(void *, void *, void *, WCHAR **);
    HRESULT (WINAPI *EnterFolder)(void *, void *);
    HRESULT (WINAPI *LeaveFolder)(void *, void *);
} ITransferSrcVtbl;
typedef struct { ITransferSrcVtbl *v; } ITransferSrc;

typedef struct ITransferDstVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Advise)(void *, void *, DWORD *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD);
    HRESULT (WINAPI *CreateItem)(void *, const WCHAR *, DWORD, ULONGLONG, DWORD, const GUID *, void **, const GUID *, void **);
} ITransferDstVtbl;
typedef struct { ITransferDstVtbl *v; } ITransferDst;

static IUnknownVtbl g_reent_ts_vtbl;
typedef struct ReentTsObj {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    ITransferSrc *target_ts;
    int released_target;
} ReentTsObj;
static HRESULT WINAPI reent_ts_qi(IUnknown *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = self; IUnknown_AddRef(self); return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI reent_ts_addref(IUnknown *self) {
    ReentTsObj *o = (ReentTsObj *)self;
    LONG r = InterlockedIncrement(&o->refs);
    if (o->target_ts && !o->released_target) {
        o->released_target = 1;
        o->target_ts->v->Release(o->target_ts);
        o->target_ts = NULL;
    }
    return (ULONG)r;
}
static ULONG WINAPI reent_ts_release(IUnknown *self) {
    ReentTsObj *o = (ReentTsObj *)self;
    return (ULONG)InterlockedDecrement(&o->refs);
}
static IUnknownVtbl g_reent_ts_vtbl = { reent_ts_qi, reent_ts_addref, reent_ts_release };

static void test_shell32_pidl(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHECK(hsh != NULL, "LoadLibrary shell32.dll");
    if (!hsh) return;

    WCHAR tdir[MAX_PATH], work[MAX_PATH], sub[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    wsprintfW(work, L"%sw4_1440_pidl_%lu", tdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(work, NULL);
    wsprintfW(sub, L"%s\\sub", work);

    IShellItem2 *dir_item = NULL;
    HRESULT hr = SHCreateItemFromParsingName(work, NULL, &IID_IShellItem2, (void **)&dir_item);
    CHECK(hr == S_OK && dir_item != NULL, "SHCreateItemFromParsingName work hr=0x%08lx", (unsigned long)hr);
    if (!dir_item) return;

    /* ITransferSource + ITransferDestination */
    ITransferSrc *ts = NULL;
    ITransferDst *td = NULL;
    hr = IShellItem2_BindToHandler(dir_item, NULL, &kBHID_Transfer, &kIID_ITransferSource, (void **)&ts);
    CHECK(hr == S_OK && ts != NULL, "BindToHandler BHID_Transfer ITransferSource hr=0x%08lx", (unsigned long)hr);
    if (ts) {
        CHECK(ts->v->QI(ts, &kIID_ITransferDestination, (void **)&td) == S_OK && td != NULL, "QI ITransferDestination");
        if (td) {
            IShellItem *created = NULL, *sub_item = NULL;
            IStream *stm = NULL;
            /* Pre-validation before touching disk: dot names, bad riidItem, bad riidResources */
            CHECK(td->v->CreateItem(td, L".", FILE_ATTRIBUTE_NORMAL, 0, 2, &IID_IShellItem, (void **)&created, &IID_IStream, NULL) == E_INVALIDARG,
                  "CreateItem '.' rejected");
            CHECK(td->v->CreateItem(td, L"..", FILE_ATTRIBUTE_NORMAL, 0, 2, &IID_IShellItem, (void **)&created, &IID_IStream, NULL) == E_INVALIDARG,
                  "CreateItem '..' rejected");
            CHECK(td->v->CreateItem(td, L"never_created.txt", FILE_ATTRIBUTE_NORMAL, 0, 2,
                                    (const GUID *)(uintptr_t)0x1000, (void **)&created, &IID_IStream, NULL) == E_INVALIDARG,
                  "CreateItem bad riidItem rejected");
            WCHAR never_path[MAX_PATH];
            wsprintfW(never_path, L"%s\\never_created.txt", work);
            CHECK(GetFileAttributesW(never_path) == INVALID_FILE_ATTRIBUTES, "CreateItem bad riidItem did not touch disk");
            static const GUID kBogusResIid = { 0xdeadbeef, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
            created = (IShellItem *)0x1; stm = (IStream *)0x1;
            CHECK(td->v->CreateItem(td, L"bad_res.txt", FILE_ATTRIBUTE_NORMAL, 0, 2,
                                    &IID_IShellItem, (void **)&created, &kBogusResIid, (void **)&stm) == E_NOINTERFACE &&
                  created == NULL && stm == NULL,
                  "CreateItem bad riidResources propagates error & zeros out-params");
            wsprintfW(never_path, L"%s\\bad_res.txt", work);
            DeleteFileW(never_path);
            created = NULL; stm = NULL;
            CHECK(td->v->CreateItem(td, L"a.txt", FILE_ATTRIBUTE_NORMAL, 16, 2, &IID_IShellItem, (void **)&created, &IID_IStream, (void **)&stm) == S_OK && created && stm, "CreateItem file");
            if (stm) IStream_Release(stm);
            CHECK(td->v->CreateItem(td, L"sub", FILE_ATTRIBUTE_DIRECTORY, 0, 0, &IID_IShellItem, (void **)&sub_item, &IID_IUnknown, NULL) == S_OK && sub_item, "CreateItem dir");
            if (created) {
                WCHAR *def_nm = NULL;
                CHECK(ts->v->GetDefaultDestinationName(ts, created, NULL, &def_nm) == S_OK && def_nm && wcscmp(def_nm, L"a.txt") == 0, "GetDefaultDestinationName");
                if (def_nm) CoTaskMemFree(def_nm);

                IStream *os = NULL;
                CHECK(ts->v->OpenItem(ts, created, 0, &IID_IStream, (void **)&os) == S_OK && os != NULL, "OpenItem IStream");
                if (os) IStream_Release(os);

                IShellItem *applied = NULL;
                CHECK(ts->v->ApplyPropertiesToItem(ts, created, (void **)&applied) == S_OK && applied != NULL, "ApplyPropertiesToItem");
                if (applied) IShellItem_Release(applied);

                IShellItem *renamed = NULL;
                CHECK(ts->v->RenameItem(ts, created, L"b.txt", 2, (void **)&renamed) == S_OK && renamed != NULL, "RenameItem");
                IShellItem_Release(created);
                created = NULL;

                if (renamed && sub_item) {
                    IShellItem *linked = NULL;
                    CHECK(ts->v->LinkItem(ts, renamed, sub_item, L"link_b.txt", 2, (void **)&linked) == S_OK && linked != NULL, "LinkItem");
                    if (linked) {
                        CHECK(ts->v->RemoveItem(ts, linked, 0) == S_OK, "RemoveItem linked");
                        IShellItem_Release(linked);
                    }
                    IShellItem *moved = NULL;
                    CHECK(ts->v->MoveItem(ts, renamed, sub_item, L"moved.txt", 2, (void **)&moved) == S_OK && moved != NULL, "MoveItem");
                    IShellItem_Release(renamed);
                    if (moved) {
                        CHECK(ts->v->RecycleItem(ts, moved, NULL, 0, NULL) == S_OK, "RecycleItem");
                        IShellItem_Release(moved);
                    }
                } else if (renamed) {
                    IShellItem_Release(renamed);
                }
            }
            if (sub_item) {
                CHECK(ts->v->RemoveItem(ts, sub_item, 0) == S_OK, "RemoveItem subdir");
                IShellItem_Release(sub_item);
            }
            td->v->Release(td);
        }
        ts->v->Release(ts);
    }
    /* SelfPin test on TransferStub_s32::SetProperties: guest AddRef drops caller's last ref to ts2 */
    ITransferSrc *ts2 = NULL;
    if (IShellItem2_BindToHandler(dir_item, NULL, &kBHID_Transfer, &kIID_ITransferSource, (void **)&ts2) == S_OK && ts2) {
        ReentTsObj rts = { &g_reent_ts_vtbl, 1, ts2, 0 };
        CHECK(ts2->v->SetProperties(ts2, (void *)&rts) == S_OK && rts.released_target == 1 && rts.refs == 1,
              "TransferStub_s32::SetProperties SelfPin on re-entrant Release (refs=%ld)", (long)rts.refs);
    }

    /* IShellItem2::GetPropertyDescriptionList */
    PROPERTYKEY pk = { { 0xB725F130, 0x47EF, 0x101A, { 0xA5,0xF1,0x02,0x60,0x8C,0x9E,0xEB,0xAC } }, 10 };
    IUnknown *pdl = NULL;
    hr = IShellItem2_GetPropertyDescriptionList(dir_item, &pk, &kIID_IPropertyDescriptionList, (void **)&pdl);
    CHECK(hr == S_OK && pdl != NULL, "IShellItem2 GetPropertyDescriptionList hr=0x%08lx", (unsigned long)hr);
    if (pdl) IUnknown_Release(pdl);

    /* IShellItemArray: BindToHandler, GetPropertyStore, GetPropertyDescriptionList, IEnumShellItems::Clone (Win11 E_NOTIMPL) */
    IShellItemArray *arr = NULL;
    hr = SHCreateShellItemArrayFromShellItem((IShellItem *)dir_item, &IID_IShellItemArray, (void **)&arr);
    CHECK(hr == S_OK && arr != NULL, "SHCreateShellItemArrayFromShellItem hr=0x%08lx", (unsigned long)hr);
    if (arr) {
        IUnknown *u = NULL;
        CHECK(IShellItemArray_BindToHandler(arr, NULL, &kBHID_EnumItems, &IID_IEnumShellItems, (void **)&u) == S_OK && u != NULL, "Array BindToHandler EnumItems");
        if (u) {
            IEnumShellItems *es = (IEnumShellItems *)u, *cl = (IEnumShellItems *)0x1;
            CHECK(IEnumShellItems_Clone(es, &cl) == E_NOTIMPL && cl == NULL, "Win11 parity: IEnumShellItems::Clone == E_NOTIMPL");
            IEnumShellItems_Release(es);
        }
        u = NULL;
        CHECK(IShellItemArray_GetPropertyStore(arr, 0, &IID_IUnknown, (void **)&u) == S_OK && u != NULL, "Array GetPropertyStore");
        if (u) IUnknown_Release(u);
        u = NULL;
        CHECK(IShellItemArray_GetPropertyDescriptionList(arr, &pk, &kIID_IPropertyDescriptionList, (void **)&u) == S_OK && u != NULL, "Array GetPropertyDescriptionList");
        if (u) IUnknown_Release(u);

        IDataObject *dto = NULL;
        CHECK(IShellItemArray_BindToHandler(arr, NULL, &kBHID_DataObject, &IID_IDataObject, (void **)&dto) == S_OK && dto != NULL, "Array BindToHandler DataObject");
        if (dto) {
            FORMATETC fe = { (CLIPFORMAT)RegisterClipboardFormatW(L"Shell IDList Array"), NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM sm; memset(&sm, 0, sizeof(sm));
            sm.tymed = TYMED_HGLOBAL;
            sm.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 2);
            CHECK(IDataObject_GetDataHere(dto, &fe, &sm) == STG_E_MEDIUMFULL, "GetDataHere small buf -> STG_E_MEDIUMFULL");
            GlobalFree(sm.hGlobal);
            sm.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 4096);
            CHECK(IDataObject_GetDataHere(dto, &fe, &sm) == S_OK, "GetDataHere HGLOBAL S_OK");
            sm.tymed = TYMED_HGLOBAL | TYMED_ISTREAM;
            CHECK(IDataObject_GetDataHere(dto, &fe, &sm) == DV_E_TYMED, "GetDataHere multi-bit tymed -> DV_E_TYMED");
            GlobalFree(sm.hGlobal);
            IDataObject_Release(dto);
        }
        IShellItemArray_Release(arr);
    }

    /* SHCreateDefaultPropertiesOp, SHShowManageLibraryUI, SHELL32_Printjob_GetPidl, WinRT StorageItem bridges */
    typedef HRESULT (WINAPI *scdp_t)(IShellItem *, void **);
    typedef HRESULT (WINAPI *ssml_t)(IShellItem *, HWND, const WCHAR *, const WCHAR *, DWORD);
    typedef HRESULT (WINAPI *pjgp_t)(const WCHAR *, void **);
    typedef HRESULT (WINAPI *gspl_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *csip_t)(const WCHAR *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *csis_t)(IShellItem *, DWORD, const GUID *, void **);
    scdp_t pScdp = (scdp_t)GetProcAddress(hsh, "SHCreateDefaultPropertiesOp");
    ssml_t pSsml = (ssml_t)GetProcAddress(hsh, "SHShowManageLibraryUI");
    pjgp_t pPjgp = (pjgp_t)GetProcAddress(hsh, "SHELL32_Printjob_GetPidl");
    gspl_t pGspl = (gspl_t)GetProcAddress(hsh, "GetSystemPersistedStorageItemList");
    csip_t pCsip = (csip_t)GetProcAddress(hsh, "CreateStorageItemFromPath_FullTrustCaller");
    csis_t pCsis = (csis_t)GetProcAddress(hsh, "CreateStorageItemFromShellItem_FullTrustCaller");
    if (pScdp) {
        IUnknown *fop = NULL;
        CHECK(pScdp(NULL, (void **)&fop) == E_INVALIDARG, "SHCreateDefaultPropertiesOp NULL");
        CHECK(pScdp((IShellItem *)dir_item, (void **)&fop) == S_OK && fop != NULL, "SHCreateDefaultPropertiesOp");
        if (fop) IUnknown_Release(fop);
    }
    if (pSsml) {
        CHECK(pSsml(NULL, NULL, NULL, NULL, 0) == E_INVALIDARG, "SHShowManageLibraryUI NULL");
        CHECK(pSsml((IShellItem *)dir_item, NULL, NULL, NULL, 0) == HRESULT_FROM_WIN32(ERROR_CANCELLED), "SHShowManageLibraryUI cancelled");
    }
    if (pPjgp) {
        void *pp = NULL;
        CHECK(pPjgp(NULL, &pp) == E_INVALIDARG, "Printjob_GetPidl NULL");
        CHECK(pPjgp(L"PrinterA", &pp) == S_OK && pp != NULL, "Printjob_GetPidl");
        if (pp) CoTaskMemFree(pp);
    }
    if (pGspl) {
        IUnknown *lst = NULL;
        CHECK(pGspl(&kIID_IStorageItemAccessList, (void **)&lst) == S_OK && lst != NULL, "GetSystemPersistedStorageItemList");
        if (lst) IUnknown_Release(lst);
    }
    if (pCsip) {
        IUnknown *si = NULL;
        CHECK(pCsip(work, 0, &kIID_IStorageItem, (void **)&si) == S_OK && si != NULL, "CreateStorageItemFromPath_FullTrustCaller");
        if (si) IUnknown_Release(si);
    }
    if (pCsis) {
        IUnknown *si = NULL;
        CHECK(pCsis((IShellItem *)dir_item, 0, &kIID_IStorageItem, (void **)&si) == S_OK && si != NULL, "CreateStorageItemFromShellItem_FullTrustCaller");
        if (si) IUnknown_Release(si);
    }

    IShellItem2_Release(dir_item);
    RemoveDirectoryW(work);
}

/* ================================================================== 4. shell32_ui.cpp */

static const GUID kIID_IImageList2       = { 0x192b9d83, 0x50fc, 0x457b, { 0x90,0xa0,0x2b,0x82,0xa8,0xb5,0xda,0xe1 } };
static const GUID kIID_IFolderView2      = { 0x1af3a467, 0x214f, 0x4298, { 0x90,0x8e,0x06,0xb0,0x3e,0x0b,0x39,0xf9 } };
static const GUID kIID_IShellFolderView  = { 0x37a378c0, 0xf82d, 0x11ce, { 0xae,0x65,0x08,0x00,0x2b,0x2e,0x12,0x62 } };
static const GUID kIID_IShellView        = { 0x000214e3, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct IImgList2Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Add)(void *, HBITMAP, HBITMAP, int *);
    HRESULT (WINAPI *ReplaceIcon)(void *, int, HICON, int *);
    HRESULT (WINAPI *SetOverlayImage)(void *, int, int);
    HRESULT (WINAPI *Replace)(void *, int, HBITMAP, HBITMAP);
    HRESULT (WINAPI *AddMasked)(void *, HBITMAP, COLORREF, int *);
    HRESULT (WINAPI *Draw)(void *, void *);
    HRESULT (WINAPI *Remove)(void *, int);
    HRESULT (WINAPI *GetIcon)(void *, int, UINT, HICON *);
    HRESULT (WINAPI *GetImageInfo)(void *, int, void *);
    HRESULT (WINAPI *Copy)(void *, int, IUnknown *, int, UINT);
    HRESULT (WINAPI *Merge)(void *, int, IUnknown *, int, int, int, const GUID *, void **);
    HRESULT (WINAPI *Clone)(void *, const GUID *, void **);
    HRESULT (WINAPI *GetImageRect)(void *, int, RECT *);
    HRESULT (WINAPI *GetIconSize)(void *, int *, int *);
    HRESULT (WINAPI *SetIconSize)(void *, int, int);
    HRESULT (WINAPI *GetImageCount)(void *, int *);
    HRESULT (WINAPI *SetImageCount)(void *, UINT);
    HRESULT (WINAPI *SetBkColor)(void *, COLORREF, COLORREF *);
    HRESULT (WINAPI *GetBkColor)(void *, COLORREF *);
    HRESULT (WINAPI *BeginDrag)(void *, int, int, int);
    HRESULT (WINAPI *EndDrag)(void *);
    HRESULT (WINAPI *DragEnter)(void *, HWND, int, int);
    HRESULT (WINAPI *DragLeave)(void *, HWND);
    HRESULT (WINAPI *DragMove)(void *, int, int);
    HRESULT (WINAPI *SetDragCursorImage)(void *, IUnknown *, int, int, int);
    HRESULT (WINAPI *DragShowNolock)(void *, BOOL);
    HRESULT (WINAPI *GetDragImage)(void *, POINT *, POINT *, const GUID *, void **);
    HRESULT (WINAPI *GetItemFlags)(void *, int, DWORD *);
    HRESULT (WINAPI *GetOverlayImage)(void *, int, int *);
    HRESULT (WINAPI *Resize)(void *, int, int);
    HRESULT (WINAPI *GetOriginalSize)(void *, int, DWORD, int *, int *);
    HRESULT (WINAPI *SetOriginalSize)(void *, int, int, int);
    HRESULT (WINAPI *SetCallback)(void *, IUnknown *);
    HRESULT (WINAPI *GetCallback)(void *, const GUID *, void **);
    HRESULT (WINAPI *ForceImagePresent)(void *, int, DWORD);
    HRESULT (WINAPI *DiscardImages)(void *, int, int, DWORD);
    HRESULT (WINAPI *PreloadImages)(void *, void *);
    HRESULT (WINAPI *GetStatistics)(void *, void *);
    HRESULT (WINAPI *Initialize)(void *, int, int, UINT, int, int);
} IImgList2Vtbl;
typedef struct { IImgList2Vtbl *v; } IImgList2;

typedef struct ISFVVtbl_w4 {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Rearrange)(void *, LPARAM);
    HRESULT (WINAPI *GetArrangeParam)(void *, LPARAM *);
    HRESULT (WINAPI *ArrangeGrid)(void *);
    HRESULT (WINAPI *AutoArrange)(void *);
    HRESULT (WINAPI *GetAutoArrange)(void *);
    HRESULT (WINAPI *AddObject)(void *, void *, UINT *);
    HRESULT (WINAPI *GetObject)(void *, void **, UINT);
    HRESULT (WINAPI *RemoveObject)(void *, void *, UINT *);
    HRESULT (WINAPI *GetObjectCount)(void *, UINT *);
    HRESULT (WINAPI *SetObjectCount)(void *, UINT, UINT);
    HRESULT (WINAPI *UpdateObject)(void *, void *, void *, UINT *);
    HRESULT (WINAPI *RefreshObject)(void *, void *, UINT *);
    HRESULT (WINAPI *SetRedraw)(void *, BOOL);
    HRESULT (WINAPI *GetSelectedCount)(void *, UINT *);
    HRESULT (WINAPI *GetSelectedObjects)(void *, const void ***, UINT *);
    HRESULT (WINAPI *IsDropOnSource)(void *, IUnknown *);
    HRESULT (WINAPI *GetDragPoint)(void *, POINT *);
    HRESULT (WINAPI *GetDropPoint)(void *, POINT *);
    HRESULT (WINAPI *MoveIcons)(void *, IUnknown *);
    HRESULT (WINAPI *SetItemPos)(void *, const void *, POINT *);
} ISFVVtbl_w4;
typedef struct { ISFVVtbl_w4 *v; } ISFV_w4;

/* Re-entrant guest COM object for off-lock PropVariantCopy (GetViewProperty) */

typedef struct ReentPropUnk {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    IFolderView2 *fv;
    const void *pidl;
    const PROPERTYKEY *key;
    int reentered;
    int in_reenter;
} ReentPropUnk;
static HRESULT WINAPI reent_pv_qi(IUnknown *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = self; IUnknown_AddRef(self); return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI reent_pv_addref(IUnknown *self) {
    ReentPropUnk *o = (ReentPropUnk *)self;
    LONG r = InterlockedIncrement(&o->refs);
    if (o->fv && !o->in_reenter) {
        o->in_reenter = 1;
        /* Re-enter view_mtx_ via GetGroupBy during GetViewProperty's PropVariantCopy */
        PROPERTYKEY tmp_k; BOOL tmp_a = FALSE;
        if (IFolderView2_GetGroupBy(o->fv, &tmp_k, &tmp_a) == S_OK) o->reentered++;
        o->in_reenter = 0;
    }
    return (ULONG)r;
}
static ULONG WINAPI reent_pv_release(IUnknown *self) {
    ReentPropUnk *o = (ReentPropUnk *)self;
    return (ULONG)InterlockedDecrement(&o->refs);
}
static IUnknownVtbl g_reent_pv_vtbl = { reent_pv_qi, reent_pv_addref, reent_pv_release };

static void test_shell32_ui(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHECK(hsh != NULL, "LoadLibraryA(shell32.dll) gle=%lu", (unsigned long)GetLastError());
    if (!hsh) return;

    /* IImageList2 via SHGetImageList */
    typedef HRESULT (WINAPI *shgil_t)(int, const GUID *, void **);
    shgil_t pSHGIL = (shgil_t)GetProcAddress(hsh, "SHGetImageList");
    if (pSHGIL) {
        IImgList2 *il = NULL, *cl = NULL, *mrg = NULL;
        CHECK(pSHGIL(0 /* SHIL_LARGE */, &kIID_IImageList2, (void **)&il) == S_OK && il != NULL, "SHGetImageList");
        if (il) {
            CHECK(il->v->Clone(il, &kIID_IImageList2, (void **)&cl) == S_OK && cl != NULL, "IImageList2 Clone");
            if (cl) {
                CHECK(cl->v->Initialize(cl, 0, 16, 0, 1, 1) == E_INVALIDARG, "Initialize cx=0 -> INVALIDARG");
                CHECK(cl->v->Initialize(cl, 16, 16, 0x20 /* ILC_COLOR32 */, 2, 2) == S_OK, "Initialize 16x16");
                HBITMAP bm = CreateBitmap(16, 16, 1, 32, NULL);
                int idx = -1;
                CHECK(cl->v->Add(cl, bm, NULL, &idx) == S_OK && idx == 0, "Add bitmap");
                DeleteObject(bm);
                CHECK(cl->v->Merge(cl, 0, (IUnknown *)cl, 0, 0, 0, &kIID_IImageList2, (void **)&mrg) == S_OK && mrg != NULL, "Merge");
                if (mrg) mrg->v->Release(mrg);

                CHECK(cl->v->SetCallback(cl, (IUnknown *)il) == S_OK, "SetCallback");
                IUnknown *cb_out = NULL;
                CHECK(cl->v->GetCallback(cl, &IID_IUnknown, (void **)&cb_out) == S_OK && cb_out != NULL, "GetCallback");
                if (cb_out) IUnknown_Release(cb_out);
                CHECK(cl->v->SetCallback(cl, NULL) == S_OK, "SetCallback NULL");
                CHECK(cl->v->GetCallback(cl, &IID_IUnknown, (void **)&cb_out) == E_NOINTERFACE && cb_out == NULL, "GetCallback cleared");

                CHECK(cl->v->BeginDrag(cl, 0, 0, 0) == S_OK, "BeginDrag");
                CHECK(cl->v->SetDragCursorImage(cl, (IUnknown *)cl, 0, 1, 1) == S_OK, "SetDragCursorImage");
                POINT pt = { 0, 0 }, hot = { 0, 0 };
                IUnknown *drag_il = NULL;
                CHECK(cl->v->GetDragImage(cl, &pt, &hot, &kIID_IImageList2, (void **)&drag_il) == S_OK && drag_il != NULL, "GetDragImage");
                if (drag_il) IUnknown_Release(drag_il);
                cl->v->EndDrag(cl);
                cl->v->Release(cl);
            }
            il->v->Release(il);
        }
    }

    /* SHOpenOrGetFolderView + IShellView / IFolderView2 / IShellFolderView */
    typedef HRESULT (WINAPI *sogfv_t)(const void *, DWORD, const GUID *, void **);
    sogfv_t pSogfv = (sogfv_t)GetProcAddress(hsh, "SHOpenOrGetFolderView");
    if (pSogfv) {
        IShellView *sv = NULL;
        CHECK(pSogfv(NULL, 0, &kIID_IShellView, (void **)&sv) == S_OK && sv != NULL, "SHOpenOrGetFolderView");
        if (sv) {
            CHECK(IShellView_ContextSensitiveHelp(sv, TRUE) == E_NOTIMPL, "Win11 parity: IShellView::ContextSensitiveHelp == E_NOTIMPL");
            IFolderView2 *fv2 = NULL;
            ISFV_w4 *sfv = NULL;
            CHECK(IShellView_QueryInterface(sv, &kIID_IFolderView2, (void **)&fv2) == S_OK && fv2, "QI IFolderView2");
            CHECK(IShellView_QueryInterface(sv, &kIID_IShellFolderView, (void **)&sfv) == S_OK && sfv, "QI IShellFolderView");
            if (fv2 && sfv) {
                WCHAR tdir_ui[MAX_PATH] = { 0 }, sub_ui[MAX_PATH] = { 0 };
                GetTempPathW(MAX_PATH, tdir_ui);
                wsprintfW(sub_ui, L"%sw4_1440_ui_%lu", tdir_ui, (unsigned long)GetCurrentProcessId());
                CreateDirectoryW(sub_ui, NULL);
                PIDLIST_ABSOLUTE real_pidl = ILCreateFromPathW(tdir_ui);
                PIDLIST_ABSOLUTE real_pidl2 = ILCreateFromPathW(sub_ui);
                BYTE fallback_pidl[8] = { 6, 0, 0x31, 0, 'x', 0, 0, 0 };
                BYTE pidl2_fallback[8] = { 6, 0, 0x31, 0, 'y', 0, 0, 0 };
                void *test_pidl = real_pidl ? (void *)real_pidl : (void *)fallback_pidl;
                void *test_pidl2 = real_pidl2 ? (void *)real_pidl2 : (void *)pidl2_fallback;
                UINT idx = 99, cnt = 0, scnt = 0;
                CHECK(sfv->v->AddObject(sfv, test_pidl, &idx) == S_OK && idx == 0, "AddObject 0");
                CHECK(sfv->v->AddObject(sfv, test_pidl2, &idx) == S_OK && idx == 1, "AddObject 1");
                CHECK(sfv->v->GetObjectCount(sfv, &cnt) == S_OK && cnt == 2, "GetObjectCount == 2");
                POINT pt = { 12, 34 }, pt2 = { 0, 0 };
                CHECK(sfv->v->SetItemPos(sfv, test_pidl, &pt) == S_OK, "SetItemPos");
                CHECK(IFolderView2_GetItemPosition(fv2, (LPCITEMIDLIST)test_pidl, &pt2) == S_OK && pt2.x == 12 && pt2.y == 34, "GetItemPosition");
                CHECK(sfv->v->MoveIcons(sfv, NULL) == E_NOTIMPL, "Win11 parity: MoveIcons == E_NOTIMPL");

                /* Bad REFIID probe in GetItemObject */
                void *bad_obj = (void *)0x1;
                CHECK(IShellView_GetItemObject(sv, SVGIO_BACKGROUND, (const GUID *)(uintptr_t)0x1000, &bad_obj) == E_INVALIDARG && bad_obj == NULL,
                      "GetItemObject bad REFIID");

                /* Selection round-trip: SelectItem, GetSelectedCount, GetSelectedObjects, GetItemObject(SELECTION), Items(SELECTION), InvokeVerbOnSelection */
                CHECK(IFolderView2_InvokeVerbOnSelection(fv2, "open") == S_FALSE, "InvokeVerbOnSelection empty");
                CHECK(IFolderView2_SelectItem(fv2, 0, SVSI_SELECT) == S_OK, "IFolderView2::SelectItem(0, SVSI_SELECT)");
                CHECK(sfv->v->GetSelectedCount(sfv, &scnt) == S_OK && scnt == 1, "GetSelectedCount == 1 (got %u)", scnt);
                int ic_sel = 0;
                CHECK(IFolderView2_ItemCount(fv2, SVGIO_SELECTION, &ic_sel) == S_OK && ic_sel == 1, "ItemCount(SVGIO_SELECTION) == 1");
                CHECK(IFolderView2_InvokeVerbOnSelection(fv2, "open") == S_OK, "InvokeVerbOnSelection non-empty -> S_OK");
                const void **sel_objs = NULL; UINT sel_n = 0;
                CHECK(sfv->v->GetSelectedObjects(sfv, &sel_objs, &sel_n) == S_OK && sel_n == 1 && sel_objs != NULL, "GetSelectedObjects == 1");
                if (sel_objs) LocalFree((HLOCAL)sel_objs);
                IDataObject *sel_do = NULL;
                CHECK(IShellView_GetItemObject(sv, SVGIO_SELECTION, &IID_IDataObject, (void **)&sel_do) == S_OK && sel_do != NULL, "GetItemObject(SELECTION)");
                if (sel_do) IDataObject_Release(sel_do);
                IShellItemArray *sel_ia = NULL;
                CHECK(IFolderView2_Items(fv2, SVGIO_SELECTION, &IID_IShellItemArray, (void **)&sel_ia) == S_OK && sel_ia != NULL, "Items(SELECTION)");
                if (sel_ia) IShellItemArray_Release(sel_ia);
                CHECK(IFolderView2_SelectItem(fv2, 1, SVSI_SELECT | SVSI_DESELECTOTHERS) == S_OK, "SelectItem(1, DESELECTOTHERS)");
                int sel_idx = -1;
                CHECK(sfv->v->GetSelectedCount(sfv, &scnt) == S_OK && scnt == 1 &&
                      IFolderView2_GetSelectedItem(fv2, -1, &sel_idx) == S_OK && sel_idx == 1, "Selected switched to idx 1");
                CHECK(IShellView_SelectItem(sv, (LPCITEMIDLIST)test_pidl2, SVSI_DESELECT) == S_OK, "IShellView::SelectItem DESELECT");
                CHECK(sfv->v->GetSelectedCount(sfv, &scnt) == S_OK && scnt == 0, "GetSelectedCount == 0 after deselect");

                PROPERTYKEY gk = { { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } }, 42 }, gk2;
                BOOL asc = FALSE;
                CHECK(IFolderView2_SetGroupBy(fv2, &gk, TRUE) == S_OK, "SetGroupBy");
                CHECK(IFolderView2_GetGroupBy(fv2, &gk2, &asc) == S_OK && gk2.pid == 42 && asc == TRUE, "GetGroupBy");

                PROPVARIANT pv, pv2;
                memset(&pv, 0, sizeof(pv)); memset(&pv2, 0, sizeof(pv2));
                pv.vt = VT_UI4; pv.ulVal = 0xCAFE;
                CHECK(IFolderView2_SetViewProperty(fv2, (LPCITEMIDLIST)test_pidl, &gk, &pv) == S_OK, "SetViewProperty");
                CHECK(IFolderView2_GetViewProperty(fv2, (LPCITEMIDLIST)test_pidl, &gk, &pv2) == S_OK && pv2.vt == VT_UI4 && pv2.ulVal == 0xCAFE, "GetViewProperty");
                /* Re-entrant VT_UNKNOWN in GetViewProperty (proves PropVariantCopy runs off view_mtx_) */
                ReentPropUnk rpu = { &g_reent_pv_vtbl, 1, fv2, test_pidl, &gk, 0, 0 };
                PROPVARIANT pvu, pvu2;
                memset(&pvu, 0, sizeof(pvu)); memset(&pvu2, 0, sizeof(pvu2));
                pvu.vt = VT_UNKNOWN; pvu.punkVal = (IUnknown *)&rpu;
                CHECK(IFolderView2_SetViewProperty(fv2, (LPCITEMIDLIST)test_pidl, &gk, &pvu) == S_OK, "SetViewProperty VT_UNKNOWN");
                rpu.reentered = 0;
                CHECK(IFolderView2_GetViewProperty(fv2, (LPCITEMIDLIST)test_pidl, &gk, &pvu2) == S_OK &&
                      pvu2.vt == VT_UNKNOWN && pvu2.punkVal == (IUnknown *)&rpu && rpu.reentered >= 1,
                      "GetViewProperty VT_UNKNOWN off-lock re-entry (reentered=%d)", rpu.reentered);
                if (pvu2.vt == VT_UNKNOWN && pvu2.punkVal) IUnknown_Release(pvu2.punkVal);
                /* Overwrite back to VT_UI4 so stack rpu is unpinned before returning */
                CHECK(IFolderView2_SetViewProperty(fv2, (LPCITEMIDLIST)test_pidl, &gk, &pv) == S_OK && rpu.refs == 1,
                      "SetViewProperty overwrite unpinned VT_UNKNOWN (refs=%ld)", (long)rpu.refs);

                CHECK(IFolderView2_SetTileViewProperties(fv2, (LPCITEMIDLIST)test_pidl, L"prop:System.Size") == S_OK, "SetTileViewProperties");
                CHECK(IFolderView2_SetExtendedTileViewProperties(fv2, (LPCITEMIDLIST)test_pidl, L"prop:System.Author") == S_OK, "SetExtendedTileViewProperties");

                IShellItemArray *ia = NULL;
                CHECK(IFolderView2_Items(fv2, SVGIO_ALLVIEW, &IID_IShellItemArray, (void **)&ia) == S_OK && ia != NULL, "IFolderView2::Items");
                if (ia) IShellItemArray_Release(ia);

                CHECK(sfv->v->RemoveObject(sfv, test_pidl2, &idx) == S_OK && idx == 1, "RemoveObject 1");
                CHECK(sfv->v->RemoveObject(sfv, test_pidl, &idx) == S_OK && idx == 0, "RemoveObject 0");
                CHECK(sfv->v->GetObjectCount(sfv, &cnt) == S_OK && cnt == 0, "GetObjectCount == 0");
                if (real_pidl) ILFree(real_pidl);
                if (real_pidl2) ILFree(real_pidl2);
                RemoveDirectoryW(sub_ui);
            }
            if (sfv) sfv->v->Release(sfv);
            if (fv2) IFolderView2_Release(fv2);
            IShellView_Release(sv);
        }
    }

    /* SHMultiFileProperties, SHFormatDriveAsync, GetThumbnailAdornerFromFactory */
    typedef HRESULT (WINAPI *smfp_t)(IUnknown *, DWORD);
    typedef HRESULT (WINAPI *sfda_t)(HWND, UINT, UINT, UINT);
    typedef HRESULT (WINAPI *gtaf_t)(void *, DWORD, void **);
    smfp_t pSmfp = (smfp_t)GetProcAddress(hsh, "SHMultiFileProperties");
    sfda_t pSfda = (sfda_t)GetProcAddress(hsh, "SHELL32_SHFormatDriveAsync");
    gtaf_t pGtaf = (gtaf_t)GetProcAddress(hsh, "SHELL32_GetThumbnailAdornerFromFactory");
    if (pSmfp) CHECK(pSmfp(NULL, 0) == E_INVALIDARG, "SHMultiFileProperties NULL");
    if (pSfda) {
        CHECK(pSfda(NULL, 99, 0, 0) == E_INVALIDARG, "SHFormatDriveAsync bad drive");
        CHECK(pSfda(NULL, 2, 0, 0) == HRESULT_FROM_WIN32(ERROR_CANCELLED), "SHFormatDriveAsync cancelled");
    }
    if (pGtaf) {
        IUnknown *ad = NULL;
        CHECK(pGtaf(NULL, 0, (void **)&ad) == S_OK && ad != NULL, "GetThumbnailAdornerFromFactory");
        if (ad) IUnknown_Release(ad);
    }
}

/* ================================================================== 5. shell_ext.cpp */

static const GUID kIID_IAppAssocReg      = { 0x4e530b0a, 0xe611, 0x4c77, { 0xa3,0xac,0x90,0x31,0xd0,0x22,0x28,0x1b } };
static const GUID kIID_IRunnableTask     = { 0x85788d00, 0x6807, 0x11d0, { 0xb8,0x10,0x00,0xc0,0x4f,0xd7,0x06,0xec } };
static const GUID kIID_IExpCmdProvider   = { 0x64961751, 0x0835, 0x43c0, { 0x8f,0xfe,0xd5,0x76,0x86,0x53,0x0e,0x64 } };
static const GUID kIID_IExpCmdProvWrong  = { 0x64961751, 0x0835, 0x43c0, { 0x8a,0xfe,0xd5,0x79,0xee,0x55,0x77,0x3b } };
static const GUID kIID_IExplorerCommand  = { 0xa08ce4d0, 0xfa25, 0x44ab, { 0xb5,0x7c,0xc7,0xb1,0xc3,0x23,0xe0,0xb9 } };

typedef struct IAARVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryCurrentDefault)(void *, const WCHAR *, int, int, WCHAR **);
    HRESULT (WINAPI *QueryAppIsDefault)(void *, const WCHAR *, int, int, const WCHAR *, BOOL *);
    HRESULT (WINAPI *QueryAppIsDefaultAll)(void *, int, const WCHAR *, BOOL *);
    HRESULT (WINAPI *SetAppAsDefault)(void *, const WCHAR *, const WCHAR *, int);
    HRESULT (WINAPI *SetAppAsDefaultAll)(void *, const WCHAR *);
    HRESULT (WINAPI *ClearUserAssociations)(void *);
} IAARVtbl;
typedef struct { IAARVtbl *v; } IAAR;

typedef struct ITaskVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Run)(void *);
    HRESULT (WINAPI *Kill)(void *, BOOL);
    HRESULT (WINAPI *Suspend)(void *);
    HRESULT (WINAPI *Resume)(void *);
    ULONG   (WINAPI *IsRunning)(void *);
} ITaskVtbl;
typedef struct { ITaskVtbl *v; } ITask;

static void test_shell_ext(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHECK(hsh != NULL, "LoadLibraryA(shell32.dll) gle=%lu", (unsigned long)GetLastError());
    HMODULE hoa = LoadLibraryA("oleacc.dll");
    CHECK(hoa != NULL, "LoadLibraryA(oleacc.dll) gle=%lu", (unsigned long)GetLastError());
    if (!hsh) return;

    /* SHCreateAssociationRegistration */
    typedef HRESULT (WINAPI *scar_t)(const GUID *, void **);
    scar_t pScar = (scar_t)GetProcAddress(hsh, "SHCreateAssociationRegistration");
    CHECK(pScar != NULL, "GetProcAddress SHCreateAssociationRegistration");
    if (pScar) {
        IAAR *aar = NULL;
        CHECK(pScar(&kIID_IAppAssocReg, NULL) == E_POINTER, "SHCreateAssociationRegistration NULL ppv");
        CHECK(pScar(&kIID_IAppAssocReg, (void **)&aar) == S_OK && aar != NULL, "SHCreateAssociationRegistration");
        if (aar) {
            CHECK(aar->v->SetAppAsDefault(aar, L"TitaniaW4TestProg", L".ttw4ext", 0) == S_OK, "SetAppAsDefault");
            WCHAR *def = NULL;
            CHECK(aar->v->QueryCurrentDefault(aar, L".ttw4ext", 0, 1, &def) == S_OK && def && wcscmp(def, L"TitaniaW4TestProg") == 0,
                  "QueryCurrentDefault round-trip");
            if (def) CoTaskMemFree(def);
            BOOL is_def = FALSE;
            CHECK(aar->v->QueryAppIsDefault(aar, L".ttw4ext", 0, 1, L"TitaniaW4TestProg", &is_def) == S_OK && is_def == TRUE, "QueryAppIsDefault TRUE");
            CHECK(aar->v->QueryAppIsDefault(aar, L".ttw4ext", 0, 1, L"OtherApp", &is_def) == S_OK && is_def == FALSE, "QueryAppIsDefault FALSE");
            aar->v->Release(aar);
        }
    }

    /* SHOpenWithDialog */
    typedef HRESULT (WINAPI *sowd_t)(HWND, const void *);
    sowd_t pSowd = (sowd_t)GetProcAddress(hsh, "SHOpenWithDialog");
    if (pSowd) {
        struct { const WCHAR *f, *c; DWORD flags; } oai = { L"C:\\test.txt", NULL, 0 };
        CHECK(pSowd(NULL, NULL) == E_INVALIDARG, "SHOpenWithDialog NULL");
        CHECK(pSowd(NULL, &oai) == HRESULT_FROM_WIN32(ERROR_CANCELLED), "SHOpenWithDialog cancelled");
    }

    /* SHELL32_SimpleRatingToFilterCondition, CDBurn, factories */
    typedef HRESULT (WINAPI *srfc_t)(UINT, void **, void *);
    typedef HRESULT (WINAPI *cdb_sp_t)(const void *, WCHAR *);
    typedef HRESULT (WINAPI *cdb_ci_t)(const WCHAR *, DWORD *, DWORD *);
    typedef HRESULT (WINAPI *ci_t)(IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *ci4_t)(IUnknown *, const GUID *, void **, void *);
    typedef HRESULT (WINAPI *gcp_t)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *uic_t)(const GUID *, const GUID *, void **);
    srfc_t pSrfc = (srfc_t)GetProcAddress(hsh, "SHELL32_SimpleRatingToFilterCondition");
    if (pSrfc) {
        IUnknown *fc = NULL;
        CHECK(pSrfc(75, (void **)&fc, NULL) == S_OK && fc != NULL, "SimpleRatingToFilterCondition");
        if (fc) IUnknown_Release(fc);
    }
    cdb_sp_t pSp = (cdb_sp_t)GetProcAddress(hsh, "SHELL32_CDBurn_GetStagingPathOrNormalPath");
    if (pSp) {
        WCHAR buf[MAX_PATH] = { 0 }, tdir[MAX_PATH] = { 0 };
        GetTempPathW(MAX_PATH, tdir);
        PIDLIST_ABSOLUTE pidl = ILCreateFromPathW(tdir);
        if (pidl) {
            CHECK(pSp(pidl, buf) == S_OK && buf[0] != 0, "CDBurn_GetStagingPathOrNormalPath");
            ILFree(pidl);
        }
    }
    cdb_ci_t pCdi = (cdb_ci_t)GetProcAddress(hsh, "SHELL32_CDBurn_GetCDInfo");
    if (pCdi) {
        DWORD i1 = 9, i2 = 9;
        CHECK(pCdi(NULL, &i1, &i2) == E_INVALIDARG, "CDBurn_GetCDInfo NULL");
        CHECK(pCdi(L"D:\\", &i1, &i2) == HRESULT_FROM_WIN32(ERROR_NOT_READY) && i1 == 0 && i2 == 0, "CDBurn_GetCDInfo NOT_READY");
    }

    ci_t pCommon = (ci_t)GetProcAddress(hsh, "SHELL32_CCommonPlacesFolder_CreateInstance");
    ci_t pFdt = (ci_t)GetProcAddress(hsh, "SHELL32_CFSDropTarget_CreateInstance");
    ci4_t pTask = (ci4_t)GetProcAddress(hsh, "SHELL32_CFillPropertiesTask_CreateInstance");
    ci_t pTc = (ci_t)GetProcAddress(hsh, "SHELL32_CTransferConfirmation_CreateInstance");
    if (pCommon) { IUnknown *u = NULL; CHECK(pCommon(NULL, &IID_IShellFolder, (void **)&u) == S_OK && u, "CCommonPlacesFolder"); if (u) IUnknown_Release(u); }
    if (pFdt) { IUnknown *u = NULL; CHECK(pFdt(NULL, &IID_IDropTarget, (void **)&u) == S_OK && u, "CFSDropTarget"); if (u) IUnknown_Release(u); }
    if (pTask) {
        ITask *t = NULL;
        CHECK(pTask(NULL, &kIID_IRunnableTask, (void **)&t, NULL) == S_OK && t, "CFillPropertiesTask");
        if (t) {
            CHECK(t->v->Run(t) == S_OK && t->v->IsRunning(t) == 4, "CFillPropertiesTask Run -> FINISHED");
            t->v->Release(t);
        }
    }
    if (pTc) { IUnknown *u = NULL; CHECK(pTc(NULL, &IID_IUnknown, (void **)&u) == S_OK && u, "CTransferConfirmation"); if (u) IUnknown_Release(u); }

    gcp_t pGcp = (gcp_t)GetProcAddress(hsh, "SHELL32_GetCommandProviderForFolderType");
    if (pGcp) {
        IUnknown *u = NULL;
        CHECK(pGcp(&GUID_NULL, &kIID_IExpCmdProvWrong, (void **)&u) == E_NOINTERFACE && u == NULL, "GetCommandProvider rejects wrong GUID");
        CHECK(pGcp(&GUID_NULL, &kIID_IExpCmdProvider, (void **)&u) == S_OK && u, "GetCommandProviderForFolderType real IID");
        if (u) IUnknown_Release(u);
    }
    uic_t pUic = (uic_t)GetProcAddress(hsh, "SHELL32_SHUICommandFromGUID");
    if (pUic) { IUnknown *u = NULL; CHECK(pUic(&GUID_NULL, &kIID_IExplorerCommand, (void **)&u) == S_OK && u, "SHUICommandFromGUID"); if (u) IUnknown_Release(u); }

    /* oleacc: StdAccessible IDispatch + PropMgrClient_LookupProp */
    if (hoa) {
        typedef HRESULT (WINAPI *csao_t)(HWND, LONG, const GUID *, void **);
        typedef HRESULT (WINAPI *pml_t)(void *, void *, DWORD, VARIANT *, BOOL *, void *, void *);
        csao_t pCsao = (csao_t)GetProcAddress(hoa, "CreateStdAccessibleObject");
        pml_t pPml = (pml_t)GetProcAddress(hoa, "PropMgrClient_LookupProp");
        HWND hw = CreateWindowA("STATIC", "w4acc", WS_POPUP, 0, 0, 40, 20, NULL, NULL, NULL, NULL);
        if (pCsao && hw) {
            IDispatch *acc = NULL;
            CHECK(pCsao(hw, OBJID_CLIENT, &IID_IDispatch, (void **)&acc) == S_OK && acc != NULL, "CreateStdAccessibleObject IDispatch");
            if (acc) {
                LPOLESTR nm = L"accRole", bad = L"notAnAccProp";
                DISPID did = -1;
                CHECK(IDispatch_GetIDsOfNames(acc, &GUID_NULL, &nm, 1, 0, &did) == S_OK && did == -5006, "StdAccessible GetIDsOfNames accRole=%ld", (long)did);
                CHECK(IDispatch_GetIDsOfNames(acc, &GUID_NULL, &bad, 1, 0, &did) == DISP_E_UNKNOWNNAME, "StdAccessible GetIDsOfNames unknown");
                DISPPARAMS dp; memset(&dp, 0, sizeof(dp));
                VARIANT vr; VariantInit(&vr);
                CHECK(IDispatch_Invoke(acc, -5006, &GUID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &vr, NULL, NULL) == S_OK && vr.vt == VT_I4,
                      "StdAccessible Invoke accRole vt=%u val=%ld", vr.vt, (long)vr.lVal);
                VariantClear(&vr);
                IDispatch_Release(acc);
            }
            DestroyWindow(hw);
        }
        /* StdAccessible::Invoke DISPATCH_PROPERTYPUT for accValue on EDIT control (1-arg and 2-arg) */
        HWND ed = CreateWindowA("EDIT", "init", WS_POPUP, 0, 0, 60, 20, NULL, NULL, NULL, NULL);
        if (pCsao && ed) {
            IDispatch *acc = NULL;
            if (pCsao(ed, OBJID_CLIENT, &IID_IDispatch, (void **)&acc) == S_OK && acc) {
                VARIANT arg1;
                VariantInit(&arg1);
                arg1.vt = VT_BSTR;
                arg1.bstrVal = SysAllocString(L"HelloW4");
                DISPID put_id = DISPID_PROPERTYPUT;
                DISPPARAMS dp1 = { &arg1, &put_id, 1, 1 };
                CHECK(IDispatch_Invoke(acc, -5004, &GUID_NULL, 0, DISPATCH_PROPERTYPUT, &dp1, NULL, NULL, NULL) == S_OK,
                      "StdAccessible Invoke PROPERTYPUT accValue (1-arg)");
                WCHAR ed_txt[64] = { 0 };
                GetWindowTextW(ed, ed_txt, 64);
                CHECK(wcscmp(ed_txt, L"HelloW4") == 0, "accValue PROPERTYPUT 1-arg wrote EDIT text");
                VariantClear(&arg1);

                VARIANT args2[2];
                VariantInit(&args2[0]); VariantInit(&args2[1]);
                args2[0].vt = VT_BSTR; args2[0].bstrVal = SysAllocString(L"TwoArgs");
                args2[1].vt = VT_I4;   args2[1].lVal = CHILDID_SELF;
                DISPPARAMS dp2 = { args2, &put_id, 2, 1 };
                CHECK(IDispatch_Invoke(acc, -5004, &GUID_NULL, 0, DISPATCH_PROPERTYPUT, &dp2, NULL, NULL, NULL) == S_OK,
                      "StdAccessible Invoke PROPERTYPUT accValue (2-arg)");
                memset(ed_txt, 0, sizeof(ed_txt));
                GetWindowTextW(ed, ed_txt, 64);
                CHECK(wcscmp(ed_txt, L"TwoArgs") == 0, "accValue PROPERTYPUT 2-arg wrote EDIT text");
                VariantClear(&args2[0]); VariantClear(&args2[1]);
                IDispatch_Release(acc);
            }
            DestroyWindow(ed);
        }
        if (pPml) {
            VARIANT pv; BOOL has = TRUE;
            pv.vt = VT_I4; pv.lVal = 99;
            CHECK(pPml(NULL, NULL, 0, &pv, &has, NULL, NULL) == S_OK && pv.vt == VT_EMPTY && has == FALSE, "PropMgrClient_LookupProp");
        }
    }
}

/* ================================================================== 6. dmusic.cpp Win11 parity */

static const GUID kCLSID_DirectMusic            = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95,0xb2,0x00,0x20,0xaf,0xdc,0x74,0x21 } };
static const GUID kIID_IDirectMusic             = { 0x6536115a, 0x7b2d, 0x11d2, { 0xba,0x18,0x00,0x00,0xf8,0x75,0xac,0x12 } };
static const GUID kCLSID_DirectMusicPerformance = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kIID_IDirectMusicGraph        = { 0x2befc277, 0x5497, 0x11d2, { 0xbc,0xcb,0x00,0xa0,0xc9,0x22,0xe6,0xeb } };

typedef struct IDMVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[4];
    HRESULT (WINAPI *GetMasterClock)(void *, GUID *, void **);
} IDMVtbl;
typedef struct { IDMVtbl *v; } IDM;

typedef struct IRefClkVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTime)(void *, LONGLONG *);
    HRESULT (WINAPI *AdviseTime)(void *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *AdvisePeriodic)(void *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD_PTR);
} IRefClkVtbl;
typedef struct { IRefClkVtbl *v; } IRefClk;

typedef struct IDMGraphVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *StampPMsg)(void *, void *);
    HRESULT (WINAPI *InsertTool)(void *, void *, DWORD *, DWORD, LONG);
    HRESULT (WINAPI *GetTool)(void *, DWORD, void **);
    HRESULT (WINAPI *RemoveTool)(void *, void *);
} IDMGraphVtbl;
typedef struct { IDMGraphVtbl *v; } IDMGraph;

static void test_dmusic_win11_parity(void)
{
    IDM *dm = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic, (void **)&dm) == S_OK && dm) {
        IRefClk *clk = NULL;
        CHECK(dm->v->GetMasterClock(dm, NULL, (void **)&clk) == S_OK && clk != NULL, "DirectMusic GetMasterClock");
        if (clk) {
            DWORD_PTR cookie = 0;
            CHECK(clk->v->AdviseTime(clk, 0, 0, NULL, &cookie) == E_NOTIMPL, "Win11 parity: MasterClock AdviseTime == E_NOTIMPL");
            CHECK(clk->v->Unadvise(clk, 0) == E_NOTIMPL, "Win11 parity: MasterClock Unadvise == E_NOTIMPL");
            clk->v->Release(clk);
        }
        dm->v->Release(dm);
    }
    IDMGraph *gr = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicGraph, (void **)&gr) == S_OK && gr) {
        void *tool = (void *)0x1;
        CHECK(gr->v->InsertTool(gr, NULL, NULL, 0, 0) == E_NOTIMPL, "Win11 parity: PerfGraph InsertTool == E_NOTIMPL");
        CHECK(gr->v->GetTool(gr, 0, &tool) == E_NOTIMPL && tool == NULL, "Win11 parity: PerfGraph GetTool == E_NOTIMPL + zero out");
        gr->v->Release(gr);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_ddraw_device7();
    test_sax_typeinfo();
    test_shell32_pidl();
    test_shell32_ui();
    test_shell_ext();
    test_dmusic_win11_parity();
    CoUninitialize();
    printf("test_p2_com_notimpl_w4_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_P2_COM_NOTIMPL_W4_1440 OK\n");
        return 0;
    }
    return 1;
}
