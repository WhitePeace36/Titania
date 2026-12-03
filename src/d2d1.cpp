/*
 * Direct2D (d2d1.dll) on Direct3D 11 (DXVK). Design: docs/arch/graphics.md, "Direct2D".
 *
 * Every drawing call becomes one quad on the target's D3D11 device: geometry (shapes, paths,
 * strokes, glyph outlines) is flattened and rasterised on the CPU into an 8-bit coverage mask
 * (src/d2d1_geom.cpp) that the pixel shader multiplies with the brush (solid, linear or radial
 * gradient through a 256-texel ramp, bitmap); axis-aligned rectangles and bitmaps get their
 * coverage analytically in the shader. The shaders are precompiled DXBC (src/d2d1_shaders.h).
 * On an application's device (DXGI surface targets, ID2D1DeviceContext) the drawing runs in
 * Direct2D's own ID3DDeviceContextState, swapped in for the first draw and out at EndDraw/Flush,
 * so the application's pipeline state is untouched. HWND, DC and WIC targets render on a D3D11
 * device the factory creates (DXVK's d3d11.dll) and present (swap chain), blit (DIB) or copy
 * (IWICBitmap::Lock) at EndDraw.
 *
 * Text: DrawGlyphRun fills the glyph outlines DirectWrite gives (IDWriteFontFace::GetGlyphRunOutline);
 * DrawText/DrawTextLayout go through IDWriteTextLayout::Draw with Titania's text renderer. DirectWrite
 * is used through its COM interfaces only.
 *
 * Not yet (part 1): effects (ID2D1Effect), image brushes, command lists, meshes, opacity masks and
 * opacity brushes, printing, SVG, ink, gradient meshes, ID2D1Factory2+ / ID2D1DeviceContext1+.
 */
#include "d2d1.h"
#include "d2d1_shaders.h"
#include "wic.h"
#include "user.h"
#include <algorithm>
#include <list>
#include <unordered_map>
#include <pthread.h>

namespace d2d {

/* ---- GUIDs ---- */
#define D2D_GUID(n, a, b, c) TT_GUID(IID_##n, a, b, c, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9)
D2D_GUID(ID2D1Resource_, 0x2cd90691, 0x12e2, 0x11dc);
D2D_GUID(ID2D1Brush, 0x2cd906a8, 0x12e2, 0x11dc);
D2D_GUID(ID2D1BitmapBrush, 0x2cd906aa, 0x12e2, 0x11dc);
D2D_GUID(ID2D1SolidColorBrush, 0x2cd906a9, 0x12e2, 0x11dc);
D2D_GUID(ID2D1LinearGradientBrush, 0x2cd906ab, 0x12e2, 0x11dc);
D2D_GUID(ID2D1RadialGradientBrush, 0x2cd906ac, 0x12e2, 0x11dc);
D2D_GUID(ID2D1GradientStopCollection, 0x2cd906a7, 0x12e2, 0x11dc);
D2D_GUID(ID2D1RenderTarget, 0x2cd90694, 0x12e2, 0x11dc);
D2D_GUID(ID2D1BitmapRenderTarget, 0x2cd90695, 0x12e2, 0x11dc);
D2D_GUID(ID2D1Layer, 0x2cd9069b, 0x12e2, 0x11dc);
TT_GUID(IID_ID2D1HwndRenderTarget, 0x2cd90698, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1DCRenderTarget, 0x1c51bc64, 0xde61, 0x46fd, 0x98, 0x99, 0x63, 0xa5, 0xd8, 0xf0, 0x39, 0x50);
TT_GUID(IID_ID2D1Image, 0x65019f75, 0x8da2, 0x497c, 0xb3, 0x2c, 0xdf, 0xa3, 0x4e, 0x48, 0xed, 0xe6);
TT_GUID(IID_ID2D1Bitmap, 0xa2296057, 0xea42, 0x4099, 0x98, 0x3b, 0x53, 0x9f, 0xb6, 0x50, 0x54, 0x26);
TT_GUID(IID_ID2D1Bitmap1, 0xa898a84c, 0x3873, 0x4588, 0xb0, 0x8b, 0xeb, 0xbf, 0x97, 0x8d, 0xf0, 0x41);
TT_GUID(IID_ID2D1BitmapBrush1, 0x41343a53, 0xe41a, 0x49a2, 0x91, 0xcd, 0x21, 0x79, 0x3b, 0xbb, 0x62, 0xe5);
TT_GUID(IID_ID2D1GradientStopCollection1, 0xae1572f4, 0x5dd0, 0x4777, 0x99, 0x8b, 0x92, 0x79, 0x47, 0x2a, 0xe6, 0x3b);
TT_GUID(IID_ID2D1DrawingStateBlock, 0x28506e39, 0xebf6, 0x46a1, 0xbb, 0x47, 0xfd, 0x85, 0x56, 0x5a, 0xb9, 0x57);
TT_GUID(IID_ID2D1DrawingStateBlock1, 0x689f1f85, 0xc72e, 0x4e33, 0x8f, 0x19, 0x85, 0x75, 0x4e, 0xfd, 0x5a, 0xce);
TT_GUID(IID_ID2D1Factory, 0x06152247, 0x6f50, 0x465a, 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07);
TT_GUID(IID_ID2D1Factory1, 0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);
TT_GUID(IID_ID2D1Multithread, 0x31e6e7bc, 0xe0ff, 0x4d46, 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3);
TT_GUID(IID_ID2D1Device, 0x47dd575d, 0xac05, 0x4cdd, 0x80, 0x49, 0x9b, 0x02, 0xcd, 0x16, 0xf4, 0x4c);
TT_GUID(IID_ID2D1DeviceContext, 0xe8f7fe7a, 0x191c, 0x466d, 0xad, 0x95, 0x97, 0x56, 0x78, 0xbd, 0xa9, 0x98);
TT_GUID(IID_TT_D2D1Brush, 0x7a17a2d3, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);
TT_GUID(IID_TT_D2D1Bitmap, 0x7a17a2d4, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);
TT_GUID(IID_TT_D2D1RenderTarget, 0x7a17a2d5, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);
TT_GUID(IID_TT_D2D1Gradient, 0x7a17a2d6, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);
TT_GUID(IID_TT_D2D1StateBlock, 0x7a17a2d7, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);
TT_GUID(IID_TT_D2D1Layer, 0x7a17a2d8, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);
TT_GUID(IID_ID3D11Device_, 0xdb6f6ddb, 0xac77, 0x4e88, 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40);
TT_GUID(IID_ID3D11Device1_, 0xa04bfb29, 0x08ef, 0x43d6, 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86);
TT_GUID(IID_ID3D11DeviceContext1_, 0xbb2c6faa, 0xb5fb, 0x4082, 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1);
TT_GUID(IID_ID3D11Texture2D_, 0x6f15aaf2, 0xd208, 0x4e89, 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c);
TT_GUID(IID_IDXGISurface_, 0xcafcb56c, 0x6ac3, 0x4889, 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec);
TT_GUID(IID_IDXGIDevice_, 0x54ec77fa, 0x1377, 0x44e6, 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c);
TT_GUID(IID_IDXGIFactory_, 0x7b7166ec, 0x21c7, 0x44ae, 0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69);
TT_GUID(IID_IDWriteFactory_, 0xb859ee5a, 0xd838, 0x4b5b, 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48);
TT_GUID(IID_IDWriteTextRenderer_, 0xef8a8135, 0x5cc6, 0x45fe, 0x88, 0x25, 0xc5, 0xa0, 0x72, 0x4e, 0xb8, 0x19);
TT_GUID(IID_IDWritePixelSnapping_, 0xeaf3a2da, 0xecf4, 0x4d24, 0xb6, 0x44, 0xb3, 0x4f, 0x68, 0x42, 0x02, 0x4b);

/* ---- Direct3D 11 and DXGI by vtable slot (d3d11.h/dxgi.h order, checked against the SDK headers) ---- */
namespace d3d {
template <class R, class... A> inline R call(void *obj, int slot, A... a)
{
    typedef R (WINAPI *fn_t)(void *, A...);
    return ((fn_t)(*(void ***)obj)[slot])(obj, a...);
}
inline ULONG release(void *p) { return p ? ((tt::IUnknown *)p)->Release() : 0; }
inline void addref(void *p) { if (p) ((tt::IUnknown *)p)->AddRef(); }
inline HRESULT qi(void *p, const GUID &iid, void **out) { *out = nullptr; return ((tt::IUnknown *)p)->QueryInterface(iid, out); }
struct TEX2D_DESC { UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags; };
struct BUFFER_DESC { UINT ByteWidth, Usage, BindFlags, CPUAccessFlags, MiscFlags, StructureByteStride; };
struct SUBRESOURCE_DATA { const void *pSysMem; UINT SysMemPitch, SysMemSlicePitch; };
struct RT_BLEND { BOOL BlendEnable; UINT SrcBlend, DestBlend, BlendOp, SrcBlendAlpha, DestBlendAlpha, BlendOpAlpha; uint8_t RenderTargetWriteMask; };
struct BLEND_DESC { BOOL AlphaToCoverageEnable, IndependentBlendEnable; RT_BLEND RenderTarget[8]; };
struct RASTERIZER_DESC { UINT FillMode, CullMode; BOOL FrontCounterClockwise; INT DepthBias; float DepthBiasClamp, SlopeScaledDepthBias; BOOL DepthClipEnable, ScissorEnable, MultisampleEnable, AntialiasedLineEnable; };
struct SAMPLER_DESC { UINT Filter, AddressU, AddressV, AddressW; float MipLODBias; UINT MaxAnisotropy, ComparisonFunc; float BorderColor[4], MinLOD, MaxLOD; };
struct VIEWPORT { float TopLeftX, TopLeftY, Width, Height, MinDepth, MaxDepth; };
struct D3DRECT { LONG left, top, right, bottom; };
struct MAPPED { void *pData; UINT RowPitch, DepthPitch; };
struct BOX { UINT left, top, front, right, bottom, back; };
struct SURFACE_DESC { UINT Width, Height, Format, SampleCount, SampleQuality; };
struct SWAP_CHAIN_DESC { UINT Width, Height, RefreshNum, RefreshDen, Format, ScanlineOrdering, Scaling, SampleCount, SampleQuality, BufferUsage, BufferCount; HWND OutputWindow; BOOL Windowed; UINT SwapEffect, Flags; };
enum : UINT { USAGE_DEFAULT = 0, USAGE_DYNAMIC = 2, USAGE_STAGING = 3 };
enum : UINT { BIND_CONSTANT_BUFFER = 4, BIND_SHADER_RESOURCE = 8, BIND_RENDER_TARGET = 0x20 };
enum : UINT { CPU_WRITE = 0x10000, CPU_READ = 0x20000 };
enum : UINT { MAP_READ = 1, MAP_WRITE = 2, MAP_WRITE_DISCARD = 4 };
/* ID3D11Device */
inline HRESULT create_buffer(void *dev, const BUFFER_DESC *d, void **out) { return call<HRESULT>(dev, 3, d, (const void *)nullptr, out); }
inline HRESULT create_tex2d(void *dev, const TEX2D_DESC *d, const SUBRESOURCE_DATA *data, void **out) { return call<HRESULT>(dev, 5, d, data, out); }
inline HRESULT create_srv(void *dev, void *res, void **out) { return call<HRESULT>(dev, 7, res, (const void *)nullptr, out); }
struct SRV_DESC { UINT Format, ViewDimension, u[4]; };
inline HRESULT create_srv_desc(void *dev, void *res, const SRV_DESC *d, void **out) { return call<HRESULT>(dev, 7, res, d, out); }
inline HRESULT create_rtv(void *dev, void *res, void **out) { return call<HRESULT>(dev, 9, res, (const void *)nullptr, out); }
inline HRESULT create_vs(void *dev, const void *code, SIZE_T n, void **out) { return call<HRESULT>(dev, 12, code, n, (void *)nullptr, out); }
inline HRESULT create_ps(void *dev, const void *code, SIZE_T n, void **out) { return call<HRESULT>(dev, 15, code, n, (void *)nullptr, out); }
inline HRESULT create_blend(void *dev, const BLEND_DESC *d, void **out) { return call<HRESULT>(dev, 20, d, out); }
inline HRESULT create_rs(void *dev, const RASTERIZER_DESC *d, void **out) { return call<HRESULT>(dev, 22, d, out); }
inline HRESULT create_sampler(void *dev, const SAMPLER_DESC *d, void **out) { return call<HRESULT>(dev, 23, d, out); }
inline UINT feature_level(void *dev) { return call<UINT>(dev, 37); }
inline HRESULT removed_reason(void *dev) { return call<HRESULT>(dev, 39); }
inline void *immediate_context(void *dev) { void *c = nullptr; call<void>(dev, 40, &c); return c; }
inline HRESULT create_state(void *dev1, UINT fl, void **out)   /* ID3D11Device1::CreateDeviceContextState */
{ UINT chosen = 0; return call<HRESULT>(dev1, 47, (UINT)0, (const UINT *)&fl, (UINT)1, (UINT)7, &IID_ID3D11Device_, &chosen, out); }
/* ID3D11DeviceChild / ID3D11Texture2D */
inline void *device_of(void *child) { void *d = nullptr; call<void>(child, 3, &d); return d; }
inline void tex_desc(void *tex, TEX2D_DESC *d) { call<void>(tex, 10, d); }
/* ID3D11DeviceContext */
inline void vs_cb(void *c, void *b) { call<void>(c, 7, (UINT)0, (UINT)1, &b); }
inline void ps_srv(void *c, void *a, void *b) { void *v[2] = { a, b }; call<void>(c, 8, (UINT)0, (UINT)2, v); }
inline void ps_shader(void *c, void *s) { call<void>(c, 9, s, (void *)nullptr, (UINT)0); }
inline void ps_sampler(void *c, void *s) { call<void>(c, 10, (UINT)0, (UINT)1, &s); }
inline void vs_shader(void *c, void *s) { call<void>(c, 11, s, (void *)nullptr, (UINT)0); }
inline void draw(void *c, UINT n) { call<void>(c, 13, n, (UINT)0); }
inline void draw_instanced(void *c, UINT n, UINT inst) { call<void>(c, 21, n, inst, (UINT)0, (UINT)0); }
inline void vs_srv(void *c, void *v) { call<void>(c, 25, (UINT)2, (UINT)1, &v); }
inline HRESULT map(void *c, void *res, UINT type, MAPPED *m) { return call<HRESULT>(c, 14, res, (UINT)0, type, (UINT)0, m); }
inline void unmap(void *c, void *res) { call<void>(c, 15, res, (UINT)0); }
inline void ps_cb(void *c, void *b) { call<void>(c, 16, (UINT)0, (UINT)1, &b); }
inline void ia_layout(void *c) { call<void>(c, 17, (void *)nullptr); }
inline void gs_shader(void *c) { call<void>(c, 23, (void *)nullptr, (void *)nullptr, (UINT)0); }
inline void ia_topology(void *c, UINT t) { call<void>(c, 24, t); }
inline void om_rt(void *c, void *rtv) { call<void>(c, 33, (UINT)(rtv ? 1 : 0), rtv ? &rtv : (void **)nullptr, (void *)nullptr); }
inline void om_blend(void *c, void *b) { call<void>(c, 35, b, (const float *)nullptr, (UINT)0xffffffff); }
inline void om_ds(void *c) { call<void>(c, 36, (void *)nullptr, (UINT)0); }
inline void rs_state(void *c, void *s) { call<void>(c, 43, s); }
inline void rs_viewport(void *c, const VIEWPORT *v) { call<void>(c, 44, (UINT)1, v); }
inline void rs_scissor(void *c, const D3DRECT *r) { call<void>(c, 45, (UINT)1, r); }
inline void copy_region(void *c, void *dst, UINT x, UINT y, void *src, const BOX *box) { call<void>(c, 46, dst, (UINT)0, x, y, (UINT)0, src, (UINT)0, box); }
inline void copy_resource(void *c, void *dst, void *src) { call<void>(c, 47, dst, src); }
inline void update(void *c, void *dst, const BOX *box, const void *data, UINT pitch) { call<void>(c, 48, dst, (UINT)0, box, data, pitch, (UINT)0); }
inline void clear_rtv(void *c, void *rtv, const float *col) { call<void>(c, 50, rtv, col); }
inline void hs_shader(void *c) { call<void>(c, 60, (void *)nullptr, (void *)nullptr, (UINT)0); }
inline void ds_shader(void *c) { call<void>(c, 64, (void *)nullptr, (void *)nullptr, (UINT)0); }
inline void flush(void *c) { call<void>(c, 111); }
inline void swap_state(void *c1, void *state, void **prev) { call<void>(c1, 131, state, prev); }
/* DXGI */
inline HRESULT dxgi_adapter(void *dxgidev, void **out) { return call<HRESULT>(dxgidev, 7, out); }
inline HRESULT dxgi_parent(void *obj, const GUID &iid, void **out) { return call<HRESULT>(obj, 6, &iid, out); }
inline HRESULT dxgi_create_swapchain(void *f, void *dev, SWAP_CHAIN_DESC *d, void **out) { return call<HRESULT>(f, 10, dev, d, out); }
inline HRESULT sc_present(void *sc, UINT sync, UINT flags) { return call<HRESULT>(sc, 8, sync, flags); }
inline HRESULT sc_buffer(void *sc, const GUID &iid, void **out) { return call<HRESULT>(sc, 9, (UINT)0, &iid, out); }
inline HRESULT sc_resize(void *sc, UINT w, UINT h) { return call<HRESULT>(sc, 13, (UINT)0, w, h, (UINT)0, (UINT)0); }
inline HRESULT surface_device(void *s, const GUID &iid, void **out) { return call<HRESULT>(s, 7, &iid, out); }   /* IDXGIDeviceSubObject::GetDevice */
constexpr HRESULT DXGI_STATUS_OCCLUDED = (HRESULT)0x087A0001, DXGI_ERROR_DEVICE_REMOVED = (HRESULT)0x887A0005,
                  DXGI_ERROR_DEVICE_HUNG = (HRESULT)0x887A0006, DXGI_ERROR_DEVICE_RESET = (HRESULT)0x887A0007;
}

/* ---- the remaining Direct2D interfaces ---- */
struct ID2D1Image : ID2D1Resource {};
struct ID2D1Bitmap : ID2D1Image {
    virtual D2D1_SIZE_F *WINAPI GetSize(D2D1_SIZE_F *ret) = 0;
    virtual D2D1_SIZE_U *WINAPI GetPixelSize(D2D1_SIZE_U *ret) = 0;
    virtual D2D1_PIXEL_FORMAT *WINAPI GetPixelFormat(D2D1_PIXEL_FORMAT *ret) = 0;
    virtual void WINAPI GetDpi(FLOAT *x, FLOAT *y) = 0;
    virtual HRESULT WINAPI CopyFromBitmap(const D2D1_POINT_2U *dst, ID2D1Bitmap *bmp, const D2D1_RECT_U *src) = 0;
    virtual HRESULT WINAPI CopyFromRenderTarget(const D2D1_POINT_2U *dst, tt::IUnknown *rt, const D2D1_RECT_U *src) = 0;
    virtual HRESULT WINAPI CopyFromMemory(const D2D1_RECT_U *dst, const void *data, UINT32 pitch) = 0;
};
struct ID2D1Bitmap1 : ID2D1Bitmap {
    virtual void WINAPI GetColorContext(ID2D1ColorContext **c) = 0;
    virtual UINT32 WINAPI GetOptions() = 0;
    virtual HRESULT WINAPI GetSurface(tt::IUnknown **s) = 0;
    virtual HRESULT WINAPI Map(UINT32 options, D2D1_MAPPED_RECT *m) = 0;
    virtual HRESULT WINAPI Unmap() = 0;
};
struct ID2D1Brush : ID2D1Resource {
    virtual void WINAPI SetOpacity(FLOAT o) = 0;
    virtual void WINAPI SetTransform(const D2D1_MATRIX_3X2_F *m) = 0;
    virtual FLOAT WINAPI GetOpacity() = 0;
    virtual void WINAPI GetTransform(D2D1_MATRIX_3X2_F *m) = 0;
};
struct ID2D1SolidColorBrush : ID2D1Brush {
    virtual void WINAPI SetColor(const D2D1_COLOR_F *c) = 0;
    virtual D2D1_COLOR_F *WINAPI GetColor(D2D1_COLOR_F *ret) = 0;
};
struct ID2D1GradientStopCollection : ID2D1Resource {
    virtual UINT32 WINAPI GetGradientStopCount() = 0;
    virtual void WINAPI GetGradientStops(D2D1_GRADIENT_STOP *s, UINT32 n) = 0;
    virtual UINT32 WINAPI GetColorInterpolationGamma() = 0;
    virtual UINT32 WINAPI GetExtendMode() = 0;
};
struct ID2D1GradientStopCollection1 : ID2D1GradientStopCollection {
    virtual void WINAPI GetGradientStops1(D2D1_GRADIENT_STOP *s, UINT32 n) = 0;
    virtual UINT32 WINAPI GetPreInterpolationSpace() = 0;
    virtual UINT32 WINAPI GetPostInterpolationSpace() = 0;
    virtual UINT32 WINAPI GetBufferPrecision() = 0;
    virtual UINT32 WINAPI GetColorInterpolationMode() = 0;
};
struct ID2D1LinearGradientBrush : ID2D1Brush {
    virtual void WINAPI SetStartPoint(D2D1_POINT_2F p) = 0;
    virtual void WINAPI SetEndPoint(D2D1_POINT_2F p) = 0;
    virtual D2D1_POINT_2F *WINAPI GetStartPoint(D2D1_POINT_2F *ret) = 0;
    virtual D2D1_POINT_2F *WINAPI GetEndPoint(D2D1_POINT_2F *ret) = 0;
    virtual void WINAPI GetGradientStopCollection(ID2D1GradientStopCollection **g) = 0;
};
struct ID2D1RadialGradientBrush : ID2D1Brush {
    virtual void WINAPI SetCenter(D2D1_POINT_2F p) = 0;
    virtual void WINAPI SetGradientOriginOffset(D2D1_POINT_2F p) = 0;
    virtual void WINAPI SetRadiusX(FLOAT r) = 0;
    virtual void WINAPI SetRadiusY(FLOAT r) = 0;
    virtual D2D1_POINT_2F *WINAPI GetCenter(D2D1_POINT_2F *ret) = 0;
    virtual D2D1_POINT_2F *WINAPI GetGradientOriginOffset(D2D1_POINT_2F *ret) = 0;
    virtual FLOAT WINAPI GetRadiusX() = 0;
    virtual FLOAT WINAPI GetRadiusY() = 0;
    virtual void WINAPI GetGradientStopCollection(ID2D1GradientStopCollection **g) = 0;
};
struct ID2D1BitmapBrush : ID2D1Brush {
    virtual void WINAPI SetExtendModeX(UINT32 m) = 0;
    virtual void WINAPI SetExtendModeY(UINT32 m) = 0;
    virtual void WINAPI SetInterpolationMode(UINT32 m) = 0;
    virtual void WINAPI SetBitmap(ID2D1Bitmap *b) = 0;
    virtual UINT32 WINAPI GetExtendModeX() = 0;
    virtual UINT32 WINAPI GetExtendModeY() = 0;
    virtual UINT32 WINAPI GetInterpolationMode() = 0;
    virtual void WINAPI GetBitmap(ID2D1Bitmap **b) = 0;
};
struct ID2D1BitmapBrush1 : ID2D1BitmapBrush {
    virtual void WINAPI SetInterpolationMode1(UINT32 m) = 0;
    virtual UINT32 WINAPI GetInterpolationMode1() = 0;
};
struct ID2D1Layer : ID2D1Resource {
    virtual D2D1_SIZE_F *WINAPI GetSize(D2D1_SIZE_F *ret) = 0;
};
struct ID2D1Device;
struct ID2D1RenderTarget : ID2D1Resource {
    virtual HRESULT WINAPI CreateBitmap(D2D1_SIZE_U size, const void *data, UINT32 pitch, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out) = 0;
    virtual HRESULT WINAPI CreateBitmapFromWicBitmap(IWICBitmapSource_ *src, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out) = 0;
    virtual HRESULT WINAPI CreateSharedBitmap(const GUID &iid, void *data, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out) = 0;
    virtual HRESULT WINAPI CreateBitmapBrush(ID2D1Bitmap *b, const D2D1_BITMAP_BRUSH_PROPERTIES *bp, const D2D1_BRUSH_PROPERTIES *p, ID2D1BitmapBrush **out) = 0;
    virtual HRESULT WINAPI CreateSolidColorBrush(const D2D1_COLOR_F *c, const D2D1_BRUSH_PROPERTIES *p, ID2D1SolidColorBrush **out) = 0;
    virtual HRESULT WINAPI CreateGradientStopCollection(const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 gamma, UINT32 extend, ID2D1GradientStopCollection **out) = 0;
    virtual HRESULT WINAPI CreateLinearGradientBrush(const D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES *lp, const D2D1_BRUSH_PROPERTIES *p, ID2D1GradientStopCollection *g, ID2D1LinearGradientBrush **out) = 0;
    virtual HRESULT WINAPI CreateRadialGradientBrush(const D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES *rp, const D2D1_BRUSH_PROPERTIES *p, ID2D1GradientStopCollection *g, ID2D1RadialGradientBrush **out) = 0;
    virtual HRESULT WINAPI CreateCompatibleRenderTarget(const D2D1_SIZE_F *size, const D2D1_SIZE_U *px, const D2D1_PIXEL_FORMAT *fmt, UINT32 options, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateLayer(const D2D1_SIZE_F *size, ID2D1Layer **out) = 0;
    virtual HRESULT WINAPI CreateMesh(tt::IUnknown **out) = 0;
    virtual void WINAPI DrawLine(D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) = 0;
    virtual void WINAPI DrawRectangle(const D2D1_RECT_F *r, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) = 0;
    virtual void WINAPI FillRectangle(const D2D1_RECT_F *r, ID2D1Brush *b) = 0;
    virtual void WINAPI DrawRoundedRectangle(const D2D1_ROUNDED_RECT *r, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) = 0;
    virtual void WINAPI FillRoundedRectangle(const D2D1_ROUNDED_RECT *r, ID2D1Brush *b) = 0;
    virtual void WINAPI DrawEllipse(const D2D1_ELLIPSE *e, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) = 0;
    virtual void WINAPI FillEllipse(const D2D1_ELLIPSE *e, ID2D1Brush *b) = 0;
    virtual void WINAPI DrawGeometry(ID2D1Geometry *g, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) = 0;
    virtual void WINAPI FillGeometry(ID2D1Geometry *g, ID2D1Brush *b, ID2D1Brush *opacity) = 0;
    virtual void WINAPI FillMesh(tt::IUnknown *mesh, ID2D1Brush *b) = 0;
    virtual void WINAPI FillOpacityMask(ID2D1Bitmap *mask, ID2D1Brush *b, UINT32 content, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) = 0;
    virtual void WINAPI DrawBitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src) = 0;
    virtual void WINAPI DrawText(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, UINT32 options, UINT32 measuring) = 0;
    virtual void WINAPI DrawTextLayout(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, UINT32 options) = 0;
    virtual void WINAPI DrawGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b, UINT32 measuring) = 0;
    virtual void WINAPI SetTransform(const D2D1_MATRIX_3X2_F *m) = 0;
    virtual void WINAPI GetTransform(D2D1_MATRIX_3X2_F *m) = 0;
    virtual void WINAPI SetAntialiasMode(UINT32 m) = 0;
    virtual UINT32 WINAPI GetAntialiasMode() = 0;
    virtual void WINAPI SetTextAntialiasMode(UINT32 m) = 0;
    virtual UINT32 WINAPI GetTextAntialiasMode() = 0;
    virtual void WINAPI SetTextRenderingParams(IDWriteRenderingParams *p) = 0;
    virtual void WINAPI GetTextRenderingParams(IDWriteRenderingParams **p) = 0;
    virtual void WINAPI SetTags(D2D1_TAG t1, D2D1_TAG t2) = 0;
    virtual void WINAPI GetTags(D2D1_TAG *t1, D2D1_TAG *t2) = 0;
    virtual void WINAPI PushLayer(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer) = 0;
    virtual void WINAPI PopLayer() = 0;
    virtual HRESULT WINAPI Flush(D2D1_TAG *t1, D2D1_TAG *t2) = 0;
    virtual void WINAPI SaveDrawingState(ID2D1DrawingStateBlock *b) = 0;
    virtual void WINAPI RestoreDrawingState(ID2D1DrawingStateBlock *b) = 0;
    virtual void WINAPI PushAxisAlignedClip(const D2D1_RECT_F *r, UINT32 aa) = 0;
    virtual void WINAPI PopAxisAlignedClip() = 0;
    virtual void WINAPI Clear(const D2D1_COLOR_F *c) = 0;
    virtual void WINAPI BeginDraw() = 0;
    virtual HRESULT WINAPI EndDraw(D2D1_TAG *t1, D2D1_TAG *t2) = 0;
    virtual D2D1_PIXEL_FORMAT *WINAPI GetPixelFormat(D2D1_PIXEL_FORMAT *ret) = 0;
    virtual void WINAPI SetDpi(FLOAT x, FLOAT y) = 0;
    virtual void WINAPI GetDpi(FLOAT *x, FLOAT *y) = 0;
    virtual D2D1_SIZE_F *WINAPI GetSize(D2D1_SIZE_F *ret) = 0;
    virtual D2D1_SIZE_U *WINAPI GetPixelSize(D2D1_SIZE_U *ret) = 0;
    virtual UINT32 WINAPI GetMaximumBitmapSize() = 0;
    virtual BOOL WINAPI IsSupported(const D2D1_RENDER_TARGET_PROPERTIES *p) = 0;
};
struct ID2D1BitmapRenderTarget : ID2D1RenderTarget { virtual HRESULT WINAPI GetBitmap(ID2D1Bitmap **b) = 0; };
struct ID2D1HwndRenderTarget : ID2D1RenderTarget {
    virtual UINT32 WINAPI CheckWindowState() = 0;
    virtual HRESULT WINAPI Resize(const D2D1_SIZE_U *size) = 0;
    virtual HWND WINAPI GetHwnd() = 0;
};
struct ID2D1DCRenderTarget : ID2D1RenderTarget { virtual HRESULT WINAPI BindDC(HDC dc, const RECT *r) = 0; };
struct ID2D1DeviceContext : ID2D1RenderTarget {
    virtual HRESULT WINAPI CreateBitmap1(D2D1_SIZE_U size, const void *data, UINT32 pitch, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) = 0;
    virtual HRESULT WINAPI CreateBitmapFromWicBitmap1(IWICBitmapSource_ *src, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) = 0;
    virtual HRESULT WINAPI CreateColorContext(UINT32 space, const BYTE *profile, UINT32 n, ID2D1ColorContext **out) = 0;
    virtual HRESULT WINAPI CreateColorContextFromFilename(const WCHAR *name, ID2D1ColorContext **out) = 0;
    virtual HRESULT WINAPI CreateColorContextFromWicColorContext(tt::IUnknown *wic, ID2D1ColorContext **out) = 0;
    virtual HRESULT WINAPI CreateBitmapFromDxgiSurface(tt::IUnknown *surface, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) = 0;
    virtual HRESULT WINAPI CreateEffect(const GUID &clsid, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateGradientStopCollection1(const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 pre, UINT32 post, UINT32 precision, UINT32 extend, UINT32 interp, ID2D1GradientStopCollection1 **out) = 0;
    virtual HRESULT WINAPI CreateImageBrush(ID2D1Image *img, const D2D1_IMAGE_BRUSH_PROPERTIES *ip, const D2D1_BRUSH_PROPERTIES *p, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateBitmapBrush1(ID2D1Bitmap *b, const D2D1_BITMAP_BRUSH_PROPERTIES1 *bp, const D2D1_BRUSH_PROPERTIES *p, ID2D1BitmapBrush1 **out) = 0;
    virtual HRESULT WINAPI CreateCommandList(tt::IUnknown **out) = 0;
    virtual BOOL WINAPI IsDxgiFormatSupported(UINT32 fmt) = 0;
    virtual BOOL WINAPI IsBufferPrecisionSupported(UINT32 p) = 0;
    virtual HRESULT WINAPI GetImageLocalBounds(ID2D1Image *img, D2D1_RECT_F *r) = 0;
    virtual HRESULT WINAPI GetImageWorldBounds(ID2D1Image *img, D2D1_RECT_F *r) = 0;
    virtual HRESULT WINAPI GetGlyphRunWorldBounds(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, UINT32 measuring, D2D1_RECT_F *r) = 0;
    virtual void WINAPI GetDevice(ID2D1Device **d) = 0;
    virtual void WINAPI SetTarget(ID2D1Image *img) = 0;
    virtual void WINAPI GetTarget(ID2D1Image **img) = 0;
    virtual void WINAPI SetRenderingControls(const D2D1_RENDERING_CONTROLS *c) = 0;
    virtual void WINAPI GetRenderingControls(D2D1_RENDERING_CONTROLS *c) = 0;
    virtual void WINAPI SetPrimitiveBlend(UINT32 b) = 0;
    virtual UINT32 WINAPI GetPrimitiveBlend() = 0;
    virtual void WINAPI SetUnitMode(UINT32 m) = 0;
    virtual UINT32 WINAPI GetUnitMode() = 0;
    virtual void WINAPI DrawGlyphRun1(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, ID2D1Brush *b, UINT32 measuring) = 0;
    virtual void WINAPI DrawImage(ID2D1Image *img, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite) = 0;
    virtual void WINAPI DrawGdiMetafile(tt::IUnknown *mf, const D2D1_POINT_2F *offset) = 0;
    virtual void WINAPI DrawBitmap1(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src, const void *perspective) = 0;
    virtual void WINAPI PushLayer1(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer) = 0;
    virtual HRESULT WINAPI InvalidateEffectInputRectangle(tt::IUnknown *e, UINT32 i, const D2D1_RECT_F *r) = 0;
    virtual HRESULT WINAPI GetEffectInvalidRectangleCount(tt::IUnknown *e, UINT32 *n) = 0;
    virtual HRESULT WINAPI GetEffectInvalidRectangles(tt::IUnknown *e, D2D1_RECT_F *r, UINT32 n) = 0;
    virtual HRESULT WINAPI GetEffectRequiredInputRectangles(tt::IUnknown *e, const D2D1_RECT_F *r, const void *desc, D2D1_RECT_F *in, UINT32 n) = 0;
    virtual void WINAPI FillOpacityMask1(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) = 0;
};
struct ID2D1Device : ID2D1Resource {
    virtual HRESULT WINAPI CreateDeviceContext(UINT32 options, ID2D1DeviceContext **out) = 0;
    virtual HRESULT WINAPI CreatePrintControl(tt::IUnknown *wic, tt::IUnknown *target, const void *props, tt::IUnknown **out) = 0;
    virtual void WINAPI SetMaximumTextureMemory(UINT64 n) = 0;
    virtual UINT64 WINAPI GetMaximumTextureMemory() = 0;
    virtual void WINAPI ClearResources(UINT32 ms) = 0;
};
struct ID2D1Factory : tt::IUnknown {
    virtual HRESULT WINAPI ReloadSystemMetrics() = 0;
    virtual void WINAPI GetDesktopDpi(FLOAT *x, FLOAT *y) = 0;
    virtual HRESULT WINAPI CreateRectangleGeometry(const D2D1_RECT_F *r, ID2D1RectangleGeometry **out) = 0;
    virtual HRESULT WINAPI CreateRoundedRectangleGeometry(const D2D1_ROUNDED_RECT *r, ID2D1RoundedRectangleGeometry **out) = 0;
    virtual HRESULT WINAPI CreateEllipseGeometry(const D2D1_ELLIPSE *e, ID2D1EllipseGeometry **out) = 0;
    virtual HRESULT WINAPI CreateGeometryGroup(UINT32 fill, ID2D1Geometry **g, UINT32 n, ID2D1GeometryGroup **out) = 0;
    virtual HRESULT WINAPI CreateTransformedGeometry(ID2D1Geometry *g, const D2D1_MATRIX_3X2_F *m, ID2D1TransformedGeometry **out) = 0;
    virtual HRESULT WINAPI CreatePathGeometry(ID2D1PathGeometry **out) = 0;
    virtual HRESULT WINAPI CreateStrokeStyle(const D2D1_STROKE_STYLE_PROPERTIES *p, const FLOAT *dashes, UINT32 n, ID2D1StrokeStyle **out) = 0;
    virtual HRESULT WINAPI CreateDrawingStateBlock(const D2D1_DRAWING_STATE_DESCRIPTION *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock **out) = 0;
    virtual HRESULT WINAPI CreateWicBitmapRenderTarget(IWICBitmap_ *bmp, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out) = 0;
    virtual HRESULT WINAPI CreateHwndRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, const D2D1_HWND_RENDER_TARGET_PROPERTIES *hp, ID2D1HwndRenderTarget **out) = 0;
    virtual HRESULT WINAPI CreateDxgiSurfaceRenderTarget(tt::IUnknown *surface, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out) = 0;
    virtual HRESULT WINAPI CreateDCRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1DCRenderTarget **out) = 0;
};
struct ID2D1Factory1 : ID2D1Factory {
    virtual HRESULT WINAPI CreateDevice(tt::IUnknown *dxgi_device, ID2D1Device **out) = 0;
    virtual HRESULT WINAPI CreateStrokeStyle1(const D2D1_STROKE_STYLE_PROPERTIES1 *p, const FLOAT *dashes, UINT32 n, ID2D1StrokeStyle1 **out) = 0;
    virtual HRESULT WINAPI CreatePathGeometry1(ID2D1PathGeometry1 **out) = 0;
    virtual HRESULT WINAPI CreateDrawingStateBlock1(const D2D1_DRAWING_STATE_DESCRIPTION1 *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock1 **out) = 0;
    virtual HRESULT WINAPI CreateGdiMetafile(tt::IUnknown *stream, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI RegisterEffectFromStream(const GUID &clsid, tt::IUnknown *xml, const void *b, UINT32 n, void *factory) = 0;
    virtual HRESULT WINAPI RegisterEffectFromString(const GUID &clsid, const WCHAR *xml, const void *b, UINT32 n, void *factory) = 0;
    virtual HRESULT WINAPI UnregisterEffect(const GUID &clsid) = 0;
    virtual HRESULT WINAPI GetRegisteredEffects(GUID *effects, UINT32 n, UINT32 *returned, UINT32 *registered) = 0;
    virtual HRESULT WINAPI GetEffectProperties(const GUID &clsid, tt::IUnknown **props) = 0;
};
struct ID2D1Multithread : tt::IUnknown {
    virtual BOOL WINAPI GetMultithreadProtected() = 0;
    virtual void WINAPI Enter() = 0;
    virtual void WINAPI Leave() = 0;
};

/* ---- the factory ---- */
struct Factory final : tt::Com<Factory, ID2D1Factory1> {
    bool mt;
    pthread_mutex_t lock;
    void *d3d = nullptr;   /* the D3D11 device of HWND, DC and WIC targets (created on first use) */
    struct Device *idev = nullptr;   /* Direct2D's device on it, shared by all those targets (not a reference) */
    explicit Factory(bool multi) : mt(multi)
    {
        pthread_mutexattr_t a;
        pthread_mutexattr_init(&a);
        pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&lock, &a);
        pthread_mutexattr_destroy(&a);
    }
    ~Factory() { d3d::release(d3d); pthread_mutex_destroy(&lock); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI ReloadSystemMetrics() override { return S_OK; }
    void WINAPI GetDesktopDpi(FLOAT *x, FLOAT *y) override;
    HRESULT WINAPI CreateRectangleGeometry(const D2D1_RECT_F *r, ID2D1RectangleGeometry **out) override
    { if (!out) return E_POINTER; *out = nullptr; if (!r) return E_INVALIDARG; return create_rect_geometry(this, *r, out); }
    HRESULT WINAPI CreateRoundedRectangleGeometry(const D2D1_ROUNDED_RECT *r, ID2D1RoundedRectangleGeometry **out) override
    { if (!out) return E_POINTER; *out = nullptr; if (!r) return E_INVALIDARG; return create_rounded_rect_geometry(this, *r, out); }
    HRESULT WINAPI CreateEllipseGeometry(const D2D1_ELLIPSE *e, ID2D1EllipseGeometry **out) override
    { if (!out) return E_POINTER; *out = nullptr; if (!e) return E_INVALIDARG; return create_ellipse_geometry(this, *e, out); }
    HRESULT WINAPI CreateGeometryGroup(UINT32 fill, ID2D1Geometry **g, UINT32 n, ID2D1GeometryGroup **out) override
    { if (!out) return E_POINTER; *out = nullptr; return create_geometry_group(this, fill, g, n, out); }
    HRESULT WINAPI CreateTransformedGeometry(ID2D1Geometry *g, const D2D1_MATRIX_3X2_F *m, ID2D1TransformedGeometry **out) override
    { if (!out) return E_POINTER; *out = nullptr; if (!g || !m) return E_INVALIDARG; return create_transformed_geometry(this, g, *m, out); }
    HRESULT WINAPI CreatePathGeometry(ID2D1PathGeometry **out) override
    { if (!out) return E_POINTER; return create_path_geometry(this, (ID2D1PathGeometry1 **)out); }
    HRESULT WINAPI CreateStrokeStyle(const D2D1_STROKE_STYLE_PROPERTIES *p, const FLOAT *dashes, UINT32 n, ID2D1StrokeStyle **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!p) return E_INVALIDARG;
        D2D1_STROKE_STYLE_PROPERTIES1 p1 = { p->startCap, p->endCap, p->dashCap, p->lineJoin, p->miterLimit, p->dashStyle, p->dashOffset, 0 };
        return create_stroke_style(this, p1, dashes, n, (ID2D1StrokeStyle1 **)out);
    }
    HRESULT WINAPI CreateDrawingStateBlock(const D2D1_DRAWING_STATE_DESCRIPTION *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock **out) override;
    HRESULT WINAPI CreateWicBitmapRenderTarget(IWICBitmap_ *bmp, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out) override;
    HRESULT WINAPI CreateHwndRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, const D2D1_HWND_RENDER_TARGET_PROPERTIES *hp, ID2D1HwndRenderTarget **out) override;
    HRESULT WINAPI CreateDxgiSurfaceRenderTarget(tt::IUnknown *surface, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out) override;
    HRESULT WINAPI CreateDCRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1DCRenderTarget **out) override;
    HRESULT WINAPI CreateDevice(tt::IUnknown *dxgi_device, ID2D1Device **out) override;
    HRESULT WINAPI CreateStrokeStyle1(const D2D1_STROKE_STYLE_PROPERTIES1 *p, const FLOAT *dashes, UINT32 n, ID2D1StrokeStyle1 **out) override
    { if (!out) return E_POINTER; *out = nullptr; if (!p) return E_INVALIDARG; return create_stroke_style(this, *p, dashes, n, out); }
    HRESULT WINAPI CreatePathGeometry1(ID2D1PathGeometry1 **out) override { if (!out) return E_POINTER; return create_path_geometry(this, out); }
    HRESULT WINAPI CreateDrawingStateBlock1(const D2D1_DRAWING_STATE_DESCRIPTION1 *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock1 **out) override;
    HRESULT WINAPI CreateGdiMetafile(tt::IUnknown *, tt::IUnknown **out) override { if (out) *out = nullptr; TT_FIXME("d2d1: GDI metafiles are not implemented\n"); return E_NOTIMPL; }
    HRESULT WINAPI RegisterEffectFromStream(const GUID &, tt::IUnknown *, const void *, UINT32, void *) override { TT_FIXME("d2d1: custom effects are not implemented\n"); return E_NOTIMPL; }
    HRESULT WINAPI RegisterEffectFromString(const GUID &, const WCHAR *, const void *, UINT32, void *) override { TT_FIXME("d2d1: custom effects are not implemented\n"); return E_NOTIMPL; }
    HRESULT WINAPI UnregisterEffect(const GUID &) override { return (HRESULT)0x80070490; /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND): nothing is registered */ }
    HRESULT WINAPI GetRegisteredEffects(GUID *, UINT32, UINT32 *ret, UINT32 *reg) override
    { if (ret) *ret = 0; if (reg) *reg = 0; return S_OK; }
    HRESULT WINAPI GetEffectProperties(const GUID &, tt::IUnknown **p) override { if (p) *p = nullptr; return (HRESULT)0x80070490; }
    HRESULT internal_device(void **out);
    HRESULT shared_device(struct Device **out);
};
void factory_addref(Factory *f) { f->AddRef(); }
void factory_release(Factory *f) { f->Release(); }
ID2D1Factory *factory_iface(Factory *f) { return f; }

/* the factory lock (multi-threaded factories) around everything that touches shared state */
struct FLock {
    Factory *f;
    explicit FLock(Factory *f_) : f(f_ && f_->mt ? f_ : nullptr) { if (f) pthread_mutex_lock(&f->lock); }
    ~FLock() { if (f) pthread_mutex_unlock(&f->lock); }
    FLock(const FLock &) = delete;
    FLock &operator=(const FLock &) = delete;
};

struct Multithread final : tt::Com<Multithread, ID2D1Multithread> {
    Factory *f;
    explicit Multithread(Factory *f_) : f(f_) { f->AddRef(); }
    ~Multithread() { f->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return f->QueryInterface(iid, out); }
    BOOL WINAPI GetMultithreadProtected() override { return f->mt; }
    void WINAPI Enter() override { if (f->mt) pthread_mutex_lock(&f->lock); }
    void WINAPI Leave() override { if (f->mt) pthread_mutex_unlock(&f->lock); }
};
HRESULT WINAPI Factory::QueryInterface(const GUID &iid, void **out)
{
    if (out && iid == IID_ID2D1Multithread) { *out = static_cast<ID2D1Multithread *>(new Multithread(this)); return S_OK; }
    return qi(iid, out, { &IID_ID2D1Factory, &IID_ID2D1Factory1 });
}

static UINT system_dpi()
{
    typedef UINT (WINAPI *fn_t)(void);
    fn_t fn = (fn_t)tt_builtin_lookup("user32", "GetDpiForSystem");
    UINT d = fn ? fn() : 96;
    return d ? d : 96;
}
void WINAPI Factory::GetDesktopDpi(FLOAT *x, FLOAT *y)
{
    float d = (float)system_dpi();
    if (x) *x = d;
    if (y) *y = d;
}

/* DXVK's d3d11.dll (as d3d10.cpp finds d3d10core) */
static void *native_proc(const char *dll, const char *fn)
{
    DWORD err;
    tt_module *m = tt_load_library(dll, &err);
    if (m) ::tt_process_attach_all();
    void *p = m ? tt_get_proc_address(m, fn, 0) : nullptr;
    if (!p) TT_FIXME("d2d1: %s!%s not available: put DXVK's %s next to the program or in TITANIA_DLL_PATH\n", dll, fn, dll);
    return p;
}
HRESULT Factory::internal_device(void **out)
{
    FLock l(this);
    /* a removed device stays removed: the targets the application recreates after
     * D2DERR_RECREATE_TARGET get a new one */
    if (d3d && d3d::removed_reason(d3d) != S_OK) { d3d::release(d3d); d3d = nullptr; }
    if (!d3d) {
        typedef HRESULT (WINAPI *create_t)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
        auto create = (create_t)native_proc("d3d11.dll", "D3D11CreateDevice");
        if (!create) return D2DERR_NO_HARDWARE_DEVICE;
        static const UINT levels[] = { 0xb000, 0xa100, 0xa000 };
        UINT fl = 0;
        HRESULT hr = create(nullptr, 1 /* HARDWARE */, nullptr, 0x20 /* BGRA_SUPPORT */, levels, 3, 7, &d3d, &fl, nullptr);
        if (FAILED(hr)) { d3d = nullptr; return hr; }
    }
    d3d::addref(d3d);
    *out = d3d;
    return S_OK;
}

/* ---- the device: Direct2D's pipeline objects on one D3D11 device ---- */
enum { MASK_SIZE = 1024, ATLAS_SIZE = 2048, GLYPH_BATCH = 4096 };
struct Params {   /* the shader's constant buffer (src/d2d1_shaders.hlsl) */
    float vp[4], quad[4], color[4], m0[4], m1[4], grad[4], rect[4], clip[4];
    UINT32 mode[4];
    float misc[4], shp0[4], shp1[4];
};
static_assert(sizeof(Params) == 192);

/* a glyph's coverage in the atlas: one face, em size, device 2x2 transform and quarter-pixel
 * offset class rasterised once, then drawn as instanced quads */
struct GlyphKey {
    void *face;
    float em, m[4];
    UINT16 glyph;
    uint8_t sub, flags;   /* sub: x quarter | y quarter << 2; flags: 1 aliased */
    bool operator==(const GlyphKey &o) const { return !memcmp(this, &o, sizeof *this); }
};
struct GlyphSlot { int16_t x0, y0; uint16_t w, h, ax, ay; };   /* mask origin rel. to the pen; atlas position */
/* a geometry's coverage mask, kept in its own texture: same geometry, 2x2 transform, fractional
 * translation and stroke reuse it at any integer offset */
struct MaskKey {
    uint64_t geom;
    float m[4], fx, fy, width, miter;
    UINT32 caps;          /* solid strokes: start, end cap, join, transform type (a byte each) */
    UINT32 kind;          /* 0 fill, 1 stroke; | 2 aliased */
    bool operator==(const MaskKey &o) const { return !memcmp(this, &o, sizeof *this); }
};
struct MaskSlot {
    void *tex, *srv;
    int x0, y0, w, h;
    std::list<MaskKey>::iterator pos;   /* in Device::lru */
    bool empty;
    bool big;             /* too big to cache: always drawn directly */
    bool seen;            /* drawn once, not rasterised yet: geometries made for one frame never get a texture */
    size_t bytes() const { return std::max((size_t)w * h, (size_t)256); }   /* empty ones count too */
};
template <class K> struct BytesHash {
    size_t operator()(const K &k) const
    {
        const unsigned char *p = (const unsigned char *)&k;
        uint64_t h = 1469598103934665603ull;
        for (size_t i = 0; i < sizeof k; i++) h = (h ^ p[i]) * 1099511628211ull;
        return (size_t)h;
    }
};
enum : size_t { MASK_CACHE_BYTES = 32u << 20, MASK_CACHE_MAX_AREA = 2048 * 2048, MASK_CACHE_ENTRIES = 4096 };
struct Device final : tt::Com<Device, ID2D1Device> {
    Factory *factory;
    void *dev = nullptr, *ctx = nullptr, *ctx1 = nullptr, *state = nullptr;
    void *vs = nullptr, *ps = nullptr, *rs = nullptr, *cb = nullptr, *mask = nullptr, *mask_srv = nullptr;
    void *blend[5] = {};                 /* D2D1_PRIMITIVE_BLEND: source over, copy, min, add, max */
    void *samplers[2][3][3] = {};        /* [linear][address u][address v] */
    bool own;                            /* our device: no application state to keep */
    /* D2D's pipeline is bound (and on the application's device its state swapped in) while in;
     * bound: the render target whose target and viewport are set. Several targets share a device
     * (compatible targets drawn inside the parent's BeginDraw): whoever draws rebinds. */
    bool pipeline_set = false;
    struct RT *bound = nullptr;          /* whose target the recorded commands draw into now */
    void *prev_state = nullptr;
    /* Drawing is recorded and submitted at EndDraw and Flush, or before anything else touches the
     * resources (Windows' Direct2D batches the same way). On the application's device that is one
     * state swap per batch, and D3D11 calls of the application between two D2D calls only ever see
     * its own state. */
    enum { C_TARGET, C_CLEAR, C_UPDATE, C_DRAW };
    struct Cmd { UINT op; void *res, *srv, *samp, *mask; int x0, y0, x1, y1; UINT blend, inst; size_t off, len; float col[4]; };
    std::vector<Cmd> cmds;
    std::vector<uint8_t> data;
    int mask_x = 0, mask_y = 0, mask_h = 0;   /* shelf packing of this batch's masks */
    size_t push_data(const void *p, size_t n)
    {
        size_t o = data.size();
        data.resize(o + ((n + 15) & ~(size_t)15));
        memcpy(&data[o], p, n);
        return o;
    }
    Cmd &record(UINT op, void *res = nullptr, void *srv = nullptr, void *samp = nullptr, void *mask_ = nullptr)
    {
        for (void *p : { res, srv, samp, mask_ }) d3d::addref(p);
        Cmd c = {};
        c.op = op; c.res = res; c.srv = srv; c.samp = samp; c.mask = mask_;
        cmds.push_back(c);
        return cmds.back();
    }
    void drop_cmds()
    {
        for (Cmd &c : cmds) for (void *p : { c.res, c.srv, c.samp, c.mask }) d3d::release(p);
        cmds.clear();
        data.clear();
        if (data.capacity() > (64u << 20)) data.shrink_to_fit();
        mask_x = mask_y = mask_h = 0;
        bound = nullptr;
    }
    void setup_pipeline();
    void submit();
    bool full() const { return cmds.size() >= 16384 || data.size() >= (32u << 20); }
    /* glyph atlas (shelf packed; emptied when full) and the instance buffer of glyph quads */
    void *atlas = nullptr, *atlas_srv = nullptr, *gbuf = nullptr, *gbuf_srv = nullptr;
    int shelf_x = 0, shelf_y = 0, shelf_h = 0;
    std::unordered_map<GlyphKey, GlyphSlot, BytesHash<GlyphKey>> glyph_slots;
    std::vector<tt::IUnknown *> faces;   /* the font faces the atlas keys point to (kept alive) */
    std::vector<float> ginst;            /* glyph instances being queued */
    /* geometry masks (LRU by bytes) */
    std::unordered_map<MaskKey, MaskSlot, BytesHash<MaskKey>> masks;
    std::list<MaskKey> lru;   /* least recently used first */
    size_t mask_bytes = 0;
    void mask_erase(std::unordered_map<MaskKey, MaskSlot, BytesHash<MaskKey>>::iterator it)
    {
        mask_bytes -= it->second.bytes();
        d3d::release(it->second.srv);
        d3d::release(it->second.tex);
        lru.erase(it->second.pos);
        masks.erase(it);
    }
    MaskSlot &mask_insert(const MaskKey &k, const MaskSlot &slot)
    {
        masks_trim(MASK_CACHE_BYTES - std::min((size_t)MASK_CACHE_BYTES, slot.bytes()));
        auto &s = masks.emplace(k, slot).first->second;
        s.pos = lru.insert(lru.end(), k);
        mask_bytes += s.bytes();
        return s;
    }
    void atlas_reset()
    {
        glyph_slots.clear();
        for (tt::IUnknown *f : faces) f->Release();
        faces.clear();
        shelf_x = shelf_y = shelf_h = 0;
    }
    void masks_trim(size_t budget)
    {
        while ((mask_bytes > budget || masks.size() >= MASK_CACHE_ENTRIES) && !lru.empty()) mask_erase(masks.find(lru.front()));
    }
    UINT64 max_texture_memory = ~0ull;
    Device(Factory *f, bool own_) : factory(f), own(own_) { f->AddRef(); }
    /* the factory's shared device is found by Factory::shared_device under the factory lock: the
     * last Release happens under it too */
    ULONG WINAPI Release() override
    {
        Factory *f = factory;
        f->AddRef();
        ULONG r;
        {
            FLock l(f);
            r = tt::Com<Device, ID2D1Device>::Release();
        }
        f->Release();
        return r;
    }
    ~Device()
    {
        if (factory->idev == this) factory->idev = nullptr;
        for (void *p : { state, vs, ps, rs, cb, mask, mask_srv, blend[0], blend[1], blend[2], blend[3], blend[4] }) d3d::release(p);
        for (auto &a : samplers) for (auto &b : a) for (void *s : b) d3d::release(s);
        drop_cmds();
        atlas_reset();
        masks_trim(0);
        for (void *p : { atlas_srv, atlas, gbuf_srv, gbuf }) d3d::release(p);
        d3d::release(ctx1); d3d::release(ctx); d3d::release(dev);
        factory->Release();
    }
    HRESULT init(void *d3d_dev);
    void *sampler(bool linear, UINT ex, UINT ey);
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Device }); }
    void WINAPI GetFactory(ID2D1Factory **f) override { *f = factory; factory->AddRef(); }
    HRESULT WINAPI CreateDeviceContext(UINT32 options, ID2D1DeviceContext **out) override;
    HRESULT WINAPI CreatePrintControl(tt::IUnknown *, tt::IUnknown *, const void *, tt::IUnknown **out) override
    { if (out) *out = nullptr; TT_FIXME("d2d1: printing is not implemented\n"); return E_NOTIMPL; }
    void WINAPI SetMaximumTextureMemory(UINT64 n) override { max_texture_memory = n; }
    UINT64 WINAPI GetMaximumTextureMemory() override { return max_texture_memory; }
    void WINAPI ClearResources(UINT32) override {}
};
HRESULT Device::init(void *d3d_dev)
{
    dev = d3d_dev;
    d3d::addref(dev);
    ctx = d3d::immediate_context(dev);
    if (!ctx) return E_FAIL;
    HRESULT hr = d3d::create_vs(dev, d2d1_vs, sizeof d2d1_vs, &vs);
    if (SUCCEEDED(hr)) hr = d3d::create_ps(dev, d2d1_ps, sizeof d2d1_ps, &ps);
    if (FAILED(hr)) return hr;
    d3d::BUFFER_DESC bd = { sizeof(Params), d3d::USAGE_DYNAMIC, d3d::BIND_CONSTANT_BUFFER, d3d::CPU_WRITE, 0, 0 };
    if (FAILED(hr = d3d::create_buffer(dev, &bd, &cb))) return hr;
    d3d::RASTERIZER_DESC rd = { 3 /* SOLID */, 1 /* CULL_NONE */, FALSE, 0, 0, 0, TRUE, TRUE, FALSE, FALSE };
    if (FAILED(hr = d3d::create_rs(dev, &rd, &rs))) return hr;
    enum { ZERO = 1, ONE = 2, INV_SRC_ALPHA = 6, ADD = 1, MIN = 4, MAX = 5 };
    static const UINT modes[5][3] = { { ONE, INV_SRC_ALPHA, ADD }, { ONE, ZERO, ADD }, { ONE, ONE, MIN }, { ONE, ONE, ADD }, { ONE, ONE, MAX } };
    for (int i = 0; i < 5; i++) {
        d3d::BLEND_DESC b = {};
        b.RenderTarget[0] = { i != 1, modes[i][0], modes[i][1], modes[i][2], modes[i][0], modes[i][1], modes[i][2], 0xf };
        if (FAILED(hr = d3d::create_blend(dev, &b, &blend[i]))) return hr;
    }
    d3d::TEX2D_DESC td = { MASK_SIZE, MASK_SIZE, 1, 1, DXGI_FORMAT_R8_UNORM_, 1, 0, d3d::USAGE_DEFAULT, d3d::BIND_SHADER_RESOURCE, 0, 0 };
    if (FAILED(hr = d3d::create_tex2d(dev, &td, nullptr, &mask))) return hr;
    if (FAILED(hr = d3d::create_srv(dev, mask, &mask_srv))) return hr;
    td.Width = td.Height = ATLAS_SIZE;
    if (FAILED(hr = d3d::create_tex2d(dev, &td, nullptr, &atlas))) return hr;
    if (FAILED(hr = d3d::create_srv(dev, atlas, &atlas_srv))) return hr;
    d3d::BUFFER_DESC gd = { GLYPH_BATCH * 32, d3d::USAGE_DYNAMIC, d3d::BIND_SHADER_RESOURCE, d3d::CPU_WRITE, 0, 0 };
    if (FAILED(hr = d3d::create_buffer(dev, &gd, &gbuf))) return hr;
    d3d::SRV_DESC sd = { 2 /* R32G32B32A32_FLOAT */, 1 /* BUFFER */, { 0, GLYPH_BATCH * 2, 0, 0 } };
    if (FAILED(hr = d3d::create_srv_desc(dev, gbuf, &sd, &gbuf_srv))) return hr;
    if (!own) {
        /* Direct2D's own pipeline state on the application's device */
        void *dev1 = nullptr;
        if (SUCCEEDED(d3d::qi(dev, IID_ID3D11Device1_, &dev1)) && dev1) {
            if (SUCCEEDED(d3d::qi(ctx, IID_ID3D11DeviceContext1_, &ctx1)) && ctx1 && FAILED(d3d::create_state(dev1, d3d::feature_level(dev), &state)))
                state = nullptr;
            d3d::release(dev1);
        }
        if (!state) TT_FIXME("d2d1: no ID3DDeviceContextState: Direct2D changes the application's D3D11 state\n");
    }
    return S_OK;
}
void Device::setup_pipeline()
{
    /* D2D's own state object keeps the pipeline between batches; anywhere else it is bound for
     * every batch (a few calls), whatever else used the context in between */
    if (pipeline_set) return;
    if (state) pipeline_set = true;
    void *c = ctx;
    d3d::ia_topology(c, 5 /* TRIANGLESTRIP */);
    d3d::ia_layout(c);
    d3d::vs_shader(c, vs);
    d3d::ps_shader(c, ps);
    d3d::gs_shader(c);
    if (d3d::feature_level(dev) >= 0xb000) { d3d::hs_shader(c); d3d::ds_shader(c); }
    d3d::vs_cb(c, cb);
    d3d::ps_cb(c, cb);
    d3d::rs_state(c, rs);
    d3d::om_ds(c);
}
void Device::submit()
{
    if (cmds.empty()) { bound = nullptr; return; }
    void *c = ctx;
    if (state) d3d::swap_state(ctx1, state, &prev_state);
    setup_pipeline();
    void *cur_blend = nullptr, *cur_samp = nullptr;
    for (Cmd &k : cmds) {
        switch (k.op) {
        case C_TARGET: {
            d3d::ps_srv(c, nullptr, nullptr);
            d3d::om_rt(c, k.res);
            d3d::VIEWPORT vp = { 0, 0, (float)k.x1, (float)k.y1, 0, 1 };
            d3d::rs_viewport(c, &vp);
            break;
        }
        case C_CLEAR: d3d::clear_rtv(c, k.res, k.col); break;
        case C_UPDATE: {
            d3d::BOX box = { (UINT)k.x0, (UINT)k.y0, 0, (UINT)k.x1, (UINT)k.y1, 1 };
            d3d::update(c, k.res, &box, &data[k.off], k.inst);
            break;
        }
        case C_DRAW: {
            d3d::MAPPED m;
            if (FAILED(d3d::map(c, cb, d3d::MAP_WRITE_DISCARD, &m))) break;
            memcpy(m.pData, &data[k.off], sizeof(Params));
            d3d::unmap(c, cb);
            if (k.inst) {
                if (FAILED(d3d::map(c, gbuf, d3d::MAP_WRITE_DISCARD, &m))) break;
                memcpy(m.pData, &data[k.off + sizeof(Params)], k.len);
                d3d::unmap(c, gbuf);
            }
            d3d::ps_srv(c, k.srv, k.mask);
            if (k.samp != cur_samp) { d3d::ps_sampler(c, k.samp); cur_samp = k.samp; }
            if (blend[k.blend] != cur_blend) { d3d::om_blend(c, blend[k.blend]); cur_blend = blend[k.blend]; }
            d3d::D3DRECT r = { k.x0, k.y0, k.x1, k.y1 };
            d3d::rs_scissor(c, &r);
            if (k.inst) { d3d::vs_srv(c, gbuf_srv); d3d::draw_instanced(c, 4, k.inst); }
            else d3d::draw(c, 4);
            break;
        }
        }
    }
    d3d::ps_srv(c, nullptr, nullptr);
    d3d::vs_srv(c, nullptr);
    d3d::om_rt(c, nullptr);
    if (state) { d3d::swap_state(ctx1, prev_state, nullptr); d3d::release(prev_state); prev_state = nullptr; }
    drop_cmds();
}
void *Device::sampler(bool linear, UINT ex, UINT ey)
{
    ex = std::min(ex, 2u); ey = std::min(ey, 2u);
    void *&s = samplers[linear][ex][ey];
    if (!s) {
        static const UINT addr[3] = { 3 /* CLAMP */, 1 /* WRAP */, 2 /* MIRROR */ };
        d3d::SAMPLER_DESC d = { linear ? 0x15u : 0u, addr[ex], addr[ey], 3, 0, 1, 1 /* NEVER */, { 0, 0, 0, 0 }, 0, 0 };
        if (FAILED(d3d::create_sampler(dev, &d, &s))) s = nullptr;
    }
    return s;
}
static HRESULT make_device(Factory *f, void *d3d_dev, bool own, Device **out)
{
    *out = nullptr;
    auto *d = new Device(f, own);
    HRESULT hr = d->init(d3d_dev);
    if (FAILED(hr)) { d->Release(); return hr; }
    *out = d;
    return S_OK;
}
/* the device of HWND, DC and WIC targets: one per factory and D3D11 device, so its targets share
 * the batch, the pipeline, the glyph atlas and the mask cache */
HRESULT Factory::shared_device(Device **out)
{
    *out = nullptr;
    FLock l(this);
    void *d3dev = nullptr;
    HRESULT hr = internal_device(&d3dev);
    if (FAILED(hr)) return hr;
    if (idev && idev->dev == d3dev) {
        idev->AddRef();
        *out = idev;
    } else if (SUCCEEDED(hr = make_device(this, d3dev, true, out))) idev = *out;
    d3d::release(d3dev);
    return hr;
}

/* ---- bitmaps ---- */
enum : UINT32 { FMT_RGBA16F = 10, FMT_RGBA8_SRGB = 29, FMT_BGRA8_SRGB = 91 };
/* the format stores linear light: D2D's sRGB colours are converted when drawn */
static bool fmt_linear(UINT32 f) { return f == FMT_RGBA16F || f == FMT_RGBA8_SRGB || f == FMT_BGRA8_SRGB; }
static bool format_ok(const D2D1_PIXEL_FORMAT &pf)
{
    switch (pf.format) {
    case DXGI_FORMAT_B8G8R8A8_UNORM_: case DXGI_FORMAT_R8G8B8A8_UNORM_:
    case FMT_BGRA8_SRGB: case FMT_RGBA8_SRGB: case FMT_RGBA16F:
        return pf.alphaMode == D2D1_ALPHA_MODE_PREMULTIPLIED || pf.alphaMode == D2D1_ALPHA_MODE_IGNORE;
    case DXGI_FORMAT_B8G8R8X8_UNORM_: return pf.alphaMode == D2D1_ALPHA_MODE_IGNORE;
    case DXGI_FORMAT_A8_UNORM_: return pf.alphaMode == D2D1_ALPHA_MODE_PREMULTIPLIED || pf.alphaMode == D2D1_ALPHA_MODE_STRAIGHT;
    default: return false;
    }
}
static UINT bpp_of(UINT32 fmt) { return fmt == DXGI_FORMAT_A8_UNORM_ ? 1 : fmt == FMT_RGBA16F ? 8 : 4; }
enum { MAX_BITMAP = 16384 };

struct Bitmap final : tt::Com<Bitmap, ID2D1Bitmap1> {
    Device *dev;
    void *tex = nullptr, *srv = nullptr, *rtv = nullptr;
    UINT32 w = 0, h = 0, options = 0;
    D2D1_PIXEL_FORMAT pf = {};
    float dpix = 96, dpiy = 96;
    bool mapped = false;
    explicit Bitmap(Device *d) : dev(d) { dev->AddRef(); }
    ~Bitmap() { d3d::release(rtv); d3d::release(srv); d3d::release(tex); dev->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_TT_D2D1Bitmap) { AddRef(); *out = this; return S_OK; }
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Image, &IID_ID2D1Bitmap, &IID_ID2D1Bitmap1 });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { *f = dev->factory; dev->factory->AddRef(); }
    D2D1_SIZE_F *WINAPI GetSize(D2D1_SIZE_F *r) override { *r = { w * 96.f / dpix, h * 96.f / dpiy }; return r; }
    D2D1_SIZE_U *WINAPI GetPixelSize(D2D1_SIZE_U *r) override { *r = { w, h }; return r; }
    D2D1_PIXEL_FORMAT *WINAPI GetPixelFormat(D2D1_PIXEL_FORMAT *r) override { *r = pf; return r; }
    void WINAPI GetDpi(FLOAT *x, FLOAT *y) override { if (x) *x = dpix; if (y) *y = dpiy; }
    HRESULT WINAPI CopyFromBitmap(const D2D1_POINT_2U *dst, ID2D1Bitmap *bmp, const D2D1_RECT_U *src) override;
    HRESULT WINAPI CopyFromRenderTarget(const D2D1_POINT_2U *dst, tt::IUnknown *rt, const D2D1_RECT_U *src) override;
    HRESULT WINAPI CopyFromMemory(const D2D1_RECT_U *dst, const void *data, UINT32 pitch) override;
    void WINAPI GetColorContext(ID2D1ColorContext **c) override { if (c) *c = nullptr; }
    UINT32 WINAPI GetOptions() override { return options; }
    HRESULT WINAPI GetSurface(tt::IUnknown **s) override
    {
        if (!s) return E_POINTER;
        *s = nullptr;
        if (!tex) return D2DERR_INVALID_CALL;
        return d3d::qi(tex, IID_IDXGISurface_, (void **)s);
    }
    HRESULT WINAPI Map(UINT32 opts, D2D1_MAPPED_RECT *m) override;
    HRESULT WINAPI Unmap() override;
    HRESULT copy_in(UINT x, UINT y, const d3d::BOX &box, void *src_tex);
};
static Bitmap *bitmap_of(ID2D1Image *b)
{
    Bitmap *r = nullptr;
    if (!b || FAILED(b->QueryInterface(IID_TT_D2D1Bitmap, (void **)&r))) return nullptr;
    r->Release();   /* the caller's reference keeps it */
    return r;
}
/* a bitmap with its own texture; data may be NULL */
static HRESULT bitmap_create(Device *d, D2D1_SIZE_U size, const void *data, UINT32 pitch, D2D1_PIXEL_FORMAT pf, float dx, float dy,
                             UINT32 options, Bitmap **out)
{
    *out = nullptr;
    if (!format_ok(pf)) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    if (size.width > MAX_BITMAP || size.height > MAX_BITMAP) return D2DERR_EXCEEDS_MAX_BITMAP_SIZE;
    if ((options & D2D1_BITMAP_OPTIONS_CPU_READ) && !(options & D2D1_BITMAP_OPTIONS_CANNOT_DRAW)) return E_INVALIDARG;
    if ((options & D2D1_BITMAP_OPTIONS_CPU_READ) && (options & D2D1_BITMAP_OPTIONS_TARGET)) return E_INVALIDARG;
    if (data && pitch < size.width * bpp_of(pf.format)) return E_INVALIDARG;
    auto *b = new Bitmap(d);
    b->w = size.width; b->h = size.height; b->pf = pf; b->dpix = dx; b->dpiy = dy; b->options = options;
    if (size.width && size.height) {
        d3d::TEX2D_DESC td = { size.width, size.height, 1, 1, pf.format, 1, 0, d3d::USAGE_DEFAULT, 0, 0, 0 };
        if (options & D2D1_BITMAP_OPTIONS_CPU_READ) { td.Usage = d3d::USAGE_STAGING; td.CPUAccessFlags = d3d::CPU_READ; }
        else {
            if (!(options & D2D1_BITMAP_OPTIONS_CANNOT_DRAW)) td.BindFlags |= d3d::BIND_SHADER_RESOURCE;
            if (options & D2D1_BITMAP_OPTIONS_TARGET) td.BindFlags |= d3d::BIND_RENDER_TARGET;
        }
        d3d::SUBRESOURCE_DATA init = { data, pitch, 0 };
        HRESULT hr = d3d::create_tex2d(d->dev, &td, data ? &init : nullptr, &b->tex);
        if (SUCCEEDED(hr) && (td.BindFlags & d3d::BIND_SHADER_RESOURCE)) hr = d3d::create_srv(d->dev, b->tex, &b->srv);
        if (SUCCEEDED(hr) && (td.BindFlags & d3d::BIND_RENDER_TARGET)) hr = d3d::create_rtv(d->dev, b->tex, &b->rtv);
        if (FAILED(hr)) { b->Release(); return hr; }
    }
    *out = b;
    return S_OK;
}
/* a bitmap over an existing texture (DXGI surfaces, swap chain buffers) */
static HRESULT bitmap_wrap(Device *d, void *tex, D2D1_PIXEL_FORMAT pf, float dx, float dy, Bitmap **out)
{
    *out = nullptr;
    d3d::TEX2D_DESC td;
    d3d::tex_desc(tex, &td);
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = td.Format;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = pf.format == DXGI_FORMAT_B8G8R8X8_UNORM_ ? D2D1_ALPHA_MODE_IGNORE : D2D1_ALPHA_MODE_PREMULTIPLIED;
    if (pf.format != td.Format || !format_ok(pf)) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    if (td.SampleCount > 1) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    auto *b = new Bitmap(d);
    b->tex = tex; d3d::addref(tex);
    b->w = td.Width; b->h = td.Height; b->pf = pf; b->dpix = dx; b->dpiy = dy;
    HRESULT hr = S_OK;
    if (td.BindFlags & d3d::BIND_SHADER_RESOURCE) hr = d3d::create_srv(d->dev, tex, &b->srv);
    else b->options |= D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
    if (SUCCEEDED(hr) && (td.BindFlags & d3d::BIND_RENDER_TARGET)) { hr = d3d::create_rtv(d->dev, tex, &b->rtv); b->options |= D2D1_BITMAP_OPTIONS_TARGET; }
    if (td.Usage == d3d::USAGE_STAGING && (td.CPUAccessFlags & d3d::CPU_READ)) b->options |= D2D1_BITMAP_OPTIONS_CPU_READ | D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
    if (FAILED(hr)) { b->Release(); return hr; }
    *out = b;
    return S_OK;
}
HRESULT WINAPI Bitmap::CopyFromMemory(const D2D1_RECT_U *dst, const void *data, UINT32 pitch)
{
    FLock l(dev->factory);
    D2D1_RECT_U r = dst ? *dst : D2D1_RECT_U{ 0, 0, w, h };
    if (!data || r.left > r.right || r.top > r.bottom || r.right > w || r.bottom > h) return E_INVALIDARG;
    if (r.left == r.right || r.top == r.bottom) return S_OK;
    if (pitch < (r.right - r.left) * bpp_of(pf.format) && r.bottom - r.top > 1) return E_INVALIDARG;
    if (options & D2D1_BITMAP_OPTIONS_CPU_READ) return D2DERR_INVALID_CALL;   /* staging: read-only */
    d3d::BOX box = { r.left, r.top, 0, r.right, r.bottom, 1 };
    dev->submit();   /* after the recorded draws that read the old pixels */
    d3d::update(dev->ctx, tex, &box, data, pitch);
    return S_OK;
}
HRESULT Bitmap::copy_in(UINT x, UINT y, const d3d::BOX &box, void *src_tex)
{
    if (box.right > box.left && box.bottom > box.top) dev->submit();
    if (box.right > box.left && box.bottom > box.top) d3d::copy_region(dev->ctx, tex, x, y, src_tex, &box);
    return S_OK;
}
HRESULT WINAPI Bitmap::CopyFromBitmap(const D2D1_POINT_2U *dst, ID2D1Bitmap *bmp, const D2D1_RECT_U *src)
{
    FLock l(dev->factory);
    Bitmap *s = bitmap_of(bmp);
    if (!s) return E_INVALIDARG;
    if (s->dev->dev != dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    if (s->pf.format != pf.format) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    D2D1_RECT_U r = src ? *src : D2D1_RECT_U{ 0, 0, s->w, s->h };
    D2D1_POINT_2U p = dst ? *dst : D2D1_POINT_2U{ 0, 0 };
    if (r.left > r.right || r.top > r.bottom || r.right > s->w || r.bottom > s->h) return E_INVALIDARG;
    if (p.x > w || p.y > h || r.right - r.left > w - p.x || r.bottom - r.top > h - p.y) return E_INVALIDARG;
    if (!tex || !s->tex) return S_OK;
    return copy_in(p.x, p.y, { r.left, r.top, 0, r.right, r.bottom, 1 }, s->tex);
}
HRESULT WINAPI Bitmap::Map(UINT32 opts, D2D1_MAPPED_RECT *m)
{
    FLock l(dev->factory);
    if (!m) return E_INVALIDARG;
    m->pitch = 0; m->bits = nullptr;
    if (!(options & D2D1_BITMAP_OPTIONS_CPU_READ) || opts != D2D1_MAP_OPTIONS_READ || !tex) return E_INVALIDARG;
    if (mapped) return D2DERR_WRONG_STATE;
    dev->submit();
    d3d::MAPPED mp;
    HRESULT hr = d3d::map(dev->ctx, tex, d3d::MAP_READ, &mp);
    if (FAILED(hr)) return hr;
    m->pitch = mp.RowPitch; m->bits = (BYTE *)mp.pData;
    mapped = true;
    return S_OK;
}
HRESULT WINAPI Bitmap::Unmap()
{
    FLock l(dev->factory);
    if (!mapped) return D2DERR_WRONG_STATE;
    d3d::unmap(dev->ctx, tex);
    mapped = false;
    return S_OK;
}

/* ---- gradient stop collections: a 256-texel premultiplied ramp per D3D device ---- */
static float srgb_to_linear(float c) { return c <= 0.04045f ? c / 12.92f : powf((c + 0.055f) / 1.055f, 2.4f); }
static float linear_to_srgb(float c) { return c <= 0.0031308f ? c * 12.92f : 1.055f * powf(c, 1 / 2.4f) - 0.055f; }
struct GradientStops final : tt::Com<GradientStops, ID2D1GradientStopCollection1> {
    Factory *factory;
    std::vector<D2D1_GRADIENT_STOP> stops;
    UINT32 gamma = D2D1_GAMMA_2_2, extend = D2D1_EXTEND_MODE_CLAMP, pre = 1, post = 1, precision = 1, interp = 0;
    struct Ramp { void *dev, *tex, *srv; };
    std::vector<Ramp> ramps;
    explicit GradientStops(Factory *f) : factory(f) { f->AddRef(); }
    ~GradientStops() { for (auto &r : ramps) { d3d::release(r.srv); d3d::release(r.tex); d3d::release(r.dev); } factory->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_TT_D2D1Gradient) { AddRef(); *out = this; return S_OK; }
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1GradientStopCollection, &IID_ID2D1GradientStopCollection1 });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { *f = factory; factory->AddRef(); }
    UINT32 WINAPI GetGradientStopCount() override { return (UINT32)stops.size(); }
    void WINAPI GetGradientStops(D2D1_GRADIENT_STOP *s, UINT32 n) override
    {
        if (!s) return;
        for (UINT32 i = 0; i < n && i < stops.size(); i++) s[i] = stops[i];
    }
    UINT32 WINAPI GetColorInterpolationGamma() override { return gamma; }
    UINT32 WINAPI GetExtendMode() override { return extend; }
    void WINAPI GetGradientStops1(D2D1_GRADIENT_STOP *s, UINT32 n) override { GetGradientStops(s, n); }
    UINT32 WINAPI GetPreInterpolationSpace() override { return pre; }
    UINT32 WINAPI GetPostInterpolationSpace() override { return post; }
    UINT32 WINAPI GetBufferPrecision() override { return precision; }
    UINT32 WINAPI GetColorInterpolationMode() override { return interp; }
    void *srv_for(Device *d)
    {
        for (auto &r : ramps) if (r.dev == d->dev) return r.srv;
        uint8_t px[256 * 4];
        bool lin = gamma == D2D1_GAMMA_1_0;
        for (int i = 0; i < 256; i++) {
            float t = i / 255.f;
            D2D1_COLOR_F c;
            if (t <= stops.front().position) c = stops.front().color;
            else if (t >= stops.back().position) c = stops.back().color;
            else {
                size_t k = 1;
                while (k < stops.size() && stops[k].position < t) k++;
                const D2D1_GRADIENT_STOP &a = stops[k - 1], &b = stops[k];
                float span = b.position - a.position, f = span > 0 ? (t - a.position) / span : 1;
                float ca[4] = { a.color.r, a.color.g, a.color.b, a.color.a }, cb[4] = { b.color.r, b.color.g, b.color.b, b.color.a }, o[4];
                for (int j = 0; j < 4; j++) {
                    float x = ca[j], y = cb[j];
                    if (lin && j < 3) { x = srgb_to_linear(x); y = srgb_to_linear(y); }
                    o[j] = x + (y - x) * f;
                    if (lin && j < 3) o[j] = linear_to_srgb(o[j]);
                }
                c = { o[0], o[1], o[2], o[3] };
            }
            float a = std::clamp(c.a, 0.f, 1.f);
            float rgb[3] = { std::clamp(c.r, 0.f, 1.f) * a, std::clamp(c.g, 0.f, 1.f) * a, std::clamp(c.b, 0.f, 1.f) * a };
            for (int j = 0; j < 3; j++) px[i * 4 + j] = (uint8_t)(rgb[j] * 255 + 0.5f);
            px[i * 4 + 3] = (uint8_t)(a * 255 + 0.5f);
        }
        d3d::TEX2D_DESC td = { 256, 1, 1, 1, DXGI_FORMAT_R8G8B8A8_UNORM_, 1, 0, d3d::USAGE_DEFAULT, d3d::BIND_SHADER_RESOURCE, 0, 0 };
        d3d::SUBRESOURCE_DATA init = { px, sizeof px, 0 };
        Ramp r = { d->dev, nullptr, nullptr };
        if (FAILED(d3d::create_tex2d(d->dev, &td, &init, &r.tex)) || FAILED(d3d::create_srv(d->dev, r.tex, &r.srv))) {
            d3d::release(r.tex);
            return nullptr;
        }
        d3d::addref(r.dev);
        ramps.push_back(r);
        return r.srv;
    }
};
static HRESULT create_stops(Factory *f, const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 gamma, UINT32 extend, GradientStops **out)
{
    *out = nullptr;
    if (!s || !n || gamma > 1 || extend > 2) return E_INVALIDARG;
    auto *g = new GradientStops(f);
    g->stops.assign(s, s + n);
    std::stable_sort(g->stops.begin(), g->stops.end(), [](const D2D1_GRADIENT_STOP &a, const D2D1_GRADIENT_STOP &b) { return a.position < b.position; });
    g->gamma = gamma;
    g->extend = extend;
    *out = g;
    return S_OK;
}

/* ---- brushes ---- */
enum { BR_SOLID, BR_LINEAR, BR_RADIAL, BR_BITMAP };
struct BrushCore {
    tt::IUnknown *self;
    Factory *factory;
    int kind;
    float opacity = 1;
    Mat xf = IDENTITY;
    D2D1_COLOR_F color = {};
    D2D1_POINT_2F p0 = {}, p1 = {};   /* linear: start, end; radial: centre, origin offset */
    float rx = 0, ry = 0;
    GradientStops *stops = nullptr;
    Bitmap *bmp = nullptr;
    UINT32 exx = 0, exy = 0, interp = 1;   /* D2D1_INTERPOLATION_MODE */
};
static BrushCore *brush_core(ID2D1Brush *b)
{
    BrushCore *c = nullptr;
    if (!b || FAILED(b->QueryInterface(IID_TT_D2D1Brush, (void **)&c))) return nullptr;
    c->self->Release();
    return c;
}
template <class D, class I> struct BrushT : tt::Com<D, I> {
    BrushCore core;
    BrushT(Factory *f, int kind, const D2D1_BRUSH_PROPERTIES *p)
    {
        core.self = this; core.factory = f; core.kind = kind;
        if (p) { core.opacity = p->opacity; core.xf = p->transform; }
        f->AddRef();
    }
    ~BrushT() { if (core.stops) core.stops->Release(); if (core.bmp) core.bmp->Release(); core.factory->Release(); }
    HRESULT brush_qi(const GUID &iid, void **out, std::initializer_list<const GUID *> extra)
    {
        if (!out) return E_POINTER;
        if (iid == IID_TT_D2D1Brush) { this->AddRef(); *out = &core; return S_OK; }
        if (iid == IID_ID2D1Resource_ || iid == IID_ID2D1Brush) { this->AddRef(); *out = static_cast<I *>(this); return S_OK; }
        return this->qi(iid, out, extra);
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { *f = core.factory; core.factory->AddRef(); }
    void WINAPI SetOpacity(FLOAT o) override { core.opacity = o; }
    void WINAPI SetTransform(const D2D1_MATRIX_3X2_F *m) override { if (m) core.xf = *m; }
    FLOAT WINAPI GetOpacity() override { return core.opacity; }
    void WINAPI GetTransform(D2D1_MATRIX_3X2_F *m) override { if (m) *m = core.xf; }
};
struct SolidBrush final : BrushT<SolidBrush, ID2D1SolidColorBrush> {
    SolidBrush(Factory *f, const D2D1_COLOR_F &c, const D2D1_BRUSH_PROPERTIES *p) : BrushT(f, BR_SOLID, p) { core.color = c; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return brush_qi(iid, out, { &IID_ID2D1SolidColorBrush }); }
    void WINAPI SetColor(const D2D1_COLOR_F *c) override { if (c) core.color = *c; }
    D2D1_COLOR_F *WINAPI GetColor(D2D1_COLOR_F *r) override { *r = core.color; return r; }
};
struct LinearBrush final : BrushT<LinearBrush, ID2D1LinearGradientBrush> {
    LinearBrush(Factory *f, const D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES &lp, const D2D1_BRUSH_PROPERTIES *p, GradientStops *g) : BrushT(f, BR_LINEAR, p)
    { core.p0 = lp.startPoint; core.p1 = lp.endPoint; core.stops = g; g->AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return brush_qi(iid, out, { &IID_ID2D1LinearGradientBrush }); }
    void WINAPI SetStartPoint(D2D1_POINT_2F p) override { core.p0 = p; }
    void WINAPI SetEndPoint(D2D1_POINT_2F p) override { core.p1 = p; }
    D2D1_POINT_2F *WINAPI GetStartPoint(D2D1_POINT_2F *r) override { *r = core.p0; return r; }
    D2D1_POINT_2F *WINAPI GetEndPoint(D2D1_POINT_2F *r) override { *r = core.p1; return r; }
    void WINAPI GetGradientStopCollection(ID2D1GradientStopCollection **g) override { *g = core.stops; core.stops->AddRef(); }
};
struct RadialBrush final : BrushT<RadialBrush, ID2D1RadialGradientBrush> {
    RadialBrush(Factory *f, const D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES &rp, const D2D1_BRUSH_PROPERTIES *p, GradientStops *g) : BrushT(f, BR_RADIAL, p)
    { core.p0 = rp.center; core.p1 = rp.gradientOriginOffset; core.rx = rp.radiusX; core.ry = rp.radiusY; core.stops = g; g->AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return brush_qi(iid, out, { &IID_ID2D1RadialGradientBrush }); }
    void WINAPI SetCenter(D2D1_POINT_2F p) override { core.p0 = p; }
    void WINAPI SetGradientOriginOffset(D2D1_POINT_2F p) override { core.p1 = p; }
    void WINAPI SetRadiusX(FLOAT r) override { core.rx = r; }
    void WINAPI SetRadiusY(FLOAT r) override { core.ry = r; }
    D2D1_POINT_2F *WINAPI GetCenter(D2D1_POINT_2F *r) override { *r = core.p0; return r; }
    D2D1_POINT_2F *WINAPI GetGradientOriginOffset(D2D1_POINT_2F *r) override { *r = core.p1; return r; }
    FLOAT WINAPI GetRadiusX() override { return core.rx; }
    FLOAT WINAPI GetRadiusY() override { return core.ry; }
    void WINAPI GetGradientStopCollection(ID2D1GradientStopCollection **g) override { *g = core.stops; core.stops->AddRef(); }
};
struct BitmapBrush final : BrushT<BitmapBrush, ID2D1BitmapBrush1> {
    BitmapBrush(Factory *f, Bitmap *b, UINT32 ex, UINT32 ey, UINT32 interp, const D2D1_BRUSH_PROPERTIES *p) : BrushT(f, BR_BITMAP, p)
    { core.bmp = b; if (b) b->AddRef(); core.exx = ex; core.exy = ey; core.interp = interp; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return brush_qi(iid, out, { &IID_ID2D1BitmapBrush, &IID_ID2D1BitmapBrush1 }); }
    void WINAPI SetExtendModeX(UINT32 m) override { if (m <= 2) core.exx = m; }
    void WINAPI SetExtendModeY(UINT32 m) override { if (m <= 2) core.exy = m; }
    void WINAPI SetInterpolationMode(UINT32 m) override { if (m <= 1) core.interp = m; }
    void WINAPI SetBitmap(ID2D1Bitmap *b) override
    {
        Bitmap *bm = bitmap_of(b);
        if (bm) bm->AddRef();
        if (core.bmp) core.bmp->Release();
        core.bmp = bm;
    }
    UINT32 WINAPI GetExtendModeX() override { return core.exx; }
    UINT32 WINAPI GetExtendModeY() override { return core.exy; }
    UINT32 WINAPI GetInterpolationMode() override { return core.interp > 1 ? 1 : core.interp; }
    void WINAPI GetBitmap(ID2D1Bitmap **b) override { *b = core.bmp; if (core.bmp) core.bmp->AddRef(); }
    void WINAPI SetInterpolationMode1(UINT32 m) override { if (m <= 5) core.interp = m; }
    UINT32 WINAPI GetInterpolationMode1() override { return core.interp; }
};

/* ---- layers and drawing state blocks ---- */
struct Layer final : tt::Com<Layer, ID2D1Layer> {
    Factory *factory;
    D2D1_SIZE_F size;
    bool in_use = false;
    Layer(Factory *f, D2D1_SIZE_F s) : factory(f), size(s) { f->AddRef(); }
    ~Layer() { factory->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_TT_D2D1Layer) { AddRef(); *out = this; return S_OK; }
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Layer });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { *f = factory; factory->AddRef(); }
    D2D1_SIZE_F *WINAPI GetSize(D2D1_SIZE_F *r) override { *r = size; return r; }
};
struct StateBlock final : tt::Com<StateBlock, ID2D1DrawingStateBlock1> {
    Factory *factory;
    D2D1_DRAWING_STATE_DESCRIPTION1 d = { 0, 0, 0, 0, IDENTITY, 0, 0 };
    IDWriteRenderingParams *params = nullptr;
    explicit StateBlock(Factory *f) : factory(f) { f->AddRef(); }
    ~StateBlock() { if (params) params->Release(); factory->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_TT_D2D1StateBlock) { AddRef(); *out = this; return S_OK; }
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1DrawingStateBlock, &IID_ID2D1DrawingStateBlock1 });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { *f = factory; factory->AddRef(); }
    void WINAPI GetDescription(D2D1_DRAWING_STATE_DESCRIPTION *o) override { if (o) memcpy(o, &d, sizeof *o); }
    void WINAPI SetDescription(const D2D1_DRAWING_STATE_DESCRIPTION *i) override { if (i) memcpy(&d, i, sizeof *i); }
    void WINAPI SetTextRenderingParams(IDWriteRenderingParams *p) override { if (p) p->AddRef(); if (params) params->Release(); params = p; }
    void WINAPI GetTextRenderingParams(IDWriteRenderingParams **p) override { if (!p) return; *p = params; if (params) params->AddRef(); }
    void WINAPI GetDescription1(D2D1_DRAWING_STATE_DESCRIPTION1 *o) override { if (o) *o = d; }
    void WINAPI SetDescription1(const D2D1_DRAWING_STATE_DESCRIPTION1 *i) override { if (i) d = *i; }
};
static StateBlock *state_block_of(ID2D1DrawingStateBlock *b)
{
    StateBlock *s = nullptr;
    if (!b || FAILED(b->QueryInterface(IID_TT_D2D1StateBlock, (void **)&s))) return nullptr;
    s->Release();
    return s;
}
HRESULT WINAPI Factory::CreateDrawingStateBlock(const D2D1_DRAWING_STATE_DESCRIPTION *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock **out)
{
    if (!out) return E_POINTER;
    auto *s = new StateBlock(this);
    s->SetDescription(d);
    s->SetTextRenderingParams(p);
    *out = s;
    return S_OK;
}
HRESULT WINAPI Factory::CreateDrawingStateBlock1(const D2D1_DRAWING_STATE_DESCRIPTION1 *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock1 **out)
{
    if (!out) return E_POINTER;
    auto *s = new StateBlock(this);
    s->SetDescription1(d);
    s->SetTextRenderingParams(p);
    *out = s;
    return S_OK;
}

/* ---- render targets ---- */
enum RTKind { RT_DXGI, RT_HWND, RT_DC, RT_WIC, RT_BITMAP, RT_CONTEXT };
struct ClipInfo { IRect sc; D2D1_RECT_F clip; bool aa; };
struct ClipEntry {
    bool layer = false, aa = false;
    D2D1_RECT_F r = {};
    /* layers */
    Bitmap *saved = nullptr, *tex = nullptr;
    Layer *layer_obj = nullptr;
    float opacity = 1;
    bool has_mask = false;
    Mask mask;
};
static tt::IUnknown *dwrite_factory()
{
    /* the shared factory, once (no thread-safe statics: a racing second one is released) */
    static tt::IUnknown *shared;
    tt::IUnknown *f = __atomic_load_n(&shared, __ATOMIC_ACQUIRE);
    if (f) return f;
    typedef HRESULT (WINAPI *create_t)(UINT32, const GUID &, tt::IUnknown **);
    auto create = (create_t)tt_builtin_lookup("dwrite", "DWriteCreateFactory");
    if (!create || FAILED(create(0 /* SHARED */, IID_IDWriteFactory_, &f)) || !f) return nullptr;
    tt::IUnknown *expected = nullptr;
    if (!__atomic_compare_exchange_n(&shared, &expected, f, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { f->Release(); f = expected; }
    return f;
}

struct TextRenderer;
struct RT {
    tt::IUnknown *self = nullptr;   /* the object that owns this core */
    Factory *factory = nullptr;
    Device *dev = nullptr;
    Bitmap *target = nullptr;
    RTKind kind;
    float dpix = 96, dpiy = 96;
    D2D1_PIXEL_FORMAT pf = { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
    Mat xf = IDENTITY;
    UINT32 aa = D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, text_aa = D2D1_TEXT_ANTIALIAS_MODE_DEFAULT, blend = 0, unit = D2D1_UNIT_MODE_DIPS;
    D2D1_TAG tag1 = 0, tag2 = 0, etag1 = 0, etag2 = 0;
    IDWriteRenderingParams *params = nullptr;
    D2D1_RENDERING_CONTROLS controls = { 1, { 1024, 1024 } };
    bool drawing = false;
    HRESULT error = S_OK;
    std::vector<ClipEntry> clips;
    std::vector<Bitmap *> pool;   /* layer textures */
    /* HWND */
    HWND hwnd = nullptr;
    void *swapchain = nullptr;
    UINT32 present = 0;
    bool occluded = false;
    /* DC and WIC */
    HDC hdc = nullptr, memdc = nullptr;
    RECT dc_rect = {};
    void *dib = nullptr, *old_bmp = nullptr, *staging = nullptr;
    BYTE *bits = nullptr;
    UINT32 dib_w = 0, dib_h = 0;
    IWICBitmap_ *wic = nullptr;

    ~RT();
    UINT32 width() const { return target ? target->w : 0; }
    UINT32 height() const { return target ? target->h : 0; }
    void set_error(HRESULT hr) { if (error == S_OK) { error = hr; etag1 = tag1; etag2 = tag2; } }
    Mat dev_xf() const
    {
        if (unit == D2D1_UNIT_MODE_PIXELS) return xf;
        return mul(xf, Mat{ dpix / 96, 0, 0, dpiy / 96, 0, 0 });
    }
    void set_target(Bitmap *b)
    {
        if (b) b->AddRef();
        if (target) target->Release();
        target = b;
        if (dev && dev->bound == this) dev->bound = nullptr;   /* the next draw records the new one */
    }
    /* the commands recorded next draw into this target */
    void enter()
    {
        if (dev->bound == this) return;
        auto &c = dev->record(Device::C_TARGET, target ? target->rtv : nullptr);
        c.x1 = (int)width(); c.y1 = (int)height();
        dev->bound = this;
    }
    /* everything recorded so far onto the device */
    void leave() { dev->submit(); }
    /* the drawing call may draw: inside BeginDraw/EndDraw with a target */
    bool can_draw()
    {
        if (!drawing) return false;
        if (!target || !target->rtv) { set_error(D2DERR_WRONG_STATE); return false; }
        return true;
    }
    bool clip_info(ClipInfo &ci, bool snap_all)
    {
        D2D1_RECT_F c = { 0, 0, (float)width(), (float)height() };
        bool aa_clip = false;
        for (const ClipEntry &e : clips) {
            D2D1_RECT_F r = e.r;
            bool frac = r.left != floorf(r.left) || r.top != floorf(r.top) || r.right != floorf(r.right) || r.bottom != floorf(r.bottom);
            if (!e.aa || snap_all) { r = { ceilf(r.left - 0.5f), ceilf(r.top - 0.5f), ceilf(r.right - 0.5f), ceilf(r.bottom - 0.5f) }; }
            else if (frac) aa_clip = true;
            c = { fmaxf(c.left, r.left), fmaxf(c.top, r.top), fminf(c.right, r.right), fminf(c.bottom, r.bottom) };
        }
        if (!(c.left < c.right && c.top < c.bottom)) return false;
        ci.clip = c;
        ci.aa = aa_clip;
        ci.sc = { (int)floorf(c.left), (int)floorf(c.top), (int)ceilf(c.right), (int)ceilf(c.bottom) };
        return ci.sc.l < ci.sc.r && ci.sc.t < ci.sc.b;
    }
    void draw_quad(Params &p, void *srv, void *samp, const ClipInfo &ci, IRect q, void *mask_srv = nullptr, UINT instances = 0,
                   const float *inst = nullptr)
    {
        q = { std::max(q.l, ci.sc.l), std::max(q.t, ci.sc.t), std::min(q.r, ci.sc.r), std::min(q.b, ci.sc.b) };
        if (q.l >= q.r || q.t >= q.b) return;
        if (dev->full()) dev->submit();
        enter();
        p.vp[0] = 2.0f / width(); p.vp[1] = -2.0f / height();
        p.quad[0] = (float)q.l; p.quad[1] = (float)q.t; p.quad[2] = (float)q.r; p.quad[3] = (float)q.b;
        if (ci.aa) { memcpy(p.clip, &ci.clip, sizeof p.clip); p.mode[3] = 1; }
        p.misc[2] = fmt_linear(target->pf.format) ? 1.f : 0.f;
        size_t off = dev->push_data(&p, sizeof p);
        if (instances) dev->push_data(inst, instances * 32);
        auto &c = dev->record(Device::C_DRAW, nullptr, srv, samp ? samp : dev->sampler(false, 0, 0),
                              mask_srv ? mask_srv : p.mode[1] == 1 ? dev->mask_srv : nullptr);
        c.off = off;
        c.inst = instances;
        c.len = instances * 32;
        c.blend = blend;
        c.x0 = q.l; c.y0 = q.t; c.x1 = q.r; c.y1 = q.b;
    }
    void draw_mask(Params &p, void *srv, void *samp, const ClipInfo &ci, const Mask &m)
    {
        p.mode[1] = 1;
        for (int ty = 0; ty < m.h; ty += MASK_SIZE)
            for (int tx = 0; tx < m.w; tx += MASK_SIZE) {
                int tw = std::min((int)MASK_SIZE, m.w - tx), th = std::min((int)MASK_SIZE, m.h - ty);
                IRect q = { m.x0 + tx, m.y0 + ty, m.x0 + tx + tw, m.y0 + ty + th };
                if (q.r <= ci.sc.l || q.b <= ci.sc.t || q.l >= ci.sc.r || q.t >= ci.sc.b) continue;
                /* a place in the mask texture: shelves, from the top again when full (D3D11 orders the
                 * update after the draws that read the old contents) */
                if (dev->mask_x + tw > MASK_SIZE) { dev->mask_x = 0; dev->mask_y += dev->mask_h; dev->mask_h = 0; }
                if (dev->mask_y + th > MASK_SIZE) dev->mask_x = dev->mask_y = dev->mask_h = 0;
                int ax = dev->mask_x, ay = dev->mask_y;
                dev->mask_x += tw;
                dev->mask_h = std::max(dev->mask_h, th);
                if (dev->full()) dev->submit();
                size_t off = dev->data.size();
                dev->data.resize(off + (((size_t)tw * th + 15) & ~(size_t)15));
                for (int y = 0; y < th; y++) memcpy(&dev->data[off + (size_t)y * tw], &m.a[(size_t)(ty + y) * m.w + tx], tw);
                auto &u = dev->record(Device::C_UPDATE, dev->mask);
                u.x0 = ax; u.y0 = ay; u.x1 = ax + tw; u.y1 = ay + th; u.off = off; u.inst = (UINT)tw;
                p.vp[2] = (float)(q.l - ax); p.vp[3] = (float)(q.t - ay);
                draw_quad(p, srv, samp, ci, q);
            }
    }
    /* the brush into the constant buffer; false: nothing to draw */
    bool setup_brush(ID2D1Brush *b, Params &p, void **srv, void **samp)
    {
        memset(&p, 0, sizeof p);
        *srv = nullptr; *samp = nullptr;
        BrushCore *c = brush_core(b);
        if (!c) { set_error(E_INVALIDARG); return false; }
        if (c->factory != factory) { set_error(D2DERR_WRONG_FACTORY); return false; }
        p.misc[0] = c->opacity;
        Mat m = mul(c->xf, dev_xf()), inv;
        switch (c->kind) {
        case BR_SOLID: {
            float a = c->color.a;
            p.color[0] = c->color.r * a; p.color[1] = c->color.g * a; p.color[2] = c->color.b * a; p.color[3] = a;
            return true;
        }
        case BR_LINEAR: {
            if (!invert(m, &inv)) return false;
            float dx = c->p1.x - c->p0.x, dy = c->p1.y - c->p0.y, L2 = dx * dx + dy * dy;
            if (L2 > 0) {
                p.m0[0] = (inv._11 * dx + inv._12 * dy) / L2;
                p.m0[1] = (inv._21 * dx + inv._22 * dy) / L2;
                p.m0[2] = ((inv._31 - c->p0.x) * dx + (inv._32 - c->p0.y) * dy) / L2;
            }
            p.mode[0] = 1;
            p.mode[2] = c->stops->extend;
            *srv = c->stops->srv_for(dev);
            *samp = dev->sampler(true, 0, 0);
            return *srv != nullptr;
        }
        case BR_RADIAL: {
            if (!invert(m, &inv) || c->rx == 0 || c->ry == 0) return false;
            float rx = c->rx, ry = c->ry;
            p.m0[0] = inv._11 / rx; p.m0[1] = inv._21 / rx; p.m0[2] = (inv._31 - c->p0.x) / rx;
            p.m1[0] = inv._12 / ry; p.m1[1] = inv._22 / ry; p.m1[2] = (inv._32 - c->p0.y) / ry;
            Pt f = { c->p1.x / rx, c->p1.y / ry };
            float fl = len(f);
            if (fl > 0.999f) f = f * (0.999f / fl);   /* the origin stays inside the ellipse */
            p.grad[0] = f.x; p.grad[1] = f.y;
            p.mode[0] = 2;
            p.mode[2] = c->stops->extend;
            *srv = c->stops->srv_for(dev);
            *samp = dev->sampler(true, 0, 0);
            return *srv != nullptr;
        }
        case BR_BITMAP: {
            Bitmap *bm = c->bmp;
            if (!bm || !bm->w || !bm->h) return false;
            if (bm->dev->dev != dev->dev) { set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return false; }
            if (!bm->srv) { set_error(D2DERR_INVALID_CALL); return false; }
            if (!invert(m, &inv)) return false;
            float W = bm->w * 96.f / bm->dpix, H = bm->h * 96.f / bm->dpiy;
            p.m0[0] = inv._11 / W; p.m0[1] = inv._21 / W; p.m0[2] = inv._31 / W;
            p.m1[0] = inv._12 / H; p.m1[1] = inv._22 / H; p.m1[2] = inv._32 / H;
            p.mode[0] = 3;
            p.misc[1] = bm->pf.alphaMode == D2D1_ALPHA_MODE_IGNORE ? 1.f : 0.f;
            p.misc[3] = fmt_linear(bm->pf.format) ? 1.f : 0.f;
            *srv = bm->srv;
            *samp = dev->sampler(c->interp != 0, c->exx, c->exy);
            return true;
        }
        }
        return false;
    }
    void fill_polys(const std::vector<Poly> &polys, bool nonzero, bool aliased, Params &p, void *srv, void *samp)
    {
        ClipInfo ci;
        if (!clip_info(ci, false)) return;
        Mask m;
        if (!rasterize(polys, nonzero, ci.sc, aliased, m)) return;
        draw_mask(p, srv, samp, ci, m);
    }
    void fill_path(const Path &path, ID2D1Brush *b, bool aliased)
    {
        if (!can_draw()) return;
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) return;
        std::vector<Poly> polys;
        flatten(path, dev_xf(), 0.2f, polys, false);
        fill_polys(polys, path.fill_mode == D2D1_FILL_MODE_WINDING, aliased, p, srv, samp);
    }
    /* a user-space rectangle with an already set-up brush: analytic coverage when it stays axis-aligned */
    void fill_rect_params(const D2D1_RECT_F &r, Params &p, void *srv, void *samp)
    {
        Mat m = dev_xf();
        if (m._12 == 0 && m._21 == 0) {
            Pt a = apply(m, { r.left, r.top }), c = apply(m, { r.right, r.bottom });
            D2D1_RECT_F d = { fminf(a.x, c.x), fminf(a.y, c.y), fmaxf(a.x, c.x), fmaxf(a.y, c.y) };
            if (!(d.left < d.right && d.top < d.bottom)) return;
            ClipInfo ci;
            if (!clip_info(ci, false)) return;
            memcpy(p.rect, &d, sizeof p.rect);
            p.mode[1] = aa == D2D1_ANTIALIAS_MODE_ALIASED ? 3 : 2;
            IRect q = { (int)floorf(fmaxf(d.left, -1e8f)), (int)floorf(fmaxf(d.top, -1e8f)), (int)ceilf(fminf(d.right, 1e8f)), (int)ceilf(fminf(d.bottom, 1e8f)) };
            draw_quad(p, srv, samp, ci, q);
            return;
        }
        Path path;
        path_rect(path, r);
        std::vector<Poly> polys;
        flatten(path, m, 0.2f, polys, false);
        fill_polys(polys, true, aa == D2D1_ANTIALIAS_MODE_ALIASED, p, srv, samp);
    }
    /* the stroke's polygons in device space (m: user to device); vis: where dashes are needed (device) */
    void stroke_polys(const Path &path, const Mat &m, float width_, const StrokeProps &sp, const D2D1_RECT_F *dev_vis, std::vector<Poly> &polys)
    {
        std::vector<Poly> lines;
        /* dashes only where they can be seen: the clip, grown by how far a stroke reaches from its line */
        float reach = fmaxf(sp.miter_limit, 1.f) * 0.5f + 1;
        D2D1_RECT_F vis;
        bool has_vis = dev_vis && sp.dash_style != D2D1_DASH_STYLE_SOLID;
        if (sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_NORMAL) {
            float sc = max_scale(m), tol = 0.2f / (sc > 0 ? sc : 1);
            Mat inv;
            if (has_vis && invert(m, &inv)) {
                Pt c[4] = { apply(inv, { dev_vis->left, dev_vis->top }), apply(inv, { dev_vis->right, dev_vis->top }),
                            apply(inv, { dev_vis->left, dev_vis->bottom }), apply(inv, { dev_vis->right, dev_vis->bottom }) };
                vis = { INFINITY, INFINITY, -INFINITY, -INFINITY };
                for (Pt q : c) { vis.left = fminf(vis.left, q.x); vis.top = fminf(vis.top, q.y); vis.right = fmaxf(vis.right, q.x); vis.bottom = fmaxf(vis.bottom, q.y); }
                float g = fabsf(width_) * reach;
                vis = { vis.left - g, vis.top - g, vis.right + g, vis.bottom + g };
            } else has_vis = false;
            flatten(path, IDENTITY, tol, lines, true);
            stroke(lines, width_, sp, tol, polys, has_vis ? &vis : nullptr);
            for (Poly &q : polys) for (Pt &pt : q.p) pt = apply(m, pt);
        } else {
            flatten(path, m, 0.2f, lines, true);
            float w = sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_HAIRLINE ? 1.f : width_ * (unit == D2D1_UNIT_MODE_PIXELS ? 1.f : dpix / 96);
            if (has_vis) {
                float g = fabsf(w) * reach;
                vis = { dev_vis->left - g, dev_vis->top - g, dev_vis->right + g, dev_vis->bottom + g };
            }
            stroke(lines, w, sp, 0.2f, polys, has_vis ? &vis : nullptr);
        }
    }
    void stroke_path(const Path &path, ID2D1Brush *b, float width_, ID2D1StrokeStyle *style)
    {
        if (!can_draw()) return;
        StrokeProps sp;
        if (style && !stroke_props_of(style, &sp)) { set_error(E_INVALIDARG); return; }
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) return;
        ClipInfo ci;
        if (!clip_info(ci, false)) return;
        D2D1_RECT_F dev_vis = { (float)ci.sc.l, (float)ci.sc.t, (float)ci.sc.r, (float)ci.sc.b };
        std::vector<Poly> polys;
        stroke_polys(path, dev_xf(), width_, sp, &dev_vis, polys);
        fill_polys(polys, true, aa == D2D1_ANTIALIAS_MODE_ALIASED, p, srv, samp);
    }
    /* rounded rectangles and ellipses that stay axis-aligned: coverage computed in the pixel shader,
     * no mask. stroke_w < 0: fill. false: not possible here, draw the path */
    bool draw_shape(const D2D1_ROUNDED_RECT &rr, ID2D1Brush *b, float stroke_w, ID2D1StrokeStyle *style)
    {
        Mat m = dev_xf();
        if (m._12 != 0 || m._21 != 0) return false;
        float sx = fabsf(m._11), sy = fabsf(m._22);
        if (!(sx > 0 && sy > 0) || !isfinite(sx) || !isfinite(sy)) return false;
        float hw = 0;
        bool sharp = rr.radiusX == 0 || rr.radiusY == 0;
        if (stroke_w >= 0) {
            StrokeProps sp;
            if (style && !stroke_props_of(style, &sp)) return false;
            if (sp.dash_style != D2D1_DASH_STYLE_SOLID) return false;
            /* square corners: only a miter join that is not cut (sqrt 2 times the half width) */
            if (sharp && !((sp.join == D2D1_LINE_JOIN_MITER || sp.join == D2D1_LINE_JOIN_MITER_OR_BEVEL) && sp.miter_limit >= 1.4143f)) return false;
            if (sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_NORMAL) {
                if (fabsf(sx - sy) > 1e-5f * sx) return false;   /* non-uniform scale: the stroke's width varies */
                hw = stroke_w * sx / 2;
            } else hw = sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_HAIRLINE ? 0.5f : stroke_w * (unit == D2D1_UNIT_MODE_PIXELS ? 1.f : dpix / 96) / 2;
            if (!(hw > 0)) { can_draw(); return true; }   /* zero width: nothing */
        }
        if (!can_draw()) return true;
        const D2D1_RECT_F &r = rr.rect;
        Pt a = apply(m, { r.left, r.top }), c = apply(m, { r.right, r.bottom });
        float cx = (a.x + c.x) / 2, cy = (a.y + c.y) / 2, hx = fabsf(c.x - a.x) / 2, hy = fabsf(c.y - a.y) / 2;
        float rx = fminf(fabsf(rr.radiusX) * sx, hx), ry = fminf(fabsf(rr.radiusY) * sy, hy);
        if (!isfinite(cx) || !isfinite(cy) || !isfinite(hx) || !isfinite(hy) || hx > 1e7f || hy > 1e7f) return false;
        if (stroke_w < 0 && (hx == 0 || hy == 0)) return true;
        /* under a pixel the first-order distance is far off (r = 0.25: 0.75 instead of 0.196) */
        if (hx < 1 || hy < 1) return false;
        /* the shader's corner distance is first order: off by about hw^2 / (2 * curvature radius),
         * so wide strokes on tight curves take the exact path */
        if (hw > 0 && rx > 0 && ry > 0 && hw > 0.25f * fminf(rx, ry) * fminf(rx, ry) / fmaxf(rx, ry) + 0.5f) return false;
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) return true;
        ClipInfo ci;
        if (!clip_info(ci, false)) return true;
        float s0[4] = { cx, cy, hx, hy }, s1[4] = { rx, ry, hw, aa == D2D1_ANTIALIAS_MODE_ALIASED ? 1.f : 0.f };
        memcpy(p.shp0, s0, sizeof s0);
        memcpy(p.shp1, s1, sizeof s1);
        p.mode[1] = 4;
        float g = hw + 1;
        IRect q = { (int)floorf(cx - hx - g), (int)floorf(cy - hy - g), (int)ceilf(cx + hx + g), (int)ceilf(cy + hy + g) };
        draw_quad(p, srv, samp, ci, q);
        return true;
    }
    /* FillGeometry/DrawGeometry through the mask cache: the coverage of an immutable geometry is
     * rasterised once per 2x2 transform, fractional offset and stroke, and drawn from its own
     * texture at any integer offset. false: not cacheable, draw it directly */
    bool draw_cached(GeometryImpl *gi, ID2D1Brush *b, bool stroke_it, float width_, ID2D1StrokeStyle *style)
    {
        uint64_t id = geometry_id(gi);
        if (!id) return false;
        StrokeProps sp;
        if (stroke_it && style && !stroke_props_of(style, &sp)) return false;
        if (stroke_it && sp.dash_style != D2D1_DASH_STYLE_SOLID) return false;   /* dashes depend on the clip */
        Mat m = dev_xf();
        float ix = floorf(m._31), iy = floorf(m._32);
        if (!isfinite(ix) || !isfinite(iy) || fabsf(ix) > 1e7f || fabsf(iy) > 1e7f) return false;
        MaskKey k;
        memset(&k, 0, sizeof k);
        k.geom = id;
        k.m[0] = m._11; k.m[1] = m._12; k.m[2] = m._21; k.m[3] = m._22;
        /* sixteenths of a pixel: moving geometry does not make a mask per frame */
        k.fx = roundf((m._31 - ix) * 16) / 16; k.fy = roundf((m._32 - iy) * 16) / 16;
        k.width = stroke_it ? width_ : 0;
        if (stroke_it) { k.miter = sp.miter_limit; k.caps = sp.start_cap | sp.end_cap << 8 | sp.join << 16 | sp.transform_type << 24; }
        k.kind = (stroke_it ? 1 : 0) | (aa == D2D1_ANTIALIAS_MODE_ALIASED ? 2 : 0);
        if (stroke_it && sp.transform_type != D2D1_STROKE_TRANSFORM_TYPE_NORMAL) k.width *= unit == D2D1_UNIT_MODE_PIXELS ? 1.f : dpix / 96;
        auto it = dev->masks.find(k);
        if (it == dev->masks.end()) {
            MaskSlot slot = {};
            slot.seen = true;
            dev->mask_insert(k, slot);
            return false;
        }
        if (it->second.big) { dev->lru.splice(dev->lru.end(), dev->lru, it->second.pos); return false; }
        if (it->second.seen) {
            dev->mask_erase(it);
            Mat mf = m;
            mf._31 = k.fx; mf._32 = k.fy;
            std::vector<Poly> polys;
            const Path &path = geometry_path(gi);
            if (stroke_it) stroke_polys(path, mf, width_, sp, nullptr, polys);
            else flatten(path, mf, 0.2f, polys, false);
            D2D1_RECT_F bb;
            poly_bounds(polys, &bb);
            MaskSlot slot = {};
            if (!polys.empty() && !((double)(bb.right - bb.left + 2) * (bb.bottom - bb.top + 2) <= (double)MASK_CACHE_MAX_AREA)) {
                slot.big = true;
                dev->mask_insert(k, slot);
                return false;
            }
            Mask mk;
            IRect all = { -(1 << 24), -(1 << 24), 1 << 24, 1 << 24 };
            slot.empty = polys.empty() || !rasterize(polys, stroke_it || path.fill_mode == D2D1_FILL_MODE_WINDING, all, aa == D2D1_ANTIALIAS_MODE_ALIASED, mk);
            if (!slot.empty) {
                d3d::TEX2D_DESC td = { (UINT)mk.w, (UINT)mk.h, 1, 1, DXGI_FORMAT_R8_UNORM_, 1, 0, d3d::USAGE_DEFAULT, d3d::BIND_SHADER_RESOURCE, 0, 0 };
                d3d::SUBRESOURCE_DATA init = { mk.a.data(), (UINT)mk.w, 0 };
                if (FAILED(d3d::create_tex2d(dev->dev, &td, &init, &slot.tex)) || FAILED(d3d::create_srv(dev->dev, slot.tex, &slot.srv))) {
                    d3d::release(slot.tex);
                    return false;
                }
                slot.x0 = mk.x0; slot.y0 = mk.y0; slot.w = mk.w; slot.h = mk.h;
            }
            return draw_slot(dev->mask_insert(k, slot), ix, iy, b);
        }
        dev->lru.splice(dev->lru.end(), dev->lru, it->second.pos);
        return draw_slot(it->second, ix, iy, b);
    }
    bool draw_slot(MaskSlot &sl, float ix, float iy, ID2D1Brush *b)
    {
        if (sl.empty) return true;
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) return true;
        ClipInfo ci;
        if (!clip_info(ci, false)) return true;
        int x = (int)ix + sl.x0, y = (int)iy + sl.y0;
        p.mode[1] = 1;
        p.vp[2] = (float)x; p.vp[3] = (float)y;
        draw_quad(p, srv, samp, ci, { x, y, x + sl.w, y + sl.h }, sl.srv);
        return true;
    }
    void draw_bitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, float opacity, bool linear, const D2D1_RECT_F *src)
    {
        if (!can_draw()) return;
        Bitmap *bm = bitmap_of(bmp);
        if (!bm) { set_error(E_INVALIDARG); return; }
        if (bm->dev->dev != dev->dev) { set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return; }
        if (!bm->srv) { if (bm->w && bm->h) set_error(D2DERR_INVALID_CALL); return; }
        float W = bm->w * 96.f / bm->dpix, H = bm->h * 96.f / bm->dpiy;
        D2D1_RECT_F d = dst ? *dst : D2D1_RECT_F{ 0, 0, W, H }, s = src ? *src : D2D1_RECT_F{ 0, 0, W, H };
        if (d.right == d.left || d.bottom == d.top) return;
        /* source rectangle: DIPs of the bitmap -> texture coordinates */
        float sl = s.left / W, sr = s.right / W, st = s.top / H, sb = s.bottom / H;
        Mat inv;
        if (!invert(dev_xf(), &inv)) return;
        float kx = (sr - sl) / (d.right - d.left), ox = sl - d.left * kx;
        float ky = (sb - st) / (d.bottom - d.top), oy = st - d.top * ky;
        Params p;
        memset(&p, 0, sizeof p);
        p.m0[0] = inv._11 * kx; p.m0[1] = inv._21 * kx; p.m0[2] = inv._31 * kx + ox;
        p.m1[0] = inv._12 * ky; p.m1[1] = inv._22 * ky; p.m1[2] = inv._32 * ky + oy;
        p.mode[0] = 3;
        p.misc[0] = opacity;
        p.misc[1] = bm->pf.alphaMode == D2D1_ALPHA_MODE_IGNORE ? 1.f : 0.f;
        p.misc[3] = fmt_linear(bm->pf.format) ? 1.f : 0.f;
        fill_rect_params(d, p, bm->srv, dev->sampler(linear, 0, 0));
    }
    /* a glyph's coverage in the atlas (rasterised on first use); false: it does not fit */
    bool glyph_slot(const GlyphKey &k, const Mat &m, GlyphSlot *out, bool *reset)
    {
        auto it = dev->glyph_slots.find(k);
        if (it != dev->glyph_slots.end()) { *out = it->second; return true; }
        PathSink *ps = path_sink_create();
        IDWriteFontFace *face = (IDWriteFontFace *)k.face;
        HRESULT hr = face->GetGlyphRunOutline(k.em, &k.glyph, nullptr, nullptr, 1, FALSE, FALSE, path_sink_iface(ps));
        GlyphSlot sl = {};
        if (SUCCEEDED(hr)) {
            std::vector<Poly> polys;
            Mat g = { m._11, m._12, m._21, m._22, (k.sub & 3) * 0.25f, (k.sub >> 2) * 0.25f };
            flatten(path_sink_path(ps), g, 0.1f, polys, false);
            Mask mk;
            IRect all = { -4096, -4096, 4096, 4096 };
            if (rasterize(polys, path_sink_path(ps).fill_mode == D2D1_FILL_MODE_WINDING, all, k.flags & 1, mk)) {
                if (mk.w > 512 || mk.h > 512) { path_sink_release(ps); return false; }
                if (dev->shelf_x + mk.w > ATLAS_SIZE) { dev->shelf_x = 0; dev->shelf_y += dev->shelf_h; dev->shelf_h = 0; }
                if (dev->shelf_y + mk.h > ATLAS_SIZE) {
                    /* full: the caller draws what it queued, empties the atlas and asks again (draws
                     * already issued keep what they read: D3D11 orders the update after them) */
                    *reset = true;
                    path_sink_release(ps);
                    return false;
                }
                sl = { (int16_t)mk.x0, (int16_t)mk.y0, (uint16_t)mk.w, (uint16_t)mk.h, (uint16_t)dev->shelf_x, (uint16_t)dev->shelf_y };
                auto &u = dev->record(Device::C_UPDATE, dev->atlas);
                u.x0 = sl.ax; u.y0 = sl.ay; u.x1 = sl.ax + mk.w; u.y1 = sl.ay + mk.h; u.inst = (UINT)mk.w;
                u.off = dev->push_data(mk.a.data(), mk.a.size());
                dev->shelf_x += mk.w + 1;
                dev->shelf_h = std::max(dev->shelf_h, mk.h + 1);
            }
        }
        path_sink_release(ps);
        if (FAILED(hr)) { set_error(hr); return false; }
        if (dev->glyph_slots.size() >= 65536) { *reset = true; return false; }   /* empty glyphs take no atlas space */
        if (std::find(dev->faces.begin(), dev->faces.end(), (tt::IUnknown *)face) == dev->faces.end()) {
            face->AddRef();
            dev->faces.push_back(face);
        }
        dev->glyph_slots.emplace(k, sl);
        *out = sl;
        return true;
    }
    /* a glyph run from the atlas, as instanced quads; false: draw its outline instead */
    bool glyph_run_atlas(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, Params &p, void *srv, void *samp)
    {
        Mat m = mul(Mat{ 1, 0, 0, 1, origin.x, origin.y }, dev_xf());
        float em = run->fontEmSize;
        if (!(em > 0) || !(em * max_scale(m) <= 200)) return false;   /* big text: outlines (sharper, rarely repeated) */
        UINT32 n = run->glyphCount;
        std::vector<float> adv;
        if (!run->glyphAdvances) {
            struct { UINT16 upem, rest[9]; } fm = {};
            struct GM { int32_t lsb; UINT32 aw; int32_t rsb, tsb; UINT32 ah; int32_t bsb, voy; };
            std::vector<GM> gm(n);
            d3d::call<void>(run->fontFace, 8 /* GetMetrics */, (void *)&fm);
            if (!fm.upem || FAILED(d3d::call<HRESULT>(run->fontFace, 10 /* GetDesignGlyphMetrics */, run->glyphIndices, n, gm.data(), FALSE))) return false;
            adv.resize(n);
            for (UINT32 i = 0; i < n; i++) adv[i] = gm[i].aw * em / fm.upem;
        }
        ClipInfo ci;
        if (!clip_info(ci, false)) return true;
        p.mode[1] = 5;
        GlyphKey k;
        memset(&k, 0, sizeof k);
        k.face = run->fontFace;
        k.em = em;
        k.m[0] = m._11; k.m[1] = m._12; k.m[2] = m._21; k.m[3] = m._22;
        k.flags = text_aa == D2D1_TEXT_ANTIALIAS_MODE_ALIASED ? 1 : 0;
        bool rtl = run->bidiLevel & 1;
        float reach = 3 * em * max_scale(m) + 4;
        dev->ginst.resize(GLYPH_BATCH * 8);
        float *inst = dev->ginst.data();
        UINT count = 0;
        auto flush = [&]() {
            if (!count) return;
            draw_quad(p, srv, samp, ci, ci.sc, dev->atlas_srv, count, inst);
            count = 0;
        };
        float pen = 0;
        for (UINT32 i = 0; i < n; i++) {
            float a = run->glyphAdvances ? run->glyphAdvances[i] : adv[i];
            float gx = rtl ? pen - a : pen, gy = 0;
            if (run->glyphOffsets) { gx += rtl ? -run->glyphOffsets[i].advanceOffset : run->glyphOffsets[i].advanceOffset; gy -= run->glyphOffsets[i].ascenderOffset; }
            pen += rtl ? -a : a;
            Pt pos = apply(m, { gx, gy });
            float qx = floorf(pos.x * 4 + 0.5f), qy = floorf(pos.y * 4 + 0.5f);
            if (!(fabsf(qx) < 1e8f && fabsf(qy) < 1e8f)) continue;
            float ix = floorf(qx / 4), iy = floorf(qy / 4);
            /* far outside the clip: not even rasterised (a glyph stays within a few em of its origin) */
            if (ix > ci.sc.r + reach || iy > ci.sc.b + reach || ix < ci.sc.l - reach || iy < ci.sc.t - reach) continue;
            k.glyph = run->glyphIndices[i];
            k.sub = (uint8_t)((int)(qx - ix * 4) | (int)(qy - iy * 4) << 2);
            GlyphSlot sl;
            bool reset = false, ok = glyph_slot(k, m, &sl, &reset);
            if (reset) {
                flush();
                dev->atlas_reset();
                reset = false;
                ok = glyph_slot(k, m, &sl, &reset);
            }
            if (!ok) {
                /* bigger than 512 pixels (or no outline): this glyph alone as an outline */
                DWRITE_GLYPH_RUN one = { run->fontFace, em, 1, &run->glyphIndices[i], nullptr, nullptr, FALSE, 0 };
                Params q = p;
                q.mode[1] = 0;
                outline_run({ origin.x + gx, origin.y + gy }, &one, q, srv, samp);
                continue;
            }
            if (!sl.w) continue;
            float x = ix + sl.x0, y = iy + sl.y0;
            if (x >= ci.sc.r || y >= ci.sc.b || x + sl.w <= ci.sc.l || y + sl.h <= ci.sc.t) continue;
            float *d = &inst[count * 8];
            d[0] = x; d[1] = y; d[2] = x + sl.w; d[3] = y + sl.h;
            d[4] = x - sl.ax; d[5] = y - sl.ay; d[6] = d[7] = 0;
            if (++count == GLYPH_BATCH) flush();
        }
        flush();
        return true;
    }
    void glyph_run(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b)
    {
        if (!can_draw()) return;
        if (!run || !run->fontFace || !run->glyphCount) return;
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) return;
        if (!run->isSideways && glyph_run_atlas(origin, run, p, srv, samp)) return;
        outline_run(origin, run, p, srv, samp);
    }
    void outline_run(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, Params &p, void *srv, void *samp)
    {
        PathSink *ps = path_sink_create();
        HRESULT hr = run->fontFace->GetGlyphRunOutline(run->fontEmSize, run->glyphIndices, run->glyphAdvances, run->glyphOffsets,
                                                      run->glyphCount, run->isSideways, run->bidiLevel & 1, path_sink_iface(ps));
        if (SUCCEEDED(hr)) {
            Path &path = path_sink_path(ps);
            std::vector<Poly> polys;
            flatten(path, mul(Mat{ 1, 0, 0, 1, origin.x, origin.y }, dev_xf()), 0.1f, polys, false);
            fill_polys(polys, path.fill_mode == D2D1_FILL_MODE_WINDING, text_aa == D2D1_TEXT_ANTIALIAS_MODE_ALIASED, p, srv, samp);
        } else set_error(hr);
        path_sink_release(ps);
    }
    void clear(const D2D1_COLOR_F *col)
    {
        if (!can_draw()) return;
        D2D1_COLOR_F c = col ? *col : D2D1_COLOR_F{ 0, 0, 0, 0 };
        float a = pf.alphaMode == D2D1_ALPHA_MODE_IGNORE ? 1.f : c.a;
        float v[4] = { c.r * c.a, c.g * c.a, c.b * c.a, a };
        if (clips.empty()) {
            auto &k = dev->record(Device::C_CLEAR, target->rtv);
            if (fmt_linear(target->pf.format)) {   /* ClearRenderTargetView takes linear values there */
                float l[4] = { srgb_to_linear(c.r) * c.a, srgb_to_linear(c.g) * c.a, srgb_to_linear(c.b) * c.a, a };
                memcpy(k.col, l, sizeof l);
            } else memcpy(k.col, v, sizeof v);
            return;
        }
        ClipInfo ci;
        if (!clip_info(ci, true)) return;
        Params p;
        memset(&p, 0, sizeof p);
        memcpy(p.color, v, sizeof v);
        p.misc[0] = 1;
        UINT32 saved = blend;
        blend = D2D1_PRIMITIVE_BLEND_COPY;
        draw_quad(p, nullptr, nullptr, ci, ci.sc);
        blend = saved;
    }
    void push_clip(const D2D1_RECT_F *r, UINT32 mode)
    {
        if (!r) { set_error(E_INVALIDARG); return; }
        Mat m = dev_xf();
        Pt c[4] = { apply(m, { r->left, r->top }), apply(m, { r->right, r->top }), apply(m, { r->left, r->bottom }), apply(m, { r->right, r->bottom }) };
        ClipEntry e;
        e.r = { INFINITY, INFINITY, -INFINITY, -INFINITY };
        for (Pt q : c) { e.r.left = fminf(e.r.left, q.x); e.r.top = fminf(e.r.top, q.y); e.r.right = fmaxf(e.r.right, q.x); e.r.bottom = fmaxf(e.r.bottom, q.y); }
        e.aa = mode == D2D1_ANTIALIAS_MODE_PER_PRIMITIVE;
        clips.push_back(std::move(e));
    }
    void pop_clip()
    {
        if (clips.empty() || clips.back().layer) { set_error(D2DERR_POP_CALL_DID_NOT_MATCH_PUSH); return; }
        clips.pop_back();
    }
    void push_layer(const D2D1_LAYER_PARAMETERS *lp, ID2D1Layer *layer);
    void pop_layer();
    void unwind_layer(ClipEntry &e, bool composite);
    void draw_text_layout(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, UINT32 options);
    void draw_text(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, UINT32 options);
    void begin_draw();
    HRESULT end_draw(D2D1_TAG *t1, D2D1_TAG *t2);
    HRESULT flush(D2D1_TAG *t1, D2D1_TAG *t2)
    {
        leave();
        d3d::flush(dev->ctx);
        HRESULT hr = error;
        if (t1) *t1 = FAILED(hr) ? etag1 : 0;
        if (t2) *t2 = FAILED(hr) ? etag2 : 0;
        return hr;
    }
    HRESULT readback(BYTE *dst, UINT pitch);
    void set_dpi(float x, float y)
    {
        if (x < 0 || y < 0 || (x == 0) != (y == 0)) return;
        if (x == 0) x = y = (float)system_dpi();
        dpix = x; dpiy = y;
    }
};

void RT::push_layer(const D2D1_LAYER_PARAMETERS *lp, ID2D1Layer *layer)
{
    if (!lp) { set_error(E_INVALIDARG); return; }
    Layer *lo = nullptr;
    if (layer && FAILED(layer->QueryInterface(IID_TT_D2D1Layer, (void **)&lo))) { set_error(E_INVALIDARG); return; }
    if (lo && lo->in_use) { lo->Release(); set_error(D2DERR_LAYER_ALREADY_IN_USE); return; }
    if (!can_draw()) { if (lo) lo->Release(); return; }
    if (lp->opacityBrush) TT_FIXME("d2d1: layer opacity brushes are not implemented\n");
    ClipEntry e;
    e.layer = true;
    e.aa = true;
    e.layer_obj = lo;
    if (lo) lo->in_use = true;
    e.opacity = lp->opacity;
    /* content bounds (infinite by default) */
    const D2D1_RECT_F &cb = lp->contentBounds;
    if (isfinite(cb.left) && isfinite(cb.top) && isfinite(cb.right) && isfinite(cb.bottom)) {
        Mat m = dev_xf();
        Pt c[4] = { apply(m, { cb.left, cb.top }), apply(m, { cb.right, cb.top }), apply(m, { cb.left, cb.bottom }), apply(m, { cb.right, cb.bottom }) };
        e.r = { INFINITY, INFINITY, -INFINITY, -INFINITY };
        for (Pt q : c) { e.r.left = fminf(e.r.left, q.x); e.r.top = fminf(e.r.top, q.y); e.r.right = fmaxf(e.r.right, q.x); e.r.bottom = fmaxf(e.r.bottom, q.y); }
    } else e.r = { -1e9f, -1e9f, 1e9f, 1e9f };
    if (lp->geometricMask) {
        GeometryImpl *g = geometry_impl(lp->geometricMask);
        if (!g) { if (lo) { lo->in_use = false; lo->Release(); } set_error(E_INVALIDARG); return; }
        if (geometry_factory(g) != factory) { geometry_release(g); if (lo) { lo->in_use = false; lo->Release(); } set_error(D2DERR_WRONG_FACTORY); return; }
        std::vector<Poly> polys;
        flatten(geometry_path(g), mul(lp->maskTransform, dev_xf()), 0.2f, polys, false);
        IRect all = { 0, 0, (int)width(), (int)height() };
        e.has_mask = true;
        rasterize(polys, geometry_path(g).fill_mode == D2D1_FILL_MODE_WINDING, all, lp->maskAntialiasMode == D2D1_ANTIALIAS_MODE_ALIASED, e.mask);
        geometry_release(g);
    }
    /* the layer's own texture, transparent */
    Bitmap *t = nullptr;
    for (size_t i = 0; i < pool.size(); i++)
        if (pool[i]->w == width() && pool[i]->h == height() && pool[i]->pf.format == target->pf.format) { t = pool[i]; pool.erase(pool.begin() + i); break; }
    if (!t) {
        D2D1_PIXEL_FORMAT f = { target->pf.format, D2D1_ALPHA_MODE_PREMULTIPLIED };
        if (f.format == DXGI_FORMAT_B8G8R8X8_UNORM_) f.format = DXGI_FORMAT_B8G8R8A8_UNORM_;
        HRESULT hr = bitmap_create(dev, { width(), height() }, nullptr, 0, f, dpix, dpiy, D2D1_BITMAP_OPTIONS_TARGET, &t);
        if (FAILED(hr)) { if (lo) { lo->in_use = false; lo->Release(); } set_error(hr); return; }
    }
    dev->record(Device::C_CLEAR, t->rtv);   /* transparent */
    e.tex = t;
    e.saved = target;   /* keeps the reference */
    target = nullptr;
    set_target(t);
    clips.push_back(std::move(e));
}
void RT::unwind_layer(ClipEntry &e, bool composite)
{
    Bitmap *layer_tex = e.tex;
    /* back to the previous target (set_target adds a reference; drop the one the entry held) */
    set_target(e.saved);
    e.saved->Release();
    if (composite && !(e.has_mask && e.mask.a.empty())) {
        Params p;
        memset(&p, 0, sizeof p);
        p.m0[0] = 1.0f / layer_tex->w; p.m1[1] = 1.0f / layer_tex->h;
        p.mode[0] = 3;
        p.misc[0] = e.opacity;
        p.misc[3] = fmt_linear(layer_tex->pf.format) ? 1.f : 0.f;
        ClipInfo ci;
        UINT32 saved_blend = blend;
        blend = D2D1_PRIMITIVE_BLEND_SOURCE_OVER;
        if (clip_info(ci, false)) {
            void *samp = dev->sampler(false, 0, 0);
            if (e.has_mask) draw_mask(p, layer_tex->srv, samp, ci, e.mask);
            else draw_quad(p, layer_tex->srv, samp, ci, ci.sc);
        }
        blend = saved_blend;
    }
    pool.push_back(layer_tex);
    if (e.layer_obj) { e.layer_obj->in_use = false; e.layer_obj->Release(); }
}
void RT::pop_layer()
{
    if (clips.empty() || !clips.back().layer) { set_error(D2DERR_POP_CALL_DID_NOT_MATCH_PUSH); return; }
    ClipEntry e = std::move(clips.back());
    clips.pop_back();
    unwind_layer(e, drawing);
}
RT::~RT()
{
    {
        /* the device's batch is shared with other targets (other threads on multithreaded factories) */
        FLock l(factory);
        while (!clips.empty()) {
            ClipEntry e = std::move(clips.back());
            clips.pop_back();
            if (e.layer) unwind_layer(e, false);
        }
        if (dev) leave();
        for (Bitmap *b : pool) b->Release();
        if (target) target->Release();
        if (params) params->Release();
    }
    d3d::release(swapchain);
    d3d::release(staging);
    if (memdc) {
        typedef void *(WINAPI *so_t)(HDC, void *);
        typedef BOOL (WINAPI *dd_t)(HDC);
        typedef BOOL (WINAPI *do_t)(void *);
        ((so_t)tt_builtin_lookup("gdi32", "SelectObject"))(memdc, old_bmp);
        ((do_t)tt_builtin_lookup("gdi32", "DeleteObject"))(dib);
        ((dd_t)tt_builtin_lookup("gdi32", "DeleteDC"))(memdc);
    }
    if (wic) wic->Release();
    if (dev) dev->Release();
    if (factory) factory->Release();
}

/* the target's pixels (B8G8R8A8 rows) through a staging copy */
HRESULT RT::readback(BYTE *dst, UINT pitch)
{
    if (!target || !target->tex) return D2DERR_WRONG_STATE;
    if (!staging) {
        d3d::TEX2D_DESC td = { width(), height(), 1, 1, target->pf.format, 1, 0, d3d::USAGE_STAGING, 0, d3d::CPU_READ, 0 };
        HRESULT hr = d3d::create_tex2d(dev->dev, &td, nullptr, &staging);
        if (FAILED(hr)) { staging = nullptr; return hr; }
    }
    dev->submit();
    d3d::copy_resource(dev->ctx, staging, target->tex);
    d3d::MAPPED m;
    HRESULT hr = d3d::map(dev->ctx, staging, d3d::MAP_READ, &m);
    if (FAILED(hr)) return hr;
    for (UINT y = 0; y < height(); y++) memcpy(dst + (size_t)y * pitch, (BYTE *)m.pData + (size_t)y * m.RowPitch, (size_t)width() * 4);
    d3d::unmap(dev->ctx, staging);
    return S_OK;
}

typedef BOOL (WINAPI *bitblt_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
static const DWORD SRCCOPY_ = 0x00CC0020;
void RT::begin_draw()
{
    if (drawing) { set_error(D2DERR_WRONG_STATE); return; }
    drawing = true;
    error = S_OK;
    etag1 = etag2 = 0;
    if ((kind == RT_DC || kind == RT_WIC) && target) dev->submit();
    if (kind == RT_DC && hdc && memdc && target) {
        /* GDI content below the drawing: DC render targets compose over what the DC has */
        ((bitblt_t)tt_builtin_lookup("gdi32", "BitBlt"))(memdc, 0, 0, dib_w, dib_h, hdc, dc_rect.left, dc_rect.top, SRCCOPY_);
        if (pf.alphaMode == D2D1_ALPHA_MODE_IGNORE)
            for (size_t i = 0; i < (size_t)dib_w * dib_h; i++) bits[i * 4 + 3] = 0xff;
        d3d::update(dev->ctx, target->tex, nullptr, bits, dib_w * 4);
    } else if (kind == RT_WIC && wic && target) {
        IWICBitmapLock_ *lk = nullptr;
        WICRect r = { 0, 0, (INT)width(), (INT)height() };
        if (SUCCEEDED(wic->Lock(&r, 1 /* WICBitmapLockRead */, &lk))) {
            UINT stride = 0, size = 0;
            BYTE *data = nullptr;
            if (SUCCEEDED(lk->GetStride(&stride)) && SUCCEEDED(lk->GetDataPointer(&size, &data)) && data)
                d3d::update(dev->ctx, target->tex, nullptr, data, stride);
            lk->Release();
        }
    }
}
HRESULT RT::end_draw(D2D1_TAG *t1, D2D1_TAG *t2)
{
    if (t1) *t1 = 0;
    if (t2) *t2 = 0;
    if (!drawing) return D2DERR_WRONG_STATE;
    if (!clips.empty()) {
        while (!clips.empty()) {
            ClipEntry e = std::move(clips.back());
            clips.pop_back();
            if (e.layer) unwind_layer(e, true);
        }
        set_error(D2DERR_PUSH_POP_UNBALANCED);
    }
    leave();
    drawing = false;
    if (kind == RT_HWND && swapchain && target) {
        typedef BOOL (WINAPI *ii_t)(HWND);
        ii_t iconic = (ii_t)tt_builtin_lookup("user32", "IsIconic");
        /* minimised: nothing to show and no waiting on a hidden surface; CheckWindowState asks
         * IsIconic itself, so the state ends when the window comes back */
        if (iconic && iconic(hwnd)) {}
        else {
            void *back = nullptr;
            HRESULT hr = d3d::sc_buffer(swapchain, IID_ID3D11Texture2D_, &back);
            if (SUCCEEDED(hr)) {
                d3d::copy_resource(dev->ctx, back, target->tex);
                d3d::release(back);
                hr = d3d::sc_present(swapchain, present & D2D1_PRESENT_OPTIONS_IMMEDIATELY ? 0 : 1, 0);
            }
            occluded = hr == d3d::DXGI_STATUS_OCCLUDED;
            if (hr == d3d::DXGI_ERROR_DEVICE_REMOVED || hr == d3d::DXGI_ERROR_DEVICE_RESET || hr == d3d::DXGI_ERROR_DEVICE_HUNG) set_error(D2DERR_RECREATE_TARGET);
            else if (FAILED(hr)) set_error(hr);
        }
    } else if (kind == RT_DC && hdc && memdc && target) {
        HRESULT hr = readback(bits, dib_w * 4);
        if (SUCCEEDED(hr)) ((bitblt_t)tt_builtin_lookup("gdi32", "BitBlt"))(hdc, dc_rect.left, dc_rect.top, dib_w, dib_h, memdc, 0, 0, SRCCOPY_);
        else set_error(hr);
    } else if (kind == RT_WIC && wic && target) {
        IWICBitmapLock_ *lk = nullptr;
        WICRect r = { 0, 0, (INT)width(), (INT)height() };
        HRESULT hr = wic->Lock(&r, 2 /* WICBitmapLockWrite */, &lk);
        if (SUCCEEDED(hr)) {
            UINT stride = 0, size = 0;
            BYTE *data = nullptr;
            if (SUCCEEDED(hr = lk->GetStride(&stride)) && SUCCEEDED(hr = lk->GetDataPointer(&size, &data)) && data) hr = readback(data, stride);
            lk->Release();
        }
        if (FAILED(hr)) set_error(hr);
    } else d3d::flush(dev->ctx);
    if (d3d::removed_reason(dev->dev) != S_OK) { error = S_OK; set_error(D2DERR_RECREATE_TARGET); }
    if (t1) *t1 = FAILED(error) ? etag1 : 0;
    if (t2) *t2 = FAILED(error) ? etag2 : 0;
    return error;
}

/* ---- text: IDWriteTextLayout::Draw calls back into this renderer ---- */
struct TextRenderer final : tt::Com<TextRenderer, IDWriteTextRenderer> {
    RT *rt;
    ID2D1Brush *brush;
    UINT32 options;
    TextRenderer(RT *r, ID2D1Brush *b, UINT32 o) : rt(r), brush(b), options(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWritePixelSnapping_, &IID_IDWriteTextRenderer_ }); }
    HRESULT WINAPI IsPixelSnappingDisabled(void *, BOOL *d) override { if (!d) return E_INVALIDARG; *d = !!(options & D2D1_DRAW_TEXT_OPTIONS_NO_SNAP); return S_OK; }
    HRESULT WINAPI GetCurrentTransform(void *, DWRITE_MATRIX *m) override
    {
        if (!m) return E_INVALIDARG;
        Mat x = rt->xf;
        *m = { x._11, x._12, x._21, x._22, x._31, x._32 };
        return S_OK;
    }
    HRESULT WINAPI GetPixelsPerDip(void *, FLOAT *ppd) override { if (!ppd) return E_INVALIDARG; *ppd = rt->unit == D2D1_UNIT_MODE_PIXELS ? 1.f : rt->dpix / 96; return S_OK; }
    ID2D1Brush *brush_of(tt::IUnknown *effect)
    {
        ID2D1Brush *b = nullptr;
        if (effect && SUCCEEDED(effect->QueryInterface(IID_ID2D1Brush, (void **)&b)) && b) { b->Release(); return b; }
        return brush;
    }
    HRESULT WINAPI DrawGlyphRun(void *, FLOAT x, FLOAT y, UINT32, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *, tt::IUnknown *effect) override
    { rt->glyph_run({ x, y }, run, brush_of(effect)); return S_OK; }
    HRESULT WINAPI DrawUnderline(void *, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, tt::IUnknown *effect) override
    {
        if (!u || !rt->can_draw()) return S_OK;
        Params p; void *srv, *samp;
        if (rt->setup_brush(brush_of(effect), p, &srv, &samp)) rt->fill_rect_params({ x, y + u->offset, x + u->width, y + u->offset + u->thickness }, p, srv, samp);
        return S_OK;
    }
    HRESULT WINAPI DrawStrikethrough(void *, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *s, tt::IUnknown *effect) override
    {
        if (!s || !rt->can_draw()) return S_OK;
        Params p; void *srv, *samp;
        if (rt->setup_brush(brush_of(effect), p, &srv, &samp)) rt->fill_rect_params({ x, y + s->offset, x + s->width, y + s->offset + s->thickness }, p, srv, samp);
        return S_OK;
    }
    HRESULT WINAPI DrawInlineObject(void *ctx, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL sideways, BOOL rtl, tt::IUnknown *effect) override
    {
        if (!o) return E_INVALIDARG;
        return o->Draw(ctx, this, x, y, sideways, rtl, effect);
    }
};
void RT::draw_text_layout(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, UINT32 options)
{
    if (!layout) { set_error(E_INVALIDARG); return; }
    if (!can_draw()) return;
    auto *r = new TextRenderer(this, b, options);
    HRESULT hr = d3d::call<HRESULT>(layout, 58 /* IDWriteTextLayout::Draw */, (void *)nullptr, (IDWriteTextRenderer *)r, origin.x, origin.y);
    if (FAILED(hr)) set_error(hr);
    r->Release();
}
void RT::draw_text(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, UINT32 options)
{
    if ((!s && n) || !fmt || !rect) { set_error(E_INVALIDARG); return; }
    if (!can_draw() || !n) return;
    tt::IUnknown *f = dwrite_factory();
    if (!f) return;
    tt::IUnknown *layout = nullptr;
    HRESULT hr = d3d::call<HRESULT>(f, 18 /* IDWriteFactory::CreateTextLayout */, s, n, (tt::IUnknown *)fmt,
                                    fmaxf(rect->right - rect->left, 0.f), fmaxf(rect->bottom - rect->top, 0.f), &layout);
    if (FAILED(hr) || !layout) {
        TT_FIXME("d2d1: DrawText: IDWriteFactory::CreateTextLayout failed (%#x)\n", (unsigned)hr);
        return;
    }
    if (options & D2D1_DRAW_TEXT_OPTIONS_CLIP) push_clip(rect, aa);
    draw_text_layout({ rect->left, rect->top }, (IDWriteTextLayout *)layout, b, options);
    if (options & D2D1_DRAW_TEXT_OPTIONS_CLIP) pop_clip();
    layout->Release();
}

/* ---- resource creation shared by every render target ---- */
static D2D1_ROUNDED_RECT ellipse_rr(const D2D1_ELLIPSE &e)
{
    float rx = fabsf(e.radiusX), ry = fabsf(e.radiusY);
    return { { e.point.x - rx, e.point.y - ry, e.point.x + rx, e.point.y + ry }, rx, ry };
}
static bool dpi_pair(float x, float y, float *ox, float *oy, float def)
{
    if (x < 0 || y < 0 || (x == 0) != (y == 0)) return false;
    *ox = x ? x : def; *oy = y ? y : def;
    return true;
}
static HRESULT rt_create_bitmap(RT *r, D2D1_SIZE_U size, const void *data, UINT32 pitch, D2D1_PIXEL_FORMAT pf, float dx, float dy, UINT32 options, Bitmap **out)
{
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = r->pf.format;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = pf.format == DXGI_FORMAT_B8G8R8X8_UNORM_ ? D2D1_ALPHA_MODE_IGNORE : D2D1_ALPHA_MODE_PREMULTIPLIED;
    return bitmap_create(r->dev, size, data, pitch, pf, dx, dy, options, out);
}
static HRESULT rt_bitmap_from_wic(RT *r, IWICBitmapSource_ *src, const D2D1_PIXEL_FORMAT *want, float dx, float dy, UINT32 options, Bitmap **out)
{
    *out = nullptr;
    if (!src) return E_INVALIDARG;
    D2D1_PIXEL_FORMAT pf = want ? *want : D2D1_PIXEL_FORMAT{ DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = DXGI_FORMAT_B8G8R8A8_UNORM_;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    if (pf.format != DXGI_FORMAT_B8G8R8A8_UNORM_ || !format_ok(pf)) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    wic_buf buf;
    UINT w = 0, h = 0, stride = 0;
    HRESULT hr = wic_read_source(src, wic_pf_find(GUID_WICPixelFormat32bppPBGRA), buf, w, h, stride);
    if (FAILED(hr)) return hr;
    return bitmap_create(r->dev, { w, h }, buf.p, stride, pf, dx, dy, options, out);
}
static GradientStops *stops_of(ID2D1GradientStopCollection *g)
{
    GradientStops *s = nullptr;
    if (!g || FAILED(g->QueryInterface(IID_TT_D2D1Gradient, (void **)&s))) return nullptr;
    s->Release();
    return s;
}
static RT *rt_of(tt::IUnknown *o)
{
    RT *r = nullptr;
    if (!o || FAILED(o->QueryInterface(IID_TT_D2D1RenderTarget, (void **)&r))) return nullptr;
    r->self->Release();
    return r;
}
HRESULT WINAPI Bitmap::CopyFromRenderTarget(const D2D1_POINT_2U *dst, tt::IUnknown *rto, const D2D1_RECT_U *src)
{
    FLock l(dev->factory);
    RT *r = rt_of(rto);
    if (!r) return E_INVALIDARG;
    if (!r->target || !r->target->tex) return D2DERR_WRONG_STATE;
    if (r->dev->dev != dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    if (r->target->pf.format != pf.format) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    D2D1_RECT_U s = src ? *src : D2D1_RECT_U{ 0, 0, r->width(), r->height() };
    D2D1_POINT_2U p = dst ? *dst : D2D1_POINT_2U{ 0, 0 };
    if (s.left > s.right || s.top > s.bottom || s.right > r->width() || s.bottom > r->height()) return E_INVALIDARG;
    if (p.x > w || p.y > h || s.right - s.left > w - p.x || s.bottom - s.top > h - p.y) return E_INVALIDARG;
    if (!tex) return S_OK;
    r->leave();
    return copy_in(p.x, p.y, { s.left, s.top, 0, s.right, s.bottom, 1 }, r->target->tex);
}

struct BitmapRTObj;
static HRESULT make_compatible_rt(RT *parent, const D2D1_SIZE_F *size, const D2D1_SIZE_U *px, const D2D1_PIXEL_FORMAT *fmt, UINT32 options, tt::IUnknown **out);

/* ---- ID2D1RenderTarget: every method forwards to the core (under the factory lock) ---- */
#define RTL FLock lock_(r->factory)
template <class I> struct RTFront : I {
    RT *r = nullptr;
    void WINAPI GetFactory(ID2D1Factory **f) override { *f = r->factory; r->factory->AddRef(); }
    HRESULT WINAPI CreateBitmap(D2D1_SIZE_U size, const void *data, UINT32 pitch, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out) override
    {
        RTL;
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!props) return E_INVALIDARG;
        float dx, dy;
        if (!dpi_pair(props->dpiX, props->dpiY, &dx, &dy, 96)) return E_INVALIDARG;
        return rt_create_bitmap(r, size, data, pitch, props->pixelFormat, dx, dy, 0, (Bitmap **)out);
    }
    HRESULT WINAPI CreateBitmapFromWicBitmap(IWICBitmapSource_ *src, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out) override
    {
        RTL;
        if (!out) return E_POINTER;
        *out = nullptr;
        float dx = 96, dy = 96;
        if (props && !dpi_pair(props->dpiX, props->dpiY, &dx, &dy, 96)) return E_INVALIDARG;
        return rt_bitmap_from_wic(r, src, props ? &props->pixelFormat : nullptr, dx, dy, 0, (Bitmap **)out);
    }
    HRESULT WINAPI CreateSharedBitmap(const GUID &iid, void *data, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out) override
    {
        RTL;
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!data) return E_INVALIDARG;
        D2D1_PIXEL_FORMAT pf = props ? props->pixelFormat : D2D1_PIXEL_FORMAT{ 0, 0 };
        float dx = 96, dy = 96;
        if (props && !dpi_pair(props->dpiX, props->dpiY, &dx, &dy, 96)) return E_INVALIDARG;
        if (iid == IID_ID2D1Bitmap || iid == IID_ID2D1Bitmap1) {
            Bitmap *b = bitmap_of((ID2D1Bitmap *)data);
            if (!b) return E_INVALIDARG;
            if (b->dev->dev != r->dev->dev) return D2DERR_UNSUPPORTED_OPERATION;
            if (!props) { pf = b->pf; dx = b->dpix; dy = b->dpiy; }
            return b->tex ? bitmap_wrap(r->dev, b->tex, pf, dx, dy, (Bitmap **)out) : E_INVALIDARG;
        }
        if (iid == IID_IDXGISurface_) {
            void *tex = nullptr;
            if (FAILED(d3d::qi(data, IID_ID3D11Texture2D_, &tex)) || !tex) return E_INVALIDARG;
            void *d = d3d::device_of(tex);
            HRESULT hr = d == r->dev->dev ? bitmap_wrap(r->dev, tex, pf, dx, dy, (Bitmap **)out) : D2DERR_UNSUPPORTED_OPERATION;
            d3d::release(d);
            d3d::release(tex);
            return hr;
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI CreateBitmapBrush(ID2D1Bitmap *b, const D2D1_BITMAP_BRUSH_PROPERTIES *bp, const D2D1_BRUSH_PROPERTIES *p, ID2D1BitmapBrush **out) override
    {
        RTL;
        if (!out) return E_POINTER;
        *out = nullptr;
        D2D1_BITMAP_BRUSH_PROPERTIES d = bp ? *bp : D2D1_BITMAP_BRUSH_PROPERTIES{ 0, 0, 1 };
        if (d.extendModeX > 2 || d.extendModeY > 2 || d.interpolationMode > 1) return E_INVALIDARG;
        Bitmap *bm = bitmap_of(b);
        if (b && !bm) return E_INVALIDARG;
        *out = new BitmapBrush(r->factory, bm, d.extendModeX, d.extendModeY, d.interpolationMode, p);
        return S_OK;
    }
    HRESULT WINAPI CreateSolidColorBrush(const D2D1_COLOR_F *c, const D2D1_BRUSH_PROPERTIES *p, ID2D1SolidColorBrush **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!c) return E_INVALIDARG;
        *out = new SolidBrush(r->factory, *c, p);
        return S_OK;
    }
    HRESULT WINAPI CreateGradientStopCollection(const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 gamma, UINT32 extend, ID2D1GradientStopCollection **out) override
    {
        if (!out) return E_POINTER;
        return create_stops(r->factory, s, n, gamma, extend, (GradientStops **)out);
    }
    HRESULT WINAPI CreateLinearGradientBrush(const D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES *lp, const D2D1_BRUSH_PROPERTIES *p, ID2D1GradientStopCollection *g, ID2D1LinearGradientBrush **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        GradientStops *gs = stops_of(g);
        if (!lp || !gs) return E_INVALIDARG;
        if (gs->factory != r->factory) return D2DERR_WRONG_FACTORY;
        *out = new LinearBrush(r->factory, *lp, p, gs);
        return S_OK;
    }
    HRESULT WINAPI CreateRadialGradientBrush(const D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES *rp, const D2D1_BRUSH_PROPERTIES *p, ID2D1GradientStopCollection *g, ID2D1RadialGradientBrush **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        GradientStops *gs = stops_of(g);
        if (!rp || !gs) return E_INVALIDARG;
        if (gs->factory != r->factory) return D2DERR_WRONG_FACTORY;
        *out = new RadialBrush(r->factory, *rp, p, gs);
        return S_OK;
    }
    HRESULT WINAPI CreateCompatibleRenderTarget(const D2D1_SIZE_F *size, const D2D1_SIZE_U *px, const D2D1_PIXEL_FORMAT *fmt, UINT32 options, tt::IUnknown **out) override
    {
        RTL;
        if (!out) return E_POINTER;
        *out = nullptr;
        return make_compatible_rt(r, size, px, fmt, options, out);
    }
    HRESULT WINAPI CreateLayer(const D2D1_SIZE_F *size, ID2D1Layer **out) override
    {
        if (!out) return E_POINTER;
        *out = new Layer(r->factory, size ? *size : D2D1_SIZE_F{ 0, 0 });
        return S_OK;
    }
    HRESULT WINAPI CreateMesh(tt::IUnknown **out) override
    {
        if (out) *out = nullptr;
        TT_FIXME("d2d1: meshes are not implemented\n");
        return E_NOTIMPL;
    }
    void WINAPI DrawLine(D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    {
        RTL;
        Path p;
        Figure f;
        f.pts = { { p0.x, p0.y }, { p1.x, p1.y } };
        f.segs = { SEG_LINE };
        p.figs.push_back(std::move(f));
        r->stroke_path(p, b, w, s);
    }
    void WINAPI DrawRectangle(const D2D1_RECT_F *rc, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    {
        RTL;
        if (!rc) { r->set_error(E_INVALIDARG); return; }
        Path p;
        path_rect(p, *rc);
        r->stroke_path(p, b, w, s);
    }
    void WINAPI FillRectangle(const D2D1_RECT_F *rc, ID2D1Brush *b) override
    {
        RTL;
        if (!rc) { r->set_error(E_INVALIDARG); return; }
        if (!r->can_draw()) return;
        Params p; void *srv, *samp;
        if (r->setup_brush(b, p, &srv, &samp)) r->fill_rect_params(*rc, p, srv, samp);
    }
    void WINAPI DrawRoundedRectangle(const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    {
        RTL;
        if (!rr) { r->set_error(E_INVALIDARG); return; }
        if (r->draw_shape(*rr, b, fabsf(w), s)) return;
        Path p;
        path_rounded_rect(p, *rr);
        r->stroke_path(p, b, w, s);
    }
    void WINAPI FillRoundedRectangle(const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b) override
    {
        RTL;
        if (!rr) { r->set_error(E_INVALIDARG); return; }
        if (r->draw_shape(*rr, b, -1, nullptr)) return;
        Path p;
        path_rounded_rect(p, *rr);
        p.fill_mode = D2D1_FILL_MODE_WINDING;
        r->fill_path(p, b, r->aa == D2D1_ANTIALIAS_MODE_ALIASED);
    }
    void WINAPI DrawEllipse(const D2D1_ELLIPSE *e, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    {
        RTL;
        if (!e) { r->set_error(E_INVALIDARG); return; }
        if (r->draw_shape(ellipse_rr(*e), b, fabsf(w), s)) return;
        Path p;
        path_ellipse(p, *e);
        r->stroke_path(p, b, w, s);
    }
    void WINAPI FillEllipse(const D2D1_ELLIPSE *e, ID2D1Brush *b) override
    {
        RTL;
        if (!e) { r->set_error(E_INVALIDARG); return; }
        if (r->draw_shape(ellipse_rr(*e), b, -1, nullptr)) return;
        Path p;
        path_ellipse(p, *e);
        p.fill_mode = D2D1_FILL_MODE_WINDING;
        r->fill_path(p, b, r->aa == D2D1_ANTIALIAS_MODE_ALIASED);
    }
    void WINAPI DrawGeometry(ID2D1Geometry *g, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    {
        RTL;
        GeometryImpl *gi = geometry_impl(g);
        if (!gi) { r->set_error(E_INVALIDARG); return; }
        ID2D1Factory *gf = nullptr;
        g->GetFactory(&gf);
        if (gf != r->factory) r->set_error(D2DERR_WRONG_FACTORY);
        else if (!r->can_draw()) {}
        else if (!r->draw_cached(gi, b, true, w, s)) r->stroke_path(geometry_path(gi), b, w, s);
        if (gf) gf->Release();
        geometry_release(gi);
    }
    void WINAPI FillGeometry(ID2D1Geometry *g, ID2D1Brush *b, ID2D1Brush *opacity) override
    {
        RTL;
        GeometryImpl *gi = geometry_impl(g);
        if (!gi) { r->set_error(E_INVALIDARG); return; }
        if (opacity) TT_FIXME("d2d1: FillGeometry with an opacity brush is not implemented (drawn without)\n");
        ID2D1Factory *gf = nullptr;
        g->GetFactory(&gf);
        if (gf != r->factory) r->set_error(D2DERR_WRONG_FACTORY);
        else if (!r->can_draw()) {}
        else if (!r->draw_cached(gi, b, false, 0, nullptr)) r->fill_path(geometry_path(gi), b, r->aa == D2D1_ANTIALIAS_MODE_ALIASED);
        if (gf) gf->Release();
        geometry_release(gi);
    }
    void WINAPI FillMesh(tt::IUnknown *, ID2D1Brush *) override { TT_FIXME("d2d1: FillMesh is not implemented\n"); }
    void WINAPI FillOpacityMask(ID2D1Bitmap *, ID2D1Brush *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_F *) override
    { TT_FIXME("d2d1: FillOpacityMask is not implemented\n"); }
    void WINAPI DrawBitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src) override
    {
        RTL;
        if (interp > 1) { r->set_error(E_INVALIDARG); return; }
        r->draw_bitmap(bmp, dst, opacity, interp == 1, src);
    }
    void WINAPI DrawText(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, UINT32 options, UINT32) override
    { RTL; r->draw_text(s, n, fmt, rect, b, options); }
    void WINAPI DrawTextLayout(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, UINT32 options) override
    { RTL; r->draw_text_layout(origin, layout, b, options); }
    void WINAPI DrawGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b, UINT32) override
    { RTL; r->glyph_run(origin, run, b); }
    void WINAPI SetTransform(const D2D1_MATRIX_3X2_F *m) override { RTL; if (m) r->xf = *m; }
    void WINAPI GetTransform(D2D1_MATRIX_3X2_F *m) override { RTL; if (m) *m = r->xf; }
    void WINAPI SetAntialiasMode(UINT32 m) override { RTL; if (m <= 1) r->aa = m; }
    UINT32 WINAPI GetAntialiasMode() override { return r->aa; }
    void WINAPI SetTextAntialiasMode(UINT32 m) override { RTL; if (m <= 3) r->text_aa = m; }
    UINT32 WINAPI GetTextAntialiasMode() override { return r->text_aa; }
    void WINAPI SetTextRenderingParams(IDWriteRenderingParams *p) override
    { RTL; if (p) p->AddRef(); if (r->params) r->params->Release(); r->params = p; }
    void WINAPI GetTextRenderingParams(IDWriteRenderingParams **p) override
    { RTL; if (!p) return; *p = r->params; if (r->params) r->params->AddRef(); }
    void WINAPI SetTags(D2D1_TAG t1, D2D1_TAG t2) override { RTL; r->tag1 = t1; r->tag2 = t2; }
    void WINAPI GetTags(D2D1_TAG *t1, D2D1_TAG *t2) override { RTL; if (t1) *t1 = r->tag1; if (t2) *t2 = r->tag2; }
    void WINAPI PushLayer(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer) override { RTL; r->push_layer(p, layer); }
    void WINAPI PopLayer() override { RTL; r->pop_layer(); }
    HRESULT WINAPI Flush(D2D1_TAG *t1, D2D1_TAG *t2) override { RTL; return r->flush(t1, t2); }
    void WINAPI SaveDrawingState(ID2D1DrawingStateBlock *b) override
    {
        RTL;
        StateBlock *s = state_block_of(b);
        if (!s) return;
        s->d = { r->aa, r->text_aa, r->tag1, r->tag2, r->xf, r->blend, r->unit };
        s->SetTextRenderingParams(r->params);
    }
    void WINAPI RestoreDrawingState(ID2D1DrawingStateBlock *b) override
    {
        RTL;
        StateBlock *s = state_block_of(b);
        if (!s) return;
        r->aa = s->d.antialiasMode; r->text_aa = s->d.textAntialiasMode; r->tag1 = s->d.tag1; r->tag2 = s->d.tag2;
        r->xf = s->d.transform; r->blend = s->d.primitiveBlend <= 4 ? s->d.primitiveBlend : 0; r->unit = s->d.unitMode;
        SetTextRenderingParams(s->params);
    }
    void WINAPI PushAxisAlignedClip(const D2D1_RECT_F *rc, UINT32 mode) override { RTL; r->push_clip(rc, mode); }
    void WINAPI PopAxisAlignedClip() override { RTL; r->pop_clip(); }
    void WINAPI Clear(const D2D1_COLOR_F *c) override { RTL; r->clear(c); }
    void WINAPI BeginDraw() override { RTL; r->begin_draw(); }
    HRESULT WINAPI EndDraw(D2D1_TAG *t1, D2D1_TAG *t2) override { RTL; return r->end_draw(t1, t2); }
    D2D1_PIXEL_FORMAT *WINAPI GetPixelFormat(D2D1_PIXEL_FORMAT *ret) override { *ret = r->pf; return ret; }
    void WINAPI SetDpi(FLOAT x, FLOAT y) override { RTL; r->set_dpi(x, y); }
    void WINAPI GetDpi(FLOAT *x, FLOAT *y) override { if (x) *x = r->dpix; if (y) *y = r->dpiy; }
    D2D1_SIZE_F *WINAPI GetSize(D2D1_SIZE_F *ret) override { *ret = { r->width() * 96.f / r->dpix, r->height() * 96.f / r->dpiy }; return ret; }
    D2D1_SIZE_U *WINAPI GetPixelSize(D2D1_SIZE_U *ret) override { *ret = { r->width(), r->height() }; return ret; }
    UINT32 WINAPI GetMaximumBitmapSize() override { return MAX_BITMAP; }
    BOOL WINAPI IsSupported(const D2D1_RENDER_TARGET_PROPERTIES *p) override
    {
        if (!p) return FALSE;
        if (p->type == D2D1_RENDER_TARGET_TYPE_SOFTWARE) return FALSE;
        if (p->pixelFormat.format != DXGI_FORMAT_UNKNOWN_ && p->pixelFormat.format != r->pf.format) return FALSE;
        if (p->pixelFormat.alphaMode != D2D1_ALPHA_MODE_UNKNOWN && p->pixelFormat.alphaMode != r->pf.alphaMode) return FALSE;
        if (p->minLevel > 0xa000) return FALSE;
        return TRUE;
    }
};

/* ---- ID2D1DeviceContext ---- */
template <class I> struct DCFront : RTFront<I> {
    using RTFront<I>::r;
    HRESULT WINAPI CreateBitmap1(D2D1_SIZE_U size, const void *data, UINT32 pitch, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) override
    {
        RTL;
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!props) return E_INVALIDARG;
        float dx, dy;
        if (!dpi_pair(props->dpiX, props->dpiY, &dx, &dy, r->dpix)) return E_INVALIDARG;
        return rt_create_bitmap(r, size, data, pitch, props->pixelFormat, dx, dy, props->bitmapOptions, (Bitmap **)out);
    }
    HRESULT WINAPI CreateBitmapFromWicBitmap1(IWICBitmapSource_ *src, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) override
    {
        RTL;
        if (!out) return E_POINTER;
        *out = nullptr;
        float dx = 96, dy = 96;
        if (props && !dpi_pair(props->dpiX, props->dpiY, &dx, &dy, 96)) return E_INVALIDARG;
        return rt_bitmap_from_wic(r, src, props ? &props->pixelFormat : nullptr, dx, dy, props ? props->bitmapOptions : 0, (Bitmap **)out);
    }
    HRESULT WINAPI CreateColorContext(UINT32, const BYTE *, UINT32, ID2D1ColorContext **out) override
    { if (out) *out = nullptr; TT_FIXME("d2d1: colour contexts are not implemented\n"); return E_NOTIMPL; }
    HRESULT WINAPI CreateColorContextFromFilename(const WCHAR *, ID2D1ColorContext **out) override
    { if (out) *out = nullptr; TT_FIXME("d2d1: colour contexts are not implemented\n"); return E_NOTIMPL; }
    HRESULT WINAPI CreateColorContextFromWicColorContext(tt::IUnknown *, ID2D1ColorContext **out) override
    { if (out) *out = nullptr; TT_FIXME("d2d1: colour contexts are not implemented\n"); return E_NOTIMPL; }
    HRESULT WINAPI CreateBitmapFromDxgiSurface(tt::IUnknown *surface, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) override
    {
        RTL;
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!surface) return E_INVALIDARG;
        void *tex = nullptr;
        if (FAILED(d3d::qi(surface, IID_ID3D11Texture2D_, &tex)) || !tex) return E_INVALIDARG;
        void *d = d3d::device_of(tex);
        float dx = r->dpix, dy = r->dpiy;
        HRESULT hr;
        if (d != r->dev->dev) hr = D2DERR_WRONG_RESOURCE_DOMAIN;
        else if (props && !dpi_pair(props->dpiX, props->dpiY, &dx, &dy, r->dpix)) hr = E_INVALIDARG;
        else hr = bitmap_wrap(r->dev, tex, props ? props->pixelFormat : D2D1_PIXEL_FORMAT{ 0, 0 }, dx, dy, (Bitmap **)out);
        if (SUCCEEDED(hr) && props && (props->bitmapOptions & D2D1_BITMAP_OPTIONS_TARGET) && !((Bitmap *)*out)->rtv) {
            ((Bitmap *)*out)->Release(); *out = nullptr; hr = E_INVALIDARG;
        }
        d3d::release(d);
        d3d::release(tex);
        return hr;
    }
    HRESULT WINAPI CreateEffect(const GUID &, tt::IUnknown **out) override
    { if (out) *out = nullptr; TT_FIXME("d2d1: effects are not implemented\n"); return (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */; }
    HRESULT WINAPI CreateGradientStopCollection1(const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 pre, UINT32 post, UINT32 precision, UINT32 extend, UINT32 interp, ID2D1GradientStopCollection1 **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (pre > 2 || post > 2 || precision > 5 || interp > 1) return E_INVALIDARG;
        GradientStops *g;
        HRESULT hr = create_stops(r->factory, s, n, pre == 2 /* SCRGB: linear */ ? D2D1_GAMMA_1_0 : D2D1_GAMMA_2_2, extend, &g);
        if (FAILED(hr)) return hr;
        g->pre = pre; g->post = post; g->precision = precision; g->interp = interp;
        *out = g;
        return S_OK;
    }
    HRESULT WINAPI CreateImageBrush(ID2D1Image *, const D2D1_IMAGE_BRUSH_PROPERTIES *, const D2D1_BRUSH_PROPERTIES *, tt::IUnknown **out) override
    { if (out) *out = nullptr; TT_FIXME("d2d1: image brushes are not implemented\n"); return E_NOTIMPL; }
    HRESULT WINAPI CreateBitmapBrush1(ID2D1Bitmap *b, const D2D1_BITMAP_BRUSH_PROPERTIES1 *bp, const D2D1_BRUSH_PROPERTIES *p, ID2D1BitmapBrush1 **out) override
    {
        RTL;
        if (!out) return E_POINTER;
        *out = nullptr;
        D2D1_BITMAP_BRUSH_PROPERTIES1 d = bp ? *bp : D2D1_BITMAP_BRUSH_PROPERTIES1{ 0, 0, 1 };
        if (d.extendModeX > 2 || d.extendModeY > 2 || d.interpolationMode > 5) return E_INVALIDARG;
        Bitmap *bm = bitmap_of(b);
        if (b && !bm) return E_INVALIDARG;
        *out = new BitmapBrush(r->factory, bm, d.extendModeX, d.extendModeY, d.interpolationMode, p);
        return S_OK;
    }
    HRESULT WINAPI CreateCommandList(tt::IUnknown **out) override
    { if (out) *out = nullptr; TT_FIXME("d2d1: command lists are not implemented\n"); return E_NOTIMPL; }
    BOOL WINAPI IsDxgiFormatSupported(UINT32 f) override
    {
        return f == DXGI_FORMAT_B8G8R8A8_UNORM_ || f == DXGI_FORMAT_R8G8B8A8_UNORM_ || f == DXGI_FORMAT_B8G8R8X8_UNORM_ || f == DXGI_FORMAT_A8_UNORM_ ||
               f == FMT_BGRA8_SRGB || f == FMT_RGBA8_SRGB || f == FMT_RGBA16F;
    }
    BOOL WINAPI IsBufferPrecisionSupported(UINT32 p) override { return p == 1 /* 8BPC_UNORM */ || p == 2 /* 8BPC_UNORM_SRGB */ || p == 4 /* 16BPC_FLOAT */; }
    HRESULT WINAPI GetImageLocalBounds(ID2D1Image *img, D2D1_RECT_F *out) override
    {
        Bitmap *b = bitmap_of(img);
        if (!b || !out) return E_INVALIDARG;
        if (r->unit == D2D1_UNIT_MODE_PIXELS) *out = { 0, 0, (float)b->w, (float)b->h };
        else *out = { 0, 0, b->w * 96.f / b->dpix, b->h * 96.f / b->dpiy };
        return S_OK;
    }
    HRESULT WINAPI GetImageWorldBounds(ID2D1Image *img, D2D1_RECT_F *out) override
    {
        RTL;
        D2D1_RECT_F l;
        HRESULT hr = GetImageLocalBounds(img, &l);
        if (FAILED(hr)) return hr;
        Pt c[4] = { apply(r->xf, { l.left, l.top }), apply(r->xf, { l.right, l.top }), apply(r->xf, { l.left, l.bottom }), apply(r->xf, { l.right, l.bottom }) };
        *out = { INFINITY, INFINITY, -INFINITY, -INFINITY };
        for (Pt q : c) { out->left = fminf(out->left, q.x); out->top = fminf(out->top, q.y); out->right = fmaxf(out->right, q.x); out->bottom = fmaxf(out->bottom, q.y); }
        return S_OK;
    }
    HRESULT WINAPI GetGlyphRunWorldBounds(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, UINT32, D2D1_RECT_F *out) override
    {
        RTL;
        if (!run || !run->fontFace || !out) return E_INVALIDARG;
        PathSink *ps = path_sink_create();
        HRESULT hr = run->fontFace->GetGlyphRunOutline(run->fontEmSize, run->glyphIndices, run->glyphAdvances, run->glyphOffsets,
                                                      run->glyphCount, run->isSideways, run->bidiLevel & 1, path_sink_iface(ps));
        if (SUCCEEDED(hr)) {
            std::vector<Poly> polys;
            flatten(path_sink_path(ps), mul(Mat{ 1, 0, 0, 1, origin.x, origin.y }, r->xf), 0.1f, polys, false);
            poly_bounds(polys, out);
            if (polys.empty()) *out = { origin.x, origin.y, origin.x, origin.y };
        }
        path_sink_release(ps);
        return hr;
    }
    void WINAPI GetDevice(ID2D1Device **d) override { *d = r->dev; r->dev->AddRef(); }
    void WINAPI SetTarget(ID2D1Image *img) override
    {
        RTL;
        if (!img) { r->set_target(nullptr); return; }
        Bitmap *b = bitmap_of(img);
        if (!b) { r->set_error(E_INVALIDARG); return; }
        if (b->dev->dev != r->dev->dev) { r->set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return; }
        if (!b->rtv) { r->set_error((HRESULT)0x88990024 /* D2DERR_INVALID_TARGET */); return; }
        r->set_target(b);
        r->pf = b->pf;
        if (!r->drawing) r->leave();
    }
    void WINAPI GetTarget(ID2D1Image **img) override { RTL; if (!img) return; *img = r->target; if (r->target) r->target->AddRef(); }
    void WINAPI SetRenderingControls(const D2D1_RENDERING_CONTROLS *c) override { RTL; if (c) r->controls = *c; }
    void WINAPI GetRenderingControls(D2D1_RENDERING_CONTROLS *c) override { RTL; if (c) *c = r->controls; }
    void WINAPI SetPrimitiveBlend(UINT32 b) override { RTL; if (b <= 4) r->blend = b; }
    UINT32 WINAPI GetPrimitiveBlend() override { return r->blend; }
    void WINAPI SetUnitMode(UINT32 m) override { RTL; if (m <= 1) r->unit = m; }
    UINT32 WINAPI GetUnitMode() override { return r->unit; }
    void WINAPI DrawGlyphRun1(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *, ID2D1Brush *b, UINT32) override
    { RTL; r->glyph_run(origin, run, b); }
    void WINAPI DrawImage(ID2D1Image *img, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite) override
    {
        RTL;
        Bitmap *b = bitmap_of(img);
        if (!b) { TT_FIXME("d2d1: DrawImage of effects and command lists is not implemented\n"); return; }
        if (composite != 0) TT_FIXME("d2d1: DrawImage composite mode %u is drawn as source-over\n", composite);
        float W = b->w * 96.f / b->dpix, H = b->h * 96.f / b->dpiy;
        D2D1_RECT_F s = rect ? *rect : D2D1_RECT_F{ 0, 0, W, H };
        D2D1_POINT_2F o = offset ? *offset : D2D1_POINT_2F{ 0, 0 };
        D2D1_RECT_F d = { o.x, o.y, o.x + (s.right - s.left), o.y + (s.bottom - s.top) };
        r->draw_bitmap(b, &d, 1, interp != 0, &s);
    }
    void WINAPI DrawGdiMetafile(tt::IUnknown *, const D2D1_POINT_2F *) override { TT_FIXME("d2d1: DrawGdiMetafile is not implemented\n"); }
    void WINAPI DrawBitmap1(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src, const void *persp) override
    {
        RTL;
        if (persp) TT_FIXME("d2d1: DrawBitmap perspective transforms are not implemented\n");
        if (interp > 5) { r->set_error(E_INVALIDARG); return; }
        r->draw_bitmap(bmp, dst, opacity, interp != 0, src);
    }
    void WINAPI PushLayer1(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer) override { RTL; r->push_layer(p, layer); }
    HRESULT WINAPI InvalidateEffectInputRectangle(tt::IUnknown *, UINT32, const D2D1_RECT_F *) override { return E_INVALIDARG; }
    HRESULT WINAPI GetEffectInvalidRectangleCount(tt::IUnknown *, UINT32 *n) override { if (n) *n = 0; return E_INVALIDARG; }
    HRESULT WINAPI GetEffectInvalidRectangles(tt::IUnknown *, D2D1_RECT_F *, UINT32) override { return E_INVALIDARG; }
    HRESULT WINAPI GetEffectRequiredInputRectangles(tt::IUnknown *, const D2D1_RECT_F *, const void *, D2D1_RECT_F *, UINT32) override { return E_INVALIDARG; }
    void WINAPI FillOpacityMask1(ID2D1Bitmap *, ID2D1Brush *, const D2D1_RECT_F *, const D2D1_RECT_F *) override
    { TT_FIXME("d2d1: FillOpacityMask is not implemented\n"); }
};

/* every render target also answers ID2D1DeviceContext, with a tear-off over the same core */
struct DCTearOff final : DCFront<ID2D1DeviceContext> {
    tt::IUnknown *outer;
    LONG refs = 1;
    DCTearOff(RT *core, tt::IUnknown *o) : outer(o) { r = core; outer->AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && (iid == IID_ID2D1DeviceContext)) { AddRef(); *out = this; return S_OK; }
        return outer->QueryInterface(iid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG n = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!n) { outer->Release(); delete this; }
        return (ULONG)n;
    }
};
/* QueryInterface of the render target objects */
template <class T> static HRESULT rt_qi(T *self, RT *core, const GUID &iid, void **out, std::initializer_list<const GUID *> own)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (iid == IID_TT_D2D1RenderTarget) { self->AddRef(); *out = core; return S_OK; }
    bool match = iid == IID_IUnknown || iid == IID_ID2D1Resource_ || iid == IID_ID2D1RenderTarget;
    for (const GUID *g : own) match = match || iid == *g;
    if (match) { self->AddRef(); *out = self; return S_OK; }
    if (iid == IID_ID2D1DeviceContext) { *out = static_cast<ID2D1DeviceContext *>(new DCTearOff(core, self)); return S_OK; }
    return E_NOINTERFACE;
}

struct PlainRTObj final : tt::Com<PlainRTObj, RTFront<ID2D1RenderTarget>> {
    RT core;
    PlainRTObj() { r = &core; core.self = this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return rt_qi(this, &core, iid, out, {}); }
};
struct BitmapRTObj final : tt::Com<BitmapRTObj, RTFront<ID2D1BitmapRenderTarget>> {
    RT core;
    Bitmap *bitmap = nullptr;
    BitmapRTObj() { r = &core; core.self = this; }
    ~BitmapRTObj() { if (bitmap) bitmap->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return rt_qi(this, &core, iid, out, { &IID_ID2D1BitmapRenderTarget }); }
    HRESULT WINAPI GetBitmap(ID2D1Bitmap **b) override
    {
        if (!b) return E_POINTER;
        *b = bitmap;
        bitmap->AddRef();
        return S_OK;
    }
};
struct HwndRTObj final : tt::Com<HwndRTObj, RTFront<ID2D1HwndRenderTarget>> {
    RT core;
    HwndRTObj() { r = &core; core.self = this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return rt_qi(this, &core, iid, out, { &IID_ID2D1HwndRenderTarget }); }
    UINT32 WINAPI CheckWindowState() override
    {
        typedef BOOL (WINAPI *ii_t)(HWND);
        ii_t iconic = (ii_t)tt_builtin_lookup("user32", "IsIconic");
        return (iconic && iconic(core.hwnd)) || core.occluded ? 1 /* D2D1_WINDOW_STATE_OCCLUDED */ : 0;
    }
    HRESULT WINAPI Resize(const D2D1_SIZE_U *size) override
    {
        FLock l(core.factory);
        if (!size) return E_INVALIDARG;
        if (core.drawing) core.leave();
        D2D1_PIXEL_FORMAT pf = core.target ? core.target->pf : core.pf;
        core.set_target(nullptr);
        d3d::release(core.staging);
        core.staging = nullptr;
        D2D1_SIZE_U px = { std::max(size->width, 1u), std::max(size->height, 1u) };
        HRESULT hr = d3d::sc_resize(core.swapchain, px.width, px.height);
        if (FAILED(hr)) return hr;
        Bitmap *b = nullptr;
        if (FAILED(hr = bitmap_create(core.dev, px, nullptr, 0, { pf.format, D2D1_ALPHA_MODE_PREMULTIPLIED }, core.dpix, core.dpiy, D2D1_BITMAP_OPTIONS_TARGET, &b)))
            return hr;
        b->pf = pf;
        core.set_target(b);
        b->Release();
        return S_OK;
    }
    HWND WINAPI GetHwnd() override { return core.hwnd; }
};
struct DCRTObj final : tt::Com<DCRTObj, RTFront<ID2D1DCRenderTarget>> {
    RT core;
    DCRTObj() { r = &core; core.self = this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return rt_qi(this, &core, iid, out, { &IID_ID2D1DCRenderTarget }); }
    HRESULT WINAPI BindDC(HDC dc, const RECT *rc) override;
};
struct ContextObj final : tt::Com<ContextObj, DCFront<ID2D1DeviceContext>> {
    RT core;
    ContextObj() { r = &core; core.self = this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_ID2D1DeviceContext) { AddRef(); *out = static_cast<ID2D1DeviceContext *>(this); return S_OK; }
        return rt_qi(this, &core, iid, out, {});
    }
};

struct BMIH { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter; DWORD biClrUsed, biClrImportant; };
HRESULT WINAPI DCRTObj::BindDC(HDC dc, const RECT *rc)
{
    FLock l(core.factory);
    if (!dc || !rc) return E_INVALIDARG;
    if (core.drawing) return D2DERR_WRONG_STATE;
    LONG w = rc->right - rc->left, h = rc->bottom - rc->top;
    if (w < 0 || h < 0 || w > MAX_BITMAP || h > MAX_BITMAP) return E_INVALIDARG;
    core.hdc = dc;
    core.dc_rect = *rc;
    if ((UINT32)w == core.dib_w && (UINT32)h == core.dib_h && core.memdc) return S_OK;
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef void *(WINAPI *cds_t)(HDC, const BMIH *, UINT, void **, HANDLE, DWORD);
    typedef void *(WINAPI *so_t)(HDC, void *);
    typedef BOOL (WINAPI *do_t)(void *);
    auto so = (so_t)tt_builtin_lookup("gdi32", "SelectObject");
    if (!core.memdc) core.memdc = ((ccdc_t)tt_builtin_lookup("gdi32", "CreateCompatibleDC"))(nullptr);
    if (!core.memdc) return E_FAIL;
    if (core.dib) { so(core.memdc, core.old_bmp); ((do_t)tt_builtin_lookup("gdi32", "DeleteObject"))(core.dib); core.dib = nullptr; }
    core.set_target(nullptr);
    d3d::release(core.staging);
    core.staging = nullptr;
    core.dib_w = core.dib_h = 0;
    if (!w || !h) return S_OK;
    BMIH bi = { sizeof bi, w, -h, 1, 32, 0, 0, 0, 0, 0, 0 };
    void *bits = nullptr;
    core.dib = ((cds_t)tt_builtin_lookup("gdi32", "CreateDIBSection"))(core.memdc, &bi, 0, &bits, nullptr, 0);
    if (!core.dib || !bits) return E_OUTOFMEMORY;
    core.old_bmp = so(core.memdc, core.dib);
    core.bits = (BYTE *)bits;
    Bitmap *b = nullptr;
    HRESULT hr = bitmap_create(core.dev, { (UINT32)w, (UINT32)h }, nullptr, 0, core.pf, core.dpix, core.dpiy, D2D1_BITMAP_OPTIONS_TARGET, &b);
    if (FAILED(hr)) return hr;
    core.set_target(b);
    b->Release();
    core.dib_w = w; core.dib_h = h;
    return S_OK;
}

static void rt_setup(RT &c, Factory *f, Device *d, RTKind k, float dx, float dy)
{
    c.factory = f; f->AddRef();
    c.dev = d;   /* adopts the reference */
    c.kind = k;
    c.dpix = dx; c.dpiy = dy;
}
static HRESULT make_compatible_rt(RT *parent, const D2D1_SIZE_F *size, const D2D1_SIZE_U *px, const D2D1_PIXEL_FORMAT *fmt, UINT32 options, tt::IUnknown **out)
{
    if (options > 1) return E_INVALIDARG;
    D2D1_PIXEL_FORMAT pf = fmt ? *fmt : D2D1_PIXEL_FORMAT{ 0, 0 };
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = parent->pf.format == DXGI_FORMAT_B8G8R8X8_UNORM_ ? DXGI_FORMAT_B8G8R8A8_UNORM_ : parent->pf.format;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    if (!format_ok(pf) || pf.format == DXGI_FORMAT_A8_UNORM_) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    float dx = parent->dpix, dy = parent->dpiy;
    D2D1_SIZE_U s;
    if (px && px->width && px->height) {
        s = *px;
        if (size && size->width > 0 && size->height > 0) { dx = px->width * 96.f / size->width; dy = px->height * 96.f / size->height; }
    } else if (size) s = { (UINT32)ceilf(size->width * dx / 96), (UINT32)ceilf(size->height * dy / 96) };
    else s = { parent->width(), parent->height() };
    if (!s.width) s.width = 1;
    if (!s.height) s.height = 1;
    Bitmap *b = nullptr;
    HRESULT hr = bitmap_create(parent->dev, s, nullptr, 0, pf, dx, dy, D2D1_BITMAP_OPTIONS_TARGET, &b);
    if (FAILED(hr)) return hr;
    auto *o = new BitmapRTObj();
    parent->dev->AddRef();
    rt_setup(o->core, parent->factory, parent->dev, RT_BITMAP, dx, dy);
    o->core.pf = pf;
    o->core.set_target(b);
    o->bitmap = b;   /* adopts */
    *out = static_cast<ID2D1BitmapRenderTarget *>(o);
    return S_OK;
}
static bool rt_props(const D2D1_RENDER_TARGET_PROPERTIES *p, float *dx, float *dy)
{
    if (p->type > 2 || p->usage > 3) return false;
    return dpi_pair(p->dpiX, p->dpiY, dx, dy, (float)system_dpi());
}

HRESULT WINAPI Factory::CreateDxgiSurfaceRenderTarget(tt::IUnknown *surface, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out)
{
    FLock l(this);
    if (!out) return E_POINTER;
    *out = nullptr;
    float dx, dy;
    if (!surface || !p || !rt_props(p, &dx, &dy)) return E_INVALIDARG;
    void *tex = nullptr;
    if (FAILED(d3d::qi(surface, IID_ID3D11Texture2D_, &tex)) || !tex) return E_INVALIDARG;
    void *dd = d3d::device_of(tex);
    Device *dev = nullptr;
    HRESULT hr = make_device(this, dd, false, &dev);
    d3d::release(dd);
    Bitmap *b = nullptr;
    if (SUCCEEDED(hr)) hr = bitmap_wrap(dev, tex, p->pixelFormat, dx, dy, &b);
    d3d::release(tex);
    if (SUCCEEDED(hr) && !b->rtv) { b->Release(); b = nullptr; hr = E_INVALIDARG; }
    if (FAILED(hr)) { if (dev) dev->Release(); return hr; }
    auto *o = new PlainRTObj();
    rt_setup(o->core, this, dev, RT_DXGI, dx, dy);
    o->core.pf = b->pf;
    o->core.set_target(b);
    b->Release();
    *out = o;
    return S_OK;
}
HRESULT WINAPI Factory::CreateHwndRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, const D2D1_HWND_RENDER_TARGET_PROPERTIES *hp, ID2D1HwndRenderTarget **out)
{
    FLock l(this);
    if (!out) return E_POINTER;
    *out = nullptr;
    float dx, dy;
    if (!p || !hp || !rt_props(p, &dx, &dy)) return E_INVALIDARG;
    typedef BOOL (WINAPI *iw_t)(HWND);
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    if (!hp->hwnd || !((iw_t)tt_builtin_lookup("user32", "IsWindow"))(hp->hwnd)) return (HRESULT)0x80070578;   /* ERROR_INVALID_WINDOW_HANDLE */
    D2D1_PIXEL_FORMAT pf = p->pixelFormat;
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = DXGI_FORMAT_B8G8R8A8_UNORM_;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = D2D1_ALPHA_MODE_IGNORE;
    if ((pf.format != DXGI_FORMAT_B8G8R8A8_UNORM_ && pf.format != DXGI_FORMAT_R8G8B8A8_UNORM_) || !format_ok(pf)) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    D2D1_SIZE_U size = hp->pixelSize;
    if (!size.width || !size.height) {
        RECT rc = {};
        ((gcr_t)tt_builtin_lookup("user32", "GetClientRect"))(hp->hwnd, &rc);
        size = { (UINT32)std::max<LONG>(rc.right - rc.left, 0), (UINT32)std::max<LONG>(rc.bottom - rc.top, 0) };
    }
    Device *dev = nullptr;
    HRESULT hr = shared_device(&dev);
    if (FAILED(hr)) return hr;
    void *d3dev = dev->dev;
    d3d::addref(d3dev);
    void *dxgidev = nullptr, *adapter = nullptr, *dxgif = nullptr, *sc = nullptr, *tex = nullptr;
    if (SUCCEEDED(hr)) hr = d3d::qi(d3dev, IID_IDXGIDevice_, &dxgidev);
    if (SUCCEEDED(hr)) hr = d3d::dxgi_adapter(dxgidev, &adapter);
    if (SUCCEEDED(hr)) hr = d3d::dxgi_parent(adapter, IID_IDXGIFactory_, &dxgif);
    if (SUCCEEDED(hr)) {
        d3d::SWAP_CHAIN_DESC sd = { std::max(size.width, 1u), std::max(size.height, 1u), 0, 0, pf.format, 0, 0, 1, 0, 0x20 /* RENDER_TARGET_OUTPUT */, 2,
                                    hp->hwnd, TRUE, 4 /* FLIP_DISCARD */, 0 };
        hr = d3d::dxgi_create_swapchain(dxgif, d3dev, &sd, &sc);
    }
    /* D2D draws into its own texture, copied to the back buffer at EndDraw: the contents stay
     * between frames (D2D1_PRESENT_OPTIONS_RETAIN_CONTENTS, partial WM_PAINT updates) and the
     * application never holds a swap chain buffer that would make ResizeBuffers fail */
    Bitmap *b = nullptr;
    if (SUCCEEDED(hr)) hr = bitmap_create(dev, { std::max(size.width, 1u), std::max(size.height, 1u) }, nullptr, 0,
                                          { pf.format, D2D1_ALPHA_MODE_PREMULTIPLIED }, dx, dy, D2D1_BITMAP_OPTIONS_TARGET, &b);
    d3d::release(tex); d3d::release(dxgif); d3d::release(adapter); d3d::release(dxgidev); d3d::release(d3dev);
    if (FAILED(hr)) { d3d::release(sc); if (dev) dev->Release(); return hr; }
    b->pf = pf;
    auto *o = new HwndRTObj();
    rt_setup(o->core, this, dev, RT_HWND, dx, dy);
    o->core.pf = pf;
    o->core.hwnd = hp->hwnd;
    o->core.swapchain = sc;
    o->core.present = hp->presentOptions;
    o->core.set_target(b);
    b->Release();
    *out = o;
    return S_OK;
}
HRESULT WINAPI Factory::CreateDCRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1DCRenderTarget **out)
{
    FLock l(this);
    if (!out) return E_POINTER;
    *out = nullptr;
    float dx, dy;
    if (!p || !rt_props(p, &dx, &dy)) return E_INVALIDARG;
    D2D1_PIXEL_FORMAT pf = p->pixelFormat;
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = DXGI_FORMAT_B8G8R8A8_UNORM_;
    if (pf.format != DXGI_FORMAT_B8G8R8A8_UNORM_ || (pf.alphaMode != D2D1_ALPHA_MODE_PREMULTIPLIED && pf.alphaMode != D2D1_ALPHA_MODE_IGNORE))
        return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    Device *dev = nullptr;
    HRESULT hr = shared_device(&dev);
    if (FAILED(hr)) return hr;
    auto *o = new DCRTObj();
    rt_setup(o->core, this, dev, RT_DC, dx, dy);
    o->core.pf = pf;
    *out = o;
    return S_OK;
}
HRESULT WINAPI Factory::CreateWicBitmapRenderTarget(IWICBitmap_ *bmp, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out)
{
    FLock l(this);
    if (!out) return E_POINTER;
    *out = nullptr;
    float dx, dy;
    if (!bmp || !p || !rt_props(p, &dx, &dy)) return E_INVALIDARG;
    GUID fmt;
    UINT w = 0, h = 0;
    HRESULT hr = bmp->GetPixelFormat(&fmt);
    if (SUCCEEDED(hr)) hr = bmp->GetSize(&w, &h);
    if (FAILED(hr)) return hr;
    D2D1_PIXEL_FORMAT pf = p->pixelFormat;
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = DXGI_FORMAT_B8G8R8A8_UNORM_;
    bool pbgra = fmt == GUID_WICPixelFormat32bppPBGRA, bgr = fmt == GUID_WICPixelFormat32bppBGR;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = bgr ? D2D1_ALPHA_MODE_IGNORE : D2D1_ALPHA_MODE_PREMULTIPLIED;
    if (pf.format != DXGI_FORMAT_B8G8R8A8_UNORM_ || !(pbgra || bgr) || !format_ok(pf) || (bgr && pf.alphaMode != D2D1_ALPHA_MODE_IGNORE))
        return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    Device *dev = nullptr;
    if (FAILED(hr = shared_device(&dev))) return hr;
    Bitmap *b = nullptr;
    hr = bitmap_create(dev, { w, h }, nullptr, 0, pf, dx, dy, D2D1_BITMAP_OPTIONS_TARGET, &b);
    if (FAILED(hr)) { dev->Release(); return hr; }
    auto *o = new PlainRTObj();
    rt_setup(o->core, this, dev, RT_WIC, dx, dy);
    o->core.pf = pf;
    o->core.wic = bmp;
    bmp->AddRef();
    o->core.set_target(b);
    b->Release();
    *out = o;
    return S_OK;
}
HRESULT WINAPI Device::CreateDeviceContext(UINT32 options, ID2D1DeviceContext **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (options > 1) return E_INVALIDARG;
    auto *o = new ContextObj();
    AddRef();
    rt_setup(o->core, factory, this, RT_CONTEXT, 96, 96);
    *out = o;
    return S_OK;
}
HRESULT WINAPI Factory::CreateDevice(tt::IUnknown *dxgi_device, ID2D1Device **out)
{
    FLock l(this);
    if (!out) return E_POINTER;
    *out = nullptr;
    void *d = nullptr;
    if (!dxgi_device || FAILED(d3d::qi(dxgi_device, IID_ID3D11Device_, &d)) || !d) return E_INVALIDARG;
    Device *dev = nullptr;
    HRESULT hr = make_device(this, d, false, &dev);
    d3d::release(d);
    if (SUCCEEDED(hr)) *out = dev;
    return hr;
}

} // namespace d2d
using namespace d2d;

/* ---- exports ---- */
static WINAPI HRESULT tt_D2D1CreateFactory(UINT32 type, const GUID *iid, const D2D1_FACTORY_OPTIONS *opts, void **out)
{
    (void)opts;
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!iid || type > D2D1_FACTORY_TYPE_MULTI_THREADED) return E_INVALIDARG;
    auto *f = new Factory(type == D2D1_FACTORY_TYPE_MULTI_THREADED);
    HRESULT hr = f->QueryInterface(*iid, out);
    f->Release();
    return hr;
}
static WINAPI HRESULT tt_D2D1CreateDevice(tt::IUnknown *dxgi_device, const D2D1_CREATION_PROPERTIES *props, ID2D1Device **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!dxgi_device) return E_INVALIDARG;
    if (props && props->threadingMode > 1) return E_INVALIDARG;
    auto *f = new Factory(props && props->threadingMode == 1);
    HRESULT hr = f->CreateDevice(dxgi_device, out);
    f->Release();
    return hr;
}
static WINAPI HRESULT tt_D2D1CreateDeviceContext(tt::IUnknown *surface, const D2D1_CREATION_PROPERTIES *props, ID2D1DeviceContext **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!surface) return E_INVALIDARG;
    tt::IUnknown *dxgidev = nullptr;
    HRESULT hr = d3d::surface_device(surface, IID_IDXGIDevice_, (void **)&dxgidev);
    if (FAILED(hr) || !dxgidev) return FAILED(hr) ? hr : E_INVALIDARG;
    ID2D1Device *dev = nullptr;
    hr = tt_D2D1CreateDevice(dxgidev, props, &dev);
    dxgidev->Release();
    if (FAILED(hr)) return hr;
    ID2D1DeviceContext *ctx = nullptr;
    hr = dev->CreateDeviceContext(props ? props->options : 0, &ctx);
    dev->Release();
    if (FAILED(hr)) return hr;
    ID2D1Bitmap1 *b = nullptr;
    hr = ctx->CreateBitmapFromDxgiSurface(surface, nullptr, &b);
    if (FAILED(hr)) { ctx->Release(); return hr; }
    ctx->SetTarget(b);
    b->Release();
    *out = ctx;
    return S_OK;
}
static WINAPI void tt_D2D1MakeRotateMatrix(FLOAT angle, D2D1_POINT_2F c, D2D1_MATRIX_3X2_F *m)
{
    float a = angle * 3.14159265358979f / 180, s = sinf(a), co = cosf(a);
    *m = { co, s, -s, co, c.x - c.x * co + c.y * s, c.y - c.x * s - c.y * co };
}
static WINAPI void tt_D2D1MakeSkewMatrix(FLOAT ax, FLOAT ay, D2D1_POINT_2F c, D2D1_MATRIX_3X2_F *m)
{
    float tx = tanf(ax * 3.14159265358979f / 180), ty = tanf(ay * 3.14159265358979f / 180);
    *m = { 1, ty, tx, 1, -c.y * tx, -c.x * ty };
}
static WINAPI BOOL tt_D2D1IsMatrixInvertible(const D2D1_MATRIX_3X2_F *m) { Mat i; return m && invert(*m, &i); }
static WINAPI BOOL tt_D2D1InvertMatrix(D2D1_MATRIX_3X2_F *m)
{
    Mat i;
    if (!m || !invert(*m, &i)) return FALSE;
    *m = i;
    return TRUE;
}
static WINAPI void tt_D2D1SinCos(FLOAT a, FLOAT *s, FLOAT *c) { if (s) *s = sinf(a); if (c) *c = cosf(a); }
static WINAPI FLOAT tt_D2D1Tan(FLOAT a) { return tanf(a); }
static WINAPI FLOAT tt_D2D1Vec3Length(FLOAT x, FLOAT y, FLOAT z) { return sqrtf(x * x + y * y + z * z); }
static WINAPI FLOAT tt_D2D1ComputeMaximumScaleFactor(const D2D1_MATRIX_3X2_F *m) { return m ? max_scale(*m) : 0; }
static WINAPI D2D1_COLOR_F tt_D2D1ConvertColorSpace(UINT32 src, UINT32 dst, const D2D1_COLOR_F *c)
{
    /* D2D1_COLOR_SPACE_SRGB 1, SCRGB 2 (linear) */
    if (!c || src < 1 || src > 2 || dst < 1 || dst > 2) return { 0, 0, 0, 0 };
    D2D1_COLOR_F r = *c;
    if (src == dst) return r;
    float *ch[3] = { &r.r, &r.g, &r.b };
    for (float *v : ch) *v = src == 1 ? srgb_to_linear(*v) : linear_to_srgb(fminf(fmaxf(*v, 0.f), 1.f));
    return r;
}

TT_EXPORTS("d2d1", d2d1, TT_X(D2D1CreateFactory), TT_X(D2D1CreateDevice), TT_X(D2D1CreateDeviceContext), TT_X(D2D1MakeRotateMatrix),
    TT_X(D2D1MakeSkewMatrix), TT_X(D2D1IsMatrixInvertible), TT_X(D2D1InvertMatrix), TT_X(D2D1SinCos), TT_X(D2D1Tan), TT_X(D2D1Vec3Length),
    TT_X(D2D1ComputeMaximumScaleFactor), TT_X(D2D1ConvertColorSpace))
