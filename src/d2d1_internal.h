/* d2d1_internal.h: declarations shared by d2d1.cpp and d2d1_target.cpp (see d2d1.cpp) */
#pragma once

#include "d2d1.h"
#include "d2d1_shaders.h"
#include "wic.h"
#include "user.h"
#include <algorithm>
#include <list>
#include <memory>
#include <new>
#include <type_traits>
#include <unordered_map>
#include <pthread.h>
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"


namespace d2d {

/* Fallible growable array for large guest-sized buffers (returns false on OOM instead of aborting under -fno-exceptions). */
template <class T> struct FallibleVec {
    static_assert(std::is_trivially_copyable_v<T>);
    T *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
    FallibleVec() = default;
    ~FallibleVec() { free(p_); }
    FallibleVec(const FallibleVec &) = delete;
    FallibleVec &operator=(const FallibleVec &) = delete;
    FallibleVec(FallibleVec &&o) noexcept : p_(o.p_), n_(o.n_), cap_(o.cap_) { o.p_ = nullptr; o.n_ = o.cap_ = 0; }
    FallibleVec &operator=(FallibleVec &&o) noexcept
    {
        if (this != &o) { free(p_); p_ = o.p_; n_ = o.n_; cap_ = o.cap_; o.p_ = nullptr; o.n_ = o.cap_ = 0; }
        return *this;
    }
    void swap(FallibleVec &o) noexcept { std::swap(p_, o.p_); std::swap(n_, o.n_); std::swap(cap_, o.cap_); }
    T *data() { return p_; }
    const T *data() const { return p_; }
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
    T *begin() { return p_; }
    T *end() { return p_ + n_; }
    const T *begin() const { return p_; }
    const T *end() const { return p_ + n_; }
    T &operator[](size_t i) { return p_[i]; }
    const T &operator[](size_t i) const { return p_[i]; }
    T &back() { return p_[n_ - 1]; }
    const T &back() const { return p_[n_ - 1]; }
    void clear() { n_ = 0; }
    void shrink_to(size_t n) { if (n < n_) n_ = n; }
    bool reserve(size_t need)
    {
        if (need <= cap_) return true;
        size_t c = need;
        if (cap_ && cap_ <= SIZE_MAX / 2 && cap_ * 2 > c) c = cap_ * 2;
        size_t bytes = 0;
        void *q = tt::checked_mul(c, sizeof(T), &bytes) ? realloc(p_, bytes) : nullptr;
        if (!q && c > need && tt::checked_mul(need, sizeof(T), &bytes)) { c = need; q = realloc(p_, bytes); }
        if (!q) return false;
        p_ = static_cast<T *>(q);
        cap_ = c;
        return true;
    }
    bool resize(size_t n) { if (!reserve(n)) return false; n_ = n; return true; }
    bool resize_zero(size_t n)
    {
        if (!reserve(n)) return false;
        if (n > n_) memset(p_ + n_, 0, (n - n_) * sizeof(T));
        n_ = n;
        return true;
    }
    bool push_back(const T &v)
    {
        size_t need = 0;
        if (!tt::checked_add(n_, (size_t)1, &need) || !reserve(need)) return false;
        p_[n_++] = v;
        return true;
    }
    bool append(const T *src, size_t k)
    {
        if (!k) return true;
        size_t need = 0;
        if (!tt::checked_add(n_, k, &need) || !reserve(need)) return false;
        memcpy(p_ + n_, src, k * sizeof(T));
        n_ = need;
        return true;
    }
    bool assign(const T *src, size_t k)
    {
        if (!reserve(k)) return false;
        if (k) memcpy(p_, src, k * sizeof(T));
        n_ = k;
        return true;
    }
    bool copy_from(const FallibleVec &o) { if (this == &o) return true; return assign(o.p_, o.n_); }
};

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
TT_GUID(IID_ID2D1CommandSink, 0x54d7898a, 0xa061, 0x40a7, 0xbe, 0xc7, 0xe4, 0x65, 0xbc, 0xba, 0x2c, 0x4f);
TT_GUID(IID_ID2D1CommandSink1, 0x9eb767fd, 0x4269, 0x4467, 0xb8, 0xc2, 0xeb, 0x30, 0xcb, 0x30, 0x57, 0x43);
TT_GUID(IID_ID2D1CommandSink2, 0x3bab440e, 0x417e, 0x47df, 0xa2, 0xe2, 0xbc, 0x0b, 0xe6, 0xa0, 0x09, 0x16);
TT_GUID(IID_ID2D1CommandSink3, 0x18079135, 0x4cf3, 0x4868, 0xbc, 0x8e, 0x06, 0x06, 0x7e, 0x6d, 0x24, 0x2d);
TT_GUID(IID_ID2D1CommandSink4, 0xc78a6519, 0x40d6, 0x4218, 0xb2, 0xde, 0xbe, 0xee, 0xb7, 0x44, 0xbb, 0x3e);
TT_GUID(IID_ID2D1CommandList, 0xb4f34a19, 0x2383, 0x4d76, 0x94, 0xf6, 0xec, 0x34, 0x36, 0x57, 0xc3, 0xdc);
TT_GUID(IID_ID2D1ImageBrush, 0xfe9e984d, 0x3f95, 0x407c, 0xb5, 0xdb, 0xcb, 0x94, 0xd4, 0xe8, 0xf8, 0x7c);
TT_GUID(IID_ID2D1ColorContext, 0x1c4820bb, 0x5771, 0x4518, 0xa5, 0x81, 0x2f, 0xe4, 0xdd, 0x0e, 0xc6, 0x57);
TT_GUID(IID_ID2D1Factory2, 0x94f81a73, 0x9212, 0x4376, 0x9c, 0x58, 0xb1, 0x6a, 0x3a, 0x0d, 0x39, 0x92);
TT_GUID(IID_ID2D1Device1, 0xd21768e1, 0x23a4, 0x4823, 0xa1, 0x4b, 0x7c, 0x3e, 0xba, 0x85, 0xd6, 0x58);
TT_GUID(IID_ID2D1DeviceContext1, 0xd37f57e4, 0x6908, 0x459f, 0xa1, 0x99, 0xe7, 0x2f, 0x24, 0xf7, 0x99, 0x87);
/* d2d1_3.h */
TT_GUID(IID_ID2D1Factory3, 0x0869759f, 0x4f00, 0x413f, 0xb0, 0x3e, 0x2b, 0xda, 0x45, 0x40, 0x4d, 0x0f);
TT_GUID(IID_ID2D1Factory4, 0xbd4ec2d2, 0x0662, 0x4bee, 0xba, 0x8e, 0x6f, 0x29, 0xf0, 0x32, 0xe0, 0x96);
TT_GUID(IID_ID2D1Factory5, 0xc4349994, 0x838e, 0x4b0f, 0x8c, 0xab, 0x44, 0x99, 0x7d, 0x9e, 0xea, 0xcc);
TT_GUID(IID_ID2D1Factory6, 0xf9976f46, 0xf642, 0x44c1, 0x97, 0xca, 0xda, 0x32, 0xea, 0x2a, 0x26, 0x35);
TT_GUID(IID_ID2D1Factory7, 0xbdc2bdd3, 0xb96c, 0x4de6, 0xbd, 0xf7, 0x99, 0xd4, 0x74, 0x54, 0x54, 0xde);
TT_GUID(IID_ID2D1Factory8, 0x677c9311, 0xf36d, 0x4b1f, 0xae, 0x86, 0x86, 0xd1, 0x22, 0x3f, 0xfd, 0x3a);
TT_GUID(IID_ID2D1Device2, 0xa44472e1, 0x8dfb, 0x4e60, 0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b);
TT_GUID(IID_ID2D1Device3, 0x852f2087, 0x802c, 0x4037, 0xab, 0x60, 0xff, 0x2e, 0x7e, 0xe6, 0xfc, 0x01);
TT_GUID(IID_ID2D1Device4, 0xd7bdb159, 0x5683, 0x4a46, 0xbc, 0x9c, 0x72, 0xdc, 0x72, 0x0b, 0x85, 0x8b);
TT_GUID(IID_ID2D1Device5, 0xd55ba0a4, 0x6405, 0x4694, 0xae, 0xf5, 0x08, 0xee, 0x1a, 0x43, 0x58, 0xb4);
TT_GUID(IID_ID2D1Device6, 0x7bfef914, 0x2d75, 0x4bad, 0xbe, 0x87, 0xe1, 0x8d, 0xdb, 0x07, 0x7b, 0x6d);
TT_GUID(IID_ID2D1Device7, 0xf07c8968, 0xdd4e, 0x4ba6, 0x9c, 0xbd, 0xeb, 0x6d, 0x37, 0x52, 0xdc, 0xbb);
TT_GUID(IID_ID2D1DeviceContext2, 0x394ea6a3, 0x0c34, 0x4321, 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7);
TT_GUID(IID_ID2D1DeviceContext3, 0x235a7496, 0x8351, 0x414c, 0xbc, 0xd4, 0x66, 0x72, 0xab, 0x2d, 0x8e, 0x00);
TT_GUID(IID_ID2D1DeviceContext4, 0x8c427831, 0x3d90, 0x4476, 0xb6, 0x47, 0xc4, 0xfa, 0xe3, 0x49, 0xe4, 0xdb);
TT_GUID(IID_ID2D1DeviceContext5, 0x7836d248, 0x68cc, 0x4df6, 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7);
TT_GUID(IID_ID2D1DeviceContext6, 0x985f7e37, 0x4ed0, 0x4a19, 0x98, 0xa3, 0x15, 0xb0, 0xed, 0xfd, 0xe3, 0x06);
TT_GUID(IID_ID2D1DeviceContext7, 0xec891cf7, 0x9b69, 0x4851, 0x9d, 0xef, 0x4e, 0x09, 0x15, 0x77, 0x1e, 0x62);
TT_GUID(IID_ID2D1ColorContext1, 0x1ab42875, 0xc57f, 0x4be9, 0xbd, 0x85, 0x9c, 0xd7, 0x8d, 0x6f, 0x55, 0xee);
TT_GUID(IID_ID2D1SvgGlyphStyle, 0xaf671749, 0xd241, 0x4db8, 0x8e, 0x41, 0xdc, 0xc2, 0xe5, 0xc1, 0xa4, 0x38);
TT_GUID(IID_ID2D1GradientMesh, 0xf292e401, 0xc050, 0x4cde, 0x83, 0xd7, 0x04, 0x96, 0x2d, 0x3b, 0x23, 0xc2);
TT_GUID(IID_ID2D1GdiMetafile, 0x2f543dc3, 0xcfc1, 0x4211, 0x86, 0x4f, 0xcf, 0xd9, 0x1c, 0x6f, 0x33, 0x95);
TT_GUID(IID_ID2D1GdiMetafile1, 0x2e69f9e8, 0xdd3f, 0x4bf9, 0x95, 0xba, 0xc0, 0x4f, 0x49, 0xd7, 0x88, 0xdf);
TT_GUID(IID_ID2D1GdiMetafileSink, 0x82237326, 0x8111, 0x4f7c, 0xbc, 0xf4, 0xb5, 0xc1, 0x17, 0x55, 0x64, 0xfe);
TT_GUID(IID_ID2D1GdiMetafileSink1, 0xfd0ecb6b, 0x91e6, 0x411e, 0x86, 0x55, 0x39, 0x5e, 0x76, 0x0f, 0x91, 0xb4);
TT_GUID(IID_ID2D1PrintControl, 0x2c1d867d, 0xc290, 0x41c8, 0xae, 0x7e, 0x34, 0xa9, 0x87, 0x02, 0xe9, 0xa5);
TT_GUID(IID_ID2D1GeometryRealization, 0xa16907d7, 0xbc02, 0x4801, 0x99, 0xe8, 0x8c, 0xf7, 0xf4, 0x85, 0xf7, 0x74);
TT_GUID(IID_ID3D11Device_, 0xdb6f6ddb, 0xac77, 0x4e88, 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40);
TT_GUID(IID_ID3D11Device1_, 0xa04bfb29, 0x08ef, 0x43d6, 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86);
TT_GUID(IID_ID3D11DeviceContext1_, 0xbb2c6faa, 0xb5fb, 0x4082, 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1);
TT_GUID(IID_ID3D11Texture2D_, 0x6f15aaf2, 0xd208, 0x4e89, 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c);
TT_GUID(IID_IDXGISurface_, 0xcafcb56c, 0x6ac3, 0x4889, 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec);
TT_GUID(IID_IDXGISurface1_, 0x4ae63092, 0x6327, 0x4c1b, 0x80, 0xae, 0xbf, 0xe1, 0x2e, 0xa3, 0x2b, 0x86);
TT_GUID(IID_IDXGISurface2_, 0xaba496dd, 0xb617, 0x4cb8, 0xa8, 0x66, 0xbc, 0x44, 0xd7, 0xeb, 0x1f, 0xa2);
TT_GUID(IID_IDXGIDevice_, 0x54ec77fa, 0x1377, 0x44e6, 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c);
TT_GUID(IID_IDXGIFactory_, 0x7b7166ec, 0x21c7, 0x44ae, 0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69);
TT_GUID(IID_IDWriteFactory_, 0xb859ee5a, 0xd838, 0x4b5b, 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48);
TT_GUID(IID_IDWriteTextRenderer_, 0xef8a8135, 0x5cc6, 0x45fe, 0x88, 0x25, 0xc5, 0xa0, 0x72, 0x4e, 0xb8, 0x19);
TT_GUID(IID_IDWriteTextRenderer1_, 0xd3e0e934, 0x22a0, 0x427e, 0xaa, 0xe4, 0x7d, 0x95, 0x74, 0xb5, 0x9d, 0xb1);
TT_GUID(IID_IDWritePixelSnapping_, 0xeaf3a2da, 0xecf4, 0x4d24, 0xb6, 0x44, 0xb3, 0x4f, 0x68, 0x42, 0x02, 0x4b);

/* ---- Direct3D 11 and DXGI by vtable slot (d3d11.h/dxgi.h order, checked against the SDK headers) ---- */
namespace d3d {
template <class R, class... A> inline R call(void *obj, int slot, A... a)
{
    void *fn = nullptr;
    if (!obj || slot < 0 || !tt_peek_com_slot(obj, (size_t)slot, &fn, false)) {
        if constexpr (std::is_void_v<R>) return;
        else if constexpr (std::is_same_v<R, HRESULT>) return E_POINTER;
        else return R{};
    }
    typedef R (WINAPI *fn_t)(void *, A...);
    tt::AppCall app;
    return ((fn_t)fn)(obj, a...);
}
inline ULONG release(void *p);
inline void rel_unwind(void *p);
inline void addref(void *p)
{
    void *fn = nullptr;
    if (!p || !tt_peek_com_slot(p, 1, &fn, false)) return;
    tt::AppCall app;
    ((ULONG (WINAPI *)(void *))fn)(p);
}
inline HRESULT qi(void *p, const GUID &iid, void **out)
{
    *out = nullptr;
    void *fn = nullptr;
    if (!p || !tt_peek_com_slot(p, 0, &fn, false)) return E_POINTER;
    tt::AppCall app;
    return ((HRESULT (WINAPI *)(void *, const GUID &, void **))fn)(p, iid, out);
}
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
/* what the opacity shader adds: the second brush's constants, texture and sampler */
inline void ps_opacity(void *c, void *cb, void *srv, void *samp)
{ call<void>(c, 16, (UINT)1, (UINT)1, &cb); call<void>(c, 8, (UINT)3, (UINT)1, &srv); call<void>(c, 10, (UINT)1, (UINT)1, &samp); }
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
struct ID2D1ColorContext : ID2D1Resource {
    virtual UINT32 WINAPI GetColorSpace() = 0;
    virtual UINT32 WINAPI GetProfileSize() = 0;
    virtual HRESULT WINAPI GetProfile(BYTE *profile, UINT32 n) = 0;
};
struct ID2D1ColorContext1 : ID2D1ColorContext {
    virtual UINT32 WINAPI GetColorContextType() = 0;
    virtual UINT32 WINAPI GetDXGIColorSpace() = 0;
    virtual HRESULT WINAPI GetSimpleColorProfile(D2D1_SIMPLE_COLOR_PROFILE *p) = 0;
};
/* called on the application's object */
struct IWICColorContext_ : tt::IUnknown {
    virtual HRESULT WINAPI InitializeFromFilename(const WCHAR *name) = 0;
    virtual HRESULT WINAPI InitializeFromMemory(const BYTE *d, UINT n) = 0;
    virtual HRESULT WINAPI InitializeFromExifColorSpace(UINT v) = 0;
    virtual HRESULT WINAPI GetType(DWORD *t) = 0;   /* WICColorContextType: nothing, profile, EXIF colour space */
    virtual HRESULT WINAPI GetProfileBytes(UINT n, BYTE *buf, UINT *actual) = 0;
    virtual HRESULT WINAPI GetExifColorSpace(UINT *v) = 0;
};
struct ID2D1ImageBrush : ID2D1Brush {
    virtual void WINAPI SetImage(ID2D1Image *img) = 0;
    virtual void WINAPI SetExtendModeX(UINT32 m) = 0;
    virtual void WINAPI SetExtendModeY(UINT32 m) = 0;
    virtual void WINAPI SetInterpolationMode(UINT32 m) = 0;
    virtual void WINAPI SetSourceRectangle(const D2D1_RECT_F *r) = 0;
    virtual void WINAPI GetImage(ID2D1Image **img) = 0;
    virtual UINT32 WINAPI GetExtendModeX() = 0;
    virtual UINT32 WINAPI GetExtendModeY() = 0;
    virtual UINT32 WINAPI GetInterpolationMode() = 0;
    virtual void WINAPI GetSourceRectangle(D2D1_RECT_F *r) = 0;
};
struct ID2D1BitmapBrush1 : ID2D1BitmapBrush {
    virtual void WINAPI SetInterpolationMode1(UINT32 m) = 0;
    virtual UINT32 WINAPI GetInterpolationMode1() = 0;
};
struct ID2D1Layer : ID2D1Resource {
    virtual D2D1_SIZE_F *WINAPI GetSize(D2D1_SIZE_F *ret) = 0;
};
/* implemented by applications (ID2D1CommandList::Stream) and by Titania's players */
struct ID2D1CommandSink : tt::IUnknown {
    virtual HRESULT WINAPI BeginDraw() = 0;
    virtual HRESULT WINAPI EndDraw() = 0;
    virtual HRESULT WINAPI SetAntialiasMode(UINT32 m) = 0;
    virtual HRESULT WINAPI SetTags(D2D1_TAG t1, D2D1_TAG t2) = 0;
    virtual HRESULT WINAPI SetTextAntialiasMode(UINT32 m) = 0;
    virtual HRESULT WINAPI SetTextRenderingParams(IDWriteRenderingParams *p) = 0;
    virtual HRESULT WINAPI SetTransform(const D2D1_MATRIX_3X2_F *m) = 0;
    virtual HRESULT WINAPI SetPrimitiveBlend(UINT32 b) = 0;
    virtual HRESULT WINAPI SetUnitMode(UINT32 m) = 0;
    virtual HRESULT WINAPI Clear(const D2D1_COLOR_F *c) = 0;
    virtual HRESULT WINAPI DrawGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, ID2D1Brush *b, UINT32 measuring) = 0;
    virtual HRESULT WINAPI DrawLine(D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) = 0;
    virtual HRESULT WINAPI DrawGeometry(ID2D1Geometry *g, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) = 0;
    virtual HRESULT WINAPI DrawRectangle(const D2D1_RECT_F *r, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) = 0;
    virtual HRESULT WINAPI DrawBitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src, const D2D1_MATRIX_4X4_F *persp) = 0;
    virtual HRESULT WINAPI DrawImage(ID2D1Image *img, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite) = 0;
    virtual HRESULT WINAPI DrawGdiMetafile(tt::IUnknown *mf, const D2D1_POINT_2F *offset) = 0;
    virtual HRESULT WINAPI FillMesh(tt::IUnknown *mesh, ID2D1Brush *b) = 0;
    virtual HRESULT WINAPI FillOpacityMask(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) = 0;
    virtual HRESULT WINAPI FillGeometry(ID2D1Geometry *g, ID2D1Brush *b, ID2D1Brush *opacity) = 0;
    virtual HRESULT WINAPI FillRectangle(const D2D1_RECT_F *r, ID2D1Brush *b) = 0;
    virtual HRESULT WINAPI PushAxisAlignedClip(const D2D1_RECT_F *r, UINT32 aa) = 0;
    virtual HRESULT WINAPI PushLayer(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer) = 0;
    virtual HRESULT WINAPI PopAxisAlignedClip() = 0;
    virtual HRESULT WINAPI PopLayer() = 0;
};
struct ID2D1CommandSink1 : ID2D1CommandSink { virtual HRESULT WINAPI SetPrimitiveBlend1(UINT32 b) = 0; };   /* MIN and ADD */
struct ID2D1CommandSink2 : ID2D1CommandSink1 {
    virtual HRESULT WINAPI DrawInk(tt::IUnknown *ink, ID2D1Brush *b, tt::IUnknown *style) = 0;
    virtual HRESULT WINAPI DrawGradientMesh(tt::IUnknown *mesh) = 0;
    virtual HRESULT WINAPI DrawGdiMetafile1(tt::IUnknown *mf, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) = 0;
};
struct ID2D1CommandSink3 : ID2D1CommandSink2 {
    virtual HRESULT WINAPI DrawSpriteBatch(tt::IUnknown *batch, UINT32 start, UINT32 n, ID2D1Bitmap *bmp, UINT32 interp, UINT32 options) = 0;
};
struct ID2D1CommandSink4 : ID2D1CommandSink3 { virtual HRESULT WINAPI SetPrimitiveBlend2(UINT32 b) = 0; };   /* MAX */
struct ID2D1CommandList : ID2D1Image {
    virtual HRESULT WINAPI Stream(ID2D1CommandSink *sink) = 0;
    virtual HRESULT WINAPI Close() = 0;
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
    virtual HRESULT WINAPI CreateColorContextFromWicColorContext(IWICColorContext_ *wic, ID2D1ColorContext **out) = 0;
    virtual HRESULT WINAPI CreateBitmapFromDxgiSurface(tt::IUnknown *surface, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) = 0;
    virtual HRESULT WINAPI CreateEffect(const GUID &clsid, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateGradientStopCollection1(const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 pre, UINT32 post, UINT32 precision, UINT32 extend, UINT32 interp, ID2D1GradientStopCollection1 **out) = 0;
    virtual HRESULT WINAPI CreateImageBrush(ID2D1Image *img, const D2D1_IMAGE_BRUSH_PROPERTIES *ip, const D2D1_BRUSH_PROPERTIES *p, ID2D1ImageBrush **out) = 0;
    virtual HRESULT WINAPI CreateBitmapBrush1(ID2D1Bitmap *b, const D2D1_BITMAP_BRUSH_PROPERTIES1 *bp, const D2D1_BRUSH_PROPERTIES *p, ID2D1BitmapBrush1 **out) = 0;
    virtual HRESULT WINAPI CreateCommandList(ID2D1CommandList **out) = 0;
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
    virtual void WINAPI DrawBitmap1(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src, const D2D1_MATRIX_4X4_F *perspective) = 0;
    virtual void WINAPI PushLayer1(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer) = 0;
    virtual HRESULT WINAPI InvalidateEffectInputRectangle(tt::IUnknown *e, UINT32 i, const D2D1_RECT_F *r) = 0;
    virtual HRESULT WINAPI GetEffectInvalidRectangleCount(tt::IUnknown *e, UINT32 *n) = 0;
    virtual HRESULT WINAPI GetEffectInvalidRectangles(tt::IUnknown *e, D2D1_RECT_F *r, UINT32 n) = 0;
    virtual HRESULT WINAPI GetEffectRequiredInputRectangles(tt::IUnknown *e, const D2D1_RECT_F *r, const void *desc, D2D1_RECT_F *in, UINT32 n) = 0;
    virtual void WINAPI FillOpacityMask1(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) = 0;
};
struct ID2D1GeometryRealization : ID2D1Resource {};
struct ID2D1DeviceContext1 : ID2D1DeviceContext {
    virtual HRESULT WINAPI CreateFilledGeometryRealization(ID2D1Geometry *g, FLOAT tolerance, ID2D1GeometryRealization **out) = 0;
    virtual HRESULT WINAPI CreateStrokedGeometryRealization(ID2D1Geometry *g, FLOAT tolerance, FLOAT w, ID2D1StrokeStyle *s, ID2D1GeometryRealization **out) = 0;
    virtual void WINAPI DrawGeometryRealization(ID2D1GeometryRealization *gr, ID2D1Brush *b) = 0;
};
/* ink, sprite batches and WIC image sources (d2d1_3.h, SDK slot order; src/d2d1_ink.cpp) */
struct D2D1_INK_POINT { FLOAT x, y, radius; };
struct D2D1_INK_BEZIER_SEGMENT { D2D1_INK_POINT point1, point2, point3; };
struct D2D1_INK_STYLE_PROPERTIES { UINT32 nibShape; D2D1_MATRIX_3X2_F nibTransform; };
static_assert(sizeof(D2D1_INK_BEZIER_SEGMENT) == 36 && sizeof(D2D1_INK_STYLE_PROPERTIES) == 28);
struct ID2D1InkStyle : ID2D1Resource {
    virtual void WINAPI SetNibTransform(const D2D1_MATRIX_3X2_F *m) = 0;
    virtual void WINAPI GetNibTransform(D2D1_MATRIX_3X2_F *m) = 0;
    virtual void WINAPI SetNibShape(UINT32 shape) = 0;
    virtual UINT32 WINAPI GetNibShape() = 0;
};
struct ID2D1Ink : ID2D1Resource {
    virtual void WINAPI SetStartPoint(const D2D1_INK_POINT *p) = 0;
    virtual D2D1_INK_POINT *WINAPI GetStartPoint(D2D1_INK_POINT *ret) = 0;
    virtual HRESULT WINAPI AddSegments(const D2D1_INK_BEZIER_SEGMENT *s, UINT32 n) = 0;
    virtual HRESULT WINAPI RemoveSegmentsAtEnd(UINT32 n) = 0;
    virtual HRESULT WINAPI SetSegments(UINT32 start, const D2D1_INK_BEZIER_SEGMENT *s, UINT32 n) = 0;
    virtual HRESULT WINAPI SetSegmentAtEnd(const D2D1_INK_BEZIER_SEGMENT *s) = 0;
    virtual UINT32 WINAPI GetSegmentCount() = 0;
    virtual HRESULT WINAPI GetSegments(UINT32 start, D2D1_INK_BEZIER_SEGMENT *s, UINT32 n) = 0;
    virtual HRESULT WINAPI StreamAsGeometry(ID2D1InkStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) = 0;
    virtual HRESULT WINAPI GetBounds(ID2D1InkStyle *style, const D2D1_MATRIX_3X2_F *xf, D2D1_RECT_F *r) = 0;
};
struct ID2D1ImageSource : ID2D1Image {
    virtual HRESULT WINAPI OfferResources() = 0;
    virtual HRESULT WINAPI TryReclaimResources(BOOL *discarded) = 0;
};
struct ID2D1ImageSourceFromWic : ID2D1ImageSource {
    virtual HRESULT WINAPI EnsureCached(const D2D1_RECT_U *r) = 0;
    virtual HRESULT WINAPI TrimCache(const D2D1_RECT_U *keep) = 0;
    virtual void WINAPI GetSource(IWICBitmapSource_ **src) = 0;
};
struct D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES { UINT32 orientation; FLOAT scaleX, scaleY; UINT32 interpolationMode, options; };
static_assert(sizeof(D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES) == 20);
struct ID2D1TransformedImageSource : ID2D1Image {
    virtual void WINAPI GetSource(ID2D1ImageSource **src) = 0;
    virtual void WINAPI GetProperties(D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES *p) = 0;
};
struct ID2D1SpriteBatch : ID2D1Resource {
    virtual HRESULT WINAPI AddSprites(UINT32 n, const D2D1_RECT_F *dst, const D2D1_RECT_U *src, const D2D1_COLOR_F *colors, const D2D1_MATRIX_3X2_F *xfs,
                                      UINT32 dst_stride, UINT32 src_stride, UINT32 color_stride, UINT32 xf_stride) = 0;
    virtual HRESULT WINAPI SetSprites(UINT32 start, UINT32 n, const D2D1_RECT_F *dst, const D2D1_RECT_U *src, const D2D1_COLOR_F *colors,
                                      const D2D1_MATRIX_3X2_F *xfs, UINT32 dst_stride, UINT32 src_stride, UINT32 color_stride, UINT32 xf_stride) = 0;
    virtual HRESULT WINAPI GetSprites(UINT32 start, UINT32 n, D2D1_RECT_F *dst, D2D1_RECT_U *src, D2D1_COLOR_F *colors, D2D1_MATRIX_3X2_F *xfs) = 0;
    virtual UINT32 WINAPI GetSpriteCount() = 0;
    virtual void WINAPI Clear() = 0;
};
/* d2d1_3.h (SDK slot order). Interfaces of objects Titania does not make yet (gradient meshes, lookup tables) and
 * of those it does but only passes on (ink, image sources, sprite batches, DXGI surfaces, SVG documents in src/d2d1_svg.cpp) are tt::IUnknown here. */
struct ID2D1DeviceContext2 : ID2D1DeviceContext1 {
    virtual HRESULT WINAPI CreateInk(const void *start, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateInkStyle(const void *props, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateGradientMesh(const void *patches, UINT32 n, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateImageSourceFromWic(IWICBitmapSource_ *src, UINT32 options, UINT32 alpha, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateLookupTable3D(UINT32 precision, const UINT32 *extents, const BYTE *data, UINT32 n, const UINT32 *strides, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateImageSourceFromDxgi(tt::IUnknown **surfaces, UINT32 n, UINT32 space, UINT32 options, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI GetGradientMeshWorldBounds(tt::IUnknown *mesh, D2D1_RECT_F *r) = 0;
    virtual void WINAPI DrawInk(tt::IUnknown *ink, ID2D1Brush *b, tt::IUnknown *style) = 0;
    virtual void WINAPI DrawGradientMesh(tt::IUnknown *mesh) = 0;
    virtual void WINAPI DrawGdiMetafile1(tt::IUnknown *mf, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) = 0;
    virtual HRESULT WINAPI CreateTransformedImageSource(tt::IUnknown *src, const void *props, tt::IUnknown **out) = 0;
};
struct ID2D1DeviceContext3 : ID2D1DeviceContext2 {
    virtual HRESULT WINAPI CreateSpriteBatch(tt::IUnknown **out) = 0;
    virtual void WINAPI DrawSpriteBatch(tt::IUnknown *batch, UINT32 start, UINT32 n, ID2D1Bitmap *bmp, UINT32 interp, UINT32 options) = 0;
};
struct ID2D1DeviceContext4 : ID2D1DeviceContext3 {
    virtual HRESULT WINAPI CreateSvgGlyphStyle(tt::IUnknown **out) = 0;
    virtual void WINAPI DrawText2(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b,
                                  tt::IUnknown *svg_style, UINT32 palette, UINT32 options, UINT32 measuring) = 0;
    virtual void WINAPI DrawTextLayout2(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, tt::IUnknown *svg_style, UINT32 palette, UINT32 options) = 0;
    virtual void WINAPI DrawColorBitmapGlyphRun(UINT32 format, D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, UINT32 measuring, UINT32 snap) = 0;
    virtual void WINAPI DrawSvgGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b, tt::IUnknown *svg_style, UINT32 palette, UINT32 measuring) = 0;
    virtual HRESULT WINAPI GetColorBitmapGlyphImage(UINT32 format, D2D1_POINT_2F origin, IDWriteFontFace *face, FLOAT em, UINT16 glyph, BOOL sideways,
                                                    const D2D1_MATRIX_3X2_F *world, FLOAT dpix, FLOAT dpiy, D2D1_MATRIX_3X2_F *glyph_xf, ID2D1Image **out) = 0;
    virtual HRESULT WINAPI GetSvgGlyphImage(D2D1_POINT_2F origin, IDWriteFontFace *face, FLOAT em, UINT16 glyph, BOOL sideways, const D2D1_MATRIX_3X2_F *world,
                                            ID2D1Brush *b, tt::IUnknown *svg_style, UINT32 palette, D2D1_MATRIX_3X2_F *glyph_xf, ID2D1CommandList **out) = 0;
};
struct ID2D1DeviceContext5 : ID2D1DeviceContext4 {
    virtual HRESULT WINAPI CreateSvgDocument(tt::IUnknown *xml, D2D1_SIZE_F viewport, tt::IUnknown **out) = 0;
    virtual void WINAPI DrawSvgDocument(tt::IUnknown *doc) = 0;
    virtual HRESULT WINAPI CreateColorContextFromDxgiColorSpace(UINT32 space, ID2D1ColorContext1 **out) = 0;
    virtual HRESULT WINAPI CreateColorContextFromSimpleColorProfile(const D2D1_SIMPLE_COLOR_PROFILE *p, ID2D1ColorContext1 **out) = 0;
};
struct ID2D1SvgGlyphStyle : ID2D1Resource {
    virtual HRESULT WINAPI SetFill(ID2D1Brush *brush) = 0;
    virtual void WINAPI GetFill(ID2D1Brush **brush) = 0;
    virtual HRESULT WINAPI SetStroke(ID2D1Brush *brush, FLOAT stroke_width, const FLOAT *dashes, UINT32 dashes_count, FLOAT dash_offset) = 0;
    virtual UINT32 WINAPI GetStrokeDashesCount() = 0;
    virtual void WINAPI GetStroke(ID2D1Brush **brush, FLOAT *stroke_width, FLOAT *dashes, UINT32 dashes_count, FLOAT *dash_offset) = 0;
};
struct ID2D1GradientMesh : ID2D1Resource {
    virtual UINT32 WINAPI GetPatchCount() = 0;
    virtual HRESULT WINAPI GetPatches(UINT32 start_index, D2D1_GRADIENT_MESH_PATCH *patches, UINT32 patches_count) = 0;
};
struct ID2D1GdiMetafileSink : tt::IUnknown {
    virtual HRESULT WINAPI ProcessRecord(DWORD record_type, const void *record_data, DWORD record_data_size) = 0;
};
struct ID2D1GdiMetafileSink1 : ID2D1GdiMetafileSink {
    virtual HRESULT WINAPI ProcessRecord1(DWORD record_type, const void *record_data, DWORD record_data_size, UINT32 flags) = 0;
};
struct ID2D1GdiMetafile : ID2D1Resource {
    virtual HRESULT WINAPI Stream(ID2D1GdiMetafileSink *sink) = 0;
    virtual HRESULT WINAPI GetBounds(D2D1_RECT_F *bounds) = 0;
};
struct ID2D1GdiMetafile1 : ID2D1GdiMetafile {
    virtual HRESULT WINAPI GetDpi(FLOAT *dpi_x, FLOAT *dpi_y) = 0;
    virtual HRESULT WINAPI GetSourceBounds(D2D1_RECT_F *bounds) = 0;
};
struct ID2D1PrintControl : tt::IUnknown {
    virtual HRESULT WINAPI AddPage(ID2D1CommandList *command_list, D2D1_SIZE_F page_size, tt::IUnknown *ticket_stream, D2D1_TAG *tag1, D2D1_TAG *tag2) = 0;
    virtual HRESULT WINAPI Close() = 0;
};
struct ID2D1DeviceContext6 : ID2D1DeviceContext5 {
    virtual void WINAPI BlendImage(ID2D1Image *img, UINT32 mode, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp) = 0;
};
struct ID2D1DeviceContext7 : ID2D1DeviceContext6 {
    virtual UINT32 WINAPI GetPaintFeatureLevel() = 0;
    virtual void WINAPI DrawPaintGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *brush, UINT32 palette_index, UINT32 measuring_mode) = 0;
    virtual void WINAPI DrawGlyphRunWithColorSupport(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc,
                                                     ID2D1Brush *brush, tt::IUnknown *svg_style, UINT32 palette_index, UINT32 measuring_mode, UINT32 snap_option) = 0;
};
struct ID2D1Device : ID2D1Resource {
    virtual HRESULT WINAPI CreateDeviceContext(UINT32 options, ID2D1DeviceContext **out) = 0;
    virtual HRESULT WINAPI CreatePrintControl(tt::IUnknown *wic, tt::IUnknown *target, const void *props, tt::IUnknown **out) = 0;
    virtual void WINAPI SetMaximumTextureMemory(UINT64 n) = 0;
    virtual UINT64 WINAPI GetMaximumTextureMemory() = 0;
    virtual void WINAPI ClearResources(UINT32 ms) = 0;
};
struct ID2D1Device1 : ID2D1Device {
    virtual UINT32 WINAPI GetRenderingPriority() = 0;
    virtual void WINAPI SetRenderingPriority(UINT32 p) = 0;
    virtual HRESULT WINAPI CreateDeviceContext1(UINT32 options, ID2D1DeviceContext1 **out) = 0;
};
struct ID2D1Device2 : ID2D1Device1 {
    virtual HRESULT WINAPI CreateDeviceContext2(UINT32 options, ID2D1DeviceContext2 **out) = 0;
    virtual void WINAPI FlushDeviceContexts(ID2D1Bitmap *b) = 0;
    virtual HRESULT WINAPI GetDxgiDevice(tt::IUnknown **out) = 0;
};
struct ID2D1Device3 : ID2D1Device2 { virtual HRESULT WINAPI CreateDeviceContext3(UINT32 options, ID2D1DeviceContext3 **out) = 0; };
struct ID2D1Device4 : ID2D1Device3 {
    virtual HRESULT WINAPI CreateDeviceContext4(UINT32 options, ID2D1DeviceContext4 **out) = 0;
    virtual void WINAPI SetMaximumColorGlyphCacheMemory(UINT64 n) = 0;
    virtual UINT64 WINAPI GetMaximumColorGlyphCacheMemory() = 0;
};
struct ID2D1Device5 : ID2D1Device4 { virtual HRESULT WINAPI CreateDeviceContext5(UINT32 options, ID2D1DeviceContext5 **out) = 0; };
struct ID2D1Device6 : ID2D1Device5 { virtual HRESULT WINAPI CreateDeviceContext6(UINT32 options, ID2D1DeviceContext6 **out) = 0; };
struct ID2D1Device7 : ID2D1Device6 { virtual HRESULT WINAPI CreateDeviceContext7(UINT32 options, ID2D1DeviceContext7 **out) = 0; };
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

void custom_effects_destroy(void *p);
struct ID2D1Factory2 : ID2D1Factory1 { virtual HRESULT WINAPI CreateDevice1(tt::IUnknown *dxgi_device, ID2D1Device1 **out) = 0; };
struct ID2D1Factory3 : ID2D1Factory2 { virtual HRESULT WINAPI CreateDevice2(tt::IUnknown *dxgi_device, ID2D1Device2 **out) = 0; };
struct ID2D1Factory4 : ID2D1Factory3 { virtual HRESULT WINAPI CreateDevice3(tt::IUnknown *dxgi_device, ID2D1Device3 **out) = 0; };
struct ID2D1Factory5 : ID2D1Factory4 { virtual HRESULT WINAPI CreateDevice4(tt::IUnknown *dxgi_device, ID2D1Device4 **out) = 0; };
struct ID2D1Factory6 : ID2D1Factory5 { virtual HRESULT WINAPI CreateDevice5(tt::IUnknown *dxgi_device, ID2D1Device5 **out) = 0; };
struct ID2D1Factory7 : ID2D1Factory6 { virtual HRESULT WINAPI CreateDevice6(tt::IUnknown *dxgi_device, ID2D1Device6 **out) = 0; };
struct ID2D1Factory8 : ID2D1Factory7 { virtual HRESULT WINAPI CreateDevice7(tt::IUnknown *dxgi_device, ID2D1Device7 **out) = 0; };
struct InternalD3dSlot;
struct Factory final : tt::Com<Factory, ID2D1Factory8> {
    LONG own_refs_ = 1;
    bool mt;
    pthread_mutex_t lock;
    InternalD3dSlot *d3d_slot = nullptr;   /* refcounted shared internal D3D11 device of HWND/DC/WIC targets */
    struct Device *idev = nullptr;   /* Direct2D's device on it, shared by all those targets (not a reference) */
    std::vector<tt::IUnknown *> effect_props;   /* what GetEffectProperties returned */
    void *custom_effects = nullptr;  /* registered custom effects (src/d2d1_effect.cpp) */
    /* FLock levels the lock's owner holds, and the font faces of emptied glyph atlases (application objects): those are
     * released once the outermost FLock has unlocked */
    uint32_t flock_depth = 0;
    Factory *prev_flock = nullptr;
    std::vector<std::pair<uint32_t, Factory *>> nested_prev;
    std::vector<tt::IUnknown *> dropped_faces;
    explicit Factory(bool multi) : mt(multi)
    {
        pthread_mutexattr_t a;
        pthread_mutexattr_init(&a);
        pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&lock, &a);
        pthread_mutexattr_destroy(&a);
    }
    ~Factory();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI ReloadSystemMetrics() override { return S_OK; }
    void WINAPI GetDesktopDpi(FLOAT *x, FLOAT *y) override;
    HRESULT WINAPI CreateRectangleGeometry(const D2D1_RECT_F *r, ID2D1RectangleGeometry **out) override
    { if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER; if (!r || !tt_mem_readable(r, sizeof(*r))) return E_INVALIDARG; *out = nullptr; D2D1_RECT_F v; memcpy(&v, r, sizeof v); return create_rect_geometry(this, v, out); }
    HRESULT WINAPI CreateRoundedRectangleGeometry(const D2D1_ROUNDED_RECT *r, ID2D1RoundedRectangleGeometry **out) override
    { if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER; if (!r || !tt_mem_readable(r, sizeof(*r))) return E_INVALIDARG; *out = nullptr; D2D1_ROUNDED_RECT v; memcpy(&v, r, sizeof v); return create_rounded_rect_geometry(this, v, out); }
    HRESULT WINAPI CreateEllipseGeometry(const D2D1_ELLIPSE *e, ID2D1EllipseGeometry **out) override
    { if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER; if (!e || !tt_mem_readable(e, sizeof(*e))) return E_INVALIDARG; *out = nullptr; D2D1_ELLIPSE v; memcpy(&v, e, sizeof v); return create_ellipse_geometry(this, v, out); }
    HRESULT WINAPI CreateGeometryGroup(UINT32 fill, ID2D1Geometry **g, UINT32 n, ID2D1GeometryGroup **out) override
    { if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER; if (n && !g) return E_INVALIDARG; *out = nullptr; return create_geometry_group(this, fill, g, n, out); }
    HRESULT WINAPI CreateTransformedGeometry(ID2D1Geometry *g, const D2D1_MATRIX_3X2_F *m, ID2D1TransformedGeometry **out) override
    { if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER; if (!g || !m || !tt_mem_readable(m, sizeof(*m))) return E_INVALIDARG; *out = nullptr; D2D1_MATRIX_3X2_F v; memcpy(&v, m, sizeof v); return create_transformed_geometry(this, g, v, out); }
    HRESULT WINAPI CreatePathGeometry(ID2D1PathGeometry **out) override
    { if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER; *out = nullptr; return create_path_geometry(this, (ID2D1PathGeometry1 **)out); }
    HRESULT WINAPI CreateStrokeStyle(const D2D1_STROKE_STYLE_PROPERTIES *p, const FLOAT *dashes, UINT32 n, ID2D1StrokeStyle **out) override
    {
        if (!out) return E_POINTER;
        if (!p) return E_INVALIDARG;
        *out = nullptr;
        D2D1_STROKE_STYLE_PROPERTIES1 p1 = { p->startCap, p->endCap, p->dashCap, p->lineJoin, p->miterLimit, p->dashStyle, p->dashOffset, 0 };
        return create_stroke_style(this, p1, dashes, n, (ID2D1StrokeStyle1 **)out);
    }
    HRESULT WINAPI CreateDrawingStateBlock(const D2D1_DRAWING_STATE_DESCRIPTION *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock **out) override;
    HRESULT WINAPI CreateWicBitmapRenderTarget(IWICBitmap_ *bmp, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out) override;
    HRESULT WINAPI CreateHwndRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, const D2D1_HWND_RENDER_TARGET_PROPERTIES *hp, ID2D1HwndRenderTarget **out) override;
    HRESULT WINAPI CreateDxgiSurfaceRenderTarget(tt::IUnknown *surface, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out) override;
    HRESULT WINAPI CreateDCRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1DCRenderTarget **out) override;
    HRESULT WINAPI CreateDevice(tt::IUnknown *dxgi_device, ID2D1Device **out) override { return CreateDevice1(dxgi_device, (ID2D1Device1 **)out); }
    HRESULT WINAPI CreateDevice1(tt::IUnknown *dxgi_device, ID2D1Device1 **out) override;
    /* every version makes the same device, which is all of them */
    HRESULT WINAPI CreateDevice2(tt::IUnknown *d, ID2D1Device2 **out) override { return CreateDevice1(d, (ID2D1Device1 **)out); }
    HRESULT WINAPI CreateDevice3(tt::IUnknown *d, ID2D1Device3 **out) override { return CreateDevice1(d, (ID2D1Device1 **)out); }
    HRESULT WINAPI CreateDevice4(tt::IUnknown *d, ID2D1Device4 **out) override { return CreateDevice1(d, (ID2D1Device1 **)out); }
    HRESULT WINAPI CreateDevice5(tt::IUnknown *d, ID2D1Device5 **out) override { return CreateDevice1(d, (ID2D1Device1 **)out); }
    HRESULT WINAPI CreateDevice6(tt::IUnknown *d, ID2D1Device6 **out) override { return CreateDevice1(d, (ID2D1Device1 **)out); }
    HRESULT WINAPI CreateDevice7(tt::IUnknown *d, ID2D1Device7 **out) override { return CreateDevice1(d, (ID2D1Device1 **)out); }
    HRESULT WINAPI CreateStrokeStyle1(const D2D1_STROKE_STYLE_PROPERTIES1 *p, const FLOAT *dashes, UINT32 n, ID2D1StrokeStyle1 **out) override
    { if (!out) return E_POINTER; if (!p) return E_INVALIDARG; *out = nullptr; return create_stroke_style(this, *p, dashes, n, out); }
    HRESULT WINAPI CreatePathGeometry1(ID2D1PathGeometry1 **out) override { if (!out) return E_POINTER; return create_path_geometry(this, out); }
    HRESULT WINAPI CreateDrawingStateBlock1(const D2D1_DRAWING_STATE_DESCRIPTION1 *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock1 **out) override;
    HRESULT WINAPI CreateGdiMetafile(tt::IUnknown *stream, tt::IUnknown **out) override;
    HRESULT WINAPI RegisterEffectFromStream(const GUID &clsid, tt::IUnknown *xml, const void *b, UINT32 n, void *factory) override;
    HRESULT WINAPI RegisterEffectFromString(const GUID &clsid, const WCHAR *xml, const void *b, UINT32 n, void *factory) override;
    HRESULT WINAPI UnregisterEffect(const GUID &clsid) override;
    HRESULT WINAPI GetRegisteredEffects(GUID *effects, UINT32 n, UINT32 *returned, UINT32 *registered) override;   /* src/d2d1_effect.cpp */
    HRESULT WINAPI GetEffectProperties(const GUID &clsid, tt::IUnknown **props) override;
    HRESULT internal_device(void **out);
    HRESULT shared_device(struct Device **out);
};
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static void __attribute__((noinline, cold)) release_dropped_faces(std::vector<tt::IUnknown *> &src);
/* WINAPI noinline slow-path helpers: ms_abi preserves XMM6-15 and returns `at` by value in EAX so callers never take
 * a local stack address (&at), avoiding -fstack-protector-strong __stack_chk_fail@PLT and 10 BB0 XMM6-15 spills.
 * Lock acquisition/release and tt_unwind_locks push/pop run atomically under tt::NoStop (no mutex leak on TerminateThread). */
static unsigned WINAPI __attribute__((noinline)) flock_enter_ms(Factory *f, uintptr_t fp)
{
    unsigned at_out = 0xFFFFFFFFu;
    auto publish = [&]() {
        Factory *prev = t_flock_factory.get();
        if (f->flock_depth == 0) {
            f->prev_flock = prev;
            if (!f->nested_prev.empty()) f->nested_prev.clear();
        } else if (__builtin_expect(prev != f, 0)) {
            if (tt::try_vec_grow(f->nested_prev, f->nested_prev.size() + 1))
                f->nested_prev.push_back({ f->flock_depth, prev });
        }
        f->flock_depth++;
        t_flock_factory.set(f);
        unsigned n = tt_unwind_locks.n;
        at_out = n;
        if (n < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) {
            tt_unwind_locks.e[n] = { fp, f,
                [](void *p) {
                    if (p) {
                        Factory *ff = (Factory *)p;
                        std::vector<tt::IUnknown *> v;
                        if (!--ff->flock_depth) {
                            if (t_flock_factory.get() == ff) t_flock_factory.set(ff->prev_flock);
                            ff->prev_flock = nullptr;
                            if (!tt_unwind_ending && !ff->nested_prev.empty()) ff->nested_prev.clear();
                            if (!tt_unwind_ending && !ff->dropped_faces.empty()) v.swap(ff->dropped_faces);
                        } else if (!tt_unwind_ending && !ff->nested_prev.empty() && ff->nested_prev.back().first == ff->flock_depth) {
                            t_flock_factory.set(ff->nested_prev.back().second);
                            ff->nested_prev.pop_back();
                        }
                        pthread_mutex_unlock(&ff->lock);
                        if (!v.empty()) release_dropped_faces(v);
                    }
                }, ++tt_unwind_seq };
            tt_unwind_locks.n = n + 1;
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    };
    {
        tt::NoStop ns;
        if (!pthread_mutex_trylock(&f->lock)) { publish(); return at_out; }
    }
    tt::may_end();
    tt::NoStop ns;
    tt_mutex_lock_blocked(&f->lock);
    publish();
    return at_out;
}
/* Release drained guest font-face refs under UnwindUndo so an SEH unwind neither leaks the vector nor drops remaining refs. */
struct FaceDrain {
    std::vector<tt::IUnknown *> v;
    size_t i = 0;
};
static void face_drain_run(void *p)
{
    auto *dr = static_cast<FaceDrain *>(p);
    if (dr->i < dr->v.size()) {
        tt::UnwindUndo u(dr, face_drain_run);
        while (dr->i < dr->v.size()) {
            tt::IUnknown *f = dr->v[dr->i++];
            tt::com_release_safe(f);
        }
        u.end();
    }
    delete dr;
}
static void __attribute__((noinline, cold)) release_dropped_faces(std::vector<tt::IUnknown *> &src)
{
    auto *d = new (std::nothrow) FaceDrain();
    if (!d) {
        for (size_t i = 0; i < src.size(); i++) tt::com_release_safe(src[i]);
        std::vector<tt::IUnknown *>().swap(src);
        return;
    }
    d->v.swap(src);
    face_drain_run(d);
}
static void WINAPI __attribute__((noinline)) flock_leave_ms(Factory *f, unsigned at)
{
    std::vector<tt::IUnknown *> v;
    {
        tt::NoStop ns;
        if (!--f->flock_depth) {
            t_flock_factory.set(f->prev_flock);
            f->prev_flock = nullptr;
            if (!f->nested_prev.empty()) f->nested_prev.clear();
            if (!f->dropped_faces.empty()) v.swap(f->dropped_faces);
        } else if (__builtin_expect(!f->nested_prev.empty() && f->nested_prev.back().first == f->flock_depth, 0)) {
            t_flock_factory.set(f->nested_prev.back().second);
            f->nested_prev.pop_back();
        }
        pthread_mutex_unlock(&f->lock);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
    }
    if (__builtin_expect(!v.empty(), 0)) release_dropped_faces(v);
}
/* the factory lock (multi-threaded factories) around everything that touches shared state;
 * re-entrant FLock on the same factory is a zero-cost inline no-op since the outer FLock owns the mutex & unwind slot */
struct FLock {
    Factory *f;
    unsigned at = 0xFFFFFFFFu;
    __attribute__((always_inline)) explicit FLock(Factory *f_)
        : f(__builtin_expect(f_ && f_->mt && t_flock_factory.get() != f_, 0) ? f_ : nullptr)
    {
        if (__builtin_expect(f != nullptr, 0)) at = flock_enter_ms(f, (uintptr_t)__builtin_frame_address(0));
    }
    __attribute__((always_inline)) ~FLock()
    {
        if (__builtin_expect(f != nullptr, 0)) flock_leave_ms(f, at);
    }
    FLock(const FLock &) = delete;
    FLock &operator=(const FLock &) = delete;
};
/* drops ALL recursive levels of the factory lock around calls of application code; all of f's unwind entries are
 * disarmed meanwhile so a fault unwinding out of here never unlocks the caller's ID2D1Multithread::Enter a second time */
struct FUnlock {
    Factory *f;
    Factory *prev_f = nullptr;
    Factory *saved_prev_flock = nullptr;
    std::vector<std::pair<uint32_t, Factory *>> saved_nested;
    uint32_t saved_depth = 0;
    uint32_t mask = 0;
    explicit FUnlock(Factory *f_) : f(f_ && f_->mt && t_flock_factory.get() == f_ ? f_ : nullptr)
    {
        if (!f) return;
        std::vector<tt::IUnknown *> v;
        {
            tt::NoStop ns;
            static_assert(sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e <= 32);
            unsigned lim = std::min(tt_unwind_locks.n, (unsigned)(sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e));
            for (unsigned i = 0; i < lim; i++)
                if (tt_unwind_locks.e[i].obj == f) { tt_unwind_locks.e[i].obj = nullptr; mask |= 1u << i; }
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            prev_f = t_flock_factory.get();
            saved_prev_flock = f->prev_flock;
            f->prev_flock = nullptr;
            saved_nested.swap(f->nested_prev);
            saved_depth = f->flock_depth;
            f->flock_depth = 0;
            t_flock_factory.set(nullptr);
            if (saved_depth && !f->dropped_faces.empty()) v.swap(f->dropped_faces);
            for (uint32_t k = 0; k < saved_depth; k++) pthread_mutex_unlock(&f->lock);
        }
        if (__builtin_expect(!v.empty(), 0)) release_dropped_faces(v);
    }
    ~FUnlock()
    {
        if (!f) return;
        auto finish = [&]() {
            for (uint32_t k = 1; k < saved_depth; k++) pthread_mutex_lock(&f->lock);
            f->flock_depth = saved_depth;
            f->prev_flock = saved_prev_flock;
            f->nested_prev.swap(saved_nested);
            t_flock_factory.set(prev_f);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            for (uint32_t m = mask; m; m &= m - 1) tt_unwind_locks.e[__builtin_ctz(m)].obj = f;
        };
        if (saved_depth) {
            {
                tt::NoStop ns;
                if (!pthread_mutex_trylock(&f->lock)) { finish(); return; }
            }
            tt::may_end();
            tt::NoStop ns;
            tt_mutex_lock_blocked(&f->lock);
            finish();
        } else {
            tt::NoStop ns;
            finish();
        }
    }
    FUnlock(const FUnlock &) = delete;
    FUnlock &operator=(const FUnlock &) = delete;
};

/* Release a guest D3D11/DXGI COM pointer under tt::AppCall; if FLock is currently held,
 * defer to Factory::dropped_faces so guest Release() never runs under FLock. */
inline ULONG d3d::release(void *p)
{
    if (!p) return 0;
    if (Factory *f = t_flock_factory.get()) {
        if (tt::try_vec_grow(f->dropped_faces, f->dropped_faces.size() + 1)) {
            f->dropped_faces.push_back(static_cast<tt::IUnknown *>(p));
            return 1;
        }
        FUnlock u(f);
        tt::AppCall app;
        return static_cast<tt::IUnknown *>(p)->Release();
    }
    tt::AppCall app;
    return static_cast<tt::IUnknown *>(p)->Release();
}
inline void d3d::rel_unwind(void *p)
{
    if (p && !tt_unwind_ending && tt_probe_com_iface(p, 3, true)) d3d::release(p);
}

struct Multithread final : tt::Com<Multithread, ID2D1Multithread> {
    Factory *f;
    explicit Multithread(Factory *f_) : f(f_) { f->AddRef(); }
    ~Multithread() { f->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    BOOL WINAPI GetMultithreadProtected() override { return f->mt; }
    void WINAPI Enter() override { if (f->mt) pthread_mutex_lock(&f->lock); }
    void WINAPI Leave() override { if (f->mt) pthread_mutex_unlock(&f->lock); }
};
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
        return (size_t)tt_fnv1a_64(&k, sizeof k);
    }
};
enum : size_t { MASK_CACHE_BYTES = 32u << 20, MASK_CACHE_MAX_AREA = 2048 * 2048, MASK_CACHE_ENTRIES = 4096 };
void d2d_ctx_lock_enter(pthread_mutex_t *mu, uintptr_t fp, unsigned *at_out);
void d2d_ctx_lock_leave(pthread_mutex_t *mu, unsigned at);
struct SubmitBatch;
void d2d_drop_submit_queue(SubmitBatch *head);

struct Device final : tt::Com<Device, ID2D1Device7> {
    Factory *factory;
    void *dev = nullptr, *ctx = nullptr, *ctx1 = nullptr, *state = nullptr;
    void *vs = nullptr, *ps = nullptr, *rs = nullptr, *cb = nullptr, *mask = nullptr, *mask_srv = nullptr;
    void *ps_op = nullptr, *cb_op = nullptr;   /* draws with an opacity brush (made on first use) */
    void *blend[5 + 13] = {};            /* D2D1_PRIMITIVE_BLEND: source over, copy, min, add, max; D2D1_COMPOSITE_MODE on first use */
    void *ps_fx = nullptr, *ps_kernel = nullptr;   /* effects (made on first use) */
    void *samplers[2][4][4] = {};        /* [linear][address u][address v]: D2D1_EXTEND_MODE, 3: transparent */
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
    enum { C_TARGET, C_CLEAR, C_UPDATE, C_DRAW, C_OPACITY, C_OPACITY_END };
    struct Cmd { UINT op; void *res, *srv, *samp, *mask; int x0, y0, x1, y1; UINT blend, inst; size_t off, len; float col[4]; };
    std::vector<Cmd> cmds;
    std::vector<uint8_t> data;
    std::vector<tt::IUnknown *> batch_owners;  /* Titania Bitmap/GradientStops refs keeping cmds' SRVs/RTVs alive without guest AddRef under FLock */
    pthread_mutex_t q_mu = PTHREAD_MUTEX_INITIALIZER; /* leaf lock: submit_head/tail, active_submits, has_cmds, mask_retire */
    pthread_mutex_t ctx_mu = PTHREAD_MUTEX_INITIALIZER; /* recursive unwind-safe lock serializing ctx on !own devices */
    SubmitBatch *submit_head = nullptr, *submit_tail = nullptr;
    uint32_t active_submits = 0;
    bool has_cmds = false;
    std::vector<void *> mask_retire;           /* evicted mask textures/SRVs retired once active_submits == 0 && !has_cmds */
    int mask_x = 0, mask_y = 0, mask_h = 0;   /* shelf packing of this batch's masks */
    void keep_owner(tt::IUnknown *o) { if (o) { o->AddRef(); batch_owners.push_back(o); } }
    size_t push_data(const void *p, size_t n)
    {
        size_t o = data.size();
        data.resize(o + ((n + 15) & ~(size_t)15));
        if (n) memcpy(data.data() + o, p, n);
        return o;
    }
    Cmd &record(UINT op, void *res = nullptr, void *srv = nullptr, void *samp = nullptr, void *mask_ = nullptr)
    {
        if (cmds.empty()) { tt::ScopedLock ql(q_mu); has_cmds = true; }
        Cmd c = {};
        c.op = op; c.res = res; c.srv = srv; c.samp = samp; c.mask = mask_;
        cmds.push_back(c);
        return cmds.back();
    }
    void drop_cmds()
    {
        cmds.clear();
        data.clear();
        if (data.capacity() > (64u << 20)) data.shrink_to_fit();
        std::vector<tt::IUnknown *> owners;
        owners.swap(batch_owners);
        std::vector<void *> retire;
        {
            tt::ScopedLock ql(q_mu);
            has_cmds = false;
            if (active_submits == 0 && !mask_retire.empty()) retire.swap(mask_retire);
        }
        mask_x = mask_y = mask_h = 0;
        bound = nullptr;
        for (tt::IUnknown *o : owners) o->Release();
        for (void *p : retire) d3d::release(p);
    }
    void setup_pipeline();
    bool opacity_pipeline();
    UINT composite_blend(UINT32 mode);   /* the index in blend[] */
    struct LoadedShader { GUID id; UINT16 stage; void *ps; };
    std::vector<LoadedShader> loaded_shaders;    /* custom effect shaders loaded via ID2D1EffectContext */
    std::unordered_map<GUID, tt::IUnknown *, BytesHash<GUID>> resource_textures; /* cached by resourceId */
    std::unordered_map<GUID, tt::IUnknown *, BytesHash<GUID>> vertex_buffers;    /* cached by resourceId */
    tt::IUnknown *cpu_stg_cache = nullptr;                                       /* reusable CPU staging texture cache (d2d1_effect_render.cpp) */
    void submit();
    bool full() const { return cmds.size() >= 16384 || data.size() >= (32u << 20); }
    /* Effects (src/d2d1_effect_render.cpp): texel fetches and bytes of new textures recorded since the last submit;
     * past their limits the batch is submitted and flushed, so that no GPU submission comes near the kernel's
     * timeout (amdgpu: 2 s, then the GPU is reset for the whole desktop). The budget of one top-level effect draw: */
    double fx_work = 0;
    size_t fx_bytes = 0;
    void fx_charge(double fetches, size_t bytes);
    int fx_depth = 0;                    /* effect graphs being drawn inside each other (lists, brushes) */
    double fx_spent = 0;                 /* by the outermost one: fetches and passes */
    UINT32 fx_passes = 0;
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
        void *srv = it->second.srv, *tex = it->second.tex;
        lru.erase(it->second.pos);
        masks.erase(it);
        bool defer = false;
        {
            tt::ScopedLock ql(q_mu);
            if (has_cmds || active_submits > 0) {
                if (srv) mask_retire.push_back(srv);
                if (tex) mask_retire.push_back(tex);
                defer = true;
            }
        }
        if (!defer) {
            tt::UnwindUndo tex_u(tex, d3d::rel_unwind);
            d3d::release(srv);
            tex_u.end();
            d3d::release(tex);
        }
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
        if (factory->mt && factory->flock_depth) {
            factory->dropped_faces.insert(factory->dropped_faces.end(), faces.begin(), faces.end());
            faces.clear();
            shelf_x = shelf_y = shelf_h = 0;
        } else {
            std::vector<tt::IUnknown *> v;
            v.swap(faces);
            shelf_x = shelf_y = shelf_h = 0;
            if (!v.empty()) release_dropped_faces(v);
        }
    }
    int tiles = 0;   /* image brush tiles being drawn: for a draw that may already have picked its mask */
    void masks_trim(size_t budget)
    {
        if (tiles) return;
        while ((mask_bytes > budget || masks.size() >= MASK_CACHE_ENTRIES) && !lru.empty()) mask_erase(masks.find(lru.front()));
    }
    UINT64 max_texture_memory = ~0ull;
    Device(Factory *f, bool own_) : factory(f), own(own_)
    {
        pthread_mutexattr_t a;
        pthread_mutexattr_init(&a);
        pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&ctx_mu, &a);
        pthread_mutexattr_destroy(&a);
        f->AddRef();
    }
    /* the factory's shared device is found by Factory::shared_device under the factory lock:
     * detach factory->idev under FLock, then run chained-SEH destroy() outside FLock so DXVK/guest
     * D3D11 Release() never runs while holding factory->lock. */
    LONG own_refs_ = 1;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    static WINAPI __attribute__((noinline, cold)) void release_nonown_zero(Device *self)
    {
        destroy(self);
    }
    static WINAPI __attribute__((noinline, cold)) ULONG release_own_slow(Device *self)
    {
        Factory *f = self->factory;
        f->AddRef();
        LONG r;
        {
            FLock l(f);
            r = __atomic_sub_fetch(&self->own_refs_, 1, __ATOMIC_ACQ_REL);
            if (!r && f->idev == self) f->idev = nullptr;
        }
        if (!r) {
            tt::UnwindUndo f_u(f, [](void *q) { if (q && !tt_unwind_ending) static_cast<Factory *>(q)->Release(); });
            destroy(self);
            f_u.end();
        }
        f->Release();
        return (ULONG)r;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        if (!own) {
            LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
            if (__builtin_expect(!r, 0)) release_nonown_zero(this);
            return (ULONG)r;
        }
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 1) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(cur - 1);
        }
        return release_own_slow(this);
    }
    ~Device()
    {
        pthread_mutex_destroy(&ctx_mu);
        pthread_mutex_destroy(&q_mu);
    }
    HRESULT init(void *d3d_dev);
    void *sampler(bool linear, UINT ex, UINT ey);
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        static constexpr const GUID *const k_iids[] = {
            &IID_ID2D1Resource_, &IID_ID2D1Device, &IID_ID2D1Device1, &IID_ID2D1Device2, &IID_ID2D1Device3,
            &IID_ID2D1Device4, &IID_ID2D1Device5, &IID_ID2D1Device6, &IID_ID2D1Device7
        };
        return d2d_qi_ms(static_cast<ID2D1Device7 *>(this), tt_refiid_ptr(iid), out, k_iids, sizeof(k_iids) / sizeof(k_iids[0]));
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { d2d_get_iface_ms(factory, reinterpret_cast<void **>(f)); }
    HRESULT WINAPI CreateDeviceContext(UINT32 options, ID2D1DeviceContext **out) override { return CreateDeviceContext1(options, (ID2D1DeviceContext1 **)out); }
    HRESULT WINAPI CreateDeviceContext1(UINT32 options, ID2D1DeviceContext1 **out) override;
    HRESULT WINAPI CreatePrintControl(tt::IUnknown *wic, tt::IUnknown *target, const void *props, tt::IUnknown **out) override;
    /* 64-bit values: under the lock, a plain store tears on i386 */
    void WINAPI SetMaximumTextureMemory(UINT64 n) override { FLock l(factory); max_texture_memory = n; }
    UINT64 WINAPI GetMaximumTextureMemory() override { FLock l(factory); return max_texture_memory; }
    void WINAPI ClearResources(UINT32) override {}
    UINT32 priority = 0;   /* D2D1_RENDERING_PRIORITY: a hint; the GPU has no second queue for it here */
    UINT32 WINAPI GetRenderingPriority() override { return priority; }
    void WINAPI SetRenderingPriority(UINT32 p) override { if (p <= 1) priority = p; }
    /* every version makes the same context, which is all of them */
    HRESULT WINAPI CreateDeviceContext2(UINT32 o, ID2D1DeviceContext2 **out) override { return CreateDeviceContext1(o, (ID2D1DeviceContext1 **)out); }
    HRESULT WINAPI CreateDeviceContext3(UINT32 o, ID2D1DeviceContext3 **out) override { return CreateDeviceContext1(o, (ID2D1DeviceContext1 **)out); }
    HRESULT WINAPI CreateDeviceContext4(UINT32 o, ID2D1DeviceContext4 **out) override { return CreateDeviceContext1(o, (ID2D1DeviceContext1 **)out); }
    HRESULT WINAPI CreateDeviceContext5(UINT32 o, ID2D1DeviceContext5 **out) override { return CreateDeviceContext1(o, (ID2D1DeviceContext1 **)out); }
    HRESULT WINAPI CreateDeviceContext6(UINT32 o, ID2D1DeviceContext6 **out) override { return CreateDeviceContext1(o, (ID2D1DeviceContext1 **)out); }
    HRESULT WINAPI CreateDeviceContext7(UINT32 o, ID2D1DeviceContext7 **out) override { return CreateDeviceContext1(o, (ID2D1DeviceContext1 **)out); }
    /* the contexts of a device share one batch: submitting it flushes all that draw into the bitmap */
    void WINAPI FlushDeviceContexts(ID2D1Bitmap *) override { submit(); }
    HRESULT WINAPI GetDxgiDevice(tt::IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        if (own) return D2DERR_INVALID_CALL;   /* Windows: a device a render target made for itself does not hand its device out */
        tt::SelfPin<ID2D1Device7> self_pin(static_cast<ID2D1Device7 *>(this));
        return d3d::qi(dev, IID_IDXGIDevice_, (void **)out);
    }
    /* shortcut: only kept (colour glyphs are not drawn); Windows does not document its default, this is the mask cache's budget */
    UINT64 color_glyph_cache = MASK_CACHE_BYTES;
    void WINAPI SetMaximumColorGlyphCacheMemory(UINT64 n) override { FLock l(factory); color_glyph_cache = n; }
    UINT64 WINAPI GetMaximumColorGlyphCacheMemory() override { FLock l(factory); return color_glyph_cache; }
};
/* Serializes ID3D11DeviceContext use on both shared internal devices (global g_internal_ctx_mu)
 * and application-supplied devices (per-device Device::ctx_mu); recursive non-region mutex
 * registered in tt_unwind_locks (matching FLock) so guest SEH unwinds never leak the lock. */
struct OwnCtxLock {
    pthread_mutex_t *mu;
    bool active;
    unsigned at;
    __attribute__((always_inline)) explicit OwnCtxLock(const Device *d)
        : mu(d && !d->own ? const_cast<pthread_mutex_t *>(&d->ctx_mu) : nullptr),
          active(d != nullptr), at(0xFFFFFFFFu)
    {
        if (active) d2d_ctx_lock_enter(mu, (uintptr_t)__builtin_frame_address(0), &at);
    }
    __attribute__((always_inline)) ~OwnCtxLock()
    {
        if (active) d2d_ctx_lock_leave(mu, at);
    }
    OwnCtxLock(const OwnCtxLock &) = delete;
    OwnCtxLock &operator=(const OwnCtxLock &) = delete;
};
enum : UINT32 { FMT_RGBA16F = 10, FMT_RGBA8_SRGB = 29, FMT_BGRA8_SRGB = 91 };
/* the format stores linear light: D2D's sRGB colours are converted when drawn */
static inline bool fmt_linear(UINT32 f) { return f == FMT_RGBA16F || f == FMT_RGBA8_SRGB || f == FMT_BGRA8_SRGB; }
enum { MAX_BITMAP = 16384 };

/* A colour space or ICC profile as an object. shortcut: drawing ignores it, like Windows outside the colour
 * management effect; that effect is what needs it. */
struct ColorContext final : Com<ColorContext, ID2D1ColorContext1> {
    Factory *factory;
    UINT32 space;
    std::unique_ptr<BYTE[]> profile;   /* when it was made from one (fallible new(nothrow)) */
    UINT32 profile_size = 0;
    UINT32 type = D2D1_COLOR_CONTEXT_TYPE_ICC, dxgi = DXGI_COLOR_SPACE_CUSTOM_;
    D2D1_SIMPLE_COLOR_PROFILE simple = {};
    ColorContext(Factory *f, UINT32 s, std::unique_ptr<BYTE[]> p = {}, UINT32 n = 0)
        : factory(f), space(s), profile(std::move(p)), profile_size(n) { f->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1ColorContext1 *>(this), this, this, ObjKind::ColorContext); }
    void unpublish() { live_unreg(static_cast<ID2D1ColorContext1 *>(this)); }
    ~ColorContext() { unpublish(); factory->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1ColorContext, &IID_ID2D1ColorContext1 });
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { d2d_get_iface_ms(factory, reinterpret_cast<void **>(f)); }
    UINT32 WINAPI GetColorSpace() override { return space; }
    UINT32 WINAPI GetProfileSize() override { return profile_size; }
    HRESULT WINAPI GetProfile(BYTE *out, UINT32 n) override
    {
        if (n < profile_size) return D2DERR_INSUFFICIENT_BUFFER;
        if (!profile_size) return S_OK;
        if (!out || !tt_mem_writable(out, profile_size)) return E_INVALIDARG;
        memcpy(out, profile.get(), profile_size);
        return S_OK;
    }
    UINT32 WINAPI GetColorContextType() override { return type; }
    UINT32 WINAPI GetDXGIColorSpace() override { return dxgi; }   /* documented: DXGI_COLOR_SPACE_CUSTOM unless made from one */
    HRESULT WINAPI GetSimpleColorProfile(D2D1_SIMPLE_COLOR_PROFILE *p) override
    {
        if (type != D2D1_COLOR_CONTEXT_TYPE_SIMPLE) return D2DERR_INVALID_PROPERTY;   /* documented */
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_INVALIDARG;
        *p = simple;
        return S_OK;
    }
};
struct Bitmap final : Com<Bitmap, ID2D1Bitmap1> {
    Device *dev;
    void *tex = nullptr, *srv = nullptr, *rtv = nullptr;
    UINT32 w = 0, h = 0, options = 0;
    D2D1_PIXEL_FORMAT pf = {};
    float dpix = 96, dpiy = 96;
    uint8_t map_state = 0;   /* 0=unmapped, 1=mapping/unmapping, 2=mapped */
    bool wic_target = false;
    ColorContext *color = nullptr;
    tt::IUnknown *shared_lock = nullptr;
    explicit Bitmap(Device *d) : dev(d) { dev->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1Bitmap1 *>(this), this, this, ObjKind::Bitmap); }
    void unpublish() { live_unreg(static_cast<ID2D1Bitmap1 *>(this)); }
    ~Bitmap() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Bitmap *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (self->shared_lock || self->color || self->rtv || self->srv || self->tex || self->dev) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (tt::IUnknown *sl = self->shared_lock) { self->shared_lock = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(sl); }
            if (ColorContext *cc = self->color) { self->color = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); cc->Release(); }
            if (void *v = self->rtv) { self->rtv = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
            if (void *v = self->srv) { self->srv = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
            if (void *v = self->tex) { self->tex = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
            if (Device *d = self->dev) { self->dev = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d->Release(); }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Image, &IID_ID2D1Bitmap, &IID_ID2D1Bitmap1 }, &IID_ID2D1Image);
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { d2d_get_iface_ms(dev->factory, reinterpret_cast<void **>(f)); }
    D2D1_SIZE_F *WINAPI TT_NOSP GetSize(D2D1_SIZE_F *r) override { if (r) { D2D1_SIZE_F v = { w * 96.f / dpix, h * 96.f / dpiy }; d2d_poke_copy_ms(r, &v, sizeof v); } return r; }
    D2D1_SIZE_U *WINAPI TT_NOSP GetPixelSize(D2D1_SIZE_U *r) override { if (r) { D2D1_SIZE_U v = { w, h }; d2d_poke_copy_ms(r, &v, sizeof v); } return r; }
    D2D1_PIXEL_FORMAT *WINAPI TT_NOSP GetPixelFormat(D2D1_PIXEL_FORMAT *r) override { if (r) d2d_poke_copy_ms(r, &pf, sizeof pf); return r; }
    void WINAPI TT_NOSP GetDpi(FLOAT *x, FLOAT *y) override { if (x) d2d_poke_copy_ms(x, &dpix, sizeof dpix); if (y) d2d_poke_copy_ms(y, &dpiy, sizeof dpiy); }
    HRESULT WINAPI CopyFromBitmap(const D2D1_POINT_2U *dst, ID2D1Bitmap *bmp, const D2D1_RECT_U *src) override;
    HRESULT WINAPI CopyFromRenderTarget(const D2D1_POINT_2U *dst, tt::IUnknown *rt, const D2D1_RECT_U *src) override;
    HRESULT WINAPI CopyFromMemory(const D2D1_RECT_U *dst, const void *data, UINT32 pitch) override;
    void WINAPI TT_NOSP GetColorContext(ID2D1ColorContext **c) override { d2d_get_iface_ms(color, reinterpret_cast<void **>(c)); }
    UINT32 WINAPI GetOptions() override { return options; }
    HRESULT WINAPI GetSurface(tt::IUnknown **s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(*s))) return E_POINTER;
        *s = nullptr;
        if (wic_target) return E_FAIL;
        if (!tex || dev->own) return D2DERR_INVALID_CALL;
        tt::SelfPin<ID2D1Bitmap1> self_pin(static_cast<ID2D1Bitmap1 *>(this));
        return d3d::qi(tex, IID_IDXGISurface_, (void **)s);
    }
    HRESULT WINAPI Map(UINT32 opts, D2D1_MAPPED_RECT *m) override;
    HRESULT WINAPI Unmap() override;
    HRESULT copy_in(UINT x, UINT y, const d3d::BOX &box, void *src_tex);
};
/* the decoded pixels of an image source of f, kept while f's lock is held (out NULL: only the checks; f NULL: of any
 * factory, then only the checks); E_INVALIDARG: not an image source or nothing to draw, D2DERR_WRONG_FACTORY: of
 * another factory (its cache is under that factory's lock). Takes no lock for the checks. src/d2d1_ink.cpp */
HRESULT image_source_bitmap(ID2D1Image *img, Factory *f, Bitmap **out);
/* Titania's bitmap behind b, or (f given) the pixels of an image source of f, or empty Pin */
static inline __attribute__((always_inline)) Pin<Bitmap> bitmap_of(ID2D1Image *b, Factory *f = nullptr)
{
    LiveEntry e{};
    if (b && live_pin_raw(b, ObjKind::Bitmap, &e))
        return Pin<Bitmap>(static_cast<Bitmap *>(e.obj), e.ref_obj);
    Bitmap *r = nullptr;
    if (f && SUCCEEDED(image_source_bitmap(b, f, &r)) && r)
        return Pin<Bitmap>(r, r);
    return {};
}
/* why img cannot be drawn by f's targets when bitmap_of, list_of and effect_of did not find it */
static inline HRESULT not_image(ID2D1Image *img, Factory *f)
{
    HRESULT hr = image_source_bitmap(img, f, nullptr);
    return FAILED(hr) ? hr : E_INVALIDARG;
}
static float srgb_to_linear(float c) { return c <= 0.04045f ? c / 12.92f : powf((c + 0.055f) / 1.055f, 2.4f); }
static float linear_to_srgb(float c) { return c <= 0.0031308f ? c * 12.92f : 1.055f * powf(c, 1 / 2.4f) - 0.055f; }
struct GradientStops final : Com<GradientStops, ID2D1GradientStopCollection1> {
    Factory *factory;
    FallibleVec<D2D1_GRADIENT_STOP> stops;
    UINT32 gamma = D2D1_GAMMA_2_2, extend = D2D1_EXTEND_MODE_CLAMP, pre = 1, post = 1, precision = 1, interp = 0;
    struct Ramp { void *dev, *tex, *srv; };
    std::vector<Ramp> ramps;
    explicit GradientStops(Factory *f) : factory(f) { f->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1GradientStopCollection1 *>(this), this, this, ObjKind::GradientStops); }
    void unpublish() { live_unreg(static_cast<ID2D1GradientStopCollection1 *>(this)); }
    ~GradientStops() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<GradientStops *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (!self->ramps.empty() || self->factory) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->ramps.empty()) {
                Ramp &r = self->ramps.back();
                if (void *v = r.srv) { r.srv = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
                if (void *v = r.tex) { r.tex = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
                if (void *v = r.dev) { r.dev = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
                self->ramps.pop_back();
            }
            if (Factory *f = self->factory) { self->factory = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); f->Release(); }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1GradientStopCollection, &IID_ID2D1GradientStopCollection1 });
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { d2d_get_iface_ms(factory, reinterpret_cast<void **>(f)); }
    UINT32 WINAPI GetGradientStopCount() override { return (UINT32)stops.size(); }
    void WINAPI TT_NOSP GetGradientStops(D2D1_GRADIENT_STOP *s, UINT32 n) override
    {
        size_t cnt = std::min<size_t>(n, stops.size()), bytes = 0;
        if (!s || !cnt || !tt::checked_mul(cnt, sizeof(*s), &bytes)) return;
        d2d_poke_copy_ms(s, stops.data(), bytes);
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
            if (stops.size() == 1 || t <= stops[0].position) c = stops[0].color;   /* a lone NaN stop fails both compares */
            else if (t >= stops[stops.size() - 1].position) c = stops[stops.size() - 1].color;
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
        void *ddev = d->dev;
        Ramp r = { ddev, nullptr, nullptr };
        tt::SelfPin<ID2D1GradientStopCollection1> self_pin(static_cast<ID2D1GradientStopCollection1 *>(this));
        {
            tt::SelfPin<ID2D1Device7> dev_pin(static_cast<ID2D1Device7 *>(d));
            FUnlock unl(factory);
            tt::UnwindUndo tex_u(nullptr, d3d::rel_unwind), srv_u(nullptr, d3d::rel_unwind), ddev_u(nullptr, d3d::rel_unwind);
            if (SUCCEEDED(d3d::create_tex2d(ddev, &td, &init, &r.tex)) && r.tex) {
                tex_u.held(r.tex);
                if (SUCCEEDED(d3d::create_srv(ddev, r.tex, &r.srv)) && r.srv) {
                    srv_u.held(r.srv);
                    d3d::addref(ddev);
                    ddev_u.held(ddev);
                    ddev_u.end();
                    srv_u.end();
                    tex_u.end();
                } else {
                    tex_u.end();
                    d3d::release(r.tex);
                    r.tex = r.srv = nullptr;
                }
            } else {
                r.tex = r.srv = nullptr;
            }
        }
        if (!r.srv) return nullptr;
        for (auto &ex : ramps) {
            if (ex.dev == ddev) {
                tt::UnwindUndo dev_ru(r.dev, d3d::rel_unwind), tex_ru(r.tex, d3d::rel_unwind);
                d3d::release(r.srv);
                tex_ru.end();
                d3d::release(r.tex);
                dev_ru.end();
                d3d::release(r.dev);
                return ex.srv;
            }
        }
        ramps.push_back(r);
        return r.srv;
    }
};
enum { BR_SOLID, BR_LINEAR, BR_RADIAL, BR_BITMAP, BR_IMAGE };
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
    ID2D1Image *img = nullptr;
    D2D1_RECT_F src = {};                  /* of the image */
    bool frozen = false;                   /* a command list's copy: sinks get it, but may not change the list */
};
template <class D, class I> struct BrushT : Com<D, I> {
    BrushCore core;
    BrushT(Factory *f, int kind, const D2D1_BRUSH_PROPERTIES *p)
    {
        core.self = this; core.factory = f; core.kind = kind;
        if (p) { core.opacity = p->opacity; core.xf = p->transform; }
        f->AddRef();
    }
    void publish() { live_reg_obj(static_cast<ID2D1Brush *>(this), &core, static_cast<D *>(this), ObjKind::Brush); }
    void unpublish() { live_unreg(static_cast<ID2D1Brush *>(this)); }
    ~BrushT() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (self->core.stops || self->core.bmp || self->core.img || self->core.factory) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (GradientStops *g = self->core.stops) { self->core.stops = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); g->Release(); }
            if (Bitmap *b = self->core.bmp) { self->core.bmp = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->Release(); }
            if (ID2D1Image *img = self->core.img) { self->core.img = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); img->Release(); }
            if (Factory *f = self->core.factory) { self->core.factory = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); f->Release(); }
            retry.end();
        }
        delete self;
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { d2d_get_iface_ms(core.factory, reinterpret_cast<void **>(f)); }
    void WINAPI SetOpacity(FLOAT o) override { if (core.frozen) return; core.opacity = o; }
    void WINAPI TT_NOSP SetTransform(const D2D1_MATRIX_3X2_F *m) override { if (core.frozen || !m) return; Mat v; if (d2d_peek_copy_ms(&v, m, sizeof v)) core.xf = v; }
    FLOAT WINAPI GetOpacity() override { return core.opacity; }
    void WINAPI TT_NOSP GetTransform(D2D1_MATRIX_3X2_F *m) override { if (m) d2d_poke_copy_ms(m, &core.xf, sizeof core.xf); }
};
struct SolidBrush final : BrushT<SolidBrush, ID2D1SolidColorBrush> {
    SolidBrush(Factory *f, const D2D1_COLOR_F &c, const D2D1_BRUSH_PROPERTIES *p) : BrushT(f, BR_SOLID, p) { core.color = c; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Brush, &IID_ID2D1SolidColorBrush }, &IID_ID2D1Brush); }
    void WINAPI TT_NOSP SetColor(const D2D1_COLOR_F *c) override { if (core.frozen || !c) return; D2D1_COLOR_F v; if (d2d_peek_copy_ms(&v, c, sizeof v)) core.color = v; }
    D2D1_COLOR_F *WINAPI TT_NOSP GetColor(D2D1_COLOR_F *r) override { if (r) d2d_poke_copy_ms(r, &core.color, sizeof core.color); return r; }
};
struct LinearBrush final : BrushT<LinearBrush, ID2D1LinearGradientBrush> {
    LinearBrush(Factory *f, const D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES &lp, const D2D1_BRUSH_PROPERTIES *p, GradientStops *g) : BrushT(f, BR_LINEAR, p)
    { core.p0 = lp.startPoint; core.p1 = lp.endPoint; core.stops = g; g->AddRef(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Brush, &IID_ID2D1LinearGradientBrush }, &IID_ID2D1Brush); }
    void WINAPI SetStartPoint(D2D1_POINT_2F p) override { if (core.frozen) return; core.p0 = p; }
    void WINAPI SetEndPoint(D2D1_POINT_2F p) override { if (core.frozen) return; core.p1 = p; }
    D2D1_POINT_2F *WINAPI TT_NOSP GetStartPoint(D2D1_POINT_2F *r) override { if (r) d2d_poke_copy_ms(r, &core.p0, sizeof core.p0); return r; }
    D2D1_POINT_2F *WINAPI TT_NOSP GetEndPoint(D2D1_POINT_2F *r) override { if (r) d2d_poke_copy_ms(r, &core.p1, sizeof core.p1); return r; }
    void WINAPI TT_NOSP GetGradientStopCollection(ID2D1GradientStopCollection **g) override { d2d_get_iface_ms(core.stops, reinterpret_cast<void **>(g)); }
};
struct RadialBrush final : BrushT<RadialBrush, ID2D1RadialGradientBrush> {
    RadialBrush(Factory *f, const D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES &rp, const D2D1_BRUSH_PROPERTIES *p, GradientStops *g) : BrushT(f, BR_RADIAL, p)
    { core.p0 = rp.center; core.p1 = rp.gradientOriginOffset; core.rx = rp.radiusX; core.ry = rp.radiusY; core.stops = g; g->AddRef(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Brush, &IID_ID2D1RadialGradientBrush }, &IID_ID2D1Brush); }
    void WINAPI SetCenter(D2D1_POINT_2F p) override { if (core.frozen) return; core.p0 = p; }
    void WINAPI SetGradientOriginOffset(D2D1_POINT_2F p) override { if (core.frozen) return; core.p1 = p; }
    void WINAPI SetRadiusX(FLOAT r) override { if (core.frozen) return; core.rx = r; }
    void WINAPI SetRadiusY(FLOAT r) override { if (core.frozen) return; core.ry = r; }
    D2D1_POINT_2F *WINAPI TT_NOSP GetCenter(D2D1_POINT_2F *r) override { if (r) d2d_poke_copy_ms(r, &core.p0, sizeof core.p0); return r; }
    D2D1_POINT_2F *WINAPI TT_NOSP GetGradientOriginOffset(D2D1_POINT_2F *r) override { if (r) d2d_poke_copy_ms(r, &core.p1, sizeof core.p1); return r; }
    FLOAT WINAPI GetRadiusX() override { return core.rx; }
    FLOAT WINAPI GetRadiusY() override { return core.ry; }
    void WINAPI TT_NOSP GetGradientStopCollection(ID2D1GradientStopCollection **g) override { d2d_get_iface_ms(core.stops, reinterpret_cast<void **>(g)); }
};
struct BitmapBrush final : BrushT<BitmapBrush, ID2D1BitmapBrush1> {
    BitmapBrush(Factory *f, Bitmap *b, UINT32 ex, UINT32 ey, UINT32 interp, const D2D1_BRUSH_PROPERTIES *p) : BrushT(f, BR_BITMAP, p)
    { core.bmp = b; if (b) b->AddRef(); core.exx = ex; core.exy = ey; core.interp = interp; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Brush, &IID_ID2D1BitmapBrush, &IID_ID2D1BitmapBrush1 }, &IID_ID2D1Brush); }
    void WINAPI SetExtendModeX(UINT32 m) override { if (core.frozen) return; if (m <= 2) core.exx = m; }
    void WINAPI SetExtendModeY(UINT32 m) override { if (core.frozen) return; if (m <= 2) core.exy = m; }
    void WINAPI SetInterpolationMode(UINT32 m) override { if (core.frozen) return; if (m <= 1) core.interp = m; }
    void WINAPI SetBitmap(ID2D1Bitmap *b) override
    { if (core.frozen) return;
        Bitmap *bm = bitmap_of(b).detach();
        Bitmap *old = core.bmp;
        core.bmp = bm;
        if (old) old->Release();
    }
    UINT32 WINAPI GetExtendModeX() override { return core.exx; }
    UINT32 WINAPI GetExtendModeY() override { return core.exy; }
    UINT32 WINAPI GetInterpolationMode() override { return core.interp > 1 ? 1 : core.interp; }
    void WINAPI TT_NOSP GetBitmap(ID2D1Bitmap **b) override { d2d_get_iface_ms(core.bmp, reinterpret_cast<void **>(b)); }
    void WINAPI SetInterpolationMode1(UINT32 m) override { if (core.frozen) return; if (m <= 5) core.interp = m; }
    UINT32 WINAPI GetInterpolationMode1() override { return core.interp; }
};
/* an image Titania can draw: a bitmap, a command list or an effect */
bool is_image(ID2D1Image *img);
/* AddRef'd live Titania image (directly or unwrapped from a valid COM wrapper via IID_ID2D1Image off FLock) */
ID2D1Image *image_retain_or_qi(ID2D1Image *img);
struct ImageBrush final : BrushT<ImageBrush, ID2D1ImageBrush> {
    ImageBrush(Factory *f, ID2D1Image *img, const D2D1_IMAGE_BRUSH_PROPERTIES &ip, const D2D1_BRUSH_PROPERTIES *p) : BrushT(f, BR_IMAGE, p)
    { core.img = img; if (img) img->AddRef(); core.src = ip.sourceRectangle; core.exx = ip.extendModeX; core.exy = ip.extendModeY; core.interp = ip.interpolationMode; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Brush, &IID_ID2D1ImageBrush }, &IID_ID2D1Brush); }
    void WINAPI SetImage(ID2D1Image *img) override
    { if (core.frozen) return;
        if (img && !is_image(img)) return;
        if (img) img->AddRef();
        if (core.img) core.img->Release();
        core.img = img;
    }
    void WINAPI SetExtendModeX(UINT32 m) override { if (core.frozen) return; if (m <= 2) core.exx = m; }
    void WINAPI SetExtendModeY(UINT32 m) override { if (core.frozen) return; if (m <= 2) core.exy = m; }
    void WINAPI SetInterpolationMode(UINT32 m) override { if (core.frozen) return; if (m <= 5) core.interp = m; }
    void WINAPI TT_NOSP SetSourceRectangle(const D2D1_RECT_F *r) override { if (core.frozen || !r) return; D2D1_RECT_F v; if (d2d_peek_copy_ms(&v, r, sizeof v)) core.src = v; }
    void WINAPI TT_NOSP GetImage(ID2D1Image **img) override { d2d_get_iface_ms(core.img, reinterpret_cast<void **>(img)); }
    UINT32 WINAPI GetExtendModeX() override { return core.exx; }
    UINT32 WINAPI GetExtendModeY() override { return core.exy; }
    UINT32 WINAPI GetInterpolationMode() override { return core.interp; }
    void WINAPI TT_NOSP GetSourceRectangle(D2D1_RECT_F *r) override { if (r) d2d_poke_copy_ms(r, &core.src, sizeof core.src); }
};

struct Layer final : Com<Layer, ID2D1Layer> {
    Factory *factory;
    D2D1_SIZE_F size;
    bool in_use = false;
    Layer(Factory *f, D2D1_SIZE_F s) : factory(f), size(s) { f->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1Layer *>(this), this, this, ObjKind::Layer); }
    void unpublish() { live_unreg(static_cast<ID2D1Layer *>(this)); }
    ~Layer() { unpublish(); factory->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Layer });
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { d2d_get_iface_ms(factory, reinterpret_cast<void **>(f)); }
    D2D1_SIZE_F *WINAPI TT_NOSP GetSize(D2D1_SIZE_F *r) override { if (r) d2d_poke_copy_ms(r, &size, sizeof size); return r; }
};
/* Non-COMDAT out-of-line poke helper (tt_poke emits tt_peek_table relocations invalid in COMDAT). */
static inline bool d2d_poke_ptr(void *dst, void *val) { return d2d_poke_ptr_ms(dst, val); }

struct StateBlock final : Com<StateBlock, ID2D1DrawingStateBlock1> {
    Factory *factory;
    D2D1_DRAWING_STATE_DESCRIPTION1 d = { 0, 0, 0, 0, IDENTITY, 0, 0 };
    tt::ComBox<IDWriteRenderingParams> params;
    explicit StateBlock(Factory *f) : factory(f) { f->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1DrawingStateBlock1 *>(this), this, this, ObjKind::StateBlock); }
    void unpublish() { live_unreg(static_cast<ID2D1DrawingStateBlock1 *>(this)); }
    ~StateBlock() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StateBlock *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (self->params || self->factory) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *pn = self->params.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); pn->release(); }
            if (Factory *f = self->factory) { self->factory = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); f->Release(); }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1DrawingStateBlock, &IID_ID2D1DrawingStateBlock1 });
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { d2d_get_iface_ms(factory, reinterpret_cast<void **>(f)); }
    void WINAPI TT_NOSP GetDescription(D2D1_DRAWING_STATE_DESCRIPTION *o) override
    {
        if (!o || !tt_mem_writable(o, sizeof *o)) return;
        D2D1_DRAWING_STATE_DESCRIPTION v;
        { FLock l(factory); memcpy(&v, &d, sizeof v); }
        memcpy(o, &v, sizeof v);
    }
    void WINAPI TT_NOSP SetDescription(const D2D1_DRAWING_STATE_DESCRIPTION *i) override
    {
        if (!i || !tt_mem_readable(i, sizeof *i)) return;
        D2D1_DRAWING_STATE_DESCRIPTION v;
        memcpy(&v, i, sizeof v);
        FLock l(factory);
        memcpy(&d, &v, sizeof v);
    }
    void WINAPI SetTextRenderingParams(IDWriteRenderingParams *p) override
    {
        tt::SelfPin<ID2D1DrawingStateBlock1> self_pin(static_cast<ID2D1DrawingStateBlock1 *>(this));
        tt::ComBox<IDWriteRenderingParams> next =
            p ? tt::ComBox<IDWriteRenderingParams>::retain(p) : tt::ComBox<IDWriteRenderingParams>{};
        tt::ComBox<IDWriteRenderingParams> old;
        { FLock l(factory); old = std::move(params); params = std::move(next); }
        old.reset();
    }
    void WINAPI GetTextRenderingParams(IDWriteRenderingParams **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof *p)) return;
        tt::ComBox<IDWriteRenderingParams> *box = nullptr;
        {
            FLock l(factory);
            if (params) box = new (std::nothrow) tt::ComBox<IDWriteRenderingParams>(params);
        }
        if (!box) { d2d_poke_ptr(p, nullptr); return; }
        tt::UnwindUndo box_undo(box, [](void *b) {
            auto *cb = static_cast<tt::ComBox<IDWriteRenderingParams> *>(b);
            tt::ComBox<IDWriteRenderingParams> tmp(std::move(*cb));
            delete cb;
            tmp.reset();
        });
        IDWriteRenderingParams *raw = box->get();
        if (raw && !tt::com_addref_safe(raw)) raw = nullptr;
        if (!d2d_poke_ptr(p, raw) && raw) tt::com_release_safe(raw);
        box_undo.end();
        tt::ComBox<IDWriteRenderingParams> tmp(std::move(*box));
        delete box;
        tmp.reset();
    }
    void WINAPI GetDescription1(D2D1_DRAWING_STATE_DESCRIPTION1 *o) override
    {
        if (!o || !tt_mem_writable(o, sizeof *o)) return;
        D2D1_DRAWING_STATE_DESCRIPTION1 v;
        { FLock l(factory); v = d; }
        *o = v;
    }
    void WINAPI TT_NOSP SetDescription1(const D2D1_DRAWING_STATE_DESCRIPTION1 *i) override
    {
        if (!i || !tt_mem_readable(i, sizeof *i)) return;
        D2D1_DRAWING_STATE_DESCRIPTION1 v;
        memcpy(&v, i, sizeof v);
        FLock l(factory);
        d = v;
    }
};
/* A geometry and how to draw it. The pixels are realised by the mask cache, at the scale they are drawn with
 * (so the flattening tolerance does not matter); geometries do not change. */
struct Realization final : Com<Realization, ID2D1GeometryRealization> {
    Device *dev;
    ID2D1Geometry *geometry;
    bool stroked;
    float width;
    ID2D1StrokeStyle *style;
    Realization(Device *d, ID2D1Geometry *g, bool st, float w, ID2D1StrokeStyle *s) : dev(d), geometry(g), stroked(st), width(w), style(s)
    { d->AddRef(); g->AddRef(); if (s) s->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1GeometryRealization *>(this), this, this, ObjKind::Realization); }
    void unpublish() { live_unreg(static_cast<ID2D1GeometryRealization *>(this)); }
    ~Realization() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Realization *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (self->style || self->geometry || self->dev) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (ID2D1StrokeStyle *s = self->style) { self->style = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); s->Release(); }
            if (ID2D1Geometry *g = self->geometry) { self->geometry = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); g->Release(); }
            if (Device *d = self->dev) { self->dev = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d->Release(); }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1GeometryRealization });
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { d2d_get_iface_ms(dev->factory, reinterpret_cast<void **>(f)); }
};
/* ---- command lists (src/d2d1_list.cpp) ---- */
/* the drawing state of a render target; a list records it when a drawing call finds it changed */
struct ListState {
    UINT32 aa = 0, blend = 0, unit = 0, text_aa = 0;
    D2D1_TAG t1 = 0, t2 = 0;
    Mat xf = IDENTITY;
    IDWriteRenderingParams *params = nullptr;
};
struct ListOp {
    enum : UINT32 { AA, TEXT_AA, TAGS, PARAMS, TRANSFORM, BLEND, UNIT, CLEAR, GLYPHS, LINE, GEOMETRY, RECTANGLE, BITMAP, IMAGE,
                    OPACITY_MASK, MESH, FILL_GEOMETRY, FILL_RECTANGLE, PUSH_CLIP, PUSH_LAYER, POP_CLIP, POP_LAYER, INK, SPRITES,
                    GRADIENT_MESH, GDI_METAFILE, GDI_METAFILE1 };
    UINT32 op = 0, u = 0, u2 = 0;
    bool has0 = false, has1 = false;   /* r[0], r[1] (p[0]) were given */
    float f = 0;
    union { D2D1_RECT_F r[2]; Mat m; D2D1_COLOR_F c; D2D1_POINT_2F p[2]; D2D1_TAG t[2]; UINT32 n[2]; /* sprites: first, count */ };
    void *o[3] = {};                   /* the objects (kept alive by refs) or a block of the list's data */
    ListOp() : r() {}
};
struct CommandList final : Com<CommandList, ID2D1CommandList> {
    Device *dev;
    const void *owner;              /* the context that created it: no other may record into it */
    struct RT *attached = nullptr;  /* whose target it is (that holds a reference) */
    bool closed = false;
    HRESULT error = S_OK;           /* the context's first one while this was its target: Close and every use return it */
    HRESULT usable() const { return closed ? error : D2DERR_WRONG_STATE; }
    bool group = false;             /* cannot be drawn straight onto a target: clears or blends against its own pixels */
    bool synced = false, drawn = false;
    int depth = 0;                  /* of the lists nested in it; limited, as drawing and freeing recurse */
    ListState st;                   /* the state recorded last */
    std::vector<ListOp> ops;
    std::vector<tt::IUnknown *> refs;
    std::vector<void *> blocks;
    std::vector<uint8_t> open;      /* the pushes not popped yet: ListOp::PUSH_CLIP or PUSH_LAYER */
    CommandList(Device *d, const void *o) : dev(d), owner(o) { dev->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1CommandList *>(this), this, this, ObjKind::CommandList); }
    void unpublish() { live_unreg(static_cast<ID2D1CommandList *>(this)); }
    ~CommandList();
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1Image, &IID_ID2D1CommandList }, &IID_ID2D1Image);
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { d2d_get_iface_ms(dev->factory, reinterpret_cast<void **>(f)); }
    HRESULT WINAPI Stream(ID2D1CommandSink *sink) override;
    HRESULT WINAPI Close() override;
    /* recording; a failure is the drawing call's error */
    void sync(const ListState &s);
    HRESULT clear(const D2D1_COLOR_F *c);
    HRESULT glyphs(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, ID2D1Brush *b, UINT32 measuring);
    HRESULT line(D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *b, float w, ID2D1StrokeStyle *s);
    HRESULT geometry(ID2D1Geometry *g, ID2D1Brush *b, float w, ID2D1StrokeStyle *s);
    HRESULT rectangle(const D2D1_RECT_F &r, ID2D1Brush *b, float w, ID2D1StrokeStyle *s);
    HRESULT bitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, float opacity, UINT32 interp, const D2D1_RECT_F *src, const D2D1_MATRIX_4X4_F *persp);
    HRESULT image(ID2D1Image *img, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite);
    HRESULT opacity_mask(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src);
    HRESULT mesh(tt::IUnknown *m, ID2D1Brush *b);
    HRESULT ink(tt::IUnknown *i, ID2D1Brush *b, tt::IUnknown *style);
    HRESULT sprites(tt::IUnknown *batch, UINT32 start, UINT32 n, ID2D1Bitmap *bmp, UINT32 interp, UINT32 options);
    HRESULT gradient_mesh(tt::IUnknown *mesh);
    HRESULT gdi_metafile(tt::IUnknown *mf, const D2D1_POINT_2F *offset);
    HRESULT gdi_metafile1(tt::IUnknown *mf, const D2D1_RECT_F *dst, const D2D1_RECT_F *src);
    HRESULT fill_geometry(ID2D1Geometry *g, ID2D1Brush *b, ID2D1Brush *opacity);
    HRESULT fill_rectangle(const D2D1_RECT_F &r, ID2D1Brush *b);
    HRESULT push_clip(const D2D1_RECT_F &r, UINT32 aa);
    HRESULT push_layer(const D2D1_LAYER_PARAMETERS &p, ID2D1Layer *layer);
    HRESULT pop(UINT32 push);
    bool balance();                 /* pops what is still pushed; true: there was something */
private:
    ListOp &add(UINT32 op) { ListOp &o = ops.emplace_back(); o.op = op; return o; }
    ListOp &add_draw(UINT32 op) { drawn = true; if (st.blend) group = true; return add(op); }
    template <class T> T *keep(T *o) { if (o) { o->AddRef(); refs.push_back(o); } return o; }
    HRESULT brush(ID2D1Brush *b, void **out);
    HRESULT stroke_style(ID2D1StrokeStyle *s);
    HRESULT check_geometry(ID2D1Geometry *g);
    HRESULT take_image(ID2D1Image *&img);   /* may it be in this list? An effect becomes a copy, which the list keeps */
};
static inline __attribute__((always_inline)) Pin<CommandList> list_of(ID2D1Image *img)
{
    return live_pin<CommandList>(img, ObjKind::CommandList);
}
void rt_detach_list(struct RT *rt);   /* the list was closed while it was rt's target */
/* in device pixels, where pens the transforms do not scale have their width; world: the list's DIPs to them;
 * an empty list: all 0; everything: +-FLT_MAX */
HRESULT list_bounds(CommandList *l, const Mat &world, float dpix, float dpiy, D2D1_RECT_F *out);
D2D1_RECT_F bounds_of(const Mat &m, const D2D1_RECT_F &r);   /* the box of the transformed rectangle */
/* Publish a newly-created D2D COM object into the live table and safely store *out (releasing on fault). */
template <class Out, class Obj>
static inline HRESULT d2d_publish_out(Out **out, Obj *obj, Out *iface)
{
    obj->publish();
    if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) {
        obj->Release();
        return E_POINTER;
    }
    return S_OK;
}
template <class Out, class Obj>
static inline HRESULT d2d_publish_out(Out **out, Obj *obj)
{
    return d2d_publish_out(out, obj, static_cast<Out *>(obj));
}
/* Safely poke an already-published COM object to guest *out (releasing outside FLock on failure). */
template <class Out, class Obj>
static inline HRESULT d2d_poke_published(Out **out, Obj *obj, HRESULT hr = S_OK)
{
    if (FAILED(hr)) {
        if (obj) obj->Release();
        return hr;
    }
    Out *p = static_cast<Out *>(obj);
    if (!tt_probe_poke_copy(out, &p, sizeof(p))) {
        if (obj) obj->Release();
        return E_POINTER;
    }
    return hr;
}
/* defined in one of d2d1.cpp and d2d1_target.cpp and used by the other */
HRESULT bitmap_create(Device *d, D2D1_SIZE_U size, const void *data, UINT32 pitch, D2D1_PIXEL_FORMAT pf, float dx, float dy,
                             UINT32 options, Bitmap **out);
HRESULT bitmap_wrap(Device *d, void *tex, D2D1_PIXEL_FORMAT pf, float dx, float dy, Bitmap **out);
/* the pixels of a WIC source (want NULL: the source's own format); calls application code, under the factory lock
 * only from ImageSource::ensure (a draw decodes the image source it needs) */
HRESULT bitmap_from_wic(Device *d, IWICBitmapSource_ *src, const D2D1_PIXEL_FORMAT *want, float dx, float dy, UINT32 options, Bitmap **out);
/* ---- ink, sprite batches, image sources (src/d2d1_ink.cpp) ---- */
HRESULT ink_create(Factory *f, const D2D1_INK_POINT *start, tt::IUnknown **out);
HRESULT ink_style_create(Factory *f, const D2D1_INK_STYLE_PROPERTIES *p, tt::IUnknown **out);
/* the ink of f under m, flattened to tol: convex pieces that all turn the same way, to be filled with the nonzero
 * rule (out NULL: only the checks). E_INVALIDARG: not Titania's ink or ink style; D2DERR_WRONG_FACTORY: of another
 * factory (f NULL: any) */
HRESULT ink_polys(tt::IUnknown *ink, tt::IUnknown *style, Factory *f, const Mat &m, float tol, std::vector<Poly> *out,
                  bool flat = false);   /* flat: also pieces without area (their extreme points), for bounds */
struct Sprite { D2D1_RECT_F dst; D2D1_RECT_U src; D2D1_COLOR_F color; Mat xf; };
constexpr D2D1_RECT_U SPRITE_WHOLE = { 0, 0, 0xffffffff, 0xffffffff };   /* the source rectangle of a sprite without one */
HRESULT sprite_batch_create(Device *d, tt::IUnknown **out);
/* sprites [start, start + n) of the batch; E_INVALIDARG: not a batch or not that many sprites;
 * D2DERR_WRONG_FACTORY, D2DERR_WRONG_RESOURCE_DOMAIN: not of d's factory or device (d NULL: any) */
HRESULT sprites_of(tt::IUnknown *batch, Device *d, UINT32 start, UINT32 n, const Sprite **out,
                   tt::ComPtr<tt::IUnknown> *pin = nullptr);
HRESULT image_source_create(Device *d, IWICBitmapSource_ *src, UINT32 options, UINT32 alpha, tt::IUnknown **out);
HRESULT image_source_from_dxgi(Device *d, tt::IUnknown **surfaces, UINT32 n, UINT32 space, UINT32 options, tt::IUnknown **out);
HRESULT transformed_image_source_create(Device *d, tt::IUnknown *src, const D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES *p, tt::IUnknown **out);
HRESULT color_context_create(Factory *f, UINT32 space, const BYTE *profile, UINT32 n, ID2D1ColorContext **out);
HRESULT color_context_from_dxgi(Factory *f, UINT32 space, ID2D1ColorContext1 **out);
HRESULT color_context_simple(Factory *f, const D2D1_SIMPLE_COLOR_PROFILE *p, ID2D1ColorContext1 **out);
HRESULT color_context_from_file(Factory *f, const WCHAR *name, ID2D1ColorContext **out);
HRESULT color_context_from_wic(Factory *f, IWICColorContext_ *wic, ID2D1ColorContext **out);
/* after creating a bitmap (hr) with a colour context from its properties: both or nothing */
HRESULT bitmap_color(HRESULT hr, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **b);
static inline __attribute__((always_inline)) Pin<BrushCore> brush_core(ID2D1Brush *b)
{
    return live_pin_or_qi<BrushCore>(b, IID_ID2D1Brush, ObjKind::Brush);
}
ID2D1Brush *brush_clone(const BrushCore &c);
HRESULT create_stops(Factory *f, const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 gamma, UINT32 extend, GradientStops **out);
bool format_ok(const D2D1_PIXEL_FORMAT &pf);
HRESULT make_device(Factory *f, void *d3d_dev, bool own, Device **out);
/* SVG documents (src/d2d1_svg.cpp): out is an ID2D1SvgDocument; drawing fails with what EndDraw reports */
HRESULT svg_create_document(Factory *f, tt::IUnknown *stream, D2D1_SIZE_F viewport, tt::IUnknown **out);
HRESULT svg_draw_document(ID2D1DeviceContext *dc, Factory *f, tt::IUnknown *doc);
/* SVG glyph styles, gradient meshes, GDI metafiles, print control (src/d2d1.cpp) */
HRESULT svg_glyph_style_create(Factory *f, tt::IUnknown **out);
HRESULT svg_glyph_style_check(tt::IUnknown *style, Factory *f, ID2D1Brush **fill_out = nullptr);
HRESULT gradient_mesh_create(Device *d, const D2D1_GRADIENT_MESH_PATCH *patches, UINT32 n, tt::IUnknown **out);
HRESULT gradient_mesh_patches(tt::IUnknown *mesh, Device *d, const D2D1_GRADIENT_MESH_PATCH **out, UINT32 *count,
                              tt::ComPtr<tt::IUnknown> *pin = nullptr);
HRESULT gradient_mesh_bounds(tt::IUnknown *mesh, Device *d, const Mat &xf, D2D1_RECT_F *bounds);
HRESULT gdi_metafile_check(tt::IUnknown *mf, Factory *f, D2D1_RECT_F *bounds = nullptr);
HRESULT gdi_metafile_play(tt::IUnknown *mf, Factory *f);
static inline __attribute__((always_inline)) Pin<StateBlock> state_block_of(ID2D1DrawingStateBlock *b)
{
    return live_pin<StateBlock>(b, ObjKind::StateBlock);
}
UINT system_dpi();
} // namespace d2d
