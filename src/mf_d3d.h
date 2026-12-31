/*
 * Direct3D 11 for Media Foundation (src/mfdxgi.cpp, src/mfreader.cpp, src/mfengine.cpp): the few
 * ID3D11Device/ID3D11DeviceContext/ID3D11Texture2D methods Titania calls on the application's device
 * (DXVK), by vtable slot (d3d11.h order), and the DXGI device manager / DXGI surface buffer
 * interfaces (mfobjects.h). Decoding stays on the CPU (FFmpeg); frames reach textures through the
 * immediate context (UpdateSubresource, or Map for dynamic and staging textures).
 */
#pragma once
#include "mf.h"
#include "util/com_slots.h"
#include <type_traits>

TT_GUID(IID_IMFDXGIDeviceManager, 0xeb533d5d, 0x2db6, 0x40f8, 0x97, 0xa9, 0x49, 0x46, 0x92, 0x01, 0x4f, 0x07);
TT_GUID(IID_IMFDXGIBuffer, 0xe7174cfa, 0x1c9e, 0x48b1, 0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58);
TT_GUID(IID_IMF2DBuffer2, 0x33ae5ea6, 0x4316, 0x436f, 0x8d, 0xdd, 0xd7, 0x3d, 0x22, 0xf8, 0x29, 0xec);
TT_GUID(IID_ID3D11Device, 0xdb6f6ddb, 0xac77, 0x4e88, 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40);
TT_GUID(IID_ID3D11Texture2D, 0x6f15aaf2, 0xd208, 0x4e89, 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c);
TT_GUID(IID_IDXGIKeyedMutex, 0x9d8e1289, 0xd7b3, 0x465f, 0x81, 0x26, 0x25, 0x0e, 0x34, 0x9a, 0xf8, 0x5d);
TT_GUID(IID_ID3D10Multithread, 0x9b7e4e00, 0x342c, 0x4106, 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0);
TT_GUID(IID_ID3D12Device, 0x189819f1, 0x1db6, 0x4b57, 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7);
TT_GUID(IID_ID3D12Resource, 0x696442be, 0xa72e, 0x4059, 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad);
TT_GUID(MF_SOURCE_READER_D3D_MANAGER, 0xec822da2, 0xe1e9, 0x4b29, 0xa0, 0xd8, 0x56, 0x3c, 0x71, 0x9f, 0x52, 0x69);
TT_GUID(MF_SOURCE_READER_DISABLE_DXVA, 0xaa456cfd, 0x3943, 0x4a1e, 0xa7, 0x7d, 0x18, 0x38, 0xc0, 0xea, 0x2e, 0x35);
TT_GUID(MF_SA_D3D11_BINDFLAGS, 0xeacf97ad, 0x065c, 0x4408, 0xbe, 0xe3, 0xfd, 0xcb, 0xfd, 0x12, 0x8b, 0xe2);
TT_GUID(MF_SA_D3D11_USAGE, 0xe85fe442, 0x2ca3, 0x486e, 0xa9, 0xc7, 0x10, 0x9d, 0xda, 0x60, 0x98, 0x80);
TT_GUID(MF_SA_D3D11_SHARED, 0x7b8f32c3, 0x6d96, 0x4b89, 0x92, 0x03, 0xdd, 0x38, 0xb6, 0x14, 0x14, 0xf3);
TT_GUID(MF_SA_D3D11_SHARED_WITHOUT_MUTEX, 0x39dbd44d, 0x2e44, 0x4931, 0xa4, 0xc8, 0x35, 0x2d, 0x3d, 0xc4, 0x21, 0x15);

constexpr HRESULT MF_E_DXGI_DEVICE_NOT_INITIALIZED = (HRESULT)0x80041000, MF_E_DXGI_NEW_VIDEO_DEVICE = (HRESULT)0x80041001,
    MF_E_DXGI_VIDEO_DEVICE_LOCKED = (HRESULT)0x80041002, E_HANDLE_ = (HRESULT)0x80070006,
    HRESULT_ERROR_WAS_LOCKED = (HRESULT)0x800702CD, HRESULT_ERROR_WAS_UNLOCKED = (HRESULT)0x800702CB,
    HRESULT_ERROR_OBJECT_ALREADY_EXISTS = (HRESULT)0x80071392, MF_E_UNEXPECTED = (HRESULT)0xC00D36BB;

/* DXGI_FORMAT values Media Foundation produces or converts into */
enum : UINT { DXGI_R16G16B16A16_FLOAT_ = 10, DXGI_R10G10B10A2_UNORM_ = 24, DXGI_R8G8B8A8_TYPELESS_ = 27, DXGI_R8G8B8A8_UNORM_ = 28,
              DXGI_R8G8B8A8_SRGB_ = 29, DXGI_B8G8R8A8_UNORM_ = 87, DXGI_B8G8R8X8_UNORM_ = 88, DXGI_B8G8R8A8_TYPELESS_ = 90,
              DXGI_B8G8R8A8_SRGB_ = 91, DXGI_B8G8R8X8_TYPELESS_ = 92, DXGI_B8G8R8X8_SRGB_ = 93, DXGI_AYUV_ = 100,
              DXGI_NV12_ = 103, DXGI_P010_ = 104, DXGI_YUY2_ = 107 };
enum : UINT { D3D11_USAGE_DEFAULT_, D3D11_USAGE_IMMUTABLE_, D3D11_USAGE_DYNAMIC_, D3D11_USAGE_STAGING_ };
enum : UINT { D3D11_MAP_READ_ = 1, D3D11_MAP_WRITE_ = 2, D3D11_MAP_READ_WRITE_ = 3, D3D11_MAP_WRITE_DISCARD_ = 4 };
enum : UINT { D3D11_BIND_SHADER_RESOURCE_ = 0x8, D3D11_BIND_RENDER_TARGET_ = 0x20, D3D11_BIND_DECODER_ = 0x200,
              D3D11_CPU_ACCESS_WRITE_ = 0x10000, D3D11_CPU_ACCESS_READ_ = 0x20000 };
enum : UINT { D3D11_RESOURCE_MISC_SHARED_ = 0x2u, D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX_ = 0x100u,
              D3D11_RESOURCE_MISC_SHARED_NTHANDLE_ = 0x800u };
struct D3D11_TEXTURE2D_DESC_ { UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags; };
struct D3D11_MAPPED_SUBRESOURCE_ { void *pData; UINT RowPitch, DepthPitch; };
struct D3D11_BOX_ { UINT left, top, front, right, bottom, back; };
struct D3D11_QUERY_DESC_ { UINT Query, MiscFlags; };

/* ID3D11* methods by vtable slot: every one of them takes the object first (ms_abi) */
namespace tt_d3d {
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
inline tt::IUnknown *unk(void *p) { return (tt::IUnknown *)p; }
inline ULONG release(void *p)
{
    void *fn = nullptr;
    if (!p || !tt_peek_com_slot(p, 2, &fn, false)) return 0;
    tt::AppCall app;
    return ((ULONG (WINAPI *)(void *))fn)(p);
}
/* ID3D11DeviceChild::GetDevice (AddRef'd) */
inline void *device_of(void *child) { void *d = nullptr; if (child) call<void>(child, 3, &d); return d; }
inline void tex_desc(void *tex, D3D11_TEXTURE2D_DESC_ *d) { if (tex) call<void>(tex, 10, d); else memset(d, 0, sizeof *d); }
inline HRESULT create_tex2d(void *dev, const D3D11_TEXTURE2D_DESC_ *d, void **out) { return dev ? call<HRESULT>(dev, 5, d, (const void *)nullptr, out) : E_FAIL; }
/* ID3D11Device::GetImmediateContext (AddRef'd) */
inline void *immediate_context(void *dev) { void *c = nullptr; if (dev) call<void>(dev, 40, &c); return c; }
inline HRESULT map(void *ctx, void *res, UINT sub, UINT type, D3D11_MAPPED_SUBRESOURCE_ *m) { return ctx ? call<HRESULT>(ctx, 14, res, sub, type, (UINT)0, m) : E_FAIL; }
inline void unmap(void *ctx, void *res, UINT sub) { if (ctx) call<void>(ctx, 15, res, sub); }
inline void copy_region(void *ctx, void *dst, UINT dsub, void *src, UINT ssub) { if (ctx) call<void>(ctx, 46, dst, dsub, (UINT)0, (UINT)0, (UINT)0, src, ssub, (const D3D11_BOX_ *)nullptr); }
/* ID3D10Multithread (on the device): SetMultithreadProtected = 5, GetMultithreadProtected = 6 */
inline void protect(void *dev)
{
    void *qi_fn = nullptr;
    if (!dev || !tt_peek_com_slot(dev, 0, &qi_fn, false)) return;
    void *mt = nullptr;
    HRESULT hr;
    GUID iid = IID_ID3D10Multithread;
    asm volatile("" : "+m"(iid));
    { tt::AppCall app; hr = ((HRESULT (WINAPI *)(void *, const GUID &, void **))qi_fn)(dev, iid, &mt); }
    if (hr < 0 || !mt) return;
    if (!call<BOOL>(mt, 6)) call<BOOL>(mt, 5, (BOOL)TRUE);
    release(mt);
}
inline void update(void *ctx, void *dst, UINT sub, const D3D11_BOX_ *box, const void *data, UINT pitch, UINT depth) { if (ctx) call<void>(ctx, 48, dst, sub, box, data, pitch, depth); }
inline HRESULT create_query(void *dev, const D3D11_QUERY_DESC_ *qd, void **out) { return dev ? call<HRESULT>(dev, 24, qd, out) : E_FAIL; }
inline void end_query(void *ctx, void *q) { if (ctx && q) call<void>(ctx, 28, q); }
inline HRESULT get_data(void *ctx, void *q, void *data, UINT size, UINT flags) { return (ctx && q) ? call<HRESULT>(ctx, 29, q, data, size, flags) : E_FAIL; }
inline void flush(void *ctx) { if (ctx) call<void>(ctx, 111); }
inline bool is_shared_misc(UINT misc) { return (misc & (D3D11_RESOURCE_MISC_SHARED_ | D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX_ | D3D11_RESOURCE_MISC_SHARED_NTHANDLE_)) != 0; }
/* IDXGIKeyedMutex: IUnknown 0..2, IDXGIObject 3..6, IDXGIDeviceSubObject 7, AcquireSync 8, ReleaseSync 9 */
inline HRESULT km_acquire(void *km, UINT64 key, DWORD timeout_ms) { return km ? call<HRESULT>(km, 8, key, timeout_ms) : E_INVALIDARG; }
inline HRESULT km_release(void *km, UINT64 key) { return km ? call<HRESULT>(km, 9, key) : E_INVALIDARG; }
}

inline bool tt_mf_d3d11_shared_misc(IMFAttributes_ *a, UINT *misc_out)
{
    if (!a || !misc_out) return false;
    UINT32 sh_nm = 0, sh = 0;
    HRESULT hr_nm, hr_sh;
    GUID k_nm = MF_SA_D3D11_SHARED_WITHOUT_MUTEX, k_sh = MF_SA_D3D11_SHARED;
    asm volatile("" : "+m"(k_nm), "+m"(k_sh));
    {
        tt::AppCall app;
        hr_nm = a->GetUINT32(k_nm, &sh_nm);
        hr_sh = a->GetUINT32(k_sh, &sh);
    }
    if (hr_nm < 0 && hr_sh < 0) return false;
    if (hr_nm >= 0 && sh_nm) *misc_out = D3D11_RESOURCE_MISC_SHARED_;
    else if (hr_sh >= 0 && sh) *misc_out = D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX_;
    else *misc_out = 0;
    return true;
}

struct IMF2DBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI Lock2D(BYTE **scanline0, LONG *pitch) = 0;
    virtual HRESULT WINAPI Unlock2D() = 0;
    virtual HRESULT WINAPI GetScanline0AndPitch(BYTE **scanline0, LONG *pitch) = 0;
    virtual HRESULT WINAPI IsContiguousFormat(BOOL *contiguous) = 0;
    virtual HRESULT WINAPI GetContiguousLength(DWORD *len) = 0;
    virtual HRESULT WINAPI ContiguousCopyTo(BYTE *dst, DWORD len) = 0;
    virtual HRESULT WINAPI ContiguousCopyFrom(const BYTE *src, DWORD len) = 0;
};
struct IMF2DBuffer2_ : IMF2DBuffer_ {
    virtual HRESULT WINAPI Lock2DSize(DWORD flags, BYTE **scanline0, LONG *pitch, BYTE **start, DWORD *len) = 0;
    virtual HRESULT WINAPI Copy2DTo(IMF2DBuffer2_ *dst) = 0;
};
struct IMFDXGIBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI GetResource(const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetSubresourceIndex(UINT *index) = 0;
    virtual HRESULT WINAPI GetUnknown(const GUID &key, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI SetUnknown(const GUID &key, tt::IUnknown *unk) = 0;
};
struct IMFDXGIDeviceManager_ : tt::IUnknown {
    virtual HRESULT WINAPI CloseDeviceHandle(HANDLE h) = 0;
    virtual HRESULT WINAPI GetVideoService(HANDLE h, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockDevice(HANDLE h, const GUID &iid, void **out, BOOL block) = 0;
    virtual HRESULT WINAPI OpenDeviceHandle(HANDLE *h) = 0;
    virtual HRESULT WINAPI ResetDevice(tt::IUnknown *device, UINT token) = 0;
    virtual HRESULT WINAPI TestDevice(HANDLE h) = 0;
    virtual HRESULT WINAPI UnlockDevice(HANDLE h, BOOL save) = 0;
};

/* bytes of one row (width pixels) and the number of rows (all planes) of a DXGI format; false if
 * Media Foundation does not handle it */
bool tt_mf_dxgi_layout(UINT format, UINT width, UINT height, UINT *row_bytes, UINT *rows);
/* a DXGI surface buffer on subresource `sub` of a D3D11 texture (MFCreateDXGISurfaceBuffer) */
HRESULT tt_mf_create_dxgi_buffer(tt::IUnknown *texture, UINT sub, bool bottom_up, IMFMediaBuffer_ **out);
/* a DXGI buffer wrapping a D3D12 ID3D12Resource (for IMFVideoSampleAllocator D3D12 samples) */
HRESULT tt_mf_create_d3d12_buffer(tt::IUnknown *resource, UINT sub, UINT width, UINT height, UINT format, IMFMediaBuffer_ **out);
/* writes a CPU image (rows of row_bytes, `pitch` apart; NV12: the UV rows follow the Y rows) into
 * subresource `sub` of a 2D texture of the same size and format, on its device's immediate context */
HRESULT tt_mf_d3d11_write(void *texture, UINT sub, const BYTE *data, UINT pitch);

/* textures the source reader decodes into, reused once the application released the sample */
struct TtTexturePool;
TtTexturePool *tt_mf_texture_pool_create(void);
void tt_mf_texture_pool_pin(TtTexturePool *p);
void tt_mf_texture_pool_unpin(TtTexturePool *p);
bool tt_mf_texture_pool_unpin_nostop(TtTexturePool *p);
void tt_mf_texture_pool_unpin_at_end(void *p);
void tt_mf_texture_pool_drain_retired(void);
void tt_mf_texture_pool_release(TtTexturePool *p);   /* the owner lets go; buffers still out keep it alive */
/* a buffer over a texture of the pool (w x h, format, bind flags) on `device`, holding the CPU image */
HRESULT tt_mf_texture_pool_buffer(TtTexturePool *p, void *device, UINT w, UINT h, UINT format, UINT bind,
                                  const BYTE *data, UINT pitch, IMFMediaBuffer_ **out);
HRESULT tt_mf_texture_pool_buffer_ex(TtTexturePool *p, void *device, UINT w, UINT h, UINT format, UINT bind, UINT misc,
                                     const BYTE *data, UINT pitch, IMFMediaBuffer_ **out, UINT usage = D3D11_USAGE_DEFAULT_);
