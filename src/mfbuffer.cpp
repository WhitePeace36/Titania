/*
 * Media Foundation video buffers and their allocator: 2D buffers in system memory
 * (MFCreate2DMediaBuffer: IMF2DBuffer2 with Windows' row alignment of 64 bytes, 128 for the planar
 * 4:2:0 formats, and the contiguous copy that Lock hands out), MFCreateMediaBufferFromMediaType, and
 * the video sample allocator (MFCreateVideoSampleAllocatorEx in mfplat, MFCreateVideoSampleAllocator in
 * evr): tracked samples (src/mfplat.cpp) in a pool, over 2D buffers or, with a DXGI device manager,
 * over textures of its device (MFCreateDXGISurfaceBuffer's buffers, src/mfdxgi.cpp).
 */
#include "mf_d3d.h"
#include "com.h"
#include "mf_attr.h"
#include "mf_dxva_ifaces.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <vector>
#include <algorithm>
#include <new>


using namespace tt_mfattr;

namespace {
using tt::StackGuid;
template <class Fn>
static inline HRESULT with_sg(const GUID &src, Fn &&fn)
{
    StackGuid sg(src);
    if (!sg) return E_OUTOFMEMORY;
    return fn(static_cast<const GUID &>(sg));
}
}

TT_GUID(IID_IMFVideoSampleAllocator, 0x86cbc910, 0xe533, 0x4751, 0x8e, 0x3b, 0xf1, 0x9b, 0x5b, 0x80, 0x6a, 0x03);
TT_GUID(IID_IMFVideoSampleAllocatorEx, 0x545b3a48, 0x3283, 0x4f62, 0x86, 0x6f, 0xa6, 0x2d, 0x8f, 0x59, 0x8f, 0x9f);
TT_GUID(IID_IMFVideoSampleAllocatorCallback, 0x992388b4, 0x3372, 0x4f67, 0x8b, 0x6f, 0xc8, 0x4c, 0x07, 0x1f, 0x47, 0x51);
TT_GUID(MF_SA_BUFFERS_PER_SAMPLE, 0x873c5171, 0x1e3d, 0x4e25, 0x98, 0x8d, 0xb4, 0x33, 0xce, 0x04, 0x19, 0x83);
TT_GUID(MF_MT_D3D_RESOURCE_VERSION, 0x174f1e85, 0xfe26, 0x453d, 0xb5, 0x2e, 0x5b, 0xdd, 0x4e, 0x55, 0xb9, 0x44);
TT_GUID(MF_MT_D3D12_TEXTURE_LAYOUT, 0x97c85caa, 0x0beb, 0x4ee1, 0x97, 0x15, 0xf2, 0x2f, 0xad, 0x8c, 0x10, 0xf5);
TT_GUID(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET, 0xeeac2585, 0x3430, 0x498c, 0x84, 0xa2, 0x77, 0xb1, 0xbb, 0xa5, 0x70, 0xf6);
TT_GUID(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL, 0xb1138dc3, 0x01d5, 0x4c14, 0x9b, 0xdc, 0xcd, 0xc9, 0x33, 0x6f, 0x55, 0xb9);
TT_GUID(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, 0x82c85647, 0x5057, 0x4960, 0x95, 0x59, 0xf4, 0x5b, 0x8e, 0x27, 0x14, 0x27);
TT_GUID(MF_MT_D3D12_RESOURCE_FLAG_DENY_SHADER_RESOURCE, 0xba06bfac, 0xffe3, 0x474a, 0xab, 0x55, 0x16, 0x1e, 0xe4, 0x41, 0x7a, 0x2e);
TT_GUID(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_CROSS_ADAPTER, 0xa6a1e439, 0x2f96, 0x4ab5, 0x98, 0xdc, 0xad, 0xf7, 0x49, 0x73, 0x50, 0x5d);
TT_GUID(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_SIMULTANEOUS_ACCESS, 0x0a4940b2, 0xcfd6, 0x4738, 0x9d, 0x02, 0x98, 0x11, 0x37, 0x34, 0x01, 0x5a);
TT_GUID(MF_SA_D3D12_HEAP_FLAGS, 0x496b3266, 0xd28f, 0x4f8c, 0x93, 0xa7, 0x4a, 0x59, 0x6b, 0x1a, 0x31, 0xa1);
TT_GUID(MF_SA_D3D12_HEAP_TYPE, 0x56f26a76, 0xbbc1, 0x4ce0, 0xbb, 0x11, 0xe2, 0x23, 0x68, 0xd8, 0x74, 0xed);
constexpr HRESULT MF_E_SAMPLEALLOCATOR_EMPTY = (HRESULT)0xC00D4A3E;

struct D3D12_HEAP_PROPERTIES_ { UINT Type, CPUPageProperty, MemoryPoolPreference, CreationNodeMask, VisibleNodeMask; };
struct D3D12_RESOURCE_DESC_ {
    UINT Dimension;
    alignas(8) uint64_t Alignment;
    alignas(8) uint64_t Width;
    UINT Height;
    uint16_t DepthOrArraySize, MipLevels;
    UINT Format, SampleCount, SampleQuality, Layout, Flags;
};
static_assert(sizeof(D3D12_HEAP_PROPERTIES_) == 20 && sizeof(D3D12_RESOURCE_DESC_) == 56);
static_assert(offsetof(D3D12_RESOURCE_DESC_, Alignment) == 8 && offsetof(D3D12_RESOURCE_DESC_, Width) == 16 &&
              offsetof(D3D12_RESOURCE_DESC_, Height) == 24 && offsetof(D3D12_RESOURCE_DESC_, Flags) == 48);

/* applications implement these (IMFVideoSampleAllocatorNotify(Ex)): outside the anonymous namespace */
struct IMFVideoSampleAllocatorNotify_ : tt::IUnknown {
    virtual HRESULT WINAPI NotifyRelease() = 0;
};
struct IMFVideoSampleAllocator_ : tt::IUnknown {
    virtual HRESULT WINAPI SetDirectXManager(tt::IUnknown *manager) = 0;
    virtual HRESULT WINAPI UninitializeSampleAllocator() = 0;
    virtual HRESULT WINAPI InitializeSampleAllocator(DWORD count, IMFMediaType_ *type) = 0;
    virtual HRESULT WINAPI AllocateSample(IMFSample_ **out) = 0;
};
struct IMFVideoSampleAllocatorEx_ : IMFVideoSampleAllocator_ {
    virtual HRESULT WINAPI InitializeSampleAllocatorEx(DWORD initial, DWORD max, IMFAttributes_ *attrs, IMFMediaType_ *type) = 0;
};
struct IMFVideoSampleAllocatorCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI SetCallback(IMFVideoSampleAllocatorNotify_ *notify) = 0;
    virtual HRESULT WINAPI GetFreeSampleCount(LONG *n) = 0;
};
/* D3D9 surface interface & structs for MFCreateDXSurfaceBuffer (outside anonymous namespace:
 * Titania calls methods on application/DXVK IDirect3DSurface9 objects, d3d9.h vtable order) */
struct D3DSURFACE_DESC_ {
    DWORD Format, Type, Usage, Pool, MultiSampleType, MultiSampleQuality;
    UINT Width, Height;
};
static_assert(sizeof(D3DSURFACE_DESC_) == 32);
struct D3DLOCKED_RECT_ {
    INT Pitch;
    void *pBits;
};
static_assert(sizeof(D3DLOCKED_RECT_) == (TT_64 ? 16 : 8));
extern HRESULT tt_mf_create_video_sample(IMFSample_ **out);
static WINAPI HRESULT tt_MFCreateDXSurfaceBuffer(const GUID *riid, tt::IUnknown *surface, BOOL bottom_up, IMFMediaBuffer_ **out);
TT_GUID(IID_IDirect3DDeviceManager9_buf, 0xa0cade0f, 0x06d5, 0x4cf4, 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75);
struct IDirect3DDeviceManager9_buf : tt::IUnknown {
    virtual HRESULT WINAPI ResetDevice(tt::IUnknown *device, UINT token) = 0;
    virtual HRESULT WINAPI OpenDeviceHandle(HANDLE *handle) = 0;
    virtual HRESULT WINAPI CloseDeviceHandle(HANDLE handle) = 0;
    virtual HRESULT WINAPI TestDevice(HANDLE handle) = 0;
    virtual HRESULT WINAPI LockDevice(HANDLE handle, void **device, BOOL block) = 0;
    virtual HRESULT WINAPI UnlockDevice(HANDLE handle, BOOL save_state) = 0;
    virtual HRESULT WINAPI GetVideoService(HANDLE handle, const GUID &riid, void **service) = 0;
};
struct IDirect3DSurface9_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDevice(void **dev) = 0;
    virtual HRESULT WINAPI SetPrivateData(const GUID &guid, const void *data, DWORD size, DWORD flags) = 0;
    virtual HRESULT WINAPI GetPrivateData(const GUID &guid, void *data, DWORD *size) = 0;
    virtual HRESULT WINAPI FreePrivateData(const GUID &guid) = 0;
    virtual DWORD WINAPI SetPriority(DWORD prio) = 0;
    virtual DWORD WINAPI GetPriority() = 0;
    virtual void WINAPI PreLoad() = 0;
    virtual DWORD WINAPI GetType() = 0;
    virtual HRESULT WINAPI GetContainer(const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetDesc(D3DSURFACE_DESC_ *desc) = 0;
    virtual HRESULT WINAPI LockRect(D3DLOCKED_RECT_ *rect, const RECT *r, DWORD flags) = 0;
    virtual HRESULT WINAPI UnlockRect() = 0;
    virtual HRESULT WINAPI GetDC(HDC *hdc) = 0;
    virtual HRESULT WINAPI ReleaseDC(HDC hdc) = 0;
};

namespace {
constexpr DWORD fcc(char a, char b, char c, char d) { return (DWORD)(BYTE)a | (DWORD)(BYTE)b << 8 | (DWORD)(BYTE)c << 16 | (DWORD)(BYTE)d << 24; }
enum : DWORD { LOCK_READ = 1, LOCK_WRITE = 2, LOCK_READWRITE = 3 };   /* MF2DBuffer_LockFlags */

/* ================================================================== 2D buffers in system memory */

class Buffer2D;
class TwoD final : public IMF2DBuffer2_ {
public:
    Buffer2D *b;
    explicit TwoD(Buffer2D *o) : b(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Lock2D(BYTE **scanline0, LONG *pitch) override;
    HRESULT WINAPI Unlock2D() override;
    HRESULT WINAPI GetScanline0AndPitch(BYTE **scanline0, LONG *pitch) override;
    HRESULT WINAPI IsContiguousFormat(BOOL *contiguous) override;
    HRESULT WINAPI GetContiguousLength(DWORD *len) override;
    HRESULT WINAPI ContiguousCopyTo(BYTE *dst, DWORD len) override;
    HRESULT WINAPI ContiguousCopyFrom(const BYTE *src, DWORD len) override;
    HRESULT WINAPI Lock2DSize(DWORD flags, BYTE **scanline0, LONG *pitch, BYTE **start, DWORD *len) override;
    HRESULT WINAPI Copy2DTo(IMF2DBuffer2_ *dst) override;
};
class GetService2D final : public IMFGetService_ {
public:
    Buffer2D *b;
    explicit GetService2D(Buffer2D *o) : b(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &, const GUID &, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return E_NOTIMPL;
    }
};

class Buffer2D final : public tt::Com<Buffer2D, IMFMediaBuffer_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    TwoD twod_{ this };
    GetService2D svc_{ this };
    BYTE *raw_ = nullptr, *data_ = nullptr;   /* data_: the first byte in memory (the last row if bottom-up) */
    DWORD max_ = 0, cur_ = 0;
    UINT width_ = 0, height_ = 0;       /* row bytes of the first plane, rows of it */
    UINT pitch_ = 0;                    /* bytes from one row to the next in memory */
    bool bottom_up_ = false, planar420_ = false;
    DWORD plane_size_ = 0;              /* the contiguous image */
    BYTE *linear_ = nullptr;            /* Lock() on a non-contiguous layout: a contiguous copy */
    unsigned linear_locks_ = 0, locks_ = 0;
    DWORD lock_flags_ = 0;

    ~Buffer2D() { free(linear_); free(raw_); pthread_mutex_destroy(&lock_); }
    bool contiguous() const { return pitch_ == width_ && !bottom_up_; }
    BYTE *scanline0() const { return bottom_up_ && height_ ? data_ + (size_t)pitch_ * (height_ - 1) : data_; }
    /* the image between two layouts given by the first plane's pitch (memory order: rows start at
     * `dst`/`src`); planar 4:2:0 chroma rows are half as wide at half the pitch */
    void copy_image(BYTE *dst, UINT dpitch, const BYTE *src, UINT spitch) const
    {
        UINT rows = height_;
        if (!planar420_) rows = plane_size_ / (width_ ? width_ : 1);
        for (UINT i = 0; i < rows; i++) memcpy(dst + (size_t)i * dpitch, src + (size_t)i * spitch, width_);
        if (!planar420_) return;
        dst += (size_t)dpitch * height_; src += (size_t)spitch * height_;
        for (UINT i = 0; i < height_; i++) memcpy(dst + (size_t)i * (dpitch / 2), src + (size_t)i * (spitch / 2), width_ / 2);
    }
    bool copy_image_safe(BYTE *dst, UINT dpitch, const BYTE *src, UINT spitch) const
    {
        UINT rows = height_;
        if (!planar420_) rows = width_ ? plane_size_ / width_ : 0;
        for (UINT i = 0; i < rows; i++)
            if (!tt_poke_copy(dst + (size_t)i * dpitch, src + (size_t)i * spitch, width_)) return false;
        if (!planar420_) return true;
        dst += (size_t)dpitch * height_; src += (size_t)spitch * height_;
        for (UINT i = 0; i < height_; i++)
            if (!tt_poke_copy(dst + (size_t)i * (dpitch / 2), src + (size_t)i * (spitch / 2), width_ / 2)) return false;
        return true;
    }
    template <class Lock = tt::ScopedLock>
    HRESULT lock2d(DWORD flags, BYTE **scan0, LONG *pitch, BYTE **start, DWORD *len)
    {
        if (!scan0 || !pitch || !tt_mem_writable(scan0, sizeof(*scan0)) || !tt_mem_writable(pitch, sizeof(*pitch))) return E_POINTER;
        if (start && !tt_mem_writable(start, sizeof(*start))) return E_POINTER;
        if (len && !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        BYTE *s0 = nullptr;
        LONG p = 0;
        BYTE *st = nullptr;
        DWORD mx = 0;
        {
            Lock l(lock_);
            if (linear_locks_) return MF_E_UNEXPECTED;
            if (!locks_) lock_flags_ = flags;
            else if (lock_flags_ == LOCK_WRITE && flags != LOCK_WRITE) return HRESULT_ERROR_WAS_LOCKED;   /* the first lock's flags count */
            locks_++;
            s0 = scanline0();
            p = bottom_up_ ? -(LONG)pitch_ : (LONG)pitch_;
            st = data_;
            mx = max_;
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), (uint32_t)p) ||
            (len && !tt::com_poke_u32_ms(len, mx)) ||
            (start && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(start), st)) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(scan0), s0)) {
            if (start) (void)tt::com_clear(start);
            (void)tt::com_clear(scan0);
            unlock2d<Lock>();
            return E_POINTER;
        }
        return S_OK;
    }
    template <class Lock = tt::ScopedLock>
    HRESULT unlock2d()
    {
        Lock l(lock_);
        if (!locks_) return HRESULT_ERROR_WAS_UNLOCKED;
        if (!--locks_) lock_flags_ = 0;
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (guid_eq(g, IID_IMF2DBuffer) || guid_eq(g, IID_IMF2DBuffer2))
            return tt::com_publish(out, static_cast<IMF2DBuffer2_ *>(&twod_), this);
        if (guid_eq(g, IID_IMFGetService))
            return tt::com_publish(out, static_cast<IMFGetService_ *>(&svc_), this);
        return qi(g, out, { &IID_IMFMediaBuffer });
    }
    /* the contiguous image: the memory itself when the rows are packed top-down, else a copy that
     * Unlock writes back */
    HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!data || !tt_mem_writable(data, sizeof(*data))) return E_POINTER;
        if (max && !tt_mem_writable(max, sizeof(*max))) return E_POINTER;
        if (cur && !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
        BYTE *d = nullptr;
        DWORD ps = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!linear_locks_) {
                if (locks_) return MF_E_INVALIDREQUEST;   /* locked with Lock2D */
                if (!contiguous()) {
                    linear_ = (BYTE *)malloc(plane_size_ ? plane_size_ : 1);
                    if (!linear_) return E_OUTOFMEMORY;
                    copy_image(linear_, width_, data_, pitch_);
                }
            }
            linear_locks_++;
            d = linear_ ? linear_ : data_;
            ps = plane_size_;
        }
        if ((max && !tt::com_poke_u32_ms(max, ps)) || (cur && !tt::com_poke_u32_ms(cur, ps)) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(data), d)) {
            (void)tt::com_clear(data);
            Unlock();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Unlock() override
    {
        tt::SysvScopedLock l(lock_);
        if (!linear_locks_) return HRESULT_ERROR_WAS_UNLOCKED;
        if (!--linear_locks_ && linear_) {
            copy_image(data_, pitch_, linear_, width_);
            free(linear_);
            linear_ = nullptr;
        }
        return S_OK;
    }
    HRESULT WINAPI GetCurrentLength(DWORD *len) override { return tt::com_poke_u32_ms(len, cur_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { if (len > max_) return E_INVALIDARG; cur_ = len; return S_OK; }
    HRESULT WINAPI GetMaxLength(DWORD *len) override { return tt::com_poke_u32_ms(len, max_) ? S_OK : E_POINTER; }
};

HRESULT WINAPI TT_NOSP TwoD::QueryInterface(const GUID &iid, void **out) { return b->QueryInterface(iid, out); }
ULONG WINAPI TwoD::AddRef() { return b->AddRef(); }
ULONG WINAPI TwoD::Release() { return b->Release(); }
HRESULT WINAPI TT_NOSP GetService2D::QueryInterface(const GUID &iid, void **out) { return b->QueryInterface(iid, out); }
ULONG WINAPI GetService2D::AddRef() { return b->AddRef(); }
ULONG WINAPI GetService2D::Release() { return b->Release(); }
HRESULT WINAPI TwoD::Lock2D(BYTE **scan0, LONG *pitch)
{
    if (!scan0 || !pitch) return E_POINTER;
    return b->lock2d(LOCK_READWRITE, scan0, pitch, nullptr, nullptr);
}
HRESULT WINAPI TwoD::Unlock2D() { return b->unlock2d(); }
HRESULT WINAPI TwoD::GetScanline0AndPitch(BYTE **scan0, LONG *pitch)
{
    if (!pitch || !tt_probe_write_obj(pitch) || !tt::com_clear(scan0)) return E_POINTER;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), 0u)) return E_POINTER;
    BYTE *s0 = nullptr;
    LONG p = 0;
    bool locked = false;
    {
        tt::ScopedLock l(b->lock_);
        if (b->locks_) {
            locked = true;
            s0 = b->scanline0();
            p = b->bottom_up_ ? -(LONG)b->pitch_ : (LONG)b->pitch_;
        }
    }
    if (!locked) return HRESULT_ERROR_WAS_UNLOCKED;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), (uint32_t)p) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(scan0), s0)) {
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), 0u);
        (void)tt::com_clear(scan0);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI TwoD::IsContiguousFormat(BOOL *contiguous) { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(contiguous), (uint32_t)FALSE) ? S_OK : E_POINTER; }
HRESULT WINAPI TwoD::GetContiguousLength(DWORD *len) { return tt::com_poke_u32_ms(len, b->plane_size_) ? S_OK : E_POINTER; }
HRESULT WINAPI TwoD::ContiguousCopyTo(BYTE *dst, DWORD len)
{
    if (!dst) return E_POINTER;
    if (len < b->plane_size_) return E_INVALIDARG;
    if (b->plane_size_ && !tt_mem_writable(dst, b->plane_size_)) return E_POINTER;
    BYTE *p, *start; LONG pitch;
    tt::UnwindUndo unlock_undo(nullptr, [](void *o) { if (o) static_cast<Buffer2D *>(o)->unlock2d<tt::SysvScopedLock>(); });
    HRESULT hr = b->lock2d<tt::SysvScopedLock>(LOCK_READ, &p, &pitch, &start, nullptr);
    if (hr < 0) return hr;
    unlock_undo.held(b);
    if (!b->copy_image_safe(dst, b->width_, start, b->pitch_)) hr = E_POINTER;
    unlock_undo.end();
    b->unlock2d<tt::SysvScopedLock>();
    return hr;
}
HRESULT WINAPI TwoD::ContiguousCopyFrom(const BYTE *src, DWORD len)
{
    if (!src) return E_POINTER;
    if (len < b->plane_size_) return E_INVALIDARG;
    if (b->plane_size_ && !tt_mem_readable(src, b->plane_size_)) return E_POINTER;
    BYTE *p, *start; LONG pitch;
    tt::UnwindUndo unlock_undo(nullptr, [](void *o) { if (o) static_cast<Buffer2D *>(o)->unlock2d<tt::SysvScopedLock>(); });
    HRESULT hr = b->lock2d<tt::SysvScopedLock>(LOCK_WRITE, &p, &pitch, &start, nullptr);
    if (hr < 0) return hr;
    unlock_undo.held(b);
    if (!b->copy_image_safe(start, b->pitch_, src, b->width_)) hr = E_POINTER;
    unlock_undo.end();
    b->unlock2d<tt::SysvScopedLock>();
    return hr;
}
HRESULT WINAPI TwoD::Lock2DSize(DWORD flags, BYTE **scan0, LONG *pitch, BYTE **start, DWORD *len)
{
    if (!scan0 || !pitch || !start || !len) return E_POINTER;
    if (flags < LOCK_READ || flags > LOCK_READWRITE) return E_INVALIDARG;
    return b->lock2d(flags, scan0, pitch, start, len);
}
/* into another 2D buffer of the same format and size, whatever its pitch */
HRESULT WINAPI TwoD::Copy2DTo(IMF2DBuffer2_ *dst)
{
    if (!dst) return E_POINTER;
    if (dst == this) return S_OK;
    if (!tt_probe_com_slots(dst, { 4, 7, 10 })) return E_INVALIDARG;
    tt::SelfPin<Buffer2D> pin(b);
    DWORD dlen = 0;
    HRESULT ghr;
    { tt::AppCall app; ghr = dst->GetContiguousLength(&dlen); }
    if (ghr < 0 || dlen != b->plane_size_) return E_INVALIDARG;
    BYTE *s, *sstart, *d, *dstart; LONG sp, dp; DWORD n;
    tt::CallRefs refs;
    HRESULT hr = b->lock2d<tt::SysvScopedLock>(LOCK_READ, &s, &sp, &sstart, nullptr);
    if (hr < 0) return hr;
    refs.hold(b, [](void *o) { static_cast<Buffer2D *>(o)->unlock2d<tt::SysvScopedLock>(); });
    { tt::AppCall app; hr = dst->Lock2DSize(LOCK_WRITE, &d, &dp, &dstart, &n); }
    if (hr >= 0) {
        refs.hold(dst, [](void *o) { tt::AppCall app; static_cast<IMF2DBuffer2_ *>(o)->Unlock2D(); });
        /* the destination's pitch and size are its own (another format or shape, or an app's buffer): every written
         * byte must lie in [dstart, dstart + n), or the copy would run past (or before) its allocation */
        int64_t adp = dp < 0 ? -(int64_t)dp : dp, w = b->width_, h = b->height_;
        bool same = (sp < 0) == (dp < 0), fits;
        if (same && b->planar420_)   /* luma rows, then chroma rows at half the pitch */
            fits = !h || (adp * h + adp / 2 * (h - 1) + w / 2 <= (int64_t)n && adp * (h - 1) + w <= (int64_t)n);
        else if (same) {
            int64_t rows = w ? b->plane_size_ / w : 0;
            fits = !rows || adp * (rows - 1) + w <= (int64_t)n;
        } else {   /* flips: rows written from d by dp, possibly downwards */
            int64_t first = d - dstart, last = first + (int64_t)dp * (h ? h - 1 : 0);
            fits = !h || (std::min(first, last) >= 0 && std::max(first, last) + w <= (int64_t)n);
        }
        if (fits && n && (!dstart || !tt_mem_writable(dstart, n))) fits = false;
        if (!fits) hr = E_INVALIDARG;
        else if (same) { if (!b->copy_image_safe(dstart, (UINT)adp, sstart, b->pitch_)) hr = E_POINTER; }
        else {
            for (UINT i = 0; i < b->height_; i++) {
                if (!tt_poke_copy(d + (LONGLONG)dp * i, s + (LONGLONG)sp * i, b->width_)) { hr = E_POINTER; break; }
            }
        }
        refs.undo(dst);
    }
    refs.undo(b);
    return hr;
}
}   /* namespace */

HRESULT tt_mf_create_2d_buffer(DWORD width, DWORD height, DWORD code, bool bottom_up, IMFMediaBuffer_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    bool yuv = false;
    UINT stride = tt_mf_video_stride(code, width, &yuv);
    if (!stride) return MF_E_INVALIDMEDIATYPE;
    if (yuv && bottom_up) return MF_E_INVALIDMEDIATYPE;
    bool planar = code == fcc('Y','V','1','2') || code == fcc('I','4','2','0') || code == fcc('I','Y','U','V') ||
                  code == fcc('I','M','C','2') || code == fcc('I','M','C','4') || code == fcc('N','V','1','1');
    UINT align = planar || code == fcc('I','M','C','1') || code == fcc('I','M','C','3') ? 127 : 63;
    uint64_t pitch = ((uint64_t)stride + align) & ~(uint64_t)align, plane, max;
    if (pitch > 0x7FFFFFFFu || (height && pitch > 0xFFFFFFF0u / height)) return E_INVALIDARG;
    switch (code) {   /* the contiguous image, and the allocation at the aligned pitch */
    case fcc('I','M','C','1'): case fcc('I','M','C','3'):
        plane = (uint64_t)stride * height * 2; max = pitch * height * 2; break;
    case fcc('Y','V','1','2'): case fcc('I','4','2','0'): case fcc('I','Y','U','V'):
    case fcc('I','M','C','2'): case fcc('I','M','C','4'): case fcc('N','V','1','1'):
        plane = (uint64_t)stride * height + (uint64_t)(stride / 2) * height;
        max = pitch * height * 3 / 2; break;
    case fcc('N','V','1','2'): case fcc('P','0','1','0'):
        plane = (uint64_t)stride * height + (uint64_t)stride * (height / 2);
        max = pitch * height * 3 / 2; break;
    default:
        plane = (uint64_t)stride * height; max = pitch * height; break;
    }
    if (max > 0xFFFFFFF0u) return E_INVALIDARG;
    size_t alloc_sz = 0;
    if (max > (uint64_t)SIZE_MAX || !tt::checked_add((size_t)max, (size_t)128, &alloc_sz)) return E_OUTOFMEMORY;
    Buffer2D *b = new (std::nothrow) Buffer2D;
    if (!b) return E_OUTOFMEMORY;
    b->raw_ = (BYTE *)calloc(1, alloc_sz);
    if (!b->raw_) { b->Release(); return E_OUTOFMEMORY; }
    b->data_ = (BYTE *)(((uintptr_t)b->raw_ + align) & ~(uintptr_t)align);
    b->max_ = (DWORD)max; b->plane_size_ = (DWORD)plane;
    b->width_ = stride; b->height_ = height; b->pitch_ = (UINT)pitch;
    b->bottom_up_ = bottom_up; b->planar420_ = planar;
    return tt::com_publish_owned(out, static_cast<IMFMediaBuffer_ *>(b), b);
}

static WINAPI HRESULT tt_MFCreate2DMediaBuffer(DWORD width, DWORD height, DWORD code, BOOL bottom_up, IMFMediaBuffer_ **out)
{
    return tt_mf_create_2d_buffer(width, height, code, bottom_up != 0, out);
}

/* a buffer for one sample of a media type: video frames in 2D buffers (bottom-up for RGB with a
 * negative default stride), audio for `duration` at the type's byte rate in whole blocks */
static HRESULT create_aligned_mem_buf(DWORD len, DWORD align, IMFMediaBuffer_ **out)
{
    if (align < 16) align = 16;
    if (len > 0xFFFFFFF0u) return E_INVALIDARG;
    IMFMediaBuffer_ *b = nullptr;
    typedef HRESULT (WINAPI *aligned_t)(DWORD, DWORD, IMFMediaBuffer_ **);
    static void *s_create = nullptr;
    aligned_t create = (aligned_t)tt_cached_builtin(&s_create, "mfplat", "MFCreateAlignedMemoryBuffer");
    HRESULT hr = create ? create(len, align - 1, &b) : tt_mf_create_memory_buffer(len, &b);
    if (hr >= 0) return tt::com_publish_owned(out, b);
    return hr;
}

static WINAPI HRESULT tt_MFCreateMediaBufferFromMediaType(IMFMediaType_ *type, LONGLONG duration, DWORD min_length, DWORD align,
                                                          IMFMediaBuffer_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!type || !tt_probe_com_slots(type, { 7, 8, 10, 33 })) return E_INVALIDARG;
    GUID major, sub;
    HRESULT hr;
    { tt::AppCall app; hr = type->GetMajorType(&major); }
    if (hr < 0) return hr;
    if (guid_eq(major, MFMediaType_Audio)) {
        UINT block = 0, rate = 0;
        uint64_t len = 0;
        DWORD eff_align = align < 16 ? 16 : align;
        HRESULT bhr = with_sg(MF_MT_AUDIO_BLOCK_ALIGNMENT, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &block); });
        if (bhr >= 0 && block) {
            uint64_t avg = 0;
            HRESULT rhr = E_FAIL;
            if (duration > 0) rhr = with_sg(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &rate); });
            if (duration > 0 && rhr >= 0) {
                uint64_t prod = 0;
                if (!tt::checked_mul((uint64_t)rate, (uint64_t)duration, &prod)) return E_INVALIDARG;
                avg = prod / 10000000;
            }
            uint64_t aligned = 0;
            if (!tt::checked_mul((avg / eff_align) + 1, (uint64_t)eff_align, &aligned) ||
                !tt::checked_add(aligned, (uint64_t)block, &len))
                return E_INVALIDARG;
        }
        if (len < min_length) len = min_length;
        if (len > 0xFFFFFFF0u) return E_INVALIDARG;
        return create_aligned_mem_buf((DWORD)len, eff_align, out);
    }
    if (!guid_eq(major, MFMediaType_Video)) {
        if (!min_length) return E_INVALIDARG;
        return create_aligned_mem_buf(min_length, align, out);
    }
    ULONGLONG size = 0;
    hr = with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return type->GetGUID(g, &sub); });
    if (hr >= 0) hr = with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return type->GetUINT64(g, &size); });
    if (hr < 0) {
        if (!min_length) return hr;
        return create_aligned_mem_buf(min_length, align, out);
    }
    bool yuv = false;
    if (!tt_mf_video_stride(sub.d1, (UINT)(size >> 32), &yuv)) return MF_E_INVALIDMEDIATYPE;
    UINT stride = 0;
    HRESULT shr = E_FAIL;
    if (!yuv) shr = with_sg(MF_MT_DEFAULT_STRIDE, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &stride); });
    bool bottom_up = !yuv && shr >= 0 && (int)stride < 0;
    return tt_mf_create_2d_buffer((DWORD)(size >> 32), (DWORD)size, sub.d1, bottom_up, out);
}

/* ================================================================== the video sample allocator */

namespace {
class Allocator;
class AllocCallback final : public IMFVideoSampleAllocatorCallback_ {
public:
    Allocator *a;
    explicit AllocCallback(Allocator *o) : a(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetCallback(IMFVideoSampleAllocatorNotify_ *notify) override;
    HRESULT WINAPI GetFreeSampleCount(LONG *n) override;
};
/* the tracked samples' owner: called when the application released a sample */
class Tracking final : public IMFAsyncCallback_ {
public:
    Allocator *a;
    explicit Tracking(Allocator *o) : a(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetParameters(DWORD *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *r) override;
};

/* DXGI formats of the D3D9 formats/fourccs the allocator puts in textures */
UINT dxgi_format(DWORD code)
{
    switch (code) {
    case 21: return DXGI_B8G8R8A8_UNORM_;   /* D3DFMT_A8R8G8B8 */
    case 22: return DXGI_B8G8R8X8_UNORM_;   /* D3DFMT_X8R8G8B8 */
    case 31: return DXGI_R10G10B10A2_UNORM_;
    case 113: return DXGI_R16G16B16A16_FLOAT_;
    case fcc('N','V','1','2'): return DXGI_NV12_;
    case fcc('P','0','1','0'): return DXGI_P010_;
    case fcc('Y','U','Y','2'): return DXGI_YUY2_;
    case fcc('A','Y','U','V'): return DXGI_AYUV_;
    }
    return 0;
}

class Allocator final : public tt::Com<Allocator, IMFVideoSampleAllocatorEx_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    AllocCallback callback_{ this };
    Tracking tracking_{ this };
    bool ex_;                                   /* mfplat's (IMFVideoSampleAllocatorEx) or evr's */
    tt::ComBox<IMFDXGIDeviceManager_> dxgi_;
    tt::ComBox<IDirect3DDeviceManager9_buf> d3d9_;
    tt::ComBox<IMFVideoSampleAllocatorNotify_> notify_;
    IMFMediaType_ *type_ = nullptr;
    IMFAttributes_ *attrs_ = nullptr;
    struct Config {
        UINT width = 0, height = 0;
        DWORD code = 0;
        UINT buffers = 1, usage = D3D11_USAGE_DEFAULT_, bind = 0, misc = 0;
        bool d3d12 = false;
        UINT d3d12_flags = 0, d3d12_layout = 0, d3d12_heap_type = 1 /* D3D12_HEAP_TYPE_DEFAULT */, d3d12_heap_flags = 0;
    };
    Config cfg_;
    uint64_t init_gen_ = 0;
    std::vector<IMFSample_ *> free_;            /* free_ holds a reference, used_ does not */
    std::vector<IMFSample_ *> used_;
    DWORD cold_ = 0;                            /* samples still to create on demand */

    LONG own_refs_ = 1;
    explicit Allocator(bool ex) : ex_(ex) {}
    ~Allocator()
    {
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *a = static_cast<Allocator *>(p);
        if (!a) return;
        a->used_.clear();
        a->cold_ = 0;
        if (!tt_unwind_ending && (!a->free_.empty() || a->type_ || a->attrs_ || a->dxgi_ || a->d3d9_ || a->notify_)) {
            tt::UnwindUndo retry(a, destroy, false, true);
            while (!a->free_.empty()) {
                IMFSample_ *s = a->free_.back();
                a->free_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (s) s->Release();
            }
            if (IMFMediaType_ *t = a->type_) {
                a->type_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(t);
            }
            if (IMFAttributes_ *at = a->attrs_) {
                a->attrs_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(at);
            }
            if (auto *dn = a->dxgi_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                dn->release();
            }
            if (auto *d9 = a->d3d9_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                d9->release();
            }
            if (auto *nn = a->notify_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                nn->release();
            }
            retry.end();
        } else {
            a->dxgi_.detach();
            a->d3d9_.detach();
            a->notify_.detach();
        }
        delete a;
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    static HRESULT make_buffer(const Config &cfg, void *device, bool is_d3d9, IMFMediaBuffer_ **out)
    {
        if (!device) return tt_mf_create_2d_buffer(cfg.width, cfg.height, cfg.code, false, out);
        tt::CallRefs refs;
        if (is_d3d9) {
            if (!tt_probe_com_iface(device, 37, true)) return E_INVALIDARG;
            void *surf = nullptr;
            HRESULT hr;
            /* IDirect3DDevice9::CreateOffscreenPlainSurface = slot 36 */
            { tt::AppCall app; hr = tt_d3d::call<HRESULT>(device, 36, cfg.width, cfg.height, (UINT)cfg.code, (UINT)0 /* D3DPOOL_DEFAULT */, &surf, (void *)nullptr); }
            if (hr < 0 || !surf) {
                surf = nullptr;
                /* Fallback: CreateRenderTarget (slot 28) */
                { tt::AppCall app; hr = tt_d3d::call<HRESULT>(device, 28, cfg.width, cfg.height, (UINT)cfg.code, (UINT)0, (DWORD)0, (BOOL)TRUE, &surf, (void *)nullptr); }
            }
            if (hr < 0 || !surf) return hr < 0 ? hr : E_FAIL;
            if (!tt_probe_com_iface(surf, 3, true)) return E_NOINTERFACE;
            refs.hold(surf, [](void *p) { tt::com_release_safe(tt_d3d::unk(p)); });
            return tt_MFCreateDXSurfaceBuffer(&IID_IDirect3DSurface9, (tt::IUnknown *)surf, FALSE, out);
        }
        UINT fmt = dxgi_format(cfg.code);
        if (cfg.d3d12) {
            if (!tt_probe_com_iface(device, 28, true)) return E_INVALIDARG;
            D3D12_HEAP_PROPERTIES_ hp = { cfg.d3d12_heap_type, 0, 0, 0, 0 };
            D3D12_RESOURCE_DESC_ rd = { 3 /* TEXTURE2D */, 0, cfg.width, cfg.height, 1, 1, fmt, 1, 0, cfg.d3d12_layout, cfg.d3d12_flags };
            void *res = nullptr;
            HRESULT hr;
            StackGuid iid_res(IID_ID3D12Resource);
            if (!iid_res) return E_OUTOFMEMORY;
            /* ID3D12Device::CreateCommittedResource = slot 27 */
            { tt::AppCall app; hr = tt_d3d::call<HRESULT>(device, 27, &hp, cfg.d3d12_heap_flags, &rd, (UINT)0 /* COMMON */,
                                                          (const void *)nullptr, iid_res.ptr(), &res); }
            if (hr < 0 || !res) return hr < 0 ? hr : E_FAIL;
            if (!tt_probe_com_iface(res, 3, true)) return E_NOINTERFACE;
            refs.hold(res, [](void *p) { tt::com_release_safe(tt_d3d::unk(p)); });
            return tt_mf_create_d3d12_buffer((tt::IUnknown *)res, 0, cfg.width, cfg.height, fmt, out);
        }
        if (!tt_probe_com_iface(device, 6, true)) return E_INVALIDARG;
        D3D11_TEXTURE2D_DESC_ d = { cfg.width, cfg.height, 1, 1, fmt, 1, 0, cfg.usage, cfg.bind, 0, cfg.misc };
        if (cfg.usage == D3D11_USAGE_DYNAMIC_) d.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE_;
        else if (cfg.usage == D3D11_USAGE_STAGING_) d.CPUAccessFlags = D3D11_CPU_ACCESS_READ_ | D3D11_CPU_ACCESS_WRITE_;
        void *tex = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = tt_d3d::create_tex2d(device, &d, &tex); }
        if (hr < 0 || !tex) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(tex, 3, true)) return E_NOINTERFACE;
        refs.hold(tex, [](void *p) { tt::com_release_safe(tt_d3d::unk(p)); });
        return tt_mf_create_dxgi_buffer((tt::IUnknown *)tex, 0, false, out);
    }
    static HRESULT make_sample(bool ex, const Config &cfg, void *device, bool is_d3d9, IMFSample_ **out)
    {
        IMFSample_ *s = nullptr;
        HRESULT hr = ex ? tt_mf_create_tracked_sample(&s) : tt_mf_create_video_sample(&s);
        if (hr < 0 || !s) return hr < 0 ? hr : E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(s);
        for (UINT i = 0; i < cfg.buffers && hr >= 0; i++) {
            IMFMediaBuffer_ *b = nullptr;
            if ((hr = make_buffer(cfg, device, is_d3d9, &b)) >= 0 && b) { s->AddBuffer(b); b->Release(); }
        }
        if (hr < 0) return hr;
        refs.give(s);
        *out = s;
        return S_OK;
    }
    struct DevHold {
        Allocator *a = nullptr;
        IMFDXGIDeviceManager_ *m = nullptr;
        IDirect3DDeviceManager9_buf *m9 = nullptr;
        HANDLE h = nullptr;
        void *dev = nullptr;
        uint64_t gen = 0;
        bool locked = false;
        bool has_cold = false;
    };
    /* a manager's device while it is locked; nullptr: system memory */
    static HRESULT lock_device(DevHold *dh, bool d3d12)
    {
        dh->h = nullptr; dh->dev = nullptr; dh->locked = false;
        if (dh->m) {
            if (!tt_probe_com_iface(dh->m, 10, true)) return E_INVALIDARG;
            HRESULT hr;
            { tt::AppCall app; hr = dh->m->OpenDeviceHandle(&dh->h); }
            if (hr < 0) { dh->h = nullptr; return hr; }
            hr = with_sg(d3d12 ? IID_ID3D12Device : IID_ID3D11Device, [&](const GUID &g) { tt::AppCall app; return dh->m->LockDevice(dh->h, g, &dh->dev, TRUE); });
            if (hr < 0 || !dh->dev) {
                if (hr >= 0) dh->locked = true;
                unlock_device(dh);
                return hr < 0 ? hr : E_NOINTERFACE;
            }
            dh->locked = true;
            return S_OK;
        }
        if (dh->m9) {
            if (!tt_probe_com_iface(dh->m9, 10, true)) return E_INVALIDARG;
            HRESULT hr;
            { tt::AppCall app; hr = dh->m9->OpenDeviceHandle(&dh->h); }
            if (hr < 0) { dh->h = nullptr; return hr; }
            { tt::AppCall app; hr = dh->m9->LockDevice(dh->h, &dh->dev, TRUE); }
            if (hr < 0 || !dh->dev) {
                if (hr >= 0) dh->locked = true;
                unlock_device(dh);
                return hr < 0 ? hr : E_NOINTERFACE;
            }
            dh->locked = true;
            return S_OK;
        }
        return S_OK;
    }
    static void unlock_device(DevHold *dh)
    {
        HANDLE h = dh->h;
        void *device = dh->dev;
        bool locked = dh->locked;
        dh->h = nullptr; dh->dev = nullptr; dh->locked = false;
        if (!h) return;
        tt::CallRefs urefs;
        if (device && tt_probe_com_iface(device, 3, true))
            urefs.hold(device, [](void *p) { tt::AppCall app; tt_d3d::unk(p)->Release(); });
        /* Unlock & close before releasing device so SEH in device->Release() can never deadlock the manager. */
        if (dh->m && tt_probe_com_iface(dh->m, 10, true)) {
            struct CloseCtx { IMFDXGIDeviceManager_ *m; HANDLE h; };
            CloseCtx *cc = new (std::nothrow) CloseCtx{ dh->m, h };
            if (cc) urefs.hold(cc, [](void *p) {
                auto *x = static_cast<CloseCtx *>(p);
                IMFDXGIDeviceManager_ *m = x->m;
                HANDLE ch = x->h;
                delete x;
                if (!tt_unwind_ending) { tt::AppCall app; m->CloseDeviceHandle(ch); }
            });
            if (locked) { tt::AppCall app; dh->m->UnlockDevice(h, FALSE); }
            if (cc) urefs.undo(cc);
            else { tt::AppCall app; dh->m->CloseDeviceHandle(h); }
        } else if (dh->m9 && tt_probe_com_iface(dh->m9, 10, true)) {
            struct CloseCtx9 { IDirect3DDeviceManager9_buf *m9; HANDLE h; };
            CloseCtx9 *cc = new (std::nothrow) CloseCtx9{ dh->m9, h };
            if (cc) urefs.hold(cc, [](void *p) {
                auto *x = static_cast<CloseCtx9 *>(p);
                IDirect3DDeviceManager9_buf *m9 = x->m9;
                HANDLE ch = x->h;
                delete x;
                if (!tt_unwind_ending) { tt::AppCall app; m9->CloseDeviceHandle(ch); }
            });
            if (locked) { tt::AppCall app; dh->m9->UnlockDevice(h, FALSE); }
            if (cc) urefs.undo(cc);
            else { tt::AppCall app; dh->m9->CloseDeviceHandle(h); }
        }
    }
    static void release_dev_hold(void *p)
    {
        auto *x = static_cast<DevHold *>(p);
        if (x->has_cold && x->a) {
            tt::SysvScopedLock l(x->a->lock_);
            if (x->a->init_gen_ == x->gen) x->a->cold_++;
            x->has_cold = false;
        }
        tt::CallRefs crefs;
        IMFDXGIDeviceManager_ *m = x->m;
        IDirect3DDeviceManager9_buf *m9 = x->m9;
        if (m) crefs.hold(m, [](void *o) { tt::com_release_safe(static_cast<IMFDXGIDeviceManager_ *>(o)); });
        if (m9) crefs.hold(m9, [](void *o) { tt::com_release_safe(static_cast<IDirect3DDeviceManager9_buf *>(o)); });
        crefs.hold(x, [](void *o) { delete static_cast<DevHold *>(o); });
        unlock_device(x);
        x->m = nullptr; x->m9 = nullptr;
    }
    /* Locks lock_, with the current manager's device locked first when `need()` (evaluated under
     * lock_) says samples are to be made: device, then lock_, as an application holding the device
     * lock while it calls in takes them. Caller holds `dh` in CallRefs before calling. */
    template <class F, class D> HRESULT lock_all(F need, D want_d3d12, DevHold *dh)
    {
        bool locked_d3d12 = false;
        for (;;) {
            pthread_mutex_lock(&lock_);
            IMFDXGIDeviceManager_ *cur = dxgi_.get();
            IDirect3DDeviceManager9_buf *cur9 = d3d9_.get();
            bool cur_d3d12 = want_d3d12();
            if (!need() || (cur == dh->m && cur9 == dh->m9 && (!cur || cur_d3d12 == locked_d3d12))) return S_OK;
            auto *now_node = dxgi_.node();
            if (now_node) now_node->pin();
            auto *now9_node = d3d9_.node();
            if (now9_node) now9_node->pin();
            pthread_mutex_unlock(&lock_);
            tt::ComBoxPin<IMFDXGIDeviceManager_> now_pin(now_node);
            tt::ComBoxPin<IDirect3DDeviceManager9_buf> now9_pin(now9_node);
            unlock_device(dh);
            IMFDXGIDeviceManager_ *old_m = dh->m;
            IDirect3DDeviceManager9_buf *old_m9 = dh->m9;
            dh->m = nullptr; dh->m9 = nullptr;
            if (old_m) {
                tt::UnwindUndo u9(old_m9, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<IDirect3DDeviceManager9_buf *>(p)); });
                tt::com_release_safe(old_m);
                u9.end();
            }
            if (old_m9) tt::com_release_safe(old_m9);
            IMFDXGIDeviceManager_ *now = now_pin.get();
            IDirect3DDeviceManager9_buf *now9 = now9_pin.get();
            if (now) {
                if (!tt::com_addref_safe(now)) return E_INVALIDARG;
                dh->m = now;
            }
            if (now9) {
                if (!tt::com_addref_safe(now9)) return E_INVALIDARG;
                dh->m9 = now9;
            }
            now9_pin.reset();
            now_pin.reset();
            locked_d3d12 = cur_d3d12;
            HRESULT hr = lock_device(dh, cur_d3d12);
            if (hr < 0) return hr;
        }
    }
    HRESULT init(DWORD initial, DWORD max, IMFAttributes_ *attrs, IMFMediaType_ *type)
    {
        if (!tt_probe_com_slots(type, { 7, 8, 10, 33 })) return E_INVALIDARG;
        if (attrs && !tt_probe_com_slots(attrs, { 7 })) return E_INVALIDARG;
        tt::SelfPin<Allocator> pin(this);
        GUID major, sub;
        ULONGLONG size = 0;
        HRESULT hr;
        { tt::AppCall app; hr = type->GetMajorType(&major); }
        if (hr < 0) return hr;
        if (!guid_eq(major, MFMediaType_Video)) return MF_E_INVALIDMEDIATYPE;
        hr = with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return type->GetUINT64(g, &size); });
        if (hr < 0) return ex_ ? hr : MF_E_INVALIDMEDIATYPE;
        hr = with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return type->GetGUID(g, &sub); });
        if (hr < 0) return ex_ ? hr : MF_E_INVALIDMEDIATYPE;
        if (initial > max) return E_INVALIDARG;
        if (!initial) initial = 1;
        if (max < initial) max = initial;
        UINT res_ver = 0;   /* MF_D3D11_RESOURCE */
        if (with_sg(MF_MT_D3D_RESOURCE_VERSION, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &res_ver); }) >= 0 && res_ver > 1) return E_INVALIDARG;
        bool want_d3d12 = (res_ver == 1);
        UINT buffers = 1, usage = D3D11_USAGE_DEFAULT_;
        if (attrs) {
            (void)with_sg(MF_SA_BUFFERS_PER_SAMPLE, [&](const GUID &g) { tt::AppCall app; return attrs->GetUINT32(g, &buffers); });
            (void)with_sg(MF_SA_D3D11_USAGE, [&](const GUID &g) { tt::AppCall app; return attrs->GetUINT32(g, &usage); });
        }
        if (usage == D3D11_USAGE_IMMUTABLE_ || usage > D3D11_USAGE_STAGING_) return E_INVALIDARG;
        Config cfg;
        cfg.width = (UINT)(size >> 32); cfg.height = (UINT)size; cfg.code = sub.d1;
        cfg.buffers = buffers ? buffers : 1; cfg.usage = usage; cfg.d3d12 = want_d3d12;
        bool rgb = sub.d1 == 21 || sub.d1 == 22;
        if (usage == D3D11_USAGE_DEFAULT_) cfg.bind = rgb ? (D3D11_BIND_SHADER_RESOURCE_ | D3D11_BIND_RENDER_TARGET_) : (UINT)D3D11_BIND_SHADER_RESOURCE_;
        else if (usage == D3D11_USAGE_DYNAMIC_) cfg.bind = D3D11_BIND_SHADER_RESOURCE_;
        if (attrs) {
            UINT32 bind = cfg.bind;
            if (with_sg(MF_SA_D3D11_BINDFLAGS, [&](const GUID &g) { tt::AppCall app; return attrs->GetUINT32(g, &bind); }) >= 0) cfg.bind = bind;
            UINT misc = 0;
            if (tt_mf_d3d11_shared_misc(attrs, &misc)) cfg.misc = misc;
        }
        if (want_d3d12) {
            UINT v = 0;
            if (with_sg(MF_MT_D3D12_TEXTURE_LAYOUT, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &v); }) >= 0) cfg.d3d12_layout = v;
            auto flag_bit = [&](const GUID &k, UINT bit) {
                UINT fv = 0;
                if (with_sg(k, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &fv); }) >= 0 && fv) cfg.d3d12_flags |= bit;
            };
            flag_bit(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET, 0x1);
            flag_bit(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL, 0x2);
            flag_bit(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, 0x4);
            flag_bit(MF_MT_D3D12_RESOURCE_FLAG_DENY_SHADER_RESOURCE, 0x8);
            flag_bit(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_CROSS_ADAPTER, 0x10);
            flag_bit(MF_MT_D3D12_RESOURCE_FLAG_ALLOW_SIMULTANEOUS_ACCESS, 0x20);
            /* Match Win11 implicit heap deny flags for committed Texture2D samples. */
            cfg.d3d12_heap_flags = (cfg.d3d12_flags & 0x3u) ? 0x84u /* ALLOW_ONLY_RT_DS_TEXTURES */
                                                            : 0x44u /* ALLOW_ONLY_NON_RT_DS_TEXTURES */;
            bool has_heap_flags = false;
            if (attrs) {
                if (with_sg(MF_SA_D3D12_HEAP_TYPE, [&](const GUID &g) { tt::AppCall app; return attrs->GetUINT32(g, &v); }) >= 0) cfg.d3d12_heap_type = v;
                if (with_sg(MF_SA_D3D12_HEAP_FLAGS, [&](const GUID &g) { tt::AppCall app; return attrs->GetUINT32(g, &v); }) >= 0) { cfg.d3d12_heap_flags = v; has_heap_flags = true; }
            }
            if (!has_heap_flags && cfg.misc) cfg.d3d12_heap_flags |= 0x1u /* D3D12_HEAP_FLAG_SHARED */;
        }
        for (;;) {
            DevHold *dh = new (std::nothrow) DevHold{};
            if (!dh) return E_OUTOFMEMORY;
            tt::CallRefs refs;
            refs.hold(dh, release_dev_hold);
            if ((hr = lock_all([&] { return initial > 0; }, [&] { return want_d3d12; }, dh)) < 0) return hr;
            IMFDXGIDeviceManager_ *m = dh->m;
            IDirect3DDeviceManager9_buf *m9 = dh->m9;
            void *dev = dh->dev;
            bool yuv = false;
            UINT stride = tt_mf_video_stride(sub.d1, cfg.width, &yuv);
            if (dxgi_ ? !dxgi_format(sub.d1) : !stride) {
                pthread_mutex_unlock(&lock_);
                return MF_E_INVALIDMEDIATYPE;
            }
            /* Reject pools whose real host/buffer footprint exceeds address-space or RAM+swap before looping. */
            size_t per_buf = sizeof(Buffer2D) + sizeof(IMFMediaBuffer_ *) + 128u;
            if (!dev && stride) {
                size_t pitch = ((size_t)stride + 63u) & ~(size_t)63u;
                size_t plane = 0;
                if (__builtin_mul_overflow(pitch, (size_t)cfg.height, &plane) ||
                    __builtin_add_overflow(per_buf, plane, &per_buf)) {
                    pthread_mutex_unlock(&lock_);
                    return E_OUTOFMEMORY;
                }
            }
            size_t sample_bufs = 0, per_sample = 0, total_bytes = 0, refs_bytes = 0, ptrs_bytes = 0, probe_bytes = 0;
            if (__builtin_mul_overflow((size_t)cfg.buffers, per_buf, &sample_bufs) ||
                __builtin_add_overflow(sample_bufs, sizeof(IMFSample_ *) + 2u * sizeof(void *), &per_sample) ||
                __builtin_mul_overflow((size_t)initial, per_sample, &total_bytes) ||
                __builtin_mul_overflow((size_t)initial, 2u * sizeof(void *), &refs_bytes) ||
                __builtin_mul_overflow((size_t)cfg.buffers, sizeof(IMFMediaBuffer_ *), &ptrs_bytes) ||
                __builtin_add_overflow(refs_bytes, ptrs_bytes, &probe_bytes) ||
                !tt::can_alloc_hw(total_bytes) || !tt::try_alloc_probe(probe_bytes)) {
                pthread_mutex_unlock(&lock_);
                return E_OUTOFMEMORY;
            }
            /* Drop lock_ (keeping the DXGI/D3D9 device lock guarded by refs) while invoking guest Create* COM calls. */
            pthread_mutex_unlock(&lock_);
            std::vector<IMFSample_ *> built;
            if (!tt::try_vec_grow(built, initial)) return E_OUTOFMEMORY;
            hr = S_OK;
            for (DWORD i = 0; i < initial && hr >= 0; i++) {
                IMFSample_ *s = nullptr;
                if ((hr = make_sample(ex_, cfg, dev, m9 != nullptr, &s)) >= 0 && s) {
                    refs.hold(s);
                    built.push_back(s);
                }
            }
            if (hr < 0) return hr;
            /* Pre-AddRef type/attrs off-lock so the commit block holds lock_ with zero COM calls. */
            tt::com_addref_safe(type);
            refs.hold(type, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
            if (attrs) {
                tt::com_addref_safe(attrs);
                refs.hold(attrs, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
            }
            std::vector<IMFSample_ *> old_free;
            IMFAttributes_ *drop_attrs = nullptr;
            IMFMediaType_ *drop_type = nullptr;
            bool committed = false;
            {
                tt::SysvScopedLock l(lock_);
                IMFDXGIDeviceManager_ *cur = dxgi_.get();
                IDirect3DDeviceManager9_buf *cur9 = d3d9_.get();
                if (cur == m && cur9 == m9) {
                    if (attrs) refs.give(attrs);
                    refs.give(type);
                    for (auto *s : built) refs.give(s);
                    old_free.swap(free_);
                    free_.swap(built);
                    used_.clear();
                    cold_ = max - initial;
                    drop_type = type_;
                    type_ = type;
                    drop_attrs = attrs_;
                    attrs_ = attrs;
                    cfg_ = cfg;
                    init_gen_++;
                    committed = true;
                }
            }
            refs.undo(dh);
            if (!committed) continue;
            if (drop_type) refs.hold(drop_type, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
            if (drop_attrs) refs.hold(drop_attrs, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
            for (auto *s : old_free) refs.hold(s);
            return S_OK;
        }
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (guid_eq(g, IID_IMFVideoSampleAllocatorCallback))
            return tt::com_publish(out, static_cast<IMFVideoSampleAllocatorCallback_ *>(&callback_), this);
        if (ex_) return qi(g, out, { &IID_IMFVideoSampleAllocator, &IID_IMFVideoSampleAllocatorEx });
        return qi(g, out, { &IID_IMFVideoSampleAllocator });
    }
    HRESULT WINAPI SetDirectXManager(tt::IUnknown *manager) override
    {
        tt::SelfPin<Allocator> pin(this);
        IMFDXGIDeviceManager_ *m = nullptr;
        IDirect3DDeviceManager9_buf *m9 = nullptr;
        if (manager) {
            if (!tt_probe_com_iface(manager, 3, true)) return E_INVALIDARG;
            HRESULT hr = with_sg(IID_IMFDXGIDeviceManager, [&](const GUID &g) { tt::AppCall app; return manager->QueryInterface(g, (void **)&m); });
            if (hr < 0) {
                m = nullptr;
                hr = with_sg(IID_IDirect3DDeviceManager9_buf, [&](const GUID &g) { tt::AppCall app; return manager->QueryInterface(g, (void **)&m9); });
                if (hr < 0) return hr;
                if (!m9 || !tt_probe_com_iface(m9, 10, true)) {
                    if (m9 && tt_probe_com_iface(m9, 3, true)) { tt::AppCall app; m9->Release(); }
                    return E_NOINTERFACE;
                }
            } else if (!m || !tt_probe_com_iface(m, 10, true)) {
                if (m && tt_probe_com_iface(m, 3, true)) { tt::AppCall app; m->Release(); }
                return E_NOINTERFACE;
            }
        }
        tt::ComBox<IMFDXGIDeviceManager_> next_dxgi = tt::ComBox<IMFDXGIDeviceManager_>::adopt(m);
        if (m && !next_dxgi) return E_OUTOFMEMORY;
        tt::ComBox<IDirect3DDeviceManager9_buf> next_d3d9 = tt::ComBox<IDirect3DDeviceManager9_buf>::adopt(m9);
        if (m9 && !next_d3d9) return E_OUTOFMEMORY;
        tt::ComBox<IMFDXGIDeviceManager_> old_dxgi;
        tt::ComBox<IDirect3DDeviceManager9_buf> old_d3d9;
        std::vector<IMFSample_ *> old_free;
        {
            tt::SysvScopedLock l(lock_);
            if (m != dxgi_.get() || m9 != d3d9_.get()) {
                old_free.swap(free_);
                used_.clear();
                cold_ = 0;
                init_gen_++;
            }
            old_dxgi = std::move(dxgi_);
            dxgi_ = std::move(next_dxgi);
            old_d3d9 = std::move(d3d9_);
            d3d9_ = std::move(next_d3d9);
        }
        for (auto *s : old_free) s->Release();
        old_dxgi.reset();
        old_d3d9.reset();
        return S_OK;
    }
    HRESULT WINAPI UninitializeSampleAllocator() override
    {
        auto *pruned = new (std::nothrow) std::vector<IMFSample_ *>();
        if (!pruned) return E_OUTOFMEMORY;
        IMFMediaType_ *old_type = nullptr;
        IMFAttributes_ *old_attrs = nullptr;
        tt::ComBoxNode<IMFVideoSampleAllocatorNotify_> *nr = nullptr;
        tt::CallRefs refs;
        refs.hold(pruned, [](void *p) { delete static_cast<std::vector<IMFSample_ *> *>(p); });
        {
            tt::SysvScopedLock l(lock_);
            pruned->swap(free_);
            used_.clear();
            cold_ = 0;
            init_gen_++;
            old_type = type_;
            type_ = nullptr;
            old_attrs = attrs_;
            attrs_ = nullptr;
            nr = notify_.node();
            if (nr) nr->pin();
        }
        if (nr) refs.hold(nr, [](void *p) { if (!tt_unwind_ending) static_cast<tt::ComBoxNode<IMFVideoSampleAllocatorNotify_> *>(p)->release(); });
        if (old_type) refs.hold(old_type, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
        if (old_attrs) refs.hold(old_attrs, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
        for (auto *s : *pruned) refs.hold(s);
        if (old_type) refs.undo(old_type);
        if (old_attrs) refs.undo(old_attrs);
        tt_mf_ifaces::IMFVideoSampleAllocatorNotifyEx_ *nex = nullptr;
        if (nr && nr->ptr && tt_mf_ifaces::probe_vtable(nr->ptr, 4)) {
            HRESULT qhr = with_sg(tt_mf_ifaces::IID_IMFVideoSampleAllocatorNotifyEx, [&](const GUID &g) { tt::AppCall app; return nr->ptr->QueryInterface(g, (void **)&nex); });
            if (qhr < 0)
                nex = nullptr;
            else if (nex && !tt_mf_ifaces::probe_vtable(nex, 5)) {
                tt::com_release_safe(nex);
                nex = nullptr;
            }
        }
        if (nex) refs.hold(nex, [](void *p) { tt::com_release_safe(static_cast<tt_mf_ifaces::IMFVideoSampleAllocatorNotifyEx_ *>(p)); });
        for (auto *s : *pruned) {
            if (nex) { tt::AppCall app; nex->NotifyPrune(s); }
            refs.undo(s);
        }
        if (nex) refs.undo(nex);
        if (nr) refs.undo(nr);
        return S_OK;
    }
    HRESULT WINAPI InitializeSampleAllocator(DWORD count, IMFMediaType_ *type) override
    {
        if (ex_ && !count) return E_INVALIDARG;
        if (!type) return E_POINTER;
        if (!count) count = 1;
        return init(count, count, nullptr, type);
    }
    HRESULT WINAPI InitializeSampleAllocatorEx(DWORD initial, DWORD max, IMFAttributes_ *attrs, IMFMediaType_ *type) override
    {
        if (!type) return E_POINTER;
        return init(initial, max, attrs, type);
    }
    /* Attach the tracking async result off lock_: SetAllocator enters tt::AppCall (via
     * tt_rtwq_create_async_result), which drops tt_nosuspend and would let SuspendThread or
     * TerminateThread park/kill the caller while holding Allocator::lock_. */
    HRESULT attach_tracker(IMFSample_ *s)
    {
        IMFTrackedSample_ *t = nullptr;
        HRESULT hr = s->QueryInterface(IID_IMFTrackedSample, (void **)&t);
        if (hr < 0 || !t) return hr < 0 ? hr : E_NOINTERFACE;
        hr = t->SetAllocator(&tracking_, nullptr);
        t->Release();
        return hr;
    }
    HRESULT WINAPI AllocateSample(IMFSample_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        for (;;) {
            DevHold *ah = new (std::nothrow) DevHold{};
            if (!ah) return E_OUTOFMEMORY;
            ah->a = this;
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            refs.hold(ah, release_dev_hold);
            HRESULT hr = lock_all([&] { return type_ && free_.empty() && cold_; }, [&] { return cfg_.d3d12; }, ah);
            if (hr < 0) return hr;
            IDirect3DDeviceManager9_buf *m9 = ah->m9;
            void *dev = ah->dev;
            if (!type_) { pthread_mutex_unlock(&lock_); return MF_E_NOT_INITIALIZED; }
            IMFSample_ *s = nullptr;
            bool from_free = false;
            uint64_t gen = init_gen_;
            if (!free_.empty()) {
                s = free_.back();
                free_.pop_back();
                from_free = true;
                pthread_mutex_unlock(&lock_);
                refs.hold(s);
                hr = attach_tracker(s);
            } else {
                if (!cold_) { pthread_mutex_unlock(&lock_); return MF_E_SAMPLEALLOCATOR_EMPTY; }
                /* Reserve a cold slot, snapshot config+generation, and drop lock_ during guest COM calls. */
                cold_--;
                Config cfg = cfg_;
                ah->gen = gen;
                ah->has_cold = true;
                pthread_mutex_unlock(&lock_);
                hr = make_sample(ex_, cfg, dev, m9 != nullptr, &s);
                if (hr >= 0 && s) {
                    refs.hold(s);
                    hr = attach_tracker(s);
                }
            }
            bool retry = false;
            bool stale = false;
            {
                tt::SysvScopedLock l(lock_);
                ah->has_cold = false;
                if (hr < 0) {
                    if (init_gen_ == gen && type_) {
                        if (from_free && tt::try_vec_grow(free_, free_.size() + 1)) {
                            free_.push_back(s);
                            refs.give(s);
                        } else {
                            cold_++;
                        }
                    }
                } else if (init_gen_ != gen || !type_) {
                    stale = true;
                    retry = (init_gen_ != gen);
                } else if (!tt::try_vec_grow(used_, used_.size() + 1)) {
                    hr = E_OUTOFMEMORY;
                    cold_++;
                } else {
                    used_.push_back(s);
                    refs.give(s);
                }
            }
            refs.undo(ah);
            if (stale) {
                if (retry) continue;
                return MF_E_NOT_INITIALIZED;
            }
            if (hr >= 0) return tt::com_publish_owned(out, s);
            return hr;
        }
    }
};

HRESULT WINAPI TT_NOSP AllocCallback::QueryInterface(const GUID &iid, void **out) { return a->QueryInterface(iid, out); }
ULONG WINAPI AllocCallback::AddRef() { return a->AddRef(); }
ULONG WINAPI TT_NOSP AllocCallback::Release() { return a->Release(); }
HRESULT WINAPI AllocCallback::SetCallback(IMFVideoSampleAllocatorNotify_ *notify)
{
    if (notify && !tt_mf_ifaces::probe_vtable(notify, 4)) return E_INVALIDARG;
    tt::SelfPin<Allocator> pin(a);
    tt::ComBox<IMFVideoSampleAllocatorNotify_> nr = tt::ComBox<IMFVideoSampleAllocatorNotify_>::retain(notify);
    if (notify && !nr) return E_OUTOFMEMORY;
    tt::ComBox<IMFVideoSampleAllocatorNotify_> old;
    {
        tt::SysvScopedLock l(a->lock_);
        old = std::move(a->notify_);
        a->notify_ = std::move(nr);
    }
    old.reset();
    return S_OK;
}
HRESULT WINAPI AllocCallback::GetFreeSampleCount(LONG *n)
{
    if (!n) return a->ex_ ? E_POINTER : S_OK;
    if (!tt_mem_writable(n, sizeof(*n))) return E_POINTER;
    LONG cnt;
    { tt::ScopedLock l(a->lock_); cnt = (LONG)a->free_.size(); }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), (uint32_t)cnt) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP Tracking::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    if (guid_eq(g, IID_IUnknown) || guid_eq(g, IID_IMFAsyncCallback))
        return tt::com_publish(out, static_cast<IMFAsyncCallback_ *>(this), this);
    return E_NOINTERFACE;
}
ULONG WINAPI Tracking::AddRef() { return a->AddRef(); }
ULONG WINAPI TT_NOSP Tracking::Release() { return a->Release(); }
HRESULT WINAPI Tracking::Invoke(IMFAsyncResult_ *r)
{
    if (!r || !tt_probe_com_slots(r, { 6 })) return E_INVALIDARG;
    tt::SelfPin<Allocator> pin(a);
    tt::IUnknown *obj = nullptr;
    HRESULT ohr;
    { tt::AppCall app; ohr = r->GetObject(&obj); }
    if (ohr < 0 || !obj) return E_UNEXPECTED_;
    if (!tt_probe_com_iface(obj, 3, true)) return E_UNEXPECTED_;
    tt::UnwindUndo obj_undo(obj, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    IMFSample_ *s = nullptr;
    HRESULT hr = with_sg(IID_IMFSample, [&](const GUID &g) { tt::AppCall app; return obj->QueryInterface(g, (void **)&s); });
    tt::UnwindUndo s_undo((hr >= 0 && s) ? s : nullptr, [](void *p) {
        if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<IMFSample_ *>(p));
    });
    obj_undo.end();
    tt::com_release_safe(obj);
    if (hr < 0 || !s) { s_undo.end(); return E_UNEXPECTED_; }
    tt::ComBoxNode<IMFVideoSampleAllocatorNotify_> *nr = nullptr;
    bool recycled = false;
    {
        tt::SysvScopedLock l(a->lock_);
        for (size_t i = 0; i < a->used_.size(); i++)
            if (a->used_[i] == s) {   /* move s's QI ref directly back to the free list */
                a->used_[i] = a->used_.back();
                a->used_.pop_back();
                if (tt::try_vec_grow(a->free_, a->free_.size() + 1)) {
                    a->free_.push_back(s);
                    recycled = true;
                } else {
                    a->cold_++;
                }
                nr = a->notify_.node();
                if (nr) nr->pin();
                break;
            }
    }
    s_undo.end();
    tt::ComBoxPin<IMFVideoSampleAllocatorNotify_> nr_pin(nr);
    if (!recycled) tt::com_release_safe(s);
    if (nr_pin && tt_probe_com_iface(nr_pin.get(), 4, true)) { tt::AppCall app; nr_pin->NotifyRelease(); }
    return S_OK;
}

/* ================================================================== D3D9 surface buffer (MFCreateDXSurfaceBuffer) */

class D3D9SurfaceBuffer;
class D3D9TwoD final : public IMF2DBuffer2_ {
public:
    D3D9SurfaceBuffer *b;
    explicit D3D9TwoD(D3D9SurfaceBuffer *o) : b(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Lock2D(BYTE **scanline0, LONG *pitch) override;
    HRESULT WINAPI Unlock2D() override;
    HRESULT WINAPI GetScanline0AndPitch(BYTE **scanline0, LONG *pitch) override;
    HRESULT WINAPI IsContiguousFormat(BOOL *contiguous) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(contiguous), (uint32_t)FALSE) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetContiguousLength(DWORD *len) override;
    HRESULT WINAPI ContiguousCopyTo(BYTE *dst, DWORD len) override;
    HRESULT WINAPI ContiguousCopyFrom(const BYTE *src, DWORD len) override;
    HRESULT WINAPI Lock2DSize(DWORD flags, BYTE **scanline0, LONG *pitch, BYTE **start, DWORD *len) override;
    HRESULT WINAPI Copy2DTo(IMF2DBuffer2_ *dst) override;
};
class D3D9Service final : public IMFGetService_ {
public:
    D3D9SurfaceBuffer *b;
    explicit D3D9Service(D3D9SurfaceBuffer *o) : b(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override;
};

class D3D9SurfaceBuffer final : public tt::Com<D3D9SurfaceBuffer, IMFMediaBuffer_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t map_cv_ = PTHREAD_COND_INITIALIZER;
    bool mapping_ = false;
    bool map_pinned_ = false;
    pthread_t map_owner_ = 0;
    D3D9TwoD twod_{ this };
    D3D9Service svc_{ this };
    IDirect3DSurface9_ *surface_;
    DWORD fourcc_ = 0;
    UINT width_ = 0, height_ = 0;
    DWORD plane_size_ = 0, cur_ = 0;
    bool bottom_up_ = false, planar420_ = false;
    D3DLOCKED_RECT_ rect_ = {};
    BYTE *linear_ = nullptr;
    unsigned locks_ = 0;
    DWORD lock_flags_ = 0;

    bool map_owned_by_self(pthread_t me) const
    {
        return map_pinned_ ? (tt_pin_count(&map_cv_) != 0) : pthread_equal(map_owner_, me);
    }
    static void finish_map_unwind(void *p)
    {
        auto *self = static_cast<D3D9SurfaceBuffer *>(p);
        if (!self) return;
        tt_mutex_lock_plain(&self->lock_);
        if (self->map_pinned_) { tt_pin_drop(&self->map_cv_); self->map_pinned_ = false; }
        self->mapping_ = false;
        self->map_owner_ = 0;
        pthread_cond_broadcast(&self->map_cv_);
        tt_mutex_unlock_plain(&self->lock_);
    }
    static void release_self_unwind(void *p)
    {
        if (p) static_cast<D3D9SurfaceBuffer *>(p)->Release();
    }

    LONG own_refs_ = 1;
    explicit D3D9SurfaceBuffer(IDirect3DSurface9_ *s) : surface_(s) {}
    ~D3D9SurfaceBuffer()
    {
        free(linear_);
        pthread_cond_destroy(&map_cv_);
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3D9SurfaceBuffer *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            if (self->locks_ && !self->linear_) {
                self->locks_ = 0;
                if (self->surface_ && tt_probe_com_slots(self->surface_, { 14 })) {
                    tt::AppCall app;
                    self->surface_->UnlockRect();
                }
            }
            if (auto *s = self->surface_) {
                self->surface_ = nullptr;
                tt::com_release_safe(s);
            }
            rearm.end();
        }
        delete self;
    }
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) destroy_cold(uintptr_t p, uintptr_t)
    {
        destroy(reinterpret_cast<void *>(p));
        return 0;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    uint64_t buffer_bytes64(UINT pitch) const
    {
        uint64_t base = (uint64_t)pitch * height_;
        switch (fourcc_) {
        case fcc('I','M','C','1'): case fcc('I','M','C','3'):
            if (base > UINT64_MAX / 2) return UINT64_MAX;
            return base * 2;
        case fcc('N','V','1','2'): case fcc('Y','V','1','2'): case fcc('I','4','2','0'): case fcc('I','Y','U','V'):
        case fcc('I','M','C','2'): case fcc('I','M','C','4'): case fcc('N','V','1','1'): case fcc('P','0','1','0'):
            if (base > UINT64_MAX / 3) return UINT64_MAX;
            return base * 3 / 2;
        default:
            return base;
        }
    }
    DWORD buffer_bytes(INT pitch) const
    {
        if (pitch <= 0) return 0;
        uint64_t total = buffer_bytes64((UINT)pitch);
        return total > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)total;
    }
    bool copy_planes_safe(BYTE *dst, UINT dpitch, const BYTE *src, UINT spitch) const
    {
        UINT rows = planar420_ ? height_ : (width_ ? plane_size_ / width_ : 0);
        for (UINT i = 0; i < rows; i++)
            if (!tt_poke_copy(dst + (size_t)i * dpitch, src + (size_t)i * spitch, width_)) return false;
        if (!planar420_) return true;
        dst += (size_t)dpitch * height_; src += (size_t)spitch * height_;
        for (UINT i = 0; i < height_; i++)
            if (!tt_poke_copy(dst + (size_t)i * (dpitch / 2), src + (size_t)i * (spitch / 2), width_ / 2)) return false;
        return true;
    }
    bool copy_to_linear_safe(BYTE *dst, const BYTE *src, UINT spitch) const
    {
        if (bottom_up_) {
            for (UINT i = 0; i < height_; i++)
                if (!tt_poke_copy(dst + (size_t)i * width_, src + (size_t)(height_ - 1 - i) * spitch, width_)) return false;
            return true;
        }
        UINT rows = planar420_ ? height_ : (width_ ? plane_size_ / width_ : 0);
        for (UINT i = 0; i < rows; i++)
            if (!tt_poke_copy(dst + (size_t)i * width_, src + (size_t)i * spitch, width_)) return false;
        if (!planar420_) return true;
        dst += (size_t)width_ * height_; src += (size_t)spitch * height_;
        for (UINT i = 0; i < height_; i++)
            if (!tt_poke_copy(dst + (size_t)i * (width_ / 2), src + (size_t)i * (spitch / 2), width_ / 2)) return false;
        return true;
    }
    bool copy_from_linear_safe(BYTE *dst, UINT dpitch, const BYTE *src) const
    {
        if (bottom_up_) {
            for (UINT i = 0; i < height_; i++)
                if (!tt_poke_copy(dst + (size_t)(height_ - 1 - i) * dpitch, src + (size_t)i * width_, width_)) return false;
            return true;
        }
        UINT rows = planar420_ ? height_ : (width_ ? plane_size_ / width_ : 0);
        for (UINT i = 0; i < rows; i++)
            if (!tt_poke_copy(dst + (size_t)i * dpitch, src + (size_t)i * width_, width_)) return false;
        if (!planar420_) return true;
        dst += (size_t)dpitch * height_; src += (size_t)width_ * height_;
        for (UINT i = 0; i < height_; i++)
            if (!tt_poke_copy(dst + (size_t)i * (dpitch / 2), src + (size_t)i * (width_ / 2), width_ / 2)) return false;
        return true;
    }
    static void unlock_rect(void *s)
    {
        if (s && tt_probe_com_slots(s, { 14 })) { tt::AppCall app; ((IDirect3DSurface9_ *)s)->UnlockRect(); }
    }
    bool bits_bounds_ok(const void *p, INT pitch) const
    {
        if (!p || pitch <= 0 || (UINT)pitch < width_) return false;
        uint64_t need = buffer_bytes64((UINT)pitch);
        return need > 0 && need < UINT64_MAX && need <= (uint64_t)(UINTPTR_MAX - (uintptr_t)p);
    }
    bool bits_accessible(const void *p, INT pitch, bool write) const
    {
        if (!bits_bounds_ok(p, pitch)) return false;
        size_t need = (size_t)buffer_bytes64((UINT)pitch);
        return write ? tt_mem_writable(const_cast<void *>(p), need) : tt_mem_readable(p, need);
    }
    HRESULT lock2d(DWORD flags, BYTE **scan0, LONG *pitch, BYTE **start, DWORD *len)
    {
        if (!scan0 || !pitch || !tt_mem_writable(scan0, sizeof(*scan0)) || !tt_mem_writable(pitch, sizeof(*pitch))) return E_POINTER;
        if (start && !tt_mem_writable(start, sizeof(*start))) return E_POINTER;
        if (len && !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        pthread_t me = pthread_self();
        tt::UnwindUndo ref_undo(nullptr, release_self_unwind);
        tt::UnwindUndo map_undo(nullptr, finish_map_unwind, true);
        bool need_lock = false;
        D3DLOCKED_RECT_ out_rect = {};
        {
            tt::SysvScopedLock l(lock_);
            while (mapping_ && !tt_process_only_exiter()) {
                if (map_owned_by_self(me)) return MF_E_UNEXPECTED;
                tt_cond_wait_look(&map_cv_, &lock_);
            }
            if (mapping_) return MF_E_SHUTDOWN;
            if (linear_) return MF_E_UNEXPECTED;
            if (!locks_) {
                mapping_ = true;
                map_pinned_ = tt_pin_add(&map_cv_);
                map_owner_ = me;
                AddRef();
                ref_undo.held(this);
                map_undo.held(this);
                need_lock = true;
            } else if (lock_flags_ == LOCK_WRITE && flags != LOCK_WRITE) {
                return HRESULT_ERROR_WAS_LOCKED;
            } else {
                lock_flags_ |= flags;
                locks_++;
                out_rect = rect_;
            }
        }
        if (need_lock) {
            D3DLOCKED_RECT_ r = {};
            HRESULT hr;
            { tt::AppCall app; hr = surface_->LockRect(&r, nullptr, 0); }
            {
                tt::SysvScopedLock l(lock_);
                if (hr >= 0) {
                    rect_ = r;
                    lock_flags_ = flags;
                    locks_ = 1;
                    out_rect = r;
                }
                if (map_pinned_) { tt_pin_drop(&map_cv_); map_pinned_ = false; }
                mapping_ = false;
                map_owner_ = 0;
                pthread_cond_broadcast(&map_cv_);
                map_undo.end();
            }
            if (hr < 0) {
                ref_undo.back();
                ref_undo.end();
                Release();
                return hr;
            }
        }
        DWORD out_len = len ? buffer_bytes(out_rect.Pitch) : 0;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), (uint32_t)(LONG)out_rect.Pitch) ||
            (len && !tt::com_poke_u32_ms(len, out_len)) ||
            (start && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(start), out_rect.pBits)) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(scan0), out_rect.pBits)) {
            if (start) (void)tt::com_clear(start);
            (void)tt::com_clear(scan0);
            unlock2d();
            if (need_lock) { ref_undo.back(); ref_undo.end(); Release(); }
            return E_POINTER;
        }
        if (need_lock) { ref_undo.back(); ref_undo.end(); Release(); }
        return S_OK;
    }
    HRESULT unlock2d()
    {
        pthread_t me = pthread_self();
        tt::UnwindUndo ref_undo(nullptr, release_self_unwind);
        tt::UnwindUndo map_undo(nullptr, finish_map_unwind, true);
        bool need_unlock = false;
        {
            tt::SysvScopedLock l(lock_);
            while (mapping_ && !tt_process_only_exiter()) {
                if (map_owned_by_self(me)) return MF_E_UNEXPECTED;
                tt_cond_wait_look(&map_cv_, &lock_);
            }
            if (mapping_) return MF_E_SHUTDOWN;
            if (!locks_ || linear_) return HRESULT_ERROR_WAS_UNLOCKED;
            if (--locks_) return S_OK;
            memset(&rect_, 0, sizeof rect_);
            lock_flags_ = 0;
            mapping_ = true;
            map_pinned_ = tt_pin_add(&map_cv_);
            map_owner_ = me;
            AddRef();
            ref_undo.held(this);
            map_undo.held(this);
            need_unlock = true;
        }
        if (need_unlock) {
            { tt::AppCall app; surface_->UnlockRect(); }
            {
                tt::SysvScopedLock l(lock_);
                if (map_pinned_) { tt_pin_drop(&map_cv_); map_pinned_ = false; }
                mapping_ = false;
                map_owner_ = 0;
                pthread_cond_broadcast(&map_cv_);
                map_undo.end();
                ref_undo.end();
            }
            Release();
        }
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (guid_eq(g, IID_IMF2DBuffer) || guid_eq(g, IID_IMF2DBuffer2))
            return tt::com_publish(out, static_cast<IMF2DBuffer2_ *>(&twod_), this);
        if (guid_eq(g, IID_IMFGetService))
            return tt::com_publish(out, static_cast<IMFGetService_ *>(&svc_), this);
        return qi(g, out, { &IID_IMFMediaBuffer });
    }
    HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!data || !tt_mem_writable(data, sizeof(*data))) return E_POINTER;
        if (max && !tt_mem_writable(max, sizeof(*max))) return E_POINTER;
        if (cur && !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
        pthread_t me = pthread_self();
        tt::UnwindUndo ref_undo(nullptr, release_self_unwind);
        tt::UnwindUndo map_undo(nullptr, finish_map_unwind, true);
        BYTE *out_ptr = nullptr;
        bool need_lock = false;
        {
            tt::SysvScopedLock l(lock_);
            while (mapping_ && !tt_process_only_exiter()) {
                if (map_owned_by_self(me)) return MF_E_UNEXPECTED;
                tt_cond_wait_look(&map_cv_, &lock_);
            }
            if (mapping_) return MF_E_SHUTDOWN;
            if (linear_) {
                locks_++;
                out_ptr = linear_;
            } else {
                if (locks_) return MF_E_INVALIDREQUEST;   /* currently locked via Lock2D */
                mapping_ = true;
                map_pinned_ = tt_pin_add(&map_cv_);
                map_owner_ = me;
                AddRef();
                ref_undo.held(this);
                map_undo.held(this);
                need_lock = true;
            }
        }
        if (need_lock) {
            tt::UnwindUndo buf_undo(nullptr, free);
            tt::UnwindUndo surf_undo(nullptr, unlock_rect);
            BYTE *buf = (BYTE *)malloc(plane_size_ ? plane_size_ : 1);
            HRESULT hr = buf ? S_OK : E_OUTOFMEMORY;
            if (buf) {
                buf_undo.held(buf);
                D3DLOCKED_RECT_ r = {};
                { tt::AppCall app; hr = surface_->LockRect(&r, nullptr, 0); }
                if (hr >= 0) {
                    surf_undo.held(surface_);
                    if (!bits_bounds_ok(r.pBits, r.Pitch) || !copy_to_linear_safe(buf, (const BYTE *)r.pBits, (UINT)r.Pitch)) hr = E_FAIL;
                    surf_undo.end();
                    unlock_rect(surface_);
                }
                if (hr < 0) {
                    buf_undo.end();
                    free(buf);
                    buf = nullptr;
                }
            }
            {
                tt::SysvScopedLock l(lock_);
                if (hr >= 0) {
                    linear_ = buf;
                    buf_undo.end();
                    locks_ = 1;
                    out_ptr = linear_;
                }
                if (map_pinned_) { tt_pin_drop(&map_cv_); map_pinned_ = false; }
                mapping_ = false;
                map_owner_ = 0;
                pthread_cond_broadcast(&map_cv_);
                map_undo.end();
            }
            if (hr < 0) {
                ref_undo.back();
                ref_undo.end();
                Release();
                return hr;
            }
        }
        if ((max && !tt::com_poke_u32_ms(max, plane_size_)) || (cur && !tt::com_poke_u32_ms(cur, plane_size_)) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(data), out_ptr)) {
            (void)tt::com_clear(data);
            Unlock();
            if (need_lock) { ref_undo.back(); ref_undo.end(); Release(); }
            return E_POINTER;
        }
        if (need_lock) { ref_undo.back(); ref_undo.end(); Release(); }
        return S_OK;
    }
    HRESULT WINAPI Unlock() override
    {
        pthread_t me = pthread_self();
        tt::UnwindUndo ref_undo(nullptr, release_self_unwind);
        tt::UnwindUndo map_undo(nullptr, finish_map_unwind, true);
        BYTE *buf = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            while (mapping_ && !tt_process_only_exiter()) {
                if (map_owned_by_self(me)) return MF_E_UNEXPECTED;
                tt_cond_wait_look(&map_cv_, &lock_);
            }
            if (mapping_) return MF_E_SHUTDOWN;
            if (!linear_) return HRESULT_ERROR_WAS_UNLOCKED;
            if (--locks_) return S_OK;
            buf = linear_;
            linear_ = nullptr;   /* first: unlocked, also when the surface raises an exception */
            mapping_ = true;
            map_pinned_ = tt_pin_add(&map_cv_);
            map_owner_ = me;
            AddRef();
            ref_undo.held(this);
            map_undo.held(this);
        }
        tt::UnwindUndo buf_undo(buf, free);
        tt::UnwindUndo surf_undo(nullptr, unlock_rect);
        D3DLOCKED_RECT_ r = {};
        HRESULT hr;
        { tt::AppCall app; hr = surface_->LockRect(&r, nullptr, 0); }
        if (hr >= 0) {
            surf_undo.held(surface_);
            if (!bits_bounds_ok(r.pBits, r.Pitch) || !copy_from_linear_safe((BYTE *)r.pBits, (UINT)r.Pitch, buf)) hr = E_FAIL;
            surf_undo.end();
            unlock_rect(surface_);
        }
        buf_undo.end();
        free(buf);
        {
            tt::SysvScopedLock l(lock_);
            if (map_pinned_) { tt_pin_drop(&map_cv_); map_pinned_ = false; }
            mapping_ = false;
            map_owner_ = 0;
            pthread_cond_broadcast(&map_cv_);
            map_undo.end();
            ref_undo.end();
        }
        Release();
        return hr;
    }
    HRESULT WINAPI GetCurrentLength(DWORD *len) override { return tt::com_poke_u32_ms(len, __atomic_load_n(&cur_, __ATOMIC_RELAXED)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { __atomic_store_n(&cur_, len, __ATOMIC_RELAXED); return S_OK; }   /* Windows does not clamp to max */
    HRESULT WINAPI GetMaxLength(DWORD *len) override { return tt::com_poke_u32_ms(len, plane_size_) ? S_OK : E_POINTER; }
};

HRESULT WINAPI TT_NOSP D3D9TwoD::QueryInterface(const GUID &iid, void **out) { return b->QueryInterface(iid, out); }
ULONG WINAPI D3D9TwoD::AddRef() { return b->AddRef(); }
ULONG WINAPI D3D9TwoD::Release() { return b->Release(); }
HRESULT WINAPI D3D9TwoD::Lock2D(BYTE **scan0, LONG *pitch)
{
    if (!scan0 || !pitch) return E_POINTER;
    return b->lock2d(LOCK_READWRITE, scan0, pitch, nullptr, nullptr);
}
HRESULT WINAPI D3D9TwoD::Unlock2D() { return b->unlock2d(); }
HRESULT WINAPI D3D9TwoD::GetScanline0AndPitch(BYTE **scan0, LONG *pitch)
{
    if (!pitch || !tt_probe_write_obj(pitch) || !tt::com_clear(scan0)) return E_POINTER;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), 0u)) return E_POINTER;
    BYTE *s0 = nullptr;
    LONG p = 0;
    bool locked = false;
    {
        tt::ScopedLock l(b->lock_);
        if (b->locks_ && !b->linear_) {
            locked = true;
            s0 = (BYTE *)b->rect_.pBits;
            p = (LONG)b->rect_.Pitch;
        }
    }
    if (!locked) return HRESULT_ERROR_WAS_UNLOCKED;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), (uint32_t)p) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(scan0), s0)) {
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), 0u);
        (void)tt::com_clear(scan0);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI D3D9TwoD::GetContiguousLength(DWORD *len) { return tt::com_poke_u32_ms(len, b->plane_size_) ? S_OK : E_POINTER; }
HRESULT WINAPI D3D9TwoD::ContiguousCopyTo(BYTE *dst, DWORD len)
{
    if (!dst) return E_POINTER;
    if (len < b->plane_size_) return E_INVALIDARG;
    if (b->plane_size_ && !tt_mem_writable(dst, b->plane_size_)) return E_POINTER;
    tt::SelfPin<D3D9SurfaceBuffer> pin(b);
    BYTE *p = nullptr, *start = nullptr; LONG pitch = 0;
    tt::UnwindUndo unlock_undo(nullptr, [](void *o) { if (o) static_cast<D3D9SurfaceBuffer *>(o)->unlock2d(); });
    HRESULT hr = b->lock2d(LOCK_READ, &p, &pitch, &start, nullptr);
    if (hr < 0) return hr;
    unlock_undo.held(b);
    if (!b->bits_accessible(start, (INT)pitch, false)) hr = E_FAIL;
    else if (!b->copy_to_linear_safe(dst, start, (UINT)pitch)) hr = E_POINTER;
    unlock_undo.end();
    b->unlock2d();
    return hr;
}
HRESULT WINAPI D3D9TwoD::ContiguousCopyFrom(const BYTE *src, DWORD len)
{
    if (!src) return E_POINTER;
    if (len < b->plane_size_) return E_INVALIDARG;
    if (b->plane_size_ && !tt_mem_readable(src, b->plane_size_)) return E_POINTER;
    tt::SelfPin<D3D9SurfaceBuffer> pin(b);
    BYTE *p = nullptr, *start = nullptr; LONG pitch = 0;
    tt::UnwindUndo unlock_undo(nullptr, [](void *o) { if (o) static_cast<D3D9SurfaceBuffer *>(o)->unlock2d(); });
    HRESULT hr = b->lock2d(LOCK_WRITE, &p, &pitch, &start, nullptr);
    if (hr < 0) return hr;
    unlock_undo.held(b);
    if (!b->bits_accessible(start, (INT)pitch, true)) hr = E_FAIL;
    else if (!b->copy_from_linear_safe(start, (UINT)pitch, src)) hr = E_POINTER;
    unlock_undo.end();
    b->unlock2d();
    return hr;
}
HRESULT WINAPI D3D9TwoD::Lock2DSize(DWORD flags, BYTE **scan0, LONG *pitch, BYTE **start, DWORD *len)
{
    if (!scan0 || !pitch || !start || !len) return E_POINTER;
    if (flags < LOCK_READ || flags > LOCK_READWRITE) return E_INVALIDARG;
    return b->lock2d(flags, scan0, pitch, start, len);
}
HRESULT WINAPI D3D9TwoD::Copy2DTo(IMF2DBuffer2_ *dst)
{
    if (!dst) return E_POINTER;
    if (dst == this) return S_OK;
    if (!tt_probe_com_slots(dst, { 4, 7, 10 })) return E_INVALIDARG;
    tt::SelfPin<D3D9SurfaceBuffer> pin(b);
    DWORD dlen = 0;
    HRESULT ghr;
    { tt::AppCall app; ghr = dst->GetContiguousLength(&dlen); }
    if (ghr < 0 || dlen < b->plane_size_) return E_INVALIDARG;
    BYTE *s = nullptr, *sstart = nullptr, *d = nullptr, *dstart = nullptr; LONG sp = 0, dp = 0; DWORD n = 0;
    tt::CallRefs refs;
    HRESULT hr = b->lock2d(LOCK_READ, &s, &sp, &sstart, nullptr);
    if (hr < 0) return hr;
    refs.hold(b, [](void *o) { static_cast<D3D9SurfaceBuffer *>(o)->unlock2d(); });
    { tt::AppCall app; hr = dst->Lock2DSize(LOCK_WRITE, &d, &dp, &dstart, &n); }
    if (hr >= 0) {
        refs.hold(dst, [](void *o) { tt::AppCall app; static_cast<IMF2DBuffer2_ *>(o)->Unlock2D(); });
        if (!b->bits_accessible(sstart, (INT)sp, false) || !d || !dstart || (n && !tt_mem_writable(dstart, n))) {
            hr = E_FAIL;
        } else if (dp > 0) {
            UINT udp = (UINT)dp;
            uint64_t need = b->buffer_bytes64(udp);
            if (udp < b->width_ || need == 0 || need > n) hr = E_INVALIDARG;
            else if (!b->copy_planes_safe(dstart, udp, sstart, (UINT)sp)) hr = E_POINTER;
        } else if (dp < 0) {
            if (b->planar420_ || (uint64_t)b->plane_size_ != (uint64_t)b->width_ * b->height_ || dp == (LONG)0x80000000L) {
                hr = E_INVALIDARG;
            } else {
                UINT adp = (UINT)(-(int64_t)dp);
                if (adp < b->width_ || d < dstart ||
                    (uint64_t)(d - dstart) < (uint64_t)adp * (b->height_ ? b->height_ - 1 : 0) ||
                    (uint64_t)(d - dstart) + b->width_ > n) {
                    hr = E_INVALIDARG;
                } else {
                    for (UINT i = 0; i < b->height_; i++) {
                        if (!tt_poke_copy(d - (size_t)adp * i, s + (size_t)(UINT)sp * i, b->width_)) { hr = E_POINTER; break; }
                    }
                }
            }
        } else {
            hr = E_FAIL;
        }
        if (hr >= 0) {
            IMFMediaBuffer_ *mb = nullptr;
            HRESULT qhr = with_sg(IID_IMFMediaBuffer, [&](const GUID &g) { tt::AppCall app; return dst->QueryInterface(g, (void **)&mb); });
            if (qhr >= 0 && mb) {
                refs.hold(mb, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
                if (tt_probe_com_slots(mb, { 6 })) { tt::AppCall app; mb->SetCurrentLength(b->plane_size_); }
                refs.undo(mb);
            }
        }
        refs.undo(dst);
    }
    refs.undo(b);
    return hr;
}

HRESULT WINAPI TT_NOSP D3D9Service::QueryInterface(const GUID &iid, void **out) { return b->QueryInterface(iid, out); }
ULONG WINAPI D3D9Service::AddRef() { return b->AddRef(); }
ULONG WINAPI D3D9Service::Release() { return b->Release(); }
HRESULT WINAPI D3D9Service::GetService(const GUID &service, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID svc_g{}, iid_g{};
    if (!tt_probe_guid_ref(service, &svc_g) || !tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
    if (guid_eq(svc_g, MR_BUFFER_SERVICE)) {
        tt::SelfPin<D3D9SurfaceBuffer> pin(b);
        void *res = nullptr;
        HRESULT hr = with_sg(iid_g, [&](const GUID &g) { tt::AppCall app; return b->surface_->QueryInterface(g, &res); });
        if (hr < 0) return hr;
        return tt::com_publish_guest_owned(out, res);
    }
    return MF_E_UNSUPPORTED_SERVICE;
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateDXSurfaceBuffer(const GUID *riid, tt::IUnknown *surface, BOOL bottom_up, IMFMediaBuffer_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID iid;
    if (!riid || !tt_probe_read_guid(riid, &iid) || !surface) return E_INVALIDARG;
    if (!tt_probe_com_iface(surface, 3, true)) return E_INVALIDARG;
    if (!guid_eq(iid, IID_IDirect3DSurface9)) return E_INVALIDARG;
    IDirect3DSurface9_ *surf = nullptr;
    HRESULT hr = with_sg(IID_IDirect3DSurface9, [&](const GUID &g) { tt::AppCall app; return surface->QueryInterface(g, (void **)&surf); });
    if (hr < 0 || !surf) return hr < 0 ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(surf, [](void *p) { tt::com_release_safe(static_cast<IDirect3DSurface9_ *>(p)); });
    if (!tt_probe_com_slots(surf, { 12, 13, 14 })) return E_NOINTERFACE;
    D3DSURFACE_DESC_ desc = {};
    { tt::AppCall app; hr = surf->GetDesc(&desc); }
    if (hr < 0) return hr;
    if (!desc.Width || !desc.Height) return MF_E_INVALIDMEDIATYPE;
    bool yuv = false;
    uint64_t stride64 = tt_mf_video_stride64(desc.Format, desc.Width, &yuv);
    if (!stride64) return MF_E_INVALIDMEDIATYPE;
    if (stride64 > 0x7FFFFFFFu) return E_INVALIDARG;
    UINT stride = (UINT)stride64;
    uint64_t base = (uint64_t)stride * desc.Height;
    if (base > 0xFFFFFFF0u) return E_INVALIDARG;
    uint64_t plane;
    switch (desc.Format) {
    case fcc('I','M','C','1'): case fcc('I','M','C','3'):
        plane = base * 2; break;
    case fcc('N','V','1','2'): case fcc('Y','V','1','2'): case fcc('I','4','2','0'): case fcc('I','Y','U','V'):
    case fcc('I','M','C','2'): case fcc('I','M','C','4'): case fcc('N','V','1','1'): case fcc('P','0','1','0'):
        plane = base * 3 / 2; break;
    default:
        plane = base; break;
    }
    if (plane > 0xFFFFFFF0u) return E_INVALIDARG;
    D3D9SurfaceBuffer *b = new (std::nothrow) D3D9SurfaceBuffer(surf);   /* takes ownership of surf ref */
    if (!b) return E_OUTOFMEMORY;
    refs.give(surf);
    b->fourcc_ = desc.Format;
    b->width_ = stride;
    b->height_ = desc.Height;
    b->plane_size_ = (DWORD)plane;
    b->bottom_up_ = bottom_up && !yuv;
    b->planar420_ = desc.Format == fcc('Y','V','1','2') || desc.Format == fcc('I','4','2','0') || desc.Format == fcc('I','Y','U','V') ||
                    desc.Format == fcc('I','M','C','2') || desc.Format == fcc('I','M','C','4') || desc.Format == fcc('N','V','1','1');
    return tt::com_publish_owned(out, static_cast<IMFMediaBuffer_ *>(b), b);
}

static HRESULT create_allocator(bool ex, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g;
    if (!iid || !tt_probe_read_guid(iid, &g)) return E_INVALIDARG;
    Allocator *a = new (std::nothrow) Allocator(ex);
    if (!a) return E_OUTOFMEMORY;
    HRESULT hr = a->QueryInterface(g, out);
    a->Release();
    if (ex && hr == E_NOINTERFACE) return E_INVALIDARG;
    return hr;
}
static WINAPI HRESULT tt_MFCreateVideoSampleAllocatorEx(const GUID *iid, void **out) { return create_allocator(true, iid, out); }
static WINAPI HRESULT tt_MFCreateVideoSampleAllocator(const GUID *iid, void **out) { return create_allocator(false, iid, out); }

TT_EXPORTS("mfplat", mfplat_buffer, TT_X(MFCreate2DMediaBuffer), TT_X(MFCreateMediaBufferFromMediaType), TT_X(MFCreateVideoSampleAllocatorEx), TT_X(MFCreateDXSurfaceBuffer))
TT_EXPORTS("evr", evr_buffer, TT_X(MFCreateVideoSampleAllocator), TT_X(MFCreateDXSurfaceBuffer))
