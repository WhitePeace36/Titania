/*
 * Media Foundation on Direct3D 11 (mfplat.dll): the DXGI device manager (MFCreateDXGIDeviceManager,
 * MFLockDXGIDeviceManager/MFUnlockDXGIDeviceManager) that shares the application's D3D11 (DXVK) or
 * D3D12 (VKD3D-Proton) device with Media Foundation, and DXGI surface buffers (MFCreateDXGISurfaceBuffer:
 * IMFMediaBuffer, IMF2DBuffer2 and IMFDXGIBuffer over a texture subresource; CPU access goes through a
 * staging copy, as on Windows).
 *
 * Decoding stays on FFmpeg: the source reader (src/mfreader.cpp) and the media engine
 * (src/mfengine.cpp) put the decoded frames into textures with tt_mf_d3d11_write (UpdateSubresource,
 * or Map for dynamic/staging textures) on the texture's device. No DXVA.
 */
#include "mf_d3d.h"
#include "mf_attr.h"
#include <pthread.h>
#include <vector>

using namespace tt_mfattr;

static DWORD current_tid(void)
{
    typedef DWORD (WINAPI *gcti_t)(void);
    static gcti_t fn;   /* set once; a racing second lookup writes the same pointer */
    gcti_t f = __atomic_load_n(&fn, __ATOMIC_ACQUIRE);
    if (!f) { f = (gcti_t)tt_builtin_lookup("kernel32", "GetCurrentThreadId"); __atomic_store_n(&fn, f, __ATOMIC_RELEASE); }
    return f();
}

/* ================================================================== the DXGI device manager */

namespace {
enum : unsigned { H_OPEN = 1, H_INVALID = 2, H_LOCKED = 4 };

class DeviceManager final : public tt::Com<DeviceManager, IMFDXGIDeviceManager_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t unlocked_ = PTHREAD_COND_INITIALIZER;
    tt::IUnknown *device_ = nullptr;   /* the ID3D11Device or ID3D12Device interface */
    std::vector<unsigned> handles_;    /* handle i+1 */
    unsigned locks_ = 0;               /* handles locked by locking_tid_ */
    DWORD locking_tid_ = 0;

    unsigned *handle(HANDLE h) { uintptr_t i = (uintptr_t)h; return i && i <= handles_.size() ? &handles_[i - 1] : nullptr; }
    void lock_handle(unsigned *f) { if (!(*f & H_LOCKED)) { *f |= H_LOCKED; locks_++; } }
    void unlock_handle(unsigned *f)
    {
        if (!(*f & H_LOCKED)) return;
        *f &= ~H_LOCKED;
        if (!--locks_) { locking_tid_ = 0; pthread_cond_broadcast(&unlocked_); }
    }
public:
    const UINT token;
    explicit DeviceManager(UINT t) : token(t) {}
    ~DeviceManager() { if (device_) device_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFDXGIDeviceManager }); }
    HRESULT WINAPI CloseDeviceHandle(HANDLE h) override
    {
        tt::ScopedLock l(lock_);
        unsigned *f = handle(h);
        if (!f || !(*f & H_OPEN)) return E_HANDLE_;
        unlock_handle(f);   /* closing unlocks */
        *f = 0;
        while (!handles_.empty() && !handles_.back()) handles_.pop_back();
        pthread_cond_broadcast(&unlocked_);
        return S_OK;
    }
    HRESULT WINAPI GetVideoService(HANDLE h, const GUID &iid, void **out) override
    {
        tt::ScopedLock l(lock_);
        if (!device_) return MF_E_DXGI_DEVICE_NOT_INITIALIZED;
        unsigned *f = handle(h);
        if (!f) return E_HANDLE_;
        if (*f & H_INVALID) return MF_E_DXGI_NEW_VIDEO_DEVICE;
        if (!(*f & H_OPEN)) return E_HANDLE_;
        return device_->QueryInterface(iid, out);   /* ID3D11Device, ID3D11VideoDevice (DXVK), IDXGIDevice, ... */
    }
    HRESULT WINAPI LockDevice(HANDLE h, const GUID &iid, void **out, BOOL block) override
    {
        tt::ScopedLock l(lock_);
        unsigned *f = handle(h);
        if (!f || !(*f & H_OPEN)) return E_HANDLE_;
        if (!device_) return MF_E_DXGI_DEVICE_NOT_INITIALIZED;
        DWORD tid = current_tid();
        if (locking_tid_ && locking_tid_ != tid) {
            if (!block) return MF_E_DXGI_VIDEO_DEVICE_LOCKED;
            while (locking_tid_ && locking_tid_ != tid) pthread_cond_wait(&unlocked_, &lock_);
            f = handle(h);   /* the handle may have been closed (or the device reset) meanwhile */
            if (!f || !(*f & H_OPEN)) return E_HANDLE_;
            if (!device_) return MF_E_DXGI_DEVICE_NOT_INITIALIZED;
        }
        if (*f & H_INVALID) return MF_E_DXGI_NEW_VIDEO_DEVICE;
        HRESULT hr = device_->QueryInterface(iid, out);
        if (hr < 0) return hr;
        locking_tid_ = tid;
        lock_handle(f);
        return S_OK;
    }
    HRESULT WINAPI OpenDeviceHandle(HANDLE *h) override
    {
        if (!h) return E_POINTER;
        *h = nullptr;
        tt::ScopedLock l(lock_);
        if (!device_) return MF_E_DXGI_DEVICE_NOT_INITIALIZED;
        for (size_t i = 0; i < handles_.size(); i++)
            if (!handles_[i]) { handles_[i] = H_OPEN; *h = (HANDLE)(uintptr_t)(i + 1); return S_OK; }
        handles_.push_back(H_OPEN);
        *h = (HANDLE)(uintptr_t)handles_.size();
        return S_OK;
    }
    HRESULT WINAPI ResetDevice(tt::IUnknown *device, UINT t) override
    {
        if (!device || t != token) return E_INVALIDARG;
        tt::IUnknown *d = nullptr;
        if (device->QueryInterface(IID_ID3D11Device, (void **)&d) < 0 && device->QueryInterface(IID_ID3D12Device, (void **)&d) < 0)
            return E_INVALIDARG;
        tt::IUnknown *old;
        {
            tt::ScopedLock l(lock_);
            for (auto &f : handles_) if (f) { f |= H_INVALID; f &= ~H_LOCKED; }
            locks_ = 0; locking_tid_ = 0;
            old = device_;
            device_ = d;
            pthread_cond_broadcast(&unlocked_);
        }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI TestDevice(HANDLE h) override
    {
        tt::ScopedLock l(lock_);
        unsigned *f = handle(h);
        if (!f) return E_HANDLE_;
        if (*f & H_INVALID) return MF_E_DXGI_NEW_VIDEO_DEVICE;
        if (!(*f & H_OPEN)) return E_HANDLE_;
        return S_OK;
    }
    HRESULT WINAPI UnlockDevice(HANDLE h, BOOL) override
    {
        tt::ScopedLock l(lock_);
        unsigned *f = handle(h);
        if (!f) return E_FAIL;
        if (!(*f & H_LOCKED)) return E_INVALIDARG;
        unlock_handle(f);   /* any thread may unlock, as on Windows */
        return S_OK;
    }
};

UINT next_token;
pthread_mutex_t shared_lock = PTHREAD_MUTEX_INITIALIZER;
DeviceManager *shared_manager;
unsigned shared_locks;
}   /* namespace */

static UINT new_token(void)
{
    UINT t = __atomic_add_fetch(&next_token, 1, __ATOMIC_ACQ_REL);
    if (t == 1) {   /* seeded from the clock like Windows' (tokens of different processes differ) */
        UINT seed = (UINT)(tt_qpc_100ns() / 10000) | 0x10000;
        UINT expect = 1;
        __atomic_compare_exchange_n(&next_token, &expect, seed, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        t = __atomic_add_fetch(&next_token, 1, __ATOMIC_ACQ_REL);
    }
    return t ? t : new_token();
}

static WINAPI HRESULT tt_MFCreateDXGIDeviceManager(UINT *token, IMFDXGIDeviceManager_ **out)
{
    if (!token || !out) return E_POINTER;
    DeviceManager *m = new DeviceManager(new_token());
    *token = m->token;
    *out = m;
    return S_OK;
}
static WINAPI HRESULT tt_MFLockDXGIDeviceManager(UINT *token, IMFDXGIDeviceManager_ **out)
{
    if (!out) return E_POINTER;
    tt::ScopedLock l(shared_lock);
    if (!shared_manager) shared_manager = new DeviceManager(new_token());
    else shared_manager->AddRef();
    shared_locks++;
    shared_manager->AddRef();
    *out = shared_manager;
    if (token) *token = shared_manager->token;
    return S_OK;
}
static WINAPI HRESULT tt_MFUnlockDXGIDeviceManager(void)
{
    tt::ScopedLock l(shared_lock);
    if (!shared_manager) return S_OK;
    shared_manager->Release();
    if (!--shared_locks) shared_manager = nullptr;
    return S_OK;
}

/* ================================================================== DXGI surface buffers */

bool tt_mf_dxgi_layout(UINT format, UINT w, UINT h, UINT *row_bytes, UINT *rows)
{
    switch (format) {
    case DXGI_B8G8R8A8_UNORM_: case DXGI_B8G8R8X8_UNORM_: case DXGI_B8G8R8A8_TYPELESS_: case DXGI_B8G8R8A8_SRGB_:
    case DXGI_B8G8R8X8_TYPELESS_: case DXGI_B8G8R8X8_SRGB_: case DXGI_R8G8B8A8_TYPELESS_: case DXGI_R8G8B8A8_UNORM_:
    case DXGI_R8G8B8A8_SRGB_: case DXGI_R10G10B10A2_UNORM_: case DXGI_AYUV_:
        *row_bytes = w * 4; *rows = h; return true;
    case DXGI_R16G16B16A16_FLOAT_: *row_bytes = w * 8; *rows = h; return true;
    case DXGI_YUY2_: *row_bytes = (w + 1) / 2 * 4; *rows = h; return true;
    case DXGI_NV12_: *row_bytes = (w + 1) & ~1u; *rows = h + (h + 1) / 2; return true;
    case DXGI_P010_: *row_bytes = ((w + 1) & ~1u) * 2; *rows = h + (h + 1) / 2; return true;
    }
    return false;
}

/* rows of a mapped subresource: planar formats put the chroma rows right after the luma rows */
static void copy_rows(BYTE *dst, UINT dpitch, const BYTE *src, UINT spitch, UINT row_bytes, UINT rows)
{
    if (dpitch == spitch && spitch == row_bytes) { memcpy(dst, src, (size_t)row_bytes * rows); return; }
    for (UINT y = 0; y < rows; y++) memcpy(dst + (size_t)y * dpitch, src + (size_t)y * spitch, row_bytes);
}

HRESULT tt_mf_d3d11_write(void *tex, UINT sub, const BYTE *data, UINT pitch)
{
    D3D11_TEXTURE2D_DESC_ d;
    tt_d3d::tex_desc(tex, &d);
    UINT mip = d.MipLevels ? sub % d.MipLevels : 0;
    UINT w = d.Width >> mip ? d.Width >> mip : 1, h = d.Height >> mip ? d.Height >> mip : 1, row, rows;
    if (!tt_mf_dxgi_layout(d.Format, w, h, &row, &rows) || d.SampleCount > 1) return E_INVALIDARG;
    void *dev = tt_d3d::device_of(tex);
    void *ctx = tt_d3d::immediate_context(dev);
    HRESULT hr = S_OK;
    if (d.Usage == D3D11_USAGE_DEFAULT_) tt_d3d::update(ctx, tex, sub, nullptr, data, pitch, pitch * rows);
    else if (d.Usage == D3D11_USAGE_DYNAMIC_ || d.Usage == D3D11_USAGE_STAGING_) {
        D3D11_MAPPED_SUBRESOURCE_ m;
        hr = tt_d3d::map(ctx, tex, sub, d.Usage == D3D11_USAGE_DYNAMIC_ ? D3D11_MAP_WRITE_DISCARD_ : D3D11_MAP_WRITE_, &m);
        if (hr >= 0) { copy_rows((BYTE *)m.pData, m.RowPitch, data, pitch, row, rows); tt_d3d::unmap(ctx, tex, sub); }
    } else hr = E_INVALIDARG;   /* immutable */
    tt_d3d::unk(ctx)->Release();
    tt_d3d::unk(dev)->Release();
    return hr;
}

struct TtTexturePool {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    LONG refs = 1;
    bool owner_gone = false;
    std::vector<void *> idle;   /* ID3D11Texture2D */
    void *device = nullptr;     /* the device the idle textures belong to (not a reference) */
    D3D11_TEXTURE2D_DESC_ desc = {};
    void ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void clear() { for (void *t : idle) tt_d3d::unk(t)->Release(); idle.clear(); }
    void unref() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) { clear(); delete this; } }
    /* a texture comes back from a released buffer; one of an earlier device (the application reset the
     * manager's device) or description is dropped */
    void give_back(void *t)
    {
        void *dev = tt_d3d::device_of(t);
        {
            tt::ScopedLock l(lock);
            D3D11_TEXTURE2D_DESC_ d;
            tt_d3d::tex_desc(t, &d);
            if (!owner_gone && idle.size() < 8 && dev == device && !memcmp(&d, &desc, sizeof d)) { idle.push_back(t); t = nullptr; }
        }
        if (dev) tt_d3d::unk(dev)->Release();
        if (t) tt_d3d::unk(t)->Release();
        unref();
    }
};
TtTexturePool *tt_mf_texture_pool_create(void) { return new TtTexturePool; }
void tt_mf_texture_pool_release(TtTexturePool *p)
{
    if (!p) return;
    { tt::ScopedLock l(p->lock); p->owner_gone = true; p->clear(); }
    p->unref();
}

namespace {
class DxgiBuffer;
class TwoD final : public IMF2DBuffer2_ {
public:
    DxgiBuffer *b;
    explicit TwoD(DxgiBuffer *o) : b(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Lock2D(BYTE **scanline0, LONG *pitch) override;
    HRESULT WINAPI Unlock2D() override;
    HRESULT WINAPI GetScanline0AndPitch(BYTE **scanline0, LONG *pitch) override;
    HRESULT WINAPI IsContiguousFormat(BOOL *contiguous) override { if (!contiguous) return E_POINTER; *contiguous = FALSE; return S_OK; }
    HRESULT WINAPI GetContiguousLength(DWORD *len) override;
    HRESULT WINAPI ContiguousCopyTo(BYTE *dst, DWORD len) override;
    HRESULT WINAPI ContiguousCopyFrom(const BYTE *src, DWORD len) override;
    HRESULT WINAPI Lock2DSize(DWORD flags, BYTE **scanline0, LONG *pitch, BYTE **start, DWORD *len) override;
    HRESULT WINAPI Copy2DTo(IMF2DBuffer2_ *dst) override;
};
class DxgiIface final : public IMFDXGIBuffer_ {
public:
    DxgiBuffer *b;
    explicit DxgiIface(DxgiBuffer *o) : b(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetResource(const GUID &iid, void **out) override;
    HRESULT WINAPI GetSubresourceIndex(UINT *index) override;
    HRESULT WINAPI GetUnknown(const GUID &key, const GUID &iid, void **out) override;
    HRESULT WINAPI SetUnknown(const GUID &key, tt::IUnknown *unk) override;
};

enum : DWORD { LOCK_READ = 1, LOCK_WRITE = 2, LOCK_READWRITE = 3 };   /* MF2DBuffer_LockFlags */

class DxgiBuffer final : public tt::Com<DxgiBuffer, IMFMediaBuffer_> {
public:
    pthread_mutex_t lock_ = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    TwoD twod_{ this };
    DxgiIface dxgi_{ this };
    void *tex_;                 /* ID3D11Texture2D (a reference) */
    UINT sub_;
    UINT row_bytes_ = 0, rows_ = 0;
    DWORD cur_ = 0;
    TtTexturePool *pool_ = nullptr;
    void *staging_ = nullptr;
    D3D11_MAPPED_SUBRESOURCE_ map_ = {};
    BYTE *linear_ = nullptr;    /* Lock(): a contiguous copy */
    unsigned locks_ = 0;        /* Lock() or Lock2D*() count */
    DWORD lock_flags_ = 0;
    std::vector<std::pair<GUID, tt::IUnknown *>> private_;

    DxgiBuffer(void *tex, UINT sub) : tex_(tex), sub_(sub) {}
    ~DxgiBuffer()
    {
        if (locks_) unmap(0);   /* destroyed while locked (Lock or Lock2D): the staging copy stays mapped otherwise */
        free(linear_);
        if (staging_) tt_d3d::unk(staging_)->Release();
        for (auto &p : private_) p.second->Release();
        if (pool_) pool_->give_back(tex_);
        else tt_d3d::unk(tex_)->Release();
    }
    DWORD size() const { return row_bytes_ * rows_; }
    HRESULT map(DWORD flags)
    {
        void *dev = tt_d3d::device_of(tex_);
        HRESULT hr = S_OK;
        if (!staging_) {
            D3D11_TEXTURE2D_DESC_ d;
            tt_d3d::tex_desc(tex_, &d);
            UINT mip = d.MipLevels ? sub_ % d.MipLevels : 0;
            d.Width = d.Width >> mip ? d.Width >> mip : 1; d.Height = d.Height >> mip ? d.Height >> mip : 1;
            d.MipLevels = 1; d.ArraySize = 1; d.Usage = D3D11_USAGE_STAGING_; d.BindFlags = 0; d.MiscFlags = 0;
            d.CPUAccessFlags = D3D11_CPU_ACCESS_READ_ | D3D11_CPU_ACCESS_WRITE_;
            hr = tt_d3d::create_tex2d(dev, &d, &staging_);
        }
        if (hr >= 0) {
            void *ctx = tt_d3d::immediate_context(dev);
            if (flags & LOCK_READ) tt_d3d::copy_region(ctx, staging_, 0, tex_, sub_);
            hr = tt_d3d::map(ctx, staging_, 0, D3D11_MAP_READ_WRITE_, &map_);
            tt_d3d::unk(ctx)->Release();
        }
        tt_d3d::unk(dev)->Release();
        return hr;
    }
    void unmap(DWORD flags)
    {
        void *dev = tt_d3d::device_of(tex_);
        void *ctx = tt_d3d::immediate_context(dev);
        tt_d3d::unmap(ctx, staging_, 0);
        memset(&map_, 0, sizeof map_);
        if (flags & LOCK_WRITE) tt_d3d::copy_region(ctx, tex_, sub_, staging_, 0);
        tt_d3d::unk(ctx)->Release();
        tt_d3d::unk(dev)->Release();
    }
    /* Lock2D/Lock2DSize: the mapped staging copy itself */
    HRESULT lock2d(DWORD flags, BYTE **scan0, LONG *pitch, BYTE **start, DWORD *len)
    {
        tt::ScopedLock l(lock_);
        if (linear_) return MF_E_UNEXPECTED;
        if (!locks_) { HRESULT hr = map(flags); if (hr < 0) return hr; lock_flags_ = flags; }
        else if (lock_flags_ == LOCK_WRITE && flags != LOCK_WRITE) return HRESULT_ERROR_WAS_LOCKED;
        else lock_flags_ |= flags;
        locks_++;
        *scan0 = (BYTE *)map_.pData; *pitch = (LONG)map_.RowPitch;
        if (start) *start = *scan0;
        if (len) *len = map_.RowPitch * rows_;
        return S_OK;
    }
    HRESULT unlock2d()
    {
        tt::ScopedLock l(lock_);
        if (!locks_ || linear_) return HRESULT_ERROR_WAS_UNLOCKED;
        if (!--locks_) { unmap(lock_flags_); lock_flags_ = 0; }
        return S_OK;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && (iid == IID_IMF2DBuffer || iid == IID_IMF2DBuffer2)) { *out = &twod_; AddRef(); return S_OK; }
        if (out && iid == IID_IMFDXGIBuffer) { *out = &dxgi_; AddRef(); return S_OK; }
        return qi(iid, out, { &IID_IMFMediaBuffer });
    }
    HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!data) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!linear_) {
            if (locks_) return MF_E_INVALIDREQUEST;   /* locked with Lock2D */
            HRESULT hr = map(LOCK_READWRITE);
            if (hr < 0) return hr;
            linear_ = (BYTE *)malloc(size() ? size() : 1);
            copy_rows(linear_, row_bytes_, (BYTE *)map_.pData, map_.RowPitch, row_bytes_, rows_);
        }
        locks_++;
        *data = linear_;
        if (max) *max = size();
        if (cur) *cur = size();
        return S_OK;
    }
    HRESULT WINAPI Unlock() override
    {
        tt::ScopedLock l(lock_);
        if (!linear_) return HRESULT_ERROR_WAS_UNLOCKED;
        if (!--locks_) {
            copy_rows((BYTE *)map_.pData, map_.RowPitch, linear_, row_bytes_, row_bytes_, rows_);
            unmap(LOCK_READWRITE);
            free(linear_);
            linear_ = nullptr;
        }
        return S_OK;
    }
    HRESULT WINAPI GetCurrentLength(DWORD *len) override { if (!len) return E_INVALIDARG; *len = cur_; return S_OK; }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { cur_ = len; return S_OK; }   /* not checked against the maximum, as Windows */
    HRESULT WINAPI GetMaxLength(DWORD *len) override { if (!len) return E_INVALIDARG; *len = size(); return S_OK; }
};

HRESULT WINAPI TwoD::QueryInterface(const GUID &iid, void **out) { return b->QueryInterface(iid, out); }
ULONG WINAPI TwoD::AddRef() { return b->AddRef(); }
ULONG WINAPI TwoD::Release() { return b->Release(); }
HRESULT WINAPI TwoD::Lock2D(BYTE **scan0, LONG *pitch)
{
    if (!scan0 || !pitch) return E_POINTER;
    return b->lock2d(LOCK_READWRITE, scan0, pitch, nullptr, nullptr);
}
HRESULT WINAPI TwoD::Unlock2D() { return b->unlock2d(); }
HRESULT WINAPI TwoD::GetScanline0AndPitch(BYTE **scan0, LONG *pitch)
{
    if (!scan0 || !pitch) return E_POINTER;
    tt::ScopedLock l(b->lock_);
    if (!b->locks_ || b->linear_) { *scan0 = nullptr; *pitch = 0; return HRESULT_ERROR_WAS_UNLOCKED; }
    *scan0 = (BYTE *)b->map_.pData; *pitch = (LONG)b->map_.RowPitch;
    return S_OK;
}
HRESULT WINAPI TwoD::GetContiguousLength(DWORD *len) { if (!len) return E_POINTER; *len = b->size(); return S_OK; }
HRESULT WINAPI TwoD::ContiguousCopyTo(BYTE *dst, DWORD len)
{
    if (!dst) return E_POINTER;
    if (len < b->size()) return E_INVALIDARG;
    BYTE *p = nullptr; LONG pitch = 0;
    HRESULT hr = b->lock2d(LOCK_READ, &p, &pitch, nullptr, nullptr);
    if (hr < 0) return hr;
    copy_rows(dst, b->row_bytes_, p, (UINT)pitch, b->row_bytes_, b->rows_);
    b->unlock2d();
    return S_OK;
}
HRESULT WINAPI TwoD::ContiguousCopyFrom(const BYTE *src, DWORD len)
{
    if (!src) return E_POINTER;
    if (len < b->size()) return E_INVALIDARG;
    BYTE *p = nullptr; LONG pitch = 0;
    HRESULT hr = b->lock2d(LOCK_WRITE, &p, &pitch, nullptr, nullptr);
    if (hr < 0) return hr;
    copy_rows(p, (UINT)pitch, src, b->row_bytes_, b->row_bytes_, b->rows_);
    b->unlock2d();
    return S_OK;
}
HRESULT WINAPI TwoD::Lock2DSize(DWORD flags, BYTE **scan0, LONG *pitch, BYTE **start, DWORD *len)
{
    if (!scan0 || !pitch || !start || !len) return E_POINTER;
    if (flags < LOCK_READ || flags > LOCK_READWRITE) return E_INVALIDARG;
    return b->lock2d(flags, scan0, pitch, start, len);
}
HRESULT WINAPI TwoD::Copy2DTo(IMF2DBuffer2_ *dst)
{
    if (!dst) return E_POINTER;
    BYTE *s = nullptr, *d = nullptr, *ds = nullptr; LONG sp = 0, dp = 0; DWORD dl = 0;
    HRESULT hr = b->lock2d(LOCK_READ, &s, &sp, nullptr, nullptr);
    if (hr < 0) return hr;
    hr = dst->Lock2DSize(LOCK_WRITE, &d, &dp, &ds, &dl);
    if (hr >= 0) {
        if ((DWORD)dp * b->rows_ <= dl && (UINT)dp >= b->row_bytes_) copy_rows(d, (UINT)dp, s, (UINT)sp, b->row_bytes_, b->rows_);
        else hr = E_INVALIDARG;
        dst->Unlock2D();
    }
    b->unlock2d();
    return hr;
}

HRESULT WINAPI DxgiIface::QueryInterface(const GUID &iid, void **out) { return b->QueryInterface(iid, out); }
ULONG WINAPI DxgiIface::AddRef() { return b->AddRef(); }
ULONG WINAPI DxgiIface::Release() { return b->Release(); }
HRESULT WINAPI DxgiIface::GetResource(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    return tt_d3d::unk(b->tex_)->QueryInterface(iid, out);
}
HRESULT WINAPI DxgiIface::GetSubresourceIndex(UINT *index) { if (!index) return E_POINTER; *index = b->sub_; return S_OK; }
HRESULT WINAPI DxgiIface::GetUnknown(const GUID &key, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    tt::ScopedLock l(b->lock_);
    for (auto &p : b->private_) if (p.first == key) return p.second->QueryInterface(iid, out);
    return MF_E_NOT_FOUND;
}
HRESULT WINAPI DxgiIface::SetUnknown(const GUID &key, tt::IUnknown *unk)
{
    tt::ScopedLock l(b->lock_);
    for (size_t i = 0; i < b->private_.size(); i++)
        if (b->private_[i].first == key) {
            if (unk) return HRESULT_ERROR_OBJECT_ALREADY_EXISTS;
            b->private_[i].second->Release();
            b->private_.erase(b->private_.begin() + i);
            return S_OK;
        }
    if (unk) { unk->AddRef(); b->private_.push_back({ key, unk }); }
    return S_OK;
}
}   /* namespace */

HRESULT tt_mf_create_dxgi_buffer(tt::IUnknown *surface, UINT sub, bool bottom_up, IMFMediaBuffer_ **out)
{
    (void)bottom_up;   /* Lock2D returns the top row first either way, as Windows */
    void *tex = nullptr;
    HRESULT hr = surface->QueryInterface(IID_ID3D11Texture2D, &tex);
    if (hr < 0) return hr;
    D3D11_TEXTURE2D_DESC_ d;
    tt_d3d::tex_desc(tex, &d);
    UINT levels = d.MipLevels ? d.MipLevels : 1, mip = sub % levels;
    UINT w = d.Width >> mip ? d.Width >> mip : 1, h = d.Height >> mip ? d.Height >> mip : 1;
    DxgiBuffer *b = new DxgiBuffer(tex, sub);
    if (!tt_mf_dxgi_layout(d.Format, w, h, &b->row_bytes_, &b->rows_)) { b->Release(); return MF_E_INVALIDMEDIATYPE; }
    *out = b;
    return S_OK;
}

HRESULT tt_mf_texture_pool_buffer(TtTexturePool *p, void *device, UINT w, UINT h, UINT format, UINT bind,
                                  const BYTE *data, UINT pitch, IMFMediaBuffer_ **out)
{
    *out = nullptr;
    D3D11_TEXTURE2D_DESC_ d = { w, h, 1, 1, format, 1, 0, D3D11_USAGE_DEFAULT_, bind, 0, 0 };
    void *tex = nullptr;
    {
        tt::ScopedLock l(p->lock);
        if (p->device != device || memcmp(&d, &p->desc, sizeof d)) { p->clear(); p->device = device; p->desc = d; }
        if (!p->idle.empty()) { tex = p->idle.back(); p->idle.pop_back(); }
    }
    if (!tex) { HRESULT hr = tt_d3d::create_tex2d(device, &d, &tex); if (hr < 0) return hr; }
    HRESULT hr = tt_mf_d3d11_write(tex, 0, data, pitch);
    if (hr < 0) { tt_d3d::unk(tex)->Release(); return hr; }
    DxgiBuffer *b = new DxgiBuffer(tex, 0);
    tt_mf_dxgi_layout(format, w, h, &b->row_bytes_, &b->rows_);
    b->cur_ = b->size();
    p->ref();
    b->pool_ = p;
    *out = b;
    return S_OK;
}

static WINAPI HRESULT tt_MFCreateDXGISurfaceBuffer(const GUID &iid, tt::IUnknown *surface, UINT sub, BOOL bottom_up, IMFMediaBuffer_ **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!(iid == IID_ID3D11Texture2D)) return E_INVALIDARG;   /* ID3D12Resource buffers: not yet */
    if (!surface) return E_POINTER;
    return tt_mf_create_dxgi_buffer(surface, sub, bottom_up != 0, out);
}

TT_EXPORTS("mfplat", mfplat_dxgi,
    TT_X(MFCreateDXGIDeviceManager), TT_X(MFLockDXGIDeviceManager), TT_X(MFUnlockDXGIDeviceManager), TT_X(MFCreateDXGISurfaceBuffer))
