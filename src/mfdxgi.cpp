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
#include "com.h"
#include "mf_attr.h"
#include "video_device_handles.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <memory>
#include <vector>
#include <new>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

using namespace tt_mfattr;

namespace {
using tt::StackGuid;

TT_GUID(IID_ID3D12CommandQueue_, 0x0ec870a6, 0x5d7e, 0x4c22, 0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed);
TT_GUID(IID_ID3D12CommandAllocator_, 0x6102dee4, 0xaf59, 0x4b09, 0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24);
TT_GUID(IID_ID3D12GraphicsCommandList_, 0x5b160d0f, 0xac1b, 0x4185, 0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55);
TT_GUID(IID_ID3D12Fence_, 0x0a753dcf, 0xc4d8, 0x4b91, 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76);

struct D3D12_HEAP_PROPERTIES_ { UINT Type, CPUPageProperty, MemoryPoolPreference, CreationNodeMask, VisibleNodeMask; };
struct D3D12_RESOURCE_DESC_ {
    UINT Dimension;
    alignas(8) uint64_t Alignment;
    alignas(8) uint64_t Width;
    UINT Height;
    uint16_t DepthOrArraySize, MipLevels;
    UINT Format, SampleCount, SampleQuality, Layout, Flags;
};
struct D3D12_RANGE_ { SIZE_T Begin, End; };
struct D3D12_SUBRESOURCE_FOOTPRINT_ { UINT Format, Width, Height, Depth, RowPitch; };
struct D3D12_PLACED_SUBRESOURCE_FOOTPRINT_ { alignas(8) uint64_t Offset; D3D12_SUBRESOURCE_FOOTPRINT_ Footprint; };
struct D3D12_TEXTURE_COPY_LOCATION_ {
    void *pResource;
    UINT Type;
    union {
        D3D12_PLACED_SUBRESOURCE_FOOTPRINT_ PlacedFootprint;
        UINT SubresourceIndex;
    };
};
struct D3D12_COMMAND_QUEUE_DESC_ { UINT Type; int Priority; UINT Flags; UINT NodeMask; };

static_assert(sizeof(D3D12_HEAP_PROPERTIES_) == 20 && sizeof(D3D12_RESOURCE_DESC_) == 56 &&
              sizeof(D3D12_PLACED_SUBRESOURCE_FOOTPRINT_) == 32 &&
              sizeof(D3D12_TEXTURE_COPY_LOCATION_) == (sizeof(void *) == 8 ? 48 : 40));

enum : int {
    D12R_GetDevice = 7, D12R_Map = 8, D12R_Unmap = 9, D12R_GetDesc = 10, D12R_GetHeapProperties = 14,
    D12D_CreateCommandQueue = 8, D12D_CreateCommandAllocator = 9, D12D_CreateCommandList = 12,
    D12D_CreateCommittedResource = 27, D12D_CreateFence = 36, D12D_GetCopyableFootprints = 38,
    D12Q_ExecuteCommandLists = 10, D12Q_Signal = 14,
    D12A_Reset = 8,
    D12L_Close = 9, D12L_Reset = 10, D12L_CopyTextureRegion = 16,
    D12F_GetCompletedValue = 8, D12F_SetEventOnCompletion = 9,
};

struct D3D12Staging {
    void *queue = nullptr;
    void *alloc = nullptr;
    void *list = nullptr;
    void *fence = nullptr;
    void *readback = nullptr;
    void *upload = nullptr;
    HANDLE ev = nullptr;
    uint64_t fence_val = 0;
    D3D12_PLACED_SUBRESOURCE_FOOTPRINT_ fp = {};
    uint64_t total_bytes = 0;
    BYTE *cpu_buf = nullptr;
    size_t cpu_cap = 0;

#define MFDXGI_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
    ~D3D12Staging()
    {
        if (HANDLE h = ev) {
            ev = nullptr;
            auto ch = (BOOL (WINAPI *)(HANDLE))MFDXGI_CACHED_API("kernel32", "CloseHandle");
            if (ch) ch(h);
        }
        free(cpu_buf);
        cpu_buf = nullptr;
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *s = static_cast<D3D12Staging *>(p);
        if (!s) return;
        if (HANDLE h = s->ev) {
            s->ev = nullptr;
            auto ch = (BOOL (WINAPI *)(HANDLE))MFDXGI_CACHED_API("kernel32", "CloseHandle");
            if (ch) ch(h);
        }
        if (BYTE *b = s->cpu_buf) {
            s->cpu_buf = nullptr;
            free(b);
        }
        if (!tt_unwind_ending && (s->readback || s->upload || s->list || s->alloc || s->fence || s->queue)) {
            tt::UnwindUndo retry(s, destroy);
            auto drop_one = [](void *&u) {
                if (void *q = u) {
                    u = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt::com_release_safe(tt_d3d::unk(q));
                }
            };
            drop_one(s->readback);
            drop_one(s->upload);
            drop_one(s->list);
            drop_one(s->alloc);
            drop_one(s->fence);
            drop_one(s->queue);
            retry.end();
        }
        delete s;
    }
};
}

/* ================================================================== the DXGI device manager */

static void unwind_d3d_release(void *p);

namespace {
class DeviceManager final : public tt::Com<DeviceManager, IMFDXGIDeviceManager_> {
    LONG own_refs_ = 1;
    VideoDeviceHandles h_{false};   /* locked per thread */
public:
    const UINT token;
    explicit DeviceManager(UINT t) : token(t) {}
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DeviceManager *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        self->h_.reset(nullptr);
        retry.end();
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        return qi(g, out, { &IID_IMFDXGIDeviceManager });
    }
    HRESULT WINAPI CloseDeviceHandle(HANDLE h) override { return h_.close(h); }
    HRESULT WINAPI GetVideoService(HANDLE h, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        tt::SelfPin<DeviceManager> self_pin(this);
        tt::IUnknown *d = nullptr;
        HRESULT hr = h_.device(h, &d);
        if (hr < 0) return hr;
        tt::UnwindUndo d_undo(d, unwind_d3d_release);
        void *res = nullptr;
        if (StackGuid sg(g); sg) { tt::AppCall app; hr = d->QueryInterface(sg, &res); }   /* ID3D11Device, ID3D11VideoDevice (DXVK), IDXGIDevice, ... */
        else hr = E_OUTOFMEMORY;
        d_undo.end();
        { tt::AppCall app; d->Release(); }
        if (hr < 0) return hr;
        return tt::com_publish_guest_owned(out, res);
    }
    HRESULT WINAPI LockDevice(HANDLE h, const GUID &iid, void **out, BOOL block) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        tt::SelfPin<DeviceManager> self_pin(this);
        void *res = nullptr;
        HRESULT hr = h_.lock(h, block, g, &res);
        if (hr < 0) return hr;
        if (!tt::com_poke_ptr_ms(out, res)) {
            (void)h_.unlock(h);
            if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP OpenDeviceHandle(HANDLE *h) override
    {
        if (!h || !tt::com_clear(h)) return E_POINTER;
        HANDLE hv = nullptr;
        HRESULT hr = h_.open(&hv);
        if (hr < 0) return hr;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(h), hv)) {
            (void)h_.close(hv);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI ResetDevice(tt::IUnknown *device, UINT t) override
    {
        if (!device || t != token) return E_INVALIDARG;
        if (!tt_probe_com_iface(device, 3, true)) return E_INVALIDARG;
        tt::SelfPin<DeviceManager> self_pin(this);
        tt::IUnknown *d = nullptr;
        HRESULT hr = E_OUTOFMEMORY;
        if (StackGuid sg(IID_ID3D11Device); sg) { tt::AppCall app; hr = device->QueryInterface(sg, (void **)&d); }
        if (hr < 0 || !d) {
            d = nullptr;
            if (StackGuid sg(IID_ID3D12Device); sg) { tt::AppCall app; hr = device->QueryInterface(sg, (void **)&d); }
            else hr = E_OUTOFMEMORY;
        }
        if (hr < 0 || !d) return E_INVALIDARG;
        h_.reset(d);
        return S_OK;
    }
    HRESULT WINAPI TestDevice(HANDLE h) override { return h_.test(h); }
    HRESULT WINAPI UnlockDevice(HANDLE h, BOOL) override
    {
        HRESULT hr = h_.unlock(h);   /* any thread may unlock, as on Windows */
        return hr == VideoDeviceHandles::E_HANDLE_INVALID ? E_FAIL : hr;
    }
};

UINT next_token;
pthread_mutex_t shared_lock = PTHREAD_MUTEX_INITIALIZER;
struct SharedMgrBox {
    LONG refs = 1;
    DeviceManager *p;
    explicit SharedMgrBox(DeviceManager *m) : p(m) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            DeviceManager *m = p;
            delete this;
            if (m && !tt_unwind_ending) m->Release();
        }
    }
};
/* Raw SharedMgrBox* so process exit never runs COM Release() from a global destructor. */
SharedMgrBox *shared_manager;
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

static TtTexturePool *g_tex_pool_retired = nullptr;
static WINAPI __attribute__((noinline, cold)) void tex_pool_drain_retired_slow(void);
static inline void tex_pool_drain_retired(void)
{
    if (__builtin_expect(__atomic_load_n(&g_tex_pool_retired, __ATOMIC_ACQUIRE) != nullptr, 0))
        tex_pool_drain_retired_slow();
}

static WINAPI TT_NOSP HRESULT tt_MFCreateDXGIDeviceManager(UINT *token, IMFDXGIDeviceManager_ **out)
{
    if (!token || !out || !tt_probe_write_obj(token) || !tt::com_clear(out)) return E_POINTER;
    tex_pool_drain_retired();
    DeviceManager *m = new (std::nothrow) DeviceManager(new_token());
    if (!m) return E_OUTOFMEMORY;
    UINT prev_tok = 0;
    bool have_prev = tt_probe_peek_copy(&prev_tok, token, sizeof(prev_tok));
    if (!tt::com_poke_u32_ms(token, m->token) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFDXGIDeviceManager_ *>(m))) {
        if (have_prev) (void)tt::com_poke_u32_ms(token, prev_tok);
        (void)tt::com_clear(out);
        m->Release();
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_MFUnlockDXGIDeviceManager(void);
static WINAPI HRESULT tt_MFLockDXGIDeviceManager(UINT *token, IMFDXGIDeviceManager_ **out)
{
    tex_pool_drain_retired();
    if ((token && !tt_probe_write_obj(token)) || !tt::com_clear(out)) return E_POINTER;
    SharedMgrBox *box = nullptr;
    {
        tt::SysvScopedLock l(shared_lock);
        if (shared_manager) {
            box = shared_manager;
            box->pin();
            shared_locks++;
        }
    }
    if (!box) {
        DeviceManager *fresh = new (std::nothrow) DeviceManager(new_token());
        if (!fresh) return E_OUTOFMEMORY;
        SharedMgrBox *nb = new (std::nothrow) SharedMgrBox(fresh);
        if (!nb) { fresh->Release(); return E_OUTOFMEMORY; }
        {
            tt::SysvScopedLock l(shared_lock);
            if (!shared_manager) {
                shared_manager = nb;
                nb = nullptr;
            }
            box = shared_manager;
            box->pin();
            shared_locks++;
        }
        if (nb) nb->unpin();
    }
    DeviceManager *m = box->p;
    m->AddRef();
    UINT tok = m->token;
    box->unpin();
    UINT prev_tok = 0;
    bool have_prev = token && tt_probe_peek_copy(&prev_tok, token, sizeof(prev_tok));
    if ((token && !tt::com_poke_u32_ms(token, tok)) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFDXGIDeviceManager_ *>(m))) {
        if (have_prev) (void)tt::com_poke_u32_ms(token, prev_tok);
        (void)tt::com_clear(out);
        m->Release();
        (void)tt_MFUnlockDXGIDeviceManager();
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_MFUnlockDXGIDeviceManager(void)
{
    tex_pool_drain_retired();
    SharedMgrBox *drop = nullptr;
    {
        tt::SysvScopedLock l(shared_lock);
        if (!shared_manager) return S_OK;
        if (!--shared_locks) {
            drop = shared_manager;
            shared_manager = nullptr;
        }
    }
    if (drop) drop->unpin();
    return S_OK;
}

/* ================================================================== DXGI surface buffers */

bool tt_mf_dxgi_layout(UINT format, UINT w, UINT h, UINT *row_bytes, UINT *rows)
{
    if (!w || !h) return false;
    uint64_t rb = 0, r = 0;
    switch (format) {
    case 1: case 2: case 3: case 4: /* R32G32B32A32_* */
        rb = (uint64_t)w * 16; r = h; break;
    case 9: case DXGI_R16G16B16A16_FLOAT_: case 11: case 12: case 13: case 14: /* R16G16B16A16_* */
    case 15: case 16: case 17: case 18: /* R32G32_* */
        rb = (uint64_t)w * 8; r = h; break;
    case DXGI_B8G8R8A8_UNORM_: case DXGI_B8G8R8X8_UNORM_: case DXGI_B8G8R8A8_TYPELESS_: case DXGI_B8G8R8A8_SRGB_:
    case DXGI_B8G8R8X8_TYPELESS_: case DXGI_B8G8R8X8_SRGB_: case DXGI_R8G8B8A8_TYPELESS_: case DXGI_R8G8B8A8_UNORM_:
    case DXGI_R8G8B8A8_SRGB_: case DXGI_R10G10B10A2_UNORM_: case DXGI_AYUV_:
    case 30: case 31: case 32: /* R8G8B8A8_UINT/SNORM/SINT */
    case 34: case 35: case 36: case 37: case 38: /* R16G16_* */
    case 39: case 40: case 41: case 42: case 43: /* R32_* */
        rb = (uint64_t)w * 4; r = h; break;
    case 48: case 49: case 50: case 51: case 52: /* R8G8_* */
    case 53: case 54: case 55: case 56: case 57: case 58: case 59: /* R16_* */
    case 85: case 86: case 115: /* B5G6R5, B5G5R5A1, B4G4R4A4 */
        rb = (uint64_t)w * 2; r = h; break;
    case 60: case 61: case 62: case 63: case 64: case 65: /* R8_*, A8_UNORM */
        rb = w; r = h; break;
    case DXGI_YUY2_: rb = (((uint64_t)w + 1) / 2) * 4; r = h; break;
    case DXGI_NV12_: rb = ((uint64_t)w + 1) & ~1ull; r = (uint64_t)h + ((uint64_t)h + 1) / 2; break;
    case DXGI_P010_: rb = (((uint64_t)w + 1) & ~1ull) * 2; r = (uint64_t)h + ((uint64_t)h + 1) / 2; break;
    default:
        return false;
    }
    if (!rb || !r || rb > 0xFFFFFFF0u || r > 0xFFFFFFF0u) return false;
    uint64_t total = rb * r;
    if (!total || total > 0xFFFFFFF0u) return false;
    *row_bytes = (UINT)rb;
    *rows = (UINT)r;
    return true;
}

static UINT mip_dim(UINT v, UINT mip) { return (mip < 32 && (v >> mip)) ? (v >> mip) : 1; }

static bool poke_rows(BYTE *dst, UINT dpitch, const BYTE *src, UINT spitch, UINT row_bytes, UINT rows)
{
    if (dpitch == spitch && spitch == row_bytes) return tt_poke_copy(dst, src, (size_t)row_bytes * rows);
    for (UINT y = 0; y < rows; y++)
        if (!tt_poke_copy(dst + (size_t)y * dpitch, src + (size_t)y * spitch, row_bytes)) return false;
    return true;
}

static void unwind_d3d_release(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(tt_d3d::unk(p)); }
static void unwind_km_release_sync(void *p) { if (p && !tt_unwind_ending) tt_d3d::km_release(p, 0); }

/* DXVK's ID3D11DeviceContext::Flush() is asynchronous (enqueues onto dxvk-cs without waiting for
 * Vulkan submission/completion), and non-keyed-mutex MISC_SHARED textures have no cross-VkDevice
 * Vulkan semaphore. We pool a reusable D3D11_QUERY_EVENT per texture slot and defer the GetData()
 * wait until cross-device handoff (IMFDXGIBuffer::GetResource), avoiding per-frame query churn
 * and CPU-GPU stalls on the decode/upload thread. */
static void wait_event_query(void *ctx, void *q)
{
    if (!ctx || !q) return;
    BOOL done = FALSE;
    if (tt_d3d::get_data(ctx, q, &done, sizeof done, 0) != S_FALSE) return;
    struct timespec ts_now = {};
    clock_gettime(CLOCK_MONOTONIC, &ts_now);
    uint64_t deadline = (uint64_t)ts_now.tv_sec * 1000000000ULL + (uint64_t)ts_now.tv_nsec + 2000000000ULL;
    for (int spin = 0; tt_d3d::get_data(ctx, q, &done, sizeof done, 0) == S_FALSE; spin++) {
        clock_gettime(CLOCK_MONOTONIC, &ts_now);
        uint64_t now = (uint64_t)ts_now.tv_sec * 1000000000ULL + (uint64_t)ts_now.tv_nsec;
        if (now >= deadline) break;
        if (spin < 16) sched_yield();
        else { struct timespec sl = { 0, 100000 }; nanosleep(&sl, nullptr); }
    }
}

/* Returns true iff a deferred D3D11_QUERY_EVENT was ended+flushed into *cached_query without blocking. */
static bool sync_shared_write_ex(void *dev, void *ctx, UINT misc, void **cached_query, bool defer_wait)
{
    if (!ctx || !tt_d3d::is_shared_misc(misc)) return false;
    if (!(misc & D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX_) &&
        dev && tt_probe_com_slots(dev, { 24 }) && tt_probe_com_slots(ctx, { 28, 29, 111 })) {
        void *q = cached_query ? *cached_query : nullptr;
        bool own_q = false, created = false;
        if (!q) {
            D3D11_QUERY_DESC_ qd = { 0 /* D3D11_QUERY_EVENT */, 0 };
            if (tt_d3d::create_query(dev, &qd, &q) >= 0 && q) {
                created = true;
                if (cached_query) *cached_query = q;
                else own_q = true;
            }
        }
        if (q) {
            tt::UnwindUndo q_undo(created ? q : nullptr, unwind_d3d_release);
            tt_d3d::end_query(ctx, q);
            tt_d3d::flush(ctx);
            if (defer_wait && !own_q) {
                q_undo.end();
                return true;
            }
            wait_event_query(ctx, q);
            q_undo.end();
            if (own_q) tt_d3d::release(q);
            return false;
        }
    }
    if (tt_probe_com_slots(ctx, { 111 })) tt_d3d::flush(ctx);
    return false;
}

static HRESULT d3d11_write_ex(void *tex, UINT sub, const BYTE *data, UINT pitch,
                              void **cached_query, bool defer_wait, bool *sync_pending_out)
{
    if (sync_pending_out) *sync_pending_out = false;
    if (!tex) return E_INVALIDARG;
    D3D11_TEXTURE2D_DESC_ d = {};
    tt_d3d::tex_desc(tex, &d);
    if (!d.Width || !d.Height) return E_INVALIDARG;
    UINT mip = d.MipLevels ? sub % d.MipLevels : 0;
    UINT w = mip_dim(d.Width, mip), h = mip_dim(d.Height, mip), row, rows;
    if (!tt_mf_dxgi_layout(d.Format, w, h, &row, &rows) || d.SampleCount > 1 || pitch < row || (uint64_t)pitch * rows > 0xFFFFFFFFu)
        return E_INVALIDARG;
    void *dev = tt_d3d::device_of(tex);
    if (!dev) return E_FAIL;
    tt::UnwindUndo dev_undo(dev, unwind_d3d_release);
    void *ctx = tt_d3d::immediate_context(dev);
    if (!ctx) { dev_undo.end(); tt_d3d::release(dev); return E_FAIL; }
    tt::UnwindUndo ctx_undo(ctx, unwind_d3d_release);
    HRESULT hr = S_OK;
    if (d.Usage == D3D11_USAGE_DEFAULT_) tt_d3d::update(ctx, tex, sub, nullptr, data, pitch, pitch * rows);
    else if (d.Usage == D3D11_USAGE_DYNAMIC_ || d.Usage == D3D11_USAGE_STAGING_) {
        D3D11_MAPPED_SUBRESOURCE_ m = {};
        hr = tt_d3d::map(ctx, tex, sub, d.Usage == D3D11_USAGE_DYNAMIC_ ? D3D11_MAP_WRITE_DISCARD_ : D3D11_MAP_WRITE_, &m);
        if (hr >= 0) {
            uint64_t span = (uint64_t)m.RowPitch * (rows - 1) + row;
            if (!m.pData || m.RowPitch < row || (uint64_t)m.RowPitch * rows > 0xFFFFFFFFu ||
                !tt_mem_writable(m.pData, (size_t)span) ||
                !poke_rows((BYTE *)m.pData, m.RowPitch, data, pitch, row, rows))
                hr = E_FAIL;
            tt_d3d::unmap(ctx, tex, sub);
        }
    } else hr = E_INVALIDARG;   /* immutable */
    if (hr >= 0) {
        bool pending = sync_shared_write_ex(dev, ctx, d.MiscFlags, cached_query, defer_wait);
        if (sync_pending_out) *sync_pending_out = pending;
    }
    ctx_undo.end();
    tt_d3d::release(ctx);
    dev_undo.end();
    tt_d3d::release(dev);
    return hr;
}

HRESULT tt_mf_d3d11_write(void *tex, UINT sub, const BYTE *data, UINT pitch)
{
    return d3d11_write_ex(tex, sub, data, pitch, nullptr, false, nullptr);
}

struct TtTexturePool {
    struct Slot { void *tex; void *query; };
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    LONG refs = 1;
    bool owner_gone = false;
    std::vector<Slot> idle;     /* FIFO reusable { ID3D11Texture2D, optional D3D11_QUERY_EVENT } */
    void *device = nullptr;     /* the device the idle textures belong to (not a reference) */
    D3D11_TEXTURE2D_DESC_ desc = {};
    TtTexturePool *retired_next = nullptr;
    void ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    static void destroy_self(void *p)
    {
        auto *self = static_cast<TtTexturePool *>(p);
        if (!self) return;
        if (!tt_unwind_ending && !self->idle.empty()) {
            tt::UnwindUndo retry(self, destroy_self);
            while (!self->idle.empty()) {
                Slot s = self->idle.back();
                self->idle.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (s.query) tt::com_release_safe(tt_d3d::unk(s.query));
                if (s.tex) tt::com_release_safe(tt_d3d::unk(s.tex));
            }
            retry.end();
        } else {
            self->idle.clear();
        }
        delete self;
    }
    void unref() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) destroy_self(this); }
    ~TtTexturePool() { pthread_mutex_destroy(&lock); }
    /* a texture (and its reusable sync query) comes back from a released buffer; one of an earlier device
     * (the application reset the manager's device) or description is dropped */
    void give_back(void *t, void *q)
    {
        tt::UnwindUndo pool_undo(this, [](void *p) { static_cast<TtTexturePool *>(p)->unref(); });
        tt::UnwindUndo tex_undo(t, unwind_d3d_release);
        tt::UnwindUndo q_undo(q, unwind_d3d_release);
        void *dev = tt_d3d::device_of(t);
        tt::UnwindUndo dev_undo(dev, unwind_d3d_release);
        D3D11_TEXTURE2D_DESC_ d = {};
        tt_d3d::tex_desc(t, &d);
        {
            tt::SysvScopedLock l(lock);
            if (!owner_gone && idle.size() < 8 && dev == device && !memcmp(&d, &desc, sizeof d) &&
                tt::try_vec_grow(idle, idle.size() + 1u)) {
                idle.push_back({ t, q });
                q_undo.end();
                tex_undo.end();
                q = nullptr;
                t = nullptr;
            }
        }
        dev_undo.end();
        tt::com_release_safe(tt_d3d::unk(dev));
        q_undo.end();
        tt::com_release_safe(tt_d3d::unk(q));
        tex_undo.end();
        tt::com_release_safe(tt_d3d::unk(t));
        pool_undo.end();
        unref();
    }
};
static void tex_pool_push_retired(TtTexturePool *head, TtTexturePool *tail)
{
    TtTexturePool *cur = __atomic_load_n(&g_tex_pool_retired, __ATOMIC_RELAXED);
    do { tail->retired_next = cur; }
    while (!__atomic_compare_exchange_n(&g_tex_pool_retired, &cur, head, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void tex_pool_repush(void *p)
{
    auto *head = static_cast<TtTexturePool *>(p);
    if (!head) return;
    TtTexturePool *tail = head;
    while (tail->retired_next) tail = tail->retired_next;
    tex_pool_push_retired(head, tail);
}
static WINAPI __attribute__((noinline, cold)) void tex_pool_drain_retired_slow(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_tex_pool_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo rest_u(nullptr, tex_pool_repush, /*at_end=*/true);
    TtTexturePool *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_tex_pool_retired, (TtTexturePool *)nullptr, __ATOMIC_ACQ_REL);
        rest_u.held(list);
    }
    while (list) {
        TtTexturePool *q = list;
        {
            tt::NoStop ns;
            list = q->retired_next;
            q->retired_next = nullptr;
            rest_u.held(list);
        }
        TtTexturePool::destroy_self(q);
    }
    rest_u.end();
}
void tt_mf_texture_pool_drain_retired(void) { tex_pool_drain_retired(); }
TtTexturePool *tt_mf_texture_pool_create(void) { return new (std::nothrow) TtTexturePool; }
void tt_mf_texture_pool_pin(TtTexturePool *p) { if (p) p->ref(); }
void tt_mf_texture_pool_unpin(TtTexturePool *p) { if (p) p->unref(); tex_pool_drain_retired(); }
bool tt_mf_texture_pool_unpin_nostop(TtTexturePool *p)
{
    if (!p) return false;
    LONG r = __atomic_load_n(&p->refs, __ATOMIC_RELAXED);
    while (r > 1 && !__atomic_compare_exchange_n(&p->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
    if (r > 1) return false;
    tex_pool_push_retired(p, p);
    return true;
}
void tt_mf_texture_pool_unpin_at_end(void *p)
{
    if (!p) return;
    if (tt_mf_texture_pool_unpin_nostop(static_cast<TtTexturePool *>(p)) && !tt_unwind_ending)
        tt_mf_texture_pool_drain_retired();
}
static void drain_pool_slots_heap(void *p)
{
    auto *v = static_cast<std::vector<TtTexturePool::Slot> *>(p);
    if (!v || tt_unwind_ending) return;
    if (!v->empty()) {
        tt::UnwindUndo retry(v, drain_pool_slots_heap);
        while (!v->empty()) {
            TtTexturePool::Slot s = v->back();
            v->pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (s.query) tt::com_release_safe(tt_d3d::unk(s.query));
            if (s.tex) tt::com_release_safe(tt_d3d::unk(s.tex));
        }
        retry.end();
    }
    delete v;
}
static void drain_pool_slots(std::vector<TtTexturePool::Slot> &src)
{
    if (src.empty()) return;
    if (auto *v = new (std::nothrow) std::vector<TtTexturePool::Slot>(std::move(src))) {
        drain_pool_slots_heap(v);
        return;
    }
    while (!src.empty()) {
        TtTexturePool::Slot s = src.back();
        src.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (!tt_unwind_ending) {
            if (s.query) tt::com_release_safe(tt_d3d::unk(s.query));
            if (s.tex) tt::com_release_safe(tt_d3d::unk(s.tex));
        }
    }
    std::vector<TtTexturePool::Slot>().swap(src);
}

void tt_mf_texture_pool_release(TtTexturePool *p)
{
    if (!p) return;
    tt::UnwindUndo pool_undo(p, [](void *q) { static_cast<TtTexturePool *>(q)->unref(); });
    std::vector<TtTexturePool::Slot> drop;
    {
        tt::SysvScopedLock l(p->lock);
        p->owner_gone = true;
        drop.swap(p->idle);
    }
    drain_pool_slots(drop);
    pool_undo.end();
    p->unref();
    tex_pool_drain_retired();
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
    HRESULT WINAPI IsContiguousFormat(BOOL *contiguous) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(contiguous), (uint32_t)FALSE) ? S_OK : E_POINTER; }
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
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t map_cv_ = PTHREAD_COND_INITIALIZER;
    bool mapping_ = false;           /* map()/unmap() running off-lock; locks_ == 0 and linear_ptr_ == nullptr while true */
    bool map_pinned_ = false;
    pthread_t map_owner_ = 0;
    TwoD twod_{ this };
    DxgiIface dxgi_{ this };
    void *tex_;                 /* ID3D11Texture2D (a reference) */
    UINT sub_;
    UINT row_bytes_ = 0, rows_ = 0;
    bool planar_ = false;
    bool d3d12_ = false;
    DWORD cur_ = 0;
    TtTexturePool *pool_ = nullptr;
    void *sync_query_ = nullptr;     /* reusable D3D11_QUERY_EVENT for non-keyed-mutex MISC_SHARED writes */
    bool sync_pending_ = false;      /* true when sync_query_ was ended+flushed and awaits lazy wait */
    bool syncing_ = false;           /* flush_pending_sync() running off-lock */
    void *staging_ = nullptr;
    D3D12Staging *d3d12_stg_ = nullptr;
    D3D11_MAPPED_SUBRESOURCE_ map_ = {};
    BYTE *linear_buf_ = nullptr;     /* reused contiguous scratch when staging RowPitch > row_bytes_ */
    size_t linear_cap_ = 0;
    BYTE *linear_ptr_ = nullptr;     /* non-null while locked via Lock(): direct staging map or linear_buf_ */
    bool linear_direct_ = false;
    bool direct_tex_ = false;        /* true while tex_ itself (already D3D11_USAGE_STAGING) is mapped directly */
    unsigned locks_ = 0;             /* Lock() or Lock2D*() count */
    DWORD lock_flags_ = 0;
    std::vector<std::pair<GUID, tt::ComBox<tt::IUnknown>>> private_;

    bool map_owned_by_self(pthread_t self_tid) const
    {
        return map_pinned_ ? (tt_pin_count(&map_cv_) != 0) : pthread_equal(map_owner_, self_tid);
    }
    static void finish_map_host_unwind(void *p)
    {
        DxgiBuffer *self = (DxgiBuffer *)p;
        if (!self) return;
        tt_mutex_lock_plain(&self->lock_);
        if (self->map_pinned_) { tt_pin_drop(&self->map_cv_); self->map_pinned_ = false; }
        self->mapping_ = false;
        self->map_owner_ = 0;
        pthread_cond_broadcast(&self->map_cv_);
        tt_mutex_unlock_plain(&self->lock_);
    }
    static void release_map_unwind(void *p)
    {
        if (p && !tt_unwind_ending) static_cast<DxgiBuffer *>(p)->Release();
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DxgiBuffer *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->locks_ || self->d3d12_stg_ || self->staging_ || !self->private_.empty() || self->pool_ || self->tex_ || self->sync_query_) {
            tt::UnwindUndo retry(self, destroy);
            if (self->locks_) {
                self->locks_ = 0;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                self->unmap(0);   /* destroyed while locked (Lock or Lock2D): the staging copy stays mapped otherwise */
            }
            if (D3D12Staging *s = self->d3d12_stg_) {
                self->d3d12_stg_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                D3D12Staging::destroy(s);
            }
            if (void *st = self->staging_) {
                self->staging_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(tt_d3d::unk(st));
            }
            while (!self->private_.empty()) {
                auto *n = self->private_.back().second.detach();
                self->private_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            TtTexturePool *pl = self->pool_;
            void *tx = self->tex_;
            void *sq = self->sync_query_;
            self->pool_ = nullptr;
            self->tex_ = nullptr;
            self->sync_query_ = nullptr;
            self->sync_pending_ = false;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (pl) pl->give_back(tx, sq);
            else {
                if (sq) tt::com_release_safe(tt_d3d::unk(sq));
                if (tx) tt::com_release_safe(tt_d3d::unk(tx));
            }
            retry.end();
        }
        delete self;
        tex_pool_drain_retired();
    }
    static WINAPI __attribute__((noinline, cold)) void destroy_ms(void *p) { destroy(p); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        tex_pool_drain_retired();
        return (ULONG)r;
    }
    DxgiBuffer(void *tex, UINT sub) : tex_(tex), sub_(sub) {}
    ~DxgiBuffer()
    {
        free(linear_buf_);
        linear_buf_ = nullptr;
        pthread_cond_destroy(&map_cv_);
        pthread_mutex_destroy(&lock_);
    }
    DWORD size() const { return row_bytes_ * rows_; }
    HRESULT d3d12_exec_copy(D3D12Staging *st, bool to_gpu)
    {
        if (!st || !st->queue || !st->alloc || !st->list || !st->fence) return E_FAIL;
        HRESULT hr = tt_d3d::call<HRESULT>(st->alloc, D12A_Reset);
        if (hr < 0) return hr;
        hr = tt_d3d::call<HRESULT>(st->list, D12L_Reset, st->alloc, (void *)nullptr);
        if (hr < 0) return hr;

        D3D12_TEXTURE_COPY_LOCATION_ tex_loc = {};
        tex_loc.pResource = tex_;
        tex_loc.Type = 0; /* D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX */
        tex_loc.SubresourceIndex = sub_;

        D3D12_TEXTURE_COPY_LOCATION_ buf_loc = {};
        buf_loc.pResource = to_gpu ? st->upload : st->readback;
        buf_loc.Type = 1; /* D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT */
        buf_loc.PlacedFootprint = st->fp;

        if (to_gpu) {
            tt_d3d::call<void>(st->list, D12L_CopyTextureRegion, &tex_loc, (UINT)0, (UINT)0, (UINT)0, &buf_loc, (const void *)nullptr);
        } else {
            tt_d3d::call<void>(st->list, D12L_CopyTextureRegion, &buf_loc, (UINT)0, (UINT)0, (UINT)0, &tex_loc, (const void *)nullptr);
        }
        hr = tt_d3d::call<HRESULT>(st->list, D12L_Close);
        if (hr < 0) return hr;

        void *lists[1] = { st->list };
        tt_d3d::call<void>(st->queue, D12Q_ExecuteCommandLists, (UINT)1, lists);
        st->fence_val++;
        hr = tt_d3d::call<HRESULT>(st->queue, D12Q_Signal, st->fence, st->fence_val);
        if (hr < 0) return hr;

        uint64_t done = tt_d3d::call<uint64_t>(st->fence, D12F_GetCompletedValue);
        if (done < st->fence_val) {
            hr = tt_d3d::call<HRESULT>(st->fence, D12F_SetEventOnCompletion, st->fence_val, st->ev);
            if (hr < 0) return hr;
            auto wfso = (DWORD (WINAPI *)(HANDLE, DWORD))MFDXGI_CACHED_API("kernel32", "WaitForSingleObject");
            if (!wfso || !st->ev) return E_FAIL;
            DWORD wr = 0;
            {
                tt::AppCall app;
                wr = wfso(st->ev, 5000);
            }
            if (wr != 0) return E_FAIL;
            if (tt_d3d::call<uint64_t>(st->fence, D12F_GetCompletedValue) < st->fence_val) return E_FAIL;
        }
        return S_OK;
    }
    HRESULT ensure_d3d12_staging(void *dev, const D3D12_RESOURCE_DESC_ &desc)
    {
        if (d3d12_stg_) return S_OK;
        if (!tt_probe_com_slots(dev, { D12D_CreateCommandQueue, D12D_CreateCommandAllocator, D12D_CreateCommandList,
                                       D12D_CreateCommittedResource, D12D_CreateFence, D12D_GetCopyableFootprints }))
            return E_FAIL;

        D3D12_PLACED_SUBRESOURCE_FOOTPRINT_ fp = {};
        UINT num_rows = 0;
        uint64_t row_sz = 0, total = 0;
        tt_d3d::call<void>(dev, D12D_GetCopyableFootprints, &desc, sub_, (UINT)1, (uint64_t)0, &fp, &num_rows, &row_sz, &total);
        uint64_t min_total = (uint64_t)(rows_ - 1) * fp.Footprint.RowPitch + row_bytes_;
        if (fp.Footprint.RowPitch < row_bytes_ || fp.Footprint.RowPitch > 0x7FFFFFFFu ||
            (uint64_t)fp.Footprint.RowPitch * rows_ > 0xFFFFFFFFu || total < min_total || total > SIZE_MAX) {
            UINT pitch = (row_bytes_ + 255u) & ~255u;
            if (pitch < row_bytes_ || pitch > 0x7FFFFFFFu || (uint64_t)pitch * rows_ > 0xFFFFFFFFu) return E_FAIL;
            UINT levels = desc.MipLevels ? desc.MipLevels : 1u, mip = sub_ % levels;
            fp = {};
            fp.Footprint.Format = desc.Format;
            fp.Footprint.Width = mip_dim((UINT)desc.Width, mip);
            fp.Footprint.Height = mip_dim(desc.Height, mip);
            fp.Footprint.Depth = 1;
            fp.Footprint.RowPitch = pitch;
            total = (uint64_t)(rows_ - 1) * pitch + row_bytes_;
        }
        uint64_t full_span = (uint64_t)fp.Footprint.RowPitch * rows_;
        uint64_t cpu_sz = total > full_span ? total : full_span;
        if (!total || cpu_sz > SIZE_MAX) return E_OUTOFMEMORY;

        auto *st = new (std::nothrow) D3D12Staging();
        if (!st) return E_OUTOFMEMORY;
        tt::CallRefs srefs;
        srefs.hold(st, D3D12Staging::destroy);
        st->fp = fp;
        st->total_bytes = total;
        st->cpu_buf = (BYTE *)calloc(1, (size_t)cpu_sz);
        if (!st->cpu_buf) return E_OUTOFMEMORY;
        st->cpu_cap = (size_t)cpu_sz;

        D3D12_COMMAND_QUEUE_DESC_ qd = { 0 /* DIRECT */, 0, 0, 0 };
        StackGuid g_q(IID_ID3D12CommandQueue_), g_a(IID_ID3D12CommandAllocator_),
                  g_l(IID_ID3D12GraphicsCommandList_), g_f(IID_ID3D12Fence_), g_r(IID_ID3D12Resource);
        if (!g_q || !g_a || !g_l || !g_f || !g_r) return E_OUTOFMEMORY;
        void *tmp = nullptr;
        HRESULT hr = tt_d3d::call<HRESULT>(dev, D12D_CreateCommandQueue, &qd, g_q.ptr(), &tmp);
        if (hr < 0 || !tmp) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_slots(tmp, { D12Q_ExecuteCommandLists, D12Q_Signal })) { tt::com_release_safe(tt_d3d::unk(tmp)); return E_FAIL; }
        st->queue = tmp;

        tmp = nullptr;
        hr = tt_d3d::call<HRESULT>(dev, D12D_CreateCommandAllocator, (UINT)0, g_a.ptr(), &tmp);
        if (hr < 0 || !tmp) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_slots(tmp, { D12A_Reset })) { tt::com_release_safe(tt_d3d::unk(tmp)); return E_FAIL; }
        st->alloc = tmp;

        tmp = nullptr;
        hr = tt_d3d::call<HRESULT>(dev, D12D_CreateCommandList, (UINT)0, (UINT)0, st->alloc, (void *)nullptr, g_l.ptr(), &tmp);
        if (hr < 0 || !tmp) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_slots(tmp, { D12L_Close, D12L_Reset, D12L_CopyTextureRegion })) { tt::com_release_safe(tt_d3d::unk(tmp)); return E_FAIL; }
        st->list = tmp;
        tt_d3d::call<HRESULT>(st->list, D12L_Close);

        tmp = nullptr;
        hr = tt_d3d::call<HRESULT>(dev, D12D_CreateFence, (uint64_t)0, (UINT)0, g_f.ptr(), &tmp);
        if (hr < 0 || !tmp) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_slots(tmp, { D12F_GetCompletedValue, D12F_SetEventOnCompletion })) { tt::com_release_safe(tt_d3d::unk(tmp)); return E_FAIL; }
        st->fence = tmp;

        auto ce = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))MFDXGI_CACHED_API("kernel32", "CreateEventW");
        st->ev = ce ? ce(nullptr, FALSE, FALSE, nullptr) : nullptr;
        if (!st->ev) return E_OUTOFMEMORY;

        D3D12_RESOURCE_DESC_ bd = {};
        bd.Dimension = 1; /* D3D12_RESOURCE_DIMENSION_BUFFER */
        bd.Width = total;
        bd.Height = 1;
        bd.DepthOrArraySize = 1;
        bd.MipLevels = 1;
        bd.SampleCount = 1;
        bd.Layout = 1; /* D3D12_TEXTURE_LAYOUT_ROW_MAJOR */

        tmp = nullptr;
        D3D12_HEAP_PROPERTIES_ hp_rb = { 3 /* READBACK */, 0, 0, 0, 0 };
        hr = tt_d3d::call<HRESULT>(dev, D12D_CreateCommittedResource, &hp_rb, (UINT)0, &bd, (UINT)0x400 /* COPY_DEST */, (const void *)nullptr, g_r.ptr(), &tmp);
        if (hr < 0 || !tmp) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_slots(tmp, { D12R_Map, D12R_Unmap })) { tt::com_release_safe(tt_d3d::unk(tmp)); return E_FAIL; }
        st->readback = tmp;

        tmp = nullptr;
        D3D12_HEAP_PROPERTIES_ hp_up = { 2 /* UPLOAD */, 0, 0, 0, 0 };
        hr = tt_d3d::call<HRESULT>(dev, D12D_CreateCommittedResource, &hp_up, (UINT)0, &bd, (UINT)0xAC3 /* GENERIC_READ */, (const void *)nullptr, g_r.ptr(), &tmp);
        if (hr < 0 || !tmp) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_slots(tmp, { D12R_Map, D12R_Unmap })) { tt::com_release_safe(tt_d3d::unk(tmp)); return E_FAIL; }
        st->upload = tmp;

        srefs.give(st);
        d3d12_stg_ = st;
        return S_OK;
    }
    HRESULT map_d3d12(DWORD flags)
    {
        if (!tex_ || !tt_probe_com_slots(tex_, { D12R_GetDesc })) return E_FAIL;
        D3D12_RESOURCE_DESC_ desc = {};
        tt_d3d::call<D3D12_RESOURCE_DESC_ *>(tex_, D12R_GetDesc, &desc);

        D3D12_HEAP_PROPERTIES_ hp = {};
        UINT hf = 0;
        bool have_hp = tt_probe_com_slots(tex_, { D12R_GetHeapProperties }) &&
                       tt_d3d::call<HRESULT>(tex_, D12R_GetHeapProperties, &hp, &hf) >= 0;
        bool cpu_heap = have_hp && (hp.Type == 2 /* UPLOAD */ || hp.Type == 3 /* READBACK */ ||
                                    (hp.Type == 4 /* CUSTOM */ && hp.CPUPageProperty >= 2));

        if (cpu_heap && tt_probe_com_slots(tex_, { D12R_Map, D12R_Unmap })) {
            D3D12_RANGE_ empty_r = { 0, 0 };
            void *ptr = nullptr;
            HRESULT hr = tt_d3d::call<HRESULT>(tex_, D12R_Map, sub_, (flags & LOCK_READ) ? (const D3D12_RANGE_ *)nullptr : &empty_r, &ptr);
            if (hr >= 0 && ptr) {
                map_.pData = ptr;
                map_.RowPitch = row_bytes_;
                map_.DepthPitch = row_bytes_ * rows_;
                direct_tex_ = true;
                return S_OK;
            }
        }

        if (!tt_probe_com_slots(tex_, { D12R_GetDevice })) return E_FAIL;
        void *dev = nullptr;
        StackGuid g_dev(IID_ID3D12Device);
        if (!g_dev) return E_OUTOFMEMORY;
        HRESULT hr = tt_d3d::call<HRESULT>(tex_, D12R_GetDevice, g_dev.ptr(), &dev);
        if (hr < 0 || !dev) return hr < 0 ? hr : E_FAIL;
        tt::UnwindUndo dev_undo(dev, unwind_d3d_release);
        hr = ensure_d3d12_staging(dev, desc);
        dev_undo.end();
        tt_d3d::release(dev);
        if (hr < 0) return hr;

        D3D12Staging *st = d3d12_stg_;
        if (flags & LOCK_READ) {
            hr = d3d12_exec_copy(st, false);
            if (hr < 0) return hr;
            void *rp = nullptr;
            hr = tt_d3d::call<HRESULT>(st->readback, D12R_Map, (UINT)0, (const D3D12_RANGE_ *)nullptr, &rp);
            if (hr < 0 || !rp) return hr < 0 ? hr : E_FAIL;
            bool rd_ok = tt_peek_copy(st->cpu_buf, rp, (size_t)st->total_bytes);
            D3D12_RANGE_ empty_w = { 0, 0 };
            tt_d3d::call<void>(st->readback, D12R_Unmap, (UINT)0, &empty_w);
            if (!rd_ok) return E_FAIL;
        }
        map_.pData = st->cpu_buf;
        map_.RowPitch = st->fp.Footprint.RowPitch;
        map_.DepthPitch = (UINT)st->total_bytes;
        direct_tex_ = false;
        return S_OK;
    }
    void unmap_d3d12(DWORD flags)
    {
        bool was_direct = direct_tex_;
        direct_tex_ = false;
        memset(&map_, 0, sizeof map_);
        if (was_direct) {
            if (tex_ && tt_probe_com_slots(tex_, { D12R_Unmap })) {
                D3D12_RANGE_ empty_w = { 0, 0 };
                tt_d3d::call<void>(tex_, D12R_Unmap, sub_, (flags & LOCK_WRITE) ? (const D3D12_RANGE_ *)nullptr : &empty_w);
            }
            return;
        }
        D3D12Staging *st = d3d12_stg_;
        if (!st || !(flags & LOCK_WRITE) || !st->upload || !st->cpu_buf) return;
        D3D12_RANGE_ empty_r = { 0, 0 };
        void *up = nullptr;
        HRESULT hr = tt_d3d::call<HRESULT>(st->upload, D12R_Map, (UINT)0, &empty_r, &up);
        if (hr < 0 || !up) return;
        (void)tt_poke_copy(up, st->cpu_buf, (size_t)st->total_bytes);
        tt_d3d::call<void>(st->upload, D12R_Unmap, (UINT)0, (const D3D12_RANGE_ *)nullptr);
        d3d12_exec_copy(st, true);
    }
    HRESULT map(DWORD flags)
    {
        if (d3d12_) return map_d3d12(flags);
        if (!tex_) return E_FAIL;
        void *dev = tt_d3d::device_of(tex_);
        if (!dev) return E_FAIL;
        tt::UnwindUndo dev_undo(dev, unwind_d3d_release);
        HRESULT hr = S_OK;
        D3D11_TEXTURE2D_DESC_ d = {};
        tt_d3d::tex_desc(tex_, &d);
        UINT need_cpu = ((flags & LOCK_READ) ? D3D11_CPU_ACCESS_READ_ : 0u) |
                        ((flags & LOCK_WRITE) ? D3D11_CPU_ACCESS_WRITE_ : 0u);
        bool can_direct = d.Usage == D3D11_USAGE_STAGING_ && (d.CPUAccessFlags & need_cpu) == need_cpu;
        if (!can_direct && !staging_) {
            UINT mip = d.MipLevels ? sub_ % d.MipLevels : 0;
            d.Width = mip_dim(d.Width, mip); d.Height = mip_dim(d.Height, mip);
            d.MipLevels = 1; d.ArraySize = 1; d.Usage = D3D11_USAGE_STAGING_; d.BindFlags = 0; d.MiscFlags = 0;
            d.CPUAccessFlags = D3D11_CPU_ACCESS_READ_ | D3D11_CPU_ACCESS_WRITE_;
            void *stg = nullptr;
            hr = tt_d3d::create_tex2d(dev, &d, &stg);
            if (hr >= 0 && stg) staging_ = stg;
            else if (hr >= 0) hr = E_FAIL;
        }
        if (hr >= 0) {
            void *ctx = tt_d3d::immediate_context(dev);
            if (!ctx) {
                hr = E_FAIL;
            } else {
                tt::UnwindUndo ctx_undo(ctx, unwind_d3d_release);
                UINT mode = flags == LOCK_READ ? D3D11_MAP_READ_ : flags == LOCK_WRITE ? D3D11_MAP_WRITE_ : D3D11_MAP_READ_WRITE_;
                if (can_direct) {
                    hr = tt_d3d::map(ctx, tex_, sub_, mode, &map_);
                    if (hr >= 0) direct_tex_ = true;
                } else {
                    if (flags & LOCK_READ) tt_d3d::copy_region(ctx, staging_, 0, tex_, sub_);
                    hr = tt_d3d::map(ctx, staging_, 0, mode, &map_);
                    if (hr >= 0) direct_tex_ = false;
                }
                ctx_undo.end();
                tt_d3d::release(ctx);
            }
        }
        dev_undo.end();
        tt_d3d::release(dev);
        return hr;
    }
    void unmap(DWORD flags)
    {
        if (d3d12_) { unmap_d3d12(flags); return; }
        bool was_direct = direct_tex_;
        direct_tex_ = false;
        memset(&map_, 0, sizeof map_);
        void *dev = tt_d3d::device_of(tex_);
        tt::UnwindUndo dev_undo(dev, unwind_d3d_release);
        void *ctx = tt_d3d::immediate_context(dev);
        tt::UnwindUndo ctx_undo(ctx, unwind_d3d_release);
        if (ctx) {
            bool wrote = false;
            if (was_direct) {
                tt_d3d::unmap(ctx, tex_, sub_);
                wrote = (flags & LOCK_WRITE) != 0;
            } else if (staging_) {
                tt_d3d::unmap(ctx, staging_, 0);
                if (flags & LOCK_WRITE) {
                    tt_d3d::copy_region(ctx, tex_, sub_, staging_, 0);
                    wrote = true;
                }
            }
            if (wrote) {
                D3D11_TEXTURE2D_DESC_ d = {};
                tt_d3d::tex_desc(tex_, &d);
                void *sq = nullptr;
                tt::UnwindUndo sq_undo(nullptr, unwind_d3d_release);
                {
                    tt::SysvScopedLock l(lock_);
                    if (!syncing_) { sq = sync_query_; sync_query_ = nullptr; sync_pending_ = false; sq_undo.held(sq); }
                }
                sync_shared_write_ex(dev, ctx, d.MiscFlags, &sq, false);
                sq_undo.held(sq);
                if (sq) {
                    void *drop_sq = nullptr;
                    {
                        tt::SysvScopedLock l(lock_);
                        if (!sync_query_) { sync_query_ = sq; sq_undo.end(); sq = nullptr; }
                        else drop_sq = sq;
                    }
                    if (drop_sq) { sq_undo.end(); tt_d3d::release(drop_sq); }
                }
            }
        }
        ctx_undo.end();
        tt_d3d::release(ctx);
        dev_undo.end();
        tt_d3d::release(dev);
    }
    void flush_pending_sync()
    {
        void *q = nullptr;
        tt::UnwindUndo q_undo(nullptr, unwind_d3d_release);
        tt::UnwindUndo sync_undo(nullptr, [](void *p) {
            auto *self = static_cast<DxgiBuffer *>(p);
            if (!self) return;
            tt_mutex_lock_plain(&self->lock_);
            self->syncing_ = false;
            pthread_cond_broadcast(&self->map_cv_);
            tt_mutex_unlock_plain(&self->lock_);
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock_);
            while (syncing_ && !tt_process_only_exiter())
                tt_cond_wait_look(&map_cv_, &lock_);
            if (!sync_pending_ || !sync_query_) return;
            q = sync_query_;
            sync_query_ = nullptr;
            sync_pending_ = false;
            syncing_ = true;
            q_undo.held(q);
            sync_undo.held(this);
        }
        void *dev = tt_d3d::device_of(tex_);
        if (dev) {
            tt::UnwindUndo dev_undo(dev, unwind_d3d_release);
            void *ctx = tt_d3d::immediate_context(dev);
            if (ctx) {
                tt::UnwindUndo ctx_undo(ctx, unwind_d3d_release);
                wait_event_query(ctx, q);
                ctx_undo.end();
                tt_d3d::release(ctx);
            }
            dev_undo.end();
            tt_d3d::release(dev);
        }
        void *drop_q = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!sync_query_) { sync_query_ = q; q_undo.end(); q = nullptr; }
            else drop_q = q;
            syncing_ = false;
            pthread_cond_broadcast(&map_cv_);
            sync_undo.end();
        }
        if (drop_q) { q_undo.end(); tt_d3d::release(drop_q); }
    }
    /* Lock2D/Lock2DSize: the mapped staging copy itself */
    HRESULT lock2d(DWORD flags, BYTE **scan0, LONG *pitch, BYTE **start, DWORD *len)
    {
        if (!tt_probe_write_obj(scan0) || !tt_probe_write_obj(pitch) ||
            (start && !tt_probe_write_obj(start)) || (len && !tt_probe_write_obj(len)))
            return E_POINTER;
        pthread_t self_tid = pthread_self();
        BYTE *out_scan0 = nullptr;
        LONG out_pitch = 0;
        DWORD out_len = 0;
        tt::UnwindUndo ref_undo(nullptr, release_map_unwind);
        tt::UnwindUndo map_undo(nullptr, finish_map_host_unwind, true);
        bool need_map = false;
        {
            tt::SysvScopedLock l(lock_);
            while (mapping_ && !tt_process_only_exiter()) {
                if (map_owned_by_self(self_tid)) return MF_E_UNEXPECTED;
                tt_cond_wait_look(&map_cv_, &lock_);
            }
            if (mapping_) return MF_E_SHUTDOWN;
            if (linear_ptr_) return MF_E_UNEXPECTED;
            if (!locks_) {
                mapping_ = true;
                map_pinned_ = tt_pin_add(&map_cv_);
                map_owner_ = self_tid;
                AddRef();
                ref_undo.held(this);
                map_undo.held(this);
                need_map = true;
            } else {
                if (lock_flags_ == LOCK_WRITE && flags != LOCK_WRITE) return HRESULT_ERROR_WAS_LOCKED;
                if (lock_flags_ == LOCK_READ && (flags & LOCK_WRITE)) return HRESULT_ERROR_WAS_LOCKED;
                out_scan0 = (BYTE *)map_.pData;
                out_pitch = (LONG)map_.RowPitch;
                out_len = map_.RowPitch * rows_;
                lock_flags_ |= flags;
                locks_++;
            }
        }
        if (!need_map) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), (uint32_t)out_pitch) ||
                (len && !tt::com_poke_u32_ms(len, out_len)) ||
                (start && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(start), out_scan0)) ||
                !tt::com_poke_ptr_ms(reinterpret_cast<void **>(scan0), out_scan0)) {
                if (start) (void)tt::com_clear(start);
                (void)tt::com_clear(scan0);
                unlock2d();
                return E_POINTER;
            }
            return S_OK;
        }
        if (need_map) {
            HRESULT hr = map(flags);
            if (hr >= 0 && (!map_.pData || map_.RowPitch < row_bytes_ || map_.RowPitch > 0x7FFFFFFFu ||
                            (uint64_t)map_.RowPitch * rows_ > 0xFFFFFFFFu)) {
                unmap(0);
                hr = E_FAIL;
            }
            if (hr >= 0) {
                out_scan0 = (BYTE *)map_.pData;
                out_pitch = (LONG)map_.RowPitch;
                out_len = map_.RowPitch * rows_;
                if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), (uint32_t)out_pitch) ||
                    (len && !tt::com_poke_u32_ms(len, out_len)) ||
                    (start && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(start), out_scan0)) ||
                    !tt::com_poke_ptr_ms(reinterpret_cast<void **>(scan0), out_scan0)) {
                    if (start) (void)tt::com_clear(start);
                    (void)tt::com_clear(scan0);
                    unmap(0);
                    hr = E_POINTER;
                }
            }
            {
                tt::SysvScopedLock l(lock_);
                if (hr >= 0) {
                    lock_flags_ = flags;
                    locks_ = 1;
                }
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
        return S_OK;
    }
    HRESULT unlock2d()
    {
        pthread_t self_tid = pthread_self();
        tt::UnwindUndo ref_undo(nullptr, release_map_unwind);
        tt::UnwindUndo map_undo(nullptr, finish_map_host_unwind, true);
        bool need_unmap = false;
        DWORD uflags = 0;
        {
            tt::SysvScopedLock l(lock_);
            while (mapping_ && !tt_process_only_exiter()) {
                if (map_owned_by_self(self_tid)) return MF_E_UNEXPECTED;
                tt_cond_wait_look(&map_cv_, &lock_);
            }
            if (mapping_) return MF_E_SHUTDOWN;
            if (!locks_ || linear_ptr_) return HRESULT_ERROR_WAS_UNLOCKED;
            if (--locks_) return S_OK;
            uflags = lock_flags_;
            lock_flags_ = 0;
            mapping_ = true;
            map_pinned_ = tt_pin_add(&map_cv_);
            map_owner_ = self_tid;
            AddRef();
            ref_undo.held(this);
            map_undo.held(this);
            need_unmap = true;
        }
        if (need_unmap) {
            unmap(uflags);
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
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IMF2DBuffer || g == IID_IMF2DBuffer2)
            return tt::com_publish(out, static_cast<IMF2DBuffer2_ *>(&twod_), this);
        if (g == IID_IMFDXGIBuffer)
            return tt::com_publish(out, static_cast<IMFDXGIBuffer_ *>(&dxgi_), this);
        return qi(g, out, { &IID_IMFMediaBuffer });
    }
    HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!tt_probe_write_obj(data) || (max && !tt_probe_write_obj(max)) || (cur && !tt_probe_write_obj(cur)))
            return E_POINTER;
        pthread_t self_tid = pthread_self();
        DWORD out_sz = size();
        BYTE *reuse_ptr = nullptr;
        tt::UnwindUndo ref_undo(nullptr, release_map_unwind);
        tt::UnwindUndo map_undo(nullptr, finish_map_host_unwind, true);
        bool need_map = false;
        {
            tt::SysvScopedLock l(lock_);
            while (mapping_ && !tt_process_only_exiter()) {
                if (map_owned_by_self(self_tid)) return MF_E_UNEXPECTED;
                tt_cond_wait_look(&map_cv_, &lock_);
            }
            if (mapping_) return MF_E_SHUTDOWN;
            if (linear_ptr_) {
                reuse_ptr = linear_ptr_;
                locks_++;
            } else {
                if (locks_) return MF_E_INVALIDREQUEST;   /* locked with Lock2D */
                mapping_ = true;
                map_pinned_ = tt_pin_add(&map_cv_);
                map_owner_ = self_tid;
                AddRef();
                ref_undo.held(this);
                map_undo.held(this);
                need_map = true;
            }
        }
        if (!need_map) {
            if ((max && !tt::com_poke_u32_ms(max, out_sz)) || (cur && !tt::com_poke_u32_ms(cur, out_sz)) ||
                !tt::com_poke_ptr_ms(reinterpret_cast<void **>(data), reuse_ptr)) {
                (void)tt::com_clear(data);
                Unlock();
                return E_POINTER;
            }
            return S_OK;
        }
        if (need_map) {
            HRESULT hr = map(LOCK_READWRITE);
            BYTE *lin_ptr = nullptr;
            bool lin_direct = false;
            if (hr >= 0) {
                if (!map_.pData || map_.RowPitch < row_bytes_ || (uint64_t)map_.RowPitch * rows_ > 0xFFFFFFFFu) {
                    unmap(0);
                    hr = E_FAIL;
                } else if (map_.RowPitch == row_bytes_ || rows_ <= 1) {
                    /* Staging rows are already tightly packed: expose mapped memory directly with zero copy. */
                    lin_ptr = (BYTE *)map_.pData;
                    lin_direct = true;
                } else {
                    uint64_t sz64 = (uint64_t)row_bytes_ * rows_;
                    uint64_t map_span = (uint64_t)map_.RowPitch * (rows_ - 1) + row_bytes_;
                    if (sz64 > SIZE_MAX || map_span > SIZE_MAX) { unmap(0); hr = E_OUTOFMEMORY; }
                    else if (!tt_mem_writable(map_.pData, (size_t)map_span)) { unmap(0); hr = E_FAIL; }
                    else {
                        size_t need = sz64 ? (size_t)sz64 : 1u;
                        if (need > linear_cap_) {
                            BYTE *nb = (BYTE *)realloc(linear_buf_, need);
                            if (!nb) { unmap(0); hr = E_OUTOFMEMORY; }
                            else { linear_buf_ = nb; linear_cap_ = need; }
                        }
                        if (hr >= 0) {
                            if (!poke_rows(linear_buf_, row_bytes_, (BYTE *)map_.pData, map_.RowPitch, row_bytes_, rows_)) {
                                unmap(0);
                                hr = E_FAIL;
                            } else {
                                lin_ptr = linear_buf_;
                                lin_direct = false;
                            }
                        }
                    }
                }
            }
            if (hr >= 0) {
                if ((max && !tt::com_poke_u32_ms(max, out_sz)) || (cur && !tt::com_poke_u32_ms(cur, out_sz)) ||
                    !tt::com_poke_ptr_ms(reinterpret_cast<void **>(data), lin_ptr)) {
                    (void)tt::com_clear(data);
                    unmap(0);
                    hr = E_POINTER;
                }
            }
            {
                tt::SysvScopedLock l(lock_);
                if (hr >= 0) {
                    linear_ptr_ = lin_ptr;
                    linear_direct_ = lin_direct;
                    locks_ = 1;
                }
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
        return S_OK;
    }
    HRESULT WINAPI Unlock() override
    {
        pthread_t self_tid = pthread_self();
        tt::UnwindUndo ref_undo(nullptr, release_map_unwind);
        tt::UnwindUndo map_undo(nullptr, finish_map_host_unwind, true);
        bool need_unmap = false;
        bool was_direct = false;
        {
            tt::SysvScopedLock l(lock_);
            while (mapping_ && !tt_process_only_exiter()) {
                if (map_owned_by_self(self_tid)) return MF_E_UNEXPECTED;
                tt_cond_wait_look(&map_cv_, &lock_);
            }
            if (mapping_) return MF_E_SHUTDOWN;
            if (!linear_ptr_) return HRESULT_ERROR_WAS_UNLOCKED;
            if (--locks_) return S_OK;
            was_direct = linear_direct_;
            linear_ptr_ = nullptr;
            linear_direct_ = false;
            mapping_ = true;
            map_pinned_ = tt_pin_add(&map_cv_);
            map_owner_ = self_tid;
            AddRef();
            ref_undo.held(this);
            map_undo.held(this);
            need_unmap = true;
        }
        if (need_unmap) {
            DWORD upload = LOCK_READWRITE;
            if (!was_direct && map_.pData) {
                /* Skip the GPU upload when the caller only read the buffer and changed no bytes. */
                bool dirty = false;
                BYTE *dst = (BYTE *)map_.pData;
                const BYTE *src = linear_buf_;
                BYTE chk[512];
                for (UINT y = 0; y < rows_; y++, dst += map_.RowPitch, src += row_bytes_) {
                    bool row_diff = false;
                    for (UINT off = 0; off < row_bytes_; ) {
                        UINT take = row_bytes_ - off;
                        if (take > sizeof(chk)) take = (UINT)sizeof(chk);
                        if (!tt_peek_copy(chk, dst + off, take) || memcmp(chk, src + off, take) != 0) {
                            row_diff = true;
                            break;
                        }
                        off += take;
                    }
                    if (row_diff) {
                        if (!tt_poke_copy(dst, src, row_bytes_)) { dirty = false; break; }
                        dirty = true;
                    }
                }
                upload = dirty ? LOCK_READWRITE : LOCK_READ;
            }
            unmap(upload);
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
    HRESULT WINAPI GetCurrentLength(DWORD *len) override { return tt::com_poke_u32_ms(len, cur_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { cur_ = len; return S_OK; }   /* not checked against the maximum, as Windows */
    HRESULT WINAPI GetMaxLength(DWORD *len) override { return tt::com_poke_u32_ms(len, size()) ? S_OK : E_POINTER; }
};

HRESULT WINAPI TT_NOSP TwoD::QueryInterface(const GUID &iid, void **out) { return b->QueryInterface(iid, out); }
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
    if (!pitch || !tt_probe_write_obj(pitch) || !tt::com_clear(scan0)) return E_POINTER;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), 0u)) return E_POINTER;
    BYTE *out_scan0 = nullptr;
    LONG out_pitch = 0;
    bool locked = false;
    {
        tt::ScopedLock l(b->lock_);
        if (b->locks_ && !b->linear_ptr_) {
            locked = true;
            out_scan0 = (BYTE *)b->map_.pData;
            out_pitch = (LONG)b->map_.RowPitch;
        }
    }
    if (!locked) return HRESULT_ERROR_WAS_UNLOCKED;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), (uint32_t)out_pitch) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(scan0), out_scan0)) {
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pitch), 0u);
        (void)tt::com_clear(scan0);
        return E_POINTER;
    }
    return S_OK;
}
static void unwind_unlock2d(void *o) { if (o) ((DxgiBuffer *)o)->unlock2d(); }
static void unwind_dst_unlock2d(void *o) { if (o) { tt::AppCall app; ((IMF2DBuffer2_ *)o)->Unlock2D(); } }

HRESULT WINAPI TwoD::GetContiguousLength(DWORD *len) { return tt::com_poke_u32_ms(len, b->size()) ? S_OK : E_POINTER; }
HRESULT WINAPI TwoD::ContiguousCopyTo(BYTE *dst, DWORD len)
{
    if (!dst) return E_POINTER;
    DWORD need = b->size();
    if (len < need) return E_INVALIDARG;
    if (need && !tt_mem_writable(dst, need)) return E_POINTER;
    tt::SelfPin<DxgiBuffer> self_pin(b);
    BYTE *p = nullptr; LONG pitch = 0;
    tt::UnwindUndo unlock_undo(nullptr, unwind_unlock2d);
    HRESULT hr = b->lock2d(LOCK_READ, &p, &pitch, nullptr, nullptr);
    if (hr < 0) return hr;
    unlock_undo.held(b);
    if (!poke_rows(dst, b->row_bytes_, p, (UINT)pitch, b->row_bytes_, b->rows_)) hr = E_POINTER;
    unlock_undo.end();
    b->unlock2d();
    return hr;
}
HRESULT WINAPI TwoD::ContiguousCopyFrom(const BYTE *src, DWORD len)
{
    if (!src) return E_POINTER;
    DWORD need = b->size();
    if (len < need) return E_INVALIDARG;
    if (need && !tt_mem_readable(src, need)) return E_POINTER;
    tt::SelfPin<DxgiBuffer> self_pin(b);
    BYTE *p = nullptr; LONG pitch = 0;
    tt::UnwindUndo unlock_undo(nullptr, unwind_unlock2d);
    HRESULT hr = b->lock2d(LOCK_WRITE, &p, &pitch, nullptr, nullptr);
    if (hr < 0) return hr;
    unlock_undo.held(b);
    if (!poke_rows(p, (UINT)pitch, src, b->row_bytes_, b->row_bytes_, b->rows_)) hr = E_POINTER;
    unlock_undo.end();
    b->unlock2d();
    return hr;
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
    if (dst == this) return S_OK;
    if (!tt_probe_com_iface(dst, 11, true)) return E_INVALIDARG;
    if (!b->rows_ || !b->row_bytes_) return E_INVALIDARG;
    tt::SelfPin<DxgiBuffer> self_pin(b);
    BYTE *s = nullptr, *d = nullptr, *ds = nullptr; LONG sp = 0, dp = 0; DWORD dl = 0;
    tt::UnwindUndo src_undo(nullptr, unwind_unlock2d);
    HRESULT hr = b->lock2d(LOCK_READ, &s, &sp, nullptr, nullptr);
    if (hr < 0) return hr;
    src_undo.held(b);
    tt::UnwindUndo dst_undo(nullptr, unwind_dst_unlock2d);
    { tt::AppCall app; hr = dst->Lock2DSize(LOCK_WRITE, &d, &dp, &ds, &dl); }
    if (hr >= 0) {
        dst_undo.held(dst);
        if (!s || !d || !ds || sp <= 0 || (UINT)sp < b->row_bytes_) {
            hr = E_FAIL;
        } else if (dp > 0) {
            UINT udp = (UINT)dp;
            uint64_t need = (uint64_t)udp * (b->rows_ - 1) + b->row_bytes_;
            if (udp < b->row_bytes_ || (uintptr_t)d < (uintptr_t)ds ||
                (uint64_t)((uintptr_t)d - (uintptr_t)ds) > dl ||
                need > (uint64_t)dl - (uint64_t)((uintptr_t)d - (uintptr_t)ds)) {
                hr = E_INVALIDARG;
            } else if (!tt_mem_writable(d, (size_t)need)) {
                hr = E_POINTER;
            } else if (!poke_rows(d, udp, s, (UINT)sp, b->row_bytes_, b->rows_)) {
                hr = E_POINTER;
            }
        } else if (dp < 0) {
            if (b->planar_ || dp == (LONG)0x80000000L) {
                hr = E_INVALIDARG;
            } else {
                UINT adp = (UINT)(-(int64_t)dp);
                uint64_t back = (uint64_t)adp * (b->rows_ - 1);
                if (adp < b->row_bytes_ || (uintptr_t)d < (uintptr_t)ds ||
                    (uint64_t)((uintptr_t)d - (uintptr_t)ds) < back ||
                    (uint64_t)((uintptr_t)d - (uintptr_t)ds) > dl ||
                    (uint64_t)dl - (uint64_t)((uintptr_t)d - (uintptr_t)ds) < b->row_bytes_) {
                    hr = E_INVALIDARG;
                } else {
                    for (UINT i = 0; i < b->rows_; i++) {
                        if (!tt_poke_copy(d - (size_t)adp * i, s + (size_t)(UINT)sp * i, b->row_bytes_)) {
                            hr = E_POINTER;
                            break;
                        }
                    }
                }
            }
        } else {
            hr = E_INVALIDARG;
        }
        dst_undo.end();
        { tt::AppCall app; dst->Unlock2D(); }
    }
    src_undo.end();
    b->unlock2d();
    return hr;
}

HRESULT WINAPI TT_NOSP DxgiIface::QueryInterface(const GUID &iid, void **out) { return b->QueryInterface(iid, out); }
ULONG WINAPI DxgiIface::AddRef() { return b->AddRef(); }
ULONG WINAPI DxgiIface::Release() { return b->Release(); }
HRESULT WINAPI DxgiIface::GetResource(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
    tt::SelfPin<DxgiBuffer> self_pin(b);
    if (!tt_probe_com_iface(b->tex_, 3, true)) return E_NOINTERFACE;
    b->flush_pending_sync();
    void *res = nullptr;
    HRESULT hr = E_OUTOFMEMORY;
    if (StackGuid sg(g); sg) { tt::AppCall app; hr = tt_d3d::unk(b->tex_)->QueryInterface(sg, &res); }
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res);
}
HRESULT WINAPI DxgiIface::GetSubresourceIndex(UINT *index) { return tt::com_poke_u32_ms(index, b->sub_) ? S_OK : E_POINTER; }
HRESULT WINAPI DxgiIface::GetUnknown(const GUID &key, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID k{}, g{};
    if (!tt_probe_guid_ref(key, &k) || !tt_probe_guid_ref(iid, &g)) return E_POINTER;
    tt::SelfPin<DxgiBuffer> self_pin(b);
    tt::ComBoxPin<tt::IUnknown> sp;
    {
        tt::SysvScopedLock l(b->lock_);
        for (auto &p : b->private_) if (p.first == k) {
            if (auto *n = p.second.node()) { n->pin(); sp.set(n); }
            break;
        }
    }
    if (!sp) return MF_E_NOT_FOUND;
    if (!tt_probe_com_iface(sp.get(), 3, true)) return E_NOINTERFACE;
    void *res = nullptr;
    HRESULT hr = E_OUTOFMEMORY;
    if (StackGuid sg(g); sg) { tt::AppCall app; hr = sp->QueryInterface(sg, &res); }
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, res);
}
HRESULT WINAPI DxgiIface::SetUnknown(const GUID &key, tt::IUnknown *unk)
{
    GUID k;
    if (!tt_probe_guid_ref(key, &k)) return E_POINTER;
    tt::SelfPin<DxgiBuffer> self_pin(b);
    tt::ComBox<tt::IUnknown> incoming;
    if (unk) {
        if (!tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
        incoming = tt::ComBox<tt::IUnknown>::retain(unk);
        if (!incoming) return E_OUTOFMEMORY;
    }
    tt::ComBox<tt::IUnknown> old;
    HRESULT res = S_OK;
    {
        tt::SysvScopedLock l(b->lock_);
        for (size_t i = 0; i < b->private_.size(); i++)
            if (b->private_[i].first == k) {
                if (incoming) { old = std::move(incoming); res = HRESULT_ERROR_OBJECT_ALREADY_EXISTS; break; }
                old = std::move(b->private_[i].second);
                b->private_.erase(b->private_.begin() + i);
                break;
            }
        if (res == S_OK && !old && incoming) {
            size_t need = 0;
            if (!tt::checked_add(b->private_.size(), (size_t)1, &need) || !tt::try_vec_grow(b->private_, need)) {
                old = std::move(incoming);
                res = E_OUTOFMEMORY;
            } else {
                b->private_.push_back({ k, std::move(incoming) });
            }
        }
    }
    old.reset();
    return res;
}
}   /* namespace */

HRESULT tt_mf_create_dxgi_buffer(tt::IUnknown *surface, UINT sub, bool bottom_up, IMFMediaBuffer_ **out)
{
    (void)bottom_up;   /* Lock2D returns the top row first either way, as Windows */
    if (!tt::com_clear(out)) return E_POINTER;
    void *qi_fn = nullptr;
    if (!surface || !tt_peek_com_slot(surface, 0, &qi_fn, true)) return E_INVALIDARG;
    void *tex = nullptr;
    HRESULT hr;
    {
        typedef HRESULT (WINAPI *qi_t)(tt::IUnknown *, const GUID &, void **);
        StackGuid sg(IID_ID3D11Texture2D);
        if (!sg) hr = E_OUTOFMEMORY;
        else { tt::AppCall app; hr = reinterpret_cast<qi_t>(qi_fn)(surface, sg, &tex); }
    }
    if (hr < 0 || !tex) return hr < 0 ? hr : E_NOINTERFACE;
    tt::UnwindUndo tex_undo(tex, unwind_d3d_release);
    void *getdesc = nullptr;
    if (!tt_peek_com_slot(tex, 10, &getdesc, true)) { tex_undo.end(); tt::com_release_safe(tt_d3d::unk(tex)); return E_INVALIDARG; }
    typedef void (WINAPI *get_desc_fn)(void *, D3D11_TEXTURE2D_DESC_ *);
    D3D11_TEXTURE2D_DESC_ d = {};
    { tt::AppCall app; reinterpret_cast<get_desc_fn>(getdesc)(tex, &d); }
    if (!d.Width || !d.Height) { tex_undo.end(); tt::com_release_safe(tt_d3d::unk(tex)); return MF_E_INVALIDMEDIATYPE; }
    UINT levels = d.MipLevels ? d.MipLevels : 1, mip = sub % levels;
    UINT w = mip_dim(d.Width, mip), h = mip_dim(d.Height, mip);
    UINT row_bytes = 0, rows = 0;
    if (!tt_mf_dxgi_layout(d.Format, w, h, &row_bytes, &rows)) { tex_undo.end(); tt::com_release_safe(tt_d3d::unk(tex)); return MF_E_INVALIDMEDIATYPE; }
    DxgiBuffer *b = new (std::nothrow) DxgiBuffer(tex, sub);
    if (!b) { tex_undo.end(); tt::com_release_safe(tt_d3d::unk(tex)); return E_OUTOFMEMORY; }
    tex_undo.end();
    b->row_bytes_ = row_bytes;
    b->rows_ = rows;
    b->planar_ = (d.Format == DXGI_NV12_ || d.Format == DXGI_P010_);
    return tt::com_publish_owned(out, static_cast<IMFMediaBuffer_ *>(b), b);
}

HRESULT tt_mf_create_d3d12_buffer(tt::IUnknown *resource, UINT sub, UINT w, UINT h, UINT format, IMFMediaBuffer_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!resource) return E_POINTER;
    if (!tt_probe_com_iface(resource, 3, true)) return E_INVALIDARG;
    UINT row_bytes = 0, rows = 0;
    if (!tt_mf_dxgi_layout(format, w, h, &row_bytes, &rows)) return MF_E_INVALIDMEDIATYPE;
    void *res = nullptr;
    HRESULT hr = E_OUTOFMEMORY;
    if (StackGuid sg(IID_ID3D12Resource); sg) { tt::AppCall app; hr = resource->QueryInterface(sg, &res); }
    if (hr < 0 || !res) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(res, 3, true)) return E_NOINTERFACE;
    tt::UnwindUndo res_undo(res, unwind_d3d_release);
    DxgiBuffer *b = new (std::nothrow) DxgiBuffer(res, sub);
    if (!b) { res_undo.end(); tt_d3d::release(res); return E_OUTOFMEMORY; }
    res_undo.end();
    b->d3d12_ = true;
    b->row_bytes_ = row_bytes;
    b->rows_ = rows;
    b->planar_ = (format == DXGI_NV12_ || format == DXGI_P010_);
    return tt::com_publish_owned(out, static_cast<IMFMediaBuffer_ *>(b), b);
}

HRESULT tt_mf_texture_pool_buffer_ex(TtTexturePool *p, void *device, UINT w, UINT h, UINT format, UINT bind, UINT misc,
                                     const BYTE *data, UINT pitch, IMFMediaBuffer_ **out, UINT usage)
{
    tex_pool_drain_retired();
    if (!tt::com_clear(out)) return E_POINTER;
    if (!p) return E_OUTOFMEMORY;
    UINT row_bytes = 0, rows = 0;
    if (!tt_mf_dxgi_layout(format, w, h, &row_bytes, &rows)) return MF_E_INVALIDMEDIATYPE;
    if (usage == D3D11_USAGE_IMMUTABLE_ || usage > D3D11_USAGE_STAGING_) usage = D3D11_USAGE_DEFAULT_;
    UINT cpu_access = usage == D3D11_USAGE_DYNAMIC_ ? (UINT)D3D11_CPU_ACCESS_WRITE_
                    : usage == D3D11_USAGE_STAGING_ ? (UINT)(D3D11_CPU_ACCESS_READ_ | D3D11_CPU_ACCESS_WRITE_) : 0u;
    D3D11_TEXTURE2D_DESC_ d = { w, h, 1, 1, format, 1, 0, usage, bind, cpu_access, misc };
    void *tex = nullptr;
    void *query = nullptr;
    std::vector<TtTexturePool::Slot> stale;
    {
        tt::SysvScopedLock l(p->lock);
        if (p->device != device || memcmp(&d, &p->desc, sizeof d)) {
            stale.swap(p->idle);
            p->device = device;
            p->desc = d;
        }
        if (!p->idle.empty()) {
            tex = p->idle.front().tex;
            query = p->idle.front().query;
            p->idle.erase(p->idle.begin());
        }
    }
    tt::UnwindUndo tex_undo(tex, unwind_d3d_release);
    tt::UnwindUndo q_undo(query, unwind_d3d_release);
    drain_pool_slots(stale);
    if (!tex) {
        HRESULT hr = tt_d3d::create_tex2d(device, &d, &tex);
        if (hr < 0 || !tex) {
            if (query) { q_undo.end(); tt_d3d::release(query); }
            return hr < 0 ? hr : E_FAIL;
        }
        tex_undo.held(tex);
    }
    void *km = nullptr;
    bool km_locked = false;
    tt::UnwindUndo km_undo(nullptr, unwind_d3d_release);
    tt::UnwindUndo km_sync_undo(nullptr, unwind_km_release_sync);
    HRESULT hr = S_OK;
    if (misc & D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX_) {
        hr = E_OUTOFMEMORY;
        if (StackGuid sg(IID_IDXGIKeyedMutex); sg) { tt::AppCall app; hr = tt_d3d::unk(tex)->QueryInterface(sg, &km); }
        if (hr >= 0 && km) {
            km_undo.held(km);
            if (!tt_probe_com_slots(km, { 8, 9 })) {
                hr = E_NOINTERFACE;
            } else {
                hr = tt_d3d::km_acquire(km, 0, INFINITE);
                if (hr == S_OK || hr == (HRESULT)WAIT_ABANDONED_0) {
                    km_locked = true;
                    km_sync_undo.held(km);
                    hr = S_OK;
                } else if (hr >= 0) {
                    hr = E_FAIL;
                }
            }
        } else {
            hr = hr < 0 ? hr : E_NOINTERFACE;
        }
    }
    bool sync_pending = false;
    if (hr >= 0) {
        hr = d3d11_write_ex(tex, 0, data, pitch, &query, /*defer_wait=*/true, &sync_pending);
        q_undo.held(query);
    }
    if (km_locked) {
        km_sync_undo.end();
        HRESULT rhr = tt_d3d::km_release(km, 0);
        if (hr >= 0 && rhr < 0) hr = rhr;
    }
    if (km) {
        km_undo.end();
        tt_d3d::release(km);
    }
    if (hr < 0) {
        q_undo.end();
        if (query) tt_d3d::release(query);
        tex_undo.end();
        tt_d3d::release(tex);
        return hr;
    }
    DxgiBuffer *b = new (std::nothrow) DxgiBuffer(tex, 0);
    if (!b) {
        q_undo.end();
        if (query) tt_d3d::release(query);
        tex_undo.end();
        tt_d3d::release(tex);
        return E_OUTOFMEMORY;
    }
    q_undo.end();
    tex_undo.end();
    b->row_bytes_ = row_bytes;
    b->rows_ = rows;
    b->planar_ = (format == DXGI_NV12_ || format == DXGI_P010_);
    b->cur_ = b->size();
    b->sync_query_ = query;
    b->sync_pending_ = sync_pending;
    p->ref();
    b->pool_ = p;
    return tt::com_publish_owned(out, static_cast<IMFMediaBuffer_ *>(b), b);
}

HRESULT tt_mf_texture_pool_buffer(TtTexturePool *p, void *device, UINT w, UINT h, UINT format, UINT bind,
                                  const BYTE *data, UINT pitch, IMFMediaBuffer_ **out)
{
    return tt_mf_texture_pool_buffer_ex(p, device, w, h, format, bind, 0, data, pitch, out);
}

static HRESULT create_d3d12_surface_buffer(tt::IUnknown *surface, UINT sub, IMFMediaBuffer_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!surface) return E_POINTER;
    if (!tt_probe_com_iface(surface, 3, true)) return E_INVALIDARG;
    void *res = nullptr;
    HRESULT hr = E_OUTOFMEMORY;
    if (StackGuid sg(IID_ID3D12Resource); sg) { tt::AppCall app; hr = surface->QueryInterface(sg, &res); }
    if (hr < 0 || !res) return hr < 0 ? hr : E_NOINTERFACE;
    tt::UnwindUndo res_undo(res, unwind_d3d_release);
    if (!tt_probe_com_slots(res, { D12R_GetDesc })) {
        res_undo.end();
        tt::com_release_safe(tt_d3d::unk(res));
        return E_INVALIDARG;
    }
    D3D12_RESOURCE_DESC_ d = {};
    tt_d3d::call<D3D12_RESOURCE_DESC_ *>(res, D12R_GetDesc, &d);
    if (d.Dimension != 3 /* TEXTURE2D */ || !d.Width || d.Width > 0xFFFFFFFFu || !d.Height) {
        res_undo.end();
        tt::com_release_safe(tt_d3d::unk(res));
        return MF_E_INVALIDMEDIATYPE;
    }
    UINT levels = d.MipLevels ? d.MipLevels : 1u, mip = sub % levels;
    UINT w = mip_dim((UINT)d.Width, mip), h = mip_dim(d.Height, mip);
    UINT row_bytes = 0, rows = 0;
    if (!tt_mf_dxgi_layout(d.Format, w, h, &row_bytes, &rows)) {
        res_undo.end();
        tt::com_release_safe(tt_d3d::unk(res));
        return MF_E_INVALIDMEDIATYPE;
    }
    DxgiBuffer *b = new (std::nothrow) DxgiBuffer(res, sub);
    if (!b) { res_undo.end(); tt::com_release_safe(tt_d3d::unk(res)); return E_OUTOFMEMORY; }
    res_undo.end();
    b->d3d12_ = true;
    b->row_bytes_ = row_bytes;
    b->rows_ = rows;
    b->planar_ = (d.Format == DXGI_NV12_ || d.Format == DXGI_P010_);
    return tt::com_publish_owned(out, static_cast<IMFMediaBuffer_ *>(b), b);
}

static WINAPI HRESULT tt_MFCreateDXGISurfaceBuffer(const GUID *iid, tt::IUnknown *surface, UINT sub, BOOL bottom_up, IMFMediaBuffer_ **out)
{
    tex_pool_drain_retired();
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g;
    if (!tt_probe_read_guid(iid, &g)) return E_INVALIDARG;
    if (g == IID_ID3D11Texture2D) {
        if (!surface) return E_POINTER;
        return tt_mf_create_dxgi_buffer(surface, sub, bottom_up != 0, out);
    }
    if (g == IID_ID3D12Resource) {
        if (!surface) return E_POINTER;
        return create_d3d12_surface_buffer(surface, sub, out);
    }
    return E_INVALIDARG;
}

TT_EXPORTS("mfplat", mfplat_dxgi,
    TT_X(MFCreateDXGIDeviceManager), TT_X(MFLockDXGIDeviceManager), TT_X(MFUnlockDXGIDeviceManager), TT_X(MFCreateDXGISurfaceBuffer))
