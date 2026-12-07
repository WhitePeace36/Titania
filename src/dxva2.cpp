/*
 * dxva2.dll: DirectX Video Acceleration 2 and the physical monitor (DDC/CI) API.
 *
 * The Direct3D 9 device manager (DXVA2CreateDirect3DDeviceManager9) shares the application's
 * IDirect3DDevice9 (DXVK) between a decoder and a renderer: handles and ResetDevice behave as Media
 * Foundation's DXGI device manager, but one handle (not one thread) holds the lock and UnlockDevice can
 * save the device state for that handle's next lock (src/video_device_handles.h). The video services
 * (DXVA2CreateVideoService, GetVideoService) create surfaces on that device but offer no decoder
 * GUIDs: Titania decodes on the CPU (FFmpeg) and DXVK has no DXVA2 back end, so players see a device
 * without video acceleration and take their software path. Unlike Windows they also find no processor
 * GUID: Windows always offers DXVA2_VideoProcSoftwareDevice, Titania has no software video processor
 * yet, so a presenter that needs one fails here.
 *
 * Physical monitors: each HMONITOR has one physical monitor, whose handle is valid until destroyed.
 * Wayland gives a client no DDC/CI channel, so every DDC/CI request fails as on a monitor that does not
 * answer (a laptop panel): ERROR_GRAPHICS_I2C_ERROR_TRANSMITTING_DATA.
 */
#include "titania.h"
#include "com.h"
#include "mf_d3d.h"
#include "video_device_handles.h"
#include <pthread.h>
#include <vector>

TT_GUID(IID_IDirect3DDevice9_, 0xd0223b96, 0xbf7a, 0x43fd, 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb);
TT_GUID(IID_IDirect3DDevice9Ex_, 0xb18b10ce, 0x2649, 0x405a, 0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a);
TT_GUID(IID_IDirect3DDeviceManager9, 0xa0cade0f, 0x06d5, 0x4cf4, 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75);
TT_GUID(IID_IDirectXVideoAccelerationService, 0xfc51a550, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);
TT_GUID(IID_IDirectXVideoDecoderService, 0xfc51a551, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);
TT_GUID(IID_IDirectXVideoProcessorService, 0xfc51a552, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);
TT_GUID(IID_IDirectXVideoMemoryConfiguration, 0xb7f916dd, 0xdb3b, 0x49c1, 0x84, 0xd7, 0xe4, 0x5e, 0xf9, 0x9e, 0xc7, 0x26);
TT_GUID(IID_IDXVAHD_Device, 0x95f12dfd, 0xd77e, 0x49be, 0x81, 0x5f, 0x57, 0xd5, 0x79, 0x63, 0x4d, 0x6d);
TT_GUID(IID_IDXVAHD_VideoProcessor, 0x95f4edf4, 0x6e03, 0x4cd7, 0xbe, 0x1b, 0x30, 0x75, 0xd6, 0x65, 0xaa, 0x52);
TT_GUID(DXVA2_VideoProcSoftwareDevice_, 0x4553d47f, 0xee7e, 0x4e3f, 0x94, 0x75, 0xdb, 0xf1, 0x37, 0x6c, 0x48, 0x10);

constexpr HRESULT E_NOTIMPL_ = (HRESULT)0x80004001;
constexpr HRESULT ERROR_GRAPHICS_OPM_NOT_SUPPORTED_ = (HRESULT)0xC0262500;
constexpr HRESULT ERROR_GRAPHICS_COPP_NOT_SUPPORTED_ = (HRESULT)0xC0262501;
constexpr HRESULT DXVA2_MF_E_NO_MORE_TYPES_ = (HRESULT)0xC00D36B9;
enum : DWORD { DXVA2_VideoDecoderRenderTarget = 0, DXVA2_VideoProcessorRenderTarget = 1, DXVA2_VideoSoftwareRenderTarget = 2 };

/* the IDirect3DDevice9 methods used here, by vtable slot (d3d9.h order) */
namespace {
HRESULT d3d9_create_render_target(void *dev, UINT w, UINT h, UINT fmt, void **s, HANDLE *sh)
{ return tt_d3d::call<HRESULT>(dev, 28, w, h, fmt, (UINT)0 /* D3DMULTISAMPLE_NONE */, (DWORD)0, (BOOL)FALSE, s, sh); }
HRESULT d3d9_stretch_rect(void *dev, void *src, const RECT *sr, void *dst, const RECT *dr, UINT filter)
{ return tt_d3d::call<HRESULT>(dev, 34, src, sr, dst, dr, filter); }
HRESULT d3d9_create_offscreen(void *dev, UINT w, UINT h, UINT fmt, UINT pool, void **s, HANDLE *sh)
{ return tt_d3d::call<HRESULT>(dev, 36, w, h, fmt, pool, s, sh); }
HRESULT d3d9_create_state_block(void *dev, void **sb) { return tt_d3d::call<HRESULT>(dev, 59, (UINT)1 /* D3DSBT_ALL */, sb); }
HRESULT d3d9_state_block_apply(void *sb) { return tt_d3d::call<HRESULT>(sb, 5); }   /* IDirect3DStateBlock9::Apply */
}

/* ================================================================== the video services */

struct IDirectXVideoAccelerationService_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT backbuffers, UINT fmt, UINT pool, DWORD usage, DWORD type, void **surfaces, HANDLE *shared) = 0;
};
struct IDirectXVideoDecoderService_ : IDirectXVideoAccelerationService_ {
    virtual HRESULT WINAPI GetDecoderDeviceGuids(UINT *count, GUID **guids) = 0;
    virtual HRESULT WINAPI GetDecoderRenderTargets(const GUID &g, UINT *count, UINT **formats) = 0;
    virtual HRESULT WINAPI GetDecoderConfigurations(const GUID &g, const void *desc, void *reserved, UINT *count, void **configs) = 0;
    virtual HRESULT WINAPI CreateVideoDecoder(const GUID &g, const void *desc, const void *config, void **rts, UINT n, void **decoder) = 0;
};
struct IDirectXVideoProcessorService_ : IDirectXVideoAccelerationService_ {
    virtual HRESULT WINAPI RegisterVideoProcessorSoftwareDevice(void *callbacks) = 0;
    virtual HRESULT WINAPI GetVideoProcessorDeviceGuids(const void *desc, UINT *count, GUID **guids) = 0;
    virtual HRESULT WINAPI GetVideoProcessorRenderTargets(const GUID &g, const void *desc, UINT *count, UINT **formats) = 0;
    virtual HRESULT WINAPI GetVideoProcessorSubStreamFormats(const GUID &g, const void *desc, UINT rt, UINT *count, UINT **formats) = 0;
    virtual HRESULT WINAPI GetVideoProcessorCaps(const GUID &g, const void *desc, UINT rt, void *caps) = 0;
    virtual HRESULT WINAPI GetProcAmpRange(const GUID &g, const void *desc, UINT rt, UINT cap, void *range) = 0;
    virtual HRESULT WINAPI GetFilterPropertyRange(const GUID &g, const void *desc, UINT rt, UINT setting, void *range) = 0;
    virtual HRESULT WINAPI CreateVideoProcessor(const GUID &g, const void *desc, UINT rt, UINT substreams, void **proc) = 0;
};
struct IDirectXVideoMemoryConfiguration_ : tt::IUnknown {
    virtual HRESULT WINAPI GetAvailableSurfaceTypeByIndex(DWORD idx, DWORD *type) = 0;
    virtual HRESULT WINAPI SetSurfaceType(DWORD type) = 0;
};

namespace {
/* backbuffers + 1 surfaces: render targets for a processor's output, plain surfaces otherwise */
HRESULT create_surfaces(void *dev, UINT w, UINT h, UINT n, UINT fmt, UINT pool, DWORD type, void **out, HANDLE *shared)
{
    if (!out) return E_POINTER;
    /* bounds n + 1 before it sizes the memset (and the caller's array cannot be that large anyway) */
    if (n >= 0xFFFF || type > DXVA2_VideoSoftwareRenderTarget) return E_INVALIDARG;
    if (shared && n) return E_INVALIDARG;   /* one shared handle names one surface */
    memset(out, 0, (n + 1) * sizeof(*out));
    for (UINT i = 0; i <= n; i++) {
        HRESULT hr = type == DXVA2_VideoProcessorRenderTarget ? d3d9_create_render_target(dev, w, h, fmt, &out[i], shared)
                                                             : d3d9_create_offscreen(dev, w, h, fmt, pool, &out[i], shared);
        if (hr < 0) {
            for (UINT j = 0; j < i; j++) { tt_d3d::unk(out[j])->Release(); out[j] = nullptr; }
            out[i] = nullptr;
            return hr;
        }
    }
    return S_OK;
}
/* "no GUIDs": an empty CoTaskMemAlloc-style list */
HRESULT no_guids(UINT *count, GUID **guids)
{
    if (!count || !guids) return E_POINTER;
    *count = 0;
    *guids = nullptr;
    return S_OK;
}
HRESULT no_formats(UINT *count, UINT **formats)
{
    if (count) *count = 0;
    if (formats) *formats = nullptr;
    return E_INVALIDARG;   /* the GUID is none of this device's */
}

class DecoderService final : public tt::Com<DecoderService, IDirectXVideoDecoderService_> {
    tt::IUnknown *dev_;
public:
    explicit DecoderService(tt::IUnknown *d) : dev_(d) { d->AddRef(); }
    ~DecoderService() { dev_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IDirectXVideoAccelerationService, &IID_IDirectXVideoDecoderService }); }
    HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT n, UINT fmt, UINT pool, DWORD, DWORD type, void **s, HANDLE *sh) override
    { return create_surfaces(dev_, w, h, n, fmt, pool, type, s, sh); }
    HRESULT WINAPI GetDecoderDeviceGuids(UINT *count, GUID **guids) override { return no_guids(count, guids); }
    HRESULT WINAPI GetDecoderRenderTargets(const GUID &, UINT *count, UINT **formats) override { return no_formats(count, formats); }
    HRESULT WINAPI GetDecoderConfigurations(const GUID &, const void *, void *, UINT *count, void **configs) override
    { return no_formats(count, (UINT **)configs); }
    HRESULT WINAPI CreateVideoDecoder(const GUID &, const void *, const void *, void **, UINT, void **decoder) override
    { if (decoder) *decoder = nullptr; return E_INVALIDARG; }
};

class ProcessorService;
class MemConfigIface final : public IDirectXVideoMemoryConfiguration_ {
    ProcessorService *ps_;
public:
    explicit MemConfigIface(ProcessorService *p) : ps_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetAvailableSurfaceTypeByIndex(DWORD idx, DWORD *type) override;
    HRESULT WINAPI SetSurfaceType(DWORD type) override;
};

class ProcessorService final : public tt::Com<ProcessorService, IDirectXVideoProcessorService_> {
    tt::IUnknown *dev_;
public:
    MemConfigIface mem_config_{ this };
    DWORD surface_type_ = DXVA2_VideoProcessorRenderTarget;
    explicit ProcessorService(tt::IUnknown *d) : dev_(d) { d->AddRef(); }
    ~ProcessorService() { dev_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IDirectXVideoMemoryConfiguration) { *out = &mem_config_; AddRef(); return S_OK; }
        return qi(iid, out, { &IID_IDirectXVideoAccelerationService, &IID_IDirectXVideoProcessorService });
    }
    HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT n, UINT fmt, UINT pool, DWORD, DWORD type, void **s, HANDLE *sh) override
    { return create_surfaces(dev_, w, h, n, fmt, pool, type, s, sh); }
    HRESULT WINAPI RegisterVideoProcessorSoftwareDevice(void *) override { return E_NOTIMPL_; }
    HRESULT WINAPI GetVideoProcessorDeviceGuids(const void *, UINT *count, GUID **guids) override { return no_guids(count, guids); }
    HRESULT WINAPI GetVideoProcessorRenderTargets(const GUID &, const void *, UINT *count, UINT **formats) override { return no_formats(count, formats); }
    HRESULT WINAPI GetVideoProcessorSubStreamFormats(const GUID &, const void *, UINT, UINT *count, UINT **formats) override { return no_formats(count, formats); }
    HRESULT WINAPI GetVideoProcessorCaps(const GUID &, const void *, UINT, void *) override { return E_INVALIDARG; }
    HRESULT WINAPI GetProcAmpRange(const GUID &, const void *, UINT, UINT, void *) override { return E_INVALIDARG; }
    HRESULT WINAPI GetFilterPropertyRange(const GUID &, const void *, UINT, UINT, void *) override { return E_INVALIDARG; }
    HRESULT WINAPI CreateVideoProcessor(const GUID &, const void *, UINT, UINT, void **proc) override
    { if (proc) *proc = nullptr; return E_INVALIDARG; }
};
HRESULT WINAPI MemConfigIface::QueryInterface(const GUID &iid, void **out) { return ps_->QueryInterface(iid, out); }
ULONG WINAPI MemConfigIface::AddRef() { return ps_->AddRef(); }
ULONG WINAPI MemConfigIface::Release() { return ps_->Release(); }
HRESULT WINAPI MemConfigIface::GetAvailableSurfaceTypeByIndex(DWORD idx, DWORD *type)
{
    if (!type) return E_POINTER;
    if (idx == 0) { *type = DXVA2_VideoProcessorRenderTarget; return S_OK; }
    if (idx == 1) { *type = 2 /* DXVA2_SurfaceType_D3DRenderTargetTexture */; return S_OK; }
    return DXVA2_MF_E_NO_MORE_TYPES_;
}
HRESULT WINAPI MemConfigIface::SetSurfaceType(DWORD type)
{
    if (type > 2) return E_INVALIDARG;
    __atomic_store_n(&ps_->surface_type_, type, __ATOMIC_RELAXED);
    return S_OK;
}

HRESULT create_service(tt::IUnknown *dev, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    /* single inheritance: the object pointer is each of its interfaces */
    if (iid == IID_IDirectXVideoDecoderService) *out = static_cast<IDirectXVideoDecoderService_ *>(new DecoderService(dev));
    else if (iid == IID_IDirectXVideoProcessorService || iid == IID_IDirectXVideoAccelerationService)
        *out = static_cast<IDirectXVideoProcessorService_ *>(new ProcessorService(dev));
    else if (iid == IID_IDirectXVideoMemoryConfiguration)
        *out = &(new ProcessorService(dev))->mem_config_;
    else return E_NOINTERFACE;
    return S_OK;
}
}   /* namespace */

/* ================================================================== the Direct3D 9 device manager */

struct IDirect3DDeviceManager9_ : tt::IUnknown {
    virtual HRESULT WINAPI ResetDevice(tt::IUnknown *dev, UINT token) = 0;
    virtual HRESULT WINAPI OpenDeviceHandle(HANDLE *h) = 0;
    virtual HRESULT WINAPI CloseDeviceHandle(HANDLE h) = 0;
    virtual HRESULT WINAPI TestDevice(HANDLE h) = 0;
    virtual HRESULT WINAPI LockDevice(HANDLE h, void **dev, BOOL block) = 0;
    virtual HRESULT WINAPI UnlockDevice(HANDLE h, BOOL save_state) = 0;
    virtual HRESULT WINAPI GetVideoService(HANDLE h, const GUID &iid, void **out) = 0;
};

namespace {
class DeviceManager9 final : public tt::Com<DeviceManager9, IDirect3DDeviceManager9_> {
    VideoDeviceHandles h_{true};   /* locked per handle, not per thread */
public:
    const UINT token;
    explicit DeviceManager9(UINT t) : token(t) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDirect3DDeviceManager9 }); }
    HRESULT WINAPI ResetDevice(tt::IUnknown *device, UINT t) override
    {
        if (!device || t != token) return E_INVALIDARG;
        void *d = nullptr;
        if (device->QueryInterface(IID_IDirect3DDevice9_, &d) < 0 || !d) return E_INVALIDARG;
        h_.reset((tt::IUnknown *)d);
        return S_OK;
    }
    HRESULT WINAPI OpenDeviceHandle(HANDLE *h) override { return h_.open(h); }
    HRESULT WINAPI CloseDeviceHandle(HANDLE h) override { return h_.close(h); }
    HRESULT WINAPI TestDevice(HANDLE h) override { return h_.test(h); }
    HRESULT WINAPI LockDevice(HANDLE h, void **dev, BOOL block) override
    {
        if (!dev) return E_POINTER;
        *dev = nullptr;
        tt::IUnknown *state;
        HRESULT hr = h_.lock(h, block, IID_IDirect3DDevice9_, dev, &state);
        if (state) { d3d9_state_block_apply(state); state->Release(); }   /* undo what others drew with since */
        return hr;
    }
    /* save_state: capture the whole device state; the next LockDevice of this handle restores it */
    HRESULT WINAPI UnlockDevice(HANDLE h, BOOL save_state) override
    {
        void *state = nullptr;
        if (save_state) {
            tt::IUnknown *d;
            if (h_.device(h, &d) >= 0) {
                if (d3d9_create_state_block(d, &state) < 0) state = nullptr;
                d->Release();
            }
        }
        HRESULT hr = h_.unlock(h, (tt::IUnknown *)state);
        if (hr < 0 && state) tt_d3d::unk(state)->Release();
        return hr == VideoDeviceHandles::E_HANDLE_INVALID ? E_INVALIDARG : hr;   /* Windows: E_INVALIDARG */
    }
    HRESULT WINAPI GetVideoService(HANDLE h, const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        tt::IUnknown *d;
        HRESULT hr = h_.device(h, &d);
        if (hr < 0) return hr;
        hr = create_service(d, iid, out);
        d->Release();
        return hr;
    }
};
UINT next_token;
}   /* namespace */

static WINAPI HRESULT tt_DXVA2CreateDirect3DDeviceManager9(UINT *token, IDirect3DDeviceManager9_ **out)
{
    if (!token || !out) return E_POINTER;
    static const UINT seed = (UINT)(tt_qpc_100ns() / 10000) | 0x10000;   /* differs per process */
    DeviceManager9 *m = new DeviceManager9(seed + __atomic_add_fetch(&next_token, 1, __ATOMIC_RELAXED));
    *token = m->token;
    *out = m;
    return S_OK;
}
static WINAPI HRESULT tt_DXVA2CreateVideoService(tt::IUnknown *dev, const GUID *iid, void **out)
{
    if (out) *out = nullptr;
    if (!dev || !iid) return E_INVALIDARG;
    return create_service(dev, *iid, out);
}

/* ================================================================== physical monitors (DDC/CI) */

constexpr DWORD ERROR_GRAPHICS_I2C_ERROR_TRANSMITTING_DATA_ = 0xC0262582, ERROR_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_ = 0xC026258B;
struct PHYSICAL_MONITOR_ { HANDLE hPhysicalMonitor; WCHAR szPhysicalMonitorDescription[128]; };

namespace {
pthread_mutex_t phys_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<uintptr_t> phys_handles;   /* open physical monitor handles */
uintptr_t next_phys = 0x10;

bool valid_monitor(HMONITOR m)
{
    static void *slot;
    struct { DWORD cb; RECT r, w; DWORD flags; } mi = { sizeof(mi), {}, {}, 0 };   /* MONITORINFO */
    auto gmi = (BOOL (WINAPI *)(HMONITOR, void *))tt_cached_builtin(&slot, "user32", "GetMonitorInfoW");
    return m && gmi && gmi(m, &mi);
}
bool valid_physical(HANDLE h)
{
    tt::ScopedLock l(phys_lock);
    for (uintptr_t p : phys_handles) if (p == (uintptr_t)h) return true;
    return false;
}
/* a DDC/CI request on a physical monitor: the monitor never answers */
BOOL ddc(HANDLE h)
{
    tt_set_last_error(valid_physical(h) ? ERROR_GRAPHICS_I2C_ERROR_TRANSMITTING_DATA_ : ERROR_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_);
    return FALSE;
}
HMONITOR device_monitor(tt::IUnknown *dev)
{
    struct { UINT adapter; UINT type; HWND focus; DWORD flags; } cp = {};   /* D3DDEVICE_CREATION_PARAMETERS */
    void *d3d = nullptr;
    if (tt_d3d::call<HRESULT>(dev, 9, (void *)&cp) < 0 || tt_d3d::call<HRESULT>(dev, 6, &d3d) < 0 || !d3d) return nullptr;
    HMONITOR m = tt_d3d::call<HMONITOR>(d3d, 15, cp.adapter);   /* IDirect3D9::GetAdapterMonitor */
    tt_d3d::unk(d3d)->Release();
    return m;
}
}   /* namespace */

static WINAPI BOOL tt_GetNumberOfPhysicalMonitorsFromHMONITOR(HMONITOR m, DWORD *n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!valid_monitor(m)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *n = 1;
    return TRUE;
}
static WINAPI BOOL tt_GetPhysicalMonitorsFromHMONITOR(HMONITOR m, DWORD size, PHYSICAL_MONITOR_ *out)
{
    if (!out || size != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!valid_monitor(m)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    {
        tt::ScopedLock l(phys_lock);
        out->hPhysicalMonitor = (HANDLE)next_phys;
        phys_handles.push_back(next_phys);
        next_phys += 4;
    }
    static const char desc[] = "Generic PnP Monitor";
    for (size_t i = 0; i < sizeof(desc); i++) out->szPhysicalMonitorDescription[i] = (WCHAR)desc[i];
    return TRUE;
}
static WINAPI HRESULT tt_GetNumberOfPhysicalMonitorsFromIDirect3DDevice9(tt::IUnknown *dev, DWORD *n)
{
    if (!dev || !n) return E_POINTER;
    HMONITOR m = device_monitor(dev);
    if (!valid_monitor(m)) return E_INVALIDARG;
    *n = 1;
    return S_OK;
}
static WINAPI HRESULT tt_GetPhysicalMonitorsFromIDirect3DDevice9(tt::IUnknown *dev, DWORD size, PHYSICAL_MONITOR_ *out)
{
    if (!dev || !out) return E_POINTER;
    if (size != 1) return E_INVALIDARG;
    return tt_GetPhysicalMonitorsFromHMONITOR(device_monitor(dev), size, out) ? S_OK : E_INVALIDARG;
}
static WINAPI BOOL tt_DestroyPhysicalMonitor(HANDLE h)
{
    tt::ScopedLock l(phys_lock);
    for (size_t i = 0; i < phys_handles.size(); i++)
        if (phys_handles[i] == (uintptr_t)h) { phys_handles.erase(phys_handles.begin() + (long)i); return TRUE; }
    l.unlock();
    tt_set_last_error(ERROR_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_);
    return FALSE;
}
static WINAPI BOOL tt_DestroyPhysicalMonitors(DWORD size, PHYSICAL_MONITOR_ *a)
{
    if (!size || !a) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL ok = TRUE;
    for (DWORD i = 0; i < size; i++) ok &= tt_DestroyPhysicalMonitor(a[i].hPhysicalMonitor);
    return ok;
}

/* the DDC/CI requests: (name, parameters after the monitor handle) */
#define DDC_FN(name, ...) static WINAPI BOOL tt_##name(HANDLE h, ##__VA_ARGS__) { return ddc(h); }
DDC_FN(DegaussMonitor)
DDC_FN(GetCapabilitiesStringLength, DWORD *)
DDC_FN(CapabilitiesRequestAndCapabilitiesReply, char *, DWORD)
DDC_FN(GetMonitorBrightness, DWORD *, DWORD *, DWORD *)
DDC_FN(GetMonitorCapabilities, DWORD *, DWORD *)
DDC_FN(GetMonitorColorTemperature, int *)
DDC_FN(GetMonitorContrast, DWORD *, DWORD *, DWORD *)
DDC_FN(GetMonitorDisplayAreaPosition, int, DWORD *, DWORD *, DWORD *)
DDC_FN(GetMonitorDisplayAreaSize, int, DWORD *, DWORD *, DWORD *)
DDC_FN(GetMonitorRedGreenOrBlueDrive, int, DWORD *, DWORD *, DWORD *)
DDC_FN(GetMonitorRedGreenOrBlueGain, int, DWORD *, DWORD *, DWORD *)
DDC_FN(GetMonitorTechnologyType, int *)
DDC_FN(GetTimingReport, void *)
DDC_FN(GetVCPFeatureAndVCPFeatureReply, BYTE, int *, DWORD *, DWORD *)
DDC_FN(RestoreMonitorFactoryColorDefaults)
DDC_FN(RestoreMonitorFactoryDefaults)
DDC_FN(SaveCurrentMonitorSettings)
DDC_FN(SaveCurrentSettings)
DDC_FN(SetMonitorBrightness, DWORD)
DDC_FN(SetMonitorColorTemperature, int)
DDC_FN(SetMonitorContrast, DWORD)
DDC_FN(SetMonitorDisplayAreaPosition, int, DWORD)
DDC_FN(SetMonitorDisplayAreaSize, int, DWORD)
DDC_FN(SetMonitorRedGreenOrBlueDrive, int, DWORD)
DDC_FN(SetMonitorRedGreenOrBlueGain, int, DWORD)
DDC_FN(SetVCPFeature, BYTE, DWORD)
#undef DDC_FN

/* ================================================================== DXVA-HD (IDXVAHD_Device / IDXVAHD_VideoProcessor) */

struct DXVAHD_RATIONAL_ { UINT Numerator, Denominator; };
struct DXVAHD_CONTENT_DESC_ {
    UINT InputFrameFormat;
    DXVAHD_RATIONAL_ InputFrameRate;
    UINT InputWidth, InputHeight;
    DXVAHD_RATIONAL_ OutputFrameRate;
    UINT OutputWidth, OutputHeight;
};
struct DXVAHD_VPDEVCAPS_ {
    UINT DeviceType, DeviceCaps, FeatureCaps, FilterCaps, InputFormatCaps, InputPool;
    UINT OutputFormatCount, InputFormatCount, VideoProcessorCount, MaxInputStreams, MaxStreamStates;
};
struct DXVAHD_VPCAPS_ {
    GUID VPGuid;
    UINT PastFrames, FutureFrames, ProcessorCaps, ITelecineCaps, CustomRateCount;
};
struct DXVAHD_CUSTOM_RATE_DATA_ {
    DXVAHD_RATIONAL_ CustomRate;
    UINT OutputFrames;
    BOOL InputInterlaced;
    UINT InputFramesOrFields;
};
struct DXVAHD_FILTER_RANGE_DATA_ { INT Minimum, Maximum, Default; float Multiplier; };
struct DXVAHD_BLT_STATE_TARGET_RECT_DATA_ { BOOL Enable; RECT TargetRect; };
struct DXVAHD_BLT_STATE_BACKGROUND_COLOR_DATA_ { BOOL YCbCr; float c[4]; };
struct DXVAHD_BLT_STATE_OUTPUT_COLOR_SPACE_DATA_ { UINT Value; };
struct DXVAHD_BLT_STATE_ALPHA_FILL_DATA_ { UINT Mode, StreamNumber; };
struct DXVAHD_BLT_STATE_CONSTRICTION_DATA_ { BOOL Enable; SIZE Size; };
struct DXVAHD_BLT_STATE_PRIVATE_DATA_ { GUID Guid; UINT DataSize; void *pData; };
struct DXVAHD_STREAM_STATE_D3DFORMAT_DATA_ { UINT Format; };
struct DXVAHD_STREAM_STATE_FRAME_FORMAT_DATA_ { UINT FrameFormat; };
struct DXVAHD_STREAM_STATE_INPUT_COLOR_SPACE_DATA_ { UINT Value; };
struct DXVAHD_STREAM_STATE_OUTPUT_RATE_DATA_ { BOOL RepeatFrame; UINT OutputRate; DXVAHD_RATIONAL_ CustomRate; };
struct DXVAHD_STREAM_STATE_SOURCE_RECT_DATA_ { BOOL Enable; RECT SourceRect; };
struct DXVAHD_STREAM_STATE_DESTINATION_RECT_DATA_ { BOOL Enable; RECT DestinationRect; };
struct DXVAHD_STREAM_STATE_ALPHA_DATA_ { BOOL Enable; float Alpha; };
struct DXVAHD_STREAM_STATE_PALETTE_DATA_ { UINT Count; DWORD *pEntries; };
struct DXVAHD_STREAM_STATE_LUMA_KEY_DATA_ { BOOL Enable; float Lower, Upper; };
struct DXVAHD_STREAM_STATE_ASPECT_RATIO_DATA_ { BOOL Enable; DXVAHD_RATIONAL_ SourceAspectRatio, DestinationAspectRatio; };
struct DXVAHD_STREAM_STATE_FILTER_DATA_ { BOOL Enable; INT Level; };
struct DXVAHD_STREAM_STATE_PRIVATE_DATA_ { GUID Guid; UINT DataSize; void *pData; };
struct DXVAHD_STREAM_DATA_ {
    BOOL Enable;
    UINT OutputIndex, InputFrameOrField, PastFrames, FutureFrames;
    void **ppPastSurfaces;
    void *pInputSurface;
    void **ppFutureSurfaces;
};
static_assert(sizeof(DXVAHD_CONTENT_DESC_) == 36, "DXVAHD_CONTENT_DESC layout");
static_assert(sizeof(DXVAHD_VPDEVCAPS_) == 44, "DXVAHD_VPDEVCAPS layout");
static_assert(sizeof(DXVAHD_VPCAPS_) == 36, "DXVAHD_VPCAPS layout");
static_assert(sizeof(DXVAHD_CUSTOM_RATE_DATA_) == 20, "DXVAHD_CUSTOM_RATE_DATA layout");
static_assert(sizeof(DXVAHD_FILTER_RANGE_DATA_) == 16, "DXVAHD_FILTER_RANGE_DATA layout");
static_assert(sizeof(DXVAHD_STREAM_DATA_) == (TT_64 ? 48 : 32), "DXVAHD_STREAM_DATA layout");

typedef HRESULT (WINAPI *PDXVAHDSW_Plugin_)(UINT Size, void *pCallbacks);
struct DXVAHDSW_CALLBACKS_ {
    HRESULT (WINAPI *CreateDevice)(void *pD3DDevice, HANDLE *phDevice);
    HRESULT (WINAPI *ProposeVideoPrivateFormat)(HANDLE hDevice, UINT *pFormat);
    HRESULT (WINAPI *GetVideoProcessorDeviceCaps)(HANDLE hDevice, const DXVAHD_CONTENT_DESC_ *pContentDesc, UINT Usage, DXVAHD_VPDEVCAPS_ *pCaps);
    HRESULT (WINAPI *GetVideoProcessorOutputFormats)(HANDLE hDevice, const DXVAHD_CONTENT_DESC_ *pContentDesc, UINT Usage, UINT Count, UINT *pFormats);
    HRESULT (WINAPI *GetVideoProcessorInputFormats)(HANDLE hDevice, const DXVAHD_CONTENT_DESC_ *pContentDesc, UINT Usage, UINT Count, UINT *pFormats);
    HRESULT (WINAPI *GetVideoProcessorCaps)(HANDLE hDevice, const DXVAHD_CONTENT_DESC_ *pContentDesc, UINT Usage, UINT Count, DXVAHD_VPCAPS_ *pCaps);
    HRESULT (WINAPI *GetVideoProcessorCustomRates)(HANDLE hDevice, const GUID *pVPGuid, UINT Count, DXVAHD_CUSTOM_RATE_DATA_ *pRates);
    HRESULT (WINAPI *GetVideoProcessorFilterRange)(HANDLE hDevice, UINT Filter, DXVAHD_FILTER_RANGE_DATA_ *pRange);
    HRESULT (WINAPI *DestroyDevice)(HANDLE hDevice);
    HRESULT (WINAPI *CreateVideoProcessor)(HANDLE hDevice, const GUID *pVPGuid, HANDLE *phVideoProcessor);
    HRESULT (WINAPI *SetVideoProcessBltState)(HANDLE hVideoProcessor, UINT State, UINT DataSize, const void *pData);
    HRESULT (WINAPI *GetVideoProcessBltStatePrivate)(HANDLE hVideoProcessor, DXVAHD_BLT_STATE_PRIVATE_DATA_ *pData);
    HRESULT (WINAPI *SetVideoProcessStreamState)(HANDLE hVideoProcessor, UINT StreamNumber, UINT State, UINT DataSize, const void *pData);
    HRESULT (WINAPI *GetVideoProcessStreamStatePrivate)(HANDLE hVideoProcessor, UINT StreamNumber, DXVAHD_STREAM_STATE_PRIVATE_DATA_ *pData);
    HRESULT (WINAPI *VideoProcessBltHD)(HANDLE hVideoProcessor, void *pOutputSurface, UINT OutputFrame, UINT StreamCount, const DXVAHD_STREAM_DATA_ *pStreams);
    HRESULT (WINAPI *DestroyVideoProcessor)(HANDLE hVideoProcessor);
};

struct IDXVAHD_VideoProcessor_ : tt::IUnknown {
    virtual HRESULT WINAPI SetVideoProcessBltState(UINT state, UINT size, const void *data) = 0;
    virtual HRESULT WINAPI GetVideoProcessBltState(UINT state, UINT size, void *data) = 0;
    virtual HRESULT WINAPI SetVideoProcessStreamState(UINT stream, UINT state, UINT size, const void *data) = 0;
    virtual HRESULT WINAPI GetVideoProcessStreamState(UINT stream, UINT state, UINT size, void *data) = 0;
    virtual HRESULT WINAPI VideoProcessBltHD(void *out_surface, UINT out_frame, UINT stream_count, const DXVAHD_STREAM_DATA_ *streams) = 0;
};
struct IDXVAHD_Device_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateVideoSurface(UINT w, UINT h, UINT fmt, UINT pool, DWORD usage, UINT type, UINT num_surfaces, void **surfaces, HANDLE *shared) = 0;
    virtual HRESULT WINAPI GetVideoProcessorDeviceCaps(DXVAHD_VPDEVCAPS_ *caps) = 0;
    virtual HRESULT WINAPI GetVideoProcessorOutputFormats(UINT count, UINT *formats) = 0;
    virtual HRESULT WINAPI GetVideoProcessorInputFormats(UINT count, UINT *formats) = 0;
    virtual HRESULT WINAPI GetVideoProcessorCaps(UINT count, DXVAHD_VPCAPS_ *caps) = 0;
    virtual HRESULT WINAPI GetVideoProcessorCustomRates(const GUID *vp_guid, UINT count, DXVAHD_CUSTOM_RATE_DATA_ *rates) = 0;
    virtual HRESULT WINAPI GetVideoProcessorFilterRange(UINT filter, DXVAHD_FILTER_RANGE_DATA_ *range) = 0;
    virtual HRESULT WINAPI CreateVideoProcessor(const GUID *vp_guid, IDXVAHD_VideoProcessor_ **vp) = 0;
};

namespace {
constexpr UINT dxvahd_fcc(char a, char b, char c, char d)
{ return (UINT)(BYTE)a | (UINT)(BYTE)b << 8 | (UINT)(BYTE)c << 16 | (UINT)(BYTE)d << 24; }

static const UINT dxvahd_output_formats[] = { 22 /* D3DFMT_X8R8G8B8 */, 21 /* D3DFMT_A8R8G8B8 */ };
static const UINT dxvahd_input_formats[] = {
    22 /* D3DFMT_X8R8G8B8 */, 21 /* D3DFMT_A8R8G8B8 */,
    dxvahd_fcc('N','V','1','2'), dxvahd_fcc('Y','U','Y','2'), dxvahd_fcc('Y','V','1','2')
};
constexpr UINT DXVAHD_MAX_STREAMS_ = 8;

static bool dxvahd_builtin_filter_range(UINT filter, DXVAHD_FILTER_RANGE_DATA_ *r)
{
    switch (filter) {
    case 0 /* BRIGHTNESS */: *r = { -100, 100, 0, 1.0f }; return true;
    case 1 /* CONTRAST */:   *r = { 0, 200, 100, 0.01f }; return true;
    case 2 /* HUE */:        *r = { -180, 180, 0, 1.0f }; return true;
    case 3 /* SATURATION */: *r = { 0, 200, 100, 0.01f }; return true;
    }
    return false;
}

class DxvahdDevice;

class DxvahdVideoProcessor final : public tt::Com<DxvahdVideoProcessor, IDXVAHD_VideoProcessor_> {
    struct StreamState {
        DXVAHD_STREAM_STATE_D3DFORMAT_DATA_ fmt = { 0 };
        DXVAHD_STREAM_STATE_FRAME_FORMAT_DATA_ frame_fmt = { 0 };
        DXVAHD_STREAM_STATE_INPUT_COLOR_SPACE_DATA_ color_space = { 0 };
        DXVAHD_STREAM_STATE_OUTPUT_RATE_DATA_ output_rate = { FALSE, 0, { 0, 0 } };
        DXVAHD_STREAM_STATE_SOURCE_RECT_DATA_ src_rect = { FALSE, {} };
        DXVAHD_STREAM_STATE_DESTINATION_RECT_DATA_ dst_rect = { FALSE, {} };
        DXVAHD_STREAM_STATE_ALPHA_DATA_ alpha = { FALSE, 1.0f };
        std::vector<DWORD> palette;
        DXVAHD_STREAM_STATE_LUMA_KEY_DATA_ luma_key = { FALSE, 0.0f, 0.0f };
        DXVAHD_STREAM_STATE_ASPECT_RATIO_DATA_ aspect = { FALSE, { 1, 1 }, { 1, 1 } };
        DXVAHD_STREAM_STATE_FILTER_DATA_ filters[7] = {
            { FALSE, 0 }, { FALSE, 100 }, { FALSE, 0 }, { FALSE, 100 },
            { FALSE, 0 }, { FALSE, 0 }, { FALSE, 0 }
        };
    };

    DxvahdDevice *dev_;
    HANDLE sw_vp_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DXVAHD_BLT_STATE_TARGET_RECT_DATA_ target_rect_ = { FALSE, {} };
    DXVAHD_BLT_STATE_BACKGROUND_COLOR_DATA_ bg_color_ = { FALSE, { 0.0f, 0.0f, 0.0f, 1.0f } };
    DXVAHD_BLT_STATE_OUTPUT_COLOR_SPACE_DATA_ out_cs_ = { 0 };
    DXVAHD_BLT_STATE_ALPHA_FILL_DATA_ alpha_fill_ = { 0 /* OPAQUE */, 0 };
    DXVAHD_BLT_STATE_CONSTRICTION_DATA_ constriction_ = { FALSE, { 1, 1 } };
    std::vector<StreamState> streams_;

public:
    DxvahdVideoProcessor(DxvahdDevice *dev, HANDLE sw_vp, UINT max_streams);
    ~DxvahdVideoProcessor();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDXVAHD_VideoProcessor }); }
    HRESULT WINAPI SetVideoProcessBltState(UINT state, UINT size, const void *data) override;
    HRESULT WINAPI GetVideoProcessBltState(UINT state, UINT size, void *data) override;
    HRESULT WINAPI SetVideoProcessStreamState(UINT stream, UINT state, UINT size, const void *data) override;
    HRESULT WINAPI GetVideoProcessStreamState(UINT stream, UINT state, UINT size, void *data) override;
    HRESULT WINAPI VideoProcessBltHD(void *out_surface, UINT out_frame, UINT stream_count, const DXVAHD_STREAM_DATA_ *streams) override;
};

class DxvahdDevice final : public tt::Com<DxvahdDevice, IDXVAHD_Device_> {
public:
    tt::IUnknown *d3d_dev_;
    DXVAHD_CONTENT_DESC_ desc_;
    UINT usage_;
    bool has_plugin_;
    DXVAHDSW_CALLBACKS_ cbs_;
    HANDLE sw_dev_;

    DxvahdDevice(tt::IUnknown *d3d_dev, const DXVAHD_CONTENT_DESC_ &desc, UINT usage, bool has_plugin,
                 const DXVAHDSW_CALLBACKS_ &cbs, HANDLE sw_dev)
        : d3d_dev_(d3d_dev), desc_(desc), usage_(usage), has_plugin_(has_plugin), cbs_(cbs), sw_dev_(sw_dev) {}
    ~DxvahdDevice()
    {
        if (has_plugin_ && cbs_.DestroyDevice && sw_dev_) cbs_.DestroyDevice(sw_dev_);
        d3d_dev_->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDXVAHD_Device }); }
    HRESULT WINAPI CreateVideoSurface(UINT w, UINT h, UINT fmt, UINT pool, DWORD, UINT type, UINT num_surfaces,
                                      void **surfaces, HANDLE *shared) override
    {
        if (!surfaces) return E_POINTER;
        if (!num_surfaces || num_surfaces > 0xFFFF || type > 2 || !w || !h) return E_INVALIDARG;
        if (shared && num_surfaces > 1) return E_INVALIDARG;
        if (type == 1 /* VIDEO_INPUT_PRIVATE */ && has_plugin_ && cbs_.ProposeVideoPrivateFormat) {
            HRESULT hr = cbs_.ProposeVideoPrivateFormat(sw_dev_, &fmt);
            if (hr < 0) return hr;
        }
        memset(surfaces, 0, num_surfaces * sizeof(*surfaces));
        for (UINT i = 0; i < num_surfaces; i++) {
            HRESULT hr = (type == 2 /* VIDEO_OUTPUT */)
                ? d3d9_create_render_target(d3d_dev_, w, h, fmt, &surfaces[i], shared)
                : d3d9_create_offscreen(d3d_dev_, w, h, fmt, pool, &surfaces[i], shared);
            if (hr < 0) {
                for (UINT j = 0; j < i; j++) { if (surfaces[j]) tt_d3d::unk(surfaces[j])->Release(); surfaces[j] = nullptr; }
                surfaces[i] = nullptr;
                return hr;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetVideoProcessorDeviceCaps(DXVAHD_VPDEVCAPS_ *caps) override
    {
        if (!caps) return E_POINTER;
        if (has_plugin_) return cbs_.GetVideoProcessorDeviceCaps(sw_dev_, &desc_, usage_, caps);
        memset(caps, 0, sizeof *caps);
        caps->DeviceType = 1 /* DXVAHD_DEVICE_TYPE_SOFTWARE */;
        caps->DeviceCaps = 0x4 | 0x8;   /* RGB_RANGE_CONVERSION | YCbCr_MATRIX_CONVERSION */
        caps->FeatureCaps = 0x1;        /* ALPHA_FILL */
        caps->FilterCaps = 0x1 | 0x2 | 0x4 | 0x8;   /* BRIGHTNESS | CONTRAST | HUE | SATURATION */
        caps->InputPool = 0;            /* D3DPOOL_DEFAULT */
        caps->OutputFormatCount = (UINT)(sizeof(dxvahd_output_formats) / sizeof(dxvahd_output_formats[0]));
        caps->InputFormatCount = (UINT)(sizeof(dxvahd_input_formats) / sizeof(dxvahd_input_formats[0]));
        caps->VideoProcessorCount = 1;
        caps->MaxInputStreams = DXVAHD_MAX_STREAMS_;
        caps->MaxStreamStates = DXVAHD_MAX_STREAMS_;
        return S_OK;
    }
    HRESULT WINAPI GetVideoProcessorOutputFormats(UINT count, UINT *formats) override
    {
        if (!formats) return E_POINTER;
        if (!count) return E_INVALIDARG;
        if (has_plugin_) return cbs_.GetVideoProcessorOutputFormats(sw_dev_, &desc_, usage_, count, formats);
        constexpr UINT n = (UINT)(sizeof(dxvahd_output_formats) / sizeof(dxvahd_output_formats[0]));
        if (count != n) return E_INVALIDARG;
        memcpy(formats, dxvahd_output_formats, sizeof(dxvahd_output_formats));
        return S_OK;
    }
    HRESULT WINAPI GetVideoProcessorInputFormats(UINT count, UINT *formats) override
    {
        if (!formats) return E_POINTER;
        if (!count) return E_INVALIDARG;
        if (has_plugin_) return cbs_.GetVideoProcessorInputFormats(sw_dev_, &desc_, usage_, count, formats);
        constexpr UINT n = (UINT)(sizeof(dxvahd_input_formats) / sizeof(dxvahd_input_formats[0]));
        if (count != n) return E_INVALIDARG;
        memcpy(formats, dxvahd_input_formats, sizeof(dxvahd_input_formats));
        return S_OK;
    }
    HRESULT WINAPI GetVideoProcessorCaps(UINT count, DXVAHD_VPCAPS_ *caps) override
    {
        if (!caps) return E_POINTER;
        if (!count) return E_INVALIDARG;
        if (has_plugin_) return cbs_.GetVideoProcessorCaps(sw_dev_, &desc_, usage_, count, caps);
        if (count != 1) return E_INVALIDARG;
        memset(caps, 0, sizeof *caps);
        caps->VPGuid = DXVA2_VideoProcSoftwareDevice_;
        caps->ProcessorCaps = 0x1 | 0x2;   /* DEINTERLACE_BLEND | DEINTERLACE_BOB */
        return S_OK;
    }
    HRESULT WINAPI GetVideoProcessorCustomRates(const GUID *vp_guid, UINT count, DXVAHD_CUSTOM_RATE_DATA_ *rates) override
    {
        if (!vp_guid || !rates) return E_POINTER;
        if (!count) return E_INVALIDARG;
        if (has_plugin_) return cbs_.GetVideoProcessorCustomRates(sw_dev_, vp_guid, count, rates);
        return E_INVALIDARG;   /* CustomRateCount is 0 */
    }
    HRESULT WINAPI GetVideoProcessorFilterRange(UINT filter, DXVAHD_FILTER_RANGE_DATA_ *range) override
    {
        if (!range) return E_POINTER;
        if (has_plugin_) return cbs_.GetVideoProcessorFilterRange(sw_dev_, filter, range);
        return dxvahd_builtin_filter_range(filter, range) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CreateVideoProcessor(const GUID *vp_guid, IDXVAHD_VideoProcessor_ **vp) override
    {
        if (vp) *vp = nullptr;
        if (!vp_guid || !vp) return E_POINTER;
        HANDLE sw_vp = nullptr;
        UINT max_streams = DXVAHD_MAX_STREAMS_;
        if (has_plugin_) {
            DXVAHD_VPDEVCAPS_ caps = {};
            if (cbs_.GetVideoProcessorDeviceCaps(sw_dev_, &desc_, usage_, &caps) >= 0 && caps.MaxStreamStates) {
                max_streams = caps.MaxStreamStates > 64 ? 64 : caps.MaxStreamStates;
            }
            HRESULT hr = cbs_.CreateVideoProcessor(sw_dev_, vp_guid, &sw_vp);
            if (hr < 0) return hr;
        } else {
            if (!(*vp_guid == DXVA2_VideoProcSoftwareDevice_)) return E_INVALIDARG;
        }
        *vp = new DxvahdVideoProcessor(this, sw_vp, max_streams);
        return S_OK;
    }
};

DxvahdVideoProcessor::DxvahdVideoProcessor(DxvahdDevice *dev, HANDLE sw_vp, UINT max_streams)
    : dev_(dev), sw_vp_(sw_vp), streams_(max_streams ? max_streams : 1)
{
    dev_->AddRef();
}
DxvahdVideoProcessor::~DxvahdVideoProcessor()
{
    if (dev_->has_plugin_ && dev_->cbs_.DestroyVideoProcessor && sw_vp_) dev_->cbs_.DestroyVideoProcessor(sw_vp_);
    dev_->Release();
}
HRESULT WINAPI DxvahdVideoProcessor::SetVideoProcessBltState(UINT state, UINT size, const void *data)
{
    if (!data) return E_POINTER;
    if (state == 1000 /* PRIVATE */) {
        if (size != sizeof(DXVAHD_BLT_STATE_PRIVATE_DATA_)) return E_INVALIDARG;
        if (!dev_->has_plugin_) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        return dev_->cbs_.SetVideoProcessBltState(sw_vp_, state, size, data);
    }
    /* Validate state, size, and field constraints before invoking any plugin or mutating cache. */
    DXVAHD_BLT_STATE_TARGET_RECT_DATA_ target_rect = {};
    DXVAHD_BLT_STATE_BACKGROUND_COLOR_DATA_ bg_color = {};
    DXVAHD_BLT_STATE_OUTPUT_COLOR_SPACE_DATA_ out_cs = {};
    DXVAHD_BLT_STATE_ALPHA_FILL_DATA_ alpha_fill = {};
    DXVAHD_BLT_STATE_CONSTRICTION_DATA_ constriction = {};
    switch (state) {
    case 0 /* TARGET_RECT */:
        if (size != sizeof(target_rect)) return E_INVALIDARG;
        memcpy(&target_rect, data, sizeof(target_rect));
        break;
    case 1 /* BACKGROUND_COLOR */:
        if (size != sizeof(bg_color)) return E_INVALIDARG;
        memcpy(&bg_color, data, sizeof(bg_color));
        break;
    case 2 /* OUTPUT_COLOR_SPACE */:
        if (size != sizeof(out_cs)) return E_INVALIDARG;
        memcpy(&out_cs, data, sizeof(out_cs));
        break;
    case 3 /* ALPHA_FILL */:
        if (size != sizeof(alpha_fill)) return E_INVALIDARG;
        memcpy(&alpha_fill, data, sizeof(alpha_fill));
        if (alpha_fill.Mode > 3 || (alpha_fill.Mode == 3 && alpha_fill.StreamNumber >= streams_.size())) return E_INVALIDARG;
        break;
    case 4 /* CONSTRICTION */:
        if (size != sizeof(constriction)) return E_INVALIDARG;
        memcpy(&constriction, data, sizeof(constriction));
        if (constriction.Enable && (constriction.Size.cx <= 0 || constriction.Size.cy <= 0)) return E_INVALIDARG;
        break;
    default:
        return E_INVALIDARG;
    }
    tt::ScopedLock l(lock_);
    if (dev_->has_plugin_) {
        HRESULT hr = dev_->cbs_.SetVideoProcessBltState(sw_vp_, state, size, data);
        if (hr < 0) return hr;
    }
    switch (state) {
    case 0: target_rect_ = target_rect; break;
    case 1: bg_color_ = bg_color; break;
    case 2: out_cs_ = out_cs; break;
    case 3: alpha_fill_ = alpha_fill; break;
    case 4: constriction_ = constriction; break;
    }
    return S_OK;
}
HRESULT WINAPI DxvahdVideoProcessor::GetVideoProcessBltState(UINT state, UINT size, void *data)
{
    if (!data) return E_POINTER;
    if (state == 1000 /* PRIVATE */) {
        if (size != sizeof(DXVAHD_BLT_STATE_PRIVATE_DATA_)) return E_INVALIDARG;
        if (dev_->has_plugin_ && dev_->cbs_.GetVideoProcessBltStatePrivate)
            return dev_->cbs_.GetVideoProcessBltStatePrivate(sw_vp_, (DXVAHD_BLT_STATE_PRIVATE_DATA_ *)data);
        return E_INVALIDARG;
    }
    tt::ScopedLock l(lock_);
    switch (state) {
    case 0: if (size != sizeof(target_rect_)) return E_INVALIDARG; memcpy(data, &target_rect_, sizeof(target_rect_)); return S_OK;
    case 1: if (size != sizeof(bg_color_)) return E_INVALIDARG; memcpy(data, &bg_color_, sizeof(bg_color_)); return S_OK;
    case 2: if (size != sizeof(out_cs_)) return E_INVALIDARG; memcpy(data, &out_cs_, sizeof(out_cs_)); return S_OK;
    case 3: if (size != sizeof(alpha_fill_)) return E_INVALIDARG; memcpy(data, &alpha_fill_, sizeof(alpha_fill_)); return S_OK;
    case 4: if (size != sizeof(constriction_)) return E_INVALIDARG; memcpy(data, &constriction_, sizeof(constriction_)); return S_OK;
    default: return E_INVALIDARG;
    }
}
HRESULT WINAPI DxvahdVideoProcessor::SetVideoProcessStreamState(UINT stream, UINT state, UINT size, const void *data)
{
    if (!data) return E_POINTER;
    if (stream >= streams_.size()) return E_INVALIDARG;
    if (state == 1000 /* PRIVATE */) {
        if (size != sizeof(DXVAHD_STREAM_STATE_PRIVATE_DATA_)) return E_INVALIDARG;
        if (!dev_->has_plugin_) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        return dev_->cbs_.SetVideoProcessStreamState(sw_vp_, stream, state, size, data);
    }
    /* Validate state, size, and field constraints before invoking any plugin or mutating cache. */
    DXVAHD_STREAM_STATE_D3DFORMAT_DATA_ fmt = {};
    DXVAHD_STREAM_STATE_FRAME_FORMAT_DATA_ frame_fmt = {};
    DXVAHD_STREAM_STATE_INPUT_COLOR_SPACE_DATA_ color_space = {};
    DXVAHD_STREAM_STATE_OUTPUT_RATE_DATA_ output_rate = {};
    DXVAHD_STREAM_STATE_SOURCE_RECT_DATA_ src_rect = {};
    DXVAHD_STREAM_STATE_DESTINATION_RECT_DATA_ dst_rect = {};
    DXVAHD_STREAM_STATE_ALPHA_DATA_ alpha = {};
    DXVAHD_STREAM_STATE_PALETTE_DATA_ palette = {};
    DXVAHD_STREAM_STATE_LUMA_KEY_DATA_ luma_key = {};
    DXVAHD_STREAM_STATE_ASPECT_RATIO_DATA_ aspect = {};
    DXVAHD_STREAM_STATE_FILTER_DATA_ filter_data = {};
    switch (state) {
    case 0 /* D3DFORMAT */:
        if (size != sizeof(fmt)) return E_INVALIDARG;
        memcpy(&fmt, data, sizeof(fmt));
        break;
    case 1 /* FRAME_FORMAT */:
        if (size != sizeof(frame_fmt)) return E_INVALIDARG;
        memcpy(&frame_fmt, data, sizeof(frame_fmt));
        if (frame_fmt.FrameFormat > 2) return E_INVALIDARG;
        break;
    case 2 /* INPUT_COLOR_SPACE */:
        if (size != sizeof(color_space)) return E_INVALIDARG;
        memcpy(&color_space, data, sizeof(color_space));
        break;
    case 3 /* OUTPUT_RATE */:
        if (size != sizeof(output_rate)) return E_INVALIDARG;
        memcpy(&output_rate, data, sizeof(output_rate));
        if (output_rate.OutputRate > 2) return E_INVALIDARG;
        break;
    case 4 /* SOURCE_RECT */:
        if (size != sizeof(src_rect)) return E_INVALIDARG;
        memcpy(&src_rect, data, sizeof(src_rect));
        break;
    case 5 /* DESTINATION_RECT */:
        if (size != sizeof(dst_rect)) return E_INVALIDARG;
        memcpy(&dst_rect, data, sizeof(dst_rect));
        break;
    case 6 /* ALPHA */:
        if (size != sizeof(alpha)) return E_INVALIDARG;
        memcpy(&alpha, data, sizeof(alpha));
        if (alpha.Enable && !(alpha.Alpha >= 0.0f && alpha.Alpha <= 1.0f)) return E_INVALIDARG;
        break;
    case 7 /* PALETTE */:
        if (size != sizeof(palette)) return E_INVALIDARG;
        memcpy(&palette, data, sizeof(palette));
        if (palette.Count > 256 || (palette.Count && !palette.pEntries)) return E_INVALIDARG;
        break;
    case 8 /* LUMA_KEY */:
        if (size != sizeof(luma_key)) return E_INVALIDARG;
        memcpy(&luma_key, data, sizeof(luma_key));
        break;
    case 9 /* ASPECT_RATIO */:
        if (size != sizeof(aspect)) return E_INVALIDARG;
        memcpy(&aspect, data, sizeof(aspect));
        break;
    case 100: case 101: case 102: case 103: case 104: case 105: case 106: {
        UINT idx = state - 100;
        if (size != sizeof(filter_data)) return E_INVALIDARG;
        memcpy(&filter_data, data, sizeof(filter_data));
        if (!dev_->has_plugin_) {
            DXVAHD_FILTER_RANGE_DATA_ r;
            if (!dxvahd_builtin_filter_range(idx, &r)) return E_INVALIDARG;
            if (filter_data.Enable && (filter_data.Level < r.Minimum || filter_data.Level > r.Maximum)) return E_INVALIDARG;
        }
        break;
    }
    default:
        return E_INVALIDARG;
    }
    tt::ScopedLock l(lock_);
    if (dev_->has_plugin_) {
        HRESULT hr = dev_->cbs_.SetVideoProcessStreamState(sw_vp_, stream, state, size, data);
        if (hr < 0) return hr;
    }
    StreamState &s = streams_[stream];
    switch (state) {
    case 0: s.fmt = fmt; break;
    case 1: s.frame_fmt = frame_fmt; break;
    case 2: s.color_space = color_space; break;
    case 3: s.output_rate = output_rate; break;
    case 4: s.src_rect = src_rect; break;
    case 5: s.dst_rect = dst_rect; break;
    case 6: s.alpha = alpha; break;
    case 7:
        if (palette.Count) s.palette.assign(palette.pEntries, palette.pEntries + palette.Count);
        else s.palette.clear();
        break;
    case 8: s.luma_key = luma_key; break;
    case 9: s.aspect = aspect; break;
    case 100: case 101: case 102: case 103: case 104: case 105: case 106:
        s.filters[state - 100] = filter_data;
        break;
    }
    return S_OK;
}
HRESULT WINAPI DxvahdVideoProcessor::GetVideoProcessStreamState(UINT stream, UINT state, UINT size, void *data)
{
    if (!data) return E_POINTER;
    if (stream >= streams_.size()) return E_INVALIDARG;
    if (state == 1000 /* PRIVATE */) {
        if (size != sizeof(DXVAHD_STREAM_STATE_PRIVATE_DATA_)) return E_INVALIDARG;
        if (dev_->has_plugin_ && dev_->cbs_.GetVideoProcessStreamStatePrivate)
            return dev_->cbs_.GetVideoProcessStreamStatePrivate(sw_vp_, stream, (DXVAHD_STREAM_STATE_PRIVATE_DATA_ *)data);
        return E_INVALIDARG;
    }
    tt::ScopedLock l(lock_);
    const StreamState &s = streams_[stream];
    switch (state) {
    case 0: if (size != sizeof(s.fmt)) return E_INVALIDARG; memcpy(data, &s.fmt, sizeof(s.fmt)); return S_OK;
    case 1: if (size != sizeof(s.frame_fmt)) return E_INVALIDARG; memcpy(data, &s.frame_fmt, sizeof(s.frame_fmt)); return S_OK;
    case 2: if (size != sizeof(s.color_space)) return E_INVALIDARG; memcpy(data, &s.color_space, sizeof(s.color_space)); return S_OK;
    case 3: if (size != sizeof(s.output_rate)) return E_INVALIDARG; memcpy(data, &s.output_rate, sizeof(s.output_rate)); return S_OK;
    case 4: if (size != sizeof(s.src_rect)) return E_INVALIDARG; memcpy(data, &s.src_rect, sizeof(s.src_rect)); return S_OK;
    case 5: if (size != sizeof(s.dst_rect)) return E_INVALIDARG; memcpy(data, &s.dst_rect, sizeof(s.dst_rect)); return S_OK;
    case 6: if (size != sizeof(s.alpha)) return E_INVALIDARG; memcpy(data, &s.alpha, sizeof(s.alpha)); return S_OK;
    case 7: {
        if (size != sizeof(DXVAHD_STREAM_STATE_PALETTE_DATA_)) return E_INVALIDARG;
        DXVAHD_STREAM_STATE_PALETTE_DATA_ *d = (DXVAHD_STREAM_STATE_PALETTE_DATA_ *)data;
        if (d->Count && !d->pEntries) return E_POINTER;
        UINT copy = d->Count < (UINT)s.palette.size() ? d->Count : (UINT)s.palette.size();
        if (copy) memcpy(d->pEntries, s.palette.data(), copy * sizeof(DWORD));
        d->Count = (UINT)s.palette.size();
        return S_OK;
    }
    case 8: if (size != sizeof(s.luma_key)) return E_INVALIDARG; memcpy(data, &s.luma_key, sizeof(s.luma_key)); return S_OK;
    case 9: if (size != sizeof(s.aspect)) return E_INVALIDARG; memcpy(data, &s.aspect, sizeof(s.aspect)); return S_OK;
    case 100: case 101: case 102: case 103: case 104: case 105: case 106: {
        UINT idx = state - 100;
        if (size != sizeof(DXVAHD_STREAM_STATE_FILTER_DATA_)) return E_INVALIDARG;
        DXVAHD_FILTER_RANGE_DATA_ r;
        if (!dev_->has_plugin_ && !dxvahd_builtin_filter_range(idx, &r)) return E_INVALIDARG;
        memcpy(data, &s.filters[idx], sizeof(s.filters[idx]));
        return S_OK;
    }
    default: return E_INVALIDARG;
    }
}
HRESULT WINAPI DxvahdVideoProcessor::VideoProcessBltHD(void *out_surface, UINT out_frame, UINT stream_count, const DXVAHD_STREAM_DATA_ *streams)
{
    if (!out_surface || !streams) return E_POINTER;
    if (!stream_count || stream_count > streams_.size()) return E_INVALIDARG;
    for (UINT i = 0; i < stream_count; i++) {
        if (streams[i].Enable && !streams[i].pInputSurface) return E_INVALIDARG;
        if (streams[i].PastFrames && !streams[i].ppPastSurfaces) return E_INVALIDARG;
        if (streams[i].FutureFrames && !streams[i].ppFutureSurfaces) return E_INVALIDARG;
    }
    if (dev_->has_plugin_)
        return dev_->cbs_.VideoProcessBltHD(sw_vp_, out_surface, out_frame, stream_count, streams);

    /* Snapshot source/dest rects under lock, then invoke StretchRect on D3D9 device if available. */
    DXVAHD_BLT_STATE_TARGET_RECT_DATA_ target_rect;
    std::vector<DXVAHD_STREAM_STATE_SOURCE_RECT_DATA_> src_rects(stream_count);
    std::vector<DXVAHD_STREAM_STATE_DESTINATION_RECT_DATA_> dst_rects(stream_count);
    {
        tt::ScopedLock l(lock_);
        target_rect = target_rect_;
        for (UINT i = 0; i < stream_count; i++) {
            src_rects[i] = streams_[i].src_rect;
            dst_rects[i] = streams_[i].dst_rect;
        }
    }
    void **vtbl = *(void ***)dev_->d3d_dev_;
    if (vtbl && vtbl[34]) {
        for (UINT i = 0; i < stream_count; i++) {
            if (!streams[i].Enable) continue;
            const RECT *sr = src_rects[i].Enable ? &src_rects[i].SourceRect : nullptr;
            const RECT *dr = dst_rects[i].Enable ? &dst_rects[i].DestinationRect
                           : (target_rect.Enable ? &target_rect.TargetRect : nullptr);
            HRESULT hr = d3d9_stretch_rect(dev_->d3d_dev_, streams[i].pInputSurface, sr, out_surface, dr, 2 /* D3DTEXF_LINEAR */);
            if (hr < 0) return hr;
        }
    }
    return S_OK;
}
}   /* namespace */

static WINAPI HRESULT tt_DXVAHD_CreateDevice(tt::IUnknown *d3d_dev, const DXVAHD_CONTENT_DESC_ *desc, UINT usage,
                                             PDXVAHDSW_Plugin_ plugin, IDXVAHD_Device_ **out)
{
    if (out) *out = nullptr;
    if (!d3d_dev || !desc || !out) return E_POINTER;
    if (usage > 2 || desc->InputFrameFormat > 2) return E_INVALIDARG;
    void *d = nullptr;
    HRESULT hr = d3d_dev->QueryInterface(IID_IDirect3DDevice9Ex_, &d);
    if (hr < 0 || !d) return hr < 0 ? hr : E_NOINTERFACE;

    DXVAHDSW_CALLBACKS_ cbs = {};
    HANDLE sw_dev = nullptr;
    if (plugin) {
        hr = plugin(sizeof(cbs), &cbs);
        if (hr < 0) { tt_d3d::unk(d)->Release(); return hr; }
        if (!cbs.CreateDevice || !cbs.GetVideoProcessorDeviceCaps || !cbs.GetVideoProcessorOutputFormats ||
            !cbs.GetVideoProcessorInputFormats || !cbs.GetVideoProcessorCaps || !cbs.GetVideoProcessorCustomRates ||
            !cbs.GetVideoProcessorFilterRange || !cbs.DestroyDevice || !cbs.CreateVideoProcessor ||
            !cbs.SetVideoProcessBltState || !cbs.SetVideoProcessStreamState || !cbs.VideoProcessBltHD ||
            !cbs.DestroyVideoProcessor) {
            tt_d3d::unk(d)->Release();
            return E_INVALIDARG;
        }
        hr = cbs.CreateDevice(d, &sw_dev);
        if (hr < 0) { tt_d3d::unk(d)->Release(); return hr; }
    }
    *out = new DxvahdDevice((tt::IUnknown *)d, *desc, usage, plugin != nullptr, cbs, sw_dev);
    return S_OK;
}

/* ================================================================== Output Protection Manager (OPM)
 * Wayland exposes no HDCP/OPM hardware channel; validate arguments and honestly report
 * STATUS_GRAPHICS_OPM_NOT_SUPPORTED (matching Windows on non-OPM/virtual displays, never faking HDCP). */

static WINAPI HRESULT tt_OPMGetVideoOutputsFromHMONITOR(HMONITOR m, UINT vos, ULONG *num_out, void ***array_out)
{
    if (num_out) *num_out = 0;
    if (array_out) *array_out = nullptr;
    if (!num_out || !array_out) return E_POINTER;
    if (vos > 2 || !valid_monitor(m)) return E_INVALIDARG;
    return vos == 0 ? ERROR_GRAPHICS_COPP_NOT_SUPPORTED_ : ERROR_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI HRESULT tt_OPMGetVideoOutputsFromIDirect3DDevice9Object(tt::IUnknown *dev, UINT vos, ULONG *num_out, void ***array_out)
{
    if (num_out) *num_out = 0;
    if (array_out) *array_out = nullptr;
    if (!dev || !num_out || !array_out) return E_POINTER;
    if (vos > 2) return E_INVALIDARG;
    void *d3d9 = nullptr;
    HRESULT hr = dev->QueryInterface(IID_IDirect3DDevice9_, &d3d9);
    if (hr < 0 || !d3d9) return hr < 0 ? hr : E_NOINTERFACE;
    HMONITOR m = device_monitor((tt::IUnknown *)d3d9);
    tt_d3d::unk(d3d9)->Release();
    if (!valid_monitor(m)) return E_INVALIDARG;
    return vos == 0 ? ERROR_GRAPHICS_COPP_NOT_SUPPORTED_ : ERROR_GRAPHICS_OPM_NOT_SUPPORTED_;
}

/* Undocumented DXVA2 User-Mode Authenticated Bus certificate query (UABGetCertificate@12 on i386):
 * never dereference or mutate undocumented parameter slots (Topic 483 C3 safety invariant);
 * probe read-only when a non-zero buffer is passed before reporting no hardware OPM channel on Wayland. */
static WINAPI HRESULT tt_UABGetCertificate(HANDLE hDev, DWORD cbCert, void *pbCert)
{
    if (!hDev && cbCert == 0 && !pbCert) return E_INVALIDARG;
    if (pbCert && cbCert > 0 && !tt_mem_readable(pbCert, 1)) return E_POINTER;
    return ERROR_GRAPHICS_OPM_NOT_SUPPORTED_;
}

TT_EXPORTS("kernel32", dxva2,
    TT_X(DXVA2CreateDirect3DDeviceManager9), TT_X(DXVA2CreateVideoService),
    TT_X(DXVAHD_CreateDevice), TT_X(OPMGetVideoOutputsFromHMONITOR), TT_X(OPMGetVideoOutputsFromIDirect3DDevice9Object),
    TT_X(GetNumberOfPhysicalMonitorsFromHMONITOR), TT_X(GetPhysicalMonitorsFromHMONITOR), TT_X(GetNumberOfPhysicalMonitorsFromIDirect3DDevice9),
    TT_X(GetPhysicalMonitorsFromIDirect3DDevice9), TT_X(DestroyPhysicalMonitor), TT_X(DestroyPhysicalMonitors),
    TT_X(DegaussMonitor), TT_X(GetCapabilitiesStringLength), TT_X(CapabilitiesRequestAndCapabilitiesReply), TT_X(GetMonitorBrightness),
    TT_X(GetMonitorCapabilities), TT_X(GetMonitorColorTemperature), TT_X(GetMonitorContrast), TT_X(GetMonitorDisplayAreaPosition),
    TT_X(GetMonitorDisplayAreaSize), TT_X(GetMonitorRedGreenOrBlueDrive), TT_X(GetMonitorRedGreenOrBlueGain), TT_X(GetMonitorTechnologyType),
    TT_X(GetTimingReport), TT_X(GetVCPFeatureAndVCPFeatureReply), TT_X(RestoreMonitorFactoryColorDefaults), TT_X(RestoreMonitorFactoryDefaults),
    TT_X(SaveCurrentMonitorSettings), TT_X(SaveCurrentSettings), TT_X(SetMonitorBrightness), TT_X(SetMonitorColorTemperature),
    TT_X(SetMonitorContrast), TT_X(SetMonitorDisplayAreaPosition), TT_X(SetMonitorDisplayAreaSize), TT_X(SetMonitorRedGreenOrBlueDrive),
    TT_X(SetMonitorRedGreenOrBlueGain), TT_X(SetVCPFeature), TT_X(UABGetCertificate))
