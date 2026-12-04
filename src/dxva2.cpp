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
TT_GUID(IID_IDirect3DDeviceManager9, 0xa0cade0f, 0x06d5, 0x4cf4, 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75);
TT_GUID(IID_IDirectXVideoAccelerationService, 0xfc51a550, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);
TT_GUID(IID_IDirectXVideoDecoderService, 0xfc51a551, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);
TT_GUID(IID_IDirectXVideoProcessorService, 0xfc51a552, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);

constexpr HRESULT E_NOTIMPL_ = (HRESULT)0x80004001;
enum : DWORD { DXVA2_VideoDecoderRenderTarget = 0, DXVA2_VideoProcessorRenderTarget = 1, DXVA2_VideoSoftwareRenderTarget = 2 };

/* the IDirect3DDevice9 methods used here, by vtable slot (d3d9.h order) */
namespace {
HRESULT d3d9_create_render_target(void *dev, UINT w, UINT h, UINT fmt, void **s, HANDLE *sh)
{ return tt_d3d::call<HRESULT>(dev, 28, w, h, fmt, (UINT)0 /* D3DMULTISAMPLE_NONE */, (DWORD)0, (BOOL)FALSE, s, sh); }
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

class ProcessorService final : public tt::Com<ProcessorService, IDirectXVideoProcessorService_> {
    tt::IUnknown *dev_;
public:
    explicit ProcessorService(tt::IUnknown *d) : dev_(d) { d->AddRef(); }
    ~ProcessorService() { dev_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IDirectXVideoAccelerationService, &IID_IDirectXVideoProcessorService }); }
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

HRESULT create_service(tt::IUnknown *dev, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    /* single inheritance: the object pointer is each of its interfaces */
    if (iid == IID_IDirectXVideoDecoderService) *out = static_cast<IDirectXVideoDecoderService_ *>(new DecoderService(dev));
    else if (iid == IID_IDirectXVideoProcessorService || iid == IID_IDirectXVideoAccelerationService)
        *out = static_cast<IDirectXVideoProcessorService_ *>(new ProcessorService(dev));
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

TT_EXPORTS("kernel32", dxva2,
    TT_X(DXVA2CreateDirect3DDeviceManager9), TT_X(DXVA2CreateVideoService),
    TT_X(GetNumberOfPhysicalMonitorsFromHMONITOR), TT_X(GetPhysicalMonitorsFromHMONITOR), TT_X(GetNumberOfPhysicalMonitorsFromIDirect3DDevice9),
    TT_X(GetPhysicalMonitorsFromIDirect3DDevice9), TT_X(DestroyPhysicalMonitor), TT_X(DestroyPhysicalMonitors),
    TT_X(DegaussMonitor), TT_X(GetCapabilitiesStringLength), TT_X(CapabilitiesRequestAndCapabilitiesReply), TT_X(GetMonitorBrightness),
    TT_X(GetMonitorCapabilities), TT_X(GetMonitorColorTemperature), TT_X(GetMonitorContrast), TT_X(GetMonitorDisplayAreaPosition),
    TT_X(GetMonitorDisplayAreaSize), TT_X(GetMonitorRedGreenOrBlueDrive), TT_X(GetMonitorRedGreenOrBlueGain), TT_X(GetMonitorTechnologyType),
    TT_X(GetTimingReport), TT_X(GetVCPFeatureAndVCPFeatureReply), TT_X(RestoreMonitorFactoryColorDefaults), TT_X(RestoreMonitorFactoryDefaults),
    TT_X(SaveCurrentMonitorSettings), TT_X(SaveCurrentSettings), TT_X(SetMonitorBrightness), TT_X(SetMonitorColorTemperature),
    TT_X(SetMonitorContrast), TT_X(SetMonitorDisplayAreaPosition), TT_X(SetMonitorDisplayAreaSize), TT_X(SetMonitorRedGreenOrBlueDrive),
    TT_X(SetMonitorRedGreenOrBlueGain), TT_X(SetVCPFeature))
