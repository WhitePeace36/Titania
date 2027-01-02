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
#include "util/sysv_lock.h"
#include "com.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/plain_lock.h"
#include "util/read_once.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "mf_d3d.h"
#include "video_device_handles.h"
#include <memory>
#include <new>
#include <pthread.h>
#include <vector>

TT_GUID(IID_IDirect3DDevice9_, 0xd0223b96, 0xbf7a, 0x43fd, 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb);
TT_GUID(IID_IDirect3DDevice9Ex_, 0xb18b10ce, 0x2649, 0x405a, 0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a);
TT_GUID(IID_IDirect3DDeviceManager9, 0xa0cade0f, 0x06d5, 0x4cf4, 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75);
TT_GUID(IID_IDirectXVideoAccelerationService, 0xfc51a550, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);
TT_GUID(IID_IDirectXVideoDecoderService, 0xfc51a551, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);
TT_GUID(IID_IDirectXVideoProcessorService, 0xfc51a552, 0xd5e7, 0x11d9, 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02);
TT_GUID(IID_IDirectXVideoDecoder, 0xf2b0810a, 0xfd00, 0x43c9, 0x91, 0x8c, 0xdf, 0x94, 0xe2, 0xd8, 0xef, 0x7d);
TT_GUID(IID_IDirectXVideoProcessor, 0x8c3a39f0, 0x916e, 0x4690, 0x80, 0x4f, 0x4c, 0x80, 0x01, 0x35, 0x5d, 0x25);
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
static inline HRESULT dxva2_qi(tt::IUnknown *u, const GUID &iid, void **out)
{
    tt::StackGuid sg(iid);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return u->QueryInterface(sg, out);
}

void dxva2_release_undo(void *p) { if (p) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

struct StagedSurfaces {
    UINT count;
    void *items[];
};

void dxva2_free_staged(void *p)
{
    auto *s = static_cast<StagedSurfaces *>(p);
    if (!s || tt_unwind_ending) return;
    if (s->count) {
        tt::UnwindUndo retry(s, dxva2_free_staged, false, true);
        while (s->count > 0) {
            UINT i = --s->count;
            void *obj = s->items[i];
            s->items[i] = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (obj) tt::com_release_safe(tt_d3d::unk(obj));
        }
        retry.end();
    }
    free(s);
}

HRESULT d3d9_create_render_target(void *dev, UINT w, UINT h, UINT fmt, void **s, HANDLE *sh)
{
    if (!tt_probe_com_slots(dev, { 28 })) return E_INVALIDARG;
    *s = nullptr;
    HRESULT hr = tt_d3d::call<HRESULT>(dev, 28, w, h, fmt, (UINT)0 /* D3DMULTISAMPLE_NONE */, (DWORD)0, (BOOL)TRUE, s, sh);
    if (hr < 0) {
        *s = nullptr;
        hr = tt_d3d::call<HRESULT>(dev, 28, w, h, fmt, (UINT)0 /* D3DMULTISAMPLE_NONE */, (DWORD)0, (BOOL)FALSE, s, sh);
    }
    if (hr < 0) *s = nullptr;
    return hr;
}
HRESULT d3d9_stretch_rect(void *dev, void *src, const RECT *sr, void *dst, const RECT *dr, UINT filter)
{
    if (!tt_probe_com_slots(dev, { 34 })) return E_INVALIDARG;
    return tt_d3d::call<HRESULT>(dev, 34, src, sr, dst, dr, filter);
}
HRESULT d3d9_create_offscreen(void *dev, UINT w, UINT h, UINT fmt, UINT pool, void **s, HANDLE *sh)
{
    if (!tt_probe_com_slots(dev, { 36 })) return E_INVALIDARG;
    *s = nullptr;
    HRESULT hr = tt_d3d::call<HRESULT>(dev, 36, w, h, fmt, pool, s, sh);
    if (hr < 0) *s = nullptr;
    return hr;
}
HRESULT d3d9_create_state_block(void *dev, void **sb)
{
    if (!tt_probe_com_slots(dev, { 59 })) return E_INVALIDARG;
    *sb = nullptr;
    HRESULT hr = tt_d3d::call<HRESULT>(dev, 59, (UINT)1 /* D3DSBT_ALL */, sb);
    if (hr < 0) *sb = nullptr;
    return hr;
}
HRESULT d3d9_state_block_apply(void *sb)
{
    if (!tt_probe_com_slots(sb, { 5 })) return E_INVALIDARG;
    return tt_d3d::call<HRESULT>(sb, 5);   /* IDirect3DStateBlock9::Apply */
}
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

/* ================================================================== IDirectXVideoDecoder & IDirectXVideoProcessor
 * Named namespace tt_dxva2 (never anonymous) to avoid GCC IPA devirtualization on guest-visible COM objects. */
namespace tt_dxva2 {

struct DXVA2_Frequency_ { UINT Numerator, Denominator; };
struct DXVA2_Fixed32_ { USHORT Fraction; SHORT Value; };
struct DXVA2_AYUVSample8_ { UCHAR Cr, Cb, Y, Alpha; };
struct DXVA2_AYUVSample16_ { USHORT Cr, Cb, Y, Alpha; };
struct DXVA2_ProcAmpValues_ { DXVA2_Fixed32_ Brightness, Contrast, Hue, Saturation; };
struct DXVA2_FilterValues_ { DXVA2_Fixed32_ Level, Threshold, Radius; };
struct DXVA2_ValueRange_ { DXVA2_Fixed32_ MinValue, MaxValue, DefaultValue, StepSize; };

struct DXVA2_VideoDesc_ {
    UINT SampleWidth, SampleHeight;
    UINT SampleFormat;   /* DXVA2_ExtendedFormat */
    UINT Format;         /* D3DFORMAT */
    DXVA2_Frequency_ InputSampleFreq;
    DXVA2_Frequency_ OutputFrameFreq;
    UINT UABProtectionLevel;
    UINT Reserved;
};

struct DXVA2_ConfigPictureDecode_ {
    GUID guidConfigBitstreamEncryption;
    GUID guidConfigMBcontrolEncryption;
    GUID guidConfigResidDiffEncryption;
    UINT ConfigBitstreamRaw;
    UINT ConfigMBcontrolRasterOrder;
    UINT ConfigResidDiffHost;
    UINT ConfigSpatialResid8;
    UINT ConfigResid8Subtraction;
    UINT ConfigSpatialHost8or9Clipping;
    UINT ConfigSpatialResidInterleaved;
    UINT ConfigIntraResidUnsigned;
    UINT ConfigResidDiffAccelerator;
    UINT ConfigHostInverseScan;
    UINT ConfigSpecificIDCT;
    UINT Config4GroupedCoefs;
    USHORT ConfigMinRenderTargetBuffCount;   /* MinGW has a UINT here (bug: copied, 4 bytes too many) */
    USHORT ConfigDecoderSpecific;
};

struct DXVA2_DecodeBufferDesc_ {
    DWORD CompressedBufferType;
    UINT BufferIndex;
    UINT DataOffset;
    UINT DataSize;
    UINT FirstMBaddress;
    UINT NumMBsInBuffer;
    UINT Width;
    UINT Height;
    UINT Stride;
    UINT ReservedBits;
    void *pvPVPState;
};

struct DXVA2_DecodeExtensionData_ {
    UINT Function;
    void *pPrivateInputData;
    UINT PrivateInputDataSize;
    void *pPrivateOutputData;
    UINT PrivateOutputDataSize;
};

struct DXVA2_DecodeExecuteParams_ {
    UINT NumCompBuffers;
    DXVA2_DecodeBufferDesc_ *pCompressedBuffers;
    DXVA2_DecodeExtensionData_ *pExtensionData;
};

struct DXVA2_VideoProcessorCaps_ {
    UINT DeviceCaps;
    UINT InputPool;
    UINT NumForwardRefSamples;
    UINT NumBackwardRefSamples;
    UINT Reserved;
    UINT DeinterlaceTechnology;
    UINT ProcAmpControlCaps;
    UINT VideoProcessorOperations;
    UINT NoiseFilterTechnology;
    UINT DetailFilterTechnology;
};

struct alignas(8) DXVA2_VideoProcessBltParams_ {
    alignas(8) LONGLONG TargetFrame;
    RECT TargetRect;
    SIZE ConstrictionSize;
    UINT StreamingFlags;
    DXVA2_AYUVSample16_ BackgroundColor;
    UINT DestFormat;
    DXVA2_ProcAmpValues_ ProcAmpValues;
    DXVA2_Fixed32_ Alpha;
    DXVA2_FilterValues_ NoiseFilterLuma;
    DXVA2_FilterValues_ NoiseFilterChroma;
    DXVA2_FilterValues_ DetailFilterLuma;
    DXVA2_FilterValues_ DetailFilterChroma;
    DWORD DestData;
};

struct alignas(8) DXVA2_VideoSample_ {
    alignas(8) LONGLONG Start;
    alignas(8) LONGLONG End;
    UINT SampleFormat;
    void *SrcSurface;
    RECT SrcRect;
    RECT DstRect;
    DXVA2_AYUVSample8_ Pal[16];
    DXVA2_Fixed32_ PlanarAlpha;
    DWORD SampleData;
};

static_assert(sizeof(DXVA2_VideoDesc_) == 40, "DXVA2_VideoDesc layout");
static_assert(sizeof(DXVA2_ConfigPictureDecode_) == 100 && offsetof(DXVA2_ConfigPictureDecode_, ConfigDecoderSpecific) == 98, "DXVA2_ConfigPictureDecode layout");
static_assert(sizeof(DXVA2_DecodeBufferDesc_) == (TT_64 ? 48 : 44), "DXVA2_DecodeBufferDesc layout");
static_assert(sizeof(DXVA2_DecodeExtensionData_) == (TT_64 ? 40 : 20), "DXVA2_DecodeExtensionData layout");
static_assert(sizeof(DXVA2_DecodeExecuteParams_) == (TT_64 ? 24 : 12), "DXVA2_DecodeExecuteParams layout");
static_assert(sizeof(DXVA2_VideoProcessorCaps_) == 40, "DXVA2_VideoProcessorCaps layout");
static_assert(sizeof(DXVA2_ValueRange_) == 16, "DXVA2_ValueRange layout");
static_assert(sizeof(DXVA2_VideoProcessBltParams_) == 120, "DXVA2_VideoProcessBltParams layout");
static_assert(sizeof(DXVA2_VideoSample_) == (TT_64 ? 136 : 128), "DXVA2_VideoSample layout");

/* Exact SDK vtables (dxva2api.idl): 7 methods for IDirectXVideoDecoder, 6 for IDirectXVideoProcessor */
struct IDirectXVideoDecoder_ : tt::IUnknown {
    virtual HRESULT WINAPI GetVideoDecoderService(IDirectXVideoDecoderService_ **ppService) = 0;
    virtual HRESULT WINAPI GetCreationParameters(GUID *pDeviceGuid, DXVA2_VideoDesc_ *pVideoDesc,
                                                 DXVA2_ConfigPictureDecode_ *pConfig,
                                                 void ***pDecoderRenderTargets, UINT *pNumSurfaces) = 0;
    virtual HRESULT WINAPI GetBuffer(UINT BufferType, void **ppBuffer, UINT *pBufferSize) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT BufferType) = 0;
    virtual HRESULT WINAPI BeginFrame(void *pRenderTarget, void *pvPVPData) = 0;
    virtual HRESULT WINAPI EndFrame(HANDLE *pHandleComplete) = 0;
    virtual HRESULT WINAPI Execute(const DXVA2_DecodeExecuteParams_ *pExecuteParams) = 0;
};

struct IDirectXVideoProcessor_ : tt::IUnknown {
    virtual HRESULT WINAPI GetVideoProcessorService(IDirectXVideoProcessorService_ **ppService) = 0;
    virtual HRESULT WINAPI GetCreationParameters(GUID *pDeviceGuid, DXVA2_VideoDesc_ *pVideoDesc,
                                                 UINT *pRenderTargetFormat, UINT *pMaxNumSubStreams) = 0;
    virtual HRESULT WINAPI GetVideoProcessorCaps(DXVA2_VideoProcessorCaps_ *pCaps) = 0;
    virtual HRESULT WINAPI GetProcAmpRange(UINT ProcAmpCap, DXVA2_ValueRange_ *pRange) = 0;
    virtual HRESULT WINAPI GetFilterPropertyRange(UINT FilterSetting, DXVA2_ValueRange_ *pRange) = 0;
    virtual HRESULT WINAPI VideoProcessBlt(void *pRenderTarget, const DXVA2_VideoProcessBltParams_ *pBltParams,
                                           const DXVA2_VideoSample_ *pSamples, UINT NumSamples,
                                           HANDLE *pHandleComplete) = 0;
};

inline bool probe_com_unk(void *p)
{
    return tt_probe_com_slots(p, {});
}

inline void fill_sw_vp_caps(DXVA2_VideoProcessorCaps_ *c)
{
    memset(c, 0, sizeof(*c));
    c->DeviceCaps = 0x4; /* DXVA2_VPDev_SoftwareDevice */
    c->InputPool = 2;    /* D3DPOOL_SYSTEMMEM */
    c->DeinterlaceTechnology = 0; /* DXVA2_DeinterlaceTech_Unknown */
    c->ProcAmpControlCaps = 0;
    /* YUV2RGB|StretchX|StretchY|SubRects|SubStreams|SubStreamsExtended|YUV2RGBExtended|PlanarAlpha */
    c->VideoProcessorOperations = 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020 | 0x0040 | 0x0080 | 0x1000;
}

inline HRESULT sw_vp_procamp_range(UINT cap)
{
    /* DXVA2_VideoProcSoftwareDevice reports ProcAmpControlCaps == 0 (Win11 26100 -> D3DERR_INVALIDCALL). */
    if (cap == 0x1u || cap == 0x2u || cap == 0x4u || cap == 0x8u)
        return (HRESULT)0x8876086Cu; /* D3DERR_INVALIDCALL */
    return E_INVALIDARG;
}

inline bool fill_filter_range(UINT setting, DXVA2_ValueRange_ *r)
{
    if (setting < 1 || setting > 6) return false;
    *r = { { 0, 0 }, { 0, 100 }, { 0, 0 }, { 0, 1 } };
    return true;
}

inline __attribute__((always_inline)) bool zero_out(void *p) { return tt_probe_out_ptr(static_cast<void **>(p)); }

constexpr UINT DXVA2_MAX_BUFFER_TYPE_ = 7;

class VideoDecoder final : public tt::Com<VideoDecoder, IDirectXVideoDecoder_> {
    LONG own_refs_ = 1;
    IDirectXVideoDecoderService_ *service_;
    GUID guid_;
    DXVA2_VideoDesc_ desc_;
    DXVA2_ConfigPictureDecode_ cfg_;
    StagedSurfaces *rts_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    bool in_frame_ = false;
    void *cur_rt_ = nullptr;
    struct Buf { BYTE *data = nullptr; UINT size = 0; bool locked = false; };
    Buf bufs_[DXVA2_MAX_BUFFER_TYPE_ + 1];
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(void *p) { destroy(p); }
public:
    VideoDecoder(IDirectXVideoDecoderService_ *svc, const GUID &g, const DXVA2_VideoDesc_ &desc,
                 const DXVA2_ConfigPictureDecode_ &cfg, StagedSurfaces *rts)
        : service_(svc), guid_(g), desc_(desc), cfg_(cfg), rts_(rts)
    {
        service_->AddRef();
    }
    ~VideoDecoder() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<VideoDecoder *>(p);
        if (!self || tt_unwind_ending) return;
        for (auto &b : self->bufs_) {
            if (b.data) { tt_heap_free(b.data); b.data = nullptr; b.size = 0; }
        }
        if (self->rts_ || self->service_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (StagedSurfaces *rts = self->rts_) {
                self->rts_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                dxva2_free_staged(rts);
            }
            if (IDirectXVideoDecoderService_ *svc = self->service_) {
                self->service_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                svc->Release();
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID iid_copy = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &iid_copy)) return E_INVALIDARG;
        if (iid_copy == IID_IUnknown || iid_copy == IID_IDirectXVideoDecoder) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDirectXVideoDecoder_ *>(this), static_cast<IDirectXVideoDecoder_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetVideoDecoderService(IDirectXVideoDecoderService_ **ppService) override
    {
        if (!tt::com_clear(ppService)) return E_POINTER;
        return tt::com_publish(ppService, service_, service_);
    }
    static void free_rt_arr(void *p)
    {
        if (!p) return;
        void **a = static_cast<void **>(p);
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(a, free_rt_arr);
            UINT end = 0;
            while (a[end]) end++;
            while (end > 0) {
                void *obj = a[--end];
                a[end] = nullptr;
                tt::com_release_safe(tt_d3d::unk(obj));
            }
            cont.end();
            tt_CoTaskMemFree(a);
        }
    }
    HRESULT WINAPI GetCreationParameters(GUID *pDeviceGuid, DXVA2_VideoDesc_ *pVideoDesc,
                                         DXVA2_ConfigPictureDecode_ *pConfig,
                                         void ***pDecoderRenderTargets, UINT *pNumSurfaces) override
    {
        if (pDeviceGuid && !tt_mem_writable(pDeviceGuid, sizeof(*pDeviceGuid))) return E_POINTER;
        if (pVideoDesc && !tt_mem_writable(pVideoDesc, sizeof(*pVideoDesc))) return E_POINTER;
        if (pConfig && !tt_mem_writable(pConfig, sizeof(*pConfig))) return E_POINTER;
        if (pDecoderRenderTargets && !tt_mem_writable(pDecoderRenderTargets, sizeof(*pDecoderRenderTargets))) return E_POINTER;
        if (pNumSurfaces && !tt_mem_writable(pNumSurfaces, sizeof(*pNumSurfaces))) return E_POINTER;
        if (pDecoderRenderTargets && !zero_out(pDecoderRenderTargets)) return E_POINTER;
        if (pNumSurfaces && !tt::com_poke_u32_ms(pNumSurfaces, 0u)) return E_POINTER;
        if (pDecoderRenderTargets && !pNumSurfaces) return E_POINTER;

        tt::CallRefs self; AddRef(); self.hold(this);
        void **arr = nullptr;
        UINT n = rts_ ? rts_->count : 0;
        tt::UnwindUndo undo((void *)nullptr, free_rt_arr);
        if (pDecoderRenderTargets && n > 0) {
            /* Zero-terminated sentinel (n + 1 slots) so free_arr stops cleanly even when all n slots are populated. */
            size_t n1 = 0, alloc_bytes = 0;
            if (!tt::checked_add((size_t)n, (size_t)1, &n1) ||
                !tt::checked_mul(n1, sizeof(void *), &alloc_bytes))
                return E_OUTOFMEMORY;
            arr = (void **)tt_CoTaskMemAlloc(alloc_bytes);
            if (!arr) return E_OUTOFMEMORY;
            memset(arr, 0, alloc_bytes);
            undo.held(arr);
            for (UINT i = 0; i < n; i++) {
                { tt::AppCall app; tt_d3d::unk(rts_->items[i])->AddRef(); }
                arr[i] = rts_->items[i];
            }
        }
        bool ok = (!pDeviceGuid || tt_mem_writable(pDeviceGuid, sizeof(*pDeviceGuid))) &&
                  (!pVideoDesc || tt_mem_writable(pVideoDesc, sizeof(*pVideoDesc))) &&
                  (!pConfig || tt_mem_writable(pConfig, sizeof(*pConfig))) &&
                  (!pNumSurfaces || tt_mem_writable(pNumSurfaces, sizeof(*pNumSurfaces))) &&
                  (!pDecoderRenderTargets || tt_mem_writable(pDecoderRenderTargets, sizeof(*pDecoderRenderTargets)));
        if (ok) {
            if (pDeviceGuid)           ok = ok && tt_probe_poke_copy(pDeviceGuid, &guid_, sizeof(guid_));
            if (pVideoDesc)            ok = ok && tt_probe_poke_copy(pVideoDesc, &desc_, sizeof(desc_));
            if (pConfig)               ok = ok && tt_probe_poke_copy(pConfig, &cfg_, sizeof(cfg_));
            if (pNumSurfaces)          ok = ok && tt::com_poke_u32_ms(pNumSurfaces, n);
            if (pDecoderRenderTargets) ok = ok && tt::com_poke_ptr_ms(reinterpret_cast<void **>(pDecoderRenderTargets), arr);
        }
        if (!ok) {
            if (pNumSurfaces) (void)tt::com_poke_u32_ms(pNumSurfaces, 0u);
            if (pDecoderRenderTargets) (void)tt::com_clear(pDecoderRenderTargets);
            undo.end();
            free_rt_arr(arr);
            return E_POINTER;
        }
        undo.end();
        return S_OK;
    }
    HRESULT WINAPI GetBuffer(UINT BufferType, void **ppBuffer, UINT *pBufferSize) override
    {
        if (!ppBuffer || !pBufferSize ||
            !tt_mem_writable(ppBuffer, sizeof(*ppBuffer)) ||
            !tt_mem_writable(pBufferSize, sizeof(*pBufferSize)))
            return E_POINTER;
        if (!zero_out(ppBuffer) || !tt::com_poke_u32_ms(pBufferSize, 0u))
            return E_POINTER;
        if (BufferType > DXVA2_MAX_BUFFER_TYPE_) return E_INVALIDARG;
        void *ptr = nullptr;
        UINT sz = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_frame_) return E_FAIL;
            Buf &b = bufs_[BufferType];
            if (b.locked) return E_FAIL;
            UINT want = (BufferType == 5 /* BitStreamDateBufferType */) ? 65536u : 4096u;
            if (b.size < want) {
                BYTE *gbuf = (BYTE *)tt_heap_alloc(want, true);
                if (!gbuf) return E_OUTOFMEMORY;
                if (b.data) tt_heap_free(b.data);
                b.data = gbuf;
                b.size = want;
            }
            b.locked = true;
            ptr = b.data;
            sz = b.size;
        }
        if (!tt_mem_writable(ppBuffer, sizeof(*ppBuffer)) ||
            !tt_mem_writable(pBufferSize, sizeof(*pBufferSize)) ||
            !tt::com_poke_ptr_ms(ppBuffer, ptr) ||
            !tt::com_poke_u32_ms(pBufferSize, sz)) {
            (void)tt::com_clear(ppBuffer);
            (void)tt::com_poke_u32_ms(pBufferSize, 0u);
            tt::SysvScopedLock l(lock_);
            bufs_[BufferType].locked = false;
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI ReleaseBuffer(UINT BufferType) override
    {
        if (BufferType > DXVA2_MAX_BUFFER_TYPE_) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (!bufs_[BufferType].locked) return E_FAIL;
        bufs_[BufferType].locked = false;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP BeginFrame(void *pRenderTarget, void *) override
    {
        if (!pRenderTarget) return E_INVALIDARG;
        if (!probe_com_unk(pRenderTarget)) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (in_frame_) return E_FAIL;
        in_frame_ = true;
        cur_rt_ = pRenderTarget;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP EndFrame(HANDLE *pHandleComplete) override
    {
        if (pHandleComplete && !tt::com_clear(pHandleComplete))
            return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!in_frame_) return E_FAIL;
        for (auto &b : bufs_) b.locked = false;
        in_frame_ = false;
        cur_rt_ = nullptr;
        return S_OK;
    }
    HRESULT WINAPI Execute(const DXVA2_DecodeExecuteParams_ *pExecuteParams) override
    {
        DXVA2_DecodeExecuteParams_ params = {};
        if (!pExecuteParams || !tt_probe_peek_copy(&params, pExecuteParams, sizeof(params))) return E_POINTER;
        size_t desc_bytes = 0;
        if (params.NumCompBuffers) {
            if (!tt::checked_mul((size_t)params.NumCompBuffers, sizeof(DXVA2_DecodeBufferDesc_), &desc_bytes) ||
                !params.pCompressedBuffers || !tt_mem_readable(params.pCompressedBuffers, desc_bytes))
                return E_INVALIDARG;
        }
        DXVA2_DecodeBufferDesc_ sbo[16];
        std::unique_ptr<DXVA2_DecodeBufferDesc_[]> heap;
        DXVA2_DecodeBufferDesc_ *descs = sbo;
        if (params.NumCompBuffers) {
            if (params.NumCompBuffers > 16) {
                heap.reset(new (std::nothrow) DXVA2_DecodeBufferDesc_[params.NumCompBuffers]);
                if (!heap) return E_OUTOFMEMORY;
                descs = heap.get();
            }
            if (!tt_probe_peek_copy(descs, params.pCompressedBuffers, desc_bytes)) return E_INVALIDARG;
        }
        if (params.pExtensionData &&
            !tt_mem_readable(params.pExtensionData, sizeof(DXVA2_DecodeExtensionData_)))
            return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        if (!in_frame_) return E_FAIL;
        for (UINT i = 0; i < params.NumCompBuffers; i++) {
            if (descs[i].CompressedBufferType > DXVA2_MAX_BUFFER_TYPE_)
                return E_INVALIDARG;
        }
        return S_OK;
    }
};

class VideoProcessor final : public tt::Com<VideoProcessor, IDirectXVideoProcessor_> {
    LONG own_refs_ = 1;
    IDirectXVideoProcessorService_ *service_;
    tt::IUnknown *d3d_dev_;
    GUID guid_;
    DXVA2_VideoDesc_ desc_;
    UINT rt_fmt_;
    UINT max_substreams_;
public:
    VideoProcessor(IDirectXVideoProcessorService_ *svc, tt::IUnknown *d3d_dev, const GUID &g,
                   const DXVA2_VideoDesc_ &desc, UINT rt_fmt, UINT max_substreams)
        : service_(svc), d3d_dev_(d3d_dev), guid_(g), desc_(desc), rt_fmt_(rt_fmt), max_substreams_(max_substreams)
    {
        service_->AddRef();
    }
    ~VideoProcessor() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<VideoProcessor *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (tt::IUnknown *d = self->d3d_dev_) {
            self->d3d_dev_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(d);
        }
        if (IDirectXVideoProcessorService_ *svc = self->service_) {
            self->service_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            svc->Release();
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID iid_copy = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &iid_copy)) return E_INVALIDARG;
        if (iid_copy == IID_IUnknown || iid_copy == IID_IDirectXVideoProcessor) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDirectXVideoProcessor_ *>(this), static_cast<IDirectXVideoProcessor_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetVideoProcessorService(IDirectXVideoProcessorService_ **ppService) override
    {
        if (!tt::com_clear(ppService)) return E_POINTER;
        return tt::com_publish(ppService, service_, service_);
    }
    HRESULT WINAPI GetCreationParameters(GUID *pDeviceGuid, DXVA2_VideoDesc_ *pVideoDesc,
                                         UINT *pRenderTargetFormat, UINT *pMaxNumSubStreams) override
    {
        if (!pDeviceGuid && !pVideoDesc && !pRenderTargetFormat && !pMaxNumSubStreams) return E_INVALIDARG;
        if (pDeviceGuid && !tt_mem_writable(pDeviceGuid, sizeof(*pDeviceGuid))) return E_POINTER;
        if (pVideoDesc && !tt_mem_writable(pVideoDesc, sizeof(*pVideoDesc))) return E_POINTER;
        if (pRenderTargetFormat && !tt_mem_writable(pRenderTargetFormat, sizeof(*pRenderTargetFormat))) return E_POINTER;
        if (pMaxNumSubStreams && !tt_mem_writable(pMaxNumSubStreams, sizeof(*pMaxNumSubStreams))) return E_POINTER;
        if ((pDeviceGuid && !tt_probe_poke_copy(pDeviceGuid, &guid_, sizeof(guid_))) ||
            (pVideoDesc && !tt_probe_poke_copy(pVideoDesc, &desc_, sizeof(desc_))) ||
            (pRenderTargetFormat && !tt::com_poke_u32_ms(pRenderTargetFormat, rt_fmt_)) ||
            (pMaxNumSubStreams && !tt::com_poke_u32_ms(pMaxNumSubStreams, max_substreams_)))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetVideoProcessorCaps(DXVA2_VideoProcessorCaps_ *pCaps) override
    {
        if (!pCaps || !tt_mem_writable(pCaps, sizeof(*pCaps))) return E_POINTER;
        DXVA2_VideoProcessorCaps_ c = {};
        fill_sw_vp_caps(&c);
        return tt_probe_poke_copy(pCaps, &c, sizeof(c)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetProcAmpRange(UINT ProcAmpCap, DXVA2_ValueRange_ *pRange) override
    {
        if (!pRange || !tt_mem_writable(pRange, sizeof(*pRange))) return E_POINTER;
        return sw_vp_procamp_range(ProcAmpCap);
    }
    HRESULT WINAPI TT_NOSP GetFilterPropertyRange(UINT FilterSetting, DXVA2_ValueRange_ *pRange) override
    {
        if (!pRange || !tt_mem_writable(pRange, sizeof(*pRange))) return E_POINTER;
        DXVA2_ValueRange_ r = {};
        if (!fill_filter_range(FilterSetting, &r)) return E_INVALIDARG;
        return tt_probe_poke_copy(pRange, &r, sizeof(r)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI VideoProcessBlt(void *pRenderTarget, const DXVA2_VideoProcessBltParams_ *pBltParams,
                                   const DXVA2_VideoSample_ *pSamples, UINT NumSamples,
                                   HANDLE *pHandleComplete) override
    {
        if (pHandleComplete && !tt::com_clear(pHandleComplete))
            return E_POINTER;
        if (!pRenderTarget || !pBltParams) return E_POINTER;
        if (!probe_com_unk(pRenderTarget)) return E_INVALIDARG;
        if (!tt_mem_readable(pBltParams, sizeof(*pBltParams))) return E_POINTER;
        size_t sample_bytes = 0;
        if (NumSamples) {
            if (!pSamples) return E_POINTER;
            if ((uint64_t)NumSamples > (uint64_t)max_substreams_ + 1u) return E_INVALIDARG;
            if (!tt::checked_mul((size_t)NumSamples, sizeof(*pSamples), &sample_bytes)) return E_OUTOFMEMORY;
            if (!tt_mem_readable(pSamples, sample_bytes)) return E_POINTER;
        }
        if (!NumSamples) return S_OK;
        DXVA2_VideoSample_ *samples = (DXVA2_VideoSample_ *)malloc(sample_bytes);
        if (!samples) return E_OUTOFMEMORY;
        tt::UnwindUndo samples_undo(samples, free);
        if (!tt_probe_peek_copy(samples, pSamples, sample_bytes)) {
            samples_undo.end();
            free(samples);
            return E_POINTER;
        }
        for (UINT i = 0; i < NumSamples; i++) {
            if (!samples[i].SrcSurface || !probe_com_unk(samples[i].SrcSurface)) {
                samples_undo.end();
                free(samples);
                return E_INVALIDARG;
            }
        }
        HRESULT ret = S_OK;
        if (tt_probe_com_slots(d3d_dev_, { 34 }, false)) {
            tt::CallRefs self; AddRef(); self.hold(this);
            for (UINT i = 0; i < NumSamples; i++) {
                RECT src_r = samples[i].SrcRect, dst_r = samples[i].DstRect;
                HRESULT hr;
                {
                    tt::AppCall app;
                    hr = d3d9_stretch_rect(d3d_dev_, samples[i].SrcSurface, &src_r,
                                           pRenderTarget, &dst_r, 2 /* D3DTEXF_LINEAR */);
                }
                if (hr < 0) { ret = hr; break; }
            }
        }
        samples_undo.end();
        free(samples);
        return ret;
    }
};

}   /* namespace tt_dxva2 */

namespace {
/* backbuffers + 1 surfaces: render targets for a processor's output, plain surfaces otherwise */
HRESULT create_surfaces_staged(void *dev, UINT w, UINT h, UINT total, UINT fmt, UINT pool,
                               bool rt_only, bool rt_fallback, void **out, HANDLE *shared)
{
    size_t items_bytes = 0, alloc_bytes = 0;
    if (!tt::checked_mul((size_t)total, sizeof(void *), &items_bytes) ||
        !tt::checked_add(sizeof(StagedSurfaces), items_bytes, &alloc_bytes) ||
        !tt::try_alloc_probe(alloc_bytes))
        return E_OUTOFMEMORY;
    auto *staged = static_cast<StagedSurfaces *>(calloc(1, alloc_bytes));
    if (!staged) return E_OUTOFMEMORY;
    tt::UnwindUndo staged_undo(staged, dxva2_free_staged);
    for (UINT i = 0; i < total; i++) {
        void *surf = nullptr;
        HRESULT hr = rt_only ? d3d9_create_render_target(dev, w, h, fmt, &surf, shared)
                             : d3d9_create_offscreen(dev, w, h, fmt, pool, &surf, shared);
        if (hr < 0 && rt_fallback) {
            surf = nullptr;
            hr = d3d9_create_render_target(dev, w, h, fmt, &surf, shared);
        }
        if (hr < 0 || !surf) {
            staged_undo.end();
            dxva2_free_staged(staged);
            return hr < 0 ? hr : E_FAIL;
        }
        staged->items[staged->count++] = surf;
    }
    staged_undo.end();
    if (!tt_poke_copy(out, staged->items, items_bytes)) {
        dxva2_free_staged(staged);
        return E_POINTER;
    }
    free(staged);
    return S_OK;
}

HRESULT create_surfaces(void *dev, UINT w, UINT h, UINT n, UINT fmt, UINT pool, DWORD type, void **out, HANDLE *shared)
{
    if (!out) return E_POINTER;
    if (n == UINT32_MAX || type > DXVA2_VideoSoftwareRenderTarget) return E_INVALIDARG;
    UINT total = n + 1u;
    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)total, sizeof(*out), &out_bytes) || !tt_mem_writable(out, out_bytes)) return E_POINTER;
    if (shared && n) return E_INVALIDARG;   /* one shared handle names one surface */
    if (shared && !tt_mem_writable(shared, sizeof(*shared))) return E_POINTER;
    if (!tt_poke_zero(out, out_bytes)) return E_POINTER;
    return create_surfaces_staged(dev, w, h, total, fmt, pool, false,
                                  type == DXVA2_VideoProcessorRenderTarget, out, shared);
}
/* "no GUIDs": an empty CoTaskMemAlloc-style list */
HRESULT no_guids(UINT *count, GUID **guids)
{
    if (!count || !guids || !tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(guids, sizeof(*guids))) return E_POINTER;
    if (!tt::com_poke_u32_ms(count, 0u) || !tt::com_clear(guids)) return E_POINTER;
    return S_OK;
}
HRESULT no_formats(UINT *count, UINT **formats)
{
    if (count && !tt_mem_writable(count, sizeof(*count))) return E_POINTER;
    if (formats && !tt_mem_writable(formats, sizeof(*formats))) return E_POINTER;
    if (count && !tt::com_poke_u32_ms(count, 0u)) return E_POINTER;
    if (formats && !tt::com_clear(formats)) return E_POINTER;
    return E_INVALIDARG;   /* the GUID is none of this device's */
}

template <class T> T *make_d3d_svc(tt::IUnknown *d)
{
    if (!tt::com_addref_safe(d)) return nullptr;
    T *s = new (std::nothrow) T(d);
    if (!s) tt::com_release_safe(d);
    return s;
}

class DecoderService final : public IDirectXVideoDecoderService_ {
    LONG refs_ = 1;
    tt::IUnknown *dev_;
public:
    explicit DecoderService(tt::IUnknown *d) : dev_(d) {}
    ~DecoderService() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DecoderService *>(p);
        if (!self || tt_unwind_ending) return;
        tt::IUnknown *d = self->dev_;
        self->dev_ = nullptr;
        delete self;
        if (d) tt::com_release_safe(d);
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    void grab() { AddRef(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IDirectXVideoAccelerationService || g == IID_IDirectXVideoDecoderService) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDirectXVideoDecoderService_ *>(this), static_cast<IDirectXVideoDecoderService_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT n, UINT fmt, UINT pool, DWORD, DWORD type, void **s, HANDLE *sh) override
    { tt::SelfPin<DecoderService> self(this); return create_surfaces(dev_, w, h, n, fmt, pool, type, s, sh); }
    HRESULT WINAPI GetDecoderDeviceGuids(UINT *count, GUID **guids) override { return no_guids(count, guids); }
    HRESULT WINAPI GetDecoderRenderTargets(const GUID &g, UINT *count, UINT **formats) override
    {
        const GUID *pg = tt_refiid_ptr(g);
        if (!pg || !tt_mem_readable(pg, sizeof(GUID))) return E_INVALIDARG;
        return no_formats(count, formats);
    }
    HRESULT WINAPI GetDecoderConfigurations(const GUID &g, const void *, void *, UINT *count, void **configs) override
    {
        const GUID *pg = tt_refiid_ptr(g);
        if (!pg || !tt_mem_readable(pg, sizeof(GUID))) return E_INVALIDARG;
        return no_formats(count, (UINT **)configs);
    }
    HRESULT WINAPI CreateVideoDecoder(const GUID &g, const void *desc, const void *config, void **rts, UINT n, void **decoder) override
    {
        if (!tt::com_clear(decoder)) return E_POINTER;
        GUID g_copy = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(g), &g_copy) || !desc || !config || !rts || !n)
            return E_INVALIDARG;
        size_t rts_bytes = 0, staged_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(void *), &rts_bytes)) return E_POINTER;
        tt_dxva2::DXVA2_VideoDesc_ vd = {};
        tt_dxva2::DXVA2_ConfigPictureDecode_ cfg = {};
        if (!tt_probe_peek_copy(&vd, desc, sizeof(vd)) ||
            !tt_probe_peek_copy(&cfg, config, sizeof(cfg)) ||
            !tt_mem_readable(rts, rts_bytes))
            return E_POINTER;
        if (!vd.SampleWidth || !vd.SampleHeight || !vd.Format) return E_INVALIDARG;
        if (!tt::checked_add(sizeof(StagedSurfaces), rts_bytes, &staged_bytes) || !tt::try_alloc_probe(staged_bytes)) return E_OUTOFMEMORY;
        tt::CallRefs self; AddRef(); self.hold(this);
        auto *staged = static_cast<StagedSurfaces *>(calloc(1, staged_bytes));
        if (!staged) return E_OUTOFMEMORY;
        tt::UnwindUndo staged_undo(staged, dxva2_free_staged);
        for (UINT i = 0; i < n; i++) {
            void *s = nullptr;
            if (!tt_peek_ptr(&rts[i], &s) || !tt_dxva2::probe_com_unk(s) || !tt::com_addref_safe(tt_d3d::unk(s))) {
                staged_undo.end();
                dxva2_free_staged(staged);
                return E_INVALIDARG;
            }
            staged->items[staged->count++] = s;
        }
        auto *d = new (std::nothrow) tt_dxva2::VideoDecoder(this, g_copy, vd, cfg, staged);
        staged_undo.end();
        if (!d) { dxva2_free_staged(staged); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(decoder, static_cast<tt_dxva2::IDirectXVideoDecoder_ *>(d), d);
    }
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

class ProcessorService final : public IDirectXVideoProcessorService_ {
    LONG refs_ = 1;
    tt::IUnknown *dev_;
public:
    MemConfigIface mem_config_{ this };
    DWORD surface_type_ = DXVA2_VideoProcessorRenderTarget;
    explicit ProcessorService(tt::IUnknown *d) : dev_(d) {}
    ~ProcessorService() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ProcessorService *>(p);
        if (!self || tt_unwind_ending) return;
        tt::IUnknown *d = self->dev_;
        self->dev_ = nullptr;
        delete self;
        if (d) tt::com_release_safe(d);
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    void grab() { AddRef(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
        if (g == IID_IDirectXVideoMemoryConfiguration) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDirectXVideoMemoryConfiguration_ *>(&mem_config_), static_cast<IDirectXVideoProcessorService_ *>(this));
        }
        if (g == IID_IUnknown || g == IID_IDirectXVideoAccelerationService || g == IID_IDirectXVideoProcessorService) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDirectXVideoProcessorService_ *>(this), static_cast<IDirectXVideoProcessorService_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT n, UINT fmt, UINT pool, DWORD, DWORD type, void **s, HANDLE *sh) override
    { tt::SelfPin<ProcessorService> self(this); return create_surfaces(dev_, w, h, n, fmt, pool, type, s, sh); }
    HRESULT WINAPI RegisterVideoProcessorSoftwareDevice(void *) override { return E_NOTIMPL_; }
    static bool sw_vp_input_ok(UINT fmt)
    {
        return fmt == 21u /* A8R8G8B8 */ || fmt == 22u /* X8R8G8B8 */ ||
               fmt == 0x32595559u /* YUY2 */ || fmt == 0x56555941u /* AYUV */ ||
               fmt == 0x3231564eu /* NV12 */ || fmt == 0x32315659u /* YV12 */;
    }
    HRESULT WINAPI TT_NOSP GetVideoProcessorDeviceGuids(const void *desc, UINT *count, GUID **guids) override
    {
        if (!count || !guids || !tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(guids, sizeof(*guids)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(count, 0u) || !tt_dxva2::zero_out(guids)) return E_POINTER;
        tt_dxva2::DXVA2_VideoDesc_ vd;
        if (!desc || !tt_probe_peek_copy(&vd, desc, sizeof(vd))) return E_INVALIDARG;
        if (!sw_vp_input_ok(vd.Format)) return S_OK;
        GUID *out = (GUID *)tt_CoTaskMemAlloc(sizeof(GUID));
        if (!out) return E_OUTOFMEMORY;
        *out = DXVA2_VideoProcSoftwareDevice_;
        if (!tt::com_poke_u32_ms(count, 1u) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(guids), out)) {
            (void)tt::com_poke_u32_ms(count, 0u);
            tt_CoTaskMemFree(out);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetVideoProcessorRenderTargets(const GUID &g, const void *desc, UINT *count, UINT **formats) override
    {
        if (!count || !formats || !tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(formats, sizeof(*formats)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(count, 0u) || !tt_dxva2::zero_out(formats)) return E_POINTER;
        GUID g_copy;
        tt_dxva2::DXVA2_VideoDesc_ vd;
        if (!tt_probe_read_guid(tt_refiid_ptr(g), &g_copy) || !desc || !tt_probe_peek_copy(&vd, desc, sizeof(vd)))
            return E_INVALIDARG;
        if (!(g_copy == DXVA2_VideoProcSoftwareDevice_)) return E_INVALIDARG;
        if (!sw_vp_input_ok(vd.Format)) return E_FAIL;
        UINT *out = (UINT *)tt_CoTaskMemAlloc(2 * sizeof(UINT));
        if (!out) return E_OUTOFMEMORY;
        out[0] = 22u; /* D3DFMT_X8R8G8B8 */
        out[1] = 21u; /* D3DFMT_A8R8G8B8 */
        if (!tt::com_poke_u32_ms(count, 2u) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(formats), out)) {
            (void)tt::com_poke_u32_ms(count, 0u);
            tt_CoTaskMemFree(out);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetVideoProcessorSubStreamFormats(const GUID &, const void *, UINT, UINT *count, UINT **formats) override { return no_formats(count, formats); }
    HRESULT WINAPI TT_NOSP GetVideoProcessorCaps(const GUID &g, const void *desc, UINT rt, void *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof(tt_dxva2::DXVA2_VideoProcessorCaps_))) return E_POINTER;
        GUID g_copy;
        tt_dxva2::DXVA2_VideoDesc_ vd;
        if (!tt_probe_read_guid(tt_refiid_ptr(g), &g_copy) || !desc || !tt_probe_peek_copy(&vd, desc, sizeof(vd)) || !rt)
            return E_INVALIDARG;
        if (!(g_copy == DXVA2_VideoProcSoftwareDevice_) || !vd.SampleWidth || !vd.SampleHeight || !vd.Format)
            return E_INVALIDARG;
        tt_dxva2::DXVA2_VideoProcessorCaps_ c;
        tt_dxva2::fill_sw_vp_caps(&c);
        return tt_probe_poke_copy(caps, &c, sizeof(c)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetProcAmpRange(const GUID &g, const void *desc, UINT rt, UINT cap, void *range) override
    {
        if (!range || !tt_mem_writable(range, sizeof(tt_dxva2::DXVA2_ValueRange_))) return E_POINTER;
        GUID g_copy = {};
        tt_dxva2::DXVA2_VideoDesc_ vd = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(g), &g_copy) || !desc || !tt_probe_peek_copy(&vd, desc, sizeof(vd)) || !rt)
            return E_INVALIDARG;
        if (!(g_copy == DXVA2_VideoProcSoftwareDevice_) || !vd.SampleWidth || !vd.SampleHeight || !vd.Format)
            return E_INVALIDARG;
        return tt_dxva2::sw_vp_procamp_range(cap);
    }
    HRESULT WINAPI TT_NOSP GetFilterPropertyRange(const GUID &g, const void *desc, UINT rt, UINT setting, void *range) override
    {
        if (!range || !tt_mem_writable(range, sizeof(tt_dxva2::DXVA2_ValueRange_))) return E_POINTER;
        GUID g_copy = {};
        tt_dxva2::DXVA2_VideoDesc_ vd = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(g), &g_copy) || !desc || !tt_probe_peek_copy(&vd, desc, sizeof(vd)) || !rt)
            return E_INVALIDARG;
        if (!(g_copy == DXVA2_VideoProcSoftwareDevice_) || !vd.SampleWidth || !vd.SampleHeight || !vd.Format)
            return E_INVALIDARG;
        tt_dxva2::DXVA2_ValueRange_ r = {};
        if (!tt_dxva2::fill_filter_range(setting, &r)) return E_INVALIDARG;
        return tt_probe_poke_copy(range, &r, sizeof(r)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CreateVideoProcessor(const GUID &g, const void *desc, UINT rt, UINT substreams, void **proc) override
    {
        if (!tt::com_clear(proc)) return E_POINTER;
        GUID g_copy = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(g), &g_copy) || !desc || !rt || substreams > 15) return E_INVALIDARG;
        tt_dxva2::DXVA2_VideoDesc_ vd = {};
        if (!tt_probe_peek_copy(&vd, desc, sizeof(vd))) return E_POINTER;
        if (!(g_copy == DXVA2_VideoProcSoftwareDevice_) || !vd.SampleWidth || !vd.SampleHeight || !vd.Format)
            return E_INVALIDARG;
        tt::CallRefs self; AddRef(); self.hold(this);
        if (!tt::com_addref_safe(dev_)) return E_INVALIDARG;
        auto *p = new (std::nothrow) tt_dxva2::VideoProcessor(this, dev_, g_copy, vd, rt, substreams);
        if (!p) { tt::com_release_safe(dev_); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(proc, static_cast<tt_dxva2::IDirectXVideoProcessor_ *>(p), p);
    }
};
HRESULT WINAPI TT_NOSP MemConfigIface::QueryInterface(const GUID &iid, void **out) { return ps_->QueryInterface(iid, out); }
ULONG WINAPI MemConfigIface::AddRef() { return ps_->AddRef(); }
ULONG WINAPI TT_NOSP MemConfigIface::Release() { return ps_->Release(); }
HRESULT WINAPI TT_NOSP MemConfigIface::GetAvailableSurfaceTypeByIndex(DWORD idx, DWORD *type)
{
    if (!type || !tt_mem_writable(type, sizeof(*type))) return E_POINTER;
    DWORD val;
    if (idx == 0) val = DXVA2_VideoProcessorRenderTarget;
    else if (idx == 1) val = 2 /* DXVA2_SurfaceType_D3DRenderTargetTexture */;
    else return DXVA2_MF_E_NO_MORE_TYPES_;
    return tt::com_poke_u32_ms(type, val) ? S_OK : E_POINTER;
}
HRESULT WINAPI MemConfigIface::SetSurfaceType(DWORD type)
{
    if (type > 2) return E_INVALIDARG;
    __atomic_store_n(&ps_->surface_type_, type, __ATOMIC_RELAXED);
    return S_OK;
}

HRESULT create_service(tt::IUnknown *dev, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g = {};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
    /* single inheritance: the object pointer is each of its interfaces */
    if (g == IID_IDirectXVideoDecoderService) {
        if (!tt_probe_com_slots(dev, {})) return E_INVALIDARG;
        auto *s = make_d3d_svc<DecoderService>(dev);
        return tt::com_publish_owned(out, static_cast<IDirectXVideoDecoderService_ *>(s), s);
    } else if (g == IID_IDirectXVideoProcessorService || g == IID_IDirectXVideoAccelerationService) {
        if (!tt_probe_com_slots(dev, {})) return E_INVALIDARG;
        auto *s = make_d3d_svc<ProcessorService>(dev);
        return tt::com_publish_owned(out, static_cast<IDirectXVideoProcessorService_ *>(s), s);
    } else if (g == IID_IDirectXVideoMemoryConfiguration) {
        if (!tt_probe_com_slots(dev, {})) return E_INVALIDARG;
        auto *s = make_d3d_svc<ProcessorService>(dev);
        if (!s) return E_OUTOFMEMORY;
        return tt::com_publish_owned(out, &s->mem_config_, s);
    } else return E_NOINTERFACE;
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
struct LockUnlockCtx {
    VideoDeviceHandles *vh;
    HANDLE h;
    LockUnlockCtx *next;
};
pthread_mutex_t g_lock_ctx_mu = PTHREAD_MUTEX_INITIALIZER;
LockUnlockCtx *g_lock_ctx_retired = nullptr;
void dxva2_drain_lock_ctxs(void);
TT_RETIRE_DRAIN_HOOK(g_dxva2_lock_ctx_drain_hook, dxva2_drain_lock_ctxs)
void lock_ctx_retire(LockUnlockCtx *c)
{
    if (!c) return;
    c->vh = nullptr;
    c->h = nullptr;
    tt::PlainLock l(g_lock_ctx_mu);
    c->next = g_lock_ctx_retired;
    __atomic_store_n(&g_lock_ctx_retired, c, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_dxva2_lock_ctx_drain_hook);
}
void lock_ctx_repush(void *p)
{
    auto *list = static_cast<LockUnlockCtx *>(p);
    if (!list) return;
    LockUnlockCtx *tail = list;
    while (tail->next) tail = tail->next;
    tt::PlainLock l(g_lock_ctx_mu);
    tail->next = g_lock_ctx_retired;
    __atomic_store_n(&g_lock_ctx_retired, list, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_dxva2_lock_ctx_drain_hook);
}
void dxva2_drain_lock_ctxs(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_lock_ctx_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_dxva2_lock_ctx_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, lock_ctx_repush, /*at_end=*/true);
    LockUnlockCtx *list = nullptr;
    {
        tt::SysvScopedLock l(g_lock_ctx_mu);
        list = g_lock_ctx_retired;
        __atomic_store_n(&g_lock_ctx_retired, (LockUnlockCtx *)nullptr, __ATOMIC_RELAXED);
        repush.held(list);
    }
    while (list) {
        LockUnlockCtx *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}
[[gnu::noinline]] LockUnlockCtx *lock_ctx_alloc(VideoDeviceHandles *vh, HANDLE h)
{
    LockUnlockCtx *c = nullptr;
    if (__atomic_load_n(&g_lock_ctx_retired, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(g_lock_ctx_mu);
        if (g_lock_ctx_retired) {
            c = g_lock_ctx_retired;
            __atomic_store_n(&g_lock_ctx_retired, c->next, __ATOMIC_RELAXED);
        }
    }
    if (!c) c = new (std::nothrow) LockUnlockCtx{};
    if (c) { c->vh = vh; c->h = h; c->next = nullptr; }
    return c;
}
void dxva2_unlock_at_end(void *p)
{
    auto *c = static_cast<LockUnlockCtx *>(p);
    if (!c) return;
    VideoDeviceHandles *vh = c->vh;
    HANDLE hh = c->h;
    lock_ctx_retire(c);
    if (vh) vh->unlock_at_end(hh);
}
void dxva2_drain_unlock(void *p)
{
    if (!p || tt_unwind_ending) return;
    dxva2_drain_lock_ctxs();
    static_cast<VideoDeviceHandles *>(p)->drain_retired();
}

class DeviceManager9 final : public tt::Com<DeviceManager9, IDirect3DDeviceManager9_> {
    LONG own_refs_ = 1;
    VideoDeviceHandles h_{true};   /* locked per handle, not per thread */
    pthread_mutex_t svc_lock_ = PTHREAD_MUTEX_INITIALIZER;
    uint64_t svc_gen_ = 0;
    tt::IUnknown *svc_dev_ = nullptr;
    ProcessorService *proc_svc_ = nullptr;
    DecoderService *dec_svc_ = nullptr;
    void clear_services()
    {
        ProcessorService *ps = nullptr;
        DecoderService *ds = nullptr;
        {
            tt::SysvScopedLock l(svc_lock_);
            ++svc_gen_;
            svc_dev_ = nullptr;
            ps = proc_svc_; proc_svc_ = nullptr;
            ds = dec_svc_; dec_svc_ = nullptr;
        }
        tt::UnwindUndo ds_undo(ds, dxva2_release_undo);
        if (ps) ps->Release();
        ds_undo.end();
        if (ds) ds->Release();
    }
public:
    const UINT token;
    explicit DeviceManager9(UINT t) : token(t) {}
    ~DeviceManager9() { pthread_mutex_destroy(&svc_lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DeviceManager9 *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (ProcessorService *ps = self->proc_svc_) {
            self->proc_svc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ps->Release();
        }
        if (DecoderService *ds = self->dec_svc_) {
            self->dec_svc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ds->Release();
        }
        self->svc_dev_ = nullptr;
        self->h_.reset(nullptr);
        retry.end();
        delete self;
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID iid_copy = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &iid_copy)) return E_INVALIDARG;
        if (iid_copy == IID_IUnknown || iid_copy == IID_IDirect3DDeviceManager9) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDirect3DDeviceManager9_ *>(this), static_cast<IDirect3DDeviceManager9_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI ResetDevice(tt::IUnknown *device, UINT t) override
    {
        if (!device || t != token) return E_INVALIDARG;
        if (!tt_dxva2::probe_com_unk(device)) return E_INVALIDARG;
        tt::CallRefs self; AddRef(); self.hold(this);
        void *d = nullptr;
        HRESULT hr = dxva2_qi(device, IID_IDirect3DDevice9_, &d);
        if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (hr < 0 || !d) return E_INVALIDARG;
        h_.reset((tt::IUnknown *)d);
        clear_services();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP OpenDeviceHandle(HANDLE *h) override
    {
        if (!h) return E_POINTER;
        if (!tt_probe_out_ptr(h)) return E_POINTER;
        HANDLE local = nullptr;
        HRESULT hr = h_.open(&local);
        if (hr < 0) return hr;
        if (!tt::com_poke_ptr_ms(h, local)) {
            (void)h_.close(local);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI CloseDeviceHandle(HANDLE h) override { tt::SelfPin<DeviceManager9> self(this); return h_.close(h); }
    HRESULT WINAPI TestDevice(HANDLE h) override { return h_.test(h); }
    HRESULT WINAPI LockDevice(HANDLE h, void **dev, BOOL block) override
    {
        if (!tt::com_clear(dev)) return E_POINTER;
        tt::CallRefs self; AddRef(); self.hold(this);
        tt::IUnknown *state = nullptr;
        void *local_dev = nullptr;
        HRESULT hr = h_.lock(h, block, IID_IDirect3DDevice9_, &local_dev, &state);
        LockUnlockCtx *uctx = nullptr;
        if (hr >= 0 && state) {
            uctx = lock_ctx_alloc(&h_, h);
            if (!uctx) {
                (void)h_.unlock(h, nullptr);
                tt::UnwindUndo dev_u(local_dev, dxva2_release_undo);
                tt::com_release_safe(state);
                dev_u.end();
                if (local_dev) tt::com_release_safe(tt_d3d::unk(local_dev));
                return E_OUTOFMEMORY;
            }
        }
        tt::UnwindUndo drain_undo(uctx ? &h_ : nullptr, dxva2_drain_unlock);
        tt::UnwindUndo unlock_undo(uctx, dxva2_unlock_at_end, /*at_end=*/true);
        tt::UnwindUndo dev_undo(local_dev, dxva2_release_undo);
        if (state) {
            tt::UnwindUndo st_undo(state, dxva2_release_undo);
            d3d9_state_block_apply(state);   /* undo what others drew with since */
            st_undo.end();
            tt::com_release_safe(state);
        }
        dev_undo.end();
        {
            tt::NoStop ns;
            unlock_undo.end();
            drain_undo.end();
        }
        delete uctx;
        if (hr >= 0 && !tt::com_poke_ptr_ms(dev, local_dev)) {
            (void)h_.unlock(h, nullptr);
            if (local_dev) tt::com_release_safe(tt_d3d::unk(local_dev));
            return E_POINTER;
        }
        return hr;
    }
    /* save_state: capture the whole device state; the next LockDevice of this handle restores it */
    HRESULT WINAPI UnlockDevice(HANDLE h, BOOL save_state) override
    {
        tt::CallRefs self; AddRef(); self.hold(this);
        void *state = nullptr;
        if (save_state) {
            tt::IUnknown *d = nullptr;
            if (h_.device(h, &d) >= 0 && d) {
                tt::UnwindUndo d_undo(d, dxva2_release_undo);
                if (d3d9_create_state_block(d, &state) < 0) state = nullptr;
                tt::UnwindUndo st_undo(state, dxva2_release_undo);
                d_undo.end();
                tt::com_release_safe(d);
                st_undo.end();
            }
        }
        HRESULT hr = h_.unlock(h, (tt::IUnknown *)state);
        if (hr < 0 && state) tt::com_release_safe(tt_d3d::unk(state));
        return hr == VideoDeviceHandles::E_HANDLE_INVALID ? E_INVALIDARG : hr;   /* Windows: E_INVALIDARG */
    }
    HRESULT WINAPI GetVideoService(HANDLE h, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID iid_copy = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &iid_copy)) return E_INVALIDARG;
        tt::CallRefs self; AddRef(); self.hold(this);
        tt::IUnknown *d = nullptr;
        HRESULT hr = h_.device(h, &d);
        if (hr < 0) return hr;
        tt::UnwindUndo d_undo(d, dxva2_release_undo);
        if (iid_copy == IID_IDirectXVideoDecoderService) {
            DecoderService *ds = nullptr, *fresh = nullptr, *old_ds = nullptr;
            ProcessorService *old_ps = nullptr;
            uint64_t gen = 0;
            {
                tt::SysvScopedLock l(svc_lock_);
                gen = svc_gen_;
                if (svc_dev_ == d && dec_svc_) { ds = dec_svc_; ds->grab(); }
            }
            if (!ds) {
                fresh = make_d3d_svc<DecoderService>(d);
                if (!fresh) { d_undo.end(); tt::com_release_safe(d); return E_OUTOFMEMORY; }
                tt::SysvScopedLock l(svc_lock_);
                if (svc_gen_ != gen) {
                    ds = fresh; fresh = nullptr;
                } else {
                    if (svc_dev_ != d) { old_ds = dec_svc_; dec_svc_ = nullptr; old_ps = proc_svc_; proc_svc_ = nullptr; svc_dev_ = d; }
                    if (!dec_svc_) { dec_svc_ = fresh; fresh = nullptr; }
                    ds = dec_svc_;
                    ds->grab();
                }
            }
            tt::UnwindUndo ds_undo(ds, dxva2_release_undo);
            tt::UnwindUndo fresh_undo(fresh, dxva2_release_undo);
            tt::UnwindUndo old_ps_undo(old_ps, dxva2_release_undo);
            if (old_ds) old_ds->Release();
            old_ps_undo.end();
            if (old_ps) old_ps->Release();
            fresh_undo.end();
            if (fresh) fresh->Release();
            d_undo.end();
            tt::com_release_safe(d);
            void *res = static_cast<IDirectXVideoDecoderService_ *>(ds);
            if (!tt::com_poke_ptr_ms(out, res)) {
                ds_undo.end();
                ds->Release();
                return E_POINTER;
            }
            ds_undo.end();
            return S_OK;
        }
        if (iid_copy == IID_IDirectXVideoProcessorService || iid_copy == IID_IDirectXVideoAccelerationService ||
            iid_copy == IID_IDirectXVideoMemoryConfiguration) {
            ProcessorService *ps = nullptr, *fresh = nullptr, *old_ps = nullptr;
            DecoderService *old_ds = nullptr;
            uint64_t gen = 0;
            {
                tt::SysvScopedLock l(svc_lock_);
                gen = svc_gen_;
                if (svc_dev_ == d && proc_svc_) { ps = proc_svc_; ps->grab(); }
            }
            if (!ps) {
                fresh = make_d3d_svc<ProcessorService>(d);
                if (!fresh) { d_undo.end(); tt::com_release_safe(d); return E_OUTOFMEMORY; }
                tt::SysvScopedLock l(svc_lock_);
                if (svc_gen_ != gen) {
                    ps = fresh; fresh = nullptr;
                } else {
                    if (svc_dev_ != d) { old_ds = dec_svc_; dec_svc_ = nullptr; old_ps = proc_svc_; proc_svc_ = nullptr; svc_dev_ = d; }
                    if (!proc_svc_) { proc_svc_ = fresh; fresh = nullptr; }
                    ps = proc_svc_;
                    ps->grab();
                }
            }
            tt::UnwindUndo ps_undo(ps, dxva2_release_undo);
            tt::UnwindUndo fresh_undo(fresh, dxva2_release_undo);
            tt::UnwindUndo old_ps_undo(old_ps, dxva2_release_undo);
            if (old_ds) old_ds->Release();
            old_ps_undo.end();
            if (old_ps) old_ps->Release();
            fresh_undo.end();
            if (fresh) fresh->Release();
            d_undo.end();
            tt::com_release_safe(d);
            void *res = nullptr;
            hr = ps->QueryInterface(iid_copy, &res);
            ps_undo.end();
            ps->Release();
            if (hr >= 0 && !tt::com_poke_ptr_ms(out, res)) {
                tt::com_release_safe(static_cast<tt::IUnknown *>(res));
                return E_POINTER;
            }
            return hr;
        }
        d_undo.end();
        tt::com_release_safe(d);
        return E_NOINTERFACE;
    }
};
UINT next_token;
}   /* namespace */

static UINT g_devmgr_seed = 0;
static WINAPI __attribute__((noinline, cold)) UINT devmgr_seed_init(void)
{
    UINT s = (UINT)(tt_qpc_100ns() / 10000) | 0x10000;   /* differs per process */
    UINT exp = 0;
    if (!__atomic_compare_exchange_n(&g_devmgr_seed, &exp, s, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return exp;
    return s;
}
static WINAPI HRESULT tt_DXVA2CreateDirect3DDeviceManager9(UINT *token, IDirect3DDeviceManager9_ **out)
{
    if (!token || !out || !tt_mem_writable(token, sizeof(*token)) || !tt::com_clear(out))
        return E_POINTER;
    UINT seed = __atomic_load_n(&g_devmgr_seed, __ATOMIC_RELAXED);
    if (__builtin_expect(!seed, 0)) seed = devmgr_seed_init();
    DeviceManager9 *m = new (std::nothrow) DeviceManager9(seed + __atomic_add_fetch(&next_token, 1, __ATOMIC_RELAXED));
    if (!m) return E_OUTOFMEMORY;
    if (!tt::com_poke_u32_ms(token, m->token) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDirect3DDeviceManager9_ *>(m))) {
        m->Release();
        return E_POINTER;
    }
    return S_OK;
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static WINAPI HRESULT tt_DXVA2CreateVideoService(tt::IUnknown *dev, const GUID *iid, void **out)
{
    if (out && !tt::com_clear(out)) return E_POINTER;
    if (!dev) {
        /* Win11 26100 dxva2.dll dereferences pDD directly (STATUS_ACCESS_VIOLATION). */
        ULONG_PTR info[2] = { 0, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return E_INVALIDARG;
    }
    if (!iid) return E_INVALIDARG;
    return create_service(dev, *iid, out);
}

/* ================================================================== physical monitors (DDC/CI) */

constexpr DWORD ERROR_GRAPHICS_I2C_ERROR_TRANSMITTING_DATA_ = 0xC0262582, ERROR_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_ = 0xC026258C;
struct PHYSICAL_MONITOR_ { HANDLE hPhysicalMonitor; WCHAR szPhysicalMonitorDescription[128]; };

namespace {
pthread_mutex_t phys_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<uintptr_t> phys_handles;   /* open physical monitor handles */
uintptr_t next_phys = 0x10;

bool valid_monitor(HMONITOR m)
{
    if (!m) return false;
    static void *slot;
    auto gmi = (BOOL (WINAPI *)(HMONITOR, void *))tt_cached_builtin(&slot, "user32", "GetMonitorInfoW");
    if (!gmi) return false;
    struct mon_info_t { DWORD cb; RECT r, w; DWORD flags; };
    tt::GuestScratch<mon_info_t> mi;
    if (!mi) return false;
    mi->cb = sizeof(mon_info_t);
    return gmi(m, mi.get()) != FALSE;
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
    if (!tt_probe_com_slots(dev, { 6, 9 })) return nullptr;
    struct { UINT adapter; UINT type; HWND focus; DWORD flags; } cp = {};   /* D3DDEVICE_CREATION_PARAMETERS */
    void *d3d = nullptr;
    if (tt_d3d::call<HRESULT>(dev, 9, (void *)&cp) < 0 || tt_d3d::call<HRESULT>(dev, 6, &d3d) < 0 || !d3d) return nullptr;
    tt::UnwindUndo d3d_undo(d3d, dxva2_release_undo);
    HMONITOR m = tt_probe_com_slots(d3d, { 15 }) ? tt_d3d::call<HMONITOR>(d3d, 15, cp.adapter) : nullptr;   /* IDirect3D9::GetAdapterMonitor */
    d3d_undo.end();
    tt::com_release_safe(tt_d3d::unk(d3d));
    return m;
}
}   /* namespace */

static WINAPI BOOL tt_GetNumberOfPhysicalMonitorsFromHMONITOR(HMONITOR m, DWORD *n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(n, sizeof(*n))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!valid_monitor(m)) { tt_set_last_error(1461 /* ERROR_INVALID_MONITOR_HANDLE */); return FALSE; }
    if (!tt::com_poke_u32_ms(n, 1u)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetPhysicalMonitorsFromHMONITOR(HMONITOR m, DWORD size, PHYSICAL_MONITOR_ *out)
{
    if (!out || size != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(out, sizeof *out)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!valid_monitor(m)) { tt_set_last_error(1461 /* ERROR_INVALID_MONITOR_HANDLE */); return FALSE; }
    uintptr_t h = 0;
    {
        tt::SysvScopedLock l(phys_lock);
        if (!tt::try_vec_grow(phys_handles, phys_handles.size() + 1)) {
            l.unlock();
            tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
            return FALSE;
        }
        h = next_phys;
        phys_handles.push_back(next_phys);
        next_phys += 4;
    }
    PHYSICAL_MONITOR_ pm = {};
    pm.hPhysicalMonitor = (HANDLE)h;
    static const char desc[] = "Generic PnP Monitor";
    for (size_t i = 0; i < sizeof(desc); i++) pm.szPhysicalMonitorDescription[i] = (WCHAR)desc[i];
    if (!tt_poke_copy(out, &pm, sizeof(pm))) {
        tt::SysvScopedLock l(phys_lock);
        for (size_t i = 0; i < phys_handles.size(); i++)
            if (phys_handles[i] == h) { phys_handles.erase(phys_handles.begin() + (long)i); break; }
        l.unlock();
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI HRESULT tt_GetNumberOfPhysicalMonitorsFromIDirect3DDevice9(tt::IUnknown *dev, DWORD *n)
{
    if (!dev || !n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
    HMONITOR m = device_monitor(dev);
    if (!valid_monitor(m)) return E_INVALIDARG;
    return tt::com_poke_u32_ms(n, 1u) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_GetPhysicalMonitorsFromIDirect3DDevice9(tt::IUnknown *dev, DWORD size, PHYSICAL_MONITOR_ *out)
{
    if (!dev || !out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (size != 1) return E_INVALIDARG;
    if (!tt_GetPhysicalMonitorsFromHMONITOR(device_monitor(dev), size, out))
        return tt_get_last_error() == 998 /* ERROR_NOACCESS */ ? E_POINTER : E_INVALIDARG;
    return S_OK;
}
static WINAPI BOOL tt_DestroyPhysicalMonitor(HANDLE h)
{
    tt::SysvScopedLock l(phys_lock);
    for (size_t i = 0; i < phys_handles.size(); i++)
        if (phys_handles[i] == (uintptr_t)h) { phys_handles.erase(phys_handles.begin() + (long)i); return TRUE; }
    l.unlock();
    tt_set_last_error(ERROR_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_);
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_DestroyPhysicalMonitors(DWORD size, PHYSICAL_MONITOR_ *a)
{
    if (!size || !a) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_read_array(a, size, sizeof(*a))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    BOOL ok = TRUE;
    for (DWORD i = 0; i < size; i++) {
        HANDLE h = nullptr;
        if (!tt_peek_copy(&h, &a[i].hPhysicalMonitor, sizeof(h))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        ok &= tt_DestroyPhysicalMonitor(h);
    }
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
    struct StreamStateData {
        DXVAHD_STREAM_STATE_D3DFORMAT_DATA_ fmt = { 0 };
        DXVAHD_STREAM_STATE_FRAME_FORMAT_DATA_ frame_fmt = { 0 };
        DXVAHD_STREAM_STATE_INPUT_COLOR_SPACE_DATA_ color_space = { 0 };
        DXVAHD_STREAM_STATE_OUTPUT_RATE_DATA_ output_rate = { FALSE, 0, { 0, 0 } };
        DXVAHD_STREAM_STATE_SOURCE_RECT_DATA_ src_rect = { FALSE, {} };
        DXVAHD_STREAM_STATE_DESTINATION_RECT_DATA_ dst_rect = { FALSE, {} };
        DXVAHD_STREAM_STATE_ALPHA_DATA_ alpha = { FALSE, 1.0f };
        DXVAHD_STREAM_STATE_LUMA_KEY_DATA_ luma_key = { FALSE, 0.0f, 0.0f };
        DXVAHD_STREAM_STATE_ASPECT_RATIO_DATA_ aspect = { FALSE, { 1, 1 }, { 1, 1 } };
        DXVAHD_STREAM_STATE_FILTER_DATA_ filters[7] = {
            { FALSE, 0 }, { FALSE, 100 }, { FALSE, 0 }, { FALSE, 100 },
            { FALSE, 0 }, { FALSE, 0 }, { FALSE, 0 }
        };
    };
    struct StreamState : StreamStateData {
        std::vector<DWORD> palette;
    };

    LONG own_refs_ = 1;
    DxvahdDevice *dev_;
    HANDLE sw_vp_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DXVAHD_BLT_STATE_TARGET_RECT_DATA_ target_rect_ = { FALSE, {} };
    DXVAHD_BLT_STATE_BACKGROUND_COLOR_DATA_ bg_color_ = { FALSE, { 0.0f, 0.0f, 0.0f, 1.0f } };
    DXVAHD_BLT_STATE_OUTPUT_COLOR_SPACE_DATA_ out_cs_ = { 0 };
    DXVAHD_BLT_STATE_ALPHA_FILL_DATA_ alpha_fill_ = { 0 /* OPAQUE */, 0 };
    DXVAHD_BLT_STATE_CONSTRICTION_DATA_ constriction_ = { FALSE, { 1, 1 } };
    UINT max_streams_;
    std::vector<StreamState> streams_;

public:
    DxvahdVideoProcessor(DxvahdDevice *dev, HANDLE sw_vp, UINT max_streams);
    ~DxvahdVideoProcessor() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDXVAHD_VideoProcessor }); }
    HRESULT WINAPI SetVideoProcessBltState(UINT state, UINT size, const void *data) override;
    HRESULT WINAPI GetVideoProcessBltState(UINT state, UINT size, void *data) override;
    HRESULT WINAPI SetVideoProcessStreamState(UINT stream, UINT state, UINT size, const void *data) override;
    HRESULT WINAPI GetVideoProcessStreamState(UINT stream, UINT state, UINT size, void *data) override;
    HRESULT WINAPI VideoProcessBltHD(void *out_surface, UINT out_frame, UINT stream_count, const DXVAHD_STREAM_DATA_ *streams) override;
};

class DxvahdDevice final : public tt::Com<DxvahdDevice, IDXVAHD_Device_> {
    LONG own_refs_ = 1;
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
    ~DxvahdDevice() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DxvahdDevice *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (self->has_plugin_ && self->cbs_.DestroyDevice && self->sw_dev_) {
            HANDLE sw = self->sw_dev_;
            self->sw_dev_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::AppCall app;
            self->cbs_.DestroyDevice(sw);
        }
        if (tt::IUnknown *d = self->d3d_dev_) {
            self->d3d_dev_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(d);
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDXVAHD_Device }); }
    HRESULT WINAPI CreateVideoSurface(UINT w, UINT h, UINT fmt, UINT pool, DWORD, UINT type, UINT num_surfaces,
                                      void **surfaces, HANDLE *shared) override
    {
        if (!num_surfaces || type > 2 || !w || !h) return E_INVALIDARG;
        if (shared && num_surfaces > 1) return E_INVALIDARG;
        if (shared && !tt_mem_writable(shared, sizeof(*shared))) return E_POINTER;
        size_t out_bytes = 0;
        if (!surfaces || !tt::checked_mul((size_t)num_surfaces, sizeof(*surfaces), &out_bytes) ||
            !tt_mem_writable(surfaces, out_bytes) || !tt_poke_zero(surfaces, out_bytes))
            return E_POINTER;
        tt::SelfPin<DxvahdDevice> self(this);
        if (type == 1 /* VIDEO_INPUT_PRIVATE */ && has_plugin_ && cbs_.ProposeVideoPrivateFormat) {
            HRESULT hr;
            { tt::AppCall app; hr = cbs_.ProposeVideoPrivateFormat(sw_dev_, &fmt); }
            if (hr < 0) return hr;
        }
        return create_surfaces_staged(d3d_dev_, w, h, num_surfaces, fmt, pool,
                                      type == 2 /* VIDEO_OUTPUT */, false, surfaces, shared);
    }
    HRESULT WINAPI TT_NOSP GetVideoProcessorDeviceCaps(DXVAHD_VPDEVCAPS_ *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
        if (has_plugin_) { tt::SelfPin<DxvahdDevice> self(this); tt::AppCall app; return cbs_.GetVideoProcessorDeviceCaps(sw_dev_, &desc_, usage_, caps); }
        DXVAHD_VPDEVCAPS_ out = {};
        out.DeviceType = 1 /* DXVAHD_DEVICE_TYPE_SOFTWARE */;
        out.DeviceCaps = 0x4 | 0x8;   /* RGB_RANGE_CONVERSION | YCbCr_MATRIX_CONVERSION */
        out.FeatureCaps = 0x1;        /* ALPHA_FILL */
        out.FilterCaps = 0x1 | 0x2 | 0x4 | 0x8;   /* BRIGHTNESS | CONTRAST | HUE | SATURATION */
        out.InputPool = 0;            /* D3DPOOL_DEFAULT */
        out.OutputFormatCount = (UINT)(sizeof(dxvahd_output_formats) / sizeof(dxvahd_output_formats[0]));
        out.InputFormatCount = (UINT)(sizeof(dxvahd_input_formats) / sizeof(dxvahd_input_formats[0]));
        out.VideoProcessorCount = 1;
        out.MaxInputStreams = DXVAHD_MAX_STREAMS_;
        out.MaxStreamStates = DXVAHD_MAX_STREAMS_;
        return tt_poke_copy(caps, &out, sizeof(out)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetVideoProcessorOutputFormats(UINT count, UINT *formats) override
    {
        if (!formats) return E_POINTER;
        if (!count) return E_INVALIDARG;
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)count, sizeof(*formats), &bytes) || !tt_mem_writable(formats, bytes)) return E_POINTER;
        if (has_plugin_) { tt::SelfPin<DxvahdDevice> self(this); tt::AppCall app; return cbs_.GetVideoProcessorOutputFormats(sw_dev_, &desc_, usage_, count, formats); }
        constexpr UINT n = (UINT)(sizeof(dxvahd_output_formats) / sizeof(dxvahd_output_formats[0]));
        if (count != n) return E_INVALIDARG;
        return tt_poke_copy(formats, dxvahd_output_formats, sizeof(dxvahd_output_formats)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetVideoProcessorInputFormats(UINT count, UINT *formats) override
    {
        if (!formats) return E_POINTER;
        if (!count) return E_INVALIDARG;
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)count, sizeof(*formats), &bytes) || !tt_mem_writable(formats, bytes)) return E_POINTER;
        if (has_plugin_) { tt::SelfPin<DxvahdDevice> self(this); tt::AppCall app; return cbs_.GetVideoProcessorInputFormats(sw_dev_, &desc_, usage_, count, formats); }
        constexpr UINT n = (UINT)(sizeof(dxvahd_input_formats) / sizeof(dxvahd_input_formats[0]));
        if (count != n) return E_INVALIDARG;
        return tt_poke_copy(formats, dxvahd_input_formats, sizeof(dxvahd_input_formats)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetVideoProcessorCaps(UINT count, DXVAHD_VPCAPS_ *caps) override
    {
        if (!caps) return E_POINTER;
        if (!count) return E_INVALIDARG;
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)count, sizeof(*caps), &bytes) || !tt_mem_writable(caps, bytes)) return E_POINTER;
        if (has_plugin_) { tt::SelfPin<DxvahdDevice> self(this); tt::AppCall app; return cbs_.GetVideoProcessorCaps(sw_dev_, &desc_, usage_, count, caps); }
        if (count != 1) return E_INVALIDARG;
        DXVAHD_VPCAPS_ out = {};
        out.VPGuid = DXVA2_VideoProcSoftwareDevice_;
        out.ProcessorCaps = 0x1 | 0x2;   /* DEINTERLACE_BLEND | DEINTERLACE_BOB */
        return tt_poke_copy(caps, &out, sizeof(out)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetVideoProcessorCustomRates(const GUID *vp_guid, UINT count, DXVAHD_CUSTOM_RATE_DATA_ *rates) override
    {
        if (!vp_guid || !rates || !tt_mem_readable(vp_guid, sizeof(*vp_guid))) return E_POINTER;
        if (!count) return E_INVALIDARG;
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)count, sizeof(*rates), &bytes) || !tt_mem_writable(rates, bytes)) return E_POINTER;
        if (has_plugin_) { tt::SelfPin<DxvahdDevice> self(this); tt::AppCall app; return cbs_.GetVideoProcessorCustomRates(sw_dev_, vp_guid, count, rates); }
        return E_INVALIDARG;   /* CustomRateCount is 0 */
    }
    HRESULT WINAPI TT_NOSP GetVideoProcessorFilterRange(UINT filter, DXVAHD_FILTER_RANGE_DATA_ *range) override
    {
        if (!range || !tt_mem_writable(range, sizeof(*range))) return E_POINTER;
        if (has_plugin_) { tt::SelfPin<DxvahdDevice> self(this); tt::AppCall app; return cbs_.GetVideoProcessorFilterRange(sw_dev_, filter, range); }
        DXVAHD_FILTER_RANGE_DATA_ r = {};
        if (!dxvahd_builtin_filter_range(filter, &r)) return E_INVALIDARG;
        return tt_poke_copy(range, &r, sizeof(r)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CreateVideoProcessor(const GUID *vp_guid, IDXVAHD_VideoProcessor_ **vp) override
    {
        if (vp && !tt_dxva2::zero_out(vp)) return E_POINTER;
        GUID g = {};
        if (!vp || !tt_probe_read_guid(vp_guid, &g)) return E_POINTER;
        tt::SelfPin<DxvahdDevice> self(this);
        HANDLE sw_vp = nullptr;
        UINT max_streams = DXVAHD_MAX_STREAMS_;
        if (has_plugin_) {
            DXVAHD_VPDEVCAPS_ caps = {};
            HRESULT chr;
            { tt::AppCall app; chr = cbs_.GetVideoProcessorDeviceCaps(sw_dev_, &desc_, usage_, &caps); }
            if (chr >= 0 && caps.MaxStreamStates) {
                max_streams = caps.MaxStreamStates;
            }
            HRESULT hr;
            { tt::AppCall app; hr = cbs_.CreateVideoProcessor(sw_dev_, vp_guid, &sw_vp); }
            if (hr < 0) return hr;
        } else {
            if (!(g == DXVA2_VideoProcSoftwareDevice_)) return E_INVALIDARG;
        }
        auto *p = new (std::nothrow) DxvahdVideoProcessor(this, sw_vp, max_streams);
        if (!p) {
            if (has_plugin_ && cbs_.DestroyVideoProcessor && sw_vp) { tt::AppCall app; cbs_.DestroyVideoProcessor(sw_vp); }
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(vp, static_cast<IDXVAHD_VideoProcessor_ *>(p), p);
    }
};

DxvahdVideoProcessor::DxvahdVideoProcessor(DxvahdDevice *dev, HANDLE sw_vp, UINT max_streams)
    : dev_(dev), sw_vp_(sw_vp), max_streams_(max_streams ? max_streams : 1)
{
    dev_->AddRef();
}
void DxvahdVideoProcessor::destroy(void *p)
{
    auto *self = static_cast<DxvahdVideoProcessor *>(p);
    if (!self || tt_unwind_ending) return;
    tt::UnwindUndo retry(self, destroy);
    if (self->dev_ && self->dev_->has_plugin_ && self->dev_->cbs_.DestroyVideoProcessor && self->sw_vp_) {
        HANDLE sw = self->sw_vp_;
        self->sw_vp_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt::AppCall app;
        self->dev_->cbs_.DestroyVideoProcessor(sw);
    }
    if (DxvahdDevice *d = self->dev_) {
        self->dev_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        d->Release();
    }
    retry.end();
    delete self;
}
HRESULT WINAPI TT_NOSP DxvahdVideoProcessor::SetVideoProcessBltState(UINT state, UINT size, const void *data)
{
    if (!data) return E_POINTER;
    tt::SelfPin<DxvahdVideoProcessor> self(this);
    if (state == 1000 /* PRIVATE */) {
        if (size != sizeof(DXVAHD_BLT_STATE_PRIVATE_DATA_)) return E_INVALIDARG;
        DXVAHD_BLT_STATE_PRIVATE_DATA_ priv = {};
        if (!tt_probe_peek_copy(&priv, data, sizeof(priv))) return E_POINTER;
        if (!dev_->has_plugin_) return E_INVALIDARG;
        tt::AppCall app;
        return dev_->cbs_.SetVideoProcessBltState(sw_vp_, state, size, &priv);
    }
    /* Validate state, size, and field constraints before invoking any plugin or mutating cache. */
    DXVAHD_BLT_STATE_TARGET_RECT_DATA_ target_rect = {};
    DXVAHD_BLT_STATE_BACKGROUND_COLOR_DATA_ bg_color = {};
    DXVAHD_BLT_STATE_OUTPUT_COLOR_SPACE_DATA_ out_cs = {};
    DXVAHD_BLT_STATE_ALPHA_FILL_DATA_ alpha_fill = {};
    DXVAHD_BLT_STATE_CONSTRICTION_DATA_ constriction = {};
    const void *local_data = nullptr;
    switch (state) {
    case 0 /* TARGET_RECT */:
        if (size != sizeof(target_rect)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&target_rect, data, sizeof(target_rect))) return E_POINTER;
        local_data = &target_rect;
        break;
    case 1 /* BACKGROUND_COLOR */:
        if (size != sizeof(bg_color)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&bg_color, data, sizeof(bg_color))) return E_POINTER;
        local_data = &bg_color;
        break;
    case 2 /* OUTPUT_COLOR_SPACE */:
        if (size != sizeof(out_cs)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&out_cs, data, sizeof(out_cs))) return E_POINTER;
        local_data = &out_cs;
        break;
    case 3 /* ALPHA_FILL */:
        if (size != sizeof(alpha_fill)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&alpha_fill, data, sizeof(alpha_fill))) return E_POINTER;
        if (alpha_fill.Mode > 3 || (alpha_fill.Mode == 3 && alpha_fill.StreamNumber >= max_streams_)) return E_INVALIDARG;
        local_data = &alpha_fill;
        break;
    case 4 /* CONSTRICTION */:
        if (size != sizeof(constriction)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&constriction, data, sizeof(constriction))) return E_POINTER;
        if (constriction.Enable && (constriction.Size.cx <= 0 || constriction.Size.cy <= 0)) return E_INVALIDARG;
        local_data = &constriction;
        break;
    default:
        return E_INVALIDARG;
    }
    if (dev_->has_plugin_) {
        HRESULT hr;
        { tt::AppCall app; hr = dev_->cbs_.SetVideoProcessBltState(sw_vp_, state, size, local_data); }
        if (hr < 0) return hr;
    }
    tt::ScopedLock l(lock_);
    switch (state) {
    case 0: target_rect_ = target_rect; break;
    case 1: bg_color_ = bg_color; break;
    case 2: out_cs_ = out_cs; break;
    case 3: alpha_fill_ = alpha_fill; break;
    case 4: constriction_ = constriction; break;
    }
    return S_OK;
}
HRESULT WINAPI TT_NOSP DxvahdVideoProcessor::GetVideoProcessBltState(UINT state, UINT size, void *data)
{
    if (!data) return E_POINTER;
    if (state == 1000 /* PRIVATE */) {
        if (size != sizeof(DXVAHD_BLT_STATE_PRIVATE_DATA_)) return E_INVALIDARG;
        if (!tt_mem_writable(data, size)) return E_POINTER;
        if (dev_->has_plugin_ && dev_->cbs_.GetVideoProcessBltStatePrivate) {
            tt::SelfPin<DxvahdVideoProcessor> self(this);
            tt::AppCall app;
            return dev_->cbs_.GetVideoProcessBltStatePrivate(sw_vp_, (DXVAHD_BLT_STATE_PRIVATE_DATA_ *)data);
        }
        return E_INVALIDARG;
    }
    UINT expect = 0;
    switch (state) {
    case 0: expect = sizeof(target_rect_); break;
    case 1: expect = sizeof(bg_color_); break;
    case 2: expect = sizeof(out_cs_); break;
    case 3: expect = sizeof(alpha_fill_); break;
    case 4: expect = sizeof(constriction_); break;
    default: return E_INVALIDARG;
    }
    if (size != expect) return E_INVALIDARG;
    if (!tt_mem_writable(data, expect)) return E_POINTER;
    union {
        DXVAHD_BLT_STATE_TARGET_RECT_DATA_ target_rect;
        DXVAHD_BLT_STATE_BACKGROUND_COLOR_DATA_ bg_color;
        DXVAHD_BLT_STATE_OUTPUT_COLOR_SPACE_DATA_ out_cs;
        DXVAHD_BLT_STATE_ALPHA_FILL_DATA_ alpha_fill;
        DXVAHD_BLT_STATE_CONSTRICTION_DATA_ constriction;
    } snap = {};
    {
        tt::ScopedLock l(lock_);
        switch (state) {
        case 0: snap.target_rect = target_rect_; break;
        case 1: snap.bg_color = bg_color_; break;
        case 2: snap.out_cs = out_cs_; break;
        case 3: snap.alpha_fill = alpha_fill_; break;
        case 4: snap.constriction = constriction_; break;
        }
    }
    return tt_poke_copy(data, &snap, expect) ? S_OK : E_POINTER;
}
HRESULT WINAPI DxvahdVideoProcessor::SetVideoProcessStreamState(UINT stream, UINT state, UINT size, const void *data)
{
    if (!data) return E_POINTER;
    if (stream >= max_streams_) return E_INVALIDARG;
    tt::SelfPin<DxvahdVideoProcessor> self(this);
    if (state == 1000 /* PRIVATE */) {
        if (size != sizeof(DXVAHD_STREAM_STATE_PRIVATE_DATA_)) return E_INVALIDARG;
        DXVAHD_STREAM_STATE_PRIVATE_DATA_ priv = {};
        if (!tt_probe_peek_copy(&priv, data, sizeof(priv))) return E_POINTER;
        if (!dev_->has_plugin_) return E_INVALIDARG;
        tt::AppCall app;
        return dev_->cbs_.SetVideoProcessStreamState(sw_vp_, stream, state, size, &priv);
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
    DWORD pal_buf[256];
    DXVAHD_STREAM_STATE_LUMA_KEY_DATA_ luma_key = {};
    DXVAHD_STREAM_STATE_ASPECT_RATIO_DATA_ aspect = {};
    DXVAHD_STREAM_STATE_FILTER_DATA_ filter_data = {};
    const void *local_data = nullptr;
    switch (state) {
    case 0 /* D3DFORMAT */:
        if (size != sizeof(fmt)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&fmt, data, sizeof(fmt))) return E_POINTER;
        local_data = &fmt;
        break;
    case 1 /* FRAME_FORMAT */:
        if (size != sizeof(frame_fmt)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&frame_fmt, data, sizeof(frame_fmt))) return E_POINTER;
        if (frame_fmt.FrameFormat > 2) return E_INVALIDARG;
        local_data = &frame_fmt;
        break;
    case 2 /* INPUT_COLOR_SPACE */:
        if (size != sizeof(color_space)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&color_space, data, sizeof(color_space))) return E_POINTER;
        local_data = &color_space;
        break;
    case 3 /* OUTPUT_RATE */:
        if (size != sizeof(output_rate)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&output_rate, data, sizeof(output_rate))) return E_POINTER;
        if (output_rate.OutputRate > 2) return E_INVALIDARG;
        local_data = &output_rate;
        break;
    case 4 /* SOURCE_RECT */:
        if (size != sizeof(src_rect)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&src_rect, data, sizeof(src_rect))) return E_POINTER;
        local_data = &src_rect;
        break;
    case 5 /* DESTINATION_RECT */:
        if (size != sizeof(dst_rect)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&dst_rect, data, sizeof(dst_rect))) return E_POINTER;
        local_data = &dst_rect;
        break;
    case 6 /* ALPHA */:
        if (size != sizeof(alpha)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&alpha, data, sizeof(alpha))) return E_POINTER;
        if (alpha.Enable && !(alpha.Alpha >= 0.0f && alpha.Alpha <= 1.0f)) return E_INVALIDARG;
        local_data = &alpha;
        break;
    case 7 /* PALETTE */:
        if (size != sizeof(palette)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&palette, data, sizeof(palette))) return E_POINTER;
        if (palette.Count > 256 || (palette.Count && !palette.pEntries)) return E_INVALIDARG;
        if (palette.Count) {
            if (!tt_probe_peek_copy(pal_buf, palette.pEntries, (size_t)palette.Count * sizeof(DWORD))) return E_POINTER;
            palette.pEntries = pal_buf;
        }
        local_data = &palette;
        break;
    case 8 /* LUMA_KEY */:
        if (size != sizeof(luma_key)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&luma_key, data, sizeof(luma_key))) return E_POINTER;
        local_data = &luma_key;
        break;
    case 9 /* ASPECT_RATIO */:
        if (size != sizeof(aspect)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&aspect, data, sizeof(aspect))) return E_POINTER;
        local_data = &aspect;
        break;
    case 100: case 101: case 102: case 103: case 104: case 105: case 106: {
        UINT idx = state - 100;
        if (size != sizeof(filter_data)) return E_INVALIDARG;
        if (!tt_probe_peek_copy(&filter_data, data, sizeof(filter_data))) return E_POINTER;
        if (!dev_->has_plugin_) {
            DXVAHD_FILTER_RANGE_DATA_ r;
            if (!dxvahd_builtin_filter_range(idx, &r)) return E_INVALIDARG;
            if (filter_data.Enable && (filter_data.Level < r.Minimum || filter_data.Level > r.Maximum)) return E_INVALIDARG;
        }
        local_data = &filter_data;
        break;
    }
    default:
        return E_INVALIDARG;
    }
    if (dev_->has_plugin_) {
        HRESULT hr;
        { tt::AppCall app; hr = dev_->cbs_.SetVideoProcessStreamState(sw_vp_, stream, state, size, local_data); }
        if (hr < 0) return hr;
    }
    tt::SysvScopedLock l(lock_);
    if (stream >= streams_.size()) {
        if (!tt::try_vec_grow(streams_, (size_t)stream + 1)) return E_OUTOFMEMORY;
        streams_.resize((size_t)stream + 1);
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
        if (!tt::try_vec_grow(s.palette, palette.Count)) return E_OUTOFMEMORY;
        s.palette.assign(pal_buf, pal_buf + palette.Count);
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
    if (stream >= max_streams_) return E_INVALIDARG;
    if (state == 1000 /* PRIVATE */) {
        if (size != sizeof(DXVAHD_STREAM_STATE_PRIVATE_DATA_)) return E_INVALIDARG;
        if (!tt_mem_writable(data, size)) return E_POINTER;
        if (dev_->has_plugin_ && dev_->cbs_.GetVideoProcessStreamStatePrivate) {
            tt::SelfPin<DxvahdVideoProcessor> self(this);
            tt::AppCall app;
            return dev_->cbs_.GetVideoProcessStreamStatePrivate(sw_vp_, stream, (DXVAHD_STREAM_STATE_PRIVATE_DATA_ *)data);
        }
        return E_INVALIDARG;
    }
    if (state == 7) {
        if (size != sizeof(DXVAHD_STREAM_STATE_PALETTE_DATA_)) return E_INVALIDARG;
        if (!tt_mem_writable(data, size)) return E_POINTER;
        DXVAHD_STREAM_STATE_PALETTE_DATA_ d = {};
        if (!tt_peek_copy(&d, data, sizeof(d))) return E_POINTER;
        if (d.Count && !d.pEntries) return E_POINTER;
        if (d.Count && (d.Count > (UINT)(SIZE_MAX / sizeof(DWORD)) || !tt_mem_writable(d.pEntries, (size_t)d.Count * sizeof(DWORD))))
            return E_POINTER;
        std::vector<DWORD> pal;
        {
            tt::SysvScopedLock l(lock_);
            if (stream < streams_.size()) {
                const auto &sp = streams_[stream].palette;
                if (!sp.empty()) {
                    if (!tt::try_vec_grow(pal, sp.size())) return E_OUTOFMEMORY;
                    pal.assign(sp.begin(), sp.end());
                }
            }
        }
        UINT copy = d.Count < (UINT)pal.size() ? d.Count : (UINT)pal.size();
        if (copy && !tt_poke_copy(d.pEntries, pal.data(), (size_t)copy * sizeof(DWORD))) return E_POINTER;
        d.Count = (UINT)pal.size();
        return tt_poke_copy(data, &d, sizeof(d)) ? S_OK : E_POINTER;
    }
    UINT expect = 0;
    switch (state) {
    case 0: expect = sizeof(StreamState::fmt); break;
    case 1: expect = sizeof(StreamState::frame_fmt); break;
    case 2: expect = sizeof(StreamState::color_space); break;
    case 3: expect = sizeof(StreamState::output_rate); break;
    case 4: expect = sizeof(StreamState::src_rect); break;
    case 5: expect = sizeof(StreamState::dst_rect); break;
    case 6: expect = sizeof(StreamState::alpha); break;
    case 8: expect = sizeof(StreamState::luma_key); break;
    case 9: expect = sizeof(StreamState::aspect); break;
    case 100: case 101: case 102: case 103: case 104: case 105: case 106: expect = sizeof(DXVAHD_STREAM_STATE_FILTER_DATA_); break;
    default: return E_INVALIDARG;
    }
    if (size != expect) return E_INVALIDARG;
    if (state >= 100 && state <= 106 && !dev_->has_plugin_) {
        DXVAHD_FILTER_RANGE_DATA_ r;
        if (!dxvahd_builtin_filter_range(state - 100, &r)) return E_INVALIDARG;
    }
    if (!tt_mem_writable(data, expect)) return E_POINTER;
    union {
        DXVAHD_STREAM_STATE_D3DFORMAT_DATA_ fmt;
        DXVAHD_STREAM_STATE_FRAME_FORMAT_DATA_ frame_fmt;
        DXVAHD_STREAM_STATE_INPUT_COLOR_SPACE_DATA_ color_space;
        DXVAHD_STREAM_STATE_OUTPUT_RATE_DATA_ output_rate;
        DXVAHD_STREAM_STATE_SOURCE_RECT_DATA_ src_rect;
        DXVAHD_STREAM_STATE_DESTINATION_RECT_DATA_ dst_rect;
        DXVAHD_STREAM_STATE_ALPHA_DATA_ alpha;
        DXVAHD_STREAM_STATE_LUMA_KEY_DATA_ luma_key;
        DXVAHD_STREAM_STATE_ASPECT_RATIO_DATA_ aspect;
        DXVAHD_STREAM_STATE_FILTER_DATA_ filter;
    } snap = {};
    {
        static constexpr StreamStateData def_stream{};
        tt::SysvScopedLock l(lock_);
        const StreamStateData &s = stream < streams_.size() ? static_cast<const StreamStateData &>(streams_[stream]) : def_stream;
        switch (state) {
        case 0: snap.fmt = s.fmt; break;
        case 1: snap.frame_fmt = s.frame_fmt; break;
        case 2: snap.color_space = s.color_space; break;
        case 3: snap.output_rate = s.output_rate; break;
        case 4: snap.src_rect = s.src_rect; break;
        case 5: snap.dst_rect = s.dst_rect; break;
        case 6: snap.alpha = s.alpha; break;
        case 8: snap.luma_key = s.luma_key; break;
        case 9: snap.aspect = s.aspect; break;
        case 100: case 101: case 102: case 103: case 104: case 105: case 106: snap.filter = s.filters[state - 100]; break;
        }
    }
    return tt_poke_copy(data, &snap, expect) ? S_OK : E_POINTER;
}
HRESULT WINAPI DxvahdVideoProcessor::VideoProcessBltHD(void *out_surface, UINT out_frame, UINT stream_count, const DXVAHD_STREAM_DATA_ *streams)
{
    if (!out_surface || !streams) return E_POINTER;
    if (!stream_count || stream_count > max_streams_) return E_INVALIDARG;
    size_t sbytes = 0;
    if (!tt::checked_mul((size_t)stream_count, sizeof(*streams), &sbytes) || !tt_mem_readable(streams, sbytes)) return E_POINTER;
    /* this pinned across the plugin / StretchRect (they may release it), and one heap snapshot freed before it if they unwind */
    tt::CallRefs refs;
    AddRef(); refs.hold(this);
    struct Snap {
        DXVAHD_STREAM_DATA_ s;
        DXVAHD_STREAM_STATE_SOURCE_RECT_DATA_ src;
        DXVAHD_STREAM_STATE_DESTINATION_RECT_DATA_ dst;
    };
    size_t snap_bytes = 0;
    if (!tt::checked_mul((size_t)stream_count, sizeof(Snap), &snap_bytes) || !tt::can_alloc_hw(snap_bytes)) return E_OUTOFMEMORY;
    auto *snap = new (std::nothrow) Snap[stream_count];
    if (!snap) return E_OUTOFMEMORY;
    refs.hold(snap, [](void *p) { delete[] static_cast<Snap *>(p); });
    for (UINT i = 0; i < stream_count; i++) {
        if (!tt_probe_peek_copy(&snap[i].s, streams + i, sizeof *streams)) return E_POINTER;
        if (snap[i].s.Enable && !snap[i].s.pInputSurface) return E_INVALIDARG;
        if (snap[i].s.PastFrames && !snap[i].s.ppPastSurfaces) return E_INVALIDARG;
        if (snap[i].s.FutureFrames && !snap[i].s.ppFutureSurfaces) return E_INVALIDARG;
    }
    if (dev_->has_plugin_) {
        refs.undo(snap);
        tt::AppCall app;
        return dev_->cbs_.VideoProcessBltHD(sw_vp_, out_surface, out_frame, stream_count, streams);
    }

    /* Snapshot source/dest rects under lock, then invoke StretchRect on D3D9 device if available. */
    DXVAHD_BLT_STATE_TARGET_RECT_DATA_ target_rect;
    {
        tt::SysvScopedLock l(lock_);
        target_rect = target_rect_;
        for (UINT i = 0; i < stream_count; i++) {
            if (i < streams_.size()) {
                snap[i].src = streams_[i].src_rect;
                snap[i].dst = streams_[i].dst_rect;
            } else {
                snap[i].src = { FALSE, {} };
                snap[i].dst = { FALSE, {} };
            }
        }
    }
    if (tt_probe_com_slots(dev_->d3d_dev_, { 34 }, false)) {
        for (UINT i = 0; i < stream_count; i++) {
            if (!snap[i].s.Enable) continue;
            const RECT *sr = snap[i].src.Enable ? &snap[i].src.SourceRect : nullptr;
            const RECT *dr = snap[i].dst.Enable ? &snap[i].dst.DestinationRect
                           : (target_rect.Enable ? &target_rect.TargetRect : nullptr);
            HRESULT hr;
            {
                tt::AppCall app;
                hr = d3d9_stretch_rect(dev_->d3d_dev_, snap[i].s.pInputSurface, sr, out_surface, dr, 2 /* D3DTEXF_LINEAR */);
            }
            if (hr < 0) return hr;
        }
    }
    return S_OK;
}
}   /* namespace */

static WINAPI HRESULT tt_DXVAHD_CreateDevice(tt::IUnknown *d3d_dev, const DXVAHD_CONTENT_DESC_ *desc, UINT usage,
                                             PDXVAHDSW_Plugin_ plugin, IDXVAHD_Device_ **out)
{
    if (out && !tt::com_clear(out)) return E_POINTER;
    if (!d3d_dev || !desc || !out) return E_POINTER;
    DXVAHD_CONTENT_DESC_ snap = {};
    if (!tt_probe_peek_copy(&snap, desc, sizeof(snap))) return E_POINTER;
    if (usage > 2 || snap.InputFrameFormat > 2) return E_INVALIDARG;
    if (plugin && !tt_code_callable((const void *)plugin)) return E_INVALIDARG;
    if (!tt_probe_com_slots(d3d_dev, {})) return E_INVALIDARG;

    void *d = nullptr;
    HRESULT hr = dxva2_qi(d3d_dev, IID_IDirect3DDevice9Ex_, &d);
    if (hr < 0 || !d) return hr < 0 ? hr : E_NOINTERFACE;
    tt::UnwindUndo d_undo(d, dxva2_release_undo);

    DXVAHDSW_CALLBACKS_ cbs = {};
    HANDLE sw_dev = nullptr;
    if (plugin) {
        { tt::AppCall app; hr = plugin(sizeof(cbs), &cbs); }
        if (hr < 0) { d_undo.end(); tt::com_release_safe(tt_d3d::unk(d)); return hr; }
        auto cb_req = [](auto fn) { return fn && tt_code_callable((const void *)fn); };
        auto cb_opt = [](auto fn) { return !fn || tt_code_callable((const void *)fn); };
        if (!cb_req(cbs.CreateDevice) || !cb_req(cbs.GetVideoProcessorDeviceCaps) ||
            !cb_req(cbs.GetVideoProcessorOutputFormats) || !cb_req(cbs.GetVideoProcessorInputFormats) ||
            !cb_req(cbs.GetVideoProcessorCaps) || !cb_req(cbs.GetVideoProcessorCustomRates) ||
            !cb_req(cbs.GetVideoProcessorFilterRange) || !cb_req(cbs.DestroyDevice) ||
            !cb_req(cbs.CreateVideoProcessor) || !cb_req(cbs.SetVideoProcessBltState) ||
            !cb_req(cbs.SetVideoProcessStreamState) || !cb_req(cbs.VideoProcessBltHD) ||
            !cb_req(cbs.DestroyVideoProcessor) || !cb_opt(cbs.ProposeVideoPrivateFormat) ||
            !cb_opt(cbs.GetVideoProcessBltStatePrivate) || !cb_opt(cbs.GetVideoProcessStreamStatePrivate)) {
            d_undo.end();
            tt::com_release_safe(tt_d3d::unk(d));
            return E_INVALIDARG;
        }
        { tt::AppCall app; hr = cbs.CreateDevice(d, &sw_dev); }
        if (hr < 0) { d_undo.end(); tt::com_release_safe(tt_d3d::unk(d)); return hr; }
    }
    auto *dev = new (std::nothrow) DxvahdDevice((tt::IUnknown *)d, snap, usage, plugin != nullptr, cbs, sw_dev);
    if (!dev) {
        if (plugin && cbs.DestroyDevice && sw_dev) { tt::AppCall app; cbs.DestroyDevice(sw_dev); }
        d_undo.end();
        tt::com_release_safe(tt_d3d::unk(d));
        return E_OUTOFMEMORY;
    }
    d_undo.end();
    return tt::com_publish_owned(out, static_cast<IDXVAHD_Device_ *>(dev), dev);
}

/* ================================================================== Output Protection Manager (OPM)
 * Wayland exposes no HDCP/OPM hardware channel; validate arguments and honestly report
 * STATUS_GRAPHICS_OPM_NOT_SUPPORTED (matching Windows on non-OPM/virtual displays, never faking HDCP). */

static WINAPI HRESULT tt_OPMGetVideoOutputsFromHMONITOR(HMONITOR m, UINT vos, ULONG *num_out, void ***array_out)
{
    if ((num_out && !tt_mem_writable(num_out, sizeof(*num_out))) ||
        (array_out && !tt_mem_writable(array_out, sizeof(*array_out))))
        return E_POINTER;
    if ((num_out && !tt::com_poke_u32_ms(num_out, 0u)) ||
        (array_out && !tt::com_clear(array_out)))
        return E_POINTER;
    if (!num_out || !array_out) return E_POINTER;
    if (vos > 2 || !valid_monitor(m)) return E_INVALIDARG;
    return vos == 0 ? ERROR_GRAPHICS_COPP_NOT_SUPPORTED_ : ERROR_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI HRESULT tt_OPMGetVideoOutputsFromIDirect3DDevice9Object(tt::IUnknown *dev, UINT vos, ULONG *num_out, void ***array_out)
{
    if ((num_out && !tt_mem_writable(num_out, sizeof(*num_out))) ||
        (array_out && !tt_mem_writable(array_out, sizeof(*array_out))))
        return E_POINTER;
    if ((num_out && !tt::com_poke_u32_ms(num_out, 0u)) ||
        (array_out && !tt::com_clear(array_out)))
        return E_POINTER;
    if (!dev || !num_out || !array_out) return E_POINTER;
    if (vos > 2) return E_INVALIDARG;
    if (!tt_probe_com_slots(dev, {})) return E_INVALIDARG;
    void *d3d9 = nullptr;
    HRESULT hr = dxva2_qi(dev, IID_IDirect3DDevice9_, &d3d9);
    if (hr < 0 || !d3d9) return hr < 0 ? hr : E_NOINTERFACE;
    tt::UnwindUndo d3d9_undo(d3d9, dxva2_release_undo);
    HMONITOR m = device_monitor((tt::IUnknown *)d3d9);
    d3d9_undo.end();
    tt::com_release_safe(tt_d3d::unk(d3d9));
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
