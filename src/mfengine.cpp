/*
 * The Media Foundation media engine (mfmediaengine.dll: CLSID_MFMediaEngineClassFactory ->
 * IMFMediaEngineClassFactory(Ex) -> IMFMediaEngine/IMFMediaEngineEx, IMFMediaError,
 * IMFMediaTimeRange), the HTML5-style player Unity's and Unreal's video players use on Windows.
 *
 * Like Windows' it sits on a media session: the source resolver opens Titania's FFmpeg media source,
 * the topology sends audio to the streaming audio renderer (WASAPI -> PipeWire/Pulse) and video to a
 * sample grabber (frame-server mode: MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, optionally with
 * MF_MEDIA_ENGINE_DXGI_MANAGER) or to the EVR (rendering mode: MF_MEDIA_ENGINE_PLAYBACK_HWND);
 * without either the engine plays audio only. The presentation clock keeps audio and video in sync;
 * the grabber hands each frame over at its presentation time and the engine keeps the newest one.
 * OnVideoStreamTick reports a frame not yet reported; TransferVideoFrame scales/letterboxes it
 * (libswscale) into the application's D3D11 texture (BGRA/RGBA/NV12 formats, any usage but
 * immutable) or, without a DXGI manager, a 32bpp WIC bitmap. Loading probes the clip with a source
 * reader first (metadata and the first frame, so a frame is there before Play, as on Windows).
 *
 * Threads: the engine has its own worker (a Windows thread). Every IMFMediaEngineNotify callback
 * comes from it, in order, except MF_MEDIA_ENGINE_EVENT_SEEKING (and, when paused, SEEKED and
 * TIMEUPDATE), which Windows sends from inside SetCurrentTime. API calls change the state at once and
 * queue the work; Shutdown waits for the worker unless called from a callback, and answers no sent messages
 * meanwhile. The last Release without a Shutdown ends nothing: the engine holds references to itself until then.
 *
 * Not yet: the windowless swap chain mode, effects (InsertVideoEffect/InsertAudioEffect), media
 * source extensions and media keys, balance (stored, not applied), stereo 3D, D3D12 textures.
 */
#include "mf_d3d.h"
#include "com.h"
#include "util/com_cold.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "mf_attr.h"
#include "mf_dxva_ifaces.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/io_threads.h"
#include "util/com_box.h"
#include "util/guest_probe.h"
#include "util/overread.h"
#include "util/sysv_lock.h"
#include "wasapi_com.h"
#include "wic.h"
#ifdef TT_HAVE_FFMPEG
#include "mf_ffmpeg.h"
#endif
#include "oleauto.h"
#include "com_server.h"
#include <deque>
#include <math.h>
#include <new>
#include <string>
#include <vector>

using namespace tt_mfattr;

namespace {
using tt::StackGuid;
static inline __attribute__((always_inline)) bool mfeng_poke_u64(void *dst, uint64_t v)
{
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && a + sizeof(uint64_t) - 1u >= a && tt_probe_poke_u64(dst, v);
}
}

TT_GUID(CLSID_MFMediaEngineClassFactory, 0xb44392da, 0x499b, 0x446b, 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5);
TT_GUID(IID_IMFMediaEngine, 0x98a1b0bb, 0x03eb, 0x4935, 0xae, 0x7c, 0x93, 0xc1, 0xfa, 0x0e, 0x1c, 0x93);
TT_GUID(IID_IMFMediaEngineEx, 0x83015ead, 0xb1e6, 0x40d0, 0xa9, 0x8a, 0x37, 0x14, 0x5f, 0xfe, 0x1a, 0xd1);
TT_GUID(IID_IMFMediaEngineClassFactory, 0x4d645ace, 0x26aa, 0x4688, 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93);
TT_GUID(IID_IMFMediaEngineClassFactoryEx, 0xc56156c6, 0xea5b, 0x48a5, 0x9d, 0xf8, 0xfb, 0xe0, 0x35, 0xd0, 0x92, 0x9e);
TT_GUID(IID_IMFMediaEngineNotify, 0xfee7c112, 0xe776, 0x42b5, 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5);
TT_GUID(IID_IMFMediaError, 0xfc0e10d2, 0xab2a, 0x4501, 0xa9, 0x51, 0x06, 0xbb, 0x10, 0x75, 0x18, 0x4c);
TT_GUID(IID_IMFMediaTimeRange, 0xdb71a2fc, 0x078a, 0x414e, 0x9d, 0xf9, 0x8c, 0x25, 0x31, 0xb0, 0xaa, 0x6c);
TT_GUID(MF_MEDIA_ENGINE_CALLBACK, 0xc60381b8, 0x83a4, 0x41f8, 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9);
TT_GUID(MF_MEDIA_ENGINE_DXGI_MANAGER, 0x065702da, 0x1094, 0x486d, 0x86, 0x17, 0xee, 0x7c, 0xc4, 0xee, 0x46, 0x48);
TT_GUID(MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, 0x5066893c, 0x8cf9, 0x42bc, 0x8b, 0x8a, 0x47, 0x22, 0x12, 0xe5, 0x27, 0x26);
TT_GUID(MF_MEDIA_ENGINE_PLAYBACK_HWND, 0xd988879b, 0x67c9, 0x4d92, 0xba, 0xa7, 0x6e, 0xad, 0xd4, 0x46, 0x03, 0x9d);
TT_GUID(MF_MEDIA_ENGINE_AUDIO_CATEGORY, 0xc8d4c51d, 0x350e, 0x41f2, 0xba, 0x46, 0xfa, 0xeb, 0xbb, 0x08, 0x57, 0xf6);
TT_GUID(MF_MEDIA_ENGINE_AUDIO_ENDPOINT_ROLE, 0xd2cb93d1, 0x116a, 0x44f2, 0x93, 0x85, 0xf7, 0xd0, 0xfd, 0xa2, 0xfb, 0x46);

enum : DWORD { EV_LOADSTART = 1, EV_PROGRESS, EV_SUSPEND, EV_ABORT, EV_ERROR, EV_EMPTIED, EV_STALLED, EV_PLAY, EV_PAUSE,
               EV_LOADEDMETADATA, EV_LOADEDDATA, EV_WAITING, EV_PLAYING, EV_CANPLAY, EV_CANPLAYTHROUGH, EV_SEEKING, EV_SEEKED,
               EV_TIMEUPDATE, EV_ENDED, EV_RATECHANGE, EV_DURATIONCHANGE, EV_VOLUMECHANGE,
               EV_FORMATCHANGE = 1000, EV_TIMELINE_MARKER = 1002, EV_BALANCECHANGE = 1003, EV_FRAMESTEPCOMPLETED = 1007,
               EV_FIRSTFRAMEREADY = 1009 };
enum : USHORT { ERR_NOERROR, ERR_ABORTED, ERR_NETWORK, ERR_DECODE, ERR_SRC_NOT_SUPPORTED, ERR_ENCRYPTED };
enum : USHORT { NET_EMPTY, NET_IDLE, NET_LOADING, NET_NO_SOURCE };
enum : USHORT { READY_NOTHING, READY_METADATA, READY_CURRENT, READY_FUTURE, READY_ENOUGH };
enum : DWORD { CREATE_AUDIOONLY = 1, CREATE_WAITFORSTABLE = 2, CREATE_FORCEMUTE = 4, CREATE_REAL_TIME = 8, CREATE_MASK = 0x1f };
constexpr LONGLONG NO_PTS = (LONGLONG)0x8000000000000000ULL;
constexpr long SCRUB_TIMEOUT_MS = 400;   /* a paused seek waits this long for its frame after its start */

/* interfaces of application objects (external linkage: CLAUDE.md gotchas) */
struct IMFMediaEngineNotify_ : tt::IUnknown { virtual HRESULT WINAPI EventNotify(DWORD ev, DWORD_PTR p1, DWORD p2) = 0; };
struct IMFMediaEngineSrcElements_ : tt::IUnknown {
    virtual DWORD WINAPI GetLength() = 0;
    virtual HRESULT WINAPI GetURL(DWORD i, BSTR *url) = 0;
    virtual HRESULT WINAPI GetType(DWORD i, BSTR *type) = 0;
    virtual HRESULT WINAPI GetMedia(DWORD i, BSTR *media) = 0;
    virtual HRESULT WINAPI AddElement(BSTR url, BSTR type, BSTR media) = 0;
    virtual HRESULT WINAPI RemoveAllElements() = 0;
};
struct IMFMediaError_ : tt::IUnknown {
    virtual USHORT WINAPI GetErrorCode() = 0;
    virtual HRESULT WINAPI GetExtendedErrorCode() = 0;
    virtual HRESULT WINAPI SetErrorCode(DWORD code) = 0;
    virtual HRESULT WINAPI SetExtendedErrorCode(HRESULT hr) = 0;
};
struct IMFMediaTimeRange_ : tt::IUnknown {
    virtual DWORD WINAPI GetLength() = 0;
    virtual HRESULT WINAPI GetStart(DWORD i, double *start) = 0;
    virtual HRESULT WINAPI GetEnd(DWORD i, double *end) = 0;
    virtual BOOL WINAPI ContainsTime(double t) = 0;
    virtual HRESULT WINAPI AddRange(double start, double end) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};
struct MFARGB_ { BYTE rgbBlue, rgbGreen, rgbRed, rgbAlpha; };
struct IMFMediaEngine_ : tt::IUnknown {
    virtual HRESULT WINAPI GetError(IMFMediaError_ **error) = 0;
    virtual HRESULT WINAPI SetErrorCode(DWORD code) = 0;
    virtual HRESULT WINAPI SetSourceElements(IMFMediaEngineSrcElements_ *elements) = 0;
    virtual HRESULT WINAPI SetSource(BSTR url) = 0;
    virtual HRESULT WINAPI GetCurrentSource(BSTR *url) = 0;
    virtual USHORT WINAPI GetNetworkState() = 0;
    virtual DWORD WINAPI GetPreload() = 0;
    virtual HRESULT WINAPI SetPreload(DWORD preload) = 0;
    virtual HRESULT WINAPI GetBuffered(IMFMediaTimeRange_ **range) = 0;
    virtual HRESULT WINAPI Load() = 0;
    virtual HRESULT WINAPI CanPlayType(BSTR type, DWORD *answer) = 0;
    virtual USHORT WINAPI GetReadyState() = 0;
    virtual BOOL WINAPI IsSeeking() = 0;
    virtual double WINAPI GetCurrentTime() = 0;
    virtual HRESULT WINAPI SetCurrentTime(double t) = 0;
    virtual double WINAPI GetStartTime() = 0;
    virtual double WINAPI GetDuration() = 0;
    virtual BOOL WINAPI IsPaused() = 0;
    virtual double WINAPI GetDefaultPlaybackRate() = 0;
    virtual HRESULT WINAPI SetDefaultPlaybackRate(double rate) = 0;
    virtual double WINAPI GetPlaybackRate() = 0;
    virtual HRESULT WINAPI SetPlaybackRate(double rate) = 0;
    virtual HRESULT WINAPI GetPlayed(IMFMediaTimeRange_ **range) = 0;
    virtual HRESULT WINAPI GetSeekable(IMFMediaTimeRange_ **range) = 0;
    virtual BOOL WINAPI IsEnded() = 0;
    virtual BOOL WINAPI GetAutoPlay() = 0;
    virtual HRESULT WINAPI SetAutoPlay(BOOL autoplay) = 0;
    virtual BOOL WINAPI GetLoop() = 0;
    virtual HRESULT WINAPI SetLoop(BOOL loop) = 0;
    virtual HRESULT WINAPI Play() = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual BOOL WINAPI GetMuted() = 0;
    virtual HRESULT WINAPI SetMuted(BOOL muted) = 0;
    virtual double WINAPI GetVolume() = 0;
    virtual HRESULT WINAPI SetVolume(double v) = 0;
    virtual BOOL WINAPI HasVideo() = 0;
    virtual BOOL WINAPI HasAudio() = 0;
    virtual HRESULT WINAPI GetNativeVideoSize(DWORD *cx, DWORD *cy) = 0;
    virtual HRESULT WINAPI GetVideoAspectRatio(DWORD *cx, DWORD *cy) = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
    virtual HRESULT WINAPI TransferVideoFrame(tt::IUnknown *surface, const MFVideoNormalizedRect_ *src, const RECT *dst, const MFARGB_ *border) = 0;
    virtual HRESULT WINAPI OnVideoStreamTick(LONGLONG *pts) = 0;
};
struct IMFMediaEngineEx_ : IMFMediaEngine_ {
    virtual HRESULT WINAPI SetSourceFromByteStream(IMFByteStream_ *bs, BSTR url) = 0;
    virtual HRESULT WINAPI GetStatistics(DWORD id, PROPVARIANT *value) = 0;
    virtual HRESULT WINAPI UpdateVideoStream(const MFVideoNormalizedRect_ *src, const RECT *dst, const MFARGB_ *border) = 0;
    virtual double WINAPI GetBalance() = 0;
    virtual HRESULT WINAPI SetBalance(double balance) = 0;
    virtual BOOL WINAPI IsPlaybackRateSupported(double rate) = 0;
    virtual HRESULT WINAPI FrameStep(BOOL forward) = 0;
    virtual HRESULT WINAPI GetResourceCharacteristics(DWORD *flags) = 0;
    virtual HRESULT WINAPI GetPresentationAttribute(const GUID &key, PROPVARIANT *value) = 0;
    virtual HRESULT WINAPI GetNumberOfStreams(DWORD *n) = 0;
    virtual HRESULT WINAPI GetStreamAttribute(DWORD i, const GUID &key, PROPVARIANT *value) = 0;
    virtual HRESULT WINAPI GetStreamSelection(DWORD i, BOOL *enabled) = 0;
    virtual HRESULT WINAPI SetStreamSelection(DWORD i, BOOL enabled) = 0;
    virtual HRESULT WINAPI ApplyStreamSelections() = 0;
    virtual HRESULT WINAPI IsProtected(BOOL *prot) = 0;
    virtual HRESULT WINAPI InsertVideoEffect(tt::IUnknown *effect, BOOL optional) = 0;
    virtual HRESULT WINAPI InsertAudioEffect(tt::IUnknown *effect, BOOL optional) = 0;
    virtual HRESULT WINAPI RemoveAllEffects() = 0;
    virtual HRESULT WINAPI SetTimelineMarkerTimer(double t) = 0;
    virtual HRESULT WINAPI GetTimelineMarkerTimer(double *t) = 0;
    virtual HRESULT WINAPI CancelTimelineMarkerTimer() = 0;
    virtual BOOL WINAPI IsStereo3D() = 0;
    virtual HRESULT WINAPI GetStereo3DFramePackingMode(DWORD *mode) = 0;
    virtual HRESULT WINAPI SetStereo3DFramePackingMode(DWORD mode) = 0;
    virtual HRESULT WINAPI GetStereo3DRenderMode(DWORD *mode) = 0;
    virtual HRESULT WINAPI SetStereo3DRenderMode(DWORD mode) = 0;
    virtual HRESULT WINAPI EnableWindowlessSwapchainMode(BOOL enable) = 0;
    virtual HRESULT WINAPI GetVideoSwapchainHandle(HANDLE *swapchain) = 0;
    virtual HRESULT WINAPI EnableHorizontalMirrorMode(BOOL enable) = 0;
    virtual HRESULT WINAPI GetAudioStreamCategory(UINT *category) = 0;
    virtual HRESULT WINAPI SetAudioStreamCategory(UINT category) = 0;
    virtual HRESULT WINAPI GetAudioEndpointRole(UINT *role) = 0;
    virtual HRESULT WINAPI SetAudioEndpointRole(UINT role) = 0;
    virtual HRESULT WINAPI GetRealTimeMode(BOOL *enabled) = 0;
    virtual HRESULT WINAPI SetRealTimeMode(BOOL enable) = 0;
    virtual HRESULT WINAPI SetCurrentTimeEx(double t, DWORD mode) = 0;
    virtual HRESULT WINAPI EnableTimeUpdateTimer(BOOL enable) = 0;
};
struct IMFMediaEngineClassFactoryEx_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(DWORD flags, IMFAttributes_ *attrs, IMFMediaEngine_ **out) = 0;
    virtual HRESULT WINAPI CreateTimeRange(IMFMediaTimeRange_ **out) = 0;
    virtual HRESULT WINAPI CreateError(IMFMediaError_ **out) = 0;
    virtual HRESULT WINAPI CreateMediaSourceExtension(DWORD flags, IMFAttributes_ *attrs, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateMediaKeys(BSTR system, BSTR store, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI IsTypeSupported(BSTR type, BSTR system, BOOL *supported) = 0;
};

/* builtin MF entry points used here (they live in the session/source/sink files) */
#define MFENG_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
static BSTR bstr_dup(const WCHAR *s) { return s ? tt_SysAllocString(s) : nullptr; }

namespace {

/* ================================================================== IMFMediaError, IMFMediaTimeRange */

class MediaError final : public tt::Com<MediaError, IMFMediaError_> {
    USHORT code_ = ERR_NOERROR;
    HRESULT ext_ = S_OK;
public:
    MediaError() = default;
    MediaError(USHORT c, HRESULT e) : code_(c), ext_(e) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaError }); }
    USHORT WINAPI GetErrorCode() override { return code_; }
    HRESULT WINAPI GetExtendedErrorCode() override { return ext_; }
    HRESULT WINAPI SetErrorCode(DWORD c) override { if (c > ERR_ENCRYPTED) return E_INVALIDARG; code_ = (USHORT)c; return S_OK; }
    HRESULT WINAPI SetExtendedErrorCode(HRESULT e) override { ext_ = e; return S_OK; }
};

class TimeRange final : public tt::Com<TimeRange, IMFMediaTimeRange_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<double, double>> r_;
public:
    ~TimeRange() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaTimeRange }); }
    DWORD WINAPI GetLength() override { tt::ScopedLock l(lock_); return (DWORD)r_.size(); }
    HRESULT WINAPI GetStart(DWORD i, double *t) override
    {
        if (!t) return E_POINTER;
        double v;
        {
            tt::ScopedLock l(lock_);
            if (i >= r_.size()) return E_INVALIDARG;
            v = r_[i].first;
        }
        return mfeng_poke_u64(t, __builtin_bit_cast(uint64_t, v)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetEnd(DWORD i, double *t) override
    {
        if (!t) return E_POINTER;
        double v;
        {
            tt::ScopedLock l(lock_);
            if (i >= r_.size()) return E_INVALIDARG;
            v = r_[i].second;
        }
        return mfeng_poke_u64(t, __builtin_bit_cast(uint64_t, v)) ? S_OK : E_POINTER;
    }
    BOOL WINAPI ContainsTime(double t) override
    {
        tt::ScopedLock l(lock_);
        for (auto &x : r_) if (t >= x.first && t <= x.second) return TRUE;
        return FALSE;
    }
    /* Windows' merging (Wine's tests): a range inside an existing one changes nothing, one around an
     * existing one replaces it, an overlapping one extends it, anything else is appended */
    HRESULT WINAPI AddRange(double s, double e) override
    {
        tt::SysvScopedLock l(lock_);
        for (auto &c : r_) {
            if (c.first <= s && c.second >= e) return S_OK;
            if (c.first >= s && c.second <= e) { c.first = s; c.second = e; return S_OK; }
            if ((s >= c.first && s <= c.second) || (e >= c.first && e <= c.second)) {
                c.first = fmin(c.first, s); c.second = fmax(c.second, e);
                return S_OK;
            }
        }
        if (!tt::try_vec_grow(r_, r_.size() + 1)) return E_OUTOFMEMORY;
        r_.push_back({ s, e });
        return S_OK;
    }
    HRESULT WINAPI Clear() override { tt::ScopedLock l(lock_); r_.clear(); return S_OK; }
};

/* ================================================================== the engine */

class Engine;
/* the session's event callback and the video grabber's callback: separate objects with an internal
 * reference on the engine, so the session (which holds them) never keeps the application's object alive */
class SessionEvents final : public tt::Com<SessionEvents, IMFAsyncCallback_> {
public:
    Engine *e;
    IMFMediaSession_ *session;
    unsigned gen;
    SessionEvents(Engine *eng, IMFMediaSession_ *s, unsigned g);
    ~SessionEvents();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAsyncCallback }); }
    HRESULT WINAPI GetParameters(DWORD *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *r) override;
};
class FrameSink final : public tt::Com<FrameSink, IMFSampleGrabberSinkCallback_> {
public:
    Engine *e;
    unsigned gen;
    bool nv12;
    FrameSink(Engine *eng, unsigned g, bool is_nv12);
    ~FrameSink();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFClockStateSink, &IID_IMFSampleGrabberSinkCallback }); }
    HRESULT WINAPI OnClockStart(LONGLONG, LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockStop(LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockPause(LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockRestart(LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockSetRate(LONGLONG, float) override { return S_OK; }
    HRESULT WINAPI OnSetPresentationClock(IMFPresentationClock_ *) override { return S_OK; }
    HRESULT WINAPI OnProcessSample(const GUID &major, DWORD flags, LONGLONG t, LONGLONG d, const BYTE *buf, DWORD size) override;
    HRESULT WINAPI OnShutdown() override { return S_OK; }
};

enum Mode { MODE_AUDIO, MODE_FRAME_SERVER, MODE_RENDERING };
enum SessionState { SS_NONE, SS_STOPPED, SS_RUNNING, SS_PAUSED };
enum CmdKind { C_LOAD, C_PLAY, C_PAUSE, C_SEEK, C_SCRUB_DONE, C_SCRUB_TIMEOUT, C_FIRST_FRAME, C_EVENT, C_VOLUME, C_RATE, C_DEFRATE, C_BALANCE, C_APPLY_STREAMS, C_FRAMESTEP, C_UNLOAD, C_SHUTDOWN };
struct Cmd { CmdKind kind; unsigned gen; LONGLONG arg; IMFMediaEvent_ *ev; };

struct SwsSlot { void *ctx = nullptr; int sw = 0, sh = 0, sf = -1, dw = 0, dh = 0, df = -1, flags = 0; };
struct EffectEntry { tt_mf_ifaces::ComRef<tt::IUnknown> *obj; bool optional; };

class EngineGetService final : public IMFGetService_ {
    Engine *e_;
public:
    explicit EngineGetService(Engine *e) : e_(e) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &, const GUID &, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return MF_E_UNSUPPORTED_SERVICE;
    }
};

class Engine final : public IMFMediaEngineEx_ {
public:
    EngineGetService get_service_{ this };
    static constexpr LONG SELF_REFS = 16;   /* the engine's own until Shutdown: Windows 11's last Release returns 0x10 (recorded) */
    LONG app_refs_ = 1 + SELF_REFS, refs_ = 1;   /* COM references; internal references (+1 while app_refs_) */
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond_ = PTHREAD_COND_INITIALIZER;
    pthread_cond_t done_cond_ = PTHREAD_COND_INITIALIZER;
    /* configuration */
    Mode mode_ = MODE_AUDIO;
    DWORD flags_ = 0;
    typedef tt_mf_ifaces::ComRef<IMFMediaEngineNotify_> NotifyRef;
    NotifyRef *notify_ = nullptr;   /* until Shutdown */
    NotifyRef *worker_notify_ = nullptr;   /* protected by lock_: NotifyRef pinned by worker's notify() */
    unsigned worker_notify_n_ = 0;         /* protected by lock_: worker notify() nesting depth */
    /* Windows 11 holds two references of the program's callback, and both are gone when Shutdown returns (recorded) */
    static NotifyRef *hold_notify(IMFMediaEngineNotify_ *cb)
    {
        if (!cb) return nullptr;
        NotifyRef *r = NotifyRef::adopt(cb);
        if (!r) return nullptr;
        tt::UnwindUndo u(r, [](void *p) { static_cast<NotifyRef *>(p)->drop(); });
        { tt::AppCall app; cb->AddRef(); }
        u.end();
        return r;
    }
    static void drop_notify(NotifyRef *n)
    {
        if (!n) return;
        tt::UnwindUndo u(n, [](void *p) { static_cast<NotifyRef *>(p)->drop(); });
        { tt::AppCall app; n->ptr->Release(); }
        u.end();
        n->drop();
    }   /* without lock_ */
    IMFDXGIDeviceManager_ *dxgi_ = nullptr;
    tt_mf_ifaces::ComRef<tt_mf_ifaces::IMFMediaEngineExtension_> *ext_ = nullptr;
    GUID session_id_ = {};
    tt_wasapi::IAudioSessionControl *audio_sess_ = nullptr;
    HWND hwnd_ = nullptr;
    UINT out_format_ = 0, category_ = 0, role_ = 1 /* eMultimedia */;
    /* HTML media element state */
    bool shutdown_ = false, worker_done_ = false, worker_unwound_ = false;
    uint8_t worker_pin_ = 0;
    std::u16string url_;
    bool have_url_ = false;
    tt_mf_ifaces::ComRef<IMFByteStream_> *bytes_ = nullptr;
    USHORT net_ = NET_EMPTY, ready_ = READY_NOTHING, err_code_ = ERR_NOERROR;
    HRESULT err_ext_ = S_OK;
    DWORD preload_ = 0;
    bool autoplay_ = false, loop_ = false, muted_ = false, paused_ = true, ended_ = false, seeking_ = false;
    bool real_time_ = false, timeupdate_timer_ = true, mirror_ = false;
    bool windowless_ = false;
    HANDLE swapchain_handle_ = nullptr;
    double volume_ = 1.0, balance_ = 0.0, rate_ = 1.0, default_rate_ = 1.0, marker_ = NAN;
    DWORD packing_ = 0, render3d_ = 0;
    double duration_ = NAN;
    LONGLONG pos_ = 0;           /* the current position while not playing (100 ns) */
    unsigned pos_gen_ = 0;       /* bumped on explicit position changes so async do_pause never clobbers a newer seek */
    LONGLONG played_end_ = 0;
    bool loaded_ = false, has_video_ = false, has_audio_ = false, seekable_ = false;
    UINT vw_ = 0, vh_ = 0, par_n_ = 1, par_d_ = 1;
    bool prefer_nv12_ = false;
    LONGLONG frame_dur_ = 0;
    DWORD characteristics_ = 0;
    unsigned gen_ = 0;           /* bumped by every load: events of older sessions are dropped */
    std::deque<Cmd> cmds_;
    std::vector<EffectEntry> video_effects_, audio_effects_;
    /* the playback graph (worker thread) */
    tt_mf_ifaces::ComRef<IMFMediaSession_> *session_ = nullptr;
    tt_mf_ifaces::ComRef<IMFMediaSource_> *source_ = nullptr;
    tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *pd_ = nullptr;
    tt_mf_ifaces::ComRef<IMFPresentationClock_> *clock_ = nullptr;
    tt_mf_ifaces::ComRef<IMFSimpleAudioVolume_> *vol_ = nullptr;
    tt_mf_ifaces::ComRef<IMFRateControl_> *ratectl_ = nullptr;
    SessionState ss_ = SS_NONE;
    bool playing_ = false;       /* the session runs for the application (not a scrub) */
    bool want_playing_ = false, play_pending_ = false, scrub_ = false, step_ = false;
    bool first_frame_sent_ = false;
    int pending_starts_ = 0;     /* non-scrub session starts whose MESessionStarted is still to come */
    int scrub_starts_ = 0;      /* session starts issued for scrubs whose MESessionStarted is still to come */
    /* the newest scrub (a seek while paused): it ends with the frame that shows scrub_target_ (or, with no
     * such frame, the first one after it). scrub_started_: its own MESessionStarted came, so every newer
     * frame is from its start; scrub_done_: its frame is presented, newer ones are dropped until the pause */
    LONGLONG scrub_target_ = 0;
    unsigned scrub_seq_ = 0;
    bool scrub_started_ = false, scrub_done_ = false;
    struct timespec scrub_deadline_ = {};   /* scrub_started_ and no frame by then: show the last one before the target */
    bool resume_at_pos_ = false;   /* a timed-out scrub paused the session past pos_: Play starts at pos_ */
    /* the newest video frame (NV12 or BGRX), filled by the grabber at presentation time. Buffers are reference
     * counted: TransferVideoFrame scales one without frame_lock_ while the grabber stores the next.
     * Lock order: lock_ may be held when taking frame_lock_, never the other way round. */
    struct FrameBuf {
        uint8_t *px = nullptr;
        size_t cap = 0, sz = 0;
        UINT w = 0, h = 0;
        bool nv12 = false;
        int refs = 0;
        ~FrameBuf() { free(px); }
    };
    pthread_mutex_t frame_lock_ = PTHREAD_MUTEX_INITIALIZER;
    FrameBuf *frame_ = nullptr;
    FrameBuf *held_ = nullptr;   /* a scrub's newest frame before its target, presented only if the clip ends first */
    LONGLONG held_pts_ = NO_PTS;
    FrameBuf *spare_[2] = {};
    size_t spare_n_ = 0;
    LONGLONG frame_pts_ = NO_PTS;
    unsigned frame_serial_ = 0, ticked_serial_ = 0;
    ULONG frames_ = 0;           /* atomic */
    tt_mf_ifaces::TimedTextState *tt_state_ = nullptr;
    tt_mf_ifaces::EngineExtState *ext_state_ = nullptr;
    pthread_mutex_t ext_lock_ = PTHREAD_MUTEX_INITIALIZER;
    /* TransferVideoFrame scratch. The composed picture leaves xfer_lock_ before it is written to the
     * surface: the write takes the D3D11 context lock (or the WIC bitmap's lock), and another application
     * thread may hold that lock (ID3D10Multithread::Enter) while it waits for xfer_lock_ in its own transfer. */
    pthread_mutex_t xfer_lock_ = PTHREAD_MUTEX_INITIALIZER;
    struct XferBuf {
        uint8_t *p_ = nullptr;
        size_t n_ = 0, cap_ = 0;
        XferBuf() = default;
        XferBuf(const XferBuf &) = delete;
        XferBuf &operator=(const XferBuf &) = delete;
        ~XferBuf() { free(p_); }
        uint8_t *data() const { return p_; }
        size_t size() const { return n_; }
        size_t capacity() const { return cap_; }
        bool reserve(size_t need)
        {
            if (need <= cap_) return true;
            if (!tt::can_alloc_hw(need)) return false;
            uint8_t *q = (uint8_t *)realloc(p_, need);
            if (!q) return false;
            p_ = q; cap_ = need;
            return true;
        }
        bool resize(size_t need)
        {
            if (need && !reserve(need)) return false;
            n_ = need;
            return true;
        }
        void swap(XferBuf &o) noexcept
        {
            std::swap(p_, o.p_); std::swap(n_, o.n_); std::swap(cap_, o.cap_);
        }
        uint8_t *detach(size_t *out_n, size_t *out_cap) noexcept
        {
            uint8_t *r = p_; *out_n = n_; *out_cap = cap_;
            p_ = nullptr; n_ = 0; cap_ = 0;
            return r;
        }
        void attach(uint8_t *p, size_t n, size_t cap) noexcept { free(p_); p_ = p; n_ = n; cap_ = cap; }
    };
    XferBuf img_, img2_;
    void give_back(XferBuf &slot, XferBuf &buf)   /* keeps the bigger allocation */
    {
        tt::SysvScopedLock x(xfer_lock_);
        if (slot.capacity() < buf.capacity()) slot.swap(buf);
    }
    SwsSlot sws_scale_, sws_nv12_;

    bool destroy_synced_ = false;
    void ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    void unref() { if (!__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL)) destroy(this); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Engine *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->destroy_synced_) {
            self->destroy_synced_ = true;
            tt::SysvScopedLock l(self->lock_);   /* the worker is out of its unlock */
        }
        if (!self->cmds_.empty() || !self->video_effects_.empty() || !self->audio_effects_.empty() ||
            self->ext_ || self->notify_ || self->worker_notify_ || self->dxgi_ || self->bytes_ || self->audio_sess_ || self->tt_state_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->cmds_.empty()) {
                auto c = self->cmds_.back();
                self->cmds_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (c.ev) tt::com_release_safe(c.ev);
            }
            while (!self->video_effects_.empty()) {
                auto e = self->video_effects_.back();
                self->video_effects_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (e.obj) e.obj->drop();
            }
            while (!self->audio_effects_.empty()) {
                auto e = self->audio_effects_.back();
                self->audio_effects_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (e.obj) e.obj->drop();
            }
            if (auto *ex = self->ext_) { self->ext_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); ex->drop(); }
            if (auto *nt = self->notify_) { self->notify_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); drop_notify(nt); }
            while (self->worker_notify_n_ && self->worker_notify_) {
                NotifyRef *wn = self->worker_notify_;
                if (--self->worker_notify_n_ == 0) self->worker_notify_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                wn->drop();
            }
            self->worker_notify_ = nullptr;
            self->worker_notify_n_ = 0;
            if (auto *dx = self->dxgi_) { self->dxgi_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(dx); }
            if (auto *bs = self->bytes_) { self->bytes_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); bs->drop(); }
            if (auto *as = self->audio_sess_) { self->audio_sess_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(as); }
            if (auto *tt = self->tt_state_) { self->tt_state_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_mf_ifaces::delete_timed_text_state(tt); }
            retry.end();
        }
        delete self;
    }
    ~Engine()
    {
#ifdef TT_HAVE_FFMPEG
        if (sws_scale_.ctx) av.sws_freeContext((SwsContext *)sws_scale_.ctx);
        if (sws_nv12_.ctx) av.sws_freeContext((SwsContext *)sws_nv12_.ctx);
#endif
        delete frame_;
        delete held_;
        for (size_t i = 0; i < spare_n_; i++) delete spare_[i];
        if (swapchain_handle_) {
            auto ch = (BOOL (WINAPI *)(HANDLE))MFENG_BUILTIN("kernel32", "CloseHandle");
            if (ch) ch(swapchain_handle_);
            swapchain_handle_ = nullptr;
        }
        tt_mf_ifaces::delete_engine_ext_state(ext_state_);
        pthread_mutex_destroy(&xfer_lock_);
        pthread_mutex_destroy(&ext_lock_);
        pthread_mutex_destroy(&frame_lock_);
        pthread_cond_destroy(&done_cond_);
        pthread_cond_destroy(&cond_);
        pthread_mutex_destroy(&lock_);
    }
    /* once nothing calls them any more: the worker is over (or this is the worker) and the program gave its last reference */
    void drop_program_objects()
    {
        while (!video_effects_.empty()) {
            auto e = video_effects_.back(); video_effects_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (e.obj) e.obj->drop();
        }
        while (!audio_effects_.empty()) {
            auto e = audio_effects_.back(); audio_effects_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (e.obj) e.obj->drop();
        }
        if (auto *ex = ext_) { ext_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); ex->drop(); }
        if (auto *nt = notify_) { notify_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); drop_notify(nt); }   /* null after Shutdown; set when the worker could not be started */
        drain_worker_notify();
        if (auto *dx = dxgi_) { dxgi_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(dx); }
        if (auto *bs = bytes_) { bytes_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); bs->drop(); }
    }
    void release_audio_session()
    {
        tt_wasapi::IAudioSessionControl *s = nullptr;
        { tt::SysvScopedLock l(lock_); s = audio_sess_; audio_sess_ = nullptr; }
        if (s) s->Release();
    }

    /* ---- worker ---- */
    void queue(CmdKind k, LONGLONG arg = 0, IMFMediaEvent_ *ev = nullptr, unsigned gen = 0)
    {
        bool pushed = false;
        {
            tt::SysvScopedLock l(lock_);
            if (tt::try_deque_push_ok(cmds_)) {
                cmds_.push_back({ k, gen ? gen : gen_, arg, ev });
                pthread_cond_signal(&cond_);
                pushed = true;
            }
        }
        if (!pushed && ev) tt::com_release_safe(ev);
    }
    void drain_worker_notify()
    {
        for (;;) {
            NotifyRef *n = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                if (!worker_notify_n_ || !worker_notify_) {
                    worker_notify_ = nullptr;
                    worker_notify_n_ = 0;
                    break;
                }
                n = worker_notify_;
                if (--worker_notify_n_ == 0) worker_notify_ = nullptr;
            }
            n->drop();
        }
    }
    static void unwind_worker_notify(void *p)
    {
        if (!p) return;
        auto *e = (Engine *)p;
        NotifyRef *n = nullptr;
        {
            tt::SysvScopedLock l(e->lock_);
            if (e->worker_notify_n_) {
                n = e->worker_notify_;
                if (--e->worker_notify_n_ == 0) e->worker_notify_ = nullptr;
            }
        }
        if (n) n->drop();
    }
    /* nothing reaches the application after Shutdown (also when it is called from a callback) */
    void notify(DWORD ev, DWORD_PTR p1 = 0, DWORD p2 = 0)
    {
        NotifyRef *n = nullptr;
        bool on_worker = false;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_ || !notify_) return;
            n = notify_;
            n->grab();
            on_worker = on_worker_locked();
            if (on_worker) {
                worker_notify_ = n;
                worker_notify_n_++;
            }
        }
        if (on_worker) {
            tt::UnwindUndo n_undo((void *)this, unwind_worker_notify);
            { tt::AppCall app; n->ptr->EventNotify(ev, p1, p2); }
            n_undo.end();
            unwind_worker_notify(this);
            return;
        }
        tt::CallRefs refs;   /* the callback may raise an exception in the program's own call */
        refs.hold(n, [](void *p) { ((NotifyRef *)p)->drop(); });
        { tt::AppCall app; n->ptr->EventNotify(ev, p1, p2); }
    }
    static void unwind_worker_teardown(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *e = (Engine *)p;
        tt::UnwindUndo retry(e, unwind_worker_teardown);
        __atomic_store_n(&e->worker_unwound_, true, __ATOMIC_RELEASE);
        e->teardown();
        e->release_audio_session();
        if (__atomic_load_n(&e->app_refs_, __ATOMIC_ACQUIRE) <= 0)
            e->drop_program_objects();
        retry.end();
    }
    static void unwind_worker_done(void *p)
    {
        if (!p) return;
        auto *e = (Engine *)p;
        /* at_end=true: no TEB/TLS/guest COM or delete here; wake wait_worker(), and on thread end
         * (!worker_unwound_) drop worker's ref if >1 so app's Release() frees Engine. */
        tt_mutex_lock_plain(&e->lock_);
        tt_pin_drop(&e->worker_pin_);
        if (!e->worker_done_) {
            if (!__atomic_load_n(&e->worker_unwound_, __ATOMIC_ACQUIRE)) {
                LONG cur = __atomic_load_n(&e->refs_, __ATOMIC_ACQUIRE);
                while (cur > 1) {
                    if (__atomic_compare_exchange_n(&e->refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                        break;
                }
            }
            e->worker_done_ = true;
            pthread_cond_broadcast(&e->done_cond_);
        }
        tt_mutex_unlock_plain(&e->lock_);
    }
    static void unwind_worker_ref(void *p)
    {
        if (p) ((Engine *)p)->unref();
    }
    static void worker_main(void *p)
    {
        auto *e = (Engine *)p;
        tt::UnwindUndo ref_undo((void *)e, unwind_worker_ref);
        e->worker_run(ref_undo);
    }
    [[gnu::noinline]] void worker_run(tt::UnwindUndo &ref_undo)
    {
        tt::UnwindUndo done_undo((void *)this, unwind_worker_done, /*at_end=*/true);
        worker(done_undo, ref_undo);
    }
    [[gnu::noinline]] void worker(tt::UnwindUndo &done_undo, tt::UnwindUndo &ref_undo)
    {
        tt::UnwindUndo td_undo((void *)this, unwind_worker_teardown);
        (void)tt_pin_add(&worker_pin_);
        pthread_mutex_lock(&lock_);
        for (;;) {
            if (cmds_.empty()) {
                if (shutdown_) {
                    pthread_mutex_unlock(&lock_);
                    teardown();
                    release_audio_session();
                    pthread_mutex_lock(&lock_);
                    break;
                }
                bool scrub_wait = scrub_ && scrub_started_ && !scrub_done_;
                bool need_timer = playing_ && !shutdown_ && (timeupdate_timer_ || !isnan(marker_));
                if (!scrub_wait && !need_timer) {
                    if (tt_process_only_exiter()) break;
                    tt_cond_wait_look(&cond_, &lock_);
                    continue;
                }
                struct timespec ts;
                bool has_ts = false;
                if (need_timer) {
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    int64_t ms = timeupdate_timer_ ? 250 : 1000;
                    int64_t ns = (int64_t)ts.tv_nsec + ms * 1000000LL;
                    ts.tv_sec += (time_t)(ns / 1000000000LL);
                    ts.tv_nsec = (long)(ns % 1000000000LL);
                    has_ts = true;
                }
                if (scrub_wait) {
                    struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
                    if (now.tv_sec > scrub_deadline_.tv_sec || (now.tv_sec == scrub_deadline_.tv_sec && now.tv_nsec >= scrub_deadline_.tv_nsec)) {
                        if (tt::try_deque_push_ok(cmds_)) {
                            cmds_.push_back({ C_SCRUB_TIMEOUT, gen_, (LONGLONG)scrub_seq_, nullptr });
                            continue;
                        }
                        scrub_ = false;
                        scrub_done_ = true;
                        scrub_wait = false;
                        if (!has_ts) continue;
                    } else if (!has_ts || scrub_deadline_.tv_sec < ts.tv_sec || (scrub_deadline_.tv_sec == ts.tv_sec && scrub_deadline_.tv_nsec < ts.tv_nsec)) {
                        ts = scrub_deadline_;
                    }
                }
                int r = 0;
                do {
                    r = pthread_cond_clockwait(&cond_, &lock_, CLOCK_MONOTONIC, &ts);
                } while (r == EINTR);
                if (r == ETIMEDOUT && cmds_.empty() && playing_ && !shutdown_) {
                    tt_mf_ifaces::ComRef<IMFPresentationClock_> *clk = nullptr;
                    double fallback = ended_ ? (isnan(duration_) ? (double)pos_ / 1e7 : duration_) : (double)pos_ / 1e7;
                    if (!ended_ && !paused_ && playing_ && !seeking_ && clock_) {
                        clk = clock_;
                        clk->grab();
                    }
                    pthread_mutex_unlock(&lock_);
                    double now = query_clock_time(clk, fallback);
                    bool marker = false, tu = false;
                    pthread_mutex_lock(&lock_);
                    if (playing_ && !shutdown_) {
                        marker = !isnan(marker_) && now >= marker_;
                        if (marker) marker_ = NAN;
                        tu = timeupdate_timer_;
                    }
                    pthread_mutex_unlock(&lock_);
                    if (tu) notify(EV_TIMEUPDATE);
                    if (marker) notify(EV_TIMELINE_MARKER);
                    pthread_mutex_lock(&lock_);
                }
                continue;
            }
            Cmd c = cmds_.front();
            cmds_.pop_front();
            bool stale = c.kind == C_EVENT && c.gen != gen_;
            pthread_mutex_unlock(&lock_);
            {
                tt::CallRefs crefs;
                if (c.ev) crefs.hold(c.ev);
                if (!stale) handle(c);
            }
            pthread_mutex_lock(&lock_);
            if (c.kind == C_SHUTDOWN) break;
        }
        if (__atomic_load_n(&app_refs_, __ATOMIC_ACQUIRE) <= 0) {   /* the last Release came in a callback, or waits for worker_done_ */
            pthread_mutex_unlock(&lock_);
            drop_program_objects();
            pthread_mutex_lock(&lock_);
        }
        /* the reference first: wait_worker() waits for worker_done_, and after it the program's last Release has to be
         * the end of the engine */
        td_undo.end();
        tt_pin_drop(&worker_pin_);
        done_undo.end();
        ref_undo.end();
        bool last = !__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        worker_done_ = true;
        pthread_cond_broadcast(&done_cond_);
        pthread_mutex_unlock(&lock_);
        if (last) destroy(this);
    }
    bool on_worker_locked() { return tt_pin_count(&worker_pin_) != 0; }
    /* no callback after it: waits for the worker's end, at most 10 s, in case a callback blocks on the caller. Answers no
     * sent messages, as recorded on Windows 11. false: in a callback, or not over, or ended by ExitProcess (bug: 10 s) */
    [[gnu::noinline]] bool wait_worker()
    {
        tt_undo_left();
        tt::SysvScopedLock l(lock_);
        if (on_worker_locked()) return false;
        struct timespec end;
        clock_gettime(CLOCK_MONOTONIC, &end);
        int64_t deadline_ns = (int64_t)(end.tv_sec + 10) * 1000000000LL + (int64_t)end.tv_nsec;
        while (!worker_done_)
            if (tt_process_only_exiter() || !tt_cond_wait_look(&done_cond_, &lock_, deadline_ns)) return worker_done_;
        return true;
    }
    static double query_clock_time(tt_mf_ifaces::ComRef<IMFPresentationClock_> *clk, double fallback)
    {
        if (!clk) return fallback;
        tt::CallRefs crefs;
        crefs.hold(clk, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationClock_> *>(p)->drop(); });
        DWORD cs = MFCLOCK_STATE_INVALID;
        LONGLONG t = 0;
        HRESULT hr1, hr2 = E_FAIL;
        {
            tt::AppCall app;
            hr1 = clk->ptr->GetState(0, &cs);
            if (hr1 >= 0 && cs == MFCLOCK_STATE_RUNNING) hr2 = clk->ptr->GetTime(&t);
        }
        return (hr1 >= 0 && cs == MFCLOCK_STATE_RUNNING && hr2 >= 0) ? (double)t / 1e7 : fallback;
    }
    double current_time()
    {
        tt_mf_ifaces::ComRef<IMFPresentationClock_> *clk = nullptr;
        double fallback = 0.0;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return 0.0;
            if (ended_) return isnan(duration_) ? (double)pos_ / 1e7 : duration_;
            fallback = (double)pos_ / 1e7;
            if (!paused_ && playing_ && !seeking_ && clock_) {
                clk = clock_;
                clk->grab();
            }
        }
        return query_clock_time(clk, fallback);
    }

    void handle(const Cmd &c)
    {
        switch (c.kind) {
        case C_LOAD: load(c.gen); break;
        case C_PLAY: do_play(); break;
        case C_PAUSE: do_pause((unsigned)c.arg); break;
        case C_SEEK: do_seek(c.arg); break;
        case C_SCRUB_DONE: { bool now; { tt::SysvScopedLock l(lock_); now = (unsigned)c.arg == scrub_seq_; } if (now) finish_scrub(false); break; }
        case C_SCRUB_TIMEOUT: { bool now; { tt::SysvScopedLock l(lock_); now = (unsigned)c.arg == scrub_seq_ && scrub_ && scrub_started_ && !scrub_done_; } if (now) finish_scrub(false, true); break; }
        case C_FIRST_FRAME: { bool ok; { tt::SysvScopedLock l(lock_); ok = c.gen == gen_ && !shutdown_; } if (ok) notify(EV_FIRSTFRAMEREADY); break; }
        case C_EVENT: session_event(c.ev); break;
        case C_VOLUME: apply_volume(); notify(EV_VOLUMECHANGE); break;
        case C_RATE: apply_rate(); notify(EV_RATECHANGE); break;
        case C_DEFRATE: notify(EV_RATECHANGE); break;
        case C_BALANCE: notify(EV_BALANCECHANGE); break;
        case C_APPLY_STREAMS: apply_streams(); break;
        case C_FRAMESTEP: do_seek(c.arg); step_ = true; break;
        case C_UNLOAD: unload(); break;
        case C_SHUTDOWN: teardown(); release_audio_session(); break;
        }
    }

    void apply_volume()
    {
        tt_mf_ifaces::ComRef<IMFSimpleAudioVolume_> *v = nullptr;
        float vol = 1.0f;
        BOOL mute = FALSE;
        {
            tt::SysvScopedLock l(lock_);
            if (!vol_) return;
            v = vol_;
            v->grab();
            vol = (float)(volume_ < 0 ? 0 : volume_ > 1 ? 1 : volume_);
            mute = (muted_ || scrub_) ? TRUE : FALSE;
        }
        v->ptr->SetMasterVolume(vol);
        v->ptr->SetMute(mute);
        v->drop();
    }
    void apply_rate()
    {
        tt_mf_ifaces::ComRef<IMFRateControl_> *rc = nullptr;
        float r = 0.0f;
        {
            tt::SysvScopedLock l(lock_);
            if (!ratectl_ || !(rate_ > 0)) return;
            rc = ratectl_;
            rc->grab();
            r = (float)rate_;
        }
        rc->ptr->SetRate(FALSE, r);
        rc->drop();
    }
    void teardown()
    {
        tt_mf_ifaces::ComRef<IMFMediaSession_> *s;
        tt_mf_ifaces::ComRef<IMFMediaSource_> *src;
        tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *pd;
        tt_mf_ifaces::ComRef<IMFPresentationClock_> *clk;
        tt_mf_ifaces::ComRef<IMFSimpleAudioVolume_> *v;
        tt_mf_ifaces::ComRef<IMFRateControl_> *rc;
        {
            tt::SysvScopedLock l(lock_);
            s = session_; src = source_; pd = pd_; clk = clock_; v = vol_; rc = ratectl_;
            session_ = nullptr; source_ = nullptr; pd_ = nullptr; clock_ = nullptr; vol_ = nullptr; ratectl_ = nullptr;
            ss_ = SS_NONE; playing_ = false; scrub_ = false; loaded_ = false;
            pending_starts_ = 0; scrub_starts_ = 0; first_frame_sent_ = false;
        }
        tt::CallRefs refs;
        if (pd) refs.hold(pd, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *>(p)->drop(); });
        if (src) refs.hold(src, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFMediaSource_> *>(p)->drop(); });
        if (s) refs.hold(s, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFMediaSession_> *>(p)->drop(); });
        if (clk) refs.hold(clk, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationClock_> *>(p)->drop(); });
        if (rc) refs.hold(rc, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFRateControl_> *>(p)->drop(); });
        if (v) refs.hold(v, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFSimpleAudioVolume_> *>(p)->drop(); });
        if (v) refs.undo(v);
        if (rc) refs.undo(rc);
        if (clk) refs.undo(clk);
        if (s) { s->ptr->Shutdown(); refs.undo(s); }
        if (src) { src->ptr->Shutdown(); refs.undo(src); }
        if (pd) refs.undo(pd);
    }
    void unload()
    {
        bool had;
        { tt::SysvScopedLock l(lock_); had = loaded_ || ready_ != READY_NOTHING; }
        teardown();
        {
            tt::SysvScopedLock l(lock_);
            ready_ = READY_NOTHING; duration_ = NAN; has_video_ = has_audio_ = false; ended_ = false; pos_ = 0; pos_gen_++;
        }
        clear_frame();
        if (had) notify(EV_EMPTIED);
    }
    void fail(USHORT code, HRESULT hr)
    {
        {
            tt::SysvScopedLock l(lock_);
            err_code_ = code; err_ext_ = hr;
            net_ = NET_NO_SOURCE;
        }
        notify(EV_ERROR, code, (DWORD)hr);
    }

    /* the clip's metadata and first frame through a source reader (before the session reads the
     * same byte stream) */
    HRESULT probe(const std::u16string &url, IMFByteStream_ *bs, bool want_frame)
    {
        IMFSourceReader_ *r = nullptr;
        HRESULT hr = bs ? reinterpret_cast<HRESULT (WINAPI *)(IMFByteStream_ *, IMFAttributes_ *, IMFSourceReader_ **)>(MFENG_BUILTIN("mfreadwrite", "MFCreateSourceReaderFromByteStream"))(bs, nullptr, &r)
                        : reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, IMFAttributes_ *, IMFSourceReader_ **)>(MFENG_BUILTIN("mfreadwrite", "MFCreateSourceReaderFromURL"))((const WCHAR *)url.c_str(), nullptr, &r);
        if (hr < 0) return hr;
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        double dur = NAN; DWORD caps = 0;
        if (r->GetPresentationAttribute(0xFFFFFFFF, MF_PD_DURATION, &pv) >= 0 && pv.vt == VT_UI8) dur = (double)pv.uhVal / 1e7;
        if (r->GetPresentationAttribute(0xFFFFFFFF, MF_SOURCE_READER_MEDIASOURCE_CHARACTERISTICS, &pv) >= 0 && pv.vt == VT_UI4) caps = pv.ulVal;
        bool video = false, audio = false;
        UINT w = 0, h = 0, pn = 1, pdn = 1; LONGLONG fdur = 0;
        bool native_rgb = false;
        for (DWORD i = 0;; i++) {
            IMFMediaType_ *t = nullptr;
            if (r->GetNativeMediaType(i, 0, &t) < 0) break;
            GUID major = {};
            t->GetGUID(MF_MT_MAJOR_TYPE, &major);
            if (major == MFMediaType_Video && !video) {
                ULONGLONG v = 0;
                video = true;
                GUID sub = {};
                if (t->GetGUID(MF_MT_SUBTYPE, &sub) >= 0)
                    native_rgb = sub == MFVideoFormat_RGB32 || sub == MFVideoFormat_ARGB32 || sub == MFVideoFormat_RGB24;
                if (t->GetUINT64(MF_MT_FRAME_SIZE, &v) >= 0) { w = (UINT)(v >> 32); h = (UINT)v; }
                if (t->GetUINT64(MF_MT_PIXEL_ASPECT_RATIO, &v) >= 0 && (UINT)v && (UINT)(v >> 32)) { pn = (UINT)(v >> 32); pdn = (UINT)v; }
                if (t->GetUINT64(MF_MT_FRAME_RATE, &v) >= 0 && (UINT)(v >> 32)) fdur = (LONGLONG)(1e7 * (double)(UINT)v / (double)(UINT)(v >> 32));
            } else if (major == MFMediaType_Audio) audio = true;
            t->Release();
        }
        if (!video && !audio) { r->Release(); return MF_E_UNSUPPORTED_BYTESTREAM_TYPE; }
        bool use_nv12 = !native_rgb && w >= 2 && h >= 2 && ((w | h) & 1) == 0;
        {
            tt::SysvScopedLock l(lock_);
            duration_ = dur; seekable_ = caps & 2; characteristics_ = caps;
            has_video_ = video && !(flags_ & CREATE_AUDIOONLY); has_audio_ = audio;
            vw_ = w; vh_ = h; par_n_ = pn; par_d_ = pdn; prefer_nv12_ = use_nv12; frame_dur_ = fdur ? fdur : 333333;
        }
        if (video && want_frame && w && h) {
            IMFMediaType_ *t = nullptr;
            if (tt_mf_create_media_type(&t) >= 0 && t) {
                t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                r->SetStreamSelection(0xFFFFFFFE, FALSE);
                r->SetStreamSelection(0xFFFFFFFC, TRUE);
                bool got_nv12 = use_nv12;
                t->SetGUID(MF_MT_SUBTYPE, got_nv12 ? MFVideoFormat_NV12 : MFVideoFormat_RGB32);
                HRESULT thr = r->SetCurrentMediaType(0xFFFFFFFC, nullptr, t);
                if (thr < 0 && got_nv12) {
                    got_nv12 = false;
                    { tt::SysvScopedLock l(lock_); prefer_nv12_ = false; }
                    t->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32);
                    thr = r->SetCurrentMediaType(0xFFFFFFFC, nullptr, t);
                }
                if (thr >= 0) {
                    DWORD actual = 0, sflags = 0; LONGLONG ts = 0; IMFSample_ *s = nullptr;
                    if (r->ReadSample(0xFFFFFFFC, 0, &actual, &sflags, &ts, &s) >= 0 && s) { take_frame(s, ts, got_nv12); s->Release(); }
                }
                t->Release();
            }
        }
        r->Release();
        return S_OK;
    }
    void take_frame(IMFSample_ *s, LONGLONG ts, bool nv12)
    {
        IMFMediaBuffer_ *b = nullptr;
        if (s->ConvertToContiguousBuffer(&b) < 0) return;
        BYTE *p; DWORD len = 0;
        if (b->Lock(&p, nullptr, &len) >= 0) { store_frame(p, len, ts, false, nv12); b->Unlock(); }
        b->Release();
    }
    void store_frame(const BYTE *p, DWORD len, LONGLONG ts, bool hold = false, bool nv12 = false)
    {
        UINT w, h;
        { tt::SysvScopedLock l(lock_); w = vw_; h = vh_; }
        uint64_t px_n = 0, need64 = 0;
        if (!w || !h || !tt::checked_mul((uint64_t)w, (uint64_t)h, &px_n)) return;
        if (nv12) {
            uint64_t t = 0;
            if (!tt::checked_mul(px_n, (uint64_t)3, &t)) return;
            need64 = t / 2;
        } else {
            if (!tt::checked_mul(px_n, (uint64_t)4, &need64)) return;
        }
        if (!need64 || need64 > (uint64_t)(SIZE_MAX - TT_OVERREAD) || (uint64_t)len < need64)
            return;
        size_t need = (size_t)need64;
        FrameBuf *b = nullptr;
        {
            tt::SysvScopedLock l(frame_lock_);
            if (spare_n_) b = spare_[--spare_n_];
        }
        if (!b) {
            b = new (std::nothrow) FrameBuf;
            if (!b) return;
        }
        size_t alloc_sz = need + TT_OVERREAD;
        if (b->cap < alloc_sz) {
            uint8_t *q = (uint8_t *)realloc(b->px, alloc_sz);
            if (!q) {
                delete b;
                return;
            }
            b->px = q;
            b->cap = alloc_sz;
        }
        memcpy(b->px, p, need);
        memset(b->px + need, 0, TT_OVERREAD);   /* sws_scale SIMD reads behind frame */
        b->sz = need;
        b->w = w; b->h = h; b->nv12 = nv12; b->refs = 1;
        tt::SysvScopedLock l(frame_lock_);
        if (hold) { put_frame_locked(held_); held_ = b; held_pts_ = ts; return; }
        put_frame_locked(held_);
        held_ = nullptr;
        publish_locked(b, ts);
    }
    void publish_locked(FrameBuf *b, LONGLONG ts)
    {
        put_frame_locked(frame_);
        frame_ = b;
        frame_pts_ = ts;
        frame_serial_++;
        __atomic_add_fetch(&frames_, 1, __ATOMIC_RELAXED);
    }
    void put_frame_locked(FrameBuf *b)
    {
        if (!b || --b->refs) return;
        if (spare_n_ < 2) spare_[spare_n_++] = b;
        else delete b;
    }
    void clear_frame()
    {
        tt::SysvScopedLock l(frame_lock_);
        put_frame_locked(frame_);
        put_frame_locked(held_);
        frame_ = held_ = nullptr; frame_pts_ = NO_PTS; frame_serial_ = ticked_serial_ = 0;
    }

    void load(unsigned gen)
    {
        std::u16string url; tt_mf_ifaces::ComRef<IMFByteStream_> *bs = nullptr; bool had;
        {
            tt::SysvScopedLock l(lock_);
            if (gen != gen_ || shutdown_) return;
            url = url_; bs = bytes_; if (bs) bs->grab();
            had = loaded_ || ready_ != READY_NOTHING;
        }
        teardown();
        bool has_vid_fx = false;
        {
            tt::SysvScopedLock l(lock_);
            ready_ = READY_NOTHING; duration_ = NAN; has_video_ = has_audio_ = false; ended_ = false; seeking_ = false;
            err_code_ = ERR_NOERROR; err_ext_ = S_OK; net_ = NET_LOADING; pos_ = 0; pos_gen_++; played_end_ = 0;
            first_frame_sent_ = false;
            has_vid_fx = !video_effects_.empty();
        }
        clear_frame();
        if (had) notify(EV_EMPTIED);
        notify(EV_LOADSTART);
        HRESULT hr = probe(url, bs ? bs->ptr : nullptr, mode_ == MODE_FRAME_SERVER && !has_vid_fx);
        if (hr < 0) { if (bs) bs->drop(); fail(ERR_SRC_NOT_SUPPORTED, hr); return; }
        bool stale = false;
        {
            tt::SysvScopedLock l(lock_);
            if (gen != gen_) { stale = true; }
            else ready_ = READY_METADATA;
        }
        if (stale) { if (bs) bs->drop(); return; }
        notify(EV_DURATIONCHANGE);
        notify(EV_LOADEDMETADATA);
        if (has_video_) notify(EV_FORMATCHANGE);
        hr = open_session(url, bs ? bs->ptr : nullptr, gen);
        if (bs) bs->drop();
        if (hr < 0) { teardown(); fail(ERR_SRC_NOT_SUPPORTED, hr); return; }
        bool frame, play;
        {
            tt::SysvScopedLock l(lock_);
            ready_ = READY_ENOUGH; net_ = NET_IDLE; loaded_ = true;
            play = !paused_ || play_pending_;
            play_pending_ = false;
        }
        bool autoplay;
        {
            tt::SysvScopedLock l(lock_);
            autoplay = autoplay_ && paused_ && gen == gen_;
            if (autoplay) paused_ = false;
        }
        {
            tt::SysvScopedLock l(frame_lock_);
            frame = frame_serial_ != 0;
        }
        if (frame) { tt::SysvScopedLock l(lock_); first_frame_sent_ = true; }
        notify(EV_LOADEDDATA);
        if (frame) notify(EV_FIRSTFRAMEREADY);
        notify(EV_CANPLAY);
        notify(EV_CANPLAYTHROUGH);
        if (autoplay) notify(EV_PLAY);
        bool start, need_fx_frame = false;
        {
            tt::SysvScopedLock l(lock_);
            start = (play || !paused_) && gen == gen_;
            need_fx_frame = !start && !first_frame_sent_ && has_video_ && mode_ == MODE_FRAME_SERVER && gen == gen_;
        }
        if (start) start_session(false);
        else if (need_fx_frame) do_seek(0);
    }

    HRESULT open_session(const std::u16string &url, IMFByteStream_ *bs, unsigned gen)
    {
        IMFSourceResolver_ *res = nullptr;
        HRESULT hr = reinterpret_cast<HRESULT (WINAPI *)(IMFSourceResolver_ **)>(MFENG_BUILTIN("mfplat", "MFCreateSourceResolver"))(&res);
        if (hr < 0) return hr;
        tt::CallRefs refs;
        refs.hold(res);
        DWORD type = 0; tt::IUnknown *unk = nullptr;
        const DWORD flags = 1 /* MF_RESOLUTION_MEDIASOURCE */;
        hr = bs ? res->CreateObjectFromByteStream(bs, url.empty() ? nullptr : (const WCHAR *)url.c_str(), flags, nullptr, &type, &unk)
                : res->CreateObjectFromURL((const WCHAR *)url.c_str(), flags, nullptr, &type, &unk);
        refs.undo(res);
        if (hr < 0 || !unk) return hr < 0 ? hr : E_FAIL;
        refs.hold(unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!tt_probe_com_iface(unk, 3, true)) return E_NOINTERFACE;
        IMFMediaSource_ *src = nullptr;
        if (StackGuid sg(IID_IMFMediaSource); sg) { tt::AppCall app; hr = unk->QueryInterface(sg, (void **)&src); }
        else hr = E_OUTOFMEMORY;
        if (hr >= 0 && src)
            refs.hold(src, [](void *p) { tt::com_release_safe(static_cast<IMFMediaSource_ *>(p)); });
        refs.undo(unk);
        if (hr < 0 || !src) return hr < 0 ? hr : E_NOINTERFACE;
        if (!tt_probe_com_slots(src, { 8, 12 })) return E_NOINTERFACE;
        IMFPresentationDescriptor_ *pd = nullptr;
        { tt::AppCall app; hr = src->CreatePresentationDescriptor(&pd); }
        if (hr < 0 || !pd) {
            { tt::AppCall app; src->Shutdown(); }
            return hr < 0 ? hr : E_FAIL;
        }
        refs.hold(pd, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationDescriptor_ *>(p)); });
        if (!tt_probe_com_slots(pd, { 33, 34 })) {
            { tt::AppCall app; src->Shutdown(); }
            return E_NOINTERFACE;
        }
        auto *src_ref = new (std::nothrow) tt_mf_ifaces::ComRef<IMFMediaSource_>(src, false);
        auto *pd_ref = new (std::nothrow) tt_mf_ifaces::ComRef<IMFPresentationDescriptor_>(pd, false);
        if (!src_ref || !pd_ref) {
            delete src_ref;
            delete pd_ref;
            { tt::AppCall app; src->Shutdown(); }
            return E_OUTOFMEMORY;
        }
        refs.give(src);
        refs.give(pd);
        {
            tt::SysvScopedLock l(lock_);
            source_ = src_ref; pd_ = pd_ref;
        }
        return build_graph(gen);
    }
    /* the topology for the selected streams (the first audio and video stream by default) and a session */
    HRESULT build_graph(unsigned gen)
    {
        tt::CallRefs refs;
        auto rel_com = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        auto shut_rel_sess = [](void *p) {
            auto *sp = static_cast<IMFMediaSession_ *>(p);
            if (sp) {
                { tt::AppCall app; sp->Shutdown(); }
                tt::com_release_safe(sp);
            }
        };
        tt_mf_ifaces::ComRef<IMFMediaSource_> *src_ref; tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *pd_ref;
        Mode mode; HWND hwnd; bool vid_ok; bool windowless; UINT role; GUID sess_id;
        tt::BoxVec<EffectEntry> vid_fx_b, aud_fx_b;
        if (!vid_fx_b.v || !aud_fx_b.v) return E_OUTOFMEMORY;
        auto &vid_fx = *vid_fx_b.v;
        auto &aud_fx = *aud_fx_b.v;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(vid_fx, video_effects_.size()) ||
                !tt::try_vec_grow(aud_fx, audio_effects_.size()))
                return E_OUTOFMEMORY;
            src_ref = source_; pd_ref = pd_; mode = mode_; hwnd = hwnd_; vid_ok = !(flags_ & CREATE_AUDIOONLY);
            windowless = windowless_;
            role = role_; sess_id = session_id_;
            src_ref->grab(); pd_ref->grab();
            for (const auto &e : video_effects_) { e.obj->grab(); vid_fx.push_back(e); }
            for (const auto &e : audio_effects_) { e.obj->grab(); aud_fx.push_back(e); }
        }
        refs.hold(src_ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFMediaSource_> *>(p)->drop(); });
        refs.hold(pd_ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *>(p)->drop(); });
        for (const auto &e : vid_fx)
            refs.hold(e.obj, [](void *p) { static_cast<tt_mf_ifaces::ComRef<tt::IUnknown> *>(p)->drop(); });
        for (const auto &e : aud_fx)
            refs.hold(e.obj, [](void *p) { static_cast<tt_mf_ifaces::ComRef<tt::IUnknown> *>(p)->drop(); });
        IMFMediaSource_ *src = src_ref->ptr;
        IMFPresentationDescriptor_ *pd = pd_ref->ptr;
        IMFTopology_ *topo = nullptr;
        HRESULT hr = reinterpret_cast<HRESULT (WINAPI *)(IMFTopology_ **)>(MFENG_BUILTIN("mf", "MFCreateTopology"))(&topo);
        if (topo) refs.hold(topo, rel_com);
        DWORD n = 0;
        if (hr >= 0) pd->GetStreamDescriptorCount(&n);
        bool got_audio = false, got_video = false;
        for (DWORD i = 0; hr >= 0 && i < n; i++) {
            BOOL sel = FALSE; IMFStreamDescriptor_ *sd = nullptr;
            if (pd->GetStreamDescriptorByIndex(i, &sel, &sd) < 0 || !sd) continue;
            refs.hold(sd, rel_com);
            GUID major = {};
            IMFMediaTypeHandler_ *th = nullptr;
            if (sd->GetMediaTypeHandler(&th) >= 0 && th) {
                refs.hold(th, rel_com);
                th->GetMajorType(&major);
                refs.undo(th);
            }
            IMFActivate_ *act = nullptr;
            const std::vector<EffectEntry> *fx = nullptr;
            if (sel && major == MFMediaType_Audio && !got_audio) {
                if (reinterpret_cast<HRESULT (WINAPI *)(IMFActivate_ **)>(MFENG_BUILTIN("mf", "MFCreateAudioRendererActivate"))(&act) >= 0 && act) {
                    refs.hold(act, rel_com);
                    got_audio = true;
                    act->SetUINT32(MF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ROLE, role);
                    act->SetGUID(MF_AUDIO_RENDERER_ATTRIBUTE_SESSION_ID, sess_id);
                    fx = &aud_fx;
                }
            } else if (sel && major == MFMediaType_Video && !got_video && vid_ok && (mode == MODE_FRAME_SERVER || windowless)) {
                bool use_nv12;
                { tt::SysvScopedLock l(lock_); use_nv12 = prefer_nv12_; }
                IMFMediaType_ *t = nullptr;
                if (tt_mf_create_media_type(&t) >= 0 && t) {
                    refs.hold(t, rel_com);
                    t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                    t->SetGUID(MF_MT_SUBTYPE, use_nv12 ? MFVideoFormat_NV12 : MFVideoFormat_RGB32);
                    FrameSink *fs = new (std::nothrow) FrameSink(this, gen, use_nv12);
                    if (fs) {
                        refs.hold(fs, rel_com);
                        if (reinterpret_cast<HRESULT (WINAPI *)(IMFMediaType_ *, IMFSampleGrabberSinkCallback_ *, IMFActivate_ **)>(MFENG_BUILTIN("mf", "MFCreateSampleGrabberSinkActivate"))(t, fs, &act) >= 0 && act) {
                            refs.hold(act, rel_com);
                            got_video = true;
                            fx = &vid_fx;
                        }
                        refs.undo(fs);
                    } else {
                        hr = E_OUTOFMEMORY;
                    }
                    refs.undo(t);
                } else {
                    hr = E_OUTOFMEMORY;
                }
            } else if (sel && major == MFMediaType_Video && !got_video && vid_ok && mode == MODE_RENDERING) {
                if (reinterpret_cast<HRESULT (WINAPI *)(HWND, IMFActivate_ **)>(MFENG_BUILTIN("mf", "MFCreateVideoRendererActivate"))(hwnd, &act) >= 0 && act) {
                    refs.hold(act, rel_com);
                    got_video = true;
                    fx = &vid_fx;
                }
            }
            if (!act) { pd->DeselectStream(i); refs.undo(sd); continue; }
            IMFTopologyNode_ *sn = nullptr, *on = nullptr;
            auto node = reinterpret_cast<HRESULT (WINAPI *)(DWORD, IMFTopologyNode_ **)>(MFENG_BUILTIN("mf", "MFCreateTopologyNode"));
            if (node(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn) >= 0 && sn) refs.hold(sn, rel_com);
            if (sn && node(MF_TOPOLOGY_OUTPUT_NODE, &on) >= 0 && on) refs.hold(on, rel_com);
            if (!sn || !on) {
                if (on) refs.undo(on);
                if (sn) refs.undo(sn);
                refs.undo(act); refs.undo(sd);
                hr = E_OUTOFMEMORY;
                break;
            }
            sn->SetUnknown(MF_TOPONODE_SOURCE, src);
            sn->SetUnknown(MF_TOPONODE_PRESENTATION_DESCRIPTOR, pd);
            sn->SetUnknown(MF_TOPONODE_STREAM_DESCRIPTOR, sd);
            on->SetObject(act);
            topo->AddNode(sn); topo->AddNode(on);
            IMFTopologyNode_ *prev = sn;
            tt::BoxVec<IMFTopologyNode_ *> fx_nodes_b;
            if (!fx_nodes_b.v) {
                refs.undo(on); refs.undo(sn); refs.undo(act); refs.undo(sd);
                hr = E_OUTOFMEMORY;
                break;
            }
            auto &fx_nodes = *fx_nodes_b.v;
            if (fx) {
                for (const auto &e : *fx) {
                    IMFTopologyNode_ *tn = nullptr;
                    if (node(MF_TOPOLOGY_TRANSFORM_NODE, &tn) >= 0 && tn) {
                        refs.hold(tn, rel_com);
                        if (!tt::try_vec_grow(fx_nodes, fx_nodes.size() + 1)) {
                            refs.undo(tn);
                            hr = E_OUTOFMEMORY;
                            break;
                        }
                        tn->SetObject(e.obj->ptr);
                        if (e.optional) tn->SetUINT32(MF_TOPONODE_CONNECT_METHOD, 0x10003u /* MF_CONNECT_AS_OPTIONAL | ALLOW_DECODER */);
                        topo->AddNode(tn);
                        prev->ConnectOutput(0, tn, 0);
                        prev = tn;
                        fx_nodes.push_back(tn);
                    }
                }
            }
            if (hr >= 0) prev->ConnectOutput(0, on, 0);
            for (auto *tn : fx_nodes) refs.undo(tn);
            refs.undo(on); refs.undo(sn); refs.undo(act); refs.undo(sd);
        }
        for (auto &e : vid_fx) refs.undo(e.obj);
        for (auto &e : aud_fx) refs.undo(e.obj);
        IMFMediaSession_ *s = nullptr;
        if (hr >= 0 && !got_audio && !got_video) hr = MF_E_TOPO_UNSUPPORTED;
        if (hr >= 0) {
            hr = reinterpret_cast<HRESULT (WINAPI *)(IMFAttributes_ *, IMFMediaSession_ **)>(MFENG_BUILTIN("mf", "MFCreateMediaSession"))(nullptr, &s);
            if (s) refs.hold(s, shut_rel_sess);
        }
        if (hr >= 0 && s) {
            SessionEvents *ev = new (std::nothrow) SessionEvents(this, s, gen);
            if (!ev) hr = E_OUTOFMEMORY;
            else {
                refs.hold(ev, rel_com);
                { tt::AppCall app; hr = s->BeginGetEvent(ev, nullptr); }
                refs.undo(ev);
            }
        }
        if (hr >= 0 && s) { tt::AppCall app; hr = s->SetTopology(0, topo); }
        IMFClock_ *clk = nullptr; IMFPresentationClock_ *pc = nullptr;
        if (hr >= 0 && s) {
            HRESULT ghr = E_FAIL;
            { tt::AppCall app; ghr = s->GetClock(&clk); }
            if (ghr >= 0 && clk) {
                refs.hold(clk, rel_com);
                if (tt_probe_com_slots(clk, {0})) {
                    GUID g_pc = IID_IMFPresentationClock;
                    HRESULT qhr = E_NOINTERFACE;
                    { tt::AppCall app; qhr = clk->QueryInterface(g_pc, (void **)&pc); }
                    if (qhr < 0) pc = nullptr;
                }
                if (pc) refs.hold(pc, rel_com);
                refs.undo(clk);
            }
        }
        if (topo) refs.undo(topo);
        refs.undo(src_ref);
        refs.undo(pd_ref);
        if (hr < 0) return hr;
        auto *s_ref = new (std::nothrow) tt_mf_ifaces::ComRef<IMFMediaSession_>(s, false);
        auto *clk_ref = pc ? new (std::nothrow) tt_mf_ifaces::ComRef<IMFPresentationClock_>(pc, false) : nullptr;
        if (!s_ref || (pc && !clk_ref)) {
            if (s_ref) {
                refs.give(s);
                { tt::AppCall app; s_ref->ptr->Shutdown(); }
                s_ref->drop();
            }
            if (clk_ref) {
                refs.give(pc);
                clk_ref->drop();
            }
            return E_OUTOFMEMORY;
        }
        refs.give(s);
        if (pc) refs.give(pc);
        tt::SysvScopedLock l(lock_);
        session_ = s_ref; clock_ = clk_ref; ss_ = SS_STOPPED;
        return S_OK;
    }
    void apply_streams()
    {
        tt_mf_ifaces::ComRef<IMFMediaSession_> *s; bool was_playing; unsigned gen;
        tt_mf_ifaces::ComRef<IMFPresentationClock_> *old_clock = nullptr;
        tt_mf_ifaces::ComRef<IMFSimpleAudioVolume_> *old_vol = nullptr;
        tt_mf_ifaces::ComRef<IMFRateControl_> *old_ratectl = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!loaded_ || !source_) return;
            was_playing = playing_;
            s = session_; session_ = nullptr; ss_ = SS_NONE; playing_ = false; gen = ++gen_;
            old_clock = clock_; clock_ = nullptr;
            old_vol = vol_; vol_ = nullptr;
            old_ratectl = ratectl_; ratectl_ = nullptr;
        }
        {
            tt::CallRefs crefs;
            if (s) crefs.hold(s, [](void *p) {
                auto *sr = static_cast<tt_mf_ifaces::ComRef<IMFMediaSession_> *>(p);
                { tt::AppCall app; sr->ptr->Shutdown(); }
                sr->drop();
            });
            if (old_ratectl) crefs.hold(old_ratectl, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFRateControl_> *>(p)->drop(); });
            if (old_vol) crefs.hold(old_vol, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFSimpleAudioVolume_> *>(p)->drop(); });
            if (old_clock) crefs.hold(old_clock, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationClock_> *>(p)->drop(); });
            if (old_clock && was_playing) {
                LONGLONG t = 0;
                HRESULT ghr;
                { tt::AppCall app; ghr = old_clock->ptr->GetTime(&t); }
                if (ghr >= 0) { tt::SysvScopedLock l(lock_); pos_ = t; }
            }
        }
        if (build_graph(gen) < 0) { fail(ERR_DECODE, MF_E_TOPO_UNSUPPORTED); return; }
        if (was_playing) start_session(true);
    }

    void start_session(bool at_pos)
    {
        tt_mf_ifaces::ComRef<IMFMediaSession_> *s = nullptr;
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        {
            tt::SysvScopedLock l(lock_);
            if (!session_) { play_pending_ = true; return; }
            if (ss_ != SS_PAUSED || at_pos || resume_at_pos_) { pv.vt = VT_I8; pv.hVal = pos_; }
            resume_at_pos_ = false;
            want_playing_ = true;
            pending_starts_++;
            ss_ = SS_RUNNING;
            s = session_;
            s->grab();
        }
        s->ptr->Start(&GUID_NULL_, &pv);
        s->drop();
    }
    void do_play()
    {
        notify(EV_PLAY);
        bool scrubbing, started = false, restart_at = false, already_running = false, emit_playing = false;
        {
            tt::SysvScopedLock l(lock_);
            if (paused_) return;   /* paused again before the worker got here */
            if (!loaded_) { play_pending_ = true; return; }
            /* the scrub's start becomes the playback, unless the session is no longer running or its clock is past
             * the target with the frame still to come (the clip has a gap or no video there) */
            scrubbing = scrub_ && ss_ == SS_RUNNING && !(scrub_started_ && !scrub_done_);
            if (scrub_ && !scrubbing) { pending_starts_ += scrub_starts_; scrub_ = false; scrub_starts_ = 0; restart_at = true; }
            if (scrubbing) {
                started = scrub_started_;   /* its MESessionStarted came already: playing now */
                int ss = scrub_starts_;
                scrub_ = false; scrub_starts_ = 0;
                if (started) playing_ = true;
                else { want_playing_ = true; pending_starts_ += (ss > 0 ? ss : 1); }
            } else if (!restart_at && ss_ == SS_RUNNING) {
                already_running = true;
                if (!playing_ && !want_playing_) {
                    if (pending_starts_ > 0) want_playing_ = true;
                    else { playing_ = true; emit_playing = true; }
                }
            }
        }
        if (scrubbing) { apply_volume(); if (started) notify(EV_PLAYING); return; }
        if (already_running) { if (emit_playing) notify(EV_PLAYING); return; }
        if (restart_at) apply_volume();
        bool restart;
        { tt::SysvScopedLock l(lock_); restart = restart_at || ss_ == SS_STOPPED || ss_ == SS_NONE; }
        start_session(restart);
    }
    void do_pause(unsigned pause_pos_gen)
    {
        notify(EV_PAUSE);
        tt_mf_ifaces::ComRef<IMFMediaSession_> *s = nullptr;
        tt_mf_ifaces::ComRef<IMFPresentationClock_> *clk = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!paused_ || !session_ || ss_ != SS_RUNNING) return;
            if (scrub_) { playing_ = want_playing_ = false; return; }   /* a paused seek runs (muted) and pauses itself */
            /* with a start still pending the clock is not there yet: pos_ is */
            if (clock_ && !want_playing_ && pos_gen_ == pause_pos_gen) { clk = clock_; clk->grab(); }
            playing_ = false; want_playing_ = false;
            ss_ = SS_PAUSED;
            s = session_;
            s->grab();
        }
        if (clk) {
            LONGLONG t = 0;
            if (clk->ptr->GetTime(&t) >= 0) {
                tt::SysvScopedLock l(lock_);
                if (pos_gen_ == pause_pos_gen) pos_ = t;
            }
            clk->drop();
        }
        s->ptr->Pause();
        s->drop();
    }
    void do_seek(LONGLONG pos)
    {
        tt_mf_ifaces::ComRef<IMFMediaSession_> *s = nullptr;
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_I8; pv.hVal = pos;
        bool need_vol = false, emit_seeked = false;
        {
            tt::SysvScopedLock l(lock_);
            if (!session_) { emit_seeked = seeking_; seeking_ = false; }
            else {
                resume_at_pos_ = false;
                if (playing_ || !paused_) {
                    if (scrub_) {
                        pending_starts_ += scrub_starts_;
                        scrub_ = false;
                        scrub_starts_ = 0;
                        need_vol = true;
                    }
                    seeking_ = true;
                    pending_starts_++;
                    ss_ = SS_RUNNING;
                    s = session_;
                    s->grab();
                } else {
                    /* paused: run the session just long enough to present the frame at the new position (muted) */
                    emit_seeked = seeking_; seeking_ = false;
                    scrub_ = true;
                    if (pending_starts_ > 0) { scrub_starts_ += pending_starts_; pending_starts_ = 0; }
                    scrub_starts_++;
                    scrub_target_ = pos; scrub_seq_++;
                    scrub_started_ = scrub_done_ = false;
                    ss_ = SS_RUNNING;
                    need_vol = true;
                }
            }
        }
        if (emit_seeked) { notify(EV_SEEKED); notify(EV_TIMEUPDATE); }
        if (need_vol) {
            apply_volume();
            if (!s) {
                tt::SysvScopedLock l2(lock_);
                if (session_) { s = session_; s->grab(); }
            }
        }
        if (s) {
            s->ptr->Start(&GUID_NULL_, &pv);
            s->drop();
        }
    }

    void session_event(IMFMediaEvent_ *ev)
    {
        MediaEventType type = 0; HRESULT status = S_OK;
        ev->GetType(&type);
        ev->GetStatus(&status);
        if (status < 0 && type != MESessionClosed) {
            bool loading;
            { tt::SysvScopedLock l(lock_); loading = !loaded_; playing_ = false; }
            fail(loading ? ERR_SRC_NOT_SUPPORTED : ERR_DECODE, status);
            return;
        }
        switch (type) {
        case MESessionTopologyStatus: {
            UINT st = 0;
            ev->GetUINT32(MF_EVENT_TOPOLOGY_STATUS, &st);
            if (st != MF_TOPOSTATUS_READY) break;
            tt_mf_ifaces::ComRef<IMFMediaSession_> *s;
            { tt::SysvScopedLock l(lock_); s = session_; if (s) s->grab(); }
            if (!s) break;
            auto get_service = reinterpret_cast<HRESULT (WINAPI *)(tt::IUnknown *, const GUID &, const GUID &, void **)>(MFENG_BUILTIN("mf", "MFGetService"));
            IMFSimpleAudioVolume_ *v = nullptr; IMFRateControl_ *rc = nullptr;
            get_service(s->ptr, MR_POLICY_VOLUME_SERVICE, IID_IMFSimpleAudioVolume, (void **)&v);
            get_service(s->ptr, MF_RATE_CONTROL_SERVICE, IID_IMFRateControl, (void **)&rc);
            s->drop();
            auto *v_ref = v ? new (std::nothrow) tt_mf_ifaces::ComRef<IMFSimpleAudioVolume_>(v, false) : nullptr;
            if (v && !v_ref) v->Release();
            auto *rc_ref = rc ? new (std::nothrow) tt_mf_ifaces::ComRef<IMFRateControl_>(rc, false) : nullptr;
            if (rc && !rc_ref) rc->Release();
            tt_mf_ifaces::ComRef<IMFSimpleAudioVolume_> *old_v = nullptr;
            tt_mf_ifaces::ComRef<IMFRateControl_> *old_rc = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                old_v = vol_; old_rc = ratectl_;
                vol_ = v_ref; ratectl_ = rc_ref;
            }
            if (old_v) old_v->drop();
            if (old_rc) old_rc->drop();
            apply_volume();
            bool r1;
            { tt::SysvScopedLock l(lock_); r1 = rate_ != 1.0; }
            if (r1) apply_rate();
            break;
        }
        case MESessionStarted: {
            bool seeked, playing, scrub;
            {
                tt::SysvScopedLock l(lock_);
                scrub = scrub_;
                if (scrub) {
                    if (scrub_starts_ > 0 && --scrub_starts_ > 0) break;   /* a later scrub's start follows */
                    scrub_started_ = true;
                    if (!scrub_done_ && has_video_ && mode_ == MODE_FRAME_SERVER) {   /* on_sample finishes it, or the worker's timeout */
                        clock_gettime(CLOCK_MONOTONIC, &scrub_deadline_);
                        scrub_deadline_.tv_nsec += SCRUB_TIMEOUT_MS * 1000000L;
                        if (scrub_deadline_.tv_nsec >= 1000000000) { scrub_deadline_.tv_sec++; scrub_deadline_.tv_nsec -= 1000000000; }
                        pthread_cond_signal(&cond_);
                        break;
                    }
                    seeked = false; playing = false;
                } else {
                    if (pending_starts_ > 0 && --pending_starts_ > 0) break;   /* a newer start/seek follows */
                    seeked = seeking_; seeking_ = false;
                    playing = want_playing_; want_playing_ = false;
                    if (playing && !paused_) playing_ = true;
                }
            }
            if (scrub) { finish_scrub(false); break; }
            if (seeked) { notify(EV_SEEKED); notify(EV_TIMEUPDATE); }
            if (playing) notify(EV_PLAYING);
            break;
        }
        case MESessionEnded: {
            bool loop, scrub, later, ignore;
            { tt::SysvScopedLock l(lock_); loop = loop_; scrub = scrub_; later = scrub_starts_ > 0; ignore = seeking_ || pending_starts_ > 0; }
            if (scrub) { if (!later) finish_scrub(true); break; }   /* later: an older start's end, a newer start follows */
            if (ignore) break;
            if (loop) {
                notify(EV_SEEKING);
                tt_mf_ifaces::ComRef<IMFMediaSession_> *s = nullptr;
                {
                    tt::SysvScopedLock l(lock_);
                    pos_ = 0; pos_gen_++; seeking_ = true; pending_starts_++;
                    if (session_) { ss_ = SS_RUNNING; s = session_; s->grab(); }
                }
                if (s) {
                    PROPVARIANT pv; memset(&pv, 0, sizeof pv);
                    pv.vt = VT_I8; pv.hVal = 0;
                    s->ptr->Start(&GUID_NULL_, &pv);
                    s->drop();
                }
                break;
            }
            {
                tt::SysvScopedLock l(lock_);
                ended_ = true; paused_ = true; playing_ = false; ss_ = SS_STOPPED;
                if (!isnan(duration_)) pos_ = (LONGLONG)(duration_ * 1e7);
                played_end_ = pos_;
            }
            notify(EV_TIMEUPDATE);
            notify(EV_PAUSE);
            notify(EV_ENDED);
            break;
        }
        default: break;
        }
    }
    /* the scrub's frame is presented (or its session ended first, or no frame came in time): pause there */
    void finish_scrub(bool ended, bool timeout = false)
    {
        bool step;
        tt_mf_ifaces::ComRef<IMFMediaSession_> *s = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!scrub_) return;   /* Play took the scrub over */
            if ((ended || timeout) && !scrub_done_) {   /* nothing at or after the target (yet): the last frame before it */
                tt::SysvScopedLock fl(frame_lock_);
                if (held_) { publish_locked(held_, held_pts_); held_ = nullptr; }
            }
            pending_starts_ += scrub_starts_;
            scrub_ = false; scrub_starts_ = 0;
            step = step_; step_ = false;
            resume_at_pos_ = timeout && !scrub_done_;   /* the clock ran on past the target */
            if (ended) ss_ = SS_STOPPED;   /* the session stopped itself; a Pause now would fail */
            else if (session_ && ss_ == SS_RUNNING) { ss_ = SS_PAUSED; s = session_; s->grab(); }
        }
        if (s) { s->ptr->Pause(); s->drop(); }
        apply_volume();
        if (step) notify(EV_FRAMESTEPCOMPLETED);
    }

    /* ---- IUnknown ---- */
    [[gnu::noinline, gnu::cold]] static WINAPI HRESULT qi_tt_ms(Engine *self, const GUID *piid, void **out)
    {
        tt_mf_ifaces::TimedTextState *st = nullptr;
        {
            tt::SysvScopedLock l(self->ext_lock_);
            if (!self->tt_state_) self->tt_state_ = tt_mf_ifaces::new_timed_text_state(self);
            st = self->tt_state_;
        }
        return tt_mf_ifaces::qi_timed_text(st, *piid, out);
    }
    [[gnu::noinline, gnu::cold]] static WINAPI HRESULT qi_ext_ms(Engine *self, const GUID *piid, void **out)
    {
        tt_mf_ifaces::EngineExtState *st = nullptr;
        {
            tt::SysvScopedLock l(self->ext_lock_);
            if (!self->ext_state_) self->ext_state_ = tt_mf_ifaces::new_engine_ext_state(self);
            st = self->ext_state_;
        }
        return tt_mf_ifaces::qi_engine_ext(st, *piid, out);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IMFMediaEngine || g == IID_IMFMediaEngineEx)
            return tt::com_publish(out, static_cast<IMFMediaEngineEx_ *>(this), this);
        if (g == IID_IMFGetService)
            return tt::com_publish(out, &get_service_, this);
        if (g == tt_mf_ifaces::IID_IMFTimedText)
            return qi_tt_ms(this, &g, out);
        if (g == tt_mf_ifaces::IID_IMFMediaEngineExtension ||
            g == tt_mf_ifaces::IID_IMFMediaEngineSrcElements ||
            g == tt_mf_ifaces::IID_IMFMediaEngineAudioEndpointId)
            return qi_ext_ms(this, &g, out);
        return E_NOINTERFACE;
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) gone();
        return (ULONG)r;
    }
    void WINAPI [[gnu::noinline, gnu::cold]] gone()   /* the last COM reference */
    {
        tt::UnwindUndo unref_u((void *)this, unwind_worker_ref);
        Shutdown();
        if (wait_worker()) {
            if (!tt_process_only_exiter()) {
                teardown();
                release_audio_session();
            }
            drop_program_objects();   /* after a Shutdown in a callback too */
        }
        unref_u.end();
        unref();
    }

    /* ---- IMFMediaEngine ---- */
    HRESULT WINAPI GetError(IMFMediaError_ **error) override
    {
        if (!error || !tt_poke_zero(error, sizeof(*error))) return E_POINTER;
        USHORT code = ERR_NOERROR;
        HRESULT ext = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            code = err_code_;
            ext = err_ext_;
        }
        if (code != ERR_NOERROR)
            return tt::com_publish_owned(error, new (std::nothrow) MediaError(code, ext));
        return S_OK;
    }
    HRESULT WINAPI SetErrorCode(DWORD code) override
    {
        if (code > ERR_ENCRYPTED) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        err_code_ = (USHORT)code;
        return S_OK;
    }
    HRESULT WINAPI SetSourceElements(IMFMediaEngineSrcElements_ *elements) override
    {
        { tt::SysvScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; }
        if (!elements) return E_POINTER;
        if (!tt_probe_com_iface(elements, 6, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        ref();
        refs.hold(this, unwind_worker_ref);
        DWORD n = 0;
        { tt::AppCall app; n = elements->GetLength(); }
        for (DWORD i = 0; i < n; i++) {
            BSTR url = nullptr, type = nullptr;
            HRESULT uhr;
            { tt::AppCall app; uhr = elements->GetURL(i, &url); }
            if (uhr < 0 || !url) continue;
            refs.hold(url, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
            DWORD can = 1;
            HRESULT thr;
            { tt::AppCall app; thr = elements->GetType(i, &type); }
            if (thr >= 0 && type) {
                refs.hold(type, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
                WCHAR ch = 0;
                if (tt_peek_copy(&ch, type, sizeof ch) && ch) CanPlayType(type, &can);
                refs.undo(type);
            }
            if (can) {
                HRESULT hr = SetSource(url);
                refs.undo(url);
                return hr;
            }
            refs.undo(url);
        }
        tt::SysvScopedLock l(lock_);   /* nothing playable: the "no source" error */
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        net_ = NET_NO_SOURCE; err_code_ = ERR_SRC_NOT_SUPPORTED; err_ext_ = MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
        cmds_.push_back({ C_LOAD, ++gen_, 0, nullptr });   /* reports the error from the worker */
        url_.clear(); have_url_ = false;
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    HRESULT set_source(const WCHAR *url, IMFByteStream_ *bs)
    {
        std::u16string url_copy;
        if (url) {
            bool oom = false;
            if (!tt_peek_guest_wstr(url, url_copy, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        }
        tt_mf_ifaces::ComRef<IMFByteStream_> *next = nullptr;
        if (bs) {
            if (!tt_probe_com_iface(bs, 3, true)) return E_INVALIDARG;
            { tt::AppCall app; bs->AddRef(); }
            next = new (std::nothrow) tt_mf_ifaces::ComRef<IMFByteStream_>(bs, false);
            if (!next) { tt::com_release_safe(bs); return E_OUTOFMEMORY; }
        }
        tt_mf_ifaces::ComRef<IMFByteStream_> *drop = nullptr;
        HRESULT res = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) { drop = next; res = MF_E_SHUTDOWN; }
            else if (!tt::try_deque_push_ok(cmds_)) { drop = next; res = E_OUTOFMEMORY; }
            else {
                drop = bytes_;
                bytes_ = next;
                have_url_ = url || bs;
                url_ = std::move(url_copy);
                net_ = have_url_ ? NET_LOADING : NET_EMPTY;
                if (have_url_) cmds_.push_back({ C_LOAD, ++gen_, 0, nullptr });
                else cmds_.push_back({ C_UNLOAD, ++gen_, 0, nullptr });   /* SetSource(NULL): the element empties */
                pthread_cond_signal(&cond_);
            }
        }
        if (drop) drop->drop();
        return res;
    }
    HRESULT WINAPI SetSource(BSTR url) override { return set_source(url, nullptr); }
    HRESULT WINAPI GetCurrentSource(BSTR *url) override
    {
        if (!tt::com_clear(url)) return E_POINTER;
        std::u16string u;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (have_url_ && !url_.empty()) u = url_;
        }
        if (!u.empty()) {
            BSTR b = bstr_dup((const WCHAR *)u.c_str());
            if (!b) return E_OUTOFMEMORY;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(url), b)) {
                tt_SysFreeString(b);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    USHORT WINAPI GetNetworkState() override { tt::ScopedLock l(lock_); return shutdown_ ? (USHORT)NET_EMPTY : net_; }
    DWORD WINAPI GetPreload() override { tt::ScopedLock l(lock_); return preload_; }
    HRESULT WINAPI SetPreload(DWORD p) override { tt::ScopedLock l(lock_); preload_ = p; return S_OK; }
    HRESULT range(IMFMediaTimeRange_ **out, int which)
    {
        if (!tt::com_clear(out)) return E_POINTER;
        TimeRange *r = nullptr;
        double cur_t = (which == 1) ? current_time() : 0.0;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            r = new (std::nothrow) TimeRange;
            if (!r) return E_OUTOFMEMORY;
            if (loaded_ && !isnan(duration_)) {
                if (which == 0 || (which == 2 && seekable_)) r->AddRange(0, duration_);
                else if (which == 1) { double end = fmax((double)played_end_ / 1e7, cur_t); if (end > 0) r->AddRange(0, end); }
            }
        }
        return tt::com_publish_owned(out, static_cast<IMFMediaTimeRange_ *>(r), r);
    }
    HRESULT WINAPI GetBuffered(IMFMediaTimeRange_ **out) override { return range(out, 0); }   /* local and progressive sources: all of it */
    HRESULT WINAPI Load() override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!have_url_) { net_ = NET_NO_SOURCE; return S_OK; }
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        cmds_.push_back({ C_LOAD, ++gen_, 0, nullptr });
        net_ = NET_LOADING;
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    /* "video/mp4", "audio/mpeg; codecs=..." -> what Titania's FFmpeg source and decoders handle */
    static DWORD can_play(const char *mime)
    {
        static const char *const known[] = { "video/mp4", "audio/mp4", "video/x-m4v", "audio/x-m4a", "video/quicktime", "video/webm",
            "audio/webm", "audio/mpeg", "audio/mp3", "audio/wav", "audio/x-wav", "audio/wave", "audio/aac", "audio/flac", "audio/ogg",
            "video/ogg", "video/x-ms-wmv", "video/x-ms-asf", "audio/x-ms-wma", "video/x-matroska", "audio/x-matroska", "video/avi",
            "video/x-msvideo", "video/mpeg", "video/mp2t", "video/3gpp", "audio/3gpp", nullptr };
        std::string m(mime);
        size_t semi = m.find(';');
        std::string base = m.substr(0, semi);
        while (!base.empty() && base.back() == ' ') base.pop_back();
        for (auto &ch : base) ch = (char)tolower((unsigned char)ch);
        bool container = false;
        for (int i = 0; known[i]; i++) if (base == known[i]) container = true;
        if (!container) return 0;
        /* codecs="a, b": PROBABLY only when every listed codec is one the decoders handle, else not supported */
        size_t c = semi == std::string::npos ? std::string::npos : m.find("codecs", semi);
        if (c == std::string::npos) return 1;   /* MAYBE */
        size_t eq = m.find('=', c);
        if (eq == std::string::npos) return 1;
        std::string list = m.substr(eq + 1);
        size_t end = list.find(';');
        if (end != std::string::npos) list.resize(end);
        static const char *const codecs[] = { "avc1", "avc3", "hev1", "hvc1", "mp4v", "mp4a", "vp8", "vp08", "vp9", "vp09", "av01",
            "opus", "vorbis", "flac", "mp3", "mp4a.40", "theora", "wmv", "wma", "aac", "pcm", "1", nullptr };
        int n = 0;
        size_t pos = 0;
        while (pos <= list.size()) {
            size_t comma = list.find(',', pos);
            std::string one = list.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
            pos = comma == std::string::npos ? list.size() + 1 : comma + 1;
            std::string id;
            for (char ch : one) if (ch != '"' && ch != '\'' && ch != ' ' && ch != '\t') id += (char)tolower((unsigned char)ch);
            if (id.empty()) continue;
            std::string fourcc = id.substr(0, id.find('.'));
            bool ok = false;
            for (int i = 0; codecs[i]; i++) if (fourcc == codecs[i]) ok = true;
            if (!ok) return 0;
            n++;
        }
        return n ? 2 : 1;
    }
    HRESULT WINAPI CanPlayType(BSTR type, DWORD *answer) override
    {
        if (!answer || !tt_mem_writable(answer, sizeof(*answer))) return E_POINTER;
        tt_mf_ifaces::ComRef<tt_mf_ifaces::IMFMediaEngineExtension_> *ext_ref = nullptr;
        BOOL audio_only = FALSE;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            ext_ref = ext_;
            if (ext_ref) ext_ref->grab();
            audio_only = (flags_ & CREATE_AUDIOONLY) != 0;
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(answer), 0u)) {
            if (ext_ref) ext_ref->drop();
            return E_POINTER;
        }
        static tt::FiberVal<bool> in_ext;
        if (ext_ref) {
            tt::CallRefs refs;
            refs.hold(ext_ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<tt_mf_ifaces::IMFMediaEngineExtension_> *>(p)->drop(); });
            if (!in_ext.get()) {
                if (!tt_probe_com_iface(ext_ref->ptr, 4, true)) return E_INVALIDARG;
                tt::UnwindUndo ext_undo(nullptr, [](void *p) { if (p) in_ext.set(false); });
                if (in_ext.set(true)) ext_undo.held((void *)1);
                HRESULT ehr;
                { tt::AppCall app; ehr = ext_ref->ptr->CanPlayType(audio_only, type, answer); }
                in_ext.set(false);
                ext_undo.end();
                return ehr;
            }
        }
        if (!type) return S_OK;
        std::u16string type_s;
        bool oom = false;
        if (!tt_peek_guest_wstr(type, type_s, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (type_s.empty()) return S_OK;
        tt::U8 m((const WCHAR *)type_s.c_str());
        if (!m.c_str()) return E_OUTOFMEMORY;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(answer), can_play(m)) ? S_OK : E_POINTER;
    }
    USHORT WINAPI GetReadyState() override { tt::ScopedLock l(lock_); return shutdown_ ? (USHORT)READY_NOTHING : ready_; }
    BOOL WINAPI IsSeeking() override { tt::ScopedLock l(lock_); return !shutdown_ && (seeking_ || scrub_); }
    double WINAPI GetCurrentTime() override { return current_time(); }
    HRESULT seek(double t, bool step)
    {
        double clamped;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!std::isfinite(t)) return E_INVALIDARG;
            clamped = t < 0 ? 0 : t;
            if (!isnan(duration_) && clamped > duration_) clamped = duration_;
            if (clamped >= 922337203685.0) return E_INVALIDARG;
            if (loaded_ && !seekable_) {   /* an unseekable source: nothing moves, the time is reported again */
                l.unlock();
                notify(EV_TIMEUPDATE);
                return S_OK;
            }
            pos_ = (LONGLONG)(clamped * 1e7);
            pos_gen_++;
            ended_ = false;
        }
        notify(EV_SEEKING);   /* from inside the call, as Windows */
        bool paused;
        {
            tt::SysvScopedLock l(lock_);
            paused = paused_;
            if (!loaded_) { l.unlock(); notify(EV_SEEKED); notify(EV_TIMEUPDATE); return S_OK; }
            if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
            if (!paused && !step) seeking_ = true;
            cmds_.push_back({ step ? C_FRAMESTEP : C_SEEK, gen_, pos_, nullptr });
            pthread_cond_signal(&cond_);
        }
        if (paused && !step) { notify(EV_SEEKED); notify(EV_TIMEUPDATE); }
        return S_OK;
    }
    HRESULT WINAPI SetCurrentTime(double t) override { return seek(t, false); }
    double WINAPI GetStartTime() override { return 0.0; }
    double WINAPI GetDuration() override { tt::ScopedLock l(lock_); return shutdown_ ? NAN : duration_; }
    BOOL WINAPI IsPaused() override { tt::ScopedLock l(lock_); return paused_; }
    double WINAPI GetDefaultPlaybackRate() override { tt::ScopedLock l(lock_); return default_rate_; }
    HRESULT WINAPI SetDefaultPlaybackRate(double r) override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (r == default_rate_) return S_OK;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        default_rate_ = r;
        cmds_.push_back({ C_DEFRATE, gen_, 0, nullptr });
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    double WINAPI GetPlaybackRate() override { tt::ScopedLock l(lock_); return rate_; }
    HRESULT WINAPI SetPlaybackRate(double r) override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (r == rate_) return S_OK;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        rate_ = r;
        cmds_.push_back({ C_RATE, gen_, 0, nullptr });
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetPlayed(IMFMediaTimeRange_ **out) override { return range(out, 1); }
    HRESULT WINAPI GetSeekable(IMFMediaTimeRange_ **out) override { return range(out, 2); }
    BOOL WINAPI IsEnded() override { tt::ScopedLock l(lock_); return !shutdown_ && ended_; }
    BOOL WINAPI GetAutoPlay() override { tt::ScopedLock l(lock_); return autoplay_; }
    HRESULT WINAPI SetAutoPlay(BOOL v) override
    {
        tt::ScopedLock l(lock_);
        autoplay_ = v != 0;   /* takes effect when a source has loaded */
        return S_OK;
    }
    BOOL WINAPI GetLoop() override { tt::ScopedLock l(lock_); return loop_; }
    HRESULT WINAPI SetLoop(BOOL v) override { tt::ScopedLock l(lock_); loop_ = v != 0; return S_OK; }
    HRESULT WINAPI Play() override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (ended_) { ended_ = false; pos_ = 0; pos_gen_++; if (ss_ == SS_PAUSED) ss_ = SS_STOPPED; }
        if (!paused_) return S_OK;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        paused_ = false;
        cmds_.push_back({ C_PLAY, gen_, 0, nullptr });
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        tt_mf_ifaces::ComRef<IMFPresentationClock_> *clk = nullptr;
        unsigned pgen = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (paused_) return S_OK;
            if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
            paused_ = true;
            play_pending_ = false;
            pgen = pos_gen_;
            if (playing_ && clock_ && !want_playing_) { clk = clock_; clk->grab(); }
            cmds_.push_back({ C_PAUSE, gen_, (LONGLONG)pgen, nullptr });
            pthread_cond_signal(&cond_);
        }
        if (clk) {
            LONGLONG t = 0;
            if (clk->ptr->GetTime(&t) >= 0) {
                tt::SysvScopedLock l(lock_);
                if (pos_gen_ == pgen) pos_ = t;
            }
            clk->drop();
        }
        return S_OK;
    }
    BOOL WINAPI GetMuted() override { tt::ScopedLock l(lock_); return muted_; }
    HRESULT WINAPI SetMuted(BOOL v) override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (muted_ == (v != 0)) return S_OK;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        muted_ = v != 0;
        cmds_.push_back({ C_VOLUME, gen_, 0, nullptr });
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    double WINAPI GetVolume() override { tt::ScopedLock l(lock_); return volume_; }
    HRESULT WINAPI SetVolume(double v) override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (isnan(v)) return E_INVALIDARG;
        if (v == volume_) return S_OK;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        volume_ = v;
        cmds_.push_back({ C_VOLUME, gen_, 0, nullptr });
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    BOOL WINAPI HasVideo() override { tt::ScopedLock l(lock_); return !shutdown_ && has_video_; }
    BOOL WINAPI HasAudio() override { tt::ScopedLock l(lock_); return !shutdown_ && has_audio_; }
    HRESULT WINAPI GetNativeVideoSize(DWORD *cx, DWORD *cy) override
    {
        DWORD w = 0, h = 0;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!cx && !cy) return E_INVALIDARG;
            if (!has_video_ || !vw_) return E_FAIL;
            w = vw_; h = vh_;
        }
        if ((cx && !tt_mem_writable(cx, sizeof(*cx))) || (cy && !tt_mem_writable(cy, sizeof(*cy)))) return E_POINTER;
        if (cx && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cx), w)) return E_POINTER;
        if (cy && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cy), h)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetVideoAspectRatio(DWORD *cx, DWORD *cy) override
    {
        DWORD rx = 0, ry = 0;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!cx && !cy) return E_INVALIDARG;
            if (!has_video_ || !vw_) return E_FAIL;
            ULONGLONG a = (ULONGLONG)vw_ * par_n_, b = (ULONGLONG)vh_ * par_d_, x = a, y = b;
            while (y) { ULONGLONG t = x % y; x = y; y = t; }
            rx = (DWORD)(a / x);
            ry = (DWORD)(b / x);
        }
        if ((cx && !tt_mem_writable(cx, sizeof(*cx))) || (cy && !tt_mem_writable(cy, sizeof(*cy)))) return E_POINTER;
        if (cx && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cx), rx)) return E_POINTER;
        if (cy && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cy), ry)) return E_POINTER;
        return S_OK;
    }
    static void shutdown_self_undo(void *p)
    {
        if (!p) return;
        auto *e = static_cast<Engine *>(p);
        if (!__atomic_sub_fetch(&e->app_refs_, SELF_REFS, __ATOMIC_ACQ_REL))
            e->gone();
    }
    static void shutdown_self_end_undo(void *p)
    {
        if (!p || !tt_unwind_ending) return;
        auto *e = static_cast<Engine *>(p);
        __atomic_sub_fetch(&e->app_refs_, SELF_REFS, __ATOMIC_ACQ_REL);
    }
    HRESULT WINAPI Shutdown() override
    {
        tt::UnwindUndo self_undo(nullptr, shutdown_self_undo);
        tt::UnwindUndo end_self_undo(nullptr, shutdown_self_end_undo, /*at_end=*/true);
        tt::CallRefs refs;
        NotifyRef *n;
        HANDLE drop_sc = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            shutdown_ = true;
            windowless_ = false;
            drop_sc = swapchain_handle_;
            swapchain_handle_ = nullptr;
            n = notify_;
            notify_ = nullptr;
            gen_++;
            if (tt::try_deque_push_ok(cmds_)) cmds_.push_back({ C_SHUTDOWN, gen_, 0, nullptr });
            pthread_cond_broadcast(&cond_);
            self_undo.held(this);
            end_self_undo.held(this);
        }
        if (drop_sc) {
            auto ch = (BOOL (WINAPI *)(HANDLE))MFENG_BUILTIN("kernel32", "CloseHandle");
            if (ch) ch(drop_sc);
        }
        if (n) refs.hold(n, [](void *p) { drop_notify(static_cast<NotifyRef *>(p)); });
        if (wait_worker()) {   /* in a callback: the worker shuts down after it */
            if (!tt_process_only_exiter()) {
                teardown();
                release_audio_session();
            }
            drain_worker_notify();
        }
        if (n) refs.undo(n);   /* the program may free or unload its callback once Shutdown has returned */
        bool last = false;
        {
            tt::NoStop ns;
            end_self_undo.end();
            self_undo.end();
            last = !__atomic_sub_fetch(&app_refs_, SELF_REFS, __ATOMIC_ACQ_REL);
        }
        if (last) gone();   /* bug: freed here when a callback released it meanwhile */
        return S_OK;
    }

    /* ---- frames ---- */
    void on_sample(unsigned gen, LONGLONG t, LONGLONG d, const BYTE *buf, DWORD size, bool nv12)
    {
        bool scrub, mark = false;
        unsigned seq = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (gen != gen_ || shutdown_) return;
            if (!scrub_ && ss_ == SS_PAUSED) return;   /* in flight while the session pauses: the paused frame stays */
            scrub = scrub_;
            if (scrub) {   /* a paused seek: only the frame at the target is presented (as Windows) */
                if (scrub_done_) return;   /* it is there already; this one is past it */
                LONGLONG dur = d > 0 ? d : frame_dur_ > 0 ? frame_dur_ : 1;
                /* before the scrub's own start, a frame past the target may be an older start's */
                mark = t <= scrub_target_ ? t + dur > scrub_target_ : scrub_started_;
                seq = scrub_seq_;
            }
        }
        store_frame(buf, size, t, scrub && !mark, nv12);
        {
            tt::SysvScopedLock l(lock_);
            if (gen == gen_ && !shutdown_ && !first_frame_sent_ && (!scrub || mark)) {
                if (tt::try_deque_push_ok(cmds_)) {
                    first_frame_sent_ = true;
                    cmds_.push_back({ C_FIRST_FRAME, gen_, 0, nullptr });
                    pthread_cond_signal(&cond_);
                }
            }
        }
        if (!mark) return;
        tt::SysvScopedLock l(lock_);
        if (!scrub_ || seq != scrub_seq_ || scrub_done_) return;
        scrub_done_ = true;
        if (scrub_started_) {
            if (tt::try_deque_push_ok(cmds_)) {
                cmds_.push_back({ C_SCRUB_DONE, gen_, (LONGLONG)seq, nullptr });
                pthread_cond_signal(&cond_);
            } else {
                scrub_ = false;
            }
        }
    }
    HRESULT WINAPI OnVideoStreamTick(LONGLONG *pts) override
    {
        { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; }
        if (!pts || !tt_mem_writable(pts, sizeof(*pts))) return E_POINTER;
        LONGLONG out_pts = NO_PTS;
        HRESULT hr = S_FALSE;
        {
            tt::ScopedLock l(frame_lock_);
            if (!frame_serial_) { out_pts = NO_PTS; hr = S_FALSE; }
            else if (frame_serial_ == ticked_serial_) { out_pts = frame_pts_; hr = S_FALSE; }
            else { ticked_serial_ = frame_serial_; out_pts = frame_pts_; hr = S_OK; }
        }
        return mfeng_poke_u64(pts, (uint64_t)out_pts) ? hr : E_POINTER;
    }

#ifdef TT_HAVE_FFMPEG
    SwsContext *sws(SwsSlot &s, int sw, int sh, int sf, int dw, int dh, int df)
    {
        int flags = (sw == dw && sh == dh && sf == AV_PIX_FMT_NV12 && (df == AV_PIX_FMT_BGRA || df == AV_PIX_FMT_RGBA))
            ? SWS_POINT : SWS_BILINEAR;
        if (s.ctx && (s.sw != sw || s.sh != sh || s.sf != sf || s.dw != dw || s.dh != dh || s.df != df || s.flags != flags)) { av.sws_freeContext((SwsContext *)s.ctx); s.ctx = nullptr; }
        if (!s.ctx) {
            s.ctx = av.sws_getContext(sw, sh, (AVPixelFormat)sf, dw, dh, (AVPixelFormat)df, flags, nullptr, nullptr, nullptr);
            s.sw = sw; s.sh = sh; s.sf = sf; s.dw = dw; s.dh = dh; s.df = df; s.flags = flags;
        }
        return (SwsContext *)s.ctx;
    }
#endif
    /* the frame scaled into a W x H 32bpp image (`rgba`: R first): black outside `dst`, the frame
     * letterboxed (pixel aspect respected) inside it on `border` */
    HRESULT compose(UINT W, UINT H, bool rgba, const MFVideoNormalizedRect_ *src, const RECT *dst, const MFARGB_ *border)
    {
#ifdef TT_HAVE_FFMPEG
        if (!tt_av_load()) return E_FAIL;
        UINT pn, pd;
        bool mirror;
        { tt::SysvScopedLock l(lock_); pn = par_n_; pd = par_d_; mirror = mirror_; }   /* before frame_lock_ (lock order) */
        FrameBuf *f;
        {
            tt::SysvScopedLock fl(frame_lock_);
            f = frame_;
            if (!f) return MF_E_UNEXPECTED;   /* no frame yet */
            f->refs++;
        }
        HRESULT hr = compose_frame(f, pn, pd, mirror, W, H, rgba, src, dst, border);
        tt::SysvScopedLock fl(frame_lock_);
        put_frame_locked(f);
        return hr;
#else
        (void)W; (void)H; (void)rgba; (void)src; (void)dst; (void)border;
        return E_FAIL;
#endif
    }
#ifdef TT_HAVE_FFMPEG
    HRESULT compose_frame(const FrameBuf *f, UINT pn, UINT pd, bool mirror, UINT W, UINT H, bool rgba,
                          const MFVideoNormalizedRect_ *src, const RECT *dst, const MFARGB_ *border)
    {
        UINT fw = f->w, fh = f->h;
        /* source rectangle in frame pixels */
        float sl = 0, st = 0, sr = 1, sb = 1;
        if (src) { sl = src->left; st = src->top; sr = src->right; sb = src->bottom; }
        if (!(sl >= 0 && st >= 0 && sr <= 1 && sb <= 1 && sl < sr && st < sb)) return E_INVALIDARG;
        int sx = (int)(sl * fw + 0.5f), sy = (int)(st * fh + 0.5f), sw = (int)(sr * fw + 0.5f) - sx, sh = (int)(sb * fh + 0.5f) - sy;
        if (sw <= 0 || sh <= 0) return E_INVALIDARG;
        /* destination rectangle (64-bit: any LONG values) */
        long long dl = 0, dt = 0, dr = W, db = H;
        if (dst) { dl = dst->left; dt = dst->top; dr = dst->right; db = dst->bottom; }
        if (dl >= dr || dt >= db) return E_INVALIDARG;
        /* letterbox inside the destination rectangle */
        double aspect = (double)sw * pn / ((double)sh * pd), dw = (double)(dr - dl), dh = (double)(db - dt);
        double bx = (double)dl, by = (double)dt, bw = dw, bh = dh;
        if (dw / dh > aspect + 1e-6) { bw = floor(dh * aspect + 0.5); bx = dl + floor((dw - bw) / 2); }
        else if (dw / dh < aspect - 1e-6) { bh = floor(dw / aspect + 0.5); by = dt + floor((dh - bh) / 2); }
        size_t px_n = 0, img_bytes = 0, alloc_bytes = 0;
        if (!W || !H || W > (UINT)INT_MAX / 4 || H > (UINT)INT_MAX ||
            !tt::checked_mul((size_t)W, (size_t)H, &px_n) ||
            !tt::checked_mul(px_n, (size_t)4, &img_bytes) ||
            !tt::checked_add(img_bytes, (size_t)TT_OVERREAD, &alloc_bytes))
            return E_INVALIDARG;
        if (!tt::can_alloc_hw(alloc_bytes) || !img_.reserve(alloc_bytes) || !img_.resize(img_bytes))   /* to_texture scales from it */
            return E_OUTOFMEMORY;
        uint32_t *px = (uint32_t *)img_.data();
        long long vx0 = 0, vy0 = 0, vx1 = 0, vy1 = 0;
        bool has_pic = bw >= 1 && bh >= 1;
        if (has_pic) {
            vx0 = (long long)fmax(bx, 0); vy0 = (long long)fmax(by, 0);
            vx1 = (long long)fmin(bx + bw, (double)W); vy1 = (long long)fmin(by + bh, (double)H);
            if (vx1 <= vx0 || vy1 <= vy0) has_pic = false;
        }
        /* Skip the full-surface border/black fill when the picture covers {0, 0, W, H},
         * and skip interior picture pixels [vx0, vx1) x [vy0, vy1) that will be overwritten. */
        bool full_cover = has_pic && vx0 == 0 && vy0 == 0 && vx1 == (long long)W && vy1 == (long long)H;
        if (!full_cover) {
            uint32_t black = 0xFF000000u;
            uint32_t bc = border ? (uint32_t)border->rgbAlpha << 24 | (uint32_t)border->rgbRed << 16 | (uint32_t)border->rgbGreen << 8 | border->rgbBlue : black;
            if (rgba) bc = (bc & 0xFF00FF00u) | (bc >> 16 & 0xFF) | (bc & 0xFF) << 16;
            long long cx0 = dl < 0 ? 0 : (dl > (long long)W ? (long long)W : dl);
            long long cy0 = dt < 0 ? 0 : (dt > (long long)H ? (long long)H : dt);
            long long cx1 = dr < 0 ? 0 : (dr > (long long)W ? (long long)W : dr);
            long long cy1 = db < 0 ? 0 : (db > (long long)H ? (long long)H : db);
            auto fill_span = [](uint32_t *row, long long a, long long b, uint32_t v) {
                if (b > a) std::fill_n(row + a, (size_t)(b - a), v);
            };
            for (UINT y = 0; y < H; y++) {
                uint32_t *row = px + (size_t)y * W;
                bool in_dst = (long long)y >= cy0 && (long long)y < cy1;
                if (!in_dst) {
                    fill_span(row, 0, W, black);
                } else if (has_pic && (long long)y >= vy0 && (long long)y < vy1) {
                    fill_span(row, 0, cx0, black);
                    fill_span(row, cx0, vx0 < cx1 ? vx0 : cx1, bc);
                    fill_span(row, vx1 > cx0 ? vx1 : cx0, cx1, bc);
                    fill_span(row, cx1, W, black);
                } else {
                    fill_span(row, 0, cx0, black);
                    fill_span(row, cx0, cx1, bc);
                    fill_span(row, cx1, W, black);
                }
            }
        }
        if (!has_pic) return S_OK;
        double fx0 = (vx0 - bx) / bw, fx1 = (vx1 - bx) / bw, fy0 = (vy0 - by) / bh, fy1 = (vy1 - by) / bh;
        if (mirror) { double t = fx0; fx0 = 1 - fx1; fx1 = 1 - t; }
        int cx = sx + (int)floor(fx0 * sw), cw = sx + (int)ceil(fx1 * sw - 1e-9) - cx;
        int cy = sy + (int)floor(fy0 * sh), ch = sy + (int)ceil(fy1 * sh - 1e-9) - cy;
        if (cw < 1) cw = 1;
        if (ch < 1) ch = 1;
        if (cx + cw > sx + sw) cx = sx + sw - cw;
        if (cy + ch > sy + sh) cy = sy + sh - ch;
        int ow = (int)(vx1 - vx0), oh = (int)(vy1 - vy0);
        if (!f->nv12 && !rgba && cw == ow && ch == oh) {
            /* 1:1 BGR0 -> BGRA copy with opaque alpha (and optional mirror): skip sws_scale completely. */
            const uint32_t *src_px = (const uint32_t *)f->px + (size_t)cy * fw + (size_t)cx;
            for (int y = 0; y < oh; y++) {
                const uint32_t *srow = src_px + (size_t)y * fw;
                uint32_t *drow = px + (size_t)(vy0 + y) * W + (size_t)vx0;
                if (!mirror) {
                    for (int x = 0; x < ow; x++) drow[x] = srow[x] | 0xFF000000u;
                } else {
                    for (int x = 0; x < ow; x++) drow[x] = srow[ow - 1 - x] | 0xFF000000u;
                }
            }
            return S_OK;
        }
        AVPixelFormat in_fmt = f->nv12 ? AV_PIX_FMT_NV12 : AV_PIX_FMT_BGR0;
        const uint8_t *in[4] = {};
        int inl[4] = {};
        if (f->nv12) {
            /* NV12 chroma plane is 2x2 subsampled: align crop origin and dimensions to even pixels */
            int ox = cx & ~1, oy = cy & ~1;
            int adj_w = (cw + (cx - ox) + 1) & ~1, adj_h = (ch + (cy - oy) + 1) & ~1;
            if (adj_w < 2) adj_w = 2;
            if (adj_h < 2) adj_h = 2;
            if (ox + adj_w > (int)fw) { adj_w = (int)fw - ox; if (adj_w < 2 && ox >= 2) { ox -= 2; adj_w = 2; } }
            if (oy + adj_h > (int)fh) { adj_h = (int)fh - oy; if (adj_h < 2 && oy >= 2) { oy -= 2; adj_h = 2; } }
            cx = ox; cy = oy; cw = adj_w; ch = adj_h;
            in[0] = f->px + (size_t)cy * fw + (size_t)cx;
            in[1] = f->px + (size_t)fw * fh + (size_t)(cy / 2) * fw + (size_t)cx;
            inl[0] = (int)fw;
            inl[1] = (int)fw;
        } else {
            in[0] = f->px + ((size_t)cy * fw + (size_t)cx) * 4;
            inl[0] = (int)fw * 4;
        }
        /* Write directly into img_ at (vx0, vy0) with stride W*4; sws fills 0xFF alpha for non-alpha sources. */
        SwsContext *c = sws(sws_scale_, cw, ch, in_fmt, ow, oh, rgba ? AV_PIX_FMT_RGBA : AV_PIX_FMT_BGRA);
        if (!c) return E_FAIL;
        uint8_t *outp[4] = { img_.data() + ((size_t)vy0 * W + (size_t)vx0) * 4, nullptr, nullptr, nullptr };
        int outl[4] = { (int)W * 4, 0, 0, 0 };
        av.sws_scale(c, in, inl, 0, ch, outp, outl);
        if (mirror) {
            for (int y = 0; y < oh; y++) {
                uint32_t *row = px + (size_t)(vy0 + y) * W + (size_t)vx0;
                for (int x = 0; x < ow / 2; x++) std::swap(row[x], row[ow - 1 - x]);
            }
        }
        return S_OK;
    }
#endif
    HRESULT to_texture(void *tex, const MFVideoNormalizedRect_ *src, const RECT *dst, const MFARGB_ *border)
    {
        if (!tt_probe_com_slots(tex, { 10 })) return E_INVALIDARG;
        D3D11_TEXTURE2D_DESC_ d;
        { tt::AppCall app; tt_d3d::tex_desc(tex, &d); }
        bool rgba;
        switch (d.Format) {
        case DXGI_B8G8R8A8_UNORM_: case DXGI_B8G8R8X8_UNORM_: case DXGI_B8G8R8A8_TYPELESS_: case DXGI_B8G8R8A8_SRGB_:
        case DXGI_B8G8R8X8_TYPELESS_: case DXGI_B8G8R8X8_SRGB_: case DXGI_NV12_: rgba = false; break;
        case DXGI_R8G8B8A8_TYPELESS_: case DXGI_R8G8B8A8_UNORM_: case DXGI_R8G8B8A8_SRGB_: rgba = true; break;
        default: return E_INVALIDARG;   /* other formats need a shader conversion: not yet */
        }
        if (d.SampleCount > 1 || d.Usage == D3D11_USAGE_IMMUTABLE_) return E_INVALIDARG;
        if (d.Format == DXGI_NV12_ && ((d.Width | d.Height) & 1)) return E_INVALIDARG;
        bool nv12 = d.Format == DXGI_NV12_;
        if (nv12) {
            /* Direct NV12 pass-through (0 sws_scale) or single-pass NV12->NV12 scaling/cropping (1 sws_scale
             * instead of NV12->BGRA->NV12) when the decoded NV12 frame covers the full NV12 texture. */
            UINT pn, pd; bool mirror;
            { tt::SysvScopedLock l(lock_); pn = par_n_; pd = par_d_; mirror = mirror_; }
            FrameBuf *f = nullptr;
            {
                tt::SysvScopedLock fl(frame_lock_);
                f = frame_;
                if (f) f->refs++;
            }
            if (f) {
                bool direct = false, nv12_scale = false;
                int sx = 0, sy = 0, sw = 0, sh = 0;
                HRESULT valid = S_OK;
                float sl = 0, st = 0, sr = 1, sb = 1;
                if (src) { sl = src->left; st = src->top; sr = src->right; sb = src->bottom; }
                if (!(sl >= 0 && st >= 0 && sr <= 1 && sb <= 1 && sl < sr && st < sb)) valid = E_INVALIDARG;
                long long dl = 0, dt = 0, dr = d.Width, db = d.Height;
                if (dst) { dl = dst->left; dt = dst->top; dr = dst->right; db = dst->bottom; }
                if (dl >= dr || dt >= db) valid = E_INVALIDARG;
                if (valid >= 0 && f->nv12) {
                    sx = (int)(sl * f->w + 0.5f); sy = (int)(st * f->h + 0.5f);
                    sw = (int)(sr * f->w + 0.5f) - sx; sh = (int)(sb * f->h + 0.5f) - sy;
                    if (sw <= 0 || sh <= 0) valid = E_INVALIDARG;
                    else {
                        double aspect = (double)sw * pn / ((double)sh * pd), dw = (double)(dr - dl), dh = (double)(db - dt);
                        double bx = (double)dl, by = (double)dt, bw = dw, bh = dh;
                        if (dw / dh > aspect + 1e-6) { bw = floor(dh * aspect + 0.5); bx = dl + floor((dw - bw) / 2); }
                        else if (dw / dh < aspect - 1e-6) { bh = floor(dw / aspect + 0.5); by = dt + floor((dh - bh) / 2); }
                        long long vx0 = (long long)fmax(bx, 0), vy0 = (long long)fmax(by, 0);
                        long long vx1 = (long long)fmin(bx + bw, (double)d.Width), vy1 = (long long)fmin(by + bh, (double)d.Height);
                        bool full_cover = bw >= 1 && bh >= 1 && vx0 == 0 && vy0 == 0 && vx1 == (long long)d.Width && vy1 == (long long)d.Height;
                        if (full_cover && dl == 0 && dt == 0 && dr == (long long)d.Width && db == (long long)d.Height &&
                            !mirror && d.Width == f->w && d.Height == f->h && sx == 0 && sy == 0 && sw == (int)f->w && sh == (int)f->h) {
                            direct = true;
                        } else if (full_cover && f->w >= 2 && f->h >= 2 && !((f->w | f->h) & 1) &&
                                   f->sz >= (size_t)f->w * f->h * 3 / 2) {
                            /* Compute clipped source rect in frame pixels (same math as compose_frame). */
                            double fx0 = (vx0 - bx) / bw, fx1 = (vx1 - bx) / bw, fy0 = (vy0 - by) / bh, fy1 = (vy1 - by) / bh;
                            if (mirror) { double t = fx0; fx0 = 1 - fx1; fx1 = 1 - t; }
                            int cx = sx + (int)floor(fx0 * sw), cw = sx + (int)ceil(fx1 * sw - 1e-9) - cx;
                            int cy = sy + (int)floor(fy0 * sh), ch = sy + (int)ceil(fy1 * sh - 1e-9) - cy;
                            if (cw < 1) cw = 1;
                            if (ch < 1) ch = 1;
                            if (cx + cw > sx + sw) cx = sx + sw - cw;
                            if (cy + ch > sy + sh) cy = sy + sh - ch;
                            int ox = cx & ~1, oy = cy & ~1;
                            int adj_w = (cw + (cx - ox) + 1) & ~1, adj_h = (ch + (cy - oy) + 1) & ~1;
                            if (adj_w < 2) adj_w = 2;
                            if (adj_h < 2) adj_h = 2;
                            if (ox + adj_w > (int)f->w) { adj_w = (int)f->w - ox; if (adj_w < 2 && ox >= 2) { ox -= 2; adj_w = 2; } }
                            if (oy + adj_h > (int)f->h) { adj_h = (int)f->h - oy; if (adj_h < 2 && oy >= 2) { oy -= 2; adj_h = 2; } }
                            sx = ox; sy = oy; sw = adj_w; sh = adj_h;
                            nv12_scale = true;
                        }
                    }
                }
                if (valid < 0) {
                    tt::SysvScopedLock fl(frame_lock_);
                    put_frame_locked(f);
                    return valid;
                }
                if (direct) {
                    struct FrameHold { Engine *e; FrameBuf *f; };
                    FrameHold *fh = new (std::nothrow) FrameHold{ this, f };
                    if (!fh) { tt::SysvScopedLock fl(frame_lock_); put_frame_locked(f); return E_OUTOFMEMORY; }
                    tt::CallRefs frefs;
                    frefs.hold(fh, [](void *p) {
                        auto *x = static_cast<FrameHold *>(p);
                        { tt::SysvScopedLock fl(x->e->frame_lock_); x->e->put_frame_locked(x->f); }
                        delete x;
                    });
                    return tt_mf_d3d11_write(tex, 0, f->px, d.Width);
                }
#ifdef TT_HAVE_FFMPEG
                if (nv12_scale && tt_av_load()) {
                    XferBuf pic;
                    HRESULT hr = S_OK;
                    {
                        tt::SysvScopedLock x(xfer_lock_);
                        size_t px_n = 0, nv12_bytes = 0;
                        if (!d.Width || !d.Height || d.Width > (UINT)INT_MAX || d.Height > (UINT)INT_MAX ||
                            !tt::checked_mul((size_t)d.Width, (size_t)d.Height, &px_n) ||
                            !tt::checked_add(px_n, px_n / 2, &nv12_bytes)) {
                            hr = E_INVALIDARG;
                        } else if (!tt::can_alloc_hw(nv12_bytes) || !img2_.resize(nv12_bytes)) {
                            hr = E_OUTOFMEMORY;
                        } else if (SwsContext *c = sws(sws_nv12_, sw, sh, AV_PIX_FMT_NV12, (int)d.Width, (int)d.Height, AV_PIX_FMT_NV12); !c) {
                            hr = E_FAIL;
                        } else {
                            const uint8_t *in[4] = {
                                f->px + (size_t)sy * f->w + (size_t)sx,
                                f->px + (size_t)f->w * f->h + (size_t)(sy / 2) * f->w + (size_t)sx,
                                nullptr, nullptr
                            };
                            int inl[4] = { (int)f->w, (int)f->w, 0, 0 };
                            uint8_t *outp[4] = { img2_.data(), img2_.data() + px_n, nullptr, nullptr };
                            int outl[4] = { (int)d.Width, (int)d.Width, 0, 0 };
                            tt_av_scale(c, in, inl, sh, AV_PIX_FMT_NV12, (int)d.Width, (int)d.Height, outp, outl);
                            if (mirror) {
                                for (UINT y = 0; y < d.Height; y++) {
                                    uint8_t *yrow = img2_.data() + (size_t)y * d.Width;
                                    for (UINT ix = 0; ix < d.Width / 2; ix++) std::swap(yrow[ix], yrow[d.Width - 1 - ix]);
                                }
                                uint8_t *uv = img2_.data() + px_n;
                                UINT uv_w = d.Width / 2;
                                for (UINT y = 0; y < d.Height / 2; y++) {
                                    uint8_t *uvrow = uv + (size_t)y * d.Width;
                                    for (UINT ix = 0; ix < uv_w / 2; ix++) {
                                        size_t a = (size_t)ix * 2, b = (size_t)(uv_w - 1 - ix) * 2;
                                        std::swap(uvrow[a], uvrow[b]);
                                        std::swap(uvrow[a + 1], uvrow[b + 1]);
                                    }
                                }
                            }
                            pic.swap(img2_);
                        }
                    }
                    { tt::SysvScopedLock fl(frame_lock_); put_frame_locked(f); }
                    if (hr < 0) return hr;
                    size_t pn = 0, pcap = 0;
                    uint8_t *praw = pic.detach(&pn, &pcap);
                    tt::UnwindUndo pic_undo(praw, free);
                    hr = tt_mf_d3d11_write(tex, 0, praw, d.Width);
                    pic_undo.end();
                    pic.attach(praw, pn, pcap);
                    give_back(img2_, pic);
                    return hr;
                }
#endif
                tt::SysvScopedLock fl(frame_lock_);
                put_frame_locked(f);
            }
        }
        XferBuf pic;
        UINT pitch = d.Width * 4;
        {
            tt::SysvScopedLock x(xfer_lock_);
            HRESULT hr = compose(d.Width, d.Height, rgba, src, dst, border);
            if (hr < 0) return hr;
            if (!nv12) pic.swap(img_);
            else {
#ifdef TT_HAVE_FFMPEG
                size_t px_n = 0, nv12_bytes = 0;
                if (!d.Width || !d.Height || d.Width > (UINT)INT_MAX / 4 || d.Height > (UINT)INT_MAX ||
                    !tt::checked_mul((size_t)d.Width, (size_t)d.Height, &px_n) ||
                    !tt::checked_add(px_n, px_n / 2, &nv12_bytes))
                    return E_INVALIDARG;
                if (!tt::can_alloc_hw(nv12_bytes) || !img2_.resize(nv12_bytes)) return E_OUTOFMEMORY;
                SwsContext *c = sws(sws_nv12_, (int)d.Width, (int)d.Height, AV_PIX_FMT_BGRA, (int)d.Width, (int)d.Height, AV_PIX_FMT_NV12);
                if (!c) return E_FAIL;
                const uint8_t *in[4] = { img_.data(), nullptr, nullptr, nullptr };
                int inl[4] = { (int)d.Width * 4, 0, 0, 0 };
                uint8_t *outp[4] = { img2_.data(), img2_.data() + px_n, nullptr, nullptr };
                int outl[4] = { (int)d.Width, (int)d.Width, 0, 0 };
                tt_av_scale(c, in, inl, (int)d.Height, AV_PIX_FMT_NV12, (int)d.Width, (int)d.Height, outp, outl);
                pic.swap(img2_);
                pitch = d.Width;
#else
                return E_FAIL;
#endif
            }
        }
        size_t pn = 0, pcap = 0;
        uint8_t *praw = pic.detach(&pn, &pcap);
        tt::UnwindUndo pic_undo(praw, free);
        HRESULT hr = tt_mf_d3d11_write(tex, 0, praw, pitch);
        pic_undo.end();
        pic.attach(praw, pn, pcap);
        give_back(nv12 ? img2_ : img_, pic);
        return hr;
    }
    HRESULT to_wic(IWICBitmap_ *bmp, const MFVideoNormalizedRect_ *src, const RECT *dst, const MFARGB_ *border)
    {
        if (!tt_probe_com_iface(bmp, 9, true)) return E_INVALIDARG;
        UINT w = 0, h = 0; GUID fmt = {};
        HRESULT hr;
        { tt::AppCall app; hr = bmp->GetSize(&w, &h); }
        if (hr >= 0) { tt::AppCall app; hr = bmp->GetPixelFormat(&fmt); }
        if (hr < 0) return hr;
        bool rgba;
        if (fmt == GUID_WICPixelFormat32bppBGR || fmt == GUID_WICPixelFormat32bppBGRA || fmt == GUID_WICPixelFormat32bppPBGRA) rgba = false;
        else if (fmt == GUID_WICPixelFormat32bppRGBA) rgba = true;
        else return WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT;
        XferBuf pic;
        {
            tt::SysvScopedLock x(xfer_lock_);
            hr = compose(w, h, rgba, src, dst, border);
            if (hr < 0) return hr;
            pic.swap(img_);
        }
        size_t pn = 0, pcap = 0;
        uint8_t *praw = pic.detach(&pn, &pcap);
        tt::UnwindUndo pic_undo(praw, free);
        WICRect rc = { 0, 0, (INT)w, (INT)h };
        IWICBitmapLock_ *lk = nullptr;
        { tt::AppCall app; hr = bmp->Lock(&rc, WICBitmapLockWrite, &lk); }
        if (hr < 0 || !lk) {
            pic_undo.end();
            pic.attach(praw, pn, pcap);
            give_back(img_, pic);
            return hr < 0 ? hr : E_FAIL;
        }
        tt::CallRefs refs;
        refs.hold(lk, [](void *p) { tt::com_release_safe(static_cast<IWICBitmapLock_ *>(p)); });
        if (!tt_probe_com_iface(lk, 6, true)) {
            refs.undo(lk);
            pic_undo.end();
            pic.attach(praw, pn, pcap);
            give_back(img_, pic);
            return E_INVALIDARG;
        }
        UINT stride = 0, size = 0; BYTE *p = nullptr;
        { tt::AppCall app; hr = lk->GetStride(&stride); }
        if (hr >= 0) { tt::AppCall app; hr = lk->GetDataPointer(&size, &p); }
        uint64_t row_bytes = 0, rows_span = 0, need = 0;
        bool ok_dim = tt::checked_mul((uint64_t)w, (uint64_t)4, &row_bytes);
        if (ok_dim && h > 0)
            ok_dim = tt::checked_mul((uint64_t)stride, (uint64_t)(h - 1), &rows_span) &&
                     tt::checked_add(rows_span, row_bytes, &need) &&
                     need <= size && need <= SIZE_MAX;
        if (hr >= 0 && (!p || !ok_dim || (uint64_t)stride < row_bytes || (h > 0 && !tt_mem_writable(p, (size_t)need)))) hr = E_FAIL;
        if (hr >= 0) {
            for (UINT y = 0; y < h; y++) {
                if (!tt_poke_copy(p + (size_t)y * stride, praw + (size_t)y * (size_t)row_bytes, (size_t)row_bytes)) {
                    hr = E_POINTER;
                    break;
                }
            }
        }
        refs.undo(lk);
        pic_undo.end();
        pic.attach(praw, pn, pcap);
        give_back(img_, pic);
        return hr;
    }
    HRESULT WINAPI TransferVideoFrame(tt::IUnknown *surface, const MFVideoNormalizedRect_ *src, const RECT *dst, const MFARGB_ *border) override
    {
        bool dxgi;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (mode_ != MODE_FRAME_SERVER) return MF_E_INVALIDREQUEST;
            dxgi = dxgi_ != nullptr;
        }
        if (!surface) return E_POINTER;
        if (!tt_probe_com_iface(surface, 3, true)) return E_INVALIDARG;
        /* the program's rectangles, read off-lock for Win11 AV parity (d96171a16): under xfer_lock_ a fault would end the process */
        MFVideoNormalizedRect_ src_c;
        RECT dst_c;
        MFARGB_ border_c;
        if (src) { src_c = *src; src = &src_c; }
        if (dst) { dst_c = *dst; dst = &dst_c; }
        if (border) { border_c = *border; border = &border_c; }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        void *tex = nullptr;
        HRESULT qhr = E_OUTOFMEMORY;
        if (StackGuid sg(IID_ID3D11Texture2D); sg) { tt::AppCall app; qhr = surface->QueryInterface(sg, &tex); }
        if (qhr >= 0 && tex) {
            refs.hold(tex, [](void *p) { tt::com_release_safe(tt_d3d::unk(p)); });
            return to_texture(tex, src, dst, border);
        }
        IWICBitmap_ *bmp = nullptr;
        if (dxgi) return E_NOINTERFACE;   /* no WIC with a DXGI manager, as Windows */
        qhr = E_OUTOFMEMORY;
        if (StackGuid sg(IID_IWICBitmap); sg) { tt::AppCall app; qhr = surface->QueryInterface(sg, (void **)&bmp); }
        if (qhr < 0 || !bmp) return E_NOINTERFACE;
        refs.hold(bmp, [](void *p) { tt::com_release_safe(static_cast<IWICBitmap_ *>(p)); });
        return to_wic(bmp, src, dst, border);
    }

    /* ---- IMFMediaEngineEx ---- */
    HRESULT WINAPI SetSourceFromByteStream(IMFByteStream_ *bs, BSTR url) override
    {
        { tt::SysvScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; }
        if (!bs) return E_POINTER;
        return set_source(url, bs);
    }
    HRESULT WINAPI GetStatistics(DWORD id, PROPVARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof *v) || !tt_poke_zero(v, sizeof *v)) return E_POINTER;
        PROPVARIANT pv = {};
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            switch (id) {
            case 0: pv.vt = VT_UI4; pv.ulVal = __atomic_load_n(&frames_, __ATOMIC_RELAXED); break;   /* FRAMES_RENDERED */
            case 1: case 6: pv.vt = VT_UI4; pv.ulVal = 0; break;                                     /* FRAMES_DROPPED, CORRUPTED */
            case 2: pv.vt = VT_UI8; pv.uhVal = 0; break;                                             /* BYTES_DOWNLOADED */
            case 3: pv.vt = VT_I4; pv.lVal = loaded_ ? 100 : 0; break;                               /* BUFFER_PROGRESS */
            case 4: pv.vt = VT_R4; pv.fltVal = frame_dur_ ? (float)(1e7 / frame_dur_) : 0.f; break;  /* FRAMES_PER_SECOND */
            case 5: case 7: pv.vt = VT_R8; pv.dblVal = 0; break;                                     /* PLAYBACK_JITTER, TOTAL_FRAME_DELAY */
            default: return E_INVALIDARG;
            }
        }
        return tt_poke_copy(v, &pv, sizeof pv) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI UpdateVideoStream(const MFVideoNormalizedRect_ *src, const RECT *dst, const MFARGB_ *) override
    {
        tt_mf_ifaces::ComRef<IMFMediaSession_> *s;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (mode_ != MODE_RENDERING || !session_) return S_OK;
            s = session_; s->grab();
        }
        IMFVideoDisplayControl_ *dc = nullptr;
        HRESULT hr = reinterpret_cast<HRESULT (WINAPI *)(tt::IUnknown *, const GUID &, const GUID &, void **)>(MFENG_BUILTIN("mf", "MFGetService"))(s->ptr, MR_VIDEO_RENDER_SERVICE, IID_IMFVideoDisplayControl, (void **)&dc);
        s->drop();
        if (hr < 0) return S_OK;   /* the renderer is not up yet */
        hr = dc->SetVideoPosition(src, dst);
        dc->Release();
        return hr;
    }
    double WINAPI GetBalance() override { tt::ScopedLock l(lock_); return balance_; }
    HRESULT WINAPI SetBalance(double b) override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (isnan(b)) return E_INVALIDARG;
        if (b == balance_) return S_OK;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        balance_ = b;
        cmds_.push_back({ C_BALANCE, gen_, 0, nullptr });
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    BOOL WINAPI IsPlaybackRateSupported(double r) override { return r >= 0.0 && r <= 8.0; }   /* no reverse playback */
    HRESULT WINAPI FrameStep(BOOL forward) override
    {
        double t;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!loaded_ || !has_video_) return MF_E_INVALIDREQUEST;
            if (!paused_) return MF_E_INVALIDREQUEST;
            t = (double)(pos_ + (forward ? frame_dur_ : -frame_dur_)) / 1e7;
        }
        return seek(t, true);
    }
    bool not_loaded() { return !loaded_ || !pd_; }
    HRESULT WINAPI GetResourceCharacteristics(DWORD *flags) override
    {
        DWORD ch = 0;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (not_loaded()) return E_FAIL;
            if (!flags) return E_POINTER;
            ch = characteristics_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), ch) ? S_OK : E_POINTER;
    }
    HRESULT grab_pd(tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> **out)
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (not_loaded()) return E_FAIL;
        *out = pd_;
        pd_->grab();
        return S_OK;
    }
    HRESULT WINAPI GetPresentationAttribute(const GUID &key, PROPVARIANT *v) override
    {
        if (v && !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        tt::CallRefs refs;
        tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *pd = nullptr;
        HRESULT hr = grab_pd(&pd);
        if (hr < 0) return hr;
        refs.hold(pd, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *>(p)->drop(); });
        if (!v) return E_POINTER;
        { tt::AppCall app; hr = pd->ptr->GetItem(key, v); }
        return hr;
    }
    HRESULT WINAPI GetNumberOfStreams(DWORD *n) override
    {
        if (n && !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        tt::CallRefs refs;
        tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *pd = nullptr;
        HRESULT hr = grab_pd(&pd);
        if (hr < 0) return hr;
        refs.hold(pd, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *>(p)->drop(); });
        if (!n) return E_POINTER;
        DWORD cnt = 0;
        { tt::AppCall app; hr = pd->ptr->GetStreamDescriptorCount(&cnt); }
        if (hr >= 0 && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt)) return E_POINTER;
        return hr;
    }
    static HRESULT stream_unlocked(IMFPresentationDescriptor_ *pd, DWORD i, IMFStreamDescriptor_ **sd, BOOL *sel, tt::CallRefs &refs)
    {
        DWORD n = 0;
        { tt::AppCall app; pd->GetStreamDescriptorCount(&n); }
        if (i >= n) return E_INVALIDARG;
        BOOL s = FALSE;
        IMFStreamDescriptor_ *d = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = pd->GetStreamDescriptorByIndex(i, &s, &d); }
        if (d) refs.hold(d, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
        if (hr < 0) return hr;
        if (sd) *sd = d;
        if (sel) *sel = s;
        return S_OK;
    }
    HRESULT WINAPI GetStreamAttribute(DWORD i, const GUID &key, PROPVARIANT *v) override
    {
        if (v && !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        tt::CallRefs refs;
        tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *pd = nullptr;
        HRESULT hr = grab_pd(&pd);
        if (hr < 0) return hr;
        refs.hold(pd, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *>(p)->drop(); });
        IMFStreamDescriptor_ *sd = nullptr;
        hr = stream_unlocked(pd->ptr, i, &sd, nullptr, refs);
        if (hr >= 0) {
            if (!v) hr = E_POINTER;
            else if (!sd || !tt_probe_com_iface(sd, 4, true)) hr = E_FAIL;
            else { tt::AppCall app; hr = sd->GetItem(key, v); }
        }
        return hr;
    }
    HRESULT WINAPI GetStreamSelection(DWORD i, BOOL *enabled) override
    {
        if (enabled && !tt_mem_writable(enabled, sizeof(*enabled))) return E_POINTER;
        tt::CallRefs refs;
        tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *pd = nullptr;
        HRESULT hr = grab_pd(&pd);
        if (hr < 0) return hr;
        refs.hold(pd, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *>(p)->drop(); });
        BOOL sel = FALSE;
        hr = stream_unlocked(pd->ptr, i, nullptr, &sel, refs);
        if (hr < 0) return hr;
        if (!enabled) return E_POINTER;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(enabled), (uint32_t)sel) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetStreamSelection(DWORD i, BOOL enabled) override
    {
        tt::CallRefs refs;
        tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *pd = nullptr;
        HRESULT hr = grab_pd(&pd);
        if (hr < 0) return hr;
        refs.hold(pd, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFPresentationDescriptor_> *>(p)->drop(); });
        hr = stream_unlocked(pd->ptr, i, nullptr, nullptr, refs);
        if (hr >= 0) { tt::AppCall app; hr = enabled ? pd->ptr->SelectStream(i) : pd->ptr->DeselectStream(i); }
        return hr;
    }
    HRESULT WINAPI ApplyStreamSelections() override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (not_loaded()) return E_FAIL;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        cmds_.push_back({ C_APPLY_STREAMS, gen_, 0, nullptr });
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    HRESULT WINAPI IsProtected(BOOL *prot) override
    {
        if (!prot) return E_POINTER;
        { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(prot), 0u) ? S_OK : E_POINTER;
    }
    HRESULT insert_effect(std::vector<EffectEntry> &list, tt::IUnknown *effect, BOOL optional)
    {
        if (!effect) return E_POINTER;
        if (!tt_probe_com_iface(effect, 3, true)) return E_INVALIDARG;
        { tt::SysvScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; }
        { tt::AppCall app; effect->AddRef(); }
        auto *ref = new (std::nothrow) tt_mf_ifaces::ComRef<tt::IUnknown>(effect, false);
        if (!ref) { tt::com_release_safe(effect); return E_OUTOFMEMORY; }
        bool raced = false, oom = false;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) raced = true;
            else if (!tt::try_vec_grow(list, list.size() + 1)) oom = true;
            else list.push_back({ ref, optional != 0 });
        }
        if (raced) { ref->drop(); return MF_E_SHUTDOWN; }
        if (oom) { ref->drop(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT WINAPI InsertVideoEffect(tt::IUnknown *effect, BOOL optional) override { return insert_effect(video_effects_, effect, optional); }
    HRESULT WINAPI InsertAudioEffect(tt::IUnknown *effect, BOOL optional) override { return insert_effect(audio_effects_, effect, optional); }
    struct EffectDropBox {
        std::vector<EffectEntry> v, a;
        static void drop(EffectDropBox *b)
        {
            while (!b->v.empty()) {
                auto e = b->v.back(); b->v.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (e.obj) e.obj->drop();
            }
            while (!b->a.empty()) {
                auto e = b->a.back(); b->a.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (e.obj) e.obj->drop();
            }
        }
    };
    HRESULT WINAPI RemoveAllEffects() override
    {
        tt::Box<EffectDropBox, EffectDropBox::drop> box;
        if (!box) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            box->v.swap(video_effects_);
            box->a.swap(audio_effects_);
        }
        return S_OK;
    }
    HRESULT WINAPI SetTimelineMarkerTimer(double t) override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        marker_ = t;
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetTimelineMarkerTimer(double *t) override
    {
        if (!t) return E_POINTER;
        double v;
        { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; v = marker_; }
        return mfeng_poke_u64(t, __builtin_bit_cast(uint64_t, v)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CancelTimelineMarkerTimer() override { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; marker_ = NAN; pthread_cond_signal(&cond_); return S_OK; }
    BOOL WINAPI IsStereo3D() override { return FALSE; }
    HRESULT WINAPI GetStereo3DFramePackingMode(DWORD *m) override
    {
        if (!m) return E_POINTER;
        DWORD v;
        { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; v = packing_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(m), v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetStereo3DFramePackingMode(DWORD m) override { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; packing_ = m; return S_OK; }
    HRESULT WINAPI GetStereo3DRenderMode(DWORD *m) override
    {
        if (!m) return E_POINTER;
        DWORD v;
        { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; v = render3d_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(m), v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetStereo3DRenderMode(DWORD m) override { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; render3d_ = m; return S_OK; }
    HRESULT WINAPI EnableWindowlessSwapchainMode(BOOL enable) override
    {
        HANDLE old_h = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (enable && (flags_ & CREATE_AUDIOONLY)) return MF_E_INVALIDREQUEST;
            if (!enable) {
                windowless_ = false;
                old_h = swapchain_handle_;
                swapchain_handle_ = nullptr;
            } else if (windowless_ && swapchain_handle_) {
                return S_OK;
            }
        }
        if (!enable) {
            if (old_h) {
                auto ch = (BOOL (WINAPI *)(HANDLE))MFENG_BUILTIN("kernel32", "CloseHandle");
                if (ch) ch(old_h);
            }
            return S_OK;
        }
        auto fn = (HRESULT (WINAPI *)(DWORD, void *, HANDLE *))MFENG_BUILTIN("dcomp", "DCompositionCreateSurfaceHandle");
        if (!fn) return E_NOTIMPL;
        HANDLE h = nullptr;
        HRESULT hr = fn(0x0003u /* COMPOSITIONOBJECT_ALL_ACCESS */, nullptr, &h);
        if (hr < 0 || !h) return hr < 0 ? hr : E_FAIL;
        HANDLE drop_h = nullptr;
        HRESULT res = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) {
                drop_h = h;
                res = MF_E_SHUTDOWN;
            } else if (windowless_ && swapchain_handle_) {
                drop_h = h;
            } else {
                windowless_ = true;
                swapchain_handle_ = h;
            }
        }
        if (drop_h) {
            auto ch = (BOOL (WINAPI *)(HANDLE))MFENG_BUILTIN("kernel32", "CloseHandle");
            if (ch) ch(drop_h);
        }
        return res;
    }
    HRESULT WINAPI GetVideoSwapchainHandle(HANDLE *h) override
    {
        if (!tt::com_clear(h)) return E_POINTER;
        HANDLE dup = nullptr;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!windowless_ || !swapchain_handle_) return MF_E_INVALIDREQUEST;
            auto fn_dup = (BOOL (WINAPI *)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD))
                MFENG_BUILTIN("kernel32", "DuplicateHandle");
            if (!fn_dup) return E_FAIL;
            HANDLE cur = (HANDLE)(LONG_PTR)-1;
            if (!fn_dup(cur, swapchain_handle_, cur, &dup, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */) || !dup)
                hr = E_FAIL;
        }
        if (hr < 0) return hr;
        tt::Ref dup_obj = tt::handle(dup, 0);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(h), dup)) {
            if (dup_obj) tt_handle_close_if(dup, dup_obj.get());
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI EnableHorizontalMirrorMode(BOOL e) override { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; mirror_ = e != 0; return S_OK; }
    HRESULT WINAPI GetAudioStreamCategory(UINT *c) override
    {
        UINT v;
        { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; if (!c) return E_POINTER; v = category_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetAudioStreamCategory(UINT c) override { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; category_ = c; return S_OK; }
    HRESULT WINAPI GetAudioEndpointRole(UINT *r) override
    {
        UINT v;
        { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; if (!r) return E_POINTER; v = role_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(r), v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetAudioEndpointRole(UINT r) override { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; role_ = r; return S_OK; }
    HRESULT WINAPI GetRealTimeMode(BOOL *e) override
    {
        BOOL v;
        { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; if (!e) return E_POINTER; v = real_time_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), (uint32_t)v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetRealTimeMode(BOOL e) override { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; real_time_ = e != 0; return S_OK; }
    HRESULT WINAPI SetCurrentTimeEx(double t, DWORD mode) override { if (mode > 1) return E_INVALIDARG; return seek(t, false); }
    HRESULT WINAPI EnableTimeUpdateTimer(BOOL e) override { tt::ScopedLock l(lock_); if (shutdown_) return MF_E_SHUTDOWN; timeupdate_timer_ = e != 0; pthread_cond_signal(&cond_); return S_OK; }
};

SessionEvents::SessionEvents(Engine *eng, IMFMediaSession_ *s, unsigned g) : e(eng), session(s), gen(g) { e->ref(); s->AddRef(); }
HRESULT WINAPI TT_NOSP EngineGetService::QueryInterface(const GUID &iid, void **out) { return e_->QueryInterface(iid, out); }
ULONG WINAPI EngineGetService::AddRef() { return e_->AddRef(); }
ULONG WINAPI TT_NOSP EngineGetService::Release() { return e_->Release(); }
SessionEvents::~SessionEvents() { session->Release(); e->unref(); }
HRESULT WINAPI SessionEvents::Invoke(IMFAsyncResult_ *r)
{
    IMFMediaEvent_ *ev = nullptr;
    if (session->EndGetEvent(r, &ev) < 0 || !ev) return S_OK;   /* the session was shut down */
    MediaEventType type = 0;
    ev->GetType(&type);
    e->queue(C_EVENT, 0, ev, gen);   /* handed on to the worker: callbacks come from one thread, in order */
    if (type != MESessionClosed) session->BeginGetEvent(this, nullptr);
    return S_OK;
}
FrameSink::FrameSink(Engine *eng, unsigned g, bool is_nv12) : e(eng), gen(g), nv12(is_nv12) { e->ref(); }
FrameSink::~FrameSink() { e->unref(); }
HRESULT WINAPI FrameSink::OnProcessSample(const GUID &, DWORD, LONGLONG t, LONGLONG d, const BYTE *buf, DWORD size)
{
    e->on_sample(gen, t, d, buf, size, nv12);
    return S_OK;
}

/* ================================================================== the class factory */

class ClassFactory;
class ClassFactory2Iface final : public tt_mf_ifaces::IMFMediaEngineClassFactory2_ {
    ClassFactory *cf_;
public:
    explicit ClassFactory2Iface(ClassFactory *cf) : cf_(cf) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI CreateMediaKeys2(BSTR key_system, BSTR default_cdm_store_path,
                                    BSTR inprivate_cdm_store_path, tt_mf_ifaces::IMFMediaKeys_ **keys) override
    {
        return tt_mf_ifaces::create_media_keys(key_system, default_cdm_store_path, inprivate_cdm_store_path,
                                               tt_mf_ifaces::IID_IMFMediaKeys, (void **)keys);
    }
};

class ClassFactory final : public tt::Com<ClassFactory, IMFMediaEngineClassFactoryEx_> {
    ClassFactory2Iface cf2_{ this };
    pthread_mutex_t ext_lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt_mf_ifaces::EngineExtState *ext_state_ = nullptr;
public:
    ~ClassFactory() { tt_mf_ifaces::delete_engine_ext_state(ext_state_); pthread_mutex_destroy(&ext_lock_); }
    [[gnu::noinline, gnu::cold]] static WINAPI HRESULT qi_ext_ms(ClassFactory *self, const GUID *piid, void **out)
    {
        tt_mf_ifaces::EngineExtState *st = nullptr;
        {
            tt::SysvScopedLock l(self->ext_lock_);
            if (!self->ext_state_) self->ext_state_ = tt_mf_ifaces::new_engine_ext_state(self);
            st = self->ext_state_;
        }
        return tt_mf_ifaces::qi_engine_ext(st, *piid, out);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IMFMediaEngineClassFactory || g == IID_IMFMediaEngineClassFactoryEx)
            return tt::com_publish(out, static_cast<IMFMediaEngineClassFactoryEx_ *>(this), this);
        if (g == tt_mf_ifaces::IID_IMFMediaEngineClassFactory2)
            return tt::com_publish(out, &cf2_, this);
        if (g == tt_mf_ifaces::IID_IMFMediaEngineExtension || g == tt_mf_ifaces::IID_IMFMediaEngineSrcElements)
            return qi_ext_ms(this, &g, out);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateInstance(DWORD flags, IMFAttributes_ *attrs, IMFMediaEngine_ **out) override
    {
        if (!tt::com_clear(out) || !attrs) return E_POINTER;
        if (!tt_probe_com_iface(attrs, 18, true)) return E_INVALIDARG;
        IMFMediaEngineNotify_ *cb = nullptr;
        GUID k_cb = MF_MEDIA_ENGINE_CALLBACK, iid_notify = IID_IMFMediaEngineNotify;
        HRESULT hr;
        { tt::AppCall app; hr = attrs->GetUnknown(k_cb, iid_notify, (void **)&cb); }
        if (hr < 0) return hr;   /* MF_E_ATTRIBUTENOTFOUND */
        if (!cb || !tt_probe_com_iface(cb, 4, true)) { tt::com_release_safe(cb); return E_INVALIDARG; }
        constexpr size_t eng_probe = sizeof(Engine) +
            (sizeof(Cmd) > 512u ? sizeof(Cmd) : 512u) + 32u * sizeof(void *);
        Engine *e = tt::try_alloc_probe(eng_probe) ? new (std::nothrow) Engine : nullptr;
        if (!e) { tt::com_release_safe(cb); return E_OUTOFMEMORY; }
        tt::CallRefs refs;
        refs.hold(e, [](void *p) {
            auto *x = static_cast<Engine *>(p);
            x->shutdown_ = x->worker_done_ = true;
            x->app_refs_ = 1;
            x->Release();
        });
        e->notify_ = Engine::hold_notify(cb);
        if (!e->notify_) return E_OUTOFMEMORY;
        e->flags_ = flags;
        e->real_time_ = flags & CREATE_REAL_TIME;
        e->muted_ = flags & CREATE_FORCEMUTE;
        ULONGLONG hwnd = 0;
        UINT fmt = 0;
        IMFDXGIDeviceManager_ *dxgi = nullptr;
        GUID k_dxgi = MF_MEDIA_ENGINE_DXGI_MANAGER, iid_dxgi = IID_IMFDXGIDeviceManager;
        HRESULT dhr;
        {
            tt::AppCall app;
            dhr = attrs->GetUnknown(k_dxgi, iid_dxgi, (void **)&dxgi);
        }
        if (dhr >= 0 && dxgi) {
            if (tt_probe_com_iface(dxgi, 3, true)) e->dxgi_ = dxgi;
            else tt::com_release_safe(dxgi);
        }
        tt_mf_ifaces::IMFMediaEngineExtension_ *ext_raw = nullptr;
        GUID k_ext = tt_mf_ifaces::MF_MEDIA_ENGINE_EXTENSION_, iid_ext = tt_mf_ifaces::IID_IMFMediaEngineExtension;
        HRESULT ehr;
        { tt::AppCall app; ehr = attrs->GetUnknown(k_ext, iid_ext, (void **)&ext_raw); }
        if (ehr >= 0 && ext_raw) {
            if (tt_probe_com_iface(ext_raw, 3, true)) {
                auto *er = new (std::nothrow) tt_mf_ifaces::ComRef<tt_mf_ifaces::IMFMediaEngineExtension_>(ext_raw, false);
                if (er) e->ext_ = er;
                else { tt::AppCall app; ext_raw->Release(); }
            } else {
                tt::com_release_safe(ext_raw);
            }
        }
        {
            GUID k_cat = MF_MEDIA_ENGINE_AUDIO_CATEGORY, k_role = MF_MEDIA_ENGINE_AUDIO_ENDPOINT_ROLE;
            UINT32 cat = e->category_, role = e->role_;
            {
                tt::AppCall app;
                attrs->GetUINT32(k_cat, &cat);
                attrs->GetUINT32(k_role, &role);
            }
            e->category_ = cat;
            e->role_ = role;
        }
        static pthread_mutex_t sid_lock = PTHREAD_MUTEX_INITIALIZER;
        static GUID proc_session_id = {};
        static bool proc_session_init = false;
        {
            tt::SysvScopedLock sl(sid_lock);
            if (!proc_session_init) {
                if (auto ccg = (HRESULT (WINAPI *)(GUID *))MFENG_BUILTIN("ole32", "CoCreateGuid")) ccg(&proc_session_id);
                proc_session_init = true;
            }
            e->session_id_ = proc_session_id;
        }
        {
            tt_wasapi::IMMDeviceEnumerator *en = nullptr;
            if (tt_com_create(tt_wasapi::CLSID_MMDeviceEnumerator, tt_wasapi::IID_IMMDeviceEnumerator, (void **)&en) >= 0 && en) {
                tt_wasapi::IMMDevice *dev = nullptr;
                if (en->GetDefaultAudioEndpoint(0 /* eRender */, (int)e->role_, &dev) >= 0 && dev) {
                    tt_wasapi::IAudioSessionManager2 *mgr = nullptr;
                    if (dev->Activate(tt_wasapi::IID_IAudioSessionManager2, 1, nullptr, (void **)&mgr) >= 0 && mgr) {
                        mgr->GetAudioSessionControl(&e->session_id_, 0, &e->audio_sess_);
                        mgr->Release();
                    }
                    dev->Release();
                }
                en->Release();
            }
        }
        GUID k_hwnd = MF_MEDIA_ENGINE_PLAYBACK_HWND, k_vfmt = MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT;
        HRESULT hhr, fhr;
        {
            tt::AppCall app;
            hhr = attrs->GetUINT64(k_hwnd, &hwnd);
            fhr = (hhr >= 0 && hwnd) ? E_FAIL : attrs->GetUINT32(k_vfmt, &fmt);
        }
        if (hhr >= 0 && hwnd) { e->mode_ = MODE_RENDERING; e->hwnd_ = (HWND)(uintptr_t)hwnd; }
        else if (fhr >= 0) { e->mode_ = MODE_FRAME_SERVER; e->out_format_ = fmt; }
        if (flags & CREATE_AUDIOONLY) e->mode_ = MODE_AUDIO;
        e->ref();   /* the worker's */
        if (!tt_mf_thread(Engine::worker_main, e)) {
            e->unref();
            return E_OUTOFMEMORY;
        }
        refs.give(e);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFMediaEngine_ *>(e))) {
            e->Shutdown();
            e->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI CreateTimeRange(IMFMediaTimeRange_ **out) override
    {
        if (!out || !tt::com_clear(out)) return E_POINTER;
        return tt::com_publish_owned(out, new (std::nothrow) TimeRange);
    }
    HRESULT WINAPI CreateError(IMFMediaError_ **out) override
    {
        if (!out || !tt::com_clear(out)) return E_POINTER;
        return tt::com_publish_owned(out, new (std::nothrow) MediaError);
    }
    HRESULT WINAPI CreateMediaSourceExtension(DWORD flags, IMFAttributes_ *attrs, tt::IUnknown **out) override
    {
        return tt_mf_ifaces::create_media_source_extension(flags, attrs, tt_mf_ifaces::IID_IMFMediaSourceExtension, (void **)out);
    }
    HRESULT WINAPI CreateMediaKeys(BSTR system, BSTR store, tt::IUnknown **out) override
    {
        return tt_mf_ifaces::create_media_keys(system, store, nullptr, tt_mf_ifaces::IID_IMFMediaKeys, (void **)out);
    }
    HRESULT WINAPI IsTypeSupported(BSTR type, BSTR system, BOOL *supported) override
    {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(supported), 0u)) return E_POINTER;
        if (system) {
            std::u16string sys_s;
            bool oom = false;
            if (!tt_peek_guest_wstr(system, sys_s, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
            if (!sys_s.empty()) {
                tt::U8 ks((const WCHAR *)sys_s.c_str());
                if (!ks.c_str()) return E_OUTOFMEMORY;
                if (strcasecmp(ks, "org.w3.clearkey") != 0) return S_OK;
            }
        }
        if (!type) return E_INVALIDARG;
        std::u16string type_s;
        bool oom = false;
        if (!tt_peek_guest_wstr(type, type_s, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        tt::U8 m((const WCHAR *)type_s.c_str());
        if (!m.c_str()) return E_OUTOFMEMORY;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(supported), Engine::can_play(m) != 0 ? (uint32_t)TRUE : 0u) ? S_OK : E_POINTER;
    }
};

HRESULT WINAPI ClassFactory2Iface::QueryInterface(const GUID &iid, void **out) { return cf_->QueryInterface(iid, out); }
ULONG WINAPI ClassFactory2Iface::AddRef() { return cf_->AddRef(); }
ULONG WINAPI ClassFactory2Iface::Release() { return cf_->Release(); }

HRESULT create_factory(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    ClassFactory *f = new (std::nothrow) ClassFactory;
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}
}   /* namespace */

TT_COM_CLASS(MFMediaEngineClassFactory, CLSID_MFMediaEngineClassFactory, create_factory)

/* mfmediaengine.dll is loaded for its class factory: DllGetClassObject reaches the registry above */
static WINAPI TT_NOSP HRESULT tt_mfme_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!clsid) return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE */
    GUID g{};
    if (!tt_probe_read_guid(clsid, &g)) return E_POINTER;
    if (!(g == CLSID_MFMediaEngineClassFactory)) return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE */
    return tt_dll_get_class_object(&g, iid, out);
}
static WINAPI HRESULT tt_mfme_DllCanUnloadNow(void) { return S_FALSE; }
TT_EXPORTS("mfmediaengine", mfmediaengine, { "DllGetClassObject", (void *)tt_mfme_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_mfme_DllCanUnloadNow })
