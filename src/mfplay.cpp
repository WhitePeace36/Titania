/*
 * Media Foundation MFPlay (mfplay.dll): MFPCreateMediaPlayer, IMFPMediaPlayer, IMFPMediaItem,
 * and IMFPMediaPlayerCallback.
 *
 * Built on Titania's Media Foundation playback stack (IMFSourceResolver, IMFMediaSession,
 * MFCreateAudioRendererActivate, MFCreateVideoRendererActivate, MFGetService) with a pure
 * RIFF/WAVE fallback source so uncompressed PCM/IEEE_FLOAT WAV playback works even without
 * FFmpeg.
 *
 * Threading & lock discipline:
 *   - All asynchronous operations run in strict FIFO order on the player's dedicated Windows worker thread.
 *   - OnMediaPlayerEvent, in the same order: with MFP_OPTION_FREE_THREADED_CALLBACK on that thread; without it the thread
 *     that created the player gets the calls through its message loop (a hidden window), also in the MTA, and none when it
 *     runs no loop or has ended (recorded on Windows 11).
 *   - The player's non-recursive mutex (lock_) is NEVER held across OnMediaPlayerEvent,
 *     IMFSourceResolver, IMFMediaSession, IMFMediaSource, IMFVideoDisplayControl, or any COM
 *     IUnknown::Release() call.
 *   - Shutdown() waits for nothing, also not for a callback that runs (recorded on Windows 11): it ends the session itself
 *     and the worker, which has a reference of its own, ends later. No callback starts after it.
 */
#include "mf_attr.h"
#include "com.h"
#include "com_server.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/fiber_tls.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/istream_read.h"
#include "util/io_threads.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <climits>
#include <cmath>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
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

/* ---- MFPlay GUIDs (mfplay.h) ---- */
TT_GUID(IID_IMFPMediaPlayer, 0xa714590a, 0x58af, 0x430a, 0x85, 0xbf, 0x44, 0xf5, 0xec, 0x83, 0x8d, 0x85);
TT_GUID(IID_IMFPMediaItem, 0x90eb3e6b, 0xecbf, 0x45cc, 0xb1, 0xda, 0xc6, 0xfe, 0x3e, 0xa7, 0x0d, 0x57);
TT_GUID(IID_IMFPMediaPlayerCallback, 0x766c8ffb, 0x5fdb, 0x4fea, 0xa2, 0x8d, 0xb9, 0x12, 0x99, 0x6f, 0x51, 0xbd);
TT_GUID(MFSampleExtension_Token_mfp, 0x8294da66, 0xf328, 0x4805, 0xb5, 0x51, 0x00, 0xde, 0xb4, 0xc5, 0x7a, 0x61);

enum : DWORD {
    MFP_OPTION_NONE_ = 0x0,
    MFP_OPTION_FREE_THREADED_CALLBACK_ = 0x1,
    MFP_OPTION_NO_MMCSS_ = 0x2,
    MFP_OPTION_NO_REMOTE_DESKTOP_OPTIMIZATION_ = 0x4,
    MFP_OPTION_MASK_ = 0x7,
};

enum : DWORD {
    MFP_MEDIAPLAYER_STATE_EMPTY_ = 0,
    MFP_MEDIAPLAYER_STATE_STOPPED_ = 1,
    MFP_MEDIAPLAYER_STATE_PLAYING_ = 2,
    MFP_MEDIAPLAYER_STATE_PAUSED_ = 3,
    MFP_MEDIAPLAYER_STATE_SHUTDOWN_ = 4,
};

enum : DWORD {
    MFP_MEDIAITEM_IS_LIVE_ = 0x1,
    MFP_MEDIAITEM_CAN_SEEK_ = 0x2,
    MFP_MEDIAITEM_CAN_PAUSE_ = 0x4,
    MFP_MEDIAITEM_HAS_SLOW_SEEK_ = 0x8,
};

enum : DWORD {
    MFP_EVENT_TYPE_PLAY_ = 0,
    MFP_EVENT_TYPE_PAUSE_ = 1,
    MFP_EVENT_TYPE_STOP_ = 2,
    MFP_EVENT_TYPE_POSITION_SET_ = 3,
    MFP_EVENT_TYPE_RATE_SET_ = 4,
    MFP_EVENT_TYPE_MEDIAITEM_CREATED_ = 5,
    MFP_EVENT_TYPE_MEDIAITEM_SET_ = 6,
    MFP_EVENT_TYPE_FRAME_STEP_ = 7,
    MFP_EVENT_TYPE_MEDIAITEM_CLEARED_ = 8,
    MFP_EVENT_TYPE_MF_ = 9,
    MFP_EVENT_TYPE_ERROR_ = 10,
    MFP_EVENT_TYPE_PLAYBACK_ENDED_ = 11,
    MFP_EVENT_TYPE_ACQUIRE_USER_CREDENTIAL_ = 12,
};

constexpr UINT WM_MFP_EVENT = 0x0400 + 1;   /* our hidden window's: wParam is the MediaPlayer */
bool tt_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp);   /* user32_events.cpp */

constexpr HRESULT MF_E_REVERSE_UNSUPPORTED_ = (HRESULT)0xC00D36D2;
constexpr HRESULT MF_E_END_OF_STREAM_mfp = (HRESULT)0xC00D3E84;

/* ---- COM interfaces & ABI event structs (outside anonymous namespace per CLAUDE.md) ---- */
struct IPropertyStore_mfp : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *cProps) = 0;
    virtual HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};

struct IMFPMediaPlayer_;
struct IMFPMediaItem_;

struct MFP_EVENT_HEADER_ {
    DWORD eEventType;
    HRESULT hrEvent;
    IMFPMediaPlayer_ *pMediaPlayer;
    DWORD eState;
    IPropertyStore_mfp *pPropertyStore;
};
struct MFP_PLAY_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
};
struct MFP_PAUSE_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
};
struct MFP_STOP_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
};
struct MFP_POSITION_SET_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
};
struct MFP_RATE_SET_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
    float flRate;
};
struct MFP_MEDIAITEM_CREATED_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
    DWORD_PTR dwUserData;
};
struct MFP_MEDIAITEM_SET_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
};
struct MFP_FRAME_STEP_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
};
struct MFP_MEDIAITEM_CLEARED_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
};
struct MFP_MF_EVENT_ {
    MFP_EVENT_HEADER_ header;
    MediaEventType MFEventType;
    IMFMediaEvent_ *pMFMediaEvent;
    IMFPMediaItem_ *pMediaItem;
};
struct MFP_ERROR_EVENT_ {
    MFP_EVENT_HEADER_ header;
};
struct MFP_PLAYBACK_ENDED_EVENT_ {
    MFP_EVENT_HEADER_ header;
    IMFPMediaItem_ *pMediaItem;
};

static_assert(sizeof(MFP_EVENT_HEADER_) == (sizeof(void *) == 8 ? 32 : 20), "MFP_EVENT_HEADER ABI size");
static_assert(sizeof(MFP_PLAY_EVENT_) == (sizeof(void *) == 8 ? 40 : 24), "MFP_PLAY_EVENT ABI size");
static_assert(sizeof(MFP_PAUSE_EVENT_) == (sizeof(void *) == 8 ? 40 : 24), "MFP_PAUSE_EVENT ABI size");
static_assert(sizeof(MFP_STOP_EVENT_) == (sizeof(void *) == 8 ? 40 : 24), "MFP_STOP_EVENT ABI size");
static_assert(sizeof(MFP_POSITION_SET_EVENT_) == (sizeof(void *) == 8 ? 40 : 24), "MFP_POSITION_SET_EVENT ABI size");
static_assert(sizeof(MFP_RATE_SET_EVENT_) == (sizeof(void *) == 8 ? 48 : 28), "MFP_RATE_SET_EVENT ABI size");
static_assert(sizeof(MFP_MEDIAITEM_CREATED_EVENT_) == (sizeof(void *) == 8 ? 48 : 28), "MFP_MEDIAITEM_CREATED_EVENT ABI size");
static_assert(sizeof(MFP_MEDIAITEM_SET_EVENT_) == (sizeof(void *) == 8 ? 40 : 24), "MFP_MEDIAITEM_SET_EVENT ABI size");
static_assert(sizeof(MFP_FRAME_STEP_EVENT_) == (sizeof(void *) == 8 ? 40 : 24), "MFP_FRAME_STEP_EVENT ABI size");
static_assert(sizeof(MFP_MEDIAITEM_CLEARED_EVENT_) == (sizeof(void *) == 8 ? 40 : 24), "MFP_MEDIAITEM_CLEARED_EVENT ABI size");
static_assert(sizeof(MFP_MF_EVENT_) == (sizeof(void *) == 8 ? 56 : 32), "MFP_MF_EVENT ABI size");
static_assert(sizeof(MFP_ERROR_EVENT_) == (sizeof(void *) == 8 ? 32 : 20), "MFP_ERROR_EVENT ABI size");
static_assert(sizeof(MFP_PLAYBACK_ENDED_EVENT_) == (sizeof(void *) == 8 ? 40 : 24), "MFP_PLAYBACK_ENDED_EVENT ABI size");

struct IMFPMediaPlayerCallback_ : tt::IUnknown {
    virtual void WINAPI OnMediaPlayerEvent(MFP_EVENT_HEADER_ *pEventHeader) = 0;
};

struct IMFPMediaItem_ : tt::IUnknown {
    virtual HRESULT WINAPI GetMediaPlayer(IMFPMediaPlayer_ **ppMediaPlayer) = 0;
    virtual HRESULT WINAPI GetURL(WCHAR **ppwszURL) = 0;
    virtual HRESULT WINAPI GetObject(tt::IUnknown **ppIUnknown) = 0;
    virtual HRESULT WINAPI GetUserData(DWORD_PTR *pdwUserData) = 0;
    virtual HRESULT WINAPI SetUserData(DWORD_PTR dwUserData) = 0;
    virtual HRESULT WINAPI GetStartStopPosition(GUID *pguidStartPositionType, PROPVARIANT *pvStartValue,
                                                GUID *pguidStopPositionType, PROPVARIANT *pvStopValue) = 0;
    virtual HRESULT WINAPI SetStartStopPosition(const GUID *pguidStartPositionType, const PROPVARIANT *pvStartValue,
                                                const GUID *pguidStopPositionType, const PROPVARIANT *pvStopValue) = 0;
    virtual HRESULT WINAPI HasVideo(BOOL *pfHasVideo, BOOL *pfSelected) = 0;
    virtual HRESULT WINAPI HasAudio(BOOL *pfHasAudio, BOOL *pfSelected) = 0;
    virtual HRESULT WINAPI IsProtected(BOOL *pfProtected) = 0;
    virtual HRESULT WINAPI GetDuration(const GUID *guidPositionType, PROPVARIANT *pvDurationValue) = 0;
    virtual HRESULT WINAPI GetNumberOfStreams(DWORD *pdwStreamCount) = 0;
    virtual HRESULT WINAPI GetStreamSelection(DWORD dwStreamIndex, BOOL *pfEnabled) = 0;
    virtual HRESULT WINAPI SetStreamSelection(DWORD dwStreamIndex, BOOL fEnabled) = 0;
    virtual HRESULT WINAPI GetStreamAttribute(DWORD dwStreamIndex, const GUID *guidMFAttribute, PROPVARIANT *pvValue) = 0;
    virtual HRESULT WINAPI GetPresentationAttribute(const GUID *guidMFAttribute, PROPVARIANT *pvValue) = 0;
    virtual HRESULT WINAPI GetCharacteristics(DWORD *pCharacteristics) = 0;
    virtual HRESULT WINAPI SetStreamSink(DWORD dwStreamIndex, tt::IUnknown *pMediaSink) = 0;
    virtual HRESULT WINAPI GetMetadata(IPropertyStore_mfp **ppMetadataStore) = 0;
};

struct IMFPMediaPlayer_ : tt::IUnknown {
    virtual HRESULT WINAPI Play() = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI FrameStep() = 0;
    virtual HRESULT WINAPI SetPosition(const GUID *guidPositionType, const PROPVARIANT *pvPositionValue) = 0;
    virtual HRESULT WINAPI GetPosition(const GUID *guidPositionType, PROPVARIANT *pvPositionValue) = 0;
    virtual HRESULT WINAPI GetDuration(const GUID *guidPositionType, PROPVARIANT *pvDurationValue) = 0;
    virtual HRESULT WINAPI SetRate(float flRate) = 0;
    virtual HRESULT WINAPI GetRate(float *pflRate) = 0;
    virtual HRESULT WINAPI GetSupportedRates(BOOL fForwardDirection, float *pflSlowestRate, float *pflFastestRate) = 0;
    virtual HRESULT WINAPI GetState(DWORD *peState) = 0;
    virtual HRESULT WINAPI CreateMediaItemFromURL(const WCHAR *pwszURL, BOOL fSync, DWORD_PTR dwUserData, IMFPMediaItem_ **ppMediaItem) = 0;
    virtual HRESULT WINAPI CreateMediaItemFromObject(tt::IUnknown *pIUnknownObj, BOOL fSync, DWORD_PTR dwUserData, IMFPMediaItem_ **ppMediaItem) = 0;
    virtual HRESULT WINAPI SetMediaItem(IMFPMediaItem_ *pIMFPMediaItem) = 0;
    virtual HRESULT WINAPI ClearMediaItem() = 0;
    virtual HRESULT WINAPI GetMediaItem(IMFPMediaItem_ **ppIMFPMediaItem) = 0;
    virtual HRESULT WINAPI GetVolume(float *pflVolume) = 0;
    virtual HRESULT WINAPI SetVolume(float flVolume) = 0;
    virtual HRESULT WINAPI GetBalance(float *pflBalance) = 0;
    virtual HRESULT WINAPI SetBalance(float flBalance) = 0;
    virtual HRESULT WINAPI GetMute(BOOL *pfMute) = 0;
    virtual HRESULT WINAPI SetMute(BOOL fMute) = 0;
    virtual HRESULT WINAPI GetNativeVideoSize(SIZE *pszVideo, SIZE *pszARVideo) = 0;
    virtual HRESULT WINAPI GetIdealVideoSize(SIZE *pszMin, SIZE *pszMax) = 0;
    virtual HRESULT WINAPI SetVideoSourceRect(const MFVideoNormalizedRect_ *pnrcSource) = 0;
    virtual HRESULT WINAPI GetVideoSourceRect(MFVideoNormalizedRect_ *pnrcSource) = 0;
    virtual HRESULT WINAPI SetAspectRatioMode(DWORD dwAspectRatioMode) = 0;
    virtual HRESULT WINAPI GetAspectRatioMode(DWORD *pdwAspectRatioMode) = 0;
    virtual HRESULT WINAPI GetVideoWindow(HWND *phwndVideo) = 0;
    virtual HRESULT WINAPI UpdateVideo() = 0;
    virtual HRESULT WINAPI SetBorderColor(DWORD Clr) = 0;
    virtual HRESULT WINAPI GetBorderColor(DWORD *pClr) = 0;
    virtual HRESULT WINAPI InsertEffect(tt::IUnknown *pEffect, BOOL fOptional) = 0;
    virtual HRESULT WINAPI RemoveEffect(tt::IUnknown *pEffect) = 0;
    virtual HRESULT WINAPI RemoveAllEffects() = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
};

#define MF_API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })

namespace {

static inline uint16_t read_le16(const uint8_t *p) { return tt_rd16_le(p); }
static inline uint32_t read_le32(const uint8_t *p) { return tt_rd32_le(p); }
static HRESULT bs_read_exact(IMFByteStream_ *bs, uint8_t *buf, ULONG len)
{
    if (!len) return S_OK;
    return tt_bytestream_read_exact(bs, buf, len, nullptr, MF_E_END_OF_STREAM_mfp);
}

static LONGLONG frames_to_100ns(uint64_t frames, DWORD rate)
{
    if (!rate) return 0;
    uint64_t sec = frames / (uint64_t)rate;
    uint64_t rem = frames % (uint64_t)rate;
    if (sec > (uint64_t)INT64_MAX / 10000000ULL) return INT64_MAX;
    uint64_t base = sec * 10000000ULL;
    uint64_t frac = (rem <= UINT64_MAX / 10000000ULL)
                  ? (rem * 10000000ULL) / (uint64_t)rate
                  : (uint64_t)(((double)rem * 10000000.0) / (double)rate);
    if (base > (uint64_t)INT64_MAX - frac) return INT64_MAX;
    return (LONGLONG)(base + frac);
}

/* ================================================================== Pure RIFF/WAVE fallback IMFMediaSource */

class WaveMediaSource;
class WaveMediaStream final : public EventGen<WaveMediaStream, IMFMediaStream_> {
public:
    WaveMediaSource *src_;   /* owned by src_; AddRef/Release delegate to src_ (H3) */
    tt::ComBox<IMFStreamDescriptor_> sd_;
    tt::ComBox<IMFMediaEventQueue_> qref_;
    WaveMediaStream(WaveMediaSource *s, IMFStreamDescriptor_ *sd) : src_(s)
    {
        tt::ComBox<IMFStreamDescriptor_>::retain(sd, sd_);
        tt::ComBox<IMFMediaEventQueue_>::retain(queue_, qref_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WaveMediaStream *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->sd_ || self->qref_ || self->queue_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->sd_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            if (auto *n = self->qref_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            self->drain_queue();
            retry.end();
        }
        delete self;
    }
    ~WaveMediaStream() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFMediaEventGenerator, &IID_IMFMediaStream });
    }
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetMediaSource(IMFMediaSource_ **out) override;
    HRESULT WINAPI GetStreamDescriptor(IMFStreamDescriptor_ **out) override;
    HRESULT WINAPI RequestSample(tt::IUnknown *token) override;
    IMFMediaEventQueue_ *queue() { return queue_; }
};

class WaveMediaSource final : public EventGen<WaveMediaSource, IMFMediaSource_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t io_cv_ = PTHREAD_COND_INITIALIZER;
    bool io_busy_ = false;
    unsigned io_depth_ = 0;
    uint64_t io_owner_ = 0;
    tt::ComBox<IMFByteStream_> bs_;
    tt::ComBox<IMFPresentationDescriptor_> pd_;
    tt::ComBox<IMFMediaEventQueue_> qref_;
    WaveMediaStream *stream_ = nullptr;
    QWORD data_off_ = 0;
    QWORD data_size_ = 0;
    QWORD cursor_ = 0;
    DWORD rate_ = 0;
    DWORD avg_bps_ = 0;
    WORD block_align_ = 0;
    LONGLONG duration_ = 0;
    bool started_ = false;
    bool ever_started_ = false;
    bool paused_ = false;
    bool eos_sent_ = false;
    bool shutdown_ = false;

    void grab_ref() { AddRef(); }

    WaveMediaSource(IMFByteStream_ *bs, IMFPresentationDescriptor_ *pd, IMFStreamDescriptor_ *sd,
                    QWORD data_off, QWORD data_size, DWORD rate, DWORD avg_bps, WORD block_align, LONGLONG duration)
        : data_off_(data_off), data_size_(data_size),
          rate_(rate), avg_bps_(avg_bps), block_align_(block_align), duration_(duration)
    {
        tt::ComBox<IMFByteStream_>::adopt(bs, bs_);
        tt::ComBox<IMFPresentationDescriptor_>::retain(pd, pd_);
        tt::ComBox<IMFMediaEventQueue_>::retain(queue_, qref_);
        stream_ = new (std::nothrow) WaveMediaStream(this, sd);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WaveMediaSource *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->stream_ || self->pd_ || self->bs_ || self->qref_ || self->queue_) {
            tt::UnwindUndo retry(self, destroy);
            if (WaveMediaStream *st = self->stream_) {
                self->stream_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                WaveMediaStream::destroy(st);
            }
            if (auto *n = self->pd_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            if (auto *n = self->bs_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            if (auto *n = self->qref_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            self->drain_queue();
            retry.end();
        }
        delete self;
    }
    ~WaveMediaSource()
    {
        pthread_cond_destroy(&io_cv_);
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFMediaEventGenerator, &IID_IMFMediaSource });
    }
    HRESULT WINAPI GetCharacteristics(DWORD *caps) override
    {
        if (!caps) return E_POINTER;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(caps), (uint32_t)(0x2u /* CAN_SEEK */ | 0x4u /* CAN_PAUSE */)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        tt::ComBox<IMFPresentationDescriptor_> pd;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            pd = pd_;
        }
        if (!pd) return E_FAIL;
        return pd.get()->Clone(out);
    }
    HRESULT WINAPI Start(IMFPresentationDescriptor_ *pd, const GUID *format, const PROPVARIANT *pos) override
    {
        if (!pd || !pos) return E_INVALIDARG;
        if (format) {
            GUID fmt_g{};
            if (!tt_probe_read_guid(format, &fmt_g)) return E_POINTER;
            if (!guid_eq(fmt_g, GUID_NULL_)) return MF_E_UNSUPPORTED_TIME_FORMAT;
        }
        PROPVARIANT pv{};
        if (!tt_peek_copy(&pv, pos, sizeof(pv))) return E_POINTER;
        bool seek = false;
        bool first = false;
        LONGLONG start_time = 0;
        WaveMediaStream *st = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            first = !ever_started_;
            seek = started_ && pv.vt == VT_I8;
            if (pv.vt == VT_I8) {
                LONGLONG t = pv.hVal;
                if (t < 0) t = 0;
                uint64_t tu = (uint64_t)t;
                uint64_t sec = tu / 10000000ULL;
                uint64_t rem = tu % 10000000ULL;
                uint64_t off = data_size_;
                uint64_t prod1 = 0, frames = 0, bytes = 0;
                if (!__builtin_mul_overflow(sec, (uint64_t)rate_, &prod1)) {
                    uint64_t frac = (rem * (uint64_t)rate_) / 10000000ULL;
                    if (!__builtin_add_overflow(prod1, frac, &frames) &&
                        !__builtin_mul_overflow(frames, (uint64_t)block_align_, &bytes) &&
                        bytes < data_size_) {
                        off = bytes;
                    }
                }
                cursor_ = off;
                start_time = t;
            } else {
                start_time = block_align_ ? frames_to_100ns(cursor_ / (uint64_t)block_align_, rate_) : 0;
            }
            ever_started_ = true;
            started_ = true;
            paused_ = false;
            eos_sent_ = false;
            st = stream_;
            if (st) AddRef();   /* WaveMediaStream shares refcount with WaveMediaSource (this) */
        }
        if (st) {
            event_unk(first ? MENewStream : MEUpdatedStream, st);
            event_i8(seek ? MESourceSeeked : MESourceStarted, start_time);
            st->event_i8(seek ? MEStreamSeeked : MEStreamStarted, start_time);
            st->Release();
        }
        return S_OK;
    }
    HRESULT WINAPI Stop() override
    {
        WaveMediaStream *st = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            started_ = false;
            ever_started_ = false;
            paused_ = false;
            cursor_ = 0;
            eos_sent_ = false;
            st = stream_;
            if (st) AddRef();
        }
        event(MESourceStopped);
        if (st) { st->event(MEStreamStopped); st->Release(); }
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        WaveMediaStream *st = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!started_) return MF_E_INVALID_STATE_TRANSITION;
            paused_ = true;
            st = stream_;
            if (st) AddRef();
        }
        event(MESourcePaused);
        if (st) { st->event(MEStreamPaused); st->Release(); }
        return S_OK;
    }
    HRESULT WINAPI Shutdown() override
    {
        tt::ComBox<IMFByteStream_> bs;
        tt::ComBox<IMFMediaEventQueue_> sq;
        tt::ComBox<IMFMediaEventQueue_> stq;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return S_OK;
            shutdown_ = true;
            started_ = false;
            ever_started_ = false;
            paused_ = false;
            bs.swap(bs_);
            sq = qref_;
            if (stream_) stq = stream_->qref_;
            pthread_cond_broadcast(&io_cv_);
        }
        if (stq) stq.get()->Shutdown();
        if (sq) sq.get()->Shutdown();
        return S_OK;
    }
    static void unwind_io(void *p)
    {
        if (!p) return;
        auto *self = (WaveMediaSource *)p;
        tt_mutex_lock_plain(&self->lock_);
        if (self->io_depth_ > 0 && --self->io_depth_ == 0) {
            self->io_busy_ = false;
            self->io_owner_ = 0;
            pthread_cond_broadcast(&self->io_cv_);
        }
        tt_mutex_unlock_plain(&self->lock_);
    }
    HRESULT read_next_sample(tt::IUnknown *token)
    {
        constexpr QWORD MAX_WAVE_SAMPLE_BYTES = 1024u * 1024u;
        tt::ComBox<IMFByteStream_> bs;
        WaveMediaStream *st = nullptr;
        IMFMediaBuffer_ *buf = nullptr;
        IMFSample_ *smp = nullptr;
        HRESULT hr = S_OK;
        QWORD cur_pos = 0, off = 0, to_read = 0;
        bool at_eos = false;
        bool own_io = false;
        uint64_t self = tt_fiber_id();
        tt::CallRefs refs;
        tt::UnwindUndo io_undo((void *)nullptr, unwind_io, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock_);
            while (io_busy_ && !shutdown_ && io_owner_ != self && !tt_process_only_exiter())
                tt_cond_wait_look(&io_cv_, &lock_);
            if (shutdown_ || (io_busy_ && io_owner_ != self)) return MF_E_SHUTDOWN;
            if (!started_) return MF_E_MEDIA_SOURCE_WRONGSTATE;
            if (cursor_ >= data_size_) {
                at_eos = !eos_sent_;
                eos_sent_ = true;
                st = stream_;
                if (st) AddRef();
            } else {
                QWORD chunk_frames = rate_ / 20u;   /* ~50 ms per sample */
                if (!chunk_frames) chunk_frames = 512;
                QWORD max_frames = MAX_WAVE_SAMPLE_BYTES / (QWORD)block_align_;
                if (!max_frames) max_frames = 1;
                if (chunk_frames > max_frames) chunk_frames = max_frames;
                QWORD chunk_bytes = chunk_frames * (QWORD)block_align_;
                QWORD rem = data_size_ - cursor_;
                to_read = rem < chunk_bytes ? rem : chunk_bytes;
                if (block_align_ > 1) to_read -= (to_read % block_align_);
                if (!to_read) {
                    at_eos = !eos_sent_;
                    eos_sent_ = true;
                    cursor_ = data_size_;
                } else {
                    cur_pos = cursor_;
                    off = data_off_ + cur_pos;
                    bs = bs_;
                    if (bs) {
                        io_busy_ = true;
                        io_owner_ = self;
                        io_depth_++;
                        io_undo.held(this);
                        own_io = true;
                    }
                }
                st = stream_;
                if (st) AddRef();
            }
        }
        if (st) refs.hold(st);
        IMFByteStream_ *raw_bs = bs.export_ref();
        bs.reset();
        if (raw_bs) refs.hold(raw_bs, [](void *p) { tt::AppCall app; ((IMFByteStream_ *)p)->Release(); });
        bool send_eos = false;
        ULONG usable = 0;
        if (!raw_bs) {
            send_eos = at_eos;
        } else {
            ULONG got = 0;
            hr = tt_mf_create_memory_buffer((DWORD)to_read, &buf);
            if (hr >= 0 && buf) refs.hold(buf);
            if (hr >= 0) hr = tt_mf_create_sample(&smp);
            if (hr >= 0 && smp) refs.hold(smp);
            if (hr >= 0) {
                BYTE *dst = nullptr;
                hr = buf->Lock(&dst, nullptr, nullptr);
                if (hr >= 0) {
                    refs.locked(buf);
                    {
                        tt::AppCall app;
                        if (raw_bs->SetCurrentPosition(off) < 0) {
                            hr = E_FAIL;
                        } else {
                            hr = raw_bs->Read(dst, (ULONG)to_read, &got);
                            if (hr >= 0 && got > (ULONG)to_read) hr = E_FAIL;
                        }
                    }
                    refs.undo(buf);
                }
            }
            if (hr >= 0) usable = (block_align_ > 1) ? (got - (got % block_align_)) : got;
            {
                tt::SysvScopedLock l(lock_);
                if (hr >= 0) {
                    if (!usable) {
                        cursor_ = data_size_;
                        send_eos = !eos_sent_;
                        eos_sent_ = true;
                    } else if (cursor_ == cur_pos) {
                        cursor_ = cur_pos + usable;
                    }
                }
                if (own_io) {
                    if (io_depth_ > 0 && --io_depth_ == 0) {
                        io_busy_ = false;
                        io_owner_ = 0;
                        pthread_cond_broadcast(&io_cv_);
                    }
                    io_undo.end();
                }
            }
        }
        /* Dispatch events off-lock and after releasing io_busy_ so callbacks may re-enter safely. */
        if (hr >= 0) {
            if (send_eos) {
                if (st) st->event(MEEndOfStream);
                event(MEEndOfPresentation);
            } else if (usable > 0 && buf && smp) {
                buf->SetCurrentLength(usable);
                smp->AddBuffer(buf);
                LONGLONG pts = frames_to_100ns(cur_pos / (uint64_t)block_align_, rate_);
                LONGLONG dur = frames_to_100ns((uint64_t)usable / (uint64_t)block_align_, rate_);
                smp->SetSampleTime(pts);
                smp->SetSampleDuration(dur);
                if (token) smp->SetUnknown(MFSampleExtension_Token_mfp, token);
                if (st) st->event_unk(MEMediaSample, smp);
            }
        }
        return hr;
    }
};

ULONG WINAPI WaveMediaStream::AddRef() { return src_->AddRef(); }
ULONG WINAPI WaveMediaStream::Release() { return src_->Release(); }
HRESULT WINAPI WaveMediaStream::GetMediaSource(IMFMediaSource_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    {
        tt::ScopedLock l(src_->lock_);
        if (src_->shutdown_) return MF_E_SHUTDOWN;
        src_->grab_ref();
    }
    return tt::com_publish_owned(out, static_cast<IMFMediaSource_ *>(src_), src_);
}
HRESULT WINAPI WaveMediaStream::GetStreamDescriptor(IMFStreamDescriptor_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    tt::ComBox<IMFStreamDescriptor_> snap;
    {
        tt::ScopedLock l(src_->lock_);
        if (src_->shutdown_) return MF_E_SHUTDOWN;
        snap = sd_;
    }
    return tt::com_publish_guest_owned(out, snap.export_ref());
}
HRESULT WINAPI WaveMediaStream::RequestSample(tt::IUnknown *token) { return src_->read_next_sample(token); }

/* Try to open a RIFF/WAVE IMFByteStream directly without FFmpeg. */
HRESULT try_open_wave_source(IMFByteStream_ *bs, IMFMediaSource_ **out)
{
    if (!bs || !out) return E_INVALIDARG;
    *out = nullptr;
    QWORD len = 0;
    HRESULT bhr;
    { tt::AppCall app; bhr = bs->GetLength(&len); }
    if (bhr < 0 || len < 44) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    { tt::AppCall app; bhr = bs->SetCurrentPosition(0); }
    if (bhr < 0) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    uint8_t riff[12];
    if (bs_read_exact(bs, riff, 12) < 0) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    if (memcmp(riff, "RIFF", 4) || memcmp(riff + 8, "WAVE", 4)) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;

    bool have_fmt = false, have_data = false;
    WORD tag = 0, ch = 0, ba = 0, bits = 0, valid_bps = 0;
    DWORD rate = 0, avg_bps = 0, ch_mask = 0;
    QWORD data_off = 0, data_size = 0;
    QWORD pos = 12;
    while (len >= 8 && pos <= len - 8) {
        { tt::AppCall app; bhr = bs->SetCurrentPosition(pos); }
        if (bhr < 0) break;
        uint8_t chdr[8];
        if (bs_read_exact(bs, chdr, 8) < 0) break;
        DWORD csz = read_le32(chdr + 4);
        QWORD payload = pos + 8;
        if (!memcmp(chdr, "fmt ", 4) && csz >= 16 && len - payload >= 16) {
            uint8_t fmt[40] = {};
            size_t want = (csz >= 40 && len - payload >= 40) ? 40 : 16;
            if (bs_read_exact(bs, fmt, want) < 0) break;
            tag = read_le16(fmt + 0);
            ch = read_le16(fmt + 2);
            rate = read_le32(fmt + 4);
            avg_bps = read_le32(fmt + 8);
            ba = read_le16(fmt + 12);
            bits = read_le16(fmt + 14);
            valid_bps = 0;
            ch_mask = 0;
            if (tag == 0xFFFEu && want >= 40 && read_le16(fmt + 16) >= 22) {
                valid_bps = read_le16(fmt + 18);
                ch_mask = read_le32(fmt + 20);
                GUID sg{};
                memcpy(&sg, fmt + 24, 16);
                if (tt_guid_eq(sg, MFAudioFormat_PCM)) tag = 1;
                else if (tt_guid_eq(sg, MFAudioFormat_Float)) tag = 3;
            }
            have_fmt = true;
        } else if (!memcmp(chdr, "data", 4)) {
            data_off = payload;
            data_size = ((QWORD)csz <= len - payload) ? (QWORD)csz : (len - payload);
            have_data = true;
        }
        if (have_fmt && have_data) break;
        QWORD adv = (QWORD)csz + (csz & 1u);
        if (adv > len - payload) break;
        pos = payload + adv;
    }
    if (!have_fmt || !have_data || (tag != 1 && tag != 3))
        return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    if (!ch || ch > 64 || !rate || rate > (DWORD)INT_MAX)
        return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    if (tag == 1) {
        if (bits != 8 && bits != 16 && bits != 24 && bits != 32) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    } else {
        if (bits != 32 && bits != 64) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    }
    uint32_t min_ba = (uint32_t)ch * (uint32_t)(bits / 8);
    if (!ba) {
        if (min_ba > 0xFFFFu) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
        ba = (WORD)min_ba;
    }
    if ((uint32_t)ba < min_ba) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    uint64_t calc_avg = (uint64_t)rate * (uint64_t)ba;
    if (calc_avg > UINT32_MAX) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    if (!avg_bps) avg_bps = (DWORD)calc_avg;

    IMFMediaType_ *mt = nullptr;
    HRESULT hr = tt_mf_create_media_type(&mt);
    if (hr < 0) return hr;
    mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
    mt->SetGUID(MF_MT_SUBTYPE, tag == 3 ? MFAudioFormat_Float : MFAudioFormat_PCM);
    mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
    mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
    mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, ba);
    mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, avg_bps);
    mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    if (ch_mask) mt->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, ch_mask);
    if (valid_bps && valid_bps <= bits) mt->SetUINT32(MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, valid_bps);

    IMFStreamDescriptor_ *sd = nullptr;
    hr = tt_mf_create_stream_descriptor(0, 1, &mt, &sd);
    if (hr >= 0) {
        IMFMediaTypeHandler_ *th = nullptr;
        if (sd->GetMediaTypeHandler(&th) >= 0) { th->SetCurrentMediaType(mt); th->Release(); }
    }
    mt->Release();
    if (hr < 0) return hr;

    IMFPresentationDescriptor_ *pd = nullptr;
    hr = tt_mf_create_presentation_descriptor(1, &sd, &pd);
    if (hr < 0) { sd->Release(); return hr; }
    pd->SelectStream(0);
    LONGLONG dur = frames_to_100ns(data_size / (uint64_t)ba, rate);
    pd->SetUINT64(MF_PD_DURATION, (ULONGLONG)(dur > 0 ? dur : 0));

    tt::CallRefs refs;
    refs.hold(sd);
    refs.hold(pd);
    { tt::AppCall app; bs->AddRef(); }
    refs.hold(bs, [](void *p) { tt::com_release_safe(static_cast<IMFByteStream_ *>(p)); });

    WaveMediaSource *ws = new (std::nothrow) WaveMediaSource(bs, pd, sd, data_off, data_size, rate, avg_bps, ba, dur);
    if (ws) refs.give(bs);
    if (!ws || !ws->bs_ || !ws->stream_) {
        if (ws) ws->Release();
        return E_OUTOFMEMORY;
    }
    *out = ws;
    return S_OK;
}

/* ================================================================== MediaItem & MediaPlayer */

class MediaPlayer;
class MediaItem;

static pthread_rwlock_t media_item_live_lock = PTHREAD_RWLOCK_INITIALIZER;
static std::unordered_set<const void *> live_media_items;

class MediaItem final : public tt::Com<MediaItem, IMFPMediaItem_> {
    LONG own_refs_ = 1;
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    MediaPlayer *player_ = nullptr;   /* internal ref() only, never app_refs_ */
    std::u16string url_;
    bool has_url_ = false;
    tt::ComBox<tt::IUnknown> orig_obj_;
    tt::ComBox<IMFMediaSource_> source_;
    tt::ComBox<IMFPresentationDescriptor_> pd_;
    DWORD_PTR user_data_ = 0;
    bool has_start_ = false, has_stop_ = false;
    LONGLONG start_pos_ = 0, stop_pos_ = 0;
    DWORD characteristics_ = 0;
    LONGLONG duration_ = 0;
    UINT vw_ = 0, vh_ = 0, par_n_ = 1, par_d_ = 1;
    std::unordered_map<DWORD, tt::ComBox<tt::IUnknown>> stream_sinks_;
    DWORD stream_sink_count_ = 0;
    tt::ComBox<IPropertyStore_mfp> metadata_;

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    bool unreg_done_ = false;
    bool source_shutdown_done_ = false;
    void unreg()
    {
        tt::SysvScopedWrLock l(media_item_live_lock);
        live_media_items.erase(static_cast<IMFPMediaItem_ *>(this));
    }
    static void destroy_cb(void *p);
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(MediaItem *p) { destroy_cb(p); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_cold(this);
        return (ULONG)r;
    }
    void grab_ref() { AddRef(); }

    MediaItem(MediaPlayer *p, DWORD_PTR user_data);
    bool init(const WCHAR *url, tt::IUnknown *orig_obj, IMFMediaSource_ *src, IMFPresentationDescriptor_ *pd);
    ~MediaItem();

    /* Returns an owning reference to our live MediaItem, or nullptr (never calls guest QI). */
    static MediaItem *unwrap(IMFPMediaItem_ *p)
    {
        if (!p) return nullptr;
        tt::SysvScopedRdLock l(media_item_live_lock);
        if (!live_media_items.count(p)) return nullptr;
        MediaItem *m = static_cast<MediaItem *>(p);
        return m->try_addref() ? m : nullptr;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFPMediaItem });
    }
    HRESULT WINAPI GetMediaPlayer(IMFPMediaPlayer_ **ppMediaPlayer) override;
    HRESULT WINAPI GetURL(WCHAR **ppwszURL) override;
    HRESULT WINAPI GetObject(tt::IUnknown **ppIUnknown) override;
    HRESULT WINAPI GetUserData(DWORD_PTR *pdwUserData) override;
    HRESULT WINAPI SetUserData(DWORD_PTR dwUserData) override;
    HRESULT WINAPI TT_NOSP GetStartStopPosition(GUID *pguidStartPositionType, PROPVARIANT *pvStartValue,
                                                GUID *pguidStopPositionType, PROPVARIANT *pvStopValue) override;
    HRESULT WINAPI TT_NOSP SetStartStopPosition(const GUID *pguidStartPositionType, const PROPVARIANT *pvStartValue,
                                                const GUID *pguidStopPositionType, const PROPVARIANT *pvStopValue) override;
    HRESULT WINAPI HasVideo(BOOL *pfHasVideo, BOOL *pfSelected) override;
    HRESULT WINAPI HasAudio(BOOL *pfHasAudio, BOOL *pfSelected) override;
    HRESULT WINAPI IsProtected(BOOL *pfProtected) override;
    HRESULT WINAPI TT_NOSP GetDuration(const GUID *guidPositionType, PROPVARIANT *pvDurationValue) override;
    HRESULT WINAPI GetNumberOfStreams(DWORD *pdwStreamCount) override;
    HRESULT WINAPI GetStreamSelection(DWORD dwStreamIndex, BOOL *pfEnabled) override;
    HRESULT WINAPI SetStreamSelection(DWORD dwStreamIndex, BOOL fEnabled) override;
    HRESULT WINAPI GetStreamAttribute(DWORD dwStreamIndex, const GUID *guidMFAttribute, PROPVARIANT *pvValue) override;
    HRESULT WINAPI GetPresentationAttribute(const GUID *guidMFAttribute, PROPVARIANT *pvValue) override;
    HRESULT WINAPI GetCharacteristics(DWORD *pCharacteristics) override;
    HRESULT WINAPI SetStreamSink(DWORD dwStreamIndex, tt::IUnknown *pMediaSink) override;
    HRESULT WINAPI GetMetadata(IPropertyStore_mfp **ppMetadataStore) override;

    HRESULT inspect_streams(const GUID &want_major, BOOL *pfHas, BOOL *pfSelected);
};

class SessionCallback final : public tt::Com<SessionCallback, IMFAsyncCallback_> {
public:
    MediaPlayer *player_;
    IMFMediaSession_ *session_;
    unsigned gen_;
    SessionCallback(MediaPlayer *p, IMFMediaSession_ *s, unsigned g);
    ~SessionCallback();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAsyncCallback }); }
    HRESULT WINAPI GetParameters(DWORD *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *r) override;
};

enum CmdKind {
    C_CREATE_URL,
    C_CREATE_OBJ,
    C_SET_ITEM,
    C_CLEAR_ITEM,
    C_PLAY,
    C_PAUSE,
    C_STOP,
    C_SEEK,
    C_RATE,
    C_FRAME_STEP,
    C_VOLUME,
    C_VIDEO_CFG,
    C_SESSION_EVENT,
    C_SHUTDOWN,
};

struct Cmd {
    CmdKind kind;
    unsigned gen = 0;
    std::u16string url;
    tt::IUnknown *obj = nullptr;
    MediaItem *item = nullptr;
    IMFMediaEvent_ *ev = nullptr;
    DWORD_PTR user_data = 0;
    LONGLONG pos = 0;
    float rate = 1.0f;
    bool auto_play = false;
};

/* an event on its way to the creating thread */
struct QueuedEvent {
    union { MFP_EVENT_HEADER_ header; MFP_RATE_SET_EVENT_ rate; MFP_MEDIAITEM_CREATED_EVENT_ created; } ev;
    IMFPMediaItem_ *item;   /* referenced */
};

struct EffectEntry {
    tt::IUnknown *effect = nullptr;
    BOOL optional = FALSE;
};

class MediaPlayer;
/* the players that are not shut down: a posted message can be older than the end of its player */
pthread_mutex_t live_players_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<MediaPlayer *> live_players;
HWND thread_event_window();
class PlayerPropertyStore final : public IPropertyStore_mfp {
public:
    MediaPlayer *player_;
    explicit PlayerPropertyStore(MediaPlayer *p) : player_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetCount(DWORD *cProps) override;
    HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) override;
    HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) override;
    HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) override;
    HRESULT WINAPI Commit() override;
};

class MediaPlayer final : public IMFPMediaPlayer_ {
public:
    LONG app_refs_ = 1;
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond_ = PTHREAD_COND_INITIALIZER;

    DWORD options_ = 0;
    HWND hwnd_ = nullptr;
    tt::ComBox<IMFPMediaPlayerCallback_> callback_;
    HWND event_wnd_ = nullptr;   /* the creating thread's: callbacks go through its message loop */
    std::deque<QueuedEvent> events_;   /* one posted message each */
    bool delivering_ = false;   /* a message loop in the callback gets no event of this player: MFPlay never reenters it (documented) */
    unsigned held_ = 0;   /* messages which came meanwhile: posted again after the callback */
    PlayerPropertyStore prop_store_{ this };
    tt::ComBox<IPropertyStore_mfp> props_;
    bool mf_started_ = false;
    bool shutdown_ = false;
    bool worker_started_ = false, worker_ref_held_ = false, worker_unwound_ = false;
    tt::ComBoxNode<IMFPMediaPlayerCallback_> *worker_cb_ = nullptr;   /* protected by lock_: pinned by worker call_back() */
    unsigned worker_cb_n_ = 0;                                /* protected by lock_: worker call_back() nesting depth */

    DWORD state_ = MFP_MEDIAPLAYER_STATE_EMPTY_;
    unsigned gen_ = 0;
    int pending_set_count_ = 0;
    MediaItem *current_item_ = nullptr;
    tt::ComBox<IMFMediaSession_> session_;
    tt::ComBox<IMFPresentationClock_> clock_;
    tt::ComBox<IMFSimpleAudioVolume_> vol_;
    tt::ComBox<IMFAudioStreamVolume_> stream_vol_;
    tt::ComBox<IMFRateControl_> ratectl_;
    tt::ComBox<IMFRateSupport_> ratesup_;
    tt::ComBox<IMFVideoDisplayControl_> vdc_;
    bool topo_ready_ = false;
    bool session_started_ = false;
    bool session_paused_ = false;

    LONGLONG pos_ = 0;
    float volume_ = 1.0f;
    float balance_ = 0.0f;
    BOOL mute_ = FALSE;
    float rate_ = 1.0f;
    MFVideoNormalizedRect_ src_rect_ = { 0.0f, 0.0f, 1.0f, 1.0f };
    DWORD ar_mode_ = 1;   /* MFVideoARMode_PreservePicture */
    DWORD border_color_ = 0;
    std::vector<EffectEntry> effects_;
    std::deque<Cmd> cmds_;

    MediaPlayer(DWORD opts, IMFPMediaPlayerCallback_ *cb, HWND hwnd, bool mf_started)
        : options_(opts), hwnd_(hwnd), mf_started_(mf_started)
    {
        tt::ComBox<IMFPMediaPlayerCallback_>::adopt(cb, callback_);
        if (callback_ && !(opts & MFP_OPTION_FREE_THREADED_CALLBACK_)) event_wnd_ = thread_event_window();
    }
    bool register_live()
    {
        tt::SysvScopedLock l(live_players_lock);
        if (!tt::try_hash_insert_probe(live_players)) return false;
        live_players.insert(this);
        return true;
    }
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<MediaPlayer *>(p);
        if (!self) return;
        if (tt_unwind_ending) return;
        tt::UnwindUndo cont(self, destroy_cb, false, true);
        { tt::SysvScopedLock l(self->lock_); }   /* the worker is out of its unlock */
        while (!self->cmds_.empty()) {
            release_cmd(self->cmds_.front());
            self->cmds_.pop_front();
        }
        while (!self->events_.empty()) {
            IMFPMediaItem_ *it = self->events_.front().item;
            self->events_.pop_front();
            tt::com_release_safe(it);
        }
        while (!self->effects_.empty()) {
            tt::IUnknown *ef = self->effects_.back().effect;
            self->effects_.pop_back();
            tt::com_release_safe(ef);
        }
        if (auto *ci = self->current_item_) { self->current_item_ = nullptr; ci->Release(); }
        if (self->vol_) self->vol_.reset();
        if (self->stream_vol_) self->stream_vol_.reset();
        if (self->ratectl_) self->ratectl_.reset();
        if (self->ratesup_) self->ratesup_.reset();
        if (self->vdc_) self->vdc_.reset();
        if (self->clock_) self->clock_.reset();
        if (self->session_) self->session_.reset();
        if (self->props_) self->props_.reset();
        if (self->callback_) self->callback_.reset();
        self->drain_worker_cb();
        if (self->mf_started_) {
            self->mf_started_ = false;
            MF_API("mfplat", "MFShutdown", HRESULT (WINAPI *)(void))();
        }
        cont.end();
        delete self;
    }
    ~MediaPlayer()
    {
        pthread_cond_destroy(&cond_);
        pthread_mutex_destroy(&lock_);
    }

    void ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    void unref() { if (!__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL)) destroy_cb(this); }

    /* CAS weak-to-strong pin for external COM refs: never resurrects app_refs_ from 0 -> 1 (C1). */
    bool try_add_app_ref()
    {
        LONG cur = __atomic_load_n(&app_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&app_refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    template <bool Sysv = false> bool is_shutdown()
    {
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock_);
        return shutdown_;
    }

    static void release_cmd(Cmd &c)
    {
        if (auto *o = c.obj) { c.obj = nullptr; tt::com_release_safe(o); }
        if (auto *i = c.item) { c.item = nullptr; i->Release(); }
        if (auto *e = c.ev) { c.ev = nullptr; e->Release(); }
    }

    bool start_worker()
    {
        ref();
        {
            tt::SysvScopedLock l(lock_);
            worker_started_ = true;
            worker_ref_held_ = true;
        }
        if (!tt_mf_thread(worker_main, this)) {
            {
                tt::SysvScopedLock l(lock_);
                worker_started_ = false;
                worker_ref_held_ = false;
            }
            unref();
            return false;
        }
        return true;
    }

    /* Atomically check shutdown_ and enqueue (M2); releases c unlocked if already shut down or OOM. */
    HRESULT queue_cmd(Cmd &&c)
    {
        HRESULT hr = MF_E_SHUTDOWN;
        {
            tt::SysvScopedLock l(lock_);
            if (!shutdown_) {
                if (!tt::try_deque_push_ok(cmds_)) {
                    hr = E_OUTOFMEMORY;
                } else {
                    cmds_.push_back(std::move(c));
                    pthread_cond_broadcast(&cond_);
                    hr = S_OK;
                }
            }
        }
        if (hr < 0) release_cmd(c);
        return hr;
    }

    /* the callback itself or a message to the creating thread */
    template <class E> void fire_event(E &ev, IMFPMediaItem_ *item = nullptr)
    {
        static_assert(sizeof(E) <= sizeof(QueuedEvent::ev));
        QueuedEvent q = {};
        memcpy(&q.ev, &ev, sizeof ev);
        q.item = item;
        if (item) item->AddRef();
        bool sent = false;
        {
            tt::SysvScopedLock l(lock_);
            q.ev.header.pMediaPlayer = this;
            q.ev.header.eState = state_;
            q.ev.header.pPropertyStore = nullptr;
            if (event_wnd_ && !shutdown_ && callback_ && tt::try_deque_push_ok(events_)) {
                events_.push_back(q);
                sent = tt_post_native(event_wnd_, WM_MFP_EVENT, (WPARAM)this, 0);
                if (!sent) events_.pop_back();   /* that thread has ended (or its queue is full): the event is lost */
            }
        }
        if (sent) return;
        tt::CallRefs refs;
        if (item) refs.hold(item);
        if (!event_wnd_) call_back(q, true);
    }
    void drain_worker_cb()
    {
        tt::ComBoxNode<IMFPMediaPlayerCallback_> *box = nullptr;
        unsigned cnt = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (worker_started_) return;
            box = worker_cb_;
            cnt = worker_cb_n_;
            worker_cb_ = nullptr;
            worker_cb_n_ = 0;
        }
        while (cnt-- && box) box->release();
    }
    static void unwind_worker_cb(void *p)
    {
        if (!p) return;
        auto *mp = (MediaPlayer *)p;
        tt::ComBoxNode<IMFPMediaPlayerCallback_> *box = nullptr;
        bool release_app = false;
        {
            tt::SysvScopedLock l(mp->lock_);
            if (mp->worker_cb_n_) {
                box = mp->worker_cb_;
                release_app = true;
                if (--mp->worker_cb_n_ == 0) mp->worker_cb_ = nullptr;
            }
        }
        /* Keep mp->Release() guarded even if guest callback Release() inside box->release() unwinds. */
        tt::CallRefs refs;
        if (release_app) refs.hold(mp);
        if (box) box->release();
    }
    /* Unlocked; pins app_refs_ (C1) and the callback across the call, which can raise. */
    void call_back(QueuedEvent &q, bool on_worker = false)
    {
        if (on_worker) {
            tt::ComBoxNode<IMFPMediaPlayerCallback_> *cb_box = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                if (shutdown_ || !callback_) return;
                if (!try_add_app_ref()) return;
                cb_box = callback_.node();
                if (cb_box) cb_box->pin();
                worker_cb_ = cb_box;
                worker_cb_n_++;
            }
            tt::UnwindUndo cb_undo((void *)this, unwind_worker_cb);
            { tt::AppCall app; cb_box->ptr->OnMediaPlayerEvent(&q.ev.header); }
            cb_undo.end();
            unwind_worker_cb(this);
            return;
        }
        typedef tt::ComBox<IMFPMediaPlayerCallback_> CbRef;
        tt::CallRefs self_ref;
        tt::CallRefs cb_ref;
        CbRef *cb = new (std::nothrow) CbRef();
        if (!cb) return;
        cb_ref.hold(cb, [](void *p) {
            if (tt_unwind_ending) return;
            auto *b = static_cast<CbRef *>(p);
            CbRef local(std::move(*b));
            delete b;
        });
        bool have_self = false;
        {
            tt::SysvScopedLock l(lock_);
            if (!shutdown_ && callback_ && try_add_app_ref()) {
                have_self = true;
                *cb = callback_;
            }
        }
        if (!have_self) return;
        self_ref.hold(this);
        { tt::AppCall app; cb->get()->OnMediaPlayerEvent(&q.ev.header); }
    }
    static void delivered(void *self)
    {
        auto *p = (MediaPlayer *)self;
        tt::SysvScopedLock l(p->lock_);
        p->delivering_ = false;
        while (p->held_ && tt_post_native(p->event_wnd_, WM_MFP_EVENT, (WPARAM)p, 0)) p->held_--;   /* (a full queue: after the next event) */
    }
    /* WM_MFP_EVENT on the creating thread */
    static void deliver(MediaPlayer *p)
    {
        tt::CallRefs refs;
        bool live = false;
        {
            tt::SysvScopedLock l(live_players_lock);
            if (live_players.count(p)) {
                p->ref();   /* it leaves live_players before its last reference goes */
                live = true;
            }
        }
        if (!live) return;
        refs.hold(p, [](void *o) { ((MediaPlayer *)o)->unref(); });
        QueuedEvent q;
        bool have_ev = false;
        {
            tt::SysvScopedLock l(p->lock_);
            if (p->delivering_) { p->held_++; }
            else if (!p->events_.empty()) {
                q = p->events_.front();
                p->events_.pop_front();
                p->delivering_ = true;
                have_ev = true;
            }
        }
        if (!have_ev) return;
        refs.hold(p, delivered);
        if (q.item) refs.hold(q.item);
        p->call_back(q);
    }

    struct PlayerPin {
        MediaPlayer *self;
        tt::UnwindUndo undo;
        static void rel(void *p) { if (p && !tt_unwind_ending) static_cast<MediaPlayer *>(p)->unref(); }
        __attribute__((always_inline)) explicit PlayerPin(MediaPlayer *p) : self(p), undo(nullptr, rel)
        {
            self->ref();
            undo.held(self);
        }
        __attribute__((always_inline)) ~PlayerPin()
        {
            undo.back();
            undo.end();
            self->unref();
        }
        PlayerPin(const PlayerPin &) = delete;
        PlayerPin &operator=(const PlayerPin &) = delete;
    };

    struct WcbDrop {
        tt::ComBoxNode<IMFPMediaPlayerCallback_> *box = nullptr;
        unsigned n = 0;
    };

    static void drain_cmd_deque(void *p)
    {
        auto *d = static_cast<std::deque<Cmd> *>(p);
        if (!d || tt_unwind_ending) return;
        tt::UnwindUndo rearm(d, drain_cmd_deque);
        while (!d->empty()) {
            Cmd &c = d->back();
            if (auto *o = c.obj) { c.obj = nullptr; tt::com_release_safe(o); }
            if (auto *i = c.item) { c.item = nullptr; i->Release(); }
            if (auto *e = c.ev) { c.ev = nullptr; e->Release(); }
            d->pop_back();
        }
        rearm.end();
        delete d;
    }

    static void drain_events_deque(void *p)
    {
        auto *d = static_cast<std::deque<QueuedEvent> *>(p);
        if (!d || tt_unwind_ending) return;
        tt::UnwindUndo rearm(d, drain_events_deque);
        while (!d->empty()) {
            IMFPMediaItem_ *it = d->back().item;
            d->pop_back();
            if (it) it->Release();
        }
        rearm.end();
        delete d;
    }

    static void drain_effects_vec(void *p)
    {
        auto *v = static_cast<std::vector<EffectEntry> *>(p);
        if (!v || tt_unwind_ending) return;
        tt::UnwindUndo rearm(v, drain_effects_vec);
        while (!v->empty()) {
            tt::IUnknown *e = v->back().effect;
            v->pop_back();
            if (e) tt::com_release_safe(e);
        }
        rearm.end();
        delete v;
    }

    static void drain_wcb_drop(void *p)
    {
        auto *w = static_cast<WcbDrop *>(p);
        if (!w || tt_unwind_ending) return;
        tt::UnwindUndo rearm(w, drain_wcb_drop);
        while (w->n && w->box) {
            w->n--;
            w->box->release();
        }
        rearm.end();
        delete w;
    }

    void drain_cmds()
    {
        constexpr size_t dq_b = sizeof(std::deque<Cmd>) + (sizeof(Cmd) > 512u ? sizeof(Cmd) : 512u) + 32u * sizeof(void *);
        auto *drop = tt::try_alloc_probe(dq_b) ? new (std::nothrow) std::deque<Cmd>() : nullptr;
        if (drop) {
            tt::UnwindUndo u(drop, drain_cmd_deque);
            {
                tt::SysvScopedLock l(lock_);
                drop->swap(cmds_);
            }
            while (!drop->empty()) {
                Cmd &c = drop->back();
                if (auto *o = c.obj) { c.obj = nullptr; tt::com_release_safe(o); }
                if (auto *i = c.item) { c.item = nullptr; i->Release(); }
                if (auto *e = c.ev) { c.ev = nullptr; e->Release(); }
                drop->pop_back();
            }
            u.end();
            delete drop;
            return;
        }
        for (;;) {
            tt::IUnknown *o = nullptr;
            MediaItem *i = nullptr;
            IMFMediaEvent_ *e = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                if (cmds_.empty()) break;
                Cmd &c = cmds_.back();
                o = c.obj; c.obj = nullptr;
                i = c.item; c.item = nullptr;
                e = c.ev; c.ev = nullptr;
                cmds_.pop_back();
            }
            tt::CallRefs crefs;
            if (i) crefs.hold(i);
            if (e) crefs.hold(e);
            if (o) tt::com_release_safe(o);
        }
    }

    static void unwind_worker_cleanup(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *mp = (MediaPlayer *)p;
        __atomic_store_n(&mp->worker_unwound_, true, __ATOMIC_RELEASE);
        tt::UnwindUndo cmds_u(mp, [](void *x) {
            if (x && !tt_unwind_ending) static_cast<MediaPlayer *>(x)->drain_cmds();
        });
        if (!tt_process_only_exiter()) mp->teardown_session(true);
        cmds_u.end();
        mp->drain_cmds();
    }
    static void unwind_worker_done(void *p)
    {
        if (!p) return;
        auto *mp = (MediaPlayer *)p;
        /* at_end=true: no TEB/TLS/guest COM or delete here; mark worker gone so Shutdown() drains cmds_
         * and worker_cb_. On thread end (!worker_unwound_), drop worker's refs_ FIRST while any abandoned
         * worker_cb_n_ pin keeps app_refs_ >= 1 (guaranteeing refs_ >= 2), then drop abandoned app_refs_. */
        tt_mutex_lock_plain(&mp->lock_);
        mp->worker_started_ = false;
        if (mp->worker_ref_held_ && !__atomic_load_n(&mp->worker_unwound_, __ATOMIC_ACQUIRE)) {
            LONG cur = __atomic_load_n(&mp->refs_, __ATOMIC_ACQUIRE);
            while (cur > 1) {
                if (__atomic_compare_exchange_n(&mp->refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    mp->worker_ref_held_ = false;
                    break;
                }
            }
            unsigned pins = mp->worker_cb_n_;
            while (pins) {
                LONG ac = __atomic_load_n(&mp->app_refs_, __ATOMIC_ACQUIRE);
                if (ac <= 1) break;
                if (__atomic_compare_exchange_n(&mp->app_refs_, &ac, ac - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                    pins--;
            }
        }
        tt_mutex_unlock_plain(&mp->lock_);
    }
    static void unwind_worker_ref(void *p)
    {
        if (p && !tt_unwind_ending) ((MediaPlayer *)p)->unref();
    }
    static void worker_main(void *p)
    {
        auto *mp = (MediaPlayer *)p;
        tt::UnwindUndo ref_undo((void *)mp, unwind_worker_ref);
        mp->worker_run(ref_undo);
    }
    [[gnu::noinline]] void worker_run(tt::UnwindUndo &ref_undo)
    {
        tt::UnwindUndo done_undo((void *)this, unwind_worker_done, /*at_end=*/true);
        worker(done_undo, ref_undo);
    }

    [[gnu::noinline]] void worker(tt::UnwindUndo &done_undo, tt::UnwindUndo &ref_undo)
    {
        tt::UnwindUndo cl_undo((void *)this, unwind_worker_cleanup);
        tt::Box<Cmd> cbox;
        for (;;) {
            bool stale = false;
            bool exiting = false;
            Cmd stack_c;
            Cmd *cp = cbox ? cbox.p : &stack_c;
            {
                tt::SysvScopedLock l(lock_);
                while (cmds_.empty() && !shutdown_ && !tt_process_only_exiter() && !tt_process_is_terminating()) {
                    tt_cond_wait_look(&cond_, &lock_);
                }
                if (shutdown_ || tt_process_only_exiter() || tt_process_is_terminating()) {
                    worker_started_ = false;
                    break;
                }
                if (cmds_.empty()) continue;
                *cp = std::move(cmds_.front());
                cmds_.pop_front();
                stale = (cp->kind == C_SESSION_EVENT && cp->gen != gen_);
                exiting = (cp->kind == C_SHUTDOWN);
            }

            {
                tt::CallRefs crefs;
                if (cp->obj) crefs.hold(cp->obj, [](void *o) { tt::com_release_safe((tt::IUnknown *)o); });
                if (cp->item) crefs.hold(cp->item);
                if (cp->ev) crefs.hold(cp->ev);
                if (!stale) handle_cmd(*cp, crefs);
            }
            if (cbox) *cbox = Cmd{};

            {
                tt::SysvScopedLock l(lock_);
                if (exiting || shutdown_ || tt_process_only_exiter() || tt_process_is_terminating()) {
                    worker_started_ = false;
                    break;
                }
            }
        }
        /* Keep cl_undo armed across teardown_session and drain_cmds (H45-DSE-06 / H43-UCS-02). */
        if (!tt_process_only_exiter()) teardown_session(true);
        drain_cmds();
        cl_undo.end();
        /* Keep done_undo armed across teardown_session/drain_cmds (which call guest Release);
         * disarm and drop worker's ref atomically under lock_ so TerminateThread cannot race. */
        bool last;
        {
            tt::SysvScopedLock l(lock_);
            worker_ref_held_ = false;
            done_undo.end();
            ref_undo.end();
            last = !__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        }
        if (last) destroy_cb(this);
    }

    /* ---- Source resolution (unlocked) ---- */
    HRESULT resolve_source(const WCHAR *url, tt::IUnknown *obj, IMFMediaSource_ **out_src)
    {
        *out_src = nullptr;
        if (obj) {
            /* 1. Already an IMFMediaSource */
            HRESULT qhr = with_sg(IID_IMFMediaSource, [&](const GUID &g) { tt::AppCall app; return obj->QueryInterface(g, (void **)out_src); });
            if (qhr >= 0 && *out_src) {
                if (!tt_probe_com_iface(*out_src, 13, true)) {
                    tt::com_release_safe(*out_src);
                    *out_src = nullptr;
                    return E_INVALIDARG;
                }
                return S_OK;
            }
            /* 2. IMFByteStream via IMFSourceResolver */
            IMFByteStream_ *bs = nullptr;
            qhr = with_sg(IID_IMFByteStream, [&](const GUID &g) { tt::AppCall app; return obj->QueryInterface(g, (void **)&bs); });
            if (qhr < 0 || !bs)
                return E_INVALIDARG;
            if (!tt_probe_com_iface(bs, 10, true)) {
                tt::com_release_safe(bs);
                return E_INVALIDARG;
            }
            tt::CallRefs refs;
            refs.hold(bs, [](void *p) { tt::com_release_safe(static_cast<IMFByteStream_ *>(p)); });
            IMFSourceResolver_ *res = nullptr;
            HRESULT hr = MF_API("mfplat", "MFCreateSourceResolver", HRESULT (WINAPI *)(IMFSourceResolver_ **))(&res);
            if (hr >= 0 && res) {
                refs.hold(res);
                DWORD type = 0;
                tt::IUnknown *unk = nullptr;
                hr = res->CreateObjectFromByteStream(bs, nullptr, 1u /* MF_RESOLUTION_MEDIASOURCE */, nullptr, &type, &unk);
                refs.undo(res);
                if (hr >= 0 && unk) {
                    refs.hold(unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                    if (tt_probe_com_iface(unk, 3, true)) {
                        hr = with_sg(IID_IMFMediaSource, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)out_src); });
                    } else {
                        hr = E_INVALIDARG;
                    }
                    refs.undo(unk);
                    if (hr >= 0 && *out_src && !tt_probe_com_iface(*out_src, 13, true)) {
                        tt::com_release_safe(*out_src);
                        *out_src = nullptr;
                        hr = E_INVALIDARG;
                    }
                }
            }
            if (hr == MF_E_UNSUPPORTED_BYTESTREAM_TYPE) {
                HRESULT whr = try_open_wave_source(bs, out_src);
                if (whr >= 0) hr = S_OK;
            }
            return hr;
        }

        if (!url || !*url) return E_INVALIDARG;
        IMFSourceResolver_ *res = nullptr;
        HRESULT hr = MF_API("mfplat", "MFCreateSourceResolver", HRESULT (WINAPI *)(IMFSourceResolver_ **))(&res);
        if (hr < 0 || !res) return hr < 0 ? hr : E_FAIL;
        tt::CallRefs refs;
        refs.hold(res);
        DWORD type = 0;
        tt::IUnknown *unk = nullptr;
        hr = res->CreateObjectFromURL(url, 1u /* MF_RESOLUTION_MEDIASOURCE */, nullptr, &type, &unk);
        refs.undo(res);
        if (hr >= 0 && unk) {
            refs.hold(unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (tt_probe_com_iface(unk, 3, true)) {
                hr = with_sg(IID_IMFMediaSource, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)out_src); });
            } else {
                hr = E_INVALIDARG;
            }
            refs.undo(unk);
            if (hr >= 0 && *out_src) {
                if (!tt_probe_com_iface(*out_src, 13, true)) {
                    tt::com_release_safe(*out_src);
                    *out_src = nullptr;
                    return E_INVALIDARG;
                }
                return S_OK;
            }
        }
        if (hr == MF_E_UNSUPPORTED_BYTESTREAM_TYPE) {
            IMFByteStream_ *bs = nullptr;
            if (tt_mf_create_file(1u /* READ */, 0u /* MF_OPENMODE_FAIL_IF_NOT_EXIST */, url, &bs) >= 0 && bs) {
                refs.hold(bs);
                HRESULT whr = try_open_wave_source(bs, out_src);
                refs.undo(bs);
                if (whr >= 0) return S_OK;
            }
        }
        return hr;
    }

    HRESULT create_item_sync(const WCHAR *url, tt::IUnknown *obj, DWORD_PTR user_data, MediaItem **out)
    {
        *out = nullptr;
        IMFMediaSource_ *src = nullptr;
        HRESULT hr = resolve_source(url, obj, &src);
        if (hr < 0 || !src) return hr < 0 ? hr : E_FAIL;
        tt::CallRefs refs;
        refs.hold(src, [](void *p) { tt::com_release_safe(static_cast<IMFMediaSource_ *>(p)); });
        IMFPresentationDescriptor_ *pd = nullptr;
        { tt::AppCall app; hr = src->CreatePresentationDescriptor(&pd); }
        if (hr < 0 || !pd || !tt_probe_com_iface(pd, 37, true)) {
            if (hr >= 0 && pd) tt::com_release_safe(pd);
            { tt::AppCall app; src->Shutdown(); }
            return hr < 0 ? hr : (pd ? E_INVALIDARG : E_FAIL);
        }
        refs.hold(pd, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationDescriptor_ *>(p)); });
        MediaItem *mi = new (std::nothrow) MediaItem(this, user_data);
        if (!mi) return E_OUTOFMEMORY;
        refs.hold(mi, [](void *p) { static_cast<MediaItem *>(p)->Release(); });
        if (!mi->init(url, obj, src, pd)) return E_OUTOFMEMORY;
        refs.give(mi);
        *out = mi;
        return S_OK;
    }

    void teardown_session(bool clear_item_and_effects)
    {
        auto *old_effects = clear_item_and_effects ? new (std::nothrow) std::vector<EffectEntry>() : nullptr;
        tt::UnwindUndo fx_u(old_effects, drain_effects_vec);
        tt::UnwindUndo item_u(nullptr, [](void *p) { if (p && !tt_unwind_ending) static_cast<MediaItem *>(p)->Release(); });
        tt::ComBoxPin<IMFMediaSession_> s;
        tt::ComBoxPin<IMFPresentationClock_> clk;
        tt::ComBoxPin<IMFVideoDisplayControl_> vdc;
        tt::ComBoxPin<IMFRateSupport_> rs;
        tt::ComBoxPin<IMFRateControl_> rc;
        tt::ComBoxPin<IMFAudioStreamVolume_> sv;
        tt::ComBoxPin<IMFSimpleAudioVolume_> v;
        MediaItem *old_item = nullptr;
        bool fx_oom = false;
        {
            tt::SysvScopedLock l(lock_);
            gen_++;
            s.set(session_.detach());
            clk.set(clock_.detach());
            v.set(vol_.detach());
            sv.set(stream_vol_.detach());
            rc.set(ratectl_.detach());
            rs.set(ratesup_.detach());
            vdc.set(vdc_.detach());
            topo_ready_ = false;
            session_started_ = false;
            session_paused_ = false;
            if (clear_item_and_effects) {
                old_item = current_item_;
                current_item_ = nullptr;
                if (old_item) item_u.held(old_item);
                if (old_effects) old_effects->swap(effects_);
                else fx_oom = !effects_.empty();
            }
        }
        v.reset();
        sv.reset();
        rc.reset();
        rs.reset();
        vdc.reset();
        clk.reset();
        if (s) { s.get()->Shutdown(); s.reset(); }
        if (old_item) {
            item_u.end();
            old_item->Release();
        }
        if (old_effects) {
            while (!old_effects->empty()) {
                tt::IUnknown *e = old_effects->back().effect;
                old_effects->pop_back();
                if (e) tt::com_release_safe(e);
            }
            fx_u.end();
            delete old_effects;
        } else {
            fx_u.end();
            if (fx_oom) {
                for (;;) {
                    tt::IUnknown *e = nullptr;
                    {
                        tt::SysvScopedLock l(lock_);
                        if (effects_.empty()) break;
                        e = effects_.back().effect;
                        effects_.pop_back();
                    }
                    if (e) tt::com_release_safe(e);
                }
            }
        }
    }

    void apply_audio_controls()
    {
        tt::ComBox<IMFSimpleAudioVolume_> v;
        tt::ComBox<IMFAudioStreamVolume_> sv;
        float vol = 1.0f, bal = 0.0f;
        BOOL mute = FALSE;
        {
            tt::SysvScopedLock l(lock_);
            v = vol_;
            sv = stream_vol_;
            vol = volume_;
            bal = balance_;
            mute = mute_;
        }
        if (v) {
            v.get()->SetMasterVolume(vol);
            v.get()->SetMute(mute);
        }
        if (sv) {
            UINT nch = 0;
            if (sv.get()->GetChannelCount(&nch) >= 0 && nch >= 2) {
                float left = bal > 0.0f ? (1.0f - bal) : 1.0f;
                float right = bal < 0.0f ? (1.0f + bal) : 1.0f;
                sv.get()->SetChannelVolume(0, left);
                sv.get()->SetChannelVolume(1, right);
            }
        }
    }

    void apply_rate_control()
    {
        tt::ComBox<IMFRateControl_> rc;
        float r = 1.0f;
        {
            tt::SysvScopedLock l(lock_);
            rc = ratectl_;
            r = rate_;
        }
        if (rc) rc.get()->SetRate(FALSE, r);
    }

    void apply_video_controls()
    {
        tt::ComBox<IMFVideoDisplayControl_> vdc;
        MFVideoNormalizedRect_ rc = { 0.0f, 0.0f, 1.0f, 1.0f };
        DWORD ar = 1, border = 0;
        {
            tt::SysvScopedLock l(lock_);
            vdc = vdc_;
            rc = src_rect_;
            ar = ar_mode_;
            border = border_color_;
        }
        if (vdc) {
            vdc.get()->SetVideoPosition(&rc, nullptr);
            vdc.get()->SetAspectRatioMode(ar);
            vdc.get()->SetBorderColor(border);
        }
    }

    HRESULT build_session_for_item(MediaItem *item)
    {
        tt::ComBox<IMFMediaSource_> src;
        tt::ComBox<IMFPresentationDescriptor_> pd;
        using SinkMap = std::unordered_map<DWORD, tt::ComBox<tt::IUnknown>>;
        SinkMap *custom_sinks = nullptr;
        bool sink_oom = false;
        LONGLONG stop_pos = 0;
        {
            tt::SysvScopedLock l(item->lock_);
            if (item->has_stop_) stop_pos = item->stop_pos_;
            src = item->source_;
            pd = item->pd_;
            if (src && pd && !item->stream_sinks_.empty()) {
                size_t n_sinks = item->stream_sinks_.size();
                size_t b_bytes = 0, n_bytes = 0, probe_bytes = 0;
                if (!tt::checked_mul(n_sinks > 16u ? n_sinks : (size_t)16u, (size_t)3u * sizeof(void *), &b_bytes) ||
                    !tt::checked_mul(n_sinks, sizeof(SinkMap::value_type) + (size_t)64u, &n_bytes) ||
                    !tt::checked_add(b_bytes, n_bytes, &probe_bytes) ||
                    !tt::try_alloc_probe(probe_bytes)) {
                    sink_oom = true;
                } else {
                    custom_sinks = new (std::nothrow) SinkMap();
                    if (!custom_sinks) {
                        sink_oom = true;
                    } else {
                        custom_sinks->reserve(n_sinks);
                        for (const auto &kv : item->stream_sinks_) (*custom_sinks)[kv.first] = kv.second;
                    }
                }
            }
        }
        tt::UnwindUndo custom_sinks_undo(custom_sinks, [](void *p) { if (p && !tt_unwind_ending) delete static_cast<SinkMap *>(p); });
        if (sink_oom) return E_OUTOFMEMORY;
        if (!src || !pd) return E_FAIL;
        HWND hwnd = nullptr;
        unsigned gen = 0;
        {
            tt::SysvScopedLock l(lock_);
            hwnd = hwnd_;
            gen = ++gen_;
        }

        tt::CallRefs refs;
        IMFTopology_ *topo = nullptr;
        HRESULT hr = MF_API("mf", "MFCreateTopology", HRESULT (WINAPI *)(IMFTopology_ **))(&topo);
        if (hr >= 0 && topo) refs.hold(topo);
        auto create_node = MF_API("mf", "MFCreateTopologyNode", HRESULT (WINAPI *)(DWORD, IMFTopologyNode_ **));
        DWORD n = 0;
        if (hr >= 0) { tt::AppCall app; pd.get()->GetStreamDescriptorCount(&n); }
        bool connected = false;
        bool got_audio = false, got_video = false;
        for (DWORD i = 0; hr >= 0 && i < n; i++) {
            BOOL sel = FALSE;
            IMFStreamDescriptor_ *sd = nullptr;
            HRESULT sdhr;
            { tt::AppCall app; sdhr = pd.get()->GetStreamDescriptorByIndex(i, &sel, &sd); }
            if (sdhr == (HRESULT)0xC00D36B3L /* MF_E_INVALIDINDEX */ || sdhr == E_INVALIDARG) break;
            if (sdhr < 0 || !sd) continue;
            refs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
            if (!sel || !tt_probe_com_iface(sd, 35, true)) { refs.undo(sd); continue; }
            GUID major = {};
            IMFMediaTypeHandler_ *th = nullptr;
            HRESULT thhr;
            { tt::AppCall app; thhr = sd->GetMediaTypeHandler(&th); }
            if (thhr >= 0 && th) {
                refs.hold(th, [](void *p) { tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
                if (tt_probe_com_iface(th, 9, true)) { tt::AppCall app; th->GetMajorType(&major); }
                refs.undo(th);
            }
            tt::IUnknown *sink_obj = nullptr;
            auto sit = custom_sinks ? custom_sinks->find(i) : SinkMap::iterator{};
            if (custom_sinks && sit != custom_sinks->end() && sit->second) {
                IMFMediaSink_ *ms = nullptr;
                HRESULT qhr = with_sg(IID_IMFMediaSink, [&](const GUID &g) { tt::AppCall app; return sit->second.get()->QueryInterface(g, (void **)&ms); });
                if (qhr >= 0 && ms) {
                    refs.hold(ms, [](void *p) { tt::com_release_safe(static_cast<IMFMediaSink_ *>(p)); });
                    if (tt_probe_com_iface(ms, 8, true)) {
                        IMFStreamSink_ *ss = nullptr;
                        HRESULT shr;
                        { tt::AppCall app; shr = ms->GetStreamSinkByIndex(0, &ss); }
                        if (shr >= 0 && ss) sink_obj = ss;
                    }
                    refs.undo(ms);
                }
                if (!sink_obj) sink_obj = sit->second.export_ref();
            } else if (guid_eq(major, MFMediaType_Audio) && !got_audio) {
                IMFActivate_ *act = nullptr;
                if (MF_API("mf", "MFCreateAudioRendererActivate", HRESULT (WINAPI *)(IMFActivate_ **))(&act) >= 0 && act) {
                    sink_obj = act;
                    got_audio = true;
                }
            } else if (guid_eq(major, MFMediaType_Video) && !got_video) {
                IMFActivate_ *act = nullptr;
                if (MF_API("mf", "MFCreateVideoRendererActivate", HRESULT (WINAPI *)(HWND, IMFActivate_ **))(hwnd, &act) >= 0 && act) {
                    sink_obj = act;
                    got_video = true;
                }
            }
            if (!sink_obj) { refs.undo(sd); continue; }
            refs.hold(sink_obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            IMFTopologyNode_ *sn = nullptr, *on = nullptr;
            if (create_node(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn) >= 0 &&
                create_node(MF_TOPOLOGY_OUTPUT_NODE, &on) >= 0) {
                sn->SetUnknown(MF_TOPONODE_SOURCE, src.get());
                sn->SetUnknown(MF_TOPONODE_PRESENTATION_DESCRIPTOR, pd.get());
                sn->SetUnknown(MF_TOPONODE_STREAM_DESCRIPTOR, sd);
                if (stop_pos > 0) sn->SetUINT64(MF_TOPONODE_MEDIASTOP, (UINT64)stop_pos);
                on->SetObject(sink_obj);
                topo->AddNode(sn);
                topo->AddNode(on);
                sn->ConnectOutput(0, on, 0);
                connected = true;
            }
            if (sn) sn->Release();
            if (on) on->Release();
            refs.undo(sink_obj);
            refs.undo(sd);
        }
        custom_sinks_undo.end();
        delete custom_sinks;
        custom_sinks = nullptr;

        IMFMediaSession_ *s = nullptr;
        IMFPresentationClock_ *pc = nullptr;
        if (hr >= 0 && !connected) hr = MF_E_TOPO_UNSUPPORTED;
        if (hr >= 0) hr = MF_API("mf", "MFCreateMediaSession", HRESULT (WINAPI *)(IMFAttributes_ *, IMFMediaSession_ **))(nullptr, &s);
        if (hr >= 0 && s) {
            refs.hold(s, [](void *p) {
                auto *ms = static_cast<IMFMediaSession_ *>(p);
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rel_u(ms, [](void *q) {
                        if (q && !tt_unwind_ending) tt::com_release_safe(static_cast<IMFMediaSession_ *>(q));
                    });
                    ms->Shutdown();
                    rel_u.end();
                    tt::com_release_safe(ms);
                }
            });
            SessionCallback *scb = new (std::nothrow) SessionCallback(this, s, gen);
            if (!scb) hr = E_OUTOFMEMORY;
            else { hr = s->BeginGetEvent(scb, nullptr); scb->Release(); }
        }
        if (hr >= 0 && s) hr = s->SetTopology(0, topo);
        if (hr >= 0 && s) {
            IMFClock_ *clk = nullptr;
            if (s->GetClock(&clk) >= 0 && clk) {
                refs.hold(clk, [](void *p) { tt::com_release_safe(static_cast<IMFClock_ *>(p)); });
                if (tt_probe_com_iface(clk, 3, true)) {
                    HRESULT qhr = with_sg(IID_IMFPresentationClock, [&](const GUID &g) { tt::AppCall app; return clk->QueryInterface(g, (void **)&pc); });
                    if (qhr >= 0 && pc)
                        refs.hold(pc, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationClock_ *>(p)); });
                    else
                        pc = nullptr;
                }
                refs.undo(clk);
            }
        }
        if (topo) refs.undo(topo);
        pd.reset();
        src.reset();
        if (hr < 0) return hr;
        tt::ComBox<IMFMediaSession_> s_ref, old_s;
        tt::ComBox<IMFPresentationClock_> pc_ref, old_pc;
        if (!tt::ComBox<IMFMediaSession_>::retain(s, s_ref)) return E_OUTOFMEMORY;
        tt::ComBoxPin<IMFMediaSession_> s_pin(std::move(s_ref));
        if (s) { refs.give(s); tt::com_release_safe(s); }
        if (pc) {
            if (!tt::ComBox<IMFPresentationClock_>::adopt(pc, pc_ref)) {
                refs.give(pc); /* adopt already released pc on OOM */
                if (s_pin) s_pin.get()->Shutdown();
                return E_OUTOFMEMORY;
            }
            refs.give(pc);
        }
        tt::ComBoxPin<IMFPresentationClock_> pc_pin(std::move(pc_ref));
        bool shut = false;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_ || gen != gen_) {
                shut = true;
            } else {
                old_s.swap(session_);
                session_ = s_pin.take();
                old_pc.swap(clock_);
                clock_ = pc_pin.take();
                topo_ready_ = false;
                session_started_ = false;
                session_paused_ = false;
            }
        }
        if (shut) {
            pc_pin.reset();
            if (s_pin) s_pin.get()->Shutdown();
            return MF_E_SHUTDOWN;
        }
        tt::ComBoxPin<IMFMediaSession_> old_s_pin(std::move(old_s));
        tt::ComBoxPin<IMFPresentationClock_> old_pc_pin(std::move(old_pc));
        old_pc_pin.reset();
        if (old_s_pin) { old_s_pin.get()->Shutdown(); old_s_pin.reset(); }
        return S_OK;
    }

    void do_set_item(MediaItem *item, bool auto_play)
    {
        teardown_session(false);
        MediaItem *old_item = nullptr;
        LONGLONG start_pos = 0;
        {
            tt::SysvScopedLock l(item->lock_);
            if (item->has_start_) start_pos = item->start_pos_;
        }
        {
            tt::SysvScopedLock l(lock_);
            if (pending_set_count_ > 0) pending_set_count_--;
            if (shutdown_) return;
            old_item = current_item_;
            current_item_ = item;
            current_item_->grab_ref();
            pos_ = start_pos;
            state_ = MFP_MEDIAPLAYER_STATE_STOPPED_;
        }
        if (old_item) old_item->Release();

        HRESULT hr = build_session_for_item(item);
        if (hr < 0) {
            /* Roll back current_item_ & state_ on session build failure (L2). */
            MediaItem *drop = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                if (current_item_ == item) {
                    drop = current_item_;
                    current_item_ = nullptr;
                    pos_ = 0;
                    if (!shutdown_) state_ = MFP_MEDIAPLAYER_STATE_EMPTY_;
                }
            }
            if (drop) drop->Release();
        }
        MFP_MEDIAITEM_SET_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_MEDIAITEM_SET_;
        ev.header.hrEvent = hr;
        ev.pMediaItem = item;
        fire_event(ev, item);

        if (hr >= 0 && auto_play) {
            do_play();
        }
    }

    void do_clear_item()
    {
        tt::CallRefs refs;
        MediaItem *old_item = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            old_item = current_item_;
            if (old_item) old_item->grab_ref();
        }
        if (old_item) refs.hold(old_item);
        teardown_session(false);
        MediaItem *drop = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            drop = current_item_;
            current_item_ = nullptr;
            pos_ = 0;
            if (!shutdown_) state_ = MFP_MEDIAPLAYER_STATE_EMPTY_;
        }
        if (drop) { refs.hold(drop); refs.undo(drop); }
        MFP_MEDIAITEM_CLEARED_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_MEDIAITEM_CLEARED_;
        ev.header.hrEvent = S_OK;
        ev.pMediaItem = old_item;
        fire_event(ev, old_item);
    }

    void do_play()
    {
        tt::CallRefs refs;
        tt::ComBox<IMFMediaSession_> s;
        MediaItem *item = nullptr;
        PROPVARIANT pv = {};
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->grab_ref();
            s = session_;
            if (!session_paused_) {
                pv.vt = VT_I8;
                pv.hVal = pos_;
            }
            state_ = MFP_MEDIAPLAYER_STATE_PLAYING_;
            session_started_ = true;
            session_paused_ = false;
        }
        refs.hold(item);
        auto *sbox = s.detach();
        if (sbox) refs.hold(sbox, [](void *p) { static_cast<tt::ComBoxNode<IMFMediaSession_> *>(p)->release(); });
        HRESULT hr = S_OK;
        if (sbox) {
            hr = sbox->ptr->Start(&GUID_NULL_, &pv);
            refs.undo(sbox);
        }
        MFP_PLAY_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_PLAY_;
        ev.header.hrEvent = hr;
        ev.pMediaItem = item;
        fire_event(ev, item);
    }

    void do_pause()
    {
        tt::CallRefs refs;
        tt::ComBox<IMFMediaSession_> s;
        tt::ComBox<IMFPresentationClock_> clk;
        MediaItem *item = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->grab_ref();
            s = session_;
            clk = clock_;
            state_ = MFP_MEDIAPLAYER_STATE_PAUSED_;
            session_paused_ = true;
        }
        refs.hold(item);
        auto *sbox = s.detach();
        if (sbox) refs.hold(sbox, [](void *p) { static_cast<tt::ComBoxNode<IMFMediaSession_> *>(p)->release(); });
        auto *cbox = clk.detach();
        if (cbox) refs.hold(cbox, [](void *p) { static_cast<tt::ComBoxNode<IMFPresentationClock_> *>(p)->release(); });
        LONGLONG cur = 0;
        if (cbox) {
            if (cbox->ptr->GetTime(&cur) >= 0) {
                tt::SysvScopedLock l(lock_);
                pos_ = cur;
            }
            refs.undo(cbox);
        }
        HRESULT hr = S_OK;
        if (sbox) {
            hr = sbox->ptr->Pause();
            refs.undo(sbox);
        }
        MFP_PAUSE_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_PAUSE_;
        ev.header.hrEvent = hr;
        ev.pMediaItem = item;
        fire_event(ev, item);
    }

    void do_stop()
    {
        tt::CallRefs refs;
        tt::ComBox<IMFMediaSession_> s;
        MediaItem *item = nullptr;
        LONGLONG start_pos = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->grab_ref();
            s = session_;
        }
        refs.hold(item);
        auto *sbox = s.detach();
        if (sbox) refs.hold(sbox, [](void *p) { static_cast<tt::ComBoxNode<IMFMediaSession_> *>(p)->release(); });
        {
            tt::SysvScopedLock l(item->lock_);
            if (item->has_start_) start_pos = item->start_pos_;
        }
        {
            tt::SysvScopedLock l(lock_);
            if (!shutdown_) {
                state_ = MFP_MEDIAPLAYER_STATE_STOPPED_;
                pos_ = start_pos;
                session_started_ = false;
                session_paused_ = false;
            }
        }
        HRESULT hr = S_OK;
        if (sbox) {
            hr = sbox->ptr->Stop();
            refs.undo(sbox);
        }
        MFP_STOP_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_STOP_;
        ev.header.hrEvent = hr;
        ev.pMediaItem = item;
        fire_event(ev, item);
    }

    void do_seek(LONGLONG target)
    {
        tt::CallRefs refs;
        tt::ComBox<IMFMediaSession_> s;
        MediaItem *item = nullptr;
        bool playing = false;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->grab_ref();
            pos_ = target;
            playing = (state_ == MFP_MEDIAPLAYER_STATE_PLAYING_);
            s = session_;
            if (!playing) session_paused_ = false;   /* next Play() starts at new pos_ */
        }
        refs.hold(item);
        auto *sbox = s.detach();
        if (sbox) refs.hold(sbox, [](void *p) { static_cast<tt::ComBoxNode<IMFMediaSession_> *>(p)->release(); });
        HRESULT hr = S_OK;
        if (sbox && playing) {
            PROPVARIANT pv = {};
            pv.vt = VT_I8;
            pv.hVal = target;
            hr = sbox->ptr->Start(&GUID_NULL_, &pv);
        }
        if (sbox) refs.undo(sbox);
        MFP_POSITION_SET_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_POSITION_SET_;
        ev.header.hrEvent = hr;
        ev.pMediaItem = item;
        fire_event(ev, item);
    }

    void do_rate(float r)
    {
        tt::CallRefs refs;
        MediaItem *item = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return;
            item = current_item_;
            if (item) {
                rate_ = r;
                item->grab_ref();
            }
        }
        if (item) refs.hold(item);
        if (item) apply_rate_control();
        MFP_RATE_SET_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_RATE_SET_;
        ev.header.hrEvent = S_OK;
        ev.pMediaItem = item;
        ev.flRate = r;
        fire_event(ev, item);
    }

    void do_frame_step()
    {
        tt::CallRefs refs;
        MediaItem *item = nullptr;
        tt::ComBox<IMFMediaSession_> s;
        bool was_playing = false;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->grab_ref();
            was_playing = (state_ == MFP_MEDIAPLAYER_STATE_PLAYING_);
            state_ = MFP_MEDIAPLAYER_STATE_PAUSED_;
            session_paused_ = true;
            s = session_;
        }
        refs.hold(item);
        auto *sbox = s.detach();
        if (sbox) refs.hold(sbox, [](void *p) { static_cast<tt::ComBoxNode<IMFMediaSession_> *>(p)->release(); });
        if (sbox && was_playing) sbox->ptr->Pause();
        if (sbox) refs.undo(sbox);
        MFP_FRAME_STEP_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_FRAME_STEP_;
        ev.header.hrEvent = S_OK;
        ev.pMediaItem = item;
        fire_event(ev, item);
    }

    void do_session_event(IMFMediaEvent_ *ev)
    {
        MediaEventType type = 0;
        HRESULT status = S_OK;
        ev->GetType(&type);
        ev->GetStatus(&status);
        if (status < 0 && type != MESessionClosed) {
            MFP_ERROR_EVENT_ err = {};
            err.header.eEventType = MFP_EVENT_TYPE_ERROR_;
            err.header.hrEvent = status;
            fire_event(err);
            return;
        }
        switch (type) {
        case MESessionTopologyStatus: {
            UINT st = 0;
            ev->GetUINT32(MF_EVENT_TOPOLOGY_STATUS, &st);
            if (st != MF_TOPOSTATUS_READY) break;
            tt::ComBox<IMFMediaSession_> s;
            {
                tt::SysvScopedLock l(lock_);
                s = session_;
            }
            if (!s) break;
            auto get_svc = MF_API("mf", "MFGetService", HRESULT (WINAPI *)(tt::IUnknown *, const GUID &, const GUID &, void **));
            IMFSimpleAudioVolume_ *v = nullptr;
            IMFAudioStreamVolume_ *sv = nullptr;
            IMFRateControl_ *rc = nullptr;
            IMFRateSupport_ *rs = nullptr;
            IMFVideoDisplayControl_ *vdc = nullptr;
            get_svc(s.get(), MR_POLICY_VOLUME_SERVICE, IID_IMFSimpleAudioVolume, (void **)&v);
            get_svc(s.get(), MR_STREAM_VOLUME_SERVICE, IID_IMFAudioStreamVolume, (void **)&sv);
            get_svc(s.get(), MF_RATE_CONTROL_SERVICE, IID_IMFRateControl, (void **)&rc);
            get_svc(s.get(), MF_RATE_CONTROL_SERVICE, IID_IMFRateSupport, (void **)&rs);
            get_svc(s.get(), MR_VIDEO_RENDER_SERVICE, IID_IMFVideoDisplayControl, (void **)&vdc);
            s.reset();
            tt::ComBox<IMFSimpleAudioVolume_> v_ref, ov;
            tt::ComBox<IMFAudioStreamVolume_> sv_ref, osv;
            tt::ComBox<IMFRateControl_> rc_ref, orc;
            tt::ComBox<IMFRateSupport_> rs_ref, ors;
            tt::ComBox<IMFVideoDisplayControl_> vdc_ref, ovdc;
            tt::ComBox<IMFSimpleAudioVolume_>::adopt(v, v_ref);
            tt::ComBox<IMFAudioStreamVolume_>::adopt(sv, sv_ref);
            tt::ComBox<IMFRateControl_>::adopt(rc, rc_ref);
            tt::ComBox<IMFRateSupport_>::adopt(rs, rs_ref);
            tt::ComBox<IMFVideoDisplayControl_>::adopt(vdc, vdc_ref);
            {
                tt::SysvScopedLock l(lock_);
                if (!shutdown_) {
                    ov.swap(vol_); vol_.swap(v_ref);
                    osv.swap(stream_vol_); stream_vol_.swap(sv_ref);
                    orc.swap(ratectl_); ratectl_.swap(rc_ref);
                    ors.swap(ratesup_); ratesup_.swap(rs_ref);
                    ovdc.swap(vdc_); vdc_.swap(vdc_ref);
                    topo_ready_ = true;
                }
            }
            v_ref.reset(); sv_ref.reset(); rc_ref.reset(); rs_ref.reset(); vdc_ref.reset();
            ov.reset(); osv.reset(); orc.reset(); ors.reset(); ovdc.reset();
            apply_audio_controls();
            apply_rate_control();
            apply_video_controls();
            break;
        }
        case MESessionEnded: {
            tt::CallRefs refs;
            MediaItem *item = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                if (shutdown_) break;
                state_ = MFP_MEDIAPLAYER_STATE_STOPPED_;
                pos_ = 0;
                session_started_ = false;
                session_paused_ = false;
                item = current_item_;
                if (item) item->grab_ref();
            }
            if (item) refs.hold(item);
            MFP_PLAYBACK_ENDED_EVENT_ end_ev = {};
            end_ev.header.eEventType = MFP_EVENT_TYPE_PLAYBACK_ENDED_;
            end_ev.header.hrEvent = S_OK;
            end_ev.pMediaItem = item;
            fire_event(end_ev, item);
            break;
        }
        default:
            break;
        }
    }

    void handle_cmd(Cmd &c, tt::CallRefs &crefs)
    {
        switch (c.kind) {
        case C_CREATE_URL:
        case C_CREATE_OBJ: {
            MediaItem *item = nullptr;
            HRESULT hr = create_item_sync(c.kind == C_CREATE_URL ? (const WCHAR *)c.url.c_str() : nullptr,
                                          c.kind == C_CREATE_OBJ ? c.obj : nullptr, c.user_data, &item);
            if (item) crefs.hold(item);
            if (c.obj) { crefs.undo(c.obj); c.obj = nullptr; }
            MFP_MEDIAITEM_CREATED_EVENT_ ev = {};
            ev.header.eEventType = MFP_EVENT_TYPE_MEDIAITEM_CREATED_;
            ev.header.hrEvent = hr;
            ev.pMediaItem = item;
            ev.dwUserData = c.user_data;
            fire_event(ev, item);
            if (item) crefs.undo(item);
            break;
        }
        case C_SET_ITEM:
            if (c.item) do_set_item(c.item, c.auto_play);
            break;
        case C_CLEAR_ITEM:
            do_clear_item();
            break;
        case C_PLAY:
            do_play();
            break;
        case C_PAUSE:
            do_pause();
            break;
        case C_STOP:
            do_stop();
            break;
        case C_SEEK:
            do_seek(c.pos);
            break;
        case C_RATE:
            do_rate(c.rate);
            break;
        case C_FRAME_STEP:
            do_frame_step();
            break;
        case C_VOLUME:
            apply_audio_controls();
            break;
        case C_VIDEO_CFG:
            apply_video_controls();
            break;
        case C_SESSION_EVENT:
            if (c.ev) do_session_event(c.ev);
            break;
        case C_SHUTDOWN:
            break;
        }
    }

    IPropertyStore_mfp *ensure_props()
    {
        tt::ComBox<IPropertyStore_mfp> snap;
        {
            tt::SysvScopedLock l(lock_);
            snap = props_;
        }
        if (snap) return snap.export_ref();
        using ps_create_t = HRESULT (WINAPI *)(const GUID *, void **);
        auto create_ps = MF_API("propsys", "PSCreateMemoryPropertyStore", ps_create_t);
        if (!create_ps) return nullptr;
        IPropertyStore_mfp *ps = nullptr;
        if (create_ps(&IID_IPropertyStore_mf, (void **)&ps) < 0 || !ps) return nullptr;
        tt::ComBox<IPropertyStore_mfp> made;
        if (!tt::ComBox<IPropertyStore_mfp>::adopt(ps, made)) return nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!props_) props_.swap(made);
            snap = props_;
        }
        return snap.export_ref();
    }

    /* ---- IUnknown ---- */
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (guid_eq(g, IID_IUnknown) || guid_eq(g, IID_IMFPMediaPlayer))
            return tt::com_publish(out, static_cast<IMFPMediaPlayer_ *>(this), this);
        if (guid_eq(g, IID_IPropertyStore_mf))
            return tt::com_publish(out, static_cast<IPropertyStore_mfp *>(&prop_store_), this);
        return E_NOINTERFACE;
    }
    void release_last()
    {
        tt::UnwindUndo u(this, [](void *p) { if (p && !tt_unwind_ending) static_cast<MediaPlayer *>(p)->unref(); });
        Shutdown();
        u.end();
        unref();
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        ULONG r = (ULONG)__atomic_sub_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(release_last());
        return r;
    }

    /* ---- IMFPMediaPlayer ---- */
    HRESULT WINAPI Play() override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        Cmd c; c.kind = C_PLAY;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        Cmd c; c.kind = C_PAUSE;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI Stop() override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        Cmd c; c.kind = C_STOP;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI FrameStep() override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        Cmd c; c.kind = C_FRAME_STEP;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetPosition(const GUID *guidPositionType, const PROPVARIANT *pvPositionValue) override
    {
        if (!guidPositionType || !pvPositionValue) return E_POINTER;
        GUID pos_type{};
        if (!tt_probe_read_guid(guidPositionType, &pos_type)) return E_POINTER;
        if (!guid_eq(pos_type, GUID_NULL_)) {
            tt::SysvScopedLock l(lock_);
            return shutdown_ ? MF_E_SHUTDOWN : E_INVALIDARG;
        }
        PROPVARIANT pv{};
        if (!tt_peek_copy(&pv, pvPositionValue, sizeof pv)) return E_POINTER;
        LONGLONG target = 0;
        if (pv.vt == VT_I8) {
            if (pv.hVal < 0) return E_INVALIDARG;
            target = pv.hVal;
        } else if (pv.vt == VT_UI8) {
            if (pv.uhVal > (ULONGLONG)INT64_MAX) return E_INVALIDARG;
            target = (LONGLONG)pv.uhVal;
        } else {
            return E_INVALIDARG;
        }
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        Cmd c; c.kind = C_SEEK; c.pos = target;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetPosition(const GUID *guidPositionType, PROPVARIANT *pvPositionValue) override
    {
        if (!guidPositionType || !pvPositionValue) return E_POINTER;
        GUID pos_type{};
        if (!tt_probe_read_guid(guidPositionType, &pos_type)) return E_POINTER;
        tt::ComBox<IMFPresentationClock_> clk;
        LONGLONG pos = 0;
        bool playing = false;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!guid_eq(pos_type, GUID_NULL_)) return E_INVALIDARG;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            pos = pos_;
            playing = (state_ == MFP_MEDIAPLAYER_STATE_PLAYING_);
            if (playing && clock_) clk = clock_;
        }
        if (clk) {
            LONGLONG t = 0;
            if (clk.get()->GetTime(&t) >= 0 && t >= 0) pos = t;
        }
        PROPVARIANT pv{};
        pv.vt = VT_I8;
        pv.hVal = pos;
        return tt_poke_copy(pvPositionValue, &pv, sizeof pv) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetDuration(const GUID *guidPositionType, PROPVARIANT *pvDurationValue) override
    {
        if (!guidPositionType || !pvDurationValue) return E_POINTER;
        GUID pos_type{};
        if (!tt_probe_read_guid(guidPositionType, &pos_type)) return E_POINTER;
        MediaItem *item = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!guid_eq(pos_type, GUID_NULL_)) return E_INVALIDARG;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            item = current_item_;
            item->grab_ref();
        }
        HRESULT hr = item->GetDuration(&pos_type, pvDurationValue);
        item->Release();
        return hr;
    }
    HRESULT WINAPI SetRate(float flRate) override
    {
        tt::ComBox<IMFRateSupport_> rs;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            rs = ratesup_;
        }
        if (std::isnan(flRate) || std::isinf(flRate) || flRate == 0.0f) return MF_E_OUT_OF_RANGE;
        if (rs) {
            int dir = (flRate < 0.0f) ? 1 /* MFRATE_REVERSE */ : 0 /* MFRATE_FORWARD */;
            float slow = 0.0f, fast = (flRate < 0.0f) ? -8.0f : 8.0f;
            HRESULT rhr = rs.get()->GetSlowestRate(dir, FALSE, &slow);
            if (rhr >= 0) rhr = rs.get()->GetFastestRate(dir, FALSE, &fast);
            if (rhr >= 0) {
                float lo = slow < fast ? slow : fast;
                float hi = slow > fast ? slow : fast;
                if (flRate < lo || flRate > hi) return MF_E_UNSUPPORTED_RATE;
            } else if (flRate < 0.0f) {
                return MF_E_UNSUPPORTED_RATE;
            }
        }
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        if (current_item_) rate_ = flRate;
        Cmd c; c.kind = C_RATE; c.rate = flRate;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetRate(float *pflRate) override
    {
        if (!pflRate) return E_POINTER;
        float r = 1.0f;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            r = rate_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pflRate), __builtin_bit_cast(uint32_t, r)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetSupportedRates(BOOL fForwardDirection, float *pflSlowestRate, float *pflFastestRate) override
    {
        if (!pflSlowestRate && !pflFastestRate) return E_POINTER;
        if (pflSlowestRate && !tt_mem_writable(pflSlowestRate, sizeof *pflSlowestRate)) return E_POINTER;
        if (pflFastestRate && !tt_mem_writable(pflFastestRate, sizeof *pflFastestRate)) return E_POINTER;
        tt::ComBox<IMFRateSupport_> rs;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            rs = ratesup_;
        }
        if (rs) {
            int dir = fForwardDirection ? 0 : 1;
            float slow = 0.0f, fast = 0.0f;
            HRESULT hr = S_OK;
            if (pflSlowestRate) hr = rs.get()->GetSlowestRate(dir, FALSE, &slow);
            if (hr >= 0 && pflFastestRate) hr = rs.get()->GetFastestRate(dir, FALSE, &fast);
            if (hr >= 0) {
                if (pflSlowestRate && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pflSlowestRate), __builtin_bit_cast(uint32_t, slow))) return E_POINTER;
                if (pflFastestRate && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pflFastestRate), __builtin_bit_cast(uint32_t, fast))) return E_POINTER;
                return S_OK;
            }
            if (hr != MF_E_REVERSE_UNSUPPORTED_) return hr;
        }
        if (!fForwardDirection) return MF_E_UNSUPPORTED_RATE;
        if (pflSlowestRate && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pflSlowestRate), 0u)) return E_POINTER;
        if (pflFastestRate && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pflFastestRate), __builtin_bit_cast(uint32_t, 8.0f))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetState(DWORD *peState) override
    {
        if (!peState) return E_POINTER;
        DWORD st = 0;
        {
            tt::ScopedLock l(lock_);
            st = shutdown_ ? MFP_MEDIAPLAYER_STATE_SHUTDOWN_ : state_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(peState), st) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CreateMediaItemFromURL(const WCHAR *pwszURL, BOOL fSync, DWORD_PTR dwUserData, IMFPMediaItem_ **ppMediaItem) override
    {
        if (ppMediaItem && !tt::com_clear(ppMediaItem)) return E_POINTER;
        if (!pwszURL) return E_POINTER;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!fSync && !callback_) return MF_E_INVALIDREQUEST;
        }
        if (fSync && !ppMediaItem) return E_POINTER;
        if (!fSync && ppMediaItem) return E_INVALIDARG;
        std::u16string url_s;
        bool oom = false;
        if (!tt_peek_guest_wstr(pwszURL, url_s, false, &oom))
            return oom ? E_OUTOFMEMORY : E_POINTER;
        if (fSync) {
            MediaItem *item = nullptr;
            HRESULT hr = create_item_sync((const WCHAR *)url_s.c_str(), nullptr, dwUserData, &item);
            if (hr >= 0) return tt::com_publish_owned(ppMediaItem, static_cast<IMFPMediaItem_ *>(item), item);
            return hr;
        }
        Cmd c;
        c.kind = C_CREATE_URL;
        c.url = std::move(url_s);
        c.user_data = dwUserData;
        return queue_cmd(std::move(c));
    }
    HRESULT WINAPI CreateMediaItemFromObject(tt::IUnknown *pIUnknownObj, BOOL fSync, DWORD_PTR dwUserData, IMFPMediaItem_ **ppMediaItem) override
    {
        if (ppMediaItem && !tt::com_clear(ppMediaItem)) return E_POINTER;
        if (!pIUnknownObj) return E_POINTER;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!fSync && !callback_) return MF_E_INVALIDREQUEST;
        }
        if (fSync && !ppMediaItem) return E_POINTER;
        if (!fSync && ppMediaItem) return E_INVALIDARG;
        if (!tt_probe_com_iface(pIUnknownObj, 3, true)) return E_INVALIDARG;
        if (fSync) {
            MediaItem *item = nullptr;
            HRESULT hr = create_item_sync(nullptr, pIUnknownObj, dwUserData, &item);
            if (hr >= 0) return tt::com_publish_owned(ppMediaItem, static_cast<IMFPMediaItem_ *>(item), item);
            return hr;
        }
        Cmd c;
        c.kind = C_CREATE_OBJ;
        c.obj = pIUnknownObj;
        { tt::AppCall app; c.obj->AddRef(); }
        c.user_data = dwUserData;
        return queue_cmd(std::move(c));
    }
    HRESULT WINAPI SetMediaItem(IMFPMediaItem_ *pIMFPMediaItem) override
    {
        if (!pIMFPMediaItem) return E_POINTER;
        MediaItem *item = MediaItem::unwrap(pIMFPMediaItem);
        if (!item) return E_INVALIDARG;
        if (item->player_ != this) { item->Release(); return E_INVALIDARG; }
        HRESULT hr = MF_E_SHUTDOWN;
        {
            tt::SysvScopedLock l(lock_);
            if (!shutdown_) {
                if (!tt::try_deque_push_ok(cmds_)) {
                    hr = E_OUTOFMEMORY;
                } else {
                    pending_set_count_++;
                    Cmd c;
                    c.kind = C_SET_ITEM;
                    c.item = item;
                    cmds_.push_back(std::move(c));
                    pthread_cond_broadcast(&cond_);
                    hr = S_OK;
                }
            }
        }
        if (hr < 0) { item->Release(); return hr; }
        return S_OK;
    }
    HRESULT WINAPI ClearMediaItem() override
    {
        Cmd c; c.kind = C_CLEAR_ITEM;
        return queue_cmd(std::move(c));
    }
    HRESULT WINAPI GetMediaItem(IMFPMediaItem_ **ppIMFPMediaItem) override
    {
        if (!tt::com_clear(ppIMFPMediaItem)) return E_POINTER;
        MediaItem *item = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!current_item_) return MF_E_NOT_FOUND;
            item = current_item_;
            item->grab_ref();
        }
        return tt::com_publish_owned(ppIMFPMediaItem, static_cast<IMFPMediaItem_ *>(item), item);
    }
    HRESULT WINAPI TT_NOSP GetVolume(float *pflVolume) override
    {
        if (!pflVolume) return E_POINTER;
        float v = 1.0f;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            v = volume_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pflVolume), __builtin_bit_cast(uint32_t, v)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetVolume(float flVolume) override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (std::isnan(flVolume) || flVolume < 0.0f || flVolume > 1.0f) return E_INVALIDARG;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        volume_ = flVolume;
        Cmd c; c.kind = C_VOLUME;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetBalance(float *pflBalance) override
    {
        if (!pflBalance) return E_POINTER;
        float b = 0.0f;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            b = balance_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pflBalance), __builtin_bit_cast(uint32_t, b)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetBalance(float flBalance) override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (std::isnan(flBalance) || flBalance < -1.0f || flBalance > 1.0f) return E_INVALIDARG;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        balance_ = flBalance;
        Cmd c; c.kind = C_VOLUME;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetMute(BOOL *pfMute) override
    {
        if (!pfMute) return E_POINTER;
        BOOL m = FALSE;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            m = mute_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfMute), (uint32_t)m) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetMute(BOOL fMute) override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        mute_ = fMute ? TRUE : FALSE;
        Cmd c; c.kind = C_VOLUME;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetNativeVideoSize(SIZE *pszVideo, SIZE *pszARVideo) override
    {
        if (!pszVideo && !pszARVideo) return E_POINTER;
        if ((pszVideo && !tt_mem_writable(pszVideo, sizeof(*pszVideo))) ||
            (pszARVideo && !tt_mem_writable(pszARVideo, sizeof(*pszARVideo)))) return E_POINTER;
        tt::ComBox<IMFVideoDisplayControl_> vdc;
        MediaItem *item = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            vdc = vdc_;
            item = current_item_; item->grab_ref();
        }
        tt::CallRefs refs;
        refs.hold(item);
        if (vdc) {
            SIZE sz = {}, ar = {};
            HRESULT hr = vdc.get()->GetNativeVideoSize(pszVideo ? &sz : nullptr, pszARVideo ? &ar : nullptr);
            vdc.reset();
            if (hr >= 0) {
                if (pszVideo && !tt_poke_copy(pszVideo, &sz, sizeof sz)) return E_POINTER;
                if (pszARVideo && !tt_poke_copy(pszARVideo, &ar, sizeof ar)) return E_POINTER;
                return hr;
            }
        }
        UINT w = 0, h = 0, pn = 1, pd = 1;
        {
            tt::ScopedLock l(item->lock_);
            w = item->vw_; h = item->vh_; pn = item->par_n_; pd = item->par_d_;
        }
        if (!w || !h) return MF_E_NOT_FOUND;
        if (pszVideo) {
            SIZE sz = { (LONG)w, (LONG)h };
            if (!tt_poke_copy(pszVideo, &sz, sizeof sz)) return E_POINTER;
        }
        if (pszARVideo) {
            SIZE ar = { (LONG)((uint64_t)w * pn / (pd ? pd : 1)), (LONG)h };
            if (!tt_poke_copy(pszARVideo, &ar, sizeof ar)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetIdealVideoSize(SIZE *pszMin, SIZE *pszMax) override
    {
        if (!pszMin && !pszMax) return E_POINTER;
        if ((pszMin && !tt_mem_writable(pszMin, sizeof(*pszMin))) ||
            (pszMax && !tt_mem_writable(pszMax, sizeof(*pszMax)))) return E_POINTER;
        tt::ComBox<IMFVideoDisplayControl_> vdc;
        MediaItem *item = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            vdc = vdc_;
            item = current_item_; item->grab_ref();
        }
        if (vdc) {
            tt::CallRefs refs;
            refs.hold(item);
            SIZE mn = {}, mx = {};
            HRESULT hr = vdc.get()->GetIdealVideoSize(pszMin ? &mn : nullptr, pszMax ? &mx : nullptr);
            vdc.reset();
            if (hr < 0) return hr;
            if (pszMin && !tt_poke_copy(pszMin, &mn, sizeof mn)) return E_POINTER;
            if (pszMax && !tt_poke_copy(pszMax, &mx, sizeof mx)) return E_POINTER;
            return hr;
        }
        UINT w = 0, h = 0;
        {
            tt::ScopedLock l(item->lock_);
            w = item->vw_; h = item->vh_;
        }
        item->Release();
        if (!w || !h) return MF_E_NOT_FOUND;
        if (pszMax) {
            SIZE mx = { (LONG)w, (LONG)h };
            if (!tt_poke_copy(pszMax, &mx, sizeof mx)) return E_POINTER;
        }
        if (pszMin) {
            SIZE mn = { 1, 1 };
            if (!tt_poke_copy(pszMin, &mn, sizeof mn)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetVideoSourceRect(const MFVideoNormalizedRect_ *pnrcSource) override
    {
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!hwnd_) return (HRESULT)0x80070578; /* HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE) */
            if (!current_item_) return MF_E_INVALIDREQUEST;
        }
        if (!pnrcSource) return E_POINTER;
        MFVideoNormalizedRect_ rc{};
        if (!tt_peek_copy(&rc, pnrcSource, sizeof rc)) return E_POINTER;
        if (std::isnan(rc.left) || std::isnan(rc.top) ||
            std::isnan(rc.right) || std::isnan(rc.bottom) ||
            rc.left < 0.0f || rc.top < 0.0f ||
            rc.right > 1.0f || rc.bottom > 1.0f ||
            rc.left > rc.right || rc.top > rc.bottom)
            return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!hwnd_) return (HRESULT)0x80070578;
        if (!current_item_) return MF_E_INVALIDREQUEST;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        src_rect_ = rc;
        Cmd c; c.kind = C_VIDEO_CFG;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetVideoSourceRect(MFVideoNormalizedRect_ *pnrcSource) override
    {
        if (!pnrcSource) return E_POINTER;
        MFVideoNormalizedRect_ rc = {};
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            rc = src_rect_;
        }
        return tt_poke_copy(pnrcSource, &rc, sizeof rc) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetAspectRatioMode(DWORD dwAspectRatioMode) override
    {
        if (dwAspectRatioMode & ~0xFu) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_) return MF_E_INVALIDREQUEST;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        ar_mode_ = dwAspectRatioMode;
        Cmd c; c.kind = C_VIDEO_CFG;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetAspectRatioMode(DWORD *pdwAspectRatioMode) override
    {
        if (!pdwAspectRatioMode) return E_POINTER;
        DWORD m = 0;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            m = ar_mode_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwAspectRatioMode), m) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetVideoWindow(HWND *phwndVideo) override
    {
        if (!phwndVideo) return E_POINTER;
        HWND hw = nullptr;
        {
            tt::ScopedLock l(lock_);
            hw = hwnd_;
        }
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwndVideo), hw) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI UpdateVideo() override
    {
        tt::ComBox<IMFVideoDisplayControl_> vdc;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            vdc = vdc_;
        }
        if (vdc) return vdc.get()->RepaintVideo();
        return S_OK;
    }
    HRESULT WINAPI SetBorderColor(DWORD Clr) override
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_) return MF_E_INVALIDREQUEST;
        if (!tt::try_deque_push_ok(cmds_)) return E_OUTOFMEMORY;
        border_color_ = Clr;
        Cmd c; c.kind = C_VIDEO_CFG;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetBorderColor(DWORD *pClr) override
    {
        if (!pClr) return E_POINTER;
        DWORD clr = 0;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            clr = border_color_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pClr), clr) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI InsertEffect(tt::IUnknown *pEffect, BOOL fOptional) override
    {
        if (!pEffect) return E_POINTER;
        if (!tt_probe_com_iface(pEffect, 3, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        ref();
        refs.hold(this, [](void *p) { static_cast<MediaPlayer *>(p)->unref(); });
        { tt::AppCall app; pEffect->AddRef(); }   /* outside lock_ (L1) */
        refs.hold(pEffect, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        HRESULT res = MF_E_SHUTDOWN;
        {
            tt::SysvScopedLock l(lock_);
            if (!shutdown_) {
                size_t need = 0;
                if (tt::checked_add(effects_.size(), (size_t)1, &need) && tt::try_vec_grow(effects_, need)) {
                    effects_.push_back({ pEffect, fOptional ? TRUE : FALSE });
                    refs.give(pEffect);
                    res = S_OK;
                } else {
                    res = E_OUTOFMEMORY;
                }
            }
        }
        return res;
    }
    HRESULT WINAPI RemoveEffect(tt::IUnknown *pEffect) override
    {
        if (!pEffect) return E_POINTER;
        tt::IUnknown *drop = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            for (size_t i = 0; i < effects_.size(); i++) {
                if (effects_[i].effect == pEffect) {
                    drop = effects_[i].effect;
                    effects_.erase(effects_.begin() + (long)i);
                    break;
                }
            }
        }
        if (!drop) return MF_E_NOT_FOUND;
        tt::com_release_safe(drop);
        return S_OK;
    }
    HRESULT WINAPI RemoveAllEffects() override
    {
        PlayerPin self(this);
        auto *drop = new (std::nothrow) std::vector<EffectEntry>();
        tt::UnwindUndo u(drop, drain_effects_vec);
        bool shut = false;
        bool oom = false;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) shut = true;
            else if (drop) drop->swap(effects_);
            else oom = !effects_.empty();
        }
        if (shut) {
            u.end();
            delete drop;
            return MF_E_SHUTDOWN;
        }
        if (drop) {
            while (!drop->empty()) {
                tt::IUnknown *e = drop->back().effect;
                drop->pop_back();
                if (e) tt::com_release_safe(e);
            }
            u.end();
            delete drop;
            return S_OK;
        }
        u.end();
        if (oom) {
            for (;;) {
                tt::IUnknown *e = nullptr;
                {
                    tt::SysvScopedLock l(lock_);
                    if (effects_.empty()) break;
                    e = effects_.back().effect;
                    effects_.pop_back();
                }
                if (e) tt::com_release_safe(e);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Shutdown() override
    {
        PlayerPin self(this);
        constexpr size_t cmd_dq_b = sizeof(std::deque<Cmd>) + (sizeof(Cmd) > 512u ? sizeof(Cmd) : 512u) + 32u * sizeof(void *);
        constexpr size_t ev_dq_b = sizeof(std::deque<QueuedEvent>) + (sizeof(QueuedEvent) > 512u ? sizeof(QueuedEvent) : 512u) + 32u * sizeof(void *);
        auto *drop_cmds = tt::try_alloc_probe(cmd_dq_b) ? new (std::nothrow) std::deque<Cmd>() : nullptr;
        tt::UnwindUndo cmds_u(drop_cmds, drain_cmd_deque);
        auto *drop_events = tt::try_alloc_probe(ev_dq_b) ? new (std::nothrow) std::deque<QueuedEvent>() : nullptr;
        tt::UnwindUndo evs_u(drop_events, drain_events_deque);
        auto *wcb_drop = new (std::nothrow) WcbDrop();
        tt::UnwindUndo wcb_u(wcb_drop, drain_wcb_drop);
        tt::ComBoxPin<IMFPMediaPlayerCallback_> drop_cb;
        {
            tt::SysvScopedLock l(live_players_lock);
            live_players.erase(this);
        }
        bool cmd_oom = false, ev_oom = false, wcb_oom = false;
        {
            tt::SysvScopedLock l(lock_);
            if (!shutdown_) {
                shutdown_ = true;
                state_ = MFP_MEDIAPLAYER_STATE_SHUTDOWN_;
                if (drop_events) drop_events->swap(events_);
                else ev_oom = !events_.empty();
                drop_cb.set(callback_.detach());   /* released on this thread; a call that runs holds its own reference */
                if (worker_started_) {
                    if (tt::try_deque_push_ok(cmds_)) {
                        Cmd c; c.kind = C_SHUTDOWN;
                        cmds_.push_back(std::move(c));
                    }
                    pthread_cond_broadcast(&cond_);
                }
            }
            if (!worker_started_) {
                if (drop_cmds) drop_cmds->swap(cmds_);
                else cmd_oom = !cmds_.empty();
                if (wcb_drop) {
                    wcb_drop->box = worker_cb_;
                    wcb_drop->n = worker_cb_n_;
                    worker_cb_ = nullptr;
                    worker_cb_n_ = 0;
                } else {
                    wcb_oom = (worker_cb_ != nullptr && worker_cb_n_ != 0);
                }
            }
        }
        /* here, so that the file is closed when it returns; the worker may be in a callback. Not in DLL_PROCESS_DETACH: the threads are gone */
        if (!tt_process_only_exiter()) teardown_session(true);
        if (drop_cmds) {
            while (!drop_cmds->empty()) {
                Cmd &c = drop_cmds->back();
                if (auto *o = c.obj) { c.obj = nullptr; tt::com_release_safe(o); }
                if (auto *i = c.item) { c.item = nullptr; i->Release(); }
                if (auto *e = c.ev) { c.ev = nullptr; e->Release(); }
                drop_cmds->pop_back();
            }
            cmds_u.end();
            delete drop_cmds;
        } else {
            cmds_u.end();
            if (cmd_oom) drain_cmds();
        }
        if (drop_events) {
            while (!drop_events->empty()) {
                IMFPMediaItem_ *it = drop_events->back().item;
                drop_events->pop_back();
                if (it) it->Release();
            }
            evs_u.end();
            delete drop_events;
        } else {
            evs_u.end();
            if (ev_oom) {
                for (;;) {
                    IMFPMediaItem_ *it = nullptr;
                    {
                        tt::SysvScopedLock l(lock_);
                        if (events_.empty()) break;
                        it = events_.back().item;
                        events_.pop_back();
                    }
                    if (it) it->Release();
                }
            }
        }
        if (wcb_drop) {
            while (wcb_drop->n && wcb_drop->box) {
                wcb_drop->n--;
                wcb_drop->box->release();
            }
            wcb_u.end();
            delete wcb_drop;
        } else {
            wcb_u.end();
            if (wcb_oom) {
                for (;;) {
                    tt::ComBoxNode<IMFPMediaPlayerCallback_> *box = nullptr;
                    {
                        tt::SysvScopedLock l(lock_);
                        if (worker_started_ || !worker_cb_n_ || !worker_cb_) break;
                        box = worker_cb_;
                        if (--worker_cb_n_ == 0) worker_cb_ = nullptr;
                    }
                    if (box) box->release();
                }
            }
        }
        drop_cb.reset();
        return S_OK;
    }
};

/* ---- the hidden window through which a thread gets its players' events; it goes with the thread ---- */
LRESULT WINAPI event_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_MFP_EVENT) { MediaPlayer::deliver((MediaPlayer *)wp); return 0; }
    static void *slot;
    auto def = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))tt_cached_builtin(&slot, "user32", "DefWindowProcW");
    return def(h, msg, wp, lp);
}
TT_IMAGE_PROCS("mfplay", wndproc_mfplay, (void *)event_wndproc)
HWND thread_event_window()
{
    static __thread HWND wnd;
    if (wnd && MF_API("user32", "IsWindow", BOOL (WINAPI *)(HWND))(wnd)) return wnd;
    static const WCHAR cls[] = { 'T', 'T', 'M', 'F', 'P', 'l', 'a', 'y', 0 };
    struct { UINT style; void *proc; int ce, we; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; } wc = {};
    wc.proc = (void *)event_wndproc;
    wc.name = cls;
    MF_API("user32", "RegisterClassW", WORD (WINAPI *)(const void *))(&wc);   /* fails harmlessly once the class exists */
    wnd = MF_API("user32", "CreateWindowExW", HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *))(
        0, cls, cls, 0, 0, 0, 0, 0, (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */, nullptr, nullptr, nullptr);
    return wnd;
}

/* ---- PlayerPropertyStore ---- */
HRESULT WINAPI TT_NOSP PlayerPropertyStore::QueryInterface(const GUID &iid, void **out) { return player_->QueryInterface(iid, out); }
ULONG WINAPI PlayerPropertyStore::AddRef() { return player_->AddRef(); }
ULONG WINAPI TT_NOSP PlayerPropertyStore::Release() { return player_->Release(); }
HRESULT WINAPI PlayerPropertyStore::GetCount(DWORD *cProps)
{
    if (!cProps) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    IPropertyStore_mfp *ps = player_->ensure_props();
    if (!ps) return E_NOTIMPL;
    HRESULT hr = ps->GetCount(cProps);
    ps->Release();
    return hr;
}
HRESULT WINAPI PlayerPropertyStore::GetAt(DWORD iProp, PROPERTYKEY *pkey)
{
    if (!pkey) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    IPropertyStore_mfp *ps = player_->ensure_props();
    if (!ps) return E_NOTIMPL;
    HRESULT hr = ps->GetAt(iProp, pkey);
    ps->Release();
    return hr;
}
HRESULT WINAPI PlayerPropertyStore::GetValue(const PROPERTYKEY *key, PROPVARIANT *pv)
{
    if (!key || !pv) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    IPropertyStore_mfp *ps = player_->ensure_props();
    if (!ps) return E_NOTIMPL;
    HRESULT hr = ps->GetValue(key, pv);
    ps->Release();
    return hr;
}
HRESULT WINAPI PlayerPropertyStore::SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv)
{
    if (!key || !pv) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    IPropertyStore_mfp *ps = player_->ensure_props();
    if (!ps) return E_NOTIMPL;
    HRESULT hr = ps->SetValue(key, pv);
    ps->Release();
    return hr;
}
HRESULT WINAPI PlayerPropertyStore::Commit()
{
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    IPropertyStore_mfp *ps = player_->ensure_props();
    if (!ps) return E_NOTIMPL;
    HRESULT hr = ps->Commit();
    ps->Release();
    return hr;
}

/* ---- SessionCallback ---- */
SessionCallback::SessionCallback(MediaPlayer *p, IMFMediaSession_ *s, unsigned g) : player_(p), session_(s), gen_(g)
{
    player_->ref();
    if (session_) session_->AddRef();
}
SessionCallback::~SessionCallback()
{
    if (session_) session_->Release();
    player_->unref();
}
HRESULT WINAPI SessionCallback::Invoke(IMFAsyncResult_ *r)
{
    IMFMediaEvent_ *ev = nullptr;
    if (!session_ || session_->EndGetEvent(r, &ev) < 0 || !ev) return S_OK;
    MediaEventType t = 0;
    ev->GetType(&t);
    if (t != MESessionClosed && !player_->is_shutdown<true>())
        session_->BeginGetEvent(this, nullptr);
    Cmd c;
    c.kind = C_SESSION_EVENT;
    c.gen = gen_;
    c.ev = ev;   /* ownership transferred */
    player_->queue_cmd(std::move(c));
    return S_OK;
}

/* ---- MediaItem methods ---- */
MediaItem::MediaItem(MediaPlayer *p, DWORD_PTR user_data)
    : player_(p), user_data_(user_data)
{
    player_->ref();
}

bool MediaItem::init(const WCHAR *url, tt::IUnknown *orig_obj, IMFMediaSource_ *src, IMFPresentationDescriptor_ *pd)
{
    if (url) {
        size_t n = 0;
        while (url[n]) n++;
        if (!tt::try_str_reserve(url_, n)) return false;
        url_.assign((const char16_t *)url, n);
        has_url_ = true;
    }
    if (!tt::ComBox<tt::IUnknown>::retain(orig_obj, orig_obj_) ||
        !tt::ComBox<IMFMediaSource_>::retain(src, source_) ||
        !tt::ComBox<IMFPresentationDescriptor_>::retain(pd, pd_))
        return false;

    DWORD caps = 0;
    if (source_) {
        HRESULT chr;
        { tt::AppCall app; chr = source_.get()->GetCharacteristics(&caps); }
        if (chr >= 0)
            characteristics_ = caps & (MFP_MEDIAITEM_IS_LIVE_ | MFP_MEDIAITEM_CAN_SEEK_ | MFP_MEDIAITEM_CAN_PAUSE_ | MFP_MEDIAITEM_HAS_SLOW_SEEK_);
    }

    ULONGLONG dur = 0;
    if (pd_) {
        HRESULT dhr = with_sg(MF_PD_DURATION, [&](const GUID &g) { tt::AppCall app; return pd_.get()->GetUINT64(g, &dur); });
        if (dhr >= 0) duration_ = (LONGLONG)dur;
    }

    DWORD n = 0;
    HRESULT nhr = E_FAIL;
    if (pd_) { tt::AppCall app; nhr = pd_.get()->GetStreamDescriptorCount(&n); }
    if (pd_ && nhr >= 0) {
        stream_sink_count_ = n;
        tt::CallRefs refs;
        for (DWORD i = 0; i < n; i++) {
            BOOL sel = FALSE;
            IMFStreamDescriptor_ *sd = nullptr;
            HRESULT shr;
            { tt::AppCall app; shr = pd_.get()->GetStreamDescriptorByIndex(i, &sel, &sd); }
            if (shr == (HRESULT)0xC00D36B3L /* MF_E_INVALIDINDEX */ || shr == E_INVALIDARG) break;
            if (shr < 0 || !sd) continue;
            refs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
            if (!tt_probe_com_iface(sd, 35, true)) { refs.undo(sd); continue; }
            IMFMediaTypeHandler_ *th = nullptr;
            { tt::AppCall app; shr = sd->GetMediaTypeHandler(&th); }
            if (shr >= 0 && th) {
                refs.hold(th, [](void *p) { tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
                if (tt_probe_com_iface(th, 9, true)) {
                    GUID major = {};
                    { tt::AppCall app; shr = th->GetMajorType(&major); }
                    if (shr >= 0 && guid_eq(major, MFMediaType_Video) && !vw_) {
                        IMFMediaType_ *mt = nullptr;
                        HRESULT mhr;
                        { tt::AppCall app; mhr = th->GetCurrentMediaType(&mt); }
                        if (mhr < 0 || !mt) { mt = nullptr; tt::AppCall app; mhr = th->GetMediaTypeByIndex(0, &mt); }
                        if (mhr >= 0 && mt) {
                            refs.hold(mt, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                            if (tt_probe_com_iface(mt, 11, true)) {
                                ULONGLONG fs = 0, par = 0;
                                HRESULT fhr = with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return mt->GetUINT64(g, &fs); });
                                if (fhr >= 0) {
                                    vw_ = (UINT)(fs >> 32);
                                    vh_ = (UINT)fs;
                                }
                                HRESULT phr = with_sg(MF_MT_PIXEL_ASPECT_RATIO, [&](const GUID &g) { tt::AppCall app; return mt->GetUINT64(g, &par); });
                                if (phr >= 0 && (UINT)par && (UINT)(par >> 32)) {
                                    par_n_ = (UINT)(par >> 32);
                                    par_d_ = (UINT)par;
                                }
                            }
                            refs.undo(mt);
                        }
                    }
                }
                refs.undo(th);
            }
            refs.undo(sd);
        }
    }
    tt::SysvScopedWrLock l(media_item_live_lock);
    if (!tt::try_hash_insert_probe(live_media_items)) return false;
    live_media_items.insert(static_cast<IMFPMediaItem_ *>(this));
    return true;
}

void MediaItem::destroy_cb(void *p)
{
    auto *self = static_cast<MediaItem *>(p);
    if (!self) return;
    if (!self->unreg_done_) { self->unreg_done_ = true; self->unreg(); }
    if (tt_unwind_ending) {
        if (MediaPlayer *pl = self->player_) { self->player_ = nullptr; pl->unref(); }
        return;
    }
    tt::UnwindUndo cont(self, destroy_cb, false, true);
    while (!self->stream_sinks_.empty()) {
        auto it = self->stream_sinks_.begin();
        tt::ComBox<tt::IUnknown> sink = std::move(it->second);
        self->stream_sinks_.erase(it);
        sink.reset();
    }
    self->stream_sink_count_ = 0;
    self->metadata_.reset();
    self->pd_.reset();
    if (self->source_ && !self->source_shutdown_done_) {
        self->source_shutdown_done_ = true;
        /* Only shut down sources we created internally (not caller-owned IMFMediaSource objects) */
        bool caller_source = false;
        if (self->orig_obj_ && tt_probe_com_iface(self->orig_obj_.get(), 3, true)) {
            IMFMediaSource_ *ms = nullptr;
            HRESULT qhr = with_sg(IID_IMFMediaSource, [&](const GUID &g) { tt::AppCall app; return self->orig_obj_.get()->QueryInterface(g, (void **)&ms); });
            if (qhr >= 0 && ms) {
                caller_source = (ms == self->source_.get());
                tt::com_release_safe(ms);
            }
        }
        if (!caller_source && tt_probe_com_iface(self->source_.get(), 11, true)) {
            tt::AppCall app;
            self->source_.get()->Shutdown();
        }
    }
    if (self->source_) self->source_.reset();
    if (self->orig_obj_) self->orig_obj_.reset();
    if (MediaPlayer *pl = self->player_) { self->player_ = nullptr; pl->unref(); }
    cont.end();
    delete self;
}

MediaItem::~MediaItem()
{
    if (!unreg_done_) unreg();
    pthread_mutex_destroy(&lock_);
}

HRESULT WINAPI MediaItem::GetMediaPlayer(IMFPMediaPlayer_ **ppMediaPlayer)
{
    if (!tt::com_clear(ppMediaPlayer)) return E_POINTER;
    if (player_->is_shutdown() || !player_->try_add_app_ref()) return MF_E_SHUTDOWN;
    if (player_->is_shutdown()) { player_->Release(); return MF_E_SHUTDOWN; }
    return tt::com_publish_owned(ppMediaPlayer, static_cast<IMFPMediaPlayer_ *>(player_), player_);
}
HRESULT WINAPI MediaItem::GetURL(WCHAR **ppwszURL)
{
    if (!tt::com_clear(ppwszURL)) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    std::u16string url_copy;
    {
        tt::SysvScopedLock l(lock_);
        if (!has_url_) return MF_E_NOT_FOUND;
        if (!tt::try_str_reserve(url_copy, url_.size())) return E_OUTOFMEMORY;
        url_copy.assign(url_);
    }
    size_t bytes = (url_copy.size() + 1) * sizeof(WCHAR);
    WCHAR *copy = (WCHAR *)co_alloc(bytes);
    if (!copy) return E_OUTOFMEMORY;
    memcpy(copy, url_copy.c_str(), bytes);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwszURL), copy)) {
        tt_CoTaskMemFree(copy);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI MediaItem::GetObject(tt::IUnknown **ppIUnknown)
{
    if (!tt::com_clear(ppIUnknown)) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    tt::ComBox<tt::IUnknown> snap;
    {
        tt::ScopedLock l(lock_);
        snap = orig_obj_;
    }
    if (!snap) return MF_E_NOT_FOUND;
    return tt::com_publish_guest_owned(ppIUnknown, snap.export_ref());
}
HRESULT WINAPI MediaItem::GetUserData(DWORD_PTR *pdwUserData)
{
    if (!pdwUserData) return E_POINTER;
    DWORD_PTR ud = 0;
    {
        tt::ScopedLock l(lock_);
        ud = user_data_;
    }
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(pdwUserData), reinterpret_cast<void *>(ud)) ? S_OK : E_POINTER;
}
HRESULT WINAPI MediaItem::SetUserData(DWORD_PTR dwUserData)
{
    tt::ScopedLock l(lock_);
    user_data_ = dwUserData;
    return S_OK;
}
static WINAPI __attribute__((noinline)) TT_NOSP bool poke_opt_i8_pv(PROPVARIANT *dst, bool has, LONGLONG val)
{
    if (!has) return tt_poke_zero(dst, sizeof *dst);
    PROPVARIANT pv{};
    pv.vt = VT_I8;
    pv.hVal = val;
    return tt_poke_copy(dst, &pv, sizeof pv);
}
HRESULT WINAPI TT_NOSP MediaItem::GetStartStopPosition(GUID *pguidStartPositionType, PROPVARIANT *pvStartValue,
                                               GUID *pguidStopPositionType, PROPVARIANT *pvStopValue)
{
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    if ((pguidStartPositionType && !tt_mem_writable(pguidStartPositionType, sizeof(*pguidStartPositionType))) ||
        (pvStartValue && !tt_mem_writable(pvStartValue, sizeof(*pvStartValue))) ||
        (pguidStopPositionType && !tt_mem_writable(pguidStopPositionType, sizeof(*pguidStopPositionType))) ||
        (pvStopValue && !tt_mem_writable(pvStopValue, sizeof(*pvStopValue))))
        return E_POINTER;
    bool hs = false, he = false;
    LONGLONG sp = 0, ep = 0;
    {
        tt::ScopedLock l(lock_);
        hs = has_start_; sp = start_pos_;
        he = has_stop_; ep = stop_pos_;
    }
    if (pguidStartPositionType && !tt_poke_copy(pguidStartPositionType, &GUID_NULL_, sizeof(GUID))) return E_POINTER;
    if (pvStartValue && !poke_opt_i8_pv(pvStartValue, hs, sp)) return E_POINTER;
    if (pguidStopPositionType && !tt_poke_copy(pguidStopPositionType, &GUID_NULL_, sizeof(GUID))) return E_POINTER;
    if (pvStopValue && !poke_opt_i8_pv(pvStopValue, he, ep)) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI TT_NOSP MediaItem::SetStartStopPosition(const GUID *pguidStartPositionType, const PROPVARIANT *pvStartValue,
                                               const GUID *pguidStopPositionType, const PROPVARIANT *pvStopValue)
{
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    bool new_has_start = false, new_has_stop = false;
    LONGLONG new_start = 0, new_stop = 0;
    if (pguidStartPositionType || pvStartValue) {
        if (!pguidStartPositionType || !pvStartValue) return E_INVALIDARG;
        GUID g{};
        PROPVARIANT pv{};
        if (!tt_probe_read_guid(pguidStartPositionType, &g) || !tt_peek_copy(&pv, pvStartValue, sizeof pv)) return E_POINTER;
        if (!guid_eq(g, GUID_NULL_)) return E_INVALIDARG;
        if (pv.vt == VT_I8) {
            if (pv.hVal < 0) return E_INVALIDARG;
            new_start = pv.hVal;
            new_has_start = true;
        } else if (pv.vt != VT_EMPTY) {
            return E_INVALIDARG;
        }
    }
    if (pguidStopPositionType || pvStopValue) {
        if (!pguidStopPositionType || !pvStopValue) return E_INVALIDARG;
        GUID g{};
        PROPVARIANT pv{};
        if (!tt_probe_read_guid(pguidStopPositionType, &g) || !tt_peek_copy(&pv, pvStopValue, sizeof pv)) return E_POINTER;
        if (!guid_eq(g, GUID_NULL_)) return E_INVALIDARG;
        if (pv.vt == VT_I8) {
            if (pv.hVal < 0) return E_INVALIDARG;
            new_stop = pv.hVal;
            new_has_stop = true;
        } else if (pv.vt != VT_EMPTY) {
            return E_INVALIDARG;
        }
    }
    if (new_has_start && new_has_stop && new_start > new_stop) return E_INVALIDARG;
    tt::ScopedLock l(lock_);
    has_start_ = new_has_start;
    start_pos_ = new_start;
    has_stop_ = new_has_stop;
    stop_pos_ = new_stop;
    return S_OK;
}
HRESULT MediaItem::inspect_streams(const GUID &want_major, BOOL *pfHas, BOOL *pfSelected)
{
    if (!pfHas && !pfSelected) return E_POINTER;
    if ((pfHas && !tt_probe_write_obj(pfHas)) || (pfSelected && !tt_probe_write_obj(pfSelected))) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    tt::ComBox<IMFPresentationDescriptor_> pd_tmp;
    {
        tt::SysvScopedLock l(lock_);
        pd_tmp = pd_;
    }
    tt::ComBoxPin<IMFPresentationDescriptor_> pd(std::move(pd_tmp));
    BOOL has = FALSE, sel_any = FALSE;
    if (pd) {
        tt::CallRefs refs;
        DWORD n = 0;
        { tt::AppCall app; pd.get()->GetStreamDescriptorCount(&n); }
        for (DWORD i = 0; i < n; i++) {
            BOOL sel = FALSE;
            IMFStreamDescriptor_ *sd = nullptr;
            HRESULT shr;
            { tt::AppCall app; shr = pd.get()->GetStreamDescriptorByIndex(i, &sel, &sd); }
            if (shr == (HRESULT)0xC00D36B3L /* MF_E_INVALIDINDEX */ || shr == E_INVALIDARG) break;
            if (shr < 0 || !sd) continue;
            refs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
            if (tt_probe_com_iface(sd, 35, true)) {
                IMFMediaTypeHandler_ *th = nullptr;
                HRESULT thhr;
                { tt::AppCall app; thhr = sd->GetMediaTypeHandler(&th); }
                if (thhr >= 0 && th) {
                    refs.hold(th, [](void *p) { tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
                    if (tt_probe_com_iface(th, 9, true)) {
                        GUID major = {};
                        HRESULT mhr;
                        { tt::AppCall app; mhr = th->GetMajorType(&major); }
                        if (mhr >= 0 && guid_eq(major, want_major)) {
                            has = TRUE;
                            if (sel) sel_any = TRUE;
                        }
                    }
                    refs.undo(th);
                }
            }
            refs.undo(sd);
        }
    }
    if (pfHas && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfHas), (uint32_t)has)) return E_POINTER;
    if (pfSelected && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfSelected), (uint32_t)sel_any)) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI MediaItem::HasVideo(BOOL *pfHasVideo, BOOL *pfSelected)
{
    return inspect_streams(MFMediaType_Video, pfHasVideo, pfSelected);
}
HRESULT WINAPI MediaItem::HasAudio(BOOL *pfHasAudio, BOOL *pfSelected)
{
    return inspect_streams(MFMediaType_Audio, pfHasAudio, pfSelected);
}
HRESULT WINAPI MediaItem::IsProtected(BOOL *pfProtected)
{
    if (!pfProtected) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfProtected), 0u) ? S_FALSE : E_POINTER;
}
HRESULT WINAPI TT_NOSP MediaItem::GetDuration(const GUID *guidPositionType, PROPVARIANT *pvDurationValue)
{
    if (!guidPositionType || !pvDurationValue) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    GUID g{};
    if (!tt_probe_read_guid(guidPositionType, &g)) return E_POINTER;
    if (!guid_eq(g, GUID_NULL_)) return E_INVALIDARG;
    LONGLONG dur = 0;
    {
        tt::ScopedLock l(lock_);
        dur = duration_;
    }
    PROPVARIANT pv{};
    pv.vt = VT_I8;
    pv.hVal = dur;
    return tt_poke_copy(pvDurationValue, &pv, sizeof pv) ? S_OK : E_POINTER;
}
HRESULT WINAPI MediaItem::GetNumberOfStreams(DWORD *pdwStreamCount)
{
    if (!tt_probe_write_obj(pdwStreamCount)) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    tt::ComBox<IMFPresentationDescriptor_> pd_tmp;
    { tt::SysvScopedLock l(lock_); pd_tmp = pd_; }
    tt::ComBoxPin<IMFPresentationDescriptor_> pd(std::move(pd_tmp));
    if (!pd) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwStreamCount), 0u) ? S_OK : E_POINTER;
    DWORD cnt = 0;
    HRESULT hr;
    { tt::AppCall app; hr = pd.get()->GetStreamDescriptorCount(&cnt); }
    if (hr >= 0 && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwStreamCount), cnt)) return E_POINTER;
    return hr;
}
HRESULT WINAPI MediaItem::GetStreamSelection(DWORD dwStreamIndex, BOOL *pfEnabled)
{
    if (!tt_probe_write_obj(pfEnabled)) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    tt::ComBox<IMFPresentationDescriptor_> pd_tmp;
    { tt::SysvScopedLock l(lock_); pd_tmp = pd_; }
    tt::ComBoxPin<IMFPresentationDescriptor_> pd(std::move(pd_tmp));
    if (!pd) return E_INVALIDARG;
    BOOL sel = FALSE;
    IMFStreamDescriptor_ *sd = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = pd.get()->GetStreamDescriptorByIndex(dwStreamIndex, &sel, &sd); }
    if (hr >= 0) {
        if (sd) tt::com_release_safe(sd);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfEnabled), (uint32_t)sel)) return E_POINTER;
    }
    return hr;
}
HRESULT WINAPI MediaItem::SetStreamSelection(DWORD dwStreamIndex, BOOL fEnabled)
{
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    tt::ComBox<IMFPresentationDescriptor_> pd_tmp;
    { tt::SysvScopedLock l(lock_); pd_tmp = pd_; }
    tt::ComBoxPin<IMFPresentationDescriptor_> pd(std::move(pd_tmp));
    if (!pd) return E_INVALIDARG;
    tt::AppCall app;
    return fEnabled ? pd.get()->SelectStream(dwStreamIndex) : pd.get()->DeselectStream(dwStreamIndex);
}
HRESULT WINAPI MediaItem::GetStreamAttribute(DWORD dwStreamIndex, const GUID *guidMFAttribute, PROPVARIANT *pvValue)
{
    GUID key;
    if (!guidMFAttribute || !pvValue || !tt_probe_read_guid(guidMFAttribute, &key) || !tt_probe_write_obj(pvValue)) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    tt::ComBox<IMFPresentationDescriptor_> pd_tmp;
    { tt::SysvScopedLock l(lock_); pd_tmp = pd_; }
    tt::ComBoxPin<IMFPresentationDescriptor_> pd(std::move(pd_tmp));
    if (!pd) return E_INVALIDARG;
    BOOL sel = FALSE;
    IMFStreamDescriptor_ *sd = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = pd.get()->GetStreamDescriptorByIndex(dwStreamIndex, &sel, &sd); }
    pd.reset();
    if (hr < 0 || !sd) return hr < 0 ? hr : E_INVALIDARG;
    tt::CallRefs refs;
    refs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
    if (!tt_probe_com_iface(sd, 4, true)) return E_INVALIDARG;
    if (!tt_poke_zero(pvValue, sizeof *pvValue)) return E_POINTER;
    { tt::AppCall app; hr = sd->GetItem(key, pvValue); }
    return hr;
}
HRESULT WINAPI MediaItem::GetPresentationAttribute(const GUID *guidMFAttribute, PROPVARIANT *pvValue)
{
    GUID key;
    if (!guidMFAttribute || !pvValue || !tt_probe_read_guid(guidMFAttribute, &key) || !tt_probe_write_obj(pvValue)) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    tt::ComBox<IMFPresentationDescriptor_> pd_tmp;
    { tt::SysvScopedLock l(lock_); pd_tmp = pd_; }
    tt::ComBoxPin<IMFPresentationDescriptor_> pd(std::move(pd_tmp));
    if (!pd) return E_FAIL;
    if (!tt_poke_zero(pvValue, sizeof *pvValue)) return E_POINTER;
    tt::AppCall app;
    return pd.get()->GetItem(key, pvValue);
}
HRESULT WINAPI MediaItem::GetCharacteristics(DWORD *pCharacteristics)
{
    if (!pCharacteristics) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    DWORD ch = 0;
    {
        tt::ScopedLock l(lock_);
        ch = characteristics_;
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pCharacteristics), ch) ? S_OK : E_POINTER;
}
HRESULT WINAPI MediaItem::SetStreamSink(DWORD dwStreamIndex, tt::IUnknown *pMediaSink)
{
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    if (pMediaSink && !tt_probe_com_iface(pMediaSink, 3, true)) return E_INVALIDARG;
    tt::SelfPin<MediaItem> self_pin(this);
    tt::ComBox<tt::IUnknown> next, old;
    if (!tt::ComBox<tt::IUnknown>::retain(pMediaSink, next)) return E_OUTOFMEMORY;
    HRESULT hr = S_OK;
    {
        tt::SysvScopedLock l(lock_);
        if (dwStreamIndex >= stream_sink_count_) {
            hr = E_INVALIDARG;
        } else if (!next) {
            auto it = stream_sinks_.find(dwStreamIndex);
            if (it != stream_sinks_.end()) {
                old.swap(it->second);
                stream_sinks_.erase(it);
            }
        } else {
            auto it = stream_sinks_.find(dwStreamIndex);
            if (it != stream_sinks_.end()) {
                old.swap(it->second);
                it->second.swap(next);
            } else if (!tt::try_hash_insert_probe(stream_sinks_)) {
                hr = E_OUTOFMEMORY;
            } else {
                stream_sinks_[dwStreamIndex].swap(next);
            }
        }
    }
    return hr;
}
HRESULT WINAPI MediaItem::GetMetadata(IPropertyStore_mfp **ppMetadataStore)
{
    if (!tt::com_clear(ppMetadataStore)) return E_POINTER;
    if (player_->is_shutdown<true>()) return MF_E_SHUTDOWN;
    tt::ComBox<IPropertyStore_mfp> snap;
    {
        tt::SysvScopedLock l(lock_);
        snap = metadata_;
    }
    if (snap) return tt::com_publish_guest_owned(ppMetadataStore, snap.export_ref());
    using ps_create_t = HRESULT (WINAPI *)(const GUID *, void **);
    auto create_ps = MF_API("propsys", "PSCreateMemoryPropertyStore", ps_create_t);
    if (!create_ps) return E_NOTIMPL;
    IPropertyStore_mfp *store = nullptr;
    HRESULT hr = create_ps(&IID_IPropertyStore_mf, (void **)&store);
    if (hr < 0 || !store) return hr < 0 ? hr : E_OUTOFMEMORY;
    tt::ComBox<IPropertyStore_mfp> made;
    if (!tt::ComBox<IPropertyStore_mfp>::adopt(store, made)) return E_OUTOFMEMORY;
    {
        tt::SysvScopedLock l(lock_);
        if (!metadata_) metadata_.swap(made);
        snap = metadata_;
    }
    return tt::com_publish_guest_owned(ppMetadataStore, snap.export_ref());
}

}   /* namespace */

static WINAPI HRESULT tt_MFPCreateMediaPlayer(const WCHAR *pwszURL, BOOL fStartPlayback, DWORD creationOptions,
                                              IMFPMediaPlayerCallback_ *pCallback, HWND hWnd,
                                              IMFPMediaPlayer_ **ppMediaPlayer)
{
    if (ppMediaPlayer && !tt::com_clear(ppMediaPlayer)) return E_POINTER;
    if (creationOptions & ~MFP_OPTION_MASK_) return E_INVALIDARG;
    if (!ppMediaPlayer) return E_POINTER;
    if (fStartPlayback && !pwszURL) return E_INVALIDARG;
    if (pCallback && !tt_probe_com_iface(pCallback, 4, true)) return E_INVALIDARG;

    std::u16string url_s;
    if (pwszURL) {
        bool oom = false;
        if (!tt_peek_guest_wstr(pwszURL, url_s, false, &oom))
            return oom ? E_OUTOFMEMORY : E_POINTER;
    }

    tt::CallRefs refs;
    if (pCallback) {
        { tt::AppCall app; pCallback->AddRef(); }
        refs.hold(pCallback, [](void *p) { tt::com_release_safe(static_cast<IMFPMediaPlayerCallback_ *>(p)); });
    }

    auto startup = MF_API("mfplat", "MFStartup", HRESULT (WINAPI *)(ULONG, DWORD));
    HRESULT hr = startup ? startup(0x00020070u /* MF_VERSION */, 0) : S_OK;
    if (hr < 0) return hr;

    constexpr size_t mp_probe = sizeof(MediaPlayer) +
        (sizeof(QueuedEvent) > 512u ? sizeof(QueuedEvent) : 512u) +
        (sizeof(Cmd) > 512u ? sizeof(Cmd) : 512u) + 2u * 32u * sizeof(void *);
    MediaPlayer *player = tt::try_alloc_probe(mp_probe) ? new (std::nothrow) MediaPlayer(creationOptions, pCallback, hWnd, startup != nullptr) : nullptr;
    if (player && pCallback) refs.give(pCallback);
    if (!player) {
        if (startup) {
            if (auto sh = MF_API("mfplat", "MFShutdown", HRESULT (WINAPI *)(void))) sh();
        }
        return E_OUTOFMEMORY;
    }
    refs.hold(player, [](void *p) { static_cast<MediaPlayer *>(p)->Release(); });
    if ((pCallback && !player->callback_) || !player->register_live() || !player->start_worker())
        return E_OUTOFMEMORY;

    if (pwszURL) {
        MediaItem *item = nullptr;
        hr = player->create_item_sync((const WCHAR *)url_s.c_str(), nullptr, 0, &item);
        if (hr < 0 || !item)
            return hr < 0 ? hr : E_FAIL;
        bool queued = false;
        {
            tt::SysvScopedLock l(player->lock_);
            if (tt::try_deque_push_ok(player->cmds_)) {
                player->pending_set_count_++;
                Cmd c;
                c.kind = C_SET_ITEM;
                c.item = item;   /* takes ownership of initial ref */
                c.auto_play = (fStartPlayback != FALSE);
                player->cmds_.push_back(std::move(c));
                pthread_cond_broadcast(&player->cond_);
                queued = true;
            }
        }
        if (!queued) {
            item->Release();
            return E_OUTOFMEMORY;
        }
    }

    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppMediaPlayer), static_cast<IMFPMediaPlayer_ *>(player))) return E_POINTER;
    refs.give(player);
    return S_OK;
}

TT_EXPORTS("mfplay", mfplay, TT_X(MFPCreateMediaPlayer))
