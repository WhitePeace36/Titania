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
 *   - All asynchronous operations and all IMFPMediaPlayerCallback::OnMediaPlayerEvent calls run
 *     in strict FIFO order on the player's dedicated Windows worker thread.
 *   - The player's non-recursive mutex (lock_) is NEVER held across OnMediaPlayerEvent,
 *     IMFSourceResolver, IMFMediaSession, IMFMediaSource, IMFVideoDisplayControl, or any COM
 *     IUnknown::Release() call.
 *   - Reentrant Shutdown() or state queries from inside OnMediaPlayerEvent never deadlock:
 *     Shutdown() detects worker_tid_ == GetCurrentThreadId() and lets the worker unwind cleanly.
 */
#include "mf_attr.h"
#include <climits>
#include <cmath>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

using namespace tt_mfattr;

/* ---- MFPlay GUIDs (mfplay.h) ---- */
TT_GUID(IID_IMFPMediaPlayer, 0xa714590a, 0x58af, 0x430a, 0x85, 0xbf, 0x44, 0xf5, 0xec, 0x83, 0x8d, 0x85);
TT_GUID(IID_IMFPMediaItem, 0x90eb3e6b, 0xecbf, 0x45cc, 0xb1, 0xda, 0xc6, 0xfe, 0x3e, 0xa7, 0x0d, 0x57);
TT_GUID(IID_IMFPMediaPlayerCallback, 0x766c8ffb, 0x5fdb, 0x4fea, 0xa2, 0x8d, 0xb9, 0x12, 0x99, 0x6f, 0x51, 0xbd);
/* Private IID for unwrapping Titania's own MediaItem */
TT_GUID(IID_TtMFPMediaItem, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01);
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

template <class F> static F mfapi(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }

namespace {

static uint16_t read_le16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static HRESULT bs_read_exact(IMFByteStream_ *bs, uint8_t *buf, ULONG len)
{
    ULONG off = 0;
    while (off < len) {
        ULONG got = 0;
        HRESULT hr = bs->Read(buf + off, len - off, &got);
        if (hr < 0) return hr;
        if (!got) return MF_E_END_OF_STREAM_mfp;
        if (got > len - off) return E_FAIL;
        off += got;
    }
    return S_OK;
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
    IMFStreamDescriptor_ *sd_ = nullptr;
    WaveMediaStream(WaveMediaSource *s, IMFStreamDescriptor_ *sd) : src_(s), sd_(sd)
    {
        if (sd_) sd_->AddRef();
    }
    ~WaveMediaStream() { if (sd_) sd_->Release(); }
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
    pthread_mutex_t io_lock_ = PTHREAD_MUTEX_INITIALIZER;   /* lock order: io_lock_ outside lock_ */
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFByteStream_ *bs_ = nullptr;
    IMFPresentationDescriptor_ *pd_ = nullptr;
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

    WaveMediaSource(IMFByteStream_ *bs, IMFPresentationDescriptor_ *pd, IMFStreamDescriptor_ *sd,
                    QWORD data_off, QWORD data_size, DWORD rate, DWORD avg_bps, WORD block_align, LONGLONG duration)
        : bs_(bs), pd_(pd), data_off_(data_off), data_size_(data_size),
          rate_(rate), avg_bps_(avg_bps), block_align_(block_align), duration_(duration)
    {
        if (bs_) bs_->AddRef();
        if (pd_) pd_->AddRef();
        stream_ = new WaveMediaStream(this, sd);
    }
    ~WaveMediaSource()
    {
        delete stream_; stream_ = nullptr;
        if (pd_) { pd_->Release(); pd_ = nullptr; }
        if (bs_) { bs_->Release(); bs_ = nullptr; }
        pthread_mutex_destroy(&lock_);
        pthread_mutex_destroy(&io_lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFMediaEventGenerator, &IID_IMFMediaSource });
    }
    HRESULT WINAPI GetCharacteristics(DWORD *caps) override
    {
        if (!caps) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        *caps = 0x2u /* CAN_SEEK */ | 0x4u /* CAN_PAUSE */;
        return S_OK;
    }
    HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        IMFPresentationDescriptor_ *pd = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            pd = pd_;
            if (pd) pd->AddRef();
        }
        if (!pd) return E_FAIL;
        HRESULT hr = pd->Clone(out);
        pd->Release();
        return hr;
    }
    HRESULT WINAPI Start(IMFPresentationDescriptor_ *pd, const GUID *format, const PROPVARIANT *pos) override
    {
        if (!pd || !pos) return E_INVALIDARG;
        if (format && !guid_eq(*format, GUID_NULL_)) return MF_E_UNSUPPORTED_TIME_FORMAT;
        bool seek = false;
        bool first = false;
        LONGLONG start_time = 0;
        WaveMediaStream *st = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            first = !ever_started_;
            seek = started_ && pos->vt == VT_I8;
            if (pos->vt == VT_I8) {
                LONGLONG t = pos->hVal;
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
            if (st) st->AddRef();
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
            if (st) st->AddRef();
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
            if (st) st->AddRef();
        }
        event(MESourcePaused);
        if (st) { st->event(MEStreamPaused); st->Release(); }
        return S_OK;
    }
    HRESULT WINAPI Shutdown() override
    {
        IMFByteStream_ *bs = nullptr;
        IMFMediaEventQueue_ *sq = nullptr;
        IMFMediaEventQueue_ *stq = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return S_OK;
            shutdown_ = true;
            started_ = false;
            ever_started_ = false;
            paused_ = false;
            bs = bs_; bs_ = nullptr;
            if (queue_) { sq = queue_; sq->AddRef(); }
            if (stream_ && stream_->queue()) { stq = stream_->queue(); stq->AddRef(); }
        }
        if (stq) { stq->Shutdown(); stq->Release(); }
        if (sq) { sq->Shutdown(); sq->Release(); }
        if (bs) bs->Release();
        return S_OK;
    }
    HRESULT read_next_sample(tt::IUnknown *token)
    {
        constexpr QWORD MAX_WAVE_SAMPLE_BYTES = 1024u * 1024u;
        tt::ScopedLock io_l(io_lock_);
        IMFByteStream_ *bs = nullptr;
        WaveMediaStream *st = nullptr;
        QWORD cur_pos = 0, off = 0, to_read = 0;
        bool at_eos = false;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!started_) return MF_E_MEDIA_SOURCE_WRONGSTATE;
            if (cursor_ >= data_size_) {
                at_eos = !eos_sent_;
                eos_sent_ = true;
                st = stream_;
                if (st) st->AddRef();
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
                    if (bs) bs->AddRef();
                }
                st = stream_;
                if (st) st->AddRef();
            }
        }
        if (!bs) {
            if (at_eos) {
                if (st) st->event(MEEndOfStream);
                event(MEEndOfPresentation);
            }
            if (st) st->Release();
            return S_OK;
        }
        IMFMediaBuffer_ *buf = nullptr;
        IMFSample_ *smp = nullptr;
        ULONG got = 0;
        HRESULT hr = tt_mf_create_memory_buffer((DWORD)to_read, &buf);
        if (hr >= 0) hr = tt_mf_create_sample(&smp);
        if (hr >= 0) {
            BYTE *dst = nullptr;
            hr = buf->Lock(&dst, nullptr, nullptr);
            if (hr >= 0) {
                if (bs->SetCurrentPosition(off) < 0) {
                    hr = E_FAIL;
                } else {
                    hr = bs->Read(dst, (ULONG)to_read, &got);
                    if (hr >= 0 && got > (ULONG)to_read) hr = E_FAIL;
                }
                buf->Unlock();
            }
        }
        bs->Release();
        if (hr >= 0) {
            ULONG usable = (block_align_ > 1) ? (got - (got % block_align_)) : got;
            if (!usable) {
                bool send_eos = false;
                {
                    tt::ScopedLock l(lock_);
                    cursor_ = data_size_;
                    send_eos = !eos_sent_;
                    eos_sent_ = true;
                }
                if (send_eos) {
                    if (st) st->event(MEEndOfStream);
                    event(MEEndOfPresentation);
                }
            } else {
                {
                    tt::ScopedLock l(lock_);
                    if (cursor_ == cur_pos) cursor_ = cur_pos + usable;
                }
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
        if (buf) buf->Release();
        if (smp) smp->Release();
        if (st) st->Release();
        return hr;
    }
};

ULONG WINAPI WaveMediaStream::AddRef() { return src_->AddRef(); }
ULONG WINAPI WaveMediaStream::Release() { return src_->Release(); }
HRESULT WINAPI WaveMediaStream::GetMediaSource(IMFMediaSource_ **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    tt::ScopedLock l(src_->lock_);
    if (src_->shutdown_) return MF_E_SHUTDOWN;
    *out = src_;
    src_->AddRef();
    return S_OK;
}
HRESULT WINAPI WaveMediaStream::GetStreamDescriptor(IMFStreamDescriptor_ **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    tt::ScopedLock l(src_->lock_);
    if (src_->shutdown_) return MF_E_SHUTDOWN;
    *out = sd_;
    if (sd_) sd_->AddRef();
    return S_OK;
}
HRESULT WINAPI WaveMediaStream::RequestSample(tt::IUnknown *token) { return src_->read_next_sample(token); }

/* Try to open a RIFF/WAVE IMFByteStream directly without FFmpeg. */
HRESULT try_open_wave_source(IMFByteStream_ *bs, IMFMediaSource_ **out)
{
    if (!bs || !out) return E_INVALIDARG;
    *out = nullptr;
    QWORD len = 0;
    if (bs->GetLength(&len) < 0 || len < 44) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    if (bs->SetCurrentPosition(0) < 0) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    uint8_t riff[12];
    if (bs_read_exact(bs, riff, 12) < 0) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    if (memcmp(riff, "RIFF", 4) || memcmp(riff + 8, "WAVE", 4)) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;

    bool have_fmt = false, have_data = false;
    WORD tag = 0, ch = 0, ba = 0, bits = 0;
    DWORD rate = 0, avg_bps = 0;
    QWORD data_off = 0, data_size = 0;
    QWORD pos = 12;
    while (len >= 8 && pos <= len - 8) {
        if (bs->SetCurrentPosition(pos) < 0) break;
        uint8_t chdr[8];
        if (bs_read_exact(bs, chdr, 8) < 0) break;
        DWORD csz = read_le32(chdr + 4);
        QWORD payload = pos + 8;
        if (!memcmp(chdr, "fmt ", 4) && csz >= 16 && len - payload >= 16) {
            uint8_t fmt[16];
            if (bs_read_exact(bs, fmt, 16) < 0) break;
            tag = read_le16(fmt + 0);
            ch = read_le16(fmt + 2);
            rate = read_le32(fmt + 4);
            avg_bps = read_le32(fmt + 8);
            ba = read_le16(fmt + 12);
            bits = read_le16(fmt + 14);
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

    *out = new WaveMediaSource(bs, pd, sd, data_off, data_size, rate, avg_bps, ba, dur);
    pd->Release();
    sd->Release();
    return S_OK;
}

/* ================================================================== MediaItem & MediaPlayer */

class MediaPlayer;
class MediaItem;

struct IMediaItemInternal : IMFPMediaItem_ {
    MediaItem *self = nullptr;
};

class MediaItem final : public tt::Com<MediaItem, IMediaItemInternal> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    MediaPlayer *player_ = nullptr;   /* internal ref() only, never app_refs_ */
    std::u16string url_;
    bool has_url_ = false;
    tt::IUnknown *orig_obj_ = nullptr;
    IMFMediaSource_ *source_ = nullptr;
    IMFPresentationDescriptor_ *pd_ = nullptr;
    DWORD_PTR user_data_ = 0;
    bool has_start_ = false, has_stop_ = false;
    LONGLONG start_pos_ = 0, stop_pos_ = 0;
    DWORD characteristics_ = 0;
    LONGLONG duration_ = 0;
    UINT vw_ = 0, vh_ = 0, par_n_ = 1, par_d_ = 1;
    std::vector<tt::IUnknown *> stream_sinks_;
    IPropertyStore_mfp *metadata_ = nullptr;

    MediaItem(MediaPlayer *p, const WCHAR *url, tt::IUnknown *orig_obj, IMFMediaSource_ *src,
              IMFPresentationDescriptor_ *pd, DWORD_PTR user_data);
    ~MediaItem();

    static MediaItem *unwrap(IMFPMediaItem_ *p)
    {
        if (!p) return nullptr;
        IMediaItemInternal *i = nullptr;
        if (p->QueryInterface(IID_TtMFPMediaItem, (void **)&i) < 0 || !i) return nullptr;
        MediaItem *r = i->self;
        i->Release();
        return r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFPMediaItem, &IID_TtMFPMediaItem });
    }
    HRESULT WINAPI GetMediaPlayer(IMFPMediaPlayer_ **ppMediaPlayer) override;
    HRESULT WINAPI GetURL(WCHAR **ppwszURL) override;
    HRESULT WINAPI GetObject(tt::IUnknown **ppIUnknown) override;
    HRESULT WINAPI GetUserData(DWORD_PTR *pdwUserData) override;
    HRESULT WINAPI SetUserData(DWORD_PTR dwUserData) override;
    HRESULT WINAPI GetStartStopPosition(GUID *pguidStartPositionType, PROPVARIANT *pvStartValue,
                                        GUID *pguidStopPositionType, PROPVARIANT *pvStopValue) override;
    HRESULT WINAPI SetStartStopPosition(const GUID *pguidStartPositionType, const PROPVARIANT *pvStartValue,
                                        const GUID *pguidStopPositionType, const PROPVARIANT *pvStopValue) override;
    HRESULT WINAPI HasVideo(BOOL *pfHasVideo, BOOL *pfSelected) override;
    HRESULT WINAPI HasAudio(BOOL *pfHasAudio, BOOL *pfSelected) override;
    HRESULT WINAPI IsProtected(BOOL *pfProtected) override;
    HRESULT WINAPI GetDuration(const GUID *guidPositionType, PROPVARIANT *pvDurationValue) override;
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

struct EffectEntry {
    tt::IUnknown *effect = nullptr;
    BOOL optional = FALSE;
};

class MediaPlayer;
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
    IMFPMediaPlayerCallback_ *callback_ = nullptr;
    PlayerPropertyStore prop_store_{ this };
    IPropertyStore_mfp *props_ = nullptr;
    bool mf_started_ = false;
    bool shutdown_ = false;
    bool worker_started_ = false;
    bool worker_done_ = false;
    DWORD worker_tid_ = 0;

    DWORD state_ = MFP_MEDIAPLAYER_STATE_EMPTY_;
    unsigned gen_ = 0;
    int pending_set_count_ = 0;
    MediaItem *current_item_ = nullptr;
    IMFMediaSession_ *session_ = nullptr;
    IMFPresentationClock_ *clock_ = nullptr;
    IMFSimpleAudioVolume_ *vol_ = nullptr;
    IMFAudioStreamVolume_ *stream_vol_ = nullptr;
    IMFRateControl_ *ratectl_ = nullptr;
    IMFRateSupport_ *ratesup_ = nullptr;
    IMFVideoDisplayControl_ *vdc_ = nullptr;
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
        : options_(opts), hwnd_(hwnd), callback_(cb), mf_started_(mf_started)
    {
        if (callback_) callback_->AddRef();
    }
    ~MediaPlayer()
    {
        for (auto &c : cmds_) release_cmd(c);
        cmds_.clear();
        for (auto &e : effects_) if (e.effect) e.effect->Release();
        effects_.clear();
        if (current_item_) { current_item_->Release(); current_item_ = nullptr; }
        if (props_) { props_->Release(); props_ = nullptr; }
        if (callback_) { callback_->Release(); callback_ = nullptr; }
        if (mf_started_) mfapi<HRESULT (WINAPI *)(void)>("mfplat", "MFShutdown")();
        pthread_cond_destroy(&cond_);
        pthread_mutex_destroy(&lock_);
    }

    void ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    void unref() { if (!__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL)) delete this; }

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

    bool is_shutdown()
    {
        tt::ScopedLock l(lock_);
        return shutdown_;
    }

    static void release_cmd(Cmd &c)
    {
        if (c.obj) { c.obj->Release(); c.obj = nullptr; }
        if (c.item) { c.item->Release(); c.item = nullptr; }
        if (c.ev) { c.ev->Release(); c.ev = nullptr; }
    }

    bool start_worker()
    {
        ref();
        {
            tt::ScopedLock l(lock_);
            worker_started_ = true;
        }
        if (!tt_mf_thread(worker_main, this)) {
            {
                tt::ScopedLock l(lock_);
                worker_started_ = false;
                worker_done_ = true;
            }
            unref();
            return false;
        }
        return true;
    }

    /* Atomically check shutdown_ and enqueue (M2); releases c unlocked if already shut down. */
    bool queue_cmd(Cmd &&c)
    {
        bool ok = false;
        {
            tt::ScopedLock l(lock_);
            if (!shutdown_) {
                cmds_.push_back(std::move(c));
                pthread_cond_broadcast(&cond_);
                ok = true;
            }
        }
        if (!ok) release_cmd(c);
        return ok;
    }

    /* Fire callback unlocked; pin app_refs_ (C1), callback, and optional MediaItem across the call. */
    void fire_event(MFP_EVENT_HEADER_ *hdr, IMFPMediaItem_ *pin_item = nullptr)
    {
        IMFPMediaPlayerCallback_ *cb = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_ || !callback_) return;
            if (!try_add_app_ref()) return;
            cb = callback_;
            cb->AddRef();
            hdr->pMediaPlayer = this;
            hdr->eState = state_;
            hdr->pPropertyStore = nullptr;
        }
        if (pin_item) pin_item->AddRef();
        cb->OnMediaPlayerEvent(hdr);
        if (pin_item) pin_item->Release();
        cb->Release();
        Release();   /* matches try_add_app_ref() */
    }

    static void worker_main(void *p) { ((MediaPlayer *)p)->worker(); }

    void worker()
    {
        DWORD tid = ((DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCurrentThreadId"))();
        pthread_mutex_lock(&lock_);
        worker_tid_ = tid;
        for (;;) {
            while (cmds_.empty()) {
                pthread_cond_wait(&cond_, &lock_);
            }
            Cmd c = std::move(cmds_.front());
            cmds_.pop_front();
            bool stale = (c.kind == C_SESSION_EVENT && c.gen != gen_);
            bool exiting = (c.kind == C_SHUTDOWN);
            pthread_mutex_unlock(&lock_);

            if (!stale) handle_cmd(c);
            release_cmd(c);

            pthread_mutex_lock(&lock_);
            if (exiting || shutdown_) break;
        }
        pthread_mutex_unlock(&lock_);
        teardown_session(true);
        /* Drain remaining commands and release callback_ on Shutdown to break COM cycles (M1). */
        std::deque<Cmd> drop_cmds;
        IMFPMediaPlayerCallback_ *drop_cb = nullptr;
        {
            tt::ScopedLock l(lock_);
            drop_cmds.swap(cmds_);
            drop_cb = callback_;
            callback_ = nullptr;
        }
        for (auto &c : drop_cmds) release_cmd(c);
        if (drop_cb) drop_cb->Release();
        pthread_mutex_lock(&lock_);
        worker_done_ = true;
        pthread_cond_broadcast(&cond_);
        pthread_mutex_unlock(&lock_);
        unref();
    }

    /* ---- Source resolution (unlocked) ---- */
    HRESULT resolve_source(const WCHAR *url, tt::IUnknown *obj, IMFMediaSource_ **out_src)
    {
        *out_src = nullptr;
        if (obj) {
            /* 1. Already an IMFMediaSource */
            if (obj->QueryInterface(IID_IMFMediaSource, (void **)out_src) >= 0 && *out_src)
                return S_OK;
            /* 2. IMFByteStream via IMFSourceResolver */
            IMFByteStream_ *bs = nullptr;
            if (obj->QueryInterface(IID_IMFByteStream, (void **)&bs) < 0 || !bs)
                return E_INVALIDARG;
            IMFSourceResolver_ *res = nullptr;
            HRESULT hr = mfapi<HRESULT (WINAPI *)(IMFSourceResolver_ **)>("mfplat", "MFCreateSourceResolver")(&res);
            if (hr >= 0 && res) {
                DWORD type = 0;
                tt::IUnknown *unk = nullptr;
                hr = res->CreateObjectFromByteStream(bs, nullptr, 1u /* MF_RESOLUTION_MEDIASOURCE */, nullptr, &type, &unk);
                res->Release();
                if (hr >= 0 && unk) {
                    hr = unk->QueryInterface(IID_IMFMediaSource, (void **)out_src);
                    unk->Release();
                }
            }
            if (hr == MF_E_UNSUPPORTED_BYTESTREAM_TYPE) {
                HRESULT whr = try_open_wave_source(bs, out_src);
                if (whr >= 0) hr = S_OK;
            }
            bs->Release();
            return hr;
        }

        if (!url || !*url) return E_INVALIDARG;
        IMFSourceResolver_ *res = nullptr;
        HRESULT hr = mfapi<HRESULT (WINAPI *)(IMFSourceResolver_ **)>("mfplat", "MFCreateSourceResolver")(&res);
        if (hr < 0 || !res) return hr < 0 ? hr : E_FAIL;
        DWORD type = 0;
        tt::IUnknown *unk = nullptr;
        hr = res->CreateObjectFromURL(url, 1u /* MF_RESOLUTION_MEDIASOURCE */, nullptr, &type, &unk);
        res->Release();
        if (hr >= 0 && unk) {
            hr = unk->QueryInterface(IID_IMFMediaSource, (void **)out_src);
            unk->Release();
            if (hr >= 0 && *out_src) return S_OK;
        }
        if (hr == MF_E_UNSUPPORTED_BYTESTREAM_TYPE) {
            IMFByteStream_ *bs = nullptr;
            if (tt_mf_create_file(1u /* READ */, 0u /* MF_OPENMODE_FAIL_IF_NOT_EXIST */, url, &bs) >= 0 && bs) {
                HRESULT whr = try_open_wave_source(bs, out_src);
                bs->Release();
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
        IMFPresentationDescriptor_ *pd = nullptr;
        hr = src->CreatePresentationDescriptor(&pd);
        if (hr < 0 || !pd) {
            src->Shutdown();
            src->Release();
            return hr < 0 ? hr : E_FAIL;
        }
        *out = new MediaItem(this, url, obj, src, pd, user_data);
        pd->Release();
        src->Release();
        return S_OK;
    }

    void teardown_session(bool clear_item_and_effects)
    {
        IMFMediaSession_ *s = nullptr;
        IMFPresentationClock_ *clk = nullptr;
        IMFSimpleAudioVolume_ *v = nullptr;
        IMFAudioStreamVolume_ *sv = nullptr;
        IMFRateControl_ *rc = nullptr;
        IMFRateSupport_ *rs = nullptr;
        IMFVideoDisplayControl_ *vdc = nullptr;
        MediaItem *old_item = nullptr;
        std::vector<EffectEntry> old_effects;
        {
            tt::ScopedLock l(lock_);
            gen_++;
            s = session_; session_ = nullptr;
            clk = clock_; clock_ = nullptr;
            v = vol_; vol_ = nullptr;
            sv = stream_vol_; stream_vol_ = nullptr;
            rc = ratectl_; ratectl_ = nullptr;
            rs = ratesup_; ratesup_ = nullptr;
            vdc = vdc_; vdc_ = nullptr;
            topo_ready_ = false;
            session_started_ = false;
            session_paused_ = false;
            if (clear_item_and_effects) {
                old_item = current_item_;
                current_item_ = nullptr;
                old_effects.swap(effects_);
            }
        }
        if (v) v->Release();
        if (sv) sv->Release();
        if (rc) rc->Release();
        if (rs) rs->Release();
        if (vdc) vdc->Release();
        if (clk) clk->Release();
        if (s) { s->Shutdown(); s->Release(); }
        if (old_item) old_item->Release();
        for (auto &e : old_effects) if (e.effect) e.effect->Release();
    }

    void apply_audio_controls()
    {
        IMFSimpleAudioVolume_ *v = nullptr;
        IMFAudioStreamVolume_ *sv = nullptr;
        float vol = 1.0f, bal = 0.0f;
        BOOL mute = FALSE;
        {
            tt::ScopedLock l(lock_);
            v = vol_; if (v) v->AddRef();
            sv = stream_vol_; if (sv) sv->AddRef();
            vol = volume_;
            bal = balance_;
            mute = mute_;
        }
        if (v) {
            v->SetMasterVolume(vol);
            v->SetMute(mute);
            v->Release();
        }
        if (sv) {
            UINT nch = 0;
            if (sv->GetChannelCount(&nch) >= 0 && nch >= 2) {
                float left = bal > 0.0f ? (1.0f - bal) : 1.0f;
                float right = bal < 0.0f ? (1.0f + bal) : 1.0f;
                sv->SetChannelVolume(0, left);
                sv->SetChannelVolume(1, right);
            }
            sv->Release();
        }
    }

    void apply_rate_control()
    {
        IMFRateControl_ *rc = nullptr;
        float r = 1.0f;
        {
            tt::ScopedLock l(lock_);
            rc = ratectl_; if (rc) rc->AddRef();
            r = rate_;
        }
        if (rc) {
            rc->SetRate(FALSE, r);
            rc->Release();
        }
    }

    void apply_video_controls()
    {
        IMFVideoDisplayControl_ *vdc = nullptr;
        MFVideoNormalizedRect_ rc = { 0.0f, 0.0f, 1.0f, 1.0f };
        DWORD ar = 1, border = 0;
        {
            tt::ScopedLock l(lock_);
            vdc = vdc_; if (vdc) vdc->AddRef();
            rc = src_rect_;
            ar = ar_mode_;
            border = border_color_;
        }
        if (vdc) {
            vdc->SetVideoPosition(&rc, nullptr);
            vdc->SetAspectRatioMode(ar);
            vdc->SetBorderColor(border);
            vdc->Release();
        }
    }

    HRESULT build_session_for_item(MediaItem *item)
    {
        IMFMediaSource_ *src = nullptr;
        IMFPresentationDescriptor_ *pd = nullptr;
        std::vector<tt::IUnknown *> custom_sinks;
        {
            tt::ScopedLock l(item->lock_);
            src = item->source_; if (src) src->AddRef();
            pd = item->pd_; if (pd) pd->AddRef();
            custom_sinks.reserve(item->stream_sinks_.size());
            for (auto *cs : item->stream_sinks_) {
                if (cs) cs->AddRef();
                custom_sinks.push_back(cs);
            }
        }
        if (!src || !pd) {
            if (src) src->Release();
            if (pd) pd->Release();
            for (auto *cs : custom_sinks) if (cs) cs->Release();
            return E_FAIL;
        }
        HWND hwnd = nullptr;
        unsigned gen = 0;
        {
            tt::ScopedLock l(lock_);
            hwnd = hwnd_;
            gen = ++gen_;
        }

        IMFTopology_ *topo = nullptr;
        HRESULT hr = mfapi<HRESULT (WINAPI *)(IMFTopology_ **)>("mf", "MFCreateTopology")(&topo);
        auto create_node = mfapi<HRESULT (WINAPI *)(DWORD, IMFTopologyNode_ **)>("mf", "MFCreateTopologyNode");
        DWORD n = 0;
        if (hr >= 0) pd->GetStreamDescriptorCount(&n);
        bool connected = false;
        bool got_audio = false, got_video = false;
        for (DWORD i = 0; hr >= 0 && i < n; i++) {
            BOOL sel = FALSE;
            IMFStreamDescriptor_ *sd = nullptr;
            if (pd->GetStreamDescriptorByIndex(i, &sel, &sd) < 0 || !sd) continue;
            if (!sel) { sd->Release(); continue; }
            GUID major = {};
            IMFMediaTypeHandler_ *th = nullptr;
            if (sd->GetMediaTypeHandler(&th) >= 0 && th) {
                th->GetMajorType(&major);
                th->Release();
            }
            tt::IUnknown *sink_obj = nullptr;
            if (i < custom_sinks.size() && custom_sinks[i]) {
                IMFMediaSink_ *ms = nullptr;
                if (custom_sinks[i]->QueryInterface(IID_IMFMediaSink, (void **)&ms) >= 0 && ms) {
                    IMFStreamSink_ *ss = nullptr;
                    if (ms->GetStreamSinkByIndex(0, &ss) >= 0 && ss) sink_obj = ss;
                    ms->Release();
                }
                if (!sink_obj) {
                    sink_obj = custom_sinks[i];
                    sink_obj->AddRef();
                }
            } else if (guid_eq(major, MFMediaType_Audio) && !got_audio) {
                IMFActivate_ *act = nullptr;
                if (mfapi<HRESULT (WINAPI *)(IMFActivate_ **)>("mf", "MFCreateAudioRendererActivate")(&act) >= 0 && act) {
                    sink_obj = act;
                    got_audio = true;
                }
            } else if (guid_eq(major, MFMediaType_Video) && !got_video) {
                IMFActivate_ *act = nullptr;
                if (mfapi<HRESULT (WINAPI *)(HWND, IMFActivate_ **)>("mf", "MFCreateVideoRendererActivate")(hwnd, &act) >= 0 && act) {
                    sink_obj = act;
                    got_video = true;
                }
            }
            if (!sink_obj) { sd->Release(); continue; }
            IMFTopologyNode_ *sn = nullptr, *on = nullptr;
            if (create_node(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn) >= 0 &&
                create_node(MF_TOPOLOGY_OUTPUT_NODE, &on) >= 0) {
                sn->SetUnknown(MF_TOPONODE_SOURCE, src);
                sn->SetUnknown(MF_TOPONODE_PRESENTATION_DESCRIPTOR, pd);
                sn->SetUnknown(MF_TOPONODE_STREAM_DESCRIPTOR, sd);
                on->SetObject(sink_obj);
                topo->AddNode(sn);
                topo->AddNode(on);
                sn->ConnectOutput(0, on, 0);
                connected = true;
            }
            if (sn) sn->Release();
            if (on) on->Release();
            sink_obj->Release();
            sd->Release();
        }
        for (auto *cs : custom_sinks) if (cs) cs->Release();

        IMFMediaSession_ *s = nullptr;
        IMFPresentationClock_ *pc = nullptr;
        if (hr >= 0 && !connected) hr = MF_E_TOPO_UNSUPPORTED;
        if (hr >= 0) hr = mfapi<HRESULT (WINAPI *)(IMFAttributes_ *, IMFMediaSession_ **)>("mf", "MFCreateMediaSession")(nullptr, &s);
        if (hr >= 0 && s) {
            SessionCallback *scb = new SessionCallback(this, s, gen);
            hr = s->BeginGetEvent(scb, nullptr);
            scb->Release();
        }
        if (hr >= 0 && s) hr = s->SetTopology(0, topo);
        if (hr >= 0 && s) {
            IMFClock_ *clk = nullptr;
            if (s->GetClock(&clk) >= 0 && clk) {
                clk->QueryInterface(IID_IMFPresentationClock, (void **)&pc);
                clk->Release();
            }
        }
        if (topo) topo->Release();
        pd->Release();
        src->Release();
        if (hr < 0) {
            if (pc) pc->Release();
            if (s) { s->Shutdown(); s->Release(); }
            return hr;
        }
        bool shut = false;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_ || gen != gen_) {
                shut = true;
            } else {
                session_ = s;
                clock_ = pc;
                topo_ready_ = false;
                session_started_ = false;
                session_paused_ = false;
            }
        }
        if (shut) {
            if (pc) pc->Release();
            if (s) { s->Shutdown(); s->Release(); }
            return MF_E_SHUTDOWN;
        }
        return S_OK;
    }

    void do_set_item(MediaItem *item, bool auto_play)
    {
        teardown_session(false);
        MediaItem *old_item = nullptr;
        LONGLONG start_pos = 0;
        {
            tt::ScopedLock l(item->lock_);
            if (item->has_start_) start_pos = item->start_pos_;
        }
        {
            tt::ScopedLock l(lock_);
            if (pending_set_count_ > 0) pending_set_count_--;
            if (shutdown_) return;
            old_item = current_item_;
            current_item_ = item;
            current_item_->AddRef();
            pos_ = start_pos;
            state_ = MFP_MEDIAPLAYER_STATE_STOPPED_;
        }
        if (old_item) old_item->Release();

        HRESULT hr = build_session_for_item(item);
        if (hr < 0) {
            /* Roll back current_item_ & state_ on session build failure (L2). */
            MediaItem *drop = nullptr;
            {
                tt::ScopedLock l(lock_);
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
        fire_event(&ev.header, item);

        if (hr >= 0 && auto_play) {
            do_play();
        }
    }

    void do_clear_item()
    {
        MediaItem *old_item = nullptr;
        {
            tt::ScopedLock l(lock_);
            old_item = current_item_;
            if (old_item) old_item->AddRef();
        }
        teardown_session(false);
        MediaItem *drop = nullptr;
        {
            tt::ScopedLock l(lock_);
            drop = current_item_;
            current_item_ = nullptr;
            pos_ = 0;
            if (!shutdown_) state_ = MFP_MEDIAPLAYER_STATE_EMPTY_;
        }
        if (drop) drop->Release();
        MFP_MEDIAITEM_CLEARED_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_MEDIAITEM_CLEARED_;
        ev.header.hrEvent = S_OK;
        ev.pMediaItem = old_item;
        fire_event(&ev.header, old_item);
        if (old_item) old_item->Release();
    }

    void do_play()
    {
        IMFMediaSession_ *s = nullptr;
        MediaItem *item = nullptr;
        PROPVARIANT pv = {};
        {
            tt::ScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->AddRef();
            s = session_;
            if (s) s->AddRef();
            if (!session_paused_) {
                pv.vt = VT_I8;
                pv.hVal = pos_;
            }
            state_ = MFP_MEDIAPLAYER_STATE_PLAYING_;
            session_started_ = true;
            session_paused_ = false;
        }
        HRESULT hr = S_OK;
        if (s) {
            hr = s->Start(&GUID_NULL_, &pv);
            s->Release();
        }
        MFP_PLAY_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_PLAY_;
        ev.header.hrEvent = hr;
        ev.pMediaItem = item;
        fire_event(&ev.header, item);
        item->Release();
    }

    void do_pause()
    {
        IMFMediaSession_ *s = nullptr;
        IMFPresentationClock_ *clk = nullptr;
        MediaItem *item = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->AddRef();
            s = session_; if (s) s->AddRef();
            clk = clock_; if (clk) clk->AddRef();
            state_ = MFP_MEDIAPLAYER_STATE_PAUSED_;
            session_paused_ = true;
        }
        LONGLONG cur = 0;
        if (clk) {
            if (clk->GetTime(&cur) >= 0) {
                tt::ScopedLock l(lock_);
                pos_ = cur;
            }
            clk->Release();
        }
        HRESULT hr = S_OK;
        if (s) {
            hr = s->Pause();
            s->Release();
        }
        MFP_PAUSE_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_PAUSE_;
        ev.header.hrEvent = hr;
        ev.pMediaItem = item;
        fire_event(&ev.header, item);
        item->Release();
    }

    void do_stop()
    {
        IMFMediaSession_ *s = nullptr;
        MediaItem *item = nullptr;
        LONGLONG start_pos = 0;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->AddRef();
            s = session_; if (s) s->AddRef();
        }
        {
            tt::ScopedLock l(item->lock_);
            if (item->has_start_) start_pos = item->start_pos_;
        }
        {
            tt::ScopedLock l(lock_);
            if (!shutdown_) {
                state_ = MFP_MEDIAPLAYER_STATE_STOPPED_;
                pos_ = start_pos;
                session_started_ = false;
                session_paused_ = false;
            }
        }
        HRESULT hr = S_OK;
        if (s) {
            hr = s->Stop();
            s->Release();
        }
        MFP_STOP_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_STOP_;
        ev.header.hrEvent = hr;
        ev.pMediaItem = item;
        fire_event(&ev.header, item);
        item->Release();
    }

    void do_seek(LONGLONG target)
    {
        IMFMediaSession_ *s = nullptr;
        MediaItem *item = nullptr;
        bool playing = false;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->AddRef();
            pos_ = target;
            playing = (state_ == MFP_MEDIAPLAYER_STATE_PLAYING_);
            s = session_; if (s) s->AddRef();
            if (!playing) session_paused_ = false;   /* next Play() starts at new pos_ */
        }
        HRESULT hr = S_OK;
        if (s && playing) {
            PROPVARIANT pv = {};
            pv.vt = VT_I8;
            pv.hVal = target;
            hr = s->Start(&GUID_NULL_, &pv);
        }
        if (s) s->Release();
        MFP_POSITION_SET_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_POSITION_SET_;
        ev.header.hrEvent = hr;
        ev.pMediaItem = item;
        fire_event(&ev.header, item);
        item->Release();
    }

    void do_rate(float r)
    {
        MediaItem *item = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return;
            rate_ = r;
            item = current_item_;
            if (item) item->AddRef();
        }
        apply_rate_control();
        MFP_RATE_SET_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_RATE_SET_;
        ev.header.hrEvent = S_OK;
        ev.pMediaItem = item;
        ev.flRate = r;
        fire_event(&ev.header, item);
        if (item) item->Release();
    }

    void do_frame_step()
    {
        MediaItem *item = nullptr;
        IMFMediaSession_ *s = nullptr;
        bool was_playing = false;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_ || !current_item_) return;
            item = current_item_;
            item->AddRef();
            was_playing = (state_ == MFP_MEDIAPLAYER_STATE_PLAYING_);
            state_ = MFP_MEDIAPLAYER_STATE_PAUSED_;
            session_paused_ = true;
            s = session_; if (s) s->AddRef();
        }
        if (s && was_playing) s->Pause();
        if (s) s->Release();
        MFP_FRAME_STEP_EVENT_ ev = {};
        ev.header.eEventType = MFP_EVENT_TYPE_FRAME_STEP_;
        ev.header.hrEvent = S_OK;
        ev.pMediaItem = item;
        fire_event(&ev.header, item);
        item->Release();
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
            fire_event(&err.header, nullptr);
            return;
        }
        switch (type) {
        case MESessionTopologyStatus: {
            UINT st = 0;
            ev->GetUINT32(MF_EVENT_TOPOLOGY_STATUS, &st);
            if (st != MF_TOPOSTATUS_READY) break;
            IMFMediaSession_ *s = nullptr;
            {
                tt::ScopedLock l(lock_);
                s = session_;
                if (s) s->AddRef();
            }
            if (!s) break;
            auto get_svc = mfapi<HRESULT (WINAPI *)(tt::IUnknown *, const GUID &, const GUID &, void **)>("mf", "MFGetService");
            IMFSimpleAudioVolume_ *v = nullptr;
            IMFAudioStreamVolume_ *sv = nullptr;
            IMFRateControl_ *rc = nullptr;
            IMFRateSupport_ *rs = nullptr;
            IMFVideoDisplayControl_ *vdc = nullptr;
            get_svc(s, MR_POLICY_VOLUME_SERVICE, IID_IMFSimpleAudioVolume, (void **)&v);
            get_svc(s, MR_STREAM_VOLUME_SERVICE, IID_IMFAudioStreamVolume, (void **)&sv);
            get_svc(s, MF_RATE_CONTROL_SERVICE, IID_IMFRateControl, (void **)&rc);
            get_svc(s, MF_RATE_CONTROL_SERVICE, IID_IMFRateSupport, (void **)&rs);
            get_svc(s, MR_VIDEO_RENDER_SERVICE, IID_IMFVideoDisplayControl, (void **)&vdc);
            s->Release();
            IMFSimpleAudioVolume_ *ov = nullptr;
            IMFAudioStreamVolume_ *osv = nullptr;
            IMFRateControl_ *orc = nullptr;
            IMFRateSupport_ *ors = nullptr;
            IMFVideoDisplayControl_ *ovdc = nullptr;
            {
                tt::ScopedLock l(lock_);
                if (!shutdown_) {
                    ov = vol_; vol_ = v; v = nullptr;
                    osv = stream_vol_; stream_vol_ = sv; sv = nullptr;
                    orc = ratectl_; ratectl_ = rc; rc = nullptr;
                    ors = ratesup_; ratesup_ = rs; rs = nullptr;
                    ovdc = vdc_; vdc_ = vdc; vdc = nullptr;
                    topo_ready_ = true;
                }
            }
            if (v) v->Release();
            if (sv) sv->Release();
            if (rc) rc->Release();
            if (rs) rs->Release();
            if (vdc) vdc->Release();
            if (ov) ov->Release();
            if (osv) osv->Release();
            if (orc) orc->Release();
            if (ors) ors->Release();
            if (ovdc) ovdc->Release();
            apply_audio_controls();
            apply_rate_control();
            apply_video_controls();
            break;
        }
        case MESessionEnded: {
            MediaItem *item = nullptr;
            {
                tt::ScopedLock l(lock_);
                if (shutdown_) break;
                state_ = MFP_MEDIAPLAYER_STATE_STOPPED_;
                pos_ = 0;
                session_started_ = false;
                session_paused_ = false;
                item = current_item_;
                if (item) item->AddRef();
            }
            MFP_PLAYBACK_ENDED_EVENT_ end_ev = {};
            end_ev.header.eEventType = MFP_EVENT_TYPE_PLAYBACK_ENDED_;
            end_ev.header.hrEvent = S_OK;
            end_ev.pMediaItem = item;
            fire_event(&end_ev.header, item);
            if (item) item->Release();
            break;
        }
        default:
            break;
        }
    }

    void handle_cmd(Cmd &c)
    {
        switch (c.kind) {
        case C_CREATE_URL:
        case C_CREATE_OBJ: {
            MediaItem *item = nullptr;
            HRESULT hr = create_item_sync(c.kind == C_CREATE_URL ? (const WCHAR *)c.url.c_str() : nullptr,
                                          c.kind == C_CREATE_OBJ ? c.obj : nullptr, c.user_data, &item);
            MFP_MEDIAITEM_CREATED_EVENT_ ev = {};
            ev.header.eEventType = MFP_EVENT_TYPE_MEDIAITEM_CREATED_;
            ev.header.hrEvent = hr;
            ev.pMediaItem = item;
            ev.dwUserData = c.user_data;
            fire_event(&ev.header, item);
            if (item) item->Release();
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
        {
            tt::ScopedLock l(lock_);
            if (props_) { props_->AddRef(); return props_; }
        }
        using ps_create_t = HRESULT (WINAPI *)(const GUID *, void **);
        auto create_ps = mfapi<ps_create_t>("propsys", "PSCreateMemoryPropertyStore");
        if (!create_ps) return nullptr;
        IPropertyStore_mfp *ps = nullptr;
        if (create_ps(&IID_IPropertyStore_mf, (void **)&ps) < 0 || !ps) return nullptr;
        IPropertyStore_mfp *winner = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (!props_) { props_ = ps; ps = nullptr; }
            winner = props_;
            winner->AddRef();
        }
        if (ps) ps->Release();
        return winner;
    }

    /* ---- IUnknown ---- */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (guid_eq(iid, IID_IUnknown) || guid_eq(iid, IID_IMFPMediaPlayer)) {
            *out = static_cast<IMFPMediaPlayer_ *>(this);
            AddRef();
            return S_OK;
        }
        if (guid_eq(iid, IID_IPropertyStore_mf)) {
            *out = static_cast<IPropertyStore_mfp *>(&prop_store_);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        ULONG r = (ULONG)__atomic_sub_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            Shutdown();
            unref();
        }
        return r;
    }

    /* ---- IMFPMediaPlayer ---- */
    HRESULT WINAPI Play() override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        Cmd c; c.kind = C_PLAY;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        Cmd c; c.kind = C_PAUSE;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI Stop() override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        Cmd c; c.kind = C_STOP;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI FrameStep() override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        Cmd c; c.kind = C_FRAME_STEP;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI SetPosition(const GUID *guidPositionType, const PROPVARIANT *pvPositionValue) override
    {
        if (!guidPositionType || !pvPositionValue) return E_POINTER;
        if (!guid_eq(*guidPositionType, GUID_NULL_)) {
            tt::ScopedLock l(lock_);
            return shutdown_ ? MF_E_SHUTDOWN : E_INVALIDARG;
        }
        LONGLONG target = 0;
        if (pvPositionValue->vt == VT_I8) {
            if (pvPositionValue->hVal < 0) return E_INVALIDARG;
            target = pvPositionValue->hVal;
        } else if (pvPositionValue->vt == VT_UI8) {
            if (pvPositionValue->uhVal > (ULONGLONG)INT64_MAX) return E_INVALIDARG;
            target = (LONGLONG)pvPositionValue->uhVal;
        } else {
            return E_INVALIDARG;
        }
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_ && pending_set_count_ <= 0) return MF_E_INVALIDREQUEST;
        Cmd c; c.kind = C_SEEK; c.pos = target;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetPosition(const GUID *guidPositionType, PROPVARIANT *pvPositionValue) override
    {
        if (!guidPositionType || !pvPositionValue) return E_POINTER;
        IMFPresentationClock_ *clk = nullptr;
        LONGLONG pos = 0;
        bool playing = false;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!guid_eq(*guidPositionType, GUID_NULL_)) return E_INVALIDARG;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            pos = pos_;
            playing = (state_ == MFP_MEDIAPLAYER_STATE_PLAYING_);
            if (playing && clock_) { clk = clock_; clk->AddRef(); }
        }
        if (clk) {
            LONGLONG t = 0;
            if (clk->GetTime(&t) >= 0 && t >= 0) pos = t;
            clk->Release();
        }
        memset(pvPositionValue, 0, sizeof *pvPositionValue);
        pvPositionValue->vt = VT_I8;
        pvPositionValue->hVal = pos;
        return S_OK;
    }
    HRESULT WINAPI GetDuration(const GUID *guidPositionType, PROPVARIANT *pvDurationValue) override
    {
        if (!guidPositionType || !pvDurationValue) return E_POINTER;
        MediaItem *item = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!guid_eq(*guidPositionType, GUID_NULL_)) return E_INVALIDARG;
            if (!current_item_) return MF_E_INVALIDREQUEST;
            item = current_item_;
            item->AddRef();
        }
        HRESULT hr = item->GetDuration(guidPositionType, pvDurationValue);
        item->Release();
        return hr;
    }
    HRESULT WINAPI SetRate(float flRate) override
    {
        if (std::isnan(flRate) || std::isinf(flRate) || flRate <= 0.0f || flRate > 8.0f) {
            tt::ScopedLock l(lock_);
            return shutdown_ ? MF_E_SHUTDOWN : MF_E_UNSUPPORTED_RATE;
        }
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        rate_ = flRate;
        Cmd c; c.kind = C_RATE; c.rate = flRate;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetRate(float *pflRate) override
    {
        if (!pflRate) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        *pflRate = rate_;
        return S_OK;
    }
    HRESULT WINAPI GetSupportedRates(BOOL fForwardDirection, float *pflSlowestRate, float *pflFastestRate) override
    {
        if (!pflSlowestRate && !pflFastestRate) return E_POINTER;
        IMFRateSupport_ *rs = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            rs = ratesup_;
            if (rs) rs->AddRef();
        }
        if (rs) {
            int dir = fForwardDirection ? 0 : 1;
            HRESULT hr = S_OK;
            if (pflSlowestRate) hr = rs->GetSlowestRate(dir, FALSE, pflSlowestRate);
            if (hr >= 0 && pflFastestRate) hr = rs->GetFastestRate(dir, FALSE, pflFastestRate);
            rs->Release();
            return hr;
        }
        if (!fForwardDirection) return MF_E_REVERSE_UNSUPPORTED_;
        if (pflSlowestRate) *pflSlowestRate = 0.0f;
        if (pflFastestRate) *pflFastestRate = 8.0f;
        return S_OK;
    }
    HRESULT WINAPI GetState(DWORD *peState) override
    {
        if (!peState) return E_POINTER;
        tt::ScopedLock l(lock_);
        *peState = shutdown_ ? MFP_MEDIAPLAYER_STATE_SHUTDOWN_ : state_;
        return S_OK;
    }
    HRESULT WINAPI CreateMediaItemFromURL(const WCHAR *pwszURL, BOOL fSync, DWORD_PTR dwUserData, IMFPMediaItem_ **ppMediaItem) override
    {
        if (ppMediaItem) *ppMediaItem = nullptr;
        if (!pwszURL) return E_POINTER;
        if (fSync && !ppMediaItem) return E_POINTER;
        if (!fSync && ppMediaItem) return E_INVALIDARG;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        if (fSync) {
            MediaItem *item = nullptr;
            HRESULT hr = create_item_sync(pwszURL, nullptr, dwUserData, &item);
            if (hr >= 0) *ppMediaItem = item;
            return hr;
        }
        Cmd c;
        c.kind = C_CREATE_URL;
        c.url.assign((const char16_t *)pwszURL);
        c.user_data = dwUserData;
        return queue_cmd(std::move(c)) ? S_OK : MF_E_SHUTDOWN;
    }
    HRESULT WINAPI CreateMediaItemFromObject(tt::IUnknown *pIUnknownObj, BOOL fSync, DWORD_PTR dwUserData, IMFPMediaItem_ **ppMediaItem) override
    {
        if (ppMediaItem) *ppMediaItem = nullptr;
        if (!pIUnknownObj) return E_POINTER;
        if (fSync && !ppMediaItem) return E_POINTER;
        if (!fSync && ppMediaItem) return E_INVALIDARG;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        if (fSync) {
            MediaItem *item = nullptr;
            HRESULT hr = create_item_sync(nullptr, pIUnknownObj, dwUserData, &item);
            if (hr >= 0) *ppMediaItem = item;
            return hr;
        }
        Cmd c;
        c.kind = C_CREATE_OBJ;
        c.obj = pIUnknownObj;
        c.obj->AddRef();
        c.user_data = dwUserData;
        return queue_cmd(std::move(c)) ? S_OK : MF_E_SHUTDOWN;
    }
    HRESULT WINAPI SetMediaItem(IMFPMediaItem_ *pIMFPMediaItem) override
    {
        if (!pIMFPMediaItem) return E_POINTER;
        MediaItem *item = MediaItem::unwrap(pIMFPMediaItem);
        if (!item || item->player_ != this) return E_INVALIDARG;
        item->AddRef();
        bool ok = false;
        {
            tt::ScopedLock l(lock_);
            if (!shutdown_) {
                pending_set_count_++;
                Cmd c;
                c.kind = C_SET_ITEM;
                c.item = item;
                cmds_.push_back(std::move(c));
                pthread_cond_broadcast(&cond_);
                ok = true;
            }
        }
        if (!ok) { item->Release(); return MF_E_SHUTDOWN; }
        return S_OK;
    }
    HRESULT WINAPI ClearMediaItem() override
    {
        Cmd c; c.kind = C_CLEAR_ITEM;
        return queue_cmd(std::move(c)) ? S_OK : MF_E_SHUTDOWN;
    }
    HRESULT WINAPI GetMediaItem(IMFPMediaItem_ **ppIMFPMediaItem) override
    {
        if (!ppIMFPMediaItem) return E_POINTER;
        *ppIMFPMediaItem = nullptr;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (!current_item_) return MF_E_NOT_FOUND;
        *ppIMFPMediaItem = current_item_;
        current_item_->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetVolume(float *pflVolume) override
    {
        if (!pflVolume) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        *pflVolume = volume_;
        return S_OK;
    }
    HRESULT WINAPI SetVolume(float flVolume) override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (std::isnan(flVolume) || flVolume < 0.0f || flVolume > 1.0f) return E_INVALIDARG;
        volume_ = flVolume;
        Cmd c; c.kind = C_VOLUME;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetBalance(float *pflBalance) override
    {
        if (!pflBalance) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        *pflBalance = balance_;
        return S_OK;
    }
    HRESULT WINAPI SetBalance(float flBalance) override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (std::isnan(flBalance) || flBalance < -1.0f || flBalance > 1.0f) return E_INVALIDARG;
        balance_ = flBalance;
        Cmd c; c.kind = C_VOLUME;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetMute(BOOL *pfMute) override
    {
        if (!pfMute) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        *pfMute = mute_;
        return S_OK;
    }
    HRESULT WINAPI SetMute(BOOL fMute) override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        mute_ = fMute ? TRUE : FALSE;
        Cmd c; c.kind = C_VOLUME;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetNativeVideoSize(SIZE *pszVideo, SIZE *pszARVideo) override
    {
        if (!pszVideo && !pszARVideo) return E_POINTER;
        IMFVideoDisplayControl_ *vdc = nullptr;
        MediaItem *item = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            vdc = vdc_; if (vdc) vdc->AddRef();
            item = current_item_; if (item) item->AddRef();
        }
        if (vdc) {
            HRESULT hr = vdc->GetNativeVideoSize(pszVideo, pszARVideo);
            vdc->Release();
            if (hr >= 0) {
                if (item) item->Release();
                return hr;
            }
        }
        if (!item) return MF_E_NOT_FOUND;
        UINT w = 0, h = 0, pn = 1, pd = 1;
        {
            tt::ScopedLock l(item->lock_);
            w = item->vw_; h = item->vh_; pn = item->par_n_; pd = item->par_d_;
        }
        item->Release();
        if (!w || !h) return MF_E_NOT_FOUND;
        if (pszVideo) { pszVideo->cx = (LONG)w; pszVideo->cy = (LONG)h; }
        if (pszARVideo) {
            pszARVideo->cx = (LONG)((uint64_t)w * pn / (pd ? pd : 1));
            pszARVideo->cy = (LONG)h;
        }
        return S_OK;
    }
    HRESULT WINAPI GetIdealVideoSize(SIZE *pszMin, SIZE *pszMax) override
    {
        if (!pszMin && !pszMax) return E_POINTER;
        IMFVideoDisplayControl_ *vdc = nullptr;
        MediaItem *item = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            vdc = vdc_; if (vdc) vdc->AddRef();
            item = current_item_; if (item) item->AddRef();
        }
        if (vdc) {
            HRESULT hr = vdc->GetIdealVideoSize(pszMin, pszMax);
            vdc->Release();
            if (item) item->Release();
            return hr;
        }
        UINT w = 0, h = 0;
        if (item) {
            {
                tt::ScopedLock l(item->lock_);
                w = item->vw_; h = item->vh_;
            }
            item->Release();
        }
        if (!w || !h) return MF_E_NOT_FOUND;
        if (pszMin) { pszMin->cx = 1; pszMin->cy = 1; }
        if (pszMax) { pszMax->cx = (LONG)w; pszMax->cy = (LONG)h; }
        return S_OK;
    }
    HRESULT WINAPI SetVideoSourceRect(const MFVideoNormalizedRect_ *pnrcSource) override
    {
        if (!pnrcSource) return E_POINTER;
        if (std::isnan(pnrcSource->left) || std::isnan(pnrcSource->top) ||
            std::isnan(pnrcSource->right) || std::isnan(pnrcSource->bottom) ||
            pnrcSource->left < 0.0f || pnrcSource->top < 0.0f ||
            pnrcSource->right > 1.0f || pnrcSource->bottom > 1.0f ||
            pnrcSource->left > pnrcSource->right || pnrcSource->top > pnrcSource->bottom)
            return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        src_rect_ = *pnrcSource;
        Cmd c; c.kind = C_VIDEO_CFG;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetVideoSourceRect(MFVideoNormalizedRect_ *pnrcSource) override
    {
        if (!pnrcSource) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        *pnrcSource = src_rect_;
        return S_OK;
    }
    HRESULT WINAPI SetAspectRatioMode(DWORD dwAspectRatioMode) override
    {
        if (dwAspectRatioMode & ~0xFu) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        ar_mode_ = dwAspectRatioMode;
        Cmd c; c.kind = C_VIDEO_CFG;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetAspectRatioMode(DWORD *pdwAspectRatioMode) override
    {
        if (!pdwAspectRatioMode) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        *pdwAspectRatioMode = ar_mode_;
        return S_OK;
    }
    HRESULT WINAPI GetVideoWindow(HWND *phwndVideo) override
    {
        if (!phwndVideo) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        *phwndVideo = hwnd_;
        return S_OK;
    }
    HRESULT WINAPI UpdateVideo() override
    {
        IMFVideoDisplayControl_ *vdc = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            vdc = vdc_; if (vdc) vdc->AddRef();
        }
        if (vdc) {
            HRESULT hr = vdc->RepaintVideo();
            vdc->Release();
            return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI SetBorderColor(DWORD Clr) override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        border_color_ = Clr;
        Cmd c; c.kind = C_VIDEO_CFG;
        cmds_.push_back(std::move(c));
        pthread_cond_broadcast(&cond_);
        return S_OK;
    }
    HRESULT WINAPI GetBorderColor(DWORD *pClr) override
    {
        if (!pClr) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        *pClr = border_color_;
        return S_OK;
    }
    HRESULT WINAPI InsertEffect(tt::IUnknown *pEffect, BOOL fOptional) override
    {
        if (!pEffect) return E_POINTER;
        pEffect->AddRef();   /* outside lock_ (L1) */
        bool ok = false;
        {
            tt::ScopedLock l(lock_);
            if (!shutdown_) {
                effects_.push_back({ pEffect, fOptional ? TRUE : FALSE });
                ok = true;
            }
        }
        if (!ok) { pEffect->Release(); return MF_E_SHUTDOWN; }
        return S_OK;
    }
    HRESULT WINAPI RemoveEffect(tt::IUnknown *pEffect) override
    {
        if (!pEffect) return E_POINTER;
        tt::IUnknown *drop = nullptr;
        {
            tt::ScopedLock l(lock_);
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
        drop->Release();
        return S_OK;
    }
    HRESULT WINAPI RemoveAllEffects() override
    {
        std::vector<EffectEntry> drop;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            drop.swap(effects_);
        }
        for (auto &e : drop) if (e.effect) e.effect->Release();
        return S_OK;
    }
    HRESULT WINAPI Shutdown() override
    {
        DWORD cur_tid = ((DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCurrentThreadId"))();
        std::deque<Cmd> drop_cmds;
        IMFPMediaPlayerCallback_ *drop_cb = nullptr;
        bool need_direct_teardown = false;
        {
            tt::ScopedLock l(lock_);
            if (!shutdown_) {
                shutdown_ = true;
                state_ = MFP_MEDIAPLAYER_STATE_SHUTDOWN_;
                if (worker_started_) {
                    Cmd c; c.kind = C_SHUTDOWN;
                    cmds_.push_back(std::move(c));
                    pthread_cond_broadcast(&cond_);
                } else {
                    drop_cmds.swap(cmds_);
                    drop_cb = callback_;
                    callback_ = nullptr;
                    need_direct_teardown = true;
                }
            }
            if (worker_started_ && !worker_done_ && worker_tid_ != cur_tid) {
                while (!worker_done_) {
                    if (worker_tid_ == cur_tid) break;
                    pthread_cond_wait(&cond_, &lock_);
                }
            }
        }
        if (need_direct_teardown) teardown_session(true);
        for (auto &c : drop_cmds) release_cmd(c);
        if (drop_cb) drop_cb->Release();
        return S_OK;
    }
};

/* ---- PlayerPropertyStore ---- */
HRESULT WINAPI PlayerPropertyStore::QueryInterface(const GUID &iid, void **out) { return player_->QueryInterface(iid, out); }
ULONG WINAPI PlayerPropertyStore::AddRef() { return player_->AddRef(); }
ULONG WINAPI PlayerPropertyStore::Release() { return player_->Release(); }
HRESULT WINAPI PlayerPropertyStore::GetCount(DWORD *cProps)
{
    if (!cProps) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IPropertyStore_mfp *ps = player_->ensure_props();
    if (!ps) return E_NOTIMPL;
    HRESULT hr = ps->GetCount(cProps);
    ps->Release();
    return hr;
}
HRESULT WINAPI PlayerPropertyStore::GetAt(DWORD iProp, PROPERTYKEY *pkey)
{
    if (!pkey) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IPropertyStore_mfp *ps = player_->ensure_props();
    if (!ps) return E_NOTIMPL;
    HRESULT hr = ps->GetAt(iProp, pkey);
    ps->Release();
    return hr;
}
HRESULT WINAPI PlayerPropertyStore::GetValue(const PROPERTYKEY *key, PROPVARIANT *pv)
{
    if (!key || !pv) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IPropertyStore_mfp *ps = player_->ensure_props();
    if (!ps) return E_NOTIMPL;
    HRESULT hr = ps->GetValue(key, pv);
    ps->Release();
    return hr;
}
HRESULT WINAPI PlayerPropertyStore::SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv)
{
    if (!key || !pv) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IPropertyStore_mfp *ps = player_->ensure_props();
    if (!ps) return E_NOTIMPL;
    HRESULT hr = ps->SetValue(key, pv);
    ps->Release();
    return hr;
}
HRESULT WINAPI PlayerPropertyStore::Commit()
{
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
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
    if (t != MESessionClosed && !player_->is_shutdown())
        session_->BeginGetEvent(this, nullptr);
    Cmd c;
    c.kind = C_SESSION_EVENT;
    c.gen = gen_;
    c.ev = ev;   /* ownership transferred */
    player_->queue_cmd(std::move(c));
    return S_OK;
}

/* ---- MediaItem methods ---- */
MediaItem::MediaItem(MediaPlayer *p, const WCHAR *url, tt::IUnknown *orig_obj, IMFMediaSource_ *src,
                     IMFPresentationDescriptor_ *pd, DWORD_PTR user_data)
    : player_(p), orig_obj_(orig_obj), source_(src), pd_(pd), user_data_(user_data)
{
    self = this;
    player_->ref();
    if (url) { url_.assign((const char16_t *)url); has_url_ = true; }
    if (orig_obj_) orig_obj_->AddRef();
    if (source_) source_->AddRef();
    if (pd_) pd_->AddRef();

    DWORD caps = 0;
    if (source_ && source_->GetCharacteristics(&caps) >= 0)
        characteristics_ = caps & (MFP_MEDIAITEM_IS_LIVE_ | MFP_MEDIAITEM_CAN_SEEK_ | MFP_MEDIAITEM_CAN_PAUSE_ | MFP_MEDIAITEM_HAS_SLOW_SEEK_);

    ULONGLONG dur = 0;
    if (pd_ && pd_->GetUINT64(MF_PD_DURATION, &dur) >= 0) {
        duration_ = (LONGLONG)dur;
    }

    DWORD n = 0;
    if (pd_ && pd_->GetStreamDescriptorCount(&n) >= 0) {
        stream_sinks_.resize(n, nullptr);
        for (DWORD i = 0; i < n; i++) {
            BOOL sel = FALSE;
            IMFStreamDescriptor_ *sd = nullptr;
            if (pd_->GetStreamDescriptorByIndex(i, &sel, &sd) < 0 || !sd) continue;
            IMFMediaTypeHandler_ *th = nullptr;
            if (sd->GetMediaTypeHandler(&th) >= 0 && th) {
                GUID major = {};
                if (th->GetMajorType(&major) >= 0 && guid_eq(major, MFMediaType_Video) && !vw_) {
                    IMFMediaType_ *mt = nullptr;
                    if (th->GetCurrentMediaType(&mt) < 0) th->GetMediaTypeByIndex(0, &mt);
                    if (mt) {
                        ULONGLONG fs = 0, par = 0;
                        if (mt->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0) {
                            vw_ = (UINT)(fs >> 32);
                            vh_ = (UINT)fs;
                        }
                        if (mt->GetUINT64(MF_MT_PIXEL_ASPECT_RATIO, &par) >= 0 && (UINT)par && (UINT)(par >> 32)) {
                            par_n_ = (UINT)(par >> 32);
                            par_d_ = (UINT)par;
                        }
                        mt->Release();
                    }
                }
                th->Release();
            }
            sd->Release();
        }
    }
}

MediaItem::~MediaItem()
{
    for (auto *s : stream_sinks_) if (s) s->Release();
    stream_sinks_.clear();
    if (metadata_) { metadata_->Release(); metadata_ = nullptr; }
    if (pd_) { pd_->Release(); pd_ = nullptr; }
    if (source_) {
        /* Only shut down sources we created internally (not caller-owned IMFMediaSource objects) */
        bool caller_source = false;
        if (orig_obj_) {
            IMFMediaSource_ *ms = nullptr;
            if (orig_obj_->QueryInterface(IID_IMFMediaSource, (void **)&ms) >= 0 && ms) {
                caller_source = (ms == source_);
                ms->Release();
            }
        }
        if (!caller_source) source_->Shutdown();
        source_->Release();
        source_ = nullptr;
    }
    if (orig_obj_) { orig_obj_->Release(); orig_obj_ = nullptr; }
    player_->unref();
    pthread_mutex_destroy(&lock_);
}

HRESULT WINAPI MediaItem::GetMediaPlayer(IMFPMediaPlayer_ **ppMediaPlayer)
{
    if (!ppMediaPlayer) return E_POINTER;
    *ppMediaPlayer = nullptr;
    if (player_->is_shutdown() || !player_->try_add_app_ref()) return MF_E_SHUTDOWN;
    if (player_->is_shutdown()) { player_->Release(); return MF_E_SHUTDOWN; }
    *ppMediaPlayer = player_;
    return S_OK;
}
HRESULT WINAPI MediaItem::GetURL(WCHAR **ppwszURL)
{
    if (!ppwszURL) return E_POINTER;
    *ppwszURL = nullptr;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    tt::ScopedLock l(lock_);
    if (!has_url_) return MF_E_NOT_FOUND;
    size_t bytes = (url_.size() + 1) * sizeof(WCHAR);
    WCHAR *copy = (WCHAR *)co_alloc(bytes);
    if (!copy) return E_OUTOFMEMORY;
    memcpy(copy, url_.c_str(), bytes);
    *ppwszURL = copy;
    return S_OK;
}
HRESULT WINAPI MediaItem::GetObject(tt::IUnknown **ppIUnknown)
{
    if (!ppIUnknown) return E_POINTER;
    *ppIUnknown = nullptr;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    tt::ScopedLock l(lock_);
    if (!orig_obj_) return MF_E_NOT_FOUND;
    *ppIUnknown = orig_obj_;
    orig_obj_->AddRef();
    return S_OK;
}
HRESULT WINAPI MediaItem::GetUserData(DWORD_PTR *pdwUserData)
{
    if (!pdwUserData) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    tt::ScopedLock l(lock_);
    *pdwUserData = user_data_;
    return S_OK;
}
HRESULT WINAPI MediaItem::SetUserData(DWORD_PTR dwUserData)
{
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    tt::ScopedLock l(lock_);
    user_data_ = dwUserData;
    return S_OK;
}
HRESULT WINAPI MediaItem::GetStartStopPosition(GUID *pguidStartPositionType, PROPVARIANT *pvStartValue,
                                               GUID *pguidStopPositionType, PROPVARIANT *pvStopValue)
{
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    tt::ScopedLock l(lock_);
    if (pguidStartPositionType) *pguidStartPositionType = GUID_NULL_;
    if (pvStartValue) {
        memset(pvStartValue, 0, sizeof *pvStartValue);
        if (has_start_) { pvStartValue->vt = VT_I8; pvStartValue->hVal = start_pos_; }
    }
    if (pguidStopPositionType) *pguidStopPositionType = GUID_NULL_;
    if (pvStopValue) {
        memset(pvStopValue, 0, sizeof *pvStopValue);
        if (has_stop_) { pvStopValue->vt = VT_I8; pvStopValue->hVal = stop_pos_; }
    }
    return S_OK;
}
HRESULT WINAPI MediaItem::SetStartStopPosition(const GUID *pguidStartPositionType, const PROPVARIANT *pvStartValue,
                                               const GUID *pguidStopPositionType, const PROPVARIANT *pvStopValue)
{
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    bool new_has_start = false, new_has_stop = false;
    LONGLONG new_start = 0, new_stop = 0;
    if (pguidStartPositionType || pvStartValue) {
        if (!pguidStartPositionType || !pvStartValue) return E_INVALIDARG;
        if (!guid_eq(*pguidStartPositionType, GUID_NULL_)) return E_INVALIDARG;
        if (pvStartValue->vt == VT_I8) {
            if (pvStartValue->hVal < 0) return E_INVALIDARG;
            new_start = pvStartValue->hVal;
            new_has_start = true;
        } else if (pvStartValue->vt != VT_EMPTY) {
            return E_INVALIDARG;
        }
    }
    if (pguidStopPositionType || pvStopValue) {
        if (!pguidStopPositionType || !pvStopValue) return E_INVALIDARG;
        if (!guid_eq(*pguidStopPositionType, GUID_NULL_)) return E_INVALIDARG;
        if (pvStopValue->vt == VT_I8) {
            if (pvStopValue->hVal < 0) return E_INVALIDARG;
            new_stop = pvStopValue->hVal;
            new_has_stop = true;
        } else if (pvStopValue->vt != VT_EMPTY) {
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
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IMFPresentationDescriptor_ *pd = nullptr;
    {
        tt::ScopedLock l(lock_);
        pd = pd_; if (pd) pd->AddRef();
    }
    BOOL has = FALSE, sel_any = FALSE;
    if (pd) {
        DWORD n = 0;
        pd->GetStreamDescriptorCount(&n);
        for (DWORD i = 0; i < n; i++) {
            BOOL sel = FALSE;
            IMFStreamDescriptor_ *sd = nullptr;
            if (pd->GetStreamDescriptorByIndex(i, &sel, &sd) < 0 || !sd) continue;
            IMFMediaTypeHandler_ *th = nullptr;
            if (sd->GetMediaTypeHandler(&th) >= 0 && th) {
                GUID major = {};
                if (th->GetMajorType(&major) >= 0 && guid_eq(major, want_major)) {
                    has = TRUE;
                    if (sel) sel_any = TRUE;
                }
                th->Release();
            }
            sd->Release();
        }
        pd->Release();
    }
    if (pfHas) *pfHas = has;
    if (pfSelected) *pfSelected = sel_any;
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
    *pfProtected = FALSE;
    return S_OK;
}
HRESULT WINAPI MediaItem::GetDuration(const GUID *guidPositionType, PROPVARIANT *pvDurationValue)
{
    if (!guidPositionType || !pvDurationValue) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    if (!guid_eq(*guidPositionType, GUID_NULL_)) return E_INVALIDARG;
    tt::ScopedLock l(lock_);
    memset(pvDurationValue, 0, sizeof *pvDurationValue);
    pvDurationValue->vt = VT_I8;
    pvDurationValue->hVal = duration_;
    return S_OK;
}
HRESULT WINAPI MediaItem::GetNumberOfStreams(DWORD *pdwStreamCount)
{
    if (!pdwStreamCount) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IMFPresentationDescriptor_ *pd = nullptr;
    { tt::ScopedLock l(lock_); pd = pd_; if (pd) pd->AddRef(); }
    if (!pd) { *pdwStreamCount = 0; return S_OK; }
    HRESULT hr = pd->GetStreamDescriptorCount(pdwStreamCount);
    pd->Release();
    return hr;
}
HRESULT WINAPI MediaItem::GetStreamSelection(DWORD dwStreamIndex, BOOL *pfEnabled)
{
    if (!pfEnabled) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IMFPresentationDescriptor_ *pd = nullptr;
    { tt::ScopedLock l(lock_); pd = pd_; if (pd) pd->AddRef(); }
    if (!pd) return E_INVALIDARG;
    IMFStreamDescriptor_ *sd = nullptr;
    HRESULT hr = pd->GetStreamDescriptorByIndex(dwStreamIndex, pfEnabled, &sd);
    if (sd) sd->Release();
    pd->Release();
    return hr;
}
HRESULT WINAPI MediaItem::SetStreamSelection(DWORD dwStreamIndex, BOOL fEnabled)
{
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IMFPresentationDescriptor_ *pd = nullptr;
    { tt::ScopedLock l(lock_); pd = pd_; if (pd) pd->AddRef(); }
    if (!pd) return E_INVALIDARG;
    HRESULT hr = fEnabled ? pd->SelectStream(dwStreamIndex) : pd->DeselectStream(dwStreamIndex);
    pd->Release();
    return hr;
}
HRESULT WINAPI MediaItem::GetStreamAttribute(DWORD dwStreamIndex, const GUID *guidMFAttribute, PROPVARIANT *pvValue)
{
    if (!guidMFAttribute || !pvValue) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IMFPresentationDescriptor_ *pd = nullptr;
    { tt::ScopedLock l(lock_); pd = pd_; if (pd) pd->AddRef(); }
    if (!pd) return E_INVALIDARG;
    BOOL sel = FALSE;
    IMFStreamDescriptor_ *sd = nullptr;
    HRESULT hr = pd->GetStreamDescriptorByIndex(dwStreamIndex, &sel, &sd);
    pd->Release();
    if (hr < 0 || !sd) return hr < 0 ? hr : E_INVALIDARG;
    memset(pvValue, 0, sizeof *pvValue);
    hr = sd->GetItem(*guidMFAttribute, pvValue);
    sd->Release();
    return hr;
}
HRESULT WINAPI MediaItem::GetPresentationAttribute(const GUID *guidMFAttribute, PROPVARIANT *pvValue)
{
    if (!guidMFAttribute || !pvValue) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    IMFPresentationDescriptor_ *pd = nullptr;
    { tt::ScopedLock l(lock_); pd = pd_; if (pd) pd->AddRef(); }
    if (!pd) return E_FAIL;
    memset(pvValue, 0, sizeof *pvValue);
    HRESULT hr = pd->GetItem(*guidMFAttribute, pvValue);
    pd->Release();
    return hr;
}
HRESULT WINAPI MediaItem::GetCharacteristics(DWORD *pCharacteristics)
{
    if (!pCharacteristics) return E_POINTER;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    tt::ScopedLock l(lock_);
    *pCharacteristics = characteristics_;
    return S_OK;
}
HRESULT WINAPI MediaItem::SetStreamSink(DWORD dwStreamIndex, tt::IUnknown *pMediaSink)
{
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    if (pMediaSink) pMediaSink->AddRef();   /* outside lock_ (L1) */
    tt::IUnknown *old = nullptr;
    HRESULT hr = S_OK;
    {
        tt::ScopedLock l(lock_);
        if (dwStreamIndex >= stream_sinks_.size()) {
            hr = E_INVALIDARG;
        } else {
            old = stream_sinks_[dwStreamIndex];
            stream_sinks_[dwStreamIndex] = pMediaSink;
        }
    }
    if (hr < 0) {
        if (pMediaSink) pMediaSink->Release();
        return hr;
    }
    if (old) old->Release();
    return S_OK;
}
HRESULT WINAPI MediaItem::GetMetadata(IPropertyStore_mfp **ppMetadataStore)
{
    if (!ppMetadataStore) return E_POINTER;
    *ppMetadataStore = nullptr;
    if (player_->is_shutdown()) return MF_E_SHUTDOWN;
    {
        tt::ScopedLock l(lock_);
        if (metadata_) {
            *ppMetadataStore = metadata_;
            metadata_->AddRef();
            return S_OK;
        }
    }
    using ps_create_t = HRESULT (WINAPI *)(const GUID *, void **);
    auto create_ps = mfapi<ps_create_t>("propsys", "PSCreateMemoryPropertyStore");
    if (!create_ps) return E_NOTIMPL;
    IPropertyStore_mfp *store = nullptr;
    HRESULT hr = create_ps(&IID_IPropertyStore_mf, (void **)&store);
    if (hr < 0 || !store) return hr < 0 ? hr : E_OUTOFMEMORY;
    IPropertyStore_mfp *winner = nullptr;
    {
        tt::ScopedLock l(lock_);
        if (!metadata_) {
            metadata_ = store;
            store = nullptr;
        }
        winner = metadata_;
        winner->AddRef();
    }
    if (store) store->Release();
    *ppMetadataStore = winner;
    return S_OK;
}

}   /* namespace */

static WINAPI HRESULT tt_MFPCreateMediaPlayer(const WCHAR *pwszURL, BOOL fStartPlayback, DWORD creationOptions,
                                              IMFPMediaPlayerCallback_ *pCallback, HWND hWnd,
                                              IMFPMediaPlayer_ **ppMediaPlayer)
{
    if (ppMediaPlayer) *ppMediaPlayer = nullptr;
    if (creationOptions & ~MFP_OPTION_MASK_) return E_INVALIDARG;
    if (!ppMediaPlayer) return E_POINTER;
    if (fStartPlayback && !pwszURL) return E_INVALIDARG;

    auto startup = mfapi<HRESULT (WINAPI *)(ULONG, DWORD)>("mfplat", "MFStartup");
    HRESULT hr = startup ? startup(0x00020070u /* MF_VERSION */, 0) : S_OK;
    if (hr < 0) return hr;

    MediaPlayer *player = new MediaPlayer(creationOptions, pCallback, hWnd, startup != nullptr);
    if (!player->start_worker()) {
        player->Release();
        return E_OUTOFMEMORY;
    }

    if (pwszURL) {
        MediaItem *item = nullptr;
        hr = player->create_item_sync(pwszURL, nullptr, 0, &item);
        if (hr < 0 || !item) {
            player->Release();
            return hr < 0 ? hr : E_FAIL;
        }
        {
            tt::ScopedLock l(player->lock_);
            player->pending_set_count_++;
            Cmd c;
            c.kind = C_SET_ITEM;
            c.item = item;   /* takes ownership of initial ref */
            c.auto_play = (fStartPlayback != FALSE);
            player->cmds_.push_back(std::move(c));
            pthread_cond_broadcast(&player->cond_);
        }
    }

    *ppMediaPlayer = player;
    return S_OK;
}

TT_EXPORTS("mfplay", mfplay, TT_X(MFPCreateMediaPlayer))
