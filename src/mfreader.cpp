/*
 * Media Foundation source reader (mfreadwrite.dll) on FFmpeg: MFCreateSourceReaderFromURL and
 * MFCreateSourceReaderFromByteStream open the container with libavformat; each audio and video
 * stream is a reader stream with its native (compressed) media type. Reading the native type returns
 * the packets (H.264/HEVC as Annex B, like Windows); an uncompressed current type
 * (RGB32/ARGB32/RGB24/NV12/YUY2/I420/IYUV/YV12 video, PCM/float audio, optionally another size, rate
 * or channel count) is decoded with libavcodec and converted with libswscale/libswresample. Seeking,
 * duration, stream selection, draining, flushing and the asynchronous mode
 * (MF_SOURCE_READER_ASYNC_CALLBACK) are supported. MFCreateSourceReaderFromMediaSource accepts
 * Titania's own media sources (src/mfsource.cpp).
 *
 * Without FFmpeg (or in a build without the headers) creating a reader fails with
 * MF_E_UNSUPPORTED_BYTESTREAM_TYPE. The FFmpeg plumbing is in src/mfav.cpp.
 */
#include "mf_ffmpeg.h"
#define MFREADER_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#include "com.h"
#include "mf_d3d.h"
#include "mf_dxva_ifaces.h"
#include "util/fd_io.h"
#include "util/file_url.h"
#include "util/guid.h"
#include "util/istream_read.h"
#include "util/io_threads.h"
#include "util/locked_copy.h"
#include "util/call_refs.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/plain_lock.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include <pthread.h>
#include <errno.h>
#include <sys/stat.h>
#include <deque>
#include <string>
#include <vector>
#include <algorithm>
#include <new>

constexpr DWORD FIRST_VIDEO = 0xFFFFFFFC, FIRST_AUDIO = 0xFFFFFFFD, ALL_STREAMS = 0xFFFFFFFE, MEDIASOURCE = 0xFFFFFFFF;
constexpr HRESULT MF_E_REVERSE_UNSUPPORTED_ = (HRESULT)0xC00D36D2;

namespace {
using tt::StackGuid;
template <class Fn>
static inline HRESULT with_sg(const GUID &src, Fn &&fn)
{
    StackGuid sg(src);
    if (!sg) return E_OUTOFMEMORY;
    return fn(static_cast<const GUID &>(sg));
}

static bool is_pcm_or_float_sub(const GUID &sub)
{
    return tt_guid_eq(sub, MFAudioFormat_PCM) || tt_guid_eq(sub, MFAudioFormat_Float);
}

static bool audio_params_match_native(IMFMediaType_ *type, IMFMediaType_ *nat)
{
    UINT32 nb = 0, rb = 0, nc = 0, rc = 0, ns = 0, rs = 0;
    GUID k_bps = MF_MT_AUDIO_BITS_PER_SAMPLE, k_ch = MF_MT_AUDIO_NUM_CHANNELS, k_sr = MF_MT_AUDIO_SAMPLES_PER_SECOND;
    HRESULT bhr, chr, srhr, nbhr, nchr, nsrhr;
    {
        tt::AppCall app;
        bhr = type->GetUINT32(k_bps, &rb);
        chr = type->GetUINT32(k_ch, &rc);
        srhr = type->GetUINT32(k_sr, &rs);
        nbhr = nat->GetUINT32(k_bps, &nb);
        nchr = nat->GetUINT32(k_ch, &nc);
        nsrhr = nat->GetUINT32(k_sr, &ns);
    }
    if ((nbhr >= 0 && bhr >= 0 && nb != rb) ||
        (nchr >= 0 && chr >= 0 && nc != rc) ||
        (nsrhr >= 0 && srhr >= 0 && ns != rs))
        return false;
    return true;
}

template <class R>
class ReaderRateControl final : public tt::Com<ReaderRateControl<R>, IMFRateControl_> {
    R *r_;
public:
    explicit ReaderRateControl(R *r) : r_(r) { r_->AddRef(); }
    ~ReaderRateControl() { r_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        return this->qi(*piid, out, { &IID_IMFRateControl });
    }
    HRESULT WINAPI SetRate(BOOL thin, float rate) override
    {
        if (!(rate == rate)) return MF_E_UNSUPPORTED_RATE;
        if (rate < 0.0f) return MF_E_REVERSE_UNSUPPORTED_;
        if (rate > 16.0f) return MF_E_UNSUPPORTED_RATE;
        tt::UnwindLock l(r_->lock_);
        r_->thin_ = (thin != 0);
        r_->rate_ = rate;
        return S_OK;
    }
    HRESULT WINAPI GetRate(BOOL *thin, float *rate) override
    {
        if (!rate || !tt_mem_writable(rate, sizeof(*rate))) return E_POINTER;
        if (thin && !tt_mem_writable(thin, sizeof(*thin))) return E_POINTER;
        bool t = false;
        float v = 1.0f;
        {
            tt::UnwindLock l(r_->lock_);
            t = r_->thin_;
            v = r_->rate_;
        }
        if (thin) *thin = t ? TRUE : FALSE;
        *rate = v;
        return S_OK;
    }
};

template <class R>
class ReaderRateSupport final : public tt::Com<ReaderRateSupport<R>, IMFRateSupport_> {
    R *r_;
public:
    explicit ReaderRateSupport(R *r) : r_(r) { r_->AddRef(); }
    ~ReaderRateSupport() { r_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        return this->qi(*piid, out, { &IID_IMFRateSupport });
    }
    HRESULT WINAPI GetSlowestRate(int dir, BOOL thin, float *rate) override
    {
        (void)thin;
        if (!rate || !tt_mem_writable(rate, sizeof(*rate))) return E_POINTER;
        *rate = 0.0f;
        return dir ? MF_E_REVERSE_UNSUPPORTED_ : S_OK;
    }
    HRESULT WINAPI GetFastestRate(int dir, BOOL thin, float *rate) override
    {
        (void)thin;
        if (!rate || !tt_mem_writable(rate, sizeof(*rate))) return E_POINTER;
        *rate = 0.0f;
        if (dir) return MF_E_REVERSE_UNSUPPORTED_;
        *rate = 16.0f;
        return S_OK;
    }
    HRESULT WINAPI IsRateSupported(BOOL thin, float rate, float *nearest) override
    {
        (void)thin;
        if (!(rate == rate)) {
            if (nearest && tt_mem_writable(nearest, sizeof(*nearest))) *nearest = 1.0f;
            return MF_E_UNSUPPORTED_RATE;
        }
        if (nearest && tt_mem_writable(nearest, sizeof(*nearest))) *nearest = rate < 0.0f ? 0.0f : (rate > 16.0f ? 16.0f : rate);
        if (rate < 0.0f) return MF_E_REVERSE_UNSUPPORTED_;
        return rate > 16.0f ? MF_E_UNSUPPORTED_RATE : S_OK;
    }
};

template <class R>
static HRESULT reader_rate_service(R *r, const GUID &iid_g, void **out)
{
    if (tt_guid_eq(iid_g, IID_IMFRateControl)) {
        auto *rc = new (std::nothrow) ReaderRateControl<R>(r);
        if (!rc) return E_OUTOFMEMORY;
        *out = static_cast<IMFRateControl_ *>(rc);
        return S_OK;
    }
    if (tt_guid_eq(iid_g, IID_IMFRateSupport)) {
        auto *rs = new (std::nothrow) ReaderRateSupport<R>(r);
        if (!rs) return E_OUTOFMEMORY;
        *out = static_cast<IMFRateSupport_ *>(rs);
        return S_OK;
    }
    return E_NOINTERFACE;
}

template <class R>
class ReaderGetService final : public tt::Com<ReaderGetService<R>, IMFGetService_> {
    R *r_;
public:
    explicit ReaderGetService(R *r) : r_(r) { r_->AddRef(); }
    ~ReaderGetService() { r_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        return this->qi(*piid, out, { &IID_IMFGetService });
    }
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        GUID svc_g{}, iid_g{};
        if (!tt_probe_guid_ref(service, &svc_g) || !tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
        if (tt_guid_eq(svc_g, MF_RATE_CONTROL_SERVICE)) return reader_rate_service(r_, iid_g, out);
        return MF_E_UNSUPPORTED_SERVICE;
    }
};
}
extern HRESULT tt_mf_open_media_url(const WCHAR *url, IMFByteStream_ **out);   /* mfsource.cpp */
enum : DWORD { RF_ERROR = 1, RF_ENDOFSTREAM = 2, RF_CURRENTMEDIATYPECHANGED = 0x20 };
namespace {
struct ReadRequest { DWORD stream, flags; bool flush; };   /* flush: an asynchronous Flush, run in order */
/* Asynchronous mode (MF_SOURCE_READER_ASYNC_CALLBACK) of both readers: their queued reads and flushes run in order on
 * one MF work item at a time and answer through OnReadSample / OnFlush. R has lock_, callback_, requests_, worker_,
 * flushes_, flush_locked(stream) and read_one(...) (takes lock_ itself). */
template <class R> void async_worker(void *p)
{
    R *r = (R *)p;
    tt::CallRefs refs;
    tt::UnwindUndo w_undo(nullptr, [](void *arg) {
        if (!arg) return;
        R *x = (R *)arg;
        tt::PlainAnyLock l(x->lock_);
        x->in_flight_ = false;
        x->worker_ = false;
        x->flushes_ = 0;
        x->requests_abandoned_ = true;
    }, /*at_end=*/true);
    {
        tt::NoStop ns;
        w_undo.held((void *)r);
    }
    refs.hold(r);
    for (;;) {
        ReadRequest q;
        {
            /* SourceReader::lock_ is an unregistered recursive mutex: UnwindLock prevents PlainLock deadlock
             * on TerminateThread, and NoStop keeps worker_=false + w_undo.end() atomic (H48-TER-07). */
            tt::UnwindLock l(r->lock_);
            tt::NoStop ns;
            r->clear_abandoned_requests_locked();
            if (r->requests_.empty()) { r->worker_ = false; w_undo.end(); break; }
            q = r->requests_.front();
            r->requests_.pop_front();
            if (q.flush) { r->flush_locked(q.stream); r->flushes_--; r->in_flight_ = true; }
            else r->in_flight_ = true;
        }
        if (q.flush) {   /* after the reads before it, before those after it; OnFlush on this thread */
            r->post_flush(q.stream);
            { tt::UnwindLock l(r->lock_); tt::NoStop ns; r->in_flight_ = false; }
            { tt::AppCall app; r->callback_->OnFlush(q.stream); }
            continue;
        }
        DWORD actual = 0, flags = 0; LONGLONG ts = 0; IMFSample_ *s = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = r->read_one(q.stream, q.flags, &actual, &flags, &ts, &s); }
        if (s) refs.hold(s, [](void *x) { tt::AppCall app; ((IMFSample_ *)x)->Release(); });
        { tt::UnwindLock l(r->lock_); tt::NoStop ns; r->in_flight_ = false; }
        { tt::AppCall app; r->callback_->OnReadSample(hr, actual, flags, ts, s); }
        if (s) refs.undo(s);
    }
}
/* under r->lock_: claims the worker slot unless one runs; caller calls tt_mf_queue_work off lock_ */
template <class R> bool async_kick_locked(R *r)
{
    if (r->worker_) return false;
    r->worker_ = true;
    r->AddRef();
    return true;
}

static HRESULT resolve_reader_transform(tt::IUnknown *transform, tt_mf_ifaces::ComRef<IMFTransform_> **out_ref)
{
    *out_ref = nullptr;
    if (!transform) return E_POINTER;
    if (!tt_probe_com_iface(transform, 3, true)) return E_INVALIDARG;
    IMFTransform_ *mft = nullptr;
    HRESULT hr = with_sg(IID_IMFTransform, [&](const GUID &g) { tt::AppCall app; return transform->QueryInterface(g, (void **)&mft); });
    tt::CallRefs mft_refs;
    if (hr >= 0 && mft) {
        mft_refs.hold(mft, [](void *p) { tt::com_release_safe((IMFTransform_ *)p); });
    } else {
        mft = nullptr;
        IMFActivate_ *act = nullptr;
        HRESULT ahr = with_sg(IID_IMFActivate, [&](const GUID &g) { tt::AppCall app; return transform->QueryInterface(g, (void **)&act); });
        if (ahr >= 0 && act) {
            tt::CallRefs act_refs;
            act_refs.hold(act, [](void *p) { tt::com_release_safe((IMFActivate_ *)p); });
            if (!tt_probe_com_iface(act, 34, true)) return E_INVALIDARG;
            hr = with_sg(IID_IMFTransform, [&](const GUID &g) { tt::AppCall app; return act->ActivateObject(g, (void **)&mft); });
            if (hr >= 0 && mft) mft_refs.hold(mft, [](void *p) { tt::com_release_safe((IMFTransform_ *)p); });
        }
    }
    if (hr < 0 || !mft) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(mft, 26, true)) return E_INVALIDARG;
    mft_refs.give(mft);
    auto *ref = tt_mf_ifaces::ComRef<IMFTransform_>::adopt(mft);
    if (!ref) return E_OUTOFMEMORY;
    *out_ref = ref;
    return S_OK;
}

static tt_mf_ifaces::IMFSourceReaderCallback2_ *qi_reader_callback2(IMFSourceReaderCallback_ *cb)
{
    if (!cb) return nullptr;
    tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
    HRESULT qhr = with_sg(tt_mf_ifaces::IID_IMFSourceReaderCallback2,
                          [&](const GUID &g) { tt::AppCall app; return cb->QueryInterface(g, (void **)&cb2); });
    if (qhr >= 0 && cb2) {
        if (tt_probe_com_iface(cb2, 8, true)) return cb2;
        tt::com_release_safe(cb2);
    }
    return nullptr;
}
}   /* namespace */

#ifdef TT_HAVE_FFMPEG
namespace {

static size_t av_pkt_bytes(const AVPacket *p) { return (p && p->size > 0) ? (size_t)p->size : 0u; }

struct Stream {
    int av_index;
    AVStream *st;
    bool video, selected;
    IMFMediaType_ *native = nullptr, *current = nullptr;
    bool decode = false;                 /* current type is uncompressed */
    AVCodecContext *dec = nullptr;
    bool raw = false;                    /* uncompressed video without a decoder: frames over the packets */
    TtAvOut *out = nullptr;              /* the uncompressed output format */
    TtAvAnnexB annexb;                   /* native H.264/HEVC packets -> Annex B */
    std::deque<AVPacket *> packets;      /* demuxed, not yet consumed */
    size_t packet_bytes = 0;
    bool demux_eof = false, flushed = false, swr_flushed = false, eos = false, type_changed = false;
    bool clear_pending = false;          /* set under lock_ on deselect; drained under io_lock_ */
    tt_mf_ifaces::ComRef<IMFTransform_> *dec_mft = nullptr;
    std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *> transforms;
};

static const GUID *decoder_mft_clsid(const GUID &sub)
{
    if (tt_guid_eq(sub, MFVideoFormat_H264)) return &CLSID_MSH264DecoderMFT;
    if (tt_guid_eq(sub, MFVideoFormat_HEVC)) return &CLSID_MSH265DecoderMFT;
    if (tt_guid_eq(sub, MFVideoFormat_WMV3)) return &CLSID_CWMVDecMediaObject;
    if (tt_guid_eq(sub, MFAudioFormat_AAC)) return &CLSID_MSAACDecMFT;
    if (tt_guid_eq(sub, MFAudioFormat_MP3)) return &CLSID_CMP3DecMediaObject;
    if (tt_guid_eq(sub, MFAudioFormat_WMAudioV8)) return &CLSID_CWMADecMediaObject;
    return nullptr;
}

static std::string reader_mime_type(const AVFormatContext *fmt)
{
    if (!fmt || !fmt->iformat) return {};
    if (fmt->iformat->mime_type && fmt->iformat->mime_type[0]) {
        std::string m = fmt->iformat->mime_type;
        m = m.substr(0, m.find(','));
        if (!m.empty()) return m;
    }
    if (tt_av_is_mp4_format(fmt)) return "video/mp4";
    return {};
}

struct DxgiLockState {
    IMFDXGIDeviceManager_ *mgr;
    HANDLE h;
    void *dev;
    bool locked;
    static void cleanup(void *x)
    {
        auto *d = static_cast<DxgiLockState *>(x);
        if (!d) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(d, cleanup);
            if (d->locked) {
                d->locked = false;
                if (d->h && d->mgr) { tt::AppCall app; d->mgr->UnlockDevice(d->h, FALSE); }
            }
            if (HANDLE h = d->h) {
                d->h = nullptr;
                if (d->mgr) { tt::AppCall app; d->mgr->CloseDeviceHandle(h); }
            }
            if (void *dev = d->dev) {
                d->dev = nullptr;
                tt::com_release_safe(tt_d3d::unk(dev));
            }
            rearm.end();
        }
        delete d;
    }
};

template <typename T>
static inline bool mfreader_deque_probe(const std::deque<T> &dq, size_t add = 1u) noexcept
{
    if (!add) return true;
    constexpr size_t chunk = sizeof(T) < 512u ? 512u : sizeof(T);
    constexpr size_t per_chunk = chunk / sizeof(T) ? chunk / sizeof(T) : 1u;
    size_t add_chunks = 0, bytes = 0, total_chunks = 0, map_slots = 0, map_bytes = 0, total = 0;
    if (__builtin_add_overflow((add - 1u) / per_chunk, (size_t)2u, &add_chunks) ||
        __builtin_mul_overflow(add_chunks, chunk, &bytes) ||
        __builtin_add_overflow(dq.size() / per_chunk + 1u, add_chunks, &total_chunks) ||
        __builtin_add_overflow(total_chunks, (size_t)8u, &total_chunks) ||
        __builtin_mul_overflow(total_chunks, (size_t)4u, &map_slots) ||
        __builtin_add_overflow(map_slots, (size_t)2u, &map_slots) ||
        __builtin_mul_overflow(map_slots, sizeof(void *), &map_bytes) ||
        __builtin_add_overflow(bytes, map_bytes, &total) ||
        __builtin_add_overflow(total, (size_t)128u, &total))
        return false;
    return tt::try_alloc_probe(total);
}

class SourceReader final : public tt::Com<SourceReader, tt_mf_ifaces::IMFSourceReaderEx_> {
    /* Lock order: io_lock_ -> lock_ -> tex_lock_. lock_ is short-hold state only (never held across
     * FFmpeg demux/decode/seek or guest IMFByteStream I/O); io_lock_ serializes FFmpeg container/codecs. */
    tt::CallMutex io_lock_;
    tt::CallMutex lock_;
    using UnwindLock = tt::UnwindLock<tt::CallMutex>;
    AVFormatContext *fmt_ = nullptr;
    AVIOContext *io_ = nullptr;
    IMFByteStream_ *bytes_ = nullptr;
    IMFAttributes_ *attrs_ = nullptr;
    std::vector<Stream> streams_;
    IMFSourceReaderCallback_ *callback_ = nullptr;   /* asynchronous mode */
    tt_mf_ifaces::IMFSourceReaderCallback2_ *callback2_ = nullptr;
    std::deque<ReadRequest> requests_;
    bool worker_ = false, in_flight_ = false, requests_abandoned_ = false;
    void clear_abandoned_requests_locked() { if (requests_abandoned_) { requests_.clear(); requests_abandoned_ = false; } }
    int flushes_ = 0;                                /* asynchronous flushes queued, not yet done */
    pthread_mutex_t tex_lock_ = PTHREAD_MUTEX_INITIALIZER;   /* guards pool_ & dxgi_stage_ outside lock_ */
    IMFDXGIDeviceManager_ *dxgi_ = nullptr;          /* MF_SOURCE_READER_D3D_MANAGER: video into D3D11 textures */
    TtTexturePool *pool_ = nullptr;
    tt::TryBuf dxgi_stage_;                          /* reused CPU upload buffer for DXGI video frames */
    UINT bind_extra_ = 0;                            /* MF_SA_D3D11_BINDFLAGS */
    UINT misc_flags_ = 0;                            /* MF_SA_D3D11_SHARED / MF_SA_D3D11_SHARED_WITHOUT_MUTEX */
    float rate_ = 1.0f;
    bool thin_ = false;
    bool has_file_size_ = false;
    ULONGLONG file_size_ = 0;
    struct TexSpec {
        AVPixelFormat pix = AV_PIX_FMT_NONE;
        int w = 0, h = 0;
        UINT bind = 0, misc = 0;
        bool want = false;
        tt_mf_ifaces::ComRef<IMFTransform_> *dec_mft = nullptr;
        tt::TryBuf stage;
    };
    static UINT dxgi_pix_format(AVPixelFormat pix, int w, int h)
    {
        UINT fmt = pix == AV_PIX_FMT_NV12 ? (UINT)DXGI_NV12_
                 : pix == AV_PIX_FMT_BGR0 ? (UINT)DXGI_B8G8R8X8_UNORM_
                 : pix == AV_PIX_FMT_BGRA ? (UINT)DXGI_B8G8R8A8_UNORM_
                 : pix == AV_PIX_FMT_RGBA ? (UINT)DXGI_R8G8B8A8_UNORM_
                 : pix == AV_PIX_FMT_YUYV422 ? (UINT)DXGI_YUY2_ : 0u;
        if (!fmt || w <= 0 || h <= 0) return 0u;
        if ((fmt == DXGI_NV12_ && ((w | h) & 1)) || (fmt == DXGI_YUY2_ && (w & 1))) return 0u;
        return fmt;
    }
    HRESULT convert_frame(Stream &s, AVFrame *f, IMFSample_ **out, TexSpec *tex)
    {
        if (dxgi_ && s.out->video && tex && dxgi_pix_format(s.out->pix, s.out->w, s.out->h)) {
            tt::TryBuf stage;
            { tt::ScopedLock tl(tex_lock_); stage.swap(dxgi_stage_); }
            LONGLONG ts = 0, dur = 0;
            HRESULT hr = tt_av_convert_video_raw(*s.out, f, s.st->time_base, fps(s), stage, &ts, &dur, s.out->flip_out);
            if (hr < 0) {
                tt::ScopedLock tl(tex_lock_);
                if (stage.capacity() > dxgi_stage_.capacity()) dxgi_stage_.swap(stage);
                return hr;
            }
            IMFSample_ *smp = nullptr;
            hr = tt_mf_create_sample(&smp);
            if (hr < 0) {
                tt::ScopedLock tl(tex_lock_);
                if (stage.capacity() > dxgi_stage_.capacity()) dxgi_stage_.swap(stage);
                return hr;
            }
            smp->SetSampleTime(ts);
            if (dur > 0) smp->SetSampleDuration(dur);
            smp->SetUINT32(MFSampleExtension_CleanPoint, 1);
            *out = smp;
            tt_mf_ifaces::ComRef<IMFTransform_> *mft = nullptr;
            UINT b_ex = 0, m_fl = 0;
            {
                UnwindLock l(lock_);
                mft = s.dec_mft ? s.dec_mft : (!s.transforms.empty() ? s.transforms[0] : nullptr);
                if (mft) mft->grab();
                b_ex = bind_extra_;
                m_fl = misc_flags_;
            }
            tex->pix = s.out->pix;
            tex->w = s.out->w;
            tex->h = s.out->h;
            tex->bind = b_ex;
            tex->misc = m_fl;
            tex->want = true;
            tex->dec_mft = mft;
            tex->stage.swap(stage);
            return S_OK;
        }
        HRESULT hr = tt_av_convert(*s.out, f, s.st->time_base, fps(s), out);
        if (hr >= 0 && dxgi_ && s.out->video && tex) {
            tt_mf_ifaces::ComRef<IMFTransform_> *mft = nullptr;
            UINT b_ex = 0, m_fl = 0;
            {
                UnwindLock l(lock_);
                mft = s.dec_mft ? s.dec_mft : (!s.transforms.empty() ? s.transforms[0] : nullptr);
                if (mft) mft->grab();
                b_ex = bind_extra_;
                m_fl = misc_flags_;
            }
            tex->pix = s.out->pix;
            tex->w = s.out->w;
            tex->h = s.out->h;
            tex->bind = b_ex;
            tex->misc = m_fl;
            tex->want = true;
            tex->dec_mft = mft;
        }
        return hr;
    }
    AVFrame *frame_ = nullptr;                       /* persistent reusable decode frame */
    std::vector<uint8_t> nal_tmp_;                   /* persistent scratch for Annex B conversion */
    friend class ReaderRateControl<SourceReader>;
    friend class ReaderRateSupport<SourceReader>;

    Stream *stream(DWORD i)
    {
        if (i == FIRST_VIDEO || i == FIRST_AUDIO) {
            for (auto &s : streams_) if (s.video == (i == FIRST_VIDEO)) return &s;
            return nullptr;
        }
        return i < streams_.size() ? &streams_[i] : nullptr;
    }
    DWORD index_of(const Stream *s) { return (DWORD)(s - streams_.data()); }

    void clear_packets(Stream &s)
    {
        for (AVPacket *p : s.packets) av.av_packet_free(&p);
        s.packets.clear();
        s.packet_bytes = 0;
    }
    bool push_packet(Stream &s, AVPacket *p)
    {
        if (!mfreader_deque_probe(s.packets, 1u)) return false;
        size_t sz = av_pkt_bytes(p);
        s.packets.push_back(p);
        s.packet_bytes += sz;
        return true;
    }
    AVPacket *pop_packet(Stream &s)
    {
        AVPacket *p = s.packets.front();
        s.packets.pop_front();
        size_t sz = av_pkt_bytes(p);
        s.packet_bytes = s.packet_bytes > sz ? s.packet_bytes - sz : 0;
        return p;
    }

    void drain_clear_pending_io()
    {
        bool any = false;
        {
            UnwindLock l(lock_);
            for (auto &s : streams_) {
                if (s.clear_pending) { s.clear_pending = false; any = true; }
            }
        }
        if (!any) return;
        for (auto &s : streams_) {
            bool sel = false;
            { UnwindLock l(lock_); sel = s.selected; }
            if (!sel) clear_packets(s);
        }
    }

    /* reads one packet from the container into its stream's queue; false at the end (io_lock_ held, lock_ NOT held) */
    bool demux()
    {
        AVPacket *p = av.av_packet_alloc();
        int r = p ? av.av_read_frame(fmt_, p) : AVERROR(ENOMEM);   /* out of memory ends the stream */
        if (r < 0) {
            av.av_packet_free(&p);
            for (auto &s : streams_) s.demux_eof = true;
            return false;
        }
        for (auto &s : streams_)
            if (s.av_index == p->stream_index) {
                bool sel = false;
                { UnwindLock l(lock_); sel = s.selected; }
                if (sel) {
                    if (!push_packet(s, p)) {
                        av.av_packet_free(&p);
                        for (auto &st : streams_) st.demux_eof = true;
                        return false;
                    }
                    return true;
                }
                break;
            }
        av.av_packet_free(&p);
        return true;
    }
    AVRational fps(const Stream &s) { return s.st->avg_frame_rate.num ? s.st->avg_frame_rate : s.st->r_frame_rate; }

    /* the next sample of a stream: S_OK with *out, S_FALSE at its end */
    HRESULT next_sample(Stream &s, IMFSample_ **out, TexSpec *tex)
    {
        *out = nullptr;
        if (tex) tex->want = false;
        if (s.eos) return S_FALSE;
        if (!s.decode) {   /* the native type: packets as they are */
            while (s.packets.empty() && !s.demux_eof) demux();
            if (s.packets.empty()) { s.eos = true; return S_FALSE; }
            AVPacket *p = pop_packet(s);
            LONGLONG ts = tt_av_to_100ns(p->pts != AV_NOPTS_VALUE ? p->pts : p->dts, s.st->time_base);
            bool key = p->flags & AV_PKT_FLAG_KEY;
            HRESULT hr;
            if (s.annexb.nal_len) {
                s.annexb.convert(p->data, p->size, &nal_tmp_, key);
                hr = tt_av_sample(nal_tmp_.data(), nal_tmp_.size(), ts, tt_av_to_100ns(p->duration, s.st->time_base), out);
            } else hr = tt_av_sample(p->data, (size_t)p->size, ts, tt_av_to_100ns(p->duration, s.st->time_base), out);
            if (hr >= 0 && key) (*out)->SetUINT32(MFSampleExtension_CleanPoint, 1);
            av.av_packet_free(&p);
            return hr;
        }
        if (!frame_) frame_ = av.av_frame_alloc();
        if (!frame_) return E_OUTOFMEMORY;
        while (s.raw) {
            while (s.packets.empty() && !s.demux_eof) demux();
            if (s.packets.empty()) { s.eos = true; return S_FALSE; }
            AVPacket *p = pop_packet(s);
            bool got = tt_av_raw_frame(s.st->codecpar, p, frame_);   /* a short packet is dropped */
            HRESULT hr = got ? convert_frame(s, frame_, out, tex) : S_OK;
            av.av_frame_unref(frame_);
            av.av_packet_free(&p);
            if (!got) continue;
            return hr;
        }
        for (;;) {
            av.av_frame_unref(frame_);
            int r = av.avcodec_receive_frame(s.dec, frame_);
            if (r == 0) {
                HRESULT hr = convert_frame(s, frame_, out, tex);
                av.av_frame_unref(frame_);
                return hr;
            }
            if (r == AVERROR_EOF) {
                if (s.out && !s.out->video && s.out->swr && !s.swr_flushed) {
                    s.swr_flushed = true;
                    int bps = av.av_get_bytes_per_sample(s.out->sfmt) * s.out->channels;
                    int out_n = av.swr_get_out_samples(s.out->swr, 0);
                    if (bps > 0 && s.out->rate > 0 && out_n > 0 && out_n <= INT_MAX - 32) {
                        int max = out_n + 32;
                        if ((size_t)max <= SIZE_MAX / (size_t)bps) {
                            size_t need = (size_t)max * (size_t)bps;
                            if (need > 0xFFFFFFFFu) return E_OUTOFMEMORY;
                            IMFMediaBuffer_ *b = nullptr;
                            HRESULT bhr = tt_mf_create_memory_buffer((DWORD)need, &b);
                            if (bhr < 0) return bhr;
                            BYTE *bp = nullptr;
                            if (b->Lock(&bp, nullptr, nullptr) < 0) { b->Release(); return E_FAIL; }
                            uint8_t *outp = bp;
                            int got = av.swr_convert(s.out->swr, &outp, max, nullptr, 0);
                            b->Unlock();
                            if (got > 0) {
                                b->SetCurrentLength((DWORD)((size_t)got * (size_t)bps));
                                IMFSample_ *smp = nullptr;
                                HRESULT fhr = tt_mf_create_sample(&smp);
                                if (fhr < 0) { b->Release(); return fhr; }
                                smp->AddBuffer(b);
                                b->Release();
                                LONGLONG ts = s.out->next_ts >= 0 ? s.out->next_ts : 0;
                                LONGLONG dur = (LONGLONG)((double)got * 1e7 / s.out->rate);
                                s.out->next_ts = ts + dur;
                                smp->SetSampleTime(ts);
                                if (dur > 0) smp->SetSampleDuration(dur);
                                smp->SetUINT32(MFSampleExtension_CleanPoint, 1);
                                *out = smp;
                                return S_OK;
                            }
                            b->Release();
                        }
                    }
                }
                s.eos = true;
                return S_FALSE;
            }
            if (r != AVERROR(EAGAIN)) return E_FAIL;
            /* the decoder wants input */
            while (s.packets.empty() && !s.demux_eof) demux();
            if (!s.packets.empty()) {
                AVPacket *p = pop_packet(s);
                av.avcodec_send_packet(s.dec, p);
                av.av_packet_free(&p);
            } else if (!s.flushed) { av.avcodec_send_packet(s.dec, nullptr); s.flushed = true; }
            else { s.eos = true; return S_FALSE; }
        }
    }

    /* with a DXGI device manager: the decoded frame moves into a texture of the manager's D3D11 device
     * (from reusable stage buffer directly into the texture pool, avoiding per-frame CPU IMFMediaBuffer churn).
     * Runs outside io_lock_ & lock_ (never nests lock_ -> LockDevice). */
    void to_texture(TexSpec &o, IMFSample_ *smp)
    {
        tt::TryBuf *stage = nullptr;
        if (o.stage.capacity()) {
            stage = new (std::nothrow) tt::TryBuf();
            if (!stage) {
                tt::ScopedLock tl(tex_lock_);
                if (o.stage.capacity() > dxgi_stage_.capacity()) dxgi_stage_.swap(o.stage);
                o.stage.reset();
                return;
            }
            stage->swap(o.stage);
        }
        tt::UnwindUndo stage_undo(stage, [](void *x) {
            if (x && !tt_unwind_ending) delete static_cast<tt::TryBuf *>(x);
        });
        auto give_back_stage = [&]() {
            if (stage) {
                if (stage->capacity()) {
                    tt::ScopedLock tl(tex_lock_);
                    if (stage->capacity() > dxgi_stage_.capacity()) dxgi_stage_.swap(*stage);
                }
                stage_undo.end();
                delete stage;
                stage = nullptr;
            } else {
                stage_undo.end();
            }
        };
        auto attach_cpu_fallback = [&]() {
            if (!stage || stage->empty()) return;
            IMFMediaBuffer_ *fb = nullptr;
            if (tt_mf_create_memory_buffer((DWORD)stage->size(), &fb) >= 0 && fb) {
                BYTE *fp = nullptr;
                if (fb->Lock(&fp, nullptr, nullptr) >= 0 && fp) {
                    memcpy(fp, stage->bytes(), stage->size());
                    fb->Unlock();
                    fb->SetCurrentLength((DWORD)stage->size());
                    smp->AddBuffer(fb);
                }
                fb->Release();
            }
        };
        if (!dxgi_) { attach_cpu_fallback(); give_back_stage(); return; }
        UINT fmt = dxgi_pix_format(o.pix, o.w, o.h);
        if (!fmt) { attach_cpu_fallback(); give_back_stage(); return; }
        tt::SelfPin<SourceReader> self_pin(this);
        tt::CallRefs refs;
        UINT bind_ov = o.bind, misc_ov = o.misc;
        if (o.dec_mft && o.dec_mft->ptr && tt_probe_com_slots(o.dec_mft->ptr, { 10 }, false)) {
            IMFAttributes_ *osa = nullptr;
            HRESULT ohr;
            { tt::AppCall app; ohr = o.dec_mft->ptr->GetOutputStreamAttributes(0, &osa); }
            if (ohr >= 0 && osa) {
                refs.hold(osa, [](void *x) { tt::com_release_safe(static_cast<IMFAttributes_ *>(x)); });
                if (tt_probe_com_slots(osa, { 7 }, true)) {
                    UINT32 b32 = 0;
                    if (with_sg(MF_SA_D3D11_BINDFLAGS, [&](const GUID &g) { tt::AppCall app; return osa->GetUINT32(g, &b32); }) >= 0 && b32) bind_ov = b32;
                    UINT m32 = 0;
                    if (tt_mf_d3d11_shared_misc(osa, &m32)) misc_ov = m32;
                }
                refs.undo(osa);
            }
        }
        IMFMediaBuffer_ *mem = nullptr, *tex = nullptr;
        const BYTE *p = nullptr;
        bool from_stage = stage && !stage->empty();
        if (from_stage) {
            p = stage->bytes();
        } else {
            BYTE *mp = nullptr; DWORD len = 0;
            if (smp->GetBufferByIndex(0, &mem) < 0 || !mem) { give_back_stage(); return; }
            refs.hold(mem);
            if (mem->Lock(&mp, nullptr, &len) < 0) { give_back_stage(); return; }
            refs.locked(mem);
            p = mp;
        }
        DxgiLockState *ds = new (std::nothrow) DxgiLockState{ dxgi_, nullptr, nullptr, false };
        if (!ds) { if (from_stage) attach_cpu_fallback(); give_back_stage(); return; }
        refs.hold(ds, DxgiLockState::cleanup);
        GUID d3d11_iid = IID_ID3D11Device;
        HANDLE h = nullptr;
        void *dev = nullptr;
        HRESULT hr = S_OK;
        { tt::AppCall app; hr = dxgi_->OpenDeviceHandle(&h); }
        ds->h = h;
        if (hr >= 0 && ds->h) {
            { tt::AppCall app; hr = dxgi_->LockDevice(ds->h, d3d11_iid, &dev, TRUE); }
            if (dev) ds->dev = dev;
            if (hr == MF_E_DXGI_NEW_VIDEO_DEVICE) {   /* the application reset the device: a handle on the new one */
                HANDLE old_h = ds->h;
                ds->h = nullptr;
                if (ds->dev) { void *od = ds->dev; ds->dev = nullptr; tt::com_release_safe(tt_d3d::unk(od)); }
                { tt::AppCall app; dxgi_->CloseDeviceHandle(old_h); }
                h = nullptr;
                { tt::AppCall app; hr = dxgi_->OpenDeviceHandle(&h); }
                ds->h = h;
                if (hr >= 0 && ds->h) {
                    dev = nullptr;
                    { tt::AppCall app; hr = dxgi_->LockDevice(ds->h, d3d11_iid, &dev, TRUE); }
                    if (dev) ds->dev = dev;
                }
            }
            if (hr >= 0 && ds->h) {
                ds->locked = true;
                /* the reader writes through the application's immediate context from its own thread, while the
                 * application renders with it. Microsoft's docs tell applications to turn on the device's multithread
                 * protection for this; games forget it, and DXVK's context is unprotected by default. A Titania
                 * safeguard: on every lock, because the application may turn it off again or reset the device. */
                tt_d3d::protect(ds->dev);
                UINT pitch = fmt == DXGI_NV12_ ? (UINT)o.w
                           : fmt == DXGI_YUY2_ ? (((UINT)o.w + 1u) / 2u) * 4u
                           : (UINT)o.w * 4u;
                UINT bind = bind_ov ? bind_ov : D3D11_BIND_SHADER_RESOURCE_ | ((fmt == DXGI_NV12_ || fmt == DXGI_YUY2_) ? 0u : (UINT)D3D11_BIND_RENDER_TARGET_);
                TtTexturePool *pool = nullptr;
                {
                    tt::ScopedLock tl(tex_lock_);
                    if (!pool_) pool_ = tt_mf_texture_pool_create();
                    pool = pool_;
                }
                if (pool) {
                    tt::AppCall app;   /* the program's device */
                    tt_mf_texture_pool_buffer_ex(pool, ds->dev, (UINT)o.w, (UINT)o.h, fmt, bind, misc_ov, p, pitch, &tex);
                }
            }
        }
        if (tex) refs.hold(tex);
        refs.undo(ds);
        if (mem) {
            refs.undo(mem);   /* Unlock */
            refs.undo(mem);   /* Release */
        }
        if (!tex) {
            if (from_stage) attach_cpu_fallback();
            give_back_stage();
            return;
        }
        if (!from_stage) smp->RemoveAllBuffers();
        smp->AddBuffer(tex);
        give_back_stage();
    }

    /* runs under io_lock_ (lock_ taken only briefly for stream selection / flags) */
    HRESULT read_locked(DWORD index, DWORD flags, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample, TexSpec *tex)
    {
        *actual = index; *sflags = 0; *ts = 0; *sample = nullptr;
        if (tex) tex->want = false;
        drain_clear_pending_io();
        Stream *s = nullptr;
        bool type_ch = false;
        {
            UnwindLock l(lock_);
            if (index == ALL_STREAMS) {   /* MF_SOURCE_READER_ANY_STREAM: the stream with data first, else the next to read */
                for (auto &x : streams_) if (x.selected && !x.eos && !x.packets.empty()) { s = &x; break; }
                if (!s) for (auto &x : streams_) if (x.selected && !x.eos) { s = &x; break; }
                if (!s) { *sflags = RF_ENDOFSTREAM; *actual = 0; return S_OK; }
            } else {
                s = stream(index);
                if (!s) { *sflags = RF_ERROR; return MF_E_INVALIDSTREAMNUMBER; }
                if (!s->selected) { *sflags = RF_ERROR; return MF_E_INVALIDREQUEST; }
            }
            type_ch = s->type_changed;
            s->type_changed = false;
        }
        *actual = index_of(s);
        if (flags & 1 /* MF_SOURCE_READER_CONTROLF_DRAIN */) {
            if (s->decode && s->dec && !s->flushed) { av.avcodec_send_packet(s->dec, nullptr); s->flushed = true; }
        }
        if (type_ch) *sflags |= RF_CURRENTMEDIATYPECHANGED;
        HRESULT hr = next_sample(*s, sample, tex);
        if (hr < 0) { *sflags |= RF_ERROR; return hr; }
        if (hr == S_FALSE) { *sflags |= RF_ENDOFSTREAM; return S_OK; }
        (*sample)->GetSampleTime(ts);
        return S_OK;
    }

    HRESULT read_one(DWORD index, DWORD flags, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample, bool want_tex = true)
    {
        TexSpec tex = {};
        HRESULT hr;
        {
            UnwindLock l(io_lock_);   /* serializes FFmpeg I/O & decode without holding state lock_ */
            hr = read_locked(index, flags, actual, sflags, ts, sample, want_tex ? &tex : nullptr);
        }
        tt::CallRefs tex_refs;
        if (tex.dec_mft) tex_refs.hold(tex.dec_mft, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
        if (hr >= 0 && want_tex && tex.want && *sample) to_texture(tex, *sample);
        return hr;
    }
    template <class R> friend void async_worker(void *);
    template <class R> friend bool async_kick_locked(R *);

public:
    LONG sr_refs_ = 1;
    AVFormatContext *format() const { return fmt_; }
    AVStream *av_stream(DWORD i) const { return i < streams_.size() ? streams_[i].st : nullptr; }
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<SourceReader *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb, false, true);
            while (!self->streams_.empty()) {
                auto &s = self->streams_.back();
                self->clear_packets(s);
                if (s.dec) av.avcodec_free_context(&s.dec);
                if (auto *o = s.out) { s.out = nullptr; delete o; }
                if (auto *x = s.native) { s.native = nullptr; tt::com_release_safe(x); }
                if (auto *x = s.current) { s.current = nullptr; tt::com_release_safe(x); }
                if (auto *x = s.dec_mft) { s.dec_mft = nullptr; x->drop(); }
                while (!s.transforms.empty()) {
                    auto *t = s.transforms.back();
                    s.transforms.pop_back();
                    if (t) t->drop();
                }
                self->streams_.pop_back();
            }
            tt_av_close(&self->fmt_, &self->io_);
            if (self->frame_) av.av_frame_free(&self->frame_);
            if (auto *x = self->bytes_) { self->bytes_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->attrs_) { self->attrs_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->callback2_) { self->callback2_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->callback_) { self->callback_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->pool_) { self->pool_ = nullptr; tt_mf_texture_pool_release(x); }
            if (auto *x = self->dxgi_) { self->dxgi_ = nullptr; tt::com_release_safe(x); }
            cont.end();
        } else {
            for (auto &s : self->streams_) {
                self->clear_packets(s);
                if (s.dec) av.avcodec_free_context(&s.dec);
                delete s.out;
                s.out = nullptr;
            }
            tt_av_close(&self->fmt_, &self->io_);
            if (self->frame_) av.av_frame_free(&self->frame_);
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(SourceReader *p) { destroy_cb(p); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&sr_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&sr_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
        return (ULONG)r;
    }
    ~SourceReader()
    {
        pthread_mutex_destroy(&tex_lock_);
    }
    HRESULT open(const char *url, IMFByteStream_ *bs, IMFAttributes_ *attrs)
    {
        if (attrs) {
            { tt::AppCall app; attrs->AddRef(); }
            attrs_ = attrs;
            IMFSourceReaderCallback_ *cb = nullptr;
            GUID k_cb = MF_SOURCE_READER_ASYNC_CALLBACK, iid_cb = IID_IMFSourceReaderCallback;
            HRESULT ghr;
            { tt::AppCall app; ghr = attrs->GetUnknown(k_cb, iid_cb, (void **)&cb); }
            if (ghr >= 0 && cb) {
                if (tt_probe_com_iface(cb, 6, true)) callback_ = cb;
                else tt::com_release_safe(cb);
            }
            if (callback_) {
                tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
                GUID cb2_iid = tt_mf_ifaces::IID_IMFSourceReaderCallback2;
                HRESULT qhr;
                { tt::AppCall app; qhr = callback_->QueryInterface(cb2_iid, (void **)&cb2); }
                if (qhr >= 0 && cb2) {
                    if (tt_probe_com_iface(cb2, 8, true)) callback2_ = cb2;
                    else tt::com_release_safe(cb2);
                }
            }
        }
        /* an IDirect3DDeviceManager9 (D3D9 surfaces) is not taken: those readers get memory samples */
        if (attrs) {
            IMFDXGIDeviceManager_ *dm = nullptr;
            GUID k_dm = MF_SOURCE_READER_D3D_MANAGER, iid_dm = IID_IMFDXGIDeviceManager;
            HRESULT dhr;
            { tt::AppCall app; dhr = attrs->GetUnknown(k_dm, iid_dm, (void **)&dm); }
            if (dhr >= 0 && dm) {
                if (tt_probe_com_iface(dm, 10, true)) dxgi_ = dm;
                else tt::com_release_safe(dm);
            }
        }
        if (attrs) {
            GUID k_bind = MF_SA_D3D11_BINDFLAGS;
            UINT32 bind = bind_extra_;
            { tt::AppCall app; attrs->GetUINT32(k_bind, &bind); }
            bind_extra_ = bind;
            UINT misc = misc_flags_;
            if (tt_mf_d3d11_shared_misc(attrs, &misc)) misc_flags_ = misc;
        }   /* the textures' bind/shared flags (default: shader resource, + render target for RGB) */
        if (bs) { { tt::AppCall app; bs->AddRef(); } bytes_ = bs; }
        {
            QWORD fsz = 0;
            struct stat fst;
            HRESULT bs_lhr = E_FAIL;
            if (bs) { tt::AppCall app; bs_lhr = bs->GetLength(&fsz); }
            if (bs && bs_lhr >= 0) { has_file_size_ = true; file_size_ = fsz; }
            else if (url && url[0] && !stat(url, &fst)) { has_file_size_ = true; file_size_ = (ULONGLONG)fst.st_size; }
        }
        HRESULT hr;
        { tt::AppCall app; hr = tt_av_open(url, bs, &fmt_, &io_); }
        if (hr < 0) return hr;
        for (unsigned i = 0; i < fmt_->nb_streams; i++) {
            AVStream *st = fmt_->streams[i];
            AVCodecParameters *cp = st->codecpar;
            if (cp->codec_type != AVMEDIA_TYPE_VIDEO && cp->codec_type != AVMEDIA_TYPE_AUDIO) continue;
            if (st->disposition & AV_DISPOSITION_ATTACHED_PIC) continue;
            streams_.emplace_back();
            Stream &s = streams_.back();
            s.av_index = (int)i; s.st = st; s.video = cp->codec_type == AVMEDIA_TYPE_VIDEO; s.selected = true;
            s.annexb.init(cp->codec_id, cp->extradata, cp->extradata_size);
            s.native = tt_av_native_type(st, &s.annexb);
            if (!s.native) {
                streams_.pop_back();
                return E_OUTOFMEMORY;
            }
            s.native->AddRef();
            s.current = s.native;
        }
        if (streams_.empty()) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
        if (tt_av_is_mp4_format(fmt_)) {
            std::stable_sort(streams_.begin(), streams_.end(), [](const Stream &a, const Stream &b) {
                return !a.video && b.video;
            });
        }
        return S_OK;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        return qi(*piid, out, { &IID_IMFSourceReader, &tt_mf_ifaces::IID_IMFSourceReaderEx });
    }
    HRESULT WINAPI GetStreamSelection(DWORD index, BOOL *selected) override
    {
        if (!selected) return E_POINTER;   /* another bad pointer raises (Win11 26100) */
        UnwindLock l(lock_);
        Stream *s = stream(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        *selected = s->selected;
        return S_OK;
    }
    HRESULT WINAPI SetStreamSelection(DWORD index, BOOL selected) override
    {
        tt::UnwindLock l(lock_);
        if (index == ALL_STREAMS) { for (auto &s : streams_) { s.selected = selected != 0; if (!s.selected) s.clear_pending = true; } return S_OK; }
        Stream *s = stream(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        s->selected = selected != 0;
        if (!s->selected) s->clear_pending = true;
        return S_OK;
    }
    HRESULT WINAPI GetNativeMediaType(DWORD index, DWORD type_index, IMFMediaType_ **type) override
    {
        if (!tt_probe_out_ptr((void **)type)) return E_POINTER;
        UnwindLock l(lock_);
        Stream *s = stream(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        if (type_index > 0 && type_index != 0xFFFFFFFFu /* MF_SOURCE_READER_CURRENT_TYPE_INDEX */) return MF_E_NO_MORE_TYPES;
        IMFMediaType_ *copy = nullptr;   /* the caller may change it */
        if (HRESULT hr = tt_mf_create_media_type(&copy); hr < 0) return hr;
        s->native->CopyAllItems(copy);
        if (!tt_poke(type, copy)) { copy->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetCurrentMediaType(DWORD index, IMFMediaType_ **type) override
    {
        if (!tt_probe_out_ptr((void **)type)) return E_POINTER;
        UnwindLock l(lock_);
        Stream *s = stream(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        IMFMediaType_ *copy = nullptr;
        if (HRESULT hr = tt_mf_create_media_type(&copy); hr < 0) return hr;
        s->current->CopyAllItems(copy);
        if (!tt_poke(type, copy)) { copy->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetCurrentMediaType(DWORD index, DWORD *reserved, IMFMediaType_ *type) override
    {
        (void)reserved;
        if (!type) return E_POINTER;
        {
            tt::UnwindLock l(lock_);
            if (!stream(index)) return MF_E_INVALIDSTREAMNUMBER;
        }
        if (!tt_probe_com_iface(type, 33, true)) return E_INVALIDARG;
        tt::SelfPin<SourceReader> self_pin(this);
        tt::CallRefs refs;
        IMFMediaType_ *drop = nullptr;
        IMFMediaType_ *native_ref = nullptr, *cur_ref = nullptr, *expected_cur = nullptr;
        tt_mf_ifaces::ComRef<IMFTransform_> *drop_mft = nullptr;
        GUID nsub_saved = {};
        bool want_dec_mft = false, is_video = false;
        HRESULT res = S_OK;
        tt::UnwindUndo free_o(nullptr, [](void *p) { if (p && !tt_unwind_ending) delete (TtAvOut *)p; });
        auto rel_mt = [](void *p) { if (p && !tt_unwind_ending) static_cast<IMFMediaType_ *>(p)->Release(); };
        tt::UnwindUndo native_u(nullptr, rel_mt);
        tt::UnwindUndo t_u(nullptr, rel_mt);
        IMFMediaType_ *native_copy = nullptr;
        IMFMediaType_ *t = nullptr;
        bool t_adopted = false;
        /* Snapshot immutable native type and execute all guest IMFMediaType COM calls off io_lock_. */
        do {
            if (HRESULT nhr = tt_mf_create_media_type(&native_copy); nhr < 0) { res = nhr; break; }
            native_u.held(native_copy);
            {
                UnwindLock l(lock_);
                Stream *s = stream(index);
                if (!s) { res = MF_E_INVALIDSTREAMNUMBER; break; }
                s->native->CopyAllItems(native_copy);
            }
            GUID major, sub, nmajor, nsub;
            if (with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return type->GetGUID(g, &major); }) < 0 ||
                with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return type->GetGUID(g, &sub); }) < 0) { res = MF_E_INVALIDMEDIATYPE; break; }
            native_copy->GetGUID(MF_MT_MAJOR_TYPE, &nmajor);
            native_copy->GetGUID(MF_MT_SUBTYPE, &nsub);
            if (!tt_guid_eq(major, nmajor)) { res = MF_E_INVALIDMEDIATYPE; break; }
            UINT bind = 0, misc = 0;
            bool has_bind = false, has_misc = false;
            if (dxgi_ && tt_guid_eq(major, MFMediaType_Video)) {
                UINT32 b32 = 0;
                if (with_sg(MF_SA_D3D11_BINDFLAGS, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &b32); }) >= 0 && b32) { bind = b32; has_bind = true; }
                has_misc = tt_mf_d3d11_shared_misc(type, &misc);
            }
            bool same_native = tt_guid_eq(sub, nsub);
            if (same_native && tt_guid_eq(major, MFMediaType_Audio))
                same_native = audio_params_match_native(type, native_copy);
            TtAvOut *o = nullptr;
            if (same_native) {   /* the native type */
                if (tt_mf_create_media_type(&t) < 0 || !t) { res = E_OUTOFMEMORY; break; }
                t_u.held(t);
                if (tt_guid_eq(major, MFMediaType_Audio)) native_copy->CopyAllItems(t);
                { tt::AppCall app; type->CopyAllItems(t); }
            } else {
                o = new (std::nothrow) TtAvOut;
                if (!o) { res = E_OUTOFMEMORY; break; }
                free_o.held(o);
                HRESULT hr;
                { tt::AppCall app; hr = tt_av_output_type(type, native_copy, o, &t); }
                if (hr < 0) { free_o.end(); delete o; res = hr; break; }
                if (t) t_u.held(t);
            }
            {
                UnwindLock iol(io_lock_);   /* io_lock_ -> lock_ order */
                Stream *s = stream(index);
                if (!s) {
                    if (o) { free_o.end(); delete o; }
                    res = MF_E_INVALIDSTREAMNUMBER;
                    break;
                }
                bool new_decode = false;
                if (same_native) {
                    s->swr_flushed = false;
                } else {
                    if (!s->dec && !s->raw) {   /* a decoder for this stream */
                        AVCodecParameters *cp = s->st->codecpar;
                        const AVCodec *codec = av.avcodec_find_decoder(cp->codec_id);
                        AVCodecContext *dc = codec ? av.avcodec_alloc_context3(codec) : nullptr;
                        if (!codec && tt_av_raw_format(cp) != AV_PIX_FMT_NONE) s->raw = true;   /* the bundled FFmpeg has no rawvideo decoder */
                        else if (!dc || av.avcodec_parameters_to_context(dc, cp) < 0 || av.avcodec_open2(dc, codec, nullptr) < 0) {
                            if (dc) av.avcodec_free_context(&dc);
                            free_o.end();
                            delete o;
                            res = MF_E_TOPO_CODEC_NOT_FOUND;
                        } else {
                            s->dec = dc;
                        }
                    }
                    if (res >= 0) {
                        free_o.end();
                        delete s->out;
                        s->out = o;
                        new_decode = true;
                        s->swr_flushed = false;
                        want_dec_mft = true;
                        is_video = s->video;
                        nsub_saved = nsub;
                    }
                }
                if (res >= 0) {
                    UnwindLock l(lock_);
                    s->decode = new_decode;
                    if (has_bind) bind_extra_ = bind;
                    if (has_misc) misc_flags_ = misc;
                    drop = s->current;
                    s->current = t;
                    if (t) { t_u.end(); t_adopted = true; }
                    expected_cur = t;
                    drop_mft = s->dec_mft;
                    s->dec_mft = nullptr;
                    if (want_dec_mft) {
                        if (s->native && tt_mf_create_media_type(&native_ref) >= 0 && native_ref)
                            s->native->CopyAllItems(native_ref);
                        if (s->current && tt_mf_create_media_type(&cur_ref) >= 0 && cur_ref)
                            s->current->CopyAllItems(cur_ref);
                    }
                }
            }
        } while (0);
        native_u.end();
        t_u.end();
        if (native_copy) native_copy->Release();
        if (t && !t_adopted) t->Release();
        if (native_ref) refs.hold(native_ref);
        if (cur_ref) refs.hold(cur_ref);
        if (drop) drop->Release();
        if (drop_mft) drop_mft->drop();
        if (res >= 0 && want_dec_mft && native_ref && cur_ref) {
            if (const GUID *clsid = decoder_mft_clsid(nsub_saved)) {
                IMFTransform_ *mft = nullptr;
                if (tt_com_create(*clsid, IID_IMFTransform, (void **)&mft) >= 0 && mft) {
                    refs.hold(mft);
                    bool ok = mft->SetInputType(0, native_ref, 0) >= 0;
                    if (ok && mft->SetOutputType(0, cur_ref, 0) < 0) {
                        ok = false;
                        if (is_video) {
                            /* Video decoder MFTs only emit YUV (e.g. NV12) even when SourceReader converts
                             * to RGB32/ARGB32; keep dec_mft alive on its preferred YUV output. */
                            for (DWORD ti = 0; ti < 8; ti++) {
                                IMFMediaType_ *pref = nullptr;
                                if (mft->GetOutputAvailableType(0, ti, &pref) < 0 || !pref) break;
                                HRESULT ohr = mft->SetOutputType(0, pref, 0);
                                pref->Release();
                                if (ohr >= 0) { ok = true; break; }
                            }
                        }
                    }
                    if (ok) {
                        if (dxgi_ && is_video) {
                            tt::AppCall app;
                            mft->ProcessMessage(2 /* MFT_MESSAGE_SET_D3D_MANAGER */, (ULONG_PTR)dxgi_);
                        }
                        refs.give(mft);
                        auto *ref = tt_mf_ifaces::ComRef<IMFTransform_>::adopt(mft);
                        tt_mf_ifaces::ComRef<IMFTransform_> *old_mft = nullptr;
                        if (ref) {
                            tt::UnwindLock l(lock_);
                            if (Stream *s = stream(index); s && s->decode && s->current == expected_cur) {
                                old_mft = s->dec_mft;
                                s->dec_mft = ref;
                                ref = nullptr;
                            }
                        }
                        if (ref) ref->drop();
                        if (old_mft) old_mft->drop();
                    }
                }
            }
        }
        return res;
    }
    HRESULT WINAPI SetCurrentPosition(const GUID &format, const PROPVARIANT &pos) override
    {
        static const GUID null = {};
        GUID fmt_g{};
        if (!tt_probe_guid_ref(format, &fmt_g)) return E_POINTER;
        if (!tt_guid_eq(fmt_g, null)) return MF_E_UNSUPPORTED_TIME_FORMAT;
        PROPVARIANT pos_snap = {};
        if (!tt_peek_copy(&pos_snap, &pos, sizeof(pos_snap))) return E_POINTER;
        if (pos_snap.vt != VT_I8) return MF_E_INVALIDTYPE;
        tt::SelfPin<SourceReader> self_pin(this);
        UnwindLock iol(io_lock_);   /* seeks in the program's byte stream without holding state lock_ */
        {
            UnwindLock l(lock_);
            clear_abandoned_requests_locked();
            if (!requests_.empty() || in_flight_) return MF_E_INVALIDREQUEST;   /* reads pending (asynchronous mode) */
        }
        int64_t t = pos_snap.hVal / 10;   /* 100 ns -> AV_TIME_BASE (us) */
        int sr = av.av_seek_frame(fmt_, -1, t, AVSEEK_FLAG_BACKWARD);
        if (sr < 0) return E_FAIL;
        for (auto &s : streams_) {
            clear_packets(s);
            if (s.dec) av.avcodec_flush_buffers(s.dec);
            if (s.out) s.out->reset();
            s.demux_eof = s.flushed = s.swr_flushed = s.eos = false;
        }
        return S_OK;
    }
    HRESULT WINAPI ReadSample(DWORD index, DWORD flags, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample) override
    {
        if (callback_) {   /* asynchronous: the answer comes through OnReadSample */
            if (actual || sflags || ts || sample) return E_INVALIDARG;
            bool kick = false;
            {
                tt::UnwindLock l(lock_);
                clear_abandoned_requests_locked();
                if (flushes_) return MF_E_NOTACCEPTING;   /* a flush is pending */
                if (!mfreader_deque_probe(requests_, 1u)) return E_OUTOFMEMORY;
                requests_.push_back({ index, flags, false });
                kick = async_kick_locked(this);
            }
            if (kick) tt_mf_queue_work(async_worker<SourceReader>, this);
            return S_OK;
        }
        if (!sflags || (!sample && !(flags & 1u /* MF_SOURCE_READER_CONTROLF_DRAIN */))) return E_POINTER;
        /* Touch non-NULL out-pointers off-lock before SelfPin/read_one so bad pointers raise C0000005 cleanly. */
        *sflags = 0;
        if (actual) *actual = 0;
        if (ts) *ts = 0;
        if (sample) *sample = nullptr;
        tt::SelfPin<SourceReader> self_pin(this);
        DWORD a = 0, sf = 0; LONGLONG t = 0; IMFSample_ *sp = nullptr;
        HRESULT hr = read_one(index, flags, &a, &sf, &t, &sp, sample != nullptr);
        if (!tt_poke(sflags, sf) ||
            (actual && !tt_poke(actual, a)) ||
            (ts && !tt_poke_copy(ts, &t, sizeof(t))) ||
            (sample && !tt_poke(sample, sp))) {
            if (sp) sp->Release();
            return E_POINTER;
        }
        if (!sample && sp) sp->Release();
        return hr;
    }
    void flush_locked(DWORD) {}
    void flush_io(DWORD index)
    {
        UnwindLock iol(io_lock_);
        auto flush = [&](Stream &s) {
            clear_packets(s);
            if (s.dec) av.avcodec_flush_buffers(s.dec);
            if (s.out) s.out->reset();
            s.flushed = false;
            s.swr_flushed = false;
            s.eos = false;
        };
        if (index == ALL_STREAMS) for (auto &s : streams_) flush(s);
        else if (Stream *s = stream(index)) flush(*s);
    }
    void post_flush(DWORD index) { flush_io(index); }
    /* Asynchronous mode, as Windows: returns at once; the stream's pending reads are cancelled without OnReadSample;
       a read already running delivers its sample first, then the worker flushes and calls OnFlush. */
    HRESULT WINAPI Flush(DWORD index) override
    {
        bool kick = false;
        bool sync_flush = false;
        {
            tt::UnwindLock l(lock_);
            clear_abandoned_requests_locked();
            Stream *target = index == ALL_STREAMS ? nullptr : stream(index);
            if (index != ALL_STREAMS && !target) return MF_E_INVALIDSTREAMNUMBER;
            if (!callback_) {
                sync_flush = true;
            } else {
                if (flushes_) return MF_E_INVALIDREQUEST;   /* one flush at a time, as Wine (SOURCE_READER_FLUSHING) */
                if (!mfreader_deque_probe(requests_, 1u)) return E_OUTOFMEMORY;
                if (target) index = index_of(target);       /* OnFlush names the real stream */
                /* only the flushed stream's reads are cancelled; ANY_STREAM reads only by a flush of all */
                size_t out_i = 0;
                for (size_t i = 0; i < requests_.size(); i++) {
                    const ReadRequest &q = requests_[i];
                    if (target && q.stream != ALL_STREAMS && stream(q.stream) != target) {
                        if (out_i != i) requests_[out_i] = q;
                        out_i++;
                    }
                }
                requests_.resize(out_i);
                requests_.push_back({ index, 0, true });
                flushes_++;
                kick = async_kick_locked(this);
            }
        }
        if (sync_flush) { flush_io(index); return S_OK; }
        if (kick) tt_mf_queue_work(async_worker<SourceReader>, this);
        return S_OK;
    }
    class ReaderMediaSource final : public tt::Com<ReaderMediaSource, IMFMediaSource_> {
        SourceReader *r_;
        IMFMediaEventQueue_ *q_ = nullptr;
    public:
        explicit ReaderMediaSource(SourceReader *r) : r_(r) { r_->AddRef(); tt_mf_create_event_queue(&q_); }
        ~ReaderMediaSource() { if (q_) { q_->Shutdown(); q_->Release(); } r_->Release(); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
            if (tt_guid_eq(*piid, IID_IMFGetService)) {
                auto *sv = new (std::nothrow) ReaderGetService<SourceReader>(r_);
                if (!sv) return E_OUTOFMEMORY;
                *out = static_cast<IMFGetService_ *>(sv);
                return S_OK;
            }
            return qi(*piid, out, { &IID_IMFMediaSource, &IID_IMFMediaEventGenerator });
        }
        HRESULT WINAPI GetEvent(DWORD f, IMFMediaEvent_ **ev) override { return q_ ? q_->GetEvent(f, ev) : E_FAIL; }
        HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *st) override { return q_ ? q_->BeginGetEvent(cb, st) : E_FAIL; }
        HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev) override { return q_ ? q_->EndGetEvent(res, ev) : E_FAIL; }
        HRESULT WINAPI QueueEvent(DWORD t, const GUID &ext, HRESULT st, const PROPVARIANT *v) override { return q_ ? q_->QueueEventParamVar(t, ext, st, v) : E_FAIL; }
        HRESULT WINAPI GetCharacteristics(DWORD *caps) override
        {
            if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
            DWORD v = 0;
            {
                UnwindLock l(r_->lock_);
                v = 0x4 /* CAN_PAUSE */ | ((r_->fmt_ && r_->fmt_->pb && (r_->fmt_->pb->seekable & AVIO_SEEKABLE_NORMAL)) ? 0x2 /* CAN_SEEK */ : 0);
            }
            return tt_poke(caps, v) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            struct StreamSnap { DWORD id; bool selected; IMFMediaType_ *mt; };
            std::vector<StreamSnap> snaps;
            bool has_dur = false, has_size = false;
            ULONGLONG dur = 0, fsize = 0;
            std::string mime;
            HRESULT hr = S_OK;
            {
                tt::UnwindLock l(r_->lock_);
                has_size = r_->has_file_size_;
                fsize = r_->file_size_;
                bool ids_ok = !r_->streams_.empty();
                for (size_t i = 0; i < r_->streams_.size() && ids_ok; i++) {
                    if (!r_->streams_[i].st || r_->streams_[i].st->id <= 0) { ids_ok = false; break; }
                    for (size_t j = 0; j < i; j++)
                        if (r_->streams_[j].st->id == r_->streams_[i].st->id) { ids_ok = false; break; }
                }
                if (!r_->streams_.empty() && !tt::try_vec_grow(snaps, r_->streams_.size())) {
                    hr = E_OUTOFMEMORY;
                } else {
                    for (size_t i = 0; i < r_->streams_.size(); i++) {
                        const Stream &s = r_->streams_[i];
                        if (!s.native) continue;
                        /* Clone under lock_ so concurrent SetNativeMediaType cannot free s.native,
                         * without calling COM AddRef/Release while holding lock_. */
                        IMFMediaType_ *mt = nullptr;
                        hr = tt_mf_create_media_type(&mt);
                        if (hr < 0 || !mt) { hr = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                        s.native->CopyAllItems(mt);
                        snaps.push_back({ ids_ok ? (DWORD)s.st->id : (DWORD)i, s.selected, mt });
                    }
                }
                if (hr >= 0 && r_->fmt_) {
                    if (r_->fmt_->duration != AV_NOPTS_VALUE) { has_dur = true; dur = (ULONGLONG)r_->fmt_->duration * 10; }
                    mime = reader_mime_type(r_->fmt_);
                }
            }
            if (hr < 0) {
                for (auto &sn : snaps) sn.mt->Release();
                return hr;
            }
            if (snaps.empty()) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
            std::vector<IMFStreamDescriptor_ *> sds;
            if (!tt::try_vec_grow(sds, snaps.size())) {
                for (auto &sn : snaps) sn.mt->Release();
                return E_OUTOFMEMORY;
            }
            for (auto &sn : snaps) {
                IMFStreamDescriptor_ *sd = nullptr;
                hr = tt_mf_create_stream_descriptor(sn.id, 1, &sn.mt, &sd);
                if (hr >= 0 && sd) {
                    IMFMediaTypeHandler_ *h = nullptr;
                    if (sd->GetMediaTypeHandler(&h) >= 0 && h) {
                        h->SetCurrentMediaType(sn.mt);
                        h->Release();
                    }
                    sds.push_back(sd);
                }
                if (hr < 0) break;
            }
            for (auto &sn : snaps) sn.mt->Release();
            IMFPresentationDescriptor_ *pd = nullptr;
            if (hr >= 0) hr = tt_mf_create_presentation_descriptor((DWORD)sds.size(), sds.data(), &pd);
            for (auto *sd : sds) sd->Release();
            if (hr < 0 || !pd) return hr < 0 ? hr : E_OUTOFMEMORY;
            for (size_t i = 0; i < snaps.size(); i++)
                if (snaps[i].selected) pd->SelectStream((DWORD)i);
            if (has_dur) pd->SetUINT64(MF_PD_DURATION, dur);
            if (has_size) pd->SetUINT64(MF_PD_TOTAL_FILE_SIZE, fsize);
            if (!mime.empty()) {
                if (WCHAR *w = tt_u2w(mime.c_str(), -1)) {
                    pd->SetString(MF_PD_MIME_TYPE, w);
                    free(w);
                }
            }
            if (!tt_poke(out, pd)) { pd->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI Start(IMFPresentationDescriptor_ *, const GUID *, const PROPVARIANT *) override { return S_OK; }
        HRESULT WINAPI Stop() override { return S_OK; }
        HRESULT WINAPI Pause() override { return S_OK; }
        HRESULT WINAPI Shutdown() override { if (q_) q_->Shutdown(); return S_OK; }
    };

    HRESULT WINAPI GetServiceForStream(DWORD index, const GUID &service, const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        GUID svc_g{}, iid_g{};
        if (!tt_probe_guid_ref(service, &svc_g) || !tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
        static const GUID GUID_NULL_r = {};
        if (index == MEDIASOURCE) {
            if (tt_guid_eq(svc_g, GUID_NULL_r)) {
                ReaderMediaSource *ms = new (std::nothrow) ReaderMediaSource(this);
                if (!ms) return E_OUTOFMEMORY;
                HRESULT hr = ms->QueryInterface(iid_g, out);
                ms->Release();
                return hr;
            }
            if (tt_guid_eq(svc_g, MF_RATE_CONTROL_SERVICE))
                return reader_rate_service(this, iid_g, out);
            return MF_E_UNSUPPORTED_SERVICE;
        }
        if (index != MEDIASOURCE) {
            tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
            {
                tt::UnwindLock l(lock_);
                Stream *s = stream(index);
                if (!s) return MF_E_INVALIDSTREAMNUMBER;
                if (tt_guid_eq(svc_g, GUID_NULL_r)) {
                    if (s->dec_mft) ref = s->dec_mft;
                    else if (!s->transforms.empty()) ref = s->transforms[0];
                    if (ref) ref->grab();
                }
            }
            if (ref) {
                tt::SelfPin<SourceReader> self_pin(this);
                tt::CallRefs refs;
                refs.hold(ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
                if (!tt_probe_com_slots(ref->ptr, { 0 }, false)) return E_INVALIDARG;
                void *res = nullptr;
                HRESULT hr;
                { tt::AppCall app; hr = ref->ptr->QueryInterface(iid_g, &res); }
                if (hr >= 0 && !tt_poke(out, res)) {
                    if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
                    return E_POINTER;
                }
                return hr;
            }
        }
        return MF_E_UNSUPPORTED_SERVICE;
    }
    HRESULT WINAPI GetPresentationAttribute(DWORD index, const GUID &attr, PROPVARIANT *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        const GUID *pattr = tt_refiid_ptr(attr);
        GUID attr_snap{};
        if (!pattr || !tt_peek_copy(&attr_snap, pattr, sizeof(attr_snap))) return E_POINTER;
        PROPVARIANT out{};
        if (!tt_poke_copy(value, &out, sizeof(out))) return E_POINTER;
        std::string mime_copy;
        bool ready = false;
        {
            UnwindLock l(lock_);
            if (index == MEDIASOURCE) {
                if (tt_guid_eq(attr_snap, MF_PD_DURATION)) {
                    if (fmt_->duration == AV_NOPTS_VALUE) return MF_E_ATTRIBUTENOTFOUND;
                    out.vt = VT_UI8; out.uhVal = (ULONGLONG)fmt_->duration * 10;
                    ready = true;
                } else if (tt_guid_eq(attr_snap, MF_PD_TOTAL_FILE_SIZE)) {
                    if (!has_file_size_) return MF_E_ATTRIBUTENOTFOUND;
                    out.vt = VT_UI8; out.uhVal = file_size_;
                    ready = true;
                } else if (tt_guid_eq(attr_snap, MF_PD_MIME_TYPE)) {
                    mime_copy = reader_mime_type(fmt_);
                    if (mime_copy.empty()) return MF_E_ATTRIBUTENOTFOUND;
                } else if (tt_guid_eq(attr_snap, MF_SOURCE_READER_MEDIASOURCE_CHARACTERISTICS)) {
                    out.vt = VT_UI4;
                    out.ulVal = 0x4 /* CAN_PAUSE */ | ((fmt_->pb && (fmt_->pb->seekable & AVIO_SEEKABLE_NORMAL)) ? 0x2 /* CAN_SEEK */ : 0);
                    ready = true;
                } else {
                    return MF_E_ATTRIBUTENOTFOUND;
                }
            } else {
                if (!stream(index)) return MF_E_INVALIDSTREAMNUMBER;
                return MF_E_ATTRIBUTENOTFOUND;
            }
        }
        if (ready) return tt_poke_copy(value, &out, sizeof(out)) ? S_OK : E_POINTER;
        WCHAR *w = tt_u2w(mime_copy.c_str(), -1);
        if (!w) return E_OUTOFMEMORY;
        size_t bytes = (tt_wcslen(w) + 1) * sizeof(WCHAR);
        WCHAR *co = (WCHAR *)tt_CoTaskMemAlloc(bytes);
        if (!co) { free(w); return E_OUTOFMEMORY; }
        memcpy(co, w, bytes);
        free(w);
        out.vt = VT_LPWSTR;
        out.pwszVal = co;
        if (!tt_poke_copy(value, &out, sizeof(out))) {
            tt_CoTaskMemFree(co);
            return E_POINTER;
        }
        return S_OK;
    }

    /* ---- IMFSourceReaderEx ---- */
    HRESULT WINAPI SetNativeMediaType(DWORD stream_index, IMFMediaType_ *media_type, DWORD *stream_flags) override
    {
        if (stream_flags) {
            if (!tt_mem_writable(stream_flags, sizeof(*stream_flags))) return E_POINTER;
            *stream_flags = 0;
        }
        if (!media_type) return E_POINTER;
        if (!tt_probe_com_iface(media_type, 33, true)) return E_INVALIDARG;
        tt::SelfPin<SourceReader> self_pin(this);
        GUID major = {}, k_maj = MF_MT_MAJOR_TYPE;
        HRESULT ghr;
        { tt::AppCall app; ghr = media_type->GetGUID(k_maj, &major); }
        if (ghr < 0) return MF_E_INVALIDMEDIATYPE;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr < 0) return hr;
        {
            tt::UnwindUndo copy_undo(copy, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMFMediaType_ *>(p)->Release(); });
            { tt::AppCall app; media_type->CopyAllItems(copy); }
            copy_undo.end();
        }
        copy->AddRef(); /* extra ref if also stored in s->current */
        bool drop_extra = true;
        IMFMediaType_ *old_native = nullptr;
        IMFMediaType_ *old_current = nullptr;
        HRESULT status = S_OK;
        {
            tt::UnwindLock l(lock_);
            Stream *s = stream(stream_index);
            if (!s) {
                status = MF_E_INVALIDSTREAMNUMBER;
            } else {
                GUID nmajor = {};
                s->native->GetGUID(MF_MT_MAJOR_TYPE, &nmajor);
                if (!tt_guid_eq(major, nmajor)) {
                    status = MF_E_INVALIDMEDIATYPE;
                } else {
                    old_native = s->native;
                    s->native = copy;
                    if (!s->decode) {
                        old_current = s->current;
                        s->current = copy;
                        drop_extra = false;
                    }
                }
            }
        }
        if (status < 0) {
            copy->Release();
            copy->Release();
            return status;
        }
        if (drop_extra) copy->Release();
        if (old_native) old_native->Release();
        if (old_current) old_current->Release();
        return S_OK;
    }
    HRESULT WINAPI AddTransformForStream(DWORD stream_index, tt::IUnknown *transform) override
    {
        if (!transform) return E_POINTER;
        tt::SelfPin<SourceReader> self_pin(this);
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        HRESULT hr = resolve_reader_transform(transform, &ref);
        if (hr < 0) return hr;
        tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
        HRESULT add_hr = S_OK;
        {
            tt::UnwindLock l(lock_);
            Stream *s = stream(stream_index);
            if (!s) add_hr = MF_E_INVALIDSTREAMNUMBER;
            else if (!tt::try_vec_grow(s->transforms, s->transforms.size() + 1)) add_hr = E_OUTOFMEMORY;
            else {
                s->transforms.push_back(ref);
                cb2 = callback2_;
            }
        }
        if (add_hr < 0) { ref->drop(); return add_hr; }
        if (cb2) { tt::AppCall app; cb2->OnTransformChange(); }
        return S_OK;
    }
    HRESULT WINAPI RemoveAllTransformsForStream(DWORD stream_index) override
    {
        tt::SelfPin<SourceReader> self_pin(this);
        tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
        {
            tt::CallRefs old_refs;
            std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *> old;
            {
                tt::UnwindLock l(lock_);
                Stream *s = stream(stream_index);
                if (!s) return MF_E_INVALIDSTREAMNUMBER;
                old.swap(s->transforms);
                cb2 = callback2_;
            }
            for (auto *t : old)
                if (t) old_refs.hold(t, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
            std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *>().swap(old);
        }
        if (cb2) { tt::AppCall app; cb2->OnTransformChange(); }
        return S_OK;
    }
    HRESULT WINAPI GetTransformForStream(DWORD stream_index, DWORD transform_index, GUID *category, IMFTransform_ **transform) override
    {
        if (!transform || !tt_poke(transform, (IMFTransform_ *)nullptr)) return E_POINTER;
        if (category && !tt_poke_zero(category, sizeof(*category))) return E_POINTER;
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        bool is_video = false, is_dec = false;
        {
            tt::UnwindLock l(lock_);
            Stream *s = stream(stream_index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            DWORD base = s->dec_mft ? 1u : 0u;
            if (s->dec_mft && transform_index == 0) {
                ref = s->dec_mft;
                ref->grab();
                is_dec = true;
            } else if (transform_index >= base && (transform_index - base) < s->transforms.size()) {
                ref = s->transforms[transform_index - base];
                ref->grab();
            } else {
                return MF_E_INVALIDINDEX;
            }
            is_video = s->video;
        }
        tt::CallRefs refs;
        refs.hold(ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
        if (!tt_probe_com_slots(ref->ptr, { 1 }, false)) return E_INVALIDARG;
        if (category) {
            GUID cat = is_dec ? (is_video ? MFT_CATEGORY_VIDEO_DECODER : MFT_CATEGORY_AUDIO_DECODER)
                              : (is_video ? MFT_CATEGORY_VIDEO_EFFECT : MFT_CATEGORY_AUDIO_EFFECT);
            if (!tt_poke_copy(category, &cat, sizeof(cat))) return E_POINTER;
        }
        { tt::AppCall app; ref->ptr->AddRef(); }
        if (!tt_poke(transform, ref->ptr)) { tt::com_release_safe(ref->ptr); return E_POINTER; }
        return S_OK;
    }
};
}   /* namespace */

/* wmvcore (src/wmvcore.cpp) reads the container's details of the readers it creates */
AVFormatContext *tt_mf_reader_format(IMFSourceReader_ *r) { return (r && tt_av_load()) ? static_cast<SourceReader *>(r)->format() : nullptr; }
AVStream *tt_mf_reader_stream(IMFSourceReader_ *r, DWORD index) { return (r && tt_av_load()) ? static_cast<SourceReader *>(r)->av_stream(index) : nullptr; }
#endif

namespace {
class WavSourceReader final : public tt::Com<WavSourceReader, tt_mf_ifaces::IMFSourceReaderEx_> {
    using MtRef = tt_mf_ifaces::ComRef<IMFMediaType_>;
    static void drop_mt(void *p) { static_cast<MtRef *>(p)->drop(); }
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFByteStream_ *bs_ = nullptr;
    MtRef *native_ = nullptr, *current_ = nullptr;
    tt_mf_ifaces::IMFSourceReaderCallback2_ *callback2_ = nullptr;
    std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *> transforms_;
    tt::TryBuf data_;
    size_t pos_ = 0;
    UINT32 block_align_ = 1, avg_bps_ = 1;
    bool in_float_ = false, out_float_ = false, need_convert_ = false;
    UINT32 in_bits_ = 16, in_ch_ = 1, in_rate_ = 44100;
    UINT32 out_bits_ = 16, out_ch_ = 1, out_rate_ = 44100, out_block_align_ = 2, out_avg_bps_ = 88200;
    uint64_t out_frame_pos_ = 0;
    bool selected_ = true;
    float rate_ = 1.0f;
    bool thin_ = false;
    friend class ReaderRateControl<WavSourceReader>;
    friend class ReaderRateSupport<WavSourceReader>;
    LONG own_refs_ = 1;
public:
    ~WavSourceReader() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WavSourceReader *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            while (!self->transforms_.empty()) {
                auto *t = self->transforms_.back();
                self->transforms_.pop_back();
                if (t) t->drop();
            }
            if (auto *cb2 = self->callback2_) { self->callback2_ = nullptr; tt::com_release_safe(cb2); }
            if (auto *n = self->native_) { self->native_ = nullptr; n->drop(); }
            if (auto *c = self->current_) { self->current_ = nullptr; c->drop(); }
            if (auto *b = self->bs_) { self->bs_ = nullptr; tt::com_release_safe(b); }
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
    bool open(const char *url, IMFByteStream_ *bs, IMFAttributes_ *attrs)
    {
        tt::TryBuf raw;
        BYTE tmp[2048];
        if (bs) {
            if (!tt_probe_com_slots(bs, { 7, 9 })) return false;
            { tt::AppCall app; bs->SetCurrentPosition(0); }
            if (tt_bytestream_read_all(bs, raw) < 0) return false;
        } else if (url && *url) {
            int fd = tt_open_regular_ro(url);
            if (fd < 0) return false;
            ssize_t got;
            while ((got = tt_read_some_fd(fd, tmp, sizeof tmp)) > 0) {
                if (!raw.append(tmp, (size_t)got)) { close(fd); return false; }
            }
            close(fd);
            if (got < 0) return false;
        } else return false;
        if (raw.size() < 44 || memcmp(raw.data(), "RIFF", 4) || memcmp(raw.data() + 8, "WAVE", 4)) return false;
        WORD fmt_tag = 0, ch = 0, align = 0, bits = 0, valid_bps = 0;
        DWORD rate = 0, bps = 0, ch_mask = 0;
        bool have_fmt = false, have_data = false;
        size_t off = 12;
        while (off + 8 <= raw.size()) {
            DWORD csz = 0;
            memcpy(&csz, raw.data() + off + 4, 4);
            size_t body = off + 8;
            if ((size_t)csz > raw.size() - body) csz = (DWORD)(raw.size() - body);
            if (!memcmp(raw.data() + off, "fmt ", 4) && csz >= 16) {
                memcpy(&fmt_tag, raw.data() + body + 0, 2);
                memcpy(&ch, raw.data() + body + 2, 2);
                memcpy(&rate, raw.data() + body + 4, 4);
                memcpy(&bps, raw.data() + body + 8, 4);
                memcpy(&align, raw.data() + body + 12, 2);
                memcpy(&bits, raw.data() + body + 14, 2);
                valid_bps = 0;
                ch_mask = 0;
                if (fmt_tag == 0xFFFEu && csz >= 40) {
                    WORD cb_ext = 0;
                    memcpy(&cb_ext, raw.data() + body + 16, 2);
                    if (cb_ext >= 22) {
                        memcpy(&valid_bps, raw.data() + body + 18, 2);
                        memcpy(&ch_mask, raw.data() + body + 20, 4);
                        GUID sg{};
                        memcpy(&sg, raw.data() + body + 24, 16);
                        if (tt_guid_eq(sg, MFAudioFormat_PCM)) fmt_tag = 1;
                        else if (tt_guid_eq(sg, MFAudioFormat_Float)) fmt_tag = 3;
                    }
                }
                bool ok_bits = (fmt_tag == 3) ? (bits == 32 || bits == 64)
                                              : (fmt_tag == 1 && (bits == 8 || bits == 16 || bits == 24 || bits == 32));
                uint32_t min_align = (uint32_t)ch * (uint32_t)(bits / 8u);
                have_fmt = ok_bits && ch > 0 && rate > 0 && (uint32_t)align >= min_align;
            } else if (!memcmp(raw.data() + off, "data", 4)) {
                tt::TryBuf pcm;
                if (csz && !pcm.append(raw.data() + body, csz)) return false;
                data_.swap(pcm);
                have_data = true;
            }
            size_t step = (size_t)csz + (csz & 1);
            if (step > raw.size() - body) break;
            off = body + step;
        }
        if (!have_fmt || !have_data) return false;
        raw.reset();
        block_align_ = align;
        uint64_t calc = bps ? (uint64_t)bps : (uint64_t)rate * align;
        if (!calc || calc > UINT32_MAX) return false;
        avg_bps_ = (UINT32)calc;
        in_float_ = (fmt_tag == 3);
        in_bits_ = bits;
        in_ch_ = ch;
        in_rate_ = rate;
        out_float_ = in_float_;
        out_bits_ = in_bits_;
        out_ch_ = in_ch_;
        out_rate_ = in_rate_;
        out_block_align_ = block_align_;
        out_avg_bps_ = avg_bps_;
        need_convert_ = false;
        out_frame_pos_ = 0;
        IMFMediaType_ *nat = nullptr, *cur = nullptr;
        if (tt_mf_create_media_type(&nat) < 0 || !nat) return false;
        native_ = MtRef::adopt(nat);
        if (!native_) return false;
        if (tt_mf_create_media_type(&cur) < 0 || !cur) return false;
        current_ = MtRef::adopt(cur);
        if (!current_) return false;
        nat->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
        nat->SetGUID(MF_MT_SUBTYPE, fmt_tag == 3 ? MFAudioFormat_Float : MFAudioFormat_PCM);
        nat->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
        nat->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
        nat->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, avg_bps_);
        nat->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, block_align_);
        nat->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
        nat->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        nat->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
        if (ch_mask) nat->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, ch_mask);
        if (valid_bps && valid_bps <= bits) nat->SetUINT32(MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, valid_bps);
        nat->CopyAllItems(cur);
        if (attrs) {
            IMFSourceReaderCallback_ *cb = nullptr;
            StackGuid k_cb(MF_SOURCE_READER_ASYNC_CALLBACK), iid_cb(IID_IMFSourceReaderCallback);
            HRESULT ghr = E_OUTOFMEMORY;
            if (k_cb && iid_cb) { tt::AppCall app; ghr = attrs->GetUnknown(k_cb, iid_cb, (void **)&cb); }
            if (ghr >= 0 && cb) {
                tt::CallRefs cb_refs;
                cb_refs.hold(cb, [](void *p) { tt::com_release_safe((IMFSourceReaderCallback_ *)p); });
                if (tt_probe_com_iface(cb, 6, true)) callback2_ = qi_reader_callback2(cb);
            }
        }
        if (bs) { { tt::AppCall app; bs->AddRef(); } bs_ = bs; }
        return true;
    }
    bool match_stream(DWORD idx) const { return idx == 0 || idx == FIRST_AUDIO; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFSourceReader, &tt_mf_ifaces::IID_IMFSourceReaderEx });
    }
    HRESULT WINAPI GetStreamSelection(DWORD idx, BOOL *sel) override
    {
        if (!sel) return E_POINTER;
        if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        *sel = tt::locked_copy(lock_, selected_) ? TRUE : FALSE;
        return S_OK;
    }
    HRESULT WINAPI SetStreamSelection(DWORD idx, BOOL sel) override
    {
        if (idx != ALL_STREAMS && !match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        tt::ScopedLock l(lock_);
        selected_ = sel != 0;
        return S_OK;
    }
    HRESULT WINAPI GetNativeMediaType(DWORD idx, DWORD ti, IMFMediaType_ **type) override
    {
        if (!tt_probe_out_ptr((void **)type)) return E_POINTER;
        if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        if (ti != 0) return MF_E_NO_MORE_TYPES;
        tt::CallRefs refs;
        MtRef *nat = nullptr;
        { tt::ScopedLock l(lock_); nat = native_; if (nat) nat->grab(); }
        if (nat) refs.hold(nat, drop_mt);
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr < 0) return hr;
        refs.hold(copy);
        if (nat) { tt::AppCall app; nat->ptr->CopyAllItems(copy); }
        if (!tt_poke(type, copy)) return E_POINTER;
        refs.give(copy);
        return S_OK;
    }
    HRESULT WINAPI GetCurrentMediaType(DWORD idx, IMFMediaType_ **type) override
    {
        if (!tt_probe_out_ptr((void **)type)) return E_POINTER;
        if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        tt::CallRefs refs;
        MtRef *cur = nullptr;
        { tt::ScopedLock l(lock_); cur = current_; if (cur) cur->grab(); }
        if (cur) refs.hold(cur, drop_mt);
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr < 0) return hr;
        refs.hold(copy);
        if (cur) { tt::AppCall app; cur->ptr->CopyAllItems(copy); }
        if (!tt_poke(type, copy)) return E_POINTER;
        refs.give(copy);
        return S_OK;
    }
    static double read_pcm_sample(const BYTE *p, bool is_float, UINT32 bits)
    {
        if (is_float) {
            if (bits == 64) { double v = 0; memcpy(&v, p, 8); return v; }
            float v = 0; memcpy(&v, p, 4); return (double)v;
        }
        if (bits == 8) return ((double)p[0] - 128.0) / 128.0;
        if (bits == 24) {
            int32_t v = (int32_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16));
            if (v & 0x800000) v |= ~0xFFFFFF;
            return (double)v / 8388608.0;
        }
        if (bits == 32) { int32_t v = 0; memcpy(&v, p, 4); return (double)v / 2147483648.0; }
        int16_t v = 0; memcpy(&v, p, 2); return (double)v / 32768.0;
    }
    static void write_pcm_sample(BYTE *p, double s, bool is_float, UINT32 bits)
    {
        if (is_float) {
            if (bits == 64) { memcpy(p, &s, 8); return; }
            float v = (float)s; memcpy(p, &v, 4); return;
        }
        if (!(s >= -1.0)) s = (s == s) ? -1.0 : 0.0; /* clamp NaN to 0.0 and < -1.0 to -1.0 */
        if (s > 1.0) s = 1.0;
        if (bits == 8) {
            int v = (int)(s * 128.0 + 128.5);
            if (v < 0) v = 0;
            if (v > 255) v = 255;
            p[0] = (BYTE)v;
        } else if (bits == 24) {
            double sc = s * 8388608.0;
            int32_t v = sc >= 8388607.0 ? 8388607 : (sc <= -8388608.0 ? -8388608 : (int32_t)sc);
            uint32_t u = (uint32_t)v;
            p[0] = (BYTE)(u & 0xFFu);
            p[1] = (BYTE)((u >> 8) & 0xFFu);
            p[2] = (BYTE)((u >> 16) & 0xFFu);
        } else if (bits == 32) {
            double sc = s * 2147483648.0;
            int32_t v = sc >= 2147483647.0 ? INT32_MAX : (sc <= -2147483648.0 ? INT32_MIN : (int32_t)sc);
            memcpy(p, &v, 4);
        } else {
            double sc = s * 32768.0;
            int16_t v = sc >= 32767.0 ? INT16_MAX : (sc <= -32768.0 ? INT16_MIN : (int16_t)sc);
            memcpy(p, &v, 2);
        }
    }
    HRESULT WINAPI SetCurrentMediaType(DWORD idx, DWORD *res, IMFMediaType_ *type) override
    {
        if (res) return E_INVALIDARG;
        if (!type) return E_POINTER;
        if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        if (!tt_probe_com_iface(type, 33, true)) return E_INVALIDARG;
        tt::SelfPin<WavSourceReader> self_pin(this);
        GUID maj = {}, sub = {};
        GUID k_maj = MF_MT_MAJOR_TYPE, k_sub = MF_MT_SUBTYPE;
        HRESULT mhr, shr = E_FAIL;
        { tt::AppCall app; mhr = type->GetGUID(k_maj, &maj); if (mhr >= 0) shr = type->GetGUID(k_sub, &sub); }
        if (mhr < 0 || shr < 0) return E_INVALIDARG;
        if (!tt_guid_eq(maj, MFMediaType_Audio)) return MF_E_INVALIDMEDIATYPE;
        if (!is_pcm_or_float_sub(sub)) return MF_E_TOPO_CODEC_NOT_FOUND;
        bool want_float = tt_guid_eq(sub, MFAudioFormat_Float);
        UINT32 bits = 0, ch = 0, rate = 0;
        (void)with_sg(MF_MT_AUDIO_BITS_PER_SAMPLE, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &bits); });
        (void)with_sg(MF_MT_AUDIO_NUM_CHANNELS, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &ch); });
        (void)with_sg(MF_MT_AUDIO_SAMPLES_PER_SECOND, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &rate); });
        if (!bits) bits = (want_float == in_float_) ? in_bits_ : (want_float ? 32u : 16u);
        if (!ch) ch = in_ch_;
        if (!rate) rate = in_rate_;
        bool ok_bits = want_float ? (bits == 32u || bits == 64u) : (bits == 8u || bits == 16u || bits == 24u || bits == 32u);
        if (!ok_bits || !ch || ch > 64u || !rate) return MF_E_INVALIDMEDIATYPE;
        uint64_t ba = (uint64_t)(bits / 8u) * ch;
        uint64_t avg = ba * rate;
        if (!ba || ba > UINT32_MAX || !avg || avg > UINT32_MAX) return MF_E_INVALIDMEDIATYPE;
        bool conv = (want_float != in_float_ || bits != in_bits_ || ch != in_ch_ || rate != in_rate_);
        if (conv) {
            bool ok_in = in_float_ ? (in_bits_ == 32u || in_bits_ == 64u)
                                   : (in_bits_ == 8u || in_bits_ == 16u || in_bits_ == 24u || in_bits_ == 32u);
            if (!ok_in || block_align_ < (in_bits_ / 8u) * in_ch_) return MF_E_TOPO_CODEC_NOT_FOUND;
        }
        tt::CallRefs refs;
        MtRef *nat = nullptr;
        { tt::ScopedLock l(lock_); nat = native_; if (nat) nat->grab(); }
        if (nat) refs.hold(nat, drop_mt);
        IMFMediaType_ *clone = nullptr;
        if (tt_mf_create_media_type(&clone) < 0 || !clone) return E_OUTOFMEMORY;
        refs.hold(clone);
        if (nat) { tt::AppCall app; nat->ptr->CopyAllItems(clone); }
        { tt::AppCall app; type->CopyAllItems(clone); }
        clone->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
        clone->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
        clone->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
        clone->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, (UINT32)ba);
        clone->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, (UINT32)avg);
        clone->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        clone->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
        refs.give(clone);
        MtRef *clone_ref = MtRef::adopt(clone);
        if (!clone_ref) return E_OUTOFMEMORY;
        MtRef *old = nullptr;
        {
            tt::ScopedLock l(lock_);
            old = current_;
            current_ = clone_ref;
            out_float_ = want_float;
            out_bits_ = bits;
            out_ch_ = ch;
            out_rate_ = rate;
            out_block_align_ = (UINT32)ba;
            out_avg_bps_ = (UINT32)avg;
            need_convert_ = conv;
            out_frame_pos_ = ((uint64_t)(pos_ / block_align_) * out_rate_) / in_rate_;
        }
        if (old) refs.hold(old, drop_mt);
        return S_OK;
    }
    HRESULT WINAPI SetCurrentPosition(const GUID &, const PROPVARIANT &pos) override
    {
        PROPVARIANT pos_snap = {};
        if (!tt_peek_copy(&pos_snap, &pos, sizeof(pos_snap))) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (pos_snap.vt == VT_I8 && pos_snap.hVal >= 0) {
            uint64_t secs = (uint64_t)pos_snap.hVal / 10000000ull;
            uint64_t rem = (uint64_t)pos_snap.hVal % 10000000ull;
            if (secs > data_.size() / avg_bps_) {
                pos_ = data_.size();
            } else {
                uint64_t off = secs * avg_bps_ + (rem * avg_bps_) / 10000000ull;
                off = (off / block_align_) * block_align_;
                pos_ = off < data_.size() ? (size_t)off : data_.size();
            }
        } else pos_ = 0;
        out_frame_pos_ = ((uint64_t)(pos_ / block_align_) * out_rate_) / in_rate_;
        return S_OK;
    }
    HRESULT WINAPI ReadSample(DWORD idx, DWORD flags, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample) override
    {
        if (!sflags || (!sample && !(flags & 1u /* MF_SOURCE_READER_CONTROLF_DRAIN */))) return E_POINTER;
        if ((actual && !tt_probe_write_obj(actual)) ||
            !tt_probe_write_obj(sflags) ||
            (ts && !tt_probe_write_obj(ts)) ||
            (sample && !tt_probe_out_ptr((void **)sample)))
            return E_POINTER;
        if (actual) (void)tt_poke(actual, idx);
        (void)tt_poke(sflags, (DWORD)0);
        if (ts) (void)tt_poke_zero(ts, sizeof(*ts));
        if (sample) (void)tt_poke_zero(sample, sizeof(*sample));
        if (idx != ALL_STREAMS && !match_stream(idx)) {
            if (!tt_poke(sflags, (DWORD)RF_ERROR)) return E_POINTER;
            return MF_E_INVALIDSTREAMNUMBER;
        }
        if ((flags & 1u /* MF_SOURCE_READER_CONTROLF_DRAIN */) && !sample) {
            if (!tt::locked_copy(lock_, selected_)) {
                if (!tt_poke(sflags, (DWORD)RF_ERROR)) return E_POINTER;
                return MF_E_INVALIDREQUEST;
            }
            if ((actual && !tt_poke(actual, (DWORD)0)) || !tt_poke(sflags, (DWORD)RF_ENDOFSTREAM)) return E_POINTER;
            return S_OK;
        }
        size_t off = 0, chunk = 0;
        uint64_t start_out_frame = 0, chunk_out_frames = 0;
        bool selected = false, conv = false, ofloat = false;
        UINT32 obits = 16, och = 1, orate = 44100, oba = 2;
        {
            tt::ScopedLock l(lock_);
            selected = selected_;
            conv = need_convert_;
            ofloat = out_float_;
            obits = out_bits_;
            och = out_ch_;
            orate = out_rate_;
            oba = out_block_align_;
            if (selected) {
                if (!conv) {
                    if (pos_ < data_.size()) {
                        off = pos_;
                        chunk = std::min<size_t>(data_.size() - pos_, std::max<size_t>(block_align_, (avg_bps_ / 20 / block_align_) * block_align_));
                        pos_ += chunk;
                        out_frame_pos_ = ((uint64_t)(pos_ / block_align_) * orate) / in_rate_;
                    }
                } else {
                    uint64_t total_in = data_.size() / block_align_;
                    uint64_t total_out = (total_in * orate) / in_rate_;
                    if (out_frame_pos_ < total_out) {
                        start_out_frame = out_frame_pos_;
                        uint64_t want = std::max<uint64_t>(1u, orate / 20u);
                        chunk_out_frames = std::min<uint64_t>(total_out - out_frame_pos_, want);
                        out_frame_pos_ += chunk_out_frames;
                        uint64_t in_done = (out_frame_pos_ * in_rate_) / orate;
                        pos_ = (size_t)std::min<uint64_t>(data_.size(), in_done * block_align_);
                    }
                }
            }
        }
        if (!selected) { if (!tt_poke(sflags, (DWORD)RF_ERROR)) return E_POINTER; return MF_E_INVALIDREQUEST; }
        if (actual && !tt_poke(actual, (DWORD)0)) return E_POINTER;
        if (!conv) {
            if (!chunk) { if (!tt_poke(sflags, (DWORD)RF_ENDOFSTREAM)) return E_POINTER; return S_OK; }
            LONGLONG t = (LONGLONG)((uint64_t)off * 10000000ull / avg_bps_);
            if (ts && !tt_poke_copy(ts, &t, sizeof(t))) return E_POINTER;
            if (!sample) return S_OK;
            IMFSample_ *smp = nullptr;
            IMFMediaBuffer_ *mb = nullptr;
            if (tt_mf_create_sample(&smp) < 0 || tt_mf_create_memory_buffer((DWORD)chunk, &mb) < 0) {
                if (smp) smp->Release();
                return E_OUTOFMEMORY;
            }
            BYTE *dst = nullptr;
            if (mb->Lock(&dst, nullptr, nullptr) >= 0) {
                memcpy(dst, data_.data() + off, chunk);
                mb->Unlock();
                mb->SetCurrentLength((DWORD)chunk);
            }
            LONGLONG d = (LONGLONG)((uint64_t)chunk * 10000000ull / avg_bps_);
            smp->AddBuffer(mb);
            mb->Release();
            smp->SetSampleTime(t);
            smp->SetSampleDuration(d);
            if (!tt_poke(sample, smp)) { smp->Release(); return E_POINTER; }
            return S_OK;
        }
        if (!chunk_out_frames) { if (!tt_poke(sflags, (DWORD)RF_ENDOFSTREAM)) return E_POINTER; return S_OK; }
        uint64_t out_bytes64 = chunk_out_frames * oba;
        if (!out_bytes64 || out_bytes64 > UINT32_MAX) return E_OUTOFMEMORY;
        LONGLONG t = (LONGLONG)(start_out_frame * 10000000ull / orate);
        if (ts && !tt_poke_copy(ts, &t, sizeof(t))) return E_POINTER;
        if (!sample) return S_OK;
        IMFSample_ *smp = nullptr;
        IMFMediaBuffer_ *mb = nullptr;
        if (tt_mf_create_sample(&smp) < 0 || tt_mf_create_memory_buffer((DWORD)out_bytes64, &mb) < 0) {
            if (smp) smp->Release();
            return E_OUTOFMEMORY;
        }
        BYTE *dst = nullptr;
        if (mb->Lock(&dst, nullptr, nullptr) >= 0) {
            uint64_t total_in = data_.size() / block_align_;
            UINT32 in_bps = in_bits_ / 8u, out_bps = obits / 8u;
            double ratio = (double)in_rate_ / (double)orate;
            for (uint64_t i = 0; i < chunk_out_frames; i++) {
                double sp = (double)(start_out_frame + i) * ratio;
                uint64_t f0 = (uint64_t)sp;
                double frac = sp - (double)f0;
                if (f0 >= total_in) { f0 = total_in - 1; frac = 0.0; }
                uint64_t f1 = (f0 + 1 < total_in) ? (f0 + 1) : f0;
                const BYTE *p0 = (const BYTE *)data_.data() + f0 * block_align_;
                const BYTE *p1 = (const BYTE *)data_.data() + f1 * block_align_;
                BYTE *od = dst + i * oba;
                for (UINT32 c = 0; c < och; c++) {
                    double val = 0.0;
                    if (in_ch_ == 1) {
                        double s0 = read_pcm_sample(p0, in_float_, in_bits_);
                        double s1 = read_pcm_sample(p1, in_float_, in_bits_);
                        val = s0 + (s1 - s0) * frac;
                    } else if (och == 1) {
                        double sum = 0.0;
                        for (UINT32 ic = 0; ic < in_ch_; ic++) {
                            double s0 = read_pcm_sample(p0 + ic * in_bps, in_float_, in_bits_);
                            double s1 = read_pcm_sample(p1 + ic * in_bps, in_float_, in_bits_);
                            sum += s0 + (s1 - s0) * frac;
                        }
                        val = sum / (double)in_ch_;
                    } else if (c < in_ch_) {
                        double s0 = read_pcm_sample(p0 + c * in_bps, in_float_, in_bits_);
                        double s1 = read_pcm_sample(p1 + c * in_bps, in_float_, in_bits_);
                        val = s0 + (s1 - s0) * frac;
                    }
                    write_pcm_sample(od + c * out_bps, val, ofloat, obits);
                }
            }
            mb->Unlock();
            mb->SetCurrentLength((DWORD)out_bytes64);
        }
        LONGLONG d = (LONGLONG)(chunk_out_frames * 10000000ull / orate);
        smp->AddBuffer(mb);
        mb->Release();
        smp->SetSampleTime(t);
        smp->SetSampleDuration(d);
        if (!tt_poke(sample, smp)) { smp->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Flush(DWORD idx) override
    {
        if (idx != ALL_STREAMS && !match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        return S_OK;
    }
    class WavMediaSource final : public tt::Com<WavMediaSource, IMFMediaSource_> {
        LONG own_refs_ = 1;
        WavSourceReader *r_;
        IMFMediaEventQueue_ *q_ = nullptr;
    public:
        explicit WavMediaSource(WavSourceReader *r) : r_(r) { r_->AddRef(); tt_mf_create_event_queue(&q_); }
        ~WavMediaSource() = default;
        [[gnu::noinline, gnu::cold]] static void destroy(void *p)
        {
            auto *self = static_cast<WavMediaSource *>(p);
            if (!self || tt_unwind_ending) return;
            {
                tt::UnwindUndo rearm(self, destroy);
                if (auto *q = self->q_) { self->q_ = nullptr; q->Shutdown(); q->Release(); }
                if (auto *r = self->r_) { self->r_ = nullptr; r->Release(); }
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
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
            if (tt_guid_eq(*piid, IID_IMFGetService)) {
                auto *sv = new (std::nothrow) ReaderGetService<WavSourceReader>(r_);
                if (!sv) return E_OUTOFMEMORY;
                *out = static_cast<IMFGetService_ *>(sv);
                return S_OK;
            }
            return qi(*piid, out, { &IID_IMFMediaSource, &IID_IMFMediaEventGenerator });
        }
        HRESULT WINAPI GetEvent(DWORD f, IMFMediaEvent_ **ev) override { return q_ ? q_->GetEvent(f, ev) : E_FAIL; }
        HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *st) override { return q_ ? q_->BeginGetEvent(cb, st) : E_FAIL; }
        HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev) override { return q_ ? q_->EndGetEvent(res, ev) : E_FAIL; }
        HRESULT WINAPI QueueEvent(DWORD t, const GUID &ext, HRESULT st, const PROPVARIANT *v) override { return q_ ? q_->QueueEventParamVar(t, ext, st, v) : E_FAIL; }
        HRESULT WINAPI GetCharacteristics(DWORD *caps) override
        {
            if (!caps || !tt_mem_writable(caps, sizeof(*caps)) || !tt_poke(caps, (DWORD)0x6 /* CAN_SEEK | CAN_PAUSE */)) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            tt::CallRefs refs;
            IMFMediaType_ *mt = nullptr;
            HRESULT hr = tt_mf_create_media_type(&mt);
            if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
            refs.hold(mt);
            MtRef *nat = nullptr;
            bool selected = true;
            ULONGLONG dur = 0;
            {
                tt::ScopedLock l(r_->lock_);
                nat = r_->native_;
                if (nat) nat->grab();
                selected = r_->selected_;
                dur = (ULONGLONG)r_->data_.size() * 10000000ull / r_->avg_bps_;
            }
            if (nat) {
                refs.hold(nat, drop_mt);
                { tt::AppCall app; nat->ptr->CopyAllItems(mt); }
            }
            IMFStreamDescriptor_ *sd = nullptr;
            hr = tt_mf_create_stream_descriptor(0, 1, &mt, &sd);
            if (hr >= 0 && sd) {
                refs.hold(sd);
                IMFMediaTypeHandler_ *h = nullptr;
                if (sd->GetMediaTypeHandler(&h) >= 0 && h) {
                    h->SetCurrentMediaType(mt);
                    h->Release();
                }
            }
            refs.undo(mt);
            if (hr < 0 || !sd) return hr < 0 ? hr : E_OUTOFMEMORY;
            IMFPresentationDescriptor_ *pd = nullptr;
            hr = tt_mf_create_presentation_descriptor(1, &sd, &pd);
            refs.undo(sd);
            if (hr < 0 || !pd) return hr < 0 ? hr : E_OUTOFMEMORY;
            if (selected) pd->SelectStream(0);
            pd->SetUINT64(MF_PD_DURATION, dur);
            if (!tt_poke(out, pd)) { pd->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI Start(IMFPresentationDescriptor_ *, const GUID *, const PROPVARIANT *) override { return S_OK; }
        HRESULT WINAPI Stop() override { return S_OK; }
        HRESULT WINAPI Pause() override { return S_OK; }
        HRESULT WINAPI Shutdown() override { if (q_) q_->Shutdown(); return S_OK; }
    };
    HRESULT WINAPI GetServiceForStream(DWORD idx, const GUID &service, const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        GUID svc_g{}, iid_g{};
        if (!tt_probe_guid_ref(service, &svc_g) || !tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
        static const GUID null_guid = {};
        if (idx == MEDIASOURCE) {
            if (tt_guid_eq(svc_g, null_guid)) {
                WavMediaSource *ms = new (std::nothrow) WavMediaSource(this);
                if (!ms) return E_OUTOFMEMORY;
                HRESULT hr = ms->QueryInterface(iid_g, out);
                ms->Release();
                return hr;
            }
            if (tt_guid_eq(svc_g, MF_RATE_CONTROL_SERVICE))
                return reader_rate_service(this, iid_g, out);
        }
        return MF_E_UNSUPPORTED_SERVICE;
    }
    HRESULT WINAPI GetPresentationAttribute(DWORD idx, const GUID &attr, PROPVARIANT *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *pattr = tt_refiid_ptr(attr);
        GUID attr_snap{};
        if (!pattr || !tt_peek_copy(&attr_snap, pattr, sizeof(attr_snap))) return E_POINTER;
        PROPVARIANT v{};
        if (!tt_poke_copy(out, &v, sizeof(v))) return E_POINTER;
        if (idx == MEDIASOURCE) {
            if (tt_guid_eq(attr_snap, MF_PD_DURATION)) {
                v.vt = VT_UI8;
                v.uhVal = (ULONGLONG)data_.size() * 10000000ull / avg_bps_;
                return tt_poke_copy(out, &v, sizeof(v)) ? S_OK : E_POINTER;
            }
            if (tt_guid_eq(attr_snap, MF_SOURCE_READER_MEDIASOURCE_CHARACTERISTICS)) {
                v.vt = VT_UI4;
                v.ulVal = 0x6 /* CAN_SEEK | CAN_PAUSE */;
                return tt_poke_copy(out, &v, sizeof(v)) ? S_OK : E_POINTER;
            }
            return MF_E_ATTRIBUTENOTFOUND;
        }
        if (match_stream(idx)) {
            MtRef *nat = nullptr;
            { tt::ScopedLock l(lock_); nat = native_; if (nat) nat->grab(); }
            if (!nat) return MF_E_ATTRIBUTENOTFOUND;
            tt::CallRefs refs;
            refs.hold(nat, drop_mt);
            { tt::AppCall app; return nat->ptr->GetItem(attr_snap, out); }
        }
        return MF_E_ATTRIBUTENOTFOUND;
    }
    HRESULT WINAPI SetNativeMediaType(DWORD idx, IMFMediaType_ *media_type, DWORD *stream_flags) override
    {
        if (stream_flags) {
            if (!tt_mem_writable(stream_flags, sizeof(*stream_flags)) || !tt_poke(stream_flags, (DWORD)0)) return E_POINTER;
        }
        if (!media_type) return E_POINTER;
        if (!tt_probe_com_iface(media_type, 33, true)) return E_INVALIDARG;
        tt::SelfPin<WavSourceReader> self_pin(this);
        GUID major = {};
        HRESULT ghr = with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return media_type->GetGUID(g, &major); });
        if (ghr < 0) return MF_E_INVALIDMEDIATYPE;
        if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        if (!tt_guid_eq(major, MFMediaType_Audio)) return MF_E_INVALIDMEDIATYPE;
        tt::CallRefs refs;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr < 0) return hr;
        refs.hold(copy);
        { tt::AppCall app; media_type->CopyAllItems(copy); }
        refs.give(copy);
        MtRef *copy_ref = MtRef::adopt(copy);
        if (!copy_ref) return E_OUTOFMEMORY;
        MtRef *old_native = nullptr, *old_current = nullptr;
        {
            tt::ScopedLock l(lock_);
            old_native = native_;
            native_ = copy_ref;
            if (!need_convert_) {
                copy_ref->grab();
                old_current = current_;
                current_ = copy_ref;
            }
        }
        if (old_native) refs.hold(old_native, drop_mt);
        if (old_current) refs.hold(old_current, drop_mt);
        return S_OK;
    }
    HRESULT WINAPI AddTransformForStream(DWORD idx, tt::IUnknown *transform) override
    {
        if (!transform) return E_POINTER;
        tt::SelfPin<WavSourceReader> self_pin(this);
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        HRESULT hr = resolve_reader_transform(transform, &ref);
        if (hr < 0) return hr;
        tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
        HRESULT add_hr = S_OK;
        {
            tt::ScopedLock l(lock_);
            if (!match_stream(idx)) add_hr = MF_E_INVALIDSTREAMNUMBER;
            else if (!tt::try_vec_grow(transforms_, transforms_.size() + 1)) add_hr = E_OUTOFMEMORY;
            else {
                transforms_.push_back(ref);
                cb2 = callback2_;
            }
        }
        if (add_hr < 0) { ref->drop(); return add_hr; }
        if (cb2) { tt::AppCall app; cb2->OnTransformChange(); }
        return S_OK;
    }
    HRESULT WINAPI RemoveAllTransformsForStream(DWORD idx) override
    {
        tt::SelfPin<WavSourceReader> self_pin(this);
        tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
        {
            tt::CallRefs old_refs;
            std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *> old;
            {
                tt::ScopedLock l(lock_);
                if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
                old.swap(transforms_);
                cb2 = callback2_;
            }
            for (auto *t : old)
                if (t) old_refs.hold(t, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
            std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *>().swap(old);
        }
        if (cb2) { tt::AppCall app; cb2->OnTransformChange(); }
        return S_OK;
    }
    HRESULT WINAPI GetTransformForStream(DWORD idx, DWORD transform_index, GUID *category, IMFTransform_ **transform) override
    {
        if (!transform || !tt_mem_writable(transform, sizeof(*transform)) || !tt_poke_zero(transform, sizeof(*transform))) return E_POINTER;
        if (category && (!tt_mem_writable(category, sizeof(*category)) || !tt_poke_zero(category, sizeof(*category)))) return E_POINTER;
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
            if (transform_index >= transforms_.size()) return MF_E_INVALIDINDEX;
            ref = transforms_[transform_index];
            ref->grab();
        }
        tt::CallRefs refs;
        refs.hold(ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
        if (!tt_probe_com_slots(ref->ptr, { 1 }, false)) return E_INVALIDARG;
        if (category) {
            GUID cat = MFT_CATEGORY_AUDIO_EFFECT;
            if (!tt_poke_copy(category, &cat, sizeof(cat))) return E_POINTER;
        }
        { tt::AppCall app; ref->ptr->AddRef(); }
        if (!tt_poke(transform, ref->ptr)) { tt::com_release_safe(ref->ptr); return E_POINTER; }
        return S_OK;
    }
};

static HRESULT create_wav_reader(const char *url, IMFByteStream_ *bs, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    WavSourceReader *wr = new (std::nothrow) WavSourceReader;
    if (!wr) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(wr);
    if (wr->open(url, bs, attrs)) {
        if (!tt_poke(out, static_cast<IMFSourceReader_ *>(wr))) return E_POINTER;
        refs.give(wr);
        return S_OK;
    }
    return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
}
}   /* namespace */

static HRESULT create_reader(const char *url, IMFByteStream_ *bs, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
#ifdef TT_HAVE_FFMPEG
    if (tt_av_load()) {
        constexpr size_t sr_probe = sizeof(SourceReader) +
            (sizeof(ReadRequest) > 512u ? sizeof(ReadRequest) : 512u) + 32u * sizeof(void *);
        SourceReader *r = tt::try_alloc_probe(sr_probe) ? new (std::nothrow) SourceReader : nullptr;
        if (!r) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(r);
        HRESULT hr = r->open(url, bs, attrs);
        if (hr < 0) return hr;
        if (!tt_poke(out, static_cast<IMFSourceReader_ *>(r))) return E_POINTER;
        refs.give(r);
        return S_OK;
    }
#endif
    return create_wav_reader(url, bs, attrs, out);
}
HRESULT tt_mf_create_reader(const char *url, IMFByteStream_ *bs, IMFSourceReader_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IMFSourceReader_ *)nullptr)) return E_POINTER;
    return create_reader(url ? url : "", bs, nullptr, out);
}

/* "file:///C:/dir/a.mp4", "C:\\dir\\a.mp4" or a network URL */
char *tt_mf_unix_url(const WCHAR *url)
{
    char *u = tt_w2u(url, -1);
    if (!u) return nullptr;
    size_t ulen = strlen(u);
    std::string s;
    if (!tt::try_str_reserve(s, ulen)) { free(u); return nullptr; }
    s.assign(u, ulen);
    free(u);
    std::string dec, raw;
    bool is_file = false;
    if (!tt_file_url_to_win_path_u8(s, &dec, &raw, &is_file))
        return strdup(s.c_str());   /* http(s), rtsp, ... */
    const std::string &win = is_file ? dec : raw;
    if (win.empty()) return strdup("");
    char *p = tt_win_to_unix(win.c_str());
    if (p) return p;
    return strdup(win.c_str());
}

static WINAPI HRESULT tt_MFCreateSourceReaderFromURL(const WCHAR *url, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IMFSourceReader_ *)nullptr)) return E_POINTER;
    if (!url) return E_INVALIDARG;
    if (!tt_mf_started()) return MF_E_PLATFORM_NOT_INITIALIZED;
    if (attrs && !tt_probe_com_iface(attrs, 18, true)) return E_INVALIDARG;
    tt::Box<std::u16string> url_w;
    if (!url_w) return E_OUTOFMEMORY;
    bool oom = false;
    if (!tt_peek_guest_wstr(url, *url_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (url_w->empty()) return E_INVALIDARG;
    const WCHAR *surl = reinterpret_cast<const WCHAR *>(url_w->c_str());
    char *u = tt_mf_unix_url(surl);
    if (!u) return E_OUTOFMEMORY;
    if (!*u) { free(u); return E_INVALIDARG; }
    tt::CallRefs refs;
    refs.hold(u, free);
    if (!strstr(u, "://")) {
        struct stat st;
        if (stat(u, &st) == 0 && !S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))
            return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
        IMFByteStream_ *bs = nullptr;
        HRESULT hr = tt_mf_open_media_url(surl, &bs);
        if (hr < 0) return hr;
        refs.hold(bs);
        return create_reader(u, bs, attrs, out);
    }
    return create_reader(u, nullptr, attrs, out);
}
static WINAPI HRESULT tt_MFCreateSourceReaderFromByteStream(IMFByteStream_ *bs, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IMFSourceReader_ *)nullptr)) return E_POINTER;
    if (!bs) return E_INVALIDARG;
    if (!tt_mf_started()) return MF_E_PLATFORM_NOT_INITIALIZED;
    if (!tt_probe_com_iface(bs, 10, true)) return E_INVALIDARG;
    if (attrs && !tt_probe_com_iface(attrs, 18, true)) return E_INVALIDARG;
    return create_reader("", bs, attrs, out);
}
/* Outside anonymous namespace (prevent GCC IPA devirtualization on guest/DXVA2 COM objects) */
struct IDirect3DDeviceManager9_r : tt::IUnknown {
    virtual HRESULT WINAPI ResetDevice(tt::IUnknown *dev, UINT token) = 0;
    virtual HRESULT WINAPI OpenDeviceHandle(HANDLE *h) = 0;
    virtual HRESULT WINAPI CloseDeviceHandle(HANDLE h) = 0;
    virtual HRESULT WINAPI TestDevice(HANDLE h) = 0;
    virtual HRESULT WINAPI LockDevice(HANDLE h, void **dev, BOOL block) = 0;
    virtual HRESULT WINAPI UnlockDevice(HANDLE h, BOOL save_state) = 0;
    virtual HRESULT WINAPI GetVideoService(HANDLE h, const GUID &iid, void **out) = 0;
};

namespace {

struct Dm9LockState {
    IDirect3DDeviceManager9_r *dm;
    HANDLE h;
    void *dev;
    bool locked;
    static void cleanup(void *x)
    {
        auto *d = static_cast<Dm9LockState *>(x);
        if (!d) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(d, cleanup);
            if (d->locked) {
                d->locked = false;
                if (d->h && d->dm) { tt::AppCall app; d->dm->UnlockDevice(d->h, FALSE); }
            }
            if (HANDLE h = d->h) {
                d->h = nullptr;
                if (d->dm) { tt::AppCall app; d->dm->CloseDeviceHandle(h); }
            }
            if (void *dev = d->dev) {
                d->dev = nullptr;
                tt::com_release_safe(tt_d3d::unk(dev));
            }
            rearm.end();
        }
        delete d;
    }
};

static bool is_rgb_subtype_r(const GUID &sub)
{
    static constexpr GUID MF_RGB565_ = { 0x17, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_RGB555_ = { 0x18, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    return tt_guid_eq(sub, MFVideoFormat_RGB32) || tt_guid_eq(sub, MFVideoFormat_ARGB32) ||
           tt_guid_eq(sub, MFVideoFormat_RGB24) || tt_guid_eq(sub, MF_RGB565_) || tt_guid_eq(sub, MF_RGB555_);
}

static void prepare_vp_out_type(IMFMediaType_ *dst, IMFMediaType_ *req, IMFMediaType_ *nat)
{
    dst->SetUINT32(MF_MT_COMPRESSED, 0);
    dst->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    dst->SetUINT32(MF_MT_INTERLACE_MODE, 2);
    dst->DeleteItem(MF_MT_DEFAULT_STRIDE);
    dst->DeleteItem(MF_MT_PIXEL_ASPECT_RATIO);
    ULONGLONG req_fs = 0;
    if (req) {
        HRESULT fhr = with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return req->GetUINT64(g, &req_fs); });
        if (fhr >= 0 && (UINT32)(req_fs >> 32) && (UINT32)req_fs) {
            dst->SetUINT64(MF_MT_FRAME_SIZE, req_fs);
            return;
        }
    }
    ULONGLONG fs = 0, par = 0;
    if (nat && nat->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0 &&
        nat->GetUINT64(MF_MT_PIXEL_ASPECT_RATIO, &par) >= 0) {
        UINT32 w = (UINT32)(fs >> 32), h = (UINT32)fs;
        UINT32 num = (UINT32)(par >> 32), den = (UINT32)par;
        if (w && h && num && den && num != den) {
            if (num < den) {
                uint64_t nh = ((uint64_t)h * den + num / 2u) / num;
                if (nh > 0 && nh <= 0xFFFFFFFEull) h = (UINT32)((nh + 1ull) & ~1ull);
            } else {
                uint64_t nw = ((uint64_t)w * num + den / 2u) / den;
                if (nw > 0 && nw <= 0xFFFFFFFEull) w = (UINT32)((nw + 1ull) & ~1ull);
            }
            dst->SetUINT64(MF_MT_FRAME_SIZE, ((ULONGLONG)w << 32) | h);
        }
    }
}

using MtBox = tt::ComBoxNode<IMFMediaType_>;
using StreamBox = tt::ComBoxNode<IMFMediaStream_>;

class GenericSourceReader final : public tt::Com<GenericSourceReader, tt_mf_ifaces::IMFSourceReaderEx_> {
    struct StreamInfo {
        DWORD id = 0;
        BOOL selected = TRUE;
        DWORD pd_index = 0;
        IMFStreamDescriptor_ *sd = nullptr;
        IMFMediaType_ *native = nullptr;
        MtBox *current = nullptr;
        StreamBox *stream = nullptr;
        tt_mf_ifaces::ComRef<IMFTransform_> *dec_mft = nullptr;
        tt_mf_ifaces::ComRef<IMFTransform_> *vp_mft = nullptr;
        std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *> transforms;
        bool video = false;
        bool audio = false;
        bool is_audio_effect = false;
        bool mft_fed = false;
        bool mft_draining = false;
        bool eos = false;
        bool has_ts = false;
        LONGLONG last_ts = 0;
    };
    pthread_mutex_t start_lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t start_cv_ = PTHREAD_COND_INITIALIZER;
    bool starting_ = false;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFMediaSource_ *source_ = nullptr;
    IMFPresentationDescriptor_ *pd_ = nullptr;
    IMFAttributes_ *attrs_ = nullptr;
    tt::IUnknown *d3d_mgr_ = nullptr;
    UINT bind_extra_ = 0;
    UINT misc_flags_ = 0;
    bool enable_vp_ = false;
    bool enable_adv_vp_ = false;
    bool flush_sticky_ = false;
    std::vector<StreamInfo> streams_;
    bool shutdown_src_ = false;
    bool need_restart_ = true;
    uint64_t restart_gen_ = 0;
    bool has_pending_pos_ = false;
    LONGLONG pending_pos_ = 0;
    IMFSourceReaderCallback_ *callback_ = nullptr;   /* asynchronous mode */
    tt_mf_ifaces::IMFSourceReaderCallback2_ *callback2_ = nullptr;
    std::deque<ReadRequest> requests_;
    bool worker_ = false, in_flight_ = false, requests_abandoned_ = false;
    void clear_abandoned_requests_locked() { if (requests_abandoned_) { requests_.clear(); requests_abandoned_ = false; } }
    int flushes_ = 0;                                /* asynchronous flushes queued, not yet done */
    template <class R> friend void async_worker(void *);
    template <class R> friend bool async_kick_locked(R *);
    void flush_locked(DWORD index)
    {
        auto reset_one = [](StreamInfo &s) { s.mft_fed = false; s.mft_draining = false; };
        if (index == ALL_STREAMS) { for (auto &s : streams_) reset_one(s); }
        else if (StreamInfo *s = stream_of(index)) reset_one(*s);
    }
    void flush_mfts_unlocked(DWORD index)
    {
        for (size_t i = 0; ; i++) {
            tt_mf_ifaces::ComRef<IMFTransform_> *m = nullptr;
            {
                tt::ScopedLock l(lock_);
                if (index == ALL_STREAMS) {
                    if (i >= streams_.size()) break;
                    StreamInfo &s = streams_[i];
                    s.mft_fed = false;
                    s.mft_draining = false;
                    if (s.dec_mft) { m = s.dec_mft; m->grab(); }
                } else {
                    if (i > 0) break;
                    StreamInfo *s = stream_of(index);
                    if (!s) break;
                    s->mft_fed = false;
                    s->mft_draining = false;
                    if (s->dec_mft) { m = s->dec_mft; m->grab(); }
                }
            }
            if (m) {
                tt::CallRefs mrefs;
                mrefs.hold(m, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
                if (tt_probe_com_slots(m->ptr, { 23 }, false)) {
                    tt::AppCall app;
                    m->ptr->ProcessMessage(0x00000000u /* MFT_MESSAGE_COMMAND_FLUSH */, 0);
                }
            }
        }
    }
    void post_flush(DWORD index) { flush_mfts_unlocked(index); }

    /* the start is over; also when the program's source raised or the thread ended in it */
    static void start_over_unwind(void *self)
    {
        if (!self) return;
        GenericSourceReader *r = static_cast<GenericSourceReader *>(self);
        tt::PlainLock sl(r->start_lock_);
        r->starting_ = false;
        pthread_cond_broadcast(&r->start_cv_);
    }
    HRESULT ensure_started()
    {
        tt::UnwindUndo u(nullptr, start_over_unwind, /*at_end=*/true);
        {
            tt::ScopedLock sl(start_lock_);
            while (starting_ && !tt_process_only_exiter()) tt_cond_wait_look(&start_cv_, &start_lock_);   /* Win11 sweep170: sent=0 */
            if (starting_) return MF_E_SHUTDOWN;
            starting_ = true;
            u.held(this);
        }
        HRESULT hr = start_source();
        {
            tt::ScopedLock sl(start_lock_);
            starting_ = false;
            u.end();
            pthread_cond_broadcast(&start_cv_);
        }
        return hr;
    }
    HRESULT start_source()
    {
        DWORD want_streams = 0;
        bool has_pos = false;
        LONGLONG pos_val = 0;
        uint64_t gen = 0;
        {
            tt::ScopedLock l(lock_);
            if (!need_restart_) return S_OK;
            gen = restart_gen_;
            for (const auto &s : streams_) if (s.selected && !s.stream) want_streams++;
            has_pos = has_pending_pos_;
            pos_val = pending_pos_;
        }
        tt::CallRefs refs;
        PROPVARIANT pv = {};
        if (has_pos) { pv.vt = VT_I8; pv.hVal = pos_val; }
        GUID guid_null = {};
        HRESULT hr;
        { tt::AppCall app; hr = source_->Start(pd_, &guid_null, &pv); }
        if (hr < 0) return hr;
        bool got_started = false;
        DWORD got_streams = 0;
        HRESULT err_hr = S_OK;
        for (;;) {
            DWORD eflags = (got_started && got_streams >= want_streams) ? 1u /* MF_EVENT_FLAG_NO_WAIT */ : 0u;
            IMFMediaEvent_ *ev = nullptr;
            HRESULT ehr;
            { tt::AppCall app; ehr = source_->GetEvent(eflags, &ev); }
            if (ehr < 0 || !ev) break;
            if (!tt_probe_com_iface(ev, 37, true)) { tt::com_release_safe(ev); err_hr = E_FAIL; break; }
            refs.hold(ev, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
            MediaEventType et = (MediaEventType)0;
            HRESULT ev_status = S_OK;
            {
                tt::AppCall app;
                ev->GetType(&et);
                ev->GetStatus(&ev_status);
            }
            if (et == MEError_) {
                err_hr = ev_status < 0 ? ev_status : E_FAIL;
                refs.undo(ev);
                break;
            }
            if (et == MESourceStarted || et == MESourceSeeked) {
                if (ev_status < 0) {
                    err_hr = ev_status;
                    refs.undo(ev);
                    break;
                }
                got_started = true;
            } else if (et == MENewStream || et == MEUpdatedStream) {
                PROPVARIANT v = {};
                HRESULT vhr;
                { tt::AppCall app; vhr = ev->GetValue(&v); }
                if (vhr >= 0 && v.vt == VT_UNKNOWN && v.punkVal) {
                    tt::IUnknown *u = (tt::IUnknown *)v.punkVal;
                    refs.hold(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                    IMFMediaStream_ *ms = nullptr;
                    GUID iid_ms = IID_IMFMediaStream;
                    HRESULT qhr = E_FAIL;
                    if (tt_probe_com_slots(u, { 0 })) { tt::AppCall app; qhr = u->QueryInterface(iid_ms, (void **)&ms); }
                    if (qhr >= 0 && ms) {
                        if (!tt_probe_com_iface(ms, 10, true)) {
                            tt::com_release_safe(ms);
                        } else {
                            refs.hold(ms, [](void *p) { tt::com_release_safe(static_cast<IMFMediaStream_ *>(p)); });
                            DWORD sid = 0;
                            IMFStreamDescriptor_ *sd = nullptr;
                            HRESULT dhr;
                            { tt::AppCall app; dhr = ms->GetStreamDescriptor(&sd); }
                            if (dhr >= 0 && sd) {
                                if (!tt_probe_com_iface(sd, 35, true)) {
                                    tt::com_release_safe(sd);
                                } else {
                                    refs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
                                    { tt::AppCall app; sd->GetStreamIdentifier(&sid); }
                                    refs.undo(sd);
                                }
                            }
                            StreamBox *nb = new (std::nothrow) StreamBox(ms);
                            if (nb) {
                                refs.give(ms);
                                bool was_missing = false;
                                StreamBox *drop_box = nullptr;
                                {
                                    tt::ScopedLock l(lock_);
                                    bool placed = false;
                                    for (auto &si : streams_) {
                                        if (si.id == sid) {
                                            if (!si.stream) was_missing = true;
                                            else drop_box = si.stream;
                                            si.stream = nb;
                                            placed = true;
                                            break;
                                        }
                                    }
                                    if (!placed) drop_box = nb;
                                }
                                if (drop_box) refs.hold(drop_box, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
                                if (was_missing) got_streams++;
                            } else {
                                refs.undo(ms);
                            }
                        }
                    }
                    refs.undo(u);
                }
            }
            refs.undo(ev);
        }
        if (err_hr < 0) return err_hr;
        {
            tt::ScopedLock l(lock_);
            if (restart_gen_ == gen) need_restart_ = has_pending_pos_ = false;   /* a start that failed keeps the position */
        }
        return S_OK;
    }

    StreamInfo *stream_of(DWORD index, DWORD *out_idx = nullptr)
    {
        if (index == FIRST_VIDEO || index == FIRST_AUDIO) {
            bool want_video = index == FIRST_VIDEO;
            for (size_t i = 0; i < streams_.size(); i++) {
                if (want_video ? streams_[i].video : streams_[i].audio) {
                    if (out_idx) *out_idx = (DWORD)i;
                    return &streams_[i];
                }
            }
            return nullptr;
        }
        if (index >= streams_.size()) return nullptr;
        if (out_idx) *out_idx = index;
        return &streams_[index];
    }

public:
    LONG gsr_refs_ = 1;
    GenericSourceReader() = default;
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<GenericSourceReader *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb, false, true);
            while (!self->streams_.empty()) {
                auto &s = self->streams_.back();
                if (auto *x = s.stream) { s.stream = nullptr; x->unpin(); }
                if (auto *x = s.current) { s.current = nullptr; x->unpin(); }
                if (auto *x = s.dec_mft) { s.dec_mft = nullptr; x->drop(); }
                if (auto *x = s.vp_mft) { s.vp_mft = nullptr; x->drop(); }
                while (!s.transforms.empty()) {
                    auto *t = s.transforms.back();
                    s.transforms.pop_back();
                    if (t) t->drop();
                }
                if (auto *x = s.native) { s.native = nullptr; tt::com_release_safe(x); }
                if (auto *x = s.sd) { s.sd = nullptr; tt::com_release_safe(x); }
                self->streams_.pop_back();
            }
            if (auto *x = self->callback2_) { self->callback2_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->callback_) { self->callback_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->d3d_mgr_) { self->d3d_mgr_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->attrs_) { self->attrs_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->pd_) { self->pd_ = nullptr; tt::com_release_safe(x); }
            if (self->source_ && self->shutdown_src_) {
                self->shutdown_src_ = false;
                if (tt_probe_com_iface(self->source_, 11, true)) { tt::AppCall app; self->source_->Shutdown(); }
            }
            if (auto *x = self->source_) { self->source_ = nullptr; tt::com_release_safe(x); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(GenericSourceReader *p) { destroy_cb(p); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&gsr_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&gsr_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
        return (ULONG)r;
    }
    ~GenericSourceReader()
    {
        pthread_cond_destroy(&start_cv_);
        pthread_mutex_destroy(&start_lock_);
        pthread_mutex_destroy(&lock_);
    }

    HRESULT init(IMFMediaSource_ *src, IMFAttributes_ *attrs)
    {
        if (!src) return E_POINTER;
        static constexpr GUID kDisconnectOnShutdown = { 0x56b67165, 0x219e, 0x456d, { 0xa2, 0x2e, 0x2d, 0x30, 0x04, 0xc7, 0xfe, 0x56 } };
        bool want_shutdown = true;
        UINT32 dis = 0;
        if (attrs) {
            GUID k_dis = kDisconnectOnShutdown;
            { tt::AppCall app; if (attrs->GetUINT32(k_dis, &dis) >= 0 && dis) want_shutdown = false; }
            { tt::AppCall app; attrs->AddRef(); }
            attrs_ = attrs;
            UINT32 vp = 0, adv = 0;
            GUID k_vp = MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, k_adv = MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING;
            { tt::AppCall app; if (attrs->GetUINT32(k_vp, &vp) >= 0 && vp) enable_vp_ = true; }
            { tt::AppCall app; if (attrs->GetUINT32(k_adv, &adv) >= 0 && adv) enable_adv_vp_ = true; }
            tt::IUnknown *dm = nullptr;
            GUID k_dm = MF_SOURCE_READER_D3D_MANAGER, iid_unk = IID_IUnknown;
            HRESULT dhr;
            { tt::AppCall app; dhr = attrs->GetUnknown(k_dm, iid_unk, (void **)&dm); }
            if (dhr >= 0 && dm) {
                if (tt_probe_com_iface(dm, 3, true)) d3d_mgr_ = dm;
                else tt::com_release_safe(dm);
            }
            UINT32 bind = 0;
            if (with_sg(MF_SA_D3D11_BINDFLAGS, [&](const GUID &g) { tt::AppCall app; return attrs->GetUINT32(g, &bind); }) >= 0 && bind) bind_extra_ = bind;
            UINT misc = 0;
            if (tt_mf_d3d11_shared_misc(attrs, &misc)) misc_flags_ = misc;
            IMFSourceReaderCallback_ *cb = nullptr;
            GUID k_cb = MF_SOURCE_READER_ASYNC_CALLBACK, iid_cb = IID_IMFSourceReaderCallback;
            HRESULT cbhr;
            { tt::AppCall app; cbhr = attrs->GetUnknown(k_cb, iid_cb, (void **)&cb); }
            if (cbhr >= 0 && cb) {
                if (tt_probe_com_iface(cb, 6, true)) {
                    callback_ = cb;
                    callback2_ = qi_reader_callback2(cb);
                } else tt::com_release_safe(cb);   /* not a callback: never called */
            }
        }
        { tt::AppCall app; src->AddRef(); }
        source_ = src;
        IMFPresentationDescriptor_ *pd = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = source_->CreatePresentationDescriptor(&pd); }
        if (hr < 0 || !pd) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(pd, 35, true)) { tt::com_release_safe(pd); return E_INVALIDARG; }
        pd_ = pd;
        DWORD count = 0;
        { tt::AppCall app; hr = pd_->GetStreamDescriptorCount(&count); }
        if (hr < 0) return hr;
        for (DWORD i = 0; i < count; i++) {
            BOOL sel = FALSE;
            IMFStreamDescriptor_ *sd = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = pd_->GetStreamDescriptorByIndex(i, &sel, &sd); }
            if (ghr < 0 || !sd) continue;
            if (!tt_probe_com_slots(sd, { 33, 34 })) {
                tt::com_release_safe(sd);
                return E_INVALIDARG;
            }
            tt::CallRefs srefs;
            srefs.hold(sd, [](void *p) { tt::com_release_safe((IMFStreamDescriptor_ *)p); });
            StreamInfo si;
            si.selected = sel;
            si.pd_index = i;
            si.sd = sd;
            { tt::AppCall app; sd->GetStreamIdentifier(&si.id); }
            IMFMediaTypeHandler_ *mth = nullptr;
            HRESULT mhr;
            { tt::AppCall app; mhr = sd->GetMediaTypeHandler(&mth); }
            if (mhr >= 0 && mth) {
                tt::UnwindUndo mth_undo(mth, [](void *p) { tt::com_release_safe((IMFMediaTypeHandler_ *)p); });
                if (!tt_probe_com_slots(mth, { 5, 7 })) {
                    mth_undo.end();
                    tt::com_release_safe(mth);
                    return E_INVALIDARG;
                }
                HRESULT thr;
                { tt::AppCall app; thr = mth->GetCurrentMediaType(&si.native); }
                if (thr < 0 || !si.native) {
                    si.native = nullptr;
                    { tt::AppCall app; thr = mth->GetMediaTypeByIndex(0, &si.native); }
                    if (thr < 0) si.native = nullptr;
                }
                if (si.native) srefs.hold(si.native, [](void *p) { tt::com_release_safe((IMFMediaType_ *)p); });
                mth_undo.end();
                tt::com_release_safe(mth);
            }
            if (si.native) {
                if (!tt_probe_com_slots(si.native, { 10, 32 })) return E_INVALIDARG;
                GUID maj = {}, k_maj = MF_MT_MAJOR_TYPE;
                HRESULT ghr2;
                { tt::AppCall app; ghr2 = si.native->GetGUID(k_maj, &maj); }
                if (ghr2 >= 0) {
                    si.video = tt_guid_eq(maj, MFMediaType_Video);
                    si.audio = tt_guid_eq(maj, MFMediaType_Audio);
                }
                { tt::AppCall app; si.native->AddRef(); }
                si.current = new (std::nothrow) MtBox(si.native);
                if (!si.current) { tt::com_release_safe(si.native); return E_OUTOFMEMORY; }
            }
            streams_.push_back(si);
            if (si.native) srefs.give(si.native);
            srefs.give(sd);
        }
        shutdown_src_ = want_shutdown;
        return S_OK;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        return qi(*piid, out, { &IID_IMFSourceReader, &tt_mf_ifaces::IID_IMFSourceReaderEx });
    }
    HRESULT WINAPI GetStreamSelection(DWORD index, BOOL *selected) override
    {
        if (!selected) return E_POINTER;   /* another bad pointer raises (Win11 26100) */
        BOOL sel;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            sel = s->selected;
        }
        *selected = sel;
        return S_OK;
    }
    static void drain_stream_boxes(void *p)
    {
        auto *v = static_cast<std::vector<StreamBox *> *>(p);
        if (!v || v->empty() || tt_unwind_ending) return;
        tt::UnwindUndo re_u(v, drain_stream_boxes);
        while (!v->empty()) {
            StreamBox *b = v->back();
            v->pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b && !tt_unwind_ending) b->unpin();
        }
        re_u.end();
    }
    HRESULT WINAPI SetStreamSelection(DWORD index, BOOL selected) override
    {
        tt::SelfPin<GenericSourceReader> self_pin(this);
        tt::BoxVec<DWORD> pd_indices;
        tt::BoxVec<StreamBox *> drop_streams;
        if (!pd_indices.v || !drop_streams.v) return E_OUTOFMEMORY;
        tt::UnwindUndo drop_u(drop_streams.v, drain_stream_boxes);
        bool changed = false;
        {
            tt::ScopedLock l(lock_);
            BOOL ns = selected ? TRUE : FALSE;
            if (index == ALL_STREAMS) {
                size_t need_pd = streams_.size(), need_drop = 0;
                for (size_t i = 0; i < streams_.size(); i++)
                    if (!ns && streams_[i].stream) need_drop++;
                if ((need_pd && !tt::try_vec_grow(*pd_indices.v, pd_indices.v->size() + need_pd)) ||
                    (need_drop && !tt::try_vec_grow(*drop_streams.v, drop_streams.v->size() + need_drop))) {
                    drop_u.end();
                    return E_OUTOFMEMORY;
                }
                for (size_t i = 0; i < streams_.size(); i++) {
                    if (streams_[i].selected != ns) changed = true;
                    streams_[i].selected = ns;
                    if (!ns && streams_[i].stream) { drop_streams.v->push_back(streams_[i].stream); streams_[i].stream = nullptr; }
                    pd_indices.v->push_back(streams_[i].pd_index);
                }
            } else {
                StreamInfo *s = stream_of(index);
                if (!s) { drop_u.end(); return MF_E_INVALIDSTREAMNUMBER; }
                size_t need_drop = (!ns && s->stream) ? 1u : 0u;
                if (!tt::try_vec_grow(*pd_indices.v, pd_indices.v->size() + 1u) ||
                    (need_drop && !tt::try_vec_grow(*drop_streams.v, drop_streams.v->size() + need_drop))) {
                    drop_u.end();
                    return E_OUTOFMEMORY;
                }
                if (s->selected != ns) changed = true;
                s->selected = ns;
                if (!ns && s->stream) { drop_streams.v->push_back(s->stream); s->stream = nullptr; }
                pd_indices.v->push_back(s->pd_index);
            }
            if (changed) {
                need_restart_ = true;
                restart_gen_++;
                for (auto &si : streams_) { si.has_ts = false; si.last_ts = 0; si.eos = false; }
            }
        }
        while (!drop_streams.v->empty()) {
            StreamBox *b = drop_streams.v->back();
            drop_streams.v->pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b) b->unpin();
        }
        drop_u.end();
        if (pd_ && tt_probe_com_slots(pd_, { selected ? (size_t)35 : (size_t)36 }, false)) {
            for (DWORD pi : *pd_indices.v) {
                tt::AppCall app;
                if (selected) pd_->SelectStream(pi); else pd_->DeselectStream(pi);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetNativeMediaType(DWORD index, DWORD mt_idx, IMFMediaType_ **type) override
    {
        if (!tt_probe_out_ptr((void **)type)) return E_POINTER;
        tt::SelfPin<GenericSourceReader> self_pin(this);
        /* streams_, sd, and native are immutable after init() */
        StreamInfo *s = stream_of(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        if (mt_idx == 0xFFFFFFFFu /* MF_SOURCE_READER_CURRENT_TYPE_INDEX */) mt_idx = 0;
        IMFStreamDescriptor_ *sd = s->sd;
        IMFMediaType_ *nat = s->native;
        tt::CallRefs crefs;
        HRESULT hr = MF_E_NO_MORE_TYPES;
        if (sd && tt_probe_com_slots(sd, { 34 }, false)) {
            IMFMediaTypeHandler_ *mth = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = sd->GetMediaTypeHandler(&mth); }
            if (ghr >= 0 && mth) {
                crefs.hold(mth, [](void *p) { tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
                if (tt_probe_com_slots(mth, { 5 }, false)) {
                    IMFMediaType_ *mt = nullptr;
                    { tt::AppCall app; hr = mth->GetMediaTypeByIndex(mt_idx, &mt); }
                    if (hr >= 0 && mt) {
                        crefs.hold(mt, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                        IMFMediaType_ *clone = nullptr;
                        if (tt_mf_create_media_type(&clone) >= 0 && clone) {
                            crefs.hold(clone);
                            if (tt_probe_com_slots(mt, { 32 }, false)) {
                                tt::AppCall app;
                                mt->CopyAllItems(clone);
                            }
                            if (!tt_poke(type, clone)) return E_POINTER;
                            crefs.give(clone);
                        } else hr = E_OUTOFMEMORY;
                    }
                }
            }
        }
        if (hr < 0 && mt_idx == 0 && nat) {
            IMFMediaType_ *clone = nullptr;
            if (tt_mf_create_media_type(&clone) >= 0 && clone) {
                crefs.hold(clone);
                if (tt_probe_com_slots(nat, { 32 }, false)) {
                    tt::AppCall app;
                    nat->CopyAllItems(clone);
                }
                if (!tt_poke(type, clone)) return E_POINTER;
                crefs.give(clone);
                hr = S_OK;
            }
        }
        return hr;
    }
    HRESULT WINAPI GetCurrentMediaType(DWORD index, IMFMediaType_ **type) override
    {
        if (!tt_probe_out_ptr((void **)type)) return E_POINTER;
        tt::SelfPin<GenericSourceReader> self_pin(this);
        MtBox *box = nullptr;
        IMFMediaType_ *nat = nullptr;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            if (s->current) { box = s->current; box->pin(); }
            else nat = s->native;
        }
        IMFMediaType_ *cur = box ? box->ptr : nat;
        if (!cur) { if (box) box->unpin(); return MF_E_INVALIDMEDIATYPE; }
        tt::CallRefs crefs;
        if (box) crefs.hold(box, [](void *p) { static_cast<MtBox *>(p)->unpin(); });
        IMFMediaType_ *clone = nullptr;
        HRESULT hr = tt_mf_create_media_type(&clone);
        if (hr >= 0 && clone) {
            crefs.hold(clone);
            if (tt_probe_com_slots(cur, { 32 }, false)) {
                tt::AppCall app;
                cur->CopyAllItems(clone);
            }
            if (!tt_poke(type, clone)) return E_POINTER;
            crefs.give(clone);
        }
        return hr;
    }
    HRESULT WINAPI SetCurrentMediaType(DWORD index, DWORD *reserved, IMFMediaType_ *type) override
    {
        if (reserved) return E_INVALIDARG;
        if (!type) return E_POINTER;
        tt::SelfPin<GenericSourceReader> self_pin(this);
        IMFMediaType_ *nat = nullptr;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            nat = s->native;   /* immutable after init() */
        }
        if (!tt_probe_com_iface(type, 33, true)) return E_INVALIDARG;
        IMFMediaType_ *t = nullptr;
        GUID nmajor_saved = {}, nsub_saved = {}, major_saved = {}, sub_saved = {};
        bool want_dec_mft = false;
        bool nat_raw_vid = false;
        bool nat_raw_aud = false;
        UINT bind_upd = 0, misc_upd = 0;
        bool has_bind_upd = false, has_misc_upd = false;
        if (nat) {
            GUID major = {}, sub = {}, nmajor = {}, nsub = {};
            GUID k_maj = MF_MT_MAJOR_TYPE, k_sub = MF_MT_SUBTYPE;
            HRESULT mhr, shr = E_FAIL;
            { tt::AppCall app; mhr = type->GetGUID(k_maj, &major); if (mhr >= 0) shr = type->GetGUID(k_sub, &sub); }
            if (mhr < 0 || shr < 0)
                return E_INVALIDARG;
            { tt::AppCall app; nat->GetGUID(k_maj, &nmajor); nat->GetGUID(k_sub, &nsub); }
            if (!tt_guid_eq(major, nmajor)) return MF_E_INVALIDMEDIATYPE;
            if (d3d_mgr_ && tt_guid_eq(major, MFMediaType_Video)) {
                UINT32 b32 = 0;
                if (with_sg(MF_SA_D3D11_BINDFLAGS, [&](const GUID &g) { tt::AppCall app; return type->GetUINT32(g, &b32); }) >= 0 && b32) { bind_upd = b32; has_bind_upd = true; }
                has_misc_upd = tt_mf_d3d11_shared_misc(type, &misc_upd);
            }
            bool same_native = tt_guid_eq(sub, nsub);
            if (same_native && tt_guid_eq(major, MFMediaType_Audio))
                same_native = audio_params_match_native(type, nat);
            if (same_native) {
                HRESULT hr = tt_mf_create_media_type(&t);
                if (hr < 0 || !t) return hr < 0 ? hr : E_OUTOFMEMORY;
                tt::UnwindUndo t_undo(t, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMFMediaType_ *>(p)->Release(); });
                if (tt_guid_eq(major, MFMediaType_Audio)) { tt::AppCall app; nat->CopyAllItems(t); }
                { tt::AppCall app; type->CopyAllItems(t); }
                t_undo.end();
            } else {
                nat_raw_aud = tt_guid_eq(major, MFMediaType_Audio) && is_pcm_or_float_sub(nsub) && is_pcm_or_float_sub(sub);
                if (tt_guid_eq(major, MFMediaType_Audio) && tt_guid_eq(sub, nsub) && !nat_raw_aud)
                    return MF_E_TOPO_CODEC_NOT_FOUND;
                bool sw = false;
                if (tt_guid_eq(major, MFMediaType_Video)) {
                    if (tt_av_pixel_format(sub, &sw) == AV_PIX_FMT_NONE)
                        return MF_E_TOPO_CODEC_NOT_FOUND;
                    nat_raw_vid = (tt_av_pixel_format(nsub, &sw) != AV_PIX_FMT_NONE);
                    if (nat_raw_vid) {
                        if (!enable_adv_vp_) {
                            if (!enable_vp_ || is_rgb_subtype_r(nsub) || !is_rgb_subtype_r(sub))
                                return MF_E_TOPO_CODEC_NOT_FOUND;
                        }
                    }
                }
                TtAvOut o;
                HRESULT hr;
                { tt::AppCall app; hr = tt_av_output_type(type, nat, &o, &t); }
                if (hr < 0 || !t) return hr == MF_E_INVALIDMEDIATYPE ? MF_E_TOPO_CODEC_NOT_FOUND : (hr < 0 ? hr : E_OUTOFMEMORY);
                want_dec_mft = true;
                nmajor_saved = nmajor;
                nsub_saved = nsub;
                major_saved = major;
                sub_saved = sub;
            }
        } else {
            HRESULT hr = tt_mf_create_media_type(&t);
            if (hr < 0 || !t) return hr < 0 ? hr : E_OUTOFMEMORY;
            tt::UnwindUndo t_undo(t, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMFMediaType_ *>(p)->Release(); });
            { tt::AppCall app; type->CopyAllItems(t); }
            t_undo.end();
        }

        IMFTransform_ *mft = nullptr;
        IMFTransform_ *vp_mft = nullptr;
        IMFMediaType_ *final_mt = t;
        if (want_dec_mft) {
            IMFMediaType_ *native_ref = nullptr, *cur_ref = nullptr;
            if (nat && tt_mf_create_media_type(&native_ref) >= 0 && native_ref) {
                tt::UnwindUndo nr_undo(native_ref, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMFMediaType_ *>(p)->Release(); });
                { tt::AppCall app; nat->CopyAllItems(native_ref); }
                nr_undo.end();
            }
            if (tt_mf_create_media_type(&cur_ref) >= 0 && cur_ref)
                t->CopyAllItems(cur_ref);

            auto attach_d3d = [&](IMFTransform_ *cand) {
                if (!d3d_mgr_ || !cand) return;
                IMFAttributes_ *ma = nullptr;
                if (cand->GetAttributes(&ma) >= 0 && ma) {
                    static constexpr GUID MF_SA_D3D11_AWARE_ = { 0x206b4fc8, 0xfcf9, 0x4c51, { 0xaf, 0xe3, 0x97, 0x64, 0x36, 0x9e, 0x33, 0xa0 } };
                    GUID k_d3d = MF_SA_D3D_AWARE, k_d3d11 = MF_SA_D3D11_AWARE_;
                    UINT32 aware = 0, aware11 = 0;
                    bool ok = (ma->GetUINT32(k_d3d, &aware) >= 0 && aware) ||
                              (ma->GetUINT32(k_d3d11, &aware11) >= 0 && aware11);
                    ma->Release();
                    if (ok) cand->ProcessMessage(2 /* MFT_MESSAGE_SET_D3D_MANAGER */, (ULONG_PTR)d3d_mgr_);
                }
            };
            auto try_set_direct_out = [&](IMFTransform_ *cand, const GUID &want_sub) -> bool {
                GUID k_sub = MF_MT_SUBTYPE;
                for (DWORD j = 0; j < 32; j++) {
                    IMFMediaType_ *avail = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = cand->GetOutputAvailableType(0, j, &avail); }
                    if (ghr < 0 || !avail) break;
                    tt::CallRefs arefs;
                    arefs.hold(avail, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    bool match = false;
                    if (tt_probe_com_slots(avail, { 10 }, false)) {
                        GUID asub = {};
                        tt::AppCall app;
                        match = (avail->GetGUID(k_sub, &asub) >= 0 && tt_guid_eq(asub, want_sub));
                    }
                    HRESULT shr = E_FAIL;
                    if (match) { tt::AppCall app; shr = cand->SetOutputType(0, avail, 0); }
                    if (shr >= 0) return true;
                }
                HRESULT shr;
                { tt::AppCall app; shr = cand->SetOutputType(0, cur_ref, 0); }
                return shr >= 0;
            };
            auto build_vp_out = [&]() -> IMFMediaType_ * {
                IMFMediaType_ *vpo = nullptr;
                if (tt_mf_create_media_type(&vpo) >= 0 && vpo) {
                    cur_ref->CopyAllItems(vpo);
                    prepare_vp_out_type(vpo, type, native_ref);
                }
                return vpo;
            };

            HRESULT setup_hr = S_OK;
            if (nat_raw_vid) {
                if (enable_adv_vp_) {
                    IMFTransform_ *vp = nullptr;
                    IMFMediaType_ *vpo = build_vp_out();
                    if (vpo && tt_com_create(CLSID_VideoProcessorMFT, IID_IMFTransform, (void **)&vp) >= 0 && vp) {
                        if (vp->SetInputType(0, native_ref, 0) >= 0 && vp->SetOutputType(0, vpo, 0) >= 0) {
                            vp_mft = vp;
                        } else {
                            vp->Release();
                            setup_hr = MF_E_TOPO_CODEC_NOT_FOUND;
                        }
                    } else {
                        setup_hr = MF_E_TOPO_CODEC_NOT_FOUND;
                    }
                    if (vpo) vpo->Release();
                }
                /* else: enable_vp_ && YUV->RGB32: built-in simple converter, no exposed MFT */
            } else if (nat_raw_aud && native_ref && cur_ref) {
                UINT32 nch = 0, nrate = 0, nbits = 0, nba = 0, navg = 0;
                if (native_ref->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &nch) >= 0 && nch &&
                    native_ref->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &nrate) >= 0 && nrate &&
                    native_ref->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &nbits) >= 0 && nbits) {
                    uint64_t exp_ba = (uint64_t)(nbits / 8u) * nch;
                    uint64_t exp_avg = exp_ba * nrate;
                    if (exp_ba && exp_ba <= UINT32_MAX && exp_avg && exp_avg <= UINT32_MAX) {
                        if (native_ref->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &nba) < 0 || !nba)
                            native_ref->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, (UINT32)exp_ba);
                        if (native_ref->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &navg) < 0 || !navg)
                            native_ref->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, (UINT32)exp_avg);
                    }
                }
                IMFTransform_ *rs = nullptr;
                if (tt_com_create(CLSID_CResamplerMediaObject, IID_IMFTransform, (void **)&rs) >= 0 && rs) {
                    if (rs->SetInputType(0, native_ref, 0) >= 0 && rs->SetOutputType(0, cur_ref, 0) >= 0) {
                        mft = rs;
                    } else {
                        rs->Release();
                        setup_hr = MF_E_TOPO_CODEC_NOT_FOUND;
                    }
                } else {
                    setup_hr = MF_E_TOPO_CODEC_NOT_FOUND;
                }
            } else if (native_ref && cur_ref) {
                struct MFT_RTI_ { GUID major, sub; };
                typedef HRESULT (WINAPI *enum_ex_t)(GUID, UINT32, const MFT_RTI_ *, const MFT_RTI_ *, IMFActivate_ ***, UINT32 *);
                auto pEnumEx = (enum_ex_t)MFREADER_CACHED_BUILTIN("mfplat", "MFTEnumEx");
                auto try_decoder_cand = [&](IMFTransform_ *cand, bool allow_chain) -> bool {
                    attach_d3d(cand);
                    if (cand->SetInputType(0, native_ref, 0) < 0) return false;
                    if (try_set_direct_out(cand, sub_saved)) {
                        mft = cand;
                        return true;
                    }
                    if (!allow_chain || !tt_guid_eq(nmajor_saved, MFMediaType_Video)) return false;
                    if (!enable_vp_ && !enable_adv_vp_) return false;
                    if (!enable_adv_vp_ && !is_rgb_subtype_r(sub_saved)) return false;
                    for (DWORD j = 0; j < 32; j++) {
                        IMFMediaType_ *dec_out = nullptr;
                        if (cand->GetOutputAvailableType(0, j, &dec_out) < 0 || !dec_out) break;
                        if (cand->SetOutputType(0, dec_out, 0) >= 0) {
                            if (enable_adv_vp_) {
                                IMFTransform_ *vp = nullptr;
                                IMFMediaType_ *vpo = build_vp_out();
                                if (vpo && tt_com_create(CLSID_VideoProcessorMFT, IID_IMFTransform, (void **)&vp) >= 0 && vp) {
                                    if (vp->SetInputType(0, dec_out, 0) >= 0 && vp->SetOutputType(0, vpo, 0) >= 0) {
                                        mft = cand;
                                        vp_mft = vp;
                                    } else {
                                        vp->Release();
                                    }
                                }
                                if (vpo) vpo->Release();
                            } else {
                                /* enable_vp_ && !enable_adv_vp_ && RGB target: expose only decoder (YUV out) */
                                mft = cand;
                            }
                        }
                        dec_out->Release();
                        if (mft) return true;
                    }
                    return false;
                };
                if (pEnumEx) {
                    GUID cat = tt_guid_eq(nmajor_saved, MFMediaType_Video) ? MFT_CATEGORY_VIDEO_DECODER : MFT_CATEGORY_AUDIO_DECODER;
                    MFT_RTI_ in_info = { nmajor_saved, nsub_saved };
                    MFT_RTI_ out_info = { major_saved, sub_saved };
                    IMFActivate_ **acts = nullptr;
                    UINT32 nacts = 0;
                    if (pEnumEx(cat, 0x10u | 0x01u | 0x40u, &in_info, &out_info, &acts, &nacts) >= 0 && acts) {
                        for (UINT32 i = 0; i < nacts; i++) {
                            if (!mft && acts[i]) {
                                IMFTransform_ *cand = nullptr;
                                if (acts[i]->ActivateObject(IID_IMFTransform, (void **)&cand) >= 0 && cand) {
                                    if (!try_decoder_cand(cand, false)) cand->Release();
                                }
                            }
                            if (acts[i]) acts[i]->Release();
                        }
                        tt_CoTaskMemFree(acts);
                    }
                    if (!mft && tt_guid_eq(nmajor_saved, MFMediaType_Video)) {
                        acts = nullptr; nacts = 0;
                        if (pEnumEx(cat, 0x10u | 0x01u | 0x40u, &in_info, nullptr, &acts, &nacts) >= 0 && acts) {
                            for (UINT32 i = 0; i < nacts; i++) {
                                if (!mft && acts[i]) {
                                    IMFTransform_ *cand = nullptr;
                                    if (acts[i]->ActivateObject(IID_IMFTransform, (void **)&cand) >= 0 && cand) {
                                        if (!try_decoder_cand(cand, true)) cand->Release();
                                    }
                                }
                                if (acts[i]) acts[i]->Release();
                            }
                            tt_CoTaskMemFree(acts);
                        }
                    }
                }
                if (!mft) {
                    if (const GUID *clsid = decoder_mft_clsid(nsub_saved)) {
                        IMFTransform_ *cand = nullptr;
                        if (tt_com_create(*clsid, IID_IMFTransform, (void **)&cand) >= 0 && cand) {
                            if (!try_decoder_cand(cand, true)) cand->Release();
                        }
                    }
                }
                if (!mft && tt_guid_eq(nmajor_saved, MFMediaType_Video)) {
                    setup_hr = (!enable_vp_ && !enable_adv_vp_) ? MF_E_INVALIDMEDIATYPE : MF_E_TOPO_CODEC_NOT_FOUND;
                }
            }
            if (setup_hr < 0) {
                if (mft) mft->Release();
                if (vp_mft) vp_mft->Release();
                if (native_ref) native_ref->Release();
                if (cur_ref) cur_ref->Release();
                t->Release();
                return setup_hr;
            }
            IMFTransform_ *tail = vp_mft ? vp_mft : mft;
            bool use_tail_type = tail && (vp_mft != nullptr || !(enable_vp_ && !enable_adv_vp_ && is_rgb_subtype_r(sub_saved)));
            if (use_tail_type) {
                IMFMediaType_ *actual_out = nullptr;
                if (tail->GetOutputCurrentType(0, &actual_out) >= 0 && actual_out) {
                    if (tt_guid_eq(nmajor_saved, MFMediaType_Video)) (void)with_sg(MF_MT_COMPRESSED, [&](const GUID &g) { return actual_out->SetUINT32(g, 0); });
                    if (!vp_mft) {
                        ULONGLONG u64 = 0;
                        UINT32 u32 = 0;
                        if (with_sg(MF_MT_FRAME_RATE, [&](const GUID &g) { return actual_out->GetUINT64(g, &u64); }) < 0 &&
                            ((cur_ref && with_sg(MF_MT_FRAME_RATE, [&](const GUID &g) { return cur_ref->GetUINT64(g, &u64); }) >= 0) ||
                             (native_ref && with_sg(MF_MT_FRAME_RATE, [&](const GUID &g) { return native_ref->GetUINT64(g, &u64); }) >= 0)))
                            (void)with_sg(MF_MT_FRAME_RATE, [&](const GUID &g) { return actual_out->SetUINT64(g, u64); });
                        if (native_ref) {
                            if (with_sg(MF_MT_AVG_BIT_ERROR_RATE, [&](const GUID &g) { return actual_out->GetUINT32(g, &u32); }) < 0 &&
                                with_sg(MF_MT_AVG_BIT_ERROR_RATE, [&](const GUID &g) { return native_ref->GetUINT32(g, &u32); }) >= 0)
                                (void)with_sg(MF_MT_AVG_BIT_ERROR_RATE, [&](const GUID &g) { return actual_out->SetUINT32(g, u32); });
                            if (with_sg(MF_MT_INTERLACE_MODE, [&](const GUID &g) { return native_ref->GetUINT32(g, &u32); }) >= 0)
                                (void)with_sg(MF_MT_INTERLACE_MODE, [&](const GUID &g) { return actual_out->SetUINT32(g, u32); });
                            static constexpr GUID MF_MT_VIDEO_ROTATION_ = { 0xc380465d, 0x2271, 0x428c, { 0x9b, 0x83, 0xec, 0xea, 0x3b, 0x4a, 0x85, 0xc1 } };
                            if (with_sg(MF_MT_VIDEO_ROTATION_, [&](const GUID &g) { return actual_out->GetUINT32(g, &u32); }) < 0 &&
                                with_sg(MF_MT_VIDEO_ROTATION_, [&](const GUID &g) { return native_ref->GetUINT32(g, &u32); }) >= 0)
                                (void)with_sg(MF_MT_VIDEO_ROTATION_, [&](const GUID &g) { return actual_out->SetUINT32(g, u32); });
                        }
                    }
                    final_mt->Release();
                    final_mt = actual_out;
                }
            }
            if (native_ref) native_ref->Release();
            if (cur_ref) cur_ref->Release();
        }

        MtBox *next = new (std::nothrow) MtBox(final_mt);
        if (!next) {
            final_mt->Release();
            if (mft) mft->Release();
            if (vp_mft) vp_mft->Release();
            return E_OUTOFMEMORY;
        }
        auto *ref = mft ? tt_mf_ifaces::ComRef<IMFTransform_>::adopt(mft) : nullptr;
        auto *vp_ref = vp_mft ? tt_mf_ifaces::ComRef<IMFTransform_>::adopt(vp_mft) : nullptr;
        if ((mft && !ref) || (vp_mft && !vp_ref)) {
            next->unpin();
            if (ref) ref->drop();
            if (vp_ref) vp_ref->drop();
            return E_OUTOFMEMORY;
        }
        MtBox *old = nullptr;
        tt_mf_ifaces::ComRef<IMFTransform_> *old_mft = nullptr;
        tt_mf_ifaces::ComRef<IMFTransform_> *old_vp = nullptr;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) {
                l.unlock();
                next->unpin();
                if (ref) ref->drop();
                if (vp_ref) vp_ref->drop();
                return MF_E_INVALIDSTREAMNUMBER;
            }
            if (has_bind_upd) bind_extra_ = bind_upd;
            if (has_misc_upd) misc_flags_ = misc_upd;
            old = s->current;
            s->current = next;
            old_mft = s->dec_mft;
            s->dec_mft = ref;
            old_vp = s->vp_mft;
            s->vp_mft = vp_ref;
            s->is_audio_effect = nat_raw_aud && ref != nullptr;
            s->mft_fed = false;
            s->mft_draining = false;
        }
        if (old) old->unpin();
        if (old_mft) old_mft->drop();
        if (old_vp) old_vp->drop();
        return S_OK;
    }
    HRESULT WINAPI SetCurrentPosition(const GUID &format, const PROPVARIANT &pos) override
    {
        (void)format;
        PROPVARIANT pos_snap = {};
        if (!tt_peek_copy(&pos_snap, &pos, sizeof(pos_snap))) return E_POINTER;
        tt::SelfPin<GenericSourceReader> self_pin(this);
        {
            tt::ScopedLock l(lock_);
            clear_abandoned_requests_locked();
            if (!requests_.empty() || in_flight_) return MF_E_INVALIDREQUEST;   /* reads pending (asynchronous mode) */
            for (auto &s : streams_) { s.eos = false; s.has_ts = false; s.last_ts = 0; }
            need_restart_ = true;
            restart_gen_++;
            if (pos_snap.vt == VT_I8) { has_pending_pos_ = true; pending_pos_ = pos_snap.hVal; }
            else { has_pending_pos_ = false; pending_pos_ = 0; }
        }
        flush_mfts_unlocked(ALL_STREAMS);
        return S_OK;
    }
    HRESULT WINAPI ReadSample(DWORD index, DWORD flags, DWORD *actual, DWORD *stream_flags, LONGLONG *ts, IMFSample_ **sample) override
    {
        if (callback_) {   /* asynchronous: the answer comes through OnReadSample */
            if (actual || stream_flags || ts || sample) return E_INVALIDARG;
            bool kick = false;
            {
                tt::ScopedLock l(lock_);
                clear_abandoned_requests_locked();
                if (flushes_ || flush_sticky_) return MF_E_NOTACCEPTING;   /* a flush is pending */
                if (!mfreader_deque_probe(requests_, 1u)) return E_OUTOFMEMORY;
                requests_.push_back({ index, flags, false });
                kick = async_kick_locked(this);
            }
            if (kick) tt_mf_queue_work(async_worker<GenericSourceReader>, this);
            return S_OK;
        }
        if (!stream_flags || (!sample && !(flags & 1u /* MF_SOURCE_READER_CONTROLF_DRAIN */)))
            return E_POINTER;
        if ((actual && !tt_probe_write_obj(actual)) ||
            !tt_probe_write_obj(stream_flags) ||
            (ts && !tt_probe_write_obj(ts)) ||
            (sample && !tt_probe_out_ptr((void **)sample)))
            return E_POINTER;
        tt::SelfPin<GenericSourceReader> self_pin(this);
        DWORD a = 0, sf = 0; LONGLONG t = 0; IMFSample_ *sp = nullptr;
        HRESULT hr = read_one(index, flags, &a, &sf, &t, sample ? &sp : nullptr);
        if ((actual && !tt_poke(actual, a)) ||
            (stream_flags && !tt_poke(stream_flags, sf)) ||
            (ts && !tt_poke_copy(ts, &t, sizeof(t))) ||
            (sample && !tt_poke(sample, sp))) {
            if (sp) tt::com_release_safe(sp);
            return E_POINTER;
        }
        return hr;
    }
    /* the stream a read takes its sample from; false: the read is answered with *fl and *hr */
    bool pick_stream(DWORD index, DWORD *idx, DWORD *fl, HRESULT *hr)
    {
        tt::ScopedLock l(lock_);
        const StreamInfo *s = nullptr;
        if (index == ALL_STREAMS /* MF_SOURCE_READER_ANY_STREAM */) {
            const StreamInfo *any = nullptr;   /* selected, but at its end */
            for (const StreamInfo &x : streams_) {
                if (!x.selected) continue;
                if (!any) any = &x;
                if (!x.eos && (!s || x.last_ts < s->last_ts)) s = &x;
            }
            if (!s) s = any;
            if (!s) { *fl = RF_ERROR; *hr = MF_E_INVALIDREQUEST; return false; }
            *idx = (DWORD)(s - streams_.data());
        } else {
            s = stream_of(index, idx);
            if (!s || !s->selected) { *fl = RF_ERROR; *hr = s ? MF_E_INVALIDREQUEST : MF_E_INVALIDSTREAMNUMBER; return false; }
        }
        if (s->eos) *fl = RF_ENDOFSTREAM;
        return !s->eos;
    }
    void set_eos(DWORD idx)
    {
        tt::ScopedLock l(lock_);
        if (idx < streams_.size()) streams_[idx].eos = true;
    }
    /* Out-params are always host-stack locals from ReadSample (probed/poked at boundary) or async_worker. */
    HRESULT read_one(DWORD index, DWORD flags, DWORD *actual, DWORD *stream_flags, LONGLONG *ts, IMFSample_ **sample)
    {
        if (actual) *actual = 0;
        if (stream_flags) *stream_flags = 0;
        if (ts) *ts = 0;
        if (sample) *sample = nullptr;
        DWORD idx = 0, fl = 0;
        HRESULT hr = S_OK;
        const bool read = pick_stream(index, &idx, &fl, &hr);
        if (actual) *actual = hr < 0 ? index : idx;
        if (!read) {
            if (stream_flags) *stream_flags = fl;
            return hr;
        }
        if (flags & 1 /* MF_SOURCE_READER_CONTROLF_DRAIN */) {
            if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
            return S_OK;
        }
        tt::SelfPin<GenericSourceReader> self_pin(this);
        hr = ensure_started();
        if (hr < 0) {
            if (stream_flags) *stream_flags = RF_ERROR;
            return hr;
        }
        tt::CallRefs refs;
        StreamBox *sb = nullptr;
        tt_mf_ifaces::ComRef<IMFTransform_> *poll_mft = nullptr;
        bool was_fed = false, was_draining = false;
        {
            tt::ScopedLock l(lock_);
            if (idx < streams_.size()) {
                if (streams_[idx].stream) { sb = streams_[idx].stream; sb->pin(); }
                if (streams_[idx].audio && !streams_[idx].vp_mft && streams_[idx].dec_mft && streams_[idx].mft_fed) {
                    poll_mft = streams_[idx].dec_mft;
                    poll_mft->grab();
                    was_fed = true;
                    was_draining = streams_[idx].mft_draining;
                }
            }
        }
        if (sb) refs.hold(sb, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        if (poll_mft) refs.hold(poll_mft, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
        auto try_pull_mft_only = [&](tt_mf_ifaces::ComRef<IMFTransform_> *mref, bool send_drain) -> HRESULT {
            if (!mref) return MF_E_TRANSFORM_NEED_MORE_INPUT;
            IMFTransform_ *mft = mref->ptr;
            if (send_drain) {
                tt::AppCall app;
                mft->ProcessMessage(0x00000001u /* MFT_MESSAGE_COMMAND_DRAIN */, 0);
            }
            MFT_OUTPUT_STREAM_INFO_ osi{};
            { tt::AppCall app; mft->GetOutputStreamInfo(0, &osi); }
            MFT_OUTPUT_DATA_BUFFER_ odb{};
            odb.dwStreamID = 0;
            IMFSample_ *pre = nullptr;
            if (!(osi.dwFlags & (0x100u | 0x200u))) {
                IMFMediaBuffer_ *ob = nullptr;
                DWORD align = osi.cbSize ? osi.cbSize : 1u;
                DWORD cb = osi.cbSize >= 65536u ? osi.cbSize : (65536u / align * align);
                if (!cb) cb = align;
                if (tt_mf_create_sample(&pre) >= 0 && pre) {
                    if (tt_mf_create_memory_buffer(cb, &ob) >= 0 && ob) {
                        pre->AddBuffer(ob);
                        ob->Release();
                    } else {
                        pre->Release();
                        pre = nullptr;
                    }
                }
            }
            odb.pSample = pre;
            if (pre) refs.hold(pre, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
            DWORD status = 0;
            HRESULT ohr;
            { tt::AppCall app; ohr = mft->ProcessOutput(0, 1, &odb, &status); }
            if (odb.pEvents) tt::com_release_safe(odb.pEvents);
            if (odb.pSample && odb.pSample != pre)
                refs.hold(odb.pSample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
            if (pre && pre != odb.pSample) refs.undo(pre);
            if (ohr >= 0 && odb.pSample) {
                LONGLONG st = 0;
                { tt::AppCall app; if (odb.pSample->GetSampleTime(&st) < 0) st = 0; }
                {
                    tt::ScopedLock l(lock_);
                    if (idx < streams_.size()) { streams_[idx].has_ts = true; streams_[idx].last_ts = st; }
                }
                if (ts) *ts = st;
                if (sample) { *sample = odb.pSample; refs.give(odb.pSample); }
                else refs.undo(odb.pSample);
                return S_OK;
            }
            if (odb.pSample) refs.undo(odb.pSample);
            return ohr < 0 ? ohr : MF_E_TRANSFORM_NEED_MORE_INPUT;
        };
        auto try_drain_mft = [&]() -> bool {
            tt_mf_ifaces::ComRef<IMFTransform_> *drain_mft = nullptr;
            {
                tt::ScopedLock l(lock_);
                if (idx < streams_.size() && streams_[idx].audio && !streams_[idx].vp_mft &&
                    streams_[idx].dec_mft && streams_[idx].mft_fed && !streams_[idx].mft_draining) {
                    drain_mft = streams_[idx].dec_mft;
                    drain_mft->grab();
                    streams_[idx].mft_draining = true;
                }
            }
            if (!drain_mft) return false;
            refs.hold(drain_mft, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
            return try_pull_mft_only(drain_mft, true) >= 0;
        };
        if (poll_mft && was_fed) {
            HRESULT phr = try_pull_mft_only(poll_mft, false);
            if (phr >= 0) return S_OK;
            if (was_draining) {
                set_eos(idx);
                if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
                return S_OK;
            }
        }
        if (!sb) {
            if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
            return S_OK;
        }
        { tt::AppCall app; hr = sb->ptr->RequestSample(nullptr); }
        if (hr < 0) {
            if (hr == (HRESULT)0xC00D3E84 /* MF_E_END_OF_STREAM */) {
                if (try_drain_mft()) return S_OK;
                set_eos(idx);
                if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
                return S_OK;
            }
            if (stream_flags) *stream_flags = RF_ERROR;
            return hr;
        }
        for (;;) {
            IMFMediaEvent_ *ev = nullptr;
            { tt::AppCall app; hr = sb->ptr->GetEvent(0, &ev); }
            if (hr < 0 || !ev) break;
            if (!tt_probe_com_iface(ev, 37, true)) {
                tt::com_release_safe(ev);
                if (stream_flags) *stream_flags = RF_ERROR;
                return E_FAIL;
            }
            refs.hold(ev, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
            MediaEventType et = (MediaEventType)0;
            HRESULT ev_status = S_OK;
            {
                tt::AppCall app;
                ev->GetType(&et);
                ev->GetStatus(&ev_status);
            }
            if (et == MEError_) {
                if (stream_flags) *stream_flags = RF_ERROR;
                return ev_status < 0 ? ev_status : E_FAIL;
            }
            if (et == MEMediaSample) {
                if (ev_status < 0) {
                    if (stream_flags) *stream_flags = RF_ERROR;
                    return ev_status;
                }
                PROPVARIANT v = {};
                IMFSample_ *smp = nullptr;
                HRESULT vhr;
                { tt::AppCall app; vhr = ev->GetValue(&v); }
                if (vhr >= 0 && v.vt == VT_UNKNOWN && v.punkVal) {
                    tt::IUnknown *u = (tt::IUnknown *)v.punkVal;
                    refs.hold(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                    HRESULT qhr = E_FAIL;
                    GUID sample_iid = IID_IMFSample;
                    if (tt_probe_com_slots(u, { 0 })) { tt::AppCall app; qhr = u->QueryInterface(sample_iid, (void **)&smp); }
                    if (qhr >= 0 && smp) refs.hold(smp, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
                    else smp = nullptr;
                    refs.undo(u);
                }
                refs.undo(ev);
                tt_mf_ifaces::ComRef<IMFTransform_> *mft_ref = nullptr;
                tt_mf_ifaces::ComRef<IMFTransform_> *vp_ref = nullptr;
                {
                    tt::ScopedLock l(lock_);
                    if (idx < streams_.size()) {
                        if (streams_[idx].dec_mft) { mft_ref = streams_[idx].dec_mft; mft_ref->grab(); }
                        if (streams_[idx].vp_mft) { vp_ref = streams_[idx].vp_mft; vp_ref->grab(); }
                    }
                }
                if (mft_ref) refs.hold(mft_ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
                if (vp_ref) refs.hold(vp_ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
                if ((mft_ref || vp_ref) && smp) {
                    auto make_out_sample = [&](IMFTransform_ *t_mft, const MFT_OUTPUT_STREAM_INFO_ &osi, bool allow_d3d) -> IMFSample_ * {
                        if (osi.dwFlags & (0x100u | 0x200u)) return nullptr;
                        tt::CallRefs mrefs;
                        IMFSample_ *os = nullptr;
                        if (tt_mf_create_sample(&os) < 0 || !os) return nullptr;
                        mrefs.hold(os);
                        IMFMediaBuffer_ *ob = nullptr;
                        IMFMediaType_ *omt = nullptr;
                        HRESULT othr = E_FAIL;
                        if (t_mft) { tt::AppCall app; othr = t_mft->GetOutputCurrentType(0, &omt); }
                        if (othr >= 0 && omt) {
                            mrefs.hold(omt, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                            GUID maj = {}, sub = {};
                            ULONGLONG fs = 0;
                            bool got_vid = false;
                            got_vid = (with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return omt->GetGUID(g, &maj); }) >= 0 && tt_guid_eq(maj, MFMediaType_Video) &&
                                       with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return omt->GetGUID(g, &sub); }) >= 0 &&
                                       with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return omt->GetUINT64(g, &fs); }) >= 0);
                            if (got_vid) {
                                UINT w = (UINT)(fs >> 32), h = (UINT)fs;
                                if (w && h) {
                                    if (allow_d3d && d3d_mgr_) {
                                        static constexpr GUID dm9_iid = { 0xa0cade0f, 0x06d5, 0x4cf4, { 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75 } };
                                        static constexpr GUID min_out_k = { 0x851745d5, 0xc3d6, 0x476d, { 0x95, 0x27, 0x49, 0x8e, 0xf2, 0xd1, 0x0d, 0x18 } };
                                        IDirect3DDeviceManager9_r *dm9 = nullptr;
                                        IMFDXGIDeviceManager_ *dxgi = nullptr;
                                        HRESULT q9 = with_sg(dm9_iid, [&](const GUID &g) { tt::AppCall app; return d3d_mgr_->QueryInterface(g, (void **)&dm9); }), q11 = E_NOINTERFACE;
                                        if (q9 >= 0 && dm9) {
                                            mrefs.hold(dm9, [](void *p) { tt::com_release_safe(static_cast<IDirect3DDeviceManager9_r *>(p)); });
                                            IMFAttributes_ *va = nullptr;
                                            HRESULT ahr;
                                            { tt::AppCall app; ahr = t_mft->GetAttributes(&va); }
                                            if (ahr >= 0 && va) {
                                                mrefs.hold(va, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
                                                (void)with_sg(min_out_k, [&](const GUID &g) { tt::AppCall app; return va->SetUINT32(g, 6); });
                                                mrefs.undo(va);
                                            }
                                            UINT d3dfmt = tt_guid_eq(sub, MFVideoFormat_ARGB32) ? 21u
                                                        : tt_guid_eq(sub, MFVideoFormat_RGB32) ? 22u
                                                        : tt_guid_eq(sub, MFVideoFormat_NV12) ? 0x3231564Eu
                                                        : tt_guid_eq(sub, MFVideoFormat_YUY2) ? 0x32595559u : 0u;
                                            if (d3dfmt) {
                                                auto *ds = new (std::nothrow) Dm9LockState{ dm9, nullptr, nullptr, false };
                                                if (ds) {
                                                    mrefs.hold(ds, Dm9LockState::cleanup);
                                                    HANDLE h9 = nullptr;
                                                    HRESULT ohr;
                                                    { tt::AppCall app; ohr = dm9->OpenDeviceHandle(&h9); }
                                                    ds->h = h9;
                                                    if (ohr >= 0 && ds->h) {
                                                        void *dev9 = nullptr;
                                                        HRESULT lhr;
                                                        { tt::AppCall app; lhr = dm9->LockDevice(ds->h, &dev9, TRUE); }
                                                        if (dev9) ds->dev = dev9;
                                                        if (lhr >= 0) {
                                                            ds->locked = true;
                                                            if (ds->dev) {
                                                                tt::IUnknown *surf = nullptr;
                                                                HRESULT shr = tt_d3d::call<HRESULT>(ds->dev, 36, w, h, d3dfmt, 0u /* D3DPOOL_DEFAULT */, &surf, (HANDLE *)nullptr);
                                                                if (shr < 0 || !surf)
                                                                    shr = tt_d3d::call<HRESULT>(ds->dev, 36, w, h, d3dfmt, 2u /* D3DPOOL_SYSTEMMEM */, &surf, (HANDLE *)nullptr);
                                                                if (shr >= 0 && surf) {
                                                                    mrefs.hold(surf, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                                                                    typedef HRESULT (WINAPI *dx9_buf_t)(const GUID *, tt::IUnknown *, BOOL, IMFMediaBuffer_ **);
                                                                    auto pCreateDx9 = (dx9_buf_t)MFREADER_CACHED_BUILTIN("mfplat", "MFCreateDXSurfaceBuffer");
                                                                    GUID surf9_iid = IID_IDirect3DSurface9;
                                                                    if (pCreateDx9) pCreateDx9(&surf9_iid, surf, FALSE, &ob);
                                                                    if (ob) mrefs.hold(ob);
                                                                    mrefs.undo(surf);
                                                                }
                                                            }
                                                        }
                                                    }
                                                    mrefs.undo(ds);
                                                }
                                            }
                                            mrefs.undo(dm9);
                                        } else {
                                            q11 = with_sg(IID_IMFDXGIDeviceManager, [&](const GUID &g) { tt::AppCall app; return d3d_mgr_->QueryInterface(g, (void **)&dxgi); });
                                            if (q11 >= 0 && dxgi) {
                                                mrefs.hold(dxgi, [](void *p) { tt::com_release_safe(static_cast<IMFDXGIDeviceManager_ *>(p)); });
                                                IMFAttributes_ *va = nullptr;
                                                HRESULT ahr;
                                                { tt::AppCall app; ahr = t_mft->GetAttributes(&va); }
                                                if (ahr >= 0 && va) {
                                                    mrefs.hold(va, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
                                                    (void)with_sg(min_out_k, [&](const GUID &g) { tt::AppCall app; return va->SetUINT32(g, 6); });
                                                    mrefs.undo(va);
                                                }
                                                UINT bind_cur = 0, misc_cur = 0;
                                                { tt::ScopedLock l(lock_); bind_cur = bind_extra_; misc_cur = misc_flags_; }
                                                IMFAttributes_ *osa = nullptr;
                                                { tt::AppCall app; ahr = t_mft->GetOutputStreamAttributes(0, &osa); }
                                                if (ahr >= 0 && osa) {
                                                    mrefs.hold(osa, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
                                                    if (tt_probe_com_slots(osa, { 7, 21 }, true)) {
                                                        GUID bind_k = MF_SA_D3D11_BINDFLAGS;
                                                        asm volatile("" : "+m"(bind_k));
                                                        UINT32 osa_bind = 0;
                                                        HRESULT hr_ob;
                                                        { tt::AppCall app; hr_ob = osa->GetUINT32(bind_k, &osa_bind); }
                                                        if (hr_ob >= 0 && osa_bind && osa_bind != 1024u) bind_cur = osa_bind;
                                                        else if (hr_ob < 0) { tt::AppCall app; osa->SetUINT32(bind_k, bind_cur ? bind_cur : 1024u); }
                                                        UINT osa_misc = 0;
                                                        if (tt_mf_d3d11_shared_misc(osa, &osa_misc)) {
                                                            misc_cur = osa_misc;
                                                        } else {
                                                            if (misc_cur == D3D11_RESOURCE_MISC_SHARED_)
                                                                (void)with_sg(MF_SA_D3D11_SHARED_WITHOUT_MUTEX, [&](const GUID &g) { tt::AppCall app; return osa->SetUINT32(g, 1); });
                                                            else if (misc_cur == D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX_)
                                                                (void)with_sg(MF_SA_D3D11_SHARED, [&](const GUID &g) { tt::AppCall app; return osa->SetUINT32(g, 1); });
                                                        }
                                                    }
                                                    mrefs.undo(osa);
                                                }
                                                UINT dxgi_fmt = tt_guid_eq(sub, MFVideoFormat_ARGB32) ? (UINT)DXGI_B8G8R8A8_UNORM_
                                                              : tt_guid_eq(sub, MFVideoFormat_RGB32) ? (UINT)DXGI_B8G8R8X8_UNORM_
                                                              : tt_guid_eq(sub, MFVideoFormat_NV12) ? (((w | h) & 1u) ? 0u : (UINT)DXGI_NV12_)
                                                              : tt_guid_eq(sub, MFVideoFormat_YUY2) ? ((w & 1u) ? 0u : (UINT)DXGI_YUY2_) : 0u;
                                                if (dxgi_fmt) {
                                                    auto *ds = new (std::nothrow) DxgiLockState{ dxgi, nullptr, nullptr, false };
                                                    if (ds) {
                                                        mrefs.hold(ds, DxgiLockState::cleanup);
                                                        GUID d3d11_iid = IID_ID3D11Device;
                                                        HANDLE h11 = nullptr;
                                                        HRESULT ohr;
                                                        { tt::AppCall app; ohr = dxgi->OpenDeviceHandle(&h11); }
                                                        ds->h = h11;
                                                        if (ohr >= 0 && ds->h) {
                                                            void *dev11 = nullptr;
                                                            HRESULT lhr;
                                                            { tt::AppCall app; lhr = dxgi->LockDevice(ds->h, d3d11_iid, &dev11, TRUE); }
                                                            if (dev11) ds->dev = dev11;
                                                            if (lhr == MF_E_DXGI_NEW_VIDEO_DEVICE) {
                                                                HANDLE old_h = ds->h;
                                                                ds->h = nullptr;
                                                                if (ds->dev) { void *od = ds->dev; ds->dev = nullptr; tt::com_release_safe(tt_d3d::unk(od)); }
                                                                { tt::AppCall app; dxgi->CloseDeviceHandle(old_h); }
                                                                h11 = nullptr;
                                                                { tt::AppCall app; ohr = dxgi->OpenDeviceHandle(&h11); }
                                                                ds->h = h11;
                                                                if (ohr >= 0 && ds->h) {
                                                                    dev11 = nullptr;
                                                                    { tt::AppCall app; lhr = dxgi->LockDevice(ds->h, d3d11_iid, &dev11, TRUE); }
                                                                    if (dev11) ds->dev = dev11;
                                                                } else {
                                                                    lhr = E_FAIL;
                                                                }
                                                            }
                                                            if (lhr >= 0) {
                                                                ds->locked = true;
                                                                if (ds->dev) {
                                                                    tt_d3d::protect(ds->dev);
                                                                    D3D11_TEXTURE2D_DESC_ td = {};
                                                                    td.Width = w; td.Height = h; td.MipLevels = 1; td.ArraySize = 1;
                                                                    td.Format = dxgi_fmt;
                                                                    td.SampleCount = 1; td.Usage = D3D11_USAGE_DEFAULT_;
                                                                    td.BindFlags = bind_cur ? bind_cur : (D3D11_BIND_SHADER_RESOURCE_ |
                                                                        ((dxgi_fmt == DXGI_NV12_ || dxgi_fmt == DXGI_YUY2_) ? 0u : (UINT)D3D11_BIND_RENDER_TARGET_));
                                                                    td.MiscFlags = misc_cur;
                                                                    void *tex = nullptr;
                                                                    if (tt_d3d::create_tex2d(ds->dev, &td, &tex) >= 0 && tex) {
                                                                        mrefs.hold(tex, [](void *p) { tt::com_release_safe(tt_d3d::unk(p)); });
                                                                        tt_mf_create_dxgi_buffer(tt_d3d::unk(tex), 0, false, &ob);
                                                                        if (ob) mrefs.hold(ob);
                                                                        mrefs.undo(tex);
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        mrefs.undo(ds);
                                                    }
                                                }
                                                mrefs.undo(dxgi);
                                            }
                                        }
                                    }
                                    if (!ob) {
                                        tt_mf_create_2d_buffer(w, h, sub.d1, false, &ob);
                                        if (ob) mrefs.hold(ob);
                                    }
                                }
                            }
                            mrefs.undo(omt);
                        }
                        if (!ob) {
                            DWORD align = osi.cbSize ? osi.cbSize : 1u;
                            DWORD cb = osi.cbSize >= 65536u ? osi.cbSize : (65536u / align * align);
                            if (!cb) cb = align;
                            tt_mf_create_memory_buffer(cb, &ob);
                            if (ob) mrefs.hold(ob);
                        }
                        if (ob) {
                            os->AddBuffer(ob);
                            mrefs.undo(ob);
                            mrefs.give(os);
                            return os;
                        }
                        return nullptr;
                    };
                    bool need_more = false;
                    if (mft_ref) {
                        IMFTransform_ *mft = mft_ref->ptr;
                        HRESULT phr;
                        { tt::AppCall app; phr = mft->ProcessInput(0, smp, 0); }
                        if (phr >= 0) {
                            { tt::ScopedLock l(lock_); if (idx < streams_.size() && streams_[idx].audio && !streams_[idx].vp_mft) streams_[idx].mft_fed = true; }
                            MFT_OUTPUT_STREAM_INFO_ osi{};
                            { tt::AppCall app; mft->GetOutputStreamInfo(0, &osi); }
                            for (int attempt = 0; attempt < 2; attempt++) {
                                MFT_OUTPUT_DATA_BUFFER_ odb{};
                                odb.dwStreamID = 0;
                                IMFSample_ *pre = make_out_sample(mft, osi, false);
                                odb.pSample = pre;
                                if (pre) refs.hold(pre, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
                                DWORD status = 0;
                                HRESULT ohr;
                                { tt::AppCall app; ohr = mft->ProcessOutput(0, 1, &odb, &status); }
                                if (odb.pEvents) tt::com_release_safe(odb.pEvents);
                                if (odb.pSample && odb.pSample != pre)
                                    refs.hold(odb.pSample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
                                if (pre && pre != odb.pSample) refs.undo(pre);
                                if (ohr == (HRESULT)0xC00D6D61 /* MF_E_TRANSFORM_STREAM_CHANGE */) {
                                    if (odb.pSample) refs.undo(odb.pSample);
                                    GUID want_sub = {}, k_sub = MF_MT_SUBTYPE;
                                    bool has_want = false;
                                    IMFMediaType_ *old_out = nullptr;
                                    HRESULT ghr;
                                    { tt::AppCall app; ghr = mft->GetOutputCurrentType(0, &old_out); }
                                    if (ghr >= 0 && old_out) {
                                        refs.hold(old_out, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                                        if (tt_probe_com_slots(old_out, { 10 }, false)) {
                                            tt::AppCall app;
                                            has_want = (old_out->GetGUID(k_sub, &want_sub) >= 0);
                                        }
                                        refs.undo(old_out);
                                    }
                                    IMFMediaType_ *new_t = nullptr, *fallback_t = nullptr;
                                    for (DWORD k = 0; k < 32; k++) {
                                        IMFMediaType_ *cand_t = nullptr;
                                        { tt::AppCall app; ghr = mft->GetOutputAvailableType(0, k, &cand_t); }
                                        if (ghr < 0 || !cand_t) break;
                                        refs.hold(cand_t, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                                        if (!tt_probe_com_slots(cand_t, { 10 })) {
                                            refs.undo(cand_t);
                                            continue;
                                        }
                                        if (!fallback_t) {
                                            fallback_t = cand_t;
                                            { tt::AppCall app; fallback_t->AddRef(); }
                                            refs.hold(fallback_t, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                                        }
                                        GUID csub = {};
                                        bool eq = false;
                                        if (has_want) { tt::AppCall app; eq = (cand_t->GetGUID(k_sub, &csub) >= 0 && tt_guid_eq(csub, want_sub)); }
                                        if (eq) {
                                            new_t = cand_t;
                                            break;
                                        }
                                        refs.undo(cand_t);
                                    }
                                    if (!new_t) { new_t = fallback_t; fallback_t = nullptr; }
                                    if (fallback_t) refs.undo(fallback_t);
                                    if (new_t) {
                                        HRESULT shr;
                                        { tt::AppCall app; shr = mft->SetOutputType(0, new_t, 0); }
                                        if (shr >= 0) {
                                            IMFMediaType_ *cur_t = nullptr;
                                            { tt::AppCall app; ghr = mft->GetOutputCurrentType(0, &cur_t); }
                                            if (ghr < 0 || !cur_t) {
                                                cur_t = new_t;
                                                { tt::AppCall app; cur_t->AddRef(); }
                                            }
                                            refs.hold(cur_t, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                                            IMFMediaType_ *final_t = cur_t;
                                            if (vp_ref) {
                                                IMFTransform_ *vp = vp_ref->ptr;
                                                IMFMediaType_ *vp_out = nullptr;
                                                { tt::AppCall app; vp->GetOutputCurrentType(0, &vp_out); }
                                                if (vp_out) refs.hold(vp_out, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                                                {
                                                    tt::AppCall app;
                                                    if (vp->SetInputType(0, cur_t, 0) >= 0 && vp_out)
                                                        vp->SetOutputType(0, vp_out, 0);
                                                }
                                                IMFMediaType_ *vp_cur = nullptr;
                                                { tt::AppCall app; ghr = vp->GetOutputCurrentType(0, &vp_cur); }
                                                if (ghr >= 0 && vp_cur) {
                                                    refs.hold(vp_cur, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                                                    refs.undo(cur_t);
                                                    final_t = vp_cur;
                                                    if (vp_out) refs.undo(vp_out);
                                                } else if (vp_out) {
                                                    refs.undo(cur_t);
                                                    final_t = vp_out;
                                                }
                                            }
                                            MtBox *nb = new (std::nothrow) MtBox(final_t);
                                            if (nb) {
                                                refs.give(final_t);
                                                MtBox *old_b = nullptr;
                                                {
                                                    tt::ScopedLock l(lock_);
                                                    if (idx < streams_.size()) { old_b = streams_[idx].current; streams_[idx].current = nb; nb = nullptr; }
                                                }
                                                if (nb) nb->unpin();
                                                if (old_b) old_b->unpin();
                                            } else {
                                                refs.undo(final_t);
                                            }
                                            if (stream_flags) *stream_flags |= RF_CURRENTMEDIATYPECHANGED;
                                            { tt::AppCall app; mft->GetOutputStreamInfo(0, &osi); }
                                        }
                                        refs.undo(new_t);
                                    }
                                    continue;
                                }
                                if (ohr >= 0 && odb.pSample) {
                                    refs.undo(smp);
                                    smp = odb.pSample;
                                } else {
                                    if (odb.pSample) refs.undo(odb.pSample);
                                    if (ohr == (HRESULT)0xC00D6D72 /* MF_E_TRANSFORM_NEED_MORE_INPUT */)
                                        need_more = true;
                                }
                                break;
                            }
                        }
                    }
                    if (!need_more && vp_ref && smp) {
                        IMFTransform_ *vp = vp_ref->ptr;
                        MFT_OUTPUT_STREAM_INFO_ vosi{};
                        { tt::AppCall app; vp->GetOutputStreamInfo(0, &vosi); }
                        MFT_OUTPUT_DATA_BUFFER_ vodb{};
                        vodb.dwStreamID = 0;
                        IMFSample_ *vpre = make_out_sample(vp, vosi, true);
                        vodb.pSample = vpre;
                        if (vpre) refs.hold(vpre, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
                        HRESULT vhr = E_FAIL;
                        {
                            tt::AppCall app;
                            vhr = vp->ProcessInput(0, smp, 0);
                            if (vhr >= 0) {
                                DWORD vstatus = 0;
                                vhr = vp->ProcessOutput(0, 1, &vodb, &vstatus);
                                if (vodb.pEvents) tt::com_release_safe(vodb.pEvents);
                            }
                        }
                        if (vodb.pSample && vodb.pSample != vpre)
                            refs.hold(vodb.pSample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
                        if (vpre && vpre != vodb.pSample) refs.undo(vpre);
                        if (vhr >= 0 && vodb.pSample) {
                            refs.undo(smp);
                            smp = vodb.pSample;
                        } else {
                            if (vodb.pSample) refs.undo(vodb.pSample);
                            if (vhr == (HRESULT)0xC00D6D72 /* MF_E_TRANSFORM_NEED_MORE_INPUT */) {
                                need_more = true;
                            } else {
                                if (stream_flags) *stream_flags = RF_ERROR;
                                return vhr < 0 ? vhr : E_FAIL;
                            }
                        }
                    }
                    if (need_more) {
                        refs.undo(smp);
                        if (vp_ref) refs.undo(vp_ref);
                        if (mft_ref) refs.undo(mft_ref);
                        HRESULT rhr;
                        { tt::AppCall app; rhr = sb->ptr->RequestSample(nullptr); }
                        if (rhr < 0) {
                            if (rhr == (HRESULT)0xC00D3E84 /* MF_E_END_OF_STREAM */) {
                                if (try_drain_mft()) return S_OK;
                                set_eos(idx);
                                if (stream_flags) *stream_flags |= RF_ENDOFSTREAM;
                                return S_OK;
                            }
                            if (stream_flags) *stream_flags |= RF_ERROR;
                            return rhr;
                        }
                        continue;
                    }
                }
                if (vp_ref) refs.undo(vp_ref);
                if (mft_ref) refs.undo(mft_ref);
                LONGLONG st = 0;
                if (smp) { tt::AppCall app; smp->GetSampleTime(&st); }
                {
                    tt::ScopedLock l(lock_);
                    if (idx < streams_.size()) {
                        streams_[idx].has_ts = true;
                        streams_[idx].last_ts = st;
                    }
                }
                if (ts) *ts = st;
                if (sample) {
                    *sample = smp;
                    if (smp) refs.give(smp);
                } else if (smp) {
                    refs.undo(smp);
                }
                return S_OK;
            }
            if (et == MEEndOfStream) {
                refs.undo(ev);
                if (try_drain_mft()) return S_OK;
                set_eos(idx);
                if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
                return S_OK;
            }
            refs.undo(ev);
        }
        if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
        return S_OK;
    }
    HRESULT WINAPI Flush(DWORD index) override
    {
        bool kick = false, do_sync_flush = false;
        tt::SelfPin<GenericSourceReader> self_pin(this);
        {
            tt::ScopedLock l(lock_);
            clear_abandoned_requests_locked();
            DWORD real = index;
            StreamInfo *target = index == ALL_STREAMS ? nullptr : stream_of(index, &real);
            if (callback_) flush_sticky_ = true;
            if (index != ALL_STREAMS && !target) return MF_E_INVALIDSTREAMNUMBER;
            if (!callback_) {
                do_sync_flush = true;
            } else {
                if (flushes_) return MF_E_INVALIDREQUEST;   /* one flush at a time */
                if (!mfreader_deque_probe(requests_, 1u)) return E_OUTOFMEMORY;
                flush_sticky_ = false;
                /* as SourceReader::Flush: the stream's queued reads are dropped without OnReadSample, then OnFlush */
                size_t out_i = 0;
                for (size_t i = 0; i < requests_.size(); i++) {
                    const ReadRequest &q = requests_[i];
                    if (target && q.stream != ALL_STREAMS && stream_of(q.stream) != target) {
                        if (out_i != i) requests_[out_i] = q;
                        out_i++;
                    }
                }
                requests_.resize(out_i);
                requests_.push_back({ real, 0, true });
                flushes_++;
                kick = async_kick_locked(this);
            }
        }
        if (do_sync_flush) flush_mfts_unlocked(index);
        if (kick) tt_mf_queue_work(async_worker<GenericSourceReader>, this);
        return S_OK;
    }
    HRESULT WINAPI GetServiceForStream(DWORD index, const GUID &service, const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        GUID svc_g{}, iid_g{};
        if (!tt_probe_guid_ref(service, &svc_g) || !tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
        if (index == MEDIASOURCE) {
            tt::SelfPin<GenericSourceReader> self_pin(this);
            if (!tt_probe_com_slots(source_, { 0 }, false)) return E_INVALIDARG;
            void *res = nullptr;
            if (svc_g == GUID_NULL_) {
                HRESULT hr;
                { tt::AppCall app; hr = source_->QueryInterface(iid_g, &res); }
                if (hr >= 0 && !tt_poke(out, res)) {
                    if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
                    return E_POINTER;
                }
                return hr;
            }
            GUID gs_iid = IID_IMFGetService;
            IMFGetService_ *gs = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = source_->QueryInterface(gs_iid, (void **)&gs); }
            if (qhr >= 0 && gs) {
                tt::CallRefs refs;
                refs.hold(gs, [](void *p) { tt::com_release_safe(static_cast<IMFGetService_ *>(p)); });
                if (!tt_probe_com_slots(gs, { 2, 3 }, false)) return E_INVALIDARG;
                HRESULT hr;
                { tt::AppCall app; hr = gs->GetService(svc_g, iid_g, &res); }
                if (hr >= 0 && !tt_poke(out, res)) {
                    if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
                    return E_POINTER;
                }
                return hr;
            }
            return MF_E_UNSUPPORTED_SERVICE;
        }
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            if (svc_g == GUID_NULL_) {
                ref = s->vp_mft ? s->vp_mft : s->dec_mft;
                if (ref) ref->grab();
            }
        }
        if (ref) {
            tt::SelfPin<GenericSourceReader> self_pin(this);
            tt::CallRefs refs;
            refs.hold(ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
            if (!tt_probe_com_slots(ref->ptr, { 0 }, false)) return E_INVALIDARG;
            void *res = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = ref->ptr->QueryInterface(iid_g, &res); }
            if (hr >= 0 && !tt_poke(out, res)) {
                if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
                return E_POINTER;
            }
            return hr;
        }
        return (svc_g == GUID_NULL_) ? E_NOINTERFACE : MF_E_UNSUPPORTED_SERVICE;
    }
    HRESULT WINAPI GetPresentationAttribute(DWORD index, const GUID &attr, PROPVARIANT *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        GUID attr_g{};
        if (!tt_probe_guid_ref(attr, &attr_g)) return E_INVALIDARG;
        /* pd_ and stream sd are immutable after init() */
        IMFAttributes_ *src_attr = nullptr;
        if (index == MEDIASOURCE) {
            src_attr = pd_;
        } else {
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            src_attr = s->sd;
        }
        if (!src_attr) return MF_E_ATTRIBUTENOTFOUND;
        return src_attr->GetItem(attr_g, value);
    }
    HRESULT WINAPI SetNativeMediaType(DWORD index, IMFMediaType_ *type, DWORD *stream_flags) override
    {
        if (stream_flags && (!tt_mem_writable(stream_flags, sizeof(*stream_flags)) || !tt_poke(stream_flags, (DWORD)0))) return E_POINTER;
        if (!type) return E_POINTER;
        return SetCurrentMediaType(index, nullptr, type);
    }
    HRESULT WINAPI AddTransformForStream(DWORD index, tt::IUnknown *transform) override
    {
        if (!transform) return E_POINTER;
        tt::SelfPin<GenericSourceReader> self_pin(this);
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        HRESULT hr = resolve_reader_transform(transform, &ref);
        if (hr < 0) return hr;
        tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
        HRESULT add_hr = S_OK;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) add_hr = MF_E_INVALIDSTREAMNUMBER;
            else if (!tt::try_vec_grow(s->transforms, s->transforms.size() + 1)) add_hr = E_OUTOFMEMORY;
            else {
                s->transforms.push_back(ref);
                cb2 = callback2_;
            }
        }
        if (add_hr < 0) { ref->drop(); return add_hr; }
        if (cb2) { tt::AppCall app; cb2->OnTransformChange(); }
        return S_OK;
    }
    HRESULT WINAPI RemoveAllTransformsForStream(DWORD index) override
    {
        tt::SelfPin<GenericSourceReader> self_pin(this);
        tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
        {
            tt::CallRefs old_refs;
            std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *> old;
            {
                tt::ScopedLock l(lock_);
                StreamInfo *s = stream_of(index);
                if (!s) return MF_E_INVALIDSTREAMNUMBER;
                old.swap(s->transforms);
                cb2 = callback2_;
            }
            for (auto *t : old)
                if (t) old_refs.hold(t, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
            std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *>().swap(old);
        }
        if (cb2) { tt::AppCall app; cb2->OnTransformChange(); }
        return S_OK;
    }
    HRESULT WINAPI GetTransformForStream(DWORD index, DWORD transform_index, GUID *category, IMFTransform_ **transform) override
    {
        if (!transform || !tt_mem_writable(transform, sizeof(*transform)) || !tt_poke_zero(transform, sizeof(*transform))) return E_POINTER;
        if (category && (!tt_mem_writable(category, sizeof(*category)) || !tt_poke_zero(category, sizeof(*category)))) return E_POINTER;
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        GUID cat = {};
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            DWORD base = (s->dec_mft ? 1u : 0u) + (s->vp_mft ? 1u : 0u);
            if (s->dec_mft && transform_index == 0) {
                ref = s->dec_mft;
                ref->grab();
                cat = s->video ? MFT_CATEGORY_VIDEO_DECODER
                               : (s->is_audio_effect ? MFT_CATEGORY_AUDIO_EFFECT : MFT_CATEGORY_AUDIO_DECODER);
            } else if (s->vp_mft && transform_index == (s->dec_mft ? 1u : 0u)) {
                ref = s->vp_mft;
                ref->grab();
                cat = MFT_CATEGORY_VIDEO_PROCESSOR;
            } else if (transform_index >= base && (transform_index - base) < s->transforms.size()) {
                ref = s->transforms[transform_index - base];
                ref->grab();
                cat = s->video ? MFT_CATEGORY_VIDEO_EFFECT : MFT_CATEGORY_AUDIO_EFFECT;
            } else {
                return MF_E_INVALIDINDEX;
            }
        }
        tt::CallRefs refs;
        refs.hold(ref, [](void *p) { static_cast<tt_mf_ifaces::ComRef<IMFTransform_> *>(p)->drop(); });
        if (!tt_probe_com_slots(ref->ptr, { 1 }, false)) return E_INVALIDARG;
        if (category && !tt_poke_copy(category, &cat, sizeof(cat))) return E_POINTER;
        { tt::AppCall app; ref->ptr->AddRef(); }
        if (!tt_poke(transform, ref->ptr)) { tt::com_release_safe(ref->ptr); return E_POINTER; }
        return S_OK;
    }
};

} // namespace

extern WINAPI long tt_com_apartment(void); /* src/misc.cpp */
static WINAPI HRESULT tt_MFCreateSourceReaderFromMediaSource(tt::IUnknown *source, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    if (!source || !out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (!tt_mf_started() && tt_com_apartment() < 0) return (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    if (!tt_poke(out, (IMFSourceReader_ *)nullptr)) return E_POINTER;
    if (!tt_probe_com_iface(source, 3, true))
        return E_INVALIDARG;
    if (attrs && !tt_probe_com_iface(attrs, 18, true))
        return E_INVALIDARG;
    char *url = nullptr;
    IMFByteStream_ *bs = nullptr;
    if (!tt_mf_source_origin(source, &url, &bs)) {
        IMFMediaSource_ *ms = nullptr;
        GUID iid_src = IID_IMFMediaSource;
        HRESULT hr;
        { tt::AppCall app; hr = source->QueryInterface(iid_src, (void **)&ms); }
        if (hr < 0 || !ms) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(ms, [](void *p) { tt::com_release_safe((IMFMediaSource_ *)p); });
        if (!tt_probe_com_iface(ms, 13, true)) return E_INVALIDARG;
        constexpr size_t gsr_probe = sizeof(GenericSourceReader) +
            (sizeof(ReadRequest) > 512u ? sizeof(ReadRequest) : 512u) + 32u * sizeof(void *);
        GenericSourceReader *r = tt::try_alloc_probe(gsr_probe) ? new (std::nothrow) GenericSourceReader() : nullptr;
        if (!r) return E_OUTOFMEMORY;
        refs.hold(r);
        hr = r->init(ms, attrs);
        if (hr < 0) return hr;
        if (!tt_poke(out, static_cast<IMFSourceReader_ *>(r))) return E_POINTER;
        refs.give(r);
        return S_OK;
    }
    tt::CallRefs refs;
    if (url) refs.hold(url, free);
    if (bs) refs.hold(bs, [](void *p) { tt::com_release_safe((IMFByteStream_ *)p); });
    return create_reader(url ? url : "", bs, attrs, out);
}

TT_EXPORTS("mfreadwrite", mfreadwrite,
    TT_X(MFCreateSourceReaderFromURL), TT_X(MFCreateSourceReaderFromByteStream), TT_X(MFCreateSourceReaderFromMediaSource))
