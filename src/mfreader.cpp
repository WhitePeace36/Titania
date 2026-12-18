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
#include "mf_d3d.h"
#include "mf_dxva_ifaces.h"
#include <pthread.h>
#include <errno.h>
#include <sys/stat.h>
#include <deque>
#include <string>
#include <vector>
#include <new>

constexpr DWORD FIRST_VIDEO = 0xFFFFFFFC, FIRST_AUDIO = 0xFFFFFFFD, ALL_STREAMS = 0xFFFFFFFE, MEDIASOURCE = 0xFFFFFFFF;
enum : DWORD { RF_ERROR = 1, RF_ENDOFSTREAM = 2, RF_CURRENTMEDIATYPECHANGED = 0x20 };
namespace {
struct ReadRequest { DWORD stream, flags; bool flush; };   /* flush: an asynchronous Flush, run in order */
/* Asynchronous mode (MF_SOURCE_READER_ASYNC_CALLBACK) of both readers: their queued reads and flushes run in order on
 * one MF work item at a time and answer through OnReadSample / OnFlush. R has lock_, callback_, requests_, worker_,
 * flushes_, flush_locked(stream) and read_one(...) (takes lock_ itself). */
template <class R> void async_worker(void *p)
{
    R *r = (R *)p;
    for (;;) {
        ReadRequest q;
        {
            tt::ScopedLock l(r->lock_);
            if (r->requests_.empty()) { r->worker_ = false; break; }
            q = r->requests_.front();
            r->requests_.pop_front();
            if (!q.flush) r->in_flight_ = true;
        }
        if (q.flush) {   /* after the reads before it, before those after it; OnFlush on this thread */
            { tt::ScopedLock l(r->lock_); r->flush_locked(q.stream); r->flushes_--; }
            r->callback_->OnFlush(q.stream);
            continue;
        }
        DWORD actual = 0, flags = 0; LONGLONG ts = 0; IMFSample_ *s = nullptr;
        HRESULT hr = r->read_one(q.stream, q.flags, &actual, &flags, &ts, &s);
        { tt::ScopedLock l(r->lock_); r->in_flight_ = false; }
        r->callback_->OnReadSample(hr, actual, flags, ts, s);
        if (s) s->Release();
    }
    r->Release();
}
/* under r->lock_: a worker for the queue unless one runs */
template <class R> void async_kick_locked(R *r)
{
    if (!r->worker_) { r->worker_ = true; r->AddRef(); tt_mf_queue_work(async_worker<R>, r); }
}
}   /* namespace */

static bool guid_eq(const GUID &a, const GUID &b) { return !memcmp(&a, &b, sizeof a); }

#ifdef TT_HAVE_FFMPEG
namespace {

constexpr size_t MAX_STREAM_QUEUE_BYTES = 32u * 1024u * 1024u;
constexpr size_t MAX_STREAM_QUEUE_PACKETS = 8192u;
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
    bool queue_capped = false;
    bool demux_eof = false, flushed = false, eos = false, type_changed = false;
    tt_mf_ifaces::ComRef<IMFTransform_> *dec_mft = nullptr;
    std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *> transforms;
};

static const GUID *decoder_mft_clsid(const GUID &sub)
{
    if (guid_eq(sub, MFVideoFormat_H264)) return &CLSID_MSH264DecoderMFT;
    if (guid_eq(sub, MFVideoFormat_HEVC)) return &CLSID_MSH265DecoderMFT;
    if (guid_eq(sub, MFVideoFormat_WMV3)) return &CLSID_CWMVDecMediaObject;
    if (guid_eq(sub, MFAudioFormat_AAC)) return &CLSID_MSAACDecMFT;
    if (guid_eq(sub, MFAudioFormat_MP3)) return &CLSID_CMP3DecMediaObject;
    if (guid_eq(sub, MFAudioFormat_WMAudioV8)) return &CLSID_CWMADecMediaObject;
    return nullptr;
}

class SourceReader final : public tt::Com<SourceReader, tt_mf_ifaces::IMFSourceReaderEx_> {
    pthread_mutex_t lock_ = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    AVFormatContext *fmt_ = nullptr;
    AVIOContext *io_ = nullptr;
    IMFByteStream_ *bytes_ = nullptr;
    std::vector<Stream> streams_;
    IMFSourceReaderCallback_ *callback_ = nullptr;   /* asynchronous mode */
    tt_mf_ifaces::IMFSourceReaderCallback2_ *callback2_ = nullptr;
    std::deque<ReadRequest> requests_;
    bool worker_ = false, in_flight_ = false;
    int flushes_ = 0;                                /* asynchronous flushes queued, not yet done */
    pthread_mutex_t tex_lock_ = PTHREAD_MUTEX_INITIALIZER;   /* guards dxgi_handle_ and pool_ outside lock_ */
    IMFDXGIDeviceManager_ *dxgi_ = nullptr;          /* MF_SOURCE_READER_D3D_MANAGER: video into D3D11 textures */
    HANDLE dxgi_handle_ = nullptr;
    TtTexturePool *pool_ = nullptr;
    UINT bind_extra_ = 0;                            /* MF_SA_D3D11_BINDFLAGS */
    struct TexSpec { AVPixelFormat pix; int w, h; UINT bind; bool want; };
    AVFrame *frame_ = nullptr;                       /* persistent reusable decode frame */
    std::vector<uint8_t> nal_tmp_;                   /* persistent scratch for Annex B conversion */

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
        s.queue_capped = false;
    }
    void push_packet(Stream &s, AVPacket *p)
    {
        size_t sz = av_pkt_bytes(p);
        while (!s.packets.empty() && (s.packets.size() >= MAX_STREAM_QUEUE_PACKETS || s.packet_bytes + sz > MAX_STREAM_QUEUE_BYTES)) {
            if (!s.queue_capped) {
                s.queue_capped = true;
                tt_log("mf: source reader stream %d packet queue capped at %zu bytes / %zu packets; dropping oldest\n",
                       s.av_index, s.packet_bytes, s.packets.size());
            }
            AVPacket *old = s.packets.front();
            s.packets.pop_front();
            size_t osz = av_pkt_bytes(old);
            s.packet_bytes = s.packet_bytes > osz ? s.packet_bytes - osz : 0;
            av.av_packet_free(&old);
        }
        s.packets.push_back(p);
        s.packet_bytes += sz;
    }
    AVPacket *pop_packet(Stream &s)
    {
        AVPacket *p = s.packets.front();
        s.packets.pop_front();
        size_t sz = av_pkt_bytes(p);
        s.packet_bytes = s.packet_bytes > sz ? s.packet_bytes - sz : 0;
        return p;
    }

    /* reads one packet from the container into its stream's queue; false at the end */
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
            if (s.av_index == p->stream_index && s.selected) { push_packet(s, p); return true; }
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
            HRESULT hr = got ? tt_av_convert(*s.out, frame_, s.st->time_base, fps(s), out) : S_OK;
            av.av_frame_unref(frame_);
            av.av_packet_free(&p);
            if (!got) continue;
            if (hr >= 0 && dxgi_ && s.out->video && tex) *tex = { s.out->pix, s.out->w, s.out->h, bind_extra_, true };
            return hr;
        }
        for (;;) {
            av.av_frame_unref(frame_);
            int r = av.avcodec_receive_frame(s.dec, frame_);
            if (r == 0) {
                HRESULT hr = tt_av_convert(*s.out, frame_, s.st->time_base, fps(s), out);
                av.av_frame_unref(frame_);
                if (hr >= 0 && dxgi_ && s.out->video && tex) *tex = { s.out->pix, s.out->w, s.out->h, bind_extra_, true };
                return hr;
            }
            if (r == AVERROR_EOF) { s.eos = true; return S_FALSE; }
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
     * (a DXGI buffer replaces the memory buffer). Runs outside lock_ (never nests lock_ -> LockDevice). */
    void to_texture(const TexSpec &o, IMFSample_ *smp)
    {
        if (!dxgi_) return;
        UINT fmt = o.pix == AV_PIX_FMT_NV12 ? (UINT)DXGI_NV12_ : o.pix == AV_PIX_FMT_BGR0 ? (UINT)DXGI_B8G8R8X8_UNORM_
                 : o.pix == AV_PIX_FMT_BGRA ? (UINT)DXGI_B8G8R8A8_UNORM_ : 0;
        if (!fmt || (fmt == DXGI_NV12_ && ((o.w | o.h) & 1))) return;
        IMFMediaBuffer_ *mem = nullptr, *tex = nullptr;
        BYTE *p = nullptr; DWORD len = 0;
        if (smp->GetBufferByIndex(0, &mem) < 0 || !mem) return;
        if (mem->Lock(&p, nullptr, &len) < 0) { mem->Release(); return; }
        void *dev = nullptr;
        {
            tt::ScopedLock tl(tex_lock_);
            if (!dxgi_handle_ && dxgi_->OpenDeviceHandle(&dxgi_handle_) < 0) goto unlock_mem;
            HRESULT hr = dxgi_->LockDevice(dxgi_handle_, IID_ID3D11Device, &dev, TRUE);
            if (hr == MF_E_DXGI_NEW_VIDEO_DEVICE) {   /* the application reset the device: a handle on the new one */
                dxgi_->CloseDeviceHandle(dxgi_handle_);
                dxgi_handle_ = nullptr;
                if (dxgi_->OpenDeviceHandle(&dxgi_handle_) < 0) goto unlock_mem;
                hr = dxgi_->LockDevice(dxgi_handle_, IID_ID3D11Device, &dev, TRUE);
            }
            if (hr >= 0) {
                /* the reader writes through the application's immediate context from its own thread, while the
                 * application renders with it. Microsoft's docs tell applications to turn on the device's multithread
                 * protection for this; games forget it, and DXVK's context is unprotected by default. A Titania
                 * safeguard: on every lock, because the application may turn it off again or reset the device. */
                tt_d3d::protect(dev);
                UINT pitch = fmt == DXGI_NV12_ ? (UINT)o.w : (UINT)o.w * 4;
                if (!pool_) pool_ = tt_mf_texture_pool_create();
                UINT bind = o.bind ? o.bind : D3D11_BIND_SHADER_RESOURCE_ | (fmt == DXGI_NV12_ ? 0u : (UINT)D3D11_BIND_RENDER_TARGET_);
                tt_mf_texture_pool_buffer(pool_, dev, (UINT)o.w, (UINT)o.h, fmt, bind, p, pitch, &tex);
                dxgi_->UnlockDevice(dxgi_handle_, FALSE);
            }
        }
    unlock_mem:
        mem->Unlock();
        mem->Release();
        if (dev) tt_d3d::unk(dev)->Release();
        if (!tex) return;
        smp->RemoveAllBuffers();
        smp->AddBuffer(tex);
        tex->Release();
    }

    HRESULT read_locked(DWORD index, DWORD flags, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample, TexSpec *tex)
    {
        *actual = index; *sflags = 0; *ts = 0; *sample = nullptr;
        if (tex) tex->want = false;
        Stream *s = nullptr;
        if (index == ALL_STREAMS) {   /* MF_SOURCE_READER_ANY_STREAM: the stream with data first, else the next to read */
            for (auto &x : streams_) if (x.selected && !x.eos && !x.packets.empty()) { s = &x; break; }
            if (!s) for (auto &x : streams_) if (x.selected && !x.eos) { s = &x; break; }
            if (!s) { *sflags = RF_ENDOFSTREAM; *actual = 0; return S_OK; }
        } else {
            s = stream(index);
            if (!s) { *sflags = RF_ERROR; return MF_E_INVALIDSTREAMNUMBER; }
            if (!s->selected) { *sflags = RF_ERROR; return MF_E_INVALIDREQUEST; }
        }
        *actual = index_of(s);
        if (flags & 1 /* MF_SOURCE_READER_CONTROLF_DRAIN */) {
            if (s->decode && s->dec && !s->flushed) { av.avcodec_send_packet(s->dec, nullptr); s->flushed = true; }
        }
        if (s->type_changed) { *sflags |= RF_CURRENTMEDIATYPECHANGED; s->type_changed = false; }
        HRESULT hr = next_sample(*s, sample, tex);
        if (hr < 0) { *sflags |= RF_ERROR; return hr; }
        if (hr == S_FALSE) { *sflags |= RF_ENDOFSTREAM; return S_OK; }
        (*sample)->GetSampleTime(ts);
        return S_OK;
    }

    HRESULT read_one(DWORD index, DWORD flags, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample)
    {
        TexSpec tex = {};
        HRESULT hr;
        {
            tt::ScopedLock l(lock_);
            hr = read_locked(index, flags, actual, sflags, ts, sample, &tex);
        }
        if (hr >= 0 && tex.want && *sample) to_texture(tex, *sample);
        return hr;
    }
    template <class R> friend void async_worker(void *);
    template <class R> friend void async_kick_locked(R *);

public:
    AVFormatContext *format() const { return fmt_; }
    AVStream *av_stream(DWORD i) const { return i < streams_.size() ? streams_[i].st : nullptr; }
    ~SourceReader()
    {
        for (auto &s : streams_) {
            clear_packets(s);
            if (s.dec) av.avcodec_free_context(&s.dec);
            delete s.out;
            if (s.native) s.native->Release();
            if (s.current) s.current->Release();
            if (s.dec_mft) s.dec_mft->drop();
            for (auto *t : s.transforms) t->drop();
        }
        tt_av_close(&fmt_, &io_);
        if (frame_) av.av_frame_free(&frame_);
        if (bytes_) bytes_->Release();
        if (callback2_) callback2_->Release();
        if (callback_) callback_->Release();
        tt_mf_texture_pool_release(pool_);
        if (dxgi_) { if (dxgi_handle_) dxgi_->CloseDeviceHandle(dxgi_handle_); dxgi_->Release(); }
        pthread_mutex_destroy(&tex_lock_);
    }
    HRESULT open(const std::string &url, IMFByteStream_ *bs, IMFAttributes_ *attrs)
    {
        if (attrs) {
            attrs->GetUnknown(MF_SOURCE_READER_ASYNC_CALLBACK, IID_IMFSourceReaderCallback, (void **)&callback_);
            if (callback_ && tt_mf_ifaces::probe_vtable(callback_, 6)) {
                if (callback_->QueryInterface(tt_mf_ifaces::IID_IMFSourceReaderCallback2, (void **)&callback2_) < 0)
                    callback2_ = nullptr;
                else if (callback2_ && !tt_mf_ifaces::probe_vtable(callback2_, 8)) {
                    if (tt_mf_ifaces::probe_vtable(callback2_, 3)) callback2_->Release();
                    callback2_ = nullptr;
                }
            }
        }
        /* an IDirect3DDeviceManager9 (D3D9 surfaces) is not taken: those readers get memory samples */
        if (attrs) attrs->GetUnknown(MF_SOURCE_READER_D3D_MANAGER, IID_IMFDXGIDeviceManager, (void **)&dxgi_);
        if (attrs) attrs->GetUINT32(MF_SA_D3D11_BINDFLAGS, &bind_extra_);   /* the textures' bind flags (default: shader resource, + render target for RGB) */
        if (bs) { bytes_ = bs; bs->AddRef(); }
        HRESULT hr = tt_av_open(url.c_str(), bs, &fmt_, &io_);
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
            s.native->AddRef();
            s.current = s.native;
        }
        if (streams_.empty()) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
        return S_OK;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (!tt_mem_readable(&iid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFSourceReader, &tt_mf_ifaces::IID_IMFSourceReaderEx });
    }
    HRESULT WINAPI GetStreamSelection(DWORD index, BOOL *selected) override
    {
        if (!selected) return E_POINTER;
        tt::ScopedLock l(lock_);
        Stream *s = stream(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        *selected = s->selected;
        return S_OK;
    }
    HRESULT WINAPI SetStreamSelection(DWORD index, BOOL selected) override
    {
        tt::ScopedLock l(lock_);
        if (index == ALL_STREAMS) { for (auto &s : streams_) { s.selected = selected; if (!selected) clear_packets(s); } return S_OK; }
        Stream *s = stream(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        s->selected = selected;
        if (!selected) clear_packets(*s);
        return S_OK;
    }
    HRESULT WINAPI GetNativeMediaType(DWORD index, DWORD type_index, IMFMediaType_ **type) override
    {
        if (!type) return E_POINTER;
        *type = nullptr;
        tt::ScopedLock l(lock_);
        Stream *s = stream(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        if (type_index > 0) return MF_E_NO_MORE_TYPES;
        tt_mf_create_media_type(type);   /* a copy: the caller may change it */
        s->native->CopyAllItems(*type);
        return S_OK;
    }
    HRESULT WINAPI GetCurrentMediaType(DWORD index, IMFMediaType_ **type) override
    {
        if (!type) return E_POINTER;
        *type = nullptr;
        tt::ScopedLock l(lock_);
        Stream *s = stream(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        tt_mf_create_media_type(type);
        s->current->CopyAllItems(*type);
        return S_OK;
    }
    HRESULT WINAPI SetCurrentMediaType(DWORD index, DWORD *reserved, IMFMediaType_ *type) override
    {
        (void)reserved;
        if (!type) return E_POINTER;
        IMFMediaType_ *drop = nullptr;
        IMFMediaType_ *native_ref = nullptr, *cur_ref = nullptr, *expected_cur = nullptr;
        tt_mf_ifaces::ComRef<IMFTransform_> *drop_mft = nullptr;
        GUID nsub_saved = {};
        bool want_dec_mft = false;
        HRESULT res = S_OK;
        {
            tt::ScopedLock l(lock_);
            Stream *s = stream(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            GUID major, sub, nmajor, nsub;
            if (type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || type->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return MF_E_INVALIDMEDIATYPE;
            s->native->GetGUID(MF_MT_MAJOR_TYPE, &nmajor);
            s->native->GetGUID(MF_MT_SUBTYPE, &nsub);
            if (!guid_eq(major, nmajor)) return MF_E_INVALIDMEDIATYPE;
            UINT bind = 0;
            if (dxgi_ && guid_eq(major, MFMediaType_Video) && type->GetUINT32(MF_SA_D3D11_BINDFLAGS, &bind) >= 0 && bind) bind_extra_ = bind;   /* on the output type too */
            IMFMediaType_ *t = nullptr;
            if (guid_eq(sub, nsub)) {   /* the native type */
                tt_mf_create_media_type(&t);
                type->CopyAllItems(t);
                s->decode = false;
            } else {
                TtAvOut *o = new (std::nothrow) TtAvOut;
                if (!o) return E_OUTOFMEMORY;
                HRESULT hr = tt_av_output_type(type, s->native, o, &t);
                if (hr < 0) { delete o; return hr; }
                if (!s->dec && !s->raw) {   /* a decoder for this stream */
                    AVCodecParameters *cp = s->st->codecpar;
                    const AVCodec *codec = av.avcodec_find_decoder(cp->codec_id);
                    AVCodecContext *dc = codec ? av.avcodec_alloc_context3(codec) : nullptr;
                    if (!codec && tt_av_raw_format(cp) != AV_PIX_FMT_NONE) s->raw = true;   /* the bundled FFmpeg has no rawvideo decoder */
                    else if (!dc || av.avcodec_parameters_to_context(dc, cp) < 0 || av.avcodec_open2(dc, codec, nullptr) < 0) {
                        if (dc) av.avcodec_free_context(&dc);
                        drop = t; delete o;
                        res = MF_E_TOPO_CODEC_NOT_FOUND;
                    } else {
                        s->dec = dc;
                    }
                }
                if (res >= 0) {
                    delete s->out;
                    s->out = o;
                    s->decode = true;
                    want_dec_mft = true;
                    nsub_saved = nsub;
                }
            }
            if (res >= 0) {
                drop = s->current;
                s->current = t;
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
        if (drop) drop->Release();
        if (drop_mft) drop_mft->drop();
        if (res >= 0 && want_dec_mft && native_ref && cur_ref) {
            if (const GUID *clsid = decoder_mft_clsid(nsub_saved)) {
                IMFTransform_ *mft = nullptr;
                if (tt_com_create(*clsid, IID_IMFTransform, (void **)&mft) >= 0 && mft) {
                    if (mft->SetInputType(0, native_ref, 0) >= 0 && mft->SetOutputType(0, cur_ref, 0) >= 0) {
                        auto *ref = tt_mf_ifaces::ComRef<IMFTransform_>::adopt(mft);
                        tt_mf_ifaces::ComRef<IMFTransform_> *old_mft = nullptr;
                        {
                            tt::ScopedLock l(lock_);
                            if (Stream *s = stream(index); s && s->decode && s->current == expected_cur) {
                                old_mft = s->dec_mft;
                                s->dec_mft = ref;
                                ref = nullptr;
                            }
                        }
                        if (ref) ref->drop();
                        if (old_mft) old_mft->drop();
                    } else {
                        mft->Release();
                    }
                }
            }
        }
        if (native_ref) native_ref->Release();
        if (cur_ref) cur_ref->Release();
        return res;
    }
    HRESULT WINAPI SetCurrentPosition(const GUID &format, const PROPVARIANT &pos) override
    {
        static const GUID null = {};
        if (!guid_eq(format, null)) return MF_E_UNSUPPORTED_TIME_FORMAT;
        if (pos.vt != VT_I8) return MF_E_INVALIDTYPE;
        tt::ScopedLock l(lock_);
        if (!requests_.empty() || in_flight_) return MF_E_INVALIDREQUEST;   /* reads pending (asynchronous mode) */
        int64_t t = pos.hVal / 10;   /* 100 ns -> AV_TIME_BASE (us) */
        if (av.av_seek_frame(fmt_, -1, t, AVSEEK_FLAG_BACKWARD) < 0) return E_FAIL;
        for (auto &s : streams_) {
            clear_packets(s);
            if (s.dec) av.avcodec_flush_buffers(s.dec);
            if (s.out) s.out->reset();
            s.demux_eof = s.flushed = s.eos = false;
        }
        return S_OK;
    }
    HRESULT WINAPI ReadSample(DWORD index, DWORD flags, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample) override
    {
        if (callback_) {   /* asynchronous: the answer comes through OnReadSample */
            if (actual || sflags || ts || sample) return MF_E_INVALIDREQUEST;
            tt::ScopedLock l(lock_);
            if (index != ALL_STREAMS && !stream(index)) return MF_E_INVALIDSTREAMNUMBER;
            if (flushes_) return MF_E_NOTACCEPTING;   /* a flush is pending */
            requests_.push_back({ index, flags, false });
            async_kick_locked(this);
            return S_OK;
        }
        if (!sflags || !sample) return E_POINTER;
        DWORD a = 0, sf = 0; LONGLONG t = 0; IMFSample_ *sp = nullptr;
        HRESULT hr = read_one(index, flags, &a, &sf, &t, &sp);
        *sflags = sf;
        *sample = sp;
        if (actual) *actual = a;
        if (ts) *ts = t;
        return hr;
    }
    void flush_locked(DWORD index)
    {
        auto flush = [&](Stream &s) { clear_packets(s); if (s.dec) av.avcodec_flush_buffers(s.dec); s.flushed = false; };
        if (index == ALL_STREAMS) for (auto &s : streams_) flush(s);
        else if (Stream *s = stream(index)) flush(*s);
    }
    /* Asynchronous mode, as Windows: returns at once; the stream's pending reads are cancelled without OnReadSample;
       a read already running delivers its sample first, then the worker flushes and calls OnFlush. */
    HRESULT WINAPI Flush(DWORD index) override
    {
        tt::ScopedLock l(lock_);
        Stream *target = index == ALL_STREAMS ? nullptr : stream(index);
        if (index != ALL_STREAMS && !target) return MF_E_INVALIDSTREAMNUMBER;
        if (!callback_) { flush_locked(index); return S_OK; }
        if (flushes_) return MF_E_INVALIDREQUEST;   /* one flush at a time, as Wine (SOURCE_READER_FLUSHING) */
        if (target) index = index_of(target);       /* OnFlush names the real stream */
        /* only the flushed stream's reads are cancelled; ANY_STREAM reads only by a flush of all */
        std::deque<ReadRequest> keep;
        for (const ReadRequest &q : requests_)
            if (target && q.stream != ALL_STREAMS && stream(q.stream) != target) keep.push_back(q);
        requests_.swap(keep);
        requests_.push_back({ index, 0, true });
        flushes_++;
        async_kick_locked(this);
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
            return qi(*piid, out, { &IID_IMFMediaSource, &IID_IMFMediaEventGenerator });
        }
        HRESULT WINAPI GetEvent(DWORD f, IMFMediaEvent_ **ev) override { return q_ ? q_->GetEvent(f, ev) : E_FAIL; }
        HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *st) override { return q_ ? q_->BeginGetEvent(cb, st) : E_FAIL; }
        HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev) override { return q_ ? q_->EndGetEvent(res, ev) : E_FAIL; }
        HRESULT WINAPI QueueEvent(DWORD t, const GUID &ext, HRESULT st, const PROPVARIANT *v) override { return q_ ? q_->QueueEventParamVar(t, ext, st, v) : E_FAIL; }
        HRESULT WINAPI GetCharacteristics(DWORD *caps) override
        {
            if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
            tt::ScopedLock l(r_->lock_);
            *caps = 0x4 /* CAN_PAUSE */ | ((r_->fmt_ && r_->fmt_->pb && (r_->fmt_->pb->seekable & AVIO_SEEKABLE_NORMAL)) ? 0x2 /* CAN_SEEK */ : 0);
            return S_OK;
        }
        HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI Start(IMFPresentationDescriptor_ *, const GUID *, const PROPVARIANT *) override { return S_OK; }
        HRESULT WINAPI Stop() override { return S_OK; }
        HRESULT WINAPI Pause() override { return S_OK; }
        HRESULT WINAPI Shutdown() override { if (q_) q_->Shutdown(); return S_OK; }
    };

    HRESULT WINAPI GetServiceForStream(DWORD index, const GUID &service, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *psvc = tt_refiid_ptr(service), *piid = tt_refiid_ptr(iid);
        if (!psvc || !tt_mem_readable(psvc, sizeof(GUID)) || !piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        static const GUID GUID_NULL_r = {};
        if (index == MEDIASOURCE && guid_eq(*psvc, GUID_NULL_r)) {
            ReaderMediaSource *ms = new (std::nothrow) ReaderMediaSource(this);
            if (!ms) return E_OUTOFMEMORY;
            HRESULT hr = ms->QueryInterface(*piid, out);
            ms->Release();
            return hr;
        }
        if (index != MEDIASOURCE) {
            tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
            {
                tt::ScopedLock l(lock_);
                Stream *s = stream(index);
                if (!s) return MF_E_INVALIDSTREAMNUMBER;
                if (guid_eq(*psvc, GUID_NULL_r)) {
                    if (s->dec_mft) ref = s->dec_mft;
                    else if (!s->transforms.empty()) ref = s->transforms[0];
                    if (ref) ref->grab();
                }
            }
            if (ref) {
                HRESULT hr = ref->ptr->QueryInterface(*piid, out);
                ref->drop();
                return hr;
            }
        }
        return MF_E_UNSUPPORTED_SERVICE;
    }
    HRESULT WINAPI GetPresentationAttribute(DWORD index, const GUID &attr, PROPVARIANT *value) override
    {
        if (!value) return E_POINTER;
        memset(value, 0, sizeof *value);
        tt::ScopedLock l(lock_);
        if (index == MEDIASOURCE) {
            if (guid_eq(attr, MF_PD_DURATION)) {
                if (fmt_->duration == AV_NOPTS_VALUE) return MF_E_ATTRIBUTENOTFOUND;
                value->vt = VT_UI8; value->uhVal = (ULONGLONG)fmt_->duration * 10;
                return S_OK;
            }
            if (guid_eq(attr, MF_SOURCE_READER_MEDIASOURCE_CHARACTERISTICS)) {
                value->vt = VT_UI4;
                value->ulVal = 0x4 /* CAN_PAUSE */ | ((fmt_->pb && (fmt_->pb->seekable & AVIO_SEEKABLE_NORMAL)) ? 0x2 /* CAN_SEEK */ : 0);
                return S_OK;
            }
            return MF_E_ATTRIBUTENOTFOUND;
        }
        if (!stream(index)) return MF_E_INVALIDSTREAMNUMBER;
        return MF_E_ATTRIBUTENOTFOUND;
    }

    /* ---- IMFSourceReaderEx ---- */
    HRESULT WINAPI SetNativeMediaType(DWORD stream_index, IMFMediaType_ *media_type, DWORD *stream_flags) override
    {
        if (stream_flags) {
            if (!tt_mem_writable(stream_flags, sizeof(*stream_flags))) return E_POINTER;
            *stream_flags = 0;
        }
        if (!media_type) return E_POINTER;
        if (!tt_mf_ifaces::probe_vtable(media_type, 33)) return E_INVALIDARG;
        GUID major = {};
        if (media_type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0) return MF_E_INVALIDMEDIATYPE;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr < 0) return hr;
        media_type->CopyAllItems(copy);
        copy->AddRef(); /* extra ref if also stored in s->current */
        bool drop_extra = true;
        IMFMediaType_ *old_native = nullptr;
        IMFMediaType_ *old_current = nullptr;
        HRESULT status = S_OK;
        {
            tt::ScopedLock l(lock_);
            Stream *s = stream(stream_index);
            if (!s) {
                status = MF_E_INVALIDSTREAMNUMBER;
            } else {
                GUID nmajor = {};
                s->native->GetGUID(MF_MT_MAJOR_TYPE, &nmajor);
                if (!guid_eq(major, nmajor)) {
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
        if (!tt_mf_ifaces::probe_vtable(transform, 3)) return E_INVALIDARG;
        IMFTransform_ *mft = nullptr;
        HRESULT hr = transform->QueryInterface(IID_IMFTransform, (void **)&mft);
        if (hr < 0 || !mft) {
            IMFActivate_ *act = nullptr;
            if (transform->QueryInterface(IID_IMFActivate, (void **)&act) >= 0 && act) {
                if (tt_mf_ifaces::probe_vtable(act, 36)) {
                    hr = act->ActivateObject(IID_IMFTransform, (void **)&mft);
                    act->Release();
                } else {
                    if (tt_mf_ifaces::probe_vtable(act, 3)) act->Release();
                    return E_INVALIDARG;
                }
            }
        }
        if (hr < 0 || !mft) return hr < 0 ? hr : E_NOINTERFACE;
        if (!tt_mf_ifaces::probe_vtable(mft, 26)) {
            if (tt_mf_ifaces::probe_vtable(mft, 3)) mft->Release();
            return E_INVALIDARG;
        }
        auto *ref = tt_mf_ifaces::ComRef<IMFTransform_>::adopt(mft);
        tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
        {
            tt::ScopedLock l(lock_);
            Stream *s = stream(stream_index);
            if (!s) {
                l.unlock();
                ref->drop();
                return MF_E_INVALIDSTREAMNUMBER;
            }
            if (s->transforms.size() >= 64) {
                l.unlock();
                ref->drop();
                return E_OUTOFMEMORY;
            }
            s->transforms.push_back(ref);
            cb2 = callback2_;
        }
        if (cb2) cb2->OnTransformChange();
        return S_OK;
    }
    HRESULT WINAPI RemoveAllTransformsForStream(DWORD stream_index) override
    {
        std::vector<tt_mf_ifaces::ComRef<IMFTransform_> *> old;
        tt_mf_ifaces::IMFSourceReaderCallback2_ *cb2 = nullptr;
        {
            tt::ScopedLock l(lock_);
            Stream *s = stream(stream_index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            old.swap(s->transforms);
            cb2 = callback2_;
        }
        for (auto *t : old) t->drop();
        if (cb2) cb2->OnTransformChange();
        return S_OK;
    }
    HRESULT WINAPI GetTransformForStream(DWORD stream_index, DWORD transform_index, GUID *category, IMFTransform_ **transform) override
    {
        if (!transform || !tt_mem_writable(transform, sizeof(*transform))) return E_POINTER;
        *transform = nullptr;
        if (category) {
            if (!tt_mem_writable(category, sizeof(*category))) return E_POINTER;
            memset(category, 0, sizeof(*category));
        }
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        bool is_video = false, is_dec = false;
        {
            tt::ScopedLock l(lock_);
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
        if (category) *category = is_dec ? (is_video ? MFT_CATEGORY_VIDEO_DECODER : MFT_CATEGORY_AUDIO_DECODER)
                                         : (is_video ? MFT_CATEGORY_VIDEO_EFFECT : MFT_CATEGORY_AUDIO_EFFECT);
        ref->ptr->AddRef();
        *transform = ref->ptr;
        ref->drop();
        return S_OK;
    }
};
}   /* namespace */

/* wmvcore (src/wmvcore.cpp) reads the container's details of the readers it creates */
AVFormatContext *tt_mf_reader_format(IMFSourceReader_ *r) { return (r && tt_av_load()) ? static_cast<SourceReader *>(r)->format() : nullptr; }
AVStream *tt_mf_reader_stream(IMFSourceReader_ *r, DWORD index) { return (r && tt_av_load()) ? static_cast<SourceReader *>(r)->av_stream(index) : nullptr; }
#endif

namespace {
class WavSourceReader final : public tt::Com<WavSourceReader, IMFSourceReader_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFByteStream_ *bs_ = nullptr;
    IMFMediaType_ *native_ = nullptr, *current_ = nullptr;
    std::vector<BYTE> data_;
    size_t pos_ = 0;
    UINT32 block_align_ = 1, avg_bps_ = 1;
    bool selected_ = true;
public:
    ~WavSourceReader()
    {
        if (native_) native_->Release();
        if (current_) current_->Release();
        if (bs_) bs_->Release();
    }
    bool open(const std::string &url, IMFByteStream_ *bs)
    {
        std::vector<BYTE> raw;
        if (bs) {
            bs->SetCurrentPosition(0);
            BYTE tmp[8192];
            for (;;) {
                ULONG got = 0;
                if (bs->Read(tmp, sizeof tmp, &got) < 0 || !got) break;
                if (got > sizeof tmp) return false;
                raw.insert(raw.end(), tmp, tmp + got);
                if (raw.size() > (64u << 20)) return false;
            }
        } else if (!url.empty()) {
            FILE *f = fopen(url.c_str(), "rbe");
            if (!f) return false;
            BYTE tmp[8192];
            size_t got;
            while ((got = fread(tmp, 1, sizeof tmp, f)) > 0) {
                raw.insert(raw.end(), tmp, tmp + got);
                if (raw.size() > (64u << 20)) { fclose(f); return false; }
            }
            fclose(f);
        } else return false;
        if (raw.size() < 44 || memcmp(raw.data(), "RIFF", 4) || memcmp(raw.data() + 8, "WAVE", 4)) return false;
        WORD fmt_tag = 0, ch = 0, align = 0, bits = 0;
        DWORD rate = 0, bps = 0;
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
                have_fmt = (fmt_tag == 1 || fmt_tag == 3) && ch > 0 && rate > 0 && align > 0;
            } else if (!memcmp(raw.data() + off, "data", 4)) {
                data_.assign(raw.data() + body, raw.data() + body + csz);
                have_data = true;
            }
            size_t step = (size_t)csz + (csz & 1);
            if (step > raw.size() - body) break;
            off = body + step;
        }
        if (!have_fmt || !have_data) return false;
        block_align_ = align;
        uint64_t calc = bps ? (uint64_t)bps : (uint64_t)rate * align;
        if (!calc || calc > UINT32_MAX) return false;
        avg_bps_ = (UINT32)calc;
        if (tt_mf_create_media_type(&native_) < 0 || tt_mf_create_media_type(&current_) < 0) return false;
        native_->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
        native_->SetGUID(MF_MT_SUBTYPE, fmt_tag == 3 ? MFAudioFormat_Float : MFAudioFormat_PCM);
        native_->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
        native_->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
        native_->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, avg_bps_);
        native_->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, block_align_);
        native_->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
        native_->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        native_->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
        native_->CopyAllItems(current_);
        if (bs) { bs_ = bs; bs_->AddRef(); }
        return true;
    }
    bool match_stream(DWORD idx) const { return idx == 0 || idx == FIRST_AUDIO; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFSourceReader }); }
    HRESULT WINAPI GetStreamSelection(DWORD idx, BOOL *sel) override
    {
        if (!sel) return E_POINTER;
        if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        tt::ScopedLock l(lock_);
        *sel = selected_ ? TRUE : FALSE;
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
        if (!type) return E_POINTER;
        *type = nullptr;
        if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        if (ti != 0) return MF_E_NO_MORE_TYPES;
        HRESULT hr = tt_mf_create_media_type(type);
        if (hr >= 0) native_->CopyAllItems(*type);
        return hr;
    }
    HRESULT WINAPI GetCurrentMediaType(DWORD idx, IMFMediaType_ **type) override
    {
        if (!type) return E_POINTER;
        *type = nullptr;
        if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        tt::ScopedLock l(lock_);
        HRESULT hr = tt_mf_create_media_type(type);
        if (hr >= 0) current_->CopyAllItems(*type);
        return hr;
    }
    HRESULT WINAPI SetCurrentMediaType(DWORD idx, DWORD *res, IMFMediaType_ *type) override
    {
        if (res) return E_INVALIDARG;
        if (!type) return E_POINTER;
        if (!match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        GUID maj = {}, sub = {};
        if (type->GetGUID(MF_MT_MAJOR_TYPE, &maj) < 0 || type->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return E_INVALIDARG;
        if (!guid_eq(maj, MFMediaType_Audio)) return MF_E_INVALIDMEDIATYPE;
        if (!guid_eq(sub, MFAudioFormat_PCM) && !guid_eq(sub, MFAudioFormat_Float)) return MF_E_TOPO_CODEC_NOT_FOUND;
        IMFMediaType_ *clone = nullptr, *old = nullptr;
        if (tt_mf_create_media_type(&clone) < 0) return E_OUTOFMEMORY;
        native_->CopyAllItems(clone);
        type->CopyAllItems(clone);
        {
            tt::ScopedLock l(lock_);
            old = current_;
            current_ = clone;
        }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI SetCurrentPosition(const GUID &, const PROPVARIANT &pos) override
    {
        tt::ScopedLock l(lock_);
        if (pos.vt == VT_I8 && pos.hVal >= 0) {
            uint64_t secs = (uint64_t)pos.hVal / 10000000ull;
            uint64_t rem = (uint64_t)pos.hVal % 10000000ull;
            if (secs > data_.size() / avg_bps_) {
                pos_ = data_.size();
            } else {
                uint64_t off = secs * avg_bps_ + (rem * avg_bps_) / 10000000ull;
                off = (off / block_align_) * block_align_;
                pos_ = off < data_.size() ? (size_t)off : data_.size();
            }
        } else pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI ReadSample(DWORD idx, DWORD, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample) override
    {
        if (!sflags || !sample) return E_POINTER;
        if (actual) *actual = idx;
        *sflags = 0;
        if (ts) *ts = 0;
        *sample = nullptr;
        size_t off = 0, chunk = 0;
        {
            tt::ScopedLock l(lock_);
            if (idx != ALL_STREAMS && !match_stream(idx)) { *sflags = RF_ERROR; return MF_E_INVALIDSTREAMNUMBER; }
            if (!selected_) { *sflags = RF_ERROR; return MF_E_INVALIDREQUEST; }
            if (actual) *actual = 0;
            if (pos_ >= data_.size()) { *sflags = RF_ENDOFSTREAM; return S_OK; }
            off = pos_;
            chunk = std::min<size_t>(data_.size() - pos_, std::max<size_t>(block_align_, (avg_bps_ / 20 / block_align_) * block_align_));
            pos_ += chunk;
        }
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
        LONGLONG t = (LONGLONG)((uint64_t)off * 10000000ull / avg_bps_);
        LONGLONG d = (LONGLONG)((uint64_t)chunk * 10000000ull / avg_bps_);
        smp->AddBuffer(mb);
        mb->Release();
        smp->SetSampleTime(t);
        smp->SetSampleDuration(d);
        if (ts) *ts = t;
        *sample = smp;
        return S_OK;
    }
    HRESULT WINAPI Flush(DWORD idx) override
    {
        if (idx != ALL_STREAMS && !match_stream(idx)) return MF_E_INVALIDSTREAMNUMBER;
        return S_OK;
    }
    class WavMediaSource final : public tt::Com<WavMediaSource, IMFMediaSource_> {
        WavSourceReader *r_;
        IMFMediaEventQueue_ *q_ = nullptr;
    public:
        explicit WavMediaSource(WavSourceReader *r) : r_(r) { r_->AddRef(); tt_mf_create_event_queue(&q_); }
        ~WavMediaSource() { if (q_) { q_->Shutdown(); q_->Release(); } r_->Release(); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
            return qi(*piid, out, { &IID_IMFMediaSource, &IID_IMFMediaEventGenerator });
        }
        HRESULT WINAPI GetEvent(DWORD f, IMFMediaEvent_ **ev) override { return q_ ? q_->GetEvent(f, ev) : E_FAIL; }
        HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *st) override { return q_ ? q_->BeginGetEvent(cb, st) : E_FAIL; }
        HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev) override { return q_ ? q_->EndGetEvent(res, ev) : E_FAIL; }
        HRESULT WINAPI QueueEvent(DWORD t, const GUID &ext, HRESULT st, const PROPVARIANT *v) override { return q_ ? q_->QueueEventParamVar(t, ext, st, v) : E_FAIL; }
        HRESULT WINAPI GetCharacteristics(DWORD *caps) override { if (!caps) return E_POINTER; *caps = 0x6 /* CAN_SEEK | CAN_PAUSE */; return S_OK; }
        HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI Start(IMFPresentationDescriptor_ *, const GUID *, const PROPVARIANT *) override { return S_OK; }
        HRESULT WINAPI Stop() override { return S_OK; }
        HRESULT WINAPI Pause() override { return S_OK; }
        HRESULT WINAPI Shutdown() override { if (q_) q_->Shutdown(); return S_OK; }
    };
    HRESULT WINAPI GetServiceForStream(DWORD idx, const GUID &service, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *psvc = tt_refiid_ptr(service), *piid = tt_refiid_ptr(iid);
        if (!psvc || !tt_mem_readable(psvc, sizeof(GUID)) || !piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        static const GUID null_guid = {};
        if (idx == MEDIASOURCE && guid_eq(*psvc, null_guid)) {
            WavMediaSource *ms = new (std::nothrow) WavMediaSource(this);
            if (!ms) return E_OUTOFMEMORY;
            HRESULT hr = ms->QueryInterface(*piid, out);
            ms->Release();
            return hr;
        }
        return MF_E_UNSUPPORTED_SERVICE;
    }
    HRESULT WINAPI GetPresentationAttribute(DWORD idx, const GUID &attr, PROPVARIANT *out) override
    {
        if (!out) return E_POINTER;
        if (idx == MEDIASOURCE && guid_eq(attr, MF_PD_DURATION)) {
            out->vt = VT_UI8;
            out->uhVal = (ULONGLONG)data_.size() * 10000000ull / avg_bps_;
            return S_OK;
        }
        if (match_stream(idx)) return native_->GetItem(attr, out);
        return MF_E_ATTRIBUTENOTFOUND;
    }
};

static HRESULT create_wav_reader(const std::string &url, IMFByteStream_ *bs, IMFSourceReader_ **out)
{
    WavSourceReader *wr = new (std::nothrow) WavSourceReader;
    if (!wr) return E_OUTOFMEMORY;
    if (wr->open(url, bs)) { *out = wr; return S_OK; }
    wr->Release();
    return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
}
}   /* namespace */

static HRESULT create_reader(const std::string &url, IMFByteStream_ *bs, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
#ifdef TT_HAVE_FFMPEG
    if (tt_av_load()) {
        SourceReader *r = new SourceReader;
        HRESULT hr = r->open(url, bs, attrs);
        if (hr < 0) { r->Release(); return hr; }
        *out = r;
        return S_OK;
    }
#else
    (void)attrs;
#endif
    return create_wav_reader(url, bs, out);
}
HRESULT tt_mf_create_reader(const char *url, IMFByteStream_ *bs, IMFSourceReader_ **out)
{
    *out = nullptr;
    return create_reader(url ? url : "", bs, nullptr, out);
}

/* "file:///C:/dir/a.mp4", "C:\\dir\\a.mp4" or a network URL */
char *tt_mf_unix_url(const WCHAR *url)
{
    char *u = tt_w2u(url, -1);
    std::string s = u;
    free(u);
    if (!strncasecmp(s.c_str(), "file://", 7)) {
        s = s.substr(7);
        if (s.size() > 2 && s[0] == '/' && s[2] == ':') s = s.substr(1);   /* file:///C:/... */
        std::string dec;
        for (size_t i = 0; i < s.size(); i++) {
            if (s[i] == '%' && i + 2 < s.size() && isxdigit((unsigned char)s[i + 1]) && isxdigit((unsigned char)s[i + 2])) { dec.push_back((char)strtol(s.substr(i + 1, 2).c_str(), nullptr, 16)); i += 2; }
            else dec.push_back(s[i]);
        }
        s = dec;
    } else if (s.find("://") != std::string::npos) return strdup(s.c_str());   /* http(s), rtsp, ... */
    char *p = tt_win_to_unix(s.c_str());
    if (p) return p;
    return strdup(s.c_str());
}

static WINAPI HRESULT tt_MFCreateSourceReaderFromURL(const WCHAR *url, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!url) return E_INVALIDARG;
    if (!tt_mf_started()) return MF_E_PLATFORM_NOT_INITIALIZED;
    char *u = tt_mf_unix_url(url);
    if (!u || !*u) { free(u); return E_INVALIDARG; }
    if (!strstr(u, "://")) {
        struct stat st;
        if (stat(u, &st) != 0 && (errno == ENOENT || errno == ENOTDIR)) {
            free(u);
            return (HRESULT)0x80070002u;   /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
        }
    }
    HRESULT hr = create_reader(u, nullptr, attrs, out);
    free(u);
    return hr;
}
static WINAPI HRESULT tt_MFCreateSourceReaderFromByteStream(IMFByteStream_ *bs, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    if (!bs || !out) return E_POINTER;
    *out = nullptr;
    if (!tt_mf_started()) return MF_E_PLATFORM_NOT_INITIALIZED;
    return create_reader("", bs, attrs, out);
}
namespace {

struct MtBox {
    IMFMediaType_ *p;
    LONG refs = 1;
    explicit MtBox(IMFMediaType_ *t) : p(t) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            if (p) p->Release();
            delete this;
        }
    }
};

struct StreamBox {
    IMFMediaStream_ *p;
    LONG refs = 1;
    explicit StreamBox(IMFMediaStream_ *s) : p(s) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            if (p) p->Release();
            delete this;
        }
    }
};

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
        bool video = false;
        bool eos = false;
        bool has_ts = false;
        LONGLONG last_ts = 0;
    };
    pthread_mutex_t start_lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t start_cv_ = PTHREAD_COND_INITIALIZER;
    bool starting_ = false;
    pthread_mutex_t lock_ = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    IMFMediaSource_ *source_ = nullptr;
    IMFPresentationDescriptor_ *pd_ = nullptr;
    tt::IUnknown *d3d_mgr_ = nullptr;
    std::vector<StreamInfo> streams_;
    bool shutdown_src_ = false;
    bool need_restart_ = true;
    uint64_t restart_gen_ = 0;
    bool has_pending_pos_ = false;
    LONGLONG pending_pos_ = 0;
    IMFSourceReaderCallback_ *callback_ = nullptr;   /* asynchronous mode */
    std::deque<ReadRequest> requests_;
    bool worker_ = false, in_flight_ = false;
    int flushes_ = 0;                                /* asynchronous flushes queued, not yet done */
    template <class R> friend void async_worker(void *);
    template <class R> friend void async_kick_locked(R *);
    void flush_locked(DWORD) {}                      /* samples are pulled from the source per read: nothing queued here */

    HRESULT ensure_started()
    {
        {
            tt::ScopedLock sl(start_lock_);
            while (starting_) pthread_cond_wait(&start_cv_, &start_lock_);
            starting_ = true;
        }
        auto finish = [&]() {
            tt::ScopedLock sl(start_lock_);
            starting_ = false;
            pthread_cond_broadcast(&start_cv_);
        };
        DWORD want_streams = 0;
        bool has_pos = false;
        LONGLONG pos_val = 0;
        uint64_t gen = 0;
        {
            tt::ScopedLock l(lock_);
            if (!need_restart_) { l.unlock(); finish(); return S_OK; }
            gen = restart_gen_;
            for (const auto &s : streams_) if (s.selected && !s.stream) want_streams++;
            has_pos = has_pending_pos_;
            pos_val = pending_pos_;
            has_pending_pos_ = false;
        }
        PROPVARIANT pv = {};
        if (has_pos) { pv.vt = VT_I8; pv.hVal = pos_val; }
        static constexpr GUID kGuidNull = {};
        HRESULT hr = source_->Start(pd_, &kGuidNull, &pv);
        if (hr < 0) { finish(); return hr; }
        bool got_started = false;
        DWORD got_streams = 0;
        std::vector<StreamBox *> old_boxes;
        HRESULT err_hr = S_OK;
        for (int iter = 0; iter < 128; iter++) {
            DWORD eflags = (got_started && got_streams >= want_streams) ? 1u /* MF_EVENT_FLAG_NO_WAIT */ : 0u;
            IMFMediaEvent_ *ev = nullptr;
            HRESULT ehr = source_->GetEvent(eflags, &ev);
            if (ehr < 0 || !ev) break;
            MediaEventType et = (MediaEventType)0;
            ev->GetType(&et);
            HRESULT ev_status = S_OK;
            ev->GetStatus(&ev_status);
            if (et == MEError_) {
                ev->Release();
                err_hr = ev_status < 0 ? ev_status : E_FAIL;
                break;
            }
            if (et == MESourceStarted || et == MESourceSeeked) {
                if (ev_status < 0) {
                    ev->Release();
                    err_hr = ev_status;
                    break;
                }
                got_started = true;
            } else if (et == MENewStream || et == MEUpdatedStream) {
                PROPVARIANT v = {};
                if (ev->GetValue(&v) >= 0) {
                    if (v.vt == VT_UNKNOWN && v.punkVal) {
                        tt::IUnknown *u = (tt::IUnknown *)v.punkVal;
                        IMFMediaStream_ *ms = nullptr;
                        if (u->QueryInterface(IID_IMFMediaStream, (void **)&ms) >= 0 && ms) {
                            DWORD sid = 0;
                            IMFStreamDescriptor_ *sd = nullptr;
                            if (ms->GetStreamDescriptor(&sd) >= 0 && sd) {
                                sd->GetStreamIdentifier(&sid);
                                sd->Release();
                            }
                            StreamBox *nb = new (std::nothrow) StreamBox(ms);
                            if (!nb) {
                                ms->Release();
                            } else {
                                bool was_missing = false;
                                {
                                    tt::ScopedLock l(lock_);
                                    bool placed = false;
                                    for (auto &si : streams_) {
                                        if (si.id == sid) {
                                            if (!si.stream) was_missing = true;
                                            else old_boxes.push_back(si.stream);
                                            si.stream = nb;
                                            placed = true;
                                            break;
                                        }
                                    }
                                    if (!placed) old_boxes.push_back(nb);
                                }
                                if (was_missing) got_streams++;
                            }
                        }
                        u->Release();
                    }
                }
            }
            ev->Release();
        }
        for (StreamBox *b : old_boxes) b->unpin();
        if (err_hr < 0) { finish(); return err_hr; }
        {
            tt::ScopedLock l(lock_);
            if (restart_gen_ == gen) need_restart_ = false;
        }
        finish();
        return S_OK;
    }

    StreamInfo *stream_of(DWORD index, DWORD *out_idx = nullptr)
    {
        if (index == FIRST_VIDEO || index == FIRST_AUDIO) {
            const GUID &want = index == FIRST_VIDEO ? MFMediaType_Video : MFMediaType_Audio;
            for (size_t i = 0; i < streams_.size(); i++) {
                GUID maj = {};
                if (streams_[i].native && streams_[i].native->GetGUID(MF_MT_MAJOR_TYPE, &maj) >= 0 && maj == want) {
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
    GenericSourceReader() = default;
    ~GenericSourceReader()
    {
        for (auto &s : streams_) {
            if (s.stream) s.stream->unpin();
            if (s.current) s.current->unpin();
            if (s.dec_mft) s.dec_mft->drop();
            if (s.vp_mft) s.vp_mft->drop();
            if (s.native) s.native->Release();
            if (s.sd) s.sd->Release();
        }
        if (callback_) callback_->Release();
        if (d3d_mgr_) d3d_mgr_->Release();
        if (pd_) pd_->Release();
        if (source_) {
            if (shutdown_src_) source_->Shutdown();
            source_->Release();
        }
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
        if (attrs && attrs->GetUINT32(kDisconnectOnShutdown, &dis) >= 0 && dis)
            want_shutdown = false;
        if (attrs) attrs->GetUnknown(MF_SOURCE_READER_D3D_MANAGER, IID_IUnknown, (void **)&d3d_mgr_);
        if (attrs) attrs->GetUnknown(MF_SOURCE_READER_ASYNC_CALLBACK, IID_IMFSourceReaderCallback, (void **)&callback_);
        if (callback_ && !tt_mf_ifaces::probe_vtable(callback_, 6)) callback_ = nullptr;   /* not a callback: never called */
        source_ = src;
        source_->AddRef();
        HRESULT hr = source_->CreatePresentationDescriptor(&pd_);
        if (hr < 0 || !pd_) return hr < 0 ? hr : E_FAIL;
        DWORD count = 0;
        hr = pd_->GetStreamDescriptorCount(&count);
        if (hr < 0) return hr;
        for (DWORD i = 0; i < count; i++) {
            BOOL sel = FALSE;
            IMFStreamDescriptor_ *sd = nullptr;
            if (pd_->GetStreamDescriptorByIndex(i, &sel, &sd) < 0 || !sd) continue;
            StreamInfo si;
            si.selected = sel;
            si.pd_index = i;
            si.sd = sd;
            sd->GetStreamIdentifier(&si.id);
            IMFMediaTypeHandler_ *mth = nullptr;
            if (sd->GetMediaTypeHandler(&mth) >= 0 && mth) {
                if (mth->GetCurrentMediaType(&si.native) < 0 || !si.native)
                    mth->GetMediaTypeByIndex(0, &si.native);
                mth->Release();
            }
            if (si.native) {
                GUID maj = {};
                if (si.native->GetGUID(MF_MT_MAJOR_TYPE, &maj) >= 0 && guid_eq(maj, MFMediaType_Video))
                    si.video = true;
                si.native->AddRef();
                si.current = new (std::nothrow) MtBox(si.native);
                if (!si.current) si.native->Release();
            }
            streams_.push_back(si);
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
        if (!selected || !tt_mem_writable(selected, sizeof(*selected))) return E_POINTER;
        tt::ScopedLock l(lock_);
        StreamInfo *s = stream_of(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        *selected = s->selected;
        return S_OK;
    }
    HRESULT WINAPI SetStreamSelection(DWORD index, BOOL selected) override
    {
        std::vector<DWORD> pd_indices;
        std::vector<StreamBox *> drop_streams;
        bool changed = false;
        {
            tt::ScopedLock l(lock_);
            if (index == ALL_STREAMS) {
                pd_indices.reserve(streams_.size());
                for (size_t i = 0; i < streams_.size(); i++) {
                    BOOL ns = selected ? TRUE : FALSE;
                    if (streams_[i].selected != ns) changed = true;
                    streams_[i].selected = ns;
                    if (!ns && streams_[i].stream) { drop_streams.push_back(streams_[i].stream); streams_[i].stream = nullptr; }
                    pd_indices.push_back(streams_[i].pd_index);
                }
            } else {
                StreamInfo *s = stream_of(index);
                if (!s) return MF_E_INVALIDSTREAMNUMBER;
                BOOL ns = selected ? TRUE : FALSE;
                if (s->selected != ns) changed = true;
                s->selected = ns;
                if (!ns && s->stream) { drop_streams.push_back(s->stream); s->stream = nullptr; }
                pd_indices.push_back(s->pd_index);
            }
            if (changed) {
                need_restart_ = true;
                restart_gen_++;
                for (auto &si : streams_) { si.has_ts = false; si.last_ts = 0; si.eos = false; }
            }
        }
        for (StreamBox *b : drop_streams) b->unpin();
        if (pd_) {
            for (DWORD pi : pd_indices) {
                if (selected) pd_->SelectStream(pi); else pd_->DeselectStream(pi);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetNativeMediaType(DWORD index, DWORD mt_idx, IMFMediaType_ **type) override
    {
        if (!type || !tt_mem_writable(type, sizeof(*type))) return E_POINTER;
        *type = nullptr;
        /* streams_, sd, and native are immutable after init() */
        StreamInfo *s = stream_of(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        IMFStreamDescriptor_ *sd = s->sd;
        IMFMediaType_ *nat = s->native;
        HRESULT hr = MF_E_NO_MORE_TYPES;
        if (sd) {
            IMFMediaTypeHandler_ *mth = nullptr;
            if (sd->GetMediaTypeHandler(&mth) >= 0 && mth) {
                IMFMediaType_ *mt = nullptr;
                hr = mth->GetMediaTypeByIndex(mt_idx, &mt);
                if (hr >= 0 && mt) {
                    IMFMediaType_ *clone = nullptr;
                    if (tt_mf_create_media_type(&clone) >= 0 && clone) {
                        mt->CopyAllItems(clone);
                        *type = clone;
                    } else hr = E_OUTOFMEMORY;
                    mt->Release();
                }
                mth->Release();
            }
        }
        if (hr < 0 && mt_idx == 0 && nat) {
            IMFMediaType_ *clone = nullptr;
            if (tt_mf_create_media_type(&clone) >= 0 && clone) {
                nat->CopyAllItems(clone);
                *type = clone;
                hr = S_OK;
            }
        }
        return hr;
    }
    HRESULT WINAPI GetCurrentMediaType(DWORD index, IMFMediaType_ **type) override
    {
        if (!type || !tt_mem_writable(type, sizeof(*type))) return E_POINTER;
        *type = nullptr;
        MtBox *box = nullptr;
        IMFMediaType_ *nat = nullptr;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            if (s->current) { box = s->current; box->pin(); }
            else nat = s->native;
        }
        IMFMediaType_ *cur = box ? box->p : nat;
        if (!cur) { if (box) box->unpin(); return MF_E_INVALIDMEDIATYPE; }
        IMFMediaType_ *clone = nullptr;
        HRESULT hr = tt_mf_create_media_type(&clone);
        if (hr >= 0 && clone) {
            cur->CopyAllItems(clone);
            *type = clone;
        }
        if (box) box->unpin();
        return hr;
    }
    HRESULT WINAPI SetCurrentMediaType(DWORD index, DWORD *reserved, IMFMediaType_ *type) override
    {
        if (reserved) return E_INVALIDARG;
        if (!type) return E_POINTER;
        IMFMediaType_ *nat = nullptr;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            nat = s->native;   /* immutable after init() */
        }
        IMFMediaType_ *t = nullptr;
        GUID nmajor_saved = {}, nsub_saved = {}, major_saved = {}, sub_saved = {};
        bool want_dec_mft = false;
        if (nat) {
            GUID major = {}, sub = {}, nmajor = {}, nsub = {};
            if (type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || type->GetGUID(MF_MT_SUBTYPE, &sub) < 0)
                return E_INVALIDARG;
            nat->GetGUID(MF_MT_MAJOR_TYPE, &nmajor);
            nat->GetGUID(MF_MT_SUBTYPE, &nsub);
            if (!guid_eq(major, nmajor)) return MF_E_INVALIDMEDIATYPE;
            if (guid_eq(sub, nsub)) {
                HRESULT hr = tt_mf_create_media_type(&t);
                if (hr < 0 || !t) return hr < 0 ? hr : E_OUTOFMEMORY;
                type->CopyAllItems(t);
            } else {
                TtAvOut o;
                HRESULT hr = tt_av_output_type(type, nat, &o, &t);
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
            type->CopyAllItems(t);
        }
        IMFMediaType_ *native_ref = nullptr, *cur_ref = nullptr;
        if (want_dec_mft) {
            if (nat && tt_mf_create_media_type(&native_ref) >= 0 && native_ref)
                nat->CopyAllItems(native_ref);
            if (tt_mf_create_media_type(&cur_ref) >= 0 && cur_ref)
                t->CopyAllItems(cur_ref);
        }
        MtBox *next = new (std::nothrow) MtBox(t);
        if (!next) {
            t->Release();
            if (native_ref) native_ref->Release();
            if (cur_ref) cur_ref->Release();
            return E_OUTOFMEMORY;
        }
        MtBox *old = nullptr;
        tt_mf_ifaces::ComRef<IMFTransform_> *old_mft = nullptr;
        tt_mf_ifaces::ComRef<IMFTransform_> *old_vp = nullptr;
        bool pinned = false;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) {
                l.unlock();
                next->unpin();
                if (native_ref) native_ref->Release();
                if (cur_ref) cur_ref->Release();
                return MF_E_INVALIDSTREAMNUMBER;
            }
            old = s->current;
            s->current = next;
            old_mft = s->dec_mft;
            s->dec_mft = nullptr;
            old_vp = s->vp_mft;
            s->vp_mft = nullptr;
            if (want_dec_mft && native_ref && cur_ref) { next->pin(); pinned = true; }
        }
        if (old) old->unpin();
        if (old_mft) old_mft->drop();
        if (old_vp) old_vp->drop();
        if (pinned) {
            IMFTransform_ *mft = nullptr;
            IMFTransform_ *vp_mft = nullptr;
            auto attach_d3d = [&](IMFTransform_ *cand) {
                if (!d3d_mgr_ || !cand) return;
                IMFAttributes_ *ma = nullptr;
                if (cand->GetAttributes(&ma) >= 0 && ma) {
                    static constexpr GUID MF_SA_D3D11_AWARE_ = { 0x206b4fc8, 0xfcf9, 0x4c51, { 0xaf, 0xe3, 0x97, 0x64, 0x36, 0x9e, 0x33, 0xa0 } };
                    UINT32 aware = 0, aware11 = 0;
                    bool ok = (ma->GetUINT32(MF_SA_D3D_AWARE, &aware) >= 0 && aware) ||
                              (ma->GetUINT32(MF_SA_D3D11_AWARE_, &aware11) >= 0 && aware11);
                    ma->Release();
                    if (ok) cand->ProcessMessage(2 /* MFT_MESSAGE_SET_D3D_MANAGER */, (ULONG_PTR)d3d_mgr_);
                }
            };
            /* Prefer registered local/sync decoder MFTs (MFTEnumEx) before built-in CLSID fallback */
            struct MFT_RTI_ { GUID major, sub; };
            typedef HRESULT (WINAPI *enum_ex_t)(GUID, UINT32, const MFT_RTI_ *, const MFT_RTI_ *, IMFActivate_ ***, UINT32 *);
            typedef void (WINAPI *free_t)(void *);
            auto pEnumEx = (enum_ex_t)tt_builtin_lookup("mfplat", "MFTEnumEx");
            auto pCoFree = (free_t)tt_builtin_lookup("ole32", "CoTaskMemFree");
            if (pEnumEx) {
                GUID cat = guid_eq(nmajor_saved, MFMediaType_Video) ? MFT_CATEGORY_VIDEO_DECODER : MFT_CATEGORY_AUDIO_DECODER;
                MFT_RTI_ in_info = { nmajor_saved, nsub_saved };
                MFT_RTI_ out_info = { major_saved, sub_saved };
                IMFActivate_ **acts = nullptr;
                UINT32 nacts = 0;
                if (pEnumEx(cat, 0x10u | 0x01u | 0x40u /* LOCALMFT | SYNCMFT | SORTANDFILTER */, &in_info, &out_info, &acts, &nacts) >= 0 && acts) {
                    for (UINT32 i = 0; i < nacts; i++) {
                        if (!mft && acts[i]) {
                            IMFTransform_ *cand = nullptr;
                            if (acts[i]->ActivateObject(IID_IMFTransform, (void **)&cand) >= 0 && cand) {
                                attach_d3d(cand);
                                if (cand->SetInputType(0, native_ref, 0) >= 0 && cand->SetOutputType(0, cur_ref, 0) >= 0) {
                                    mft = cand;
                                } else {
                                    cand->Release();
                                }
                            }
                        }
                        if (acts[i]) acts[i]->Release();
                    }
                    if (pCoFree) pCoFree(acts);
                }
                /* If no decoder outputs the requested subtype directly, chain decoder -> VideoProcessorMFT */
                if (!mft && guid_eq(nmajor_saved, MFMediaType_Video)) {
                    acts = nullptr;
                    nacts = 0;
                    if (pEnumEx(cat, 0x10u | 0x01u | 0x40u, &in_info, nullptr, &acts, &nacts) >= 0 && acts) {
                        for (UINT32 i = 0; i < nacts; i++) {
                            if (!mft && acts[i]) {
                                IMFTransform_ *cand = nullptr;
                                if (acts[i]->ActivateObject(IID_IMFTransform, (void **)&cand) >= 0 && cand) {
                                    attach_d3d(cand);
                                    if (cand->SetInputType(0, native_ref, 0) >= 0) {
                                        if (cand->SetOutputType(0, cur_ref, 0) >= 0) {
                                            mft = cand;
                                        } else {
                                            for (DWORD j = 0; j < 32 && !mft; j++) {
                                                IMFMediaType_ *dec_out = nullptr;
                                                if (cand->GetOutputAvailableType(0, j, &dec_out) < 0 || !dec_out) break;
                                                if (cand->SetOutputType(0, dec_out, 0) >= 0) {
                                                    IMFTransform_ *vp = nullptr;
                                                    if (tt_com_create(CLSID_VideoProcessorMFT, IID_IMFTransform, (void **)&vp) >= 0 && vp) {
                                                        if (vp->SetInputType(0, dec_out, 0) >= 0 && vp->SetOutputType(0, cur_ref, 0) >= 0) {
                                                            mft = cand;
                                                            vp_mft = vp;
                                                        } else {
                                                            vp->Release();
                                                        }
                                                    }
                                                }
                                                dec_out->Release();
                                            }
                                            if (!mft) cand->Release();
                                        }
                                    } else {
                                        cand->Release();
                                    }
                                }
                            }
                            if (acts[i]) acts[i]->Release();
                        }
                        if (pCoFree) pCoFree(acts);
                    }
                }
            }
            if (!mft) {
                if (const GUID *clsid = decoder_mft_clsid(nsub_saved)) {
                    IMFTransform_ *cand = nullptr;
                    if (tt_com_create(*clsid, IID_IMFTransform, (void **)&cand) >= 0 && cand) {
                        attach_d3d(cand);
                        if (cand->SetInputType(0, native_ref, 0) >= 0 && cand->SetOutputType(0, cur_ref, 0) >= 0)
                            mft = cand;
                        else
                            cand->Release();
                    }
                }
            }
            if (mft) {
                IMFTransform_ *tail = vp_mft ? vp_mft : mft;
                IMFMediaType_ *actual_out = nullptr;
                MtBox *updated_cur = nullptr;
                if (tail->GetOutputCurrentType(0, &actual_out) >= 0 && actual_out) {
                    if (guid_eq(nmajor_saved, MFMediaType_Video)) actual_out->SetUINT32(MF_MT_COMPRESSED, 0);
                    ULONGLONG u64 = 0;
                    UINT32 u32 = 0;
                    if (actual_out->GetUINT64(MF_MT_FRAME_RATE, &u64) < 0 &&
                        ((cur_ref && cur_ref->GetUINT64(MF_MT_FRAME_RATE, &u64) >= 0) ||
                         (native_ref && native_ref->GetUINT64(MF_MT_FRAME_RATE, &u64) >= 0)))
                        actual_out->SetUINT64(MF_MT_FRAME_RATE, u64);
                    if (native_ref) {
                        if (actual_out->GetUINT32(MF_MT_AVG_BIT_ERROR_RATE, &u32) < 0 &&
                            native_ref->GetUINT32(MF_MT_AVG_BIT_ERROR_RATE, &u32) >= 0)
                            actual_out->SetUINT32(MF_MT_AVG_BIT_ERROR_RATE, u32);
                        if (native_ref->GetUINT32(MF_MT_INTERLACE_MODE, &u32) >= 0)
                            actual_out->SetUINT32(MF_MT_INTERLACE_MODE, u32);
                        static constexpr GUID MF_MT_VIDEO_ROTATION_ = { 0xc380465d, 0x2271, 0x428c, { 0x9b, 0x83, 0xec, 0xea, 0x3b, 0x4a, 0x85, 0xc1 } };
                        if (actual_out->GetUINT32(MF_MT_VIDEO_ROTATION_, &u32) < 0 &&
                            native_ref->GetUINT32(MF_MT_VIDEO_ROTATION_, &u32) >= 0)
                            actual_out->SetUINT32(MF_MT_VIDEO_ROTATION_, u32);
                    }
                    updated_cur = new (std::nothrow) MtBox(actual_out);
                    if (!updated_cur) actual_out->Release();
                }
                auto *ref = tt_mf_ifaces::ComRef<IMFTransform_>::adopt(mft);
                auto *vp_ref = vp_mft ? tt_mf_ifaces::ComRef<IMFTransform_>::adopt(vp_mft) : nullptr;
                tt_mf_ifaces::ComRef<IMFTransform_> *drop_mft = nullptr;
                tt_mf_ifaces::ComRef<IMFTransform_> *drop_vp = nullptr;
                MtBox *drop_cur = nullptr;
                {
                    tt::ScopedLock l(lock_);
                    if (StreamInfo *s = stream_of(index); s && s->current == next) {
                        drop_mft = s->dec_mft;
                        s->dec_mft = ref;
                        ref = nullptr;
                        drop_vp = s->vp_mft;
                        s->vp_mft = vp_ref;
                        vp_ref = nullptr;
                        if (updated_cur) {
                            drop_cur = s->current;
                            s->current = updated_cur;
                            updated_cur = nullptr;
                        }
                    }
                }
                if (ref) ref->drop();
                if (vp_ref) vp_ref->drop();
                if (drop_mft) drop_mft->drop();
                if (drop_vp) drop_vp->drop();
                if (updated_cur) updated_cur->unpin();
                if (drop_cur) drop_cur->unpin();
            }
            next->unpin();
        }
        if (native_ref) native_ref->Release();
        if (cur_ref) cur_ref->Release();
        return S_OK;
    }
    HRESULT WINAPI SetCurrentPosition(const GUID &format, const PROPVARIANT &pos) override
    {
        (void)format;
        tt::ScopedLock l(lock_);
        if (!requests_.empty() || in_flight_) return MF_E_INVALIDREQUEST;   /* reads pending (asynchronous mode) */
        for (auto &s : streams_) { s.eos = false; s.has_ts = false; s.last_ts = 0; }
        need_restart_ = true;
        restart_gen_++;
        if (pos.vt == VT_I8) { has_pending_pos_ = true; pending_pos_ = pos.hVal; }
        else { has_pending_pos_ = false; pending_pos_ = 0; }
        return S_OK;
    }
    HRESULT WINAPI ReadSample(DWORD index, DWORD flags, DWORD *actual, DWORD *stream_flags, LONGLONG *ts, IMFSample_ **sample) override
    {
        if (callback_) {   /* asynchronous: the answer comes through OnReadSample */
            if (actual || stream_flags || ts || sample) return MF_E_INVALIDREQUEST;
            tt::ScopedLock l(lock_);
            if (index != ALL_STREAMS && !stream_of(index)) return MF_E_INVALIDSTREAMNUMBER;
            if (flushes_) return MF_E_NOTACCEPTING;   /* a flush is pending */
            requests_.push_back({ index, flags, false });
            async_kick_locked(this);
            return S_OK;
        }
        return read_one(index, flags, actual, stream_flags, ts, sample);
    }
    HRESULT read_one(DWORD index, DWORD flags, DWORD *actual, DWORD *stream_flags, LONGLONG *ts, IMFSample_ **sample)
    {
        if (actual) *actual = 0;
        if (stream_flags) *stream_flags = 0;
        if (ts) *ts = 0;
        if (sample) *sample = nullptr;
        DWORD idx = 0;
        {
            tt::ScopedLock l(lock_);
            if (index == ALL_STREAMS /* MF_SOURCE_READER_ANY_STREAM */) {
                bool found = false;
                for (size_t i = 0; i < streams_.size(); i++) {
                    if (streams_[i].selected && !streams_[i].eos && !streams_[i].has_ts) {
                        idx = (DWORD)i;
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    LONGLONG best_ts = 0;
                    for (size_t i = 0; i < streams_.size(); i++) {
                        if (!streams_[i].selected || streams_[i].eos) continue;
                        if (!found || streams_[i].last_ts < best_ts) {
                            best_ts = streams_[i].last_ts;
                            idx = (DWORD)i;
                            found = true;
                        }
                    }
                }
                if (!found) {
                    bool any_sel = false;
                    for (size_t i = 0; i < streams_.size(); i++) if (streams_[i].selected) { idx = (DWORD)i; any_sel = true; break; }
                    if (!any_sel) {
                        if (stream_flags) *stream_flags = RF_ERROR;
                        return MF_E_INVALIDREQUEST;
                    }
                    if (actual) *actual = idx;
                    if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
                    return S_OK;
                }
            } else {
                StreamInfo *s = stream_of(index, &idx);
                if (!s) {
                    if (actual) *actual = index;
                    if (stream_flags) *stream_flags = RF_ERROR;
                    return MF_E_INVALIDSTREAMNUMBER;
                }
                if (!s->selected) {
                    if (actual) *actual = idx;
                    if (stream_flags) *stream_flags = RF_ERROR;
                    return MF_E_INVALIDREQUEST;
                }
                if (s->eos) {
                    if (actual) *actual = idx;
                    if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
                    return S_OK;
                }
            }
        }
        if (actual) *actual = idx;
        if (flags & 1 /* MF_SOURCE_READER_CONTROLF_DRAIN */) {
            if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
            return S_OK;
        }
        HRESULT hr = ensure_started();
        if (hr < 0) {
            if (stream_flags) *stream_flags = RF_ERROR;
            return hr;
        }
        StreamBox *sb = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (idx < streams_.size() && streams_[idx].stream) {
                sb = streams_[idx].stream;
                sb->pin();
            }
        }
        if (!sb) {
            if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
            return S_OK;
        }
        hr = sb->p->RequestSample(nullptr);
        if (hr < 0) {
            sb->unpin();
            if (hr == (HRESULT)0xC00D3E84 /* MF_E_END_OF_STREAM */) {
                tt::ScopedLock l(lock_);
                if (idx < streams_.size()) streams_[idx].eos = true;
                if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
                return S_OK;
            }
            if (stream_flags) *stream_flags = RF_ERROR;
            return hr;
        }
        for (int iter = 0; iter < 64; iter++) {
            IMFMediaEvent_ *ev = nullptr;
            hr = sb->p->GetEvent(0, &ev);
            if (hr < 0 || !ev) break;
            MediaEventType et = (MediaEventType)0;
            ev->GetType(&et);
            HRESULT ev_status = S_OK;
            ev->GetStatus(&ev_status);
            if (et == MEError_) {
                ev->Release();
                sb->unpin();
                if (stream_flags) *stream_flags = RF_ERROR;
                return ev_status < 0 ? ev_status : E_FAIL;
            }
            if (et == MEMediaSample) {
                if (ev_status < 0) {
                    ev->Release();
                    sb->unpin();
                    if (stream_flags) *stream_flags = RF_ERROR;
                    return ev_status;
                }
                PROPVARIANT v = {};
                IMFSample_ *smp = nullptr;
                if (ev->GetValue(&v) >= 0) {
                    if (v.vt == VT_UNKNOWN && v.punkVal) {
                        tt::IUnknown *u = (tt::IUnknown *)v.punkVal;
                        u->QueryInterface(IID_IMFSample, (void **)&smp);
                        u->Release();
                    }
                }
                ev->Release();
                tt_mf_ifaces::ComRef<IMFTransform_> *mft_ref = nullptr;
                tt_mf_ifaces::ComRef<IMFTransform_> *vp_ref = nullptr;
                {
                    tt::ScopedLock l(lock_);
                    if (idx < streams_.size() && streams_[idx].dec_mft) {
                        mft_ref = streams_[idx].dec_mft;
                        mft_ref->grab();
                        if (streams_[idx].vp_mft) {
                            vp_ref = streams_[idx].vp_mft;
                            vp_ref->grab();
                        }
                    }
                }
                if (mft_ref && smp) {
                    IMFTransform_ *mft = mft_ref->ptr;
                    auto make_out_sample = [&](const MFT_OUTPUT_STREAM_INFO_ &osi) -> IMFSample_ * {
                        if (osi.dwFlags & (0x100u | 0x200u)) return nullptr;
                        IMFSample_ *os = nullptr;
                        IMFMediaBuffer_ *ob = nullptr;
                        DWORD align = osi.cbSize ? osi.cbSize : 1u;
                        DWORD cb = osi.cbSize >= 65536u ? osi.cbSize : (65536u / align * align);
                        if (!cb) cb = align;
                        if (tt_mf_create_sample(&os) >= 0 && os) {
                            if (tt_mf_create_memory_buffer(cb, &ob) >= 0 && ob) {
                                os->AddBuffer(ob);
                                ob->Release();
                                return os;
                            }
                            os->Release();
                        }
                        return nullptr;
                    };
                    if (mft->ProcessInput(0, smp, 0) >= 0) {
                        MFT_OUTPUT_STREAM_INFO_ osi{};
                        mft->GetOutputStreamInfo(0, &osi);
                        bool need_more = false;
                        for (int attempt = 0; attempt < 2; attempt++) {
                            MFT_OUTPUT_DATA_BUFFER_ odb{};
                            odb.dwStreamID = 0;
                            odb.pSample = make_out_sample(osi);
                            DWORD status = 0;
                            HRESULT ohr = mft->ProcessOutput(0, 1, &odb, &status);
                            if (odb.pEvents) odb.pEvents->Release();
                            if (ohr == (HRESULT)0xC00D6D61 /* MF_E_TRANSFORM_STREAM_CHANGE */) {
                                if (odb.pSample) odb.pSample->Release();
                                IMFMediaType_ *new_t = nullptr;
                                if (mft->GetOutputAvailableType(0, 0, &new_t) >= 0 && new_t) {
                                    if (mft->SetOutputType(0, new_t, 0) >= 0) {
                                        IMFMediaType_ *cur_t = nullptr;
                                        if (mft->GetOutputCurrentType(0, &cur_t) < 0 || !cur_t) { cur_t = new_t; cur_t->AddRef(); }
                                        IMFMediaType_ *final_t = cur_t;
                                        if (vp_ref) {
                                            IMFTransform_ *vp = vp_ref->ptr;
                                            IMFMediaType_ *vp_out = nullptr;
                                            vp->GetOutputCurrentType(0, &vp_out);
                                            if (vp->SetInputType(0, cur_t, 0) >= 0 && vp_out) {
                                                vp->SetOutputType(0, vp_out, 0);
                                            }
                                            IMFMediaType_ *vp_cur = nullptr;
                                            if (vp->GetOutputCurrentType(0, &vp_cur) >= 0 && vp_cur) {
                                                cur_t->Release();
                                                final_t = vp_cur;
                                                if (vp_out) vp_out->Release();
                                            } else if (vp_out) {
                                                cur_t->Release();
                                                final_t = vp_out;
                                            }
                                        }
                                        MtBox *nb = new (std::nothrow) MtBox(final_t);
                                        if (nb) {
                                            MtBox *old_b = nullptr;
                                            {
                                                tt::ScopedLock l(lock_);
                                                if (idx < streams_.size()) { old_b = streams_[idx].current; streams_[idx].current = nb; nb = nullptr; }
                                            }
                                            if (nb) nb->unpin();
                                            if (old_b) old_b->unpin();
                                        } else {
                                            final_t->Release();
                                        }
                                        if (stream_flags) *stream_flags |= RF_CURRENTMEDIATYPECHANGED;
                                        mft->GetOutputStreamInfo(0, &osi);
                                    }
                                    new_t->Release();
                                }
                                continue;
                            }
                            if (ohr >= 0 && odb.pSample) {
                                smp->Release();
                                smp = odb.pSample;
                            } else {
                                if (odb.pSample) odb.pSample->Release();
                                if (ohr == (HRESULT)0xC00D6D72 /* MF_E_TRANSFORM_NEED_MORE_INPUT */)
                                    need_more = true;
                            }
                            break;
                        }
                        if (!need_more && vp_ref && smp) {
                            IMFTransform_ *vp = vp_ref->ptr;
                            if (vp->ProcessInput(0, smp, 0) >= 0) {
                                MFT_OUTPUT_STREAM_INFO_ vosi{};
                                vp->GetOutputStreamInfo(0, &vosi);
                                MFT_OUTPUT_DATA_BUFFER_ vodb{};
                                vodb.dwStreamID = 0;
                                vodb.pSample = make_out_sample(vosi);
                                DWORD vstatus = 0;
                                HRESULT vhr = vp->ProcessOutput(0, 1, &vodb, &vstatus);
                                if (vodb.pEvents) vodb.pEvents->Release();
                                if (vhr >= 0 && vodb.pSample) {
                                    smp->Release();
                                    smp = vodb.pSample;
                                } else {
                                    if (vodb.pSample) vodb.pSample->Release();
                                    if (vhr == (HRESULT)0xC00D6D72 /* MF_E_TRANSFORM_NEED_MORE_INPUT */)
                                        need_more = true;
                                }
                            }
                        }
                        if (need_more) {
                            smp->Release();
                            mft_ref->drop();
                            if (vp_ref) vp_ref->drop();
                            HRESULT rhr = sb->p->RequestSample(nullptr);
                            if (rhr < 0) {
                                sb->unpin();
                                if (rhr == (HRESULT)0xC00D3E84 /* MF_E_END_OF_STREAM */) {
                                    tt::ScopedLock l(lock_);
                                    if (idx < streams_.size()) streams_[idx].eos = true;
                                    if (stream_flags) *stream_flags |= RF_ENDOFSTREAM;
                                    return S_OK;
                                }
                                if (stream_flags) *stream_flags |= RF_ERROR;
                                return rhr;
                            }
                            continue;
                        }
                    }
                    mft_ref->drop();
                    if (vp_ref) vp_ref->drop();
                } else {
                    if (mft_ref) mft_ref->drop();
                    if (vp_ref) vp_ref->drop();
                }
                LONGLONG st = 0;
                if (smp) smp->GetSampleTime(&st);
                {
                    tt::ScopedLock l(lock_);
                    if (idx < streams_.size()) {
                        streams_[idx].has_ts = true;
                        streams_[idx].last_ts = st;
                    }
                }
                if (ts) *ts = st;
                if (sample) *sample = smp; else if (smp) smp->Release();
                sb->unpin();
                return S_OK;
            }
            if (et == MEEndOfStream) {
                ev->Release();
                {
                    tt::ScopedLock l(lock_);
                    if (idx < streams_.size()) streams_[idx].eos = true;
                }
                if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
                sb->unpin();
                return S_OK;
            }
            ev->Release();
        }
        sb->unpin();
        if (stream_flags) *stream_flags = RF_ENDOFSTREAM;
        return S_OK;
    }
    HRESULT WINAPI Flush(DWORD index) override
    {
        tt::ScopedLock l(lock_);
        DWORD real = index;
        StreamInfo *target = index == ALL_STREAMS ? nullptr : stream_of(index, &real);
        if (index != ALL_STREAMS && !target) return MF_E_INVALIDSTREAMNUMBER;
        if (!callback_) return S_OK;
        if (flushes_) return MF_E_INVALIDREQUEST;   /* one flush at a time */
        /* as SourceReader::Flush: the stream's queued reads are dropped without OnReadSample, then OnFlush */
        std::deque<ReadRequest> keep;
        for (const ReadRequest &q : requests_)
            if (target && q.stream != ALL_STREAMS && stream_of(q.stream) != target) keep.push_back(q);
        requests_.swap(keep);
        requests_.push_back({ real, 0, true });
        flushes_++;
        async_kick_locked(this);
        return S_OK;
    }
    HRESULT WINAPI GetServiceForStream(DWORD index, const GUID &service, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *psvc = tt_refiid_ptr(service), *piid = tt_refiid_ptr(iid);
        if (!psvc || !tt_mem_readable(psvc, sizeof(GUID)) || !piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID svc_g, iid_g;
        memcpy(&svc_g, psvc, sizeof svc_g);
        memcpy(&iid_g, piid, sizeof iid_g);
        if (index == MEDIASOURCE) {
            if (svc_g == GUID_NULL_) return source_->QueryInterface(iid_g, out);
            IMFGetService_ *gs = nullptr;
            if (source_->QueryInterface(IID_IMFGetService, (void **)&gs) >= 0 && gs) {
                HRESULT hr = gs->GetService(svc_g, iid_g, out);
                gs->Release();
                return hr;
            }
            return MF_E_UNSUPPORTED_SERVICE;
        }
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            if (svc_g == GUID_NULL_ && s->dec_mft) {
                ref = s->dec_mft;
                ref->grab();
            }
        }
        if (ref) {
            HRESULT hr = ref->ptr->QueryInterface(iid_g, out);
            ref->drop();
            return hr;
        }
        return MF_E_UNSUPPORTED_SERVICE;
    }
    HRESULT WINAPI GetPresentationAttribute(DWORD index, const GUID &attr, PROPVARIANT *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        const GUID *pattr = tt_refiid_ptr(attr);
        if (!pattr || !tt_mem_readable(pattr, sizeof(GUID))) return E_INVALIDARG;
        GUID attr_g;
        memcpy(&attr_g, pattr, sizeof attr_g);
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
        if (stream_flags) *stream_flags = 0;
        if (!type) return E_POINTER;
        return SetCurrentMediaType(index, nullptr, type);
    }
    HRESULT WINAPI AddTransformForStream(DWORD index, tt::IUnknown *transform) override
    {
        if (!transform) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!stream_of(index)) return MF_E_INVALIDSTREAMNUMBER;
        return S_OK;
    }
    HRESULT WINAPI RemoveAllTransformsForStream(DWORD index) override
    {
        tt::ScopedLock l(lock_);
        if (!stream_of(index)) return MF_E_INVALIDSTREAMNUMBER;
        return S_OK;
    }
    HRESULT WINAPI GetTransformForStream(DWORD index, DWORD transform_index, GUID *category, IMFTransform_ **transform) override
    {
        if (!transform || !tt_mem_writable(transform, sizeof(*transform))) return E_POINTER;
        *transform = nullptr;
        if (category) {
            if (!tt_mem_writable(category, sizeof(*category))) return E_POINTER;
            memset(category, 0, sizeof(*category));
        }
        tt_mf_ifaces::ComRef<IMFTransform_> *ref = nullptr;
        bool is_video = false, is_vp = false;
        {
            tt::ScopedLock l(lock_);
            StreamInfo *s = stream_of(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            if (transform_index == 0 && s->dec_mft) {
                ref = s->dec_mft;
                ref->grab();
                is_video = s->video;
            } else if (transform_index == 1 && s->dec_mft && s->vp_mft) {
                ref = s->vp_mft;
                ref->grab();
                is_video = s->video;
                is_vp = true;
            } else {
                return MF_E_INVALIDINDEX;
            }
        }
        if (category) *category = is_vp ? MFT_CATEGORY_VIDEO_PROCESSOR
                                        : (is_video ? MFT_CATEGORY_VIDEO_DECODER : MFT_CATEGORY_AUDIO_DECODER);
        ref->ptr->AddRef();
        *transform = ref->ptr;
        ref->drop();
        return S_OK;
    }
};

} // namespace

extern long tt_com_apartment(void); /* src/misc.cpp */
static WINAPI HRESULT tt_MFCreateSourceReaderFromMediaSource(tt::IUnknown *source, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    if (!source || !out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (!tt_mf_started() && tt_com_apartment() < 0) return (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    *out = nullptr;
    if (!tt_mem_readable(source, sizeof(void *)) || !tt_mem_readable(*(void *const *)source, 3 * sizeof(void *)))
        return E_INVALIDARG;
    char *url = nullptr;
    IMFByteStream_ *bs = nullptr;
    if (!tt_mf_source_origin(source, &url, &bs)) {
        IMFMediaSource_ *ms = nullptr;
        HRESULT hr = source->QueryInterface(IID_IMFMediaSource, (void **)&ms);
        if (hr < 0 || !ms) return E_INVALIDARG;
        GenericSourceReader *r = new (std::nothrow) GenericSourceReader();
        if (!r) { ms->Release(); return E_OUTOFMEMORY; }
        hr = r->init(ms, attrs);
        ms->Release();
        if (hr < 0) { r->Release(); return hr; }
        *out = static_cast<IMFSourceReader_ *>(r);
        return S_OK;
    }
    HRESULT hr = create_reader(url ? url : "", bs, attrs, out);
    free(url);
    if (bs) bs->Release();
    return hr;
}

TT_EXPORTS("mfreadwrite", mfreadwrite,
    TT_X(MFCreateSourceReaderFromURL), TT_X(MFCreateSourceReaderFromByteStream), TT_X(MFCreateSourceReaderFromMediaSource))
