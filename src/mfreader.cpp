/*
 * Media Foundation source reader (mfreadwrite.dll) on FFmpeg: MFCreateSourceReaderFromURL and
 * MFCreateSourceReaderFromByteStream open the container with libavformat; each audio and video
 * stream is a reader stream with its native (compressed) media type. Reading the native type returns
 * the packets; an uncompressed current type (RGB32/ARGB32/RGB24/NV12/YUY2/I420/IYUV/YV12 video,
 * PCM/float audio, optionally another size, rate or channel count) is decoded with libavcodec and
 * converted with libswscale/libswresample. Seeking, duration, stream selection, draining, flushing
 * and the asynchronous mode (MF_SOURCE_READER_ASYNC_CALLBACK) are supported.
 *
 * FFmpeg is opened at run time with the sonames of the headers Titania was built with; without it
 * (or in a build without the headers) creating a reader fails with MF_E_UNSUPPORTED_BYTESTREAM_TYPE.
 */
#include "mf.h"
#include <dlfcn.h>
#include <pthread.h>
#include <deque>
#include <string>
#include <vector>

constexpr DWORD FIRST_VIDEO = 0xFFFFFFFC, FIRST_AUDIO = 0xFFFFFFFD, ALL_STREAMS = 0xFFFFFFFE, MEDIASOURCE = 0xFFFFFFFF;
enum : DWORD { RF_ERROR = 1, RF_ENDOFSTREAM = 2, RF_CURRENTMEDIATYPECHANGED = 0x20 };
constexpr HRESULT MF_E_UNSUPPORTED_SERVICE = (HRESULT)0xC00D36BA;

static bool guid_eq(const GUID &a, const GUID &b) { return !memcmp(&a, &b, sizeof a); }

#ifdef TT_HAVE_FFMPEG
extern "C" {
#include <libavformat/avformat.h>
#include <libavcodec/avcodec.h>
#include <libswscale/swscale.h>
#include <libswresample/swresample.h>
#include <libavutil/imgutils.h>
#include <libavutil/channel_layout.h>
}

namespace {

#define STR_(x) #x
#define STR(x) STR_(x)
/* the FFmpeg functions used, loaded from the libraries of the headers' major versions */
#define AV_FUNCS(X) \
    X(avf, avformat_open_input) X(avf, avformat_find_stream_info) X(avf, avformat_close_input) X(avf, av_read_frame) \
    X(avf, av_seek_frame) X(avf, avformat_alloc_context) X(avf, avio_alloc_context) X(avf, avio_context_free) \
    X(avc, avcodec_find_decoder) X(avc, avcodec_alloc_context3) X(avc, avcodec_parameters_to_context) X(avc, avcodec_open2) \
    X(avc, avcodec_send_packet) X(avc, avcodec_receive_frame) X(avc, avcodec_free_context) X(avc, avcodec_flush_buffers) \
    X(avc, av_packet_alloc) X(avc, av_packet_free) X(avc, av_packet_unref) X(avc, av_packet_ref) \
    X(avu, av_log_set_level) X(avu, av_frame_alloc) X(avu, av_frame_free) X(avu, av_frame_unref) X(avu, av_malloc) X(avu, av_free) \
    X(avu, av_channel_layout_default) X(avu, av_channel_layout_uninit) X(avu, av_channel_layout_copy) \
    X(avu, av_image_get_buffer_size) X(avu, av_image_fill_arrays) X(avu, av_image_fill_linesizes) X(avu, av_get_bytes_per_sample) \
    X(sws, sws_getContext) X(sws, sws_scale) X(sws, sws_freeContext) \
    X(swr, swr_alloc_set_opts2) X(swr, swr_init) X(swr, swr_convert) X(swr, swr_free) X(swr, swr_get_out_samples)
struct Av {
#define DECL(lib, fn) decltype(&::fn) fn;
    AV_FUNCS(DECL)
#undef DECL
    bool ok;
};
Av av;
pthread_once_t av_once = PTHREAD_ONCE_INIT;
void av_load()
{
    void *avu = dlopen("libavutil.so." STR(LIBAVUTIL_VERSION_MAJOR), RTLD_NOW | RTLD_LOCAL);
    void *avc = dlopen("libavcodec.so." STR(LIBAVCODEC_VERSION_MAJOR), RTLD_NOW | RTLD_LOCAL);
    void *avf = dlopen("libavformat.so." STR(LIBAVFORMAT_VERSION_MAJOR), RTLD_NOW | RTLD_LOCAL);
    void *sws = dlopen("libswscale.so." STR(LIBSWSCALE_VERSION_MAJOR), RTLD_NOW | RTLD_LOCAL);
    void *swr = dlopen("libswresample.so." STR(LIBSWRESAMPLE_VERSION_MAJOR), RTLD_NOW | RTLD_LOCAL);
    if (!avu || !avc || !avf || !sws || !swr) { TT_TRACE("mfreadwrite: FFmpeg libraries not found\n"); return; }
    bool all = true;
#define LOAD(lib, fn) av.fn = (decltype(av.fn))dlsym(lib, #fn); if (!av.fn) { TT_TRACE("mfreadwrite: no %s\n", #fn); all = false; }
    AV_FUNCS(LOAD)
#undef LOAD
    if (all && !tt_debug) av.av_log_set_level(AV_LOG_ERROR);   /* FFmpeg warnings are not the app's output */
    av.ok = all;
}

/* ---- codecs <-> media types ---- */
GUID fourcc_type(uint32_t fcc) { GUID g = MFVideoFormat_H264; g.d1 = fcc; return g; }
GUID video_subtype(AVCodecID id, uint32_t tag)
{
    switch (id) {
    case AV_CODEC_ID_H264: return MFVideoFormat_H264;
    case AV_CODEC_ID_HEVC: return MFVideoFormat_HEVC;
    case AV_CODEC_ID_MPEG4: return MFVideoFormat_MP4V;
    case AV_CODEC_ID_VP8: return MFVideoFormat_VP80;
    case AV_CODEC_ID_VP9: return MFVideoFormat_VP90;
    case AV_CODEC_ID_AV1: return MFVideoFormat_AV1;
    case AV_CODEC_ID_WMV3: return MFVideoFormat_WMV3;
    case AV_CODEC_ID_MPEG2VIDEO: case AV_CODEC_ID_MPEG1VIDEO: return MFVideoFormat_MPEG2;
    case AV_CODEC_ID_MJPEG: return MFVideoFormat_MJPG;
    default: return fourcc_type(tag ? tag : 0x3f3f3f3f /* '????' */);
    }
}
GUID audio_subtype(AVCodecID id, int *bits)
{
    *bits = 0;
    switch (id) {
    case AV_CODEC_ID_AAC: return MFAudioFormat_AAC;
    case AV_CODEC_ID_MP3: case AV_CODEC_ID_MP2: return MFAudioFormat_MP3;
    case AV_CODEC_ID_FLAC: return MFAudioFormat_FLAC;
    case AV_CODEC_ID_OPUS: return MFAudioFormat_Opus;
    case AV_CODEC_ID_VORBIS: return MFAudioFormat_Vorbis;
    case AV_CODEC_ID_WMAV2: case AV_CODEC_ID_WMAV1: return MFAudioFormat_WMAudioV8;
    case AV_CODEC_ID_PCM_S16LE: *bits = 16; return MFAudioFormat_PCM;
    case AV_CODEC_ID_PCM_U8: *bits = 8; return MFAudioFormat_PCM;
    case AV_CODEC_ID_PCM_S24LE: *bits = 24; return MFAudioFormat_PCM;
    case AV_CODEC_ID_PCM_S32LE: *bits = 32; return MFAudioFormat_PCM;
    case AV_CODEC_ID_PCM_F32LE: *bits = 32; return MFAudioFormat_Float;
    default: { GUID g = MFAudioFormat_PCM; g.d1 = 0xFFFF; return g; }
    }
}
/* the FFmpeg pixel format of an uncompressed video subtype (AV_PIX_FMT_NONE: not one) */
AVPixelFormat pixel_format(const GUID &sub, bool *swap_uv)
{
    *swap_uv = false;
    if (guid_eq(sub, MFVideoFormat_RGB32)) return AV_PIX_FMT_BGR0;
    if (guid_eq(sub, MFVideoFormat_ARGB32)) return AV_PIX_FMT_BGRA;
    if (guid_eq(sub, MFVideoFormat_RGB24)) return AV_PIX_FMT_BGR24;
    if (guid_eq(sub, MFVideoFormat_NV12)) return AV_PIX_FMT_NV12;
    if (guid_eq(sub, MFVideoFormat_YUY2)) return AV_PIX_FMT_YUYV422;
    if (guid_eq(sub, MFVideoFormat_I420) || guid_eq(sub, MFVideoFormat_IYUV)) return AV_PIX_FMT_YUV420P;
    if (guid_eq(sub, MFVideoFormat_YV12)) { *swap_uv = true; return AV_PIX_FMT_YUV420P; }
    return AV_PIX_FMT_NONE;
}

struct Stream {
    int av_index;
    AVStream *st;
    bool video, selected;
    IMFMediaType_ *native = nullptr, *current = nullptr;
    bool decode = false;                 /* current type is uncompressed */
    AVCodecContext *dec = nullptr;
    SwsContext *sws = nullptr;
    SwrContext *swr = nullptr;
    /* output format */
    AVPixelFormat pix = AV_PIX_FMT_NONE; bool swap_uv = false; int out_w = 0, out_h = 0;
    AVSampleFormat sfmt = AV_SAMPLE_FMT_NONE; int out_rate = 0, out_channels = 0;
    std::deque<AVPacket *> packets;      /* demuxed, not yet consumed */
    bool demux_eof = false, flushed = false, eos = false, type_changed = false;
    int64_t next_pts = AV_NOPTS_VALUE;   /* audio: for frames without a timestamp */
};

}   /* namespace */

namespace {
struct ReadRequest { DWORD stream, flags; };

class SourceReader final : public tt::Com<SourceReader, IMFSourceReader_> {
    pthread_mutex_t lock_ = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    AVFormatContext *fmt_ = nullptr;
    AVIOContext *io_ = nullptr;
    IMFByteStream_ *bytes_ = nullptr;
    std::vector<Stream> streams_;
    IMFSourceReaderCallback_ *callback_ = nullptr;   /* asynchronous mode */
    std::deque<ReadRequest> requests_;
    bool worker_ = false;

    static int io_read(void *opaque, uint8_t *buf, int n)
    {
        ULONG got = 0;
        HRESULT hr = ((IMFByteStream_ *)opaque)->Read(buf, (ULONG)n, &got);
        if (hr < 0) return AVERROR(EIO);
        return got ? (int)got : AVERROR_EOF;
    }
    static int64_t io_seek(void *opaque, int64_t off, int whence)
    {
        IMFByteStream_ *b = (IMFByteStream_ *)opaque;
        QWORD len = 0, pos = 0;
        if (whence & AVSEEK_SIZE) return b->GetLength(&len) >= 0 ? (int64_t)len : -1;
        whence &= ~AVSEEK_FORCE;
        if (whence == SEEK_CUR) { b->GetCurrentPosition(&pos); off += (int64_t)pos; }
        else if (whence == SEEK_END) { if (b->GetLength(&len) < 0) return -1; off += (int64_t)len; }
        if (off < 0 || b->SetCurrentPosition((QWORD)off) < 0) return -1;
        return off;
    }

    Stream *stream(DWORD i)
    {
        if (i == FIRST_VIDEO || i == FIRST_AUDIO) {
            for (auto &s : streams_) if (s.video == (i == FIRST_VIDEO)) return &s;
            return nullptr;
        }
        return i < streams_.size() ? &streams_[i] : nullptr;
    }
    DWORD index_of(const Stream *s) { return (DWORD)(s - streams_.data()); }

    void free_codec(Stream &s)
    {
        if (s.dec) av.avcodec_free_context(&s.dec);
        if (s.sws) { av.sws_freeContext(s.sws); s.sws = nullptr; }
        if (s.swr) av.swr_free(&s.swr);
    }
    void clear_packets(Stream &s) { for (AVPacket *p : s.packets) av.av_packet_free(&p); s.packets.clear(); }

    /* reads one packet from the container into its stream's queue; false at the end */
    bool demux()
    {
        AVPacket *p = av.av_packet_alloc();
        int r = av.av_read_frame(fmt_, p);
        if (r < 0) {
            av.av_packet_free(&p);
            for (auto &s : streams_) s.demux_eof = true;
            return false;
        }
        for (auto &s : streams_)
            if (s.av_index == p->stream_index && s.selected) { s.packets.push_back(p); return true; }
        av.av_packet_free(&p);
        return true;
    }
    LONGLONG to_100ns(const Stream &s, int64_t t)
    {
        if (t == AV_NOPTS_VALUE) return 0;
        return (LONGLONG)(t * (double)s.st->time_base.num * 1e7 / s.st->time_base.den);
    }

    HRESULT sample_from_bytes(const uint8_t *data, size_t n, LONGLONG ts, LONGLONG dur, IMFSample_ **out)
    {
        IMFMediaBuffer_ *b;
        tt_mf_create_memory_buffer((DWORD)n, &b);
        BYTE *p;
        b->Lock(&p, nullptr, nullptr);
        if (n) memcpy(p, data, n);
        b->Unlock();
        b->SetCurrentLength((DWORD)n);
        IMFSample_ *smp;
        tt_mf_create_sample(&smp);
        smp->AddBuffer(b);
        b->Release();
        smp->SetSampleTime(ts);
        if (dur > 0) smp->SetSampleDuration(dur);
        *out = smp;
        return S_OK;
    }
    /* the decoded frame in the current output format */
    HRESULT convert_video(Stream &s, AVFrame *f, IMFSample_ **out)
    {
        int w = s.out_w ? s.out_w : f->width, h = s.out_h ? s.out_h : f->height;
        s.sws = s.sws ? s.sws : av.sws_getContext(f->width, f->height, (AVPixelFormat)f->format, w, h, s.pix, SWS_BILINEAR, nullptr, nullptr, nullptr);
        if (!s.sws) return E_FAIL;
        int size = av.av_image_get_buffer_size(s.pix, w, h, 1);
        IMFMediaBuffer_ *b;
        tt_mf_create_memory_buffer((DWORD)size, &b);
        BYTE *p;
        b->Lock(&p, nullptr, nullptr);
        uint8_t *planes[4]; int lines[4];
        av.av_image_fill_arrays(planes, lines, p, s.pix, w, h, 1);
        if (s.swap_uv) { uint8_t *t = planes[1]; planes[1] = planes[2]; planes[2] = t; }
        av.sws_scale(s.sws, f->data, f->linesize, 0, f->height, planes, lines);
        b->Unlock();
        b->SetCurrentLength((DWORD)size);
        IMFSample_ *smp;
        tt_mf_create_sample(&smp);
        smp->AddBuffer(b);
        b->Release();
        int64_t pts = f->best_effort_timestamp != AV_NOPTS_VALUE ? f->best_effort_timestamp : f->pts;
        smp->SetSampleTime(to_100ns(s, pts));
        if (f->duration > 0) smp->SetSampleDuration(to_100ns(s, f->duration));
        else if (s.st->avg_frame_rate.num) smp->SetSampleDuration((LONGLONG)(1e7 * s.st->avg_frame_rate.den / s.st->avg_frame_rate.num));
        smp->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        *out = smp;
        return S_OK;
    }
    HRESULT convert_audio(Stream &s, AVFrame *f, IMFSample_ **out)
    {
        if (!s.swr) {
            AVChannelLayout out_layout;
            av.av_channel_layout_default(&out_layout, s.out_channels);
            int r = av.swr_alloc_set_opts2(&s.swr, &out_layout, s.sfmt, s.out_rate, &f->ch_layout, (AVSampleFormat)f->format, f->sample_rate, 0, nullptr);
            av.av_channel_layout_uninit(&out_layout);
            if (r < 0 || av.swr_init(s.swr) < 0) return E_FAIL;
        }
        int bps = av.av_get_bytes_per_sample(s.sfmt) * s.out_channels;
        int max = av.swr_get_out_samples(s.swr, f->nb_samples) + 32;
        std::vector<uint8_t> tmp((size_t)max * bps);
        uint8_t *outp = tmp.data();
        int got = av.swr_convert(s.swr, &outp, max, (const uint8_t **)f->extended_data, f->nb_samples);
        if (got < 0) return E_FAIL;
        int64_t pts = f->best_effort_timestamp != AV_NOPTS_VALUE ? f->best_effort_timestamp : f->pts;
        LONGLONG ts = pts != AV_NOPTS_VALUE ? to_100ns(s, pts) : s.next_pts != AV_NOPTS_VALUE ? s.next_pts : 0;
        LONGLONG dur = (LONGLONG)((double)got * 1e7 / s.out_rate);
        s.next_pts = ts + dur;
        return sample_from_bytes(tmp.data(), (size_t)got * bps, ts, dur, out);
    }

    /* the next sample of a stream: S_OK with *out, S_FALSE at its end */
    HRESULT next_sample(Stream &s, IMFSample_ **out)
    {
        *out = nullptr;
        if (s.eos) return S_FALSE;
        if (!s.decode) {   /* the native type: packets as they are */
            while (s.packets.empty() && !s.demux_eof) demux();
            if (s.packets.empty()) { s.eos = true; return S_FALSE; }
            AVPacket *p = s.packets.front(); s.packets.pop_front();
            LONGLONG ts = to_100ns(s, p->pts != AV_NOPTS_VALUE ? p->pts : p->dts);
            HRESULT hr = sample_from_bytes(p->data, (size_t)p->size, ts, to_100ns(s, p->duration), out);
            if (p->flags & AV_PKT_FLAG_KEY) (*out)->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
            av.av_packet_free(&p);
            return hr;
        }
        AVFrame *f = av.av_frame_alloc();
        for (;;) {
            int r = av.avcodec_receive_frame(s.dec, f);
            if (r == 0) {
                HRESULT hr = s.video ? convert_video(s, f, out) : convert_audio(s, f, out);
                av.av_frame_free(&f);
                return hr;
            }
            if (r == AVERROR_EOF) { av.av_frame_free(&f); s.eos = true; return S_FALSE; }
            if (r != AVERROR(EAGAIN)) { av.av_frame_free(&f); return E_FAIL; }
            /* the decoder wants input */
            while (s.packets.empty() && !s.demux_eof) demux();
            if (!s.packets.empty()) {
                AVPacket *p = s.packets.front(); s.packets.pop_front();
                av.avcodec_send_packet(s.dec, p);
                av.av_packet_free(&p);
            } else if (!s.flushed) { av.avcodec_send_packet(s.dec, nullptr); s.flushed = true; }
            else { av.av_frame_free(&f); s.eos = true; return S_FALSE; }
        }
    }

    HRESULT read_locked(DWORD index, DWORD flags, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample)
    {
        *actual = index; *sflags = 0; *ts = 0; *sample = nullptr;
        Stream *s = nullptr;
        if (index == ALL_STREAMS) {   /* MF_SOURCE_READER_ANY_STREAM: the stream with data first, else the next to read */
            for (auto &x : streams_) if (x.selected && !x.eos && !x.packets.empty()) { s = &x; break; }
            if (!s) for (auto &x : streams_) if (x.selected && !x.eos) { s = &x; break; }
            if (!s) { *sflags = RF_ENDOFSTREAM; *actual = 0; return S_OK; }
        } else {
            s = stream(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            if (!s->selected) return MF_E_INVALIDREQUEST;
        }
        *actual = index_of(s);
        if (flags & 1 /* MF_SOURCE_READER_CONTROLF_DRAIN */) {
            if (s->decode && s->dec && !s->flushed) { av.avcodec_send_packet(s->dec, nullptr); s->flushed = true; }
        }
        if (s->type_changed) { *sflags |= RF_CURRENTMEDIATYPECHANGED; s->type_changed = false; }
        HRESULT hr = next_sample(*s, sample);
        if (hr < 0) { *sflags |= RF_ERROR; return hr; }
        if (hr == S_FALSE) { *sflags |= RF_ENDOFSTREAM; return S_OK; }
        (*sample)->GetSampleTime(ts);
        return S_OK;
    }

    static void worker(void *p)
    {
        SourceReader *r = (SourceReader *)p;
        for (;;) {
            ReadRequest q;
            {
                tt::ScopedLock l(r->lock_);
                if (r->requests_.empty()) { r->worker_ = false; break; }
                q = r->requests_.front();
                r->requests_.pop_front();
            }
            DWORD actual, flags; LONGLONG ts; IMFSample_ *s;
            HRESULT hr;
            { tt::ScopedLock l(r->lock_); hr = r->read_locked(q.stream, q.flags, &actual, &flags, &ts, &s); }
            r->callback_->OnReadSample(hr, actual, flags, ts, s);
            if (s) s->Release();
        }
        r->Release();
    }

public:
    ~SourceReader()
    {
        for (auto &s : streams_) { clear_packets(s); free_codec(s); if (s.native) s.native->Release(); if (s.current) s.current->Release(); }
        if (fmt_) av.avformat_close_input(&fmt_);
        if (io_) { av.av_free(io_->buffer); av.avio_context_free(&io_); }
        if (bytes_) bytes_->Release();
        if (callback_) callback_->Release();
    }
    HRESULT open(const std::string &url, IMFByteStream_ *bs, IMFAttributes_ *attrs)
    {
        if (attrs) attrs->GetUnknown(MF_SOURCE_READER_ASYNC_CALLBACK, IID_IMFSourceReaderCallback, (void **)&callback_);
        fmt_ = av.avformat_alloc_context();
        if (bs) {
            bytes_ = bs; bs->AddRef();
            unsigned char *buf = (unsigned char *)av.av_malloc(65536);
            io_ = av.avio_alloc_context(buf, 65536, 0, bs, io_read, nullptr, io_seek);
            fmt_->pb = io_;
        }
        int r = av.avformat_open_input(&fmt_, bs ? nullptr : url.c_str(), nullptr, nullptr);
        if (r < 0) { fmt_ = nullptr; return r == AVERROR(ENOENT) ? (HRESULT)0x80070002 : MF_E_UNSUPPORTED_BYTESTREAM_TYPE; }
        if (av.avformat_find_stream_info(fmt_, nullptr) < 0) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
        for (unsigned i = 0; i < fmt_->nb_streams; i++) {
            AVStream *st = fmt_->streams[i];
            AVCodecParameters *cp = st->codecpar;
            if (cp->codec_type != AVMEDIA_TYPE_VIDEO && cp->codec_type != AVMEDIA_TYPE_AUDIO) continue;
            if (st->disposition & AV_DISPOSITION_ATTACHED_PIC) continue;
            Stream s;
            s.av_index = (int)i; s.st = st; s.video = cp->codec_type == AVMEDIA_TYPE_VIDEO; s.selected = true;
            tt_mf_create_media_type(&s.native);
            IMFMediaType_ *t = s.native;
            if (s.video) {
                t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                t->SetGUID(MF_MT_SUBTYPE, video_subtype(cp->codec_id, cp->codec_tag));
                t->SetUINT64(MF_MT_FRAME_SIZE, (ULONGLONG)cp->width << 32 | (UINT)cp->height);
                AVRational fr = st->avg_frame_rate.num ? st->avg_frame_rate : st->r_frame_rate;
                if (fr.num && fr.den) t->SetUINT64(MF_MT_FRAME_RATE, (ULONGLONG)fr.num << 32 | (UINT)fr.den);
                AVRational par = cp->sample_aspect_ratio.num ? cp->sample_aspect_ratio : AVRational{ 1, 1 };
                t->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, (ULONGLONG)par.num << 32 | (UINT)par.den);
                t->SetUINT32(MF_MT_INTERLACE_MODE, 2 /* MFVideoInterlace_Progressive */);
            } else {
                int bits;
                GUID sub = audio_subtype(cp->codec_id, &bits);
                t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
                t->SetGUID(MF_MT_SUBTYPE, sub);
                t->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, (UINT)cp->ch_layout.nb_channels);
                t->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, (UINT)cp->sample_rate);
                if (bits) {
                    t->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, (UINT)bits);
                    t->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, (UINT)(bits / 8 * cp->ch_layout.nb_channels));
                    t->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, (UINT)(bits / 8 * cp->ch_layout.nb_channels * cp->sample_rate));
                    t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                }
                if (cp->extradata_size) t->SetBlob(MF_MT_USER_DATA, cp->extradata, (UINT)cp->extradata_size);
            }
            if (cp->bit_rate) t->SetUINT32(MF_MT_AVG_BITRATE, (UINT)cp->bit_rate);
            s.native->AddRef();
            s.current = s.native;
            streams_.push_back(s);
        }
        if (streams_.empty()) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
        return S_OK;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFSourceReader }); }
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
        tt::ScopedLock l(lock_);
        Stream *s = stream(index);
        if (!s) return MF_E_INVALIDSTREAMNUMBER;
        GUID major, sub, nmajor, nsub;
        if (type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || type->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return MF_E_INVALIDMEDIATYPE;
        s->native->GetGUID(MF_MT_MAJOR_TYPE, &nmajor);
        s->native->GetGUID(MF_MT_SUBTYPE, &nsub);
        if (!guid_eq(major, nmajor)) return MF_E_INVALIDMEDIATYPE;
        IMFMediaType_ *t;
        tt_mf_create_media_type(&t);
        type->CopyAllItems(t);
        bool decode;
        AVPixelFormat pix = AV_PIX_FMT_NONE; bool swap = false;
        AVSampleFormat sfmt = AV_SAMPLE_FMT_NONE;
        UINT w = 0, h = 0, rate = 0, ch = 0;
        AVCodecParameters *cp = s->st->codecpar;
        if (guid_eq(sub, nsub)) decode = false;   /* the native type */
        else if (s->video) {
            pix = pixel_format(sub, &swap);
            if (pix == AV_PIX_FMT_NONE) { t->Release(); return MF_E_INVALIDMEDIATYPE; }
            ULONGLONG fs = 0;
            if (t->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0 && fs) { w = (UINT)(fs >> 32); h = (UINT)fs; }
            else { w = (UINT)cp->width; h = (UINT)cp->height; t->SetUINT64(MF_MT_FRAME_SIZE, (ULONGLONG)w << 32 | h); }
            ULONGLONG v;
            if (t->GetUINT64(MF_MT_FRAME_RATE, &v) < 0 && s->native->GetUINT64(MF_MT_FRAME_RATE, &v) >= 0) t->SetUINT64(MF_MT_FRAME_RATE, v);
            if (t->GetUINT64(MF_MT_PIXEL_ASPECT_RATIO, &v) < 0) t->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, (ULONGLONG)1 << 32 | 1);
            UINT size = (UINT)av.av_image_get_buffer_size(pix, (int)w, (int)h, 1);
            int lines[4]; av.av_image_fill_linesizes(lines, pix, (int)w);
            t->SetUINT32(MF_MT_DEFAULT_STRIDE, (UINT)lines[0]);
            t->SetUINT32(MF_MT_SAMPLE_SIZE, size);
            t->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
            t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
            t->SetUINT32(MF_MT_INTERLACE_MODE, 2);
            decode = true;
        } else {
            UINT bits = 0;
            bool fl = guid_eq(sub, MFAudioFormat_Float);
            if (!fl && !guid_eq(sub, MFAudioFormat_PCM)) { t->Release(); return MF_E_INVALIDMEDIATYPE; }
            if (t->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bits) < 0) bits = fl ? 32 : 16;
            sfmt = fl ? (bits == 64 ? AV_SAMPLE_FMT_DBL : AV_SAMPLE_FMT_FLT) : bits == 8 ? AV_SAMPLE_FMT_U8 : bits == 32 ? AV_SAMPLE_FMT_S32 : bits == 16 ? AV_SAMPLE_FMT_S16 : AV_SAMPLE_FMT_NONE;
            if (sfmt == AV_SAMPLE_FMT_NONE) { t->Release(); return MF_E_INVALIDMEDIATYPE; }
            if (t->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) < 0 || !ch) ch = (UINT)cp->ch_layout.nb_channels;
            if (t->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) < 0 || !rate) rate = (UINT)cp->sample_rate;
            t->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
            t->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
            t->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
            t->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, bits / 8 * ch);
            t->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, bits / 8 * ch * rate);
            t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
            decode = true;
        }
        if (decode && !s->dec) {   /* a decoder for this stream */
            const AVCodec *codec = av.avcodec_find_decoder(cp->codec_id);
            AVCodecContext *dc = codec ? av.avcodec_alloc_context3(codec) : nullptr;
            if (!dc || av.avcodec_parameters_to_context(dc, cp) < 0 || av.avcodec_open2(dc, codec, nullptr) < 0) {
                if (dc) av.avcodec_free_context(&dc);
                t->Release();
                return MF_E_TOPO_CODEC_NOT_FOUND;
            }
            s->dec = dc;
        }
        if (s->sws) { av.sws_freeContext(s->sws); s->sws = nullptr; }
        if (s->swr) av.swr_free(&s->swr);
        s->decode = decode; s->pix = pix; s->swap_uv = swap; s->out_w = (int)w; s->out_h = (int)h;
        s->sfmt = sfmt; s->out_rate = (int)rate; s->out_channels = (int)ch;
        s->current->Release();
        s->current = t;
        return S_OK;
    }
    HRESULT WINAPI SetCurrentPosition(const GUID &format, const PROPVARIANT &pos) override
    {
        static const GUID null = {};
        if (!guid_eq(format, null)) return MF_E_UNSUPPORTED_TIME_FORMAT_();
        if (pos.vt != VT_I8) return MF_E_INVALIDTYPE;
        tt::ScopedLock l(lock_);
        if (!requests_.empty()) return MF_E_INVALIDREQUEST;   /* reads pending (asynchronous mode) */
        int64_t t = pos.hVal / 10;   /* 100 ns -> AV_TIME_BASE (us) */
        if (av.av_seek_frame(fmt_, -1, t, AVSEEK_FLAG_BACKWARD) < 0) return E_FAIL;
        for (auto &s : streams_) {
            clear_packets(s);
            if (s.dec) av.avcodec_flush_buffers(s.dec);
            if (s.swr) av.swr_free(&s.swr);
            s.demux_eof = s.flushed = s.eos = false;
            s.next_pts = AV_NOPTS_VALUE;
        }
        return S_OK;
    }
    static HRESULT MF_E_UNSUPPORTED_TIME_FORMAT_() { return (HRESULT)0xC00D36C5; }
    HRESULT WINAPI ReadSample(DWORD index, DWORD flags, DWORD *actual, DWORD *sflags, LONGLONG *ts, IMFSample_ **sample) override
    {
        if (callback_) {   /* asynchronous: the answer comes through OnReadSample */
            if (actual || sflags || ts || sample) return MF_E_INVALIDREQUEST;
            tt::ScopedLock l(lock_);
            if (index != ALL_STREAMS && !stream(index)) return MF_E_INVALIDSTREAMNUMBER;
            requests_.push_back({ index, flags });
            if (!worker_) { worker_ = true; AddRef(); tt_mf_queue_work(worker, this); }
            return S_OK;
        }
        if (!sflags || !sample) return E_POINTER;
        DWORD a; LONGLONG t;
        tt::ScopedLock l(lock_);
        HRESULT hr = read_locked(index, flags, &a, sflags, &t, sample);
        if (actual) *actual = a;
        if (ts) *ts = t;
        return hr;
    }
    HRESULT WINAPI Flush(DWORD index) override
    {
        tt::ScopedLock l(lock_);
        auto flush = [&](Stream &s) { clear_packets(s); if (s.dec) av.avcodec_flush_buffers(s.dec); s.flushed = false; };
        if (index == ALL_STREAMS) for (auto &s : streams_) flush(s);
        else { Stream *s = stream(index); if (!s) return MF_E_INVALIDSTREAMNUMBER; flush(*s); }
        if (callback_) { requests_.clear(); l.unlock(); callback_->OnFlush(index); }
        return S_OK;
    }
    HRESULT WINAPI GetServiceForStream(DWORD, const GUID &, const GUID &, void **out) override { if (out) *out = nullptr; return MF_E_UNSUPPORTED_SERVICE; }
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
};
}   /* namespace */

static HRESULT create_reader(const std::string &url, IMFByteStream_ *bs, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    pthread_once(&av_once, av_load);
    if (!av.ok) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    SourceReader *r = new SourceReader;
    HRESULT hr = r->open(url, bs, attrs);
    if (hr < 0) { r->Release(); return hr; }
    *out = r;
    return S_OK;
}
#else
static HRESULT create_reader(const std::string &, IMFByteStream_ *, IMFAttributes_ *, IMFSourceReader_ **) { return MF_E_UNSUPPORTED_BYTESTREAM_TYPE; }
#endif

/* "file:///C:/dir/a.mp4", "C:\\dir\\a.mp4" or a network URL */
static std::string unix_url(const WCHAR *url)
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
    } else if (s.find("://") != std::string::npos) return s;   /* http(s), rtsp, ... */
    char *p = tt_win_to_unix(s.c_str());
    std::string r = p ? p : s;
    free(p);
    return r;
}

static WINAPI HRESULT tt_MFCreateSourceReaderFromURL(const WCHAR *url, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    if (!url || !out) return E_POINTER;
    *out = nullptr;
    if (!tt_mf_started()) return MF_E_PLATFORM_NOT_INITIALIZED;
    return create_reader(unix_url(url), nullptr, attrs, out);
}
static WINAPI HRESULT tt_MFCreateSourceReaderFromByteStream(IMFByteStream_ *bs, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    if (!bs || !out) return E_POINTER;
    *out = nullptr;
    if (!tt_mf_started()) return MF_E_PLATFORM_NOT_INITIALIZED;
    return create_reader("", bs, attrs, out);
}
static WINAPI HRESULT tt_MFCreateSourceReaderFromMediaSource(tt::IUnknown *source, IMFAttributes_ *attrs, IMFSourceReader_ **out)
{
    (void)attrs;
    if (!source || !out) return E_POINTER;
    *out = nullptr;
    return E_NOTIMPL;   /* Titania has no media sources yet: readers open URLs and byte streams */
}

TT_EXPORTS("mfreadwrite", mfreadwrite,
    TT_X(MFCreateSourceReaderFromURL), TT_X(MFCreateSourceReaderFromByteStream), TT_X(MFCreateSourceReaderFromMediaSource))
