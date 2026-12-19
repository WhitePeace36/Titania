/*
 * Media Foundation transforms on FFmpeg: the decoders Windows ships (H.264, HEVC, MPEG-4 part 2,
 * VP8/VP9, WMV, AAC, MP3/MPEG audio, Opus, WMA) and the converters (video processor / colour
 * converter, audio resampler), as synchronous IMFTransforms under Windows' CLSIDs, plus MFTEnum,
 * MFTEnumEx, MFTEnum2 and MFTGetInfo over these and the MFTs registered with MFTRegister (registry)
 * or MFTRegisterLocal (process).
 *
 * Every transform turns its input into AVFrames (libavcodec for compressed input, a wrapper for
 * uncompressed input) and converts them with libswscale/libswresample to any uncompressed output
 * type Titania produces (NV12, YV12, IYUV/I420, YUY2, RGB32, ARGB32, RGB24; float or PCM audio at
 * any rate and channel count), so the topology loader needs a single node per branch. A decoder
 * whose input type has no frame size (or whose stream changes size) reports
 * MF_E_TRANSFORM_STREAM_CHANGE like Windows' decoders. Callers may pass output samples or let the
 * transform allocate them (MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES).
 */
#include "mf_ffmpeg.h"
#include "mf_attr.h"
#include "mf_dxva_ifaces.h"
#include "com_server.h"
#include <deque>
#include <new>

using namespace tt_mfattr;

struct MFT_REGISTER_TYPE_INFO_ { GUID guidMajorType, guidSubtype; };
enum : DWORD { MFT_SET_TYPE_TEST_ONLY = 1, MFT_OUTPUT_DATA_BUFFER_INCOMPLETE = 0x1000000, MFT_OUTPUT_DATA_BUFFER_FORMAT_CHANGE = 0x100,
               MFT_MESSAGE_COMMAND_FLUSH = 0, MFT_MESSAGE_COMMAND_DRAIN = 1, MFT_MESSAGE_SET_D3D_MANAGER = 2 };

/* ================================================================== the builtin transforms */

namespace {
GUID audio_sub(DWORD tag) { GUID g = MFAudioFormat_PCM; g.d1 = tag; return g; }
const GUID MFAudioFormat_MPEG_ = audio_sub(0x50), MFAudioFormat_RAW_AAC1_ = audio_sub(0xff),
           MFAudioFormat_WMAudioV9_ = audio_sub(0x162), MFAudioFormat_WMAudio_Lossless_ = audio_sub(0x163),
           MFAudioFormat_ADTS_ = audio_sub(0x1600);
GUID video_sub(DWORD fcc) { GUID g = MFVideoFormat_H264; g.d1 = fcc; return g; }
const GUID MFVideoFormat_WMV1_ = video_sub(0x31564d57), MFVideoFormat_WMV2_ = video_sub(0x32564d57), MFVideoFormat_WVC1_ = video_sub(0x31435657),
           MFVideoFormat_H264_ES_ = { 0x3f40f4f0, 0x5622, 0x4ff8, { 0xb6, 0xd8, 0xa1, 0x7a, 0x58, 0x4b, 0xee, 0x5e } };

const GUID *const yuv_out[] = { &MFVideoFormat_NV12, &MFVideoFormat_YV12, &MFVideoFormat_IYUV, &MFVideoFormat_I420, &MFVideoFormat_YUY2, nullptr };
const GUID *const video_any[] = { &MFVideoFormat_NV12, &MFVideoFormat_YV12, &MFVideoFormat_IYUV, &MFVideoFormat_I420, &MFVideoFormat_YUY2,
                                  &MFVideoFormat_RGB32, &MFVideoFormat_ARGB32, &MFVideoFormat_RGB24, nullptr };
const GUID *const vp_out[] = { &MFVideoFormat_YUY2, &MFVideoFormat_IYUV, &MFVideoFormat_I420, &MFVideoFormat_NV12,
                               &MFVideoFormat_RGB24, &MFVideoFormat_ARGB32, &MFVideoFormat_RGB32, &MFVideoFormat_YV12, nullptr };
const GUID *const audio_out[] = { &MFAudioFormat_Float, &MFAudioFormat_PCM, nullptr };
const GUID *const h264_in[] = { &MFVideoFormat_H264, &MFVideoFormat_H264_ES_, nullptr };
const GUID *const hevc_in[] = { &MFVideoFormat_HEVC, nullptr };
const GUID *const mp4v_in[] = { &MFVideoFormat_MP4V, nullptr };
const GUID *const vpx_in[] = { &MFVideoFormat_VP80, &MFVideoFormat_VP90, nullptr };
const GUID *const wmv_in[] = { &MFVideoFormat_WMV1_, &MFVideoFormat_WMV2_, &MFVideoFormat_WMV3, &MFVideoFormat_WVC1_, nullptr };
const GUID *const mpeg2_in[] = { &MFVideoFormat_MPEG2, nullptr };
const GUID *const aac_in[] = { &MFAudioFormat_AAC, &MFAudioFormat_RAW_AAC1_, &MFAudioFormat_ADTS_, nullptr };
const GUID *const mp3_in[] = { &MFAudioFormat_MP3, &MFAudioFormat_MPEG_, nullptr };
const GUID *const opus_in[] = { &MFAudioFormat_Opus, nullptr };
const GUID *const wma_in[] = { &MFAudioFormat_WMAudioV8, &MFAudioFormat_WMAudioV9_, &MFAudioFormat_WMAudio_Lossless_, nullptr };
const GUID *const flac_in[] = { &MFAudioFormat_FLAC, nullptr };
const GUID *const audio_in[] = { &MFAudioFormat_Float, &MFAudioFormat_PCM, nullptr };
const GUID *const aec_types[] = { &MFAudioFormat_PCM, &MFAudioFormat_Float, nullptr };

struct MftInfo {
    const GUID *clsid; const char *name; const GUID *category; bool video, decoder;
    const GUID *const *in, *const *out;
    bool no_attrs, is_dmo;
};
const GUID MSFLACDecoder_ = { 0x6b0b3e6b, 0xa2c5, 0x4514, { 0x80, 0x55, 0xaf, 0xe8, 0xa9, 0x52, 0x42, 0xd9 } };
const GUID MSMPEG2Decoder_ = { 0x2d709e52, 0x123f, 0x49b5, { 0x9c, 0xbc, 0x9a, 0xf5, 0xcd, 0xe2, 0x8f, 0xb9 } };
const GUID CLSID_CWMAudioAEC_ = { 0x745057C7, 0xF353, 0x4F2D, { 0xA7, 0xEE, 0x58, 0x43, 0x44, 0x77, 0x73, 0x0E } };
const MftInfo builtin_mfts[] = {
    { &CLSID_MSH264DecoderMFT, "Microsoft H264 Video Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, h264_in, yuv_out, false, false },
    { &CLSID_MSH265DecoderMFT, "Microsoft H265 Video Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, hevc_in, yuv_out, false, false },
    { &CLSID_CMpeg4sDecMFT, "Mpeg4s Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, mp4v_in, yuv_out, false, false },
    { &CLSID_MSVPxDecoder, "Microsoft VPx Video Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, vpx_in, yuv_out, false, false },
    { &CLSID_CWMVDecMediaObject, "WMVideo Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, wmv_in, yuv_out, false, true },
    { &MSMPEG2Decoder_, "Microsoft MPEG Video Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, mpeg2_in, yuv_out, false, false },
    { &CLSID_MSAACDecMFT, "Microsoft AAC Audio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, aac_in, audio_out, false, false },
    { &CLSID_CMP3DecMediaObject, "MP3 Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, mp3_in, audio_out, true, true },
    { &CLSID_MSMPEGAudDecMFT, "Microsoft MPEG Audio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, mp3_in, audio_out, false, false },
    { &CLSID_MSOpusDecoder, "Microsoft Opus Audio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, opus_in, audio_out, false, false },
    { &CLSID_CWMADecMediaObject, "WMAudio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, wma_in, audio_out, true, true },
    { &MSFLACDecoder_, "Microsoft FLAC Audio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, flac_in, audio_out, false, false },
    { &CLSID_VideoProcessorMFT, "Microsoft Video Processor MFT", &MFT_CATEGORY_VIDEO_PROCESSOR, true, false, video_any, video_any, false, false },
    { &CLSID_CColorConvertDMO, "Color Converter MFT", &MFT_CATEGORY_VIDEO_EFFECT, true, false, video_any, video_any, true, true },
    { &CLSID_CResamplerMediaObject, "Resampler MFT", &MFT_CATEGORY_AUDIO_EFFECT, false, false, audio_in, audio_out, true, true },
    { &CLSID_CWMAudioAEC_, "AEC", &MFT_CATEGORY_AUDIO_EFFECT, false, false, aec_types, aec_types, true, true },
};
#ifdef TT_HAVE_FFMPEG
bool in_list(const GUID *const *l, const GUID &g) { for (; *l; l++) if (tt_guid_eq(**l, g)) return true; return false; }
#endif
}   /* namespace */

#ifdef TT_HAVE_FFMPEG
namespace tt_mft_dmo {
struct DMO_MEDIA_TYPE_ {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    tt::IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
};
static_assert(sizeof(DMO_MEDIA_TYPE_) == (TT_64 ? 88 : 72), "DMO_MEDIA_TYPE ABI size");

struct DMO_OUTPUT_DATA_BUFFER_ {
    IMediaBuffer_ *pBuffer;
    DWORD dwStatus;
    LONGLONG rtTimestamp;
    LONGLONG rtTimelength;
};
static_assert(sizeof(DMO_OUTPUT_DATA_BUFFER_) == (TT_64 ? 32 : 24), "DMO_OUTPUT_DATA_BUFFER ABI size");

struct IMediaObject_mft : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) = 0;
    virtual HRESULT WINAPI GetInputStreamInfo(DWORD idx, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetOutputStreamInfo(DWORD idx, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetInputType(DWORD idx, DWORD type_idx, DMO_MEDIA_TYPE_ *pmt) = 0;
    virtual HRESULT WINAPI GetOutputType(DWORD idx, DWORD type_idx, DMO_MEDIA_TYPE_ *pmt) = 0;
    virtual HRESULT WINAPI SetInputType(DWORD idx, const DMO_MEDIA_TYPE_ *pmt, DWORD flags) = 0;
    virtual HRESULT WINAPI SetOutputType(DWORD idx, const DMO_MEDIA_TYPE_ *pmt, DWORD flags) = 0;
    virtual HRESULT WINAPI GetInputCurrentType(DWORD idx, DMO_MEDIA_TYPE_ *pmt) = 0;
    virtual HRESULT WINAPI GetOutputCurrentType(DWORD idx, DMO_MEDIA_TYPE_ *pmt) = 0;
    virtual HRESULT WINAPI GetInputSizeInfo(DWORD idx, DWORD *size, DWORD *max_lookahead, DWORD *align) = 0;
    virtual HRESULT WINAPI GetOutputSizeInfo(DWORD idx, DWORD *size, DWORD *align) = 0;
    virtual HRESULT WINAPI GetInputMaxLatency(DWORD idx, LONGLONG *max_lat) = 0;
    virtual HRESULT WINAPI SetInputMaxLatency(DWORD idx, LONGLONG max_lat) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI Discontinuity(DWORD idx) = 0;
    virtual HRESULT WINAPI AllocateStreamingResources() = 0;
    virtual HRESULT WINAPI FreeStreamingResources() = 0;
    virtual HRESULT WINAPI GetInputStatus(DWORD idx, DWORD *flags) = 0;
    virtual HRESULT WINAPI ProcessInput(DWORD idx, IMediaBuffer_ *buf, DWORD flags, LONGLONG ts, LONGLONG dur) = 0;
    virtual HRESULT WINAPI ProcessOutput(DWORD flags, DWORD n, DMO_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) = 0;
    virtual HRESULT WINAPI Lock(LONG lock) = 0;
};
struct IPropertyBag_mft : tt::IUnknown {
    virtual HRESULT WINAPI Read(const WCHAR *name, void *var, tt::IUnknown *err_log) = 0;
    virtual HRESULT WINAPI Write(const WCHAR *name, void *var) = 0;
};
}   /* namespace tt_mft_dmo */

namespace {
using tt_mft_dmo::DMO_MEDIA_TYPE_;
using tt_mft_dmo::DMO_OUTPUT_DATA_BUFFER_;
using tt_mft_dmo::IMediaObject_mft;
using tt_mft_dmo::IPropertyBag_mft;
constexpr AVRational TB_100NS = { 1, 10000000 };

class Transform final : public tt::AggCom<Transform, IMFTransform_> {
    pthread_mutex_t lock_ = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    const MftInfo *info_;
    IMFAttributes_ *attrs_ = nullptr;
    IMFAttributes_ *out_stream_attrs_ = nullptr;
    IMFMediaType_ *in_ = nullptr, *out_ = nullptr;   /* out_ is complete */
    IMFMediaType_ *geometry_ = nullptr;              /* the input type, completed with what the stream showed */
    UINT32 in_sample_size_ = 0, out_sample_size_ = 0;
    TtAvOut conv_;
    AVCodecContext *dec_ = nullptr;
    AVFrame *frame_ = nullptr;                       /* persistent reusable frame */
    AVPacket *pkt_ = nullptr;                        /* persistent reusable input packet */
    bool has_pending_ = false;                       /* frame_ holds a decoded frame ready for ProcessOutput */
    IMFSample_ *raw_ = nullptr;                      /* converter: the input sample not yet converted */
    std::vector<uint8_t> fifo_;                      /* audio converted but not yet output */
    size_t fifo_head_ = 0;                           /* head offset into fifo_ (compacted at >= size / 2) */
    LONGLONG fifo_ts_ = 0;
    bool draining_ = false, discontinuity_ = false;

    size_t fifo_size() const { return fifo_.size() - fifo_head_; }
    AVFrame *ensure_frame() { if (!frame_ && tt_av_load()) frame_ = av.av_frame_alloc(); return frame_; }
    AVPacket *ensure_pkt() { if (!pkt_ && tt_av_load()) pkt_ = av.av_packet_alloc(); return pkt_; }
    bool compressed() const { return info_->decoder; }
    bool is_mp3dec() const { return tt_guid_eq(*info_->clsid, CLSID_CMP3DecMediaObject); }
    bool is_wmadec() const { return tt_guid_eq(*info_->clsid, CLSID_CWMADecMediaObject); }
    bool is_resampler() const { return tt_guid_eq(*info_->clsid, CLSID_CResamplerMediaObject); }
    bool is_videoproc() const { return tt_guid_eq(*info_->clsid, CLSID_VideoProcessorMFT); }
    bool has_propbag() const
    {
        return tt_guid_eq(*info_->clsid, CLSID_CWMADecMediaObject) ||
               tt_guid_eq(*info_->clsid, CLSID_CWMVDecMediaObject) ||
               tt_guid_eq(*info_->clsid, CLSID_CResamplerMediaObject);
    }
    void reset_stream()
    {
        if (has_pending_ && frame_) av.av_frame_unref(frame_);
        has_pending_ = false;
        if (raw_) { raw_->Release(); raw_ = nullptr; }
        fifo_.clear();
        fifo_head_ = 0;
        if (dec_) av.avcodec_flush_buffers(dec_);
        conv_.reset();
        draining_ = false;
    }
    void close_decoder() { reset_stream(); if (dec_) av.avcodec_free_context(&dec_); }

    HRESULT open_decoder(IMFMediaType_ *t)
    {
        GUID major, sub;
        t->GetGUID(MF_MT_MAJOR_TYPE, &major); t->GetGUID(MF_MT_SUBTYPE, &sub);
        AVCodecID id = tt_av_codec_of(major, sub);
        if (tt_guid_eq(sub, MFVideoFormat_H264_ES_)) id = AV_CODEC_ID_H264;
        if (tt_guid_eq(sub, MFVideoFormat_WMV1_)) id = AV_CODEC_ID_WMV1;
        if (tt_guid_eq(sub, MFVideoFormat_WMV2_)) id = AV_CODEC_ID_WMV2;
        if (tt_guid_eq(sub, MFVideoFormat_WVC1_)) id = AV_CODEC_ID_VC1;
        if (tt_guid_eq(sub, MFAudioFormat_WMAudio_Lossless_)) id = AV_CODEC_ID_WMALOSSLESS;
        if (tt_guid_eq(sub, MFAudioFormat_RAW_AAC1_) || tt_guid_eq(sub, MFAudioFormat_ADTS_)) id = AV_CODEC_ID_AAC;
        const AVCodec *codec = id != AV_CODEC_ID_NONE ? av.avcodec_find_decoder(id) : nullptr;
        if (!codec) return MF_E_INVALIDMEDIATYPE;
        AVCodecContext *c = av.avcodec_alloc_context3(codec);
        if (!c) return E_OUTOFMEMORY;
        c->pkt_timebase = TB_100NS;
        UINT32 v = 0; ULONGLONG fs = 0;
        if (t->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0) { c->width = (int)(fs >> 32); c->height = (int)(UINT)fs; }
        if (t->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &v) >= 0) c->sample_rate = (int)v;
        if (t->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &v) >= 0 && v) av.av_channel_layout_default(&c->ch_layout, (int)v);
        if (t->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &v) >= 0) c->block_align = (int)v;
        if (t->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &v) >= 0) c->bit_rate = (int64_t)v * 8;
        if (t->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &v) >= 0) c->bits_per_coded_sample = (int)v;
        /* codec configuration: Annex B parameter sets, or the user data after Windows' HEAACWAVEINFO fields */
        BYTE *blob = nullptr; UINT n = 0;
        if (t->GetAllocatedBlob(MF_MT_MPEG_SEQUENCE_HEADER, &blob, &n) < 0) t->GetAllocatedBlob(MF_MT_USER_DATA, &blob, &n);
        if (blob) {
            const BYTE *p = blob; UINT len = n;
            /* Only MFAudioFormat_AAC prepends the 12-byte HEAACWAVEINFO header; RAW_AAC1 carries raw AudioSpecificConfig. */
            if (tt_guid_eq(sub, MFAudioFormat_AAC) && n >= 12 && !p[1] && p[0] <= 3) { p += 12; len -= 12; }
            if (len) {
                c->extradata = (uint8_t *)av.av_mallocz(len + AV_INPUT_BUFFER_PADDING_SIZE);
                if (!c->extradata) { tt_heap_free(blob); av.avcodec_free_context(&c); return E_OUTOFMEMORY; }
                memcpy(c->extradata, p, len);
                c->extradata_size = (int)len;
            }
            tt_heap_free(blob);
        }
        if (av.avcodec_open2(c, codec, nullptr) < 0) { av.avcodec_free_context(&c); return MF_E_INVALIDMEDIATYPE; }
        dec_ = c;
        return S_OK;
    }
    /* an uncompressed input sample as an AVFrame (planes point into the locked buffer) */
    bool wrap_input(IMFSample_ *s, IMFMediaBuffer_ **locked, AVFrame *f)
    {
        IMFMediaBuffer_ *b;
        if (s->ConvertToContiguousBuffer(&b) < 0) return false;
        BYTE *p; DWORD len = 0;
        if (b->Lock(&p, nullptr, &len) < 0) { b->Release(); return false; }
        *locked = b;
        GUID sub; in_->GetGUID(MF_MT_SUBTYPE, &sub);
        LONGLONG ts = 0, dur = 0;
        s->GetSampleTime(&ts); s->GetSampleDuration(&dur);
        f->pts = ts; f->best_effort_timestamp = ts; f->duration = dur;
        if (info_->video) {
            bool swap;
            AVPixelFormat pix = tt_av_pixel_format(sub, &swap);
            ULONGLONG fs = 0; in_->GetUINT64(MF_MT_FRAME_SIZE, &fs);
            f->width = (int)(fs >> 32); f->height = (int)(UINT)fs; f->format = pix;
            av.av_image_fill_arrays(f->data, f->linesize, p, pix, f->width, f->height, 1);
            UINT32 stride = 0;
            if (in_->GetUINT32(MF_MT_DEFAULT_STRIDE, &stride) >= 0 && (int)stride < 0 && f->data[0]) {   /* bottom-up RGB */
                f->data[0] += (size_t)f->linesize[0] * (f->height - 1);
                f->linesize[0] = -f->linesize[0];
            }
            if (swap) { uint8_t *x = f->data[1]; f->data[1] = f->data[2]; f->data[2] = x; }
            return (DWORD)av.av_image_get_buffer_size(pix, f->width, f->height, 1) <= len;
        }
        UINT32 bits = 16, ch = 1, rate = 0, align = 0;
        in_->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bits); in_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch);
        in_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
        if (in_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &align) < 0 || !align) align = bits / 8 * ch;
        bool fl = tt_guid_eq(sub, MFAudioFormat_Float);
        f->format = fl ? (bits == 64 ? AV_SAMPLE_FMT_DBL : AV_SAMPLE_FMT_FLT) : bits == 8 ? AV_SAMPLE_FMT_U8 : bits == 32 ? AV_SAMPLE_FMT_S32 : AV_SAMPLE_FMT_S16;
        f->sample_rate = (int)rate;
        av.av_channel_layout_default(&f->ch_layout, (int)ch);
        /* FFmpeg reads nb_samples whole frames of f->format; an align that disagrees would over-read */
        if (!align || align != (uint64_t)av.av_get_bytes_per_sample((AVSampleFormat)f->format) * ch) return false;
        f->nb_samples = (int)(len / align);
        f->data[0] = p; f->extended_data = f->data; f->linesize[0] = (int)len;
        return true;
    }
    /* convert an audio AVFrame directly into fifo_ without allocating a temporary IMFSample */
    HRESULT convert_audio_to_fifo(AVFrame *f)
    {
        if (!conv_.swr) {
            AVChannelLayout out_layout;
            av.av_channel_layout_default(&out_layout, conv_.channels);
            int r = av.swr_alloc_set_opts2(&conv_.swr, &out_layout, conv_.sfmt, conv_.rate,
                                           &f->ch_layout, (AVSampleFormat)f->format, f->sample_rate, 0, nullptr);
            av.av_channel_layout_uninit(&out_layout);
            if (r < 0 || av.swr_init(conv_.swr) < 0) { if (conv_.swr) av.swr_free(&conv_.swr); return E_FAIL; }
        }
        int bps = av.av_get_bytes_per_sample(conv_.sfmt) * conv_.channels;
        int out_n = av.swr_get_out_samples(conv_.swr, f->nb_samples);
        if (bps <= 0 || conv_.rate <= 0 || out_n < 0 || out_n > INT_MAX - 32) return E_FAIL;
        int max = out_n + 32;
        if ((size_t)max > SIZE_MAX / (size_t)bps) return E_FAIL;
        size_t rem = fifo_size();
        if (rem && fifo_head_) memmove(fifo_.data(), fifo_.data() + fifo_head_, rem);
        fifo_head_ = 0;
        size_t need = (size_t)max * (size_t)bps;
        if (rem > SIZE_MAX - need) return E_FAIL;
        fifo_.resize(rem + need);
        uint8_t *outp = fifo_.data() + rem;
        int got = av.swr_convert(conv_.swr, &outp, max, (const uint8_t **)f->extended_data, f->nb_samples);
        if (got < 0) { fifo_.resize(rem); return E_FAIL; }
        fifo_.resize(rem + (size_t)got * (size_t)bps);
        int64_t pts = f->best_effort_timestamp != AV_NOPTS_VALUE ? f->best_effort_timestamp : f->pts;
        LONGLONG ts = pts != AV_NOPTS_VALUE ? tt_av_to_100ns(pts, TB_100NS) : conv_.next_ts >= 0 ? conv_.next_ts : 0;
        LONGLONG dur = (LONGLONG)((double)got * 1e7 / conv_.rate);
        conv_.next_ts = ts + dur;
        if (rem == 0) fifo_ts_ = ts;
        return S_OK;
    }
    HRESULT next_audio_to_fifo()
    {
        if (!info_->decoder) {
            if (!raw_) return MF_E_TRANSFORM_NEED_MORE_INPUT;
            AVFrame *f = ensure_frame();
            if (!f) return E_OUTOFMEMORY;
            av.av_frame_unref(f);
            IMFMediaBuffer_ *b = nullptr;
            HRESULT hr = wrap_input(raw_, &b, f) ? convert_audio_to_fifo(f) : E_INVALIDARG;
            if (b) { b->Unlock(); b->Release(); }
            if (f->ch_layout.nb_channels) av.av_channel_layout_uninit(&f->ch_layout);
            f->extended_data = nullptr;
            memset(f->data, 0, sizeof f->data);
            av.av_frame_unref(f);
            raw_->Release(); raw_ = nullptr;
            return hr;
        }
        AVFrame *f = ensure_frame();
        if (!f) return E_OUTOFMEMORY;
        if (!has_pending_) {
            av.av_frame_unref(f);
            int r = av.avcodec_receive_frame(dec_, f);
            if (r < 0) {
                if (r == AVERROR_EOF) { av.avcodec_flush_buffers(dec_); draining_ = false; }
                return MF_E_TRANSFORM_NEED_MORE_INPUT;
            }
            has_pending_ = true;
        }
        if (!out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        HRESULT hr = convert_audio_to_fifo(f);
        av.av_frame_unref(f);
        has_pending_ = false;
        return hr;
    }
    /* the next converted sample (video): S_OK, or MF_E_TRANSFORM_NEED_MORE_INPUT / STREAM_CHANGE */
    HRESULT next(IMFSample_ **out, std::vector<tt::IUnknown *> &drop)
    {
        *out = nullptr;
        if (!info_->decoder) {
            if (!raw_) return MF_E_TRANSFORM_NEED_MORE_INPUT;
            AVFrame *f = ensure_frame();
            if (!f) return E_OUTOFMEMORY;
            av.av_frame_unref(f);
            IMFMediaBuffer_ *b = nullptr;
            HRESULT hr = wrap_input(raw_, &b, f) ? tt_av_convert(conv_, f, TB_100NS, AVRational{ 0, 1 }, out) : E_INVALIDARG;
            LONGLONG dur = 0;
            if (hr >= 0 && info_->video && raw_->GetSampleDuration(&dur) >= 0) (*out)->SetSampleDuration(dur);
            if (b) { b->Unlock(); b->Release(); }
            if (f->ch_layout.nb_channels) av.av_channel_layout_uninit(&f->ch_layout);
            f->extended_data = nullptr;
            memset(f->data, 0, sizeof f->data);
            av.av_frame_unref(f);
            raw_->Release(); raw_ = nullptr;
            return hr;
        }
        AVFrame *f = ensure_frame();
        if (!f) return E_OUTOFMEMORY;
        if (!has_pending_) {
            av.av_frame_unref(f);
            int r = av.avcodec_receive_frame(dec_, f);
            if (r < 0) {
                if (r == AVERROR_EOF) { av.avcodec_flush_buffers(dec_); draining_ = false; }   /* drained: ready for a new stream */
                return MF_E_TRANSFORM_NEED_MORE_INPUT;
            }
            has_pending_ = true;
        }
        if (info_->video) {   /* the stream's size differs from what the input/output type said */
            ULONGLONG fs = 0; geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs);
            ULONGLONG ofs = 0;
            bool out_matches = out_ && out_->GetUINT64(MF_MT_FRAME_SIZE, &ofs) >= 0 &&
                (int)(ofs >> 32) == f->width && (int)(UINT)ofs == f->height;
            if ((int)(fs >> 32) != f->width || (int)(UINT)fs != f->height) {
                geometry_->SetUINT64(MF_MT_FRAME_SIZE, (ULONGLONG)f->width << 32 | (UINT)f->height);
                if (f->sample_aspect_ratio.num)
                    geometry_->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, (ULONGLONG)f->sample_aspect_ratio.num << 32 | (UINT)f->sample_aspect_ratio.den);
                if (!out_matches) {
                    if (out_) {
                        IMFMediaType_ *req = nullptr;
                        if (tt_mf_create_media_type(&req) >= 0 && req) {
                            out_->CopyAllItems(req);
                            req->DeleteItem(MF_MT_FRAME_SIZE);
                            req->DeleteItem(MF_MT_DEFAULT_STRIDE);
                            req->DeleteItem(MF_MT_SAMPLE_SIZE);
                            drop.push_back(req);
                            TtAvOut o; IMFMediaType_ *full = nullptr;
                            if (tt_av_output_type(req, geometry_, &o, &full) >= 0 && full) {
                                drop.push_back(out_);
                                out_ = full;
                                conv_.set_format(o);
                            } else {
                                drop.push_back(out_);
                                out_ = nullptr;
                            }
                        } else {
                            drop.push_back(out_);
                            out_ = nullptr;
                        }
                    }
                    return MF_E_TRANSFORM_STREAM_CHANGE;
                }
            }
        }
        if (!out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        ULONGLONG fr = 0;
        AVRational fps = { 0, 1 };
        if (geometry_->GetUINT64(MF_MT_FRAME_RATE, &fr) >= 0 && (UINT)fr) fps = AVRational{ (int)(fr >> 32), (int)(UINT)fr };
        HRESULT hr = tt_av_convert(conv_, f, TB_100NS, fps, out);
        av.av_frame_unref(f);
        has_pending_ = false;
        return hr;
    }

public:
    explicit Transform(const MftInfo *info) : info_(info)
    {
        tt_mf_create_attributes(&attrs_);
        if (attrs_) attrs_->SetGUID(MFT_TRANSFORM_CLSID_Attribute, *info->clsid);
        if (attrs_ && tt_guid_eq(*info->clsid, CLSID_VideoProcessorMFT)) {
            static constexpr GUID MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_ = { 0x53476a11, 0x3f13, 0x49fb, { 0xac, 0x42, 0xee, 0x27, 0x33, 0xc9, 0x67, 0x41 } };
            static constexpr GUID MF_SA_D3D11_AWARE_ = { 0x206b4fc8, 0xfcf9, 0x4c51, { 0xaf, 0xe3, 0x97, 0x64, 0x36, 0x9e, 0x33, 0xa0 } };
            attrs_->SetUINT32(MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_, 1);
            attrs_->SetUINT32(MF_SA_D3D11_AWARE_, 1);
            tt_mf_create_attributes(&out_stream_attrs_);
        }
    }
    ~Transform()
    {
        close_decoder();
        if (frame_) av.av_frame_free(&frame_);
        if (pkt_) av.av_packet_free(&pkt_);
        if (in_) in_->Release();
        if (out_) out_->Release();
        if (geometry_) geometry_->Release();
        if (out_stream_attrs_) out_stream_attrs_->Release();
        attrs_->Release();
        tt_mf_ifaces::delete_videoproc_ext_state(vp_ext_);
        delete_dmo();
    }
    tt_mf_ifaces::VideoProcExtState *vp_ext_ = nullptr;
    class DmoTearOff;
    class PropBagTearOff;
    DmoTearOff *dmo_ = nullptr;
    PropBagTearOff *propbag_ = nullptr;
    void delete_dmo();
    HRESULT inner_qi(const GUID &iid, void **out);
    HRESULT WINAPI GetStreamLimits(DWORD *in_min, DWORD *in_max, DWORD *out_min, DWORD *out_max) override
    {
        if (!in_min || !in_max || !out_min || !out_max) return E_POINTER;
        *in_min = *in_max = *out_min = *out_max = 1;
        return S_OK;
    }
    HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override { if (!in || !out) return E_POINTER; *in = *out = 1; return S_OK; }
    HRESULT WINAPI GetStreamIDs(DWORD, DWORD *, DWORD, DWORD *) override { return E_NOTIMPL; }   /* fixed streams 0 */
    HRESULT WINAPI GetInputStreamInfo(DWORD id, MFT_INPUT_STREAM_INFO_ *info) override
    {
        if (!info) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        tt::ScopedLock l(lock_);
        memset(info, 0, sizeof *info);
        if (is_resampler()) {
            if (!in_ || !out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            UINT32 ba = 0;
            in_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
            info->dwFlags = 0;
            info->cbSize = ba;
            info->cbAlignment = 1;
            return S_OK;
        }
        if (is_videoproc()) {
            info->dwFlags = 0;
            info->cbSize = in_ ? in_sample_size_ : 0;
            return S_OK;
        }
        info->dwFlags = 1 /* WHOLE_SAMPLES */ | 2 /* SINGLE_SAMPLE_PER_BUFFER */ | (compressed() ? 0 : 4 /* FIXED_SAMPLE_SIZE */);
        UINT32 v = 0;
        if (!compressed() && in_ && in_->GetUINT32(info_->video ? MF_MT_SAMPLE_SIZE : MF_MT_AUDIO_BLOCK_ALIGNMENT, &v) >= 0) info->cbSize = v;
        return S_OK;
    }
    HRESULT WINAPI GetOutputStreamInfo(DWORD id, MFT_OUTPUT_STREAM_INFO_ *info) override
    {
        if (!info) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        tt::ScopedLock l(lock_);
        memset(info, 0, sizeof *info);
        if (is_resampler()) {
            if (!in_ || !out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            UINT32 ba = 0;
            out_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
            info->dwFlags = 0;
            info->cbSize = ba;
            info->cbAlignment = 1;
            return S_OK;
        }
        if (is_videoproc()) {
            info->dwFlags = 0;
            info->cbSize = out_ ? out_sample_size_ : 0;
            return S_OK;
        }
        info->dwFlags = 1 | 2 | (is_wmadec() ? 0u : 0x200u /* CAN_PROVIDE_SAMPLES */);
        UINT32 v = 0;
        if (info_->video) {
            info->dwFlags |= 4 /* FIXED_SAMPLE_SIZE */;
            if (out_ && out_->GetUINT32(MF_MT_SAMPLE_SIZE, &v) >= 0) info->cbSize = v;
        } else if (out_ && out_->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &v) >= 0) {
            UINT32 align = 1; out_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &align);
            if (!align) align = 1;
            info->cbSize = (v / 10 + align - 1) / align * align;   /* 100 ms; larger output is split */
            info->cbAlignment = 0;
        }
        return S_OK;
    }
    HRESULT WINAPI GetAttributes(IMFAttributes_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        if (info_->no_attrs) return E_NOTIMPL;
        *out = attrs_;
        attrs_->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetInputStreamAttributes(DWORD, IMFAttributes_ **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetOutputStreamAttributes(DWORD id, IMFAttributes_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!out_stream_attrs_) return E_NOTIMPL;
        *out = out_stream_attrs_;
        out_stream_attrs_->AddRef();
        return S_OK;
    }
    HRESULT WINAPI DeleteInputStream(DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI AddInputStreams(DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetInputAvailableType(DWORD id, DWORD i, IMFMediaType_ **type) override
    {
        if (!type) return E_POINTER;
        *type = nullptr;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        DWORD n = 0;
        while (info_->in[n]) n++;
        if (i >= n) return MF_E_NO_MORE_TYPES;
        tt_mf_create_media_type(type);
        (*type)->SetGUID(MF_MT_MAJOR_TYPE, info_->video ? MFMediaType_Video : MFMediaType_Audio);
        (*type)->SetGUID(MF_MT_SUBTYPE, *info_->in[i]);
        if (is_resampler()) (*type)->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        return S_OK;
    }
    HRESULT WINAPI GetOutputAvailableType(DWORD id, DWORD i, IMFMediaType_ **type) override
    {
        if (!type) return E_POINTER;
        *type = nullptr;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        IMFMediaType_ *drop = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (is_videoproc()) {
                if (!in_) return MF_E_NO_MORE_TYPES;
                if (i == 0) {
                    HRESULT hr = tt_mf_create_media_type(type);
                    if (hr < 0 || !*type) return hr < 0 ? hr : E_OUTOFMEMORY;
                    in_->CopyAllItems(*type);
                    return S_OK;
                }
                DWORD n = 0;
                while (vp_out[n]) n++;
                if (i - 1 >= n) return MF_E_NO_MORE_TYPES;
                HRESULT hr = tt_mf_create_media_type(type);
                if (hr < 0 || !*type) return hr < 0 ? hr : E_OUTOFMEMORY;
                (*type)->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                (*type)->SetGUID(MF_MT_SUBTYPE, *vp_out[i - 1]);
                return S_OK;
            }
            if (!in_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            if (is_mp3dec()) {
                UINT32 in_ch = 2, in_sr = 44100;
                geometry_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &in_ch);
                geometry_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &in_sr);
                if (!in_sr) in_sr = 44100;
                const bool stereo = (in_ch >= 2);
                const DWORD count = stereo ? 4u : 2u;
                if (i >= count) return MF_E_NO_MORE_TYPES;
                const UINT32 ch = (stereo && i < 2) ? 2u : 1u;
                const UINT32 bps = (i & 1u) ? 8u : 16u;
                const UINT32 ba = ch * (bps / 8u);
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
                mt->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_PCM);
                mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
                mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, in_sr);
                mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bps);
                mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, ba);
                mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, in_sr * ba);
                mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
                mt->SetUINT32(MF_MT_SAMPLE_SIZE, ba);
                *type = mt;
                return S_OK;
            }
            DWORD n = 0;
            while (info_->out[n]) n++;
            if (i >= n) return MF_E_NO_MORE_TYPES;
            IMFMediaType_ *want;
            tt_mf_create_media_type(&want);
            want->SetGUID(MF_MT_MAJOR_TYPE, info_->video ? MFMediaType_Video : MFMediaType_Audio);
            want->SetGUID(MF_MT_SUBTYPE, *info_->out[i]);
            ULONGLONG fs = 0;
            if (info_->video && (geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0 || !fs)) { *type = want; return S_OK; }   /* size unknown until decoded */
            TtAvOut o;
            HRESULT hr = tt_av_output_type(want, geometry_, &o, type);
            if (hr < 0) { *type = want; return S_OK; }
            drop = want;
        }
        if (drop) drop->Release();
        return S_OK;
    }
    HRESULT WINAPI SetInputType(DWORD id, IMFMediaType_ *type, DWORD flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        std::vector<IMFMediaType_ *> drop;
        HRESULT res = S_OK;
        {
            tt::ScopedLock l(lock_);
            if (!type) {
                if (!(flags & MFT_SET_TYPE_TEST_ONLY)) {
                    close_decoder();
                    if (in_) { drop.push_back(in_); in_ = nullptr; }
                    in_sample_size_ = 0;
                    if (out_ && !is_resampler()) { drop.push_back(out_); out_ = nullptr; out_sample_size_ = 0; }
                }
            } else {
                GUID major, sub;
                if (type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || type->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return MF_E_INVALIDMEDIATYPE;
                if (!tt_guid_eq(major, info_->video ? MFMediaType_Video : MFMediaType_Audio) || !in_list(info_->in, sub)) return MF_E_INVALIDMEDIATYPE;
                UINT32 new_in_sz = 0;
                if (!compressed()) {   /* a converter needs the complete input format */
                    if (is_videoproc()) {
                        ULONGLONG fs = 0;
                        if (type->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0) return MF_E_ATTRIBUTENOTFOUND;
                        if (!(UINT32)(fs >> 32) || !(UINT32)fs) return MF_E_INVALIDMEDIATYPE;
                    }
                    if (is_resampler()) {
                        UINT32 tmp = 0, ch = 0, bits = 0;
                        /* block align must be one whole frame (bug: a smaller one made FFmpeg read past the buffer) */
                        if (type->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) < 0 || !ch ||
                            type->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &tmp) < 0 || !tmp ||
                            type->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bits) < 0 || !bits ||
                            type->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &tmp) < 0 || tmp != (uint64_t)(bits / 8) * ch || !tmp ||
                            type->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &tmp) < 0 || !tmp)
                            return MF_E_INVALIDMEDIATYPE;
                    }
                    TtAvOut o; IMFMediaType_ *full;
                    if (tt_av_output_type(type, type, &o, &full) < 0) return MF_E_INVALIDMEDIATYPE;
                    full->GetUINT32(MF_MT_SAMPLE_SIZE, &new_in_sz);
                    drop.push_back(full);
                }
                if (flags & MFT_SET_TYPE_TEST_ONLY) {
                    if (compressed()) { AVCodecID c = tt_av_codec_of(major, sub); if (c != AV_CODEC_ID_NONE && !av.avcodec_find_decoder(c)) res = MF_E_INVALIDMEDIATYPE; }
                } else {
                    close_decoder();
                    if (compressed()) res = open_decoder(type);
                    if (res >= 0) {
                        IMFMediaType_ *t;
                        tt_mf_create_media_type(&t);
                        type->CopyAllItems(t);
                        if (is_resampler()) t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                        if (in_) drop.push_back(in_);
                        in_ = t;
                        in_sample_size_ = new_in_sz;
                        if (geometry_) drop.push_back(geometry_);
                        tt_mf_create_media_type(&geometry_);
                        type->CopyAllItems(geometry_);
                        if (out_ && !is_resampler()) { drop.push_back(out_); out_ = nullptr; out_sample_size_ = 0; }
                    }
                }
            }
        }
        for (auto *m : drop) m->Release();
        return res;
    }
    HRESULT WINAPI SetOutputType(DWORD id, IMFMediaType_ *type, DWORD flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        std::vector<IMFMediaType_ *> drop;
        HRESULT res = S_OK;
        {
            tt::ScopedLock l(lock_);
            if (!type) {
                if (!(flags & MFT_SET_TYPE_TEST_ONLY)) {
                    if (out_) { drop.push_back(out_); out_ = nullptr; }
                    out_sample_size_ = 0;
                    fifo_.clear();
                    fifo_head_ = 0;
                    conv_.reset();
                }
            } else {
                if (!in_) return MF_E_TRANSFORM_TYPE_NOT_SET;
                GUID major, sub;
                if (type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || type->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return MF_E_INVALIDMEDIATYPE;
                if (!tt_guid_eq(major, info_->video ? MFMediaType_Video : MFMediaType_Audio)) return MF_E_INVALIDMEDIATYPE;
                bool swap;
                if (info_->video ? tt_av_pixel_format(sub, &swap) == AV_PIX_FMT_NONE : !in_list(audio_out, sub)) return MF_E_INVALIDMEDIATYPE;
                if (is_videoproc()) {
                    ULONGLONG fs = 0;
                    if (type->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0) return MF_E_ATTRIBUTENOTFOUND;
                    if (!(UINT32)(fs >> 32) || !(UINT32)fs) return MF_E_INVALIDMEDIATYPE;
                }
                if (is_resampler()) {
                    UINT32 tmp = 0;
                    if (type->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &tmp) < 0 || !tmp ||
                        type->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &tmp) < 0 || !tmp ||
                        type->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &tmp) < 0 || !tmp ||
                        type->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &tmp) < 0 || !tmp ||
                        type->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &tmp) < 0 || !tmp)
                        return MF_E_INVALIDMEDIATYPE;
                }
                TtAvOut o; IMFMediaType_ *full = nullptr;
                ULONGLONG fs = 0;
                bool sized = !info_->video || type->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0 || geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0;
                if (sized) {
                    HRESULT hr = tt_av_output_type(type, geometry_, &o, &full);
                    if (hr < 0) return hr;
                }
                if (flags & MFT_SET_TYPE_TEST_ONLY) { if (full) drop.push_back(full); }
                else {
                    UINT32 new_out_sz = 0;
                    if (full) full->GetUINT32(MF_MT_SAMPLE_SIZE, &new_out_sz);
                    IMFMediaType_ *stored = full;
                    if (is_videoproc()) {
                        IMFMediaType_ *copy = nullptr;
                        res = tt_mf_create_media_type(&copy);
                        if (res < 0 || !copy) {
                            if (full) drop.push_back(full);
                            res = res < 0 ? res : E_OUTOFMEMORY;
                        } else {
                            type->CopyAllItems(copy);
                            if (full) drop.push_back(full);
                            stored = copy;
                        }
                    } else {
                        if (!stored) { tt_mf_create_media_type(&stored); type->CopyAllItems(stored); }   /* completed when the size is known */
                        if (is_resampler()) {
                            static const GUID MF_MT_AUDIO_PREFER_WAVEFORMATEX_ = { 0xa901aaba, 0xe037, 0x458a, { 0xbd, 0xf6, 0x54, 0x5b, 0xe2, 0x07, 0x40, 0x42 } };
                            stored->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                            stored->SetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX_, 1);
                        }
                        if (tt_guid_eq(*info_->clsid, CLSID_MSH264DecoderMFT)) {
                            ULONGLONG fr = 0;
                            if (stored->GetUINT64(MF_MT_FRAME_RATE, &fr) < 0)
                                stored->SetUINT64(MF_MT_FRAME_RATE, ((ULONGLONG)30000 << 32) | 1001);
                            UINT32 tmp = 0;
                            if (type->GetUINT32(MF_MT_INTERLACE_MODE, &tmp) < 0 &&
                                (!geometry_ || geometry_->GetUINT32(MF_MT_INTERLACE_MODE, &tmp) < 0))
                                stored->SetUINT32(MF_MT_INTERLACE_MODE, 7 /* MFVideoInterlace_MixedInterlaceOrProgressive */);
                            if (stored->GetUINT32(MF_MT_AVG_BIT_ERROR_RATE, &tmp) < 0)
                                stored->SetUINT32(MF_MT_AVG_BIT_ERROR_RATE, 0);
                            stored->SetUINT32(MF_MT_COMPRESSED, 0);
                            static constexpr GUID MF_MT_VIDEO_ROTATION_ = { 0xc380465d, 0x2271, 0x428c, { 0x9b, 0x83, 0xec, 0xea, 0x3b, 0x4a, 0x85, 0xc1 } };
                            if (stored->GetUINT32(MF_MT_VIDEO_ROTATION_, &tmp) < 0)
                                stored->SetUINT32(MF_MT_VIDEO_ROTATION_, 0);
                        }
                    }
                    if (res >= 0) {
                        if (out_) drop.push_back(out_);
                        out_ = stored;
                        out_sample_size_ = new_out_sz;
                        fifo_.clear();
                        fifo_head_ = 0;
                        if (sized) conv_.set_format(o);   /* a size-less type gets its format with the stream change */
                        else conv_.reset();
                    }
                }
            }
        }
        for (auto *m : drop) m->Release();
        return res;
    }
    HRESULT WINAPI GetInputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!type) return E_POINTER;
        *type = nullptr;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        tt::ScopedLock l(lock_);
        if (!in_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        HRESULT hr = tt_mf_create_media_type(type);
        if (hr < 0) return hr;
        in_->CopyAllItems(*type);
        return S_OK;
    }
    HRESULT WINAPI GetOutputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!type) return E_POINTER;
        *type = nullptr;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        tt::ScopedLock l(lock_);
        if (!out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        HRESULT hr = tt_mf_create_media_type(type);
        if (hr < 0) return hr;
        out_->CopyAllItems(*type);
        return S_OK;
    }
    bool output_ready()
    {
        if (fifo_size() || has_pending_ || raw_) return true;
        if (dec_) {
            AVFrame *f = ensure_frame();
            if (!f) return false;
            av.av_frame_unref(f);
            if (av.avcodec_receive_frame(dec_, f) == 0) { has_pending_ = true; return true; }
        }
        return false;
    }
    HRESULT WINAPI GetInputStatus(DWORD id, DWORD *flags) override
    {
        if (!flags) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        tt::ScopedLock l(lock_);
        if (!in_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        *flags = output_ready() ? 0 : 1 /* MFT_INPUT_STATUS_ACCEPT_DATA */;
        return S_OK;
    }
    HRESULT WINAPI GetOutputStatus(DWORD *flags) override
    {
        if (!flags) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!in_ || !out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        *flags = output_ready() ? 1 /* MFT_OUTPUT_STATUS_SAMPLE_READY */ : 0;
        return S_OK;
    }
    HRESULT WINAPI SetOutputBounds(LONGLONG, LONGLONG) override { return E_NOTIMPL; }
    HRESULT WINAPI ProcessEvent(DWORD, IMFMediaEvent_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI ProcessMessage(DWORD msg, ULONG_PTR param) override
    {
        (void)param;
        tt::ScopedLock l(lock_);
        switch (msg) {
        case MFT_MESSAGE_COMMAND_FLUSH: reset_stream(); return S_OK;
        case MFT_MESSAGE_COMMAND_DRAIN:
            if (dec_ && !draining_) { av.avcodec_send_packet(dec_, nullptr); draining_ = true; }
            return S_OK;
        case MFT_MESSAGE_SET_D3D_MANAGER: return param ? E_NOINTERFACE : S_OK;   /* no hardware D3D11 decode/VP */
        default: return S_OK;   /* NOTIFY_BEGIN/END_STREAMING, START/END_OF_STREAM, COMMAND_MARKER... */
        }
    }
    HRESULT WINAPI ProcessInput(DWORD id, IMFSample_ *sample, DWORD flags) override
    {
        (void)flags;
        if (!sample) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        sample->AddRef();
        bool kept = false;
        IMFMediaBuffer_ *b = nullptr;
        HRESULT hr = S_OK;
        {
            tt::ScopedLock l(lock_);
            if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
            else if (output_ready() || draining_) hr = MF_E_NOTACCEPTING;
            else {
                UINT32 disc = 0;
                if (sample->GetUINT32(MFSampleExtension_Discontinuity, &disc) >= 0 && disc) discontinuity_ = true;
                if (!compressed()) {
                    raw_ = sample;
                    kept = true;
                } else if (!dec_) {
                    hr = E_NOTIMPL;
                } else {
                    if (sample->ConvertToContiguousBuffer(&b) < 0) hr = E_INVALIDARG;
                    else {
                        BYTE *p = nullptr; DWORD len = 0;
                        if (b->Lock(&p, nullptr, &len) < 0) {
                            hr = E_FAIL;
                        } else {
                            UINT32 wma_ba = 0;
                            bool skip_wma = is_wmadec() && in_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &wma_ba) >= 0 &&
                                            wma_ba > 0 && (len == 0 || (len % wma_ba) != 0);
                            if (!skip_wma) {
                                AVPacket *pkt = ensure_pkt();
                                if (!pkt || av.av_new_packet(pkt, (int)len) < 0) hr = E_OUTOFMEMORY;
                                else {
                                    if (len) memcpy(pkt->data, p, len);
                                    LONGLONG ts, dur;
                                    pkt->pts = sample->GetSampleTime(&ts) >= 0 ? ts : AV_NOPTS_VALUE;
                                    if (sample->GetSampleDuration(&dur) >= 0) pkt->duration = dur;
                                    UINT32 key = 0;
                                    if (sample->GetUINT32(MFSampleExtension_CleanPoint, &key) >= 0 && key) pkt->flags |= AV_PKT_FLAG_KEY;
                                    int r = av.avcodec_send_packet(dec_, pkt);
                                    if (r == AVERROR(EAGAIN)) hr = MF_E_NOTACCEPTING;
                                    else if (r < 0 && r != AVERROR_INVALIDDATA) hr = E_FAIL;   /* corrupt data is dropped, like Windows */
                                }
                                if (pkt) av.av_packet_unref(pkt);
                            }
                            b->Unlock();
                        }
                    }
                }
            }
        }
        if (b) b->Release();
        if (!kept) sample->Release();
        return hr;
    }
    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD n, MFT_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) override
    {
        (void)flags;
        if (!bufs || !status) return E_POINTER;
        *status = 0;
        if (n != 1) return E_INVALIDARG;
        if (bufs[0].dwStreamID) return MF_E_INVALIDSTREAMNUMBER;
        bufs[0].dwStatus = 0;
        std::vector<tt::IUnknown *> drop;
        HRESULT res = S_OK;
        {
            tt::ScopedLock l(lock_);
            if (!in_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            IMFSample_ *dst = bufs[0].pSample;
            if (info_->video) {
                IMFSample_ *s;
                HRESULT hr = next(&s, drop);
                if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
                    bufs[0].dwStatus = MFT_OUTPUT_DATA_BUFFER_FORMAT_CHANGE;
                    if (dst) *status = 0x100 /* MFT_PROCESS_OUTPUT_STATUS_NEW_STREAMS */;
                    res = hr;
                } else if (hr < 0) {
                    res = hr;
                } else {
                    if (discontinuity_) { s->SetUINT32(MFSampleExtension_Discontinuity, 1); discontinuity_ = false; }
                    if (!dst) { bufs[0].pSample = s; res = S_OK; }   /* the transform provides the sample */
                    else {
                        drop.push_back(s);
                        IMFMediaBuffer_ *src = nullptr, *db = nullptr;
                        if (s->ConvertToContiguousBuffer(&src) < 0) { res = E_FAIL; }
                        else if (dst->ConvertToContiguousBuffer(&db) < 0) { drop.push_back(src); res = E_INVALIDARG; }
                        else {
                            drop.push_back(db);
                            drop.push_back(src);
                            BYTE *sp = nullptr, *dp = nullptr; DWORD slen = 0, dmax = 0;
                            if (src->Lock(&sp, nullptr, &slen) < 0) { res = E_FAIL; }
                            else if (db->Lock(&dp, &dmax, nullptr) < 0) { src->Unlock(); res = E_FAIL; }
                            else {
                                res = dmax < slen ? MF_E_BUFFERTOOSMALL : S_OK;
                                if (res >= 0 && slen) memcpy(dp, sp, slen);
                                db->Unlock(); src->Unlock();
                                if (res >= 0) {
                                    db->SetCurrentLength(slen);
                                    LONGLONG t = 0, d = 0;
                                    s->GetSampleTime(&t); dst->SetSampleTime(t);
                                    if (s->GetSampleDuration(&d) >= 0) dst->SetSampleDuration(d);
                                    dst->SetUINT32(MFSampleExtension_CleanPoint, 1);
                                    UINT32 disc = 0;
                                    if (s->GetUINT32(MFSampleExtension_Discontinuity, &disc) >= 0 && disc) dst->SetUINT32(MFSampleExtension_Discontinuity, 1);
                                }
                            }
                        }
                    }
                }
            } else {
                if (!out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
                if (!dst && is_wmadec()) {
                    bufs[0].dwStatus = 0x300 /* MFT_OUTPUT_DATA_BUFFER_NO_SAMPLE */;
                    return MF_E_TRANSFORM_NEED_MORE_INPUT;
                }
                UINT32 align = 1, rate = 1;
                out_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &align); out_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
                if (!align) align = 1;
                if (!rate) rate = 1;
                size_t min_bytes = is_mp3dec() ? (size_t)1152u * align : 1u;
                while (fifo_size() < min_bytes) {
                    HRESULT hr = next_audio_to_fifo();
                    if (hr < 0) { if (fifo_size()) break; return hr; }
                }
                IMFMediaBuffer_ *db = nullptr;
                bool own = !dst;
                size_t avail = is_mp3dec() ? std::min<size_t>(fifo_size(), min_bytes) : fifo_size();
                HRESULT mk = S_OK;   /* no memory for our own sample: an error, not a crash */
                if (own && (mk = tt_mf_create_sample(&dst)) >= 0 && (mk = tt_mf_create_memory_buffer((DWORD)avail, &db)) >= 0) dst->AddBuffer(db);
                else if (!own && dst->ConvertToContiguousBuffer(&db) < 0) return E_INVALIDARG;
                if (db) drop.push_back(db);
                BYTE *dp = nullptr; DWORD dmax = 0;
                if (mk < 0 || db->Lock(&dp, &dmax, nullptr) < 0) { if (own && dst) drop.push_back(dst); res = mk < 0 ? mk : E_FAIL; }
                else {
                    DWORD take = (DWORD)std::min<size_t>(avail, dmax / align * align);
                    if (take) memcpy(dp, fifo_.data() + fifo_head_, take);
                    db->Unlock();
                    db->SetCurrentLength(take);
                    if (!take) { if (own) drop.push_back(dst); res = MF_E_BUFFERTOOSMALL; }
                    else {
                        LONGLONG dur = (LONGLONG)take / align * 10000000 / rate;
                        dst->SetSampleTime(fifo_ts_);
                        dst->SetSampleDuration(dur);
                        dst->SetUINT32(MFSampleExtension_CleanPoint, 1);
                        if (discontinuity_) { dst->SetUINT32(MFSampleExtension_Discontinuity, 1); discontinuity_ = false; }
                        fifo_head_ += take;
                        if (fifo_head_ == fifo_.size()) {
                            fifo_.clear();
                            fifo_head_ = 0;
                        } else if (fifo_head_ >= fifo_.size() / 2) {
                            size_t rem = fifo_.size() - fifo_head_;
                            if (rem) memmove(fifo_.data(), fifo_.data() + fifo_head_, rem);
                            fifo_.resize(rem);
                            fifo_head_ = 0;
                        }
                        fifo_ts_ += dur;
                        if (fifo_size()) bufs[0].dwStatus = MFT_OUTPUT_DATA_BUFFER_INCOMPLETE;
                        if (own) bufs[0].pSample = dst;
                    }
                }
            }
        }
        for (auto *u : drop) u->Release();
        return res;
    }
};

TT_GUID(IID_IMediaObject_mft, 0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
TT_GUID(IID_IPropertyBag_mft, 0x55272a00, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
TT_GUID(FORMAT_WaveFormatEx_mft, 0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);

struct __attribute__((packed)) WFX_ {
    WORD tag, ch;
    DWORD sr, abps;
    WORD ba, bps, cb;
};
static_assert(sizeof(WFX_) == 18, "WAVEFORMATEX ABI size");

static HRESULT mf_to_dmo_mt(IMFMediaType_ *mt, DMO_MEDIA_TYPE_ *out)
{
    if (!out) return S_OK;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    memset(out, 0, sizeof(*out));
    mt->GetGUID(MF_MT_MAJOR_TYPE, &out->majortype);
    mt->GetGUID(MF_MT_SUBTYPE, &out->subtype);
    UINT32 v = 0;
    if (mt->GetUINT32(MF_MT_FIXED_SIZE_SAMPLES, &v) >= 0) out->bFixedSizeSamples = v ? TRUE : FALSE;
    if (mt->GetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, &v) >= 0) out->bTemporalCompression = v ? FALSE : TRUE;
    if (mt->GetUINT32(MF_MT_SAMPLE_SIZE, &v) >= 0) out->lSampleSize = v;
    if (tt_guid_eq(out->majortype, MFMediaType_Audio)) {
        UINT32 ch = 0, sr = 0, bps = 0, ba = 0, abps = 0;
        if (mt->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) >= 0 && mt->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &sr) >= 0 && ch && sr) {
            mt->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bps);
            mt->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
            mt->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &abps);
            if (!bps) bps = 16;
            if (!ba) ba = ch * (bps / 8);
            if (!abps) abps = sr * ba;
            typedef void *(WINAPI *cta_t)(size_t);
            auto pCta = (cta_t)tt_builtin_lookup("ole32", "CoTaskMemAlloc");
            if (pCta) {
                WFX_ *w = (WFX_ *)pCta(sizeof(WFX_));
                if (!w) return E_OUTOFMEMORY;
                w->tag = tt_guid_eq(out->subtype, MFAudioFormat_Float) ? 3 : tt_guid_eq(out->subtype, MFAudioFormat_PCM) ? 1 : (WORD)out->subtype.d1;
                w->ch = (WORD)ch; w->sr = sr; w->abps = abps; w->ba = (WORD)ba; w->bps = (WORD)bps; w->cb = 0;
                out->formattype = FORMAT_WaveFormatEx_mft;
                out->cbFormat = sizeof(WFX_);
                out->pbFormat = (BYTE *)w;
            }
        }
    } else if (tt_guid_eq(out->majortype, MFMediaType_Video)) {
        static constexpr GUID FORMAT_MFVideoFormat_mft = { 0xaed4ab2d, 0x7326, 0x43cb, { 0x94, 0x64, 0xc8, 0x79, 0xca, 0xb9, 0xc4, 0x3d } };
        typedef HRESULT (WINAPI *init_am_t)(IMFMediaType_ *, GUID, DMO_MEDIA_TYPE_ *);
        if (auto pInitAm = (init_am_t)tt_builtin_lookup("mfplat", "MFInitAMMediaTypeFromMFMediaType")) {
            HRESULT hr = pInitAm(mt, FORMAT_MFVideoFormat_mft, out);
            if (hr >= 0) return S_OK;
        }
    }
    return S_OK;
}

static HRESULT dmo_to_mf_mt(const DMO_MEDIA_TYPE_ *dmt, IMFMediaType_ **out)
{
    *out = nullptr;
    if (!dmt) return S_OK;
    if (!tt_mem_readable(dmt, sizeof(*dmt))) return E_POINTER;
    if (tt_guid_eq(dmt->majortype, MFMediaType_Video) && dmt->pbFormat && dmt->cbFormat) {
        static constexpr GUID AM_MT_REPR_ = { 0xe2e42ad2, 0x132c, 0x491e, { 0xa2, 0x68, 0x3c, 0x7c, 0x2d, 0xca, 0x18, 0x1f } };
        typedef HRESULT (WINAPI *from_repr_t)(GUID, void *, IMFMediaType_ **);
        if (auto pFromRepr = (from_repr_t)tt_builtin_lookup("mfplat", "MFCreateMediaTypeFromRepresentation")) {
            if (pFromRepr(AM_MT_REPR_, (void *)dmt, out) >= 0 && *out) return S_OK;
        }
    }
    IMFMediaType_ *mt = nullptr;
    HRESULT hr = tt_mf_create_media_type(&mt);
    if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
    mt->SetGUID(MF_MT_MAJOR_TYPE, dmt->majortype);
    mt->SetGUID(MF_MT_SUBTYPE, dmt->subtype);
    mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, dmt->bFixedSizeSamples ? 1 : 0);
    if (dmt->lSampleSize) mt->SetUINT32(MF_MT_SAMPLE_SIZE, dmt->lSampleSize);
    if (tt_guid_eq(dmt->formattype, FORMAT_WaveFormatEx_mft) && dmt->pbFormat && dmt->cbFormat >= sizeof(WFX_) && tt_mem_readable(dmt->pbFormat, dmt->cbFormat)) {
        WFX_ w = {};
        memcpy(&w, dmt->pbFormat, sizeof(w));
        if (w.ch) mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, w.ch);
        if (w.sr) mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, w.sr);
        if (w.abps) mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, w.abps);
        if (w.ba) mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, w.ba);
        if (w.bps) mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, w.bps);
        if (dmt->cbFormat > 18) mt->SetBlob(MF_MT_USER_DATA, dmt->pbFormat + 18, dmt->cbFormat - 18);
    }
    *out = mt;
    return S_OK;
}

class Transform::DmoTearOff final : public IMediaObject_mft {
    Transform *t_;
    uintptr_t lock_owner_ = 0;
    LONG lock_depth_ = 0;
    static uintptr_t self_tid()
    {
        uintptr_t id = (uintptr_t)pthread_self();
        return id ? id : 1;
    }
public:
    explicit DmoTearOff(Transform *t) : t_(t) {}
    ~DmoTearOff()
    {
        uintptr_t me = self_tid();
        if (__atomic_load_n(&lock_owner_, __ATOMIC_ACQUIRE) == me) {
            while (lock_depth_ > 0) {
                if (--lock_depth_ == 0) __atomic_store_n(&lock_owner_, (uintptr_t)0, __ATOMIC_RELEASE);
                pthread_mutex_unlock(&t_->lock_);
            }
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return t_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return t_->AddRef(); }
    ULONG WINAPI Release() override { return t_->Release(); }
    HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override { return t_->GetStreamCount(in, out); }
    HRESULT WINAPI GetInputStreamInfo(DWORD idx, DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        if (idx) return (HRESULT)0x80040201;
        *flags = 0x1 /* DMO_INPUT_STREAMF_WHOLE_SAMPLES */ | 0x2 /* DMO_INPUT_STREAMF_SINGLE_SAMPLE_PER_BUFFER */;
        return S_OK;
    }
    HRESULT WINAPI GetOutputStreamInfo(DWORD idx, DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        if (idx) return (HRESULT)0x80040201;
        *flags = 0x1 | 0x2 | 0x4;
        return S_OK;
    }
    HRESULT WINAPI GetInputType(DWORD idx, DWORD type_idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx) return (HRESULT)0x80040201;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = t_->GetInputAvailableType(0, type_idx, &mt);
        if (hr < 0) return hr == MF_E_NO_MORE_TYPES ? (HRESULT)0x80040206 : hr;
        hr = mf_to_dmo_mt(mt, pmt);
        mt->Release();
        return hr;
    }
    HRESULT WINAPI GetOutputType(DWORD idx, DWORD type_idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx) return (HRESULT)0x80040201;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = t_->GetOutputAvailableType(0, type_idx, &mt);
        if (hr < 0) return hr == MF_E_NO_MORE_TYPES ? (HRESULT)0x80040206 : (hr == MF_E_TRANSFORM_TYPE_NOT_SET ? (HRESULT)0x80040203 : hr);
        BOOL saved_fixed = 0, saved_temp = 0;
        ULONG saved_size = 0;
        bool preserve = t_->is_mp3dec() && pmt && tt_mem_readable(pmt, sizeof(*pmt));
        if (preserve) {
            saved_fixed = pmt->bFixedSizeSamples;
            saved_temp = pmt->bTemporalCompression;
            saved_size = pmt->lSampleSize;
        }
        hr = mf_to_dmo_mt(mt, pmt);
        if (hr >= 0 && preserve) {
            pmt->bFixedSizeSamples = saved_fixed;
            pmt->bTemporalCompression = saved_temp;
            pmt->lSampleSize = saved_size;
        }
        mt->Release();
        return hr;
    }
    HRESULT WINAPI SetInputType(DWORD idx, const DMO_MEDIA_TYPE_ *pmt, DWORD flags) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (flags & 2 /* DMO_SET_TYPEF_CLEAR */) return t_->SetInputType(0, nullptr, 0);
        if (!pmt) return E_POINTER;
        if (t_->is_mp3dec() && tt_mem_readable(pmt, sizeof(*pmt))) {
            if (!tt_guid_eq(pmt->formattype, FORMAT_WaveFormatEx_mft) || !pmt->pbFormat || pmt->cbFormat < sizeof(WFX_) ||
                !tt_mem_readable(pmt->pbFormat, sizeof(WFX_)))
                return (HRESULT)0x80040205;
            WFX_ w = {};
            memcpy(&w, pmt->pbFormat, sizeof(w));
            if (w.ch == 0 || w.ch > 2 || !w.sr) return (HRESULT)0x80040205;
        }
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = dmo_to_mf_mt(pmt, &mt);
        if (hr < 0) return hr;
        hr = t_->SetInputType(0, mt, (flags & 1) ? (DWORD)MFT_SET_TYPE_TEST_ONLY : 0u);
        mt->Release();
        return hr == MF_E_INVALIDMEDIATYPE ? (HRESULT)0x80040205 : hr;
    }
    HRESULT WINAPI SetOutputType(DWORD idx, const DMO_MEDIA_TYPE_ *pmt, DWORD flags) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (flags & 2 /* DMO_SET_TYPEF_CLEAR */) return t_->SetOutputType(0, nullptr, 0);
        if (!pmt) return E_POINTER;
        if (t_->is_mp3dec() && tt_mem_readable(pmt, sizeof(*pmt))) {
            if (!tt_guid_eq(pmt->formattype, FORMAT_WaveFormatEx_mft) || !pmt->pbFormat || pmt->cbFormat < sizeof(WFX_) ||
                !tt_mem_readable(pmt->pbFormat, sizeof(WFX_)))
                return (HRESULT)0x80040205;
            WFX_ w = {};
            memcpy(&w, pmt->pbFormat, sizeof(w));
            UINT32 in_ch = 0, in_sr = 0;
            {
                tt::ScopedLock l(t_->lock_);
                if (!t_->in_) return (HRESULT)0x80040203;
                t_->geometry_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &in_ch);
                t_->geometry_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &in_sr);
            }
            if (!w.ch || !w.sr || !w.bps) return (HRESULT)0x80040205;
            if (in_ch && w.ch > in_ch) return E_INVALIDARG;
            if (w.ba != w.ch * (w.bps / 8) || w.abps != w.sr * w.ba) return E_INVALIDARG;
            if (in_sr && w.sr != in_sr && w.sr * 2 != in_sr && w.sr * 4 != in_sr) return (HRESULT)0x80040205;
        }
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = dmo_to_mf_mt(pmt, &mt);
        if (hr < 0) return hr;
        hr = t_->SetOutputType(0, mt, (flags & 1) ? (DWORD)MFT_SET_TYPE_TEST_ONLY : 0u);
        mt->Release();
        if (hr == MF_E_TRANSFORM_TYPE_NOT_SET) return (HRESULT)0x80040203;
        return hr == MF_E_INVALIDMEDIATYPE ? (HRESULT)0x80040205 : hr;
    }
    HRESULT WINAPI GetInputCurrentType(DWORD idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = t_->GetInputCurrentType(0, &mt);
        if (hr < 0) return hr == MF_E_TRANSFORM_TYPE_NOT_SET ? (HRESULT)0x80040203 : hr;
        hr = mf_to_dmo_mt(mt, pmt);
        mt->Release();
        return hr;
    }
    HRESULT WINAPI GetOutputCurrentType(DWORD idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = t_->GetOutputCurrentType(0, &mt);
        if (hr < 0) return hr == MF_E_TRANSFORM_TYPE_NOT_SET ? (HRESULT)0x80040203 : hr;
        hr = mf_to_dmo_mt(mt, pmt);
        mt->Release();
        return hr;
    }
    HRESULT WINAPI GetInputSizeInfo(DWORD idx, DWORD *size, DWORD *max_lookahead, DWORD *align) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (!size || !max_lookahead || !align) return E_POINTER;
        MFT_INPUT_STREAM_INFO_ info = {};
        HRESULT hr = t_->GetInputStreamInfo(0, &info);
        if (hr < 0) return hr;
        *size = info.cbSize ? info.cbSize : 1;
        *max_lookahead = info.cbMaxLookahead;
        *align = info.cbAlignment ? info.cbAlignment : 1;
        return S_OK;
    }
    HRESULT WINAPI GetOutputSizeInfo(DWORD idx, DWORD *size, DWORD *align) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (!size || !align) return E_POINTER;
        MFT_OUTPUT_STREAM_INFO_ info = {};
        HRESULT hr = t_->GetOutputStreamInfo(0, &info);
        if (hr < 0) return hr;
        *size = info.cbSize ? info.cbSize : 4608;
        *align = info.cbAlignment ? info.cbAlignment : 1;
        return S_OK;
    }
    HRESULT WINAPI GetInputMaxLatency(DWORD idx, LONGLONG *max_lat) override { (void)idx; (void)max_lat; return E_NOTIMPL; }
    HRESULT WINAPI SetInputMaxLatency(DWORD idx, LONGLONG max_lat) override { (void)idx; (void)max_lat; return E_NOTIMPL; }
    HRESULT WINAPI Flush() override { return t_->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0); }
    HRESULT WINAPI Discontinuity(DWORD idx) override { return idx ? (HRESULT)0x80040201 : t_->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0); }
    HRESULT WINAPI AllocateStreamingResources() override { return S_OK; }
    HRESULT WINAPI FreeStreamingResources() override { return S_OK; }
    HRESULT WINAPI GetInputStatus(DWORD idx, DWORD *flags) override
    {
        if (idx) return (HRESULT)0x80040201;
        return t_->GetInputStatus(0, flags);
    }
    HRESULT WINAPI ProcessInput(DWORD idx, IMediaBuffer_ *buf, DWORD flags, LONGLONG ts, LONGLONG dur) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (!buf) return E_POINTER;
        BYTE *p = nullptr; DWORD len = 0;
        HRESULT hr = buf->GetBufferAndLength(&p, &len);
        if (hr < 0) return hr;
        if (len && (!p || !tt_mem_readable(p, len))) return E_INVALIDARG;
        IMFSample_ *smp = nullptr;
        IMFMediaBuffer_ *mb = nullptr;
        hr = tt_mf_create_sample(&smp);
        if (hr < 0 || !smp) return E_OUTOFMEMORY;
        hr = tt_mf_create_memory_buffer(len ? len : 1, &mb);
        if (hr < 0 || !mb) { smp->Release(); return E_OUTOFMEMORY; }
        BYTE *dst = nullptr;
        if (len && mb->Lock(&dst, nullptr, nullptr) >= 0) { memcpy(dst, p, len); mb->Unlock(); }
        mb->SetCurrentLength(len);
        smp->AddBuffer(mb);
        mb->Release();
        if (flags & 2 /* DMO_INPUT_DATA_BUFFERF_TIME */) smp->SetSampleTime(ts);
        if (flags & 4 /* DMO_INPUT_DATA_BUFFERF_TIMELENGTH */) smp->SetSampleDuration(dur);
        hr = t_->ProcessInput(0, smp, 0);
        smp->Release();
        if (hr == MF_E_TRANSFORM_TYPE_NOT_SET) return (HRESULT)0x80040203;
        if (hr == MF_E_NOTACCEPTING) return (HRESULT)0x80040204;
        return hr;
    }
    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD n, DMO_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) override
    {
        (void)flags;
        if (!bufs || !status || !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
        *status = 0;
        if (n != 1) return E_INVALIDARG;
        if (!tt_mem_writable(bufs, sizeof(*bufs))) return E_POINTER;
        bufs[0].dwStatus = 0;
        if (!bufs[0].pBuffer) return S_FALSE;
        BYTE *dst = nullptr; DWORD cur = 0, maxl = 0;
        if (bufs[0].pBuffer->GetMaxLength(&maxl) < 0 || bufs[0].pBuffer->GetBufferAndLength(&dst, &cur) < 0 || !dst) return E_INVALIDARG;
        if (cur >= maxl) return S_FALSE;
        MFT_OUTPUT_DATA_BUFFER_ ob = {};
        if (t_->is_wmadec()) {
            IMFSample_ *smp = nullptr;
            IMFMediaBuffer_ *mb = nullptr;
            if (tt_mf_create_sample(&smp) < 0 || !smp) return E_OUTOFMEMORY;
            if (tt_mf_create_memory_buffer(maxl - cur, &mb) < 0 || !mb) { smp->Release(); return E_OUTOFMEMORY; }
            smp->AddBuffer(mb);
            mb->Release();
            ob.pSample = smp;
        }
        DWORD mft_st = 0;
        HRESULT hr = t_->ProcessOutput(0, 1, &ob, &mft_st);
        if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) { if (ob.pSample) ob.pSample->Release(); return S_FALSE; }
        if (hr == MF_E_TRANSFORM_TYPE_NOT_SET) { if (ob.pSample) ob.pSample->Release(); return (HRESULT)0x80040203; }
        if (hr < 0 || !ob.pSample) { if (ob.pSample) ob.pSample->Release(); return hr < 0 ? hr : S_FALSE; }
        IMFMediaBuffer_ *sb = nullptr;
        if (ob.pSample->ConvertToContiguousBuffer(&sb) >= 0 && sb) {
            BYTE *sp = nullptr; DWORD slen = 0;
            if (sb->Lock(&sp, nullptr, &slen) >= 0) {
                DWORD avail = maxl - cur;
                DWORD cp = slen < avail ? slen : avail;
                if (cp) memcpy(dst + cur, sp, cp);
                bufs[0].pBuffer->SetLength(cur + cp);
                if (slen > avail) bufs[0].dwStatus |= 0x01000000u; /* DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE */
                sb->Unlock();
            }
            sb->Release();
        }
        LONGLONG ts = 0, dur = 0;
        if (ob.pSample->GetSampleTime(&ts) >= 0) { bufs[0].rtTimestamp = ts; bufs[0].dwStatus |= 2; }
        if (ob.pSample->GetSampleDuration(&dur) >= 0) { bufs[0].rtTimelength = dur; bufs[0].dwStatus |= 4; }
        if (ob.dwStatus & MFT_OUTPUT_DATA_BUFFER_INCOMPLETE) bufs[0].dwStatus |= 0x01000000u;
        ob.pSample->Release();
        return S_OK;
    }
    HRESULT WINAPI Lock(LONG lock) override
    {
        uintptr_t me = self_tid();
        if (lock) {
            pthread_mutex_lock(&t_->lock_);
            __atomic_store_n(&lock_owner_, me, __ATOMIC_RELEASE);
            lock_depth_++;
        } else if (__atomic_load_n(&lock_owner_, __ATOMIC_ACQUIRE) == me && lock_depth_ > 0) {
            if (--lock_depth_ == 0) __atomic_store_n(&lock_owner_, (uintptr_t)0, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&t_->lock_);
        }
        return S_OK;
    }
};

class Transform::PropBagTearOff final : public IPropertyBag_mft {
    Transform *t_;
public:
    explicit PropBagTearOff(Transform *t) : t_(t) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return t_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return t_->AddRef(); }
    ULONG WINAPI Release() override { return t_->Release(); }
    HRESULT WINAPI Read(const WCHAR *name, void *var, tt::IUnknown *err_log) override
    {
        (void)err_log;
        if (!name || !var) return E_POINTER;
        return E_INVALIDARG;
    }
    HRESULT WINAPI Write(const WCHAR *name, void *var) override
    {
        if (!name || !var) return E_POINTER;
        return S_OK;
    }
};

void Transform::delete_dmo()
{
    delete dmo_;
    dmo_ = nullptr;
    delete propbag_;
    propbag_ = nullptr;
}

HRESULT Transform::inner_qi(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (info_->is_dmo && *piid == IID_IMediaObject_mft) {
        DmoTearOff *d = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (!dmo_) dmo_ = new (std::nothrow) DmoTearOff(this);
            d = dmo_;
        }
        if (!d) return E_OUTOFMEMORY;
        AddRef();
        *out = static_cast<IMediaObject_mft *>(d);
        return S_OK;
    }
    if (has_propbag() && *piid == IID_IPropertyBag_mft) {
        PropBagTearOff *pb = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (!propbag_) propbag_ = new (std::nothrow) PropBagTearOff(this);
            pb = propbag_;
        }
        if (!pb) return E_OUTOFMEMORY;
        AddRef();
        *out = static_cast<IPropertyBag_mft *>(pb);
        return S_OK;
    }
    if (*piid == tt_mf_ifaces::IID_IMFVideoProcessorControl ||
        *piid == tt_mf_ifaces::IID_IMFVideoProcessorControl2 ||
        *piid == tt_mf_ifaces::IID_IMFVideoProcessorControl3 ||
        *piid == tt_mf_ifaces::IID_IMFQualityAdvise ||
        *piid == tt_mf_ifaces::IID_IMFQualityAdvise2 ||
        *piid == tt_mf_ifaces::IID_IMFQualityAdviseLimits ||
        *piid == tt_mf_ifaces::IID_IMFRealTimeClient ||
        *piid == tt_mf_ifaces::IID_IMFRealTimeClientEx ||
        *piid == tt_mf_ifaces::IID_IMFClockConsumer) {
        tt_mf_ifaces::VideoProcExtState *vp = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (!vp_ext_) vp_ext_ = tt_mf_ifaces::new_videoproc_ext_state(this);
            vp = vp_ext_;
        }
        return tt_mf_ifaces::qi_videoproc_ext(vp, *piid, out);
    }
    HRESULT hr = qi(*piid, out, { &IID_IMFTransform });
    if (hr == E_NOINTERFACE && info_->clsid == &CLSID_MSH264DecoderMFT)
        return tt_com_qi_ftm(controlling_unknown(), *piid, out);
    return hr;
}
}   /* namespace */

static HRESULT create_mft_agg(const MftInfo *info, tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (info->decoder && !tt_av_load()) return (HRESULT)0x80040154;   /* REGDB_E_CLASSNOTREG: no FFmpeg */
    (void)tt_av_load();
    return tt::finish_agg(new (std::nothrow) Transform(info), outer, iid, out);
}
static HRESULT create_mft(const MftInfo *info, const GUID &iid, void **out)
{
    return create_mft_agg(info, nullptr, iid, out);
}
HRESULT tt_mf_create_transform(IMFMediaType_ *in, IMFTransform_ **out)
{
    *out = nullptr;
    GUID major, sub;
    if (in->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || in->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return MF_E_INVALIDMEDIATYPE;
    bool video = tt_guid_eq(major, MFMediaType_Video);
    for (auto &m : builtin_mfts) {
        if (tt_guid_eq(*m.clsid, CLSID_CWMAudioAEC_)) continue;
        if (m.video != video || !in_list(m.in, sub)) continue;
        IMFTransform_ *t;
        if (create_mft(&m, IID_IMFTransform, (void **)&t) < 0) return MF_E_TOPO_CODEC_NOT_FOUND;
        if (t->SetInputType(0, in, 0) >= 0) { *out = t; return S_OK; }
        t->Release();
    }
    return MF_E_TOPO_CODEC_NOT_FOUND;
}
#else
static HRESULT create_mft_agg(const MftInfo *, tt::IUnknown *, const GUID &, void **out) { if (!out) return E_POINTER; *out = nullptr; return (HRESULT)0x80040154; }
static HRESULT create_mft(const MftInfo *, const GUID &, void **out) { if (!out) return E_POINTER; *out = nullptr; return (HRESULT)0x80040154; }
HRESULT tt_mf_create_transform(IMFMediaType_ *, IMFTransform_ **out) { *out = nullptr; return MF_E_TOPO_CODEC_NOT_FOUND; }
#endif

#define MFT_CLASS(tag, idx) \
    static HRESULT create_##tag(tt::IUnknown *outer, const GUID &iid, void **out) { return create_mft_agg(&builtin_mfts[idx], outer, iid, out); } \
    TT_COM_CLASS_AGG(tag, *builtin_mfts[idx].clsid, create_##tag)
MFT_CLASS(MSH264DecoderMFT, 0)
MFT_CLASS(MSH265DecoderMFT, 1)
MFT_CLASS(CMpeg4sDecMFT, 2)
MFT_CLASS(MSVPxDecoder, 3)
MFT_CLASS(CWMVDecMediaObject, 4)
MFT_CLASS(MSMPEG2Decoder, 5)
MFT_CLASS(MSAACDecMFT, 6)
MFT_CLASS(CMP3DecMediaObject, 7)
MFT_CLASS(MSMPEGAudDecMFT, 8)
MFT_CLASS(MSOpusDecoder, 9)
MFT_CLASS(CWMADecMediaObject, 10)
MFT_CLASS(MSFLACDecoder, 11)
MFT_CLASS(VideoProcessorMFT, 12)
MFT_CLASS(CColorConvertDMO, 13)
MFT_CLASS(CResamplerMediaObject, 14)

/* ================================================================== enumeration */

/* outside anonymous namespace: Titania calls CreateInstance on application factories (MFTRegisterLocal) */
struct IClassFactory_mft : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

namespace {
struct MftBox {
    LONG refs = 1;
    tt::IUnknown *p;
    explicit MftBox(tt::IUnknown *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            if (p) p->Release();
            delete this;
        }
    }
};
struct Candidate {
    GUID clsid, category;
    std::string name;
    UINT32 flags;
    std::vector<MFT_REGISTER_TYPE_INFO_> in, out;
    MftBox *factory = nullptr;   /* MFTRegisterLocal (raw box ptr so exit never calls COM Release) */
};

/* process-local registrations (MFTRegisterLocal / MFTRegisterLocalByCLSID) */
pthread_mutex_t local_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<Candidate> local_mfts;

class MftActivate final : public Attributes<MftActivate, IMFActivate_> {
    MftBox *factory_ = nullptr;
    MftBox *object_ = nullptr;
public:
    MftActivate() = default;
    explicit MftActivate(const Candidate &c) : factory_(c.factory)
    {
        if (factory_) factory_->pin();
        WCHAR *w = tt_u2w(c.name.c_str(), -1);
        SetString(MFT_FRIENDLY_NAME_Attribute, w);
        free(w);
        SetGUID(MFT_TRANSFORM_CLSID_Attribute, c.clsid);
        SetGUID(MF_TRANSFORM_CATEGORY_Attribute, c.category);
        SetUINT32(MF_TRANSFORM_FLAGS_Attribute, c.flags);
        if (!c.in.empty()) SetBlob(MFT_INPUT_TYPES_Attributes, (const BYTE *)c.in.data(), (UINT)(c.in.size() * sizeof c.in[0]));
        if (!c.out.empty()) SetBlob(MFT_OUTPUT_TYPES_Attributes, (const BYTE *)c.out.data(), (UINT)(c.out.size() * sizeof c.out[0]));
    }
    ~MftActivate() { if (object_) object_->unpin(); if (factory_) factory_->unpin(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFActivate }); }
    HRESULT WINAPI ActivateObject(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        MftBox *existing = nullptr;
        MftBox *factory = nullptr;
        GUID clsid = {};
        {
            tt::ScopedLock l(lock_);
            if (object_) {
                existing = object_;
                existing->pin();
            } else if (factory_) {
                factory = factory_;
                factory->pin();
            } else {
                HRESULT hr = GetGUID(MFT_TRANSFORM_CLSID_Attribute, &clsid);
                if (hr < 0) return hr;
            }
        }
        if (existing) {
            HRESULT hr = static_cast<IMFTransform_ *>(existing->p)->QueryInterface(iid, out);
            existing->unpin();
            return hr;
        }
        IMFTransform_ *created = nullptr;
        HRESULT hr;
        if (factory) {
            IClassFactory_mft *cf = nullptr;
            hr = factory->p->QueryInterface(IID_IClassFactory, (void **)&cf);
            factory->unpin();
            if (hr >= 0 && cf) {
                hr = cf->CreateInstance(nullptr, IID_IMFTransform, (void **)&created);
                cf->Release();
            } else if (hr >= 0) {
                hr = E_NOINTERFACE;
            }
        } else {
            hr = tt_com_create(clsid, IID_IMFTransform, (void **)&created);
            if (hr < 0) hr = tt_co_create_inproc(clsid, IID_IMFTransform, (void **)&created);   /* an application's MFT registered in the registry */
        }
        if (hr < 0 || !created) return hr < 0 ? hr : E_FAIL;
        MftBox *nb = new (std::nothrow) MftBox(created);
        if (!nb) { created->Release(); return E_OUTOFMEMORY; }
        MftBox *use = nullptr, *discard = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (!object_) { object_ = nb; use = object_; use->pin(); }
            else { use = object_; use->pin(); discard = nb; }
        }
        if (discard) discard->unpin();
        hr = static_cast<IMFTransform_ *>(use->p)->QueryInterface(iid, out);
        use->unpin();
        return hr;
    }
    HRESULT WINAPI ShutdownObject() override
    {
        MftBox *obj = nullptr;
        { tt::ScopedLock l(lock_); obj = object_; object_ = nullptr; }
        if (obj) {
            IMFShutdown_ *sd = nullptr;
            if (obj->p->QueryInterface(IID_IMFShutdown, (void **)&sd) >= 0 && sd) { sd->Shutdown(); sd->Release(); }
            obj->unpin();
        }
        return S_OK;
    }
    HRESULT WINAPI DetachObject() override
    {
        MftBox *obj = nullptr;
        { tt::ScopedLock l(lock_); obj = object_; object_ = nullptr; }
        if (obj) obj->unpin();
        return S_OK;
    }
};

std::vector<MFT_REGISTER_TYPE_INFO_> types_of(const MftInfo &m, bool in)
{
    std::vector<MFT_REGISTER_TYPE_INFO_> v;
    for (const GUID *const *g = in ? m.in : m.out; *g; g++) v.push_back({ m.video ? MFMediaType_Video : MFMediaType_Audio, **g });
    return v;
}

/* the registry entries MFTRegister wrote for a category */
void registry_mfts(const GUID &category, std::vector<Candidate> *out)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *enum_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
    typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    open_t open = (open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    enum_t enumk = (enum_t)tt_builtin_lookup("advapi32", "RegEnumKeyExW");
    query_t query = (query_t)tt_builtin_lookup("advapi32", "RegQueryValueExW");
    close_t closek = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!open || !enumk || !query || !closek) return;
    char path[256];
    snprintf(path, sizeof path, "Software\\Classes\\MediaFoundation\\Transforms\\Categories\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             category.d1, category.d2, category.d3, category.d4[0], category.d4[1], category.d4[2], category.d4[3], category.d4[4], category.d4[5], category.d4[6], category.d4[7]);
    WCHAR *wpath = tt_u2w(path, -1);
    HANDLE cat = nullptr;
    LONG r = open((HANDLE)(ULONG_PTR)0x80000002, wpath, 0, 0x20019 /* KEY_READ */, &cat);
    free(wpath);
    if (r) return;
    for (DWORD i = 0;; i++) {
        WCHAR name[64]; DWORD n = 64;
        if (enumk(cat, i, name, &n, nullptr, nullptr, nullptr, nullptr)) break;
        char *u = tt_w2u(name, -1);
        Candidate c;
        unsigned d[11];
        bool ok = sscanf(u, "{%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}", &d[0], &d[1], &d[2], &d[3], &d[4], &d[5], &d[6], &d[7], &d[8], &d[9], &d[10]) == 11;
        char tpath[160];
        snprintf(tpath, sizeof tpath, "Software\\Classes\\MediaFoundation\\Transforms\\%s", u);
        free(u);
        if (!ok) continue;
        c.clsid = { d[0], (WORD)d[1], (WORD)d[2], { (BYTE)d[3], (BYTE)d[4], (BYTE)d[5], (BYTE)d[6], (BYTE)d[7], (BYTE)d[8], (BYTE)d[9], (BYTE)d[10] } };
        c.category = category;
        c.flags = 1 /* MFT_ENUM_FLAG_SYNCMFT */;
        WCHAR *wt = tt_u2w(tpath, -1);
        HANDLE k = nullptr;
        r = open((HANDLE)(ULONG_PTR)0x80000002, wt, 0, 0x20019, &k);
        free(wt);
        if (r) continue;
        BYTE buf[4096]; DWORD type, size = sizeof buf;
        if (!query(k, nullptr, nullptr, &type, buf, &size) && type == 1) { char *s = tt_w2u((WCHAR *)buf, -1); c.name = s; free(s); }
        static const WCHAR in_types[] = { 'I', 'n', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 }, out_types[] = { 'O', 'u', 't', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 },
                           flagsv[] = { 'M', 'F', 'T', 'F', 'l', 'a', 'g', 's', 0 };
        size = sizeof buf;
        if (!query(k, in_types, nullptr, &type, buf, &size)) c.in.assign((MFT_REGISTER_TYPE_INFO_ *)buf, (MFT_REGISTER_TYPE_INFO_ *)(buf + size / sizeof(MFT_REGISTER_TYPE_INFO_) * sizeof(MFT_REGISTER_TYPE_INFO_)));
        size = sizeof buf;
        if (!query(k, out_types, nullptr, &type, buf, &size)) c.out.assign((MFT_REGISTER_TYPE_INFO_ *)buf, (MFT_REGISTER_TYPE_INFO_ *)(buf + size / sizeof(MFT_REGISTER_TYPE_INFO_) * sizeof(MFT_REGISTER_TYPE_INFO_)));
        DWORD f = 0; size = 4;
        if (!query(k, flagsv, nullptr, &type, (BYTE *)&f, &size) && f) c.flags = f;
        closek(k);
        out->push_back(c);
    }
    closek(cat);
}

bool type_match(const std::vector<MFT_REGISTER_TYPE_INFO_> &list, const MFT_REGISTER_TYPE_INFO_ *want)
{
    if (!want) return true;
    static const GUID null = {};
    for (auto &t : list)
        if ((tt_guid_eq(want->guidMajorType, null) || tt_guid_eq(t.guidMajorType, want->guidMajorType)) &&
            (tt_guid_eq(want->guidSubtype, null) || tt_guid_eq(t.guidSubtype, want->guidSubtype))) return true;
    return false;
}

/* candidates in Windows' order: local registrations, then the system's (builtin and registry) */
std::vector<Candidate> enumerate(const GUID &category, UINT32 flags, const MFT_REGISTER_TYPE_INFO_ *in, const MFT_REGISTER_TYPE_INFO_ *out)
{
    static const GUID null = {};
    if (!(flags & 0x3F)) flags |= 1 | 0x10 | 0x40;   /* SYNCMFT | LOCALMFT | SORTANDFILTER */
    std::vector<Candidate> all, res;
    if (flags & 0x10) {
        tt::ScopedLock l(local_lock);
        for (auto &c : local_mfts) if (tt_guid_eq(category, null) || tt_guid_eq(c.category, category)) { all.push_back(c); if (c.factory) c.factory->pin(); }
    }
    const size_t locals = all.size();
    for (auto &m : builtin_mfts) {
        if (!tt_guid_eq(category, null) && !tt_guid_eq(*m.category, category)) continue;
        bool dup = false;   /* a local registration of a builtin CLSID replaces it */
        for (size_t i = 0; i < locals; i++) if (tt_guid_eq(all[i].clsid, *m.clsid)) dup = true;
        if (dup) continue;
        Candidate c;
        c.clsid = *m.clsid; c.category = *m.category; c.name = m.name; c.flags = 1;
        c.in = types_of(m, true); c.out = types_of(m, false);
        all.push_back(c);
    }
    std::vector<Candidate> reg;
    if (!tt_guid_eq(category, null)) registry_mfts(category, &reg);
    for (auto &c : reg) {
        bool dup = false;
        for (auto &x : all) if (tt_guid_eq(x.clsid, c.clsid)) dup = true;
        if (!dup) all.push_back(c);
    }
    for (auto &c : all) {
        bool kind = c.factory ? (flags & 0x10) != 0 : ((c.flags & 0x7) ? (c.flags & 0x7 & flags) != 0 : (flags & 1) != 0);
        bool blocked = (flags & 0x40) && !tt_guid_eq(c.clsid, null) && tt_mf_plugin_is_disabled(0 /* MF_Plugin_Type_MFT */, c.clsid);
        if (kind && !blocked && type_match(c.in, in) && type_match(c.out, out)) res.push_back(c);
        else if (c.factory) c.factory->unpin();
    }
    return res;
}
}   /* namespace */

static WINAPI HRESULT tt_MFTEnumEx(GUID category, UINT32 flags, const MFT_REGISTER_TYPE_INFO_ *in, const MFT_REGISTER_TYPE_INFO_ *out,
                                   IMFActivate_ ***activates, UINT32 *count)
{
    if (!activates || !count) return E_POINTER;
    *activates = nullptr; *count = 0;
    std::vector<Candidate> c = enumerate(category, flags, in, out);
    if (c.empty()) return S_OK;
    *activates = (IMFActivate_ **)tt_heap_alloc(c.size() * sizeof(IMFActivate_ *), false);
    if (!*activates) {
        for (size_t j = 0; j < c.size(); j++) if (c[j].factory) c[j].factory->unpin();
        return E_OUTOFMEMORY;
    }
    for (size_t i = 0; i < c.size(); i++) {
        auto *a = new (std::nothrow) MftActivate(c[i]);
        if (!a) {
            for (size_t j = 0; j < i; j++) (*activates)[j]->Release();
            for (size_t j = i; j < c.size(); j++) if (c[j].factory) c[j].factory->unpin();
            tt_heap_free(*activates);
            *activates = nullptr;
            return E_OUTOFMEMORY;
        }
        (*activates)[i] = a;
        if (c[i].factory) c[i].factory->unpin();
    }
    *count = (UINT32)c.size();
    return S_OK;
}
static WINAPI HRESULT tt_MFTEnum2(GUID category, UINT32 flags, const MFT_REGISTER_TYPE_INFO_ *in, const MFT_REGISTER_TYPE_INFO_ *out,
                                  IMFAttributes_ *attrs, IMFActivate_ ***activates, UINT32 *count)
{
    (void)attrs;   /* MFT_ENUM_ADAPTER_LUID: hardware MFTs only, which Titania has none of */
    return tt_MFTEnumEx(category, flags, in, out, activates, count);
}
static WINAPI HRESULT tt_MFTEnum(GUID category, UINT32 flags, const MFT_REGISTER_TYPE_INFO_ *in, const MFT_REGISTER_TYPE_INFO_ *out,
                                 IMFAttributes_ *attrs, GUID **clsids, UINT32 *count)
{
    (void)flags; (void)attrs;
    if (!clsids || !count) return E_POINTER;
    *clsids = nullptr; *count = 0;
    std::vector<Candidate> c = enumerate(category, 1 /* SYNCMFT: MFTEnum lists registered synchronous MFTs */, in, out);
    if (c.empty()) return S_OK;
    *clsids = (GUID *)tt_heap_alloc(c.size() * sizeof(GUID), false);
    if (!*clsids) return E_OUTOFMEMORY;
    for (size_t i = 0; i < c.size(); i++) (*clsids)[i] = c[i].clsid;
    *count = (UINT32)c.size();
    return S_OK;
}
static bool registry_mft_by_clsid(const GUID &clsid, Candidate *out)
{
    tt_reg_system reg_sys_;
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    open_t open = (open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    query_t query = (query_t)tt_builtin_lookup("advapi32", "RegQueryValueExW");
    close_t closek = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!open || !query || !closek) return false;
    char tpath[160];
    snprintf(tpath, sizeof tpath, "Software\\Classes\\MediaFoundation\\Transforms\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             clsid.d1, clsid.d2, clsid.d3, clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3], clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7]);
    WCHAR *wt = tt_u2w(tpath, -1);
    HANDLE k = nullptr;
    LONG r = wt ? open((HANDLE)(ULONG_PTR)0x80000002, wt, 0, 0x20019, &k) : 1;
    free(wt);
    if (r) return false;
    Candidate c;
    c.clsid = clsid;
    c.flags = 1;
    BYTE buf[4096]; DWORD type = 0, size = sizeof(buf) - sizeof(WCHAR);
    if (!query(k, nullptr, nullptr, &type, buf, &size) && type == 1) {
        DWORD wlen = (size <= sizeof(buf) - sizeof(WCHAR)) ? (size / sizeof(WCHAR)) : 0;
        buf[wlen * sizeof(WCHAR)] = 0;
        buf[wlen * sizeof(WCHAR) + 1] = 0;
        char *s = tt_w2u((WCHAR *)buf, -1);
        if (s) { c.name = s; free(s); }
    }
    static const WCHAR in_types[] = { 'I', 'n', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 };
    static const WCHAR out_types[] = { 'O', 'u', 't', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 };
    static const WCHAR flagsv[] = { 'M', 'F', 'T', 'F', 'l', 'a', 'g', 's', 0 };
    size = sizeof buf;
    if (!query(k, in_types, nullptr, &type, buf, &size) && type == 3)
        c.in.assign((MFT_REGISTER_TYPE_INFO_ *)buf, (MFT_REGISTER_TYPE_INFO_ *)(buf + size / sizeof(MFT_REGISTER_TYPE_INFO_) * sizeof(MFT_REGISTER_TYPE_INFO_)));
    size = sizeof buf;
    if (!query(k, out_types, nullptr, &type, buf, &size) && type == 3)
        c.out.assign((MFT_REGISTER_TYPE_INFO_ *)buf, (MFT_REGISTER_TYPE_INFO_ *)(buf + size / sizeof(MFT_REGISTER_TYPE_INFO_) * sizeof(MFT_REGISTER_TYPE_INFO_)));
    DWORD f = 0; size = 4;
    if (!query(k, flagsv, nullptr, &type, (BYTE *)&f, &size) && type == 4 && size == 4 && f) c.flags = f;
    closek(k);
    *out = std::move(c);
    return true;
}

static WINAPI HRESULT tt_MFTGetInfo(GUID clsid, WCHAR **name, MFT_REGISTER_TYPE_INFO_ **in, UINT32 *nin, MFT_REGISTER_TYPE_INFO_ **out, UINT32 *nout, IMFAttributes_ **attrs)
{
    if (name) *name = nullptr;
    if (in) *in = nullptr;
    if (nin) *nin = 0;
    if (out) *out = nullptr;
    if (nout) *nout = 0;
    if (attrs) *attrs = nullptr;
    static const GUID MFT_CATEGORY_OTHER_ = { 0x90175d57, 0xb7ea, 0x4901, { 0xae, 0xb3, 0x93, 0x3a, 0x87, 0x47, 0x75, 0x6f } };
    const GUID *const cats[] = { &MFT_CATEGORY_VIDEO_DECODER, &MFT_CATEGORY_AUDIO_DECODER, &MFT_CATEGORY_VIDEO_PROCESSOR, &MFT_CATEGORY_VIDEO_EFFECT,
                                 &MFT_CATEGORY_AUDIO_EFFECT, &MFT_CATEGORY_VIDEO_ENCODER, &MFT_CATEGORY_AUDIO_ENCODER, &MFT_CATEGORY_OTHER_ };
    Candidate found; bool have = false;
    for (const GUID *cat : cats) {
        std::vector<Candidate> c = enumerate(*cat, 0x3F, nullptr, nullptr);
        for (auto &x : c) { if (!have && tt_guid_eq(x.clsid, clsid)) { found = x; have = true; if (found.factory) found.factory->pin(); } if (x.factory) x.factory->unpin(); }
        if (have) break;
    }
    if (!have) have = registry_mft_by_clsid(clsid, &found);
    if (!have) return (HRESULT)0x80070002;   /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    if (found.factory) found.factory->unpin();
    WCHAR *name_out = nullptr;
    MFT_REGISTER_TYPE_INFO_ *in_out = nullptr, *out_out = nullptr;
    IMFAttributes_ *attr_out = nullptr;
    if (name) {
        WCHAR *w = tt_u2w(found.name.c_str(), -1);
        if (!w) return E_OUTOFMEMORY;
        size_t n = (tt_wcslen(w) + 1) * 2;
        name_out = (WCHAR *)tt_heap_alloc(n, false);
        if (!name_out) { free(w); return E_OUTOFMEMORY; }
        memcpy(name_out, w, n);
        free(w);
    }
    auto copy = [](const std::vector<MFT_REGISTER_TYPE_INFO_> &v, MFT_REGISTER_TYPE_INFO_ **p, UINT32 *n) -> bool {
        if (!p) { if (n) *n = 0; return true; }
        if (n) *n = (UINT32)v.size();
        if (v.empty()) return true;
        *p = (MFT_REGISTER_TYPE_INFO_ *)tt_heap_alloc(v.size() * sizeof v[0], false);
        if (!*p) return false;
        memcpy(*p, v.data(), v.size() * sizeof v[0]);
        return true;
    };
    bool ok = copy(found.in, in ? &in_out : nullptr, nin) && copy(found.out, out ? &out_out : nullptr, nout);
    if (ok && attrs) ok = tt_mf_create_attributes(&attr_out) >= 0 && attr_out != nullptr;
    if (!ok) {
        if (name_out) tt_heap_free(name_out);
        if (in_out) tt_heap_free(in_out);
        if (out_out) tt_heap_free(out_out);
        if (attr_out) attr_out->Release();
        if (nin) *nin = 0;
        if (nout) *nout = 0;
        return E_OUTOFMEMORY;
    }
    if (name) *name = name_out;
    if (in) *in = in_out;
    if (out) *out = out_out;
    if (attrs) *attrs = attr_out;
    return S_OK;
}
static HRESULT register_local(tt::IUnknown *factory, const GUID &clsid, const GUID &category, const WCHAR *name, UINT32 flags,
                              UINT32 nin, const MFT_REGISTER_TYPE_INFO_ *in, UINT32 nout, const MFT_REGISTER_TYPE_INFO_ *out)
{
    if (nin > 65536 || nout > 65536) return E_INVALIDARG;
    if ((nin && (!in || !tt_mem_readable(in, (size_t)nin * sizeof(*in)))) ||
        (nout && (!out || !tt_mem_readable(out, (size_t)nout * sizeof(*out)))))
        return E_INVALIDARG;
    size_t nlen = 0;
    if (name && !tt_safe_wcsnlen(name, 4096, &nlen)) return E_INVALIDARG;
    Candidate c;
    c.clsid = clsid; c.category = category; c.flags = flags ? flags : 1;
    if (name) { char *s = tt_w2u(name, (int)nlen); if (s) { c.name = s; free(s); } }
    if (nin) c.in.assign(in, in + nin);
    if (nout) c.out.assign(out, out + nout);
    if (factory) {
        c.factory = new (std::nothrow) MftBox(factory);
        if (!c.factory) return E_OUTOFMEMORY;
        factory->AddRef();
    }
    tt::ScopedLock l(local_lock);
    local_mfts.push_back(c);
    return S_OK;
}
/* removes the local registrations match() selects; HRESULT_FROM_WIN32(ERROR_NOT_FOUND) when there is none */
template <class F> static HRESULT unregister_local(F match)
{
    std::vector<MftBox *> drop;
    bool found = false;
    {
        tt::ScopedLock l(local_lock);
        for (size_t i = 0; i < local_mfts.size();) {
            if (!match(local_mfts[i])) { i++; continue; }
            if (local_mfts[i].factory) drop.push_back(local_mfts[i].factory);
            local_mfts.erase(local_mfts.begin() + i);
            found = true;
        }
    }
    for (auto *f : drop) f->unpin();
    return found ? S_OK : (HRESULT)0x80070490;
}
static WINAPI HRESULT tt_MFTRegisterLocal(tt::IUnknown *factory, const GUID *category, const WCHAR *name, UINT32 flags, UINT32 nin,
                                          const MFT_REGISTER_TYPE_INFO_ *in, UINT32 nout, const MFT_REGISTER_TYPE_INFO_ *out)
{
    if (!factory || !tt_mem_readable(factory, sizeof(void *))) return E_POINTER;
    if (!category || !tt_mem_readable(category, sizeof(*category))) return E_INVALIDARG;
    return register_local(factory, GUID{}, *category, name, flags, nin, in, nout, out);
}
/* activation creates the CLSID through COM (a class the program registered, or a builtin) */
static WINAPI HRESULT tt_MFTRegisterLocalByCLSID(const GUID *clsid, const GUID *category, const WCHAR *name, UINT32 flags, UINT32 nin,
                                                 const MFT_REGISTER_TYPE_INFO_ *in, UINT32 nout, const MFT_REGISTER_TYPE_INFO_ *out)
{
    if (!clsid || !category || !tt_mem_readable(clsid, sizeof(*clsid)) || !tt_mem_readable(category, sizeof(*category)))
        return E_POINTER;
    static const GUID zero_guid = {};
    if (tt_guid_eq(*clsid, zero_guid) || tt_guid_eq(*category, zero_guid)) return E_INVALIDARG;
    return register_local(nullptr, *clsid, *category, name, flags, nin, in, nout, out);
}
/* NULL unregisters every local MFT, by factory and by CLSID */
static WINAPI HRESULT tt_MFTUnregisterLocal(tt::IUnknown *factory)
{
    HRESULT hr = unregister_local([factory](const Candidate &c) { return !factory || (c.factory && c.factory->p == factory); });
    return factory ? hr : S_OK;
}
/* every local MFT of the process goes (MFTUnregisterLocal(NULL)) */
static WINAPI HRESULT tt_MFClearLocalMFTs(void) { return tt_MFTUnregisterLocal(nullptr); }
/* the CLSID is passed by value */
static WINAPI HRESULT tt_MFTUnregisterLocalByCLSID(GUID clsid)
{
    return unregister_local([&clsid](const Candidate &c) { return !c.factory && tt_guid_eq(c.clsid, clsid); });
}

static WINAPI HRESULT tt_MFCreateTransformActivate(IMFActivate_ **out)
{
    if (!out) return E_POINTER;
    *out = new (std::nothrow) MftActivate;
    return *out ? S_OK : E_OUTOFMEMORY;
}

TT_EXPORTS("mfplat", mfplat_mft,
    TT_X(MFTEnumEx), TT_X(MFTEnum2), TT_X(MFTEnum), TT_X(MFTGetInfo), TT_X(MFTRegisterLocal), TT_X(MFTUnregisterLocal), TT_X(MFClearLocalMFTs),
    TT_X(MFTRegisterLocalByCLSID), TT_X(MFTUnregisterLocalByCLSID), TT_X(MFCreateTransformActivate))
