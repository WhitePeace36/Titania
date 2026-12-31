/*
 * FFmpeg for Media Foundation (src/mfav.cpp): the libraries are opened at run time with the sonames of
 * the headers Titania was built with (where from: src/ffmpeg_libs.h). Shared by the source reader
 * (mfreader.cpp), the media source (mfsource.cpp) and the decoder/converter transforms
 * (mftransform.cpp): codec <-> media type maps, the native media type of a demuxed stream,
 * H.264/HEVC length-prefixed -> Annex B, and the conversion of decoded frames to an uncompressed
 * output type.
 */
#pragma once
#include "mf.h"
#ifdef TT_HAVE_FFMPEG
#include "ffmpeg_libs.h"
#include "util/overread.h"
#include "util/av_palette.h"
extern "C" {
#include <libavformat/avformat.h>
#include <libavcodec/avcodec.h>
#include <libswscale/swscale.h>
#include <libswresample/swresample.h>
#include <libavutil/imgutils.h>
#include <libavutil/channel_layout.h>
#include <libavutil/opt.h>
#include <libavutil/audio_fifo.h>
#include <libavutil/hwcontext.h>
}
#include <vector>

#define TT_AV_FUNCS(X) \
    X(avf, avformat_open_input) X(avf, avformat_find_stream_info) X(avf, avformat_close_input) X(avf, av_read_frame) \
    X(avf, av_seek_frame) X(avf, avformat_alloc_context) X(avf, avio_alloc_context) X(avf, avio_context_free) \
    X(avc, avcodec_find_decoder) X(avc, avcodec_alloc_context3) X(avc, avcodec_parameters_to_context) X(avc, avcodec_open2) \
    X(avc, avcodec_send_packet) X(avc, avcodec_receive_frame) X(avc, avcodec_free_context) X(avc, avcodec_flush_buffers) \
    X(avc, av_packet_alloc) X(avc, av_packet_free) X(avc, av_packet_unref) X(avc, av_packet_ref) X(avc, av_new_packet) X(avc, av_packet_new_side_data) \
    X(avu, av_log_set_level) X(avu, av_dict_get) X(avu, av_frame_alloc) X(avu, av_frame_free) X(avu, av_frame_unref) X(avu, av_frame_ref) X(avu, av_frame_copy_props) X(avu, av_malloc) X(avu, av_free) \
    X(avu, av_mallocz) X(avu, av_channel_layout_default) X(avu, av_channel_layout_from_mask) X(avu, av_channel_layout_uninit) X(avu, av_channel_layout_copy) \
    X(avu, av_image_get_buffer_size) X(avu, av_image_fill_arrays) X(avu, av_image_fill_linesizes) X(avu, av_get_bytes_per_sample) \
    X(sws, sws_getContext) X(sws, sws_scale) X(sws, sws_freeContext) \
    X(swr, swr_alloc_set_opts2) X(swr, swr_init) X(swr, swr_convert) X(swr, swr_free) X(swr, swr_get_out_samples) X(swr, swr_get_delay) \
    X(avf, avformat_alloc_output_context2) X(avf, av_guess_format) X(avf, avformat_new_stream) X(avf, avformat_write_header) \
    X(avf, av_interleaved_write_frame) X(avf, av_write_trailer) X(avf, avformat_free_context) \
    X(avc, avcodec_find_encoder) X(avc, avcodec_find_encoder_by_name) X(avc, avcodec_send_frame) X(avc, avcodec_receive_packet) \
    X(avc, avcodec_parameters_from_context) X(avc, av_packet_rescale_ts) \
    X(avu, av_frame_get_buffer) X(avu, av_opt_set) X(avu, av_rescale_q) X(avu, av_audio_fifo_alloc) X(avu, av_audio_fifo_write) \
    X(avu, av_audio_fifo_read) X(avu, av_audio_fifo_size) X(avu, av_audio_fifo_free) X(avu, av_samples_set_silence)

#define TT_AV_HW_FUNCS(X) \
    X(avu, av_hwdevice_ctx_create) X(avu, av_hwframe_transfer_data) X(avu, av_hwframe_ctx_alloc) \
    X(avu, av_hwframe_ctx_init) X(avu, av_hwframe_get_buffer) X(avu, av_buffer_ref) X(avu, av_buffer_unref) \
    X(avc, avcodec_get_hw_config)
struct TtAv {
#define TT_AV_DECL(lib, fn) decltype(&::fn) fn;
    TT_AV_FUNCS(TT_AV_DECL)
    TT_AV_HW_FUNCS(TT_AV_DECL)
#undef TT_AV_DECL
    bool ok;
    bool hw_ok;
};
extern TtAv av;
bool tt_av_load(void);   /* false: FFmpeg is missing */

/* Initialize an AVChannelLayout from a Windows speaker mask when valid for `ch`, else FFmpeg's default. */
static inline void tt_av_set_ch_layout(AVChannelLayout *out, int ch, uint64_t mask)
{
    memset(out, 0, sizeof(*out));
    if (mask && ch > 0 && (int)__builtin_popcountll(mask) == ch && av.av_channel_layout_from_mask &&
        av.av_channel_layout_from_mask(out, mask) == 0)
        return;
    av.av_channel_layout_default(out, ch);
}

/* Opt-in / auto-probed VA-API & Vulkan Video hardware acceleration with transparent SW fallback.
 * Never opens or blocks when /dev/dri/renderD* is absent (e.g. headless bwrap) or TITANIA_HWVIDEO=0. */
AVBufferRef *tt_av_hw_device(AVHWDeviceType *type_out = nullptr);
bool tt_av_hw_attach_decoder(AVCodecContext *c, const AVCodec *codec);
void tt_av_hw_detach_decoder(AVCodecContext *c);
bool tt_av_hw_download_frame(AVFrame *hw_or_sw, AVFrame *sw_tmp);
const AVCodec *tt_av_hw_find_encoder(AVCodecID id, bool *is_vaapi);
bool tt_av_hw_init_vaapi_encoder(AVCodecContext *c, int w, int h);
bool tt_av_hw_upload_frame(AVCodecContext *c, AVFrame *sw_nv12, AVFrame *hw_out);

/* opens a container from a URL/path or an IMFByteStream (custom I/O) and reads the stream info:
 * S_OK, 0x80070002 (file not found) or MF_E_UNSUPPORTED_BYTESTREAM_TYPE */
HRESULT tt_av_open(const char *url, IMFByteStream_ *bs, AVFormatContext **fmt, AVIOContext **io);
void tt_av_close(AVFormatContext **fmt, AVIOContext **io);
/* True for ISO-BMFF (MP4/MOV) containers, whose Win11 MPEG4MediaSource orders audio before video. */
static inline bool tt_av_is_mp4_format(const AVFormatContext *fmt)
{
    const char *name = (fmt && fmt->iformat) ? fmt->iformat->name : nullptr;
    return name && (strstr(name, "mp4") != nullptr || strstr(name, "mov") != nullptr);
}

GUID tt_av_video_subtype(AVCodecID id, uint32_t tag);
GUID tt_av_audio_subtype(AVCodecID id, int *bits);
/* the decoder for a compressed subtype (AV_CODEC_ID_NONE: none) */
AVCodecID tt_av_codec_of(const GUID &major, const GUID &sub);
/* the FFmpeg pixel format of an uncompressed video subtype (AV_PIX_FMT_NONE: not one) */
AVPixelFormat tt_av_pixel_format(const GUID &sub, bool *swap_uv);

/* length-prefixed (MP4/MKV) H.264 or HEVC -> Annex B start codes, as Windows' sources deliver them */
struct TtAvAnnexB {
    int nal_len = 0;                  /* 0: the packets are not length-prefixed */
    std::vector<uint8_t> header;      /* parameter sets as Annex B (MF_MT_MPEG_SEQUENCE_HEADER) */
    void init(AVCodecID id, const uint8_t *extra, int size);
    void convert(const uint8_t *p, int n, std::vector<uint8_t> *out, bool key) const;
};
/* the native (compressed or PCM) media type of a demuxed stream */
IMFMediaType_ *tt_av_native_type(AVStream *st, const TtAvAnnexB *annexb);

/* an uncompressed output format and the scaler/resampler that produces it */
struct TtAvOut {
    bool video = false;
    AVPixelFormat pix = AV_PIX_FMT_NONE; bool swap_uv = false; int w = 0, h = 0;
    bool flip_out = false;
    int src_x = 0, src_y = 0, src_w = 0, src_h = 0;   /* optional source aperture crop (0 = full frame) */
    int dst_x = 0, dst_y = 0, dst_w = 0, dst_h = 0;   /* optional output aperture rect (0 = full frame) */
    AVSampleFormat sfmt = AV_SAMPLE_FMT_NONE; int rate = 0, channels = 0; UINT channel_mask = 0;
    SwsContext *sws = nullptr; int sws_w = 0, sws_h = 0, sws_dw = 0, sws_dh = 0, sws_fmt = -1;
    SwrContext *swr = nullptr;
    std::vector<uint8_t> scale_tmp;   /* reused scratch for tt_av_scale padded-row path */
    LONGLONG next_ts = -1;            /* audio: for frames without a timestamp */
    void reset();                     /* drops the scaler/resampler state (seek, flush) */
    void set_format(const TtAvOut &o)  /* takes the output format of `o` (not its state) */
    {
        reset();
        video = o.video; pix = o.pix; swap_uv = o.swap_uv; w = o.w; h = o.h;
        flip_out = o.flip_out;
        src_x = o.src_x; src_y = o.src_y; src_w = o.src_w; src_h = o.src_h;
        dst_x = o.dst_x; dst_y = o.dst_y; dst_w = o.dst_w; dst_h = o.dst_h;
        sfmt = o.sfmt; rate = o.rate; channels = o.channels; channel_mask = o.channel_mask;
    }
    ~TtAvOut() { reset(); }
};
/* completes the requested uncompressed type `want` from the native one (size, rate, channels,
 * stride, sample size...) and fills `o`; MF_E_INVALIDMEDIATYPE if it is not one Titania produces */
HRESULT tt_av_output_type(IMFMediaType_ *want, IMFMediaType_ *native, TtAvOut *o, IMFMediaType_ **full);
/* the decoded frame (timestamps in `tb`) as a sample of the output type; flip: bottom-up RGB */
HRESULT tt_av_convert(TtAvOut &o, AVFrame *f, AVRational tb, AVRational fps, IMFSample_ **out, bool flip);
static inline HRESULT tt_av_convert(TtAvOut &o, AVFrame *f, AVRational tb, AVRational fps, IMFSample_ **out) { return tt_av_convert(o, f, tb, fps, out, o.flip_out); }
/* converts a decoded video frame directly into a reusable byte buffer (skips CPU IMFMediaBuffer alloc on DXGI path) */
HRESULT tt_av_convert_video_raw(TtAvOut &o, AVFrame *f, AVRational tb, AVRational fps, tt::TryBuf &dst_buf, LONGLONG *ts_out, LONGLONG *dur_out, bool flip);
/* sws_scale of a whole frame into a `dw` x `dh` image of `pix` that touches only the image's own bytes. The source
 * must be readable TT_OVERREAD bytes past its end (FFmpeg's frames are; the program's memory: util/overread.h) */
void tt_av_scale(SwsContext *c, const uint8_t *const src[4], const int src_lines[4], int src_h,
                 AVPixelFormat pix, int dw, int dh, uint8_t *const dst[4], const int dst_lines[4],
                 std::vector<uint8_t> *scratch = nullptr);
/* tt_overread_guard for an image locked at `scan0`/`pitch` (4:2:0 chroma follows the luma): the new scan0, nullptr
 * when the image is not readable */
BYTE *tt_av_guard_2d(AVPixelFormat pix, int w, int h, BYTE *scan0, LONG pitch, std::vector<uint8_t> &keep);
LONGLONG tt_av_to_100ns(int64_t t, AVRational tb);
/* uncompressed video without FFmpeg's rawvideo decoder (Titania's bundled FFmpeg has none): the
 * pixel format of an AVI BI_RGB (16/24/32-bit) or YUV FourCC stream (AV_PIX_FMT_NONE: not one), and a
 * packet of it as a frame over the packet's bytes (false: not such a stream, or a short packet) */
AVPixelFormat tt_av_raw_format(const AVCodecParameters *cp, bool *swap_uv = nullptr);
bool tt_av_raw_frame(const AVCodecParameters *cp, const AVPacket *pkt, AVFrame *f);
HRESULT tt_av_sample(const uint8_t *data, size_t n, LONGLONG ts, LONGLONG dur, IMFSample_ **out);
/* the container and the demuxed streams of a reader made by tt_mf_create_reader (src/mfreader.cpp) */
AVFormatContext *tt_mf_reader_format(IMFSourceReader_ *r);
AVStream *tt_mf_reader_stream(IMFSourceReader_ *r, DWORD index);
#endif
