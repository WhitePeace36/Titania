/*
 * Compressed XAudio2 source formats decoded with FFmpeg (libavcodec, loaded with dlopen like the
 * Media Foundation source reader, so Titania starts without it):
 *   - xWMA: WAVE_FORMAT_WMAUDIO2 (WMA v2) and WAVE_FORMAT_WMAUDIO3 (WMA Pro), one nBlockAlign-sized
 *     packet at a time;
 *   - XMA2 (WAVE_FORMAT_XMA2, XMA2WAVEFORMATEX), 2048-byte packets, when FFmpeg has the decoder.
 * The decoder setup the formats leave implicit follows what Microsoft's encoders write: a plain
 * xWMA WAVEFORMATEX (cbSize 0) is WMA v2 with exponent VLCs, the bit reservoir and variable block
 * lengths; a WMAUDIO2WAVEFORMAT/WMAUDIO3WAVEFORMAT tail (as in ASF files) is used as given.
 */
#include "titania.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <limits.h>
#include <new>

struct tt_xa_codec;
void tt_xa_codec_close(tt_xa_codec *c);

#ifdef TT_HAVE_FFMPEG
#include <dlfcn.h>
#include "ffmpeg_libs.h"
extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/channel_layout.h>
}

namespace {
#define XA_AV_FUNCS(X) \
    X(avc, avcodec_find_decoder) X(avc, avcodec_alloc_context3) X(avc, avcodec_open2) X(avc, avcodec_send_packet) \
    X(avc, avcodec_receive_frame) X(avc, avcodec_free_context) X(avc, avcodec_flush_buffers) X(avc, av_packet_alloc) \
    X(avc, av_packet_free) X(avu, av_frame_alloc) X(avu, av_frame_free) X(avu, av_malloc) X(avu, av_channel_layout_default) \
    X(avu, av_log_set_level)
struct XaAv {
#define DECL(lib, fn) decltype(&::fn) fn;
    XA_AV_FUNCS(DECL)
#undef DECL
    bool ok;
};
XaAv xav;
pthread_once_t xav_once = PTHREAD_ONCE_INIT;
void xav_load()
{
    void *const *l = tt_av_libs(TT_AV_CODEC);   /* libavcodec is enough; logs once when FFmpeg is missing */
    if (!l) { TT_TRACE("xaudio2: no FFmpeg: xWMA/XMA voices are unavailable\n"); return; }
    void *avu = l[TT_AVU], *avc = l[TT_AVC];
    bool all = true;
#define LOAD(lib, fn) xav.fn = (decltype(xav.fn))dlsym(lib, #fn); if (!xav.fn) all = false;
    XA_AV_FUNCS(LOAD)
#undef LOAD
    if (all && !tt_debug) xav.av_log_set_level(AV_LOG_ERROR);
    xav.ok = all;
}
} // namespace

struct tt_xa_codec {
    AVCodecContext *ctx = nullptr;
    AVPacket *pkt = nullptr;
    AVFrame *frm = nullptr;
    unsigned ch = 0;
    uint8_t *padded = nullptr;
    size_t padded_cap = 0;
};

static inline void put_le16(uint8_t *p, unsigned v) { tt_wr16_le(p, (uint16_t)v); }
static inline void put_le32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }

/* a format that cannot be decoded is named once; a game may try it again for every sound */
static bool log_format(WORD tag)   /* 0x161, 0x162, 0x166 */
{
    static unsigned said;
    unsigned bit = 1u << (tag & 31);
    return tt_debug || !(__atomic_fetch_or(&said, bit, __ATOMIC_RELAXED) & bit);
}
tt_xa_codec *tt_xa_codec_open(WORD tag, unsigned ch, unsigned rate, unsigned block, unsigned avg_bytes, unsigned bits, DWORD mask,
                              const BYTE *extra, unsigned extra_len)
{
    pthread_once(&xav_once, xav_load);
    if (!xav.ok) return nullptr;
    AVCodecID id = tag == 0x161 ? AV_CODEC_ID_WMAV2 : tag == 0x162 ? AV_CODEC_ID_WMAPRO : AV_CODEC_ID_XMA2;
    const AVCodec *codec = xav.avcodec_find_decoder(id);
    if (!codec) { if (log_format(tag)) tt_log("xaudio2: this FFmpeg has no decoder for format 0x%x\n", tag); return nullptr; }
    tt_xa_codec *c = new (std::nothrow) tt_xa_codec();
    if (!c) return nullptr;
    c->ch = ch;
    c->ctx = xav.avcodec_alloc_context3(codec);
    if (!c->ctx) { tt_xa_codec_close(c); return nullptr; }   /* out of memory: CreateSourceVoice fails */
    AVCodecContext *x = c->ctx;
    x->sample_rate = (int)rate;
    xav.av_channel_layout_default(&x->ch_layout, (int)ch);
    x->bit_rate = (int64_t)avg_bytes * 8;
    x->block_align = (int)block;
    x->bits_per_coded_sample = (int)bits;
    uint8_t ed[64] = {};
    unsigned n = 0;
    if (tag == 0x161) {
        if (extra_len >= 6) { n = extra_len < 10 ? extra_len : 10; memcpy(ed, extra, n); }   /* WMAUDIO2WAVEFORMAT */
        else { n = 6; put_le16(ed + 4, 0x1F); }   /* xWMA: what Microsoft's xWMA encoder uses */
    } else if (tag == 0x162) {
        if (extra_len >= 18) { n = 18; memcpy(ed, extra, n); }   /* WMAUDIO3WAVEFORMAT */
        else { n = 18; put_le16(ed, bits ? bits : 16); put_le32(ed + 2, mask); put_le16(ed + 14, 0xE0); }
    } else {
        if (extra_len > sizeof ed) extra_len = sizeof ed;
        n = extra_len; memcpy(ed, extra, n);   /* the XMA2WAVEFORMATEX tail */
    }
    if (n) {
        x->extradata = (uint8_t *)xav.av_malloc(n + AV_INPUT_BUFFER_PADDING_SIZE);
        if (!x->extradata) { tt_xa_codec_close(c); return nullptr; }
        memset(x->extradata, 0, n + AV_INPUT_BUFFER_PADDING_SIZE);
        memcpy(x->extradata, ed, n);
        x->extradata_size = (int)n;
    }
    c->pkt = xav.av_packet_alloc();
    c->frm = xav.av_frame_alloc();
    if (xav.avcodec_open2(x, codec, nullptr) < 0 || !c->pkt || !c->frm) {
        if (log_format(tag)) tt_log("xaudio2: FFmpeg cannot decode this format 0x%x (%u ch, %u Hz, block %u)\n", tag, ch, rate, block);
        tt_xa_codec_close(c);
        return nullptr;
    }
    /* Pre-allocate packet staging buffer off-RT so normal xWMA/XMA2 decode does zero realloc on the audio thread. */
    size_t pkt_sz = (tag == 0x166) ? 2048u : (block ? (size_t)block : 2048u);
    size_t init_cap = pkt_sz + AV_INPUT_BUFFER_PADDING_SIZE;
    c->padded = (uint8_t *)malloc(init_cap);
    if (!c->padded) { tt_xa_codec_close(c); return nullptr; }
    c->padded_cap = init_cap;
    return c;
}

/* decodes one packet and appends its samples (interleaved float, the voice's channels) into a fallible
 * caller-owned FloatBuf (out_p/out_n/out_cap); returns frames added or -1. */
int tt_xa_codec_decode(tt_xa_codec *c, const BYTE *data, unsigned len, float **out_p, size_t *out_n, size_t *out_cap)
{
    if (!c || !out_p || !out_n || !out_cap || !c->ctx || !c->pkt || !c->frm || !c->ch) return -1;
    if (data) {
        if (len > (unsigned)(INT_MAX - AV_INPUT_BUFFER_PADDING_SIZE)) return -1;
        size_t need = (size_t)len + AV_INPUT_BUFFER_PADDING_SIZE;
        if (need > c->padded_cap) {
            uint8_t *nb = (uint8_t *)realloc(c->padded, need);
            if (!nb) return -1;
            c->padded = nb;
            c->padded_cap = need;
        }
        if (len && !tt_peek_copy(c->padded, data, len)) return -1;
        memset(c->padded + len, 0, AV_INPUT_BUFFER_PADDING_SIZE);
        c->pkt->data = c->padded;
        c->pkt->size = (int)len;
    } else { c->pkt->data = nullptr; c->pkt->size = 0; }   /* drain */
    int r = xav.avcodec_send_packet(c->ctx, c->pkt);
    if (r < 0 && r != AVERROR(EAGAIN) && r != AVERROR_EOF) return -1;
    int frames = 0;
    while (xav.avcodec_receive_frame(c->ctx, c->frm) >= 0) {
        AVFrame *f = c->frm;
        if (f->nb_samples == 0) continue;
        if (f->nb_samples < 0 || f->ch_layout.nb_channels <= 0 || !f->extended_data) return -1;
        if (f->nb_samples > INT_MAX - frames) return -1;
        unsigned fch = (unsigned)f->ch_layout.nb_channels, ns = (unsigned)f->nb_samples, ch = c->ch;
        size_t base = *out_n, add_floats = 0, new_sz = 0, new_bytes = 0;
        if (!tt::checked_mul((size_t)ns, (size_t)ch, &add_floats) ||
            !tt::checked_add(base, add_floats, &new_sz) ||
            !tt::checked_mul(new_sz, sizeof(float), &new_bytes))
            return -1;
        if (new_sz > *out_cap) {
            size_t cap = *out_cap;
            size_t grow = (cap && cap <= SIZE_MAX / 2u && cap * 2u > new_sz) ? cap * 2u : new_sz;
            size_t grow_bytes = 0;
            float *nb = nullptr;
            if (tt::checked_mul(grow, sizeof(float), &grow_bytes))
                nb = (float *)realloc(*out_p, grow_bytes);
            if (!nb && grow > new_sz) {
                grow = new_sz;
                nb = (float *)realloc(*out_p, new_bytes);
            }
            if (!nb) return -1;
            *out_p = nb;
            *out_cap = grow;
        }
        float *o = *out_p + base;
        if (fch < ch) memset(o, 0, add_floats * sizeof(float));
        bool planar = f->format == AV_SAMPLE_FMT_FLTP || f->format == AV_SAMPLE_FMT_S16P || f->format == AV_SAMPLE_FMT_S32P;
        for (unsigned k = 0; k < ch && k < fch; k++) {
            const uint8_t *src = planar ? f->extended_data[k] : f->extended_data[0];
            if (!src) return -1;
            for (unsigned i = 0; i < ns; i++) {
                size_t idx = planar ? i : (size_t)i * fch + k;
                float v;
                switch (f->format) {
                case AV_SAMPLE_FMT_FLTP: case AV_SAMPLE_FMT_FLT: v = ((const float *)src)[idx]; break;
                case AV_SAMPLE_FMT_S16P: case AV_SAMPLE_FMT_S16: v = ((const int16_t *)src)[idx] / 32768.0f; break;
                case AV_SAMPLE_FMT_S32P: case AV_SAMPLE_FMT_S32: v = (float)((const int32_t *)src)[idx] / 2147483648.0f; break;
                default: v = 0; break;
                }
                o[(size_t)i * ch + k] = v;
            }
        }
        *out_n = new_sz;
        frames += (int)ns;
    }
    return frames;
}

void tt_xa_codec_flush(tt_xa_codec *c) { if (c && c->ctx) xav.avcodec_flush_buffers(c->ctx); }

void tt_xa_codec_close(tt_xa_codec *c)
{
    if (!c) return;
    free(c->padded);
    if (c->ctx) xav.avcodec_free_context(&c->ctx);
    if (c->pkt) xav.av_packet_free(&c->pkt);
    if (c->frm) xav.av_frame_free(&c->frm);
    delete c;
}

#else   /* no FFmpeg headers at build time (the 32-bit runtime) */
tt_xa_codec *tt_xa_codec_open(WORD, unsigned, unsigned, unsigned, unsigned, unsigned, DWORD, const BYTE *, unsigned)
{
    TT_FIXME("xaudio2: built without FFmpeg: xWMA/XMA voices are unavailable\n");
    return nullptr;
}
int tt_xa_codec_decode(tt_xa_codec *, const BYTE *, unsigned, float **, size_t *, size_t *) { return -1; }
void tt_xa_codec_flush(tt_xa_codec *) {}
void tt_xa_codec_close(tt_xa_codec *) {}
#endif
