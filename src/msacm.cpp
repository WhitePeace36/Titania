/*
 * msacm32: the Audio Compression Manager with the codecs Windows ships built in.
 *
 * Codecs (acm.h): CCITT G.711 A-law and u-law (msg711: both directions, also A-law <-> u-law),
 * IMA ADPCM (imaadp32: both directions), Microsoft ADPCM (msadp32: decoding) and the PCM converter
 * (8/16 bits, mono/stereo, any sample rates). They are written from the ITU, IMA and Microsoft
 * format descriptions; Wine's Windows-verified dlls/msacm32/tests/msacm.c pins the observable
 * behaviour (PCM rate conversion picks source frames exactly as Windows does).
 *
 * Streams are synchronous (ACM_STREAMOPENF_ASYNC and filters are ACMERR_NOTPOSSIBLE, as for the
 * built-in drivers). The codecs appear as Windows' four drivers (MS-ADPCM, IMA ADPCM, CCITT G.711,
 * PCM converter) with HACMDRIVERIDs, openable HACMDRIVERs that restrict streams, suggestions,
 * details and enumeration to their own formats, acmDriverEnum/Details/Priority and the format/tag/
 * filter enumerations. Installable drivers (acmDriverAdd by name or function) are not loaded.
 * winmm's wave mapper decodes with the same code (winmm_wave.cpp).
 */
#include "acm.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/nosuspend.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/mpeg_audio.h"
#include "util/unwind_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/io_threads.h"
#include "util/vm_probe.h"
#include <cmath>
#include <set>
#include <vector>
#include <new>
#ifdef TT_HAVE_FFMPEG
#include <dlfcn.h>
#include "ffmpeg_libs.h"
#include "util/sysv_lock.h"
extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/channel_layout.h>
}
#endif

namespace tt_acm {

#pragma pack(push, 1)
struct WFX { WORD tag, ch; DWORD rate, avg; WORD align, bits, cb; };
#pragma pack(pop)

DWORD format_size(WORD tag, WORD ncoef)
{
    switch (tag) {
    case TAG_PCM: return 16;
    case TAG_IMA: return 20;
    case TAG_MSADPCM: return 18 + 4 + 4u * ncoef;
    default: return 18;
    }
}

bool parse(const void *p, Format *f)
{
    if (!p) return false;
    WFX w = {};
    if (!tt_peek_copy(&w, p, sizeof w - 2)) return false;   /* PCMWAVEFORMAT has no cbSize */
    *f = Format();
    f->tag = w.tag; f->channels = w.ch; f->rate = w.rate; f->avg = w.avg; f->align = w.align; f->bits = w.bits;
    if (!w.ch || !w.rate) return false;
    switch (w.tag) {
    case TAG_PCM:
        /* the byte rate must agree too (Win11 26100: acmStreamOpen/acmFormatSuggest give ACMERR_NOTPOSSIBLE) */
        if (!w.bits || w.bits % 8 || w.bits > 32 || w.align != w.ch * w.bits / 8 || w.avg != w.rate * w.align) return false;
        return true;
    case TAG_ALAW: case TAG_MULAW:
        return w.bits == 8 && w.ch <= 2 && w.align == w.ch;
    case TAG_IMA: {
        if (!tt_peek_copy(&w.cb, (const BYTE *)p + 16, 2)) return false;
        if (w.bits != 4 || w.ch > 2 || w.cb < 2 || w.align <= 4 * w.ch || (w.align - 4 * w.ch) % (4 * w.ch)) return false;
        if (!tt_peek_copy(&f->spb, (const BYTE *)p + 18, 2)) return false;
        return f->spb == (w.align - 4 * w.ch) * 8 / (4 * w.ch) + 1;
    }
    case TAG_MSADPCM: {
        if (!tt_peek_copy(&w.cb, (const BYTE *)p + 16, 2)) return false;
        if (w.bits != 4 || w.ch > 2 || w.cb < 4 || w.align <= 7 * w.ch) return false;
        if (!tt_peek_copy(&f->spb, (const BYTE *)p + 18, 2) || !tt_peek_copy(&f->ncoef, (const BYTE *)p + 20, 2)) return false;
        if (!f->ncoef || f->ncoef > 32 || w.cb < 4 + 4 * f->ncoef) return false;
        if (!tt_peek_copy(f->coef, (const BYTE *)p + 22, 4u * f->ncoef)) return false;
        return f->spb == (w.align - 7 * w.ch) * 2 / w.ch + 2;
    }
    }
    return false;
}

/* ------------------------------------------------------------------ G.711 (ITU-T G.711) */

int16_t alaw_to_linear(BYTE a)
{
    a ^= 0x55;
    int seg = (a >> 4) & 7, t = (a & 0x0F) << 4;
    t += seg ? 0x108 : 8;
    if (seg > 1) t <<= seg - 1;
    return (int16_t)(a & 0x80 ? t : -t);
}
int16_t ulaw_to_linear(BYTE u)
{
    u = ~u;
    int t = (((u & 0x0F) << 3) + 0x84) << ((u >> 4) & 7);
    return (int16_t)(u & 0x80 ? 0x84 - t : t - 0x84);
}
BYTE linear_to_alaw(int16_t s)
{
    int v = s >> 3, mask;   /* 13 bits */
    if (v >= 0) mask = 0xD5; else { mask = 0x55; v = -v - 1; }
    static const int seg_end[8] = { 0x1F, 0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF };
    int seg = 0;
    while (seg < 8 && v > seg_end[seg]) seg++;
    if (seg >= 8) return (BYTE)(0x7F ^ mask);
    int a = seg << 4;
    a |= seg < 2 ? (v >> 1) & 0x0F : (v >> seg) & 0x0F;
    return (BYTE)(a ^ mask);
}
BYTE linear_to_ulaw(int16_t s)
{
    int v = s >> 2, mask;   /* 14 bits */
    if (v < 0) { v = -v; mask = 0x7F; } else mask = 0xFF;
    if (v > 8159) v = 8159;
    v += 0x21;
    static const int seg_end[8] = { 0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF, 0x1FFF };
    int seg = 0;
    while (seg < 8 && v > seg_end[seg]) seg++;
    if (seg >= 8) return (BYTE)(0x7F ^ mask);
    return (BYTE)(((seg << 4) | ((v >> (seg + 1)) & 0x0F)) ^ mask);
}

/* ------------------------------------------------------------------ IMA ADPCM (IMA/DVI, Microsoft block layout) */

const int16_t ima_steps[89] = {
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
    130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060,
    1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484,
    7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767 };
const int ima_index_step[8] = { -1, -1, -1, -1, 2, 4, 6, 8 };

int clamp16(int v) { return v < -32768 ? -32768 : v > 32767 ? 32767 : v; }
int ima_nibble(int &pred, int &idx, int n)
{
    int step = ima_steps[idx], diff = step >> 3;
    if (n & 1) diff += step >> 2;
    if (n & 2) diff += step >> 1;
    if (n & 4) diff += step;
    pred = clamp16(n & 8 ? pred - diff : pred + diff);
    idx += ima_index_step[n & 7];
    idx = idx < 0 ? 0 : idx > 88 ? 88 : idx;
    return pred;
}
/* the nibble that best matches the next sample (the decoder's own arithmetic) */
int ima_encode_nibble(int &pred, int &idx, int sample)
{
    int step = ima_steps[idx], diff = sample - pred, n = 0;
    if (diff < 0) { n = 8; diff = -diff; }
    if (diff >= step) { n |= 4; diff -= step; }
    step >>= 1;
    if (diff >= step) { n |= 2; diff -= step; }
    step >>= 1;
    if (diff >= step) n |= 1;
    ima_nibble(pred, idx, n);
    return n;
}
/* one block: a header per channel (first sample, step index), then 8-sample groups per channel */
DWORD ima_decode(const Format &f, const BYTE *src, DWORD bytes, int16_t *out)
{
    unsigned ch = f.channels;
    if (bytes > f.align) bytes = f.align;
    if (bytes < 4 * ch) return 0;
    int pred[2], idx[2];
    for (unsigned c = 0; c < ch; c++) {
        pred[c] = (int16_t)(src[4 * c] | src[4 * c + 1] << 8);
        idx[c] = src[4 * c + 2] > 88 ? 88 : src[4 * c + 2];
        out[c] = (int16_t)pred[c];
    }
    DWORD groups = (bytes - 4 * ch) / (4 * ch), frames = 1;
    const BYTE *p = src + 4 * ch;
    for (DWORD g = 0; g < groups; g++, frames += 8)
        for (unsigned c = 0; c < ch; c++)
            for (int i = 0; i < 4; i++) {
                BYTE b = *p++;
                out[(frames + 2 * i) * ch + c] = (int16_t)ima_nibble(pred[c], idx[c], b & 0x0F);
                out[(frames + 2 * i + 1) * ch + c] = (int16_t)ima_nibble(pred[c], idx[c], b >> 4);
            }
    return frames;
}
/* one block from f.spb frames; pred/idx carry the encoder's state from block to block */
void ima_encode(const Format &f, const int16_t *in, BYTE *dst, int *pred, int *idx)
{
    unsigned ch = f.channels;
    for (unsigned c = 0; c < ch; c++) {
        pred[c] = in[c];
        dst[4 * c] = (BYTE)(in[c] & 0xFF); dst[4 * c + 1] = (BYTE)((uint16_t)in[c] >> 8);
        dst[4 * c + 2] = (BYTE)idx[c]; dst[4 * c + 3] = 0;
    }
    BYTE *p = dst + 4 * ch;
    for (DWORD fr = 1; fr + 8 <= f.spb; fr += 8)
        for (unsigned c = 0; c < ch; c++)
            for (int i = 0; i < 4; i++) {
                int lo = ima_encode_nibble(pred[c], idx[c], in[(fr + 2 * i) * ch + c]);
                int hi = ima_encode_nibble(pred[c], idx[c], in[(fr + 2 * i + 1) * ch + c]);
                *p++ = (BYTE)(lo | hi << 4);
            }
}

/* ------------------------------------------------------------------ Microsoft ADPCM */

const int ms_adapt[16] = { 230, 230, 230, 230, 307, 409, 512, 614, 768, 614, 512, 409, 307, 230, 230, 230 };

/* one block: per channel predictor index, delta, two history samples (oldest is played first),
 * then nibbles, high nibble first, channels interleaved */
DWORD msadpcm_decode(const Format &f, const BYTE *src, DWORD bytes, int16_t *out)
{
    unsigned ch = f.channels;
    if (bytes > f.align) bytes = f.align;
    if (bytes < 7 * ch) return 0;
    int c1[2], c2[2], delta[2], s1[2], s2[2];
    auto rd16 = [&](unsigned off) { return (int)(int16_t)(src[off] | src[off + 1] << 8); };
    for (unsigned c = 0; c < ch; c++) {
        unsigned pi = src[c] < f.ncoef ? src[c] : 0;
        c1[c] = f.coef[2 * pi]; c2[c] = f.coef[2 * pi + 1];
        delta[c] = rd16(ch + 2 * c);
        s1[c] = rd16(3 * ch + 2 * c);
        s2[c] = rd16(5 * ch + 2 * c);
        out[c] = (int16_t)s2[c];
        out[ch + c] = (int16_t)s1[c];
    }
    DWORD n = (bytes - 7 * ch) * 2, k = 2 * ch;
    const BYTE *p = src + 7 * ch;
    for (DWORD i = 0; i < n; i++) {
        unsigned c = i % ch;
        int nib = i & 1 ? p[i / 2] & 0x0F : p[i / 2] >> 4;
        int sn = nib & 8 ? nib - 16 : nib;
        /* 64-bit, delta bounded: crafted data must not overflow (it grows by 3x per step on nibble 8) */
        int64_t p64 = ((int64_t)s1[c] * c1[c] + (int64_t)s2[c] * c2[c]) / 256 + (int64_t)sn * delta[c];
        int pred = p64 < -32768 ? -32768 : p64 > 32767 ? 32767 : (int)p64;
        s2[c] = s1[c]; s1[c] = pred;
        int64_t nd = (int64_t)ms_adapt[nib] * delta[c] / 256;
        delta[c] = nd < 16 ? 16 : nd > 0x00FFFFFF ? 0x00FFFFFF : (int)nd;
        out[k++] = (int16_t)pred;
    }
    return k / ch;
}

DWORD decode(const Format &f, const BYTE *src, DWORD bytes, int16_t *out)
{
    switch (f.tag) {
    case TAG_ALAW: for (DWORD i = 0; i < bytes / f.align * f.align; i++) out[i] = alaw_to_linear(src[i]); return bytes / f.align;
    case TAG_MULAW: for (DWORD i = 0; i < bytes / f.align * f.align; i++) out[i] = ulaw_to_linear(src[i]); return bytes / f.align;
    case TAG_IMA: return ima_decode(f, src, bytes, out);
    case TAG_MSADPCM: return msadpcm_decode(f, src, bytes, out);
    }
    return 0;
}

}   // namespace tt_acm

/* ================================================================== msacm32 API */

using namespace tt_acm;

namespace {

#define ACM_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
struct MBI_ { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; SIZE_T RegionSize; DWORD State, Protect, Type; };
typedef UINT MMRESULT;
constexpr MMRESULT MMSYSERR_NOERROR = 0, MMSYSERR_INVALHANDLE = 5, MMSYSERR_NODRIVER = 6, MMSYSERR_NOMEM = 7, MMSYSERR_NOTSUPPORTED = 8,
    MMSYSERR_INVALFLAG = 10, MMSYSERR_INVALPARAM = 11, MMSYSERR_NOTENABLED_ = 3, MMSYSERR_ALLOCATED = 4, ACMERR_NOTPOSSIBLE = 512, ACMERR_BUSY = 513, ACMERR_UNPREPARED = 514;
constexpr DWORD STATUS_DONE = 0x10000, STATUS_PREPARED = 0x20000, STATUS_INQUEUE = 0x100000;
constexpr DWORD OPEN_QUERY = 1, OPEN_ASYNC = 2, OPEN_NONREALTIME = 4, CALLBACK_TYPEMASK = 0x70000;
constexpr DWORD CONVERT_BLOCKALIGN = 4, CONVERT_START = 0x10, CONVERT_END = 0x20;
constexpr DWORD MAX_FORMAT_SIZE = 50;   /* Microsoft ADPCM's WAVEFORMATEX with its 7 coefficients */

#pragma pack(push, 1)
struct ACMSTREAMHEADER_ {
    DWORD cbStruct, fdwStatus; DWORD_PTR dwUser; BYTE *pbSrc; DWORD cbSrcLength, cbSrcLengthUsed; DWORD_PTR dwSrcUser;
    BYTE *pbDst; DWORD cbDstLength, cbDstLengthUsed; DWORD_PTR dwDstUser; DWORD dwReservedDriver[sizeof(void *) == 8 ? 15 : 10];
};
struct ACMFORMATTAGDETAILSW_ { DWORD cbStruct, dwFormatTagIndex, dwFormatTag, cbFormatSize, fdwSupport, cStandardFormats; WCHAR szFormatTag[48]; };
struct ACMFORMATTAGDETAILSA_ { DWORD cbStruct, dwFormatTagIndex, dwFormatTag, cbFormatSize, fdwSupport, cStandardFormats; char szFormatTag[48]; };
struct ACMFORMATDETAILSW_ { DWORD cbStruct, dwFormatIndex, dwFormatTag, fdwSupport; void *pwfx; DWORD cbwfx; WCHAR szFormat[128]; };
struct ACMFORMATDETAILSA_ { DWORD cbStruct, dwFormatIndex, dwFormatTag, fdwSupport; void *pwfx; DWORD cbwfx; char szFormat[128]; };
#pragma pack(pop)
static_assert(sizeof(ACMSTREAMHEADER_) == (sizeof(void *) == 8 ? 124 : 84));

#ifdef TT_HAVE_FFMPEG
#define ACM_AV_FUNCS(X) \
    X(avc, avcodec_find_decoder) X(avc, avcodec_alloc_context3) X(avc, avcodec_open2) X(avc, avcodec_send_packet) \
    X(avc, avcodec_receive_frame) X(avc, avcodec_free_context) X(avc, avcodec_flush_buffers) X(avc, av_packet_alloc) \
    X(avc, av_packet_free) X(avu, av_frame_alloc) X(avu, av_frame_free) X(avu, av_channel_layout_default) \
    X(avu, av_log_set_level)
struct AcmAv {
#define ACM_AV_DECL(lib, fn) decltype(&::fn) fn;
    ACM_AV_FUNCS(ACM_AV_DECL)
#undef ACM_AV_DECL
    bool ok;
};
AcmAv acm_av;
pthread_once_t acm_av_once = PTHREAD_ONCE_INIT;
void acm_av_load()
{
    void *const *l = tt_av_libs(TT_AV_CODEC);
    if (!l) return;
    void *avu = l[TT_AVU], *avc = l[TT_AVC];
    bool all = true;
#define ACM_AV_LOAD(lib, fn) acm_av.fn = (decltype(acm_av.fn))dlsym(lib, #fn); if (!acm_av.fn) all = false;
    ACM_AV_FUNCS(ACM_AV_LOAD)
#undef ACM_AV_LOAD
    if (all && !tt_debug) acm_av.av_log_set_level(AV_LOG_ERROR);
    acm_av.ok = all;
}
bool mp3_av_available()
{
    pthread_once(&acm_av_once, acm_av_load);
    return acm_av.ok && acm_av.avcodec_find_decoder(AV_CODEC_ID_MP3) != nullptr;
}
struct Mp3Dec {
    AVCodecContext *ctx = nullptr;
    AVPacket *pkt = nullptr;
    AVFrame *frm = nullptr;
    uint8_t *held = nullptr;   /* input that is not a whole frame yet (capped at 16 MiB) */
    size_t held_len = 0, held_cap = 0;
    std::vector<int16_t> pcm;
    size_t pcm_off = 0;
    bool synced = false;   /* a frame begins at the start of `held` */
    ~Mp3Dec()
    {
        free(held);
        if (ctx) acm_av.avcodec_free_context(&ctx);
        if (pkt) acm_av.av_packet_free(&pkt);
        if (frm) acm_av.av_frame_free(&frm);
    }
};
Mp3Dec *mp3_dec_open(const Format &s)
{
    if (!mp3_av_available()) return nullptr;
    const AVCodec *codec = acm_av.avcodec_find_decoder(AV_CODEC_ID_MP3);
    if (!codec) return nullptr;
    Mp3Dec *m = new (std::nothrow) Mp3Dec();
    if (!m) return nullptr;
    m->ctx = acm_av.avcodec_alloc_context3(codec);
    m->pkt = acm_av.av_packet_alloc();
    m->frm = acm_av.av_frame_alloc();
    if (!m->ctx || !m->pkt || !m->frm) { delete m; return nullptr; }
    m->ctx->sample_rate = (int)s.rate;
    acm_av.av_channel_layout_default(&m->ctx->ch_layout, (int)s.channels);
    if (acm_av.avcodec_open2(m->ctx, codec, nullptr) < 0) { delete m; return nullptr; }
    return m;
}
void mp3_dec_reset(Mp3Dec *m)
{
    if (!m) return;
    if (m->ctx) acm_av.avcodec_flush_buffers(m->ctx);
    m->pcm.clear();
    m->pcm_off = 0;
    m->held_len = 0;
    m->synced = false;
}
size_t mp3_frame_bytes(const BYTE *h, size_t avail)
{
    tt_mpeg_audio_hdr hdr;
    return (tt_mpeg_audio_parse_hdr(h, avail, &hdr) && hdr.layer == 1) ? (size_t)hdr.frame_bytes : 0u;
}
void mp3_receive_pcm(Mp3Dec *m, WORD dst_ch)
{
    while (acm_av.avcodec_receive_frame(m->ctx, m->frm) >= 0) {
        AVFrame *f = m->frm;
        if (f->ch_layout.nb_channels <= 0 || f->nb_samples <= 0) continue;
        unsigned fch = (unsigned)f->ch_layout.nb_channels, ns = (unsigned)f->nb_samples;
        bool planar = f->format == AV_SAMPLE_FMT_FLTP || f->format == AV_SAMPLE_FMT_S16P || f->format == AV_SAMPLE_FMT_S32P;
        size_t base = m->pcm.size();
        m->pcm.resize(base + (size_t)ns * dst_ch, 0);
        int16_t *o = m->pcm.data() + base;
        for (unsigned k = 0; k < dst_ch; k++) {
            unsigned sk = k < fch ? k : 0;
            const uint8_t *src = planar ? f->extended_data[sk] : f->extended_data[0];
            for (unsigned i = 0; i < ns; i++) {
                size_t idx = planar ? i : (size_t)i * fch + sk;
                int v = 0;
                switch (f->format) {
                case AV_SAMPLE_FMT_FLTP: case AV_SAMPLE_FMT_FLT: {
                    float fv = ((const float *)src)[idx] * 32768.0f;
                    v = fv >= 32767.0f ? 32767 : fv <= -32768.0f ? -32768 : (int)lrintf(fv);
                    break;
                }
                case AV_SAMPLE_FMT_S16P: case AV_SAMPLE_FMT_S16: v = ((const int16_t *)src)[idx]; break;
                case AV_SAMPLE_FMT_S32P: case AV_SAMPLE_FMT_S32: v = ((const int32_t *)src)[idx] >> 16; break;
                default: break;
                }
                o[(size_t)i * dst_ch + k] = (int16_t)clamp16(v);
            }
        }
    }
}
#else
struct Mp3Dec {};
bool mp3_av_available() { return false; }
Mp3Dec *mp3_dec_open(const Format &) { return nullptr; }
void mp3_dec_reset(Mp3Dec *) {}
#endif

enum Kind { K_PCM, K_DECODE, K_ENCODE, K_XCODE, K_MP3 };
struct Stream {
    uint32_t magic = 0x4143534D;   /* 'ACSM' */
    Format src, dst;
    Kind kind = K_PCM;
    /* PCM rate conversion: output frames made and input frames consumed since the start */
    uint64_t out_pos = 0, in_pos = 0;
    int ima_pred[2] = {}, ima_idx[2] = {};
    std::vector<int16_t> tmp;
    Mp3Dec *mp3 = nullptr;
    /* calls using the stream right now and conversions among them (under `lock`): acmStreamClose
     * fails with ACMERR_BUSY while a conversion runs (documented), waits for the other (short)
     * calls, and never frees the stream under one */
    unsigned users = 0, converting = 0;
    bool closing = false;   /* acmStreamClose is waiting: new calls see an invalid handle */
    HANDLE drvh = nullptr;  /* the HACMDRIVER it was opened on (acmDriverClose: ACMERR_BUSY while it is open) */
    /* conversions on one stream from several threads take turns. Fiber-keyed recursive: they work on the program's buffers, see UnwindLock */
    tt::CallMutex convert_lock;
    Stream() = default;
    ~Stream() { delete mp3; }
    Stream(const Stream &) = delete;
    Stream &operator=(const Stream &) = delete;
};
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t idle = PTHREAD_COND_INITIALIZER;   /* a stream's last user left (acmStreamClose waits for it) */
std::set<Stream *> streams;
/* a stream handle in use: the stream stays alive until this goes out of scope
 * (bug: a bare pointer lookup let a concurrent acmStreamClose free the stream mid-call) */
static void stream_use_left(Stream *st) { if (!--st->users && st->closing) pthread_cond_broadcast(&idle); }
static void stream_use_drop(void *p)
{
    if (!p) return;
    if (tt_unwind_ending) { tt::PlainLock l(lock); stream_use_left((Stream *)p); return; }
    tt::SysvScopedLock l(lock);
    stream_use_left((Stream *)p);
}
template <bool Sysv = true>
class StreamUseT {
    Stream *st_ = nullptr;
    /* a fault on the program's buffers may leave the call, or the thread is ended in it: acmStreamClose must not wait for it for
     * ever. Counted and listed in one step, under the lock (a no-suspend region; an ended thread stops where that ends) */
    tt::CallEntry entry_;
public:
    __attribute__((always_inline)) explicit StreamUseT(HANDLE h) : entry_(stream_use_drop)
    {
        if constexpr (Sysv) {
            tt::SysvScopedLock l(lock);
            if (!streams.count((Stream *)h) || ((Stream *)h)->closing) return;
            st_ = (Stream *)h;
            st_->users++;
            entry_.held(st_);
        } else {
            tt::ScopedLock l(lock);
            if (!streams.count((Stream *)h) || ((Stream *)h)->closing) return;
            st_ = (Stream *)h;
            st_->users++;
            entry_.held(st_);
        }
    }
    __attribute__((always_inline)) ~StreamUseT()
    {
        if (st_) {
            if constexpr (Sysv) { tt::SysvScopedLock l(lock); stream_use_left(st_); entry_.pop(); }
            else { tt::ScopedLock l(lock); stream_use_left(st_); entry_.pop(); }
        }
    }
    StreamUseT(const StreamUseT &) = delete;
    StreamUseT &operator=(const StreamUseT &) = delete;
    Stream *get() const { return st_; }
};
using StreamUse = StreamUseT<true>;
bool stream_valid(HANDLE h)
{
    tt::ScopedLock l(lock);
    return streams.count((Stream *)h) != 0 && !((Stream *)h)->closing;
}
/* a conversion in progress, for acmStreamClose's ACMERR_BUSY */
struct Converting {
    Stream *st;
    tt::CallEntry entry;
    static void drop(void *p)
    {
        if (!p) return;
        if (tt_unwind_ending) { tt::PlainLock l(lock); ((Stream *)p)->converting--; return; }
        tt::SysvScopedLock l(lock);
        ((Stream *)p)->converting--;
    }
    __attribute__((always_inline)) explicit Converting(Stream *s) : st(s), entry(drop)
    {
        tt::SysvScopedLock l(lock);
        st->converting++;
        entry.held(st);
    }
    ~Converting() { tt::SysvScopedLock l(lock); st->converting--; entry.pop(); }
};

bool pcm16_or_8(const Format &f) { return f.tag == TAG_PCM && (f.bits == 8 || f.bits == 16) && f.channels <= 2; }
/* which conversion the built-in drivers make between two formats; false: none */
bool pick(const Format &s, const Format &d, Kind *k)
{
    if (s.tag == TAG_PCM && d.tag == TAG_PCM) { *k = K_PCM; return pcm16_or_8(s) && pcm16_or_8(d); }
    if (s.rate != d.rate || s.channels != d.channels) return false;   /* codecs never resample or remix */
    if (decodable(s) && d.tag == TAG_PCM) { *k = K_DECODE; return pcm16_or_8(d); }
    if (s.tag == TAG_PCM && (d.tag == TAG_ALAW || d.tag == TAG_MULAW || d.tag == TAG_IMA)) { *k = K_ENCODE; return pcm16_or_8(s); }
    if ((s.tag == TAG_ALAW && d.tag == TAG_MULAW) || (s.tag == TAG_MULAW && d.tag == TAG_ALAW)) { *k = K_XCODE; return true; }
    return false;   /* Microsoft ADPCM encoding is not available */
}

int read_sample(const BYTE *p, WORD bits) { return bits == 8 ? (*p - 128) << 8 : (int16_t)(p[0] | p[1] << 8); }
void write_sample(BYTE *p, WORD bits, int v)
{
    v = clamp16(v);
    if (bits == 8) *p = (BYTE)((v >> 8) + 128);
    else { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
}
/* one destination frame from one source frame: 2 -> 1 channels adds, 1 -> 2 doubles */
void convert_frame(const Format &s, const Format &d, const BYTE *in, BYTE *out)
{
    int l = read_sample(in, s.bits), r = s.channels == 2 ? read_sample(in + s.bits / 8, s.bits) : l;
    if (d.channels == 1) write_sample(out, d.bits, s.channels == 2 ? l + r : l);
    else { write_sample(out, d.bits, l); write_sample(out + d.bits / 8, d.bits, r); }
}
/* the source frame of output frame o (Windows' choice: downsampling takes the frame under the
 * middle of the output period, upsampling the nearest one, halves rounding down) */
uint64_t source_frame(uint64_t o, DWORD s, DWORD d)
{
    if (s == d) return o;
    if (s > d) return ((2 * o + 1) * s) / (2 * d);
    uint64_t num = 2 * o * s;   /* round half down: ceil((2os - d) / 2d) */
    return num <= d ? 0 : (num - d + 2 * d - 1) / (2 * d);
}

MMRESULT stream_size(const Stream *st, DWORD in, DWORD *out, bool from_source)
{
    const Format &s = st->src, &d = st->dst;
    uint64_t r = 0;
    switch (st->kind) {
    case K_PCM: {
        const Format &a = from_source ? s : d, &b = from_source ? d : s;
        uint64_t frames = in / a.align;
        if (!frames) return ACMERR_NOTPOSSIBLE;
        uint64_t q = frames / a.rate, rem = frames % a.rate;
        uint64_t p1 = 0, p2 = 0, out_frames = 0;
        if (!tt::checked_mul(q, (uint64_t)b.rate, &p1) ||
            !tt::checked_mul(rem, (uint64_t)b.rate, &p2) ||
            !tt::checked_add(p2, (uint64_t)(a.rate - 1), &p2) ||
            !tt::checked_add(p1, p2 / a.rate, &out_frames) ||
            !tt::checked_mul(out_frames, (uint64_t)b.align, &r))
            return ACMERR_NOTPOSSIBLE;
        break;
    }
    case K_DECODE: case K_ENCODE: case K_XCODE: {
        const Format &a = from_source ? s : d, &b = from_source ? d : s;
        bool a_block = a.tag == TAG_IMA || a.tag == TAG_MSADPCM, b_block = b.tag == TAG_IMA || b.tag == TAG_MSADPCM;
        if (in < a.align) return ACMERR_NOTPOSSIBLE;
        /* 64-bit before the rounding add (bug: 0xFFFFFFFF wrapped to a size of 0) */
        uint64_t frames = a_block ? ((uint64_t)in + a.align - 1) / a.align * a.spb : in / a.align;
        if (b_block) { frames /= b.spb; if (!frames) return ACMERR_NOTPOSSIBLE; }
        if (!tt::checked_mul(frames, (uint64_t)b.align, &r)) return ACMERR_NOTPOSSIBLE;
        break;
    }
    case K_MP3: {
        if (!in || !s.avg || !d.align) return ACMERR_NOTPOSSIBLE;
        uint64_t davg = (uint64_t)d.rate * d.align;
        if (!davg) return ACMERR_NOTPOSSIBLE;
        if (from_source) {
            if ((uint64_t)in > (0xFFFFFFFFull * s.avg) / davg) return ACMERR_NOTPOSSIBLE;
            uint64_t prod = (uint64_t)in * davg;
            r = prod / s.avg + ((prod % s.avg) ? 1 : 0);
            r = ((r + d.align - 1) / d.align) * d.align;
            if (!r) r = d.align;
        } else {
            uint64_t prod = (uint64_t)in * s.avg;
            r = prod / davg + ((prod % davg) ? 1 : 0);
            if (!r) r = 1;
        }
        break;
    }
    }
    if (r > 0xFFFFFFFFu) return ACMERR_NOTPOSSIBLE;
    *out = (DWORD)r;
    return MMSYSERR_NOERROR;
}

/* the conversion itself: sets the used lengths */
MMRESULT convert(Stream *st, ACMSTREAMHEADER_ *h, DWORD flags)
{
    const Format &s = st->src, &d = st->dst;
    DWORD src_len = h->cbSrcLength, dst_len = h->cbDstLength, used = 0, made = 0;
    if (flags & CONVERT_START) { st->out_pos = st->in_pos = 0; for (int c = 0; c < 2; c++) st->ima_pred[c] = st->ima_idx[c] = 0; }
    switch (st->kind) {
    case K_PCM: {
        uint64_t frames = src_len / s.align, base = st->in_pos;
        for (;;) {
            uint64_t i = source_frame(st->out_pos, s.rate, d.rate);
            if (i >= base + frames) break;   /* all source frames used */
            if (dst_len - made < d.align) { frames = i - base; break; }   /* full: the frames still needed stay unused */
            convert_frame(s, d, h->pbSrc + (i - base) * s.align, h->pbDst + made);
            made += d.align;
            st->out_pos++;
        }
        used = (DWORD)(frames * s.align);
        st->in_pos = base + frames;
        break;
    }
    case K_DECODE: {
        bool block = s.tag == TAG_IMA || s.tag == TAG_MSADPCM;
        DWORD unit = block ? s.align : s.align * 4096;
        size_t need = (size_t)(block ? s.spb : 4096) * s.channels;
        if (!tt::try_vec_grow(st->tmp, need)) { h->cbSrcLengthUsed = 0; h->cbDstLengthUsed = 0; return MMSYSERR_NOMEM; }
        st->tmp.resize(need);
        /* while a whole frame fits (bug: a destination length that is not a multiple of the frame size
         * kept decoding, one sample per block, and reported all of the source used) */
        while (used < src_len && dst_len - made >= d.align) {
            DWORD n = src_len - used < unit ? src_len - used : unit;
            if (!block && n / s.align > (dst_len - made) / d.align) n = (dst_len - made) / d.align * s.align;   /* G.711: what fits */
            if (block && n < s.align && ((flags & CONVERT_BLOCKALIGN) || n < min_unit(s))) break;   /* a partial block */
            if (!block && n < s.align) break;
            DWORD fr = decode(s, h->pbSrc + used, n, st->tmp.data());
            if (!fr) break;
            /* a block whose output was started is used up, even when the rest does not fit (Windows) */
            used += block ? n : fr * s.align;
            for (DWORD i = 0; i < fr * s.channels && dst_len - made >= (DWORD)(d.bits / 8); i++, made += d.bits / 8) write_sample(h->pbDst + made, d.bits, st->tmp[i]);
            made -= made % d.align;
        }
        break;
    }
    case K_ENCODE: {
        if (d.tag == TAG_IMA) {
            DWORD in_block = (DWORD)d.spb * s.align;
            size_t need = (size_t)d.spb * d.channels;
            if (!tt::try_vec_grow(st->tmp, need)) { h->cbSrcLengthUsed = 0; h->cbDstLengthUsed = 0; return MMSYSERR_NOMEM; }
            st->tmp.resize(need);
            while (src_len - used >= in_block && dst_len - made >= d.align) {
                for (DWORD i = 0; i < (DWORD)d.spb * d.channels; i++) st->tmp[i] = (int16_t)read_sample(h->pbSrc + used + i * (s.bits / 8), s.bits);
                ima_encode(d, st->tmp.data(), h->pbDst + made, st->ima_pred, st->ima_idx);
                used += in_block; made += d.align;
            }
        } else {
            DWORD n = src_len / s.align, room = dst_len / d.align;
            if (n > room) n = room;
            for (DWORD i = 0; i < n * s.channels; i++) {
                int16_t v = (int16_t)read_sample(h->pbSrc + i * (s.bits / 8), s.bits);
                h->pbDst[i] = d.tag == TAG_ALAW ? linear_to_alaw(v) : linear_to_ulaw(v);
            }
            used = n * s.align; made = n * d.align;
        }
        break;
    }
    case K_XCODE: {
        DWORD n = src_len < dst_len ? src_len : dst_len;
        for (DWORD i = 0; i < n; i++)
            h->pbDst[i] = s.tag == TAG_ALAW ? linear_to_ulaw(alaw_to_linear(h->pbSrc[i])) : linear_to_alaw(ulaw_to_linear(h->pbSrc[i]));
        used = made = n / s.align * s.align;
        break;
    }
    case K_MP3: {
#ifdef TT_HAVE_FFMPEG
        Mp3Dec *m = st->mp3;
        if (!m || !m->ctx) break;
        if (flags & CONVERT_START) mp3_dec_reset(m);
        auto flush_pcm = [&]() {
            while (m->pcm_off + d.channels <= m->pcm.size() && dst_len - made >= d.align) {
                for (WORD c = 0; c < d.channels; c++, made += d.bits / 8)
                    write_sample(h->pbDst + made, d.bits, m->pcm[m->pcm_off++]);
            }
            if (m->pcm_off >= m->pcm.size()) { m->pcm.clear(); m->pcm_off = 0; }
        };
        /* Recorded on Windows 11 (run14 p3_sweep151, q1440.mp3.*): the whole input counts as used, also the part of a frame at its end,
         * which the codec keeps; the first frame, also after a gap, is taken when the next one's header follows it; END flushes nothing. */
        flush_pcm();
        constexpr size_t MP3_HELD_MAX = 16u << 20;
        for (bool full = dst_len - made < d.align || !m->pcm.empty(); !full && used < src_len; ) {
            const DWORD n = std::min<DWORD>(src_len - used, 65536);
            if (m->held_len + n > MP3_HELD_MAX) {
                size_t keep = MP3_HELD_MAX > n ? MP3_HELD_MAX - n : 0;
                if (keep && keep < m->held_len) memmove(m->held, m->held + (m->held_len - keep), keep);
                if (keep < m->held_len) m->held_len = keep;
                m->synced = false;
            }
            if (m->held_len + n > m->held_cap) {   /* (first: the copy below can fault on the program's memory) */
                size_t cap = std::min<size_t>(MP3_HELD_MAX, std::max<size_t>(m->held_len + n, m->held_cap ? m->held_cap * 2 : 65536));
                uint8_t *q = (uint8_t *)realloc(m->held, cap);
                if (!q && cap > m->held_len + n) q = (uint8_t *)realloc(m->held, cap = m->held_len + n);
                if (!q) { h->cbSrcLengthUsed = used; h->cbDstLengthUsed = made; return MMSYSERR_NOMEM; }
                m->held = q; m->held_cap = cap;
            }
            memcpy(m->held + m->held_len, h->pbSrc + used, n);
            m->held_len += n;
            used += n;
            const BYTE *in = m->held;
            const size_t len = m->held_len;
            size_t pos = 0;
            uint8_t padded[2048 + AV_INPUT_BUFFER_PADDING_SIZE];
            while (pos + 4 <= len && dst_len - made >= d.align && m->pcm.empty()) {
                if (!m->synced && len - pos >= 10 && !memcmp(in + pos, "ID3", 3)) {
                    size_t id3 = 10 + (((size_t)(in[pos + 6] & 0x7F) << 21) | ((size_t)(in[pos + 7] & 0x7F) << 14) | ((size_t)(in[pos + 8] & 0x7F) << 7) | (size_t)(in[pos + 9] & 0x7F));
                    if (id3 <= len - pos) { pos += id3; continue; }
                }
                const size_t flen = mp3_frame_bytes(in + pos, len - pos);
                if (!flen || flen > 2048) { if (!m->synced) pos++; m->synced = false; continue; }
                if (flen + (m->synced ? 0u : 4u) > len - pos) break;
                if (!m->synced && !mp3_frame_bytes(in + pos + flen, len - pos - flen)) { pos++; continue; }
                m->synced = true;
                memcpy(padded, in + pos, flen);
                memset(padded + flen, 0, AV_INPUT_BUFFER_PADDING_SIZE);
                m->pkt->data = padded;
                m->pkt->size = (int)flen;
                acm_av.avcodec_send_packet(m->ctx, m->pkt);
                mp3_receive_pcm(m, d.channels);
                pos += flen;
                flush_pcm();
            }
            if (pos >= m->held_len) m->held_len = 0;
            else if (pos) { memmove(m->held, m->held + pos, m->held_len - pos); m->held_len -= pos; }
            /* the output is full: the program gets the frames that are left back (what Windows does then is not recorded) */
            const size_t rest = m->held_len;
            full = dst_len - made < d.align || !m->pcm.empty();
            if (full && rest >= 4 && mp3_frame_bytes(m->held, rest) <= rest) {
                const DWORD back = (DWORD)std::min<size_t>(rest, used);
                used -= back;
                m->held_len = rest - back;
            }
        }
#endif
        break;
    }
    }
    h->cbSrcLengthUsed = used;
    h->cbDstLengthUsed = made;
    return MMSYSERR_NOERROR;
}

/* the format tags the built-in drivers know, in the order Windows lists them */
struct TagInfo { WORD tag; const char *name; DWORD support; };
const TagInfo tags[] = {
    { TAG_PCM, "PCM", 2 /* CONVERTER */ }, { TAG_MSADPCM, "Microsoft ADPCM", 1 /* CODEC */ }, { TAG_IMA, "IMA ADPCM", 1 },
    { TAG_ALAW, "CCITT A-Law", 1 }, { TAG_MULAW, "CCITT u-Law", 1 },
};
const DWORD std_rates[] = { 8000, 11025, 22050, 44100 };
/* standard formats per tag: rates x channels (x 8/16 bits for PCM) */
DWORD std_count(WORD tag) { return tag == TAG_PCM ? 16 : 8; }
const TagInfo *tag_info(WORD tag) { for (const TagInfo &t : tags) if (t.tag == tag) return &t; return nullptr; }

/* builds a format of the tag; returns its size */
DWORD make_format(WORD tag, WORD ch, DWORD rate, WORD bits, BYTE *out)
{
    WFX w = {};
    w.tag = tag; w.ch = ch; w.rate = rate;
    BYTE extra[4 + 4 * 7] = {};
    DWORD size = format_size(tag);
    switch (tag) {
    case TAG_PCM: w.bits = bits; w.align = (WORD)(ch * bits / 8); w.avg = rate * w.align; break;
    case TAG_ALAW: case TAG_MULAW: w.bits = 8; w.align = ch; w.avg = rate * ch; break;
    case TAG_IMA: {   /* 256 bytes per channel and 11.025 kHz, as imaadp32 suggests */
        DWORD mult = rate / 11025 ? rate / 11025 : 1;
        w.bits = 4; w.cb = 2; w.align = (WORD)(256 * ch * mult);
        WORD spb = (WORD)((w.align - 4 * ch) * 8 / (4 * ch) + 1);
        memcpy(extra, &spb, 2);
        w.avg = (DWORD)((uint64_t)rate * w.align / spb);
        break;
    }
    case TAG_MSADPCM: {
        static const int16_t std_coef[14] = { 256, 0, 512, -256, 0, 0, 192, 64, 240, 0, 460, -208, 392, -232 };
        DWORD mult = rate / 11025 ? rate / 11025 : 1;
        w.bits = 4; w.cb = 32; w.align = (WORD)(256 * ch * mult);
        WORD spb = (WORD)((w.align - 7 * ch) * 2 / ch + 2), n = 7;
        memcpy(extra, &spb, 2); memcpy(extra + 2, &n, 2); memcpy(extra + 4, std_coef, sizeof std_coef);
        w.avg = (DWORD)((uint64_t)rate * w.align / spb);
        break;
    }
    }
    memcpy(out, &w, size < sizeof w ? size : sizeof w);
    if (size > sizeof w) memcpy(out + sizeof w, extra, size - sizeof w);
    return size;
}
void std_format(WORD tag, DWORD index, BYTE *out)
{
    DWORD rate = std_rates[index / (tag == TAG_PCM ? 4 : 2) % 4];
    WORD ch = (WORD)(index % 2 + 1), bits = tag == TAG_PCM ? (index / 2 % 2 ? 16 : 8) : 0;
    make_format(tag, ch, rate, bits, out);
}
/* "22.050 kHz, 16 Bit, Stereo" */
void describe(const Format &f, char *out, size_t n)
{
    snprintf(out, n, "%u.%03u kHz, %u Bit, %s", (unsigned)(f.rate / 1000), (unsigned)(f.rate % 1000), (unsigned)f.bits, f.channels == 1 ? "Mono" : f.channels == 2 ? "Stereo" : "");
    if (f.channels > 2) snprintf(out + strlen(out), n - strlen(out), "%u Channels", (unsigned)f.channels);
}
void to_w(WCHAR *dst, const char *s, size_t n) { size_t i = 0; for (; s[i] && i + 1 < n; i++) dst[i] = (WCHAR)(BYTE)s[i]; dst[i] = 0; }

/* ---- the built-in drivers, as Windows lists them. HACMDRIVERID: a Drv; HACMDRIVER: an OpenDrv. */
constexpr DWORD SUPPORT_CODEC = 1, SUPPORT_CONVERTER = 2, SUPPORT_DISABLED = 0x80000000, SUPPORT_LOCAL = 0x40000000;
struct Drv { uint32_t magic; const char *short_name, *long_name; WORD pid; DWORD support; WORD tags[3]; unsigned ntags; bool disabled; };
Drv drvs[] = {
    { 0x44494D41, "MS-ADPCM", "Microsoft ADPCM CODEC", 33, SUPPORT_CODEC, { TAG_PCM, TAG_MSADPCM }, 2, false },
    { 0x44494D41, "Microsoft IMA ADPCM", "Microsoft IMA ADPCM CODEC", 34, SUPPORT_CODEC, { TAG_PCM, TAG_IMA }, 2, false },
    { 0x44494D41, "Microsoft CCITT G.711", "Microsoft CCITT G.711 A-Law and u-Law CODEC", 37, SUPPORT_CODEC, { TAG_PCM, TAG_ALAW, TAG_MULAW }, 3, false },
    { 0x44494D41, "MS-PCM", "Microsoft PCM Converter", 38, SUPPORT_CONVERTER, { TAG_PCM }, 1, false },
};
constexpr unsigned NDRV = sizeof drvs / sizeof drvs[0];
struct FuncDrv;
struct OpenDrv {
    uint32_t magic = 0x4F44524D; Drv *drv = nullptr; FuncDrv *fd = nullptr; DWORD_PTR id = 0;
    unsigned closing = 0; bool dead = false; bool retired = false; OpenDrv *next_retired = nullptr;
};   /* id: the function driver's instance */
std::set<OpenDrv *> open_drvs;   /* under `lock` */
OpenDrv *retired_open_drvs = nullptr;   /* under `lock` */
inline bool open_drv_live_locked(OpenDrv *o) { return open_drvs.count(o) != 0 && !o->dead; }
constexpr WORD TAG_MP3 = 0x0055;
bool parse_mp3(const void *p, Format *f)
{
    if (!p || !tt_mem_readable(p, 30)) return false;
    WFX w;
    memcpy(&w, p, sizeof w);
    if (w.tag != TAG_MP3 || !w.ch || w.ch > 2 || !w.rate || !w.align || w.cb < 12) return false;
    WORD wid = 0;
    memcpy(&wid, (const BYTE *)p + 18, 2);
    if (wid != 1 /* MPEGLAYER3_ID_MPEG */) return false;
    *f = Format();
    f->tag = TAG_MP3; f->channels = w.ch; f->rate = w.rate; f->avg = w.avg; f->align = w.align; f->bits = w.bits;
    return true;
}

typedef LRESULT (WINAPI *ACMDRVPROC)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
static LRESULT call_drv(ACMDRVPROC proc, DWORD_PTR id, HANDLE h, UINT msg, LPARAM a, LPARAM b, LRESULT fallback = 0)
{
    if (!tt_code_callable((const void *)proc)) return fallback;
    tt::AppCall app;
    return proc(id, h, msg, a, b);
}
#pragma pack(push, 1)   /* msacmdrv.h */
struct ACMDRVOPENDESC_ {
    DWORD cbStruct, fccType, fccComp, dwVersion, dwFlags, dwError;
    const void *pszSectionName, *pszAliasName;
    DWORD dnDevNode;
};
#pragma pack(pop)
static_assert(sizeof(ACMDRVOPENDESC_) == (sizeof(void *) == 8 ? 44 : 36), "ACMDRVOPENDESC_ size");
static_assert(offsetof(ACMDRVOPENDESC_, dwError) == 20, "ACMDRVOPENDESC_ dwError offset");
static_assert(offsetof(ACMDRVOPENDESC_, pszSectionName) == 24, "ACMDRVOPENDESC_ pszSectionName offset");
struct FuncDrv {
    uint32_t magic = 0x4644524D;
    ACMDRVPROC proc = nullptr;
    DWORD_PTR drv_id = 0;
    HANDLE hinst = nullptr;
    bool wide = false;
    DWORD support = 0;   /* as acmDriverEnum tells it */
    unsigned nr = 0;     /* counts the drivers up */
    /* under `lock`: calls in the procedure (not acmDriverRemove's own), open instances, acmDriverRemove calls: running (all on
     * the thread `remover`) and waiting for it */
    unsigned users = 0, opens = 0, removes = 0, waiters = 0;
    void *remover = nullptr;   /* (nobody again: an acmDriverOpen ended its wait for `users`) */
    bool closing = false, gone = false, retired = false;   /* in the CLOSE that acmDriverRemove sends; removed */
    FuncDrv *next_retired = nullptr;
};
template <class T> static bool vec_has(const std::vector<T *> &v, T *p)
{
    for (T *x : v) if (x == p) return true;
    return false;
}
template <class T> static bool vec_erase(std::vector<T *> &v, T *p)
{
    for (size_t i = 0; i < v.size(); i++)
        if (v[i] == p) { v[i] = v.back(); v.pop_back(); return true; }
    return false;
}
std::vector<FuncDrv *> func_drvs;   /* acmDriverAdd(ACM_DRIVERADDF_FUNCTION), under `lock` */
FuncDrv *retired_func_drvs = nullptr;   /* under `lock` */

void acm_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_acm_drv_drain_hook, acm_drain_retired)
void acm_repush_open_drvs(void *p)
{
    auto *list = static_cast<OpenDrv *>(p);
    if (!list) return;
    OpenDrv *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    tt::PlainLock l(lock);
    tail->next_retired = retired_open_drvs;
    __atomic_store_n(&retired_open_drvs, list, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_acm_drv_drain_hook);
}
void acm_repush_func_drvs(void *p)
{
    auto *list = static_cast<FuncDrv *>(p);
    if (!list) return;
    FuncDrv *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    tt::PlainLock l(lock);
    tail->next_retired = retired_func_drvs;
    __atomic_store_n(&retired_func_drvs, list, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_acm_drv_drain_hook);
}
void acm_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&retired_open_drvs, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&retired_func_drvs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_acm_drv_drain_hook);
        return;
    }
    tt::UnwindUndo repush_ol(nullptr, acm_repush_open_drvs, /*at_end=*/true);
    tt::UnwindUndo repush_fl(nullptr, acm_repush_func_drvs, /*at_end=*/true);
    OpenDrv *ol = nullptr;
    FuncDrv *fl = nullptr;
    {
        tt::SysvScopedLock l(lock);
        ol = retired_open_drvs; __atomic_store_n(&retired_open_drvs, (OpenDrv *)nullptr, __ATOMIC_RELAXED);
        for (OpenDrv *p = ol; p; p = p->next_retired) open_drvs.erase(p);
        fl = retired_func_drvs; __atomic_store_n(&retired_func_drvs, (FuncDrv *)nullptr, __ATOMIC_RELAXED);
        repush_ol.held(ol);
        repush_fl.held(fl);
    }
    while (ol) {
        OpenDrv *cur = ol;
        {
            tt::NoStop ns;
            ol = cur->next_retired;
            cur->next_retired = nullptr;
            repush_ol.held(ol);
        }
        tt::kill_magic(cur->magic);
        delete cur;
    }
    repush_ol.end();
    while (fl) {
        FuncDrv *cur = fl;
        {
            tt::NoStop ns;
            fl = cur->next_retired;
            cur->next_retired = nullptr;
            repush_fl.held(fl);
        }
        delete cur;
    }
    repush_fl.end();
}

class FuncDrvUse {
    FuncDrv *fd_ = nullptr;
    tt::UnwindUndo on_unwind_;   /* an exception out of the program's driver, or the thread's end in it: acmDriverRemove waits for users */
    static void left(FuncDrv *fd)   /* under `lock` */
    {
        tt_pin_drop(fd);
        if (!--fd->users && fd->remover) pthread_cond_broadcast(&idle);
    }
public:
    __attribute__((always_inline)) explicit FuncDrvUse(HANDLE h) : on_unwind_(nullptr, [](void *p) { if (p) { tt::PlainLock l(lock); left((FuncDrv *)p); } }, true)
    {
        tt::SysvScopedLock l(lock);
        if (!vec_has(func_drvs, (FuncDrv *)h) || (((FuncDrv *)h)->remover && !tt_pin_count(h)) || !tt_pin_add(h)) return;   /* (in a call it waits for: yes) */
        fd_ = (FuncDrv *)h;
        fd_->users++;
        on_unwind_.held(fd_);
    }
    ~FuncDrvUse() { if (fd_) { tt::SysvScopedLock l(lock); left(fd_); on_unwind_.end(); } }
    FuncDrvUse(const FuncDrvUse &) = delete;
    FuncDrvUse &operator=(const FuncDrvUse &) = delete;
    FuncDrv *get() const { return fd_; }
};

struct Notify { uint32_t magic = 0x4E4F5446; HANDLE hwnd; UINT msg; };
std::vector<Notify *> notifies;     /* acmDriverAdd(ACM_DRIVERADDF_NOTIFYHWND), under `lock` */

Drv *drv_id(HANDLE h) { for (auto &d : drvs) if ((HANDLE)&d == h) return &d; return nullptr; }
Drv *drv_open(HANDLE h) { tt::SysvScopedLock l(lock); return open_drv_live_locked((OpenDrv *)h) ? ((OpenDrv *)h)->drv : nullptr; }
FuncDrv *func_drv(HANDLE h, DWORD_PTR *id = nullptr)   /* of an open function driver */
{
    tt::SysvScopedLock l(lock);
    if (!open_drv_live_locked((OpenDrv *)h)) return nullptr;
    if (id) *id = ((OpenDrv *)h)->id;
    return ((OpenDrv *)h)->fd;
}
bool drv_has(const Drv *d, WORD tag) { for (unsigned i = 0; i < d->ntags; i++) if (d->tags[i] == tag) return true; return false; }
/* the driver that makes a conversion */
Drv *drv_for(Kind k, WORD stag, WORD dtag)
{
    if (k == K_PCM) return &drvs[3];
    WORD codec = stag == TAG_PCM ? dtag : stag;
    for (auto &d : drvs) if (d.support == SUPPORT_CODEC && drv_has(&d, codec)) return &d;
    return nullptr;
}
DWORD drv_max_format(const Drv *d) { DWORD m = 0; for (unsigned i = 0; i < d->ntags; i++) m = std::max(m, format_size(d->tags[i])); return m; }

}   // namespace

static WINAPI MMRESULT tt_acmStreamClose(HANDLE has, DWORD flags);
static WINAPI MMRESULT tt_acmStreamOpen(HANDLE *phas, HANDLE had, const void *wsrc, const void *wdst, const void *filter, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    (void)cb; (void)inst;
    if (phas) {
        if (!tt_mem_writable(phas, sizeof(HANDLE))) return MMSYSERR_INVALPARAM;
        *phas = nullptr;
    }
    if (!wsrc || !wdst || !tt_mem_readable(wsrc, 16) || !tt_mem_readable(wdst, 16)) return MMSYSERR_INVALPARAM;
    if (filter && !tt_mem_readable(filter, 4)) return MMSYSERR_INVALPARAM;
    if (flags & ~(OPEN_QUERY | OPEN_ASYNC | OPEN_NONREALTIME | CALLBACK_TYPEMASK)) return MMSYSERR_INVALFLAG;
    if ((flags & CALLBACK_TYPEMASK) && !(flags & OPEN_ASYNC)) return MMSYSERR_INVALFLAG;
    if (!phas && !(flags & OPEN_QUERY)) return MMSYSERR_INVALPARAM;
    if (filter) {
        DWORD fcb = 0;
        memcpy(&fcb, filter, sizeof fcb);
        if (fcb < 24 || !tt_mem_readable(filter, fcb)) return MMSYSERR_INVALPARAM;
    }
    Drv *drv = nullptr;
    if (had && !(drv = drv_open(had))) return MMSYSERR_INVALHANDLE;
    Format s, d;
    Kind k;
    bool ok_conv = parse(wsrc, &s) && parse(wdst, &d) && pick(s, d, &k);
    if (!ok_conv && !drv && parse_mp3(wsrc, &s) && parse(wdst, &d) && pcm16_or_8(d) && s.rate == d.rate && s.channels == d.channels) {
        if (mp3_av_available()) {
            k = K_MP3;
            ok_conv = true;
        }
    }
    if (!ok_conv) return ACMERR_NOTPOSSIBLE;
    if (drv && (k == K_MP3 || drv_for(k, s.tag, d.tag) != drv)) return ACMERR_NOTPOSSIBLE;   /* not this driver's conversion */
    if (k != K_MP3) {
        if (Drv *by = drv_for(k, s.tag, d.tag); !drv && by && by->disabled) return ACMERR_NOTPOSSIBLE;   /* bug: disabled drivers still converted */
    }
    if (filter || (flags & OPEN_ASYNC)) return ACMERR_NOTPOSSIBLE;   /* the built-in drivers are synchronous, without filters */
    if (flags & OPEN_QUERY) return MMSYSERR_NOERROR;
    Stream *st = new (std::nothrow) Stream;
    if (!st) return MMSYSERR_NOMEM;
    st->src = s; st->dst = d; st->kind = k; st->drvh = had;
    if (k == K_MP3) {
        st->mp3 = mp3_dec_open(s);
        if (!st->mp3) { delete st; return ACMERR_NOTPOSSIBLE; }
    }
    bool ins_ok = false;
    {
        tt::SysvScopedLock l(lock);
        if (tt::try_alloc_probe(sizeof(Stream *) + 64u)) {
            streams.insert(st);
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete st; return MMSYSERR_NOMEM; }
    HANDLE h = (HANDLE)st;
    if (tt_poke_copy(phas, &h, sizeof h)) return MMSYSERR_NOERROR;
    tt_acmStreamClose(h, 0);
    return MMSYSERR_INVALPARAM;
}
static WINAPI MMRESULT tt_acmStreamClose(HANDLE has, DWORD flags)
{
    Stream *st;
    bool exiting = false;
    tt::UnwindUndo close_undo(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(lock);
        static_cast<Stream *>(p)->closing = false;
        pthread_cond_broadcast(&idle);
    }, /*at_end=*/true);
    {
        tt::SysvScopedLock l(lock);
        st = streams.count((Stream *)has) ? (Stream *)has : nullptr;
        if (!st || st->closing) return MMSYSERR_INVALHANDLE;
        if (flags) return MMSYSERR_INVALFLAG;
        if (st->converting) return ACMERR_BUSY;   /* a conversion on another thread is in progress */
        /* other calls (size, reset, prepare...) are short: wait for them (bug: ACMERR_BUSY for those too) */
        st->closing = true;
        close_undo.held(st);
        while (st->users && !tt_process_only_exiter()) tt_cond_wait_look(&idle, &lock);
        exiting = (st->users != 0);
        close_undo.end();
        streams.erase(st);
    }
    if (!exiting) delete st;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmStreamSize(HANDLE has, DWORD in, DWORD *out, DWORD flags)
{
    if (!out || !tt_mem_writable(out, sizeof(DWORD))) return MMSYSERR_INVALPARAM;
    StreamUseT<false> use(has);
    Stream *st = use.get();
    if (!st) return MMSYSERR_INVALHANDLE;
    if (flags & ~1u) return MMSYSERR_INVALFLAG;
    *out = 0;   /* also for an empty input (Win11 26100) */
    if (!in) return MMSYSERR_INVALPARAM;
    return stream_size(st, in, out, !(flags & 1));
}
static WINAPI MMRESULT tt_acmStreamReset(HANDLE has, DWORD flags)
{
    StreamUse use(has);
    Stream *st = use.get();
    if (!st) return MMSYSERR_INVALHANDLE;
    if (flags) return MMSYSERR_INVALFLAG;
    {
        /* convert_lock is fiber-keyed recursive for UnwindLock in acmStreamConvert; mp3_dec_reset is pure host work,
         * so HostCallLock holds tt_nosuspend across it so neither SuspendThread nor TerminateThread can park holding it. */
        tt::HostCallLock cl(&st->convert_lock);
        if (st->mp3) mp3_dec_reset(st->mp3);
    }
    return MMSYSERR_NOERROR;   /* synchronous: nothing is pending */
}
static WINAPI MMRESULT tt_acmStreamMessage(HANDLE has, UINT msg, LPARAM a, LPARAM b)
{
    (void)msg; (void)a; (void)b;
    return stream_valid(has) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE;
}
static WINAPI MMRESULT tt_acmStreamPrepareHeader(HANDLE has, ACMSTREAMHEADER_ *h, DWORD flags)
{
    StreamUse use(has);
    Stream *st = use.get();
    if (!st) return MMSYSERR_INVALHANDLE;
    if (!h || !tt_mem_writable(h, sizeof *h)) return MMSYSERR_INVALPARAM;
    ACMSTREAMHEADER_ hdr = {};
    if (!tt_peek_copy(&hdr, h, sizeof hdr) || hdr.cbStruct < sizeof hdr) return MMSYSERR_INVALPARAM;
    if (flags) return MMSYSERR_INVALFLAG;
    if (hdr.fdwStatus & STATUS_PREPARED) return MMSYSERR_NOERROR;
    if (!hdr.pbSrc || !hdr.pbDst || !hdr.cbSrcLength) return MMSYSERR_INVALPARAM;
    DWORD need;
    if (MMRESULT r = stream_size(st, hdr.cbSrcLength, &need, true)) return r;
    if (sizeof(void *) == 8) {   /* 64-bit Windows checks the destination is writable (Wine's test: a length of -4 fails there) */
        uintptr_t cur = (uintptr_t)hdr.pbDst, end = 0;
        if (!tt::checked_add(cur, (uintptr_t)hdr.cbDstLength, &end)) return MMSYSERR_INVALPARAM;
        MBI_ mbi;
        auto vq = (SIZE_T (WINAPI *)(const void *, MBI_ *, SIZE_T))ACM_CACHED_BUILTIN("kernel32", "VirtualQuery");
        while (cur < end) {
            if (!vq((const void *)cur, &mbi, sizeof mbi) || mbi.State != 0x1000 /* MEM_COMMIT */ || !(mbi.Protect & 0xCC /* RW, WC, ERW, EWC */)) return MMSYSERR_INVALPARAM;
            uintptr_t next = 0;
            if (!mbi.RegionSize || !tt::checked_add((uintptr_t)mbi.BaseAddress, (uintptr_t)mbi.RegionSize, &next) || next <= cur) break;
            cur = next;
        }
    }
    DWORD new_status = (hdr.fdwStatus & STATUS_DONE) | STATUS_PREPARED;
    DWORD res[2] = { hdr.cbSrcLength, hdr.cbDstLength };
    if (!tt_poke(&h->fdwStatus, new_status) || !tt_poke_copy(h->dwReservedDriver, res, sizeof res)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmStreamUnprepareHeader(HANDLE has, ACMSTREAMHEADER_ *h, DWORD flags)
{
    StreamUse use(has);
    Stream *st = use.get();
    if (!st) return MMSYSERR_INVALHANDLE;
    if (!h || !tt_mem_writable(h, sizeof *h)) return MMSYSERR_INVALPARAM;
    ACMSTREAMHEADER_ hdr = {};
    if (!tt_peek_copy(&hdr, h, sizeof hdr) || hdr.cbStruct < sizeof hdr) return MMSYSERR_INVALPARAM;
    if (flags) return MMSYSERR_INVALFLAG;
    if (!(hdr.fdwStatus & STATUS_PREPARED)) return ACMERR_UNPREPARED;
    if (hdr.fdwStatus & STATUS_INQUEUE) return ACMERR_BUSY;
    DWORD new_status = hdr.fdwStatus & ~STATUS_PREPARED;
    if (!tt_poke(&h->fdwStatus, new_status)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmStreamConvert(HANDLE has, ACMSTREAMHEADER_ *h, DWORD flags)
{
    StreamUse use(has);
    Stream *st = use.get();
    if (!st) return MMSYSERR_INVALHANDLE;
    if (!h || !tt_mem_writable(h, sizeof *h)) return MMSYSERR_INVALPARAM;
    ACMSTREAMHEADER_ hdr = {};
    if (!tt_probe_peek_copy(&hdr, h, sizeof hdr)) return MMSYSERR_INVALPARAM;
    if (hdr.cbStruct < sizeof hdr) return MMSYSERR_INVALPARAM;
    if (flags & ~(CONVERT_BLOCKALIGN | CONVERT_START | CONVERT_END)) return MMSYSERR_INVALFLAG;
    if (!(hdr.fdwStatus & STATUS_PREPARED)) return ACMERR_UNPREPARED;
    if (hdr.fdwStatus & STATUS_INQUEUE) return ACMERR_BUSY;
    if (hdr.cbSrcLength > hdr.dwReservedDriver[0] || hdr.cbDstLength > hdr.dwReservedDriver[1]) return MMSYSERR_INVALPARAM;   /* grown since prepared */
    Converting busy(st);   /* before buffer probes: faulting large demand-zero buffers must report ACMERR_BUSY to concurrent Close */
    DWORD probe_dst = hdr.cbDstLength;
#if !TT_64
    /* 32-bit Windows (Lost Horizon bug 24723, msacm.c:968) allows huge cbDstLength (e.g. (DWORD)-4)
     * in PrepareHeader+Convert; probe only the upper bound convert() can actually write, and clamp
     * hdr.cbDstLength to that bound so convert() can never write past probed memory. */
    if (hdr.cbDstLength) {
        DWORD max_dst = 0;
        if (st->kind == K_MP3) {
            if (hdr.cbSrcLength && stream_size(st, hdr.cbSrcLength, &max_dst, true) == MMSYSERR_NOERROR) {
                uint64_t cap = (uint64_t)max_dst + 16384ull * st->dst.align;
                if (cap < probe_dst) probe_dst = (DWORD)cap;
            }
        } else if (hdr.cbSrcLength && stream_size(st, hdr.cbSrcLength, &max_dst, true) == MMSYSERR_NOERROR) {
            uint64_t cap = (uint64_t)max_dst + (st->kind == K_PCM ? (uint64_t)st->dst.align : 0ull);
            if (cap < probe_dst) probe_dst = (DWORD)cap;
        } else if (st->kind == K_DECODE && (st->src.tag == TAG_IMA || st->src.tag == TAG_MSADPCM) &&
                   !(flags & CONVERT_BLOCKALIGN) && hdr.cbSrcLength >= min_unit(st->src) && hdr.cbSrcLength < st->src.align) {
            /* Partial-block ADPCM decode without BLOCKALIGN writes up to one decoded block. */
            uint64_t cap = (uint64_t)st->src.spb * st->dst.align;
            if (cap < probe_dst) probe_dst = (DWORD)cap;
        } else if (hdr.cbSrcLength < st->src.align ||
                   (st->kind == K_ENCODE && st->dst.tag == TAG_IMA && hdr.cbSrcLength < (uint64_t)st->dst.spb * st->src.align)) {
            probe_dst = 1;
            hdr.cbDstLength = 0;
        }
    }
#endif
    if ((hdr.cbSrcLength && (!hdr.pbSrc || !tt_vm_buf_readable(hdr.pbSrc, hdr.cbSrcLength, /*user_only=*/true))) ||
        (probe_dst && (!hdr.pbDst || !tt_vm_buf_writable(hdr.pbDst, probe_dst, /*host_syscall=*/false, /*user_only=*/true))))
        return MMSYSERR_INVALPARAM;
#if !TT_64
    if (hdr.cbDstLength > probe_dst) hdr.cbDstLength = probe_dst;
#endif
    DWORD st_val = hdr.fdwStatus & ~STATUS_DONE;
    if (!tt_probe_poke_copy(&h->fdwStatus, &st_val, sizeof st_val)) return MMSYSERR_INVALPARAM;
    MMRESULT cr;
    {
        tt::UnwindLock cl(st->convert_lock);
        cr = convert(st, &hdr, flags);
    }
    if (!tt_probe_poke_copy(&h->cbSrcLengthUsed, &hdr.cbSrcLengthUsed, sizeof hdr.cbSrcLengthUsed) ||
        !tt_probe_poke_copy(&h->cbDstLengthUsed, &hdr.cbDstLengthUsed, sizeof hdr.cbDstLengthUsed))
        return MMSYSERR_INVALPARAM;
    if (cr) return cr;
    DWORD cur_st = st_val;
    if (!tt_probe_peek_copy(&cur_st, &h->fdwStatus, sizeof cur_st)) return MMSYSERR_INVALPARAM;
    cur_st |= STATUS_DONE;
    if (!tt_probe_poke_copy(&h->fdwStatus, &cur_st, sizeof cur_st)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}

/* the format the drivers would convert pwfxSrc to, within the constraints of the flags */
static WINAPI MMRESULT tt_acmFormatSuggest(HANDLE had, const void *wsrc, void *wdst, DWORD cb, DWORD flags)
{
    constexpr DWORD F_TAG = 0x10000, F_CH = 0x20000, F_RATE = 0x40000, F_BITS = 0x80000;
    if (flags & ~(F_TAG | F_CH | F_RATE | F_BITS)) return MMSYSERR_INVALFLAG;
    if (!wsrc || !wdst || !tt_mem_readable(wsrc, 16) || !tt_mem_writable(wdst, cb ? cb : 16)) return MMSYSERR_INVALPARAM;
    Drv *drv = nullptr;
    if (had && !(drv = drv_open(had))) return MMSYSERR_INVALHANDLE;
    if (cb < sizeof(WFX) - 2) return MMSYSERR_INVALPARAM;
    WFX s = {}, d = {};
    if (!tt_probe_peek_copy(&s, wsrc, sizeof s - 2) || !tt_probe_peek_copy(&d, wdst, sizeof d - 2))
        return MMSYSERR_INVALPARAM;
    WORD tag = flags & F_TAG ? d.tag : s.tag == TAG_PCM || tag_info(s.tag) ? TAG_PCM : 0;
    /* a codec suggests its own format for PCM (Windows); a tag outside the driver is not possible */
    if (drv && !(flags & F_TAG) && s.tag == TAG_PCM && drv->support == SUPPORT_CODEC) tag = drv->tags[1];
    Format fs, fd;
    /* a PCM source with a wrong block align or byte rate is no format when flags constrain it (Win11 26100),
     * while flags==0 on a valid-aligned PCM source accepts arbitrary sample rates (e.g. 0xdeadbeef) */
    bool pcm_like = s.tag == TAG_PCM && s.ch && s.ch <= 2 && (s.bits == 8 || s.bits == 16);
    bool src_valid = parse(wsrc, &fs) || (!drv && !flags && pcm_like && s.rate && s.align == s.ch * s.bits / 8);
    DWORD need;
    if (flags & F_TAG) need = tag && tag_info(tag) ? format_size(tag) : 16;
    else if (drv) need = drv_max_format(drv);
    else need = (src_valid || pcm_like) && tag && tag_info(tag) ? format_size(tag) : MAX_FORMAT_SIZE;
    if (need && cb < need) return MMSYSERR_INVALPARAM;
    if (drv && (!drv_has(drv, (WORD)s.tag) || !drv_has(drv, tag))) return ACMERR_NOTPOSSIBLE;
    if (!tag_info(s.tag)) return MMSYSERR_NODRIVER;
    if (!tag || !tag_info(tag)) return ACMERR_NOTPOSSIBLE;
    WORD ch = flags & F_CH ? d.ch : s.ch;
    DWORD rate = flags & F_RATE ? d.rate : s.rate;
    WORD bits = flags & F_BITS ? d.bits : tag == TAG_PCM ? (s.tag == TAG_PCM ? s.bits : 16) : 0;
    /* no channels or more than two: nothing converts to that (bug: a division by zero in make_format) */
    if (!ch || ch > 2) return ACMERR_NOTPOSSIBLE;
    BYTE out[64];
    make_format(tag, ch, rate, bits, out);
    /* the suggestion must be something a driver converts to (a PCM source keeps odd rates: Windows) */
    Kind k;
    if (!src_valid) return ACMERR_NOTPOSSIBLE;
    DWORD copy_sz = format_size(tag);
    if (cb < copy_sz) copy_sz = cb;
    if (s.tag == TAG_PCM && tag == TAG_PCM) {
        if (!ch || ch > 2 || (bits != 8 && bits != 16)) return ACMERR_NOTPOSSIBLE;
        if (drv && drv->support != SUPPORT_CONVERTER) return ACMERR_NOTPOSSIBLE;   /* codecs do not convert PCM to PCM */
    } else if (!parse(out, &fd) || !pick(fs, fd, &k)) return drv ? ACMERR_NOTPOSSIBLE : MMSYSERR_NODRIVER;
    else if (drv && drv_for(k, fs.tag, fd.tag) != drv) return ACMERR_NOTPOSSIBLE;
    else if (Drv *by = drv_for(k, fs.tag, fd.tag); !drv && by && by->disabled) return ACMERR_NOTPOSSIBLE;
    if (!tt_probe_poke_copy(wdst, out, copy_sz)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}

static WINAPI MMRESULT tt_acmMetrics(HANDLE hao, UINT metric, void *out)
{
    Drv *drv = hao ? drv_id(hao) : nullptr;
    if (hao && !drv) drv = drv_open(hao);
    if (hao && !drv && !stream_valid(hao)) return MMSYSERR_INVALHANDLE;   /* the handle first (Windows) */
    DWORD v;
    switch (metric) {
    case 1: v = 4; break;                 /* ACM_METRIC_COUNT_DRIVERS: msadp32, imaadp32, msg711, the PCM converter */
    case 2: v = 3; break;                 /* COUNT_CODECS */
    case 3: v = 1; break;                 /* COUNT_CONVERTERS */
    case 4: case 5: case 6: v = 0; break; /* COUNT_FILTERS, COUNT_DISABLED, COUNT_HARDWARE */
    case 20: v = 4; break;                /* COUNT_LOCAL_DRIVERS */
    case 21: v = 3; break;
    case 22: v = 1; break;
    case 23: case 24: v = 0; break;
    case 30: case 31: return MMSYSERR_NOTSUPPORTED;   /* HARDWARE_WAVE_INPUT/OUTPUT: no hardware drivers */
    case 50: v = drv ? drv_max_format(drv) : MAX_FORMAT_SIZE; break;   /* MAX_SIZE_FORMAT */
    case 51: v = 0; break;                /* MAX_SIZE_FILTER: no filters */
    case 100:                             /* DRIVER_SUPPORT */
        if (!drv) return MMSYSERR_INVALHANDLE;
        v = drv->support | (drv->disabled ? SUPPORT_DISABLED : 0);
        break;
    case 101:                             /* DRIVER_PRIORITY */
        if (!drv) return MMSYSERR_INVALHANDLE;
        v = (DWORD)(drv - drvs) + 1;
        break;
    default: return MMSYSERR_NOTSUPPORTED;
    }
    if (!out || !tt_mem_writable(out, sizeof(DWORD))) return MMSYSERR_INVALPARAM;
    if (hao && metric < 50) return MMSYSERR_NOTSUPPORTED;   /* the counts are global */
    if (hao && !drv) return MMSYSERR_NOTSUPPORTED;          /* a stream has no format sizes of its own */
    if (metric == 51) {
        DWORD z = 0;
        if (!tt_probe_poke_copy(out, &z, sizeof z)) return MMSYSERR_INVALPARAM;
        return ACMERR_NOTPOSSIBLE;
    }
    if (!tt_probe_poke_copy(out, &v, sizeof v)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}

template <class T>
static bool probe_acm_struct(T *p, DWORD min_cb = (DWORD)sizeof(T), DWORD *out_cb = nullptr)
{
    if (!p || !tt_mem_writable(p, min_cb)) return false;
    DWORD cb = 0;
    if (!tt_probe_peek_copy(&cb, &p->cbStruct, sizeof cb)) return false;
    if (cb < min_cb || !tt_mem_writable(p, cb)) return false;
    if (out_cb) *out_cb = cb;
    return true;
}

static MMRESULT tag_details(HANDLE had, ACMFORMATTAGDETAILSW_ *d, DWORD flags)
{
    if (flags & ~0xFu) return MMSYSERR_INVALFLAG;
    if (!probe_acm_struct(d)) return MMSYSERR_INVALPARAM;
    Drv *drv = nullptr;
    if (had && !(drv = drv_open(had)) && !(drv = drv_id(had))) return MMSYSERR_INVALHANDLE;
    const TagInfo *t = nullptr;
    DWORD index = 0;
    switch (flags) {
    case 0:   /* ACM_FORMATTAGDETAILSF_INDEX: requires a driver handle on Windows */
        if (!drv) return MMSYSERR_INVALHANDLE;
        if (d->dwFormatTagIndex >= drv->ntags) return ACMERR_NOTPOSSIBLE;
        t = tag_info(drv->tags[d->dwFormatTagIndex]);
        index = d->dwFormatTagIndex;
        break;
    case 1:   /* FORMATTAG */
        t = tag_info((WORD)d->dwFormatTag);
        if (!t || d->dwFormatTag > 0xFFFF || (drv && !drv_has(drv, t->tag))) return ACMERR_NOTPOSSIBLE;
        break;
    case 2:   /* LARGESTSIZE: of a tag, or of all (WAVE_FORMAT_UNKNOWN) */
        if (!d->dwFormatTag) {
            t = tag_info(TAG_MSADPCM);
            if (drv) for (unsigned i = 0; i < drv->ntags; i++) if (!i || format_size(drv->tags[i]) > format_size(t->tag)) t = tag_info(drv->tags[i]);
        } else if (!(t = tag_info((WORD)d->dwFormatTag)) || d->dwFormatTag > 0xFFFF || (drv && !drv_has(drv, t->tag))) return ACMERR_NOTPOSSIBLE;
        break;
    default: return MMSYSERR_INVALFLAG;
    }
    if (flags || !drv) { index = (DWORD)(t - tags); if (drv) for (unsigned i = 0; i < drv->ntags; i++) if (drv->tags[i] == t->tag) index = i; }
    d->dwFormatTagIndex = index;
    d->dwFormatTag = t->tag;
    d->cbFormatSize = format_size(t->tag);
    d->fdwSupport = t->support;
    d->cStandardFormats = std_count(t->tag);
    to_w(d->szFormatTag, t->name, 48);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmFormatTagDetailsW(HANDLE had, ACMFORMATTAGDETAILSW_ *d, DWORD flags)
{
    if (flags & ~0xFu) return MMSYSERR_INVALFLAG;
    if (!probe_acm_struct(d)) return MMSYSERR_INVALPARAM;
    return tag_details(had, d, flags);
}
static WINAPI MMRESULT tt_acmFormatTagDetailsA(HANDLE had, ACMFORMATTAGDETAILSA_ *a, DWORD flags)
{
    if (!probe_acm_struct(a)) return MMSYSERR_INVALPARAM;
    ACMFORMATTAGDETAILSW_ w = {};
    w.cbStruct = sizeof w; w.dwFormatTagIndex = a->dwFormatTagIndex; w.dwFormatTag = a->dwFormatTag;
    if (MMRESULT r = tag_details(had, &w, flags)) return r;
    a->dwFormatTagIndex = w.dwFormatTagIndex; a->dwFormatTag = w.dwFormatTag; a->cbFormatSize = w.cbFormatSize;
    a->fdwSupport = w.fdwSupport; a->cStandardFormats = w.cStandardFormats;
    tt_utf16_to_acp(w.szFormatTag, -1, a->szFormatTag, 48);
    return MMSYSERR_NOERROR;
}

static MMRESULT format_details(HANDLE had, DWORD *index, DWORD tag, DWORD *support, void *pwfx, DWORD cbwfx, char *text, DWORD flags)
{
    if (flags & ~0xFu) return MMSYSERR_INVALFLAG;
    Drv *drv = nullptr;
    if (had && !(drv = drv_open(had)) && !(drv = drv_id(had))) return MMSYSERR_INVALHANDLE;
    if (!pwfx || !tt_mem_writable(pwfx, cbwfx ? cbwfx : 16)) return MMSYSERR_INVALPARAM;
    if (*support & ~0x1Fu) return MMSYSERR_INVALPARAM;
    const TagInfo *t = tag_info((WORD)tag);
    if (drv && t && !drv_has(drv, t->tag)) t = nullptr;   /* not one of this driver's tags */
    Format f;
    switch (flags) {
    case 0: { /* ACM_FORMATDETAILSF_INDEX: standard format #index of the tag */
        if (!t || tag > 0xFFFF || *index >= std_count((WORD)tag)) return drv ? MMSYSERR_INVALPARAM : ACMERR_NOTPOSSIBLE;
        if (cbwfx < 16) return MMSYSERR_INVALPARAM;
        BYTE tmp[64] = {};
        std_format((WORD)tag, *index, tmp);
        DWORD full_sz = format_size((WORD)tag);
        DWORD wr = (full_sz <= sizeof(tmp) && tt_mem_writable(pwfx, full_sz)) ? full_sz : std::min(cbwfx, full_sz);
        memcpy(pwfx, tmp, wr);
        parse(tmp, &f);
        break;
    }
    case 1:   /* FORMAT: details of the given format */
        if (cbwfx < 16) return MMSYSERR_INVALPARAM;
        if (((const WFX *)pwfx)->tag == 0) return MMSYSERR_INVALPARAM;
        if (!t || ((const WFX *)pwfx)->tag != tag || !parse(pwfx, &f)) return ACMERR_NOTPOSSIBLE;
        break;
    default: return MMSYSERR_INVALFLAG;
    }
    *support = t->support;
    describe(f, text, 128);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmFormatDetailsW(HANDLE had, ACMFORMATDETAILSW_ *d, DWORD flags)
{
    if (flags & ~0xFu) return MMSYSERR_INVALFLAG;
    if (!probe_acm_struct(d)) return MMSYSERR_INVALPARAM;
    char text[128];
    if (MMRESULT r = format_details(had, &d->dwFormatIndex, d->dwFormatTag, &d->fdwSupport, d->pwfx, d->cbwfx, text, flags)) return r;
    to_w(d->szFormat, text, 128);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmFormatDetailsA(HANDLE had, ACMFORMATDETAILSA_ *d, DWORD flags)
{
    if (!probe_acm_struct(d)) return MMSYSERR_INVALPARAM;
    char text[128];
    if (MMRESULT r = format_details(had, &d->dwFormatIndex, d->dwFormatTag, &d->fdwSupport, d->pwfx, d->cbwfx, text, flags)) return r;
    memcpy(d->szFormat, text, sizeof text);
    return MMSYSERR_NOERROR;
}

/* ================================================================== drivers and enumeration */
namespace {
#pragma pack(push, 1)
template <class C> struct DRIVERDETAILS_ {
    DWORD cbStruct, fccType, fccComp; WORD wMid, wPid; DWORD vdwACM, vdwDriver, fdwSupport, cFormatTags, cFilterTags; HANDLE hicon;
    C szShortName[32], szLongName[128], szCopyright[80], szLicensing[128], szFeatures[512];
};
struct ACMFILTERTAGDETAILS_ { DWORD cbStruct, dwFilterTagIndex, dwFilterTag, cbFilterSize, fdwSupport, cStandardFilters; };
struct ACMFILTERDETAILS_ { DWORD cbStruct, dwFilterIndex, dwFilterTag, fdwSupport; void *pwfltr; DWORD cbwfltr; };
#pragma pack(pop)
constexpr DWORD ENUM_NOLOCAL = 0x40000000, ENUM_DISABLED = 0x80000000;
template <class C> void put(C *dst, const char *s, size_t n) { size_t i = 0; for (; s[i] && i + 1 < n; i++) dst[i] = (C)(BYTE)s[i]; dst[i] = 0; }
template <class C> void put(C *dst, const WCHAR *src, size_t n)
{
    size_t i = 0;
    for (; i + 1 < n && src[i]; i++) dst[i] = (sizeof(C) == 1 && src[i] > 0x7F) ? (C)'?' : (C)src[i];
    dst[i] = 0;
}
template <class DstC, class SrcC> void convert_dd(DRIVERDETAILS_<DstC> &dst, const DRIVERDETAILS_<SrcC> &src)
{
    dst.fccType = src.fccType; dst.fccComp = src.fccComp;
    dst.wMid = src.wMid; dst.wPid = src.wPid;
    dst.vdwACM = src.vdwACM; dst.vdwDriver = src.vdwDriver;
    dst.fdwSupport = src.fdwSupport; dst.cFormatTags = src.cFormatTags;
    dst.cFilterTags = src.cFilterTags; dst.hicon = src.hicon;
    put(dst.szShortName, src.szShortName, 32);
    put(dst.szLongName, src.szLongName, 128);
    put(dst.szCopyright, src.szCopyright, 80);
    put(dst.szLicensing, src.szLicensing, 128);
    put(dst.szFeatures, src.szFeatures, 512);
}
template <class C> MMRESULT driver_details(HANDLE hadid, DRIVERDETAILS_<C> *dd, DWORD flags, bool check_dd_first)
{
    DWORD snap_cb = 0;
    if (check_dd_first && !probe_acm_struct(dd, 4, &snap_cb)) return MMSYSERR_INVALPARAM;
    auto read_dd_cb = [&]() -> DWORD {
        if (check_dd_first)
            return snap_cb < sizeof(DRIVERDETAILS_<C>) ? snap_cb : (DWORD)sizeof(DRIVERDETAILS_<C>);
        if (!dd || !tt_mem_writable(dd, 4)) return 0;
        DWORD raw_cb = 0;
        memcpy(&raw_cb, &dd->cbStruct, sizeof raw_cb);
        if (raw_cb < 4) return 0;
        DWORD cb = raw_cb < sizeof(DRIVERDETAILS_<C>) ? raw_cb : (DWORD)sizeof(DRIVERDETAILS_<C>);
        return tt_mem_writable(dd, cb) ? cb : 0;
    };
    {
        FuncDrvUse fdu(hadid);
        if (FuncDrv *fd = fdu.get()) {
            if (flags) return MMSYSERR_INVALFLAG;
            DWORD cb = read_dd_cb();
            if (!cb) return MMSYSERR_INVALPARAM;
            DRIVERDETAILS_<C> o = {};
            o.cbStruct = cb;
            DRIVERDETAILS_<WCHAR> tmp = {};   /* (room for the wide form: see ask_driver) */
            tmp.cbStruct = fd->wide ? sizeof tmp : sizeof(DRIVERDETAILS_<char>);
            if (MMRESULT r = (MMRESULT)call_drv(fd->proc, fd->drv_id, hadid, 0x600A /* ACMDM_DRIVER_DETAILS */, (LPARAM)&tmp, 0, 1)) return r;
            if (fd->wide) convert_dd(o, tmp); else convert_dd(o, *(const DRIVERDETAILS_<char> *)&tmp);
            if (!tt_poke_copy(dd, &o, o.cbStruct)) return MMSYSERR_INVALPARAM;
            return MMSYSERR_NOERROR;
        }
    }
    Drv *d = drv_id(hadid);
    if (!d) d = drv_open(hadid);
    if (!d) return MMSYSERR_INVALHANDLE;
    if (flags) return MMSYSERR_INVALFLAG;
    DWORD cb = read_dd_cb();
    if (!cb) return MMSYSERR_INVALPARAM;
    DRIVERDETAILS_<C> o = {};
    o.cbStruct = cb;
    o.fccType = 0x63647561;   /* 'audc' */
    o.wMid = 1; o.wPid = d->pid;   /* MM_MICROSOFT */
    o.vdwACM = 0x03320000; o.vdwDriver = 0x04000000;
    o.fdwSupport = d->support;
    o.cFormatTags = d->ntags;
    put(o.szShortName, d->short_name, 32);
    put(o.szLongName, d->long_name, 128);
    put(o.szCopyright, "Copyright (c) Microsoft Corporation", 80);
    memcpy(dd, &o, o.cbStruct);
    return MMSYSERR_NOERROR;
}
/* the drivers an enumeration over "all" or one driver visits */
template <class F> void each_driver(HANDLE had, F f)
{
    Drv *one = had ? drv_open(had) : nullptr;
    for (auto &d : drvs) if ((!one || one == &d) && !d.disabled) if (!f(&d)) return;
}
typedef BOOL (WINAPI *TAGCB)(HANDLE, void *, DWORD_PTR, DWORD);
template <class T> MMRESULT tag_enum(HANDLE had, T *paftd, TAGCB cb, DWORD_PTR inst, DWORD flags, bool wide)
{
    if (wide && flags) return MMSYSERR_INVALFLAG;
    if (!probe_acm_struct(paftd)) return MMSYSERR_INVALPARAM;
    if (!wide && flags) return MMSYSERR_INVALFLAG;
    if (had && !drv_open(had)) return MMSYSERR_INVALHANDLE;
    if (!tt_code_callable((const void *)cb)) return MMSYSERR_INVALPARAM;
    T snap = {};
    if (!tt_peek_copy(&snap, paftd, sizeof snap)) return MMSYSERR_INVALPARAM;
    bool pcm_done = false, poke_err = false;
    each_driver(had, [&](Drv *d) {
        for (unsigned i = 0; i < d->ntags; i++) {
            if (d->tags[i] == TAG_PCM && !had) { if (pcm_done) continue; pcm_done = true; }   /* PCM once over all drivers */
            const TagInfo *t = tag_info(d->tags[i]);
            T item = snap;
            item.dwFormatTagIndex = i; item.dwFormatTag = t->tag; item.cbFormatSize = format_size(t->tag);
            item.fdwSupport = d->support; item.cStandardFormats = std_count(t->tag);
            if (wide) put((WCHAR *)item.szFormatTag, t->name, 48); else put((char *)item.szFormatTag, t->name, 48);
            if (!tt_poke_copy(paftd, &item, sizeof item)) { poke_err = true; return false; }
            BOOL cont = FALSE;
            { tt::AppCall app; cont = cb((HANDLE)d, paftd, inst, d->support); }
            if (!cont) return false;
        }
        return true;
    });
    return poke_err ? MMSYSERR_INVALPARAM : MMSYSERR_NOERROR;
}
constexpr DWORD FE_TAG = 0x10000, FE_CH = 0x20000, FE_RATE = 0x40000, FE_BITS = 0x80000, FE_CONVERT = 0x100000, FE_SUGGEST = 0x200000,
    FE_HARDWARE = 0x400000, FE_INPUT = 0x800000, FE_OUTPUT = 0x1000000;
template <class T> MMRESULT format_enum(HANDLE had, T *pafd, TAGCB cb, DWORD_PTR inst, DWORD flags, bool wide)
{
    if (!pafd || !tt_mem_writable(pafd, sizeof *pafd)) return MMSYSERR_INVALPARAM;
    DWORD cb_struct = pafd->cbStruct;
    if (cb_struct < sizeof *pafd || !tt_mem_writable(pafd, cb_struct)) return MMSYSERR_INVALPARAM;
    if (had && !drv_open(had)) return MMSYSERR_INVALHANDLE;
    void *pwfx = pafd->pwfx;
    DWORD cbwfx = pafd->cbwfx;
    DWORD supp = pafd->fdwSupport;
    if (!tt_code_callable((const void *)cb) || !pwfx || supp) return MMSYSERR_INVALPARAM;
    if (flags & ~(FE_TAG | FE_CH | FE_RATE | FE_BITS | FE_CONVERT | FE_SUGGEST | FE_HARDWARE | FE_INPUT | FE_OUTPUT)) return MMSYSERR_INVALFLAG;
    if ((flags & FE_CONVERT) && (flags & FE_SUGGEST)) return MMSYSERR_INVALFLAG;
    Drv *one = had ? drv_open(had) : nullptr;
    if (cbwfx < (one ? drv_max_format(one) : MAX_FORMAT_SIZE)) return MMSYSERR_INVALPARAM;
    if (!tt_mem_writable(pwfx, cbwfx)) return MMSYSERR_INVALPARAM;
    if (flags & (FE_HARDWARE | FE_INPUT | FE_OUTPUT)) return MMSYSERR_NOERROR;   /* no hardware formats */
    /* the reference format (filters and CONVERT/SUGGEST read it before it is overwritten) */
    BYTE ref[64] = {};
    memcpy(ref, pwfx, std::min<DWORD>(cbwfx, sizeof ref));
    WFX rw; memcpy(&rw, ref, sizeof rw);
    Format rf;
    bool ref_ok = parse(ref, &rf);
    if ((flags & (FE_CONVERT | FE_SUGGEST)) && !ref_ok && !(rw.tag == TAG_PCM && rw.ch && rw.ch <= 2 && (rw.bits == 8 || rw.bits == 16))) return MMSYSERR_INVALPARAM;
    if (!ref_ok && rw.tag == TAG_PCM) { rf.tag = TAG_PCM; rf.channels = rw.ch; rf.rate = rw.rate; rf.bits = rw.bits; rf.align = rw.align; }
    T snap = {};
    if (!tt_peek_copy(&snap, pafd, sizeof snap)) return MMSYSERR_INVALPARAM;
    bool pcm_done = false, poke_err = false;
    each_driver(had, [&](Drv *d) {
        for (unsigned i = 0; i < d->ntags; i++) {
            WORD tag = d->tags[i];
            if ((flags & FE_TAG) && tag != rw.tag) continue;
            /* PCM once over all drivers; with CONVERT/SUGGEST each target belongs to the driver converting to it */
            if (tag == TAG_PCM && !had && !(flags & (FE_CONVERT | FE_SUGGEST))) { if (pcm_done) continue; pcm_done = true; }
            for (DWORD n = 0; n < std_count(tag); n++) {
                BYTE f[64];
                std_format(tag, n, f);
                Format ff;
                parse(f, &ff);
                if ((flags & FE_CH) && ff.channels != rw.ch) continue;
                if ((flags & FE_RATE) && ff.rate != rw.rate) continue;
                if ((flags & FE_BITS) && ff.bits != rw.bits) continue;
                if (flags & (FE_CONVERT | FE_SUGGEST)) {
                    Kind k;
                    if (!pick(rf, ff, &k) || drv_for(k, rf.tag, ff.tag) != d) continue;
                    if ((flags & FE_SUGGEST) && (ff.rate != rf.rate || ff.channels != rf.channels)) continue;
                }
                T item = snap;
                item.dwFormatIndex = n; item.dwFormatTag = tag; item.fdwSupport = d->support;
                char text[128];
                describe(ff, text, sizeof text);
                if (wide) put((WCHAR *)item.szFormat, text, 128); else put((char *)item.szFormat, text, 128);
                if (!tt_poke_copy(pwfx, f, format_size(tag)) || !tt_poke_copy(pafd, &item, sizeof item)) { poke_err = true; return false; }
                BOOL cont = FALSE;
                { tt::AppCall app; cont = cb((HANDLE)d, pafd, inst, d->support); }
                if (!cont) return false;
            }
        }
        return true;
    });
    return poke_err ? MMSYSERR_INVALPARAM : MMSYSERR_NOERROR;
}
template <class T> MMRESULT filter_enum_check(HANDLE had, T *p, void *cb, DWORD flags, DWORD allowed, bool wide)
{
    if (wide && (flags & ~allowed)) return MMSYSERR_INVALFLAG;
    if (!probe_acm_struct(p)) return MMSYSERR_INVALPARAM;
    if (!wide && (flags & ~allowed)) return MMSYSERR_INVALFLAG;
    if (had && !drv_open(had)) return MMSYSERR_INVALHANDLE;
    if (!tt_code_callable(cb)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;   /* the built-in drivers have no filters: nothing to enumerate */
}
}   // namespace

static WINAPI MMRESULT tt_acmDriverEnum(BOOL (WINAPI *cb)(HANDLE, DWORD_PTR, DWORD), DWORD_PTR inst, DWORD flags)
{
    if (!tt_code_callable((const void *)cb)) return MMSYSERR_INVALPARAM;
    if (flags & ~(ENUM_NOLOCAL | ENUM_DISABLED)) return MMSYSERR_INVALFLAG;
    /* the program's own drivers first: they have priority (acmDriverAdd's documentation). The callback may add and remove some */
    for (unsigned last = 0; !(flags & ENUM_NOLOCAL);) {
        FuncDrv *next = nullptr;
        DWORD support = 0;
        {
            tt::ScopedLock l(lock);
            for (FuncDrv *fd : func_drvs) if (fd->nr > last && (!next || fd->nr < next->nr)) next = fd;
            if (!next) break;
            last = next->nr;
            support = next->support;
        }
        BOOL cont = FALSE;
        { tt::AppCall app; cont = cb((HANDLE)next, inst, support); }
        if (!cont) return MMSYSERR_NOERROR;
    }
    for (auto &d : drvs) {
        if (d.disabled && !(flags & ENUM_DISABLED)) continue;
        BOOL cont = FALSE;
        { tt::AppCall app; cont = cb((HANDLE)&d, inst, d.support | (d.disabled ? SUPPORT_DISABLED : 0)); }
        if (!cont) break;
    }
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmDriverDetailsW(HANDLE hadid, DRIVERDETAILS_<WCHAR> *dd, DWORD flags) { return driver_details(hadid, dd, flags, false); }
static WINAPI MMRESULT tt_acmDriverDetailsA(HANDLE hadid, DRIVERDETAILS_<char> *dd, DWORD flags) { return driver_details(hadid, dd, flags, true); }
static ACMDRVOPENDESC_ open_desc(void)
{
    ACMDRVOPENDESC_ od = {};
    od.cbStruct = sizeof od;
    od.fccType = 0x63647561; /* 'audc' */
    od.dwVersion = 0x05000000;
    return od;
}
/* a driver of acmDriverAdd(ACM_DRIVERADDF_FUNCTION): its procedure gets DRV_OPEN and DRV_CLOSE for each HACMDRIVER */
static WINAPI MMRESULT tt_acmDriverClose(HANDLE had, DWORD flags);
static MMRESULT func_open(HANDLE *phad, HANDLE hadid, DWORD flags)
{
    FuncDrvUse u(hadid);
    FuncDrv *fd = u.get();
    if (!fd) return MMSYSERR_INVALHANDLE;
    if (flags) return MMSYSERR_INVALFLAG;
    ACMDRVOPENDESC_ od = open_desc();
    DWORD_PTR id = (DWORD_PTR)call_drv(fd->proc, 0, hadid, 0x0003 /* DRV_OPEN */, 0, (LPARAM)&od);
    if (!id) return od.dwError ? (MMRESULT)od.dwError : 1 /* MMSYSERR_ERROR */;
    OpenDrv *o = new (std::nothrow) OpenDrv;
    if (!o) { call_drv(fd->proc, id, hadid, 0x0004 /* DRV_CLOSE */, 0, 0); return MMSYSERR_NOMEM; }
    o->fd = fd; o->id = id;
    bool ins_ok = false;
    {
        tt::SysvScopedLock l(lock);
        if (tt::try_alloc_probe(sizeof(OpenDrv *) + 64u)) {
            open_drvs.insert(o); fd->opens++;
            /* a waiting acmDriverRemove gives up at once, not when the last call is over: the driver is open from here (bug: it answered nobody until then) */
            if (fd->remover) { fd->remover = nullptr; pthread_cond_broadcast(&idle); }
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete o; call_drv(fd->proc, id, hadid, 0x0004 /* DRV_CLOSE */, 0, 0); return MMSYSERR_NOMEM; }
    if (tt_poke_copy(phad, &o, sizeof o)) return MMSYSERR_NOERROR;
    tt_acmDriverClose((HANDLE)o, 0);
    return MMSYSERR_INVALPARAM;
}
static WINAPI MMRESULT tt_acmDriverOpen(HANDLE *phad, HANDLE hadid, DWORD flags)
{
    if (!phad || !tt_mem_writable(phad, sizeof(HANDLE))) return MMSYSERR_INVALPARAM;
    Drv *d = drv_id(hadid);
    if (!d) return func_open(phad, hadid, flags);
    if (flags) return MMSYSERR_INVALFLAG;
    if (d->disabled) return MMSYSERR_NOTENABLED_;
    OpenDrv *o = new (std::nothrow) OpenDrv;
    if (!o) return MMSYSERR_NOMEM;
    o->drv = d;
    bool ins_ok = false;
    {
        tt::SysvScopedLock l(lock);
        if (tt::try_alloc_probe(sizeof(OpenDrv *) + 64u)) {
            open_drvs.insert(o);
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete o; return MMSYSERR_NOMEM; }
    HANDLE h = (HANDLE)o;
    if (tt_poke_copy(phad, &h, sizeof h)) return MMSYSERR_NOERROR;
    tt_acmDriverClose(h, 0);
    return MMSYSERR_INVALPARAM;
}
static WINAPI MMRESULT tt_acmDriverClose(HANDLE had, DWORD flags)
{
    OpenDrv *o = (OpenDrv *)had;
    HANDLE hadid = nullptr;
    tt_undo_left();
    acm_drain_retired();
    tt::UnwindUndo close_undo(nullptr, [](void *p) {
        if (!p) return;
        OpenDrv *od = (OpenDrv *)p;
        tt::PlainLock l(lock);
        bool mine = false;
        if (open_drv_live_locked(od)) { od->dead = true; mine = true; }
        if (mine) od->fd->opens--;
        if (!--od->closing && !od->retired) {
            od->retired = true;
            od->next_retired = retired_open_drvs;
            __atomic_store_n(&retired_open_drvs, od, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&g_acm_drv_drain_hook);
        }
    }, true);
    {
        tt::SysvScopedLock l(lock);
        if (!open_drv_live_locked(o)) return MMSYSERR_INVALHANDLE;
        if (flags) return MMSYSERR_INVALFLAG;
        if (o->fd) { hadid = (HANDLE)o->fd; o->closing++; close_undo.held(o); }
    }
    if (hadid) {   /* the driver counts as open until DRV_CLOSE returned (recorded: acmDriverRemove in it is MMSYSERR_ALLOCATED) */
        FuncDrvUse u(hadid);
        if (u.get()) call_drv(u.get()->proc, o->id, hadid, 0x0004 /* DRV_CLOSE */, 0, 0);
        bool mine = false, del = false;
        {
            tt::SysvScopedLock l(lock);
            if (open_drvs.count(o)) {
                mine = !o->dead;
                o->dead = true;
                open_drvs.erase(o);   /* no: a close inside the procedure or on another thread was first */
            }
            if (mine) o->fd->opens--;
            if (!--o->closing) del = true;
            close_undo.end();
        }
        if (del) delete o;
        return mine ? MMSYSERR_NOERROR : MMSYSERR_INVALHANDLE;
    }
    {
        tt::SysvScopedLock l(lock);
        if (!open_drv_live_locked(o)) return MMSYSERR_INVALHANDLE;
        for (Stream *st : streams) if (st->drvh == had && !st->closing) return ACMERR_BUSY;   /* streams still open on it */
        o->dead = true;
        open_drvs.erase(o);
        tt::kill_magic(o->magic);
    }
    delete o;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmDriverID(HANDLE hao, HANDLE *phadid, DWORD flags)
{
    void *d = drv_id(hao);
    if (!d) d = drv_open(hao);
    if (!d) d = func_drv(hao);
    if (!d) {
        tt::SysvScopedLock l(lock);
        Stream *st = (Stream *)hao;
        if (streams.count(st) && !st->closing)
            d = drv_for(st->kind, st->src.tag, st->dst.tag);
    }
    if (!d) return MMSYSERR_INVALHANDLE;
    if (!phadid || !tt_mem_writable(phadid, sizeof(*phadid))) return MMSYSERR_INVALPARAM;
    if (flags) return MMSYSERR_INVALFLAG;
    HANDLE h = (HANDLE)d;
    if (!tt_probe_poke_copy(phadid, &h, sizeof h)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
/* what acmDriverAdd asks a driver that is open. Recorded on Windows 11 (run16 p5_sweep169, q1440.acm.steps.add): the details, each
 * format tag, whether it has a configuration dialog and an about box (-1: only the question).
 * A driver added with acmDriverAddA gets the size of the A structure, but room for the wide one, whose first fields are the same: it may
 * write Unicode names without looking at cbStruct (bug: over our stack) */
static MMRESULT ask_driver(FuncDrv *fd)
{
    DRIVERDETAILS_<WCHAR> dd = {};
    dd.cbStruct = fd->wide ? sizeof dd : sizeof(DRIVERDETAILS_<char>);
    if (MMRESULT r = (MMRESULT)call_drv(fd->proc, fd->drv_id, (HANDLE)fd, 0x600A /* ACMDM_DRIVER_DETAILS */, (LPARAM)&dd, 0, 1)) return r;
    fd->support = dd.fdwSupport | SUPPORT_LOCAL;
    for (DWORD i = 0; i < dd.cFormatTags; i++) {
        ACMFORMATTAGDETAILSW_ t = {};
        t.cbStruct = fd->wide ? sizeof t : sizeof(ACMFORMATTAGDETAILSA_); t.dwFormatTagIndex = i;
        if (call_drv(fd->proc, fd->drv_id, (HANDLE)fd, 0x6019 /* ACMDM_FORMATTAG_DETAILS */, (LPARAM)&t, 0 /* ACM_FORMATTAGDETAILSF_INDEX */, 1)) break;
    }
    call_drv(fd->proc, fd->drv_id, (HANDLE)fd, 0x0008 /* DRV_QUERYCONFIGURE */, 0, 0);
    call_drv(fd->proc, fd->drv_id, (HANDLE)fd, 0x600B /* ACMDM_DRIVER_ABOUT */, -1, 0);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmDriverRemove(HANDLE hadid, DWORD flags);
/* installable drivers are not loaded (the built-in codecs cover what Windows ships); the
 * notification window of ACM_DRIVERADDF_NOTIFYHWND is accepted */
static MMRESULT driver_add(HANDLE *phadid, HANDLE inst, LPARAM lp, DWORD prio, DWORD flags, bool wide)
{
    if (!phadid || !tt_mem_writable(phadid, sizeof(HANDLE))) return MMSYSERR_INVALPARAM;
    if (flags & ~0xFu) return MMSYSERR_INVALFLAG;
    switch (flags & 7) {
    case 4: {   /* ACM_DRIVERADDF_NOTIFYHWND: lParam is the window, dwPriority the message */
        if (!lp || !((BOOL (WINAPI *)(HANDLE))ACM_CACHED_BUILTIN("user32", "IsWindow"))((HANDLE)lp)) return MMSYSERR_INVALPARAM;
        Notify *n = new (std::nothrow) Notify;
        if (!n) return MMSYSERR_NOMEM;
        n->hwnd = (HANDLE)lp; n->msg = prio;
        {
            tt::SysvScopedLock l(lock);
            if (!tt::try_vec_grow(notifies, notifies.size() + 1)) {
                l.unlock();
                delete n;
                return MMSYSERR_NOMEM;
            }
            notifies.push_back(n);
        }
        HANDLE h_out = (HANDLE)n;
        if (!tt_probe_poke_copy(phadid, &h_out, sizeof h_out)) {
            tt::SysvScopedLock l(lock);
            if (vec_erase(notifies, n)) { tt::kill_magic(n->magic); l.unlock(); delete n; }
            return MMSYSERR_INVALPARAM;
        }
        return MMSYSERR_NOERROR;
    }
    case 3: {   /* ACM_DRIVERADDF_FUNCTION */
        if (!inst || !tt_code_callable((const void *)(uintptr_t)lp)) return MMSYSERR_INVALPARAM;
        auto proc = (ACMDRVPROC)(uintptr_t)lp;
        FuncDrv *fd = new (std::nothrow) FuncDrv;
        if (!fd) return MMSYSERR_NOMEM;
        tt::UnwindUndo fd_undo(fd, [](void *p) { delete (FuncDrv *)p; });
        fd->proc = proc;
        fd->hinst = inst;
        fd->wide = wide;
        if (!call_drv(proc, 0, (HANDLE)fd, 0x0001 /* DRV_LOAD */, 0, 0)) { fd_undo.end(); delete fd; return 1 /* MMSYSERR_ERROR */; }
        call_drv(proc, 0, (HANDLE)fd, 0x0002 /* DRV_ENABLE */, 0, 0);
        ACMDRVOPENDESC_ od = open_desc();
        DWORD_PTR did = (DWORD_PTR)call_drv(proc, 0, (HANDLE)fd, 0x0003 /* DRV_OPEN */, 0, (LPARAM)&od);
        if (!did) {
            call_drv(proc, 0, (HANDLE)fd, 0x0005 /* DRV_DISABLE */, 0, 0);
            call_drv(proc, 0, (HANDLE)fd, 0x0006 /* DRV_FREE */, 0, 0);
            fd_undo.end();
            delete fd;
            return od.dwError ? (MMRESULT)od.dwError : 1 /* MMSYSERR_ERROR */;
        }
        fd->drv_id = did;
        MMRESULT dr = ask_driver(fd);
        if (dr) {
            call_drv(proc, did, (HANDLE)fd, 0x0004 /* DRV_CLOSE */, 0, 0);
            call_drv(proc, 0, (HANDLE)fd, 0x0005 /* DRV_DISABLE */, 0, 0);
            call_drv(proc, 0, (HANDLE)fd, 0x0006 /* DRV_FREE */, 0, 0);
            fd_undo.end();
            delete fd;
            return dr;
        }
        bool added_ok = false;
        {
            tt::SysvScopedLock l(lock);
            if (tt::try_vec_grow(func_drvs, func_drvs.size() + 1)) {
                static unsigned added;
                fd->nr = ++added;
                func_drvs.push_back(fd);
                fd_undo.end();
                added_ok = true;
            }
        }
        if (!added_ok) {
            call_drv(proc, did, (HANDLE)fd, 0x0004 /* DRV_CLOSE */, 0, 0);
            call_drv(proc, 0, (HANDLE)fd, 0x0005 /* DRV_DISABLE */, 0, 0);
            call_drv(proc, 0, (HANDLE)fd, 0x0006 /* DRV_FREE */, 0, 0);
            fd_undo.end();
            delete fd;
            return MMSYSERR_NOMEM;
        }
        HANDLE h_out = (HANDLE)fd;
        if (!tt_probe_poke_copy(phadid, &h_out, sizeof h_out)) {
            tt_acmDriverRemove((HANDLE)fd, 0);
            return MMSYSERR_INVALPARAM;
        }
        tt_set_last_error(0);   /* (recorded, as above) */
        return MMSYSERR_NOERROR;
    }
    case 1:   /* ACM_DRIVERADDF_NAME */
        if (!inst) return MMSYSERR_INVALPARAM;
        return MMSYSERR_NOTSUPPORTED;
    default: return MMSYSERR_INVALFLAG;
    }
}
static WINAPI MMRESULT tt_acmDriverAddW(HANDLE *phadid, HANDLE inst, LPARAM lp, DWORD prio, DWORD flags) { return driver_add(phadid, inst, lp, prio, flags, true); }
static WINAPI MMRESULT tt_acmDriverAddA(HANDLE *phadid, HANDLE inst, LPARAM lp, DWORD prio, DWORD flags) { return driver_add(phadid, inst, lp, prio, flags, false); }
extern bool tt_process_is_shutting_down(void);   /* process_thread.cpp */
/* the last acmDriverRemove that knows the driver frees it; under `lock` (retires intrusively when deferred or during tt_unwind_ending) */
static FuncDrv *forget_removed_locked(FuncDrv *fd, bool defer = false)
{
    if (!fd->gone || fd->removes || fd->waiters || fd->users || fd->retired /* (only at the process end) */) return nullptr;
    tt::kill_magic(fd->magic);
    if (defer || tt_unwind_ending) {
        fd->retired = true;
        fd->next_retired = retired_func_drvs;
        __atomic_store_n(&retired_func_drvs, fd, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_acm_drv_drain_hook);
        return nullptr;
    }
    return fd;
}
/* an acmDriverRemove is over; under `lock` */
static FuncDrv *remove_done_locked(FuncDrv *fd, bool defer = false)
{
    if (!--fd->removes) { fd->remover = nullptr; fd->closing = false; pthread_cond_broadcast(&idle); }
    return forget_removed_locked(fd, defer);
}
/* Recorded on Windows 11: MMSYSERR_ALLOCATED while the driver is open (also in the DRV_CLOSE of acmDriverClose); a second call waits
 * for one on another thread and finds the driver gone; one inside its DRV_DISABLE or DRV_FREE removes the driver, and the
 * outer one returns MMSYSERR_INVALHANDLE. (Not copied: the outer one then sends LOAD ENABLE OPEN after DRV_DISABLE.) */
static WINAPI MMRESULT tt_acmDriverRemove(HANDLE hadid, DWORD flags)
{
    FuncDrv *fd = nullptr;
    tt_undo_left();
    acm_drain_retired();
    /* from the wait on: the thread may be ended in it (bug: nobody could remove the driver any more) */
    tt::UnwindUndo on_unwind(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(lock);
        remove_done_locked((FuncDrv *)p, /*defer=*/true);
    }, true);
    {
        tt::SysvScopedLock l(lock);
        if (vec_has(notifies, (Notify *)hadid)) {
            if (flags) return MMSYSERR_INVALFLAG;
            Notify *n = (Notify *)hadid; vec_erase(notifies, n); tt::kill_magic(n->magic); delete n; return MMSYSERR_NOERROR;
        }
        if (vec_has(func_drvs, (FuncDrv *)hadid)) {
            if (flags) return MMSYSERR_INVALFLAG;
            fd = (FuncDrv *)hadid;
            void *me = tt_current();
            /* in the driver's own procedure (bug: waited for itself for good; inferred for messages other than the recorded ones). Before any
             * wait: the acmDriverRemove of another thread may be waiting for this very call (bug: both waited for good) */
            if (tt_pin_count(fd)) return MMSYSERR_ALLOCATED;
            fd->waiters++;   /* (a thread that is ended in this wait: the driver's few bytes stay) */
            while (!tt_process_is_shutting_down() && !fd->gone && fd->remover && fd->remover != me) tt_cond_wait_look(&idle, &lock);
            fd->waiters--;
            if (fd->gone) { FuncDrv *del = forget_removed_locked(fd); l.unlock(); delete del; return MMSYSERR_INVALHANDLE; }
            if (fd->opens) { tt_set_last_error(0); return MMSYSERR_ALLOCATED; }   /* (recorded: q1440.acm.acmDriverRemove.driver_is_open) */
            if (fd->closing) return MMSYSERR_ALLOCATED;   /* (inferred for the DRV_CLOSE of acmDriverRemove) */
            fd->remover = me;
            fd->removes++;
            on_unwind.held(fd);
            while (!tt_process_is_shutting_down() && fd->users && fd->remover == me) tt_cond_wait_look(&idle, &lock);
            if (fd->remover != me) { FuncDrv *del = remove_done_locked(fd); on_unwind.end(); l.unlock(); delete del; return MMSYSERR_ALLOCATED; }   /* one of them was an acmDriverOpen (bug: its HACMDRIVER kept a driver that was freed) */
        } else if (drv_id(hadid)) {
            if (flags) return MMSYSERR_INVALFLAG;
            return MMSYSERR_NOTSUPPORTED;   /* the built-in drivers stay */
        } else {
            return MMSYSERR_INVALHANDLE;
        }
    }
    for (UINT msg = 0x0004 /* DRV_CLOSE */; msg <= 0x0006 /* DRV_DISABLE, DRV_FREE */; msg++) {
        { tt::SysvScopedLock l(lock); if (fd->gone) break; fd->closing = msg == 0x0004; }
        call_drv(fd->proc, msg == 0x0004 ? fd->drv_id : 0, hadid, msg, 0, 0);
    }
    bool gone = false;
    FuncDrv *del = nullptr;
    {
        tt::SysvScopedLock l(lock);
        gone = fd->gone;
        if (!gone) { vec_erase(func_drvs, fd); fd->gone = true; }
        del = remove_done_locked(fd);
        on_unwind.end();
    }
    delete del;
    return gone ? MMSYSERR_INVALHANDLE : MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_acmDriverPriority(HANDLE hadid, DWORD prio, DWORD flags)
{
    constexpr DWORD P_ENABLE = 1, P_DISABLE = 2, P_BEGIN = 0x10000, P_END = 0x20000;
    if (flags & ~(P_ENABLE | P_DISABLE | P_BEGIN | P_END)) return MMSYSERR_INVALFLAG;
    if ((flags & P_ENABLE) && (flags & P_DISABLE)) return MMSYSERR_INVALFLAG;
    if ((flags & P_BEGIN) && (flags & P_END)) return MMSYSERR_INVALFLAG;
    if (flags & (P_BEGIN | P_END)) return hadid || prio || (flags & ~(P_BEGIN | P_END)) ? MMSYSERR_INVALPARAM : MMSYSERR_NOERROR;
    Drv *d = drv_id(hadid);
    if (!d) {
        tt::ScopedLock l(lock);
        return vec_has(notifies, (Notify *)hadid) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE;
    }
    if (prio > NDRV) return MMSYSERR_INVALPARAM;   /* 0 keeps the place, 1..n moves (the order is fixed here) */
    tt::ScopedLock l(lock);
    if (flags & P_DISABLE) d->disabled = true;
    if (flags & P_ENABLE) d->disabled = false;
    return MMSYSERR_NOERROR;
}
static WINAPI LRESULT tt_acmDriverMessage(HANDLE had, UINT msg, LPARAM a, LPARAM b)
{
    constexpr UINT DRV_CONFIGURE = 7, DRV_QUERYCONFIGURE = 8, DRV_USER = 0x4000, ACMDM_RESERVED_LOW = 0x6000, ACMDM_DRIVER_ABOUT = 0x600B;
    if ((msg < DRV_USER || msg >= ACMDM_RESERVED_LOW) && msg != ACMDM_DRIVER_ABOUT && msg != DRV_QUERYCONFIGURE && msg != DRV_CONFIGURE) return MMSYSERR_INVALPARAM;
    DWORD_PTR id = 0;
    FuncDrvUse u(func_drv(had, &id));
    if (u.get()) return call_drv(u.get()->proc, id, (HANDLE)u.get(), msg, a, b, MMSYSERR_NOTSUPPORTED);
    if (!drv_open(had)) return MMSYSERR_INVALHANDLE;
    if (msg == DRV_QUERYCONFIGURE) return 0;   /* nothing to configure */
    return MMSYSERR_NOTSUPPORTED;              /* no about box, no driver-specific messages */
}
static WINAPI MMRESULT tt_acmFormatTagEnumW(HANDLE had, ACMFORMATTAGDETAILSW_ *p, TAGCB cb, DWORD_PTR inst, DWORD flags) { return tag_enum(had, p, cb, inst, flags, true); }
static WINAPI MMRESULT tt_acmFormatTagEnumA(HANDLE had, ACMFORMATTAGDETAILSA_ *p, TAGCB cb, DWORD_PTR inst, DWORD flags) { return tag_enum(had, p, cb, inst, flags, false); }
static WINAPI MMRESULT tt_acmFormatEnumW(HANDLE had, ACMFORMATDETAILSW_ *p, TAGCB cb, DWORD_PTR inst, DWORD flags) { return format_enum(had, p, cb, inst, flags, true); }
static WINAPI MMRESULT tt_acmFormatEnumA(HANDLE had, ACMFORMATDETAILSA_ *p, TAGCB cb, DWORD_PTR inst, DWORD flags) { return format_enum(had, p, cb, inst, flags, false); }
/* ACMFILTERTAGDETAILS/ACMFILTERDETAILS A and W share their leading part; the strings follow it */
static WINAPI MMRESULT tt_acmFilterTagEnumW(HANDLE had, ACMFILTERTAGDETAILS_ *p, void *cb, DWORD_PTR inst, DWORD flags) { return filter_enum_check(had, p, cb, flags, 0, true); }
static WINAPI MMRESULT tt_acmFilterTagEnumA(HANDLE had, ACMFILTERTAGDETAILS_ *p, void *cb, DWORD_PTR inst, DWORD flags) { return filter_enum_check(had, p, cb, flags, 0, false); }
static WINAPI MMRESULT tt_acmFilterEnumW(HANDLE had, ACMFILTERDETAILS_ *p, void *cb, DWORD_PTR inst, DWORD flags) { return filter_enum_check(had, p, cb, flags, 0x10000 /* ACM_FILTERENUMF_DWFILTERTAG */, true); }
static WINAPI MMRESULT tt_acmFilterEnumA(HANDLE had, ACMFILTERDETAILS_ *p, void *cb, DWORD_PTR inst, DWORD flags) { return filter_enum_check(had, p, cb, flags, 0x10000, false); }
static MMRESULT filter_details(HANDLE had, DWORD cbStruct, DWORD flags, DWORD allowed, bool wide)
{
    if (wide && (flags & ~allowed)) return MMSYSERR_INVALFLAG;
    if (!cbStruct) return MMSYSERR_INVALPARAM;
    if (!wide && (flags & ~allowed)) return MMSYSERR_INVALFLAG;
    if (had && !drv_open(had) && !drv_id(had)) return MMSYSERR_INVALHANDLE;
    return ACMERR_NOTPOSSIBLE;   /* no filter tags */
}
static WINAPI MMRESULT tt_acmFilterTagDetailsW(HANDLE had, ACMFILTERTAGDETAILS_ *p, DWORD flags)
{
    if (flags & ~0xFu) return MMSYSERR_INVALFLAG;
    DWORD cb = 0;
    if (!probe_acm_struct(p, sizeof *p, &cb)) return MMSYSERR_INVALPARAM;
    return filter_details(had, cb, flags, 0xF, true);
}
static WINAPI MMRESULT tt_acmFilterTagDetailsA(HANDLE had, ACMFILTERTAGDETAILS_ *p, DWORD flags)
{
    DWORD cb = 0;
    if (!probe_acm_struct(p, sizeof *p, &cb)) return MMSYSERR_INVALPARAM;
    return filter_details(had, cb, flags, 0xF, false);
}
static WINAPI MMRESULT tt_acmFilterDetailsW(HANDLE had, ACMFILTERDETAILS_ *p, DWORD flags)
{
    if (flags & ~0xFu) return MMSYSERR_INVALFLAG;
    DWORD cb = 0;
    if (!probe_acm_struct(p, sizeof *p, &cb) || !p->pwfltr) return MMSYSERR_INVALPARAM;
    return filter_details(had, cb, flags, 0xF, true);
}
static WINAPI MMRESULT tt_acmFilterDetailsA(HANDLE had, ACMFILTERDETAILS_ *p, DWORD flags)
{
    DWORD cb = 0;
    if (!probe_acm_struct(p, sizeof *p, &cb) || !p->pwfltr) return MMSYSERR_INVALPARAM;
    return filter_details(had, cb, flags, 0xF, false);
}
static WINAPI DWORD tt_acmGetVersion(void) { return 0x05000000; }   /* 5.00, as on Windows 10/11 */

/* acmMessage32: Windows 95/NT 32-bit ACM thunk/message dispatcher (6-arg stdcall @24 on i386).
 * Dispatches driver messages to open ACM drivers, stream messages to live ACM streams, and
 * validates handles/messages cleanly instead of faulting or silently returning garbage. */
static WINAPI DWORD tt_acmMessage32(DWORD_PTR hobj, UINT uMsg, DWORD_PTR dwParam1,
                                     DWORD_PTR dwParam2, DWORD_PTR dwParam3, DWORD_PTR dwParam4)
{
    (void)dwParam3;
    (void)dwParam4;
    if (uMsg == 0) return MMSYSERR_INVALPARAM;
    HANDLE h = (HANDLE)hobj;
    if (h) {
        if (stream_valid(h))
            return (DWORD)tt_acmStreamMessage(h, uMsg, (LPARAM)dwParam1, (LPARAM)dwParam2);
        bool is_drv = false;
        { tt::ScopedLock l(lock); is_drv = open_drv_live_locked((OpenDrv *)h); }
        if (is_drv)
            return (DWORD)tt_acmDriverMessage(h, uMsg, (LPARAM)dwParam1, (LPARAM)dwParam2);
        if (drv_id(h))
            return MMSYSERR_NOTSUPPORTED;
        return MMSYSERR_INVALHANDLE;
    }
    return MMSYSERR_NOTSUPPORTED;
}

/* Built-in PCM converter DriverProc exported by msacm32.dll (stdcall, 5 pointer-sized args). */
static WINAPI LRESULT tt_msacm32_DriverProc(DWORD_PTR dwDevID, HANDLE hDriv, UINT wMsg, LPARAM dwParam1, LPARAM dwParam2)
{
    switch (wMsg) {
    case 1 /* DRV_LOAD */:
    case 2 /* DRV_ENABLE */:
    case 3 /* DRV_OPEN */:
    case 4 /* DRV_CLOSE */:
    case 5 /* DRV_DISABLE */:
    case 6 /* DRV_FREE */:
        return 1;
    case 7 /* DRV_QUERYCONFIGURE */:
        return 0;
    case 8 /* DRV_CONFIGURE */:
        return 1 /* DRVCNF_OK */;
    case 9 /* DRV_INSTALL */:
    case 10 /* DRV_REMOVE */:
        return 2 /* DRVCNF_RESTART */;
    case 0x600B /* ACMDM_DRIVER_ABOUT */:
        return MMSYSERR_NOTSUPPORTED;
    default: {
        auto def_proc = (LRESULT (WINAPI *)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM))ACM_CACHED_BUILTIN("winmm", "DefDriverProc");
        return def_proc ? def_proc(dwDevID, hDriv, wMsg, dwParam1, dwParam2) : 0;
    }
    }
}

TT_EXPORTS("msacm32", msacm32,
    { "DriverProc", (void *)tt_msacm32_DriverProc },
    TT_X(acmStreamOpen), TT_X(acmStreamClose), TT_X(acmStreamSize), TT_X(acmStreamReset), TT_X(acmStreamMessage),
    TT_X(acmStreamPrepareHeader), TT_X(acmStreamUnprepareHeader), TT_X(acmStreamConvert), TT_X(acmFormatSuggest),
    TT_X(acmMetrics), TT_X(acmFormatTagDetailsW), TT_X(acmFormatTagDetailsA), TT_X(acmFormatDetailsW), TT_X(acmFormatDetailsA),
    TT_X(acmDriverEnum), TT_X(acmDriverDetailsW), TT_X(acmDriverDetailsA), TT_X(acmDriverOpen), TT_X(acmDriverClose), TT_X(acmDriverID),
    TT_X(acmDriverAddW), TT_X(acmDriverAddA), TT_X(acmDriverRemove), TT_X(acmDriverPriority), TT_X(acmDriverMessage),
    TT_X(acmFormatTagEnumW), TT_X(acmFormatTagEnumA), TT_X(acmFormatEnumW), TT_X(acmFormatEnumA), TT_X(acmFilterTagEnumW),
    TT_X(acmFilterTagEnumA), TT_X(acmFilterEnumW), TT_X(acmFilterEnumA), TT_X(acmFilterTagDetailsW), TT_X(acmFilterTagDetailsA),
    TT_X(acmFilterDetailsW), TT_X(acmFilterDetailsA), TT_X(acmGetVersion), TT_X(acmMessage32))
