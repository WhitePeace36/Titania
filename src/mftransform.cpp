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
#include "mf_d3d.h"
#include "mf_dxva_ifaces.h"
#include "com_server.h"
#include "util/mpeg_audio.h"
#include "util/call_refs.h"
#include "util/guest_copy.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/com_alloc.h"
#include "util/guid.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/reg_list.h"
#include "util/try_alloc.h"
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
           MFAudioFormat_MSAUDIO1_ = audio_sub(0x160),
           MFAudioFormat_WMAudioV9_ = audio_sub(0x162), MFAudioFormat_WMAudio_Lossless_ = audio_sub(0x163),
           MFAudioFormat_ADTS_ = audio_sub(0x1600);
GUID video_sub(DWORD fcc) { GUID g = MFVideoFormat_H264; g.d1 = fcc; return g; }
GUID dmo_video_sub(DWORD tag) { return { tag, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } }; }
const GUID MFVideoFormat_WMV1_ = video_sub(0x31564d57), MFVideoFormat_WMV2_ = video_sub(0x32564d57),
           MFVideoFormat_WVC1_ = video_sub(0x31435657), MFVideoFormat_WMVP_ = video_sub(0x50564d57),
           MFVideoFormat_WVP2_ = video_sub(0x32505657), MFVideoFormat_WMVR_ = video_sub(0x52564d57),
           MFVideoFormat_WMVA_ = video_sub(0x41564d57), MFVideoFormat_VC1S_ = video_sub(0x53314356),
           MFVideoFormat_WMV_Unknown_ = { 0x7ce12ca9, 0xbfbf, 0x43d9, { 0x9d, 0x00, 0x82, 0xb8, 0xed, 0x54, 0x31, 0x6b } },
           MFVideoFormat_UYVY_ = video_sub(0x59565955), MFVideoFormat_YVYU_ = video_sub(0x55595659),
           MFVideoFormat_NV11_ = video_sub(0x3131564e), MFVideoFormat_AYUV_ = video_sub(0x56555941),
           MFVideoFormat_P208_ = video_sub(0x38303250), MFVideoFormat_Y216_ = video_sub(0x36313259),
           MFVideoFormat_V216_ = video_sub(0x36313256), MFVideoFormat_V410_ = video_sub(0x30313456),
           MFVideoFormat_v410_ = video_sub(0x30313476), MFVideoFormat_Y41P_ = video_sub(0x50313459),
           MFVideoFormat_Y41T_ = video_sub(0x54313459), MFVideoFormat_Y42T_ = video_sub(0x54323459),
           MFVideoFormat_YVU9_ = video_sub(0x39555659), MFVideoFormat_420O_ = video_sub(0x4f303234),
           MFVideoFormat_RGB565_ = video_sub(0x17), MFVideoFormat_RGB555_ = video_sub(0x18), MFVideoFormat_RGB8_ = video_sub(0x29),
           DMOVideoFormat_RGB32_ = dmo_video_sub(0x16), DMOVideoFormat_RGB24_ = dmo_video_sub(0x14),
           DMOVideoFormat_RGB565_ = dmo_video_sub(0x17), DMOVideoFormat_RGB555_ = dmo_video_sub(0x18),
           DMOVideoFormat_RGB8_ = dmo_video_sub(0x29),
           MFVideoFormat_H264_ES_ = { 0x3f40f4f0, 0x5622, 0x4ff8, { 0xb6, 0xd8, 0xa1, 0x7a, 0x58, 0x4b, 0xee, 0x5e } };

const GUID *const yuv_out[] = { &MFVideoFormat_NV12, &MFVideoFormat_YV12, &MFVideoFormat_IYUV, &MFVideoFormat_I420, &MFVideoFormat_YUY2, nullptr };
const GUID *const vp_mft_in[] = {
    &MFVideoFormat_IYUV, &MFVideoFormat_YV12, &MFVideoFormat_NV12, &MFVideoFormat_YUY2,
    &MFVideoFormat_ARGB32, &MFVideoFormat_RGB32, &MFVideoFormat_NV11_, &MFVideoFormat_AYUV_,
    &MFVideoFormat_UYVY_, &MFVideoFormat_P208_, &MFVideoFormat_RGB24, &MFVideoFormat_RGB555_,
    &MFVideoFormat_RGB565_, &MFVideoFormat_RGB8_, &MFVideoFormat_I420, &MFVideoFormat_Y216_,
    &MFVideoFormat_v410_, &MFVideoFormat_Y41P_, &MFVideoFormat_Y41T_, &MFVideoFormat_Y42T_,
    &MFVideoFormat_YVYU_, &MFVideoFormat_420O_, nullptr
};
const GUID *const vp_mft_out[] = {
    &MFVideoFormat_IYUV, &MFVideoFormat_YV12, &MFVideoFormat_NV12, &MFVideoFormat_YUY2,
    &MFVideoFormat_ARGB32, &MFVideoFormat_RGB32, &MFVideoFormat_NV11_, &MFVideoFormat_AYUV_,
    &MFVideoFormat_UYVY_, &MFVideoFormat_P208_, &MFVideoFormat_RGB24, &MFVideoFormat_RGB555_,
    &MFVideoFormat_RGB565_, &MFVideoFormat_RGB8_, &MFVideoFormat_I420, &MFVideoFormat_Y216_,
    &MFVideoFormat_v410_, &MFVideoFormat_Y41P_, &MFVideoFormat_Y41T_, &MFVideoFormat_Y42T_,
    &MFVideoFormat_YVYU_, nullptr
};
const GUID *const cc_mft_in[] = {
    &MFVideoFormat_YV12, &MFVideoFormat_YUY2, &MFVideoFormat_UYVY_, &MFVideoFormat_AYUV_,
    &MFVideoFormat_NV12, &DMOVideoFormat_RGB32_, &DMOVideoFormat_RGB565_, &MFVideoFormat_I420,
    &MFVideoFormat_IYUV, &MFVideoFormat_YVYU_, &DMOVideoFormat_RGB24_, &DMOVideoFormat_RGB555_,
    &DMOVideoFormat_RGB8_, &MFVideoFormat_V216_, &MFVideoFormat_V410_, &MFVideoFormat_NV11_,
    &MFVideoFormat_Y41P_, &MFVideoFormat_Y41T_, &MFVideoFormat_Y42T_, &MFVideoFormat_YVU9_, nullptr
};
const GUID *const cc_mft_out[] = {
    &MFVideoFormat_YV12, &MFVideoFormat_YUY2, &MFVideoFormat_UYVY_, &MFVideoFormat_AYUV_,
    &MFVideoFormat_NV12, &DMOVideoFormat_RGB32_, &DMOVideoFormat_RGB565_, &MFVideoFormat_I420,
    &MFVideoFormat_IYUV, &MFVideoFormat_YVYU_, &DMOVideoFormat_RGB24_, &DMOVideoFormat_RGB555_,
    &DMOVideoFormat_RGB8_, &MFVideoFormat_V216_, &MFVideoFormat_V410_, &MFVideoFormat_NV11_, nullptr
};
const GUID MEDIASUBTYPE_RGB32_ = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
const GUID MEDIASUBTYPE_RGB24_ = { 0xe436eb7d, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
const GUID MEDIASUBTYPE_RGB565_ = { 0xe436eb7b, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
const GUID MEDIASUBTYPE_RGB555_ = { 0xe436eb7c, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
const GUID MEDIASUBTYPE_RGB8_ = { 0xe436eb7a, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

const GUID *const cc_avail_in[] = {
    &MFVideoFormat_YV12, &MFVideoFormat_YUY2, &MFVideoFormat_UYVY_, &MFVideoFormat_AYUV_,
    &MFVideoFormat_NV12, &MFVideoFormat_RGB32, &MFVideoFormat_RGB565_, &MFVideoFormat_I420,
    &MFVideoFormat_IYUV, &MFVideoFormat_YVYU_, &MFVideoFormat_RGB24, &MFVideoFormat_RGB555_,
    &MEDIASUBTYPE_RGB8_, &MFVideoFormat_V216_, &MFVideoFormat_V410_, &MFVideoFormat_NV11_,
    &MFVideoFormat_Y41P_, &MFVideoFormat_Y41T_, &MFVideoFormat_Y42T_, &MFVideoFormat_YVU9_, nullptr
};
const GUID *const cc_avail_out[] = {
    &MFVideoFormat_YV12, &MFVideoFormat_YUY2, &MFVideoFormat_UYVY_, &MFVideoFormat_AYUV_,
    &MFVideoFormat_NV12, &MFVideoFormat_RGB32, &MFVideoFormat_RGB565_, &MFVideoFormat_I420,
    &MFVideoFormat_IYUV, &MFVideoFormat_YVYU_, &MFVideoFormat_RGB24, &MFVideoFormat_RGB555_,
    &MEDIASUBTYPE_RGB8_, &MFVideoFormat_V216_, &MFVideoFormat_V410_, &MFVideoFormat_NV11_, nullptr
};
const GUID *const resizer_mft_types[] = {
    &MFVideoFormat_IYUV, &MFVideoFormat_YUY2, &MFVideoFormat_UYVY_, &MFVideoFormat_I420,
    &DMOVideoFormat_RGB32_, &DMOVideoFormat_RGB24_, &DMOVideoFormat_RGB565_, &DMOVideoFormat_RGB8_,
    &DMOVideoFormat_RGB555_, &MFVideoFormat_AYUV_, &MFVideoFormat_V216_, &MFVideoFormat_YV12,
    &MFVideoFormat_YVU9_, nullptr
};
const GUID *const resizer_avail_types[] = {
    &MFVideoFormat_IYUV, &MFVideoFormat_YUY2, &MFVideoFormat_UYVY_, &MFVideoFormat_I420,
    &MFVideoFormat_RGB32, &MFVideoFormat_RGB24, &MFVideoFormat_RGB565_, &MEDIASUBTYPE_RGB8_,
    &MFVideoFormat_RGB555_, &MFVideoFormat_AYUV_, &MFVideoFormat_V216_, &MFVideoFormat_YV12, nullptr
};
const GUID *const wmv_avail_in[] = {
    &MFVideoFormat_WMV1_, &MFVideoFormat_WMV2_, &MFVideoFormat_WMVA_, &MFVideoFormat_WMVP_,
    &MFVideoFormat_WVP2_, &MFVideoFormat_WMV_Unknown_, &MFVideoFormat_WVC1_, &MFVideoFormat_WMV3,
    &MFVideoFormat_VC1S_, nullptr
};
const GUID *const wmv_avail_out[] = {
    &MFVideoFormat_NV12, &MFVideoFormat_YV12, &MFVideoFormat_IYUV, &MFVideoFormat_I420,
    &MFVideoFormat_YUY2, &MFVideoFormat_UYVY_, &MFVideoFormat_YVYU_, &MFVideoFormat_NV11_,
    &MFVideoFormat_RGB32, &MFVideoFormat_RGB24, &MFVideoFormat_RGB565_, &MFVideoFormat_RGB555_,
    &MFVideoFormat_RGB8_, nullptr
};

static bool is_rgb_subtype(const GUID &sub)
{
    return tt_guid_eq(sub, MFVideoFormat_RGB32) || tt_guid_eq(sub, MFVideoFormat_ARGB32) ||
           tt_guid_eq(sub, MFVideoFormat_RGB24) || tt_guid_eq(sub, MFVideoFormat_RGB565_) ||
           tt_guid_eq(sub, MFVideoFormat_RGB555_) || tt_guid_eq(sub, MFVideoFormat_RGB8_) ||
           tt_guid_eq(sub, MEDIASUBTYPE_RGB8_);
}
static GUID mf_sub_to_ds_sub(const GUID &sub)
{
    if (tt_guid_eq(sub, MFVideoFormat_RGB32)) return MEDIASUBTYPE_RGB32_;
    if (tt_guid_eq(sub, MFVideoFormat_RGB24)) return MEDIASUBTYPE_RGB24_;
    if (tt_guid_eq(sub, MFVideoFormat_RGB565_)) return MEDIASUBTYPE_RGB565_;
    if (tt_guid_eq(sub, MFVideoFormat_RGB555_)) return MEDIASUBTYPE_RGB555_;
    if (tt_guid_eq(sub, MFVideoFormat_RGB8_)) return MEDIASUBTYPE_RGB8_;
    return sub;
}
static GUID ds_sub_to_mf_sub(const GUID &sub)
{
    if (tt_guid_eq(sub, MEDIASUBTYPE_RGB32_)) return MFVideoFormat_RGB32;
    if (tt_guid_eq(sub, MEDIASUBTYPE_RGB24_)) return MFVideoFormat_RGB24;
    if (tt_guid_eq(sub, MEDIASUBTYPE_RGB565_)) return MFVideoFormat_RGB565_;
    if (tt_guid_eq(sub, MEDIASUBTYPE_RGB555_)) return MFVideoFormat_RGB555_;
    if (tt_guid_eq(sub, MEDIASUBTYPE_RGB8_)) return MFVideoFormat_RGB8_;
    return sub;
}
static void read_aperture(IMFMediaType_ *mt, int *x, int *y, int *w, int *h)
{
    *x = *y = *w = *h = 0;
    if (!mt) return;
    struct { int16_t fx, ox, fy, oy; int32_t cx, cy; } area = {};
    UINT got = 0;
    GUID k_min = MF_MT_MINIMUM_DISPLAY_APERTURE, k_geo = MF_MT_GEOMETRIC_APERTURE;
    HRESULT hr;
    {
        tt::AppCall app;
        hr = mt->GetBlob(k_min, (BYTE *)&area, sizeof area, &got);
        if (hr < 0 || got < sizeof area)
            hr = mt->GetBlob(k_geo, (BYTE *)&area, sizeof area, &got);
    }
    if (hr < 0 || got < sizeof area) return;
    if (area.cx > 0 && area.cy > 0) {
        *x = area.ox; *y = area.oy; *w = area.cx; *h = area.cy;
    }
}
static UINT32 calc_vp_image_size(const GUID &sub, UINT32 w, UINT32 h)
{
    if (tt_guid_eq(sub, MFVideoFormat_P208_) || tt_guid_eq(sub, MFVideoFormat_Y41T_) || tt_guid_eq(sub, MFVideoFormat_Y42T_))
        return 0;
    typedef HRESULT (WINAPI *calc_t)(const GUID *, UINT, UINT, UINT *);
    static void *calc_s;
    const calc_t pCalc = (calc_t)tt_cached_builtin(&calc_s, "mfplat", "MFCalculateImageSize");
    UINT sz = 0;
    if (pCalc && pCalc(&sub, w, h, &sz) >= 0) return sz;
    return 0;
}

#ifdef TT_HAVE_FFMPEG
enum CustomYuvKind : uint8_t { CY_NONE = 0, CY_NV11, CY_V410, CY_Y41P, CY_Y41T, CY_V216 };
static CustomYuvKind custom_yuv_kind(const GUID &sub)
{
    if (tt_guid_eq(sub, MFVideoFormat_NV11_)) return CY_NV11;
    if (tt_guid_eq(sub, MFVideoFormat_v410_) || tt_guid_eq(sub, MFVideoFormat_V410_)) return CY_V410;
    if (tt_guid_eq(sub, MFVideoFormat_Y41P_)) return CY_Y41P;
    if (tt_guid_eq(sub, MFVideoFormat_Y41T_)) return CY_Y41T;
    if (tt_guid_eq(sub, MFVideoFormat_V216_)) return CY_V216;
    return CY_NONE;
}
static AVPixelFormat custom_yuv_inter(CustomYuvKind k)
{
    switch (k) {
    case CY_NV11: case CY_Y41P: case CY_Y41T: return AV_PIX_FMT_YUV411P;
    case CY_V410: return AV_PIX_FMT_YUV444P;
    case CY_V216: return AV_PIX_FMT_UYVY422;
    default: return AV_PIX_FMT_NONE;
    }
}
static size_t custom_yuv_size(CustomYuvKind k, UINT32 w, UINT32 h)
{
    if (!w || !h || (uint64_t)w * (uint64_t)h > 0x3FFFFFFFull) return 0;
    uint64_t uw = w, uh = h, sz = 0;
    switch (k) {
    case CY_NV11: sz = uw * uh + ((uw + 3u) / 4u) * 2u * uh; break;
    case CY_V410: sz = uw * uh * 4u; break;
    case CY_Y41P: case CY_Y41T: sz = ((uw + 7u) / 8u) * 12u * uh; break;
    case CY_V216: sz = ((uw + 1u) / 2u) * 8u * uh; break;
    default: return 0;
    }
    return sz <= 0x3FFFFFFFull ? (size_t)sz : 0;
}
struct FallibleBytes {
    uint8_t *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
    FallibleBytes() = default;
    FallibleBytes(const FallibleBytes &) = delete;
    FallibleBytes &operator=(const FallibleBytes &) = delete;
    ~FallibleBytes() { free(p_); }
    uint8_t *data() const { return p_; }
    size_t size() const { return n_; }
    bool reserve(size_t need)
    {
        if (need <= cap_) return true;
        uint8_t *q = (uint8_t *)realloc(p_, need);
        if (!q) return false;
        p_ = q; cap_ = need;
        return true;
    }
    bool resize(size_t need)
    {
        if (need > cap_) {
            size_t c = need;
            if (cap_ && need < cap_ + cap_ / 2) c = cap_ + cap_ / 2;
            uint8_t *q = (uint8_t *)realloc(p_, c);
            if (!q && c > need) q = (uint8_t *)realloc(p_, c = need);
            if (!q) return false;
            p_ = q; cap_ = c;
        }
        n_ = need;
        return true;
    }
    void clear() { n_ = 0; }
    uint8_t *release() { uint8_t *p = p_; p_ = nullptr; n_ = cap_ = 0; return p; }
    void free_now() { free(p_); p_ = nullptr; n_ = 0; cap_ = 0; }
};
static bool custom_yuv_unpack(CustomYuvKind k, const BYTE *src, size_t src_len, int w, int h,
                              FallibleBytes *dst, AVFrame *f)
{
    if (w <= 0 || h <= 0 || !src) return false;
    size_t need = custom_yuv_size(k, (UINT32)w, (UINT32)h);
    if (!need || src_len < need) return false;
    AVPixelFormat inter = custom_yuv_inter(k);
    int isz = av.av_image_get_buffer_size(inter, w, h, 1);
    if (isz <= 0) return false;
    if (!dst->reserve((size_t)isz + TT_OVERREAD) || !dst->resize((size_t)isz)) return false;
    memset(dst->data(), 0, (size_t)isz);
    av.av_image_fill_arrays(f->data, f->linesize, dst->data(), inter, w, h, 1);
    f->format = inter; f->width = w; f->height = h;
    if (k == CY_NV11) {
        size_t cw = (size_t)((w + 3) / 4);
        for (int y = 0; y < h; ++y) {
            memcpy(f->data[0] + (size_t)y * (size_t)f->linesize[0], src + (size_t)y * (size_t)w, (size_t)w);
            const BYTE *uv = src + (size_t)w * (size_t)h + (size_t)y * cw * 2u;
            uint8_t *up = f->data[1] + (size_t)y * (size_t)f->linesize[1];
            uint8_t *vp = f->data[2] + (size_t)y * (size_t)f->linesize[2];
            for (size_t x = 0; x < cw; ++x) { up[x] = uv[x * 2u]; vp[x] = uv[x * 2u + 1u]; }
        }
    } else if (k == CY_V410) {
        for (int y = 0; y < h; ++y) {
            const BYTE *sr = src + (size_t)y * (size_t)w * 4u;
            uint8_t *yp = f->data[0] + (size_t)y * (size_t)f->linesize[0];
            uint8_t *up = f->data[1] + (size_t)y * (size_t)f->linesize[1];
            uint8_t *vp = f->data[2] + (size_t)y * (size_t)f->linesize[2];
            for (int x = 0; x < w; ++x) {
                uint32_t word = 0;
                memcpy(&word, sr + (size_t)x * 4u, 4);
                up[x] = (uint8_t)((word >> 4) & 0xFFu);
                yp[x] = (uint8_t)((word >> 14) & 0xFFu);
                vp[x] = (uint8_t)((word >> 24) & 0xFFu);
            }
        }
    } else if (k == CY_Y41P || k == CY_Y41T) {
        size_t row_b = (size_t)((w + 7) / 8) * 12u;
        uint8_t ymask = (k == CY_Y41T) ? 0xFEu : 0xFFu;
        for (int y = 0; y < h; ++y) {
            const BYTE *sr = src + (size_t)y * row_b;
            uint8_t *yp = f->data[0] + (size_t)y * (size_t)f->linesize[0];
            uint8_t *up = f->data[1] + (size_t)y * (size_t)f->linesize[1];
            uint8_t *vp = f->data[2] + (size_t)y * (size_t)f->linesize[2];
            for (int x = 0; x < w; x += 8) {
                const BYTE *g = sr + (size_t)(x / 8) * 12u;
                up[x / 4] = g[0]; vp[x / 4] = g[2];
                if (x + 4 < w) { up[x / 4 + 1] = g[4]; vp[x / 4 + 1] = g[6]; }
                static const int yoff[8] = { 1, 3, 5, 7, 8, 9, 10, 11 };
                for (int i = 0; i < 8 && x + i < w; ++i) yp[x + i] = g[yoff[i]] & ymask;
            }
        }
    } else if (k == CY_V216) {
        size_t pairs = (size_t)((w + 1) / 2);
        for (int y = 0; y < h; ++y) {
            const BYTE *sr = src + (size_t)y * pairs * 8u;
            uint8_t *dp = f->data[0] + (size_t)y * (size_t)f->linesize[0];
            for (size_t p = 0; p < pairs; ++p) {
                dp[p * 4u + 0u] = sr[p * 8u + 1u];
                dp[p * 4u + 1u] = sr[p * 8u + 3u];
                dp[p * 4u + 2u] = sr[p * 8u + 5u];
                dp[p * 4u + 3u] = sr[p * 8u + 7u];
            }
        }
    }
    return true;
}
static HRESULT custom_yuv_pack_sample(CustomYuvKind k, int w, int h, IMFSample_ *inter_s, IMFSample_ **out)
{
    *out = nullptr;
    if (!inter_s || w <= 0 || h <= 0) { if (inter_s) inter_s->Release(); return E_FAIL; }
    size_t out_sz = custom_yuv_size(k, (UINT32)w, (UINT32)h);
    if (!out_sz) { inter_s->Release(); return E_FAIL; }
    LONGLONG ts = 0, dur = 0;
    inter_s->GetSampleTime(&ts);
    inter_s->GetSampleDuration(&dur);
    IMFMediaBuffer_ *b = nullptr;
    if (inter_s->ConvertToContiguousBuffer(&b) < 0 || !b) { inter_s->Release(); return E_FAIL; }
    BYTE *src = nullptr; DWORD slen = 0;
    if (b->Lock(&src, nullptr, &slen) < 0 || !src) { b->Release(); inter_s->Release(); return E_FAIL; }
    AVPixelFormat inter = custom_yuv_inter(k);
    uint8_t *pl[4] = {}; int ln[4] = {};
    av.av_image_fill_arrays(pl, ln, src, inter, w, h, 1);
    FallibleBytes packed;
    if (!packed.resize(out_sz)) { b->Unlock(); b->Release(); inter_s->Release(); return E_OUTOFMEMORY; }
    memset(packed.data(), 0, out_sz);
    if (k == CY_NV11) {
        size_t cw = (size_t)((w + 3) / 4);
        for (int y = 0; y < h; ++y) {
            memcpy(packed.data() + (size_t)y * (size_t)w, pl[0] + (size_t)y * (size_t)ln[0], (size_t)w);
            uint8_t *uv = packed.data() + (size_t)w * (size_t)h + (size_t)y * cw * 2u;
            const uint8_t *up = pl[1] + (size_t)y * (size_t)ln[1];
            const uint8_t *vp = pl[2] + (size_t)y * (size_t)ln[2];
            for (size_t x = 0; x < cw; ++x) { uv[x * 2u] = up[x]; uv[x * 2u + 1u] = vp[x]; }
        }
    } else if (k == CY_V410) {
        for (int y = 0; y < h; ++y) {
            uint8_t *dr = packed.data() + (size_t)y * (size_t)w * 4u;
            const uint8_t *yp = pl[0] + (size_t)y * (size_t)ln[0];
            const uint8_t *up = pl[1] + (size_t)y * (size_t)ln[1];
            const uint8_t *vp = pl[2] + (size_t)y * (size_t)ln[2];
            for (int x = 0; x < w; ++x) {
                uint32_t word = ((uint32_t)up[x] << 4) | ((uint32_t)yp[x] << 14) | ((uint32_t)vp[x] << 24);
                memcpy(dr + (size_t)x * 4u, &word, 4);
            }
        }
    } else if (k == CY_Y41P || k == CY_Y41T) {
        size_t row_b = (size_t)((w + 7) / 8) * 12u;
        uint8_t ymask = (k == CY_Y41T) ? 0xFEu : 0xFFu;
        for (int y = 0; y < h; ++y) {
            uint8_t *dr = packed.data() + (size_t)y * row_b;
            const uint8_t *yp = pl[0] + (size_t)y * (size_t)ln[0];
            const uint8_t *up = pl[1] + (size_t)y * (size_t)ln[1];
            const uint8_t *vp = pl[2] + (size_t)y * (size_t)ln[2];
            for (int x = 0; x < w; x += 8) {
                auto gv = [&](int o) -> uint8_t { return (x + o < w) ? (yp[x + o] & ymask) : (uint8_t)16; };
                uint8_t u0 = up[x / 4], v0 = vp[x / 4];
                uint8_t u4 = (x + 4 < w) ? up[x / 4 + 1] : u0;
                uint8_t v4 = (x + 4 < w) ? vp[x / 4 + 1] : v0;
                uint8_t *g = dr + (size_t)(x / 8) * 12u;
                g[0] = u0; g[1] = gv(0); g[2] = v0; g[3] = gv(1);
                g[4] = u4; g[5] = gv(2); g[6] = v4; g[7] = gv(3);
                g[8] = gv(4); g[9] = gv(5); g[10] = gv(6); g[11] = gv(7);
            }
        }
    } else if (k == CY_V216) {
        size_t pairs = (size_t)((w + 1) / 2);
        for (int y = 0; y < h; ++y) {
            uint8_t *dr = packed.data() + (size_t)y * pairs * 8u;
            const uint8_t *sp = pl[0] + (size_t)y * (size_t)ln[0];
            for (size_t p = 0; p < pairs; ++p) {
                dr[p * 8u + 1u] = sp[p * 4u + 0u];
                dr[p * 8u + 3u] = sp[p * 4u + 1u];
                dr[p * 8u + 5u] = sp[p * 4u + 2u];
                dr[p * 8u + 7u] = sp[p * 4u + 3u];
            }
        }
    }
    b->Unlock();
    b->Release();
    inter_s->Release();
    HRESULT hr = tt_av_sample(packed.data(), packed.size(), ts, dur, out);
    if (hr >= 0 && *out) (*out)->SetUINT32(MFSampleExtension_CleanPoint, 1);
    return hr;
}
#endif

const GUID *const vp_out[] = { &MFVideoFormat_YUY2, &MFVideoFormat_IYUV, &MFVideoFormat_I420, &MFVideoFormat_NV12,
                               &MFVideoFormat_RGB24, &MFVideoFormat_ARGB32, &MFVideoFormat_RGB32, &MFVideoFormat_YV12, nullptr };
const GUID *const audio_out[] = { &MFAudioFormat_Float, &MFAudioFormat_PCM, nullptr };
const GUID *const pcm_float[] = { &MFAudioFormat_PCM, &MFAudioFormat_Float, nullptr };
const GUID *const h264_in[] = { &MFVideoFormat_H264, &MFVideoFormat_H264_ES_, nullptr };
const GUID *const hevc_in[] = { &MFVideoFormat_HEVC, nullptr };
const GUID *const mp4v_in[] = { &MFVideoFormat_MP4V, nullptr };
const GUID *const vpx_in[] = { &MFVideoFormat_VP80, &MFVideoFormat_VP90, nullptr };
const GUID *const av1_in[] = { &MFVideoFormat_AV1, nullptr };
const GUID *const wmv_in[] = {
    &MFVideoFormat_WMV1_, &MFVideoFormat_WMV2_, &MFVideoFormat_WMV3, &MFVideoFormat_WMVP_,
    &MFVideoFormat_WVP2_, &MFVideoFormat_WMVR_, &MFVideoFormat_WMVA_, &MFVideoFormat_WVC1_, &MFVideoFormat_VC1S_, nullptr
};
const GUID *const wmv_out[] = {
    &MFVideoFormat_YV12, &MFVideoFormat_YUY2, &MFVideoFormat_UYVY_, &MFVideoFormat_YVYU_,
    &MFVideoFormat_NV11_, &MFVideoFormat_NV12, &DMOVideoFormat_RGB32_, &DMOVideoFormat_RGB24_,
    &DMOVideoFormat_RGB565_, &DMOVideoFormat_RGB555_, &DMOVideoFormat_RGB8_, nullptr
};
const GUID *const mpeg2_in[] = { &MFVideoFormat_MPEG2, nullptr };
const GUID *const aac_in[] = { &MFAudioFormat_AAC, &MFAudioFormat_RAW_AAC1_, &MFAudioFormat_ADTS_, nullptr };
const GUID *const mp3_in[] = { &MFAudioFormat_MP3, &MFAudioFormat_MPEG_, nullptr };
const GUID *const mp3_only_in[] = { &MFAudioFormat_MP3, nullptr };
const GUID *const mp3_only_out[] = { &MFAudioFormat_PCM, nullptr };
const GUID *const opus_in[] = { &MFAudioFormat_Opus, nullptr };
const GUID *const wma_in[] = { &MFAudioFormat_MSAUDIO1_, &MFAudioFormat_WMAudioV8, &MFAudioFormat_WMAudioV9_, &MFAudioFormat_WMAudio_Lossless_, nullptr };
const GUID *const flac_in[] = { &MFAudioFormat_FLAC, nullptr };
const GUID *const aec_types[] = { &MFAudioFormat_PCM, &MFAudioFormat_Float, nullptr };

struct MftInfo {
    const GUID *clsid; const char *name; const GUID *category; bool video, decoder;
    const GUID *const *in, *const *out;
    bool no_attrs, is_dmo;
};
const GUID MSFLACDecoder_ = { 0x6b0b3e6b, 0xa2c5, 0x4514, { 0x80, 0x55, 0xaf, 0xe8, 0xa9, 0x52, 0x42, 0xd9 } };
const GUID MSMPEG2Decoder_ = { 0x2d709e52, 0x123f, 0x49b5, { 0x9c, 0xbc, 0x9a, 0xf5, 0xcd, 0xe2, 0x8f, 0xb9 } };
const GUID CLSID_CWMAudioAEC_ = { 0x745057C7, 0xF353, 0x4F2D, { 0xA7, 0xEE, 0x58, 0x43, 0x44, 0x77, 0x73, 0x0E } };
const GUID CLSID_CResizerDMO_ = { 0x1ea1ea14, 0x48f4, 0x4054, { 0xad, 0x1a, 0xe8, 0xae, 0xe1, 0x0a, 0xc8, 0x05 } };
const GUID CLSID_MSAV1Decoder_ = { 0x1487312c, 0x84d2, 0x4d30, { 0xa1, 0xd4, 0x22, 0x4d, 0x85, 0x1f, 0x2c, 0xf8 } };
const MftInfo builtin_mfts[] = {
    { &CLSID_MSH264DecoderMFT, "Microsoft H264 Video Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, h264_in, yuv_out, false, false },
    { &CLSID_MSH265DecoderMFT, "Microsoft H265 Video Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, hevc_in, yuv_out, false, false },
    { &CLSID_CMpeg4sDecMFT, "Mpeg4s Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, mp4v_in, yuv_out, false, false },
    { &CLSID_MSVPxDecoder, "Microsoft VPx Video Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, vpx_in, yuv_out, false, false },
    { &CLSID_CWMVDecMediaObject, "WMVideo Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, wmv_in, wmv_out, false, true },
    { &MSMPEG2Decoder_, "Microsoft MPEG Video Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, mpeg2_in, yuv_out, false, false },
    { &CLSID_MSAACDecMFT, "Microsoft AAC Audio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, aac_in, audio_out, false, false },
    { &CLSID_CMP3DecMediaObject, "MP3 Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, mp3_only_in, mp3_only_out, true, true },
    { &CLSID_MSMPEGAudDecMFT, "Microsoft MPEG Audio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, mp3_in, audio_out, false, false },
    { &CLSID_MSOpusDecoder, "Microsoft Opus Audio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, opus_in, audio_out, false, false },
    { &CLSID_CWMADecMediaObject, "WMAudio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, wma_in, pcm_float, true, true },
    { &MSFLACDecoder_, "Microsoft FLAC Audio Decoder MFT", &MFT_CATEGORY_AUDIO_DECODER, false, true, flac_in, audio_out, false, false },
    { &CLSID_VideoProcessorMFT, "Microsoft Video Processor MFT", &MFT_CATEGORY_VIDEO_PROCESSOR, true, false, vp_mft_in, vp_mft_out, false, false },
    { &CLSID_CColorConvertDMO, "Color Converter MFT", &MFT_CATEGORY_VIDEO_EFFECT, true, false, cc_mft_in, cc_mft_out, true, true },
    { &CLSID_CResamplerMediaObject, "Resampler MFT", &MFT_CATEGORY_AUDIO_EFFECT, false, false, pcm_float, pcm_float, true, true },
    { &CLSID_CWMAudioAEC_, "AEC", &MFT_CATEGORY_AUDIO_EFFECT, false, false, aec_types, aec_types, true, true },
    { &CLSID_CResizerDMO_, "Resizer MFT", &MFT_CATEGORY_VIDEO_EFFECT, true, false, resizer_mft_types, resizer_mft_types, true, true },
    { &CLSID_MSAV1Decoder_, "Microsoft AV1 Video Decoder MFT", &MFT_CATEGORY_VIDEO_DECODER, true, true, av1_in, yuv_out, false, false },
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
struct IPropertyStore_mft : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *cProps) = 0;
    virtual HRESULT WINAPI GetAt(DWORD iProp, void *pkey) = 0;
    virtual HRESULT WINAPI GetValue(const void *key, void *pv) = 0;
    virtual HRESULT WINAPI SetValue(const void *key, const void *pv) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};
struct IWMResizerProps_mft : tt::IUnknown {
    virtual HRESULT WINAPI SetResizerQuality(LONG lquality) = 0;
    virtual HRESULT WINAPI SetInterlaceMode(LONG lmode) = 0;
    virtual HRESULT WINAPI SetClipRegion(LONG sx, LONG sy, LONG sw, LONG sh) = 0;
    virtual HRESULT WINAPI SetFullCropRegion(LONG sx, LONG sy, LONG sw, LONG sh, LONG dx, LONG dy, LONG dw, LONG dh) = 0;
    virtual HRESULT WINAPI GetFullCropRegion(LONG *sx, LONG *sy, LONG *sw, LONG *sh, LONG *dx, LONG *dy, LONG *dw, LONG *dh) = 0;
};
}   /* namespace tt_mft_dmo */

namespace {
using tt_mft_dmo::DMO_MEDIA_TYPE_;
using tt_mft_dmo::DMO_OUTPUT_DATA_BUFFER_;
using tt_mft_dmo::IMediaObject_mft;
using tt_mft_dmo::IPropertyBag_mft;
using tt_mft_dmo::IPropertyStore_mft;
using tt_mft_dmo::IWMResizerProps_mft;
constexpr AVRational TB_100NS = { 1, 10000000 };

class Transform final : public IMFTransform_ {
    struct InnerUnk final : tt::IUnknown {
        Transform *self_;
        explicit InnerUnk(Transform *s) : self_(s) {}
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
        {
            GUID g{};
            if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
            if (g == IID_IUnknown) {
                self_->inner_addref();
                return tt_com_qi_publish_ref(out, static_cast<tt::IUnknown *>(this), static_cast<tt::IUnknown *>(this));
            }
            return self_->inner_qi(g, out);
        }
        ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return self_->inner_addref(); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return self_->inner_release(); }
    };
    LONG own_refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    InnerUnk inner_{ this };
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) release_cold(uintptr_t self, uintptr_t o_raw)
    {
        if (auto *o = reinterpret_cast<tt::IUnknown *>(o_raw))
            return tt::com_agg_cold<>::release(o);
        destroy(reinterpret_cast<Transform *>(self));
        return 0;
    }
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = iids.size() <= 1
            ? tt_com_qi_check1(piid, out, iids.size() ? *iids.begin() : nullptr, !outer_)
            : tt_com_qi_check(piid, out, iids.begin(), iids.size(), !outer_);
        if (hr != S_OK) return hr;
        if (outer_ && !tt::com_outer_slot_ok(outer_, 1)) return E_FAIL;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IMFTransform_ *>(this), static_cast<IMFTransform_ *>(this));
    }
    tt::CallMutex lock_;
    const MftInfo *info_;
    IMFAttributes_ *attrs_ = nullptr;
    IMFAttributes_ *out_stream_attrs_ = nullptr;
    IMFMediaType_ *in_ = nullptr, *out_ = nullptr;   /* out_ is complete */
    tt::ComBoxNode<IMFMediaType_> *in_box_ = nullptr; /* owns in_; pinned off-lock for guest CopyAllItems/read_aperture */
    IMFMediaType_ *geometry_ = nullptr;              /* the input type, completed with what the stream showed */
    UINT32 in_sample_size_ = 0, out_sample_size_ = 0;
    TtAvOut conv_;
    CustomYuvKind custom_out_ = CY_NONE;
    FallibleBytes custom_in_buf_;
    std::vector<uint8_t> src_copy_;
    AVCodecContext *dec_ = nullptr;
    AVFrame *frame_ = nullptr;                       /* persistent reusable frame */
    AVFrame *hw_tmp_ = nullptr;                      /* staging frame for VA-API / Vulkan Video download */
    AVPacket *pkt_ = nullptr;                        /* persistent reusable input packet */
    tt::ComBoxNode<IMFDXGIDeviceManager_> *d3d_mgr_ = nullptr; /* optional D3D11 device manager (MFT_MESSAGE_SET_D3D_MANAGER) */
    TtTexturePool *tex_pool_ = nullptr;              /* texture pool when outputting D3D11 samples */
    bool has_pending_ = false;                       /* frame_ holds a decoded frame ready for ProcessOutput */
    IMFSample_ *raw_ = nullptr;                      /* converter/mp3dec: the input sample not yet consumed */
    uint64_t stream_gen_ = 0;                        /* bumped on FLUSH / SetInputType to invalidate in-flight staged samples */
    tt::TryBuf raw_buf_;                             /* host-staged bytes for mp3/wma raw_ (read off lock_) */
    LONGLONG raw_ts_ = 0, raw_dur_ = 0;
    bool raw_has_ts_ = false, raw_has_dur_ = false, raw_has_buf_ = false;
    size_t mp3_pos_ = 0;                             /* byte offset into mp3 raw_buf_ */
    bool mp3_first_ = true;                          /* skip 528 priming samples on first mp3 frame */
    std::vector<uint8_t> wma_first_pkt_;             /* first complete WMAv2 packet for trailing-frame peek */
    uint32_t wma_pkts_fed_ = 0;
    size_t wma_skip_frames_ = 0;                     /* already-emitted WMAv2 trailing sample-frames to skip on next packet/drain */
    FallibleBytes fifo_;                             /* audio converted but not yet output */
    size_t fifo_head_ = 0;                           /* head offset into fifo_ (compacted at >= size / 2) */
    LONGLONG fifo_ts_ = 0;
    int swr_in_rate_ = 0, swr_in_ch_ = 0, swr_in_fmt_ = -1;
    uint64_t swr_in_mask_ = 0;
    bool draining_ = false, discontinuity_ = false;
    bool swr_flushed_ = false;
    bool h264_decoded_ = false, h264_has_output_frame_ = false, h264_out_change_pending_ = false;
    int h264_vis_w_ = 0, h264_vis_h_ = 0, h264_aligned_w_ = 0, h264_aligned_h_ = 0;
    IMFMediaType_ *out_ref_ = nullptr;
    LONGLONG video_next_ts_ = 0;
    bool wmv_flip_decided_ = false, wmv_flip_ = false;
    AVFrame *wmv_last_frame_ = nullptr;
    bool has_dmo_in_mt_ = false, has_dmo_out_mt_ = false;
    DMO_MEDIA_TYPE_ dmo_in_mt_ = {}, dmo_out_mt_ = {};
    tt::TryBuf dmo_in_fmt_, dmo_out_fmt_;
    LONG resizer_sx_ = 0, resizer_sy_ = 0, resizer_sw_ = 0, resizer_sh_ = 0;
    LONG resizer_dx_ = 0, resizer_dy_ = 0, resizer_dw_ = 0, resizer_dh_ = 0;
    LONG resizer_quality_ = 0, resizer_interlace_ = 0;
    uint64_t resampler_in_frames_ = 0, resampler_out_frames_ = 0;
    int resampler_in_rate_ = 0;
    bool resampler_flushed_sample_ = false;
    LONGLONG out_lower_ = 0, out_upper_ = 0;

    size_t fifo_size() const { return fifo_.size() - fifo_head_; }
    AVFrame *ensure_frame() { if (!frame_ && tt_av_load()) frame_ = av.av_frame_alloc(); return frame_; }
    AVFrame *ensure_hw_tmp() { if (!hw_tmp_ && tt_av_load()) hw_tmp_ = av.av_frame_alloc(); return hw_tmp_; }
    AVPacket *ensure_pkt()
    {
        if (!pkt_ && tt_av_load()) pkt_ = av.av_packet_alloc();
        else if (pkt_) av.av_packet_unref(pkt_);   /* left behind by an exception while it was filled */
        return pkt_;
    }
    bool is_d3d11_capable() const { return (info_->video && info_->decoder) || is_videoproc(); }
    static void guest_rel_unk(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
    static void rel_mt_box(void *p) { static_cast<tt::ComBoxNode<IMFMediaType_> *>(p)->release(); }
    static void guest_unlock_buf(void *p) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(p)->Unlock(); }
    static void guest_unlock_2d(void *p) { tt::AppCall app; static_cast<IMF2DBuffer_ *>(p)->Unlock2D(); }
    static bool lock_2d_buf(IMFMediaBuffer_ *b, DWORD lock_flags, tt::CallRefs &refs,
                            IMF2DBuffer_ **out_b2, BYTE **scan0, LONG *pitch, bool *out_has_bounds, BYTE **out_start, DWORD *out_cap)
    {
        *out_b2 = nullptr; *scan0 = nullptr; *pitch = 0; *out_has_bounds = false; *out_start = nullptr; *out_cap = 0;
        if (!tt_probe_com_iface(b, 8, true)) return false;
        IMF2DBuffer2_ *b22 = nullptr;
        GUID iid_2d2 = IID_IMF2DBuffer2;
        HRESULT qhr;
        { tt::AppCall app; qhr = b->QueryInterface(iid_2d2, (void **)&b22); }
        if (qhr >= 0 && b22) {
            if (!tt_probe_com_iface(b22, 12, true)) {
                tt::com_release_safe(b22);
            } else {
                refs.hold(b22, guest_rel_unk);
                BYTE *start = nullptr; DWORD len = 0;
                HRESULT lhr;
                { tt::AppCall app; lhr = b22->Lock2DSize(lock_flags, scan0, pitch, &start, &len); }
                if (lhr >= 0) {
                    refs.hold(b22, guest_unlock_2d);
                    *out_b2 = b22;
                    *out_has_bounds = true;
                    *out_start = start;
                    *out_cap = len;
                    return true;
                }
            }
        }
        IMF2DBuffer_ *b2 = nullptr;
        GUID iid_2d = IID_IMF2DBuffer;
        { tt::AppCall app; qhr = b->QueryInterface(iid_2d, (void **)&b2); }
        if (qhr >= 0 && b2) {
            if (!tt_probe_com_iface(b2, 10, true)) {
                tt::com_release_safe(b2);
            } else {
                refs.hold(b2, guest_rel_unk);
                HRESULT lhr;
                { tt::AppCall app; lhr = b2->Lock2D(scan0, pitch); }
                if (lhr >= 0) {
                    refs.hold(b2, guest_unlock_2d);
                    DWORD cap = 0;
                    { tt::AppCall app; if (b->GetMaxLength(&cap) < 0 || !cap) b2->GetContiguousLength(&cap); }
                    *out_b2 = b2;
                    *out_cap = cap;
                    return true;
                }
            }
        }
        return false;
    }
    static bool buf_2d_bounds_ok(const BYTE *scan0, LONG pitch, int rows, uint64_t row_bytes, uint64_t planar_span,
                                 bool has_bounds, const BYTE *start, DWORD cap, const BYTE **out_lo, uint64_t *out_span)
    {
        if (!scan0 || pitch == 0 || pitch == (LONG)0x80000000L || rows <= 0 || row_bytes == 0) return false;
        uint64_t abs_p = pitch > 0 ? (uint64_t)pitch : (uint64_t)(-(int64_t)pitch);
        if (abs_p < row_bytes) return false;
        uint64_t span = planar_span, need = planar_span;
        if (!planar_span) {
            uint64_t t = 0;
            if (!tt::checked_mul((uint64_t)(rows - 1), abs_p, &t) || !tt::checked_add(t, row_bytes, &span) ||
                !tt::checked_mul(abs_p, (uint64_t)rows, &need))
                return false;
        }
        if (span > SIZE_MAX || need > SIZE_MAX) return false;
        const BYTE *lo = scan0;
        if (pitch < 0) {
            if (planar_span) return false;
            uint64_t back = (uint64_t)(rows - 1) * abs_p;
            if ((uintptr_t)scan0 < (uintptr_t)back) return false;
            lo = scan0 - (ptrdiff_t)back;
        }
        if (has_bounds) {
            if (!start || cap == 0 || (uintptr_t)lo < (uintptr_t)start) return false;
            uint64_t off = (uint64_t)((uintptr_t)lo - (uintptr_t)start);
            if (off > (uint64_t)cap || span > (uint64_t)cap - off) return false;
        } else if (cap && need > (uint64_t)cap) {
            return false;
        }
        if (out_lo) *out_lo = lo;
        if (out_span) *out_span = span;
        return true;
    }
    static UINT dxgi_format_for_subtype(const GUID &sub)
    {
        if (tt_guid_eq(sub, MFVideoFormat_NV12)) return DXGI_NV12_;
        if (tt_guid_eq(sub, MFVideoFormat_ARGB32)) return DXGI_B8G8R8A8_UNORM_;
        if (tt_guid_eq(sub, MFVideoFormat_RGB32)) return DXGI_B8G8R8X8_UNORM_;
        if (tt_guid_eq(sub, MFVideoFormat_YUY2)) return DXGI_YUY2_;
        if (tt_guid_eq(sub, video_sub(32))) return DXGI_R8G8B8A8_UNORM_;
        return 0;
    }
    IMFSample_ *wrap_d3d11_sample(IMFDXGIDeviceManager_ *mgr, IMFSample_ *cpu_sample, const GUID &out_sub, int w, int h, bool tracked)
    {
        if (!mgr || !cpu_sample || w <= 0 || h <= 0) return nullptr;
        UINT fmt = dxgi_format_for_subtype(out_sub);
        if (!fmt) return nullptr;
        tt::CallRefs refs;
        struct DxgiLockState {
            IMFDXGIDeviceManager_ *mgr;
            HANDLE h;
            void *lock_dev;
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
                    if (void *ldev = d->lock_dev) {
                        d->lock_dev = nullptr;
                        tt::com_release_safe(tt_d3d::unk(ldev));
                    }
                    rearm.end();
                }
                delete d;
            }
        };
        DxgiLockState *ds = new (std::nothrow) DxgiLockState{ mgr, nullptr, nullptr, nullptr, false };
        if (!ds) return nullptr;
        refs.hold(ds, DxgiLockState::cleanup);
        GUID d3d11_iid = IID_ID3D11Device;
        HANDLE hdev = nullptr;
        void *lock_dev = nullptr;
        void *dev = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = mgr->OpenDeviceHandle(&hdev); }
        ds->h = hdev;
        if (hr < 0 || !ds->h) return nullptr;
        { tt::AppCall app; hr = mgr->LockDevice(ds->h, d3d11_iid, &lock_dev, TRUE); }
        if (lock_dev) ds->lock_dev = lock_dev;
        if (hr == MF_E_DXGI_NEW_VIDEO_DEVICE) {
            HANDLE old_h = ds->h;
            ds->h = nullptr;
            if (ds->lock_dev) { void *ol = ds->lock_dev; ds->lock_dev = nullptr; tt::com_release_safe(tt_d3d::unk(ol)); }
            { tt::AppCall app; mgr->CloseDeviceHandle(old_h); }
            hdev = nullptr;
            { tt::AppCall app; hr = mgr->OpenDeviceHandle(&hdev); }
            ds->h = hdev;
            if (hr < 0 || !ds->h) return nullptr;
            lock_dev = nullptr;
            { tt::AppCall app; hr = mgr->LockDevice(ds->h, d3d11_iid, &lock_dev, TRUE); }
            if (lock_dev) ds->lock_dev = lock_dev;
        }
        if (hr < 0) return nullptr;
        ds->locked = true;
        /* Keep GetVideoService under LockDevice (preserves H15C-8b GetVideoService SEH contract) */
        { tt::AppCall app; hr = mgr->GetVideoService(ds->h, d3d11_iid, &dev); }
        if (dev) ds->dev = dev;
        void *d3d_dev = (hr >= 0 && ds->dev) ? ds->dev : ds->lock_dev;
        if (!d3d_dev || !tt_probe_com_iface(d3d_dev, 3, true)) return nullptr;
        tt_d3d::protect(d3d_dev);
        IMFMediaBuffer_ *src_buf = nullptr;
        if (cpu_sample->ConvertToContiguousBuffer(&src_buf) < 0 || !src_buf) return nullptr;
        refs.hold(src_buf);
        BYTE *sp = nullptr; DWORD slen = 0;
        if (src_buf->Lock(&sp, nullptr, &slen) < 0 || !sp) return nullptr;
        refs.locked(src_buf);
        UINT row_bytes = 0, rows = 0;
        IMFMediaBuffer_ *dxgi_buf = nullptr;
        if (tt_mf_dxgi_layout(fmt, (UINT)w, (UINT)h, &row_bytes, &rows) && (uint64_t)row_bytes * rows <= slen) {
            TtTexturePool *pool = nullptr;
            tt::UnwindUndo pool_undo(nullptr, tt_mf_texture_pool_unpin_at_end, /*at_end=*/true);
            {
                tt::UnwindLock l(lock_);
                if (!tex_pool_) tex_pool_ = tt_mf_texture_pool_create();
                pool = tex_pool_;
                if (pool) { tt::NoStop ns; tt_mf_texture_pool_pin(pool); pool_undo.held(pool); }
            }
            if (pool) {
                UINT misc = 0;
                if (!tt_mf_d3d11_shared_misc(out_stream_attrs_, &misc))
                    tt_mf_d3d11_shared_misc(attrs_, &misc);
                UINT32 user_bind = 0;
                bool has_user_bind = false;
                if (out_stream_attrs_ && out_stream_attrs_->GetUINT32(MF_SA_D3D11_BINDFLAGS, &user_bind) >= 0 && user_bind)
                    has_user_bind = true;
                else if (attrs_ && attrs_->GetUINT32(MF_SA_D3D11_BINDFLAGS, &user_bind) >= 0 && user_bind)
                    has_user_bind = true;
                UINT32 usage = D3D11_USAGE_DEFAULT_;
                if (!(out_stream_attrs_ && out_stream_attrs_->GetUINT32(MF_SA_D3D11_USAGE, &usage) >= 0))
                    if (attrs_) attrs_->GetUINT32(MF_SA_D3D11_USAGE, &usage);
                if (usage == D3D11_USAGE_IMMUTABLE_ || usage > D3D11_USAGE_STAGING_)
                    usage = D3D11_USAGE_DEFAULT_;
                UINT binds[4];
                int nbinds = 0;
                if (has_user_bind) binds[nbinds++] = user_bind;
                if (usage == D3D11_USAGE_STAGING_) {
                    binds[nbinds++] = 0u;
                } else {
                    binds[nbinds++] = is_h264dec() ? (D3D11_BIND_DECODER_ | D3D11_BIND_SHADER_RESOURCE_)
                                                   : (D3D11_BIND_SHADER_RESOURCE_ | D3D11_BIND_RENDER_TARGET_);
                    binds[nbinds++] = D3D11_BIND_SHADER_RESOURCE_;
                    binds[nbinds++] = 0u;
                }
                for (int bi = 0; bi < nbinds; bi++) {
                    { tt::AppCall app; hr = tt_mf_texture_pool_buffer_ex(pool, d3d_dev, (UINT)w, (UINT)h, fmt, binds[bi], misc, sp, row_bytes, &dxgi_buf, usage); }
                    if (hr >= 0) break;
                }
                bool need_drain = false;
                {
                    tt::NoStop ns;
                    pool_undo.end();
                    need_drain = tt_mf_texture_pool_unpin_nostop(pool);
                }
                if (need_drain) tt_mf_texture_pool_drain_retired();
            }
        }
        if (dxgi_buf) refs.hold(dxgi_buf);
        refs.undo(src_buf);   /* Unlock */
        refs.undo(src_buf);   /* Release */
        refs.undo(ds);
        if (!dxgi_buf) return nullptr;
        IMFSample_ *out_s = nullptr;
        hr = tracked ? tt_mf_create_tracked_sample(&out_s) : tt_mf_create_sample(&out_s);
        if (hr < 0 || !out_s) return nullptr;
        out_s->AddBuffer(dxgi_buf);
        refs.undo(dxgi_buf);
        cpu_sample->CopyAllItems(out_s);
        LONGLONG ts = 0, dur = 0;
        if (cpu_sample->GetSampleTime(&ts) >= 0) out_s->SetSampleTime(ts);
        if (cpu_sample->GetSampleDuration(&dur) >= 0) out_s->SetSampleDuration(dur);
        return out_s;
    }
    bool compressed() const { return info_->decoder; }
    bool is_mp3dec() const { return tt_guid_eq(*info_->clsid, CLSID_CMP3DecMediaObject); }
    bool is_wmadec() const { return tt_guid_eq(*info_->clsid, CLSID_CWMADecMediaObject); }
    bool is_wmvdec() const { return tt_guid_eq(*info_->clsid, CLSID_CWMVDecMediaObject); }
    bool is_h264dec() const { return tt_guid_eq(*info_->clsid, CLSID_MSH264DecoderMFT); }
    bool is_aacdec() const { return tt_guid_eq(*info_->clsid, CLSID_MSAACDecMFT); }
    bool is_resampler() const { return tt_guid_eq(*info_->clsid, CLSID_CResamplerMediaObject); }
    bool is_colorconv() const { return tt_guid_eq(*info_->clsid, CLSID_CColorConvertDMO); }
    bool is_resizer() const { return tt_guid_eq(*info_->clsid, CLSID_CResizerDMO_); }
    bool is_videoproc() const { return tt_guid_eq(*info_->clsid, CLSID_VideoProcessorMFT); }
    bool has_propbag() const
    {
        return tt_guid_eq(*info_->clsid, CLSID_CWMADecMediaObject) ||
               tt_guid_eq(*info_->clsid, CLSID_CWMVDecMediaObject) ||
               tt_guid_eq(*info_->clsid, CLSID_CResamplerMediaObject);
    }
    IMFSample_ *take_raw_locked() { IMFSample_ *r = raw_; raw_ = nullptr; return r; }
    IMFSample_ *reset_stream_locked()
    {
        if (has_pending_ && frame_) av.av_frame_unref(frame_);
        has_pending_ = false;
        IMFSample_ *drop_raw = take_raw_locked();
        stream_gen_++;
        raw_buf_.clear();
        raw_ts_ = 0; raw_dur_ = 0;
        raw_has_ts_ = raw_has_dur_ = raw_has_buf_ = false;
        mp3_pos_ = 0;
        mp3_first_ = true;
        wma_first_pkt_.clear();
        wma_pkts_fed_ = 0;
        wma_skip_frames_ = 0;
        fifo_.clear();
        fifo_head_ = 0;
        if (dec_) av.avcodec_flush_buffers(dec_);
        conv_.reset();
        swr_in_rate_ = 0; swr_in_ch_ = 0; swr_in_fmt_ = -1; swr_in_mask_ = 0;
        draining_ = false;
        swr_flushed_ = false;
        resampler_in_frames_ = 0;
        resampler_out_frames_ = 0;
        resampler_in_rate_ = 0;
        resampler_flushed_sample_ = false;
        h264_decoded_ = false;
        h264_has_output_frame_ = false;
        h264_out_change_pending_ = false;
        h264_vis_w_ = h264_vis_h_ = h264_aligned_w_ = h264_aligned_h_ = 0;
        video_next_ts_ = 0;
        if (wmv_last_frame_) av.av_frame_unref(wmv_last_frame_);
        return drop_raw;
    }
    IMFSample_ *close_decoder_locked() { IMFSample_ *r = reset_stream_locked(); if (dec_) av.avcodec_free_context(&dec_); return r; }

    HRESULT open_decoder(IMFMediaType_ *t)
    {
        GUID major, sub;
        t->GetGUID(MF_MT_MAJOR_TYPE, &major); t->GetGUID(MF_MT_SUBTYPE, &sub);
        AVCodecID id = tt_av_codec_of(major, sub);
        if (tt_guid_eq(sub, MFVideoFormat_H264_ES_)) id = AV_CODEC_ID_H264;
        if (tt_guid_eq(sub, MFVideoFormat_WMV1_)) id = AV_CODEC_ID_WMV1;
        if (tt_guid_eq(sub, MFVideoFormat_WMV2_)) id = AV_CODEC_ID_WMV2;
        if (tt_guid_eq(sub, MFVideoFormat_WVC1_) || tt_guid_eq(sub, MFVideoFormat_WMVA_) || tt_guid_eq(sub, MFVideoFormat_VC1S_)) id = AV_CODEC_ID_VC1;
        if (tt_guid_eq(sub, MFVideoFormat_WMVP_) || tt_guid_eq(sub, MFVideoFormat_WVP2_) || tt_guid_eq(sub, MFVideoFormat_WMVR_) || tt_guid_eq(sub, MFVideoFormat_WMV_Unknown_)) id = AV_CODEC_ID_WMV3;
        if (tt_guid_eq(sub, MFAudioFormat_MSAUDIO1_)) id = AV_CODEC_ID_WMAV1;
        if (tt_guid_eq(sub, MFAudioFormat_WMAudio_Lossless_)) id = AV_CODEC_ID_WMALOSSLESS;
        if (tt_guid_eq(sub, MFAudioFormat_RAW_AAC1_) || tt_guid_eq(sub, MFAudioFormat_ADTS_)) id = AV_CODEC_ID_AAC;
        if (is_wmvdec() && (id == AV_CODEC_ID_WMV3 || id == AV_CODEC_ID_VC1)) {
            UINT ulen = 0;
            if (t->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &ulen) < 0 && t->GetBlobSize(MF_MT_USER_DATA, &ulen) < 0)
                id = AV_CODEC_ID_WMV1;
        }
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
            /* Normalize AudioSpecificConfig for FFmpeg (explicit 24-bit freq -> standard 2-byte ASC, trim extra byte) */
            BYTE asc_norm[2] = {};
            if (id == AV_CODEC_ID_AAC && len >= 2) {
                unsigned obj = (unsigned)(p[0] >> 3);
                unsigned freq_idx = ((unsigned)(p[0] & 7) << 1) | ((unsigned)p[1] >> 7);
                if (freq_idx == 15 && len >= 5) {
                    unsigned sr = ((unsigned)(p[1] & 0x7f) << 17) | ((unsigned)p[2] << 9) | ((unsigned)p[3] << 1) | ((unsigned)p[4] >> 7);
                    unsigned ch_cfg = (unsigned)(p[4] >> 3) & 0xf;
                    static const unsigned kRates[13] = { 96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350 };
                    unsigned mapped = 15;
                    for (unsigned ri = 0; ri < 13; ri++) if (kRates[ri] == sr) { mapped = ri; break; }
                    if (mapped < 13) {
                        asc_norm[0] = (BYTE)((obj << 3) | (mapped >> 1));
                        asc_norm[1] = (BYTE)(((mapped & 1) << 7) | (ch_cfg << 3));
                        p = asc_norm;
                        len = 2;
                    } else if (len == 6) {
                        len = 5;
                    }
                } else if (freq_idx != 15 && len == 3) {
                    len = 2;
                }
            }
            if (len > (UINT32)(INT_MAX - AV_INPUT_BUFFER_PADDING_SIZE)) {
                tt_CoTaskMemFree(blob);
                av.avcodec_free_context(&c);
                return MF_E_INVALIDMEDIATYPE;
            }
            if (len) {
                c->extradata = (uint8_t *)av.av_mallocz((size_t)len + AV_INPUT_BUFFER_PADDING_SIZE);
                if (!c->extradata) { tt_CoTaskMemFree(blob); av.avcodec_free_context(&c); return E_OUTOFMEMORY; }
                memcpy(c->extradata, p, (size_t)len);
                c->extradata_size = (int)len;
            }
            tt_CoTaskMemFree(blob);
        }
        bool hw_attached = info_->video && tt_av_hw_attach_decoder(c, codec);
        if (av.avcodec_open2(c, codec, nullptr) < 0) {
            if (hw_attached) {
                /* Transparent fallback to software decode if HW profile/codec init failed */
                tt_av_hw_detach_decoder(c);
                if (av.avcodec_open2(c, codec, nullptr) >= 0) { dec_ = c; return S_OK; }
            }
            av.avcodec_free_context(&c);
            if (is_wmvdec() && (id == AV_CODEC_ID_WMV3 || id == AV_CODEC_ID_VC1)) {
                const AVCodec *fb = av.avcodec_find_decoder(AV_CODEC_ID_WMV1);
                if (fb) {
                    c = av.avcodec_alloc_context3(fb);
                    if (!c) return E_OUTOFMEMORY;
                    c->pkt_timebase = TB_100NS;
                    if (t->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0) { c->width = (int)(fs >> 32); c->height = (int)(UINT)fs; }
                    if (av.avcodec_open2(c, fb, nullptr) >= 0) { dec_ = c; return S_OK; }
                    av.avcodec_free_context(&c);
                }
            }
            return MF_E_INVALIDMEDIATYPE;
        }
        dec_ = c;
        return S_OK;
    }
    /* Host-staged copy of a guest IMFSample read completely off lock_ (H86-WSI-03). */
    struct StagedRaw {
        tt::TryBuf buf;
        DWORD len = 0;
        bool is_2d = false;
        LONG pitch = 0, uv_pitch = 0;
        LONGLONG ts = 0, dur = 0;
        bool has_ts = false, has_dur = false;
        bool valid = false;
        bool oom = false;
    };
    /* Stage a 1D guest IMFSample (audio or compressed packet) completely off lock_. */
    static void stage_raw_1d(IMFSample_ *s, tt::CallRefs &refs, StagedRaw *out)
    {
        *out = StagedRaw{};
        if (!s) return;
        {
            tt::AppCall app;
            out->has_ts = (s->GetSampleTime(&out->ts) >= 0);
            out->has_dur = (s->GetSampleDuration(&out->dur) >= 0);
        }
        IMFMediaBuffer_ *b = nullptr;
        HRESULT chr;
        { tt::AppCall app; chr = s->ConvertToContiguousBuffer(&b); }
        if (chr < 0 || !b) return;
        if (!tt_probe_com_iface(b, 8, true)) { tt::com_release_safe(b); return; }
        refs.hold(b, guest_rel_unk);
        BYTE *p = nullptr; DWORD len = 0;
        HRESULT lhr;
        { tt::AppCall app; lhr = b->Lock(&p, nullptr, &len); }
        if (lhr >= 0) {
            refs.hold(b, guest_unlock_buf);
            if (len == 0) {
                out->len = 0;
                out->valid = true;
            } else if (p) {
                if (!out->buf.resize(len)) {
                    out->oom = true;
                } else if (tt_peek_copy(out->buf.bytes(), p, len)) {
                    out->len = len;
                    out->valid = true;
                }
            }
            refs.undo(b);
        }
        refs.undo(b);
    }
    /* Stage an uncompressed video guest IMFSample (2D or 1D buffer) completely off lock_. */
    void stage_raw_video(IMFSample_ *s, const GUID &sub, int iw, int ih, bool have_ts, LONGLONG pre_ts,
                         tt::CallRefs &refs, StagedRaw *out)
    {
        *out = StagedRaw{};
        if (!s) return;
        if (have_ts) {
            out->ts = pre_ts;
            out->has_ts = true;
            tt::AppCall app;
            out->has_dur = (s->GetSampleDuration(&out->dur) >= 0);
        } else {
            tt::AppCall app;
            out->has_ts = (s->GetSampleTime(&out->ts) >= 0);
            out->has_dur = (s->GetSampleDuration(&out->dur) >= 0);
        }
        IMFMediaBuffer_ *b = nullptr;
        HRESULT chr;
        { tt::AppCall app; chr = s->ConvertToContiguousBuffer(&b); }
        if (chr < 0 || !b) return;
        if (!tt_probe_com_iface(b, 8, true)) { tt::com_release_safe(b); return; }
        refs.hold(b, guest_rel_unk);
        bool swap = false;
        AVPixelFormat pix = tt_av_pixel_format(sub, &swap);
        CustomYuvKind ck = (pix == AV_PIX_FMT_NONE) ? custom_yuv_kind(sub) : CY_NONE;
        if (pix != AV_PIX_FMT_NONE && ck == CY_NONE && is_videoproc() && iw > 0 && ih > 0) {
            IMF2DBuffer_ *b2 = nullptr;
            BYTE *scan0 = nullptr, *bstart = nullptr; LONG pitch = 0; DWORD bcap = 0; bool has_bounds = false;
            if (lock_2d_buf(b, 1 /* LOCK_READ */, refs, &b2, &scan0, &pitch, &has_bounds, &bstart, &bcap)) {
                uint64_t abs_p = (pitch != 0 && pitch != (LONG)0x80000000L)
                    ? (pitch > 0 ? (uint64_t)pitch : (uint64_t)(-(int64_t)pitch)) : 0;
                uint64_t rb = 0, pspan = 0;
                bool pspan_ok = true;
                int bpp_sw = sw_pix_bpp(pix);
                if (pix == AV_PIX_FMT_NV12) {
                    rb = (uint64_t)((iw + 1) & ~1);
                    pspan_ok = tt::checked_mul(abs_p, (uint64_t)ih + ((uint64_t)ih + 1ull) / 2ull, &pspan);
                } else if (pix == AV_PIX_FMT_YUV420P) {
                    rb = (uint64_t)((iw + 1) & ~1);
                    uint64_t py = 0, puv = 0;
                    pspan_ok = tt::checked_mul(abs_p, (uint64_t)ih, &py) &&
                               tt::checked_mul(abs_p / 2ull, (((uint64_t)ih + 1ull) / 2ull) * 2ull, &puv) &&
                               tt::checked_add(py, puv, &pspan);
                } else if (bpp_sw > 0) {
                    rb = sw_row_bytes(pix, iw);
                } else if (tt_av_load()) {
                    int exp_lines[4] = {};
                    av.av_image_fill_linesizes(exp_lines, pix, iw);
                    if (exp_lines[1] == 0 && exp_lines[0] > 0) rb = (uint64_t)exp_lines[0];
                }
                if (pspan_ok && rb > 0 && rb <= (uint64_t)INT_MAX &&
                    buf_2d_bounds_ok(scan0, pitch, ih, rb, pspan, has_bounds, bstart, bcap, nullptr, nullptr)) {
                    if (pix == AV_PIX_FMT_NV12) {
                        int ch = (ih + 1) / 2;
                        uint64_t dst_y = 0, dst_uv = 0, tot = 0;
                        if (tt::checked_mul(rb, (uint64_t)ih, &dst_y) &&
                            tt::checked_mul(rb, (uint64_t)ch, &dst_uv) &&
                            tt::checked_add(dst_y, dst_uv, &tot) && tot <= SIZE_MAX) {
                            if (!out->buf.resize((size_t)tot)) {
                                out->oom = true;
                            } else {
                                bool cp_ok = true;
                                BYTE *dy = out->buf.bytes();
                                for (int y = 0; y < ih && cp_ok; ++y)
                                    cp_ok = tt_peek_copy(dy + (size_t)y * (size_t)rb, scan0 + (ptrdiff_t)y * pitch, (size_t)rb);
                                const BYTE *suv = scan0 + (ptrdiff_t)ih * pitch;
                                BYTE *duv = dy + (size_t)dst_y;
                                for (int y = 0; y < ch && cp_ok; ++y)
                                    cp_ok = tt_peek_copy(duv + (size_t)y * (size_t)rb, suv + (ptrdiff_t)y * pitch, (size_t)rb);
                                if (cp_ok) {
                                    out->is_2d = true;
                                    out->pitch = (LONG)rb;
                                    out->uv_pitch = (LONG)rb;
                                    out->len = (DWORD)tot;
                                    out->valid = true;
                                }
                            }
                        }
                    } else if (pix == AV_PIX_FMT_YUV420P) {
                        int ch = (ih + 1) / 2;
                        uint64_t c_rb = (uint64_t)((iw + 1) / 2);
                        uint64_t dst_y = 0, dst_c = 0, dst_cc = 0, tot = 0;
                        if (tt::checked_mul(rb, (uint64_t)ih, &dst_y) &&
                            tt::checked_mul(c_rb, (uint64_t)ch, &dst_c) &&
                            tt::checked_mul(dst_c, 2ull, &dst_cc) &&
                            tt::checked_add(dst_y, dst_cc, &tot) && tot <= SIZE_MAX) {
                            if (!out->buf.resize((size_t)tot)) {
                                out->oom = true;
                            } else {
                                bool cp_ok = true;
                                BYTE *dy = out->buf.bytes();
                                for (int y = 0; y < ih && cp_ok; ++y)
                                    cp_ok = tt_peek_copy(dy + (size_t)y * (size_t)rb, scan0 + (ptrdiff_t)y * pitch, (size_t)rb);
                                LONG cpitch = pitch / 2;
                                const BYTE *s1 = scan0 + (ptrdiff_t)ih * pitch;
                                const BYTE *s2 = s1 + (ptrdiff_t)ch * cpitch;
                                BYTE *d1 = dy + (size_t)dst_y;
                                BYTE *d2 = d1 + (size_t)dst_c;
                                for (int y = 0; y < ch && cp_ok; ++y)
                                    cp_ok = tt_peek_copy(d1 + (size_t)y * (size_t)c_rb, s1 + (ptrdiff_t)y * cpitch, (size_t)c_rb) &&
                                            tt_peek_copy(d2 + (size_t)y * (size_t)c_rb, s2 + (ptrdiff_t)y * cpitch, (size_t)c_rb);
                                if (cp_ok) {
                                    out->is_2d = true;
                                    out->pitch = (LONG)rb;
                                    out->uv_pitch = (LONG)c_rb;
                                    out->len = (DWORD)tot;
                                    out->valid = true;
                                }
                            }
                        }
                    } else {
                        uint64_t tot = 0;
                        if (tt::checked_mul(rb, (uint64_t)ih, &tot) && tot <= SIZE_MAX) {
                            if (!out->buf.resize((size_t)tot)) {
                                out->oom = true;
                            } else {
                                bool cp_ok = true;
                                BYTE *dy = out->buf.bytes();
                                for (int y = 0; y < ih && cp_ok; ++y)
                                    cp_ok = tt_peek_copy(dy + (size_t)y * (size_t)rb, scan0 + (ptrdiff_t)y * pitch, (size_t)rb);
                                if (cp_ok) {
                                    out->is_2d = true;
                                    out->pitch = (LONG)rb;
                                    out->len = (DWORD)tot;
                                    out->valid = true;
                                }
                            }
                        }
                    }
                }
                refs.undo(b2);
                if (out->valid || out->oom) { refs.undo(b); return; }
            }
        }
        BYTE *p = nullptr; DWORD len = 0, max_len = 0;
        HRESULT lhr;
        { tt::AppCall app; lhr = b->Lock(&p, &max_len, &len); }
        if (lhr >= 0) {
            refs.hold(b, guest_unlock_buf);
            DWORD avail = (len == 0 && is_videoproc()) ? max_len : len;
            if (avail == 0) {
                out->len = 0;
                out->valid = true;
            } else if (p) {
                if (!out->buf.resize(avail)) {
                    out->oom = true;
                } else if (tt_peek_copy(out->buf.bytes(), p, avail)) {
                    out->len = avail;
                    out->valid = true;
                }
            }
            refs.undo(b);
        }
        refs.undo(b);
    }
    /* Wrap an already host-staged uncompressed sample into an AVFrame (runs under lock_, zero guest calls). */
    bool wrap_staged(const StagedRaw &st, AVFrame *f)
    {
        IMFMediaType_ *host_in = (is_videoproc() && geometry_) ? geometry_ : in_;
        if (!st.valid || !host_in) return false;
        GUID sub, k_sub = MF_MT_SUBTYPE; host_in->GetGUID(k_sub, &sub);
        f->pts = st.ts; f->best_effort_timestamp = st.ts; f->duration = st.dur;
        if (info_->video) {
            bool swap = false;
            AVPixelFormat pix = tt_av_pixel_format(sub, &swap);
            CustomYuvKind ck = (pix == AV_PIX_FMT_NONE) ? custom_yuv_kind(sub) : CY_NONE;
            if (pix == AV_PIX_FMT_NONE && ck == CY_NONE) return false;
            ULONGLONG fs = 0; GUID k_fs = MF_MT_FRAME_SIZE; host_in->GetUINT64(k_fs, &fs);
            f->width = (int)(fs >> 32); f->height = (int)(UINT)fs;
            if (ck != CY_NONE)
                return custom_yuv_unpack(ck, st.buf.bytes(), st.len, f->width, f->height, &custom_in_buf_, f);
            f->format = pix;
            if (st.is_2d) {
                uint8_t *scan0 = tt_av_guard_2d(pix, f->width, f->height, const_cast<uint8_t *>(st.buf.bytes()), st.pitch, src_copy_);
                if (!scan0) return false;
                memset(f->data, 0, sizeof f->data);
                memset(f->linesize, 0, sizeof f->linesize);
                f->data[0] = scan0;
                f->linesize[0] = (int)st.pitch;
                if (pix == AV_PIX_FMT_NV12) {
                    f->data[1] = scan0 + (ptrdiff_t)st.pitch * f->height;
                    f->linesize[1] = (int)st.pitch;
                } else if (pix == AV_PIX_FMT_YUV420P) {
                    uint8_t *p1 = scan0 + (ptrdiff_t)st.pitch * f->height;
                    uint8_t *p2 = p1 + (ptrdiff_t)st.uv_pitch * ((f->height + 1) / 2);
                    f->data[1] = swap ? p2 : p1;
                    f->data[2] = swap ? p1 : p2;
                    f->linesize[1] = f->linesize[2] = (int)st.uv_pitch;
                }
                return true;
            }
            const BYTE *p = st.buf.bytes();
            DWORD avail = st.len;
            int need_i = av.av_image_get_buffer_size(pix, f->width, f->height, 1);
            if (need_i <= 0) return false;
            DWORD need = (DWORD)need_i;
            UINT32 stride = 0;
            GUID k_stride = MF_MT_DEFAULT_STRIDE;
            bool has_stride = host_in->GetUINT32(k_stride, &stride) >= 0 && stride != 0;
            int32_t stride_s = (int32_t)stride;
            uint64_t abs_stride = (has_stride && stride_s != INT32_MIN)
                ? (uint64_t)(stride_s < 0 ? -(int64_t)stride_s : (int64_t)stride_s) : 0;
            int exp_lines[4] = {};
            av.av_image_fill_linesizes(exp_lines, pix, f->width);
            bool used_padded = false;
            if (abs_stride > 0 && exp_lines[0] > 0 && abs_stride > (uint64_t)exp_lines[0] &&
                abs_stride <= (uint64_t)INT_MAX && f->height > 0) {
                if (exp_lines[1] == 0) {
                    uint64_t span = 0;
                    if (__builtin_mul_overflow(abs_stride, (uint64_t)f->height, &span) ||
                        span > avail || span > (uint64_t)PTRDIFF_MAX) return false;
                    const uint8_t *base = tt_overread_guard(p, (size_t)span, src_copy_);
                    memset(f->data, 0, sizeof f->data);
                    memset(f->linesize, 0, sizeof f->linesize);
                    f->data[0] = (uint8_t *)base;
                    f->linesize[0] = (int)abs_stride;
                    used_padded = true;
                } else if (pix == AV_PIX_FMT_NV12) {
                    uint64_t rows = (uint64_t)f->height + (uint64_t)((f->height + 1) / 2);
                    uint64_t span = 0;
                    if (__builtin_mul_overflow(abs_stride, rows, &span) ||
                        span > avail || span > (uint64_t)PTRDIFF_MAX) return false;
                    const uint8_t *base = tt_overread_guard(p, (size_t)span, src_copy_);
                    memset(f->data, 0, sizeof f->data);
                    memset(f->linesize, 0, sizeof f->linesize);
                    f->data[0] = (uint8_t *)base;
                    f->linesize[0] = (int)abs_stride;
                    f->data[1] = (uint8_t *)base + (ptrdiff_t)abs_stride * f->height;
                    f->linesize[1] = (int)abs_stride;
                    used_padded = true;
                } else if (pix == AV_PIX_FMT_YUV420P) {
                    uint64_t c_stride = abs_stride / 2u;
                    uint64_t y_sz = 0, c_sz = 0, cc_sz = 0, span = 0;
                    if (c_stride < (uint64_t)exp_lines[1] ||
                        __builtin_mul_overflow(abs_stride, (uint64_t)f->height, &y_sz) ||
                        __builtin_mul_overflow(c_stride, (uint64_t)((f->height + 1) / 2), &c_sz) ||
                        __builtin_mul_overflow(c_sz, (uint64_t)2u, &cc_sz) ||
                        __builtin_add_overflow(y_sz, cc_sz, &span) ||
                        span > avail || span > (uint64_t)PTRDIFF_MAX) return false;
                    const uint8_t *base = tt_overread_guard(p, (size_t)span, src_copy_);
                    memset(f->data, 0, sizeof f->data);
                    memset(f->linesize, 0, sizeof f->linesize);
                    f->data[0] = (uint8_t *)base;
                    f->linesize[0] = (int)abs_stride;
                    uint8_t *p1 = (uint8_t *)base + (ptrdiff_t)y_sz;
                    uint8_t *p2 = p1 + (ptrdiff_t)c_sz;
                    f->data[1] = p1;
                    f->data[2] = p2;
                    f->linesize[1] = f->linesize[2] = (int)c_stride;
                    used_padded = true;
                }
            }
            if (!used_padded) {
                if (need > avail) return false;
                av.av_image_fill_arrays(f->data, f->linesize, tt_overread_guard(p, need, src_copy_), pix, f->width, f->height, 1);
            }
            bool flip_in = (has_stride && stride_s < 0) || (is_videoproc() && !has_stride && is_rgb_subtype(sub));
            if (flip_in && f->data[0] && !f->data[1]) {
                f->data[0] += (ptrdiff_t)f->linesize[0] * (f->height - 1);
                f->linesize[0] = -f->linesize[0];
            }
            if (swap) { uint8_t *x = f->data[1]; f->data[1] = f->data[2]; f->data[2] = x; }
            return true;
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
        f->nb_samples = (int)(st.len / align);
        f->data[0] = const_cast<uint8_t *>(st.buf.bytes()); f->extended_data = f->data; f->linesize[0] = (int)st.len;
        return true;
    }
    /* convert an audio AVFrame directly into fifo_ without allocating a temporary IMFSample */
    HRESULT convert_audio_to_fifo(AVFrame *f)
    {
        if (f->sample_rate <= 0 || f->ch_layout.nb_channels <= 0 || f->format < 0) return E_FAIL;
        uint64_t mask = (f->ch_layout.order == AV_CHANNEL_ORDER_NATIVE) ? f->ch_layout.u.mask : 0;
        if (conv_.swr && (swr_in_rate_ != f->sample_rate || swr_in_ch_ != f->ch_layout.nb_channels ||
                          swr_in_fmt_ != f->format || swr_in_mask_ != mask)) {
            av.swr_free(&conv_.swr);
        }
        if (!conv_.swr) {
            AVChannelLayout out_layout;
            av.av_channel_layout_default(&out_layout, conv_.channels);
            int r = av.swr_alloc_set_opts2(&conv_.swr, &out_layout, conv_.sfmt, conv_.rate,
                                           &f->ch_layout, (AVSampleFormat)f->format, f->sample_rate, 0, nullptr);
            av.av_channel_layout_uninit(&out_layout);
            /* Windows Audio Resampler MFT defaults to half-filter length 30..32 (64-tap sinc FIR). */
            if (r >= 0 && conv_.swr && is_resampler() && av.av_opt_set)
                av.av_opt_set(conv_.swr, "filter_size", "64", 0);
            if (r < 0 || av.swr_init(conv_.swr) < 0) { if (conv_.swr) av.swr_free(&conv_.swr); return E_FAIL; }
            swr_in_rate_ = f->sample_rate;
            swr_in_ch_ = f->ch_layout.nb_channels;
            swr_in_fmt_ = f->format;
            swr_in_mask_ = mask;
        }
        int bps = av.av_get_bytes_per_sample(conv_.sfmt) * conv_.channels;
        int out_n = av.swr_get_out_samples(conv_.swr, f->nb_samples);
        if (bps <= 0 || conv_.rate <= 0 || out_n < 0 || out_n > INT_MAX - 32) return E_FAIL;
        int max = out_n + 32;
        if ((size_t)max > SIZE_MAX / (size_t)bps) return E_FAIL;
        size_t rem = fifo_size();
        if (rem == 0) {
            fifo_.clear();
            fifo_head_ = 0;
        } else if (fifo_head_ >= fifo_.size() / 2) {
            memmove(fifo_.data(), fifo_.data() + fifo_head_, rem);
            fifo_.resize(rem);
            fifo_head_ = 0;
        }
        size_t base = fifo_.size();
        size_t need = (size_t)max * (size_t)bps;
        if (base > SIZE_MAX - need) return E_OUTOFMEMORY;
        if (!fifo_.resize(base + need)) return E_OUTOFMEMORY;
        uint8_t *outp = fifo_.data() + base;
        int got = av.swr_convert(conv_.swr, &outp, max, (const uint8_t **)f->extended_data, f->nb_samples);
        if (got < 0) { fifo_.resize(base); return E_FAIL; }
        if (is_resampler()) {
            resampler_in_frames_ += (uint64_t)f->nb_samples;
            resampler_in_rate_ = f->sample_rate;
            resampler_out_frames_ += (uint64_t)got;
        }
        fifo_.resize(base + (size_t)got * (size_t)bps);
        int64_t pts = f->best_effort_timestamp != AV_NOPTS_VALUE ? f->best_effort_timestamp : f->pts;
        LONGLONG ts = pts != AV_NOPTS_VALUE ? tt_av_to_100ns(pts, TB_100NS) : conv_.next_ts >= 0 ? conv_.next_ts : 0;
        LONGLONG dur = ((LONGLONG)got * 10000000 + conv_.rate / 2) / conv_.rate;
        conv_.next_ts = ts + dur;
        if (rem == 0) fifo_ts_ = ts;
        return S_OK;
    }
    HRESULT flush_swr_to_fifo()
    {
        if (!conv_.swr) return MF_E_TRANSFORM_NEED_MORE_INPUT;
        int bps = av.av_get_bytes_per_sample(conv_.sfmt) * conv_.channels;
        int out_n = av.swr_get_out_samples(conv_.swr, 0);
        if (bps <= 0 || conv_.rate <= 0 || out_n <= 0) return MF_E_TRANSFORM_NEED_MORE_INPUT;
        int max = out_n + 32;
        if ((size_t)max > SIZE_MAX / (size_t)bps) return E_FAIL;
        size_t rem = fifo_size();
        if (rem == 0) {
            fifo_.clear();
            fifo_head_ = 0;
        } else if (fifo_head_ >= fifo_.size() / 2) {
            memmove(fifo_.data(), fifo_.data() + fifo_head_, rem);
            fifo_.resize(rem);
            fifo_head_ = 0;
        }
        size_t base = fifo_.size();
        size_t need = (size_t)max * (size_t)bps;
        if (base > SIZE_MAX - need) return E_OUTOFMEMORY;
        if (!fifo_.resize(base + need)) return E_OUTOFMEMORY;
        uint8_t *outp = fifo_.data() + base;
        int got = av.swr_convert(conv_.swr, &outp, max, nullptr, 0);
        if (is_resampler()) { av.swr_free(&conv_.swr); swr_in_rate_ = 0; swr_in_ch_ = 0; swr_in_fmt_ = -1; swr_in_mask_ = 0; }
        if (got <= 0) {
            if (is_resampler()) { resampler_in_frames_ = 0; resampler_out_frames_ = 0; }
            fifo_.resize(base);
            return MF_E_TRANSFORM_NEED_MORE_INPUT;
        }
        /* Windows Resampler MFT stops upsampling at the last input sample boundary rather than
         * extrapolating fractional frames past EOF. */
        if (is_resampler() && resampler_in_frames_ > 0 && resampler_in_rate_ > 0 && conv_.rate > resampler_in_rate_) {
            uint64_t max_out = ((resampler_in_frames_ - 1) * (uint64_t)conv_.rate) / (uint64_t)resampler_in_rate_ + 1;
            if (resampler_out_frames_ + (uint64_t)got > max_out)
                got = max_out > resampler_out_frames_ ? (int)(max_out - resampler_out_frames_) : 0;
        }
        if (is_resampler()) {
            resampler_in_frames_ = 0;
            resampler_out_frames_ = 0;
        }
        if (got <= 0) { fifo_.resize(base); return MF_E_TRANSFORM_NEED_MORE_INPUT; }
        if (is_resampler()) resampler_flushed_sample_ = true;
        fifo_.resize(base + (size_t)got * (size_t)bps);
        LONGLONG ts = conv_.next_ts >= 0 ? conv_.next_ts : 0;
        LONGLONG dur = ((LONGLONG)got * 10000000 + conv_.rate / 2) / conv_.rate;
        conv_.next_ts = ts + dur;
        if (rem == 0) fifo_ts_ = ts;
        return S_OK;
    }
    void clear_raw_buf_locked()
    {
        raw_buf_.clear();
        raw_ts_ = 0; raw_dur_ = 0;
        raw_has_ts_ = raw_has_dur_ = raw_has_buf_ = false;
    }
    bool feed_mp3_packet_locked()
    {
        if (!raw_has_buf_ || !dec_) return false;
        const BYTE *p = raw_buf_.bytes();
        size_t len = raw_buf_.size();
        bool sent = false;
        if (mp3_pos_ < len) {
            size_t pos = mp3_pos_;
            size_t chunk = len - pos;
            auto mp3_frame_len = [](const BYTE *h, size_t avail) -> size_t {
                tt_mpeg_audio_hdr hdr;
                return (tt_mpeg_audio_parse_hdr(h, avail, &hdr) && hdr.layer == 1 && hdr.frame_bytes >= 4 && hdr.frame_bytes <= avail)
                    ? (size_t)hdr.frame_bytes : 0u;
            };
            while (pos + 4 <= len && mp3_frame_len(p + pos, len - pos) == 0) pos++;
            size_t flen = (pos + 4 <= len) ? mp3_frame_len(p + pos, len - pos) : 0;
            if (flen > 0) chunk = flen;
            else { pos = mp3_pos_; chunk = len - pos; }
            AVPacket *pkt = ensure_pkt();
            if (pkt && av.av_new_packet(pkt, (int)chunk) >= 0) {
                memcpy(pkt->data, p + pos, chunk);
                pkt->pts = (mp3_pos_ == 0 && raw_has_ts_) ? raw_ts_ : AV_NOPTS_VALUE;
                int r = av.avcodec_send_packet(dec_, pkt);
                av.av_packet_unref(pkt);
                if (r != AVERROR(EAGAIN)) {
                    mp3_pos_ = pos + chunk;
                    sent = true;
                }
            }
        }
        if (mp3_pos_ >= len) {
            clear_raw_buf_locked();
            mp3_pos_ = 0;
            if (draining_) av.avcodec_send_packet(dec_, nullptr);
        }
        return sent;
    }
    bool feed_wma_packet_locked()
    {
        if (!raw_has_buf_ || !dec_) return false;
        const BYTE *p = raw_buf_.bytes();
        size_t len = raw_buf_.size();
        bool sent = false;
        AVPacket *pkt = ensure_pkt();
        if (pkt && av.av_new_packet(pkt, (int)len) >= 0) {
            if (len) memcpy(pkt->data, p, len);
            pkt->pts = raw_has_ts_ ? raw_ts_ : AV_NOPTS_VALUE;
            if (raw_has_dur_) pkt->duration = raw_dur_;
            int r = av.avcodec_send_packet(dec_, pkt);
            sent = (r != AVERROR(EAGAIN));
            if (r >= 0 && dec_->codec_id == AV_CODEC_ID_WMAV2) {
                if (wma_pkts_fed_ < 2) ++wma_pkts_fed_;
                /* FFmpeg wmav2 holds the final frame of a bit-reservoir superframe in last_superframe until the next packet;
                 * snapshot the first zero-padded superframe packet so we can emit its complete final frame immediately like Windows. */
                bool bit_reservoir = dec_->extradata && dec_->extradata_size >= 6 && (dec_->extradata[4] & 0x10u);
                if (wma_pkts_fed_ == 1 && bit_reservoir && dec_->block_align >= 4 && dec_->block_align <= 65536 &&
                    len == (size_t)dec_->block_align && (pkt->data[0] & 0x0fu) >= 2 && pkt->data[len - 1] == 0 && pkt->data[len - 2] == 0)
                    wma_first_pkt_.assign(pkt->data, pkt->data + len);
                else
                    wma_first_pkt_.clear();
            }
            av.av_packet_unref(pkt);
        }
        if (sent) {
            clear_raw_buf_locked();
            if (draining_) av.avcodec_send_packet(dec_, nullptr);
        }
        return sent;
    }
    void append_wma_tail_frame()
    {
        std::vector<uint8_t> pkt_bytes;
        pkt_bytes.swap(wma_first_pkt_);
        if (!dec_ || pkt_bytes.size() < 4 || dec_->block_align <= 0 || pkt_bytes.size() != (size_t)dec_->block_align)
            return;
        const AVCodec *codec = av.avcodec_find_decoder(dec_->codec_id);
        if (!codec) return;
        AVCodecContext *tmp = av.avcodec_alloc_context3(codec);
        if (!tmp) return;
        tmp->pkt_timebase = TB_100NS;
        tmp->sample_rate = dec_->sample_rate;
        if (dec_->ch_layout.nb_channels > 0) av.av_channel_layout_default(&tmp->ch_layout, dec_->ch_layout.nb_channels);
        tmp->block_align = dec_->block_align;
        tmp->bit_rate = dec_->bit_rate;
        tmp->bits_per_coded_sample = dec_->bits_per_coded_sample;
        if (dec_->extradata && dec_->extradata_size > 0) {
            tmp->extradata = (uint8_t *)av.av_mallocz((size_t)dec_->extradata_size + AV_INPUT_BUFFER_PADDING_SIZE);
            if (!tmp->extradata) { av.avcodec_free_context(&tmp); return; }
            memcpy(tmp->extradata, dec_->extradata, (size_t)dec_->extradata_size);
            tmp->extradata_size = dec_->extradata_size;
        }
        if (av.avcodec_open2(tmp, codec, nullptr) < 0) { av.avcodec_free_context(&tmp); return; }
        AVPacket *tpkt = av.av_packet_alloc();
        AVFrame *tf = av.av_frame_alloc();
        if (tpkt && tf && av.av_new_packet(tpkt, (int)pkt_bytes.size()) >= 0) {
            memcpy(tpkt->data, pkt_bytes.data(), pkt_bytes.size());
            if (av.avcodec_send_packet(tmp, tpkt) >= 0) {
                av.av_packet_unref(tpkt);
                while (av.avcodec_receive_frame(tmp, tf) == 0) av.av_frame_unref(tf);
                /* Sentinel with next seq, nb_frames=1, bit_offset=0 flushes only the complete final frame held in last_superframe. */
                if (av.av_new_packet(tpkt, (int)pkt_bytes.size()) >= 0) {
                    memset(tpkt->data, 0, pkt_bytes.size());
                    tpkt->data[0] = (uint8_t)(((((pkt_bytes[0] >> 4) + 1u) & 0x0fu) << 4) | 1u);
                    if (av.avcodec_send_packet(tmp, tpkt) >= 0) {
                        av.av_packet_unref(tpkt);
                        while (av.avcodec_receive_frame(tmp, tf) == 0) {
                            if (tf->nb_samples > 0) {
                                tf->pts = AV_NOPTS_VALUE;
                                tf->best_effort_timestamp = AV_NOPTS_VALUE;
                                int bps = av.av_get_bytes_per_sample(conv_.sfmt) * conv_.channels;
                                size_t before_tail = fifo_size();
                                if (convert_audio_to_fifo(tf) >= 0 && bps > 0)
                                    wma_skip_frames_ += (fifo_size() - before_tail) / (size_t)bps;
                            }
                            av.av_frame_unref(tf);
                        }
                    } else {
                        av.av_packet_unref(tpkt);
                    }
                }
            } else {
                av.av_packet_unref(tpkt);
            }
        }
        if (tf) av.av_frame_free(&tf);
        if (tpkt) av.av_packet_free(&tpkt);
        av.avcodec_free_context(&tmp);
    }
    HRESULT next_audio_to_fifo_locked(const StagedRaw *staged)
    {
        if (!info_->decoder) {
            if (!staged) {
                if (draining_ && !swr_flushed_) {
                    swr_flushed_ = true;
                    HRESULT fhr = flush_swr_to_fifo();
                    draining_ = false;
                    return fhr;
                }
                return MF_E_TRANSFORM_NEED_MORE_INPUT;
            }
            if (staged->oom) return E_OUTOFMEMORY;
            AVFrame *f = ensure_frame();
            if (!f) return E_OUTOFMEMORY;
            av.av_frame_unref(f);
            HRESULT hr = wrap_staged(*staged, f) ? convert_audio_to_fifo(f) : E_INVALIDARG;
            if (f->ch_layout.nb_channels) av.av_channel_layout_uninit(&f->ch_layout);
            f->extended_data = nullptr;
            memset(f->data, 0, sizeof f->data);
            av.av_frame_unref(f);
            return hr;
        }
        AVFrame *f = ensure_frame();
        if (!f) return E_OUTOFMEMORY;
        if (!has_pending_) {
            av.av_frame_unref(f);
            int r = av.avcodec_receive_frame(dec_, f);
            while (r == AVERROR(EAGAIN) && raw_has_buf_ && (is_mp3dec() || is_wmadec())) {
                bool fed = is_mp3dec() ? feed_mp3_packet_locked() : feed_wma_packet_locked();
                if (!fed) break;
                r = av.avcodec_receive_frame(dec_, f);
            }
            if (r < 0) {
                if (r == AVERROR_EOF) {
                    av.avcodec_flush_buffers(dec_);
                    draining_ = false;
                    if (is_wmadec()) {
                        wma_first_pkt_.clear();
                        wma_pkts_fed_ = 0;
                        wma_skip_frames_ = 0;
                        conv_.next_ts = -1;
                    }
                }
                return MF_E_TRANSFORM_NEED_MORE_INPUT;
            }
            has_pending_ = true;
        }
        if (!out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        size_t before = fifo_size();
        LONGLONG prev_next_ts = conv_.next_ts;
        int64_t f_pts = f->best_effort_timestamp != AV_NOPTS_VALUE ? f->best_effort_timestamp : f->pts;
        HRESULT hr = convert_audio_to_fifo(f);
        if (hr >= 0 && is_mp3dec() && mp3_first_) {
            mp3_first_ = false;
            UINT32 ba = 4;
            out_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
            if (!ba) ba = 4;
            size_t skip = (size_t)528u * ba;
            if (fifo_size() > before + skip) fifo_head_ += skip;
        }
        if (is_wmadec()) {
            if (hr < 0) {
                wma_first_pkt_.clear();
            } else {
                if (wma_skip_frames_ > 0) {
                    int bps = av.av_get_bytes_per_sample(conv_.sfmt) * conv_.channels;
                    size_t added = fifo_size() - before;
                    size_t added_frames = bps > 0 ? (added / (size_t)bps) : 0;
                    size_t skip_frames = std::min(added_frames, wma_skip_frames_);
                    if (skip_frames > 0) {
                        size_t skip = skip_frames * (size_t)bps;
                        if (before == 0) {
                            fifo_head_ += skip;
                            if (fifo_head_ == fifo_.size()) { fifo_.clear(); fifo_head_ = 0; }
                        } else {
                            size_t tail_keep = added - skip;
                            if (tail_keep) memmove(fifo_.data() + fifo_head_ + before, fifo_.data() + fifo_head_ + before + skip, tail_keep);
                            fifo_.resize(fifo_head_ + before + tail_keep);
                        }
                        wma_skip_frames_ -= skip_frames;
                        LONGLONG base_ts = f_pts != AV_NOPTS_VALUE ? tt_av_to_100ns(f_pts, TB_100NS)
                                         : (prev_next_ts >= 0 ? prev_next_ts : 0);
                        if (before == 0) fifo_ts_ = base_ts;
                        if (conv_.rate > 0) {
                            size_t kept_frames = added_frames - skip_frames;
                            conv_.next_ts = base_ts + ((LONGLONG)kept_frames * 10000000 + conv_.rate / 2) / conv_.rate;
                        }
                    }
                }
                if (!wma_first_pkt_.empty())
                    append_wma_tail_frame();
            }
        }
        av.av_frame_unref(f);
        has_pending_ = false;
        return hr;
    }
    static int sw_pix_bpp(AVPixelFormat pix)
    {
        if (pix == AV_PIX_FMT_BGRA || pix == AV_PIX_FMT_BGR0) return 4;
        if (pix == AV_PIX_FMT_BGR24) return 3;
        if (pix == AV_PIX_FMT_RGB565LE || pix == AV_PIX_FMT_RGB555LE || pix == AV_PIX_FMT_YUYV422 || pix == AV_PIX_FMT_UYVY422) return 2;
        return 0;
    }
    static bool sw_is_422(AVPixelFormat pix) { return pix == AV_PIX_FMT_YUYV422 || pix == AV_PIX_FMT_UYVY422; }
    static uint64_t sw_row_bytes(AVPixelFormat pix, int w)
    {
        if (w <= 0) return 0;
        uint64_t uw = (uint64_t)w;
        if (sw_is_422(pix)) return ((uw + 1ull) / 2ull) * 4ull;
        int bpp = sw_pix_bpp(pix);
        return bpp > 0 ? uw * (uint64_t)bpp : 0;
    }
    static uint64_t sw_pix_bytes(AVPixelFormat pix, int w, int h)
    {
        if (w <= 0 || h <= 0) return 0;
        uint64_t uw = (uint64_t)w, uh = (uint64_t)h, out = 0;
        uint64_t rb = sw_row_bytes(pix, w);
        if (rb > 0) return tt::checked_mul(rb, uh, &out) ? out : 0;
        if (pix == AV_PIX_FMT_NV12) {
            uint64_t y = 0, uv = 0;
            if (!tt::checked_mul(uw, uh, &y) || !tt::checked_mul((uw + 1ull) & ~1ull, (uh + 1ull) / 2ull, &uv) ||
                !tt::checked_add(y, uv, &out)) return 0;
            return out;
        }
        if (pix == AV_PIX_FMT_YUV420P) {
            uint64_t y = 0, u = 0, uv = 0;
            if (!tt::checked_mul(uw, uh, &y) || !tt::checked_mul((uw + 1ull) / 2ull, (uh + 1ull) / 2ull, &u) ||
                !tt::checked_mul(u, 2ull, &uv) || !tt::checked_add(y, uv, &out)) return 0;
            return out;
        }
        return 0;
    }
    static inline uint8_t sw_clamp(int v) { return (uint8_t)(v < 0 ? 0 : v > 255 ? 255 : v); }
    static inline void sw_yuv_to_bgra(uint8_t yv, uint8_t uv, uint8_t vv, uint8_t *dst)
    {
        int c = (int)yv - 16, d = (int)uv - 128, e = (int)vv - 128;
        dst[0] = sw_clamp((298 * c + 516 * d + 128) >> 8);
        dst[1] = sw_clamp((298 * c - 100 * d - 208 * e + 128) >> 8);
        dst[2] = sw_clamp((298 * c + 409 * e + 128) >> 8);
        dst[3] = 255;
    }
    static inline void sw_bgra_to_yuv(const uint8_t *p, uint8_t *yv, uint8_t *uv, uint8_t *vv)
    {
        int b = p[0], g = p[1], r = p[2];
        *yv = sw_clamp(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
        *uv = sw_clamp(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
        *vv = sw_clamp(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
    }
    /* Software VideoProcessorMFT fallback on host-staged buffer (runs under lock_, zero guest calls / CallRefs). */
    HRESULT vp_sw_convert_staged(IMFSample_ **out, const StagedRaw &st, bool flip)
    {
        if (st.oom) return E_OUTOFMEMORY;
        if (!st.valid) return E_INVALIDARG;
        IMFMediaType_ *host_in = (is_videoproc() && geometry_) ? geometry_ : in_;
        if (!host_in) return E_INVALIDARG;
        GUID isub{}, k_sub = MF_MT_SUBTYPE, k_fs = MF_MT_FRAME_SIZE; ULONGLONG ifs = 0;
        if (host_in->GetGUID(k_sub, &isub) < 0 || host_in->GetUINT64(k_fs, &ifs) < 0) return E_INVALIDARG;
        int iw = (int)(UINT32)(ifs >> 32), ih = (int)(UINT32)ifs;
        int ow = conv_.w, oh = conv_.h;
        if (iw <= 0 || ih <= 0 || ow <= 0 || oh <= 0 ||
            iw >= INT32_MAX || ih >= INT32_MAX || ow >= INT32_MAX || oh >= INT32_MAX)
            return E_INVALIDARG;
        bool in_swap = false;
        AVPixelFormat in_pix = tt_av_pixel_format(isub, &in_swap);
        AVPixelFormat out_pix = conv_.pix;
        uint64_t in_need = sw_pix_bytes(in_pix, iw, ih);
        uint64_t out_need = sw_pix_bytes(out_pix, ow, oh);
        if (!in_need || !out_need || in_need > SIZE_MAX || out_need > UINT32_MAX || out_need > SIZE_MAX ||
            sw_row_bytes(in_pix, iw) > INT32_MAX || sw_row_bytes(out_pix, ow) > INT32_MAX) return E_NOTIMPL;

        int in_bpp = sw_pix_bpp(in_pix), out_bpp = sw_pix_bpp(out_pix);
        const BYTE *sp = st.buf.bytes();
        LONG spitch = 0, s_uvpitch = 0;
        if (st.is_2d) {
            spitch = st.pitch;
            s_uvpitch = st.uv_pitch;
        } else {
            DWORD avail = st.len;
            UINT32 stride = 0;
            GUID k_stride = MF_MT_DEFAULT_STRIDE;
            bool has_s = host_in->GetUINT32(k_stride, &stride) >= 0 && stride != 0;
            int32_t stride_s = (int32_t)stride;
            uint64_t abs_s = (has_s && stride_s != INT32_MIN)
                ? (uint64_t)(stride_s < 0 ? -(int64_t)stride_s : (int64_t)stride_s) : 0;
            if (in_bpp > 0) {
                uint64_t min_row = sw_row_bytes(in_pix, iw);
                uint64_t use_row = (abs_s > min_row && abs_s <= (uint64_t)INT32_MAX) ? abs_s : min_row;
                uint64_t need_bytes = 0;
                if (__builtin_mul_overflow(use_row, (uint64_t)ih, &need_bytes) ||
                    (uint64_t)avail < need_bytes || need_bytes > (uint64_t)PTRDIFF_MAX)
                    return E_INVALIDARG;
                LONG row = (LONG)use_row;
                bool flip_in = (has_s && stride_s < 0) || (!has_s && is_rgb_subtype(isub));
                if (flip_in) { sp += (ptrdiff_t)row * (ih - 1); spitch = -row; }
                else spitch = row;
            } else {
                uint64_t min_y = (uint64_t)iw;
                uint64_t use_y = (abs_s > min_y && abs_s <= (uint64_t)INT32_MAX) ? abs_s : min_y;
                uint64_t use_uv = (in_pix == AV_PIX_FMT_NV12) ? ((use_y > min_y) ? use_y : (((size_t)iw + 1u) & ~(size_t)1u))
                                                              : ((use_y > min_y) ? (use_y / 2u) : (((size_t)iw + 1u) / 2u));
                uint64_t y_bytes = 0, uv_bytes = 0, need_bytes = 0;
                uint64_t ch = (uint64_t)((ih + 1) / 2);
                bool ok_span = !__builtin_mul_overflow(use_y, (uint64_t)ih, &y_bytes) &&
                               !__builtin_mul_overflow(use_uv, (in_pix == AV_PIX_FMT_NV12 ? ch : ch * 2ull), &uv_bytes) &&
                               !__builtin_add_overflow(y_bytes, uv_bytes, &need_bytes);
                if (!ok_span || (uint64_t)avail < need_bytes || need_bytes > (uint64_t)PTRDIFF_MAX)
                    return E_INVALIDARG;
                spitch = (LONG)use_y;
                s_uvpitch = (LONG)use_uv;
            }
        }

        int sx = 0, sy = 0, sw = iw, sh = ih;
        if (conv_.src_w > 0 && conv_.src_h > 0 && conv_.src_x >= 0 && conv_.src_y >= 0 &&
            conv_.src_x + conv_.src_w <= iw && conv_.src_y + conv_.src_h <= ih) {
            sx = conv_.src_x; sy = conv_.src_y; sw = conv_.src_w; sh = conv_.src_h;
        }
        int dx = 0, dy = 0, dw = ow, dh = oh;
        if (conv_.dst_w > 0 && conv_.dst_h > 0 && conv_.dst_x >= 0 && conv_.dst_y >= 0 &&
            conv_.dst_x + conv_.dst_w <= ow && conv_.dst_y + conv_.dst_h <= oh) {
            dx = conv_.dst_x; dy = conv_.dst_y; dw = conv_.dst_w; dh = conv_.dst_h;
        }
        if (sw_is_422(in_pix)) {
            sx &= ~1; sw &= ~1;
            if (sw <= 0 || sx + sw > iw) { sx = 0; sw = iw & ~1; }
            if (sw <= 0) return E_INVALIDARG;
        }
        if (sw_is_422(out_pix)) {
            dx &= ~1; dw &= ~1;
            if (dw <= 0 || dx + dw > ow) { dx = 0; dw = ow & ~1; }
            if (dw <= 0) return E_INVALIDARG;
        }

        HRESULT hr = S_OK;
        IMFSample_ *ns = nullptr; IMFMediaBuffer_ *ob = nullptr;
        BYTE *dp = nullptr;
        if ((hr = tt_mf_create_sample(&ns)) < 0) return hr;
        if ((hr = tt_mf_create_memory_buffer((DWORD)out_need, &ob)) < 0) { ns->Release(); return hr; }
        if (ob->Lock(&dp, nullptr, nullptr) < 0 || !dp) { ob->Release(); ns->Release(); return E_FAIL; }

        bool same_copy = (in_pix == out_pix && in_swap == conv_.swap_uv && iw == ow && ih == oh &&
                          !flip && conv_.src_w == 0 && conv_.dst_w == 0);
        if (same_copy) {
            if (in_bpp > 0) {
                size_t rb = (size_t)sw_row_bytes(in_pix, iw);
                for (int y = 0; y < ih; ++y) memcpy(dp + (size_t)y * rb, sp + (ptrdiff_t)y * spitch, rb);
            } else if (in_pix == AV_PIX_FMT_NV12) {
                int ch = (int)(((size_t)ih + 1u) / 2u);
                size_t uv_rb = ((size_t)iw + 1u) & ~(size_t)1u;
                for (int y = 0; y < ih; ++y) memcpy(dp + (size_t)y * (size_t)iw, sp + (ptrdiff_t)y * spitch, (size_t)iw);
                BYTE *duv = dp + (size_t)iw * (size_t)ih;
                const BYTE *suv = sp + (ptrdiff_t)ih * spitch;
                for (int y = 0; y < ch; ++y) memcpy(duv + (size_t)y * uv_rb, suv + (ptrdiff_t)y * s_uvpitch, uv_rb);
            } else if (in_pix == AV_PIX_FMT_YUV420P) {
                int cw = (int)(((size_t)iw + 1u) / 2u), ch = (int)(((size_t)ih + 1u) / 2u);
                for (int y = 0; y < ih; ++y) memcpy(dp + (size_t)y * (size_t)iw, sp + (ptrdiff_t)y * spitch, (size_t)iw);
                BYTE *d1 = dp + (size_t)iw * (size_t)ih, *d2 = d1 + (size_t)cw * (size_t)ch;
                const BYTE *s1 = sp + (ptrdiff_t)ih * spitch, *s2 = s1 + (ptrdiff_t)ch * s_uvpitch;
                for (int y = 0; y < ch; ++y) {
                    memcpy(d1 + (size_t)y * (size_t)cw, s1 + (ptrdiff_t)y * s_uvpitch, (size_t)cw);
                    memcpy(d2 + (size_t)y * (size_t)cw, s2 + (ptrdiff_t)y * s_uvpitch, (size_t)cw);
                }
            }
        } else {
            size_t sw_px = 0, sw_b = 0, dw_px = 0, dw_b = 0;
            if (!tt::checked_mul((size_t)sw, (size_t)sh, &sw_px) || !tt::checked_mul(sw_px, 4u, &sw_b) ||
                !tt::checked_mul((size_t)dw, (size_t)dh, &dw_px) || !tt::checked_mul(dw_px, 4u, &dw_b)) {
                ob->Unlock(); ob->Release(); ns->Release(); return E_OUTOFMEMORY;
            }
            std::unique_ptr<uint8_t, decltype(&free)> in_bgra((uint8_t *)calloc((size_t)sw * (size_t)sh, 4u), &free);
            if (!in_bgra) { ob->Unlock(); ob->Release(); ns->Release(); return E_OUTOFMEMORY; }
            const BYTE *sp1 = nullptr, *sp2 = nullptr;
            if (in_pix == AV_PIX_FMT_NV12) {
                sp1 = sp + (ptrdiff_t)ih * spitch;
            } else if (in_pix == AV_PIX_FMT_YUV420P) {
                const BYTE *p1 = sp + (ptrdiff_t)ih * spitch;
                const BYTE *p2 = p1 + (ptrdiff_t)((ih + 1) / 2) * s_uvpitch;
                sp1 = in_swap ? p2 : p1;
                sp2 = in_swap ? p1 : p2;
            }
            for (int y = 0; y < sh; ++y) {
                int iy = sy + y;
                const BYTE *sr = sp + (ptrdiff_t)iy * spitch;
                uint8_t *dr = in_bgra.get() + (size_t)y * (size_t)sw * 4u;
                for (int x = 0; x < sw; ++x) {
                    int ix = sx + x;
                    uint8_t *q = dr + (size_t)x * 4u;
                    if (in_pix == AV_PIX_FMT_BGRA || in_pix == AV_PIX_FMT_BGR0) {
                        const BYTE *s = sr + (size_t)ix * 4u;
                        q[0] = s[0]; q[1] = s[1]; q[2] = s[2]; q[3] = (in_pix == AV_PIX_FMT_BGRA) ? s[3] : 255;
                    } else if (in_pix == AV_PIX_FMT_BGR24) {
                        const BYTE *s = sr + (size_t)ix * 3u;
                        q[0] = s[0]; q[1] = s[1]; q[2] = s[2]; q[3] = 255;
                    } else if (in_pix == AV_PIX_FMT_RGB565LE) {
                        uint16_t v = (uint16_t)sr[ix * 2] | ((uint16_t)sr[ix * 2 + 1] << 8);
                        q[2] = (uint8_t)(((v >> 11) & 31) * 255 / 31);
                        q[1] = (uint8_t)(((v >> 5) & 63) * 255 / 63);
                        q[0] = (uint8_t)((v & 31) * 255 / 31); q[3] = 255;
                    } else if (in_pix == AV_PIX_FMT_RGB555LE) {
                        uint16_t v = (uint16_t)sr[ix * 2] | ((uint16_t)sr[ix * 2 + 1] << 8);
                        q[2] = (uint8_t)(((v >> 10) & 31) * 255 / 31);
                        q[1] = (uint8_t)(((v >> 5) & 31) * 255 / 31);
                        q[0] = (uint8_t)((v & 31) * 255 / 31); q[3] = 255;
                    } else if (sw_is_422(in_pix)) {
                        const BYTE *pair = sr + (size_t)(ix & ~1) * 2u;
                        uint8_t yv, uv, vv;
                        if (in_pix == AV_PIX_FMT_YUYV422) {
                            yv = (ix & 1) ? pair[2] : pair[0]; uv = pair[1]; vv = pair[3];
                        } else {
                            uv = pair[0]; yv = (ix & 1) ? pair[3] : pair[1]; vv = pair[2];
                        }
                        sw_yuv_to_bgra(yv, uv, vv, q);
                    } else if (in_pix == AV_PIX_FMT_NV12) {
                        const BYTE *uvr = sp1 + (ptrdiff_t)(iy / 2) * s_uvpitch;
                        int cx = ix & ~1;
                        sw_yuv_to_bgra(sr[ix], uvr[cx], uvr[cx + 1], q);
                    } else if (in_pix == AV_PIX_FMT_YUV420P) {
                        const BYTE *ur = sp1 + (ptrdiff_t)(iy / 2) * s_uvpitch;
                        const BYTE *vr = sp2 + (ptrdiff_t)(iy / 2) * s_uvpitch;
                        sw_yuv_to_bgra(sr[ix], ur[ix / 2], vr[ix / 2], q);
                    }
                }
            }
            std::unique_ptr<uint8_t, decltype(&free)> scaled(nullptr, &free);
            const uint8_t *src_px = in_bgra.get();
            if (sw != dw || sh != dh) {
                scaled.reset((uint8_t *)malloc((size_t)dw * (size_t)dh * 4u));
                if (!scaled) { ob->Unlock(); ob->Release(); ns->Release(); return E_OUTOFMEMORY; }
                for (int y = 0; y < dh; ++y) {
                    int fy = (int)(((int64_t)y * sh) / dh);
                    const uint8_t *srow = in_bgra.get() + (size_t)fy * (size_t)sw * 4u;
                    uint8_t *drow = scaled.get() + (size_t)y * (size_t)dw * 4u;
                    for (int x = 0; x < dw; ++x) {
                        int fx = (int)(((int64_t)x * sw) / dw);
                        memcpy(drow + (size_t)x * 4u, srow + (size_t)fx * 4u, 4);
                    }
                }
                src_px = scaled.get();
            }
            if (dx != 0 || dy != 0 || dw != ow || dh != oh) memset(dp, 0, (size_t)out_need);
            if (out_bpp > 0) {
                size_t rb = (size_t)sw_row_bytes(out_pix, ow);
                for (int y = 0; y < dh; ++y) {
                    int oy = flip ? (oh - 1 - (dy + y)) : (dy + y);
                    BYTE *dr = dp + (size_t)oy * rb;
                    const uint8_t *sr = src_px + (size_t)y * (size_t)dw * 4u;
                    if (sw_is_422(out_pix)) {
                        for (int x = 0; x + 1 < dw && (size_t)(dx + x + 2) * 2u <= rb; x += 2) {
                            uint8_t y0, u0, v0, y1, u1, v1;
                            sw_bgra_to_yuv(sr + (size_t)x * 4u, &y0, &u0, &v0);
                            sw_bgra_to_yuv(sr + (size_t)(x + 1) * 4u, &y1, &u1, &v1);
                            uint8_t um = (uint8_t)(((int)u0 + (int)u1) >> 1);
                            uint8_t vm = (uint8_t)(((int)v0 + (int)v1) >> 1);
                            BYTE *q = dr + (size_t)(dx + x) * 2u;
                            if (out_pix == AV_PIX_FMT_YUYV422) { q[0] = y0; q[1] = um; q[2] = y1; q[3] = vm; }
                            else { q[0] = um; q[1] = y0; q[2] = vm; q[3] = y1; }
                        }
                    } else {
                        for (int x = 0; x < dw; ++x) {
                            const uint8_t *s = sr + (size_t)x * 4u;
                            int ox = dx + x;
                            if (out_pix == AV_PIX_FMT_BGRA || out_pix == AV_PIX_FMT_BGR0) {
                                BYTE *q = dr + (size_t)ox * 4u;
                                q[0] = s[0]; q[1] = s[1]; q[2] = s[2]; q[3] = (out_pix == AV_PIX_FMT_BGRA) ? s[3] : 255;
                            } else if (out_pix == AV_PIX_FMT_BGR24) {
                                BYTE *q = dr + (size_t)ox * 3u;
                                q[0] = s[0]; q[1] = s[1]; q[2] = s[2];
                            } else if (out_pix == AV_PIX_FMT_RGB565LE) {
                                uint16_t v = (uint16_t)(((s[2] >> 3) << 11) | ((s[1] >> 2) << 5) | (s[0] >> 3));
                                dr[ox * 2] = (BYTE)(v & 0xFF); dr[ox * 2 + 1] = (BYTE)(v >> 8);
                            } else if (out_pix == AV_PIX_FMT_RGB555LE) {
                                uint16_t v = (uint16_t)(((s[2] >> 3) << 10) | ((s[1] >> 3) << 5) | (s[0] >> 3));
                                dr[ox * 2] = (BYTE)(v & 0xFF); dr[ox * 2 + 1] = (BYTE)(v >> 8);
                            }
                        }
                    }
                }
            } else if (out_pix == AV_PIX_FMT_NV12 || out_pix == AV_PIX_FMT_YUV420P) {
                int cw = (int)(((size_t)ow + 1u) / 2u), ch = (int)(((size_t)oh + 1u) / 2u);
                size_t uv_rb = ((size_t)ow + 1u) & ~(size_t)1u;
                BYTE *duv = dp + (size_t)ow * (size_t)oh;
                BYTE *du = conv_.swap_uv ? (duv + (size_t)cw * (size_t)ch) : duv;
                BYTE *dv = conv_.swap_uv ? duv : (duv + (size_t)cw * (size_t)ch);
                for (int y = 0; y < dh; ++y) {
                    const uint8_t *sr = src_px + (size_t)y * (size_t)dw * 4u;
                    BYTE *yr = dp + (size_t)(dy + y) * (size_t)ow;
                    for (int x = 0; x < dw; ++x) {
                        uint8_t yv, uv, vv;
                        sw_bgra_to_yuv(sr + (size_t)x * 4u, &yv, &uv, &vv);
                        yr[dx + x] = yv;
                    }
                }
                for (int y = 0; y < dh; y += 2) {
                    int y2 = (y + 1 < dh) ? (y + 1) : y;
                    const uint8_t *r0 = src_px + (size_t)y * (size_t)dw * 4u;
                    const uint8_t *r1 = src_px + (size_t)y2 * (size_t)dw * 4u;
                    int cy = (dy + y) / 2;
                    for (int x = 0; x < dw; x += 2) {
                        int x2 = (x + 1 < dw) ? (x + 1) : x;
                        uint8_t y0, u0, v0, y1, u1, v1, y2v, u2, v2, y3, u3, v3;
                        sw_bgra_to_yuv(r0 + (size_t)x * 4u, &y0, &u0, &v0);
                        sw_bgra_to_yuv(r0 + (size_t)x2 * 4u, &y1, &u1, &v1);
                        sw_bgra_to_yuv(r1 + (size_t)x * 4u, &y2v, &u2, &v2);
                        sw_bgra_to_yuv(r1 + (size_t)x2 * 4u, &y3, &u3, &v3);
                        uint8_t ua = (uint8_t)(((int)u0 + (int)u1 + (int)u2 + (int)u3 + 2) >> 2);
                        uint8_t va = (uint8_t)(((int)v0 + (int)v1 + (int)v2 + (int)v3 + 2) >> 2);
                        int cx = (dx + x) / 2;
                        if (out_pix == AV_PIX_FMT_NV12) {
                            duv[(size_t)cy * uv_rb + (size_t)cx * 2u] = ua;
                            duv[(size_t)cy * uv_rb + (size_t)cx * 2u + 1u] = va;
                        } else {
                            du[(size_t)cy * (size_t)cw + (size_t)cx] = ua;
                            dv[(size_t)cy * (size_t)cw + (size_t)cx] = va;
                        }
                    }
                }
            }
        }
        ob->Unlock();
        ob->SetCurrentLength((DWORD)out_need);
        ns->AddBuffer(ob);
        ob->Release();
        ns->SetSampleTime(st.ts);
        if (st.has_dur) ns->SetSampleDuration(st.dur);
        ns->SetUINT32(MFSampleExtension_CleanPoint, 1);
        *out = ns;
        return S_OK;
    }
    /* Convert a host-staged uncompressed video sample or next decoded frame under lock_ (zero guest calls / CallRefs). */
    HRESULT next_locked(IMFSample_ **out, const StagedRaw *staged, IMFMediaType_ **drop_out,
                        bool override_flip = false, bool flip_val = false)
    {
        *out = nullptr;
        if (drop_out) *drop_out = nullptr;
        const bool flip = override_flip ? flip_val : conv_.flip_out;
        if (!info_->decoder) {
            if (!staged) { draining_ = false; return MF_E_TRANSFORM_NEED_MORE_INPUT; }
            if (staged->oom) { draining_ = false; return E_OUTOFMEMORY; }
            if (is_videoproc() && !tt_av_load() && in_ && out_ && conv_.w > 0 && conv_.h > 0) {
                HRESULT hr = vp_sw_convert_staged(out, *staged, flip);
                draining_ = false;
                return hr;
            }
            AVFrame *f = ensure_frame();
            if (!f) { draining_ = false; return E_OUTOFMEMORY; }
            av.av_frame_unref(f);
            HRESULT hr = wrap_staged(*staged, f) ? tt_av_convert(conv_, f, TB_100NS, AVRational{ 0, 1 }, out, flip) : E_INVALIDARG;
            if (hr >= 0 && *out && custom_out_ != CY_NONE)
                hr = custom_yuv_pack_sample(custom_out_, conv_.w, conv_.h, *out, out);
            if (hr >= 0 && *out && staged->has_dur) (*out)->SetSampleDuration(staged->dur);
            if (hr < 0 && *out) { (*out)->Release(); *out = nullptr; }
            if (f->ch_layout.nb_channels) av.av_channel_layout_uninit(&f->ch_layout);
            f->extended_data = nullptr;
            memset(f->data, 0, sizeof f->data);
            av.av_frame_unref(f);
            draining_ = false;
            return hr;
        }
        AVFrame *f = ensure_frame();
        if (!f) return E_OUTOFMEMORY;
        if (is_h264dec() && h264_out_change_pending_) {
            h264_out_change_pending_ = false;
            return MF_E_TRANSFORM_STREAM_CHANGE;
        }
        if (!has_pending_) {
            av.av_frame_unref(f);
            int r = av.avcodec_receive_frame(dec_, f);
            if (r < 0) {
                if (r == AVERROR_EOF) { av.avcodec_flush_buffers(dec_); draining_ = false; video_next_ts_ = 0; }   /* drained: ready for a new stream */
                return MF_E_TRANSFORM_NEED_MORE_INPUT;
            }
            if (f->hw_frames_ctx && !tt_av_hw_download_frame(f, ensure_hw_tmp())) {
                av.av_frame_unref(f);
                return E_FAIL;
            }
            has_pending_ = true;
        }
        if (info_->video) {   /* the stream's size differs from what the input/output type said */
            if (is_h264dec()) {
                int aw = (f->width + 15) & ~15;
                int ah = (f->height + 15) & ~15;
                ULONGLONG fs = 0; geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs);
                bool size_changed = !h264_decoded_ || (int)(fs >> 32) != aw || (int)(UINT)fs != ah;
                h264_vis_w_ = f->width;
                h264_vis_h_ = f->height;
                h264_aligned_w_ = aw;
                h264_aligned_h_ = ah;
                if (size_changed) {
                    h264_decoded_ = true;
                    geometry_->SetUINT64(MF_MT_FRAME_SIZE, (ULONGLONG)aw << 32 | (UINT)ah);
                    if (f->sample_aspect_ratio.num)
                        geometry_->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, (ULONGLONG)f->sample_aspect_ratio.num << 32 | (UINT)f->sample_aspect_ratio.den);
                    if (out_) {
                        IMFMediaType_ *req = nullptr;
                        if (tt_mf_create_media_type(&req) >= 0 && req) {
                            out_->CopyAllItems(req);
                            req->DeleteItem(MF_MT_FRAME_SIZE);
                            req->DeleteItem(MF_MT_DEFAULT_STRIDE);
                            req->DeleteItem(MF_MT_SAMPLE_SIZE);
                            TtAvOut o; IMFMediaType_ *full = nullptr;
                            if (tt_av_output_type(req, geometry_, &o, &full) >= 0 && full) {
                                o.dst_x = 0; o.dst_y = 0; o.dst_w = f->width; o.dst_h = f->height;
                                conv_.set_format(o);
                                full->Release();
                            }
                            req->Release();
                        }
                    }
                    return MF_E_TRANSFORM_STREAM_CHANGE;
                }
                if (conv_.w != aw || conv_.h != ah || conv_.dst_w != f->width || conv_.dst_h != f->height) {
                    conv_.dst_x = 0; conv_.dst_y = 0; conv_.dst_w = f->width; conv_.dst_h = f->height;
                }
            } else {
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
                            IMFMediaType_ *old_out = out_;
                            IMFMediaType_ *req = nullptr;
                            if (tt_mf_create_media_type(&req) >= 0 && req) {
                                old_out->CopyAllItems(req);
                                req->DeleteItem(MF_MT_FRAME_SIZE);
                                req->DeleteItem(MF_MT_DEFAULT_STRIDE);
                                req->DeleteItem(MF_MT_SAMPLE_SIZE);
                                TtAvOut o; IMFMediaType_ *full = nullptr;
                                if (tt_av_output_type(req, geometry_, &o, &full) >= 0 && full) {
                                    out_ = full;
                                    conv_.set_format(o);
                                } else {
                                    out_ = nullptr;
                                }
                                req->Release();
                            } else {
                                out_ = nullptr;
                            }
                            if (drop_out) *drop_out = old_out;
                            else old_out->Release();
                        }
                        return MF_E_TRANSFORM_STREAM_CHANGE;
                    }
                }
            }
        }
        if (!out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        if (is_wmvdec()) {
            if (!wmv_last_frame_) wmv_last_frame_ = av.av_frame_alloc();
            if (wmv_last_frame_) {
                av.av_frame_unref(wmv_last_frame_);
                av.av_frame_ref(wmv_last_frame_, f);
            }
        }
        ULONGLONG fr = 0;
        AVRational fps = { 0, 1 };
        if (is_h264dec()) {
            if (geometry_->GetUINT64(MF_MT_FRAME_RATE, &fr) >= 0 && (int)(fr >> 32) > 0 && (int)(UINT)fr > 0)
                fps = AVRational{ (int)(fr >> 32), (int)(UINT)fr };
            else fps = AVRational{ 30000, 1001 };
        } else if (!is_wmvdec()) {
            if (geometry_->GetUINT64(MF_MT_FRAME_RATE, &fr) >= 0 && (int)(fr >> 32) > 0 && (int)(UINT)fr > 0)
                fps = AVRational{ (int)(fr >> 32), (int)(UINT)fr };
        }
        int64_t raw_pts = f->best_effort_timestamp != AV_NOPTS_VALUE ? f->best_effort_timestamp : f->pts;
        int64_t raw_dur = f->duration;
        HRESULT hr = tt_av_convert(conv_, f, TB_100NS, fps, out, flip);
        if (hr >= 0 && *out && custom_out_ != CY_NONE)
            hr = custom_yuv_pack_sample(custom_out_, conv_.w, conv_.h, *out, out);
        if (hr >= 0 && *out) {
            if (is_h264dec()) {
                LONGLONG frame_dur = (LONGLONG)((10000000ULL * (uint64_t)fps.den + (uint64_t)fps.num / 2) / (uint64_t)fps.num);
                LONGLONG out_ts = raw_pts != AV_NOPTS_VALUE ? tt_av_to_100ns(raw_pts, TB_100NS) : video_next_ts_;
                if (raw_pts == AV_NOPTS_VALUE) video_next_ts_ += frame_dur;
                (*out)->SetSampleTime(out_ts);
                (*out)->SetSampleDuration(raw_dur > 0 ? tt_av_to_100ns(raw_dur, TB_100NS) : frame_dur);
                h264_has_output_frame_ = true;
            } else if (is_wmvdec()) {
                (*out)->SetSampleTime(raw_pts != AV_NOPTS_VALUE ? tt_av_to_100ns(raw_pts, TB_100NS) : 0);
                (*out)->SetSampleDuration(raw_dur > 0 ? tt_av_to_100ns(raw_dur, TB_100NS) : 0);
            }
        }
        if (hr < 0 && *out) { (*out)->Release(); *out = nullptr; }
        av.av_frame_unref(f);
        has_pending_ = false;
        return hr;
    }

public:
    explicit Transform(const MftInfo *info) : info_(info)
    {
        tt_mf_create_attributes(&attrs_);
        if (attrs_) {
            static constexpr GUID MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_ = { 0x53476a11, 0x3f13, 0x49fb, { 0xac, 0x42, 0xee, 0x27, 0x33, 0xc9, 0x67, 0x41 } };
            static constexpr GUID MF_SA_D3D_AWARE_ = { 0xeaa35c29, 0x775e, 0x488e, { 0x9b, 0x61, 0xb3, 0x28, 0x3e, 0x49, 0x58, 0x3b } };
            static constexpr GUID MF_SA_D3D11_AWARE_ = { 0x206b4fc8, 0xfcf9, 0x4c51, { 0xaf, 0xe3, 0x97, 0x64, 0x36, 0x9e, 0x33, 0xa0 } };
            static constexpr GUID MFT_DECODER_EXPOSE_OUTPUT_TYPES_IN_NATIVE_ORDER_ = { 0xef80833f, 0xf8fa, 0x44d9, { 0x80, 0xd8, 0x41, 0xed, 0x62, 0x32, 0x67, 0x0c } };
            static constexpr GUID CODECAPI_AVDecVideoAcceleration_H264_ = { 0xf7db8a2f, 0x4f48, 0x4ee8, { 0xae, 0x31, 0x8b, 0x6e, 0xbe, 0x55, 0x8a, 0xe2 } };
            static constexpr GUID MFT_SUPPORT_3DVIDEO_ = { 0x093f81b1, 0x4f2e, 0x4631, { 0x81, 0x68, 0x79, 0x34, 0x03, 0x2a, 0x01, 0xd3 } };
            attrs_->SetGUID(MFT_TRANSFORM_CLSID_Attribute, *info->clsid);
            if (tt_guid_eq(*info->clsid, CLSID_VideoProcessorMFT)) {
                attrs_->SetUINT32(MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_, 1);
                attrs_->SetUINT32(MF_SA_D3D11_AWARE_, 1);
                attrs_->SetUINT32(MFT_SUPPORT_3DVIDEO_, 1);
                tt_mf_create_attributes(&out_stream_attrs_);
            } else if (tt_guid_eq(*info->clsid, CLSID_MSH264DecoderMFT)) {
                attrs_->SetUINT32(MF_LOW_LATENCY, 0);
                attrs_->SetUINT32(MF_SA_D3D_AWARE_, 1);
                attrs_->SetUINT32(MF_SA_D3D11_AWARE_, 1);
                attrs_->SetUINT32(MFT_DECODER_EXPOSE_OUTPUT_TYPES_IN_NATIVE_ORDER_, 0);
                attrs_->SetUINT32(CODECAPI_AVDecVideoAcceleration_H264_, 1);
                tt_mf_create_attributes(&out_stream_attrs_);
            } else if (tt_guid_eq(*info->clsid, CLSID_CWMVDecMediaObject)) {
                attrs_->SetUINT32(MF_LOW_LATENCY, 0);
                attrs_->SetUINT32(MF_SA_D3D_AWARE_, 1);
                attrs_->SetUINT32(MF_SA_D3D11_AWARE_, 1);
                attrs_->SetUINT32(MFT_DECODER_EXPOSE_OUTPUT_TYPES_IN_NATIVE_ORDER_, 0);
                tt_mf_create_attributes(&out_stream_attrs_);
            } else if (info->video && info->decoder) {
                attrs_->SetUINT32(MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_, 1);
                attrs_->SetUINT32(MF_SA_D3D11_AWARE_, 1);
                tt_mf_create_attributes(&out_stream_attrs_);
            } else if (tt_guid_eq(*info->clsid, CLSID_MSAACDecMFT)) {
                attrs_->SetUINT32(MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_, 0);
            }
        }
    }
    void set_outer(tt::IUnknown *outer) { outer_ = outer; }
    tt::IUnknown *outer() const { return outer_; }
    tt::IUnknown *controlling_unknown() { return outer_ ? outer_ : static_cast<IMFTransform_ *>(this); }
    tt::IUnknown *inner_unknown() { return &inner_; }
    ULONG __attribute__((always_inline)) inner_addref() { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG __attribute__((always_inline)) inner_release()
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
    {
        if (tt::IUnknown *o = outer_) return tt_com_outer_qi(o, tt_refiid_ptr(iid), out);
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        return inner_qi(g, out);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override
    {
        if (tt::IUnknown *o = outer_; __builtin_expect(o != nullptr, 0))
            return (ULONG)TT_COLD_CALL(tt::com_agg_cold<>::addref, o, 0);
        return inner_addref();
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        tt::IUnknown *o = outer_;
        if (__builtin_expect(o == nullptr, 1)) {
            LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
            if (__builtin_expect(r != 0, 1)) return (ULONG)r;
        }
        return (ULONG)TT_COLD_CALL(release_cold, this, o);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *t = static_cast<Transform *>(p);
        if (!t || tt_unwind_ending) return;
        if (t->raw_ || t->d3d_mgr_ || t->in_box_ || t->out_ || t->out_ref_ ||
            t->geometry_ || t->out_stream_attrs_ || t->attrs_ || t->vp_ext_ || t->tex_pool_) {
            tt::UnwindUndo retry(t, destroy);
            if (IMFSample_ *r = t->raw_) { t->raw_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); guest_rel_unk(r); }
            if (auto *m = t->d3d_mgr_) { t->d3d_mgr_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); m->release(); }
            if (auto *b = t->in_box_) { t->in_box_ = nullptr; t->in_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->release(); }
            if (IMFMediaType_ *o = t->out_) { t->out_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); o->Release(); }
            if (IMFMediaType_ *r = t->out_ref_) { t->out_ref_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); r->Release(); }
            if (IMFMediaType_ *g = t->geometry_) { t->geometry_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); g->Release(); }
            if (IMFAttributes_ *sa = t->out_stream_attrs_) { t->out_stream_attrs_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); sa->Release(); }
            if (IMFAttributes_ *a = t->attrs_) { t->attrs_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); a->Release(); }
            if (auto *vp = t->vp_ext_) { t->vp_ext_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_mf_ifaces::delete_videoproc_ext_state(vp); }
            if (auto *tp = t->tex_pool_) { t->tex_pool_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_mf_texture_pool_release(tp); }
            retry.end();
        }
        delete t;
    }
    ~Transform()
    {
        if (dec_) av.avcodec_free_context(&dec_);
        if (wmv_last_frame_) av.av_frame_free(&wmv_last_frame_);
        if (hw_tmp_) av.av_frame_free(&hw_tmp_);
        if (frame_) av.av_frame_free(&frame_);
        if (pkt_) av.av_packet_free(&pkt_);
        delete_dmo();
    }
    tt_mf_ifaces::VideoProcExtState *vp_ext_ = nullptr;
    class DmoTearOff;
    class PropBagTearOff;
    class PropStoreTearOff;
    class ResizerPropsTearOff;
    DmoTearOff *dmo_ = nullptr;
    PropBagTearOff *propbag_ = nullptr;
    PropStoreTearOff *propstore_ = nullptr;
    ResizerPropsTearOff *resizer_props_ = nullptr;
    void delete_dmo();
    HRESULT WINAPI TT_NOSP [[gnu::noinline]] inner_qi(const GUID &iid, void **out);
    HRESULT WINAPI [[gnu::noinline]] inner_qi_body(const GUID &iid, void **out);
    HRESULT WINAPI GetStreamLimits(DWORD *in_min, DWORD *in_max, DWORD *out_min, DWORD *out_max) override
    {
        if (!in_min || !in_max || !out_min || !out_max ||
            !tt_mem_writable(in_min, sizeof(*in_min)) || !tt_mem_writable(in_max, sizeof(*in_max)) ||
            !tt_mem_writable(out_min, sizeof(*out_min)) || !tt_mem_writable(out_max, sizeof(*out_max)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(in_min), 1u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(in_max), 1u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out_min), 1u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out_max), 1u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override
    {
        if (!in || !out || !tt_mem_writable(in, sizeof(*in)) || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(in), 1u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), 1u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetStreamIDs(DWORD, DWORD *, DWORD, DWORD *) override { return E_NOTIMPL; }   /* fixed streams 0 */
    HRESULT WINAPI GetInputStreamInfo(DWORD id, MFT_INPUT_STREAM_INFO_ *info) override
    {
        if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        MFT_INPUT_STREAM_INFO_ out = {};
        HRESULT hr = S_OK;
        {
            tt::UnwindLock l(lock_);
            if (is_aacdec()) {
                out.dwFlags = 0xFu; /* WHOLE_SAMPLES | SINGLE_SAMPLE_PER_BUFFER | FIXED_SAMPLE_SIZE | HOLDS_BUFFERS */
            } else if (is_wmadec()) {
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else {
                    UINT32 ba = 0;
                    in_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
                    out.cbSize = ba;
                    out.cbAlignment = 1;
                }
            } else if (is_mp3dec()) {
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else out.cbAlignment = 1;
            } else if (is_resampler()) {
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else {
                    UINT32 ba = 0;
                    in_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
                    out.cbSize = ba;
                    out.cbAlignment = 1;
                }
            } else if (is_colorconv() || is_resizer()) {
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else { out.cbSize = in_sample_size_; out.cbAlignment = 1; }
            } else if (is_h264dec()) {
                out.dwFlags = 0x7u; /* WHOLE_SAMPLES | SINGLE_SAMPLE_PER_BUFFER | FIXED_SAMPLE_SIZE */
                out.cbSize = 0x1000u;
            } else if (is_wmvdec()) {
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else { out.cbSize = out_sample_size_; out.cbAlignment = 1; }
            } else if (is_videoproc()) {
                out.cbSize = in_ ? in_sample_size_ : 0;
            } else {
                out.dwFlags = 1 /* WHOLE_SAMPLES */ | 2 /* SINGLE_SAMPLE_PER_BUFFER */ | (compressed() ? 0 : 4 /* FIXED_SAMPLE_SIZE */);
                UINT32 v = 0;
                if (!compressed() && in_ && in_->GetUINT32(info_->video ? MF_MT_SAMPLE_SIZE : MF_MT_AUDIO_BLOCK_ALIGNMENT, &v) >= 0) out.cbSize = v;
            }
        }
        if (!tt_poke_copy(info, &out, sizeof(out))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI GetOutputStreamInfo(DWORD id, MFT_OUTPUT_STREAM_INFO_ *info) override
    {
        if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        MFT_OUTPUT_STREAM_INFO_ out = {};
        HRESULT hr = S_OK;
        {
            tt::UnwindLock l(lock_);
            if (is_aacdec()) {
                out.dwFlags = 0x1u; /* MFT_OUTPUT_STREAM_WHOLE_SAMPLES */
                out.cbSize = 0xC000u;
            } else if (is_wmadec()) {
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else { out.cbSize = 0x2000u; out.cbAlignment = 1; }
            } else if (is_mp3dec()) {
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else {
                    UINT32 ba = 4;
                    out_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
                    if (!ba) ba = 4;
                    out.cbSize = 1152u * ba;
                    out.cbAlignment = 1;
                }
            } else if (is_resampler()) {
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else {
                    UINT32 ba = 0;
                    out_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
                    out.cbSize = ba;
                    out.cbAlignment = 1;
                }
            } else if (is_colorconv() || is_resizer()) {
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else { out.cbSize = out_sample_size_; out.cbAlignment = 1; }
            } else if (is_h264dec()) {
                out.dwFlags = 0x7u | (d3d_mgr_ ? 0x100u /* MFT_OUTPUT_STREAM_PROVIDES_SAMPLES */ : 0u);
                ULONGLONG fs = 0;
                if (geometry_ && geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0 && (UINT32)(fs >> 32) && (UINT32)fs) {
                    uint64_t sz = (uint64_t)(UINT32)(fs >> 32) * (uint64_t)(UINT32)fs * 2ull;
                    out.cbSize = sz > 0xFFFFFFFFu ? 0xFFFFFFFFu : (UINT32)sz;
                } else {
                    out.cbSize = 1920u * 1088u * 2u;
                }
            } else if (is_wmvdec()) {
                out.dwFlags = 0xBu; /* WHOLE_SAMPLES | SINGLE_SAMPLE_PER_BUFFER | DISCARDABLE */
                if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                else { out.cbSize = out_sample_size_; out.cbAlignment = 1; }
            } else if (is_videoproc()) {
                out.dwFlags = d3d_mgr_ ? 0x100u /* MFT_OUTPUT_STREAM_PROVIDES_SAMPLES */ : 0u;
                out.cbSize = out_ ? out_sample_size_ : 0;
            } else {
                out.dwFlags = 1 | 2 | (is_wmadec() ? 0u : 0x200u /* CAN_PROVIDE_SAMPLES */);
                UINT32 v = 0;
                if (info_->video) {
                    out.dwFlags |= 4 /* FIXED_SAMPLE_SIZE */;
                    if (out_ && out_->GetUINT32(MF_MT_SAMPLE_SIZE, &v) >= 0) out.cbSize = v;
                } else if (out_ && out_->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &v) >= 0) {
                    UINT32 align = 1; out_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &align);
                    if (!align) align = 1;
                    out.cbSize = (v / 10 + align - 1) / align * align;   /* 100 ms; larger output is split */
                    out.cbAlignment = 0;
                }
            }
        }
        if (!tt_poke_copy(info, &out, sizeof(out))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI GetAttributes(IMFAttributes_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (info_->no_attrs) return E_NOTIMPL;
        if (!attrs_) return E_OUTOFMEMORY;
        attrs_->AddRef();
        return tt::com_publish_guest_owned(out, attrs_);
    }
    HRESULT WINAPI GetInputStreamAttributes(DWORD, IMFAttributes_ **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetOutputStreamAttributes(DWORD id, IMFAttributes_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!out_stream_attrs_) return E_NOTIMPL;
        out_stream_attrs_->AddRef();
        return tt::com_publish_guest_owned(out, out_stream_attrs_);
    }
    HRESULT WINAPI DeleteInputStream(DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI AddInputStreams(DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetInputAvailableType(DWORD id, DWORD i, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        return get_input_available_type_body(i, type);
    }
    HRESULT WINAPI [[gnu::noinline]] get_input_available_type_body(DWORD i, IMFMediaType_ **type)
    {
        IMFMediaType_ *mt = nullptr;
        if (is_aacdec()) {
            if (i >= 5) return MF_E_NO_MORE_TYPES;
            static constexpr GUID MF_MT_AUDIO_PREFER_WAVEFORMATEX_ = { 0xa901aaba, 0xe037, 0x458a, { 0xbd, 0xf6, 0x54, 0x5b, 0xe2, 0x07, 0x40, 0x42 } };
            static const GUID *const subs[5] = { &MFAudioFormat_AAC, &MFAudioFormat_RAW_AAC1_, &MFAudioFormat_AAC, &MFAudioFormat_AAC, &MFAudioFormat_ADTS_ };
            static const UINT32 payloads[5] = { 0, ~0u, 1, 3, ~0u };
            HRESULT hr = tt_mf_create_media_type(&mt);
            if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
            mt->SetGUID(MF_MT_SUBTYPE, *subs[i]);
            mt->SetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX_, 1);
            mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
            mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, 6);
            mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, 24);
            mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
            mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 1152000);
            if (payloads[i] != ~0u) {
                mt->SetUINT32(MF_MT_AAC_AUDIO_PROFILE_LEVEL_INDICATION, 0);
                mt->SetUINT32(MF_MT_AAC_PAYLOAD_TYPE, payloads[i]);
            }
        } else if (is_colorconv()) {
            DWORD n = 0;
            while (cc_avail_in[n]) n++;
            if (i >= n) return MF_E_NO_MORE_TYPES;
            HRESULT hr = tt_mf_create_media_type(&mt);
            if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            mt->SetGUID(MF_MT_SUBTYPE, *cc_avail_in[i]);
            mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
            mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        } else if (is_resizer()) {
            DWORD n = 0;
            while (resizer_avail_types[n]) n++;
            if (i >= n) return MF_E_NO_MORE_TYPES;
            HRESULT hr = tt_mf_create_media_type(&mt);
            if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            mt->SetGUID(MF_MT_SUBTYPE, *resizer_avail_types[i]);
            mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
            mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        } else if (is_wmvdec()) {
            DWORD n = 0;
            while (wmv_avail_in[n]) n++;
            if (i >= n) return MF_E_NO_MORE_TYPES;
            HRESULT hr = tt_mf_create_media_type(&mt);
            if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            mt->SetGUID(MF_MT_SUBTYPE, *wmv_avail_in[i]);
        } else if (is_resampler()) {
            if (i >= 2) return MF_E_NO_MORE_TYPES;
            HRESULT hr = tt_mf_create_media_type(&mt);
            if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
            mt->SetGUID(MF_MT_SUBTYPE, i == 0 ? MFAudioFormat_Float : MFAudioFormat_PCM);
            mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        } else {
            DWORD n = 0;
            while (info_->in[n]) n++;
            if (i >= n) return MF_E_NO_MORE_TYPES;
            HRESULT hr = tt_mf_create_media_type(&mt);
            if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, info_->video ? MFMediaType_Video : MFMediaType_Audio);
            mt->SetGUID(MF_MT_SUBTYPE, *info_->in[i]);
            if (is_mp3dec() || is_wmadec()) mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        }
        return tt::com_publish_owned(type, mt);
    }
    HRESULT WINAPI TT_NOSP GetOutputAvailableType(DWORD id, DWORD i, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        return get_output_available_type_body(i, type);
    }
    HRESULT WINAPI [[gnu::noinline]] get_output_available_type_body(DWORD i, IMFMediaType_ **type)
    {
        tt::CallRefs refs;
        pin_self(refs);
        IMFMediaType_ *res = nullptr;
        IMFMediaType_ *drop = nullptr;
        tt::ComBoxNode<IMFMediaType_> *vp_in = nullptr;
        bool held = false;
        HRESULT ret = S_OK;
        {
            UnwindLock l(lock_);
            do {
            if (is_videoproc()) {
                if (!in_box_) { ret = MF_E_NO_MORE_TYPES; break; }
                if (i == 0) {
                    IMFMediaType_ *mt = nullptr;
                    HRESULT hr = tt_mf_create_media_type(&mt);
                    if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                    vp_in = in_box_;
                    vp_in->pin();
                    res = mt;
                    break;
                }
                DWORD n = 0;
                while (vp_out[n]) n++;
                if (i - 1 >= n) { ret = MF_E_NO_MORE_TYPES; break; }
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                mt->SetGUID(MF_MT_SUBTYPE, *vp_out[i - 1]);
                res = mt;
                break;
            }
            if (is_colorconv()) {
                DWORD n = 0;
                while (cc_avail_out[n]) n++;
                if (i >= n) { ret = MF_E_NO_MORE_TYPES; break; }
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                mt->SetGUID(MF_MT_SUBTYPE, *cc_avail_out[i]);
                mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
                mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                res = mt;
                break;
            }
            if (is_resizer()) {
                DWORD n = 0;
                while (resizer_avail_types[n]) n++;
                if (i >= n * 2) { ret = MF_E_NO_MORE_TYPES; break; }
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                mt->SetGUID(MF_MT_SUBTYPE, *resizer_avail_types[i % n]);
                mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
                mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                res = mt;
                break;
            }
            if (is_resampler()) {
                if (i >= 4) { ret = MF_E_NO_MORE_TYPES; break; }
                static constexpr GUID MF_MT_AUDIO_PREFER_WAVEFORMATEX_ = { 0xa901aaba, 0xe037, 0x458a, { 0xbd, 0xf6, 0x54, 0x5b, 0xe2, 0x07, 0x40, 0x42 } };
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
                mt->SetGUID(MF_MT_SUBTYPE, (i & 1u) ? MFAudioFormat_PCM : MFAudioFormat_Float);
                mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                if (i >= 2) {
                    const UINT32 bps = (i == 2) ? 32u : 16u;
                    const UINT32 ba = 2u * (bps / 8u);
                    mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bps);
                    mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, 2);
                    mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
                    mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 48000u * ba);
                    mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, ba);
                    mt->SetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX_, 1);
                }
                res = mt;
                break;
            }
            if (!in_) { ret = MF_E_TRANSFORM_TYPE_NOT_SET; break; }
            if (is_aacdec()) {
                static constexpr GUID MF_MT_AUDIO_PREFER_WAVEFORMATEX_ = { 0xa901aaba, 0xe037, 0x458a, { 0xbd, 0xf6, 0x54, 0x5b, 0xe2, 0x07, 0x40, 0x42 } };
                static const UINT32 kAacMasks[7] = { 0, 0, 0, 0x103u, 0x33u, 0x37u, 0x3Fu };
                UINT32 in_ch = 0, in_sr = 44100;
                if (geometry_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &in_ch) < 0 || in_ch == 0 || in_ch > 6) in_ch = 2;
                if (geometry_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &in_sr) < 0 || !in_sr) in_sr = 44100;
                const bool many = (in_ch > 2);
                const DWORD count = many ? 4u : 2u;
                if (i >= count) { ret = MF_E_NO_MORE_TYPES; break; }
                const UINT32 ch = (many && i >= 2) ? 2u : in_ch;
                const bool is_pcm = (i & 1u) != 0;
                const UINT32 bps = is_pcm ? 16u : 32u;
                const UINT32 ba = ch * (bps / 8u);
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
                mt->SetGUID(MF_MT_SUBTYPE, is_pcm ? MFAudioFormat_PCM : MFAudioFormat_Float);
                mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bps);
                mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
                mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, in_sr);
                mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, ba);
                uint64_t abps64 = (uint64_t)in_sr * (uint64_t)ba;
                mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, abps64 > 0xFFFFFFFFu ? 0xFFFFFFFFu : (UINT32)abps64);
                mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                if (ch > 2) mt->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, kAacMasks[ch]);
                else mt->SetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX_, 1);
                res = mt;
                break;
            }
            if (is_wmadec()) {
                if (i >= 2) { ret = MF_E_NO_MORE_TYPES; break; }
                static constexpr GUID MF_MT_AUDIO_PREFER_WAVEFORMATEX_ = { 0xa901aaba, 0xe037, 0x458a, { 0xbd, 0xf6, 0x54, 0x5b, 0xe2, 0x07, 0x40, 0x42 } };
                UINT32 in_ch = 2, in_sr = 44100;
                geometry_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &in_ch);
                geometry_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &in_sr);
                if (!in_ch) in_ch = 2;
                if (!in_sr) in_sr = 44100;
                const bool is_pcm = (i == 1);
                const UINT32 bps = is_pcm ? 16u : 32u;
                const UINT32 ba = in_ch * (bps / 8u);
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
                mt->SetGUID(MF_MT_SUBTYPE, is_pcm ? MFAudioFormat_PCM : MFAudioFormat_Float);
                mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bps);
                mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, in_ch);
                mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, in_sr);
                mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, ba);
                uint64_t abps64 = (uint64_t)in_sr * (uint64_t)ba;
                mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, abps64 > 0xFFFFFFFFu ? 0xFFFFFFFFu : (UINT32)abps64);
                mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
                mt->SetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX_, 1);
                res = mt;
                break;
            }
            if (is_mp3dec()) {
                UINT32 in_ch = 2, in_sr = 44100;
                geometry_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &in_ch);
                geometry_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &in_sr);
                if (!in_sr) in_sr = 44100;
                const bool stereo = (in_ch >= 2);
                const DWORD count = stereo ? 6u : 3u;
                if (i >= count) { ret = MF_E_NO_MORE_TYPES; break; }
                const UINT32 ch = (stereo && i < 3) ? 2u : 1u;
                const DWORD kind = i % 3u; /* 0 = Float32, 1 = PCM16, 2 = PCM8 */
                const UINT32 bps = (kind == 0) ? 32u : (kind == 1) ? 16u : 8u;
                const UINT32 ba = ch * (bps / 8u);
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
                mt->SetGUID(MF_MT_SUBTYPE, kind == 0 ? MFAudioFormat_Float : MFAudioFormat_PCM);
                mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
                mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, in_sr);
                mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bps);
                mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, ba);
                uint64_t abps64 = (uint64_t)in_sr * (uint64_t)ba;
                mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, abps64 > 0xFFFFFFFFu ? 0xFFFFFFFFu : (UINT32)abps64);
                mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                res = mt;
                break;
            }
            if (is_h264dec()) {
                DWORD n = 0;
                while (yuv_out[n]) n++;
                if (i >= n) { ret = MF_E_NO_MORE_TYPES; break; }
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                const GUID &sub = *yuv_out[i];
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                mt->SetGUID(MF_MT_SUBTYPE, sub);
                ULONGLONG fs = 0;
                UINT32 w = 0, h = 0;
                if (geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0) { w = (UINT32)(fs >> 32); h = (UINT32)fs; }
                ULONGLONG fr = 0;
                if (h264_decoded_ && out_ && out_->GetUINT64(MF_MT_FRAME_RATE, &fr) >= 0 && (UINT32)fr)
                    mt->SetUINT64(MF_MT_FRAME_RATE, fr);
                else if (geometry_->GetUINT64(MF_MT_FRAME_RATE, &fr) >= 0 && (UINT32)fr)
                    mt->SetUINT64(MF_MT_FRAME_RATE, fr);
                else
                    mt->SetUINT64(MF_MT_FRAME_RATE, ((ULONGLONG)30000 << 32) | 1001);
                ULONGLONG par = 0;
                if (geometry_->GetUINT64(MF_MT_PIXEL_ASPECT_RATIO, &par) >= 0 && (UINT32)par && (UINT32)(par >> 32))
                    mt->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, par);
                else
                    mt->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, ((ULONGLONG)1 << 32) | 1);
                mt->SetUINT32(MF_MT_INTERLACE_MODE, 7);
                mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
                mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                static constexpr GUID MF_MT_VIDEO_ROTATION_ = { 0xc380465d, 0x2271, 0x428c, { 0x9b, 0x83, 0xec, 0xea, 0x3b, 0x4a, 0x85, 0xc1 } };
                mt->SetUINT32(MF_MT_VIDEO_ROTATION_, 0);
                if (w && h) {
                    const bool is_yuy2 = tt_guid_eq(sub, MFVideoFormat_YUY2);
                    uint64_t stride64 = is_yuy2 ? (uint64_t)w * 2ull : (uint64_t)w;
                    uint64_t sz64 = is_yuy2 ? (uint64_t)w * (uint64_t)h * 2ull : (uint64_t)w * (uint64_t)h * 3ull / 2ull;
                    mt->SetUINT64(MF_MT_FRAME_SIZE, ((ULONGLONG)w << 32) | h);
                    mt->SetUINT32(MF_MT_DEFAULT_STRIDE, stride64 > 0xFFFFFFFFu ? 0xFFFFFFFFu : (UINT32)stride64);
                    mt->SetUINT32(MF_MT_SAMPLE_SIZE, sz64 > 0xFFFFFFFFu ? 0xFFFFFFFFu : (UINT32)sz64);
                }
                if (h264_decoded_ && h264_vis_w_ > 0 && h264_vis_h_ > 0) {
                    struct { int16_t fx, ox, fy, oy; int32_t cx, cy; } area = { 0, 0, 0, 0, h264_vis_w_, h264_vis_h_ };
                    mt->SetBlob(MF_MT_MINIMUM_DISPLAY_APERTURE, (const BYTE *)&area, sizeof area);
                    mt->SetBlob(MF_MT_GEOMETRIC_APERTURE, (const BYTE *)&area, sizeof area);
                    static constexpr GUID MF_MT_PAN_SCAN_APERTURE_ = { 0x79614dde, 0x9187, 0x48fb, { 0xb8, 0xc7, 0x4d, 0x52, 0x68, 0x9d, 0xe6, 0x49 } };
                    mt->SetBlob(MF_MT_PAN_SCAN_APERTURE_, (const BYTE *)&area, sizeof area);
                }
                res = mt;
                break;
            }
            if (is_wmvdec()) {
                DWORD n = 0;
                while (wmv_avail_out[n]) n++;
                if (i >= n) { ret = MF_E_NO_MORE_TYPES; break; }
                IMFMediaType_ *mt = nullptr;
                HRESULT hr = tt_mf_create_media_type(&mt);
                if (hr < 0 || !mt) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                const GUID &sub = *wmv_avail_out[i];
                ULONGLONG fs = 0;
                UINT32 w = 0, h = 0;
                if (geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0) { w = (UINT32)(fs >> 32); h = (UINT32)fs; }
                mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                mt->SetGUID(MF_MT_SUBTYPE, sub);
                ULONGLONG par = 0;
                if (geometry_->GetUINT64(MF_MT_PIXEL_ASPECT_RATIO, &par) >= 0 && (UINT32)par && (UINT32)(par >> 32))
                    mt->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, par);
                else
                    mt->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, ((ULONGLONG)1 << 32) | 1);
                mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
                mt->SetUINT32(MF_MT_INTERLACE_MODE, 2);
                if (w && h) {
                    uint64_t px = (uint64_t)w * (uint64_t)h;
                    uint64_t stride64 = (uint64_t)w, sz64 = 0;
                    bool dims_fit = false;
                    if (tt_guid_eq(sub, MFVideoFormat_YUY2) || tt_guid_eq(sub, MFVideoFormat_UYVY_) || tt_guid_eq(sub, MFVideoFormat_YVYU_) ||
                        tt_guid_eq(sub, MFVideoFormat_RGB565_) || tt_guid_eq(sub, MFVideoFormat_RGB555_)) {
                        stride64 = (uint64_t)w * 2u;
                        dims_fit = stride64 <= UINT32_MAX && px <= UINT32_MAX / 2u;
                        sz64 = px * 2u;
                    } else if (tt_guid_eq(sub, MFVideoFormat_RGB32)) {
                        stride64 = (uint64_t)w * 4u;
                        dims_fit = stride64 <= UINT32_MAX && px <= UINT32_MAX / 4u;
                        sz64 = px * 4u;
                    } else if (tt_guid_eq(sub, MFVideoFormat_RGB24)) {
                        stride64 = (uint64_t)w * 3u;
                        dims_fit = stride64 <= UINT32_MAX && px <= UINT32_MAX / 3u;
                        sz64 = px * 3u;
                    } else if (tt_guid_eq(sub, MFVideoFormat_RGB8_)) {
                        stride64 = (uint64_t)w;
                        dims_fit = px <= UINT32_MAX;
                        sz64 = px;
                    } else {
                        stride64 = (uint64_t)w;
                        dims_fit = px <= ((uint64_t)UINT32_MAX * 2u) / 3u;
                        sz64 = (px <= UINT64_MAX / 3u) ? (px * 3u / 2u) : UINT64_MAX;
                    }
                    mt->SetUINT64(MF_MT_FRAME_SIZE, ((ULONGLONG)w << 32) | h);
                    if (dims_fit) {
                        mt->SetUINT32(MF_MT_DEFAULT_STRIDE, (UINT32)stride64);
                        mt->SetUINT32(MF_MT_SAMPLE_SIZE, (UINT32)sz64);
                    }
                    if (w <= (UINT32)INT32_MAX && h <= (UINT32)INT32_MAX) {
                        struct { int16_t fx, ox, fy, oy; int32_t cx, cy; } area = { 0, 0, 0, 0, (int32_t)w, (int32_t)h };
                        mt->SetBlob(MF_MT_GEOMETRIC_APERTURE, (const BYTE *)&area, sizeof area);
                        mt->SetBlob(MF_MT_MINIMUM_DISPLAY_APERTURE, (const BYTE *)&area, sizeof area);
                    }
                }
                res = mt;
                break;
            }
            DWORD n = 0;
            while (info_->out[n]) n++;
            if (i >= n) { ret = MF_E_NO_MORE_TYPES; break; }
            IMFMediaType_ *want = nullptr;
            HRESULT hr = tt_mf_create_media_type(&want);
            if (hr < 0 || !want) { ret = hr < 0 ? hr : E_OUTOFMEMORY; break; }
            want->SetGUID(MF_MT_MAJOR_TYPE, info_->video ? MFMediaType_Video : MFMediaType_Audio);
            want->SetGUID(MF_MT_SUBTYPE, *info_->out[i]);
            ULONGLONG fs = 0;
            if (info_->video && (geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0 || !fs)) { res = want; break; }   /* size unknown until decoded */
            TtAvOut o;
            hr = tt_av_output_type(want, geometry_, &o, &res);
            if (hr < 0) { res = want; break; }
            drop = want;
            } while (0);
        }
        if (drop) drop->Release();
        if (vp_in) {
            refs.hold(res);
            held = true;
            refs.hold(vp_in, rel_mt_box);
            tt::AppCall app;
            vp_in->ptr->CopyAllItems(res);
        }
        if (ret < 0) { if (res && !held) res->Release(); return ret; }
        if (res && !held) refs.hold(res);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(type), res)) return E_POINTER;
        if (res) refs.give(res);
        return S_OK;
    }
    /* The program's media type, copied before the lock: its methods may raise, which would leave half of a new type */
    static HRESULT snapshot_type(IMFMediaType_ *user, tt::CallRefs &refs, IMFMediaType_ **type)
    {
        if (!user) return S_OK;
        if (!tt_probe_com_iface(user, 33, true)) return E_INVALIDARG;
        HRESULT hr = tt_mf_create_media_type(type);
        if (hr < 0) return hr;
        refs.hold(*type);
        { tt::AppCall app; user->CopyAllItems(*type); }
        return S_OK;
    }
    HRESULT WINAPI SetInputType(DWORD id, IMFMediaType_ *user_type, DWORD flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        tt::CallRefs refs;
        pin_self(refs);
        IMFMediaType_ *type = nullptr;
        HRESULT chr = snapshot_type(user_type, refs, &type);
        if (chr < 0) return chr;
        bool keep_user = is_videoproc() && type && !(flags & MFT_SET_TYPE_TEST_ONLY);
        if (keep_user) { { tt::AppCall app; user_type->AddRef(); } refs.hold(user_type, guest_rel_unk); }
        HRESULT res = S_OK;
        IMFSample_ *drop_raw = nullptr;
        tt::ComBoxNode<IMFMediaType_> *drop_in_box = nullptr;
        IMFMediaType_ *drop_out = nullptr, *drop_out_ref = nullptr, *drop_geom = nullptr;
        {
            UnwindLock l(lock_);
            if (!type) {
                if (!(flags & MFT_SET_TYPE_TEST_ONLY)) {
                    drop_raw = close_decoder_locked();
                    drop_in_box = in_box_; in_box_ = nullptr;
                    in_ = nullptr;
                    in_sample_size_ = 0;
                    has_dmo_in_mt_ = false;
                    dmo_in_fmt_ = tt::TryBuf();
                    if (out_ && !is_resampler()) { drop_out = out_; out_ = nullptr; out_sample_size_ = 0; custom_out_ = CY_NONE; }
                    if (out_ref_ && !is_resampler()) { drop_out_ref = out_ref_; out_ref_ = nullptr; }
                }
            } else {
                GUID major, sub;
                if (type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || type->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return MF_E_INVALIDMEDIATYPE;
                bool cc_swap = false;
                if (!tt_guid_eq(major, info_->video ? MFMediaType_Video : MFMediaType_Audio) ||
                    !(in_list(info_->in, sub) ||
                      (is_wmvdec() && in_list(wmv_avail_in, sub)) ||
                      ((is_colorconv() || is_resizer()) && (in_list(cc_avail_in, sub) || in_list(resizer_avail_types, sub) || tt_av_pixel_format(sub, &cc_swap) != AV_PIX_FMT_NONE))))
                    return MF_E_INVALIDMEDIATYPE;
                if (!compressed() && info_->video && tt_av_pixel_format(sub, &cc_swap) == AV_PIX_FMT_NONE && custom_yuv_kind(sub) == CY_NONE)
                    return MF_E_INVALIDMEDIATYPE;
                if (is_wmvdec()) {
                    ULONGLONG fs = 0;
                    if (type->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0 || !(UINT32)(fs >> 32) || !(UINT32)fs)
                        return MF_E_INVALIDMEDIATYPE;
                }
                if (is_mp3dec()) {
                    UINT32 ch = 0;
                    if (type->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) < 0 || ch == 0 || ch > 2)
                        return MF_E_INVALIDMEDIATYPE;
                } else if (is_aacdec()) {
                    UINT32 sr = 0, ch = 0, pt = 0;
                    if (type->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &sr) < 0 || !sr)
                        return MF_E_INVALIDMEDIATYPE;
                    if (type->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) >= 0 && ch > 6)
                        return MF_E_INVALIDMEDIATYPE;
                    if (tt_guid_eq(sub, MFAudioFormat_AAC)) {
                        if (type->GetUINT32(MF_MT_AAC_PAYLOAD_TYPE, &pt) < 0 || pt == 0) {
                            UINT ulen = 0;
                            if (type->GetBlobSize(MF_MT_USER_DATA, &ulen) >= 0 && ulen < 14)
                                return MF_E_INVALIDMEDIATYPE;
                        }
                    } else if (tt_guid_eq(sub, MFAudioFormat_RAW_AAC1_)) {
                        BYTE asc[8] = {}; UINT ulen = 0;
                        if (type->GetBlobSize(MF_MT_USER_DATA, &ulen) < 0 || ulen < 2)
                            return MF_E_INVALIDMEDIATYPE;
                        UINT got = 0;
                        type->GetBlob(MF_MT_USER_DATA, asc, ulen < 8 ? ulen : 8, &got);
                        unsigned freq_idx = ((unsigned)(asc[0] & 7) << 1) | ((unsigned)asc[1] >> 7);
                        if (freq_idx == 15 && ulen < 5) return MF_E_INVALIDMEDIATYPE;
                    }
                } else if (is_wmadec()) {
                    UINT32 ba = 0, sr = 0, ch = 0; UINT ulen = 0;
                    if (type->GetBlobSize(MF_MT_USER_DATA, &ulen) < 0 || !ulen ||
                        type->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba) < 0 || !ba ||
                        type->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &sr) < 0 || !sr ||
                        type->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) < 0 || !ch)
                        return MF_E_INVALIDMEDIATYPE;
                }
                UINT32 new_in_sz = 0;
                if (!compressed()) {   /* a converter needs the complete input format */
                    if (is_videoproc()) {
                        ULONGLONG fs = 0;
                        if (type->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0) return MF_E_ATTRIBUTENOTFOUND;
                        UINT32 w = (UINT32)(fs >> 32), h = (UINT32)fs;
                        if (!w || !h || (uint64_t)w * (uint64_t)h > 0x3FFFFFFFull) return MF_E_INVALIDMEDIATYPE;
                        new_in_sz = calc_vp_image_size(sub, w, h);
                        bool zero_cb = tt_guid_eq(sub, MFVideoFormat_P208_) || tt_guid_eq(sub, MFVideoFormat_Y41T_) || tt_guid_eq(sub, MFVideoFormat_Y42T_);
                        if (!new_in_sz && !zero_cb) {
                            CustomYuvKind ck = custom_yuv_kind(sub);
                            if (ck != CY_NONE) {
                                new_in_sz = (UINT32)custom_yuv_size(ck, w, h);
                            } else {
                                TtAvOut o; IMFMediaType_ *full = nullptr;
                                if (tt_av_output_type(type, type, &o, &full) >= 0 && full) {
                                    full->GetUINT32(MF_MT_SAMPLE_SIZE, &new_in_sz);
                                    full->Release();
                                }
                            }
                        }
                    } else if (info_->video && custom_yuv_kind(sub) != CY_NONE) {
                        ULONGLONG fs = 0;
                        if (type->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0) return MF_E_INVALIDMEDIATYPE;
                        UINT32 w = (UINT32)(fs >> 32), h = (UINT32)fs;
                        if (!w || !h || (uint64_t)w * (uint64_t)h > 0x3FFFFFFFull) return MF_E_INVALIDMEDIATYPE;
                        new_in_sz = (UINT32)custom_yuv_size(custom_yuv_kind(sub), w, h);
                    } else {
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
                        full->Release();
                    }
                }
                if (flags & MFT_SET_TYPE_TEST_ONLY) {
                    if (compressed()) { AVCodecID c = tt_av_codec_of(major, sub); if (c != AV_CODEC_ID_NONE && !av.avcodec_find_decoder(c)) res = MF_E_INVALIDMEDIATYPE; }
                } else {
                    drop_raw = close_decoder_locked();
                    if (compressed()) res = open_decoder(type);
                    if (res >= 0) {
                        IMFMediaType_ *t = nullptr;
                        if (is_videoproc()) {
                            t = user_type;
                        } else if (is_colorconv() || is_resizer()) {
                            TtAvOut o;
                            if (tt_av_output_type(type, type, &o, &t) < 0 || !t) {
                                tt_mf_create_media_type(&t);
                                if (t) type->CopyAllItems(t);
                            }
                            if (t) {
                                UINT32 im = 0;
                                if (type->GetUINT32(MF_MT_INTERLACE_MODE, &im) < 0)
                                    t->DeleteItem(MF_MT_INTERLACE_MODE);
                                else
                                    t->SetUINT32(MF_MT_INTERLACE_MODE, im);
                                if (is_resizer()) t->DeleteItem(MF_MT_MINIMUM_DISPLAY_APERTURE);
                            }
                        } else {
                            if (tt_mf_create_media_type(&t) >= 0 && t) {
                                type->CopyAllItems(t);
                                if (is_h264dec()) {
                                    UINT32 tmp = 0;
                                    if (t->GetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, &tmp) < 0) t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 0);
                                    if (t->GetUINT32(MF_MT_DEFAULT_STRIDE, &tmp) < 0) t->SetUINT32(MF_MT_DEFAULT_STRIDE, 0);
                                    if (t->GetUINT32(MF_MT_FIXED_SIZE_SAMPLES, &tmp) < 0) t->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 0);
                                    if (t->GetUINT32(MF_MT_AVG_BIT_ERROR_RATE, &tmp) < 0) t->SetUINT32(MF_MT_AVG_BIT_ERROR_RATE, 0);
                                    if (t->GetUINT32(MF_MT_COMPRESSED, &tmp) < 0) t->SetUINT32(MF_MT_COMPRESSED, 1);
                                } else if (is_wmvdec()) {
                                    ULONGLONG par = 0;
                                    if (t->GetUINT64(MF_MT_PIXEL_ASPECT_RATIO, &par) < 0)
                                        t->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, ((ULONGLONG)1 << 32) | 1);
                                }
                            }
                        }
                        IMFMediaType_ *geom = nullptr;
                        auto *in_nb = t ? new (std::nothrow) tt::ComBoxNode<IMFMediaType_>(t) : nullptr;
                        if (!t || !in_nb || tt_mf_create_media_type(&geom) < 0 || !geom) {
                            delete in_nb;
                            if (t && !is_videoproc()) t->Release();
                            res = E_OUTOFMEMORY;
                        } else {
                            if (is_videoproc()) refs.give(user_type);
                            type->CopyAllItems(geom);
                            if (is_resampler()) {
                                t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                                UINT32 ch = 0, mask = 0;
                                if (t->GetUINT32(MF_MT_AUDIO_CHANNEL_MASK, &mask) < 0 && t->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) >= 0 && ch) {
                                    mask = ch == 1 ? 0x4u : ch == 2 ? 0x3u : ch == 6 ? 0x3Fu : ch == 8 ? 0x63Fu : (ch >= 32 ? 0xFFFFFFFFu : (1u << ch) - 1u);
                                    t->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, mask);
                                }
                                static constexpr GUID MF_MT_AUDIO_PREFER_WAVEFORMATEX_ = { 0xa901aaba, 0xe037, 0x458a, { 0xbd, 0xf6, 0x54, 0x5b, 0xe2, 0x07, 0x40, 0x42 } };
                                t->DeleteItem(MF_MT_AUDIO_PREFER_WAVEFORMATEX_);
                            } else if (is_mp3dec() || is_wmadec()) {
                                static constexpr GUID MF_MT_AUDIO_PREFER_WAVEFORMATEX_ = { 0xa901aaba, 0xe037, 0x458a, { 0xbd, 0xf6, 0x54, 0x5b, 0xe2, 0x07, 0x40, 0x42 } };
                                t->SetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX_, 1);
                            }
                            bool keep_out = is_resampler() || is_videoproc();
                            if (is_wmadec() && in_ && out_) {
                                GUID old_sub = {}; UINT32 old_ch = 0, old_sr = 0, new_ch = 0, new_sr = 0;
                                in_->GetGUID(MF_MT_SUBTYPE, &old_sub);
                                in_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &old_ch);
                                in_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &old_sr);
                                t->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &new_ch);
                                t->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &new_sr);
                                if (tt_guid_eq(old_sub, sub) && old_ch == new_ch && old_sr == new_sr) keep_out = true;
                            }
                            drop_in_box = in_box_;
                            in_box_ = in_nb;
                            in_ = t;
                            in_sample_size_ = new_in_sz;
                            has_dmo_in_mt_ = false;
                            dmo_in_fmt_ = tt::TryBuf();
                            drop_geom = geometry_;
                            geometry_ = geom;
                            if (out_ && !keep_out) {
                                drop_out = out_; out_ = nullptr; out_sample_size_ = 0; custom_out_ = CY_NONE;
                                if (out_ref_) { drop_out_ref = out_ref_; out_ref_ = nullptr; }
                                has_dmo_out_mt_ = false;
                                dmo_out_fmt_ = tt::TryBuf();
                            }
                            else if (out_ && is_videoproc()) {
                                read_aperture(type, &conv_.src_x, &conv_.src_y, &conv_.src_w, &conv_.src_h);
                            }
                        }
                    }
                }
            }
        }
        if (drop_raw) refs.hold(drop_raw, guest_rel_unk);
        if (drop_in_box) refs.hold(drop_in_box, rel_mt_box);
        if (drop_geom) refs.hold(drop_geom);
        if (drop_out) refs.hold(drop_out);
        if (drop_out_ref) refs.hold(drop_out_ref, guest_rel_unk);
        return res;
    }
    HRESULT WINAPI SetOutputType(DWORD id, IMFMediaType_ *user_type, DWORD flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        tt::CallRefs refs;
        pin_self(refs);
        IMFMediaType_ *type = nullptr;
        HRESULT chr = snapshot_type(user_type, refs, &type);
        if (chr < 0) return chr;
        bool keep_user = is_h264dec() && type && !(flags & MFT_SET_TYPE_TEST_ONLY);
        if (keep_user) { { tt::AppCall app; user_type->AddRef(); } refs.hold(user_type); }
        int src_x = 0, src_y = 0, src_w = 0, src_h = 0;
        if (is_videoproc() && type) {
            tt::ComBoxNode<IMFMediaType_> *in_snap = nullptr;
            {
                tt::UnwindLock l(lock_);
                if (!in_box_) return MF_E_TRANSFORM_TYPE_NOT_SET;
                in_snap = in_box_;
                in_snap->pin();
            }
            refs.hold(in_snap, rel_mt_box);
            read_aperture(in_snap->ptr, &src_x, &src_y, &src_w, &src_h);
        }
        HRESULT res = S_OK;
        IMFMediaType_ *drop_out = nullptr, *drop_out_ref = nullptr;
        {
            UnwindLock l(lock_);
            if (!type) {
                if (!(flags & MFT_SET_TYPE_TEST_ONLY)) {
                    drop_out = out_; out_ = nullptr;
                    drop_out_ref = out_ref_; out_ref_ = nullptr;
                    out_sample_size_ = 0;
                    has_dmo_out_mt_ = false;
                    dmo_out_fmt_ = tt::TryBuf();
                    fifo_.clear();
                    fifo_head_ = 0;
                    custom_out_ = CY_NONE;
                    conv_.set_format(TtAvOut{});
                }
            } else {
                if (!in_) return MF_E_TRANSFORM_TYPE_NOT_SET;
                GUID major, sub;
                if (type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || type->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return MF_E_INVALIDMEDIATYPE;
                if (!tt_guid_eq(major, info_->video ? MFMediaType_Video : MFMediaType_Audio)) return MF_E_INVALIDMEDIATYPE;
                bool swap;
                CustomYuvKind out_ck = info_->video ? custom_yuv_kind(sub) : CY_NONE;
                if (info_->video ? ((is_h264dec() && !in_list(yuv_out, sub)) ||
                                    (tt_av_pixel_format(sub, &swap) == AV_PIX_FMT_NONE && out_ck == CY_NONE))
                                 : !in_list(audio_out, sub))
                    return MF_E_INVALIDMEDIATYPE;
                if (is_resizer()) {
                    GUID in_sub = {};
                    if (in_->GetGUID(MF_MT_SUBTYPE, &in_sub) < 0 || !tt_guid_eq(in_sub, sub))
                        return MF_E_INVALIDMEDIATYPE;
                }
                ULONGLONG fs_in = 0;
                if (is_videoproc() || is_colorconv() || is_resizer() || is_wmvdec() ||
                    (is_h264dec() && geometry_ && geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs_in) >= 0 && (UINT32)(fs_in >> 32) && (UINT32)fs_in)) {
                    ULONGLONG fs = 0;
                    if (type->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0)
                        return is_videoproc() ? MF_E_ATTRIBUTENOTFOUND : MF_E_INVALIDMEDIATYPE;
                    UINT32 fw = (UINT32)(fs >> 32), fh = (UINT32)fs;
                    if (!fw || !fh) return MF_E_INVALIDMEDIATYPE;
                    if (is_h264dec() && h264_decoded_ && ((int)fw != h264_aligned_w_ || (int)fh != h264_aligned_h_))
                        return MF_E_INVALIDMEDIATYPE;
                }
                if (is_aacdec()) {
                    UINT32 ch = 0, sr = 0, bits = 0;
                    if (type->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) < 0 || !ch ||
                        type->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &sr) < 0 || !sr ||
                        type->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bits) < 0 || !bits)
                        return MF_E_INVALIDMEDIATYPE;
                } else if (is_resampler() || is_mp3dec() || is_wmadec()) {
                    UINT32 ch = 0, sr = 0, bits = 0, ba = 0, abps = 0;
                    if (type->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) < 0 || !ch ||
                        type->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &sr) < 0 || !sr ||
                        type->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bits) < 0 || !bits ||
                        type->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba) < 0 || !ba ||
                        type->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &abps) < 0 || !abps)
                        return MF_E_INVALIDMEDIATYPE;
                    if ((is_mp3dec() || is_wmadec()) && ((uint64_t)ba != (uint64_t)ch * (uint64_t)(bits / 8u) || (uint64_t)abps != (uint64_t)sr * (uint64_t)ba))
                        return MF_E_INVALIDMEDIATYPE;
                    if (is_mp3dec()) {
                        UINT32 in_ch = 0, in_sr = 0;
                        geometry_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &in_ch);
                        geometry_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &in_sr);
                        if ((in_ch && ch > in_ch) || (in_sr && (uint64_t)sr != in_sr && (uint64_t)sr * 2ull != in_sr && (uint64_t)sr * 4ull != in_sr))
                            return MF_E_INVALIDMEDIATYPE;
                    }
                    if (is_wmadec()) {
                        UINT32 in_ch = 0, in_sr = 0;
                        geometry_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &in_ch);
                        geometry_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &in_sr);
                        if ((in_ch && ch != in_ch) || (in_sr && sr != in_sr))
                            return MF_E_INVALIDMEDIATYPE;
                    }
                }
                TtAvOut o; IMFMediaType_ *full = nullptr;
                ULONGLONG fs = 0;
                bool sized = !info_->video || type->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0 || geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0;
                if (sized) {
                    if (info_->video && out_ck != CY_NONE) {
                        UINT32 ow = (UINT32)(fs >> 32), oh = (UINT32)fs;
                        UINT32 csz = (UINT32)custom_yuv_size(out_ck, ow, oh);
                        if (!ow || !oh || !csz) return MF_E_INVALIDMEDIATYPE;
                        o.video = true;
                        o.pix = custom_yuv_inter(out_ck);
                        o.swap_uv = false;
                        o.w = (int)ow;
                        o.h = (int)oh;
                        tt_mf_create_media_type(&full);
                        if (full) {
                            type->CopyAllItems(full);
                            full->SetUINT64(MF_MT_FRAME_SIZE, fs);
                            full->SetUINT32(MF_MT_SAMPLE_SIZE, csz);
                            full->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
                            full->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                        }
                    } else {
                        HRESULT hr = tt_av_output_type(type, geometry_, &o, &full);
                        if (hr < 0) return hr;
                    }
                }
                if (flags & MFT_SET_TYPE_TEST_ONLY) { if (full) full->Release(); }
                else {
                    UINT32 new_out_sz = 0;
                    if (full) full->GetUINT32(MF_MT_SAMPLE_SIZE, &new_out_sz);
                    bool vp_zero_cb = is_videoproc() && (tt_guid_eq(sub, MFVideoFormat_P208_) || tt_guid_eq(sub, MFVideoFormat_Y41T_) || tt_guid_eq(sub, MFVideoFormat_Y42T_));
                    if (vp_zero_cb) {
                        new_out_sz = 0;
                    } else if (is_videoproc() || (is_wmvdec() && !new_out_sz)) {
                        ULONGLONG ofs = 0;
                        if (type->GetUINT64(MF_MT_FRAME_SIZE, &ofs) >= 0) {
                            UINT32 cs = calc_vp_image_size(sub, (UINT32)(ofs >> 32), (UINT32)ofs);
                            if (cs) new_out_sz = cs;
                        }
                    }
                    IMFMediaType_ *stored = full;
                    if (is_videoproc() || is_aacdec() || is_h264dec()) {
                        IMFMediaType_ *copy = nullptr;
                        res = tt_mf_create_media_type(&copy);
                        if (res < 0 || !copy) {
                            if (full) full->Release();
                            res = res < 0 ? res : E_OUTOFMEMORY;
                        } else {
                            type->CopyAllItems(copy);
                            if (is_h264dec()) {
                                UINT32 tmp = 0;
                                if (copy->GetUINT32(MF_MT_AVG_BIT_ERROR_RATE, &tmp) < 0) copy->SetUINT32(MF_MT_AVG_BIT_ERROR_RATE, 0);
                                copy->SetUINT32(MF_MT_COMPRESSED, 0);
                            }
                            if (full) full->Release();
                            stored = copy;
                        }
                    } else {
                        if (!stored) {
                            res = tt_mf_create_media_type(&stored);
                            if (res < 0 || !stored) res = res < 0 ? res : E_OUTOFMEMORY;
                            else type->CopyAllItems(stored);   /* completed when the size is known */
                        }
                        if (res >= 0 && stored) {
                            if (is_colorconv() || is_resizer()) {
                                UINT32 im = 0;
                                if (type->GetUINT32(MF_MT_INTERLACE_MODE, &im) < 0)
                                    stored->DeleteItem(MF_MT_INTERLACE_MODE);
                                else
                                    stored->SetUINT32(MF_MT_INTERLACE_MODE, im);
                            }
                            if (is_wmvdec()) {
                                stored->DeleteItem(MF_MT_INTERLACE_MODE);
                                stored->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
                                stored->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                                stored->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, ((ULONGLONG)1 << 32) | 1);
                                static constexpr GUID MF_MT_VIDEO_NOMINAL_RANGE_ = { 0xc21b8ee5, 0xb956, 0x4071, { 0x8d, 0xaf, 0x32, 0x5e, 0xdf, 0x5c, 0xab, 0x11 } };
                                stored->SetUINT32(MF_MT_VIDEO_NOMINAL_RANGE_, 2);
                                if (new_out_sz) stored->SetUINT32(MF_MT_SAMPLE_SIZE, new_out_sz);
                                UINT32 req_stride = 0;
                                bool has_req_stride = type->GetUINT32(MF_MT_DEFAULT_STRIDE, &req_stride) >= 0 && req_stride != 0;
                                if (!is_rgb_subtype(sub)) {
                                    /* YUV always reports positive default stride */
                                    UINT32 cur_s = 0;
                                    if (stored->GetUINT32(MF_MT_DEFAULT_STRIDE, &cur_s) >= 0 && (int32_t)cur_s < 0)
                                        stored->SetUINT32(MF_MT_DEFAULT_STRIDE, (UINT32)(-(int32_t)cur_s));
                                    if (has_req_stride && (int32_t)req_stride < 0 && !wmv_flip_decided_)
                                        wmv_flip_ = true;
                                } else {
                                    if (!wmv_flip_decided_ && has_req_stride)
                                        wmv_flip_ = (int32_t)req_stride < 0;
                                }
                            }
                            if (is_resampler() || is_mp3dec() || is_wmadec()) {
                                static const GUID MF_MT_AUDIO_PREFER_WAVEFORMATEX_ = { 0xa901aaba, 0xe037, 0x458a, { 0xbd, 0xf6, 0x54, 0x5b, 0xe2, 0x07, 0x40, 0x42 } };
                                stored->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                                stored->SetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX_, 1);
                                stored->DeleteItem(MF_MT_FIXED_SIZE_SAMPLES);
                                stored->DeleteItem(MF_MT_SAMPLE_SIZE);
                            }
                        }
                    }
                    if (res >= 0) {
                        if (is_h264dec() && h264_decoded_ && h264_has_output_frame_ && out_) {
                            GUID old_sub = {};
                            if (out_->GetGUID(MF_MT_SUBTYPE, &old_sub) >= 0 && !tt_guid_eq(old_sub, sub))
                                h264_out_change_pending_ = true;
                        }
                        drop_out = out_;
                        out_ = stored;
                        drop_out_ref = out_ref_; out_ref_ = nullptr;
                        if (is_h264dec()) refs.give(out_ref_ = user_type);
                        has_dmo_out_mt_ = false;
                        dmo_out_fmt_ = tt::TryBuf();
                        out_sample_size_ = new_out_sz;
                        fifo_.clear();
                        fifo_head_ = 0;
                        if (sized) {
                            if (is_videoproc()) {
                                UINT32 s_tmp = 0;
                                bool has_s = type->GetUINT32(MF_MT_DEFAULT_STRIDE, &s_tmp) >= 0 && s_tmp != 0;
                                if (!has_s && is_rgb_subtype(sub)) o.flip_out = true;
                                o.src_x = src_x; o.src_y = src_y; o.src_w = src_w; o.src_h = src_h;
                                read_aperture(out_, &o.dst_x, &o.dst_y, &o.dst_w, &o.dst_h);
                            } else if (is_resizer()) {
                                if (resizer_sw_ > 0 && resizer_sh_ > 0) { o.src_x = resizer_sx_; o.src_y = resizer_sy_; o.src_w = resizer_sw_; o.src_h = resizer_sh_; }
                                if (resizer_dw_ > 0 && resizer_dh_ > 0) { o.dst_x = resizer_dx_; o.dst_y = resizer_dy_; o.dst_w = resizer_dw_; o.dst_h = resizer_dh_; }
                            } else if (is_h264dec() && h264_decoded_) {
                                o.dst_x = 0; o.dst_y = 0; o.dst_w = h264_vis_w_; o.dst_h = h264_vis_h_;
                            }
                            conv_.set_format(o);   /* a size-less type gets its format with the stream change */
                            custom_out_ = out_ck;
                        } else { conv_.set_format(TtAvOut{}); custom_out_ = CY_NONE; }
                    }
                }
            }
        }
        if (drop_out) refs.hold(drop_out);
        if (drop_out_ref) refs.hold(drop_out_ref, guest_rel_unk);
        return res;
    }
    HRESULT WINAPI TT_NOSP GetInputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        return get_input_current_type_body(type);
    }
    HRESULT WINAPI [[gnu::noinline]] get_input_current_type_body(IMFMediaType_ **type)
    {
        tt::CallRefs refs;
        pin_self(refs);
        tt::ComBoxNode<IMFMediaType_> *in_snap = nullptr;
        {
            tt::UnwindLock l(lock_);
            if (!in_box_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            in_snap = in_box_;
            in_snap->pin();
        }
        refs.hold(in_snap, rel_mt_box);
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = tt_mf_create_media_type(&mt);
        if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
        refs.hold(mt);
        { tt::AppCall app; in_snap->ptr->CopyAllItems(mt); }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(type), mt)) return E_POINTER;
        refs.give(mt);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetOutputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        return get_output_current_type_body(type);
    }
    HRESULT WINAPI [[gnu::noinline]] get_output_current_type_body(IMFMediaType_ **type)
    {
        tt::CallRefs refs;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = S_OK;
        {
            tt::UnwindLock l(lock_);
            if (!out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            hr = tt_mf_create_media_type(&mt);
            if (hr >= 0 && mt) out_->CopyAllItems(mt);
        }
        if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
        refs.hold(mt);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(type), mt)) return E_POINTER;
        refs.give(mt);
        return S_OK;
    }
    bool output_ready()
    {
        if (fifo_size() || has_pending_ || raw_ || raw_has_buf_) return true;
        if (dec_) {
            AVFrame *f = ensure_frame();
            if (!f) return false;
            av.av_frame_unref(f);
            if (av.avcodec_receive_frame(dec_, f) == 0) {
                if (f->hw_frames_ctx && !tt_av_hw_download_frame(f, ensure_hw_tmp())) {
                    av.av_frame_unref(f);
                    return false;
                }
                has_pending_ = true;
                return true;
            }
        }
        return false;
    }
    HRESULT WINAPI GetInputStatus(DWORD id, DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        DWORD st = 0;
        {
            tt::UnwindLock l(lock_);
            if (!in_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            st = (is_h264dec() || !output_ready()) ? 1 /* MFT_INPUT_STATUS_ACCEPT_DATA */ : 0;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), st) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetOutputStatus(DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        DWORD st = 0;
        {
            tt::UnwindLock l(lock_);
            if (!in_ || !out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            st = output_ready() ? 1 /* MFT_OUTPUT_STATUS_SAMPLE_READY */ : 0;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), st) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetOutputBounds(LONGLONG lower, LONGLONG upper) override
    {
        tt::UnwindLock l(lock_);
        out_lower_ = lower;
        out_upper_ = upper;
        return S_OK;
    }
    void pin_self(tt::CallRefs &refs)
    {
        inner_addref();
        refs.hold(this, [](void *p) { static_cast<Transform *>(p)->inner_release(); });
    }
    HRESULT WINAPI ProcessEvent(DWORD, IMFMediaEvent_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI ProcessMessage(DWORD msg, ULONG_PTR param) override
    {
        if (msg == MFT_MESSAGE_SET_D3D_MANAGER) {
            if (!is_d3d11_capable()) return param ? E_NOINTERFACE : S_OK;
            tt::CallRefs refs;
            pin_self(refs);
            tt::ComBoxNode<IMFDXGIDeviceManager_> *next_mgr = nullptr;
            if (param) {
                auto *u = (tt::IUnknown *)param;
                if (!tt_probe_com_iface(u, 3, true)) return E_NOINTERFACE;
                IMFDXGIDeviceManager_ *raw_mgr = nullptr;
                GUID dxgi_iid = IID_IMFDXGIDeviceManager;
                HRESULT qhr;
                { tt::AppCall app; qhr = u->QueryInterface(dxgi_iid, (void **)&raw_mgr); }
                if (qhr < 0 || !raw_mgr) return E_NOINTERFACE;
                next_mgr = tt::ComBoxNode<IMFDXGIDeviceManager_>::adopt(raw_mgr);
                if (!next_mgr) return E_OUTOFMEMORY;
            }
            tt::ComBoxNode<IMFDXGIDeviceManager_> *old_mgr = nullptr;
            TtTexturePool *old_pool = nullptr;
            {
                tt::UnwindLock l(lock_);
                old_mgr = d3d_mgr_;
                d3d_mgr_ = next_mgr;
                old_pool = tex_pool_;
                tex_pool_ = nullptr;
            }
            if (old_pool) tt_mf_texture_pool_release(old_pool);
            if (old_mgr) old_mgr->release();
            return S_OK;
        }
        IMFSample_ *drop_raw = nullptr;
        {
            tt::UnwindLock l(lock_);
            switch (msg) {
            case MFT_MESSAGE_COMMAND_FLUSH: drop_raw = reset_stream_locked(); break;
            case MFT_MESSAGE_COMMAND_DRAIN:
                if (dec_ && !draining_) {
                    if (is_wmvdec() && !output_ready()) return S_OK;
                    if (!((is_mp3dec() || is_wmadec()) && (raw_ || raw_has_buf_))) av.avcodec_send_packet(dec_, nullptr);
                    draining_ = true;
                } else if (!dec_ && !draining_) {
                    draining_ = true;
                    swr_flushed_ = false;
                }
                return S_OK;
            default: return S_OK;   /* NOTIFY_BEGIN/END_STREAMING, START/END_OF_STREAM, COMMAND_MARKER... */
            }
        }
        if (drop_raw) tt::com_release_safe(drop_raw);
        return S_OK;
    }
    HRESULT WINAPI ProcessInput(DWORD id, IMFSample_ *sample, DWORD flags) override
    {
        (void)flags;
        if (!sample) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!tt_probe_com_iface(sample, 42, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        pin_self(refs);
        { tt::AppCall app; sample->AddRef(); }
        refs.hold(sample, guest_rel_unk);
        IMFMediaBuffer_ *b = nullptr;
        bool need_buf = false, is_wma = false;
        UINT32 wma_ba = 0;
        {
            UnwindLock l(lock_);
            if (!in_ || !out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            if ((!is_h264dec() && output_ready()) || draining_) return MF_E_NOTACCEPTING;
            if (compressed() && !is_mp3dec()) {
                if (!dec_) return E_NOTIMPL;
                need_buf = true;
                is_wma = is_wmadec();
                if (is_wma) {
                    GUID k_ba = MF_MT_AUDIO_BLOCK_ALIGNMENT;
                    asm volatile("" : "+m"(k_ba));
                    in_->GetUINT32(k_ba, &wma_ba);
                }
            }
        }
        /* Extract guest sample metadata and buffer payload strictly OFF lock_ to avoid ABBA deadlocks. */
        UINT32 disc = 0;
        GUID k_disc = MFSampleExtension_Discontinuity;
        bool got_disc = false;
        { tt::AppCall app; if (sample->GetUINT32(k_disc, &disc) >= 0 && disc) got_disc = true; }
        DWORD buf_len = 0;
        bool skip_wma = false;
        LONGLONG sample_pts = AV_NOPTS_VALUE, sample_dur = 0;
        bool have_dur = false, is_key = false;
        AVPacket *staged_pkt = nullptr;
        if (need_buf) {
            HRESULT chr;
            { tt::AppCall app; chr = sample->ConvertToContiguousBuffer(&b); }
            if (chr < 0 || !b || !tt_probe_com_iface(b, 8, true)) {
                if (chr >= 0 && b) tt::com_release_safe(b);
                return E_INVALIDARG;
            }
            refs.hold(b, guest_rel_unk);
            if (is_wma) {
                { tt::AppCall app; b->GetCurrentLength(&buf_len); }
                skip_wma = wma_ba > 0 && (buf_len == 0 || (buf_len % wma_ba) != 0);
            } else {
                BYTE *p = nullptr;
                HRESULT lhr;
                { tt::AppCall app; lhr = b->Lock(&p, nullptr, &buf_len); }
                if (lhr < 0) return E_FAIL;
                refs.hold(b, guest_unlock_buf);
                LONGLONG ts = 0, dur = 0;
                UINT32 key = 0;
                GUID k_cp = MFSampleExtension_CleanPoint;
                {
                    tt::AppCall app;
                    if (sample->GetSampleTime(&ts) >= 0) sample_pts = ts;
                    if (sample->GetSampleDuration(&dur) >= 0) { sample_dur = dur; have_dur = true; }
                    if (buf_len > 0 && sample->GetUINT32(k_cp, &key) >= 0 && key) is_key = true;
                }
                if (buf_len > 0) {
                    if (!tt_av_load()) return E_OUTOFMEMORY;
                    staged_pkt = av.av_packet_alloc();
                    if (!staged_pkt) return E_OUTOFMEMORY;
                    refs.hold(staged_pkt, [](void *x) { auto *pk = static_cast<AVPacket *>(x); av.av_packet_free(&pk); });
                    if (av.av_new_packet(staged_pkt, (int)buf_len) < 0) return E_OUTOFMEMORY;
                    if (!p || !tt_peek_copy(staged_pkt->data, p, buf_len)) return E_POINTER;
                    staged_pkt->pts = sample_pts;
                    if (have_dur) staged_pkt->duration = sample_dur;
                    if (is_key) staged_pkt->flags |= AV_PKT_FLAG_KEY;
                }
                refs.undo(b);
            }
            refs.undo(b);
        }
        HRESULT hr = S_OK;
        {
            UnwindLock l(lock_);
            if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
            else if ((!is_h264dec() && output_ready()) || draining_) hr = MF_E_NOTACCEPTING;
            else {
                if (got_disc) discontinuity_ = true;
                if (!compressed() || is_mp3dec()) {
                    refs.give(raw_ = sample);
                    mp3_pos_ = 0;
                } else if (is_wmadec()) {
                    if (!dec_) hr = E_NOTIMPL;
                    else if (!skip_wma) refs.give(raw_ = sample);
                } else if (!dec_) {
                    hr = E_NOTIMPL;
                } else if (buf_len == 0) {
                    /* Never send a 0-byte packet to avcodec_send_packet (FFmpeg treats it as EOF).
                     * For WMV, a 0-byte packet is a skip frame that repeats the last decoded frame. */
                    if (is_wmvdec() && wmv_last_frame_ && wmv_last_frame_->data[0]) {
                        AVFrame *f = ensure_frame();
                        if (f) {
                            av.av_frame_unref(f);
                            if (av.av_frame_ref(f, wmv_last_frame_) >= 0) {
                                f->pts = sample_pts;
                                f->best_effort_timestamp = f->pts;
                                f->duration = have_dur ? sample_dur : 0;
                                has_pending_ = true;
                            }
                        }
                    }
                } else if (!staged_pkt) {
                    hr = E_OUTOFMEMORY;
                } else {
                    int r = av.avcodec_send_packet(dec_, staged_pkt);
                    if (r == AVERROR(EAGAIN)) hr = MF_E_NOTACCEPTING;
                    else if (r < 0 && r != AVERROR_INVALIDDATA) hr = E_FAIL;   /* corrupt data is dropped, like Windows */
                }
            }
        }
        return hr;
    }
    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD n, MFT_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) override
    {
        (void)flags;
        if (!bufs || !status || !tt_mem_writable(bufs, sizeof(*bufs)) || !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), 0u)) return E_POINTER;
        if (n != 1) return E_INVALIDARG;
        MFT_OUTPUT_DATA_BUFFER_ ob_in{};
        if (!tt_peek_copy(&ob_in, &bufs[0], sizeof(ob_in))) return E_POINTER;
        if (ob_in.dwStreamID) return MF_E_INVALIDSTREAMNUMBER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), 0u)) return E_POINTER;
        IMFSample_ *dst = ob_in.pSample;
        tt::CallRefs refs;
        pin_self(refs);
        HRESULT res = S_OK;
        if (info_->video) {
            tt::ComBoxNode<IMFDXGIDeviceManager_> *snap_mgr = nullptr;
            GUID snap_out_sub = {};
            {
                tt::UnwindLock l(lock_);
                if (!in_) return MF_E_TRANSFORM_TYPE_NOT_SET;
                if (!dst && is_h264dec() && !d3d_mgr_) return E_INVALIDARG;
                if (d3d_mgr_) { snap_mgr = d3d_mgr_; snap_mgr->pin(); }
                if (out_) out_->GetGUID(MF_MT_SUBTYPE, &snap_out_sub);
            }
            if (snap_mgr) refs.hold(snap_mgr, [](void *m) { ((tt::ComBoxNode<IMFDXGIDeviceManager_> *)m)->release(); });
            if (dst && !tt_probe_com_iface(dst, 42, true)) return E_INVALIDARG;
            IMFMediaBuffer_ *dst_buf = nullptr;
            IMF2DBuffer_ *dst_2d = nullptr;
            BYTE *dst_scan0 = nullptr, *dst_2d_start = nullptr; LONG dst_pitch = 0; DWORD dst_2d_cap = 0;
            bool dst_2d_has_bounds = false;
            bool use_2d_dst = false;
            if (dst && (is_videoproc() || is_h264dec() || is_wmvdec())) {
                HRESULT ghr;
                { tt::AppCall app; ghr = dst->GetBufferByIndex(0, &dst_buf); }
                if (ghr >= 0 && dst_buf) {
                    if (!tt_probe_com_iface(dst_buf, 8, true)) { tt::com_release_safe(dst_buf); return E_INVALIDARG; }
                    refs.hold(dst_buf, guest_rel_unk);
                    if (lock_2d_buf(dst_buf, 3 /* LOCK_READWRITE */, refs, &dst_2d, &dst_scan0, &dst_pitch, &dst_2d_has_bounds, &dst_2d_start, &dst_2d_cap)) {
                        if (dst_scan0 && dst_pitch != 0) use_2d_dst = true;
                        else refs.undo(dst_2d);
                    }
                }
            }
            IMFSample_ *s = nullptr;
            IMFMediaType_ *drop_out = nullptr;
            HRESULT hr = S_OK;
            bool had_discont = false;
            AVPixelFormat conv_pix = AV_PIX_FMT_NONE;
            int conv_w = 0, conv_h = 0;
            int conv_dx = 0, conv_dy = 0, conv_dw = 0, conv_dh = 0;
            DWORD out_sz = 0;
            StagedRaw staged_vid;
            bool have_staged_vid = false;
            uint64_t snap_gen = 0;
            if (!info_->decoder) {
                IMFSample_ *raw = nullptr;
                GUID in_sub{};
                int iw = 0, ih = 0;
                {
                    UnwindLock l(lock_);
                    if (!in_) {
                        hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                    } else if (!raw_) {
                        draining_ = false;
                        hr = MF_E_TRANSFORM_NEED_MORE_INPUT;
                    } else {
                        raw = take_raw_locked();
                        snap_gen = stream_gen_;
                        IMFMediaType_ *host_in = (is_videoproc() && geometry_) ? geometry_ : in_;
                        host_in->GetGUID(MF_MT_SUBTYPE, &in_sub);
                        ULONGLONG fs = 0;
                        if (host_in->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0) {
                            iw = (int)(UINT32)(fs >> 32);
                            ih = (int)(UINT32)fs;
                        }
                    }
                }
                if (raw) {
                    refs.hold(raw, guest_rel_unk);
                    bool vp_ts_ok = false;
                    LONGLONG vp_ts = 0;
                    if (is_videoproc()) {
                        HRESULT thr, bhr;
                        DWORD bc = 0;
                        {
                            tt::AppCall app;
                            thr = raw->GetSampleTime(&vp_ts);
                            bhr = (thr >= 0) ? raw->GetBufferCount(&bc) : E_FAIL;
                        }
                        if (thr < 0) hr = MF_E_NO_SAMPLE_TIMESTAMP;
                        else if (bhr < 0 || bc == 0) hr = E_INVALIDARG;
                        else vp_ts_ok = true;
                        if (hr < 0) {
                            UnwindLock l(lock_);
                            if (stream_gen_ == snap_gen && !raw_) { raw_ = raw; refs.give(raw); }
                        }
                    }
                    if (hr >= 0) {
                        stage_raw_video(raw, in_sub, iw, ih, vp_ts_ok, vp_ts, refs, &staged_vid);
                        refs.undo(raw);
                        have_staged_vid = true;
                    }
                }
            }
            if (hr >= 0) {
                UnwindLock l(lock_);   /* zero guest COM calls or CallRefs::hold() under lock_ */
                if (!in_) {
                    hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                } else if (!dst && is_h264dec() && !d3d_mgr_) {
                    hr = E_INVALIDARG;
                } else if (have_staged_vid && stream_gen_ != snap_gen) {
                    hr = MF_E_TRANSFORM_NEED_MORE_INPUT;
                } else {
                    bool want_d3d_out = !dst && snap_mgr != nullptr && dxgi_format_for_subtype(snap_out_sub) != 0;
                    bool override_flip = use_2d_dst || want_d3d_out, flip_val = false;
                    if (!override_flip && is_wmvdec() && out_) {
                        GUID osub = {}, k_sub = MF_MT_SUBTYPE;
                        out_->GetGUID(k_sub, &osub);
                        override_flip = true;
                        flip_val = is_rgb_subtype(osub) && wmv_flip_;
                        if (is_rgb_subtype(osub)) wmv_flip_decided_ = true;
                    }
                    hr = next_locked(&s, have_staged_vid ? &staged_vid : nullptr, &drop_out, override_flip, flip_val);
                    if (hr >= 0) {
                        had_discont = discontinuity_;
                        discontinuity_ = false;
                        conv_pix = conv_.pix;
                        conv_w = conv_.w;
                        conv_h = conv_.h;
                        conv_dx = conv_.dst_x;
                        conv_dy = conv_.dst_y;
                        conv_dw = conv_.dst_w;
                        conv_dh = conv_.dst_h;
                        out_sz = out_sample_size_;
                    }
                }
            }
            if (drop_out) drop_out->Release();
            if (s) refs.hold(s);
            if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
                if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), (uint32_t)MFT_OUTPUT_DATA_BUFFER_FORMAT_CHANGE) ||
                    (dst && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), 0x100u /* MFT_PROCESS_OUTPUT_STATUS_NEW_STREAMS */)))
                    res = E_POINTER;
                else
                    res = hr;
            } else if (hr < 0) {
                res = hr;
            } else {
                if (had_discont) s->SetUINT32(MFSampleExtension_Discontinuity, 1);
                if (!dst) {
                    if (snap_mgr) {
                        IMFSample_ *d3d_s = wrap_d3d11_sample(snap_mgr->ptr, s, snap_out_sub, conv_w, conv_h, is_h264dec());
                        if (d3d_s) { refs.hold(d3d_s); s = d3d_s; }
                    }
                    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(&bufs[0].pSample), s)) {
                        res = E_POINTER;
                    } else {
                        refs.give(s);
                        res = S_OK;
                    }
                }   /* the transform provides the sample */
                else if (use_2d_dst) {
                    IMFMediaBuffer_ *src = nullptr;
                    if (s->ConvertToContiguousBuffer(&src) < 0) { res = E_FAIL; }
                    else {
                        refs.hold(src);
                        BYTE *sp = nullptr; DWORD slen = 0;
                        if (src->Lock(&sp, nullptr, &slen) < 0) { res = E_FAIL; }
                        else {
                            refs.locked(src);
                            uint8_t *splanes[4] = {}; int slines[4] = {};
                            if (tt_av_load()) {
                                av.av_image_fill_arrays(splanes, slines, sp, conv_pix, conv_w, conv_h, 1);
                            } else if (conv_w > 0 && conv_h > 0) {
                                uint64_t rb = sw_row_bytes(conv_pix, conv_w), tot = 0;
                                if (rb > 0 && rb <= (uint64_t)INT_MAX && tt::checked_mul(rb, (uint64_t)conv_h, &tot) && tot <= slen) {
                                    splanes[0] = sp;
                                    slines[0] = (int)rb;
                                } else if (conv_pix == AV_PIX_FMT_NV12) {
                                    int uv_rb = (conv_w + 1) & ~1;
                                    uint64_t ysz = (uint64_t)conv_w * (uint64_t)conv_h;
                                    uint64_t uvsz = (uint64_t)uv_rb * (uint64_t)((conv_h + 1) / 2);
                                    if (ysz + uvsz <= slen) {
                                        splanes[0] = sp; slines[0] = conv_w;
                                        splanes[1] = sp + ysz; slines[1] = uv_rb;
                                    }
                                } else if (conv_pix == AV_PIX_FMT_YUV420P) {
                                    int cw = (conv_w + 1) / 2, ch = (conv_h + 1) / 2;
                                    uint64_t ysz = (uint64_t)conv_w * (uint64_t)conv_h;
                                    uint64_t csz = (uint64_t)cw * (uint64_t)ch;
                                    if (ysz + csz * 2ull <= slen) {
                                        splanes[0] = sp; slines[0] = conv_w;
                                        splanes[1] = sp + ysz; slines[1] = cw;
                                        splanes[2] = sp + ysz + csz; slines[2] = cw;
                                    }
                                }
                            }
                            /* tt_av_convert and vp_sw_convert already write YV12 in [Y][V][U] order */
                            DWORD dst_cap = dst_2d_cap;
                            if (!dst_2d_has_bounds && !dst_cap) {
                                tt::AppCall app;
                                if (dst_buf->GetMaxLength(&dst_cap) < 0 || !dst_cap) dst_2d->GetContiguousLength(&dst_cap);
                            }
                            bool copy_ok = true;
                            if (!splanes[1]) {
                                int row_bytes = slines[0];
                                if (conv_h <= 0 || row_bytes <= 0 ||
                                    !buf_2d_bounds_ok(dst_scan0, dst_pitch, conv_h, (uint64_t)row_bytes, 0, dst_2d_has_bounds, dst_2d_start, dst_cap, nullptr, nullptr)) {
                                    copy_ok = false;
                                } else {
                                    int64_t abs_pitch = dst_pitch >= 0 ? (int64_t)dst_pitch : -(int64_t)dst_pitch;
                                    int bpp = conv_w > 0 ? row_bytes / conv_w : 0;
                                    int x0 = 0, y0 = 0, copy_w = conv_w, copy_h = conv_h;
                                    if (conv_dw > 0 && conv_dh > 0 && conv_dx >= 0 && conv_dy >= 0 &&
                                        conv_dw <= conv_w && conv_dx <= conv_w - conv_dw &&
                                        conv_dh <= conv_h && conv_dy <= conv_h - conv_dh && bpp > 0) {
                                        x0 = conv_dx; y0 = conv_dy; copy_w = conv_dw; copy_h = conv_dh;
                                    }
                                    int64_t x_off = (int64_t)x0 * (int64_t)bpp;
                                    int64_t cp = (x0 == 0 && copy_w == conv_w) ? (int64_t)row_bytes : (int64_t)copy_w * (int64_t)bpp;
                                    if (x_off >= abs_pitch) cp = 0;
                                    else if (cp > abs_pitch - x_off) cp = abs_pitch - x_off;
                                    if (cp > 0) {
                                        for (int y = y0; y < y0 + copy_h; y++)
                                            memcpy(dst_scan0 + (ptrdiff_t)y * dst_pitch + x_off,
                                                   splanes[0] + (ptrdiff_t)y * slines[0] + x_off, (size_t)cp);
                                    }
                                }
                            } else {
                                int ch = (conv_h + 1) / 2, cw = (conv_w + 1) / 2;
                                uint64_t needed = (dst_pitch > 0) ? ((conv_pix == AV_PIX_FMT_NV12)
                                    ? (uint64_t)dst_pitch * (uint64_t)(conv_h + ch)
                                    : (uint64_t)dst_pitch * (uint64_t)conv_h + (uint64_t)(dst_pitch / 2) * (uint64_t)ch * 2ull) : 0;
                                if (conv_w <= 0 || conv_h <= 0 || dst_pitch <= 0 ||
                                    !buf_2d_bounds_ok(dst_scan0, dst_pitch, conv_h, (uint64_t)cw * 2ull, needed, dst_2d_has_bounds, dst_2d_start, dst_cap, nullptr, nullptr)) {
                                    copy_ok = false;
                                } else {
                                    for (int y = 0; y < conv_h; y++)
                                        memcpy(dst_scan0 + (ptrdiff_t)y * dst_pitch, splanes[0] + (ptrdiff_t)y * slines[0], (size_t)conv_w);
                                    BYTE *duv = dst_scan0 + (ptrdiff_t)conv_h * dst_pitch;
                                    if (conv_pix == AV_PIX_FMT_NV12) {
                                        for (int y = 0; y < ch; y++)
                                            memcpy(duv + (ptrdiff_t)y * dst_pitch, splanes[1] + (ptrdiff_t)y * slines[1], (size_t)(cw * 2));
                                    } else if (conv_pix == AV_PIX_FMT_YUV420P) {
                                        LONG cpitch = dst_pitch / 2;
                                        for (int y = 0; y < ch; y++)
                                            memcpy(duv + (ptrdiff_t)y * cpitch, splanes[1] + (ptrdiff_t)y * slines[1], (size_t)cw);
                                        BYTE *dv = duv + (ptrdiff_t)ch * cpitch;
                                        for (int y = 0; y < ch; y++)
                                            memcpy(dv + (ptrdiff_t)y * cpitch, splanes[2] + (ptrdiff_t)y * slines[2], (size_t)cw);
                                    }
                                }
                            }
                            refs.undo(src);
                            refs.undo(dst_2d);
                            if (!copy_ok) {
                                res = MF_E_BUFFERTOOSMALL;
                            } else {
                                LONGLONG t = 0, d = 0;
                                s->GetSampleTime(&t);
                                bool has_dur = s->GetSampleDuration(&d) >= 0;
                                UINT32 disc = 0;
                                bool has_disc = s->GetUINT32(MFSampleExtension_Discontinuity, &disc) >= 0 && disc;
                                {
                                    GUID k_cp = MFSampleExtension_CleanPoint, k_disc = MFSampleExtension_Discontinuity;
                                    tt::AppCall app;
                                    DWORD clen = 0;
                                    if (is_h264dec()) {
                                        dst_buf->GetMaxLength(&clen);
                                    } else if (is_videoproc()) {
                                        clen = out_sz;
                                    } else {
                                        if (dst_2d->GetContiguousLength(&clen) < 0 || !clen) clen = out_sz;
                                    }
                                    if (clen) dst_buf->SetCurrentLength(clen);
                                    dst->SetSampleTime(t);
                                    if (has_dur) dst->SetSampleDuration(d);
                                    dst->SetUINT32(k_cp, 1);
                                    if (has_disc) dst->SetUINT32(k_disc, 1);
                                }
                                res = S_OK;
                            }
                        }
                    }
                } else {
                    IMFMediaBuffer_ *src = nullptr, *db = nullptr;
                    if (s->ConvertToContiguousBuffer(&src) < 0) { res = E_FAIL; }
                    else {
                        refs.hold(src);
                        HRESULT chr;
                        { tt::AppCall app; chr = dst->ConvertToContiguousBuffer(&db); }
                        if (chr < 0 || !db) { res = E_INVALIDARG; }
                        else if (!tt_probe_com_iface(db, 8, true)) { tt::com_release_safe(db); res = E_INVALIDARG; }
                        else {
                            refs.hold(db, guest_rel_unk);
                            BYTE *sp = nullptr, *dp = nullptr; DWORD slen = 0, dmax = 0;
                            if (src->Lock(&sp, nullptr, &slen) < 0) { res = E_FAIL; }
                            else {
                                refs.locked(src);
                                HRESULT lhr;
                                { tt::AppCall app; lhr = db->Lock(&dp, &dmax, nullptr); }
                                if (lhr < 0) { refs.undo(src); res = E_FAIL; }
                                else {
                                    refs.hold(db, guest_unlock_buf);
                                    res = dmax < slen ? MF_E_BUFFERTOOSMALL : S_OK;
                                    if (res >= 0 && slen) {
                                        if (!sp || !dp) res = E_POINTER;
                                        else memcpy(dp, sp, slen);
                                    }
                                    refs.undo(db); refs.undo(src);
                                    if (res >= 0) {
                                        LONGLONG t = 0, d = 0;
                                        s->GetSampleTime(&t);
                                        bool has_dur = s->GetSampleDuration(&d) >= 0;
                                        UINT32 disc = 0;
                                        bool has_disc = s->GetUINT32(MFSampleExtension_Discontinuity, &disc) >= 0 && disc;
                                        GUID k_cp = MFSampleExtension_CleanPoint, k_disc = MFSampleExtension_Discontinuity;
                                        tt::AppCall app;
                                        db->SetCurrentLength(slen);
                                        dst->SetSampleTime(t);
                                        if (has_dur) dst->SetSampleDuration(d);
                                        dst->SetUINT32(k_cp, (is_colorconv() || is_resizer()) ? 0u : 1u);
                                        if (has_disc) dst->SetUINT32(k_disc, 1);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            bool own = !dst;
            {
                tt::UnwindLock l(lock_);
                if (!in_ || !out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            }
            if (dst && !tt_probe_com_iface(dst, 42, true)) return E_INVALIDARG;
            UINT32 align = 1, rate = 1;
            size_t min_bytes = 1u, avail = 0;
            HRESULT prep_hr = S_OK;
            DWORD pre_status = 0;
            for (;;) {
                IMFSample_ *raw_to_stage = nullptr;
                bool stage_for_decoder = false;
                bool done = false;
                uint64_t snap_gen = 0;
                {
                    UnwindLock l(lock_);   /* zero guest COM calls or CallRefs::hold() under lock_ */
                    if (!in_ || !out_) {
                        prep_hr = MF_E_TRANSFORM_TYPE_NOT_SET;
                        done = true;
                    } else if (!dst && is_aacdec()) {
                        prep_hr = E_INVALIDARG;
                        done = true;
                    } else if (!dst && is_wmadec()) {
                        pre_status = 0x300 /* MFT_OUTPUT_DATA_BUFFER_NO_SAMPLE */;
                        prep_hr = MF_E_TRANSFORM_NEED_MORE_INPUT;
                        done = true;
                    } else {
                        if (out_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &align) < 0 || !align) {
                            UINT32 ch = 1, bps = 16;
                            out_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch);
                            out_->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bps);
                            align = ch * (bps / 8u);
                        }
                        out_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
                        if (!align) align = 1;
                        if (!rate) rate = 1;
                        min_bytes = is_mp3dec() ? (size_t)(mp3_first_ ? 624u : 1152u) * align : 1u;
                        while (fifo_size() < min_bytes) {
                            if (!info_->decoder && raw_) {
                                raw_to_stage = take_raw_locked();
                                snap_gen = stream_gen_;
                                stage_for_decoder = false;
                                break;
                            }
                            if (info_->decoder && (is_mp3dec() || is_wmadec()) && raw_ && !raw_has_buf_) {
                                raw_to_stage = take_raw_locked();
                                snap_gen = stream_gen_;
                                stage_for_decoder = true;
                                break;
                            }
                            HRESULT hr = next_audio_to_fifo_locked(nullptr);
                            if (hr < 0) {
                                if (fifo_size()) break;
                                if (is_aacdec() && hr == MF_E_TRANSFORM_NEED_MORE_INPUT)
                                    pre_status = 0x300 /* MFT_OUTPUT_DATA_BUFFER_NO_SAMPLE */;
                                prep_hr = hr;
                                break;
                            }
                        }
                        if (!raw_to_stage) {
                            if (prep_hr >= 0) avail = is_mp3dec() ? std::min<size_t>(fifo_size(), min_bytes) : fifo_size();
                            done = true;
                        }
                    }
                }
                if (done) break;
                refs.hold(raw_to_stage, guest_rel_unk);
                StagedRaw staged;
                stage_raw_1d(raw_to_stage, refs, &staged);
                refs.undo(raw_to_stage);
                if (!stage_for_decoder) {
                    UnwindLock l(lock_);
                    if (!in_ || !out_) { prep_hr = MF_E_TRANSFORM_TYPE_NOT_SET; break; }
                    if (stream_gen_ != snap_gen) continue;
                    HRESULT hr = next_audio_to_fifo_locked(&staged);
                    if (hr < 0) {
                        if (fifo_size()) { avail = is_mp3dec() ? std::min<size_t>(fifo_size(), min_bytes) : fifo_size(); break; }
                        prep_hr = hr;
                        break;
                    }
                } else {
                    UnwindLock l(lock_);
                    if (!in_ || !out_) { prep_hr = MF_E_TRANSFORM_TYPE_NOT_SET; break; }
                    if (stream_gen_ != snap_gen) continue;
                    if (staged.oom) {
                        prep_hr = E_OUTOFMEMORY;
                        break;
                    } else if (staged.valid) {
                        raw_buf_ = std::move(staged.buf);
                        raw_ts_ = staged.ts;
                        raw_dur_ = staged.dur;
                        raw_has_ts_ = staged.has_ts;
                        raw_has_dur_ = staged.has_dur;
                        raw_has_buf_ = true;
                        mp3_pos_ = 0;
                    } else {
                        clear_raw_buf_locked();
                        mp3_pos_ = 0;
                        if (draining_ && dec_) av.avcodec_send_packet(dec_, nullptr);
                    }
                }
            }
            if (pre_status && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), pre_status)) return E_POINTER;
            if (prep_hr < 0) {
                res = prep_hr;
            } else {
                IMFMediaBuffer_ *db = nullptr;
                HRESULT mk = S_OK;   /* no memory for our own sample: an error, not a crash */
                if (own && (mk = tt_mf_create_sample(&dst)) >= 0 && (refs.hold(dst), mk = tt_mf_create_memory_buffer((DWORD)avail, &db)) >= 0) dst->AddBuffer(db);
                else if (!own) {
                    HRESULT chr;
                    { tt::AppCall app; chr = dst->ConvertToContiguousBuffer(&db); }
                    if (chr < 0 || !db) { db = nullptr; mk = E_INVALIDARG; }
                    else if (!tt_probe_com_iface(db, 8, true)) { tt::com_release_safe(db); db = nullptr; mk = E_INVALIDARG; }
                }
                if (db) {
                    if (own) refs.hold(db);
                    else refs.hold(db, guest_rel_unk);
                }
                BYTE *dp = nullptr; DWORD dmax = 0;
                HRESULT lhr = E_FAIL;
                if (mk >= 0 && db) { tt::AppCall app; lhr = db->Lock(&dp, &dmax, nullptr); }
                if (mk < 0 || !db || lhr < 0) {
                    res = mk < 0 ? mk : E_FAIL;
                } else {
                    if (own) refs.locked(db);
                    else refs.hold(db, guest_unlock_buf);
                    FallibleBytes out_bytes;
                    DWORD take = 0;
                    LONGLONG sample_ts = 0, dur = 0;
                    bool had_discont = false, incomplete = false, empty_fifo = false, oom = false, bad_ptr = false;
                    size_t peek_take = 0;
                    {
                        tt::UnwindLock l(lock_);
                        size_t cur_avail = is_mp3dec() ? std::min<size_t>(fifo_size(), min_bytes) : fifo_size();
                        empty_fifo = (cur_avail == 0);
                        peek_take = std::min<size_t>(cur_avail, dmax / align * align);
                    }
                    if (peek_take && !dp) {
                        bad_ptr = true;
                    } else if (peek_take) {
                        tt::UnwindLock l(lock_);
                        size_t cur_avail = is_mp3dec() ? std::min<size_t>(fifo_size(), min_bytes) : fifo_size();
                        empty_fifo = (cur_avail == 0);
                        take = (DWORD)std::min<size_t>(cur_avail, dmax / align * align);
                        if (take) {
                            if (!out_bytes.resize(take)) {
                                oom = true;
                                take = 0;
                            } else {
                                memcpy(out_bytes.data(), fifo_.data() + fifo_head_, take);
                                sample_ts = fifo_ts_;
                                dur = ((LONGLONG)(take / align) * 10000000 + (LONGLONG)(rate / 2)) / (LONGLONG)rate;
                                had_discont = discontinuity_;
                                discontinuity_ = false;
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
                                if (fifo_size() == 0) conv_.next_ts = fifo_ts_;
                                bool flushed_tail = is_resampler() && resampler_flushed_sample_;
                                if (flushed_tail && fifo_size() == 0) resampler_flushed_sample_ = false;
                                incomplete = fifo_size() || ((is_mp3dec() || is_wmadec()) && (raw_ || raw_has_buf_ || output_ready())) || flushed_tail;
                            }
                        }
                    }
                    if (take && !bad_ptr) {
                        if (!dp) {
                            bad_ptr = true;
                        } else {
                            uint8_t *out_p = out_bytes.release();
                            {
                                tt::UnwindUndo out_u(out_p, free);
                                memcpy(dp, out_p, take);
                            }
                            free(out_p);
                        }
                    }
                    out_bytes.free_now();   /* freed before guest Unlock/SetCurrentLength (SEH-safe) */
                    refs.undo(db);
                    if (oom) {
                        res = E_OUTOFMEMORY;
                    } else if (bad_ptr) {
                        res = E_POINTER;
                    } else {
                        {
                            GUID k_cp = MFSampleExtension_CleanPoint, k_disc = MFSampleExtension_Discontinuity;
                            tt::AppCall app;
                            db->SetCurrentLength(take);
                            if (take) {
                                dst->SetSampleTime(sample_ts);
                                dst->SetSampleDuration(dur);
                                dst->SetUINT32(k_cp, 1);
                                if (had_discont) dst->SetUINT32(k_disc, 1);
                            }
                        }
                        if (!take) {
                            res = empty_fifo ? MF_E_TRANSFORM_NEED_MORE_INPUT : MF_E_BUFFERTOOSMALL;
                        } else {
                            if (incomplete && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), (uint32_t)MFT_OUTPUT_DATA_BUFFER_INCOMPLETE)) {
                                res = E_POINTER;
                            } else if (own) {
                                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(&bufs[0].pSample), dst)) res = E_POINTER;
                                else refs.give(dst);
                            }
                        }
                    }
                }
            }
        }
        return res;
    }
};

TT_GUID(IID_IMediaObject_mft, 0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
TT_GUID(IID_IPropertyBag_mft, 0x55272a00, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
TT_GUID(IID_IWMResizerProps_mft, 0x57665d4c, 0x0414, 0x4faa, 0x90, 0x5b, 0x10, 0xe5, 0x46, 0xf8, 0x1c, 0x33);
TT_GUID(FORMAT_WaveFormatEx_mft, 0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(FORMAT_VideoInfo_mft, 0x05589f80, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(FORMAT_VideoInfo2_mft, 0xf72a76a0, 0xeb0a, 0x11d0, 0xac, 0xe4, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba);

struct __attribute__((packed)) WFX_ {
    WORD tag, ch;
    DWORD sr, abps;
    WORD ba, bps, cb;
};
static_assert(sizeof(WFX_) == 18, "WAVEFORMATEX ABI size");

struct RECT_mft { int32_t left, top, right, bottom; };
struct BITMAPINFOHEADER_mft {
    DWORD biSize;
    int32_t biWidth, biHeight;
    WORD biPlanes, biBitCount;
    DWORD biCompression, biSizeImage;
    int32_t biXPelsPerMeter, biYPelsPerMeter;
    DWORD biClrUsed, biClrImportant;
};
struct VIDEOINFOHEADER_mft {
    RECT_mft rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER_mft bmiHeader;
};
struct VIDEOINFOHEADER2_mft {
    RECT_mft rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    DWORD dwInterlaceFlags, dwCopyProtectFlags, dwPictAspectRatioX, dwPictAspectRatioY, dwControlFlags, dwReserved2;
    BITMAPINFOHEADER_mft bmiHeader;
};
static_assert(sizeof(BITMAPINFOHEADER_mft) == 40, "BITMAPINFOHEADER ABI size");
static_assert(sizeof(VIDEOINFOHEADER_mft) == 88, "VIDEOINFOHEADER ABI size");
static_assert(sizeof(VIDEOINFOHEADER2_mft) == 112, "VIDEOINFOHEADER2 ABI size");

static void *co_task_alloc_mft(size_t sz) { return tt_CoTaskMemAlloc(sz); }

static HRESULT copy_stored_dmo_mt(const DMO_MEDIA_TYPE_ &src, const tt::TryBuf &fmt, DMO_MEDIA_TYPE_ *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    DMO_MEDIA_TYPE_ local = src;
    local.pUnk = nullptr;
    local.cbFormat = (ULONG)fmt.size();
    local.pbFormat = nullptr;
    BYTE *p = nullptr;
    if (fmt.size()) {
        p = (BYTE *)co_task_alloc_mft(fmt.size());
        if (!p) return E_OUTOFMEMORY;
        memcpy(p, fmt.data(), fmt.size());
        local.pbFormat = p;
    }
    if (!tt_poke_copy(out, &local, sizeof(local))) {
        if (p) tt_CoTaskMemFree(p);
        return E_POINTER;
    }
    return S_OK;
}

/* Snapshot a guest DMO_MEDIA_TYPE and its format block once to eliminate TOCTOU races. */
static HRESULT snapshot_dmo_mt(const DMO_MEDIA_TYPE_ *pmt, DMO_MEDIA_TYPE_ *out_mt, tt::TryBuf *out_fmt, bool bad_fmt_is_type_err = false)
{
    DMO_MEDIA_TYPE_ snap = {};
    if (!pmt || !tt_peek_copy(&snap, pmt, sizeof(snap))) return E_POINTER;
    *out_fmt = tt::TryBuf();
    if (snap.cbFormat) {
        if (!snap.pbFormat || !tt_mem_readable(snap.pbFormat, snap.cbFormat))
            return bad_fmt_is_type_err ? (HRESULT)0x80040205 : E_POINTER;
        if (!out_fmt->resize(snap.cbFormat))
            return E_OUTOFMEMORY;
        if (!tt_peek_copy(out_fmt->data(), snap.pbFormat, snap.cbFormat)) {
            out_fmt->reset();
            return bad_fmt_is_type_err ? (HRESULT)0x80040205 : E_POINTER;
        }
        snap.pbFormat = (BYTE *)out_fmt->data();
    } else {
        snap.pbFormat = nullptr;
    }
    snap.pUnk = nullptr;
    *out_mt = snap;
    return S_OK;
}

static bool validate_wmv_dmo_video_mt(const DMO_MEDIA_TYPE_ *pmt, bool is_input, LONG *out_w, LONG *out_h, LONGLONG *out_atpf,
                                      size_t *out_extra_off = nullptr, size_t *out_extra_len = nullptr)
{
    if (out_extra_off) *out_extra_off = 0;
    if (out_extra_len) *out_extra_len = 0;
    if (!tt_guid_eq(pmt->majortype, MFMediaType_Video)) return false;
    GUID mf_sub = ds_sub_to_mf_sub(pmt->subtype);
    if (is_input ? !in_list(wmv_avail_in, mf_sub) : !in_list(wmv_avail_out, mf_sub)) return false;
    bool is_v1 = tt_guid_eq(pmt->formattype, FORMAT_VideoInfo_mft);
    bool is_v2 = tt_guid_eq(pmt->formattype, FORMAT_VideoInfo2_mft);
    if (!is_v1 && !is_v2) return false;
    size_t hdr_sz = is_v1 ? sizeof(VIDEOINFOHEADER_mft) : sizeof(VIDEOINFOHEADER2_mft);
    size_t bmi_off = is_v1 ? offsetof(VIDEOINFOHEADER_mft, bmiHeader) : offsetof(VIDEOINFOHEADER2_mft, bmiHeader);
    const BYTE *pb = pmt->pbFormat;
    ULONG cb = pmt->cbFormat;
    if (!pb || cb < hdr_sz) return false;
    BITMAPINFOHEADER_mft bmi = {};
    memcpy(&bmi, pb + bmi_off, sizeof(bmi));
    if (bmi.biSize < sizeof(BITMAPINFOHEADER_mft) || bmi.biSize > cb - bmi_off) return false;
    int64_t abs_h = bmi.biHeight < 0 ? -(int64_t)bmi.biHeight : (int64_t)bmi.biHeight;
    size_t px = 0, rgba_sz = 0;
    if (bmi.biWidth <= 0 || abs_h <= 0 || abs_h > INT32_MAX ||
        !tt::checked_mul((size_t)bmi.biWidth, (size_t)abs_h, &px) ||
        !tt::checked_mul(px, (size_t)4u, &rgba_sz) || rgba_sz > (size_t)INT32_MAX) return false;
    if (is_input && bmi.biCompression == 0) return false;
    if (out_w) *out_w = bmi.biWidth;
    if (out_h) *out_h = (LONG)abs_h;
    if (out_atpf) {
        LONGLONG atpf = 0;
        memcpy(&atpf, pb + offsetof(VIDEOINFOHEADER_mft, AvgTimePerFrame), sizeof(atpf));
        *out_atpf = atpf;
    }
    size_t end_bmi = bmi_off + (size_t)bmi.biSize;
    if (cb > end_bmi) {
        if (out_extra_off) *out_extra_off = end_bmi;
        if (out_extra_len) *out_extra_len = (size_t)cb - end_bmi;
    }
    return true;
}

static HRESULT mf_to_dmo_mt(IMFMediaType_ *mt, DMO_MEDIA_TYPE_ *out)
{
    if (!out) return S_OK;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    DMO_MEDIA_TYPE_ local = {};
    mt->GetGUID(MF_MT_MAJOR_TYPE, &local.majortype);
    mt->GetGUID(MF_MT_SUBTYPE, &local.subtype);
    UINT32 v = 0;
    if (mt->GetUINT32(MF_MT_FIXED_SIZE_SAMPLES, &v) >= 0) local.bFixedSizeSamples = v ? TRUE : FALSE;
    if (mt->GetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, &v) >= 0) local.bTemporalCompression = v ? FALSE : TRUE;
    if (mt->GetUINT32(MF_MT_SAMPLE_SIZE, &v) >= 0) local.lSampleSize = v;
    if (tt_guid_eq(local.majortype, MFMediaType_Audio)) {
        UINT32 ch = 0, sr = 0, mask = 0, pref = 0;
        if (mt->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) >= 0 && mt->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &sr) >= 0 && ch && sr) {
            bool has_mask = mt->GetUINT32(MF_MT_AUDIO_CHANNEL_MASK, &mask) >= 0;
            static constexpr GUID MF_MT_AUDIO_PREFER_WAVEFORMATEX_ = { 0xa901aaba, 0xe037, 0x458a, { 0xbd, 0xf6, 0x54, 0x5b, 0xe2, 0x07, 0x40, 0x42 } };
            bool prefer_wfx = mt->GetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX_, &pref) >= 0 && pref != 0;
            typedef HRESULT (WINAPI *to_wfx_t)(IMFMediaType_ *, BYTE **, UINT *, UINT);
            static void *to_wfx_s;
            auto pToWfx = (to_wfx_t)tt_cached_builtin(&to_wfx_s, "mfplat", "MFCreateWaveFormatExFromMFMediaType");
            if (pToWfx) {
                BYTE *w = nullptr; UINT sz = 0;
                UINT flags = (has_mask && !prefer_wfx) ? 1u /* ForceExtensible */ : 0u;
                if (pToWfx(mt, &w, &sz, flags) >= 0 && w) {
                    local.formattype = FORMAT_WaveFormatEx_mft;
                    local.cbFormat = sz;
                    local.pbFormat = w;
                }
            }
        }
    } else if (tt_guid_eq(local.majortype, MFMediaType_Video)) {
        static constexpr GUID FORMAT_MFVideoFormat_mft = { 0xaed4ab2d, 0x7326, 0x43cb, { 0x94, 0x64, 0xc8, 0x79, 0xca, 0xb9, 0xc4, 0x3d } };
        typedef HRESULT (WINAPI *init_am_t)(IMFMediaType_ *, GUID, DMO_MEDIA_TYPE_ *);
        static void *init_am_s;
        if (auto pInitAm = (init_am_t)tt_cached_builtin(&init_am_s, "mfplat", "MFInitAMMediaTypeFromMFMediaType"))
            (void)pInitAm(mt, FORMAT_MFVideoFormat_mft, &local);
        local.subtype = mf_sub_to_ds_sub(local.subtype);
    }
    if (!tt_poke_copy(out, &local, sizeof(local))) {
        if (local.pbFormat) tt_CoTaskMemFree(local.pbFormat);
        if (local.pUnk) tt::com_release_safe(local.pUnk);
        return E_POINTER;
    }
    return S_OK;
}

static HRESULT dmo_to_mf_mt(const DMO_MEDIA_TYPE_ *dmt_in, IMFMediaType_ **out)
{
    *out = nullptr;
    if (!dmt_in) return S_OK;
    DMO_MEDIA_TYPE_ dmt = {};
    tt::TryBuf fmt;
    HRESULT shr = snapshot_dmo_mt(dmt_in, &dmt, &fmt);
    if (shr < 0) return shr;
    if ((tt_guid_eq(dmt.majortype, MFMediaType_Video) || tt_guid_eq(dmt.majortype, MFMediaType_Audio)) && dmt.pbFormat && dmt.cbFormat) {
        static constexpr GUID AM_MT_REPR_ = { 0xe2e42ad2, 0x132c, 0x491e, { 0xa2, 0x68, 0x3c, 0x7c, 0x2d, 0xca, 0x18, 0x1f } };
        typedef HRESULT (WINAPI *from_repr_t)(GUID, void *, IMFMediaType_ **);
        static void *from_repr_s;
        if (auto pFromRepr = (from_repr_t)tt_cached_builtin(&from_repr_s, "mfplat", "MFCreateMediaTypeFromRepresentation")) {
            if (pFromRepr(AM_MT_REPR_, (void *)&dmt, out) >= 0 && *out) {
                if (tt_guid_eq(dmt.majortype, MFMediaType_Video))
                    (*out)->SetGUID(MF_MT_SUBTYPE, ds_sub_to_mf_sub(dmt.subtype));
                return S_OK;
            }
        }
    }
    IMFMediaType_ *mt = nullptr;
    HRESULT hr = tt_mf_create_media_type(&mt);
    if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
    mt->SetGUID(MF_MT_MAJOR_TYPE, dmt.majortype);
    mt->SetGUID(MF_MT_SUBTYPE, tt_guid_eq(dmt.majortype, MFMediaType_Video) ? ds_sub_to_mf_sub(dmt.subtype) : dmt.subtype);
    mt->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, dmt.bFixedSizeSamples ? 1 : 0);
    if (dmt.lSampleSize) mt->SetUINT32(MF_MT_SAMPLE_SIZE, dmt.lSampleSize);
    if (tt_guid_eq(dmt.formattype, FORMAT_WaveFormatEx_mft) && dmt.pbFormat && dmt.cbFormat >= sizeof(WFX_)) {
        WFX_ w = {};
        memcpy(&w, dmt.pbFormat, sizeof(w));
        if (w.ch) mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, w.ch);
        if (w.sr) mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, w.sr);
        if (w.abps) mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, w.abps);
        if (w.ba) mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, w.ba);
        if (w.bps) mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, w.bps);
        if (dmt.cbFormat > 18) mt->SetBlob(MF_MT_USER_DATA, dmt.pbFormat + 18, dmt.cbFormat - 18);
    }
    *out = mt;
    return S_OK;
}

class Transform::DmoTearOff final : public IMediaObject_mft {
    Transform *t_;
    uint64_t lock_owner_ = 0;
    LONG lock_depth_ = 0;
    pthread_mutex_t mp3_lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMediaBuffer_ *mp3_in_buf_ = nullptr;
    std::vector<std::vector<BYTE>> mp3_frames_;
    size_t mp3_frame_idx_ = 0;
    LONGLONG mp3_pts_ = 0;
    LONGLONG max_latency_ = 0;
    static uint64_t self_tid() { return tt_cur_fiber_id_get(); }
    void release_mp3_state()
    {
        IMediaBuffer_ *drop = nullptr;
        {
            tt::SysvScopedLock l(mp3_lock_);
            drop = mp3_in_buf_;
            mp3_in_buf_ = nullptr;
            mp3_frames_.clear();
            mp3_frame_idx_ = 0;
        }
        if (drop) drop->Release();
    }
public:
    explicit DmoTearOff(Transform *t) : t_(t) {}
    ~DmoTearOff()
    {
        release_mp3_state();
        uint64_t me = self_tid();
        if (__atomic_load_n(&lock_owner_, __ATOMIC_ACQUIRE) == me) {
            while (lock_depth_ > 0) {
                if (--lock_depth_ == 0) __atomic_store_n(&lock_owner_, (uint64_t)0, __ATOMIC_RELEASE);
                if (t_->lock_.owned_by_self()) t_->lock_.unlock();
            }
        }
        pthread_mutex_destroy(&mp3_lock_);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return t_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return t_->AddRef(); }
    ULONG WINAPI Release() override { return t_->Release(); }
    HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override { return t_->GetStreamCount(in, out); }
    HRESULT WINAPI GetInputStreamInfo(DWORD idx, DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        if (idx) return (HRESULT)0x80040201;
        uint32_t v = t_->is_mp3dec() ? 0u : (0x1u /* DMO_INPUT_STREAMF_WHOLE_SAMPLES */ | 0x2u /* DMO_INPUT_STREAMF_SINGLE_SAMPLE_PER_BUFFER */);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetOutputStreamInfo(DWORD idx, DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        if (idx) return (HRESULT)0x80040201;
        uint32_t v = t_->is_mp3dec() ? 0u : (0x1u | 0x2u | 0x4u);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetInputType(DWORD idx, DWORD type_idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (t_->is_mp3dec()) {
            if (type_idx >= 1) return (HRESULT)0x80040206;
            if (!pmt) return S_OK;
            DMO_MEDIA_TYPE_ mt{};
            if (!tt_mem_writable(pmt, sizeof(*pmt)) || !tt_peek_copy(&mt, pmt, sizeof(mt))) return E_POINTER;
            mt.majortype = MFMediaType_Audio;
            mt.subtype = MFAudioFormat_MP3;
            mt.formattype = {};
            mt.pUnk = nullptr;
            mt.cbFormat = 0;
            mt.pbFormat = nullptr;
            return tt_poke_copy(pmt, &mt, sizeof(mt)) ? S_OK : E_POINTER;
        }
        if (t_->is_wmvdec()) {
            DWORD n = 0;
            while (wmv_avail_in[n]) n++;
            if (type_idx >= n) return (HRESULT)0x80040206;
            if (!pmt) return S_OK;
            DMO_MEDIA_TYPE_ mt{};
            mt.majortype = MFMediaType_Video;
            mt.subtype = *wmv_avail_in[type_idx];
            mt.bTemporalCompression = TRUE;
            return tt_poke_copy(pmt, &mt, sizeof(mt)) ? S_OK : E_POINTER;
        }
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
        if (t_->is_wmvdec()) {
            /* Win11 26100 CWMVDecMediaObject returns S_OK for pmt == NULL regardless of input state or index (transform.c:8373-8395). */
            if (!pmt) return S_OK;
            if (!tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
            UINT32 w = 0, h = 0;
            LONGLONG atpf = 0;
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->in_) return (HRESULT)0x80040203;
                ULONGLONG fs = 0;
                if (t_->geometry_->GetUINT64(MF_MT_FRAME_SIZE, &fs) >= 0) { w = (UINT32)(fs >> 32); h = (UINT32)fs; }
                if (t_->has_dmo_in_mt_ && t_->dmo_in_fmt_.size() >= sizeof(VIDEOINFOHEADER_mft))
                    memcpy(&atpf, t_->dmo_in_fmt_.data() + offsetof(VIDEOINFOHEADER_mft, AvgTimePerFrame), sizeof(atpf));
            }
            DWORD n = 0;
            while (wmv_avail_out[n]) n++;
            if (type_idx >= n) return (HRESULT)0x80040206;
            const GUID mf_sub = *wmv_avail_out[type_idx];
            const GUID ds_sub = mf_sub_to_ds_sub(mf_sub);
            UINT32 img_sz = calc_vp_image_size(mf_sub, w, h);
            if (!img_sz) {
                uint64_t sz64 = (uint64_t)w * (uint64_t)h * 3ull / 2ull;
                img_sz = sz64 > 0xFFFFFFFFu ? 0xFFFFFFFFu : (UINT32)sz64;
            }
            WORD bpp = 12; DWORD comp = ds_sub.d1; DWORD extra = 0; DWORD clr_used = 0;
            if (tt_guid_eq(mf_sub, MFVideoFormat_RGB32)) { bpp = 32; comp = 0; }
            else if (tt_guid_eq(mf_sub, MFVideoFormat_RGB24)) { bpp = 24; comp = 0; }
            else if (tt_guid_eq(mf_sub, MFVideoFormat_RGB565_)) { bpp = 16; comp = 3; extra = 12; }
            else if (tt_guid_eq(mf_sub, MFVideoFormat_RGB555_)) { bpp = 16; comp = 0; }
            else if (tt_guid_eq(mf_sub, MFVideoFormat_RGB8_)) { bpp = 8; comp = 0; extra = 256 * 4; clr_used = 226; }
            else if (tt_guid_eq(mf_sub, MFVideoFormat_YUY2) || tt_guid_eq(mf_sub, MFVideoFormat_UYVY_) || tt_guid_eq(mf_sub, MFVideoFormat_YVYU_)) { bpp = 16; }
            DMO_MEDIA_TYPE_ local = {};
            local.majortype = MFMediaType_Video;
            local.subtype = ds_sub;
            local.bFixedSizeSamples = TRUE;
            local.lSampleSize = img_sz;
            local.formattype = FORMAT_VideoInfo_mft;
            const ULONG cb = (ULONG)(sizeof(VIDEOINFOHEADER_mft) + extra);
            local.cbFormat = cb;
            BYTE *buf = (BYTE *)co_task_alloc_mft(cb);
            if (!buf) return E_OUTOFMEMORY;
            memset(buf, 0, cb);
            VIDEOINFOHEADER_mft vih = {};
            vih.rcSource.right = (int32_t)w; vih.rcSource.bottom = (int32_t)h;
            vih.rcTarget.right = (int32_t)w; vih.rcTarget.bottom = (int32_t)h;
            vih.AvgTimePerFrame = atpf;
            vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER_mft);
            vih.bmiHeader.biWidth = (int32_t)w;
            vih.bmiHeader.biHeight = (int32_t)h;
            vih.bmiHeader.biPlanes = 1;
            vih.bmiHeader.biBitCount = bpp;
            vih.bmiHeader.biCompression = comp;
            vih.bmiHeader.biSizeImage = img_sz;
            vih.bmiHeader.biClrUsed = clr_used;
            vih.bmiHeader.biClrImportant = clr_used;
            memcpy(buf, &vih, sizeof(vih));
            if (extra == 12) {
                DWORD masks[3] = { 0xF800u, 0x07E0u, 0x001Fu };
                memcpy(buf + sizeof(vih), masks, sizeof(masks));
            }
            local.pbFormat = buf;
            if (!tt_poke_copy(pmt, &local, sizeof(local))) {
                tt_CoTaskMemFree(buf);
                return E_POINTER;
            }
            return S_OK;
        }
        if (t_->is_mp3dec()) {
            UINT32 in_ch = 0, in_sr = 0;
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->in_) return (HRESULT)0x80040203;
                t_->geometry_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &in_ch);
                t_->geometry_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &in_sr);
            }
            DWORD total = (in_ch >= 2) ? 4u : 2u;
            if (type_idx >= total) return (HRESULT)0x80040206;
            if (!pmt) return S_OK;
            DMO_MEDIA_TYPE_ local = {};
            if (!tt_peek_copy(&local, pmt, sizeof(local)) || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
            WORD ch = (in_ch >= 2 && type_idx < 2) ? 2 : 1;
            WORD bps = (type_idx % 2 == 0) ? 16 : 8;
            WORD ba = (WORD)(ch * (bps / 8));
            WFX_ w = { 1 /* WAVE_FORMAT_PCM */, ch, in_sr, in_sr * ba, ba, bps, 0 };
            BYTE *buf = (BYTE *)co_task_alloc_mft(sizeof(w));
            if (!buf) return E_OUTOFMEMORY;
            memcpy(buf, &w, sizeof(w));
            local.majortype = MFMediaType_Audio;
            local.subtype = MFAudioFormat_PCM;
            local.formattype = FORMAT_WaveFormatEx_mft;
            local.pUnk = nullptr;
            local.cbFormat = sizeof(w);
            local.pbFormat = buf;
            if (!tt_poke_copy(pmt, &local, sizeof(local))) {
                tt_CoTaskMemFree(buf);
                return E_POINTER;
            }
            return S_OK;
        }
        if (t_->is_wmadec()) {
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->in_) return (HRESULT)0x80040203;
            }
            if (type_idx >= 1) return (HRESULT)0x80040206;
            type_idx = 1; /* WMA DMO enumerates PCM16 (index 1 in MFT) as its single output type */
        }
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = t_->GetOutputAvailableType(0, type_idx, &mt);
        if (hr < 0) return hr == MF_E_NO_MORE_TYPES ? (HRESULT)0x80040206 : (hr == MF_E_TRANSFORM_TYPE_NOT_SET ? (HRESULT)0x80040203 : hr);
        if (pmt) {
            DMO_MEDIA_TYPE_ local = {}, prev = {};
            if (!tt_mem_writable(pmt, sizeof(*pmt))) { mt->Release(); return E_POINTER; }
            bool preserve = t_->is_mp3dec() && tt_peek_copy(&prev, pmt, sizeof(prev));
            hr = mf_to_dmo_mt(mt, &local);
            if (hr >= 0) {
                if (preserve) {
                    local.bFixedSizeSamples = prev.bFixedSizeSamples;
                    local.bTemporalCompression = prev.bTemporalCompression;
                    local.lSampleSize = prev.lSampleSize;
                }
                if (!tt_poke_copy(pmt, &local, sizeof(local))) {
                    if (local.pbFormat) tt_CoTaskMemFree(local.pbFormat);
                    if (local.pUnk) tt::com_release_safe(local.pUnk);
                    hr = E_POINTER;
                }
            }
        }
        mt->Release();
        return hr;
    }
    HRESULT WINAPI SetInputType(DWORD idx, const DMO_MEDIA_TYPE_ *pmt, DWORD flags) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (t_->is_wmvdec()) {
            if (!pmt) {
                if (flags & 2u /* DMO_SET_TYPEF_CLEAR */) return t_->SetInputType(0, nullptr, 0);
                return (HRESULT)0x80040205; /* DMO_E_TYPE_NOT_ACCEPTED */
            }
            DMO_MEDIA_TYPE_ dmt = {};
            tt::TryBuf fmt;
            HRESULT shr = snapshot_dmo_mt(pmt, &dmt, &fmt, true);
            if (shr < 0) return shr;
            LONG w = 0, h = 0; LONGLONG atpf = 0; size_t extra_off = 0, extra_len = 0;
            if (!validate_wmv_dmo_video_mt(&dmt, true, &w, &h, &atpf, &extra_off, &extra_len)) return (HRESULT)0x80040205;
            if (flags & 2u /* DMO_SET_TYPEF_CLEAR */) return t_->SetInputType(0, nullptr, 0);
            IMFMediaType_ *mt = nullptr;
            if (tt_mf_create_media_type(&mt) < 0 || !mt) return E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            mt->SetGUID(MF_MT_SUBTYPE, ds_sub_to_mf_sub(dmt.subtype));
            mt->SetUINT64(MF_MT_FRAME_SIZE, ((ULONGLONG)(UINT32)w << 32) | (UINT32)h);
            if (atpf > 0 && atpf <= 0xFFFFFFFFLL) mt->SetUINT64(MF_MT_FRAME_RATE, ((ULONGLONG)10000000 << 32) | (UINT32)atpf);
            if (extra_len > 0) mt->SetBlob(MF_MT_USER_DATA, dmt.pbFormat + extra_off, (UINT32)extra_len);
            HRESULT hr = t_->SetInputType(0, mt, (flags & 1) ? (DWORD)MFT_SET_TYPE_TEST_ONLY : 0u);
            mt->Release();
            if (hr >= 0 && !(flags & 1)) {
                tt::UnwindLock l(t_->lock_);
                t_->dmo_in_mt_ = dmt;
                t_->dmo_in_mt_.pUnk = nullptr;
                t_->dmo_in_mt_.pbFormat = nullptr;
                t_->dmo_in_fmt_.swap(fmt);
                t_->has_dmo_in_mt_ = true;
            }
            return hr == MF_E_INVALIDMEDIATYPE ? (HRESULT)0x80040205 : hr;
        }
        if (t_->is_mp3dec()) {
            if (flags == 2u /* DMO_SET_TYPEF_CLEAR */) {
                release_mp3_state();
                return t_->SetInputType(0, nullptr, 0);
            }
            if (flags & 2u) return E_INVALIDARG;
            if (!pmt) return E_POINTER;
            if (flags & ~3u) return E_INVALIDARG;
            DMO_MEDIA_TYPE_ dmt = {};
            tt::TryBuf fmt;
            HRESULT shr = snapshot_dmo_mt(pmt, &dmt, &fmt);
            if (shr < 0) return shr;
            if (!tt_guid_eq(dmt.majortype, MFMediaType_Audio) || !tt_guid_eq(dmt.subtype, MFAudioFormat_MP3) ||
                !tt_guid_eq(dmt.formattype, FORMAT_WaveFormatEx_mft) || !dmt.pbFormat || dmt.cbFormat < sizeof(WFX_))
                return (HRESULT)0x80040205;
            WFX_ w = {};
            memcpy(&w, dmt.pbFormat, sizeof(w));
            if (w.ch == 0 || w.ch > 2 || !w.sr) return (HRESULT)0x80040205;
            IMFMediaType_ *mt = nullptr;
            if (tt_mf_create_media_type(&mt) < 0 || !mt) return E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
            mt->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_MP3);
            mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, w.ch);
            mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, w.sr);
            if (w.abps) mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, w.abps);
            if (w.ba) mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, w.ba);
            if (w.bps) mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, w.bps);
            if (dmt.cbFormat > sizeof(WFX_)) mt->SetBlob(MF_MT_USER_DATA, dmt.pbFormat + sizeof(WFX_), dmt.cbFormat - (UINT32)sizeof(WFX_));
            HRESULT hr = t_->SetInputType(0, mt, (flags & 1) ? (DWORD)MFT_SET_TYPE_TEST_ONLY : 0u);
            mt->Release();
            if (hr >= 0 && !(flags & 1)) {
                release_mp3_state();
                tt::UnwindLock l(t_->lock_);
                t_->dmo_in_mt_ = dmt;
                t_->dmo_in_mt_.pUnk = nullptr;
                t_->dmo_in_mt_.pbFormat = nullptr;
                t_->dmo_in_fmt_.swap(fmt);
                t_->has_dmo_in_mt_ = true;
            }
            return hr == MF_E_INVALIDMEDIATYPE ? (HRESULT)0x80040205 : hr;
        }
        if (flags == 2u /* DMO_SET_TYPEF_CLEAR */) return t_->SetInputType(0, nullptr, 0);
        if (flags & 2u) return E_INVALIDARG;
        if (!pmt) return E_POINTER;
        if (flags & ~3u) return E_INVALIDARG;
        DMO_MEDIA_TYPE_ dmt = {};
        tt::TryBuf fmt;
        HRESULT shr = snapshot_dmo_mt(pmt, &dmt, &fmt);
        if (shr < 0) return shr;
        if (!t_->info_->video) {
            if (!tt_guid_eq(dmt.majortype, MFMediaType_Audio) || !tt_guid_eq(dmt.formattype, FORMAT_WaveFormatEx_mft) ||
                !dmt.pbFormat || dmt.cbFormat < sizeof(WFX_))
                return (HRESULT)0x80040205;
            if (t_->is_mp3dec()) {
                WFX_ w = {};
                memcpy(&w, dmt.pbFormat, sizeof(w));
                if (w.ch == 0 || w.ch > 2 || !w.sr) return (HRESULT)0x80040205;
            }
        }
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = dmo_to_mf_mt(&dmt, &mt);
        if (hr < 0) return hr;
        if (t_->is_resizer() && tt_guid_eq(dmt.majortype, MFMediaType_Video)) {
            ULONGLONG fs = 0;
            if (mt->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0 || !(fs >> 32) || !(UINT32)fs)
                mt->SetUINT64(MF_MT_FRAME_SIZE, (16ULL << 32) | 16ULL);
        }
        hr = t_->SetInputType(0, mt, (flags & 1) ? (DWORD)MFT_SET_TYPE_TEST_ONLY : 0u);
        mt->Release();
        return hr == MF_E_INVALIDMEDIATYPE ? (HRESULT)0x80040205 : hr;
    }
    HRESULT WINAPI SetOutputType(DWORD idx, const DMO_MEDIA_TYPE_ *pmt, DWORD flags) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (t_->is_wmvdec()) {
            if (!pmt) {
                if (flags & 2u /* DMO_SET_TYPEF_CLEAR */) return t_->SetOutputType(0, nullptr, 0);
                return E_POINTER;
            }
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->in_) return (HRESULT)0x80040203; /* DMO_E_TYPE_NOT_SET */
            }
            DMO_MEDIA_TYPE_ dmt = {};
            tt::TryBuf fmt;
            HRESULT shr = snapshot_dmo_mt(pmt, &dmt, &fmt, true);
            if (shr < 0) return shr;
            LONG w = 0, h = 0; LONGLONG atpf = 0;
            if (!validate_wmv_dmo_video_mt(&dmt, false, &w, &h, &atpf)) return (HRESULT)0x80040205;
            if (flags & 2u /* DMO_SET_TYPEF_CLEAR */) return t_->SetOutputType(0, nullptr, 0);
            IMFMediaType_ *mt = nullptr;
            if (tt_mf_create_media_type(&mt) < 0 || !mt) return E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            mt->SetGUID(MF_MT_SUBTYPE, ds_sub_to_mf_sub(dmt.subtype));
            mt->SetUINT64(MF_MT_FRAME_SIZE, ((ULONGLONG)(UINT32)w << 32) | (UINT32)h);
            HRESULT hr = t_->SetOutputType(0, mt, (flags & 1) ? (DWORD)MFT_SET_TYPE_TEST_ONLY : 0u);
            mt->Release();
            if (hr >= 0 && !(flags & 1)) {
                tt::UnwindLock l(t_->lock_);
                t_->dmo_out_mt_ = dmt;
                t_->dmo_out_mt_.pUnk = nullptr;
                t_->dmo_out_mt_.pbFormat = nullptr;
                t_->dmo_out_fmt_.swap(fmt);
                t_->has_dmo_out_mt_ = true;
            }
            if (hr == MF_E_TRANSFORM_TYPE_NOT_SET) return (HRESULT)0x80040203;
            return hr == MF_E_INVALIDMEDIATYPE ? (HRESULT)0x80040205 : hr;
        }
        if (t_->is_mp3dec()) {
            if (flags == 2u /* DMO_SET_TYPEF_CLEAR */) {
                release_mp3_state();
                {
                    tt::UnwindLock l(t_->lock_);
                    t_->has_dmo_out_mt_ = false;
                    t_->dmo_out_fmt_ = tt::TryBuf();
                }
                return t_->SetOutputType(0, nullptr, 0);
            }
            if (flags & 2u) return E_INVALIDARG;
            if (!pmt) return E_POINTER;
            if (flags & ~3u) return E_INVALIDARG;
            DMO_MEDIA_TYPE_ dmt = {};
            tt::TryBuf fmt;
            HRESULT shr = snapshot_dmo_mt(pmt, &dmt, &fmt);
            if (shr < 0) return shr;
            UINT32 in_ch = 0, in_sr = 0;
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->in_) return (HRESULT)0x80040203;
                t_->geometry_->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &in_ch);
                t_->geometry_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &in_sr);
            }
            static constexpr GUID ZERO_GUID_ = {};
            if ((!tt_guid_eq(dmt.majortype, ZERO_GUID_) && !tt_guid_eq(dmt.majortype, MFMediaType_Audio)) ||
                (!tt_guid_eq(dmt.subtype, ZERO_GUID_) && !tt_guid_eq(dmt.subtype, MFAudioFormat_PCM)) ||
                !tt_guid_eq(dmt.formattype, FORMAT_WaveFormatEx_mft) || !dmt.pbFormat || dmt.cbFormat < sizeof(WFX_))
                return (HRESULT)0x80040205;
            WFX_ w = {};
            memcpy(&w, dmt.pbFormat, sizeof(w));
            if (!w.ch || !w.sr || (w.bps != 8 && w.bps != 16 && w.bps != 32)) return (HRESULT)0x80040205;
            if (in_ch && w.ch > in_ch) return E_INVALIDARG;
            if (w.ba != w.ch * (w.bps / 8) || (uint64_t)w.abps != (uint64_t)w.sr * (uint64_t)w.ba) return E_INVALIDARG;
            if (in_sr && w.sr != in_sr && (uint64_t)w.sr * 2ull != (uint64_t)in_sr && (uint64_t)w.sr * 4ull != (uint64_t)in_sr) return (HRESULT)0x80040205;
            IMFMediaType_ *mt = nullptr;
            if (tt_mf_create_media_type(&mt) < 0 || !mt) return E_OUTOFMEMORY;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
            mt->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_PCM);
            mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, w.ch);
            mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, w.sr);
            mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, w.abps);
            mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, w.ba);
            mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, w.bps);
            HRESULT hr = t_->SetOutputType(0, mt, (flags & 1) ? (DWORD)MFT_SET_TYPE_TEST_ONLY : 0u);
            mt->Release();
            if (hr >= 0 && !(flags & 1)) {
                tt::UnwindLock l(t_->lock_);
                t_->dmo_out_mt_ = dmt;
                t_->dmo_out_mt_.pUnk = nullptr;
                t_->dmo_out_mt_.pbFormat = nullptr;
                t_->dmo_out_fmt_.swap(fmt);
                t_->has_dmo_out_mt_ = true;
            }
            if (hr == MF_E_TRANSFORM_TYPE_NOT_SET) return (HRESULT)0x80040203;
            return hr == MF_E_INVALIDMEDIATYPE ? (HRESULT)0x80040205 : hr;
        }
        if (flags == 2u /* DMO_SET_TYPEF_CLEAR */) return t_->SetOutputType(0, nullptr, 0);
        if (flags & 2u) return E_INVALIDARG;
        if (!pmt) return E_POINTER;
        if (flags & ~3u) return E_INVALIDARG;
        DMO_MEDIA_TYPE_ dmt = {};
        tt::TryBuf fmt;
        HRESULT shr = snapshot_dmo_mt(pmt, &dmt, &fmt);
        if (shr < 0) return shr;
        if (!t_->info_->video) {
            if (!tt_guid_eq(dmt.majortype, MFMediaType_Audio) || !tt_guid_eq(dmt.formattype, FORMAT_WaveFormatEx_mft) ||
                !dmt.pbFormat || dmt.cbFormat < sizeof(WFX_))
                return (HRESULT)0x80040205;
        }
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = dmo_to_mf_mt(&dmt, &mt);
        if (hr < 0) return hr;
        if (t_->is_resizer() && tt_guid_eq(dmt.majortype, MFMediaType_Video)) {
            ULONGLONG fs = 0;
            if (mt->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0 || !(fs >> 32) || !(UINT32)fs)
                mt->SetUINT64(MF_MT_FRAME_SIZE, (16ULL << 32) | 16ULL);
        }
        hr = t_->SetOutputType(0, mt, (flags & 1) ? (DWORD)MFT_SET_TYPE_TEST_ONLY : 0u);
        mt->Release();
        if (hr == MF_E_TRANSFORM_TYPE_NOT_SET) return (HRESULT)0x80040203;
        return hr == MF_E_INVALIDMEDIATYPE ? (HRESULT)0x80040205 : hr;
    }
    HRESULT WINAPI GetInputCurrentType(DWORD idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (t_->is_wmvdec() || t_->is_mp3dec()) {
            if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
            bool has_dmo = false;
            DMO_MEDIA_TYPE_ dmo_mt = {};
            tt::TryBuf dmo_fmt;
            bool oom = false;
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->in_) return (HRESULT)0x80040203;
                if (t_->has_dmo_in_mt_) {
                    has_dmo = true;
                    dmo_mt = t_->dmo_in_mt_;
                    if (t_->dmo_in_fmt_.size() && !dmo_fmt.append(t_->dmo_in_fmt_.data(), t_->dmo_in_fmt_.size())) oom = true;
                }
            }
            if (oom) return E_OUTOFMEMORY;
            if (has_dmo) return copy_stored_dmo_mt(dmo_mt, dmo_fmt, pmt);
        }
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = t_->GetInputCurrentType(0, &mt);
        if (hr < 0) return hr == MF_E_TRANSFORM_TYPE_NOT_SET ? (HRESULT)0x80040203 : hr;
        if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) { mt->Release(); return E_POINTER; }
        hr = mf_to_dmo_mt(mt, pmt);
        mt->Release();
        return hr;
    }
    HRESULT WINAPI GetOutputCurrentType(DWORD idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (t_->is_wmvdec() || t_->is_mp3dec()) {
            if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
            bool has_dmo = false;
            DMO_MEDIA_TYPE_ dmo_mt = {};
            tt::TryBuf dmo_fmt;
            bool oom = false;
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->out_) return (HRESULT)0x80040203;
                if (t_->has_dmo_out_mt_) {
                    has_dmo = true;
                    dmo_mt = t_->dmo_out_mt_;
                    if (t_->dmo_out_fmt_.size() && !dmo_fmt.append(t_->dmo_out_fmt_.data(), t_->dmo_out_fmt_.size())) oom = true;
                }
            }
            if (oom) return E_OUTOFMEMORY;
            if (has_dmo) return copy_stored_dmo_mt(dmo_mt, dmo_fmt, pmt);
        }
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = t_->GetOutputCurrentType(0, &mt);
        if (hr < 0) return hr == MF_E_TRANSFORM_TYPE_NOT_SET ? (HRESULT)0x80040203 : hr;
        if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) { mt->Release(); return E_POINTER; }
        hr = mf_to_dmo_mt(mt, pmt);
        mt->Release();
        return hr;
    }
    HRESULT WINAPI GetInputSizeInfo(DWORD idx, DWORD *size, DWORD *max_lookahead, DWORD *align) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (!size || !max_lookahead || !align ||
            !tt_mem_writable(size, sizeof(*size)) ||
            !tt_mem_writable(max_lookahead, sizeof(*max_lookahead)) ||
            !tt_mem_writable(align, sizeof(*align)))
            return E_POINTER;
        if (t_->is_mp3dec()) {
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->in_ || !t_->out_) return (HRESULT)0x80040203;
            }
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), 0u) ||
                !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(align), 1u))
                return E_POINTER;
            return S_OK;
        }
        MFT_INPUT_STREAM_INFO_ info = {};
        HRESULT hr = t_->GetInputStreamInfo(0, &info);
        if (hr < 0) return hr == MF_E_TRANSFORM_TYPE_NOT_SET ? (HRESULT)0x80040203 : hr;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), info.cbSize ? info.cbSize : 1u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(max_lookahead), info.cbMaxLookahead) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(align), info.cbAlignment ? info.cbAlignment : 1u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetOutputSizeInfo(DWORD idx, DWORD *size, DWORD *align) override
    {
        if (t_->is_wmvdec() || t_->is_mp3dec()) {
            if (idx) return (HRESULT)0x80040201;
            if (!size || !align || !tt_mem_writable(size, sizeof(*size)) || !tt_mem_writable(align, sizeof(*align)))
                return E_POINTER;
        } else {
            if (!size || !align || !tt_mem_writable(size, sizeof(*size)) || !tt_mem_writable(align, sizeof(*align)))
                return E_POINTER;
            if (idx) return (HRESULT)0x80040201;
        }
        if (t_->is_mp3dec()) {
            UINT32 bps = 16;
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->in_ || !t_->out_) return (HRESULT)0x80040203;
                t_->out_->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bps);
            }
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), 2u * 1152u * (bps / 8u)) ||
                !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(align), 1u))
                return E_POINTER;
            return S_OK;
        }
        MFT_OUTPUT_STREAM_INFO_ info = {};
        HRESULT hr = t_->GetOutputStreamInfo(0, &info);
        if (hr < 0) return hr == MF_E_TRANSFORM_TYPE_NOT_SET ? (HRESULT)0x80040203 : hr;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), info.cbSize ? info.cbSize : 4608u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(align), info.cbAlignment ? info.cbAlignment : 1u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetInputMaxLatency(DWORD idx, LONGLONG *max_lat) override
    {
        if (idx) return (HRESULT)0x80040201;
        if (!max_lat || !tt_mem_writable(max_lat, sizeof(*max_lat))) return E_POINTER;
        LONGLONG lat;
        {
            tt::UnwindLock l(t_->lock_);
            lat = max_latency_;
        }
        uint64_t u = (uint64_t)lat;
        uint32_t *dst = reinterpret_cast<uint32_t *>(max_lat);
        if (!tt::com_poke_u32_ms(dst, (uint32_t)u) || !tt::com_poke_u32_ms(dst + 1, (uint32_t)(u >> 32)))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetInputMaxLatency(DWORD idx, LONGLONG max_lat) override
    {
        if (idx) return (HRESULT)0x80040201;
        tt::UnwindLock l(t_->lock_);
        max_latency_ = max_lat;
        return S_OK;
    }
    HRESULT WINAPI Flush() override
    {
        if (t_->is_mp3dec()) {
            release_mp3_state();
            tt::SysvScopedLock l(mp3_lock_);
            mp3_pts_ = 0;
        }
        return t_->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
    }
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
        tt::CallRefs self_refs;
        t_->pin_self(self_refs);
        if (t_->is_mp3dec()) {
            tt::SysvScopedLock l(mp3_lock_);
            if (mp3_in_buf_ || mp3_frame_idx_ < mp3_frames_.size())
                return (HRESULT)0x80040204;
        }
        if (!tt_probe_com_iface(buf, 6, true)) return E_INVALIDARG;
        BYTE *p = nullptr; DWORD len = 0;
        HRESULT hr;
        { tt::AppCall app; hr = buf->GetBufferAndLength(&p, &len); }
        if (hr < 0) return hr;
        if (len && !p) return E_INVALIDARG;
        IMFSample_ *smp = nullptr;
        IMFMediaBuffer_ *mb = nullptr;
        hr = tt_mf_create_sample(&smp);
        if (hr < 0 || !smp) return E_OUTOFMEMORY;
        hr = tt_mf_create_memory_buffer(len ? len : 1, &mb);
        if (hr < 0 || !mb) { smp->Release(); return E_OUTOFMEMORY; }
        BYTE *dst = nullptr;
        if (len && mb->Lock(&dst, nullptr, nullptr) >= 0) {
            bool ok = tt_peek_copy(dst, p, len);
            mb->Unlock();
            if (!ok) { mb->Release(); smp->Release(); return E_INVALIDARG; }
        }
        mb->SetCurrentLength(len);
        smp->AddBuffer(mb);
        mb->Release();
        if (t_->is_wmvdec()) {
            smp->SetSampleTime(ts);
            smp->SetSampleDuration(dur);
        } else {
            if (flags & 2 /* DMO_INPUT_DATA_BUFFERF_TIME */) smp->SetSampleTime(ts);
            if (flags & 4 /* DMO_INPUT_DATA_BUFFERF_TIMELENGTH */) smp->SetSampleDuration(dur);
        }
        hr = t_->ProcessInput(0, smp, 0);
        smp->Release();
        if (hr >= 0 && t_->is_mp3dec()) {
            { tt::AppCall app; buf->AddRef(); }
            IMediaBuffer_ *old_buf = nullptr;
            {
                tt::SysvScopedLock l(mp3_lock_);
                old_buf = mp3_in_buf_;
                mp3_in_buf_ = buf;
                if (flags & 2) mp3_pts_ = ts;
            }
            tt::com_release_safe(old_buf);
        }
        if (hr == MF_E_TRANSFORM_TYPE_NOT_SET) return (HRESULT)0x80040203;
        if (hr == MF_E_NOTACCEPTING) return (HRESULT)0x80040204;
        return hr;
    }
    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD n, DMO_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) override
    {
        (void)flags;
        if (!bufs || !status || !tt_mem_writable(status, sizeof(*status)) || !tt_mem_writable(bufs, sizeof(*bufs))) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), 0u)) return E_POINTER;
        if (n != 1) return E_INVALIDARG;
        DMO_OUTPUT_DATA_BUFFER_ ob_in{};
        if (!tt_peek_copy(&ob_in, &bufs[0], sizeof(ob_in))) return E_POINTER;
        IMediaBuffer_ *out_buf = ob_in.pBuffer;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), 0u)) return E_POINTER;
        tt::CallRefs self_refs;
        t_->pin_self(self_refs);
        if (t_->is_mp3dec()) {
            auto pull_one = [&]() -> bool {
                MFT_OUTPUT_DATA_BUFFER_ ob = {};
                DWORD mst = 0;
                HRESULT r = t_->ProcessOutput(0, 1, &ob, &mst);
                if (r < 0 || !ob.pSample) { if (ob.pSample) ob.pSample->Release(); return false; }
                IMFMediaBuffer_ *sb = nullptr;
                std::vector<BYTE> frame;
                if (ob.pSample->ConvertToContiguousBuffer(&sb) >= 0 && sb) {
                    BYTE *sp = nullptr; DWORD slen = 0;
                    if (sb->Lock(&sp, nullptr, &slen) >= 0) {
                        if (slen) frame.assign(sp, sp + slen);
                        sb->Unlock();
                    }
                    sb->Release();
                }
                ob.pSample->Release();
                if (frame.empty()) return false;
                tt::SysvScopedLock l(mp3_lock_);
                if (!tt::try_vec_grow(mp3_frames_, mp3_frames_.size() + 1)) return false;
                mp3_frames_.push_back(std::move(frame));
                return true;
            };
            bool has_data = false;
            {
                tt::SysvScopedLock l(mp3_lock_);
                has_data = (mp3_in_buf_ != nullptr || mp3_frame_idx_ < mp3_frames_.size());
            }
            if (!out_buf) {
                uint32_t st = has_data ? 0x01000000u /* O_INCOMPLETE */ : 0u;
                return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), st) ? S_OK : E_POINTER;
            }
            if (!has_data) return S_FALSE;
            if (!tt_probe_com_iface(out_buf, 6, true)) return E_INVALIDARG;
            BYTE *dst = nullptr; DWORD cur = 0, maxl = 0;
            HRESULT mhr, bhr = E_FAIL;
            { tt::AppCall app; mhr = out_buf->GetMaxLength(&maxl); if (mhr >= 0) bhr = out_buf->GetBufferAndLength(&dst, &cur); }
            if (mhr < 0 || bhr < 0 || !dst) return E_INVALIDARG;
            UINT32 out_sr = 48000, out_ba = 1;
            {
                tt::UnwindLock l(t_->lock_);
                if (!t_->in_ || !t_->out_) return (HRESULT)0x80040203;
                t_->out_->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &out_sr);
                t_->out_->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &out_ba);
            }
            if (!out_sr) out_sr = 48000;
            if (!out_ba) out_ba = 1;
            bool need_pull = false;
            {
                tt::SysvScopedLock l(mp3_lock_);
                if (mp3_frame_idx_ >= mp3_frames_.size()) { mp3_frames_.clear(); mp3_frame_idx_ = 0; }
                need_pull = mp3_frames_.empty();
            }
            if (need_pull) pull_one();
            DWORD avail = maxl > cur ? maxl - cur : 0;
            auto *out_bytes = new (std::nothrow) std::vector<BYTE>();
            if (!out_bytes) return E_OUTOFMEMORY;
            self_refs.hold(out_bytes, [](void *x) { delete static_cast<std::vector<BYTE> *>(x); });
            for (;;) {
                bool refill = false;
                {
                    tt::SysvScopedLock l(mp3_lock_);
                    while (mp3_frame_idx_ < mp3_frames_.size()) {
                        const auto &f = mp3_frames_[mp3_frame_idx_];
                        if (f.size() > avail) break;
                        out_bytes->insert(out_bytes->end(), f.begin(), f.end());
                        avail -= (DWORD)f.size();
                        mp3_frame_idx_++;
                        if (mp3_frame_idx_ >= mp3_frames_.size()) {
                            mp3_frames_.clear();
                            mp3_frame_idx_ = 0;
                            refill = true;
                            break;
                        }
                    }
                }
                if (!refill || !pull_one()) break;
            }
            bool more = false;
            {
                tt::SysvScopedLock l(mp3_lock_);
                more = (mp3_frame_idx_ < mp3_frames_.size());
            }
            if (!more && pull_one()) {
                tt::SysvScopedLock l(mp3_lock_);
                more = (mp3_frame_idx_ < mp3_frames_.size());
            }
            DWORD copied = (DWORD)out_bytes->size();
            bool writable = (copied == 0) || ((uintptr_t)dst <= UINTPTR_MAX - (uintptr_t)cur && tt_mem_writable(dst + cur, copied));
            IMediaBuffer_ *drop = nullptr;
            LONGLONG pts = 0;
            LONGLONG dur = (copied > 0) ? (LONGLONG)10000000LL * (LONGLONG)(copied / out_ba) / (LONGLONG)out_sr : 0;
            {
                tt::SysvScopedLock l(mp3_lock_);
                if (!more && mp3_in_buf_) {
                    drop = mp3_in_buf_;
                    mp3_in_buf_ = nullptr;
                }
                if (copied > 0 && writable) {
                    pts = mp3_pts_;
                    mp3_pts_ += dur;
                }
            }
            tt::com_release_safe(drop);
            if (!writable) return E_INVALIDARG;
            if (copied == 0) {
                DWORD st = more ? (1u /* O_SYNCPOINT */ | 0x01000000u /* O_INCOMPLETE */) : 0u;
                return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), st) ? S_FALSE : E_POINTER;
            }
            if (!tt_poke_copy(dst + cur, out_bytes->data(), copied)) return E_POINTER;
            self_refs.undo(out_bytes);
            { tt::AppCall app; out_buf->SetLength(cur + copied); }
            DWORD st = 1u /* O_SYNCPOINT */ | 2u /* O_TIME */ | 4u /* O_TIMELENGTH */ | (more ? 0x01000000u : 0u);
            if (!tt_poke_copy(&bufs[0].rtTimestamp, &pts, sizeof(pts)) ||
                !tt_poke_copy(&bufs[0].rtTimelength, &dur, sizeof(dur)) ||
                !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), st))
                return E_POINTER;
            return S_OK;
        }
        if (!out_buf) return S_FALSE;
        if (!tt_probe_com_iface(out_buf, 6, true)) return E_INVALIDARG;
        BYTE *dst = nullptr; DWORD cur = 0, maxl = 0;
        {
            tt::AppCall app;
            if (out_buf->GetMaxLength(&maxl) < 0 || out_buf->GetBufferAndLength(&dst, &cur) < 0 || !dst) return E_INVALIDARG;
        }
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
        tt::CallRefs refs;
        if (ob.pSample) refs.hold(ob.pSample);
        DWORD out_st = 0;
        IMFMediaBuffer_ *sb = nullptr;
        if (ob.pSample->ConvertToContiguousBuffer(&sb) >= 0 && sb) {
            refs.hold(sb);
            BYTE *sp = nullptr; DWORD slen = 0;
            if (sb->Lock(&sp, nullptr, &slen) >= 0) {
                refs.locked(sb);
                DWORD avail = maxl - cur;
                DWORD cp = slen < avail ? slen : avail;
                if (cp) {
                    if ((uintptr_t)dst > UINTPTR_MAX - (uintptr_t)cur || !tt_poke_copy(dst + cur, sp, cp)) return E_POINTER;
                }
                refs.undo(sb);   /* Unlock before guest SetLength */
                { tt::AppCall app; out_buf->SetLength(cur + cp); }
                if (slen > avail) out_st |= 0x01000000u; /* DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE */
            }
            refs.undo(sb);
        }
        LONGLONG ts = 0, dur = 0;
        if (ob.pSample->GetSampleTime(&ts) >= 0) {
            if (!tt_poke_copy(&bufs[0].rtTimestamp, &ts, sizeof(ts))) return E_POINTER;
            out_st |= 2;
        }
        if (ob.pSample->GetSampleDuration(&dur) >= 0) {
            if (!tt_poke_copy(&bufs[0].rtTimelength, &dur, sizeof(dur))) return E_POINTER;
            out_st |= 4;
        }
        UINT32 cp = 0;
        if (t_->is_wmvdec() && ob.pSample->GetUINT32(MFSampleExtension_CleanPoint, &cp) >= 0 && cp) out_st |= 1;
        if (ob.dwStatus & MFT_OUTPUT_DATA_BUFFER_INCOMPLETE) out_st |= 0x01000000u;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), out_st)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Lock(LONG lock) override
    {
        uint64_t me = self_tid();
        if (lock) {
            t_->lock_.lock_blocking();
            __atomic_store_n(&lock_owner_, me, __ATOMIC_RELEASE);
            lock_depth_++;
        } else if (__atomic_load_n(&lock_owner_, __ATOMIC_ACQUIRE) == me && lock_depth_ > 0) {
            if (--lock_depth_ == 0) __atomic_store_n(&lock_owner_, (uint64_t)0, __ATOMIC_RELEASE);
            t_->lock_.unlock();
        }
        return S_OK;
    }
};

class Transform::PropBagTearOff final : public IPropertyBag_mft {
    Transform *t_;
public:
    explicit PropBagTearOff(Transform *t) : t_(t) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return t_->QueryInterface(iid, out); }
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

class Transform::PropStoreTearOff final : public IPropertyStore_mft {
    Transform *t_;
    IPropertyStore_mft *store_ = nullptr;
    IPropertyStore_mft *ensure_store()
    {
        IPropertyStore_mft *cur = __atomic_load_n(&store_, __ATOMIC_ACQUIRE);
        if (cur) { cur->AddRef(); return cur; }
        static constexpr GUID IID_PS = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
        typedef HRESULT (WINAPI *ps_t)(const GUID *, void **);
        static void *ps_s;
        const ps_t fn = (ps_t)tt_cached_builtin(&ps_s, "propsys", "PSCreateMemoryPropertyStore");
        if (!fn) return nullptr;
        IPropertyStore_mft *made = nullptr;
        if (fn(&IID_PS, (void **)&made) < 0 || !made) return nullptr;
        IPropertyStore_mft *expected = nullptr;
        if (!__atomic_compare_exchange_n(&store_, &expected, made, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            made->Release();
            cur = expected;
        } else {
            cur = made;
        }
        cur->AddRef();
        return cur;
    }
public:
    explicit PropStoreTearOff(Transform *t) : t_(t) {}
    ~PropStoreTearOff() { if (store_) store_->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return t_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return t_->AddRef(); }
    ULONG WINAPI Release() override { return t_->Release(); }
    HRESULT WINAPI GetCount(DWORD *cProps) override
    {
        if (!cProps || !tt_mem_writable(cProps, sizeof(*cProps))) return E_POINTER;
        IPropertyStore_mft *ps = ensure_store();
        if (!ps) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cProps), 0u) ? S_OK : E_POINTER;
        HRESULT hr = ps->GetCount(cProps);
        ps->Release();
        return hr;
    }
    HRESULT WINAPI GetAt(DWORD iProp, void *pkey) override
    {
        if (!pkey || !tt_mem_writable(pkey, sizeof(GUID) + sizeof(DWORD))) return E_POINTER;
        IPropertyStore_mft *ps = ensure_store();
        if (!ps) return E_INVALIDARG;
        HRESULT hr = ps->GetAt(iProp, pkey);
        ps->Release();
        return hr;
    }
    HRESULT WINAPI GetValue(const void *key, void *pv) override
    {
        if (!key || !pv || !tt_mem_readable(key, sizeof(GUID) + sizeof(DWORD)) ||
            !tt_mem_writable(pv, TT_64 ? 24 : 16))
            return E_POINTER;
        IPropertyStore_mft *ps = ensure_store();
        if (!ps) return E_OUTOFMEMORY;
        HRESULT hr = ps->GetValue(key, pv);
        ps->Release();
        return hr;
    }
    HRESULT WINAPI SetValue(const void *key, const void *pv) override
    {
        if (!key || !pv || !tt_mem_readable(key, sizeof(GUID) + sizeof(DWORD)) ||
            !tt_mem_readable(pv, TT_64 ? 24 : 16))
            return E_POINTER;
        IPropertyStore_mft *ps = ensure_store();
        if (!ps) return E_OUTOFMEMORY;
        HRESULT hr = ps->SetValue(key, pv);
        ps->Release();
        return hr;
    }
    HRESULT WINAPI Commit() override
    {
        IPropertyStore_mft *ps = ensure_store();
        if (!ps) return S_OK;
        HRESULT hr = ps->Commit();
        ps->Release();
        return hr;
    }
};

class Transform::ResizerPropsTearOff final : public IWMResizerProps_mft {
    Transform *t_;
public:
    explicit ResizerPropsTearOff(Transform *t) : t_(t) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return t_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return t_->AddRef(); }
    ULONG WINAPI Release() override { return t_->Release(); }
    HRESULT WINAPI SetResizerQuality(LONG lquality) override { tt::UnwindLock l(t_->lock_); t_->resizer_quality_ = lquality; return S_OK; }
    HRESULT WINAPI SetInterlaceMode(LONG lmode) override { tt::UnwindLock l(t_->lock_); t_->resizer_interlace_ = lmode; return S_OK; }
    HRESULT WINAPI SetClipRegion(LONG sx, LONG sy, LONG sw, LONG sh) override
    {
        if (sw < 0 || sh < 0) return E_INVALIDARG;
        tt::UnwindLock l(t_->lock_);
        t_->resizer_sx_ = sx; t_->resizer_sy_ = sy; t_->resizer_sw_ = sw; t_->resizer_sh_ = sh;
        if (t_->out_) {
            t_->conv_.src_x = sx; t_->conv_.src_y = sy; t_->conv_.src_w = sw; t_->conv_.src_h = sh;
        }
        return S_OK;
    }
    HRESULT WINAPI SetFullCropRegion(LONG sx, LONG sy, LONG sw, LONG sh, LONG dx, LONG dy, LONG dw, LONG dh) override
    {
        if (sw < 0 || sh < 0 || dw < 0 || dh < 0) return E_INVALIDARG;
        tt::UnwindLock l(t_->lock_);
        t_->resizer_sx_ = sx; t_->resizer_sy_ = sy; t_->resizer_sw_ = sw; t_->resizer_sh_ = sh;
        t_->resizer_dx_ = dx; t_->resizer_dy_ = dy; t_->resizer_dw_ = dw; t_->resizer_dh_ = dh;
        if (t_->out_) {
            t_->conv_.src_x = sx; t_->conv_.src_y = sy; t_->conv_.src_w = sw; t_->conv_.src_h = sh;
            t_->conv_.dst_x = dx; t_->conv_.dst_y = dy; t_->conv_.dst_w = dw; t_->conv_.dst_h = dh;
        }
        return S_OK;
    }
    HRESULT WINAPI GetFullCropRegion(LONG *sx, LONG *sy, LONG *sw, LONG *sh, LONG *dx, LONG *dy, LONG *dw, LONG *dh) override
    {
        if (!sx || !sy || !sw || !sh || !dx || !dy || !dw || !dh ||
            !tt_mem_writable(sx, sizeof(*sx)) || !tt_mem_writable(sy, sizeof(*sy)) ||
            !tt_mem_writable(sw, sizeof(*sw)) || !tt_mem_writable(sh, sizeof(*sh)) ||
            !tt_mem_writable(dx, sizeof(*dx)) || !tt_mem_writable(dy, sizeof(*dy)) ||
            !tt_mem_writable(dw, sizeof(*dw)) || !tt_mem_writable(dh, sizeof(*dh)))
            return E_POINTER;
        LONG rsx, rsy, rsw, rsh, rdx, rdy, rdw, rdh;
        {
            tt::UnwindLock l(t_->lock_);
            rsx = t_->resizer_sx_; rsy = t_->resizer_sy_; rsw = t_->resizer_sw_; rsh = t_->resizer_sh_;
            rdx = t_->resizer_dx_; rdy = t_->resizer_dy_; rdw = t_->resizer_dw_; rdh = t_->resizer_dh_;
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(sx), static_cast<uint32_t>(rsx)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(sy), static_cast<uint32_t>(rsy)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(sw), static_cast<uint32_t>(rsw)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(sh), static_cast<uint32_t>(rsh)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dx), static_cast<uint32_t>(rdx)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dy), static_cast<uint32_t>(rdy)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dw), static_cast<uint32_t>(rdw)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dh), static_cast<uint32_t>(rdh)))
            return E_POINTER;
        return S_OK;
    }
};

TT_GUID(IID_IPropertyStore_mft, 0x886d8eeb, 0x8cf2, 0x4446, 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99);

void Transform::delete_dmo()
{
    delete dmo_;
    dmo_ = nullptr;
    delete propbag_;
    propbag_ = nullptr;
    delete propstore_;
    propstore_ = nullptr;
    delete resizer_props_;
    resizer_props_ = nullptr;
}

HRESULT WINAPI TT_NOSP [[gnu::noinline]] Transform::inner_qi(const GUID &iid, void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    return inner_qi_body(*piid, out);
}

HRESULT WINAPI [[gnu::noinline]] Transform::inner_qi_body(const GUID &iid, void **out)
{
    const GUID *piid = &iid;
    if (info_->is_dmo && *piid == IID_IMediaObject_mft) {
        DmoTearOff *d = nullptr;
        {
            tt::UnwindLock l(lock_);
            if (!dmo_) dmo_ = new (std::nothrow) DmoTearOff(this);
            d = dmo_;
        }
        if (!d) return E_OUTOFMEMORY;
        return tt::com_publish(out, static_cast<IMediaObject_mft *>(d), this);
    }
    if (info_->is_dmo && *piid == IID_IPropertyStore_mft) {
        PropStoreTearOff *ps = nullptr;
        {
            tt::UnwindLock l(lock_);
            if (!propstore_) propstore_ = new (std::nothrow) PropStoreTearOff(this);
            ps = propstore_;
        }
        if (!ps) return E_OUTOFMEMORY;
        return tt::com_publish(out, static_cast<IPropertyStore_mft *>(ps), this);
    }
    if (has_propbag() && *piid == IID_IPropertyBag_mft) {
        PropBagTearOff *pb = nullptr;
        {
            tt::UnwindLock l(lock_);
            if (!propbag_) propbag_ = new (std::nothrow) PropBagTearOff(this);
            pb = propbag_;
        }
        if (!pb) return E_OUTOFMEMORY;
        return tt::com_publish(out, static_cast<IPropertyBag_mft *>(pb), this);
    }
    if (is_resizer() && *piid == IID_IWMResizerProps_mft) {
        ResizerPropsTearOff *rp = nullptr;
        {
            tt::UnwindLock l(lock_);
            if (!resizer_props_) resizer_props_ = new (std::nothrow) ResizerPropsTearOff(this);
            rp = resizer_props_;
        }
        if (!rp) return E_OUTOFMEMORY;
        return tt::com_publish(out, static_cast<IWMResizerProps_mft *>(rp), this);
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
            tt::UnwindLock l(lock_);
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
    if (!tt::com_clear(out)) return E_POINTER;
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
        if (tt_guid_eq(*m.clsid, CLSID_CWMAudioAEC_) || tt_guid_eq(*m.clsid, CLSID_CResizerDMO_)) continue;
        if (m.video != video || !in_list(m.in, sub)) continue;
        IMFTransform_ *t;
        if (create_mft(&m, IID_IMFTransform, (void **)&t) < 0) return MF_E_TOPO_CODEC_NOT_FOUND;
        if (t->SetInputType(0, in, 0) >= 0) { *out = t; return S_OK; }
        t->Release();
    }
    return MF_E_TOPO_CODEC_NOT_FOUND;
}
#else
static HRESULT create_mft_agg(const MftInfo *, tt::IUnknown *, const GUID &, void **out) { if (!tt::com_clear(out)) return E_POINTER; return (HRESULT)0x80040154; }
static HRESULT create_mft(const MftInfo *, const GUID &, void **out) { if (!tt::com_clear(out)) return E_POINTER; return (HRESULT)0x80040154; }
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
MFT_CLASS(MSAV1Decoder, 17)

extern "C" HRESULT tt_mf_create_resizer_dmo(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_mft_agg(&builtin_mfts[16], outer, iid, out);
}

extern "C" HRESULT tt_mf_create_transform_for_topo(IMFMediaType_ *in, bool allow_decoder, bool allow_converter,
                                                   bool prefer_xvp, GUID *clsid_out, IMFTransform_ **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (clsid_out) *clsid_out = {};
#ifdef TT_HAVE_FFMPEG
    GUID major = {}, sub = {};
    if (!in || in->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || in->GetGUID(MF_MT_SUBTYPE, &sub) < 0)
        return MF_E_INVALIDMEDIATYPE;
    bool video = tt_guid_eq(major, MFMediaType_Video);
    auto try_mft = [&](const MftInfo &m) -> bool {
        IMFTransform_ *t = nullptr;
        if (create_mft(&m, IID_IMFTransform, (void **)&t) < 0 || !t) return false;
        if (t->SetInputType(0, in, 0) >= 0) {
            if (clsid_out) *clsid_out = *m.clsid;
            *out = t;
            return true;
        }
        t->Release();
        return false;
    };
    if (allow_decoder) {
        for (const auto &m : builtin_mfts) {
            if (!m.decoder || m.video != video) continue;
            if (!in_list(m.in, sub)) continue;
            if (try_mft(m)) return S_OK;
        }
    }
    if (allow_converter) {
        if (video) {
            if (prefer_xvp) {
                if (try_mft(builtin_mfts[12])) return S_OK;   /* VideoProcessorMFT */
            }
            if (try_mft(builtin_mfts[13])) return S_OK;       /* CColorConvertDMO */
            if (!prefer_xvp && try_mft(builtin_mfts[12])) return S_OK;
        } else {
            if (try_mft(builtin_mfts[14])) return S_OK;       /* CResamplerMediaObject */
        }
    }
#else
    (void)in; (void)allow_decoder; (void)allow_converter; (void)prefer_xvp;
#endif
    return MF_E_TOPO_CODEC_NOT_FOUND;
}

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
            tt::IUnknown *raw = p;
            delete this;
            if (!tt_unwind_ending) tt::com_release_safe(raw);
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
    LONG own_refs_ = 1;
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
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<MftActivate *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->object_ || self->factory_ || !self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            if (MftBox *o = self->object_) { self->object_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); o->unpin(); }
            if (MftBox *f = self->factory_) { self->factory_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); f->unpin(); }
            while (!self->items_.empty()) {
                auto cur = std::move(self->items_.back());
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
            }
            retry.end();
        }
        delete self;
    }
    ~MftActivate() = default;
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFActivate }); }
    HRESULT WINAPI ActivateObject(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID iid_g{};
        if (!tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto unpin_box = [](void *p) { static_cast<MftBox *>(p)->unpin(); };
        MftBox *existing = nullptr;
        MftBox *factory = nullptr;
        GUID clsid = {};
        {
            tt::CallLock l(&lock_);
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
            refs.hold(existing, unpin_box);
            HRESULT hr = E_NOINTERFACE;
            void *res = nullptr;
            if (tt_probe_com_iface(existing->p, 3, true)) { tt::AppCall app; hr = static_cast<IMFTransform_ *>(existing->p)->QueryInterface(iid_g, &res); }
            if (hr >= 0 && tt::com_publish_guest_owned(out, res) < 0) return E_POINTER;
            return hr;
        }
        IMFTransform_ *created = nullptr;
        HRESULT hr;
        if (factory) {
            refs.hold(factory, unpin_box);
            IClassFactory_mft *cf = nullptr;
            GUID iid_cf = IID_IClassFactory;
            if (tt_probe_com_iface(factory->p, 3, true)) { tt::AppCall app; hr = factory->p->QueryInterface(iid_cf, (void **)&cf); }
            else hr = E_NOINTERFACE;
            if (hr >= 0 && cf) refs.hold(cf, [](void *p) { tt::com_release_safe(static_cast<IClassFactory_mft *>(p)); });
            refs.undo(factory);
            if (hr >= 0 && cf) {
                GUID iid_mft = IID_IMFTransform;
                if (tt_probe_com_iface(cf, 4, true)) { tt::AppCall app; hr = cf->CreateInstance(nullptr, iid_mft, (void **)&created); }
                else hr = E_INVALIDARG;
                if (hr >= 0 && created) refs.hold(created, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
                refs.undo(cf);
            } else if (hr >= 0) {
                hr = E_NOINTERFACE;
            }
        } else {
            hr = tt_com_create(clsid, IID_IMFTransform, (void **)&created);
            if (hr < 0) hr = tt_co_create_inproc(clsid, IID_IMFTransform, (void **)&created);   /* an application's MFT registered in the registry */
            if (hr >= 0 && created) refs.hold(created, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
        }
        if (hr < 0 || !created) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(created, 3, true)) return E_INVALIDARG;
        MftBox *nb = new (std::nothrow) MftBox(created);
        if (!nb) return E_OUTOFMEMORY;
        refs.give(created);
        MftBox *use = nullptr, *discard = nullptr;
        {
            tt::CallLock l(&lock_);
            if (!object_) { object_ = nb; use = object_; use->pin(); }
            else { use = object_; use->pin(); discard = nb; }
        }
        refs.hold(use, unpin_box);
        if (discard) discard->unpin();
        void *res = nullptr;
        { tt::AppCall app; hr = static_cast<IMFTransform_ *>(use->p)->QueryInterface(iid_g, &res); }
        if (hr >= 0 && tt::com_publish_guest_owned(out, res) < 0) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI ShutdownObject() override
    {
        MftBox *obj = nullptr;
        { tt::CallLock l(&lock_); obj = object_; object_ = nullptr; }
        if (obj) {
            IMFShutdown_ *sd = nullptr;
            GUID iid_sd = IID_IMFShutdown;
            HRESULT qhr = E_NOINTERFACE;
            if (tt_probe_com_iface(obj->p, 3, true)) { tt::AppCall app; qhr = obj->p->QueryInterface(iid_sd, (void **)&sd); }
            if (qhr >= 0 && sd) {
                if (tt_probe_com_iface(sd, 4, true)) { tt::AppCall app; sd->Shutdown(); }
                tt::com_release_safe(sd);
            }
            obj->unpin();
        }
        return S_OK;
    }
    HRESULT WINAPI DetachObject() override
    {
        MftBox *obj = nullptr;
        { tt::CallLock l(&lock_); obj = object_; object_ = nullptr; }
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

struct MftRegBuf {
    BYTE *p = nullptr;
    DWORD size = 0;
    ~MftRegBuf() { free(p); }
    bool read(LONG (WINAPI *q)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *),
              HANDLE hk, const WCHAR *val, DWORD *type_out)
    {
        free(p); p = nullptr; size = 0;
        DWORD tp = 0, need = 0;
        if (q(hk, val, nullptr, &tp, nullptr, &need)) return false;
        for (int tries = 0; tries < 4; tries++) {
            size_t alloc_sz = 0;
            if (!tt::checked_add((size_t)need, sizeof(WCHAR), &alloc_sz)) return false;
            BYTE *b = (BYTE *)malloc(alloc_sz);
            if (!b) return false;
            DWORD got = need;
            LONG qr = q(hk, val, nullptr, &tp, b, &got);
            if (qr == 0) {
                if (got > need) got = need;
                b[got] = 0; b[got + 1] = 0;
                p = b; size = got;
                if (type_out) *type_out = tp;
                return true;
            }
            free(b);
            if (qr != 234 /* ERROR_MORE_DATA */) return false;
            need = got;
        }
        return false;
    }
};

/* the registry entries MFTRegister wrote for a category */
void registry_mfts(const GUID &category, std::vector<Candidate> *out)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    static void *open_s, *query_s, *closek_s;
    open_t open = (open_t)tt_cached_builtin(&open_s, "advapi32", "RegOpenKeyExW");
    query_t query = (query_t)tt_cached_builtin(&query_s, "advapi32", "RegQueryValueExW");
    close_t closek = (close_t)tt_cached_builtin(&closek_s, "advapi32", "RegCloseKey");
    if (!open || !query || !closek) return;
    char path[256], cg[40];
    tt_guid_format_a(category, cg, sizeof cg, true, true);
    snprintf(path, sizeof path, "Software\\Classes\\MediaFoundation\\Transforms\\Categories\\%s", cg);
    WCHAR *wpath = tt_u2w(path, -1);
    if (!wpath) return;
    HANDLE cat = nullptr;
    LONG r = open((HANDLE)(ULONG_PTR)0x80000002, wpath, 0, 0x20019 /* KEY_READ */, &cat);
    free(wpath);
    if (r) return;
    std::vector<std::u16string> names;
    tt_reg_list_keys(cat, names);
    closek(cat);
    for (const auto &n : names) {
        const WCHAR *name = (const WCHAR *)n.c_str();
        char *u = tt_w2u(name, -1);
        if (!u) continue;
        Candidate c;
        bool ok = tt_guid_parse_w(name, &c.clsid, TT_GUID_BRACED_ONLY);
        char tpath[160];
        snprintf(tpath, sizeof tpath, "Software\\Classes\\MediaFoundation\\Transforms\\%s", u);
        free(u);
        if (!ok) continue;
        c.category = category;
        c.flags = 1 /* MFT_ENUM_FLAG_SYNCMFT */;
        WCHAR *wt = tt_u2w(tpath, -1);
        if (!wt) continue;
        HANDLE k = nullptr;
        r = open((HANDLE)(ULONG_PTR)0x80000002, wt, 0, 0x20019, &k);
        free(wt);
        if (r) continue;
        MftRegBuf rb;
        DWORD type = 0;
        if (rb.read(query, k, nullptr, &type) && type == 1) {
            size_t wbytes = (rb.size / sizeof(WCHAR)) * sizeof(WCHAR);
            rb.p[wbytes] = 0; rb.p[wbytes + 1] = 0;
            char *s = tt_w2u((WCHAR *)rb.p, -1);
            if (s) { if (tt::try_alloc_probe(strlen(s) + 1)) c.name = s; free(s); }
        }
        static const WCHAR in_types[] = { 'I', 'n', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 }, out_types[] = { 'O', 'u', 't', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 },
                           flagsv[] = { 'M', 'F', 'T', 'F', 'l', 'a', 'g', 's', 0 };
        if (rb.read(query, k, in_types, &type)) {
            size_t cnt = rb.size / sizeof(MFT_REGISTER_TYPE_INFO_);
            if (cnt && tt::try_alloc_probe(cnt * sizeof(MFT_REGISTER_TYPE_INFO_)))
                c.in.assign((MFT_REGISTER_TYPE_INFO_ *)rb.p, (MFT_REGISTER_TYPE_INFO_ *)(rb.p + cnt * sizeof(MFT_REGISTER_TYPE_INFO_)));
        }
        if (rb.read(query, k, out_types, &type)) {
            size_t cnt = rb.size / sizeof(MFT_REGISTER_TYPE_INFO_);
            if (cnt && tt::try_alloc_probe(cnt * sizeof(MFT_REGISTER_TYPE_INFO_)))
                c.out.assign((MFT_REGISTER_TYPE_INFO_ *)rb.p, (MFT_REGISTER_TYPE_INFO_ *)(rb.p + cnt * sizeof(MFT_REGISTER_TYPE_INFO_)));
        }
        DWORD f = 0, size = 4;
        if (!query(k, flagsv, nullptr, &type, (BYTE *)&f, &size) && f) c.flags = f;
        closek(k);
        if (out->size() == out->capacity()) {
            size_t ncap = out->capacity() ? out->capacity() : 1u, need = 0;
            if (!tt::checked_mul(ncap, (size_t)2u, &ncap) || ncap > out->max_size() ||
                !tt::checked_mul(ncap, sizeof(Candidate), &need) || !tt::try_alloc_probe(need))
                continue;
        }
        out->push_back(std::move(c));
    }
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
        tt::SysvScopedLock l(local_lock);
        for (auto &c : local_mfts) {
            if (!tt_guid_eq(category, null) && !tt_guid_eq(c.category, category)) continue;
            Candidate copy;
            copy.clsid = c.clsid; copy.category = c.category; copy.flags = c.flags; copy.factory = c.factory;
            if (!tt::try_str_reserve(copy.name, c.name.size()) ||
                !tt::try_vec_grow(copy.in, c.in.size()) ||
                !tt::try_vec_grow(copy.out, c.out.size()) ||
                !tt::try_vec_grow(all, all.size() + 1))
                break;
            copy.name = c.name;
            copy.in = c.in;
            copy.out = c.out;
            all.push_back(std::move(copy));
            if (c.factory) c.factory->pin();
        }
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
        all.push_back(std::move(c));
    }
    std::vector<Candidate> reg;
    if (!tt_guid_eq(category, null)) registry_mfts(category, &reg);
    for (auto &c : reg) {
        bool dup = false;
        for (auto &x : all) if (tt_guid_eq(x.clsid, c.clsid)) dup = true;
        if (!dup) all.push_back(std::move(c));
    }
    for (auto &c : all) {
        bool kind = c.factory ? (flags & 0x10) != 0 : ((c.flags & 0x7) ? (c.flags & 0x7 & flags) != 0 : (flags & 1) != 0);
        bool blocked = (flags & 0x40) && !tt_guid_eq(c.clsid, null) && tt_mf_plugin_is_disabled(0 /* MF_Plugin_Type_MFT */, c.clsid);
        if (kind && !blocked && type_match(c.in, in) && type_match(c.out, out)) res.push_back(std::move(c));
        else if (c.factory) c.factory->unpin();
    }
    return res;
}
}   /* namespace */

static void drain_mft_boxes(void *p)
{
    auto *v = static_cast<std::vector<MftBox *> *>(p);
    if (!v || v->empty() || tt_unwind_ending) return;
    tt::UnwindUndo re_u(v, drain_mft_boxes);
    while (!v->empty()) {
        MftBox *b = v->back();
        v->pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (b && !tt_unwind_ending) b->unpin();
    }
    re_u.end();
}
static void drain_mft_activates(void *p)
{
    auto *v = static_cast<std::vector<IMFActivate_ *> *>(p);
    if (!v || v->empty() || tt_unwind_ending) return;
    tt::UnwindUndo re_u(v, drain_mft_activates);
    while (!v->empty()) {
        IMFActivate_ *a = v->back();
        v->pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (a && !tt_unwind_ending) a->Release();
    }
    re_u.end();
}
static WINAPI HRESULT tt_MFTEnumEx(GUID category, UINT32 flags, const MFT_REGISTER_TYPE_INFO_ *in, const MFT_REGISTER_TYPE_INFO_ *out,
                                   IMFActivate_ ***activates, UINT32 *count)
{
    if (!activates || !count || !tt_mem_writable(activates, sizeof(*activates)) || !tt_mem_writable(count, sizeof(*count)))
        return E_POINTER;
    MFT_REGISTER_TYPE_INFO_ in_c, out_c;
    if (in) { if (!tt_peek_copy(&in_c, in, sizeof in_c)) return E_POINTER; in = &in_c; }
    if (out) { if (!tt_peek_copy(&out_c, out, sizeof out_c)) return E_POINTER; out = &out_c; }
    if (!tt::com_clear(activates) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), 0u)) return E_POINTER;
    std::vector<Candidate> c = enumerate(category, flags, in, out);
    if (c.empty()) return S_OK;
    tt::BoxVec<IMFActivate_ *> staged;
    tt::UnwindUndo staged_u(staged.v, drain_mft_activates);
    size_t arr_bytes = 0;
    bool ok = staged.v && c.size() <= (size_t)UINT32_MAX &&
              tt::checked_mul(c.size(), sizeof(IMFActivate_ *), &arr_bytes) &&
              tt::try_vec_grow(*staged.v, c.size());
    size_t built = 0;
    if (ok) {
        for (; built < c.size(); built++) {
            auto *a = new (std::nothrow) MftActivate(c[built]);
            if (!a) { ok = false; break; }
            staged.v->push_back(a);
            if (c[built].factory) { c[built].factory->unpin(); c[built].factory = nullptr; }
        }
    }
    if (!ok) {
        tt::BoxVec<MftBox *> rem;
        tt::UnwindUndo rem_u(rem.v, drain_mft_boxes);
        for (size_t j = built; j < c.size(); j++) {
            MftBox *f = c[j].factory;
            c[j].factory = nullptr;
            if (f) {
                if (rem.v && tt::try_vec_grow(*rem.v, rem.v->size() + 1)) rem.v->push_back(f);
                else f->unpin();
            }
        }
        std::vector<Candidate>().swap(c);
        if (rem.v) drain_mft_boxes(rem.v);
        rem_u.end();
        if (staged.v) drain_mft_activates(staged.v);
        staged_u.end();
        return E_OUTOFMEMORY;
    }
    const size_t n = staged.v->size();
    std::vector<Candidate>().swap(c);
    if (!tt_mem_writable(activates, sizeof(*activates)) || !tt_mem_writable(count, sizeof(*count))) {
        drain_mft_activates(staged.v);
        staged_u.end();
        return E_POINTER;
    }
    IMFActivate_ **arr = (IMFActivate_ **)tt_CoTaskMemAlloc(arr_bytes);
    if (!arr) {
        drain_mft_activates(staged.v);
        staged_u.end();
        return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(arr, staged.v->data(), arr_bytes) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), (uint32_t)n)) {
        tt_CoTaskMemFree(arr);
        drain_mft_activates(staged.v);
        staged_u.end();
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(activates), arr)) {
        tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), 0u);
        tt_CoTaskMemFree(arr);
        drain_mft_activates(staged.v);
        staged_u.end();
        return E_POINTER;
    }
    staged_u.end();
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
    if (!clsids || !count || !tt_mem_writable(clsids, sizeof(*clsids)) || !tt_mem_writable(count, sizeof(*count)))
        return E_POINTER;
    MFT_REGISTER_TYPE_INFO_ in_c, out_c;
    if (in) { if (!tt_peek_copy(&in_c, in, sizeof in_c)) return E_POINTER; in = &in_c; }
    if (out) { if (!tt_peek_copy(&out_c, out, sizeof out_c)) return E_POINTER; out = &out_c; }
    if (!tt::com_clear(clsids) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), 0u)) return E_POINTER;
    std::vector<Candidate> c = enumerate(category, 1 /* SYNCMFT: MFTEnum lists registered synchronous MFTs */, in, out);
    if (c.empty()) return S_OK;
    GUID *arr = (GUID *)tt_CoTaskMemAlloc(c.size() * sizeof(GUID));
    if (!arr) {
        for (auto &x : c) if (x.factory) x.factory->unpin();
        return E_OUTOFMEMORY;
    }
    for (size_t i = 0; i < c.size(); i++) {
        arr[i] = c[i].clsid;
        if (c[i].factory) c[i].factory->unpin();
    }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), (uint32_t)c.size()) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(clsids), arr)) {
        tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), 0u);
        tt::com_clear(clsids);
        tt_CoTaskMemFree(arr);
        return E_POINTER;
    }
    return S_OK;
}
static bool registry_mft_by_clsid(const GUID &clsid, Candidate *out)
{
    tt_reg_system reg_sys_;
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    static void *open_s, *query_s, *closek_s;
    open_t open = (open_t)tt_cached_builtin(&open_s, "advapi32", "RegOpenKeyExW");
    query_t query = (query_t)tt_cached_builtin(&query_s, "advapi32", "RegQueryValueExW");
    close_t closek = (close_t)tt_cached_builtin(&closek_s, "advapi32", "RegCloseKey");
    if (!open || !query || !closek) return false;
    char tpath[160], g[40];
    tt_guid_format_a(clsid, g, sizeof g, true, true);
    snprintf(tpath, sizeof tpath, "Software\\Classes\\MediaFoundation\\Transforms\\%s", g);
    WCHAR *wt = tt_u2w(tpath, -1);
    HANDLE k = nullptr;
    LONG r = wt ? open((HANDLE)(ULONG_PTR)0x80000002, wt, 0, 0x20019, &k) : 1;
    free(wt);
    if (r) return false;
    Candidate c;
    c.clsid = clsid;
    c.flags = 1;
    MftRegBuf rb;
    DWORD type = 0;
    if (rb.read(query, k, nullptr, &type) && type == 1) {
        size_t wbytes = (rb.size / sizeof(WCHAR)) * sizeof(WCHAR);
        rb.p[wbytes] = 0; rb.p[wbytes + 1] = 0;
        char *s = tt_w2u((WCHAR *)rb.p, -1);
        if (s) { if (tt::try_alloc_probe(strlen(s) + 1)) c.name = s; free(s); }
    }
    static const WCHAR in_types[] = { 'I', 'n', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 };
    static const WCHAR out_types[] = { 'O', 'u', 't', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 };
    static const WCHAR flagsv[] = { 'M', 'F', 'T', 'F', 'l', 'a', 'g', 's', 0 };
    if (rb.read(query, k, in_types, &type) && type == 3) {
        size_t cnt = rb.size / sizeof(MFT_REGISTER_TYPE_INFO_);
        if (cnt && tt::try_alloc_probe(cnt * sizeof(MFT_REGISTER_TYPE_INFO_)))
            c.in.assign((MFT_REGISTER_TYPE_INFO_ *)rb.p, (MFT_REGISTER_TYPE_INFO_ *)(rb.p + cnt * sizeof(MFT_REGISTER_TYPE_INFO_)));
    }
    if (rb.read(query, k, out_types, &type) && type == 3) {
        size_t cnt = rb.size / sizeof(MFT_REGISTER_TYPE_INFO_);
        if (cnt && tt::try_alloc_probe(cnt * sizeof(MFT_REGISTER_TYPE_INFO_)))
            c.out.assign((MFT_REGISTER_TYPE_INFO_ *)rb.p, (MFT_REGISTER_TYPE_INFO_ *)(rb.p + cnt * sizeof(MFT_REGISTER_TYPE_INFO_)));
    }
    DWORD f = 0, size = 4;
    if (!query(k, flagsv, nullptr, &type, (BYTE *)&f, &size) && type == 4 && size == 4 && f) c.flags = f;
    closek(k);
    *out = std::move(c);
    return true;
}

static WINAPI HRESULT tt_MFTGetInfo(GUID clsid, WCHAR **name, MFT_REGISTER_TYPE_INFO_ **in, UINT32 *nin, MFT_REGISTER_TYPE_INFO_ **out, UINT32 *nout, IMFAttributes_ **attrs)
{
    if ((name && !tt_mem_writable(name, sizeof(*name))) ||
        (in && !tt_mem_writable(in, sizeof(*in))) ||
        (nin && !tt_mem_writable(nin, sizeof(*nin))) ||
        (out && !tt_mem_writable(out, sizeof(*out))) ||
        (nout && !tt_mem_writable(nout, sizeof(*nout))) ||
        (attrs && !tt_mem_writable(attrs, sizeof(*attrs))))
        return E_POINTER;
    if ((name && !tt::com_clear(name)) ||
        (in && !tt::com_clear(in)) ||
        (nin && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(nin), 0u)) ||
        (out && !tt::com_clear(out)) ||
        (nout && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(nout), 0u)) ||
        (attrs && !tt::com_clear(attrs)))
        return E_POINTER;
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
    UINT32 nin_val = 0, nout_val = 0;
    if (name) {
        WCHAR *w = tt_u2w(found.name.c_str(), -1);
        if (!w) return E_OUTOFMEMORY;
        size_t n = (tt_wcslen(w) + 1) * 2;
        name_out = (WCHAR *)tt_CoTaskMemAlloc(n);
        if (!name_out) { free(w); return E_OUTOFMEMORY; }
        memcpy(name_out, w, n);
        free(w);
    }
    auto copy = [](const std::vector<MFT_REGISTER_TYPE_INFO_> &v, MFT_REGISTER_TYPE_INFO_ **p, UINT32 *n) -> bool {
        if (!p) { if (n) *n = 0; return true; }
        if (n) *n = (UINT32)v.size();
        if (v.empty()) return true;
        *p = (MFT_REGISTER_TYPE_INFO_ *)tt_CoTaskMemAlloc(v.size() * sizeof v[0]);
        if (!*p) return false;
        memcpy(*p, v.data(), v.size() * sizeof v[0]);
        return true;
    };
    bool ok = copy(found.in, in ? &in_out : nullptr, &nin_val) && copy(found.out, out ? &out_out : nullptr, &nout_val);
    if (ok && attrs) ok = tt_mf_create_attributes(&attr_out) >= 0 && attr_out != nullptr;
    if (!ok) {
        if (name_out) tt_CoTaskMemFree(name_out);
        if (in_out) tt_CoTaskMemFree(in_out);
        if (out_out) tt_CoTaskMemFree(out_out);
        if (attr_out) attr_out->Release();
        return E_OUTOFMEMORY;
    }
    bool wrote = (!name || tt::com_poke_ptr_ms(reinterpret_cast<void **>(name), name_out)) &&
                 (!in || tt::com_poke_ptr_ms(reinterpret_cast<void **>(in), in_out)) &&
                 (!nin || tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(nin), nin_val)) &&
                 (!out || tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), out_out)) &&
                 (!nout || tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(nout), nout_val)) &&
                 (!attrs || tt::com_poke_ptr_ms(reinterpret_cast<void **>(attrs), attr_out));
    if (!wrote) {
        if (name) tt::com_clear(name);
        if (in) tt::com_clear(in);
        if (nin) tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(nin), 0u);
        if (out) tt::com_clear(out);
        if (nout) tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(nout), 0u);
        if (attrs) tt::com_clear(attrs);
        if (name_out) tt_CoTaskMemFree(name_out);
        if (in_out) tt_CoTaskMemFree(in_out);
        if (out_out) tt_CoTaskMemFree(out_out);
        if (attr_out) attr_out->Release();
        return E_POINTER;
    }
    return S_OK;
}
static HRESULT register_local(tt::IUnknown *factory, const GUID &clsid, const GUID &category, const WCHAR *name, UINT32 flags,
                              UINT32 nin, const MFT_REGISTER_TYPE_INFO_ *in, UINT32 nout, const MFT_REGISTER_TYPE_INFO_ *out)
{
    size_t in_bytes = 0, out_bytes = 0;
    if ((nin && (!in || !tt::checked_mul((size_t)nin, sizeof(*in), &in_bytes) || !tt_mem_readable(in, in_bytes))) ||
        (nout && (!out || !tt::checked_mul((size_t)nout, sizeof(*out), &out_bytes) || !tt_mem_readable(out, out_bytes))))
        return E_INVALIDARG;
    tt::Box<Candidate> c_box;
    if (!c_box) return E_OUTOFMEMORY;
    Candidate &c = *c_box;
    c.clsid = clsid; c.category = category; c.flags = flags ? flags : 1;
    if (name) {
        std::u16string name_w;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, name_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (!tt_u16_to_utf8(name_w, c.name)) return E_OUTOFMEMORY;
    }
    if (nin) {
        if (!tt::try_vec_grow(c.in, nin)) return E_OUTOFMEMORY;
        c.in.resize(nin);
        if (!tt_peek_copy(c.in.data(), in, in_bytes)) return E_INVALIDARG;
    }
    if (nout) {
        if (!tt::try_vec_grow(c.out, nout)) return E_OUTOFMEMORY;
        c.out.resize(nout);
        if (!tt_peek_copy(c.out.data(), out, out_bytes)) return E_INVALIDARG;
    }
    MftBox *box = nullptr;
    if (factory) {
        box = new (std::nothrow) MftBox(factory);
        if (!box) return E_OUTOFMEMORY;
        tt::UnwindUndo box_u(box, [](void *p) { delete static_cast<MftBox *>(p); });
        { tt::AppCall app; factory->AddRef(); }
        box_u.end();
    }
    c.factory = box;
    tt::SysvScopedLock l(local_lock);
    if (!tt::try_vec_grow(local_mfts, local_mfts.size() + 1)) {
        l.unlock();
        if (box) box->unpin();
        return E_OUTOFMEMORY;
    }
    local_mfts.push_back(std::move(c));
    return S_OK;
}
/* removes the local registrations match() selects; HRESULT_FROM_WIN32(ERROR_NOT_FOUND) when there is none */
template <class F> static HRESULT unregister_local(F match)
{
    tt::BoxVec<MftBox *> drop;
    tt::UnwindUndo drop_u(drop.v, drain_mft_boxes);
    bool found = false, more = false;
    do {
        more = false;
        MftBox *one = nullptr;
        {
            tt::SysvScopedLock l(local_lock);
            size_t w = 0;
            for (size_t i = 0; i < local_mfts.size(); i++) {
                if (more || !match(local_mfts[i])) {
                    if (w != i) local_mfts[w] = std::move(local_mfts[i]);
                    w++;
                    continue;
                }
                found = true;
                MftBox *f = local_mfts[i].factory;
                if (!f) continue;
                if (drop.v && tt::try_vec_grow(*drop.v, drop.v->size() + 1)) {
                    drop.v->push_back(f);
                } else {
                    one = f;
                    more = true;
                }
            }
            local_mfts.resize(w);
        }
        if (one) one->unpin();
        if (drop.v) drain_mft_boxes(drop.v);
    } while (more);
    drop_u.end();
    return found ? S_OK : (HRESULT)0x80070490;
}
static WINAPI HRESULT tt_MFTRegisterLocal(tt::IUnknown *factory, const GUID *category, const WCHAR *name, UINT32 flags, UINT32 nin,
                                          const MFT_REGISTER_TYPE_INFO_ *in, UINT32 nout, const MFT_REGISTER_TYPE_INFO_ *out)
{
    if (!factory) return E_POINTER;
    if (!tt_probe_com_iface(factory, 3, true)) return E_INVALIDARG;
    GUID cat{};
    if (!category || !tt_probe_read_guid(category, &cat)) return E_INVALIDARG;
    return register_local(factory, GUID{}, cat, name, flags, nin, in, nout, out);
}
/* activation creates the CLSID through COM (a class the program registered, or a builtin) */
static WINAPI HRESULT tt_MFTRegisterLocalByCLSID(const GUID *clsid, const GUID *category, const WCHAR *name, UINT32 flags, UINT32 nin,
                                                 const MFT_REGISTER_TYPE_INFO_ *in, UINT32 nout, const MFT_REGISTER_TYPE_INFO_ *out)
{
    GUID cid{}, cat{};
    if (!clsid || !category || !tt_probe_read_guid(clsid, &cid) || !tt_probe_read_guid(category, &cat))
        return E_POINTER;
    static const GUID zero_guid = {};
    if (tt_guid_eq(cid, zero_guid) || tt_guid_eq(cat, zero_guid)) return E_INVALIDARG;
    return register_local(nullptr, cid, cat, name, flags, nin, in, nout, out);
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
    if (!tt::com_clear(out)) return E_POINTER;
    return tt::com_publish_owned(out, new (std::nothrow) MftActivate);
}

TT_EXPORTS("mfplat", mfplat_mft,
    TT_X(MFTEnumEx), TT_X(MFTEnum2), TT_X(MFTEnum), TT_X(MFTGetInfo), TT_X(MFTRegisterLocal), TT_X(MFTUnregisterLocal), TT_X(MFClearLocalMFTs),
    TT_X(MFTRegisterLocalByCLSID), TT_X(MFTUnregisterLocalByCLSID), TT_X(MFCreateTransformActivate))

/* msvproc.dll (MV-1): Video Processor MFT server. Recorded Win11 26100 exports (ordinals differ across builds: not pinned). */
static WINAPI HRESULT tt_msvproc_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_msvproc_DllGetActivationFactory(void *name, void **factory)
{
    (void)name;
    if (!tt::com_clear(factory)) return E_POINTER;
    return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}
static WINAPI HRESULT tt_msvproc_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof(*clsid)) || !tt_mem_readable(iid, sizeof(*iid)))
        return E_INVALIDARG;
    if (!tt_guid_eq(*clsid, CLSID_VideoProcessorMFT))
        return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    return tt_dll_get_class_object(clsid, iid, out);
}
TT_EXPORTS("msvproc", msvproc,
    { "DllCanUnloadNow", (void *)tt_msvproc_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_msvproc_DllGetActivationFactory },
    { "DllGetClassObject", (void *)tt_msvproc_DllGetClassObject })
