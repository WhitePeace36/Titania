/*
 * Multimedia audio drivers & legacy DirectMusic helper:
 *   - dmusic32.dll   : CreateCDirectMusicEmulatePort, EnumLegacyDevices
 *   - midimap.dll    : DriverProc, modMessage (MIDI Mapper -> winmm MIDI out)
 *   - msacm32.drv    : DriverProc, widMessage, wodMessage (Wave Mapper -> winmm wave)
 *   - imaadp32.acm   : DriverProc (IMA ADPCM <-> PCM ACM codec driver)
 *   - msadp32.acm    : DriverProc (Microsoft ADPCM <-> PCM ACM codec driver)
 *   - msg711.acm     : DriverProc (CCITT G.711 A-Law / u-Law <-> PCM ACM codec driver)
 *   - msgsm32.acm    : DriverProc (Microsoft GSM 6.10 <-> PCM ACM codec driver)
 *   - l3codeca.acm   : DriverProc (Fraunhofer IIS MPEG Layer-3 -> PCM ACM codec driver)
 *   - mcicda.dll     : DriverProc (MCI CD Audio driver -> winmm MCI)
 *   - mciseq.dll     : DriverProc (MCI MIDI Sequencer driver -> winmm MCI)
 *   - mciwave.dll    : DriverProc (MCI Waveform Audio driver -> winmm MCI)
 *
 * Audio output/input flows exclusively through Titania's winmm (PipeWire) and ACM
 * layers; FFmpeg (tt_av_load) is used when present for GSM 6.10 and MP3 streams.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/mpeg_audio.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "acm.h"
#ifdef TT_HAVE_FFMPEG
#include "mf_ffmpeg.h"
#endif
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <vector>

namespace {

/* ================================================================== common helpers */

#define WMM_API(name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "winmm", "" name); })

static inline void copy_wstr_n(WCHAR *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        for (; src[i] && i + 1 < cap; i++)
            dst[i] = (WCHAR)(uint8_t)src[i];
    }
    dst[i] = 0;
}

static inline int clamp16_i(int v)
{
    return v < -32768 ? -32768 : (v > 32767 ? 32767 : v);
}

static inline void copy_wstr_unaligned(void *dst_bytes, size_t cap, const char *src)
{
    if (!dst_bytes || cap == 0) return;
    std::vector<WCHAR> tmp(cap, 0);
    copy_wstr_n(tmp.data(), cap, src);
    memcpy(dst_bytes, tmp.data(), cap * sizeof(WCHAR));
}

constexpr DWORD mk_fcc(char a, char b, char c, char d)
{
    return (DWORD)(uint8_t)a | ((DWORD)(uint8_t)b << 8) | ((DWORD)(uint8_t)c << 16) | ((DWORD)(uint8_t)d << 24);
}

/* Standard DRV_* messages */
constexpr UINT DRV_LOAD_            = 0x0001;
constexpr UINT DRV_ENABLE_          = 0x0002;
constexpr UINT DRV_OPEN_            = 0x0003;
constexpr UINT DRV_CLOSE_           = 0x0004;
constexpr UINT DRV_DISABLE_         = 0x0005;
constexpr UINT DRV_FREE_            = 0x0006;
constexpr UINT DRV_CONFIGURE_       = 0x0007;
constexpr UINT DRV_QUERYCONFIGURE_  = 0x0008;
constexpr UINT DRV_INSTALL_         = 0x0009;
constexpr UINT DRV_REMOVE_          = 0x000A;
constexpr LRESULT DRVCNF_OK_        = 1;
constexpr LRESULT DRVCNF_RESTART_   = 2;

/* Standard MMRESULT / ACMERR codes */
typedef UINT MMRESULT_;
constexpr MMRESULT_ MMSYSERR_NOERROR_       = 0;
constexpr MMRESULT_ MMSYSERR_ERROR_         = 1;
constexpr MMRESULT_ MMSYSERR_BADDEVICEID_   = 2;
constexpr MMRESULT_ MMSYSERR_INVALHANDLE_   = 5;
constexpr MMRESULT_ MMSYSERR_NODRIVER_      = 6;
constexpr MMRESULT_ MMSYSERR_NOMEM_         = 7;
constexpr MMRESULT_ MMSYSERR_NOTSUPPORTED_  = 8;
constexpr MMRESULT_ MMSYSERR_INVALFLAG_     = 10;
constexpr MMRESULT_ MMSYSERR_INVALPARAM_    = 11;
constexpr MMRESULT_ ACMERR_NOTPOSSIBLE_     = 512;

constexpr UINT WAVE_MAPPER_ = (UINT)-1;
constexpr UINT MIDI_MAPPER_ = (UINT)-1;

/* ================================================================== ACM driver protocol */

constexpr UINT ACMDM_BASE_              = 0x6000;
constexpr UINT ACMDM_DRIVER_NOTIFY_     = ACMDM_BASE_ + 1;
constexpr UINT ACMDM_DRIVER_DETAILS_    = ACMDM_BASE_ + 10;
constexpr UINT ACMDM_DRIVER_ABOUT_      = ACMDM_BASE_ + 11;
constexpr UINT ACMDM_FORMATTAG_DETAILS_ = ACMDM_BASE_ + 25;
constexpr UINT ACMDM_FORMAT_DETAILS_    = ACMDM_BASE_ + 26;
constexpr UINT ACMDM_FORMAT_SUGGEST_    = ACMDM_BASE_ + 27;
constexpr UINT ACMDM_STREAM_OPEN_       = ACMDM_BASE_ + 76;
constexpr UINT ACMDM_STREAM_CLOSE_      = ACMDM_BASE_ + 77;
constexpr UINT ACMDM_STREAM_SIZE_       = ACMDM_BASE_ + 78;
constexpr UINT ACMDM_STREAM_CONVERT_    = ACMDM_BASE_ + 79;
constexpr UINT ACMDM_STREAM_RESET_      = ACMDM_BASE_ + 80;
constexpr UINT ACMDM_STREAM_PREPARE_    = ACMDM_BASE_ + 81;
constexpr UINT ACMDM_STREAM_UNPREPARE_  = ACMDM_BASE_ + 82;

constexpr DWORD ACMDRIVERDETAILS_FCCTYPE_AUDIOCODEC_ = mk_fcc('a', 'u', 'd', 'c');
constexpr DWORD ACMDRIVERDETAILS_SUPPORTF_CODEC_     = 0x00000001u;
constexpr DWORD ACM_FORMATTAGDETAILSF_INDEX_         = 0x00000000u;
constexpr DWORD ACM_FORMATTAGDETAILSF_FORMATTAG_     = 0x00000001u;
constexpr DWORD ACM_FORMATTAGDETAILSF_LARGESTSIZE_   = 0x00000002u;
constexpr DWORD ACM_FORMATTAGDETAILSF_QUERYMASK_     = 0x0000000Fu;
constexpr DWORD ACM_FORMATDETAILSF_INDEX_            = 0x00000000u;
constexpr DWORD ACM_FORMATDETAILSF_FORMAT_           = 0x00000001u;
constexpr DWORD ACM_FORMATDETAILSF_QUERYMASK_        = 0x0000000Fu;
constexpr DWORD ACM_FORMATSUGGESTF_WFORMATTAG_       = 0x00010000u;
constexpr DWORD ACM_FORMATSUGGESTF_NCHANNELS_        = 0x00020000u;
constexpr DWORD ACM_FORMATSUGGESTF_NSAMPLESPERSEC_   = 0x00040000u;
constexpr DWORD ACM_FORMATSUGGESTF_WBITSPERSAMPLE_   = 0x00080000u;
constexpr DWORD ACM_FORMATSUGGESTF_TYPEMASK_         = 0x00FF0000u;
constexpr DWORD ACM_STREAMOPENF_QUERY_               = 0x00000001u;
constexpr DWORD ACM_STREAMOPENF_ASYNC_               = 0x00000002u;
constexpr DWORD ACM_STREAMSIZEF_SOURCE_              = 0x00000000u;
constexpr DWORD ACM_STREAMSIZEF_DESTINATION_         = 0x00000001u;
constexpr DWORD ACM_STREAMSIZEF_QUERYMASK_           = 0x0000000Fu;
constexpr DWORD ACM_STREAMCONVERTF_START_            = 0x00000010u;

constexpr WORD TAG_PCM_     = 0x0001;
constexpr WORD TAG_MSADPCM_ = 0x0002;
constexpr WORD TAG_ALAW_    = 0x0006;
constexpr WORD TAG_MULAW_   = 0x0007;
constexpr WORD TAG_IMA_     = 0x0011;
constexpr WORD TAG_GSM610_  = 0x0031;
constexpr WORD TAG_MP3_     = 0x0055;

#pragma pack(push, 1)
struct WFX_ {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
};

struct ACMDRIVERDETAILSW_ {
    DWORD  cbStruct;
    DWORD  fccType;
    DWORD  fccComp;
    WORD   wMid;
    WORD   wPid;
    DWORD  vdwACM;
    DWORD  vdwDriver;
    DWORD  fdwSupport;
    DWORD  cFormatTags;
    DWORD  cFilterTags;
    HANDLE hicon;
    WCHAR  szShortName[32];
    WCHAR  szLongName[128];
    WCHAR  szCopyright[80];
    WCHAR  szLicensing[128];
    WCHAR  szFeatures[512];
};

struct ACMFORMATTAGDETAILSW_ {
    DWORD cbStruct;
    DWORD dwFormatTagIndex;
    DWORD dwFormatTag;
    DWORD cbFormatSize;
    DWORD fdwSupport;
    DWORD cStandardFormats;
    WCHAR szFormatTag[48];
};

struct ACMFORMATDETAILSW_ {
    DWORD  cbStruct;
    DWORD  dwFormatIndex;
    DWORD  dwFormatTag;
    DWORD  fdwSupport;
    void  *pwfx;
    DWORD  cbwfx;
    WCHAR  szFormat[128];
};

struct ACMDRVSTREAMHEADER_ {
    DWORD      cbStruct;
    DWORD      fdwStatus;
    DWORD_PTR  dwUser;
    BYTE      *pbSrc;
    DWORD      cbSrcLength;
    DWORD      cbSrcLengthUsed;
    DWORD_PTR  dwSrcUser;
    BYTE      *pbDst;
    DWORD      cbDstLength;
    DWORD      cbDstLengthUsed;
    DWORD_PTR  dwDstUser;
    DWORD      fdwConvert;
    void      *padshNext;
    DWORD      fdwDriver;
    DWORD_PTR  dwDriver;
    DWORD      fdwPrepared;
    DWORD_PTR  dwPrepared;
    BYTE      *pbPreparedSrc;
    DWORD      cbPreparedSrcLength;
    BYTE      *pbPreparedDst;
    DWORD      cbPreparedDstLength;
};

struct ACMDRVOPENDESCW_ {
    DWORD        cbStruct;
    DWORD        fccType;
    DWORD        fccComp;
    DWORD        dwVersion;
    DWORD        dwFlags;
    DWORD        dwError;
    const WCHAR *pszSectionName;
    const WCHAR *pszAliasName;
    DWORD        dnDevNode;
};

struct ACMDRVSTREAMINSTANCE_ {
    DWORD      cbStruct;
    void      *pwfxSrc;
    void      *pwfxDst;
    void      *pwfltr;
    DWORD_PTR  dwCallback;
    DWORD_PTR  dwInstance;
    DWORD      fdwOpen;
    DWORD      fdwDriver;
    DWORD_PTR  dwDriver;
    HANDLE     has;
};

struct ACMDRVSTREAMSIZE_ {
    DWORD cbStruct;
    DWORD fdwSize;
    DWORD cbSrcLength;
    DWORD cbDstLength;
};

struct ACMDRVFORMATSUGGEST_ {
    DWORD  cbStruct;
    DWORD  fdwSuggest;
    void  *pwfxSrc;
    DWORD  cbwfxSrc;
    void  *pwfxDst;
    DWORD  cbwfxDst;
};
#pragma pack(pop)
/* msacmdrv.h packs to 1 byte (bug: these had natural alignment on x64) */
static_assert(sizeof(ACMDRVOPENDESCW_) == (sizeof(void *) == 8 ? 44 : 36), "ACMDRVOPENDESCW size");
static_assert(sizeof(ACMDRVSTREAMINSTANCE_) == (sizeof(void *) == 8 ? 68 : 40), "ACMDRVSTREAMINSTANCE size");
static_assert(sizeof(ACMDRVFORMATSUGGEST_) == (sizeof(void *) == 8 ? 32 : 24), "ACMDRVFORMATSUGGEST size");

/* ---- Safe WAVEFORMATEX parsing (including GSM 6.10 & MP3) ---- */

struct ExtFormat {
    WORD    tag = 0, channels = 0, bits = 0, align = 0;
    DWORD   rate = 0, avg = 0;
    WORD    spb = 1;
    WORD    ncoef = 0;
    int16_t coef[64] = {};
};

static DWORD ext_format_size(WORD tag)
{
    switch (tag) {
    case TAG_PCM_:     return 16;
    case TAG_ALAW_:
    case TAG_MULAW_:   return 18;
    case TAG_IMA_:     return 20;   /* 18 + 2 (wSamplesPerBlock) */
    case TAG_GSM610_:  return 20;   /* 18 + 2 (wSamplesPerBlock = 320) */
    case TAG_MP3_:     return 30;   /* 18 + 12 (MPEGLAYER3WAVEFORMAT) */
    case TAG_MSADPCM_: return 50;   /* 18 + 32 (spb + ncoef + 7*4) */
    default:           return 18;
    }
}

static bool parse_ext_format(const void *pwfx, ExtFormat *out)
{
    if (!pwfx || !out || !tt_mem_readable(pwfx, 16)) return false;
    WFX_ w = {};
    memcpy(&w, pwfx, 16);
    if (w.wFormatTag != TAG_PCM_) {
        if (!tt_mem_readable(pwfx, 18)) return false;
        memcpy(&w.cbSize, (const BYTE *)pwfx + 16, 2);
    }
    if (w.nChannels == 0 || w.nChannels > 2) return false;
    if (w.nSamplesPerSec < 4000 || w.nSamplesPerSec > 192000) return false;

    *out = {};
    out->tag = w.wFormatTag;
    out->channels = w.nChannels;
    out->rate = w.nSamplesPerSec;
    out->avg = w.nAvgBytesPerSec;
    out->align = w.nBlockAlign;
    out->bits = w.wBitsPerSample;

    switch (w.wFormatTag) {
    case TAG_PCM_: {
        if (w.wBitsPerSample != 8 && w.wBitsPerSample != 16) return false;
        WORD expected_align = (WORD)(w.nChannels * (w.wBitsPerSample / 8));
        if (w.nBlockAlign == 0) out->align = expected_align;
        else if (w.nBlockAlign != expected_align) return false;
        out->spb = 1;
        return true;
    }
    case TAG_ALAW_:
    case TAG_MULAW_: {
        if (w.wBitsPerSample != 8) return false;
        if (w.nBlockAlign == 0) out->align = w.nChannels;
        else if (w.nBlockAlign != w.nChannels) return false;
        out->spb = 1;
        return true;
    }
    case TAG_IMA_: {
        if (w.wBitsPerSample != 4 || w.cbSize < 2) return false;
        if (!tt_mem_readable((const BYTE *)pwfx + 18, 2)) return false;
        WORD spb = 0;
        memcpy(&spb, (const BYTE *)pwfx + 18, 2);
        if (w.nBlockAlign <= 4u * w.nChannels || (w.nBlockAlign % (4u * w.nChannels)) != 0) return false;
        uint32_t expected_spb = ((uint32_t)w.nBlockAlign - 4u * w.nChannels) * 2u / w.nChannels + 1u;
        if (expected_spb > 0xFFFFu || spb != (WORD)expected_spb) return false;
        out->spb = spb;
        return true;
    }
    case TAG_MSADPCM_: {
        if (w.wBitsPerSample != 4 || w.cbSize < 4) return false;
        if (!tt_mem_readable((const BYTE *)pwfx + 18, 4)) return false;
        WORD spb = 0, ncoef = 0;
        memcpy(&spb, (const BYTE *)pwfx + 18, 2);
        memcpy(&ncoef, (const BYTE *)pwfx + 20, 2);
        if (ncoef == 0 || ncoef > 32) return false;
        size_t need = 4u + (size_t)ncoef * 4u;
        if (w.cbSize < need || !tt_mem_readable((const BYTE *)pwfx + 18, need)) return false;
        if (w.nBlockAlign <= 7u * w.nChannels) return false;
        uint32_t expected_spb = ((uint32_t)w.nBlockAlign - 7u * w.nChannels) * 2u / w.nChannels + 2u;
        if (expected_spb < 2u || expected_spb > 0xFFFFu || spb != (WORD)expected_spb) return false;
        out->spb = spb;
        out->ncoef = ncoef;
        memcpy(out->coef, (const BYTE *)pwfx + 22, (size_t)ncoef * 4u);
        return true;
    }
    case TAG_GSM610_: {
        if (w.nChannels != 1 || w.wBitsPerSample != 0) return false;
        if (w.nBlockAlign != 65 || w.cbSize < 2) return false;
        if (!tt_mem_readable((const BYTE *)pwfx + 18, 2)) return false;
        WORD spb = 0;
        memcpy(&spb, (const BYTE *)pwfx + 18, 2);
        if (spb != 320) return false;
        out->spb = 320;
        return true;
    }
    case TAG_MP3_: {
        if (w.cbSize < 12 || !tt_mem_readable((const BYTE *)pwfx + 18, 12)) return false;
        out->align = w.nBlockAlign ? w.nBlockAlign : 1;
        out->spb = 1152;
        return true;
    }
    default:
        return false;
    }
}

static tt_acm::Format to_acm_fmt(const ExtFormat &e)
{
    tt_acm::Format f = {};
    f.tag = e.tag; f.channels = e.channels; f.bits = e.bits;
    f.align = e.align; f.rate = e.rate; f.avg = e.avg;
    f.spb = e.spb; f.ncoef = e.ncoef;
    memcpy(f.coef, e.coef, sizeof f.coef);
    return f;
}

static DWORD build_std_wfx(WORD tag, WORD ch, DWORD rate, WORD bits, BYTE *out, DWORD max_cb)
{
    DWORD sz = ext_format_size(tag);
    if (!out || max_cb < sz) return 0;
    memset(out, 0, sz);
    WFX_ w = {};
    w.wFormatTag = tag;
    w.nChannels = ch;
    w.nSamplesPerSec = rate;
    switch (tag) {
    case TAG_PCM_:
        w.wBitsPerSample = bits;
        w.nBlockAlign = (WORD)(ch * (bits / 8));
        w.nAvgBytesPerSec = rate * w.nBlockAlign;
        memcpy(out, &w, 16);
        return 16;
    case TAG_ALAW_:
    case TAG_MULAW_:
        w.wBitsPerSample = 8;
        w.nBlockAlign = ch;
        w.nAvgBytesPerSec = rate * ch;
        w.cbSize = 0;
        memcpy(out, &w, 18);
        return 18;
    case TAG_IMA_: {
        DWORD mult = rate / 11025 ? rate / 11025 : 1;
        w.wBitsPerSample = 4;
        w.nBlockAlign = (WORD)(256u * ch * mult);
        WORD spb = (WORD)((w.nBlockAlign - 4u * ch) * 2u / ch + 1u);
        w.nAvgBytesPerSec = (DWORD)((uint64_t)rate * w.nBlockAlign / spb);
        w.cbSize = 2;
        memcpy(out, &w, 18);
        memcpy(out + 18, &spb, 2);
        return 20;
    }
    case TAG_MSADPCM_: {
        static const int16_t k_coef[14] = { 256, 0, 512, -256, 0, 0, 192, 64, 240, 0, 460, -208, 392, -232 };
        DWORD mult = rate / 11025 ? rate / 11025 : 1;
        w.wBitsPerSample = 4;
        w.nBlockAlign = (WORD)(256u * ch * mult);
        WORD spb = (WORD)((w.nBlockAlign - 7u * ch) * 2u / ch + 2u);
        WORD ncoef = 7;
        w.nAvgBytesPerSec = (DWORD)((uint64_t)rate * w.nBlockAlign / spb);
        w.cbSize = 32;
        memcpy(out, &w, 18);
        memcpy(out + 18, &spb, 2);
        memcpy(out + 20, &ncoef, 2);
        memcpy(out + 22, k_coef, sizeof k_coef);
        return 50;
    }
    case TAG_GSM610_: {
        w.nChannels = 1;
        w.wBitsPerSample = 0;
        w.nBlockAlign = 65;
        w.nAvgBytesPerSec = (DWORD)((uint64_t)rate * 65u / 320u);
        w.cbSize = 2;
        WORD spb = 320;
        memcpy(out, &w, 18);
        memcpy(out + 18, &spb, 2);
        return 20;
    }
    case TAG_MP3_: {
        w.wBitsPerSample = 0;
        w.nBlockAlign = 1;
        w.nAvgBytesPerSec = 16000; /* 128 kbps default */
        w.cbSize = 12;
        memcpy(out, &w, 18);
        WORD id = 1;            /* MPEGLAYER3_ID_MPEG */
        DWORD flags = 2;        /* MPEGLAYER3_FLAG_PADDING_OFF */
        WORD block_sz = 417;    /* 128 kbps @ 44.1 kHz frame */
        WORD frames_per_blk = 1;
        WORD delay = 1393;
        memcpy(out + 18, &id, 2);
        memcpy(out + 20, &flags, 4);
        memcpy(out + 24, &block_sz, 2);
        memcpy(out + 26, &frames_per_blk, 2);
        memcpy(out + 28, &delay, 2);
        return 30;
    }
    default:
        return 0;
    }
}

/* ---- IMA ADPCM & MS ADPCM encoders (to complement tt_acm::decode) ---- */

static const int k_ima_step[89] = {
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442,
    11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767
};
static const int k_ima_idx_adj[16] = { -1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8 };

static BYTE ima_encode_nibble(int sample, int &pred, int &idx)
{
    int step = k_ima_step[idx];
    int diff = sample - pred;
    BYTE nib = 0;
    if (diff < 0) { nib = 8; diff = -diff; }
    int vpdiff = step >> 3;
    if (diff >= step)      { nib |= 4; diff -= step;      vpdiff += step; }
    if (diff >= (step >> 1)) { nib |= 2; diff -= step >> 1; vpdiff += step >> 1; }
    if (diff >= (step >> 2)) { nib |= 1;                    vpdiff += step >> 2; }
    pred = clamp16_i(pred + ((nib & 8) ? -vpdiff : vpdiff));
    idx = std::clamp(idx + k_ima_idx_adj[nib], 0, 88);
    return nib;
}

static void ima_encode_block(const ExtFormat &dst, const int16_t *pcm, DWORD frames, BYTE *out, int pred[2], int idx[2])
{
    memset(out, 0, dst.align);
    const WORD ch = dst.channels;
    for (WORD c = 0; c < ch; c++) {
        pred[c] = frames > 0 ? pcm[c] : 0;
        int16_t p16 = (int16_t)pred[c];
        out[c * 4 + 0] = (BYTE)(p16 & 0xFF);
        out[c * 4 + 1] = (BYTE)((p16 >> 8) & 0xFF);
        out[c * 4 + 2] = (BYTE)idx[c];
        out[c * 4 + 3] = 0;
    }
    BYTE *p = out + 4u * ch;
    const BYTE *end = out + dst.align;
    DWORD f = 1;
    while (p + 4u * ch <= end && f < dst.spb) {
        for (WORD c = 0; c < ch; c++) {
            for (int b = 0; b < 4; b++) {
                DWORD f0 = f + (DWORD)(b * 2);
                DWORD f1 = f0 + 1;
                int s0 = f0 < frames ? pcm[f0 * ch + c] : 0;
                int s1 = f1 < frames ? pcm[f1 * ch + c] : 0;
                BYTE n0 = ima_encode_nibble(s0, pred[c], idx[c]);
                BYTE n1 = ima_encode_nibble(s1, pred[c], idx[c]);
                *p++ = (BYTE)(n0 | (n1 << 4));
            }
        }
        f += 8;
    }
}

static void msadpcm_encode_block(const ExtFormat &dst, const int16_t *pcm, DWORD frames, BYTE *out)
{
    static const int k_adapt[16] = { 230, 230, 230, 230, 307, 409, 512, 614, 768, 614, 512, 409, 307, 230, 230, 230 };
    memset(out, 0, dst.align);
    const WORD ch = dst.channels;
    int s2[2] = {}, s1[2] = {}, delta[2] = { 16, 16 };
    int c1[2] = { dst.coef[0], dst.coef[0] };
    int c2[2] = { dst.coef[1], dst.coef[1] };
    size_t pos = 0;
    for (WORD c = 0; c < ch; c++) out[pos++] = 0; /* predictor 0 (256, 0) */
    for (WORD c = 0; c < ch; c++) {
        int a = frames > 0 ? pcm[c] : 0;
        int b = frames > 1 ? pcm[ch + c] : a;
        int d = std::abs(b - a) / 4;
        delta[c] = d < 16 ? 16 : (d > 32767 ? 32767 : d);
        int16_t d16 = (int16_t)delta[c];
        out[pos++] = (BYTE)(d16 & 0xFF);
        out[pos++] = (BYTE)((d16 >> 8) & 0xFF);
    }
    for (WORD c = 0; c < ch; c++) {
        s1[c] = frames > 1 ? pcm[ch + c] : (frames > 0 ? pcm[c] : 0);
        int16_t v = (int16_t)s1[c];
        out[pos++] = (BYTE)(v & 0xFF);
        out[pos++] = (BYTE)((v >> 8) & 0xFF);
    }
    for (WORD c = 0; c < ch; c++) {
        s2[c] = frames > 0 ? pcm[c] : 0;
        int16_t v = (int16_t)s2[c];
        out[pos++] = (BYTE)(v & 0xFF);
        out[pos++] = (BYTE)((v >> 8) & 0xFF);
    }
    bool hi = true;
    BYTE cur = 0;
    for (DWORD f = 2; f < dst.spb && pos < dst.align; f++) {
        for (WORD c = 0; c < ch && pos < dst.align; c++) {
            int pred = (s1[c] * c1[c] + s2[c] * c2[c]) / 256;
            int target = f < frames ? pcm[f * ch + c] : 0;
            int err = target - pred;
            int q = (err >= 0) ? (err + delta[c] / 2) / delta[c] : (err - delta[c] / 2) / delta[c];
            q = std::clamp(q, -8, 7);
            BYTE nib = (BYTE)(q & 0x0F);
            pred = clamp16_i(pred + q * delta[c]);
            s2[c] = s1[c];
            s1[c] = pred;
            int64_t nd = (int64_t)k_adapt[nib] * delta[c] / 256;
            delta[c] = nd < 16 ? 16 : (nd > 0x00FFFFFF ? 0x00FFFFFF : (int)nd);
            if (hi) { cur = (BYTE)(nib << 4); hi = false; }
            else    { out[pos++] = (BYTE)(cur | nib); hi = true; }
        }
    }
    if (!hi && pos < dst.align) out[pos++] = cur;
}

static inline int16_t read_pcm_sample(const BYTE *p, WORD bits)
{
    if (bits == 8) return (int16_t)(((int)*p - 128) << 8);
    return (int16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline void write_pcm_sample(BYTE *p, WORD bits, int16_t s)
{
    if (bits == 8) *p = (BYTE)((s >> 8) + 128);
    else { p[0] = (BYTE)(s & 0xFF); p[1] = (BYTE)((s >> 8) & 0xFF); }
}

/* ---- ACM Codec Driver engine (shared across imaadp32, msadp32, msg711, msgsm32, l3codeca) ---- */

enum class AcmCodecKind { IMA, MSADPCM, G711, GSM610, MP3 };

struct AcmCodecMeta {
    AcmCodecKind kind;
    WORD         wPid;
    const char  *short_name;
    const char  *long_name;
    const char  *features;
    WORD         tags[3];
    DWORD        ntags;
};

static const AcmCodecMeta k_acm_meta[] = {
    { AcmCodecKind::IMA,     34, "Microsoft IMA ADPCM", "Microsoft IMA ADPCM CODEC",
      "Compresses and decompresses IMA ADPCM audio data.", { TAG_PCM_, TAG_IMA_, 0 }, 2 },
    { AcmCodecKind::MSADPCM, 33, "MS-ADPCM", "Microsoft ADPCM CODEC",
      "Compresses and decompresses Microsoft ADPCM audio data.", { TAG_PCM_, TAG_MSADPCM_, 0 }, 2 },
    { AcmCodecKind::G711,    37, "Microsoft CCITT G.711", "Microsoft CCITT G.711 A-Law and u-Law CODEC",
      "Compresses and decompresses CCITT G.711 A-Law and u-Law audio data.", { TAG_PCM_, TAG_ALAW_, TAG_MULAW_ }, 3 },
    { AcmCodecKind::GSM610,  36, "Microsoft GSM 6.10", "Microsoft GSM 6.10 Audio CODEC",
      "Compresses and decompresses GSM 6.10 audio data.", { TAG_PCM_, TAG_GSM610_, 0 }, 2 },
    { AcmCodecKind::MP3,     85, "Fraunhofer IIS MPEG Layer-3", "Fraunhofer IIS MPEG Layer-3 Codec (decode)",
      "Decompresses MPEG Layer-3 (MP3) audio data.", { TAG_PCM_, TAG_MP3_, 0 }, 2 },
};

static const AcmCodecMeta &acm_meta(AcmCodecKind k) { return k_acm_meta[(int)k]; }

static const char *tag_name(WORD tag)
{
    switch (tag) {
    case TAG_PCM_:     return "PCM";
    case TAG_MSADPCM_: return "Microsoft ADPCM";
    case TAG_ALAW_:    return "CCITT A-Law";
    case TAG_MULAW_:   return "CCITT u-Law";
    case TAG_IMA_:     return "IMA ADPCM";
    case TAG_GSM610_:  return "GSM 6.10";
    case TAG_MP3_:     return "MPEG Layer-3";
    default:           return "";
    }
}

struct AcmDrvStream {
    AcmCodecKind kind;
    ExtFormat    src, dst;
    /* the state below. Program memory is only copied (tt_peek_copy, tt_poke_copy) while it is held: no fault leaves it
     * locked, and as a no-suspend region it lets a TerminateThread wait until the conversion is over */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    int          ima_pred[2] = {}, ima_idx[2] = {};
    AcmDrvStream() = default;
    AcmDrvStream(const AcmDrvStream &) = delete;
    AcmDrvStream &operator=(const AcmDrvStream &) = delete;
#ifdef TT_HAVE_FFMPEG
    AVCodecContext *av_ctx = nullptr;
    AVPacket       *av_pkt = nullptr;
    AVFrame        *av_frm = nullptr;
    SwrContext     *av_swr = nullptr;
    bool            av_is_enc = false;
    std::vector<BYTE> pending_out;
    std::vector<BYTE> mp3_in;   /* the start of a frame whose rest comes with the next conversion */
    ~AcmDrvStream()
    {
        pthread_mutex_destroy(&lock);
        if (av_swr) { av.swr_free(&av_swr); }
        if (av_frm) { av.av_frame_free(&av_frm); }
        if (av_pkt) { av.av_packet_free(&av_pkt); }
        if (av_ctx) { av.avcodec_free_context(&av_ctx); }
    }
#else
    ~AcmDrvStream() { pthread_mutex_destroy(&lock); }
#endif
};

static pthread_mutex_t g_acm_drv_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::map<DWORD_PTR, std::shared_ptr<AcmDrvStream>> g_acm_streams;   /* the lock covers the map only */
static std::atomic<uint32_t> g_acm_next_id{ 0x1000 };
/* the stream, kept alive while a call uses it (nullptr: closed) */
static std::shared_ptr<AcmDrvStream> acm_stream_ref(DWORD_PTR id)
{
    tt::SysvScopedLock l(g_acm_drv_mtx);
    auto it = g_acm_streams.find(id);
    return it == g_acm_streams.end() ? nullptr : it->second;
}

static bool acm_codec_has_tag(const AcmCodecMeta &m, WORD tag)
{
    for (DWORD i = 0; i < m.ntags; i++) if (m.tags[i] == tag) return true;
    return false;
}

static bool acm_codec_pair_ok(AcmCodecKind k, const ExtFormat &s, const ExtFormat &d)
{
    const AcmCodecMeta &m = acm_meta(k);
    if (!acm_codec_has_tag(m, s.tag) || !acm_codec_has_tag(m, d.tag)) return false;
    if (s.tag == d.tag) return false;
    if (s.rate != d.rate || s.channels != d.channels) return false;
    if (k == AcmCodecKind::MP3) {
        if (s.tag != TAG_MP3_ || d.tag != TAG_PCM_) return false;
    }
    if (k == AcmCodecKind::GSM610) {
        if (s.tag != TAG_GSM610_ || d.tag != TAG_PCM_) return false;
    }
    if (s.tag == TAG_PCM_ && s.bits != 8 && s.bits != 16) return false;
    if (d.tag == TAG_PCM_ && d.bits != 8 && d.bits != 16) return false;
    return true;
}

#ifdef TT_HAVE_FFMPEG
static bool acm_init_ffmpeg(AcmDrvStream *st)
{
    if (!tt_av_load()) return false;
    AVCodecID cid = (st->kind == AcmCodecKind::GSM610) ? AV_CODEC_ID_GSM_MS : AV_CODEC_ID_MP3;
    bool decode = (st->dst.tag == TAG_PCM_);
    st->av_is_enc = !decode;
    const AVCodec *codec = decode ? av.avcodec_find_decoder(cid) : av.avcodec_find_encoder(cid);
    if (!codec) return false;
    st->av_ctx = av.avcodec_alloc_context3(codec);
    st->av_pkt = av.av_packet_alloc();
    st->av_frm = av.av_frame_alloc();
    if (!st->av_ctx || !st->av_pkt || !st->av_frm) return false;
    st->av_ctx->sample_rate = (int)st->src.rate;
    av.av_channel_layout_default(&st->av_ctx->ch_layout, st->src.channels);
    if (!decode) {
        st->av_ctx->sample_fmt = AV_SAMPLE_FMT_S16;
        st->av_ctx->bit_rate = (int64_t)st->dst.avg * 8;
    }
    if (av.avcodec_open2(st->av_ctx, codec, nullptr) < 0) return false;
    return true;
}

/* the packet in st->av_pkt to samples at the end of st->pending_out */
static MMRESULT_ acm_decode_packet(AcmDrvStream *st)
{
    int sr = av.avcodec_send_packet(st->av_ctx, st->av_pkt);
    av.av_packet_unref(st->av_pkt);
    if (sr < 0) return MMSYSERR_NOERROR_;   /* a damaged frame: skipped */
    while (true) {
        av.av_frame_unref(st->av_frm);
        int rr = av.avcodec_receive_frame(st->av_ctx, st->av_frm);
        if (rr < 0 || st->av_frm->nb_samples <= 0) break;
        AVSampleFormat want_fmt = (st->dst.bits == 8) ? AV_SAMPLE_FMT_U8 : AV_SAMPLE_FMT_S16;
        if (!st->av_swr) {
            AVChannelLayout out_ch = {};
            av.av_channel_layout_default(&out_ch, st->dst.channels);
            int r = av.swr_alloc_set_opts2(&st->av_swr, &out_ch, want_fmt, (int)st->dst.rate,
                                           &st->av_frm->ch_layout, (AVSampleFormat)st->av_frm->format,
                                           st->av_frm->sample_rate, 0, nullptr);
            av.av_channel_layout_uninit(&out_ch);
            if (r < 0 || av.swr_init(st->av_swr) < 0) { av.swr_free(&st->av_swr); return MMSYSERR_ERROR_; }
        }
        int max_out = av.swr_get_out_samples(st->av_swr, st->av_frm->nb_samples);
        if (max_out <= 0) continue;
        size_t out_bytes = 0, new_sz = 0;
        size_t old_sz = st->pending_out.size();
        if (!tt::checked_mul((size_t)max_out, (size_t)st->dst.align, &out_bytes) ||
            !tt::checked_add(old_sz, out_bytes, &new_sz) ||
            !tt::try_vec_grow(st->pending_out, new_sz))
            return MMSYSERR_NOMEM_;
        st->pending_out.resize(new_sz);
        uint8_t *out_ptrs[1] = { st->pending_out.data() + old_sz };
        int got = av.swr_convert(st->av_swr, out_ptrs, max_out,
                                 (const uint8_t *const *)st->av_frm->extended_data, st->av_frm->nb_samples);
        if (got > 0) st->pending_out.resize(old_sz + (size_t)got * st->dst.align);
        else st->pending_out.resize(old_sz);
    }
    return MMSYSERR_NOERROR_;
}

/* MP3 comes in pieces of any size: whole frames go to the decoder, the start of the next one waits for its rest. (Bug: a
 * piece was taken for a frame, and one that did not begin and end with frames gave no sound.) */
static MMRESULT_ acm_decode_mp3(AcmDrvStream *st, const BYTE *src, DWORD src_len, DWORD dst_len, size_t *consumed)
{
    std::vector<BYTE> &in = st->mp3_in;
    size_t pos = 0;
    MMRESULT_ r = MMSYSERR_NOERROR_;
    while (r == MMSYSERR_NOERROR_ && st->pending_out.size() < dst_len) {
        tt_mpeg_audio_hdr h{};
        while (in.size() - pos >= 4 && !(tt_mpeg_audio_parse_hdr(&in[pos], 4, &h) && h.layer == 1)) pos++;   /* tags, damage */
        if (in.size() - pos >= 4 && in.size() - pos >= h.frame_bytes) {
            av.av_packet_unref(st->av_pkt);
            if (av.av_new_packet(st->av_pkt, (int)h.frame_bytes) < 0) { r = MMSYSERR_NOMEM_; break; }
            memcpy(st->av_pkt->data, &in[pos], h.frame_bytes);
            pos += h.frame_bytes;
            r = acm_decode_packet(st);
            continue;
        }
        if (*consumed == src_len) break;
        in.erase(in.begin(), in.begin() + (ptrdiff_t)pos);
        pos = 0;
        size_t n = std::min<size_t>(src_len - *consumed, 4096), at = in.size(), need = 0;
        if (!tt::checked_add(at, n, &need) || !tt::try_vec_grow(in, need)) return MMSYSERR_NOMEM_;
        in.resize(need);
        if (!tt_peek_copy(&in[at], src + *consumed, n)) { in.resize(at); return MMSYSERR_INVALPARAM_; }
        *consumed += n;
    }
    in.erase(in.begin(), in.begin() + (ptrdiff_t)pos);
    return r;
}

static MMRESULT_ acm_convert_ffmpeg_decode(AcmDrvStream *st, const BYTE *src, DWORD src_len, DWORD *src_used,
                                           BYTE *dst, DWORD dst_len, DWORD *dst_used)
{
    *src_used = 0;
    *dst_used = 0;
    if (!st->av_ctx) return MMSYSERR_ERROR_;
    size_t consumed = 0;
    if (st->src.tag == TAG_MP3_) {
        MMRESULT_ r = acm_decode_mp3(st, src, src_len, dst_len, &consumed);
        if (r != MMSYSERR_NOERROR_) return r;
    }
    while (st->src.tag == TAG_GSM610_ && src_len - consumed >= 65u && st->pending_out.size() < dst_len) {
        av.av_packet_unref(st->av_pkt);
        if (av.av_new_packet(st->av_pkt, 65) < 0) return MMSYSERR_NOMEM_;
        if (!tt_peek_copy(st->av_pkt->data, src + consumed, 65)) { av.av_packet_unref(st->av_pkt); return MMSYSERR_INVALPARAM_; }
        consumed += 65;
        MMRESULT_ r = acm_decode_packet(st);
        if (r != MMSYSERR_NOERROR_) return r;
    }
    DWORD emit = (DWORD)std::min<size_t>(st->pending_out.size(), dst_len);
    emit = (emit / st->dst.align) * st->dst.align;
    if (emit > 0) {
        if (!tt_poke_copy(dst, st->pending_out.data(), emit)) return MMSYSERR_INVALPARAM_;
        st->pending_out.erase(st->pending_out.begin(), st->pending_out.begin() + emit);
    }
    *src_used = (DWORD)consumed;
    *dst_used = emit;
    return MMSYSERR_NOERROR_;
}
#endif

static MMRESULT_ acm_driver_details(AcmCodecKind k, LPARAM lp1)
{
    auto *dd = (ACMDRIVERDETAILSW_ *)lp1;
    if (!dd || !tt_mem_readable(dd, sizeof(DWORD))) return MMSYSERR_INVALPARAM_;
    DWORD cb = 0;
    memcpy(&cb, dd, sizeof(DWORD));
    if (cb < sizeof(DWORD) || !tt_mem_writable(dd, cb)) return MMSYSERR_INVALPARAM_;

    const AcmCodecMeta &m = acm_meta(k);
    ACMDRIVERDETAILSW_ tmp = {};
    tmp.cbStruct    = std::min<DWORD>(cb, (DWORD)sizeof(tmp));
    tmp.fccType     = ACMDRIVERDETAILS_FCCTYPE_AUDIOCODEC_;
    tmp.fccComp     = 0;
    tmp.wMid        = 1; /* MM_MICROSOFT */
    tmp.wPid        = m.wPid;
    tmp.vdwACM      = 0x04030000u;
    tmp.vdwDriver   = 0x04000000u;
    tmp.fdwSupport  = ACMDRIVERDETAILS_SUPPORTF_CODEC_;
    tmp.cFormatTags = m.ntags;
    tmp.cFilterTags = 0;
    copy_wstr_unaligned(tmp.szShortName, 32, m.short_name);
    copy_wstr_unaligned(tmp.szLongName, 128, m.long_name);
    copy_wstr_unaligned(tmp.szCopyright, 80, "Microsoft Audio Compression Manager");
    copy_wstr_unaligned(tmp.szLicensing, 128, "");
    copy_wstr_unaligned(tmp.szFeatures, 512, m.features);
    memcpy(dd, &tmp, tmp.cbStruct);
    return MMSYSERR_NOERROR_;
}

static MMRESULT_ acm_formattag_details(AcmCodecKind k, LPARAM lp1, LPARAM lp2)
{
    auto *ft = (ACMFORMATTAGDETAILSW_ *)lp1;
    if (!ft || !tt_mem_writable(ft, sizeof(ACMFORMATTAGDETAILSW_))) return MMSYSERR_INVALPARAM_;
    ACMFORMATTAGDETAILSW_ in = {};
    memcpy(&in, ft, sizeof(in));
    if (in.cbStruct < sizeof(in)) return MMSYSERR_INVALPARAM_;

    const AcmCodecMeta &m = acm_meta(k);
    DWORD q = (DWORD)lp2 & ACM_FORMATTAGDETAILSF_QUERYMASK_;
    DWORD idx = 0;
    if (q == ACM_FORMATTAGDETAILSF_INDEX_) {
        if (in.dwFormatTagIndex >= m.ntags) return MMSYSERR_INVALPARAM_;
        idx = in.dwFormatTagIndex;
    } else if (q == ACM_FORMATTAGDETAILSF_FORMATTAG_) {
        bool found = false;
        for (DWORD i = 0; i < m.ntags; i++) {
            if (m.tags[i] == in.dwFormatTag) { idx = i; found = true; break; }
        }
        if (!found) return ACMERR_NOTPOSSIBLE_;
    } else if (q == ACM_FORMATTAGDETAILSF_LARGESTSIZE_) {
        DWORD best = 0;
        for (DWORD i = 0; i < m.ntags; i++) {
            if (in.dwFormatTag == 0 || m.tags[i] == in.dwFormatTag) {
                DWORD sz = ext_format_size(m.tags[i]);
                if (sz >= best) { best = sz; idx = i; }
            }
        }
        if (best == 0) return ACMERR_NOTPOSSIBLE_;
    } else {
        return MMSYSERR_INVALFLAG_;
    }

    WORD tag = m.tags[idx];
    in.dwFormatTagIndex = idx;
    in.dwFormatTag      = tag;
    in.cbFormatSize     = ext_format_size(tag);
    in.fdwSupport       = ACMDRIVERDETAILS_SUPPORTF_CODEC_;
    in.cStandardFormats = (tag == TAG_PCM_) ? 16u : (tag == TAG_GSM610_ ? 4u : 8u);
    copy_wstr_unaligned(in.szFormatTag, 48, tag_name(tag));
    memcpy(ft, &in, sizeof(in));
    return MMSYSERR_NOERROR_;
}

static MMRESULT_ acm_format_details(AcmCodecKind k, LPARAM lp1, LPARAM lp2)
{
    auto *fd = (ACMFORMATDETAILSW_ *)lp1;
    if (!fd || !tt_mem_writable(fd, sizeof(ACMFORMATDETAILSW_))) return MMSYSERR_INVALPARAM_;
    ACMFORMATDETAILSW_ in = {};
    memcpy(&in, fd, sizeof(in));
    if (in.cbStruct < sizeof(in) || !in.pwfx) return MMSYSERR_INVALPARAM_;

    const AcmCodecMeta &m = acm_meta(k);
    DWORD q = (DWORD)lp2 & ACM_FORMATDETAILSF_QUERYMASK_;
    static const DWORD k_rates[4] = { 8000, 11025, 22050, 44100 };

    if (q == ACM_FORMATDETAILSF_INDEX_) {
        if (!acm_codec_has_tag(m, (WORD)in.dwFormatTag)) return ACMERR_NOTPOSSIBLE_;
        WORD tag = (WORD)in.dwFormatTag;
        DWORD count = (tag == TAG_PCM_) ? 16u : (tag == TAG_GSM610_ ? 4u : 8u);
        if (in.dwFormatIndex >= count) return MMSYSERR_INVALPARAM_;
        DWORD need = ext_format_size(tag);
        if (in.cbwfx < need || !tt_mem_writable(in.pwfx, need)) return MMSYSERR_INVALPARAM_;
        DWORD rate = (tag == TAG_GSM610_) ? k_rates[in.dwFormatIndex % 4]
                   : k_rates[(in.dwFormatIndex / (tag == TAG_PCM_ ? 4 : 2)) % 4];
        WORD ch   = (tag == TAG_GSM610_) ? 1 : (WORD)(in.dwFormatIndex % 2 + 1);
        WORD bits = (tag == TAG_PCM_) ? ((in.dwFormatIndex / 2) % 2 ? 16 : 8) : 0;
        BYTE buf[64] = {};
        DWORD sz = build_std_wfx(tag, ch, rate, bits, buf, sizeof buf);
        if (!sz) return ACMERR_NOTPOSSIBLE_;
        memcpy(in.pwfx, buf, sz);
        in.fdwSupport = ACMDRIVERDETAILS_SUPPORTF_CODEC_;
        char desc[128];
        snprintf(desc, sizeof desc, "%u.%03u kHz, %u Bit, %s",
                 (unsigned)(rate / 1000), (unsigned)(rate % 1000),
                 (unsigned)(tag == TAG_PCM_ ? bits : (tag == TAG_ALAW_ || tag == TAG_MULAW_ ? 8 : (tag == TAG_GSM610_ || tag == TAG_MP3_ ? 0 : 4))),
                 ch == 1 ? "Mono" : "Stereo");
        copy_wstr_unaligned(in.szFormat, 128, desc);
        memcpy(fd, &in, sizeof(in));
        return MMSYSERR_NOERROR_;
    }
    if (q == ACM_FORMATDETAILSF_FORMAT_) {
        ExtFormat f;
        if (!parse_ext_format(in.pwfx, &f) || !acm_codec_has_tag(m, f.tag)) return ACMERR_NOTPOSSIBLE_;
        in.dwFormatTag = f.tag;
        in.fdwSupport  = ACMDRIVERDETAILS_SUPPORTF_CODEC_;
        char desc[128];
        snprintf(desc, sizeof desc, "%u.%03u kHz, %u Bit, %s",
                 (unsigned)(f.rate / 1000), (unsigned)(f.rate % 1000), (unsigned)f.bits,
                 f.channels == 1 ? "Mono" : "Stereo");
        copy_wstr_unaligned(in.szFormat, 128, desc);
        memcpy(fd, &in, sizeof(in));
        return MMSYSERR_NOERROR_;
    }
    return MMSYSERR_INVALFLAG_;
}

static MMRESULT_ acm_format_suggest(AcmCodecKind k, LPARAM lp1)
{
    auto *pfs = (const ACMDRVFORMATSUGGEST_ *)lp1;
    if (!pfs || !tt_mem_readable(pfs, sizeof(ACMDRVFORMATSUGGEST_))) return MMSYSERR_INVALPARAM_;
    ACMDRVFORMATSUGGEST_ fs = {};
    memcpy(&fs, pfs, sizeof(fs));
    if (fs.cbStruct < sizeof(fs) || !fs.pwfxSrc || !fs.pwfxDst) return MMSYSERR_INVALPARAM_;
    if (fs.fdwSuggest & ~ACM_FORMATSUGGESTF_TYPEMASK_) return MMSYSERR_INVALFLAG_;

    ExtFormat src;
    if (!parse_ext_format(fs.pwfxSrc, &src)) return ACMERR_NOTPOSSIBLE_;
    const AcmCodecMeta &m = acm_meta(k);
    if (!acm_codec_has_tag(m, src.tag)) return ACMERR_NOTPOSSIBLE_;

    WFX_ req = {};
    if (fs.fdwSuggest != 0) {
        if (!tt_mem_readable(fs.pwfxDst, 16)) return MMSYSERR_INVALPARAM_;
        memcpy(&req, fs.pwfxDst, 16);
    }

    WORD dtag = (fs.fdwSuggest & ACM_FORMATSUGGESTF_WFORMATTAG_)
              ? req.wFormatTag
              : (src.tag == TAG_PCM_ ? m.tags[1] : TAG_PCM_);
    if (!acm_codec_has_tag(m, dtag) || dtag == src.tag) return ACMERR_NOTPOSSIBLE_;
    if ((k == AcmCodecKind::MP3 || k == AcmCodecKind::GSM610) && dtag != TAG_PCM_) return ACMERR_NOTPOSSIBLE_;

    WORD dch   = (fs.fdwSuggest & ACM_FORMATSUGGESTF_NCHANNELS_) ? req.nChannels : src.channels;
    DWORD drate = (fs.fdwSuggest & ACM_FORMATSUGGESTF_NSAMPLESPERSEC_) ? req.nSamplesPerSec : src.rate;
    WORD dbits = (fs.fdwSuggest & ACM_FORMATSUGGESTF_WBITSPERSAMPLE_) ? req.wBitsPerSample : (WORD)(dtag == TAG_PCM_ ? 16 : 0);

    if (dch != src.channels || drate != src.rate) return ACMERR_NOTPOSSIBLE_;
    if (dtag == TAG_PCM_ && dbits != 8 && dbits != 16) return ACMERR_NOTPOSSIBLE_;

    DWORD need = ext_format_size(dtag);
    if (fs.cbwfxDst < need || !tt_mem_writable(fs.pwfxDst, need)) return MMSYSERR_INVALPARAM_;
    BYTE buf[64] = {};
    DWORD sz = build_std_wfx(dtag, dch, drate, dbits, buf, sizeof buf);
    if (!sz) return ACMERR_NOTPOSSIBLE_;
    memcpy(fs.pwfxDst, buf, sz);
    return MMSYSERR_NOERROR_;
}

static MMRESULT_ acm_stream_open(AcmCodecKind k, LPARAM lp1)
{
    auto *psi = (ACMDRVSTREAMINSTANCE_ *)lp1;
    if (!psi || !tt_mem_writable(psi, sizeof(ACMDRVSTREAMINSTANCE_))) return MMSYSERR_INVALPARAM_;
    ACMDRVSTREAMINSTANCE_ si = {};
    if (!tt_peek_copy(&si, psi, sizeof(si))) return MMSYSERR_INVALPARAM_;
    if (si.cbStruct < sizeof(si)) return MMSYSERR_INVALPARAM_;
    if (si.fdwOpen & ACM_STREAMOPENF_ASYNC_) return ACMERR_NOTPOSSIBLE_;
    ExtFormat s, d;
    if (!parse_ext_format(si.pwfxSrc, &s) || !parse_ext_format(si.pwfxDst, &d)) return ACMERR_NOTPOSSIBLE_;
    if (!acm_codec_pair_ok(k, s, d)) return ACMERR_NOTPOSSIBLE_;
    if (si.fdwOpen & ACM_STREAMOPENF_QUERY_) return MMSYSERR_NOERROR_;

    auto st = tt::try_make_shared<AcmDrvStream>();
    if (!st) return MMSYSERR_NOMEM_;
    st->kind = k;
    st->src = s;
    st->dst = d;
    if (k == AcmCodecKind::GSM610 || k == AcmCodecKind::MP3) {
#ifdef TT_HAVE_FFMPEG
        if (!acm_init_ffmpeg(st.get())) return ACMERR_NOTPOSSIBLE_;
#else
        return ACMERR_NOTPOSSIBLE_;
#endif
    }

    DWORD_PTR id = (DWORD_PTR)g_acm_next_id.fetch_add(1, std::memory_order_relaxed);
    std::shared_ptr<AcmDrvStream> pinned = st;
    bool tracked = false;
    {
        tt::SysvScopedLock l(g_acm_drv_mtx);
        if (g_acm_streams.find(id) == g_acm_streams.end() &&
            tt::try_alloc_probe(sizeof(decltype(g_acm_streams)::value_type) + sizeof(void *) * 4u + 64u)) {
            g_acm_streams.emplace(id, std::move(st));
            tracked = true;
        }
    }
    if (!tracked) return MMSYSERR_NOMEM_;
    si.dwDriver = id;
    if (!tt_poke_copy(psi, &si, sizeof(si))) {
        std::shared_ptr<AcmDrvStream> drop;
        {
            tt::SysvScopedLock l(g_acm_drv_mtx);
            auto it = g_acm_streams.find(id);
            if (it != g_acm_streams.end() && it->second == pinned) {
                drop = std::move(it->second);
                g_acm_streams.erase(it);
            }
        }
        return MMSYSERR_INVALPARAM_;
    }
    return MMSYSERR_NOERROR_;
}

static MMRESULT_ acm_stream_close(LPARAM lp1)
{
    auto *psi = (const ACMDRVSTREAMINSTANCE_ *)lp1;
    if (!psi || !tt_mem_readable(psi, sizeof(ACMDRVSTREAMINSTANCE_))) return MMSYSERR_INVALPARAM_;
    ACMDRVSTREAMINSTANCE_ si = {};
    if (!tt_peek_copy(&si, psi, sizeof(si))) return MMSYSERR_INVALPARAM_;
    std::shared_ptr<AcmDrvStream> st;   /* freed after the lock, or by the conversion that still runs */
    tt::SysvScopedLock l(g_acm_drv_mtx);
    auto it = g_acm_streams.find(si.dwDriver);
    if (it == g_acm_streams.end()) return MMSYSERR_INVALHANDLE_;
    st = std::move(it->second);
    g_acm_streams.erase(it);
    return MMSYSERR_NOERROR_;
}

static MMRESULT_ acm_stream_reset(LPARAM lp1)
{
    auto *psi = (const ACMDRVSTREAMINSTANCE_ *)lp1;
    if (!psi || !tt_mem_readable(psi, sizeof(ACMDRVSTREAMINSTANCE_))) return MMSYSERR_INVALPARAM_;
    ACMDRVSTREAMINSTANCE_ si = {};
    if (!tt_peek_copy(&si, psi, sizeof(si))) return MMSYSERR_INVALPARAM_;
    std::shared_ptr<AcmDrvStream> st = acm_stream_ref(si.dwDriver);
    if (!st) return MMSYSERR_INVALHANDLE_;
    tt::SysvScopedLock l(st->lock);
    st->ima_pred[0] = st->ima_pred[1] = 0;
    st->ima_idx[0] = st->ima_idx[1] = 0;
#ifdef TT_HAVE_FFMPEG
    st->pending_out.clear();
    st->mp3_in.clear();
    if (st->av_ctx) av.avcodec_flush_buffers(st->av_ctx);
#endif
    return MMSYSERR_NOERROR_;
}

static MMRESULT_ acm_stream_size(LPARAM lp1, LPARAM lp2)
{
    auto *psi = (const ACMDRVSTREAMINSTANCE_ *)lp1;
    auto *pss = (ACMDRVSTREAMSIZE_ *)lp2;
    if (!psi || !pss || !tt_mem_readable(psi, sizeof(*psi)) || !tt_mem_writable(pss, sizeof(*pss)))
        return MMSYSERR_INVALPARAM_;
    ACMDRVSTREAMINSTANCE_ si = {};
    ACMDRVSTREAMSIZE_ ss = {};
    memcpy(&si, psi, sizeof(si));
    memcpy(&ss, pss, sizeof(ss));
    if (si.cbStruct < sizeof(si) || ss.cbStruct < sizeof(ss)) return MMSYSERR_INVALPARAM_;
    ExtFormat s, d;
    if (std::shared_ptr<AcmDrvStream> st = acm_stream_ref(si.dwDriver)) { s = st->src; d = st->dst; }
    else return MMSYSERR_INVALHANDLE_;
    DWORD q = ss.fdwSize & ACM_STREAMSIZEF_QUERYMASK_;
    if (q != ACM_STREAMSIZEF_SOURCE_ && q != ACM_STREAMSIZEF_DESTINATION_) return MMSYSERR_INVALFLAG_;

    uint64_t r = 0;
    if (q == ACM_STREAMSIZEF_SOURCE_) {
        if (ss.cbSrcLength == 0) return MMSYSERR_INVALPARAM_;
        if (s.tag == TAG_MP3_) {
            uint64_t frames = std::max<uint64_t>(1, ((uint64_t)ss.cbSrcLength + 416u) / 417u);
            r = frames * 1152ull * d.align;
        } else {
            uint64_t in_units = ((uint64_t)ss.cbSrcLength + s.align - 1u) / s.align;
            uint64_t samples = in_units * s.spb;
            uint64_t out_units = (samples + d.spb - 1u) / d.spb;
            r = out_units * d.align;
        }
        if (r == 0 || r > 0x7FFFFFFFull) return ACMERR_NOTPOSSIBLE_;
        ss.cbDstLength = (DWORD)r;
    } else {
        if (ss.cbDstLength == 0) return MMSYSERR_INVALPARAM_;
        if (s.tag == TAG_MP3_) {
            uint64_t frames = std::max<uint64_t>(1, ((uint64_t)ss.cbDstLength / d.align + 1151u) / 1152u);
            r = frames * 417ull;
        } else {
            uint64_t out_units = std::max<uint64_t>(1, (uint64_t)ss.cbDstLength / d.align);
            uint64_t samples = out_units * d.spb;
            uint64_t in_units = (samples + s.spb - 1u) / s.spb;
            r = in_units * s.align;
        }
        if (r == 0 || r > 0x7FFFFFFFull) return ACMERR_NOTPOSSIBLE_;
        ss.cbSrcLength = (DWORD)r;
    }
    memcpy(pss, &ss, sizeof(ss));
    return MMSYSERR_NOERROR_;
}

static MMRESULT_ acm_stream_convert(LPARAM lp1, LPARAM lp2)
{
    auto *psi = (const ACMDRVSTREAMINSTANCE_ *)lp1;
    auto *sh  = (ACMDRVSTREAMHEADER_ *)lp2;
    if (!psi || !sh || !tt_mem_readable(psi, sizeof(*psi)) || !tt_mem_writable(sh, sizeof(*sh)))
        return MMSYSERR_INVALPARAM_;

    ACMDRVSTREAMINSTANCE_ si = {};
    ACMDRVSTREAMHEADER_ hdr = {};
    memcpy(&si, psi, sizeof(si));
    memcpy(&hdr, sh, sizeof(hdr));
    if (si.cbStruct < sizeof(si) || hdr.cbStruct < sizeof(hdr)) return MMSYSERR_INVALPARAM_;
    if (hdr.cbSrcLength > 0 && (!hdr.pbSrc || !tt_mem_readable(hdr.pbSrc, hdr.cbSrcLength)))
        return MMSYSERR_INVALPARAM_;
    if (hdr.cbDstLength > 0 && (!hdr.pbDst || !tt_mem_writable(hdr.pbDst, hdr.cbDstLength)))
        return MMSYSERR_INVALPARAM_;

    /* The conversions without a decoder work on copies of the stream's formats and predictor and hold nothing: they do not
     * wait for each other, and a fault in the program's buffers or a TerminateThread leaves the stream usable. */
    ExtFormat s, d;
    int ima_pred[2], ima_idx[2];
    DWORD src_used = 0, dst_used = 0;
    {
        std::shared_ptr<AcmDrvStream> st = acm_stream_ref(si.dwDriver);
        if (!st) return MMSYSERR_INVALHANDLE_;
        tt::SysvScopedLock l(st->lock);
        if (hdr.fdwConvert & ACM_STREAMCONVERTF_START_) {
            st->ima_pred[0] = st->ima_pred[1] = 0;
            st->ima_idx[0] = st->ima_idx[1] = 0;
#ifdef TT_HAVE_FFMPEG
            st->pending_out.clear();
            st->mp3_in.clear();
            if (st->av_ctx) av.avcodec_flush_buffers(st->av_ctx);
#endif
        }
        s = st->src;
        d = st->dst;
        memcpy(ima_pred, st->ima_pred, sizeof ima_pred);
        memcpy(ima_idx, st->ima_idx, sizeof ima_idx);
#ifdef TT_HAVE_FFMPEG
        if (s.tag == TAG_GSM610_ || s.tag == TAG_MP3_) {
            MMRESULT_ r = acm_convert_ffmpeg_decode(st.get(), hdr.pbSrc, hdr.cbSrcLength, &src_used,
                                                    hdr.pbDst, hdr.cbDstLength, &dst_used);
            if (r != MMSYSERR_NOERROR_) return r;
        }
#endif
    }

    if (s.tag == TAG_ALAW_ && d.tag == TAG_MULAW_) {
        DWORD n = std::min(hdr.cbSrcLength, hdr.cbDstLength);
        n = (n / s.align) * s.align;
        for (DWORD i = 0; i < n; i++) hdr.pbDst[i] = tt_acm::linear_to_ulaw(tt_acm::alaw_to_linear(hdr.pbSrc[i]));
        src_used = dst_used = n;
    } else if (s.tag == TAG_MULAW_ && d.tag == TAG_ALAW_) {
        DWORD n = std::min(hdr.cbSrcLength, hdr.cbDstLength);
        n = (n / s.align) * s.align;
        for (DWORD i = 0; i < n; i++) hdr.pbDst[i] = tt_acm::linear_to_alaw(tt_acm::ulaw_to_linear(hdr.pbSrc[i]));
        src_used = dst_used = n;
    } else if ((s.tag == TAG_ALAW_ || s.tag == TAG_MULAW_) && d.tag == TAG_PCM_) {
        DWORD frames = std::min(hdr.cbSrcLength / s.align, hdr.cbDstLength / d.align);
        const WORD ch = s.channels;
        for (DWORD f = 0; f < frames; f++) {
            for (WORD c = 0; c < ch; c++) {
                BYTE b = hdr.pbSrc[f * ch + c];
                int16_t lin = (s.tag == TAG_ALAW_) ? tt_acm::alaw_to_linear(b) : tt_acm::ulaw_to_linear(b);
                write_pcm_sample(hdr.pbDst + f * d.align + c * (d.bits / 8), d.bits, lin);
            }
        }
        src_used = frames * s.align;
        dst_used = frames * d.align;
    } else if (s.tag == TAG_PCM_ && (d.tag == TAG_ALAW_ || d.tag == TAG_MULAW_)) {
        DWORD frames = std::min(hdr.cbSrcLength / s.align, hdr.cbDstLength / d.align);
        const WORD ch = s.channels;
        for (DWORD f = 0; f < frames; f++) {
            for (WORD c = 0; c < ch; c++) {
                int16_t lin = read_pcm_sample(hdr.pbSrc + f * s.align + c * (s.bits / 8), s.bits);
                hdr.pbDst[f * ch + c] = (d.tag == TAG_ALAW_) ? tt_acm::linear_to_alaw(lin) : tt_acm::linear_to_ulaw(lin);
            }
        }
        src_used = frames * s.align;
        dst_used = frames * d.align;
    } else if ((s.tag == TAG_IMA_ || s.tag == TAG_MSADPCM_) && d.tag == TAG_PCM_) {
        tt_acm::Format af = to_acm_fmt(s);
        std::vector<int16_t> tmp((size_t)s.spb * s.channels);
        std::vector<BYTE> in(s.align), out((size_t)s.spb * d.align);   /* the program's memory cannot fault past these */
        DWORD out_need = (DWORD)s.spb * d.align;
        while (hdr.cbSrcLength - src_used >= s.align && hdr.cbDstLength - dst_used >= out_need) {
            if (!tt_peek_copy(in.data(), hdr.pbSrc + src_used, s.align)) return MMSYSERR_INVALPARAM_;
            DWORD frames = tt_acm::decode(af, in.data(), s.align, tmp.data());
            if (frames > s.spb) frames = s.spb;
            for (DWORD f = 0; f < frames; f++) {
                for (WORD c = 0; c < d.channels; c++) {
                    write_pcm_sample(out.data() + f * d.align + c * (d.bits / 8), d.bits, tmp[f * d.channels + c]);
                }
            }
            if (!tt_poke_copy(hdr.pbDst + dst_used, out.data(), (size_t)frames * d.align)) return MMSYSERR_INVALPARAM_;
            src_used += s.align;
            dst_used += frames * d.align;
        }
    } else if (s.tag == TAG_PCM_ && (d.tag == TAG_IMA_ || d.tag == TAG_MSADPCM_)) {
        DWORD block_in_bytes = (DWORD)d.spb * s.align;
        std::vector<int16_t> pcm((size_t)d.spb * s.channels);
        std::vector<BYTE> in(block_in_bytes), out(d.align);
        while (hdr.cbSrcLength - src_used >= block_in_bytes && hdr.cbDstLength - dst_used >= d.align) {
            if (!tt_peek_copy(in.data(), hdr.pbSrc + src_used, block_in_bytes)) return MMSYSERR_INVALPARAM_;
            for (DWORD f = 0; f < d.spb; f++) {
                for (WORD c = 0; c < s.channels; c++) {
                    pcm[f * s.channels + c] = read_pcm_sample(in.data() + f * s.align + c * (s.bits / 8), s.bits);
                }
            }
            if (d.tag == TAG_IMA_) ima_encode_block(d, pcm.data(), d.spb, out.data(), ima_pred, ima_idx);
            else                   msadpcm_encode_block(d, pcm.data(), d.spb, out.data());
            if (!tt_poke_copy(hdr.pbDst + dst_used, out.data(), d.align)) return MMSYSERR_INVALPARAM_;
            src_used += block_in_bytes;
            dst_used += d.align;
        }
        if (d.tag == TAG_IMA_) {
            if (std::shared_ptr<AcmDrvStream> st = acm_stream_ref(si.dwDriver)) {
                tt::SysvScopedLock l(st->lock);
                memcpy(st->ima_pred, ima_pred, sizeof ima_pred);
                memcpy(st->ima_idx, ima_idx, sizeof ima_idx);
            }
        }
#ifdef TT_HAVE_FFMPEG
    } else if (s.tag == TAG_GSM610_ || s.tag == TAG_MP3_) {
        /* converted above */
#endif
    } else {
        return ACMERR_NOTPOSSIBLE_;
    }

    hdr.cbSrcLengthUsed = src_used;
    hdr.cbDstLengthUsed = dst_used;
    memcpy(sh, &hdr, sizeof(hdr));
    return MMSYSERR_NOERROR_;
}

static LRESULT acm_driver_proc_common(AcmCodecKind k, DWORD_PTR dwDriverId, HANDLE hDriver,
                                      UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    switch (uMsg) {
    case DRV_LOAD_:
    case DRV_FREE_:
    case DRV_ENABLE_:
    case DRV_DISABLE_:
        return 1;
    case DRV_OPEN_: {
        if (lParam2) {
            auto *pod = (ACMDRVOPENDESCW_ *)lParam2;
            DWORD cb = 0;
            if (tt_mem_readable(pod, sizeof(DWORD))) {
                memcpy(&cb, pod, sizeof(DWORD));
                if (cb >= sizeof(ACMDRVOPENDESCW_) && tt_mem_writable(pod, sizeof(ACMDRVOPENDESCW_))) {
                    ACMDRVOPENDESCW_ od = {};
                    memcpy(&od, pod, sizeof(od));
                    if (od.fccType != ACMDRIVERDETAILS_FCCTYPE_AUDIOCODEC_) {
                        od.dwError = MMSYSERR_INVALPARAM_;
                        memcpy(pod, &od, sizeof(od));
                        return 0;
                    }
                    od.dwError = MMSYSERR_NOERROR_;
                    memcpy(pod, &od, sizeof(od));
                }
            }
        }
        return (LRESULT)(DWORD_PTR)(0x41434D01u + (uint32_t)k);
    }
    case DRV_CLOSE_:
        return 1;
    case DRV_QUERYCONFIGURE_:
        return 0;
    case DRV_CONFIGURE_:
        return DRVCNF_OK_;
    case DRV_INSTALL_:
    case DRV_REMOVE_:
        return DRVCNF_RESTART_;
    case ACMDM_DRIVER_NOTIFY_:
        return MMSYSERR_NOERROR_;
    case ACMDM_DRIVER_DETAILS_:
        return acm_driver_details(k, lParam1);
    case ACMDM_DRIVER_ABOUT_:
        return MMSYSERR_NOTSUPPORTED_;
    case ACMDM_FORMATTAG_DETAILS_:
        return acm_formattag_details(k, lParam1, lParam2);
    case ACMDM_FORMAT_DETAILS_:
        return acm_format_details(k, lParam1, lParam2);
    case ACMDM_FORMAT_SUGGEST_:
        return acm_format_suggest(k, lParam1);
    case ACMDM_STREAM_OPEN_:
        return acm_stream_open(k, lParam1);
    case ACMDM_STREAM_CLOSE_:
        return acm_stream_close(lParam1);
    case ACMDM_STREAM_SIZE_:
        return acm_stream_size(lParam1, lParam2);
    case ACMDM_STREAM_CONVERT_:
        return acm_stream_convert(lParam1, lParam2);
    case ACMDM_STREAM_RESET_:
        return acm_stream_reset(lParam1);
    case ACMDM_STREAM_PREPARE_:
    case ACMDM_STREAM_UNPREPARE_:
        return MMSYSERR_NOERROR_;
    default: {
        auto def_proc = WMM_API("DefDriverProc", LRESULT (WINAPI *)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM));
        return def_proc ? def_proc(dwDriverId, hDriver, uMsg, lParam1, lParam2) : 0;
    }
    }
}

/* ================================================================== midimap.dll */

constexpr UINT DRVM_INIT_       = 100;
constexpr UINT DRVM_EXIT_       = 101;
constexpr UINT DRVM_DISABLE_    = 102;
constexpr UINT DRVM_ENABLE_     = 103;
constexpr UINT MODM_GETNUMDEVS_ = 1;
constexpr UINT MODM_GETDEVCAPS_ = 2;
constexpr UINT MODM_OPEN_       = 3;
constexpr UINT MODM_CLOSE_      = 4;
constexpr UINT MODM_PREPARE_    = 5;
constexpr UINT MODM_UNPREPARE_  = 6;
constexpr UINT MODM_DATA_       = 7;
constexpr UINT MODM_LONGDATA_   = 8;
constexpr UINT MODM_RESET_      = 9;
constexpr UINT MODM_GETVOLUME_  = 10;
constexpr UINT MODM_SETVOLUME_  = 11;

#pragma pack(push, 1)
struct MIDIOUTCAPSW_ {
    WORD  wMid;
    WORD  wPid;
    UINT  vDriverVersion;
    WCHAR szPname[32];
    WORD  wTechnology;
    WORD  wVoices;
    WORD  wNotes;
    WORD  wChannelMask;
    DWORD dwSupport;
};

struct MIDIOPENSTRMID_ {
    DWORD dwStreamID;
    UINT  wDeviceID;
};

struct MIDIOPENDESC_ {
    HANDLE          hMidi;
    DWORD_PTR       dwCallback;
    DWORD_PTR       dwInstance;
    DWORD_PTR       dnDevNode;
    DWORD           cIds;
    MIDIOPENSTRMID_ rgIds;
};
#pragma pack(pop)

struct MidimapStream {
    HANDLE    hmo;
    HANDLE    hmidi_client;
    DWORD_PTR client_cb;
    DWORD_PTR client_inst;
    DWORD     cb_flags;
};

static pthread_mutex_t g_midimap_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::map<DWORD_PTR, MidimapStream> g_midimap_handles;
static std::atomic<uint32_t> g_midimap_next_id{ 0x2000 };

static HANDLE midimap_lookup(DWORD_PTR id)
{
    tt::SysvScopedLock l(g_midimap_mtx);
    auto it = g_midimap_handles.find(id);
    return it == g_midimap_handles.end() ? nullptr : it->second.hmo;
}

static void WINAPI tt_midimap_modmCallback(HANDLE hmo, UINT wMsg, DWORD_PTR dwInstance,
                                           DWORD_PTR dwParam1, DWORD_PTR dwParam2)
{
    /* Only accept MIDI output callback messages: MOM_OPEN..MOM_POSITIONCB (0x3C7..0x3CA). */
    if (wMsg < 0x3C7u || wMsg > 0x3CAu || dwInstance == 0) return;
    MidimapStream st = {};
    bool found = false;
    {
        tt::ScopedLock l(g_midimap_mtx);
        auto it = g_midimap_handles.find(dwInstance);
        if (it != g_midimap_handles.end() && (!hmo || it->second.hmo == hmo)) {
            st = it->second;
            found = true;
        }
    }
    if (!found || !st.client_cb) return;
    /* DriverCallback takes DCB_* in bits 0..2, whereas MODM_OPEN passes CALLBACK_* in bits 16..18. */
    DWORD dcb_type = (st.cb_flags & 0x00070000u) >> 16;
    if (dcb_type == 0) return;
    if (dcb_type == 3u /* DCB_FUNCTION */ && !tt_code_callable((const void *)st.client_cb)) return;
    auto drv_cb = WMM_API("DriverCallback", BOOL (WINAPI *)(DWORD_PTR, DWORD, HANDLE, DWORD, DWORD_PTR, DWORD_PTR, DWORD_PTR));
    if (drv_cb)
        drv_cb(st.client_cb, dcb_type, st.hmidi_client ? st.hmidi_client : st.hmo,
               wMsg, st.client_inst, dwParam1, dwParam2);
}

static LRESULT WINAPI tt_midimap_DriverProc(DWORD_PTR dwDevID, HANDLE hDriv, UINT wMsg, LPARAM dwParam1, LPARAM dwParam2)
{
    switch (wMsg) {
    case DRV_LOAD_: case DRV_FREE_: case DRV_OPEN_: case DRV_CLOSE_:
    case DRV_ENABLE_: case DRV_DISABLE_:
        return 1;
    case DRV_QUERYCONFIGURE_:
        return 0;
    case DRV_CONFIGURE_:
        return DRVCNF_OK_;
    case DRV_INSTALL_: case DRV_REMOVE_:
        return DRVCNF_RESTART_;
    default: {
        auto def_proc = WMM_API("DefDriverProc", LRESULT (WINAPI *)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM));
        return def_proc ? def_proc(dwDevID, hDriv, wMsg, dwParam1, dwParam2) : 0;
    }
    }
}

static DWORD WINAPI tt_midimap_modMessage(UINT wDevID, UINT wMsg, DWORD_PTR dwUser, DWORD_PTR dwParam1, DWORD_PTR dwParam2)
{
    (void)wDevID;
    switch (wMsg) {
    case DRVM_INIT_:
    case DRVM_EXIT_:
    case DRVM_ENABLE_:
    case DRVM_DISABLE_:
        return MMSYSERR_NOERROR_;
    case MODM_GETNUMDEVS_:
        return 1;
    case MODM_GETDEVCAPS_: {
        if (!dwParam1 || dwParam2 == 0 || !tt_mem_writable((void *)dwParam1, (size_t)dwParam2))
            return MMSYSERR_INVALPARAM_;
        MIDIOUTCAPSW_ caps = {};
        caps.wMid = 1;           /* MM_MICROSOFT */
        caps.wPid = 1;           /* MM_MIDI_MAPPER */
        caps.vDriverVersion = 0x0500;
        copy_wstr_unaligned(caps.szPname, 32, "Microsoft MIDI Mapper");
        caps.wTechnology = 5;    /* MOD_MAPPER */
        caps.wVoices = 0;
        caps.wNotes = 0;
        caps.wChannelMask = 0xFFFF;
        caps.dwSupport = 0x0001; /* MIDICAPS_VOLUME */
        memcpy((void *)dwParam1, &caps, std::min<size_t>((size_t)dwParam2, sizeof(caps)));
        return MMSYSERR_NOERROR_;
    }
    case MODM_OPEN_: {
        if (!dwUser || !dwParam1 || !tt_mem_writable((void *)dwUser, sizeof(DWORD_PTR)) ||
            !tt_mem_readable((void *)dwParam1, sizeof(MIDIOPENDESC_)))
            return MMSYSERR_INVALPARAM_;
        MIDIOPENDESC_ desc = {};
        memcpy(&desc, (const void *)dwParam1, sizeof(desc));
        auto open_fn = WMM_API("midiOutOpen", MMRESULT_ (WINAPI *)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD));
        if (!open_fn) return MMSYSERR_NODRIVER_;
        HANDLE hmo = nullptr;
        MMRESULT_ r = open_fn(&hmo, 0, desc.dwCallback, desc.dwInstance, (DWORD)dwParam2);
        if (r != MMSYSERR_NOERROR_) return r;
        DWORD_PTR id = (DWORD_PTR)g_midimap_next_id.fetch_add(1, std::memory_order_relaxed);
        bool tracked = false;
        {
            tt::SysvScopedLock l(g_midimap_mtx);
            if (g_midimap_handles.find(id) == g_midimap_handles.end() &&
                tt::try_alloc_probe(sizeof(decltype(g_midimap_handles)::value_type) + sizeof(void *) * 4u + 64u)) {
                g_midimap_handles.emplace(id, MidimapStream{ hmo, desc.hMidi, desc.dwCallback, desc.dwInstance, (DWORD)dwParam2 });
                tracked = true;
            }
        }
        if (!tracked) {
            auto close_fn = WMM_API("midiOutClose", MMRESULT_ (WINAPI *)(HANDLE));
            if (close_fn) close_fn(hmo);
            return MMSYSERR_NOMEM_;
        }
        if (!tt_poke_copy((void *)dwUser, &id, sizeof(id))) {
            bool owned = false;
            {
                tt::SysvScopedLock l(g_midimap_mtx);
                auto it = g_midimap_handles.find(id);
                if (it != g_midimap_handles.end() && it->second.hmo == hmo) {
                    g_midimap_handles.erase(it);
                    owned = true;
                }
            }
            if (owned) {
                auto close_fn = WMM_API("midiOutClose", MMRESULT_ (WINAPI *)(HANDLE));
                if (close_fn) close_fn(hmo);
            }
            return MMSYSERR_INVALPARAM_;
        }
        return MMSYSERR_NOERROR_;
    }
    case MODM_CLOSE_: {
        HANDLE hmo = nullptr;
        {
            tt::SysvScopedLock l(g_midimap_mtx);
            auto it = g_midimap_handles.find(dwUser);
            if (it == g_midimap_handles.end()) return MMSYSERR_INVALHANDLE_;
            hmo = it->second.hmo;
            g_midimap_handles.erase(it);
        }
        auto close_fn = WMM_API("midiOutClose", MMRESULT_ (WINAPI *)(HANDLE));
        return close_fn ? close_fn(hmo) : MMSYSERR_NOERROR_;
    }
    case MODM_DATA_: {
        HANDLE hmo = midimap_lookup(dwUser);
        if (!hmo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("midiOutShortMsg", MMRESULT_ (WINAPI *)(HANDLE, DWORD));
        return fn ? fn(hmo, (DWORD)dwParam1) : MMSYSERR_NOTSUPPORTED_;
    }
    case MODM_LONGDATA_: {
        HANDLE hmo = midimap_lookup(dwUser);
        if (!hmo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("midiOutLongMsg", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hmo, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case MODM_PREPARE_: {
        HANDLE hmo = midimap_lookup(dwUser);
        if (!hmo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("midiOutPrepareHeader", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hmo, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case MODM_UNPREPARE_: {
        HANDLE hmo = midimap_lookup(dwUser);
        if (!hmo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("midiOutUnprepareHeader", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hmo, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case MODM_RESET_: {
        HANDLE hmo = midimap_lookup(dwUser);
        if (!hmo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("midiOutReset", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hmo) : MMSYSERR_NOTSUPPORTED_;
    }
    case MODM_GETVOLUME_: {
        if (!dwParam1 || !tt_mem_writable((void *)dwParam1, sizeof(DWORD))) return MMSYSERR_INVALPARAM_;
        HANDLE hmo = dwUser ? midimap_lookup(dwUser) : nullptr;
        if (dwUser && !hmo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("midiOutGetVolume", MMRESULT_ (WINAPI *)(HANDLE, DWORD *));
        return fn ? fn(hmo, (DWORD *)dwParam1) : MMSYSERR_NOTSUPPORTED_;
    }
    case MODM_SETVOLUME_: {
        HANDLE hmo = dwUser ? midimap_lookup(dwUser) : nullptr;
        if (dwUser && !hmo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("midiOutSetVolume", MMRESULT_ (WINAPI *)(HANDLE, DWORD));
        return fn ? fn(hmo, (DWORD)dwParam1) : MMSYSERR_NOTSUPPORTED_;
    }
    default:
        return MMSYSERR_NOTSUPPORTED_;
    }
}

/* ================================================================== msacm32.drv (wave mapper) */

constexpr UINT WODM_GETNUMDEVS_ = 3;
constexpr UINT WODM_GETDEVCAPS_ = 4;
constexpr UINT WODM_OPEN_       = 5;
constexpr UINT WODM_CLOSE_      = 6;
constexpr UINT WODM_PREPARE_    = 7;
constexpr UINT WODM_UNPREPARE_  = 8;
constexpr UINT WODM_WRITE_      = 9;
constexpr UINT WODM_PAUSE_      = 10;
constexpr UINT WODM_RESTART_    = 11;
constexpr UINT WODM_RESET_      = 12;
constexpr UINT WODM_GETPOS_     = 13;
constexpr UINT WODM_GETVOLUME_  = 16;
constexpr UINT WODM_SETVOLUME_  = 17;
constexpr UINT WODM_BREAKLOOP_  = 20;
constexpr UINT WODM_MAPPER_STATUS_ = 0x2000;
constexpr UINT DRVM_MAPPER_RECONFIGURE_ = 0x2001;

constexpr UINT WIDM_GETNUMDEVS_ = 50;
constexpr UINT WIDM_GETDEVCAPS_ = 51;
constexpr UINT WIDM_OPEN_       = 52;
constexpr UINT WIDM_CLOSE_      = 53;
constexpr UINT WIDM_PREPARE_    = 54;
constexpr UINT WIDM_UNPREPARE_  = 55;
constexpr UINT WIDM_ADDBUFFER_  = 56;
constexpr UINT WIDM_START_      = 57;
constexpr UINT WIDM_STOP_       = 58;
constexpr UINT WIDM_RESET_      = 59;
constexpr UINT WIDM_GETPOS_     = 60;
constexpr UINT WIDM_MAPPER_STATUS_ = 0x2000;

#pragma pack(push, 1)
struct WAVEOPENDESC_ {
    HANDLE    hWave;
    void     *lpFormat;
    DWORD_PTR dwCallback;
    DWORD_PTR dwInstance;
    UINT      uMappedDeviceID;
    DWORD_PTR dnDevNode;
};

struct WAVEOUTCAPSW_ {
    WORD  wMid;
    WORD  wPid;
    UINT  vDriverVersion;
    WCHAR szPname[32];
    DWORD dwFormats;
    WORD  wChannels;
    WORD  wReserved1;
    DWORD dwSupport;
};

struct WAVEINCAPSW_ {
    WORD  wMid;
    WORD  wPid;
    UINT  vDriverVersion;
    WCHAR szPname[32];
    DWORD dwFormats;
    WORD  wChannels;
    WORD  wReserved1;
};
#pragma pack(pop)

static pthread_mutex_t g_wavemap_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::map<DWORD_PTR, HANDLE> g_wavemap_out;
static std::map<DWORD_PTR, HANDLE> g_wavemap_in;
static std::atomic<uint32_t> g_wavemap_next_id{ 0x3000 };

static HANDLE wavemap_lookup(std::map<DWORD_PTR, HANDLE> &tbl, DWORD_PTR id)
{
    tt::SysvScopedLock l(g_wavemap_mtx);
    auto it = tbl.find(id);
    return it == tbl.end() ? nullptr : it->second;
}

static LRESULT WINAPI tt_wavemap_DriverProc(DWORD_PTR dwDevID, HANDLE hDriv, UINT wMsg, LPARAM dwParam1, LPARAM dwParam2)
{
    switch (wMsg) {
    case DRV_LOAD_: case DRV_FREE_: case DRV_OPEN_: case DRV_CLOSE_:
    case DRV_ENABLE_: case DRV_DISABLE_:
        return 1;
    case DRV_QUERYCONFIGURE_:
        return 0;
    case DRV_CONFIGURE_:
        return DRVCNF_OK_;
    case DRV_INSTALL_: case DRV_REMOVE_:
        return DRVCNF_RESTART_;
    default: {
        auto def_proc = WMM_API("DefDriverProc", LRESULT (WINAPI *)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM));
        return def_proc ? def_proc(dwDevID, hDriv, wMsg, dwParam1, dwParam2) : 0;
    }
    }
}

static DWORD WINAPI tt_wavemap_wodMessage(UINT wDevID, UINT wMsg, DWORD_PTR dwUser, DWORD_PTR dwParam1, DWORD_PTR dwParam2)
{
    (void)wDevID;
    switch (wMsg) {
    case DRVM_INIT_: case DRVM_EXIT_: case DRVM_ENABLE_: case DRVM_DISABLE_:
    case DRVM_MAPPER_RECONFIGURE_:
        return MMSYSERR_NOERROR_;
    case WODM_GETNUMDEVS_:
        return 1;
    case WODM_GETDEVCAPS_: {
        if (!dwParam1 || dwParam2 == 0 || !tt_mem_writable((void *)dwParam1, (size_t)dwParam2))
            return MMSYSERR_INVALPARAM_;
        WAVEOUTCAPSW_ caps = {};
        caps.wMid = 1; /* MM_MICROSOFT */
        caps.wPid = 2; /* MM_WAVE_MAPPER */
        caps.vDriverVersion = 0x0500;
        copy_wstr_unaligned(caps.szPname, 32, "Microsoft Sound Mapper");
        caps.dwFormats = 0x000FFFFFu;
        caps.wChannels = 2;
        caps.dwSupport = 0x0004u | 0x0008u; /* WAVECAPS_VOLUME | WAVECAPS_LRVOLUME */
        memcpy((void *)dwParam1, &caps, std::min<size_t>((size_t)dwParam2, sizeof(caps)));
        return MMSYSERR_NOERROR_;
    }
    case WODM_OPEN_: {
        if (!dwParam1 || !tt_mem_readable((void *)dwParam1, sizeof(WAVEOPENDESC_)))
            return MMSYSERR_INVALPARAM_;
        WAVEOPENDESC_ desc = {};
        memcpy(&desc, (const void *)dwParam1, sizeof(desc));
        bool query = ((DWORD)dwParam2 & 0x0001u) != 0; /* WAVE_FORMAT_QUERY */
        if (!query && (!dwUser || !tt_mem_writable((void *)dwUser, sizeof(DWORD_PTR))))
            return MMSYSERR_INVALPARAM_;
        auto open_fn = WMM_API("waveOutOpen", MMRESULT_ (WINAPI *)(HANDLE *, UINT, const void *, DWORD_PTR, DWORD_PTR, DWORD));
        if (!open_fn) return MMSYSERR_NODRIVER_;
        HANDLE hwo = nullptr;
        MMRESULT_ r = open_fn(query ? nullptr : &hwo, WAVE_MAPPER_, desc.lpFormat, desc.dwCallback, desc.dwInstance, (DWORD)dwParam2);
        if (r != MMSYSERR_NOERROR_ || query) return r;
        DWORD_PTR id = (DWORD_PTR)g_wavemap_next_id.fetch_add(1, std::memory_order_relaxed);
        bool tracked = false;
        {
            tt::SysvScopedLock l(g_wavemap_mtx);
            if (g_wavemap_out.find(id) == g_wavemap_out.end() &&
                tt::try_alloc_probe(sizeof(decltype(g_wavemap_out)::value_type) + sizeof(void *) * 4u + 64u)) {
                g_wavemap_out.emplace(id, hwo);
                tracked = true;
            }
        }
        if (!tracked) {
            auto close_fn = WMM_API("waveOutClose", MMRESULT_ (WINAPI *)(HANDLE));
            if (close_fn) close_fn(hwo);
            return MMSYSERR_NOMEM_;
        }
        if (!tt_poke_copy((void *)dwUser, &id, sizeof(id))) {
            bool owned = false;
            {
                tt::SysvScopedLock l(g_wavemap_mtx);
                auto it = g_wavemap_out.find(id);
                if (it != g_wavemap_out.end() && it->second == hwo) {
                    g_wavemap_out.erase(it);
                    owned = true;
                }
            }
            if (owned) {
                auto close_fn = WMM_API("waveOutClose", MMRESULT_ (WINAPI *)(HANDLE));
                if (close_fn) close_fn(hwo);
            }
            return MMSYSERR_INVALPARAM_;
        }
        return MMSYSERR_NOERROR_;
    }
    case WODM_CLOSE_: {
        HANDLE hwo = nullptr;
        {
            tt::SysvScopedLock l(g_wavemap_mtx);
            auto it = g_wavemap_out.find(dwUser);
            if (it == g_wavemap_out.end()) return MMSYSERR_INVALHANDLE_;
            hwo = it->second;
            g_wavemap_out.erase(it);
        }
        auto fn = WMM_API("waveOutClose", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hwo) : MMSYSERR_NOERROR_;
    }
    case WODM_PREPARE_: {
        HANDLE hwo = wavemap_lookup(g_wavemap_out, dwUser);
        if (!hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutPrepareHeader", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hwo, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_UNPREPARE_: {
        HANDLE hwo = wavemap_lookup(g_wavemap_out, dwUser);
        if (!hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutUnprepareHeader", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hwo, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_WRITE_: {
        HANDLE hwo = wavemap_lookup(g_wavemap_out, dwUser);
        if (!hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutWrite", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hwo, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_PAUSE_: {
        HANDLE hwo = wavemap_lookup(g_wavemap_out, dwUser);
        if (!hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutPause", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hwo) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_RESTART_: {
        HANDLE hwo = wavemap_lookup(g_wavemap_out, dwUser);
        if (!hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutRestart", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hwo) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_RESET_: {
        HANDLE hwo = wavemap_lookup(g_wavemap_out, dwUser);
        if (!hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutReset", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hwo) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_BREAKLOOP_: {
        HANDLE hwo = wavemap_lookup(g_wavemap_out, dwUser);
        if (!hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutBreakLoop", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hwo) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_GETPOS_: {
        HANDLE hwo = wavemap_lookup(g_wavemap_out, dwUser);
        if (!hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutGetPosition", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hwo, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_GETVOLUME_: {
        if (!dwParam1 || !tt_mem_writable((void *)dwParam1, sizeof(DWORD))) return MMSYSERR_INVALPARAM_;
        HANDLE hwo = dwUser ? wavemap_lookup(g_wavemap_out, dwUser) : nullptr;
        if (dwUser && !hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutGetVolume", MMRESULT_ (WINAPI *)(HANDLE, DWORD *));
        return fn ? fn(hwo, (DWORD *)dwParam1) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_SETVOLUME_: {
        HANDLE hwo = dwUser ? wavemap_lookup(g_wavemap_out, dwUser) : nullptr;
        if (dwUser && !hwo) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveOutSetVolume", MMRESULT_ (WINAPI *)(HANDLE, DWORD));
        return fn ? fn(hwo, (DWORD)dwParam1) : MMSYSERR_NOTSUPPORTED_;
    }
    case WODM_MAPPER_STATUS_: {
        if (!dwParam2 || !tt_mem_writable((void *)dwParam2, sizeof(DWORD))) return MMSYSERR_INVALPARAM_;
        DWORD val = (dwParam1 == 0 /* WAVEMAPPER_STATUS_DEVICE */) ? 0u : 0u;
        memcpy((void *)dwParam2, &val, sizeof(val));
        return MMSYSERR_NOERROR_;
    }
    default:
        return MMSYSERR_NOTSUPPORTED_;
    }
}

static DWORD WINAPI tt_wavemap_widMessage(UINT wDevID, UINT wMsg, DWORD_PTR dwUser, DWORD_PTR dwParam1, DWORD_PTR dwParam2)
{
    (void)wDevID;
    switch (wMsg) {
    case DRVM_INIT_: case DRVM_EXIT_: case DRVM_ENABLE_: case DRVM_DISABLE_:
    case DRVM_MAPPER_RECONFIGURE_:
        return MMSYSERR_NOERROR_;
    case WIDM_GETNUMDEVS_:
        return 1;
    case WIDM_GETDEVCAPS_: {
        if (!dwParam1 || dwParam2 == 0 || !tt_mem_writable((void *)dwParam1, (size_t)dwParam2))
            return MMSYSERR_INVALPARAM_;
        WAVEINCAPSW_ caps = {};
        caps.wMid = 1;
        caps.wPid = 2;
        caps.vDriverVersion = 0x0500;
        copy_wstr_unaligned(caps.szPname, 32, "Microsoft Sound Mapper");
        caps.dwFormats = 0x000FFFFFu;
        caps.wChannels = 2;
        memcpy((void *)dwParam1, &caps, std::min<size_t>((size_t)dwParam2, sizeof(caps)));
        return MMSYSERR_NOERROR_;
    }
    case WIDM_OPEN_: {
        if (!dwParam1 || !tt_mem_readable((void *)dwParam1, sizeof(WAVEOPENDESC_)))
            return MMSYSERR_INVALPARAM_;
        WAVEOPENDESC_ desc = {};
        memcpy(&desc, (const void *)dwParam1, sizeof(desc));
        bool query = ((DWORD)dwParam2 & 0x0001u) != 0;
        if (!query && (!dwUser || !tt_mem_writable((void *)dwUser, sizeof(DWORD_PTR))))
            return MMSYSERR_INVALPARAM_;
        auto open_fn = WMM_API("waveInOpen", MMRESULT_ (WINAPI *)(HANDLE *, UINT, const void *, DWORD_PTR, DWORD_PTR, DWORD));
        if (!open_fn) return MMSYSERR_NODRIVER_;
        HANDLE hwi = nullptr;
        MMRESULT_ r = open_fn(query ? nullptr : &hwi, WAVE_MAPPER_, desc.lpFormat, desc.dwCallback, desc.dwInstance, (DWORD)dwParam2);
        if (r != MMSYSERR_NOERROR_ || query) return r;
        DWORD_PTR id = (DWORD_PTR)g_wavemap_next_id.fetch_add(1, std::memory_order_relaxed);
        bool tracked = false;
        {
            tt::SysvScopedLock l(g_wavemap_mtx);
            if (g_wavemap_in.find(id) == g_wavemap_in.end() &&
                tt::try_alloc_probe(sizeof(decltype(g_wavemap_in)::value_type) + sizeof(void *) * 4u + 64u)) {
                g_wavemap_in.emplace(id, hwi);
                tracked = true;
            }
        }
        if (!tracked) {
            auto close_fn = WMM_API("waveInClose", MMRESULT_ (WINAPI *)(HANDLE));
            if (close_fn) close_fn(hwi);
            return MMSYSERR_NOMEM_;
        }
        if (!tt_poke_copy((void *)dwUser, &id, sizeof(id))) {
            bool owned = false;
            {
                tt::SysvScopedLock l(g_wavemap_mtx);
                auto it = g_wavemap_in.find(id);
                if (it != g_wavemap_in.end() && it->second == hwi) {
                    g_wavemap_in.erase(it);
                    owned = true;
                }
            }
            if (owned) {
                auto close_fn = WMM_API("waveInClose", MMRESULT_ (WINAPI *)(HANDLE));
                if (close_fn) close_fn(hwi);
            }
            return MMSYSERR_INVALPARAM_;
        }
        return MMSYSERR_NOERROR_;
    }
    case WIDM_CLOSE_: {
        HANDLE hwi = nullptr;
        {
            tt::SysvScopedLock l(g_wavemap_mtx);
            auto it = g_wavemap_in.find(dwUser);
            if (it == g_wavemap_in.end()) return MMSYSERR_INVALHANDLE_;
            hwi = it->second;
            g_wavemap_in.erase(it);
        }
        auto fn = WMM_API("waveInClose", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hwi) : MMSYSERR_NOERROR_;
    }
    case WIDM_PREPARE_: {
        HANDLE hwi = wavemap_lookup(g_wavemap_in, dwUser);
        if (!hwi) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveInPrepareHeader", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hwi, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case WIDM_UNPREPARE_: {
        HANDLE hwi = wavemap_lookup(g_wavemap_in, dwUser);
        if (!hwi) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveInUnprepareHeader", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hwi, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case WIDM_ADDBUFFER_: {
        HANDLE hwi = wavemap_lookup(g_wavemap_in, dwUser);
        if (!hwi) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveInAddBuffer", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hwi, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case WIDM_START_: {
        HANDLE hwi = wavemap_lookup(g_wavemap_in, dwUser);
        if (!hwi) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveInStart", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hwi) : MMSYSERR_NOTSUPPORTED_;
    }
    case WIDM_STOP_: {
        HANDLE hwi = wavemap_lookup(g_wavemap_in, dwUser);
        if (!hwi) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveInStop", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hwi) : MMSYSERR_NOTSUPPORTED_;
    }
    case WIDM_RESET_: {
        HANDLE hwi = wavemap_lookup(g_wavemap_in, dwUser);
        if (!hwi) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveInReset", MMRESULT_ (WINAPI *)(HANDLE));
        return fn ? fn(hwi) : MMSYSERR_NOTSUPPORTED_;
    }
    case WIDM_GETPOS_: {
        HANDLE hwi = wavemap_lookup(g_wavemap_in, dwUser);
        if (!hwi) return MMSYSERR_INVALHANDLE_;
        auto fn = WMM_API("waveInGetPosition", MMRESULT_ (WINAPI *)(HANDLE, void *, UINT));
        return fn ? fn(hwi, (void *)dwParam1, (UINT)dwParam2) : MMSYSERR_NOTSUPPORTED_;
    }
    case WIDM_MAPPER_STATUS_: {
        if (!dwParam2 || !tt_mem_writable((void *)dwParam2, sizeof(DWORD))) return MMSYSERR_INVALPARAM_;
        DWORD val = 0;
        memcpy((void *)dwParam2, &val, sizeof(val));
        return MMSYSERR_NOERROR_;
    }
    default:
        return MMSYSERR_NOTSUPPORTED_;
    }
}

/* ================================================================== MCI audio drivers (mcicda, mciseq, mciwave) */

constexpr UINT MCI_OPEN_DRIVER_         = 0x0801;
constexpr UINT MCI_CLOSE_DRIVER_        = 0x0802;
constexpr UINT MCI_PLAY_                = 0x0806;
constexpr UINT MCI_SEEK_                = 0x0807;
constexpr UINT MCI_STOP_                = 0x0808;
constexpr UINT MCI_PAUSE_               = 0x0809;
constexpr UINT MCI_INFO_                = 0x080A;
constexpr UINT MCI_GETDEVCAPS_          = 0x080B;
constexpr UINT MCI_SET_                 = 0x080D;
constexpr UINT MCI_STATUS_              = 0x0814;
constexpr UINT MCI_RESUME_              = 0x0855;
constexpr UINT MCI_DEVTYPE_CD_AUDIO_    = 516;
constexpr UINT MCI_DEVTYPE_WAVEFORM_    = 522;
constexpr UINT MCI_DEVTYPE_SEQUENCER_   = 523;
constexpr UINT MCI_NO_COMMAND_TABLE_    = (UINT)-1;
constexpr DWORD MCI_GETDEVCAPS_ITEM_    = 0x00000100u;
constexpr DWORD MCI_GETDEVCAPS_CAN_RECORD_      = 0x0001u;
constexpr DWORD MCI_GETDEVCAPS_HAS_AUDIO_       = 0x0002u;
constexpr DWORD MCI_GETDEVCAPS_HAS_VIDEO_       = 0x0003u;
constexpr DWORD MCI_GETDEVCAPS_DEVICE_TYPE_     = 0x0004u;
constexpr DWORD MCI_GETDEVCAPS_USES_FILES_      = 0x0005u;
constexpr DWORD MCI_GETDEVCAPS_COMPOUND_DEVICE_ = 0x0006u;
constexpr DWORD MCI_GETDEVCAPS_CAN_EJECT_       = 0x0007u;
constexpr DWORD MCI_GETDEVCAPS_CAN_PLAY_        = 0x0008u;
constexpr DWORD MCI_GETDEVCAPS_CAN_SAVE_        = 0x0009u;
constexpr DWORD MCI_STATUS_ITEM_        = 0x00000100u;
constexpr DWORD MCI_STATUS_LENGTH_      = 0x00000001u;
constexpr DWORD MCI_STATUS_POSITION_    = 0x00000002u;
constexpr DWORD MCI_STATUS_NUMBER_OF_TRACKS_ = 0x00000003u;
constexpr DWORD MCI_STATUS_MODE_        = 0x00000004u;
constexpr DWORD MCI_STATUS_MEDIA_PRESENT_ = 0x00000005u;
constexpr DWORD MCI_STATUS_TIME_FORMAT_ = 0x00000006u;
constexpr DWORD MCI_STATUS_READY_       = 0x00000007u;
constexpr DWORD MCI_STATUS_CURRENT_TRACK_ = 0x00000008u;
constexpr DWORD MCI_MODE_STOP_          = 525;
constexpr DWORD MCI_MODE_PLAY_          = 526;
constexpr DWORD MCI_MODE_PAUSE_         = 529;
constexpr DWORD MCI_FORMAT_MILLISECONDS_ = 0;
constexpr DWORD MCI_INFO_PRODUCT_       = 0x00000100u;
constexpr DWORD MCIERR_INVALID_DEVICE_ID_ = 257;
constexpr DWORD MCIERR_UNSUPPORTED_FUNCTION_ = 274;
constexpr DWORD MCIERR_MISSING_PARAMETER_ = 273;
constexpr DWORD MCIERR_NULL_PARAMETER_BLOCK_ = 297;
constexpr DWORD MCIERR_OUTOFRANGE_ = 282;
constexpr DWORD MCI_RESOURCE_RETURNED_ = 0x00010000u;

#pragma pack(push, 1)
struct MCI_OPEN_DRIVER_PARMSW_ {
    UINT   wDeviceID;
    WCHAR *lpstrParams;
    UINT   wCustomCommandTable;
    UINT   wType;
};
struct MCI_GETDEVCAPS_PARMS_ {
    DWORD_PTR dwCallback;
    DWORD     dwReturn;
    DWORD     dwItem;
};
struct MCI_STATUS_PARMS_ {
    DWORD_PTR dwCallback;
    DWORD_PTR dwReturn;
    DWORD     dwItem;
    DWORD     dwTrack;
};
struct MCI_INFO_PARMSW_ {
    DWORD_PTR dwCallback;
    WCHAR    *lpstrReturn;
    DWORD     dwRetSize;
};
struct MCI_SET_PARMS_ {
    DWORD_PTR dwCallback;
    DWORD     dwTimeFormat;
    DWORD     dwAudio;
};
struct MCI_SEEK_PARMS_ {
    DWORD_PTR dwCallback;
    DWORD     dwTo;
};
#pragma pack(pop)

enum class MciAudioKind { CDA, SEQ, WAVE };

struct MciAudioInst {
    MciAudioKind kind;
    UINT         dev_id = 0;
    UINT         mci_alias_id = 0; /* winmm MCI device ID when opened with element */
    DWORD        mode = MCI_MODE_STOP_;
    DWORD        time_format = MCI_FORMAT_MILLISECONDS_;
    DWORD        position = 0;
};

static pthread_mutex_t g_mci_audio_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::map<DWORD_PTR, MciAudioInst> g_mci_audio_insts;
static std::atomic<uint32_t> g_mci_audio_next_id{ 0x4000 };

static LRESULT mci_audio_driver_proc(MciAudioKind kind, DWORD_PTR dwDriverId, HANDLE hDriver,
                                     UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    const UINT dev_type = (kind == MciAudioKind::CDA)  ? MCI_DEVTYPE_CD_AUDIO_
                        : (kind == MciAudioKind::SEQ)  ? MCI_DEVTYPE_SEQUENCER_
                                                       : MCI_DEVTYPE_WAVEFORM_;
    const char *product = (kind == MciAudioKind::CDA)  ? "CD Audio"
                        : (kind == MciAudioKind::SEQ)  ? "MIDI Sequencer"
                                                       : "Wave Audio";
    switch (uMsg) {
    case DRV_LOAD_: case DRV_FREE_: case DRV_ENABLE_: case DRV_DISABLE_:
        return 1;
    case DRV_QUERYCONFIGURE_:
        return 0;
    case DRV_CONFIGURE_:
        return DRVCNF_OK_;
    case DRV_INSTALL_: case DRV_REMOVE_:
        return DRVCNF_RESTART_;
    case DRV_OPEN_: {
        UINT dev_id = 0;
        if (lParam2 && tt_mem_writable((void *)lParam2, sizeof(MCI_OPEN_DRIVER_PARMSW_))) {
            MCI_OPEN_DRIVER_PARMSW_ p = {};
            memcpy(&p, (const void *)lParam2, sizeof(p));
            dev_id = p.wDeviceID;
            p.wCustomCommandTable = MCI_NO_COMMAND_TABLE_;
            p.wType = dev_type;
            memcpy((void *)lParam2, &p, sizeof(p));
        }
        DWORD_PTR id = (DWORD_PTR)g_mci_audio_next_id.fetch_add(1, std::memory_order_relaxed);
        MciAudioInst inst = {};
        inst.kind = kind;
        inst.dev_id = dev_id;
        bool tracked = false;
        {
            tt::SysvScopedLock l(g_mci_audio_mtx);
            if (tt::try_alloc_probe(sizeof(decltype(g_mci_audio_insts)::value_type) + 64u)) {
                g_mci_audio_insts.emplace(id, inst);
                tracked = true;
            }
        }
        if (!tracked) return 0;
        return (LRESULT)id;
    }
    case DRV_CLOSE_: {
        tt::SysvScopedLock l(g_mci_audio_mtx);
        g_mci_audio_insts.erase(dwDriverId);
        return 1;
    }
    case MCI_OPEN_DRIVER_:
        return 0;
    case MCI_CLOSE_DRIVER_: {
        tt::SysvScopedLock l(g_mci_audio_mtx);
        auto it = g_mci_audio_insts.find(dwDriverId);
        if (it != g_mci_audio_insts.end()) it->second.mode = MCI_MODE_STOP_;
        return 0;
    }
    case MCI_GETDEVCAPS_: {
        if (!lParam2 || !tt_mem_writable((void *)lParam2, sizeof(MCI_GETDEVCAPS_PARMS_)))
            return MCIERR_NULL_PARAMETER_BLOCK_;
        if (!((DWORD)lParam1 & MCI_GETDEVCAPS_ITEM_)) return MCIERR_MISSING_PARAMETER_;
        MCI_GETDEVCAPS_PARMS_ p = {};
        memcpy(&p, (const void *)lParam2, sizeof(p));
        LRESULT ret = 0;
        switch (p.dwItem) {
        case MCI_GETDEVCAPS_CAN_PLAY_:        p.dwReturn = 1; break;
        case MCI_GETDEVCAPS_HAS_AUDIO_:       p.dwReturn = 1; break;
        case MCI_GETDEVCAPS_HAS_VIDEO_:       p.dwReturn = 0; break;
        case MCI_GETDEVCAPS_CAN_RECORD_:      p.dwReturn = (kind == MciAudioKind::WAVE) ? 1u : 0u; break;
        case MCI_GETDEVCAPS_CAN_SAVE_:        p.dwReturn = (kind == MciAudioKind::WAVE) ? 1u : 0u; break;
        case MCI_GETDEVCAPS_CAN_EJECT_:       p.dwReturn = (kind == MciAudioKind::CDA)  ? 1u : 0u; break;
        case MCI_GETDEVCAPS_USES_FILES_:      p.dwReturn = (kind != MciAudioKind::CDA)  ? 1u : 0u; break;
        case MCI_GETDEVCAPS_COMPOUND_DEVICE_: p.dwReturn = (kind != MciAudioKind::CDA)  ? 1u : 0u; break;
        case MCI_GETDEVCAPS_DEVICE_TYPE_:
            p.dwReturn = dev_type;
            ret = (LRESULT)MCI_RESOURCE_RETURNED_;
            break;
        default:
            return MCIERR_UNSUPPORTED_FUNCTION_;
        }
        memcpy((void *)lParam2, &p, sizeof(p));
        return ret;
    }
    case MCI_INFO_: {
        if (!lParam2 || !tt_mem_writable((void *)lParam2, sizeof(MCI_INFO_PARMSW_)))
            return MCIERR_NULL_PARAMETER_BLOCK_;
        MCI_INFO_PARMSW_ p = {};
        memcpy(&p, (const void *)lParam2, sizeof(p));
        if (!((DWORD)lParam1 & MCI_INFO_PRODUCT_)) return MCIERR_MISSING_PARAMETER_;
        size_t bytes = 0;
        if (!p.lpstrReturn || p.dwRetSize == 0 ||
            !tt::checked_mul((size_t)p.dwRetSize, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(p.lpstrReturn, bytes))
            return MCIERR_OUTOFRANGE_;
        copy_wstr_n(p.lpstrReturn, p.dwRetSize, product);
        return 0;
    }
    case MCI_STATUS_: {
        if (!lParam2 || !tt_mem_writable((void *)lParam2, sizeof(MCI_STATUS_PARMS_)))
            return MCIERR_NULL_PARAMETER_BLOCK_;
        if (!((DWORD)lParam1 & MCI_STATUS_ITEM_)) return MCIERR_MISSING_PARAMETER_;
        MCI_STATUS_PARMS_ p = {};
        memcpy(&p, (const void *)lParam2, sizeof(p));
        tt::SysvScopedLock l(g_mci_audio_mtx);
        auto it = g_mci_audio_insts.find(dwDriverId);
        if (it == g_mci_audio_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        switch (p.dwItem) {
        case MCI_STATUS_MODE_:             p.dwReturn = it->second.mode; break;
        case MCI_STATUS_READY_:            p.dwReturn = 1; break;
        case MCI_STATUS_MEDIA_PRESENT_:    p.dwReturn = (kind == MciAudioKind::CDA) ? 0u : 1u; break;
        case MCI_STATUS_TIME_FORMAT_:      p.dwReturn = it->second.time_format; break;
        case MCI_STATUS_POSITION_:         p.dwReturn = it->second.position; break;
        case MCI_STATUS_LENGTH_:           p.dwReturn = 0; break;
        case MCI_STATUS_NUMBER_OF_TRACKS_: p.dwReturn = (kind == MciAudioKind::CDA) ? 0u : 1u; break;
        case MCI_STATUS_CURRENT_TRACK_:    p.dwReturn = 1; break;
        default:                           return MCIERR_UNSUPPORTED_FUNCTION_;
        }
        return tt_poke_copy((void *)lParam2, &p, sizeof(p)) ? 0 : MCIERR_NULL_PARAMETER_BLOCK_;
    }
    case MCI_PLAY_: {
        tt::SysvScopedLock l(g_mci_audio_mtx);
        auto it = g_mci_audio_insts.find(dwDriverId);
        if (it == g_mci_audio_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        it->second.mode = MCI_MODE_PLAY_;
        return 0;
    }
    case MCI_STOP_: {
        tt::SysvScopedLock l(g_mci_audio_mtx);
        auto it = g_mci_audio_insts.find(dwDriverId);
        if (it == g_mci_audio_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        it->second.mode = MCI_MODE_STOP_;
        return 0;
    }
    case MCI_PAUSE_: {
        tt::SysvScopedLock l(g_mci_audio_mtx);
        auto it = g_mci_audio_insts.find(dwDriverId);
        if (it == g_mci_audio_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        if (it->second.mode == MCI_MODE_PLAY_) it->second.mode = MCI_MODE_PAUSE_;
        return 0;
    }
    case MCI_RESUME_: {
        tt::SysvScopedLock l(g_mci_audio_mtx);
        auto it = g_mci_audio_insts.find(dwDriverId);
        if (it == g_mci_audio_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        if (it->second.mode == MCI_MODE_PAUSE_) it->second.mode = MCI_MODE_PLAY_;
        return 0;
    }
    case MCI_SEEK_: {
        tt::SysvScopedLock l(g_mci_audio_mtx);
        auto it = g_mci_audio_insts.find(dwDriverId);
        if (it == g_mci_audio_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        if (MCI_SEEK_PARMS_ p; lParam2 && tt_peek_copy(&p, (const void *)lParam2, sizeof(p))) it->second.position = p.dwTo;
        it->second.mode = MCI_MODE_STOP_;
        return 0;
    }
    case MCI_SET_: {
        tt::SysvScopedLock l(g_mci_audio_mtx);
        auto it = g_mci_audio_insts.find(dwDriverId);
        if (it == g_mci_audio_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        if (MCI_SET_PARMS_ p; lParam2 && tt_peek_copy(&p, (const void *)lParam2, sizeof(p)) && ((DWORD)lParam1 & 0x00000400u /* MCI_SET_TIME_FORMAT */))
            it->second.time_format = p.dwTimeFormat;
        return 0;
    }
    default: {
        auto def_proc = WMM_API("DefDriverProc", LRESULT (WINAPI *)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM));
        return def_proc ? def_proc(dwDriverId, hDriver, uMsg, lParam1, lParam2) : 0;
    }
    }
}

/* ================================================================== dmusic32.dll */

/* IID_IDirectMusicPort {08f2d8c9-37c2-11d2-b9f9-0000f875ac12} */
static const GUID IID_IDirectMusicPort_               = { 0x08f2d8c9, 0x37c2, 0x11d2, { 0xb9, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12 } };
static const GUID IID_IDirectMusicDownloadedInst_     = { 0xd2ac287e, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID IID_IReferenceClock_                = { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IUnknown_                       = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static constexpr HRESULT DMUS_E_NOT_DOWNLOADED_TO_PORT_ = (HRESULT)0x88781131u;
static constexpr HRESULT DMUS_E_INSUFFICIENTBUFFER_     = (HRESULT)0x88781148u;

struct EmulatedDownloadedInst {
    const void *const *vtbl;
    std::atomic<LONG> ref{ 1 };
};
static HRESULT WINAPI dmdown_QI(EmulatedDownloadedInst *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (!memcmp(riid, &IID_IUnknown_, sizeof(GUID)) || !memcmp(riid, &IID_IDirectMusicDownloadedInst_, sizeof(GUID))) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dmdown_AddRef(EmulatedDownloadedInst *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dmdown_Release(EmulatedDownloadedInst *self)
{
    LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete self;
    return (ULONG)r;
}
static const void *const k_dmdown_vtbl[] = {
    (const void *)dmdown_QI, (const void *)dmdown_AddRef, (const void *)dmdown_Release,
};

struct EmulatedRefClock {
    const void *const *vtbl;
    std::atomic<LONG> ref{ 1 };
};
static HRESULT WINAPI dmclk_QI(EmulatedRefClock *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (!memcmp(riid, &IID_IUnknown_, sizeof(GUID)) || !memcmp(riid, &IID_IReferenceClock_, sizeof(GUID))) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dmclk_AddRef(EmulatedRefClock *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dmclk_Release(EmulatedRefClock *self)
{
    LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete self;
    return (ULONG)r;
}
static HRESULT WINAPI dmclk_GetTime(EmulatedRefClock *, LONGLONG *pTime)
{
    if (!pTime || !tt_mem_writable(pTime, sizeof(LONGLONG))) return E_POINTER;
    *pTime = (LONGLONG)tt_monotonic_100ns();
    return S_OK;
}
static HRESULT WINAPI dmclk_AdviseTime(EmulatedRefClock *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *) { return E_NOTIMPL; }
static HRESULT WINAPI dmclk_AdvisePeriodic(EmulatedRefClock *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *) { return E_NOTIMPL; }
static HRESULT WINAPI dmclk_Unadvise(EmulatedRefClock *, DWORD_PTR) { return E_NOTIMPL; }
static const void *const k_dmclk_vtbl[] = {
    (const void *)dmclk_QI, (const void *)dmclk_AddRef, (const void *)dmclk_Release,
    (const void *)dmclk_GetTime, (const void *)dmclk_AdviseTime, (const void *)dmclk_AdvisePeriodic, (const void *)dmclk_Unadvise,
};

struct DMUS_PORTCAPS_ {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidPort;
    DWORD dwClass;
    DWORD dwType;
    DWORD dwMemorySize;
    DWORD dwMaxChannelGroups;
    DWORD dwMaxVoices;
    DWORD dwMaxAudioChannels;
    DWORD dwEffectFlags;
    WCHAR wszDescription[128];
};

struct EmulatedDMusicPort {
    struct DownloadedEntry {
        void *inst_key;
        EmulatedDownloadedInst *obj;
        DWORD count;
    };
    const void *const *vtbl;
    std::atomic<LONG> ref{ 1 };
    pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
    HANDLE hmo = nullptr;
    UINT   dev_id = 0;
    BOOL   active = FALSE;
    DWORD  channel_groups = 1;
    WCHAR  desc[128] = {};
    EmulatedRefClock *latency_clock = nullptr;
    std::vector<DownloadedEntry> downloaded;
    tt::IUnknown *dsound = nullptr;
    tt::IUnknown *dsbuf = nullptr;

    ~EmulatedDMusicPort()
    {
        if (latency_clock) { dmclk_Release(latency_clock); latency_clock = nullptr; }
        for (auto &e : downloaded) { if (e.obj) dmdown_Release(e.obj); }
        downloaded.clear();
        pthread_mutex_destroy(&mtx);
    }
};

[[gnu::noinline, gnu::cold]] static void dmport_destroy(void *p)
{
    auto *self = static_cast<EmulatedDMusicPort *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->hmo || self->dsbuf || self->dsound) {
        tt::UnwindUndo retry(self, dmport_destroy);
        if (HANDLE h = self->hmo) {
            self->hmo = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            auto close_fn = WMM_API("midiOutClose", MMRESULT_ (WINAPI *)(HANDLE));
            if (close_fn) close_fn(h);
        }
        if (tt::IUnknown *b = self->dsbuf) {
            self->dsbuf = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(b);
        }
        if (tt::IUnknown *d = self->dsound) {
            self->dsound = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(d);
        }
        retry.end();
    }
    delete self;
}

static HRESULT WINAPI dmport_QI(EmulatedDMusicPort *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (!memcmp(riid, &IID_IUnknown_, sizeof(GUID)) || !memcmp(riid, &IID_IDirectMusicPort_, sizeof(GUID))) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dmport_AddRef(EmulatedDMusicPort *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dmport_Release(EmulatedDMusicPort *self)
{
    LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) tt_com_cold_run([self]() { dmport_destroy(self); });
    return (ULONG)r;
}
static HRESULT WINAPI dmport_PlayBuffer(EmulatedDMusicPort *self, void *pBuffer) { (void)self; return pBuffer ? S_OK : E_POINTER; }
static HRESULT WINAPI dmport_SetReadNotificationHandle(EmulatedDMusicPort *, HANDLE) { return S_OK; }
static HRESULT WINAPI dmport_Read(EmulatedDMusicPort *, void *) { return S_FALSE; }
static HRESULT WINAPI dmport_DownloadInstrument(EmulatedDMusicPort *self, void *pInst, void **pp, void *pNoteRanges, DWORD dwNumNoteRanges)
{
    void *z = nullptr;
    if (!pp || !tt_probe_poke_copy(pp, &z, sizeof z)) return E_POINTER;
    if (!pInst || !tt_mem_readable(pInst, sizeof(void *))) return E_POINTER;
    if (dwNumNoteRanges && (!pNoteRanges || !tt_mem_readable(pNoteRanges, sizeof(DWORD)))) return E_INVALIDARG;
    EmulatedDownloadedInst *ret = nullptr;
    {
        tt::SysvScopedLock l(self->mtx);
        for (auto &e : self->downloaded) {
            if (e.inst_key == pInst) {
                e.count++;
                ret = e.obj;
                dmdown_AddRef(ret);
                break;
            }
        }
        if (!ret) {
            auto *di = new (std::nothrow) EmulatedDownloadedInst();
            if (!di) return E_OUTOFMEMORY;
            di->vtbl = k_dmdown_vtbl;
            if (!tt::try_vec_grow(self->downloaded, self->downloaded.size() + 1u)) {
                l.unlock();
                delete di;
                return E_OUTOFMEMORY;
            }
            self->downloaded.push_back({ pInst, di, 1 });
            dmdown_AddRef(di);
            ret = di;
        }
    }
    void *out_p = ret;
    if (!tt_probe_poke_copy(pp, &out_p, sizeof out_p)) {
        bool drop_table = false;
        {
            tt::SysvScopedLock l(self->mtx);
            for (auto it = self->downloaded.begin(); it != self->downloaded.end(); ++it) {
                if (it->obj == ret) {
                    if (--it->count == 0) {
                        self->downloaded.erase(it);
                        drop_table = true;
                    }
                    break;
                }
            }
        }
        if (drop_table) dmdown_Release(ret);
        dmdown_Release(ret);
        return E_POINTER;
    }
    return S_OK;
}
static HRESULT WINAPI dmport_UnloadInstrument(EmulatedDMusicPort *self, void *pDown)
{
    if (!pDown || !tt_mem_readable(pDown, sizeof(void *))) return E_POINTER;
    EmulatedDownloadedInst *drop = nullptr;
    {
        tt::ScopedLock l(self->mtx);
        for (auto it = self->downloaded.begin(); it != self->downloaded.end(); ++it) {
            if (it->obj == pDown) {
                if (--it->count > 0) return S_FALSE;
                drop = it->obj;
                self->downloaded.erase(it);
                break;
            }
        }
    }
    if (!drop) return DMUS_E_NOT_DOWNLOADED_TO_PORT_;
    dmdown_Release(drop);
    return S_OK;
}
static HRESULT WINAPI dmport_GetLatencyClock(EmulatedDMusicPort *self, void **pp)
{
    if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
    *pp = nullptr;
    EmulatedRefClock *clk = nullptr;
    {
        tt::SysvScopedLock l(self->mtx);
        if (!self->latency_clock) {
            auto *nc = new (std::nothrow) EmulatedRefClock();
            if (!nc) return E_OUTOFMEMORY;
            nc->vtbl = k_dmclk_vtbl;
            self->latency_clock = nc;
        }
        clk = self->latency_clock;
        dmclk_AddRef(clk);
    }
    *pp = clk;
    return S_OK;
}
static HRESULT WINAPI dmport_GetRunningStats(EmulatedDMusicPort *, void *pStats)
{
    if (!pStats || !tt_mem_readable(pStats, sizeof(DWORD))) return E_POINTER;
    DWORD sz = 0;
    memcpy(&sz, pStats, sizeof(DWORD));
    if (sz < 32) return E_INVALIDARG;
    if (!tt_mem_writable(pStats, 32)) return E_POINTER;
    BYTE zeros[32] = {};
    memcpy(zeros, &sz, sizeof(DWORD));
    memcpy(pStats, zeros, 32);
    return S_OK;
}
static HRESULT WINAPI dmport_Compact(EmulatedDMusicPort *) { return S_OK; }
static HRESULT WINAPI dmport_GetCaps(EmulatedDMusicPort *self, DMUS_PORTCAPS_ *pCaps)
{
    if (!pCaps || !tt_mem_writable(pCaps, sizeof(DMUS_PORTCAPS_))) return E_POINTER;
    DWORD sz = 0;
    memcpy(&sz, pCaps, sizeof(DWORD));
    if (sz < sizeof(DMUS_PORTCAPS_)) return E_INVALIDARG;
    DMUS_PORTCAPS_ out = {};
    out.dwSize = sizeof(DMUS_PORTCAPS_);
    out.dwFlags = 0x00000100u; /* DMUS_PC_SHAREABLE */
    out.dwClass = 1;           /* DMUS_PC_OUTPUTCLASS */
    out.dwType = 0;            /* DMUS_PORT_WINMM_DRIVER */
    out.dwMaxChannelGroups = 1;
    out.dwMaxVoices = 0xFFFFFFFFu;
    out.dwMaxAudioChannels = 0xFFFFFFFFu;
    memcpy(out.wszDescription, self->desc, sizeof(self->desc));
    memcpy(pCaps, &out, sizeof(out));
    return S_OK;
}
static HRESULT WINAPI dmport_DeviceIoControl(EmulatedDMusicPort *, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *) { return E_NOTIMPL; }
static HRESULT WINAPI dmport_SetNumChannelGroups(EmulatedDMusicPort *self, DWORD n) { if (n == 0) return E_INVALIDARG; self->channel_groups = n; return S_OK; }
static HRESULT WINAPI dmport_GetNumChannelGroups(EmulatedDMusicPort *self, DWORD *pn)
{
    if (!pn || !tt_mem_writable(pn, sizeof(DWORD))) return E_POINTER;
    *pn = self->channel_groups;
    return S_OK;
}
static HRESULT WINAPI dmport_Activate(EmulatedDMusicPort *self, BOOL fActive)
{
    if (fActive) {
        UINT dev_id = 0;
        {
            tt::SysvScopedLock l(self->mtx);
            if (self->active) return S_OK;
            dev_id = self->dev_id;
        }
        HANDLE opened = nullptr;
        auto open_fn = WMM_API("midiOutOpen", MMRESULT_ (WINAPI *)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD));
        if (open_fn) open_fn(&opened, dev_id, 0, 0, 0);
        HANDLE dup_close = nullptr;
        {
            tt::SysvScopedLock l(self->mtx);
            if (!self->active && !self->hmo) { self->hmo = opened; self->active = TRUE; }
            else { dup_close = opened; self->active = TRUE; }
        }
        if (dup_close) {
            auto close_fn = WMM_API("midiOutClose", MMRESULT_ (WINAPI *)(HANDLE));
            if (close_fn) close_fn(dup_close);
        }
    } else {
        HANDLE to_close = nullptr;
        {
            tt::SysvScopedLock l(self->mtx);
            if (!self->active) return S_OK;
            to_close = self->hmo;
            self->hmo = nullptr;
            self->active = FALSE;
        }
        if (to_close) {
            auto close_fn = WMM_API("midiOutClose", MMRESULT_ (WINAPI *)(HANDLE));
            if (close_fn) close_fn(to_close);
        }
    }
    return S_OK;
}
static HRESULT WINAPI dmport_SetChannelPriority(EmulatedDMusicPort *, DWORD, DWORD, DWORD) { return S_OK; }
static HRESULT WINAPI dmport_GetChannelPriority(EmulatedDMusicPort *, DWORD, DWORD, DWORD *p)
{
    if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER;
    *p = 0;
    return S_OK;
}
static HRESULT WINAPI dmport_SetDirectSound(EmulatedDMusicPort *self, void *pDS, void *pDSBuf)
{
    auto *ds = static_cast<tt::IUnknown *>(pDS);
    auto *dsb = static_cast<tt::IUnknown *>(pDSBuf);
    if (ds && !tt_probe_com_iface(ds, 3, true)) return E_POINTER;
    if (dsb && !tt_probe_com_iface(dsb, 3, true)) return E_POINTER;
    if (ds && !tt::com_addref_safe(ds)) return E_POINTER;
    if (dsb && !tt::com_addref_safe(dsb)) { if (ds) tt::com_release_safe(ds); return E_POINTER; }
    tt::IUnknown *old_ds = nullptr, *old_dsb = nullptr;
    {
        tt::ScopedLock l(self->mtx);
        old_ds = self->dsound;
        old_dsb = self->dsbuf;
        self->dsound = ds;
        self->dsbuf = dsb;
    }
    if (old_dsb) tt::com_release_safe(old_dsb);
    if (old_ds) tt::com_release_safe(old_ds);
    return S_OK;
}
static HRESULT WINAPI dmport_GetFormat(EmulatedDMusicPort *, void *pWF, DWORD *pFmtSz, DWORD *pBufSz)
{
    if (!pFmtSz || !tt_mem_writable(pFmtSz, sizeof(DWORD))) return E_POINTER;
    if (pBufSz && !tt_mem_writable(pBufSz, sizeof(DWORD))) return E_POINTER;
    static constexpr DWORD kFmtBytes = 18;
    static constexpr DWORD kBufBytes = 22050u * 2u * 4u;
    if (!pWF) {
        *pFmtSz = kFmtBytes;
        if (pBufSz) *pBufSz = kBufBytes;
        return S_OK;
    }
    DWORD req = *pFmtSz;
    if (req < kFmtBytes) {
        *pFmtSz = kFmtBytes;
        return DMUS_E_INSUFFICIENTBUFFER_;
    }
    if (!tt_mem_writable(pWF, kFmtBytes)) return E_POINTER;
    struct __attribute__((packed)) { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; } wf = {
        1 /* WAVE_FORMAT_PCM */, 2, 22050, 88200, 4, 16, 0
    };
    static_assert(sizeof(wf) == 18, "WAVEFORMATEX");
    memcpy(pWF, &wf, sizeof(wf));
    *pFmtSz = kFmtBytes;
    if (pBufSz) *pBufSz = kBufBytes;
    return S_OK;
}

static const void *const k_dmport_vtbl[] = {
    (const void *)dmport_QI,
    (const void *)dmport_AddRef,
    (const void *)dmport_Release,
    (const void *)dmport_PlayBuffer,
    (const void *)dmport_SetReadNotificationHandle,
    (const void *)dmport_Read,
    (const void *)dmport_DownloadInstrument,
    (const void *)dmport_UnloadInstrument,
    (const void *)dmport_GetLatencyClock,
    (const void *)dmport_GetRunningStats,
    (const void *)dmport_Compact,
    (const void *)dmport_GetCaps,
    (const void *)dmport_DeviceIoControl,
    (const void *)dmport_SetNumChannelGroups,
    (const void *)dmport_GetNumChannelGroups,
    (const void *)dmport_Activate,
    (const void *)dmport_SetChannelPriority,
    (const void *)dmport_GetChannelPriority,
    (const void *)dmport_SetDirectSound,
    (const void *)dmport_GetFormat,
};

static HRESULT WINAPI tt_CreateCDirectMusicEmulatePort(void *pPortDesc, void *pDirectMusic, void **ppPort)
{
    if (!ppPort || !tt_mem_writable(ppPort, sizeof(void *))) return E_POINTER;
    *ppPort = nullptr;
    if (!pPortDesc || !tt_mem_readable(pPortDesc, sizeof(DWORD))) return E_INVALIDARG;
    (void)pDirectMusic;

    auto *port = new (std::nothrow) EmulatedDMusicPort();
    if (!port) return E_OUTOFMEMORY;
    port->vtbl = k_dmport_vtbl;
    copy_wstr_n(port->desc, 128, "Microsoft GS Wavetable Synth");

    auto get_caps = WMM_API("midiOutGetDevCapsW", MMRESULT_ (WINAPI *)(UINT_PTR, void *, UINT));
    auto num_devs = WMM_API("midiOutGetNumDevs", UINT (WINAPI *)(void));
    if (num_devs && get_caps && num_devs() > 0) {
        MIDIOUTCAPSW_ mc = {};
        if (get_caps(0, &mc, sizeof(mc)) == MMSYSERR_NOERROR_ && mc.szPname[0]) {
            memcpy(port->desc, mc.szPname, sizeof(mc.szPname));
            port->desc[32] = 0;
        }
    }
    *ppPort = port;
    return S_OK;
}

static HRESULT WINAPI tt_EnumLegacyDevices(void *pDirectMusic, void *pPortList)
{
    if (!pDirectMusic || !pPortList) return E_POINTER;
    if (!tt_mem_readable(pDirectMusic, sizeof(void *)) || !tt_mem_readable(pPortList, sizeof(void *)))
        return E_POINTER;
    /* Probe real legacy winmm MIDI output & input devices so device list is live */
    auto out_num = WMM_API("midiOutGetNumDevs", UINT (WINAPI *)(void));
    auto out_caps = WMM_API("midiOutGetDevCapsW", MMRESULT_ (WINAPI *)(UINT_PTR, void *, UINT));
    if (out_num && out_caps) {
        UINT n = out_num();
        for (UINT i = 0; i < n; i++) {
            MIDIOUTCAPSW_ mc = {};
            out_caps(i, &mc, sizeof(mc));
        }
    }
    auto in_num = WMM_API("midiInGetNumDevs", UINT (WINAPI *)(void));
    if (in_num) (void)in_num();
    return S_OK;
}

/* ================================================================== Per-DLL entry points */

static LRESULT WINAPI tt_imaadp32_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return acm_driver_proc_common(AcmCodecKind::IMA, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_msadp32_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return acm_driver_proc_common(AcmCodecKind::MSADPCM, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_msg711_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return acm_driver_proc_common(AcmCodecKind::G711, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_msgsm32_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return acm_driver_proc_common(AcmCodecKind::GSM610, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_l3codeca_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return acm_driver_proc_common(AcmCodecKind::MP3, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_mcicda_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return mci_audio_driver_proc(MciAudioKind::CDA, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_mciseq_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return mci_audio_driver_proc(MciAudioKind::SEQ, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_mciwave_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return mci_audio_driver_proc(MciAudioKind::WAVE, id, h, m, p1, p2);
}

static DWORD WINAPI tt_wdmaud_midMessage(UINT wDevID, UINT wMsg, DWORD_PTR dwUser, DWORD_PTR dwParam1, DWORD_PTR dwParam2)
{
    (void)wDevID; (void)dwUser; (void)dwParam1; (void)dwParam2;
    if (wMsg == 53 /* MIDM_GETNUMDEVS */) return 0;
    if (wMsg == DRVM_INIT_ || wMsg == DRVM_EXIT_ || wMsg == DRVM_ENABLE_ || wMsg == DRVM_DISABLE_)
        return MMSYSERR_NOERROR_;
    return MMSYSERR_NOTSUPPORTED_;
}

static DWORD WINAPI tt_wdmaud_mxdMessage(UINT wDevID, UINT wMsg, DWORD_PTR dwUser, DWORD_PTR dwParam1, DWORD_PTR dwParam2)
{
    (void)wDevID; (void)dwUser; (void)dwParam1; (void)dwParam2;
    if (wMsg == 1 /* MXDM_GETNUMDEVS */) return 0;
    if (wMsg == DRVM_INIT_ || wMsg == DRVM_EXIT_ || wMsg == DRVM_ENABLE_ || wMsg == DRVM_DISABLE_)
        return MMSYSERR_NOERROR_;
    return MMSYSERR_NOTSUPPORTED_;
}

static DWORD WINAPI tt_wdmaud_auxMessage(UINT wDevID, UINT wMsg, DWORD_PTR dwUser, DWORD_PTR dwParam1, DWORD_PTR dwParam2)
{
    (void)wDevID; (void)dwUser; (void)dwParam1; (void)dwParam2;
    if (wMsg == 3 /* AUXDM_GETNUMDEVS */) return 0;
    if (wMsg == DRVM_INIT_ || wMsg == DRVM_EXIT_ || wMsg == DRVM_ENABLE_ || wMsg == DRVM_DISABLE_)
        return MMSYSERR_NOERROR_;
    return MMSYSERR_NOTSUPPORTED_;
}

}   // namespace

/* ================================================================== Exports */

TT_EXPORTS("dmusic32", dmusic32,
    TT_X(CreateCDirectMusicEmulatePort),
    TT_X(EnumLegacyDevices),
    { "#1", (void *)tt_CreateCDirectMusicEmulatePort },
    { "#2", (void *)tt_EnumLegacyDevices }
)

TT_EXPORTS("midimap", midimap,
    { "DriverProc", (void *)tt_midimap_DriverProc },
    { "modMessage", (void *)tt_midimap_modMessage },
    { "modmCallback", (void *)tt_midimap_modmCallback })

TT_EXPORTS("wdmaud.drv", wdmaud_drv,
    { "DriverProc", (void *)tt_wavemap_DriverProc },
    { "auxMessage", (void *)tt_wdmaud_auxMessage },
    { "midMessage", (void *)tt_wdmaud_midMessage },
    { "modMessage", (void *)tt_midimap_modMessage },
    { "mxdMessage", (void *)tt_wdmaud_mxdMessage },
    { "widMessage", (void *)tt_wavemap_widMessage },
    { "wodMessage", (void *)tt_wavemap_wodMessage })

TT_EXPORTS("msacm32.drv", msacm32_drv,
    { "DriverProc", (void *)tt_wavemap_DriverProc },
    { "widMessage", (void *)tt_wavemap_widMessage },
    { "wodMessage", (void *)tt_wavemap_wodMessage }
)

TT_EXPORTS("imaadp32.acm", imaadp32_acm,
    { "DriverProc", (void *)tt_imaadp32_DriverProc }
)

TT_EXPORTS("msadp32.acm", msadp32_acm,
    { "DriverProc", (void *)tt_msadp32_DriverProc }
)

TT_EXPORTS("msg711.acm", msg711_acm,
    { "DriverProc", (void *)tt_msg711_DriverProc }
)

TT_EXPORTS("msgsm32.acm", msgsm32_acm,
    { "DriverProc", (void *)tt_msgsm32_DriverProc }
)

TT_EXPORTS("l3codeca.acm", l3codeca_acm,
    { "DriverProc", (void *)tt_l3codeca_DriverProc }
)

TT_EXPORTS("mcicda", mcicda,
    { "DriverProc", (void *)tt_mcicda_DriverProc }
)

TT_EXPORTS("mciseq", mciseq,
    { "DriverProc", (void *)tt_mciseq_DriverProc }
)

TT_EXPORTS("mciwave", mciwave,
    { "DriverProc", (void *)tt_mciwave_DriverProc }
)
