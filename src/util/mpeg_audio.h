/*
 * MPEG-1 / MPEG-2 / MPEG-2.5 Layer I/II/III audio frame header parser (ISO/IEC 11172-3 & 13818-3).
 */
#ifndef TT_UTIL_MPEG_AUDIO_H
#define TT_UTIL_MPEG_AUDIO_H

#include <stddef.h>
#include <stdint.h>

struct tt_mpeg_audio_hdr {
    uint8_t version;           /* 3 = MPEG-1, 2 = MPEG-2, 0 = MPEG-2.5 */
    uint8_t layer;             /* 3 = Layer I, 2 = Layer II, 1 = Layer III */
    uint8_t protection;        /* 1 = no CRC (header bit 16 as stored) */
    uint8_t padding;           /* 0 or 1 padding slot */
    uint8_t private_bit;
    uint8_t mode;              /* 0 = stereo, 1 = joint stereo, 2 = dual channel, 3 = mono */
    uint8_t mode_ext;
    uint8_t copyright;
    uint8_t original;
    uint8_t emphasis;
    uint8_t channels;          /* 1 (mono) or 2 */
    uint16_t samples_per_frame;/* 384 (L1), 1152 (L2 / MPEG-1 L3), 576 (MPEG-2/2.5 L3) */
    uint32_t bitrate;          /* bits/sec */
    uint32_t sample_rate;      /* Hz */
    uint32_t frame_bytes;      /* exact frame byte length including padding slot */
};

/* Parse a 4-byte MPEG audio sync header at h[0..3]. Returns true iff valid (free/bad bitrate and reserved fields rejected). */
static inline bool tt_mpeg_audio_parse_hdr(const uint8_t *h, size_t avail, tt_mpeg_audio_hdr *out)
{
    if (!h || avail < 4 || h[0] != 0xFFu || (h[1] & 0xE0u) != 0xE0u) return false;
    uint8_t ver = (uint8_t)((h[1] >> 3) & 3u);
    uint8_t lay = (uint8_t)((h[1] >> 1) & 3u);
    uint8_t bri = (uint8_t)((h[2] >> 4) & 0xFu);
    uint8_t sri = (uint8_t)((h[2] >> 2) & 3u);
    uint8_t pad = (uint8_t)((h[2] >> 1) & 1u);
    if (ver == 1u || lay == 0u || bri == 0u || bri == 15u || sri == 3u) return false;

    static const uint16_t br_v1_l1[16]  = { 0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0 };
    static const uint16_t br_v1_l2[16]  = { 0, 32, 48, 56,  64,  80,  96, 112, 128, 160, 192, 224, 256, 320, 384, 0 };
    static const uint16_t br_v1_l3[16]  = { 0, 32, 40, 48,  56,  64,  80,  96, 112, 128, 160, 192, 224, 256, 320, 0 };
    static const uint16_t br_v2_l1[16]  = { 0, 32, 48, 56,  64,  80,  96, 112, 128, 144, 160, 176, 192, 224, 256, 0 };
    static const uint16_t br_v2_l23[16] = { 0,  8, 16, 24,  32,  40,  48,  56,  64,  80,  96, 112, 128, 144, 160, 0 };
    static const uint16_t sr_v1[4]  = { 44100, 48000, 32000, 0 };
    static const uint16_t sr_v2[4]  = { 22050, 24000, 16000, 0 };
    static const uint16_t sr_v25[4] = { 11025, 12000,  8000, 0 };

    uint32_t br_kbps = (ver == 3u)
        ? (lay == 3u ? br_v1_l1[bri] : lay == 2u ? br_v1_l2[bri] : br_v1_l3[bri])
        : (lay == 3u ? br_v2_l1[bri] : br_v2_l23[bri]);
    uint32_t br = br_kbps * 1000u;
    uint32_t sr = (ver == 3u) ? sr_v1[sri] : (ver == 2u) ? sr_v2[sri] : sr_v25[sri];
    if (!br || !sr) return false;

    uint32_t fsz;
    uint16_t spf;
    if (lay == 3u) {
        fsz = (12u * br / sr + (uint32_t)pad) * 4u;
        spf = 384u;
    } else if (lay == 2u) {
        fsz = 144u * br / sr + (uint32_t)pad;
        spf = 1152u;
    } else {
        fsz = (ver == 3u ? 144u : 72u) * br / sr + (uint32_t)pad;
        spf = (ver == 3u) ? 1152u : 576u;
    }

    if (out) {
        uint8_t mode = (uint8_t)((h[3] >> 6) & 3u);
        out->version = ver;
        out->layer = lay;
        out->protection = (uint8_t)(h[1] & 1u);
        out->padding = pad;
        out->private_bit = (uint8_t)(h[2] & 1u);
        out->mode = mode;
        out->mode_ext = (uint8_t)((h[3] >> 4) & 3u);
        out->copyright = (uint8_t)((h[3] >> 3) & 1u);
        out->original = (uint8_t)((h[3] >> 2) & 1u);
        out->emphasis = (uint8_t)(h[3] & 3u);
        out->channels = (mode == 3u) ? 1u : 2u;
        out->samples_per_frame = spf;
        out->bitrate = br;
        out->sample_rate = sr;
        out->frame_bytes = fsz;
    }
    return true;
}

static inline size_t tt_mpeg_audio_frame_bytes(const uint8_t *h, size_t avail)
{
    tt_mpeg_audio_hdr hdr;
    return tt_mpeg_audio_parse_hdr(h, avail, &hdr) ? (size_t)hdr.frame_bytes : 0u;
}

#endif
