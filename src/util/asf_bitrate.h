/*
 * ASF Header Object bitrate parser and packet-overhead video bitrate estimator.
 * Shared by WM ASF Reader (src/dshow_classes.cpp) and WM Sync/Async Reader (src/wmvcore.cpp).
 */
#ifndef TT_UTIL_ASF_BITRATE_H
#define TT_UTIL_ASF_BITRATE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "endian.h"

static constexpr uint32_t TT_ASF_PKT_HDR_BYTES = 12u;

struct tt_asf_audio_rate {
    uint16_t stream_num;
    uint32_t avg_bytes_per_sec;
    uint16_t block_align;
};

struct tt_asf_header_rates {
    bool valid;
    int64_t duration_100ns;
    uint32_t min_pkt_size;
    uint32_t max_pkt_size;
    uint32_t file_max_bitrate;
    uint32_t bitrates[128];
};

/*
 * When Stream Bitrate Properties is absent (e.g. FFmpeg-muxed ASF), derive missing video stream
 * bitrates from File Properties MaxBitrate minus audio/known stream wire rates and 12B packet headers.
 */
static inline void tt_asf_estimate_video_bitrates(uint32_t file_max_bitrate,
                                                  uint32_t pkt_size,
                                                  const tt_asf_audio_rate *aud,
                                                  size_t n_aud,
                                                  const uint16_t *vid_snums,
                                                  size_t n_vid,
                                                  uint32_t bitrates[128])
{
    if (!file_max_bitrate || !n_vid || !vid_snums || !bitrates) return;

    uint64_t known_wire_Bps = 0;
    size_t missing = 0;
    size_t na = aud ? n_aud : 0;
    bool seen_aud[128] = {};
    bool seen_vid[128] = {};
    for (size_t i = 0; i < na; ++i) {
        uint16_t sn = aud[i].stream_num & 0x7Fu;
        if (seen_aud[sn]) continue;
        seen_aud[sn] = true;
        uint64_t avg_Bps = aud[i].avg_bytes_per_sec ? aud[i].avg_bytes_per_sec : (bitrates[sn] / 8u);
        if (!avg_Bps) continue;
        if (pkt_size > TT_ASF_PKT_HDR_BYTES && aud[i].block_align > 0) {
            uint64_t blocks_per_pkt = (pkt_size - TT_ASF_PKT_HDR_BYTES) / aud[i].block_align;
            if (blocks_per_pkt > 0)
                known_wire_Bps += (avg_Bps * pkt_size) / (blocks_per_pkt * aud[i].block_align);
            else
                known_wire_Bps += avg_Bps;
        } else {
            known_wire_Bps += avg_Bps;
        }
    }
    for (size_t i = 0; i < n_vid; ++i) {
        uint16_t sn = vid_snums[i] & 0x7Fu;
        if (seen_vid[sn]) continue;
        seen_vid[sn] = true;
        if (bitrates[sn]) {
            uint64_t v_Bps = bitrates[sn] / 8u;
            known_wire_Bps += (pkt_size > TT_ASF_PKT_HDR_BYTES)
                ? (v_Bps * pkt_size) / (pkt_size - TT_ASF_PKT_HDR_BYTES)
                : v_Bps;
        } else {
            missing++;
        }
    }
    uint64_t total_wire_Bps = file_max_bitrate / 8u;
    if (missing && total_wire_Bps > known_wire_Bps) {
        uint64_t rem_wire_Bps = (total_wire_Bps - known_wire_Bps) / missing;
        uint64_t net_Bps = (pkt_size > TT_ASF_PKT_HDR_BYTES)
            ? (rem_wire_Bps * (pkt_size - TT_ASF_PKT_HDR_BYTES)) / pkt_size
            : rem_wire_Bps;
        uint32_t est = (net_Bps <= UINT32_MAX / 8u) ? (uint32_t)(net_Bps * 8u) : UINT32_MAX;
        for (size_t i = 0; i < n_vid; ++i) {
            uint16_t sn = vid_snums[i] & 0x7Fu;
            if (!bitrates[sn]) bitrates[sn] = est;
        }
    }
}

static inline bool tt_asf_parse_header_rates(const uint8_t *buf, size_t len, tt_asf_header_rates *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!buf || len < 30) return false;

    static const uint8_t kAsfHeader[16]     = { 0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c };
    static const uint8_t kAsfFileProps[16]  = { 0xa1, 0xdc, 0xab, 0x8c, 0x47, 0xa9, 0xcf, 0x11, 0x8e, 0xe4, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 };
    static const uint8_t kAsfStreamProp[16] = { 0x91, 0x07, 0xdc, 0xb7, 0xb7, 0xa9, 0xcf, 0x11, 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 };
    static const uint8_t kAsfBitrateProp[16]= { 0xce, 0x75, 0xf8, 0x7b, 0x8d, 0x46, 0xd1, 0x11, 0x8d, 0x82, 0x00, 0x60, 0x97, 0xc9, 0xa2, 0xb2 };
    static const uint8_t kAsfHdrExt[16]     = { 0xb5, 0x03, 0xbf, 0x5f, 0x2e, 0xa9, 0xcf, 0x11, 0x8e, 0xe3, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 };
    static const uint8_t kAsfExtStream[16]  = { 0xcb, 0xa5, 0xe6, 0x14, 0x72, 0xc6, 0x32, 0x43, 0x83, 0x99, 0xa9, 0x69, 0x52, 0x06, 0x5b, 0x5a };
    static const uint8_t kAsfAudioMedia[16] = { 0x40, 0x9e, 0x69, 0xf8, 0x4d, 0x5b, 0xcf, 0x11, 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b };
    static const uint8_t kAsfVideoMedia[16] = { 0xc0, 0xef, 0x19, 0xbc, 0x4d, 0x5b, 0xcf, 0x11, 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b };

    if (memcmp(buf, kAsfHeader, 16) != 0) return false;
    uint64_t hdr_sz = tt_rd64_le(buf + 16);
    if (hdr_sz < 30) return false;
    size_t hdr_end = (hdr_sz < len) ? (size_t)hdr_sz : len;
    out->valid = true;

    tt_asf_audio_rate aud_info[128];
    uint16_t vid_snums[128];
    bool seen_aud[128] = {};
    bool seen_vid[128] = {};
    size_t n_aud = 0, n_vid = 0;

    for (size_t pos = 30; pos + 24 <= hdr_end; ) {
        const uint8_t *g = buf + pos;
        uint64_t osz = tt_rd64_le(buf + pos + 16);
        if (osz < 24 || osz > hdr_end - pos) break;
        size_t oend = pos + (size_t)osz;
        if (memcmp(g, kAsfFileProps, 16) == 0 && osz >= 104) {
            uint64_t play_dur = tt_rd64_le(buf + pos + 64);
            uint64_t preroll_ms = tt_rd64_le(buf + pos + 80);
            uint64_t pre_100ns = (preroll_ms <= UINT64_MAX / 10000u) ? (preroll_ms * 10000u) : UINT64_MAX;
            if (play_dur > pre_100ns && play_dur - pre_100ns <= (uint64_t)INT64_MAX)
                out->duration_100ns = (int64_t)(play_dur - pre_100ns);
            out->min_pkt_size = tt_rd32_le(buf + pos + 92);
            out->max_pkt_size = tt_rd32_le(buf + pos + 96);
            out->file_max_bitrate = tt_rd32_le(buf + pos + 100);
        } else if (memcmp(g, kAsfBitrateProp, 16) == 0 && osz >= 26) {
            uint16_t cnt = tt_rd16_le(buf + pos + 24);
            size_t rec = pos + 26;
            for (uint16_t k = 0; k < cnt && rec + 6 <= oend; ++k, rec += 6) {
                uint16_t fl = tt_rd16_le(buf + rec);
                uint32_t br = tt_rd32_le(buf + rec + 2);
                if (br) out->bitrates[fl & 0x7Fu] = br;
            }
        } else if (memcmp(g, kAsfHdrExt, 16) == 0 && osz >= 46) {
            uint32_t ext_sz = tt_rd32_le(buf + pos + 42);
            size_t ext_end = pos + 46 + (ext_sz <= (size_t)osz - 46 ? (size_t)ext_sz : (size_t)osz - 46);
            for (size_t ep = pos + 46; ep + 24 <= ext_end; ) {
                const uint8_t *eg = buf + ep;
                uint64_t eosz = tt_rd64_le(buf + ep + 16);
                if (eosz < 24 || eosz > ext_end - ep) break;
                if (memcmp(eg, kAsfExtStream, 16) == 0 && eosz >= 88) {
                    uint32_t br = tt_rd32_le(buf + ep + 40);
                    uint16_t snum = tt_rd16_le(buf + ep + 72);
                    if (br && !out->bitrates[snum & 0x7Fu]) out->bitrates[snum & 0x7Fu] = br;
                }
                ep += (size_t)eosz;
            }
        } else if (memcmp(g, kAsfStreamProp, 16) == 0 && osz >= 78) {
            const uint8_t *stype = buf + pos + 24;
            uint32_t tlen = tt_rd32_le(buf + pos + 64);
            uint16_t flags = tt_rd16_le(buf + pos + 72);
            size_t tdata = pos + 78;
            if (tlen <= oend - tdata) {
                uint16_t sn = (uint16_t)(flags & 0x7Fu);
                if (memcmp(stype, kAsfAudioMedia, 16) == 0 && tlen >= 16 && tlen <= 4096) {
                    if (!seen_aud[sn] && n_aud < 128) {
                        seen_aud[sn] = true;
                        aud_info[n_aud].stream_num = sn;
                        aud_info[n_aud].avg_bytes_per_sec = tt_rd32_le(buf + tdata + 8);
                        aud_info[n_aud].block_align = tt_rd16_le(buf + tdata + 12);
                        n_aud++;
                    }
                } else if (memcmp(stype, kAsfVideoMedia, 16) == 0 && tlen >= 51 && tlen <= 4096) {
                    if (!seen_vid[sn] && n_vid < 128) {
                        seen_vid[sn] = true;
                        vid_snums[n_vid++] = sn;
                    }
                }
            }
        }
        pos = oend;
    }

    uint32_t pkt_sz = out->max_pkt_size ? out->max_pkt_size : out->min_pkt_size;
    tt_asf_estimate_video_bitrates(out->file_max_bitrate, pkt_sz, aud_info, n_aud, vid_snums, n_vid, out->bitrates);
    return true;
}

#endif
