/*
 * The colours of a video with 8 bits per pixel for FFmpeg's decoders. Cinepak takes them only with a packet, Microsoft Video 1 and
 * others also from extradata, but only if all 256 are there: without them every picture is black.
 */
#pragma once
#include <cstdint>
#include <cstring>
extern "C" {
#include <libavcodec/avcodec.h>
}

/* `n` RGBQUADs (what stands behind a BITMAPINFOHEADER) go with `pkt`; the colours after them are black. The decoder keeps them for the
 * packets that follow. `av`: any table with av_packet_new_side_data. False: out of memory */
template <class Av> static inline bool tt_av_packet_palette(const Av &av, AVPacket *pkt, const void *colors, size_t n)
{
    uint8_t *d = av.av_packet_new_side_data(pkt, AV_PKT_DATA_PALETTE, AVPALETTE_SIZE);
    if (!d) return false;
    for (size_t i = 0; i < AVPALETTE_COUNT; i++) {
        uint32_t c = 0;
        if (i < n) memcpy(&c, (const uint8_t *)colors + i * 4, 4);
        c |= 0xFF000000u;   /* RGBQUAD has no alpha */
        memcpy(d + i * 4, &c, 4);
    }
    return true;
}
