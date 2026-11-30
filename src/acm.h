/*
 * The audio codecs Windows ships as ACM drivers (src/msacm.cpp): CCITT G.711 A-law/u-law (msg711),
 * IMA ADPCM (imaadp32), Microsoft ADPCM (msadp32) and the PCM converter of msacm32. winmm's wave
 * mapper uses the decoders directly to play these formats.
 */
#pragma once
#include "titania.h"

namespace tt_acm {

enum : WORD { TAG_PCM = 1, TAG_MSADPCM = 2, TAG_ALAW = 6, TAG_MULAW = 7, TAG_IMA = 0x11 };

/* a parsed, validated WAVEFORMATEX (with the ADPCM extras) */
struct Format {
    WORD tag = 0, channels = 0, bits = 0, align = 0;
    DWORD rate = 0, avg = 0;
    WORD spb = 1;            /* frames per block (PCM, G.711: 1) */
    WORD ncoef = 0;          /* MS ADPCM coefficient pairs */
    int16_t coef[2 * 32] = {};
};

/* false: not a format these codecs know, or inconsistent (block sizes, frames per block, ...) */
bool parse(const void *wfx, Format *f);
/* the size of the WAVEFORMATEX the format needs (18 + cbSize; PCM: 16) */
DWORD format_size(WORD tag, WORD ncoef = 7);
/* compressed formats the mapper can decode to 16-bit PCM */
inline bool decodable(const Format &f) { return f.tag == TAG_ALAW || f.tag == TAG_MULAW || f.tag == TAG_IMA || f.tag == TAG_MSADPCM; }
/* decodes up to one block (G.711: any number of bytes) into interleaved 16-bit samples; returns frames */
DWORD decode(const Format &f, const BYTE *src, DWORD bytes, int16_t *out);
/* G.711 sample coding */
int16_t alaw_to_linear(BYTE a);
int16_t ulaw_to_linear(BYTE u);
BYTE linear_to_alaw(int16_t s);
BYTE linear_to_ulaw(int16_t s);
/* the smallest piece decode() needs: a block (ADPCM: at least its header), G.711: one frame */
inline DWORD min_unit(const Format &f) { return f.tag == TAG_IMA ? 4u * f.channels : f.tag == TAG_MSADPCM ? 7u * f.channels : f.align; }

}   // namespace tt_acm
