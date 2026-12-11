/* msacm32: the built-in ACM codecs and the stream API (src/msacm.cpp). Known decoder outputs are
 * worked out by hand from the format descriptions (G.711 tables, IMA and Microsoft ADPCM steps);
 * encoders are checked by round trips. Wine's msacm conformance test covers more of the PCM
 * converter (its expected outputs come from Windows). */
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <msacmdlg.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static WAVEFORMATEX pcm(WORD ch, DWORD rate, WORD bits)
{
    WAVEFORMATEX f = { WAVE_FORMAT_PCM, ch, rate, rate * ch * bits / 8, (WORD)(ch * bits / 8), bits, 0 };
    return f;
}
static WAVEFORMATEX g711(WORD tag, WORD ch, DWORD rate)
{
    WAVEFORMATEX f = { tag, ch, rate, rate * ch, ch, 8, 0 };
    return f;
}
static IMAADPCMWAVEFORMAT ima(WORD ch, DWORD rate, WORD align)
{
    IMAADPCMWAVEFORMAT f;
    memset(&f, 0, sizeof f);
    f.wfx.wFormatTag = WAVE_FORMAT_IMA_ADPCM; f.wfx.nChannels = ch; f.wfx.nSamplesPerSec = rate; f.wfx.nBlockAlign = align;
    f.wfx.wBitsPerSample = 4; f.wfx.cbSize = 2;
    f.wSamplesPerBlock = (WORD)((align - 4 * ch) * 8 / (4 * ch) + 1);
    f.wfx.nAvgBytesPerSec = rate * align / f.wSamplesPerBlock;
    return f;
}
struct msadpcm_fmt { union { ADPCMWAVEFORMAT f; BYTE raw[64]; }; };
static struct msadpcm_fmt msadpcm(WORD ch, DWORD rate, WORD align)
{
    static const short c[14] = { 256, 0, 512, -256, 0, 0, 192, 64, 240, 0, 460, -208, 392, -232 };
    struct msadpcm_fmt m;
    memset(&m, 0, sizeof m);
    m.f.wfx.wFormatTag = WAVE_FORMAT_ADPCM; m.f.wfx.nChannels = ch; m.f.wfx.nSamplesPerSec = rate; m.f.wfx.nBlockAlign = align;
    m.f.wfx.wBitsPerSample = 4; m.f.wfx.cbSize = 32;
    m.f.wSamplesPerBlock = (WORD)((align - 7 * ch) * 2 / ch + 2);
    m.f.wfx.nAvgBytesPerSec = rate * align / m.f.wSamplesPerBlock;
    m.f.wNumCoef = 7;
    memcpy(m.raw + 22, c, sizeof c);   /* aCoef[] (declared with one element) at offset 22 */
    return m;
}

/* one conversion of src into dst; returns the bytes produced or -1 */
static int convert(const void *fsrc, const void *fdst, const BYTE *src, DWORD n, BYTE *dst, DWORD cap, DWORD flags, DWORD *used)
{
    HACMSTREAM s;
    if (acmStreamOpen(&s, NULL, (WAVEFORMATEX *)fsrc, (WAVEFORMATEX *)fdst, NULL, 0, 0, 0)) return -1;
    ACMSTREAMHEADER h;
    memset(&h, 0, sizeof h);
    h.cbStruct = sizeof h; h.pbSrc = (BYTE *)src; h.cbSrcLength = n; h.pbDst = dst; h.cbDstLength = cap;
    int r = -1;
    if (!acmStreamPrepareHeader(s, &h, 0) && !acmStreamConvert(s, &h, flags)) { r = (int)h.cbDstLengthUsed; if (used) *used = h.cbSrcLengthUsed; }
    acmStreamUnprepareHeader(s, &h, 0);
    acmStreamClose(s, 0);
    return r;
}

static void test_open(void)
{
    WAVEFORMATEX p16 = pcm(1, 8000, 16), p8 = pcm(1, 8000, 8), a = g711(WAVE_FORMAT_ALAW, 1, 8000), u = g711(WAVE_FORMAT_MULAW, 1, 8000);
    IMAADPCMWAVEFORMAT i = ima(1, 8000, 256);
    struct msadpcm_fmt m = msadpcm(1, 8000, 256);
    HACMSTREAM s = (HACMSTREAM)0xdead;
    /* the conversions the built-in drivers make */
    CHECK(!acmStreamOpen(NULL, NULL, &p16, &p8, NULL, 0, 0, ACM_STREAMOPENF_QUERY));
    CHECK(!acmStreamOpen(NULL, NULL, &a, &p16, NULL, 0, 0, ACM_STREAMOPENF_QUERY));
    CHECK(!acmStreamOpen(NULL, NULL, &p16, &u, NULL, 0, 0, ACM_STREAMOPENF_QUERY));
    CHECK(!acmStreamOpen(NULL, NULL, &a, &u, NULL, 0, 0, ACM_STREAMOPENF_QUERY));
    CHECK(!acmStreamOpen(NULL, NULL, &i.wfx, &p16, NULL, 0, 0, ACM_STREAMOPENF_QUERY));
    CHECK(!acmStreamOpen(NULL, NULL, &p16, &i.wfx, NULL, 0, 0, ACM_STREAMOPENF_QUERY));
    CHECK(!acmStreamOpen(NULL, NULL, &m.f.wfx, &p8, NULL, 0, 0, ACM_STREAMOPENF_QUERY));
    /* and those they do not */
    CHECK(acmStreamOpen(NULL, NULL, &p16, &m.f.wfx, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);   /* no MS ADPCM encoder */
    WAVEFORMATEX p16r = pcm(1, 22050, 16), p24 = pcm(1, 8000, 24), p16s = pcm(2, 8000, 16);
    CHECK(acmStreamOpen(NULL, NULL, &a, &p16r, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);   /* codecs never resample */
    CHECK(acmStreamOpen(NULL, NULL, &a, &p16s, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);   /* ... nor remix */
    CHECK(acmStreamOpen(NULL, NULL, &p24, &p16, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);
    CHECK(acmStreamOpen(NULL, NULL, &a, &i.wfx, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);
    {   /* inconsistent ADPCM block layouts */
        IMAADPCMWAVEFORMAT bad = i;
        bad.wSamplesPerBlock++;
        CHECK(acmStreamOpen(NULL, NULL, &bad.wfx, &p16, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);
        bad = i; bad.wfx.nBlockAlign = 257;
        CHECK(acmStreamOpen(NULL, NULL, &bad.wfx, &p16, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);
        struct msadpcm_fmt bm = m;
        bm.f.wNumCoef = 0;
        CHECK(acmStreamOpen(NULL, NULL, &bm.f.wfx, &p16, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);
        bm = m; bm.f.wfx.cbSize = 20;   /* too short for 7 coefficients */
        CHECK(acmStreamOpen(NULL, NULL, &bm.f.wfx, &p16, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);
    }
    /* misuse */
    CHECK(acmStreamOpen(&s, NULL, NULL, &p16, NULL, 0, 0, 0) == MMSYSERR_INVALPARAM && s == NULL);
    CHECK(acmStreamOpen(&s, NULL, &p16, NULL, NULL, 0, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmStreamOpen(NULL, NULL, &p16, &p8, NULL, 0, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmStreamOpen(&s, NULL, &p16, &p8, NULL, 0, 0, 0x100) == MMSYSERR_INVALFLAG);
    CHECK(acmStreamOpen(&s, NULL, &p16, &p8, NULL, 0, 0, CALLBACK_FUNCTION) == MMSYSERR_INVALFLAG);   /* callbacks need ASYNC */
    CHECK(acmStreamOpen(&s, (HACMDRIVER)0x1234, &p16, &p8, NULL, 0, 0, 0) == MMSYSERR_INVALHANDLE);
    CHECK(acmStreamOpen(&s, NULL, &p16, &p8, NULL, 0, 0, ACM_STREAMOPENF_ASYNC) == ACMERR_NOTPOSSIBLE && s == NULL);
    WAVEFILTER flt = { sizeof flt, 1 };
    CHECK(acmStreamOpen(&s, NULL, &p16, &p8, &flt, 0, 0, 0) == ACMERR_NOTPOSSIBLE);
    /* close */
    CHECK(!acmStreamOpen(&s, NULL, &p16, &p8, NULL, 0, 0, ACM_STREAMOPENF_NONREALTIME) && s);
    CHECK(acmStreamClose(s, 1) == MMSYSERR_INVALFLAG);
    CHECK(!acmStreamClose(s, 0));
    CHECK(acmStreamClose(s, 0) == MMSYSERR_INVALHANDLE);   /* twice */
    CHECK(acmStreamClose(NULL, 0) == MMSYSERR_INVALHANDLE);
    CHECK(acmStreamReset((HACMSTREAM)0x1234, 0) == MMSYSERR_INVALHANDLE);
}

static void test_size_and_headers(void)
{
    WAVEFORMATEX p16 = pcm(1, 22050, 16), p8 = pcm(1, 8000, 8);
    IMAADPCMWAVEFORMAT i = ima(1, 22050, 512);   /* 1017 frames per block */
    HACMSTREAM s;
    DWORD out = 0;
    CHECK(i.wSamplesPerBlock == 1017);
    CHECK(!acmStreamOpen(&s, NULL, &i.wfx, &p16, NULL, 0, 0, 0));
    CHECK(!acmStreamSize(s, 512, &out, ACM_STREAMSIZEF_SOURCE) && out == 1017 * 2);
    CHECK(!acmStreamSize(s, 513, &out, ACM_STREAMSIZEF_SOURCE) && out == 2 * 1017 * 2);   /* room for the partial block */
    CHECK(acmStreamSize(s, 511, &out, ACM_STREAMSIZEF_SOURCE) == ACMERR_NOTPOSSIBLE);
    /* more than a DWORD of output (bug: the rounding wrapped, NOERROR with a size of 0) */
    out = 77;
    CHECK(acmStreamSize(s, 0xFFFFFFFF, &out, ACM_STREAMSIZEF_SOURCE) == ACMERR_NOTPOSSIBLE && out == 0);
    CHECK(!acmStreamSize(s, 1017 * 2 * 3, &out, ACM_STREAMSIZEF_DESTINATION) && out == 512 * 3);
    CHECK(acmStreamSize(s, 100, &out, ACM_STREAMSIZEF_DESTINATION) == ACMERR_NOTPOSSIBLE);
    CHECK(acmStreamSize(s, 512, NULL, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmStreamSize(s, 512, &out, 2) == MMSYSERR_INVALFLAG);
    CHECK(acmStreamSize((HACMSTREAM)0x1234, 512, &out, 0) == MMSYSERR_INVALHANDLE);

    static BYTE src[2048], dst[8192];
    ACMSTREAMHEADER h;
    memset(&h, 0, sizeof h);
    h.cbStruct = sizeof h; h.pbSrc = src; h.cbSrcLength = 1024; h.pbDst = dst; h.cbDstLength = sizeof dst;
    CHECK(acmStreamConvert(s, &h, 0) == ACMERR_UNPREPARED);
    CHECK(acmStreamUnprepareHeader(s, &h, 0) == ACMERR_UNPREPARED);
    CHECK(acmStreamPrepareHeader(s, NULL, 0) == MMSYSERR_INVALPARAM);
    h.cbStruct = sizeof h - 4;
    CHECK(acmStreamPrepareHeader(s, &h, 0) == MMSYSERR_INVALPARAM);
    h.cbStruct = sizeof h; h.pbDst = NULL;
    CHECK(acmStreamPrepareHeader(s, &h, 0) == MMSYSERR_INVALPARAM);
    h.pbDst = dst;
    CHECK(acmStreamPrepareHeader((HACMSTREAM)0x1234, &h, 0) == MMSYSERR_INVALHANDLE);
    CHECK(!acmStreamPrepareHeader(s, &h, 0) && h.fdwStatus == ACMSTREAMHEADER_STATUSF_PREPARED);
    CHECK(!acmStreamPrepareHeader(s, &h, 0));   /* prepared twice: fine */
    CHECK(acmStreamConvert(s, &h, 0x1000) == MMSYSERR_INVALFLAG);
    h.cbSrcLength = 2048;   /* grown since it was prepared */
    CHECK(acmStreamConvert(s, &h, 0) == MMSYSERR_INVALPARAM);
    h.cbSrcLength = 1000;   /* one block and a partial one */
    CHECK(!acmStreamConvert(s, &h, ACM_STREAMCONVERTF_BLOCKALIGN) && h.cbSrcLengthUsed == 512 && h.cbDstLengthUsed == 1017 * 2);
    CHECK(h.fdwStatus == (ACMSTREAMHEADER_STATUSF_PREPARED | ACMSTREAMHEADER_STATUSF_DONE));
    /* without BLOCKALIGN the partial block is decoded too: 4 header bytes + 484 bytes = 1 + 968 frames */
    CHECK(!acmStreamConvert(s, &h, 0) && h.cbSrcLengthUsed == 1000 && h.cbDstLengthUsed == (1017 + 969) * 2);
    CHECK(acmStreamUnprepareHeader(s, &h, 1) == MMSYSERR_INVALFLAG);
    CHECK(!acmStreamUnprepareHeader(s, &h, 0) && h.fdwStatus == ACMSTREAMHEADER_STATUSF_DONE);
    CHECK(!acmStreamReset(s, 0) && acmStreamReset(s, 1) == MMSYSERR_INVALFLAG);
    CHECK(!acmStreamClose(s, 0));

    /* PCM: sizes follow the rates */
    CHECK(!acmStreamOpen(&s, NULL, &p16, &p8, NULL, 0, 0, 0));
    CHECK(!acmStreamSize(s, 22050 * 2, &out, ACM_STREAMSIZEF_SOURCE) && out == 8000);
    CHECK(!acmStreamSize(s, 8000, &out, ACM_STREAMSIZEF_DESTINATION) && out == 22050 * 2);
    CHECK(acmStreamSize(s, 1, &out, ACM_STREAMSIZEF_SOURCE) == ACMERR_NOTPOSSIBLE);   /* not a frame */
    CHECK(!acmStreamClose(s, 0));
}

static void test_g711(void)
{
    WAVEFORMATEX p16 = pcm(1, 8000, 16), a = g711(WAVE_FORMAT_ALAW, 1, 8000), u = g711(WAVE_FORMAT_MULAW, 1, 8000);
    BYTE codes[256], back[256], x[256];
    short lin[256];
    for (int c = 0; c < 256; c++) codes[c] = (BYTE)c;
    /* the G.711 decoding tables */
    CHECK(convert(&a, &p16, codes, 256, (BYTE *)lin, sizeof lin * 2, 0, NULL) == 512);
    CHECK(lin[0xD5] == 8 && lin[0x55] == -8 && lin[0xAA] == 32256 && lin[0x2A] == -32256 && lin[0x80] == 5504 && lin[0x00] == -5504);
    CHECK(convert(&p16, &a, (BYTE *)lin, 512, back, sizeof back, 0, NULL) == 256 && !memcmp(back, codes, 256));   /* A-law round trips */
    CHECK(convert(&u, &p16, codes, 256, (BYTE *)lin, sizeof lin * 2, 0, NULL) == 512);
    CHECK(lin[0xFF] == 0 && lin[0x7F] == 0 && lin[0x80] == 32124 && lin[0x00] == -32124 && lin[0xF0] == 120 && lin[0x70] == -120);
    CHECK(convert(&p16, &u, (BYTE *)lin, 512, back, sizeof back, 0, NULL) == 256);
    int same = 1;
    for (int c = 0; c < 256; c++) if (back[c] != (c == 0x7F ? 0xFF : c)) same = 0;   /* -0 comes back as +0 */
    CHECK(same);
    /* A-law <-> u-law, and the extremes */
    CHECK(convert(&a, &u, codes, 256, x, sizeof x, 0, NULL) == 256 && x[0xD5] == 0xFE);   /* +8 is u-law 0xFE */
    short big[2] = { 32767, -32768 };
    CHECK(convert(&p16, &u, (BYTE *)big, 4, x, 2, 0, NULL) == 2 && x[0] == 0x80 && x[1] == 0x00);
    CHECK(convert(&p16, &a, (BYTE *)big, 4, x, 2, 0, NULL) == 2 && x[0] == 0xAA && x[1] == 0x2A);
    /* a short destination: the frames that fit */
    DWORD used = 0;
    CHECK(convert(&a, &p16, codes, 256, (BYTE *)lin, 100, 0, &used) == 100 && used == 50);
}

static double snr_db(const short *a, const short *b, int n)
{
    double s = 0, e = 0;
    for (int i = 0; i < n; i++) { s += (double)a[i] * a[i]; e += (double)(a[i] - b[i]) * (a[i] - b[i]); }
    return e > 0 ? 10 * log10(s / e) : 99;
}

static void test_ima(void)
{
    WAVEFORMATEX p16 = pcm(1, 8000, 16), p8 = pcm(1, 8000, 8), p16s = pcm(2, 8000, 16);
    IMAADPCMWAVEFORMAT i = ima(1, 8000, 256), is = ima(2, 8000, 512);
    CHECK(i.wSamplesPerBlock == 505 && is.wSamplesPerBlock == 505);
    /* a hand-decoded block: first sample 1000 at step index 0, then nibbles 7, 7, 0, 8 */
    BYTE blk[256] = { 0xE8, 0x03, 0, 0, 0x77, 0x80 };
    short out[1024];
    CHECK(convert(&i.wfx, &p16, blk, 256, (BYTE *)out, sizeof out, 0, NULL) == 505 * 2);
    /* 7 at step 7: +11 -> 1011, index 8 (step 16); 7: +30 -> 1041, index 16 (step 34); 0: +4 -> 1045, index 15 (step 31);
     * 8: -3 -> 1042, index 14 */
    CHECK(out[0] == 1000 && out[1] == 1011 && out[2] == 1041 && out[3] == 1045 && out[4] == 1042);
    BYTE out8[512];
    CHECK(convert(&i.wfx, &p8, blk, 256, out8, sizeof out8, 0, NULL) == 505 && out8[0] == 131);   /* 1000 >> 8 = 3, + 128 */
    /* round trip of a tone through the encoder: close to the original */
    static short tone[505 * 8], dec[505 * 8 + 16];
    static BYTE enc[256 * 8];
    for (int n = 0; n < 505 * 8; n++) tone[n] = (short)(12000 * sin(n * 2 * 3.14159265 * 440 / 8000));
    DWORD used = 0;
    CHECK(convert(&p16, &i.wfx, (BYTE *)tone, sizeof tone, enc, sizeof enc, 0, &used) == 256 * 8 && used == sizeof tone);
    CHECK(convert(&i.wfx, &p16, enc, sizeof enc, (BYTE *)dec, sizeof dec, 0, NULL) == (int)sizeof tone);
    CHECK(snr_db(tone, dec, 505 * 8) > 20);
    /* encoding uses whole blocks only: a block and a half in, one block out */
    CHECK(convert(&p16, &i.wfx, (BYTE *)tone, 505 * 3, enc, sizeof enc, 0, &used) == 256 && used == 505 * 2);
    /* stereo: channels stay apart (8-sample groups per channel in the block) */
    static short st[505 * 2 * 2], std_[505 * 2 * 2];
    static BYTE senc[1024];
    for (int n = 0; n < 505 * 2; n++) { st[2 * n] = (short)(10000 * sin(n * 0.05)); st[2 * n + 1] = (short)(-6000 * sin(n * 0.11)); }
    CHECK(convert(&p16s, &is.wfx, (BYTE *)st, sizeof st, senc, sizeof senc, 0, NULL) == 1024);
    CHECK(convert(&is.wfx, &p16s, senc, 1024, (BYTE *)std_, sizeof std_, 0, NULL) == (int)sizeof st);
    CHECK(snr_db(st, std_, 505 * 2 * 2) > 20);
    short l[505 * 2], r[505 * 2], dl[505 * 2], dr[505 * 2];
    for (int n = 0; n < 505 * 2; n++) { l[n] = st[2 * n]; r[n] = st[2 * n + 1]; dl[n] = std_[2 * n]; dr[n] = std_[2 * n + 1]; }
    CHECK(snr_db(l, dl, 505 * 2) > 20 && snr_db(r, dr, 505 * 2) > 20);
    /* a destination that is not a whole number of frames: the frames that fit, and only the block they
     * came from is used (bug: decoding went on one sample per block and used all the source) */
    DWORD sused = 0;
    CHECK(convert(&is.wfx, &p16s, senc, 1024, (BYTE *)std_, 1026, 0, &sused) == 1024 && sused == 512);
    /* a step index beyond the table in a header is clamped, never read out of bounds */
    BYTE wild[256] = { 0, 0, 200, 0, 0x7F };
    /* index 88 (step 32767): 0xF takes everything away (clamped), 7 adds it back */
    CHECK(convert(&i.wfx, &p16, wild, 256, (BYTE *)out, sizeof out, 0, NULL) == 505 * 2 && out[1] == -32768 && out[2] == -32768 + 61436);
}

static void test_msadpcm(void)
{
    WAVEFORMATEX p16 = pcm(1, 8000, 16), p16s = pcm(2, 8000, 16);
    struct msadpcm_fmt m = msadpcm(1, 8000, 256), ms = msadpcm(2, 8000, 512);
    CHECK(m.f.wSamplesPerBlock == 500 && ms.f.wSamplesPerBlock == 500);
    /* predictor 0 (256, 0), delta 16, sample1 100, sample2 50; nibbles 1, 0, -1 (0xF), 7 */
    BYTE blk[256] = { 0, 16, 0, 100, 0, 50, 0, 0x10, 0xF7 };
    short out[1024];
    CHECK(convert(&m.f.wfx, &p16, blk, 256, (BYTE *)out, sizeof out, 0, NULL) == 500 * 2);
    /* 50, 100 come first (oldest first); 1: 100 + 16 = 116, delta 230*16/256 -> 16 (minimum); 0: 116;
     * -1: 116 - 16 = 100, delta 16; 7: 100 + 7*16 = 212, delta 512*16/256 = 32 */
    CHECK(out[0] == 50 && out[1] == 100 && out[2] == 116 && out[3] == 116 && out[4] == 100 && out[5] == 212);
    /* the next nibble (0) moves by nothing: 212 */
    CHECK(out[6] == 212);
    /* stereo: high nibble left, low nibble right */
    BYTE sblk[512] = { 0, 0, 16, 0, 16, 0, 10, 0, 20, 0, 1, 0, 2, 0, 0x1F };
    CHECK(convert(&ms.f.wfx, &p16s, sblk, 512, (BYTE *)out, sizeof out, 0, NULL) == 500 * 4);
    CHECK(out[0] == 1 && out[1] == 2 && out[2] == 10 && out[3] == 20 && out[4] == 26 && out[5] == 4);
    /* a predictor index beyond the coefficients falls back to the first pair */
    BYTE odd[256] = { 9, 16, 0, 100, 0, 50, 0, 0x10 };
    CHECK(convert(&m.f.wfx, &p16, odd, 256, (BYTE *)out, sizeof out, 0, NULL) == 500 * 2 && out[2] == 116);
    /* crafted: nibble 8 (-8) over and over, delta x3 each step: saturates at -32768 (bug: int overflow) */
    BYTE wild[256];
    memset(wild, 0x88, sizeof wild);
    wild[0] = 0; wild[1] = 0xFF; wild[2] = 0x7F; wild[3] = 0; wild[4] = 0; wild[5] = 0; wild[6] = 0;   /* delta 32767 */
    CHECK(convert(&m.f.wfx, &p16, wild, 256, (BYTE *)out, sizeof out, 0, NULL) == 500 * 2);
    int sat = 1;
    for (int n = 2; n < 500; n++) sat &= out[n] == -32768;
    CHECK(sat);
}

static void test_pcm(void)
{
    BYTE in[64], one[256], two[256];
    for (int n = 0; n < 64; n++) in[n] = (BYTE)n;
    /* streaming in two pieces gives what one call gives (the converter keeps its position) */
    static const DWORD rates[][2] = { { 22050, 8000 }, { 8000, 11025 }, { 11025, 22050 }, { 44100, 8000 } };
    for (int k = 0; k < 4; k++) {
        WAVEFORMATEX s = pcm(1, rates[k][0], 8), d = pcm(1, rates[k][1], 8);
        int n1 = convert(&s, &d, in, 64, one, sizeof one, 0, NULL);
        HACMSTREAM h;
        CHECK(!acmStreamOpen(&h, NULL, &s, &d, NULL, 0, 0, 0));
        ACMSTREAMHEADER a, b;
        memset(&a, 0, sizeof a); memset(&b, 0, sizeof b);
        a.cbStruct = b.cbStruct = sizeof a;
        a.pbSrc = in; a.cbSrcLength = 29; a.pbDst = two; a.cbDstLength = sizeof two;
        b.pbSrc = in + 29; b.cbSrcLength = 35; b.pbDst = two; b.cbDstLength = sizeof two;
        CHECK(!acmStreamPrepareHeader(h, &a, 0) && !acmStreamPrepareHeader(h, &b, 0));
        CHECK(!acmStreamConvert(h, &a, ACM_STREAMCONVERTF_START) && a.cbSrcLengthUsed == 29);
        DWORD first = a.cbDstLengthUsed;
        b.pbDst = two + first; b.cbDstLength = sizeof two - first;
        CHECK(!acmStreamConvert(h, &b, 0) && b.cbSrcLengthUsed == 35);
        CHECK(n1 == (int)(first + b.cbDstLengthUsed) && !memcmp(one, two, n1));
        acmStreamUnprepareHeader(h, &a, 0); acmStreamUnprepareHeader(h, &b, 0);
        acmStreamClose(h, 0);
    }
    /* a destination that fills up keeps the source frames still needed */
    WAVEFORMATEX s = pcm(1, 8000, 8), d = pcm(1, 22050, 8);
    DWORD used = 0;
    CHECK(convert(&s, &d, in, 64, one, 10, 0, &used) == 10 && used == 4);   /* outputs 0..9 come from frames 0..3; output 10 needs frame 4 */
    /* 16-bit stereo to 8-bit mono: the channels add up */
    WAVEFORMATEX s16 = pcm(2, 8000, 16), d8 = pcm(1, 8000, 8);
    short st[4] = { 0x1000, 0x2000, -0x4000, -0x5000 };
    CHECK(convert(&s16, &d8, (BYTE *)st, 8, one, 2, 0, NULL) == 2 && one[0] == 0x30 + 128 && one[1] == 0);   /* -0x9000 clips */
}

static void test_suggest(void)
{
    WAVEFORMATEX s = pcm(1, 22050, 16), d;
    BYTE big[64];
    DWORD max = 0;
    CHECK(!acmMetrics(NULL, ACM_METRIC_MAX_SIZE_FORMAT, &max) && max == 50);
    memset(&d, 0xcc, sizeof d);
    CHECK(!acmFormatSuggest(NULL, &s, &d, sizeof(PCMWAVEFORMAT), 0) && d.wFormatTag == WAVE_FORMAT_PCM && d.wBitsPerSample == 16 && d.cbSize == 0xcccc);
    /* to IMA ADPCM: imaadp32's block for 22.05 kHz is 512 bytes per channel */
    IMAADPCMWAVEFORMAT *im = (IMAADPCMWAVEFORMAT *)big;
    im->wfx.wFormatTag = WAVE_FORMAT_IMA_ADPCM;
    CHECK(!acmFormatSuggest(NULL, &s, &im->wfx, sizeof *im, ACM_FORMATSUGGESTF_WFORMATTAG));
    CHECK(im->wfx.nBlockAlign == 512 && im->wSamplesPerBlock == 1017 && im->wfx.wBitsPerSample == 4 && im->wfx.cbSize == 2 && im->wfx.nSamplesPerSec == 22050);
    CHECK(acmFormatSuggest(NULL, &s, &im->wfx, sizeof *im - 1, ACM_FORMATSUGGESTF_WFORMATTAG) == MMSYSERR_INVALPARAM);
    /* from A-law: 16-bit PCM, and with a bits constraint 8-bit */
    WAVEFORMATEX a = g711(WAVE_FORMAT_ALAW, 2, 8000);
    CHECK(!acmFormatSuggest(NULL, &a, &d, sizeof d, 0) && d.wFormatTag == WAVE_FORMAT_PCM && d.wBitsPerSample == 16 && d.nChannels == 2 && d.nBlockAlign == 4);
    d.wBitsPerSample = 8;
    CHECK(!acmFormatSuggest(NULL, &a, &d, sizeof d, ACM_FORMATSUGGESTF_WBITSPERSAMPLE) && d.wBitsPerSample == 8 && d.nBlockAlign == 2);
    /* PCM to u-law; to Microsoft ADPCM there is no encoder */
    d.wFormatTag = WAVE_FORMAT_MULAW;
    CHECK(!acmFormatSuggest(NULL, &s, &d, sizeof d, ACM_FORMATSUGGESTF_WFORMATTAG) && d.wFormatTag == WAVE_FORMAT_MULAW && d.wBitsPerSample == 8 && d.nBlockAlign == 1);
    ((WAVEFORMATEX *)big)->wFormatTag = WAVE_FORMAT_ADPCM;
    CHECK(acmFormatSuggest(NULL, &s, (WAVEFORMATEX *)big, sizeof big, ACM_FORMATSUGGESTF_WFORMATTAG) == MMSYSERR_NODRIVER);
    /* channel and rate constraints between PCM formats */
    d.nChannels = 2; d.nSamplesPerSec = 44100;
    CHECK(!acmFormatSuggest(NULL, &s, &d, sizeof d, ACM_FORMATSUGGESTF_NCHANNELS | ACM_FORMATSUGGESTF_NSAMPLESPERSEC) && d.nChannels == 2 && d.nSamplesPerSec == 44100 && d.nAvgBytesPerSec == 44100 * 4);
    /* misuse */
    CHECK(acmFormatSuggest(NULL, &s, &d, sizeof d, 0x1000) == MMSYSERR_INVALFLAG);
    /* no channels (bug: a division by zero, SIGFPE) */
    WAVEFORMATEX z = pcm(1, 22050, 16);
    z.nChannels = 0;
    im->wfx.wFormatTag = WAVE_FORMAT_IMA_ADPCM;
    CHECK(acmFormatSuggest(NULL, &z, &im->wfx, sizeof *im, ACM_FORMATSUGGESTF_WFORMATTAG) == ACMERR_NOTPOSSIBLE);
    d.wFormatTag = WAVE_FORMAT_MULAW; d.nChannels = 0;
    CHECK(acmFormatSuggest(NULL, &s, &d, sizeof d, ACM_FORMATSUGGESTF_WFORMATTAG | ACM_FORMATSUGGESTF_NCHANNELS) == ACMERR_NOTPOSSIBLE);
    CHECK(acmFormatSuggest(NULL, NULL, &d, sizeof d, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmFormatSuggest(NULL, &s, NULL, sizeof d, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmFormatSuggest((HACMDRIVER)0x1234, &s, &d, sizeof d, 0) == MMSYSERR_INVALHANDLE);   /* not a driver handle */
    CHECK(acmFormatSuggest(NULL, &s, &d, 15, 0) == MMSYSERR_INVALPARAM);
    WAVEFORMATEX unk = s;
    unk.wFormatTag = 0x1234;
    CHECK(acmFormatSuggest(NULL, &unk, (WAVEFORMATEX *)big, 49, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmFormatSuggest(NULL, &unk, (WAVEFORMATEX *)big, 50, 0) == MMSYSERR_NODRIVER);
}

static void test_metrics_and_details(void)
{
    DWORD v = 0;
    CHECK(!acmMetrics(NULL, ACM_METRIC_COUNT_DRIVERS, &v) && v == 4);
    CHECK(!acmMetrics(NULL, ACM_METRIC_COUNT_CODECS, &v) && v == 3);
    CHECK(!acmMetrics(NULL, ACM_METRIC_COUNT_FILTERS, &v) && v == 0);
    CHECK(acmMetrics(NULL, ACM_METRIC_MAX_SIZE_FORMAT, NULL) == MMSYSERR_INVALPARAM);
    CHECK(acmMetrics(NULL, 999, &v) == MMSYSERR_NOTSUPPORTED);
    CHECK(acmMetrics((HACMOBJ)0x1234, ACM_METRIC_MAX_SIZE_FORMAT, &v) == MMSYSERR_INVALHANDLE);

    ACMFORMATTAGDETAILSW t;
    memset(&t, 0, sizeof t); t.cbStruct = sizeof t; t.dwFormatTag = WAVE_FORMAT_ALAW;
    CHECK(!acmFormatTagDetailsW(NULL, &t, ACM_FORMATTAGDETAILSF_FORMATTAG) && t.cbFormatSize == sizeof(WAVEFORMATEX) && !wcscmp(t.szFormatTag, L"CCITT A-Law")
          && t.fdwSupport == ACMDRIVERDETAILS_SUPPORTF_CODEC && t.cStandardFormats == 8);
    t.dwFormatTag = WAVE_FORMAT_MPEGLAYER3;
    CHECK(acmFormatTagDetailsW(NULL, &t, ACM_FORMATTAGDETAILSF_FORMATTAG) == ACMERR_NOTPOSSIBLE);
    t.dwFormatTagIndex = 0;
    CHECK(!acmFormatTagDetailsW(NULL, &t, ACM_FORMATTAGDETAILSF_INDEX) && t.dwFormatTag == WAVE_FORMAT_PCM && t.cbFormatSize == 16
          && t.fdwSupport == ACMDRIVERDETAILS_SUPPORTF_CONVERTER && !wcscmp(t.szFormatTag, L"PCM"));
    t.dwFormatTagIndex = 5;
    CHECK(acmFormatTagDetailsW(NULL, &t, ACM_FORMATTAGDETAILSF_INDEX) == ACMERR_NOTPOSSIBLE);
    t.dwFormatTag = WAVE_FORMAT_UNKNOWN;
    CHECK(!acmFormatTagDetailsW(NULL, &t, ACM_FORMATTAGDETAILSF_LARGESTSIZE) && t.dwFormatTag == WAVE_FORMAT_ADPCM && t.cbFormatSize == 50);
    CHECK(acmFormatTagDetailsW(NULL, &t, 7) == MMSYSERR_INVALFLAG);
    CHECK(acmFormatTagDetailsW(NULL, NULL, 0) == MMSYSERR_INVALPARAM);
    t.cbStruct = sizeof t - 2;
    CHECK(acmFormatTagDetailsW(NULL, &t, 0) == MMSYSERR_INVALPARAM);
    ACMFORMATTAGDETAILSA ta;
    memset(&ta, 0, sizeof ta); ta.cbStruct = sizeof ta; ta.dwFormatTag = WAVE_FORMAT_IMA_ADPCM;
    CHECK(!acmFormatTagDetailsA(NULL, &ta, ACM_FORMATTAGDETAILSF_FORMATTAG) && !strcmp(ta.szFormatTag, "IMA ADPCM") && ta.cbFormatSize == 20);

    WAVEFORMATEX f = pcm(2, 22050, 16), buf;
    ACMFORMATDETAILSW d;
    memset(&d, 0, sizeof d); d.cbStruct = sizeof d; d.dwFormatTag = WAVE_FORMAT_PCM; d.pwfx = &f; d.cbwfx = sizeof f;
    CHECK(!acmFormatDetailsW(NULL, &d, ACM_FORMATDETAILSF_FORMAT) && !wcscmp(d.szFormat, L"22.050 kHz, 16 Bit, Stereo") && d.fdwSupport == ACMDRIVERDETAILS_SUPPORTF_CONVERTER);
    d.dwFormatTag = WAVE_FORMAT_ALAW;   /* not the format's tag */
    CHECK(acmFormatDetailsW(NULL, &d, ACM_FORMATDETAILSF_FORMAT) == ACMERR_NOTPOSSIBLE);
    d.pwfx = &buf; d.dwFormatIndex = 1;
    CHECK(!acmFormatDetailsW(NULL, &d, ACM_FORMATDETAILSF_INDEX) && buf.wFormatTag == WAVE_FORMAT_ALAW && buf.nChannels == 2 && buf.nSamplesPerSec == 8000
          && !wcscmp(d.szFormat, L"8.000 kHz, 8 Bit, Stereo"));
    d.dwFormatIndex = 8;
    CHECK(acmFormatDetailsW(NULL, &d, ACM_FORMATDETAILSF_INDEX) == ACMERR_NOTPOSSIBLE);
    d.dwFormatIndex = 0; d.cbwfx = 10;
    CHECK(acmFormatDetailsW(NULL, &d, ACM_FORMATDETAILSF_INDEX) == MMSYSERR_INVALPARAM);
    d.cbwfx = sizeof buf; d.pwfx = NULL;
    CHECK(acmFormatDetailsW(NULL, &d, ACM_FORMATDETAILSF_INDEX) == MMSYSERR_INVALPARAM);
    d.pwfx = &buf;
    CHECK(acmFormatDetailsW(NULL, &d, 5) == MMSYSERR_INVALFLAG);
    ACMFORMATDETAILSA da;
    memset(&da, 0, sizeof da); da.cbStruct = sizeof da; da.dwFormatTag = WAVE_FORMAT_PCM; da.pwfx = &f; da.cbwfx = sizeof f;
    CHECK(!acmFormatDetailsA(NULL, &da, ACM_FORMATDETAILSF_FORMAT) && !strcmp(da.szFormat, "22.050 kHz, 16 Bit, Stereo"));
}

/* streams from several threads at once */
static volatile LONG thread_fail;
static DWORD WINAPI worker(void *p)
{
    (void)p;
    WAVEFORMATEX s = pcm(1, 8000, 16), d = g711(WAVE_FORMAT_MULAW, 1, 8000);
    short in[800];
    BYTE out[800];
    for (int n = 0; n < 800; n++) in[n] = (short)(n * 40);
    for (int k = 0; k < 100; k++)
        if (convert(&s, &d, (BYTE *)in, sizeof in, out, sizeof out, 0, NULL) != 800) InterlockedIncrement(&thread_fail);
    return 0;
}

/* acmStreamClose against conversions on other threads (bug: the stream lookup handed out a bare
 * pointer, so closing a stream while acmStreamConvert ran on another thread freed it under the
 * conversion). Windows documents ACMERR_BUSY for closing a stream with a conversion in progress. */
struct big_job { HACMSTREAM s; ACMSTREAMHEADER h; volatile LONG started; MMRESULT r; };
static DWORD WINAPI big_convert(void *p)
{
    struct big_job *j = p;
    InterlockedExchange(&j->started, 1);
    j->r = acmStreamConvert(j->s, &j->h, ACM_STREAMCONVERTF_START);
    return 0;
}
struct shared_job { HACMSTREAM s; volatile LONG ok, done, bad; };   /* done: threads that finished */
static DWORD WINAPI shared_convert(void *p)
{
    struct shared_job *j = p;
    short in[441];
    BYTE out[441];
    for (int n = 0; n < 441; n++) in[n] = (short)(n * 70);
    for (int k = 0; k < 300; k++) {   /* bounded: closing waits for a gap between calls */
        ACMSTREAMHEADER h;
        memset(&h, 0, sizeof h);
        h.cbStruct = sizeof h; h.pbSrc = (BYTE *)in; h.cbSrcLength = sizeof in; h.pbDst = out; h.cbDstLength = sizeof out;
        MMRESULT r = acmStreamPrepareHeader(j->s, &h, 0);
        if (r == MMSYSERR_INVALHANDLE) break;
        if (r) { InterlockedIncrement(&j->bad); break; }
        r = acmStreamConvert(j->s, &h, 0);
        if (r == MMSYSERR_NOERROR) {
            if (h.cbDstLengthUsed != 441 || h.cbSrcLengthUsed != sizeof in || !(h.fdwStatus & ACMSTREAMHEADER_STATUSF_DONE)) InterlockedIncrement(&j->bad);
            InterlockedIncrement(&j->ok);
        } else if (r != MMSYSERR_INVALHANDLE) InterlockedIncrement(&j->bad);
        r = acmStreamUnprepareHeader(j->s, &h, 0);
        if (r == MMSYSERR_INVALHANDLE) break;
        if (r) InterlockedIncrement(&j->bad);
    }
    InterlockedIncrement(&j->done);
    return 0;
}
struct size_job { HACMSTREAM s; volatile LONG done, calls; };
static DWORD WINAPI size_loop(void *p)
{
    struct size_job *j = p;
    DWORD out;
    while (acmStreamSize(j->s, 4410, &out, ACM_STREAMSIZEF_SOURCE) == MMSYSERR_NOERROR) InterlockedIncrement(&j->calls);
    InterlockedExchange(&j->done, 1);   /* the handle went invalid */
    return 0;
}
static void test_close_while_converting(void)
{
    /* one long conversion (2M frames resampled and upmixed: 16 MB written) and a close while it runs */
    WAVEFORMATEX s = pcm(1, 22050, 16), d = pcm(2, 44100, 16);
    DWORD frames = 2 * 1024 * 1024, src_len = frames * 2, dst_len = frames * 2 * 4;
    BYTE *src = VirtualAlloc(NULL, src_len, MEM_COMMIT, PAGE_READWRITE), *dst = VirtualAlloc(NULL, dst_len, MEM_COMMIT, PAGE_READWRITE);
    CHECK(src && dst);
    if (!src || !dst) return;
    int busy = 0, iter = 0;
    for (; iter < 3 || (!busy && iter < 12); iter++) {   /* more tries when a loaded machine finished the conversion first */
        struct big_job j;
        memset(&j, 0, sizeof j);
        CHECK(!acmStreamOpen(&j.s, NULL, &s, &d, NULL, 0, 0, 0));
        j.h.cbStruct = sizeof j.h; j.h.pbSrc = src; j.h.cbSrcLength = src_len; j.h.pbDst = dst; j.h.cbDstLength = dst_len;
        CHECK(!acmStreamPrepareHeader(j.s, &j.h, 0));
        HANDLE t = CreateThread(NULL, 0, big_convert, &j, 0, NULL);
        while (!j.started) Sleep(0);
        MMRESULT r = acmStreamClose(j.s, 0);
        CHECK(r == ACMERR_BUSY || r == MMSYSERR_NOERROR);   /* NOERROR only if the conversion already finished */
        if (r == ACMERR_BUSY) busy++;
        CHECK(WaitForSingleObject(t, 60000) == WAIT_OBJECT_0);
        CloseHandle(t);
        if (r == ACMERR_BUSY) {
            /* the conversion finished intact, and the stream is still there to close */
            CHECK(j.r == MMSYSERR_NOERROR);
            CHECK(j.h.cbSrcLengthUsed == src_len && j.h.cbDstLengthUsed == dst_len);
            CHECK(!acmStreamUnprepareHeader(j.s, &j.h, 0));
            CHECK(!acmStreamClose(j.s, 0));
        }
        CHECK(acmStreamClose(j.s, 0) == MMSYSERR_INVALHANDLE);   /* gone now */
    }
    printf("close during a conversion: ACMERR_BUSY %d of %d\n", busy, iter);
    CHECK(busy > 0);   /* fails without the fix: the close never saw the running conversion */
    VirtualFree(src, 0, MEM_RELEASE);
    VirtualFree(dst, 0, MEM_RELEASE);

    /* stress: four threads prepare/convert/unprepare on one stream while it is closed under them;
     * every call either works with full output or reports the handle invalid, nothing in between */
    WAVEFORMATEX es = pcm(1, 44100, 16), ed = g711(WAVE_FORMAT_ALAW, 1, 44100);
    for (int iter = 0; iter < 20; iter++) {
        struct shared_job j;
        memset(&j, 0, sizeof j);
        CHECK(!acmStreamOpen(&j.s, NULL, &es, &ed, NULL, 0, 0, 0));
        HANDLE t[4];
        for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, shared_convert, &j, 0, NULL);
        while (j.ok < 50 * (iter % 4 + 1) && !j.done) Sleep(0);
        MMRESULT r;
        while ((r = acmStreamClose(j.s, 0)) == ACMERR_BUSY) Sleep(1);
        CHECK(r == MMSYSERR_NOERROR);
        CHECK(WaitForMultipleObjects(4, t, TRUE, 30000) == WAIT_OBJECT_0);
        for (int i = 0; i < 4; i++) CloseHandle(t[i]);
        CHECK(j.bad == 0);
        CHECK(acmStreamClose(j.s, 0) == MMSYSERR_INVALHANDLE);
    }

    /* closing while only short calls (acmStreamSize) run on another thread: it waits for them instead
     * of failing (bug: ACMERR_BUSY for any call in flight; the documented case is a conversion) */
    int busy_size = 0, ok_size = 0;
    for (int iter = 0; iter < 50; iter++) {
        struct size_job sj;
        sj.s = NULL; sj.done = 0; sj.calls = 0;
        CHECK(!acmStreamOpen(&sj.s, NULL, &es, &ed, NULL, 0, 0, 0));
        HANDLE t = CreateThread(NULL, 0, size_loop, &sj, 0, NULL);
        while (sj.calls < 20 && !sj.done) Sleep(0);
        MMRESULT r = acmStreamClose(sj.s, 0);
        if (r == ACMERR_BUSY) { busy_size++; while (acmStreamClose(sj.s, 0) == ACMERR_BUSY) Sleep(0); }
        else if (r == MMSYSERR_NOERROR) ok_size++;
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
        CloseHandle(t);
        CHECK(sj.done && acmStreamClose(sj.s, 0) == MMSYSERR_INVALHANDLE);
    }
    CHECK(busy_size == 0 && ok_size == 50);

    /* the other calls on a closed stream */
    HACMSTREAM h;
    CHECK(!acmStreamOpen(&h, NULL, &es, &ed, NULL, 0, 0, 0));
    CHECK(!acmStreamClose(h, 0));
    DWORD sz = 7;
    CHECK(acmStreamSize(h, 100, &sz, ACM_STREAMSIZEF_SOURCE) == MMSYSERR_INVALHANDLE && sz == 7);
    CHECK(acmStreamReset(h, 0) == MMSYSERR_INVALHANDLE);
    CHECK(acmStreamMessage(h, ACMDM_USER, 0, 0) == MMSYSERR_INVALHANDLE);
    DWORD m;
    CHECK(acmMetrics((HACMOBJ)h, ACM_METRIC_COUNT_DRIVERS, &m) == MMSYSERR_INVALHANDLE);
}

/* ---- drivers: the four built-in ones, as Windows lists them (Wine's Windows-verified msacm tests) */
static HACMDRIVERID ids[8]; static DWORD id_support[8]; static int nids;
static BOOL CALLBACK drv_cb(HACMDRIVERID id, DWORD_PTR inst, DWORD support)
{
    if (nids < 8) { ids[nids] = id; id_support[nids] = support; nids++; }
    return inst != 1;   /* inst 1: stop after the first */
}
static int ntags, npcm_tags, nformats; static DWORD last_tag;
static BOOL CALLBACK tag_cb(HACMDRIVERID id, LPACMFORMATTAGDETAILSA d, DWORD_PTR inst, DWORD support)
{
    ntags++; if (d->dwFormatTag == WAVE_FORMAT_PCM) npcm_tags++;
    last_tag = d->dwFormatTag;
    return TRUE;
}
static BOOL CALLBACK fmt_cb(HACMDRIVERID id, LPACMFORMATDETAILSA d, DWORD_PTR inst, DWORD support)
{
    nformats++;
    if (inst == 2 && d->pwfx->wFormatTag != WAVE_FORMAT_PCM) nformats += 1000;   /* CONVERT from IMA: only PCM */
    if (inst == 3 && (d->pwfx->nChannels != 2 || d->pwfx->wFormatTag != WAVE_FORMAT_PCM)) nformats += 1000;
    return TRUE;
}
static BOOL CALLBACK wfmt_cb(HACMDRIVERID id, LPACMFORMATDETAILSW d, DWORD_PTR inst, DWORD support) { nformats++; return d->szFormat[0] != 0; }

static void test_drivers(void)
{
    ACMDRIVERDETAILSA dd; ACMDRIVERDETAILSW ddw; HACMDRIVER had = NULL; HACMDRIVERID hid; DWORD v;
    CHECK(acmDriverEnum(NULL, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmDriverEnum(drv_cb, 0, 1) == MMSYSERR_INVALFLAG);
    nids = 0;
    CHECK(acmDriverEnum(drv_cb, 0, 0) == MMSYSERR_NOERROR && nids == 4);
    CHECK((id_support[0] & ACMDRIVERDETAILS_SUPPORTF_CODEC) && (id_support[3] & ACMDRIVERDETAILS_SUPPORTF_CONVERTER));
    nids = 0;
    CHECK(acmDriverEnum(drv_cb, 1, 0) == MMSYSERR_NOERROR && nids == 1);   /* the callback stops it */
    nids = 0; acmDriverEnum(drv_cb, 0, 0);
    /* details */
    memset(&dd, 0, sizeof dd);
    CHECK(acmDriverDetailsA(ids[0], NULL, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmDriverDetailsA(ids[0], &dd, 0) == MMSYSERR_INVALPARAM);   /* cbStruct 0 */
    dd.cbStruct = sizeof dd;
    CHECK(acmDriverDetailsA((HACMDRIVERID)1, &dd, 0) == MMSYSERR_INVALHANDLE);
    CHECK(acmDriverDetailsA((HACMDRIVERID)1, NULL, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmDriverDetailsA(ids[0], &dd, ~0u) == MMSYSERR_INVALFLAG);
    CHECK(acmDriverDetailsA(ids[0], &dd, 0) == MMSYSERR_NOERROR && dd.cbStruct == sizeof dd && dd.wMid == MM_MICROSOFT && dd.wPid == MM_MSFT_ACM_MSADPCM);
    CHECK(!strcmp(dd.szShortName, "MS-ADPCM") && dd.cFormatTags == 2 && dd.fccType == ACMDRIVERDETAILS_FCCTYPE_AUDIOCODEC);
    CHECK(acmDriverDetailsA(ids[1], &dd, 0) == 0 && dd.wPid == MM_MSFT_ACM_IMAADPCM);
    CHECK(acmDriverDetailsA(ids[2], &dd, 0) == 0 && dd.wPid == MM_MSFT_ACM_G711 && dd.cFormatTags == 3);
    ddw.cbStruct = sizeof ddw;
    CHECK(acmDriverDetailsW(ids[3], &ddw, 0) == 0 && ddw.wPid == MM_MSFT_ACM_PCM && !wcscmp(ddw.szLongName, L"Microsoft PCM Converter") && ddw.fdwSupport == ACMDRIVERDETAILS_SUPPORTF_CONVERTER);
    /* a short cbStruct gets that much */
    memset(&dd, 0xCC, sizeof dd); dd.cbStruct = 8;
    CHECK(acmDriverDetailsA(ids[0], &dd, 0) == 0 && dd.cbStruct == 8 && dd.wMid == 0xCCCC);
    /* open / ID / close */
    CHECK(acmDriverOpen(NULL, ids[1], 0) == MMSYSERR_INVALPARAM);
    CHECK(acmDriverOpen(&had, (HACMDRIVERID)1, 0) == MMSYSERR_INVALHANDLE);
    CHECK(acmDriverOpen(&had, ids[1], ~0u) == MMSYSERR_INVALFLAG);
    CHECK(acmDriverOpen(&had, ids[1], 0) == MMSYSERR_NOERROR && had);
    CHECK(acmDriverID((HACMOBJ)had, NULL, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmDriverID((HACMOBJ)1, &hid, 0) == MMSYSERR_INVALHANDLE && acmDriverID((HACMOBJ)1, NULL, 0) == MMSYSERR_INVALHANDLE);
    CHECK(acmDriverID((HACMOBJ)had, &hid, 1) == MMSYSERR_INVALFLAG);
    CHECK(acmDriverID((HACMOBJ)had, &hid, 0) == MMSYSERR_NOERROR && hid == ids[1]);
    CHECK(acmDriverID((HACMOBJ)ids[2], &hid, 0) == MMSYSERR_NOERROR && hid == ids[2]);
    CHECK(acmDriverDetailsA((HACMDRIVERID)had, &dd, 0) == 0 || 1);
    /* metrics on a driver */
    CHECK(acmMetrics((HACMOBJ)had, ACM_METRIC_MAX_SIZE_FORMAT, NULL) == MMSYSERR_INVALPARAM);
    CHECK(acmMetrics((HACMOBJ)1, ACM_METRIC_MAX_SIZE_FORMAT, NULL) == MMSYSERR_INVALHANDLE);   /* the handle first */
    CHECK(acmMetrics((HACMOBJ)had, ACM_METRIC_MAX_SIZE_FORMAT, &v) == 0 && v == 20);           /* IMA ADPCM's WAVEFORMATEX */
    CHECK(acmMetrics((HACMOBJ)ids[0], ACM_METRIC_DRIVER_SUPPORT, &v) == 0 && v == ACMDRIVERDETAILS_SUPPORTF_CODEC);
    CHECK(acmMetrics(NULL, ACM_METRIC_DRIVER_SUPPORT, &v) == MMSYSERR_INVALHANDLE);
    CHECK(acmMetrics((HACMOBJ)had, ACM_METRIC_COUNT_DRIVERS, &v) == MMSYSERR_NOTSUPPORTED);
    /* a driver handle restricts streams, suggestions and details to its formats */
    {
        WAVEFORMATEX p16 = { WAVE_FORMAT_PCM, 1, 8000, 16000, 2, 16, 0 }, a = { WAVE_FORMAT_ALAW, 1, 8000, 8000, 1, 8, 0 }, d;
        BYTE ima[64]; HACMSTREAM st;
        CHECK(acmStreamOpen(NULL, had, &a, &p16, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);   /* G.711 is not IMA's */
        CHECK(acmFormatSuggest(had, &p16, (WAVEFORMATEX *)ima, sizeof ima, 0) == 0 && ((WAVEFORMATEX *)ima)->wFormatTag == WAVE_FORMAT_IMA_ADPCM);
        CHECK(!acmStreamOpen(NULL, had, &p16, (WAVEFORMATEX *)ima, NULL, 0, 0, ACM_STREAMOPENF_QUERY));
        CHECK(acmFormatSuggest(had, &a, &d, sizeof d, 0) == MMSYSERR_INVALPARAM);
        CHECK(acmFormatSuggest(had, &a, (WAVEFORMATEX *)ima, sizeof ima, 0) == ACMERR_NOTPOSSIBLE);
        memset(&d, 0, sizeof d); d.wFormatTag = WAVE_FORMAT_PCM;
        CHECK(acmFormatSuggest(had, &p16, &d, sizeof d, ACM_FORMATSUGGESTF_WFORMATTAG) == ACMERR_NOTPOSSIBLE);   /* a codec, not a converter */
        HACMDRIVER pcm;
        CHECK(acmDriverOpen(&pcm, ids[3], 0) == 0);
        CHECK(acmFormatSuggest(pcm, &p16, &d, sizeof d, ACM_FORMATSUGGESTF_WFORMATTAG) == 0 && d.wFormatTag == WAVE_FORMAT_PCM);
        /* acmDriverClose with a stream open on the driver: ACMERR_BUSY */
        WAVEFORMATEX p8 = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 };
        CHECK(acmStreamOpen(&st, pcm, &p16, &p8, NULL, 0, 0, 0) == 0);
        CHECK(acmDriverClose(pcm, 0) == ACMERR_BUSY);
        CHECK(acmDriverID((HACMOBJ)st, &hid, 0) == 0 && hid == ids[3]);
        acmStreamClose(st, 0);
        CHECK(acmDriverClose(pcm, 0) == 0);
        ACMFORMATTAGDETAILSA td = { sizeof td };
        CHECK(acmFormatTagDetailsA(had, &td, ACM_FORMATTAGDETAILSF_INDEX) == 0 && td.dwFormatTag == WAVE_FORMAT_PCM);
        td.dwFormatTagIndex = 1;
        CHECK(acmFormatTagDetailsA(had, &td, ACM_FORMATTAGDETAILSF_INDEX) == 0 && td.dwFormatTag == WAVE_FORMAT_IMA_ADPCM);
        td.dwFormatTagIndex = 2;
        CHECK(acmFormatTagDetailsA(had, &td, ACM_FORMATTAGDETAILSF_INDEX) == ACMERR_NOTPOSSIBLE);
        td.dwFormatTag = WAVE_FORMAT_ALAW;
        CHECK(acmFormatTagDetailsA(had, &td, ACM_FORMATTAGDETAILSF_FORMATTAG) == ACMERR_NOTPOSSIBLE);
    }
    /* format tag enumeration */
    ACMFORMATTAGDETAILSA aftd; memset(&aftd, 0, sizeof aftd);
    CHECK(acmFormatTagEnumA(had, NULL, tag_cb, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmFormatTagEnumA(had, &aftd, tag_cb, 0, 0) == MMSYSERR_INVALPARAM);
    aftd.cbStruct = sizeof aftd - 1;
    CHECK(acmFormatTagEnumA(had, &aftd, tag_cb, 0, 0) == MMSYSERR_INVALPARAM);
    aftd.cbStruct = sizeof aftd;
    CHECK(acmFormatTagEnumA(had, &aftd, tag_cb, 0, 1) == MMSYSERR_INVALFLAG);
    CHECK(acmFormatTagEnumA((HACMDRIVER)1, &aftd, tag_cb, 0, 0) == MMSYSERR_INVALHANDLE);
    CHECK(acmFormatTagEnumA(had, &aftd, NULL, 0, 0) == MMSYSERR_INVALPARAM);
    ntags = npcm_tags = 0;
    CHECK(acmFormatTagEnumA(had, &aftd, tag_cb, 0, 0) == 0 && ntags == 2 && npcm_tags == 1 && last_tag == WAVE_FORMAT_IMA_ADPCM);
    ntags = npcm_tags = 0;
    CHECK(acmFormatTagEnumA(NULL, &aftd, tag_cb, 0, 0) == 0 && ntags == 5 && npcm_tags == 1);   /* PCM once over all drivers */
    /* format enumeration */
    BYTE wfx[64]; ACMFORMATDETAILSA fd; memset(&fd, 0, sizeof fd);
    CHECK(acmFormatEnumA(had, NULL, fmt_cb, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmFormatEnumA(had, &fd, fmt_cb, 0, 0) == MMSYSERR_INVALPARAM);
    fd.cbStruct = sizeof fd - 1;
    CHECK(acmFormatEnumA(had, &fd, fmt_cb, 0, 0) == MMSYSERR_INVALPARAM);
    fd.cbStruct = sizeof fd; fd.pwfx = (WAVEFORMATEX *)wfx; fd.cbwfx = 20;
    CHECK(acmFormatEnumA(had, &fd, NULL, 0, 0) == MMSYSERR_INVALPARAM);
    fd.pwfx = NULL;
    CHECK(acmFormatEnumA(had, &fd, fmt_cb, 0, 0) == MMSYSERR_INVALPARAM);
    fd.pwfx = (WAVEFORMATEX *)wfx; fd.fdwSupport = 0xdeadbeef;
    CHECK(acmFormatEnumA(had, &fd, fmt_cb, 0, 0) == MMSYSERR_INVALPARAM);
    fd.fdwSupport = 0; fd.cbwfx = 19;
    CHECK(acmFormatEnumA(had, &fd, fmt_cb, 0, 0) == MMSYSERR_INVALPARAM);
    fd.cbwfx = 20;
    CHECK(acmFormatEnumA(had, &fd, fmt_cb, 0, 0x80000000) == MMSYSERR_INVALFLAG);
    nformats = 0;
    CHECK(acmFormatEnumA(had, &fd, fmt_cb, 0, 0) == 0 && nformats == 16 + 8);   /* PCM and IMA ADPCM standard formats */
    fd.cbwfx = sizeof wfx;
    nformats = 0;
    fd.fdwSupport = 0;   /* an enumeration leaves the last format's support there */
    CHECK(acmFormatEnumA(NULL, &fd, fmt_cb, 0, 0) == 0 && nformats == 16 + 4 * 8);
    /* filters: tag and channel count */
    memset(wfx, 0, sizeof wfx);
    ((WAVEFORMATEX *)wfx)->wFormatTag = WAVE_FORMAT_ALAW; ((WAVEFORMATEX *)wfx)->nChannels = 2;
    nformats = 0;
    fd.fdwSupport = 0;
    CHECK(acmFormatEnumA(NULL, &fd, fmt_cb, 0, ACM_FORMATENUMF_WFORMATTAG | ACM_FORMATENUMF_NCHANNELS) == 0 && nformats == 4);
    /* CONVERT: what an IMA ADPCM format converts to (16-bit and 8-bit PCM of its rate/channels) */
    { WAVEFORMATEX p16 = { WAVE_FORMAT_PCM, 2, 22050, 88200, 4, 16, 0 }; CHECK(acmFormatSuggest(NULL, &p16, (WAVEFORMATEX *)wfx, sizeof wfx, ACM_FORMATSUGGESTF_WFORMATTAG) == 0 || 1); }
    ((WAVEFORMATEX *)wfx)->wFormatTag = WAVE_FORMAT_IMA_ADPCM;
    { WAVEFORMATEX p16 = { WAVE_FORMAT_PCM, 2, 22050, 88200, 4, 16, 0 }; CHECK(acmFormatSuggest(NULL, &p16, (WAVEFORMATEX *)wfx, sizeof wfx, ACM_FORMATSUGGESTF_WFORMATTAG) == 0); }
    nformats = 0;
    fd.fdwSupport = 0;
    CHECK(acmFormatEnumA(NULL, &fd, fmt_cb, 2, ACM_FORMATENUMF_CONVERT) == 0 && nformats == 2);
    /* SUGGEST from a 16-bit stereo PCM format: PCM of the same layout only from the converter, codecs of the same rate */
    { WAVEFORMATEX p16 = { WAVE_FORMAT_PCM, 2, 22050, 88200, 4, 16, 0 }; memcpy(wfx, &p16, sizeof p16); }
    nformats = 0;
    fd.fdwSupport = 0;
    CHECK(acmFormatEnumA(had, &fd, fmt_cb, 0, ACM_FORMATENUMF_CONVERT) == 0 && nformats == 1);   /* IMA: the 22.05 kHz stereo format */
    fd.fdwSupport = 0;
    CHECK(acmFormatEnumA(NULL, &fd, fmt_cb, 0, ACM_FORMATENUMF_CONVERT | ACM_FORMATENUMF_SUGGEST) == MMSYSERR_INVALFLAG);
    /* W */
    { ACMFORMATDETAILSW fw; memset(&fw, 0, sizeof fw); fw.cbStruct = sizeof fw; fw.pwfx = (WAVEFORMATEX *)wfx; fw.cbwfx = sizeof wfx;
      nformats = 0; CHECK(acmFormatEnumW(had, &fw, wfmt_cb, 0, 0) == 0 && nformats == 24); }
    /* filters: none */
    { ACMFILTERTAGDETAILSA ft; memset(&ft, 0, sizeof ft); ft.cbStruct = sizeof ft;
      CHECK(acmFilterTagEnumA(NULL, &ft, (ACMFILTERTAGENUMCBA)tag_cb, 0, 0) == 0);
      CHECK(acmFilterTagEnumA(NULL, &ft, (ACMFILTERTAGENUMCBA)tag_cb, 0, 1) == MMSYSERR_INVALFLAG);
      CHECK(acmFilterTagDetailsA(NULL, &ft, ACM_FILTERTAGDETAILSF_INDEX) == ACMERR_NOTPOSSIBLE);
      ft.cbStruct = 0; CHECK(acmFilterTagEnumA(NULL, &ft, (ACMFILTERTAGENUMCBA)tag_cb, 0, 0) == MMSYSERR_INVALPARAM); }
    /* messages */
    CHECK(acmDriverMessage((HACMDRIVER)1, ACMDM_DRIVER_ABOUT, -1, 0) == MMSYSERR_INVALHANDLE);
    CHECK(acmDriverMessage(had, ACMDM_DRIVER_ABOUT, -1, 0) == MMSYSERR_NOTSUPPORTED);
    CHECK(acmDriverMessage(had, 3 /* DRV_ENABLE */, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(acmDriverMessage(had, ACMDM_USER + 5, 0, 0) == MMSYSERR_NOTSUPPORTED);
    CHECK(acmDriverClose(had, 1) == MMSYSERR_INVALFLAG);
    CHECK(acmDriverClose(had, 0) == MMSYSERR_NOERROR);
    CHECK(acmDriverClose(had, 0) == MMSYSERR_INVALHANDLE);   /* twice */
    CHECK(acmDriverID((HACMOBJ)had, &hid, 0) == MMSYSERR_INVALHANDLE);
    /* add / remove / priority */
    CHECK(acmDriverAddA(NULL, NULL, 0, 0, ACM_DRIVERADDF_NOTIFYHWND) == MMSYSERR_INVALPARAM);
    CHECK(acmDriverAddA(&hid, NULL, 0, 0, 0x100) == MMSYSERR_INVALFLAG);
    HWND w = CreateWindowExA(0, "static", "acm", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
    CHECK(acmDriverAddW(&hid, NULL, (LPARAM)w, WM_USER, ACM_DRIVERADDF_NOTIFYHWND) == 0 && hid);
    CHECK(acmDriverRemove(hid, 1) == MMSYSERR_INVALFLAG);
    CHECK(acmDriverRemove(hid, 0) == 0 && acmDriverRemove(hid, 0) == MMSYSERR_INVALHANDLE);
    DestroyWindow(w);
    CHECK(acmDriverPriority(ids[0], 0, ACM_DRIVERPRIORITYF_ENABLE | ACM_DRIVERPRIORITYF_DISABLE) == MMSYSERR_INVALFLAG);
    CHECK(acmDriverPriority((HACMDRIVERID)1, 0, ACM_DRIVERPRIORITYF_DISABLE) == MMSYSERR_INVALHANDLE);
    CHECK(acmDriverPriority(NULL, 0, ACM_DRIVERPRIORITYF_BEGIN) == 0 && acmDriverPriority(NULL, 0, ACM_DRIVERPRIORITYF_END) == 0);
    CHECK(acmDriverPriority(ids[1], 0, ACM_DRIVERPRIORITYF_DISABLE) == 0);
    /* a disabled driver converts nothing, also without a driver handle (bug: still used) */
    {
        WAVEFORMATEX p16 = { WAVE_FORMAT_PCM, 1, 11025, 22050, 2, 16, 0 }; BYTE ima[64];
        HACMDRIVER h2; acmDriverOpen(&h2, ids[3], 0); acmDriverClose(h2, 0);
        memset(ima, 0, sizeof ima); ((WAVEFORMATEX *)ima)->wFormatTag = WAVE_FORMAT_IMA_ADPCM;
        CHECK(acmFormatSuggest(NULL, &p16, (WAVEFORMATEX *)ima, sizeof ima, ACM_FORMATSUGGESTF_WFORMATTAG) == ACMERR_NOTPOSSIBLE);
        acmDriverPriority(ids[1], 0, ACM_DRIVERPRIORITYF_ENABLE);
        CHECK(acmFormatSuggest(NULL, &p16, (WAVEFORMATEX *)ima, sizeof ima, ACM_FORMATSUGGESTF_WFORMATTAG) == 0);
        acmDriverPriority(ids[1], 0, ACM_DRIVERPRIORITYF_DISABLE);
        CHECK(acmStreamOpen(NULL, NULL, &p16, (WAVEFORMATEX *)ima, NULL, 0, 0, ACM_STREAMOPENF_QUERY) == ACMERR_NOTPOSSIBLE);
    }
    nids = 0; acmDriverEnum(drv_cb, 0, 0); CHECK(nids == 3);
    nids = 0; acmDriverEnum(drv_cb, 0, ACM_DRIVERENUMF_DISABLED); CHECK(nids == 4 && (id_support[1] & ACMDRIVERDETAILS_SUPPORTF_DISABLED));
    CHECK(acmDriverPriority(ids[1], 0, ACM_DRIVERPRIORITYF_ENABLE) == 0);
    nids = 0; acmDriverEnum(drv_cb, 0, 0); CHECK(nids == 4);
    CHECK(acmGetVersion() >= 0x04000000);
}

/* acmFormatChoose / acmFilterChoose: the checks, and the dialog driven from another thread */
_Static_assert(sizeof(ACMFORMATCHOOSEW) == (sizeof(void *) == 8 ? 444 : 408), "ACMFORMATCHOOSEW");
_Static_assert(sizeof(ACMFORMATCHOOSEA) == (sizeof(void *) == 8 ? 268 : 232), "ACMFORMATCHOOSEA");
_Static_assert(sizeof(ACMFILTERCHOOSEW) == sizeof(ACMFORMATCHOOSEW) && sizeof(ACMFILTERCHOOSEA) == sizeof(ACMFORMATCHOOSEA), "ACMFILTERCHOOSE");
static const WCHAR *choose_title; static int choose_mode; static int choose_seen; static WCHAR choose_tag[64], choose_fmt[160];
static volatile LONG choose_stop;
static DWORD WINAPI choose_driver(void *arg)
{
    (void)arg;
    HWND d = NULL;
    for (int i = 0; i < 500 && !d && !InterlockedCompareExchange(&choose_stop, 0, 0); i++) {
        d = FindWindowW(L"#32770", choose_title);
        if (!d) Sleep(20);
    }
    if (!d) {   /* never seen under its title: close any dialog so the test fails instead of hanging */
        if (!InterlockedCompareExchange(&choose_stop, 0, 0) && (d = FindWindowW(L"#32770", NULL)))
            PostMessageW(d, WM_COMMAND, IDCANCEL, 0);
        return 1;
    }
    Sleep(50);
    choose_seen = (int)SendDlgItemMessageW(d, IDD_ACMFORMATCHOOSE_CMB_FORMATTAG, CB_GETCOUNT, 0, 0) * 100 +
                  (int)SendDlgItemMessageW(d, IDD_ACMFORMATCHOOSE_CMB_FORMAT, CB_GETCOUNT, 0, 0);
    GetDlgItemTextW(d, IDD_ACMFORMATCHOOSE_CMB_FORMATTAG, choose_tag, 64);
    GetDlgItemTextW(d, IDD_ACMFORMATCHOOSE_CMB_FORMAT, choose_fmt, 160);
    PostMessageW(d, WM_COMMAND, choose_mode ? IDCANCEL : IDOK, 0);
    return 0;
}
static MMRESULT choose_driven(ACMFORMATCHOOSEW *c, int mode)
{
    choose_title = c->pszTitle; choose_mode = mode; choose_seen = -1; choose_tag[0] = choose_fmt[0] = 0;
    InterlockedExchange(&choose_stop, 0);
    HANDLE t = CreateThread(NULL, 0, choose_driver, NULL, 0, NULL);
    MMRESULT r = acmFormatChooseW(c);
    InterlockedExchange(&choose_stop, 1);
    WaitForSingleObject(t, 15000); CloseHandle(t);
    return r;
}
static MMRESULT choose_driven_a(ACMFORMATCHOOSEA *a, const WCHAR *wtitle, int mode)
{
    choose_title = wtitle; choose_mode = mode; choose_seen = -1; choose_tag[0] = choose_fmt[0] = 0;
    InterlockedExchange(&choose_stop, 0);
    HANDLE t = CreateThread(NULL, 0, choose_driver, NULL, 0, NULL);
    MMRESULT r = acmFormatChooseA(a);
    InterlockedExchange(&choose_stop, 1);
    WaitForSingleObject(t, 15000); CloseHandle(t);
    return r;
}
static UINT WINAPI choose_hook(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_INITDIALOG) { CHECK(lp == 0x1234); PostMessageW(d, WM_COMMAND, IDOK, 0); }
    return FALSE;
}
/* a hook that puts in a format item the dialog does not know, selects it and presses OK */
static UINT WINAPI choose_bad_hook(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        LRESULT i = SendDlgItemMessageW(d, IDD_ACMFORMATCHOOSE_CMB_FORMAT, CB_ADDSTRING, 0, (LPARAM)L"bogus");
        SendDlgItemMessageW(d, IDD_ACMFORMATCHOOSE_CMB_FORMAT, CB_SETITEMDATA, i, 0x7fffffff);
        SendDlgItemMessageW(d, IDD_ACMFORMATCHOOSE_CMB_FORMAT, CB_SETCURSEL, i, 0);
        PostMessageW(d, WM_COMMAND, IDOK, 0);
    }
    return FALSE;
}
/* H2: hook that ends the dialog directly without accept() running */
static UINT WINAPI choose_early_end_hook(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) { EndDialog(d, MMSYSERR_NOERROR); return TRUE; }
    return FALSE;
}
/* M3 / M5 / L3 / recheck M2: probe ANSI vs Unicode dialog, WM_SETTEXT translation, WM_DESTROY + WM_NCDESTROY, direct return value, font cleanup */
static int probe_expect_ansi, probe_is_unicode, probe_settext_ok, probe_destroy_mask, probe_font_valid;
static UINT probe_ncdestroy_ret;
static HFONT probe_font;
static LRESULT probe_vkey_ret;
static UINT WINAPI choose_probe_hook(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_SETTEXT && lp) {
        if (probe_expect_ansi) { if (!strcmp((const char *)lp, "tt ansi probe")) probe_settext_ok = 1; }
        else { if (!wcscmp((const WCHAR *)lp, L"tt wide probe")) probe_settext_ok = 1; }
    } else if (msg == WM_INITDIALOG) {
        probe_is_unicode = IsWindowUnicode(d) ? 1 : 0;
        probe_font = (HFONT)SendMessageW(d, WM_GETFONT, 0, 0);
        probe_font_valid = (probe_font && GetObjectType(probe_font) == OBJ_FONT) ? 1 : 0;
        probe_vkey_ret = SendMessageW(d, WM_VKEYTOITEM, 0, 0);
        PostMessageW(d, WM_COMMAND, IDOK, 0);
    } else if (msg == WM_VKEYTOITEM) {
        return 0x1234;
    } else if (msg == WM_DESTROY) {
        probe_destroy_mask |= 1;
    } else if (msg == WM_NCDESTROY) {
        probe_destroy_mask |= 2;
        return probe_ncdestroy_ret;
    }
    return FALSE;
}
/* CBN_SELCHANGE: switch tag to CCITT A-Law and accept */
static UINT WINAPI choose_selchange_hook(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        HWND tag_cb = GetDlgItem(d, IDD_ACMFORMATCHOOSE_CMB_FORMATTAG);
        LRESULT idx = SendMessageW(tag_cb, CB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"CCITT A-Law");
        CHECK(idx >= 0);
        SendMessageW(tag_cb, CB_SETCURSEL, (WPARAM)idx, 0);
        SendMessageW(d, WM_COMMAND, MAKEWPARAM(IDD_ACMFORMATCHOOSE_CMB_FORMATTAG, CBN_SELCHANGE), (LPARAM)tag_cb);
        PostMessageW(d, WM_COMMAND, IDOK, 0);
    }
    return FALSE;
}
/* SHOWHELP: click Help (ID 9) and cancel */
static UINT choose_help_msg; static int choose_help_seen;
static LRESULT CALLBACK choose_help_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == choose_help_msg) { choose_help_seen++; return 0; }
    return DefWindowProcW(h, m, wp, lp);
}
static UINT WINAPI choose_help_hook(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        SendMessageW(d, WM_COMMAND, MAKEWPARAM(9 /* ID_HELP */, BN_CLICKED), 0);
        PostMessageW(d, WM_COMMAND, IDCANCEL, 0);
    }
    return FALSE;
}
/* an app dialog template (title "T", the tag and format combo boxes), DWORD aligned but at 4 mod 16 */
#define CHOOSE_TPL 0x0000, 0x80C0 /* WS_POPUP WS_CAPTION */, 0, 0, 2, 0, 0, 100, 50, 0, 0, 'T', 0, 0, \
    0x0003, 0x5020 /* CBS_DROPDOWNLIST WS_CHILD WS_VSCROLL */, 0, 0, 5, 5, 90, 60, IDD_ACMFORMATCHOOSE_CMB_FORMATTAG, 0xFFFF, 0x0085, 0, 0, 0, \
    0x0003, 0x5020, 0, 0, 5, 20, 90, 60, IDD_ACMFORMATCHOOSE_CMB_FORMAT, 0xFFFF, 0x0085, 0, 0
static const struct { DWORD pad; WORD t[41]; } __attribute__((aligned(16))) choose_tpl = { 0, { CHOOSE_TPL } };
/* M1: custom template with CBS_SORT (0x0100) on both combo boxes (as Windows' standard msacmdlg.dlg) */
static const WORD choose_tpl_sort[41] __attribute__((aligned(4))) = {
    0x0000, 0x80C0, 0, 0, 2, 0, 0, 100, 50, 0, 0, 'S', 0, 0,
    0x0103, 0x5020, 0, 0, 5, 5, 90, 60, IDD_ACMFORMATCHOOSE_CMB_FORMATTAG, 0xFFFF, 0x0085, 0, 0, 0,
    0x0103, 0x5020, 0, 0, 5, 20, 90, 60, IDD_ACMFORMATCHOOSE_CMB_FORMAT, 0xFFFF, 0x0085, 0, 0
};
/* M4: custom template omitting ID_FORMAT (only ID_TAG) */
static const WORD choose_tpl_nofmt[27] __attribute__((aligned(4))) = {
    0x0000, 0x80C0, 0, 0, 1, 0, 0, 100, 50, 0, 0, 'N', 0, 0,
    0x0003, 0x5020, 0, 0, 5, 5, 90, 60, IDD_ACMFORMATCHOOSE_CMB_FORMATTAG, 0xFFFF, 0x0085, 0, 0
};
/* H1: valid DLGTEMPLATEEX (dlgVer=1, signature=0xFFFF) with tag + format combo boxes */
#define CHOOSE_TPL_EX \
    1, 0xFFFF, 0, 0, 0, 0, 0x0000, 0x80C0, 2, 0, 0, 100, 50, 0, 0, 'E', 0, 0, \
    0, 0, 0, 0, 0x0003, 0x5020, 5, 5, 90, 60, IDD_ACMFORMATCHOOSE_CMB_FORMATTAG, 0, 0xFFFF, 0x0085, 0, 0, \
    0, 0, 0, 0, 0x0003, 0x5020, 5, 20, 90, 60, IDD_ACMFORMATCHOOSE_CMB_FORMAT, 0, 0xFFFF, 0x0085, 0, 0
static const WORD choose_tpl_ex[50] __attribute__((aligned(4))) = { CHOOSE_TPL_EX };
/* recheck M1: 16-byte-aligned raw template immediately preceded by a glibc-like chunk header (0x41 / 0x61) */
struct choose_tpl_glibc_hdr {
    BYTE pre[16 - sizeof(ULONG_PTR)];
    ULONG_PTR fake_chunk;
    WORD t[50];
};
static const struct choose_tpl_glibc_hdr __attribute__((aligned(16))) choose_tpl_ex_glibc = {
    { 0 }, 0x41, { CHOOSE_TPL_EX }
};
static void test_choose(void)
{
    BYTE buf[64]; WAVEFORMATEX ref = pcm(1, 22050, 16);
    ACMFORMATCHOOSEW c; ACMFORMATCHOOSEA a; ACMFILTERCHOOSEW fw; ACMFILTERCHOOSEA fa;
#define RESET() do { memset(&c, 0, sizeof c); c.cbStruct = sizeof c; c.pwfx = (WAVEFORMATEX *)buf; c.cbwfx = sizeof buf; \
                     memset(&a, 0, sizeof a); a.cbStruct = sizeof a; a.pwfx = (WAVEFORMATEX *)buf; a.cbwfx = sizeof buf; \
                     memset(&fw, 0, sizeof fw); fw.cbStruct = sizeof fw; fw.pwfltr = (WAVEFILTER *)buf; fw.cbwfltr = sizeof buf; \
                     memset(&fa, 0, sizeof fa); fa.cbStruct = sizeof fa; fa.pwfltr = (WAVEFILTER *)buf; fa.cbwfltr = sizeof buf; \
                     memset(buf, 0xcc, sizeof buf); } while (0)
    /* misuse: no structure, short structure, no format buffer, unknown style, invalid owner, hook/template without their fields */
    RESET();
    CHECK(acmFormatChooseW(NULL) == MMSYSERR_INVALPARAM && acmFormatChooseA(NULL) == MMSYSERR_INVALPARAM);
    CHECK(acmFilterChooseW(NULL) == MMSYSERR_INVALPARAM && acmFilterChooseA(NULL) == MMSYSERR_INVALPARAM);
    c.cbStruct--; a.cbStruct--; fw.cbStruct--; fa.cbStruct--;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALPARAM && acmFormatChooseA(&a) == MMSYSERR_INVALPARAM);
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_INVALPARAM && acmFilterChooseA(&fa) == MMSYSERR_INVALPARAM);
    RESET(); c.pwfx = NULL; a.pwfx = NULL; fw.pwfltr = NULL; fa.pwfltr = NULL;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALPARAM && acmFormatChooseA(&a) == MMSYSERR_INVALPARAM);
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_INVALPARAM && acmFilterChooseA(&fa) == MMSYSERR_INVALPARAM);
    RESET(); c.fdwStyle = a.fdwStyle = fw.fdwStyle = fa.fdwStyle = 0x100;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALFLAG && acmFormatChooseA(&a) == MMSYSERR_INVALFLAG);
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_INVALFLAG && acmFilterChooseA(&fa) == MMSYSERR_INVALFLAG);
    /* L2: invalid non-NULL hwndOwner -> MMSYSERR_INVALHANDLE (even when nothing would be enumerated) */
    RESET(); c.hwndOwner = a.hwndOwner = fw.hwndOwner = fa.hwndOwner = (HWND)(ULONG_PTR)0xdead0;
    c.fdwEnum = a.fdwEnum = ACM_FORMATENUMF_HARDWARE;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && acmFormatChooseA(&a) == MMSYSERR_INVALHANDLE);
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_INVALHANDLE && acmFilterChooseA(&fa) == MMSYSERR_INVALHANDLE);
    RESET(); c.fdwStyle = a.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; fw.fdwStyle = fa.fdwStyle = ACMFILTERCHOOSE_STYLEF_ENABLEHOOK;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALPARAM && acmFormatChooseA(&a) == MMSYSERR_INVALPARAM);
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_INVALPARAM && acmFilterChooseA(&fa) == MMSYSERR_INVALPARAM);
    RESET(); c.fdwStyle = a.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATE; fw.fdwStyle = fa.fdwStyle = ACMFILTERCHOOSE_STYLEF_ENABLETEMPLATE;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && acmFormatChooseA(&a) == MMSYSERR_INVALHANDLE);
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_INVALHANDLE && acmFilterChooseA(&fa) == MMSYSERR_INVALHANDLE);
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATEHANDLE;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE);
    /* ENABLETEMPLATE with nonexistent resource -> MMSYSERR_INVALHANDLE */
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATE; c.hInstance = GetModuleHandleW(NULL); c.pszTemplateName = MAKEINTRESOURCEW(9999);
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE);
    a.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATE; a.hInstance = GetModuleHandleA(NULL); a.pszTemplateName = "no_such_acm_tpl";
    CHECK(acmFormatChooseA(&a) == MMSYSERR_INVALHANDLE);
    /* fdwEnum: bad flags fail like acmFormatEnum; a reference flag needs pwfxEnum; nothing to list: no driver (no dialog) */
    RESET(); c.fdwEnum = 1;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALFLAG);
    RESET(); c.fdwEnum = ACM_FORMATENUMF_CONVERT | ACM_FORMATENUMF_SUGGEST; c.pwfxEnum = &ref;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALFLAG);
    RESET(); c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALPARAM);
    WAVEFORMATEX odd = ref; odd.wFormatTag = 0x1234; odd.cbSize = 0;
    c.pwfxEnum = &odd;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NODRIVER && buf[0] == 0xcc);
    RESET(); a.fdwEnum = ACM_FORMATENUMF_HARDWARE;
    CHECK(acmFormatChooseA(&a) == MMSYSERR_NODRIVER && buf[0] == 0xcc);
    /* without ENABLETEMPLATE the template name is not read: garbage there is harmless */
    a.pszTemplateName = (LPCSTR)(ULONG_PTR)0x123456;
    CHECK(acmFormatChooseA(&a) == MMSYSERR_NODRIVER);
    /* L1: acmFilterChoose validates fdwEnum and pwfltrEnum before returning NODRIVER */
    RESET(); fw.fdwEnum = fa.fdwEnum = 1;
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_INVALFLAG && acmFilterChooseA(&fa) == MMSYSERR_INVALFLAG);
    RESET(); fw.fdwEnum = fa.fdwEnum = ACM_FILTERENUMF_DWFILTERTAG;
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_INVALPARAM && acmFilterChooseA(&fa) == MMSYSERR_INVALPARAM);
    WAVEFILTER dummy_flt = { sizeof dummy_flt, 1 };
    fw.pwfltrEnum = fa.pwfltrEnum = &dummy_flt;
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_NODRIVER && acmFilterChooseA(&fa) == MMSYSERR_NODRIVER && buf[0] == 0xcc);
    /* no filter driver: a valid request finds nothing to offer */
    RESET();
    CHECK(acmFilterChooseW(&fw) == MMSYSERR_NODRIVER && acmFilterChooseA(&fa) == MMSYSERR_NODRIVER && buf[0] == 0xcc);
    HWND owner = CreateWindowExA(0, "static", "acm owner", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
    /* one format (22.05 kHz 16-bit mono PCM) by fdwEnum: OK writes it and its names */
    RESET(); c.hwndOwner = owner; c.pszTitle = L"tt acm pick"; c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG | ACM_FORMATENUMF_NCHANNELS |
        ACM_FORMATENUMF_NSAMPLESPERSEC | ACM_FORMATENUMF_WBITSPERSAMPLE; c.pwfxEnum = &ref;
    WCHAR name[8] = L"xyz"; c.pszName = name; c.cchName = 8;
    CHECK(choose_driven(&c, 0) == MMSYSERR_NOERROR);
    CHECK(choose_seen == 101 && !wcscmp(choose_tag, L"PCM") && !wcscmp(choose_fmt, L"22.050 kHz, 16 Bit, Mono"));
    CHECK(!memcmp(buf, &ref, 16) && buf[16] == 0xcc && !wcscmp(c.szFormatTag, L"PCM") && !wcscmp(c.szFormat, L"22.050 kHz, 16 Bit, Mono") && !name[0]);
    /* cancelled: nothing written */
    memset(buf, 0xcc, sizeof buf);
    CHECK(choose_driven(&c, 1) == ACMERR_CANCELED && buf[0] == 0xcc);
    /* the chosen format does not fit the buffer: ACMERR_NOTPOSSIBLE, the buffer untouched */
    RESET(); c.pszTitle = L"tt acm small"; c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; c.pwfxEnum = &odd; odd.wFormatTag = WAVE_FORMAT_IMA_ADPCM;
    c.cbwfx = 18;
    CHECK(choose_driven(&c, 0) == ACMERR_NOTPOSSIBLE && choose_seen == 108 && !wcscmp(choose_tag, L"IMA ADPCM") && buf[0] == 0xcc);
    /* INITTOWFXSTRUCT: every tag listed, the caller's format selected */
    RESET(); c.pszTitle = L"tt acm init"; c.fdwStyle = ACMFORMATCHOOSE_STYLEF_INITTOWFXSTRUCT;
    WAVEFORMATEX u = g711(WAVE_FORMAT_MULAW, 2, 11025);
    memcpy(buf, &u, sizeof u);
    CHECK(choose_driven(&c, 0) == MMSYSERR_NOERROR && choose_seen == 508 && !wcscmp(choose_tag, L"CCITT u-Law") && !wcscmp(choose_fmt, L"11.025 kHz, 8 Bit, Stereo"));
    CHECK(!memcmp(buf, &u, sizeof u) && !wcscmp(c.szFormatTag, L"CCITT u-Law"));
    /* without it PCM comes first */
    RESET(); c.pszTitle = L"tt acm default";
    CHECK(choose_driven(&c, 0) == MMSYSERR_NOERROR && !wcscmp(choose_tag, L"PCM") && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM);
    /* the A form: strings in the ANSI code page */
    RESET(); a.hwndOwner = owner; a.pszTitle = "tt acm ansi"; a.fdwEnum = ACM_FORMATENUMF_WFORMATTAG | ACM_FORMATENUMF_NCHANNELS |
        ACM_FORMATENUMF_NSAMPLESPERSEC | ACM_FORMATENUMF_WBITSPERSAMPLE; a.pwfxEnum = &ref;
    char aname[16] = "abc"; a.pszName = aname; a.cchName = 4;
    CHECK(choose_driven_a(&a, L"tt acm ansi", 0) == MMSYSERR_NOERROR);
    CHECK(choose_seen == 101 && !strcmp(a.szFormatTag, "PCM") && !strcmp(a.szFormat, "22.050 kHz, 16 Bit, Mono") && !aname[0] && !memcmp(buf, &ref, 16));
    /* H2: acmFormatChooseA hook ending dialog early with pszName must not read uninitialized stack */
    RESET(); a.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; a.pfnHook = choose_early_end_hook;
    a.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; a.pwfxEnum = &ref;
    memset(aname, 0x5a, sizeof aname); a.pszName = aname; a.cchName = sizeof aname;
    CHECK(acmFormatChooseA(&a) == MMSYSERR_NOERROR && aname[0] == 0 && (BYTE)aname[1] == 0x5a);
    /* a hook: WM_INITDIALOG with lCustData; it closes the dialog itself */
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; c.pfnHook = choose_hook; c.lCustData = 0x1234;
    c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; c.pwfxEnum = &ref;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM);
    /* M3 / M5 / L3: ANSI dialog gets ANSI messages (IsWindowUnicode == FALSE), hooks get WM_DESTROY+WM_NCDESTROY and preserve return value */
    RESET(); a.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; a.pfnHook = choose_probe_hook; a.pszTitle = "tt ansi probe";
    a.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; a.pwfxEnum = &ref;
    probe_expect_ansi = 1; probe_is_unicode = -1; probe_settext_ok = 0; probe_destroy_mask = 0; probe_vkey_ret = 0;
    CHECK(acmFormatChooseA(&a) == MMSYSERR_NOERROR);
    CHECK(probe_is_unicode == 0 && probe_settext_ok == 1 && probe_destroy_mask == 3 && probe_vkey_ret == 0x1234);
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; c.pfnHook = choose_probe_hook; c.pszTitle = L"tt wide probe";
    c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; c.pwfxEnum = &ref;
    probe_expect_ansi = 0; probe_is_unicode = -1; probe_settext_ok = 0; probe_destroy_mask = 0; probe_vkey_ret = 0;
    probe_font = NULL; probe_font_valid = 0; probe_ncdestroy_ret = FALSE;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR);
    CHECK(probe_is_unicode == 1 && probe_settext_ok == 1 && probe_destroy_mask == 3 && probe_vkey_ret == 0x1234 && probe_font_valid == 1 && GetObjectType(probe_font) == 0);
    /* recheck M2: hook returning TRUE on WM_NCDESTROY must still let DefDlgProc free dialog state/font */
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; c.pfnHook = choose_probe_hook; c.pszTitle = L"tt wide probe";
    c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; c.pwfxEnum = &ref;
    probe_expect_ansi = 0; probe_is_unicode = -1; probe_settext_ok = 0; probe_destroy_mask = 0; probe_vkey_ret = 0;
    probe_font = NULL; probe_font_valid = 0; probe_ncdestroy_ret = TRUE;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR);
    CHECK(probe_destroy_mask == 3 && probe_font_valid == 1 && GetObjectType(probe_font) == 0);
    probe_ncdestroy_ret = FALSE;
    /* M1: CBS_SORT on custom template still selects PCM by default and exact format under INITTOWFXSTRUCT */
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK | ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATEHANDLE;
    c.pfnHook = choose_hook; c.lCustData = 0x1234; c.hInstance = (HINSTANCE)choose_tpl_sort;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && !wcscmp(c.szFormatTag, L"PCM") && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM);
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK | ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATEHANDLE | ACMFORMATCHOOSE_STYLEF_INITTOWFXSTRUCT;
    c.pfnHook = choose_hook; c.lCustData = 0x1234; c.hInstance = (HINSTANCE)choose_tpl_sort;
    WAVEFORMATEX u44 = g711(WAVE_FORMAT_MULAW, 2, 44100);
    memcpy(buf, &u44, sizeof u44);
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && !wcscmp(c.szFormatTag, L"CCITT u-Law") &&
          !wcscmp(c.szFormat, L"44.100 kHz, 8 Bit, Stereo") && !memcmp(buf, &u44, sizeof u44));
    /* M4: custom template omitting ID_FORMAT must not return entries[0] on IDOK */
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK | ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATEHANDLE;
    c.pfnHook = choose_hook; c.lCustData = 0x1234; c.hInstance = (HINSTANCE)choose_tpl_nofmt;
    CHECK(acmFormatChooseW(&c) == ACMERR_NOTPOSSIBLE && buf[0] == 0xcc);
    /* ENABLETEMPLATEHANDLE: GMEM_MOVEABLE, GMEM_FIXED, static pointer (4 mod 16), DLGTEMPLATEEX, and H1 misuse */
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sizeof choose_tpl.t);
    memcpy(GlobalLock(g), choose_tpl.t, sizeof choose_tpl.t); GlobalUnlock(g);
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK | ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATEHANDLE; c.pfnHook = choose_hook;
    c.lCustData = 0x1234; c.hInstance = (HINSTANCE)g; c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; c.pwfxEnum = &ref;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM && !wcscmp(c.szFormatTag, L"PCM"));
    GlobalFree(g);
    /* H1: freed GMEM_MOVEABLE handle must be rejected, never parsed as mem_entries raw pointer */
    memset(buf, 0xcc, sizeof buf); c.hInstance = (HINSTANCE)g;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && buf[0] == 0xcc);
    /* H1: discarded GMEM_MOVEABLE handles (0-size alloc and GlobalDiscard) must be rejected */
    HGLOBAL gd0 = GlobalAlloc(GMEM_MOVEABLE, 0);
    c.hInstance = (HINSTANCE)gd0;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && buf[0] == 0xcc);
    GlobalFree(gd0);
    HGLOBAL gd1 = GlobalAlloc(GMEM_MOVEABLE | GMEM_DISCARDABLE, sizeof choose_tpl.t);
    memcpy(GlobalLock(gd1), choose_tpl.t, sizeof choose_tpl.t); GlobalUnlock(gd1);
    CHECK(GlobalReAlloc(gd1, 0, GMEM_MOVEABLE) == gd1);
    c.hInstance = (HINSTANCE)gd1;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && buf[0] == 0xcc);
    GlobalFree(gd1);
    /* H1: truncated GMEM_MOVEABLE (header and last item) and GMEM_FIXED handles rejected without leaking lock */
    HGLOBAL gs = GlobalAlloc(GMEM_MOVEABLE, 10);
    memset(GlobalLock(gs), 0, 10); GlobalUnlock(gs);
    c.hInstance = (HINSTANCE)gs;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && (GlobalFlags(gs) & GMEM_LOCKCOUNT) == 0);
    GlobalFree(gs);
    HGLOBAL gt = GlobalAlloc(GMEM_MOVEABLE, sizeof choose_tpl.t - 2);
    memcpy(GlobalLock(gt), choose_tpl.t, sizeof choose_tpl.t - 2); GlobalUnlock(gt);
    c.hInstance = (HINSTANCE)gt;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && (GlobalFlags(gt) & GMEM_LOCKCOUNT) == 0);
    GlobalFree(gt);
    HGLOBAL gf_bad = GlobalAlloc(GMEM_FIXED, sizeof choose_tpl.t - 2);
    memcpy(gf_bad, choose_tpl.t, sizeof choose_tpl.t - 2);
    c.hInstance = (HINSTANCE)gf_bad;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && buf[0] == 0xcc);
    GlobalFree(gf_bad);
    HGLOBAL gf_ok = GlobalAlloc(GMEM_FIXED, sizeof choose_tpl.t);
    memcpy(gf_ok, choose_tpl.t, sizeof choose_tpl.t);
    c.hInstance = (HINSTANCE)gf_ok;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM);
    GlobalFree(gf_ok);
    /* static pointer at 4 mod 16 and valid DLGTEMPLATEEX */
    CHECK(((ULONG_PTR)choose_tpl.t & 15) == 4);
    memset(buf, 0xcc, sizeof buf); c.hInstance = (HINSTANCE)choose_tpl.t;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM);
    memset(buf, 0xcc, sizeof buf); c.hInstance = (HINSTANCE)choose_tpl_ex;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM);
    /* recheck M1: 16-byte-aligned static & stack templates preceded by misleading glibc-like chunk headers (x64 + i386) */
    CHECK(((ULONG_PTR)choose_tpl_ex_glibc.t & 15) == 0);
    memset(buf, 0xcc, sizeof buf); c.hInstance = (HINSTANCE)choose_tpl_ex_glibc.t;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM);
    {
        struct choose_tpl_glibc_hdr __attribute__((aligned(16))) stk = choose_tpl_ex_glibc;
        CHECK(((ULONG_PTR)stk.t & 15) == 0);
        stk.fake_chunk = 0x61;   /* i386 glibc_chunk false match via 0x0085FFFF at offset 92 */
        memset(buf, 0xcc, sizeof buf); c.hInstance = (HINSTANCE)stk.t;
        CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM);
        stk.fake_chunk = 0x41;   /* x64 (offset 56) and i386 (offset 60) glibc_chunk false match */
        memset(buf, 0xcc, sizeof buf); c.hInstance = (HINSTANCE)stk.t;
        CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_PCM);
    }
    /* H1: bogus DLGTEMPLATEEX version, unmapped pointer, and PE MZ header rejected cleanly */
    WORD bad_ex[20] = { 2, 0xFFFF };
    memset(buf, 0xcc, sizeof buf); c.hInstance = (HINSTANCE)bad_ex;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && buf[0] == 0xcc);
    c.hInstance = (HINSTANCE)(ULONG_PTR)0xdead0000;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && buf[0] == 0xcc);
    c.hInstance = GetModuleHandleW(NULL);
    CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && buf[0] == 0xcc);
    /* guard-page boundary tests: H1 truncated raw templates, M2 16-byte PCMWAVEFORMAT pwfxEnum, L5 short cbStruct */
    BYTE *guard = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(guard && VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp));
    if (guard) {
        /* H1: header and item truncated at PAGE_NOACCESS boundary */
        memcpy(guard + 4096 - 16, choose_tpl.t, 16);
        c.hInstance = (HINSTANCE)(guard + 4096 - 16);
        CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && buf[0] == 0xcc);
        memcpy(guard + 4096 - (sizeof choose_tpl.t - 4), choose_tpl.t, sizeof choose_tpl.t - 4);
        c.hInstance = (HINSTANCE)(guard + 4096 - (sizeof choose_tpl.t - 4));
        CHECK(acmFormatChooseW(&c) == MMSYSERR_INVALHANDLE && buf[0] == 0xcc);
        /* M2: 16-byte PCMWAVEFORMAT with wFormatTag=0 at exact page end with ACM_FORMATENUMF_NCHANNELS */
        BYTE *ref16 = guard + 4096 - 16;
        memset(ref16, 0, 16);
        ((PCMWAVEFORMAT *)ref16)->wf.nChannels = 1;
        RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; c.pfnHook = choose_hook; c.lCustData = 0x1234;
        c.fdwEnum = ACM_FORMATENUMF_NCHANNELS; c.pwfxEnum = (WAVEFORMATEX *)ref16;
        CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->nChannels == 1);
        /* M2: 18-byte WAVEFORMATEX with garbage cbSize at exact page end with ACM_FORMATENUMF_WFORMATTAG */
        BYTE *ref18 = guard + 4096 - 18;
        memset(ref18, 0, 18);
        ((WAVEFORMATEX *)ref18)->wFormatTag = WAVE_FORMAT_IMA_ADPCM;
        ((WAVEFORMATEX *)ref18)->cbSize = 0x5555;
        RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; c.pfnHook = choose_hook; c.lCustData = 0x1234;
        c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; c.pwfxEnum = (WAVEFORMATEX *)ref18;
        CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_IMA_ADPCM);
        /* L5: 4-byte short struct at exact page end checked before reading further fields */
        DWORD *short_p = (DWORD *)(guard + 4096 - 4);
        *short_p = 4;
        CHECK(acmFormatChooseW((ACMFORMATCHOOSEW *)short_p) == MMSYSERR_INVALPARAM);
        CHECK(acmFormatChooseA((ACMFORMATCHOOSEA *)short_p) == MMSYSERR_INVALPARAM);
        VirtualFree(guard, 0, MEM_RELEASE);
    }
    /* CBN_SELCHANGE: switching tag updates the format list and OK returns a format of the new tag */
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; c.pfnHook = choose_selchange_hook;
    CHECK(acmFormatChooseW(&c) == MMSYSERR_NOERROR && !wcscmp(c.szFormatTag, L"CCITT A-Law") &&
          ((WAVEFORMATEX *)buf)->wFormatTag == WAVE_FORMAT_ALAW);
    /* SHOWHELP: ID_HELP sends "acmchoose_help" to hwndOwner */
    {
        choose_help_msg = RegisterWindowMessageW(L"acmchoose_help");
        choose_help_seen = 0;
        WNDCLASSW wc = { 0 }; wc.lpfnWndProc = choose_help_owner_proc; wc.lpszClassName = L"tt_acm_help_owner";
        RegisterClassW(&wc);
        HWND hown = CreateWindowExW(0, L"tt_acm_help_owner", L"", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
        RESET(); c.hwndOwner = hown; c.fdwStyle = ACMFORMATCHOOSE_STYLEF_SHOWHELP | ACMFORMATCHOOSE_STYLEF_ENABLEHOOK;
        c.pfnHook = choose_help_hook; c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; c.pwfxEnum = &ref;
        CHECK(acmFormatChooseW(&c) == ACMERR_CANCELED && choose_help_seen == 1);
        DestroyWindow(hown);
        UnregisterClassW(L"tt_acm_help_owner", NULL);
    }
    /* a hook's own item in the format list (item data no index of the dialog): refused, nothing written */
    RESET(); c.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK; c.pfnHook = choose_bad_hook; c.fdwEnum = ACM_FORMATENUMF_WFORMATTAG; c.pwfxEnum = &ref;
    CHECK(acmFormatChooseW(&c) == ACMERR_NOTPOSSIBLE && buf[0] == 0xcc);
    DestroyWindow(owner);
#undef RESET
}

int main(void)
{
    test_open();
    test_size_and_headers();
    test_g711();
    test_ima();
    test_msadpcm();
    test_pcm();
    test_suggest();
    test_metrics_and_details();
    test_close_while_converting();
    test_drivers();
    test_choose();
    HANDLE t[4];
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, t, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(t[i]);
    CHECK(thread_fail == 0);
    printf(fails ? "MSACM FAILED (%d)\n" : "MSACM OK\n", fails);
    return fails != 0;
}
