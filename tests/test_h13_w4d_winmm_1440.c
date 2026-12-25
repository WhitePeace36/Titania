/*
 * Hunt-13 Wave 4D Regression Test (H13M-6, H13M-10, H13M-11, H13M-13, H13M-15, H13M-20):
 *   1. H13M-6  : winmm_wave pump/waveOutGetPosition saturate at 0 when pad > copied_bytes
 *                (e.g. device-loss/reset handoff) instead of uint64_t underflow.
 *   2. H13M-10 : winmm_mci validates a->rate in [1000..384000] (no nAvgBytesPerSec overflow),
 *                allocates VideoDec scratch with +TT_OVERREAD, unrefs raw_avi AVFrame, guards
 *                swr/time_base.den, and uses OOM-safe TryBuf for pend.
 *   3. H13M-11 : winmm_mci AvSource recreates SwrContext on mid-stream audio format/rate/channel
 *                switches (e.g. stereo 44.1 kHz -> mono 32 kHz MP3) without crashing.
 *   4. H13M-13 : msacm MP3 decoder caps m->held at 16 MiB and handles huge ID3v2/unsynced input
 *                cleanly without unbounded growth or aborting.
 *   5. H13M-15 : winmm_wave & winmm_timer cached builtin lookups + lock-free WaveOutUse concurrent
 *                hot-path stress (waveOutGetPosition / waveOutWrite / waveOutClose / timeSetEvent).
 *   6. H13M-20 : winmm_joy 64-bit axis raw/span subtraction on full-range [-INT_MAX..INT_MAX] axes
 *                (no 32-bit signed overflow), plus midi_synth SysEx sanity.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}

static int write_all(const char *path, const void *buf, size_t len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(h, buf, (DWORD)len, &w, NULL) && w == (DWORD)len;
    CloseHandle(h);
    return ok ? 1 : 0;
}

static void make_temp_path(char *out, size_t cap, const char *name)
{
    char dir[MAX_PATH];
    DWORD n = GetTempPathA(sizeof dir, dir);
    if (!n || n >= sizeof dir) strcpy(dir, ".\\");
    snprintf(out, cap, "%sh13w4d_%lu_%s", dir, (unsigned long)GetCurrentProcessId(), name);
}

/* =========================================================================
 * 1. H13M-6: winmm_wave underflow on device-loss/reset handoff
 * ========================================================================= */
enum { AUDIO_UNPLUG = 1, AUDIO_PLUG = 2, AUDIO_LOSE_ALL = 18 };
static volatile LONG g_wom_done = 0;

static void CALLBACK h13m6_wave_cb(HWAVEOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == WOM_DONE) InterlockedIncrement(&g_wom_done);
}

static void test_h13m6_waveout_underflow(void)
{
    HMODULE mmd = LoadLibraryA("mmdevapi.dll");
    LONGLONG (WINAPI *hook)(int) = mmd ? (LONGLONG (WINAPI *)(int))GetProcAddress(mmd, "TitaniaAudioTest") : NULL;
    if (!hook) {
        printf("INFO: TitaniaAudioTest unavailable, running basic waveOut reset/pos check\n");
    }

    WAVEFORMATEX fmt = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    HWAVEOUT h = NULL;
    MMRESULT mr = waveOutOpen(&h, WAVE_MAPPER, &fmt, (DWORD_PTR)h13m6_wave_cb, 0, CALLBACK_FUNCTION);
    CHECK(mr == MMSYSERR_NOERROR && h != NULL, "waveOutOpen mr=%u", mr);
    if (mr != MMSYSERR_NOERROR || !h) return;

    static char silence[19200]; /* 100 ms */
    WAVEHDR hdrs[8];
    memset(hdrs, 0, sizeof hdrs);
    for (int i = 0; i < 8; i++) {
        hdrs[i].lpData = silence;
        hdrs[i].dwBufferLength = sizeof silence;
        CHECK(waveOutPrepareHeader(h, &hdrs[i], sizeof hdrs[i]) == MMSYSERR_NOERROR, "prepare %d", i);
    }

    for (int round = 0; round < 3; round++) {
        InterlockedExchange(&g_wom_done, 0);
        for (int i = 0; i < 6; i++) {
            mr = waveOutWrite(h, &hdrs[i], sizeof hdrs[i]);
            CHECK(mr == MMSYSERR_NOERROR, "write r=%d i=%d mr=%u", round, i, mr);
        }
        Sleep(25);
        if (hook) hook(round == 0 ? AUDIO_LOSE_ALL : AUDIO_UNPLUG);
        /* Immediately reset while device is lost/renewing, then query position repeatedly */
        mr = waveOutReset(h);
        CHECK(mr == MMSYSERR_NOERROR, "waveOutReset r=%d mr=%u", round, mr);
        for (int k = 0; k < 20; k++) {
            MMTIME ms = { TIME_SAMPLES, { 0 } };
            MMTIME mb = { TIME_BYTES, { 0 } };
            CHECK(waveOutGetPosition(h, &ms, sizeof ms) == MMSYSERR_NOERROR, "pos samples r=%d k=%d", round, k);
            CHECK(waveOutGetPosition(h, &mb, sizeof mb) == MMSYSERR_NOERROR, "pos bytes r=%d k=%d", round, k);
            CHECK(ms.u.sample < 480000u, "H13M-6 underflow samples=%u r=%d k=%d", ms.u.sample, round, k);
            CHECK(mb.u.cb < 1920000u, "H13M-6 underflow bytes=%u r=%d k=%d", mb.u.cb, round, k);
            Sleep(2);
        }
        /* Queue one buffer while lost/recovering: must not instantaneously fire WOM_DONE via underflow */
        InterlockedExchange(&g_wom_done, 0);
        CHECK(waveOutWrite(h, &hdrs[6], sizeof hdrs[6]) == MMSYSERR_NOERROR, "write after reset r=%d", round);
        Sleep(10);
        MMTIME m2 = { TIME_SAMPLES, { 0 } };
        CHECK(waveOutGetPosition(h, &m2, sizeof m2) == MMSYSERR_NOERROR, "pos2 r=%d", round);
        CHECK(m2.u.sample < 480000u, "H13M-6 post-write underflow samples=%u r=%d", m2.u.sample, round);
        if (hook && round > 0) hook(AUDIO_PLUG);
        CHECK(waveOutReset(h) == MMSYSERR_NOERROR, "reset end r=%d", round);
    }

    for (int i = 0; i < 8; i++)
        CHECK(waveOutUnprepareHeader(h, &hdrs[i], sizeof hdrs[i]) == MMSYSERR_NOERROR, "unprepare %d", i);
    CHECK(waveOutClose(h) == MMSYSERR_NOERROR, "waveOutClose");
}

/* =========================================================================
 * 2. H13M-10: MCI a->rate bounds [1000..384000] + raw AVI (TT_OVERREAD + av_frame_unref)
 * ========================================================================= */
static void make_au_file(const char *path, uint32_t sample_rate, uint32_t channels)
{
    uint8_t buf[24 + 4096];
    memset(buf, 0, sizeof buf);
    memcpy(buf, ".snd", 4);
    wr_be32(buf + 4, 24);          /* data offset */
    wr_be32(buf + 8, 4096);        /* data size */
    wr_be32(buf + 12, 3);          /* 16-bit linear PCM */
    wr_be32(buf + 16, sample_rate);
    wr_be32(buf + 20, channels);
    CHECK(write_all(path, buf, sizeof buf), "write au %s", path);
}

static void make_raw_rgb24_avi(const char *path, uint32_t w, uint32_t h, uint32_t nframes)
{
    /* Minimal valid RIFF AVI with 1 uncompressed 24-bit BI_RGB video stream (odd width tests TT_OVERREAD) */
    uint32_t stride = (w * 3 + 3u) & ~3u;
    uint32_t fsz = stride * h;
    uint32_t avih_sz = 56;
    uint32_t strh_sz = 56;
    uint32_t strf_sz = 40;
    uint32_t strl_data = 4 + (8 + strh_sz) + (8 + strf_sz);
    uint32_t hdrl_data = 4 + (8 + avih_sz) + (8 + strl_data);
    uint32_t movi_data = 4 + nframes * (8 + fsz);
    uint32_t riff_data = 4 + (8 + hdrl_data) + (8 + movi_data);
    size_t total = 8 + riff_data;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    CHECK(buf != NULL, "calloc avi");
    if (!buf) return;
    uint8_t *p = buf;
    memcpy(p, "RIFF", 4); wr_le32(p + 4, riff_data); memcpy(p + 8, "AVI ", 4); p += 12;
    /* LIST hdrl */
    memcpy(p, "LIST", 4); wr_le32(p + 4, hdrl_data); memcpy(p + 8, "hdrl", 4); p += 12;
    /* avih */
    memcpy(p, "avih", 4); wr_le32(p + 4, avih_sz); p += 8;
    wr_le32(p + 0, 40000);         /* dwMicroSecPerFrame (25 fps) */
    wr_le32(p + 4, fsz * 25);      /* dwMaxBytesPerSec */
    wr_le32(p + 12, 0x10);         /* dwFlags */
    wr_le32(p + 16, nframes);      /* dwTotalFrames */
    wr_le32(p + 24, 1);            /* dwStreams */
    wr_le32(p + 28, fsz);          /* dwSuggestedBufferSize */
    wr_le32(p + 32, w);            /* dwWidth */
    wr_le32(p + 36, h);            /* dwHeight */
    p += avih_sz;
    /* LIST strl */
    memcpy(p, "LIST", 4); wr_le32(p + 4, strl_data); memcpy(p + 8, "strl", 4); p += 12;
    /* strh */
    memcpy(p, "strh", 4); wr_le32(p + 4, strh_sz); p += 8;
    memcpy(p + 0, "vids", 4);
    memcpy(p + 4, "DIB ", 4);
    wr_le32(p + 20, 1);            /* dwScale */
    wr_le32(p + 24, 25);           /* dwRate */
    wr_le32(p + 32, nframes);      /* dwLength */
    wr_le32(p + 36, fsz);          /* dwSuggestedBufferSize */
    wr_le16(p + 52, (uint16_t)w);
    wr_le16(p + 54, (uint16_t)h);
    p += strh_sz;
    /* strf (BITMAPINFOHEADER) */
    memcpy(p, "strf", 4); wr_le32(p + 4, strf_sz); p += 8;
    wr_le32(p + 0, 40);            /* biSize */
    wr_le32(p + 4, w);             /* biWidth */
    wr_le32(p + 8, h);             /* biHeight */
    wr_le16(p + 12, 1);            /* biPlanes */
    wr_le16(p + 14, 24);           /* biBitCount */
    wr_le32(p + 16, 0);            /* BI_RGB */
    wr_le32(p + 20, fsz);          /* biSizeImage */
    p += strf_sz;
    /* LIST movi */
    memcpy(p, "LIST", 4); wr_le32(p + 4, movi_data); memcpy(p + 8, "movi", 4); p += 12;
    for (uint32_t i = 0; i < nframes; i++) {
        memcpy(p, "00db", 4); wr_le32(p + 4, fsz); p += 8;
        memset(p, (int)(0x20 + i * 0x30), fsz);
        p += fsz;
    }
    CHECK(write_all(path, buf, total), "write avi %s", path);
    free(buf);
}

static void test_h13m10_mci_rate_and_raw_avi(void)
{
    char path[MAX_PATH], cmd[MAX_PATH + 128], ret[128];
    const uint32_t bad_rates[] = { 500u, 500000u, 0x40000000u };
    for (int i = 0; i < 3; i++) {
        char name[32];
        snprintf(name, sizeof name, "badrate_%d.au", i);
        make_temp_path(path, sizeof path, name);
        make_au_file(path, bad_rates[i], 2);
        snprintf(cmd, sizeof cmd, "open \"%s\" type mpegvideo alias badau%d", path, i);
        MCIERROR e = mciSendStringA(cmd, ret, sizeof ret, NULL);
        CHECK(e != 0, "H13M-10 rate=%u must be rejected by load_media (got err=%lu)", bad_rates[i], (unsigned long)e);
        if (e == 0) {
            snprintf(cmd, sizeof cmd, "close badau%d", i);
            mciSendStringA(cmd, ret, sizeof ret, NULL);
        }
        DeleteFileA(path);
    }

    /* Raw uncompressed RGB24 AVI with odd width (37x16) to exercise TT_OVERREAD & av_frame_unref */
    make_temp_path(path, sizeof path, "raw37.avi");
    make_raw_rgb24_avi(path, 37, 16, 4);
    snprintf(cmd, sizeof cmd, "open \"%s\" type avivideo alias raw37", path);
    MCIERROR e = mciSendStringA(cmd, ret, sizeof ret, NULL);
    CHECK(e == 0, "H13M-10 raw AVI open err=%lu", (unsigned long)e);
    if (e == 0) {
        CHECK(mciSendStringA("step raw37 by 1", ret, sizeof ret, NULL) == 0, "raw AVI step 1");
        CHECK(mciSendStringA("step raw37 by 2", ret, sizeof ret, NULL) == 0, "raw AVI step 2");
        CHECK(mciSendStringA("seek raw37 to start", ret, sizeof ret, NULL) == 0, "raw AVI seek start");
        CHECK(mciSendStringA("step raw37 by 1", ret, sizeof ret, NULL) == 0, "raw AVI step after seek");
        CHECK(mciSendStringA("close raw37", ret, sizeof ret, NULL) == 0, "raw AVI close");
    }
    DeleteFileA(path);
}

/* =========================================================================
 * 3. H13M-11: MCI mid-stream audio channel & sample-rate switch (MP3)
 * ========================================================================= */
static void test_h13m11_mci_midstream_switch(void)
{
    /* Build an MP3 stream that starts MPEG-1 L3 44.1 kHz STEREO (6 frames x 417B),
     * then switches mid-stream to MPEG-1 L3 32 kHz MONO (6 frames x 576B),
     * then switches back to 44.1 kHz STEREO (6 frames x 417B).
     * Without H13M-11, decoding a 1-ch planar frame into a 2-ch SwrContext crashes in swr_convert! */
    const size_t f_st = 417, f_mo = 576;
    const int n_each = 6;
    size_t total = (size_t)n_each * (f_st + f_mo + f_st);
    uint8_t *buf = (uint8_t *)calloc(1, total);
    CHECK(buf != NULL, "calloc switch mp3");
    if (!buf) return;
    size_t off = 0;
    /* Stereo 44100 Hz 128 kbps: FF FB 90 00 (mode=0 stereo, frame=417B) */
    for (int i = 0; i < n_each; i++, off += f_st) memcpy(buf + off, "\xFF\xFB\x90\x00", 4);
    /* Mono 32000 Hz 128 kbps: FF FB 98 C0 (sri=2 -> 32000, mode=3 -> mono, frame=144*128000/32000=576B) */
    for (int i = 0; i < n_each; i++, off += f_mo) memcpy(buf + off, "\xFF\xFB\x98\xC0", 4);
    /* Back to stereo 44100 Hz */
    for (int i = 0; i < n_each; i++, off += f_st) memcpy(buf + off, "\xFF\xFB\x90\x00", 4);

    char path[MAX_PATH], cmd[MAX_PATH + 128], ret[128];
    make_temp_path(path, sizeof path, "switch.mp3");
    CHECK(write_all(path, buf, total), "write switch.mp3");
    free(buf);

    snprintf(cmd, sizeof cmd, "open \"%s\" type mpegvideo alias swmp3", path);
    MCIERROR e = mciSendStringA(cmd, ret, sizeof ret, NULL);
    CHECK(e == 0, "H13M-11 open switch.mp3 err=%lu", (unsigned long)e);
    if (e == 0) {
        CHECK(mciSendStringA("play swmp3 wait", ret, sizeof ret, NULL) == 0, "H13M-11 play switch.mp3 wait");
        CHECK(mciSendStringA("seek swmp3 to start", ret, sizeof ret, NULL) == 0, "H13M-11 seek start");
        CHECK(mciSendStringA("play swmp3 from 0 to 120 wait", ret, sizeof ret, NULL) == 0, "H13M-11 replay after seek");
        CHECK(mciSendStringA("close swmp3", ret, sizeof ret, NULL) == 0, "H13M-11 close");
    }
    DeleteFileA(path);
}

/* =========================================================================
 * 4. H13M-13: MSACM MP3 m->held cap & huge ID3v2 / unsynced stream safety
 * ========================================================================= */
static void test_h13m13_msacm_mp3_cap(void)
{
    MPEGLAYER3WAVEFORMAT mp3f;
    memset(&mp3f, 0, sizeof mp3f);
    mp3f.wfx.wFormatTag = WAVE_FORMAT_MPEGLAYER3;
    mp3f.wfx.nChannels = 2;
    mp3f.wfx.nSamplesPerSec = 44100;
    mp3f.wfx.nAvgBytesPerSec = 16000;
    mp3f.wfx.nBlockAlign = 1;
    mp3f.wfx.wBitsPerSample = 0;
    mp3f.wfx.cbSize = MPEGLAYER3_WFX_EXTRA_BYTES;
    mp3f.wID = MPEGLAYER3_ID_MPEG;
    mp3f.fdwFlags = MPEGLAYER3_FLAG_PADDING_OFF;
    mp3f.nBlockSize = 417;
    mp3f.nFramesPerBlock = 1;
    mp3f.nCodecDelay = 1393;

    WAVEFORMATEX pcmf = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    HACMSTREAM hs = NULL;
    MMRESULT mr = acmStreamOpen(&hs, NULL, &mp3f.wfx, &pcmf, NULL, 0, 0, 0);
    CHECK(mr == MMSYSERR_NOERROR && hs != NULL, "acmStreamOpen MP3 mr=%u", mr);
    if (mr != MMSYSERR_NOERROR || !hs) return;

    /* Case A: 256 MiB claimed ID3v2 header + 4 valid MP3 frames */
    const size_t src_cap = 1u << 20;
    const size_t dst_cap = 65536;
    BYTE *src = (BYTE *)malloc(src_cap);
    BYTE *dst = (BYTE *)malloc(dst_cap);
    CHECK(src && dst, "malloc msacm bufs");
    if (src && dst) {
        memset(src, 0, 10 + 4 * 417);
        memcpy(src, "ID3\x03\x00\x00\x7f\x7f\x7f\x7f", 10);
        for (int i = 0; i < 4; i++) memcpy(src + 10 + i * 417, "\xFF\xFB\x90\x00", 4);

        ACMSTREAMHEADER ash;
        memset(&ash, 0, sizeof ash);
        ash.cbStruct = sizeof ash;
        ash.pbSrc = src;
        ash.cbSrcLength = (DWORD)(10 + 4 * 417);
        ash.pbDst = dst;
        ash.cbDstLength = (DWORD)dst_cap;
        CHECK(acmStreamPrepareHeader(hs, &ash, 0) == MMSYSERR_NOERROR, "acm prep A");
        CHECK(acmStreamConvert(hs, &ash, ACM_STREAMCONVERTF_START) == MMSYSERR_NOERROR, "acm convert ID3");
        CHECK(ash.cbDstLengthUsed > 0, "H13M-13 ID3+MP3 decoded %lu bytes", (unsigned long)ash.cbDstLengthUsed);
        CHECK(acmStreamUnprepareHeader(hs, &ash, 0) == MMSYSERR_NOERROR, "acm unprep A");

        /* Case B: 17 MiB of unsynced garbage followed by 4 valid MP3 frames */
        memset(src, 0xAA, src_cap);
        memset(&ash, 0, sizeof ash);
        ash.cbStruct = sizeof ash;
        ash.pbSrc = src;
        ash.cbSrcLength = (DWORD)src_cap;
        ash.pbDst = dst;
        ash.cbDstLength = (DWORD)dst_cap;
        CHECK(acmStreamPrepareHeader(hs, &ash, 0) == MMSYSERR_NOERROR, "acm prep B");
        for (int i = 0; i < 17; i++) {
            ash.cbSrcLength = (DWORD)src_cap;
            ash.cbSrcLengthUsed = 0;
            ash.cbDstLengthUsed = 0;
            mr = acmStreamConvert(hs, &ash, i == 0 ? ACM_STREAMCONVERTF_START : 0);
            CHECK(mr == MMSYSERR_NOERROR, "H13M-13 unsynced chunk %d mr=%u", i, mr);
        }
        /* Trailing valid frames must still sync and decode cleanly */
        memset(src, 0, 4 * 417);
        for (int i = 0; i < 4; i++) memcpy(src + i * 417, "\xFF\xFB\x90\x00", 4);
        ash.cbSrcLength = (DWORD)(4 * 417);
        ash.cbSrcLengthUsed = 0;
        ash.cbDstLengthUsed = 0;
        CHECK(acmStreamConvert(hs, &ash, 0) == MMSYSERR_NOERROR, "H13M-13 post-garbage convert");
        CHECK(ash.cbDstLengthUsed > 0, "H13M-13 post-garbage decoded %lu bytes", (unsigned long)ash.cbDstLengthUsed);
        CHECK(acmStreamUnprepareHeader(hs, &ash, 0) == MMSYSERR_NOERROR, "acm unprep B");
    }
    free(src);
    free(dst);
    CHECK(acmStreamClose(hs, 0) == MMSYSERR_NOERROR, "acmStreamClose");
}

/* =========================================================================
 * 5. H13M-15: WaveOutUse concurrent hot-path stress + winmm_timer caching
 * ========================================================================= */
typedef struct {
    HWAVEOUT h;
    volatile LONG *stop;
    LONG iters;
} WaveStressArg;

static DWORD WINAPI wave_pos_reader(void *p)
{
    WaveStressArg *a = (WaveStressArg *)p;
    LONG n = 0;
    while (!InterlockedCompareExchange(a->stop, 0, 0)) {
        MMTIME t = { TIME_SAMPLES, { 0 } };
        MMRESULT r = waveOutGetPosition(a->h, &t, sizeof t);
        if (r != MMSYSERR_NOERROR && r != MMSYSERR_INVALHANDLE) {
            CHECK(0, "H13M-15 unexpected waveOutGetPosition err=%u", r);
            break;
        }
        UINT id = 0;
        r = waveOutGetID(a->h, &id);
        if (r != MMSYSERR_NOERROR && r != MMSYSERR_INVALHANDLE) {
            CHECK(0, "H13M-15 unexpected waveOutGetID err=%u", r);
            break;
        }
        n++;
    }
    a->iters = n;
    return 0;
}

static volatile LONG g_timer_ticks = 0;
static void CALLBACK h13m15_timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR d1, DWORD_PTR d2)
{
    (void)id; (void)msg; (void)user; (void)d1; (void)d2;
    InterlockedIncrement(&g_timer_ticks);
}

static void test_h13m15_wave_and_timer(void)
{
    /* Invalid handle check */
    MMTIME inv = { TIME_SAMPLES, { 0 } };
    CHECK(waveOutGetPosition((HWAVEOUT)(ULONG_PTR)0x123456, &inv, sizeof inv) == MMSYSERR_INVALHANDLE, "invalid handle pos");
    CHECK(waveOutGetPosition((HWAVEOUT)(ULONG_PTR)1, &inv, sizeof inv) == MMSYSERR_INVALHANDLE, "small invalid handle pos");

    WAVEFORMATEX fmt = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    HWAVEOUT h = NULL;
    CHECK(waveOutOpen(&h, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && h, "stress waveOutOpen");
    if (h) {
        volatile LONG stop = 0;
        WaveStressArg args[3];
        HANDLE th[3];
        for (int i = 0; i < 3; i++) {
            args[i].h = h; args[i].stop = &stop; args[i].iters = 0;
            th[i] = CreateThread(NULL, 0, wave_pos_reader, &args[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread %d", i);
        }
        static char buf[9600];
        WAVEHDR wh;
        memset(&wh, 0, sizeof wh);
        wh.lpData = buf; wh.dwBufferLength = sizeof buf;
        CHECK(waveOutPrepareHeader(h, &wh, sizeof wh) == MMSYSERR_NOERROR, "stress prep");
        CHECK(waveOutWrite(h, &wh, sizeof wh) == MMSYSERR_NOERROR, "stress write");
        /* Close while playing must return WAVERR_STILLPLAYING and not break readers */
        CHECK(waveOutClose(h) == WAVERR_STILLPLAYING, "stress close while playing");
        Sleep(20);
        CHECK(waveOutPause(h) == MMSYSERR_NOERROR, "stress pause");
        CHECK(waveOutRestart(h) == MMSYSERR_NOERROR, "stress restart");
        CHECK(waveOutReset(h) == MMSYSERR_NOERROR, "stress reset");
        CHECK(waveOutUnprepareHeader(h, &wh, sizeof wh) == MMSYSERR_NOERROR, "stress unprep");
        /* Close while readers are still hammering waveOutGetPosition/waveOutGetID */
        CHECK(waveOutClose(h) == MMSYSERR_NOERROR, "stress close concurrent");
        InterlockedExchange(&stop, 1);
        for (int i = 0; i < 3; i++) {
            if (th[i]) {
                CHECK(WaitForSingleObject(th[i], 2000) == WAIT_OBJECT_0, "join %d", i);
                CloseHandle(th[i]);
                CHECK(args[i].iters > 0, "reader %d ran %ld iters", i, args[i].iters);
            }
        }
    }

    /* winmm_timer: cached shutting_down()/period_ref() across rapid create/fire/kill */
    InterlockedExchange(&g_timer_ticks, 0);
    UINT tid = timeSetEvent(5, 1, h13m15_timer_cb, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
    CHECK(tid != 0, "timeSetEvent periodic");
    for (int i = 0; i < 50 && InterlockedCompareExchange(&g_timer_ticks, 0, 0) < 3; i++) Sleep(5);
    CHECK(InterlockedCompareExchange(&g_timer_ticks, 0, 0) >= 3, "timer fired %ld times", g_timer_ticks);
    CHECK(timeKillEvent(tid) == TIMERR_NOERROR, "timeKillEvent sync");
    for (int i = 0; i < 16; i++) {
        UINT t2 = timeSetEvent(20, 1, h13m15_timer_cb, 0, TIME_ONESHOT | TIME_KILL_SYNCHRONOUS);
        CHECK(t2 != 0, "timeSetEvent churn %d", i);
        if (t2) CHECK(timeKillEvent(t2) == TIMERR_NOERROR, "timeKillEvent churn %d", i);
    }
}

/* =========================================================================
 * 6. H13M-20: winmm_joy 64-bit full-range axis span + midi_synth SysEx sanity
 * ========================================================================= */
static void test_h13m20_joy_and_midi(void)
{
    /* Wait briefly for synthetic full-range pad if TITANIA_INPUT_DIR is provided */
    if (GetEnvironmentVariableA("H13_HAVE_JOY", NULL, 0) > 0) {
        JOYCAPSW caps;
        UINT rc = JOYERR_UNPLUGGED;
        for (int i = 0; i < 60; i++) {
            memset(&caps, 0, sizeof caps);
            rc = joyGetDevCapsW(0, &caps, sizeof caps);
            if (rc == JOYERR_NOERROR) break;
            Sleep(15);
        }
        CHECK(rc == JOYERR_NOERROR, "H13M-20 joyGetDevCapsW rc=%u", rc);
        if (rc == JOYERR_NOERROR) {
            /* Poll until initial EV_ABS events arrive */
            JOYINFOEX ji;
            DWORD xpos = 0, ypos = 0;
            for (int i = 0; i < 60; i++) {
                memset(&ji, 0, sizeof ji);
                ji.dwSize = sizeof ji;
                ji.dwFlags = JOY_RETURNX | JOY_RETURNY;
                rc = joyGetPosEx(0, &ji);
                if (rc == JOYERR_NOERROR) {
                    xpos = ji.dwXpos; ypos = ji.dwYpos;
                    if (xpos == 65535 && ypos == 0) break;
                }
                Sleep(15);
            }
            CHECK(rc == JOYERR_NOERROR, "H13M-20 joyGetPosEx rc=%u", rc);
            CHECK(xpos == 65535u, "H13M-20 full-range X expected 65535, got %lu (32-bit span overflow!)", (unsigned long)xpos);
            CHECK(ypos == 0u, "H13M-20 full-range Y expected 0, got %lu (32-bit span overflow!)", (unsigned long)ypos);

            memset(&ji, 0, sizeof ji);
            ji.dwSize = sizeof ji;
            ji.dwFlags = JOY_RETURNX | JOY_RETURNY | JOY_RETURNRAWDATA;
            CHECK(joyGetPosEx(0, &ji) == JOYERR_NOERROR, "H13M-20 joyGetPosEx raw");
            CHECK(ji.dwXpos == 0xFFFFFFFEu, "H13M-20 raw X expected 0xFFFFFFFE, got 0x%08lX", (unsigned long)ji.dwXpos);
            CHECK(ji.dwYpos == 0u, "H13M-20 raw Y expected 0, got 0x%08lX", (unsigned long)ji.dwYpos);
        }
    }

    /* MIDI SysEx sanity */
    HMIDIOUT mo = NULL;
    MMRESULT mr = midiOutOpen(&mo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
    if (mr == MMSYSERR_NOERROR && mo) {
        static BYTE sysex[] = { 0xF0, 0x7E, 0x7F, 0x09, 0x01, 0xF7 };
        MIDIHDR mh;
        memset(&mh, 0, sizeof mh);
        mh.lpData = (LPSTR)sysex;
        mh.dwBufferLength = sizeof sysex;
        CHECK(midiOutPrepareHeader(mo, &mh, sizeof mh) == MMSYSERR_NOERROR, "midi prep");
        CHECK(midiOutLongMsg(mo, &mh, sizeof mh) == MMSYSERR_NOERROR, "midi sysex");
        CHECK(midiOutUnprepareHeader(mo, &mh, sizeof mh) == MMSYSERR_NOERROR, "midi unprep");
        CHECK(midiOutClose(mo) == MMSYSERR_NOERROR, "midi close");
    }
}

int main(void)
{
    test_h13m6_waveout_underflow();
    test_h13m10_mci_rate_and_raw_avi();
    test_h13m11_mci_midstream_switch();
    test_h13m13_msacm_mp3_cap();
    test_h13m15_wave_and_timer();
    test_h13m20_joy_and_midi();

    if (g_fails) {
        printf("TEST_H13_W4D_WINMM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W4D_WINMM_1440 OK\n");
    return 0;
}
