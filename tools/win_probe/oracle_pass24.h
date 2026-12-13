/*
 * oracle_pass24.h: Oracle Pass 24 — Headless Multimedia & Legacy Graphics
 *
 *   p24.acm.*       msacm32.dll (version, metrics, enum, suggest, PCM<->u-law/A-law streams)
 *   p24.vfw.*       avifil32.dll (AVI create/write/read roundtrip) + msvfw32.dll (IC/DrawDib)
 *   p24.dshow.*     quartz.dll (FilterGraph, DevEnum, FilterMapper2, MemAllocator) + msdmo.dll
 *   p24.dmusic.*    dmusic/dmloader/dmime/dmsynth (CoCreateInstance, Loader, Segment)
 *   p24.audio.*     xaudio2_9/8.dll (voices, XAPO, dB math) + dsound.dll (device, buffers, FX)
 *   p24.d3d10.*     d3d10.dll + d3d10_1.dll (WARP device, buffers, tex2d map, state dedup, formats)
 *   p24.legacygfx.* ddraw.dll (clipper, palette, offscreen surface) + d3drm.dll (scene/mesh)
 *   p24.d2d1.*      d2d1.dll (matrix math, brushes, layers/clip, D2D 1.1 effects + readback)
 *   p24.dwrite.*    dwrite.dll (FontFace metrics, glyph outlines, typography, custom loaders)
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass24_all()
 */

#define P24_MISSING 0xDEADFEEDu
#define P24_VTBL(p) (*(void ***)(p))
#define P24_M(p, slot, ret, args) ((ret (WINAPI *) args)(P24_VTBL(p)[slot]))
#define P24_FN(dll, ret, name, args) ret (WINAPI *name##_) args = (ret (WINAPI *) args)gpa(dll, #name)
#define P24_FOURCC(a,b,c,d) ((DWORD)(BYTE)(a) | ((DWORD)(BYTE)(b) << 8) | ((DWORD)(BYTE)(c) << 16) | ((DWORD)(BYTE)(d) << 24))

static void p24_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}

static void p24_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P24_M(p, 2, ULONG, (void *))(p);
    }
}

static HRESULT p24_qi(void *obj, const GUID *iid, void **out)
{
    if (!obj || !out) return (HRESULT)0x80070057u;
    *out = NULL;
    return P24_M(obj, 0, HRESULT, (void *, const GUID *, void **))(obj, iid, out);
}

static float p24_fabsf(float x) { return x < 0.0f ? -x : x; }

static int p24_nearf(float a, float b, float eps) { return p24_fabsf(a - b) <= eps; }

static int p24_guid_eq(const GUID *a, const GUID *b) { return memcmp(a, b, sizeof(GUID)) == 0; }

static const GUID p24_iid_unknown = {0x00000000,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p24_guid_null   = {0x00000000,0x0000,0x0000,{0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}};
static const GUID p24_guid_bogus  = {0xDEAD2424,0x2424,0x4242,{0x81,0x24,0x01,0x02,0x03,0x04,0x05,0x06}};

typedef HRESULT (WINAPI *p24_CoInitEx_fn)(void *, DWORD);
typedef void    (WINAPI *p24_CoUninit_fn)(void);
typedef HRESULT (WINAPI *p24_CoCreate_fn)(const GUID *, void *, DWORD, const GUID *, void **);

/* Packed audio structs (exact Windows SDK packing for x64 & x86) */
#pragma pack(push, 1)
typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} P24_WAVEFORMATEX;

typedef struct {
    P24_WAVEFORMATEX wfx;
    BYTE extra[64];
} P24_WFX_BUF;

typedef struct {
    DWORD     cbStruct;
    DWORD     fdwStatus;
    DWORD_PTR dwUser;
    BYTE     *pbSrc;
    DWORD     cbSrcLength;
    DWORD     cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    BYTE     *pbDst;
    DWORD     cbDstLength;
    DWORD     cbDstLengthUsed;
    DWORD_PTR dwDstUser;
#ifdef _WIN64
    DWORD     dwReservedDriver[15];
#else
    DWORD     dwReservedDriver[10];
#endif
} P24_ACMSTREAMHEADER;

typedef struct {
    UINT32      Flags;
    UINT32      AudioBytes;
    const BYTE *pAudioData;
    UINT32      PlayBegin;
    UINT32      PlayLength;
    UINT32      LoopBegin;
    UINT32      LoopLength;
    UINT32      LoopCount;
    void       *pContext;
} P24_XAUDIO2_BUFFER;

typedef struct {
    void  *pCurrentBufferContext;
    UINT32 BuffersQueued;
    UINT64 SamplesPlayed;
} P24_XAUDIO2_VOICE_STATE;
#pragma pack(pop)

static void p24_fill_pcm_wfx(P24_WAVEFORMATEX *w, WORD ch, DWORD rate, WORD bits)
{
    memset(w, 0, sizeof(*w));
    w->wFormatTag = 1; /* WAVE_FORMAT_PCM */
    w->nChannels = ch;
    w->nSamplesPerSec = rate;
    w->wBitsPerSample = bits;
    w->nBlockAlign = (WORD)(ch * (bits / 8));
    w->nAvgBytesPerSec = rate * w->nBlockAlign;
    w->cbSize = 0;
}

/* ================================================================== 1. p24.acm.* */

typedef BOOL (CALLBACK *p24_acm_enum_cb)(HANDLE hadid, DWORD_PTR dwInstance, DWORD fdwSupport);

typedef struct {
    int count;
    int stop_after;
} P24_ACM_ENUM_CTX;

static BOOL CALLBACK p24_acm_cb(HANDLE hadid, DWORD_PTR dwInstance, DWORD fdwSupport)
{
    P24_ACM_ENUM_CTX *c = (P24_ACM_ENUM_CTX *)(uintptr_t)dwInstance;
    (void)hadid; (void)fdwSupport;
    c->count++;
    if (c->stop_after > 0 && c->count >= c->stop_after) return FALSE;
    return TRUE;
}

static void probe_p24_acm(void)
{
    P24_FN("msacm32.dll", DWORD, acmGetVersion, (void));
    P24_FN("msacm32.dll", UINT,  acmMetrics, (HANDLE, UINT, void *));
    P24_FN("msacm32.dll", UINT,  acmDriverEnum, (p24_acm_enum_cb, DWORD_PTR, DWORD));
    P24_FN("msacm32.dll", UINT,  acmFormatSuggest, (HANDLE, P24_WAVEFORMATEX *, P24_WAVEFORMATEX *, DWORD, DWORD));
    P24_FN("msacm32.dll", UINT,  acmStreamOpen, (HANDLE *, HANDLE, P24_WAVEFORMATEX *, P24_WAVEFORMATEX *, void *, DWORD_PTR, DWORD_PTR, DWORD));
    P24_FN("msacm32.dll", UINT,  acmStreamClose, (HANDLE, DWORD));
    P24_FN("msacm32.dll", UINT,  acmStreamSize, (HANDLE, DWORD, DWORD *, DWORD));
    P24_FN("msacm32.dll", UINT,  acmStreamPrepareHeader, (HANDLE, P24_ACMSTREAMHEADER *, DWORD));
    P24_FN("msacm32.dll", UINT,  acmStreamUnprepareHeader, (HANDLE, P24_ACMSTREAMHEADER *, DWORD));
    P24_FN("msacm32.dll", UINT,  acmStreamConvert, (HANDLE, P24_ACMSTREAMHEADER *, DWORD));

    PROBE_BEGIN("p24.acm.get_version");
        if (!acmGetVersion_) _ret = P24_MISSING;
        else {
            DWORD v = acmGetVersion_();
            _ret = ((v >> 24) >= 4) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.metrics.count_drivers");
        if (!acmMetrics_) _ret = P24_MISSING;
        else {
            DWORD cnt = 0;
            UINT rc = acmMetrics_(NULL, 1 /* ACM_METRIC_COUNT_DRIVERS */, &cnt);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "gt0=%d", cnt > 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.metrics.max_size_format");
        if (!acmMetrics_) _ret = P24_MISSING;
        else {
            DWORD sz = 0;
            UINT rc = acmMetrics_(NULL, 50 /* ACM_METRIC_MAX_SIZE_FORMAT */, &sz);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "ge18=%d", sz >= 18 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.metrics.null_out");
        if (!acmMetrics_) _ret = P24_MISSING;
        else { _ret = acmMetrics_(NULL, 1, NULL); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.acm.metrics.bad_metric");
        if (!acmMetrics_) _ret = P24_MISSING;
        else { DWORD v = 0; _ret = acmMetrics_(NULL, 99999, &v); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.acm.driver_enum.basic");
        if (!acmDriverEnum_) _ret = P24_MISSING;
        else {
            P24_ACM_ENUM_CTX ctx = { 0, 0 };
            UINT rc = acmDriverEnum_(p24_acm_cb, (DWORD_PTR)(uintptr_t)&ctx, 0);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "gt0=%d", ctx.count > 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.driver_enum.stop_early");
        if (!acmDriverEnum_) _ret = P24_MISSING;
        else {
            P24_ACM_ENUM_CTX ctx = { 0, 1 };
            UINT rc = acmDriverEnum_(p24_acm_cb, (DWORD_PTR)(uintptr_t)&ctx, 0);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "cnt=%d", ctx.count);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.driver_enum.null_cb");
        if (!acmDriverEnum_) _ret = P24_MISSING;
        else { _ret = acmDriverEnum_(NULL, 0, 0); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    P24_WFX_BUF src44, src8, src22, dst;
    memset(&src44, 0, sizeof(src44));
    memset(&src8, 0, sizeof(src8));
    memset(&src22, 0, sizeof(src22));
    p24_fill_pcm_wfx(&src44.wfx, 2, 44100, 16);
    p24_fill_pcm_wfx(&src8.wfx,  1, 8000,  16);
    p24_fill_pcm_wfx(&src22.wfx, 1, 22050, 16);

    PROBE_BEGIN("p24.acm.suggest.pcm_22k");
        if (!acmFormatSuggest_) _ret = P24_MISSING;
        else {
            memset(&dst, 0, sizeof(dst));
            dst.wfx.wFormatTag = 1;
            dst.wfx.nSamplesPerSec = 22050;
            UINT rc = acmFormatSuggest_(NULL, &src44.wfx, &dst.wfx, sizeof(dst), 0x00010000u | 0x00040000u);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (rc == 0 && dst.wfx.wFormatTag == 1 && dst.wfx.nSamplesPerSec == 22050 &&
                 dst.wfx.nChannels == 2 && dst.wfx.wBitsPerSample == 16) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    P24_WFX_BUF mulaw_fmt, alaw_fmt;
    memset(&mulaw_fmt, 0, sizeof(mulaw_fmt));
    memset(&alaw_fmt, 0, sizeof(alaw_fmt));

    PROBE_BEGIN("p24.acm.suggest.mulaw");
        if (!acmFormatSuggest_) _ret = P24_MISSING;
        else {
            mulaw_fmt.wfx.wFormatTag = 7; /* WAVE_FORMAT_MULAW */
            UINT rc = acmFormatSuggest_(NULL, &src8.wfx, &mulaw_fmt.wfx, sizeof(mulaw_fmt), 0x00010000u);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (rc == 0 && mulaw_fmt.wfx.wFormatTag == 7 && mulaw_fmt.wfx.nSamplesPerSec == 8000 &&
                 mulaw_fmt.wfx.nChannels == 1 && mulaw_fmt.wfx.wBitsPerSample == 8) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.suggest.alaw");
        if (!acmFormatSuggest_) _ret = P24_MISSING;
        else {
            alaw_fmt.wfx.wFormatTag = 6; /* WAVE_FORMAT_ALAW */
            UINT rc = acmFormatSuggest_(NULL, &src8.wfx, &alaw_fmt.wfx, sizeof(alaw_fmt), 0x00010000u);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (rc == 0 && alaw_fmt.wfx.wFormatTag == 6 && alaw_fmt.wfx.nSamplesPerSec == 8000 &&
                 alaw_fmt.wfx.nChannels == 1 && alaw_fmt.wfx.wBitsPerSample == 8) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.suggest.ima_adpcm");
        if (!acmFormatSuggest_) _ret = P24_MISSING;
        else {
            memset(&dst, 0, sizeof(dst));
            dst.wfx.wFormatTag = 0x0011; /* WAVE_FORMAT_IMA_ADPCM */
            UINT rc = acmFormatSuggest_(NULL, &src22.wfx, &dst.wfx, sizeof(dst), 0x00010000u);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (rc == 0 && dst.wfx.wFormatTag == 0x0011 && dst.wfx.wBitsPerSample == 4 &&
                 dst.wfx.nChannels == 1) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.suggest.bad_tag");
        if (!acmFormatSuggest_) _ret = P24_MISSING;
        else {
            memset(&dst, 0, sizeof(dst));
            dst.wfx.wFormatTag = 0xBEEFu;
            _ret = acmFormatSuggest_(NULL, &src8.wfx, &dst.wfx, sizeof(dst), 0x00010000u);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.suggest.null_src");
        if (!acmFormatSuggest_) _ret = P24_MISSING;
        else {
            memset(&dst, 0, sizeof(dst));
            _ret = acmFormatSuggest_(NULL, NULL, &dst.wfx, sizeof(dst), 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    /* Ensure deterministic G.711 formats even if suggest failed */
    if (mulaw_fmt.wfx.nBlockAlign == 0) {
        mulaw_fmt.wfx.wFormatTag = 7; mulaw_fmt.wfx.nChannels = 1;
        mulaw_fmt.wfx.nSamplesPerSec = 8000; mulaw_fmt.wfx.nAvgBytesPerSec = 8000;
        mulaw_fmt.wfx.nBlockAlign = 1; mulaw_fmt.wfx.wBitsPerSample = 8; mulaw_fmt.wfx.cbSize = 0;
    }
    if (alaw_fmt.wfx.nBlockAlign == 0) {
        alaw_fmt.wfx.wFormatTag = 6; alaw_fmt.wfx.nChannels = 1;
        alaw_fmt.wfx.nSamplesPerSec = 8000; alaw_fmt.wfx.nAvgBytesPerSec = 8000;
        alaw_fmt.wfx.nBlockAlign = 1; alaw_fmt.wfx.wBitsPerSample = 8; alaw_fmt.wfx.cbSize = 0;
    }

    PROBE_BEGIN("p24.acm.stream.open_query_mulaw");
        if (!acmStreamOpen_) _ret = P24_MISSING;
        else {
            _ret = acmStreamOpen_(NULL, NULL, &src8.wfx, &mulaw_fmt.wfx, NULL, 0, 0, 1 /* QUERY */);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.stream.open_invalid_fmt");
        if (!acmStreamOpen_) _ret = P24_MISSING;
        else {
            P24_WFX_BUF bad; memset(&bad, 0, sizeof(bad));
            bad.wfx.wFormatTag = 0xBEEFu; bad.wfx.nChannels = 1; bad.wfx.nSamplesPerSec = 8000;
            HANDLE h = NULL;
            _ret = acmStreamOpen_(&h, NULL, &src8.wfx, &bad.wfx, NULL, 0, 0, 0);
            if (h && acmStreamClose_) acmStreamClose_(h, 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.stream.open_null_out");
        if (!acmStreamOpen_) _ret = P24_MISSING;
        else {
            _ret = acmStreamOpen_(NULL, NULL, &src8.wfx, &mulaw_fmt.wfx, NULL, 0, 0, 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    /* Deterministic 64-sample 16-bit PCM test signal (0 + positive/negative steps) */
    int16_t pcm_in[64];
    for (int i = 0; i < 64; i++) {
        if (i == 0) pcm_in[i] = 0;
        else if (i & 1) pcm_in[i] = (int16_t)(i * 120);
        else pcm_in[i] = (int16_t)(-i * 120);
    }

    BYTE enc_ulaw[128], enc_alaw[128];
    DWORD enc_ulaw_len = 0, enc_alaw_len = 0;
    memset(enc_ulaw, 0, sizeof(enc_ulaw));
    memset(enc_alaw, 0, sizeof(enc_alaw));

    /* PCM -> u-law */
    HANDLE h_ulaw_enc = NULL;
    PROBE_BEGIN("p24.acm.stream.mulaw_encode");
        if (!acmStreamOpen_ || !acmStreamSize_ || !acmStreamPrepareHeader_ || !acmStreamConvert_ || !acmStreamUnprepareHeader_) {
            _ret = P24_MISSING;
        } else {
            UINT rc = acmStreamOpen_(&h_ulaw_enc, NULL, &src8.wfx, &mulaw_fmt.wfx, NULL, 0, 0, 4 /* NONREALTIME */);
            DWORD out_sz = 0;
            if (rc == 0) rc = acmStreamSize_(h_ulaw_enc, sizeof(pcm_in), &out_sz, 0 /* SOURCE */);
            P24_ACMSTREAMHEADER sh; memset(&sh, 0, sizeof(sh));
            sh.cbStruct = sizeof(sh);
            sh.pbSrc = (BYTE *)pcm_in; sh.cbSrcLength = sizeof(pcm_in);
            sh.pbDst = enc_ulaw;       sh.cbDstLength = (out_sz > 0 && out_sz <= sizeof(enc_ulaw)) ? out_sz : 64;
            if (rc == 0) rc = acmStreamPrepareHeader_(h_ulaw_enc, &sh, 0);
            if (rc == 0) rc = acmStreamConvert_(h_ulaw_enc, &sh, 0x00000004u /* BLOCKALIGN */);
            if (rc == 0) enc_ulaw_len = sh.cbDstLengthUsed;
            if (h_ulaw_enc && (sh.fdwStatus & 0x00020000u)) acmStreamUnprepareHeader_(h_ulaw_enc, &sh, 0);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "sz=%lu,su=%lu,du=%lu",
                (unsigned long)out_sz, (unsigned long)sh.cbSrcLengthUsed, (unsigned long)sh.cbDstLengthUsed);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.stream.mulaw_roundtrip");
        if (!acmStreamOpen_ || !acmStreamPrepareHeader_ || !acmStreamConvert_ || !acmStreamUnprepareHeader_ || !acmStreamClose_ || enc_ulaw_len != 64) {
            _ret = enc_ulaw_len ? P24_MISSING : 0xDEAD0001u;
        } else {
            HANDLE hdec = NULL;
            int16_t pcm_out[64]; memset(pcm_out, 0, sizeof(pcm_out));
            UINT rc = acmStreamOpen_(&hdec, NULL, &mulaw_fmt.wfx, &src8.wfx, NULL, 0, 0, 4);
            P24_ACMSTREAMHEADER sh; memset(&sh, 0, sizeof(sh));
            sh.cbStruct = sizeof(sh);
            sh.pbSrc = enc_ulaw; sh.cbSrcLength = enc_ulaw_len;
            sh.pbDst = (BYTE *)pcm_out; sh.cbDstLength = sizeof(pcm_out);
            if (rc == 0) rc = acmStreamPrepareHeader_(hdec, &sh, 0);
            if (rc == 0) rc = acmStreamConvert_(hdec, &sh, 0x00000004u);
            if (hdec && (sh.fdwStatus & 0x00020000u)) acmStreamUnprepareHeader_(hdec, &sh, 0);
            if (hdec) acmStreamClose_(hdec, 0);
            int parity_ok = (rc == 0 && sh.cbDstLengthUsed == sizeof(pcm_out) && pcm_out[0] == 0);
            for (int i = 1; i < 64 && parity_ok; i++) {
                int diff = (int)pcm_out[i] - (int)pcm_in[i];
                if (diff < 0) diff = -diff;
                if ((pcm_in[i] > 0 && pcm_out[i] <= 0) || (pcm_in[i] < 0 && pcm_out[i] >= 0) || diff > 512)
                    parity_ok = 0;
            }
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "du=%lu,par=%d", (unsigned long)sh.cbDstLengthUsed, parity_ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    /* PCM -> A-law */
    PROBE_BEGIN("p24.acm.stream.alaw_encode");
        if (!acmStreamOpen_ || !acmStreamSize_ || !acmStreamPrepareHeader_ || !acmStreamConvert_ || !acmStreamUnprepareHeader_ || !acmStreamClose_) {
            _ret = P24_MISSING;
        } else {
            HANDLE henc = NULL;
            UINT rc = acmStreamOpen_(&henc, NULL, &src8.wfx, &alaw_fmt.wfx, NULL, 0, 0, 4);
            DWORD out_sz = 0;
            if (rc == 0) rc = acmStreamSize_(henc, sizeof(pcm_in), &out_sz, 0);
            P24_ACMSTREAMHEADER sh; memset(&sh, 0, sizeof(sh));
            sh.cbStruct = sizeof(sh);
            sh.pbSrc = (BYTE *)pcm_in; sh.cbSrcLength = sizeof(pcm_in);
            sh.pbDst = enc_alaw;       sh.cbDstLength = (out_sz > 0 && out_sz <= sizeof(enc_alaw)) ? out_sz : 64;
            if (rc == 0) rc = acmStreamPrepareHeader_(henc, &sh, 0);
            if (rc == 0) rc = acmStreamConvert_(henc, &sh, 0x00000004u);
            if (rc == 0) enc_alaw_len = sh.cbDstLengthUsed;
            if (henc && (sh.fdwStatus & 0x00020000u)) acmStreamUnprepareHeader_(henc, &sh, 0);
            if (henc) acmStreamClose_(henc, 0);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "sz=%lu,su=%lu,du=%lu",
                (unsigned long)out_sz, (unsigned long)sh.cbSrcLengthUsed, (unsigned long)sh.cbDstLengthUsed);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.stream.alaw_roundtrip");
        if (!acmStreamOpen_ || !acmStreamPrepareHeader_ || !acmStreamConvert_ || !acmStreamUnprepareHeader_ || !acmStreamClose_ || enc_alaw_len != 64) {
            _ret = enc_alaw_len ? P24_MISSING : 0xDEAD0001u;
        } else {
            HANDLE hdec = NULL;
            int16_t pcm_out[64]; memset(pcm_out, 0, sizeof(pcm_out));
            UINT rc = acmStreamOpen_(&hdec, NULL, &alaw_fmt.wfx, &src8.wfx, NULL, 0, 0, 4);
            P24_ACMSTREAMHEADER sh; memset(&sh, 0, sizeof(sh));
            sh.cbStruct = sizeof(sh);
            sh.pbSrc = enc_alaw; sh.cbSrcLength = enc_alaw_len;
            sh.pbDst = (BYTE *)pcm_out; sh.cbDstLength = sizeof(pcm_out);
            if (rc == 0) rc = acmStreamPrepareHeader_(hdec, &sh, 0);
            if (rc == 0) rc = acmStreamConvert_(hdec, &sh, 0x00000004u);
            if (hdec && (sh.fdwStatus & 0x00020000u)) acmStreamUnprepareHeader_(hdec, &sh, 0);
            if (hdec) acmStreamClose_(hdec, 0);
            int parity_ok = (rc == 0 && sh.cbDstLengthUsed == sizeof(pcm_out));
            for (int i = 1; i < 64 && parity_ok; i++) {
                int diff = (int)pcm_out[i] - (int)pcm_in[i];
                if (diff < 0) diff = -diff;
                if ((pcm_in[i] > 0 && pcm_out[i] <= 0) || (pcm_in[i] < 0 && pcm_out[i] >= 0) || diff > 512)
                    parity_ok = 0;
            }
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "du=%lu,par=%d", (unsigned long)sh.cbDstLengthUsed, parity_ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.stream.size_dest");
        if (!acmStreamSize_ || !h_ulaw_enc) _ret = P24_MISSING;
        else {
            DWORD in_sz = 0;
            UINT rc = acmStreamSize_(h_ulaw_enc, 64, &in_sz, 1 /* DESTINATION */);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "in=%lu", (unsigned long)in_sz);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.stream.convert_unprepared");
        if (!acmStreamConvert_ || !h_ulaw_enc) _ret = P24_MISSING;
        else {
            P24_ACMSTREAMHEADER sh; memset(&sh, 0, sizeof(sh));
            sh.cbStruct = sizeof(sh);
            sh.pbSrc = (BYTE *)pcm_in; sh.cbSrcLength = 16;
            sh.pbDst = enc_ulaw;       sh.cbDstLength = 16;
            _ret = acmStreamConvert_(h_ulaw_enc, &sh, 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.acm.stream.size_bad_flags");
        if (!acmStreamSize_ || !h_ulaw_enc) _ret = P24_MISSING;
        else {
            DWORD out_sz = 0;
            _ret = acmStreamSize_(h_ulaw_enc, 64, &out_sz, 0xFFu);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    if (h_ulaw_enc && acmStreamClose_) acmStreamClose_(h_ulaw_enc, 0);

    PROBE_BEGIN("p24.acm.stream.close_null");
        if (!acmStreamClose_) _ret = P24_MISSING;
        else { _ret = acmStreamClose_(NULL, 0); SetLastError(GLE_SENTINEL); }
    PROBE_END();
}

/* ================================================================== 2. p24.vfw.* */

typedef struct {
    DWORD dwMaxBytesPerSec, dwFlags, dwCaps, dwStreams;
    DWORD dwSuggestedBufferSize, dwWidth, dwHeight;
    DWORD dwScale, dwRate, dwLength, dwEditCount;
    WCHAR szFileType[64];
} P24_AVIFILEINFOW;

typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD  wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength;
    DWORD dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} P24_AVISTREAMINFOW;

typedef struct {
    DWORD dwSize, fccType, fccHandler, dwFlags, dwVersion, dwVersionICM;
    WCHAR szName[16];
    WCHAR szDescription[128];
    WCHAR szDriver[128];
} P24_ICINFO;

static void probe_p24_vfw(void)
{
    P24_FN("avifil32.dll", void,    AVIFileInit, (void));
    P24_FN("avifil32.dll", void,    AVIFileExit, (void));
    P24_FN("avifil32.dll", HRESULT, AVIFileOpenW, (void **, LPCWSTR, UINT, const GUID *));
    P24_FN("avifil32.dll", ULONG,   AVIFileRelease, (void *));
    P24_FN("avifil32.dll", HRESULT, AVIFileCreateStreamW, (void *, void **, P24_AVISTREAMINFOW *));
    P24_FN("avifil32.dll", HRESULT, AVIFileGetStream, (void *, void **, DWORD, LONG));
    P24_FN("avifil32.dll", HRESULT, AVIFileInfoW, (void *, P24_AVIFILEINFOW *, LONG));
    P24_FN("avifil32.dll", ULONG,   AVIStreamRelease, (void *));
    P24_FN("avifil32.dll", HRESULT, AVIStreamInfoW, (void *, P24_AVISTREAMINFOW *, LONG));
    P24_FN("avifil32.dll", HRESULT, AVIStreamSetFormat, (void *, LONG, void *, LONG));
    P24_FN("avifil32.dll", HRESULT, AVIStreamWrite, (void *, LONG, LONG, void *, LONG, DWORD, LONG *, LONG *));
    P24_FN("avifil32.dll", HRESULT, AVIStreamRead, (void *, LONG, LONG, void *, LONG, LONG *, LONG *));
    P24_FN("avifil32.dll", LONG,    AVIStreamLength, (void *));

    P24_FN("msvfw32.dll", DWORD,   VideoForWindowsVersion, (void));
    P24_FN("msvfw32.dll", BOOL,    ICInfo, (DWORD, DWORD, P24_ICINFO *));
    P24_FN("msvfw32.dll", HANDLE,  ICLocate, (DWORD, DWORD, BITMAPINFOHEADER *, BITMAPINFOHEADER *, WORD));
    P24_FN("msvfw32.dll", LRESULT, ICClose, (HANDLE));
    P24_FN("msvfw32.dll", HANDLE,  DrawDibOpen, (void));
    P24_FN("msvfw32.dll", BOOL,    DrawDibClose, (HANDLE));

    int avi_inited = 0;
    if (AVIFileInit_) { AVIFileInit_(); avi_inited = 1; }

    WCHAR avi_path[MAX_PATH], missing_path[MAX_PATH];
    swprintf(avi_path, MAX_PATH, L"%ls\\tt_p24_%lu.avi", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(missing_path, MAX_PATH, L"%ls\\tt_p24_missing_xyz.avi", g_tmp_dir);
    DeleteFileW(avi_path);
    DeleteFileW(missing_path);

    PROBE_BEGIN("p24.vfw.avi.open_missing");
        if (!AVIFileOpenW_) _ret = P24_MISSING;
        else {
            void *pf = NULL;
            _ret = (uint32_t)AVIFileOpenW_(&pf, missing_path, 0 /* OF_READ */, NULL);
            if (pf && AVIFileRelease_) AVIFileRelease_(pf);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    void *pf_w = NULL, *ps_w = NULL;
    PROBE_BEGIN("p24.vfw.avi.create_file");
        if (!AVIFileOpenW_) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)AVIFileOpenW_(&pf_w, avi_path, 0x1001u /* OF_CREATE | OF_WRITE */, NULL);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.create_stream");
        if (!AVIFileCreateStreamW_ || !pf_w) _ret = P24_MISSING;
        else {
            P24_AVISTREAMINFOW si; memset(&si, 0, sizeof(si));
            si.fccType = P24_FOURCC('v','i','d','s');
            si.fccHandler = P24_FOURCC('D','I','B',' ');
            si.dwScale = 1;
            si.dwRate = 15;
            si.dwSuggestedBufferSize = 16 * 16 * 3;
            si.rcFrame.right = 16;
            si.rcFrame.bottom = 16;
            _ret = (uint32_t)AVIFileCreateStreamW_(pf_w, &ps_w, &si);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = 16;
    bih.biHeight = 16;
    bih.biPlanes = 1;
    bih.biBitCount = 24;
    bih.biCompression = BI_RGB;
    bih.biSizeImage = 16 * 16 * 3;

    PROBE_BEGIN("p24.vfw.avi.set_format");
        if (!AVIStreamSetFormat_ || !ps_w) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)AVIStreamSetFormat_(ps_w, 0, &bih, (LONG)sizeof(bih));
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    BYTE frames[3][16 * 16 * 3];
    for (int f = 0; f < 3; f++) {
        for (int i = 0; i < 16 * 16; i++) {
            /* BGR 24-bit: f=0 red, f=1 green, f=2 blue */
            frames[f][i * 3 + 0] = (f == 2) ? 0xEE : 0x10;
            frames[f][i * 3 + 1] = (f == 1) ? 0xEE : 0x20;
            frames[f][i * 3 + 2] = (f == 0) ? 0xEE : 0x30;
        }
    }

    PROBE_BEGIN("p24.vfw.avi.write_frames");
        if (!AVIStreamWrite_ || !ps_w) _ret = P24_MISSING;
        else {
            HRESULT hr = S_OK;
            int ok = 1;
            for (int f = 0; f < 3 && SUCCEEDED(hr); f++) {
                LONG sw = 0, bw = 0;
                hr = AVIStreamWrite_(ps_w, f, 1, frames[f], (LONG)sizeof(frames[f]), 0x10 /* AVIIF_KEYFRAME */, &sw, &bw);
                if (FAILED(hr) || sw != 1 || bw != (LONG)sizeof(frames[f])) ok = 0;
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    if (ps_w && AVIStreamRelease_) { AVIStreamRelease_(ps_w); ps_w = NULL; }
    if (pf_w && AVIFileRelease_)   { AVIFileRelease_(pf_w);   pf_w = NULL; }

    void *pf_r = NULL, *ps_r = NULL;
    PROBE_BEGIN("p24.vfw.avi.reopen_read");
        if (!AVIFileOpenW_) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)AVIFileOpenW_(&pf_r, avi_path, 0 /* OF_READ */, NULL);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.file_info");
        if (!AVIFileInfoW_ || !pf_r) _ret = P24_MISSING;
        else {
            P24_AVIFILEINFOW fi; memset(&fi, 0, sizeof(fi));
            HRESULT hr = AVIFileInfoW_(pf_r, &fi, (LONG)sizeof(fi));
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "s=%lu,w=%lu,h=%lu,l=%lu",
                (unsigned long)fi.dwStreams, (unsigned long)fi.dwWidth,
                (unsigned long)fi.dwHeight, (unsigned long)fi.dwLength);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.get_stream");
        if (!AVIFileGetStream_ || !pf_r) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)AVIFileGetStream_(pf_r, &ps_r, P24_FOURCC('v','i','d','s'), 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.get_stream_oob");
        if (!AVIFileGetStream_ || !pf_r) _ret = P24_MISSING;
        else {
            void *ps_bad = NULL;
            _ret = (uint32_t)AVIFileGetStream_(pf_r, &ps_bad, P24_FOURCC('v','i','d','s'), 5);
            if (ps_bad && AVIStreamRelease_) AVIStreamRelease_(ps_bad);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.stream_info");
        if (!AVIStreamInfoW_ || !ps_r) _ret = P24_MISSING;
        else {
            P24_AVISTREAMINFOW si; memset(&si, 0, sizeof(si));
            HRESULT hr = AVIStreamInfoW_(ps_r, &si, (LONG)sizeof(si));
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "vids=%d,len=%lu,fps=%lu",
                si.fccType == P24_FOURCC('v','i','d','s') ? 1 : 0,
                (unsigned long)si.dwLength,
                (unsigned long)(si.dwScale ? (si.dwRate / si.dwScale) : 0));
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.stream_length");
        if (!AVIStreamLength_ || !ps_r) _ret = P24_MISSING;
        else { _ret = (uint32_t)AVIStreamLength_(ps_r); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.stream_read_f0");
        if (!AVIStreamRead_ || !ps_r) _ret = P24_MISSING;
        else {
            BYTE rbuf[16 * 16 * 3]; memset(rbuf, 0, sizeof(rbuf));
            LONG br = 0, sr = 0;
            HRESULT hr = AVIStreamRead_(ps_r, 0, 1, rbuf, (LONG)sizeof(rbuf), &br, &sr);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "eq=%d,sr=%ld",
                (SUCCEEDED(hr) && br == (LONG)sizeof(rbuf) && memcmp(rbuf, frames[0], sizeof(rbuf)) == 0) ? 1 : 0,
                (long)sr);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.stream_read_f2");
        if (!AVIStreamRead_ || !ps_r) _ret = P24_MISSING;
        else {
            BYTE rbuf[16 * 16 * 3]; memset(rbuf, 0, sizeof(rbuf));
            LONG br = 0, sr = 0;
            HRESULT hr = AVIStreamRead_(ps_r, 2, 1, rbuf, (LONG)sizeof(rbuf), &br, &sr);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "eq=%d,sr=%ld",
                (SUCCEEDED(hr) && br == (LONG)sizeof(rbuf) && memcmp(rbuf, frames[2], sizeof(rbuf)) == 0) ? 1 : 0,
                (long)sr);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.stream_read_oob");
        if (!AVIStreamRead_ || !ps_r) _ret = P24_MISSING;
        else {
            BYTE rbuf[16 * 16 * 3]; LONG br = 0, sr = 0;
            _ret = (uint32_t)AVIStreamRead_(ps_r, 99, 1, rbuf, (LONG)sizeof(rbuf), &br, &sr);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.avi.info_bad_size");
        if (!AVIFileInfoW_ || !pf_r) _ret = P24_MISSING;
        else {
            P24_AVIFILEINFOW fi; memset(&fi, 0, sizeof(fi));
            _ret = (uint32_t)AVIFileInfoW_(pf_r, &fi, 4);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    if (ps_r && AVIStreamRelease_) AVIStreamRelease_(ps_r);
    if (pf_r && AVIFileRelease_)   AVIFileRelease_(pf_r);
    DeleteFileW(avi_path);
    if (avi_inited && AVIFileExit_) AVIFileExit_();

    /* msvfw32.dll */
    PROBE_BEGIN("p24.vfw.ic.vfw_version");
        if (!VideoForWindowsVersion_) _ret = P24_MISSING;
        else {
            DWORD v = VideoForWindowsVersion_();
            _ret = (HIWORD(v) >= 1) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.ic.info_enum_vidc");
        if (!ICInfo_) _ret = P24_MISSING;
        else {
            P24_ICINFO ici; memset(&ici, 0, sizeof(ici)); ici.dwSize = sizeof(ici);
            BOOL ok = ICInfo_(P24_FOURCC('v','i','d','c'), 0, &ici);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "vidc=%d", ici.fccType == P24_FOURCC('v','i','d','c') ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.ic.info_oob");
        if (!ICInfo_) _ret = P24_MISSING;
        else {
            P24_ICINFO ici; memset(&ici, 0, sizeof(ici)); ici.dwSize = sizeof(ici);
            _ret = ICInfo_(P24_FOURCC('v','i','d','c'), 9999, &ici) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.ic.locate_msvc");
        if (!ICLocate_ || !ICClose_) _ret = P24_MISSING;
        else {
            BITMAPINFOHEADER biIn = bih, biOut = bih;
            biIn.biBitCount = 16; biIn.biCompression = P24_FOURCC('M','S','V','C');
            HANDLE hic = ICLocate_(P24_FOURCC('v','i','d','c'), P24_FOURCC('M','S','V','C'), &biIn, &biOut, 2 /* DECOMPRESS */);
            if (!hic) {
                biIn.biBitCount = 8; biIn.biCompression = BI_RLE8;
                hic = ICLocate_(P24_FOURCC('v','i','d','c'), P24_FOURCC('m','r','l','e'), &biIn, &biOut, 2);
            }
            LRESULT cls = hic ? ICClose_(hic) : -1;
            _ret = (hic && cls == 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.ic.locate_bogus");
        if (!ICLocate_) _ret = P24_MISSING;
        else {
            BITMAPINFOHEADER biIn = bih, biOut = bih;
            biIn.biCompression = P24_FOURCC('Z','Z','Z','9');
            HANDLE hic = ICLocate_(P24_FOURCC('v','i','d','c'), P24_FOURCC('Z','Z','Z','9'), &biIn, &biOut, 2);
            _ret = (hic == NULL) ? 1u : 0u;
            if (hic && ICClose_) ICClose_(hic);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.ic.close_null");
        if (!ICClose_) _ret = P24_MISSING;
        else { _ret = (uint32_t)ICClose_(NULL); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.vfw.drawdib.open_close");
        if (!DrawDibOpen_ || !DrawDibClose_) _ret = P24_MISSING;
        else {
            HANDLE hdd = DrawDibOpen_();
            BOOL c1 = hdd ? DrawDibClose_(hdd) : FALSE;
            BOOL c0 = DrawDibClose_(NULL);
            _ret = (hdd && c1 && !c0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
}

/* ================================================================== 3. p24.dshow.* */

static const GUID p24_clsid_filtergraph    = {0xe436ebb3,0x524f,0x11ce,{0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID p24_clsid_sysdevenum     = {0x62be5d10,0x60eb,0x11d0,{0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86}};
static const GUID p24_clsid_legacyamcat    = {0x083863f1,0x70de,0x11d0,{0xbd,0x40,0x00,0xa0,0xc9,0x11,0xce,0x86}};
static const GUID p24_clsid_filtermapper2  = {0xcda42200,0xbd88,0x11d0,{0xbd,0x4e,0x00,0xa0,0xc9,0x11,0xce,0x86}};
static const GUID p24_clsid_memallocator   = {0x1e651cc0,0xb199,0x11d0,{0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45}};
static const GUID p24_clsid_nullrenderer   = {0xc1f400a4,0x3f08,0x11d3,{0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37}};
static const GUID p24_clsid_samplegrabber  = {0xc1f400a0,0x3f08,0x11d3,{0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37}};

static const GUID p24_iid_igraphbuilder    = {0x56a868a9,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID p24_iid_ifiltergraph2    = {0x36b73882,0xc2c8,0x11cf,{0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60}};
static const GUID p24_iid_imediacontrol    = {0x56a868b1,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID p24_iid_imediaseeking    = {0x36b73880,0xc2c8,0x11cf,{0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60}};
static const GUID p24_iid_imediaevent      = {0x56a868b6,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID p24_iid_ibasefilter      = {0x56a86895,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID p24_iid_icreatedevenum   = {0x29840822,0x5b84,0x11d0,{0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86}};
static const GUID p24_iid_ifiltermapper2   = {0xb79bb0b0,0x33c1,0x11d1,{0xab,0xe1,0x00,0xa0,0xc9,0x05,0xf3,0x75}};
static const GUID p24_iid_imemallocator    = {0x56a8689c,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};

static const GUID p24_time_fmt_media_time  = {0x7b785574,0x8c82,0x11cf,{0xbc,0x0c,0x00,0xaa,0x00,0xac,0x74,0xf6}};
static const GUID p24_mediatype_audio      = {0x73647561,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID p24_mediasubtype_pcm     = {0x00000001,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID p24_format_wfx           = {0x05589f81,0xc356,0x11ce,{0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a}};
static const GUID p24_dmocat_audio_effect  = {0xf3602b3f,0x0592,0x48df,{0xa4,0xcd,0x67,0x47,0x21,0xe7,0xeb,0xeb}};

typedef struct {
    LONG cBuffers, cbBuffer, cbAlign, cbPrefix;
} P24_ALLOC_PROPS;

typedef struct {
    GUID  majortype;
    GUID  subtype;
    BOOL  bFixedSizeSamples;
    BOOL  bTemporalCompression;
    ULONG lSampleSize;
    GUID  formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} P24_DMO_MEDIA_TYPE;

static void probe_p24_dshow(p24_CoCreate_fn pCoCreate)
{
    P24_FN("msdmo.dll", HRESULT, MoInitMediaType, (P24_DMO_MEDIA_TYPE *, DWORD));
    P24_FN("msdmo.dll", HRESULT, MoCopyMediaType, (P24_DMO_MEDIA_TYPE *, const P24_DMO_MEDIA_TYPE *));
    P24_FN("msdmo.dll", HRESULT, MoFreeMediaType, (P24_DMO_MEDIA_TYPE *));
    P24_FN("msdmo.dll", HRESULT, DMOEnum, (const GUID *, DWORD, DWORD, const void *, DWORD, const void *, void **));
    P24_FN("msdmo.dll", HRESULT, DMOGetName, (const GUID *, WCHAR *));

    void *gb = NULL, *mc = NULL, *ms = NULL, *me = NULL, *fg2 = NULL;

    PROBE_BEGIN("p24.dshow.graph.create");
        if (!pCoCreate) _ret = P24_MISSING;
        else { _ret = (uint32_t)pCoCreate(&p24_clsid_filtergraph, NULL, 1 /* CLSCTX_INPROC_SERVER */, &p24_iid_igraphbuilder, &gb); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.qi_media_control");
        if (!gb) _ret = P24_MISSING;
        else { _ret = (uint32_t)p24_qi(gb, &p24_iid_imediacontrol, &mc); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.qi_media_seeking");
        if (!gb) _ret = P24_MISSING;
        else { _ret = (uint32_t)p24_qi(gb, &p24_iid_imediaseeking, &ms); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.qi_media_event");
        if (!gb) _ret = P24_MISSING;
        else { _ret = (uint32_t)p24_qi(gb, &p24_iid_imediaevent, &me); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.qi_filter_graph2");
        if (!gb) _ret = P24_MISSING;
        else { _ret = (uint32_t)p24_qi(gb, &p24_iid_ifiltergraph2, &fg2); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.enum_empty");
        if (!gb) _ret = P24_MISSING;
        else {
            void *en = NULL;
            HRESULT hr = P24_M(gb, 5, HRESULT, (void *, void **))(gb, &en);
            HRESULT hr2 = E_FAIL;
            ULONG got = 99;
            void *flt = NULL;
            if (SUCCEEDED(hr) && en) {
                hr2 = P24_M(en, 3, HRESULT, (void *, ULONG, void **, ULONG *))(en, 1, &flt, &got);
                p24_rel(&flt);
                p24_rel(&en);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "n=0x%lx,g=%lu", (unsigned long)(uint32_t)hr2, (unsigned long)got);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.find_missing");
        if (!gb) _ret = P24_MISSING;
        else {
            void *flt = NULL;
            _ret = (uint32_t)P24_M(gb, 6, HRESULT, (void *, LPCWSTR, void **))(gb, L"P24_NoSuchFilter", &flt);
            p24_rel(&flt);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.control_state");
        if (!mc) _ret = P24_MISSING;
        else {
            LONG st = -1;
            HRESULT hr = P24_M(mc, 10, HRESULT, (void *, LONG, LONG *))(mc, 0, &st);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "st=%ld", (long)st);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.seeking_fmt");
        if (!ms) _ret = P24_MISSING;
        else {
            HRESULT hr = P24_M(ms, 5, HRESULT, (void *, const GUID *))(ms, &p24_time_fmt_media_time);
            GUID tf; memset(&tf, 0, sizeof(tf));
            HRESULT hr2 = P24_M(ms, 7, HRESULT, (void *, GUID *))(ms, &tf);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "eq=%d", (SUCCEEDED(hr2) && p24_guid_eq(&tf, &p24_time_fmt_media_time)) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.event_timeout");
        if (!me) _ret = P24_MISSING;
        else {
            LONG ev = 0; LONG_PTR p1 = 0, p2 = 0;
            _ret = (uint32_t)P24_M(me, 8, HRESULT, (void *, LONG *, LONG_PTR *, LONG_PTR *, LONG))(me, &ev, &p1, &p2, 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.graph.add_remove_null_rend");
        if (!gb || !pCoCreate) _ret = P24_MISSING;
        else {
            void *flt = NULL;
            HRESULT hrc = pCoCreate(&p24_clsid_nullrenderer, NULL, 1, &p24_iid_ibasefilter, &flt);
            if (FAILED(hrc)) hrc = pCoCreate(&p24_clsid_samplegrabber, NULL, 1, &p24_iid_ibasefilter, &flt);
            if (FAILED(hrc) || !flt) {
                _ret = (uint32_t)hrc;
            } else {
                HRESULT ha = P24_M(gb, 3, HRESULT, (void *, void *, LPCWSTR))(gb, flt, L"P24Null");
                void *found = NULL;
                HRESULT hf1 = P24_M(gb, 6, HRESULT, (void *, LPCWSTR, void **))(gb, L"P24Null", &found);
                p24_rel(&found);
                HRESULT hr_rem = P24_M(gb, 4, HRESULT, (void *, void *))(gb, flt);
                HRESULT hf2 = P24_M(gb, 6, HRESULT, (void *, LPCWSTR, void **))(gb, L"P24Null", &found);
                p24_rel(&found);
                p24_rel(&flt);
                _ret = (SUCCEEDED(ha) && SUCCEEDED(hf1) && SUCCEEDED(hr_rem)) ? (uint32_t)hf2 : (uint32_t)ha;
                snprintf(_extra, sizeof(_extra), "a=%d,f=%d,r=%d", SUCCEEDED(ha), SUCCEEDED(hf1), SUCCEEDED(hr_rem));
            }
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    p24_rel(&fg2); p24_rel(&me); p24_rel(&ms); p24_rel(&mc); p24_rel(&gb);

    /* SystemDeviceEnum */
    void *de = NULL;
    if (pCoCreate) pCoCreate(&p24_clsid_sysdevenum, NULL, 1, &p24_iid_icreatedevenum, &de);

    PROBE_BEGIN("p24.dshow.devenum.create_and_enum");
        if (!de) _ret = P24_MISSING;
        else {
            void *em = NULL;
            HRESULT hr = P24_M(de, 3, HRESULT, (void *, const GUID *, void **, DWORD))(de, &p24_clsid_legacyamcat, &em, 0);
            int has1 = 0;
            if (hr == S_OK && em) {
                void *mon = NULL; ULONG got = 0;
                if (P24_M(em, 3, HRESULT, (void *, ULONG, void **, ULONG *))(em, 1, &mon, &got) == S_OK && got == 1) has1 = 1;
                p24_rel(&mon);
            }
            p24_rel(&em);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "has1=%d", has1);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.devenum.bogus_cat");
        if (!de) _ret = P24_MISSING;
        else {
            void *em = (void *)(uintptr_t)1;
            HRESULT hr = P24_M(de, 3, HRESULT, (void *, const GUID *, void **, DWORD))(de, &p24_guid_bogus, &em, 0);
            int is_null = (em == NULL);
            if (em && em != (void *)(uintptr_t)1) p24_rel(&em);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "null=%d", is_null);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
    p24_rel(&de);

    PROBE_BEGIN("p24.dshow.mapper2.enum_matching");
        if (!pCoCreate) _ret = P24_MISSING;
        else {
            void *fm2 = NULL;
            HRESULT hr = pCoCreate(&p24_clsid_filtermapper2, NULL, 1, &p24_iid_ifiltermapper2, &fm2);
            if (SUCCEEDED(hr) && fm2) {
                void *em = NULL;
                hr = P24_M(fm2, 6, HRESULT, (void *, void **, DWORD, BOOL, DWORD, BOOL, DWORD, const GUID *, const void *, const GUID *, BOOL, BOOL, DWORD, const GUID *, const void *, const GUID *))(
                    fm2, &em, 0, FALSE, 0x200000u, FALSE, 0, NULL, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
                p24_rel(&em);
                p24_rel(&fm2);
            }
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    /* MemoryAllocator */
    void *alloc = NULL;
    PROBE_BEGIN("p24.dshow.alloc.create");
        if (!pCoCreate) _ret = P24_MISSING;
        else { _ret = (uint32_t)pCoCreate(&p24_clsid_memallocator, NULL, 1, &p24_iid_imemallocator, &alloc); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.alloc.set_get_props");
        if (!alloc) _ret = P24_MISSING;
        else {
            P24_ALLOC_PROPS req = { 4, 1024, 1, 0 }, act = { 0, 0, 0, 0 }, cur = { 0, 0, 0, 0 };
            HRESULT hr = P24_M(alloc, 3, HRESULT, (void *, P24_ALLOC_PROPS *, P24_ALLOC_PROPS *))(alloc, &req, &act);
            HRESULT hr2 = P24_M(alloc, 4, HRESULT, (void *, P24_ALLOC_PROPS *))(alloc, &cur);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (SUCCEEDED(hr) && SUCCEEDED(hr2) && act.cBuffers == 4 && act.cbBuffer == 1024 && cur.cbBuffer == 1024) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.alloc.getbuf_uncommitted");
        if (!alloc) _ret = P24_MISSING;
        else {
            void *samp = NULL;
            _ret = (uint32_t)P24_M(alloc, 7, HRESULT, (void *, void **, LONGLONG *, LONGLONG *, DWORD))(alloc, &samp, NULL, NULL, 0);
            p24_rel(&samp);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.alloc.commit_getbuf_decommit");
        if (!alloc) _ret = P24_MISSING;
        else {
            HRESULT hc = P24_M(alloc, 5, HRESULT, (void *))(alloc);
            void *samp = NULL;
            HRESULT hg = SUCCEEDED(hc) ? P24_M(alloc, 7, HRESULT, (void *, void **, LONGLONG *, LONGLONG *, DWORD))(alloc, &samp, NULL, NULL, 0) : E_FAIL;
            int got_s = (SUCCEEDED(hg) && samp != NULL);
            p24_rel(&samp);
            HRESULT hd = P24_M(alloc, 6, HRESULT, (void *))(alloc);
            _ret = (SUCCEEDED(hc) && got_s && SUCCEEDED(hd)) ? 0u : (uint32_t)(FAILED(hc) ? hc : (FAILED(hg) ? hg : hd));
            snprintf(_extra, sizeof(_extra), "s=%d", got_s);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
    p24_rel(&alloc);

    /* msdmo.dll */
    PROBE_BEGIN("p24.dshow.dmo.init_copy_free_mt");
        if (!MoInitMediaType_ || !MoCopyMediaType_ || !MoFreeMediaType_) _ret = P24_MISSING;
        else {
            P24_DMO_MEDIA_TYPE mt1, mt2;
            memset(&mt1, 0, sizeof(mt1)); memset(&mt2, 0, sizeof(mt2));
            HRESULT h1 = MoInitMediaType_(&mt1, sizeof(P24_WAVEFORMATEX));
            int ok = 0;
            if (SUCCEEDED(h1) && mt1.pbFormat && mt1.cbFormat == sizeof(P24_WAVEFORMATEX)) {
                mt1.majortype = p24_mediatype_audio;
                mt1.subtype = p24_mediasubtype_pcm;
                mt1.formattype = p24_format_wfx;
                p24_fill_pcm_wfx((P24_WAVEFORMATEX *)mt1.pbFormat, 2, 44100, 16);
                HRESULT h2 = MoCopyMediaType_(&mt2, &mt1);
                if (SUCCEEDED(h2) && mt2.pbFormat && mt2.pbFormat != mt1.pbFormat &&
                    mt2.cbFormat == mt1.cbFormat && memcmp(mt2.pbFormat, mt1.pbFormat, mt1.cbFormat) == 0 &&
                    p24_guid_eq(&mt2.majortype, &p24_mediatype_audio))
                    ok = 1;
                MoFreeMediaType_(&mt2);
            }
            MoFreeMediaType_(&mt1);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.dmo.init_mt_null");
        if (!MoInitMediaType_) _ret = P24_MISSING;
        else { _ret = (uint32_t)MoInitMediaType_(NULL, 16); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.dmo.copy_mt_null");
        if (!MoCopyMediaType_) _ret = P24_MISSING;
        else { _ret = (uint32_t)MoCopyMediaType_(NULL, NULL); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.dmo.free_mt_null");
        if (!MoFreeMediaType_) _ret = P24_MISSING;
        else { _ret = (uint32_t)MoFreeMediaType_(NULL); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.dmo.enum_audio_fx");
        if (!DMOEnum_) _ret = P24_MISSING;
        else {
            void *en = NULL;
            HRESULT hr = DMOEnum_(&p24_dmocat_audio_effect, 0, 0, NULL, 0, NULL, &en);
            p24_rel(&en);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dshow.dmo.get_name_bogus");
        if (!DMOGetName_) _ret = P24_MISSING;
        else {
            WCHAR nm[80]; nm[0] = 0;
            _ret = (uint32_t)DMOGetName_(&p24_guid_bogus, nm);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
}

/* ================================================================== 4. p24.dmusic.* */

static const GUID p24_clsid_dmusic       = {0x636b9f10,0x0c7d,0x11d1,{0x95,0xb2,0x00,0x20,0xaf,0xdc,0x74,0x21}};
static const GUID p24_clsid_dmloader     = {0xd2ac2892,0xb39b,0x11d1,{0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd}};
static const GUID p24_clsid_dmperf       = {0xd2ac2881,0xb39b,0x11d1,{0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd}};
static const GUID p24_clsid_dmsegment    = {0xd2ac2882,0xb39b,0x11d1,{0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd}};
static const GUID p24_clsid_dmsynth      = {0x58c2b4d0,0x46e7,0x11d1,{0x89,0xac,0x00,0xa0,0xc9,0x05,0x41,0x29}};
static const GUID p24_clsid_dmcollection = {0x480ff4b0,0x28b2,0x11d1,{0xbe,0xf7,0x00,0xc0,0x4f,0xbf,0x8f,0xef}};

static const GUID p24_iid_idmusic        = {0x6536115a,0x7b2d,0x11d2,{0xba,0x18,0x00,0x00,0xf8,0x75,0xac,0x12}};
static const GUID p24_iid_idmloader      = {0x2ffaaca2,0x5dca,0x11d2,{0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6}};
static const GUID p24_iid_idmperf        = {0x07d43d03,0x6523,0x11d2,{0x87,0x1d,0x00,0x60,0x08,0x93,0xb1,0xbd}};
static const GUID p24_iid_idmsegment     = {0xf96029a2,0x4282,0x11d2,{0x87,0x17,0x00,0x60,0x08,0x93,0xb1,0xbd}};
static const GUID p24_iid_idmsynth       = {0x09823661,0x5c85,0x11d2,{0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6}};
static const GUID p24_iid_idmcollection  = {0xd2ac287c,0xb39b,0x11d1,{0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd}};
static const GUID p24_guid_dm_alltypes   = {0xd2ac2893,0xb39b,0x11d1,{0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd}};

typedef struct {
    DWORD    dwSize;
    DWORD    dwValidData;
    GUID     guidObject;
    GUID     guidClass;
    FILETIME ftDate;
    DWORD    dwVersionMS, dwVersionLS;
    WCHAR    wszName[64];
    WCHAR    wszCategory[64];
    WCHAR    wszFileName[MAX_PATH];
    LONGLONG llMemLength;
    BYTE    *pbMemData;
    void    *pStream;
} P24_DMUS_OBJECTDESC;

static void probe_p24_dmusic(p24_CoCreate_fn pCoCreate)
{
    void *dm = NULL, *ldr = NULL, *perf = NULL, *seg = NULL, *syn = NULL, *col = NULL;

    PROBE_BEGIN("p24.dmusic.create_directmusic");
        if (!pCoCreate) _ret = P24_MISSING;
        else { _ret = (uint32_t)pCoCreate(&p24_clsid_dmusic, NULL, 1, &p24_iid_idmusic, &dm); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.create_loader");
        if (!pCoCreate) _ret = P24_MISSING;
        else { _ret = (uint32_t)pCoCreate(&p24_clsid_dmloader, NULL, 1, &p24_iid_idmloader, &ldr); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.create_performance");
        if (!pCoCreate) _ret = P24_MISSING;
        else { _ret = (uint32_t)pCoCreate(&p24_clsid_dmperf, NULL, 1, &p24_iid_idmperf, &perf); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.create_segment");
        if (!pCoCreate) _ret = P24_MISSING;
        else { _ret = (uint32_t)pCoCreate(&p24_clsid_dmsegment, NULL, 1, &p24_iid_idmsegment, &seg); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.create_synth");
        if (!pCoCreate) _ret = P24_MISSING;
        else { _ret = (uint32_t)pCoCreate(&p24_clsid_dmsynth, NULL, 1, &p24_iid_idmsynth, &syn); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.create_collection");
        if (!pCoCreate) _ret = P24_MISSING;
        else { _ret = (uint32_t)pCoCreate(&p24_clsid_dmcollection, NULL, 1, &p24_iid_idmcollection, &col); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.loader.set_search_dir");
        if (!ldr) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)P24_M(ldr, 5, HRESULT, (void *, const GUID *, WCHAR *, BOOL))(ldr, &p24_guid_dm_alltypes, g_tmp_dir, FALSE);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.loader.set_search_bad_dir");
        if (!ldr) _ret = P24_MISSING;
        else {
            WCHAR badp[] = L"Z:\\p24_nonexistent_dmusic_dir_xyz";
            _ret = (uint32_t)P24_M(ldr, 5, HRESULT, (void *, const GUID *, WCHAR *, BOOL))(ldr, &p24_guid_dm_alltypes, badp, FALSE);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.loader.clear_cache");
        if (!ldr) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)P24_M(ldr, 9, HRESULT, (void *, const GUID *))(ldr, &p24_guid_dm_alltypes);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.loader.enable_cache");
        if (!ldr) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)P24_M(ldr, 10, HRESULT, (void *, const GUID *, BOOL))(ldr, &p24_guid_dm_alltypes, TRUE);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.loader.get_obj_missing_file");
        if (!ldr) _ret = P24_MISSING;
        else {
            P24_DMUS_OBJECTDESC od; memset(&od, 0, sizeof(od));
            od.dwSize = sizeof(od);
            od.dwValidData = 0x002u | 0x010u; /* DMUS_OBJ_CLASS | DMUS_OBJ_FILENAME */
            od.guidClass = p24_clsid_dmsegment;
            memcpy(od.wszFileName, L"p24_no_such_segment_xyz.sgt", sizeof(L"p24_no_such_segment_xyz.sgt"));
            void *out = NULL;
            _ret = (uint32_t)P24_M(ldr, 3, HRESULT, (void *, P24_DMUS_OBJECTDESC *, const GUID *, void **))(ldr, &od, &p24_iid_idmsegment, &out);
            p24_rel(&out);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.loader.get_obj_no_class");
        if (!ldr) _ret = P24_MISSING;
        else {
            P24_DMUS_OBJECTDESC od; memset(&od, 0, sizeof(od));
            od.dwSize = sizeof(od);
            void *out = NULL;
            _ret = (uint32_t)P24_M(ldr, 3, HRESULT, (void *, P24_DMUS_OBJECTDESC *, const GUID *, void **))(ldr, &od, &p24_iid_idmsegment, &out);
            p24_rel(&out);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.loader.get_obj_null");
        if (!ldr) _ret = P24_MISSING;
        else {
            void *out = NULL;
            _ret = (uint32_t)P24_M(ldr, 3, HRESULT, (void *, P24_DMUS_OBJECTDESC *, const GUID *, void **))(ldr, NULL, &p24_iid_idmsegment, &out);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.seg.default_length");
        if (!seg) _ret = P24_MISSING;
        else {
            LONG len = -1;
            HRESULT hr = P24_M(seg, 3, HRESULT, (void *, LONG *))(seg, &len);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "len=%ld", (long)len);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.seg.set_get_length");
        if (!seg) _ret = P24_MISSING;
        else {
            LONG len = 0;
            HRESULT h1 = P24_M(seg, 4, HRESULT, (void *, LONG))(seg, 3072);
            HRESULT h2 = P24_M(seg, 3, HRESULT, (void *, LONG *))(seg, &len);
            _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "len=%ld", (long)len);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.seg.set_get_repeats");
        if (!seg) _ret = P24_MISSING;
        else {
            DWORD rep = 0;
            HRESULT h1 = P24_M(seg, 6, HRESULT, (void *, DWORD))(seg, 4);
            HRESULT h2 = P24_M(seg, 5, HRESULT, (void *, DWORD *))(seg, &rep);
            _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "rep=%lu", (unsigned long)rep);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.seg.set_get_start");
        if (!seg) _ret = P24_MISSING;
        else {
            LONG st = 0;
            HRESULT h1 = P24_M(seg, 21, HRESULT, (void *, LONG))(seg, 768);
            HRESULT h2 = P24_M(seg, 22, HRESULT, (void *, LONG *))(seg, &st);
            _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "st=%ld", (long)st);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dmusic.seg.null_out");
        if (!seg) _ret = P24_MISSING;
        else {
            HRESULT h1 = P24_M(seg, 3, HRESULT, (void *, LONG *))(seg, NULL);
            HRESULT h2 = P24_M(seg, 5, HRESULT, (void *, DWORD *))(seg, NULL);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "h2=0x%lx", (unsigned long)(uint32_t)h2);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    p24_rel(&col); p24_rel(&syn); p24_rel(&seg); p24_rel(&perf); p24_rel(&ldr); p24_rel(&dm);
}

/* ================================================================== 5. p24.audio.* */

static const GUID p24_clsid_dsound8      = {0x3901cc3f,0x84b5,0x4fa4,{0xba,0x35,0xaa,0x81,0x72,0xb8,0xa0,0x9b}};
static const GUID p24_iid_idsound8       = {0xc50a7e93,0xf395,0x4834,{0x9e,0xf6,0x7f,0xa9,0x9d,0xe5,0x09,0x66}};
static const GUID p24_guid_dsfx_echo     = {0xef3e932c,0xd40b,0x4f51,{0x8c,0xcf,0x3f,0x98,0xf1,0xb2,0x9d,0x5d}};
static const GUID p24_iid_dsfx_echo      = {0x8bd28edf,0x50db,0x4e92,{0xa2,0xbd,0x44,0x54,0x88,0xd1,0xed,0x42}};
static const GUID p24_guid_dsfx_reverb   = {0x87fc0268,0x9a55,0x4360,{0x95,0xaa,0x00,0x4a,0x1d,0x9d,0xe2,0x6c}};
static const GUID p24_iid_dsfx_reverb    = {0x46858c3a,0x0dc6,0x45e3,{0xb7,0x60,0xd4,0xee,0xf1,0x6c,0xb3,0x25}};

typedef struct {
    DWORD             dwSize;
    DWORD             dwFlags;
    DWORD             dwBufferBytes;
    DWORD             dwReserved;
    P24_WAVEFORMATEX *lpwfxFormat;
    GUID              guid3DAlgorithm;
} P24_DSBUFFERDESC;

typedef struct {
    FLOAT fWetDryMix, fFeedback, fLeftDelay, fRightDelay;
    LONG  lPanDelay;
} P24_DSFX_ECHO;

typedef struct {
    FLOAT fInGain, fReverbMix, fReverbTime, fHighFreqRTRatio;
} P24_DSFX_REVERB;

typedef BOOL (CALLBACK *p24_ds_enum_cb)(GUID *, LPCWSTR, LPCWSTR, void *);
static BOOL CALLBACK p24_ds_cb(GUID *g, LPCWSTR desc, LPCWSTR mod, void *ctx)
{
    (void)g; (void)desc; (void)mod;
    if (ctx) (*(int *)ctx)++;
    return TRUE;
}

static void probe_p24_audio(p24_CoCreate_fn pCoCreate)
{
    /* XAudio2: prefer xaudio2_9.dll, fallback xaudio2_8.dll */
    const char *xa_dll = "xaudio2_9.dll";
    if (!gpa(xa_dll, "XAudio2Create")) xa_dll = "xaudio2_8.dll";

    P24_FN(xa_dll, HRESULT, XAudio2Create, (void **, UINT32, UINT32));
    P24_FN(xa_dll, HRESULT, CreateAudioReverb, (void **));
    P24_FN(xa_dll, HRESULT, CreateAudioVolumeMeter, (void **));

    void *xa2 = NULL, *mv = NULL, *src = NULL;

    PROBE_BEGIN("p24.audio.xa2.create");
        if (!XAudio2Create_) _ret = P24_MISSING;
        else { _ret = (uint32_t)XAudio2Create_(&xa2, 0, 0); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.audio.xa2.create_null");
        if (!XAudio2Create_) _ret = P24_MISSING;
        else { _ret = (uint32_t)XAudio2Create_(NULL, 0, 0); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    if (!xa2) {
        p24_skip("p24.audio.xa2.mastering_voice", "no_xa2");
    } else {
        HRESULT hmv = P24_M(xa2, 7, HRESULT, (void *, void **, UINT32, UINT32, UINT32, LPCWSTR, const void *, UINT32))(
            xa2, &mv, 0, 0, 0, NULL, NULL, 6 /* AudioCategory_GameEffects */);
        if (FAILED(hmv) || !mv) {
            /* Headless CI runner without audio endpoint: skip mastering-voice probes cleanly */
            p24_skip("p24.audio.xa2.mastering_voice", "no_audio_device");
        } else {
            PROBE_BEGIN("p24.audio.xa2.mastering_voice");
                _ret = (uint32_t)hmv;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
    }

    if (!mv) {
        p24_skip("p24.audio.xa2.submix_voice", "no_audio_device");
        p24_skip("p24.audio.xa2.src_voice_valid", "no_audio_device");
        p24_skip("p24.audio.xa2.src_voice_bad_fmt", "no_audio_device");
        p24_skip("p24.audio.xa2.src_voice_null_fmt", "no_audio_device");
        p24_skip("p24.audio.xa2.volume_roundtrip", "no_audio_device");
        p24_skip("p24.audio.xa2.freq_ratio_roundtrip", "no_audio_device");
        p24_skip("p24.audio.xa2.freq_ratio_oob", "no_audio_device");
        p24_skip("p24.audio.xa2.submit_and_state", "no_audio_device");
    } else {
        PROBE_BEGIN("p24.audio.xa2.submix_voice");
            void *sv = NULL;
            HRESULT hr = P24_M(xa2, 6, HRESULT, (void *, void **, UINT32, UINT32, UINT32, UINT32, const void *, const void *))(
                xa2, &sv, 2, 44100, 0, 0, NULL, NULL);
            if (sv) P24_M(sv, 18, void, (void *))(sv); /* DestroyVoice */
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        P24_WAVEFORMATEX wfx;
        p24_fill_pcm_wfx(&wfx, 2, 44100, 16);

        PROBE_BEGIN("p24.audio.xa2.src_voice_valid");
            _ret = (uint32_t)P24_M(xa2, 5, HRESULT, (void *, void **, const P24_WAVEFORMATEX *, UINT32, float, void *, const void *, const void *))(
                xa2, &src, &wfx, 0, 2.0f, NULL, NULL, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p24.audio.xa2.src_voice_bad_fmt");
            void *badv = NULL;
            P24_WAVEFORMATEX bw; memset(&bw, 0, sizeof(bw));
            bw.wFormatTag = 1; bw.nChannels = 0; bw.nSamplesPerSec = 0;
            _ret = (uint32_t)P24_M(xa2, 5, HRESULT, (void *, void **, const P24_WAVEFORMATEX *, UINT32, float, void *, const void *, const void *))(
                xa2, &badv, &bw, 0, 2.0f, NULL, NULL, NULL);
            if (badv) P24_M(badv, 18, void, (void *))(badv);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p24.audio.xa2.src_voice_null_fmt");
            void *badv = NULL;
            _ret = (uint32_t)P24_M(xa2, 5, HRESULT, (void *, void **, const P24_WAVEFORMATEX *, UINT32, float, void *, const void *, const void *))(
                xa2, &badv, NULL, 0, 2.0f, NULL, NULL, NULL);
            if (badv) P24_M(badv, 18, void, (void *))(badv);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p24.audio.xa2.volume_roundtrip");
            if (!src) _ret = P24_MISSING;
            else {
                HRESULT hr = P24_M(src, 12, HRESULT, (void *, float, UINT32))(src, 0.5f, 0);
                float v = -1.0f;
                P24_M(src, 13, void, (void *, float *))(src, &v);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d", p24_nearf(v, 0.5f, 1e-4f));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p24.audio.xa2.freq_ratio_roundtrip");
            if (!src) _ret = P24_MISSING;
            else {
                HRESULT hr = P24_M(src, 26, HRESULT, (void *, float, UINT32))(src, 1.5f, 0);
                float r = -1.0f;
                P24_M(src, 27, void, (void *, float *))(src, &r);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d", p24_nearf(r, 1.5f, 1e-4f));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p24.audio.xa2.freq_ratio_oob");
            if (!src) _ret = P24_MISSING;
            else {
                _ret = (uint32_t)P24_M(src, 26, HRESULT, (void *, float, UINT32))(src, 100.0f, 0);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p24.audio.xa2.submit_and_state");
            if (!src) _ret = P24_MISSING;
            else {
                static const BYTE silence[256] = { 0 };
                P24_XAUDIO2_BUFFER xb; memset(&xb, 0, sizeof(xb));
                xb.AudioBytes = sizeof(silence);
                xb.pAudioData = silence;
                xb.pContext = (void *)(uintptr_t)0x2424u;
                HRESULT hs = P24_M(src, 21, HRESULT, (void *, const P24_XAUDIO2_BUFFER *, const void *))(src, &xb, NULL);
                P24_XAUDIO2_VOICE_STATE st1, st2;
                memset(&st1, 0, sizeof(st1)); memset(&st2, 0, sizeof(st2));
                P24_M(src, 25, void, (void *, P24_XAUDIO2_VOICE_STATE *, UINT32))(src, &st1, 0);
                HRESULT hf = P24_M(src, 22, HRESULT, (void *))(src); /* FlushSourceBuffers */
                P24_M(src, 25, void, (void *, P24_XAUDIO2_VOICE_STATE *, UINT32))(src, &st2, 0);
                _ret = (uint32_t)hs;
                snprintf(_extra, sizeof(_extra), "q1=%u,ctx=%d,f=0x%lx,q2=%u",
                    st1.BuffersQueued, st1.pCurrentBufferContext == xb.pContext ? 1 : 0,
                    (unsigned long)(uint32_t)hf, st2.BuffersQueued);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        if (src) P24_M(src, 18, void, (void *))(src);
        P24_M(mv, 18, void, (void *))(mv);
    }

    PROBE_BEGIN("p24.audio.xa2.create_reverb");
        if (!CreateAudioReverb_) _ret = P24_MISSING;
        else {
            void *rev = NULL;
            HRESULT hr = CreateAudioReverb_(&rev);
            int nonnull = (rev != NULL);
            p24_rel(&rev);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "nn=%d", nonnull);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.audio.xa2.create_volmeter");
        if (!CreateAudioVolumeMeter_) _ret = P24_MISSING;
        else {
            void *vm = NULL;
            HRESULT hr = CreateAudioVolumeMeter_(&vm);
            int nonnull = (vm != NULL);
            p24_rel(&vm);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "nn=%d", nonnull);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.audio.xa2.db_amp_math");
        double (__cdecl *pow_)(double, double) = (double (__cdecl *)(double, double))gpa("msvcrt.dll", "pow");
        double (__cdecl *log10_)(double) = (double (__cdecl *)(double))gpa("msvcrt.dll", "log10");
        if (!pow_ || !log10_) _ret = P24_MISSING;
        else {
            /* Exact xaudio2.h inline formulas: powf(10, dB/20) and 20*log10f(amp) */
            float a0 = (float)pow_(10.0, 0.0 / 20.0);
            float a20 = (float)pow_(10.0, 20.0 / 20.0);
            float am6 = (float)pow_(10.0, -6.0 / 20.0);
            float db_back = (float)(20.0 * log10_((double)am6));
            _ret = (p24_nearf(a0, 1.0f, 1e-5f) && p24_nearf(a20, 10.0f, 1e-4f) &&
                    p24_nearf(am6, 0.5011872f, 1e-4f) && p24_nearf(db_back, -6.0f, 1e-3f)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    p24_rel(&xa2);

    /* DirectSound */
    P24_FN("dsound.dll", HRESULT, DirectSoundCreate8, (const GUID *, void **, void *));
    P24_FN("dsound.dll", HRESULT, DirectSoundCaptureCreate8, (const GUID *, void **, void *));
    P24_FN("dsound.dll", HRESULT, DirectSoundEnumerateW, (p24_ds_enum_cb, void *));

    PROBE_BEGIN("p24.audio.ds.enumerate_w");
        if (!DirectSoundEnumerateW_) _ret = P24_MISSING;
        else {
            int cnt = 0;
            _ret = (uint32_t)DirectSoundEnumerateW_(p24_ds_cb, &cnt);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.audio.ds.create8_null_out");
        if (!DirectSoundCreate8_) _ret = P24_MISSING;
        else { _ret = (uint32_t)DirectSoundCreate8_(NULL, NULL, NULL); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.audio.ds.capture8_null_out");
        if (!DirectSoundCaptureCreate8_) _ret = P24_MISSING;
        else { _ret = (uint32_t)DirectSoundCaptureCreate8_(NULL, NULL, NULL); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    void *ds_uninit = NULL;
    if (pCoCreate) pCoCreate(&p24_clsid_dsound8, NULL, 1, &p24_iid_idsound8, &ds_uninit);

    PROBE_BEGIN("p24.audio.ds.uninit_get_speaker");
        if (!ds_uninit) _ret = P24_MISSING;
        else {
            DWORD cfg = 0;
            _ret = (uint32_t)P24_M(ds_uninit, 8, HRESULT, (void *, DWORD *))(ds_uninit, &cfg);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.audio.ds.clsid_init_bogus");
        if (!ds_uninit) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)P24_M(ds_uninit, 10, HRESULT, (void *, const GUID *))(ds_uninit, &p24_guid_bogus);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
    p24_rel(&ds_uninit);

    void *ds8 = NULL;
    HRESULT hds = DirectSoundCreate8_ ? DirectSoundCreate8_(NULL, &ds8, NULL) : (HRESULT)P24_MISSING;
    if (FAILED(hds) || !ds8) {
        /* Headless runner without DSound device (DSERR_NODRIVER) */
        p24_skip("p24.audio.ds.create8_speaker", "no_audio_device");
        p24_skip("p24.audio.ds.buf_bad_size", "no_audio_device");
        p24_skip("p24.audio.ds.buf_bad_wfx", "no_audio_device");
        p24_skip("p24.audio.ds.buf_ctrl_unavail", "no_audio_device");
    } else {
        PROBE_BEGIN("p24.audio.ds.create8_speaker");
            DWORD cfg = 0;
            _ret = (uint32_t)P24_M(ds8, 8, HRESULT, (void *, DWORD *))(ds8, &cfg);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        P24_M(ds8, 6, HRESULT, (void *, HWND, DWORD))(ds8, GetDesktopWindow(), 1 /* DSSCL_NORMAL */);

        P24_WAVEFORMATEX wfx;
        p24_fill_pcm_wfx(&wfx, 2, 44100, 16);

        PROBE_BEGIN("p24.audio.ds.buf_bad_size");
            P24_DSBUFFERDESC d; memset(&d, 0, sizeof(d));
            d.dwSize = 4; d.dwBufferBytes = 4096; d.lpwfxFormat = &wfx;
            void *buf = NULL;
            _ret = (uint32_t)P24_M(ds8, 3, HRESULT, (void *, const P24_DSBUFFERDESC *, void **, void *))(ds8, &d, &buf, NULL);
            p24_rel(&buf);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p24.audio.ds.buf_bad_wfx");
            P24_WAVEFORMATEX bw; memset(&bw, 0, sizeof(bw));
            P24_DSBUFFERDESC d; memset(&d, 0, sizeof(d));
            d.dwSize = sizeof(d); d.dwBufferBytes = 4096; d.lpwfxFormat = &bw;
            void *buf = NULL;
            _ret = (uint32_t)P24_M(ds8, 3, HRESULT, (void *, const P24_DSBUFFERDESC *, void **, void *))(ds8, &d, &buf, NULL);
            p24_rel(&buf);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p24.audio.ds.buf_ctrl_unavail");
            P24_DSBUFFERDESC d; memset(&d, 0, sizeof(d));
            d.dwSize = sizeof(d);
            d.dwFlags = 0x00008000u; /* DSBCAPS_GLOBALFOCUS (no CTRLFREQUENCY) */
            d.dwBufferBytes = 4096;
            d.lpwfxFormat = &wfx;
            void *buf = NULL;
            HRESULT hc = P24_M(ds8, 3, HRESULT, (void *, const P24_DSBUFFERDESC *, void **, void *))(ds8, &d, &buf, NULL);
            if (SUCCEEDED(hc) && buf) {
                _ret = (uint32_t)P24_M(buf, 17, HRESULT, (void *, DWORD))(buf, 22050); /* SetFrequency */
                p24_rel(&buf);
            } else {
                _ret = (uint32_t)hc;
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        p24_rel(&ds8);
    }

    /* DirectSound FX DMO parameter validation (device-independent) */
    PROBE_BEGIN("p24.audio.ds.fx_echo_params");
        if (!pCoCreate) _ret = P24_MISSING;
        else {
            void *fx = NULL;
            HRESULT hr = pCoCreate(&p24_guid_dsfx_echo, NULL, 1, &p24_iid_dsfx_echo, &fx);
            if (SUCCEEDED(hr) && fx) {
                P24_DSFX_ECHO ep = { 40.0f, 30.0f, 250.0f, 250.0f, 0 }, out = { 0, 0, 0, 0, 0 };
                HRESULT hs = P24_M(fx, 3, HRESULT, (void *, const P24_DSFX_ECHO *))(fx, &ep);
                HRESULT hg = P24_M(fx, 4, HRESULT, (void *, P24_DSFX_ECHO *))(fx, &out);
                P24_DSFX_ECHO bad = ep; bad.fWetDryMix = 200.0f;
                HRESULT hb = P24_M(fx, 3, HRESULT, (void *, const P24_DSFX_ECHO *))(fx, &bad);
                p24_rel(&fx);
                _ret = (uint32_t)hb;
                snprintf(_extra, sizeof(_extra), "ok=%d",
                    (SUCCEEDED(hs) && SUCCEEDED(hg) && p24_nearf(out.fWetDryMix, 40.0f, 1e-2f) && p24_nearf(out.fLeftDelay, 250.0f, 1e-2f)) ? 1 : 0);
            } else {
                _ret = (uint32_t)hr;
            }
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.audio.ds.fx_reverb_params");
        if (!pCoCreate) _ret = P24_MISSING;
        else {
            void *fx = NULL;
            HRESULT hr = pCoCreate(&p24_guid_dsfx_reverb, NULL, 1, &p24_iid_dsfx_reverb, &fx);
            if (SUCCEEDED(hr) && fx) {
                P24_DSFX_REVERB rp = { -2.0f, -6.0f, 500.0f, 0.5f }, out = { 0, 0, 0, 0 };
                HRESULT hs = P24_M(fx, 3, HRESULT, (void *, const P24_DSFX_REVERB *))(fx, &rp);
                HRESULT hg = P24_M(fx, 4, HRESULT, (void *, P24_DSFX_REVERB *))(fx, &out);
                P24_DSFX_REVERB bad = rp; bad.fReverbTime = 99999.0f;
                HRESULT hb = P24_M(fx, 3, HRESULT, (void *, const P24_DSFX_REVERB *))(fx, &bad);
                p24_rel(&fx);
                _ret = (uint32_t)hb;
                snprintf(_extra, sizeof(_extra), "ok=%d",
                    (SUCCEEDED(hs) && SUCCEEDED(hg) && p24_nearf(out.fReverbTime, 500.0f, 1e-2f)) ? 1 : 0);
            } else {
                _ret = (uint32_t)hr;
            }
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
}

/* ================================================================== 6. p24.d3d10.* */

typedef struct { UINT ByteWidth, Usage, BindFlags, CPUAccessFlags, MiscFlags; } P24_D3D10_BUF_DESC;
typedef struct { UINT Count, Quality; } P24_DXGI_SAMPLE_DESC;
typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format;
    P24_DXGI_SAMPLE_DESC SampleDesc;
    UINT Usage, BindFlags, CPUAccessFlags, MiscFlags;
} P24_D3D10_TEX2D_DESC;
typedef struct { void *pData; UINT RowPitch; } P24_D3D10_MAPPED_TEX2D;
typedef struct {
    BOOL  AlphaToCoverageEnable;
    BOOL  BlendEnable[8];
    UINT  SrcBlend, DestBlend, BlendOp, SrcBlendAlpha, DestBlendAlpha, BlendOpAlpha;
    UINT8 RenderTargetWriteMask[8];
} P24_D3D10_BLEND_DESC;
typedef struct {
    UINT  FillMode, CullMode;
    BOOL  FrontCounterClockwise;
    INT   DepthBias;
    FLOAT DepthBiasClamp, SlopeScaledDepthBias;
    BOOL  DepthClipEnable, ScissorEnable, MultisampleEnable, AntialiasedLineEnable;
} P24_D3D10_RAST_DESC;
typedef struct { UINT Fail, DepthFail, Pass, Func; } P24_D3D10_DSOP;
typedef struct {
    BOOL  DepthEnable;
    UINT  DepthWriteMask, DepthFunc;
    BOOL  StencilEnable;
    UINT8 StencilReadMask, StencilWriteMask;
    P24_D3D10_DSOP FrontFace, BackFace;
} P24_D3D10_DS_DESC;

static void probe_p24_d3d10(void)
{
    P24_FN("d3d10.dll",   HRESULT, D3D10CreateDevice,  (void *, UINT, HMODULE, UINT, UINT, void **));
    P24_FN("d3d10.dll",   HRESULT, D3D10CreateBlob,    (SIZE_T, void **));
    P24_FN("d3d10_1.dll", HRESULT, D3D10CreateDevice1, (void *, UINT, HMODULE, UINT, UINT, UINT, void **));

    PROBE_BEGIN("p24.d3d10.blob.create");
        if (!D3D10CreateBlob_) _ret = P24_MISSING;
        else {
            void *blob = NULL;
            HRESULT hr = D3D10CreateBlob_(256, &blob);
            int ok = 0;
            if (SUCCEEDED(hr) && blob) {
                BYTE *p = (BYTE *)P24_M(blob, 3, void *, (void *))(blob);
                SIZE_T sz = P24_M(blob, 4, SIZE_T, (void *))(blob);
                if (p && sz == 256) { p[0] = 0x5A; p[255] = 0xA5; ok = (p[0] == 0x5A && p[255] == 0xA5); }
                p24_rel(&blob);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.blob.null_out");
        if (!D3D10CreateBlob_) _ret = P24_MISSING;
        else { _ret = (uint32_t)D3D10CreateBlob_(64, NULL); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.create_device_bad_sdk");
        if (!D3D10CreateDevice_) _ret = P24_MISSING;
        else {
            void *d = NULL;
            _ret = (uint32_t)D3D10CreateDevice_(NULL, 5 /* WARP */, NULL, 0, 999, &d);
            p24_rel(&d);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    void *dev = NULL;
    PROBE_BEGIN("p24.d3d10.create_device_warp");
        if (!D3D10CreateDevice_) _ret = P24_MISSING;
        else {
            HRESULT hr = D3D10CreateDevice_(NULL, 5 /* WARP */, NULL, 0, 29 /* D3D10_SDK_VERSION */, &dev);
            if (FAILED(hr)) hr = D3D10CreateDevice_(NULL, 1 /* REFERENCE */, NULL, 0, 29, &dev);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.create_device1_warp");
        if (!D3D10CreateDevice1_) _ret = P24_MISSING;
        else {
            void *dev1 = NULL;
            HRESULT hr = D3D10CreateDevice1_(NULL, 5 /* WARP */, NULL, 0, 0xa100 /* 10_1 */, 0x20 /* D3D10_1_SDK_VERSION */, &dev1);
            if (FAILED(hr)) hr = D3D10CreateDevice1_(NULL, 5, NULL, 0, 0xa000 /* 10_0 */, 0x20, &dev1);
            p24_rel(&dev1);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    if (!dev) {
        static const char *const skip_ids[] = {
            "p24.d3d10.buf.vertex_valid", "p24.d3d10.buf.index_valid", "p24.d3d10.buf.cbuffer_valid",
            "p24.d3d10.buf.cbuffer_unaligned", "p24.d3d10.buf.zero_size", "p24.d3d10.buf.immutable_no_data",
            "p24.d3d10.buf.staging_map_roundtrip", "p24.d3d10.tex2d.staging_map_roundtrip",
            "p24.d3d10.tex2d.zero_dim", "p24.d3d10.tex2d.bad_fmt",
            "p24.d3d10.state.blend_dedup", "p24.d3d10.state.rasterizer_dedup",
            "p24.d3d10.state.depth_stencil_dedup", "p24.d3d10.state.blend_null_desc",
            "p24.d3d10.check_fmt.rgba8", "p24.d3d10.check_fmt.unknown", "p24.d3d10.check_fmt.null_out"
        };
        for (size_t i = 0; i < sizeof(skip_ids) / sizeof(skip_ids[0]); i++) p24_skip(skip_ids[i], "no_d3d10_dev");
        return;
    }

    PROBE_BEGIN("p24.d3d10.buf.vertex_valid");
        P24_D3D10_BUF_DESC bd = { 256, 0 /* DEFAULT */, 1 /* VERTEX */, 0, 0 }, out = { 0,0,0,0,0 };
        void *b = NULL;
        HRESULT hr = P24_M(dev, 71, HRESULT, (void *, const P24_D3D10_BUF_DESC *, const void *, void **))(dev, &bd, NULL, &b);
        if (b) { P24_M(b, 12, void, (void *, P24_D3D10_BUF_DESC *))(b, &out); p24_rel(&b); }
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "bw=%u", out.ByteWidth);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.buf.index_valid");
        P24_D3D10_BUF_DESC bd = { 128, 0, 2 /* INDEX */, 0, 0 };
        void *b = NULL;
        _ret = (uint32_t)P24_M(dev, 71, HRESULT, (void *, const P24_D3D10_BUF_DESC *, const void *, void **))(dev, &bd, NULL, &b);
        p24_rel(&b);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.buf.cbuffer_valid");
        P24_D3D10_BUF_DESC bd = { 64, 0, 4 /* CONSTANT */, 0, 0 };
        void *b = NULL;
        _ret = (uint32_t)P24_M(dev, 71, HRESULT, (void *, const P24_D3D10_BUF_DESC *, const void *, void **))(dev, &bd, NULL, &b);
        p24_rel(&b);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.buf.cbuffer_unaligned");
        P24_D3D10_BUF_DESC bd = { 20, 0, 4 /* CONSTANT, not 16B-aligned */, 0, 0 };
        void *b = NULL;
        _ret = (uint32_t)P24_M(dev, 71, HRESULT, (void *, const P24_D3D10_BUF_DESC *, const void *, void **))(dev, &bd, NULL, &b);
        p24_rel(&b);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.buf.zero_size");
        P24_D3D10_BUF_DESC bd = { 0, 0, 1, 0, 0 };
        void *b = NULL;
        _ret = (uint32_t)P24_M(dev, 71, HRESULT, (void *, const P24_D3D10_BUF_DESC *, const void *, void **))(dev, &bd, NULL, &b);
        p24_rel(&b);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.buf.immutable_no_data");
        P24_D3D10_BUF_DESC bd = { 64, 1 /* IMMUTABLE */, 1, 0, 0 };
        void *b = NULL;
        _ret = (uint32_t)P24_M(dev, 71, HRESULT, (void *, const P24_D3D10_BUF_DESC *, const void *, void **))(dev, &bd, NULL, &b);
        p24_rel(&b);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.buf.staging_map_roundtrip");
        P24_D3D10_BUF_DESC bd = { 64, 3 /* STAGING */, 0, 0x30000u /* READ|WRITE */, 0 };
        void *b = NULL;
        HRESULT hr = P24_M(dev, 71, HRESULT, (void *, const P24_D3D10_BUF_DESC *, const void *, void **))(dev, &bd, NULL, &b);
        int ok = 0;
        if (SUCCEEDED(hr) && b) {
            void *p = NULL;
            if (SUCCEEDED(P24_M(b, 10, HRESULT, (void *, UINT, UINT, void **))(b, 2 /* WRITE */, 0, &p)) && p) {
                for (int i = 0; i < 64; i++) ((BYTE *)p)[i] = (BYTE)(i ^ 0xA5);
                P24_M(b, 11, void, (void *))(b);
                p = NULL;
                if (SUCCEEDED(P24_M(b, 10, HRESULT, (void *, UINT, UINT, void **))(b, 1 /* READ */, 0, &p)) && p) {
                    ok = 1;
                    for (int i = 0; i < 64; i++) if (((BYTE *)p)[i] != (BYTE)(i ^ 0xA5)) ok = 0;
                    P24_M(b, 11, void, (void *))(b);
                }
            }
            p24_rel(&b);
        }
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", ok);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.tex2d.staging_map_roundtrip");
        P24_D3D10_TEX2D_DESC td = { 16, 16, 1, 1, 28 /* R8G8B8A8_UNORM */, { 1, 0 }, 3 /* STAGING */, 0, 0x30000u, 0 };
        void *tex = NULL;
        HRESULT hr = P24_M(dev, 73, HRESULT, (void *, const P24_D3D10_TEX2D_DESC *, const void *, void **))(dev, &td, NULL, &tex);
        int ok = 0;
        if (SUCCEEDED(hr) && tex) {
            P24_D3D10_MAPPED_TEX2D mt = { NULL, 0 };
            if (SUCCEEDED(P24_M(tex, 10, HRESULT, (void *, UINT, UINT, UINT, P24_D3D10_MAPPED_TEX2D *))(tex, 0, 2, 0, &mt)) && mt.pData && mt.RowPitch >= 64) {
                for (UINT y = 0; y < 16; y++) {
                    BYTE *row = (BYTE *)mt.pData + y * mt.RowPitch;
                    for (UINT x = 0; x < 64; x++) row[x] = (BYTE)((y * 17 + x) & 0xFF);
                }
                P24_M(tex, 11, void, (void *, UINT))(tex, 0);
                mt.pData = NULL; mt.RowPitch = 0;
                if (SUCCEEDED(P24_M(tex, 10, HRESULT, (void *, UINT, UINT, UINT, P24_D3D10_MAPPED_TEX2D *))(tex, 0, 1, 0, &mt)) && mt.pData && mt.RowPitch >= 64) {
                    ok = 1;
                    for (UINT y = 0; y < 16 && ok; y++) {
                        BYTE *row = (BYTE *)mt.pData + y * mt.RowPitch;
                        for (UINT x = 0; x < 64; x++) if (row[x] != (BYTE)((y * 17 + x) & 0xFF)) { ok = 0; break; }
                    }
                    P24_M(tex, 11, void, (void *, UINT))(tex, 0);
                }
            }
            p24_rel(&tex);
        }
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", ok);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.tex2d.zero_dim");
        P24_D3D10_TEX2D_DESC td = { 0, 16, 1, 1, 28, { 1, 0 }, 0, 8, 0, 0 };
        void *tex = NULL;
        _ret = (uint32_t)P24_M(dev, 73, HRESULT, (void *, const P24_D3D10_TEX2D_DESC *, const void *, void **))(dev, &td, NULL, &tex);
        p24_rel(&tex);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.tex2d.bad_fmt");
        P24_D3D10_TEX2D_DESC td = { 16, 16, 1, 1, 0 /* UNKNOWN */, { 1, 0 }, 0, 8, 0, 0 };
        void *tex = NULL;
        _ret = (uint32_t)P24_M(dev, 73, HRESULT, (void *, const P24_D3D10_TEX2D_DESC *, const void *, void **))(dev, &td, NULL, &tex);
        p24_rel(&tex);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.state.blend_dedup");
        P24_D3D10_BLEND_DESC bd; memset(&bd, 0, sizeof(bd));
        bd.SrcBlend = 2; bd.DestBlend = 1; bd.BlendOp = 1;
        bd.SrcBlendAlpha = 2; bd.DestBlendAlpha = 1; bd.BlendOpAlpha = 1;
        for (int i = 0; i < 8; i++) bd.RenderTargetWriteMask[i] = 0x0F;
        void *s1 = NULL, *s2 = NULL;
        HRESULT h1 = P24_M(dev, 83, HRESULT, (void *, const P24_D3D10_BLEND_DESC *, void **))(dev, &bd, &s1);
        HRESULT h2 = P24_M(dev, 83, HRESULT, (void *, const P24_D3D10_BLEND_DESC *, void **))(dev, &bd, &s2);
        int eq = (SUCCEEDED(h1) && SUCCEEDED(h2) && s1 != NULL && s1 == s2);
        p24_rel(&s2); p24_rel(&s1);
        _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
        snprintf(_extra, sizeof(_extra), "eq=%d", eq);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.state.rasterizer_dedup");
        P24_D3D10_RAST_DESC rd; memset(&rd, 0, sizeof(rd));
        rd.FillMode = 3 /* SOLID */; rd.CullMode = 3 /* BACK */; rd.DepthClipEnable = TRUE;
        void *s1 = NULL, *s2 = NULL;
        HRESULT h1 = P24_M(dev, 85, HRESULT, (void *, const P24_D3D10_RAST_DESC *, void **))(dev, &rd, &s1);
        HRESULT h2 = P24_M(dev, 85, HRESULT, (void *, const P24_D3D10_RAST_DESC *, void **))(dev, &rd, &s2);
        int eq = (SUCCEEDED(h1) && SUCCEEDED(h2) && s1 != NULL && s1 == s2);
        p24_rel(&s2); p24_rel(&s1);
        _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
        snprintf(_extra, sizeof(_extra), "eq=%d", eq);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.state.depth_stencil_dedup");
        P24_D3D10_DS_DESC dsd; memset(&dsd, 0, sizeof(dsd));
        dsd.DepthEnable = TRUE; dsd.DepthWriteMask = 1; dsd.DepthFunc = 2 /* LESS */;
        dsd.StencilReadMask = 0xFF; dsd.StencilWriteMask = 0xFF;
        dsd.FrontFace.Fail = 1; dsd.FrontFace.DepthFail = 1; dsd.FrontFace.Pass = 1; dsd.FrontFace.Func = 8;
        dsd.BackFace = dsd.FrontFace;
        void *s1 = NULL, *s2 = NULL;
        HRESULT h1 = P24_M(dev, 84, HRESULT, (void *, const P24_D3D10_DS_DESC *, void **))(dev, &dsd, &s1);
        HRESULT h2 = P24_M(dev, 84, HRESULT, (void *, const P24_D3D10_DS_DESC *, void **))(dev, &dsd, &s2);
        int eq = (SUCCEEDED(h1) && SUCCEEDED(h2) && s1 != NULL && s1 == s2);
        p24_rel(&s2); p24_rel(&s1);
        _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
        snprintf(_extra, sizeof(_extra), "eq=%d", eq);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.state.blend_null_desc");
        void *s = NULL;
        _ret = (uint32_t)P24_M(dev, 83, HRESULT, (void *, const P24_D3D10_BLEND_DESC *, void **))(dev, NULL, &s);
        p24_rel(&s);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.check_fmt.rgba8");
        UINT sup = 0;
        HRESULT hr = P24_M(dev, 90, HRESULT, (void *, UINT, UINT *))(dev, 28 /* R8G8B8A8_UNORM */, &sup);
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "tex=%d,rt=%d", (sup & 0x20u) ? 1 : 0, (sup & 0x4000u) ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.check_fmt.unknown");
        UINT sup = 0;
        _ret = (uint32_t)P24_M(dev, 90, HRESULT, (void *, UINT, UINT *))(dev, 0, &sup);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d3d10.check_fmt.null_out");
        _ret = (uint32_t)P24_M(dev, 90, HRESULT, (void *, UINT, UINT *))(dev, 28, NULL);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    p24_rel(&dev);
}

/* ================================================================== 7. p24.legacygfx.* */

static const GUID p24_iid_iddraw7 = {0x15e65ec0,0x3b9c,0x11d2,{0xb9,0x2f,0x00,0x60,0x97,0x97,0xea,0x5b}};

typedef struct { DWORD a, b; } P24_DDCK;
typedef struct {
    DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount;
    DWORD dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask;
} P24_DDPF;
typedef struct {
    DWORD    dwSize, dwFlags, dwHeight, dwWidth;
    LONG     lPitch;
    DWORD    dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void    *lpSurface;
    P24_DDCK ck1, ck2, ck3, ck4;
    P24_DDPF ddpfPixelFormat;
    DWORD    ddsCaps;
} P24_DDSURFACEDESC;

static void probe_p24_legacygfx(void)
{
    P24_FN("ddraw.dll", HRESULT, DirectDrawCreate,   (GUID *, void **, void *));
    P24_FN("ddraw.dll", HRESULT, DirectDrawCreateEx, (GUID *, void **, const GUID *, void *));
    P24_FN("d3drm.dll", HRESULT, Direct3DRMCreate,   (void **));

    void *dd = NULL;
    PROBE_BEGIN("p24.legacygfx.ddraw.create");
        if (!DirectDrawCreate_) _ret = P24_MISSING;
        else {
            HRESULT hr = DirectDrawCreate_((GUID *)(uintptr_t)2 /* DDCREATE_EMULATIONONLY */, &dd, NULL);
            if (FAILED(hr)) hr = DirectDrawCreate_(NULL, &dd, NULL);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.legacygfx.ddraw.create_ex");
        if (!DirectDrawCreateEx_) _ret = P24_MISSING;
        else {
            void *dd7 = NULL;
            HRESULT hr = DirectDrawCreateEx_(NULL, &dd7, &p24_iid_iddraw7, NULL);
            p24_rel(&dd7);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.legacygfx.ddraw.create_ex_bad_iid");
        if (!DirectDrawCreateEx_) _ret = P24_MISSING;
        else {
            void *dd7 = NULL;
            _ret = (uint32_t)DirectDrawCreateEx_(NULL, &dd7, &p24_guid_bogus, NULL);
            p24_rel(&dd7);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    if (!dd) {
        static const char *const dd_skips[] = {
            "p24.legacygfx.ddraw.set_coop_normal", "p24.legacygfx.ddraw.set_coop_excl_null",
            "p24.legacygfx.ddraw.clipper_roundtrip", "p24.legacygfx.ddraw.clipper_null_size",
            "p24.legacygfx.ddraw.palette_roundtrip", "p24.legacygfx.ddraw.surface_offscreen_lock",
            "p24.legacygfx.ddraw.surface_bad_size", "p24.legacygfx.ddraw.surface_bad_caps"
        };
        for (size_t i = 0; i < sizeof(dd_skips) / sizeof(dd_skips[0]); i++) p24_skip(dd_skips[i], "no_ddraw");
    } else {
        PROBE_BEGIN("p24.legacygfx.ddraw.set_coop_normal");
            _ret = (uint32_t)P24_M(dd, 20, HRESULT, (void *, HWND, DWORD))(dd, NULL, 8 /* DDSCL_NORMAL */);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p24.legacygfx.ddraw.set_coop_excl_null");
            _ret = (uint32_t)P24_M(dd, 20, HRESULT, (void *, HWND, DWORD))(dd, NULL, 0x11 /* EXCLUSIVE|FULLSCREEN */);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        void *clip = NULL;
        P24_M(dd, 4, HRESULT, (void *, DWORD, void **, void *))(dd, 0, &clip, NULL);

        PROBE_BEGIN("p24.legacygfx.ddraw.clipper_roundtrip");
            if (!clip) _ret = P24_MISSING;
            else {
                struct { RGNDATAHEADER hdr; RECT r[2]; } in_rd, out_rd;
                memset(&in_rd, 0, sizeof(in_rd)); memset(&out_rd, 0, sizeof(out_rd));
                in_rd.hdr.dwSize = sizeof(RGNDATAHEADER);
                in_rd.hdr.iType = RDH_RECTANGLES;
                in_rd.hdr.nCount = 2;
                in_rd.hdr.nRgnSize = sizeof(in_rd.r);
                in_rd.hdr.rcBound.left = 0; in_rd.hdr.rcBound.top = 0;
                in_rd.hdr.rcBound.right = 40; in_rd.hdr.rcBound.bottom = 30;
                in_rd.r[0].left = 0;  in_rd.r[0].top = 0;  in_rd.r[0].right = 20; in_rd.r[0].bottom = 10;
                in_rd.r[1].left = 10; in_rd.r[1].top = 20; in_rd.r[1].right = 40; in_rd.r[1].bottom = 30;
                HRESULT hs = P24_M(clip, 7, HRESULT, (void *, RGNDATA *, DWORD))(clip, (RGNDATA *)&in_rd, 0);
                DWORD sz = sizeof(out_rd);
                HRESULT hg = P24_M(clip, 3, HRESULT, (void *, RECT *, RGNDATA *, DWORD *))(clip, NULL, (RGNDATA *)&out_rd, &sz);
                int ok = (SUCCEEDED(hs) && SUCCEEDED(hg) && out_rd.hdr.nCount == 2 &&
                          memcmp(out_rd.r, in_rd.r, sizeof(in_rd.r)) == 0);
                _ret = (uint32_t)(SUCCEEDED(hs) ? hg : hs);
                snprintf(_extra, sizeof(_extra), "ok=%d", ok);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p24.legacygfx.ddraw.clipper_null_size");
            if (!clip) _ret = P24_MISSING;
            else {
                _ret = (uint32_t)P24_M(clip, 3, HRESULT, (void *, RECT *, RGNDATA *, DWORD *))(clip, NULL, NULL, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
        p24_rel(&clip);

        PROBE_BEGIN("p24.legacygfx.ddraw.palette_roundtrip");
            PALETTEENTRY pe[256], mod[4], out[4];
            for (int i = 0; i < 256; i++) { pe[i].peRed = (BYTE)i; pe[i].peGreen = (BYTE)(255 - i); pe[i].peBlue = (BYTE)(i ^ 0x55); pe[i].peFlags = 0; }
            void *pal = NULL;
            HRESULT hc = P24_M(dd, 5, HRESULT, (void *, DWORD, PALETTEENTRY *, void **, void *))(dd, 0x44 /* DDPCAPS_8BIT|ALLOW256 */, pe, &pal, NULL);
            int ok = 0;
            if (SUCCEEDED(hc) && pal) {
                for (int i = 0; i < 4; i++) { mod[i].peRed = (BYTE)(10 + i); mod[i].peGreen = (BYTE)(20 + i); mod[i].peBlue = (BYTE)(30 + i); mod[i].peFlags = 0; }
                HRESULT hs = P24_M(pal, 6, HRESULT, (void *, DWORD, DWORD, DWORD, PALETTEENTRY *))(pal, 0, 10, 4, mod);
                memset(out, 0, sizeof(out));
                HRESULT hg = P24_M(pal, 4, HRESULT, (void *, DWORD, DWORD, DWORD, PALETTEENTRY *))(pal, 0, 10, 4, out);
                if (SUCCEEDED(hs) && SUCCEEDED(hg)) {
                    ok = 1;
                    for (int i = 0; i < 4; i++)
                        if (out[i].peRed != mod[i].peRed || out[i].peGreen != mod[i].peGreen || out[i].peBlue != mod[i].peBlue) ok = 0;
                }
                p24_rel(&pal);
            }
            _ret = (uint32_t)hc;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p24.legacygfx.ddraw.surface_offscreen_lock");
            P24_DDSURFACEDESC sd; memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.dwFlags = 0x1007u; /* CAPS|HEIGHT|WIDTH|PIXELFORMAT */
            sd.dwWidth = 16; sd.dwHeight = 16;
            sd.ddpfPixelFormat.dwSize = sizeof(P24_DDPF);
            sd.ddpfPixelFormat.dwFlags = 0x40u; /* DDPF_RGB */
            sd.ddpfPixelFormat.dwRGBBitCount = 32;
            sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
            sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
            sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
            sd.ddsCaps = 0x0840u; /* OFFSCREENPLAIN | SYSTEMMEMORY */
            void *surf = NULL;
            HRESULT hc = P24_M(dd, 6, HRESULT, (void *, P24_DDSURFACEDESC *, void **, void *))(dd, &sd, &surf, NULL);
            int ok = 0;
            if (SUCCEEDED(hc) && surf) {
                P24_DDSURFACEDESC qd; memset(&qd, 0, sizeof(qd)); qd.dwSize = sizeof(qd);
                HRESULT hd = P24_M(surf, 22, HRESULT, (void *, P24_DDSURFACEDESC *))(surf, &qd);
                P24_DDSURFACEDESC ld; memset(&ld, 0, sizeof(ld)); ld.dwSize = sizeof(ld);
                HRESULT hl1 = P24_M(surf, 25, HRESULT, (void *, RECT *, P24_DDSURFACEDESC *, DWORD, HANDLE))(surf, NULL, &ld, 1 /* DDLOCK_WAIT */, NULL);
                if (SUCCEEDED(hl1) && ld.lpSurface && ld.lPitch >= 64) {
                    ((DWORD *)ld.lpSurface)[0] = 0x11223344u;
                    ((DWORD *)((BYTE *)ld.lpSurface + ld.lPitch * 15))[15] = 0x55667788u;
                    P24_M(surf, 32, HRESULT, (void *, void *))(surf, NULL);
                    memset(&ld, 0, sizeof(ld)); ld.dwSize = sizeof(ld);
                    if (SUCCEEDED(P24_M(surf, 25, HRESULT, (void *, RECT *, P24_DDSURFACEDESC *, DWORD, HANDLE))(surf, NULL, &ld, 1, NULL)) && ld.lpSurface) {
                        ok = (SUCCEEDED(hd) && qd.dwWidth == 16 && qd.dwHeight == 16 &&
                              ((DWORD *)ld.lpSurface)[0] == 0x11223344u &&
                              ((DWORD *)((BYTE *)ld.lpSurface + ld.lPitch * 15))[15] == 0x55667788u);
                        P24_M(surf, 32, HRESULT, (void *, void *))(surf, NULL);
                    }
                }
                p24_rel(&surf);
            }
            _ret = (uint32_t)hc;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p24.legacygfx.ddraw.surface_bad_size");
            P24_DDSURFACEDESC sd; memset(&sd, 0, sizeof(sd)); sd.dwSize = 4;
            void *surf = NULL;
            _ret = (uint32_t)P24_M(dd, 6, HRESULT, (void *, P24_DDSURFACEDESC *, void **, void *))(dd, &sd, &surf, NULL);
            p24_rel(&surf);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p24.legacygfx.ddraw.surface_bad_caps");
            P24_DDSURFACEDESC sd; memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd); sd.dwFlags = 1 /* DDSD_CAPS */; sd.ddsCaps = 0;
            void *surf = NULL;
            _ret = (uint32_t)P24_M(dd, 6, HRESULT, (void *, P24_DDSURFACEDESC *, void **, void *))(dd, &sd, &surf, NULL);
            p24_rel(&surf);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        p24_rel(&dd);
    }

    /* Direct3DRM (optional legacy DLL: skip cleanly if absent on Win11 10.0.26100) */
    if (!Direct3DRMCreate_) {
        static const char *const rm_skips[] = {
            "p24.legacygfx.d3drm.create", "p24.legacygfx.d3drm.create_frame",
            "p24.legacygfx.d3drm.meshbuilder_verts", "p24.legacygfx.d3drm.meshbuilder_face",
            "p24.legacygfx.d3drm.create_material", "p24.legacygfx.d3drm.create_light_rgb",
            "p24.legacygfx.d3drm.create_viewport_null"
        };
        for (size_t i = 0; i < sizeof(rm_skips) / sizeof(rm_skips[0]); i++) p24_skip(rm_skips[i], "no_d3drm_dll");
        return;
    }

    void *rm = NULL;
    PROBE_BEGIN("p24.legacygfx.d3drm.create");
        _ret = (uint32_t)Direct3DRMCreate_(&rm);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.legacygfx.d3drm.create_frame");
        if (!rm) _ret = P24_MISSING;
        else {
            void *fr = NULL;
            _ret = (uint32_t)P24_M(rm, 4, HRESULT, (void *, void *, void **))(rm, NULL, &fr);
            p24_rel(&fr);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    void *mb = NULL;
    PROBE_BEGIN("p24.legacygfx.d3drm.meshbuilder_verts");
        if (!rm) _ret = P24_MISSING;
        else {
            HRESULT hr = P24_M(rm, 6, HRESULT, (void *, void **))(rm, &mb);
            int i0 = -1, i1 = -1, i2 = -1, vc = -1;
            if (SUCCEEDED(hr) && mb) {
                i0 = P24_M(mb, 40, int, (void *, float, float, float))(mb, 0.0f, 0.0f, 0.0f);
                i1 = P24_M(mb, 40, int, (void *, float, float, float))(mb, 1.0f, 0.0f, 0.0f);
                i2 = P24_M(mb, 40, int, (void *, float, float, float))(mb, 0.0f, 1.0f, 0.0f);
                vc = P24_M(mb, 46, int, (void *))(mb);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "i=%d,%d,%d,vc=%d", i0, i1, i2, vc);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.legacygfx.d3drm.meshbuilder_face");
        if (!mb) _ret = P24_MISSING;
        else {
            void *face = NULL;
            HRESULT hr = P24_M(rm, 7, HRESULT, (void *, void **))(rm, &face); /* CreateFace */
            HRESULT ha = E_FAIL;
            int fc = -1;
            if (SUCCEEDED(hr) && face) {
                P24_M(face, 11, HRESULT, (void *, float, float, float))(face, 0.0f, 0.0f, 0.0f);
                P24_M(face, 11, HRESULT, (void *, float, float, float))(face, 1.0f, 0.0f, 0.0f);
                P24_M(face, 11, HRESULT, (void *, float, float, float))(face, 0.0f, 1.0f, 0.0f);
                ha = P24_M(mb, 22, HRESULT, (void *, void *))(mb, face);
                fc = P24_M(mb, 45, int, (void *))(mb);
                p24_rel(&face);
            }
            _ret = (uint32_t)ha;
            snprintf(_extra, sizeof(_extra), "fc=%d", fc);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
    p24_rel(&mb);

    PROBE_BEGIN("p24.legacygfx.d3drm.create_material");
        if (!rm) _ret = P24_MISSING;
        else {
            void *mat = NULL;
            _ret = (uint32_t)P24_M(rm, 13, HRESULT, (void *, float, void **))(rm, 16.0f, &mat);
            p24_rel(&mat);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.legacygfx.d3drm.create_light_rgb");
        if (!rm) _ret = P24_MISSING;
        else {
            void *lt = NULL;
            _ret = (uint32_t)P24_M(rm, 12, HRESULT, (void *, DWORD, float, float, float, void **))(rm, 1 /* POINT */, 1.0f, 0.5f, 0.25f, &lt);
            p24_rel(&lt);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.legacygfx.d3drm.create_viewport_null");
        if (!rm) _ret = P24_MISSING;
        else {
            void *vp = NULL;
            _ret = (uint32_t)P24_M(rm, 20, HRESULT, (void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void **))(rm, NULL, NULL, 0, 0, 64, 64, &vp);
            p24_rel(&vp);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    p24_rel(&rm);
}

/* ================================================================== 8. p24.d2d1.* */

typedef struct { FLOAT x, y; } P24_D2D_PT;
typedef struct { UINT32 width, height; } P24_D2D_SIZE_U;
typedef struct { FLOAT left, top, right, bottom; } P24_D2D_RECT;
typedef struct { FLOAT r, g, b, a; } P24_D2D_COLOR;
typedef struct { FLOAT m11, m12, m21, m22, dx, dy; } P24_D2D_MAT3X2;
typedef struct { UINT format, alphaMode; } P24_D2D_PXFMT;
typedef struct { P24_D2D_PXFMT pixelFormat; FLOAT dpiX, dpiY; } P24_D2D_BMP_PROPS;
typedef struct { P24_D2D_PXFMT pixelFormat; FLOAT dpiX, dpiY; UINT32 bitmapOptions; void *colorContext; } P24_D2D_BMP_PROPS1;
typedef struct { UINT32 pitch; BYTE *bits; } P24_D2D_MAPPED_RECT;
typedef struct { FLOAT position; P24_D2D_COLOR color; } P24_D2D_GRAD_STOP;
typedef struct { P24_D2D_PT startPoint, endPoint; } P24_D2D_LIN_GRAD_PROPS;
typedef struct { P24_D2D_PT center, originOffset; FLOAT radiusX, radiusY; } P24_D2D_RAD_GRAD_PROPS;
typedef struct { UINT extendModeX, extendModeY, interpolationMode; } P24_D2D_BMP_BRUSH_PROPS;
typedef struct {
    P24_D2D_RECT   contentBounds;
    void          *geometricMask;
    UINT           maskAntialiasMode;
    P24_D2D_MAT3X2 maskTransform;
    FLOAT          opacity;
    void          *opacityBrush;
    UINT           layerOptions;
} P24_D2D_LAYER_PARAMS;

static const GUID p24_iid_d2d1_fac1   = {0xbb12d362,0xdaee,0x4b9a,{0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f}};
static const GUID p24_iid_dxgi_dev    = {0x54ec77fa,0x1377,0x44e6,{0x8c,0x32,0x88,0xfd,0x5f,0x44,0xc8,0x4c}};
static const GUID p24_clsid_fx_blur   = {0x1feb6d69,0x2fe6,0x4ac9,{0x8c,0x58,0x1d,0x7f,0x93,0xe7,0xa6,0xa5}};
static const GUID p24_clsid_fx_cmat   = {0x921f03d6,0x641c,0x47df,{0x85,0x2d,0xb4,0xbb,0x61,0x53,0xae,0x11}};
static const GUID p24_clsid_fx_flood  = {0x61c23c20,0xae69,0x4d8e,{0x94,0xcf,0x50,0x07,0x8d,0xf6,0x38,0xf2}};

static int p24_d2d_read_px(void *dc, void *tgt, void *cpu, UINT32 x, UINT32 y, BYTE bgra[4])
{
    (void)dc;
    memset(bgra, 0, 4);
    if (!tgt || !cpu) return 0;
    HRESULT hc = P24_M(cpu, 8, HRESULT, (void *, const void *, void *, const void *))(cpu, NULL, tgt, NULL);
    if (FAILED(hc)) return 0;
    P24_D2D_MAPPED_RECT mr = { 0, NULL };
    HRESULT hm = P24_M(cpu, 14, HRESULT, (void *, UINT32, P24_D2D_MAPPED_RECT *))(cpu, 1 /* READ */, &mr);
    if (FAILED(hm) || !mr.bits) return 0;
    memcpy(bgra, mr.bits + y * mr.pitch + x * 4, 4);
    P24_M(cpu, 15, HRESULT, (void *))(cpu);
    return 1;
}

static void probe_p24_d2d1(void)
{
    P24_FN("d2d1.dll", HRESULT, D2D1CreateFactory, (UINT, const GUID *, const void *, void **));
    P24_FN("d2d1.dll", void,    D2D1MakeRotateMatrix, (FLOAT, P24_D2D_PT, P24_D2D_MAT3X2 *));
    P24_FN("d2d1.dll", void,    D2D1MakeSkewMatrix, (FLOAT, FLOAT, P24_D2D_PT, P24_D2D_MAT3X2 *));
    P24_FN("d2d1.dll", BOOL,    D2D1IsMatrixInvertible, (const P24_D2D_MAT3X2 *));
    P24_FN("d2d1.dll", BOOL,    D2D1InvertMatrix, (P24_D2D_MAT3X2 *));
    P24_FN("d3d11.dll", HRESULT, D3D11CreateDevice, (void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **));

    /* Matrix math (pure exports) */
    PROBE_BEGIN("p24.d2d1.math.rotate_90");
        if (!D2D1MakeRotateMatrix_) _ret = P24_MISSING;
        else {
            P24_D2D_MAT3X2 m; P24_D2D_PT c = { 0.0f, 0.0f };
            D2D1MakeRotateMatrix_(90.0f, c, &m);
            _ret = (p24_nearf(m.m11, 0.0f, 1e-4f) && p24_nearf(m.m12, 1.0f, 1e-4f) &&
                    p24_nearf(m.m21, -1.0f, 1e-4f) && p24_nearf(m.m22, 0.0f, 1e-4f) &&
                    p24_nearf(m.dx, 0.0f, 1e-4f) && p24_nearf(m.dy, 0.0f, 1e-4f)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.math.rotate_pivot");
        if (!D2D1MakeRotateMatrix_) _ret = P24_MISSING;
        else {
            P24_D2D_MAT3X2 m; P24_D2D_PT c = { 10.0f, 20.0f };
            D2D1MakeRotateMatrix_(90.0f, c, &m);
            _ret = (p24_nearf(m.dx, 30.0f, 1e-3f) && p24_nearf(m.dy, 10.0f, 1e-3f)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.math.skew");
        if (!D2D1MakeSkewMatrix_) _ret = P24_MISSING;
        else {
            P24_D2D_MAT3X2 m; P24_D2D_PT c = { 0.0f, 0.0f };
            D2D1MakeSkewMatrix_(45.0f, 0.0f, c, &m);
            _ret = (p24_nearf(m.m11, 1.0f, 1e-4f) && p24_nearf(m.m21, 1.0f, 1e-4f) &&
                    p24_nearf(m.m12, 0.0f, 1e-4f) && p24_nearf(m.m22, 1.0f, 1e-4f)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.math.invertible_true");
        if (!D2D1IsMatrixInvertible_) _ret = P24_MISSING;
        else {
            P24_D2D_MAT3X2 m = { 2.0f, 0.0f, 0.0f, 4.0f, 10.0f, 20.0f };
            _ret = D2D1IsMatrixInvertible_(&m) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.math.invertible_singular");
        if (!D2D1IsMatrixInvertible_ || !D2D1InvertMatrix_) _ret = P24_MISSING;
        else {
            P24_D2D_MAT3X2 m = { 2.0f, 4.0f, 1.0f, 2.0f, 0.0f, 0.0f };
            BOOL inv1 = D2D1IsMatrixInvertible_(&m);
            BOOL inv2 = D2D1InvertMatrix_(&m);
            _ret = (!inv1 && !inv2) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.math.invert_exact");
        if (!D2D1InvertMatrix_) _ret = P24_MISSING;
        else {
            P24_D2D_MAT3X2 m = { 2.0f, 0.0f, 0.0f, 4.0f, 10.0f, 20.0f };
            BOOL ok = D2D1InvertMatrix_(&m);
            _ret = (ok && p24_nearf(m.m11, 0.5f, 1e-4f) && p24_nearf(m.m22, 0.25f, 1e-4f) &&
                    p24_nearf(m.dx, -5.0f, 1e-4f) && p24_nearf(m.dy, -5.0f, 1e-4f)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    /* Factory1 + D3D11 WARP DeviceContext */
    void *fac1 = NULL, *d3d11 = NULL, *d3dctx = NULL, *dxgi = NULL, *d2d_dev = NULL, *dc = NULL;
    PROBE_BEGIN("p24.d2d1.factory1.create");
        if (!D2D1CreateFactory_) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)D2D1CreateFactory_(0 /* SINGLE_THREADED */, &p24_iid_d2d1_fac1, NULL, &fac1);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.device_ctx.create");
        if (!fac1 || !D3D11CreateDevice_) _ret = P24_MISSING;
        else {
            UINT fl = 0;
            HRESULT hr = D3D11CreateDevice_(NULL, 5 /* WARP */, NULL, 0x20 /* BGRA_SUPPORT */, NULL, 0, 7 /* D3D11_SDK_VERSION */, &d3d11, &fl, &d3dctx);
            if (SUCCEEDED(hr) && d3d11) hr = p24_qi(d3d11, &p24_iid_dxgi_dev, &dxgi);
            if (SUCCEEDED(hr) && dxgi) hr = P24_M(fac1, 17, HRESULT, (void *, void *, void **))(fac1, dxgi, &d2d_dev);
            if (SUCCEEDED(hr) && d2d_dev) hr = P24_M(d2d_dev, 4, HRESULT, (void *, UINT32, void **))(d2d_dev, 0, &dc);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    if (!dc) {
        static const char *const d2d_skips[] = {
            "p24.d2d1.brush.solid_opacity_xform", "p24.d2d1.brush.linear_grad",
            "p24.d2d1.brush.radial_grad", "p24.d2d1.brush.bitmap_brush",
            "p24.d2d1.layer.push_pop_render", "p24.d2d1.clip.axis_aligned_render",
            "p24.d2d1.effect.flood_create_props", "p24.d2d1.effect.blur_create_props",
            "p24.d2d1.effect.colormatrix_props", "p24.d2d1.effect.bogus_clsid",
            "p24.d2d1.effect.prop_oob", "p24.d2d1.effect.prop_type_mismatch",
            "p24.d2d1.effect.flood_render_readback", "p24.d2d1.effect.colormatrix_render",
            "p24.d2d1.effect.blur_render", "p24.d2d1.bitmap1.map_non_cpuread"
        };
        for (size_t i = 0; i < sizeof(d2d_skips) / sizeof(d2d_skips[0]); i++) p24_skip(d2d_skips[i], "no_d2d1_dc");
        p24_rel(&d2d_dev); p24_rel(&dxgi); p24_rel(&d3dctx); p24_rel(&d3d11); p24_rel(&fac1);
        return;
    }

    /* Create 16x16 TARGET bitmap and 16x16 CPU_READ staging bitmap */
    P24_D2D_SIZE_U sz16 = { 16, 16 };
    P24_D2D_BMP_PROPS1 bp_tgt = { { 87 /* B8G8R8A8_UNORM */, 1 /* PREMULTIPLIED */ }, 96.0f, 96.0f, 1 /* TARGET */, NULL };
    P24_D2D_BMP_PROPS1 bp_cpu = { { 87, 1 }, 96.0f, 96.0f, 6 /* CANNOT_DRAW | CPU_READ */, NULL };
    void *bmp_tgt = NULL, *bmp_cpu = NULL;
    P24_M(dc, 57, HRESULT, (void *, P24_D2D_SIZE_U, const void *, UINT32, const P24_D2D_BMP_PROPS1 *, void **))(dc, sz16, NULL, 0, &bp_tgt, &bmp_tgt);
    P24_M(dc, 57, HRESULT, (void *, P24_D2D_SIZE_U, const void *, UINT32, const P24_D2D_BMP_PROPS1 *, void **))(dc, sz16, NULL, 0, &bp_cpu, &bmp_cpu);
    if (bmp_tgt) P24_M(dc, 74, void, (void *, void *))(dc, bmp_tgt); /* SetTarget */

    void *brRed = NULL, *brGreen = NULL;
    {
        P24_D2D_COLOR cR = { 1.0f, 0.0f, 0.0f, 1.0f }, cG = { 0.0f, 1.0f, 0.0f, 1.0f };
        P24_M(dc, 8, HRESULT, (void *, const P24_D2D_COLOR *, const void *, void **))(dc, &cR, NULL, &brRed);
        P24_M(dc, 8, HRESULT, (void *, const P24_D2D_COLOR *, const void *, void **))(dc, &cG, NULL, &brGreen);
    }

    PROBE_BEGIN("p24.d2d1.brush.solid_opacity_xform");
        if (!brRed) _ret = P24_MISSING;
        else {
            P24_M(brRed, 4, void, (void *, FLOAT))(brRed, 0.25f);
            FLOAT op = P24_M(brRed, 6, FLOAT, (void *))(brRed);
            P24_D2D_MAT3X2 xf = { 2.0f, 0.0f, 0.0f, 3.0f, 4.0f, 5.0f }, out;
            memset(&out, 0, sizeof(out));
            P24_M(brRed, 5, void, (void *, const P24_D2D_MAT3X2 *))(brRed, &xf);
            P24_M(brRed, 7, void, (void *, P24_D2D_MAT3X2 *))(brRed, &out);
            /* restore opacity & identity */
            P24_D2D_MAT3X2 idm = { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
            P24_M(brRed, 4, void, (void *, FLOAT))(brRed, 1.0f);
            P24_M(brRed, 5, void, (void *, const P24_D2D_MAT3X2 *))(brRed, &idm);
            _ret = (p24_nearf(op, 0.25f, 1e-4f) && p24_nearf(out.m11, 2.0f, 1e-4f) &&
                    p24_nearf(out.m22, 3.0f, 1e-4f) && p24_nearf(out.dx, 4.0f, 1e-4f) && p24_nearf(out.dy, 5.0f, 1e-4f)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    void *stops = NULL;
    {
        P24_D2D_GRAD_STOP gs[2] = { { 0.0f, { 1.0f, 0.0f, 0.0f, 1.0f } }, { 1.0f, { 0.0f, 0.0f, 1.0f, 1.0f } } };
        P24_M(dc, 9, HRESULT, (void *, const P24_D2D_GRAD_STOP *, UINT32, UINT, UINT, void **))(dc, gs, 2, 0 /* 2.2 */, 0 /* CLAMP */, &stops);
    }

    PROBE_BEGIN("p24.d2d1.brush.linear_grad");
        if (!stops) _ret = P24_MISSING;
        else {
            UINT32 sc = P24_M(stops, 4, UINT32, (void *))(stops);
            P24_D2D_LIN_GRAD_PROPS lgp = { { 0.0f, 0.0f }, { 16.0f, 0.0f } };
            void *lb = NULL;
            HRESULT hr = P24_M(dc, 10, HRESULT, (void *, const P24_D2D_LIN_GRAD_PROPS *, const void *, void *, void **))(dc, &lgp, NULL, stops, &lb);
            int ok = 0;
            if (SUCCEEDED(hr) && lb) {
                P24_M(lb, 4, void, (void *, FLOAT))(lb, 0.75f);
                FLOAT op = P24_M(lb, 6, FLOAT, (void *))(lb);
                void *got_s = NULL;
                P24_M(lb, 12, void, (void *, void **))(lb, &got_s);
                ok = (sc == 2 && p24_nearf(op, 0.75f, 1e-4f) && got_s != NULL);
                p24_rel(&got_s); p24_rel(&lb);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.brush.radial_grad");
        if (!stops) _ret = P24_MISSING;
        else {
            P24_D2D_RAD_GRAD_PROPS rgp = { { 8.0f, 8.0f }, { 0.0f, 0.0f }, 5.0f, 6.0f };
            void *rb = NULL;
            HRESULT hr = P24_M(dc, 11, HRESULT, (void *, const P24_D2D_RAD_GRAD_PROPS *, const void *, void *, void **))(dc, &rgp, NULL, stops, &rb);
            int ok = 0;
            if (SUCCEEDED(hr) && rb) {
                P24_M(rb, 10, void, (void *, FLOAT))(rb, 12.5f);
                P24_M(rb, 11, void, (void *, FLOAT))(rb, 8.25f);
                FLOAT rx = P24_M(rb, 14, FLOAT, (void *))(rb);
                FLOAT ry = P24_M(rb, 15, FLOAT, (void *))(rb);
                ok = (p24_nearf(rx, 12.5f, 1e-4f) && p24_nearf(ry, 8.25f, 1e-4f));
                p24_rel(&rb);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
    p24_rel(&stops);

    PROBE_BEGIN("p24.d2d1.brush.bitmap_brush");
        BYTE px4[4 * 4 * 4]; memset(px4, 0xFF, sizeof(px4));
        P24_D2D_SIZE_U sz4 = { 4, 4 };
        P24_D2D_BMP_PROPS bp4 = { { 87, 1 }, 96.0f, 96.0f };
        void *bmp4 = NULL, *bb = NULL;
        HRESULT h1 = P24_M(dc, 4, HRESULT, (void *, P24_D2D_SIZE_U, const void *, UINT32, const P24_D2D_BMP_PROPS *, void **))(dc, sz4, px4, 16, &bp4, &bmp4);
        P24_D2D_BMP_BRUSH_PROPS bbp = { 0, 0, 1 };
        HRESULT h2 = (SUCCEEDED(h1) && bmp4) ? P24_M(dc, 7, HRESULT, (void *, void *, const P24_D2D_BMP_BRUSH_PROPS *, const void *, void **))(dc, bmp4, &bbp, NULL, &bb) : h1;
        int ok = 0;
        if (SUCCEEDED(h2) && bb) {
            P24_M(bb, 8, void, (void *, UINT))(bb, 1 /* WRAP */);
            P24_M(bb, 9, void, (void *, UINT))(bb, 2 /* MIRROR */);
            P24_M(bb, 10, void, (void *, UINT))(bb, 0 /* NEAREST */);
            UINT ex = P24_M(bb, 12, UINT, (void *))(bb);
            UINT ey = P24_M(bb, 13, UINT, (void *))(bb);
            UINT im = P24_M(bb, 14, UINT, (void *))(bb);
            ok = (ex == 1 && ey == 2 && im == 0);
        }
        p24_rel(&bb); p24_rel(&bmp4);
        _ret = (uint32_t)h2;
        snprintf(_extra, sizeof(_extra), "ok=%d", ok);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.layer.push_pop_render");
        if (!bmp_tgt || !bmp_cpu || !brRed) _ret = P24_MISSING;
        else {
            void *layer = NULL;
            HRESULT hl = P24_M(dc, 13, HRESULT, (void *, const void *, void **))(dc, NULL, &layer);
            P24_D2D_COLOR cBlue = { 0.0f, 0.0f, 1.0f, 1.0f };
            P24_D2D_RECT rc = { 0.0f, 0.0f, 16.0f, 16.0f };
            P24_D2D_LAYER_PARAMS lp; memset(&lp, 0, sizeof(lp));
            lp.contentBounds = rc; lp.maskTransform.m11 = 1.0f; lp.maskTransform.m22 = 1.0f; lp.opacity = 0.5f;
            HRESULT he = hl;
            if (SUCCEEDED(hl) && layer) {
                P24_M(dc, 48, void, (void *))(dc);
                P24_M(dc, 47, void, (void *, const P24_D2D_COLOR *))(dc, &cBlue);
                P24_M(dc, 40, void, (void *, const P24_D2D_LAYER_PARAMS *, void *))(dc, &lp, layer);
                P24_M(dc, 17, void, (void *, const P24_D2D_RECT *, void *))(dc, &rc, brRed);
                P24_M(dc, 41, void, (void *))(dc);
                he = P24_M(dc, 49, HRESULT, (void *, UINT64 *, UINT64 *))(dc, NULL, NULL);
                p24_rel(&layer);
            }
            BYTE p[4];
            int rd = p24_d2d_read_px(dc, bmp_tgt, bmp_cpu, 8, 8, p);
            _ret = (uint32_t)he;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (SUCCEEDED(he) && rd && p[2] >= 110 && p[2] <= 145 && p[0] >= 110 && p[0] <= 145 && p[1] <= 10) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.clip.axis_aligned_render");
        if (!bmp_tgt || !bmp_cpu || !brGreen) _ret = P24_MISSING;
        else {
            P24_D2D_COLOR cBlue = { 0.0f, 0.0f, 1.0f, 1.0f };
            P24_D2D_RECT clip = { 0.0f, 0.0f, 8.0f, 16.0f }, full = { 0.0f, 0.0f, 16.0f, 16.0f };
            P24_M(dc, 48, void, (void *))(dc);
            P24_M(dc, 47, void, (void *, const P24_D2D_COLOR *))(dc, &cBlue);
            P24_M(dc, 45, void, (void *, const P24_D2D_RECT *, UINT))(dc, &clip, 1 /* ALIASED */);
            P24_M(dc, 17, void, (void *, const P24_D2D_RECT *, void *))(dc, &full, brGreen);
            P24_M(dc, 46, void, (void *))(dc);
            HRESULT he = P24_M(dc, 49, HRESULT, (void *, UINT64 *, UINT64 *))(dc, NULL, NULL);
            BYTE pIn[4], pOut[4];
            int r1 = p24_d2d_read_px(dc, bmp_tgt, bmp_cpu, 4, 8, pIn);
            int r2 = p24_d2d_read_px(dc, bmp_tgt, bmp_cpu, 12, 8, pOut);
            _ret = (uint32_t)he;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (SUCCEEDED(he) && r1 && r2 && pIn[1] == 255 && pIn[0] == 0 && pOut[0] == 255 && pOut[1] == 0) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    /* D2D 1.1 Effects */
    void *fxFlood = NULL, *fxBlur = NULL, *fxCM = NULL;

    PROBE_BEGIN("p24.d2d1.effect.flood_create_props");
        HRESULT hr = P24_M(dc, 63, HRESULT, (void *, const GUID *, void **))(dc, &p24_clsid_fx_flood, &fxFlood);
        int ok = 0;
        if (SUCCEEDED(hr) && fxFlood) {
            UINT32 pc = P24_M(fxFlood, 3, UINT32, (void *))(fxFlood);
            FLOAT col[4] = { 0.0f, 1.0f, 0.0f, 1.0f }, got[4] = { 0,0,0,0 };
            HRESULT hs = P24_M(fxFlood, 9, HRESULT, (void *, UINT32, UINT32, const BYTE *, UINT32))(fxFlood, 0, 8 /* VECTOR4 */, (const BYTE *)col, 16);
            HRESULT hg = P24_M(fxFlood, 11, HRESULT, (void *, UINT32, UINT32, BYTE *, UINT32))(fxFlood, 0, 8, (BYTE *)got, 16);
            ok = (pc >= 1 && SUCCEEDED(hs) && SUCCEEDED(hg) && p24_nearf(got[1], 1.0f, 1e-4f) && p24_nearf(got[0], 0.0f, 1e-4f));
        }
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", ok);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.effect.blur_create_props");
        HRESULT hr = P24_M(dc, 63, HRESULT, (void *, const GUID *, void **))(dc, &p24_clsid_fx_blur, &fxBlur);
        int ok = 0;
        if (SUCCEEDED(hr) && fxBlur) {
            UINT32 pc = P24_M(fxBlur, 3, UINT32, (void *))(fxBlur);
            FLOAT sd = 2.5f, got = 0.0f;
            HRESULT hs = P24_M(fxBlur, 9, HRESULT, (void *, UINT32, UINT32, const BYTE *, UINT32))(fxBlur, 0, 5 /* FLOAT */, (const BYTE *)&sd, 4);
            HRESULT hg = P24_M(fxBlur, 11, HRESULT, (void *, UINT32, UINT32, BYTE *, UINT32))(fxBlur, 0, 5, (BYTE *)&got, 4);
            ok = (pc >= 3 && SUCCEEDED(hs) && SUCCEEDED(hg) && p24_nearf(got, 2.5f, 1e-4f));
        }
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", ok);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.effect.colormatrix_props");
        HRESULT hr = P24_M(dc, 63, HRESULT, (void *, const GUID *, void **))(dc, &p24_clsid_fx_cmat, &fxCM);
        int ok = 0;
        if (SUCCEEDED(hr) && fxCM) {
            UINT32 pc = P24_M(fxCM, 3, UINT32, (void *))(fxCM);
            BOOL b = TRUE, got = FALSE;
            HRESULT hs = P24_M(fxCM, 9, HRESULT, (void *, UINT32, UINT32, const BYTE *, UINT32))(fxCM, 2 /* CLAMP_OUTPUT */, 2 /* BOOL */, (const BYTE *)&b, 4);
            HRESULT hg = P24_M(fxCM, 11, HRESULT, (void *, UINT32, UINT32, BYTE *, UINT32))(fxCM, 2, 2, (BYTE *)&got, 4);
            ok = (pc >= 3 && SUCCEEDED(hs) && SUCCEEDED(hg) && got == TRUE);
        }
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", ok);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.effect.bogus_clsid");
        void *bad = NULL;
        _ret = (uint32_t)P24_M(dc, 63, HRESULT, (void *, const GUID *, void **))(dc, &p24_guid_bogus, &bad);
        p24_rel(&bad);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.effect.prop_oob");
        if (!fxFlood) _ret = P24_MISSING;
        else {
            BYTE tmp[16];
            _ret = (uint32_t)P24_M(fxFlood, 11, HRESULT, (void *, UINT32, UINT32, BYTE *, UINT32))(fxFlood, 999, 5, tmp, 4);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.effect.prop_type_mismatch");
        if (!fxBlur) _ret = P24_MISSING;
        else {
            BOOL b = TRUE;
            _ret = (uint32_t)P24_M(fxBlur, 9, HRESULT, (void *, UINT32, UINT32, const BYTE *, UINT32))(fxBlur, 0, 2 /* BOOL for FLOAT prop */, (const BYTE *)&b, 4);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.effect.flood_render_readback");
        if (!fxFlood || !bmp_tgt || !bmp_cpu) _ret = P24_MISSING;
        else {
            void *img = NULL;
            P24_M(fxFlood, 18, void, (void *, void **))(fxFlood, &img); /* GetOutput */
            P24_D2D_COLOR cBlack = { 0.0f, 0.0f, 0.0f, 1.0f };
            P24_M(dc, 48, void, (void *))(dc);
            P24_M(dc, 47, void, (void *, const P24_D2D_COLOR *))(dc, &cBlack);
            if (img) P24_M(dc, 83, void, (void *, void *, const void *, const void *, UINT32, UINT32))(dc, img, NULL, NULL, 1, 0);
            HRESULT he = P24_M(dc, 49, HRESULT, (void *, UINT64 *, UINT64 *))(dc, NULL, NULL);
            p24_rel(&img);
            BYTE p[4];
            int rd = p24_d2d_read_px(dc, bmp_tgt, bmp_cpu, 8, 8, p);
            _ret = (uint32_t)he;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (SUCCEEDED(he) && rd && p[0] <= 5 && p[1] >= 250 && p[2] <= 5 && p[3] >= 250) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.effect.colormatrix_render");
        if (!fxFlood || !fxCM || !bmp_tgt || !bmp_cpu) _ret = P24_MISSING;
        else {
            FLOAT cRed[4] = { 1.0f, 0.0f, 0.0f, 1.0f };
            P24_M(fxFlood, 9, HRESULT, (void *, UINT32, UINT32, const BYTE *, UINT32))(fxFlood, 0, 8, (const BYTE *)cRed, 16);
            /* 5x4 color matrix swapping R <-> B */
            FLOAT mat[20] = {
                0,0,1,0,
                0,1,0,0,
                1,0,0,0,
                0,0,0,1,
                0,0,0,0
            };
            P24_M(fxCM, 9, HRESULT, (void *, UINT32, UINT32, const BYTE *, UINT32))(fxCM, 0, 17 /* MATRIX_5X4 */, (const BYTE *)mat, sizeof(mat));
            void *inImg = NULL, *outImg = NULL;
            P24_M(fxFlood, 18, void, (void *, void **))(fxFlood, &inImg);
            P24_M(fxCM, 14, void, (void *, UINT32, void *, BOOL))(fxCM, 0, inImg, TRUE);
            P24_M(fxCM, 18, void, (void *, void **))(fxCM, &outImg);
            P24_M(dc, 48, void, (void *))(dc);
            if (outImg) P24_M(dc, 83, void, (void *, void *, const void *, const void *, UINT32, UINT32))(dc, outImg, NULL, NULL, 1, 0);
            HRESULT he = P24_M(dc, 49, HRESULT, (void *, UINT64 *, UINT64 *))(dc, NULL, NULL);
            p24_rel(&outImg); p24_rel(&inImg);
            BYTE p[4];
            int rd = p24_d2d_read_px(dc, bmp_tgt, bmp_cpu, 8, 8, p);
            _ret = (uint32_t)he;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (SUCCEEDED(he) && rd && p[0] >= 250 && p[1] <= 5 && p[2] <= 5 && p[3] >= 250) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.effect.blur_render");
        if (!fxBlur || !bmp_tgt || !bmp_cpu) _ret = P24_MISSING;
        else {
            BYTE green16[16 * 16 * 4];
            for (int i = 0; i < 16 * 16; i++) { green16[i*4+0] = 0; green16[i*4+1] = 255; green16[i*4+2] = 0; green16[i*4+3] = 255; }
            P24_D2D_BMP_PROPS1 bp_src = { { 87, 1 }, 96.0f, 96.0f, 0, NULL };
            void *bmp_src = NULL;
            P24_M(dc, 57, HRESULT, (void *, P24_D2D_SIZE_U, const void *, UINT32, const P24_D2D_BMP_PROPS1 *, void **))(dc, sz16, green16, 64, &bp_src, &bmp_src);
            FLOAT sd = 1.0f;
            P24_M(fxBlur, 9, HRESULT, (void *, UINT32, UINT32, const BYTE *, UINT32))(fxBlur, 0, 5, (const BYTE *)&sd, 4);
            P24_M(fxBlur, 14, void, (void *, UINT32, void *, BOOL))(fxBlur, 0, bmp_src, TRUE);
            void *outImg = NULL;
            P24_M(fxBlur, 18, void, (void *, void **))(fxBlur, &outImg);
            P24_M(dc, 48, void, (void *))(dc);
            if (outImg) P24_M(dc, 83, void, (void *, void *, const void *, const void *, UINT32, UINT32))(dc, outImg, NULL, NULL, 1, 0);
            HRESULT he = P24_M(dc, 49, HRESULT, (void *, UINT64 *, UINT64 *))(dc, NULL, NULL);
            p24_rel(&outImg); p24_rel(&bmp_src);
            BYTE p[4];
            int rd = p24_d2d_read_px(dc, bmp_tgt, bmp_cpu, 8, 8, p);
            _ret = (uint32_t)he;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (SUCCEEDED(he) && rd && p[1] >= 240 && p[0] <= 10 && p[2] <= 10) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.d2d1.bitmap1.map_non_cpuread");
        if (!bmp_tgt) _ret = P24_MISSING;
        else {
            P24_D2D_MAPPED_RECT mr = { 0, NULL };
            _ret = (uint32_t)P24_M(bmp_tgt, 14, HRESULT, (void *, UINT32, P24_D2D_MAPPED_RECT *))(bmp_tgt, 1, &mr);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    p24_rel(&fxCM); p24_rel(&fxBlur); p24_rel(&fxFlood);
    p24_rel(&brGreen); p24_rel(&brRed);
    p24_rel(&bmp_cpu); p24_rel(&bmp_tgt);
    p24_rel(&dc); p24_rel(&d2d_dev); p24_rel(&dxgi); p24_rel(&d3dctx); p24_rel(&d3d11); p24_rel(&fac1);
}

/* ================================================================== 9. p24.dwrite.* */

static const GUID p24_iid_dw_fac        = {0xb859ee5a,0xd838,0x4b5b,{0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48}};
static const GUID p24_iid_dw_geosink    = {0x2cd9069e,0x12e2,0x11dc,{0x9f,0xed,0x00,0x11,0x43,0xa0,0x55,0xf9}};
static const GUID p24_iid_dw_ffloader   = {0x727cad4e,0xd6af,0x4c9e,{0x8a,0x08,0xd6,0x95,0xb1,0x1c,0xaa,0x49}};
static const GUID p24_iid_dw_fcloader   = {0xcca920e4,0x52f0,0x492b,{0xbf,0xa8,0x29,0xc7,0x2e,0xe0,0xa4,0x68}};

typedef struct {
    UINT16 designUnitsPerEm, ascent, descent;
    INT16  lineGap;
    UINT16 capHeight, xHeight;
    INT16  underlinePosition;
    UINT16 underlineThickness;
    INT16  strikethroughPosition;
    UINT16 strikethroughThickness;
} P24_DW_FONT_METRICS;

typedef struct {
    INT32  leftSideBearing;
    UINT32 advanceWidth;
    INT32  rightSideBearing;
    INT32  topSideBearing;
    UINT32 advanceHeight;
    INT32  bottomSideBearing;
    INT32  verticalOriginY;
} P24_DW_GLYPH_METRICS;

typedef struct {
    UINT32 nameTag;
    UINT32 parameter;
} P24_DW_FONT_FEATURE;

/* Minimal static COM IDWriteGeometrySink (ID2D1SimplifiedGeometrySink) */
typedef struct {
    const void *vtbl;
    UINT32 begins, ends, lines, beziers, closed;
} P24_DW_GEOSINK;

static HRESULT WINAPI p24_gs_qi(void *t, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (p24_guid_eq(iid, &p24_iid_unknown) || p24_guid_eq(iid, &p24_iid_dw_geosink)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG   WINAPI p24_com_ref(void *t) { (void)t; return 1; }
static void    WINAPI p24_gs_fillmode(void *t, UINT32 m) { (void)t; (void)m; }
static void    WINAPI p24_gs_segflags(void *t, UINT32 f) { (void)t; (void)f; }
static void    WINAPI p24_gs_begin(void *t, P24_D2D_PT pt, UINT32 fb) { (void)pt; (void)fb; ((P24_DW_GEOSINK *)t)->begins++; }
static void    WINAPI p24_gs_lines(void *t, const P24_D2D_PT *pts, UINT32 n) { (void)pts; ((P24_DW_GEOSINK *)t)->lines += n; }
static void    WINAPI p24_gs_beziers(void *t, const void *bz, UINT32 n) { (void)bz; ((P24_DW_GEOSINK *)t)->beziers += n; }
static void    WINAPI p24_gs_end(void *t, UINT32 fe) { (void)fe; ((P24_DW_GEOSINK *)t)->ends++; }
static HRESULT WINAPI p24_gs_close(void *t) { ((P24_DW_GEOSINK *)t)->closed++; return S_OK; }

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *SetFillMode)(void *, UINT32);
    void    (WINAPI *SetSegmentFlags)(void *, UINT32);
    void    (WINAPI *BeginFigure)(void *, P24_D2D_PT, UINT32);
    void    (WINAPI *AddLines)(void *, const P24_D2D_PT *, UINT32);
    void    (WINAPI *AddBeziers)(void *, const void *, UINT32);
    void    (WINAPI *EndFigure)(void *, UINT32);
    HRESULT (WINAPI *Close)(void *);
} P24_DW_GEOSINK_VTBL;

static const P24_DW_GEOSINK_VTBL g_p24_gs_vtbl = {
    p24_gs_qi, p24_com_ref, p24_com_ref,
    p24_gs_fillmode, p24_gs_segflags, p24_gs_begin, p24_gs_lines, p24_gs_beziers, p24_gs_end, p24_gs_close
};

/* Minimal static COM IDWriteFontFileLoader & IDWriteFontCollectionLoader */
static HRESULT WINAPI p24_ffl_qi(void *t, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (p24_guid_eq(iid, &p24_iid_unknown) || p24_guid_eq(iid, &p24_iid_dw_ffloader)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI p24_ffl_create(void *t, const void *k, UINT32 ks, void **out)
{
    (void)t; (void)k; (void)ks; if (out) *out = NULL; return E_NOTIMPL;
}
typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateStreamFromKey)(void *, const void *, UINT32, void **);
} P24_DW_FFL_VTBL;
static const P24_DW_FFL_VTBL g_p24_ffl_vtbl = { p24_ffl_qi, p24_com_ref, p24_com_ref, p24_ffl_create };

static HRESULT WINAPI p24_fcl_qi(void *t, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (p24_guid_eq(iid, &p24_iid_unknown) || p24_guid_eq(iid, &p24_iid_dw_fcloader)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI p24_fcl_create(void *t, void *fac, const void *k, UINT32 ks, void **out)
{
    (void)t; (void)fac; (void)k; (void)ks; if (out) *out = NULL; return E_NOTIMPL;
}
typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateEnumFromKey)(void *, void *, const void *, UINT32, void **);
} P24_DW_FCL_VTBL;
static const P24_DW_FCL_VTBL g_p24_fcl_vtbl = { p24_fcl_qi, p24_com_ref, p24_com_ref, p24_fcl_create };

static void probe_p24_dwrite(void)
{
    P24_FN("dwrite.dll", HRESULT, DWriteCreateFactory, (UINT32, const GUID *, void **));

    void *dw = NULL, *coll = NULL, *face = NULL;

    PROBE_BEGIN("p24.dwrite.factory.create");
        if (!DWriteCreateFactory_) _ret = P24_MISSING;
        else { _ret = (uint32_t)DWriteCreateFactory_(0 /* SHARED */, &p24_iid_dw_fac, &dw); SetLastError(GLE_SENTINEL); }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.factory.bad_type");
        if (!DWriteCreateFactory_) _ret = P24_MISSING;
        else {
            void *dw2 = NULL;
            _ret = (uint32_t)DWriteCreateFactory_(99, &p24_iid_dw_fac, &dw2);
            p24_rel(&dw2);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.sys_collection");
        if (!dw) _ret = P24_MISSING;
        else {
            HRESULT hr = P24_M(dw, 3, HRESULT, (void *, void **, BOOL))(dw, &coll, FALSE);
            UINT32 cnt = (SUCCEEDED(hr) && coll) ? P24_M(coll, 3, UINT32, (void *))(coll) : 0;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "gt0=%d", cnt > 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.find_family_missing");
        if (!coll) _ret = P24_MISSING;
        else {
            UINT32 idx = 0xDEADu; BOOL exists = TRUE;
            HRESULT hr = P24_M(coll, 5, HRESULT, (void *, LPCWSTR, UINT32 *, BOOL *))(coll, L"NoSuchFontFamily_P24_XYZ", &idx, &exists);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ex=%d", exists ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.font_face.create");
        if (!coll) _ret = P24_MISSING;
        else {
            UINT32 idx = 0; BOOL exists = FALSE;
            P24_M(coll, 5, HRESULT, (void *, LPCWSTR, UINT32 *, BOOL *))(coll, L"Arial", &idx, &exists);
            if (!exists) P24_M(coll, 5, HRESULT, (void *, LPCWSTR, UINT32 *, BOOL *))(coll, L"Segoe UI", &idx, &exists);
            if (!exists) idx = 0;
            void *fam = NULL, *font = NULL;
            HRESULT hr = P24_M(coll, 4, HRESULT, (void *, UINT32, void **))(coll, idx, &fam);
            if (SUCCEEDED(hr) && fam) hr = P24_M(fam, 7, HRESULT, (void *, UINT32, UINT32, UINT32, void **))(fam, 400, 5, 0, &font);
            if (SUCCEEDED(hr) && font) hr = P24_M(font, 13, HRESULT, (void *, void **))(font, &face);
            UINT16 gcnt = (SUCCEEDED(hr) && face) ? P24_M(face, 9, UINT16, (void *))(face) : 0;
            p24_rel(&font); p24_rel(&fam);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "gt0=%d", gcnt > 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.font_face.metrics");
        if (!face) _ret = P24_MISSING;
        else {
            P24_DW_FONT_METRICS fm; memset(&fm, 0, sizeof(fm));
            P24_M(face, 8, void, (void *, P24_DW_FONT_METRICS *))(face, &fm);
            _ret = (fm.designUnitsPerEm > 0 && fm.ascent > 0 && fm.capHeight > 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    UINT16 gids[3] = { 0, 0, 0xFFFF };
    PROBE_BEGIN("p24.dwrite.font_face.glyph_indices");
        if (!face) _ret = P24_MISSING;
        else {
            static const UINT32 cps[3] = { 'A', ' ', 0xFFFFu };
            HRESULT hr = P24_M(face, 11, HRESULT, (void *, const UINT32 *, UINT32, UINT16 *))(face, cps, 3, gids);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "a=%d,u=%d", gids[0] != 0 ? 1 : 0, gids[2] == 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.font_face.glyph_indices_null");
        if (!face) _ret = P24_MISSING;
        else {
            UINT16 tmp[1];
            _ret = (uint32_t)P24_M(face, 11, HRESULT, (void *, const UINT32 *, UINT32, UINT16 *))(face, NULL, 1, tmp);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.font_face.design_glyph_metrics");
        if (!face) _ret = P24_MISSING;
        else {
            P24_DW_GLYPH_METRICS gm[2]; memset(gm, 0, sizeof(gm));
            HRESULT hr = P24_M(face, 10, HRESULT, (void *, const UINT16 *, UINT32, P24_DW_GLYPH_METRICS *, BOOL))(face, gids, 2, gm, FALSE);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", (SUCCEEDED(hr) && gm[0].advanceWidth > 0 && gm[1].advanceWidth > 0) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.font_face.outline");
        if (!face) _ret = P24_MISSING;
        else {
            P24_DW_GEOSINK sink = { &g_p24_gs_vtbl, 0, 0, 0, 0, 0 };
            HRESULT hr = P24_M(face, 14, HRESULT, (void *, FLOAT, const UINT16 *, const FLOAT *, const void *, UINT32, BOOL, BOOL, void *))(
                face, 32.0f, &gids[0], NULL, NULL, 1, FALSE, FALSE, &sink);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d",
                (SUCCEEDED(hr) && sink.begins > 0 && sink.begins == sink.ends && (sink.lines + sink.beziers) > 0) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.font_face.outline_space");
        if (!face) _ret = P24_MISSING;
        else {
            P24_DW_GEOSINK sink = { &g_p24_gs_vtbl, 0, 0, 0, 0, 0 };
            HRESULT hr = P24_M(face, 14, HRESULT, (void *, FLOAT, const UINT16 *, const FLOAT *, const void *, UINT32, BOOL, BOOL, void *))(
                face, 32.0f, &gids[1], NULL, NULL, 1, FALSE, FALSE, &sink);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "b=%u", sink.begins);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.font_face.outline_null_sink");
        if (!face) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)P24_M(face, 14, HRESULT, (void *, FLOAT, const UINT16 *, const FLOAT *, const void *, UINT32, BOOL, BOOL, void *))(
                face, 32.0f, &gids[0], NULL, NULL, 1, FALSE, FALSE, NULL);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    void *typo = NULL;
    PROBE_BEGIN("p24.dwrite.typography.create_add_get");
        if (!dw) _ret = P24_MISSING;
        else {
            HRESULT hr = P24_M(dw, 16, HRESULT, (void *, void **))(dw, &typo);
            int ok = 0;
            if (SUCCEEDED(hr) && typo) {
                UINT32 c0 = P24_M(typo, 4, UINT32, (void *))(typo);
                P24_DW_FONT_FEATURE f1 = { 0x6e72656bu /* kern */, 1 }, f2 = { 0x6167696cu /* liga */, 1 };
                P24_DW_FONT_FEATURE g0 = { 0, 0 }, g1 = { 0, 0 };
                HRESULT a1 = P24_M(typo, 3, HRESULT, (void *, P24_DW_FONT_FEATURE))(typo, f1);
                HRESULT a2 = P24_M(typo, 3, HRESULT, (void *, P24_DW_FONT_FEATURE))(typo, f2);
                UINT32 c2 = P24_M(typo, 4, UINT32, (void *))(typo);
                HRESULT r0 = P24_M(typo, 5, HRESULT, (void *, UINT32, P24_DW_FONT_FEATURE *))(typo, 0, &g0);
                HRESULT r1 = P24_M(typo, 5, HRESULT, (void *, UINT32, P24_DW_FONT_FEATURE *))(typo, 1, &g1);
                ok = (c0 == 0 && SUCCEEDED(a1) && SUCCEEDED(a2) && c2 == 2 && SUCCEEDED(r0) && SUCCEEDED(r1) &&
                      g0.nameTag == f1.nameTag && g0.parameter == 1 && g1.nameTag == f2.nameTag && g1.parameter == 1);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.typography.get_oob");
        if (!typo) _ret = P24_MISSING;
        else {
            P24_DW_FONT_FEATURE g = { 0, 0 };
            _ret = (uint32_t)P24_M(typo, 5, HRESULT, (void *, UINT32, P24_DW_FONT_FEATURE *))(typo, 99, &g);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
    p24_rel(&typo);

    /* Custom FontFileLoader & FontCollectionLoader registration */
    struct { const P24_DW_FFL_VTBL *vtbl; } ffl = { &g_p24_ffl_vtbl };
    struct { const P24_DW_FCL_VTBL *vtbl; } fcl = { &g_p24_fcl_vtbl };

    PROBE_BEGIN("p24.dwrite.loader.file_reg_unreg");
        if (!dw) _ret = P24_MISSING;
        else {
            HRESULT h1 = P24_M(dw, 13, HRESULT, (void *, void *))(dw, &ffl);
            HRESULT h2 = P24_M(dw, 14, HRESULT, (void *, void *))(dw, &ffl);
            _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.loader.file_dup_reg");
        if (!dw) _ret = P24_MISSING;
        else {
            HRESULT h1 = P24_M(dw, 13, HRESULT, (void *, void *))(dw, &ffl);
            HRESULT h2 = P24_M(dw, 13, HRESULT, (void *, void *))(dw, &ffl);
            if (SUCCEEDED(h1)) P24_M(dw, 14, HRESULT, (void *, void *))(dw, &ffl);
            _ret = (uint32_t)h2;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.loader.file_unreg_missing");
        if (!dw) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)P24_M(dw, 14, HRESULT, (void *, void *))(dw, &ffl);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.loader.coll_reg_unreg");
        if (!dw) _ret = P24_MISSING;
        else {
            HRESULT h1 = P24_M(dw, 5, HRESULT, (void *, void *))(dw, &fcl);
            HRESULT h2 = P24_M(dw, 6, HRESULT, (void *, void *))(dw, &fcl);
            _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.loader.coll_dup_reg");
        if (!dw) _ret = P24_MISSING;
        else {
            HRESULT h1 = P24_M(dw, 5, HRESULT, (void *, void *))(dw, &fcl);
            HRESULT h2 = P24_M(dw, 5, HRESULT, (void *, void *))(dw, &fcl);
            if (SUCCEEDED(h1)) P24_M(dw, 6, HRESULT, (void *, void *))(dw, &fcl);
            _ret = (uint32_t)h2;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.loader.coll_unreg_missing");
        if (!dw) _ret = P24_MISSING;
        else {
            _ret = (uint32_t)P24_M(dw, 6, HRESULT, (void *, void *))(dw, &fcl);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.num_sub.create");
        if (!dw) _ret = P24_MISSING;
        else {
            void *ns = NULL, *ns_bad = NULL;
            HRESULT h1 = P24_M(dw, 22, HRESULT, (void *, UINT32, LPCWSTR, BOOL, void **))(dw, 1 /* CONTEXTUAL */, L"en-US", FALSE, &ns);
            HRESULT h2 = P24_M(dw, 22, HRESULT, (void *, UINT32, LPCWSTR, BOOL, void **))(dw, 99, L"en-US", FALSE, &ns_bad);
            int nn = (ns != NULL);
            p24_rel(&ns); p24_rel(&ns_bad);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "nn=%d,bad=0x%lx", nn, (unsigned long)(uint32_t)h2);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p24.dwrite.render_params.create");
        if (!dw) _ret = P24_MISSING;
        else {
            void *rp1 = NULL, *rp2 = NULL, *rp3 = NULL;
            HRESULT h1 = P24_M(dw, 10, HRESULT, (void *, void **))(dw, &rp1);
            HRESULT h2 = P24_M(dw, 12, HRESULT, (void *, FLOAT, FLOAT, FLOAT, UINT32, UINT32, void **))(dw, 2.2f, 0.5f, 1.0f, 1, 5, &rp2);
            HRESULT h3 = P24_M(dw, 12, HRESULT, (void *, FLOAT, FLOAT, FLOAT, UINT32, UINT32, void **))(dw, -1.0f, 0.5f, 1.0f, 1, 5, &rp3);
            int ok = (SUCCEEDED(h1) && rp1 && SUCCEEDED(h2) && rp2);
            p24_rel(&rp1); p24_rel(&rp2); p24_rel(&rp3);
            _ret = (uint32_t)h3;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    p24_rel(&face); p24_rel(&coll); p24_rel(&dw);
}

/* ================================================================== Entry point */

static void probe_pass24_all(void)
{
    p24_CoInitEx_fn pCoInit = (p24_CoInitEx_fn)gpa("ole32.dll", "CoInitializeEx");
    p24_CoUninit_fn pCoUninit = (p24_CoUninit_fn)gpa("ole32.dll", "CoUninitialize");
    p24_CoCreate_fn pCoCreate = (p24_CoCreate_fn)gpa("ole32.dll", "CoCreateInstance");

    int com_inited = 0;
    if (pCoInit) {
        HRESULT hr = pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);
        if (hr == (HRESULT)0x80010106u /* RPC_E_CHANGED_MODE */)
            hr = pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */);
        if (SUCCEEDED(hr)) com_inited = 1;
    }

    probe_p24_acm();
    probe_p24_vfw();
    probe_p24_dshow(pCoCreate);
    probe_p24_dmusic(pCoCreate);
    probe_p24_audio(pCoCreate);
    probe_p24_d3d10();
    probe_p24_legacygfx();
    probe_p24_d2d1();
    probe_p24_dwrite();

    if (com_inited && pCoUninit) pCoUninit();
}
