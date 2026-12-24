/* Regression tests for B22-AUDIO-XAUDIO2-WASAPI:
 * - SND2-3: X3DAudioCalculate DopplerScaler == 0 (Doppler off) & Win11 velocity/clamp parity
 * - SPC-1:  AudioReverb 56-byte XAudio2 2.8 parameter struct (without SideDelay) vs 57-byte 2.9
 * - SPC-5:  AudioReverb NaN in DecayTime / WetDryMix / gains / RoomFilterHF must not poison reverb
 * - SPC-3:  AudioReverb RoomSize change must preserve live delay-line tail (no clear/click)
 * - SPC-4:  AudioReverb documented params (DisableLateField, delays, gains, positions, diffusion, EQ, RoomFilterFreq, Density)
 * - SND2-4: Single NaN/Inf sample must not poison XAudio2 SVF filter, AudioReverb, FXEQ, FXEcho, FXReverb, or WASAPI F32 apply_volume
 * - HPM-3:  WASAPI exclusive-mode IAudioClient::Initialize period/buffer rounding from frame count
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <xaudio2.h>
#include <xapo.h>
#include <x3daudio.h>
#include <xapofx.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

typedef HRESULT (WINAPI *xa2_create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef HRESULT (WINAPI *xa2_fx_t)(IUnknown **);
typedef HRESULT (__cdecl *create_fx_t)(REFCLSID, IUnknown **, const void *, UINT32);
typedef HRESULT (__cdecl *x3d_init_t)(UINT32, float, X3DAUDIO_HANDLE);
typedef void (__cdecl *x3d_calc_t)(const X3DAUDIO_HANDLE, const X3DAUDIO_LISTENER *, const X3DAUDIO_EMITTER *, UINT32, X3DAUDIO_DSP_SETTINGS *);

#pragma pack(push, 1)
typedef struct {
    float WetDryMix;
    UINT32 ReflectionsDelay;
    BYTE ReverbDelay, RearDelay;
    /* no SideDelay in XAudio2 2.8 */
    BYTE PositionLeft, PositionRight, PositionMatrixLeft, PositionMatrixRight;
    BYTE EarlyDiffusion, LateDiffusion;
    BYTE LowEQGain, LowEQCutoff, HighEQGain, HighEQCutoff;
    float RoomFilterFreq, RoomFilterMain, RoomFilterHF;
    float ReflectionsGain, ReverbGain, DecayTime, Density, RoomSize;
    BOOL DisableLateField;
} REV_PARAMS_28;

typedef struct {
    float WetDryMix;
    UINT32 ReflectionsDelay;
    BYTE ReverbDelay, RearDelay, SideDelay;
    BYTE PositionLeft, PositionRight, PositionMatrixLeft, PositionMatrixRight;
    BYTE EarlyDiffusion, LateDiffusion;
    BYTE LowEQGain, LowEQCutoff, HighEQGain, HighEQCutoff;
    float RoomFilterFreq, RoomFilterMain, RoomFilterHF;
    float ReflectionsGain, ReverbGain, DecayTime, Density, RoomSize;
    BOOL DisableLateField;
} REV_PARAMS_29;
#pragma pack(pop)

typedef char assert_rev28_size[sizeof(REV_PARAMS_28) == 56 ? 1 : -1];
typedef char assert_rev29_size[sizeof(REV_PARAMS_29) == 57 ? 1 : -1];

typedef struct { float f0, g0, b0, f1, g1, b1, f2, g2, b2, f3, g3, b3; } FXEQ_P;
typedef struct { float WetDryMix, Feedback, Delay; } FXECHO_P;
typedef struct { float Diffusion, RoomSize; } FXREVERB_P;

DEFINE_GUID(CLSID_FXEQ_, 0xF5E01117, 0xD6C4, 0x485A, 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA);
DEFINE_GUID(CLSID_FXEcho_, 0x5039D740, 0xF736, 0x449A, 0x84, 0xD3, 0xA5, 0x62, 0x02, 0x55, 0x7B, 0x87);
DEFINE_GUID(CLSID_FXReverb_, 0x7D9ACA56, 0xCB68, 0x4807, 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96);
DEFINE_GUID(IID_IAudioMeterInformation_, 0xC02216F6, 0x8C67, 0x4B5B, 0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64);
typedef struct IAudioMeterInformation_ IAudioMeterInformation_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAudioMeterInformation_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IAudioMeterInformation_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IAudioMeterInformation_ *);
    HRESULT (STDMETHODCALLTYPE *GetPeakValue)(IAudioMeterInformation_ *, float *);
} IAudioMeterInformationVtbl_;
struct IAudioMeterInformation_ { const IAudioMeterInformationVtbl_ *lpVtbl; };

static void rev29_default(REV_PARAMS_29 *p)
{
    memset(p, 0, sizeof *p);
    p->WetDryMix = 100.0f;
    p->ReflectionsDelay = 5;
    p->ReverbDelay = 5;
    p->RearDelay = 5;
    p->SideDelay = 5;
    p->PositionLeft = 6;
    p->PositionRight = 6;
    p->PositionMatrixLeft = 27;
    p->PositionMatrixRight = 27;
    p->EarlyDiffusion = 8;
    p->LateDiffusion = 8;
    p->LowEQGain = 8;
    p->LowEQCutoff = 4;
    p->HighEQGain = 8;
    p->HighEQCutoff = 4;
    p->RoomFilterFreq = 5000.0f;
    p->RoomFilterMain = 0.0f;
    p->RoomFilterHF = 0.0f;
    p->ReflectionsGain = 0.0f;
    p->ReverbGain = 0.0f;
    p->DecayTime = 1.0f;
    p->Density = 100.0f;
    p->RoomSize = 100.0f;
    p->DisableLateField = FALSE;
}

static void rev29_to_28(const REV_PARAMS_29 *src, REV_PARAMS_28 *dst)
{
    memcpy(dst, src, 10);
    memcpy((BYTE *)dst + 10, (const BYTE *)src + 11, 46);
}

static WAVEFORMATEX make_f32_wf(UINT32 rate, WORD ch)
{
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
    wf.nChannels = ch;
    wf.nSamplesPerSec = rate;
    wf.wBitsPerSample = 32;
    wf.nBlockAlign = ch * 4;
    wf.nAvgBytesPerSec = rate * wf.nBlockAlign;
    return wf;
}

static int lock_xapo(IUnknown *unk, UINT32 rate, WORD ch, UINT32 max_frames, IXAPO **out_xapo, IXAPOParameters **out_params)
{
    IXAPO *xapo = NULL;
    IXAPOParameters *params = NULL;
    if (IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo) != S_OK || !xapo) return 0;
    if (IUnknown_QueryInterface(unk, &IID_IXAPOParameters, (void **)&params) != S_OK || !params) {
        IXAPO_Release(xapo);
        return 0;
    }
    WAVEFORMATEX wf = make_f32_wf(rate, ch);
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, max_frames };
    HRESULT hr = IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp);
    if (hr != S_OK) {
        IXAPOParameters_Release(params);
        IXAPO_Release(xapo);
        return 0;
    }
    *out_xapo = xapo;
    *out_params = params;
    return 1;
}

static void run_xapo(IXAPO *xapo, float *in, float *out, UINT32 frames)
{
    XAPO_PROCESS_BUFFER_PARAMETERS ip = { in, XAPO_BUFFER_VALID, frames };
    XAPO_PROCESS_BUFFER_PARAMETERS op = { out, XAPO_BUFFER_VALID, frames };
    IXAPO_Process(xapo, 1, &ip, 1, &op, TRUE);
}

static double range_rms(const float *buf, UINT32 ch, UINT32 target_ch, UINT32 f0, UINT32 f1)
{
    double e = 0.0;
    UINT32 n = f1 > f0 ? f1 - f0 : 0;
    for (UINT32 i = f0; i < f1; i++) {
        double v = buf[(size_t)i * ch + target_ch];
        e += v * v;
    }
    return n ? sqrt(e / n) : 0.0;
}

static float range_peak(const float *buf, UINT32 ch, UINT32 target_ch, UINT32 f0, UINT32 f1)
{
    float pk = 0.0f;
    for (UINT32 i = f0; i < f1; i++) {
        float v = fabsf(buf[(size_t)i * ch + target_ch]);
        if (v > pk) pk = v;
    }
    return pk;
}

static int all_finite(const float *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) if (!isfinite(buf[i])) return 0;
    return 1;
}

/* ------------------------------------------------------------------ SND2-3: X3DAudioCalculate DopplerScaler=0 */
static void test_doppler(HMODULE xa9)
{
    x3d_init_t init = (x3d_init_t)GetProcAddress(xa9, "X3DAudioInitialize");
    x3d_calc_t calc = (x3d_calc_t)GetProcAddress(xa9, "X3DAudioCalculate");
    CHECK(init && calc, "SND2-3: X3DAudio exports");
    if (!init || !calc) return;

    X3DAUDIO_HANDLE h;
    CHECK(init(SPEAKER_STEREO, 343.5f, h) == S_OK, "SND2-3: init");
    X3DAUDIO_LISTENER l = { { 0, 0, 1 }, { 0, 1, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, NULL };
    X3DAUDIO_EMITTER e;
    memset(&e, 0, sizeof e);
    e.OrientFront = (X3DAUDIO_VECTOR){ 0, 0, -1 };
    e.OrientTop = (X3DAUDIO_VECTOR){ 0, 1, 0 };
    e.Position = (X3DAUDIO_VECTOR){ 0, 0, 5 };
    e.ChannelCount = 1;
    e.CurveDistanceScaler = 1.0f;

    float mat[2] = { 0, 0 }, dly[2] = { 0, 0 };
    X3DAUDIO_DSP_SETTINGS dsp;
    memset(&dsp, 0, sizeof dsp);
    dsp.pMatrixCoefficients = mat;
    dsp.pDelayTimes = dly;
    dsp.SrcChannelCount = 1;
    dsp.DstChannelCount = 2;

    /* DopplerScaler == 0: Doppler OFF -> DopplerFactor == 1.0, velocity component unscaled */
    e.Velocity = (X3DAUDIO_VECTOR){ 0, 0, -34.35f };
    e.DopplerScaler = 0.0f;
    calc(h, &l, &e, X3DAUDIO_CALCULATE_DOPPLER, &dsp);
    CHECK(fabsf(dsp.DopplerFactor - 1.0f) < 1e-5f,
          "SND2-3: DopplerScaler=0 emitter approaching -> DopplerFactor=%.6f expected 1.0", dsp.DopplerFactor);
    CHECK(fabsf(dsp.EmitterVelocityComponent - 34.35f) < 1e-3f,
          "SND2-3: DopplerScaler=0 EmitterVelocityComponent=%.4f expected 34.35", dsp.EmitterVelocityComponent);

    /* Listener approaching with DopplerScaler == 0 -> DopplerFactor == 1.0 */
    e.Velocity = (X3DAUDIO_VECTOR){ 0, 0, 0 };
    l.Velocity = (X3DAUDIO_VECTOR){ 0, 0, 34.35f };
    e.DopplerScaler = 0.0f;
    calc(h, &l, &e, X3DAUDIO_CALCULATE_DOPPLER, &dsp);
    CHECK(fabsf(dsp.DopplerFactor - 1.0f) < 1e-5f,
          "SND2-3: DopplerScaler=0 listener approaching -> DopplerFactor=%.6f expected 1.0", dsp.DopplerFactor);
    CHECK(fabsf(dsp.ListenerVelocityComponent - (-34.35f)) < 1e-3f,
          "SND2-3: DopplerScaler=0 ListenerVelocityComponent=%.4f expected -34.35", dsp.ListenerVelocityComponent);

    /* DopplerScaler == 2.0: emitter approaching at 34.35 -> 343.5 / (343.5 - 68.7) = 1.25 */
    l.Velocity = (X3DAUDIO_VECTOR){ 0, 0, 0 };
    e.Velocity = (X3DAUDIO_VECTOR){ 0, 0, -34.35f };
    e.DopplerScaler = 2.0f;
    calc(h, &l, &e, X3DAUDIO_CALCULATE_DOPPLER, &dsp);
    CHECK(fabsf(dsp.DopplerFactor - 1.25f) < 1e-4f,
          "SND2-3: DopplerScaler=2 -> DopplerFactor=%.6f expected 1.25", dsp.DopplerFactor);
    CHECK(fabsf(dsp.EmitterVelocityComponent - 34.35f) < 1e-3f,
          "SND2-3: DopplerScaler=2 EmitterVelocityComponent=%.4f expected 34.35", dsp.EmitterVelocityComponent);

    /* DopplerScaler == 0.5: listener approaching at 34.35 -> (343.5 + 17.175) / 343.5 = 1.05 */
    e.Velocity = (X3DAUDIO_VECTOR){ 0, 0, 0 };
    l.Velocity = (X3DAUDIO_VECTOR){ 0, 0, 34.35f };
    e.DopplerScaler = 0.5f;
    calc(h, &l, &e, X3DAUDIO_CALCULATE_DOPPLER, &dsp);
    CHECK(fabsf(dsp.DopplerFactor - 1.05f) < 1e-4f,
          "SND2-3: DopplerScaler=0.5 listener -> DopplerFactor=%.6f expected 1.05", dsp.DopplerFactor);

    /* Speed of sound clamp: emitter at 343.5 m/s -> finite and matches Win11 (> 1000, not clamped at c/2 -> 2.0) */
    l.Velocity = (X3DAUDIO_VECTOR){ 0, 0, 0 };
    e.Velocity = (X3DAUDIO_VECTOR){ 0, 0, -343.5f };
    e.DopplerScaler = 1.0f;
    calc(h, &l, &e, X3DAUDIO_CALCULATE_DOPPLER, &dsp);
    CHECK(isfinite(dsp.DopplerFactor) && dsp.DopplerFactor > 1000.0f,
          "SND2-3: sonic emitter -> DopplerFactor=%.2f expected > 1000", dsp.DopplerFactor);

    /* NaN DopplerScaler -> finite 1.0 */
    e.Velocity = (X3DAUDIO_VECTOR){ 0, 0, -34.35f };
    e.DopplerScaler = NAN;
    calc(h, &l, &e, X3DAUDIO_CALCULATE_DOPPLER, &dsp);
    CHECK(isfinite(dsp.DopplerFactor) && fabsf(dsp.DopplerFactor - 1.0f) < 1e-5f,
          "SND2-3: NaN DopplerScaler -> DopplerFactor=%.6f expected 1.0", dsp.DopplerFactor);
}

/* ------------------------------------------------------------------ SPC-1: xaudio2_8 56-byte reverb params */
static void test_reverb_28_struct(HMODULE xa8, HMODULE xa9)
{
    xa2_fx_t rev8_fn = (xa2_fx_t)GetProcAddress(xa8, "CreateAudioReverb");
    xa2_fx_t rev9_fn = (xa2_fx_t)GetProcAddress(xa9, "CreateAudioReverb");
    CHECK(rev8_fn && rev9_fn, "SPC-1: CreateAudioReverb exports");
    if (!rev8_fn || !rev9_fn) return;

    IUnknown *u8 = NULL, *u9 = NULL;
    CHECK(rev8_fn(&u8) == S_OK && u8, "SPC-1: create rv8");
    CHECK(rev9_fn(&u9) == S_OK && u9, "SPC-1: create rv9");
    if (!u8 || !u9) return;

    IXAPO *x8 = NULL, *x9 = NULL;
    IXAPOParameters *p8 = NULL, *p9 = NULL;
    CHECK(lock_xapo(u8, 48000, 2, 480, &x8, &p8), "SPC-1: lock rv8");
    CHECK(lock_xapo(u9, 48000, 2, 480, &x9, &p9), "SPC-1: lock rv9");

    REV_PARAMS_29 rp9;
    rev29_default(&rp9);
    rp9.RoomFilterMain = -20.0f;
    rp9.DecayTime = 3.0f;
    rp9.ReflectionsGain = -10.0f;
    rp9.RoomSize = 80.0f;
    REV_PARAMS_28 rp8, got8;
    rev29_to_28(&rp9, &rp8);

    IXAPOParameters_SetParameters(p8, &rp8, sizeof rp8);
    IXAPOParameters_SetParameters(p9, &rp9, sizeof rp9);

    memset(&got8, 0xCC, sizeof got8);
    IXAPOParameters_GetParameters(p8, &got8, sizeof got8);
    CHECK(memcmp(&got8, &rp8, sizeof rp8) == 0,
          "SPC-1: GetParameters(56) round-trip mismatch: RoomFilterMain=%.3f DecayTime=%.3f RoomSize=%.3f",
          got8.RoomFilterMain, got8.DecayTime, got8.RoomSize);

    /* Render 600 ms (60 x 480 frames) after 10 ms burst */
    const UINT32 N = 480, BLOCKS = 65;
    float *in = (float *)calloc((size_t)N * 2, sizeof(float));
    float *o8 = (float *)calloc((size_t)N * BLOCKS * 2, sizeof(float));
    float *o9 = (float *)calloc((size_t)N * BLOCKS * 2, sizeof(float));
    for (UINT32 b = 0; b < BLOCKS; b++) {
        if (b == 0) {
            for (UINT32 i = 0; i < N; i++) {
                float s = 0.5f * sinf(2.0f * 3.14159265f * 440.0f * i / 48000.0f);
                in[i * 2] = s; in[i * 2 + 1] = s;
            }
        } else {
            memset(in, 0, (size_t)N * 2 * sizeof(float));
        }
        run_xapo(x8, in, o8 + (size_t)b * N * 2, N);
        run_xapo(x9, in, o9 + (size_t)b * N * 2, N);
    }

    float max_diff = 0.0f;
    for (size_t i = 0; i < (size_t)N * BLOCKS * 2; i++) {
        float d = fabsf(o8[i] - o9[i]);
        if (d > max_diff) max_diff = d;
    }
    double tail8 = range_rms(o8, 2, 0, 55 * N, 60 * N);
    double tail9 = range_rms(o9, 2, 0, 55 * N, 60 * N);
    CHECK(max_diff < 1e-5f, "SPC-1: 56-byte vs 57-byte max sample diff=%.6f (tail8=%.6f tail9=%.6f)", max_diff, tail8, tail9);
    CHECK(tail8 > 1e-4, "SPC-1: 56-byte reverb tail at 550-600ms too quiet: %.6e", tail8);

    free(in); free(o8); free(o9);
    IXAPOParameters_Release(p8); IXAPO_Release(x8); IUnknown_Release(u8);
    IXAPOParameters_Release(p9); IXAPO_Release(x9); IUnknown_Release(u9);
}

/* ------------------------------------------------------------------ SPC-5: NaN in AudioReverb parameters */
static void test_reverb_nan_params(HMODULE xa9)
{
    xa2_fx_t rev_fn = (xa2_fx_t)GetProcAddress(xa9, "CreateAudioReverb");
    IUnknown *u = NULL;
    CHECK(rev_fn && rev_fn(&u) == S_OK && u, "SPC-5: create reverb");
    if (!u) return;

    IXAPO *x = NULL; IXAPOParameters *p = NULL;
    CHECK(lock_xapo(u, 48000, 2, 480, &x, &p), "SPC-5: lock");

    float in[480 * 2], out[480 * 2];
    for (int i = 0; i < 480; i++) { in[i * 2] = 0.5f; in[i * 2 + 1] = 0.5f; }

    /* Poison each float field in turn with NaN, process, then restore valid params and verify recovery */
    for (int field = 0; field < 9; field++) {
        REV_PARAMS_29 rp;
        rev29_default(&rp);
        switch (field) {
        case 0: rp.DecayTime = NAN; break;
        case 1: rp.WetDryMix = NAN; break;
        case 2: rp.RoomFilterMain = NAN; break;
        case 3: rp.RoomFilterHF = NAN; break;
        case 4: rp.ReverbGain = NAN; break;
        case 5: rp.ReflectionsGain = NAN; break;
        case 6: rp.RoomFilterFreq = NAN; break;
        case 7: rp.Density = NAN; break;
        case 8: rp.RoomSize = NAN; break;
        }
        IXAPOParameters_SetParameters(p, &rp, sizeof rp);
        for (int b = 0; b < 5; b++) {
            run_xapo(x, in, out, 480);
            CHECK(all_finite(out, 480 * 2), "SPC-5: NaN in field %d produced non-finite output at block %d", field, b);
        }
        rev29_default(&rp);
        IXAPOParameters_SetParameters(p, &rp, sizeof rp);
        double energy = 0.0;
        for (int b = 0; b < 10; b++) {
            run_xapo(x, in, out, 480);
            CHECK(all_finite(out, 480 * 2), "SPC-5: non-finite output after restoring valid params (field %d, block %d)", field, b);
            energy += range_rms(out, 2, 0, 0, 480);
        }
        CHECK(energy > 0.05, "SPC-5: reverb stayed silent after NaN in field %d (energy=%.6f)", field, energy);
    }

    IXAPOParameters_Release(p); IXAPO_Release(x); IUnknown_Release(u);
}

/* ------------------------------------------------------------------ SPC-3: RoomSize change preserves tail */
static void test_reverb_roomsize_smooth(HMODULE xa9)
{
    xa2_fx_t rev_fn = (xa2_fx_t)GetProcAddress(xa9, "CreateAudioReverb");
    IUnknown *ua = NULL, *ub = NULL;
    CHECK(rev_fn && rev_fn(&ua) == S_OK && rev_fn(&ub) == S_OK, "SPC-3: create reverbs");
    if (!ua || !ub) return;

    IXAPO *xa = NULL, *xb = NULL;
    IXAPOParameters *pa = NULL, *pb = NULL;
    CHECK(lock_xapo(ua, 48000, 2, 480, &xa, &pa), "SPC-3: lock a");
    CHECK(lock_xapo(ub, 48000, 2, 480, &xb, &pb), "SPC-3: lock b");

    REV_PARAMS_29 rp;
    rev29_default(&rp);
    rp.DecayTime = 2.0f;
    rp.RoomSize = 100.0f;
    IXAPOParameters_SetParameters(pa, &rp, sizeof rp);
    IXAPOParameters_SetParameters(pb, &rp, sizeof rp);

    const UINT32 N = 480, BLOCKS = 60;
    float *in = (float *)calloc((size_t)N * 2, sizeof(float));
    float *oa = (float *)calloc((size_t)N * BLOCKS * 2, sizeof(float));
    float *ob = (float *)calloc((size_t)N * BLOCKS * 2, sizeof(float));

    for (UINT32 b = 0; b < BLOCKS; b++) {
        if (b == 0) {
            for (UINT32 i = 0; i < N; i++) {
                float s = 0.5f * sinf(2.0f * 3.14159265f * 440.0f * i / 48000.0f);
                in[i * 2] = s; in[i * 2 + 1] = s;
            }
        } else {
            memset(in, 0, (size_t)N * 2 * sizeof(float));
        }
        if (b == 30) {
            rp.RoomSize = 99.0f;
            IXAPOParameters_SetParameters(pb, &rp, sizeof rp);
        }
        run_xapo(xa, in, oa + (size_t)b * N * 2, N);
        run_xapo(xb, in, ob + (size_t)b * N * 2, N);
    }

    double ea_360 = range_rms(oa, 2, 0, 31 * N, 36 * N);
    double eb_360 = range_rms(ob, 2, 0, 31 * N, 36 * N);
    double ea_600 = range_rms(oa, 2, 0, 55 * N, 60 * N);
    double eb_600 = range_rms(ob, 2, 0, 55 * N, 60 * N);
    CHECK(ea_360 > 1e-3 && eb_360 > ea_360 * 0.5,
          "SPC-3: RoomSize 100->99 cut tail at 310-360ms: ref=%.6f changed=%.6f", ea_360, eb_360);
    CHECK(ea_600 > 1e-3 && eb_600 > ea_600 * 0.5,
          "SPC-3: RoomSize 100->99 cut tail at 550-600ms: ref=%.6f changed=%.6f", ea_600, eb_600);

    free(in); free(oa); free(ob);
    IXAPOParameters_Release(pa); IXAPO_Release(xa); IUnknown_Release(ua);
    IXAPOParameters_Release(pb); IXAPO_Release(xb); IUnknown_Release(ub);
}

/* Helper: render impulse or sine burst through a fresh AudioReverb */
static float *render_reverb_signal(xa2_fx_t rev_fn, const REV_PARAMS_29 *rp, WORD ch, UINT32 total_frames,
                                   int mode /* 0=stereo impulse, 1=left-only impulse, 2=sine */, float freq)
{
    IUnknown *u = NULL;
    if (rev_fn(&u) != S_OK || !u) return NULL;
    IXAPO *x = NULL; IXAPOParameters *p = NULL;
    if (!lock_xapo(u, 48000, ch, 480, &x, &p)) { IUnknown_Release(u); return NULL; }
    IXAPOParameters_SetParameters(p, rp, sizeof *rp);

    float *in = (float *)calloc(480 * (size_t)ch, sizeof(float));
    float *out = (float *)calloc((size_t)total_frames * ch, sizeof(float));
    for (UINT32 pos = 0; pos < total_frames; pos += 480) {
        UINT32 n = total_frames - pos < 480 ? total_frames - pos : 480;
        memset(in, 0, (size_t)n * ch * sizeof(float));
        if (pos == 0) {
            if (mode == 0) {
                for (WORD c = 0; c < ch; c++) in[c] = 1.0f;
            } else if (mode == 1) {
                in[0] = 1.0f;
            } else {
                for (UINT32 i = 0; i < n; i++) {
                    float s = 0.5f * sinf(2.0f * 3.14159265f * freq * i / 48000.0f);
                    for (WORD c = 0; c < ch; c++) in[(size_t)i * ch + c] = s;
                }
            }
        }
        run_xapo(x, in, out + (size_t)pos * ch, n);
    }
    free(in);
    IXAPOParameters_Release(p); IXAPO_Release(x); IUnknown_Release(u);
    return out;
}

static int first_above(const float *buf, UINT32 ch, UINT32 target_ch, UINT32 frames, float thresh)
{
    for (UINT32 i = 0; i < frames; i++)
        if (fabsf(buf[(size_t)i * ch + target_ch]) > thresh) return (int)i;
    return -1;
}

/* ------------------------------------------------------------------ SPC-4: documented AudioReverb params */
static void test_reverb_params_effect(HMODULE xa9)
{
    xa2_fx_t rev_fn = (xa2_fx_t)GetProcAddress(xa9, "CreateAudioReverb");
    CHECK(rev_fn != NULL, "CreateAudioReverb export missing");
    if (!rev_fn) return;

    const UINT32 F = 14400; /* 300 ms at 48 kHz */
    REV_PARAMS_29 rp;

    /* 1. DisableLateField */
    rev29_default(&rp);
    rp.DecayTime = 2.0f;
    float *late_on = render_reverb_signal(rev_fn, &rp, 2, F, 2, 440.0f);
    rp.DisableLateField = TRUE;
    float *late_off = render_reverb_signal(rev_fn, &rp, 2, F, 2, 440.0f);
    double e_on = range_rms(late_on, 2, 0, 7200, F);
    double e_off = range_rms(late_off, 2, 0, 7200, F);
    CHECK(e_on > 1e-3 && e_off < 1e-5,
          "SPC-4: DisableLateField had no effect: on=%.6f off=%.6f", e_on, e_off);
    free(late_on); free(late_off);

    /* 2. ReflectionsDelay (5 ms vs 100 ms, DisableLateField=TRUE) */
    rev29_default(&rp);
    rp.DisableLateField = TRUE;
    rp.ReflectionsDelay = 5;
    float *rd5 = render_reverb_signal(rev_fn, &rp, 2, F, 0, 0);
    rp.ReflectionsDelay = 100;
    float *rd100 = render_reverb_signal(rev_fn, &rp, 2, F, 0, 0);
    float rd5_early = range_peak(rd5, 2, 0, 240, 2880);
    float rd100_pre = range_peak(rd100, 2, 0, 0, 4560);   /* 0..95 ms */
    float rd100_at = range_peak(rd100, 2, 0, 4800, 8000); /* 100..166 ms */
    CHECK(rd5_early > 0.02f && rd100_pre < 1e-6f && rd100_at > 0.02f,
          "SPC-4: ReflectionsDelay: rd5=%.6f rd100_pre=%.6e rd100_at=%.6f", rd5_early, rd100_pre, rd100_at);
    free(rd5); free(rd100);

    /* 3. ReflectionsGain (0 dB vs -100 dB, DisableLateField=TRUE) */
    rev29_default(&rp);
    rp.DisableLateField = TRUE;
    rp.ReflectionsGain = 0.0f;
    float *rg0 = render_reverb_signal(rev_fn, &rp, 2, 4800, 0, 0);
    rp.ReflectionsGain = -100.0f;
    float *rg100 = render_reverb_signal(rev_fn, &rp, 2, 4800, 0, 0);
    float e_rg0 = range_peak(rg0, 2, 0, 0, 4800);
    float e_rg100 = range_peak(rg100, 2, 0, 0, 4800);
    CHECK(e_rg0 > 0.02f && e_rg100 < e_rg0 * 0.001f,
          "SPC-4: ReflectionsGain: 0dB=%.6f -100dB=%.6e", e_rg0, e_rg100);
    free(rg0); free(rg100);

    /* 4. ReverbDelay (0 ms vs 85 ms, ReflectionsDelay=0, ReflectionsGain=-100) */
    rev29_default(&rp);
    rp.ReflectionsDelay = 0;
    rp.ReflectionsGain = -100.0f;
    rp.ReverbDelay = 0;
    float *rvd0 = render_reverb_signal(rev_fn, &rp, 2, F, 0, 0);
    rp.ReverbDelay = 85;
    float *rvd85 = render_reverb_signal(rev_fn, &rp, 2, F, 0, 0);
    int on0 = first_above(rvd0, 2, 0, F, 1e-4f);
    int on85 = first_above(rvd85, 2, 0, F, 1e-4f);
    CHECK(on0 >= 0 && on85 >= 0 && (on85 - on0) >= 3500,
          "SPC-4: ReverbDelay 0 vs 85ms: onset0=%d onset85=%d (diff=%d)", on0, on85, on85 - on0);
    free(rvd0); free(rvd85);

    /* 5. RearDelay & SideDelay on 7.1 (8 channels) */
    rev29_default(&rp);
    rp.DisableLateField = TRUE;
    rp.ReflectionsDelay = 0;
    rp.RearDelay = 0;
    rp.SideDelay = 0;
    rp.EarlyDiffusion = 0;
    float *d8_0 = render_reverb_signal(rev_fn, &rp, 8, 4800, 0, 0);
    rp.RearDelay = 5;
    rp.SideDelay = 5;
    float *d8_5 = render_reverb_signal(rev_fn, &rp, 8, 4800, 0, 0);
    int r0 = first_above(d8_0, 8, 4, 4800, 1e-4f);
    int r5 = first_above(d8_5, 8, 4, 4800, 1e-4f);
    int s0 = first_above(d8_0, 8, 6, 4800, 1e-4f);
    int s5 = first_above(d8_5, 8, 6, 4800, 1e-4f);
    CHECK(r0 >= 0 && r5 >= 0 && (r5 - r0) >= 200,
          "SPC-4: RearDelay 0 vs 5ms: r0=%d r5=%d", r0, r5);
    CHECK(s0 >= 0 && s5 >= 0 && (s5 - s0) >= 200,
          "SPC-4: SideDelay 0 vs 5ms: s0=%d s5=%d", s0, s5);
    free(d8_0); free(d8_5);

    /* 6. PositionLeft / PositionRight & PositionMatrixLeft / PositionMatrixRight */
    rev29_default(&rp);
    rp.DisableLateField = TRUE;
    rp.PositionMatrixLeft = 0;
    rp.PositionMatrixRight = 0;
    rp.PositionLeft = 0;
    rp.PositionRight = 30;
    float *pos = render_reverb_signal(rev_fn, &rp, 2, 4800, 0, 0);
    double pl = range_rms(pos, 2, 0, 0, 4800);
    double pr = range_rms(pos, 2, 1, 0, 4800);
    CHECK(pl > pr * 1.3, "SPC-4: PositionLeft=0 vs PositionRight=30: L=%.6f R=%.6f", pl, pr);
    free(pos);

    rev29_default(&rp);
    rp.DisableLateField = TRUE;
    rp.PositionMatrixLeft = 0;
    rp.PositionMatrixRight = 0;
    float *pm0 = render_reverb_signal(rev_fn, &rp, 2, 4800, 1, 0); /* left-only impulse */
    rp.PositionMatrixLeft = 30;
    rp.PositionMatrixRight = 30;
    float *pm30 = render_reverb_signal(rev_fn, &rp, 2, 4800, 1, 0);
    float pm0_r = range_peak(pm0, 2, 1, 0, 4800);
    float pm30_r = range_peak(pm30, 2, 1, 0, 4800);
    CHECK(pm30_r > pm0_r + 0.01f, "SPC-4: PositionMatrix cross-feed: pm0_r=%.6f pm30_r=%.6f", pm0_r, pm30_r);
    free(pm0); free(pm30);

    /* 7. EarlyDiffusion (0 vs 15) */
    rev29_default(&rp);
    rp.DisableLateField = TRUE;
    rp.EarlyDiffusion = 0;
    float *ed0 = render_reverb_signal(rev_fn, &rp, 2, 4800, 0, 0);
    rp.EarlyDiffusion = 15;
    float *ed15 = render_reverb_signal(rev_fn, &rp, 2, 4800, 0, 0);
    double ed_diff = 0.0;
    for (UINT32 i = 0; i < 4800; i++) { double d = ed0[i * 2] - ed15[i * 2]; ed_diff += d * d; }
    ed_diff = sqrt(ed_diff / 4800.0);
    CHECK(ed_diff > 1e-3, "SPC-4: EarlyDiffusion 0 vs 15 rms diff=%.6e", ed_diff);
    free(ed0); free(ed15);

    /* 8. LateDiffusion (0 vs 15) */
    rev29_default(&rp);
    rp.ReflectionsGain = -100.0f;
    rp.DecayTime = 1.5f;
    rp.LateDiffusion = 0;
    float *ld0 = render_reverb_signal(rev_fn, &rp, 2, F, 0, 0);
    rp.LateDiffusion = 15;
    float *ld15 = render_reverb_signal(rev_fn, &rp, 2, F, 0, 0);
    double ld_diff = 0.0;
    for (UINT32 i = 0; i < F; i++) { double d = ld0[i * 2] - ld15[i * 2]; ld_diff += d * d; }
    ld_diff = sqrt(ld_diff / F);
    CHECK(ld_diff > 5e-4, "SPC-4: LateDiffusion 0 vs 15 rms diff=%.6e", ld_diff);
    free(ld0); free(ld15);

    /* 9. LowEQGain / LowEQCutoff (120 Hz sine: LowEQGain 0 vs 12 at cutoff 9 = 500 Hz) */
    rev29_default(&rp);
    rp.ReflectionsGain = -100.0f;
    rp.LowEQCutoff = 9;
    rp.LowEQGain = 0;
    float *lo0 = render_reverb_signal(rev_fn, &rp, 2, F, 2, 120.0f);
    rp.LowEQGain = 12;
    float *lo12 = render_reverb_signal(rev_fn, &rp, 2, F, 2, 120.0f);
    double e_lo0 = range_rms(lo0, 2, 0, 2400, F);
    double e_lo12 = range_rms(lo12, 2, 0, 2400, F);
    CHECK(e_lo12 > e_lo0 * 1.8, "SPC-4: LowEQGain 0 vs 12 at 120Hz: lo0=%.6f lo12=%.6f", e_lo0, e_lo12);
    free(lo0); free(lo12);

    /* 10. HighEQGain / HighEQCutoff (8000 Hz sine: HighEQGain 0 vs 8 at cutoff 0 = 1000 Hz) */
    rev29_default(&rp);
    rp.ReflectionsGain = -100.0f;
    rp.HighEQCutoff = 0;
    rp.HighEQGain = 0;
    float *hi0 = render_reverb_signal(rev_fn, &rp, 2, F, 2, 8000.0f);
    rp.HighEQGain = 8;
    float *hi8 = render_reverb_signal(rev_fn, &rp, 2, F, 2, 8000.0f);
    double e_hi0 = range_rms(hi0, 2, 0, 2400, F);
    double e_hi8 = range_rms(hi8, 2, 0, 2400, F);
    CHECK(e_hi8 > e_hi0 * 1.5, "SPC-4: HighEQGain 0 vs 8 at 8kHz: hi0=%.6f hi8=%.6f", e_hi0, e_hi8);
    free(hi0); free(hi8);

    /* 11. RoomFilterFreq (500 Hz vs 8000 Hz with RoomFilterHF = -20 dB, 4000 Hz sine) */
    rev29_default(&rp);
    rp.RoomFilterHF = -20.0f;
    rp.RoomFilterFreq = 500.0f;
    float *rf500 = render_reverb_signal(rev_fn, &rp, 2, F, 2, 4000.0f);
    rp.RoomFilterFreq = 8000.0f;
    float *rf8000 = render_reverb_signal(rev_fn, &rp, 2, F, 2, 4000.0f);
    double e_rf500 = range_rms(rf500, 2, 0, 1000, F);
    double e_rf8000 = range_rms(rf8000, 2, 0, 1000, F);
    CHECK(e_rf8000 > e_rf500 * 1.5, "SPC-4: RoomFilterFreq 500 vs 8000 at 4kHz: rf500=%.6f rf8000=%.6f", e_rf500, e_rf8000);
    free(rf500); free(rf8000);

    /* 12. Density (0 vs 100) */
    rev29_default(&rp);
    rp.ReflectionsGain = -100.0f;
    rp.DecayTime = 1.5f;
    rp.Density = 0.0f;
    float *dn0 = render_reverb_signal(rev_fn, &rp, 2, F, 0, 0);
    rp.Density = 100.0f;
    float *dn100 = render_reverb_signal(rev_fn, &rp, 2, F, 0, 0);
    double dn_diff = 0.0;
    for (UINT32 i = 0; i < F; i++) { double d = dn0[i * 2] - dn100[i * 2]; dn_diff += d * d; }
    dn_diff = sqrt(dn_diff / F);
    CHECK(dn_diff > 5e-4, "SPC-4: Density 0 vs 100 rms diff=%.6e", dn_diff);
    free(dn0); free(dn100);
}

/* ------------------------------------------------------------------ SND2-4: NaN sample recovery (XAPOs + XAudio2 SVF + master clamp + WASAPI) */

/* Minimal recording XAPO for XAudio2 mastering voice */
static float g_tap[48000];
static volatile LONG g_tap_n, g_tap_on;
static HRESULT WINAPI t_qi(IXAPO *This, REFIID iid, void **out) {
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI t_ref(IXAPO *This) { (void)This; return 1; }
static HRESULT WINAPI t_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p) {
    (void)This; *p = CoTaskMemAlloc(sizeof **p); memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI t_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c) {
    (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK;
}
static HRESULT WINAPI t_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI t_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI t_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in, UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out) {
    (void)This; (void)ni; (void)in; (void)no; (void)out; return S_OK;
}
static void WINAPI t_unlock(IXAPO *This) { (void)This; }
static void WINAPI t_proc(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en) {
    (void)This; (void)ni; (void)no; (void)en;
    if (!g_tap_on) return;
    UINT32 n = in->ValidFrameCount;
    LONG cur = g_tap_n;
    if ((size_t)cur + n <= sizeof g_tap / sizeof *g_tap) {
        memcpy(g_tap + cur, in->pBuffer, n * sizeof(float));
        InterlockedExchange(&g_tap_n, cur + (LONG)n);
    }
    out->ValidFrameCount = n; out->BufferFlags = in->BufferFlags;
}
static UINT32 WINAPI t_calc(IXAPO *This, UINT32 n) { (void)This; return n; }
static IXAPOVtbl g_tap_vtbl = { t_qi, t_ref, t_ref, t_props, t_fmt, t_fmt, t_init, t_reset, t_lock, t_unlock, t_proc, t_calc, t_calc };
static IXAPO g_tap_xapo = { &g_tap_vtbl };

static HANDLE g_eos_ev;
static void WINAPI vc_noop_u(IXAudio2VoiceCallback *This, UINT32 a) { (void)This; (void)a; }
static void WINAPI vc_noop(IXAudio2VoiceCallback *This) { (void)This; }
static void WINAPI vc_noop_p(IXAudio2VoiceCallback *This, void *p) { (void)This; (void)p; }
static void WINAPI vc_err(IXAudio2VoiceCallback *This, void *p, HRESULT hr) { (void)This; (void)p; (void)hr; }
static void WINAPI vc_eos(IXAudio2VoiceCallback *This) { (void)This; SetEvent(g_eos_ev); }
static IXAudio2VoiceCallbackVtbl g_vcb_vtbl = { vc_noop_u, vc_noop, vc_eos, vc_noop_p, vc_noop_p, vc_noop_p, vc_err };
static IXAudio2VoiceCallback g_vcb = { &g_vcb_vtbl };

static void test_nan_recovery(HMODULE xa9)
{
    xa2_fx_t rev_fn = (xa2_fx_t)GetProcAddress(xa9, "CreateAudioReverb");
    create_fx_t cfx = (create_fx_t)GetProcAddress(xa9, "CreateFX");
    xa2_create_t xa_create = (xa2_create_t)GetProcAddress(xa9, "XAudio2Create");
    CHECK(rev_fn && cfx && xa_create, "SND2-4: exports");
    if (!rev_fn || !cfx || !xa_create) return;

    float nan_blk[480 * 2], ok_blk[480 * 2], out[480 * 2];
    for (int i = 0; i < 480 * 2; i++) { nan_blk[i] = 0.5f; ok_blk[i] = 0.5f; }
    nan_blk[0] = NAN; nan_blk[1] = NAN;

    /* 1. AudioReverb NaN sample recovery (across > comb length = 10 blocks) */
    {
        IUnknown *u = NULL; IXAPO *x = NULL; IXAPOParameters *p = NULL;
        CHECK(rev_fn(&u) == S_OK && lock_xapo(u, 48000, 2, 480, &x, &p), "SND2-4: AudioReverb lock");
        run_xapo(x, nan_blk, out, 480);
        for (int b = 0; b < 12; b++) run_xapo(x, ok_blk, out, 480);
        CHECK(all_finite(out, 480 * 2) && range_rms(out, 2, 0, 0, 480) > 0.01,
              "SND2-4: AudioReverb stayed poisoned after 1 NaN sample (finite=%d rms=%.6f)",
              all_finite(out, 480 * 2), range_rms(out, 2, 0, 0, 480));
        IXAPOParameters_Release(p); IXAPO_Release(x); IUnknown_Release(u);
    }

    /* 2. FXEQ NaN sample recovery */
    {
        IUnknown *u = NULL; IXAPO *x = NULL; IXAPOParameters *p = NULL;
        CHECK(cfx(&CLSID_FXEQ_, &u, NULL, 0) == S_OK && lock_xapo(u, 48000, 2, 480, &x, &p), "SND2-4: FXEQ lock");
        FXEQ_P eq = { 100, 2.0f, 1.0f, 800, 1.5f, 1.0f, 2000, 1.0f, 1.0f, 10000, 1.0f, 1.0f };
        IXAPOParameters_SetParameters(p, &eq, sizeof eq);
        run_xapo(x, nan_blk, out, 480);
        run_xapo(x, ok_blk, out, 480);
        run_xapo(x, ok_blk, out, 480);
        CHECK(all_finite(out, 480 * 2) && range_rms(out, 2, 0, 0, 480) > 0.1,
              "SND2-4: FXEQ stayed poisoned after 1 NaN sample (finite=%d rms=%.6f)",
              all_finite(out, 480 * 2), range_rms(out, 2, 0, 0, 480));
        IXAPOParameters_Release(p); IXAPO_Release(x); IUnknown_Release(u);
    }

    /* 3. FXEcho NaN sample recovery (delay 10 ms = 480 frames, test across 6 wraps!) */
    {
        IUnknown *u = NULL; IXAPO *x = NULL; IXAPOParameters *p = NULL;
        CHECK(cfx(&CLSID_FXEcho_, &u, NULL, 0) == S_OK && lock_xapo(u, 48000, 2, 480, &x, &p), "SND2-4: FXEcho lock");
        FXECHO_P ec = { 0.5f, 0.5f, 10.0f };
        IXAPOParameters_SetParameters(p, &ec, sizeof ec);
        run_xapo(x, nan_blk, out, 480);
        for (int b = 0; b < 6; b++) {
            run_xapo(x, ok_blk, out, 480);
            CHECK(all_finite(out, 480 * 2), "SND2-4: FXEcho poisoned at wrap block %d", b);
        }
        CHECK(range_rms(out, 2, 0, 0, 480) > 0.1, "SND2-4: FXEcho rms=%.6f", range_rms(out, 2, 0, 0, 480));
        IXAPOParameters_Release(p); IXAPO_Release(x); IUnknown_Release(u);
    }

    /* 4. FXReverb NaN sample recovery (across > comb length = 10 blocks) */
    {
        IUnknown *u = NULL; IXAPO *x = NULL; IXAPOParameters *p = NULL;
        CHECK(cfx(&CLSID_FXReverb_, &u, NULL, 0) == S_OK && lock_xapo(u, 48000, 2, 480, &x, &p), "SND2-4: FXReverb lock");
        FXREVERB_P fr = { 0.9f, 0.6f };
        IXAPOParameters_SetParameters(p, &fr, sizeof fr);
        run_xapo(x, nan_blk, out, 480);
        for (int b = 0; b < 12; b++) run_xapo(x, ok_blk, out, 480);
        CHECK(all_finite(out, 480 * 2) && range_rms(out, 2, 0, 0, 480) > 0.1,
              "SND2-4: FXReverb stayed poisoned after 1 NaN sample (finite=%d rms=%.6f)",
              all_finite(out, 480 * 2), range_rms(out, 2, 0, 0, 480));
        IXAPOParameters_Release(p); IXAPO_Release(x); IUnknown_Release(u);
    }

    /* 5. Live XAudio2 submix low-pass filter (run_filter) + clamp_to_master NaN recovery */
    {
        IXAudio2 *xa = NULL;
        IXAudio2MasteringVoice *master = NULL;
        IXAudio2SubmixVoice *sub = NULL;
        IXAudio2SourceVoice *s1 = NULL, *s2 = NULL;
        g_eos_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(xa_create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa, "SND2-4: XAudio2Create");
        if (xa) {
            XAUDIO2_EFFECT_DESCRIPTOR td = { (IUnknown *)&g_tap_xapo, TRUE, 1 };
            XAUDIO2_EFFECT_CHAIN tc = { 1, &td };
            CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 1, 48000, 0, NULL, &tc, AudioCategory_GameEffects) == S_OK, "SND2-4: master");
            CHECK(IXAudio2_CreateSubmixVoice(xa, &sub, 1, 48000, XAUDIO2_VOICE_USEFILTER, 0, NULL, NULL) == S_OK, "SND2-4: submix");
            XAUDIO2_FILTER_PARAMETERS fp = { LowPassFilter, 0.3f, 1.0f };
            CHECK(IXAudio2SubmixVoice_SetFilterParameters(sub, &fp, XAUDIO2_COMMIT_NOW) == S_OK, "SND2-4: SetFilter");

            WAVEFORMATEX wf = make_f32_wf(48000, 1);
            XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)sub };
            XAUDIO2_VOICE_SENDS vs = { 1, &sd };

            /* Voice 1 injects a single NaN into the filtered submix and is destroyed */
            float bad[480];
            bad[0] = NAN;
            for (int i = 1; i < 480; i++) bad[i] = 0.25f;
            CHECK(IXAudio2_CreateSourceVoice(xa, &s1, &wf, 0, 2.0f, &g_vcb, &vs, NULL) == S_OK, "SND2-4: s1");
            XAUDIO2_BUFFER b1 = { XAUDIO2_END_OF_STREAM, sizeof bad, (const BYTE *)bad, 0, 0, 0, 0, 0, NULL };
            ResetEvent(g_eos_ev);
            IXAudio2SourceVoice_SubmitSourceBuffer(s1, &b1, NULL);
            IXAudio2SourceVoice_Start(s1, 0, XAUDIO2_COMMIT_NOW);
            CHECK(WaitForSingleObject(g_eos_ev, 2000) == WAIT_OBJECT_0, "SND2-4: s1 eos");
            IXAudio2SourceVoice_DestroyVoice(s1);

            /* Voice 2 plays clean 0.5 DC through the SAME filtered submix */
            static float good[4800];
            for (int i = 0; i < 4800; i++) good[i] = 0.5f;
            CHECK(IXAudio2_CreateSourceVoice(xa, &s2, &wf, 0, 2.0f, &g_vcb, &vs, NULL) == S_OK, "SND2-4: s2");
            XAUDIO2_BUFFER b2 = { XAUDIO2_END_OF_STREAM, sizeof good, (const BYTE *)good, 0, 0, 0, 0, 0, NULL };
            InterlockedExchange(&g_tap_n, 0);
            InterlockedExchange(&g_tap_on, 1);
            ResetEvent(g_eos_ev);
            IXAudio2SourceVoice_SubmitSourceBuffer(s2, &b2, NULL);
            IXAudio2SourceVoice_Start(s2, 0, XAUDIO2_COMMIT_NOW);
            CHECK(WaitForSingleObject(g_eos_ev, 2000) == WAIT_OBJECT_0, "SND2-4: s2 eos");
            Sleep(40);
            InterlockedExchange(&g_tap_on, 0);

            LONG got = g_tap_n;
            int fin = got > 1000 && all_finite(g_tap, (size_t)got);
            double best_avg = 0.0;
            for (LONG i = 0; i + 480 <= got; i += 240) {
                double s = 0.0;
                for (LONG j = 0; j < 480; j++) s += isfinite(g_tap[i + j]) ? g_tap[i + j] : 0.0;
                s /= 480.0;
                if (s > best_avg) best_avg = s;
            }
            CHECK(fin && best_avg > 0.40,
                  "SND2-4: submix SVF stayed NaN after 1 NaN voice (got=%ld fin=%d best_avg=%.4f)", got, fin, best_avg);

            IXAudio2SourceVoice_DestroyVoice(s2);
            IXAudio2SubmixVoice_DestroyVoice(sub);
            IXAudio2MasteringVoice_DestroyVoice(master);
            IXAudio2_Release(xa);
        }
        CloseHandle(g_eos_ev);
    }
}

/* ------------------------------------------------------------------ HPM-3: exclusive period rounding */
static void test_exclusive_period_rounding(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en,
          "HPM-3: enumerator");
    if (!en) return;
    HRESULT hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev, "HPM-3: default render endpoint hr=0x%08lx", (unsigned long)hr);
    if (!dev) { IMMDeviceEnumerator_Release(en); return; }

    static const struct { UINT32 rate, frames; } cases[] = {
        { 48000, 512 },
        { 44100, 1056 },
        { 96000, 1024 },
        { 48000, 256 },
        { 48000, 480 },
        { 48000, 1024 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac, "HPM-3: Activate[%u]", (unsigned)i);
        if (!ac) continue;
        WAVEFORMATEX wf = make_f32_wf(cases[i].rate, 2);
        /* Microsoft's documented IAudioClient::Initialize formula (AUDCLNT_E_BUFFER_SIZE_NOT_ALIGNED remarks) */
        REFERENCE_TIME hns = (REFERENCE_TIME)((10000.0 * 1000 / cases[i].rate * cases[i].frames) + 0.5);
        hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_EXCLUSIVE, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, hns, hns, &wf, NULL);
        CHECK(hr == S_OK, "HPM-3: Initialize(%u Hz, %u frames, hns=%lld) hr=0x%08lx",
              cases[i].rate, cases[i].frames, (long long)hns, (unsigned long)hr);
        if (hr == S_OK) {
            UINT32 bufsize = 0;
            CHECK(IAudioClient_GetBufferSize(ac, &bufsize) == S_OK, "HPM-3: GetBufferSize");
            CHECK(bufsize == cases[i].frames,
                  "HPM-3: %u Hz %u frames (hns=%lld) -> bufsize=%u expected %u",
                  cases[i].rate, cases[i].frames, (long long)hns, bufsize, cases[i].frames);
        }
        IAudioClient_Release(ac);
    }

    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* ------------------------------------------------------------------ SND2-4 (WASAPI): F32 +INF/NAN sanitized in apply_volume */
static void test_wasapi_nan_inf(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    IAudioClient *ac = NULL;
    IAudioRenderClient *rc = NULL;
    ISimpleAudioVolume *sv = NULL;
    IAudioMeterInformation_ *mi = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en,
          "SND2-4 WASAPI: enumerator");
    if (!en) return;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev,
          "SND2-4 WASAPI: default render endpoint");
    if (!dev) { IMMDeviceEnumerator_Release(en); return; }

    CHECK(IMMDevice_Activate(dev, &IID_IAudioMeterInformation_, CLSCTX_ALL, NULL, (void **)&mi) == S_OK && mi,
          "SND2-4 WASAPI: activate meter");
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac,
          "SND2-4 WASAPI: activate client");
    if (!mi || !ac) goto done;

    WAVEFORMATEX *mix = NULL;
    CHECK(IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix, "SND2-4 WASAPI: GetMixFormat");
    if (!mix) goto done;

    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    /* Unique session GUID so prior streams do not contaminate this client's volume/peaks */
    static const GUID sess_guid = { 0x7a211440, 0x5c31, 0x4d09, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
    HRESULT hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                                         400000, 0, mix, &sess_guid);
    CHECK(hr == S_OK, "SND2-4 WASAPI: Initialize hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        CHECK(IAudioClient_SetEventHandle(ac, ev) == S_OK, "SND2-4 WASAPI: SetEventHandle");
        CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc, "SND2-4 WASAPI: render client");
        CHECK(IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&sv) == S_OK && sv, "SND2-4 WASAPI: simple volume");
        UINT32 bufsize = 0;
        CHECK(IAudioClient_GetBufferSize(ac, &bufsize) == S_OK && bufsize >= 960, "SND2-4 WASAPI: bufsize=%u", bufsize);

        if (rc && sv && bufsize >= 960) {
            float pk = 0.0f;
            /* Wake peak meter before starting so null endpoint runs apply_volume + measure_peaks */
            mi->lpVtbl->GetPeakValue(mi, &pk);

            /* Case 1: unity gain (1.0f) with +INF, NAN, and valid 0.4f */
            CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 1.0f, NULL) == S_OK, "SND2-4 WASAPI: set vol 1.0");
            BYTE *dst = NULL;
            UINT32 n = bufsize < 1440 ? bufsize : 1440;
            CHECK(IAudioRenderClient_GetBuffer(rc, n, &dst) == S_OK && dst, "SND2-4 WASAPI: GetBuffer unity");
            if (dst) {
                float *f = (float *)dst;
                UINT32 ch = mix->nChannels;
                for (UINT32 i = 0; i < n; i++) {
                    float v = (i % 3 == 0) ? INFINITY : (i % 3 == 1) ? NAN : 0.4f;
                    for (UINT32 c = 0; c < ch; c++) f[(size_t)i * ch + c] = v;
                }
                CHECK(IAudioRenderClient_ReleaseBuffer(rc, n, 0) == S_OK, "SND2-4 WASAPI: ReleaseBuffer unity");
            }
            CHECK(IAudioClient_Start(ac) == S_OK, "SND2-4 WASAPI: Start");
            pk = -1.0f;
            for (int tries = 0; tries < 20; tries++) {
                WaitForSingleObject(ev, 50);
                mi->lpVtbl->GetPeakValue(mi, &pk);
                if (!isfinite(pk) || pk > 0.1f) break;
            }
            CHECK(isfinite(pk) && pk >= 0.35f && pk <= 0.45f,
                  "SND2-4 WASAPI unity (+INF/NAN + 0.4f): peak=%.4f expected ~0.40 finite", pk);

            /* Drain unity buffer, then Case 2: non-unity gain (0.5f) with +INF, NAN, and valid 0.5f -> peak ~0.25 */
            CHECK(IAudioClient_Stop(ac) == S_OK, "SND2-4 WASAPI: Stop");
            CHECK(IAudioClient_Reset(ac) == S_OK, "SND2-4 WASAPI: Reset");
            CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.5f, NULL) == S_OK, "SND2-4 WASAPI: set vol 0.5");
            dst = NULL;
            CHECK(IAudioRenderClient_GetBuffer(rc, n, &dst) == S_OK && dst, "SND2-4 WASAPI: GetBuffer 0.5");
            if (dst) {
                float *f = (float *)dst;
                UINT32 ch = mix->nChannels;
                for (UINT32 i = 0; i < n; i++) {
                    float v = (i % 3 == 0) ? INFINITY : (i % 3 == 1) ? NAN : 0.5f;
                    for (UINT32 c = 0; c < ch; c++) f[(size_t)i * ch + c] = v;
                }
                CHECK(IAudioRenderClient_ReleaseBuffer(rc, n, 0) == S_OK, "SND2-4 WASAPI: ReleaseBuffer 0.5");
            }
            CHECK(IAudioClient_Start(ac) == S_OK, "SND2-4 WASAPI: Restart");
            pk = -1.0f;
            for (int tries = 0; tries < 20; tries++) {
                WaitForSingleObject(ev, 50);
                mi->lpVtbl->GetPeakValue(mi, &pk);
                if (!isfinite(pk) || (pk > 0.10f && pk < 0.35f)) break;
            }
            CHECK(isfinite(pk) && pk >= 0.20f && pk <= 0.30f,
                  "SND2-4 WASAPI 0.5 gain (+INF/NAN + 0.5f): peak=%.4f expected ~0.25 finite", pk);
            IAudioClient_Stop(ac);
        }
    }
    CloseHandle(ev);
    CoTaskMemFree(mix);
done:
    if (sv) ISimpleAudioVolume_Release(sv);
    if (rc) IAudioRenderClient_Release(rc);
    if (ac) IAudioClient_Release(ac);
    if (mi) mi->lpVtbl->Release(mi);
    if (dev) IMMDevice_Release(dev);
    if (en) IMMDeviceEnumerator_Release(en);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE xa9 = LoadLibraryA("xaudio2_9.dll");
    HMODULE xa8 = LoadLibraryA("xaudio2_8.dll");
    CHECK(xa9 && xa8, "load xaudio2_9.dll & xaudio2_8.dll");
    if (xa9 && xa8) {
        test_doppler(xa9);
        test_reverb_28_struct(xa8, xa9);
        test_reverb_nan_params(xa9);
        test_reverb_roomsize_smooth(xa9);
        test_reverb_params_effect(xa9);
        test_nan_recovery(xa9);
    }
    test_exclusive_period_rounding();
    test_wasapi_nan_inf();
    CoUninitialize();
    if (fails) {
        printf("AUDIO FX 1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("AUDIO FX 1440 OK\n");
    return 0;
}
