/* Hunt-13 Wave 2A: Gaming Audio P0/P1/P2/P3 regression test
 *   H13A-2  [P0] VolumeMeter::Process NULL/silent XAPO buffer dereference
 *   H13A-5  [P1] DirectSound CaptureBuffer::Stop vs run() capture drain race
 *   H13A-8  [P1] HrtfApo::Process atomic dirty_ sync & steady-state DSP
 *   H13A-10 [P2] DirectSound3D lazy stale3d setters/CommitDeferredSettings & SpatialAudioStream EndUpdatingAudioObjects
 *   H13A-11 [P2] mmdevapi MODM_OPEN probes, ActivateAudioInterfaceAsync bounded path, MediaDevice OnDefaultDeviceChanged
 *   H13A-12 [P2] xaudio2_fx CreateFX / FXEcho::Initialize guest probes & nothrow
 *   H13A-14 [P3] avrt set_characteristics read-only *index AV parity without handle/index leak & getrandom v4 GUID
 *   H13A-15 [P3] xaudio2_fx Reverb::Process & FxXapo::Process DSP + probes + dirty param sync
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <spatialaudioclient.h>
#include <avrt.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.media.devices.h>
#include <dsound.h>
#include <xapo.h>
#include <xapofx.h>
#include <xaudio2.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define NEED(c, ...) do { int ok_ = !!(c); CHECK(ok_, __VA_ARGS__); if (!ok_) return; } while (0)

static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;
static BYTE *g_bad;   /* PAGE_NOACCESS */
static BYTE *g_ro;    /* PAGE_READONLY */

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define CAUGHT_AV(stmt) __extension__({ \
    int av_ = 0; \
    if (!setjmp(g_jb)) { g_armed = 1; stmt; } else { av_ = 1; } \
    g_armed = 0; \
    av_; \
})

/* ------------------------------------------------------------------ H13A-2: VolumeMeter::Process NULL/silent */

typedef HRESULT (WINAPI *pfn_CreateAudioVolumeMeter)(IUnknown **);
typedef HRESULT (WINAPI *pfn_CreateAudioReverb)(IUnknown **);
typedef HRESULT (__cdecl *pfn_CreateFX)(REFCLSID, IUnknown **, const void *, UINT32);

static void make_f32_fmt(WAVEFORMATEX *wf, WORD ch, DWORD rate)
{
    memset(wf, 0, sizeof(*wf));
    wf->wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
    wf->nChannels = ch;
    wf->nSamplesPerSec = rate;
    wf->wBitsPerSample = 32;
    wf->nBlockAlign = ch * 4;
    wf->nAvgBytesPerSec = rate * wf->nBlockAlign;
}

static void test_h13a2_volumemeter(HMODULE xa2)
{
    pfn_CreateAudioVolumeMeter fn = (pfn_CreateAudioVolumeMeter)GetProcAddress(xa2, "CreateAudioVolumeMeter");
    NEED(fn != NULL, "CreateAudioVolumeMeter export");

    IUnknown *unk = NULL;
    HRESULT hr = fn(&unk);
    NEED(hr == S_OK && unk != NULL, "CreateAudioVolumeMeter hr=0x%08lx", (unsigned long)hr);

    IXAPO *xapo = NULL;
    IXAPOParameters *params = NULL;
    hr = IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo);
    NEED(hr == S_OK && xapo != NULL, "QI IXAPO hr=0x%08lx", (unsigned long)hr);
    hr = IUnknown_QueryInterface(unk, &IID_IXAPOParameters, (void **)&params);
    NEED(hr == S_OK && params != NULL, "QI IXAPOParameters hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX wf;
    make_f32_fmt(&wf, 2, 48000);
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lbp = { &wf, 256 };
    hr = IXAPO_LockForProcess(xapo, 1, &lbp, 1, &lbp);
    NEED(hr == S_OK, "VolumeMeter LockForProcess hr=0x%08lx", (unsigned long)hr);

    /* Case 1: in->pBuffer == NULL (silent), out->pBuffer != NULL -> must zero out->pBuffer without crashing */
    float out_buf[128];
    for (int i = 0; i < 128; i++) out_buf[i] = 1.0f;
    XAPO_PROCESS_BUFFER_PARAMETERS in_p = { NULL, XAPO_BUFFER_SILENT, 64 };
    XAPO_PROCESS_BUFFER_PARAMETERS out_p = { out_buf, XAPO_BUFFER_VALID, 0 };
    int av = CAUGHT_AV(IXAPO_Process(xapo, 1, &in_p, 1, &out_p, TRUE));
    CHECK(!av, "H13A-2: VolumeMeter::Process(in=NULL, out=buf) faulted");
    if (!av) {
        CHECK(out_p.ValidFrameCount == 64 && out_p.BufferFlags == XAPO_BUFFER_SILENT,
              "H13A-2: out metadata count=%u flags=%u", out_p.ValidFrameCount, out_p.BufferFlags);
        int all_zero = 1;
        for (int i = 0; i < 128; i++) if (out_buf[i] != 0.0f) { all_zero = 0; break; }
        CHECK(all_zero, "H13A-2: out_buf not zeroed for NULL in->pBuffer");
    }

    /* Case 2: in->pBuffer != NULL, out->pBuffer == NULL -> must not dereference NULL out->pBuffer */
    float in_buf[128];
    for (int i = 0; i < 128; i++) in_buf[i] = 0.5f;
    in_p.pBuffer = in_buf; in_p.BufferFlags = XAPO_BUFFER_VALID; in_p.ValidFrameCount = 64;
    out_p.pBuffer = NULL; out_p.BufferFlags = 0; out_p.ValidFrameCount = 0;
    av = CAUGHT_AV(IXAPO_Process(xapo, 1, &in_p, 1, &out_p, TRUE));
    CHECK(!av, "H13A-2: VolumeMeter::Process(in=buf, out=NULL) faulted");

    /* Case 3: normal in-place pass verifies peak & RMS math */
    out_p.pBuffer = in_buf;
    IXAPO_Process(xapo, 1, &in_p, 1, &out_p, TRUE);
    float peaks[2] = { -1.0f, -1.0f }, rms[2] = { -1.0f, -1.0f };
    struct { float *pPeakLevels; float *pRMSLevels; UINT32 ChannelCount; } lv = { peaks, rms, 2 };
    IXAPOParameters_GetParameters(params, &lv, sizeof(lv));
    CHECK(fabsf(peaks[0] - 0.5f) < 1e-4f && fabsf(rms[0] - 0.5f) < 1e-4f,
          "VolumeMeter in-place peak=%.4f rms=%.4f", peaks[0], rms[0]);

    /* Case 4: normal non-in-place pass copies in -> out */
    for (int i = 0; i < 128; i++) { in_buf[i] = 0.25f; out_buf[i] = -1.0f; }
    out_p.pBuffer = out_buf;
    IXAPO_Process(xapo, 1, &in_p, 1, &out_p, TRUE);
    CHECK(fabsf(out_buf[0] - 0.25f) < 1e-5f && fabsf(out_buf[127] - 0.25f) < 1e-5f,
          "VolumeMeter non-in-place copy out[0]=%.4f", out_buf[0]);

    IXAPOParameters_Release(params);
    IXAPO_Release(xapo);
    IUnknown_Release(unk);
}

/* Local XAPOFX / XAudio2FX parameter structs (mingw headers omit some) */
typedef struct { float FrequencyCenter0, Gain0, Bandwidth0, FrequencyCenter1, Gain1, Bandwidth1, FrequencyCenter2, Gain2, Bandwidth2, FrequencyCenter3, Gain3, Bandwidth3; } FXEQ_PARAMS_;
typedef struct { UINT32 Release, Loudness; } FXMASTERINGLIMITER_PARAMS_;
typedef struct { float Diffusion, RoomSize; } FXREVERB_PARAMS_;
typedef struct { float WetDryMix, Feedback, Delay; } FXECHO_PARAMS_;
typedef struct { float MaxDelay; } FXECHO_INITDATA_;
#pragma pack(push, 1)
typedef struct {
    float WetDryMix; UINT32 ReflectionsDelay; BYTE ReverbDelay, RearDelay, SideDelay, PositionLeft, PositionRight,
        PositionMatrixLeft, PositionMatrixRight, EarlyDiffusion, LateDiffusion, LowEQGain, LowEQCutoff, HighEQGain, HighEQCutoff;
    float RoomFilterFreq, RoomFilterMain, RoomFilterHF, ReflectionsGain, ReverbGain, DecayTime, Density, RoomSize;
    BOOL DisableLateField;
} REVERB_PARAMS_;
#pragma pack(pop)

/* ------------------------------------------------------------------ H13A-12: CreateFX / FXEcho probes */

static const GUID kCLSID_FXEQ = { 0xF5E01117, 0xD6C4, 0x485A, { 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA } };
static const GUID kCLSID_FXEcho = { 0x5039D740, 0xF736, 0x449A, { 0x84, 0xD3, 0xA5, 0x62, 0x02, 0x55, 0x7B, 0x87 } };
static const GUID kCLSID_FXMasteringLimiter = { 0xC4137916, 0x2BE1, 0x46FD, { 0x85, 0x99, 0x44, 0x15, 0x36, 0xF4, 0x98, 0x56 } };
static const GUID kCLSID_FXReverb = { 0x7D9ACA56, 0xCB68, 0x4807, { 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96 } };

static void test_h13a12_createfx_probes(HMODULE xa2)
{
    pfn_CreateFX fn_fx = (pfn_CreateFX)GetProcAddress(xa2, "CreateFX");
    pfn_CreateAudioVolumeMeter fn_vm = (pfn_CreateAudioVolumeMeter)GetProcAddress(xa2, "CreateAudioVolumeMeter");
    pfn_CreateAudioReverb fn_rv = (pfn_CreateAudioReverb)GetProcAddress(xa2, "CreateAudioReverb");
    NEED(fn_fx && fn_vm && fn_rv, "CreateFX/VolumeMeter/Reverb exports");

    IUnknown *unk = (IUnknown *)(uintptr_t)0x1234;
    HRESULT hr = S_OK;

    int av = CAUGHT_AV(hr = fn_fx(&kCLSID_FXEQ, (IUnknown **)g_bad, NULL, 0));
    CHECK(!av && hr == E_POINTER, "H13A-12: CreateFX(bad out) av=%d hr=0x%08lx", av, (unsigned long)hr);

    av = CAUGHT_AV(hr = fn_fx((const GUID *)g_bad, &unk, NULL, 0));
    CHECK(!av && hr == E_POINTER && unk == NULL, "H13A-12: CreateFX(bad clsid) av=%d hr=0x%08lx", av, (unsigned long)hr);

    av = CAUGHT_AV(hr = fn_fx(&kCLSID_FXEcho, &unk, g_bad, sizeof(FXECHO_INITDATA_)));
    CHECK(!av && hr == E_POINTER && unk == NULL, "H13A-12: CreateFX(FXEcho, bad init) av=%d hr=0x%08lx", av, (unsigned long)hr);

    av = CAUGHT_AV(hr = fn_vm((IUnknown **)g_bad));
    CHECK(!av && hr == E_POINTER, "H13A-12: CreateAudioVolumeMeter(bad out) av=%d hr=0x%08lx", av, (unsigned long)hr);

    av = CAUGHT_AV(hr = fn_rv((IUnknown **)g_bad));
    CHECK(!av && hr == E_POINTER, "H13A-12: CreateAudioReverb(bad out) av=%d hr=0x%08lx", av, (unsigned long)hr);

    /* Direct FXEcho::Initialize probe */
    FXECHO_INITDATA_ eid = { 500.0f };
    hr = fn_fx(&kCLSID_FXEcho, &unk, &eid, sizeof(eid));
    NEED(hr == S_OK && unk != NULL, "CreateFX(FXEcho valid) hr=0x%08lx", (unsigned long)hr);
    IXAPO *xapo = NULL;
    hr = IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo);
    NEED(hr == S_OK && xapo != NULL, "FXEcho QI IXAPO");
    av = CAUGHT_AV(hr = IXAPO_Initialize(xapo, g_bad, sizeof(FXECHO_INITDATA_)));
    CHECK(!av && hr == E_POINTER, "H13A-12: FXEcho::Initialize(bad data) av=%d hr=0x%08lx", av, (unsigned long)hr);
    IXAPO_Release(xapo);
    IUnknown_Release(unk);
}

/* ------------------------------------------------------------------ H13A-15: Reverb & FxXapo DSP + probes */

static void test_h13a15_fx_dsp(HMODULE xa2)
{
    pfn_CreateFX fn_fx = (pfn_CreateFX)GetProcAddress(xa2, "CreateFX");
    pfn_CreateAudioReverb fn_rv = (pfn_CreateAudioReverb)GetProcAddress(xa2, "CreateAudioReverb");
    NEED(fn_fx && fn_rv, "CreateFX/CreateAudioReverb");

    WAVEFORMATEX wf;
    make_f32_fmt(&wf, 2, 48000);
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lbp = { &wf, 256 };

    /* AudioReverb */
    {
        IUnknown *unk = NULL;
        NEED(fn_rv(&unk) == S_OK && unk, "CreateAudioReverb");
        IXAPO *xapo = NULL;
        IXAPOParameters *params = NULL;
        NEED(IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo) == S_OK, "Reverb QI IXAPO");
        NEED(IUnknown_QueryInterface(unk, &IID_IXAPOParameters, (void **)&params) == S_OK, "Reverb QI IXAPOParameters");
        NEED(IXAPO_LockForProcess(xapo, 1, &lbp, 1, &lbp) == S_OK, "Reverb LockForProcess");

        float in_b[256] = { 0 }, out_b[256] = { 0 };
        in_b[0] = 0.8f; in_b[1] = 0.8f;
        XAPO_PROCESS_BUFFER_PARAMETERS ip = { in_b, XAPO_BUFFER_VALID, 128 };
        XAPO_PROCESS_BUFFER_PARAMETERS op = { out_b, XAPO_BUFFER_VALID, 0 };
        IXAPO_Process(xapo, 1, &ip, 1, &op, TRUE);
        CHECK(isfinite(out_b[0]) && isfinite(out_b[255]), "Reverb steady-state finite out[0]=%.4f", out_b[0]);

        /* Update parameters (WetDryMix=50 adds 50% dry) and verify dirty sync takes effect */
        REVERB_PARAMS_ rp;
        memset(&rp, 0, sizeof(rp));
        IXAPOParameters_GetParameters(params, &rp, sizeof(rp));
        rp.WetDryMix = 50.0f;
        rp.DecayTime = 1.5f;
        IXAPOParameters_SetParameters(params, &rp, sizeof(rp));
        for (int k = 0; k < 4; k++) IXAPO_Process(xapo, 1, &ip, 1, &op, TRUE);
        CHECK(isfinite(out_b[0]) && fabsf(out_b[0]) > 0.1f && isfinite(out_b[127]),
              "Reverb post-dirty out[0]=%.4f", out_b[0]);

        IXAPOParameters_Release(params);
        IXAPO_Release(xapo);
        IUnknown_Release(unk);
    }

    /* All 4 FxXapo classes: FXEQ, FXEcho, FXMasteringLimiter, FXReverb */
    const GUID *clsids[4] = { &kCLSID_FXEQ, &kCLSID_FXEcho, &kCLSID_FXMasteringLimiter, &kCLSID_FXReverb };
    for (int idx = 0; idx < 4; idx++) {
        IUnknown *unk = NULL;
        NEED(fn_fx(clsids[idx], &unk, NULL, 0) == S_OK && unk, "CreateFX[%d]", idx);
        IXAPO *xapo = NULL;
        IXAPOParameters *params = NULL;
        NEED(IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo) == S_OK, "Fx[%d] QI IXAPO", idx);
        NEED(IUnknown_QueryInterface(unk, &IID_IXAPOParameters, (void **)&params) == S_OK, "Fx[%d] QI IXAPOParameters", idx);
        NEED(IXAPO_LockForProcess(xapo, 1, &lbp, 1, &lbp) == S_OK, "Fx[%d] LockForProcess", idx);

        /* Bad buffer probe check on Process (must not fault) */
        XAPO_PROCESS_BUFFER_PARAMETERS bp_bad = { g_bad, XAPO_BUFFER_VALID, 64 };
        float buf[256];
        for (int i = 0; i < 256; i++) buf[i] = (i % 8 == 0) ? 0.9f : 0.1f;
        XAPO_PROCESS_BUFFER_PARAMETERS bp_ok = { buf, XAPO_BUFFER_VALID, 128 };
        int av = CAUGHT_AV(IXAPO_Process(xapo, 1, (XAPO_PROCESS_BUFFER_PARAMETERS *)g_bad, 1, &bp_ok, TRUE));
        CHECK(!av, "H13A-15: Fx[%d] Process(bad in) faulted", idx);
        av = CAUGHT_AV(IXAPO_Process(xapo, 1, &bp_bad, 1, &bp_ok, TRUE));
        CHECK(!av, "H13A-15: Fx[%d] Process(bad in->pBuffer) faulted", idx);

        /* Trigger dirty param update */
        if (idx == 0) {
            FXEQ_PARAMS_ p = { 100, 2.0f, 1, 800, 1.5f, 1, 2000, 1, 1, 10000, 1, 1 };
            IXAPOParameters_SetParameters(params, &p, sizeof(p));
        } else if (idx == 1) {
            FXECHO_PARAMS_ p = { 0.5f, 0.4f, 10.0f };
            IXAPOParameters_SetParameters(params, &p, sizeof(p));
        } else if (idx == 2) {
            FXMASTERINGLIMITER_PARAMS_ p = { 8, 1200 };
            IXAPOParameters_SetParameters(params, &p, sizeof(p));
        } else {
            FXREVERB_PARAMS_ p = { 0.8f, 0.5f };
            IXAPOParameters_SetParameters(params, &p, sizeof(p));
        }
        /* Run dirty pass + steady-state passes */
        for (int pass = 0; pass < 4; pass++) {
            IXAPO_Process(xapo, 1, &bp_ok, 1, &bp_ok, TRUE);
        }
        CHECK(isfinite(buf[0]) && isfinite(buf[255]), "H13A-15: Fx[%d] output finite", idx);

        IXAPOParameters_Release(params);
        IXAPO_Release(xapo);
        IUnknown_Release(unk);
    }
}

/* ------------------------------------------------------------------ H13A-8: HrtfApo */

typedef struct { float x, y, z; } HrtfPos_;
typedef struct { float element[9]; } HrtfOri_;
typedef struct IXAPOHrtfParameters_ IXAPOHrtfParameters_;
typedef struct IXAPOHrtfParametersVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IXAPOHrtfParameters_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXAPOHrtfParameters_ *);
    ULONG (WINAPI *Release)(IXAPOHrtfParameters_ *);
    HRESULT (WINAPI *SetSourcePosition)(IXAPOHrtfParameters_ *, const HrtfPos_ *);
    HRESULT (WINAPI *SetSourceOrientation)(IXAPOHrtfParameters_ *, const HrtfOri_ *);
    HRESULT (WINAPI *SetSourceGain)(IXAPOHrtfParameters_ *, float);
    HRESULT (WINAPI *SetEnvironment)(IXAPOHrtfParameters_ *, int);
} IXAPOHrtfParametersVtbl_;
struct IXAPOHrtfParameters_ { const IXAPOHrtfParametersVtbl_ *lpVtbl; };

static const GUID kIID_IXAPOHrtfParameters = { 0x15b3cd66, 0xe9de, 0x4464, { 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55 } };
typedef HRESULT (WINAPI *pfn_CreateHrtfApo)(const void *, IXAPO **);

static void test_h13a8_hrtf(void)
{
    HMODULE mod = LoadLibraryA("hrtfapo.dll");
    NEED(mod != NULL, "LoadLibrary hrtfapo.dll");
    pfn_CreateHrtfApo fn = (pfn_CreateHrtfApo)GetProcAddress(mod, "CreateHrtfApo");
    NEED(fn != NULL, "CreateHrtfApo export");

    IXAPO *xapo = NULL;
    HRESULT hr = fn(NULL, &xapo);
    NEED(hr == S_OK && xapo != NULL, "CreateHrtfApo hr=0x%08lx", (unsigned long)hr);
    IXAPOHrtfParameters_ *hp = NULL;
    hr = IXAPO_QueryInterface(xapo, &kIID_IXAPOHrtfParameters, (void **)&hp);
    NEED(hr == S_OK && hp != NULL, "QI IXAPOHrtfParameters");

    WAVEFORMATEX wfi, wfo;
    make_f32_fmt(&wfi, 1, 48000);
    make_f32_fmt(&wfo, 2, 48000);
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS li = { &wfi, 256 }, lo = { &wfo, 256 };
    NEED(IXAPO_LockForProcess(xapo, 1, &li, 1, &lo) == S_OK, "HrtfApo LockForProcess");

    float mono[256], stereo[512];
    for (int i = 0; i < 256; i++) mono[i] = sinf((float)i * 0.1f) * 0.5f;
    XAPO_PROCESS_BUFFER_PARAMETERS ip = { mono, XAPO_BUFFER_VALID, 256 };
    XAPO_PROCESS_BUFFER_PARAMETERS op = { stereo, XAPO_BUFFER_VALID, 0 };

    /* Center position: symmetric L/R */
    HrtfPos_ center = { 0.0f, 0.0f, -1.0f };
    CHECK(hp->lpVtbl->SetSourcePosition(hp, &center) == S_OK, "Hrtf SetSourcePosition center");
    CHECK(hp->lpVtbl->SetEnvironment(hp, 3 /* Outdoors */) == S_OK, "Hrtf SetEnvironment");
    IXAPO_Process(xapo, 1, &ip, 1, &op, TRUE);
    IXAPO_Process(xapo, 1, &ip, 1, &op, TRUE);
    double eL0 = 0, eR0 = 0;
    for (int i = 0; i < 256; i++) { eL0 += stereo[2 * i] * stereo[2 * i]; eR0 += stereo[2 * i + 1] * stereo[2 * i + 1]; }
    CHECK(eL0 > 0.1 && fabs(eL0 - eR0) < 1e-4, "H13A-8: center symmetric eL=%.4f eR=%.4f", eL0, eR0);

    /* Move source hard right (+x): dirty_ sync must take effect and bias right ear */
    HrtfPos_ right = { 2.0f, 0.0f, 0.0f };
    CHECK(hp->lpVtbl->SetSourcePosition(hp, &right) == S_OK, "Hrtf SetSourcePosition right");
    for (int k = 0; k < 10; k++) IXAPO_Process(xapo, 1, &ip, 1, &op, TRUE);
    double eL1 = 0, eR1 = 0;
    for (int i = 0; i < 256; i++) { eL1 += stereo[2 * i] * stereo[2 * i]; eR1 += stereo[2 * i + 1] * stereo[2 * i + 1]; }
    CHECK(eR1 > eL1 * 1.1 && isfinite(eR1), "H13A-8: right-biased HRTF eL=%.4f eR=%.4f", eL1, eR1);

    hp->lpVtbl->Release(hp);
    IXAPO_Release(xapo);
}

/* ------------------------------------------------------------------ H13A-14: avrt */

typedef HANDLE (WINAPI *pfn_AvSetW)(LPCWSTR, LPDWORD);
typedef HANDLE (WINAPI *pfn_AvSetA)(LPCSTR, LPDWORD);
typedef HANDLE (WINAPI *pfn_AvSetMaxA)(LPCSTR, LPCSTR, LPDWORD);
typedef BOOL (WINAPI *pfn_AvRevert)(HANDLE);
typedef BOOL (WINAPI *pfn_AvCreateTOG)(PHANDLE, PLARGE_INTEGER, GUID *, PLARGE_INTEGER);
typedef BOOL (WINAPI *pfn_AvDeleteTOG)(HANDLE);

static void test_h13a14_avrt(void)
{
    HMODULE mod = LoadLibraryA("avrt.dll");
    NEED(mod != NULL, "LoadLibrary avrt.dll");
    pfn_AvSetW fn_setw = (pfn_AvSetW)GetProcAddress(mod, "AvSetMmThreadCharacteristicsW");
    pfn_AvSetA fn_seta = (pfn_AvSetA)GetProcAddress(mod, "AvSetMmThreadCharacteristicsA");
    pfn_AvSetMaxA fn_maxa = (pfn_AvSetMaxA)GetProcAddress(mod, "AvSetMmMaxThreadCharacteristicsA");
    pfn_AvRevert fn_rev = (pfn_AvRevert)GetProcAddress(mod, "AvRevertMmThreadCharacteristics");
    pfn_AvCreateTOG fn_ctog = (pfn_AvCreateTOG)GetProcAddress(mod, "AvRtCreateThreadOrderingGroup");
    pfn_AvDeleteTOG fn_dtog = (pfn_AvDeleteTOG)GetProcAddress(mod, "AvRtDeleteThreadOrderingGroup");
    NEED(fn_setw && fn_seta && fn_maxa && fn_rev && fn_ctog && fn_dtog, "avrt exports");

    /* g_ro holds DWORD 0 on a PAGE_READONLY page: must raise C0000005 (SNDT-5 parity)
     * AND must NOT increment task_indexes["audio"] or insert a leaked handle! */
    DWORD *ro_idx = (DWORD *)g_ro;
    CHECK(*ro_idx == 0, "ro_idx is 0");
    HANDLE h_fault = NULL;
    int av1 = CAUGHT_AV(h_fault = fn_setw(L"Audio", ro_idx));
    int av2 = CAUGHT_AV(h_fault = fn_seta("Audio", ro_idx));
    int av3 = CAUGHT_AV(h_fault = fn_maxa("Audio", "Games", ro_idx));
    (void)h_fault;
    CHECK(av1 && av2 && av3, "H13A-14: RO *index AV parity av1=%d av2=%d av3=%d", av1, av2, av3);

    /* Now register with a valid writable index=0: must get index 1 (NOT 4 from leaked increments!) */
    DWORD idx = 0;
    HANDLE h = fn_setw(L"Audio", &idx);
    CHECK(h != NULL && idx == 1, "H13A-14: fresh Audio task index after RO faults got idx=%lu (expected 1)", (unsigned long)idx);
    if (h) CHECK(fn_rev(h), "AvRevertMmThreadCharacteristics");

    /* ThreadOrderingGroup v4 GUID generation (uses tt_getrandom_full) */
    HANDLE tog = NULL;
    LARGE_INTEGER period, timeout;
    period.QuadPart = 100000; /* 10 ms */
    timeout.QuadPart = 500000;
    GUID g;
    memset(&g, 0, sizeof(g));
    CHECK(fn_ctog(&tog, &period, &g, &timeout) && tog != NULL, "H13A-14: AvRtCreateThreadOrderingGroup");
    CHECK((g.Data3 & 0xF000) == 0x4000 && (g.Data4[0] & 0xC0) == 0x80,
          "H13A-14: generated GUID is v4 (d3=0x%04x d4[0]=0x%02x)", g.Data3, g.Data4[0]);
    if (tog) CHECK(fn_dtog(tog), "AvRtDeleteThreadOrderingGroup");
}

/* ------------------------------------------------------------------ H13A-11: mmdevapi */

typedef DWORD (WINAPI *pfn_modMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
typedef HRESULT (WINAPI *pfn_ActivateAudioInterfaceAsync)(LPCWSTR, REFIID, PROPVARIANT *, IActivateAudioInterfaceCompletionHandler *, IActivateAudioInterfaceAsyncOperation **);
typedef int64_t (WINAPI *pfn_TitaniaAudioTest)(int);

struct ModOpenDesc_ { HANDLE hMidi; DWORD_PTR dwCallback; DWORD_PTR dwInstance; DWORD_PTR dnDevNode; DWORD cIds; };

typedef struct {
    IActivateAudioInterfaceCompletionHandler iface;
    LONG refs;
    HANDLE done;
} AsyncHandler_;

static HRESULT WINAPI ah_qi(IActivateAudioInterfaceCompletionHandler *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IActivateAudioInterfaceCompletionHandler) ||
        IsEqualIID(riid, &IID_IAgileObject)) {
        IActivateAudioInterfaceCompletionHandler_AddRef(This);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ah_addref(IActivateAudioInterfaceCompletionHandler *This)
{
    return (ULONG)InterlockedIncrement(&((AsyncHandler_ *)This)->refs);
}
static ULONG WINAPI ah_release(IActivateAudioInterfaceCompletionHandler *This)
{
    return (ULONG)InterlockedDecrement(&((AsyncHandler_ *)This)->refs);
}
static HRESULT WINAPI ah_completed(IActivateAudioInterfaceCompletionHandler *This, IActivateAudioInterfaceAsyncOperation *op)
{
    (void)op;
    SetEvent(((AsyncHandler_ *)This)->done);
    return S_OK;
}
static IActivateAudioInterfaceCompletionHandlerVtbl kAsyncHandlerVtbl = {
    ah_qi, ah_addref, ah_release, ah_completed
};

typedef struct {
    const void *lpVtbl;
    LONG refs;
    HANDLE fired;
    LONG calls;
} DevChangedHandler_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Invoke)(void *, void *, void *);
} TypedHandlerVtbl_;

static HRESULT WINAPI dh_qi(void *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAgileObject)) {
        InterlockedIncrement(&((DevChangedHandler_ *)This)->refs);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dh_addref(void *This) { return (ULONG)InterlockedIncrement(&((DevChangedHandler_ *)This)->refs); }
static ULONG WINAPI dh_release(void *This) { return (ULONG)InterlockedDecrement(&((DevChangedHandler_ *)This)->refs); }
static HRESULT WINAPI dh_invoke(void *This, void *sender, void *args)
{
    (void)sender; (void)args;
    DevChangedHandler_ *h = (DevChangedHandler_ *)This;
    InterlockedIncrement(&h->calls);
    SetEvent(h->fired);
    return S_OK;
}
static const TypedHandlerVtbl_ kDevChangedVtbl = { dh_qi, dh_addref, dh_release, dh_invoke };

static void test_h13a11_mmdevapi(void)
{
    HMODULE mod = LoadLibraryA("mmdevapi.dll");
    NEED(mod != NULL, "LoadLibrary mmdevapi.dll");
    pfn_modMessage fn_mod = (pfn_modMessage)GetProcAddress(mod, "modMessage");
    pfn_ActivateAudioInterfaceAsync fn_act = (pfn_ActivateAudioInterfaceAsync)GetProcAddress(mod, "ActivateAudioInterfaceAsync");
    pfn_TitaniaAudioTest fn_test = (pfn_TitaniaAudioTest)GetProcAddress(mod, "TitaniaAudioTest");
    NEED(fn_mod && fn_act, "mmdevapi exports");

    /* Part 1: MODM_OPEN unprobed user / desc pointers */
    struct ModOpenDesc_ desc = { 0 };
    DWORD_PTR user_out = 0;
    DWORD mr = 0;
    int av = CAUGHT_AV(mr = fn_mod(0, 3 /* MODM_OPEN */, (DWORD_PTR)g_bad, (DWORD_PTR)&desc, 0));
    CHECK(!av && mr == MMSYSERR_INVALPARAM, "H13A-11: modMessage(MODM_OPEN, bad user) av=%d r=%lu", av, (unsigned long)mr);
    av = CAUGHT_AV(mr = fn_mod(0, 3 /* MODM_OPEN */, (DWORD_PTR)&user_out, (DWORD_PTR)g_bad, 0));
    CHECK(!av && mr == MMSYSERR_INVALPARAM, "H13A-11: modMessage(MODM_OPEN, bad desc) av=%d r=%lu", av, (unsigned long)mr);

    /* Part 2: ActivateAudioInterfaceAsync bounded path copy & validation */
    AsyncHandler_ ah = { { &kAsyncHandlerVtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
    IActivateAudioInterfaceAsyncOperation *op = NULL;
    HRESULT hr = fn_act((const WCHAR *)g_bad, &IID_IAudioClient, NULL, &ah.iface, &op);
    CHECK(hr == E_POINTER && op == NULL, "H13A-11: ActivateAudioInterfaceAsync(bad path) hr=0x%08lx", (unsigned long)hr);

    /* Unterminated 4096-WCHAR buffer ending right before a PAGE_NOACCESS guard page */
    BYTE *two_pages = (BYTE *)VirtualAlloc(NULL, 12288, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    NEED(two_pages != NULL, "VirtualAlloc guard pages");
    DWORD oldp = 0;
    VirtualProtect(two_pages + 8192, 4096, PAGE_NOACCESS, &oldp);
    WCHAR *long_path = (WCHAR *)two_pages;
    for (int i = 0; i < 4096; i++) long_path[i] = L'A';
    hr = fn_act(long_path, &IID_IAudioClient, NULL, &ah.iface, &op);
    CHECK(hr == E_INVALIDARG && op == NULL, "H13A-11: ActivateAudioInterfaceAsync(4096 non-NUL) hr=0x%08lx", (unsigned long)hr);
    /* Short valid path right before the guard page (NUL at index 4095) */
    const WCHAR *dev_render = L"{e6327cad-dcec-4949-ae8a-991e976a79d2}";
    size_t dlen = wcslen(dev_render);
    WCHAR *edge_path = (WCHAR *)(two_pages + 8192) - (dlen + 1);
    memcpy(edge_path, dev_render, (dlen + 1) * sizeof(WCHAR));
    ResetEvent(ah.done);
    hr = fn_act(edge_path, &IID_IAudioClient, NULL, &ah.iface, &op);
    CHECK(hr == S_OK && op != NULL, "H13A-11: ActivateAudioInterfaceAsync(valid edge path) hr=0x%08lx", (unsigned long)hr);
    if (op) {
        CHECK(WaitForSingleObject(ah.done, 3000) == WAIT_OBJECT_0, "ActivateAudioInterfaceAsync completed");
        HRESULT ahr = E_FAIL;
        IUnknown *ac = NULL;
        CHECK(IActivateAudioInterfaceAsyncOperation_GetActivateResult(op, &ahr, &ac) == S_OK && ahr == S_OK && ac != NULL,
              "GetActivateResult ahr=0x%08lx", (unsigned long)ahr);
        if (ac) IUnknown_Release(ac);
        IActivateAudioInterfaceAsyncOperation_Release(op);
    }
    VirtualFree(two_pages, 0, MEM_RELEASE);
    CloseHandle(ah.done);

    /* Part 3: MediaDevice OnDefaultDeviceChanged delivery & clean handler release */
    if (fn_test) {
        HSTRING cls = NULL;
        const WCHAR *cname = L"Windows.Media.Devices.MediaDevice";
        if (WindowsCreateString(cname, (UINT32)wcslen(cname), &cls) == S_OK) {
            static const GUID kIID_IMediaDeviceStatics = { 0xAA2D9A40, 0x909F, 0x4BBA, { 0xBF, 0x8B, 0x0C, 0x0D, 0x29, 0x6F, 0x14, 0xF0 } };
            typedef struct {
                HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
                HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING *);
                HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                HRESULT (WINAPI *GetAudioCaptureSelector)(void *, HSTRING *);
                HRESULT (WINAPI *GetAudioRenderSelector)(void *, HSTRING *);
                HRESULT (WINAPI *GetVideoCaptureSelector)(void *, HSTRING *);
                HRESULT (WINAPI *GetDefaultAudioCaptureId)(void *, int, HSTRING *);
                HRESULT (WINAPI *GetDefaultAudioRenderId)(void *, int, HSTRING *);
                HRESULT (WINAPI *add_Cap)(void *, void *, EventRegistrationToken *);
                HRESULT (WINAPI *rem_Cap)(void *, EventRegistrationToken);
                HRESULT (WINAPI *add_Ren)(void *, void *, EventRegistrationToken *);
                HRESULT (WINAPI *rem_Ren)(void *, EventRegistrationToken);
            } MediaDevStaticsVtbl_;
            struct { const MediaDevStaticsVtbl_ *lpVtbl; } *mds = NULL;
            if (RoGetActivationFactory(cls, &kIID_IMediaDeviceStatics, (void **)&mds) == S_OK && mds) {
                DevChangedHandler_ dh = { &kDevChangedVtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
                EventRegistrationToken tok = { 0 };
                CHECK(mds->lpVtbl->add_Ren(mds, &dh, &tok) == S_OK && tok.value != 0, "add_DefaultAudioRenderDeviceChanged");
                fn_test(5);
                CHECK(WaitForSingleObject(dh.fired, 2000) == WAIT_OBJECT_0 && dh.calls >= 1, "OnDefaultDeviceChanged fired");
                CHECK(mds->lpVtbl->rem_Ren(mds, tok) == S_OK, "remove_DefaultAudioRenderDeviceChanged");
                /* Poll briefly for notify_main to finish unpinning */
                for (int w = 0; w < 50 && InterlockedCompareExchange(&dh.refs, 0, 0) > 1; w++) Sleep(5);
                CHECK(InterlockedCompareExchange(&dh.refs, 0, 0) == 1, "H13A-11: EvBox unpinned refs=%ld", (long)dh.refs);
                CloseHandle(dh.fired);
                mds->lpVtbl->Release(mds);
            }
            WindowsDeleteString(cls);
        }
    }
}

/* ------------------------------------------------------------------ H13A-10: DirectSound3D + SpatialAudioStream */

static void test_h13a10_ds3d_spatial(void)
{
    /* DirectSound3D: immediate & deferred setters + CommitDeferredSettings */
    IDirectSound8 *ds = NULL;
    HRESULT hr = DirectSoundCreate8(NULL, &ds, NULL);
    NEED(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    CHECK(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK, "SetCooperativeLevel");

    DSBUFFERDESC pdesc = { sizeof(pdesc), DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D, 0, 0, NULL, {0} };
    IDirectSoundBuffer *prim = NULL;
    NEED(IDirectSound8_CreateSoundBuffer(ds, &pdesc, &prim, NULL) == DS_OK && prim, "Create primary 3D");
    IDirectSound3DListener *lis = NULL;
    NEED(IDirectSoundBuffer_QueryInterface(prim, &IID_IDirectSound3DListener, (void **)&lis) == DS_OK && lis, "QI Listener3D");

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 48000, 96000, 2, 16, 0 };
    DSBUFFERDESC sdesc = { sizeof(sdesc), DSBCAPS_CTRL3D | DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLFREQUENCY | DSBCAPS_GLOBALFOCUS, 4800, 0, &wf, {0} };
    IDirectSoundBuffer *sec = NULL;
    NEED(IDirectSound8_CreateSoundBuffer(ds, &sdesc, &sec, NULL) == DS_OK && sec, "Create secondary 3D");
    IDirectSound3DBuffer *b3d = NULL;
    NEED(IDirectSoundBuffer_QueryInterface(sec, &IID_IDirectSound3DBuffer, (void **)&b3d) == DS_OK && b3d, "QI Buffer3D");

    CHECK(IDirectSound3DBuffer_SetPosition(b3d, 3.0f, 1.0f, -2.0f, DS3D_IMMEDIATE) == DS_OK, "Buffer3D SetPosition IMM");
    CHECK(IDirectSound3DBuffer_SetVelocity(b3d, 1.0f, 0.0f, 0.0f, DS3D_IMMEDIATE) == DS_OK, "Buffer3D SetVelocity IMM");
    CHECK(IDirectSound3DBuffer_SetConeAngles(b3d, 45, 120, DS3D_DEFERRED) == DS_OK, "Buffer3D SetConeAngles DEF");
    CHECK(IDirectSound3DListener_SetPosition(lis, 0.5f, 0.0f, 0.0f, DS3D_IMMEDIATE) == DS_OK, "Listener3D SetPosition IMM");
    CHECK(IDirectSound3DListener_SetOrientation(lis, 0.0f, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f, DS3D_DEFERRED) == DS_OK, "Listener3D SetOrientation DEF");
    CHECK(IDirectSound3DListener_CommitDeferredSettings(lis) == DS_OK, "CommitDeferredSettings");

    D3DVECTOR pos = { 0 };
    CHECK(IDirectSound3DBuffer_GetPosition(b3d, &pos) == DS_OK && pos.x == 3.0f && pos.z == -2.0f, "Buffer3D GetPosition");
    CHECK(IDirectSoundBuffer_Play(sec, 0, 0, DSBPLAY_LOOPING) == DS_OK, "Play 3D");
    CHECK(IDirectSound3DBuffer_SetPosition(b3d, -4.0f, 0.0f, 1.0f, DS3D_IMMEDIATE) == DS_OK, "Buffer3D move playing");
    CHECK(IDirectSoundBuffer_Stop(sec) == DS_OK, "Stop 3D");

    IDirectSound3DBuffer_Release(b3d);
    IDirectSoundBuffer_Release(sec);
    IDirectSound3DListener_Release(lis);
    IDirectSoundBuffer_Release(prim);
    IDirectSound8_Release(ds);

    /* SpatialAudioStream: BeginUpdatingAudioObjects / EndUpdatingAudioObjects steady-state */
    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    NEED(hr == S_OK && en, "CoCreateInstance MMDeviceEnumerator");
    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    NEED(hr == S_OK && dev, "GetDefaultAudioEndpoint");
    ISpatialAudioClient *sac = NULL;
    hr = IMMDevice_Activate(dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac);
    NEED(hr == S_OK && sac, "Activate ISpatialAudioClient hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX swf;
    make_f32_fmt(&swf, 1, 48000);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    SpatialAudioObjectRenderStreamActivationParams sap;
    memset(&sap, 0, sizeof(sap));
    sap.ObjectFormat = &swf;
    sap.StaticObjectTypeMask = AudioObjectType_FrontLeft | AudioObjectType_FrontRight;
    sap.MinDynamicObjectCount = 0;
    sap.MaxDynamicObjectCount = 4;
    sap.Category = AudioCategory_GameEffects;
    sap.EventHandle = ev;
    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_BLOB;
    pv.blob.cbSize = sizeof(sap);
    pv.blob.pBlobData = (BYTE *)&sap;
    ISpatialAudioObjectRenderStream *stream = NULL;
    hr = ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&stream);
    NEED(hr == S_OK && stream, "ActivateSpatialAudioStream hr=0x%08lx", (unsigned long)hr);
    CHECK(ISpatialAudioObjectRenderStream_Start(stream) == S_OK, "Spatial Start");

    for (int q = 0; q < 6; q++) {
        UINT32 avail = 0, frames = 0;
        hr = ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(stream, &avail, &frames);
        CHECK(hr == S_OK && frames > 0, "Spatial BeginUpdating q=%d hr=0x%08lx", q, (unsigned long)hr);
        ISpatialAudioObject *obj = NULL;
        if (hr == S_OK && ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(stream, AudioObjectType_Dynamic, &obj) == S_OK && obj) {
            BYTE *buf = NULL;
            UINT32 bytes = 0;
            CHECK(ISpatialAudioObject_GetBuffer(obj, &buf, &bytes) == S_OK && buf && bytes == frames * 4, "Spatial GetBuffer");
            if (buf) {
                float *fs = (float *)buf;
                for (UINT32 i = 0; i < frames; i++) fs[i] = 0.25f;
            }
            CHECK(ISpatialAudioObject_SetPosition(obj, 1.0f, 0.2f, -1.0f) == S_OK, "Spatial SetPosition");
            CHECK(ISpatialAudioObject_SetVolume(obj, 0.8f) == S_OK, "Spatial SetVolume");
            CHECK(ISpatialAudioObject_SetEndOfStream(obj, frames) == S_OK, "Spatial SetEndOfStream");
            ISpatialAudioObject_Release(obj);
        }
        hr = ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(stream);
        CHECK(hr == S_OK, "H13A-10: Spatial EndUpdatingAudioObjects q=%d hr=0x%08lx", q, (unsigned long)hr);
    }
    CHECK(ISpatialAudioObjectRenderStream_Stop(stream) == S_OK, "Spatial Stop");
    CHECK(ISpatialAudioObjectRenderStream_Reset(stream) == S_OK, "Spatial Reset");

    ISpatialAudioObjectRenderStream_Release(stream);
    CloseHandle(ev);
    ISpatialAudioClient_Release(sac);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* ------------------------------------------------------------------ H13A-5: DirectSoundCapture Stop vs run() */

static void test_h13a5_dsound_capture(void)
{
    IDirectSoundCapture8 *dsc = NULL;
    HRESULT hr = DirectSoundCaptureCreate8(NULL, &dsc, NULL);
    NEED(hr == DS_OK && dsc != NULL, "DirectSoundCaptureCreate8 hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    DSCBUFFERDESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.dwSize = sizeof(desc);
    desc.dwBufferBytes = 4800; /* 25 ms */
    desc.lpwfxFormat = &wf;

    IDirectSoundCaptureBuffer *cb = NULL;
    hr = IDirectSoundCapture_CreateCaptureBuffer(dsc, &desc, &cb, NULL);
    NEED(hr == DS_OK && cb != NULL, "CreateCaptureBuffer hr=0x%08lx", (unsigned long)hr);

    for (int i = 0; i < 20; i++) {
        DWORD flags = (i % 5 == 0) ? 0 : DSCBSTART_LOOPING;
        CHECK(IDirectSoundCaptureBuffer_Start(cb, flags) == DS_OK, "H13A-5: Capture Start[%d]", i);
        Sleep(2);
        CHECK(IDirectSoundCaptureBuffer_Stop(cb) == DS_OK, "H13A-5: Capture Stop[%d]", i);
        DWORD st = 0xFF;
        CHECK(IDirectSoundCaptureBuffer_GetStatus(cb, &st) == DS_OK && st == 0,
              "H13A-5: Capture GetStatus after Stop[%d] st=0x%lx", i, (unsigned long)st);
    }

    IDirectSoundCaptureBuffer_Release(cb);
    IDirectSoundCapture_Release(dsc);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    g_bad = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_bad || !g_ro) { printf("FAIL: VirtualAlloc\n"); return 1; }
    *(DWORD *)g_ro = 0;
    DWORD oldp = 0;
    VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    HMODULE xa2 = LoadLibraryA("xaudio2_9.dll");
    if (xa2) {
        test_h13a2_volumemeter(xa2);
        test_h13a12_createfx_probes(xa2);
        test_h13a15_fx_dsp(xa2);
    } else {
        CHECK(0, "LoadLibrary xaudio2_9.dll");
    }

    test_h13a8_hrtf();
    test_h13a14_avrt();
    test_h13a11_mmdevapi();
    test_h13a10_ds3d_spatial();
    test_h13a5_dsound_capture();

    CoUninitialize();
    RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_bad, 0, MEM_RELEASE);
    VirtualFree(g_ro, 0, MEM_RELEASE);

    if (fails) {
        printf("TEST_H13_W2A_AUDIO_1440 FAILED (%d/%d)\n", fails, checks);
        return 1;
    }
    printf("TEST_H13_W2A_AUDIO_1440 OK (%d checks)\n", checks);
    return 0;
}
