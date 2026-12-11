/* Builtin XAudio2 2.9 and X3DAudio (src/xaudio2.cpp), on the null endpoint (real time). XAudio2 2.0-2.7,
 * X3DAudio 1.x and XAPOFX 1.x are the DirectX runtime's, not Titania's: tests/redist_dx_native.sh.
 * An application XAPO on the mastering voice records the engine's output, so mixing, rate
 * conversion, volume, matrices, filters and effects are checked sample by sample. */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <xaudio2.h>
#include <xapo.h>
#include <x3daudio.h>
#include <xapofx.h>
#include <mmdeviceapi.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef HRESULT (WINAPI *create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef HRESULT (WINAPI *fx_t)(IUnknown **);
typedef HRESULT (__cdecl *x3dinit_t)(UINT32, float, X3DAUDIO_HANDLE);
typedef void (__cdecl *x3dcalc_t)(const X3DAUDIO_HANDLE, const X3DAUDIO_LISTENER *, const X3DAUDIO_EMITTER *, UINT32, X3DAUDIO_DSP_SETTINGS *);
typedef struct { float *pPeakLevels, *pRMSLevels; UINT32 ChannelCount; } VOLUMEMETER_LEVELS;

/* ------------------------------------------------------------------ a recording XAPO */
static float tap_buf[48000 * 4 * 2];
static volatile LONG tap_frames;
static volatile LONG tap_on;
static UINT32 tap_ch, tap_rate;
static int tap_ixapo27;   /* answer IID_IXAPO27 instead of IID_IXAPO */
static HRESULT WINAPI tap_qi(IXAPO *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, tap_ixapo27 ? &IID_IXAPO27 : &IID_IXAPO)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tap_ref(IXAPO *This) { (void)This; return 1; }
static HRESULT WINAPI tap_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)This;
    *p = CoTaskMemAlloc(sizeof **p); memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI tap_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c) { (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI tap_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI tap_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI tap_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in, UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{ (void)This; (void)no; (void)out; if (ni != 1) return E_INVALIDARG; tap_ch = in->pFormat->nChannels; tap_rate = in->pFormat->nSamplesPerSec; return S_OK; }
static void WINAPI tap_unlock(IXAPO *This) { (void)This; }
static void WINAPI tap_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    (void)This; (void)ni; (void)no; (void)en;
    if (!tap_on) return;
    UINT32 n = in->ValidFrameCount;
    if ((tap_frames + n) * tap_ch <= sizeof tap_buf / sizeof *tap_buf) {
        memcpy(tap_buf + tap_frames * tap_ch, in->pBuffer, n * tap_ch * sizeof(float));
        tap_frames += n;
    }
    out->ValidFrameCount = n;
}
static UINT32 WINAPI tap_calc(IXAPO *This, UINT32 n) { (void)This; return n; }
static IXAPOVtbl tap_vtbl = { tap_qi, tap_ref, tap_ref, tap_props, tap_fmt, tap_fmt, tap_init, tap_reset, tap_lock, tap_unlock, tap_process, tap_calc, tap_calc };
static IXAPO tap = { &tap_vtbl };
static void tap_start(void) { tap_frames = 0; tap_on = 1; }
static void tap_stop(void) { tap_on = 0; }

/* Test XAPO for multi-FX mastering buffer routing and lock_fx lock/unlock balance checks */
typedef struct {
    IXAPO iface;
    int inplace;
    UINT32 reject_rate;
    float scale;
    LONG locks;
    LONG bad_unlocks;
} ScaleXapo;
static HRESULT WINAPI sx_qi(IXAPO *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI sx_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    ScaleXapo *s = (ScaleXapo *)This;
    *p = CoTaskMemAlloc(sizeof **p); memset(*p, 0, sizeof **p);
    (*p)->Flags = s->inplace ? (XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH) : XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI sx_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in, UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{
    ScaleXapo *s = (ScaleXapo *)This;
    (void)no; (void)out;
    if (ni != 1) return E_INVALIDARG;
    if (s->reject_rate && in->pFormat->nSamplesPerSec == s->reject_rate) return E_FAIL;
    InterlockedIncrement(&s->locks);
    return S_OK;
}
static void WINAPI sx_unlock(IXAPO *This)
{
    ScaleXapo *s = (ScaleXapo *)This;
    if (InterlockedDecrement(&s->locks) < 0) InterlockedIncrement(&s->bad_unlocks);
}
static void WINAPI sx_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    ScaleXapo *s = (ScaleXapo *)This;
    (void)ni; (void)no;
    const float *src = (const float *)in->pBuffer;
    float *dst = (float *)out->pBuffer;
    UINT32 n = in->ValidFrameCount;
    float g = en ? s->scale : 1.0f;
    for (UINT32 i = 0; i < n; i++) dst[i] = src[i] * g;
    out->ValidFrameCount = n;
    out->BufferFlags = in->BufferFlags;
}
static IXAPOVtbl sx_vtbl = { sx_qi, tap_ref, tap_ref, sx_props, tap_fmt, tap_fmt, tap_init, tap_reset, sx_lock, sx_unlock, sx_process, tap_calc, tap_calc };

DEFINE_GUID(IID_IAudioMeterInformation_, 0xc02216f6, 0x8c67, 0x4b5b, 0x9d, 0x00, 0xd0, 0x08, 0xe7, 0x3e, 0x00, 0x64);
typedef struct IAudioMeterInformation_ IAudioMeterInformation_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAudioMeterInformation_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IAudioMeterInformation_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IAudioMeterInformation_ *);
    HRESULT (STDMETHODCALLTYPE *GetPeakValue)(IAudioMeterInformation_ *, float *);
} IAudioMeterInformationVtbl_;
struct IAudioMeterInformation_ { const IAudioMeterInformationVtbl_ *lpVtbl; };

/* ------------------------------------------------------------------ a voice callback */
static volatile LONG n_start, n_end, n_loop, n_stream, n_pass_start, n_pass_end;
static void *last_end_ctx;
static UINT32 last_required;
static IXAudio2SourceVoice *refill_voice;
static XAUDIO2_BUFFER refill_buf;
static volatile LONG refills;
static void WINAPI cb_pass_start(IXAudio2VoiceCallback *This, UINT32 req) { (void)This; last_required = req; InterlockedIncrement(&n_pass_start); }
static void WINAPI cb_pass_end(IXAudio2VoiceCallback *This) { (void)This; InterlockedIncrement(&n_pass_end); }
static void WINAPI cb_stream_end(IXAudio2VoiceCallback *This) { (void)This; InterlockedIncrement(&n_stream); }
static void WINAPI cb_buf_start(IXAudio2VoiceCallback *This, void *c) { (void)This; (void)c; InterlockedIncrement(&n_start); }
static void WINAPI cb_buf_end(IXAudio2VoiceCallback *This, void *c)
{
    (void)This; last_end_ctx = c; InterlockedIncrement(&n_end);
    /* games refill from here: calling back into XAudio2 on the audio thread must work */
    if (refill_voice && refills < 3) { IXAudio2SourceVoice_SubmitSourceBuffer(refill_voice, &refill_buf, NULL); InterlockedIncrement(&refills); }
}
static void WINAPI cb_loop_end(IXAudio2VoiceCallback *This, void *c) { (void)This; (void)c; InterlockedIncrement(&n_loop); }
static void WINAPI cb_error(IXAudio2VoiceCallback *This, void *c, HRESULT e) { (void)This; (void)c; (void)e; }
static IXAudio2VoiceCallbackVtbl cb_vtbl = { cb_pass_start, cb_pass_end, cb_stream_end, cb_buf_start, cb_buf_end, cb_loop_end, cb_error };
static IXAudio2VoiceCallback vcb = { &cb_vtbl };
static void cb_reset(void) { n_start = n_end = n_loop = n_stream = n_pass_start = n_pass_end = 0; last_end_ctx = NULL; refill_voice = NULL; refills = 0; }

/* which voice's OnVoiceProcessingPassStart came in which order (0: order_cb[0], 1: order_cb[1]) */
static volatile LONG order_n;
static int order_log[16];
static IXAudio2VoiceCallback order_cb[2];
static void WINAPI ocb_pass_start(IXAudio2VoiceCallback *This, UINT32 req) { (void)req; if (order_n < 16) order_log[order_n++] = (int)(This - order_cb); }
static void WINAPI ocb_nop(IXAudio2VoiceCallback *This) { (void)This; }
static void WINAPI ocb_ctx(IXAudio2VoiceCallback *This, void *c) { (void)This; (void)c; }
static void WINAPI ocb_err(IXAudio2VoiceCallback *This, void *c, HRESULT e) { (void)This; (void)c; (void)e; }
static IXAudio2VoiceCallbackVtbl ocb_vtbl = { ocb_pass_start, ocb_nop, ocb_nop, ocb_ctx, ocb_ctx, ocb_ctx, ocb_err };
static IXAudio2VoiceCallback order_cb[2] = { { &ocb_vtbl }, { &ocb_vtbl } };

static volatile LONG e_start, e_end;
static void WINAPI ecb_start(IXAudio2EngineCallback *This) { (void)This; InterlockedIncrement(&e_start); }
static void WINAPI ecb_end(IXAudio2EngineCallback *This) { (void)This; InterlockedIncrement(&e_end); }
static void WINAPI ecb_err(IXAudio2EngineCallback *This, HRESULT e) { (void)This; (void)e; }
static IXAudio2EngineCallbackVtbl ecb_vtbl = { ecb_start, ecb_end, ecb_err };
static IXAudio2EngineCallback ecb = { &ecb_vtbl };

static int wait_for(volatile LONG *v, LONG n, DWORD ms) { DWORD t0 = GetTickCount(); while (*v < n && GetTickCount() - t0 < ms) Sleep(2); return *v >= n; }
static void wait_queue_empty(IXAudio2SourceVoice *s, DWORD ms)
{
    DWORD t0 = GetTickCount(); XAUDIO2_VOICE_STATE st;
    do { IXAudio2SourceVoice_GetState(s, &st, 0); if (!st.BuffersQueued) return; Sleep(5); } while (GetTickCount() - t0 < ms);
}
static double goertzel(const float *x, int n, int stride, double f, double rate)
{
    double k = 2 * cos(2 * M_PI * f / rate), s1 = 0, s2 = 0;
    for (int i = 0; i < n; i++) { double s0 = x[i * stride] + k * s1 - s2; s2 = s1; s1 = s0; }
    return sqrt(fabs(s1 * s1 + s2 * s2 - k * s1 * s2)) * 2 / n;   /* amplitude */
}
static int first_nonzero(const float *x, int n, int stride) { for (int i = 0; i < n; i++) if (x[i * stride] != 0.0f) return i; return -1; }

static float src_f[48000 * 2];
static short src_s[48000 * 2];

static void test_xaudio29(HMODULE xa_dll)
{
    create_t create = (create_t)GetProcAddress(xa_dll, "XAudio2Create");
    fx_t meter = (fx_t)GetProcAddress(xa_dll, "CreateAudioVolumeMeter"), reverb = (fx_t)GetProcAddress(xa_dll, "CreateAudioReverb");
    CHECK(create && meter && reverb);
    if (!create) return;
    IXAudio2 *xa = NULL;
    CHECK(create(NULL, 0, XAUDIO2_DEFAULT_PROCESSOR) == XAUDIO2_E_INVALID_CALL);
    CHECK(create(&xa, 0x80, XAUDIO2_DEFAULT_PROCESSOR) == XAUDIO2_E_INVALID_CALL && !xa);
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;
    IXAudio2Extension *ext = NULL; UINT32 num = 0, den = 0;
    CHECK(IXAudio2_QueryInterface(xa, &IID_IXAudio2Extension, (void **)&ext) == S_OK);
    if (ext) { IXAudio2Extension_GetProcessingQuantum(ext, &num, &den); IXAudio2Extension_Release(ext); }
    CHECK(num == 1 && den == 100);
    CHECK(IXAudio2_RegisterForCallbacks(xa, NULL) == XAUDIO2_E_INVALID_CALL);
    CHECK(IXAudio2_RegisterForCallbacks(xa, &ecb) == S_OK);

    /* ---- mastering voice */
    WAVEFORMATEX f32 = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
    IXAudio2SourceVoice *src = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &f32, 0, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL);   /* no mastering voice yet */
    IXAudio2MasteringVoice *master = NULL, *m2 = NULL;
    XAUDIO2_EFFECT_DESCRIPTOR tapd = { (IUnknown *)&tap, TRUE, 1 };
    XAUDIO2_EFFECT_CHAIN tapc = { 1, &tapd };
    CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 1, 48000, 0, L"{no-such-device}", NULL, AudioCategory_GameEffects) != S_OK && !master);
    CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 1, 48000, 0, NULL, &tapc, AudioCategory_GameEffects) == S_OK && master);
    CHECK(IXAudio2_CreateMasteringVoice(xa, &m2, 1, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == XAUDIO2_E_INVALID_CALL);   /* one per engine */
    if (!master) return;
    CHECK(tap_ch == 1 && tap_rate == 48000);
    XAUDIO2_VOICE_DETAILS det;
    IXAudio2MasteringVoice_GetVoiceDetails(master, &det);
    CHECK(det.InputChannels == 1 && det.InputSampleRate == 48000);
    DWORD mask = 0;
    CHECK(IXAudio2MasteringVoice_GetChannelMask(master, &mask) == S_OK && mask == SPEAKER_FRONT_CENTER);
    CHECK(wait_for(&e_end, 3, 1000) && e_start >= e_end);   /* the engine runs passes once a mastering voice exists */

    /* ---- source voice: exact passthrough at the same rate */
    for (int i = 0; i < 48000; i++) src_f[i] = (float)(0.5 * sin(2 * M_PI * 440 * i / 48000.0));
    WAVEFORMATEX bad = f32; bad.nBlockAlign = 3;
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &bad, 0, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL);
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &f32, 0x1000, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL);   /* bad flags */
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &f32, 0, 2000.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL);     /* ratio > 1024 */
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &f32, 0, 2.0f, &vcb, NULL, NULL) == S_OK && src);
    XAUDIO2_BUFFER b = { XAUDIO2_END_OF_STREAM, 4800 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, (void *)0x1234 };
    XAUDIO2_BUFFER badb = b; badb.AudioBytes = 6;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &badb, NULL) == XAUDIO2_E_INVALID_CALL);   /* not whole frames */
    badb = b; badb.PlayBegin = 5000;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &badb, NULL) == XAUDIO2_E_INVALID_CALL);   /* play region outside the buffer */
    badb = b; badb.LoopBegin = 10;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &badb, NULL) == XAUDIO2_E_INVALID_CALL);   /* a loop region without LoopCount */
    cb_reset();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL) == S_OK);
    XAUDIO2_VOICE_STATE st;
    IXAudio2SourceVoice_GetState(src, &st, 0);
    CHECK(st.BuffersQueued == 1 && st.pCurrentBufferContext == (void *)0x1234 && st.SamplesPlayed == 0);
    Sleep(50);
    CHECK(n_start == 0);   /* not started */
    tap_start();
    CHECK(IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    CHECK(wait_for(&n_stream, 1, 2000));
    Sleep(40);
    tap_stop();
    CHECK(n_start == 1 && n_end == 1 && last_end_ctx == (void *)0x1234 && n_pass_start >= 10 && n_pass_end >= 10);
    IXAudio2SourceVoice_GetState(src, &st, 0);
    CHECK(st.BuffersQueued == 0 && !st.pCurrentBufferContext);
    int at = first_nonzero(tap_buf, tap_frames, 1), same = at >= 0;
    for (int i = 0; same && i < 4800 - 1 && at + i < tap_frames; i++) same = tap_buf[at + i] == src_f[i + (src_f[0] == 0.0f)];
    CHECK(same);   /* bit-exact: no conversion, volume 1, identity matrix */
    printf("passthrough: %ld frames recorded, tone at %d\n", tap_frames, at);

    /* ---- volume, frequency ratio, operation sets */
    float v = 0;
    CHECK(IXAudio2SourceVoice_SetVolume(src, 1e30f, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL);
    CHECK(IXAudio2SourceVoice_SetVolume(src, 0.25f, 7) == S_OK);
    IXAudio2SourceVoice_GetVolume(src, &v);
    CHECK(v == 1.0f);   /* deferred until CommitChanges(7) */
    CHECK(IXAudio2_CommitChanges(xa, 7) == S_OK);
    IXAudio2SourceVoice_GetVolume(src, &v);
    CHECK(v == 0.25f);
    float r = 0;
    CHECK(IXAudio2SourceVoice_SetFrequencyRatio(src, 3.0f, XAUDIO2_COMMIT_NOW) == S_OK);
    IXAudio2SourceVoice_GetFrequencyRatio(src, &r);
    CHECK(r == 2.0f);   /* clamped to the voice's maximum */
    CHECK(IXAudio2SourceVoice_SetFrequencyRatio(src, 1.0f, XAUDIO2_COMMIT_NOW) == S_OK);
    b.Flags = XAUDIO2_END_OF_STREAM; b.AudioBytes = 9600 * 4;
    cb_reset();
    IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL);
    tap_start();
    CHECK(wait_for(&n_stream, 1, 2000));
    tap_stop();
    at = first_nonzero(tap_buf, tap_frames, 1);
    CHECK(at >= 0 && fabs(goertzel(tap_buf + at + 480, 4800, 1, 440, 48000) - 0.125) < 0.005);   /* 0.5 * 0.25 */
    IXAudio2SourceVoice_SetVolume(src, 1.0f, XAUDIO2_COMMIT_NOW);

    /* ---- looping: the play/loop region rules of the Wine tests, at 4800 frames */
    XAUDIO2_BUFFER lb = { 0, 4800 * 4, (const BYTE *)src_f, 2400, 0, 0, 0, 1, NULL };   /* the second half, then the whole buffer once */
    cb_reset();
    IXAudio2SourceVoice_GetState(src, &st, 0);
    UINT64 base = st.SamplesPlayed;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &lb, NULL) == S_OK);
    wait_queue_empty(src, 2000);
    IXAudio2SourceVoice_GetState(src, &st, 0);
    CHECK(n_loop == 1 && st.SamplesPlayed - base >= 2400 + 4800 - 4 && st.SamplesPlayed - base <= 2400 + 4800);
    lb.PlayBegin = 2400; lb.PlayLength = 480; lb.LoopBegin = 0; lb.LoopLength = 0; lb.LoopCount = 1;   /* LoopEnd = PlayEnd */
    base = st.SamplesPlayed; cb_reset();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &lb, NULL) == S_OK);
    wait_queue_empty(src, 2000);
    IXAudio2SourceVoice_GetState(src, &st, 0);
    CHECK(n_loop == 1 && st.SamplesPlayed - base >= 480 + 2880 - 4 && st.SamplesPlayed - base <= 480 + 2880);
    lb.PlayBegin = 2400; lb.PlayLength = 480; lb.LoopBegin = 0; lb.LoopLength = 4000; lb.LoopCount = 1;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &lb, NULL) == XAUDIO2_E_INVALID_CALL);   /* LoopEnd beyond PlayEnd */
    lb.PlayBegin = 2400; lb.PlayLength = 0; lb.LoopBegin = 0; lb.LoopLength = 2400;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &lb, NULL) == XAUDIO2_E_INVALID_CALL);   /* LoopEnd not after PlayBegin */
    lb.LoopCount = 255; lb.PlayBegin = 0; lb.LoopBegin = 0; lb.LoopLength = 0;   /* infinite until ExitLoop */
    cb_reset();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &lb, NULL) == S_OK);
    CHECK(wait_for(&n_loop, 3, 2000));
    CHECK(n_pass_start > 0 && last_required == 0);   /* an infinite loop never needs more data */
    CHECK(IXAudio2SourceVoice_ExitLoop(src, XAUDIO2_COMMIT_NOW) == S_OK);
    wait_queue_empty(src, 2000);
    IXAudio2SourceVoice_GetState(src, &st, 0);
    CHECK(st.BuffersQueued == 0 && n_end == 1);

    /* ---- refilling from OnBufferEnd on the audio thread; bytes required when starving */
    cb_reset();
    refill_buf = (XAUDIO2_BUFFER){ 0, 480 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, (void *)7 };
    refill_voice = src;
    IXAudio2SourceVoice_SubmitSourceBuffer(src, &refill_buf, NULL);
    CHECK(wait_for(&n_end, 4, 2000) && refills == 3);
    Sleep(50);
    CHECK(last_required > 0 && last_required % 4 == 0);   /* nothing queued: the engine asks for data */

    /* ---- Stop, Flush, Discontinuity, GetState flags */
    refill_voice = NULL;
    CHECK(IXAudio2SourceVoice_Stop(src, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    CHECK(IXAudio2SourceVoice_Start(src, 0x8000, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL);
    b.Flags = 0; b.AudioBytes = 4800 * 4;
    cb_reset();
    for (int i = 0; i < 3; i++) { b.pContext = (void *)(INT_PTR)(10 + i); IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL); }
    st.SamplesPlayed = 12345;
    IXAudio2SourceVoice_GetState(src, &st, XAUDIO2_VOICE_NOSAMPLESPLAYED);
    CHECK(st.BuffersQueued == 3 && st.SamplesPlayed == 12345);   /* not filled in with the flag */
    CHECK(IXAudio2SourceVoice_FlushSourceBuffers(src) == S_OK);
    IXAudio2SourceVoice_GetState(src, &st, 0);
    CHECK(st.BuffersQueued == 0);
    CHECK(wait_for(&n_end, 3, 1000) && last_end_ctx == (void *)12);   /* OnBufferEnd for flushed buffers, in order */
    IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL);
    CHECK(IXAudio2SourceVoice_Discontinuity(src) == S_OK);
    cb_reset();
    IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW);
    CHECK(wait_for(&n_stream, 1, 2000));   /* Discontinuity marks the end of the stream */
    IXAudio2SourceVoice_Stop(src, 0, XAUDIO2_COMMIT_NOW);
    IXAudio2SourceVoice_DestroyVoice(src);

    /* ---- rate conversion: 16-bit 24 kHz stereo -> mono 48 kHz, default matrix 0.5/0.5 */
    for (int i = 0; i < 24000; i++) { short s = (short)(16000 * sin(2 * M_PI * 1000 * i / 24000.0)); src_s[2 * i] = s; src_s[2 * i + 1] = s; }
    WAVEFORMATEX s16 = { WAVE_FORMAT_PCM, 2, 24000, 24000 * 4, 4, 16, 0 };
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &s16, XAUDIO2_VOICE_NOSRC, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL);   /* NOSRC needs the same rate */
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &s16, 0, 2.0f, &vcb, NULL, NULL) == S_OK);
    float m[2] = { 0, 0 };
    IXAudio2SourceVoice_GetOutputMatrix(src, NULL, 2, 1, m);
    CHECK(m[0] == 0.5f && m[1] == 0.5f);
    CHECK(IXAudio2SourceVoice_SetOutputMatrix(src, NULL, 1, 1, m, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL);   /* wrong source channels */
    XAUDIO2_BUFFER sb = { XAUDIO2_END_OF_STREAM, 12000 * 4, (const BYTE *)src_s, 0, 0, 0, 0, 0, NULL };
    cb_reset();
    IXAudio2SourceVoice_SubmitSourceBuffer(src, &sb, NULL);
    tap_start();
    IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW);
    CHECK(wait_for(&n_stream, 1, 2000));
    tap_stop();
    at = first_nonzero(tap_buf, tap_frames, 1);
    double a1k = at >= 0 ? goertzel(tap_buf + at + 2400, 9600, 1, 1000, 48000) : 0, a2k = at >= 0 ? goertzel(tap_buf + at + 2400, 9600, 1, 3000, 48000) : 1;
    printf("resampled 24 -> 48 kHz: 1 kHz amplitude %.3f, 3 kHz %.4f, %ld frames\n", a1k, a2k, tap_frames);
    CHECK(fabs(a1k - 16000 / 32768.0) < 0.01 && a2k < 0.005);
    /* frequency ratio 2: twice as fast, an octave up */
    sb.PlayLength = 0;
    IXAudio2SourceVoice_SetFrequencyRatio(src, 2.0f, XAUDIO2_COMMIT_NOW);
    cb_reset();
    IXAudio2SourceVoice_SubmitSourceBuffer(src, &sb, NULL);
    tap_start();
    DWORD t0 = GetTickCount();
    CHECK(wait_for(&n_stream, 1, 2000));
    DWORD el = GetTickCount() - t0;
    tap_stop();
    at = first_nonzero(tap_buf, tap_frames, 1);
    CHECK(at >= 0 && goertzel(tap_buf + at + 480, 4800, 1, 2000, 48000) > 0.4);
    CHECK(el >= 200 && el < 400);   /* 0.5 s of data in 0.25 s */
    IXAudio2SourceVoice_DestroyVoice(src);

    /* ---- MS ADPCM: one block, predictor 0 (256, 0), all nibbles 0: s2, s1, then s1 repeated */
    static BYTE adpcm_fmt[sizeof(WAVEFORMATEX) + 32];
    WAVEFORMATEX *af = (WAVEFORMATEX *)adpcm_fmt;
    *af = (WAVEFORMATEX){ WAVE_FORMAT_ADPCM, 1, 48000, 48000 * 512 / 1012, 512, 4, 32 };
    BYTE *ax = adpcm_fmt + sizeof(WAVEFORMATEX);
    static const short coef[7][2] = { { 256, 0 }, { 512, -256 }, { 0, 0 }, { 192, 64 }, { 240, 0 }, { 460, -208 }, { 392, -232 } };
    ax[0] = 1012 & 0xFF; ax[1] = 1012 >> 8; ax[2] = 7;
    for (int i = 0; i < 7; i++) memcpy(ax + 4 + i * 4, coef[i], 4);
    static BYTE blk[512 * 10];
    for (int k = 0; k < 10; k++) { BYTE *p = blk + k * 512; p[0] = 0; p[1] = 16; p[2] = 0; p[3] = 0x10; p[4] = 0x27 /* s1 = 10000 */; p[5] = 0xE8; p[6] = 0x03 /* s2 = 1000 */; }
    for (int k = 0; k < 10; k++) { blk[k * 512 + 3] = 0x10; blk[k * 512 + 4] = 0x27; }   /* s1 = 0x2710 */
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, af, 0, 2.0f, &vcb, NULL, NULL) == S_OK);
    XAUDIO2_BUFFER ab = { XAUDIO2_END_OF_STREAM, 512 * 10, blk, 0, 0, 0, 0, 0, NULL };
    XAUDIO2_BUFFER abad = ab; abad.AudioBytes = 700;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &abad, NULL) == XAUDIO2_E_INVALID_CALL);   /* not whole blocks */
    cb_reset();
    IXAudio2SourceVoice_SubmitSourceBuffer(src, &ab, NULL);
    tap_start();
    IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW);
    CHECK(wait_for(&n_stream, 1, 2000));
    tap_stop();
    at = first_nonzero(tap_buf, tap_frames, 1);
    CHECK(at >= 0 && tap_buf[at] == 1000 / 32768.0f && tap_buf[at + 1] == 10000 / 32768.0f && tap_buf[at + 500] == 10000 / 32768.0f &&
          tap_buf[at + 1012] == 1000 / 32768.0f);   /* the next block starts over */
    IXAudio2SourceVoice_DestroyVoice(src);

    /* MS ADPCM malformed wSamplesPerBlock checks (spb < 2 underflow, odd mono spb -> 1-byte OOB) */
    {
        BYTE bad_adpcm[sizeof(WAVEFORMATEX) + 32];
        memcpy(bad_adpcm, adpcm_fmt, sizeof bad_adpcm);
        WAVEFORMATEX *bf = (WAVEFORMATEX *)bad_adpcm;
        BYTE *bx = bad_adpcm + sizeof(WAVEFORMATEX);
        IXAudio2SourceVoice *bv = NULL;
        /* spb == 1 (underflow in spb - 2) */
        bf->nBlockAlign = 7; bx[0] = 1; bx[1] = 0;
        CHECK(IXAudio2_CreateSourceVoice(xa, &bv, bf, 0, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL && !bv);
        /* mono spb == 3 with block == 7 ((3 - 2) * 1 is odd) */
        bf->nBlockAlign = 7; bx[0] = 3; bx[1] = 0;
        CHECK(IXAudio2_CreateSourceVoice(xa, &bv, bf, 0, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL && !bv);
        /* WAVE_FORMAT_EXTENSIBLE with ADPCM subformat: valid spb accepted, odd mono spb rejected */
        static const GUID sub_adpcm = { 0x0002, 0, 0x10, { 0x80, 0, 0, 0xAA, 0, 0x38, 0x9B, 0x71 } };
        BYTE ext_adpcm[sizeof(WAVEFORMATEXTENSIBLE) + 32];
        memset(ext_adpcm, 0, sizeof ext_adpcm);
        WAVEFORMATEXTENSIBLE *ex = (WAVEFORMATEXTENSIBLE *)ext_adpcm;
        ex->Format = (WAVEFORMATEX){ WAVE_FORMAT_EXTENSIBLE, 1, 48000, 48000 * 512 / 1012, 512, 4, 22 + 32 };
        ex->Samples.wSamplesPerBlock = 1012;
        ex->dwChannelMask = 4;
        ex->SubFormat = sub_adpcm;
        memcpy(ext_adpcm + sizeof(WAVEFORMATEXTENSIBLE), ax, 32);
        CHECK(IXAudio2_CreateSourceVoice(xa, &bv, &ex->Format, 0, 2.0f, NULL, NULL, NULL) == S_OK && bv);
        if (bv) { IXAudio2SourceVoice_DestroyVoice(bv); bv = NULL; }
        ex->Format.nBlockAlign = 7;
        ext_adpcm[sizeof(WAVEFORMATEXTENSIBLE) + 0] = 3;
        ext_adpcm[sizeof(WAVEFORMATEXTENSIBLE) + 1] = 0;
        CHECK(IXAudio2_CreateSourceVoice(xa, &bv, &ex->Format, 0, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL && !bv);
    }

    /* ---- submix voices: stages, a filter, the builtin volume meter */
    IXAudio2SubmixVoice *sub1 = NULL, *sub2 = NULL;
    IUnknown *vm = NULL;
    CHECK(meter(&vm) == S_OK && vm);
    XAUDIO2_EFFECT_DESCRIPTOR vmd = { vm, TRUE, 1 };
    XAUDIO2_EFFECT_CHAIN vmc = { 1, &vmd };
    CHECK(IXAudio2_CreateSubmixVoice(xa, &sub2, 1, 48000, XAUDIO2_VOICE_USEFILTER, 2, NULL, &vmc) == S_OK);
    XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)sub2 };
    XAUDIO2_VOICE_SENDS sends = { 1, &sd };
    CHECK(IXAudio2_CreateSubmixVoice(xa, &sub1, 1, 48000, 0, 2, &sends, NULL) == XAUDIO2_E_INVALID_CALL);   /* must send to a later stage */
    CHECK(IXAudio2_CreateSubmixVoice(xa, &sub1, 1, 48000, 0, 1, &sends, NULL) == S_OK);
    XAUDIO2_FILTER_PARAMETERS fp = { LowPassFilter, 2.0f, 1.0f };
    CHECK(IXAudio2SubmixVoice_SetFilterParameters(sub1, &fp, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL);   /* no USEFILTER */
    CHECK(IXAudio2SubmixVoice_SetFilterParameters(sub2, &fp, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL);   /* Frequency > 1 */
    fp.Frequency = (float)(2 * sin(M_PI * 500 / 48000));   /* a 500 Hz low pass */
    CHECK(IXAudio2SubmixVoice_SetFilterParameters(sub2, &fp, XAUDIO2_COMMIT_NOW) == S_OK);
    sd.pOutputVoice = (IXAudio2Voice *)sub1;
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &f32, 0, 2.0f, &vcb, &sends, NULL) == S_OK);
    for (int i = 0; i < 48000; i++) src_f[i] = (float)(0.5 * sin(2 * M_PI * 440 * i / 48000.0) + 0.5 * sin(2 * M_PI * 8000 * i / 48000.0));
    XAUDIO2_BUFFER fb = { XAUDIO2_END_OF_STREAM, 14400 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, NULL };
    cb_reset();
    IXAudio2SourceVoice_SubmitSourceBuffer(src, &fb, NULL);
    tap_start();
    IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW);
    Sleep(150);
    float peak[1] = { 0 }, rmsl[1] = { 0 };
    VOLUMEMETER_LEVELS lv = { peak, rmsl, 1 };
    CHECK(IXAudio2SubmixVoice_GetEffectParameters(sub2, 0, &lv, sizeof lv) == S_OK && peak[0] > 0.3f && rmsl[0] > 0.2f);
    CHECK(IXAudio2SubmixVoice_GetEffectParameters(sub2, 1, &lv, sizeof lv) == XAUDIO2_E_INVALID_CALL);
    CHECK(wait_for(&n_stream, 1, 2000));
    tap_stop();
    at = first_nonzero(tap_buf, tap_frames, 1);
    double lo = goertzel(tap_buf + at + 2400, 9600, 1, 440, 48000), hi = goertzel(tap_buf + at + 2400, 9600, 1, 8000, 48000);
    printf("low pass 500 Hz on a submix: 440 Hz %.3f, 8 kHz %.4f\n", lo, hi);
    CHECK(lo > 0.3 && hi < 0.02);
    CHECK(IXAudio2SubmixVoice_DisableEffect(sub2, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    BOOL en = TRUE;
    IXAudio2SubmixVoice_GetEffectState(sub2, 0, &en);
    CHECK(!en);
    CHECK(IXAudio2SubmixVoice_EnableEffect(sub2, 3, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL);
    IXAudio2SubmixVoice_DestroyVoice(sub2);   /* still a destination: stays */
    IXAudio2SubmixVoice_GetVoiceDetails(sub2, &det);
    CHECK(det.InputChannels == 1);
    IXAudio2SourceVoice_DestroyVoice(src);
    IXAudio2SubmixVoice_DestroyVoice(sub1);
    IXAudio2SubmixVoice_DestroyVoice(sub2);
    IUnknown_Release(vm);

    /* ---- the builtin reverb leaves a tail after the input ends */
    IUnknown *rv = NULL;
    CHECK(reverb(&rv) == S_OK && rv);
    XAUDIO2_EFFECT_DESCRIPTOR rvd = { rv, TRUE, 1 };
    XAUDIO2_EFFECT_CHAIN rvc = { 1, &rvd };
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &f32, 0, 2.0f, &vcb, NULL, &rvc) == S_OK);
    XAUDIO2_BUFFER click = { XAUDIO2_END_OF_STREAM, 480 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, NULL };
    cb_reset();
    IXAudio2SourceVoice_SubmitSourceBuffer(src, &click, NULL);
    tap_start();
    IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW);
    Sleep(300);
    tap_stop();
    at = first_nonzero(tap_buf, tap_frames, 1);
    double tail = 0;
    for (int i = at + 4800; at >= 0 && i < at + 9600 && i < tap_frames; i++) tail += fabs(tap_buf[i]);
    CHECK(at >= 0 && tail > 1.0);   /* 100-200 ms after a 10 ms burst */
    IXAudio2SourceVoice_DestroyVoice(src);
    IUnknown_Release(rv);

    /* ---- lock_fx balance/rollback & SetOutputVoices error propagation + multi-FX mastering voice output buffer */
    {
        ScaleXapo fx1 = { { &sx_vtbl }, 0, 0, 0.5f, 0, 0 };
        ScaleXapo fx2 = { { &sx_vtbl }, 1, 44100, 0.5f, 0, 0 };
        IXAudio2SubmixVoice *s44 = NULL;
        CHECK(IXAudio2_CreateSubmixVoice(xa, &s44, 1, 44100, 0, 1, NULL, NULL) == S_OK && s44);
        /* Failing LockForProcess on fx2 must cleanly unlock fx1 and never call UnlockForProcess on unlocked effects */
        XAUDIO2_EFFECT_DESCRIPTOR d2[2] = { { (IUnknown *)&fx1, TRUE, 1 }, { (IUnknown *)&fx2, TRUE, 1 } };
        XAUDIO2_EFFECT_CHAIN ch2 = { 2, d2 };
        XAUDIO2_SEND_DESCRIPTOR sd44 = { 0, (IXAudio2Voice *)s44 };
        XAUDIO2_VOICE_SENDS vs44 = { 1, &sd44 };
        IXAudio2SourceVoice *sv = NULL;
        CHECK(IXAudio2_CreateSourceVoice(xa, &sv, &f32, 0, 2.0f, NULL, &vs44, &ch2) == XAUDIO2_E_INVALID_CALL && !sv);
        CHECK(fx1.locks == 0 && fx1.bad_unlocks == 0 && fx2.locks == 0 && fx2.bad_unlocks == 0);
        /* Succeeds at 48 kHz (master), then SetOutputVoices to 44.1 kHz must fail and roll back to locked 48 kHz */
        CHECK(IXAudio2_CreateSourceVoice(xa, &sv, &f32, 0, 2.0f, NULL, NULL, &ch2) == S_OK && sv);
        CHECK(fx1.locks == 1 && fx2.locks == 1 && fx1.bad_unlocks == 0 && fx2.bad_unlocks == 0);
        if (sv) {
            CHECK(IXAudio2SourceVoice_SetOutputVoices(sv, &vs44) == XAUDIO2_E_INVALID_CALL);
            CHECK(fx1.locks == 1 && fx2.locks == 1 && fx1.bad_unlocks == 0 && fx2.bad_unlocks == 0);
            IXAudio2SourceVoice_DestroyVoice(sv);
            CHECK(fx1.locks == 0 && fx2.locks == 0 && fx1.bad_unlocks == 0 && fx2.bad_unlocks == 0);
        }
        if (s44) IXAudio2SubmixVoice_DestroyVoice(s44);

        /* Multi-FX on mastering voice: out-of-place (0.5x) followed by in-place (0.5x) must deliver 0.25x to WASAPI
         * (bug: process_pass checked only fx.back().inplace and read unprocessed m->in = 1.0x!) */
        fx2.reject_rate = 0;
        CHECK(IXAudio2MasteringVoice_SetEffectChain(master, &ch2) == S_OK);
        for (int i = 0; i < 14400; i++) src_f[i] = 1.0f;
        CHECK(IXAudio2_CreateSourceVoice(xa, &sv, &f32, 0, 2.0f, &vcb, NULL, NULL) == S_OK && sv);
        if (sv) {
            XAUDIO2_BUFFER dc = { XAUDIO2_END_OF_STREAM, 14400 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, NULL };
            IMMDeviceEnumerator *en = NULL; IMMDevice *dev = NULL; IAudioMeterInformation_ *mi = NULL;
            if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK) {
                if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK) {
                    IMMDevice_Activate(dev, &IID_IAudioMeterInformation_, CLSCTX_ALL, NULL, (void **)&mi);
                    IMMDevice_Release(dev);
                }
                IMMDeviceEnumerator_Release(en);
            }
            cb_reset();
            IXAudio2SourceVoice_SubmitSourceBuffer(sv, &dc, NULL);
            IXAudio2SourceVoice_Start(sv, 0, XAUDIO2_COMMIT_NOW);
            /* Wait past the 40 ms WASAPI buffer so any prior reverb tail is flushed and dc reaches the endpoint */
            Sleep(100);
            float pk = 0.0f;
            for (int tries = 0; tries < 20; tries++) {
                if (mi) mi->lpVtbl->GetPeakValue(mi, &pk);
                if (pk > 0.20f && pk < 0.30f) break;
                Sleep(10);
            }
            if (!(mi != NULL && pk > 0.20f && pk < 0.30f))
                printf("multi-fx master peak: mi=%p pk=%.4f\n", (void *)mi, pk);
            CHECK(mi != NULL && pk > 0.20f && pk < 0.30f);
            CHECK(wait_for(&n_stream, 1, 2000));
            if (mi) mi->lpVtbl->Release(mi);
            IXAudio2SourceVoice_DestroyVoice(sv);
        }
        CHECK(IXAudio2MasteringVoice_SetEffectChain(master, &tapc) == S_OK);
    }

    /* ---- effects must offer IXAPO (2.8+), not just the 2.7 interface */
    tap_ixapo27 = 1;
    IXAudio2SubmixVoice *sx = NULL;
    CHECK(IXAudio2_CreateSubmixVoice(xa, &sx, 1, 48000, 0, 0, NULL, &tapc) == XAUDIO2_E_INVALID_CALL);
    tap_ixapo27 = 0;

    /* ---- engine stop/start, performance data */
    XAUDIO2_PERFORMANCE_DATA pd;
    IXAudio2_GetPerformanceData(xa, &pd);
    CHECK(pd.TotalSourceVoiceCount == 0 && pd.CurrentLatencyInSamples > 0);
    IXAudio2_StopEngine(xa);
    LONG e0 = e_end;
    Sleep(60);
    CHECK(e_end - e0 <= 1);
    CHECK(IXAudio2_StartEngine(xa) == S_OK && wait_for(&e_end, e0 + 3, 1000));
    IXAudio2_UnregisterForCallbacks(xa, &ecb);
    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
}

/* A source voice whose queue runs dry while it is resampled (44.1 -> 48 kHz): its last frames still
 * play and count in SamplesPlayed (bug: the two frames the interpolator needed lookahead for waited
 * for the next buffer, SamplesPlayed stopped two short of the frames submitted, and an
 * end-of-stream buffer lost them). */
static int loud_frames(void) { int n = 0; for (int i = 0; i < tap_frames; i++) if (fabsf(tap_buf[i]) > 0.25f) n++; return n; }
static UINT64 samples_played(IXAudio2SourceVoice *s) { XAUDIO2_VOICE_STATE st; IXAudio2SourceVoice_GetState(s, &st, 0); return st.SamplesPlayed; }
/* a few more passes of the voice (robust under load, unlike a fixed sleep) */
static void settle(void) { LONG p = n_pass_end; CHECK(wait_for(&n_pass_end, p + 3, 3000)); }
static void test_starve29(create_t create)
{
    IXAudio2 *xa = NULL;
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;
    XAUDIO2_EFFECT_DESCRIPTOR tapd = { (IUnknown *)&tap, TRUE, 1 };
    XAUDIO2_EFFECT_CHAIN tapc = { 1, &tapd };
    IXAudio2MasteringVoice *master = NULL;
    IXAudio2SourceVoice *src = NULL;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 1, 48000, 0, NULL, &tapc, AudioCategory_GameEffects) == S_OK && master);
    WAVEFORMATEX f = { WAVE_FORMAT_IEEE_FLOAT, 1, 44100, 44100 * 4, 4, 32, 0 };
    CHECK(master && IXAudio2_CreateSourceVoice(xa, &src, &f, 0, 2.0f, &vcb, NULL, NULL) == S_OK && src);
    if (!src) { IXAudio2_Release(xa); return; }
    for (int i = 0; i < 4410; i++) src_f[i] = 0.5f;   /* 100 ms of DC */
    XAUDIO2_BUFFER b = { 0, 4410 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, NULL };
    cb_reset();
    tap_start();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL) == S_OK);
    CHECK(IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    CHECK(wait_for(&n_end, 1, 2000));
    settle();   /* starving passes */
    tap_stop();
    int loud = loud_frames();
    printf("starved: SamplesPlayed %u, %d loud output frames (4800 expected)\n", (unsigned)samples_played(src), loud);
    CHECK(samples_played(src) == 4410);
    CHECK(loud >= 4799 && loud <= 4801);   /* 4410 frames at 48/44.1 */
    /* the next buffer continues the count; starving again changes nothing */
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL) == S_OK);
    CHECK(wait_for(&n_end, 2, 2000));
    settle();
    CHECK(samples_played(src) == 2 * 4410);
    /* five buffers with a rate change on the way (Wine's test): every frame counts */
    IXAudio2SourceVoice_Stop(src, 0, XAUDIO2_COMMIT_NOW);
    UINT64 base = samples_played(src);
    cb_reset();
    for (int i = 0; i < 5; i++) CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL) == S_OK);
    CHECK(IXAudio2SourceVoice_SetFrequencyRatio(src, 48000.0f / 44100.0f, XAUDIO2_COMMIT_NOW) == S_OK);
    IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW);
    Sleep(150);
    IXAudio2SourceVoice_SetFrequencyRatio(src, 0.9f, XAUDIO2_COMMIT_NOW);
    CHECK(wait_for(&n_end, 5, 3000));
    settle();
    CHECK(samples_played(src) - base == 5 * 4410);
    IXAudio2SourceVoice_SetFrequencyRatio(src, 1.0f, XAUDIO2_COMMIT_NOW);
    /* an end-of-stream buffer plays to its last frame, then SamplesPlayed starts over */
    b.Flags = XAUDIO2_END_OF_STREAM;
    cb_reset();
    tap_start();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL) == S_OK);
    CHECK(wait_for(&n_stream, 1, 2000));
    settle();
    tap_stop();
    loud = loud_frames();
    printf("end of stream: %d loud output frames (4800 expected)\n", loud);
    CHECK(loud >= 4799 && loud <= 4801);
    CHECK(samples_played(src) == 0);
    /* and the voice starts afresh on a new stream */
    b.Flags = 0;
    cb_reset();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL) == S_OK);
    CHECK(wait_for(&n_end, 1, 2000));
    settle();
    CHECK(samples_played(src) == 4410);
    IXAudio2SourceVoice_DestroyVoice(src);
    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
}

/* ------------------------------------------------------------------ X3DAudio */
static void test_x3daudio(HMODULE dll)
{
    x3dinit_t init = (x3dinit_t)GetProcAddress(dll, "X3DAudioInitialize");
    x3dcalc_t calc = (x3dcalc_t)GetProcAddress(dll, "X3DAudioCalculate");
    CHECK(init && calc);
    if (!init) return;
    X3DAUDIO_HANDLE h;
    CHECK(init(SPEAKER_STEREO, 0.0f, h) == E_INVALIDARG);
    CHECK(init(0, X3DAUDIO_SPEED_OF_SOUND, h) == E_INVALIDARG);
    CHECK(init(SPEAKER_STEREO, X3DAUDIO_SPEED_OF_SOUND, h) == S_OK);
    X3DAUDIO_LISTENER l = { { 0, 0, 1 }, { 0, 1, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, NULL };
    X3DAUDIO_EMITTER e;
    memset(&e, 0, sizeof e);
    e.OrientFront = (X3DAUDIO_VECTOR){ 0, 0, -1 }; e.OrientTop = (X3DAUDIO_VECTOR){ 0, 1, 0 };
    e.ChannelCount = 1; e.CurveDistanceScaler = 1.0f; e.DopplerScaler = 1.0f;
    float mat[2], delay[2];
    X3DAUDIO_DSP_SETTINGS dsp = { mat, delay, 1, 2 };
    e.Position = (X3DAUDIO_VECTOR){ 0, 0, 1 };   /* straight ahead, at the curve's distance */
    calc(h, &l, &e, X3DAUDIO_CALCULATE_MATRIX | X3DAUDIO_CALCULATE_LPF_DIRECT | X3DAUDIO_CALCULATE_REVERB, &dsp);
    CHECK(fabsf(mat[0] - mat[1]) < 1e-4f && fabsf(mat[0] * mat[0] + mat[1] * mat[1] - 1.0f) < 1e-3f);   /* centred, constant power */
    CHECK(fabsf(dsp.EmitterToListenerDistance - 1.0f) < 1e-5f && fabsf(dsp.LPFDirectCoefficient - 0.75f) < 1e-4f && fabsf(dsp.ReverbLevel) < 1e-4f);
    e.Position = (X3DAUDIO_VECTOR){ 4, 0, 0 };   /* to the right, 4x further */
    calc(h, &l, &e, X3DAUDIO_CALCULATE_MATRIX | X3DAUDIO_CALCULATE_DELAY | X3DAUDIO_CALCULATE_EMITTER_ANGLE, &dsp);
    CHECK(mat[1] > 0.24f && mat[1] <= 0.25f && mat[0] < 0.01f);   /* right channel, inverse law */
    CHECK(delay[0] > 0.2f && delay[1] == 0.0f);                     /* the left ear hears it later */
    CHECK(fabsf(dsp.EmitterToListenerAngle - (float)M_PI / 2) < 1e-3f);
    e.Position = (X3DAUDIO_VECTOR){ 0, 0, 10 };
    e.Velocity = (X3DAUDIO_VECTOR){ 0, 0, -34.3f };   /* approaching at a tenth of the speed of sound */
    calc(h, &l, &e, X3DAUDIO_CALCULATE_DOPPLER, &dsp);
    CHECK(fabsf(dsp.DopplerFactor - 1.0f / 0.9f) < 1e-3f && fabsf(dsp.EmitterVelocityComponent - 34.3f) < 1e-3f);
    e.Velocity = (X3DAUDIO_VECTOR){ 0, 0, 0 };
    l.Velocity = (X3DAUDIO_VECTOR){ 0, 0, 34.3f };   /* the listener approaches instead */
    calc(h, &l, &e, X3DAUDIO_CALCULATE_DOPPLER, &dsp);
    CHECK(fabsf(dsp.DopplerFactor - 1.1f) < 1e-3f);

    /* Empty/NULL and degenerate (equal-distance) curves must not null-deref or produce NaN */
    {
        X3DAUDIO_DISTANCE_CURVE empty1 = { NULL, 0 };
        X3DAUDIO_DISTANCE_CURVE_POINT pts[4] = { { 0.0f, 1.0f }, { 0.5f, 0.5f }, { 0.5f, 0.25f }, { 1.0f, 0.0f } };
        X3DAUDIO_DISTANCE_CURVE empty2 = { pts, 0 };
        X3DAUDIO_DISTANCE_CURVE deg = { pts, 4 };
        e.Position = (X3DAUDIO_VECTOR){ 0, 0, 2 };
        e.pVolumeCurve = &empty1; e.pLFECurve = &empty2;
        calc(h, &l, &e, X3DAUDIO_CALCULATE_MATRIX, &dsp);
        CHECK(!isnan(mat[0]) && !isnan(mat[1]) && mat[0] > 0.3f && mat[0] < 0.4f);
        e.Position = (X3DAUDIO_VECTOR){ 0, 0, 0.5f };
        e.pVolumeCurve = &deg; e.pLFECurve = &deg;
        calc(h, &l, &e, X3DAUDIO_CALCULATE_MATRIX, &dsp);
        CHECK(!isnan(mat[0]) && !isnan(mat[1]) && isfinite(mat[0]) && isfinite(mat[1]) && mat[0] > 0.0f);
        e.pVolumeCurve = NULL; e.pLFECurve = NULL;
    }
}

/* ------------------------------------------------------------------ xWMA and XMA2 (FFmpeg) */
/* xwma.raw: one second of a 1 kHz tone (amplitude 1/8 at -3 dB on each of two channels, 44.1 kHz) encoded by FFmpeg's WMA v2
 * encoder at 128 kbit/s; its packets are 128000 * 2048 / 44100 / 8 = 743 bytes, 2048 frames each. */
static BYTE xwma_data[1 << 20];
static UINT32 dpds[512];
#pragma pack(push, 1)
struct wma2fmt { WAVEFORMATEX w; DWORD samples_per_block; WORD encode_options; DWORD super_block_align; };
struct xma2fmt { WAVEFORMATEX w; WORD streams; DWORD mask, encoded, bytes_per_block, play_begin, play_length, loop_begin, loop_length;
                 BYTE loop_count, encoder_version; WORD block_count; };
#pragma pack(pop)
static int tone_span(int *first, int *last)   /* recorded frames from the first to the last audible sample (left channel) */
{
    *first = -1; *last = -1;
    for (int i = 0; i < tap_frames; i++) if (fabsf(tap_buf[i * tap_ch]) > 0.01f) { if (*first < 0) *first = i; *last = i; }
    return *first >= 0 ? *last - *first + 1 : 0;
}
static void test_xwma(HMODULE xa_dll)
{
    FILE *f = fopen("xwma.raw", "rb");
    if (!f) { printf("FAIL: xwma.raw is missing\n"); fails++; return; }
    UINT32 n = (UINT32)fread(xwma_data, 1, sizeof xwma_data, f);
    fclose(f);
    const UINT32 block = 128000 * 2048 / 44100 / 8, npkt = n / block, total = npkt * 2048;
    CHECK(n && n % block == 0 && npkt <= 512);
    for (UINT32 i = 0; i < npkt; i++) dpds[i] = (i + 1) * 2048 * 4;
    create_t create = (create_t)GetProcAddress(xa_dll, "XAudio2Create");
    IXAudio2 *xa = NULL;
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;
    IXAudio2MasteringVoice *master = NULL;
    XAUDIO2_EFFECT_DESCRIPTOR tapd = { (IUnknown *)&tap, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN tapc = { 1, &tapd };
    CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 2, 44100, 0, NULL, &tapc, AudioCategory_GameEffects) == S_OK && master);
    if (!master) return;

    /* formats: an ASF-style WMAUDIO2WAVEFORMAT (the encoder's options), a plain xWMA WAVEFORMATEX, WMA Pro, XMA2 */
    struct wma2fmt wf = { { WAVE_FORMAT_WMAUDIO2, 2, 44100, 16000, (WORD)block, 16, 10 }, 0, 1 /* exponent VLCs only */, 0 };
    struct wma2fmt bad = wf;
    IXAudio2SourceVoice *src = NULL, *pcm = NULL;
    bad.w.nBlockAlign = 0;
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &bad.w, 0, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL && !src);
    bad = wf; bad.w.nAvgBytesPerSec = 0;
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &bad.w, 0, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL);
    bad = wf; bad.w.cbSize = 0;   /* xWMA as Microsoft's encoder writes it */
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &bad.w, 0, 2.0f, NULL, NULL, NULL) == S_OK && src);
    if (src) { IXAudio2SourceVoice_DestroyVoice(src); src = NULL; }
    WAVEFORMATEX wpro = { WAVE_FORMAT_WMAUDIO3, 2, 48000, 24000, 2230, 16, 0 };   /* WMA Pro, the decoder setup synthesised */
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &wpro, 0, 2.0f, NULL, NULL, NULL) == S_OK && src);
    if (src) { IXAudio2SourceVoice_DestroyVoice(src); src = NULL; }
    struct xma2fmt xf = { { 0x166 /* WAVE_FORMAT_XMA2 */, 2, 44100, 44100 * 4, 4, 16, 34 }, 1, 3, 44100, 2048, 0, 0, 0, 0, 0, 4, 1 };
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &xf.w, 0, 2.0f, NULL, NULL, NULL) == S_OK && src);
    if (src) {
        XAUDIO2_BUFFER xb = { 0, 2048, xwma_data, 0, 0, 0, 0, 0, NULL };
        XAUDIO2_BUFFER_WMA xw = { dpds, 1 };
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &xb, &xw) == XAUDIO2_E_INVALID_CALL);   /* no packet table for XMA */
        xb.AudioBytes = 2000;
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &xb, NULL) == XAUDIO2_E_INVALID_CALL);   /* whole 2048-byte packets */
        xb.AudioBytes = 2048; xb.PlayBegin = 100;
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &xb, NULL) == XAUDIO2_E_INVALID_CALL);   /* regions in 128-sample blocks */
        IXAudio2SourceVoice_DestroyVoice(src); src = NULL;
    }
    xf.w.cbSize = 33;
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &xf.w, 0, 2.0f, NULL, NULL, NULL) == XAUDIO2_E_INVALID_CALL);
    /* WAVE_FORMAT_EXTENSIBLE with WMAUDIO2 subformat (used by xaudio2_8 conformance test) */
    {
        static const GUID sub_wma2 = { 0x0161, 0, 0x10, { 0x80, 0, 0, 0xAA, 0, 0x38, 0x9B, 0x71 } };
        WAVEFORMATEXTENSIBLE xw = { { WAVE_FORMAT_EXTENSIBLE, 2, 44100, 20000, 2230, 16, 22 }, { 16 }, 3, sub_wma2 };
        IXAudio2SourceVoice *xw_v = NULL;
        CHECK(IXAudio2_CreateSourceVoice(xa, &xw_v, &xw.Format, 0, 2.0f, NULL, NULL, NULL) == S_OK && xw_v);
        if (xw_v) IXAudio2SourceVoice_DestroyVoice(xw_v);
    }

    /* SubmitSourceBuffer checks */
    WAVEFORMATEX f16 = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
    CHECK(IXAudio2_CreateSourceVoice(xa, &pcm, &f16, 0, 2.0f, NULL, NULL, NULL) == S_OK && pcm);
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &wf.w, 0, 2.0f, &vcb, NULL, NULL) == S_OK && src);
    if (!src || !pcm) return;
    XAUDIO2_BUFFER b = { XAUDIO2_END_OF_STREAM, npkt * block, xwma_data, 0, 0, 0, 0, 0, (void *)0x77 };
    XAUDIO2_BUFFER_WMA w = { dpds, npkt };
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(pcm, &b, &w) == XAUDIO2_E_INVALID_CALL);   /* a table for a PCM voice */
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL) == XAUDIO2_E_INVALID_CALL);   /* xWMA needs the table */
    XAUDIO2_BUFFER_WMA bw = { dpds, npkt - 1 };
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &bw) == XAUDIO2_E_INVALID_CALL);    /* one entry per packet */
    bw.PacketCount = npkt; bw.pDecodedPacketCumulativeBytes = NULL;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &bw) == XAUDIO2_E_INVALID_CALL);
    XAUDIO2_BUFFER bb = b; bb.AudioBytes = npkt * block - 1;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &bb, &w) == XAUDIO2_E_INVALID_CALL);    /* whole packets */
    dpds[1] = dpds[0] - 4;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &w) == XAUDIO2_E_INVALID_CALL);     /* the table only grows */
    dpds[1] = 2 * 2048 * 4 + 2;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &w) == XAUDIO2_E_INVALID_CALL);     /* whole frames */
    dpds[1] = 2 * 2048 * 4;
    bb = b; bb.PlayBegin = total;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &bb, &w) == XAUDIO2_E_INVALID_CALL);    /* region beyond the decoded length */

    /* the whole buffer: the tone, for the table's length */
    cb_reset();
    tap_start();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &w) == S_OK);
    CHECK(IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    CHECK(wait_for(&n_stream, 1, 3000));
    Sleep(60);
    tap_stop();
    int first, last, span = tone_span(&first, &last);
    double amp = first >= 0 && last - first > 30000 ? goertzel(tap_buf + (first + 4410) * 2, 22050, 2, 1000, 44100) : 0;
    double ampr = first >= 0 && last - first > 30000 ? goertzel(tap_buf + (first + 4410) * 2 + 1, 22050, 2, 1000, 44100) : 0;
    printf("xwma: %d frames of tone (buffer %u), 1 kHz amplitude %.3f/%.3f\n", span, total, amp, ampr);
    CHECK(span > 44100 - 2048 && span <= (int)total);
    CHECK(fabs(amp - 0.0884) < 0.01 && fabs(ampr - 0.0884) < 0.01);   /* FFmpeg spreads the mono 1/8 sine to stereo at -3 dB */
    CHECK(n_start == 1 && n_end == 1 && last_end_ctx == (void *)0x77);

    /* a play region: PlayBegin/PlayLength in decoded samples, with caller-owned dpds freed right after SubmitSourceBuffer */
    {
        UINT32 *tmp_dpds = malloc(npkt * sizeof(UINT32));
        CHECK(tmp_dpds != NULL);
        memcpy(tmp_dpds, dpds, npkt * sizeof(UINT32));
        XAUDIO2_BUFFER_WMA tw = { tmp_dpds, npkt };
        b.PlayBegin = 2048 * 5; b.PlayLength = 2048 * 4;
        cb_reset();
        tap_start();
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &tw) == S_OK);
        memset(tmp_dpds, 0xDD, npkt * sizeof(UINT32));
        free(tmp_dpds);
        CHECK(wait_for(&n_stream, 1, 3000));
    }
    Sleep(60);
    tap_stop();
    span = tone_span(&first, &last);
    CHECK(abs(span - 2048 * 4) <= 64);

    /* a loop region, twice, inside the whole buffer */
    b.PlayBegin = 0; b.PlayLength = 0; b.LoopBegin = 2048 * 2; b.LoopLength = 2048 * 2; b.LoopCount = 2;
    cb_reset();
    tap_start();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &w) == S_OK);
    CHECK(wait_for(&n_stream, 1, 4000));
    Sleep(60);
    tap_stop();
    span = tone_span(&first, &last);
    printf("xwma loop: %d frames of tone\n", span);
    CHECK(n_loop == 2);
    CHECK(span > 44100 - 2048 + 2 * 4096 && span <= (int)total + 2 * 4096);
    /* two buffers in a row from the same memory decode afresh */
    b.LoopBegin = b.LoopLength = b.LoopCount = 0;
    b.Flags = 0;
    cb_reset();
    tap_start();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &w) == S_OK);
    b.Flags = XAUDIO2_END_OF_STREAM;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &w) == S_OK);
    CHECK(wait_for(&n_stream, 1, 5000));
    Sleep(60);
    tap_stop();
    span = tone_span(&first, &last);
    CHECK(n_end == 2 && span > 2 * (44100 - 2048));
    IXAudio2SourceVoice_DestroyVoice(src);
    IXAudio2SourceVoice_DestroyVoice(pcm);
    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
}

typedef HRESULT (__cdecl *cfx_t)(REFCLSID, IUnknown **, const void *, UINT32);   /* CreateFX is __cdecl (SDK xapofx.h) */
/* ------------------------------------------------------------------ xapofx (CreateFX), driven directly through IXAPO */
#pragma pack(push, 1)
typedef struct { float f0, g0, b0, f1, g1, b1, f2, g2, b2, f3, g3, b3; } FXEQ_P;
typedef struct { UINT32 Release, Loudness; } FXLIM_P;
typedef struct { float Diffusion, RoomSize; } FXREV_P;
typedef struct { float WetDryMix, Feedback, Delay; } FXECHO_P;
#pragma pack(pop)
static float fxbuf[48000];
/* LockForProcess at 48 kHz mono, then Process `n` frames of fxbuf in place, 480 at a time */
static int fx_lock(IXAPO *x)
{
    WAVEFORMATEX f = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &f, 480 };
    return IXAPO_LockForProcess(x, 1, &lp, 1, &lp) == S_OK;
}
static void fx_run(IXAPO *x, int n)
{
    for (int i = 0; i < n; i += 480) {
        XAPO_PROCESS_BUFFER_PARAMETERS p = { fxbuf + i, XAPO_BUFFER_VALID, 480 };
        IXAPO_Process(x, 1, &p, 1, &p, TRUE);
    }
}
static IXAPO *fx_new(cfx_t cfx, REFCLSID clsid, IXAPOParameters **par)
{
    IUnknown *u = NULL;
    IXAPO *x = NULL;
    *par = NULL;
    CHECK(cfx(clsid, &u, NULL, 0) == S_OK && u);
    if (!u) return NULL;
    CHECK(IUnknown_QueryInterface(u, &IID_IXAPO, (void **)&x) == S_OK && x);
    CHECK(IUnknown_QueryInterface(u, &IID_IXAPOParameters, (void **)par) == S_OK && *par);
    XAPO_REGISTRATION_PROPERTIES *rp = NULL;
    CHECK(x && IXAPO_GetRegistrationProperties(x, &rp) == S_OK && rp && IsEqualGUID(&rp->clsid, clsid));
    CoTaskMemFree(rp);
    IUnknown_Release(u);
    return x;
}
DEFINE_GUID(CLSID_AudioVolumeMeter20_, 0xc0c56f46, 0x29b1, 0x44e9, 0x99, 0x39, 0xa3, 0x2c, 0xe8, 0x68, 0x67, 0xe2);
DEFINE_GUID(CLSID_AudioVolumeMeter21_, 0xc1e3f122, 0xa2ea, 0x442c, 0x85, 0x4f, 0x20, 0xd9, 0x8f, 0x83, 0x57, 0xa1);
DEFINE_GUID(CLSID_AudioVolumeMeter22_, 0xf5ca7b34, 0x8055, 0x42c0, 0xb8, 0x36, 0x21, 0x61, 0x29, 0xeb, 0x7e, 0x30);
DEFINE_GUID(CLSID_AudioVolumeMeter23_, 0xe180344b, 0xac83, 0x4483, 0x95, 0x9e, 0x18, 0xa5, 0xc5, 0x6a, 0x5e, 0x19);
DEFINE_GUID(CLSID_AudioVolumeMeter24_, 0xc7338b95, 0x52b8, 0x4542, 0xaa, 0x79, 0x42, 0xeb, 0x01, 0x6c, 0x8c, 0x1c);
DEFINE_GUID(CLSID_AudioVolumeMeter25_, 0x2139e6da, 0xc341, 0x4774, 0x9a, 0xc3, 0xb4, 0xe0, 0x26, 0x34, 0x7f, 0x64);
DEFINE_GUID(CLSID_AudioVolumeMeter26_, 0xe48c5a3f, 0x93ef, 0x43bb, 0xa0, 0x92, 0x2c, 0x7c, 0xeb, 0x94, 0x6f, 0x27);
DEFINE_GUID(CLSID_AudioVolumeMeter27_, 0xcac1105f, 0x619b, 0x4d04, 0x83, 0x1a, 0x44, 0xe1, 0xcb, 0xf1, 0x2d, 0x57);
DEFINE_GUID(CLSID_AudioReverb20_, 0x6f6ea3a9, 0x2cf5, 0x41cf, 0x91, 0xc1, 0x21, 0x70, 0xb1, 0x54, 0x00, 0x63);
DEFINE_GUID(CLSID_AudioReverb21_, 0xf4769300, 0xb949, 0x4df9, 0xb3, 0x33, 0x00, 0xd3, 0x39, 0x32, 0xe9, 0xa6);
DEFINE_GUID(CLSID_AudioReverb22_, 0x629cf0de, 0x3ecc, 0x41e7, 0x99, 0x26, 0xf7, 0xe4, 0x3e, 0xeb, 0xec, 0x51);
DEFINE_GUID(CLSID_AudioReverb23_, 0x9cab402c, 0x1d37, 0x44b4, 0x88, 0x6d, 0xfa, 0x4f, 0x36, 0x17, 0x0a, 0x4c);
DEFINE_GUID(CLSID_AudioReverb24_, 0x8bb7778b, 0x645b, 0x4475, 0x9a, 0x73, 0x1d, 0xe3, 0x17, 0x0b, 0xd3, 0xaf);
DEFINE_GUID(CLSID_AudioReverb25_, 0xd06df0d0, 0x8518, 0x441e, 0x82, 0x2f, 0x54, 0x51, 0xd5, 0xc5, 0x95, 0xb8);
DEFINE_GUID(CLSID_AudioReverb26_, 0xcecec95a, 0xd894, 0x491a, 0xbe, 0xe3, 0x5e, 0x10, 0x6f, 0xb5, 0x9f, 0x2d);
DEFINE_GUID(CLSID_AudioReverb27_, 0x6a93130e, 0x1d53, 0x41d1, 0xa9, 0xcf, 0xe7, 0x58, 0x80, 0x0b, 0xb1, 0x79);
DEFINE_GUID(CLSID_AudioVolumeMeter29_, 0x4fc3b166, 0x972a, 0x40cf, 0xbc, 0x37, 0x7d, 0xb0, 0x3d, 0xb2, 0xfb, 0xa3);
DEFINE_GUID(CLSID_AudioReverb29_, 0xc2633b16, 0x471b, 0x4498, 0xb8, 0xc5, 0x4f, 0x09, 0x59, 0xe2, 0xec, 0x09);
static const GUID *const old_meter[8] = { &CLSID_AudioVolumeMeter20_, &CLSID_AudioVolumeMeter21_, &CLSID_AudioVolumeMeter22_, &CLSID_AudioVolumeMeter23_,
                                          &CLSID_AudioVolumeMeter24_, &CLSID_AudioVolumeMeter25_, &CLSID_AudioVolumeMeter26_, &CLSID_AudioVolumeMeter27_ };
static const GUID *const old_reverb[8] = { &CLSID_AudioReverb20_, &CLSID_AudioReverb21_, &CLSID_AudioReverb22_, &CLSID_AudioReverb23_,
                                           &CLSID_AudioReverb24_, &CLSID_AudioReverb25_, &CLSID_AudioReverb26_, &CLSID_AudioReverb27_ };
static void test_xapofx(cfx_t cfx)
{
    IUnknown *u = (IUnknown *)1;
    IXAPOParameters *par;
    CHECK(cfx(&IID_IUnknown, &u, NULL, 0) == CLASS_E_CLASSNOTAVAILABLE && !u);
    CHECK(cfx(&CLSID_FXEQ, NULL, NULL, 0) == E_POINTER);
    /* the AudioVolumeMeter/AudioReverb of 2.0-2.7 and the xapofx1_x effect CLSIDs are the DirectX runtime's: not
     * known to 2.9's CreateFX (as in Windows' xaudio2_9; review 120 L3), and not registered as COM classes here
     * (TITANIA_VCREDIST=0, nothing installs the runtime) */
    for (int i = 0; i < 8; i++) {
        const GUID *c[2] = { old_meter[i], old_reverb[i] };
        for (int k = 0; k < 2; k++) {
            u = (IUnknown *)1;
            CHECK(cfx(c[k], &u, NULL, 0) == CLASS_E_CLASSNOTAVAILABLE && !u);
            u = (IUnknown *)1;
            CHECK(CoCreateInstance(c[k], NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == REGDB_E_CLASSNOTREG && !u);
        }
    }
    static const GUID *const old[4] = { &CLSID_FXEQ27, &CLSID_FXMasteringLimiter27, &CLSID_FXReverb27, &CLSID_FXEcho27 };
    for (int i = 0; i < 4; i++) {
        u = (IUnknown *)1;
        CHECK(cfx(old[i], &u, NULL, 0) == CLASS_E_CLASSNOTAVAILABLE && !u);
    }
    /* 2.9's own meter and reverb through CreateFX; the xapofx effects are not COM classes */
    u = NULL;
    CHECK(cfx(&CLSID_AudioVolumeMeter29_, &u, NULL, 0) == S_OK && u);
    if (u) IUnknown_Release(u);
    u = NULL;
    CHECK(cfx(&CLSID_AudioReverb29_, &u, NULL, 0) == S_OK && u);
    if (u) IUnknown_Release(u);
    u = (IUnknown *)1;
    CHECK(CoCreateInstance(&CLSID_FXEcho27, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == REGDB_E_CLASSNOTREG);
    CHECK(CoCreateInstance(&CLSID_FXReverb, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == REGDB_E_CLASSNOTREG);
    /* FXEcho: init data, defaults, an echo of an impulse after the delay */
    FXECHO_P ep;
    float md = 0.5f;
    u = (IUnknown *)1;
    CHECK(cfx(&CLSID_FXEcho, &u, &md, sizeof md) == E_INVALIDARG && !u);   /* MaxDelay below 1 ms */
    CHECK(cfx(&CLSID_FXEcho, &u, &md, 2) == E_INVALIDARG);                  /* not an FXECHO_INITDATA */
    md = 200;
    CHECK(cfx(&CLSID_FXEcho, &u, &md, sizeof md) == S_OK && u);
    if (u) IUnknown_Release(u);
    IXAPO *x = fx_new(cfx, &CLSID_FXEcho, &par);
    if (x && par) {
        IXAPOParameters_GetParameters(par, &ep, sizeof ep);
        CHECK(ep.WetDryMix == 0.5f && ep.Feedback == 0.5f && ep.Delay == 500);
        ep.Feedback = 0; ep.Delay = 100;
        IXAPOParameters_SetParameters(par, &ep, sizeof ep);
        CHECK(fx_lock(x));
        memset(fxbuf, 0, sizeof fxbuf);
        fxbuf[100] = 1.0f;
        fx_run(x, 9600);
        CHECK(fabsf(fxbuf[100] - 0.5f) < 1e-5f && fabsf(fxbuf[100 + 4800] - 0.5f) < 1e-5f && fabsf(fxbuf[100 + 9599 - 100]) < 1e-6f);
        ep.Delay = 5000;   /* clamped to the maximum (2000 ms) */
        IXAPOParameters_SetParameters(par, &ep, sizeof ep);
        IXAPOParameters_GetParameters(par, &ep, sizeof ep);
        CHECK(ep.Delay == 2000);
    }
    if (par) IXAPOParameters_Release(par);
    if (x) IXAPO_Release(x);
    /* FXEQ: +12 dB at 1 kHz on a 1 kHz tone, nothing at 100 Hz */
    FXEQ_P qp;
    x = fx_new(cfx, &CLSID_FXEQ, &par);
    if (x && par) {
        IXAPOParameters_GetParameters(par, &qp, sizeof qp);
        CHECK(qp.f0 == 100 && qp.f1 == 800 && qp.f2 == 2000 && qp.f3 == 10000 && qp.g0 == 1 && qp.b3 == 1);
        qp.f1 = 1000; qp.g1 = 3.98f; qp.b1 = 0.5f;
        IXAPOParameters_SetParameters(par, &qp, sizeof qp);
        CHECK(fx_lock(x));
        for (int i = 0; i < 48000; i++) fxbuf[i] = (float)(0.1 * sin(2 * M_PI * 1000 * i / 48000.0));
        fx_run(x, 48000);
        double a = goertzel(fxbuf + 24000, 24000, 1, 1000, 48000);
        CHECK(fabs(a - 0.398) < 0.02);
        for (int i = 0; i < 48000; i++) fxbuf[i] = (float)(0.1 * sin(2 * M_PI * 100 * i / 48000.0));
        fx_run(x, 48000);
        a = goertzel(fxbuf + 24000, 24000, 1, 100, 48000);
        CHECK(fabs(a - 0.1) < 0.01);
        qp.g1 = 100;   /* clamped to +18 dB */
        IXAPOParameters_SetParameters(par, &qp, sizeof qp);
        IXAPOParameters_GetParameters(par, &qp, sizeof qp);
        CHECK(fabsf(qp.g1 - 7.94f) < 1e-4f);
    }
    if (par) IXAPOParameters_Release(par);
    if (x) IXAPO_Release(x);
    /* FXMasteringLimiter: a tone at twice full scale stays below 0 dBFS */
    FXLIM_P lp;
    x = fx_new(cfx, &CLSID_FXMasteringLimiter, &par);
    if (x && par) {
        IXAPOParameters_GetParameters(par, &lp, sizeof lp);
        CHECK(lp.Release == 6 && lp.Loudness == 1000);
        CHECK(fx_lock(x));
        for (int i = 0; i < 48000; i++) fxbuf[i] = (float)(2.0 * sin(2 * M_PI * 440 * i / 48000.0));
        fx_run(x, 48000);
        float pk = 0;
        for (int i = 0; i < 48000; i++) if (fabsf(fxbuf[i]) > pk) pk = fabsf(fxbuf[i]);
        CHECK(pk <= 0.99f && pk > 0.9f);
        for (int i = 0; i < 48000; i++) fxbuf[i] = (float)(0.25 * sin(2 * M_PI * 440 * i / 48000.0));
        fx_run(x, 48000);   /* quiet input passes once the gain has recovered */
        CHECK(fabs(goertzel(fxbuf + 24000, 24000, 1, 440, 48000) - 0.25) < 0.01);
    }
    if (par) IXAPOParameters_Release(par);
    if (x) IXAPO_Release(x);
    /* FXReverb: a tail after an impulse */
    FXREV_P rp;
    x = fx_new(cfx, &CLSID_FXReverb, &par);
    if (x && par) {
        IXAPOParameters_GetParameters(par, &rp, sizeof rp);
        CHECK(fabsf(rp.Diffusion - 0.9f) < 1e-6f && fabsf(rp.RoomSize - 0.6f) < 1e-6f);
        CHECK(fx_lock(x));
        memset(fxbuf, 0, sizeof fxbuf);
        fxbuf[0] = 1.0f;
        fx_run(x, 48000);
        double tail = 0;
        for (int i = 4800; i < 24000; i++) tail += fxbuf[i] * fxbuf[i];
        CHECK(tail > 1e-4);
    }
    if (par) IXAPOParameters_Release(par);
    if (x) IXAPO_Release(x);
}

/* ------------------------------------------------------------------ hrtfapo (Windows Sonic's HRTF XAPO) */
typedef struct { float x, y, z; } HRTF_POS;
typedef struct { float element[9]; } HRTF_ORIENT;
typedef struct { int type; float scaling; } HRTF_DIR;
typedef struct { HRTF_DIR directivity; float order; } HRTF_DIR_CARDIOID;
typedef struct { HRTF_DIR directivity; float innerAngle, outerAngle; } HRTF_DIR_CONE;
typedef struct { int type; float maxGain, minGain, unityGainDistance, cutoffDistance; } HRTF_DECAY;
typedef struct { HRTF_DECAY *distanceDecay; HRTF_DIR *directivity; } HRTF_INIT;
typedef struct IHrtfParams IHrtfParams;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IHrtfParams *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IHrtfParams *);
    ULONG (WINAPI *Release)(IHrtfParams *);
    HRESULT (WINAPI *SetSourcePosition)(IHrtfParams *, const HRTF_POS *);
    HRESULT (WINAPI *SetSourceOrientation)(IHrtfParams *, const HRTF_ORIENT *);
    HRESULT (WINAPI *SetSourceGain)(IHrtfParams *, float);
    HRESULT (WINAPI *SetEnvironment)(IHrtfParams *, int);
} IHrtfParamsVtbl;
struct IHrtfParams { const IHrtfParamsVtbl *lpVtbl; };
DEFINE_GUID(IID_IXAPOHrtfParameters_, 0x15b3cd66, 0xe9de, 0x4464, 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55);
#ifndef XAPO_E_FORMAT_UNSUPPORTED
#define XAPO_E_FORMAT_UNSUPPORTED ((HRESULT)0x88970001)
#endif
typedef HRESULT (WINAPI *hrtf_create_t)(const HRTF_INIT *, IXAPO **);
static float hrtf_in[4800], hrtf_out[4800 * 2];

static int hrtf_lock_rate(IXAPO *x, int out_ch, UINT32 rate)
{
    WAVEFORMATEX fi = { WAVE_FORMAT_IEEE_FLOAT, 1, rate, rate * 4, 4, 32, 0 }, fo = fi;
    fo.nChannels = (WORD)out_ch; fo.nBlockAlign = (WORD)(4 * out_ch); fo.nAvgBytesPerSec = rate * 4 * out_ch;
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS li = { &fi, 480 }, lo = { &fo, 480 };
    return (int)IXAPO_LockForProcess(x, 1, &li, 1, &lo);
}
static int hrtf_lock(IXAPO *x, int out_ch) { return hrtf_lock_rate(x, out_ch, 48000); }
/* an app thread changing the position all the time: the parameter lock is often busy when Process runs */
static volatile LONG hrtf_spin_stop;
static DWORD WINAPI hrtf_spin(void *arg)
{
    IHrtfParams *p = arg;
    HRTF_POS pos = { 0, 0, -1 };
    while (!hrtf_spin_stop) p->lpVtbl->SetSourcePosition(p, &pos);
    return 0;
}
/* an impulse at frame 0 through 10 quanta; energy and first peak of each ear */
static void hrtf_run(IXAPO *x, BOOL enabled, double *el, double *er, int *pl, int *pr)
{
    memset(hrtf_in, 0, sizeof hrtf_in);
    hrtf_in[0] = 1.0f;
    IXAPO_Reset(x);
    for (int i = 0; i < 4800; i += 480) {
        XAPO_PROCESS_BUFFER_PARAMETERS bi = { hrtf_in + i, XAPO_BUFFER_VALID, 480 }, bo = { hrtf_out + 2 * i, XAPO_BUFFER_SILENT, 0 };
        IXAPO_Process(x, 1, &bi, 1, &bo, enabled);
        CHECK(bo.ValidFrameCount == 480 && bo.BufferFlags == XAPO_BUFFER_VALID);
    }
    float ml = 0, mr = 0;
    *el = *er = 0; *pl = *pr = -1;
    for (int i = 0; i < 4800; i++) {
        float l = hrtf_out[2 * i], r = hrtf_out[2 * i + 1];
        *el += (double)l * l; *er += (double)r * r;
        if (fabsf(l) > ml) { ml = fabsf(l); *pl = i; }
        if (fabsf(r) > mr) { mr = fabsf(r); *pr = i; }
    }
}
static IXAPO *hrtf_new(hrtf_create_t create, const HRTF_INIT *init, IHrtfParams **par)
{
    IXAPO *x = NULL;
    *par = NULL;
    CHECK(create(init, &x) == S_OK && x);
    if (!x) return NULL;
    CHECK(IXAPO_QueryInterface(x, &IID_IXAPOHrtfParameters_, (void **)par) == S_OK && *par);
    if (*par) CHECK((*par)->lpVtbl->SetEnvironment(*par, 3 /* Outdoors: no room */) == S_OK);
    CHECK(hrtf_lock(x, 2) == S_OK);
    return x;
}
static void hrtf_pos(IHrtfParams *p, float x, float y, float z)
{
    HRTF_POS pos = { x, y, z };
    CHECK(p->lpVtbl->SetSourcePosition(p, &pos) == S_OK);
}

static void test_hrtfapo(HMODULE dll, create_t xcreate)
{
    hrtf_create_t create = (hrtf_create_t)GetProcAddress(dll, "CreateHrtfApo");
    CHECK(create != NULL);
    if (!create) return;
    IXAPO *x = (IXAPO *)1;
    IHrtfParams *par = NULL;
    /* CreateHrtfApo: argument checks */
    CHECK(create(NULL, NULL) == E_POINTER);
    HRTF_DECAY dd = { 0, 12.0f, -96.0f, 1.0f, FLT_MAX };
    HRTF_INIT init = { &dd, NULL };
    dd.maxGain = 13.0f;
    CHECK(create(&init, &x) == E_INVALIDARG && !x);
    dd.maxGain = 12.0f; dd.minGain = -97.0f;
    CHECK(create(&init, &x) == E_INVALIDARG);
    dd.minGain = 0; dd.maxGain = -6.0f;   /* min above max */
    CHECK(create(&init, &x) == E_INVALIDARG);
    dd.minGain = -96.0f; dd.maxGain = 12.0f; dd.unityGainDistance = 0.01f;   /* below HRTF_MIN_UNITY_GAIN_DISTANCE */
    CHECK(create(&init, &x) == E_INVALIDARG);
    dd.unityGainDistance = 1.0f; dd.cutoffDistance = 0.5f;
    CHECK(create(&init, &x) == E_INVALIDARG);
    dd.cutoffDistance = FLT_MAX; dd.type = 2;
    CHECK(create(&init, &x) == E_INVALIDARG);
    dd.type = 0;
    HRTF_DIR_CARDIOID card = { { 1, 2.0f }, 1.0f };
    init.directivity = &card.directivity;
    CHECK(create(&init, &x) == E_INVALIDARG);   /* scaling above 1 */
    card.directivity.scaling = 1.0f; card.order = 0;
    CHECK(create(&init, &x) == E_INVALIDARG);
    card.order = 33.0f;   /* documented: 0 < order <= 32 */
    CHECK(create(&init, &x) == E_INVALIDARG);
    HRTF_DIR_CONE cone = { { 2, 1.0f }, 2.0f, 1.0f };
    init.directivity = &cone.directivity;
    CHECK(create(&init, &x) == E_INVALIDARG);   /* inner wider than outer */
    HRTF_DIR bad = { 3, 0 };
    init.directivity = &bad;
    CHECK(create(&init, &x) == E_INVALIDARG);
    init.directivity = NULL;
    /* the XAPO: registration, mono in, stereo out */
    CHECK(create(&init, &x) == S_OK && x);
    if (!x) return;
    XAPO_REGISTRATION_PROPERTIES *rp = NULL;
    CHECK(IXAPO_GetRegistrationProperties(x, &rp) == S_OK && rp && !(rp->Flags & XAPO_FLAG_CHANNELS_MUST_MATCH) && (rp->Flags & XAPO_FLAG_BITSPERSAMPLE_MUST_MATCH) &&
          (rp->Flags & XAPO_FLAG_FRAMERATE_MUST_MATCH) && rp->MaxInputBufferCount == 1);
    CoTaskMemFree(rp);
    WAVEFORMATEX mono = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 }, st = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    WAVEFORMATEX *sup = (WAVEFORMATEX *)1;
    CHECK(IXAPO_IsInputFormatSupported(x, &st, &mono, &sup) == S_OK && !sup);
    CHECK(IXAPO_IsInputFormatSupported(x, &st, &st, &sup) == XAPO_E_FORMAT_UNSUPPORTED);
    /* an unsupported format gets the nearest supported one (float32, mono in / stereo out, the other side's rate) */
    CHECK(sup && sup->wFormatTag == WAVE_FORMAT_IEEE_FLOAT && sup->nChannels == 1 && sup->nSamplesPerSec == 48000 && sup->wBitsPerSample == 32);
    CoTaskMemFree(sup);
    WAVEFORMATEX st44 = st; st44.nSamplesPerSec = 44100; st44.nAvgBytesPerSec = 44100 * 8;
    sup = NULL;
    CHECK(IXAPO_IsInputFormatSupported(x, &st44, &mono, &sup) == XAPO_E_FORMAT_UNSUPPORTED);   /* the rates must match */
    CHECK(sup && sup->nChannels == 1 && sup->nSamplesPerSec == 44100);
    CoTaskMemFree(sup);
    sup = NULL;
    CHECK(IXAPO_IsOutputFormatSupported(x, &mono, &mono, &sup) == XAPO_E_FORMAT_UNSUPPORTED && sup && sup->nChannels == 2 && sup->nBlockAlign == 8);
    CoTaskMemFree(sup);
    CHECK(IXAPO_IsOutputFormatSupported(x, &mono, &st, &sup) == S_OK);
    CHECK(IXAPO_IsOutputFormatSupported(x, &mono, &mono, &sup) == XAPO_E_FORMAT_UNSUPPORTED);
    CHECK(hrtf_lock(x, 1) == XAPO_E_FORMAT_UNSUPPORTED);   /* mono out: not an HRTF */
    {   /* Process before a successful LockForProcess (bug guard: indexed the room's unallocated delay lines): the dry source */
        float i1[4] = { 0.5f, -0.25f, 0, 1 }, o2[8];
        XAPO_PROCESS_BUFFER_PARAMETERS bi = { i1, XAPO_BUFFER_VALID, 4 }, bo = { o2, XAPO_BUFFER_SILENT, 0 };
        IXAPO_Process(x, 1, &bi, 1, &bo, TRUE);
        CHECK(bo.ValidFrameCount == 4 && o2[0] == 0.5f && o2[1] == 0.5f && o2[6] == 1.0f && o2[7] == 1.0f);
    }
    CHECK(IXAPO_QueryInterface(x, &IID_IXAPOParameters, (void **)&par) == E_NOINTERFACE && !par);
    CHECK(IXAPO_QueryInterface(x, &IID_IXAPOHrtfParameters_, (void **)&par) == S_OK && par);
    if (par) {
        /* IXAPOHrtfParameters: argument checks */
        HRTF_POS nan_pos = { 0, NAN, 0 };
        CHECK(par->lpVtbl->SetSourcePosition(par, NULL) == E_POINTER);
        CHECK(par->lpVtbl->SetSourcePosition(par, &nan_pos) == E_INVALIDARG);
        CHECK(par->lpVtbl->SetSourceOrientation(par, NULL) == E_POINTER);
        CHECK(par->lpVtbl->SetSourceGain(par, 12.5f) == E_INVALIDARG);
        CHECK(par->lpVtbl->SetSourceGain(par, -96.5f) == E_INVALIDARG);
        CHECK(par->lpVtbl->SetSourceGain(par, -6.0f) == S_OK);
        CHECK(par->lpVtbl->SetEnvironment(par, 4) == E_INVALIDARG);
        CHECK(par->lpVtbl->SetEnvironment(par, -1) == E_INVALIDARG);
        IXAPO *back = NULL;
        CHECK(par->lpVtbl->QueryInterface(par, &IID_IXAPO, (void **)&back) == S_OK && back);
        if (back) IXAPO_Release(back);
        par->lpVtbl->Release(par);
    }
    IXAPO_Release(x);

    double el, er, el2, er2;
    int pl, pr;
    x = hrtf_new(create, &init, &par);
    if (x && par) {
        /* a source to the right: louder and earlier at the right ear (interaural level and time differences) */
        hrtf_pos(par, 1, 0, 0);
        hrtf_run(x, TRUE, &el, &er, &pl, &pr);
        CHECK(er > el * 2 && pl > pr && pl - pr >= 20 && pl - pr <= 40);
        hrtf_pos(par, -1, 0, 0);   /* mirrored */
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        CHECK(fabs(el2 - er) < er * 1e-3 && fabs(er2 - el) < el * 1e-3 && pr - pl >= 20);
        /* in front: both ears alike; at the unity distance the gain is 1 (0 dB) */
        hrtf_pos(par, 0, 0, -1);
        hrtf_run(x, TRUE, &el, &er, &pl, &pr);
        CHECK(fabs(el - er) < el * 1e-4 && pl == pr && el > 0.2 && el < 2.0);
        /* natural decay: twice the distance, -6 dB (a quarter of the energy) */
        hrtf_pos(par, 0, 0, -2);
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        CHECK(fabs(el2 / el - 0.25) < 0.01);
        /* natural decay: the source gain (the CustomDecay curve) does not apply on top of the distance */
        hrtf_pos(par, 0, 0, -1);
        CHECK(par->lpVtbl->SetSourceGain(par, -6.0206f) == S_OK);
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        CHECK(fabs(el2 / el - 1.0) < 0.001);
        CHECK(par->lpVtbl->SetSourceGain(par, 0) == S_OK);
        /* the room: a Large environment adds a tail after the direct sound, Outdoors none */
        double tail0 = 0, tail1 = 0;
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        for (int i = 2 * 200; i < 2 * 4800; i++) tail0 += hrtf_out[i] * hrtf_out[i];
        CHECK(par->lpVtbl->SetEnvironment(par, 2) == S_OK);
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        for (int i = 2 * 200; i < 2 * 4800; i++) tail1 += hrtf_out[i] * hrtf_out[i];
        CHECK(tail0 < 1e-6 && tail1 > 1e-4);
        /* the room's tail dies away to exact zero (no denormals left circulating in the combs) */
        memset(hrtf_in, 0, sizeof hrtf_in);
        float last = 1;
        for (int q = 0; q < 1500; q++) {   /* 15 s of silence */
            XAPO_PROCESS_BUFFER_PARAMETERS bi = { hrtf_in, XAPO_BUFFER_SILENT, 480 }, bo = { hrtf_out, XAPO_BUFFER_SILENT, 0 };
            IXAPO_Process(x, 1, &bi, 1, &bo, TRUE);
        }
        last = 0;
        for (int i = 0; i < 960; i++) last += fabsf(hrtf_out[i]);
        CHECK(last == 0);
        /* re-lock at a lower rate while the app keeps the parameter lock busy (bug guard: the room kept the old rate's
         * delay lengths and ran past its delay lines) */
        hrtf_spin_stop = 0;
        HANDLE th = CreateThread(NULL, 0, hrtf_spin, par, 0, NULL);
        int tail_at_ok = 1;
        for (int k = 0; k < 40; k++) {
            CHECK(hrtf_lock_rate(x, 2, 192000) == S_OK);
            hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
            CHECK(hrtf_lock_rate(x, 2, 48000) == S_OK);
            hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
            /* the Large room's first comb echo comes after 3 * 11.3 ms at 48 kHz (1627 frames), not after 192 kHz lengths */
            int at = -1;
            for (int i = 400; i < 4800 && at < 0; i++) if (fabsf(hrtf_out[2 * i]) > 1e-6f || fabsf(hrtf_out[2 * i + 1]) > 1e-6f) at = i;
            if (at < 1600 || at > 1660 || !(el2 > 0 && el2 < 100)) tail_at_ok = 0;
        }
        hrtf_spin_stop = 1;
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(tail_at_ok);        /* disabled: the dry mono source on both ears */
        hrtf_run(x, FALSE, &el, &er, &pl, &pr);
        CHECK(hrtf_out[0] == 1.0f && hrtf_out[1] == 1.0f && el == 1.0 && er == 1.0);
    }
    if (par) par->lpVtbl->Release(par);
    if (x) IXAPO_Release(x);
    /* cutoff distance: silence beyond it; the gain limits clamp the decay */
    dd.cutoffDistance = 5.0f; dd.maxGain = 0; dd.minGain = -20.0f;
    x = hrtf_new(create, &init, &par);
    if (x && par) {
        hrtf_pos(par, 0, 0, -0.25f);   /* +12 dB by distance, clamped to 0 dB */
        hrtf_run(x, TRUE, &el, &er, &pl, &pr);
        hrtf_pos(par, 0, 0, -1);
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        CHECK(fabs(el / el2 - 1.0) < 0.01);
        hrtf_pos(par, 0, 0, -4.5f);    /* -13 dB: above minGain */
        hrtf_run(x, TRUE, &el, &er, &pl, &pr);
        CHECK(el > el2 * 0.03 && el < el2 * 0.07);
        hrtf_pos(par, 0, 0, -6);
        hrtf_run(x, TRUE, &el, &er, &pl, &pr);
        CHECK(el == 0 && er == 0);
    }
    if (par) par->lpVtbl->Release(par);
    if (x) IXAPO_Release(x);
    /* CustomDecay: the app's direct-path gain (SetSourceGain, within the gain limits) instead of the distance curve */
    dd.cutoffDistance = 10.0f; dd.maxGain = 6.0f; dd.minGain = -96.0f; dd.type = 1;
    x = hrtf_new(create, &init, &par);
    if (x && par) {
        hrtf_pos(par, 0, 0, -1);
        hrtf_run(x, TRUE, &el, &er, &pl, &pr);
        hrtf_pos(par, 0, 0, -4);   /* no distance term */
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        CHECK(fabs(el2 / el - 1.0) < 0.001);
        CHECK(par->lpVtbl->SetSourceGain(par, -6.0206f) == S_OK);
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        CHECK(fabs(el2 / el - 0.25) < 0.01);
        CHECK(par->lpVtbl->SetSourceGain(par, 12.0f) == S_OK);   /* clamped to maxGain: +6 dB */
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        CHECK(fabs(el2 / el - 3.981) < 0.05);
        hrtf_pos(par, 0, 0, -11);   /* the cutoff still holds */
        hrtf_run(x, TRUE, &el2, &er2, &pl, &pr);
        CHECK(el2 == 0 && er2 == 0);
    }
    if (par) par->lpVtbl->Release(par);
    if (x) IXAPO_Release(x);
    dd.type = 0;
    /* a full cardioid faces its -z axis: facing away from the listener it is silent, turned around it is full */
    dd.cutoffDistance = FLT_MAX; dd.maxGain = 12.0f; dd.minGain = -96.0f;
    card.directivity.scaling = 1.0f; card.order = 1.0f;
    init.directivity = &card.directivity;
    x = hrtf_new(create, &init, &par);
    if (x && par) {
        hrtf_pos(par, 0, 0, -1);
        hrtf_run(x, TRUE, &el, &er, &pl, &pr);
        CHECK(el < 1e-9 && er < 1e-9);
        HRTF_ORIENT turned = { { -1, 0, 0, 0, 1, 0, 0, 0, -1 } };
        CHECK(par->lpVtbl->SetSourceOrientation(par, &turned) == S_OK);
        hrtf_run(x, TRUE, &el, &er, &pl, &pr);
        CHECK(el > 0.2 && fabs(el - er) < el * 1e-4);
    }
    if (par) par->lpVtbl->Release(par);
    if (x) IXAPO_Release(x);

    /* hrtfapo: remaining exports (CreateHrtfApoWithDatasetType, GetHrtfEngineMinFrameCount, IsHrtfApoAvailable, CreateHrtfEngineFactory) */
    {
        typedef HRESULT (WINAPI *hrtf_ds_t)(const HRTF_INIT *, UINT32, IXAPO **);
        typedef UINT32 (WINAPI *hrtf_min_t)(void);
        typedef BOOL (WINAPI *hrtf_avail_t)(void);
        typedef HRESULT (WINAPI *hrtf_fac_t)(REFIID, void **);
        hrtf_ds_t pCreateDS = (hrtf_ds_t)GetProcAddress(dll, "CreateHrtfApoWithDatasetType");
        hrtf_min_t pMinFrames = (hrtf_min_t)GetProcAddress(dll, "GetHrtfEngineMinFrameCount");
        hrtf_avail_t pAvail = (hrtf_avail_t)GetProcAddress(dll, "IsHrtfApoAvailable");
        hrtf_fac_t pFac = (hrtf_fac_t)GetProcAddress(dll, "CreateHrtfEngineFactory");
        CHECK(pCreateDS && pMinFrames && pAvail && pFac);
        if (pAvail) CHECK(pAvail() == TRUE);
        if (pMinFrames) CHECK(pMinFrames() == 1024);
        if (pCreateDS) {
            IXAPO *dsx = (IXAPO *)1;
            CHECK(pCreateDS(NULL, 0, NULL) == E_POINTER);
            CHECK(pCreateDS(NULL, 3, &dsx) == E_INVALIDARG && dsx == NULL);
            dsx = (IXAPO *)1;
            CHECK(pCreateDS(NULL, 0xFFFFFFFFu, &dsx) == E_INVALIDARG && dsx == NULL);
            for (UINT32 dt = 0; dt <= 2; dt++) {
                dsx = NULL;
                CHECK(pCreateDS(NULL, dt, &dsx) == S_OK && dsx != NULL);
                if (dsx) {
                    IHrtfParams *dp = NULL;
                    CHECK(IXAPO_QueryInterface(dsx, &IID_IXAPOHrtfParameters_, (void **)&dp) == S_OK && dp != NULL);
                    if (dp) dp->lpVtbl->Release(dp);
                    IXAPO_Release(dsx);
                }
            }
            HRTF_DECAY bad_dd = { 0, 99.0f, -96.0f, 1.0f, FLT_MAX };
            HRTF_INIT bad_init = { &bad_dd, NULL };
            dsx = (IXAPO *)1;
            CHECK(pCreateDS(&bad_init, 1, &dsx) == E_INVALIDARG && dsx == NULL);
        }
        if (pFac) {
            void *fp = (void *)1;
            CHECK(pFac(&IID_IClassFactory, NULL) == E_POINTER);
            CHECK(pFac(NULL, &fp) == E_POINTER && fp == NULL);
            fp = (void *)1;
            CHECK(pFac(&IID_IXAPO, &fp) == E_NOINTERFACE && fp == NULL);
            IClassFactory *cf = NULL;
            CHECK(pFac(&IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
            if (cf) {
                IXAPO *fx = NULL;
                CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_IXAPO, NULL) == E_POINTER);
                CHECK(cf->lpVtbl->CreateInstance(cf, (IUnknown *)cf, &IID_IXAPO, (void **)&fx) == CLASS_E_NOAGGREGATION && fx == NULL);
                CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_IXAPO, (void **)&fx) == S_OK && fx != NULL);
                if (fx) IXAPO_Release(fx);
                CHECK(cf->lpVtbl->LockServer(cf, TRUE) == S_OK);
                CHECK(cf->lpVtbl->LockServer(cf, FALSE) == S_OK);
                cf->lpVtbl->Release(cf);
            }
        }
    }

    /* end to end: a mono source voice through the HRTF (OutputChannels 2) into a stereo mastering voice */
    IXAudio2 *xa = NULL;
    CHECK(xcreate && xcreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;
    IXAudio2MasteringVoice *master = NULL;
    XAUDIO2_EFFECT_DESCRIPTOR tapd = { (IUnknown *)&tap, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN tapc = { 1, &tapd };
    CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, &tapc, AudioCategory_GameEffects) == S_OK && master);
    WAVEFORMATEX f32 = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
    IXAudio2SourceVoice *src = NULL;
    init.directivity = NULL;
    x = NULL;
    CHECK(create(&init, &x) == S_OK && x);
    if (master && x && IXAudio2_CreateSourceVoice(xa, &src, &f32, 0, 2.0f, &vcb, NULL, NULL) == S_OK) {
        XAUDIO2_EFFECT_DESCRIPTOR hd = { (IUnknown *)x, TRUE, 1 };
        XAUDIO2_EFFECT_CHAIN hc = { 1, &hd };
        CHECK(IXAudio2SourceVoice_SetEffectChain(src, &hc) == XAUDIO2_E_INVALID_CALL);   /* mono out: LockForProcess refuses */
        hd.OutputChannels = 2;
        CHECK(IXAudio2SourceVoice_SetEffectChain(src, &hc) == S_OK);
        CHECK(IXAPO_QueryInterface(x, &IID_IXAPOHrtfParameters_, (void **)&par) == S_OK && par);
        if (par) {
            CHECK(par->lpVtbl->SetEnvironment(par, 3) == S_OK);
            hrtf_pos(par, 2, 0, 0);   /* to the right */
            par->lpVtbl->Release(par);
        }
        for (int i = 0; i < 9600; i++) src_f[i] = (float)(0.5 * sin(2 * M_PI * 1000 * i / 48000.0));
        XAUDIO2_BUFFER b = { XAUDIO2_END_OF_STREAM, 9600 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, NULL };
        cb_reset();
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL) == S_OK);
        tap_start();
        CHECK(IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW) == S_OK);
        CHECK(wait_for(&n_stream, 1, 3000));
        Sleep(40);
        tap_stop();
        double l = 0, rr = 0;
        CHECK(tap_ch == 2);
        for (LONG i = 0; i < tap_frames; i++) { l += tap_buf[2 * i] * tap_buf[2 * i]; rr += tap_buf[2 * i + 1] * tap_buf[2 * i + 1]; }
        CHECK(rr > 0.5 && rr > l * 2);   /* the right ear louder (a quarter of the unity gain at 2 m, 9600 frames) */
        printf("hrtf end to end: %ld frames, L %.3f R %.3f\n", tap_frames, l, rr);
        IXAudio2SourceVoice_DestroyVoice(src);
    }
    if (x) IXAPO_Release(x);
    if (master) IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
}

/* ------------------------------------------------------------------ lifetime (xaudio2.exe lifetime, TITANIA_TEST_HOOKS=1) */
/* a voice callback that knows its voice: destroys a victim (or itself) at a buffer end, counts what it gets */
struct lcb {
    IXAudio2VoiceCallback iface;
    IXAudio2SourceVoice *self;
    IXAudio2SourceVoice *volatile victim;   /* destroyed at the next OnBufferEnd (self: suicide) */
    XAUDIO2_BUFFER *refill;                 /* resubmitted at every OnBufferEnd */
    volatile LONG passes, ends, destroyed, after;   /* callbacks after this voice was destroyed */
    volatile LONG gone;
};
static struct lcb *lcb_of(IXAudio2VoiceCallback *This) { return (struct lcb *)This; }
static void WINAPI lcb_pass_start(IXAudio2VoiceCallback *This, UINT32 req) { (void)req; struct lcb *c = lcb_of(This); if (c->gone) InterlockedIncrement(&c->after); InterlockedIncrement(&c->passes); }
static void WINAPI lcb_any(IXAudio2VoiceCallback *This) { struct lcb *c = lcb_of(This); if (c->gone) InterlockedIncrement(&c->after); }
static void WINAPI lcb_ctx(IXAudio2VoiceCallback *This, void *ctx) { (void)ctx; lcb_any(This); }
static void WINAPI lcb_buf_end(IXAudio2VoiceCallback *This, void *ctx)
{
    (void)ctx;
    struct lcb *c = lcb_of(This);
    if (c->gone) InterlockedIncrement(&c->after);
    InterlockedIncrement(&c->ends);
    IXAudio2SourceVoice *v = InterlockedExchangePointer((void *volatile *)&c->victim, NULL);
    if (v == c->self) {   /* forbidden on Windows (it deadlocks there); must not crash here */
        c->gone = 1;
        IXAudio2SourceVoice_DestroyVoice(v);
        InterlockedIncrement(&c->destroyed);
        return;
    }
    if (v) {
        XAUDIO2_VOICE_DETAILS d;
        IXAudio2SourceVoice_GetVoiceDetails(v, &d);   /* still usable until destroyed */
        IXAudio2SourceVoice_DestroyVoice(v);
        InterlockedIncrement(&c->destroyed);
    }
    if (c->refill && c->self) IXAudio2SourceVoice_SubmitSourceBuffer(c->self, c->refill, NULL);
}
static void WINAPI lcb_err(IXAudio2VoiceCallback *This, void *ctx, HRESULT e) { (void)ctx; (void)e; lcb_any(This); }
static IXAudio2VoiceCallbackVtbl lcb_vtbl = { lcb_pass_start, lcb_any, lcb_any, lcb_ctx, lcb_buf_end, lcb_ctx, lcb_err };
static void lcb_init(struct lcb *c) { memset(c, 0, sizeof *c); c->iface.lpVtbl = &lcb_vtbl; }

/* engine callbacks: passes, critical errors (and what to do in them) */
static volatile LONG le_passes, le_crit, le_crit_after_release;
static volatile HRESULT le_crit_hr;
static IXAudio2 *volatile le_release;                  /* released at the next OnProcessingPassEnd */
static IXAudio2MasteringVoice *volatile le_kill_master; /* destroyed at the next OnProcessingPassStart */
static IXAudio2SourceVoice *volatile le_crit_src;       /* destroyed with le_crit_master in OnCriticalError */
static IXAudio2MasteringVoice *volatile le_crit_master;
static volatile LONG le_released, le_master_killed;
static void WINAPI le_start(IXAudio2EngineCallback *This)
{
    (void)This;
    if (le_released) InterlockedIncrement(&le_crit_after_release);
    IXAudio2MasteringVoice *m = InterlockedExchangePointer((void *volatile *)&le_kill_master, NULL);
    if (m) { IXAudio2MasteringVoice_DestroyVoice(m); InterlockedIncrement(&le_master_killed); }
}
static void WINAPI le_end(IXAudio2EngineCallback *This)
{
    (void)This;
    InterlockedIncrement(&le_passes);
    IXAudio2 *x = InterlockedExchangePointer((void *volatile *)&le_release, NULL);
    if (x) { le_released = 1; IXAudio2_Release(x); }   /* the final reference, on the engine thread */
}
static void WINAPI le_err(IXAudio2EngineCallback *This, HRESULT e)
{
    (void)This;
    le_crit_hr = e;
    InterlockedIncrement(&le_crit);
    IXAudio2SourceVoice *s = InterlockedExchangePointer((void *volatile *)&le_crit_src, NULL);
    IXAudio2MasteringVoice *m = InterlockedExchangePointer((void *volatile *)&le_crit_master, NULL);
    if (s) IXAudio2SourceVoice_DestroyVoice(s);   /* what games do: tear down here, recreate elsewhere */
    if (m) IXAudio2MasteringVoice_DestroyVoice(m);
}
static IXAudio2EngineCallbackVtbl le_vtbl = { le_start, le_end, le_err };
static IXAudio2EngineCallback le_cb = { &le_vtbl };
static int le_settle(int n) { LONG p = le_passes; return wait_for(&le_passes, p + n, 3000); }

static float life_buf[480 * 2];   /* 10 ms at 48 kHz, stereo */
static XAUDIO2_BUFFER life_xb = { 0, sizeof life_buf, (const BYTE *)life_buf, 0, 0, 0, 0, 0, NULL };
static XAUDIO2_BUFFER life_loop = { 0, sizeof life_buf, (const BYTE *)life_buf, 0, 0, 0, 0, XAUDIO2_LOOP_INFINITE, NULL };
static WAVEFORMATEX life_fmt = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };

/* 10.1: operation sets of a destroyed voice are dropped; a new voice (likely at the freed address) is untouched */
static void test_opset_destroyed(IXAudio2 *xa, IXAudio2MasteringVoice *master)
{
    int stale = 0, lost = 0;
    IXAudio2SourceVoice *keep = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &keep, &life_fmt, 0, 2.0f, NULL, NULL, NULL) == S_OK && keep);
    if (!keep) return;
    float m2[4] = { 0.5f, 0.25f, 0.125f, 0.0625f };
    for (int i = 0; i < 1000; i++) {
        UINT32 opset = i % 3 == 0 ? 7 : i % 3 == 1 ? 0xFFFFFFFEu : 1;
        IXAudio2SourceVoice *s = NULL, *n = NULL;
        if (IXAudio2_CreateSourceVoice(xa, &s, &life_fmt, 0, 2.0f, NULL, NULL, NULL) != S_OK) { lost++; break; }
        CHECK(IXAudio2SourceVoice_SetVolume(s, 0.5f, opset) == S_OK);
        CHECK(IXAudio2SourceVoice_SetFrequencyRatio(s, 1.5f, opset) == S_OK);
        CHECK(IXAudio2SourceVoice_SetOutputMatrix(s, (IXAudio2Voice *)master, 2, 2, m2, opset) == S_OK);
        CHECK(IXAudio2SourceVoice_Start(s, 0, opset) == S_OK);
        CHECK(IXAudio2SourceVoice_SetVolume(keep, (float)(i % 4) / 4, opset) == S_OK);
        IXAudio2SourceVoice_DestroyVoice(s);
        if (IXAudio2_CreateSourceVoice(xa, &n, &life_fmt, 0, 2.0f, NULL, NULL, NULL) != S_OK) { lost++; break; }
        CHECK(IXAudio2_CommitChanges(xa, i & 1 ? opset : XAUDIO2_COMMIT_ALL) == S_OK);
        float vol = -1, ratio = -1, m[4] = { -1, -1, -1, -1 };
        XAUDIO2_VOICE_STATE st;
        IXAudio2SourceVoice_GetVolume(n, &vol);
        IXAudio2SourceVoice_GetFrequencyRatio(n, &ratio);
        IXAudio2SourceVoice_GetOutputMatrix(n, (IXAudio2Voice *)master, 2, 2, m);
        IXAudio2SourceVoice_GetState(n, &st, 0);
        if (vol != 1.0f || ratio != 1.0f || m[0] != 1.0f || m[1] != 0.0f || m[2] != 0.0f || m[3] != 1.0f) stale++;
        IXAudio2SourceVoice_GetVolume(keep, &vol);
        if (vol != (float)(i % 4) / 4) stale++;   /* the live voice's operation in the same set still applies */
        IXAudio2SourceVoice_DestroyVoice(n);
    }
    if (stale) printf("FAIL: %d operations of destroyed voices applied to live ones\n", stale);
    CHECK(!stale && !lost);
    /* the destination side: a matrix pending for a send to a destroyed submix never lands on its successor */
    stale = 0;
    for (int i = 0; i < 300; i++) {
        IXAudio2SubmixVoice *d = NULL, *d2 = NULL;
        CHECK(IXAudio2_CreateSubmixVoice(xa, &d, 2, 48000, 0, 0, NULL, NULL) == S_OK && d);
        if (!d) break;
        XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)d }, sm = { 0, (IXAudio2Voice *)master };
        XAUDIO2_VOICE_SENDS to_d = { 1, &sd }, to_m = { 1, &sm };
        CHECK(IXAudio2SourceVoice_SetOutputVoices(keep, &to_d) == S_OK);
        CHECK(IXAudio2SourceVoice_SetOutputMatrix(keep, (IXAudio2Voice *)d, 2, 2, m2, 9) == S_OK);
        CHECK(IXAudio2SourceVoice_SetOutputVoices(keep, &to_m) == S_OK);
        IXAudio2SubmixVoice_DestroyVoice(d);
        CHECK(IXAudio2_CreateSubmixVoice(xa, &d2, 2, 48000, 0, 0, NULL, NULL) == S_OK && d2);
        if (!d2) break;
        sd.pOutputVoice = (IXAudio2Voice *)d2;
        CHECK(IXAudio2SourceVoice_SetOutputVoices(keep, &to_d) == S_OK);
        CHECK(IXAudio2_CommitChanges(xa, 9) == S_OK);
        float m[4] = { -1, -1, -1, -1 };
        IXAudio2SourceVoice_GetOutputMatrix(keep, (IXAudio2Voice *)d2, 2, 2, m);
        if (m[0] != 1.0f || m[1] != 0.0f || m[2] != 0.0f || m[3] != 1.0f) stale++;
        CHECK(IXAudio2SourceVoice_SetOutputVoices(keep, &to_m) == S_OK);
        IXAudio2SubmixVoice_DestroyVoice(d2);
    }
    if (stale) printf("FAIL: %d matrices for destroyed destinations applied\n", stale);
    CHECK(!stale);
    /* commits of nothing; the same set twice */
    CHECK(IXAudio2_CommitChanges(xa, XAUDIO2_COMMIT_ALL) == S_OK);
    CHECK(IXAudio2_CommitChanges(xa, 12345) == S_OK);
    CHECK(IXAudio2_CommitChanges(xa, 0xFFFFFFFFu) == S_OK);
    CHECK(IXAudio2SourceVoice_SetVolume(keep, 0.75f, 3) == S_OK);
    CHECK(IXAudio2_CommitChanges(xa, 3) == S_OK && IXAudio2_CommitChanges(xa, 3) == S_OK);
    float vol = 0; IXAudio2SourceVoice_GetVolume(keep, &vol);
    CHECK(vol == 0.75f);
    IXAudio2SourceVoice_DestroyVoice(keep);
}

/* 10.2: a voice's callback destroys a later voice, or itself; no callbacks for them afterwards, no crash */
static void test_destroy_in_callback(IXAudio2 *xa)
{
    static struct lcb a, b, c;
    IXAudio2SourceVoice *va = NULL;
    lcb_init(&a);
    a.refill = &life_xb;
    CHECK(IXAudio2_CreateSourceVoice(xa, &va, &life_fmt, 0, 2.0f, &a.iface, NULL, NULL) == S_OK && va);
    if (!va) return;
    a.self = va;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(va, &life_xb, NULL) == S_OK);
    CHECK(IXAudio2SourceVoice_Start(va, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    int iters = 0, late = 0;
    for (int i = 0; i < 60; i++, iters++) {
        IXAudio2SourceVoice *vb = NULL;
        lcb_init(&b);
        if (IXAudio2_CreateSourceVoice(xa, &vb, &life_fmt, 0, 2.0f, &b.iface, NULL, NULL) != S_OK) { CHECK(0); break; }
        b.self = vb;
        IXAudio2SourceVoice_SubmitSourceBuffer(vb, &life_loop, NULL);
        IXAudio2SourceVoice_Start(vb, 0, XAUDIO2_COMMIT_NOW);
        CHECK(wait_for(&b.passes, 1, 2000));
        LONG d0 = a.destroyed;
        b.gone = 0;
        InterlockedExchangePointer((void *volatile *)&a.victim, vb);
        if (!wait_for(&a.destroyed, d0 + 1, 2000)) { CHECK(0); break; }
        b.gone = 1;   /* from here on: no callback for B */
        LONG p = b.passes;
        CHECK(le_settle(2));
        if (b.passes != p) late++;
        if (i % 2) {   /* and itself, from its own OnBufferEnd: the rest of its pass is skipped */
            IXAudio2SourceVoice *vc = NULL;
            lcb_init(&c);
            if (IXAudio2_CreateSourceVoice(xa, &vc, &life_fmt, 0, 2.0f, &c.iface, NULL, NULL) != S_OK) { CHECK(0); break; }
            c.self = vc; c.victim = vc;
            XAUDIO2_BUFFER two[2] = { life_xb, life_xb };
            two[1].Flags = XAUDIO2_END_OF_STREAM;
            IXAudio2SourceVoice_SubmitSourceBuffer(vc, &two[0], NULL);
            IXAudio2SourceVoice_SubmitSourceBuffer(vc, &two[1], NULL);
            IXAudio2SourceVoice_Start(vc, 0, XAUDIO2_COMMIT_NOW);
            CHECK(wait_for(&c.destroyed, 1, 2000));
            CHECK(le_settle(2));
            if (c.after || c.ends != 1) { printf("FAIL: self-destroyed voice: %ld callbacks after, %ld buffer ends\n", c.after, c.ends); late++; }
        }
    }
    if (late) printf("FAIL: %d destroyed voices kept getting callbacks\n", late);
    CHECK(!late && b.after == 0 && iters == 60);
    IXAudio2SourceVoice_DestroyVoice(va);
    CHECK(le_settle(1));
}

/* a voice callback that records its buffer contexts (1..8) and changes the queue or the graph from inside */
struct fcb {
    IXAudio2VoiceCallback iface;
    IXAudio2SourceVoice *self;
    volatile LONG mode;   /* 1: flush again in OnBufferEnd(1); 2: Stop+Flush in OnBufferStart(1) */
    volatile LONG starts[9], ends[9], streams, nseq;
    int seq[32];
};
static XAUDIO2_BUFFER fcb_buf(int ctx) { XAUDIO2_BUFFER b = life_xb; b.pContext = (void *)(INT_PTR)ctx; return b; }
static void fcb_submit(IXAudio2SourceVoice *v, int ctx) { XAUDIO2_BUFFER b = fcb_buf(ctx); CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(v, &b, NULL) == S_OK); }
static int fcb_ctx(void *ctx) { INT_PTR i = (INT_PTR)ctx; return i >= 1 && i <= 8 ? (int)i : 0; }
static void WINAPI fcb_pass_start(IXAudio2VoiceCallback *This, UINT32 req) { (void)This; (void)req; }
static void WINAPI fcb_void(IXAudio2VoiceCallback *This) { (void)This; }
static void WINAPI fcb_stream_end(IXAudio2VoiceCallback *This) { InterlockedIncrement(&((struct fcb *)This)->streams); }
static void WINAPI fcb_start(IXAudio2VoiceCallback *This, void *ctx)
{
    struct fcb *c = (struct fcb *)This;
    int i = fcb_ctx(ctx);
    InterlockedIncrement(&c->starts[i]);
    if (i == 1 && InterlockedCompareExchange(&c->mode, 0, 2) == 2) {   /* frees the buffer whose start this is */
        CHECK(IXAudio2SourceVoice_Stop(c->self, 0, XAUDIO2_COMMIT_NOW) == S_OK);
        CHECK(IXAudio2SourceVoice_FlushSourceBuffers(c->self) == S_OK);
    }
}
static void WINAPI fcb_end(IXAudio2VoiceCallback *This, void *ctx)
{
    struct fcb *c = (struct fcb *)This;
    int i = fcb_ctx(ctx);
    LONG k = InterlockedIncrement(&c->nseq) - 1;
    if (k < 32) c->seq[k] = i;
    if (i == 1 && InterlockedCompareExchange(&c->mode, 0, 1) == 1) {   /* more flushed buffers while the list is reported */
        fcb_submit(c->self, 5);
        fcb_submit(c->self, 6);
        CHECK(IXAudio2SourceVoice_FlushSourceBuffers(c->self) == S_OK);
    }
    if (i == 6) CHECK(IXAudio2SourceVoice_FlushSourceBuffers(c->self) == S_OK);   /* nothing queued: no new entries */
    InterlockedIncrement(&c->ends[i]);
}
static void WINAPI fcb_err(IXAudio2VoiceCallback *This, void *ctx, HRESULT e) { (void)This; (void)ctx; (void)e; }
static void WINAPI fcb_loop(IXAudio2VoiceCallback *This, void *ctx) { (void)This; (void)ctx; }
static IXAudio2VoiceCallbackVtbl fcb_vtbl = { fcb_pass_start, fcb_void, fcb_stream_end, fcb_start, fcb_end, fcb_loop, fcb_err };
static void fcb_init(struct fcb *c) { memset(c, 0, sizeof *c); c->iface.lpVtbl = &fcb_vtbl; }

/* FlushSourceBuffers: every flushed buffer gets exactly one OnBufferEnd, in queue order, also with two flushes
 * before a pass and a flush from inside the OnBufferEnd of a flushed buffer (reported a buffer twice, another never);
 * Stop+Flush from OnBufferStart frees the buffer being started (the pass read it afterwards) */
static void test_flush_in_callback(IXAudio2 *xa)
{
    static struct fcb c;
    IXAudio2SourceVoice *v = NULL;
    fcb_init(&c);
    CHECK(IXAudio2_CreateSourceVoice(xa, &v, &life_fmt, 0, 2.0f, &c.iface, NULL, NULL) == S_OK && v);
    if (!v) return;
    c.self = v;
    IXAudio2_StopEngine(xa);
    fcb_submit(v, 1); fcb_submit(v, 2);
    CHECK(IXAudio2SourceVoice_FlushSourceBuffers(v) == S_OK);
    fcb_submit(v, 3); fcb_submit(v, 4);
    CHECK(IXAudio2SourceVoice_FlushSourceBuffers(v) == S_OK);
    XAUDIO2_VOICE_STATE st = { (void *)1, 99, 99 };
    IXAudio2SourceVoice_GetState(v, &st, 0);
    CHECK(st.BuffersQueued == 0 && st.pCurrentBufferContext == NULL);
    c.mode = 1;
    CHECK(IXAudio2_StartEngine(xa) == S_OK);
    CHECK(wait_for(&c.nseq, 6, 2000));
    CHECK(le_settle(2));
    int bad = c.nseq != 6 || c.streams;
    for (int i = 1; i <= 6; i++) bad |= c.ends[i] != 1 || c.starts[i] != 0 || (c.nseq > i - 1 && c.seq[i - 1] != i);
    if (bad) printf("FAIL: nested flush: %ld ends, order %d %d %d %d %d %d\n", c.nseq, c.seq[0], c.seq[1], c.seq[2], c.seq[3], c.seq[4], c.seq[5]);
    CHECK(!bad);

    /* Stop(0) + FlushSourceBuffers from OnBufferStart: the started buffer and the next one end once each */
    fcb_init(&c);
    c.self = v;
    c.mode = 2;
    fcb_submit(v, 1); fcb_submit(v, 2);
    CHECK(IXAudio2SourceVoice_Start(v, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    CHECK(wait_for(&c.nseq, 2, 2000));
    CHECK(le_settle(2));
    bad = c.nseq != 2 || c.starts[1] != 1 || c.starts[2] != 0 || c.ends[1] != 1 || c.ends[2] != 1 || c.streams || c.seq[0] != 1 || c.seq[1] != 2;
    if (bad) printf("FAIL: Stop+Flush in OnBufferStart: %ld ends, starts %ld/%ld, ends %ld/%ld\n", c.nseq, c.starts[1], c.starts[2], c.ends[1], c.ends[2]);
    CHECK(!bad);
    st.BuffersQueued = 99; st.SamplesPlayed = 99;
    IXAudio2SourceVoice_GetState(v, &st, 0);
    CHECK(st.BuffersQueued == 0);
    if (st.SamplesPlayed) printf("FAIL: %llu samples of the flushed buffer played\n", (unsigned long long)st.SamplesPlayed);
    CHECK(st.SamplesPlayed == 0);   /* the pass read the freed buffer on and played it */
    IXAudio2SourceVoice_DestroyVoice(v);
    CHECK(le_settle(1));
}

/* voice callbacks that change the graph: a submix made in OnVoiceProcessingPassStart starts with the next
 * pass (was mixed in this one from an empty input buffer), the mastering voice replaced there too (was mixed and
 * given a device buffer it never got); after a Release from a voice callback no callback runs (L1) */
static IXAudio2 *volatile g_xa;
static volatile LONG g_mode, g_done, g_released, g_after;
static volatile HRESULT g_hr;
static IXAudio2SubmixVoice *volatile g_sub;
static IXAudio2MasteringVoice *volatile g_master;
static IXAudio2SourceVoice *volatile g_self;
static void WINAPI g_pass_start(IXAudio2VoiceCallback *This, UINT32 req)
{
    (void)This; (void)req;
    if (g_released) { InterlockedIncrement(&g_after); return; }
    LONG mode = InterlockedExchange(&g_mode, 0);
    if (mode == 1) {
        IXAudio2SubmixVoice *s = NULL;
        g_hr = IXAudio2_CreateSubmixVoice(g_xa, &s, 2, 48000, 0, 0, NULL, NULL);
        g_sub = s;
    } else if (mode == 2) {   /* the voice itself first: the master goes only once it is the last voice */
        IXAudio2MasteringVoice *m = NULL;
        IXAudio2SourceVoice *self = InterlockedExchangePointer((void *volatile *)&g_self, NULL);
        if (self) IXAudio2SourceVoice_DestroyVoice(self);
        if (g_master) IXAudio2MasteringVoice_DestroyVoice(g_master);
        g_hr = IXAudio2_CreateMasteringVoice(g_xa, &m, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
        g_master = m;
    } else if (mode == 3) {
        g_released = 1;
        IXAudio2_Release(g_xa);   /* the final reference: the later voice and the engine callbacks must not run */
    }
    if (mode) InterlockedIncrement(&g_done);
}
static void WINAPI g_void(IXAudio2VoiceCallback *This) { (void)This; if (g_released) InterlockedIncrement(&g_after); }
static void WINAPI g_ctx(IXAudio2VoiceCallback *This, void *ctx) { (void)ctx; g_void(This); }
static void WINAPI g_err(IXAudio2VoiceCallback *This, void *ctx, HRESULT e) { (void)ctx; (void)e; g_void(This); }
static IXAudio2VoiceCallbackVtbl g_vtbl = { g_pass_start, g_void, g_void, g_ctx, g_ctx, g_ctx, g_err };
static IXAudio2VoiceCallback g_cb = { &g_vtbl }, g_cb2 = { &g_vtbl };
static void WINAPI g_engine_end(IXAudio2EngineCallback *This) { le_end(This); if (g_released) InterlockedIncrement(&g_after); }
static void WINAPI g_engine_start(IXAudio2EngineCallback *This) { (void)This; if (g_released) InterlockedIncrement(&g_after); }
static IXAudio2EngineCallbackVtbl g_engine_vtbl = { g_engine_start, g_engine_end, le_err };
static IXAudio2EngineCallback g_engine_cb = { &g_engine_vtbl };

static void test_graph_in_callback(create_t create)
{
    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *m = NULL;
    IXAudio2SourceVoice *v = NULL, *v2 = NULL;
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;
    g_xa = xa;
    g_released = g_after = 0;
    CHECK(IXAudio2_RegisterForCallbacks(xa, &g_engine_cb) == S_OK);
    CHECK(IXAudio2_CreateMasteringVoice(xa, &m, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && m);
    if (!m) { IXAudio2_Release(xa); return; }
    g_master = m;
    XAUDIO2_VOICE_SENDS none = { 0, NULL };   /* sends to no voice: the master can be destroyed under it */
    CHECK(IXAudio2_CreateSourceVoice(xa, &v, &life_fmt, 0, 2.0f, &g_cb, &none, NULL) == S_OK && v);
    if (!v) { IXAudio2_Release(xa); return; }
    IXAudio2SourceVoice_SubmitSourceBuffer(v, &life_loop, NULL);
    CHECK(IXAudio2SourceVoice_Start(v, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    for (int i = 0; i < 5; i++) {   /* a submix (sending to the master) made inside the pass */
        LONG d = g_done;
        g_sub = NULL;
        g_mode = 1;
        CHECK(wait_for(&g_done, d + 1, 2000));
        CHECK(g_hr == S_OK && g_sub);
        CHECK(le_settle(2));   /* still processing, with the submix mixed from the next pass on */
        if (g_sub) IXAudio2SubmixVoice_DestroyVoice(g_sub);
    }
    for (int i = 0; i < 5 && v; i++) {   /* the mastering voice destroyed and made again inside the pass */
        LONG d = g_done;
        g_self = v;
        g_mode = 2;
        CHECK(wait_for(&g_done, d + 1, 2000));
        CHECK(g_hr == S_OK && g_master && g_master != m);
        CHECK(le_settle(3));   /* the engine renders on the new device stream */
        m = g_master;
        XAUDIO2_VOICE_DETAILS det = { 0 };
        if (m) IXAudio2MasteringVoice_GetVoiceDetails(m, &det);
        CHECK(det.InputChannels == 2 && det.InputSampleRate == 48000);
        v = NULL;
        if (!m || IXAudio2_CreateSourceVoice(xa, &v, &life_fmt, 0, 2.0f, &g_cb, &none, NULL) != S_OK) { CHECK(0); break; }
        IXAudio2SourceVoice_SubmitSourceBuffer(v, &life_loop, NULL);
        CHECK(IXAudio2SourceVoice_Start(v, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    }
    /* the final Release from the first voice's callback: the second voice and OnProcessingPassEnd get nothing */
    CHECK(IXAudio2_CreateSourceVoice(xa, &v2, &life_fmt, 0, 2.0f, &g_cb2, &none, NULL) == S_OK && v2);
    if (v2) { IXAudio2SourceVoice_SubmitSourceBuffer(v2, &life_loop, NULL); IXAudio2SourceVoice_Start(v2, 0, XAUDIO2_COMMIT_NOW); }
    CHECK(le_settle(2));
    LONG d = g_done;
    g_mode = 3;
    CHECK(wait_for(&g_done, d + 1, 2000));
    Sleep(50);
    if (g_after) printf("FAIL: %ld callbacks after the final Release\n", g_after);
    CHECK(g_released == 1 && g_after == 0);
}

/* engine threads stress: voices made, changed in operation sets, committed and destroyed from four
 * threads while callbacks destroy voices; a watchdog catches deadlocks */
static IXAudio2 *stress_xa;
static volatile LONG stress_stop, stress_rounds;
static DWORD WINAPI stress_thread(void *arg)
{
    UINT32 seed = (UINT32)(UINT_PTR)arg * 2654435761u + 1;
    static struct lcb cbs[4][8];
    struct lcb *mine = cbs[(UINT_PTR)arg & 3];
    while (!stress_stop) {
        IXAudio2SourceVoice *v[8] = { 0 };
        int self[8] = { 0 };
        for (int k = 0; k < 8; k++) {
            seed = seed * 1103515245u + 12345u;
            lcb_init(&mine[k]);
            if (IXAudio2_CreateSourceVoice(stress_xa, &v[k], &life_fmt, 0, 2.0f, &mine[k].iface, NULL, NULL) != S_OK) { v[k] = NULL; continue; }
            mine[k].self = v[k];
            UINT32 opset = 1 + (seed >> 16) % 4;
            IXAudio2SourceVoice_SubmitSourceBuffer(v[k], &life_xb, NULL);
            IXAudio2SourceVoice_SetVolume(v[k], 0.5f, opset);
            IXAudio2SourceVoice_SetFrequencyRatio(v[k], 1.25f, opset);
            IXAudio2SourceVoice_Start(v[k], 0, opset);
            if (seed & 0x100) { self[k] = 1; InterlockedExchangePointer((void *volatile *)&mine[k].victim, v[k]); }   /* dies in its OnBufferEnd */
            if ((seed >> 20) % 3 == 0) IXAudio2_CommitChanges(stress_xa, (seed >> 24) & 1 ? opset : XAUDIO2_COMMIT_ALL);
        }
        Sleep(seed & 0x200 ? 15 : 1);
        for (int k = 0; k < 8; k++) {
            if (!v[k]) continue;
            if (!self[k] || InterlockedExchangePointer((void *volatile *)&mine[k].victim, NULL) == v[k]) IXAudio2SourceVoice_DestroyVoice(v[k]);
            else while (!mine[k].destroyed && !stress_stop) Sleep(1);   /* its callback has it */
            if (k & 1) IXAudio2_CommitChanges(stress_xa, XAUDIO2_COMMIT_ALL);
        }
        InterlockedIncrement(&stress_rounds);
    }
    return 0;
}
static void test_stress(IXAudio2 *xa)
{
    stress_xa = xa; stress_stop = 0; stress_rounds = 0;
    HANDLE t[4];
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, stress_thread, (void *)(UINT_PTR)i, 0, NULL);
    Sleep(1500);
    stress_stop = 1;
    DWORD w = WaitForMultipleObjects(4, t, TRUE, 20000);   /* the watchdog */
    if (w == WAIT_TIMEOUT) printf("FAIL: the stress threads hang (deadlock)\n");
    CHECK(w == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(t[i]);
    printf("stress: %ld rounds of 8 voices\n", stress_rounds);
    CHECK(stress_rounds >= 8);
    XAUDIO2_PERFORMANCE_DATA pd;
    IXAudio2_GetPerformanceData(xa, &pd);
    CHECK(pd.TotalSourceVoiceCount == 0);   /* every voice went */
    CHECK(le_settle(2));   /* the engine still runs */
}

static LONGLONG (WINAPI *audio_hook)(int);
static WCHAR *default_render_id(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    WCHAR *id = NULL;
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) != S_OK) return NULL;
    if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK) { IMMDevice_GetId(dev, &id); IMMDevice_Release(dev); }
    IMMDeviceEnumerator_Release(en);
    return id;
}

/* 10.3: the endpoint a mastering voice was created on is unplugged: OnCriticalError(XAUDIO2_E_DEVICE_INVALIDATED)
 * once, the engine stops; a new mastering voice works once the endpoint is back. A mastering voice on the
 * default device (no id) follows the default instead (a PipeWire stream without a target), as after a
 * Windows default-device change: no error. */
static void test_device_loss(create_t create)
{
    IXAudio2 *xa = NULL;
    WCHAR *id = default_render_id();
    CHECK(id != NULL);
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa || !audio_hook || !id) return;
    CHECK(IXAudio2_RegisterForCallbacks(xa, &le_cb) == S_OK);
    CHECK(audio_hook(0) == -1 && audio_hook(3) == -1 && audio_hook(-1) == -1 && audio_hook(0x7FFFFFFF) == -1 && audio_hook(2) == -1);   /* nothing unplugged yet */
    {   /* the default device's voice */
        IXAudio2MasteringVoice *m = NULL;
        CHECK(IXAudio2_CreateMasteringVoice(xa, &m, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && m);
        le_crit = 0;
        CHECK(le_settle(2));
        CHECK(audio_hook(1) == 0);
        Sleep(200);
        CHECK(le_crit == 0);
        CHECK(le_settle(3));   /* still processing */
        CHECK(audio_hook(2) == 0);
        if (m) IXAudio2MasteringVoice_DestroyVoice(m);
    }
    for (int round = 0; round < 2; round++) {
        static struct lcb s;
        IXAudio2MasteringVoice *m = NULL;
        IXAudio2SourceVoice *v = NULL;
        lcb_init(&s);
        CHECK(IXAudio2_CreateMasteringVoice(xa, &m, 2, 48000, 0, id, NULL, AudioCategory_GameEffects) == S_OK && m);
        if (!m) break;
        CHECK(IXAudio2_CreateSourceVoice(xa, &v, &life_fmt, 0, 2.0f, &s.iface, NULL, NULL) == S_OK && v);
        if (!v) break;
        IXAudio2SourceVoice_SubmitSourceBuffer(v, &life_loop, NULL);
        IXAudio2SourceVoice_Start(v, 0, XAUDIO2_COMMIT_NOW);
        CHECK(wait_for(&s.passes, 3, 2000));
        le_crit = 0; le_crit_hr = 0;
        if (!round) { le_crit_src = v; le_crit_master = m; }   /* first loss: torn down inside OnCriticalError */
        DWORD t0 = GetTickCount();
        CHECK(audio_hook(1) == 0);
        CHECK(wait_for(&le_crit, 1, 2000));
        DWORD took = GetTickCount() - t0;
        printf("device loss %d: OnCriticalError after %lu ms, hr %#lx\n", round, took, (unsigned long)le_crit_hr);
        CHECK(took < 500);
        CHECK(le_crit_hr == XAUDIO2_E_DEVICE_INVALIDATED);
        LONG p = s.passes;
        Sleep(200);
        CHECK(le_crit == 1);   /* once, not every 50 ms */
        CHECK(s.passes == p);  /* the engine stopped */
        if (round) {   /* second loss: torn down from the application's thread */
            IXAudio2SourceVoice_DestroyVoice(v);
            IXAudio2MasteringVoice_DestroyVoice(m);
        } else CHECK(!le_crit_src && !le_crit_master);
        IXAudio2MasteringVoice *m2 = (void *)1;
        HRESULT hr = IXAudio2_CreateMasteringVoice(xa, &m2, 2, 48000, 0, id, NULL, AudioCategory_GameEffects);   /* still unplugged */
        CHECK(hr == XAUDIO2_E_DEVICE_INVALIDATED && !m2);
        CHECK(audio_hook(2) == 0);   /* plugged back in */
    }
    /* recovery: a new mastering voice on the endpoint plays again */
    static struct lcb s;
    IXAudio2MasteringVoice *m = NULL;
    IXAudio2SourceVoice *v = NULL;
    lcb_init(&s);
    CHECK(IXAudio2_CreateMasteringVoice(xa, &m, 0, 0, 0, id, NULL, AudioCategory_GameEffects) == S_OK && m);
    CHECK(m && IXAudio2_CreateSourceVoice(xa, &v, &life_fmt, 0, 2.0f, &s.iface, NULL, NULL) == S_OK && v);
    if (v) {
        IXAudio2SourceVoice_SubmitSourceBuffer(v, &life_loop, NULL);
        IXAudio2SourceVoice_Start(v, 0, XAUDIO2_COMMIT_NOW);
        CHECK(wait_for(&s.passes, 5, 2000));
    }
    CHECK(le_crit == 1);
    IXAudio2_Release(xa);
    CoTaskMemFree(id);
}

/* 233 L4: the first OnCriticalError releases the engine (its last reference, on the engine thread): the callbacks
 * registered after it are not called any more (bug: device_lost went on through its copy of the list, into callbacks
 * of an application that may have freed them with the engine) */
static IXAudio2 *volatile lr_xa;
static volatile LONG lr_first, lr_second;
static void WINAPI lr_nop(IXAudio2EngineCallback *This) { (void)This; }
static void WINAPI lr_err1(IXAudio2EngineCallback *This, HRESULT e)
{
    (void)This; (void)e;
    InterlockedIncrement(&lr_first);
    IXAudio2 *x = InterlockedExchangePointer((void *volatile *)&lr_xa, NULL);
    if (x) IXAudio2_Release(x);
}
static void WINAPI lr_err2(IXAudio2EngineCallback *This, HRESULT e) { (void)This; (void)e; InterlockedIncrement(&lr_second); }
static IXAudio2EngineCallbackVtbl lr_vtbl1 = { lr_nop, lr_nop, lr_err1 }, lr_vtbl2 = { lr_nop, lr_nop, lr_err2 };
static IXAudio2EngineCallback lr_cb1 = { &lr_vtbl1 }, lr_cb2 = { &lr_vtbl2 };
static void test_device_loss_release(create_t create)
{
    IXAudio2 *xa = NULL;
    WCHAR *id = default_render_id();
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa || !audio_hook || !id) { if (xa) IXAudio2_Release(xa); CoTaskMemFree(id); return; }
    CHECK(IXAudio2_RegisterForCallbacks(xa, &lr_cb1) == S_OK);
    CHECK(IXAudio2_RegisterForCallbacks(xa, &lr_cb2) == S_OK);
    IXAudio2MasteringVoice *m = NULL;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &m, 2, 48000, 0, id, NULL, AudioCategory_GameEffects) == S_OK && m);
    lr_first = lr_second = 0;
    lr_xa = xa;   /* the only reference from here on: the voices go with the engine */
    CHECK(audio_hook(1) == 0);
    CHECK(wait_for(&lr_first, 1, 2000));
    Sleep(200);
    CHECK(lr_first == 1);
    CHECK(lr_second == 0);
    CHECK(lr_xa == NULL);
    CHECK(audio_hook(2) == 0);
    CoTaskMemFree(id);
}

/* 10.4: the final Release from a callback (the engine thread) and while a callback runs elsewhere */
static volatile LONG slow_in, slow_out;
static void WINAPI slow_pass_end(IXAudio2EngineCallback *This)
{
    (void)This;
    if (InterlockedCompareExchange(&slow_in, 2, 1) == 1) { Sleep(300); slow_out = 1; }
}
static IXAudio2EngineCallbackVtbl slow_vtbl = { le_start, slow_pass_end, le_err };
static IXAudio2EngineCallback slow_cb = { &slow_vtbl };
static void test_release(create_t create)
{
    for (int i = 0; i < 20; i++) {   /* from OnProcessingPassEnd, with voices and pending operations */
        IXAudio2 *xa = NULL;
        IXAudio2MasteringVoice *m = NULL;
        IXAudio2SourceVoice *v = NULL;
        CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
        if (!xa) return;
        CHECK(IXAudio2_RegisterForCallbacks(xa, &le_cb) == S_OK);
        CHECK(IXAudio2_CreateMasteringVoice(xa, &m, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK);
        CHECK(IXAudio2_CreateSourceVoice(xa, &v, &life_fmt, 0, 2.0f, NULL, NULL, NULL) == S_OK);
        if (v) { IXAudio2SourceVoice_SubmitSourceBuffer(v, &life_loop, NULL); IXAudio2SourceVoice_Start(v, 0, XAUDIO2_COMMIT_NOW); IXAudio2SourceVoice_SetVolume(v, 0.1f, 5); }
        le_released = 0; le_crit_after_release = 0;
        LONG p = le_passes;
        InterlockedExchangePointer((void *volatile *)&le_release, xa);
        CHECK(wait_for(&le_released, 1, 2000));
        Sleep(30);
        CHECK(le_crit_after_release == 0);   /* no pass after the release */
        CHECK(le_passes - p <= 2);
    }
    /* from the application while a callback runs: Release waits for it */
    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *m = NULL;
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;
    CHECK(IXAudio2_RegisterForCallbacks(xa, &slow_cb) == S_OK);
    CHECK(IXAudio2_CreateMasteringVoice(xa, &m, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK);
    slow_out = 0; slow_in = 1;
    while (slow_in != 2) Sleep(1);
    CHECK(IXAudio2_Release(xa) == 0);
    CHECK(slow_out == 1);
    /* the mastering voice from OnProcessingPassStart (no other voices: allowed), then a new one */
    xa = NULL; m = NULL;
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;
    CHECK(IXAudio2_RegisterForCallbacks(xa, &le_cb) == S_OK);
    CHECK(IXAudio2_CreateMasteringVoice(xa, &m, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK);
    le_master_killed = 0;
    InterlockedExchangePointer((void *volatile *)&le_kill_master, m);
    CHECK(wait_for(&le_master_killed, 1, 2000));
    m = NULL;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &m, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && m);
    CHECK(le_settle(3));
    IXAudio2_Release(xa);
}

/* ------------------------------------------------------------------ callbacks without the engine lock
 * Bug: the engine lock was held across every callback. A streaming thread holding an app mutex and
 * calling SubmitSourceBuffer/SetVolume/GetState waited for the lock while a callback waited for the
 * mutex: the game froze. On Windows only DestroyVoice (and Release) wait for a running callback. */
static CRITICAL_SECTION cbl_cs;
static volatile LONG cbl_where, cbl_waiting, cbl_got;   /* where: the callback that takes cbl_cs once */
static void cbl_take(LONG where)
{
    if (InterlockedCompareExchange(&cbl_where, 0, where) != where) return;
    InterlockedIncrement(&cbl_waiting);
    EnterCriticalSection(&cbl_cs);
    LeaveCriticalSection(&cbl_cs);
    InterlockedIncrement(&cbl_got);
}
enum { CBL_PASS_START = 1, CBL_BUF_START, CBL_BUF_END, CBL_LOOP_END, CBL_PASS_END, CBL_ENGINE_START, CBL_ENGINE_END, CBL_XAPO };
static void WINAPI cbl_vpass_start(IXAudio2VoiceCallback *This, UINT32 n) { (void)This; (void)n; cbl_take(CBL_PASS_START); }
static void WINAPI cbl_vpass_end(IXAudio2VoiceCallback *This) { (void)This; cbl_take(CBL_PASS_END); }
static void WINAPI cbl_nop(IXAudio2VoiceCallback *This) { (void)This; }
static void WINAPI cbl_buf_start(IXAudio2VoiceCallback *This, void *c) { (void)This; (void)c; cbl_take(CBL_BUF_START); }
static IXAudio2SourceVoice *volatile cbl_fed;   /* kept fed from its own OnBufferEnd */
static void WINAPI cbl_buf_end(IXAudio2VoiceCallback *This, void *c)
{
    (void)This; (void)c;
    cbl_take(CBL_BUF_END);
    if (cbl_fed) IXAudio2SourceVoice_SubmitSourceBuffer(cbl_fed, &life_xb, NULL);
}
static void WINAPI cbl_loop_end(IXAudio2VoiceCallback *This, void *c) { (void)This; (void)c; cbl_take(CBL_LOOP_END); }
static void WINAPI cbl_err(IXAudio2VoiceCallback *This, void *c, HRESULT e) { (void)This; (void)c; (void)e; }
static IXAudio2VoiceCallbackVtbl cbl_vtbl = { cbl_vpass_start, cbl_vpass_end, cbl_nop, cbl_buf_start, cbl_buf_end, cbl_loop_end, cbl_err };
static IXAudio2VoiceCallback cbl_vcb = { &cbl_vtbl };
static void WINAPI cbl_estart(IXAudio2EngineCallback *This) { (void)This; cbl_take(CBL_ENGINE_START); }
static void WINAPI cbl_eend(IXAudio2EngineCallback *This) { (void)This; cbl_take(CBL_ENGINE_END); }
static IXAudio2EngineCallbackVtbl cbl_evtbl = { cbl_estart, cbl_eend, le_err };
static IXAudio2EngineCallback cbl_ecb = { &cbl_evtbl };
/* an application XAPO: Process takes cbl_cs (CBL_XAPO), or blocks on lx_ev (lx_block) */
static volatile LONG lx_calls, lx_block, lx_in, lx_out;
static HANDLE lx_ev;
static void WINAPI lx_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    (void)This; (void)ni; (void)no; (void)en; (void)in;
    InterlockedIncrement(&lx_calls);
    cbl_take(CBL_XAPO);
    if (InterlockedCompareExchange(&lx_block, 0, 1) == 1) { lx_in = 1; WaitForSingleObject(lx_ev, 3000); lx_out = 1; }
    out->ValidFrameCount = in->ValidFrameCount;
}
static IXAPOVtbl lx_vtbl;
static IXAPO lx = { &lx_vtbl };

static IXAudio2 *cbl_xa;
static IXAudio2SourceVoice *volatile cbl_victim;   /* the voice whose callback waits */
static volatile LONG cbl_ok;
/* the streaming thread: holds cbl_cs while a callback waits for it and calls the API */
static DWORD WINAPI cbl_app(void *arg)
{
    LONG where = (LONG)(INT_PTR)arg, ok = 0;
    IXAudio2SourceVoice *a = cbl_victim, *b = NULL, *c = NULL;
    EnterCriticalSection(&cbl_cs);
    LONG w0 = cbl_waiting;
    cbl_where = where;
    if (wait_for(&cbl_waiting, w0 + 1, 3000)) {
        XAUDIO2_VOICE_STATE st = { (void *)1, 99, 99 };
        float vol = 0, r = 0;
        XAUDIO2_PERFORMANCE_DATA pd;
        ok = IXAudio2SourceVoice_SubmitSourceBuffer(a, &life_xb, NULL) == S_OK;
        ok &= IXAudio2SourceVoice_SetVolume(a, 0.5f, XAUDIO2_COMMIT_NOW) == S_OK;
        IXAudio2SourceVoice_GetVolume(a, &vol);
        ok &= vol == 0.5f;
        ok &= IXAudio2SourceVoice_SetVolume(a, 0.25f, 7) == S_OK && IXAudio2_CommitChanges(cbl_xa, 7) == S_OK;
        IXAudio2SourceVoice_GetVolume(a, &vol);
        ok &= vol == 0.25f;
        ok &= IXAudio2SourceVoice_SetVolume(a, -INFINITY, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL;   /* still validated */
        ok &= IXAudio2SourceVoice_SetFrequencyRatio(a, 1.0f, XAUDIO2_COMMIT_NOW) == S_OK;
        IXAudio2SourceVoice_GetFrequencyRatio(a, &r);
        ok &= r == 1.0f;
        IXAudio2SourceVoice_GetState(a, &st, 0);
        ok &= st.BuffersQueued >= 1 && st.BuffersQueued <= XAUDIO2_MAX_QUEUED_BUFFERS;
        ok &= IXAudio2SourceVoice_Start(a, 0, XAUDIO2_COMMIT_NOW) == S_OK;
        IXAudio2_GetPerformanceData(cbl_xa, &pd);
        ok &= pd.TotalSourceVoiceCount >= 1;
        /* other voices: created, started, flushed and destroyed meanwhile */
        ok &= IXAudio2_CreateSourceVoice(cbl_xa, &b, &life_fmt, 0, 2.0f, NULL, NULL, NULL) == S_OK && b;
        ok &= IXAudio2_CreateSourceVoice(cbl_xa, &c, &life_fmt, 0, 2.0f, NULL, NULL, NULL) == S_OK && c;
        if (b && c) {
            ok &= IXAudio2SourceVoice_SubmitSourceBuffer(b, &life_loop, NULL) == S_OK;
            ok &= IXAudio2SourceVoice_Start(b, 0, XAUDIO2_COMMIT_NOW) == S_OK;
            ok &= IXAudio2SourceVoice_FlushSourceBuffers(c) == S_OK;
            IXAudio2SourceVoice_DestroyVoice(c);
        }
    }
    LeaveCriticalSection(&cbl_cs);
    if (b) IXAudio2SourceVoice_DestroyVoice(b);
    cbl_ok = ok;
    return 0;
}
static void cbl_run(LONG where, const char *what)
{
    LONG got = cbl_got;
    cbl_ok = 0;
    HANDLE t = CreateThread(NULL, 0, cbl_app, (void *)(INT_PTR)where, 0, NULL);
    if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0) {   /* the watchdog: a deadlock cannot be undone */
        printf("FAIL: deadlock: API call from a thread holding the app lock %s waits for\n", what);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 1);
    }
    CloseHandle(t);
    if (!cbl_ok) printf("FAIL: API calls while %s waits for the app lock\n", what);
    CHECK(cbl_ok);
    CHECK(wait_for(&cbl_got, got + 1, 2000));
    cbl_where = 0;
}

/* DestroyVoice from another thread while that voice's OnBufferEnd runs: waits for it, then no callback */
static volatile LONG dcb_block, dcb_in, dcb_out, dcb_gone, dcb_after, dcb_ret, dcb_ret_out;
static HANDLE dcb_ev;
static void dcb_any(void) { if (dcb_gone) InterlockedIncrement(&dcb_after); }
static void WINAPI dcb_pass_start(IXAudio2VoiceCallback *This, UINT32 n) { (void)This; (void)n; dcb_any(); }
static void WINAPI dcb_void(IXAudio2VoiceCallback *This) { (void)This; dcb_any(); }
static void WINAPI dcb_ctx(IXAudio2VoiceCallback *This, void *c) { (void)This; (void)c; dcb_any(); }
static IXAudio2SourceVoice *volatile dcb_self;
static void WINAPI dcb_buf_end(IXAudio2VoiceCallback *This, void *c)
{
    (void)This; (void)c;
    dcb_any();
    if (InterlockedCompareExchange(&dcb_block, 0, 1) == 1) { dcb_in = 1; WaitForSingleObject(dcb_ev, 3000); Sleep(20); dcb_out = 1; return; }
    if (!dcb_gone) IXAudio2SourceVoice_SubmitSourceBuffer(dcb_self, &life_xb, NULL);
}
static void WINAPI dcb_err(IXAudio2VoiceCallback *This, void *c, HRESULT e) { (void)This; (void)c; (void)e; dcb_any(); }
static IXAudio2VoiceCallbackVtbl dcb_vtbl = { dcb_pass_start, dcb_void, dcb_void, dcb_ctx, dcb_buf_end, dcb_ctx, dcb_err };
static IXAudio2VoiceCallback dcb_cb = { &dcb_vtbl };
static DWORD WINAPI dcb_destroy(void *arg)
{
    IXAudio2SourceVoice_DestroyVoice((IXAudio2SourceVoice *)arg);
    dcb_ret_out = dcb_out;
    dcb_gone = 1;
    dcb_ret = 1;
    return 0;
}
/* UnregisterForCallbacks from another thread while that engine callback runs */
static volatile LONG ucb_block, ucb_in, ucb_out, ucb_gone, ucb_after, ucb_ret, ucb_ret_out;
static HANDLE ucb_ev;
static void WINAPI ucb_start(IXAudio2EngineCallback *This) { (void)This; if (ucb_gone) InterlockedIncrement(&ucb_after); }
static void WINAPI ucb_end(IXAudio2EngineCallback *This)
{
    (void)This;
    if (ucb_gone) InterlockedIncrement(&ucb_after);
    if (InterlockedCompareExchange(&ucb_block, 0, 1) == 1) { ucb_in = 1; WaitForSingleObject(ucb_ev, 3000); Sleep(20); ucb_out = 1; }
}
static IXAudio2EngineCallbackVtbl ucb_vtbl = { ucb_start, ucb_end, le_err };
static IXAudio2EngineCallback ucb_cb = { &ucb_vtbl };
static DWORD WINAPI ucb_unregister(void *arg)
{
    IXAudio2_UnregisterForCallbacks((IXAudio2 *)arg, &ucb_cb);
    ucb_ret_out = ucb_out;
    ucb_gone = 1;
    ucb_ret = 1;
    return 0;
}
/* SetEffectChain from another thread while the old chain's Process runs */
static volatile LONG sfx_ret, sfx_ret_out;
static IXAudio2SourceVoice *sfx_voice;
static DWORD WINAPI sfx_set(void *arg)
{
    (void)arg;
    sfx_ret_out = IXAudio2SourceVoice_SetEffectChain(sfx_voice, NULL) == S_OK ? lx_out : -1;
    sfx_ret = 1;
    return 0;
}
/* review 238 L1: app code under the engine lock (an XAPO's UnlockForProcess from SetEffectChain) calls
 * UnregisterForCallbacks for an engine callback that runs: the lock is held twice, so waiting would hang
 * the caller and the engine thread for good; it must return */
static volatile LONG rx_unreg, rx_done;
static IXAudio2 *rx_xa;
static void WINAPI rx_unlock(IXAPO *This)
{
    (void)This;
    if (InterlockedExchange(&rx_unreg, 0)) { IXAudio2_UnregisterForCallbacks(rx_xa, &ucb_cb); rx_done = 1; }
}
static IXAPOVtbl rx_vtbl;
static IXAPO rx = { &rx_vtbl };
static DWORD WINAPI rx_set(void *arg)
{
    IXAudio2SourceVoice_SetEffectChain((IXAudio2SourceVoice *)arg, NULL);
    return 0;
}
/* review 238 L2: DestroyVoice while the first effect of a chain runs: the effects after it get no Process */
static volatile LONG nx_calls;
static void WINAPI nx_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    (void)This; (void)ni; (void)no; (void)en;
    InterlockedIncrement(&nx_calls);
    out->ValidFrameCount = in->ValidFrameCount;
}
static IXAPOVtbl nx_vtbl;
static IXAPO nx = { &nx_vtbl };
static volatile LONG nx_ret;
static DWORD WINAPI nx_destroy(void *arg)
{
    IXAudio2SourceVoice_DestroyVoice((IXAudio2SourceVoice *)arg);
    nx_ret = 1;
    return 0;
}
/* a thread that blocks until `ret`, while `out` must not be set before it: checks both, then frees */
static void blocked_until(HANDLE t, volatile LONG *ret, HANDLE ev, volatile LONG *ret_out, const char *what)
{
    Sleep(150);
    if (*ret) printf("FAIL: %s returned while the callback still ran\n", what);
    CHECK(!*ret);
    SetEvent(ev);
    CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0);
    CloseHandle(t);
    if (*ret_out != 1) printf("FAIL: %s returned before the callback did (%ld)\n", what, *ret_out);
    CHECK(*ret && *ret_out == 1);
}

static void test_callbacks_unlocked(IXAudio2 *xa)
{
    InitializeCriticalSection(&cbl_cs);
    lx_vtbl = tap_vtbl;
    lx_vtbl.Process = lx_process;
    cbl_xa = xa;
    IXAudio2SourceVoice *a = NULL, *fx = NULL;
    /* 1. the app-lock pattern with every kind of callback */
    CHECK(IXAudio2_CreateSourceVoice(xa, &a, &life_fmt, 0, 2.0f, &cbl_vcb, NULL, NULL) == S_OK && a);
    if (!a) return;
    cbl_victim = cbl_fed = a;
    for (int i = 0; i < 3; i++) IXAudio2SourceVoice_SubmitSourceBuffer(a, &life_xb, NULL);
    CHECK(IXAudio2SourceVoice_Start(a, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    cbl_run(CBL_PASS_START, "OnVoiceProcessingPassStart");
    cbl_run(CBL_BUF_START, "OnBufferStart");
    cbl_run(CBL_BUF_END, "OnBufferEnd");
    cbl_run(CBL_PASS_END, "OnVoiceProcessingPassEnd");
    cbl_fed = NULL;
    IXAudio2SourceVoice_FlushSourceBuffers(a);
    XAUDIO2_BUFFER loop = life_loop;   /* a short loop: OnLoopEnd every 2.5 ms */
    loop.LoopLength = loop.PlayLength = 120;
    IXAudio2SourceVoice_SubmitSourceBuffer(a, &loop, NULL);
    cbl_run(CBL_LOOP_END, "OnLoopEnd");
    CHECK(IXAudio2_RegisterForCallbacks(xa, &cbl_ecb) == S_OK);
    cbl_run(CBL_ENGINE_START, "OnProcessingPassStart");
    cbl_run(CBL_ENGINE_END, "OnProcessingPassEnd");
    IXAudio2_UnregisterForCallbacks(xa, &cbl_ecb);
    /* an application effect's Process */
    XAUDIO2_EFFECT_DESCRIPTOR d = { (IUnknown *)&lx, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN ch = { 1, &d };
    CHECK(IXAudio2_CreateSourceVoice(xa, &fx, &life_fmt, 0, 2.0f, NULL, NULL, &ch) == S_OK && fx);
    if (fx) {
        IXAudio2SourceVoice_SubmitSourceBuffer(fx, &life_loop, NULL);
        IXAudio2SourceVoice_Start(fx, 0, XAUDIO2_COMMIT_NOW);
        CHECK(wait_for(&lx_calls, 1, 2000));
        cbl_victim = fx;
        cbl_run(CBL_XAPO, "an XAPO's Process");
        /* 4. SetEffectChain from another thread waits for the running Process, and the old effect is out */
        lx_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        lx_in = lx_out = sfx_ret = 0; sfx_ret_out = 0;
        lx_block = 1;
        CHECK(wait_for(&lx_in, 1, 2000));
        sfx_voice = fx;
        HANDLE t = CreateThread(NULL, 0, sfx_set, NULL, 0, NULL);
        float vol = 0;   /* no wait for anything else on that voice */
        CHECK(IXAudio2SourceVoice_SetVolume(fx, 0.75f, XAUDIO2_COMMIT_NOW) == S_OK);
        IXAudio2SourceVoice_GetVolume(fx, &vol);
        CHECK(vol == 0.75f);
        blocked_until(t, &sfx_ret, lx_ev, &sfx_ret_out, "SetEffectChain");
        LONG n = lx_calls;
        CHECK(le_settle(3));
        CHECK(lx_calls == n);
        IXAudio2SourceVoice_DestroyVoice(fx);
        CloseHandle(lx_ev);
    }
    IXAudio2SourceVoice_DestroyVoice(a);

    /* 2. DestroyVoice from another thread while the voice's OnBufferEnd runs */
    for (int round = 0; round < 3; round++) {
        IXAudio2SourceVoice *v = NULL;
        dcb_block = dcb_in = dcb_out = dcb_gone = dcb_after = dcb_ret = dcb_ret_out = 0;
        dcb_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(IXAudio2_CreateSourceVoice(xa, &v, &life_fmt, 0, 2.0f, &dcb_cb, NULL, NULL) == S_OK && v);
        if (!v) break;
        dcb_self = v;
        IXAudio2SourceVoice_SubmitSourceBuffer(v, &life_xb, NULL);
        IXAudio2SourceVoice_SubmitSourceBuffer(v, &life_xb, NULL);
        IXAudio2SourceVoice_Start(v, 0, XAUDIO2_COMMIT_NOW);
        dcb_block = 1;
        CHECK(wait_for(&dcb_in, 1, 2000));
        HANDLE t = CreateThread(NULL, 0, dcb_destroy, v, 0, NULL);
        if (round == 1) {   /* meanwhile: other voices and engine calls do not wait */
            IXAudio2SourceVoice *o = NULL;
            CHECK(IXAudio2_CreateSourceVoice(xa, &o, &life_fmt, 0, 2.0f, NULL, NULL, NULL) == S_OK && o);
            if (o) IXAudio2SourceVoice_DestroyVoice(o);
            CHECK(IXAudio2_CommitChanges(xa, XAUDIO2_COMMIT_ALL) == S_OK);
        }
        blocked_until(t, &dcb_ret, dcb_ev, &dcb_ret_out, "DestroyVoice");
        CHECK(le_settle(3));
        if (dcb_after) printf("FAIL: %ld callbacks after DestroyVoice returned\n", dcb_after);
        CHECK(dcb_after == 0);
        CloseHandle(dcb_ev);
    }

    /* 3. UnregisterForCallbacks from another thread while that engine callback runs */
    ucb_block = ucb_in = ucb_out = ucb_gone = ucb_after = ucb_ret = ucb_ret_out = 0;
    ucb_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(IXAudio2_RegisterForCallbacks(xa, &ucb_cb) == S_OK);
    ucb_block = 1;
    CHECK(wait_for(&ucb_in, 1, 2000));
    HANDLE t = CreateThread(NULL, 0, ucb_unregister, xa, 0, NULL);
    IXAudio2_UnregisterForCallbacks(xa, &cbl_ecb);   /* not registered, and NULL: no wait */
    IXAudio2_UnregisterForCallbacks(xa, NULL);
    blocked_until(t, &ucb_ret, ucb_ev, &ucb_ret_out, "UnregisterForCallbacks");
    CHECK(le_settle(3));
    CHECK(ucb_after == 0);
    CloseHandle(ucb_ev);

    /* 5. the same from app code the engine calls under its lock (held recursively): no wait, no hang */
    rx_vtbl = tap_vtbl;
    rx_vtbl.UnlockForProcess = rx_unlock;
    rx_xa = xa;
    XAUDIO2_EFFECT_DESCRIPTOR rd = { (IUnknown *)&rx, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN rch = { 1, &rd };
    IXAudio2SourceVoice *rv = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &rv, &life_fmt, 0, 2.0f, NULL, NULL, &rch) == S_OK && rv);
    if (rv) {
        ucb_block = ucb_in = ucb_out = ucb_gone = ucb_after = 0;
        rx_unreg = 1; rx_done = 0;
        ucb_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(IXAudio2_RegisterForCallbacks(xa, &ucb_cb) == S_OK);
        ucb_block = 1;
        CHECK(wait_for(&ucb_in, 1, 2000));
        t = CreateThread(NULL, 0, rx_set, rv, 0, NULL);
        if (WaitForSingleObject(t, 2000) != WAIT_OBJECT_0) {   /* the watchdog: a deadlock cannot be undone */
            printf("FAIL: deadlock: UnregisterForCallbacks from UnlockForProcess (engine lock held twice)\n");
            fflush(stdout);
            TerminateProcess(GetCurrentProcess(), 1);
        }
        CloseHandle(t);
        CHECK(rx_done && !rx_unreg);
        SetEvent(ucb_ev);   /* the callback ends; the engine runs on */
        CHECK(wait_for(&ucb_out, 1, 3000));
        ucb_gone = 1;
        CHECK(le_settle(3));
        CHECK(ucb_after == 0);
        XAUDIO2_VOICE_DETAILS vd = { 0 };
        IXAudio2SourceVoice_GetVoiceDetails(rv, &vd);   /* the engine lock is free again */
        CHECK(vd.InputChannels == life_fmt.nChannels);
        IXAudio2SourceVoice_DestroyVoice(rv);
        CloseHandle(ucb_ev);
    }

    /* 6. DestroyVoice from another thread while the first of two effects runs: the second never runs again */
    nx_vtbl = tap_vtbl;
    nx_vtbl.Process = nx_process;
    XAUDIO2_EFFECT_DESCRIPTOR nd[2] = { { (IUnknown *)&lx, TRUE, 2 }, { (IUnknown *)&nx, TRUE, 2 } };
    XAUDIO2_EFFECT_CHAIN nch = { 2, nd };
    IXAudio2SourceVoice *nv = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &nv, &life_fmt, 0, 2.0f, NULL, NULL, &nch) == S_OK && nv);
    if (nv) {
        IXAudio2SourceVoice_SubmitSourceBuffer(nv, &life_loop, NULL);
        IXAudio2SourceVoice_Start(nv, 0, XAUDIO2_COMMIT_NOW);
        CHECK(wait_for(&nx_calls, 2, 2000));   /* the chain runs */
        lx_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        lx_in = lx_out = nx_ret = 0;
        lx_block = 1;
        CHECK(wait_for(&lx_in, 1, 2000));
        LONG n = nx_calls;   /* the second effect of this pass has not run yet */
        t = CreateThread(NULL, 0, nx_destroy, nv, 0, NULL);
        Sleep(100);
        CHECK(!nx_ret);   /* DestroyVoice waits for the running chain */
        SetEvent(lx_ev);
        CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0);
        CloseHandle(t);
        CHECK(nx_ret && lx_out);
        if (nx_calls != n) printf("FAIL: the next effect ran %ld times for a destroyed voice\n", nx_calls - n);
        CHECK(nx_calls == n);
        CloseHandle(lx_ev);
    }
    DeleteCriticalSection(&cbl_cs);
}

/* C4 regression: concurrent SetOutputMatrix/SetChannelVolumes/SetFilterParameters/SetFrequencyRatio
 * (both COMMIT_NOW and deferred opset) + FlushSourceBuffers + DestroyVoice + immediate VirtualFree(pAudioData)
 * under active unlocked DSP mixing, plus >64-float deferred output matrix parity. */
struct dsp3d_ctx {
    IXAudio2 *xa;
    IXAudio2SubmixVoice *sub;
    volatile LONG stop;
    volatile LONG iters;
    volatile LONG errs;
};
static DWORD WINAPI dsp3d_worker(void *arg)
{
    struct dsp3d_ctx *c = (struct dsp3d_ctx *)arg;
    XAUDIO2_SEND_DESCRIPTOR sd = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)c->sub };
    XAUDIO2_VOICE_SENDS sends = { 1, &sd };
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        short *pcm = (short *)VirtualAlloc(NULL, 48000 * 2 * sizeof(short), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!pcm) { InterlockedIncrement(&c->errs); break; }
        for (int i = 0; i < 4800; i++) pcm[i] = (short)((i * 37) & 0x1FFF);
        IXAudio2SourceVoice *v = NULL;
        if (IXAudio2_CreateSourceVoice(c->xa, &v, &life_fmt, XAUDIO2_VOICE_USEFILTER, 4.0f, NULL, &sends, NULL) != S_OK || !v) {
            VirtualFree(pcm, 0, MEM_RELEASE);
            InterlockedIncrement(&c->errs);
            break;
        }
        XAUDIO2_BUFFER b = { 0 };
        b.AudioBytes = 48000 * 2 * sizeof(short);
        b.pAudioData = (const BYTE *)pcm;
        b.LoopCount = XAUDIO2_LOOP_INFINITE;
        IXAudio2SourceVoice_SubmitSourceBuffer(v, &b, NULL);
        IXAudio2SourceVoice_Start(v, 0, XAUDIO2_COMMIT_NOW);
        for (int k = 0; k < 24; k++) {
            float mat[4] = { 0.5f + 0.01f * k, 0.25f, 0.25f, 0.5f - 0.01f * k };
            float cv[2] = { 0.8f, 0.6f };
            XAUDIO2_FILTER_PARAMETERS fp = { LowPassFilter, 0.4f + 0.01f * k, 1.0f };
            UINT32 op = (k & 3) == 0 ? 77u : XAUDIO2_COMMIT_NOW;
            if (IXAudio2SourceVoice_SetOutputMatrix(v, (IXAudio2Voice *)c->sub, 2, 2, mat, op) != S_OK)
                InterlockedIncrement(&c->errs);
            if (IXAudio2SourceVoice_SetChannelVolumes(v, 2, cv, op) != S_OK)
                InterlockedIncrement(&c->errs);
            if (IXAudio2SourceVoice_SetVolume(v, 0.5f, op) != S_OK)
                InterlockedIncrement(&c->errs);
            if (IXAudio2SourceVoice_SetFrequencyRatio(v, 0.9f + 0.02f * (k & 7), op) != S_OK)
                InterlockedIncrement(&c->errs);
            if (IXAudio2SourceVoice_SetFilterParameters(v, &fp, op) != S_OK)
                InterlockedIncrement(&c->errs);
            if (IXAudio2SourceVoice_SetOutputFilterParameters(v, (IXAudio2Voice *)c->sub, &fp, op) != S_OK)
                InterlockedIncrement(&c->errs);
            if (op != XAUDIO2_COMMIT_NOW) IXAudio2_CommitChanges(c->xa, op);
            XAUDIO2_VOICE_STATE st = { 0 };
            IXAudio2SourceVoice_GetState(v, &st, 0);
            if ((k & 7) == 7) Sleep(1);
        }
        IXAudio2SourceVoice_FlushSourceBuffers(v);
        IXAudio2SourceVoice_DestroyVoice(v);
        /* DestroyVoice MUST be synchronous with respect to unlocked DSP decode: immediate unmap catches any UAF */
        VirtualFree(pcm, 0, MEM_RELEASE);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}
static void test_unlocked_dsp_3d_race(IXAudio2 *xa, IXAudio2MasteringVoice *master)
{
    (void)master;
    /* 1. Verify deferred opset >64-float output matrix (9x9 = 81 floats -> Pending::fbig) and COMMIT_NOW */
    IXAudio2SubmixVoice *s9a = NULL, *s9b = NULL;
    CHECK(IXAudio2_CreateSubmixVoice(xa, &s9b, 9, 48000, 0, 2, NULL, NULL) == S_OK && s9b);
    XAUDIO2_SEND_DESCRIPTOR sd9 = { 0, (IXAudio2Voice *)s9b };
    XAUDIO2_VOICE_SENDS sends9 = { 1, &sd9 };
    CHECK(IXAudio2_CreateSubmixVoice(xa, &s9a, 9, 48000, 0, 1, &sends9, NULL) == S_OK && s9a);
    if (s9a && s9b) {
        float m81[81], got81[81];
        for (int i = 0; i < 81; i++) m81[i] = (float)(i + 1) / 100.0f;
        CHECK(IXAudio2SubmixVoice_SetOutputMatrix(s9a, (IXAudio2Voice *)s9b, 9, 9, m81, 55u) == S_OK);
        memset(got81, 0, sizeof got81);
        IXAudio2SubmixVoice_GetOutputMatrix(s9a, (IXAudio2Voice *)s9b, 9, 9, got81);
        CHECK(fabsf(got81[80] - m81[80]) > 0.01f);   /* not committed yet */
        CHECK(IXAudio2_CommitChanges(xa, 55u) == S_OK);
        IXAudio2SubmixVoice_GetOutputMatrix(s9a, (IXAudio2Voice *)s9b, 9, 9, got81);
        CHECK(fabsf(got81[0] - m81[0]) < 1e-5f && fabsf(got81[80] - m81[80]) < 1e-5f);
        m81[0] = 0.77f; m81[80] = 0.33f;
        CHECK(IXAudio2SubmixVoice_SetOutputMatrix(s9a, (IXAudio2Voice *)s9b, 9, 9, m81, XAUDIO2_COMMIT_NOW) == S_OK);
        IXAudio2SubmixVoice_GetOutputMatrix(s9a, (IXAudio2Voice *)s9b, 9, 9, got81);
        CHECK(fabsf(got81[0] - 0.77f) < 1e-5f && fabsf(got81[80] - 0.33f) < 1e-5f);
    }
    if (s9a) IXAudio2SubmixVoice_DestroyVoice(s9a);
    if (s9b) IXAudio2SubmixVoice_DestroyVoice(s9b);

    /* 2. Concurrent 3D updates + DestroyVoice + VirtualFree under active unlocked DSP mixing */
    IXAudio2SubmixVoice *sub = NULL;
    CHECK(IXAudio2_CreateSubmixVoice(xa, &sub, 2, 48000, XAUDIO2_VOICE_USEFILTER, 0, NULL, NULL) == S_OK && sub);
    if (!sub) return;
    struct dsp3d_ctx ctx = { xa, sub, 0, 0, 0 };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, dsp3d_worker, &ctx, 0, NULL);
    Sleep(400);
    InterlockedExchange(&ctx.stop, 1);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 15000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(ctx.errs == 0 && ctx.iters >= 16);
    IXAudio2SubmixVoice_DestroyVoice(sub);
    CHECK(le_settle(2));
}

static void test_lifetime(HMODULE xa_dll)
{
    create_t create = (create_t)GetProcAddress(xa_dll, "XAudio2Create");
    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    audio_hook = mm ? (void *)GetProcAddress(mm, "TitaniaAudioTest") : NULL;
    CHECK(create && audio_hook);
    if (!create) return;
    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *master = NULL;
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;
    CHECK(IXAudio2_RegisterForCallbacks(xa, &le_cb) == S_OK);
    CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && master);
    if (master) {
        test_opset_destroyed(xa, master);
        test_destroy_in_callback(xa);
        test_flush_in_callback(xa);
        test_stress(xa);
        test_unlocked_dsp_3d_race(xa, master);
        test_callbacks_unlocked(xa);
    }
    IXAudio2_Release(xa);
    test_release(create);
    test_graph_in_callback(create);
    test_device_loss(create);
    test_device_loss_release(create);
}

/* Regression for unity-pitch direct decode, dynamic pitch transitions, stereo/mono send matrices,
 * and hoisted SVF / one-pole filter loops. */
static void test_unity_pitch_and_mix(create_t create)
{
    IXAudio2 *xa = NULL;
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;
    XAUDIO2_EFFECT_DESCRIPTOR tapd = { (IUnknown *)&tap, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN tapc = { 1, &tapd };
    IXAudio2MasteringVoice *master = NULL;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, &tapc, AudioCategory_GameEffects) == S_OK && master);
    if (!master) { IXAudio2_Release(xa); return; }

    /* 1. Stereo unity-pitch bit-exact passthrough (identity 2x2 send matrix) */
    WAVEFORMATEX st_fmt = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    IXAudio2SourceVoice *sv = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &sv, &st_fmt, XAUDIO2_VOICE_USEFILTER, 2.0f, &vcb, NULL, NULL) == S_OK && sv);
    if (!sv) { IXAudio2_Release(xa); return; }
    for (int i = 0; i < 4800; i++) {
        src_f[i * 2]     = 0.25f + 0.25f * sinf((float)(2.0 * M_PI * 440.0 * i / 48000.0));
        src_f[i * 2 + 1] = -0.25f + 0.25f * cosf((float)(2.0 * M_PI * 880.0 * i / 48000.0));
    }
    XAUDIO2_BUFFER b = { XAUDIO2_END_OF_STREAM, 4800 * 8, (const BYTE *)src_f, 0, 0, 0, 0, 0, (void *)0x2222 };
    cb_reset();
    tap_start();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(sv, &b, NULL) == S_OK);
    CHECK(IXAudio2SourceVoice_Start(sv, 0, XAUDIO2_COMMIT_NOW) == S_OK);
    CHECK(wait_for(&n_stream, 1, 2000));
    Sleep(30);
    tap_stop();
    int at = first_nonzero(tap_buf, tap_frames, 2);
    CHECK(at >= 0);
    int same = at >= 0;
    for (int i = 0; same && i < 4800 && at + i < tap_frames; i++) {
        if (tap_buf[(at + i) * 2] != src_f[i * 2] || tap_buf[(at + i) * 2 + 1] != src_f[i * 2 + 1]) same = 0;
    }
    CHECK(same);

    /* 2. Stereo diagonal and cross-channel 2x2 matrices */
    for (int i = 0; i < 4800; i++) { src_f[i * 2] = 0.4f; src_f[i * 2 + 1] = 0.8f; }
    float m_cross[4] = { 0.0f, 0.5f, 0.25f, 0.0f };   /* dstL = 0.5*R = 0.4, dstR = 0.25*L = 0.1 */
    CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv, (IXAudio2Voice *)master, 2, 2, m_cross, XAUDIO2_COMMIT_NOW) == S_OK);
    cb_reset(); tap_start();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(sv, &b, NULL) == S_OK);
    CHECK(wait_for(&n_stream, 1, 2000));
    Sleep(30); tap_stop();
    at = first_nonzero(tap_buf, tap_frames, 2);
    CHECK(at >= 0 && at + 1000 < tap_frames);
    if (at >= 0 && at + 1000 < tap_frames) {
        CHECK(fabsf(tap_buf[(at + 500) * 2] - 0.4f) < 1e-5f);
        CHECK(fabsf(tap_buf[(at + 500) * 2 + 1] - 0.1f) < 1e-5f);
    }

    float m_diag[4] = { 0.5f, 0.0f, 0.0f, 0.25f };   /* dstL = 0.2, dstR = 0.2 */
    CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv, (IXAudio2Voice *)master, 2, 2, m_diag, XAUDIO2_COMMIT_NOW) == S_OK);
    cb_reset(); tap_start();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(sv, &b, NULL) == S_OK);
    CHECK(wait_for(&n_stream, 1, 2000));
    Sleep(30); tap_stop();
    at = first_nonzero(tap_buf, tap_frames, 2);
    CHECK(at >= 0 && at + 1000 < tap_frames);
    if (at >= 0 && at + 1000 < tap_frames) {
        CHECK(fabsf(tap_buf[(at + 500) * 2] - 0.2f) < 1e-5f);
        CHECK(fabsf(tap_buf[(at + 500) * 2 + 1] - 0.2f) < 1e-5f);
    }

    /* 3. Dynamic unity -> non-unity -> unity pitch transitions: all samples counted cleanly */
    float m_id[4] = { 1.0f, 0.0f, 0.0f, 1.0f };
    CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv, (IXAudio2Voice *)master, 2, 2, m_id, XAUDIO2_COMMIT_NOW) == S_OK);
    XAUDIO2_BUFFER bp = { 0, 4800 * 8, (const BYTE *)src_f, 0, 0, 0, 0, 0, NULL };
    XAUDIO2_VOICE_STATE st;
    IXAudio2SourceVoice_GetState(sv, &st, 0);
    UINT64 base = st.SamplesPlayed;
    cb_reset();
    for (int k = 0; k < 4; k++) CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(sv, &bp, NULL) == S_OK);
    Sleep(50);
    CHECK(IXAudio2SourceVoice_SetFrequencyRatio(sv, 1.5f, XAUDIO2_COMMIT_NOW) == S_OK);
    Sleep(60);
    CHECK(IXAudio2SourceVoice_SetFrequencyRatio(sv, 1.0f, XAUDIO2_COMMIT_NOW) == S_OK);
    CHECK(wait_for(&n_end, 4, 3000));
    Sleep(40);
    IXAudio2SourceVoice_GetState(sv, &st, 0);
    CHECK(st.SamplesPlayed - base == 4 * 4800);

    /* 4. Hoisted filter types (SVF + one-pole): finite output and expected DC response */
    int ftypes[6] = { LowPassFilter, BandPassFilter, HighPassFilter, NotchFilter, 4 /* LowPassOnePoleFilter */, 5 /* HighPassOnePoleFilter */ };
    for (int ti = 0; ti < 6; ti++) {
        XAUDIO2_FILTER_PARAMETERS fp = { (XAUDIO2_FILTER_TYPE)ftypes[ti], 0.25f, 1.0f };
        CHECK(IXAudio2SourceVoice_SetFilterParameters(sv, &fp, XAUDIO2_COMMIT_NOW) == S_OK);
        cb_reset(); tap_start();
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(sv, &b, NULL) == S_OK);
        CHECK(wait_for(&n_stream, 1, 2000));
        Sleep(25); tap_stop();
        int bad_nan = 0;
        for (int i = 0; i < tap_frames * 2; i++) if (!isfinite(tap_buf[i])) { bad_nan = 1; break; }
        CHECK(!bad_nan && tap_frames >= 4800);
        if (tap_frames >= 4800) {
            float end_l = tap_buf[(tap_frames - 600) * 2];
            if (ftypes[ti] == HighPassFilter || ftypes[ti] == 5 || ftypes[ti] == BandPassFilter)
                CHECK(fabsf(end_l) < 0.05f);   /* DC attenuated */
        }
    }
    IXAudio2SourceVoice_DestroyVoice(sv);

    /* 5. Mono -> stereo send matrix fast path */
    WAVEFORMATEX mo_fmt = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
    IXAudio2SourceVoice *mv = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &mv, &mo_fmt, 0, 2.0f, &vcb, NULL, NULL) == S_OK && mv);
    if (mv) {
        for (int i = 0; i < 4800; i++) src_f[i] = 0.5f;
        float m12[2] = { 0.8f, 0.2f };
        CHECK(IXAudio2SourceVoice_SetOutputMatrix(mv, (IXAudio2Voice *)master, 1, 2, m12, XAUDIO2_COMMIT_NOW) == S_OK);
        XAUDIO2_BUFFER bm = { XAUDIO2_END_OF_STREAM, 4800 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, NULL };
        cb_reset(); tap_start();
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(mv, &bm, NULL) == S_OK);
        CHECK(IXAudio2SourceVoice_Start(mv, 0, XAUDIO2_COMMIT_NOW) == S_OK);
        CHECK(wait_for(&n_stream, 1, 2000));
        Sleep(30); tap_stop();
        at = first_nonzero(tap_buf, tap_frames, 2);
        CHECK(at >= 0 && at + 1000 < tap_frames);
        if (at >= 0 && at + 1000 < tap_frames) {
            CHECK(fabsf(tap_buf[(at + 500) * 2] - 0.4f) < 1e-5f);
            CHECK(fabsf(tap_buf[(at + 500) * 2 + 1] - 0.1f) < 1e-5f);
        }
        IXAudio2SourceVoice_DestroyVoice(mv);
    }
    IXAudio2_Release(xa);
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (argc > 1 && !strcmp(argv[1], "lifetime")) {   /* voices destroyed with work pending, device loss, Release (TITANIA_TEST_HOOKS=1) */
        HMODULE x = LoadLibraryA("xaudio2_9.dll");
        CHECK(x != NULL);
        if (x) test_lifetime(x);
        CoUninitialize();
        if (!fails) printf("XAUDIO2 LIFETIME OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "xwma")) {   /* the FFmpeg-decoded formats (the runner provides xwma.raw) */
        HMODULE x = LoadLibraryA("xaudio2_9.dll");
        CHECK(x != NULL);
        if (x) test_xwma(x);
        CoUninitialize();
        if (!fails) printf("XAUDIO2 XWMA OK\n");
        return fails;
    }
    HMODULE xa = LoadLibraryA("xaudio2_9.dll"), redist = LoadLibraryA("xaudio2_9redist.dll");
    CHECK(xa && redist);
    /* the DirectX runtime's DLLs: no builtin (bug guard: they must not resolve to Titania's 2.9 tables) */
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA("xaudio2_7.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
    CHECK(!LoadLibraryA("x3daudio1_7.dll") && !LoadLibraryA("xapofx1_5.dll"));
    CHECK(!GetProcAddress(xa, "NoSuchExport"));
    cfx_t cfx = xa ? (cfx_t)GetProcAddress(xa, "CreateFX") : NULL;
    CHECK(cfx != NULL);
    if (cfx) test_xapofx(cfx);
    if (xa) test_xaudio29(xa);
    if (xa) test_starve29((create_t)GetProcAddress(xa, "XAudio2Create"));
    if (xa) test_unity_pitch_and_mix((create_t)GetProcAddress(xa, "XAudio2Create"));
    if (xa) test_x3daudio(xa);   /* X3DAudio is part of xaudio2_8/2_9 */
    HMODULE hrtf = LoadLibraryA("hrtfapo.dll");
    CHECK(hrtf != NULL);
    if (hrtf) test_hrtfapo(hrtf, xa ? (create_t)GetProcAddress(xa, "XAudio2Create") : NULL);
    CoUninitialize();
    if (!fails) printf("XAUDIO2 OK\n");
    return fails;
}
