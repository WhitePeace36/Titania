/* Builtin XAudio2 2.9 and 2.7 and X3DAudio (src/xaudio2.cpp), on the null endpoint (real time).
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
    CHECK(create(NULL, 0, XAUDIO2_DEFAULT_PROCESSOR) == E_POINTER);
    CHECK(create(&xa, 0x80, XAUDIO2_DEFAULT_PROCESSOR) == E_INVALIDARG && !xa);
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

/* ------------------------------------------------------------------ 2.7 through COM */
/* the 2.7 IXAudio2 vtable: three methods more, the device index in CreateMasteringVoice */
typedef struct { WCHAR DeviceID[256], DisplayName[256]; int Role; WAVEFORMATEXTENSIBLE OutputFormat; } XA27_DEVICE_DETAILS;
typedef struct IXAudio27 IXAudio27;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXAudio27 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXAudio27 *);
    ULONG (WINAPI *Release)(IXAudio27 *);
    HRESULT (WINAPI *GetDeviceCount)(IXAudio27 *, UINT32 *);
    HRESULT (WINAPI *GetDeviceDetails)(IXAudio27 *, UINT32, XA27_DEVICE_DETAILS *);
    HRESULT (WINAPI *Initialize)(IXAudio27 *, UINT32, UINT32);
    HRESULT (WINAPI *RegisterForCallbacks)(IXAudio27 *, IXAudio2EngineCallback *);
    void (WINAPI *UnregisterForCallbacks)(IXAudio27 *, IXAudio2EngineCallback *);
    HRESULT (WINAPI *CreateSourceVoice)(IXAudio27 *, IXAudio2SourceVoice **, const WAVEFORMATEX *, UINT32, float, IXAudio2VoiceCallback *,
                                        const XAUDIO2_VOICE_SENDS *, const XAUDIO2_EFFECT_CHAIN *);
    HRESULT (WINAPI *CreateSubmixVoice)(IXAudio27 *, void **, UINT32, UINT32, UINT32, UINT32, const XAUDIO2_VOICE_SENDS *, const XAUDIO2_EFFECT_CHAIN *);
    HRESULT (WINAPI *CreateMasteringVoice)(IXAudio27 *, IXAudio2MasteringVoice **, UINT32, UINT32, UINT32, UINT32, const XAUDIO2_EFFECT_CHAIN *);
    HRESULT (WINAPI *StartEngine)(IXAudio27 *);
    void (WINAPI *StopEngine)(IXAudio27 *);
    HRESULT (WINAPI *CommitChanges)(IXAudio27 *, UINT32);
} IXAudio27Vtbl;
struct IXAudio27 { IXAudio27Vtbl *lpVtbl; };
DEFINE_GUID(CLSID_XAudio27, 0x5a508685, 0xa254, 0x4fba, 0x9b, 0x82, 0x9a, 0x24, 0xb0, 0x03, 0x06, 0xaf);
DEFINE_GUID(IID_IXAudio27, 0x8bcf1f58, 0x9fe7, 0x4583, 0x8a, 0xc6, 0xe2, 0xad, 0xc4, 0x65, 0xc8, 0xbb);

static void test_xaudio27(void)
{
    IXAudio27 *xa = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XAudio27, NULL, CLSCTX_INPROC_SERVER, &IID_IXAudio27, (void **)&xa);
    CHECK(hr == S_OK && xa);
    if (!xa) return;
    UINT32 n = 0;
    XA27_DEVICE_DETAILS dd;
    CHECK(xa->lpVtbl->GetDeviceCount(xa, &n) == S_OK && n >= 1);
    CHECK(xa->lpVtbl->GetDeviceDetails(xa, n, &dd) == E_INVALIDARG);
    CHECK(xa->lpVtbl->GetDeviceDetails(xa, 0, &dd) == S_OK && dd.DeviceID[0] == '{' && dd.DisplayName[0] && dd.OutputFormat.Format.nChannels >= 1);
    IXAudio2MasteringVoice *master = NULL;
    CHECK(xa->lpVtbl->CreateMasteringVoice(xa, &master, 1, 48000, 0, 0, NULL) == XAUDIO2_E_INVALID_CALL);   /* before Initialize */
    CHECK(xa->lpVtbl->Initialize(xa, 0x40, 0) == E_INVALIDARG);
    CHECK(xa->lpVtbl->Initialize(xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK);
    tap_ixapo27 = 1;   /* 2.7 asks effects for IXAPO27 */
    XAUDIO2_EFFECT_DESCRIPTOR tapd = { (IUnknown *)&tap, TRUE, 1 };
    XAUDIO2_EFFECT_CHAIN tapc = { 1, &tapd };
    CHECK(xa->lpVtbl->CreateMasteringVoice(xa, &master, 1, 48000, 0, n, NULL) == E_INVALIDARG);   /* no such device index */
    CHECK(xa->lpVtbl->CreateMasteringVoice(xa, &master, 1, 48000, 0, 0, &tapc) == S_OK && master);
    WAVEFORMATEX f32 = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
    IXAudio2SourceVoice *src = NULL;
    CHECK(xa->lpVtbl->CreateSourceVoice(xa, &src, &f32, 0, 2.0f, &vcb, NULL, NULL) == S_OK);
    UINT32 det[4] = { 9, 9, 9, 0xdead };
    IXAudio2SourceVoice_GetVoiceDetails(src, (XAUDIO2_VOICE_DETAILS *)det);
    CHECK(det[0] == 0 && det[1] == 1 && det[2] == 48000 && det[3] == 0xdead);   /* the 2.7 struct has no ActiveFlags */
    float vols[2] = { 1, 1 };
    CHECK(IXAudio2SourceVoice_SetChannelVolumes(src, 2, vols, 0) == S_OK);   /* 2.7 does not check the count */
    for (int i = 0; i < 4800; i++) src_f[i] = (float)(0.5 * sin(2 * M_PI * 440 * i / 48000.0));
    XAUDIO2_BUFFER b = { XAUDIO2_END_OF_STREAM, 4800 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, NULL };
    cb_reset();
    IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL);
    tap_start();
    IXAudio2SourceVoice_Start(src, 0, 0);
    CHECK(wait_for(&n_stream, 1, 2000));
    tap_stop();
    /* GetState in 2.7 has no flags argument: SamplesPlayed is always filled in. On i386 these calls
     * also check the stack stays balanced (bug: the 2.8 GetState popped one argument more than 2.7
     * callers push; the repeated calls below crashed the 32-bit test) */
    typedef void (WINAPI *getstate27_t)(IXAudio2SourceVoice *, XAUDIO2_VOICE_STATE *);
    XAUDIO2_VOICE_STATE st = { (void *)1, 9, 77 };
    ((getstate27_t)src->lpVtbl->GetState)(src, &st);
    CHECK(st.BuffersQueued == 0 && !st.pCurrentBufferContext && st.SamplesPlayed != 77);
    int at = first_nonzero(tap_buf, tap_frames, 1);
    CHECK(at >= 0 && fabs(goertzel(tap_buf + at, 4000, 1, 440, 48000) - 0.5) < 0.01);
    CHECK(IXAudio2SourceVoice_SetSourceSampleRate(src, 44100) == S_OK);
    CHECK(IXAudio2SourceVoice_SetSourceSampleRate(src, 48000) == S_OK);

    /* a loop that ends before PlayBegin is never reached: 2.7 plays just the play region
     * (bug: it looped back to LoopBegin) */
    XAUDIO2_BUFFER lb = { 0, 4800 * 4, (const BYTE *)src_f, 2400, 0, 0, 2400, 1, NULL };
    cb_reset();
    ((getstate27_t)src->lpVtbl->GetState)(src, &st);
    UINT64 base = st.SamplesPlayed;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &lb, NULL) == S_OK);
    CHECK(wait_for(&n_end, 1, 2000));
    settle();
    ((getstate27_t)src->lpVtbl->GetState)(src, &st);
    CHECK(n_loop == 0 && st.SamplesPlayed - base == 2400);
    /* a loop ending after PlayEnd (refused by 2.8+): to LoopEnd, once round the loop, then PlayEnd */
    lb.PlayBegin = 2400; lb.PlayLength = 480; lb.LoopBegin = 0; lb.LoopLength = 3600; lb.LoopCount = 1;
    cb_reset();
    base = st.SamplesPlayed;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &lb, NULL) == S_OK);
    CHECK(wait_for(&n_end, 1, 2000));
    settle();
    ((getstate27_t)src->lpVtbl->GetState)(src, &st);
    CHECK(n_loop == 1 && st.SamplesPlayed - base == 1200 + 2880);
    IXAudio2SourceVoice_DestroyVoice(src);

    /* 2.7 processes the newest source voice first (Wine's callback-order tests) */
    IXAudio2SourceVoice *older = NULL, *newer = NULL;
    CHECK(xa->lpVtbl->CreateSourceVoice(xa, &older, &f32, 0, 2.0f, &order_cb[0], NULL, NULL) == S_OK);
    CHECK(xa->lpVtbl->CreateSourceVoice(xa, &newer, &f32, 0, 2.0f, &order_cb[1], NULL, NULL) == S_OK);
    XAUDIO2_BUFFER ob = { 0, 4800 * 4, (const BYTE *)src_f, 0, 0, 0, 0, 0, NULL };
    if (older && newer) {
        IXAudio2SourceVoice_SubmitSourceBuffer(older, &ob, NULL);
        IXAudio2SourceVoice_SubmitSourceBuffer(newer, &ob, NULL);
        order_n = 0;
        IXAudio2SourceVoice_Start(older, 0, 9);
        IXAudio2SourceVoice_Start(newer, 0, 9);
        CHECK(xa->lpVtbl->CommitChanges(xa, 9) == S_OK);   /* both start in the same pass */
        DWORD t0 = GetTickCount();
        while (order_n < 8 && GetTickCount() - t0 < 2000) Sleep(5);
        int ok = order_n >= 8;
        for (int i = 0; ok && i < 8; i++) ok = order_log[i] == (i % 2 ? 0 : 1);
        CHECK(ok);
        IXAudio2SourceVoice_DestroyVoice(older);
        IXAudio2SourceVoice_DestroyVoice(newer);
    }

    /* a submix may send to another of its own stage in 2.7 (2.8+ refuse it), without cycles; the
     * sender is mixed first even when it was created later (bug: refused with XAUDIO2_E_INVALID_CALL) */
    IXAudio2SubmixVoice *first = NULL, *second = NULL;
    CHECK(xa->lpVtbl->CreateSubmixVoice(xa, (void **)&first, 1, 48000, 0, 0, NULL, NULL) == S_OK);
    CHECK(xa->lpVtbl->CreateSubmixVoice(xa, (void **)&second, 1, 48000, 0, 0, NULL, NULL) == S_OK);
    if (first && second) {
        XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)first };
        XAUDIO2_VOICE_SENDS to_first = { 1, &sd };
        CHECK(IXAudio2SubmixVoice_SetOutputVoices(second, &to_first) == S_OK);
        sd.pOutputVoice = (IXAudio2Voice *)second;
        CHECK(IXAudio2SubmixVoice_SetOutputVoices(first, &to_first) == XAUDIO2_E_INVALID_CALL);   /* a cycle */
        CHECK(IXAudio2SubmixVoice_SetOutputVoices(second, &to_first) == XAUDIO2_E_INVALID_CALL);   /* to itself */
        sd.pOutputVoice = (IXAudio2Voice *)second;
        XAUDIO2_VOICE_SENDS to_second = { 1, &sd };
        CHECK(xa->lpVtbl->CreateSourceVoice(xa, &src, &f32, 0, 2.0f, &vcb, &to_second, NULL) == S_OK);
        b.Flags = XAUDIO2_END_OF_STREAM;
        cb_reset();
        IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, NULL);
        tap_start();
        IXAudio2SourceVoice_Start(src, 0, 0);
        CHECK(wait_for(&n_stream, 1, 2000));
        settle();
        tap_stop();
        at = first_nonzero(tap_buf, tap_frames, 1);
        CHECK(at >= 0 && fabs(goertzel(tap_buf + at, 4000, 1, 440, 48000) - 0.5) < 0.01);   /* source -> second -> first -> master */
        IXAudio2SourceVoice_DestroyVoice(src);
        IXAudio2SubmixVoice_DestroyVoice(second);
        IXAudio2SubmixVoice_DestroyVoice(first);
    }
    IXAudio2MasteringVoice_DestroyVoice(master);
    tap_ixapo27 = 0;
    xa->lpVtbl->Release(xa);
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

    /* a play region: PlayBegin/PlayLength in decoded samples */
    b.PlayBegin = 2048 * 5; b.PlayLength = 2048 * 4;
    cb_reset();
    tap_start();
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &b, &w) == S_OK);
    CHECK(wait_for(&n_stream, 1, 3000));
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
static void test_xapofx(cfx_t cfx, cfx_t cfx15)
{
    IUnknown *u = (IUnknown *)1;
    IXAPOParameters *par;
    CHECK(cfx(&IID_IUnknown, &u, NULL, 0) == CLASS_E_CLASSNOTAVAILABLE && !u);
    CHECK(cfx(&CLSID_FXEQ, NULL, NULL, 0) == E_POINTER);
    /* the 2.7 CLSIDs through xapofx1_5 */
    static const GUID *const old[4] = { &CLSID_FXEQ27, &CLSID_FXMasteringLimiter27, &CLSID_FXReverb27, &CLSID_FXEcho27 };
    for (int i = 0; i < 4; i++) {
        u = NULL;
        CHECK(cfx15(old[i], &u, NULL, 0) == S_OK && u);
        IUnknown *x27 = NULL;
        CHECK(u && IUnknown_QueryInterface(u, &IID_IXAPO27, (void **)&x27) == S_OK);
        if (x27) IUnknown_Release(x27);
        if (u) IUnknown_Release(u);
    }
    /* xapofx1_x's CreateFX takes two arguments: whatever a caller leaves where 2.8's init data goes is
     * not read (bug: read as FXECHO_INITDATA, FXEcho failed with E_INVALIDARG for two-argument callers) */
    float junk = 0.5f;
    u = NULL;
    CHECK(cfx15(&CLSID_FXEcho27, &u, &junk, 2) == S_OK && u);
    if (u) IUnknown_Release(u);
    u = (IUnknown *)1;
    CHECK(cfx15(&IID_IUnknown, &u, NULL, 0) == CLASS_E_CLASSNOTAVAILABLE && !u);
    CHECK(cfx15(&CLSID_FXEQ27, NULL, NULL, 0) == E_POINTER);
    /* every version's AudioVolumeMeter and AudioReverb: a COM class, and through CreateFX of xapofx1_x
     * and 2.9 (Wine's tests; bug: only 2.7's were registered and CreateFX knew none of them) */
    for (int i = 0; i < 8; i++) {
        const GUID *c[2] = { old_meter[i], old_reverb[i] };
        for (int k = 0; k < 2; k++) {
            IUnknown *x27 = NULL;
            u = NULL;
            CHECK(cfx15(c[k], &u, NULL, 0) == S_OK && u);
            CHECK(u && IUnknown_QueryInterface(u, &IID_IXAPO27, (void **)&x27) == S_OK && x27);
            if (x27) IUnknown_Release(x27);
            CHECK(!u || IUnknown_Release(u) == 0);
            u = NULL;
            CHECK(cfx(c[k], &u, NULL, 0) == S_OK && u);
            if (u) IUnknown_Release(u);
            u = NULL;
            CHECK(CoCreateInstance(c[k], NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == S_OK && u);
            XAPO_REGISTRATION_PROPERTIES *rp = NULL;
            x27 = NULL;
            if (u) IUnknown_QueryInterface(u, &IID_IXAPO27, (void **)&x27);
            CHECK(x27 && IXAPO_GetRegistrationProperties((IXAPO *)x27, &rp) == S_OK && rp && IsEqualGUID(&rp->clsid, c[k]));
            CoTaskMemFree(rp);
            if (x27) IUnknown_Release(x27);
            if (u) IUnknown_Release(u);
        }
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

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (argc > 1 && !strcmp(argv[1], "xwma")) {   /* the FFmpeg-decoded formats (the runner provides xwma.raw) */
        HMODULE x = LoadLibraryA("xaudio2_9.dll");
        CHECK(x != NULL);
        if (x) test_xwma(x);
        CoUninitialize();
        if (!fails) printf("XAUDIO2 XWMA OK\n");
        return fails;
    }
    HMODULE xa = LoadLibraryA("xaudio2_9.dll"), x3d = LoadLibraryA("x3daudio1_7.dll"), redist = LoadLibraryA("xaudio2_9redist.dll");
    CHECK(xa && x3d && redist);
    CHECK(!GetProcAddress(xa, "NoSuchExport"));
    cfx_t cfx15 = (cfx_t)GetProcAddress(LoadLibraryA("xapofx1_5.dll"), "CreateFX"), cfx = xa ? (cfx_t)GetProcAddress(xa, "CreateFX") : NULL;
    CHECK(cfx15 && cfx);
    if (cfx && cfx15) test_xapofx(cfx, cfx15);
    if (xa) test_xaudio29(xa);
    if (xa) test_starve29((create_t)GetProcAddress(xa, "XAudio2Create"));
    test_xaudio27();
    if (x3d) test_x3daudio(x3d);
    CoUninitialize();
    if (!fails) printf("XAUDIO2 OK\n");
    return fails;
}
