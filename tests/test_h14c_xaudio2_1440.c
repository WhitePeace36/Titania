/* Hunt-14 P2A XAudio2 regression tests (H14C-3, H14C-6, H14C-11, H14C-15, H14C-18):
 *   H14C-3  (P1): SetSourceSampleRate rejects XAUDIO2_VOICE_NOSRC and relocks FX when sends empty
 *   H14C-6  (P1): SEH unwind in build_and_lock_fx / SetOutputVoices / SetEffectChain leaks 0 COM refs & unlocks all XAPOs
 *   H14C-11 (P2): Silent-NULL XAPO input rings out Reverb/FXEcho/FXReverb tails; Reverb/VolumeMeter/HrtfApo/X3DAudio probes & zero speed_of_sound
 *   H14C-15 (P2): CreateMasteringVoice / StartEngine / StopEngine run IAudioClient::Start/Stop off Engine::lock
 *   H14C-18 (P3): XAudio2 engine & voice lifecycle (nothrow allocations & Engine::init checks)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <xaudio2.h>
#include <xapo.h>
#include <math.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
static int g_checks;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { g_fail++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define NEED(c, ...) do { int ok_ = !!(c); CHECK(ok_, __VA_ARGS__); if (!ok_) return; } while (0)

/* ---- VEH + setjmp harness ---- */
static jmp_buf g_jb;
static volatile LONG g_av_armed;
static DWORD g_av_tid;
static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        GetCurrentThreadId() == g_av_tid && g_av_armed) {
        g_av_armed = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#define CATCH_AV(stmt) __extension__({ int av_ = 0; g_av_tid = GetCurrentThreadId(); if (!setjmp(g_jb)) { g_av_armed = 1; stmt; } else { av_ = 1; } g_av_armed = 0; av_; })

/* ---- Custom guest XAPO with refcount, lock tracking, rate checks & fault injection ---- */
typedef struct TestXapo {
    IXAPO x;
    IXAPOParameters p;
    volatile LONG x_refs;
    volatile LONG p_refs;
    volatile LONG locked;
    volatile LONG unlock_calls;
    volatile LONG lock_calls;
    volatile LONG process_calls;
    volatile LONG max_frame_overflows;
    UINT32 locked_rate;
    UINT32 locked_max_frames;
    UINT32 fail_lock_rate;       /* return E_FAIL from LockForProcess at this rate (0xFFFFFFFF = always) */
    UINT32 fault_lock_rate;      /* raise AV in LockForProcess at this rate (0xFFFFFFFF = always) */
    int fault_props;             /* raise AV in GetRegistrationProperties */
    int fault_qi_params;         /* raise AV in QI(IXAPOParameters) */
    int fault_unlock;            /* raise AV in UnlockForProcess (once, then clears) */
} TestXapo;

#define TX_FROM_P(tp) ((TestXapo *)((char *)(tp) - offsetof(TestXapo, p)))

static void trigger_av(void)
{
    volatile int *z = (volatile int *)(uintptr_t)0x10;
    *z = 1;
}

static HRESULT WINAPI tx_qi(IXAPO *t, REFIID iid, void **out)
{
    TestXapo *tx = (TestXapo *)t;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) {
        InterlockedIncrement(&tx->x_refs);
        *out = &tx->x;
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IXAPOParameters)) {
        if (tx->fault_qi_params) trigger_av();
        InterlockedIncrement(&tx->p_refs);
        *out = &tx->p;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tx_addref(IXAPO *t) { return (ULONG)InterlockedIncrement(&((TestXapo *)t)->x_refs); }
static ULONG WINAPI tx_release(IXAPO *t) { return (ULONG)InterlockedDecrement(&((TestXapo *)t)->x_refs); }
static HRESULT WINAPI tx_props(IXAPO *t, XAPO_REGISTRATION_PROPERTIES **pp)
{
    TestXapo *tx = (TestXapo *)t;
    if (tx->fault_props) trigger_av();
    *pp = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof(**pp));
    if (!*pp) return E_OUTOFMEMORY;
    memset(*pp, 0, sizeof(**pp));
    (*pp)->Flags = XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_INPLACE_SUPPORTED;
    (*pp)->MinInputBufferCount = (*pp)->MaxInputBufferCount = 1;
    (*pp)->MinOutputBufferCount = (*pp)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI tx_fmt(IXAPO *t, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{
    (void)t; (void)a; (void)b;
    if (c) *c = NULL;
    return S_OK;
}
static HRESULT WINAPI tx_init(IXAPO *t, const void *d, UINT32 n) { (void)t; (void)d; (void)n; return S_OK; }
static void WINAPI tx_reset(IXAPO *t) { (void)t; }
static HRESULT WINAPI tx_lock(IXAPO *t, UINT32 nin, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in,
                              UINT32 nout, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{
    TestXapo *tx = (TestXapo *)t;
    (void)nin; (void)nout; (void)out;
    UINT32 rate = in && in->pFormat ? in->pFormat->nSamplesPerSec : 0;
    if (tx->fault_lock_rate == 0xFFFFFFFFu || (tx->fault_lock_rate && rate == tx->fault_lock_rate))
        trigger_av();
    if (tx->fail_lock_rate == 0xFFFFFFFFu || (tx->fail_lock_rate && rate == tx->fail_lock_rate))
        return E_FAIL;
    InterlockedIncrement(&tx->lock_calls);
    InterlockedIncrement(&tx->locked);
    tx->locked_rate = rate;
    tx->locked_max_frames = in ? in->MaxFrameCount : 0;
    return S_OK;
}
static void WINAPI tx_unlock(IXAPO *t)
{
    TestXapo *tx = (TestXapo *)t;
    InterlockedIncrement(&tx->unlock_calls);
    InterlockedDecrement(&tx->locked);
    if (tx->fault_unlock) {
        tx->fault_unlock = 0;
        trigger_av();
    }
}
static void WINAPI tx_process(IXAPO *t, UINT32 nin, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                              UINT32 nout, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    TestXapo *tx = (TestXapo *)t;
    (void)nin; (void)nout; (void)en;
    InterlockedIncrement(&tx->process_calls);
    if (in && in->ValidFrameCount > tx->locked_max_frames)
        InterlockedIncrement(&tx->max_frame_overflows);
    if (in && out) {
        out->ValidFrameCount = in->ValidFrameCount;
        out->BufferFlags = in->BufferFlags;
    }
}
static UINT32 WINAPI tx_calc(IXAPO *t, UINT32 n) { (void)t; return n; }

static IXAPOVtbl g_tx_vtbl = {
    tx_qi, tx_addref, tx_release, tx_props, tx_fmt, tx_fmt, tx_init, tx_reset,
    tx_lock, tx_unlock, tx_process, tx_calc, tx_calc
};
static HRESULT WINAPI txp_qi(IXAPOParameters *tp, REFIID iid, void **out) { return tx_qi(&TX_FROM_P(tp)->x, iid, out); }
static ULONG WINAPI txp_addref(IXAPOParameters *tp) { return (ULONG)InterlockedIncrement(&TX_FROM_P(tp)->p_refs); }
static ULONG WINAPI txp_release(IXAPOParameters *tp) { return (ULONG)InterlockedDecrement(&TX_FROM_P(tp)->p_refs); }
static void WINAPI txp_set(IXAPOParameters *tp, const void *d, UINT32 n) { (void)tp; (void)d; (void)n; }
static void WINAPI txp_get(IXAPOParameters *tp, void *d, UINT32 n) { (void)tp; (void)d; (void)n; }
static IXAPOParametersVtbl g_txp_vtbl = { txp_qi, txp_addref, txp_release, txp_set, txp_get };

static void tx_init_obj(TestXapo *tx)
{
    memset(tx, 0, sizeof(*tx));
    tx->x.lpVtbl = &g_tx_vtbl;
    tx->p.lpVtbl = &g_txp_vtbl;
}

/* ---- Pass-stepping engine callback ---- */
static HANDLE g_step_go, g_step_done;
static volatile LONG g_step_free;
static LONGLONG (WINAPI *g_audio_hook)(int);
static void WINAPI ec_start(IXAudio2EngineCallback *t) { (void)t; if (!g_step_free) WaitForSingleObject(g_step_go, INFINITE); }
static void WINAPI ec_end(IXAudio2EngineCallback *t) { (void)t; if (!g_step_free) ReleaseSemaphore(g_step_done, 1, NULL); }
static void WINAPI ec_err(IXAudio2EngineCallback *t, HRESULT h) { (void)t; (void)h; }
static IXAudio2EngineCallbackVtbl g_ec_vtbl = { ec_start, ec_end, ec_err };
static IXAudio2EngineCallback g_ec = { &g_ec_vtbl };

static void step_pass(void)
{
    ReleaseSemaphore(g_step_go, 1, NULL);
    if (g_audio_hook) g_audio_hook(0x30001);
    DWORD w = WaitForSingleObject(g_step_done, 2000);
    CHECK(w == WAIT_OBJECT_0, "engine step timed out (%lu)", (unsigned long)w);
}

/* ---- H14C-3: SetSourceSampleRate NOSRC & FX relock ---- */
static void test_h14c_3(IXAudio2 *xa, IXAudio2MasteringVoice *master)
{
    (void)master;
    WAVEFORMATEX wf48 = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
    IXAudio2SourceVoice *v_nosrc = NULL;
    HRESULT hr = IXAudio2_CreateSourceVoice(xa, &v_nosrc, &wf48, XAUDIO2_VOICE_NOSRC, 2.0f, NULL, NULL, NULL);
    NEED(hr == S_OK && v_nosrc, "H14C-3: create NOSRC source voice hr=0x%08lx", (unsigned long)hr);

    /* NOSRC voice sending to 48000 Hz master: changing rate to 22050 MUST fail */
    hr = IXAudio2SourceVoice_SetSourceSampleRate(v_nosrc, 22050);
    CHECK(hr == XAUDIO2_E_INVALID_CALL, "H14C-3: NOSRC SetSourceSampleRate(22050) -> 0x%08lx (want INVALID_CALL)", (unsigned long)hr);
    XAUDIO2_VOICE_DETAILS vd = { 0 };
    IXAudio2SourceVoice_GetVoiceDetails(v_nosrc, &vd);
    CHECK(vd.InputSampleRate == 48000, "H14C-3: NOSRC rate unchanged (%u)", vd.InputSampleRate);

    /* Same rate on NOSRC is allowed */
    hr = IXAudio2SourceVoice_SetSourceSampleRate(v_nosrc, 48000);
    CHECK(hr == S_OK, "H14C-3: NOSRC SetSourceSampleRate(48000) -> 0x%08lx", (unsigned long)hr);

    /* Detach sends: rate != out_rate(v) on NOSRC MUST still fail */
    XAUDIO2_VOICE_SENDS empty_sends = { 0, NULL };
    CHECK(IXAudio2SourceVoice_SetOutputVoices(v_nosrc, &empty_sends) == S_OK, "H14C-3: detach NOSRC sends");
    hr = IXAudio2SourceVoice_SetSourceSampleRate(v_nosrc, 22050);
    CHECK(hr == XAUDIO2_E_INVALID_CALL, "H14C-3: detached NOSRC SetSourceSampleRate(22050) -> 0x%08lx", (unsigned long)hr);
    IXAudio2SourceVoice_DestroyVoice(v_nosrc);

    /* Source voice at 22050 Hz with empty sends + effect chain: SetSourceSampleRate(96000) must relock FX */
    WAVEFORMATEX wf22 = { WAVE_FORMAT_IEEE_FLOAT, 1, 22050, 22050 * 4, 4, 32, 0 };
    TestXapo fx;
    tx_init_obj(&fx);
    XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&fx.x, TRUE, 1 };
    XAUDIO2_EFFECT_CHAIN ch = { 1, &ed };
    IXAudio2SourceVoice *v = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &v, &wf22, 0, 2.0f, NULL, &empty_sends, &ch);
    NEED(hr == S_OK && v, "H14C-3: create 22050Hz no-send FX voice hr=0x%08lx", (unsigned long)hr);
    CHECK(fx.locked == 1 && fx.locked_rate == 22050, "H14C-3: initial FX lock rate=%u locked=%ld", fx.locked_rate, (long)fx.locked);

    hr = IXAudio2SourceVoice_SetSourceSampleRate(v, 96000);
    CHECK(hr == S_OK, "H14C-3: SetSourceSampleRate(96000) -> 0x%08lx", (unsigned long)hr);
    CHECK(fx.locked == 1 && fx.locked_rate == 96000 && fx.locked_max_frames >= 960,
          "H14C-3: FX relocked at 96000 Hz (rate=%u maxf=%u locked=%ld)", fx.locked_rate, fx.locked_max_frames, (long)fx.locked);

    /* Pump a pass on the started voice to confirm ValidFrameCount never exceeds locked MaxFrameCount */
    static float samples[2048];
    for (int i = 0; i < 2048; i++) samples[i] = 0.25f;
    XAUDIO2_BUFFER buf = { 0 };
    buf.AudioBytes = sizeof(samples);
    buf.pAudioData = (const BYTE *)samples;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(v, &buf, NULL) == S_OK, "H14C-3: submit");
    CHECK(IXAudio2SourceVoice_Start(v, 0, 0) == S_OK, "H14C-3: start");
    step_pass();
    CHECK(fx.process_calls >= 1 && fx.max_frame_overflows == 0,
          "H14C-3: Process calls=%ld overflows=%ld", (long)fx.process_calls, (long)fx.max_frame_overflows);
    CHECK(IXAudio2SourceVoice_Stop(v, 0, 0) == S_OK, "H14C-3: stop");
    CHECK(IXAudio2SourceVoice_FlushSourceBuffers(v) == S_OK, "H14C-3: flush");

    /* Rollback check: when XAPO rejects LockForProcess at 44100 Hz, sample rate and FX lock revert to 96000 Hz */
    fx.fail_lock_rate = 44100;
    hr = IXAudio2SourceVoice_SetSourceSampleRate(v, 44100);
    CHECK(hr == XAUDIO2_E_INVALID_CALL, "H14C-3: failed relock -> 0x%08lx", (unsigned long)hr);
    IXAudio2SourceVoice_GetVoiceDetails(v, &vd);
    CHECK(vd.InputSampleRate == 96000, "H14C-3: rate reverted to 96000 (got %u)", vd.InputSampleRate);
    CHECK(fx.locked == 1 && fx.locked_rate == 96000, "H14C-3: FX restored at 96000 Hz (rate=%u locked=%ld)", fx.locked_rate, (long)fx.locked);

    /* Double-failure rollback check (review #1): when BOTH new rate AND old rollback rate fail LockForProcess,
     * unlocked XAPOs must NOT be installed back into v->fx; fx must be released and never passed to Process(). */
    fx.fail_lock_rate = 0xFFFFFFFFu;
    LONG proc_before = fx.process_calls;
    hr = IXAudio2SourceVoice_SetSourceSampleRate(v, 44100);
    CHECK(hr == XAUDIO2_E_INVALID_CALL, "H14C-3: double-fail relock -> 0x%08lx", (unsigned long)hr);
    CHECK(fx.locked == 0 && fx.x_refs == 0 && fx.p_refs == 0,
          "H14C-3: double-fail released unlocked FX (lk=%ld x=%ld p=%ld)", (long)fx.locked, (long)fx.x_refs, (long)fx.p_refs);
    IXAudio2SourceVoice_GetVoiceDetails(v, &vd);
    CHECK(vd.InputSampleRate == 96000, "H14C-3: double-fail rate reverted to 96000 (got %u)", vd.InputSampleRate);
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(v, &buf, NULL) == S_OK, "H14C-3: post-double-fail submit");
    CHECK(IXAudio2SourceVoice_Start(v, 0, 0) == S_OK, "H14C-3: post-double-fail start");
    step_pass();
    CHECK(fx.process_calls == proc_before, "H14C-3: unlocked FX never called in Process (before=%ld after=%ld)",
          (long)proc_before, (long)fx.process_calls);
    CHECK(IXAudio2SourceVoice_Stop(v, 0, 0) == S_OK, "H14C-3: post-double-fail stop");
    CHECK(IXAudio2SourceVoice_FlushSourceBuffers(v) == S_OK, "H14C-3: post-double-fail flush");

    IXAudio2SourceVoice_DestroyVoice(v);
}

/* ---- H14C-6: SEH unwind ref/lock safety in build_and_lock_fx, SetOutputVoices, SetEffectChain ---- */
static void test_h14c_6(IXAudio2 *xa)
{
    WAVEFORMATEX wf48 = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
    IXAudio2SourceVoice *v = NULL;
    NEED(IXAudio2_CreateSourceVoice(xa, &v, &wf48, 0, 2.0f, NULL, NULL, NULL) == S_OK && v, "H14C-6: create source voice");

    /* 6a-1: SEH unwind inside fx1::GetRegistrationProperties during SetEffectChain -> fx0 and fx1 must NOT leak */
    TestXapo fx0, fx1;
    tx_init_obj(&fx0);
    tx_init_obj(&fx1);
    fx1.fault_props = 1;
    XAUDIO2_EFFECT_DESCRIPTOR eds[2] = { { (IUnknown *)&fx0.x, TRUE, 1 }, { (IUnknown *)&fx1.x, TRUE, 1 } };
    XAUDIO2_EFFECT_CHAIN ch2 = { 2, eds };
    int av = CATCH_AV((void)IXAudio2SourceVoice_SetEffectChain(v, &ch2));
    CHECK(av == 1, "H14C-6a-1: GetRegistrationProperties AV caught");
    CHECK(fx0.x_refs == 0 && fx0.p_refs == 0 && fx0.locked == 0,
          "H14C-6a-1: fx0 no leak (x=%ld p=%ld lk=%ld)", (long)fx0.x_refs, (long)fx0.p_refs, (long)fx0.locked);
    CHECK(fx1.x_refs == 0 && fx1.p_refs == 0 && fx1.locked == 0,
          "H14C-6a-1: fx1 no leak (x=%ld p=%ld lk=%ld)", (long)fx1.x_refs, (long)fx1.p_refs, (long)fx1.locked);

    /* 6a-2: SEH unwind inside fx1::LockForProcess during build_and_lock_fx -> fx0 unlocked & released, fx1 released */
    tx_init_obj(&fx0);
    tx_init_obj(&fx1);
    fx1.fault_lock_rate = 0xFFFFFFFFu;
    av = CATCH_AV((void)IXAudio2SourceVoice_SetEffectChain(v, &ch2));
    CHECK(av == 1, "H14C-6a-2: LockForProcess AV caught");
    CHECK(fx0.x_refs == 0 && fx0.p_refs == 0 && fx0.locked == 0,
          "H14C-6a-2: fx0 unlocked+released (x=%ld p=%ld lk=%ld)", (long)fx0.x_refs, (long)fx0.p_refs, (long)fx0.locked);
    CHECK(fx1.x_refs == 0 && fx1.p_refs == 0 && fx1.locked == 0,
          "H14C-6a-2: fx1 released (x=%ld p=%ld lk=%ld)", (long)fx1.x_refs, (long)fx1.p_refs, (long)fx1.locked);

    /* 6b: SEH unwind during SetOutputVoices rate-change relock -> both FX unlocked & released, lock not leaked */
    IXAudio2SubmixVoice *sub44 = NULL;
    NEED(IXAudio2_CreateSubmixVoice(xa, &sub44, 1, 44100, 0, 0, NULL, NULL) == S_OK && sub44, "H14C-6b: submix 44100");
    tx_init_obj(&fx0);
    tx_init_obj(&fx1);
    CHECK(IXAudio2SourceVoice_SetEffectChain(v, &ch2) == S_OK, "H14C-6b: attach 2 FX");
    CHECK(fx0.locked == 1 && fx1.locked == 1, "H14C-6b: both FX locked");
    fx1.fault_lock_rate = 44100;
    XAUDIO2_SEND_DESCRIPTOR sd44 = { 0, (IXAudio2Voice *)sub44 };
    XAUDIO2_VOICE_SENDS vs44 = { 1, &sd44 };
    av = CATCH_AV((void)IXAudio2SourceVoice_SetOutputVoices(v, &vs44));
    CHECK(av == 1, "H14C-6b: SetOutputVoices relock AV caught");
    CHECK(fx0.x_refs == 0 && fx0.p_refs == 0 && fx0.locked == 0,
          "H14C-6b: fx0 unlocked+released (x=%ld p=%ld lk=%ld)", (long)fx0.x_refs, (long)fx0.p_refs, (long)fx0.locked);
    CHECK(fx1.x_refs == 0 && fx1.p_refs == 0 && fx1.locked == 0,
          "H14C-6b: fx1 unlocked+released (x=%ld p=%ld lk=%ld)", (long)fx1.x_refs, (long)fx1.p_refs, (long)fx1.locked);

    /* 6c: SEH unwind during SetEffectChain(NULL) release of old_fx[0]::UnlockForProcess -> old_fx[0] & old_fx[1] released, no double unlock */
    tx_init_obj(&fx0);
    tx_init_obj(&fx1);
    CHECK(IXAudio2SourceVoice_SetEffectChain(v, &ch2) == S_OK, "H14C-6c: attach 2 FX");
    fx0.fault_unlock = 1;
    av = CATCH_AV((void)IXAudio2SourceVoice_SetEffectChain(v, NULL));
    CHECK(av == 1, "H14C-6c: old_fx[0] UnlockForProcess AV caught");
    CHECK(fx0.unlock_calls == 1 && fx0.locked == 0 && fx0.x_refs == 0 && fx0.p_refs == 0,
          "H14C-6c: fx0 single unlock & released (unlk=%ld lk=%ld x=%ld p=%ld)",
          (long)fx0.unlock_calls, (long)fx0.locked, (long)fx0.x_refs, (long)fx0.p_refs);
    CHECK(fx1.unlock_calls == 1 && fx1.locked == 0 && fx1.x_refs == 0 && fx1.p_refs == 0,
          "H14C-6c: fx1 unlocked & released (unlk=%ld lk=%ld x=%ld p=%ld)",
          (long)fx1.unlock_calls, (long)fx1.locked, (long)fx1.x_refs, (long)fx1.p_refs);

    /* 6d: SEH unwind during CreateSourceVoice build_and_lock_fx -> fx0 & fx1 released, no leak */
    tx_init_obj(&fx0);
    tx_init_obj(&fx1);
    fx1.fault_lock_rate = 0xFFFFFFFFu;
    IXAudio2SourceVoice *v_fail = (IXAudio2SourceVoice *)(uintptr_t)0xdead;
    av = CATCH_AV((void)IXAudio2_CreateSourceVoice(xa, &v_fail, &wf48, 0, 2.0f, NULL, NULL, &ch2));
    CHECK(av == 1 && v_fail == NULL, "H14C-6d: CreateSourceVoice build_and_lock_fx AV caught (out=%p)", (void *)v_fail);
    CHECK(fx0.x_refs == 0 && fx0.p_refs == 0 && fx0.locked == 0,
          "H14C-6d: fx0 unlocked+released (x=%ld p=%ld lk=%ld)", (long)fx0.x_refs, (long)fx0.p_refs, (long)fx0.locked);
    CHECK(fx1.x_refs == 0 && fx1.p_refs == 0 && fx1.locked == 0,
          "H14C-6d: fx1 released (x=%ld p=%ld lk=%ld)", (long)fx1.x_refs, (long)fx1.p_refs, (long)fx1.locked);

    /* 6e: SEH unwind during DestroyVoice when fx0::UnlockForProcess faults (review #2) -> both fx0 & fx1 unlocked & released */
    {
        IXAudio2SourceVoice *v2 = NULL;
        tx_init_obj(&fx0);
        tx_init_obj(&fx1);
        NEED(IXAudio2_CreateSourceVoice(xa, &v2, &wf48, 0, 2.0f, NULL, NULL, &ch2) == S_OK && v2, "H14C-6e: create 2-FX voice");
        fx0.fault_unlock = 1;
        av = CATCH_AV(IXAudio2SourceVoice_DestroyVoice(v2));
        CHECK(av == 1, "H14C-6e: DestroyVoice UnlockForProcess AV caught");
        CHECK(fx0.unlock_calls == 1 && fx0.locked == 0 && fx0.x_refs == 0 && fx0.p_refs == 0,
              "H14C-6e: fx0 single unlock & released (unlk=%ld lk=%ld x=%ld p=%ld)",
              (long)fx0.unlock_calls, (long)fx0.locked, (long)fx0.x_refs, (long)fx0.p_refs);
        CHECK(fx1.unlock_calls == 1 && fx1.locked == 0 && fx1.x_refs == 0 && fx1.p_refs == 0,
              "H14C-6e: fx1 unlocked & released (unlk=%ld lk=%ld x=%ld p=%ld)",
              (long)fx1.unlock_calls, (long)fx1.locked, (long)fx1.x_refs, (long)fx1.p_refs);
    }

    IXAudio2SourceVoice_DestroyVoice(v);
    IXAudio2SubmixVoice_DestroyVoice(sub44);
}

/* ---- H14C-11: Silent-NULL XAPO tails, probes & X3DAudio zero speed_of_sound ---- */
DEFINE_GUID(CLSID_FXEcho_, 0x5039D740, 0xF736, 0x449A, 0x84, 0xD3, 0xA5, 0x62, 0x02, 0x55, 0x7B, 0x87);
DEFINE_GUID(CLSID_FXReverb_, 0x7D9ACA56, 0xCB68, 0x4807, 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96);
DEFINE_GUID(IID_IXAPOHrtfParameters_, 0x15b3cd66, 0xe9de, 0x4464, 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55);

#pragma pack(push, 1)
typedef struct { float *pPeakLevels; float *pRMSLevels; UINT32 ChannelCount; } VM_LEVELS;
#pragma pack(pop)
typedef struct { float WetDryMix, Feedback, Delay; } FXECHO_P;
typedef struct { float x, y, z; } X3DVEC_;
typedef struct {
    X3DVEC_ OrientFront, OrientTop, Position, Velocity;
    void *pCone;
} X3DLISTENER_;
typedef struct {
    void *pCone;
    X3DVEC_ OrientFront, OrientTop, Position, Velocity;
    float InnerRadius, InnerRadiusAngle;
    UINT32 ChannelCount;
    float ChannelRadius;
    float *pChannelAzimuths;
    void *pVolumeCurve, *pLFECurve, *pLPFDirectCurve, *pLPFReverbCurve, *pReverbCurve;
    float CurveDistanceScaler, DopplerScaler;
} X3DEMITTER_;
typedef struct {
    float *pMatrixCoefficients, *pDelayTimes;
    UINT32 SrcChannelCount, DstChannelCount;
    float LPFDirectCoefficient, LPFReverbCoefficient, ReverbLevel, DopplerFactor,
          EmitterToListenerAngle, EmitterToListenerDistance,
          EmitterVelocityComponent, ListenerVelocityComponent;
} X3DDSP_;
typedef struct { float x, y, z; } HRTF_POS_;
typedef struct { float element[9]; } HRTF_ORI_;
typedef struct { void *distanceDecay; void *directivity; } HRTF_INIT_;
typedef struct IHrtfParams_ {
    const struct {
        HRESULT (WINAPI *QueryInterface)(struct IHrtfParams_ *, REFIID, void **);
        ULONG (WINAPI *AddRef)(struct IHrtfParams_ *);
        ULONG (WINAPI *Release)(struct IHrtfParams_ *);
        HRESULT (WINAPI *SetSourcePosition)(struct IHrtfParams_ *, const HRTF_POS_ *);
        HRESULT (WINAPI *SetSourceOrientation)(struct IHrtfParams_ *, const HRTF_ORI_ *);
        HRESULT (WINAPI *SetSourceGain)(struct IHrtfParams_ *, float);
        HRESULT (WINAPI *SetEnvironment)(struct IHrtfParams_ *, int);
    } *lpVtbl;
} IHrtfParams_;

static void test_h14c_11(HMODULE xa9, BYTE *bad)
{
    HRESULT (WINAPI *pCreateReverb)(IUnknown **) = (void *)GetProcAddress(xa9, "CreateAudioReverb");
    HRESULT (WINAPI *pCreateVM)(IUnknown **) = (void *)GetProcAddress(xa9, "CreateAudioVolumeMeter");
    HRESULT (__cdecl *pCreateFX)(REFCLSID, IUnknown **, const void *, UINT32) = (void *)GetProcAddress(xa9, "CreateFX");
    HRESULT (__cdecl *pX3DInit)(UINT32, float, BYTE *) = (void *)GetProcAddress(xa9, "X3DAudioInitialize");
    void (__cdecl *pX3DCalc)(const BYTE *, const X3DLISTENER_ *, const X3DEMITTER_ *, UINT32, X3DDSP_ *) = (void *)GetProcAddress(xa9, "X3DAudioCalculate");
    NEED(pCreateReverb && pCreateVM && pCreateFX && pX3DInit && pX3DCalc, "H14C-11: xaudio2_9 FX/X3D exports");

    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 512 };
    static float impulse[512 * 2], outbuf[512 * 2];

    /* 11a-1: Reverb silent-NULL input rings out tail + bad pointer probing */
    IUnknown *u = NULL;
    IXAPO *x = NULL;
    NEED(pCreateReverb(&u) == S_OK && IUnknown_QueryInterface(u, &IID_IXAPO, (void **)&x) == S_OK, "H14C-11a: CreateAudioReverb");
    NEED(IXAPO_LockForProcess(x, 1, &lp, 1, &lp) == S_OK, "H14C-11a: Reverb LockForProcess");
    memset(impulse, 0, sizeof(impulse));
    for (int i = 0; i < 64; i++) impulse[2 * i] = impulse[2 * i + 1] = 0.8f;
    XAPO_PROCESS_BUFFER_PARAMETERS in_p = { impulse, XAPO_BUFFER_VALID, 512 };
    XAPO_PROCESS_BUFFER_PARAMETERS out_p = { outbuf, XAPO_BUFFER_VALID, 512 };
    IXAPO_Process(x, 1, &in_p, 1, &out_p, TRUE);

    float max_tail = 0.0f;
    for (int blk = 0; blk < 6; blk++) {
        memset(outbuf, 0, sizeof(outbuf));
        XAPO_PROCESS_BUFFER_PARAMETERS sil_in = { NULL, XAPO_BUFFER_SILENT, 512 };
        out_p.pBuffer = outbuf; out_p.BufferFlags = XAPO_BUFFER_SILENT; out_p.ValidFrameCount = 0;
        int av = CATCH_AV(IXAPO_Process(x, 1, &sil_in, 1, &out_p, TRUE));
        CHECK(!av, "H14C-11a: Reverb silent-NULL no AV");
        CHECK(out_p.ValidFrameCount == 512 && out_p.BufferFlags == XAPO_BUFFER_VALID,
              "H14C-11a: Reverb silent-NULL out frames=%u flags=%u", out_p.ValidFrameCount, out_p.BufferFlags);
        for (int i = 0; i < 512 * 2; i++) if (fabsf(outbuf[i]) > max_tail) max_tail = fabsf(outbuf[i]);
    }
    CHECK(max_tail > 1e-4f, "H14C-11a: Reverb tail rang out on silent-NULL (peak=%g)", max_tail);

    /* 11b: Reverb::Process probes bad in/out/pBuffer cleanly without AV */
    {
        XAPO_PROCESS_BUFFER_PARAMETERS bad_in = { bad, XAPO_BUFFER_VALID, 64 };
        XAPO_PROCESS_BUFFER_PARAMETERS bad_out = { bad, XAPO_BUFFER_VALID, 64 };
        CHECK(!CATCH_AV(IXAPO_Process(x, 1, (XAPO_PROCESS_BUFFER_PARAMETERS *)bad, 1, &out_p, TRUE)), "H14C-11b: Reverb bad in");
        CHECK(!CATCH_AV(IXAPO_Process(x, 1, &in_p, 1, (XAPO_PROCESS_BUFFER_PARAMETERS *)bad, TRUE)), "H14C-11b: Reverb bad out");
        CHECK(!CATCH_AV(IXAPO_Process(x, 1, &bad_in, 1, &out_p, TRUE)), "H14C-11b: Reverb bad in.pBuffer");
        CHECK(!CATCH_AV(IXAPO_Process(x, 1, &in_p, 1, &bad_out, TRUE)), "H14C-11b: Reverb bad out.pBuffer");
    }
    IXAPO_Release(x);
    IUnknown_Release(u);

    /* 11a-2: FXEcho silent-NULL input rings out echo tail */
    u = NULL; x = NULL;
    NEED(pCreateFX(&CLSID_FXEcho_, &u, NULL, 0) == S_OK && IUnknown_QueryInterface(u, &IID_IXAPO, (void **)&x) == S_OK, "H14C-11a: CreateFX(FXEcho)");
    IXAPOParameters *xp = NULL;
    NEED(IUnknown_QueryInterface(u, &IID_IXAPOParameters, (void **)&xp) == S_OK, "H14C-11a: FXEcho params");
    FXECHO_P ep = { 1.0f, 0.5f, 5.0f };   /* 5 ms delay = 240 frames @ 48 kHz */
    IXAPOParameters_SetParameters(xp, &ep, sizeof(ep));
    NEED(IXAPO_LockForProcess(x, 1, &lp, 1, &lp) == S_OK, "H14C-11a: FXEcho LockForProcess");
    memset(impulse, 0, sizeof(impulse));
    for (int i = 0; i < 64; i++) impulse[2 * i] = impulse[2 * i + 1] = 0.8f;
    in_p.pBuffer = impulse; in_p.BufferFlags = XAPO_BUFFER_VALID; in_p.ValidFrameCount = 128;
    out_p.pBuffer = outbuf; out_p.BufferFlags = XAPO_BUFFER_VALID; out_p.ValidFrameCount = 128;
    IXAPO_Process(x, 1, &in_p, 1, &out_p, TRUE);

    max_tail = 0.0f;
    for (int blk = 0; blk < 4; blk++) {
        memset(outbuf, 0, sizeof(outbuf));
        XAPO_PROCESS_BUFFER_PARAMETERS sil_in = { NULL, XAPO_BUFFER_SILENT, 128 };
        out_p.pBuffer = outbuf; out_p.BufferFlags = XAPO_BUFFER_SILENT; out_p.ValidFrameCount = 0;
        int av = CATCH_AV(IXAPO_Process(x, 1, &sil_in, 1, &out_p, TRUE));
        CHECK(!av, "H14C-11a: FXEcho silent-NULL no AV");
        CHECK(out_p.ValidFrameCount == 128 && out_p.BufferFlags == XAPO_BUFFER_VALID,
              "H14C-11a: FXEcho silent-NULL out frames=%u flags=%u", out_p.ValidFrameCount, out_p.BufferFlags);
        for (int i = 0; i < 128 * 2; i++) if (fabsf(outbuf[i]) > max_tail) max_tail = fabsf(outbuf[i]);
    }
    CHECK(max_tail > 0.5f, "H14C-11a: FXEcho tail rang out on silent-NULL (peak=%g)", max_tail);
    IXAPOParameters_Release(xp);
    IXAPO_Release(x);
    IUnknown_Release(u);

    /* 11a-3: FXReverb silent-NULL input rings out reverb tail */
    u = NULL; x = NULL;
    NEED(pCreateFX(&CLSID_FXReverb_, &u, NULL, 0) == S_OK && IUnknown_QueryInterface(u, &IID_IXAPO, (void **)&x) == S_OK, "H14C-11a: CreateFX(FXReverb)");
    NEED(IXAPO_LockForProcess(x, 1, &lp, 1, &lp) == S_OK, "H14C-11a: FXReverb LockForProcess");
    memset(impulse, 0, sizeof(impulse));
    for (int i = 0; i < 64; i++) impulse[2 * i] = impulse[2 * i + 1] = 0.8f;
    in_p.pBuffer = impulse; in_p.BufferFlags = XAPO_BUFFER_VALID; in_p.ValidFrameCount = 512;
    out_p.pBuffer = outbuf; out_p.BufferFlags = XAPO_BUFFER_VALID; out_p.ValidFrameCount = 512;
    IXAPO_Process(x, 1, &in_p, 1, &out_p, TRUE);
    max_tail = 0.0f;
    for (int blk = 0; blk < 6; blk++) {
        memset(outbuf, 0, sizeof(outbuf));
        XAPO_PROCESS_BUFFER_PARAMETERS sil_in = { NULL, XAPO_BUFFER_SILENT, 512 };
        out_p.pBuffer = outbuf; out_p.BufferFlags = XAPO_BUFFER_SILENT; out_p.ValidFrameCount = 0;
        CHECK(!CATCH_AV(IXAPO_Process(x, 1, &sil_in, 1, &out_p, TRUE)), "H14C-11a: FXReverb silent-NULL no AV");
        CHECK(out_p.ValidFrameCount == 512 && out_p.BufferFlags == XAPO_BUFFER_VALID,
              "H14C-11a: FXReverb silent-NULL out frames=%u flags=%u", out_p.ValidFrameCount, out_p.BufferFlags);
        for (int i = 0; i < 512 * 2; i++) if (fabsf(outbuf[i]) > max_tail) max_tail = fabsf(outbuf[i]);
    }
    CHECK(max_tail > 1e-4f, "H14C-11a: FXReverb tail rang out on silent-NULL (peak=%g)", max_tail);
    IXAPO_Release(x);
    IUnknown_Release(u);

    /* 11c: VolumeMeter::GetParameters probes nested pPeakLevels / pRMSLevels cleanly */
    u = NULL; x = NULL; xp = NULL;
    NEED(pCreateVM(&u) == S_OK && IUnknown_QueryInterface(u, &IID_IXAPO, (void **)&x) == S_OK &&
         IUnknown_QueryInterface(u, &IID_IXAPOParameters, (void **)&xp) == S_OK, "H14C-11c: VolumeMeter");
    NEED(IXAPO_LockForProcess(x, 1, &lp, 1, &lp) == S_OK, "H14C-11c: VolumeMeter LockForProcess");
    for (int i = 0; i < 128 * 2; i++) impulse[i] = 0.5f;
    in_p.pBuffer = impulse; in_p.BufferFlags = XAPO_BUFFER_VALID; in_p.ValidFrameCount = 128;
    out_p.pBuffer = impulse; out_p.BufferFlags = XAPO_BUFFER_VALID; out_p.ValidFrameCount = 128;
    IXAPO_Process(x, 1, &in_p, 1, &out_p, TRUE);
    float rms[2] = { -1.0f, -1.0f };
    VM_LEVELS lv = { (float *)bad, rms, 2 };
    CHECK(!CATCH_AV(IXAPOParameters_GetParameters(xp, &lv, sizeof(lv))), "H14C-11c: VolumeMeter bad pPeakLevels no AV");
    CHECK(fabsf(rms[0] - 0.5f) < 1e-4f && fabsf(rms[1] - 0.5f) < 1e-4f, "H14C-11c: VolumeMeter valid pRMSLevels still written (%g %g)", rms[0], rms[1]);
    CHECK(!CATCH_AV(IXAPOParameters_GetParameters(xp, bad, sizeof(lv))), "H14C-11c: VolumeMeter bad struct no AV");
    IXAPOParameters_Release(xp);
    IXAPO_Release(x);
    IUnknown_Release(u);

    /* 11d: HrtfApo probes */
    HMODULE ha = LoadLibraryA("hrtfapo.dll");
    HRESULT (WINAPI *pCreateHrtf)(const HRTF_INIT_ *, IXAPO **) = ha ? (void *)GetProcAddress(ha, "CreateHrtfApo") : NULL;
    NEED(pCreateHrtf != NULL, "H14C-11d: CreateHrtfApo export");
    {
        IXAPO *h = NULL;
        HRESULT hr = S_OK;
        CHECK(!CATCH_AV(hr = pCreateHrtf((const HRTF_INIT_ *)bad, &h)) && hr == E_POINTER && !h, "H14C-11d: CreateHrtfApo bad init -> 0x%08lx", (unsigned long)hr);
        HRTF_INIT_ hi_dd = { bad, NULL };
        CHECK(!CATCH_AV(hr = pCreateHrtf(&hi_dd, &h)) && hr == E_POINTER && !h, "H14C-11d: CreateHrtfApo bad distanceDecay -> 0x%08lx", (unsigned long)hr);
        HRTF_INIT_ hi_dir = { NULL, bad };
        CHECK(!CATCH_AV(hr = pCreateHrtf(&hi_dir, &h)) && hr == E_POINTER && !h, "H14C-11d: CreateHrtfApo bad directivity -> 0x%08lx", (unsigned long)hr);
        CHECK(!CATCH_AV(hr = pCreateHrtf(NULL, (IXAPO **)bad)) && hr == E_POINTER, "H14C-11d: CreateHrtfApo bad out -> 0x%08lx", (unsigned long)hr);

        NEED(pCreateHrtf(NULL, &h) == S_OK && h, "H14C-11d: CreateHrtfApo(NULL)");
        IHrtfParams_ *hp = NULL;
        NEED(IXAPO_QueryInterface(h, &IID_IXAPOHrtfParameters_, (void **)&hp) == S_OK && hp, "H14C-11d: QI IXAPOHrtfParameters");
        CHECK(!CATCH_AV(hr = IXAPO_GetRegistrationProperties(h, (XAPO_REGISTRATION_PROPERTIES **)bad)) && hr == E_POINTER,
              "H14C-11d: HrtfApo GetRegistrationProperties bad out -> 0x%08lx", (unsigned long)hr);
        CHECK(!CATCH_AV(hr = IXAPO_IsInputFormatSupported(h, NULL, (WAVEFORMATEX *)bad, NULL)) && hr == E_POINTER,
              "H14C-11d: HrtfApo IsInputFormatSupported bad in -> 0x%08lx", (unsigned long)hr);
        CHECK(!CATCH_AV(hr = IXAPO_LockForProcess(h, 1, (XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *)bad, 1, &lp)) && FAILED(hr),
              "H14C-11d: HrtfApo LockForProcess bad in -> 0x%08lx", (unsigned long)hr);
        CHECK(!CATCH_AV(hr = hp->lpVtbl->SetSourcePosition(hp, (const HRTF_POS_ *)bad)) && hr == E_POINTER,
              "H14C-11d: HrtfApo SetSourcePosition bad -> 0x%08lx", (unsigned long)hr);
        CHECK(!CATCH_AV(hr = hp->lpVtbl->SetSourceOrientation(hp, (const HRTF_ORI_ *)bad)) && hr == E_POINTER,
              "H14C-11d: HrtfApo SetSourceOrientation bad -> 0x%08lx", (unsigned long)hr);
        hp->lpVtbl->Release(hp);
        IXAPO_Release(h);
    }

    /* 11e: X3DAudioInitialize bad handle + X3DAudioCalculate zero speed_of_sound */
    {
        HRESULT hr = S_OK;
        CHECK(!CATCH_AV(hr = pX3DInit(3, 343.0f, bad)) && FAILED(hr), "H14C-11e: X3DAudioInitialize bad handle -> 0x%08lx", (unsigned long)hr);

        struct { UINT32 mask; float speed; UINT32 ch; float rsv[2]; } zhand = { 3, 0.0f, 2, { 0, 0 } };
        X3DLISTENER_ l = { { 0, 0, 1 }, { 0, 1, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, NULL };
        X3DEMITTER_ e;
        memset(&e, 0, sizeof(e));
        e.OrientFront.z = 1.0f; e.OrientTop.y = 1.0f; e.Position.x = 5.0f;
        e.ChannelCount = 1; e.CurveDistanceScaler = 1.0f; e.DopplerScaler = 1.0f;
        float delays[2] = { -1.0f, -1.0f };
        X3DDSP_ dsp;
        memset(&dsp, 0, sizeof(dsp));
        dsp.SrcChannelCount = 1; dsp.DstChannelCount = 2; dsp.pDelayTimes = delays;
        pX3DCalc((const BYTE *)&zhand, &l, &e, 0x02 /* X3D_DELAY */ | 0x20 /* X3D_DOPPLER */, &dsp);
        CHECK(isfinite(delays[0]) && isfinite(delays[1]) && delays[0] == 0.0f && delays[1] == 0.0f,
              "H14C-11e: zero speed_of_sound delay finite=0 (%g, %g)", delays[0], delays[1]);
        CHECK(isfinite(dsp.DopplerFactor) && dsp.DopplerFactor == 1.0f,
              "H14C-11e: zero speed_of_sound doppler=%g", dsp.DopplerFactor);
    }
}

/* ---- H14C-15 & H14C-18: concurrent StartEngine/StopEngine/GetPerformanceData off Engine::lock ---- */
typedef struct { IXAudio2 *xa; volatile LONG stop; volatile LONG ok_ops; } StressCtx;
static DWORD WINAPI perf_thread(void *arg)
{
    StressCtx *sc = (StressCtx *)arg;
    while (!sc->stop) {
        XAUDIO2_PERFORMANCE_DATA pd = { 0 };
        IXAudio2_GetPerformanceData(sc->xa, &pd);
        InterlockedIncrement(&sc->ok_ops);
    }
    return 0;
}
static DWORD WINAPI toggle_thread(void *arg)
{
    StressCtx *sc = (StressCtx *)arg;
    for (int i = 0; i < 10; i++) {
        IXAudio2_StopEngine(sc->xa);
        IXAudio2_StartEngine(sc->xa);
    }
    return 0;
}

static void test_h14c_15_18(IXAudio2 *xa)
{
    g_step_free = 1;
    ReleaseSemaphore(g_step_go, 1, NULL);
    StressCtx sc = { xa, 0, 0 };
    HANDLE t1 = CreateThread(NULL, 0, perf_thread, &sc, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, toggle_thread, &sc, 0, NULL);
    for (int i = 0; i < 10; i++) {
        IXAudio2_StopEngine(xa);
        IXAudio2_StartEngine(xa);
    }
    CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "H14C-15: toggle_thread finished without deadlock");
    sc.stop = 1;
    CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "H14C-15: perf_thread finished without deadlock");
    CHECK(sc.ok_ops > 0, "H14C-15: GetPerformanceData ran concurrently (%ld)", (long)sc.ok_ops);
    CloseHandle(t1);
    CloseHandle(t2);
}

static void run_all(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    BYTE *bad = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    NEED(bad != NULL, "VirtualAlloc bad page");

    HMODULE xa9 = LoadLibraryA("xaudio2_9.dll");
    NEED(xa9 != NULL, "LoadLibraryA(xaudio2_9.dll)");
    HRESULT (WINAPI *pCreate)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR) = (void *)GetProcAddress(xa9, "XAudio2Create");
    g_audio_hook = (void *)GetProcAddress(LoadLibraryA("mmdevapi.dll"), "TitaniaAudioTest");
    NEED(pCreate != NULL, "XAudio2Create export");

    g_step_free = 0;
    g_step_go = CreateSemaphoreA(NULL, 0, 1 << 20, NULL);
    g_step_done = CreateSemaphoreA(NULL, 0, 1 << 20, NULL);

    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *master = NULL;
    if (g_audio_hook) g_audio_hook(0x30001);
    NEED(pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa, "XAudio2Create");
    NEED(IXAudio2_RegisterForCallbacks(xa, &g_ec) == S_OK, "RegisterForCallbacks");
    NEED(IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && master,
         "CreateMasteringVoice");

    test_h14c_3(xa, master);
    test_h14c_6(xa);
    test_h14c_11(xa9, bad);
    test_h14c_15_18(xa);

    IXAudio2_UnregisterForCallbacks(xa, &g_ec);
    IXAudio2_Release(xa);
    CloseHandle(g_step_go);
    CloseHandle(g_step_done);
    VirtualFree(bad, 0, MEM_RELEASE);
    RemoveVectoredExceptionHandler(vh);
    CoUninitialize();
}

int main(void)
{
    run_all();
    if (g_fail) {
        printf("TEST_H14C_XAUDIO2_1440 FAIL (%d failed of %d checks)\n", g_fail, g_checks);
        return 1;
    }
    printf("TEST_H14C_XAUDIO2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
