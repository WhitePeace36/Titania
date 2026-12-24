/* XAudio2's engine, pass by pass (Wave 1440, XAUDIO-1). One argument runs one part, none runs all but "broken":
 * "broken"   (FFmpeg) buffers of a compressed voice that cannot be decoded, looped for ever or submitted again and again from
 *            OnBufferEnd: the engine goes on, each of them ends once (SND2-1)
 * "sets"     the operations of one CommitChanges call take effect in one pass, also when the call comes in the middle of a pass (SND2-2)
 * "adpcm"    a one-block ADPCM buffer in memory that is used again (SND2-5)
 * "silent"   an effect that answers XAPO_BUFFER_SILENT is not heard, whatever it left in the buffer (SND2-6)
 * "tails"    Stop with XAUDIO2_PLAY_TAILS: the effects of the voice go on (SND2-10)
 * "perf"     the cycles of GetPerformanceData (SND2-9)
 * "filter"   a low-pass filter that is opened and closed again goes on from the sound of now (SND2-17)
 * No real time: the sound server is the mock with its virtual clock, and the engine waits in OnProcessingPassStart for step(). */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmreg.h>
#include <xaudio2.h>
#include <xapo.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define N(a) ((int)(sizeof(a) / sizeof *(a)))
enum { PASS = 480, CH = 3 };   /* frames of a pass, channels of the mastering voice */

/* ---- effects: d in a buffer of its own or in place */
enum fx_kind { TAP, HALF, SILENT, SEEN, ECHO };
struct effect {
    IXAPO x; IXAPOParameters p; enum fx_kind kind; BOOL apart; LONG calls;
    float peak;                        /* SEEN: the loudest input sample of the last pass */
    float line[2 * PASS]; UINT32 at, left;   /* ECHO: two passes late; the samples of a sound that are still to come */
    BOOL mute;                         /* ECHO: says so when there is nothing left */
};
#define EFFECT_P(t) ((struct effect *)((char *)(t) - offsetof(struct effect, p)))
static float g_rec[PASS][CH];          /* what the mastering voice played in the last pass */
static void (*g_set)(void);            /* called by SetParameters */
static HRESULT WINAPI fx_qi(IXAPO *t, REFIID i, void **o)
{
    struct effect *e = (struct effect *)t;
    *o = IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IXAPO) ? (void *)&e->x : IsEqualIID(i, &IID_IXAPOParameters) ? (void *)&e->p : NULL;
    return *o ? S_OK : E_NOINTERFACE;
}
static ULONG WINAPI fx_ref(IXAPO *t) { (void)t; return 1; }
static HRESULT WINAPI fx_props(IXAPO *t, XAPO_REGISTRATION_PROPERTIES **p)
{
    if (!(*p = CoTaskMemAlloc(sizeof **p))) return E_OUTOFMEMORY;
    memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_CHANNELS_MUST_MATCH | (((struct effect *)t)->apart ? 0 : XAPO_FLAG_INPLACE_REQUIRED);
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI fx_fmt(IXAPO *t, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c) { (void)t; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI fx_init(IXAPO *t, const void *d, UINT32 n) { (void)t; (void)d; (void)n; return S_OK; }
static void WINAPI fx_nop(IXAPO *t) { (void)t; }
static HRESULT WINAPI fx_lock(IXAPO *t, UINT32 a, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *b, UINT32 c, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *d) { (void)t; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static void WINAPI fx_process(IXAPO *t, UINT32 a, const XAPO_PROCESS_BUFFER_PARAMETERS *b, UINT32 c, XAPO_PROCESS_BUFFER_PARAMETERS *d, BOOL en)
{
    struct effect *e = (struct effect *)t; const float *s = b->pBuffer; float *o = d->pBuffer; UINT32 n = b->ValidFrameCount, left = e->left;
    (void)a; (void)c;
    e->calls++;
    d->ValidFrameCount = n; d->BufferFlags = XAPO_BUFFER_VALID;
    switch (e->kind) {
    case TAP: memcpy(g_rec, s, min(n, PASS) * sizeof *g_rec); break;
    case HALF: for (UINT32 i = 0; i < n; i++) o[i] = s[i] * (en ? 0.5f : 1.0f); break;
    case SILENT: for (UINT32 i = 0; i < n; i++) o[i] = 0.75f; d->BufferFlags = XAPO_BUFFER_SILENT; break;   /* (rubbish) */
    case SEEN: e->peak = 0; for (UINT32 i = 0; i < n; i++) { e->peak = max(e->peak, fabsf(s[i])); o[i] = s[i]; } break;
    case ECHO:
        for (UINT32 i = 0; i < n; i++) {
            float in = s[i]; o[i] = e->line[e->at]; e->line[e->at] = in; e->at = (e->at + 1) % N(e->line);
            if (in != 0.0f) e->left = N(e->line); else if (e->left) e->left--;
        }
        if (e->mute && !left && !e->left) d->BufferFlags = XAPO_BUFFER_SILENT;
    }
}
static UINT32 WINAPI fx_calc(IXAPO *t, UINT32 n) { (void)t; return n; }
static IXAPOVtbl fx_vtbl = { fx_qi, fx_ref, fx_ref, fx_props, fx_fmt, fx_fmt, fx_init, fx_nop, fx_lock, fx_nop, fx_process, fx_calc, fx_calc };
static HRESULT WINAPI fx_pqi(IXAPOParameters *t, REFIID i, void **o) { return fx_qi(&EFFECT_P(t)->x, i, o); }
static ULONG WINAPI fx_pref(IXAPOParameters *t) { (void)t; return 1; }
static void WINAPI fx_set(IXAPOParameters *t, const void *d, UINT32 n) { (void)t; (void)d; (void)n; if (g_set) g_set(); }
static void WINAPI fx_get(IXAPOParameters *t, void *d, UINT32 n) { (void)t; (void)d; (void)n; }
static IXAPOParametersVtbl fx_pvtbl = { fx_pqi, fx_pref, fx_pref, fx_set, fx_get };
static void fx_new(struct effect *e, enum fx_kind k) { memset(e, 0, sizeof *e); e->x.lpVtbl = &fx_vtbl; e->p.lpVtbl = &fx_pvtbl; e->kind = k; }

/* ---- the engine: one pass for each step() */
static IXAudio2 *g_xa; static IXAudio2MasteringVoice *g_master;
static HANDLE g_go, g_done;
static volatile LONG g_free;
static LONGLONG (WINAPI *g_hook)(int);
static void WINAPI ec_start(IXAudio2EngineCallback *t) { (void)t; if (!g_free) WaitForSingleObject(g_go, INFINITE); }
static void WINAPI ec_end(IXAudio2EngineCallback *t) { (void)t; if (!g_free) ReleaseSemaphore(g_done, 1, NULL); }
static void WINAPI ec_err(IXAudio2EngineCallback *t, HRESULT h) { (void)t; (void)h; }
static IXAudio2EngineCallbackVtbl ec_vtbl = { ec_start, ec_end, ec_err };
static IXAudio2EngineCallback g_ec = { &ec_vtbl };
static BOOL engine(void)
{
    static struct effect tap;
    HRESULT (WINAPI *create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR) = (void *)GetProcAddress(LoadLibraryA("xaudio2_9.dll"), "XAudio2Create");
    g_hook = (void *)GetProcAddress(LoadLibraryA("mmdevapi.dll"), "TitaniaAudioTest");
    CoInitializeEx(NULL, 0);
    fx_new(&tap, TAP);
    XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&tap.x, TRUE, CH }; XAUDIO2_EFFECT_CHAIN ch = { 1, &ed };
    g_free = 0; g_go = CreateSemaphoreA(NULL, 0, 1 << 30, NULL); g_done = CreateSemaphoreA(NULL, 0, 1 << 30, NULL);
    BOOL ok = create && g_hook && !g_hook(0x30001) && !create(&g_xa, 0, 1) && !IXAudio2_RegisterForCallbacks(g_xa, &g_ec)
              && !IXAudio2_CreateMasteringVoice(g_xa, &g_master, CH, 48000, 0, NULL, &ch, AudioCategory_GameEffects);
    CHECK(ok, "no engine (TITANIA_TEST_HOOKS=1, TITANIA_TEST_AUDIO_MOCK=480)");
    return ok;
}
static void engine_end(void)
{
    g_free = 1; ReleaseSemaphore(g_go, 1, NULL);
    IXAudio2_Release(g_xa);
    CloseHandle(g_go); CloseHandle(g_done);
}
/* one pass; one that does not end within 2 s hangs: the lock of the engine may be gone, only the end of the process is left */
static void step(int n)
{
    while (n--) {
        ULONGLONG t0 = GetTickCount64();
        ReleaseSemaphore(g_go, 1, NULL);
        g_hook(0x40000 + 10000);
        while (WaitForSingleObject(g_done, 1)) {
            if (GetTickCount64() - t0 > 2000) { printf("FAIL: the engine does not come out of a pass\n"); TerminateProcess(GetCurrentProcess(), 1); }
            g_hook(0x40000 + 10000);
        }
    }
}
static float peak(int c) { float p = 0; for (int i = 0; i < PASS; i++) p = max(p, fabsf(g_rec[i][c])); return p; }
static int differs(int a, int b) { for (int i = 0; i < PASS; i++) if (memcmp(&g_rec[i][a], &g_rec[i][b], sizeof(float))) return i; return -1; }

/* ---- voices: mono, 48000 Hz, each heard on a channel of its own */
struct cb { IXAudio2VoiceCallback x; LONG ends, loops, errors; void (*pass)(void), (*end)(struct cb *); };
static void WINAPI vc_pass(IXAudio2VoiceCallback *t, UINT32 n) { struct cb *c = (struct cb *)t; void (*f)(void) = c->pass; (void)n; c->pass = NULL; if (f) f(); }
static void WINAPI vc_v(IXAudio2VoiceCallback *t) { (void)t; }
static void WINAPI vc_p(IXAudio2VoiceCallback *t, void *p) { (void)t; (void)p; }
static void WINAPI vc_end(IXAudio2VoiceCallback *t, void *p) { struct cb *c = (struct cb *)t; (void)p; c->ends++; if (c->end) c->end(c); }
static void WINAPI vc_loop(IXAudio2VoiceCallback *t, void *p) { (void)p; ((struct cb *)t)->loops++; }
static void WINAPI vc_err(IXAudio2VoiceCallback *t, void *p, HRESULT h) { (void)p; (void)h; ((struct cb *)t)->errors++; }
static IXAudio2VoiceCallbackVtbl vc_vtbl = { vc_pass, vc_v, vc_v, vc_p, vc_end, vc_loop, vc_err };
static const WAVEFORMATEX mono = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
static const XAUDIO2_FILTER_PARAMETERS g_open = { LowPassFilter, 1.0f, 1.0f };   /* the default: no filter */
static float g_ramp[48000];            /* no two samples of a pass alike */
static IXAudio2SourceVoice *voice(int c, const WAVEFORMATEX *wf, UINT32 flags, struct cb *cb, struct effect *fx, int nfx)
{
    IXAudio2SourceVoice *v = NULL; float m[2 * CH] = { 0 };
    XAUDIO2_EFFECT_DESCRIPTOR ed[4]; XAUDIO2_EFFECT_CHAIN ch = { nfx, ed };
    XAUDIO2_SEND_DESCRIPTOR sd = { flags & XAUDIO2_VOICE_USEFILTER ? XAUDIO2_SEND_USEFILTER : 0, (IXAudio2Voice *)g_master }; XAUDIO2_VOICE_SENDS sends = { 1, &sd };
    for (int i = 0; i < nfx; i++) ed[i] = (XAUDIO2_EFFECT_DESCRIPTOR){ (IUnknown *)&fx[i].x, TRUE, 1 };
    if (cb) cb->x.lpVtbl = &vc_vtbl;
    HRESULT hr = IXAudio2_CreateSourceVoice(g_xa, &v, wf, flags, 4.0f, cb ? &cb->x : NULL, &sends, nfx ? &ch : NULL);
    if (c < CH) m[c * wf->nChannels] = 1.0f;
    if (!hr) hr = IXAudio2SourceVoice_SetOutputMatrix(v, NULL, wf->nChannels, CH, m, 0);
    if (!hr && sd.Flags) hr = IXAudio2SourceVoice_SetOutputFilterParameters(v, NULL, &g_open, 0);
    CHECK(!hr, "no voice: %#lx", hr);
    return v;
}
static void submit(IXAudio2SourceVoice *v, const void *d, UINT32 bytes)
{
    XAUDIO2_BUFFER b = { .AudioBytes = bytes, .pAudioData = d };
    HRESULT hr = IXAudio2SourceVoice_SubmitSourceBuffer(v, &b, NULL);
    CHECK(!hr, "SubmitSourceBuffer: %#lx", hr);
}
static UINT64 played(IXAudio2SourceVoice *v) { XAUDIO2_VOICE_STATE s = { 0 }; IXAudio2SourceVoice_GetState(v, &s, 0); return s.SamplesPlayed; }

/* ---- buffers that cannot be decoded */
static BYTE g_junk[4 * 2048];
static UINT32 g_table[8];
static IXAudio2SourceVoice *g_bad; static BOOL g_xma;
static void submit_junk(UINT32 begin, UINT32 loop, UINT32 loops)
{
    UINT32 block = g_xma ? 2048 : 743;
    XAUDIO2_BUFFER b = { .AudioBytes = 4 * block, .pAudioData = g_junk, .PlayBegin = begin, .LoopBegin = loop, .LoopCount = loops };
    XAUDIO2_BUFFER_WMA w = { g_table, 4 };
    HRESULT hr = IXAudio2SourceVoice_SubmitSourceBuffer(g_bad, &b, g_xma ? NULL : &w);
    CHECK(!hr, "SubmitSourceBuffer: %#lx", hr);
}
static LONG g_again; static int g_row = -1;   /* the only row of "broken" to run */
static void again(struct cb *c) { (void)c; if (g_again) { g_again++; submit_junk(0, 0, 0); } }
static void t_broken(void)
{
    static const struct { UINT32 begin, loop, loops; } rows[] = { { 0, 0, XAUDIO2_LOOP_INFINITE }, { 2048, 4096, XAUDIO2_LOOP_INFINITE }, { 0, 0, 200 }, { 0, 0, 0 } };
#pragma pack(push, 1)
    struct { WAVEFORMATEX w; WORD streams; DWORD mask, encoded, bytes, pb, pl, lb, ll; BYTE lc, ver; WORD blocks; } xma = { { 0x166, 2, 44100, 44100 * 4, 4, 16, 34 }, 1, 3, 44100, 2048, 0, 0, 0, 0, 0, 4, 1 };
#pragma pack(pop)
    WAVEFORMATEX wma = { WAVE_FORMAT_WMAUDIO2, 2, 44100, 16000, 743, 16, 0 };
    if (!engine()) return;
    memset(g_junk, 0xFF, sizeof g_junk);
    for (int i = 0; i < N(g_table); i++) g_table[i] = (i + 1) * 2048 * 4;
    IXAudio2SourceVoice *good = voice(0, &mono, 0, NULL, NULL, 0);
    XAUDIO2_BUFFER b = { .AudioBytes = sizeof g_ramp, .pAudioData = (BYTE *)g_ramp, .LoopCount = XAUDIO2_LOOP_INFINITE };
    IXAudio2SourceVoice_SubmitSourceBuffer(good, &b, NULL);
    IXAudio2SourceVoice_Start(good, 0, 0);
    for (g_xma = 0; g_xma < 2; g_xma++) for (int i = 0; i <= N(rows); i++) if (g_row < 0 || g_row == g_xma * 5 + i) {
        struct cb c = { .end = i == N(rows) ? again : NULL };
        if (!(g_bad = voice(1, g_xma ? &xma.w : &wma, 0, &c, NULL, 0))) return;
        g_again = 1;
        UINT64 before = played(good);
        if (i < N(rows)) submit_junk(rows[i].begin, rows[i].loop, rows[i].loops); else submit_junk(0, 0, 0);
        IXAudio2SourceVoice_Start(g_bad, 0, 0);
        printf("broken %s %d\n", g_xma ? "XMA2" : "xWMA", i);   /* (which one hung) */
        step(3);
        CHECK(played(good) == before + 3 * PASS, "%d: the other voice played %u samples in 3 passes", i, (unsigned)(played(good) - before));
        if (!g_xma) CHECK(c.errors, "%d: no OnVoiceError", i);
        if (i < N(rows)) CHECK(c.ends == 1, "%d: %ld times OnBufferEnd", i, c.ends);
        g_again = 0;
        IXAudio2SourceVoice_DestroyVoice(g_bad);
    }
    engine_end();
}

/* ---- operation sets. Voice A (channel 0) comes before voice X in a pass, B (1) after it; C (2) is left alone. X commits in the
 * middle of a pass: that pass plays A, B and C as before, the next one has the change in A and in B. */
static IXAudio2SourceVoice *g_v[4]; enum { A, X, B, C };
static IXAudio2SubmixVoice *g_sub;
enum { START, STOP, VOLUME, CHANNELS, MATRIX, RATIO, FILTER, OUT_FILTER, EFFECT, EXIT, OPS };
static const char *const op_name[] = { "Start", "Stop", "SetVolume", "SetChannelVolumes", "SetOutputMatrix", "SetFrequencyRatio", "SetFilterParameters", "SetOutputFilterParameters", "DisableEffect", "ExitLoop" };
static HRESULT operation(int op, int v, UINT32 set)
{
    static const float half = 0.5f; float m[CH] = { 0 }; XAUDIO2_FILTER_PARAMETERS f = { LowPassFilter, 0.1f, 1.0f };
    m[v == A ? 0 : 1] = 0.25f;
    switch (op) {
    case START: return IXAudio2SourceVoice_Start(g_v[v], 0, set);
    case STOP: return IXAudio2SourceVoice_Stop(g_v[v], 0, set);
    case VOLUME: return IXAudio2SourceVoice_SetVolume(g_v[v], half, set);
    case CHANNELS: return IXAudio2SourceVoice_SetChannelVolumes(g_v[v], 1, &half, set);
    case MATRIX: return IXAudio2SourceVoice_SetOutputMatrix(g_v[v], NULL, 1, CH, m, set);
    case RATIO: return IXAudio2SourceVoice_SetFrequencyRatio(g_v[v], 1.5f, set);
    case FILTER: return IXAudio2SourceVoice_SetFilterParameters(g_v[v], &f, set);
    case OUT_FILTER: return IXAudio2SourceVoice_SetOutputFilterParameters(g_v[v], NULL, &f, set);
    case EFFECT: return IXAudio2SourceVoice_DisableEffect(g_v[v], 0, set);
    default: return IXAudio2SourceVoice_ExitLoop(g_v[v], set);
    }
}
static void commit(void) { CHECK(!IXAudio2_CommitChanges(g_xa, 7), "CommitChanges"); }
static struct cb g_xcb;
static struct effect g_half[4];
static void voices(int op, BOOL full)
{
    for (int v = 0; v < N(g_v); v++) {
        fx_new(&g_half[v], HALF);
        g_v[v] = voice(v == A ? 0 : v == X ? CH : v - 1, &mono, full ? XAUDIO2_VOICE_USEFILTER : 0, v == X ? &g_xcb : NULL, &g_half[v], full && v != X);
        XAUDIO2_BUFFER b = { .AudioBytes = sizeof g_ramp, .pAudioData = (BYTE *)g_ramp };
        if (op == EXIT) { b.LoopLength = 100; b.LoopCount = XAUDIO2_LOOP_INFINITE; }
        if (v != X) IXAudio2SourceVoice_SubmitSourceBuffer(g_v[v], &b, NULL);
        if (v == X || op != START) IXAudio2SourceVoice_Start(g_v[v], 0, 0);
    }
}
static void voices_end(void) { for (int v = 0; v < N(g_v); v++) IXAudio2SourceVoice_DestroyVoice(g_v[v]); }
static void both_changed(const char *what, BOOL full, int changed)
{
    int d = differs(0, 1);
    CHECK(d < 0, "%s%s: from frame %d on one voice of the set has the change and the other has not", what, full ? " (filter, effect)" : "", d);
    d = differs(0, 2);
    CHECK(changed ? d >= 0 : d < 0, "%s%s: the set %s", what, full ? " (filter, effect)" : "", changed ? "has no effect" : "takes effect in the middle of the pass");
}
static void stop_b(void)   /* the call after CommitChanges counts, and what is flushed is not played */
{
    commit();
    CHECK(!IXAudio2SourceVoice_Stop(g_v[B], 0, 0) && !IXAudio2SourceVoice_FlushSourceBuffers(g_v[B]), "Stop, Flush");
}
static float g_loud[2 * PASS];         /* 0.9 */
static BOOL g_stop;                    /* a call of its own stops B, else the set */
static void refill_b(void)             /* the voice is stopped: it does not play what comes after the flush */
{
    commit();
    if (g_stop) CHECK(!IXAudio2SourceVoice_Stop(g_v[B], 0, 0), "Stop");
    CHECK(!IXAudio2SourceVoice_FlushSourceBuffers(g_v[B]), "Flush"); submit(g_v[B], g_loud, sizeof g_loud);
}
static void commit_both(void) { commit(); CHECK(!IXAudio2_CommitChanges(g_xa, 8), "CommitChanges"); }
static void in_set_parameters(void) { g_set = NULL; step(1); }
static void t_sets(void)
{
    if (!engine()) return;
    for (int full = 0; full < 2; full++) for (int op = 0; op < OPS; op++) {
        if (!full && op >= FILTER && op <= EFFECT) continue;
        voices(op, full);
        step(2);
        CHECK(!operation(op, A, 7) && !operation(op, B, 7), "%s", op_name[op]);
        g_xcb.pass = commit;
        step(1); both_changed(op_name[op], full, 0);
        for (int i = 0; i < 3; i++) { step(1); both_changed(op_name[op], full, 1); }
        voices_end();
    }
    /* a set with only voices the pass has not come to yet takes effect in this pass, as ever */
    voices(VOLUME, FALSE); step(1);
    operation(VOLUME, B, 7); g_xcb.pass = commit;
    step(1); CHECK(differs(1, 2) == 0 && differs(0, 2) < 0, "a set for the rest of the pass waits");
    voices_end();
    voices(START, FALSE); step(1);
    operation(START, A, 7); operation(START, B, 7); g_xcb.pass = stop_b;
    step(1); CHECK(peak(1) == 0, "Stop and Flush after CommitChanges: the voice plays");
    step(2); CHECK(peak(1) == 0 && peak(0) > 0 && !played(g_v[B]), "Stop and Flush after CommitChanges: %u samples", (unsigned)played(g_v[B]));
    voices_end();
    for (g_stop = 0; g_stop < 2; g_stop++) {
        voices(STOP, FALSE); step(2);
        operation(g_stop ? VOLUME : STOP, A, 7); operation(g_stop ? VOLUME : STOP, B, 7); g_xcb.pass = refill_b;
        UINT64 before = played(g_v[B]);
        for (int i = 0; i < 2; i++) { step(1); CHECK(peak(1) == 0 && played(g_v[B]) == before, "stopped by %s, flushed and filled again: pass %d plays %u samples, %f", g_stop ? "Stop" : "the set", i, (unsigned)(played(g_v[B]) - before), peak(1)); }
        voices_end();
    }
    /* two sets with a voice in common: B waits because of A, so C, which changes with B, waits too */
    voices(VOLUME, FALSE); step(1);
    operation(VOLUME, A, 7); operation(CHANNELS, B, 7);
    CHECK(!IXAudio2SourceVoice_SetVolume(g_v[B], 0.25f, 8) && !IXAudio2SourceVoice_SetVolume(g_v[C], 0.125f, 8), "SetVolume"); g_xcb.pass = commit_both;
    step(1); CHECK(differs(0, 1) < 0 && differs(1, 2) < 0, "two sets with a voice in common take effect in two passes");
    step(1); CHECK(differs(1, 2) < 0 && peak(0) > 2 * peak(1), "two sets with a voice in common: %f, %f, %f", peak(0), peak(1), peak(2));
    voices_end();
    /* SetParameters of an effect runs without the engine's lock: a pass goes by between two operations of the set */
    voices(START, TRUE); step(1);
    int p = 0;
    operation(START, A, 7); CHECK(!IXAudio2SourceVoice_SetEffectParameters(g_v[C], 0, &p, sizeof p, 7), "SetEffectParameters"); operation(START, B, 7);
    g_set = in_set_parameters; commit();
    CHECK(!g_set, "no SetParameters");
    step(1); CHECK(differs(0, 1) < 0 && peak(0) > 0, "Start around SetEffectParameters: %u and %u samples", (unsigned)played(g_v[A]), (unsigned)played(g_v[B]));
    voices_end();
    /* a voice twice as loud into a submix voice half as loud: the product stays */
    voices(VOLUME, FALSE);
    CHECK(!IXAudio2_CreateSubmixVoice(g_xa, &g_sub, 1, 48000, 0, 0, NULL, NULL), "CreateSubmixVoice");
    XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)g_sub }; XAUDIO2_VOICE_SENDS sends = { 1, &sd }; float left[CH] = { 1.0f };
    CHECK(!IXAudio2SourceVoice_SetOutputVoices(g_v[A], &sends) && !IXAudio2SubmixVoice_SetOutputMatrix(g_sub, NULL, 1, CH, left, 0), "SetOutputVoices");
    step(2); CHECK(differs(0, 2) < 0, "the submix voice changes the sound");
    IXAudio2SourceVoice_SetVolume(g_v[A], 2.0f, 7); IXAudio2SubmixVoice_SetVolume(g_sub, 0.5f, 7); g_xcb.pass = commit;
    for (int i = 0; i < 2; i++) { step(1); CHECK(differs(0, 2) < 0, "pass %d: volumes of a voice and its submix voice from two passes", i); }
    voices_end(); IXAudio2SubmixVoice_DestroyVoice(g_sub);
    engine_end();
}

/* ---- one block of ADPCM: 500 samples of one value */
static void adpcm_block(BYTE *b, short v)
{
    memset(b, 0, 256);
    b[1] = 16; memcpy(b + 3, &v, 2); memcpy(b + 5, &v, 2);
}
static void t_adpcm(void)
{
    static const short coef[7][2] = { { 256, 0 }, { 512, -256 }, { 0, 0 }, { 192, 64 }, { 240, 0 }, { 460, -208 }, { 392, -232 } };
    struct { WAVEFORMATEX w; WORD spb, n; short coef[7][2]; } wf = { { WAVE_FORMAT_ADPCM, 1, 48000, 24576, 256, 4, 32 }, 500, 7, { { 0 } } };
    BYTE b[256];
    if (!engine()) return;
    memcpy(wf.coef, coef, sizeof coef);
    for (int flush = 0; flush < 2; flush++) {
        IXAudio2SourceVoice *v = voice(0, &wf.w, 0, NULL, NULL, 0);
        adpcm_block(b, 16000); submit(v, b, sizeof b); IXAudio2SourceVoice_Start(v, 0, 0);
        step(1); CHECK(g_rec[100][0] == 16000 / 32768.0f, "the first sound is %f", g_rec[100][0]);
        if (flush) { IXAudio2SourceVoice_Stop(v, 0, 0); IXAudio2SourceVoice_FlushSourceBuffers(v); IXAudio2SourceVoice_Start(v, 0, 0); } else step(2);
        adpcm_block(b, -16000); submit(v, b, sizeof b);
        step(1); CHECK(g_rec[100][0] == -16000 / 32768.0f, "%s: other data in the same memory: %f", flush ? "flushed" : "played", g_rec[100][0]);
        IXAudio2SourceVoice_DestroyVoice(v);
    }
    engine_end();
}

/* ---- an effect that says that its output is silence */
static void t_silent(void)
{
    static struct effect fx[2];
    if (!engine()) return;
    for (int apart = 0; apart < 2; apart++) for (int sub = 0; sub < 2; sub++) for (int n = 1; n <= 2; n++) {
        fx_new(&fx[0], SILENT); fx_new(&fx[1], SEEN); fx[0].apart = fx[1].apart = apart;
        IXAudio2SourceVoice *v = voice(0, &mono, 0, NULL, fx, sub ? 0 : n); IXAudio2SubmixVoice *s = NULL;
        if (sub) {
            XAUDIO2_EFFECT_DESCRIPTOR ed[2] = { { (IUnknown *)&fx[0].x, TRUE, 1 }, { (IUnknown *)&fx[1].x, TRUE, 1 } }; XAUDIO2_EFFECT_CHAIN ch = { n, ed };
            HRESULT hr = IXAudio2_CreateSubmixVoice(g_xa, &s, 1, 48000, 0, 0, NULL, &ch);
            XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)s }; XAUDIO2_VOICE_SENDS sends = { 1, &sd };
            CHECK(!hr && !IXAudio2SourceVoice_SetOutputVoices(v, &sends), "no submix voice: %#lx", hr);
        }
        fx[1].peak = 0; submit(v, g_ramp, sizeof g_ramp); IXAudio2SourceVoice_Start(v, 0, 0);
        step(2);
        CHECK(fx[0].calls, "the effect does not run");
        CHECK(peak(0) == 0 && fx[1].peak == 0, "%s, %s: heard at %f, the next effect gets %f", sub ? "submix" : "source", apart ? "two buffers" : "in place", peak(0), fx[1].peak);
        IXAudio2SourceVoice_DestroyVoice(v);
        if (s) IXAudio2SubmixVoice_DestroyVoice(s);
    }
    engine_end();
}

/* ---- the tail of an effect: an echo of the sound two passes later */
static void t_tails(void)
{
    static struct effect fx; UINT32 T = XAUDIO2_PLAY_TAILS;
    if (!engine()) return;
    for (int set = 0; set < 2; set++) for (int mute = 0; mute < 2; mute++) {
        fx_new(&fx, ECHO); fx.mute = mute;
        IXAudio2SourceVoice *v = voice(0, &mono, 0, NULL, &fx, 1);
        submit(v, g_ramp, sizeof g_ramp); IXAudio2SourceVoice_Start(v, 0, 0);
        step(4);
        if (set) { IXAudio2SourceVoice_Stop(v, T, 7); commit(); } else IXAudio2SourceVoice_Stop(v, T, 0);
        for (int i = 2; i < 4; i++) { step(1); CHECK(g_rec[0][0] == g_ramp[i * PASS] && g_rec[PASS - 1][0] == g_ramp[i * PASS + PASS - 1], "Stop(PLAY_TAILS): pass %d of the tail starts with %f, not %f", i - 2, g_rec[0][0], g_ramp[i * PASS]); }
        step(2); CHECK(peak(0) == 0, "after the tail: %f", peak(0));
        CHECK(played(v) == 4 * PASS, "the stopped voice played on: %u samples", (unsigned)played(v));
        /* the effect runs until it says silence; one that never says it until nothing was heard for 2.5 s
         * (250 passes, 7 of them are over; the longest pause of a built-in effect is the 2 s of FXEcho) */
        LONG calls = fx.calls;
        step(5); CHECK(mute ? fx.calls == calls : fx.calls == calls + 5, "an effect that %s ran %ld times", mute ? "said silence" : "may have something left", fx.calls - calls);
        if (!mute && !set) { calls = fx.calls; step(200); CHECK(fx.calls == calls + 200, "the effect ran %ld times in the first 2 s of silence", fx.calls - calls); step(43); calls = fx.calls; step(3); CHECK(fx.calls == calls, "the effect of a stopped voice runs for ever"); }
        /* the sound goes on where it stopped */
        IXAudio2SourceVoice_Start(v, 0, 0); step(3);
        CHECK(g_rec[0][0] == g_ramp[4 * PASS] && played(v) == 7 * PASS, "started again: %f, %u samples", g_rec[0][0], (unsigned)played(v));
        /* a Stop without the flag ends the tail too */
        IXAudio2SourceVoice_Stop(v, T, 0); step(1); CHECK(peak(0) > 0, "no second tail");
        IXAudio2SourceVoice_Stop(v, 0, 0); step(1); CHECK(peak(0) == 0, "Stop(0): the tail goes on at %f", peak(0));
        IXAudio2SourceVoice_DestroyVoice(v);
    }
    engine_end();
}

/* ---- the numbers */
static XAUDIO2_PERFORMANCE_DATA g_pd[2];
static void query_twice(void) { IXAudio2_GetPerformanceData(g_xa, &g_pd[0]); IXAudio2_GetPerformanceData(g_xa, &g_pd[1]); }
static void perf_ok(const char *when, const XAUDIO2_PERFORMANCE_DATA *p, BOOL passes)
{
    CHECK(p->TotalCyclesSinceLastQuery && p->AudioCyclesSinceLastQuery <= p->TotalCyclesSinceLastQuery && (!passes || p->AudioCyclesSinceLastQuery),
          "%s: %llu of %llu cycles", when, p->AudioCyclesSinceLastQuery, p->TotalCyclesSinceLastQuery);
    CHECK(p->MinimumCyclesPerQuantum && p->MinimumCyclesPerQuantum <= p->MaximumCyclesPerQuantum, "%s: %u to %u cycles a pass", when, p->MinimumCyclesPerQuantum, p->MaximumCyclesPerQuantum);
}
static void t_perf(void)
{
    struct cb c = { 0 };
    if (!engine()) return;
    IXAudio2SourceVoice *v = voice(0, &mono, 0, &c, NULL, 0);
    submit(v, g_ramp, sizeof g_ramp); IXAudio2SourceVoice_Start(v, 0, 0);
    step(3); query_twice();
    perf_ok("after passes", &g_pd[0], TRUE); perf_ok("at once again", &g_pd[1], FALSE);
    CHECK(g_pd[0].MaximumCyclesPerQuantum > 1, "a pass takes %u cycles", g_pd[0].MaximumCyclesPerQuantum);
    c.pass = query_twice; step(1);
    perf_ok("inside a pass", &g_pd[0], TRUE); perf_ok("inside a pass, at once again", &g_pd[1], FALSE);
    query_twice(); perf_ok("after that pass", &g_pd[0], TRUE);
    IXAudio2SourceVoice_DestroyVoice(v);
    engine_end();
}

/* ---- a filter that is opened and closed: silence through a closed one, then a constant sound */
static void t_filter(void)
{
    static float d[4 * PASS]; XAUDIO2_FILTER_PARAMETERS shut = { LowPassFilter, 0.02f, 1.0f }, f;
    if (!engine()) return;
    for (int i = PASS; i < N(d); i++) d[i] = 0.5f;
    IXAudio2SourceVoice *v = voice(0, &mono, XAUDIO2_VOICE_USEFILTER, NULL, NULL, 0);
    IXAudio2SourceVoice_SetFilterParameters(v, &shut, 0);
    submit(v, d, sizeof d); IXAudio2SourceVoice_Start(v, 0, 0); step(1);
    IXAudio2SourceVoice_SetFilterParameters(v, &g_open, 0); step(1); CHECK(g_rec[0][0] == 0.5f, "the open filter: %f", g_rec[0][0]);
    IXAudio2SourceVoice_SetFilterParameters(v, &shut, 0); step(1);
    CHECK(fabsf(g_rec[0][0] - 0.5f) < 0.001f && fabsf(g_rec[PASS - 1][0] - 0.5f) < 0.001f, "a constant sound of 0.5 jumps to %f when the filter closes", g_rec[0][0]);
    IXAudio2SourceVoice_DestroyVoice(v);
    /* what the filter kept of a sound goes with its buffers */
    for (int i = 0; i < PASS; i++) d[i] = 0;
    for (int send = 0; send < 2; send++) {
        v = voice(0, &mono, XAUDIO2_VOICE_USEFILTER, NULL, NULL, 0);
        submit(v, g_loud, sizeof g_loud); IXAudio2SourceVoice_Start(v, 0, 0); step(1);
        IXAudio2SourceVoice_Stop(v, 0, 0); IXAudio2SourceVoice_FlushSourceBuffers(v);
        if (send) IXAudio2SourceVoice_SetOutputFilterParameters(v, NULL, &shut, 0); else IXAudio2SourceVoice_SetFilterParameters(v, &shut, 0);
        submit(v, d, PASS * sizeof *d); IXAudio2SourceVoice_Start(v, 0, 0); step(1);
        CHECK(peak(0) == 0, "flushed, then silence through the closed filter of the %s: %f", send ? "send" : "voice", peak(0));
        IXAudio2SourceVoice_DestroyVoice(v);
    }
    /* the filter of a send that nobody has set lets everything through */
    XAUDIO2_SEND_DESCRIPTOR sd = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)g_master }; XAUDIO2_VOICE_SENDS sends = { 1, &sd };
    for (int late = 0; late < 2; late++) {
        CHECK(!IXAudio2_CreateSourceVoice(g_xa, &v, &mono, 0, 2.0f, NULL, late ? NULL : &sends, NULL), "no voice");
        if (late) CHECK(!IXAudio2SourceVoice_SetOutputVoices(v, &sends), "SetOutputVoices");
        memset(&f, 0xCC, sizeof f); IXAudio2SourceVoice_GetOutputFilterParameters(v, NULL, &f);
        CHECK(!memcmp(&f, &g_open, sizeof f), "the filter of a new send: type %d, frequency %f, 1/Q %f", f.Type, f.Frequency, f.OneOverQ);
        submit(v, g_ramp, sizeof g_ramp); IXAudio2SourceVoice_Start(v, 0, 0); step(1);
        CHECK(peak(0) > 0, "a send with a filter that nobody has set is silent");
        IXAudio2SourceVoice_DestroyVoice(v);
    }
    engine_end();
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = { { "broken", t_broken }, { "sets", t_sets }, { "adpcm", t_adpcm }, { "silent", t_silent }, { "tails", t_tails }, { "perf", t_perf }, { "filter", t_filter } };
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2) g_row = atoi(argv[2]);
    for (int i = 0; i < N(g_ramp); i++) g_ramp[i] = (float)(i % 4001 + 1) / 8192;
    for (int i = 0; i < N(g_loud); i++) g_loud[i] = 0.9f;
    for (int i = 0; i < N(parts); i++) if (argc > 1 ? !strcmp(argv[1], parts[i].name) : i > 0) {
        ULONGLONG t = GetTickCount64();
        parts[i].f();
        printf("%s: %u ms\n", parts[i].name, (unsigned)(GetTickCount64() - t));
    }
    printf(g_fail ? "TEST_XAUDIO_ENGINE_1440: %d failed\n" : "TEST_XAUDIO_ENGINE_1440 OK\n", g_fail);
    return g_fail != 0;
}
