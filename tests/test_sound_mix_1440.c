/* XAudio2's mixer (Wave 1440, SOUND-MIX). One argument runs one part, none runs all:
 * "exit"     the process ends while the engine thread is in a voice callback; the voices are destroyed in DLL_PROCESS_DETACH
 *            (a TLS callback of the program). The wait was for the engine thread, which ExitProcess had ended: 5 s, then the
 *            watchdog ended the process and the rest of the detach code did not run (WS-11).
 * "jump"     an effect's SetParameters leaves CommitChanges by longjmp, "ended" a thread is ended in SetParameters, "waits"
 *            one in DestroyVoice while it waits for a callback. Afterwards the engine lock is still free while SetParameters
 *            runs, and a voice can be destroyed (XA2-1).
 * "samples"  decoding and resampling, bit for bit against the plain formula: sample formats, odd channel counts, data at odd
 *            addresses, the last samples of a buffer (HOT-14). */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmreg.h>
#include <xaudio2.h>
#include <xapo.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define N(a) ((int)(sizeof(a) / sizeof *(a)))

/* ---- an effect: keeps what it is given ("samples"), its SetParameters does what g_set says */
struct effect { IXAPO x; IXAPOParameters p; float *buf; UINT32 ch, got, want; HANDLE full; };
#define EFFECT_P(t) ((struct effect *)((char *)(t) - offsetof(struct effect, p)))
static enum { FREE, JUMP, STAY } g_set;
static jmp_buf g_jmp;
static HANDLE g_in, g_go;
static IXAudio2SubmixVoice *g_sub;
static volatile LONG g_held;
static HRESULT WINAPI fx_qi(IXAPO *t, REFIID i, void **o)
{
    struct effect *e = (struct effect *)t;
    *o = IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IXAPO) ? (void *)&e->x : IsEqualIID(i, &IID_IXAPOParameters) ? (void *)&e->p : NULL;
    return *o ? S_OK : E_NOINTERFACE;
}
static ULONG WINAPI fx_ref(IXAPO *t) { (void)t; return 1; }
static HRESULT WINAPI fx_props(IXAPO *t, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)t;
    if (!(*p = CoTaskMemAlloc(sizeof **p))) return E_OUTOFMEMORY;
    memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI fx_fmt(IXAPO *t, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c) { (void)t; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI fx_init(IXAPO *t, const void *d, UINT32 n) { (void)t; (void)d; (void)n; return S_OK; }
static void WINAPI fx_nop(IXAPO *t) { (void)t; }
static HRESULT WINAPI fx_lock(IXAPO *t, UINT32 a, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *b, UINT32 c, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *d) { (void)t; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static void WINAPI fx_process(IXAPO *t, UINT32 a, const XAPO_PROCESS_BUFFER_PARAMETERS *b, UINT32 c, XAPO_PROCESS_BUFFER_PARAMETERS *d, BOOL en)
{
    struct effect *e = (struct effect *)t; const float *s = b->pBuffer; UINT32 k = 0, n = b->ValidFrameCount * e->ch;
    (void)a; (void)c; (void)d; (void)en;
    if (!e->buf || e->got == e->want) return;
    while (!e->got && k < n && s[k] == 0.0f) k++;   /* (the voice has not started) */
    if (k == n) return;
    n = min(n, e->want - e->got);
    memcpy(e->buf + e->got, s, n * sizeof *s);
    if ((e->got += n) == e->want) SetEvent(e->full);
}
static UINT32 WINAPI fx_calc(IXAPO *t, UINT32 n) { (void)t; return n; }
static IXAPOVtbl fx_vtbl = { fx_qi, fx_ref, fx_ref, fx_props, fx_fmt, fx_fmt, fx_init, fx_nop, fx_lock, fx_nop, fx_process, fx_calc, fx_calc };
static HRESULT WINAPI fx_pqi(IXAPOParameters *t, REFIID i, void **o) { return fx_qi(&EFFECT_P(t)->x, i, o); }
static ULONG WINAPI fx_pref(IXAPOParameters *t) { (void)t; return 1; }
static DWORD WINAPI get_volume(void *p) { float f; IXAudio2SubmixVoice_GetVolume((IXAudio2SubmixVoice *)p, &f); return 0; }
static void WINAPI fx_set(IXAPOParameters *t, const void *d, UINT32 n)
{
    (void)t; (void)d; (void)n;
    if (g_set == JUMP) longjmp(g_jmp, 1);
    if (g_set == STAY) { SetEvent(g_in); Sleep(INFINITE); }
    HANDLE h = CreateThread(NULL, 0, get_volume, g_sub, 0, NULL);
    g_held = WaitForSingleObject(h, 1000) != WAIT_OBJECT_0;
    CloseHandle(h);
}
static void WINAPI fx_get(IXAPOParameters *t, void *d, UINT32 n) { (void)t; (void)d; (void)n; }
static IXAPOParametersVtbl fx_pvtbl = { fx_pqi, fx_pref, fx_pref, fx_set, fx_get };
static struct effect g_fx = { { &fx_vtbl }, { &fx_pvtbl }, NULL, 0, 0, 0, NULL };

/* ---- a voice callback that says that it runs, then waits for g_go */
static void WINAPI cb_n(IXAudio2VoiceCallback *t, UINT32 n) { (void)t; (void)n; }
static void WINAPI cb_v(IXAudio2VoiceCallback *t) { (void)t; }
static void WINAPI cb_p(IXAudio2VoiceCallback *t, void *p) { (void)t; (void)p; }
static void WINAPI cb_start(IXAudio2VoiceCallback *t, void *p) { (void)t; (void)p; SetEvent(g_in); WaitForSingleObject(g_go, INFINITE); }
static void WINAPI cb_err(IXAudio2VoiceCallback *t, void *p, HRESULT h) { (void)t; (void)p; (void)h; }
static IXAudio2VoiceCallbackVtbl cb_vtbl = { cb_n, cb_v, cb_v, cb_start, cb_p, cb_p, cb_err };
static IXAudio2VoiceCallback g_cb = { &cb_vtbl };

static IXAudio2 *g_xa; static IXAudio2MasteringVoice *g_master; static IXAudio2SourceVoice *g_src;
static BOOL engine(void)
{
    HRESULT (WINAPI *create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR) = (void *)GetProcAddress(LoadLibraryA("xaudio2_9.dll"), "XAudio2Create");
    CoInitializeEx(NULL, 0);
    BOOL ok = create && !create(&g_xa, 0, 1) && !IXAudio2_CreateMasteringVoice(g_xa, &g_master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(ok, "no engine");
    return ok;
}
/* the engine thread waits in OnBufferStart of g_src */
static BOOL in_callback(void)
{
    static short pcm[4800];
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 48000, 96000, 2, 16, 0 };
    XAUDIO2_BUFFER b = { .Flags = XAUDIO2_END_OF_STREAM, .AudioBytes = sizeof pcm, .pAudioData = (BYTE *)pcm };
    BOOL ok = !IXAudio2_CreateSourceVoice(g_xa, &g_src, &wf, 0, 2.0f, &g_cb, NULL, NULL) && !IXAudio2SourceVoice_SubmitSourceBuffer(g_src, &b, NULL)
              && !IXAudio2SourceVoice_Start(g_src, 0, 0) && !WaitForSingleObject(g_in, 3000);
    CHECK(ok, "the voice does not play");
    return ok;
}

/* ---- the end of the process */
static HANDLE g_last;   /* the child: set by the last line of its detach code */
static void NTAPI detach(void *m, DWORD why, void *r)
{
    (void)m; (void)r;
    if (why != DLL_PROCESS_DETACH || !g_last) return;
    IXAudio2SourceVoice_DestroyVoice(g_src);
    IXAudio2MasteringVoice_DestroyVoice(g_master);
    IXAudio2_Release(g_xa);
    SetEvent(g_last);
}
__attribute__((section(".CRT$XLB"), used)) static PIMAGE_TLS_CALLBACK detach_entry = detach;
static void t_exit(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE last = CreateEventA(&sa, TRUE, FALSE, NULL);
    char me[MAX_PATH], cmd[MAX_PATH + 40]; STARTUPINFOA si = { .cb = sizeof si }; PROCESS_INFORMATION pi; DWORD c = 0;
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" child %u", me, (unsigned)(UINT_PTR)last);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "no child: %lu", GetLastError()); return; }
    BOOL ended = WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0;
    CHECK(ended, "voices destroyed in DLL_PROCESS_DETACH: the process does not end");
    CHECK(WaitForSingleObject(last, 0) == WAIT_OBJECT_0, "the rest of the detach code did not run");
    if (!ended) TerminateProcess(pi.hProcess, 1);
    else { GetExitCodeProcess(pi.hProcess, &c); CHECK(c == 7, "exit code %lu", c); }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(last);
}

/* ---- calls that are left without a return */
static BOOL engine_fx(void)
{
    XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&g_fx.x, TRUE, 2 }; XAUDIO2_EFFECT_CHAIN ch = { 1, &ed };
    if (!engine()) return FALSE;
    HRESULT hr = IXAudio2_CreateSubmixVoice(g_xa, &g_sub, 2, 48000, 0, 0, NULL, &ch);
    CHECK(!hr, "no submix voice: %#lx", hr);
    return !hr;
}
static DWORD WINAPI commit(void *p)
{
    int v = 1;
    (void)p;
    return IXAudio2SubmixVoice_SetEffectParameters(g_sub, 0, &v, sizeof v, 5) || IXAudio2_CommitChanges(g_xa, 5);
}
static __attribute__((noinline)) void used_stack(void) { volatile char b[32768]; for (unsigned i = 0; i < sizeof b; i++) b[i] = 0x41; }
static void lock_is_free(const char *after)
{
    g_set = FREE; g_held = -1;
    CHECK(!commit(NULL), "%s: CommitChanges", after);
    CHECK(!g_held, "%s: %s", after, g_held < 0 ? "no SetParameters" : "SetParameters runs under the engine lock");
}
static void destroy_sub(const char *after)   /* (it looks through the operations of the CommitChanges calls that run) */
{
    float f = 0;
    used_stack();
    IXAudio2SubmixVoice_DestroyVoice(g_sub);
    IXAudio2MasteringVoice_GetVolume(g_master, &f);
    CHECK(f == 1.0f, "%s: volume %f", after, f);
    IXAudio2_Release(g_xa);
}
static void t_jump(void)
{
    volatile int jumped = 0;
    if (!engine_fx()) return;
    g_set = JUMP;
    if (!setjmp(g_jmp)) commit(NULL); else jumped = 1;
    CHECK(jumped, "SetParameters did not jump");
    lock_is_free("after a jump out of SetParameters");
    destroy_sub("after a jump out of SetParameters");
}
static void t_ended(void)
{
    if (!engine_fx()) return;
    g_set = STAY;
    HANDLE h = CreateThread(NULL, 0, commit, NULL, 0, NULL);
    CHECK(!WaitForSingleObject(g_in, 3000), "no SetParameters");
    TerminateThread(h, 1); WaitForSingleObject(h, 3000); CloseHandle(h);
    lock_is_free("after a thread was ended in SetParameters");
    destroy_sub("after a thread was ended in SetParameters");
}
static DWORD WINAPI destroyer(void *p) { (void)p; IXAudio2SourceVoice_DestroyVoice(g_src); return 0; }
static void t_waits(void)
{
    XAUDIO2_PERFORMANCE_DATA pd;
    if (!engine_fx() || !in_callback()) return;
    HANDLE h = CreateThread(NULL, 0, destroyer, NULL, 0, NULL);
    /* DestroyVoice stops the voice and gives the lock back only in its wait: once this sees no active voice, it waits */
    ULONGLONG t0 = GetTickCount64();
    do { IXAudio2_GetPerformanceData(g_xa, &pd); } while (pd.ActiveSourceVoiceCount && GetTickCount64() - t0 < 3000 && (Sleep(1), 1));
    CHECK(!pd.ActiveSourceVoiceCount && WaitForSingleObject(h, 0) == WAIT_TIMEOUT, "DestroyVoice does not wait for the callback");
    TerminateThread(h, 1); WaitForSingleObject(h, 3000); CloseHandle(h);
    lock_is_free("after a thread was ended in DestroyVoice");
    SetEvent(g_go);
    destroy_sub("after a thread was ended in DestroyVoice");
    ResetEvent(g_go);
}

/* ---- the samples */
static const struct sound { WORD tag, bits, ch; UINT32 rate; float ratio; UINT32 frames, odd; } sounds[] = {
    { 1, 16, 1, 44100, 1.0f, 1237, 0 }, { 1, 16, 1, 22050, 0.73f, 1003, 1 }, { 1, 16, 1, 48000, 1.0f, 1235, 1 }, { 1, 16, 1, 48000, 2.9f, 3001, 0 },
    { 1, 16, 2, 44100, 1.0f, 1237, 1 }, { 1, 16, 2, 48000, 1.31f, 1111, 0 }, { 1, 16, 2, 48000, 1.0f, 961, 1 },
    { 1, 16, 3, 32000, 1.0f, 787, 1 }, { 1, 16, 5, 44100, 1.1f, 999, 0 }, { 1, 16, 6, 44100, 1.0f, 1237, 1 }, { 1, 16, 7, 48000, 1.0f, 701, 1 }, { 1, 16, 8, 24000, 1.7f, 803, 0 },
    { 1, 8, 1, 11025, 1.0f, 333, 1 }, { 1, 24, 2, 44100, 1.0f, 777, 1 }, { 1, 32, 1, 44100, 0.9f, 801, 0 }, { 3, 32, 1, 44100, 1.0f, 1237, 0 }, { 3, 32, 2, 96000, 1.0f, 2001, 0 }, { 3, 32, 4, 44100, 0.6f, 902, 0 },
};
enum { PASS = 480, MOST = 40 };   /* frames of a pass at 48000 Hz, passes of one sound */
static float sample(const struct sound *s, const BYTE *d, UINT32 i)
{
    int16_t w; int32_t l; float f;
    switch (s->tag == 3 ? 33 : s->bits) {
    case 8: return (d[i] - 128) / 128.0f;
    case 16: memcpy(&w, d + i * 2, 2); return w / 32768.0f;
    case 24: return (int32_t)((uint32_t)d[i * 3] << 8 | (uint32_t)d[i * 3 + 1] << 16 | (uint32_t)d[i * 3 + 2] << 24) / 2147483648.0f;
    case 32: memcpy(&l, d + i * 4, 4); return l / 2147483648.0f;
    default: memcpy(&f, d + i * 4, 4); return f;
    }
}
/* the plain formula, one value at a time: a silent frame, the sound, silence. The position moves by whole frames only at the
 * end of a pass. Returns the frames made, whole passes */
__attribute__((target("sse2,fpmath=sse"), noinline)) static UINT32 expected(const struct sound *s, const BYTE *d, float *out)
{
    double step = (double)s->rate * s->ratio / 48000, pos = 1.0;
    UINT32 base = 0, made = 0, end = s->frames + 1;
    BOOL last = FALSE;
    while (!last && made < MOST * PASS) {
        double p = pos;
        UINT32 need = step == 1.0 ? (UINT32)pos + PASS : (UINT32)(pos + (PASS - 1) * step) + 3;
        last = end - base < need;
        BOOL silent = last && end - base <= (UINT32)pos;
        for (UINT32 k = 0; k < PASS; k++, made++, p += step) {
            UINT32 i = (UINT32)p;
            float t = (float)(p - i), t2 = t * t, t3 = t2 * t;
            float c[4] = { -0.5f * t3 + t2 - 0.5f * t, 1.5f * t3 - 2.5f * t2 + 1.0f, -1.5f * t3 + 2.0f * t2 + 0.5f * t, 0.5f * t3 - 0.5f * t2 };
            for (UINT32 q = 0; q < s->ch; q++) {
                float v[4];
                for (UINT32 j = 0; j < 4; j++) { UINT32 f = base + i - 1 + j; v[j] = f && f < end ? sample(s, d, (f - 1) * s->ch + q) : 0.0f; }
                float r = c[0] * v[0] + c[1] * v[1] + c[2] * v[2] + c[3] * v[3];
                out[made * s->ch + q] = silent ? 0.0f : r + 0.0f;   /* (the voice's input starts at 0: no -0) */
            }
        }
        UINT32 drop = (UINT32)p - 1;
        base += drop; pos = p - drop;
    }
    return made;
}
static void t_samples(void)
{
    static struct effect fx[N(sounds)]; float *want[N(sounds)]; IXAudio2SourceVoice *v[N(sounds)]; IXAudio2SubmixVoice *sub[N(sounds)];
    uint32_t r = 12345;
    if (!engine()) return;
    for (int i = 0; i < N(sounds); i++) {
        const struct sound *s = &sounds[i]; UINT32 block = s->bits / 8 * s->ch, bytes = s->frames * block;
        /* the sound ends where its memory ends: nothing behind it is read */
        BYTE *page = VirtualAlloc(NULL, bytes + 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), *d = page + ((bytes + 4095) & ~4095u) - bytes; DWORD old;
        if (s->odd) d = (BYTE *)(((UINT_PTR)page + 1));
        else VirtualProtect(d + bytes, 1, PAGE_NOACCESS, &old);
        if (s->tag == 3) for (UINT32 k = 0; k < bytes / 4; k++) { float f = (float)(int32_t)(r = r * 1664525 + 1013904223) / 2147483648.0f; memcpy(d + k * 4, &f, 4); }
        else for (UINT32 k = 0; k < bytes; k++) d[k] = (BYTE)((r = r * 1664525 + 1013904223) >> 24);
        if (sample(s, d, 0) == 0.0f) d[0] ^= 0x55;
        want[i] = calloc((MOST + 1) * PASS * s->ch, sizeof(float));
        UINT32 n = expected(s, d, want[i]) + PASS;   /* and a silent pass */
        fx[i] = (struct effect){ { &fx_vtbl }, { &fx_pvtbl }, calloc(n * s->ch, sizeof(float)), s->ch, 0, n * s->ch, CreateEventA(NULL, TRUE, FALSE, NULL) };
        XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&fx[i].x, TRUE, s->ch }; XAUDIO2_EFFECT_CHAIN ch = { 1, &ed };
        WAVEFORMATEX wf = { s->tag, s->ch, s->rate, s->rate * block, (WORD)block, s->bits, 0 };
        XAUDIO2_BUFFER b = { .Flags = XAUDIO2_END_OF_STREAM, .AudioBytes = bytes, .pAudioData = d };
        HRESULT hr = IXAudio2_CreateSubmixVoice(g_xa, &sub[i], s->ch, 48000, 0, 0, NULL, &ch);
        XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)sub[i] }; XAUDIO2_VOICE_SENDS sends = { 1, &sd };
        if (!hr) hr = IXAudio2_CreateSourceVoice(g_xa, &v[i], &wf, 0, 4.0f, NULL, &sends, NULL);
        if (!hr) hr = IXAudio2SourceVoice_SetFrequencyRatio(v[i], s->ratio, 0);
        if (!hr) hr = IXAudio2SourceVoice_SubmitSourceBuffer(v[i], &b, NULL);
        CHECK(!hr, "sound %d: %#lx", i, hr);
        if (hr) return;
    }
    for (int i = 0; i < N(sounds); i++) IXAudio2SourceVoice_Start(v[i], 0, 0);
    for (int i = 0; i < N(sounds); i++) {
        const struct sound *s = &sounds[i]; UINT32 k = 0;
        CHECK(!WaitForSingleObject(fx[i].full, 3000), "sound %d: only %u of %u samples", i, fx[i].got, fx[i].want);
        while (k < fx[i].got && !memcmp(&fx[i].buf[k], &want[i][k], 4)) k++;
        CHECK(k == fx[i].want, "sound %d (%u bits, %u channels, %u Hz, ratio %g): sample %u of %u is %.9g, not %.9g", i, s->bits, s->ch, s->rate, s->ratio, k, fx[i].want,
              k < fx[i].got ? fx[i].buf[k] : 0.0f, want[i][k]);
    }
    IXAudio2_Release(g_xa);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = { { "exit", t_exit }, { "jump", t_jump }, { "ended", t_ended }, { "waits", t_waits }, { "samples", t_samples } };
    setvbuf(stdout, NULL, _IONBF, 0);
    g_in = CreateEventA(NULL, FALSE, FALSE, NULL); g_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (argc > 2 && !strcmp(argv[1], "child")) {
        if (!engine() || !in_callback()) return 1;
        g_last = (HANDLE)(UINT_PTR)strtoul(argv[2], NULL, 10);
        ExitProcess(7);
    }
    for (int i = 0; i < N(parts); i++) if (argc < 2 || !strcmp(argv[1], parts[i].name)) {
        ULONGLONG t = GetTickCount64();
        parts[i].f();
        printf("%s: %u ms\n", parts[i].name, (unsigned)(GetTickCount64() - t));
    }
    printf(g_fail ? "TEST_SOUND_MIX_1440: %d failed\n" : "TEST_SOUND_MIX_1440 OK\n", g_fail);
    return g_fail != 0;
}
