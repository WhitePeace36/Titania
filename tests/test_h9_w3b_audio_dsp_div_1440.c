/* Regression test for Hunt-9 Wave 3 Batch 3B (H9A-6, H9P-11, H9A-8):
 * - MulDiv (kernel32) & LsLwMultDivR (msls31) hardware divl exact parity & boundary cases
 * - RtlUniform / RtlRandom / RtlRandomEx (ntdll) Mersenne-prime reduction exact golden vectors
 * - XAudio2 unity-pitch & fractional-pitch DSP, ADPCM bytes_required, cached sync helpers & on_engine_thread
 * - DirectSound GetCurrentPosition (primary & secondary), silent (!heard) looping/one-shot & audible mix_run */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmreg.h>
#include <xaudio2.h>
#include <dsound.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fail++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ---- 1. MulDiv & LsLwMultDivR exact parity ---- */
static int ref_muldiv(int a, int b, int c)
{
    if (!c) return -1;
#ifndef _WIN64
    if (c == INT_MIN) return -1;
#endif
    int64_t p = (int64_t)a * (int64_t)b;
    int neg = (p < 0) != (c < 0);
    uint64_t up = p < 0 ? (uint64_t)(-p) : (uint64_t)p;
    uint64_t uc = c < 0 ? (uint64_t)(-(int64_t)c) : (uint64_t)c;
    uint64_t q = (up + uc / 2) / uc;
    if (q > (uint64_t)INT32_MAX) return -1;
    return neg ? (int)(0u - (uint32_t)q) : (int)q;
}

static LONG ref_lslw_muldivr(LONG a, LONG b, LONG c)
{
    if (!c) return 0;
    int64_t p = (int64_t)a * (int64_t)b;
    int neg = (p < 0) != (c < 0);
    uint64_t up = p < 0 ? (uint64_t)(-p) : (uint64_t)p;
    uint64_t uc = c < 0 ? (uint64_t)(-(int64_t)c) : (uint64_t)c;
    uint64_t q = (up + uc / 2) / uc;
    if (!neg) return q > (uint64_t)INT32_MAX ? INT32_MAX : (LONG)q;
    return q >= (uint64_t)INT32_MAX + 1u ? INT32_MIN : (LONG)(0u - (uint32_t)q);
}

static void test_muldiv_and_msls(void)
{
    static const struct { int a, b, c; } cases[] = {
        /* zero divisor */
        { 0, 0, 0 }, { 1, 1, 0 }, { INT_MIN, INT_MIN, 0 }, { INT_MAX, -1, 0 },
        /* zero numerator including c == INT_MIN */
        { 0, 123, 7 }, { 123, 0, -7 }, { 0, INT_MIN, INT_MIN }, { INT_MAX, 0, INT_MIN },
        /* halfway rounding half away from zero across all sign combos */
        { 1, 1, 2 }, { -1, 1, 2 }, { 1, -1, 2 }, { 1, 1, -2 }, { -1, -1, 2 }, { -1, -1, -2 },
        { 3, 1, 2 }, { -3, 1, 2 }, { 3, -1, -2 }, { -3, -1, -2 },
        { 2, 2, 3 }, { -2, 2, 3 }, { 5, 1, 3 }, { -5, 1, 3 }, { 5, 1, -3 }, { -5, -1, -3 },
        { 5, 1, 4 }, { 6, 1, 4 }, { 7, 1, 4 }, { -6, 1, 4 }, { -7, 1, 4 },
        { 100, 144, 96 }, { -100, 144, 96 }, { 1920, 120, 96 }, { 1080, 96, 144 },
        /* INT_MIN / INT_MAX exact boundaries & overflow */
        { INT_MIN, 1, 1 }, { INT_MIN, -1, 1 }, { INT_MIN, 1, -1 }, { INT_MIN, -1, -1 },
        { INT_MIN, INT_MIN, INT_MIN }, { INT_MIN, INT_MIN, 1 }, { INT_MIN, INT_MAX, 1 },
        { INT_MAX, INT_MAX, INT_MAX }, { INT_MAX, INT_MAX, 1 }, { INT_MAX, 2, 1 }, { INT_MAX, -2, 1 },
        { INT_MAX, 1, -1 }, { INT_MIN, 1, 2 }, { INT_MAX, 1, 2 }, { INT_MAX, 2, INT_MIN },
        { INT_MIN, 2, INT_MIN }, { INT_MIN, -2, INT_MIN },
        { 0x40000000, 2, 1 }, { -0x40000000, 2, 1 }, { -0x40000001, 2, 1 },
        { 0x3FFFFFFF, 2, 1 }, { 0x7FFFFFFF, 3, 3 }, { INT_MIN, 3, 3 },
        { 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFE }, { INT_MIN, 0x7FFFFFFF, 0x7FFFFFFF },
    };
    HMODULE msls = LoadLibraryA("msls31.dll");
    LONG (WINAPI *pLsLwMultDivR)(LONG, LONG, LONG) =
        msls ? (LONG (WINAPI *)(LONG, LONG, LONG))GetProcAddress(msls, "LsLwMultDivR") : NULL;
    CHECK(pLsLwMultDivR != NULL, "LoadLibraryA(msls31.dll)/LsLwMultDivR");

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int a = cases[i].a, b = cases[i].b, c = cases[i].c;
        int got = MulDiv(a, b, c), exp = ref_muldiv(a, b, c);
        CHECK(got == exp, "MulDiv(%d,%d,%d)=%d expected %d", a, b, c, got, exp);
        if (pLsLwMultDivR) {
            LONG lgot = pLsLwMultDivR(a, b, c), lexp = ref_lslw_muldivr(a, b, c);
            CHECK(lgot == lexp, "LsLwMultDivR(%d,%d,%d)=%ld expected %ld", a, b, c, lgot, lexp);
        }
    }
    /* Pseudo-random stress sweep across signed 32-bit range */
    uint32_t st = 0x12345678u;
    for (int i = 0; i < 512; i++) {
        st = st * 1664525u + 1013904223u; int a = (int)st;
        st = st * 1664525u + 1013904223u; int b = (int)st;
        st = st * 1664525u + 1013904223u; int c = (i & 15) == 0 ? (int)(st & 7u) - 3 : (int)st;
        int got = MulDiv(a, b, c), exp = ref_muldiv(a, b, c);
        CHECK(got == exp, "rand MulDiv(%d,%d,%d)=%d exp=%d", a, b, c, got, exp);
        if (pLsLwMultDivR) {
            LONG lgot = pLsLwMultDivR(a, b, c), lexp = ref_lslw_muldivr(a, b, c);
            CHECK(lgot == lexp, "rand LsLwMultDivR(%d,%d,%d)=%ld exp=%ld", a, b, c, lgot, lexp);
        }
    }
    if (msls) FreeLibrary(msls);
}

/* ---- 2. RtlUniform / RtlRandom / RtlRandomEx bit-exact golden vectors ---- */
static ULONG ref_uniform(ULONG s)
{
    return (ULONG)(((uint64_t)s * 0x7fffffedULL + 0x7fffffc3ULL) % 0x7fffffffULL);
}

static void test_rtl_random(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ULONG (WINAPI *pUniform)(ULONG *) = (ULONG (WINAPI *)(ULONG *))GetProcAddress(nt, "RtlUniform");
    ULONG (WINAPI *pRandom)(ULONG *) = (ULONG (WINAPI *)(ULONG *))GetProcAddress(nt, "RtlRandom");
    ULONG (WINAPI *pRandomEx)(ULONG *) = (ULONG (WINAPI *)(ULONG *))GetProcAddress(nt, "RtlRandomEx");
    CHECK(pUniform && pRandom && pRandomEx, "ntdll RtlUniform/RtlRandom/RtlRandomEx exports");
    if (!pUniform || !pRandom || !pRandomEx) return;

    CHECK(pUniform(NULL) == 0, "RtlUniform(NULL)");
    CHECK(pRandom(NULL) == 0, "RtlRandom(NULL)");
    CHECK(pRandomEx(NULL) == 0, "RtlRandomEx(NULL)");

    /* Boundary seeds including 0xB1C71C6D where (v&M)+(v>>31)==0xFFFFFFFF -> r2==0x80000000 */
    static const ULONG seeds[] = {
        0u, 1u, 2u, 0x12345678u, 0x31C71C6Eu, 0x7FFFFFFDu, 0x7FFFFFFEu, 0x7FFFFFFFu,
        0x80000000u, 0x80000001u, 0xB1C71C6Du, 0xB1C71C6Cu, 0xB1C71C6Eu,
        0xFFFFFFFEu, 0xFFFFFFFFu,
    };
    for (size_t i = 0; i < sizeof(seeds) / sizeof(seeds[0]); i++) {
        ULONG s = seeds[i], exp = ref_uniform(s);
        ULONG got = pUniform(&s);
        CHECK(got == exp && s == exp, "RtlUniform(%#lx) got=%#lx seed=%#lx exp=%#lx",
              seeds[i], got, s, exp);
        CHECK(got < 0x7FFFFFFFu, "RtlUniform(%#lx) out of range: %#lx", seeds[i], got);

        ULONG sr = seeds[i], exp_r = ref_uniform(sr);
        ULONG r = pRandom(&sr);
        CHECK(sr == exp_r && r < 0x7FFFFFFFu, "RtlRandom(%#lx) ret=%#lx seed=%#lx exp_seed=%#lx",
              seeds[i], r, sr, exp_r);

        ULONG sx = seeds[i], exp_x = ref_uniform(sx);
        ULONG rx = pRandomEx(&sx);
        CHECK(sx == exp_x && rx < 0x7FFFFFFFu, "RtlRandomEx(%#lx) ret=%#lx seed=%#lx exp_seed=%#lx",
              seeds[i], rx, sx, exp_x);
    }

    /* Multi-step chains from key starting seeds */
    static const ULONG starts[] = { 0u, 1u, 0x7FFFFFFFu, 0xB1C71C6Du, 0xFFFFFFFFu };
    for (size_t k = 0; k < sizeof(starts) / sizeof(starts[0]); k++) {
        ULONG s = starts[k], rs = starts[k];
        for (int step = 0; step < 256; step++) {
            ULONG got = pUniform(&s);
            rs = ref_uniform(rs);
            if (got != rs || s != rs) {
                CHECK(0, "chain[%zu] step %d: got=%#lx s=%#lx exp=%#lx", k, step, got, s, rs);
                break;
            }
        }
    }
}

/* ---- 3. XAudio2 unity/fractional DSP, ADPCM bytes_required, wait_idle & on_engine_thread ---- */
typedef struct {
    IXAudio2VoiceCallback iface;
    HANDLE ev_end;
    HANDLE ev_pass;
    volatile LONG pass_calls;
    volatile LONG buf_ends;
    volatile LONG stream_ends;
    volatile UINT32 last_req;
    IXAudio2SourceVoice *flush_in_cb;
    IXAudio2SourceVoice *destroy_in_cb;
} xa2_cb_t;

static void WINAPI xa2_on_pass_start(IXAudio2VoiceCallback *t, UINT32 req)
{
    xa2_cb_t *c = (xa2_cb_t *)t;
    c->last_req = req;
    if (InterlockedIncrement(&c->pass_calls) == 1 && c->ev_pass) SetEvent(c->ev_pass);
}
static void WINAPI xa2_on_pass_end(IXAudio2VoiceCallback *t) { (void)t; }
static void WINAPI xa2_on_stream_end(IXAudio2VoiceCallback *t)
{
    xa2_cb_t *c = (xa2_cb_t *)t;
    InterlockedIncrement(&c->stream_ends);
    if (c->ev_end) SetEvent(c->ev_end);
}
static void WINAPI xa2_on_buf_start(IXAudio2VoiceCallback *t, void *ctx) { (void)t; (void)ctx; }
static void WINAPI xa2_on_buf_end(IXAudio2VoiceCallback *t, void *ctx)
{
    xa2_cb_t *c = (xa2_cb_t *)t;
    (void)ctx;
    InterlockedIncrement(&c->buf_ends);
    /* Exercise on_engine_thread() == true path inside engine callback (must NOT deadlock!) */
    if (c->flush_in_cb) {
        IXAudio2SourceVoice *v = c->flush_in_cb;
        c->flush_in_cb = NULL;
        IXAudio2SourceVoice_FlushSourceBuffers(v);
    }
    if (c->destroy_in_cb) {
        IXAudio2SourceVoice *v = c->destroy_in_cb;
        c->destroy_in_cb = NULL;
        IXAudio2SourceVoice_DestroyVoice(v);
    }
}
static void WINAPI xa2_on_loop_end(IXAudio2VoiceCallback *t, void *ctx) { (void)t; (void)ctx; }
static void WINAPI xa2_on_error(IXAudio2VoiceCallback *t, void *ctx, HRESULT hr) { (void)t; (void)ctx; (void)hr; }

static IXAudio2VoiceCallbackVtbl g_xa2_cb_vtbl = {
    xa2_on_pass_start, xa2_on_pass_end, xa2_on_stream_end,
    xa2_on_buf_start, xa2_on_buf_end, xa2_on_loop_end, xa2_on_error
};

static void test_xaudio2(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    HRESULT (WINAPI *pCreate)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR) =
        mod ? (HRESULT (WINAPI *)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR))GetProcAddress(mod, "XAudio2Create") : NULL;
    CHECK(pCreate != NULL, "xaudio2_9.dll XAudio2Create");
    if (!pCreate) return;

    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *master = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=%#lx", hr);
    if (!xa) { FreeLibrary(mod); return; }

    hr = IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && master != NULL, "CreateMasteringVoice hr=%#lx", hr);
    if (!master) { IXAudio2_Release(xa); FreeLibrary(mod); return; }

    /* Voice 1: Unity-pitch 48 kHz float PCM, exercises unity direct-decode fast path + wait_idle mutations */
    WAVEFORMATEX wf_unity = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    xa2_cb_t cb1;
    memset(&cb1, 0, sizeof cb1);
    cb1.iface.lpVtbl = &g_xa2_cb_vtbl;
    cb1.ev_end = CreateEventW(NULL, TRUE, FALSE, NULL);
    cb1.ev_pass = CreateEventW(NULL, TRUE, FALSE, NULL);

    IXAudio2SourceVoice *v1 = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &v1, &wf_unity, 0, 2.0f, &cb1.iface, NULL, NULL);
    CHECK(hr == S_OK && v1 != NULL, "CreateSourceVoice(unity) hr=%#lx", hr);
    if (v1) {
        static float pcm[480 * 2 * 4]; /* 40 ms stereo */
        for (int i = 0; i < 480 * 2 * 4; i++) pcm[i] = (float)(i & 15) * 0.01f;
        XAUDIO2_BUFFER b = { 0 };
        b.AudioBytes = sizeof(pcm);
        b.pAudioData = (const BYTE *)pcm;
        b.Flags = XAUDIO2_END_OF_STREAM;
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(v1, &b, NULL) == S_OK, "SubmitSourceBuffer unity");
        CHECK(IXAudio2SourceVoice_Start(v1, 0, XAUDIO2_COMMIT_NOW) == S_OK, "Start unity");

        DWORD w = WaitForSingleObject(cb1.ev_end, 2000);
        CHECK(w == WAIT_OBJECT_0, "unity stream did not finish (wait=%lu, passes=%ld, ends=%ld)",
              w, cb1.pass_calls, cb1.buf_ends);
        XAUDIO2_VOICE_STATE st = { 0 };
        IXAudio2SourceVoice_GetState(v1, &st, 0);
        CHECK(st.BuffersQueued == 0, "unity BuffersQueued=%u", st.BuffersQueued);

        /* Exercise wait_idle / SetOutputVoices / FlushSourceBuffers / SetSourceSampleRate */
        CHECK(IXAudio2SourceVoice_Stop(v1, 0, XAUDIO2_COMMIT_NOW) == S_OK, "Stop unity");
        CHECK(IXAudio2SourceVoice_FlushSourceBuffers(v1) == S_OK, "FlushSourceBuffers");
        XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)master };
        XAUDIO2_VOICE_SENDS sends = { 1, &sd };
        CHECK(IXAudio2SourceVoice_SetOutputVoices(v1, &sends) == S_OK, "SetOutputVoices");
        CHECK(IXAudio2SourceVoice_SetSourceSampleRate(v1, 44100) == S_OK, "SetSourceSampleRate(44100)");
        CHECK(IXAudio2SourceVoice_SetSourceSampleRate(v1, 48000) == S_OK, "SetSourceSampleRate(48000)");
        IXAudio2SourceVoice_DestroyVoice(v1);
    }
    CloseHandle(cb1.ev_end);
    CloseHandle(cb1.ev_pass);

    /* Voice 2: Fractional pitch + reentrant FlushSourceBuffers & DestroyVoice from OnBufferEnd (on_engine_thread) */
    WAVEFORMATEX wf_frac = { WAVE_FORMAT_PCM, 1, 44100, 44100 * 2, 2, 16, 0 };
    xa2_cb_t cb2;
    memset(&cb2, 0, sizeof cb2);
    cb2.iface.lpVtbl = &g_xa2_cb_vtbl;
    cb2.ev_end = CreateEventW(NULL, TRUE, FALSE, NULL);
    IXAudio2SourceVoice *v2 = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &v2, &wf_frac, 0, 2.0f, &cb2.iface, NULL, NULL);
    CHECK(hr == S_OK && v2 != NULL, "CreateSourceVoice(frac) hr=%#lx", hr);
    if (v2) {
        static short s16[441 * 3]; /* 30 ms mono */
        for (int i = 0; i < 441 * 3; i++) s16[i] = (short)((i * 73) & 0x3FFF);
        CHECK(IXAudio2SourceVoice_SetFrequencyRatio(v2, 1.25f, XAUDIO2_COMMIT_NOW) == S_OK, "SetFrequencyRatio");
        cb2.flush_in_cb = v2;
        cb2.destroy_in_cb = v2;
        XAUDIO2_BUFFER b = { 0 };
        b.AudioBytes = sizeof(s16);
        b.pAudioData = (const BYTE *)s16;
        b.Flags = XAUDIO2_END_OF_STREAM;
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(v2, &b, NULL) == S_OK, "SubmitSourceBuffer frac");
        CHECK(IXAudio2SourceVoice_Start(v2, 0, XAUDIO2_COMMIT_NOW) == S_OK, "Start frac");
        /* Wait until OnBufferEnd runs and destroys v2 on engine thread */
        ULONGLONG t0 = GetTickCount64();
        while (cb2.buf_ends == 0 && GetTickCount64() - t0 < 2000) Sleep(5);
        CHECK(cb2.buf_ends >= 1 && cb2.flush_in_cb == NULL && cb2.destroy_in_cb == NULL,
              "reentrant engine-thread flush/destroy failed (ends=%ld)", cb2.buf_ends);
    }
    CloseHandle(cb2.ev_end);

    /* Voice 3: MS ADPCM (tag == 2) exercises bytes_required tt_div64_32 branch */
    struct {
        WAVEFORMATEX wfx;
        WORD wSamplesPerBlock;
        WORD wNumCoef;
        short aCoef[7][2];
    } adpcm_fmt = {
        { WAVE_FORMAT_ADPCM, 1, 22050, 11155, 256, 4, 32 },
        500, 7,
        { { 256, 0 }, { 512, -256 }, { 0, 0 }, { 192, 64 }, { 240, 0 }, { 460, -208 }, { 392, -232 } }
    };
    xa2_cb_t cb3;
    memset(&cb3, 0, sizeof cb3);
    cb3.iface.lpVtbl = &g_xa2_cb_vtbl;
    cb3.ev_end = CreateEventW(NULL, TRUE, FALSE, NULL);
    IXAudio2SourceVoice *v3 = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &v3, &adpcm_fmt.wfx, 0, 2.0f, &cb3.iface, NULL, NULL);
    CHECK(hr == S_OK && v3 != NULL, "CreateSourceVoice(ADPCM) hr=%#lx", hr);
    if (v3) {
        static BYTE blk[256];
        memset(blk, 0, sizeof blk);
        blk[0] = 0; blk[1] = 16; /* valid predictor + delta */
        XAUDIO2_BUFFER b = { 0 };
        b.AudioBytes = sizeof(blk);
        b.pAudioData = blk;
        b.Flags = XAUDIO2_END_OF_STREAM;
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(v3, &b, NULL) == S_OK, "SubmitSourceBuffer ADPCM");
        CHECK(IXAudio2SourceVoice_Start(v3, 0, XAUDIO2_COMMIT_NOW) == S_OK, "Start ADPCM");
        DWORD w = WaitForSingleObject(cb3.ev_end, 2000);
        CHECK(w == WAIT_OBJECT_0, "ADPCM stream did not finish (wait=%lu)", w);
        IXAudio2SourceVoice_DestroyVoice(v3);
    }
    CloseHandle(cb3.ev_end);

    /* StopEngine / StartEngine exercises cached k32_set_event(e->wake) */
    IXAudio2_StopEngine(xa);
    CHECK(IXAudio2_StartEngine(xa) == S_OK, "StartEngine");

    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
    FreeLibrary(mod);
}

/* ---- 4. DirectSound GetCurrentPosition (primary & secondary) + silent/audible mix_run ---- */
static void test_dsound(void)
{
    HMODULE mod = LoadLibraryA("dsound.dll");
    HRESULT (WINAPI *pCreate8)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN) =
        mod ? (HRESULT (WINAPI *)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN))GetProcAddress(mod, "DirectSoundCreate8") : NULL;
    CHECK(pCreate8 != NULL, "dsound.dll DirectSoundCreate8");
    if (!pCreate8) return;

    IDirectSound8 *ds = NULL;
    HRESULT hr = pCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=%#lx", hr);
    if (!ds) { FreeLibrary(mod); return; }

    hr = IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
    CHECK(hr == DS_OK, "SetCooperativeLevel hr=%#lx", hr);

    /* Primary buffer GetCurrentPosition exercises primary tt_div64_32 math */
    DSBUFFERDESC pdesc = { sizeof pdesc, DSBCAPS_PRIMARYBUFFER, 0, 0, NULL };
    IDirectSoundBuffer *prim = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &pdesc, &prim, NULL);
    CHECK(hr == DS_OK && prim != NULL, "CreateSoundBuffer(primary) hr=%#lx", hr);
    if (prim) {
        DWORD pc = 0xDEADBEEFu, wc = 0xDEADBEEFu;
        hr = IDirectSoundBuffer_GetCurrentPosition(prim, &pc, &wc);
        CHECK(hr == DS_OK && pc != 0xDEADBEEFu && wc != 0xDEADBEEFu,
              "primary GetCurrentPosition hr=%#lx pc=%lu wc=%lu", hr, pc, wc);
    }

    /* Silent (!heard) looping non-unity buffer: exercises wrap_fp & division-free !heard cursor advance */
    WAVEFORMATEX wf_lo = { WAVE_FORMAT_PCM, 2, 22050, 22050 * 4, 4, 16, 0 };
    DWORD loop_len = 2205 * 4; /* 100 ms */
    DSBUFFERDESC d1 = { sizeof d1, DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLFREQUENCY | DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2,
                        loop_len, 0, &wf_lo };
    IDirectSoundBuffer *b_loop = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &d1, &b_loop, NULL);
    CHECK(hr == DS_OK && b_loop != NULL, "CreateSoundBuffer(silent loop) hr=%#lx", hr);
    if (b_loop) {
        CHECK(IDirectSoundBuffer_SetVolume(b_loop, DSBVOLUME_MIN) == DS_OK, "SetVolume MIN");
        CHECK(IDirectSoundBuffer_Play(b_loop, 0, 0, DSBPLAY_LOOPING) == DS_OK, "Play silent loop");
        ULONGLONG t0 = GetTickCount64();
        DWORD pc = 0, wc = 0;
        while (GetTickCount64() - t0 < 1500) {
            IDirectSoundBuffer_GetCurrentPosition(b_loop, &pc, &wc);
            if (pc > 0 || wc > 0) break;
            Sleep(10);
        }
        CHECK((pc > 0 || wc > 0) && pc < loop_len && wc < loop_len && (pc % 4) == 0 && (wc % 4) == 0,
              "silent loop pos pc=%lu wc=%lu len=%lu", pc, wc, loop_len);
        /* Also bump frequency above device rate (step > ONE) and let it wrap */
        CHECK(IDirectSoundBuffer_SetFrequency(b_loop, 88200) == DS_OK, "SetFrequency 88200");
        Sleep(80);
        IDirectSoundBuffer_GetCurrentPosition(b_loop, &pc, &wc);
        CHECK(pc < loop_len && wc < loop_len && (pc % 4) == 0 && (wc % 4) == 0,
              "silent loop 88200Hz pos pc=%lu wc=%lu", pc, wc);
        IDirectSoundBuffer_Stop(b_loop);
        IDirectSoundBuffer_Release(b_loop);
    }

    /* Silent (!heard) short one-shot buffer: must end cleanly and fire DSBPN_OFFSETSTOP */
    WAVEFORMATEX wf_one = { WAVE_FORMAT_PCM, 1, 48000, 48000 * 2, 2, 16, 0 };
    DSBUFFERDESC d2 = { sizeof d2, DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLPOSITIONNOTIFY | DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2,
                        48000 * 2 / 25, 0, &wf_one }; /* 40 ms */
    IDirectSoundBuffer *b_one = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &d2, &b_one, NULL);
    CHECK(hr == DS_OK && b_one != NULL, "CreateSoundBuffer(silent oneshot) hr=%#lx", hr);
    if (b_one) {
        IDirectSoundNotify *notify = NULL;
        HANDLE ev_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(IDirectSoundBuffer_QueryInterface(b_one, &IID_IDirectSoundNotify, (void **)&notify) == DS_OK && notify,
              "QI IDirectSoundNotify");
        if (notify) {
            DSBPOSITIONNOTIFY pn = { DSBPN_OFFSETSTOP, ev_stop };
            CHECK(IDirectSoundNotify_SetNotificationPositions(notify, 1, &pn) == DS_OK, "SetNotificationPositions");
            IDirectSoundNotify_Release(notify);
        }
        CHECK(IDirectSoundBuffer_SetVolume(b_one, DSBVOLUME_MIN) == DS_OK, "SetVolume MIN oneshot");
        CHECK(IDirectSoundBuffer_Play(b_one, 0, 0, 0) == DS_OK, "Play silent oneshot");
        DWORD w = WaitForSingleObject(ev_stop, 2000);
        DWORD status = 0xFFFFFFFFu;
        IDirectSoundBuffer_GetStatus(b_one, &status);
        CHECK(w == WAIT_OBJECT_0 && (status & DSBSTATUS_PLAYING) == 0,
              "silent oneshot did not stop (wait=%lu status=%#lx)", w, status);
        CloseHandle(ev_stop);
        IDirectSoundBuffer_Release(b_one);
    }

    /* Audible unity-pitch looping buffer: verify cursors move & wrap cleanly */
    WAVEFORMATEX wf_aud = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    DWORD aud_len = 4800 * 4; /* 100 ms */
    DSBUFFERDESC d3 = { sizeof d3, DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2, aud_len, 0, &wf_aud };
    IDirectSoundBuffer *b_aud = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &d3, &b_aud, NULL);
    CHECK(hr == DS_OK && b_aud != NULL, "CreateSoundBuffer(audible) hr=%#lx", hr);
    if (b_aud) {
        void *p = NULL; DWORD n = 0;
        if (IDirectSoundBuffer_Lock(b_aud, 0, 0, &p, &n, NULL, NULL, DSBLOCK_ENTIREBUFFER) == DS_OK) {
            for (DWORD i = 0; i < n / 2; i++) ((short *)p)[i] = (short)((i & 31) * 64);
            IDirectSoundBuffer_Unlock(b_aud, p, n, NULL, 0);
        }
        CHECK(IDirectSoundBuffer_Play(b_aud, 0, 0, DSBPLAY_LOOPING) == DS_OK, "Play audible");
        ULONGLONG t0 = GetTickCount64();
        DWORD pc = 0, wc = 0;
        while (GetTickCount64() - t0 < 1500) {
            IDirectSoundBuffer_GetCurrentPosition(b_aud, &pc, &wc);
            if (pc > 0 || wc > 0) break;
            Sleep(10);
        }
        CHECK((pc > 0 || wc > 0) && pc < aud_len && wc < aud_len, "audible pos pc=%lu wc=%lu", pc, wc);
        IDirectSoundBuffer_Stop(b_aud);
        IDirectSoundBuffer_Release(b_aud);
    }

    if (prim) IDirectSoundBuffer_Release(prim);
    IDirectSound8_Release(ds);
    FreeLibrary(mod);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_muldiv_and_msls();
    test_rtl_random();
    test_xaudio2();
    test_dsound();
    CoUninitialize();
    if (g_fail) {
        printf("TEST_H9_W3B_AUDIO_DSP_DIV_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H9_W3B_AUDIO_DSP_DIV_1440 OK\n");
    return 0;
}
