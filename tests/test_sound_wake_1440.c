/* Sound that does not play wakes nobody (Wave 1440, SOUND-WAKE: SDR-14, HPM-6, WK-2). On the mock server (TITANIA_TEST_AUDIO_MOCK),
 * whose thread wakes once for each quantum it takes, as PipeWire's does; hook 13 counts those. All other threads of the process
 * are Titania's own here, and tt-kuser, the clock of KUSER_SHARED_DATA. The argument is the part to run:
 * "idle"     everything open, nothing plays: no thread but the server's wakes, the clock ticks at its slow pace of 64 a second
 * "midi"     the same for the MIDI synthesizer, which stops its stream after 4 s of silence
 * "playing"  a stream that plays wakes its threads once a period and once a quantum, and does not keep the clock awake
 * "sound"    what the rest must not cost: the first buffer after it, after a pause and after StopEngine, a device lost meanwhile
 * "dsound"   the same for a buffer that is played after the mixer rested: whole, and the cursor as far behind as always
 * "primary"  the cursor of the primary buffer still runs for a program that reads it after the mixer rested
 * "gone"     the only sink goes while a waveOut handle rests: noticed after the 3 s that are given to a headset, and the sound is
 *            back with the sink
 * "clock"    a callback on a thread of ours reads a KUSER_SHARED_DATA that is up to date, although the clock was slow
 * "measure"  prints the wake-ups of each thread in each state */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <dsound.h>
#include <xaudio2.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

static LONGLONG (WINAPI *hook)(int);
enum { TAKEN = 26, QUANTA = 13, GAPS = 10, SINK_GOES = 1, SINK_BACK = 2, ALL_LOST = 18, Q = 1024 };

/* ---- wake-ups: the voluntary context switches of each thread */
static struct { DWORD tid; long n; BOOL clock; } T[64];
static int nT;
static DWORD g_self;   /* the Linux id of the thread that measures */
static BOOL status_of(DWORD tid, long *n, BOOL *clock)
{
    char p[64], l[256];
    snprintf(p, sizeof p, "Z:\\proc\\self\\task\\%lu\\status", tid);
    FILE *f = fopen(p, "r");
    if (!f) return FALSE;
    *n = 0; *clock = FALSE;
    while (fgets(l, sizeof l, f)) {
        if (!strncmp(l, "Name:", 5)) *clock = strstr(l, "tt-kuser") != NULL;
        if (!strncmp(l, "voluntary_ctxt_switches:", 24)) *n = atol(l + 24);
    }
    fclose(f);
    return TRUE;
}
static struct { long clock, others; LONGLONG quanta; } W;
static void count_wakes(const char *what, DWORD ms, BOOL print)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    nT = 0;
    CHECK(h != INVALID_HANDLE_VALUE, "/proc/self/task");
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        DWORD tid = (DWORD)atoi(fd.cFileName);
        if (tid && tid != g_self && nT < 64 && status_of(tid, &T[nT].n, &T[nT].clock)) T[nT++].tid = tid;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    LONGLONG q0 = hook(QUANTA);
    Sleep(ms);
    W.quanta = hook(QUANTA) - q0;
    W.clock = W.others = 0;
    if (print) printf("%-34s", what);
    for (int i = 0; i < nT; i++) {
        long n; BOOL c;
        if (!status_of(T[i].tid, &n, &c)) continue;
        n -= T[i].n;
        if (c) W.clock += n; else W.others += n;
        if (print && n > 1 && !c) printf(" %ld", n);
    }
    if (print) printf(" | clock %ld | server quanta %ld\n", W.clock, (long)W.quanta);
}

/* ---- the sources */
static WAVEFORMATEX g_wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
static short g_tone[48000 * 2];   /* 1 s */

static HWAVEOUT g_wo;
static WAVEHDR g_wh[4];
static void wave_out_open(DWORD_PTR cb, DWORD flags)
{
    MMRESULT r = waveOutOpen(&g_wo, WAVE_MAPPER, &g_wf, cb, 0, flags);
    CHECK(!r, "waveOutOpen %u", r);
}
static void wave_write(WAVEHDR *w, DWORD ms, DWORD loops)
{
    ZeroMemory(w, sizeof *w);
    w->lpData = (char *)g_tone; w->dwBufferLength = ms * 192;
    waveOutPrepareHeader(g_wo, w, sizeof *w);
    if (loops) { w->dwFlags |= WHDR_BEGINLOOP | WHDR_ENDLOOP; w->dwLoops = loops; }
    CHECK(!waveOutWrite(g_wo, w, sizeof *w), "waveOutWrite");
}

static IDirectSound8 *g_ds;
static IDirectSoundBuffer *g_sb;
static void dsound_open(void)
{
    DSBUFFERDESC d = { sizeof d, DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2, sizeof g_tone, 0, &g_wf };
    void *p; DWORD n;
    HRESULT hr = DirectSoundCreate8(NULL, &g_ds, NULL);
    CHECK(hr == DS_OK, "DirectSoundCreate8 %#lx", hr);
    if (hr != DS_OK) exit(1);
    IDirectSound8_SetCooperativeLevel(g_ds, GetDesktopWindow(), DSSCL_PRIORITY);
    hr = IDirectSound8_CreateSoundBuffer(g_ds, &d, &g_sb, NULL);
    CHECK(hr == DS_OK, "CreateSoundBuffer %#lx", hr);
    IDirectSoundBuffer_Lock(g_sb, 0, 0, &p, &n, NULL, NULL, DSBLOCK_ENTIREBUFFER);
    memcpy(p, g_tone, n);
    IDirectSoundBuffer_Unlock(g_sb, p, n, NULL, 0);
}

static IXAudio2 *g_xa;
static IXAudio2MasteringVoice *g_master;
static IXAudio2SourceVoice *g_src;
static void xaudio_open(BOOL master)
{
    static HRESULT (WINAPI *create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
    if (!create) create = (void *)GetProcAddress(LoadLibraryA("xaudio2_9.dll"), "XAudio2Create");
    HRESULT hr = create ? create(&g_xa, 0, XAUDIO2_DEFAULT_PROCESSOR) : E_FAIL;
    CHECK(hr == S_OK, "XAudio2Create %#lx", hr);
    if (hr != S_OK) exit(1);
    if (master) { hr = IXAudio2_CreateMasteringVoice(g_xa, &g_master, 0, 0, 0, NULL, NULL, AudioCategory_GameEffects); CHECK(hr == S_OK, "CreateMasteringVoice %#lx", hr); }
}
static void xaudio_play(void)
{
    XAUDIO2_BUFFER b = { 0, sizeof g_tone, (const BYTE *)g_tone, 0, 0, 0, 0, XAUDIO2_LOOP_INFINITE, NULL };
    if (!g_src) CHECK(IXAudio2_CreateSourceVoice(g_xa, &g_src, &g_wf, 0, 2.0f, NULL, NULL, NULL) == S_OK, "CreateSourceVoice");
    IXAudio2SourceVoice_SubmitSourceBuffer(g_src, &b, NULL);
    IXAudio2SourceVoice_Start(g_src, 0, 0);
}

static IAudioClient *g_ac;
static IAudioRenderClient *g_rc;
static HANDLE g_ev;
static UINT32 g_size;
static void wasapi_open(DWORD flags)
{
    IMMDeviceEnumerator *en = NULL; IMMDevice *d = NULL;
    CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d);
    IMMDevice_Activate(d, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&g_ac);
    HRESULT hr = IAudioClient_Initialize(g_ac, AUDCLNT_SHAREMODE_SHARED, flags | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, 1000000, 0, &g_wf, NULL);
    CHECK(hr == S_OK, "Initialize %#lx", hr);
    if (flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) IAudioClient_SetEventHandle(g_ac, g_ev = CreateEventW(NULL, FALSE, FALSE, NULL));
    IAudioClient_GetService(g_ac, &IID_IAudioRenderClient, (void **)&g_rc);
    IAudioClient_GetBufferSize(g_ac, &g_size);
    IMMDevice_Release(d); IMMDeviceEnumerator_Release(en);
}
static void wasapi_fill(void)
{
    UINT32 pad = 0; BYTE *p;
    IAudioClient_GetCurrentPadding(g_ac, &pad);
    if (g_size > pad && IAudioRenderClient_GetBuffer(g_rc, g_size - pad, &p) == S_OK) IAudioRenderClient_ReleaseBuffer(g_rc, g_size - pad, AUDCLNT_BUFFERFLAGS_SILENT);
}

static HWAVEIN g_wi;
static WAVEHDR g_ih;
static IDirectSoundCapture8 *g_dc;
static IDirectSoundCaptureBuffer *g_cb;

/* ---- "measure" */
enum { REST = 2300 };   /* ms: DirectSound's mixer rests 2 s after the last sound */
static void part_measure(void)
{
    const DWORD ms = 1000;
    count_wakes("nothing", ms, TRUE);
    wave_out_open(0, CALLBACK_NULL);
    Sleep(200);
    count_wakes("waveOut open, idle", ms, TRUE);
    wave_write(&g_wh[0], 1000, 100);
    Sleep(200);
    count_wakes("waveOut playing", ms, TRUE);
    waveOutPause(g_wo);
    Sleep(100);
    count_wakes("waveOut paused", ms, TRUE);
    waveOutReset(g_wo); waveOutClose(g_wo);

    CHECK(!waveInOpen(&g_wi, WAVE_MAPPER, &g_wf, 0, 0, CALLBACK_NULL), "waveInOpen");
    count_wakes("waveIn open, not started", ms, TRUE);
    waveInStart(g_wi);
    count_wakes("waveIn started", ms, TRUE);
    waveInStop(g_wi);
    count_wakes("waveIn stopped", ms, TRUE);
    waveInReset(g_wi); waveInClose(g_wi);

    dsound_open();
    Sleep(REST);
    count_wakes("dsound buffer never played", ms, TRUE);
    IDirectSoundBuffer_Play(g_sb, 0, 0, DSBPLAY_LOOPING);
    Sleep(200);
    count_wakes("dsound playing", ms, TRUE);
    IDirectSoundBuffer_Stop(g_sb);
    Sleep(REST);
    count_wakes("dsound buffer stopped", ms, TRUE);
    IDirectSoundBuffer_Release(g_sb); IDirectSound8_Release(g_ds);

    DSCBUFFERDESC cd = { sizeof cd, 0, 19200, 0, &g_wf, 0, NULL };
    CHECK(DirectSoundCaptureCreate8(NULL, &g_dc, NULL) == DS_OK && IDirectSoundCapture_CreateCaptureBuffer(g_dc, &cd, &g_cb, NULL) == DS_OK, "capture");
    count_wakes("dsound capture, not started", ms, TRUE);
    IDirectSoundCaptureBuffer_Release(g_cb); IDirectSoundCapture_Release(g_dc);

    xaudio_open(FALSE);
    count_wakes("xaudio2, no mastering voice", ms, TRUE);
    IXAudio2_Release(g_xa);
    xaudio_open(TRUE);
    Sleep(200);
    count_wakes("xaudio2, engine runs, silence", ms, TRUE);
    xaudio_play();
    Sleep(200);
    count_wakes("xaudio2 playing", ms, TRUE);
    IXAudio2_StopEngine(g_xa);
    Sleep(100);
    count_wakes("xaudio2 after StopEngine", ms, TRUE);
    IXAudio2_Release(g_xa);

    wasapi_open(AUDCLNT_STREAMFLAGS_EVENTCALLBACK);
    count_wakes("wasapi never started", ms, TRUE);
    wasapi_fill(); IAudioClient_Start(g_ac);
    count_wakes("wasapi started, nobody writes", ms, TRUE);
    IAudioClient_Stop(g_ac); IAudioClient_Reset(g_ac);
    count_wakes("wasapi stopped", ms, TRUE);
    IAudioRenderClient_Release(g_rc); IAudioClient_Release(g_ac);
}

/* ---- "idle" */
enum { MS = 500 };
/* the server's thread wakes for each quantum it counts, one more may end on each side of the count */
static void check_idle(const char *what)
{
    count_wakes(what, MS, TRUE);
    CHECK(W.others <= W.quanta + 5, "%s: %ld wake-ups in %d ms, %ld of them the server's", what, W.others, MS, (long)W.quanta);
    /* 32 slow ticks, and 1 ms ticks for one or two looks of 15.6 ms each time this thread itself has run */
    CHECK(W.clock <= 100, "%s: the clock ticked %ld times in %d ms", what, W.clock, MS);
}
static void part_idle(void)
{
    static WAVEHDR loop;
    static HWAVEIN stopped_in;
    wave_out_open(0, CALLBACK_NULL);   /* paused with something to play */
    wave_write(&loop, 1000, 100);
    dsound_open();                     /* played for a moment */
    IDirectSoundBuffer_Play(g_sb, 0, 0, DSBPLAY_LOOPING);
    xaudio_open(TRUE);                 /* StopEngine while it plays */
    xaudio_play();
    waveInOpen(&stopped_in, WAVE_MAPPER, &g_wf, 0, 0, CALLBACK_NULL);
    waveInStart(stopped_in);
    wasapi_open(0);
    wasapi_fill(); IAudioClient_Start(g_ac);
    Sleep(60);
    waveOutPause(g_wo);
    IDirectSoundBuffer_Stop(g_sb);
    IXAudio2_StopEngine(g_xa);
    waveInStop(stopped_in);
    IAudioClient_Stop(g_ac);

    wave_out_open(0, CALLBACK_NULL);   /* never used */
    waveInOpen(&g_wi, WAVE_MAPPER, &g_wf, 0, 0, CALLBACK_NULL);
    dsound_open();
    DSCBUFFERDESC cd = { sizeof cd, 0, 19200, 0, &g_wf, 0, NULL };
    CHECK(DirectSoundCaptureCreate8(NULL, &g_dc, NULL) == DS_OK && IDirectSoundCapture_CreateCaptureBuffer(g_dc, &cd, &g_cb, NULL) == DS_OK, "capture");
    xaudio_open(FALSE);
    wasapi_open(AUDCLNT_STREAMFLAGS_EVENTCALLBACK);
    Sleep(REST);
    check_idle("everything open, nothing plays");
}

/* ---- "playing" */
static void check_playing(const char *what)
{
    count_wakes(what, MS, TRUE);
    /* the server a quantum; the stream's thread a period and a quantum; its owner a period, and a quantum when it has to hurry */
    CHECK(W.others <= 2 * MS / 10 + 3 * W.quanta + 5, "%s: %ld wake-ups in %d ms", what, W.others, MS);
    CHECK(W.clock <= 200, "%s: the clock ticked %ld times in %d ms", what, W.clock, MS);   /* 1 ms ticks for a third of the time at most */
}
static void part_playing(void)
{
    wave_out_open(0, CALLBACK_NULL);
    wave_write(&g_wh[0], 1000, 100);
    Sleep(100);
    check_playing("waveOut playing");
    waveOutReset(g_wo); waveOutClose(g_wo);
    dsound_open();
    IDirectSoundBuffer_Play(g_sb, 0, 0, DSBPLAY_LOOPING);
    Sleep(100);
    check_playing("dsound playing");
    IDirectSoundBuffer_Release(g_sb); IDirectSound8_Release(g_ds);
    xaudio_open(TRUE);
    xaudio_play();
    Sleep(100);
    check_playing("xaudio2 playing");
    IXAudio2_Release(g_xa);
}

/* ---- "midi" */
static void part_midi(void)
{
    HMIDIOUT m;
    CHECK(!midiOutOpen(&m, MIDI_MAPPER, 0, 0, CALLBACK_NULL), "midiOutOpen");
    const DWORD t0 = GetTickCount();
    Sleep(100);
    check_playing("midiOut open, the stream still runs");
    LONGLONG q = -1, n;                 /* until the stream is stopped: no quantum of 21 ms for 60 ms */
    for (DWORD since = GetTickCount(), now; (now = GetTickCount()) - since < 60 && now - t0 < 4150; Sleep(5)) if ((n = hook(QUANTA)) != q) { q = n; since = now; }
    check_idle("midiOut open, silent");
}

/* ---- "sound" */
static ULONGLONG ms_now(void) { return GetTickCount64(); }
/* until the server gets sound -> ms; then until all frames of it are through -> without a gap? */
static void through(const char *what, LONGLONG taken, LONGLONG frames, DWORD most)
{
    const ULONGLONG t0 = ms_now();
    while (hook(TAKEN) == taken && ms_now() - t0 < 1000) Sleep(1);
    const ULONGLONG t1 = ms_now();
    const LONGLONG q = hook(QUANTA);
    while (hook(TAKEN) < taken + frames && ms_now() - t0 < 2000) Sleep(1);
    const LONGLONG n = hook(QUANTA) - q;
    printf("%s: the first sound after %lu ms, %ld frames in %ld quanta\n", what, (DWORD)(t1 - t0), (long)(hook(TAKEN) - taken), (long)n);
    CHECK(t1 - t0 <= most, "%s: the first sound after %lu ms", what, (DWORD)(t1 - t0));
    CHECK(hook(TAKEN) >= taken + frames && n <= (frames + Q - 1) / Q, "%s: %ld frames in %ld quanta: a gap", what, (long)(hook(TAKEN) - taken), (long)n);
}
enum { SOON = 60 };   /* ms: a quantum of 21, a period of 10, and a PC that is busy */
static void part_sound(void)
{
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    LONGLONG t;
    wave_out_open((DWORD_PTR)done, CALLBACK_EVENT);
    Sleep(200);                         /* it rests */
    ResetEvent(done);
    t = hook(TAKEN);
    wave_write(&g_wh[0], 100, 0);
    through("waveOut after a rest", t, 4800, SOON);
    CHECK(WaitForSingleObject(done, 100) == WAIT_OBJECT_0 && (g_wh[0].dwFlags & WHDR_DONE), "WOM_DONE");
    waveOutPause(g_wo);
    Sleep(100);
    wave_write(&g_wh[1], 100, 0);
    Sleep(50);
    CHECK(hook(TAKEN) == t + 4800, "played in the pause");
    t = hook(TAKEN);
    waveOutRestart(g_wo);
    through("waveOut written in a pause", t, 4800, SOON);
    CHECK(WaitForSingleObject(done, 100) == WAIT_OBJECT_0 && (g_wh[1].dwFlags & WHDR_DONE), "WOM_DONE after the pause");
    MMTIME mt = { TIME_SAMPLES };
    waveOutGetPosition(g_wo, &mt, sizeof mt);
    CHECK(mt.wType == TIME_SAMPLES && mt.u.sample == 9600, "position %lu", mt.u.sample);
    Sleep(100);
    hook(ALL_LOST);                     /* a restart of the server while it rests */
    Sleep(300);
    t = hook(TAKEN);
    wave_write(&g_wh[2], 100, 0);
    through("waveOut after the device was lost at rest", t, 4800, SOON);
    CHECK(WaitForSingleObject(done, 100) == WAIT_OBJECT_0 && (g_wh[2].dwFlags & WHDR_DONE), "WOM_DONE after the loss");
    for (DWORD bytes = 0; bytes <= 2; bytes += 2) {   /* no whole frame: nothing is queued that could give an event */
        static WAVEHDR h;
        Sleep(100);
        ResetEvent(done);
        ZeroMemory(&h, sizeof h);
        h.lpData = (char *)g_tone; h.dwBufferLength = bytes;
        waveOutPrepareHeader(g_wo, &h, sizeof h);
        CHECK(!waveOutWrite(g_wo, &h, sizeof h), "waveOutWrite of %lu bytes", bytes);
        CHECK(WaitForSingleObject(done, 30) == WAIT_OBJECT_0 && (h.dwFlags & WHDR_DONE), "a header of %lu bytes after a rest: no WOM_DONE within 30 ms", bytes);
        Sleep(100);
        waveOutUnprepareHeader(g_wo, &h, sizeof h);
    }
    waveOutClose(g_wo);

    XAUDIO2_VOICE_STATE st, st2;
    xaudio_open(TRUE);
    xaudio_play();
    for (int i = 0; i < 4; i++) {       /* stopped at another point of the period and the quantum each time */
        Sleep(50 + 7 * i);
        IXAudio2_StopEngine(g_xa);
        Sleep(80);
        IXAudio2SourceVoice_GetState(g_src, &st, 0);
        Sleep(30);
        IXAudio2SourceVoice_GetState(g_src, &st2, 0);
        CHECK(st2.SamplesPlayed == st.SamplesPlayed && st.SamplesPlayed, "xaudio2 played %ld frames while stopped", (long)(st2.SamplesPlayed - st.SamplesPlayed));
        IXAudio2_StartEngine(g_xa);
        ULONGLONG t0 = ms_now(), t1;
        do { Sleep(1); IXAudio2SourceVoice_GetState(g_src, &st2, 0); t1 = ms_now(); } while (st2.SamplesPlayed == st.SamplesPlayed && t1 - t0 < 1000);
        printf("xaudio2 after StopEngine: goes on after %lu ms\n", (DWORD)(t1 - t0));
        CHECK(t1 - t0 <= SOON, "xaudio2 goes on after %lu ms", (DWORD)(t1 - t0));
    }
    IXAudio2_Release(g_xa);
}

/* ---- "dsound" */
static void part_dsound(void)
{
    LONGLONG t;
    dsound_open();
    Sleep(REST);                        /* the mixer rests: the server gets nothing */
    t = hook(TAKEN);
    Sleep(50);
    LARGE_INTEGER f, a, b;
    DWORD play = 0, last = 0, back = 0;
    const LONGLONG gaps0 = hook(GAPS);
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    IDirectSoundBuffer_Play(g_sb, 0, 0, 0);
    while (!play && (QueryPerformanceCounter(&b), b.QuadPart - a.QuadPart < f.QuadPart)) { IDirectSoundBuffer_GetCurrentPosition(g_sb, &play, NULL); if (!play) Sleep(1); }
    CHECK((b.QuadPart - a.QuadPart) * 1000 / f.QuadPart <= SOON, "dsound: the cursor moves after %lld ms", (b.QuadPart - a.QuadPart) * 1000 / f.QuadPart);
    for (int i = 0; i < 1000 && hook(TAKEN) == t; i++) Sleep(1);
    const LONGLONG gaps = hook(GAPS);
    for (int i = 0; i < 200; i++, last = play) { Sleep(1); IDirectSoundBuffer_GetCurrentPosition(g_sb, &play, NULL); back += play < last; }
    QueryPerformanceCounter(&b);
    CHECK(!back, "dsound: the cursor went back %lu times", back);
    CHECK(hook(GAPS) == gaps, "dsound: %ld frames missing in the sound after a rest (%ld before)", (long)(hook(GAPS) - gaps), (long)(gaps - gaps0));
    long at = play / 192, ms = (long)((b.QuadPart - a.QuadPart) * 1000 / f.QuadPart);
    printf("dsound after a rest: cursor at %ld ms after %ld ms\n", at, ms);
    CHECK(at <= ms && at >= ms - SOON, "dsound: the cursor is at %ld ms after %ld ms", at, ms);
    IDirectSoundBuffer_Release(g_sb); IDirectSound8_Release(g_ds);

}

/* ---- "primary" */
static void part_primary(void)
{
    IDirectSoundBuffer *prim = NULL;
    DSBUFFERDESC pd = { sizeof pd, DSBCAPS_PRIMARYBUFFER };
    DWORD p0 = 0, p1 = 0;
    dsound_open();
    CHECK(IDirectSound8_CreateSoundBuffer(g_ds, &pd, &prim, NULL) == DS_OK, "primary");
    Sleep(REST);
    IDirectSoundBuffer_GetCurrentPosition(prim, &p0, NULL);
    int moves = 0;
    for (int i = 0; i < 10; i++, p0 = p1) { Sleep(23); IDirectSoundBuffer_GetCurrentPosition(prim, &p1, NULL); moves += p1 != p0; }
    printf("primary buffer after a rest: the cursor moved in %d of 10 looks\n", moves);
    CHECK(moves >= 7, "primary buffer after a rest: the cursor moved in %d of 10 looks", moves);   /* a quantum of 21 ms, and one to wake up */
}

/* ---- "gone" */
static void part_gone(void)
{
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    wave_out_open((DWORD_PTR)done, CALLBACK_EVENT);
    Sleep(150);
    hook(SINK_GOES);
    Sleep(3150);
    count_wakes("waveOut without a sink", 200, TRUE);
    CHECK(W.others >= 10, "the stream that rests was not told that its device is gone");   /* the stand-in looks for a new one every 10 ms */
    hook(SINK_BACK);
    Sleep(300);
    ResetEvent(done);
    LONGLONG t = hook(TAKEN);
    wave_write(&g_wh[0], 50, 0);
    CHECK(WaitForSingleObject(done, 500) == WAIT_OBJECT_0, "WOM_DONE");
    Sleep(60);
    CHECK(hook(TAKEN) >= t + 2400, "%ld of 2400 frames came to the sink that is back", (long)(hook(TAKEN) - t));
    waveOutClose(g_wo);
}

/* ---- "clock" */
static volatile LONG g_calls;
static LONGLONG g_oldest;   /* 100 ns */
static void look_at_page(void)   /* QPC first: an interruption makes the page look newer, never older */
{
    const volatile ULONG *p = (const volatile ULONG *)0x7FFE0008; ULONG hi, lo;   /* InterruptTime */
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    do { hi = p[1]; lo = p[0]; } while (hi != p[2]);
    LONGLONG age = q.QuadPart - ((LONGLONG)hi << 32 | lo);
    if (age > g_oldest) g_oldest = age;
    g_calls++;
}
static void CALLBACK wave_done(HWAVEOUT h, UINT m, DWORD_PTR i, DWORD_PTR a, DWORD_PTR b)
{
    (void)h; (void)i; (void)a; (void)b;
    if (m == WOM_DONE) look_at_page();
}
static void WINAPI pass_start(IXAudio2EngineCallback *t) { (void)t; if (g_calls % 5 == 0) look_at_page(); else g_calls++; }
static void WINAPI pass_end(IXAudio2EngineCallback *t) { (void)t; }
static void WINAPI critical(IXAudio2EngineCallback *t, HRESULT hr) { (void)t; (void)hr; }
static void part_clock(void)
{
    static WAVEHDR h[8];
    static IXAudio2EngineCallbackVtbl v = { pass_start, pass_end, critical };
    static IXAudio2EngineCallback cb = { &v };
    wave_out_open((DWORD_PTR)wave_done, CALLBACK_FUNCTION);
    for (int i = 0; i < 8; i++) wave_write(&h[i], 50, 0);   /* 50 ms apart: the clock is slow again before the next one */
    Sleep(600);
    printf("waveOut: %ld callbacks, the page was %.2f ms old at most\n", g_calls, g_oldest / 1e4);
    CHECK(g_calls == 8 && g_oldest <= 20000, "waveOut: the page was %.2f ms old", g_oldest / 1e4);
    waveOutClose(g_wo);
    g_calls = 0; g_oldest = 0;
    xaudio_open(TRUE);
    IXAudio2_RegisterForCallbacks(g_xa, &cb);
    Sleep(400);
    printf("xaudio2: %ld callbacks, the page was %.2f ms old at most\n", g_calls, g_oldest / 1e4);
    CHECK(g_calls >= 20 && g_oldest <= 20000, "xaudio2: the page was %.2f ms old", g_oldest / 1e4);
    IXAudio2_UnregisterForCallbacks(g_xa, &cb);
    IXAudio2_Release(g_xa);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = {
        { "idle", part_idle }, { "midi", part_midi }, { "playing", part_playing }, { "sound", part_sound }, { "dsound", part_dsound }, { "primary", part_primary }, { "gone", part_gone }, { "clock", part_clock }, { "measure", part_measure } };
    hook = (void *)GetProcAddress(LoadLibraryA("mmdevapi.dll"), "TitaniaAudioTest");
    if (!hook || hook(QUANTA) < 0) { printf("no test hooks\n"); return 1; }
    char l[64] = "";
    int ran = 0;
    { FILE *f = fopen("Z:\\proc\\thread-self\\status", "r"); while (f && fgets(l, sizeof l, f)) if (!strncmp(l, "Pid:", 4)) g_self = (DWORD)atoi(l + 4); if (f) fclose(f); }
    CHECK(g_self, "no Linux thread id");
    for (int i = 0; i < 48000; i++) g_tone[2 * i] = g_tone[2 * i + 1] = (short)(i % 100 * 200 - 10000);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) if (argc > 1 && !strcmp(argv[1], parts[i].name)) { parts[i].f(); ran = 1; }
    CHECK(ran, "no such part");
    fflush(stdout);
    printf(g_fail ? "%d failures\n" : "TEST_SOUND_WAKE_1440 OK\n", g_fail);
    return g_fail != 0;
}
