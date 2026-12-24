/* The sound device goes away while a program plays or records (Wave 1440, SOUND-LOST, PLUG-4, 5, 14, 15). On the mock backend
 * (TITANIA_TEST_AUDIO_MOCK, a microphone too); mmdevapi!TitaniaAudioTest: 1 unplugs the output, 2 plugs it in again, 18 loses
 * every stream as a restart of the sound server does. One argument runs one part, none runs all:
 * "dsound"   the play cursor goes on in real time, never back, notifications come; the sound is back with the device
 * "waveout"  headers come back in real time, neither at once nor never; position, pause and reset work meanwhile
 * "record"   waveIn and DirectSoundCapture record silence in real time and then from the device again
 * "mf"       the audio renderer: a chosen device gives MEAudioSessionDeviceRemoved, on the default one the sound comes back
 * A stream on the default device moves to the new default by itself (learn.microsoft.com, Core Audio, "Stream Routing
 * Implementation Considerations"). Not recorded on Windows: what one on a chosen device does; it must neither hang nor race. */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <mmsystem.h>
#include <dsound.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mmdeviceapi.h>
#include <audiopolicy.h>
#include <stdio.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define N(a) ((int)(sizeof(a) / sizeof *(a)))
enum { UNPLUG = 1, PLUG = 2, QUANTA = 13, WRITTEN = 14, LOSE_ALL = 18 };
static LONGLONG (WINAPI *hook)(int);
static const WAVEFORMATEX fmt = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };

static double now_ms(void)
{
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f);
    return (double)c.QuadPart * 1000 / (double)f.QuadPart;
}
/* 5 ms go by; a new stream runs on the device: its count of periods starts again */
static LONGLONG g_quanta;
static int g_new;
static void tick(void)
{
    Sleep(5);
    LONGLONG q = hook(QUANTA);
    if (q < g_quanta) g_new = 1;
    g_quanta = q;
}
static void rest(int ms) { for (double end = now_ms() + ms; now_ms() < end;) tick(); }
/* the device goes (1, 18) or comes */
static void event(int what) { tick(); g_new = 0; CHECK(!hook(what), "hook %d", what); }
/* there is a new stream and, for an output, it gets sound */
static void sound_is_back(int output, const char *what)
{
    LONGLONG w = 0;
    for (double end = now_ms() + 2500; now_ms() < end && !(g_new && (w = hook(WRITTEN)) >= output);) tick();
    CHECK(g_new && w >= output, "%s: the sound does not come back (%d, %lld periods, %lld frames)", what, g_new, g_quanta, w);
}
/* ms of sound that went by in ms of time: about as many (late threads cost a little, the buffers give a little) */
static void in_real_time(double sound, double time, const char *what, const char *when)
{
    CHECK(sound > time * 0.6 - 30 && sound < time + 110, "%s %s: %.0f ms of sound in %.0f ms", what, when, sound, time);
}

/* ---- DirectSound */
static GUID g_render;
static BOOL CALLBACK first_device(GUID *g, const WCHAR *d, const WCHAR *m, void *p)
{
    (void)d; (void)m;
    if (g) *(GUID *)p = *g;
    return !g;
}
static DWORD g_cursor;
static void cursor_runs(IDirectSoundBuffer *b, int ms, DWORD (*cursor)(void *), const char *what, const char *when)
{
    double t0 = now_ms(), t = t0;
    double total = 0;
    int back = 0;
    while (t < t0 + ms) {
        tick();
        DWORD c = cursor(b), d = (c + 192000 - g_cursor) % 192000;
        t = now_ms();
        if (d > 192000 / 2) back++;
        else total += d;
        g_cursor = c;
    }
    CHECK(!back, "%s %s: the cursor went back %d times", what, when, back);
    in_real_time(total / 192, t - t0, what, when);
}
static DWORD play_cursor(void *b) { DWORD c = 0; IDirectSoundBuffer_GetCurrentPosition((IDirectSoundBuffer *)b, &c, NULL); return c; }
static void part_dsound(void)
{
    CHECK(DirectSoundEnumerateW(first_device, &g_render) == DS_OK, "enumerate");
    for (int chosen = 0; chosen < 2; chosen++) {
        const char *what = chosen ? "DirectSound, chosen device" : "DirectSound, default device";
        IDirectSound8 *ds = NULL;
        IDirectSoundBuffer *b = NULL;
        IDirectSoundNotify *n = NULL;
        DSBUFFERDESC d = { sizeof d, DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2 | DSBCAPS_CTRLPOSITIONNOTIFY, 192000, 0, (WAVEFORMATEX *)&fmt, { 0 } };
        DSBPOSITIONNOTIFY pn[10];
        DWORD st = 0;
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(DirectSoundCreate8(chosen ? &g_render : NULL, &ds, NULL) == DS_OK && ds, "%s", what);
        if (!ds) return;
        IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
        CHECK(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL) == DS_OK && b, "%s: buffer", what);
        if (!b) return;
        CHECK(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&n) == S_OK, "%s: notify", what);
        for (int i = 0; i < N(pn); i++) pn[i] = (DSBPOSITIONNOTIFY){ (DWORD)i * 19200, ev };   /* every 100 ms */
        if (n) { CHECK(IDirectSoundNotify_SetNotificationPositions(n, N(pn), pn) == DS_OK, "positions"); IDirectSoundNotify_Release(n); }
        CHECK(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING) == DS_OK, "%s: play", what);
        g_cursor = 0;
        cursor_runs(b, 250, play_cursor, what, "on the device");
        event(chosen ? UNPLUG : LOSE_ALL);
        if (chosen) {
            cursor_runs(b, 300, play_cursor, what, "after the unplug");
            ResetEvent(ev);
            CHECK(!WaitForSingleObject(ev, 1000), "%s: no notification without the device", what);
            CHECK(IDirectSoundBuffer_GetStatus(b, &st) == DS_OK && st == (DSBSTATUS_PLAYING | DSBSTATUS_LOOPING), "%s: status %lx", what, st);
            g_cursor = play_cursor(b);
            event(PLUG);
        }
        cursor_runs(b, 300, play_cursor, what, "while the device comes back");
        sound_is_back(1, what);
        CHECK(IDirectSoundBuffer_Stop(b) == DS_OK, "%s: stop", what);
        IDirectSoundBuffer_Release(b);
        IDirectSound8_Release(ds);
        CloseHandle(ev);
    }
}

/* ---- waveOut */
#define HDRS 40   /* of 50 ms: what a program has queued lasts longer than the test */
static LONG g_done;
static void CALLBACK out_cb(HWAVEOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == WOM_DONE) InterlockedIncrement(&g_done);
}
static DWORD out_pos(HWAVEOUT h)
{
    MMTIME t = { TIME_SAMPLES, { 0 } };
    CHECK(!waveOutGetPosition(h, &t, sizeof t) && t.wType == TIME_SAMPLES, "waveOutGetPosition");
    return t.u.sample;
}
static void out_runs(HWAVEOUT h, int ms, const char *what, const char *when)
{
    LONG d0 = g_done;
    DWORD p0 = out_pos(h), p = p0;
    double t0 = now_ms(), t = t0;
    int back = 0;
    while (t < t0 + ms) {
        tick();
        DWORD c = out_pos(h);
        t = now_ms();
        if (c < p) back++;
        p = c;
    }
    CHECK(!back, "%s %s: the position went back %d times", what, when, back);
    in_real_time((p - p0) / 48.0, t - t0, what, when);
    in_real_time((g_done - d0) * 50.0, t - t0, "headers,", when);
}
/* of the program's session on the default device, in percent */
static int session_volume(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    IAudioSessionManager *sm = NULL;
    ISimpleAudioVolume *v = NULL;
    float f = -1;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK &&
          IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eMultimedia, &dev) == S_OK &&
          IMMDevice_Activate(dev, &IID_IAudioSessionManager, CLSCTX_ALL, NULL, (void **)&sm) == S_OK &&
          IAudioSessionManager_GetSimpleAudioVolume(sm, NULL, FALSE, &v) == S_OK && ISimpleAudioVolume_GetMasterVolume(v, &f) == S_OK, "session volume");
    if (v) ISimpleAudioVolume_Release(v);
    if (sm) IAudioSessionManager_Release(sm);
    if (dev) IMMDevice_Release(dev);
    if (en) IMMDeviceEnumerator_Release(en);
    return (int)(f * 100 + 0.5f);
}
static void part_waveout(void)
{
    static WAVEHDR hdr[HDRS];
    static char data[9600];
    for (int chosen = 0; chosen < 2; chosen++) {
        const char *what = chosen ? "waveOut, device 0" : "waveOut, WAVE_MAPPER";
        HWAVEOUT h = NULL;
        CHECK(!waveOutOpen(&h, chosen ? 0 : WAVE_MAPPER, &fmt, (DWORD_PTR)out_cb, 0, CALLBACK_FUNCTION) && h, "%s", what);
        if (!h) return;
        g_done = 0;
        memset(hdr, 0, sizeof hdr);
        for (int i = 0; i < HDRS; i++) {
            hdr[i].lpData = data; hdr[i].dwBufferLength = sizeof data;
            CHECK(!waveOutPrepareHeader(h, &hdr[i], sizeof *hdr) && !waveOutWrite(h, &hdr[i], sizeof *hdr), "%s: write", what);
        }
        out_runs(h, 250, what, "on the device");
        if (chosen) CHECK(!waveOutSetVolume(h, 0x80008000) && session_volume() == 50, "half the volume: %d %%", session_volume());
        event(chosen ? UNPLUG : LOSE_ALL);
        if (chosen) {
            out_runs(h, 300, what, "after the unplug");
            CHECK(!waveOutPause(h), "pause");
            DWORD p = out_pos(h);
            Sleep(60);
            CHECK(out_pos(h) == p, "%s: the position goes on in a pause (%lu, %lu)", what, p, out_pos(h));
            CHECK(!waveOutRestart(h) && !waveOutSetVolume(h, 0xFFFFFFFF), "restart, full volume");
            event(PLUG);
        }
        out_runs(h, 300, what, "while the device comes back");
        sound_is_back(1, what);
        if (chosen) CHECK(session_volume() == 100, "%s: full volume set without the device: %d %%", what, session_volume());
        CHECK(g_done < HDRS, "%s: every header is back already", what);
        CHECK(!waveOutReset(h) && g_done == HDRS && out_pos(h) < 4800, "%s: reset, %ld of %d headers, position %lu", what, g_done, HDRS, out_pos(h));
        for (int i = 0; i < HDRS; i++) CHECK(!waveOutUnprepareHeader(h, &hdr[i], sizeof *hdr), "%s: unprepare %d", what, i);
        CHECK(!waveOutClose(h), "%s: close", what);
    }
}

/* ---- recording */
static LONG g_bytes;
static void CALLBACK in_cb(HWAVEIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p2;
    if (msg == WIM_DATA) { InterlockedIncrement(&g_done); InterlockedExchangeAdd(&g_bytes, (LONG)((WAVEHDR *)p1)->dwBytesRecorded); }
}
static DWORD read_cursor(void *b) { DWORD c = 0; IDirectSoundCaptureBuffer_GetCurrentPosition((IDirectSoundCaptureBuffer *)b, NULL, &c); return c; }
static void part_record(void)
{
    static WAVEHDR hdr[HDRS];
    static char data[HDRS][9600];
    HWAVEIN h = NULL;
    CHECK(!waveInOpen(&h, WAVE_MAPPER, &fmt, (DWORD_PTR)in_cb, 0, CALLBACK_FUNCTION) && h, "waveInOpen");
    if (h) {
        g_done = 0;
        for (int i = 0; i < HDRS; i++) {
            hdr[i].lpData = data[i]; hdr[i].dwBufferLength = sizeof data[i];
            CHECK(!waveInPrepareHeader(h, &hdr[i], sizeof *hdr) && !waveInAddBuffer(h, &hdr[i], sizeof *hdr), "add %d", i);
        }
        CHECK(!waveInStart(h), "start");
        Sleep(250);
        LONG d0 = g_done, b0 = g_bytes;
        double t0 = now_ms();
        event(LOSE_ALL);
        rest(400);
        in_real_time((g_done - d0) * 50.0, now_ms() - t0, "waveIn", "after the loss");
        CHECK(g_bytes - b0 == (g_done - d0) * 9600, "waveIn: %ld bytes in %ld headers", g_bytes - b0, g_done - d0);
        sound_is_back(0, "waveIn");
        d0 = g_done; t0 = now_ms();
        Sleep(250);
        in_real_time((g_done - d0) * 50.0, now_ms() - t0, "waveIn", "on the device again");
        CHECK(!waveInReset(h) && g_done == HDRS, "waveInReset: %ld of %d headers", g_done, HDRS);
        for (int i = 0; i < HDRS; i++) waveInUnprepareHeader(h, &hdr[i], sizeof *hdr);
        CHECK(!waveInClose(h), "waveInClose");
    }
    IDirectSoundCapture8 *dc = NULL;
    IDirectSoundCaptureBuffer *b = NULL;
    DSCBUFFERDESC d = { sizeof d, 0, 192000, 0, (WAVEFORMATEX *)&fmt, 0, NULL };
    CHECK(DirectSoundCaptureCreate8(NULL, &dc, NULL) == DS_OK && dc, "DirectSoundCaptureCreate8");
    if (!dc) return;
    CHECK(IDirectSoundCapture_CreateCaptureBuffer(dc, &d, &b, NULL) == DS_OK && b, "capture buffer");
    if (b) {
        g_cursor = 0;
        CHECK(IDirectSoundCaptureBuffer_Start(b, DSCBSTART_LOOPING) == DS_OK, "start");
        cursor_runs((void *)b, 250, read_cursor, "DirectSoundCapture", "on the device");
        event(LOSE_ALL);
        cursor_runs((void *)b, 300, read_cursor, "DirectSoundCapture", "after the loss");
        sound_is_back(0, "DirectSoundCapture");
        CHECK(IDirectSoundCaptureBuffer_Stop(b) == DS_OK, "stop");
        /* lost while it stands: Start works */
        event(LOSE_ALL);
        CHECK(IDirectSoundCaptureBuffer_Start(b, DSCBSTART_LOOPING) == DS_OK, "start after a loss");
        g_cursor = read_cursor(b);
        cursor_runs((void *)b, 200, read_cursor, "DirectSoundCapture", "started after a loss");
        IDirectSoundCaptureBuffer_Release(b);
    }
    IDirectSoundCapture_Release(dc);
}

/* ---- Media Foundation */
static void part_mf(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    WCHAR *id = NULL;
    CHECK(MFStartup(MF_VERSION, 0) == S_OK, "MFStartup");
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK, "enumerator");
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && IMMDevice_GetId(dev, &id) == S_OK, "endpoint");
    for (int chosen = 0; chosen < 2; chosen++) {
        const char *what = chosen ? "audio renderer, chosen device" : "audio renderer, default device";
        IMFAttributes *a = NULL;
        IMFMediaSink *sink = NULL;
        IMFStreamSink *ss = NULL;
        IMFMediaTypeHandler *th = NULL;
        IMFMediaType *mt = NULL;
        IMFPresentationClock *clock = NULL;
        IMFPresentationTimeSource *ts = NULL;
        UINT32 ba = 0, rate = 0;
        MFCreateAttributes(&a, 1);
        if (chosen) IMFAttributes_SetString(a, &MF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ID, id);
        CHECK(MFCreateAudioRenderer(a, &sink) == S_OK && sink, "%s", what);
        IMFAttributes_Release(a);
        if (!sink) return;
        CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && IMFStreamSink_GetMediaTypeHandler(ss, &th) == S_OK &&
              IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &mt) == S_OK && IMFMediaTypeHandler_SetCurrentMediaType(th, mt) == S_OK, "%s: type", what);
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
        CHECK(MFCreatePresentationClock(&clock) == S_OK && IMFMediaSink_QueryInterface(sink, &IID_IMFPresentationTimeSource, (void **)&ts) == S_OK &&
              IMFPresentationClock_SetTimeSource(clock, ts) == S_OK && IMFMediaSink_SetPresentationClock(sink, clock) == S_OK &&
              IMFPresentationClock_Start(clock, 0) == S_OK, "%s: clock", what);
        /* 40 ms of sound for every request; the device goes after 300 ms and is there again after 600 */
        LONGLONG sent = 0, t1 = 0, t2 = 0;
        int removed = 0, lost = 0, plugged = 0;
        double t0 = now_ms(), lost_at = 0;
        while (now_ms() < t0 + 900) {
            IMFMediaEvent *ev = NULL;
            if (!lost && now_ms() > t0 + 300) {
                lost = 1; lost_at = now_ms();
                IMFPresentationClock_GetTime(clock, &t1);
                event(chosen ? UNPLUG : LOSE_ALL);
            }
            if (!plugged && now_ms() > t0 + 600) { plugged = 1; if (chosen) event(PLUG); }
            if (IMFStreamSink_GetEvent(ss, MF_EVENT_FLAG_NO_WAIT, &ev) != S_OK) { tick(); continue; }
            MediaEventType et = 0;
            IMFMediaEvent_GetType(ev, &et);
            IMFMediaEvent_Release(ev);
            if (et == MEAudioSessionDeviceRemoved) { removed++; CHECK(lost && !plugged, "%s: the event comes too early or late", what); }
            if (et != MEStreamSinkRequestSample) continue;
            IMFSample *s = NULL;
            IMFMediaBuffer *mb = NULL;
            BYTE *p = NULL;
            DWORD len = rate / 25 * ba;
            MFCreateSample(&s); MFCreateMemoryBuffer(len, &mb);
            IMFMediaBuffer_Lock(mb, &p, NULL, NULL); memset(p, 0, len); IMFMediaBuffer_Unlock(mb);
            IMFMediaBuffer_SetCurrentLength(mb, len);
            IMFSample_AddBuffer(s, mb); IMFSample_SetSampleTime(s, sent); IMFSample_SetSampleDuration(s, 400000);
            CHECK(IMFStreamSink_ProcessSample(ss, s) == S_OK, "%s: ProcessSample", what);
            sent += 400000;
            IMFMediaBuffer_Release(mb); IMFSample_Release(s);
        }
        IMFPresentationClock_GetTime(clock, &t2);
        in_real_time((t2 - t1) / 1e4, now_ms() - lost_at, what, "since the loss");
        CHECK(removed == chosen, "%s: MEAudioSessionDeviceRemoved came %d times", what, removed);
        if (!chosen) sound_is_back(1, what);
        CHECK(IMFMediaSink_Shutdown(sink) == S_OK, "%s: shutdown", what);
        IMFPresentationTimeSource_Release(ts); IMFPresentationClock_Release(clock); IMFMediaType_Release(mt);
        IMFMediaTypeHandler_Release(th); IMFStreamSink_Release(ss); IMFMediaSink_Release(sink);
    }
    CoTaskMemFree(id);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    MFShutdown();
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } parts[] = {
        { "dsound", part_dsound }, { "waveout", part_waveout }, { "record", part_record }, { "mf", part_mf } };
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    hook = (LONGLONG (WINAPI *)(int))(void *)GetProcAddress(LoadLibraryA("mmdevapi.dll"), "TitaniaAudioTest");
    if (!hook || hook(QUANTA) < 0) { printf("needs TITANIA_TEST_HOOKS=1\n"); return 1; }
    for (int i = 0; i < N(parts); i++) if (argc < 2 || !strcmp(argv[1], parts[i].name)) {
        double t = now_ms();
        parts[i].run();
        printf("%s: %.0f ms\n", parts[i].name, now_ms() - t);
    }
    printf("%s\n", g_fail ? "TEST_SOUND_LOST_1440 FAILED" : "TEST_SOUND_LOST_1440 OK");
    return g_fail != 0;
}
