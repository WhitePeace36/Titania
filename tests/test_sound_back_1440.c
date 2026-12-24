/*
 * Sound and microphone survive what happens around a running program (PLUG-6, 7, 8, 20, 21). The Windows machines that record have no
 * sound device, so the expected values are Microsoft's documentation: "Recovering from an Invalid-Device Error", "Stream Routing",
 * IMMNotificationClient::OnDefaultDeviceChanged, IAudioClient::Initialize.
 *   late     a stream opened before there is a sink plays on the sink that comes, also one that chose the stand-in endpoint
 *   refused  a server that refuses the stream is asked again after 1 s, 2 s, 4 s, or when the sinks change; the program's stream goes on
 *   mic      the only microphone goes: back within 3 s the stream goes on, then AUDCLNT_E_DEVICE_INVALIDATED and the event
 *   sink     the only sink goes: the same
 *   default  the default sink goes: one OnDefaultDeviceChanged, with the endpoint the server names
 *   thread   no thread for the stream or the callbacks: E_OUTOFMEMORY
 *   server   (test_sound_back_1440.sh) a server that starts after the program, ends and starts again
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static LONGLONG (WINAPI *hook)(int);
static IMMDeviceEnumerator *en;
static volatile LONG n_active, n_gone, n_default;
static WCHAR last_active[128], last_default[128];

static HRESULT WINAPI n_qi(IMMNotificationClient *self, REFIID iid, void **out) { (void)iid; *out = self; return S_OK; }
static ULONG WINAPI n_ref(IMMNotificationClient *self) { (void)self; return 2; }
static HRESULT WINAPI n_state(IMMNotificationClient *self, LPCWSTR id, DWORD st)
{
    (void)self;
    if (st == DEVICE_STATE_ACTIVE) { lstrcpynW(last_active, id, 128); InterlockedIncrement(&n_active); }
    else InterlockedIncrement(&n_gone);
    return S_OK;
}
static HRESULT WINAPI n_added(IMMNotificationClient *self, LPCWSTR id) { return n_state(self, id, DEVICE_STATE_ACTIVE); }
static HRESULT WINAPI n_removed(IMMNotificationClient *self, LPCWSTR id) { (void)self; (void)id; return S_OK; }
static HRESULT WINAPI n_def(IMMNotificationClient *self, EDataFlow flow, ERole role, LPCWSTR id)
{
    (void)self;
    if (flow == eRender && role == eConsole) { lstrcpynW(last_default, id ? id : L"", 128); InterlockedIncrement(&n_default); }
    return S_OK;
}
static HRESULT WINAPI n_prop(IMMNotificationClient *self, LPCWSTR id, const PROPERTYKEY key) { (void)self; (void)id; (void)key; return S_OK; }
static IMMNotificationClientVtbl n_vtbl = { n_qi, n_ref, n_ref, n_state, n_added, n_removed, n_def, n_prop };
static IMMNotificationClient notif = { &n_vtbl };

static BOOL wait_ge(volatile LONG *v, LONG want, DWORD ms)
{
    for (DWORD t0 = GetTickCount(); *v < want;) { if (GetTickCount() - t0 > ms) return FALSE; Sleep(5); }
    return TRUE;
}

typedef struct { IAudioClient *ac; IAudioRenderClient *rc; IAudioCaptureClient *cc; IAudioClock *clk; HANDLE ev; UINT32 size; } Stream;

/* id NULL: the default endpoint */
static HRESULT init_stream(Stream *s, EDataFlow flow, const WCHAR *id)
{
    IMMDevice *d = NULL;
    WAVEFORMATEX *mix = NULL;
    memset(s, 0, sizeof *s);
    HRESULT hr = id ? IMMDeviceEnumerator_GetDevice(en, id, &d) : IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, flow, eConsole, &d);
    if (hr) return hr;
    hr = IMMDevice_Activate(d, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&s->ac);
    IMMDevice_Release(d);
    if (hr) return hr;
    IAudioClient_GetMixFormat(s->ac, &mix);
    hr = IAudioClient_Initialize(s->ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL);
    CoTaskMemFree(mix);
    return hr;
}
static BOOL open_stream(Stream *s, EDataFlow flow, const WCHAR *id)
{
    HRESULT hr = init_stream(s, flow, id);
    CHECK(hr == S_OK, "stream: %#lx", hr);
    if (hr) return FALSE;
    s->ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    IAudioClient_SetEventHandle(s->ac, s->ev);
    IAudioClient_GetBufferSize(s->ac, &s->size);
    if (flow == eRender) IAudioClient_GetService(s->ac, &IID_IAudioRenderClient, (void **)&s->rc);
    else IAudioClient_GetService(s->ac, &IID_IAudioCaptureClient, (void **)&s->cc);
    IAudioClient_GetService(s->ac, &IID_IAudioClock, (void **)&s->clk);
    hr = IAudioClient_Start(s->ac);
    CHECK(hr == S_OK, "Start: %#lx", hr);
    return TRUE;
}
static void close_stream(Stream *s)
{
    if (s->rc) IAudioRenderClient_Release(s->rc);
    if (s->cc) IAudioCaptureClient_Release(s->cc);
    if (s->clk) IAudioClock_Release(s->clk);
    if (s->ac) IAudioClient_Release(s->ac);
    if (s->ev) CloseHandle(s->ev);
}
static UINT64 position(Stream *s) { UINT64 p = 0; HRESULT hr = IAudioClock_GetPosition(s->clk, &p, NULL); CHECK(hr == S_OK, "GetPosition: %#lx", hr); return p; }

/* what a game's sound thread does, for ms or until *stop reaches want; the position never goes back; the first error */
static HRESULT play(Stream *s, DWORD ms, volatile LONG *stop, LONG want)
{
    UINT64 last = position(s);
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < ms && (!stop || *stop < want);) {
        DWORD w = WaitForSingleObject(s->ev, 1000);
        CHECK(w == WAIT_OBJECT_0, "the stream's event does not come");
        UINT32 pad = 0;
        BYTE *p = NULL;
        HRESULT hr = IAudioClient_GetCurrentPadding(s->ac, &pad);
        if (!hr && pad < s->size) {
            hr = IAudioRenderClient_GetBuffer(s->rc, s->size - pad, &p);
            if (!hr) hr = IAudioRenderClient_ReleaseBuffer(s->rc, s->size - pad, AUDCLNT_BUFFERFLAGS_SILENT);
        }
        /* (the stream may be lost between any two of these calls: that is an error of the call, not a position of 0) */
        UINT64 now = 0;
        if (!hr) hr = IAudioClock_GetPosition(s->clk, &now, NULL);
        if (hr || w) return hr ? hr : E_FAIL;
        CHECK(now >= last, "the position goes back");
        last = now;
    }
    return S_OK;
}
static UINT active_sinks(void)
{
    IMMDeviceCollection *c = NULL;
    UINT n = 0;
    IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, &c);
    if (c) { IMMDeviceCollection_GetCount(c, &n); IMMDeviceCollection_Release(c); }
    return n;
}
static void listen_all(void) { CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &notif) == S_OK, "Register"); }

static void test_late(void)
{
    Stream s, named;
    IMMDevice *d = NULL;
    LPWSTR id = NULL;
    listen_all();
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d) == S_OK, "no stand-in endpoint");
    if (!d) return;
    IMMDevice_GetId(d, &id);
    IMMDevice_Release(d);
    if (!open_stream(&s, eRender, NULL) || !open_stream(&named, eRender, id)) return;
    CHECK(play(&s, 60, NULL, 0) == S_OK, "without a sink");
    CHECK(hook(14) == 0, "there is no server stream yet");
    UINT64 before = position(&s);
    CHECK(before > 0, "the position stands without a sink");
    CHECK(hook(5) == 0, "the sink comes");
    CHECK(play(&s, 150, NULL, 0) == S_OK, "with the sink");
    CHECK(hook(14) > 0, "nothing reaches the sink that came later");
    CHECK(position(&s) > before, "the position stands with the sink");
    CHECK(wait_ge(&n_default, 1, 1000) && !wcscmp(last_default, last_active), "default event: %ls", last_default);
    CHECK(active_sinks() == 1, "%u active sinks", active_sinks());
    CHECK(wait_ge(&n_gone, 1, 1000), "no event for the stand-in endpoint");
    /* a program that took the stand-in from a list: nothing else was there */
    close_stream(&s);   /* (hook 13 counts the quanta of all streams) */
    LONGLONG quanta = hook(13);
    UINT64 at = position(&named);
    CHECK(play(&named, 150, NULL, 0) == S_OK, "stream on the stand-in endpoint by its ID");
    CHECK(position(&named) > at && hook(13) > quanta, "it does not go on on the sink");
    close_stream(&named);
    /* and what it opens later with that ID, after a loss for example */
    CHECK(init_stream(&named, eRender, id) == S_OK, "a new stream by the ID of the stand-in endpoint");
    close_stream(&named);
    CoTaskMemFree(id);
}

static void play_until_asked(Stream *s, LONGLONG n)
{
    HRESULT hr = S_OK;
    for (DWORD t0 = GetTickCount(); !hr && hook(23) < n && GetTickCount() - t0 < 10000;) hr = play(s, 50, NULL, 0);
    CHECK(hr == S_OK, "on the stand-in endpoint: %#lx", hr);
    CHECK(hook(23) >= n, "asked %ld times", (long)hook(23));
}
static long asked_gap_ms(int n) { return (long)((hook(0x50000 + n) - hook(0x50000 + n - 1)) / 10000); }
static void test_refused(void)
{
    Stream s;
    if (!open_stream(&s, eRender, NULL)) return;
    CHECK(hook(24) == 0 && hook(5) == 0, "the sink comes, the server refuses the stream");
    /* at once: not connected yet; then refused after 0.02, 1.02 and 3.02 s. The gaps are the mock's: a slow PC does not shorten them */
    play_until_asked(&s, 4);
    long g1 = asked_gap_ms(1), g2 = asked_gap_ms(2), g3 = asked_gap_ms(3);
    CHECK(g1 < 1000, "not connected yet, asked again after %ld ms", g1);
    CHECK(g2 >= 1000 && g2 < 2000, "refused, asked again after %ld ms", g2);
    CHECK(g3 >= 2000 && g3 < 4000, "refused twice, asked again after %ld ms", g3);
    /* the next one would be due after 4 s: other sinks end the pause */
    CHECK(hook(9) == 0, "two sinks more");
    play_until_asked(&s, 5);
    CHECK(asked_gap_ms(4) < 4000, "with other sinks, asked again after %ld ms", asked_gap_ms(4));
    close_stream(&s);
}

/* what a voice thread does: waits for the event, then reads all there is; the first error, or S_OK with frames read */
static HRESULT record(Stream *s, DWORD ms, UINT32 *got)
{
    UINT32 n = 0, fr;
    BYTE *p;
    DWORD fl;
    HRESULT hr;
    *got = 0;
    if (WaitForSingleObject(s->ev, ms)) return S_FALSE;
    while (!(hr = IAudioCaptureClient_GetNextPacketSize(s->cc, &n)) && n) {
        if ((hr = IAudioCaptureClient_GetBuffer(s->cc, &p, &fr, &fl, NULL, NULL))) break;
        *got += fr;
        IAudioCaptureClient_ReleaseBuffer(s->cc, fr);
    }
    return hr;
}
static void test_mic(void)
{
    Stream s;
    UINT32 got;
    HRESULT hr;
    if (!open_stream(&s, eCapture, NULL)) return;
    CHECK(record(&s, 1000, &got) == S_OK && got, "nothing is recorded");
    CHECK(hook(19) == 0, "the microphone goes");
    for (int i = 0; i < 3; i++) CHECK(SUCCEEDED(hr = record(&s, 100, &got)), "a headset that changes its profile: %#lx", hr);
    CHECK(hook(25) == 0, "the microphone is back");
    for (int i = 0; i < 3; i++) CHECK((hr = record(&s, 1000, &got)) == S_OK && got, "with the microphone again: %#lx, %u frames", hr, got);
    CHECK(hook(19) == 0, "the microphone goes for good");
    DWORD t0 = GetTickCount();
    do CHECK((hr = record(&s, 3600, &got)) != S_FALSE, "the voice thread hangs"); while (hr == S_OK && GetTickCount() - t0 < 3600);
    t0 = GetTickCount() - t0;
    CHECK(hr == AUDCLNT_E_DEVICE_INVALIDATED, "GetNextPacketSize: %#lx", hr);
    CHECK(t0 >= 2900 && t0 < 3500, "after %lu ms", t0);
    CHECK(IAudioClient_Stop(s.ac) == AUDCLNT_E_DEVICE_INVALIDATED, "Stop");
    close_stream(&s);
    CHECK(init_stream(&s, eCapture, NULL) == E_NOTFOUND, "a default microphone that is not there");
}

static void test_sink(void)
{
    Stream s;
    HRESULT hr;
    listen_all();
    if (!open_stream(&s, eRender, NULL)) return;
    CHECK(play(&s, 50, NULL, 0) == S_OK, "with the sink");
    CHECK(hook(1) == 0, "the sink goes");
    CHECK(play(&s, 300, NULL, 0) == S_OK, "a headset that changes its profile");
    CHECK(wait_ge(&n_default, 1, 100) && !last_default[0], "default event: %ls", last_default);
    CHECK(hook(2) == 0, "the sink is back");
    CHECK(play(&s, 100, NULL, 0) == S_OK, "with the sink again");
    CHECK(hook(1) == 0, "the sink goes for good");
    DWORD t0 = GetTickCount();
    hr = play(&s, 3600, NULL, 0);
    t0 = GetTickCount() - t0;
    CHECK(hr == AUDCLNT_E_DEVICE_INVALIDATED, "without a sink: %#lx", hr);
    CHECK(t0 >= 2900 && t0 < 3500, "after %lu ms", t0);
    close_stream(&s);
}

static void test_default(void)
{
    CHECK(hook(5) == 0 && hook(9) == 0, "three sinks more, the first is the default");
    listen_all();
    CHECK(hook(7) == 0, "the default sink goes");
    CHECK(hook(22) == 0, "the server names the third");
    CHECK(wait_ge(&n_default, 1, 1000), "no default event");
    Sleep(250);
    IMMDevice *d = NULL;
    LPWSTR id = NULL;
    IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d);
    if (d) { IMMDevice_GetId(d, &id); IMMDevice_Release(d); }
    CHECK(n_default == 1, "%ld defaults are told, one is right", n_default);
    CHECK(id && !wcscmp(last_default, id), "default event: %ls", last_default);
    CoTaskMemFree(id);
    /* a server that names none: the first of those left, a little later */
    CHECK(hook(20) == 0, "the third goes");
    CHECK(wait_ge(&n_default, 2, 1000), "no default event without the server's answer");
    IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d);
    id = NULL;
    if (d) { IMMDevice_GetId(d, &id); IMMDevice_Release(d); }
    CHECK(n_default == 2 && id && !wcscmp(last_default, id), "default event %ld: %ls", n_default, last_default);
    CoTaskMemFree(id);
}

static void test_thread(void)
{
    Stream s;
    CHECK(hook(21) == 0, "no thread");
    HRESULT hr = IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &notif);
    CHECK(hr == E_OUTOFMEMORY, "Register: %#lx", hr);
    listen_all();
    CHECK(hook(21) == 0, "no thread");
    hr = init_stream(&s, eRender, NULL);
    CHECK(hr == E_OUTOFMEMORY, "Initialize: %#lx", hr);
    UINT32 n = 0;
    if (s.ac) CHECK(IAudioClient_GetBufferSize(s.ac, &n) == AUDCLNT_E_NOT_INITIALIZED, "GetBufferSize of a stream that failed");
    close_stream(&s);
    if (!open_stream(&s, eRender, NULL)) return;
    CHECK(play(&s, 50, NULL, 0) == S_OK, "the next stream");
    close_stream(&s);
}

static void touch(const char *name) { FILE *f = fopen(name, "w"); if (f) fclose(f); }
static BOOL there(const char *name, DWORD ms)
{
    for (DWORD t0 = GetTickCount(); GetFileAttributesA(name) == INVALID_FILE_ATTRIBUTES; Sleep(10)) if (GetTickCount() - t0 > ms) return FALSE;
    return TRUE;
}
static void test_server(void)
{
    Stream s;
    HRESULT hr;
    listen_all();
    if (!open_stream(&s, eRender, NULL)) return;
    CHECK(play(&s, 50, NULL, 0) == S_OK, "without a server");
    touch("sound-back-ready");   /* the server starts; from here on nothing below asks the sound system for a device */
    hr = play(&s, 6000, &n_default, 1);
    CHECK(hr == S_OK && n_default >= 1 && n_active >= 1, "the server is not found: %#lx, %ld defaults", hr, n_default);
    CHECK(play(&s, 100, NULL, 0) == S_OK, "on the server");
    touch("sound-back-found");   /* the script looks for the stream in the server, then ends the server */
    LONG act = n_active;
    hr = play(&s, 6000, NULL, 0);
    CHECK(hr == AUDCLNT_E_DEVICE_INVALIDATED, "the server ended: %#lx", hr);
    CHECK(there("sound-back-again", 5000), "the script");
    CHECK(wait_ge(&n_active, act + 1, 3000), "the server is back, nobody says so");
    /* the first was its start, the second NULL: none is left */
    CHECK(wait_ge(&n_default, 3, 1000) && last_default[0] && !wcscmp(last_default, last_active), "default event: %ls", last_default);
    close_stream(&s);
    if (!open_stream(&s, eRender, NULL)) return;
    CHECK(play(&s, 100, NULL, 0) == S_OK, "on the server again");
    close_stream(&s);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } t[] = { { "late", test_late }, { "refused", test_refused }, { "mic", test_mic }, { "sink", test_sink },
        { "default", test_default }, { "thread", test_thread }, { "server", test_server } };
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en)) { printf("FAIL: no enumerator\n"); return 1; }
    hook = (void *)GetProcAddress(LoadLibraryA("mmdevapi.dll"), "TitaniaAudioTest");
    if (!hook || hook(13) == -3) { printf("FAIL: needs TITANIA_TEST_HOOKS=1\n"); return 1; }
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) if (argc > 1 && !strcmp(argv[1], t[i].name)) {
        t[i].f();
        if (!fails) printf("SOUND BACK %s OK\n", argv[1]);
        return fails != 0;
    }
    printf("FAIL: which case?\n");
    return 1;
}
