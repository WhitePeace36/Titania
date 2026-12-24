/* The position and the clock of WASAPI streams (Wave 1440, SOUND-CLOCK), on the mock server (TITANIA_TEST_AUDIO_MOCK, quanta of
 * 1024 frames): its device has a latency and a speed that the test sets. Most rows run on its virtual clock, so what is heard
 * at which moment is known to the frame. One argument runs one part, none runs all:
 * "end"    WAS-1: the position reaches what was written, an underrun in the middle is no sound
 * "reset"  WAS-2: Stop and Reset before the first sound is through do not shift the position of the rest of the stream
 * "resume" after Stop and Start the position goes on with what is heard; if the program asked while stopped, it waits there until
 *          the sound has caught up, and never tells sound as heard before it is
 * "rate"   WAS-12: SetSampleRate twice and many times within the latency: no jump
 * "card"   WAS-4: a device faster or slower than the system clock: no gap, no refused period
 * "stop"   WAS-5: Stop at padding 0: the end of the sound is played
 * "format" WAS-6: Initialize takes the format GetMixFormat gave, although the sink's rate has changed since
 * "pause"  a quantum the server still takes after Stop: the pause does not count as a slow device
 * "packet" WAS-10: the time of a recorded packet does not depend on when it is read */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdio.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

static LONGLONG (WINAPI *hook)(int);
static IMMDeviceEnumerator *g_en;
enum { Q = 1024, LATENCY = 0x60000, SPEED = 0x70000, VIRT = 0x30000, TAKEN = 26, QUANTA = 13, STEADY_GAP = 12 };

static LONGLONG vnow(void) { return hook(17); }   /* ns */
static BOOL vwait(HANDLE ev, LONGLONG us)         /* on the virtual clock; ev NULL: only the time */
{
    for (LONGLONG end = vnow() + us * 1000, step = 0;; ) {
        if (hook(0x40000 | (int)step)) { CHECK(0, "the stream's thread does not go back to sleep"); return FALSE; }
        if (ev && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0) return TRUE;
        if ((step = (end - vnow() + 999) / 1000) <= 0) return FALSE;
        if (step > 0xFFFF) step = 0xFFFF;
    }
}

static struct { IAudioClient *ac; IAudioRenderClient *rc; IAudioCaptureClient *cc; IAudioClock2 *clk; HANDLE ev; UINT32 size; UINT64 written; } S;
static WAVEFORMATEX g_wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
static BOOL open_stream(EDataFlow flow, AUDCLNT_SHAREMODE mode, DWORD flags, REFERENCE_TIME dur, REFERENCE_TIME period)
{
    IMMDevice *d = NULL; IAudioClock *c = NULL;
    ZeroMemory(&S, sizeof S);
    IMMDeviceEnumerator_GetDefaultAudioEndpoint(g_en, flow, eConsole, &d);
    if (d) { IMMDevice_Activate(d, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&S.ac); IMMDevice_Release(d); }
    HRESULT hr = S.ac ? IAudioClient_Initialize(S.ac, mode, flags, dur, period, &g_wf, NULL) : E_FAIL;
    CHECK(hr == S_OK, "Initialize %#lx", hr);
    if (hr != S_OK) return FALSE;
    if (flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) IAudioClient_SetEventHandle(S.ac, S.ev = CreateEventW(NULL, FALSE, FALSE, NULL));
    if (flow == eRender) IAudioClient_GetService(S.ac, &IID_IAudioRenderClient, (void **)&S.rc);
    else IAudioClient_GetService(S.ac, &IID_IAudioCaptureClient, (void **)&S.cc);
    IAudioClient_GetService(S.ac, &IID_IAudioClock, (void **)&c);
    IAudioClock_QueryInterface(c, &IID_IAudioClock2, (void **)&S.clk);
    IAudioClock_Release(c);
    IAudioClient_GetBufferSize(S.ac, &S.size);
    return TRUE;
}
static void close_stream(void)
{
    if (S.rc) IAudioRenderClient_Release(S.rc);
    if (S.cc) IAudioCaptureClient_Release(S.cc);
    if (S.clk) IAudioClock2_Release(S.clk);
    if (S.ac) CHECK(IAudioClient_Release(S.ac) == 0, "a reference is left");
    if (S.ev) CloseHandle(S.ev);
}
static BOOL put(UINT32 n)
{
    BYTE *p;
    HRESULT hr = IAudioRenderClient_GetBuffer(S.rc, n, &p);
    if (hr != S_OK) return FALSE;
    IAudioRenderClient_ReleaseBuffer(S.rc, n, AUDCLNT_BUFFERFLAGS_SILENT);
    S.written += n;
    return TRUE;
}
static UINT32 padding(void) { UINT32 n = 0; IAudioClient_GetCurrentPadding(S.ac, &n); return n; }
static LONGLONG pos(void) { UINT64 p = 0; IAudioClock2_GetDevicePosition(S.clk, &p, NULL); return (LONGLONG)p; }
static LONGLONG clamp(LONGLONG v, LONGLONG lo, LONGLONG hi) { return v < lo ? lo : v > hi ? hi : v; }
/* frames of the device's time from t0 (ns) to now; what the server got at t0 is heard after the latency */
static LONGLONG since(LONGLONG t0) { return (vnow() - t0) * 48 / 1000000; }

static void part_end(void)
{
    static const int lat[] = { 0, 1920, 9600 };
    for (int i = 0; i < 3; i++) {
        hook(LATENCY | lat[i]);
        if (!open_stream(eRender, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0)) return;
        put(4800);
        IAudioClient_Start(S.ac);
        LONGLONG t0 = vnow(), second = 0, last = 0, off = 0, back = 0;
        for (int ms = 0; ms < 600; ms++) {
            vwait(NULL, 1000);
            /* the second sound comes after a gap: it begins with the next quantum */
            if (ms == 150) { second = hook(QUANTA) * Q; put(4800); vwait(NULL, 0); }
            LONGLONG h = since(t0) - lat[i], want = clamp(h, 0, 4800) + (second ? clamp(h - second, 0, 4800) : 0), p = pos();
            if (llabs(p - want) > llabs(off)) off = p - want;
            if (p < last) back++;
            last = p;
        }
        printf("end: latency %d: %lld of %llu, at most %lld frames off\n", lat[i], last, S.written, off);
        CHECK(last == (LONGLONG)S.written, "latency %d: the position stops at %lld of %llu", lat[i], last, S.written);
        /* latency 0: each quantum counts as heard when the device takes it */
        CHECK(!back && llabs(off) <= (lat[i] ? 2 : Q), "latency %d: %lld frames off, %lld times backwards", lat[i], off, back);
        close_stream();
    }
}

static void part_reset(void)
{
    static const int before[] = { 0, 30, 100, 260 };   /* ms from Start to Stop; the latency is 200 ms */
    hook(LATENCY | 9600);
    for (int i = 0; i < 4; i++) {
        if (!open_stream(eRender, AUDCLNT_SHAREMODE_SHARED, 0, 5000000, 0)) return;
        put(S.size);
        IAudioClient_Start(S.ac);
        vwait(NULL, before[i] * 1000);
        IAudioClient_Stop(S.ac);
        CHECK(IAudioClient_Reset(S.ac) == S_OK && pos() == 0, "the position after Reset");
        put(9600);
        IAudioClient_Start(S.ac);
        LONGLONG t0 = vnow(), off = 0;
        for (int ms = 0; ms < 450; ms++) {
            vwait(NULL, 1000);
            LONGLONG d = pos() - clamp(since(t0) - 9600, 0, 9600);
            if (llabs(d) > llabs(off)) off = d;
        }
        printf("reset after %d ms: %lld of 9600, at most %lld frames off\n", before[i], pos(), off);
        CHECK(pos() == 9600 && llabs(off) <= 2, "Reset after %d ms: %lld of 9600, %lld frames off", before[i], pos(), off);
        close_stream();
    }
}

static void part_resume(void)
{
    static const int lat[] = { 0, 1920, 9600 };
    for (int i = 0; i < 6; i++) {
        int l = lat[i % 3], asked = i < 3;
        hook(LATENCY | l);
        if (!open_stream(eRender, AUDCLNT_SHAREMODE_SHARED, 0, 10000000, 0)) return;
        put(48000);
        IAudioClient_Start(S.ac);
        vwait(NULL, 310000);
        LONGLONG a = pos(), given = hook(QUANTA) * Q;
        IAudioClient_Stop(S.ac);
        if (asked) { LONGLONG p = pos(); CHECK(p == (LONGLONG)(S.written - padding()), "after Stop: %lld, written - padding %llu", p, S.written - padding()); a = p; }
        Sleep(30);
        if (asked) CHECK(pos() == a, "the position of a stopped stream moves");
        IAudioClient_Start(S.ac);
        LONGLONG t0 = vnow(), last = a, still = 0, longest = 0, back = 0, step = 0, off = 0;
        for (int ms = 1; ms <= 600; ms++) {
            vwait(NULL, 1000);
            LONGLONG p = pos(), want = given + since(t0) - l;
            if (p < last) back++;
            if (p - last > step) step = p - last;
            still = p == last ? still + 1 : 0;
            if (still > longest) longest = still;
            if (asked && want < a) want = a;
            if ((asked || ms > 550) && llabs(p - want) > llabs(off)) off = p - want;
            CHECK(p <= (LONGLONG)(S.written - padding()), "ahead of what the server took");
            last = p;
        }
        printf("resume: latency %d%s: stands still for %lld ms, steps up to %lld, %lld frames off%s\n", l, asked ? ", asked while stopped" : "", longest, step, off, asked ? "" : " in the end");
        /* the server's first quantum comes after 21.3 ms; asked: the time it waits is in the row above */
        CHECK(!back && (asked || longest <= 22) && step <= Q + 50 && llabs(off) <= (l ? 2 : Q), "latency %d: still %lld ms, step %lld, off %lld", l, longest, step, off);
        close_stream();
    }
}

static void part_rate(void)
{
    hook(LATENCY | 9600);
    for (int i = 0; i < 2; i++) {
        IAudioClockAdjustment *adj = NULL;
        if (!open_stream(eRender, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_RATEADJUST, 20000000, 0)) return;
        IAudioClient_GetService(S.ac, &IID_IAudioClockAdjustment, (void **)&adj);
        put(96000);
        IAudioClient_Start(S.ac);
        LONGLONG last = 0, back = 0, most = 0, least = 1000;
        for (int ms = 0; ms < 700; ms++) {
            vwait(NULL, 1000);
            if (!i && ms == 300) IAudioClockAdjustment_SetSampleRate(adj, 96000);
            if (!i && ms == 360) IAudioClockAdjustment_SetSampleRate(adj, 24000);
            if (i && ms >= 100 && ms < 600) IAudioClockAdjustment_SetSampleRate(adj, ms & 1 ? 48480 : 47520);
            LONGLONG p = pos();
            if (p < last) back++;
            if (ms > 250) { if (p - last > most) most = p - last; if (p - last < least) least = p - last; }
            last = p;
        }
        printf("rate: %s: %lld to %lld frames in 1 ms\n", i ? "500 changes by 1 %" : "twice, 60 ms later half the rate", least, most);
        /* 48 frames a ms at the stream's own rate; the quanta of the sound before and after a change are not divided */
        CHECK(!back && (i ? least >= 45 && most <= 51 : least >= 23 && least <= 25 && most >= 95 && most <= 98), "%lld to %lld frames in 1 ms, %lld times backwards", least, most, back);
        IAudioClockAdjustment_Release(adj);
        close_stream();
    }
}

static void part_card(void)
{
    /* 1 % (far more than a real card) is 2 ms before the periods have caught up: one period may be refused in the first second */
    static const struct { int excl, speed, start; } t[] = { { 1, 1005, 0 }, { 1, 995, 0 }, { 0, 990, 1 }, { 0, 997, 0 }, { 0, 1005, 0 } };
    hook(LATENCY | 0);
    for (int i = 0; i < 5; i++) {
        hook(SPEED | t[i].speed);
        if (!open_stream(eRender, t[i].excl ? AUDCLNT_SHAREMODE_EXCLUSIVE : AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                         t[i].excl ? 100000 : 0, t[i].excl ? 100000 : 0)) return;
        put(S.size);
        IAudioClient_Start(S.ac);
        int refused = 0, late = 0, events = 0;
        for (LONGLONG t0 = vnow(); vnow() - t0 < 6000000000LL && vwait(S.ev, 200000); events++)
            if (!put(480)) { refused++; late += vnow() - t0 > 1000000000; printf("card: event %d after %lld ms refused, padding %u\n", events, (vnow() - t0) / 1000000, padding()); }
        printf("card: %s, %d per mille: %d events, %d refused, gaps of %lld frames\n", t[i].excl ? "exclusive" : "shared", t[i].speed, events, refused, hook(STEADY_GAP));
        CHECK(events > 550 && !late && refused <= t[i].start && !hook(STEADY_GAP), "%d per mille: %d events, %d refused, gaps of %lld frames", t[i].speed, events, refused, hook(STEADY_GAP));
        close_stream();
    }
    hook(SPEED | 1000);
}

static void part_pause(void)
{
    hook(LATENCY | 0);
    if (!open_stream(eRender, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0)) return;
    put(S.size);
    IAudioClient_Start(S.ac);
    for (LONGLONG t0 = vnow(); vnow() - t0 < 100000000 && vwait(S.ev, 200000); ) put(480);
    IAudioClient_Stop(S.ac);
    Sleep(30);   /* the stream's thread has gone to wait for Start: it does not see the quantum before */
    hook(0x80000 | 20000);
    ResetEvent(S.ev);
    IAudioClient_Start(S.ac);
    LONGLONG last = 0, longest = 0;
    for (int i = 0; i < 50 && vwait(S.ev, 200000); i++) {
        LONGLONG t = vnow();
        if (i && t - last > longest) longest = t - last;
        last = t;
        put(480);
    }
    printf("pause: after a pause of 20 ms at most %lld ns between two events\n", longest);
    CHECK(longest > 0 && longest <= 10000000, "%lld ns between two events", longest);
    close_stream();
}

static void part_stop(void)   /* on the real clock: only what the server took is compared */
{
    for (int i = 0; i < 2; i++) {
        if (!open_stream(eRender, AUDCLNT_SHAREMODE_SHARED, i ? AUDCLNT_STREAMFLAGS_EVENTCALLBACK : 0, 2000000, 0)) return;
        put(4800);
        IAudioClient_Start(S.ac);
        for (int n = 0; padding() && n < 2000; n++) Sleep(1);
        LONGLONG at = hook(TAKEN);
        CHECK(IAudioClient_Stop(S.ac) == S_OK && IAudioClient_Stop(S.ac) == S_FALSE && pos() == 4800, "Stop");
        for (int n = 0; hook(TAKEN) < 4800 && n < 1000; n++) Sleep(1);
        printf("stop: %lld of 4800 frames at Stop, %lld in the end\n", at, hook(TAKEN));
        CHECK(hook(TAKEN) == 4800, "%lld of 4800 frames were played", hook(TAKEN));
        /* then the server's stream is paused, and Start goes on with new sound */
        LONGLONG q;
        int n = 0;
        do { q = hook(QUANTA); Sleep(60); } while (hook(QUANTA) != q && ++n < 30);
        CHECK(n < 30, "the server's stream still runs");
        put(4800);
        CHECK(IAudioClient_Start(S.ac) == S_OK, "Start");
        for (n = 0; hook(TAKEN) < 9600 && n < 2000; n++) Sleep(1);
        CHECK(hook(TAKEN) == 9600, "after Start: %lld of 9600", hook(TAKEN));
        close_stream();
    }
}

static void part_format(void)
{
    IMMDevice *d = NULL; IAudioClient *a = NULL; WAVEFORMATEX *f = NULL, *f2 = NULL;
    hook(5);   /* a headset comes, 48 kHz; 8: it runs at 96 kHz */
    IMMDeviceEnumerator_GetDefaultAudioEndpoint(g_en, eRender, eConsole, &d);
    IMMDevice_Activate(d, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&a);
    IAudioClient_GetMixFormat(a, &f);
    hook(8);
    IAudioClient_GetMixFormat(a, &f2);
    CHECK(f->nSamplesPerSec == 48000 && f2->nSamplesPerSec == 96000, "the rates are %lu and %lu", f->nSamplesPerSec, f2->nSamplesPerSec);
    DWORD rate = f->nSamplesPerSec;
    f->nSamplesPerSec = 44100; f->nAvgBytesPerSec = 44100 * f->nBlockAlign;
    HRESULT hr = IAudioClient_Initialize(a, AUDCLNT_SHAREMODE_SHARED, 0, 0, 0, f, NULL);
    CHECK(hr == AUDCLNT_E_UNSUPPORTED_FORMAT, "a rate that was never the mix format's: %#lx", hr);
    f->nSamplesPerSec = rate; f->nAvgBytesPerSec = rate * f->nBlockAlign;
    hr = IAudioClient_Initialize(a, AUDCLNT_SHAREMODE_SHARED, 0, 0, 0, f, NULL);
    CHECK(hr == S_OK, "the format GetMixFormat gave: %#lx", hr);
    printf("format: Initialize %#lx\n", hr);
    CoTaskMemFree(f); CoTaskMemFree(f2);
    IAudioClient_Release(a); IMMDevice_Release(d);
    hook(7); hook(6);
}

static void part_packet(void)
{
    /* quanta of 85 ms: most packets of 10 ms came with the one before them, in the same quantum */
    hook(0x10000 | 4096);
    if (!open_stream(eCapture, AUDCLNT_SHAREMODE_SHARED, 0, 0, 0)) return;
    IAudioClient_Start(S.ac);
    UINT64 last_q = 0, last_p = 0; int right = 0, pairs = 0;
    for (DWORD t0 = GetTickCount(); pairs < 24 && GetTickCount() - t0 < 4000; ) {
        BYTE *b; UINT32 n; DWORD fl; UINT64 p, q;
        if (IAudioCaptureClient_GetBuffer(S.cc, &b, &n, &fl, &p, &q) != S_OK) { Sleep(1); continue; }
        IAudioCaptureClient_ReleaseBuffer(S.cc, n);
        if (last_q && p == last_p + n) { LONGLONG d = (LONGLONG)(q - last_q) - n * 10000000LL / 48000; pairs++; right += llabs(d) <= 100; }
        last_q = q; last_p = p;
        Sleep(pairs % 3);
    }
    printf("packet: %d of %d follow the one before by their length\n", right, pairs);
    CHECK(pairs == 24 && right >= 18, "%d of %d", right, pairs);
    close_stream();
    hook(0x10000 | Q);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); int virt; } parts[] = {
        { "end", part_end, 1 }, { "reset", part_reset, 1 }, { "resume", part_resume, 1 }, { "rate", part_rate, 1 }, { "card", part_card, 1 }, { "pause", part_pause, 1 },
        { "stop", part_stop, 0 }, { "format", part_format, 0 }, { "packet", part_packet, 0 } };
    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    hook = (LONGLONG (WINAPI *)(int))(void *)GetProcAddress(mm, "TitaniaAudioTest");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (!hook || CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&g_en) != S_OK) { printf("no hooks or no enumerator\n"); return 1; }
    for (int i = 0; i < (int)(sizeof parts / sizeof *parts); i++)
        if (argc < 2 || !strcmp(argv[1], parts[i].name)) { hook(VIRT | parts[i].virt); hook(LATENCY | 0); parts[i].f(); fflush(stdout); }
    IMMDeviceEnumerator_Release(g_en);
    CoUninitialize();
    printf("%s\n", g_fail ? "TEST_SOUND_CLOCK_1440 FAIL" : "TEST_SOUND_CLOCK_1440 OK");
    return g_fail != 0;
}
