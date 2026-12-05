/* winmm MIDI output (src/winmm_midi.cpp, src/midi_synth.cpp): the Microsoft GS Wavetable Synth and
 * the MIDI mapper, midiOut* and midiStream*, against Windows' behaviour (Wine's Windows-verified
 * winmm midi tests where they pin it down). An error case and a success case per function.
 *
 * With TITANIA_MIDI_DUMP=<file> (and TITANIA_MIDI_SYNTH=builtin) the synthesiser writes what it
 * renders to that file; each session (first open .. last close) rewrites it, so the test checks the
 * sound itself: pitch, pitch bend, drums, running status, volume, master volume SysEx, GM reset,
 * midiOutReset, streams. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stddef.h>
#include <math.h>
#include <windows.h>
#include <mmsystem.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ------------------------------------------------------------------ process stalls */
/* a watcher thread wakes every 5 ms and records the largest gap between its wake-ups: a process the
 * scheduler held back (a loaded machine) renders and sends late, and a short sound test cannot
 * judge what it then hears (the synthesiser resumes where it stopped, the senders' Sleeps end at
 * once). The sound tests are repeated (up to 3 runs) when one failed in a run during which the
 * process stood still for 40 ms or more; a wrong result without such a stall fails as before. */
static volatile LONG stall_max_ms;
static DWORD WINAPI stall_watch(void *arg)
{
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
    for (;;) {
        Sleep(5);
        QueryPerformanceCounter(&b);
        LONG gap = (LONG)((b.QuadPart - a.QuadPart) * 1000 / f.QuadPart) - 5;
        if (gap > stall_max_ms) stall_max_ms = gap;
        a = b;
    }
    return 0;
}
static int fails;
static void retry_on_stall(void (*fn)(void), const char *what)
{
    static HANDLE watcher;
    if (!watcher) { timeBeginPeriod(1); watcher = CreateThread(NULL, 0, stall_watch, NULL, 0, NULL); Sleep(20); }
    for (int run = 1; ; run++) {
        int before = fails;
        stall_max_ms = 0;
        fn();
        if (fails == before || stall_max_ms < 40 || run == 3) return;
        printf("midi: %s run %d void: the process was held back %ld ms; repeated\n", what, run, (long)stall_max_ms);
        fails = before;
    }
}

/* ------------------------------------------------------------------ callbacks */
static volatile LONG cb_open, cb_close, cb_done, cb_pos;
static DWORD_PTR cb_last_p1, cb_inst;
static HMIDIOUT cb_handle;
static void CALLBACK midi_cb(HMIDIOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    cb_handle = h; cb_inst = inst;
    switch (msg) {
    case MOM_OPEN: InterlockedIncrement(&cb_open); break;
    case MOM_CLOSE: InterlockedIncrement(&cb_close); break;
    case MOM_DONE: cb_last_p1 = p1; InterlockedIncrement(&cb_done); break;
    case MOM_POSITIONCB: cb_last_p1 = p1; InterlockedIncrement(&cb_pos); break;
    }
}
static void reset_cb(void) { cb_open = cb_close = cb_done = cb_pos = 0; cb_last_p1 = 0; cb_inst = 0; cb_handle = NULL; }
static int wait_count(volatile LONG *v, LONG n, DWORD ms) { DWORD t0 = GetTickCount(); while (*v < n && GetTickCount() - t0 < ms) Sleep(2); return *v >= n; }

/* reentrancy: a MOM_DONE callback sends a message on the same handle (bug class: a lock held around callbacks) */
static volatile LONG reent_rc = -1;
static void CALLBACK reent_cb(HMIDIOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    if (msg == MOM_DONE) reent_rc = midiOutShortMsg(h, 0x00007BB0);   /* all notes off */
    if (msg == MOM_POSITIONCB) { MMTIME t = { TIME_MS }; reent_rc = midiStreamPosition((HMIDISTRM)h, &t, sizeof t); }
}

/* ------------------------------------------------------------------ rendered output (TITANIA_MIDI_DUMP) */
static char dump_path[MAX_PATH];
static int fluid;   /* FluidSynth with tests/make_sf2.py's SoundFont: one looped sine preset, no drum kit */
static float *pcm; static int pcm_frames, pcm_rate;
static int load_dump(void)
{
    free(pcm); pcm = NULL; pcm_frames = 0;
    HANDLE f = CreateFileA(dump_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD size = GetFileSize(f, NULL), got = 0;
    BYTE *b = malloc(size + 1);
    ReadFile(f, b, size, &got, NULL);
    CloseHandle(f);
    if (got < 44 || memcmp(b, "RIFF", 4) || memcmp(b + 36, "data", 4)) { free(b); return 0; }
    memcpy(&pcm_rate, b + 24, 4);
    pcm_frames = (int)((got - 44) / 8);
    pcm = malloc((size_t)pcm_frames * 8 + 8);
    memcpy(pcm, b + 44, (size_t)pcm_frames * 8);
    free(b);
    return 1;
}
static double rms(int from, int to)
{
    double s = 0;
    if (to > pcm_frames) to = pcm_frames;
    if (from < 0) from = 0;
    if (to <= from) return 0;
    for (int i = from; i < to; i++) s += pcm[2 * i] * pcm[2 * i] + pcm[2 * i + 1] * pcm[2 * i + 1];
    return sqrt(s / (2.0 * (to - from)));
}
static double peak(int from, int to)
{
    double m = 0;
    if (to > pcm_frames) to = pcm_frames;
    for (int i = from < 0 ? 0 : from; i < to; i++) { double a = fabs(pcm[2 * i]) + fabs(pcm[2 * i + 1]); if (a > m) m = a; }
    return m;
}
static int first_sound(void) { for (int i = 0; i < pcm_frames; i++) if (fabs(pcm[2 * i]) + fabs(pcm[2 * i + 1]) > 1e-3) return i; return -1; }
static double goertzel(int from, int n, double f)
{
    double k = 2 * cos(2 * M_PI * f / pcm_rate), s1 = 0, s2 = 0;
    if (from + n > pcm_frames) n = pcm_frames - from;
    if (n <= 0) return 0;
    for (int i = 0; i < n; i++) { double s0 = (pcm[2 * (from + i)] + pcm[2 * (from + i) + 1]) + k * s1 - s2; s2 = s1; s1 = s0; }
    return sqrt(fabs(s1 * s1 + s2 * s2 - k * s1 * s2)) * 2 / n;
}
/* the strongest of a few candidate fundamentals in the loudest part */
static double dominant(const double *f, int nf)
{
    int start = first_sound(), n = pcm_rate / 5;
    double best = -1, bf = 0;
    if (start < 0) return 0;
    start += pcm_rate / 50;
    for (int i = 0; i < nf; i++) { double m = goertzel(start, n, f[i]); if (m > best) { best = m; bf = f[i]; } }
    return bf;
}
static void send_long(HMIDIOUT h, const BYTE *data, DWORD n)
{
    MIDIHDR hdr = { 0 };
    hdr.lpData = (LPSTR)data; hdr.dwBufferLength = hdr.dwBytesRecorded = n;
    CHECK(midiOutPrepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
    CHECK(midiOutLongMsg(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR && (hdr.dwFlags & MHDR_DONE) && !(hdr.dwFlags & MHDR_INQUEUE));
    CHECK(midiOutUnprepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
}
static const BYTE gm_reset[] = { 0xF0, 0x7E, 0x7F, 0x09, 0x01, 0xF7 };
static const BYTE gs_reset[] = { 0xF0, 0x41, 0x10, 0x42, 0x12, 0x40, 0x00, 0x7F, 0x00, 0x41, 0xF7 };
static const BYTE vol_off[] = { 0xF0, 0x7F, 0x7F, 0x04, 0x01, 0x00, 0x00, 0xF7 };
static const BYTE vol_full[] = { 0xF0, 0x7F, 0x7F, 0x04, 0x01, 0x7F, 0x7F, 0xF7 };

static HMIDIOUT open0(void) { HMIDIOUT h = NULL; CHECK(midiOutOpen(&h, 0, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && h); return h; }

static void test_sound_once(void);
static void test_sound(void) { retry_on_stall(test_sound_once, "sound"); }
static void test_sound_once(void)
{
    HMIDIOUT h;
    static const double cands[] = { 392.0, 415.3, 440.0, 466.2, 493.9, 523.3 };

    /* a piano A4 sounds at 440 Hz */
    h = open0();
    midiOutShortMsg(h, 0x007F4590);   /* note on 69 */
    Sleep(300);
    midiOutShortMsg(h, 0x00004580);
    Sleep(50);
    midiOutClose(h);
    CHECK(load_dump());
    printf("midi: piano A4: %d frames at %d Hz, rms %.4f, peak %.3f\n", pcm_frames, pcm_rate, rms(0, pcm_frames), peak(0, pcm_frames));
    CHECK(pcm_rate >= 8000 && pcm_frames > pcm_rate / 4);
    CHECK(rms(0, pcm_frames) > 0.01);
    CHECK(dominant(cands, 6) == 440.0);
    CHECK(peak(0, pcm_frames) <= 1.0001);   /* the output stays in range */

    /* pitch bend: +8191 with the default range of 2 semitones is B4; the range set through RPN 0 to 1 semitone, A#4 */
    h = open0();
    midiOutShortMsg(h, 0x007F40E0);   /* bend up (0x3FFF) */
    midiOutShortMsg(h, 0x007F4590);
    Sleep(300);
    midiOutClose(h);
    CHECK(load_dump() && dominant(cands, 6) == 493.9);
    h = open0();
    midiOutShortMsg(h, 0x000065B0); midiOutShortMsg(h, 0x000064B0);   /* RPN 0 */
    midiOutShortMsg(h, 0x000106B0);                                    /* data entry: 1 semitone */
    midiOutShortMsg(h, 0x007F7FE0);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(300);
    midiOutClose(h);
    CHECK(load_dump() && dominant(cands, 6) == 466.2);

    /* running status: a status byte once, then data bytes only */
    h = open0();
    midiOutShortMsg(h, 0x007F4590);
    midiOutShortMsg(h, 0x00007F48);   /* note 72 (C5), velocity 127, running status 0x90 */
    Sleep(300);
    midiOutClose(h);
    {
        static const double c2[] = { 440.0, 523.3 };
        CHECK(load_dump() && rms(0, pcm_frames) > 0.01);
        int s = first_sound() + pcm_rate / 50;
        CHECK(s > 0 && goertzel(s, pcm_rate / 5, 523.3) > 0.2 * goertzel(s, pcm_rate / 5, 440.0));   /* both notes sound */
        (void)c2;
    }

    /* drums: channel 10 plays the kit (a bass drum is not silent) */
    if (!fluid) {
        h = open0();
        midiOutShortMsg(h, 0x007F2499);
        Sleep(200);
        midiOutClose(h);
        CHECK(load_dump() && rms(0, pcm_frames) > 0.005);
    }

    /* midiOutSetVolume(0) silences the synth completely */
    h = open0();
    CHECK(midiOutSetVolume(h, 0) == MMSYSERR_NOERROR);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(250);
    CHECK(midiOutSetVolume(h, 0xFFFFFFFF) == MMSYSERR_NOERROR);
    midiOutShortMsg(h, 0x00004580);
    Sleep(30);
    midiOutClose(h);
    CHECK(load_dump() && peak(0, pcm_rate / 5) == 0.0);
    /* left only: the right channel is silent */
    h = open0();
    CHECK(midiOutSetVolume(h, 0x0000FFFF) == MMSYSERR_NOERROR);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(250);
    midiOutClose(h);
    {
        double l = 0, r = 0;
        CHECK(load_dump());
        for (int i = 0; i < pcm_frames; i++) { l += fabs(pcm[2 * i]); r += fabs(pcm[2 * i + 1]); }
        CHECK(l > 1.0 && r == 0.0);
    }
    /* the same on a synthesiser that is already running: a note sent right after midiOutSetVolume
     * starts at the new volume (bug: the volume ramped from the old value to the end of the render
     * block, so the note sounded at up to the old level; the checks above passed only when the
     * render thread happened to read the new volume before its first block) */
    h = open0();
    Sleep(100);
    CHECK(midiOutSetVolume(h, 0) == MMSYSERR_NOERROR);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(250);
    midiOutClose(h);
    CHECK(load_dump());
    printf("midi: volume 0 on a running synth: peak %.5f\n", peak(0, pcm_frames));
    CHECK(peak(0, pcm_frames) == 0.0);
    h = open0();
    Sleep(100);
    CHECK(midiOutSetVolume(h, 0x0000FFFF) == MMSYSERR_NOERROR);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(250);
    midiOutClose(h);
    {
        double l = 0, r = 0;
        CHECK(load_dump());
        for (int i = 0; i < pcm_frames; i++) { l += fabs(pcm[2 * i]); r += fabs(pcm[2 * i + 1]); }
        CHECK(l > 1.0 && r == 0.0);
    }
    /* a volume change while a note sounds ramps (5 ms): no step in the waveform. A step from full
     * volume to 0 jumps by up to the note's peak; the note itself moves at most ~2 pi f / rate x
     * peak per frame */
    h = open0();
    CHECK(midiOutSetVolume(h, 0xFFFFFFFF) == MMSYSERR_NOERROR);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(150);
    midiOutSetVolume(h, 0);
    Sleep(100);
    midiOutSetVolume(h, 0xFFFFFFFF);
    midiOutClose(h);
    {
        double jump = 0, pk;
        CHECK(load_dump());
        pk = peak(0, pcm_frames) / 2;
        for (int i = 1; i < pcm_frames; i++) { double d = fabs(pcm[2 * i] - pcm[2 * i - 2]); if (d > jump) jump = d; }
        printf("midi: volume ramp: largest step %.4f (peak %.4f)\n", jump, pk);
        CHECK(pk > 0.05 && jump < pk * 0.25);
    }
    h = open0();
    midiOutSetVolume(h, 0xFFFFFFFF);
    midiOutClose(h);

    /* SysEx master volume off: silence; GM reset afterwards restores sound */
    h = open0();
    send_long(h, vol_off, sizeof vol_off);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(250);
    midiOutShortMsg(h, 0x00004580);
    send_long(h, vol_full, sizeof vol_full);
    Sleep(20);
    midiOutClose(h);
    CHECK(load_dump() && peak(0, pcm_rate / 5) == 0.0);

    /* GM reset: a channel muted with CC 7 = 0 sounds again after GM System On */
    h = open0();
    midiOutShortMsg(h, 0x000007B0);   /* volume 0 */
    midiOutShortMsg(h, 0x007F4590);
    Sleep(250);
    send_long(h, gm_reset, sizeof gm_reset);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(250);
    midiOutClose(h);
    CHECK(load_dump());
    {
        int s = first_sound();
        printf("midi: GM reset: sound starts at %d ms\n", s < 0 ? -1 : s * 1000 / pcm_rate);
        CHECK(s >= pcm_rate / 5);   /* not before the reset */
    }
    /* GS reset does the same */
    h = open0();
    midiOutShortMsg(h, 0x000007B0);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(200);
    send_long(h, gs_reset, sizeof gs_reset);
    midiOutShortMsg(h, 0x007F4590);
    Sleep(200);
    midiOutClose(h);
    CHECK(load_dump());
    printf("midi: GS reset: sound starts at %d ms (peak before the reset %.5f)\n", first_sound() * 1000 / pcm_rate, peak(0, pcm_rate * 15 / 100));
    CHECK(first_sound() >= pcm_rate * 15 / 100);

    /* midiOutReset ends sustained notes (an organ would hold forever), also those held by the sustain pedal */
    h = open0();
    midiOutShortMsg(h, fluid ? 0x000000C0 : 0x000010C0);   /* program 17: drawbar organ */
    midiOutShortMsg(h, 0x007F40B0);   /* sustain on */
    midiOutShortMsg(h, 0x007F4590);
    midiOutShortMsg(h, 0x00004580);   /* held by the pedal */
    Sleep(200);
    CHECK(midiOutReset(h) == MMSYSERR_NOERROR);
    Sleep(700);
    midiOutClose(h);
    CHECK(load_dump());
    CHECK(rms(pcm_rate / 20, pcm_rate / 6) > 0.01);
    CHECK(peak(pcm_frames - pcm_rate / 10, pcm_frames) < 1e-3);
    /* the sustain pedal holds a note after its note-off, releasing the pedal ends it */
    h = open0();
    midiOutShortMsg(h, fluid ? 0x000000C0 : 0x000010C0);
    midiOutShortMsg(h, 0x007F40B0);
    midiOutShortMsg(h, 0x007F4590);
    midiOutShortMsg(h, 0x00004580);
    Sleep(250);
    midiOutShortMsg(h, 0x000040B0);   /* pedal up */
    Sleep(700);
    midiOutClose(h);
    CHECK(load_dump() && rms(pcm_rate / 10, pcm_rate / 5) > 0.01 && peak(pcm_frames - pcm_rate / 10, pcm_frames) < 1e-3);

    /* a stream plays its events in time: two notes 24 ticks (250 ms at 120 bpm, 48 ppqn) apart */
    {
        HMIDISTRM s; UINT dev = 0;
        DWORD ev[] = { 0, 0, 0x000010C0 /* organ: short release */, 0, 0, 0x007F4590, 24, 0, 0x00004580, 0, 0, 0x007F4890, 24, 0, 0x00004880 };
        MIDIHDR hdr = { 0 };
        MIDIPROPTIMEDIV td = { sizeof td, 48 };
        if (fluid) ev[2] = 0x000000C0;
        CHECK(midiStreamOpen(&s, &dev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR);
        CHECK(midiStreamProperty(s, (BYTE *)&td, MIDIPROP_SET | MIDIPROP_TIMEDIV) == MMSYSERR_NOERROR);
        hdr.lpData = (LPSTR)ev; hdr.dwBufferLength = hdr.dwBytesRecorded = sizeof ev;
        CHECK(midiOutPrepareHeader((HMIDIOUT)s, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
        CHECK(midiStreamOut(s, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
        CHECK(midiStreamRestart(s) == MMSYSERR_NOERROR);
        DWORD t0 = GetTickCount();
        while (!(hdr.dwFlags & MHDR_DONE) && GetTickCount() - t0 < 3000) Sleep(5);
        CHECK(hdr.dwFlags & MHDR_DONE);
        midiOutUnprepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
        midiStreamClose(s);
        CHECK(load_dump());
        int a = first_sound();
        CHECK(a >= 0);
        if (a >= 0) {
            int n = pcm_rate / 8, b = a + pcm_rate / 4 + pcm_rate / 20;   /* the second note, past its start */
            CHECK(goertzel(a + pcm_rate / 50, n, 440.0) > 2 * goertzel(a + pcm_rate / 50, n, 523.3));
            CHECK(goertzel(b, n, 523.3) > 2 * goertzel(b, n, 440.0));
        }
    }
}

/* ------------------------------------------------------------------ API */
static void test_caps(void)
{
    MIDIOUTCAPSA ca; MIDIOUTCAPSW cw;
    CHECK(midiOutGetNumDevs() == 1);
    CHECK(midiOutGetDevCapsA(0, &ca, sizeof ca) == MMSYSERR_NOERROR);
    CHECK(!strcmp(ca.szPname, "Microsoft GS Wavetable Synth") && ca.wMid == MM_MICROSOFT && ca.wPid == 27 && ca.wTechnology == MOD_SWSYNTH);
    CHECK(ca.wVoices == 32 && ca.wNotes == 32 && ca.wChannelMask == 0xFFFF && (ca.dwSupport & MIDICAPS_VOLUME) && !(ca.dwSupport & MIDICAPS_CACHE));
    CHECK(midiOutGetDevCapsW(0, &cw, sizeof cw) == MMSYSERR_NOERROR && !wcscmp(cw.szPname, L"Microsoft GS Wavetable Synth"));
    CHECK(midiOutGetDevCapsA(MIDI_MAPPER, &ca, sizeof ca) == MMSYSERR_NOERROR && !strcmp(ca.szPname, "Microsoft MIDI Mapper") && ca.wTechnology == MOD_MAPPER);
    CHECK(midiOutGetDevCapsW(MIDI_MAPPER, &cw, sizeof cw) == MMSYSERR_NOERROR && cw.wTechnology == MOD_MAPPER);
    CHECK(midiOutGetDevCapsA(1, &ca, sizeof ca) == MMSYSERR_BADDEVICEID);
    CHECK(midiOutGetDevCapsA(0, NULL, sizeof ca) == MMSYSERR_INVALPARAM);
    CHECK(midiOutGetDevCapsW((UINT_PTR)0xdead0, &cw, sizeof cw) == MMSYSERR_BADDEVICEID);
    /* a short size copies only what fits */
    memset(&ca, 0xCC, sizeof ca);
    CHECK(midiOutGetDevCapsA(0, &ca, 4) == MMSYSERR_NOERROR && ca.wMid == MM_MICROSOFT && ca.wPid == 27 && ca.szPname[0] == (char)0xCC);
    /* MIDI input: still no devices */
    MIDIINCAPSA ia;
    CHECK(midiInGetNumDevs() == 0 && midiInGetDevCapsA(0, &ia, sizeof ia) == MMSYSERR_BADDEVICEID);
    char text[256]; WCHAR wtext[256];
    CHECK(midiOutGetErrorTextA(MIDIERR_UNPREPARED, text, sizeof text) == MMSYSERR_NOERROR && strstr(text, "MIDI header"));
    CHECK(midiOutGetErrorTextW(MIDIERR_STILLPLAYING, wtext, 256) == MMSYSERR_NOERROR && wtext[0]);
    CHECK(midiOutGetErrorTextA(1000, text, sizeof text) == MMSYSERR_BADERRNUM);
    CHECK(midiOutGetErrorTextA(MIDIERR_UNPREPARED, NULL, 10) == MMSYSERR_INVALPARAM);
}

static void test_open_close(void)
{
    HMIDIOUT h = (HMIDIOUT)1, h2;
    UINT id = 77;
    CHECK(midiOutOpen(NULL, 0, 0, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(midiOutOpen(&h, 1, 0, 0, 0) == MMSYSERR_BADDEVICEID && h == NULL);
    CHECK(midiOutOpen(&h, 0, (DWORD_PTR)0xdead0, 0, CALLBACK_WINDOW) == MMSYSERR_INVALPARAM && h == NULL);
    reset_cb();
    CHECK(midiOutOpen(&h, 0, (DWORD_PTR)midi_cb, 0x1234, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && h);
    CHECK(cb_open == 1 && cb_handle == h && cb_inst == 0x1234);
    CHECK(midiOutGetID(h, &id) == MMSYSERR_NOERROR && id == 0);
    CHECK(midiOutGetID(h, NULL) == MMSYSERR_INVALPARAM);
    CHECK(midiOutGetID((HMIDIOUT)0xdead0, &id) == MMSYSERR_INVALHANDLE);
    /* a second handle on the same synth, and the mapper */
    CHECK(midiOutOpen(&h2, MIDI_MAPPER, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && h2 && h2 != h);
    CHECK(midiOutGetID(h2, &id) == MMSYSERR_NOERROR && id == MIDI_MAPPER);
    MIDIOUTCAPSA ca;
    CHECK(midiOutGetDevCapsA((UINT_PTR)h2, &ca, sizeof ca) == MMSYSERR_NOERROR && ca.wTechnology == MOD_MAPPER);   /* by handle */
    CHECK(midiOutGetDevCapsA((UINT_PTR)h, &ca, sizeof ca) == MMSYSERR_NOERROR && ca.wTechnology == MOD_SWSYNTH);
    CHECK(midiOutClose(h2) == MMSYSERR_NOERROR);
    CHECK(midiOutClose(h2) == MMSYSERR_INVALHANDLE);   /* closed twice */
    CHECK(midiOutShortMsg(h2, 0x90) == MMSYSERR_INVALHANDLE);
    CHECK(midiOutClose(h) == MMSYSERR_NOERROR && cb_close == 1);
    CHECK(midiOutClose(NULL) == MMSYSERR_INVALHANDLE);
    /* a NULL window gets no notifications (and posts nothing to the thread) */
    MSG m;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {}
    CHECK(midiOutOpen(&h, 0, 0, 0, CALLBACK_WINDOW) == MMSYSERR_NOERROR);
    CHECK(midiOutClose(h) == MMSYSERR_NOERROR);
    CHECK(!PeekMessageA(&m, (HWND)-1, 0, 0, PM_REMOVE));
    /* window, thread and event notifications */
    HWND w = CreateWindowExA(0, "static", "midi", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(midiOutOpen(&h, 0, (DWORD_PTR)w, 0, CALLBACK_WINDOW) == MMSYSERR_NOERROR);
    CHECK(PeekMessageA(&m, w, 0, 0, PM_REMOVE) && m.message == MM_MOM_OPEN && m.wParam == (WPARAM)h);
    CHECK(midiOutClose(h) == MMSYSERR_NOERROR);
    CHECK(PeekMessageA(&m, w, 0, 0, PM_REMOVE) && m.message == MM_MOM_CLOSE && m.wParam == (WPARAM)h);
    DestroyWindow(w);
    CHECK(midiOutOpen(&h, 0, GetCurrentThreadId(), 0, CALLBACK_THREAD) == MMSYSERR_NOERROR);
    CHECK(PeekMessageA(&m, (HWND)-1, 0, 0, PM_REMOVE) && m.message == MM_MOM_OPEN);
    midiOutClose(h);
    CHECK(PeekMessageA(&m, (HWND)-1, 0, 0, PM_REMOVE) && m.message == MM_MOM_CLOSE);
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(midiOutOpen(&h, 0, (DWORD_PTR)ev, 0, CALLBACK_EVENT) == MMSYSERR_NOERROR && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    midiOutClose(h);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    CloseHandle(ev);
}

static void test_messages(void)
{
    HMIDIOUT h; MIDIHDR hdr; BYTE buf[70000];
    reset_cb();
    CHECK(midiOutOpen(&h, 0, (DWORD_PTR)midi_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR);
    CHECK(midiOutShortMsg(h, 0x007F3C90) == MMSYSERR_NOERROR);
    CHECK(midiOutShortMsg(h, 0x00003C80) == MMSYSERR_NOERROR);
    CHECK(midiOutShortMsg(h, 0x000000F8) == MMSYSERR_NOERROR);   /* realtime: ignored */
    CHECK(midiOutShortMsg(h, 0x00003C40) == MMSYSERR_NOERROR);   /* running status */
    CHECK(midiOutShortMsg((HMIDIOUT)0xdead0, 0x90) == MMSYSERR_INVALHANDLE);
    /* headers, as Windows treats them (Wine's midi tests) */
    memset(&hdr, 0, sizeof hdr);
    hdr.lpData = (LPSTR)buf; hdr.dwBufferLength = sizeof buf; hdr.dwFlags = MHDR_DONE; hdr.dwUser = 0x56FA552C; hdr.dwOffset = 0xDEADBEEF;
    memset(buf, 0, sizeof buf);
    CHECK(midiOutLongMsg(h, &hdr, sizeof hdr) == MIDIERR_UNPREPARED && hdr.dwFlags == MHDR_DONE);
    CHECK(midiOutPrepareHeader(h, &hdr, offsetof(MIDIHDR, dwOffset) - 1) == MMSYSERR_INVALPARAM && hdr.dwFlags == MHDR_DONE);
    CHECK(midiOutPrepareHeader(h, NULL, sizeof hdr) == MMSYSERR_INVALPARAM);
    CHECK(midiOutPrepareHeader((HMIDIOUT)0xdead0, &hdr, sizeof hdr) == MMSYSERR_INVALHANDLE);
    CHECK(midiOutPrepareHeader(h, &hdr, offsetof(MIDIHDR, dwOffset)) == MMSYSERR_NOERROR && hdr.dwFlags == MHDR_PREPARED);   /* clears DONE */
    hdr.dwFlags |= MHDR_DONE | MHDR_INQUEUE;
    CHECK(midiOutPrepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR && hdr.dwFlags == (MHDR_PREPARED | MHDR_DONE | MHDR_INQUEUE));   /* prepared: untouched */
    CHECK(midiOutLongMsg(h, &hdr, sizeof hdr) == MIDIERR_STILLPLAYING);
    CHECK(midiOutUnprepareHeader(h, &hdr, sizeof hdr) == MIDIERR_STILLPLAYING && hdr.dwFlags == (MHDR_PREPARED | MHDR_DONE | MHDR_INQUEUE));
    hdr.dwFlags &= ~MHDR_INQUEUE;
    CHECK(midiOutUnprepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR && hdr.dwFlags == MHDR_DONE);
    hdr.dwFlags |= MHDR_INQUEUE;
    CHECK(midiOutUnprepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR && hdr.dwFlags == (MHDR_INQUEUE | MHDR_DONE));   /* not prepared: nothing to do */
    CHECK(midiOutUnprepareHeader(h, &hdr, offsetof(MIDIHDR, dwOffset) - 1) == MMSYSERR_INVALPARAM);
    hdr.dwFlags = 0;
    /* a 70000-byte long message (more than 64 KiB is fine outside streams); done when the call returns */
    CHECK(midiOutPrepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
    LONG before = cb_done;
    CHECK(midiOutLongMsg(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR && hdr.dwFlags == (MHDR_PREPARED | MHDR_DONE));
    CHECK(cb_done == before + 1 && cb_last_p1 == (DWORD_PTR)&hdr);
    CHECK(midiOutUnprepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR && hdr.dwFlags == MHDR_DONE);
    CHECK(hdr.dwUser == 0x56FA552C && hdr.dwOffset == 0xDEADBEEF);
    /* SysEx split over two long messages */
    {
        static BYTE a[] = { 0xF0, 0x7E, 0x7F }, b[] = { 0x09, 0x01, 0xF7 };
        MIDIHDR h1 = { (LPSTR)a, sizeof a }, h2 = { (LPSTR)b, sizeof b };
        midiOutPrepareHeader(h, &h1, sizeof h1); midiOutPrepareHeader(h, &h2, sizeof h2);
        CHECK(midiOutLongMsg(h, &h1, sizeof h1) == MMSYSERR_NOERROR && midiOutLongMsg(h, &h2, sizeof h2) == MMSYSERR_NOERROR);
        midiOutUnprepareHeader(h, &h1, sizeof h1); midiOutUnprepareHeader(h, &h2, sizeof h2);
    }
    /* reentrancy */
    midiOutClose(h);
    CHECK(midiOutOpen(&h, 0, (DWORD_PTR)reent_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR);
    memset(&hdr, 0, sizeof hdr);
    hdr.lpData = (LPSTR)gm_reset; hdr.dwBufferLength = sizeof gm_reset;
    midiOutPrepareHeader(h, &hdr, sizeof hdr);
    reent_rc = -1;
    CHECK(midiOutLongMsg(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR && reent_rc == MMSYSERR_NOERROR);
    midiOutUnprepareHeader(h, &hdr, sizeof hdr);
    /* volume: by handle and by device ID; the mapper reports 0xFFFFFFFF until set */
    DWORD v = 0;
    CHECK(midiOutGetVolume(h, NULL) == MMSYSERR_INVALPARAM);
    CHECK(midiOutGetVolume((HMIDIOUT)0xdead0, &v) == MMSYSERR_INVALHANDLE);
    CHECK(midiOutSetVolume((HMIDIOUT)0xdead0, 0) == MMSYSERR_INVALHANDLE);
    CHECK(midiOutSetVolume(h, 0x40008000) == MMSYSERR_NOERROR && midiOutGetVolume(h, &v) == MMSYSERR_NOERROR && v == 0x40008000);
    CHECK(midiOutGetVolume((HMIDIOUT)0, &v) == MMSYSERR_NOERROR && v == 0x40008000);   /* device 0 */
    CHECK(midiOutGetVolume((HMIDIOUT)(UINT_PTR)MIDI_MAPPER, &v) == MMSYSERR_NOERROR && v == 0xFFFFFFFF);
    CHECK(midiOutGetVolume((HMIDIOUT)1, &v) == MMSYSERR_INVALHANDLE);   /* no device 1 */
    CHECK(midiOutSetVolume((HMIDIOUT)(UINT_PTR)MIDI_MAPPER, 0x12345678) == MMSYSERR_NOERROR);
    CHECK(midiOutGetVolume((HMIDIOUT)(UINT_PTR)MIDI_MAPPER, &v) == MMSYSERR_NOERROR && v == 0x12345678);
    CHECK(midiOutGetVolume(h, &v) == MMSYSERR_NOERROR && v == 0x12345678);   /* forwarded to the synth */
    midiOutSetVolume(h, 0xFFFFFFFF);
    midiOutSetVolume((HMIDIOUT)(UINT_PTR)MIDI_MAPPER, 0xFFFFFFFF);
    /* the rest */
    CHECK(midiOutReset(h) == MMSYSERR_NOERROR && midiOutReset((HMIDIOUT)0xdead0) == MMSYSERR_INVALHANDLE);
    WORD patches[128] = { 0 };
    CHECK(midiOutCachePatches(h, 0, patches, MIDI_CACHE_ALL) == MMSYSERR_NOTSUPPORTED);
    CHECK(midiOutCacheDrumPatches(h, 0, patches, MIDI_CACHE_ALL) == MMSYSERR_NOTSUPPORTED);
    CHECK(midiOutCachePatches((HMIDIOUT)0xdead0, 0, patches, MIDI_CACHE_ALL) == MMSYSERR_INVALHANDLE);
    CHECK(midiOutMessage(h, 0x4000, 0, 0) == MMSYSERR_NOTSUPPORTED && midiOutMessage((HMIDIOUT)0xdead0, 0x4000, 0, 0) == MMSYSERR_INVALHANDLE);
    CHECK(midiConnect((HMIDI)0xdead0, h, NULL) == MMSYSERR_INVALHANDLE && midiDisconnect((HMIDI)0xdead0, h, NULL) == MMSYSERR_INVALHANDLE);
    CHECK(midiOutClose(h) == MMSYSERR_NOERROR);
}

/* many threads send at once, and the ring fills up: nothing is lost to an error, nothing deadlocks */
static HMIDIOUT flood_h;
static volatile LONG flood_err, flood_drop, flood_worst;
static DWORD WINAPI flood(void *p)
{
    for (int i = 0; i < 20000; i++) {
        DWORD m = 0x90 | ((DWORD)(i & 0x3F) + 30) << 8 | (i & 1 ? 0 : 0x400000) | (DWORD)(ULONG_PTR)p;
        DWORD t0 = GetTickCount();
        MMRESULT r = midiOutShortMsg(flood_h, m);
        DWORD dt = GetTickCount() - t0;
        if (dt > (DWORD)flood_worst) flood_worst = (LONG)dt;
        if (r == MIDIERR_NOTREADY) InterlockedIncrement(&flood_drop);
        else if (r != MMSYSERR_NOERROR) InterlockedIncrement(&flood_err);
    }
    return 0;
}
static void test_threads(void)
{
    HANDLE t[4];
    CHECK(midiOutOpen(&flood_h, 0, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR);
    DWORD t0 = GetTickCount();
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, flood, (void *)(ULONG_PTR)i, 0, NULL);
    CHECK(WaitForMultipleObjects(4, t, TRUE, 20000) == WAIT_OBJECT_0);
    printf("midi: 80000 short messages from 4 threads in %lu ms\n", GetTickCount() - t0);
    for (int i = 0; i < 4; i++) CloseHandle(t[i]);
    /* faster than real time, more than the ring holds: some may be refused (MIDIERR_NOTREADY), but no
     * call waits long (Windows never blocks in midiOutShortMsg) and nothing else fails */
    printf("midi: flood: %ld refused, worst call %ld ms\n", flood_drop, flood_worst);
    CHECK(flood_err == 0);
    CHECK(flood_worst < 100);
    CHECK(midiOutReset(flood_h) == MMSYSERR_NOERROR);
    CHECK(midiOutClose(flood_h) == MMSYSERR_NOERROR);
}

typedef struct { DWORD delta, stream, event; } SEV;
static void test_stream(void)
{
    HMIDISTRM s = (HMIDISTRM)1; UINT dev = 0;
    MIDIPROPTEMPO tp; MIDIPROPTIMEDIV td; MMTIME t; MIDIHDR hdr;
    SEV nops[2] = { { 0, 0, (MEVT_NOP << 24) | MEVT_F_CALLBACK }, { 12, 0, (MEVT_NOP << 24) | MEVT_F_CALLBACK } };

    CHECK(midiStreamOpen(NULL, &dev, 1, 0, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(midiStreamOpen(&s, NULL, 1, 0, 0, 0) == MMSYSERR_INVALPARAM && s == NULL);
    CHECK(midiStreamOpen(&s, &dev, 2, 0, 0, 0) == MMSYSERR_INVALPARAM);
    dev = 1;
    CHECK(midiStreamOpen(&s, &dev, 1, 0, 0, 0) == MMSYSERR_BADDEVICEID);
    dev = 0;
    CHECK(midiStreamOpen(&s, &dev, 1, (DWORD_PTR)0xDEADBEEF, 0, CALLBACK_WINDOW) == MMSYSERR_INVALPARAM);
    reset_cb();
    CHECK(midiStreamOpen(&s, &dev, 1, (DWORD_PTR)midi_cb, 0x77, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && s && cb_open == 1);
    /* defaults: 500000 us per quarter note, 24 ticks per quarter note */
    tp.cbStruct = sizeof tp; td.cbStruct = sizeof td;
    CHECK(midiStreamProperty(s, (BYTE *)&tp, MIDIPROP_GET | MIDIPROP_TEMPO) == MMSYSERR_NOERROR && tp.dwTempo == 500000);
    CHECK(midiStreamProperty(s, (BYTE *)&td, MIDIPROP_GET | MIDIPROP_TIMEDIV) == MMSYSERR_NOERROR && td.dwTimeDiv == 24);
    CHECK(midiStreamProperty(s, (BYTE *)&tp, MIDIPROP_TEMPO) == MMSYSERR_INVALPARAM);                                   /* neither GET nor SET */
    CHECK(midiStreamProperty(s, (BYTE *)&tp, MIDIPROP_GET | MIDIPROP_SET | MIDIPROP_TEMPO) == MMSYSERR_INVALPARAM);     /* both */
    CHECK(midiStreamProperty(s, (BYTE *)&tp, MIDIPROP_GET | 4) == MMSYSERR_INVALPARAM);                                 /* unknown */
    CHECK(midiStreamProperty(s, NULL, MIDIPROP_GET | MIDIPROP_TEMPO) == MMSYSERR_INVALPARAM);
    tp.cbStruct = 4;
    CHECK(midiStreamProperty(s, (BYTE *)&tp, MIDIPROP_GET | MIDIPROP_TEMPO) == MMSYSERR_INVALPARAM);
    tp.cbStruct = sizeof tp;
    CHECK(midiStreamProperty((HMIDISTRM)0xdead0, (BYTE *)&tp, MIDIPROP_GET | MIDIPROP_TEMPO) == MMSYSERR_INVALHANDLE);
    /* a plain midiOut handle is not a stream */
    {
        HMIDIOUT o;
        midiOutOpen(&o, 0, 0, 0, 0);
        CHECK(midiStreamRestart((HMIDISTRM)o) == MMSYSERR_INVALHANDLE && midiStreamProperty((HMIDISTRM)o, (BYTE *)&tp, MIDIPROP_GET | MIDIPROP_TEMPO) == MMSYSERR_INVALHANDLE);
        midiOutClose(o);
    }
    /* position before playing */
    t.wType = TIME_MS;
    CHECK(midiStreamPosition(s, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_MS && t.u.ms == 0);
    CHECK(midiStreamPosition(s, &t, sizeof t - 1) == MMSYSERR_INVALPARAM);
    CHECK(midiStreamPosition(s, NULL, sizeof t) == MMSYSERR_INVALPARAM);
    CHECK(midiStreamPosition((HMIDISTRM)0xdead0, &t, sizeof t) == MMSYSERR_INVALHANDLE);
    /* midiStreamOut errors */
    memset(&hdr, 0, sizeof hdr);
    hdr.lpData = (LPSTR)nops; hdr.dwBufferLength = hdr.dwBytesRecorded = sizeof nops;
    CHECK(midiStreamOut(s, &hdr, sizeof hdr) == MIDIERR_UNPREPARED);
    CHECK(midiStreamOut((HMIDISTRM)0xdead0, &hdr, sizeof hdr) == MMSYSERR_INVALHANDLE);
    CHECK(midiOutPrepareHeader((HMIDIOUT)s, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
    CHECK(midiStreamOut(s, NULL, sizeof hdr) == MMSYSERR_INVALPARAM);
    CHECK(midiStreamOut(s, &hdr, offsetof(MIDIHDR, dwOffset) - 1) == MMSYSERR_INVALPARAM);
    hdr.dwBytesRecorded = sizeof nops - 1;
    CHECK(midiStreamOut(s, &hdr, sizeof hdr) == MMSYSERR_INVALPARAM);   /* not a whole number of DWORDs */
    hdr.dwBytesRecorded = sizeof nops + 4;
    CHECK(midiStreamOut(s, &hdr, sizeof hdr) == MMSYSERR_INVALPARAM);   /* more than the buffer */
    hdr.dwBytesRecorded = sizeof nops;
    /* queued while paused: nothing plays until midiStreamRestart */
    CHECK(midiStreamOut(s, &hdr, offsetof(MIDIHDR, dwOffset)) == MMSYSERR_NOERROR);
    CHECK((hdr.dwFlags & (MHDR_INQUEUE | MHDR_ISSTRM)) == (MHDR_INQUEUE | MHDR_ISSTRM) && !(hdr.dwFlags & MHDR_DONE));
    CHECK(midiStreamOut(s, &hdr, sizeof hdr) == MIDIERR_STILLPLAYING);
    CHECK(midiOutUnprepareHeader((HMIDIOUT)s, &hdr, sizeof hdr) == MIDIERR_STILLPLAYING);
    CHECK(midiStreamClose((HMIDISTRM)0xdead0) == MMSYSERR_INVALHANDLE);
    CHECK(midiOutClose((HMIDIOUT)s) == MIDIERR_STILLPLAYING);   /* buffers still queued */
    Sleep(80);
    CHECK(cb_pos == 0 && !(hdr.dwFlags & MHDR_DONE));
    /* set the time division while paused: fine; while playing: not */
    td.dwTimeDiv = 24;
    CHECK(midiStreamProperty(s, (BYTE *)&td, MIDIPROP_SET | MIDIPROP_TIMEDIV) == MMSYSERR_NOERROR);
    td.dwTimeDiv = 0;
    CHECK(midiStreamProperty(s, (BYTE *)&td, MIDIPROP_SET | MIDIPROP_TIMEDIV) == MMSYSERR_INVALPARAM);
    DWORD t0 = GetTickCount();
    CHECK(midiStreamRestart(s) == MMSYSERR_NOERROR);
    td.dwTimeDiv = 48;
    CHECK(midiStreamProperty(s, (BYTE *)&td, MIDIPROP_SET | MIDIPROP_TIMEDIV) == MMSYSERR_INVALPARAM);
    CHECK(wait_count(&cb_done, 1, 3000));
    DWORD took = GetTickCount() - t0;
    printf("midi: stream of 12 ticks played in %lu ms (expected 250)\n", took);
    CHECK(took >= 230 && took < 400);
    CHECK(cb_pos == 2 && cb_last_p1 == (DWORD_PTR)&hdr);
    CHECK((hdr.dwFlags & MHDR_DONE) && !(hdr.dwFlags & MHDR_INQUEUE) && hdr.dwOffset == sizeof(SEV));   /* dwOffset: the last callback event */
    t.wType = TIME_TICKS;
    CHECK(midiStreamPosition(s, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_TICKS && t.u.ticks >= 12 && t.u.ticks < 20);
    t.wType = TIME_MIDI;
    CHECK(midiStreamPosition(s, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_MIDI && t.u.midi.songptrpos >= 2);
    t.wType = TIME_SMPTE;
    CHECK(midiStreamPosition(s, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_MS);   /* PPQN: SMPTE is answered in ms */
    t.wType = TIME_BYTES;
    CHECK(midiStreamPosition(s, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_MS && t.u.ms >= 240);
    /* pause holds the clock */
    CHECK(midiStreamPause(s) == MMSYSERR_NOERROR && midiStreamPause(s) == MMSYSERR_NOERROR);
    t.wType = TIME_MS; midiStreamPosition(s, &t, sizeof t);
    DWORD held = t.u.ms;
    Sleep(60);
    midiStreamPosition(s, &t, sizeof t);
    CHECK(t.u.ms == held);
    /* stop: back to zero, every queued buffer returned */
    CHECK(midiOutUnprepareHeader((HMIDIOUT)s, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
    CHECK(midiOutPrepareHeader((HMIDIOUT)s, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
    CHECK(midiStreamOut(s, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
    LONG d0 = cb_done;
    CHECK(midiStreamStop(s) == MMSYSERR_NOERROR);
    CHECK(cb_done == d0 + 1 && (hdr.dwFlags & MHDR_DONE) && !(hdr.dwFlags & MHDR_INQUEUE));
    midiStreamPosition(s, &t, sizeof t);
    CHECK(t.wType == TIME_MS && t.u.ms == 0);
    /* dwBytesRecorded, not dwBufferLength, is what plays; zero bytes complete at once */
    CHECK(midiStreamRestart(s) == MMSYSERR_NOERROR);
    LONG p0 = cb_pos; d0 = cb_done;
    hdr.dwBytesRecorded = 0;
    CHECK(midiStreamOut(s, &hdr, sizeof hdr) == MMSYSERR_NOERROR && wait_count(&cb_done, d0 + 1, 2000) && cb_pos == p0);
    hdr.dwBytesRecorded = sizeof(SEV);
    d0 = cb_done;
    CHECK(midiStreamOut(s, &hdr, sizeof hdr) == MMSYSERR_NOERROR && wait_count(&cb_done, d0 + 1, 2000) && cb_pos == p0 + 1 && hdr.dwOffset == 0);
    /* tempo events change the tempo */
    {
        SEV ev[2] = { { 0, 0, (MEVT_TEMPO << 24) | 300000 }, { 0, 0, (MEVT_NOP << 24) } };
        MIDIHDR h2 = { (LPSTR)ev, sizeof ev, sizeof ev };
        midiOutPrepareHeader((HMIDIOUT)s, &h2, sizeof h2);
        d0 = cb_done;
        CHECK(midiStreamOut(s, &h2, sizeof h2) == MMSYSERR_NOERROR && wait_count(&cb_done, d0 + 1, 2000));
        CHECK(midiStreamProperty(s, (BYTE *)&tp, MIDIPROP_GET | MIDIPROP_TEMPO) == MMSYSERR_NOERROR && tp.dwTempo == 300000);
        midiOutUnprepareHeader((HMIDIOUT)s, &h2, sizeof h2);
    }
    /* a stream buffer holds at most 64 KiB */
    {
        MIDIHDR big = { 0 };
        big.lpData = malloc(70000); big.dwBufferLength = 70000;
        CHECK(midiOutPrepareHeader((HMIDIOUT)s, &big, sizeof big) == MMSYSERR_INVALPARAM && !(big.dwFlags & MHDR_PREPARED));
        free(big.lpData);
    }
    /* short messages go straight out on a stream handle too */
    CHECK(midiOutShortMsg((HMIDIOUT)s, 0x00007BB0) == MMSYSERR_NOERROR);
    midiOutUnprepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    /* close with a queued buffer: returned first, then MOM_CLOSE */
    CHECK(midiStreamPause(s) == MMSYSERR_NOERROR);
    hdr.dwBytesRecorded = sizeof nops;
    midiOutPrepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    CHECK(midiStreamOut(s, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
    d0 = cb_done;
    CHECK(midiStreamClose(s) == MMSYSERR_NOERROR && cb_done == d0 + 1 && cb_close == 1 && (hdr.dwFlags & MHDR_DONE));
    CHECK(midiStreamClose(s) == MMSYSERR_INVALHANDLE);

    /* SMPTE time division: 30 fps, 4 ticks per frame; positions in SMPTE */
    CHECK(midiStreamOpen(&s, &dev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR);
    td.dwTimeDiv = 0xE204;
    CHECK(midiStreamProperty(s, (BYTE *)&td, MIDIPROP_SET | MIDIPROP_TIMEDIV) == MMSYSERR_NOERROR);
    t.wType = TIME_SMPTE;
    CHECK(midiStreamPosition(s, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_SMPTE && t.u.smpte.fps == 30);
    t.wType = TIME_MIDI;
    CHECK(midiStreamPosition(s, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_MS);
    {   /* 30 ticks at 120 ticks per second: 250 ms */
        SEV ev[2] = { { 0, 0, (MEVT_NOP << 24) }, { 30, 0, (MEVT_NOP << 24) } };
        MIDIHDR h2 = { (LPSTR)ev, sizeof ev, sizeof ev };
        midiOutPrepareHeader((HMIDIOUT)s, &h2, sizeof h2);
        midiStreamOut(s, &h2, sizeof h2);
        t0 = GetTickCount();
        midiStreamRestart(s);
        while (!(h2.dwFlags & MHDR_DONE) && GetTickCount() - t0 < 2000) Sleep(2);
        took = GetTickCount() - t0;
        CHECK(took >= 230 && took < 400);
        midiOutUnprepareHeader((HMIDIOUT)s, &h2, sizeof h2);
    }
    /* reentrancy: the position callback asks for the position */
    midiStreamClose(s);
    CHECK(midiStreamOpen(&s, &dev, 1, (DWORD_PTR)reent_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR);
    hdr.dwBytesRecorded = sizeof(SEV);
    nops[0].event = (MEVT_NOP << 24) | MEVT_F_CALLBACK;
    midiOutPrepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    reent_rc = -1;
    midiStreamOut(s, &hdr, sizeof hdr);
    midiStreamRestart(s);
    t0 = GetTickCount();
    while (!(hdr.dwFlags & MHDR_DONE) && GetTickCount() - t0 < 2000) Sleep(2);
    CHECK(reent_rc == MMSYSERR_NOERROR);
    midiOutUnprepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    CHECK(midiStreamClose(s) == MMSYSERR_NOERROR);
    /* the mapper as stream device */
    dev = MIDI_MAPPER;
    CHECK(midiStreamOpen(&s, &dev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR);
    UINT id = 0;
    CHECK(midiOutGetID((HMIDIOUT)s, &id) == MMSYSERR_NOERROR && id == MIDI_MAPPER);
    CHECK(midiStreamClose(s) == MMSYSERR_NOERROR);
}

/* ------------------------------------------------------------------ review fixes */
/* onsets in the dump: where the energy of the next 2 ms is more than 2.5x that of the last 2 ms (the
 * best point of each rise, 0.25 ms steps, 10 ms apart); returns how many, intervals in ms into iv.
 * A side stick re-struck every 37 ms rises ~4.8x in energy over its own tail (it decays with 40 ms);
 * within a hit the ratio stays below ~1.25. (The earlier detector, peaks of 0.5 ms windows above 2.5x
 * the last 2 ms, sat at the edge: 2.5x is the amplitude step itself, and it missed hits) */
static double onset_ratio(const double *e, int t, int N) { return (e[t + N] - e[t] + 1e-12 * N) / (e[t] - e[t - N] + 1e-12 * N); }
static int onsets(double *iv, int max)
{
    int N = pcm_rate / 500, S = pcm_rate / 4000, cnt = 0; double last = -1;
    double *e = malloc(sizeof(double) * (pcm_frames + 1));   /* prefix sums of the energy */
    e[0] = 0;
    for (int i = 0; i < pcm_frames; i++) e[i + 1] = e[i] + pcm[2 * i] * pcm[2 * i] + pcm[2 * i + 1] * pcm[2 * i + 1];
    for (int t = N; t + N <= pcm_frames; t += S) {
        if (onset_ratio(e, t, N) <= 2.5) continue;
        int best = t;   /* the rise peaks where the window before ends at the onset */
        for (int u = t + S; u < t + N && u + N <= pcm_frames; u += S) if (onset_ratio(e, u, N) > onset_ratio(e, best, N)) best = u;
        double ms = best * 1000.0 / pcm_rate;
        if (last >= 0 && cnt <= max) iv[cnt - 1] = ms - last;
        last = ms; cnt++;
        t = best + pcm_rate / 100;   /* 10 ms on */
    }
    free(e);
    return cnt;
}
/* H1: events play at the spacing they were sent with, not on the render callbacks' grid (bug: all
 * events queued since the last callback started at its first frame: 21-43 ms intervals for a
 * 37 ms pattern on PipeWire, a 5 ms grid on the null endpoint). Also run on the sound server. */
static int test_jitter(int server)
{
    HMIDIOUT h; LARGE_INTEGER f, t0, t, a, b; double iv[64], sent[40], dsent, worst;
    int n = 0, off = 0, attempt, late;
    QueryPerformanceFrequency(&f);
    timeBeginPeriod(1);
    /* the intervals are compared with those the events were really sent at: a sender that the
     * scheduler holds back (a loaded machine) changes the pattern, not what the synthesiser owes it.
     * A sender held back so far that two events come closer than 30 ms (their onsets merge) or one
     * call that took over 1 ms (its time stamp is unknown) makes the run void; up to 3 runs */
    for (attempt = 1; attempt <= 3; attempt++) {
        CHECK(midiOutOpen(&h, 0, 0, 0, 0) == MMSYSERR_NOERROR);
        midiOutSetVolume(h, 0x04000400);   /* quiet on a real sink */
        Sleep(200);
        QueryPerformanceCounter(&t0);
        late = 0; worst = 0;
        for (int i = 0; i < 40; i++) {
            for (;;) { QueryPerformanceCounter(&t); LONGLONG us = (t.QuadPart - t0.QuadPart) * 1000000 / f.QuadPart; if (us >= i * 37000LL) break; if (us < i * 37000LL - 2000) Sleep(1); }
            QueryPerformanceCounter(&a);
            midiOutShortMsg(h, 0x7F2599);   /* side stick */
            QueryPerformanceCounter(&b);
            sent[i] = (a.QuadPart - t0.QuadPart) * 1e3 / f.QuadPart;
            if ((b.QuadPart - a.QuadPart) * 1e3 / f.QuadPart > 1) late++;
            if (i && (sent[i] - sent[i - 1] < 30 || sent[i] - sent[i - 1] > 44)) late++;
            if (sent[i] - i * 37.0 > worst) worst = sent[i] - i * 37.0;
        }
        Sleep(300);
        midiOutSetVolume(h, 0xFFFFFFFF);
        midiOutClose(h);
        if (!late) break;
        printf("midi: run %d void: the sender was held back (%d sends off the pattern, up to %.1f ms late)\n", attempt, late, worst);
    }
    timeEndPeriod(1);
    CHECK(!late);
    CHECK(load_dump());
    n = onsets(iv, 64);
    double lo = 1e9, hi = 0;
    for (int i = 0; i < n - 1 && i < 39; i++) {
        dsent = sent[i + 1] - sent[i];
        if (fabs(iv[i] - dsent) > 1.5) off++;
        if (iv[i] - dsent < lo) lo = iv[i] - dsent;
        if (iv[i] - dsent > hi) hi = iv[i] - dsent;
    }
    printf("midi: onsets %d, intervals %+.2f..%+.2f ms from the sent ones (37 ms pattern, sender up to %.1f ms late), %d off by more than 1.5 ms:", n, lo, hi, worst, off);
    for (int i = 0; i < n - 1 && i < 39; i++) printf(" %.2f", iv[i]);
    printf("\n");
    CHECK(n == 40);
    /* a late event (a server stall, a loaded machine) shifts one onset and grows the latency once:
     * two intervals off each time; on a server allow two such events */
    CHECK(off <= (server ? 4 : 2));
    return 0;
}
/* a drum hit starts at its own level (bug: a new voice's first block ramped down from the bare channel
 * gain, up to 4.4x too loud for up to 0.7 ms: a click whose size depended on where the render calls
 * split, which hid side-stick onsets behind the previous hit's tail in test_jitter) */
static void test_attack_gain(void)
{
    HMIDIOUT h;
    CHECK(midiOutOpen(&h, 0, 0, 0, 0) == MMSYSERR_NOERROR);
    Sleep(100);
    for (int i = 0; i < 6; i++) { midiOutShortMsg(h, 0x7F2599); Sleep(450); }   /* side stick, each after the last one died away */
    midiOutClose(h);
    CHECK(load_dump());
    int hits = 0, bad = 0, from = 0, B = 32, W = pcm_rate / 1000;   /* B: the engine's block */
    printf("midi: side stick, rms of its first %d frames / of the next %d:", B, 2 * W);
    while (hits < 6) {
        int on = -1;
        for (int i = from; i < pcm_frames; i++) if (pcm[2 * i] != 0) { on = i; break; }
        if (on < 0 || on + B + 2 * W > pcm_frames) break;
        double a = 0, b = 0;
        for (int i = on; i < on + B; i++) a += pcm[2 * i] * pcm[2 * i];
        for (int i = on + B; i < on + B + 2 * W; i++) b += pcm[2 * i] * pcm[2 * i];
        double r = b > 0 ? sqrt(a / B) / sqrt(b / (2 * W)) : 99;
        printf(" %.2f", r);
        if (r > 1.8) bad++;   /* the envelope decays 6 % in 2.7 ms; with the bug the first block averaged ~2.9x */
        hits++;
        from = on + pcm_rate * 2 / 5;   /* past this hit (its voice ends after 0.37 s), before the next one */
    }
    printf("\n");
    CHECK(hits == 6);
    CHECK(bad == 0);
}
/* M1: midiStreamPause ends the stream's sounding notes (bug: a held organ chord kept sounding) */
static void test_pause_notes_once(void);
static void test_pause_notes(void) { retry_on_stall(test_pause_notes_once, "pause notes"); }
static void test_pause_notes_once(void)
{
    HMIDISTRM s; UINT dev = 0; MIDIHDR hdr = { 0 };
    DWORD ev[] = { 0, 0, 0x000010C0, 0, 0, 0x007F4590, 2000, 0, 0x00004580 };
    CHECK(midiStreamOpen(&s, &dev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR);
    hdr.lpData = (LPSTR)ev; hdr.dwBufferLength = hdr.dwBytesRecorded = sizeof ev;
    midiOutPrepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    midiStreamOut(s, &hdr, sizeof hdr);
    midiStreamRestart(s);
    Sleep(300);
    CHECK(midiStreamPause(s) == MMSYSERR_NOERROR);
    Sleep(600);
    midiStreamStop(s);
    midiOutUnprepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    midiStreamClose(s);
    CHECK(load_dump());
    int a = first_sound();
    CHECK(a >= 0 && rms(a, a + pcm_rate / 5) > 0.01);
    CHECK(rms(a + pcm_rate * 6 / 10, a + pcm_rate * 8 / 10) < 1e-3);   /* silent while paused */
}
/* M3: one handle's close or reset does not end another handle's notes (bug: they share the synth) */
static void test_two_handles_once(void);
static void test_two_handles(void) { retry_on_stall(test_two_handles_once, "two handles"); }
static void test_two_handles_once(void)
{
    HMIDIOUT a, b;
    CHECK(midiOutOpen(&a, 0, 0, 0, 0) == MMSYSERR_NOERROR);
    midiOutShortMsg(a, 0x000010C0);   /* organ: holds */
    midiOutShortMsg(a, 0x007F4590);
    Sleep(150);
    CHECK(midiOutOpen(&b, 0, 0, 0, 0) == MMSYSERR_NOERROR);
    midiOutShortMsg(b, 0x007F3C91);
    CHECK(midiOutReset(b) == MMSYSERR_NOERROR);
    CHECK(midiOutClose(b) == MMSYSERR_NOERROR);
    Sleep(400);
    midiOutClose(a);
    CHECK(load_dump());
    int s0 = first_sound();
    CHECK(s0 >= 0 && rms(s0 + pcm_rate * 4 / 10, s0 + pcm_rate / 2) > 0.01);   /* A still sounds after B's reset/close */
}
/* M2: a tempo of 0 is refused (MIDIPROP_SET) or ignored (MEVT_TEMPO); the clock stays sane
 * (bug: the stream clock became inf/NaN and every later event fired at once) */
static void test_tempo0(void)
{
    HMIDISTRM s; UINT dev = 0; MIDIHDR hdr = { 0 }; MIDIPROPTEMPO tp = { sizeof tp, 0 }; MMTIME mt;
    DWORD ev[] = { 0, 0, (MEVT_TEMPO << 24) | 0, 0, 0, (MEVT_TEMPO << 24) | 500000, 12, 0, (MEVT_NOP << 24) };
    CHECK(midiStreamOpen(&s, &dev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR);
    CHECK(midiStreamProperty(s, (BYTE *)&tp, MIDIPROP_SET | MIDIPROP_TEMPO) == MMSYSERR_INVALPARAM);
    CHECK(midiStreamProperty(s, (BYTE *)&tp, MIDIPROP_GET | MIDIPROP_TEMPO) == 0 && tp.dwTempo == 500000);
    hdr.lpData = (LPSTR)ev; hdr.dwBufferLength = hdr.dwBytesRecorded = sizeof ev;
    midiOutPrepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    midiStreamOut(s, &hdr, sizeof hdr);
    DWORD t0 = GetTickCount();
    midiStreamRestart(s);
    while (!(hdr.dwFlags & MHDR_DONE) && GetTickCount() - t0 < 2000) Sleep(2);
    DWORD took = GetTickCount() - t0;
    CHECK(took >= 230 && took < 450);   /* 12 ticks at 120 bpm, 24 ppqn */
    mt.wType = TIME_TICKS;
    CHECK(midiStreamPosition(s, &mt, sizeof mt) == 0 && mt.u.ticks >= 12 && mt.u.ticks < 30);
    midiOutUnprepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    midiStreamClose(s);
}
/* L7: SysEx longer than the synthesiser takes is accepted and ignored (bug: MIDIERR_NOTREADY) */
static void test_long_sysex(void)
{
    HMIDIOUT h; MIDIHDR hdr = { 0 };
    BYTE *big = calloc(1, 70000);
    big[0] = 0xF0; big[1] = 0x7D; big[69999] = 0xF7;
    CHECK(midiOutOpen(&h, 0, 0, 0, 0) == MMSYSERR_NOERROR);
    hdr.lpData = (LPSTR)big; hdr.dwBufferLength = 70000;
    midiOutPrepareHeader(h, &hdr, sizeof hdr);
    CHECK(midiOutLongMsg(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
    midiOutUnprepareHeader(h, &hdr, sizeof hdr);
    midiOutClose(h);
    free(big);
}

/* N1: an application stalling 1 s in a stream callback makes the stream's events late; they play at
 * once and nothing after them is delayed (bug: the latency grew by the whole lateness, so a note
 * sent 1.5 s later sounded a second late) */
static volatile LONG stall_once;
static void CALLBACK stall_cb(HMIDIOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    if (msg == MOM_POSITIONCB && !InterlockedExchange(&stall_once, 1)) Sleep(1000);
}
static void test_callback_stall_once(void);
static void test_callback_stall(void) { retry_on_stall(test_callback_stall_once, "callback stall"); }
static void test_callback_stall_once(void)
{
    HMIDIOUT h; HMIDISTRM s; UINT dev = 0; MIDIHDR hdr = { 0 };
    DWORD ev[] = { 0, 0, (MEVT_NOP << 24) | MEVT_F_CALLBACK, 0, 0, 0x000010C0, 0, 0, 0x007F4590, 12, 0, 0x00004580 };
    stall_once = 0;
    CHECK(midiOutOpen(&h, 0, 0, 0, 0) == MMSYSERR_NOERROR);
    DWORD t0 = GetTickCount();
    CHECK(midiStreamOpen(&s, &dev, 1, (DWORD_PTR)stall_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR);
    hdr.lpData = (LPSTR)ev; hdr.dwBufferLength = hdr.dwBytesRecorded = sizeof ev;
    midiOutPrepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    midiStreamOut(s, &hdr, sizeof hdr);
    midiStreamRestart(s);
    while (!(hdr.dwFlags & MHDR_DONE) && GetTickCount() - t0 < 4000) Sleep(5);
    Sleep(1200);   /* the stream's organ note has ended */
    DWORD tm = GetTickCount() - t0;
    midiOutShortMsg(h, 0x007F4890);   /* a marker */
    Sleep(500);
    midiOutUnprepareHeader((HMIDIOUT)s, &hdr, sizeof hdr);
    midiStreamClose(s);
    midiOutClose(h);
    CHECK(load_dump());
    int at = (int)((double)tm / 1000 * pcm_rate);
    double before = rms(at - pcm_rate / 5, at), after = rms(at + pcm_rate / 10, at + pcm_rate / 4);
    printf("midi: callback stall: marker sent at %lu ms, rms %.4f before, %.4f 100-250 ms after\n", tm, before, after);
    CHECK(before < 1e-3 && after > 0.01);
}
/* N3: while the server takes nothing, events still become due and leave the ring, so senders never
 * wait (bug: the ring filled and each midiOutShortMsg then took a second); close/reset cost one event */
static void test_server_stall(void)
{
    char v[32];
    if (!GetEnvironmentVariableA("TITANIA_TEST_AUDIO_STALL", v, sizeof v)) return;   /* the stall run (run_tests.sh) */
    HMIDIOUT h; LARGE_INTEGER f, a, b; double worst = 0; int errs = 0;
    QueryPerformanceFrequency(&f);
    CHECK(midiOutOpen(&h, 0, 0, 0, 0) == MMSYSERR_NOERROR);
    midiOutSetVolume(h, 0);
    Sleep(800);   /* into the stall (500 ms after the stream starts, 4 s long) */
    DWORD t0 = GetTickCount();
    for (int i = 0; GetTickCount() - t0 < 2500; i++) {   /* ~200000 messages: more than the ring holds */
        QueryPerformanceCounter(&a);
        if (midiOutShortMsg(h, 0x90 | (DWORD)(40 + (i & 31)) << 8 | (i & 1 ? 0 : 0x400000)) != MMSYSERR_NOERROR) errs++;
        QueryPerformanceCounter(&b);
        double ms = (double)(b.QuadPart - a.QuadPart) * 1000 / f.QuadPart;
        if (ms > worst) worst = ms;
    }
    QueryPerformanceCounter(&a);
    CHECK(midiOutReset(h) == MMSYSERR_NOERROR);
    CHECK(midiOutClose(h) == MMSYSERR_NOERROR);
    QueryPerformanceCounter(&b);
    double rc = (double)(b.QuadPart - a.QuadPart) * 1000 / f.QuadPart;
    printf("midi: server stall: worst midiOutShortMsg %.1f ms, %d refused, reset+close %.1f ms\n", worst, errs, rc);
    CHECK(worst < 100);
    CHECK(rc < 2000);
    midiOutOpen(&h, 0, 0, 0, 0); midiOutSetVolume(h, 0xFFFFFFFF); midiOutClose(h);
}

/* the dump is a timeline of what is heard: time the server lost (here a null endpoint that takes
 * nothing for a while, TITANIA_TEST_AUDIO_STALL=600:500; the same as a process the scheduler held
 * back) is silence in it, so two hits keep in the dump the distance they were sent at (bug: the lost
 * time was missing, the second hit came 500 ms early, and every test comparing the dump with its send
 * times failed after a process stall: "piano 0 frames", GM reset before the reset, the callback stall
 * marker). With a short stall (600:150, below the 250 ms the event clock treated as a stall) the
 * second hit must not come late either (bug: the clock kept the lost time as extra latency and took
 * it back at 2 ms per second) */
static void test_stall_timeline(void)
{
    HMIDIOUT h; LARGE_INTEGER f, t0, a, b;
    char v[32] = "";
    GetEnvironmentVariableA("TITANIA_TEST_AUDIO_STALL", v, sizeof v);
    QueryPerformanceFrequency(&f);
    CHECK(midiOutOpen(&h, 0, 0, 0, 0) == MMSYSERR_NOERROR);
    QueryPerformanceCounter(&t0);
    Sleep(150);
    QueryPerformanceCounter(&a);
    midiOutShortMsg(h, 0x7F2599);   /* side stick, before the stall */
    do { Sleep(5); QueryPerformanceCounter(&b); } while ((b.QuadPart - t0.QuadPart) * 1000 / f.QuadPart < 1500);
    midiOutShortMsg(h, 0x7F2599);   /* after it */
    Sleep(300);
    midiOutClose(h);
    CHECK(load_dump());
    int on1 = first_sound(), on2 = -1;
    for (int i = on1 < 0 ? pcm_frames : on1 + pcm_rate / 2; i < pcm_frames; i++) if (fabs(pcm[2 * i]) + fabs(pcm[2 * i + 1]) > 1e-3) { on2 = i; break; }
    double sent = (b.QuadPart - a.QuadPart) * 1000.0 / f.QuadPart, got = on2 < 0 ? -1 : (on2 - on1) * 1000.0 / pcm_rate;
    printf("midi: stall timeline (server stall %s): hits sent %.1f ms apart, %.1f ms apart in the dump\n", v, sent, got);
    CHECK(on1 >= 0 && on2 > on1 && fabs(got - sent) < 15);
}

/* Concurrent midiStreamClose + midiStreamPosition race (bug: unlocked find() -> UAF / double-delete) */
typedef struct { HMIDISTRM s; volatile LONG go, ok, inv, other; } MidiRaceCtx;
static DWORD WINAPI midi_race_close(void *arg)
{
    MidiRaceCtx *c = (MidiRaceCtx *)arg;
    while (!c->go) SwitchToThread();
    MMRESULT r = midiStreamClose(c->s);
    if (r == MMSYSERR_NOERROR) InterlockedIncrement(&c->ok);
    else if (r == MMSYSERR_INVALHANDLE) InterlockedIncrement(&c->inv);
    else InterlockedIncrement(&c->other);
    return 0;
}
static DWORD WINAPI midi_race_pos(void *arg)
{
    MidiRaceCtx *c = (MidiRaceCtx *)arg;
    while (!c->go) SwitchToThread();
    for (int i = 0; i < 100; i++) {
        MMTIME mt = { TIME_MS };
        MMRESULT r = midiStreamPosition(c->s, &mt, sizeof mt);
        if (r != MMSYSERR_NOERROR && r != MMSYSERR_INVALHANDLE) InterlockedIncrement(&c->other);
    }
    return 0;
}
static void test_concurrent_stream_close(void)
{
    for (int i = 0; i < 15; i++) {
        HMIDISTRM s = NULL; UINT dev = 0;
        CHECK(midiStreamOpen(&s, &dev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && s);
        if (!s) break;
        MidiRaceCtx ctx = { s, 0, 0, 0, 0 };
        HANDLE th[3];
        th[0] = CreateThread(NULL, 0, midi_race_close, &ctx, 0, NULL);
        th[1] = CreateThread(NULL, 0, midi_race_close, &ctx, 0, NULL);
        th[2] = CreateThread(NULL, 0, midi_race_pos, &ctx, 0, NULL);
        ctx.go = 1;
        CHECK(WaitForMultipleObjects(3, th, TRUE, 5000) == WAIT_OBJECT_0);
        for (int k = 0; k < 3; k++) CloseHandle(th[k]);
        CHECK(ctx.ok == 1 && ctx.inv == 1 && ctx.other == 0);
    }
}

int main(int argc, char **argv)
{
    char synth[32] = "";
    GetEnvironmentVariableA("TITANIA_MIDI_SYNTH", synth, sizeof synth);
    fluid = !strcmp(synth, "fluidsynth");
    if (argc > 1 && !strcmp(argv[1], "jitter")) {   /* the sound-server run (tests/audio_devices.sh) */
        GetEnvironmentVariableA("TITANIA_MIDI_DUMP", dump_path, sizeof dump_path);
        test_jitter(1);
        if (!fails) printf("MIDI OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "stalldump")) {   /* TITANIA_TEST_AUDIO_STALL=600:500 with a dump */
        GetEnvironmentVariableA("TITANIA_MIDI_DUMP", dump_path, sizeof dump_path);
        test_stall_timeline();
        if (!fails) printf("MIDI OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "stall")) {   /* TITANIA_TEST_AUDIO_STALL: the null endpoint stops taking data */
        test_server_stall();
        if (!fails) printf("MIDI OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "sound")) { /* the FluidSynth run: the rendered output only */ }
    else { test_caps(); test_open_close(); test_messages(); test_threads(); test_stream(); }
    if (GetEnvironmentVariableA("TITANIA_MIDI_DUMP", dump_path, sizeof dump_path)) {
        test_sound();
        if (!fluid) { test_attack_gain(); test_jitter(0); test_pause_notes(); test_two_handles(); test_callback_stall(); }
    } else printf("midi: TITANIA_MIDI_DUMP not set, rendered output not checked\n");
    test_tempo0();
    test_long_sysex();
    if (argc <= 1) test_concurrent_stream_close();
    if (!fails) printf("MIDI OK\n");
    return fails;
}
