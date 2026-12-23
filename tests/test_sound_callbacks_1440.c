/* waveOut, waveIn, midiStream, midiIn and PlaySound (Wave 1440, SOUND-TIMERS). One argument runs one part, none runs all:
 * "waveout" "wavein" "stream" "midiin"   reset and stop return only when the callback of a header has returned: a program frees the
 *            header and its buffer next. Not for a call from inside that callback, nor when its thread was ended in it (O-3).
 * "exit"     PlaySound(NULL) in DLL_PROCESS_DETACH (a TLS callback of the program) while a sound plays: it waited for a thread
 *            ExitProcess had ended, until the watchdog ended the process after 5 s. "ended": the program ended that thread (WS-12).
 * "volume"   waveOutSetVolume on a device number or WAVE_MAPPER is heard, by open handles and new ones (SNU-8).
 * "synth"    a thread is ended while it stops the MIDI synthesizer: the next midiOutOpen and midiOutClose come back (LOCK-10). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <tlhelp32.h>
#include <setjmp.h>
#include <stdio.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define N(a) ((int)(sizeof(a) / sizeof *(a)))
#define LONG_TIME 3000   /* ms; only a hang takes that long */

/* ---- the four kinds of devices: one short header comes back by its callback */
static const WAVEFORMATEX fmt = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
static HANDLE g_h, g_vout;
static WAVEHDR g_wave;
static MIDIHDR g_midi, g_sysex;
static BYTE g_buf[1920], g_msg[] = { 0xF0, 0x7E, 0x7F, 0x09, 0x01, 0xF7 };
static DWORD g_event[3];   /* a stream's: at once, nothing */
static void CALLBACK cb(HANDLE h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2);

static MMRESULT wo_open(void) { return waveOutOpen((HWAVEOUT *)&g_h, WAVE_MAPPER, &fmt, (DWORD_PTR)cb, 0, CALLBACK_FUNCTION); }
static MMRESULT wo_feed(void)
{
    MMRESULT r = waveOutPrepareHeader(g_h, &g_wave, sizeof g_wave);
    return r ? r : waveOutWrite(g_h, &g_wave, sizeof g_wave);
}
static MMRESULT wi_open(void) { return waveInOpen((HWAVEIN *)&g_h, WAVE_MAPPER, &fmt, (DWORD_PTR)cb, 0, CALLBACK_FUNCTION); }
static MMRESULT wi_feed(void)
{
    MMRESULT r = waveInPrepareHeader(g_h, &g_wave, sizeof g_wave);
    if (!r) r = waveInAddBuffer(g_h, &g_wave, sizeof g_wave);
    return r ? r : waveInStart(g_h);
}
static MMRESULT st_open(void) { UINT id = 0; return midiStreamOpen((HMIDISTRM *)&g_h, &id, 1, (DWORD_PTR)cb, 0, CALLBACK_FUNCTION); }
static MMRESULT st_feed(void)
{
    g_midi.lpData = (LPSTR)g_event;
    g_midi.dwBufferLength = g_midi.dwBytesRecorded = sizeof g_event;
    MMRESULT r = midiOutPrepareHeader(g_h, &g_midi, sizeof g_midi);
    if (!r) r = midiStreamOut(g_h, &g_midi, sizeof g_midi);
    return r ? r : midiStreamRestart(g_h);
}
static MMRESULT mi_open(void)
{
    SetEnvironmentVariableA("TITANIA_VIRTUAL_MIDI", "1");
    MMRESULT r = midiOutOpen((HMIDIOUT *)&g_vout, midiOutGetNumDevs() - 1, 0, 0, CALLBACK_NULL);
    return r ? r : midiInOpen((HMIDIIN *)&g_h, midiInGetNumDevs() - 1, (DWORD_PTR)cb, 0, CALLBACK_FUNCTION);
}
static DWORD WINAPI mi_send(void *p) { (void)p; return midiOutLongMsg(g_vout, &g_sysex, sizeof g_sysex); }
static MMRESULT mi_feed(void)
{
    g_midi.lpData = (LPSTR)g_buf; g_midi.dwBufferLength = sizeof g_buf;
    g_sysex.lpData = (LPSTR)g_msg; g_sysex.dwBufferLength = sizeof g_msg;
    MMRESULT r = midiInPrepareHeader(g_h, &g_midi, sizeof g_midi);
    if (!r) r = midiInAddBuffer(g_h, &g_midi, sizeof g_midi);
    if (!r) r = midiInStart(g_h);
    if (!r) r = midiOutPrepareHeader(g_vout, &g_sysex, sizeof g_sysex);
    if (!r) CloseHandle(CreateThread(NULL, 0, mi_send, NULL, 0, NULL));
    return r;
}
typedef MMRESULT (WINAPI *call_t)(HANDLE);
static const struct dev { const char *name; MMRESULT (*open)(void), (*feed)(void); struct { const char *name; call_t f; } stop[2]; call_t close; UINT done, closed; } devs[] = {
    { "waveout", wo_open, wo_feed, { { "waveOutReset", (call_t)waveOutReset } }, (call_t)waveOutClose, MM_WOM_DONE, MM_WOM_CLOSE },
    { "wavein", wi_open, wi_feed, { { "waveInReset", (call_t)waveInReset }, { "waveInStop", (call_t)waveInStop } }, (call_t)waveInClose, MM_WIM_DATA, MM_WIM_CLOSE },
    { "stream", st_open, st_feed, { { "midiStreamStop", (call_t)midiStreamStop }, { "midiOutReset", (call_t)midiOutReset } }, (call_t)midiStreamClose, MM_MOM_DONE, MM_MOM_CLOSE },
    { "midiin", mi_open, mi_feed, { { "midiInReset", (call_t)midiInReset }, { "midiInStop", (call_t)midiInStop } }, (call_t)midiInClose, MM_MIM_LONGDATA, MM_MIM_CLOSE },
};

/* what the callback of the header does once it may go on */
enum act { RETURNS, STOPS, CLOSES, ENDED, N_ACTS, JUMPS = N_ACTS };
static const char *const act_names[] = { "returns", "stops the device too", "closes the device", "was ended" };
static const struct dev *g_d;
static call_t g_stop;
static enum act g_act;
static HANDLE g_in, g_go, g_closed;
static DWORD g_tid;
static volatile LONG g_left;
static MMRESULT g_inner;
static jmp_buf g_jmp;
static void CALLBACK cb(HANDLE h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)inst; (void)p1; (void)p2;
    if (msg == g_d->closed) SetEvent(g_closed);
    if (msg != g_d->done) return;
    g_tid = GetCurrentThreadId();
    SetEvent(g_in);
    if (g_act == JUMPS) longjmp(g_jmp, 1);
    WaitForSingleObject(g_go, 2 * LONG_TIME);
    if (g_act == STOPS) g_inner = g_stop(h);
    if (g_act == CLOSES) g_inner = g_d->close(h);
    InterlockedExchange(&g_left, 1);
}
static LONG g_left_at_return;
static DWORD WINAPI stopper(void *p)
{
    (void)p;
    MMRESULT r = g_stop(g_h);
    g_left_at_return = g_left;
    return r;
}
static DWORD WINAPI closer(void *p) { (void)p; return g_d->close(g_h); }
static void one(const struct dev *d, int s, enum act a)
{
    DWORD c = 99;
    g_d = d; g_stop = d->stop[s].f; g_act = a; g_left = g_left_at_return = 0; g_inner = 99;
    ResetEvent(g_in); ResetEvent(g_go); ResetEvent(g_closed);
    memset(&g_wave, 0, sizeof g_wave); memset(&g_midi, 0, sizeof g_midi); memset(&g_sysex, 0, sizeof g_sysex);
    g_wave.lpData = (LPSTR)g_buf; g_wave.dwBufferLength = sizeof g_buf;
    MMRESULT r = d->open();
    CHECK(!r, "%s does not open: %u", d->name, r);
    if (r) return;
    r = d->feed();
    CHECK(!r, "%s takes no header: %u", d->name, r);
    CHECK(!WaitForSingleObject(g_in, LONG_TIME), "%s: no callback", d->name);
    if (a == ENDED) {
        HANDLE t = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, g_tid);
        CHECK(TerminateThread(t, 0) && !WaitForSingleObject(t, LONG_TIME), "%s: TerminateThread", d->name);
        CloseHandle(t);
    }
    HANDLE t = CreateThread(NULL, 0, stopper, NULL, 0, NULL);
    if (a != ENDED) {   /* (a slow PC can only make a wrong answer look right here, never the other way round) */
        CHECK(WaitForSingleObject(t, 50) == WAIT_TIMEOUT, "%s returns while the callback of a header runs, which %s", d->stop[s].name, act_names[a]);
        SetEvent(g_go);
    }
    CHECK(!WaitForSingleObject(t, LONG_TIME), "%s hangs: the callback %s", d->stop[s].name, act_names[a]);
    if (a == RETURNS || a == STOPS) CHECK(g_left_at_return, "%s returned before the callback, which %s", d->stop[s].name, act_names[a]);
    GetExitCodeThread(t, &c);
    CHECK(c == 0, "%s = %lu, the callback %s", d->stop[s].name, c, act_names[a]);
    CloseHandle(t);
    if (a != CLOSES) {
        t = CreateThread(NULL, 0, closer, NULL, 0, NULL);
        CHECK(!WaitForSingleObject(t, LONG_TIME), "%s: the close hangs, the callback %s", d->name, act_names[a]);
        CloseHandle(t);
    }
    CHECK(!WaitForSingleObject(g_closed, LONG_TIME), "%s: not closed, the callback %s", d->name, act_names[a]);
    if (a == STOPS || a == CLOSES) CHECK(g_inner == 0, "%s: the callback %s: %u", d->name, act_names[a], g_inner);
    if (g_vout) { midiOutReset(g_vout); midiOutClose(g_vout); g_vout = NULL; }
}
static void dev_part(int i)
{
    g_in = CreateEventA(NULL, TRUE, FALSE, NULL); g_go = CreateEventA(NULL, TRUE, FALSE, NULL); g_closed = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int s = 0; s < 2 && devs[i].stop[s].f; s++) for (int a = 0; a < N_ACTS; a++) one(&devs[i], s, (enum act)a);
}
static void t_waveout(void) { dev_part(0); }
static void t_wavein(void) { dev_part(1); }
static void t_stream(void) { dev_part(2); }
/* the virtual port calls back on the thread that sends: it may leave the callback by a jump, and goes on */
static void t_midiin(void)
{
    dev_part(3);
    g_act = JUMPS; g_left = 0;
    ResetEvent(g_in);
    g_midi.dwFlags = g_sysex.dwFlags = 0;
    MMRESULT r = mi_open();
    if (!r) r = midiInPrepareHeader(g_h, &g_midi, sizeof g_midi);
    if (!r) r = midiInAddBuffer(g_h, &g_midi, sizeof g_midi);
    if (!r) r = midiInStart(g_h);
    if (!r) r = midiOutPrepareHeader(g_vout, &g_sysex, sizeof g_sysex);
    CHECK(!r, "midiIn: %u", r);
    if (!setjmp(g_jmp)) mi_send(NULL);
    CHECK(!WaitForSingleObject(g_in, 0), "midiIn: no callback");
    HANDLE t = CreateThread(NULL, 0, stopper, NULL, 0, NULL);
    CHECK(!WaitForSingleObject(t, LONG_TIME), "midiInStop hangs after a jump out of the callback");
    CloseHandle(t);
}

/* ---- PlaySound */
#pragma pack(push, 1)
static struct { char riff[4]; DWORD size; char wave[4], f[4]; DWORD n; WORD tag, ch; DWORD rate, avg; WORD align, bits; char d[4]; DWORD len; short pcm[4800]; } g_wav = {
    { 'R', 'I', 'F', 'F' }, sizeof g_wav - 8, { 'W', 'A', 'V', 'E' }, { 'f', 'm', 't', ' ' }, 16, WAVE_FORMAT_PCM, 1, 48000, 96000, 2, 16, { 'd', 'a', 't', 'a' }, sizeof g_wav.pcm, { 0 } };
#pragma pack(pop)
/* the threads of the process that `known` does not hold */
static int threads(DWORD *out, int max, const DWORD *known, int n)
{
    THREADENTRY32 e = { sizeof e };
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    int k = 0;
    for (BOOL ok = Thread32First(s, &e); ok; ok = Thread32Next(s, &e)) {
        int i = 0;
        while (i < n && known[i] != e.th32ThreadID) i++;
        if (e.th32OwnerProcessID == GetCurrentProcessId() && i == n && k < max) out[k++] = e.th32ThreadID;
    }
    CloseHandle(s);
    return k;
}
static HANDLE g_last;   /* the child: set by the last line of its detach code */
static void NTAPI detach(void *m, DWORD why, void *r)
{
    (void)m; (void)r;
    if (why != DLL_PROCESS_DETACH || !g_last) return;
    if (PlaySoundA(NULL, NULL, 0)) SetEvent(g_last);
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
    BOOL ended = WaitForSingleObject(pi.hProcess, LONG_TIME) == WAIT_OBJECT_0;
    CHECK(ended, "PlaySound(NULL) in DLL_PROCESS_DETACH: the process does not end");
    CHECK(WaitForSingleObject(last, 0) == WAIT_OBJECT_0, "the rest of the detach code did not run");
    if (!ended) TerminateProcess(pi.hProcess, 1);
    else { GetExitCodeProcess(pi.hProcess, &c); CHECK(c == 7, "exit code %lu", c); }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(last);
}
static DWORD WINAPI play_none(void *p) { (void)p; return PlaySoundA(NULL, NULL, 0); }
static void t_ended(void)
{
    DWORD before[64], now[64];
    int n = threads(before, 64, NULL, 0);
    CHECK(PlaySoundA((LPCSTR)&g_wav, NULL, SND_MEMORY | SND_ASYNC | SND_LOOP), "no sound");
    int k = threads(now, 64, before, n);
    CHECK(k > 0, "no thread plays");
    for (int i = 0; i < k; i++) { HANDLE t = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, now[i]); if (t) { TerminateThread(t, 0); WaitForSingleObject(t, LONG_TIME); CloseHandle(t); } }
    HANDLE t = CreateThread(NULL, 0, play_none, NULL, 0, NULL);
    CHECK(!WaitForSingleObject(t, LONG_TIME), "PlaySound(NULL) hangs after the program ended the thread that plays");
    CloseHandle(t);
}

/* ---- the volume */
static DWORD heard(void)   /* of the session, in which all waveOut handles play */
{
    DWORD v = 99;
    MIXERCONTROLDETAILS d = { sizeof d, 0, 1, { 0 }, sizeof v, &v };
    MMRESULT r = mixerGetControlDetailsA((HMIXEROBJ)0, &d, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE);
    CHECK(!r, "mixerGetControlDetails = %u", r);
    return v;
}
static void t_volume(void)
{
    static const HWAVEOUT ids[] = { (HWAVEOUT)0, (HWAVEOUT)(UINT_PTR)WAVE_MAPPER };
    HWAVEOUT h = NULL;
    for (int open = 0; open < 2; open++) {
        if (open) CHECK(!waveOutOpen(&h, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL), "waveOutOpen");
        for (int i = 0; i < N(ids); i++) {
            DWORD v = 1;
            CHECK(!waveOutSetVolume(ids[i], 0) && heard() == 0, "device %d, %d handles: volume 0 is heard as %lu", i, open, heard());
            CHECK(!waveOutGetVolume(ids[i], &v) && v == 0, "device %d: %lx", i, v);
            CHECK(!waveOutSetVolume(ids[i], 0x20004000) && heard() == 0x4000, "device %d, %d handles: volume 4000 is heard as %lu", i, open, heard());
            CHECK(!waveOutGetVolume(ids[i], &v) && v == 0x20004000, "device %d: %lx", i, v);
        }
        CHECK(!waveOutSetVolume(ids[0], 0x8000), "waveOutSetVolume");
    }
    CHECK(heard() == 0x8000, "a new handle plays at %lu", heard());
    waveOutClose(h);
    CHECK(waveOutSetVolume((HWAVEOUT)(UINT_PTR)waveOutGetNumDevs(), 0), "a device that is not there");
}

/* ---- the MIDI synthesizer */
static HMIDIOUT g_mo;
static DWORD WINAPI mo_close(void *p) { (void)p; return midiOutClose(g_mo); }
static DWORD WINAPI mo_again(void *p)
{
    HMIDIOUT h;
    (void)p;
    MMRESULT r = midiOutOpen(&h, 0, 0, 0, CALLBACK_NULL);
    return r ? r : midiOutClose(h);
}
static void t_synth(void)
{
    DWORD before[64], now[64], c = 99;
    HANDLE held[64];
    UINT id;
    int n = threads(before, 64, NULL, 0);
    CHECK(!midiOutOpen(&g_mo, 0, 0, 0, CALLBACK_NULL), "midiOutOpen");
    int k = threads(now, 64, before, n);
    CHECK(k > 0, "no thread of the synthesizer");
    for (int i = 0; i < k; i++) if ((held[i] = OpenThread(THREAD_ALL_ACCESS, FALSE, now[i]))) SuspendThread(held[i]);
    HANDLE t = CreateThread(NULL, 0, mo_close, NULL, 0, NULL);   /* waits for the suspended thread */
    for (int i = 0; i < LONG_TIME && midiOutGetID(g_mo, &id) == MMSYSERR_NOERROR; i++) Sleep(1);
    CHECK(WaitForSingleObject(t, 100) == WAIT_TIMEOUT, "midiOutClose does not wait for the synthesizer");
    CHECK(TerminateThread(t, 0) && !WaitForSingleObject(t, LONG_TIME), "TerminateThread");
    CloseHandle(t);
    for (int i = 0; i < k; i++) if (held[i]) { ResumeThread(held[i]); CloseHandle(held[i]); }
    for (int i = 0; i < 2; i++) {
        t = CreateThread(NULL, 0, mo_again, NULL, 0, NULL);
        CHECK(!WaitForSingleObject(t, LONG_TIME), "midiOutOpen or midiOutClose hangs after a thread was ended in midiOutClose");
        CHECK(GetExitCodeThread(t, &c) && c == 0, "midiOutOpen, midiOutClose = %lu", c);
        CloseHandle(t);
    }
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = { { "waveout", t_waveout }, { "wavein", t_wavein }, { "stream", t_stream }, { "midiin", t_midiin },
        { "exit", t_exit }, { "ended", t_ended }, { "volume", t_volume }, { "synth", t_synth } };
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "child")) {
        g_last = (HANDLE)(UINT_PTR)strtoul(argv[2], NULL, 10);
        if (!PlaySoundA((LPCSTR)&g_wav, NULL, SND_MEMORY | SND_ASYNC | SND_LOOP)) return 1;
        ExitProcess(7);
    }
    for (int i = 0; i < N(parts); i++) if (argc < 2 || !strcmp(argv[1], parts[i].name)) {
        ULONGLONG t = GetTickCount64();
        parts[i].f();
        printf("%s: %u ms\n", parts[i].name, (unsigned)(GetTickCount64() - t));
    }
    printf(g_fail ? "TEST_SOUND_CALLBACKS_1440: %d failed\n" : "TEST_SOUND_CALLBACKS_1440 OK\n", g_fail);
    ExitProcess(g_fail != 0);
}
