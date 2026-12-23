/* waveOut, midiIn and PlaySound (Wave 1440, SOUND-TIMERS). One argument runs one part, none runs all:
 * "midiin"   midiInReset has given every header back when it returns: none is still being filled, the program frees them next (O-3).
 *            It does not wait for the program's callback, which may want a lock that the resetting thread holds.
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

/* ---- midiIn: a long message through the virtual port, which calls back on the thread that sends it */
static const WAVEFORMATEX fmt = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
enum act { RETURNS, RESETS, CLOSES, ENDED, JUMPS, N_ACTS };   /* what the callback of the header does once it may go on */
static const char *const act_names[] = { "returns", "resets too", "closes the device", "was ended", "is left by a jump" };
static HMIDIIN g_h;
static HMIDIOUT g_vout;
static MIDIHDR g_midi, g_sysex;
static enum act g_act;
static HANDLE g_in, g_go, g_closed;
static DWORD g_tid;
static MMRESULT g_inner;
static jmp_buf g_jmp;
static void CALLBACK cb(HMIDIIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)inst; (void)p1; (void)p2;
    if (msg == MM_MIM_CLOSE) SetEvent(g_closed);
    if (msg != MM_MIM_LONGDATA) return;
    g_tid = GetCurrentThreadId();
    SetEvent(g_in);
    if (g_act == JUMPS) longjmp(g_jmp, 1);
    WaitForSingleObject(g_go, 2 * LONG_TIME);
    if (g_act == RESETS) g_inner = midiInReset(h);
    if (g_act == CLOSES) g_inner = midiInClose(h);
}
static DWORD WINAPI mi_send(void *p) { (void)p; return setjmp(g_jmp) ? 0 : midiOutLongMsg(g_vout, &g_sysex, sizeof g_sysex); }
static DWORD WINAPI reset(void *p) { (void)p; return midiInReset(g_h); }
static DWORD WINAPI closer(void *p) { (void)p; return midiInClose(g_h); }
/* f on another thread comes back */
static void comes_back(LPTHREAD_START_ROUTINE f, const char *name, enum act a)
{
    DWORD c = 99;
    HANDLE t = CreateThread(NULL, 0, f, NULL, 0, NULL);
    CHECK(!WaitForSingleObject(t, LONG_TIME), "%s hangs, the callback %s", name, act_names[a]);
    CHECK(GetExitCodeThread(t, &c) && c == 0, "%s = %lu, the callback %s", name, c, act_names[a]);
    CloseHandle(t);
}
static HANDLE mi_start(void *in, void *out, DWORD len, enum act a)
{
    memset(&g_midi, 0, sizeof g_midi); memset(&g_sysex, 0, sizeof g_sysex);
    g_midi.lpData = in; g_sysex.lpData = out;
    g_midi.dwBufferLength = g_sysex.dwBufferLength = len;
    g_act = a; g_inner = 99;
    ResetEvent(g_in); ResetEvent(g_go); ResetEvent(g_closed);
    MMRESULT r = midiOutOpen(&g_vout, midiOutGetNumDevs() - 1, 0, 0, CALLBACK_NULL);
    if (!r) r = midiInOpen(&g_h, midiInGetNumDevs() - 1, (DWORD_PTR)cb, 0, CALLBACK_FUNCTION);
    if (!r) r = midiInPrepareHeader(g_h, &g_midi, sizeof g_midi);
    if (!r) r = midiInAddBuffer(g_h, &g_midi, sizeof g_midi);
    if (!r) r = midiInStart(g_h);
    if (!r) r = midiOutPrepareHeader(g_vout, &g_sysex, sizeof g_sysex);
    CHECK(!r, "midiIn: %u", r);
    return CreateThread(NULL, 0, mi_send, NULL, 0, NULL);
}
static void mi_end(HANDLE sender, enum act a)
{
    CHECK(!WaitForSingleObject(sender, LONG_TIME), "the sender hangs, the callback %s", act_names[a]);
    CloseHandle(sender);
    if (a != CLOSES) comes_back(closer, "midiInClose", a);
    CHECK(!WaitForSingleObject(g_closed, LONG_TIME), "not closed, the callback %s", act_names[a]);
    if (a == RESETS || a == CLOSES) CHECK(g_inner == 0, "the callback %s: %u", act_names[a], g_inner);
    if (a < ENDED) CHECK(!midiOutReset(g_vout) && !midiOutClose(g_vout), "midiOutClose, the callback %s", act_names[a]);
}
static void t_midiin(void)
{
    static BYTE buf[64], msg[] = { 0xF0, 0x7E, 0x7F, 0x09, 0x01, 0xF7 };
    enum { BIG = 16 << 20 };   /* the longest there is: filling it takes milliseconds */
    SetEnvironmentVariableA("TITANIA_VIRTUAL_MIDI", "1");
    g_in = CreateEventA(NULL, TRUE, FALSE, NULL); g_go = CreateEventA(NULL, TRUE, FALSE, NULL); g_closed = CreateEventA(NULL, TRUE, FALSE, NULL);
    BYTE *out = VirtualAlloc(NULL, BIG, MEM_COMMIT, PAGE_READWRITE);
    HANDLE t;
    memset(out, 0x55, BIG);
    for (int i = 0; i < 8; i++) {   /* every round has to be right; one can miss the moment on a loaded PC */
        volatile BYTE *in = VirtualAlloc(NULL, BIG, MEM_COMMIT, PAGE_READWRITE);
        t = mi_start((void *)in, out, BIG, RETURNS);
        for (ULONGLONG end = GetTickCount64() + LONG_TIME; !in[0] && GetTickCount64() < end; ) YieldProcessor();
        MMRESULT r = midiInReset(g_h);
        DWORD flags = g_midi.dwFlags, got = g_midi.dwBytesRecorded;
        BYTE last = in[BIG - 1];
        CHECK(in[0] == 0x55, "no data arrive");
        CHECK(!r && last == 0x55 && got == BIG && (flags & (MHDR_DONE | MHDR_INQUEUE)) == MHDR_DONE,
              "midiInReset = %u, but the header is still being filled: last byte %02x, %lu bytes, flags %lx", r, last, got, flags);
        SetEvent(g_go);
        mi_end(t, RETURNS);
        VirtualFree((void *)in, 0, MEM_RELEASE);
    }
    VirtualFree(out, 0, MEM_RELEASE);
    for (int a = 0; a < N_ACTS; a++) {
        t = mi_start(buf, msg, sizeof msg, (enum act)a);
        CHECK(!WaitForSingleObject(g_in, LONG_TIME), "no callback");
        if (a == ENDED) {
            HANDLE x = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, g_tid);
            CHECK(TerminateThread(x, 0) && !WaitForSingleObject(x, LONG_TIME), "TerminateThread");
            CloseHandle(x);
        }
        comes_back(reset, "midiInReset", (enum act)a);   /* the callback still waits: it may want a lock of this thread's */
        SetEvent(g_go);
        mi_end(t, (enum act)a);
    }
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
    /* no time limit, a slow PC is no fault: without the repair the watchdog ends the child, and the event stays unset */
    WaitForSingleObject(pi.hProcess, INFINITE);
    CHECK(WaitForSingleObject(last, 0) == WAIT_OBJECT_0, "PlaySound(NULL) in DLL_PROCESS_DETACH hangs: the rest of the detach code did not run");
    CHECK(GetExitCodeProcess(pi.hProcess, &c) && c == 7, "exit code %lu", c);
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
    static const struct { const char *name; void (*f)(void); } parts[] = { { "midiin", t_midiin },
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
