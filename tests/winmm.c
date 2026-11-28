/* winmm waveform output on WASAPI, and the no-device answers of waveIn and MIDI (src/winmm_wave.cpp):
 * an error case and a success case per function. Runs on the null endpoint (TITANIA_AUDIO=null),
 * which consumes audio in real time. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <mmsystem.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static volatile LONG opened, closed, done_count;
static void CALLBACK wave_cb(HWAVEOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)p2;
    if (inst != 0x1234) return;
    if (msg == WOM_OPEN) InterlockedIncrement(&opened);
    if (msg == WOM_CLOSE) InterlockedIncrement(&closed);
    if (msg == WOM_DONE && ((WAVEHDR *)p1)->dwFlags & WHDR_DONE) InterlockedIncrement(&done_count);
}
static int wait_done(LONG n, DWORD ms) { DWORD t0 = GetTickCount(); while (done_count < n && GetTickCount() - t0 < ms) Sleep(5); return done_count >= n; }

int main(void)
{
    static BYTE pcm[8000 * 2];                              /* 2 s of 8 kHz 8-bit mono */
    memset(pcm, 0x80, sizeof pcm);
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 };
    HWAVEOUT h = NULL;
    MMRESULT r;

    /* ---- waveOutGetNumDevs / waveOutGetDevCaps ---- */
    CHECK(waveOutGetNumDevs() == 1);
    WAVEOUTCAPSW caps; WAVEOUTCAPSA capsa;
    CHECK(waveOutGetDevCapsW(5, &caps, sizeof caps) == MMSYSERR_BADDEVICEID);
    CHECK(waveOutGetDevCapsW(0, NULL, sizeof caps) == MMSYSERR_INVALPARAM);
    CHECK(waveOutGetDevCapsW(0, &caps, sizeof caps) == MMSYSERR_NOERROR && caps.wChannels == 2 && caps.szPname[0] && (caps.dwSupport & WAVECAPS_VOLUME));
    CHECK(waveOutGetDevCapsA(WAVE_MAPPER, &capsa, sizeof capsa) == MMSYSERR_NOERROR && !strcmp(capsa.szPname, "Microsoft Sound Mapper"));

    /* ---- waveOutOpen ---- */
    CHECK(waveOutOpen(&h, 3, &wf, 0, 0, CALLBACK_NULL) == MMSYSERR_BADDEVICEID);
    CHECK(waveOutOpen(&h, 0, NULL, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM);
    { WAVEFORMATEX bad = wf; bad.nBlockAlign = 3; CHECK(waveOutOpen(&h, 0, &bad, 0, 0, CALLBACK_NULL) == WAVERR_BADFORMAT); }
    { WAVEFORMATEX bad = wf; bad.wFormatTag = 0x55 /* MP3 */; CHECK(waveOutOpen(&h, 0, &bad, 0, 0, CALLBACK_NULL) == WAVERR_BADFORMAT); }
    CHECK(waveOutOpen(&h, 0, &wf, 0, 0, 0x70000) == MMSYSERR_INVALFLAG);
    CHECK(waveOutOpen(&h, 0, &wf, (DWORD_PTR)0xdead0, 0, CALLBACK_WINDOW) == MMSYSERR_INVALPARAM);
    CHECK(waveOutOpen(NULL, WAVE_MAPPER, &wf, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_NOERROR);    /* query: nothing opened */
    CHECK(waveOutOpen(NULL, 0, &wf, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM);
    r = waveOutOpen(&h, WAVE_MAPPER, &wf, (DWORD_PTR)wave_cb, 0x1234, CALLBACK_FUNCTION);
    CHECK(r == MMSYSERR_NOERROR && h && opened == 1);
    if (r) { printf("WINMM FAIL\n"); return 1; }

    /* ---- headers ---- */
    WAVEHDR a = { (LPSTR)pcm, 400 }, b = { (LPSTR)pcm + 400, 400 };                   /* 50 ms each */
    CHECK(waveOutPrepareHeader((HWAVEOUT)(ULONG_PTR)0xdead0, &a, sizeof a) == MMSYSERR_INVALHANDLE);
    CHECK(waveOutPrepareHeader(h, NULL, sizeof a) == MMSYSERR_INVALPARAM);
    CHECK(waveOutPrepareHeader(h, &a, 4) == MMSYSERR_INVALPARAM);
    CHECK(waveOutWrite(h, &a, sizeof a) == WAVERR_UNPREPARED);
    CHECK(waveOutPrepareHeader(h, &a, sizeof a) == MMSYSERR_NOERROR && (a.dwFlags & WHDR_PREPARED));
    CHECK(waveOutPrepareHeader(h, &b, sizeof b) == MMSYSERR_NOERROR);
    CHECK(waveOutWrite(h, &a, sizeof a) == MMSYSERR_NOERROR && (a.dwFlags & WHDR_INQUEUE));
    CHECK(waveOutWrite(h, &b, sizeof b) == MMSYSERR_NOERROR);
    CHECK(waveOutWrite(h, &a, sizeof a) == WAVERR_STILLPLAYING);
    CHECK(waveOutUnprepareHeader(h, &a, sizeof a) == WAVERR_STILLPLAYING);
    CHECK(waveOutClose(h) == WAVERR_STILLPLAYING);
    CHECK(wait_done(2, 3000));
    CHECK((a.dwFlags & WHDR_DONE) && !(a.dwFlags & WHDR_INQUEUE) && (b.dwFlags & WHDR_DONE));

    /* ---- waveOutGetPosition ---- */
    MMTIME t = { TIME_BYTES };
    CHECK(waveOutGetPosition((HWAVEOUT)(ULONG_PTR)0xdead0, &t, sizeof t) == MMSYSERR_INVALHANDLE);
    CHECK(waveOutGetPosition(h, NULL, sizeof t) == MMSYSERR_INVALPARAM);
    CHECK(waveOutGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_BYTES && t.u.cb == 800);
    t.wType = TIME_MS;
    CHECK(waveOutGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.u.ms == 100);
    t.wType = TIME_SMPTE;                                                                    /* unsupported: answered in bytes */
    CHECK(waveOutGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_BYTES && t.u.cb == 800);

    /* ---- loops: one header played three times, completed once ---- */
    done_count = 0;
    a.dwFlags |= WHDR_BEGINLOOP | WHDR_ENDLOOP; a.dwLoops = 3; a.dwBufferLength = 160;     /* 20 ms */
    CHECK(waveOutWrite(h, &a, sizeof a) == MMSYSERR_NOERROR);
    CHECK(wait_done(1, 3000));
    Sleep(50);
    CHECK(done_count == 1);
    t.wType = TIME_BYTES;
    CHECK(waveOutGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.u.cb == 800 + 3 * 160);
    a.dwFlags &= ~(WHDR_BEGINLOOP | WHDR_ENDLOOP);

    /* ---- pause / restart / reset / break loop ---- */
    CHECK(waveOutPause((HWAVEOUT)(ULONG_PTR)0xdead0) == MMSYSERR_INVALHANDLE);
    CHECK(waveOutRestart((HWAVEOUT)(ULONG_PTR)0xdead0) == MMSYSERR_INVALHANDLE);
    CHECK(waveOutReset((HWAVEOUT)(ULONG_PTR)0xdead0) == MMSYSERR_INVALHANDLE);
    CHECK(waveOutBreakLoop((HWAVEOUT)(ULONG_PTR)0xdead0) == MMSYSERR_INVALHANDLE);
    done_count = 0;
    a.dwBufferLength = sizeof pcm;                                                           /* 2 s */
    CHECK(waveOutPause(h) == MMSYSERR_NOERROR);
    CHECK(waveOutWrite(h, &a, sizeof a) == MMSYSERR_NOERROR);
    Sleep(100);
    CHECK(done_count == 0 && (a.dwFlags & WHDR_INQUEUE));
    CHECK(waveOutRestart(h) == MMSYSERR_NOERROR && waveOutBreakLoop(h) == MMSYSERR_NOERROR);
    CHECK(waveOutReset(h) == MMSYSERR_NOERROR && done_count == 1 && (a.dwFlags & WHDR_DONE) && !(a.dwFlags & WHDR_INQUEUE));   /* returned at once */
    CHECK(waveOutGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.u.cb == 0);           /* position back to 0 */

    /* ---- volume, ID, unsupported controls, error text ---- */
    DWORD vol = 0, id = 7, pitch;
    CHECK(waveOutSetVolume((HWAVEOUT)(ULONG_PTR)0xdead0, 0x8000) == MMSYSERR_INVALHANDLE);
    CHECK(waveOutGetVolume(h, NULL) == MMSYSERR_INVALPARAM);
    CHECK(waveOutSetVolume(h, 0x40008000) == MMSYSERR_NOERROR && waveOutGetVolume(h, &vol) == MMSYSERR_NOERROR && vol == 0x40008000);
    CHECK(waveOutSetVolume(0, 0x11112222) == MMSYSERR_NOERROR && waveOutGetVolume(0, &vol) == MMSYSERR_NOERROR && vol == 0x11112222);
    CHECK(waveOutGetID((HWAVEOUT)(ULONG_PTR)0xdead0, (UINT *)&id) == MMSYSERR_INVALHANDLE);
    CHECK(waveOutGetID(h, (UINT *)&id) == MMSYSERR_NOERROR && id == 0);
    CHECK(waveOutGetPitch((HWAVEOUT)(ULONG_PTR)0xdead0, &pitch) == MMSYSERR_INVALHANDLE && waveOutGetPitch(h, &pitch) == MMSYSERR_NOTSUPPORTED);
    CHECK(waveOutSetPlaybackRate(h, 0x10000) == MMSYSERR_NOTSUPPORTED);
    char text[256]; WCHAR wtext[256];
    CHECK(waveOutGetErrorTextA(12345, text, sizeof text) == MMSYSERR_BADERRNUM);
    CHECK(waveOutGetErrorTextA(WAVERR_UNPREPARED, NULL, 0) == MMSYSERR_INVALPARAM);
    CHECK(waveOutGetErrorTextA(WAVERR_UNPREPARED, text, sizeof text) == MMSYSERR_NOERROR && strstr(text, "prepared"));
    CHECK(waveOutGetErrorTextW(MMSYSERR_NOERROR, wtext, 256) == MMSYSERR_NOERROR && wtext[0] == 'T');

    /* ---- unprepare, close ---- */
    CHECK(waveOutUnprepareHeader((HWAVEOUT)(ULONG_PTR)0xdead0, &a, sizeof a) == MMSYSERR_INVALHANDLE);
    CHECK(waveOutUnprepareHeader(h, &a, sizeof a) == MMSYSERR_NOERROR && !(a.dwFlags & WHDR_PREPARED));
    CHECK(waveOutUnprepareHeader(h, &b, sizeof b) == MMSYSERR_NOERROR);
    CHECK(waveOutClose(h) == MMSYSERR_NOERROR && closed == 1);
    CHECK(waveOutClose(h) == MMSYSERR_INVALHANDLE);

    /* ---- an event callback ---- */
    {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        WAVEFORMATEX f16 = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
        CHECK(waveOutOpen(&h, 0, &f16, (DWORD_PTR)ev, 0, CALLBACK_EVENT) == MMSYSERR_NOERROR);
        CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0);                               /* WOM_OPEN */
        static short s16[4410 * 2];
        WAVEHDR c = { (LPSTR)s16, sizeof s16 };
        CHECK(waveOutPrepareHeader(h, &c, sizeof c) == MMSYSERR_NOERROR && waveOutWrite(h, &c, sizeof c) == MMSYSERR_NOERROR);
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0 && (c.dwFlags & WHDR_DONE));    /* WOM_DONE */
        waveOutUnprepareHeader(h, &c, sizeof c);
        CHECK(waveOutClose(h) == MMSYSERR_NOERROR && WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0);   /* WOM_CLOSE */
        CloseHandle(ev);
    }

    /* ---- waveIn: no capture devices ---- */
    {
        HWAVEIN wi = (HWAVEIN)1; WAVEINCAPSW ic; WAVEHDR hd = { 0 };
        CHECK(waveInGetNumDevs() == 0);
        CHECK(waveInGetDevCapsW(0, NULL, sizeof ic) == MMSYSERR_INVALPARAM && waveInGetDevCapsW(0, &ic, sizeof ic) == MMSYSERR_BADDEVICEID);
        CHECK(waveInOpen(&wi, 0, NULL, 0, 0, 0) == MMSYSERR_INVALPARAM);
        CHECK(waveInOpen(&wi, 0, &wf, 0, 0, 0) == MMSYSERR_BADDEVICEID && wi == NULL);
        CHECK(waveInOpen(&wi, WAVE_MAPPER, &wf, 0, 0, 0) == MMSYSERR_NODRIVER);
        CHECK(waveInClose((HWAVEIN)(ULONG_PTR)0xdead0) == MMSYSERR_INVALHANDLE && waveInAddBuffer((HWAVEIN)(ULONG_PTR)0xdead0, &hd, sizeof hd) == MMSYSERR_INVALHANDLE);
    }
    /* ---- MIDI: no devices ---- */
    {
        HMIDIOUT mo = (HMIDIOUT)1; MIDIOUTCAPSW mc;
        CHECK(midiOutGetNumDevs() == 0 && midiInGetNumDevs() == 0);
        CHECK(midiOutGetDevCapsW(0, NULL, sizeof mc) == MMSYSERR_INVALPARAM && midiOutGetDevCapsW(0, &mc, sizeof mc) == MMSYSERR_BADDEVICEID);
        CHECK(midiOutOpen(NULL, 0, 0, 0, 0) == MMSYSERR_INVALPARAM);
        CHECK(midiOutOpen(&mo, 0, 0, 0, 0) == MMSYSERR_BADDEVICEID && mo == NULL);
        CHECK(midiOutShortMsg((HMIDIOUT)(ULONG_PTR)0xdead0, 0x90) == MMSYSERR_INVALHANDLE);
        CHECK(midiOutGetErrorTextA(MMSYSERR_BADDEVICEID, (char *)&mc, 64) == MMSYSERR_NOERROR);
    }

    if (!fails) printf("WINMM OK\n");
    return fails;
}
