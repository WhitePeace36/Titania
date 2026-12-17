/* winmm waveform audio on WASAPI and the no-device answers of MIDI input (src/winmm_wave.cpp): an error
 * case and a success case per function. waveOut runs on the null endpoint (TITANIA_AUDIO=null), which
 * consumes audio in real time, or on the server's default sink. waveIn: without a server there are
 * no capture devices; with TITANIA_TEST_DEVICES=1 (tests/audio_devices.sh --mic-only) it records the
 * runner's TitaniaTestMic source, which plays a 1 kHz tone. */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <initguid.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmddk.h>
#include <mmreg.h>
#include <ks.h>
#include <ksmedia.h>
#include <mmdeviceapi.h>
#include <endpointvolume.h>
#include <audioclient.h>
#include <math.h>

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

static volatile LONG in_opened, in_closed, in_data;
static WAVEHDR *volatile in_last;
static void CALLBACK wavein_cb(HWAVEIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)p2;
    if (inst != 0x5678) return;
    if (msg == WIM_OPEN) InterlockedIncrement(&in_opened);
    if (msg == WIM_CLOSE) InterlockedIncrement(&in_closed);
    if (msg == WIM_DATA) { in_last = (WAVEHDR *)p1; InterlockedIncrement(&in_data); }
}
static int wait_in(LONG n, DWORD ms) { DWORD t0 = GetTickCount(); while (in_data < n && GetTickCount() - t0 < ms) Sleep(5); return in_data >= n; }
/* share of the energy at frequency f (Goertzel) in 16-bit mono */
static double tone_ratio16(const short *x, int n, double f, double rate)
{
    double k = 2 * cos(2 * 3.14159265358979 * f / rate), s1 = 0, s2 = 0, e = 0;
    for (int i = 0; i < n; i++) { double v = x[i], s0 = v + k * s1 - s2; s2 = s1; s1 = s0; e += v * v; }
    return e > 0 ? (s1 * s1 + s2 * s2 - k * s1 * s2) / (e * n / 2) : 0;
}

/* waveIn on the runner's test source: 16 kHz mono 16-bit, the server converts */
static void test_wavein(void)
{
    UINT n = waveInGetNumDevs(), dev = (UINT)-1;
    WAVEINCAPSW ic; WAVEINCAPSA ica;
    CHECK(n >= 1);
    for (UINT i = 0; i < n; i++)
        if (waveInGetDevCapsW(i, &ic, sizeof ic) == MMSYSERR_NOERROR && !wcsncmp(ic.szPname, L"TitaniaTestMic", 14)) dev = i;
    CHECK(dev != (UINT)-1);
    if (dev == (UINT)-1) return;
    CHECK(waveInGetDevCapsW(n, &ic, sizeof ic) == MMSYSERR_BADDEVICEID);
    CHECK(waveInGetDevCapsW(dev, NULL, sizeof ic) == MMSYSERR_INVALPARAM);
    CHECK(waveInGetDevCapsA(dev, &ica, sizeof ica) == MMSYSERR_NOERROR && !strncmp(ica.szPname, "TitaniaTestMic", 14) && ica.wChannels == 2);
    CHECK(waveInGetDevCapsA(WAVE_MAPPER, &ica, sizeof ica) == MMSYSERR_NOERROR && !strcmp(ica.szPname, "Microsoft Sound Mapper"));

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 16000, 32000, 2, 16, 0 };
    HWAVEIN h = NULL;
    CHECK(waveInOpen(&h, n, &wf, 0, 0, CALLBACK_NULL) == MMSYSERR_BADDEVICEID);
    CHECK(waveInOpen(&h, dev, NULL, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM);
    { WAVEFORMATEX bad = wf; bad.nBlockAlign = 3; CHECK(waveInOpen(&h, dev, &bad, 0, 0, CALLBACK_NULL) == WAVERR_BADFORMAT); }
    CHECK(waveInOpen(&h, dev, &wf, 0, 0, 0x70000) == MMSYSERR_INVALFLAG);
    CHECK(waveInOpen(NULL, dev, &wf, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_NOERROR);
    CHECK(waveInOpen(&h, dev, &wf, (DWORD_PTR)wavein_cb, 0x5678, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && h && in_opened == 1);
    if (!h) return;
    UINT id = 99;
    CHECK(waveInGetID(h, &id) == MMSYSERR_NOERROR && id == dev);
    CHECK(waveInGetID((HWAVEIN)(ULONG_PTR)0xdead0, &id) == MMSYSERR_INVALHANDLE && waveInGetID(h, NULL) == MMSYSERR_INVALPARAM);
    CHECK(waveInGetDevCapsW((UINT_PTR)h, &ic, sizeof ic) == MMSYSERR_NOERROR && !wcsncmp(ic.szPname, L"TitaniaTestMic", 14));   /* a handle stands for its device */

    static short rec[4][1600];                                                                  /* 100 ms each */
    WAVEHDR hd[4];
    memset(hd, 0, sizeof hd);
    for (int i = 0; i < 4; i++) { hd[i].lpData = (LPSTR)rec[i]; hd[i].dwBufferLength = sizeof rec[i]; }
    CHECK(waveInAddBuffer(h, &hd[0], sizeof hd[0]) == WAVERR_UNPREPARED);
    CHECK(waveInPrepareHeader((HWAVEIN)(ULONG_PTR)0xdead0, &hd[0], sizeof hd[0]) == MMSYSERR_INVALHANDLE);
    CHECK(waveInPrepareHeader(h, NULL, sizeof hd[0]) == MMSYSERR_INVALPARAM && waveInPrepareHeader(h, &hd[0], 4) == MMSYSERR_INVALPARAM);
    for (int i = 0; i < 4; i++) CHECK(waveInPrepareHeader(h, &hd[i], sizeof hd[i]) == MMSYSERR_NOERROR && (hd[i].dwFlags & WHDR_PREPARED));
    for (int i = 0; i < 3; i++) CHECK(waveInAddBuffer(h, &hd[i], sizeof hd[i]) == MMSYSERR_NOERROR && (hd[i].dwFlags & WHDR_INQUEUE));
    CHECK(waveInAddBuffer(h, &hd[0], sizeof hd[0]) == WAVERR_STILLPLAYING);
    CHECK(waveInUnprepareHeader(h, &hd[0], sizeof hd[0]) == WAVERR_STILLPLAYING);
    CHECK(waveInAddBuffer((HWAVEIN)(ULONG_PTR)0xdead0, &hd[3], sizeof hd[3]) == MMSYSERR_INVALHANDLE);
    Sleep(150);
    CHECK(in_data == 0 && hd[0].dwBytesRecorded == 0);                                      /* nothing before waveInStart */
    MMTIME t = { TIME_BYTES };
    CHECK(waveInGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.u.cb == 0);
    CHECK(waveInGetPosition(h, NULL, sizeof t) == MMSYSERR_INVALPARAM);
    CHECK(waveInStart((HWAVEIN)(ULONG_PTR)0xdead0) == MMSYSERR_INVALHANDLE);
    DWORD t0 = GetTickCount();
    CHECK(waveInStart(h) == MMSYSERR_NOERROR);
    CHECK(wait_in(2, 2000));
    DWORD el = GetTickCount() - t0;
    CHECK(el >= 150 && el < 1000);                                                          /* two 100 ms buffers take real time */
    CHECK((hd[0].dwFlags & WHDR_DONE) && !(hd[0].dwFlags & WHDR_INQUEUE) && hd[0].dwBytesRecorded == sizeof rec[0]);
    CHECK((hd[1].dwFlags & WHDR_DONE) && hd[1].dwBytesRecorded == sizeof rec[1]);
    /* the second buffer is well inside the recording: the runner's 1 kHz tone */
    double r = tone_ratio16(rec[1], 1600, 1000.0, 16000.0);
    printf("waveIn: 1 kHz energy ratio %.2f\n", r);
    CHECK(r > 0.8);
    t.wType = TIME_MS;
    CHECK(waveInGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_BYTES && t.u.cb >= 6400);   /* TIME_MS comes back in bytes */
    CHECK(waveInGetPosition(h, &t, sizeof t - 1) == MMSYSERR_ERROR && waveInGetPosition(h, NULL, sizeof t) == MMSYSERR_INVALPARAM);
    t.wType = TIME_SAMPLES;
    CHECK(waveInGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.u.sample >= 3200);
    /* stop: the buffer being filled comes back with what it has, the empty one stays queued */
    CHECK(waveInAddBuffer(h, &hd[3], sizeof hd[3]) == MMSYSERR_NOERROR);
    Sleep(30);
    CHECK(waveInStop(h) == MMSYSERR_NOERROR);
    CHECK(in_data == 3 && in_last == &hd[2] && (hd[2].dwFlags & WHDR_DONE) && hd[2].dwBytesRecorded > 0 && hd[2].dwBytesRecorded <= sizeof rec[2]);
    CHECK((hd[3].dwFlags & WHDR_INQUEUE) && hd[3].dwBytesRecorded == 0);
    CHECK(waveInClose(h) == WAVERR_STILLPLAYING);
    /* reset: everything comes back, the position starts over */
    CHECK(waveInReset((HWAVEIN)(ULONG_PTR)0xdead0) == MMSYSERR_INVALHANDLE);
    CHECK(waveInReset(h) == MMSYSERR_NOERROR && in_data == 4 && (hd[3].dwFlags & WHDR_DONE) && !(hd[3].dwFlags & WHDR_INQUEUE));
    t.wType = TIME_BYTES;
    CHECK(waveInGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.u.cb == 0);
    CHECK(waveInMessage(h, 0x4000, 0, 0) == MMSYSERR_NOTSUPPORTED);
    for (int i = 0; i < 4; i++) CHECK(waveInUnprepareHeader(h, &hd[i], sizeof hd[i]) == MMSYSERR_NOERROR && !(hd[i].dwFlags & WHDR_PREPARED));
    CHECK(waveInClose(h) == MMSYSERR_NOERROR && in_closed == 1);
    CHECK(waveInClose(h) == MMSYSERR_INVALHANDLE);
    /* the mapper records from the default source */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(waveInOpen(&h, WAVE_MAPPER, &wf, (DWORD_PTR)ev, 0, CALLBACK_EVENT) == MMSYSERR_NOERROR);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0);                                   /* WIM_OPEN */
    WAVEHDR one = { (LPSTR)rec[0], sizeof rec[0] };
    CHECK(waveInPrepareHeader(h, &one, sizeof one) == MMSYSERR_NOERROR && waveInAddBuffer(h, &one, sizeof one) == MMSYSERR_NOERROR);
    CHECK(waveInStart(h) == MMSYSERR_NOERROR);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && (one.dwFlags & WHDR_DONE) && one.dwBytesRecorded == sizeof rec[0]);   /* WIM_DATA */
    waveInReset(h);
    waveInUnprepareHeader(h, &one, sizeof one);
    CHECK(waveInClose(h) == MMSYSERR_NOERROR && WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0);   /* WIM_CLOSE */
    CloseHandle(ev);
}

/* IAudioMeterInformation: only forward-declared in mingw-w64's endpointvolume.h (SDK vtable order) */
DEFINE_GUID(IID_IAudioMeterInformation, 0xc02216f6, 0x8c67, 0x4b5b, 0x9d, 0x00, 0xd0, 0x08, 0xe7, 0x3e, 0x00, 0x64);
typedef struct IAudioMeterInformationVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAudioMeterInformation *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IAudioMeterInformation *);
    ULONG (STDMETHODCALLTYPE *Release)(IAudioMeterInformation *);
    HRESULT (STDMETHODCALLTYPE *GetPeakValue)(IAudioMeterInformation *, float *);
    HRESULT (STDMETHODCALLTYPE *GetMeteringChannelCount)(IAudioMeterInformation *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetChannelsPeakValues)(IAudioMeterInformation *, UINT32, float *);
    HRESULT (STDMETHODCALLTYPE *QueryHardwareSupport)(IAudioMeterInformation *, DWORD *);
} IAudioMeterInformationVtbl;
interface IAudioMeterInformation { const IAudioMeterInformationVtbl *lpVtbl; };
#define IAudioMeterInformation_Release(p) (p)->lpVtbl->Release(p)
#define IAudioMeterInformation_GetPeakValue(p, a) (p)->lpVtbl->GetPeakValue(p, a)
/* WAVE_FORMAT_EXTENSIBLE and multichannel formats reach WASAPI intact: a constant 0.5 in 32-bit float
 * extensible must peak at 0.5 on the endpoint meter. Bug: extensible formats were cut to a plain PCM
 * header, so float samples played as 32-bit integers (peak ~0.24), and 6-channel PCM failed. */
static float play_peak(const WAVEFORMATEX *wf, const void *data, DWORD bytes)
{
    IMMDeviceEnumerator *en = NULL; IMMDevice *dev = NULL; IAudioMeterInformation *m = NULL;
    float peak = -1;
    HWAVEOUT h = NULL;
    WAVEHDR hdr = { (LPSTR)data, bytes };
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) != S_OK) return -1;
    IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    if (dev) IMMDevice_Activate(dev, &IID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&m);
    if (m && waveOutOpen(&h, WAVE_MAPPER, wf, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR) {
        waveOutSetVolume(h, 0xFFFFFFFF);   /* earlier tests turned the session down */
        waveOutPrepareHeader(h, &hdr, sizeof hdr);
        waveOutWrite(h, &hdr, sizeof hdr);
        for (int i = 0; i < 30; i++) {   /* the highest peak over 600 ms (a loaded machine may meter a gap) */
            float v = 0;
            Sleep(20);
            if (IAudioMeterInformation_GetPeakValue(m, &v) == S_OK && v > peak) peak = v;
        }
        waveOutReset(h);
        waveOutUnprepareHeader(h, &hdr, sizeof hdr);
        waveOutClose(h);
    }
    if (m) IAudioMeterInformation_Release(m);
    if (dev) IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    return peak;
}
static void test_extensible(void)
{
    static float f[48000 * 2];
    static short s6[48000 * 6];
    for (int i = 0; i < 48000 * 2; i++) f[i] = 0.5f;
    for (int i = 0; i < 48000 * 6; i++) s6[i] = 16384;
    WAVEFORMATEXTENSIBLE x = { { WAVE_FORMAT_EXTENSIBLE, 2, 48000, 48000 * 8, 8, 32, 22 }, { 32 }, SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT };
    static const GUID sub_float = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    x.SubFormat = sub_float;
    float p = play_peak(&x.Format, f, sizeof f);
    printf("winmm: float extensible peak %.3f\n", p);
    CHECK(fabsf(p - 0.5f) < 0.02f);
    /* 5.1 needs WAVE_FORMAT_EXTENSIBLE (plain PCM with more than two channels: WAVERR_BADFORMAT, Windows) */
    WAVEFORMATEX w6 = { WAVE_FORMAT_PCM, 6, 48000, 48000 * 12, 12, 16, 0 };
    HWAVEOUT h6 = (HWAVEOUT)1;
    CHECK(waveOutOpen(&h6, WAVE_MAPPER, &w6, 0, 0, CALLBACK_NULL) == WAVERR_BADFORMAT && h6 == NULL);   /* bug: handle not cleared */
    WAVEFORMATEXTENSIBLE x6 = { { WAVE_FORMAT_EXTENSIBLE, 6, 48000, 48000 * 12, 12, 16, 22 }, { 16 }, 0x3F };
    static const GUID sub_pcm = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    x6.SubFormat = sub_pcm;
    p = play_peak(&x6.Format, s6, sizeof s6);
    printf("winmm: 6-channel PCM peak %.3f\n", p);
    CHECK(fabsf(p - 0.5f) < 0.02f);
}


/* ---- mixer: one per endpoint (render first), on the process's session volume ---- */
static LRESULT CALLBACK mix_wndproc(HWND w, UINT m, WPARAM wp, LPARAM lp) { return DefWindowProcW(w, m, wp, lp); }
/* MM_MIXM_CONTROL_CHANGE messages for a window, as a bit mask of control IDs (they come from the audio notification thread) */
static DWORD mix_changes(HWND w, HMIXER expect, DWORD want)
{
    DWORD got = 0, t0 = GetTickCount();
    MSG msg;
    while (GetTickCount() - t0 < 2000 && (got & want) != want) {
        while (PeekMessageW(&msg, w, 0, 0, PM_REMOVE))
            if (msg.message == MM_MIXM_CONTROL_CHANGE && (HMIXER)msg.wParam == expect && msg.lParam < 32) got |= 1u << msg.lParam;
        Sleep(10);
    }
    Sleep(50);   /* nothing else follows */
    while (PeekMessageW(&msg, w, 0, 0, PM_REMOVE))
        if (msg.message == MM_MIXM_CONTROL_CHANGE && (HMIXER)msg.wParam == expect && msg.lParam < 32) got |= 1u << msg.lParam;
    return got;
}
static MMRESULT set_value(HMIXEROBJ m, DWORD id, DWORD v, DWORD flags)
{
    MIXERCONTROLDETAILS d = { sizeof d, id, 1, { 0 }, sizeof(DWORD), &v };
    return mixerSetControlDetails(m, &d, flags);
}
static MMRESULT get_value(HMIXEROBJ m, DWORD id, DWORD *v, DWORD flags)
{
    MIXERCONTROLDETAILS d = { sizeof d, id, 1, { 0 }, sizeof(DWORD), v };
    return mixerGetControlDetailsW(m, &d, flags);
}
static volatile LONG mix_thread_fail;
static DWORD WINAPI mix_thread(void *p)
{
    (void)p;
    for (int i = 0; i < 50; i++) {
        HMIXER m;
        DWORD v = 0;
        if (mixerOpen(&m, 0, 0, 0, 0)) { InterlockedIncrement(&mix_thread_fail); continue; }
        if (get_value((HMIXEROBJ)m, i & 1, &v, MIXER_OBJECTF_HMIXER)) InterlockedIncrement(&mix_thread_fail);
        if (mixerClose(m)) InterlockedIncrement(&mix_thread_fail);
    }
    return 0;
}
static void test_mixer(void)
{
    UINT nout = waveOutGetNumDevs(), nin = waveInGetNumDevs(), n = mixerGetNumDevs();
    CHECK(n == nout + nin);
    MIXERCAPSW caps; MIXERCAPSA capsa;
    WAVEOUTCAPSW wcaps;
    CHECK(mixerGetDevCapsW(n, &caps, sizeof caps) == MMSYSERR_BADDEVICEID);
    CHECK(mixerGetDevCapsW(0, NULL, sizeof caps) == MMSYSERR_INVALPARAM);
    CHECK(mixerGetDevCapsA(0, NULL, sizeof capsa) == MMSYSERR_INVALPARAM);
    memset(&caps, 0xcc, sizeof caps);
    CHECK(mixerGetDevCapsW(0, &caps, 0) == MMSYSERR_NOERROR && caps.wMid == 0xcccc);   /* size 0: nothing written */
    CHECK(mixerGetDevCapsW(0, &caps, 4) == MMSYSERR_NOERROR && caps.wMid == 0xFF && caps.wPid == 0xFFFF && caps.vDriverVersion == 0xcccccccc);
    CHECK(mixerGetDevCapsW(0, &caps, sizeof caps) == MMSYSERR_NOERROR && caps.cDestinations == 1 && caps.fdwSupport == 0);
    CHECK(waveOutGetDevCapsW(0, &wcaps, sizeof wcaps) == MMSYSERR_NOERROR && !wcscmp(caps.szPname, wcaps.szPname));   /* the endpoint's name */
    CHECK(mixerGetDevCapsA(0, &capsa, sizeof capsa) == MMSYSERR_NOERROR && capsa.cDestinations == 1 && capsa.szPname[0]);

    /* ---- mixerOpen / mixerClose */
    HMIXER mix = (HMIXER)0xdead;
    CHECK(mixerOpen(NULL, 0, 0, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(mixerOpen(&mix, n, 0, 0, 0) == MMSYSERR_BADDEVICEID);
    CHECK(mixerOpen(&mix, (UINT)-1, 0, 0, 0) == MMSYSERR_BADDEVICEID);
    CHECK(mixerOpen(&mix, 0, 0, 0, CALLBACK_FUNCTION) == MMSYSERR_INVALFLAG);   /* mixers have no function callbacks */
    CHECK(mixerOpen(&mix, 0, 0xdeadbeef, 0, CALLBACK_WINDOW) == MMSYSERR_INVALPARAM);
    CHECK(mixerOpen(&mix, 0, 0, 0, 0x70000) == MMSYSERR_INVALFLAG);
    CHECK(mixerOpen(&mix, 0, 0, 0, 0x1) == MMSYSERR_INVALFLAG);
    CHECK(mixerOpen(&mix, 0, 0, 0, CALLBACK_WINDOW) == MMSYSERR_NOERROR && mixerClose(mix) == MMSYSERR_NOERROR);   /* NULL window: no messages */
    CHECK(mixerOpen(&mix, 0, 0, 0, CALLBACK_EVENT) == MMSYSERR_NOERROR && mixerClose(mix) == MMSYSERR_NOERROR);
    CHECK(mixerOpen(&mix, 0, 0, 0, CALLBACK_THREAD) == MMSYSERR_NOERROR && mixerClose(mix) == MMSYSERR_NOERROR);
    CHECK(mixerOpen(&mix, WAVE_MAPPER, 0, 0, MIXER_OBJECTF_WAVEOUT) == MMSYSERR_NOERROR && mixerClose(mix) == MMSYSERR_NOERROR);
    CHECK(mixerClose(mix) == MMSYSERR_INVALHANDLE);   /* twice */
    CHECK(mixerClose(NULL) == MMSYSERR_INVALHANDLE);
    CHECK(mixerClose((HMIXER)0x1234) == MMSYSERR_INVALHANDLE);
    CHECK(mixerOpen(&mix, 0, 0, 0, 0) == MMSYSERR_NOERROR);
    CHECK(mixerGetDevCapsW((UINT_PTR)mix, &caps, sizeof caps) == MMSYSERR_NOERROR && !wcscmp(caps.szPname, wcaps.szPname));   /* a handle for an ID */

    /* ---- mixerGetID */
    UINT id = 77;
    CHECK(mixerGetID((HMIXEROBJ)mix, NULL, MIXER_OBJECTF_HMIXER) == MMSYSERR_INVALPARAM);
    CHECK(mixerGetID((HMIXEROBJ)mix, &id, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && id == 0);
    CHECK(mixerGetID((HMIXEROBJ)mix, &id, 0x1) == MMSYSERR_INVALFLAG);
    CHECK(mixerGetID((HMIXEROBJ)0x1234, &id, MIXER_OBJECTF_HMIXER) == MMSYSERR_INVALHANDLE);
    CHECK(mixerGetID((HMIXEROBJ)0x1234, &id, MIXER_OBJECTF_HWAVEOUT) == MMSYSERR_INVALHANDLE);
    CHECK(mixerGetID((HMIXEROBJ)0x1234, &id, MIXER_OBJECTF_HMIDIOUT) == MMSYSERR_INVALHANDLE);
    CHECK(mixerGetID((HMIXEROBJ)0, &id, MIXER_OBJECTF_MIDIOUT) == MMSYSERR_BADDEVICEID);   /* no MIDI devices */
    CHECK(mixerGetID((HMIXEROBJ)(UINT_PTR)nout, &id, MIXER_OBJECTF_WAVEOUT) == MMSYSERR_BADDEVICEID);
    CHECK(mixerGetID((HMIXEROBJ)(UINT_PTR)WAVE_MAPPER, &id, MIXER_OBJECTF_WAVEOUT) == MMSYSERR_NOERROR && id < nout);
    CHECK(mixerGetID((HMIXEROBJ)(UINT_PTR)n, &id, MIXER_OBJECTF_MIXER) == MMSYSERR_BADDEVICEID);
    CHECK(mixerGetID((HMIXEROBJ)0, &id, 0x60000000) == MMSYSERR_INVALFLAG);
    if (nin) CHECK(mixerGetID((HMIXEROBJ)0, &id, MIXER_OBJECTF_WAVEIN) == MMSYSERR_NOERROR && id == nout);
    else CHECK(mixerGetID((HMIXEROBJ)0, &id, MIXER_OBJECTF_WAVEIN) == MMSYSERR_BADDEVICEID);
    {   /* a waveOut handle names its device's mixer */
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
        HWAVEOUT wo;
        CHECK(waveOutOpen(&wo, 0, &wf, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR);
        id = 77;
        CHECK(mixerGetID((HMIXEROBJ)wo, &id, MIXER_OBJECTF_HWAVEOUT) == MMSYSERR_NOERROR && id == 0);
        HMIXER m2;
        CHECK(mixerOpen(&m2, (UINT)(UINT_PTR)wo, 0, 0, MIXER_OBJECTF_HWAVEOUT) == MMSYSERR_NOERROR);
        CHECK(mixerGetID((HMIXEROBJ)m2, &id, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && id == 0);
        CHECK(mixerClose(m2) == MMSYSERR_NOERROR);
        /* waveOutSetVolume and the mixer's volume are the same session volume */
        DWORD v = 0;
        CHECK(waveOutSetVolume(wo, 0x40004000) == MMSYSERR_NOERROR);
        CHECK(get_value((HMIXEROBJ)mix, 0, &v, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && v == 0x4000);
        CHECK(waveOutSetVolume(wo, 0xFFFFFFFF) == MMSYSERR_NOERROR);
        waveOutClose(wo);
        CHECK(mixerGetID((HMIXEROBJ)wo, &id, MIXER_OBJECTF_HWAVEOUT) == MMSYSERR_INVALHANDLE);   /* closed */
    }

    /* ---- mixerGetLineInfo */
    MIXERLINEW l; MIXERLINEA la;
    memset(&l, 0, sizeof l); l.cbStruct = sizeof l; l.dwUser = 0xdeadbeef;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_DESTINATION) == MMSYSERR_NOERROR);
    CHECK(l.dwUser == 0 && l.dwLineID == 0xFFFF0000 && l.dwSource == 0xFFFFFFFF && l.fdwLine == MIXERLINE_LINEF_ACTIVE && l.cConnections == 1
          && l.cControls == 2 && l.cChannels >= 1 && l.dwComponentType == MIXERLINE_COMPONENTTYPE_DST_SPEAKERS && l.Target.dwType == MIXERLINE_TARGETTYPE_UNDEFINED
          && l.Target.dwDeviceID == 0 && !wcscmp(l.szName, L"Master Volume") && !wcscmp(l.szShortName, L"Volume"));
    DWORD dest_channels = l.cChannels;
    l.dwDestination = 0; l.dwSource = 0;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_SOURCE) == MMSYSERR_NOERROR);
    CHECK(l.dwLineID == 0 && l.dwSource == 0 && l.dwDestination == 0 && l.fdwLine == (MIXERLINE_LINEF_ACTIVE | MIXERLINE_LINEF_SOURCE) && l.cConnections == 0
          && l.cChannels == 1 && l.dwComponentType == MIXERLINE_COMPONENTTYPE_SRC_WAVEOUT && l.Target.dwType == MIXERLINE_TARGETTYPE_WAVEOUT
          && !wcscmp(l.Target.szPname, wcaps.szPname));
    l.dwLineID = 0xFFFF0000;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_LINEID) == MMSYSERR_NOERROR && l.dwComponentType == MIXERLINE_COMPONENTTYPE_DST_SPEAKERS);
    l.dwComponentType = MIXERLINE_COMPONENTTYPE_SRC_WAVEOUT;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_COMPONENTTYPE) == MMSYSERR_NOERROR && l.dwLineID == 0);
    l.Target.dwType = MIXERLINE_TARGETTYPE_WAVEOUT;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_TARGETTYPE) == MMSYSERR_NOERROR && l.dwLineID == 0);
    /* errors */
    l.dwDestination = 1;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_DESTINATION) == MIXERR_INVALLINE);
    l.dwDestination = 0; l.dwSource = 1;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_SOURCE) == MIXERR_INVALLINE);
    l.dwLineID = 5;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_LINEID) == MIXERR_INVALLINE);
    l.dwComponentType = MIXERLINE_COMPONENTTYPE_SRC_MICROPHONE;   /* a render mixer has no microphone */
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_COMPONENTTYPE) == MIXERR_INVALLINE);
    l.Target.dwType = MIXERLINE_TARGETTYPE_MIDIOUT;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, MIXER_GETLINEINFOF_TARGETTYPE) == MIXERR_INVALLINE);
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, 5) == MMSYSERR_INVALFLAG);
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, (DWORD)-1) == MMSYSERR_INVALFLAG);
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, NULL, 0) == MMSYSERR_INVALPARAM);
    l.cbStruct = sizeof l - 1;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)mix, &l, 0) == MMSYSERR_INVALPARAM);
    l.cbStruct = sizeof l; l.dwDestination = 0;
    CHECK(mixerGetLineInfoW((HMIXEROBJ)0x1234, &l, MIXER_OBJECTF_HMIXER) == MMSYSERR_INVALHANDLE);
    CHECK(mixerGetLineInfoW((HMIXEROBJ)(UINT_PTR)n, &l, MIXER_OBJECTF_MIXER) == MMSYSERR_BADDEVICEID);
    CHECK(mixerGetLineInfoW((HMIXEROBJ)0, &l, MIXER_OBJECTF_WAVEOUT | MIXER_GETLINEINFOF_DESTINATION) == MMSYSERR_NOERROR && l.dwLineID == 0xFFFF0000);
    memset(&la, 0, sizeof la); la.cbStruct = sizeof la;
    CHECK(mixerGetLineInfoA((HMIXEROBJ)mix, &la, MIXER_GETLINEINFOF_SOURCE) == MMSYSERR_NOERROR && !strcmp(la.szName, "Master Volume") && la.Target.szPname[0]);
    la.cbStruct = sizeof l;   /* the W size for the A call */
    CHECK(mixerGetLineInfoA((HMIXEROBJ)mix, &la, MIXER_GETLINEINFOF_SOURCE) == MMSYSERR_INVALPARAM);
    if (nin) {   /* the capture mixer: wave-in destination with the microphone */
        memset(&l, 0, sizeof l); l.cbStruct = sizeof l;
        CHECK(mixerGetLineInfoW((HMIXEROBJ)(UINT_PTR)nout, &l, MIXER_GETLINEINFOF_DESTINATION) == MMSYSERR_NOERROR
              && l.dwComponentType == MIXERLINE_COMPONENTTYPE_DST_WAVEIN && l.Target.dwType == MIXERLINE_TARGETTYPE_WAVEIN && l.Target.szPname[0]);
        l.dwSource = 0;
        CHECK(mixerGetLineInfoW((HMIXEROBJ)(UINT_PTR)nout, &l, MIXER_GETLINEINFOF_SOURCE) == MMSYSERR_NOERROR
              && l.dwComponentType == MIXERLINE_COMPONENTTYPE_SRC_MICROPHONE);
    }

    /* ---- mixerGetLineControls */
    MIXERCONTROLW ctl[3]; MIXERCONTROLA ctla[2];
    MIXERLINECONTROLSW lc = { sizeof lc, 0xFFFF0000, { 0 }, 2, sizeof(MIXERCONTROLW), ctl };
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_NOERROR);
    CHECK(ctl[0].dwControlID == 0 && ctl[0].dwControlType == MIXERCONTROL_CONTROLTYPE_VOLUME && ctl[0].fdwControl == MIXERCONTROL_CONTROLF_UNIFORM
          && ctl[0].Bounds.dwMinimum == 0 && ctl[0].Bounds.dwMaximum == 0xFFFF && ctl[0].Metrics.cSteps == 192 && !wcscmp(ctl[0].szName, L"Volume"));
    CHECK(ctl[1].dwControlID == 1 && ctl[1].dwControlType == MIXERCONTROL_CONTROLTYPE_MUTE && ctl[1].Bounds.dwMaximum == 1 && !wcscmp(ctl[1].szName, L"Mute"));
    lc.dwLineID = 0;
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_NOERROR && ctl[0].dwControlID == 2 && ctl[1].dwControlID == 3);
    lc.cControls = 3;
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_INVALPARAM);
    lc.cControls = 2; lc.dwLineID = 7;
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ALL) == MIXERR_INVALLINE);
    lc.dwLineID = 0; lc.cbmxctrl = sizeof(MIXERCONTROLW) - 4;
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_INVALPARAM);
    lc.cbmxctrl = sizeof(MIXERCONTROLW); lc.pamxctrl = NULL;
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_INVALPARAM);
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, NULL, MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_INVALPARAM);
    lc.pamxctrl = ctl;
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, 3) == MMSYSERR_INVALFLAG);
    lc.dwLineID = 0xdead; lc.dwControlID = 3; lc.cControls = 1;   /* by ID: the line comes back */
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ONEBYID) == MMSYSERR_NOERROR && lc.dwLineID == 0
          && ctl[0].dwControlID == 3 && ctl[0].dwControlType == MIXERCONTROL_CONTROLTYPE_MUTE);
    lc.dwControlID = 4;
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ONEBYID) == MIXERR_INVALCONTROL);
    lc.dwLineID = 0xFFFF0000; lc.dwControlType = MIXERCONTROL_CONTROLTYPE_MUTE;
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ONEBYTYPE) == MMSYSERR_NOERROR && ctl[0].dwControlID == 1);
    lc.dwControlType = MIXERCONTROL_CONTROLTYPE_BASS;
    CHECK(mixerGetLineControlsW((HMIXEROBJ)mix, &lc, MIXER_GETLINECONTROLSF_ONEBYTYPE) == MIXERR_INVALCONTROL);
    {   /* A: one control by type whatever cControls says (a game passes 0, Wine's notes) */
        MIXERLINECONTROLSA lca = { sizeof lca, 0, { MIXERCONTROL_CONTROLTYPE_VOLUME }, 0, sizeof(MIXERCONTROLA), ctla };
        CHECK(mixerGetLineControlsA((HMIXEROBJ)mix, &lca, MIXER_GETLINECONTROLSF_ONEBYTYPE) == MMSYSERR_NOERROR && ctla[0].dwControlID == 2 && !strcmp(ctla[0].szName, "Volume"));
        lca.cControls = 2; lca.dwLineID = 0xFFFF0000;
        CHECK(mixerGetLineControlsA((HMIXEROBJ)mix, &lca, MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_NOERROR && ctla[1].dwControlID == 1 && ctla[1].cbStruct == sizeof(MIXERCONTROLA));
        lca.cbmxctrl = sizeof(MIXERCONTROLW);
        CHECK(mixerGetLineControlsA((HMIXEROBJ)mix, &lca, MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_INVALPARAM);
    }

    /* ---- mixerGet/SetControlDetails */
    DWORD v = 0, two[2] = { 0, 0 };
    CHECK(set_value((HMIXEROBJ)mix, 0, 0x8000, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR);
    CHECK(get_value((HMIXEROBJ)mix, 0, &v, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && v == 0x8000);
    CHECK(get_value((HMIXEROBJ)mix, 2, &v, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && v == 0x8000);   /* both lines: the session volume */
    CHECK(get_value((HMIXEROBJ)0, 0, &v, MIXER_OBJECTF_MIXER) == MMSYSERR_NOERROR && v == 0x8000);       /* by device ID */
    CHECK(set_value((HMIXEROBJ)mix, 3, 1, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR);
    CHECK(get_value((HMIXEROBJ)mix, 1, &v, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && v == 1);
    CHECK(set_value((HMIXEROBJ)mix, 1, 0, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR);
    CHECK(get_value((HMIXEROBJ)mix, 3, &v, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && v == 0);
    CHECK(set_value((HMIXEROBJ)mix, 0, 0x10000, MIXER_OBJECTF_HMIXER) == MMSYSERR_INVALPARAM);
    CHECK(get_value((HMIXEROBJ)mix, 0, &v, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && v == 0x8000);   /* unchanged */
    CHECK(set_value((HMIXEROBJ)mix, 4, 0, MIXER_OBJECTF_HMIXER) == MIXERR_INVALCONTROL);
    CHECK(get_value((HMIXEROBJ)mix, 4, &v, MIXER_OBJECTF_HMIXER) == MIXERR_INVALCONTROL);
    CHECK(set_value((HMIXEROBJ)mix, 0, 0, MIXER_SETCONTROLDETAILSF_CUSTOM) == MMSYSERR_NOTSUPPORTED);
    CHECK(set_value((HMIXEROBJ)mix, 0, 0, 5) == MMSYSERR_INVALFLAG);
    CHECK(get_value((HMIXEROBJ)mix, 0, &v, MIXER_GETCONTROLDETAILSF_LISTTEXT) == MMSYSERR_INVALPARAM);   /* not a list control */
    CHECK(get_value((HMIXEROBJ)0x1234, 0, &v, MIXER_OBJECTF_HMIXER) == MMSYSERR_INVALHANDLE);
    {
        MIXERCONTROLDETAILS d = { sizeof d, 0, 1, { 0 }, sizeof(DWORD), NULL };
        CHECK(mixerGetControlDetailsW((HMIXEROBJ)mix, &d, 0) == MMSYSERR_INVALPARAM);
        CHECK(mixerSetControlDetails((HMIXEROBJ)mix, &d, 0) == MMSYSERR_INVALPARAM);
        CHECK(mixerGetControlDetailsW((HMIXEROBJ)mix, NULL, 0) == MMSYSERR_INVALPARAM);
        CHECK(mixerSetControlDetails((HMIXEROBJ)mix, NULL, 0) == MMSYSERR_INVALPARAM);
        d.paDetails = &v; d.cbDetails = 2;
        CHECK(mixerGetControlDetailsW((HMIXEROBJ)mix, &d, 0) == MMSYSERR_INVALPARAM);
        d.cbDetails = sizeof(DWORD); d.cbStruct = sizeof d - 4;
        CHECK(mixerGetControlDetailsW((HMIXEROBJ)mix, &d, 0) == MMSYSERR_INVALPARAM);
        CHECK(mixerGetControlDetailsA((HMIXEROBJ)mix, &d, 0) == MMSYSERR_INVALPARAM);
        d.cbStruct = sizeof d;
        CHECK(mixerGetControlDetailsA((HMIXEROBJ)mix, &d, 0) == MMSYSERR_NOERROR && v == 0x8000);
        /* a uniform control read per channel of its line: the same value in each */
        d.cChannels = dest_channels >= 2 ? 2 : 1; d.paDetails = two;
        CHECK(mixerGetControlDetailsW((HMIXEROBJ)mix, &d, 0) == MMSYSERR_NOERROR && two[0] == 0x8000 && (d.cChannels < 2 || two[1] == 0x8000));
        d.cChannels = dest_channels + 1;
        CHECK(mixerGetControlDetailsW((HMIXEROBJ)mix, &d, 0) == MMSYSERR_INVALPARAM);
        d.dwControlID = 2; d.cChannels = 2;   /* the source line has one channel */
        CHECK(mixerGetControlDetailsW((HMIXEROBJ)mix, &d, 0) == MMSYSERR_INVALPARAM);
    }

    /* ---- notifications: every handle with a window hears every change of the session volume */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = mix_wndproc; wc.lpszClassName = L"TitaniaMixerTest"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"TitaniaMixerTest", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    HMIXER mw;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HMIXER me;
    CHECK(mixerOpen(&mw, 0, (DWORD_PTR)w, 0, CALLBACK_WINDOW) == MMSYSERR_NOERROR);
    CHECK(mixerOpen(&me, 0, (DWORD_PTR)ev, 0, CALLBACK_EVENT) == MMSYSERR_NOERROR);
    CHECK(set_value((HMIXEROBJ)mix, 0, 0x6000, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR);   /* through another handle */
    CHECK(mix_changes(w, mw, 0x5) == 0x5);   /* Volume on both lines, nothing about Mute */
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    CHECK(set_value((HMIXEROBJ)mw, 1, 1, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR);
    CHECK(mix_changes(w, mw, 0xA) == 0xA);
    CHECK(set_value((HMIXEROBJ)mw, 1, 1, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR);   /* no change, no message */
    CHECK(mix_changes(w, mw, 0) == 0);
    CHECK(mixerClose(mw) == MMSYSERR_NOERROR);
    CHECK(set_value((HMIXEROBJ)mix, 1, 0, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR);   /* closed: no messages */
    CHECK(mix_changes(w, mw, 0) == 0);
    CHECK(mixerClose(me) == MMSYSERR_NOERROR);
    CloseHandle(ev);
    DestroyWindow(w);

    /* ---- mixerMessage */
    CHECK(mixerMessage(mix, 0x900, 0, 0) == MMSYSERR_NOTSUPPORTED);
    CHECK(mixerMessage((HMIXER)0x1234, 0x900, 0, 0) == MMSYSERR_INVALHANDLE);

    /* many threads opening, reading and closing at once */
    HANDLE t[6];
    for (int i = 0; i < 6; i++) t[i] = CreateThread(NULL, 0, mix_thread, NULL, 0, NULL);
    WaitForMultipleObjects(6, t, TRUE, 30000);
    for (int i = 0; i < 6; i++) CloseHandle(t[i]);
    CHECK(mix_thread_fail == 0);

    CHECK(set_value((HMIXEROBJ)mix, 0, 0xFFFF, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR);
    CHECK(set_value((HMIXEROBJ)mix, 1, 0, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR);
    CHECK(mixerClose(mix) == MMSYSERR_NOERROR);
}

/* ---- compressed formats through the mapper: A-law/u-law, IMA ADPCM, Microsoft ADPCM ---- */
static volatile LONG codec_done;
static void CALLBACK codec_cb(HWAVEOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == WOM_DONE) InterlockedIncrement(&codec_done);
}
/* plays one header through a fresh device; returns the milliseconds until WOM_DONE (or -1) and the samples played */
static int play_codec(const WAVEFORMATEX *f, BYTE *data, DWORD len, DWORD hdr_flags, DWORD loops, DWORD *samples)
{
    HWAVEOUT h;
    codec_done = 0;
    if (waveOutOpen(&h, WAVE_MAPPER, f, (DWORD_PTR)codec_cb, 0, CALLBACK_FUNCTION)) return -2;
    WAVEHDR hd;
    memset(&hd, 0, sizeof hd);
    hd.lpData = (LPSTR)data; hd.dwBufferLength = len; hd.dwFlags = hdr_flags; hd.dwLoops = loops;
    waveOutPrepareHeader(h, &hd, sizeof hd);
    DWORD t0 = GetTickCount();
    waveOutWrite(h, &hd, sizeof hd);
    while (!codec_done && GetTickCount() - t0 < 5000) Sleep(5);
    int ms = codec_done ? (int)(GetTickCount() - t0) : -1;
    MMTIME t = { TIME_SAMPLES };
    waveOutGetPosition(h, &t, sizeof t);
    *samples = t.u.sample;
    waveOutUnprepareHeader(h, &hd, sizeof hd);
    waveOutClose(h);
    return ms;
}
static void test_codecs(void)
{
    WAVEFORMATEX mu = { WAVE_FORMAT_MULAW, 1, 8000, 8000, 1, 8, 0 }, al = { WAVE_FORMAT_ALAW, 2, 8000, 16000, 2, 8, 0 };
    IMAADPCMWAVEFORMAT ima;
    memset(&ima, 0, sizeof ima);
    ima.wfx.wFormatTag = WAVE_FORMAT_IMA_ADPCM; ima.wfx.nChannels = 1; ima.wfx.nSamplesPerSec = 8000; ima.wfx.nBlockAlign = 256;
    ima.wfx.wBitsPerSample = 4; ima.wfx.cbSize = 2; ima.wSamplesPerBlock = 505; ima.wfx.nAvgBytesPerSec = 8000 * 256 / 505;
    struct { union { ADPCMWAVEFORMAT f; BYTE raw[64]; }; } msa;
    static const short coef[14] = { 256, 0, 512, -256, 0, 0, 192, 64, 240, 0, 460, -208, 392, -232 };
    memset(&msa, 0, sizeof msa);
    msa.f.wfx.wFormatTag = WAVE_FORMAT_ADPCM; msa.f.wfx.nChannels = 1; msa.f.wfx.nSamplesPerSec = 8000; msa.f.wfx.nBlockAlign = 256;
    msa.f.wfx.wBitsPerSample = 4; msa.f.wfx.cbSize = 32; msa.f.wSamplesPerBlock = 500; msa.f.wNumCoef = 7; msa.f.wfx.nAvgBytesPerSec = 8000 * 256 / 500;
    memcpy(msa.raw + 22, coef, sizeof coef);   /* aCoef[] (declared with one element) at offset 22 */
    HWAVEOUT h;
    /* the mapper takes them; a direct open does not */
    CHECK(waveOutOpen(NULL, WAVE_MAPPER, &mu, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_NOERROR);
    CHECK(waveOutOpen(NULL, 0, &mu, 0, 0, WAVE_FORMAT_QUERY | WAVE_MAPPED) == MMSYSERR_NOERROR);
    CHECK(waveOutOpen(&h, 0, &mu, 0, 0, WAVE_FORMAT_DIRECT) == WAVERR_BADFORMAT);
    CHECK(waveOutOpen(NULL, WAVE_MAPPER, &ima.wfx, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_NOERROR);
    CHECK(waveOutOpen(NULL, WAVE_MAPPER, &msa.f.wfx, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_NOERROR);
    {   /* inconsistent compressed formats */
        IMAADPCMWAVEFORMAT bad = ima;
        bad.wSamplesPerBlock = 504;
        CHECK(waveOutOpen(NULL, WAVE_MAPPER, &bad.wfx, 0, 0, WAVE_FORMAT_QUERY) == WAVERR_BADFORMAT);
        WAVEFORMATEX m2 = mu;
        m2.nBlockAlign = 2;
        CHECK(waveOutOpen(NULL, WAVE_MAPPER, &m2, 0, 0, WAVE_FORMAT_QUERY) == WAVERR_BADFORMAT);
        m2 = mu; m2.wBitsPerSample = 16;
        CHECK(waveOutOpen(NULL, WAVE_MAPPER, &m2, 0, 0, WAVE_FORMAT_QUERY) == WAVERR_BADFORMAT);
    }
    /* playback takes real time and positions count the format's own frames */
    static BYTE ulaw[3200], alaw[3200 * 2], adpcm[256 * 4 + 100];
    for (int i = 0; i < 3200; i++) ulaw[i] = (BYTE)(i * 7);
    memset(alaw, 0xD5, sizeof alaw);
    for (int b = 0; b < 4; b++) { memset(adpcm + 256 * b, 0x17, 256); adpcm[256 * b + 2] = 0; adpcm[256 * b + 3] = 0; }
    memset(adpcm + 1024, 0x17, 100); adpcm[1026] = 0; adpcm[1027] = 0;
    DWORD samples = 0;
    int ms = play_codec(&mu, ulaw, sizeof ulaw, 0, 0, &samples);            /* 400 ms */
    CHECK(ms >= 300 && ms < 2000 && samples == 3200);
    ms = play_codec(&al, alaw, sizeof alaw, 0, 0, &samples);                /* stereo, 400 ms */
    CHECK(ms >= 300 && ms < 2000 && samples == 3200);
    ms = play_codec(&ima.wfx, adpcm, 1024, 0, 0, &samples);                 /* 4 blocks: 2020 frames, 252 ms */
    CHECK(ms >= 180 && ms < 2000 && samples == 2020);
    ms = play_codec(&ima.wfx, adpcm, 1024 + 100, 0, 0, &samples);           /* and a partial block: 1 + 96 / 4 * 8 frames more */
    CHECK(ms >= 180 && ms < 2000 && samples == 2020 + 193);
    ms = play_codec(&msa.f.wfx, adpcm, 512, 0, 0, &samples);                /* 2 blocks: 1000 frames */
    CHECK(ms >= 80 && ms < 2000 && samples == 1000);
    ms = play_codec(&mu, ulaw, 1600, WHDR_BEGINLOOP | WHDR_ENDLOOP, 3, &samples);   /* 3 x 200 ms */
    CHECK(ms >= 450 && ms < 2500 && samples == 4800);
    {   /* reset in the middle of a block, then play again from the start */
        HWAVEOUT hw;
        codec_done = 0;
        CHECK(waveOutOpen(&hw, WAVE_MAPPER, &ima.wfx, (DWORD_PTR)codec_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR);
        WAVEHDR hd;
        memset(&hd, 0, sizeof hd);
        hd.lpData = (LPSTR)adpcm; hd.dwBufferLength = 1024;
        waveOutPrepareHeader(hw, &hd, sizeof hd);
        waveOutWrite(hw, &hd, sizeof hd);
        Sleep(60);
        CHECK(waveOutReset(hw) == MMSYSERR_NOERROR && codec_done == 1);
        MMTIME t = { TIME_SAMPLES };
        CHECK(waveOutGetPosition(hw, &t, sizeof t) == MMSYSERR_NOERROR && t.u.sample == 0);
        codec_done = 0;
        waveOutWrite(hw, &hd, sizeof hd);
        DWORD t0 = GetTickCount();
        while (!codec_done && GetTickCount() - t0 < 5000) Sleep(5);
        t.wType = TIME_SAMPLES;
        CHECK(codec_done == 1 && waveOutGetPosition(hw, &t, sizeof t) == MMSYSERR_NOERROR && t.u.sample == 2020);
        t.wType = TIME_BYTES;   /* the format's bytes: frames at its average byte rate */
        CHECK(waveOutGetPosition(hw, &t, sizeof t) == MMSYSERR_NOERROR && t.u.cb == 2020 * ima.wfx.nAvgBytesPerSec / 8000);
        waveOutUnprepareHeader(hw, &hd, sizeof hd);
        waveOutClose(hw);
    }
    /* recording: A-law/u-law through the mapper, ADPCM not */
    if (waveInGetNumDevs()) {
        CHECK(waveInOpen(NULL, WAVE_MAPPER, &mu, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_NOERROR);
        CHECK(waveInOpen(NULL, WAVE_MAPPER, &mu, 0, 0, WAVE_FORMAT_QUERY | WAVE_FORMAT_DIRECT) == WAVERR_BADFORMAT);
        CHECK(waveInOpen(NULL, WAVE_MAPPER, &ima.wfx, 0, 0, WAVE_FORMAT_QUERY) == WAVERR_BADFORMAT);
    }
}

/* waveIn into A-law: the runner's 1 kHz tone comes through the encoder */
static void test_wavein_alaw(void)
{
    UINT n = waveInGetNumDevs(), dev = (UINT)-1;
    WAVEINCAPSW ic;
    for (UINT i = 0; i < n; i++)
        if (waveInGetDevCapsW(i, &ic, sizeof ic) == MMSYSERR_NOERROR && !wcsncmp(ic.szPname, L"TitaniaTestMic", 14)) dev = i;
    if (dev == (UINT)-1) return;
    WAVEFORMATEX al = { WAVE_FORMAT_ALAW, 1, 16000, 16000, 1, 8, 0 };
    HWAVEIN h;
    CHECK(waveInOpen(&h, dev, &al, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR);
    static BYTE rec[2][1600];
    WAVEHDR hd[2];
    memset(hd, 0, sizeof hd);
    for (int i = 0; i < 2; i++) { hd[i].lpData = (LPSTR)rec[i]; hd[i].dwBufferLength = sizeof rec[i]; waveInPrepareHeader(h, &hd[i], sizeof hd[i]); waveInAddBuffer(h, &hd[i], sizeof hd[i]); }
    waveInStart(h);
    DWORD t0 = GetTickCount();
    while (!(hd[1].dwFlags & WHDR_DONE) && GetTickCount() - t0 < 3000) Sleep(10);
    CHECK((hd[1].dwFlags & WHDR_DONE) && hd[1].dwBytesRecorded == sizeof rec[1]);
    static short lin[1600];
    for (int i = 0; i < 1600; i++) {   /* G.711 A-law decoding */
        int a = rec[1][i] ^ 0x55, seg = (a >> 4) & 7, t = ((a & 15) << 4) + (seg ? 0x108 : 8);
        if (seg > 1) t <<= seg - 1;
        lin[i] = (short)(a & 0x80 ? t : -t);
    }
    double r = tone_ratio16(lin, 1600, 1000.0, 16000.0);
    printf("waveIn A-law: 1 kHz energy ratio %.2f\n", r);
    CHECK(r > 0.8);
    waveInReset(h);
    for (int i = 0; i < 2; i++) waveInUnprepareHeader(h, &hd[i], sizeof hd[i]);
    waveInClose(h);
}

/* ---- multimedia timers (bug: timeSetEvent was a stub that returned an ID and never fired) ---- */
static volatile LONG mmt_count, mmt_prio = -100, mmt_inside;
static volatile UINT mmt_id_seen;
static void CALLBACK mmt_tick(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)msg; (void)user; (void)dw1; (void)dw2;
    InterlockedIncrement(&mmt_inside);
    mmt_id_seen = id;
    mmt_prio = GetThreadPriority(GetCurrentThread());
    InterlockedIncrement(&mmt_count);
    Sleep(2);
    InterlockedDecrement(&mmt_inside);
}
static volatile LONG mmt_kill_rc = -1;
static void CALLBACK mmt_kill_self(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)msg; (void)dw1; (void)dw2;
    mmt_kill_rc = timeKillEvent(id);   /* from its own callback, also with TIME_KILL_SYNCHRONOUS */
    SetEvent((HANDLE)user);
}
UINT WINAPI mmsystemGetVersion(void);   /* not in mingw-w64's mmsystem.h */
static void test_mmtimer(void)
{
    /* bad delays, no callback */
    CHECK(timeSetEvent(0, 0, mmt_tick, 0, TIME_PERIODIC) == 0);
    CHECK(timeSetEvent(1000001, 0, mmt_tick, 0, TIME_PERIODIC) == 0);
    CHECK(timeSetEvent(10, 0, NULL, 0, TIME_PERIODIC) == 0);
    CHECK(timeKillEvent(0) == TIMERR_NOCANDO && timeKillEvent(12345) == TIMERR_NOCANDO);

    /* periodic: about 25 ticks in 250 ms, on a time-critical thread, with the ID */
    mmt_count = 0;
    UINT id = timeSetEvent(10, 1, mmt_tick, 0, TIME_PERIODIC);
    CHECK(id != 0);
    Sleep(255);
    LONG n = mmt_count;
    CHECK(timeKillEvent(id) == TIMERR_NOERROR);
    printf("mm timer: %ld ticks of 10 ms in 255 ms\n", n);
    CHECK(n >= 15 && n <= 30);
    CHECK(mmt_id_seen == id && mmt_prio == THREAD_PRIORITY_TIME_CRITICAL);
    CHECK(timeKillEvent(id) == TIMERR_NOCANDO);   /* twice */
    Sleep(30);
    n = mmt_count;
    Sleep(50);
    CHECK(mmt_count == n);   /* no ticks after the kill */

    /* one-shot: fires once, then its ID is gone */
    mmt_count = 0;
    id = timeSetEvent(20, 0, mmt_tick, 0, TIME_ONESHOT);
    CHECK(id != 0);
    Sleep(120);
    CHECK(mmt_count == 1);
    CHECK(timeKillEvent(id) == TIMERR_NOCANDO);

    /* events; at most 16 timers; IDs are not reused right away */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    UINT many[17];
    for (int i = 0; i < 17; i++) many[i] = timeSetEvent(10000, 0, (LPTIMECALLBACK)ev, 0, TIME_CALLBACK_EVENT_SET);
    for (int i = 0; i < 16; i++) CHECK(many[i] != 0);
    CHECK(many[16] == 0);
    for (int i = 0; i < 16; i++) CHECK(timeKillEvent(many[i]) == TIMERR_NOERROR);
    UINT a = timeSetEvent(10, 0, (LPTIMECALLBACK)ev, 0, TIME_CALLBACK_EVENT_SET);
    CHECK(a && WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0);
    UINT b = timeSetEvent(1000, 0, (LPTIMECALLBACK)ev, 0, TIME_CALLBACK_EVENT_SET);
    CHECK(b && b != a);
    CHECK(timeKillEvent(a) == TIMERR_NOCANDO && timeKillEvent(b) == TIMERR_NOERROR);

    /* killed from its own callback, with and without TIME_KILL_SYNCHRONOUS (no deadlock) */
    mmt_kill_rc = -1;
    CHECK(timeSetEvent(10, 0, mmt_kill_self, (DWORD_PTR)ev, TIME_PERIODIC) != 0);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0 && mmt_kill_rc == TIMERR_NOERROR);
    mmt_kill_rc = -1;
    CHECK(timeSetEvent(10, 0, mmt_kill_self, (DWORD_PTR)ev, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS) != 0);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0 && mmt_kill_rc == TIMERR_NOERROR);

    /* a one-shot timer killed from its own callback: its ID is valid until the callback returns
     * (bug: TIMERR_NOCANDO; Wine's timer.c test_timer_lifetime), then gone */
    mmt_kill_rc = -1;
    id = timeSetEvent(10, 0, mmt_kill_self, (DWORD_PTR)ev, TIME_ONESHOT);
    CHECK(id && WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0 && mmt_kill_rc == TIMERR_NOERROR);
    Sleep(20);
    CHECK(timeKillEvent(id) == TIMERR_NOCANDO);
    mmt_kill_rc = -1;
    id = timeSetEvent(10, 0, mmt_kill_self, (DWORD_PTR)ev, TIME_ONESHOT | TIME_KILL_SYNCHRONOUS);
    CHECK(id && WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0 && mmt_kill_rc == TIMERR_NOERROR);
    /* a one-shot timer that fired is gone: its slot is free again (16 timers can be set) */
    Sleep(20);
    for (int i = 0; i < 16; i++) many[i] = timeSetEvent(10000, 0, (LPTIMECALLBACK)ev, 0, TIME_CALLBACK_EVENT_SET);
    for (int i = 0; i < 16; i++) { CHECK(many[i] != 0); timeKillEvent(many[i]); }

    /* TIME_KILL_SYNCHRONOUS from another thread: no callback runs once timeKillEvent returned */
    mmt_count = 0;
    id = timeSetEvent(1, 0, mmt_tick, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
    CHECK(id != 0);
    DWORD dl = GetTickCount();
    while (!mmt_inside && mmt_count < 50 && GetTickCount() - dl < 2000) Sleep(0);
    CHECK(timeKillEvent(id) == TIMERR_NOERROR);
    CHECK(mmt_inside == 0);

    /* IDs fit a WORD however many timers came before (bug: they outgrew 16 bits after ~4096) */
    int bad = 0;
    for (int i = 0; i < 70000 && bad < 3; i++) {
        UINT t = timeSetEvent(100000, 0, (LPTIMECALLBACK)ev, 0, TIME_CALLBACK_EVENT_SET);
        if (!t || t > 0xFFFF || timeKillEvent((WORD)t) != TIMERR_NOERROR) bad++;
    }
    CHECK(bad == 0);
    CloseHandle(ev);

    /* timeGetSystemTime: milliseconds since start; a short size leaves the MMTIME alone */
    MMTIME mt;
    memset(&mt, 0xcc, sizeof mt);
    CHECK(timeGetSystemTime(&mt, 4) == MMSYSERR_NOERROR && mt.wType == 0xcccccccc);
    DWORD t0 = timeGetTime();
    CHECK(timeGetSystemTime(&mt, sizeof mt) == MMSYSERR_NOERROR && mt.wType == TIME_MS && mt.u.ms - t0 < 100);
    CHECK(mmsystemGetVersion() == 0x030A);
}

/* ExitProcess while a TIME_KILL_SYNCHRONOUS callback runs: DLL_PROCESS_DETACH kills the timer (the
 * child of test_mmtimer_exit) */
static int exit_child(void)
{
    HMODULE dll = LoadLibraryA("winmm_timer_dll.dll");
    BOOL (*start)(HANDLE) = dll ? (BOOL (*)(HANDLE))GetProcAddress(dll, "start_timer") : NULL;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!start || !start(ev)) { printf("no timer\n"); return 1; }
    WaitForSingleObject(ev, 2000);
    ExitProcess(0);
}
/* bug: timeKillEvent in DLL_PROCESS_DETACH waited for the frozen timer thread's callback, and the
 * exit took until the 5 s watchdog */
static void test_mmtimer_exit(void)
{
    char cmd[MAX_PATH + 32], out[512] = "";
    GetModuleFileNameA(NULL, cmd, MAX_PATH);
    strcat(cmd, " exitdetach");
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    CHECK(CreatePipe(&rd, &wr, &sa, 0));
    STARTUPINFOA si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi;
    DWORD t0 = GetTickCount();
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    CloseHandle(wr);
    DWORD n, got = 0;
    while (got < sizeof out - 1 && ReadFile(rd, out + got, sizeof out - 1 - got, &n, NULL) && n) got += n;
    out[got] = 0;
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    DWORD el = GetTickCount() - t0;
    printf("exit with a synchronous timer in its callback: %lu ms; child said: %s", el, out);
    CHECK(strstr(out, "DETACH DONE kill=0") != NULL);   /* detach ran to its end, and the kill worked */
    CHECK(el < 3000);
    CloseHandle(rd); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* the KUSER_SHARED_DATA clocks tick at the timer's resolution while it exists, also with the coarse
 * Windows default (run with TITANIA_TICK_MS=15.625); GetTickCount/timeGetTime advance per tick */
static volatile LONG kt_n;
static DWORD kt_itime[200], kt_tick[200];
static void CALLBACK kt_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    LONG i = kt_n;
    if (i >= 200) return;
    kt_itime[i] = *(volatile DWORD *)0x7FFE0008;   /* InterruptTime.LowPart (100 ns) */
    kt_tick[i] = GetTickCount();
    kt_n = i + 1;
}
static int distinct(const DWORD *v, int n) { int d = 1; for (int i = 1; i < n; i++) d += v[i] != v[i - 1]; return d; }
static int kuser_child(void)
{
    /* 200 ticks of a 1 ms timer see a new InterruptTime value at nearly every tick (bug: the page
     * stepped 15.6 ms, 13 values). A loaded machine runs the timer thread late and in bursts
     * (several callbacks within one millisecond), which GetTickCount (always 1 ms) shows. When the
     * run was not disturbed (callbacks spread over at least 150 GetTickCount values, at most 220 ms)
     * at least 100 InterruptTime values; when it was, still 20 or more page steps of at most 2 ms
     * (a page coarser than that has none) and twice the values a 15.6 ms page can have in the run. */
    kt_n = 0;
    UINT id = timeSetEvent(1, 1, kt_cb, 0, TIME_PERIODIC);
    CHECK(id != 0);
    DWORD t0 = GetTickCount();
    while (kt_n < 200 && GetTickCount() - t0 < 5000) Sleep(10);
    timeKillEvent(id);
    Sleep(20);   /* a callback already running finishes */
    int di = distinct(kt_itime, 200), dt = distinct(kt_tick, 200), fine = 0;
    for (int i = 1; i < 200; i++) if (kt_itime[i] != kt_itime[i - 1] && kt_itime[i] - kt_itime[i - 1] <= 20000) fine++;
    DWORD span = kt_tick[199] - kt_tick[0];   /* ms */
    int calm = dt >= 150 && span <= 220;
    printf("1 ms timer: %d distinct KUSER InterruptTime values (%d steps <= 2 ms), %d GetTickCount values in %ld ticks over %lu ms%s\n",
           di, fine, dt, (long)kt_n, span, calm ? "" : " (disturbed)");
    CHECK(kt_n == 200);
    if (calm) CHECK(di >= 100);
    else CHECK(fine >= 20 && di * 15625 >= 2 * 1000 * span);
    printf(fails ? "WINMM KUSER FAILED\n" : "WINMM KUSER OK\n");
    return fails != 0;
}

/* waveOutMessage/waveInMessage: the driver messages programs send to device IDs, WAVE_MAPPER and
 * handles (bug: MMSYSERR_INVALHANDLE for IDs and WAVE_MAPPER; Wine's wave.c/capture.c), and
 * waveOutGetID on a WAVE_MAPPER handle (bug: the default device's ID instead of WAVE_MAPPER) */
#define DRV_QUERYMAPPABLE_ 0x805
#define DRV_QUERYDEVICEINTERFACE_ 0x80C
#define DRV_QUERYDEVICEINTERFACESIZE_ 0x80D
#define DRV_QUERYFUNCTIONINSTANCEID_ 0x811
#define DRV_QUERYFUNCTIONINSTANCEIDSIZE_ 0x812
#define DRVM_MAPPER_PREFERRED_GET_ 0x2015
#define DRVM_MAPPER_CONSOLEVOICECOM_GET_ 0x2017
static void test_wave_messages(void)
{
    DWORD pref = 0x55, st = 0x55; ULONG size = 0; WCHAR buf[512], *mmid = NULL;
    UINT nout = waveOutGetNumDevs(), nin = waveInGetNumDevs(), id = 77;
    CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRVM_MAPPER_PREFERRED_GET_, (DWORD_PTR)&pref, (DWORD_PTR)&st) ==
          (nout ? MMSYSERR_NOERROR : MMSYSERR_NODRIVER) && (nout ? pref < nout : pref == (DWORD)-1) && st == 0);
    CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRVM_MAPPER_PREFERRED_GET_, 0, (DWORD_PTR)&st) == MMSYSERR_INVALPARAM);
    CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRVM_MAPPER_PREFERRED_GET_, (DWORD_PTR)&pref, 0) == MMSYSERR_INVALPARAM);
    pref = 0x55; st = 0x55;
    CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRVM_MAPPER_CONSOLEVOICECOM_GET_, (DWORD_PTR)&pref, (DWORD_PTR)&st) ==
          (nout ? MMSYSERR_NOERROR : MMSYSERR_NODRIVER) && (nout ? pref < nout : pref == (DWORD)-1) && st == 0);
    pref = 0x55; st = 0x55;
    CHECK(waveInMessage((HWAVEIN)(ULONG_PTR)WAVE_MAPPER, DRVM_MAPPER_PREFERRED_GET_, (DWORD_PTR)&pref, (DWORD_PTR)&st) ==
          (nin ? MMSYSERR_NOERROR : MMSYSERR_NODRIVER) && (nin ? pref < nin : pref == (DWORD)-1));
    pref = 0x55; st = 0x55;
    CHECK(waveInMessage((HWAVEIN)(ULONG_PTR)WAVE_MAPPER, DRVM_MAPPER_CONSOLEVOICECOM_GET_, (DWORD_PTR)&pref, (DWORD_PTR)&st) ==
          (nin ? MMSYSERR_NOERROR : MMSYSERR_NODRIVER) && (nin ? pref < nin : pref == (DWORD)-1));
    CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)0x1234, DRV_QUERYMAPPABLE_, 0, 0) == MMSYSERR_INVALHANDLE);   /* neither a device nor a handle */
    CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, 0x4000, 0, 0) == MMSYSERR_NOTSUPPORTED);
    if (!nout) return;
    CHECK(waveOutMessage((HWAVEOUT)0, DRV_QUERYMAPPABLE_, 0, 0) == MMSYSERR_NOERROR);
    CHECK(waveOutMessage((HWAVEOUT)0, DRVM_MAPPER_PREFERRED_GET_, (DWORD_PTR)&pref, (DWORD_PTR)&st) == MMSYSERR_NOTSUPPORTED);   /* only the mapper */
    /* the function instance ID is the endpoint ID of the MMDevice with the same index */
    IMMDeviceEnumerator *en = NULL; IMMDeviceCollection *col = NULL; IMMDevice *d = NULL;
    CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    if (en && IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, &col) == S_OK && IMMDeviceCollection_Item(col, 0, &d) == S_OK)
        IMMDevice_GetId(d, &mmid);
    CHECK(mmid != NULL);
    CHECK(waveOutMessage((HWAVEOUT)0, DRV_QUERYFUNCTIONINSTANCEIDSIZE_, (DWORD_PTR)&size, 0) == MMSYSERR_NOERROR && mmid && size == (lstrlenW(mmid) + 1) * sizeof(WCHAR));
    CHECK(waveOutMessage((HWAVEOUT)0, DRV_QUERYFUNCTIONINSTANCEIDSIZE_, 0, 0) == MMSYSERR_INVALPARAM);
    CHECK(waveOutMessage((HWAVEOUT)0, DRV_QUERYFUNCTIONINSTANCEID_, (DWORD_PTR)buf, size - 1) == MMSYSERR_INVALPARAM);   /* too small */
    CHECK(waveOutMessage((HWAVEOUT)0, DRV_QUERYFUNCTIONINSTANCEID_, (DWORD_PTR)buf, sizeof buf) == MMSYSERR_NOERROR && mmid && !lstrcmpW(buf, mmid));
    CHECK(waveOutMessage((HWAVEOUT)0, DRV_QUERYDEVICEINTERFACESIZE_, (DWORD_PTR)&size, 0) == MMSYSERR_NOERROR && size > 8 && size <= sizeof buf);
    CHECK(waveOutMessage((HWAVEOUT)0, DRV_QUERYDEVICEINTERFACE_, (DWORD_PTR)buf, sizeof buf) == MMSYSERR_NOERROR && !wcsncmp(buf, L"\\\\?\\", 4) && mmid && wcsstr(buf, mmid));
    /* on a handle; a handle opened on WAVE_MAPPER answers for the mapper and its ID is WAVE_MAPPER */
    WAVEFORMATEX f = { WAVE_FORMAT_PCM, 1, 11025, 22050, 2, 16, 0 };
    HWAVEOUT h;
    if (waveOutOpen(&h, WAVE_MAPPER, &f, 0, 0, 0) == MMSYSERR_NOERROR) {
        CHECK(waveOutGetID(h, &id) == MMSYSERR_NOERROR && id == WAVE_MAPPER);
        CHECK(waveOutMessage(h, DRVM_MAPPER_PREFERRED_GET_, (DWORD_PTR)&pref, (DWORD_PTR)&st) == MMSYSERR_NOERROR && pref < nout);
        waveOutClose(h);
    } else CHECK(0);
    if (waveOutOpen(&h, 0, &f, 0, 0, 0) == MMSYSERR_NOERROR) {
        CHECK(waveOutGetID(h, &id) == MMSYSERR_NOERROR && id == 0);
        CHECK(waveOutMessage(h, DRV_QUERYFUNCTIONINSTANCEID_, (DWORD_PTR)buf, sizeof buf) == MMSYSERR_NOERROR && mmid && !lstrcmpW(buf, mmid));
        waveOutClose(h);
    } else CHECK(0);
    CoTaskMemFree(mmid);
    if (d) IMMDevice_Release(d);
    if (col) IMMDeviceCollection_Release(col);
    if (en) IMMDeviceEnumerator_Release(en);
}

/* installable drivers (bug: OpenDriver and friends were missing imports): tests/drvtest_dll.c logs its messages */
#define DRV_SLOW (DRV_USER + 1)
#define DRV_SELFCLOSE (DRV_USER + 2)
static HDRVR slow_h; static HANDLE slow_inside; static volatile LRESULT slow_ret;
static DWORD WINAPI slow_sender(void *p) { slow_ret = SendDriverMessage(slow_h, DRV_SLOW, (LPARAM)slow_inside, 300); return 0; }
static DWORD WINAPI failing_opener(void *p) { return OpenDriver(L"drvtest.dll", NULL, 0) != NULL; }
static void test_drivers(void)
{
    UINT *msgs; LPARAM *p1;
    CHECK(OpenDriver(NULL, NULL, 0) == NULL && OpenDriver(L"", NULL, 0) == NULL);
    CHECK(OpenDriver(L"tt_no_such_driver.dll", NULL, 0) == NULL);
    CHECK(OpenDriver(L"kernel32.dll", NULL, 0) == NULL);   /* no DriverProc */
    HMODULE keep = LoadLibraryA("drvtest.dll");             /* keeps the log readable after the last close */
    CHECK(keep != NULL);
    if (!keep) return;
    volatile LONG *(*drvlog)(UINT **, LPARAM **) = (void *)GetProcAddress(keep, "DrvTestLog");
    void (*fail_load)(LONG, HANDLE) = (void *)GetProcAddress(keep, "DrvTestFailLoad");
    volatile LONG *n = drvlog(&msgs, &p1);
    HDRVR h1 = OpenDriver(L"drvtest.dll", NULL, 0x77);
    CHECK(h1 != NULL && *n == 3 && msgs[0] == DRV_LOAD && msgs[1] == DRV_ENABLE && msgs[2] == DRV_OPEN && p1[2] == 0);
    CHECK(GetDriverModuleHandle(h1) == keep);
    LRESULT id1 = SendDriverMessage(h1, DRV_USER, 0, 0);
    CHECK(id1 == 0x5003);   /* the ID DRV_OPEN returned comes back with every message */
    HDRVR (WINAPI *open_a)(const char *, const char *, LPARAM) = (void *)GetProcAddress(GetModuleHandleA("winmm.dll"), "OpenDriverA");
    HDRVR h2 = open_a ? open_a("drvtest.dll", NULL, 1) : NULL;   /* second instance: DRV_OPEN only */
    CHECK(h2 != NULL && h2 != h1 && *n == 5 && msgs[4] == DRV_OPEN && SendDriverMessage(h2, DRV_USER, 0, 0) == 0x5005);
    CHECK(OpenDriver(L"drvtest.dll", NULL, 0xBAD) == NULL && msgs[*n - 1] == DRV_OPEN);   /* DRV_OPEN returned 0 */
    /* a name in the Drivers32 section, with arguments for DRV_OPEN (the blanks before them skipped) */
    static const WCHAR key[] = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Drivers32";
    CHECK(RegSetKeyValueW(HKEY_LOCAL_MACHINE, key, L"msacm.ttdrv", REG_SZ, L"drvtest.dll  myargs", sizeof L"drvtest.dll  myargs") == 0);
    HDRVR h3 = OpenDriver(L"msacm.ttdrv", NULL, 2);
    CHECK(h3 != NULL && msgs[*n - 1] == DRV_OPEN && p1[*n - 1] && !lstrcmpW((const WCHAR *)p1[*n - 1], L"myargs"));
    CHECK(OpenDriver(L"msacm.ttdrv", L"TtNoSuchSection", 0) == NULL);
    CHECK(h3 && CloseDriver(h3, 0, 0));
    RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key, L"msacm.ttdrv");
    CHECK(OpenDriver(L"msacm.ttdrv", NULL, 0) == NULL);
#ifndef _WIN64
    /* a 32-bit process reads the WOW64 view: a value only in the 64-bit view is not its driver */
    HKEY k64;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k64, NULL) == 0) {
        CHECK(RegSetValueExW(k64, L"msacm.tt64", 0, REG_SZ, (const BYTE *)L"drvtest.dll", sizeof L"drvtest.dll") == 0);
        CHECK(OpenDriver(L"msacm.tt64", NULL, 0) == NULL);
        RegDeleteValueW(k64, L"msacm.tt64");
        RegCloseKey(k64);
    } else CHECK(!"64-bit view of Drivers32");
#endif
    LONG before = *n;
    CHECK(CloseDriver(h2, 0, 0) && *n == before + 1 && msgs[before] == DRV_CLOSE);
    CHECK(CloseDriver(h1, 0, 0) && *n == before + 4 && msgs[before + 1] == DRV_CLOSE && msgs[before + 2] == DRV_DISABLE && msgs[before + 3] == DRV_FREE);
    CHECK(p1[before + 1] == 0x5003);   /* DRV_CLOSE gets the instance's ID */
    CHECK(!CloseDriver(h1, 0, 0) && SendDriverMessage(h1, DRV_USER, 0, 0) == 0 && GetDriverModuleHandle(h1) == NULL);
    CHECK(!CloseDriver((HDRVR)(ULONG_PTR)0xdead0, 0, 0) && SendDriverMessage(NULL, DRV_USER, 0, 0) == 0);
    DWORD (WINAPI *flags)(HDRVR) = (void *)GetProcAddress(GetModuleHandleA("winmm.dll"), "GetDriverFlags");
    CHECK(flags && flags(h1) == 0);
    /* a closed handle never names a later driver (bug class: the handle was the heap address) */
    HDRVR h4 = OpenDriver(L"drvtest.dll", NULL, 3);
    CHECK(h4 && h4 != h1 && h4 != h2 && h4 != h3 && SendDriverMessage(h1, DRV_USER, 0, 0) == 0);
    CHECK(flags && flags(h4) == 0x80000000);
    /* CloseDriver while another thread is inside a message: the close finishes when that message returns
     * (bug: DRV_FREE and FreeLibrary ran under the running message) */
    slow_h = h4; slow_inside = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, slow_sender, NULL, 0, NULL);
    CHECK(WaitForSingleObject(slow_inside, 5000) == WAIT_OBJECT_0);
    before = *n;
    CHECK(CloseDriver(h4, 0, 0));
    CHECK(*n == before && SendDriverMessage(h4, DRV_USER, 0, 0) == 0);   /* not torn down yet, but closed */
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && slow_ret == 7);
    CHECK(*n == before + 3 && msgs[before] == DRV_CLOSE && msgs[before + 1] == DRV_DISABLE && msgs[before + 2] == DRV_FREE);
    CloseHandle(t); CloseHandle(slow_inside);
    /* a driver closing itself inside a message */
    HDRVR h5 = OpenDriver(L"drvtest.dll", NULL, 4);
    before = *n;
    CHECK(h5 && SendDriverMessage(h5, DRV_SELFCLOSE, 0, 0) == 42);
    CHECK(*n == before + 4 && msgs[before] == DRV_SELFCLOSE && msgs[before + 1] == DRV_CLOSE && msgs[before + 3] == DRV_FREE);
    CHECK(GetDriverModuleHandle(h5) == NULL);
    /* a failing DRV_LOAD fails an opener that came in meanwhile (bug: it opened on a module never loaded) */
    HANDLE in_load = CreateEventA(NULL, TRUE, FALSE, NULL);
    fail_load(1, in_load);
    t = CreateThread(NULL, 0, failing_opener, NULL, 0, NULL);
    CHECK(WaitForSingleObject(in_load, 5000) == WAIT_OBJECT_0);
    HDRVR h6 = OpenDriver(L"drvtest.dll", NULL, 5);
    DWORD other = 1;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &other) && other == 0);
    CHECK(h6 == NULL);
    if (h6) CloseDriver(h6, 0, 0);
    fail_load(0, NULL);
    CloseHandle(t); CloseHandle(in_load);
    FreeLibrary(keep);
    /* DefDriverProc */
    CHECK(DefDriverProc(0, NULL, DRV_LOAD, 0, 0) == 1 && DefDriverProc(0, NULL, DRV_FREE, 0, 0) == 1);
    CHECK(DefDriverProc(0, NULL, DRV_INSTALL, 0, 0) == DRV_OK && DefDriverProc(0, NULL, DRV_QUERYCONFIGURE, 0, 0) == 0);
    CHECK(DefDriverProc(0, NULL, DRV_OPEN, 0, 0) == 0 && DefDriverProc(0, NULL, DRV_USER, 0, 0) == 0);
    /* the Drv* names are the same functions */
    HMODULE w = GetModuleHandleA("winmm.dll");
    CHECK(GetProcAddress(w, "DrvOpen") && GetProcAddress(w, "DrvClose") && GetProcAddress(w, "DrvSendMessage") && GetProcAddress(w, "DrvDefDriverProc"));
    CHECK(GetProcAddress(w, "PlaySound") == GetProcAddress(w, "PlaySoundA"));
}

static volatile LONG cb_hits; static DWORD_PTR cb_user, cb_p2;
static void CALLBACK dcb_fn(HDRVR h, UINT msg, DWORD_PTR user, DWORD_PTR p1, DWORD_PTR p2)
{
    if (h == (HDRVR)0x10 && msg == 0x3C1 && p1 == 3) { cb_user = user; cb_p2 = p2; InterlockedIncrement(&cb_hits); }
}
static volatile LONG task_woke;
static void task_fn(DWORD_PTR inst)
{
    if (inst == 0x56) Sleep(50);   /* signalled before it blocks */
    mmTaskBlock(mmGetCurrentTask());
    InterlockedIncrement(&task_woke);
}
static void test_driver_callback_and_tasks(void)
{
    CHECK(DriverCallback((DWORD_PTR)dcb_fn, DCB_FUNCTION, (HDRVR)0x10, 0x3C1, 0x77, 3, 4) && cb_hits == 1 && cb_user == 0x77 && cb_p2 == 4);
    CHECK(DriverCallback(0, DCB_FUNCTION, NULL, 0, 0, 0, 0));   /* nothing to call */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(DriverCallback((DWORD_PTR)ev, DCB_EVENT, NULL, 0, 0, 0, 0) && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    CloseHandle(ev);
    MSG m; PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);
    CHECK(DriverCallback(GetCurrentThreadId(), DCB_TASK, (HDRVR)0x20, WM_USER + 9, 0, 5, 0));
    CHECK(PeekMessageA(&m, NULL, WM_USER + 9, WM_USER + 9, PM_REMOVE) && m.wParam == 0x20 && m.lParam == 5);
    CHECK(DriverCallback(0, DCB_NULL, NULL, 0, 0, 0, 0) && !DriverCallback(0, 4, NULL, 0, 0, 0, 0));
    /* mmTask: the task blocks until mmTaskSignal's WM_USER; other messages (WM_USER + 1 too) do not end it */
    CHECK(mmGetCurrentTask() == GetCurrentThreadId());
    CHECK(mmTaskCreate(NULL, NULL, 0) != 0);
    HANDLE t = NULL;
    CHECK(mmTaskCreate(task_fn, &t, 0x55) == 0 && t);
    if (t) {
        DWORD tid = GetThreadId(t);
        CHECK(PostThreadMessageA(tid, WM_USER + 1, 0, 0) && PostThreadMessageA(tid, WM_TIMER, 0, 0));
        CHECK(WaitForSingleObject(t, 150) == WAIT_TIMEOUT && !task_woke);   /* blocked */
        CHECK(mmTaskSignal(tid));
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && task_woke == 1);
        CloseHandle(t);
    }
    /* a signal right after mmTaskCreate, before the task blocks, is not lost (its queue exists) */
    t = NULL;
    CHECK(mmTaskCreate(task_fn, &t, 0x56) == 0 && t);
    if (t) {
        CHECK(mmTaskSignal(GetThreadId(t)));
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && task_woke == 2);
        CloseHandle(t);
    }
    mmTaskYield();
}

/* ---- concurrent waveOutClose & self-thread close inside WOM_DONE ---- */
typedef struct { HWAVEOUT h; volatile LONG go, ok, inv, other; } WoRaceCtx;
static DWORD WINAPI wo_race_close(void *arg)
{
    WoRaceCtx *c = (WoRaceCtx *)arg;
    while (!c->go) SwitchToThread();
    MMRESULT r = waveOutClose(c->h);
    if (r == MMSYSERR_NOERROR) InterlockedIncrement(&c->ok);
    else if (r == MMSYSERR_INVALHANDLE) InterlockedIncrement(&c->inv);
    else InterlockedIncrement(&c->other);
    return 0;
}
static DWORD WINAPI wo_race_pos(void *arg)
{
    WoRaceCtx *c = (WoRaceCtx *)arg;
    while (!c->go) SwitchToThread();
    for (int i = 0; i < 100; i++) {
        MMTIME mt = { TIME_BYTES };
        MMRESULT r = waveOutGetPosition(c->h, &mt, sizeof mt);
        if (r != MMSYSERR_NOERROR && r != MMSYSERR_INVALHANDLE) InterlockedIncrement(&c->other);
    }
    return 0;
}
static HANDLE self_close_ev;
static volatile LONG self_close_res, self_closed_msg, self_close_com_ok;
static void CALLBACK self_close_cb(HWAVEOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)inst; (void)p1; (void)p2;
    if (msg == WOM_DONE) {
        self_close_res = (LONG)waveOutClose(h);
    } else if (msg == WOM_CLOSE) {
        /* COM must remain initialized during WOM_CLOSE on self_close (same as WOM_DONE) */
        HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (hr == S_FALSE) { self_close_com_ok = 1; CoUninitialize(); }
        else if (hr == S_OK) { CoUninitialize(); }
        InterlockedIncrement(&self_closed_msg);
        SetEvent(self_close_ev);
    }
}
typedef struct { HWAVEOUT h; volatile LONG stop, bad_pos, bad_close; } WoBusyCloseCtx;
static DWORD WINAPI wo_busy_close_thr(void *arg)
{
    WoBusyCloseCtx *c = (WoBusyCloseCtx *)arg;
    for (int i = 0; i < 200; i++) {
        MMRESULT r = waveOutClose(c->h);
        if (r != WAVERR_STILLPLAYING) InterlockedIncrement(&c->bad_close);
    }
    InterlockedExchange(&c->stop, 1);
    return 0;
}
static DWORD WINAPI wo_busy_pos_thr(void *arg)
{
    WoBusyCloseCtx *c = (WoBusyCloseCtx *)arg;
    while (!c->stop) {
        MMTIME mt = { TIME_BYTES };
        MMRESULT r = waveOutGetPosition(c->h, &mt, sizeof mt);
        if (r != MMSYSERR_NOERROR) InterlockedIncrement(&c->bad_pos);
    }
    return 0;
}
static void test_waveout_concurrent_close(void)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 };
    for (int i = 0; i < 15; i++) {
        HWAVEOUT h = NULL;
        CHECK(waveOutOpen(&h, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && h);
        if (!h) break;
        WoRaceCtx ctx = { h, 0, 0, 0, 0 };
        HANDLE th[3];
        th[0] = CreateThread(NULL, 0, wo_race_close, &ctx, 0, NULL);
        th[1] = CreateThread(NULL, 0, wo_race_close, &ctx, 0, NULL);
        th[2] = CreateThread(NULL, 0, wo_race_pos, &ctx, 0, NULL);
        ctx.go = 1;
        CHECK(WaitForMultipleObjects(3, th, TRUE, 5000) == WAIT_OBJECT_0);
        for (int k = 0; k < 3; k++) CloseHandle(th[k]);
        CHECK(ctx.ok == 1 && ctx.inv == 1 && ctx.other == 0);
    }
    /* Self-thread waveOutClose from inside WOM_DONE callback (must defer cleanup to worker exit without hanging) */
    self_close_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    self_close_res = -1; self_closed_msg = 0; self_close_com_ok = 0;
    HWAVEOUT sh = NULL;
    CHECK(waveOutOpen(&sh, WAVE_MAPPER, &wf, (DWORD_PTR)self_close_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && sh);
    if (sh) {
        static BYTE sil[160];
        memset(sil, 0x80, sizeof sil);
        WAVEHDR hdr = { (LPSTR)sil, sizeof sil };
        CHECK(waveOutPrepareHeader(sh, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
        CHECK(waveOutWrite(sh, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
        CHECK(WaitForSingleObject(self_close_ev, 5000) == WAIT_OBJECT_0);
        CHECK(self_close_res == MMSYSERR_NOERROR && self_closed_msg == 1 && self_close_com_ok == 1);
        CHECK(waveOutClose(sh) == MMSYSERR_INVALHANDLE);
    }
    CloseHandle(self_close_ev);
    /* Polling waveOutClose while a buffer is queued (WAVERR_STILLPLAYING) must not cause concurrent
     * waveOutGetPosition calls to fail with transient MMSYSERR_INVALHANDLE */
    {
        HWAVEOUT bh = NULL;
        CHECK(waveOutOpen(&bh, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && bh);
        if (bh) {
            static BYTE sil2[800];
            memset(sil2, 0x80, sizeof sil2);
            WAVEHDR hdr = { (LPSTR)sil2, sizeof sil2 };
            CHECK(waveOutPause(bh) == MMSYSERR_NOERROR);
            CHECK(waveOutPrepareHeader(bh, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
            CHECK(waveOutWrite(bh, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
            WoBusyCloseCtx bctx = { bh, 0, 0, 0 };
            HANDLE th[2] = {
                CreateThread(NULL, 0, wo_busy_close_thr, &bctx, 0, NULL),
                CreateThread(NULL, 0, wo_busy_pos_thr, &bctx, 0, NULL)
            };
            CHECK(WaitForMultipleObjects(2, th, TRUE, 5000) == WAIT_OBJECT_0);
            CloseHandle(th[0]); CloseHandle(th[1]);
            CHECK(bctx.bad_close == 0 && bctx.bad_pos == 0);
            CHECK(waveOutReset(bh) == MMSYSERR_NOERROR);
            CHECK(waveOutUnprepareHeader(bh, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
            CHECK(waveOutClose(bh) == MMSYSERR_NOERROR);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "exitdetach")) return exit_child();
    if (argc > 1 && !strcmp(argv[1], "kuser")) return kuser_child();
    static BYTE pcm[8000 * 2];                              /* 2 s of 8 kHz 8-bit mono */
    memset(pcm, 0x80, sizeof pcm);
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 };
    HWAVEOUT h = NULL;
    MMRESULT r;

    /* ---- waveOutGetNumDevs / waveOutGetDevCaps ---- */
    char envbuf[8];
    int devices_mode = GetEnvironmentVariableA("TITANIA_TEST_DEVICES", envbuf, sizeof envbuf) > 0;
    UINT nout = waveOutGetNumDevs();
    CHECK(devices_mode ? nout >= 1 : nout == 1);                                             /* the null endpoint */
    WAVEOUTCAPSW caps; WAVEOUTCAPSA capsa;
    CHECK(waveOutGetDevCapsW(nout, &caps, sizeof caps) == MMSYSERR_BADDEVICEID);
    CHECK(waveOutGetDevCapsW(0, NULL, sizeof caps) == MMSYSERR_INVALPARAM);
    CHECK(waveOutGetDevCapsW(0, &caps, sizeof caps) == MMSYSERR_NOERROR && caps.wChannels == 2 && caps.szPname[0] && (caps.dwSupport & WAVECAPS_VOLUME));
    CHECK(waveOutGetDevCapsA(WAVE_MAPPER, &capsa, sizeof capsa) == MMSYSERR_NOERROR && !strcmp(capsa.szPname, "Microsoft Sound Mapper"));

    /* ---- waveOutOpen ---- */
    CHECK(waveOutOpen(&h, nout, &wf, 0, 0, CALLBACK_NULL) == MMSYSERR_BADDEVICEID);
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
    /* stale flags: Prepare makes them WHDR_PREPARED, a prepared header is left alone, and Unprepare of
     * an unprepared header succeeds (Wine's Windows-verified wave.c; bug: WAVERR_STILLPLAYING) */
    a.dwFlags = WHDR_DONE | WHDR_INQUEUE;
    CHECK(waveOutPrepareHeader(h, &a, sizeof a) == MMSYSERR_NOERROR && a.dwFlags == WHDR_PREPARED);
    a.dwFlags |= WHDR_INQUEUE;
    CHECK(waveOutPrepareHeader(h, &a, sizeof a) == MMSYSERR_NOERROR && a.dwFlags == (WHDR_PREPARED | WHDR_INQUEUE));
    a.dwFlags = WHDR_DONE;
    CHECK(waveOutUnprepareHeader(h, &a, sizeof a) == MMSYSERR_NOERROR && a.dwFlags == WHDR_DONE);
    a.dwFlags = WHDR_BEGINLOOP | WHDR_ENDLOOP | WHDR_DONE;   /* loop flags set before Prepare stay */
    CHECK(waveOutPrepareHeader(h, &a, sizeof a) == MMSYSERR_NOERROR && a.dwFlags == (WHDR_PREPARED | WHDR_BEGINLOOP | WHDR_ENDLOOP));
    CHECK(waveOutUnprepareHeader(h, &a, sizeof a) == MMSYSERR_NOERROR);
    a.dwFlags = 0;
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
    t.wType = TIME_MS;   /* answered in bytes too (Windows; Wine's wave.c check_position) */
    CHECK(waveOutGetPosition(h, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_BYTES && t.u.cb == 800);
    CHECK(waveOutGetPosition(h, &t, sizeof t - 1) == MMSYSERR_ERROR);   /* bug: MMSYSERR_INVALPARAM */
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
    CHECK(waveOutGetID(h, (UINT *)&id) == MMSYSERR_NOERROR && id == WAVE_MAPPER);          /* the mapper's handle: WAVE_MAPPER (Windows, Wine's wave.c) */
    CHECK(waveOutGetPitch((HWAVEOUT)(ULONG_PTR)0xdead0, &pitch) == MMSYSERR_INVALHANDLE && waveOutGetPitch(h, &pitch) == MMSYSERR_NOTSUPPORTED);
    CHECK(waveOutSetPlaybackRate(h, 0x10000) == MMSYSERR_NOTSUPPORTED);
    char text[256]; WCHAR wtext[256];
    CHECK(waveOutGetErrorTextA(12345, text, sizeof text) == MMSYSERR_BADERRNUM);
    CHECK(waveOutGetErrorTextA(WAVERR_UNPREPARED, NULL, 0) == MMSYSERR_NOERROR);   /* Win11: size 0 first */
    CHECK(waveOutGetErrorTextA(WAVERR_UNPREPARED, NULL, 8) == MMSYSERR_INVALPARAM);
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

    /* ---- concurrent waveOutClose & self-thread close inside WOM_DONE ---- */
    test_waveout_concurrent_close();

    /* ---- waveIn: the test source, or no capture devices without a server ---- */
    if (devices_mode) { test_wavein(); test_wavein_alaw(); }
    else {
        HWAVEIN wi = (HWAVEIN)1; WAVEINCAPSW ic; WAVEHDR hd = { 0 };
        hd.dwFlags = WHDR_PREPARED;
        CHECK(waveInGetNumDevs() == 0);
        CHECK(waveInGetDevCapsW(0, NULL, sizeof ic) == MMSYSERR_INVALPARAM && waveInGetDevCapsW(0, &ic, sizeof ic) == MMSYSERR_BADDEVICEID);
        CHECK(waveInOpen(&wi, 0, NULL, 0, 0, 0) == MMSYSERR_INVALPARAM);
        CHECK(waveInOpen(&wi, 0, &wf, 0, 0, 0) == MMSYSERR_BADDEVICEID && wi == NULL);
        CHECK(waveInOpen(&wi, WAVE_MAPPER, &wf, 0, 0, 0) == MMSYSERR_NODRIVER);
        CHECK(waveInClose((HWAVEIN)(ULONG_PTR)0xdead0) == MMSYSERR_INVALHANDLE && waveInAddBuffer((HWAVEIN)(ULONG_PTR)0xdead0, &hd, sizeof hd) == MMSYSERR_INVALHANDLE);
    }
    /* ---- PlaySound: 0.25 s of 440 Hz (tests/make_wav.py) from a file, a resource, memory, an alias ---- */
    {
        DWORD t0 = GetTickCount(), el;
        CHECK(PlaySoundW(L"winmm_tone.wav", NULL, SND_FILENAME | SND_SYNC | SND_NODEFAULT));
        el = GetTickCount() - t0;
        CHECK(el >= 200 && el < 2000);                                                      /* SND_SYNC: played to the end */
        CHECK(!PlaySoundW(L"no_such_file.wav", NULL, SND_FILENAME | SND_NODEFAULT));
        /* SND_ALIAS falls back to a file of that name; a file name without an extension gets ".wav", one
         * ending with a dot does not (Wine's wave.c; bugs: no fallback, not found). Started and stopped. */
        {
            WCHAR full[MAX_PATH], *dot;
            GetFullPathNameW(L"winmm_tone.wav", MAX_PATH, full, NULL);
            CHECK(PlaySoundW(full, NULL, SND_ALIAS | SND_ASYNC | SND_NODEFAULT));
            PlaySoundW(NULL, NULL, 0);
            dot = wcsrchr(full, '.');
            *dot = 0;
            CHECK(PlaySoundW(full, NULL, SND_FILENAME | SND_ASYNC | SND_NODEFAULT));
            PlaySoundW(NULL, NULL, 0);
            CHECK(PlaySoundW(L"winmm_tone", NULL, SND_FILENAME | SND_ASYNC | SND_NODEFAULT));   /* relative, too */
            PlaySoundW(NULL, NULL, 0);
            dot[0] = '.'; dot[1] = 0;
            CHECK(!PlaySoundW(full, NULL, SND_FILENAME | SND_ASYNC | SND_NODEFAULT));
        }
        CHECK(!PlaySoundW(L"NoSuchAlias", NULL, SND_ALIAS | SND_NODEFAULT));
        CHECK(!PlaySoundW((LPCWSTR)SND_ALIAS_SYSTEMASTERISK, NULL, SND_ALIAS_ID | SND_NODEFAULT));   /* no sound scheme in the prefix */
        CHECK(!PlaySoundW(L"NOSUCH", GetModuleHandleW(NULL), SND_RESOURCE | SND_NODEFAULT));
        t0 = GetTickCount();
        CHECK(PlaySoundW(L"TONE", GetModuleHandleW(NULL), SND_RESOURCE | SND_SYNC | SND_NODEFAULT) && GetTickCount() - t0 >= 200);
        /* Regression: PlaySoundA handed SND_RESOURCE names (which contain the SND_MEMORY bit) over unconverted */
        t0 = GetTickCount();
        CHECK(PlaySoundA("TONE", GetModuleHandleW(NULL), SND_RESOURCE | SND_SYNC | SND_NODEFAULT) && GetTickCount() - t0 >= 200);
        t0 = GetTickCount();
        CHECK(sndPlaySoundW(L"winmm_tone.wav", SND_SYNC | SND_NODEFAULT) && GetTickCount() - t0 >= 200);
        /* bug: sndPlaySound dropped SND_ALIAS_ID and read the id as a string (a crash; Wine's wave.c) */
        CHECK(!sndPlaySoundA((LPCSTR)SND_ALIAS_SYSTEMASTERISK, SND_ALIAS_ID | SND_SYNC | SND_NODEFAULT));
        CHECK(!sndPlaySoundW((LPCWSTR)SND_ALIAS_SYSTEMASTERISK, SND_ALIAS_ID | SND_SYNC | SND_NODEFAULT));
        CHECK(!PlaySoundW((LPCWSTR)(ULONG_PTR)0x1234, NULL, SND_ALIAS | SND_NODEFAULT));   /* an id without SND_ALIAS_ID */

        static BYTE wav[8192]; DWORD got = 0;
        HANDLE f = CreateFileW(L"winmm_tone.wav", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, wav, sizeof wav, &got, NULL) && got > 4000);
        CloseHandle(f);
        static BYTE junk[64] = "RIFX not a wave file";
        CHECK(!PlaySoundW((LPCWSTR)junk, NULL, SND_MEMORY | SND_NODEFAULT));
        {   /* bug: an 18-byte fmt chunk's cbSize (22, extensible) was trusted and its tail read past the chunk: from
             * the bytes after the RIFF end (a file) or past the heap copy (memory); now a truncated header, rejected */
            static const BYTE trunc_ext[84] = { 'R','I','F','F', 54,0,0,0, 'W','A','V','E',
                'd','a','t','a', 16,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
                'f','m','t',' ', 18,0,0,0, 0xFE,0xFF, 1,0, 0x40,0x1F,0,0, 0x80,0x3E,0,0, 2,0, 16,0, 22,0,
                16,0, 4,0,0,0, 1,0,0,0, 0,0, 0x10,0, 0x80,0,0,0xAA,0,0x38,0x9B,0x71 };   /* a valid tail after the RIFF */
            HANDLE tf = CreateFileW(L"winmm_trunc_ext.wav", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            DWORD wr = 0;
            CHECK(tf != INVALID_HANDLE_VALUE && WriteFile(tf, trunc_ext, sizeof trunc_ext, &wr, NULL) && wr == sizeof trunc_ext);
            CloseHandle(tf);
            CHECK(!PlaySoundW(L"winmm_trunc_ext.wav", NULL, SND_FILENAME | SND_SYNC | SND_NODEFAULT));
            CHECK(!PlaySoundW((LPCWSTR)trunc_ext, NULL, SND_MEMORY | SND_SYNC | SND_NODEFAULT));
            CHECK(DeleteFileW(L"winmm_trunc_ext.wav"));
        }
        t0 = GetTickCount();
        CHECK(PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_ASYNC | SND_NODEFAULT));
        CHECK(GetTickCount() - t0 < 150);                                                   /* SND_ASYNC returns at once */
        CHECK(PlaySoundW(NULL, NULL, 0));                                                   /* stops it */
        /* a looping sound keeps playing: SND_NOSTOP fails until SND_PURGE stops it */
        CHECK(PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_ASYNC | SND_LOOP | SND_NODEFAULT));
        Sleep(400);                                                                         /* longer than one pass */
        CHECK(!PlaySoundW(L"winmm_tone.wav", NULL, SND_FILENAME | SND_NOSTOP | SND_NODEFAULT));
        CHECK(PlaySoundW(NULL, NULL, SND_PURGE));
        CHECK(PlaySoundW(L"winmm_tone.wav", NULL, SND_FILENAME | SND_NOSTOP | SND_ASYNC | SND_NODEFAULT));
        /* an alias of the sound scheme */
        WCHAR full[MAX_PATH]; HKEY k;
        GetFullPathNameW(L"winmm_tone.wav", MAX_PATH, full, NULL);
        CHECK(RegCreateKeyW(HKEY_CURRENT_USER, L"AppEvents\\Schemes\\Apps\\.Default\\TitaniaTest\\.Current", &k) == ERROR_SUCCESS);
        RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)full, (DWORD)(wcslen(full) + 1) * sizeof(WCHAR));
        RegCloseKey(k);
        t0 = GetTickCount();
        CHECK(PlaySoundW(L"TitaniaTest", NULL, SND_ALIAS | SND_SYNC | SND_NODEFAULT) && GetTickCount() - t0 >= 200);   /* stops the async one first */
        t0 = GetTickCount();
        CHECK(PlaySoundA("TitaniaTest", NULL, SND_SYNC | SND_NODEFAULT) && GetTickCount() - t0 >= 200);   /* no type flag: alias first */
        RegDeleteTreeW(HKEY_CURRENT_USER, L"AppEvents\\Schemes\\Apps\\.Default\\TitaniaTest");
    }

    /* ---- MIDI input: no devices (MIDI output: tests/midi.c) ---- */
    {
        HMIDIIN mi = (HMIDIIN)1; MIDIINCAPSW mc;
        CHECK(midiInGetNumDevs() == 0);
        CHECK(midiInGetDevCapsW(0, NULL, sizeof mc) == MMSYSERR_INVALPARAM && midiInGetDevCapsW(0, &mc, sizeof mc) == MMSYSERR_BADDEVICEID);
        CHECK(midiInOpen(NULL, 0, 0, 0, 0) == MMSYSERR_INVALPARAM);
        CHECK(midiInOpen(&mi, 0, 0, 0, 0) == MMSYSERR_BADDEVICEID && mi == NULL);
        CHECK(midiInStart((HMIDIIN)(ULONG_PTR)0xdead0) == MMSYSERR_INVALHANDLE);
        CHECK(midiInGetErrorTextA(MMSYSERR_BADDEVICEID, (char *)&mc, 64) == MMSYSERR_NOERROR);
    }
    /* ---- aux: no devices (Windows with WDM drivers). Bug: unimplemented imports returned 0 (success) ---- */
    {
        AUXCAPSA ac; AUXCAPSW acw; DWORD v = 0x12345678;
        CHECK(auxGetNumDevs() == 0);
        CHECK(auxGetDevCapsA(0, &ac, sizeof ac) == MMSYSERR_BADDEVICEID && auxGetDevCapsW(0, &acw, sizeof acw) == MMSYSERR_BADDEVICEID);
        CHECK(auxGetDevCapsA(AUX_MAPPER, &ac, sizeof ac) == MMSYSERR_BADDEVICEID);
        CHECK(auxGetDevCapsA(0, NULL, sizeof ac) == MMSYSERR_INVALPARAM);
        CHECK(auxGetVolume(0, &v) == MMSYSERR_BADDEVICEID && v == 0x12345678);
        CHECK(auxSetVolume(0, 0xFFFFFFFF) == MMSYSERR_BADDEVICEID);
        CHECK(auxOutMessage(0, 0x4000, 0, 0) == MMSYSERR_BADDEVICEID);
    }

    test_mmtimer();
    test_mmtimer_exit();
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_extensible();
    test_mixer();
    test_codecs();
    test_wave_messages();
    test_drivers();
    test_driver_callback_and_tasks();
    /* timeGetDevCaps: NULL or a short size is TIMERR_NOCANDO (bug: NULL crashed) */
    TIMECAPS tc = { 0 };
    CHECK(timeGetDevCaps(&tc, sizeof tc) == MMSYSERR_NOERROR && tc.wPeriodMin == 1 && tc.wPeriodMax >= 1000);
    CHECK(timeGetDevCaps(&tc, 0) == TIMERR_NOCANDO);
    CHECK(timeGetDevCaps(&tc, sizeof tc - 1) == TIMERR_NOCANDO);
    CHECK(timeGetDevCaps(NULL, sizeof tc) == TIMERR_NOCANDO);
    if (!fails) printf("WINMM OK\n");
    return fails;
}
