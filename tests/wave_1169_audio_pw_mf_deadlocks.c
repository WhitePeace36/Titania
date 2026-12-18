/* wave_1169_audio_pw_mf_deadlocks: regression tests for Audio (PipeWire / WASAPI / XAudio2 /
 * DirectSound / WinMM) & Media Foundation / DirectShow audit fixes:
 *   - WASAPI IAudioClient3::GetSharedModeEnginePeriod at 44100/22050/88200 Hz -> InitializeSharedAudioStream(*min) == S_OK
 *   - DirectSound 8-bit PCM secondary buffer silence-initialized to 0x80 (16-bit to 0x00)
 *   - WinMM waveOutWrite / waveInAddBuffer / midiOutLongMsg probing lpData (NULL/unmapped -> MMSYSERR_INVALPARAM)
 *   - WinMM midiStreamOut dwBytesRecorded = 0xFFFFFFFC & truncated long-event 32-bit wrap safety
 *   - WinMM timeSetEvent / timeKillEvent + 17th-slot failure rollback leaking 0 timeBeginPeriod refs
 *   - XAudio2 GetEffectParameters(NULL/unmapped) -> XAUDIO2_E_INVALID_CALL; unlocked Reverb::Process & NULL params;
 *     VolumeMeter::LockForProcess rejecting 0 & 65 channels; SuspendThread stress on XAudio2 & WASAPI;
 *     concurrent source/submix/master DestroyVoice safety
 *   - MF AudioRenderer SetMasterVolume/SetChannelVolume/SetAllVolumes(NAN) -> E_INVALIDARG;
 *     MF Sink & MediaSource Release without Shutdown leaking 0 handles/FDs
 *   - DirectShow IMediaEvent::WaitForCompletion(INFINITE) unblocking promptly on IMediaControl::Stop() */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <dsound.h>
#include <xaudio2.h>
#include <xapo.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

DEFINE_GUID(MR_POLICY_VOLUME_SERVICE_, 0x1abaa2ac, 0x9d3b, 0x47c6, 0xab, 0x48, 0xc5, 0x95, 0x06, 0xde, 0x78, 0x4d);
DEFINE_GUID(MR_STREAM_VOLUME_SERVICE_, 0xf8b5fa2f, 0x32ef, 0x46f5, 0xb1, 0x72, 0x13, 0x21, 0x21, 0x2f, 0xb2, 0xc4);
DEFINE_GUID(IID_IMFSimpleAudioVolume_, 0x089edf13, 0xcf71, 0x4338, 0x8d, 0x13, 0x9e, 0x56, 0x9d, 0xbd, 0xc3, 0x19);
DEFINE_GUID(IID_IMFAudioStreamVolume_, 0x76b1bbdb, 0x4ec8, 0x4f36, 0xb1, 0x06, 0x70, 0xa9, 0x31, 0x6d, 0xf5, 0x93);

static void make_pcm_wfx(WAVEFORMATEX *w, DWORD rate, WORD bits, WORD ch)
{
    memset(w, 0, sizeof *w);
    w->wFormatTag = WAVE_FORMAT_PCM;
    w->nChannels = ch;
    w->nSamplesPerSec = rate;
    w->wBitsPerSample = bits;
    w->nBlockAlign = (WORD)(ch * (bits / 8));
    w->nAvgBytesPerSec = rate * w->nBlockAlign;
}

/* ------------------------------------------------------------------ 1. WASAPI IAudioClient3 44.1kHz min period */
static void test_wasapi_min_period_44100(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) = 0x%08lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint = 0x%08lx", (unsigned long)hr);
    if (dev) {
        static const DWORD rates[] = { 44100, 22050, 88200, 48000 };
        for (size_t i = 0; i < sizeof(rates) / sizeof(rates[0]); i++) {
            IAudioClient3 *ac3 = NULL;
            hr = IMMDevice_Activate(dev, &IID_IAudioClient3, CLSCTX_ALL, NULL, (void **)&ac3);
            CHECK(hr == S_OK && ac3 != NULL, "Activate(IAudioClient3) rate=%lu hr=0x%08lx", (unsigned long)rates[i], (unsigned long)hr);
            if (!ac3) continue;

            WAVEFORMATEX wf;
            make_pcm_wfx(&wf, rates[i], 16, 2);
            UINT32 pdef = 0, pfund = 0, pmin = 0, pmax = 0;
            hr = IAudioClient3_GetSharedModeEnginePeriod(ac3, &wf, &pdef, &pfund, &pmin, &pmax);
            CHECK(hr == S_OK && pmin > 0 && pmin <= pdef, "GetSharedModeEnginePeriod(%lu) hr=0x%08lx min=%u def=%u",
                  (unsigned long)rates[i], (unsigned long)hr, pmin, pdef);
            if (hr == S_OK && pmin > 0) {
                hr = IAudioClient3_InitializeSharedAudioStream(ac3, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, pmin / 2, &wf, NULL);
                CHECK(hr == AUDCLNT_E_INVALID_DEVICE_PERIOD, "InitializeSharedAudioStream(%lu, min/2=%u) = 0x%08lx",
                      (unsigned long)rates[i], pmin / 2, (unsigned long)hr);

                hr = IAudioClient3_InitializeSharedAudioStream(ac3, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, pmin, &wf, NULL);
                CHECK(hr == S_OK, "InitializeSharedAudioStream(%lu, min=%u) = 0x%08lx (want S_OK)",
                      (unsigned long)rates[i], pmin, (unsigned long)hr);
            }
            IAudioClient3_Release(ac3);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ------------------------------------------------------------------ 2. DirectSound 8-bit secondary buffer 0x80 */
static void test_dsound_8bit_silence(void)
{
    IDirectSound8 *ds = NULL;
    HRESULT hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 = 0x%08lx", (unsigned long)hr);
    if (!ds) return;

    hr = IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
    CHECK(hr == DS_OK, "SetCooperativeLevel = 0x%08lx", (unsigned long)hr);

    WAVEFORMATEX wf8;
    make_pcm_wfx(&wf8, 22050, 8, 2);
    DSBUFFERDESC d8;
    memset(&d8, 0, sizeof d8);
    d8.dwSize = sizeof d8;
    d8.dwFlags = DSBCAPS_GLOBALFOCUS | DSBCAPS_CTRLVOLUME;
    d8.dwBufferBytes = 4096;
    d8.lpwfxFormat = &wf8;

    IDirectSoundBuffer *b8 = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &d8, &b8, NULL);
    CHECK(hr == DS_OK && b8 != NULL, "CreateSoundBuffer(8-bit) = 0x%08lx", (unsigned long)hr);
    if (b8) {
        void *p1 = NULL, *p2 = NULL;
        DWORD n1 = 0, n2 = 0;
        hr = IDirectSoundBuffer_Lock(b8, 0, 0, &p1, &n1, &p2, &n2, DSBLOCK_ENTIREBUFFER);
        CHECK(hr == DS_OK && p1 != NULL && n1 == 4096, "Lock(8-bit) hr=0x%08lx n1=%lu", (unsigned long)hr, (unsigned long)n1);
        if (hr == DS_OK && p1) {
            const unsigned char *bytes = (const unsigned char *)p1;
            int bad = 0;
            for (DWORD i = 0; i < n1; i++) if (bytes[i] != 0x80) { bad++; break; }
            CHECK(bad == 0, "8-bit secondary buffer initialized to 0x80 (first byte=0x%02x)", bytes[0]);
            IDirectSoundBuffer_Unlock(b8, p1, n1, p2, n2);
        }
        IDirectSoundBuffer_Release(b8);
    }

    WAVEFORMATEX wf16;
    make_pcm_wfx(&wf16, 44100, 16, 2);
    DSBUFFERDESC d16 = d8;
    d16.lpwfxFormat = &wf16;
    IDirectSoundBuffer *b16 = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &d16, &b16, NULL);
    CHECK(hr == DS_OK && b16 != NULL, "CreateSoundBuffer(16-bit) = 0x%08lx", (unsigned long)hr);
    if (b16) {
        void *p1 = NULL, *p2 = NULL;
        DWORD n1 = 0, n2 = 0;
        hr = IDirectSoundBuffer_Lock(b16, 0, 0, &p1, &n1, &p2, &n2, DSBLOCK_ENTIREBUFFER);
        if (hr == DS_OK && p1) {
            const unsigned char *bytes = (const unsigned char *)p1;
            int bad = 0;
            for (DWORD i = 0; i < n1; i++) if (bytes[i] != 0x00) { bad++; break; }
            CHECK(bad == 0, "16-bit secondary buffer initialized to 0x00");
            IDirectSoundBuffer_Unlock(b16, p1, n1, p2, n2);
        }
        IDirectSoundBuffer_Release(b16);
    }
    IDirectSound8_Release(ds);
}

/* ------------------------------------------------------------------ 3 & 4. WinMM lpData probing & midiStreamOut wrap */
static void test_winmm_probes_and_midi_wrap(void)
{
    WAVEFORMATEX wf;
    make_pcm_wfx(&wf, 44100, 16, 2);
    char valid_buf[128];
    memset(valid_buf, 0, sizeof valid_buf);

    /* waveOutWrite with lpData = NULL / unmapped */
    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen = %u", mr);
    if (hwo) {
        WAVEHDR hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.lpData = valid_buf;
        hdr.dwBufferLength = sizeof valid_buf;
        CHECK(waveOutPrepareHeader(hwo, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "waveOutPrepareHeader");
        hdr.lpData = NULL;
        hdr.dwBufferLength = 64;
        mr = waveOutWrite(hwo, &hdr, sizeof hdr);
        CHECK(mr == MMSYSERR_INVALPARAM, "waveOutWrite(lpData=NULL, len=64) = %u (want INVALPARAM)", mr);
        hdr.lpData = (LPSTR)(ULONG_PTR)0x1000;
        mr = waveOutWrite(hwo, &hdr, sizeof hdr);
        CHECK(mr == MMSYSERR_INVALPARAM, "waveOutWrite(lpData=0x1000, len=64) = %u (want INVALPARAM)", mr);
        CHECK(waveOutUnprepareHeader(hwo, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "waveOutUnprepareHeader after invalid lpData");
        CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR, "waveOutClose");
    }

    /* waveInAddBuffer with lpData = NULL / unmapped */
    if (waveInGetNumDevs() > 0) {
        HWAVEIN hwi = NULL;
        mr = waveInOpen(&hwi, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
        CHECK(mr == MMSYSERR_NOERROR && hwi != NULL, "waveInOpen = %u", mr);
        if (hwi) {
            WAVEHDR hdr;
            memset(&hdr, 0, sizeof hdr);
            hdr.lpData = valid_buf;
            hdr.dwBufferLength = sizeof valid_buf;
            CHECK(waveInPrepareHeader(hwi, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "waveInPrepareHeader");
            hdr.lpData = NULL;
            hdr.dwBufferLength = 64;
            mr = waveInAddBuffer(hwi, &hdr, sizeof hdr);
            CHECK(mr == MMSYSERR_INVALPARAM, "waveInAddBuffer(lpData=NULL, len=64) = %u (want INVALPARAM)", mr);
            hdr.lpData = (LPSTR)(ULONG_PTR)0x1000;
            mr = waveInAddBuffer(hwi, &hdr, sizeof hdr);
            CHECK(mr == MMSYSERR_INVALPARAM, "waveInAddBuffer(lpData=0x1000, len=64) = %u (want INVALPARAM)", mr);
            CHECK(waveInUnprepareHeader(hwi, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "waveInUnprepareHeader");
            CHECK(waveInClose(hwi) == MMSYSERR_NOERROR, "waveInClose");
        }
    }

    /* midiOutLongMsg with lpData = NULL / unmapped */
    if (midiOutGetNumDevs() > 0) {
        HMIDIOUT hmo = NULL;
        mr = midiOutOpen(&hmo, 0, 0, 0, CALLBACK_NULL);
        CHECK(mr == MMSYSERR_NOERROR && hmo != NULL, "midiOutOpen = %u", mr);
        if (hmo) {
            MIDIHDR mhdr;
            memset(&mhdr, 0, sizeof mhdr);
            mhdr.lpData = valid_buf;
            mhdr.dwBufferLength = sizeof valid_buf;
            CHECK(midiOutPrepareHeader(hmo, &mhdr, sizeof mhdr) == MMSYSERR_NOERROR, "midiOutPrepareHeader");
            mhdr.lpData = NULL;
            mhdr.dwBufferLength = 64;
            mr = midiOutLongMsg(hmo, &mhdr, sizeof mhdr);
            CHECK(mr == MMSYSERR_INVALPARAM, "midiOutLongMsg(lpData=NULL, len=64) = %u (want INVALPARAM)", mr);
            mhdr.lpData = (LPSTR)(ULONG_PTR)0x1000;
            mr = midiOutLongMsg(hmo, &mhdr, sizeof mhdr);
            CHECK(mr == MMSYSERR_INVALPARAM, "midiOutLongMsg(lpData=0x1000, len=64) = %u (want INVALPARAM)", mr);
            CHECK(midiOutUnprepareHeader(hmo, &mhdr, sizeof mhdr) == MMSYSERR_NOERROR, "midiOutUnprepareHeader");
            CHECK(midiOutClose(hmo) == MMSYSERR_NOERROR, "midiOutClose");
        }

        /* midiStreamOut with dwBytesRecorded = 0xFFFFFFFC & truncated MEVT_F_LONG safety */
        HMIDISTRM hms = NULL;
        UINT dev = 0;
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        mr = midiStreamOpen(&hms, &dev, 1, (DWORD_PTR)ev, 0, CALLBACK_EVENT);
        CHECK(mr == MMSYSERR_NOERROR && hms != NULL, "midiStreamOpen = %u", mr);
        if (hms) {
            MIDIHDR mhdr;
            memset(&mhdr, 0, sizeof mhdr);
            mhdr.lpData = valid_buf;
            mhdr.dwBufferLength = sizeof valid_buf;
            CHECK(midiOutPrepareHeader((HMIDIOUT)hms, &mhdr, sizeof mhdr) == MMSYSERR_NOERROR, "midiStream PrepareHeader");

            mhdr.dwBufferLength = 0xFFFFFFFCu;
            mhdr.dwBytesRecorded = 0xFFFFFFFCu;
            mr = midiStreamOut(hms, &mhdr, sizeof mhdr);
            CHECK(mr == MMSYSERR_INVALPARAM, "midiStreamOut(0xFFFFFFFC) = %u (want INVALPARAM)", mr);

            mhdr.lpData = NULL;
            mhdr.dwBufferLength = 12;
            mhdr.dwBytesRecorded = 12;
            mr = midiStreamOut(hms, &mhdr, sizeof mhdr);
            CHECK(mr == MMSYSERR_INVALPARAM, "midiStreamOut(lpData=NULL) = %u (want INVALPARAM)", mr);

            /* Valid small buffer with truncated MEVT_F_LONG length (exercises size <= dwBytesRecorded - off) */
            DWORD ev_buf[3] = { 0, 0, MEVT_F_LONG | ((DWORD)MEVT_LONGMSG << 24) | 0x00FFFF00u };
            memcpy(valid_buf, ev_buf, sizeof ev_buf);
            mhdr.lpData = valid_buf;
            mhdr.dwBufferLength = sizeof ev_buf;
            mhdr.dwBytesRecorded = sizeof ev_buf;
            ResetEvent(ev);
            mr = midiStreamRestart(hms);
            CHECK(mr == MMSYSERR_NOERROR, "midiStreamRestart = %u", mr);
            mr = midiStreamOut(hms, &mhdr, sizeof mhdr);
            CHECK(mr == MMSYSERR_NOERROR, "midiStreamOut(truncated long) = %u", mr);
            if (mr == MMSYSERR_NOERROR) {
                DWORD w = WaitForSingleObject(ev, 3000);
                CHECK(w == WAIT_OBJECT_0 && (mhdr.dwFlags & MHDR_DONE), "midiStreamOut truncated long completed w=%lu flags=0x%lx",
                      (unsigned long)w, (unsigned long)mhdr.dwFlags);
            }
            midiStreamStop(hms);
            midiOutUnprepareHeader((HMIDIOUT)hms, &mhdr, sizeof mhdr);
            midiStreamClose(hms);
        }
        CloseHandle(ev);
    }
}

/* ------------------------------------------------------------------ 5. WinMM timeSetEvent/timeKillEvent period ref */
static void CALLBACK noop_timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
}

static void test_winmm_timer_period_ref(void)
{
    CHECK(timeEndPeriod(1) == TIMERR_NOCANDO, "initial timeEndPeriod(1) should be TIMERR_NOCANDO");

    for (int i = 0; i < 120; i++) {
        UINT id = timeSetEvent(50, 1, noop_timer_cb, 0, TIME_ONESHOT);
        CHECK(id != 0, "timeSetEvent(50, 1) iter %d", i);
        if (id) CHECK(timeKillEvent(id) == TIMERR_NOERROR, "timeKillEvent(%u)", id);
    }

    /* Rapid 1 ms one-shots racing timer expiry vs kill */
    for (int i = 0; i < 40; i++) {
        UINT id = timeSetEvent(1, 1, noop_timer_cb, 0, TIME_ONESHOT);
        if (id) timeKillEvent(id);
    }
    Sleep(30);

    /* Fill all 16 slots and verify 17th fails without leaking a period ref */
    UINT ids[16];
    int got = 0;
    for (int i = 0; i < 16; i++) {
        ids[i] = timeSetEvent(500, 1, noop_timer_cb, 0, TIME_ONESHOT);
        if (ids[i]) got++;
    }
    CHECK(got == 16, "allocated 16 timers (got %d)", got);
    CHECK(timeSetEvent(500, 1, noop_timer_cb, 0, TIME_ONESHOT) == 0, "17th timeSetEvent fails");
    for (int i = 0; i < 16; i++) if (ids[i]) timeKillEvent(ids[i]);

    CHECK(timeEndPeriod(1) == TIMERR_NOCANDO, "no leaked timeBeginPeriod(1) refs after timeSetEvent/timeKillEvent");
}

/* ------------------------------------------------------------------ 6. XAudio2 XAPO, GetEffectParameters, SuspendThread & DestroyVoice */
typedef HRESULT (WINAPI *xa2_create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef HRESULT (WINAPI *xa2_fx_t)(IUnknown **);

struct suspend_ctx {
    IXAudio2 *xa;
    IXAudio2SourceVoice *src;
    IAudioClient *ac;
    volatile LONG stop;
    volatile LONG iters;
};

static DWORD WINAPI suspend_stress_worker(void *arg)
{
    struct suspend_ctx *c = (struct suspend_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->src) {
            float vol = 0.5f;
            IXAudio2SourceVoice_SetVolume(c->src, 0.5f, XAUDIO2_COMMIT_NOW);
            IXAudio2SourceVoice_GetVolume(c->src, &vol);
            XAUDIO2_VOICE_STATE st;
            IXAudio2SourceVoice_GetState(c->src, &st, 0);
        }
        if (c->ac) {
            UINT32 pad = 0;
            IAudioClient_GetCurrentPadding(c->ac, &pad);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_xaudio2_and_suspend_stress(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibrary(xaudio2_9.dll)");
    if (!mod) return;

    xa2_create_t pXAudio2Create = (xa2_create_t)(void *)GetProcAddress(mod, "XAudio2Create");
    xa2_fx_t pCreateVolumeMeter = (xa2_fx_t)(void *)GetProcAddress(mod, "CreateAudioVolumeMeter");
    xa2_fx_t pCreateReverb = (xa2_fx_t)(void *)GetProcAddress(mod, "CreateAudioReverb");
    CHECK(pXAudio2Create && pCreateVolumeMeter && pCreateReverb, "XAudio2 exports present");
    if (!pXAudio2Create || !pCreateVolumeMeter || !pCreateReverb) return;

    /* 6a. Unlocked Reverb::Process & NULL params must not crash */
    IUnknown *rev_unk = NULL;
    CHECK(pCreateReverb(&rev_unk) == S_OK && rev_unk != NULL, "CreateAudioReverb");
    if (rev_unk) {
        IXAPO *xapo = NULL;
        IXAPOParameters *xp = NULL;
        CHECK(IUnknown_QueryInterface(rev_unk, &IID_IXAPO, (void **)&xapo) == S_OK && xapo != NULL, "Reverb QI IXAPO");
        CHECK(IUnknown_QueryInterface(rev_unk, &IID_IXAPOParameters, (void **)&xp) == S_OK && xp != NULL, "Reverb QI IXAPOParameters");
        if (xp) {
            IXAPOParameters_SetParameters(xp, NULL, 57);
            IXAPOParameters_GetParameters(xp, NULL, 57);
            IXAPOParameters_Release(xp);
        }
        if (xapo) {
            float buf[64];
            memset(buf, 0, sizeof buf);
            XAPO_PROCESS_BUFFER_PARAMETERS in_p = { buf, XAPO_BUFFER_VALID, 32 };
            XAPO_PROCESS_BUFFER_PARAMETERS out_p = { buf, XAPO_BUFFER_VALID, 32 };
            IXAPO_Process(xapo, 1, &in_p, 1, &out_p, TRUE);   /* unlocked: must not crash */
            IXAPO_Release(xapo);
        }
        IUnknown_Release(rev_unk);
    }

    /* 6b. VolumeMeter::LockForProcess rejects 0 & 65 channels */
    IUnknown *vm_unk = NULL;
    CHECK(pCreateVolumeMeter(&vm_unk) == S_OK && vm_unk != NULL, "CreateAudioVolumeMeter");
    if (vm_unk) {
        IXAPO *xapo = NULL;
        CHECK(IUnknown_QueryInterface(vm_unk, &IID_IXAPO, (void **)&xapo) == S_OK && xapo != NULL, "VolumeMeter QI IXAPO");
        if (xapo) {
            WAVEFORMATEX wf;
            memset(&wf, 0, sizeof wf);
            wf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
            wf.nSamplesPerSec = 48000;
            wf.wBitsPerSample = 32;
            XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 480 };

            wf.nChannels = 65;
            wf.nBlockAlign = (WORD)(wf.nChannels * 4);
            wf.nAvgBytesPerSec = wf.nSamplesPerSec * wf.nBlockAlign;
            CHECK(IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == E_INVALIDARG, "VolumeMeter LockForProcess(65 ch) == E_INVALIDARG");

            wf.nChannels = 0;
            wf.nBlockAlign = 0;
            wf.nAvgBytesPerSec = 0;
            CHECK(IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == E_INVALIDARG, "VolumeMeter LockForProcess(0 ch) == E_INVALIDARG");

            wf.nChannels = 2;
            wf.nBlockAlign = 8;
            wf.nAvgBytesPerSec = wf.nSamplesPerSec * 8;
            CHECK(IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == S_OK, "VolumeMeter LockForProcess(2 ch) == S_OK");
            IXAPO_UnlockForProcess(xapo);
            IXAPO_Release(xapo);
        }
        IUnknown_Release(vm_unk);
    }

    /* 6c. GetEffectParameters(NULL/unmapped), SuspendThread stress & DestroyVoice stress */
    IXAudio2 *xa = NULL;
    CHECK(pXAudio2Create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa != NULL, "XAudio2Create");
    if (xa) {
        IXAudio2MasteringVoice *master = NULL;
        CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && master != NULL,
              "CreateMasteringVoice");
        if (master) {
            IXAudio2SubmixVoice *sub = NULL;
            CHECK(IXAudio2_CreateSubmixVoice(xa, &sub, 2, 48000, 0, 0, NULL, NULL) == S_OK && sub != NULL, "CreateSubmixVoice");

            XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)sub };
            XAUDIO2_VOICE_SENDS sends = { 1, &sd };
            WAVEFORMATEX wf;
            make_pcm_wfx(&wf, 48000, 16, 2);
            IXAudio2SourceVoice *src = NULL;
            CHECK(IXAudio2_CreateSourceVoice(xa, &src, &wf, 0, 2.0f, NULL, sub ? &sends : NULL, NULL) == S_OK && src != NULL,
                  "CreateSourceVoice");

            if (src) {
                IUnknown *fx = NULL;
                if (pCreateReverb(&fx) == S_OK && fx) {
                    XAUDIO2_EFFECT_DESCRIPTOR desc = { fx, TRUE, 2 };
                    XAUDIO2_EFFECT_CHAIN chain = { 1, &desc };
                    CHECK(IXAudio2SourceVoice_SetEffectChain(src, &chain) == S_OK, "SetEffectChain(Reverb)");
                    CHECK(IXAudio2SourceVoice_GetEffectParameters(src, 0, NULL, 57) == XAUDIO2_E_INVALID_CALL,
                          "GetEffectParameters(NULL) == XAUDIO2_E_INVALID_CALL");
                    CHECK(IXAudio2SourceVoice_GetEffectParameters(src, 0, (void *)(ULONG_PTR)0x1000, 57) == XAUDIO2_E_INVALID_CALL,
                          "GetEffectParameters(0x1000) == XAUDIO2_E_INVALID_CALL");
                    IUnknown_Release(fx);
                }

                /* Submit looping silence so engine thread runs DSP continuously */
                static int16_t pcm[480 * 2];
                XAUDIO2_BUFFER xb;
                memset(&xb, 0, sizeof xb);
                xb.AudioBytes = sizeof pcm;
                xb.pAudioData = (const BYTE *)pcm;
                xb.LoopCount = XAUDIO2_LOOP_INFINITE;
                IXAudio2SourceVoice_SubmitSourceBuffer(src, &xb, NULL);
                IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW);

                /* Open a WASAPI stream for concurrent SuspendThread stress too */
                IMMDeviceEnumerator *en = NULL;
                IMMDevice *dev = NULL;
                IAudioClient *ac = NULL;
                if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en) {
                    if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev) {
                        if (IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac) {
                            if (IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, 400000, 0, &wf, NULL) == S_OK)
                                IAudioClient_Start(ac);
                            else { IAudioClient_Release(ac); ac = NULL; }
                        }
                        IMMDevice_Release(dev);
                    }
                    IMMDeviceEnumerator_Release(en);
                }

                struct suspend_ctx ctx = { xa, src, ac, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, suspend_stress_worker, &ctx, 0, NULL);
                CHECK(th != NULL, "CreateThread(suspend_stress_worker)");
                if (th) {
                    for (int i = 0; i < 80; i++) {
                        SuspendThread(th);
                        /* Acquire the same locks while worker is suspended: must NEVER deadlock! */
                        XAUDIO2_PERFORMANCE_DATA perf;
                        IXAudio2_GetPerformanceData(xa, &perf);
                        IXAudio2SourceVoice_SetVolume(src, 0.75f, XAUDIO2_COMMIT_NOW);
                        if (ac) {
                            UINT32 pad = 0;
                            IAudioClient_GetCurrentPadding(ac, &pad);
                        }
                        ResumeThread(th);
                        if ((i & 7) == 0) Sleep(1);
                    }
                    InterlockedExchange(&ctx.stop, 1);
                    DWORD w = WaitForSingleObject(th, 5000);
                    CHECK(w == WAIT_OBJECT_0 && ctx.iters > 0, "SuspendThread stress finished without deadlock (w=%lu iters=%ld)",
                          (unsigned long)w, (long)ctx.iters);
                    CloseHandle(th);
                }
                if (ac) { IAudioClient_Stop(ac); IAudioClient_Release(ac); }

                IXAudio2SourceVoice_DestroyVoice(src);
            }
            if (sub) IXAudio2SubmixVoice_DestroyVoice(sub);
            IXAudio2MasteringVoice_DestroyVoice(master);
        }
        IXAudio2_Release(xa);
    }
}

/* ------------------------------------------------------------------ 7. Media Foundation: NaN volume & Sink/Source Release without Shutdown */
static int write_tiny_wav(const WCHAR *path)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    uint8_t hdr[44];
    uint32_t data_bytes = 8000 * 2 / 4;   /* 0.25 s of 8 kHz 16-bit mono PCM */
    uint32_t riff_sz = 36 + data_bytes;
    uint32_t fmt_sz = 16, rate = 8000, bps = 16000;
    uint16_t pcm = 1, ch = 1, align = 2, bits = 16;
    memcpy(hdr + 0, "RIFF", 4); memcpy(hdr + 4, &riff_sz, 4); memcpy(hdr + 8, "WAVE", 4);
    memcpy(hdr + 12, "fmt ", 4); memcpy(hdr + 16, &fmt_sz, 4); memcpy(hdr + 20, &pcm, 2);
    memcpy(hdr + 22, &ch, 2); memcpy(hdr + 24, &rate, 4); memcpy(hdr + 28, &bps, 4);
    memcpy(hdr + 32, &align, 2); memcpy(hdr + 34, &bits, 2);
    memcpy(hdr + 36, "data", 4); memcpy(hdr + 40, &data_bytes, 4);
    DWORD wr = 0;
    WriteFile(f, hdr, sizeof hdr, &wr, NULL);
    static uint8_t zeros[4000];
    WriteFile(f, zeros, data_bytes, &wr, NULL);
    CloseHandle(f);
    return 1;
}

static void test_media_foundation(void)
{
    HMODULE h_mfplat = LoadLibraryA("mfplat.dll");
    HMODULE h_mf = LoadLibraryA("mf.dll");
    CHECK(h_mfplat && h_mf, "LoadLibrary(mfplat.dll, mf.dll)");
    if (!h_mfplat || !h_mf) return;

    typedef HRESULT (WINAPI *mf_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shutdown_t)(void);
    typedef HRESULT (WINAPI *mf_create_ar_t)(IMFAttributes *, IMFMediaSink **);
    typedef HRESULT (WINAPI *mf_create_sr_t)(IMFSourceResolver **);
    typedef HRESULT (WINAPI *mf_create_file_t)(MF_FILE_ACCESSMODE, MF_FILE_OPENMODE, MF_FILE_FLAGS, LPCWSTR, IMFByteStream **);

    mf_startup_t pMFStartup = (mf_startup_t)(void *)GetProcAddress(h_mfplat, "MFStartup");
    mf_shutdown_t pMFShutdown = (mf_shutdown_t)(void *)GetProcAddress(h_mfplat, "MFShutdown");
    mf_create_ar_t pMFCreateAudioRenderer = (mf_create_ar_t)(void *)GetProcAddress(h_mf, "MFCreateAudioRenderer");
    mf_create_sr_t pMFCreateSourceResolver = (mf_create_sr_t)(void *)GetProcAddress(h_mfplat, "MFCreateSourceResolver");
    mf_create_file_t pMFCreateFile = (mf_create_file_t)(void *)GetProcAddress(h_mfplat, "MFCreateFile");
    CHECK(pMFStartup && pMFShutdown && pMFCreateAudioRenderer && pMFCreateSourceResolver && pMFCreateFile, "MF exports present");
    if (!pMFStartup || !pMFShutdown || !pMFCreateAudioRenderer || !pMFCreateSourceResolver || !pMFCreateFile) return;

    CHECK(pMFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    /* 7a. AudioRenderer NaN volume rejection */
    IMFMediaSink *sink = NULL;
    HRESULT hr = pMFCreateAudioRenderer(NULL, &sink);
    CHECK(hr == S_OK && sink != NULL, "MFCreateAudioRenderer = 0x%08lx", (unsigned long)hr);
    if (sink) {
        IMFGetService *gs = NULL;
        CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFGetService, (void **)&gs) == S_OK && gs != NULL, "Sink QI IMFGetService");
        if (gs) {
            float nan_val = strtof("NAN", NULL);
            IMFSimpleAudioVolume *sav = NULL;
            hr = IMFGetService_GetService(gs, &MR_POLICY_VOLUME_SERVICE_, &IID_IMFSimpleAudioVolume_, (void **)&sav);
            CHECK(hr == S_OK && sav != NULL, "GetService(IMFSimpleAudioVolume) = 0x%08lx", (unsigned long)hr);
            if (sav) {
                CHECK(IMFSimpleAudioVolume_SetMasterVolume(sav, nan_val) == E_INVALIDARG, "SetMasterVolume(NAN) == E_INVALIDARG");
                CHECK(IMFSimpleAudioVolume_SetMasterVolume(sav, -0.1f) == E_INVALIDARG, "SetMasterVolume(-0.1) == E_INVALIDARG");
                CHECK(IMFSimpleAudioVolume_SetMasterVolume(sav, 1.5f) == E_INVALIDARG, "SetMasterVolume(1.5) == E_INVALIDARG");
                CHECK(IMFSimpleAudioVolume_SetMasterVolume(sav, 0.5f) == S_OK, "SetMasterVolume(0.5) == S_OK");
                float got = -1.0f;
                CHECK(IMFSimpleAudioVolume_GetMasterVolume(sav, &got) == S_OK && fabsf(got - 0.5f) < 0.01f, "GetMasterVolume == 0.5");
                IMFSimpleAudioVolume_Release(sav);
            }

            IMFAudioStreamVolume *asv = NULL;
            hr = IMFGetService_GetService(gs, &MR_STREAM_VOLUME_SERVICE_, &IID_IMFAudioStreamVolume_, (void **)&asv);
            CHECK(hr == S_OK && asv != NULL, "GetService(IMFAudioStreamVolume) = 0x%08lx", (unsigned long)hr);
            if (asv) {
                UINT32 ch = 0;
                CHECK(IMFAudioStreamVolume_GetChannelCount(asv, &ch) == S_OK && ch >= 1, "GetChannelCount=%u", ch);
                CHECK(IMFAudioStreamVolume_SetChannelVolume(asv, 0, nan_val) == E_INVALIDARG, "SetChannelVolume(0, NAN) == E_INVALIDARG");
                if (ch >= 1 && ch <= 16) {
                    float arr[16];
                    for (UINT32 i = 0; i < ch; i++) arr[i] = 0.5f;
                    arr[0] = nan_val;
                    CHECK(IMFAudioStreamVolume_SetAllVolumes(asv, ch, arr) == E_INVALIDARG, "SetAllVolumes(NAN) == E_INVALIDARG");
                }
                IMFAudioStreamVolume_Release(asv);
            }
            IMFGetService_Release(gs);
        }
        /* Release WITHOUT Shutdown()! */
        IMFMediaSink_Release(sink);
    }

    /* 7b. Sink Release without Shutdown() leaking 0 handles/threads */
    for (int i = 0; i < 2; i++) {
        IMFMediaSink *w = NULL;
        if (pMFCreateAudioRenderer(NULL, &w) == S_OK && w) IMFMediaSink_Release(w);
    }
    Sleep(50);
    DWORD h_sink0 = 0, h_sink1 = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h_sink0);
    for (int i = 0; i < 24; i++) {
        IMFMediaSink *s = NULL;
        if (pMFCreateAudioRenderer(NULL, &s) == S_OK && s) IMFMediaSink_Release(s);
    }
    Sleep(100);
    GetProcessHandleCount(GetCurrentProcess(), &h_sink1);
    CHECK(h_sink1 <= h_sink0 + 6, "Sink Release without Shutdown handle count: before=%lu after=%lu",
          (unsigned long)h_sink0, (unsigned long)h_sink1);

    /* 7c. MediaSource Release without Shutdown() leaking 0 handles/FDs */
    WCHAR tmpdir[MAX_PATH], wav_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(wav_path, L"%swave_1169_src_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
    if (write_tiny_wav(wav_path)) {
        IMFSourceResolver *res = NULL;
        hr = pMFCreateSourceResolver(&res);
        CHECK(hr == S_OK && res != NULL, "MFCreateSourceResolver = 0x%08lx", (unsigned long)hr);
        if (res) {
            /* Warmup */
            for (int i = 0; i < 2; i++) {
                IMFByteStream *bs = NULL;
                if (pMFCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, MF_FILEFLAGS_NONE, wav_path, &bs) == S_OK && bs) {
                    MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
                    IUnknown *unk = NULL;
                    if (IMFSourceResolver_CreateObjectFromByteStream(res, bs, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk) == S_OK && unk)
                        IUnknown_Release(unk);
                    IMFByteStream_Release(bs);
                }
            }
            Sleep(50);
            DWORD h_src0 = 0, h_src1 = 0;
            GetProcessHandleCount(GetCurrentProcess(), &h_src0);
            int created = 0;
            for (int i = 0; i < 24; i++) {
                IMFByteStream *bs = NULL;
                if (pMFCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, MF_FILEFLAGS_NONE, wav_path, &bs) == S_OK && bs) {
                    MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
                    IUnknown *unk = NULL;
                    hr = IMFSourceResolver_CreateObjectFromByteStream(res, bs, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
                    if (hr == S_OK && unk) {
                        created++;
                        /* Release WITHOUT Shutdown()! */
                        IUnknown_Release(unk);
                    }
                    IMFByteStream_Release(bs);
                }
            }
            Sleep(50);
            GetProcessHandleCount(GetCurrentProcess(), &h_src1);
            CHECK(created == 24, "MediaSource created %d/24 from ByteStream", created);
            CHECK(h_src1 <= h_src0 + 6, "MediaSource Release without Shutdown handle count: before=%lu after=%lu",
                  (unsigned long)h_src0, (unsigned long)h_src1);

            /* Also test CreateObjectFromURL + Release without Shutdown() */
            int url_ok = 0;
            for (int i = 0; i < 8; i++) {
                MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
                IUnknown *unk = NULL;
                if (IMFSourceResolver_CreateObjectFromURL(res, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk) == S_OK && unk) {
                    url_ok++;
                    IUnknown_Release(unk);
                }
            }
            CHECK(url_ok == 8, "MediaSource created %d/8 from URL", url_ok);
            IMFSourceResolver_Release(res);
        }
        DeleteFileW(wav_path);
    }

    pMFShutdown();
}

/* ------------------------------------------------------------------ 8. DirectShow WaitForCompletion(INFINITE) + Stop() */
static DWORD WINAPI stop_graph_thread(void *arg)
{
    IMediaControl *mc = (IMediaControl *)arg;
    Sleep(60);
    IMediaControl_Stop(mc);
    return 0;
}

static void test_dshow_wait_stop(void)
{
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb != NULL, "CoCreateInstance(FilterGraph) = 0x%08lx", (unsigned long)hr);
    if (!gb) return;

    IMediaControl *mc = NULL;
    IMediaEvent *me = NULL;
    CHECK(IGraphBuilder_QueryInterface(gb, &IID_IMediaControl, (void **)&mc) == S_OK && mc != NULL, "QI IMediaControl");
    CHECK(IGraphBuilder_QueryInterface(gb, &IID_IMediaEvent, (void **)&me) == S_OK && me != NULL, "QI IMediaEvent");
    if (mc && me) {
        hr = IMediaControl_Run(mc);
        CHECK(SUCCEEDED(hr), "IMediaControl::Run = 0x%08lx", (unsigned long)hr);

        HANDLE th = CreateThread(NULL, 0, stop_graph_thread, mc, 0, NULL);
        CHECK(th != NULL, "CreateThread(stop_graph_thread)");
        if (th) {
            ULONGLONG t0 = GetTickCount64();
            LONG ev_code = -1;
            hr = IMediaEvent_WaitForCompletion(me, INFINITE, &ev_code);
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(hr == E_ABORT, "WaitForCompletion(INFINITE) after Stop() = 0x%08lx (want E_ABORT)", (unsigned long)hr);
            CHECK(dt < 3000, "WaitForCompletion unblocked promptly (%llu ms)", (unsigned long long)dt);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
        }
    }
    if (me) IMediaEvent_Release(me);
    if (mc) IMediaControl_Release(mc);
    IGraphBuilder_Release(gb);
}

int main(void)
{
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx = 0x%08lx", (unsigned long)co);

    test_wasapi_min_period_44100();
    test_dsound_8bit_silence();
    test_winmm_probes_and_midi_wrap();
    test_winmm_timer_period_ref();
    test_xaudio2_and_suspend_stress();
    test_media_foundation();
    test_dshow_wait_stop();

    if (SUCCEEDED(co)) CoUninitialize();
    if (fails) {
        printf("WAVE_1169 FAILED: %d/%d checks failed\n", fails, checks);
        return 1;
    }
    printf("WAVE_1169 OK (%d checks)\n", checks);
    return 0;
}
