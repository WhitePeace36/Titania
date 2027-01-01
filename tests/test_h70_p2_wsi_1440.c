/*
 * Regression test for Hunt 70 Domain-4 P2 findings H70-WSI-01 through H70-WSI-07 (dual-arch x64 + i386):
 *   1. H70-WSI-01 (src/audio_pw.cpp, src/audio.cpp): WASAPI endpoint enumeration/IDs + Ambisonics
 *      IAudioClient2 render path (AudioClient::out_write amb_out_ try_vec_grow).
 *   2. H70-WSI-02 (src/xaudio2.cpp, src/xaudio2_voice.cpp, src/xaudio2_internal.h): XAudio2 2.9
 *      engine callbacks (cbs + pass_cbs), multi-stage submixes (sorted_subs + subs + order),
 *      source/master voices with XAPO FX chains, processing passes, and voice destruction
 *      (detach_voice_resources single MasterClient + guarded fx_out).
 *   3. H70-WSI-03 (src/dsound.cpp): DirectSound >4 simultaneous non-overlapping Lock regions
 *      (region_push_extra_ms) + wrap-around Lock/Unlock + DMO FX Play (play_dmos_and_unlock_ms).
 *   4. H70-WSI-04 (src/user32_rawinput.cpp, src/user32_rawpads.cpp): RegisterRawInputDevices,
 *      GetRegisteredRawInputDevices (count-only, insufficient, full copy), RIDEV_DEVNOTIFY
 *      (raw_pads_known), DirectInput Acquire/Unacquire (tt_user_dinput_raw_input -> raw_apply_entry),
 *      and target DestroyWindow (rawinput_window_destroyed -> raw_apply_entry).
 *   5. H70-WSI-05 (src/d3dkmt.cpp): D3DKMTCreateSynchronizationObject2 + D3DKMTShareObjects with
 *      long (>40 char, non-SSO) mixed-case name + D3DKMTOpenSyncObjectNtHandleFromName case-insensitive
 *      lookup (kmt_lookup_named_bundle_ci try_str_reserve).
 *   6. H70-WSI-06 (src/ddraw.cpp): DirectDraw primary surface rapid <4ms damage bursts exercising
 *      deferred-present flusher() thread (jobs try_vec_grow / 1-by-1 fallback).
 *   7. H70-WSI-07 (src/winmm_mci.cpp): MCI open new waveaudio + WAV + MIDI (with SysEx) under
 *      cmd_lock (d->fmt try_vec_grow), brief waveaudio record (rec_thread try_vec_grow), and
 *      MCI_ALL_DEVICE_ID stop all / close all (ids.v try_vec_grow).
 */
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <xaudio2.h>
#include <xapo.h>
#include <dsound.h>
#include <ddraw.h>
#include <dinput.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks;
static volatile LONG g_fails;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static LRESULT CALLBACK h70_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static HWND make_window(const wchar_t *cls, const wchar_t *title, int w, int h)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h70_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    RegisterClassW(&wc);
    return CreateWindowExW(0, cls, title, WS_POPUP, 0, 0, w, h, NULL, NULL, wc.hInstance, NULL);
}

/* =========================================================================
 * 1. H70-WSI-01: WASAPI endpoints + Ambisonics out_write (amb_out_ guard)
 * ========================================================================= */
#ifndef AMBISONICS_PARAM_VERSION_1
#define AMBISONICS_PARAM_VERSION_1 1
#endif

static void test_h70_wsi_01_audio(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                  &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=0x%08lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint render hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        LPWSTR id = NULL;
        hr = IMMDevice_GetId(dev, &id);
        CHECK(hr == S_OK && id != NULL && wcsncmp(id, L"{0.0.0.00000000}.{", 18) == 0,
              "render endpoint id hr=0x%08lx", (unsigned long)hr);
        if (id) CoTaskMemFree(id);

        IAudioClient2 *ac2 = NULL;
        hr = IMMDevice_Activate(dev, &IID_IAudioClient2, CLSCTX_ALL, NULL, (void **)&ac2);
        CHECK(hr == S_OK && ac2 != NULL, "Activate IAudioClient2 hr=0x%08lx", (unsigned long)hr);
        if (ac2) {
            AudioClientProperties props = { sizeof props, FALSE, AudioCategory_GameMedia, AUDCLNT_STREAMOPTIONS_AMBISONICS };
            CHECK(IAudioClient2_SetClientProperties(ac2, &props) == S_OK, "SetClientProperties ambisonics");
            WAVEFORMATEXTENSIBLE wf;
            memset(&wf, 0, sizeof wf);
            wf.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
            wf.Format.nChannels = 4;
            wf.Format.nSamplesPerSec = 48000;
            wf.Format.wBitsPerSample = 32;
            wf.Format.nBlockAlign = 16;
            wf.Format.nAvgBytesPerSec = 48000 * 16;
            wf.Format.cbSize = 22;
            wf.Samples.wValidBitsPerSample = 32;
            static const GUID kFloat = { 3, 0, 0x10, { 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71 } };
            wf.SubFormat = kFloat;
            hr = IAudioClient2_Initialize(ac2, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, &wf.Format, NULL);
            CHECK(hr == S_OK, "IAudioClient2 Initialize ambisonics hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                IAudioAmbisonicsControl *amb = NULL;
                IAudioRenderClient *rc = NULL;
                hr = IAudioClient2_GetService(ac2, &IID_IAudioAmbisonicsControl, (void **)&amb);
                CHECK(hr == S_OK && amb != NULL, "GetService IAudioAmbisonicsControl hr=0x%08lx", (unsigned long)hr);
                if (amb) {
                    UINT32 map[4] = { 0, 1, 2, 3 };
                    AMBISONICS_PARAMS ap = {
                        sizeof ap, AMBISONICS_PARAM_VERSION_1, AMBISONICS_TYPE_FULL3D,
                        AMBISONICS_CHANNEL_ORDERING_ACN, AMBISONICS_NORMALIZATION_SN3D, 1, 4, map
                    };
                    CHECK(IAudioAmbisonicsControl_SetData(amb, &ap, sizeof ap) == S_OK, "Ambisonics SetData");
                    IAudioAmbisonicsControl_Release(amb);
                }
                hr = IAudioClient2_GetService(ac2, &IID_IAudioRenderClient, (void **)&rc);
                CHECK(hr == S_OK && rc != NULL, "GetService IAudioRenderClient hr=0x%08lx", (unsigned long)hr);
                if (rc) {
                    BYTE *buf = NULL;
                    if (IAudioRenderClient_GetBuffer(rc, 960, &buf) == S_OK && buf) {
                        float *f = (float *)buf;
                        for (UINT32 i = 0; i < 960; i++) {
                            f[i * 4 + 0] = 0.25f;
                            f[i * 4 + 1] = 0.1f;
                            f[i * 4 + 2] = 0.0f;
                            f[i * 4 + 3] = 0.0f;
                        }
                        CHECK(IAudioRenderClient_ReleaseBuffer(rc, 960, 0) == S_OK, "Ambisonics ReleaseBuffer");
                    }
                    CHECK(IAudioClient2_Start(ac2) == S_OK, "Ambisonics Start");
                    Sleep(40);
                    CHECK(IAudioClient2_Stop(ac2) == S_OK, "Ambisonics Stop");
                    IAudioRenderClient_Release(rc);
                }
            }
            IAudioClient2_Release(ac2);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* =========================================================================
 * 2. H70-WSI-02: XAudio2 engine callbacks, multi-stage submixes, FX, destroy
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_XAudio2Create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);

typedef struct {
    IXAudio2EngineCallback iface;
    volatile LONG starts;
    volatile LONG ends;
} Xa2EngCb;

static void WINAPI cb_pass_start(IXAudio2EngineCallback *This)
{
    InterlockedIncrement(&((Xa2EngCb *)This)->starts);
}
static void WINAPI cb_pass_end(IXAudio2EngineCallback *This)
{
    InterlockedIncrement(&((Xa2EngCb *)This)->ends);
}
static void WINAPI cb_crit_err(IXAudio2EngineCallback *This, HRESULT err)
{
    (void)This; (void)err;
}
static IXAudio2EngineCallbackVtbl g_eng_cb_vtbl = { cb_pass_start, cb_pass_end, cb_crit_err };

typedef struct {
    IXAPO iface;
    volatile LONG locks;
    volatile LONG procs;
} DummyXapo;

static HRESULT WINAPI dx_qi(IXAPO *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dx_ref(IXAPO *This) { (void)This; return 1; }
static HRESULT WINAPI dx_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)This;
    *p = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof **p);
    memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = 1;
    (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI dx_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{ (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI dx_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI dx_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI dx_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in,
                              UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{ (void)ni; (void)in; (void)no; (void)out; InterlockedIncrement(&((DummyXapo *)This)->locks); return S_OK; }
static void WINAPI dx_unlock(IXAPO *This) { InterlockedDecrement(&((DummyXapo *)This)->locks); }
static void WINAPI dx_proc(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                           UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    (void)ni; (void)no; (void)en;
    InterlockedIncrement(&((DummyXapo *)This)->procs);
    out->ValidFrameCount = in->ValidFrameCount;
    out->BufferFlags = in->BufferFlags;
}
static UINT32 WINAPI dx_calc(IXAPO *This, UINT32 n) { (void)This; return n; }
static IXAPOVtbl g_dx_vtbl = { dx_qi, dx_ref, dx_ref, dx_props, dx_fmt, dx_fmt, dx_init, dx_reset, dx_lock, dx_unlock, dx_proc, dx_calc, dx_calc };

static void test_h70_wsi_02_xaudio2(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibrary xaudio2_9.dll");
    if (!mod) return;
    pfn_XAudio2Create pCreate = (pfn_XAudio2Create)GetProcAddress(mod, "XAudio2Create");
    CHECK(pCreate != NULL, "GetProcAddress XAudio2Create");
    if (!pCreate) { FreeLibrary(mod); return; }

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (!xa) { FreeLibrary(mod); return; }

    /* Register 4 engine callbacks (exercises cbs + pass_cbs pre-reservation) */
    Xa2EngCb cbs[4];
    for (int i = 0; i < 4; i++) {
        cbs[i].iface.lpVtbl = &g_eng_cb_vtbl;
        cbs[i].starts = 0;
        cbs[i].ends = 0;
        CHECK(IXAudio2_RegisterForCallbacks(xa, &cbs[i].iface) == S_OK, "RegisterForCallbacks[%d]", i);
    }

    DummyXapo mfx = { { &g_dx_vtbl }, 0, 0 };
    XAPO_REGISTRATION_PROPERTIES *unused_p = NULL; (void)unused_p;
    XAUDIO2_EFFECT_DESCRIPTOR mdesc = { (IUnknown *)&mfx.iface, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN mchain = { 1, &mdesc };
    IXAudio2MasteringVoice *mv = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, &mchain, AudioCategory_GameEffects);
    CHECK(hr == S_OK && mv != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);

    /* Create 6 submix voices across multiple stages (exercises sorted_subs + subs + order) */
    IXAudio2SubmixVoice *subs[6] = { 0 };
    for (int i = 0; i < 6; i++) {
        hr = IXAudio2_CreateSubmixVoice(xa, &subs[i], 2, 48000, 0, (UINT32)(5 - i), NULL, NULL);
        CHECK(hr == S_OK && subs[i] != NULL, "CreateSubmixVoice[%d] hr=0x%08lx", i, (unsigned long)hr);
    }

    /* Create 4 source voices with XAPO FX chain (exercises order + detach_voice_resources fx_out) */
    DummyXapo sfx = { { &g_dx_vtbl }, 0, 0 };
    XAUDIO2_EFFECT_DESCRIPTOR sdesc = { (IUnknown *)&sfx.iface, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN schain = { 1, &sdesc };
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;
    static short silence[960 * 2];
    IXAudio2SourceVoice *srcs[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)subs[i] };
        XAUDIO2_VOICE_SENDS sends = { 1, &sd };
        hr = IXAudio2_CreateSourceVoice(xa, &srcs[i], &wf, 0, 2.0f, NULL, subs[i] ? &sends : NULL, &schain);
        CHECK(hr == S_OK && srcs[i] != NULL, "CreateSourceVoice[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (srcs[i]) {
            XAUDIO2_BUFFER buf;
            memset(&buf, 0, sizeof buf);
            buf.AudioBytes = sizeof silence;
            buf.pAudioData = (const BYTE *)silence;
            CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(srcs[i], &buf, NULL) == S_OK, "SubmitSourceBuffer[%d]", i);
            CHECK(IXAudio2SourceVoice_Start(srcs[i], 0, XAUDIO2_COMMIT_NOW) == S_OK, "Start source[%d]", i);
        }
    }

    CHECK(IXAudio2_StartEngine(xa) == S_OK, "StartEngine");
    for (int t = 0; t < 40 && cbs[0].ends < 2; t++) Sleep(10);
    CHECK(cbs[0].starts >= 1 && cbs[0].ends >= 1, "XAudio2 engine pass callbacks ran (%ld/%ld)",
          (long)cbs[0].starts, (long)cbs[0].ends);
    CHECK(cbs[3].ends >= 1, "XAudio2 4th engine callback ran (%ld)", (long)cbs[3].ends);
    CHECK(mfx.procs >= 1, "Master XAPO processed (%ld)", (long)mfx.procs);

    for (int i = 0; i < 4; i++) if (srcs[i]) IXAudio2SourceVoice_DestroyVoice(srcs[i]);
    for (int i = 0; i < 6; i++) if (subs[i]) IXAudio2SubmixVoice_DestroyVoice(subs[i]);
    if (mv) IXAudio2MasteringVoice_DestroyVoice(mv);
    CHECK(mfx.locks == 0 && sfx.locks == 0, "XAPOs unlocked cleanly on DestroyVoice (%ld/%ld)",
          (long)mfx.locks, (long)sfx.locks);

    for (int i = 0; i < 4; i++) IXAudio2_UnregisterForCallbacks(xa, &cbs[i].iface);
    IXAudio2_Release(xa);
    FreeLibrary(mod);
}

/* =========================================================================
 * 3. H70-WSI-03: DirectSound >4 Lock regions + wrap lock + FX Play
 * ========================================================================= */
static void test_h70_wsi_03_dsound(HWND hwnd)
{
    IDirectSound8 *ds = NULL;
    HRESULT hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (!ds) return;
    CHECK(IDirectSound8_SetCooperativeLevel(ds, hwnd, DSSCL_PRIORITY) == DS_OK, "DS SetCooperativeLevel");

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 44100;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 44100 * 4;

    DSBUFFERDESC desc;
    memset(&desc, 0, sizeof desc);
    desc.dwSize = sizeof desc;
    desc.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
    desc.dwBufferBytes = 44100 * 4;
    desc.lpwfxFormat = &wf;

    IDirectSoundBuffer *buf = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &desc, &buf, NULL);
    CHECK(hr == DS_OK && buf != NULL, "DS CreateSoundBuffer hr=0x%08lx", (unsigned long)hr);
    if (buf) {
        /* 6 simultaneous non-overlapping locks (4 inline + 2 extra_regions) plus wrap-around (2 more extra_regions) */
        void *p1[7] = { 0 }, *p2[7] = { 0 };
        DWORD n1[7] = { 0 }, n2[7] = { 0 };
        for (int i = 0; i < 6; i++) {
            hr = IDirectSoundBuffer_Lock(buf, (DWORD)(1024 + i * 2048), 1024, &p1[i], &n1[i], &p2[i], &n2[i], 0);
            CHECK(hr == DS_OK && p1[i] != NULL && n1[i] == 1024 && p2[i] == NULL && n2[i] == 0,
                  "DS Lock[%d] hr=0x%08lx", i, (unsigned long)hr);
        }
        /* Wrap-around lock at end of buffer -> pushes both tail and head pieces into extra_regions */
        hr = IDirectSoundBuffer_Lock(buf, desc.dwBufferBytes - 512, 1024, &p1[6], &n1[6], &p2[6], &n2[6], 0);
        CHECK(hr == DS_OK && p1[6] != NULL && n1[6] == 512 && p2[6] != NULL && n2[6] == 512,
              "DS wrap Lock hr=0x%08lx n1=%lu n2=%lu", (unsigned long)hr, (unsigned long)n1[6], (unsigned long)n2[6]);

        /* Overlapping lock against extra_regions must fail with DSERR_INVALIDPARAM */
        void *op1 = NULL, *op2 = NULL;
        DWORD on1 = 0, on2 = 0;
        hr = IDirectSoundBuffer_Lock(buf, 1024 + 5 * 2048 + 16, 64, &op1, &on1, &op2, &on2, 0);
        CHECK(hr == DSERR_INVALIDPARAM && op1 == NULL && on1 == 0, "DS overlap extra_regions hr=0x%08lx", (unsigned long)hr);

        /* Unlock all 7 locks cleanly */
        for (int i = 0; i < 7; i++) {
            if (p1[i]) {
                hr = IDirectSoundBuffer_Unlock(buf, p1[i], n1[i], p2[i], n2[i]);
                CHECK(hr == DS_OK, "DS Unlock[%d] hr=0x%08lx", i, (unsigned long)hr);
            }
        }

        /* Attach DSFX and Play/Stop to exercise play_dmos_and_unlock_ms */
        IDirectSoundBuffer8 *buf8 = NULL;
        hr = IDirectSoundBuffer_QueryInterface(buf, &IID_IDirectSoundBuffer8, (void **)&buf8);
        CHECK(hr == DS_OK && buf8 != NULL, "QI IDirectSoundBuffer8 hr=0x%08lx", (unsigned long)hr);
        if (buf8) {
            DSEFFECTDESC fx;
            memset(&fx, 0, sizeof fx);
            fx.dwSize = sizeof fx;
            fx.guidDSFXClass = GUID_DSFX_STANDARD_CHORUS;
            DWORD res = 0;
            hr = IDirectSoundBuffer8_SetFX(buf8, 1, &fx, &res);
            CHECK(hr == DS_OK, "DS SetFX chorus hr=0x%08lx res=%lu", (unsigned long)hr, (unsigned long)res);
            CHECK(IDirectSoundBuffer8_Play(buf8, 0, 0, 0) == DS_OK, "DS Play with FX");
            Sleep(15);
            CHECK(IDirectSoundBuffer8_Stop(buf8) == DS_OK, "DS Stop with FX");
            IDirectSoundBuffer8_Release(buf8);
        }
        IDirectSoundBuffer_Release(buf);
    }
    IDirectSound8_Release(ds);
}

/* =========================================================================
 * 4. H70-WSI-04: User32 RawInput & RawPads locked vector guards
 * ========================================================================= */
static void test_h70_wsi_04_rawinput(void)
{
    HWND target = make_window(L"H70RawWnd", L"H70Raw", 64, 64);
    CHECK(target != NULL, "CreateWindowW rawinput target");
    if (!target) return;

    /* Register mouse, keyboard, gamepad, joystick with RIDEV_DEVNOTIFY (exercises raw_pads_known) */
    RAWINPUTDEVICE devs[4] = {
        { 1, 2, RIDEV_DEVNOTIFY, target },
        { 1, 6, RIDEV_DEVNOTIFY, target },
        { 1, 4, RIDEV_DEVNOTIFY, target },
        { 1, 5, RIDEV_DEVNOTIFY, target },
    };
    CHECK(RegisterRawInputDevices(devs, 4, sizeof devs[0]) != FALSE, "RegisterRawInputDevices 4");

    /* GetRegisteredRawInputDevices: count-only (NULL), insufficient buffer, full copy */
    UINT n = 0;
    CHECK(GetRegisteredRawInputDevices(NULL, &n, sizeof devs[0]) == 0 && n >= 4,
          "GetRegisteredRawInputDevices count-only n=%u", n);
    RAWINPUTDEVICE out[8];
    UINT small_n = 2;
    SetLastError(0);
    CHECK(GetRegisteredRawInputDevices(out, &small_n, sizeof out[0]) == (UINT)-1 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && small_n >= 4,
          "GetRegisteredRawInputDevices small_n=%u err=%lu", small_n, (unsigned long)GetLastError());
    UINT full_n = 8;
    UINT got = GetRegisteredRawInputDevices(out, &full_n, sizeof out[0]);
    CHECK(got >= 4 && got == small_n, "GetRegisteredRawInputDevices full got=%u", got);

    /* DirectInput8 Acquire/Unacquire exercises tt_user_dinput_raw_input -> raw_apply_entry */
    IDirectInput8W *di = NULL;
    if (DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL) == DI_OK && di) {
        IDirectInputDevice8W *kbd = NULL;
        if (di->lpVtbl->CreateDevice(di, &GUID_SysKeyboard, &kbd, NULL) == DI_OK && kbd) {
            CHECK(kbd->lpVtbl->SetDataFormat(kbd, &c_dfDIKeyboard) == DI_OK, "DI kbd SetDataFormat");
            CHECK(kbd->lpVtbl->SetCooperativeLevel(kbd, target, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK,
                  "DI kbd SetCooperativeLevel");
            CHECK(kbd->lpVtbl->Acquire(kbd) == DI_OK, "DI kbd Acquire");
            CHECK(kbd->lpVtbl->Unacquire(kbd) == DI_OK, "DI kbd Unacquire");
            kbd->lpVtbl->Release(kbd);
        }
        di->lpVtbl->Release(di);
    }

    /* Destroying target exercises rawinput_window_destroyed -> raw_apply_entry */
    CHECK(DestroyWindow(target) != FALSE, "DestroyWindow rawinput target");
    n = 0;
    CHECK(GetRegisteredRawInputDevices(NULL, &n, sizeof devs[0]) == 0 && n == 0,
          "GetRegisteredRawInputDevices after DestroyWindow n=%u", n);
}

/* =========================================================================
 * 5. H70-WSI-05: D3DKMT case-insensitive non-SSO named bundle lookup
 * ========================================================================= */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } KMT_UNICODE_STRING;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    KMT_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} KMT_OBJECT_ATTRIBUTES;
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags, hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCHRONIZATIONOBJECTINFO2;
typedef struct {
    UINT hDevice;
    KMT_SYNCHRONIZATIONOBJECTINFO2 Info;
    UINT hSyncObject;
} KMT_CREATESYNCHRONIZATIONOBJECT2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNCHRONIZATIONOBJECT;
typedef struct {
    DWORD dwDesiredAccess;
    void *pObjAttrib;
    HANDLE hNtHandle;
} KMT_OPENNTHANDLEFROMNAME;

typedef LONG (WINAPI *pfn_EnumAdapters)(KMT_ENUMADAPTERS *);
typedef LONG (WINAPI *pfn_CloseAdapter)(const KMT_CLOSEADAPTER *);
typedef LONG (WINAPI *pfn_CreateDevice)(KMT_CREATEDEVICE *);
typedef LONG (WINAPI *pfn_DestroyDevice)(const KMT_DESTROYDEVICE *);
typedef LONG (WINAPI *pfn_CreateSync2)(KMT_CREATESYNCHRONIZATIONOBJECT2 *);
typedef LONG (WINAPI *pfn_DestroySync)(const KMT_DESTROYSYNCHRONIZATIONOBJECT *);
typedef LONG (WINAPI *pfn_ShareObjects)(UINT, const UINT *, KMT_OBJECT_ATTRIBUTES *, DWORD, HANDLE *);
typedef LONG (WINAPI *pfn_OpenSyncNtFromName)(KMT_OPENNTHANDLEFROMNAME *);

static void test_h70_wsi_05_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary gdi32.dll");
    if (!gdi) return;

    pfn_EnumAdapters pEnum = (pfn_EnumAdapters)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    pfn_CloseAdapter pClose = (pfn_CloseAdapter)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    pfn_CreateDevice pCrDev = (pfn_CreateDevice)GetProcAddress(gdi, "D3DKMTCreateDevice");
    pfn_DestroyDevice pDsDev = (pfn_DestroyDevice)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    pfn_CreateSync2 pCrSync = (pfn_CreateSync2)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    pfn_DestroySync pDsSync = (pfn_DestroySync)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    pfn_ShareObjects pShare = (pfn_ShareObjects)GetProcAddress(gdi, "D3DKMTShareObjects");
    pfn_OpenSyncNtFromName pOpenName = (pfn_OpenSyncNtFromName)GetProcAddress(gdi, "D3DKMTOpenSyncObjectNtHandleFromName");
    CHECK(pEnum && pClose && pCrDev && pDsDev && pCrSync && pDsSync && pShare && pOpenName,
          "D3DKMT exports present");
    if (!pEnum || !pClose || !pCrDev || !pDsDev || !pCrSync || !pDsSync || !pShare || !pOpenName) return;

    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof ea);
    if (pEnum(&ea) != 0 || ea.NumAdapters == 0) return;
    UINT adapter = ea.Adapters[0].hAdapter;
    for (ULONG i = 1; i < ea.NumAdapters; i++) {
        KMT_CLOSEADAPTER ca = { ea.Adapters[i].hAdapter };
        pClose(&ca);
    }

    KMT_CREATEDEVICE cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = adapter;
    LONG st = pCrDev(&cd);
    CHECK(st == 0 && cd.hDevice != 0, "D3DKMTCreateDevice st=0x%08lx", (unsigned long)st);
    if (st == 0 && cd.hDevice) {
        KMT_CREATESYNCHRONIZATIONOBJECT2 cs;
        memset(&cs, 0, sizeof cs);
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
        cs.Info.Flags = 0x00000001u | 0x00000002u; /* Shared | NtSecuritySharing */
        cs.Info.MonitoredFence.InitialFenceValue = 42;
        st = pCrSync(&cs);
        CHECK(st == 0 && cs.hSyncObject != 0, "D3DKMTCreateSynchronizationObject2 st=0x%08lx", (unsigned long)st);
        if (st == 0 && cs.hSyncObject) {
            /* >40 char mixed-case name (guaranteed non-SSO) */
            static WCHAR wMixed[] = L"\\BaseNamedObjects\\TitaniaH70P2Wsi_NonSsoMixedCaseSyncName_0123456789";
            static WCHAR wLower[] = L"\\BaseNamedObjects\\titaniah70p2wsi_nonssomixedcasesyncname_0123456789";
            KMT_UNICODE_STRING uMixed = { (USHORT)(wcslen(wMixed) * sizeof(WCHAR)), (USHORT)((wcslen(wMixed) + 1) * sizeof(WCHAR)), wMixed };
            KMT_OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &uMixed, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
            HANDLE hShared = NULL;
            st = pShare(1, &cs.hSyncObject, &oa, GENERIC_ALL, &hShared);
            CHECK(st == 0 && hShared != NULL, "D3DKMTShareObjects named st=0x%08lx", (unsigned long)st);
            if (st == 0 && hShared) {
                /* Different casing forces named_ci_map lookup -> kmt_lookup_named_bundle_ci:2581 */
                KMT_UNICODE_STRING uLower = { (USHORT)(wcslen(wLower) * sizeof(WCHAR)), (USHORT)((wcslen(wLower) + 1) * sizeof(WCHAR)), wLower };
                KMT_OBJECT_ATTRIBUTES oa2 = { sizeof oa2, NULL, &uLower, 0x40, NULL, NULL };
                KMT_OPENNTHANDLEFROMNAME on;
                memset(&on, 0, sizeof on);
                on.dwDesiredAccess = GENERIC_ALL;
                on.pObjAttrib = &oa2;
                st = pOpenName(&on);
                CHECK(st == 0 && on.hNtHandle != NULL,
                      "D3DKMTOpenSyncObjectNtHandleFromName CI lookup st=0x%08lx", (unsigned long)st);
                if (on.hNtHandle) CloseHandle(on.hNtHandle);
                CloseHandle(hShared);
            }
            KMT_DESTROYSYNCHRONIZATIONOBJECT ds = { cs.hSyncObject };
            pDsSync(&ds);
        }
        KMT_DESTROYDEVICE dd = { cd.hDevice };
        pDsDev(&dd);
    }
    KMT_CLOSEADAPTER ca = { adapter };
    pClose(&ca);
}

/* =========================================================================
 * 6. H70-WSI-06: DirectDraw deferred-present flusher() burst
 * ========================================================================= */
static void test_h70_wsi_06_ddraw(HWND hwnd)
{
    IDirectDraw7 *dd = NULL;
    HRESULT hr = DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd != NULL, "DirectDrawCreateEx hr=0x%08lx", (unsigned long)hr);
    if (!dd) return;

    hr = IDirectDraw7_SetCooperativeLevel(dd, hwnd, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "DD SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS;
    sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;

    IDirectDrawSurface7 *prim = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &sd, &prim, NULL);
    CHECK(hr == DD_OK && prim != NULL, "DD CreateSurface primary hr=0x%08lx", (unsigned long)hr);
    if (prim) {
        /* Rapid back-to-back Lock/Unlock bursts within <4ms trigger flusher() thread */
        for (int i = 0; i < 8; i++) {
            DDSURFACEDESC2 lsd;
            memset(&lsd, 0, sizeof lsd);
            lsd.dwSize = sizeof lsd;
            RECT rc = { 0, 0, 16, 16 };
            hr = IDirectDrawSurface7_Lock(prim, &rc, &lsd, DDLOCK_WAIT, NULL);
            CHECK(hr == DD_OK && lsd.lpSurface != NULL, "DD primary Lock[%d] hr=0x%08lx", i, (unsigned long)hr);
            if (hr == DD_OK) {
                memset(lsd.lpSurface, 0x20 + i, 16);
                CHECK(IDirectDrawSurface7_Unlock(prim, &rc) == DD_OK, "DD primary Unlock[%d]", i);
            }
        }
        Sleep(25); /* let deferred-present flusher wake and run PresentJobs */
        IDirectDrawSurface7_Release(prim);
    }
    IDirectDraw7_Release(dd);
}

/* =========================================================================
 * 7. H70-WSI-07: WinMM MCI fmt/rec_buf/MCI_ALL_DEVICE_ID guards
 * ========================================================================= */
static int write_file_bytes(const char *path, const void *data, DWORD n)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(f, data, n, &w, NULL);
    CloseHandle(f);
    return ok && w == n;
}

static void test_h70_wsi_07_mci(void)
{
    char tmpdir[MAX_PATH], wav_path[MAX_PATH], mid_path[MAX_PATH], cmd[512], out[128];
    DWORD n = GetTempPathA(sizeof tmpdir, tmpdir);
    if (!n || n >= sizeof tmpdir - 32) strcpy(tmpdir, ".\\");
    snprintf(wav_path, sizeof wav_path, "%sh70_wsi_test_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
    snprintf(mid_path, sizeof mid_path, "%sh70_wsi_test_%lu.mid", tmpdir, (unsigned long)GetCurrentProcessId());

    /* Minimal valid WAV file (exercises load_wave d->fmt try_vec_grow) */
    {
        BYTE wav[44 + 320];
        memset(wav, 0, sizeof wav);
        DWORD riff = sizeof(wav) - 8, fmt_sz = 16, rate = 8000, avg = 16000, data_sz = 320;
        WORD pcm = 1, ch = 1, align = 2, bits = 16;
        memcpy(wav, "RIFF", 4); memcpy(wav + 4, &riff, 4); memcpy(wav + 8, "WAVEfmt ", 8);
        memcpy(wav + 16, &fmt_sz, 4); memcpy(wav + 20, &pcm, 2); memcpy(wav + 22, &ch, 2);
        memcpy(wav + 24, &rate, 4); memcpy(wav + 28, &avg, 4); memcpy(wav + 32, &align, 2);
        memcpy(wav + 34, &bits, 2); memcpy(wav + 36, "data", 4); memcpy(wav + 40, &data_sz, 4);
        if (!write_file_bytes(wav_path, wav, sizeof wav)) {
            snprintf(wav_path, sizeof wav_path, "Z:\\tmp\\h70_wsi_test_%lu.wav", (unsigned long)GetCurrentProcessId());
            snprintf(mid_path, sizeof mid_path, "Z:\\tmp\\h70_wsi_test_%lu.mid", (unsigned long)GetCurrentProcessId());
            CHECK(write_file_bytes(wav_path, wav, sizeof wav), "write temp wav %s", wav_path);
        }
    }
    /* Minimal valid MIDI file with SysEx event (exercises load_midi e.sysex try_vec_grow) */
    {
        static const BYTE mid[] = {
            'M', 'T', 'h', 'd', 0, 0, 0, 6, 0, 0, 0, 1, 0, 96,
            'M', 'T', 'r', 'k', 0, 0, 0, 16,
            0x00, 0xF0, 0x05, 0x7E, 0x7F, 0x09, 0x01, 0xF7,
            0x00, 0x90, 0x3C, 0x40,
            0x60, 0xFF, 0x2F, 0x00
        };
        CHECK(write_file_bytes(mid_path, mid, sizeof mid), "write temp mid %s", mid_path);
    }

    /* Open multiple "new" waveaudio devices (exercises do_open:2146 d->fmt.assign under cmd_lock) */
    CHECK(mciSendStringA("open new type waveaudio alias h70_rec1", out, sizeof out, NULL) == 0, "MCI open new 1");
    CHECK(mciSendStringA("open new type waveaudio alias h70_rec2", out, sizeof out, NULL) == 0, "MCI open new 2");

    /* Open WAV + MIDI files */
    snprintf(cmd, sizeof cmd, "open \"%s\" type waveaudio alias h70_wav", wav_path);
    CHECK(mciSendStringA(cmd, out, sizeof out, NULL) == 0, "MCI open wav");
    snprintf(cmd, sizeof cmd, "open \"%s\" type sequencer alias h70_mid", mid_path);
    CHECK(mciSendStringA(cmd, out, sizeof out, NULL) == 0, "MCI open mid");

    /* Brief record on new waveaudio device (exercises rec_thread rec_buf try_vec_grow if waveIn opens) */
    MCIERROR rr = mciSendStringA("record h70_rec1", out, sizeof out, NULL);
    if (rr == 0) {
        Sleep(35);
        CHECK(mciSendStringA("stop h70_rec1", out, sizeof out, NULL) == 0, "MCI stop rec1");
    }

    /* MCI_ALL_DEVICE_ID stop all / close all (exercises ids.v try_vec_grow under cmd_lock) */
    CHECK(mciSendStringA("stop all", out, sizeof out, NULL) == 0, "MCI stop all");
    CHECK(mciSendStringA("close all", out, sizeof out, NULL) == 0, "MCI close all");

    DeleteFileA(wav_path);
    DeleteFileA(mid_path);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    HWND hwnd = make_window(L"H70MainWnd", L"H70", 64, 64);
    CHECK(hwnd != NULL, "CreateWindowW main");

    test_h70_wsi_01_audio();
    test_h70_wsi_02_xaudio2();
    if (hwnd) test_h70_wsi_03_dsound(hwnd);
    test_h70_wsi_04_rawinput();
    test_h70_wsi_05_d3dkmt();
    if (hwnd) test_h70_wsi_06_ddraw(hwnd);
    test_h70_wsi_07_mci();

    if (hwnd) DestroyWindow(hwnd);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H70_P2_WSI_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    printf("TEST_H70_P2_WSI_1440 FAIL (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
