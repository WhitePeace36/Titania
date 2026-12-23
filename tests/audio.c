/* WASAPI: enumerate endpoints, read properties, play a 440 Hz tone event-driven and timer-driven,
 * check clock and padding behaviour and the main error codes; capture (a test source fed with a
 * 1 kHz tone) and loopback capture; endpoint volume on the server with change notifications;
 * sessions (shared session volume, session events); endpoint and session meters; device hotplug notifications.
 * With TITANIA_TEST_DEVICES=1 the runner provides "TitaniaTestSink", "TitaniaTestMic" and a hotplug
 * sink (tests/audio_devices.sh); otherwise those parts run on whatever endpoints exist. */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <psapi.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <functiondiscoverykeys_devpkey.h>
#include <avrt.h>
#include <endpointvolume.h>
#include <audiopolicy.h>
#include <devicetopology.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

static const GUID SUBTYPE_FLOAT = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static int ok = 1;
#define NULL_REF HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER)
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)
static double phase;

static void fill(BYTE *p, UINT32 frames, const WAVEFORMATEX *wf, int is_float) {
    for (UINT32 i = 0; i < frames; i++) {
        double s = 0.4 * sin(phase); phase += 2 * M_PI * 440.0 / wf->nSamplesPerSec;
        for (int c = 0; c < wf->nChannels; c++) {
            if (is_float) ((float *)p)[i * wf->nChannels + c] = (float)s;
            else ((short *)p)[i * wf->nChannels + c] = (short)(s * 32767);
        }
    }
}

/* ------------------------------------------------------------------ helpers */
static const GUID test_ctx = { 0x1234abcd, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static int devices_mode;   /* the runner set up the test sink, mic and hotplug sink */

static IMMDevice *find_endpoint(IMMDeviceEnumerator *en, EDataFlow flow, DWORD mask, const WCHAR *name)
{
    IMMDeviceCollection *col; UINT n = 0; IMMDevice *found = NULL;
    if (IMMDeviceEnumerator_EnumAudioEndpoints(en, flow, mask, &col) != S_OK) return NULL;
    IMMDeviceCollection_GetCount(col, &n);
    for (UINT i = 0; i < n && !found; i++) {
        IMMDevice *d; IPropertyStore *ps; PROPVARIANT pv; PropVariantInit(&pv);
        if (IMMDeviceCollection_Item(col, i, &d) != S_OK) continue;
        IMMDevice_OpenPropertyStore(d, STGM_READ, &ps);
        IPropertyStore_GetValue(ps, &PKEY_Device_DeviceDesc, &pv);
        if (pv.vt == VT_LPWSTR && !wcscmp(pv.pwszVal, name)) found = d;
        else {
            PropVariantClear(&pv);
            IPropertyStore_GetValue(ps, &PKEY_Device_FriendlyName, &pv);
            if (pv.vt == VT_LPWSTR && !wcscmp(pv.pwszVal, name)) found = d; else IMMDevice_Release(d);
        }
        PropVariantClear(&pv); IPropertyStore_Release(ps);
    }
    IMMDeviceCollection_Release(col);
    return found;
}
/* share of the energy at frequency f (Goertzel), 1.0 for a pure tone */
static double tone_ratio(const float *x, int n, int stride, double f, double rate)
{
    double k = 2 * cos(2 * M_PI * f / rate), s1 = 0, s2 = 0, e = 0;
    for (int i = 0; i < n; i++) { double v = x[i * stride], s0 = v + k * s1 - s2; s2 = s1; s1 = s0; e += v * v; }
    if (e <= 0) return 0;
    return (s1 * s1 + s2 * s2 - k * s1 * s2) / (e * n / 2);
}
static double rms(const float *x, int n, int stride) { double e = 0; for (int i = 0; i < n; i++) e += x[i * stride] * x[i * stride]; return n ? sqrt(e / n) : 0; }
static void touch(const char *f) { HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }

/* ---- IAudioEndpointVolumeCallback */
typedef struct { IAudioEndpointVolumeCallback iface; LONG refs; volatile LONG count, external; float last, ext_level; GUID ctx; BOOL muted; UINT ch; HANDLE ev; } VolCb;
static HRESULT STDMETHODCALLTYPE vcb_qi(IAudioEndpointVolumeCallback *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAudioEndpointVolumeCallback)) { *out = This; IAudioEndpointVolumeCallback_AddRef(This); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE vcb_addref(IAudioEndpointVolumeCallback *This) { return InterlockedIncrement(&((VolCb *)This)->refs); }
static ULONG STDMETHODCALLTYPE vcb_release(IAudioEndpointVolumeCallback *This) { return InterlockedDecrement(&((VolCb *)This)->refs); }
static HRESULT STDMETHODCALLTYPE vcb_notify(IAudioEndpointVolumeCallback *This, PAUDIO_VOLUME_NOTIFICATION_DATA d)
{
    VolCb *c = (VolCb *)This;
    c->last = d->fMasterVolume; c->ctx = d->guidEventContext; c->muted = d->bMuted; c->ch = d->nChannels;
    if (IsEqualGUID(&d->guidEventContext, &GUID_NULL)) { c->ext_level = d->fMasterVolume; InterlockedIncrement(&c->external); }
    InterlockedIncrement(&c->count);
    SetEvent(c->ev);
    return S_OK;
}
static IAudioEndpointVolumeCallbackVtbl vcb_vtbl = { vcb_qi, vcb_addref, vcb_release, vcb_notify };

/* ---- IMMNotificationClient */
typedef struct { IMMNotificationClient iface; LONG refs; volatile LONG added, notpresent; WCHAR added_id[128], gone_id[128]; } NotifCb;
static HRESULT STDMETHODCALLTYPE ncb_qi(IMMNotificationClient *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMMNotificationClient)) { *out = This; IMMNotificationClient_AddRef(This); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ncb_addref(IMMNotificationClient *This) { return InterlockedIncrement(&((NotifCb *)This)->refs); }
static ULONG STDMETHODCALLTYPE ncb_release(IMMNotificationClient *This) { return InterlockedDecrement(&((NotifCb *)This)->refs); }
static HRESULT STDMETHODCALLTYPE ncb_state(IMMNotificationClient *This, LPCWSTR id, DWORD st)
{
    NotifCb *c = (NotifCb *)This;
    if (st == DEVICE_STATE_NOTPRESENT) { lstrcpynW(c->gone_id, id, 128); InterlockedIncrement(&c->notpresent); }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ncb_added(IMMNotificationClient *This, LPCWSTR id) { NotifCb *c = (NotifCb *)This; lstrcpynW(c->added_id, id, 128); InterlockedIncrement(&c->added); return S_OK; }
static HRESULT STDMETHODCALLTYPE ncb_removed(IMMNotificationClient *This, LPCWSTR id) { (void)This; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE ncb_default(IMMNotificationClient *This, EDataFlow f, ERole r, LPCWSTR id) { (void)This; (void)f; (void)r; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE ncb_prop(IMMNotificationClient *This, LPCWSTR id, const PROPERTYKEY k) { (void)This; (void)id; (void)k; return S_OK; }
static IMMNotificationClientVtbl ncb_vtbl = { ncb_qi, ncb_addref, ncb_release, ncb_state, ncb_added, ncb_removed, ncb_default, ncb_prop };

/* ---- IAudioSessionEvents */
typedef struct { IAudioSessionEvents iface; LONG refs; volatile LONG vol_events, state_events, name_events, chan_events; float vol; BOOL mute; GUID ctx;
                 AudioSessionState state; WCHAR name[64]; DWORD changed_channel; } SessCb;
static HRESULT STDMETHODCALLTYPE scb_qi(IAudioSessionEvents *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAudioSessionEvents)) { *out = This; IAudioSessionEvents_AddRef(This); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE scb_addref(IAudioSessionEvents *This) { return InterlockedIncrement(&((SessCb *)This)->refs); }
static ULONG STDMETHODCALLTYPE scb_release(IAudioSessionEvents *This) { return InterlockedDecrement(&((SessCb *)This)->refs); }
static HRESULT STDMETHODCALLTYPE scb_name(IAudioSessionEvents *This, LPCWSTR n, LPCGUID ctx)
{ SessCb *c = (SessCb *)This; lstrcpynW(c->name, n, 64); c->ctx = *ctx; InterlockedIncrement(&c->name_events); return S_OK; }
static HRESULT STDMETHODCALLTYPE scb_icon(IAudioSessionEvents *This, LPCWSTR p, LPCGUID ctx) { (void)This; (void)p; (void)ctx; return S_OK; }
static HRESULT STDMETHODCALLTYPE scb_vol(IAudioSessionEvents *This, float v, BOOL m, LPCGUID ctx)
{ SessCb *c = (SessCb *)This; c->vol = v; c->mute = m; c->ctx = *ctx; InterlockedIncrement(&c->vol_events); return S_OK; }
static HRESULT STDMETHODCALLTYPE scb_chan(IAudioSessionEvents *This, DWORD n, float *v, DWORD changed, LPCGUID ctx)
{ SessCb *c = (SessCb *)This; (void)n; (void)v; c->changed_channel = changed; c->ctx = *ctx; InterlockedIncrement(&c->chan_events); return S_OK; }
static HRESULT STDMETHODCALLTYPE scb_group(IAudioSessionEvents *This, LPCGUID g, LPCGUID ctx) { (void)This; (void)g; (void)ctx; return S_OK; }
static HRESULT STDMETHODCALLTYPE scb_state(IAudioSessionEvents *This, AudioSessionState st)
{ SessCb *c = (SessCb *)This; c->state = st; InterlockedIncrement(&c->state_events); return S_OK; }
static HRESULT STDMETHODCALLTYPE scb_disc(IAudioSessionEvents *This, AudioSessionDisconnectReason r) { (void)This; (void)r; return S_OK; }
static IAudioSessionEventsVtbl scb_vtbl = { scb_qi, scb_addref, scb_release, scb_name, scb_icon, scb_vol, scb_chan, scb_group, scb_state, scb_disc };

static int wait_count(volatile LONG *c, LONG n, DWORD ms) { DWORD t0 = GetTickCount(); while (*c < n && GetTickCount() - t0 < ms) Sleep(5); return *c >= n; }

/* ------------------------------------------------------------------ IAudioEndpointVolume */
static VolCb vcb;
static void test_endpoint_volume(IMMDevice *dev, int real)
{
    IAudioEndpointVolume *ev = NULL;
    HRESULT hr = IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev);
    CHECK(hr == S_OK && ev, "Activate IAudioEndpointVolume hr=%lx", hr);
    if (!ev) return;
    IAudioEndpointVolumeEx *evx = NULL;
    CHECK(IAudioEndpointVolume_QueryInterface(ev, &IID_IAudioEndpointVolumeEx, (void **)&evx) == S_OK, "QI IAudioEndpointVolumeEx");
    UINT ch = 0;
    CHECK(IAudioEndpointVolume_GetChannelCount(ev, NULL) == E_POINTER, "GetChannelCount(NULL)");
    CHECK(IAudioEndpointVolume_GetChannelCount(ev, &ch) == S_OK && ch >= 1 && ch <= 8, "GetChannelCount %u", ch);
    float mn, mx, inc, orig, v, db;
    CHECK(IAudioEndpointVolume_GetVolumeRange(ev, &mn, NULL, NULL) == E_POINTER, "GetVolumeRange(NULL)");
    CHECK(IAudioEndpointVolume_GetVolumeRange(ev, &mn, &mx, &inc) == S_OK && mn < mx && mx == 0.0f && inc > 0, "GetVolumeRange %f %f %f", mn, mx, inc);
    if (evx) {
        float a, b, c;
        CHECK(IAudioEndpointVolumeEx_GetVolumeRangeChannel(evx, 0, &a, &b, &c) == S_OK && a == mn && b == mx, "GetVolumeRangeChannel(0)");
        CHECK(IAudioEndpointVolumeEx_GetVolumeRangeChannel(evx, ch, &a, &b, &c) == E_INVALIDARG, "GetVolumeRangeChannel(out of range)");
        IAudioEndpointVolumeEx_Release(evx);
    }
    DWORD hw = 99;
    CHECK(IAudioEndpointVolume_QueryHardwareSupport(ev, NULL) == E_POINTER, "QueryHardwareSupport(NULL)");
    CHECK(IAudioEndpointVolume_QueryHardwareSupport(ev, &hw) == S_OK && hw == (real ? 3u : 0u), "QueryHardwareSupport %#lx", hw);
    IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &orig);

    vcb.iface.lpVtbl = &vcb_vtbl; vcb.refs = 1; vcb.ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IAudioEndpointVolume_RegisterControlChangeNotify(ev, NULL) == E_POINTER, "RegisterControlChangeNotify(NULL)");
    CHECK(IAudioEndpointVolume_RegisterControlChangeNotify(ev, &vcb.iface) == S_OK, "RegisterControlChangeNotify");

    /* scalar */
    CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 1.5f, NULL) == E_INVALIDARG, "SetMasterVolumeLevelScalar(1.5)");
    CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, -0.1f, NULL) == E_INVALIDARG, "SetMasterVolumeLevelScalar(-0.1)");
    CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, NULL) == E_POINTER, "GetMasterVolumeLevelScalar(NULL)");
    IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 1.0f, NULL);
    /* Regression: right after a change, the server's report of the previous change must not undo it */
    CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.5f, &test_ctx) == S_OK, "SetMasterVolumeLevelScalar(0.5)");
    CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &v) == S_OK && fabsf(v - 0.5f) < 0.001f, "scalar read back %f", v);
    DWORD t0 = GetTickCount();
    while (!(IsEqualGUID(&vcb.ctx, &test_ctx) && fabsf(vcb.last - 0.5f) < 0.001f) && GetTickCount() - t0 < 2000) Sleep(5);
    CHECK(IsEqualGUID(&vcb.ctx, &test_ctx) && fabsf(vcb.last - 0.5f) < 0.001f && vcb.ch == ch, "OnNotify data: level %f ch %u", vcb.last, vcb.ch);
    Sleep(300);
    CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &v) == S_OK && fabsf(v - 0.5f) < 0.001f, "scalar still 0.5 after the server reported: %f", v);
    CHECK(fabsf(vcb.last - 0.5f) < 0.001f, "no late notification of the old level: %f", vcb.last);
    LONG before;
    /* dB: the server's software volume curve, scalar 0.5 = 60*log10(0.5) dB */
    CHECK(IAudioEndpointVolume_GetMasterVolumeLevel(ev, &db) == S_OK && fabsf(db - 60 * log10f(0.5f)) < 0.1f, "dB at scalar 0.5: %f", db);
    CHECK(IAudioEndpointVolume_GetMasterVolumeLevel(ev, NULL) == E_POINTER, "GetMasterVolumeLevel(NULL)");
    CHECK(IAudioEndpointVolume_SetMasterVolumeLevel(ev, mn - inc, NULL) == E_INVALIDARG, "SetMasterVolumeLevel below range");
    CHECK(IAudioEndpointVolume_SetMasterVolumeLevel(ev, 1.0f, NULL) == E_INVALIDARG, "SetMasterVolumeLevel above 0 dB");
    CHECK(IAudioEndpointVolume_SetMasterVolumeLevel(ev, -12.0f, &test_ctx) == S_OK, "SetMasterVolumeLevel(-12)");
    CHECK(IAudioEndpointVolume_GetMasterVolumeLevel(ev, &db) == S_OK && fabsf(db + 12.0f) < 0.05f, "dB read back %f", db);
    /* no change: no notification */
    Sleep(100);
    before = vcb.count;
    IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &v);
    CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, v, &test_ctx) == S_OK, "SetMasterVolumeLevelScalar(same)");
    Sleep(100);
    CHECK(vcb.count == before, "no OnNotify when nothing changes");
    /* channels */
    CHECK(IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, ch, 0.5f, NULL) == E_INVALIDARG, "SetChannelVolumeLevelScalar(out of range)");
    CHECK(IAudioEndpointVolume_GetChannelVolumeLevelScalar(ev, ch, &v) == E_INVALIDARG, "GetChannelVolumeLevelScalar(out of range)");
    CHECK(IAudioEndpointVolume_GetChannelVolumeLevelScalar(ev, 0, NULL) == E_POINTER, "GetChannelVolumeLevelScalar(NULL)");
    CHECK(IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, 0, 1.01f, NULL) == E_INVALIDARG, "SetChannelVolumeLevelScalar(1.01)");
    CHECK(IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, 0, 0.25f, &test_ctx) == S_OK, "SetChannelVolumeLevelScalar(0, 0.25)");
    CHECK(IAudioEndpointVolume_GetChannelVolumeLevelScalar(ev, 0, &v) == S_OK && fabsf(v - 0.25f) < 0.001f, "channel 0 read back %f", v);
    CHECK(IAudioEndpointVolume_SetChannelVolumeLevel(ev, 0, -6.0f, NULL) == S_OK && IAudioEndpointVolume_GetChannelVolumeLevel(ev, 0, &db) == S_OK &&
          fabsf(db + 6.0f) < 0.05f, "channel dB read back %f", db);
    CHECK(IAudioEndpointVolume_SetChannelVolumeLevel(ev, 0, 3.0f, NULL) == E_INVALIDARG, "SetChannelVolumeLevel above range");
    CHECK(IAudioEndpointVolume_GetChannelVolumeLevel(ev, ch, &db) == E_INVALIDARG, "GetChannelVolumeLevel(out of range)");
    if (ch >= 2) {   /* the master level is the loudest channel; scaling it keeps the balance */
        IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, 0, 0.4f, NULL);
        IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, 1, 0.8f, NULL);
        IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &v);
        CHECK(fabsf(v - 0.8f) < 0.001f, "master = loudest channel: %f", v);
        IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.4f, NULL);
        float c0, c1;
        IAudioEndpointVolume_GetChannelVolumeLevelScalar(ev, 0, &c0); IAudioEndpointVolume_GetChannelVolumeLevelScalar(ev, 1, &c1);
        CHECK(fabsf(c0 - 0.2f) < 0.002f && fabsf(c1 - 0.4f) < 0.002f, "balance kept: %f %f", c0, c1);
    }
    /* mute */
    BOOL m = 5;
    CHECK(IAudioEndpointVolume_GetMute(ev, NULL) == E_POINTER, "GetMute(NULL)");
    IAudioEndpointVolume_SetMute(ev, FALSE, NULL);
    CHECK(IAudioEndpointVolume_SetMute(ev, FALSE, NULL) == S_FALSE, "SetMute(FALSE) unchanged -> S_FALSE");
    before = vcb.count;
    CHECK(IAudioEndpointVolume_SetMute(ev, TRUE, &test_ctx) == S_OK && IAudioEndpointVolume_GetMute(ev, &m) == S_OK && m == TRUE, "SetMute(TRUE)");
    CHECK(wait_count(&vcb.count, before + 1, 2000) && vcb.muted, "OnNotify after SetMute");
    CHECK(IAudioEndpointVolume_SetMute(ev, TRUE, NULL) == S_FALSE, "SetMute(TRUE) again -> S_FALSE");
    /* Regression: mute on and off back to back left a PipeWire source muted (pipewire-pulse compares a
     * request with the state the node last reported). test_capture() below hears the tone only if the
     * test source really is unmuted again. */
    CHECK(IAudioEndpointVolume_SetMute(ev, FALSE, NULL) == S_OK, "SetMute(FALSE)");
    /* steps */
    UINT step = 0, steps = 0;
    CHECK(IAudioEndpointVolume_GetVolumeStepInfo(ev, NULL, NULL) == E_POINTER, "GetVolumeStepInfo(NULL, NULL)");
    IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.5f, NULL);
    IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, 0, 0.5f, NULL);
    CHECK(IAudioEndpointVolume_GetVolumeStepInfo(ev, &step, &steps) == S_OK && steps == 101 && step == 50, "GetVolumeStepInfo %u/%u", step, steps);
    CHECK(IAudioEndpointVolume_VolumeStepUp(ev, NULL) == S_OK && IAudioEndpointVolume_GetVolumeStepInfo(ev, &step, NULL) == S_OK && step == 51, "VolumeStepUp -> %u", step);
    CHECK(IAudioEndpointVolume_VolumeStepDown(ev, NULL) == S_OK && IAudioEndpointVolume_VolumeStepDown(ev, NULL) == S_OK &&
          IAudioEndpointVolume_GetVolumeStepInfo(ev, &step, NULL) == S_OK && step == 49, "VolumeStepDown -> %u", step);
    IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 1.0f, NULL);
    CHECK(IAudioEndpointVolume_VolumeStepUp(ev, NULL) == S_OK && IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &v) == S_OK && v == 1.0f,
          "VolumeStepUp at the top stays at 1.0");
    for (UINT c = 0; c < ch; c++) IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, c, 1.0f, NULL);
    CHECK(IAudioEndpointVolume_UnregisterControlChangeNotify(ev, NULL) == E_POINTER, "UnregisterControlChangeNotify(NULL)");
    if (!real) {   /* on the runner's test sink the callback stays: the end of the test checks an external change */
        IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, orig, NULL);
        CHECK(IAudioEndpointVolume_UnregisterControlChangeNotify(ev, &vcb.iface) == S_OK, "UnregisterControlChangeNotify");
        CHECK(IAudioEndpointVolume_UnregisterControlChangeNotify(ev, &vcb.iface) == E_INVALIDARG, "UnregisterControlChangeNotify twice");
    }
    IAudioEndpointVolume_Release(ev);
}

/* ------------------------------------------------------------------ sessions */
static void test_sessions(IMMDevice *dev)
{
    IAudioSessionManager2 *sm = NULL;
    HRESULT hr = IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm);
    CHECK(hr == S_OK && sm, "Activate IAudioSessionManager2 hr=%lx", hr);
    if (!sm) return;
    IAudioClient *ac = NULL;
    IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, &wf, NULL) == S_OK, "session stream Initialize");
    ISimpleAudioVolume *sv_stream = NULL, *sv_mgr = NULL, *sv_other = NULL;
    CHECK(IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&sv_stream) == S_OK, "GetService(ISimpleAudioVolume)");
    CHECK(IAudioSessionManager2_GetSimpleAudioVolume(sm, NULL, FALSE, NULL) == E_POINTER, "GetSimpleAudioVolume(NULL out)");
    CHECK(IAudioSessionManager2_GetSimpleAudioVolume(sm, NULL, FALSE, &sv_mgr) == S_OK, "GetSimpleAudioVolume(default session)");
    GUID other = test_ctx;
    CHECK(IAudioSessionManager2_GetSimpleAudioVolume(sm, &other, FALSE, &sv_other) == S_OK, "GetSimpleAudioVolume(other session)");
    float v = 0;
    /* one session, one volume: the stream's ISimpleAudioVolume and the manager's are the same control */
    CHECK(ISimpleAudioVolume_SetMasterVolume(sv_mgr, 0.25f, NULL) == S_OK, "session SetMasterVolume");
    CHECK(ISimpleAudioVolume_GetMasterVolume(sv_stream, &v) == S_OK && v == 0.25f, "stream sees the session volume: %f", v);
    CHECK(ISimpleAudioVolume_GetMasterVolume(sv_other, &v) == S_OK && v == 1.0f, "another session is independent: %f", v);
    CHECK(ISimpleAudioVolume_SetMasterVolume(sv_stream, 1.1f, NULL) == E_INVALIDARG, "SetMasterVolume(1.1)");
    /* the session interfaces answer NULL pointers like the RPC proxies they are on Windows (Wine's render.c) */
    CHECK(ISimpleAudioVolume_GetMasterVolume(sv_stream, NULL) == NULL_REF, "GetMasterVolume(NULL)");

    IAudioSessionControl *sc = NULL; IAudioSessionControl2 *sc2 = NULL;
    CHECK(IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, NULL) == E_POINTER, "GetAudioSessionControl(NULL out)");
    CHECK(IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, &sc) == S_OK, "GetAudioSessionControl");
    CHECK(IAudioSessionControl_QueryInterface(sc, &IID_IAudioSessionControl2, (void **)&sc2) == S_OK, "QI IAudioSessionControl2");
    DWORD pid = 0;
    CHECK(IAudioSessionControl2_GetProcessId(sc2, &pid) == S_OK && pid == GetCurrentProcessId(), "GetProcessId %lu", pid);
    CHECK(IAudioSessionControl2_GetProcessId(sc2, NULL) == E_POINTER, "GetProcessId(NULL)");
    CHECK(IAudioSessionControl2_IsSystemSoundsSession(sc2) == S_FALSE, "IsSystemSoundsSession");
    LPWSTR sid = NULL, iid = NULL;
    CHECK(IAudioSessionControl2_GetSessionIdentifier(sc2, &sid) == S_OK && sid && wcschr(sid, L'|'), "GetSessionIdentifier %ls", sid ? sid : L"-");
    CHECK(IAudioSessionControl2_GetSessionInstanceIdentifier(sc2, &iid) == S_OK && iid && sid && wcscmp(sid, iid), "GetSessionInstanceIdentifier");
    CHECK(IAudioSessionControl2_GetSessionIdentifier(sc2, NULL) == E_POINTER, "GetSessionIdentifier(NULL)");
    CoTaskMemFree(sid); CoTaskMemFree(iid);
    AudioSessionState st = 9;
    CHECK(IAudioSessionControl_GetState(sc, &st) == S_OK && st == AudioSessionStateInactive, "session inactive before Start: %d", st);
    CHECK(IAudioSessionControl_GetState(sc, NULL) == NULL_REF, "GetState(NULL)");

    static SessCb scb;
    scb.iface.lpVtbl = &scb_vtbl; scb.refs = 1;
    CHECK(IAudioSessionControl_RegisterAudioSessionNotification(sc, NULL) == E_POINTER, "RegisterAudioSessionNotification(NULL)");
    CHECK(IAudioSessionControl_RegisterAudioSessionNotification(sc, &scb.iface) == S_OK, "RegisterAudioSessionNotification");
    CHECK(ISimpleAudioVolume_SetMasterVolume(sv_stream, 0.5f, &test_ctx) == S_OK, "SetMasterVolume(0.5)");
    CHECK(wait_count(&scb.vol_events, 1, 2000) && scb.vol == 0.5f && !scb.mute && IsEqualGUID(&scb.ctx, &test_ctx), "OnSimpleVolumeChanged %f", scb.vol);
    CHECK(ISimpleAudioVolume_SetMute(sv_mgr, TRUE, NULL) == S_OK && wait_count(&scb.vol_events, 2, 2000) && scb.mute, "OnSimpleVolumeChanged(mute)");
    BOOL mute = FALSE;
    CHECK(ISimpleAudioVolume_GetMute(sv_stream, &mute) == S_OK && mute, "stream sees the session mute");
    ISimpleAudioVolume_SetMute(sv_mgr, FALSE, NULL);
    CHECK(IAudioSessionControl_SetDisplayName(sc, L"Titania test", &test_ctx) == S_OK && wait_count(&scb.name_events, 1, 2000) &&
          !wcscmp(scb.name, L"Titania test"), "OnDisplayNameChanged");
    LPWSTR name = NULL;
    CHECK(IAudioSessionControl_GetDisplayName(sc, &name) == S_OK && name && !wcscmp(name, L"Titania test"), "GetDisplayName");
    CoTaskMemFree(name);
    CHECK(IAudioSessionControl_SetDisplayName(sc, NULL, NULL) == NULL_REF, "SetDisplayName(NULL)");
    GUID gp_in = test_ctx, gp_out = { 0 };
    CHECK(IAudioSessionControl_SetGroupingParam(sc, &gp_in, NULL) == S_OK && IAudioSessionControl_GetGroupingParam(sc, &gp_out) == S_OK && IsEqualGUID(&gp_in, &gp_out),
          "Set/GetGroupingParam");
    CHECK(IAudioSessionControl_GetGroupingParam(sc, NULL) == NULL_REF, "GetGroupingParam(NULL)");

    IChannelAudioVolume *cv = NULL; UINT32 n = 0;
    CHECK(IAudioClient_GetService(ac, &IID_IChannelAudioVolume, (void **)&cv) == S_OK, "GetService(IChannelAudioVolume)");
    CHECK(IChannelAudioVolume_GetChannelCount(cv, &n) == S_OK && n == 2, "IChannelAudioVolume channels %u", n);
    CHECK(IChannelAudioVolume_SetChannelVolume(cv, 2, 0.5f, NULL) == E_INVALIDARG, "IChannelAudioVolume out of range");
    CHECK(IChannelAudioVolume_SetChannelVolume(cv, 1, 2.0f, NULL) == E_INVALIDARG, "IChannelAudioVolume level 2.0");
    CHECK(IChannelAudioVolume_SetChannelVolume(cv, 1, 0.75f, &test_ctx) == S_OK && wait_count(&scb.chan_events, 1, 2000) && scb.changed_channel == 1,
          "OnChannelVolumeChanged");
    float all[2] = { 0, 0 };
    CHECK(IChannelAudioVolume_GetAllVolumes(cv, 2, all) == S_OK && all[0] == 1.0f && all[1] == 0.75f, "GetAllVolumes %f %f", all[0], all[1]);
    CHECK(IChannelAudioVolume_GetAllVolumes(cv, 3, all) == E_INVALIDARG, "GetAllVolumes(wrong count)");
    all[1] = 1.0f;
    CHECK(IChannelAudioVolume_SetAllVolumes(cv, 2, all, NULL) == S_OK, "SetAllVolumes");
    IChannelAudioVolume_Release(cv);

    /* the state follows the session's streams */
    LONG se = scb.state_events;
    IAudioClient_Start(ac);
    CHECK(wait_count(&scb.state_events, se + 1, 2000) && scb.state == AudioSessionStateActive, "OnStateChanged(active)");
    CHECK(IAudioSessionControl_GetState(sc, &st) == S_OK && st == AudioSessionStateActive, "GetState active");
    IAudioClient_Stop(ac);
    CHECK(wait_count(&scb.state_events, se + 2, 2000) && scb.state == AudioSessionStateInactive, "OnStateChanged(inactive)");

    IAudioSessionEnumerator *se_enum = NULL; int count = 0;
    CHECK(IAudioSessionManager2_GetSessionEnumerator(sm, &se_enum) == S_OK && IAudioSessionEnumerator_GetCount(se_enum, &count) == S_OK && count >= 2,
          "GetSessionEnumerator count %d", count);
    IAudioSessionControl *sc_e = NULL;
    CHECK(IAudioSessionEnumerator_GetSession(se_enum, count, &sc_e) == E_INVALIDARG, "GetSession out of range");
    CHECK(IAudioSessionEnumerator_GetSession(se_enum, 0, &sc_e) == S_OK && sc_e, "GetSession(0)");
    if (sc_e) IAudioSessionControl_Release(sc_e);
    IAudioSessionEnumerator_Release(se_enum);

    CHECK(IAudioSessionControl_UnregisterAudioSessionNotification(sc, &scb.iface) == S_OK, "UnregisterAudioSessionNotification");
    CHECK(IAudioSessionControl_UnregisterAudioSessionNotification(sc, &scb.iface) == E_NOTFOUND, "UnregisterAudioSessionNotification twice");
    CHECK(scb.refs == 1, "session events released after Unregister (refs %ld)", scb.refs);
    ISimpleAudioVolume_SetMasterVolume(sv_mgr, 1.0f, NULL);
    IAudioSessionControl2_Release(sc2); IAudioSessionControl_Release(sc);
    ISimpleAudioVolume_Release(sv_stream); ISimpleAudioVolume_Release(sv_mgr); ISimpleAudioVolume_Release(sv_other);
    IAudioClient_Release(ac);
    IAudioSessionManager2_Release(sm);
}

/* ------------------------------------------------------------------ capture */
/* reads the available packets the way the SDK samples do; appends float frames to out */
static int pkt_n, pkt_discont_first, pkt_discont_later;   /* DATA_DISCONTINUITY on the first / a later packet read */
static int read_packets(IAudioCaptureClient *cc, float *out, int max_frames, int ch, int check_api, UINT64 *expect)
{
    int got = 0;
    UINT32 next = 0;
    while (IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next) {
        BYTE *data = NULL; UINT32 frames = 0; DWORD flags = 0; UINT64 pos = 0, qpc = 0;
        HRESULT hr = IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, &pos, &qpc);
        if (hr != S_OK) { CHECK(0, "capture GetBuffer hr=%lx", hr); return got; }
        {   /* the packet's QPC position: when its first frame was recorded, on QueryPerformanceCounter's clock
             * (also after the host was suspended; bug: CLOCK_MONOTONIC, behind QPC by the suspended time) */
            LARGE_INTEGER now; QueryPerformanceCounter(&now);
            CHECK(qpc <= (UINT64)now.QuadPart && (UINT64)now.QuadPart - qpc < 50000000, "capture QPC position %llu, QPC now %lld", (unsigned long long)qpc, now.QuadPart);
        }
        CHECK(frames == next, "GetBuffer frames %u != GetNextPacketSize %u", frames, next);
        if (flags & AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY) { if (pkt_n) pkt_discont_later = 1; else pkt_discont_first = 1; }
        pkt_n++;
        if (*expect != (UINT64)-1 && !(flags & AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY))
            CHECK(pos == *expect, "device position %llu, expected %llu", (unsigned long long)pos, (unsigned long long)*expect);
        if (check_api) {
            check_api = 0;
            BYTE *d2 = (void *)1; UINT32 f2 = 7; DWORD fl2 = 0xdead; UINT64 p2 = 5, q2 = 6;
            CHECK(IAudioCaptureClient_GetBuffer(cc, &d2, &f2, &fl2, &p2, &q2) == AUDCLNT_E_OUT_OF_ORDER && !d2 && fl2 == 0xdead && p2 == 5,
                  "second GetBuffer -> AUDCLNT_E_OUT_OF_ORDER");
            CHECK(IAudioCaptureClient_ReleaseBuffer(cc, 0) == S_OK, "ReleaseBuffer(0) keeps the packet");
            CHECK(IAudioCaptureClient_ReleaseBuffer(cc, 0) == S_OK, "ReleaseBuffer(0) again");
            CHECK(IAudioCaptureClient_ReleaseBuffer(cc, frames) == AUDCLNT_E_OUT_OF_ORDER, "ReleaseBuffer without GetBuffer");
            CHECK(IAudioCaptureClient_GetBuffer(cc, &d2, &f2, &fl2, &p2, &q2) == S_OK && f2 == frames && p2 == pos && q2 == qpc && fl2 == flags,
                  "the kept packet comes back unchanged");
            CHECK(IAudioCaptureClient_ReleaseBuffer(cc, frames - 1) == AUDCLNT_E_INVALID_SIZE, "ReleaseBuffer(part of a packet)");
            data = d2;
        }
        if (out && got + (int)frames <= max_frames) {
            memcpy(out + (size_t)got * ch, data, (size_t)frames * ch * sizeof(float));
            got += frames;
        }
        CHECK(IAudioCaptureClient_ReleaseBuffer(cc, frames) == S_OK, "capture ReleaseBuffer");
        *expect = pos + frames;
    }
    return got;
}

/* a 1 kHz tone from the runner's test source, event-driven, in the mix format */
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
#define IAudioMeterInformation_GetMeteringChannelCount(p, a) (p)->lpVtbl->GetMeteringChannelCount(p, a)
#define IAudioMeterInformation_GetChannelsPeakValues(p, a, b) (p)->lpVtbl->GetChannelsPeakValues(p, a, b)
#define IAudioMeterInformation_QueryHardwareSupport(p, a) (p)->lpVtbl->QueryHardwareSupport(p, a)

/* ---- IAudioMeterInformation: the endpoint's and a session's peaks of this process's streams */
static const GUID meter_session = { 0x5ee7e7e7, 0x1234, 0x4321, { 9, 8, 7, 6, 5, 4, 3, 2 } };
static void meter_fill(IAudioClient *ac, IAudioRenderClient *rc, double *ph)
{
    UINT32 size = 0, pad = 0;
    BYTE *p;
    IAudioClient_GetBufferSize(ac, &size);
    IAudioClient_GetCurrentPadding(ac, &pad);
    if (size - pad && IAudioRenderClient_GetBuffer(rc, size - pad, &p) == S_OK) {
        float *f = (float *)p;
        for (UINT32 i = 0; i < size - pad; i++, *ph += 2 * M_PI * 440 / 48000) { f[2 * i] = (float)(0.5 * sin(*ph)); f[2 * i + 1] = (float)(0.25 * sin(*ph)); }
        IAudioRenderClient_ReleaseBuffer(rc, size - pad, 0);
    }
}
static void meter_run(IAudioClient *ac, IAudioRenderClient *rc, double *ph, DWORD ms)
{
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < ms) { meter_fill(ac, rc, ph); Sleep(10); }
}
static void test_meter(IMMDevice *dev, IMMDevice *mic)
{
    IAudioMeterInformation *m = NULL, *sm = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&m) == S_OK && m, "Activate(IAudioMeterInformation)");
    if (!m) return;
    UINT n = 0;
    float pk = -1, pks[8] = { -1, -1 };
    DWORD hw = 7;
    CHECK(IAudioMeterInformation_GetMeteringChannelCount(m, NULL) == E_POINTER, "GetMeteringChannelCount(NULL)");
    CHECK(IAudioMeterInformation_GetMeteringChannelCount(m, &n) == S_OK && n >= 1 && n <= 8, "GetMeteringChannelCount %u", n);
    CHECK(IAudioMeterInformation_GetPeakValue(m, NULL) == E_POINTER, "GetPeakValue(NULL)");
    CHECK(IAudioMeterInformation_QueryHardwareSupport(m, NULL) == E_POINTER, "meter QueryHardwareSupport(NULL)");
    CHECK(IAudioMeterInformation_QueryHardwareSupport(m, &hw) == S_OK && hw == 0, "meter QueryHardwareSupport: software (%lu)", hw);
    CHECK(IAudioMeterInformation_GetChannelsPeakValues(m, n, NULL) == E_POINTER, "GetChannelsPeakValues(NULL)");
    CHECK(IAudioMeterInformation_GetChannelsPeakValues(m, n + 1, pks) == E_INVALIDARG, "GetChannelsPeakValues(wrong count)");
    Sleep(100);
    CHECK(IAudioMeterInformation_GetPeakValue(m, &pk) == S_OK && pk == 0.0f, "the meter reads 0 while nothing plays (%f)", pk);
    /* a stream in its own session: left 0.5, right 0.25 */
    IAudioClient *ac = NULL;
    IAudioRenderClient *rc = NULL;
    WAVEFORMATEX f = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    double ph = 0;
    IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    CHECK(ac && IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, &f, &meter_session) == S_OK, "meter stream Initialize");
    if (!ac || IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) != S_OK) { if (ac) IAudioClient_Release(ac); IAudioMeterInformation_Release(m); return; }
    meter_fill(ac, rc, &ph);
    IAudioClient_Start(ac);
    meter_run(ac, rc, &ph, 200);
    CHECK(IAudioMeterInformation_GetPeakValue(m, &pk) == S_OK && fabsf(pk - 0.5f) < 0.02f, "the meter has the stream's peak (%f)", pk);
    CHECK(IAudioMeterInformation_GetChannelsPeakValues(m, n, pks) == S_OK, "GetChannelsPeakValues");
    if (n >= 2) CHECK(fabsf(pks[0] - 0.5f) < 0.02f && fabsf(pks[1] - 0.25f) < 0.02f, "per-channel peaks %f %f", pks[0], pks[1]);
    /* the session's meter, through its IAudioSessionControl; another session's stays silent */
    IAudioSessionManager2 *mgr = NULL;
    IAudioSessionControl *ctl = NULL, *other = NULL;
    IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&mgr);
    if (mgr) {
        IAudioSessionManager2_GetAudioSessionControl(mgr, &meter_session, 0, &ctl);
        IAudioSessionManager2_GetAudioSessionControl(mgr, &test_ctx, 0, &other);
    }
    CHECK(ctl && IAudioSessionControl_QueryInterface(ctl, &IID_IAudioMeterInformation, (void **)&sm) == S_OK && sm, "session meter");
    if (sm) {
        CHECK(IAudioMeterInformation_GetPeakValue(sm, &pk) == S_OK && fabsf(pk - 0.5f) < 0.02f, "the session meter has the peak (%f)", pk);
        IAudioMeterInformation *om = NULL;
        if (other && IAudioSessionControl_QueryInterface(other, &IID_IAudioMeterInformation, (void **)&om) == S_OK) {
            CHECK(IAudioMeterInformation_GetPeakValue(om, &pk) == S_OK && pk == 0.0f, "another session's meter is silent (%f)", pk);
            IAudioMeterInformation_Release(om);
        }
    }
    /* meters follow the volume: half the session volume, half the peak */
    ISimpleAudioVolume *sv = NULL;
    IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&sv);
    if (sv) {
        ISimpleAudioVolume_SetMasterVolume(sv, 0.5f, NULL);
        meter_run(ac, rc, &ph, 150);
        CHECK(IAudioMeterInformation_GetPeakValue(m, &pk) == S_OK && fabsf(pk - 0.25f) < 0.02f, "the meter is after the session volume (%f)", pk);
        ISimpleAudioVolume_SetMasterVolume(sv, 1.0f, NULL);
        ISimpleAudioVolume_Release(sv);
    }
    /* short-lived meters (Activate, GetPeakValue, Release: how programs poll) read the peaks too (bug: with no
     * meter alive between two polls nothing was measured, and every new meter read 0) */
    if (sm) { IAudioMeterInformation_Release(sm); sm = NULL; }
    IAudioMeterInformation_Release(m); m = NULL;
    meter_run(ac, rc, &ph, 200);   /* no meter exists now: longer than the peaks' 100 ms window */
    {
        int polled = 0;
        float last = -1;
        for (int i = 0; i < 5; i++) {
            IAudioMeterInformation *pm = NULL;
            if (IMMDevice_Activate(dev, &IID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&pm) != S_OK || !pm) break;
            HRESULT hr = IAudioMeterInformation_GetPeakValue(pm, &last);
            IAudioMeterInformation_Release(pm);
            if (hr == S_OK && fabsf(last - 0.5f) < 0.02f) polled++;
            meter_run(ac, rc, &ph, 150);
        }
        CHECK(polled == 5, "short-lived meters read the stream's peak (%d of 5, last %f)", polled, last);
    }
    CHECK(IMMDevice_Activate(dev, &IID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&m) == S_OK && m, "Activate(IAudioMeterInformation) again");
    if (!m) { IAudioClient_Stop(ac); IAudioRenderClient_Release(rc); IAudioClient_Release(ac); return; }
    /* stopped: back to 0 */
    IAudioClient_Stop(ac);
    Sleep(150);
    CHECK(IAudioMeterInformation_GetPeakValue(m, &pk) == S_OK && pk == 0.0f, "the meter falls to 0 when the stream stops (%f)", pk);
    if (sm) IAudioMeterInformation_Release(sm);
    if (ctl) IAudioSessionControl_Release(ctl);
    if (other) IAudioSessionControl_Release(other);
    if (mgr) IAudioSessionManager2_Release(mgr);
    IAudioRenderClient_Release(rc);
    IAudioClient_Release(ac);
    IAudioMeterInformation_Release(m);
    /* a capture endpoint's meter reads what a running capture stream records */
    if (mic) {
        IAudioMeterInformation *cm = NULL;
        IAudioClient *cc = NULL;
        IMMDevice_Activate(mic, &IID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&cm);
        IMMDevice_Activate(mic, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&cc);
        CHECK(cm && cc && IAudioClient_Initialize(cc, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, &f, NULL) == S_OK, "capture meter setup");
        if (cm && cc) {
            IAudioCaptureClient *cap = NULL;
            IAudioClient_GetService(cc, &IID_IAudioCaptureClient, (void **)&cap);
            IAudioClient_Start(cc);
            DWORD t0 = GetTickCount();
            while (GetTickCount() - t0 < 400) {   /* keep reading so nothing overruns */
                BYTE *d; UINT32 fr; DWORD fl;
                while (cap && IAudioCaptureClient_GetBuffer(cap, &d, &fr, &fl, NULL, NULL) == S_OK && fr) IAudioCaptureClient_ReleaseBuffer(cap, fr);
                Sleep(10);
            }
            CHECK(IAudioMeterInformation_GetPeakValue(cm, &pk) == S_OK && pk > 0.05f, "the capture meter has the test source's tone (%f)", pk);
            IAudioClient_Stop(cc);
            if (cap) IAudioCaptureClient_Release(cap);
        }
        if (cc) IAudioClient_Release(cc);
        if (cm) IAudioMeterInformation_Release(cm);
    }
}

static void test_capture(IMMDeviceEnumerator *en)
{
    IMMDevice *mic = find_endpoint(en, eCapture, DEVICE_STATE_ACTIVE, L"TitaniaTestMic");
    if (devices_mode) CHECK(mic != NULL, "the runner's TitaniaTestMic capture endpoint is listed");
    if (!mic) { printf("capture: no test source, skipped\n"); return; }
    IMMEndpoint *ep; EDataFlow flow = 9;
    CHECK(IMMDevice_QueryInterface(mic, &IID_IMMEndpoint, (void **)&ep) == S_OK && IMMEndpoint_GetDataFlow(ep, &flow) == S_OK && flow == eCapture, "capture IMMEndpoint");
    IMMEndpoint_Release(ep);
    LPWSTR id = NULL; IMMDevice_GetId(mic, &id);
    CHECK(id && !wcsncmp(id, L"{0.0.1.00000000}.", 17), "capture endpoint id %ls", id ? id : L"-");
    CoTaskMemFree(id);
    IPropertyStore *ps; PROPVARIANT pv; PropVariantInit(&pv);
    IMMDevice_OpenPropertyStore(mic, STGM_READ, &ps);
    IPropertyStore_GetValue(ps, &PKEY_AudioEndpoint_FormFactor, &pv);
    CHECK(pv.vt == VT_UI4 && pv.ulVal == Microphone, "capture form factor %lu", pv.ulVal);
    IPropertyStore_Release(ps);

    IAudioClient *ac = NULL;
    IMMDevice_Activate(mic, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    WAVEFORMATEX *mix = NULL; IAudioClient_GetMixFormat(ac, &mix);
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 0, 0, mix, NULL) == AUDCLNT_E_WRONG_ENDPOINT_TYPE,
          "loopback on a capture endpoint -> AUDCLNT_E_WRONG_ENDPOINT_TYPE");
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL) == S_OK, "capture Initialize");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    IAudioClient_SetEventHandle(ac, ev);
    IAudioRenderClient *rc = (void *)1; IAudioCaptureClient *cc = NULL;
    CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == AUDCLNT_E_WRONG_ENDPOINT_TYPE && !rc, "render client on a capture stream");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioCaptureClient, (void **)&cc) == S_OK, "GetService(IAudioCaptureClient)");
    UINT32 next = 9, pad = 9;
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, NULL) == E_POINTER, "GetNextPacketSize(NULL)");
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 0 && IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 0,
          "nothing captured before Start");
    BYTE *data = (void *)1; UINT32 frames = 5; DWORD flags = 0xabc;
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, NULL, &flags, NULL, NULL) == E_POINTER && !data, "GetBuffer(frames NULL)");
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == AUDCLNT_S_BUFFER_EMPTY && !data && !frames && flags == 0xabc,
          "GetBuffer before Start -> AUDCLNT_S_BUFFER_EMPTY");
    int max = mix->nSamplesPerSec * 2, ch = mix->nChannels, got = 0, timeouts = 0;
    float *buf = calloc((size_t)max * ch, sizeof(float));
    UINT64 expect = (UINT64)-1;
    CHECK(IAudioClient_Start(ac) == S_OK, "capture Start");
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 1000) {
        if (WaitForSingleObject(ev, 500) != WAIT_OBJECT_0) timeouts++;
        got += read_packets(cc, buf + (size_t)got * ch, max - got, ch, !got, &expect);
    }
    IAudioClient_Stop(ac);
    /* skip the first 200 ms (the pipe may hold older data); the rest is the runner's 1 kHz tone.
     * Regression: PipeWire delivered 1024-frame quanta into the 3-period endpoint buffer, which
     * overran it every few periods; the dropped data broke the tone's phase (ratio ~0). */
    int skip = mix->nSamplesPerSec / 5, n = got - skip;
    double ratio = n > 0 ? tone_ratio(buf + (size_t)skip * ch, n, ch, 1000.0, mix->nSamplesPerSec) : 0, level = n > 0 ? rms(buf + (size_t)skip * ch, n, ch) : 0;
    printf("capture: %d frames in 1 s, 1 kHz energy ratio %.2f, rms %.3f\n", got, ratio, level);
    CHECK(timeouts == 0, "capture event timeouts %d", timeouts);
    CHECK(got > (int)mix->nSamplesPerSec * 8 / 10 && got < (int)mix->nSamplesPerSec * 13 / 10, "captured %d frames in 1 s", got);
    CHECK(ratio > 0.8 && level > 0.05, "capture has the 1 kHz tone (ratio %.2f, rms %.3f)", ratio, level);
    /* the first packet a stream records is flagged (Wine's Windows-verified capture.c; bug: not flagged) */
    CHECK(pkt_discont_first, "DATA_DISCONTINUITY on the first packet");
    CHECK(IAudioClient_Reset(ac) == S_OK && IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 0, "capture Reset empties the buffer");
    /* after Reset it is not; an overrun is (bug: the server stream dropped the data unnoticed) */
    pkt_n = pkt_discont_first = pkt_discont_later = 0;
    expect = (UINT64)-1;
    IAudioClient_Start(ac);
    WaitForSingleObject(ev, 500);
    read_packets(cc, NULL, 0, ch, 0, &expect);
    CHECK(!pkt_discont_first && !pkt_discont_later, "no discontinuity after Reset");
    Sleep(400);   /* the endpoint buffer holds 30 ms */
    IAudioClient_GetCurrentPadding(ac, &pad);
    UINT32 bsz = 0; IAudioClient_GetBufferSize(ac, &bsz);
    CHECK(pad == bsz, "a full buffer after an overrun: %u of %u", pad, bsz);
    for (int i = 0; i < 20; i++) { WaitForSingleObject(ev, 100); read_packets(cc, NULL, 0, ch, 0, &expect); }
    CHECK(pkt_discont_first || pkt_discont_later, "DATA_DISCONTINUITY after an overrun");
    IAudioClient_Stop(ac);
    free(buf); CoTaskMemFree(mix);
    IAudioCaptureClient_Release(cc); IAudioClient_Release(ac); IMMDevice_Release(mic);
}

/* loopback: record what a render stream plays, on the same endpoint. The session volume must be
 * applied to what reaches the device: the second half plays at session volume 0.5. */
static double tone_mag(const float *x, int n, int stride, double f, double rate)
{
    double k = 2 * cos(2 * M_PI * f / rate), s1 = 0, s2 = 0;
    for (int i = 0; i < n; i++) { double s0 = x[i * stride] + k * s1 - s2; s2 = s1; s1 = s0; }
    return sqrt(fabs(s1 * s1 + s2 * s2 - k * s1 * s2)) * 2 / n;
}
static double lphase;
static void fill700(BYTE *p, UINT32 frames, const WAVEFORMATEX *wf)
{
    for (UINT32 i = 0; i < frames; i++) {
        float s = (float)(0.4 * sin(lphase)); lphase += 2 * M_PI * 700.0 / wf->nSamplesPerSec;
        for (int c = 0; c < wf->nChannels; c++) ((float *)p)[i * wf->nChannels + c] = s;
    }
}

/* IAudioAmbisonicsControl: an AUDCLNT_STREAMOPTIONS_AMBISONICS stream; on a real (stereo) endpoint
 * the first-order field is decoded to the speakers and SetRotation turns it */
static IAudioClient2 *amb_client(IMMDevice *dev, int options, int channels, HRESULT *init_hr)
{
    IAudioClient2 *c = NULL;
    IMMDevice_Activate(dev, &IID_IAudioClient2, CLSCTX_ALL, NULL, (void **)&c);
    if (!c) return NULL;
    AudioClientProperties props = { sizeof props, FALSE, AudioCategory_GameMedia, options };
    IAudioClient2_SetClientProperties(c, &props);
    WAVEFORMATEXTENSIBLE wf; memset(&wf, 0, sizeof wf);
    wf.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE; wf.Format.nChannels = channels; wf.Format.nSamplesPerSec = 48000;
    wf.Format.wBitsPerSample = 32; wf.Format.nBlockAlign = 4 * channels; wf.Format.nAvgBytesPerSec = 48000 * 4 * channels;
    wf.Format.cbSize = 22; wf.Samples.wValidBitsPerSample = 32; wf.dwChannelMask = 0; static const GUID flt = { 3, 0, 0x10, { 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71 } }; wf.SubFormat = flt;
    *init_hr = IAudioClient2_Initialize(c, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, &wf.Format, NULL);
    return c;
}
static void amb_fill(BYTE *p, UINT32 frames)
{
    for (UINT32 i = 0; i < frames; i++) {   /* a 700 Hz source on the left: W and Y (ACN 0, 1) */
        float s = (float)(0.4 * sin(phase)); phase += 2 * M_PI * 700.0 / 48000;
        float *f = (float *)p + i * 4;
        f[0] = s; f[1] = s; f[2] = 0; f[3] = 0;
    }
}
/* left and right rms of 0.4 s of the endpoint's loopback while the field plays */
static void amb_measure(IMMDevice *dev, IAudioClient2 *c, double *l, double *r)
{
    *l = *r = 0;
    IAudioClient *lac = NULL; IAudioRenderClient *rc = NULL; IAudioCaptureClient *cc = NULL;
    IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&lac);
    WAVEFORMATEX *mix = NULL; IAudioClient_GetMixFormat(lac, &mix);
    IAudioClient_Initialize(lac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 2000000, 0, mix, NULL);
    IAudioClient_GetService(lac, &IID_IAudioCaptureClient, (void **)&cc);
    IAudioClient2_GetService(c, &IID_IAudioRenderClient, (void **)&rc);
    int ch = mix->nChannels, max = mix->nSamplesPerSec * 2, got = 0;
    float *buf = calloc((size_t)max * ch, sizeof(float));
    UINT64 expect = (UINT64)-1;
    BYTE *p;
    phase = 0;
    if (rc && cc && IAudioRenderClient_GetBuffer(rc, 4800, &p) == S_OK) { amb_fill(p, 4800); IAudioRenderClient_ReleaseBuffer(rc, 4800, 0); }
    IAudioClient2_Start(c); IAudioClient_Start(lac);
    for (DWORD t0 = GetTickCount(); rc && cc && GetTickCount() - t0 < 900;) {
        Sleep(10);
        UINT32 pad; IAudioClient2_GetCurrentPadding(c, &pad);
        if (pad < 4800 && IAudioRenderClient_GetBuffer(rc, 4800 - pad, &p) == S_OK) { amb_fill(p, 4800 - pad); IAudioRenderClient_ReleaseBuffer(rc, 4800 - pad, 0); }
        got += read_packets(cc, buf + (size_t)got * ch, max - got, ch, 0, &expect);
    }
    IAudioClient2_Stop(c); IAudioClient_Stop(lac);
    int w = mix->nSamplesPerSec * 2 / 5;   /* the last 0.4 s: the server's latency is behind us */
    if (got > w && ch >= 2) { *l = rms(buf + (size_t)(got - w) * ch, w, ch); *r = rms(buf + (size_t)(got - w) * ch + 1, w, ch); }
    free(buf); CoTaskMemFree(mix);
    if (rc) IAudioRenderClient_Release(rc);
    if (cc) IAudioCaptureClient_Release(cc);
    IAudioClient_Release(lac);
}
#ifndef AMBISONICS_PARAM_VERSION_1
#define AMBISONICS_PARAM_VERSION_1 1
#endif
static void test_ambisonics(IMMDevice *dev, int real)
{
    HRESULT hr = E_FAIL;
    IAudioAmbisonicsControl *amb = (void *)1;
    IAudioClient2 *c = NULL;
    IMMDevice_Activate(dev, &IID_IAudioClient2, CLSCTX_ALL, NULL, (void **)&c);
    if (!c) { CHECK(0, "IAudioClient2"); return; }
    CHECK(IAudioClient2_GetService(c, &IID_IAudioAmbisonicsControl, (void **)&amb) == AUDCLNT_E_NOT_INITIALIZED && !amb, "ambisonics: before Initialize");
    IAudioClient2_Release(c);
    c = amb_client(dev, AUDCLNT_STREAMOPTIONS_NONE, 2, &hr);   /* no ambisonics option: no control */
    amb = (void *)1;
    CHECK(hr == S_OK && IAudioClient2_GetService(c, &IID_IAudioAmbisonicsControl, (void **)&amb) == E_NOINTERFACE && !amb, "ambisonics: plain stream -> E_NOINTERFACE");
    IAudioClient2_Release(c);
    /* an ambisonics stream that is no 1st-3rd order sound field fails Initialize (review 213 L5: it
     * was played as a plain multichannel stream) */
    static const int bad_ch[] = { 1, 2, 5, 8 };
    for (int i = 0; i < 4; i++) {
        hr = E_FAIL;
        c = amb_client(dev, AUDCLNT_STREAMOPTIONS_AMBISONICS, bad_ch[i], &hr);
        amb = (void *)1;
        CHECK(hr == AUDCLNT_E_UNSUPPORTED_FORMAT, "ambisonics with %d channels -> AUDCLNT_E_UNSUPPORTED_FORMAT (%08lx)", bad_ch[i], hr);
        if (c) {
            CHECK(IAudioClient2_GetService(c, &IID_IAudioAmbisonicsControl, (void **)&amb) == AUDCLNT_E_NOT_INITIALIZED && !amb, "ambisonics: failed Initialize, no control");
            IAudioClient2_Release(c);
        }
    }
    c = amb_client(dev, AUDCLNT_STREAMOPTIONS_AMBISONICS, 4, &hr);
    amb = NULL;
    CHECK(hr == S_OK && IAudioClient2_GetService(c, &IID_IAudioAmbisonicsControl, (void **)&amb) == S_OK && amb, "ambisonics: GetService (Initialize %08lx)", hr);
    if (!amb) { IAudioClient2_Release(c); return; }
    UINT32 map[16] = { 0, 1, 2, 3 }, dup[4] = { 0, 1, 1, 3 }, big[4] = { 0, 1, 2, 4 }, swap[4] = { 0, 3, 2, 1 };
    AMBISONICS_PARAMS ap = { sizeof ap, AMBISONICS_PARAM_VERSION_1, AMBISONICS_TYPE_FULL3D, AMBISONICS_CHANNEL_ORDERING_ACN, AMBISONICS_NORMALIZATION_SN3D, 1, 4, map }, bad;
    CHECK(IAudioAmbisonicsControl_SetData(amb, NULL, sizeof ap) == E_POINTER, "SetData(NULL)");
    CHECK(IAudioAmbisonicsControl_SetData(amb, &ap, sizeof ap - 1) == E_INVALIDARG, "SetData: wrong size");
    bad = ap; bad.u32Size = 8; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: wrong u32Size");
    bad = ap; bad.u32Version = 2; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: unknown version");
    bad = ap; bad.u32Type = 1; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: unknown type");
    bad = ap; bad.u32ChannelOrdering = 1; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: unknown ordering");
    bad = ap; bad.u32Normalization = 2; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: unknown normalization");
    bad = ap; bad.u32NumChannels = 5; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: 5 channels for order 1");
    bad = ap; bad.u32Order = 2; bad.u32NumChannels = 9; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: order 2 on a 4-channel stream");
    bad = ap; bad.u32Order = 0; bad.u32NumChannels = 1; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: order 0");
    bad = ap; bad.pu32ChannelMap = dup; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: an ACN index twice");
    bad = ap; bad.pu32ChannelMap = big; CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == E_INVALIDARG, "SetData: ACN index out of range");
    bad = ap; bad.u32Normalization = AMBISONICS_NORMALIZATION_N3D; bad.pu32ChannelMap = swap;
    CHECK(IAudioAmbisonicsControl_SetData(amb, &bad, sizeof bad) == S_OK, "SetData: N3D, X and Y swapped");
    CHECK(IAudioAmbisonicsControl_SetData(amb, &ap, sizeof ap) == S_OK, "SetData: SN3D, ACN order");
    BOOL ht = 7;
    CHECK(IAudioAmbisonicsControl_GetHeadTracking(amb, NULL) == E_POINTER, "GetHeadTracking(NULL)");
    CHECK(IAudioAmbisonicsControl_GetHeadTracking(amb, &ht) == S_OK && ht == FALSE, "head tracking off at first");
    CHECK(IAudioAmbisonicsControl_SetHeadTracking(amb, 5) == S_OK && IAudioAmbisonicsControl_GetHeadTracking(amb, &ht) == S_OK && ht == TRUE, "head tracking on");
    CHECK(IAudioAmbisonicsControl_SetHeadTracking(amb, FALSE) == S_OK && IAudioAmbisonicsControl_GetHeadTracking(amb, &ht) == S_OK && ht == FALSE, "head tracking off");
    CHECK(IAudioAmbisonicsControl_SetRotation(amb, 0, 0, 0, 0) == E_INVALIDARG, "SetRotation: no rotation in a zero quaternion");
    CHECK(IAudioAmbisonicsControl_SetRotation(amb, NAN, 0, 0, 1) == E_INVALIDARG, "SetRotation: NaN");
    CHECK(IAudioAmbisonicsControl_SetRotation(amb, 0, 0, 0, 2) == S_OK, "SetRotation: identity (not normalized)");
    IUnknown *u = NULL;
    CHECK(IAudioAmbisonicsControl_QueryInterface(amb, &IID_IAudioRenderClient, (void **)&u) == E_NOINTERFACE, "the control is its own object");
    if (real) {
        WAVEFORMATEX *mix = NULL; IAudioClient2_GetMixFormat(c, &mix);
        if (mix && mix->nChannels == 2) {
            double l, r, l2, r2;
            amb_measure(dev, c, &l, &r);
            printf("ambisonics: a source on the left -> L %.3f R %.3f\n", l, r);
            CHECK(l > 0.1 && l > 2 * r, "ambisonics decoded: the left source is louder on the left (L %.3f R %.3f)", l, r);
            CHECK(IAudioAmbisonicsControl_SetRotation(amb, 0, 0, 1, 0) == S_OK, "SetRotation: half a turn about the vertical");
            amb_measure(dev, c, &l2, &r2);
            printf("ambisonics: turned half way -> L %.3f R %.3f\n", l2, r2);
            CHECK(r2 > 0.1 && r2 > 2 * l2, "ambisonics rotated: the source is now on the right (L %.3f R %.3f)", l2, r2);
        } else printf("ambisonics: endpoint has %d channels, decode not measured\n", mix ? mix->nChannels : 0);
        CoTaskMemFree(mix);
    }
    IAudioAmbisonicsControl_Release(amb);
    IAudioClient2_Release(c);
}

static void test_loopback(IMMDevice *dev, int real)
{
    IAudioClient *rac = NULL, *lac = NULL;
    IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&rac);
    IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&lac);
    WAVEFORMATEX *mix = NULL; IAudioClient_GetMixFormat(lac, &mix);
    CHECK(IAudioClient_Initialize(lac, AUDCLNT_SHAREMODE_EXCLUSIVE, AUDCLNT_STREAMFLAGS_LOOPBACK, 200000, 200000, mix, NULL) == AUDCLNT_E_WRONG_ENDPOINT_TYPE,
          "exclusive loopback -> AUDCLNT_E_WRONG_ENDPOINT_TYPE");
    CHECK(IAudioClient_Initialize(lac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 2000000, 0, mix, NULL) == S_OK, "loopback Initialize");
    IAudioCaptureClient *cc = NULL; IAudioRenderClient *rc = NULL;
    CHECK(IAudioClient_GetService(lac, &IID_IAudioCaptureClient, (void **)&cc) == S_OK, "loopback GetService(IAudioCaptureClient)");
    CHECK(IAudioClient_Initialize(rac, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, mix, NULL) == S_OK, "loopback source Initialize");
    IAudioCaptureClient *cc2 = (void *)1;
    CHECK(IAudioClient_GetService(rac, &IID_IAudioCaptureClient, (void **)&cc2) == AUDCLNT_E_WRONG_ENDPOINT_TYPE && !cc2, "capture client on a render stream");
    IAudioClient_GetService(rac, &IID_IAudioRenderClient, (void **)&rc);
    ISimpleAudioVolume *sv = NULL; IAudioClient_GetService(rac, &IID_ISimpleAudioVolume, (void **)&sv);
    int rate = mix->nSamplesPerSec, ch = mix->nChannels, max = rate * 3, got = 0, half_at = 0;
    float *buf = calloc((size_t)max * ch, sizeof(float));
    UINT64 expect = (UINT64)-1;
    BYTE *p;
    phase = 0;
    IAudioRenderClient_GetBuffer(rc, rate / 10, &p); fill700(p, rate / 10, mix); IAudioRenderClient_ReleaseBuffer(rc, rate / 10, 0);
    IAudioClient_Start(rac);
    IAudioClient_Start(lac);
    for (int half = 0; half < 2; half++) {
        if (half) { ISimpleAudioVolume_SetMasterVolume(sv, 0.5f, NULL); half_at = got; }
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 700) {
            Sleep(10);
            UINT32 pad; IAudioClient_GetCurrentPadding(rac, &pad);
            if (pad < (UINT32)rate / 10 && IAudioRenderClient_GetBuffer(rc, rate / 10 - pad, &p) == S_OK) {
                fill700(p, rate / 10 - pad, mix);
                IAudioRenderClient_ReleaseBuffer(rc, rate / 10 - pad, 0);
            }
            got += read_packets(cc, buf + (size_t)got * ch, max - got, ch, !got && !half, &expect);
        }
    }
    IAudioClient_Stop(rac); IAudioClient_Stop(lac);
    printf("loopback: %d frames captured\n", got);
    CHECK(got > rate * 12 / 10, "loopback captured %d frames in 1.4 s", got);
    if (real && got > rate) {
        /* windows well inside each half (the server's latency delays the switch in the recording) */
        int w = rate / 5, a = half_at - w - rate / 20, b = got - w - rate / 20;
        if (a < 0) a = 0;
        double l1 = tone_mag(buf + (size_t)a * ch, w, ch, 700.0, rate), l2 = tone_mag(buf + (size_t)b * ch, w, ch, 700.0, rate);
        printf("loopback: 700 Hz amplitude %.3f -> %.3f at session volume 0.5\n", l1, l2);
        CHECK(l1 > 0.2, "loopback has the 700 Hz tone (amplitude %.3f)", l1);
        CHECK(fabs(l2 / l1 - 0.5) < 0.05, "session volume applied: amplitude %.3f -> %.3f", l1, l2);
    } else {
        double l = rms(buf, got, ch);
        CHECK(l == 0.0, "the null endpoint's loopback records silence (rms %f)", l);
    }
    ISimpleAudioVolume_SetMasterVolume(sv, 1.0f, NULL);
    free(buf); CoTaskMemFree(mix);
    ISimpleAudioVolume_Release(sv); IAudioRenderClient_Release(rc); IAudioCaptureClient_Release(cc);
    IAudioClient_Release(rac); IAudioClient_Release(lac);
}

/* ------------------------------------------------------------------ IAudioClient conformance
 * Bugs found with Wine's Windows-verified mmdevapi/tests/render.c; each check names its bug. */
static IAudioClient *new_client(IMMDevice *dev) { IAudioClient *ac = NULL; IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac); return ac; }
static void test_conformance(IMMDevice *dev)
{
    IAudioClient *ac = new_client(dev);
    WAVEFORMATEX *mix = NULL, *closest;
    HRESULT hr;
    if (!ac) { CHECK(0, "Activate"); return; }
    IAudioClient_GetMixFormat(ac, &mix);

    /* IsFormatSupported: the closest-match pointer is cleared on every path; an unknown share mode
     * is E_INVALIDARG (bug: *closest untouched on E_POINTER) */
    closest = (void *)0xdeadf00d;
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, NULL, &closest) == E_POINTER && !closest, "IsFormatSupported(NULL) clears closest");
    CHECK(IAudioClient_IsFormatSupported(ac, 0xffffffff, mix, NULL) == E_INVALIDARG, "IsFormatSupported(bad mode)");
    /* malformed headers are E_INVALIDARG (bug: accepted) */
    WAVEFORMATEX w = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4 + 1, 4, 16, 0 };
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &w, &closest) == E_INVALIDARG, "nAvgBytesPerSec off by one");
    w.nAvgBytesPerSec = 48000 * 12; w.nChannels = 6; w.nBlockAlign = 12;
    /* more than stereo without WAVE_FORMAT_EXTENSIBLE: unsupported, and E_INVALIDARG from Initialize
     * (Windows, Wine's render.c test_formats; bug: E_INVALIDARG from IsFormatSupported) */
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &w, &closest) == AUDCLNT_E_UNSUPPORTED_FORMAT && !closest, "6 channels without WAVE_FORMAT_EXTENSIBLE");
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_EXCLUSIVE, &w, NULL) == AUDCLNT_E_UNSUPPORTED_FORMAT, "6 channels without WAVE_FORMAT_EXTENSIBLE, exclusive");
    {
        IAudioClient *a2 = new_client(dev);
        CHECK(a2 && IAudioClient_Initialize(a2, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, &w, NULL) == E_INVALIDARG, "Initialize: 6 channels without WAVE_FORMAT_EXTENSIBLE");
        if (a2) IAudioClient_Release(a2);
    }
    /* shared mode: another sample format at the mix rate and channel count is S_OK; another rate or
     * channel count is S_FALSE with the mix format as the closest match (bug: S_OK for every format) */
    {
        WAVEFORMATEX o = { WAVE_FORMAT_PCM, mix->nChannels, mix->nSamplesPerSec == 44100 ? 48000 : 44100, 0, 0, 16, 0 };
        o.nBlockAlign = o.nChannels * 2; o.nAvgBytesPerSec = o.nBlockAlign * o.nSamplesPerSec;
        if (o.nChannels > 2) o.nChannels = 2, o.nBlockAlign = 4, o.nAvgBytesPerSec = 4 * o.nSamplesPerSec;
        closest = (void *)0xdeadf00d;
        hr = IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &o, &closest);
        CHECK(hr == S_FALSE && closest && closest->nSamplesPerSec == mix->nSamplesPerSec && closest->nChannels == mix->nChannels &&
              closest->wFormatTag == mix->wFormatTag && closest->wBitsPerSample == mix->wBitsPerSample, "IsFormatSupported(other rate) %#lx", hr);
        CoTaskMemFree(closest);
        closest = (void *)0xdeadf00d;
        CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_EXCLUSIVE, &o, &closest) == S_OK && !closest, "exclusive: no suggestion");
        o.nSamplesPerSec = mix->nSamplesPerSec; o.nAvgBytesPerSec = o.nBlockAlign * o.nSamplesPerSec;
        closest = (void *)0xdeadf00d;
        hr = IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &o, &closest);
        CHECK(o.nChannels == mix->nChannels ? hr == S_OK && !closest : hr == S_FALSE && closest, "IsFormatSupported(PCM16 at the mix rate) %#lx", hr);
        if (hr == S_FALSE) CoTaskMemFree(closest);
        o.nChannels = 1; o.nBlockAlign = 2; o.nAvgBytesPerSec = 2 * o.nSamplesPerSec;
        closest = NULL;
        CHECK(mix->nChannels == 1 || (IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &o, &closest) == S_FALSE && closest), "IsFormatSupported(mono)");
        CoTaskMemFree(closest);
        /* Windows shared-mode Initialize rejects mismatched channel counts without AUTOCONVERTPCM,
         * and accepts them with AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM. */
        IAudioClient *a2 = new_client(dev);
        CHECK(a2 && IAudioClient_Initialize(a2, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, &o, NULL) ==
              (mix->nChannels == 1 ? S_OK : AUDCLNT_E_UNSUPPORTED_FORMAT), "Initialize(mono, no autoconvert)");
        if (a2) IAudioClient_Release(a2);
        a2 = new_client(dev);
        CHECK(a2 && IAudioClient_Initialize(a2, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, 2000000, 0, &o, NULL) == S_OK,
              "Initialize(mono, AUTOCONVERTPCM)");
        if (a2) IAudioClient_Release(a2);
    }
    WAVEFORMATEXTENSIBLE x = { { WAVE_FORMAT_EXTENSIBLE, 2, 48000, 48000 * 4, 4, 16, 22 }, { 8 }, 3, { 1, 0, 0x10, { 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71 } } };
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &x.Format, &closest) == AUDCLNT_E_UNSUPPORTED_FORMAT, "8 valid bits in 16");
    x.Samples.wValidBitsPerSample = 16;
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &x.Format, &closest) == S_OK, "extensible PCM16");

    /* IAudioClient2 */
    IAudioClient2 *ac2 = NULL;
    BOOL cap = TRUE;
    CHECK(IAudioClient_QueryInterface(ac, &IID_IAudioClient2, (void **)&ac2) == S_OK, "IAudioClient2");
    if (ac2) {
        CHECK(IAudioClient2_IsOffloadCapable(ac2, AudioCategory_GameEffects, NULL) == E_INVALIDARG, "IsOffloadCapable(NULL) (bug: E_POINTER)");
        CHECK(IAudioClient2_IsOffloadCapable(ac2, AudioCategory_GameEffects, &cap) == S_OK && !cap, "IsOffloadCapable");
        AudioClientProperties props = { 0, FALSE, AudioCategory_GameEffects, 0 };
        /* bug: SetClientProperties accepted anything */
        CHECK(IAudioClient2_SetClientProperties(ac2, NULL) == E_POINTER, "SetClientProperties(NULL)");
        CHECK(IAudioClient2_SetClientProperties(ac2, &props) == E_INVALIDARG, "SetClientProperties(cbSize 0)");
        props.cbSize = 32;
        CHECK(IAudioClient2_SetClientProperties(ac2, &props) == E_INVALIDARG, "SetClientProperties(cbSize 32)");
        props.cbSize = 0;
        props.cbSize = sizeof props - sizeof props.Options; props.bIsOffload = TRUE;
        CHECK(IAudioClient2_SetClientProperties(ac2, &props) == AUDCLNT_E_ENDPOINT_OFFLOAD_NOT_CAPABLE, "SetClientProperties(offload)");
        props.bIsOffload = FALSE;
        CHECK(IAudioClient2_SetClientProperties(ac2, &props) == S_OK, "SetClientProperties(Windows 8 size)");
        props.cbSize = sizeof props;
        CHECK(IAudioClient2_SetClientProperties(ac2, &props) == S_OK, "SetClientProperties");
        IAudioClient2_Release(ac2);
    }

    /* Initialize: bad share mode and unknown flags (bug: both initialized the stream) */
    CHECK(IAudioClient_Initialize(ac, 3, 0, 5000000, 0, mix, NULL) == E_INVALIDARG, "Initialize(mode 3)");
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0xffffffff, 5000000, 0, mix, NULL) == E_INVALIDARG, "Initialize(bad flags)");
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_EXCLUSIVE, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, 5000000, 5000000, mix, NULL) == E_INVALIDARG,
          "AUTOCONVERTPCM in exclusive mode");
    CHECK(IAudioClient_SetEventHandle(ac, NULL) == E_INVALIDARG, "SetEventHandle(NULL) first");
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 5000000, 0, mix, NULL) == S_OK, "Initialize");

    /* event handle: one only, never NULL (bug: replaced; NULL gave NOT_EXPECTED-style errors) */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), ev2 = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IAudioClient_SetEventHandle(ac, NULL) == E_INVALIDARG, "SetEventHandle(NULL)");
    CHECK(IAudioClient_SetEventHandle(ac, ev) == S_OK, "SetEventHandle");
    hr = IAudioClient_SetEventHandle(ac, ev2);
    CHECK(hr == E_UNEXPECTED || hr == HRESULT_FROM_WIN32(ERROR_INVALID_NAME), "second SetEventHandle %lx", hr);
    REFERENCE_TIME lat1 = 0, lat2 = 1;
    IAudioClient_GetStreamLatency(ac, &lat1);
    CHECK(WaitForSingleObject(ev, 40) == WAIT_TIMEOUT, "no event before Start");
    CHECK(IAudioClient_Start(ac) == S_OK, "Start");
    CHECK(WaitForSingleObject(ev, 100) == WAIT_OBJECT_0, "event after Start");
    Sleep(100);
    IAudioClient_GetStreamLatency(ac, &lat2);
    CHECK(lat1 == lat2, "GetStreamLatency constant (bug: changed once the stream ran) %ld vs %ld", (long)lat1, (long)lat2);
    /* bug: the event went quiet after Stop and Reset; the Windows engine keeps signalling */
    CHECK(IAudioClient_Stop(ac) == S_OK, "Stop");
    ResetEvent(ev);
    CHECK(WaitForSingleObject(ev, 100) == WAIT_OBJECT_0, "event after Stop");
    CHECK(IAudioClient_Reset(ac) == S_OK, "Reset");
    ResetEvent(ev);
    CHECK(WaitForSingleObject(ev, 150) == WAIT_OBJECT_0, "event after Reset");

    /* ReleaseBuffer with too many frames keeps the buffer (bug: it was dropped) */
    IAudioRenderClient *rc = NULL;
    BYTE *data;
    IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
    if (rc) {
        CHECK(IAudioRenderClient_GetBuffer(rc, 480, &data) == S_OK, "GetBuffer");
        CHECK(IAudioRenderClient_ReleaseBuffer(rc, 481, AUDCLNT_BUFFERFLAGS_SILENT) == AUDCLNT_E_INVALID_SIZE, "ReleaseBuffer too large");
        CHECK(IAudioRenderClient_ReleaseBuffer(rc, 240, AUDCLNT_BUFFERFLAGS_SILENT) == S_OK, "ReleaseBuffer after the error");
        UINT32 pad = 0;
        CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 240, "padding %u", pad);
        IAudioRenderClient_Release(rc);
    }

    /* GetService: one session control per client, which answers for the session volumes, and only
     * IAudioSessionControl (bug: a new object each time, IAudioSessionControl2 accepted, QI failed) */
    IAudioSessionControl *c1 = NULL, *c2 = NULL;
    IAudioSessionControl2 *cx = (void *)1;
    ISimpleAudioVolume *sv = NULL;
    IChannelAudioVolume *cv = NULL;
    CHECK(IAudioClient_GetService(ac, &IID_IAudioSessionControl2, (void **)&cx) == E_NOINTERFACE, "GetService(IAudioSessionControl2)");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioSessionControl, (void **)&c1) == S_OK && IAudioClient_GetService(ac, &IID_IAudioSessionControl, (void **)&c2) == S_OK
          && c1 == c2, "the same session control");
    if (c2) CHECK(IAudioSessionControl_Release(c2) != 0, "session control still alive");
    if (c1) {
        CHECK(IAudioSessionControl_QueryInterface(c1, &IID_ISimpleAudioVolume, (void **)&sv) == S_OK, "session control -> ISimpleAudioVolume");
        CHECK(IAudioSessionControl_QueryInterface(c1, &IID_IChannelAudioVolume, (void **)&cv) == S_OK, "session control -> IChannelAudioVolume");
        if (sv) ISimpleAudioVolume_Release(sv);
        if (cv) IChannelAudioVolume_Release(cv);
        IAudioSessionControl2 *sc2 = NULL;
        GUID gp = { 0 }, zero = { 0 };
        LPWSTR id = NULL, inst = NULL;
        WCHAR exe[MAX_PATH], tail[32];
        if (!K32GetProcessImageFileNameW(GetCurrentProcess(), exe, MAX_PATH))
            GetModuleFileNameW(NULL, exe, MAX_PATH);
        IAudioSessionControl_QueryInterface(c1, &IID_IAudioSessionControl2, (void **)&sc2);
        /* bug: GUID_NULL; Windows starts every session in a grouping of its own */
        CHECK(IAudioSessionControl_GetGroupingParam(c1, &gp) == S_OK && !IsEqualGUID(&gp, &zero), "grouping parameter set");
        /* "{device}|{exe path}%b{session}", the instance "...|1%b{pid}" (bug: the base name; no "1") */
        if (sc2 && IAudioSessionControl2_GetSessionIdentifier(sc2, &id) == S_OK && IAudioSessionControl2_GetSessionInstanceIdentifier(sc2, &inst) == S_OK) {
            CHECK(wcsstr(id, exe) != NULL, "session identifier has the program path: %ls", id);
            swprintf(tail, 32, L"|1%%b%lu", GetCurrentProcessId());
            CHECK(!wcsncmp(inst, id, wcslen(id)) && !wcscmp(inst + wcslen(id), tail), "instance identifier %ls", inst);
        }
        CoTaskMemFree(id); CoTaskMemFree(inst);
        if (sc2) IAudioSessionControl2_Release(sc2);
    }
    /* every service keeps its client alive (bug: ISimpleAudioVolume did not) */
    IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&sv);
    if (c1) IAudioSessionControl_Release(c1);
    CHECK(IAudioClient_Release(ac) != 0, "ISimpleAudioVolume holds the client");
    if (sv) CHECK(ISimpleAudioVolume_Release(sv) == 0, "the last reference");

    /* IAudioClockAdjustment: an interface of the client; GetService only with RATEADJUST (bug: E_NOINTERFACE everywhere) */
    IAudioClockAdjustment *adj = NULL;
    ac = new_client(dev);
    CHECK(IAudioClient_QueryInterface(ac, &IID_IAudioClockAdjustment, (void **)&adj) == S_OK, "QI IAudioClockAdjustment");
    if (adj) {
        CHECK(IAudioClockAdjustment_SetSampleRate(adj, 48000.0f) == AUDCLNT_E_NOT_INITIALIZED, "SetSampleRate before Initialize");
        CHECK(IAudioClockAdjustment_Release(adj) == 1, "one reference count with the client");
    }
    IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 5000000, 0, mix, NULL);
    adj = (void *)1;
    CHECK(IAudioClient_GetService(ac, &IID_IAudioClockAdjustment, (void **)&adj) == E_INVALIDARG, "GetService(IAudioClockAdjustment) without RATEADJUST");
    IAudioClient_Release(ac);
    ac = new_client(dev);
    adj = NULL;
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_RATEADJUST, 5000000, 0, mix, NULL) == S_OK, "Initialize(RATEADJUST)");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioClockAdjustment, (void **)&adj) == S_OK, "GetService(IAudioClockAdjustment)");
    if (adj) {
        CHECK(IAudioClockAdjustment_SetSampleRate(adj, 0.0f) == E_INVALIDARG, "SetSampleRate(0)");
        CHECK(IAudioClockAdjustment_SetSampleRate(adj, -48000.0f) == E_INVALIDARG && IAudioClockAdjustment_SetSampleRate(adj, NAN) == E_INVALIDARG &&
              IAudioClockAdjustment_SetSampleRate(adj, mix->nSamplesPerSec * 8.0f) == E_INVALIDARG, "SetSampleRate(negative, NaN, 8x)");
        /* twice the rate: a second of the application's frames plays in half a second */
        CHECK(IAudioClockAdjustment_SetSampleRate(adj, mix->nSamplesPerSec * 2.0f) == S_OK, "SetSampleRate(2x)");
        UINT32 bs = 0, n = mix->nSamplesPerSec / 4, fed = 0, pad = 0;
        IAudioClient_GetBufferSize(ac, &bs);
        rc = NULL;
        IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
        if (rc && n <= bs && IAudioRenderClient_GetBuffer(rc, n, &data) == S_OK) {
            IAudioRenderClient_ReleaseBuffer(rc, n, AUDCLNT_BUFFERFLAGS_SILENT);
            fed = n;
            IAudioClient_Start(ac);
            /* 80 ms at twice the rate take 160 ms of frames, counted from the first frames the server
             * took (bug in the test: the server's start-up, longer on a loaded machine, was inside the
             * 80 ms: "consumed 1920 frames in 80 ms at 2x"). The window is measured with QPC */
            LARGE_INTEGER qf, q1, q2; UINT32 pad1 = n;
            QueryPerformanceFrequency(&qf); QueryPerformanceCounter(&q1);
            for (DWORD t0 = GetTickCount(); pad1 == n && GetTickCount() - t0 < 2000; ) { Sleep(1); IAudioClient_GetCurrentPadding(ac, &pad1); QueryPerformanceCounter(&q1); }
            Sleep(80);
            IAudioClient_GetCurrentPadding(ac, &pad);
            QueryPerformanceCounter(&q2);
            IAudioClient_Stop(ac);
            double win = (double)(q2.QuadPart - q1.QuadPart) / qf.QuadPart, x = (double)(pad1 - pad) / mix->nSamplesPerSec / win;
            /* the server takes quanta (PipeWire up to 1024 frames at once): 1.25x at least */
            CHECK(pad1 < n && x > 1.25 && x < 3, "consumed %u frames in %.0f ms at 2x (%.2fx)", pad1 - pad, win * 1000, x);
            UINT64 pos = 0, f = 0; IAudioClock *clk = NULL;
            IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk);
            if (clk) {
                IAudioClock_GetFrequency(clk, &f); IAudioClock_GetPosition(clk, &pos, NULL);
                CHECK(pos * mix->nSamplesPerSec == (UINT64)(fed - pad) * f, "position after Stop = written - padding (%llu)", (unsigned long long)pos);
                IAudioClock_Release(clk);
            }
        }
        if (rc) IAudioRenderClient_Release(rc);
        IAudioClockAdjustment_Release(adj);
    }
    /* ---- packed 24-bit PCM session volume scaling (bug: apply_volume skipped FMT_S24) */
    {
        WAVEFORMATEX w24 = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 6, 6, 24, 0 };
        IAudioClient *c24 = new_client(dev);
        IAudioRenderClient *r24 = NULL;
        ISimpleAudioVolume *v24 = NULL;
        IAudioMeterInformation *m24 = NULL;
        GUID s24 = { 0x33600024, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
        if (c24 && IAudioClient_Initialize(c24, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, &w24, &s24) == S_OK) {
            IAudioClient_GetService(c24, &IID_IAudioRenderClient, (void **)&r24);
            IAudioClient_GetService(c24, &IID_ISimpleAudioVolume, (void **)&v24);
            IAudioSessionControl *sc24 = NULL;
            IAudioClient_GetService(c24, &IID_IAudioSessionControl, (void **)&sc24);
            if (sc24) {
                IAudioSessionControl_QueryInterface(sc24, &IID_IAudioMeterInformation, (void **)&m24);
                IAudioSessionControl_Release(sc24);
            }
            if (r24 && v24 && m24) {
                UINT32 bs24 = 0; IAudioClient_GetBufferSize(c24, &bs24);
                CHECK(ISimpleAudioVolume_SetMasterVolume(v24, 0.25f, NULL) == S_OK, "24-bit SetMasterVolume(0.25)");
                BYTE *p24 = NULL;
                if (IAudioRenderClient_GetBuffer(r24, bs24, &p24) == S_OK) {
                    /* +0x7FFFFF (full scale positive 24-bit little-endian) on both channels */
                    for (UINT32 i = 0; i < bs24 * 2; i++) { p24[i * 3] = 0xFF; p24[i * 3 + 1] = 0xFF; p24[i * 3 + 2] = 0x7F; }
                    IAudioRenderClient_ReleaseBuffer(r24, bs24, 0);
                }
                IAudioClient_Start(c24);
                float pk = 0.0f;
                for (int tries = 0; tries < 40 && pk == 0.0f; tries++) {
                    Sleep(15);
                    IAudioMeterInformation_GetPeakValue(m24, &pk);
                }
                CHECK(pk > 0.20f && pk < 0.30f, "24-bit PCM volume 0.25 -> peak %.3f (expected ~0.25)", pk);
                IAudioClient_Stop(c24);
                ISimpleAudioVolume_SetMasterVolume(v24, 1.0f, NULL);
            } else CHECK(0, "24-bit services");
        } else CHECK(0, "Initialize packed 24-bit PCM");
        if (m24) IAudioMeterInformation_Release(m24);
        if (v24) ISimpleAudioVolume_Release(v24);
        if (r24) IAudioRenderClient_Release(r24);
        if (c24) IAudioClient_Release(c24);
    }

    IAudioClient_Release(ac);
    CloseHandle(ev); CloseHandle(ev2);
    CoTaskMemFree(mix);
}

/* Canonical WASAPI/MMDevAPI COM ABI & interface-inheritance smoke check (Arch #3: src/wasapi_com.h) */
static void test_wasapi_abi(IMMDevice *dev)
{
    CHECK(sizeof(WAVEFORMATEX) == 18 && sizeof(WAVEFORMATEXTENSIBLE) == 40, "WAVEFORMATEX ABI sizes");
    CHECK(sizeof(AUDIO_VOLUME_NOTIFICATION_DATA) == 32 && sizeof(AudioClientProperties) == 16 && sizeof(PROPERTYKEY) == 20,
          "WASAPI struct ABI sizes");

    /* IAudioClient -> IAudioClient2 -> IAudioClient3 -> IAudioClient QI & vtable dispatch */
    IAudioClient *ac = NULL;
    IAudioClient2 *ac2 = NULL;
    IAudioClient3 *ac3 = NULL;
    IAudioClient *ac_back = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac, "ABI: Activate IAudioClient");
    if (ac) {
        CHECK(IAudioClient_QueryInterface(ac, &IID_IAudioClient2, (void **)&ac2) == S_OK && ac2, "ABI: QI IAudioClient2");
        if (ac2) {
            BOOL off = TRUE;
            CHECK(IAudioClient2_IsOffloadCapable(ac2, AudioCategory_Other, &off) == S_OK && !off, "ABI: IAudioClient2::IsOffloadCapable");
            CHECK(IAudioClient2_QueryInterface(ac2, &IID_IAudioClient3, (void **)&ac3) == S_OK && ac3, "ABI: QI IAudioClient3");
            if (ac3) {
                WAVEFORMATEX *mix = NULL;
                CHECK(IAudioClient3_GetMixFormat(ac3, &mix) == S_OK && mix, "ABI: IAudioClient3::GetMixFormat");
                if (mix) {
                    UINT32 d = 0, f = 0, mn = 0, mx = 0;
                    CHECK(IAudioClient3_GetSharedModeEnginePeriod(ac3, mix, &d, &f, &mn, &mx) == S_OK && d > 0, "ABI: IAudioClient3::GetSharedModeEnginePeriod");
                    CoTaskMemFree(mix);
                }
                CHECK(IAudioClient3_QueryInterface(ac3, &IID_IAudioClient, (void **)&ac_back) == S_OK && ac_back, "ABI: IAudioClient3 -> IAudioClient");
                if (ac_back) IAudioClient_Release(ac_back);
                IAudioClient3_Release(ac3);
            }
            IAudioClient2_Release(ac2);
        }
        IAudioClient_Release(ac);
    }

    /* IAudioSessionManager -> IAudioSessionManager2 -> GetAudioSessionControl -> IAudioSessionControl2 */
    IAudioSessionManager *sm = NULL;
    IAudioSessionManager2 *sm2 = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioSessionManager, CLSCTX_ALL, NULL, (void **)&sm) == S_OK && sm, "ABI: Activate IAudioSessionManager");
    if (sm) {
        IAudioSessionControl *sc = NULL;
        CHECK(IAudioSessionManager_GetAudioSessionControl(sm, NULL, 0, &sc) == S_OK && sc, "ABI: GetAudioSessionControl");
        if (sc) {
            IAudioSessionControl2 *sc2 = NULL;
            CHECK(IAudioSessionControl_QueryInterface(sc, &IID_IAudioSessionControl2, (void **)&sc2) == S_OK && sc2, "ABI: QI IAudioSessionControl2");
            if (sc2) {
                DWORD pid = 0;
                CHECK(IAudioSessionControl2_GetProcessId(sc2, &pid) == S_OK && pid == GetCurrentProcessId(), "ABI: IAudioSessionControl2::GetProcessId");
                IAudioSessionControl2_Release(sc2);
            }
            IAudioSessionControl_Release(sc);
        }
        CHECK(IAudioSessionManager_QueryInterface(sm, &IID_IAudioSessionManager2, (void **)&sm2) == S_OK && sm2, "ABI: QI IAudioSessionManager2");
        if (sm2) {
            IAudioSessionEnumerator *se = NULL;
            CHECK(IAudioSessionManager2_GetSessionEnumerator(sm2, &se) == S_OK && se, "ABI: GetSessionEnumerator");
            if (se) {
                int cnt = -1;
                CHECK(IAudioSessionEnumerator_GetCount(se, &cnt) == S_OK && cnt >= 1, "ABI: IAudioSessionEnumerator::GetCount");
                if (cnt >= 1) {
                    IAudioSessionControl *sc0 = NULL;
                    CHECK(IAudioSessionEnumerator_GetSession(se, 0, &sc0) == S_OK && sc0, "ABI: IAudioSessionEnumerator::GetSession");
                    if (sc0) {
                        IAudioSessionControl2 *sc02 = NULL;
                        CHECK(IAudioSessionControl_QueryInterface(sc0, &IID_IAudioSessionControl2, (void **)&sc02) == S_OK && sc02, "ABI: enumerator QI IAudioSessionControl2");
                        if (sc02) IAudioSessionControl2_Release(sc02);
                        IAudioSessionControl_Release(sc0);
                    }
                }
                IAudioSessionEnumerator_Release(se);
            }
            IAudioSessionManager2_Release(sm2);
        }
        IAudioSessionManager_Release(sm);
    }

    /* IAudioEndpointVolume -> IAudioEndpointVolumeEx QI & vtable dispatch */
    IAudioEndpointVolume *ev = NULL;
    IAudioEndpointVolumeEx *evx = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev) == S_OK && ev, "ABI: Activate IAudioEndpointVolume");
    if (ev) {
        CHECK(IAudioEndpointVolume_QueryInterface(ev, &IID_IAudioEndpointVolumeEx, (void **)&evx) == S_OK && evx, "ABI: QI IAudioEndpointVolumeEx");
        if (evx) {
            float mn = 1.0f, mx = -1.0f, inc = 0.0f;
            CHECK(IAudioEndpointVolumeEx_GetVolumeRangeChannel(evx, 0, &mn, &mx, &inc) == S_OK && mn < mx && inc > 0.0f,
                  "ABI: IAudioEndpointVolumeEx::GetVolumeRangeChannel");
            IAudioEndpointVolumeEx_Release(evx);
        }
        IAudioEndpointVolume_Release(ev);
    }
}

/* Regression: event-driven render/capture wakeup timing, GetPosition monotonicity,
 * ISimpleAudioVolume / IChannelAudioVolume across F32/S16/S24, and zero-spin enumeration. */
static void test_event_volume_and_clock(IMMDeviceEnumerator *en, IMMDevice *dev)
{
    /* 1. Event-driven render wakeup timing + monotonic GetPosition & GetDevicePosition */
    {
        IAudioClient *ac = new_client(dev);
        WAVEFORMATEX *mix = NULL;
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(ac && IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix, "ev-render: GetMixFormat");
        if (ac && mix) {
            CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL) == S_OK,
                  "ev-render: Initialize");
            CHECK(IAudioClient_SetEventHandle(ac, ev) == S_OK, "ev-render: SetEventHandle");
            UINT32 bs = 0; IAudioClient_GetBufferSize(ac, &bs);
            IAudioRenderClient *rc = NULL; IAudioClock *clk = NULL; IAudioClock2 *clk2 = NULL;
            IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
            IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk);
            if (clk) IAudioClock_QueryInterface(clk, &IID_IAudioClock2, (void **)&clk2);
            BYTE *p = NULL;
            if (rc && IAudioRenderClient_GetBuffer(rc, bs, &p) == S_OK) {
                fill(p, bs, mix, 1);
                IAudioRenderClient_ReleaseBuffer(rc, bs, 0);
            }
            CHECK(IAudioClient_Start(ac) == S_OK, "ev-render: Start");
            UINT64 prev_pos = 0, prev_dpos = 0, last_pos = 0, last_dpos = 0;
            int wakes = 0, timeouts = 0, mono_ok = 1;
            DWORD t0 = GetTickCount();
            while (GetTickCount() - t0 < 250) {
                if (WaitForSingleObject(ev, 200) != WAIT_OBJECT_0) { timeouts++; continue; }
                wakes++;
                UINT32 pad = 0;
                IAudioClient_GetCurrentPadding(ac, &pad);
                if (bs > pad && rc && IAudioRenderClient_GetBuffer(rc, bs - pad, &p) == S_OK) {
                    fill(p, bs - pad, mix, 1);
                    IAudioRenderClient_ReleaseBuffer(rc, bs - pad, 0);
                }
                UINT64 pos = 0, qpc = 0, dpos = 0, dqpc = 0;
                if (clk && IAudioClock_GetPosition(clk, &pos, &qpc) == S_OK) {
                    if (pos < prev_pos) mono_ok = 0;
                    prev_pos = last_pos = pos;
                }
                if (clk2 && IAudioClock2_GetDevicePosition(clk2, &dpos, &dqpc) == S_OK) {
                    if (dpos < prev_dpos) mono_ok = 0;
                    prev_dpos = last_dpos = dpos;
                }
            }
            IAudioClient_Stop(ac);
            CHECK(timeouts == 0, "ev-render: timeouts %d", timeouts);
            CHECK(wakes >= 12 && wakes <= 60, "ev-render: wakes %d in 250ms", wakes);
            CHECK(mono_ok, "ev-render: GetPosition/GetDevicePosition monotonic");
            CHECK(last_pos > 0 && last_dpos > 0, "ev-render: position advanced (%llu / %llu)",
                  (unsigned long long)last_pos, (unsigned long long)last_dpos);
            if (clk2) IAudioClock2_Release(clk2);
            if (clk) IAudioClock_Release(clk);
            if (rc) IAudioRenderClient_Release(rc);
        }
        if (mix) CoTaskMemFree(mix);
        if (ac) IAudioClient_Release(ac);
        CloseHandle(ev);
    }

    /* 2. Event-driven loopback capture wakeup timing + monotonic GetPosition */
    {
        IAudioClient *ac = new_client(dev);
        WAVEFORMATEX *mix = NULL;
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (ac && IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix) {
            CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED,
                                          AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                                          1000000, 0, mix, NULL) == S_OK, "ev-capture: Initialize");
            CHECK(IAudioClient_SetEventHandle(ac, ev) == S_OK, "ev-capture: SetEventHandle");
            IAudioCaptureClient *cc = NULL; IAudioClock *clk = NULL;
            IAudioClient_GetService(ac, &IID_IAudioCaptureClient, (void **)&cc);
            IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk);
            CHECK(IAudioClient_Start(ac) == S_OK, "ev-capture: Start");
            UINT64 prev_pos = 0, last_pos = 0;
            int wakes = 0, timeouts = 0, mono_ok = 1;
            UINT32 total_frames = 0;
            DWORD t0 = GetTickCount();
            while (GetTickCount() - t0 < 220) {
                if (WaitForSingleObject(ev, 200) != WAIT_OBJECT_0) { timeouts++; continue; }
                wakes++;
                UINT32 next = 0;
                while (cc && IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next) {
                    BYTE *d = NULL; UINT32 fr = 0; DWORD fl = 0;
                    if (IAudioCaptureClient_GetBuffer(cc, &d, &fr, &fl, NULL, NULL) == S_OK) {
                        total_frames += fr;
                        IAudioCaptureClient_ReleaseBuffer(cc, fr);
                    } else break;
                }
                UINT64 pos = 0, qpc = 0;
                if (clk && IAudioClock_GetPosition(clk, &pos, &qpc) == S_OK) {
                    if (pos < prev_pos) mono_ok = 0;
                    prev_pos = last_pos = pos;
                }
            }
            IAudioClient_Stop(ac);
            CHECK(timeouts == 0, "ev-capture: timeouts %d", timeouts);
            CHECK(wakes >= 8 && wakes <= 55, "ev-capture: wakes %d in 220ms", wakes);
            CHECK(total_frames > 0, "ev-capture: captured %u frames", total_frames);
            CHECK(mono_ok && last_pos > 0, "ev-capture: monotonic position (%llu)", (unsigned long long)last_pos);
            if (clk) IAudioClock_Release(clk);
            if (cc) IAudioCaptureClient_Release(cc);
        }
        if (mix) CoTaskMemFree(mix);
        if (ac) IAudioClient_Release(ac);
        CloseHandle(ev);
    }

    /* 3. ISimpleAudioVolume + IChannelAudioVolume on F32, S16, and packed S24 */
    {
        struct { WORD tag; WORD bits; const char *name; DWORD g1; } fmts[3] = {
            { WAVE_FORMAT_IEEE_FLOAT, 32, "F32", 0x39500032 },
            { WAVE_FORMAT_PCM,        16, "S16", 0x39500016 },
            { WAVE_FORMAT_PCM,        24, "S24", 0x39500024 },
        };
        for (int fi = 0; fi < 3; fi++) {
            WORD align = (WORD)(2 * fmts[fi].bits / 8);
            WAVEFORMATEX wf = { fmts[fi].tag, 2, 48000, 48000u * align, align, fmts[fi].bits, 0 };
            GUID sg = { fmts[fi].g1, 0x3950, 0x4395, { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, (BYTE)fi } };
            IAudioClient *ac = new_client(dev);
            IAudioRenderClient *rc = NULL;
            ISimpleAudioVolume *sv = NULL;
            IChannelAudioVolume *cv = NULL;
            IAudioSessionControl *sc = NULL;
            IAudioMeterInformation *m = NULL;
            CHECK(ac && IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, &wf, &sg) == S_OK,
                  "vol-%s: Initialize", fmts[fi].name);
            if (ac) {
                IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
                IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&sv);
                IAudioClient_GetService(ac, &IID_IChannelAudioVolume, (void **)&cv);
                IAudioClient_GetService(ac, &IID_IAudioSessionControl, (void **)&sc);
                if (sc) { IAudioSessionControl_QueryInterface(sc, &IID_IAudioMeterInformation, (void **)&m); IAudioSessionControl_Release(sc); }
            }
            if (rc && sv && cv && m) {
                UINT32 bs = 0; IAudioClient_GetBufferSize(ac, &bs);
                CHECK(IChannelAudioVolume_SetChannelVolume(cv, 0, 0.50f, NULL) == S_OK, "vol-%s: ch0=0.5", fmts[fi].name);
                CHECK(IChannelAudioVolume_SetChannelVolume(cv, 1, 0.25f, NULL) == S_OK, "vol-%s: ch1=0.25", fmts[fi].name);
                CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 1.0f, NULL) == S_OK, "vol-%s: master=1.0", fmts[fi].name);
                IAudioClient_Start(ac);
                float pks[8] = { 0 };
                UINT mch = 0; IAudioMeterInformation_GetMeteringChannelCount(m, &mch);
                for (int step = 0; step < 3; step++) {
                    if (step == 1) ISimpleAudioVolume_SetMasterVolume(sv, 0.5f, NULL);
                    if (step == 2) ISimpleAudioVolume_SetMute(sv, TRUE, NULL);
                    DWORD ts = GetTickCount();
                    while (GetTickCount() - ts < 120) {
                        UINT32 pad = 0; IAudioClient_GetCurrentPadding(ac, &pad);
                        BYTE *p = NULL;
                        if (bs > pad && IAudioRenderClient_GetBuffer(rc, bs - pad, &p) == S_OK) {
                            UINT32 n = bs - pad;
                            for (UINT32 i = 0; i < n * 2; i++) {
                                if (fmts[fi].bits == 32) ((float *)p)[i] = 1.0f;
                                else if (fmts[fi].bits == 16) ((short *)p)[i] = 32767;
                                else { p[i * 3] = 0xFF; p[i * 3 + 1] = 0xFF; p[i * 3 + 2] = 0x7F; }
                            }
                            IAudioRenderClient_ReleaseBuffer(rc, n, 0);
                        }
                        Sleep(10);
                    }
                    IAudioMeterInformation_GetChannelsPeakValues(m, mch, pks);
                    if (mch >= 2) {
                        if (step == 0) CHECK(fabsf(pks[0] - 0.50f) < 0.04f && fabsf(pks[1] - 0.25f) < 0.04f,
                                             "vol-%s: channel peaks %.3f %.3f (exp 0.50 0.25)", fmts[fi].name, pks[0], pks[1]);
                        else if (step == 1) CHECK(fabsf(pks[0] - 0.25f) < 0.04f && fabsf(pks[1] - 0.125f) < 0.04f,
                                                  "vol-%s: master*channel peaks %.3f %.3f (exp 0.25 0.125)", fmts[fi].name, pks[0], pks[1]);
                        else CHECK(pks[0] < 0.01f && pks[1] < 0.01f,
                                   "vol-%s: muted peaks %.3f %.3f (exp 0)", fmts[fi].name, pks[0], pks[1]);
                    }
                }
                IAudioClient_Stop(ac);
                ISimpleAudioVolume_SetMute(sv, FALSE, NULL);
                ISimpleAudioVolume_SetMasterVolume(sv, 1.0f, NULL);
                float ones[2] = { 1.0f, 1.0f };
                IChannelAudioVolume_SetAllVolumes(cv, 2, ones, NULL);
            } else CHECK(0, "vol-%s: services", fmts[fi].name);
            if (m) IAudioMeterInformation_Release(m);
            if (cv) IChannelAudioVolume_Release(cv);
            if (sv) ISimpleAudioVolume_Release(sv);
            if (rc) IAudioRenderClient_Release(rc);
            if (ac) IAudioClient_Release(ac);
        }
    }

    /* 4. Graceful zero-spin enumeration (must complete quickly even with no PipeWire server) */
    {
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 50; i++) {
            IMMDeviceCollection *c = NULL;
            IMMDevice *d = NULL;
            if (IMMDeviceEnumerator_EnumAudioEndpoints(en, eAll, DEVICE_STATEMASK_ALL, &c) == S_OK && c)
                IMMDeviceCollection_Release(c);
            if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d) == S_OK && d)
                IMMDevice_Release(d);
        }
        DWORD dt = GetTickCount() - t0;
        CHECK(dt < 500, "zero-spin enumeration: 50 iterations took %lu ms", dt);
    }

    /* 5. GetSharedModeEnginePeriod with nSamplesPerSec == 0 -> E_INVALIDARG, sub-1000 Hz -> AUDCLNT_E_UNSUPPORTED_FORMAT */
    {
        IAudioClient3 *a3 = NULL;
        IMMDevice_Activate(dev, &IID_IAudioClient3, CLSCTX_ALL, NULL, (void **)&a3);
        if (a3) {
            WAVEFORMATEX zr = { WAVE_FORMAT_PCM, 2, 0, 0, 4, 16, 0 };
            WAVEFORMATEX low = { WAVE_FORMAT_PCM, 2, 500, 500 * 4, 4, 16, 0 };
            UINT32 d = 1, f = 1, mn = 1, mx = 1;
            CHECK(IAudioClient3_GetSharedModeEnginePeriod(a3, &zr, &d, &f, &mn, &mx) == E_INVALIDARG,
                  "GetSharedModeEnginePeriod(nSamplesPerSec == 0) -> E_INVALIDARG");
            CHECK(IAudioClient3_GetSharedModeEnginePeriod(a3, &low, &d, &f, &mn, &mx) == AUDCLNT_E_UNSUPPORTED_FORMAT,
                  "GetSharedModeEnginePeriod(500 Hz) -> AUDCLNT_E_UNSUPPORTED_FORMAT");
            IAudioClient3_Release(a3);
        }
    }
}

/* Regression: AUDCLNT_E_DEVICE_INVALIDATED across all stream methods + sticky invalidation + recovery.
 * Runs when TITANIA_TEST_HOOKS=1 exposes mmdevapi!TitaniaAudioTest (same unplug/replug hook as tests/xaudio2.c). */
static void test_invalidation(IMMDeviceEnumerator *en, int null_mode)
{
    HMODULE mm = GetModuleHandleA("mmdevapi.dll");
    if (!mm) mm = LoadLibraryA("mmdevapi.dll");
    LONGLONG (WINAPI *hook)(int) = mm ? (void *)GetProcAddress(mm, "TitaniaAudioTest") : NULL;
    CHECK(hook || !test_hooks_on(), "no TitaniaAudioTest");
    if (!hook) return;

    IMMDevice *def = NULL, *dev = NULL;
    LPWSTR id = NULL;
    if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &def) != S_OK || !def) return;
    IMMDevice_GetId(def, &id);
    IMMDevice_Release(def);
    if (!id || IMMDeviceEnumerator_GetDevice(en, id, &dev) != S_OK || !dev) { CoTaskMemFree(id); return; }

    /* Open explicit-device render (with RATEADJUST) and loopback capture clients */
    IAudioClient *rac = new_client(dev), *cac = new_client(dev);
    WAVEFORMATEX *mix = NULL;
    HANDLE rev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE cev = CreateEventW(NULL, FALSE, FALSE, NULL);
    IAudioClient_GetMixFormat(rac, &mix);
    CHECK(IAudioClient_Initialize(rac, AUDCLNT_SHAREMODE_SHARED,
                                  AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_RATEADJUST, 0, 0, mix, NULL) == S_OK,
          "inv: render Init");
    CHECK(IAudioClient_SetEventHandle(rac, rev) == S_OK, "inv: render SetEventHandle");
    CHECK(IAudioClient_Initialize(cac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL) == S_OK, "inv: cap Init");
    CHECK(IAudioClient_SetEventHandle(cac, cev) == S_OK, "inv: cap SetEventHandle");

    IAudioRenderClient *rc = NULL; IAudioClock *rclk = NULL; IAudioClock2 *rclk2 = NULL; IAudioClockAdjustment *radj = NULL;
    IAudioCaptureClient *cc = NULL; IAudioClock *cclk = NULL;
    IAudioClient_GetService(rac, &IID_IAudioRenderClient, (void **)&rc);
    IAudioClient_GetService(rac, &IID_IAudioClock, (void **)&rclk);
    IAudioClient_GetService(rac, &IID_IAudioClockAdjustment, (void **)&radj);
    if (rclk) IAudioClock_QueryInterface(rclk, &IID_IAudioClock2, (void **)&rclk2);
    IAudioClient_GetService(cac, &IID_IAudioCaptureClient, (void **)&cc);
    IAudioClient_GetService(cac, &IID_IAudioClock, (void **)&cclk);

    CHECK(IAudioClient_Start(rac) == S_OK && IAudioClient_Start(cac) == S_OK, "inv: Start both");
    CHECK(WaitForSingleObject(rev, 200) == WAIT_OBJECT_0, "inv: render event before unplug");
    ResetEvent(rev);

    /* Unplug the endpoint */
    CHECK(hook(1) == 0, "inv: unplug hook");
    CHECK(WaitForSingleObject(rev, 250) == WAIT_OBJECT_0, "inv: render event signaled on invalidation");

    UINT32 pad = 9, next = 9, fr = 9;
    BYTE *p = (void *)1;
    DWORD fl = 0;
    UINT64 pos = 0, qpc = 0;
    /* Render stream invalidated everywhere */
    CHECK(IAudioClient_GetCurrentPadding(rac, &pad) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: render GetCurrentPadding");
    CHECK(IAudioRenderClient_GetBuffer(rc, 480, &p) == AUDCLNT_E_DEVICE_INVALIDATED && !p, "inv: render GetBuffer");
    CHECK(IAudioRenderClient_ReleaseBuffer(rc, 0, 0) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: render ReleaseBuffer");
    CHECK(IAudioClock_GetPosition(rclk, &pos, &qpc) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: render GetPosition");
    if (rclk2) CHECK(IAudioClock2_GetDevicePosition(rclk2, &pos, &qpc) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: render GetDevicePosition");
    if (radj) CHECK(IAudioClockAdjustment_SetSampleRate(radj, (float)mix->nSamplesPerSec) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: render SetSampleRate");
    CHECK(IAudioClient_Stop(rac) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: render Stop");
    CHECK(IAudioClient_Reset(rac) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: render Reset");
    CHECK(IAudioClient_Start(rac) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: render Start");

    /* Capture stream invalidated everywhere */
    CHECK(IAudioClient_GetCurrentPadding(cac, &pad) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: cap GetCurrentPadding");
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == AUDCLNT_E_DEVICE_INVALIDATED && next == 0, "inv: cap GetNextPacketSize");
    CHECK(IAudioCaptureClient_GetBuffer(cc, &p, &fr, &fl, NULL, NULL) == AUDCLNT_E_DEVICE_INVALIDATED && !p && fr == 0, "inv: cap GetBuffer");
    CHECK(IAudioCaptureClient_ReleaseBuffer(cc, 0) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: cap ReleaseBuffer");
    CHECK(IAudioClock_GetPosition(cclk, &pos, &qpc) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: cap GetPosition");
    CHECK(IAudioClient_Stop(cac) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: cap Stop");
    CHECK(IAudioClient_Reset(cac) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: cap Reset");
    CHECK(IAudioClient_Start(cac) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: cap Start");

    /* Replug the endpoint: old clients MUST stay invalidated (sticky), new client works! */
    CHECK(hook(2) == 0, "inv: replug hook");
    CHECK(IAudioClient_GetCurrentPadding(rac, &pad) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: sticky render after replug");
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == AUDCLNT_E_DEVICE_INVALIDATED, "inv: sticky cap after replug");

    IAudioClient *fresh = new_client(dev);
    CHECK(fresh && IAudioClient_Initialize(fresh, AUDCLNT_SHAREMODE_SHARED, 0, 0, 0, mix, NULL) == S_OK &&
          IAudioClient_Start(fresh) == S_OK && IAudioClient_Stop(fresh) == S_OK, "inv: new client works after replug");
    if (fresh) IAudioClient_Release(fresh);

    if (cclk) IAudioClock_Release(cclk);
    if (cc) IAudioCaptureClient_Release(cc);
    if (radj) IAudioClockAdjustment_Release(radj);
    if (rclk2) IAudioClock2_Release(rclk2);
    if (rclk) IAudioClock_Release(rclk);
    if (rc) IAudioRenderClient_Release(rc);
    IAudioClient_Release(cac);
    IAudioClient_Release(rac);
    CloseHandle(cev);
    CloseHandle(rev);
    IMMDevice_Release(dev);
    CoTaskMemFree(id);

    /* PipeWire core_error(-EPIPE) -> stream invalidation -> cleanup_dead_core_locked -> lazy reconnect */
    if (null_mode) {
        CHECK(hook(4) == -1, "inv: core_error hook returns -1 on null endpoint");
    } else {
        static NotifCb pncb;
        memset(&pncb, 0, sizeof pncb);
        pncb.iface.lpVtbl = &ncb_vtbl; pncb.refs = 1;
        IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &pncb.iface);
        IMMDevice *pwdev = NULL;
        if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &pwdev) == S_OK && pwdev) {
            IAudioClient *pac = new_client(pwdev);
            HANDLE pev = CreateEventW(NULL, FALSE, FALSE, NULL);
            CHECK(pac && IAudioClient_Initialize(pac, AUDCLNT_SHAREMODE_SHARED,
                                                 AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_RATEADJUST, 0, 0, mix, NULL) == S_OK,
                  "pw-inv: Initialize");
            CHECK(IAudioClient_SetEventHandle(pac, pev) == S_OK, "pw-inv: SetEventHandle");
            IAudioRenderClient *prc = NULL; IAudioClock *pclk = NULL; IAudioClockAdjustment *padj = NULL;
            IAudioClient_GetService(pac, &IID_IAudioRenderClient, (void **)&prc);
            IAudioClient_GetService(pac, &IID_IAudioClock, (void **)&pclk);
            IAudioClient_GetService(pac, &IID_IAudioClockAdjustment, (void **)&padj);
            CHECK(IAudioClient_Start(pac) == S_OK, "pw-inv: Start");
            CHECK(WaitForSingleObject(pev, 250) == WAIT_OBJECT_0, "pw-inv: event before core_error");
            ResetEvent(pev);
            CHECK(hook(4) == 0, "pw-inv: simulate core_error(-EPIPE)");
            CHECK(WaitForSingleObject(pev, 250) == WAIT_OBJECT_0, "pw-inv: event woken on core_error");
            CHECK(IAudioClient_GetCurrentPadding(pac, &pad) == AUDCLNT_E_DEVICE_INVALIDATED, "pw-inv: follow_default GetCurrentPadding");
            CHECK(IAudioRenderClient_GetBuffer(prc, 480, &p) == AUDCLNT_E_DEVICE_INVALIDATED, "pw-inv: GetBuffer");
            CHECK(IAudioRenderClient_ReleaseBuffer(prc, 0, 0) == AUDCLNT_E_DEVICE_INVALIDATED, "pw-inv: ReleaseBuffer");
            CHECK(IAudioClock_GetPosition(pclk, &pos, &qpc) == AUDCLNT_E_DEVICE_INVALIDATED, "pw-inv: GetPosition");
            if (padj) CHECK(IAudioClockAdjustment_SetSampleRate(padj, (float)mix->nSamplesPerSec) == AUDCLNT_E_DEVICE_INVALIDATED, "pw-inv: SetSampleRate");
            CHECK(IAudioClient_Stop(pac) == AUDCLNT_E_DEVICE_INVALIDATED, "pw-inv: Stop");
            CHECK(IAudioClient_Reset(pac) == AUDCLNT_E_DEVICE_INVALIDATED, "pw-inv: Reset");
            CHECK(IAudioClient_Start(pac) == AUDCLNT_E_DEVICE_INVALIDATED, "pw-inv: Start");
            CHECK(wait_count(&pncb.notpresent, 1, 2000), "pw-inv: IMMNotificationClient saw NOTPRESENT");
            /* Trigger lazy reconnect while old invalidated client is still alive (tests ~PwStream post-disconnect!) */
            IMMDevice *pwdev2 = NULL;
            CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &pwdev2) == S_OK && pwdev2,
                  "pw-inv: lazy reconnect restored default endpoint");
            CHECK(IAudioClient_GetCurrentPadding(pac, &pad) == AUDCLNT_E_DEVICE_INVALIDATED,
                  "pw-inv: old client stays invalidated after reconnect");
            if (padj) IAudioClockAdjustment_Release(padj);
            if (pclk) IAudioClock_Release(pclk);
            if (prc) IAudioRenderClient_Release(prc);
            IAudioClient_Release(pac);
            CloseHandle(pev);
            IMMDevice_Release(pwdev);
            if (pwdev2) {
                IAudioClient *pac2 = new_client(pwdev2);
                HANDLE pev2 = CreateEventW(NULL, FALSE, FALSE, NULL);
                CHECK(pac2 && IAudioClient_Initialize(pac2, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL) == S_OK,
                      "pw-inv: post-reconnect Initialize");
                CHECK(IAudioClient_SetEventHandle(pac2, pev2) == S_OK && IAudioClient_Start(pac2) == S_OK &&
                      WaitForSingleObject(pev2, 300) == WAIT_OBJECT_0 && IAudioClient_Stop(pac2) == S_OK,
                      "pw-inv: post-reconnect event-driven playback");
                if (pac2) IAudioClient_Release(pac2);
                CloseHandle(pev2);
                IMMDevice_Release(pwdev2);
            }
        }
        IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &pncb.iface);
    }
    CoTaskMemFree(mix);
}

/* IDeviceTopology of an endpoint (Where Winds Meet asks for it): one connector, no subunit, as "Device Topologies" of the Core
 * Audio documentation describes every endpoint's (no sound device on the Windows machines that recorded: documented values
 * only). Behind the connector is the sound server, not another device topology: E_NOTFOUND, as documented for that case. */
static void test_topology(IMMDevice *dev, const WCHAR *id, EDataFlow flow)
{
    static const GUID node[2] = { { 0xDFF21CE1, 0xF70F, 0x11D0, { 0xB9, 0x17, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96 } },
                                  { 0xDFF21BE1, 0xF70F, 0x11D0, { 0xB9, 0x17, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96 } } };
    IDeviceTopology *t = NULL, *t2 = NULL;
    IConnector *c = NULL, *c2 = (void *)1;
    IPart *p = NULL, *p2 = NULL;
    ISubUnit *su = (void *)1;
    IControlInterface *ci = (void *)1;
    IPartsList *pl = (void *)1;
    IUnknown *u1 = NULL, *u2 = NULL;
    UINT n = 9, lid = 0;
    LPWSTR s = NULL;
    BOOL on = FALSE;
    ConnectorType ct = 9;
    DataFlow df = 9;
    PartType pt = 9;
    GUID g;
    CHECK(IMMDevice_Activate(dev, &IID_IDeviceTopology, CLSCTX_ALL, NULL, (void **)&t) == S_OK && t, "Activate IDeviceTopology");
    if (!t) return;
    CHECK(IDeviceTopology_GetConnectorCount(t, &n) == S_OK && n == 1, "topology: %u connectors", n);
    CHECK(IDeviceTopology_GetSubunitCount(t, &n) == S_OK && n == 0, "topology: %u subunits", n);
    CHECK(IDeviceTopology_GetConnectorCount(t, NULL) == E_POINTER && IDeviceTopology_GetSubunitCount(t, NULL) == E_POINTER, "topology: counts to NULL");
    CHECK(IDeviceTopology_GetSubunit(t, 0, &su) == E_INVALIDARG && !su, "topology: GetSubunit(0)");
    CHECK(IDeviceTopology_GetConnector(t, 1, &c2) == E_INVALIDARG && !c2, "topology: GetConnector(1)");
    CHECK(IDeviceTopology_GetConnector(t, 0, NULL) == E_POINTER, "topology: GetConnector to NULL");
    CHECK(IDeviceTopology_GetDeviceId(t, &s) == S_OK && s && !wcscmp(s, id), "topology: device ID %ls", s ? s : L"-");
    CoTaskMemFree(s);
    CHECK(IDeviceTopology_GetConnector(t, 0, &c) == S_OK && c, "topology: GetConnector(0)");
    if (!c) { IDeviceTopology_Release(t); return; }
    CHECK(IConnector_GetType(c, &ct) == S_OK && ct == Unknown_Connector, "connector: type %d", ct);
    CHECK(IConnector_GetDataFlow(c, &df) == S_OK && df == (flow == eRender ? In : Out), "connector: flow %d", df);
    CHECK(IConnector_IsConnected(c, &on) == S_OK && on == TRUE, "connector: connected %d", on);
    c2 = (void *)1;
    CHECK(IConnector_GetConnectedTo(c, &c2) == E_NOTFOUND && !c2 && IConnector_GetConnectedTo(c, NULL) == E_POINTER, "connector: GetConnectedTo");
    s = (void *)1;
    CHECK(IConnector_GetDeviceIdConnectedTo(c, &s) == E_NOTFOUND && !s, "connector: GetDeviceIdConnectedTo");
    s = (void *)1;
    CHECK(IConnector_GetConnectorIdConnectedTo(c, &s) == E_NOTFOUND && !s, "connector: GetConnectorIdConnectedTo");
    CHECK(IConnector_ConnectTo(c, NULL) == E_POINTER && IConnector_ConnectTo(c, (IConnector *)t) == E_NOINTERFACE &&
          IConnector_ConnectTo(c, c) == E_INVALIDARG, "connector: ConnectTo");
    CHECK(IConnector_Disconnect(c) == HRESULT_FROM_WIN32(ERROR_FILE_READ_ONLY), "connector: Disconnect");
    CHECK(IConnector_QueryInterface(c, &IID_IPart, (void **)&p) == S_OK && p, "connector: IPart");
    if (p) {
        CHECK(IPart_GetPartType(p, &pt) == S_OK && pt == Connector, "part: type %d", pt);
        CHECK(IPart_GetSubType(p, &g) == S_OK && IsEqualGUID(&g, &node[flow == eCapture]), "part: subtype");
        s = NULL;
        CHECK(IPart_GetName(p, &s) == S_OK && s && *s, "part: name");
        CoTaskMemFree(s);
        s = NULL;
        CHECK(IPart_GetGlobalId(p, &s) == S_OK && s && *s, "part: global ID");
        CoTaskMemFree(s);
        CHECK(IPart_GetLocalId(p, &lid) == S_OK && IDeviceTopology_GetPartById(t, lid, &p2) == S_OK && p2 == p, "part: local ID %x", lid);
        if (p2) IPart_Release(p2);
        CHECK(IDeviceTopology_GetPartById(t, lid + 1, &p2) == E_INVALIDARG && !p2, "topology: no such part");
        CHECK(IPart_GetControlInterfaceCount(p, &n) == S_OK && n == 0 && IPart_GetControlInterface(p, 0, &ci) == E_INVALIDARG && !ci, "part: controls");
        CHECK(IPart_EnumPartsIncoming(p, &pl) == E_NOTFOUND && !pl, "part: incoming");
        pl = (void *)1;
        CHECK(IPart_EnumPartsOutgoing(p, &pl) == E_NOTFOUND && !pl, "part: outgoing");
        pl = (void *)1;
        CHECK(IDeviceTopology_GetSignalPath(t, p, p, FALSE, &pl) == E_NOTFOUND && !pl && IDeviceTopology_GetSignalPath(t, p, NULL, FALSE, &pl) == E_POINTER &&
              IDeviceTopology_GetSignalPath(t, p, (IPart *)t, FALSE, &pl) == E_NOINTERFACE, "topology: GetSignalPath");
        IUnknown *none = (void *)1;
        CHECK(IPart_Activate(p, CLSCTX_INPROC_SERVER, &IID_IAudioVolumeLevel, (void **)&none) == E_NOINTERFACE && !none &&
              IPart_Activate(p, CLSCTX_LOCAL_SERVER, &IID_IAudioVolumeLevel, (void **)&none) == E_INVALIDARG, "part: Activate");
        CHECK(IPart_RegisterControlChangeCallback(p, &IID_IAudioVolumeLevel, NULL) == E_POINTER &&
              IPart_UnregisterControlChangeCallback(p, NULL) == E_INVALIDARG &&
              IPart_UnregisterControlChangeCallback(p, (IControlChangeNotify *)&test_ctx) == E_NOTFOUND, "part: change callback");
        CHECK(IPart_GetTopologyObjects(p, &t2) == S_OK && t2 == t, "part: topology");
        if (t2) IDeviceTopology_Release(t2);
        IPart_QueryInterface(p, &IID_IUnknown, (void **)&u1);
        IConnector_QueryInterface(c, &IID_IUnknown, (void **)&u2);
        CHECK(u1 && u1 == u2, "connector and part: one identity");
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);
    }
    IDeviceTopology_Release(t);   /* the connector and the part keep it */
    CHECK(IConnector_IsConnected(c, &on) == S_OK && on == TRUE, "connector after its topology's release");
    IConnector_Release(c);
    if (p) CHECK(IPart_Release(p) == 0, "topology: a reference is left");
}

/* Deterministic quantum-pacing regression suite (audio.exe quantum with TITANIA_TEST_HOOKS=1 and
 * TITANIA_TEST_AUDIO_MOCK=1024): exercises the real AudioClient::run() + lock-free RT quantum
 * consumer across PipeWire quanta (256/512/768/1024/2048), 48 kHz & 44.1 kHz, IAudioClient3
 * low-latency periods (144/240), exclusive mode (bufsize == period), early first quantum, Reset()
 * restart, and immediate drain on ReleaseBuffer().
 * Periods, quanta and refills are on the mock's virtual clock: it moves only in vwait and vsleep, once the stream's thread
 * has nothing left to do. Bug: they were on the real clock, and the test compared how late the host woke its threads. */
static LONGLONG (WINAPI *vhook)(int);
static LONGLONG vnow(void) { return vhook(17); }   /* ns */
static DWORD vwait(HANDLE ev, DWORD ms)            /* WaitForSingleObject on the virtual clock; ev NULL: only the time */
{
    LONGLONG end = vnow() + ms * 1000000LL;
    for (LONGLONG us = 0;;) {
        if (vhook(0x40000 | (int)us) != 0) { CHECK(0, "the stream's thread does not go back to sleep"); return WAIT_FAILED; }
        if (ev && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0) return WAIT_OBJECT_0;
        us = (end - vnow() + 999) / 1000;
        if (us <= 0) return WAIT_TIMEOUT;
        if (us > 0xFFFF) us = 0xFFFF;
    }
}
static void vsleep(DWORD ms) { vwait(NULL, ms); }
static void run_quantum_case(IMMDevice *dev, LONGLONG (WINAPI *hook)(int), const char *label,
                             UINT32 quantum, UINT32 rate, UINT32 period_frames,
                             int exclusive, int fill_all, UINT32 early_first_ms, int check_reset, int prefill)
{
    CHECK(hook(0x10000 | (int)quantum) == 0, "%s: set mock quantum %u", label, quantum);
    CHECK(hook(0x20000 | (int)early_first_ms) == 0, "%s: set early_first_ms %u", label, early_first_ms);

    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, rate, rate * 8, 8, 32, 0 };
    IAudioClient3 *ac3 = NULL;
    IAudioClient *ac = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient3, CLSCTX_ALL, NULL, (void **)&ac3) == S_OK && ac3, "%s: Activate", label);
    if (!ac3) return;
    IAudioClient3_QueryInterface(ac3, &IID_IAudioClient, (void **)&ac);

    HRESULT hr;
    if (exclusive) {
        REFERENCE_TIME p_rt = (REFERENCE_TIME)((UINT64)period_frames * 10000000ULL / rate);
        hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_EXCLUSIVE, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, p_rt, p_rt, &wf, NULL);
    } else if (period_frames != (UINT32)((UINT64)rate * 100000ULL / 10000000ULL)) {
        hr = IAudioClient3_InitializeSharedAudioStream(ac3, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, period_frames, &wf, NULL);
    } else {
        DWORD sflags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK | (rate != 48000 ? 0x80000000u /* AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM */ : 0u);
        REFERENCE_TIME dur = rate == 192000 ? 400000 : 0;   /* 40 ms (7680 frames at 192 kHz, like XAudio2 2.9) */
        hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, sflags, dur, 0, &wf, NULL);
    }
    CHECK(hr == S_OK, "%s: Initialize hr=%lx", label, hr);
    if (hr != S_OK) { IAudioClient_Release(ac); IAudioClient3_Release(ac3); return; }
    {
        UINT32 def_pf = (UINT32)((UINT64)rate * 100000ULL / 10000000ULL);
        int exp_ll = (exclusive || period_frames < def_pf) ? 1 : 0;
        CHECK(hook(16) == exp_ll, "%s: low_latency=%lld want=%d", label, (long long)hook(16), exp_ll);
    }

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IAudioClient_SetEventHandle(ac, ev) == S_OK, "%s: SetEventHandle", label);
    UINT32 bufsize = 0;
    IAudioClient_GetBufferSize(ac, &bufsize);
    if (exclusive) CHECK(bufsize == period_frames, "%s: exclusive bufsize %u == period %u", label, bufsize, period_frames);

    /* GetStreamLatency before Start must already include seeded quantum */
    REFERENCE_TIME lat = 0;
    IAudioClient_GetStreamLatency(ac, &lat);
    UINT64 lat_frames = (UINT64)lat * rate / 10000000ULL;
    UINT32 exp_buf = period_frames + (quantum > period_frames ? quantum : period_frames);
    CHECK(lat_frames >= exp_buf, "%s: GetStreamLatency %llu frames < buffered %u", label, (unsigned long long)lat_frames, exp_buf);

    IAudioRenderClient *rc = NULL;
    CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc, "%s: GetService render", label);
    BYTE *p = NULL;
    if (prefill) {
        CHECK(IAudioRenderClient_GetBuffer(rc, bufsize, &p) == S_OK, "%s: prefill GetBuffer(%u)", label, bufsize);
        if (p) { memset(p, 0, (size_t)bufsize * wf.nBlockAlign); IAudioRenderClient_ReleaseBuffer(rc, bufsize, 0); }
    }

    CHECK(IAudioClient_Start(ac) == S_OK, "%s: Start", label);
    LONGLONG q0 = 0, q1 = 0, qh = 0;
    int ev_half = 0;
    int ev_total = 0, ev_base = 0, timeouts = 0, too_large = 0, bursts = 0;
    const LONGLONG target_quanta = 32;
    DWORD deadline = GetTickCount() + 6000;
    while (hook(13) < target_quanta && GetTickCount() < deadline) {
        if (vwait(ev, 500) != WAIT_OBJECT_0) { timeouts++; continue; }
        ev_total++;
        if (ev_total == 6) { q0 = vnow(); ev_base = ev_total; }
        LONGLONG prev = q1;
        q1 = vnow();
        if (!qh && hook(13) >= target_quanta / 2) { qh = q1; ev_half = ev_total; }
        /* a priming event overlapping the periodic one: two events < period/4 apart in steady state */
        if (ev_total > 6 && (q1 - prev) * 4 * (LONGLONG)rate < (LONGLONG)period_frames * 1000000000LL) bursts++;
        UINT32 pad = 0;
        IAudioClient_GetCurrentPadding(ac, &pad);
        UINT32 room = bufsize > pad ? bufsize - pad : 0;
        UINT32 want = fill_all ? room : period_frames;
        if (exclusive) {
            hr = IAudioRenderClient_GetBuffer(rc, period_frames, &p);
            if (hr == S_OK) {
                memset(p, 0, (size_t)period_frames * wf.nBlockAlign);
                IAudioRenderClient_ReleaseBuffer(rc, period_frames, 0);
            } else {
                too_large++;
            }
        } else if (want && room >= want) {
            if (IAudioRenderClient_GetBuffer(rc, want, &p) == S_OK) {
                memset(p, 0, (size_t)want * wf.nBlockAlign);
                IAudioRenderClient_ReleaseBuffer(rc, want, 0);
            }
        } else if (!fill_all) {
            too_large++;
        }
    }
    LONGLONG quanta = hook(13), tot_und = hook(10), first_und = hook(11), steady_und = hook(12);
    IAudioClient_Stop(ac);

    double elapsed = q0 && q1 > q0 ? (double)(q1 - q0) / 1e9 : 0.0;
    double actual_hz = elapsed > 0.0 ? (double)(ev_total - ev_base) / elapsed : 0.0;
    double expect_hz = (double)rate / (double)period_frames;
    double err_pct = expect_hz > 0.0 ? fabs(actual_hz - expect_hz) * 100.0 / expect_hz : 100.0;
    printf("quantum[%s]: q=%u rate=%u period=%u buf=%u quanta=%lld ev=%d rate=%.2fHz (exp %.2fHz, err %.2f%%) und=%lld (first=%lld steady=%lld) too_large=%d bursts=%d\n",
           label, quantum, rate, period_frames, bufsize, (long long)quanta, ev_total, actual_hz, expect_hz, err_pct,
           (long long)tot_und, (long long)first_und, (long long)steady_und, too_large, bursts);
    CHECK(quanta >= target_quanta, "%s: ran only %lld quanta", label, (long long)quanta);
    CHECK(timeouts == 0, "%s: timeouts %d", label, timeouts);
    CHECK(steady_und == 0, "%s: steady-state underrun %lld frames", label, (long long)steady_und);
    if (prefill && (bufsize >= quantum || !early_first_ms))
        CHECK(first_und == 0, "%s: first-quantum underrun %lld frames", label, (long long)first_und);
    if (!fill_all) CHECK(too_large == 0, "%s: GetBuffer insufficient room %d times", label, too_large);
    else CHECK(bursts == 0, "%s: %d double-event bursts (priming overlapped the periodic event)", label, bursts);
    CHECK(err_pct <= 2.0, "%s: event rate %.2f Hz vs expected %.2f Hz (%.2f%% off)", label, actual_hz, expect_hz, err_pct);
    /* the second half has no priming events: one event a period, to the nanosecond (each period is rounded down by less than one) */
    LONGLONG off = (LONGLONG)((double)(ev_total - ev_half) * period_frames * 1e9 / rate) - (q1 - qh);
    CHECK(qh && ev_total > ev_half && off >= -1 && off <= ev_total - ev_half, "%s: the last %d periods are %lld ns off", label, ev_total - ev_half, (long long)off);

    if (check_reset) {
        /* Verify Stop -> Reset -> prefill -> Start has zero first-quantum underrun (flush/drop_to_ fix) */
        CHECK(IAudioClient_Reset(ac) == S_OK, "%s: Reset", label);
        CHECK(hook(0x20000 | 2) == 0, "%s: early_first_ms=2 for reset", label);
        CHECK(IAudioRenderClient_GetBuffer(rc, bufsize, &p) == S_OK, "%s: post-Reset prefill", label);
        if (p) { memset(p, 0, (size_t)bufsize * wf.nBlockAlign); IAudioRenderClient_ReleaseBuffer(rc, bufsize, 0); }
        LONGLONG und_before = hook(10), q_before = hook(13);
        CHECK(IAudioClient_Start(ac) == S_OK, "%s: post-Reset Start", label);
        DWORD d2 = GetTickCount() + 2000;
        while (hook(13) < q_before + 5 && GetTickCount() < d2) {
            if (vwait(ev, 200) == WAIT_OBJECT_0) {
                UINT32 pad = 0; IAudioClient_GetCurrentPadding(ac, &pad);
                UINT32 room = bufsize > pad ? bufsize - pad : 0;
                if (room && IAudioRenderClient_GetBuffer(rc, room, &p) == S_OK) {
                    memset(p, 0, (size_t)room * wf.nBlockAlign);
                    IAudioRenderClient_ReleaseBuffer(rc, room, 0);
                }
            }
        }
        LONGLONG und_after = hook(10);
        IAudioClient_Stop(ac);
        CHECK(und_after == und_before, "%s: post-Reset underrun %lld frames", label, (long long)(und_after - und_before));
    }

    CloseHandle(ev);
    IAudioRenderClient_Release(rc);
    IAudioClient_Release(ac);
    IAudioClient3_Release(ac3);
}

static void test_immediate_drain(IMMDevice *dev, LONGLONG (WINAPI *hook)(int))
{
    /* Regression for Bug 2: newly released frames must drain from AudioClient::ring_ to the server
     * ring immediately on ReleaseBuffer(), NOT sit trapped across a 42.67 ms (q=2048) quantum! */
    CHECK(hook(0x10000 | 2048) == 0, "drain: set q=2048");
    CHECK(hook(0x20000 | 0) == 0, "drain: set early_first_ms=0");
    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    IAudioClient *ac = new_client(dev);
    CHECK(ac && IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, &wf, NULL) == S_OK,
          "drain: Initialize");
    if (!ac) return;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    IAudioClient_SetEventHandle(ac, ev);
    IAudioRenderClient *rc = NULL;
    IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
    /* Start with empty buffer: server ring has writable = 2528 > 0 */
    CHECK(IAudioClient_Start(ac) == S_OK, "drain: Start");
    /* Consume the initial Start event so AudioClient::run() is asleep in wait_event() */
    CHECK(vwait(ev, 200) == WAIT_OBJECT_0, "drain: Start event");
    vsleep(2);   /* middle of 10 ms period and 42.67 ms quantum */
    LONGLONG w0 = hook(14);
    BYTE *p = NULL;
    CHECK(IAudioRenderClient_GetBuffer(rc, 480, &p) == S_OK, "drain: GetBuffer(480)");
    LONGLONG t0 = vnow();
    if (p) { memset(p, 0, 480 * 8); CHECK(IAudioRenderClient_ReleaseBuffer(rc, 480, 0) == S_OK, "drain: ReleaseBuffer(480)"); }
    LONGLONG w1 = w0;
    double ms = 0.0;
    for (;;) {
        vsleep(0);   /* the stream's thread has done what ReleaseBuffer woke it for */
        w1 = hook(14);
        ms = (double)(vnow() - t0) / 1e6;
        if (w1 >= w0 + 480 || ms >= 20.0) break;
        vsleep(1);
    }
    UINT32 pad = 999;
    IAudioClient_GetCurrentPadding(ac, &pad);
    IAudioClient_Stop(ac);
    printf("drain: ReleaseBuffer(480) drained to server in %.2f ms (written %lld -> %lld, pad=%u)\n",
           ms, (long long)w0, (long long)w1, pad);
    CHECK(w1 >= w0 + 480 && ms == 0.0 && pad == 0, "drain: trapped in AudioClient::ring_ (%.2f ms, delta %lld, pad %u)",
          ms, (long long)(w1 - w0), pad);
    CloseHandle(ev);
    IAudioRenderClient_Release(rc);
    IAudioClient_Release(ac);
}

static void test_underrun_recovery(IMMDevice *dev, LONGLONG (WINAPI *hook)(int))
{
    /* Regression: after a mid-stream scheduling stall causes an RT underrun at q=8192 / 192 kHz,
     * a 1-period-per-event app must re-prime and recover cleanly instead of locking into permanent
     * per-quantum underruns. */
    CHECK(hook(0x10000 | 8192) == 0, "recover: set q=8192");
    CHECK(hook(0x20000 | 2) == 0, "recover: set early_first_ms=2");
    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 192000, 192000 * 8, 8, 32, 0 };
    IAudioClient *ac = new_client(dev);
    DWORD sflags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK | 0x80000000u /* AUTOCONVERTPCM */;
    CHECK(ac && IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, sflags, 400000, 0, &wf, NULL) == S_OK, "recover: Initialize");
    if (!ac) return;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    IAudioClient_SetEventHandle(ac, ev);
    IAudioRenderClient *rc = NULL;
    IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
    CHECK(IAudioClient_Start(ac) == S_OK, "recover: Start");

    int stalled = 0;
    LONGLONG und_post_stall = -1, q_post_stall = 0;
    DWORD deadline = GetTickCount() + 5000;
    while (hook(13) < 30 && GetTickCount() < deadline) {
        if (vwait(ev, 500) != WAIT_OBJECT_0) continue;
        if (!stalled && hook(13) >= 5) {
            stalled = 1;
            vsleep(90);   /* force a genuine mid-stream underrun */
            continue;
        }
        BYTE *p = NULL;
        if (IAudioRenderClient_GetBuffer(rc, 1920, &p) == S_OK) {
            memset(p, 0, 1920 * 8);
            IAudioRenderClient_ReleaseBuffer(rc, 1920, 0);
        }
        if (stalled && und_post_stall < 0 && hook(13) >= 9) {
            und_post_stall = hook(10);
            q_post_stall = hook(13);
        }
    }
    LONGLONG und_end = hook(10), q_end = hook(13);
    IAudioClient_Stop(ac);
    printf("recover[q8192-192k]: q=%lld..%lld post_stall_und=%lld (total=%lld)\n",
           (long long)q_post_stall, (long long)q_end,
           (long long)(und_post_stall >= 0 ? und_end - und_post_stall : -1), (long long)und_end);
    CHECK(stalled && und_post_stall >= 0 && q_end >= 30, "recover: did not finish recovery window");
    CHECK(und_post_stall >= 0 && und_end == und_post_stall, "recover: continued underrunning after stall (%lld frames)",
          (long long)(und_end - und_post_stall));
    CloseHandle(ev);
    IAudioRenderClient_Release(rc);
    IAudioClient_Release(ac);
}

static void test_idle_event_pacing(IMMDevice *dev, LONGLONG (WINAPI *hook)(int))
{
    /* Regression: an idle event-driven render stream (writing 0 frames) underruns every RT quantum
     * and must stay at the ~100 Hz WASAPI period cadence rather than firing extra events per quantum. */
    CHECK(hook(0x10000 | 256) == 0, "idle: set q=256");
    CHECK(hook(0x20000 | 2) == 0, "idle: set early_first_ms=2");
    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    IAudioClient *ac = new_client(dev);
    CHECK(ac && IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, &wf, NULL) == S_OK, "idle: Initialize");
    if (!ac) return;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    IAudioClient_SetEventHandle(ac, ev);
    CHECK(IAudioClient_Start(ac) == S_OK, "idle: Start");
    LONGLONG t0 = vnow();
    int events = 0;
    for (;;) {
        if (vnow() - t0 >= 150 * 1000000LL) break;
        if (vwait(ev, 50) == WAIT_OBJECT_0) events++;
    }
    LONGLONG quanta = hook(13);
    IAudioClient_Stop(ac);
    printf("idle[q256-48k]: %d events in 150 ms across %lld underrun quanta\n", events, (long long)quanta);
    CHECK(quanta >= 20 && events >= 12 && events <= 19, "idle: unexpected event storm (%d events across %lld quanta)", events, (long long)quanta);
    CloseHandle(ev);
    IAudioClient_Release(ac);
}

static int test_quantum_pacing(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en,
          "quantum: MMDeviceEnumerator");
    if (!en) return 1;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev, "quantum: default endpoint");
    HMODULE mm = GetModuleHandleA("mmdevapi.dll");
    if (!mm) mm = LoadLibraryA("mmdevapi.dll");
    LONGLONG (WINAPI *hook)(int) = mm ? (void *)GetProcAddress(mm, "TitaniaAudioTest") : NULL;
    CHECK(hook != NULL, "quantum: TitaniaAudioTest hook available");
    if (dev && hook) {
        vhook = hook;
        CHECK(hook(0x30001) == 0, "quantum: virtual clock");
        test_immediate_drain(dev, hook);
        run_quantum_case(dev, hook, "q1024-48k-p480-fixed-early", 1024, 48000, 480, 0, 0, 2, 0, 1);
        run_quantum_case(dev, hook, "q1024-48k-p480-noprefill",   1024, 48000, 480, 0, 0, 2, 0, 0);
        run_quantum_case(dev, hook, "q1024-48k-p480-fill-reset",  1024, 48000, 480, 0, 1, 2, 1, 1);
        run_quantum_case(dev, hook, "q1024-48k-p144-ia3",         1024, 48000, 144, 0, 0, 0, 0, 1);
        run_quantum_case(dev, hook, "q1024-48k-p240-ia3",         1024, 48000, 240, 0, 0, 0, 0, 1);
        run_quantum_case(dev, hook, "q512-48k-p480-fixed",         512, 48000, 480, 0, 0, 2, 0, 1);
        run_quantum_case(dev, hook, "q768-48k-p480-fixed",         768, 48000, 480, 0, 0, 2, 0, 1);
        run_quantum_case(dev, hook, "q2048-48k-p480-fixed",       2048, 48000, 480, 0, 0, 0, 0, 1);
        run_quantum_case(dev, hook, "q2048-48k-p480-early",       2048, 48000, 480, 0, 0, 2, 0, 1);
        run_quantum_case(dev, hook, "q8192-192k-p1920-early",     8192, 192000, 1920, 0, 0, 2, 0, 1);
        run_quantum_case(dev, hook, "q8192-192k-p1920-noprefill", 8192, 192000, 1920, 0, 0, 2, 0, 0);
        run_quantum_case(dev, hook, "q8192-192k-p1920-fill",      8192, 192000, 1920, 0, 1, 2, 0, 1);
        run_quantum_case(dev, hook, "q256-48k-p480-fixed",         256, 48000, 480, 0, 0, 2, 0, 1);
        run_quantum_case(dev, hook, "q1024-44.1k-p441-fixed",     1024, 44100, 441, 0, 0, 2, 0, 1);
        run_quantum_case(dev, hook, "q1024-48k-p480-exclusive",   1024, 48000, 480, 1, 0, 0, 0, 1);
        test_underrun_recovery(dev, hook);
        test_idle_event_pacing(dev, hook);
    }
    if (dev) IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
    printf("%s\n", ok ? "AUDIO QUANTUM OK" : "AUDIO QUANTUM FAIL");
    return !ok;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "quantum")) return test_quantum_pacing();
    double secs = argc > 1 ? atof(argv[1]) : 1.0;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en, "CoCreateInstance(MMDeviceEnumerator) hr=%lx", hr);
    if (!en) { printf("AUDIO FAIL\n"); return 1; }
    char envbuf[8];
    devices_mode = GetEnvironmentVariableA("TITANIA_TEST_DEVICES", envbuf, sizeof envbuf) > 0;
    int null_mode = 0;   /* no sound server: the null endpoint (also when a forced backend is unreachable) */

    /* ---- IMMNotificationClient: the runner adds and removes a sink once this is registered */
    static NotifCb ncb;
    ncb.iface.lpVtbl = &ncb_vtbl; ncb.refs = 1;
    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, NULL) == E_POINTER, "RegisterEndpointNotificationCallback(NULL)");
    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &ncb.iface) == S_OK, "RegisterEndpointNotificationCallback");
    CHECK(ncb.refs == 1, "RegisterEndpointNotificationCallback does not AddRef (%ld)", ncb.refs);
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, (IMMNotificationClient *)&test_ctx) == E_NOTFOUND, "Unregister unknown callback");
    if (devices_mode) touch("audio-ready-hotplug");

    /* ---- EnumAudioEndpoints argument checks */
    IMMDeviceCollection *badcol = (void *)1;
    CHECK(IMMDeviceEnumerator_EnumAudioEndpoints(en, 7, DEVICE_STATE_ACTIVE, &badcol) == E_INVALIDARG && !badcol, "EnumAudioEndpoints(bad flow)");
    CHECK(IMMDeviceEnumerator_EnumAudioEndpoints(en, eAll, DEVICE_STATEMASK_ALL + 1, &badcol) == E_INVALIDARG, "EnumAudioEndpoints(bad mask)");
    CHECK(IMMDeviceEnumerator_EnumAudioEndpoints(en, eAll, DEVICE_STATEMASK_ALL, NULL) == E_POINTER, "EnumAudioEndpoints(NULL)");

    IMMDeviceCollection *col; UINT n = 0;
    IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, &col);
    IMMDeviceCollection_GetCount(col, &n); IMMDeviceCollection_Release(col);
    CHECK(n >= 1, "render endpoints %u", n);
    IMMDeviceEnumerator_EnumAudioEndpoints(en, eCapture, DEVICE_STATE_ACTIVE, &col);
    UINT nc = 9; IMMDeviceCollection_GetCount(col, &nc); IMMDeviceCollection_Release(col);

    IMMDevice *dev = NULL;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK, "default endpoint");
    LPWSTR id; IMMDevice_GetId(dev, &id);
    IMMDevice *dev2 = NULL;
    CHECK(IMMDeviceEnumerator_GetDevice(en, id, &dev2) == S_OK, "GetDevice(id)");
    if (dev2) IMMDevice_Release(dev2);
    /* not an endpoint ID: E_INVALIDARG; a well-formed ID of no endpoint: not found (bug: E_NOTFOUND for both) */
    dev2 = (void *)1;
    CHECK(IMMDeviceEnumerator_GetDevice(en, L"notadevice", &dev2) == E_INVALIDARG && !dev2, "GetDevice(notadevice)");
    CHECK(IMMDeviceEnumerator_GetDevice(en, L"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}", &dev2) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND), "GetDevice(unknown ID)");
    CHECK(IMMDeviceEnumerator_GetDevice(en, NULL, &dev2) == E_POINTER && IMMDeviceEnumerator_GetDevice(en, id, NULL) == E_POINTER, "GetDevice(NULL)");
    /* OpenPropertyStore: an unknown access mode is E_INVALIDARG, the output untouched (bug: S_OK) */
    {
        IPropertyStore *bad = (void *)0x1234;
        CHECK(IMMDevice_OpenPropertyStore(dev, 3, &bad) == E_INVALIDARG && bad == (void *)0x1234, "OpenPropertyStore(3)");
        CHECK(IMMDevice_OpenPropertyStore(dev, STGM_READ, NULL) == E_POINTER, "OpenPropertyStore(NULL)");
    }
    IMMEndpoint *ep = NULL, *ep2 = NULL; EDataFlow flow = 9;
    CHECK(IMMDevice_QueryInterface(dev, &IID_IMMEndpoint, (void **)&ep) == S_OK && IMMEndpoint_GetDataFlow(ep, &flow) == S_OK && flow == eRender, "IMMEndpoint");
    CHECK(IMMDevice_QueryInterface(dev, &IID_IMMEndpoint, (void **)&ep2) == S_OK && ep2 == ep, "IMMEndpoint identity");
    if (ep2) IMMEndpoint_Release(ep2);
    IMMEndpoint_Release(ep);
    /* IMMDevice::Activate for IDirectSound8 and DirectShow IBaseFilter */
    {
        static const GUID iid_ds8 = { 0xC50A7E93, 0xF395, 0x4834, { 0x9E, 0xF6, 0x7F, 0xA9, 0x9D, 0xE5, 0x09, 0x66 } };
        static const GUID iid_bf  = { 0x56A86895, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
        IUnknown *u = NULL;
        CHECK(IMMDevice_Activate(dev, &iid_ds8, CLSCTX_ALL, NULL, (void **)&u) == S_OK && u, "Activate IDirectSound8");
        if (u) IUnknown_Release(u);
        u = NULL;
        CHECK(IMMDevice_Activate(dev, &iid_bf, CLSCTX_ALL, NULL, (void **)&u) == S_OK && u, "Activate IBaseFilter");
        if (u) IUnknown_Release(u);
    }
    test_topology(dev, id, eRender);
    IPropertyStore *ps; PROPVARIANT pv; PropVariantInit(&pv);
    IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps);
    IPropertyStore_GetValue(ps, &PKEY_Device_FriendlyName, &pv);
    CHECK(pv.vt == VT_LPWSTR, "FriendlyName vt=%d", pv.vt);
    printf("endpoint: %ls  id=%ls  (%u render, %u capture)\n", pv.vt == VT_LPWSTR ? pv.pwszVal : L"?", id, n, nc);
    null_mode = pv.vt == VT_LPWSTR && !wcscmp(pv.pwszVal, L"Speakers (High Definition Audio Device)");   /* the null endpoint's Windows-style name */
    if (null_mode) printf("null endpoint\n");
    {
        PROPVARIANT pdesc, pif, pdevif; PropVariantInit(&pdesc); PropVariantInit(&pif); PropVariantInit(&pdevif);
        static const PROPERTYKEY pkey_devif = { { 0x233164c8, 0x1b2c, 0x4c7d, { 0xbc, 0x68, 0xb6, 0x71, 0x68, 0x7a, 0x25, 0x67 } }, 1 };
        IPropertyStore_GetValue(ps, &PKEY_Device_DeviceDesc, &pdesc);
        IPropertyStore_GetValue(ps, &PKEY_DeviceInterface_FriendlyName, &pif);
        IPropertyStore_GetValue(ps, &pkey_devif, &pdevif);
        CHECK(pdesc.vt == VT_LPWSTR && pif.vt == VT_LPWSTR && pv.vt == VT_LPWSTR, "DeviceDesc/InterfaceFriendlyName");
        if (pdesc.vt == VT_LPWSTR && pif.vt == VT_LPWSTR && pv.vt == VT_LPWSTR) {
            WCHAR expect[512];
            swprintf(expect, 512, L"%ls (%ls)", pdesc.pwszVal, pif.pwszVal);
            CHECK(!wcscmp(pv.pwszVal, expect), "FriendlyName == DeviceDesc (Interface)");
        }
        CHECK(pdevif.vt == VT_LPWSTR && wcsstr(pdevif.pwszVal, L"SWD#MMDEVAPI#"), "AudioEndpoint_DeviceInterface");
        PropVariantClear(&pdesc); PropVariantClear(&pif); PropVariantClear(&pdevif);
    }
    PropVariantClear(&pv); CoTaskMemFree(id);
    IPropertyStore_GetValue(ps, &PKEY_AudioEngine_DeviceFormat, &pv);
    static const GUID k_pcm_sub = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    CHECK(pv.vt == VT_BLOB && pv.blob.cbSize >= sizeof(WAVEFORMATEXTENSIBLE) &&
          ((WAVEFORMATEX *)pv.blob.pBlobData)->wBitsPerSample == 16 &&
          IsEqualGUID(&((WAVEFORMATEXTENSIBLE *)pv.blob.pBlobData)->SubFormat, &k_pcm_sub),
          "DeviceFormat PCM16 blob");
    PropVariantClear(&pv); IPropertyStore_Release(ps);
    IMMDevice *cap = (void *)1;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eCapture, eConsole, &cap);
    if (null_mode) CHECK(hr == E_NOTFOUND && !cap && nc == 0, "no sound server: no capture endpoint -> E_NOTFOUND");
    else CHECK(nc ? hr == S_OK && cap : hr == E_NOTFOUND && !cap, "default capture endpoint hr=%lx with %u capture endpoints", hr, nc);
    if (hr == S_OK && cap) {
        CHECK(IMMDevice_QueryInterface(cap, &IID_IMMEndpoint, (void **)&ep) == S_OK && IMMEndpoint_GetDataFlow(ep, &flow) == S_OK && flow == eCapture,
              "default capture endpoint flow");
        IMMEndpoint_Release(ep);
        LPWSTR cid = NULL;
        IMMDevice_GetId(cap, &cid);
        test_topology(cap, cid, eCapture);
        CoTaskMemFree(cid);
        IMMDevice_Release(cap);
    }
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eAll, eConsole, &cap) == E_INVALIDARG, "GetDefaultAudioEndpoint(eAll)");

    /* ---- event-driven float stream in the mix format */
    IAudioClient *ac = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK, "Activate IAudioClient");
    IAudioClient3 *ac3 = NULL;
    CHECK(IAudioClient_QueryInterface(ac, &IID_IAudioClient3, (void **)&ac3) == S_OK, "QI IAudioClient3");
    if (ac3) IAudioClient3_Release(ac3);
    WAVEFORMATEX *mix = NULL;
    IAudioClient_GetMixFormat(ac, &mix);
    WAVEFORMATEXTENSIBLE *mx = (WAVEFORMATEXTENSIBLE *)mix;
    CHECK(mix->wFormatTag == WAVE_FORMAT_EXTENSIBLE && IsEqualGUID(&mx->SubFormat, &SUBTYPE_FLOAT), "mix format is float");
    printf("mix: %lu Hz, %u ch, mask %#lx\n", mix->nSamplesPerSec, mix->nChannels, mx->dwChannelMask);
    REFERENCE_TIME defp, minp; IAudioClient_GetDevicePeriod(ac, &defp, &minp);
    UINT32 tmp;
    CHECK(IAudioClient_GetBufferSize(ac, &tmp) == AUDCLNT_E_NOT_INITIALIZED, "GetBufferSize before Initialize");
    hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL);
    CHECK(hr == S_OK, "Initialize(event) hr=%lx", hr);
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 0, 0, mix, NULL) == AUDCLNT_E_ALREADY_INITIALIZED, "double Initialize");
    CHECK(IAudioClient_Start(ac) == AUDCLNT_E_EVENTHANDLE_NOT_SET, "Start without event");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    IAudioClient_SetEventHandle(ac, ev);
    UINT32 bufsize = 0; IAudioClient_GetBufferSize(ac, &bufsize);
    IAudioRenderClient *rc = NULL; IAudioClock *clk = NULL; ISimpleAudioVolume *vol = NULL;
    CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK, "GetService render");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk) == S_OK, "GetService clock");
    CHECK(IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&vol) == S_OK, "GetService volume");
    BYTE *buf;
    CHECK(IAudioRenderClient_GetBuffer(rc, bufsize + 1, &buf) == AUDCLNT_E_BUFFER_TOO_LARGE, "GetBuffer too large");
    IAudioRenderClient_GetBuffer(rc, bufsize, &buf); fill(buf, bufsize, mix, 1); IAudioRenderClient_ReleaseBuffer(rc, bufsize, 0);
    ISimpleAudioVolume_SetMasterVolume(vol, 0.8f, NULL);
    DWORD task = 0; HANDLE av = AvSetMmThreadCharacteristicsW(L"Pro Audio", &task);
    CHECK(av != NULL, "AvSetMmThreadCharacteristics");
    UINT64 freq; IAudioClock_GetFrequency(clk, &freq);
    CHECK(IAudioClient_Start(ac) == S_OK, "Start");
    REFERENCE_TIME lat = 0; IAudioClient_GetStreamLatency(ac, &lat);
    DWORD warm = (DWORD)(lat / 10000) + 150, t0 = GetTickCount(), tw = 0; int events = 0, timeouts = 0; UINT64 written = bufsize, pos, qpc, pw = 0, taken_w = 0;
    while (GetTickCount() - t0 < (DWORD)(secs * 1000) + warm) {
        if (!tw && GetTickCount() - t0 >= warm) {
            tw = GetTickCount(); IAudioClock_GetPosition(clk, &pw, &qpc);
            UINT32 p0; IAudioClient_GetCurrentPadding(ac, &p0); taken_w = written - p0;
        }
        if (WaitForSingleObject(ev, 500) != WAIT_OBJECT_0) { timeouts++; continue; }
        events++;
        UINT32 pad; IAudioClient_GetCurrentPadding(ac, &pad);
        UINT32 room = bufsize - pad;
        if (room && IAudioRenderClient_GetBuffer(rc, room, &buf) == S_OK) { fill(buf, room, mix, 1); IAudioRenderClient_ReleaseBuffer(rc, room, 0); written += room; }
    }
    DWORD t1 = GetTickCount();
    double el = (t1 - t0) / 1000.0, elw = (t1 - tw) / 1000.0;
    UINT32 padn; IAudioClient_GetCurrentPadding(ac, &padn);
    LARGE_INTEGER qa, qb;
    QueryPerformanceCounter(&qa); IAudioClock_GetPosition(clk, &pos, &qpc); QueryPerformanceCounter(&qb);
    /* the position's time: a QueryPerformanceCounter value (10 MHz), also after the host was suspended
     * (bug: CLOCK_MONOTONIC, behind QPC by the suspended time) */
    CHECK(qpc >= (UINT64)qa.QuadPart && qpc <= (UINT64)qb.QuadPart, "IAudioClock QPC position %llu outside [%lld, %lld]", (unsigned long long)qpc, qa.QuadPart, qb.QuadPart);
    {   /* IAudioClock2::GetDevicePosition: frames, with the same QPC time; no position pointer: E_POINTER */
        IAudioClock2 *clk2 = NULL; UINT64 dpos = 0, dq = 0;
        CHECK(IAudioClock_QueryInterface(clk, &IID_IAudioClock2, (void **)&clk2) == S_OK && clk2, "QI IAudioClock2");
        if (clk2) {
            QueryPerformanceCounter(&qa);
            CHECK(IAudioClock2_GetDevicePosition(clk2, &dpos, &dq) == S_OK, "GetDevicePosition");
            QueryPerformanceCounter(&qb);
            CHECK(dq >= (UINT64)qa.QuadPart && dq <= (UINT64)qb.QuadPart, "IAudioClock2 QPC position %llu outside [%lld, %lld]", (unsigned long long)dq, qa.QuadPart, qb.QuadPart);
            CHECK(IAudioClock2_GetDevicePosition(clk2, &dpos, NULL) == S_OK, "GetDevicePosition without a QPC pointer");
            dq = 77;
            CHECK(IAudioClock2_GetDevicePosition(clk2, NULL, &dq) == E_POINTER && dq == 77, "GetDevicePosition(NULL)");
            IAudioClock2_Release(clk2);
        }
    }
    double rate = ((double)(pos - pw) / freq) / elw, taken = (double)(written - padn) / mix->nSamplesPerSec;
    double crate = ((double)(written - padn - taken_w) / mix->nSamplesPerSec) / elw;
    printf("event mode: buffer %u frames, period %.1f ms, latency %.0f ms, %d events in %.2fs, consume rate %.3f, clock rate %.3f\n",
           bufsize, defp / 10000.0, lat / 10000.0, events, el, crate, rate);
    CHECK(timeouts == 0, "event timeouts %d", timeouts);
    CHECK(events > el * 80 && events < el * 120, "event rate %d in %.2fs", events, el);
    CHECK(crate > 0.95 && crate < 1.05, "consume rate %.3f", crate);
    CHECK(rate > 0.9 && rate < 1.1, "clock rate %.3f", rate);
    CHECK((double)pos / freq <= taken + 0.001, "clock ahead of consumed data");
    CHECK(IAudioClient_Reset(ac) == AUDCLNT_E_NOT_STOPPED, "Reset while running");
    IAudioClient_Stop(ac);
    CHECK(IAudioClient_Reset(ac) == S_OK, "Reset");
    UINT32 pad = 1; IAudioClient_GetCurrentPadding(ac, &pad);
    CHECK(pad == 0, "padding after reset %u", pad);
    AvRevertMmThreadCharacteristics(av);
    ISimpleAudioVolume_Release(vol); IAudioClock_Release(clk); IAudioRenderClient_Release(rc); IAudioClient_Release(ac);
    CoTaskMemFree(mix);

    /* ---- timer-driven 16-bit 48 kHz stereo stream (server converts) */
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    WAVEFORMATEX *closest = (void *)1;
    {
        WAVEFORMATEX *mf = NULL; IAudioClient_GetMixFormat(ac, &mf);
        HRESULT fs = IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &wf, &closest);
        CHECK(mf && (mf->nSamplesPerSec == 48000 && mf->nChannels == 2 ? fs == S_OK && !closest : fs == S_FALSE && closest), "IsFormatSupported PCM16 %#lx", fs);
        if (fs == S_FALSE) CoTaskMemFree(closest);
        CoTaskMemFree(mf);
    }
    WAVEFORMATEX bad = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 3, 3, 12, 0 };
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &bad, &closest) == E_INVALIDARG, "12-bit rejected");   /* Windows: E_INVALIDARG for a sample size PCM cannot have */
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, &wf, NULL) == S_OK, "Initialize PCM16 200ms");
    IAudioClient_GetBufferSize(ac, &bufsize);
    CHECK(bufsize == 9600, "200 ms buffer = %u frames", bufsize);
    IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
    IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk);
    IAudioClock_GetFrequency(clk, &freq);
    CHECK(IAudioRenderClient_ReleaseBuffer(rc, 10, 0) == AUDCLNT_E_OUT_OF_ORDER, "ReleaseBuffer without GetBuffer");
    IAudioRenderClient_GetBuffer(rc, bufsize / 2, &buf); fill(buf, bufsize / 2, &wf, 0); IAudioRenderClient_ReleaseBuffer(rc, bufsize / 2, 0);
    IAudioClient_Start(ac);
    IAudioClient_GetStreamLatency(ac, &lat); warm = (DWORD)(lat / 10000) + 150;
    t0 = GetTickCount(); tw = 0; int underruns = 0;
    while (GetTickCount() - t0 < (DWORD)(secs * 1000) + warm) {
        if (!tw && GetTickCount() - t0 >= warm) { tw = GetTickCount(); IAudioClock_GetPosition(clk, &pw, NULL); }
        Sleep(20);
        IAudioClient_GetCurrentPadding(ac, &pad);
        if (pad == 0) underruns++;
        UINT32 room = bufsize - pad;
        if (room > bufsize / 2) room = bufsize / 2;   /* keep ~100 ms queued, wrap-around exercised */
        if (pad < bufsize / 2 && IAudioRenderClient_GetBuffer(rc, bufsize / 2 - pad, &buf) == S_OK) {
            fill(buf, bufsize / 2 - pad, &wf, 0);
            IAudioRenderClient_ReleaseBuffer(rc, bufsize / 2 - pad, 0);
        }
    }
    t1 = GetTickCount(); elw = (t1 - tw) / 1000.0;
    IAudioClock_GetPosition(clk, &pos, NULL);
    rate = ((double)(pos - pw) / freq) / elw;
    printf("timer mode: PCM16 48 kHz, clock rate %.3f, underruns %d\n", rate, underruns);
    CHECK(freq == 48000 * 4, "shared-mode clock frequency is bytes/s (%llu)", (unsigned long long)freq);
    CHECK(underruns == 0, "underruns %d", underruns);
    CHECK(rate > 0.9 && rate < 1.1, "timer-mode clock rate %.3f", rate);
    IAudioClient_Stop(ac);
    IAudioClock_Release(clk); IAudioRenderClient_Release(rc); IAudioClient_Release(ac);

    /* ---- low latency: IAudioClient3 at the smallest engine period. On PipeWire the stream asks the
     * graph for that quantum; the runner passes the server's clock.min-quantum, the most it may grant
     * instead (TITANIA_TEST_PW_MIN_QUANTUM). */
    {
        IAudioClient3 *a3 = NULL; WAVEFORMATEX *mf = NULL; UINT32 pdef, pfund, pmin, pmax;
        IMMDevice_Activate(dev, &IID_IAudioClient3, CLSCTX_ALL, NULL, (void **)&a3);
        IAudioClient3_GetMixFormat(a3, &mf);
        CHECK(IAudioClient3_GetSharedModeEnginePeriod(a3, mf, &pdef, &pfund, &pmin, &pmax) == S_OK && pmin <= pdef, "GetSharedModeEnginePeriod");
        /* nSamplesPerSec == 0 must fail cleanly with E_INVALIDARG (bug: SIGFPE before validate_format) */
        {
            WAVEFORMATEX zero_rate = { WAVE_FORMAT_PCM, 2, 0, 0, 4, 16, 0 };
            CHECK(IAudioClient3_InitializeSharedAudioStream(a3, 0, 480, &zero_rate, NULL) == E_INVALIDARG,
                  "InitializeSharedAudioStream(nSamplesPerSec == 0) -> E_INVALIDARG");
        }
        CHECK(IAudioClient3_InitializeSharedAudioStream(a3, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, pmin / 2, mf, NULL) == AUDCLNT_E_INVALID_DEVICE_PERIOD,
              "a period below the minimum -> AUDCLNT_E_INVALID_DEVICE_PERIOD");
        CHECK(IAudioClient3_InitializeSharedAudioStream(a3, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, pmin, mf, NULL) == S_OK, "InitializeSharedAudioStream(min)");
        HANDLE lev = CreateEventW(NULL, FALSE, FALSE, NULL);
        IAudioClient3_SetEventHandle(a3, lev);
        IAudioRenderClient *lrc = NULL; UINT32 lbuf = 0, lpad = 0;
        IAudioClient3_GetService(a3, &IID_IAudioRenderClient, (void **)&lrc);
        IAudioClient3_GetBufferSize(a3, &lbuf);
        IAudioClient3_Start(a3);
        /* the consume rate counts from the first event after the prefill (bug in the test: the
         * prefill and the server's start-up were inside the 0.5 s, measured with GetTickCount) */
        DWORD lt0 = GetTickCount(); int lev_n = 0; UINT64 lwritten = 0, lfirst = 0;
        LARGE_INTEGER lqf, lq0 = { 0 }, lq1;
        QueryPerformanceFrequency(&lqf);
        while (GetTickCount() - lt0 < 500) {
            if (WaitForSingleObject(lev, 200) != WAIT_OBJECT_0) continue;
            lev_n++;
            IAudioClient3_GetCurrentPadding(a3, &lpad);
            if (lbuf > lpad && IAudioRenderClient_GetBuffer(lrc, lbuf - lpad, &buf) == S_OK) { fill(buf, lbuf - lpad, mf, 1); IAudioRenderClient_ReleaseBuffer(lrc, lbuf - lpad, 0); lwritten += lbuf - lpad; }
            if (lev_n == 2) { UINT32 p2 = 0; QueryPerformanceCounter(&lq0); IAudioClient3_GetCurrentPadding(a3, &p2); lfirst = lwritten - p2; }   /* consumed so far */
        }
        QueryPerformanceCounter(&lq1);
        IAudioClient3_GetCurrentPadding(a3, &lpad);
        REFERENCE_TIME llat = 0;
        IAudioClient3_GetStreamLatency(a3, &llat);
        IAudioClient3_Stop(a3);
        UINT64 lat_frames = (UINT64)llat * mf->nSamplesPerSec / 10000000;
        double crate2 = lq0.QuadPart ? (double)(lwritten - lpad - lfirst) / mf->nSamplesPerSec / ((double)(lq1.QuadPart - lq0.QuadPart) / lqf.QuadPart) : 0;
        printf("low latency: period %u frames (%.2f ms), stream latency %.2f ms (%llu frames), %d events in 0.5 s, consume rate %.2f\n",
               pmin, pmin * 1000.0 / mf->nSamplesPerSec, llat / 10000.0, (unsigned long long)lat_frames, lev_n, crate2);
        CHECK(lev_n > 25, "low-latency events %d", lev_n);
        CHECK(crate2 > 0.85 && crate2 < 1.3, "low-latency consume rate %.2f", crate2);
        char mq[16];
        if (GetEnvironmentVariableA("TITANIA_TEST_PW_MIN_QUANTUM", mq, sizeof mq)) {
            UINT32 q = (UINT32)atoi(mq), granted = pmin > q ? pmin : q;
            /* queued: one period ahead of the granted quantum, plus at most one quantum on the device side */
            CHECK(lat_frames <= pmin + 2 * granted, "PipeWire granted more than max(period %u, min-quantum %u): latency %llu frames", pmin, q,
                  (unsigned long long)lat_frames);
        }
        CoTaskMemFree(mf); CloseHandle(lev);
        IAudioRenderClient_Release(lrc); IAudioClient3_Release(a3);
    }

    /* ---- capture, loopback, endpoint volume, sessions; on the runner's test devices when present */
    /* the server's default sink is shared with the desktop (and other test runs): its volume is never
     * touched; endpoint volume runs on the runner's test source, or on the null endpoint (software) */
    IMMDevice *tmic = find_endpoint(en, eCapture, DEVICE_STATE_ACTIVE, L"TitaniaTestMic");
    if (devices_mode) CHECK(tmic != NULL, "the runner's TitaniaTestMic capture endpoint is listed");
    if (tmic) test_endpoint_volume(tmic, 1);
    else if (null_mode) test_endpoint_volume(dev, 0);
    test_sessions(dev);
    test_wasapi_abi(dev);
    test_conformance(dev);
    test_event_volume_and_clock(en, dev);
    test_loopback(dev, !null_mode);
    test_ambisonics(dev, !null_mode);
    test_capture(en);
    test_meter(dev, tmic);

    /* ---- notifications from outside: a sink added and removed, the test sink's volume set to 30 % */
    if (devices_mode) {
        vcb.external = 0;   /* the test's own changes with a NULL context counted too */
        touch("audio-ready-volume");
        CHECK(wait_count(&ncb.added, 1, 8000), "OnDeviceAdded for the hotplugged sink");
        CHECK(wait_count(&ncb.notpresent, 1, 8000), "OnDeviceStateChanged(NOTPRESENT) for the removed sink");
        CHECK(!wcscmp(ncb.added_id, ncb.gone_id), "the same device came and went (%ls / %ls)", ncb.added_id, ncb.gone_id);
        IMMDevice *gone = NULL; DWORD st = 0;
        CHECK(IMMDeviceEnumerator_GetDevice(en, ncb.added_id, &gone) == S_OK && IMMDevice_GetState(gone, &st) == S_OK && st == DEVICE_STATE_NOTPRESENT,
              "the removed device stays known as NOTPRESENT (state %lu)", st);
        if (gone) {
            IAudioClient *gac = NULL; WAVEFORMATEX wf2 = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
            IMMDevice_Activate(gone, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&gac);
            CHECK(gac && IAudioClient_Initialize(gac, AUDCLNT_SHAREMODE_SHARED, 0, 0, 0, &wf2, NULL) == AUDCLNT_E_DEVICE_INVALIDATED,
                  "Initialize on a removed device -> AUDCLNT_E_DEVICE_INVALIDATED");
            if (gac) IAudioClient_Release(gac);
            IMMDevice_Release(gone);
        }
        IMMDevice *act = find_endpoint(en, eCapture, DEVICE_STATE_ACTIVE, L"TitaniaHotplug"), *all = find_endpoint(en, eCapture, DEVICE_STATE_NOTPRESENT, L"TitaniaHotplug");
        CHECK(!act && all, "EnumAudioEndpoints filters by state");
        if (act) IMMDevice_Release(act);
        if (all) IMMDevice_Release(all);
        CHECK(wait_count(&vcb.external, 1, 8000) && fabsf(vcb.ext_level - 0.30f) < 0.01f, "OnNotify for the external volume change (%f)", vcb.ext_level);
        IAudioEndpointVolume *ev = NULL; float v = 0;
        IMMDevice_Activate(tmic, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev);
        CHECK(ev && IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &v) == S_OK && fabsf(v - 0.30f) < 0.01f, "the external volume is read back: %f", v);
        /* the runner checks on the server that this arrived */
        if (ev) {
            IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.5f, NULL);
            Sleep(300);   /* requests are asynchronous: let it reach the server before the process exits */
            IAudioEndpointVolume_UnregisterControlChangeNotify(ev, &vcb.iface);
            IAudioEndpointVolume_Release(ev);
        }
    }
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &ncb.iface) == S_OK, "UnregisterEndpointNotificationCallback");
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &ncb.iface) == E_NOTFOUND, "UnregisterEndpointNotificationCallback twice");
    if (!devices_mode) test_invalidation(en, null_mode);
    if (tmic) IMMDevice_Release(tmic);

    IMMDevice_Release(dev); IMMDeviceEnumerator_Release(en);
    CoUninitialize();
    printf("%s\n", ok ? "AUDIO OK" : "AUDIO FAIL");
    return !ok;
}
