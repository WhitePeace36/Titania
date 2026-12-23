/*
 * Phase 5 Wave 5D regression test (w1440-p5d-pipewire-audio):
 *   1. PipeWire audio hot-plug: IMMNotificationClient register/unregister/probing/hot-plug
 *      callbacks (OnDeviceAdded, OnDefaultDeviceChanged, OnPropertyValueChanged, OnDeviceStateChanged)
 *      + mid-game default-following vs pinned WASAPI stream invalidation.
 *   2. Spatial Audio: ISpatialAudioClient / ISpatialAudioClient2 / IAudioFormatEnumerator /
 *      ISpatialAudioObjectRenderStream / ISpatialAudioObject full lifecycle, static + dynamic
 *      mixing, EOS/un-updated invalidation, NotifyObject refcounting, and error/probing parity.
 *   3. Low-latency PipeWire WASAPI: IAudioClient3 GetSharedModeEnginePeriod (48k & 44.1k fund divisibility),
 *      GetCurrentSharedModeEnginePeriod reflecting active low-latency stream, InitializeSharedAudioStream.
 *   4. Virtual MIDI In/Out & hardening: GS Wavetable Synth + TITANIA_VIRTUAL_MIDI=1 virtual loopback
 *      (MIM_OPEN/MIM_DATA/MIM_LONGDATA/MIM_CLOSE), midiConnect/Disconnect, MIDIHDR probing & bounds.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <spatialaudioclient.h>
#include <mmsystem.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

DEFINE_GUID(TT_IID_ISpatialAudioClient2, 0xcaabe452, 0xa66a, 0x4bee, 0xa9, 0x3e, 0xe3, 0x20, 0x46, 0x3f, 0x6a, 0x53);

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ------------------------------------------------------------------ 1. IMMNotificationClient & hot-plug */
typedef struct TestNotif {
    IMMNotificationClient iface;
    LONG refs;
    volatile LONG added;
    volatile LONG state_notpresent;
    volatile LONG def_changed;
    volatile LONG prop_changed;
    volatile LONG removed;
    WCHAR added_id[128];
    WCHAR def_id[128];
} TestNotif;

static HRESULT WINAPI tn_QI(IMMNotificationClient *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMMNotificationClient)) {
        *out = self;
        IMMNotificationClient_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tn_AddRef(IMMNotificationClient *self) { return InterlockedIncrement(&((TestNotif *)self)->refs); }
static ULONG WINAPI tn_Release(IMMNotificationClient *self) { return InterlockedDecrement(&((TestNotif *)self)->refs); }
static HRESULT WINAPI tn_OnState(IMMNotificationClient *self, LPCWSTR id, DWORD st)
{
    TestNotif *n = (TestNotif *)self;
    (void)id;
    if (st == DEVICE_STATE_NOTPRESENT) InterlockedIncrement(&n->state_notpresent);
    return S_OK;
}
static HRESULT WINAPI tn_OnAdded(IMMNotificationClient *self, LPCWSTR id)
{
    TestNotif *n = (TestNotif *)self;
    if (id) lstrcpynW(n->added_id, id, 128);
    InterlockedIncrement(&n->added);
    return S_OK;
}
static HRESULT WINAPI tn_OnRemoved(IMMNotificationClient *self, LPCWSTR id)
{
    (void)id;
    InterlockedIncrement(&((TestNotif *)self)->removed);
    return S_OK;
}
static HRESULT WINAPI tn_OnDefault(IMMNotificationClient *self, EDataFlow flow, ERole role, LPCWSTR id)
{
    TestNotif *n = (TestNotif *)self;
    if (flow == eRender && role == eConsole && id) lstrcpynW(n->def_id, id, 128);
    InterlockedIncrement(&n->def_changed);
    return S_OK;
}
static HRESULT WINAPI tn_OnProp(IMMNotificationClient *self, LPCWSTR id, const PROPERTYKEY key)
{
    (void)id; (void)key;
    InterlockedIncrement(&((TestNotif *)self)->prop_changed);
    return S_OK;
}
static IMMNotificationClientVtbl g_tn_vtbl = {
    tn_QI, tn_AddRef, tn_Release, tn_OnState, tn_OnAdded, tn_OnRemoved, tn_OnDefault, tn_OnProp
};

static int wait_ge(volatile LONG *v, LONG want, int ms)
{
    for (int i = 0; i < ms / 10; i++) {
        if (InterlockedCompareExchange(v, 0, 0) >= want) return 1;
        Sleep(10);
    }
    return InterlockedCompareExchange(v, 0, 0) >= want;
}

static void test_hotplug_notifications(IMMDeviceEnumerator *en)
{
    TestNotif n;
    memset(&n, 0, sizeof(n));
    n.iface.lpVtbl = &g_tn_vtbl;
    n.refs = 1;

    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, NULL) == E_POINTER, "Reg(NULL)");
    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, (IMMNotificationClient *)(ULONG_PTR)0x1234) == E_POINTER, "Reg(bad ptr)");
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, NULL) == E_POINTER, "Unreg(NULL)");
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, (IMMNotificationClient *)(ULONG_PTR)0xdeadbeef) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND), "Unreg(unknown)");

    /* Duplicate registration allowed & no AddRef (Win11 / mmdevenum.c parity) */
    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &n.iface) == S_OK, "Reg #1");
    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &n.iface) == S_OK, "Reg #2");
    CHECK(n.refs == 1, "Register must not AddRef (%ld)", n.refs);
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &n.iface) == S_OK, "Unreg #1");
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &n.iface) == S_OK, "Unreg #2");
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &n.iface) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND), "Unreg #3 -> NOT_FOUND");

    HMODULE mm = GetModuleHandleA("mmdevapi.dll");
    if (!mm) mm = LoadLibraryA("mmdevapi.dll");
    LONGLONG (WINAPI *hook)(int) = mm ? (void *)GetProcAddress(mm, "TitaniaAudioTest") : NULL;
    if (!hook || hook(10) == -3) {
        CHECK(!test_hooks_on(), "no TitaniaAudioTest");
        printf("hotplug hook unavailable (no TITANIA_TEST_HOOKS=1); basic notification checks passed\n");
        return;
    }

    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &n.iface) == S_OK, "Reg hotplug listener");

    /* Start an active default-following stream BEFORE hotplug */
    IMMDevice *def_dev = NULL;
    IAudioClient *def_ac = NULL;
    WAVEFORMATEX *mix = NULL;
    HANDLE def_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &def_dev) == S_OK && def_dev, "GetDefaultAudioEndpoint");
    CHECK(IMMDevice_Activate(def_dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&def_ac) == S_OK && def_ac, "Activate default IAudioClient");
    CHECK(IAudioClient_GetMixFormat(def_ac, &mix) == S_OK && mix, "GetMixFormat");
    CHECK(IAudioClient_Initialize(def_ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL) == S_OK, "Init default stream");
    CHECK(IAudioClient_SetEventHandle(def_ac, def_ev) == S_OK, "SetEventHandle default");
    CHECK(IAudioClient_Start(def_ac) == S_OK, "Start default stream");
    CHECK(WaitForSingleObject(def_ev, 300) == WAIT_OBJECT_0, "Default stream event before switch");

    /* Hook 5: hot-plug new headset + switch default to it */
    CHECK(hook(5) == 0, "hook(5) hot-plug + default switch");
    CHECK(wait_ge(&n.added, 1, 2000), "OnDeviceAdded fired (%ld)", n.added);
    CHECK(wait_ge(&n.def_changed, 3, 2000), "OnDefaultDeviceChanged fired for all 3 roles (%ld)", n.def_changed);
    CHECK(n.added_id[0] != 0 && lstrcmpW(n.added_id, n.def_id) == 0, "Added device became default");

    /* Default-following stream stays healthy mid-game after default switch */
    UINT32 pad = 0;
    CHECK(IAudioClient_GetCurrentPadding(def_ac, &pad) == S_OK, "follow_default stream still alive after default switch");
    ResetEvent(def_ev);
    CHECK(WaitForSingleObject(def_ev, 300) == WAIT_OBJECT_0, "follow_default stream still fires events");

    /* Open a PINNED stream on the hot-plugged headset */
    IMMDevice *hp_dev = NULL;
    IAudioClient *hp_ac = NULL;
    HANDLE hp_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IMMDeviceEnumerator_GetDevice(en, n.added_id, &hp_dev) == S_OK && hp_dev, "GetDevice(hotplug)");
    CHECK(IMMDevice_Activate(hp_dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&hp_ac) == S_OK && hp_ac, "Activate pinned IAudioClient");
    CHECK(IAudioClient_Initialize(hp_ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL) == S_OK, "Init pinned stream");
    CHECK(IAudioClient_SetEventHandle(hp_ac, hp_ev) == S_OK, "SetEventHandle pinned");
    CHECK(IAudioClient_Start(hp_ac) == S_OK, "Start pinned stream");
    CHECK(WaitForSingleObject(hp_ev, 300) == WAIT_OBJECT_0, "Pinned stream event before unplug");

    /* Hook 8: format rate change -> OnPropertyValueChanged */
    CHECK(hook(8) == 0, "hook(8) format change");
    CHECK(wait_ge(&n.prop_changed, 1, 2000), "OnPropertyValueChanged fired (%ld)", n.prop_changed);

    /* Hook 6: switch default back to primary */
    LONG before_def = n.def_changed;
    CHECK(hook(6) == 0, "hook(6) switch default back");
    CHECK(wait_ge(&n.def_changed, before_def + 3, 2000), "OnDefaultDeviceChanged fired on switch back");

    /* Hook 7: unplug hot-plugged headset -> pinned stream immediately invalidated & event woken */
    ResetEvent(hp_ev);
    CHECK(hook(7) == 0, "hook(7) unplug headset");
    CHECK(WaitForSingleObject(hp_ev, 300) == WAIT_OBJECT_0, "Pinned stream event woken on unplug");
    CHECK(IAudioClient_GetCurrentPadding(hp_ac, &pad) == AUDCLNT_E_DEVICE_INVALIDATED, "Pinned stream GetCurrentPadding -> DEVICE_INVALIDATED");
    CHECK(IAudioClient_Stop(hp_ac) == AUDCLNT_E_DEVICE_INVALIDATED, "Pinned stream Stop -> DEVICE_INVALIDATED");
    CHECK(IAudioClient_Reset(hp_ac) == AUDCLNT_E_DEVICE_INVALIDATED, "Pinned stream Reset -> DEVICE_INVALIDATED");
    CHECK(wait_ge(&n.state_notpresent, 1, 2000), "OnDeviceStateChanged(NOTPRESENT) fired");

    /* Clean unregister drains in-flight callbacks safely */
    CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &n.iface) == S_OK, "Unreg hotplug listener");

    IAudioClient_Stop(def_ac);
    IAudioClient_Release(hp_ac);
    IMMDevice_Release(hp_dev);
    CloseHandle(hp_ev);
    IAudioClient_Release(def_ac);
    IMMDevice_Release(def_dev);
    CloseHandle(def_ev);
    CoTaskMemFree(mix);
}

/* ------------------------------------------------------------------ 2. ISpatialAudioClient / 2 */
typedef struct SpatialNotify {
    ISpatialAudioObjectRenderStreamNotify iface;
    LONG refs;
} SpatialNotify;

static HRESULT WINAPI sn_QI(ISpatialAudioObjectRenderStreamNotify *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISpatialAudioObjectRenderStreamNotify)) {
        *out = self;
        ISpatialAudioObjectRenderStreamNotify_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sn_AddRef(ISpatialAudioObjectRenderStreamNotify *self) { return InterlockedIncrement(&((SpatialNotify *)self)->refs); }
static ULONG WINAPI sn_Release(ISpatialAudioObjectRenderStreamNotify *self) { return InterlockedDecrement(&((SpatialNotify *)self)->refs); }
static HRESULT WINAPI sn_OnChange(ISpatialAudioObjectRenderStreamNotify *self, ISpatialAudioObjectRenderStreamBase *s, LONGLONG dl, UINT32 cnt)
{
    (void)self; (void)s; (void)dl; (void)cnt;
    return S_OK;
}
static ISpatialAudioObjectRenderStreamNotifyVtbl g_sn_vtbl = { sn_QI, sn_AddRef, sn_Release, sn_OnChange };

typedef struct ISpatialAudioClient2_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStaticObjectPosition)(void *, AudioObjectType, float *, float *, float *);
    HRESULT (WINAPI *GetNativeStaticObjectTypeMask)(void *, AudioObjectType *);
    HRESULT (WINAPI *GetMaxDynamicObjectCount)(void *, UINT32 *);
    HRESULT (WINAPI *GetSupportedAudioObjectFormatEnumerator)(void *, IAudioFormatEnumerator **);
    HRESULT (WINAPI *GetMaxFrameCount)(void *, const WAVEFORMATEX *, UINT32 *);
    HRESULT (WINAPI *IsAudioObjectFormatSupported)(void *, const WAVEFORMATEX *);
    HRESULT (WINAPI *IsSpatialAudioStreamAvailable)(void *, REFIID, const PROPVARIANT *);
    HRESULT (WINAPI *ActivateSpatialAudioStream)(void *, const PROPVARIANT *, REFIID, void **);
    HRESULT (WINAPI *IsOffloadCapable)(void *, AUDIO_STREAM_CATEGORY, BOOL *);
    HRESULT (WINAPI *GetMaxFrameCountForCategory)(void *, AUDIO_STREAM_CATEGORY, BOOL, const WAVEFORMATEX *, UINT32 *);
} ISpatialAudioClient2_Vtbl;
typedef struct ISpatialAudioClient2_ { ISpatialAudioClient2_Vtbl *lpVtbl; } ISpatialAudioClient2_;

static void test_spatial_audio(IMMDevice *dev)
{
    ISpatialAudioClient *sac = NULL;
    ISpatialAudioClient2_ *sac2 = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac) == S_OK && sac, "Activate ISpatialAudioClient");
    if (!sac) return;
    CHECK(ISpatialAudioClient_QueryInterface(sac, &TT_IID_ISpatialAudioClient2, (void **)&sac2) == S_OK && sac2, "QI ISpatialAudioClient2");

    /* Static positions & bad args */
    float x = 0, y = 0, z = 0;
    CHECK(ISpatialAudioClient_GetStaticObjectPosition(sac, AudioObjectType_FrontLeft, &x, &y, &z) == S_OK && x < 0.0f && z < 0.0f, "Pos FrontLeft");
    CHECK(ISpatialAudioClient_GetStaticObjectPosition(sac, AudioObjectType_FrontRight, &x, &y, &z) == S_OK && x > 0.0f && z < 0.0f, "Pos FrontRight");
    CHECK(ISpatialAudioClient_GetStaticObjectPosition(sac, AudioObjectType_TopFrontLeft, &x, &y, &z) == S_OK && y > 0.0f, "Pos TopFrontLeft");
    CHECK(ISpatialAudioClient_GetStaticObjectPosition(sac, AudioObjectType_Dynamic, &x, &y, &z) == E_INVALIDARG, "Pos Dynamic -> E_INVALIDARG");
    CHECK(ISpatialAudioClient_GetStaticObjectPosition(sac, AudioObjectType_FrontLeft | AudioObjectType_FrontRight, &x, &y, &z) == E_INVALIDARG, "Pos multi-bit -> E_INVALIDARG");
    CHECK(ISpatialAudioClient_GetStaticObjectPosition(sac, AudioObjectType_FrontLeft, NULL, &y, &z) == E_POINTER, "Pos NULL -> E_POINTER");

    AudioObjectType native_mask = AudioObjectType_None;
    CHECK(ISpatialAudioClient_GetNativeStaticObjectTypeMask(sac, &native_mask) == S_OK &&
          (native_mask & (AudioObjectType_FrontLeft | AudioObjectType_FrontRight)) == (AudioObjectType_FrontLeft | AudioObjectType_FrontRight),
          "GetNativeStaticObjectTypeMask=0x%x", (unsigned)native_mask);
    CHECK(ISpatialAudioClient_GetNativeStaticObjectTypeMask(sac, NULL) == E_POINTER, "Mask NULL");

    UINT32 max_dyn = 0;
    CHECK(ISpatialAudioClient_GetMaxDynamicObjectCount(sac, &max_dyn) == S_OK && max_dyn >= 16, "GetMaxDynamicObjectCount=%u", max_dyn);
    CHECK(ISpatialAudioClient_GetMaxDynamicObjectCount(sac, NULL) == E_POINTER, "MaxDyn NULL");

    /* Format enumerator & validation */
    IAudioFormatEnumerator *afe = NULL;
    UINT32 fcnt = 0;
    WAVEFORMATEX *fmt = NULL;
    CHECK(ISpatialAudioClient_GetSupportedAudioObjectFormatEnumerator(sac, &afe) == S_OK && afe, "GetSupportedAudioObjectFormatEnumerator");
    CHECK(IAudioFormatEnumerator_GetCount(afe, &fcnt) == S_OK && fcnt == 1, "FormatCount=%u", fcnt);
    CHECK(IAudioFormatEnumerator_GetFormat(afe, 0, &fmt) == S_OK && fmt &&
          fmt->wFormatTag == WAVE_FORMAT_IEEE_FLOAT && fmt->nChannels == 1 && fmt->wBitsPerSample == 32, "Format[0] mono f32");
    WAVEFORMATEX *badf = (WAVEFORMATEX *)1;
    CHECK(IAudioFormatEnumerator_GetFormat(afe, 1, &badf) == E_INVALIDARG && !badf, "Format[1] -> E_INVALIDARG");

    CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, NULL) == E_POINTER, "IsSupported(NULL)");
    CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, fmt) == S_OK, "IsSupported(mono f32)");
    WAVEFORMATEX wtmp = *fmt;
    wtmp.nBlockAlign *= 2;
    CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, &wtmp) == S_OK, "IsSupported ignores nBlockAlign (Win11)");
    wtmp = *fmt; wtmp.nChannels = 2;
    CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, &wtmp) == E_INVALIDARG, "IsSupported stereo -> E_INVALIDARG");
    wtmp = *fmt; wtmp.nSamplesPerSec = 44100;
    CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, &wtmp) == AUDCLNT_E_UNSUPPORTED_FORMAT, "IsSupported 44.1k -> UNSUPPORTED");

    UINT32 max_frames = 0;
    CHECK(ISpatialAudioClient_GetMaxFrameCount(sac, fmt, &max_frames) == S_OK && max_frames == fmt->nSamplesPerSec / 100, "GetMaxFrameCount=%u", max_frames);
    CHECK(ISpatialAudioClient_IsSpatialAudioStreamAvailable(sac, &IID_ISpatialAudioObjectRenderStream, NULL) == S_OK, "StreamAvailable OK");
    CHECK(ISpatialAudioClient_IsSpatialAudioStreamAvailable(sac, &IID_IUnknown, NULL) == SPTLAUDCLNT_E_STREAM_NOT_AVAILABLE, "StreamAvailable bad IID");

    if (sac2) {
        BOOL off = TRUE;
        UINT32 fc2 = 0;
        CHECK(sac2->lpVtbl->IsOffloadCapable(sac2, AudioCategory_GameEffects, &off) == S_OK && off == FALSE, "ISpatialAudioClient2::IsOffloadCapable");
        CHECK(sac2->lpVtbl->GetMaxFrameCountForCategory(sac2, AudioCategory_GameEffects, FALSE, fmt, &fc2) == S_OK && fc2 == max_frames, "ISpatialAudioClient2::GetMaxFrameCountForCategory");
        CHECK(sac2->lpVtbl->GetMaxFrameCountForCategory(sac2, AudioCategory_GameEffects, TRUE, fmt, &fc2) == AUDCLNT_E_ENDPOINT_OFFLOAD_NOT_CAPABLE, "Offload category rejected");
    }

    /* Stream activation & invalid args */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    SpatialAudioObjectRenderStreamActivationParams ap;
    memset(&ap, 0, sizeof(ap));
    ap.ObjectFormat = fmt;
    ap.StaticObjectTypeMask = AudioObjectType_FrontLeft | AudioObjectType_FrontRight | AudioObjectType_FrontCenter | AudioObjectType_LowFrequency;
    ap.MinDynamicObjectCount = 0;
    ap.MaxDynamicObjectCount = 4;
    ap.Category = AudioCategory_GameEffects;
    ap.EventHandle = ev;

    SpatialNotify notify;
    notify.iface.lpVtbl = &g_sn_vtbl;
    notify.refs = 0;
    ap.NotifyObject = &notify.iface;

    PROPVARIANT pv;
    PropVariantInit(&pv);
    pv.vt = VT_BLOB;
    pv.blob.cbSize = sizeof(ap);
    pv.blob.pBlobData = (BYTE *)&ap;

    ISpatialAudioObjectRenderStream *sas = NULL;
    CHECK(ISpatialAudioClient_ActivateSpatialAudioStream(sac, NULL, &IID_ISpatialAudioObjectRenderStream, (void **)&sas) == E_POINTER, "Activate(NULL params)");
    ap.EventHandle = NULL;
    CHECK(ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&sas) == E_INVALIDARG && !sas, "Activate(NULL event)");
    ap.EventHandle = INVALID_HANDLE_VALUE;
    CHECK(ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&sas) == E_INVALIDARG && !sas, "Activate(INVALID event)");
    ap.EventHandle = ev;
    ap.MaxDynamicObjectCount = max_dyn + 1;
    CHECK(ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&sas) == AUDCLNT_E_UNSUPPORTED_FORMAT && !sas, "Activate(dyn > max)");
    ap.MaxDynamicObjectCount = 4;

    CHECK(ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&sas) == S_OK && sas, "ActivateSpatialAudioStream OK");
    CHECK(notify.refs == 1, "NotifyObject AddRef'd (%ld)", notify.refs);

    UINT32 avail_dyn = 0, frames = 0;
    CHECK(ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(sas, &avail_dyn) == S_OK && avail_dyn == 4, "AvailDyn=4");
    CHECK(ISpatialAudioObjectRenderStream_Reset(sas) == S_OK, "Reset before Start");

    /* Activate static & dynamic objects */
    ISpatialAudioObject *s_fl = NULL, *s_dup = NULL, *s_bad = NULL, *d[5] = { 0 };
    CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(sas, AudioObjectType_FrontLeft, &s_fl) == S_OK && s_fl, "Activate FL");
    BOOL active = FALSE;
    AudioObjectType ot = AudioObjectType_None;
    CHECK(ISpatialAudioObject_IsActive(s_fl, &active) == S_OK && active, "FL IsActive");
    CHECK(ISpatialAudioObject_GetAudioObjectType(s_fl, &ot) == S_OK && ot == AudioObjectType_FrontLeft, "FL GetType");
    CHECK(ISpatialAudioObject_SetPosition(s_fl, 1.0f, 0.0f, 0.0f) == SPTLAUDCLNT_E_PROPERTY_NOT_SUPPORTED, "SetPosition on static -> PROPERTY_NOT_SUPPORTED");
    CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(sas, AudioObjectType_FrontLeft, &s_dup) == SPTLAUDCLNT_E_OBJECT_ALREADY_ACTIVE, "Duplicate FL -> ALREADY_ACTIVE");
    CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(sas, AudioObjectType_BackRight, &s_bad) == SPTLAUDCLNT_E_STATIC_OBJECT_NOT_AVAILABLE, "Unmasked BR -> NOT_AVAILABLE");

    for (int i = 0; i < 4; i++) {
        CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(sas, AudioObjectType_Dynamic, &d[i]) == S_OK && d[i], "Activate dyn[%d]", i);
    }
    CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(sas, AudioObjectType_Dynamic, &d[4]) == SPTLAUDCLNT_E_NO_MORE_OBJECTS, "5th dyn -> NO_MORE_OBJECTS");
    CHECK(ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(sas, &avail_dyn) == S_OK && avail_dyn == 0, "AvailDyn=0");

    /* Start, wait for event, render static + dynamic objects */
    CHECK(ISpatialAudioObjectRenderStream_Start(sas) == S_OK, "Spatial Start");
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "Spatial event signaled");
    CHECK(ISpatialAudioObject_SetEndOfStream(d[0], 0) == SPTLAUDCLNT_E_OUT_OF_ORDER, "EOS outside update -> OUT_OF_ORDER");

    CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(sas, &avail_dyn, &frames) == S_OK && frames == max_frames, "BeginUpdate frames=%u", frames);
    BYTE *buf = NULL;
    UINT32 blen = 0;
    CHECK(ISpatialAudioObject_GetBuffer(s_fl, &buf, &blen) == S_OK && buf && blen == frames * 4, "FL GetBuffer");
    for (UINT32 i = 0; i < frames; i++) ((float *)buf)[i] = 0.2f * sinf(2.0f * 3.14159265f * 440.0f * (float)i / 48000.0f);

    /* Update d[0..2], leave d[3] un-updated so next cycle invalidates d[3]; set EOS on d[0] */
    for (int i = 0; i < 3; i++) {
        CHECK(ISpatialAudioObject_GetBuffer(d[i], &buf, &blen) == S_OK && buf && blen == frames * 4, "dyn[%d] GetBuffer", i);
        CHECK(ISpatialAudioObject_SetPosition(d[i], (float)(i - 1), 0.25f, -1.5f) == S_OK, "dyn[%d] SetPosition", i);
        CHECK(ISpatialAudioObject_SetVolume(d[i], 0.75f) == S_OK, "dyn[%d] SetVolume", i);
        for (UINT32 k = 0; k < frames; k++) ((float *)buf)[k] = 0.15f;
    }
    CHECK(ISpatialAudioObject_SetVolume(d[1], 2.0f) == E_INVALIDARG, "SetVolume(>1) -> E_INVALIDARG");
    CHECK(ISpatialAudioObject_SetPosition(d[1], NAN, 0.0f, -1.0f) == E_INVALIDARG, "SetPosition(NaN) -> E_INVALIDARG");
    CHECK(ISpatialAudioObject_SetEndOfStream(d[0], frames / 2) == S_OK, "dyn[0] SetEndOfStream");
    CHECK(ISpatialAudioObject_GetBuffer(d[0], &buf, &blen) == SPTLAUDCLNT_E_RESOURCES_INVALIDATED, "dyn[0] GetBuffer after EOS -> INVALIDATED");
    CHECK(ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(sas) == S_OK, "EndUpdate #1");

    /* Verify d[0] (EOS) and d[3] (un-updated) both freed their dynamic slots */
    CHECK(ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(sas, &avail_dyn) == S_OK && avail_dyn == 2, "AvailDyn=2 after EOS+unupdated (%u)", avail_dyn);
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "Spatial event #2");
    CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(sas, &avail_dyn, &frames) == S_OK && avail_dyn == 2, "BeginUpdate #2");
    CHECK(ISpatialAudioObject_GetBuffer(d[3], &buf, &blen) == SPTLAUDCLNT_E_RESOURCES_INVALIDATED, "Un-updated dyn[3] -> INVALIDATED");
    CHECK(ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(sas) == S_OK, "EndUpdate #2");

    /* GetService(IAudioClock) works through spatial stream + bad-pointer probing (review #534 #8) */
    IAudioClock *clk = NULL;
    CHECK(ISpatialAudioObjectRenderStream_GetService(sas, &IID_IAudioClock, (void **)&clk) == S_OK && clk, "Spatial GetService(IAudioClock)");
    if (clk) IAudioClock_Release(clk);
    CHECK(ISpatialAudioObjectRenderStream_GetService(sas, &IID_IAudioClock, (void **)(ULONG_PTR)0x1234) == E_POINTER, "Spatial GetService(bad out)");
    CHECK(ISpatialAudioObjectRenderStream_GetService(sas, (REFIID)(ULONG_PTR)0x1234, (void **)&clk) == E_POINTER, "Spatial GetService(bad riid)");

    CHECK(ISpatialAudioObjectRenderStream_Reset(sas) == SPTLAUDCLNT_E_STREAM_NOT_STOPPED, "Reset while running -> STREAM_NOT_STOPPED");
    CHECK(ISpatialAudioObjectRenderStream_Stop(sas) == S_OK, "Spatial Stop");
    CHECK(ISpatialAudioObjectRenderStream_Reset(sas) == S_OK, "Spatial Reset");

    ISpatialAudioObject_Release(s_fl);
    for (int i = 0; i < 4; i++) ISpatialAudioObject_Release(d[i]);
    CHECK(ISpatialAudioObjectRenderStream_Release(sas) == 0, "Spatial stream final Release == 0");
    CHECK(notify.refs == 0, "NotifyObject released (%ld)", notify.refs);

    IAudioFormatEnumerator_Release(afe);
    if (sac2) sac2->lpVtbl->Release(sac2);
    ISpatialAudioClient_Release(sac);
    CloseHandle(ev);
}

/* Review #534 #5 & #7: SpatialAudioClient default-follow across old-default unplug + pinned EndUpdatingAudioObjects invalidation */
static void test_spatial_hotplug_invalidation(IMMDeviceEnumerator *en)
{
    HMODULE mm = GetModuleHandleA("mmdevapi.dll");
    if (!mm) mm = LoadLibraryA("mmdevapi.dll");
    LONGLONG (WINAPI *hook)(int) = mm ? (void *)GetProcAddress(mm, "TitaniaAudioTest") : NULL;
    if (!hook || hook(10) == -3) { CHECK(!test_hooks_on(), "no TitaniaAudioTest"); return; }

    /* Hotplug headset as default, activate default-following ISpatialAudioClient AND pinned ISpatialAudioClient on it */
    CHECK(hook(5) == 0, "spatial-hp: hook(5)");
    IMMDevice *def_dev = NULL, *pin_dev = NULL;
    LPWSTR hp_id = NULL;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &def_dev) == S_OK && def_dev, "spatial-hp: GetDefault");
    CHECK(IMMDevice_GetId(def_dev, &hp_id) == S_OK && hp_id, "spatial-hp: GetId");
    CHECK(IMMDeviceEnumerator_GetDevice(en, hp_id, &pin_dev) == S_OK && pin_dev, "spatial-hp: GetDevice(pinned)");

    ISpatialAudioClient *def_sac = NULL, *pin_sac = NULL;
    CHECK(IMMDevice_Activate(def_dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&def_sac) == S_OK && def_sac, "spatial-hp: def SAC");
    CHECK(IMMDevice_Activate(pin_dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&pin_sac) == S_OK && pin_sac, "spatial-hp: pin SAC");

    IAudioFormatEnumerator *afe = NULL;
    WAVEFORMATEX *fmt = NULL;
    CHECK(ISpatialAudioClient_GetSupportedAudioObjectFormatEnumerator(pin_sac, &afe) == S_OK && afe, "spatial-hp: format enum");
    CHECK(IAudioFormatEnumerator_GetFormat(afe, 0, &fmt) == S_OK && fmt, "spatial-hp: format[0]");

    HANDLE ev1 = CreateEventW(NULL, FALSE, FALSE, NULL);
    SpatialAudioObjectRenderStreamActivationParams ap;
    memset(&ap, 0, sizeof(ap));
    ap.ObjectFormat = fmt;
    ap.StaticObjectTypeMask = AudioObjectType_FrontLeft | AudioObjectType_FrontRight;
    ap.MaxDynamicObjectCount = 2;
    ap.Category = AudioCategory_GameEffects;
    ap.EventHandle = ev1;
    PROPVARIANT pv;
    PropVariantInit(&pv);
    pv.vt = VT_BLOB;
    pv.blob.cbSize = sizeof(ap);
    pv.blob.pBlobData = (BYTE *)&ap;

    ISpatialAudioObjectRenderStream *pin_sas = NULL;
    CHECK(ISpatialAudioClient_ActivateSpatialAudioStream(pin_sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&pin_sas) == S_OK && pin_sas, "spatial-hp: activate pinned stream");
    CHECK(ISpatialAudioObjectRenderStream_Start(pin_sas) == S_OK, "spatial-hp: start pinned stream");
    UINT32 dyn = 0, fr = 0;
    CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(pin_sas, &dyn, &fr) == S_OK, "spatial-hp: BeginUpdate before unplug");

    /* Switch default back and unplug the headset while pinned spatial stream is mid-update */
    CHECK(hook(6) == 0, "spatial-hp: hook(6)");
    CHECK(hook(7) == 0, "spatial-hp: hook(7) unplug");
    CHECK(ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(pin_sas) == AUDCLNT_E_DEVICE_INVALIDATED,
          "spatial-hp: pinned EndUpdatingAudioObjects -> DEVICE_INVALIDATED (#534 #5)");

    /* Meanwhile, def_sac (created when headset was default, now unplugged!) still resolves current default (#534 #7) */
    HANDLE ev2 = CreateEventW(NULL, FALSE, FALSE, NULL);
    ap.EventHandle = ev2;
    ISpatialAudioObjectRenderStream *def_sas = NULL;
    CHECK(ISpatialAudioClient_ActivateSpatialAudioStream(def_sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&def_sas) == S_OK && def_sas,
          "spatial-hp: follow_default SAC still activates after old default unplugged (#534 #7)");
    if (def_sas) ISpatialAudioObjectRenderStream_Release(def_sas);

    ISpatialAudioObjectRenderStream_Release(pin_sas);
    IAudioFormatEnumerator_Release(afe);
    ISpatialAudioClient_Release(pin_sac);
    ISpatialAudioClient_Release(def_sac);
    IMMDevice_Release(pin_dev);
    IMMDevice_Release(def_dev);
    CoTaskMemFree(hp_id);
    CloseHandle(ev1);
    CloseHandle(ev2);
}

/* ------------------------------------------------------------------ 3. IAudioClient3 low-latency */
static void test_low_latency_wasapi(IMMDevice *dev)
{
    IAudioClient3 *ac3 = NULL;
    WAVEFORMATEX *mix = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient3, CLSCTX_ALL, NULL, (void **)&ac3) == S_OK && ac3, "Activate IAudioClient3");
    if (!ac3) return;
    CHECK(IAudioClient3_GetMixFormat(ac3, &mix) == S_OK && mix, "IAudioClient3::GetMixFormat");

    UINT32 pdef = 0, pfund = 0, pmin = 0, pmax = 0;
    CHECK(IAudioClient3_GetSharedModeEnginePeriod(ac3, NULL, &pdef, &pfund, &pmin, &pmax) == E_POINTER, "GetSharedModeEnginePeriod(NULL)");
    CHECK(IAudioClient3_GetSharedModeEnginePeriod(ac3, mix, &pdef, &pfund, &pmin, &pmax) == S_OK &&
          pfund > 0 && pmin > 0 && pmin <= pdef && pdef <= pmax &&
          (pmin % pfund) == 0 && (pdef % pfund) == 0 && (pmax % pfund) == 0,
          "48k periods: def=%u fund=%u min=%u max=%u", pdef, pfund, pmin, pmax);

    /* 44.1 kHz fundamental divisibility check */
    WAVEFORMATEX wf44 = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
    UINT32 d44 = 0, f44 = 0, mn44 = 0, mx44 = 0;
    CHECK(IAudioClient3_GetSharedModeEnginePeriod(ac3, &wf44, &d44, &f44, &mn44, &mx44) == S_OK &&
          f44 > 0 && (mn44 % f44) == 0 && (d44 % f44) == 0 && (mx44 % f44) == 0,
          "44.1k periods: def=%u fund=%u min=%u max=%u", d44, f44, mn44, mx44);

    /* GetCurrentSharedModeEnginePeriod before init == default */
    WAVEFORMATEX *cur_wf = NULL;
    UINT32 cur_p = 0;
    CHECK(IAudioClient3_GetCurrentSharedModeEnginePeriod(ac3, &cur_wf, &cur_p) == S_OK && cur_wf && cur_p == pdef,
          "CurrentPeriod before init=%u (want %u)", cur_p, pdef);
    if (cur_wf) CoTaskMemFree(cur_wf);

    /* Bad args, fund/max enforcement, and truncated WAVEFORMATEXTENSIBLE probe (review #534 #6) */
    CHECK(IAudioClient3_InitializeSharedAudioStream(ac3, 0, pmin, NULL, NULL) == E_POINTER, "InitShared(NULL wf)");
    CHECK(IAudioClient3_InitializeSharedAudioStream(ac3, 0, 0, mix, NULL) == E_INVALIDARG, "InitShared(period=0)");
    CHECK(IAudioClient3_InitializeSharedAudioStream(ac3, 0, pmin / 2, mix, NULL) == AUDCLNT_E_INVALID_DEVICE_PERIOD, "InitShared(min/2)");
    if (pfund > 1) {
        CHECK(IAudioClient3_InitializeSharedAudioStream(ac3, 0, pmin + 1, mix, NULL) == AUDCLNT_E_INVALID_DEVICE_PERIOD, "InitShared(non-multiple of fund)");
    }
    CHECK(IAudioClient3_InitializeSharedAudioStream(ac3, 0, pmax + pfund, mix, NULL) == AUDCLNT_E_INVALID_DEVICE_PERIOD, "InitShared(> max)");
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            WAVEFORMATEX *trunc = (WAVEFORMATEX *)(pages + 4096 - sizeof(WAVEFORMATEX));
            memcpy(trunc, mix, sizeof(WAVEFORMATEX));
            trunc->wFormatTag = WAVE_FORMAT_EXTENSIBLE;
            trunc->cbSize = 22;
            UINT32 td, tf, tmn, tmx;
            CHECK(IAudioClient3_GetSharedModeEnginePeriod(ac3, trunc, &td, &tf, &tmn, &tmx) == E_POINTER,
                  "GetSharedModeEnginePeriod(truncated EXTENSIBLE) -> E_POINTER");
            CHECK(IAudioClient3_InitializeSharedAudioStream(ac3, 0, pmin, trunc, NULL) == E_POINTER,
                  "InitializeSharedAudioStream(truncated EXTENSIBLE) -> E_POINTER");
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }
    CHECK(IAudioClient3_InitializeSharedAudioStream(ac3, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, pmin, mix, NULL) == S_OK, "InitShared(pmin=%u)", pmin);

    /* GetCurrentSharedModeEnginePeriod after init reflects active low-latency period! */
    cur_wf = NULL; cur_p = 0;
    CHECK(IAudioClient3_GetCurrentSharedModeEnginePeriod(ac3, &cur_wf, &cur_p) == S_OK && cur_wf && cur_p == pmin,
          "CurrentPeriod after low-latency init=%u (want %u)", cur_p, pmin);
    if (cur_wf) CoTaskMemFree(cur_wf);

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IAudioClient3_SetEventHandle(ac3, ev) == S_OK, "Low-latency SetEventHandle");
    CHECK(IAudioClient3_Start(ac3) == S_OK, "Low-latency Start");
    CHECK(WaitForSingleObject(ev, 300) == WAIT_OBJECT_0, "Low-latency event signaled");
    CHECK(IAudioClient3_Stop(ac3) == S_OK, "Low-latency Stop");

    CloseHandle(ev);
    CoTaskMemFree(mix);
    IAudioClient3_Release(ac3);
}

/* ------------------------------------------------------------------ 4. MIDI Out / In / Virtual loopback */
static volatile LONG g_mom_open = 0, g_mom_done = 0, g_mom_close = 0;
static volatile LONG g_mim_open = 0, g_mim_data = 0, g_mim_long = 0, g_mim_close = 0;
static volatile DWORD g_last_mim_msg = 0;
static volatile DWORD g_last_mim_long_len = 0;

static void CALLBACK midi_out_cb(HMIDIOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == MOM_OPEN) InterlockedIncrement(&g_mom_open);
    else if (msg == MOM_DONE) InterlockedIncrement(&g_mom_done);
    else if (msg == MOM_CLOSE) InterlockedIncrement(&g_mom_close);
}

static void CALLBACK midi_in_cb(HMIDIIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p2;
    if (msg == MIM_OPEN) InterlockedIncrement(&g_mim_open);
    else if (msg == MIM_DATA) { g_last_mim_msg = (DWORD)p1; InterlockedIncrement(&g_mim_data); }
    else if (msg == MIM_LONGDATA) {
        MIDIHDR *hdr = (MIDIHDR *)p1;
        if (hdr) g_last_mim_long_len = hdr->dwBytesRecorded;
        InterlockedIncrement(&g_mim_long);
    } else if (msg == MIM_CLOSE) InterlockedIncrement(&g_mim_close);
}

static volatile LONG g_reent_close_done = 0, g_reent_close_rc = -1, g_reent_mim_close = 0;
static void CALLBACK midi_in_reent_cb(HMIDIIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)inst; (void)p1; (void)p2;
    if (msg == MIM_DATA && InterlockedCompareExchange(&g_reent_close_done, 1, 0) == 0) {
        g_reent_close_rc = (LONG)midiInClose(h);
    } else if (msg == MIM_CLOSE) {
        InterlockedIncrement(&g_reent_mim_close);
    }
}

static void test_virtual_midi(void)
{
    /* Default headless state: 1 MIDI Out (GS Wavetable Synth), 0 MIDI In */
    CHECK(midiOutGetNumDevs() == 1, "Default midiOutGetNumDevs == 1 (got %u)", midiOutGetNumDevs());
    CHECK(midiInGetNumDevs() == 0, "Default midiInGetNumDevs == 0 (got %u)", midiInGetNumDevs());

    MIDIOUTCAPSW ocaps;
    memset(&ocaps, 0, sizeof(ocaps));
    CHECK(midiOutGetDevCapsW(0, &ocaps, sizeof(ocaps)) == MMSYSERR_NOERROR && ocaps.szPname[0] != 0, "midiOutGetDevCapsW(0)");
    CHECK(midiOutGetDevCapsW(0, NULL, sizeof(ocaps)) == MMSYSERR_INVALPARAM, "midiOutGetDevCapsW(NULL)");

    /* GS Wavetable Synth: Open, ShortMsg, LongMsg SysEx, bad-ptr probing, Close */
    HMIDIOUT hsynth = NULL;
    CHECK(midiOutOpen(&hsynth, 0, (DWORD_PTR)midi_out_cb, 0x1234, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && hsynth, "midiOutOpen(synth)");
    CHECK(g_mom_open == 1, "MOM_OPEN fired");
    CHECK(midiOutShortMsg(hsynth, 0x00403C90) == MMSYSERR_NOERROR, "midiOutShortMsg NoteOn");
    CHECK(midiOutShortMsg(hsynth, 0x00003C80) == MMSYSERR_NOERROR, "midiOutShortMsg NoteOff");

    /* MIDIHDR probing & SysEx */
    CHECK(midiOutPrepareHeader(hsynth, NULL, sizeof(MIDIHDR)) == MMSYSERR_INVALPARAM, "OutPrepare(NULL)");
    CHECK(midiOutPrepareHeader(hsynth, (MIDIHDR *)(ULONG_PTR)0x1234, sizeof(MIDIHDR)) == MMSYSERR_INVALPARAM, "OutPrepare(bad ptr)");
    BYTE gm_reset[6] = { 0xF0, 0x7E, 0x7F, 0x09, 0x01, 0xF7 };
    MIDIHDR ohdr;
    memset(&ohdr, 0, sizeof(ohdr));
    ohdr.lpData = (LPSTR)gm_reset;
    ohdr.dwBufferLength = sizeof(gm_reset);
    CHECK(midiOutLongMsg(hsynth, &ohdr, sizeof(ohdr)) == MIDIERR_UNPREPARED, "OutLongMsg unprepared");
    CHECK(midiOutPrepareHeader(hsynth, &ohdr, sizeof(ohdr)) == MMSYSERR_NOERROR && (ohdr.dwFlags & MHDR_PREPARED), "OutPrepare OK");
    CHECK(midiOutLongMsg(hsynth, &ohdr, sizeof(ohdr)) == MMSYSERR_NOERROR && (ohdr.dwFlags & MHDR_DONE), "OutLongMsg SysEx OK");
    CHECK(g_mom_done == 1, "MOM_DONE fired");
    CHECK(midiOutUnprepareHeader(hsynth, &ohdr, sizeof(ohdr)) == MMSYSERR_NOERROR && !(ohdr.dwFlags & MHDR_PREPARED), "OutUnprepare OK");

    /* Enable in-process virtual MIDI loopback */
    CHECK(SetEnvironmentVariableA("TITANIA_VIRTUAL_MIDI", "1"), "SetEnvironmentVariableA(TITANIA_VIRTUAL_MIDI=1)");
    UINT nout = midiOutGetNumDevs();
    UINT nin = midiInGetNumDevs();
    CHECK(nout == 2, "Virtual midiOutGetNumDevs == 2 (got %u)", nout);
    CHECK(nin == 1, "Virtual midiInGetNumDevs == 1 (got %u)", nin);

    MIDIINCAPSW icaps;
    MIDIINCAPSA icapsa;
    memset(&icaps, 0, sizeof(icaps));
    memset(&icapsa, 0, sizeof(icapsa));
    CHECK(midiInGetDevCapsW(0, &icaps, sizeof(icaps)) == MMSYSERR_NOERROR && icaps.szPname[0] != 0, "midiInGetDevCapsW(0)");
    CHECK(midiInGetDevCapsA(0, &icapsa, sizeof(icapsa)) == MMSYSERR_NOERROR && strstr(icapsa.szPname, "Virtual") != NULL, "midiInGetDevCapsA(0)='%s'", icapsa.szPname);
    CHECK(midiInGetDevCapsW(0, NULL, sizeof(icaps)) == MMSYSERR_INVALPARAM, "midiInGetDevCapsW(NULL)");
    CHECK(midiInGetDevCapsW(MIDI_MAPPER, &icaps, sizeof(icaps)) == MMSYSERR_BADDEVICEID, "midiInGetDevCapsW(MAPPER)");

    HMIDIIN hvin = NULL;
    HMIDIOUT hvout = NULL;
    CHECK(midiInOpen(&hvin, 0, (DWORD_PTR)midi_in_cb, 0x5678, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && hvin, "midiInOpen(virtual)");
    CHECK(g_mim_open == 1, "MIM_OPEN fired");
    UINT in_id = 99;
    CHECK(midiInGetID(hvin, &in_id) == MMSYSERR_NOERROR && in_id == 0, "midiInGetID == 0");

    /* Prepare & add SysEx receive buffer + bad-ptr probing */
    BYTE rx_buf[64];
    memset(rx_buf, 0, sizeof(rx_buf));
    MIDIHDR ihdr;
    memset(&ihdr, 0, sizeof(ihdr));
    ihdr.lpData = (LPSTR)rx_buf;
    ihdr.dwBufferLength = sizeof(rx_buf);
    CHECK(midiInPrepareHeader(hvin, (MIDIHDR *)(ULONG_PTR)0x1234, sizeof(ihdr)) == MMSYSERR_INVALPARAM, "InPrepare(bad ptr)");
    CHECK(midiInAddBuffer(hvin, &ihdr, sizeof(ihdr)) == MIDIERR_UNPREPARED, "InAddBuffer unprepared");
    CHECK(midiInPrepareHeader(hvin, &ihdr, sizeof(ihdr)) == MMSYSERR_NOERROR && (ihdr.dwFlags & MHDR_PREPARED), "InPrepare OK");
    CHECK(midiInAddBuffer(hvin, &ihdr, sizeof(ihdr)) == MMSYSERR_NOERROR && (ihdr.dwFlags & MHDR_INQUEUE), "InAddBuffer OK");
    CHECK(midiInAddBuffer(hvin, &ihdr, sizeof(ihdr)) == MIDIERR_STILLPLAYING, "InAddBuffer duplicate -> STILLPLAYING");
    CHECK(midiInStart(hvin) == MMSYSERR_NOERROR, "midiInStart");

    /* Connect virtual MIDI In -> GS Wavetable Synth */
    CHECK(midiConnect((HMIDI)hvin, hsynth, NULL) == MMSYSERR_NOERROR, "midiConnect(hvin -> hsynth)");

    /* Open virtual MIDI Out and loop short + SysEx messages back into virtual MIDI In */
    CHECK(midiOutOpen(&hvout, 1, (DWORD_PTR)midi_out_cb, 0x9999, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && hvout, "midiOutOpen(virtual out)");
    CHECK(midiOutShortMsg(hvout, 0x00643E90) == MMSYSERR_NOERROR, "virtual midiOutShortMsg");
    CHECK(g_mim_data == 1 && g_last_mim_msg == 0x00643E90, "MIM_DATA received exact short msg (cnt=%ld msg=0x%lx)", g_mim_data, (unsigned long)g_last_mim_msg);

    BYTE sysex_tx[6] = { 0xF0, 0x7E, 0x7F, 0x06, 0x01, 0xF7 };
    MIDIHDR vohdr;
    memset(&vohdr, 0, sizeof(vohdr));
    vohdr.lpData = (LPSTR)sysex_tx;
    vohdr.dwBufferLength = sizeof(sysex_tx);
    CHECK(midiOutPrepareHeader(hvout, &vohdr, sizeof(vohdr)) == MMSYSERR_NOERROR, "virtual OutPrepare");
    CHECK(midiOutLongMsg(hvout, &vohdr, sizeof(vohdr)) == MMSYSERR_NOERROR, "virtual OutLongMsg");
    CHECK(g_mim_long == 1 && g_last_mim_long_len == 6 && memcmp(rx_buf, sysex_tx, 6) == 0 && (ihdr.dwFlags & MHDR_DONE),
          "MIM_LONGDATA received exact 6-byte SysEx (cnt=%ld len=%lu)", g_mim_long, (unsigned long)g_last_mim_long_len);
    CHECK(midiOutUnprepareHeader(hvout, &vohdr, sizeof(vohdr)) == MMSYSERR_NOERROR, "virtual OutUnprepare");

    /* Re-queue buffer, verify Close -> STILLPLAYING, Reset drains with MIM_LONGDATA, then Unprepare & Close */
    CHECK(midiInAddBuffer(hvin, &ihdr, sizeof(ihdr)) == MMSYSERR_NOERROR, "InAddBuffer #2");
    /* Review #534 #3: bad lpData rejected cleanly with MMSYSERR_INVALPARAM */
    {
        MIDIHDR badh;
        memset(&badh, 0, sizeof(badh));
        badh.lpData = (LPSTR)(ULONG_PTR)0x1234;
        badh.dwBufferLength = 32;
        badh.dwFlags = MHDR_PREPARED;
        CHECK(midiInAddBuffer(hvin, &badh, sizeof(badh)) == MMSYSERR_INVALPARAM && badh.dwFlags == MHDR_PREPARED, "InAddBuffer(bad lpData)");
    }
    CHECK(midiInClose(hvin) == MIDIERR_STILLPLAYING, "midiInClose while buffer queued -> STILLPLAYING");
    CHECK(midiInReset(hvin) == MMSYSERR_NOERROR, "midiInReset");
    CHECK(g_mim_long == 2 && (ihdr.dwFlags & MHDR_DONE), "midiInReset drained buffer via MIM_LONGDATA");
    CHECK(midiInUnprepareHeader(hvin, &ihdr, sizeof(ihdr)) == MMSYSERR_NOERROR && !(ihdr.dwFlags & MHDR_PREPARED), "InUnprepare OK");

    CHECK(midiDisconnect((HMIDI)hvin, hsynth, NULL) == MMSYSERR_NOERROR, "midiDisconnect");

    /* Review #534 #1: virtual MIDI midiConnect loop (hvin -> hvout) must terminate cleanly without stack overflow */
    CHECK(midiInStart(hvin) == MMSYSERR_NOERROR, "midiInStart for loop test");
    CHECK(midiConnect((HMIDI)hvin, hvout, NULL) == MMSYSERR_NOERROR, "midiConnect(hvin -> hvout loop)");
    CHECK(midiOutShortMsg(hvout, 0x00403C90) == MMSYSERR_NOERROR, "midiOutShortMsg on connected loop does not overflow stack");
    CHECK(midiDisconnect((HMIDI)hvin, hvout, NULL) == MMSYSERR_NOERROR, "midiDisconnect loop");
    CHECK(midiInStop(hvin) == MMSYSERR_NOERROR, "midiInStop after loop test");

    /* Review #534 #2: re-entrant midiInClose(h) from inside MIM_DATA callback must not deadlock */
    {
        HMIDIIN hreent = NULL;
        CHECK(midiInOpen(&hreent, 0, (DWORD_PTR)midi_in_reent_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && hreent, "midiInOpen(reentrant)");
        CHECK(midiInStart(hreent) == MMSYSERR_NOERROR, "midiInStart(reentrant)");
        CHECK(midiOutShortMsg(hvout, 0x00503C90) == MMSYSERR_NOERROR, "trigger re-entrant midiInClose inside MIM_DATA");
        CHECK(g_reent_close_done == 1 && g_reent_close_rc == MMSYSERR_NOERROR && g_reent_mim_close == 1,
              "re-entrant midiInClose succeeded (done=%ld rc=%ld close=%ld)", g_reent_close_done, g_reent_close_rc, g_reent_mim_close);
    }

    /* Review #534 #8: mmdevapi!midMessage with bad user pointer must not crash */
    {
        HMODULE mm = GetModuleHandleA("mmdevapi.dll");
        if (!mm) mm = LoadLibraryA("mmdevapi.dll");
        DWORD (WINAPI *mid_msg)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR) = mm ? (void *)GetProcAddress(mm, "midMessage") : NULL;
        if (mid_msg) {
            CHECK(mid_msg(0, 60 /* MIDM_START */, (DWORD_PTR)0x1234, 0, 0) == MMSYSERR_INVALHANDLE, "midMessage(bad user) -> INVALHANDLE");
        }
    }

    CHECK(midiInClose(hvin) == MMSYSERR_NOERROR && g_mim_close == 1, "midiInClose + MIM_CLOSE");
    CHECK(midiOutClose(hvout) == MMSYSERR_NOERROR, "virtual midiOutClose");
    CHECK(midiOutClose(hsynth) == MMSYSERR_NOERROR && g_mom_close == 2, "synth midiOutClose + MOM_CLOSE");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en, "CoCreateInstance(MMDeviceEnumerator)");
    if (en) {
        test_hotplug_notifications(en);
        IMMDevice *dev = NULL;
        hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
        CHECK(hr == S_OK && dev, "GetDefaultAudioEndpoint");
        if (dev) {
            test_spatial_audio(dev);
            test_low_latency_wasapi(dev);
            IMMDevice_Release(dev);
        }
        test_spatial_hotplug_invalidation(en);
        IMMDeviceEnumerator_Release(en);
    }

    test_virtual_midi();
    CoUninitialize();

    printf("test_p5d_pipewire_audio_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_P5D_PIPEWIRE_AUDIO_1440 OK\n");
        return 0;
    }
    return 1;
}
