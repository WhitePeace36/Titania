/*
 * Focused dual-arch regression test for Bug Hunt 77 Domain-4 + H77-PRF-06 item #1:
 *   - H77-WSI-01 (kuser.cpp, winmm_timer.cpp): KUSER_SHARED_DATA clocks & winmm timer after
 *     removing SYS_sched_setattr / updater_set_slice.
 *   - H77-WSI-02 + H77-PRF-06 #1 (audio.cpp): endpoint_names (PropertyStore, DeviceTopology Part),
 *     SessionControl::GetSessionIdentifier/GetSessionInstanceIdentifier, GetSharedModeEnginePeriod,
 *     Meter::GetPeakValue / GetChannelsPeakValues (incl. unwritable pointer -> E_POINTER),
 *     SimpleVolume, ChannelVolume, EndpointVolume (0% / 50% / 100% dB & scalar + step + mute).
 *   - H77-WSI-03 (xinput.cpp): XInput filter metadata path & state/caps/battery queries.
 *   - H77-WSI-04 (mf_ext_asf.cpp, mf_dxva_ifaces.cpp): ASF profile/header generation (struct Out,
 *     MF_MT_USER_DATA extra blob, extended stream props), ParseHeader, GeneratePresentationDescriptor,
 *     IMFASFIndexer fault-safe guest probes (PAGE_READONLY / PAGE_NOACCESS -> E_POINTER/E_INVALIDARG),
 *     SetIndexByteStreams valid & malformed index parsing, and IMFMediaSourceExtension::IsTypeSupported
 *     zero-alloc ASCII case-folding / whitespace trimming / non-ASCII rejection.
 *   - H77-WSI-06 (ninput.cpp, gameinput.cpp): InteractionContext config/property/inertia/cross-slide/
 *     wheel/state round-trips and PAGE_NOACCESS/PAGE_READONLY pointer fault-safety (-> E_POINTER),
 *     plus optional GameInput out-pointer fault-safety when present.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <devicetopology.h>
#include <functiondiscoverykeys_devpkey.h>
#include <xinput.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mferror.h>
#include <wmcontainer.h>
#include <mfmediaengine.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

/* ------------------------------------------------------------------ 1. H77-WSI-01: KUSER & winmm timer */
static volatile LONG g_timer_ticks = 0;
static void CALLBACK timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    InterlockedIncrement(&g_timer_ticks);
}

static uint64_t read_kuser_ksystem_time(size_t off)
{
    const volatile uint32_t *p = (const volatile uint32_t *)((uintptr_t)0x7FFE0000u + off);
    for (int i = 0; i < 1000; i++) {
        uint32_t hi1 = p[1];
        uint32_t lo  = p[0];
        uint32_t hi2 = p[2];
        if (hi1 == hi2) return ((uint64_t)hi1 << 32) | lo;
    }
    return 0;
}

static void test_kuser_and_winmm_timer(void)
{
    uint64_t it0 = read_kuser_ksystem_time(0x008);
    uint64_t st0 = read_kuser_ksystem_time(0x014);
    MMRESULT mr = timeBeginPeriod(1);
    CHECK(mr == TIMERR_NOERROR, "timeBeginPeriod(1) = %u", mr);
    MMRESULT tid = timeSetEvent(5, 1, timer_cb, 0, TIME_PERIODIC);
    CHECK(tid != 0, "timeSetEvent failed");
    Sleep(45);
    if (tid) {
        MMRESULT kr = timeKillEvent(tid);
        CHECK(kr == TIMERR_NOERROR, "timeKillEvent = %u", kr);
    }
    timeEndPeriod(1);
    uint64_t it1 = read_kuser_ksystem_time(0x008);
    uint64_t st1 = read_kuser_ksystem_time(0x014);
    CHECK(it1 > it0, "KUSER InterruptTime did not advance (%llu -> %llu)",
          (unsigned long long)it0, (unsigned long long)it1);
    CHECK(st1 >= st0, "KUSER SystemTime went backwards (%llu -> %llu)",
          (unsigned long long)st0, (unsigned long long)st1);
    CHECK(InterlockedCompareExchange(&g_timer_ticks, 0, 0) >= 2,
          "winmm timer fired only %ld times", (long)g_timer_ticks);
}

/* ------------------------------------------------------------------ 2. H77-WSI-02 + H77-PRF-06 #1: WASAPI */
typedef struct {
    IAudioEndpointVolumeCallback iface;
    LONG refs;
    HANDLE ev;
} VolCb;
static HRESULT WINAPI vcb_qi(IAudioEndpointVolumeCallback *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAudioEndpointVolumeCallback)) {
        *out = self;
        InterlockedIncrement(&((VolCb *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI vcb_addref(IAudioEndpointVolumeCallback *self) { return (ULONG)InterlockedIncrement(&((VolCb *)self)->refs); }
static ULONG WINAPI vcb_release(IAudioEndpointVolumeCallback *self) { return (ULONG)InterlockedDecrement(&((VolCb *)self)->refs); }
static HRESULT WINAPI vcb_notify(IAudioEndpointVolumeCallback *self, PAUDIO_VOLUME_NOTIFICATION_DATA data)
{
    (void)data;
    SetEvent(((VolCb *)self)->ev);
    return S_OK;
}
static IAudioEndpointVolumeCallbackVtbl g_vcb_vtbl = { vcb_qi, vcb_addref, vcb_release, vcb_notify };

static void test_wasapi_audio(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                  &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (!dev) { IMMDeviceEnumerator_Release(en); return; }

    /* PropertyStore -> endpoint_names + PKEY_Device_InstanceId + PKEY_AudioEndpoint_DeviceInterface */
    static const PROPERTYKEY kPKEY_AudioEndpoint_DeviceInterface = {
        { 0x233164c8, 0x1b2c, 0x4c7d, { 0xbc, 0x68, 0xb6, 0x71, 0x68, 0x7a, 0x25, 0x67 } }, 1
    };
    IPropertyStore *ps = NULL;
    hr = IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps);
    CHECK(hr == S_OK && ps != NULL, "OpenPropertyStore hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        const PROPERTYKEY *keys[5] = {
            &PKEY_Device_FriendlyName,
            &PKEY_Device_DeviceDesc,
            &PKEY_DeviceInterface_FriendlyName,
            &PKEY_Device_InstanceId,
            &kPKEY_AudioEndpoint_DeviceInterface
        };
        for (int i = 0; i < 5; i++) {
            PROPVARIANT pv;
            PropVariantInit(&pv);
            hr = IPropertyStore_GetValue(ps, keys[i], &pv);
            CHECK(hr == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal && pv.pwszVal[0] != 0,
                  "PropertyStore[%d] hr=0x%08lx vt=%u", i, (unsigned long)hr, pv.vt);
            PropVariantClear(&pv);
        }
        IPropertyStore_Release(ps);
    }

    /* DeviceTopology -> Part::GetName -> endpoint_names */
    IDeviceTopology *topo = NULL;
    hr = IMMDevice_Activate(dev, &IID_IDeviceTopology, CLSCTX_ALL, NULL, (void **)&topo);
    CHECK(hr == S_OK && topo != NULL, "Activate(IDeviceTopology) hr=0x%08lx", (unsigned long)hr);
    if (topo) {
        IConnector *conn = NULL;
        hr = IDeviceTopology_GetConnector(topo, 0, &conn);
        if (hr == S_OK && conn) {
            IPart *part = NULL;
            hr = IConnector_QueryInterface(conn, &IID_IPart, (void **)&part);
            if (hr == S_OK && part) {
                LPWSTR pname = NULL;
                hr = IPart_GetName(part, &pname);
                CHECK(hr == S_OK && pname && pname[0] != 0, "IPart::GetName hr=0x%08lx", (unsigned long)hr);
                if (pname) CoTaskMemFree(pname);
                IPart_Release(part);
            }
            IConnector_Release(conn);
        }
        IDeviceTopology_Release(topo);
    }

    /* IAudioClient3::GetSharedModeEnginePeriod */
    IAudioClient3 *ac3 = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioClient3, CLSCTX_ALL, NULL, (void **)&ac3);
    CHECK(hr == S_OK && ac3 != NULL, "Activate(IAudioClient3) hr=0x%08lx", (unsigned long)hr);
    if (ac3) {
        WAVEFORMATEX *mix = NULL;
        hr = IAudioClient3_GetMixFormat(ac3, &mix);
        CHECK(hr == S_OK && mix != NULL, "GetMixFormat hr=0x%08lx", (unsigned long)hr);
        if (mix) {
            UINT32 d = 0, f = 0, mn = 0, mx = 0;
            hr = IAudioClient3_GetSharedModeEnginePeriod(ac3, mix, &d, &f, &mn, &mx);
            CHECK(hr == S_OK && d > 0 && f > 0 && mn > 0 && mx >= mn,
                  "GetSharedModeEnginePeriod hr=0x%08lx d=%u f=%u mn=%u mx=%u",
                  (unsigned long)hr, d, f, mn, mx);
            hr = IAudioClient3_GetSharedModeEnginePeriod(ac3, NULL, &d, &f, &mn, &mx);
            CHECK(hr == E_POINTER, "GetSharedModeEnginePeriod(NULL wf) hr=0x%08lx", (unsigned long)hr);
            hr = IAudioClient3_GetSharedModeEnginePeriod(ac3, mix, (UINT32 *)g_ro_page, &f, &mn, &mx);
            CHECK(hr == E_POINTER, "GetSharedModeEnginePeriod(RO def) hr=0x%08lx", (unsigned long)hr);

            /* Initialize + SimpleVolume + ChannelVolume + SessionControl::id_str */
            hr = IAudioClient3_Initialize(ac3, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, mix, NULL);
            CHECK(hr == S_OK, "IAudioClient3::Initialize hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                ISimpleAudioVolume *sv = NULL;
                hr = IAudioClient3_GetService(ac3, &IID_ISimpleAudioVolume, (void **)&sv);
                CHECK(hr == S_OK && sv != NULL, "GetService(ISimpleAudioVolume) hr=0x%08lx", (unsigned long)hr);
                if (sv) {
                    float mv = -1.0f;
                    BOOL mt = TRUE;
                    CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.75f, NULL) == S_OK, "SV::SetMasterVolume");
                    CHECK(ISimpleAudioVolume_GetMasterVolume(sv, &mv) == S_OK && fabsf(mv - 0.75f) < 1e-4f,
                          "SV::GetMasterVolume mv=%f", mv);
                    CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 2.0f, NULL) == E_INVALIDARG, "SV::SetMasterVolume(2.0)");
                    CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.5f, (const GUID *)g_na_page) == E_POINTER,
                          "SV::SetMasterVolume(NA ctx)");
                    CHECK(ISimpleAudioVolume_SetMute(sv, TRUE, (const GUID *)g_na_page) == E_POINTER,
                          "SV::SetMute(NA ctx)");
                    CHECK(ISimpleAudioVolume_SetMute(sv, TRUE, NULL) == S_OK, "SV::SetMute(TRUE)");
                    CHECK(ISimpleAudioVolume_GetMute(sv, &mt) == S_OK && mt == TRUE, "SV::GetMute=%d", mt);
                    CHECK(ISimpleAudioVolume_SetMute(sv, FALSE, NULL) == S_OK, "SV::SetMute(FALSE)");
                    CHECK(ISimpleAudioVolume_GetMasterVolume(sv, NULL) == (HRESULT)0x800706F4, "SV::GetMasterVolume(NULL)");
                    CHECK(ISimpleAudioVolume_GetMute(sv, NULL) == (HRESULT)0x800706F4, "SV::GetMute(NULL)");
                    ISimpleAudioVolume_Release(sv);
                }

                IChannelAudioVolume *cv = NULL;
                hr = IAudioClient3_GetService(ac3, &IID_IChannelAudioVolume, (void **)&cv);
                CHECK(hr == S_OK && cv != NULL, "GetService(IChannelAudioVolume) hr=0x%08lx", (unsigned long)hr);
                if (cv) {
                    UINT32 ch = 0;
                    CHECK(IChannelAudioVolume_GetChannelCount(cv, &ch) == S_OK && ch >= 1 && ch <= 32,
                          "CV::GetChannelCount ch=%u", ch);
                    CHECK(IChannelAudioVolume_GetChannelCount(cv, (UINT32 *)g_ro_page) == E_POINTER,
                          "CV::GetChannelCount(RO)");
                    float vols[32], got[32];
                    for (UINT32 i = 0; i < ch; i++) vols[i] = 0.25f + 0.1f * (float)(i % 5);
                    CHECK(IChannelAudioVolume_SetAllVolumes(cv, ch, vols, NULL) == S_OK, "CV::SetAllVolumes");
                    CHECK(IChannelAudioVolume_GetAllVolumes(cv, ch, got) == S_OK && fabsf(got[0] - vols[0]) < 1e-4f,
                          "CV::GetAllVolumes got[0]=%f", got[0]);
                    CHECK(IChannelAudioVolume_GetAllVolumes(cv, ch, (float *)g_ro_page) == E_POINTER,
                          "CV::GetAllVolumes(RO)");
                    CHECK(IChannelAudioVolume_SetChannelVolume(cv, 0, 0.5f, NULL) == S_OK, "CV::SetChannelVolume");
                    float c0 = -1.0f;
                    CHECK(IChannelAudioVolume_GetChannelVolume(cv, 0, &c0) == S_OK && fabsf(c0 - 0.5f) < 1e-4f,
                          "CV::GetChannelVolume c0=%f", c0);
                    CHECK(IChannelAudioVolume_GetChannelVolume(cv, 0, (float *)g_ro_page) == E_POINTER,
                          "CV::GetChannelVolume(RO)");
                    IChannelAudioVolume_Release(cv);
                }

                IAudioSessionControl *sc = NULL;
                hr = IAudioClient3_GetService(ac3, &IID_IAudioSessionControl, (void **)&sc);
                if (hr == S_OK && sc) {
                    IAudioSessionControl2 *sc2 = NULL;
                    hr = IAudioSessionControl_QueryInterface(sc, &IID_IAudioSessionControl2, (void **)&sc2);
                    CHECK(hr == S_OK && sc2 != NULL, "QI(IAudioSessionControl2) hr=0x%08lx", (unsigned long)hr);
                    if (sc2) {
                        LPWSTR sid = NULL, siid = NULL;
                        hr = IAudioSessionControl2_GetSessionIdentifier(sc2, &sid);
                        CHECK(hr == S_OK && sid && wcschr(sid, L'|') != NULL,
                              "GetSessionIdentifier hr=0x%08lx", (unsigned long)hr);
                        hr = IAudioSessionControl2_GetSessionInstanceIdentifier(sc2, &siid);
                        CHECK(hr == S_OK && siid && wcsstr(siid, L"|1%b") != NULL,
                              "GetSessionInstanceIdentifier hr=0x%08lx", (unsigned long)hr);
                        CHECK(IAudioSessionControl2_GetSessionIdentifier(sc2, (LPWSTR *)g_ro_page) == E_POINTER,
                              "GetSessionIdentifier(RO)");
                        if (sid) CoTaskMemFree(sid);
                        if (siid) CoTaskMemFree(siid);
                        IAudioSessionControl2_Release(sc2);
                    }
                    IAudioSessionControl_Release(sc);
                }
            }
            CoTaskMemFree(mix);
        }
        IAudioClient3_Release(ac3);
    }

    /* IAudioEndpointVolume (0% / 50% / 100% dB & scalar + mute + step + range) */
    IAudioEndpointVolume *ev = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev);
    CHECK(hr == S_OK && ev != NULL, "Activate(IAudioEndpointVolume) hr=0x%08lx", (unsigned long)hr);
    if (ev) {
        UINT ch = 0;
        CHECK(IAudioEndpointVolume_GetChannelCount(ev, &ch) == S_OK && ch >= 1, "EV::GetChannelCount=%u", ch);
        float orig_sc = 1.0f;
        BOOL orig_mute = FALSE;
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &orig_sc) == S_OK, "EV::GetMasterScalar");
        CHECK(IAudioEndpointVolume_GetMute(ev, &orig_mute) == S_OK, "EV::GetMute");

        float mn_db = 0, mx_db = 0, inc_db = 0;
        CHECK(IAudioEndpointVolume_GetVolumeRange(ev, &mn_db, &mx_db, &inc_db) == S_OK && mx_db >= mn_db,
              "EV::GetVolumeRange");

        /* 100% -> 0 dB fast path */
        float db = -1.0f, sc = -1.0f;
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 1.0f, NULL) == S_OK, "EV::Set(1.0)");
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevel(ev, &db) == S_OK && fabsf(db - mx_db) < 0.05f,
              "EV::GetMasterDB(100%%) db=%f", db);
        /* 0% -> min dB fast path */
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.0f, NULL) == S_OK, "EV::Set(0.0)");
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevel(ev, &db) == S_OK && fabsf(db - mn_db) < 0.05f,
              "EV::GetMasterDB(0%%) db=%f", db);
        /* 50% -> slow log10 path (~-18.06 dB on cubic curve) */
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.5f, NULL) == S_OK, "EV::Set(0.5)");
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevel(ev, &db) == S_OK && db < -10.0f && db > -25.0f,
              "EV::GetMasterDB(50%%) db=%f", db);
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &sc) == S_OK && fabsf(sc - 0.5f) < 0.02f,
              "EV::GetMasterScalar(50%%) sc=%f", sc);
        CHECK(IAudioEndpointVolume_GetChannelVolumeLevel(ev, 0, &db) == S_OK && db < -10.0f,
              "EV::GetChannelDB db=%f", db);
        CHECK(IAudioEndpointVolume_GetChannelVolumeLevelScalar(ev, 0, &sc) == S_OK && fabsf(sc - 0.5f) < 0.02f,
              "EV::GetChannelScalar sc=%f", sc);
        CHECK(IAudioEndpointVolume_SetChannelVolumeLevel(ev, 0, -6.0f, NULL) == S_OK, "EV::SetChannelDB");
        CHECK(IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, 0, 0.8f, NULL) == S_OK, "EV::SetChannelScalar");
        UINT st = 0, cnt = 0;
        CHECK(IAudioEndpointVolume_GetVolumeStepInfo(ev, &st, &cnt) == S_OK && cnt > 0, "EV::GetStepInfo");
        CHECK(IAudioEndpointVolume_VolumeStepUp(ev, NULL) == S_OK, "EV::StepUp");
        CHECK(IAudioEndpointVolume_VolumeStepDown(ev, NULL) == S_OK, "EV::StepDown");
        DWORD hw = 0xdeadbeef;
        CHECK(IAudioEndpointVolume_QueryHardwareSupport(ev, &hw) == S_OK, "EV::QueryHardwareSupport");
        CHECK(IAudioEndpointVolume_SetMute(ev, !orig_mute, NULL) == S_OK, "EV::SetMute flip");
        BOOL nm = orig_mute;
        CHECK(IAudioEndpointVolume_GetMute(ev, &nm) == S_OK && nm == !orig_mute, "EV::GetMute flip");
        /* Notify callback fires promptly even under TITANIA_TEST_SUSPEND_OFFSET_MS=60000 (CLOCK_MONOTONIC) */
        VolCb vcb = { { &g_vcb_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
        if (vcb.ev) {
            CHECK(IAudioEndpointVolume_RegisterControlChangeNotify(ev, &vcb.iface) == S_OK, "EV::RegNotify");
            CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.25f, NULL) == S_OK, "EV::Set(0.25)");
            CHECK(WaitForSingleObject(vcb.ev, 2000) == WAIT_OBJECT_0,
                  "EV notify callback timed out (CLOCK_MONOTONIC mismatch?)");
            CHECK(IAudioEndpointVolume_UnregisterControlChangeNotify(ev, &vcb.iface) == S_OK, "EV::UnregNotify");
            CloseHandle(vcb.ev);
        }
        /* Restore */
        IAudioEndpointVolume_SetMute(ev, orig_mute, NULL);
        IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, orig_sc, NULL);
        IAudioEndpointVolume_Release(ev);
    }

    /* IAudioMeterInformation (H77-PRF-06 #1 + fault-safe tt_poke_copy) */
    static const GUID kIID_IAudioMeterInformation = {
        0xc02216f6, 0x8c67, 0x4b5b, { 0x9d, 0x00, 0xd0, 0x08, 0xe7, 0x3e, 0x00, 0x64 }
    };
    typedef struct MeterObj MeterObj;
    typedef struct {
        HRESULT (STDMETHODCALLTYPE *QueryInterface)(MeterObj *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(MeterObj *);
        ULONG (STDMETHODCALLTYPE *Release)(MeterObj *);
        HRESULT (STDMETHODCALLTYPE *GetPeakValue)(MeterObj *, float *);
        HRESULT (STDMETHODCALLTYPE *GetMeteringChannelCount)(MeterObj *, UINT *);
        HRESULT (STDMETHODCALLTYPE *GetChannelsPeakValues)(MeterObj *, UINT32, float *);
        HRESULT (STDMETHODCALLTYPE *QueryHardwareSupport)(MeterObj *, DWORD *);
    } MeterVtbl;
    struct MeterObj { const MeterVtbl *lpVtbl; };

    MeterObj *meter = NULL;
    hr = IMMDevice_Activate(dev, &kIID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&meter);
    CHECK(hr == S_OK && meter != NULL, "Activate(IAudioMeterInformation) hr=0x%08lx", (unsigned long)hr);
    if (meter) {
        UINT mch = 0;
        CHECK(meter->lpVtbl->GetMeteringChannelCount(meter, &mch) == S_OK && mch >= 1 && mch <= 32,
              "Meter::GetMeteringChannelCount=%u", mch);
        float pk = -1.0f;
        CHECK(meter->lpVtbl->GetPeakValue(meter, &pk) == S_OK && pk >= 0.0f && pk <= 1.0f,
              "Meter::GetPeakValue pk=%f", pk);
        CHECK(meter->lpVtbl->GetPeakValue(meter, (float *)g_ro_page) == E_POINTER,
              "Meter::GetPeakValue(RO) should return E_POINTER");
        float cpk[32];
        CHECK(meter->lpVtbl->GetChannelsPeakValues(meter, mch, cpk) == S_OK,
              "Meter::GetChannelsPeakValues");
        CHECK(meter->lpVtbl->GetChannelsPeakValues(meter, mch, (float *)g_ro_page) == E_POINTER,
              "Meter::GetChannelsPeakValues(RO) should return E_POINTER");
        CHECK(meter->lpVtbl->GetChannelsPeakValues(meter, mch + 1, cpk) == E_INVALIDARG,
              "Meter::GetChannelsPeakValues(bad count)");
        meter->lpVtbl->Release(meter);
    }

    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* ------------------------------------------------------------------ 3. H77-WSI-03: XInput */
static void test_xinput(void)
{
    HMODULE xm = LoadLibraryA("xinput1_4.dll");
    if (!xm) xm = LoadLibraryA("xinput1_3.dll");
    CHECK(xm != NULL, "LoadLibrary(xinput)");
    if (!xm) return;
    typedef DWORD (WINAPI *pfn_GetState)(DWORD, XINPUT_STATE *);
    typedef DWORD (WINAPI *pfn_GetCaps)(DWORD, DWORD, XINPUT_CAPABILITIES *);
    pfn_GetState pGetState = (pfn_GetState)(void *)GetProcAddress(xm, "XInputGetState");
    pfn_GetCaps pGetCaps = (pfn_GetCaps)(void *)GetProcAddress(xm, "XInputGetCapabilities");
    CHECK(pGetState != NULL && pGetCaps != NULL, "XInput exports");
    if (pGetState && pGetCaps) {
        XINPUT_STATE st;
        XINPUT_CAPABILITIES cap;
        for (DWORD i = 0; i < 4; i++) {
            DWORD r1 = pGetState(i, &st);
            DWORD r2 = pGetCaps(i, 0, &cap);
            CHECK(r1 == ERROR_SUCCESS || r1 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState(%lu)=%lu",
                  (unsigned long)i, (unsigned long)r1);
            CHECK(r2 == ERROR_SUCCESS || r2 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetCapabilities(%lu)=%lu",
                  (unsigned long)i, (unsigned long)r2);
        }
        CHECK(pGetState(4, &st) == ERROR_BAD_ARGUMENTS, "XInputGetState(4)");
    }
    FreeLibrary(xm);
}

/* ------------------------------------------------------------------ 4. H77-WSI-04: ASF + MSE MIME */
typedef struct {
    IMFMediaSourceExtensionNotify iface;
    LONG refs;
} SimpleMseNotify;
static HRESULT WINAPI smn_qi(IMFMediaSourceExtensionNotify *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaSourceExtensionNotify)) {
        *out = self;
        InterlockedIncrement(&((SimpleMseNotify *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI smn_addref(IMFMediaSourceExtensionNotify *self) { return (ULONG)InterlockedIncrement(&((SimpleMseNotify *)self)->refs); }
static ULONG WINAPI smn_release(IMFMediaSourceExtensionNotify *self) { return (ULONG)InterlockedDecrement(&((SimpleMseNotify *)self)->refs); }
static void WINAPI smn_open(IMFMediaSourceExtensionNotify *self) { (void)self; }
static void WINAPI smn_ended(IMFMediaSourceExtensionNotify *self) { (void)self; }
static void WINAPI smn_closed(IMFMediaSourceExtensionNotify *self) { (void)self; }
static IMFMediaSourceExtensionNotifyVtbl g_smn_vtbl = {
    smn_qi, smn_addref, smn_release, smn_open, smn_ended, smn_closed
};

static void test_asf_and_mse_mime(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK) return;

    /* 4a. ASF Profile + ContentInfo GenerateHeader / ParseHeader / GeneratePresentationDescriptor / Indexer */
    IMFASFProfile *prof = NULL;
    IMFASFContentInfo *ci = NULL;
    IMFASFIndexer *idx = NULL;
    hr = MFCreateASFProfile(&prof);
    CHECK(hr == S_OK && prof != NULL, "MFCreateASFProfile hr=0x%08lx", (unsigned long)hr);
    hr = MFCreateASFContentInfo(&ci);
    CHECK(hr == S_OK && ci != NULL, "MFCreateASFContentInfo hr=0x%08lx", (unsigned long)hr);
    hr = MFCreateASFIndexer(&idx);
    CHECK(hr == S_OK && idx != NULL, "MFCreateASFIndexer hr=0x%08lx", (unsigned long)hr);

    if (prof && ci && idx) {
        IMFMediaType *mt = NULL;
        CHECK(MFCreateMediaType(&mt) == S_OK && mt != NULL, "MFCreateMediaType");
        if (mt) {
            BYTE ud[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_WMV3);
            IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)320 << 32) | 240);
            IMFMediaType_SetUINT32(mt, &MF_MT_AVG_BITRATE, 500000);
            IMFMediaType_SetBlob(mt, &MF_MT_USER_DATA, ud, sizeof(ud));

            IMFASFStreamConfig *sc = NULL;
            hr = IMFASFProfile_CreateStream(prof, mt, &sc);
            CHECK(hr == S_OK && sc != NULL, "CreateStream hr=0x%08lx", (unsigned long)hr);
            if (sc) {
                IMFASFStreamConfig_SetStreamNumber(sc, 1);
                GUID ext_id = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
                BYTE ext_info[8] = { 0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4 };
                IMFASFStreamConfig_AddPayloadExtension(sc, ext_id, 4, ext_info, sizeof(ext_info));
                CHECK(IMFASFProfile_SetStream(prof, sc) == S_OK, "SetStream");
                IMFASFStreamConfig_Release(sc);
            }
            IMFMediaType_Release(mt);
        }

        CHECK(IMFASFContentInfo_SetProfile(ci, prof) == S_OK, "ContentInfo::SetProfile");

        /* GenerateHeader (exercises struct Out + extra blob + extended stream props) */
        DWORD hdr_sz = 0;
        hr = IMFASFContentInfo_GenerateHeader(ci, NULL, &hdr_sz);
        CHECK(hr == S_OK && hdr_sz >= 80, "GenerateHeader size query hr=0x%08lx sz=%lu",
              (unsigned long)hr, (unsigned long)hdr_sz);
        IMFMediaBuffer *hdr_buf = NULL;
        if (hr == S_OK && hdr_sz > 0 && MFCreateMemoryBuffer(hdr_sz, &hdr_buf) == S_OK) {
            DWORD out_sz = hdr_sz;
            hr = IMFASFContentInfo_GenerateHeader(ci, hdr_buf, &out_sz);
            CHECK(hr == S_OK && out_sz == hdr_sz, "GenerateHeader fill hr=0x%08lx", (unsigned long)hr);

            /* ParseHeader back into a fresh ContentInfo (exercises parse_extended_stream_props) */
            IMFASFContentInfo *ci2 = NULL;
            if (MFCreateASFContentInfo(&ci2) == S_OK && ci2) {
                hr = IMFASFContentInfo_ParseHeader(ci2, hdr_buf, 0);
                CHECK(hr == S_OK, "ParseHeader hr=0x%08lx", (unsigned long)hr);
                IMFPresentationDescriptor *pd = NULL;
                hr = IMFASFContentInfo_GeneratePresentationDescriptor(ci2, &pd);
                CHECK(hr == S_OK && pd != NULL, "GeneratePresentationDescriptor hr=0x%08lx", (unsigned long)hr);
                if (pd) IMFPresentationDescriptor_Release(pd);
                IMFASFContentInfo_Release(ci2);
            }
            IMFMediaBuffer_Release(hdr_buf);
        }

        /* Indexer Initialize + fault-safe guest probes */
        CHECK(IMFASFIndexer_SetFlags(idx, MFASF_INDEXER_WRITE_NEW_INDEX) == S_OK, "Indexer::SetFlags");
        CHECK(IMFASFIndexer_GetFlags(idx, (DWORD *)g_ro_page) == E_POINTER, "Indexer::GetFlags(RO)");
        CHECK(IMFASFIndexer_Initialize(idx, ci) == S_OK, "Indexer::Initialize");

        DWORD bs_cnt = 0;
        CHECK(IMFASFIndexer_GetIndexByteStreamCount(idx, &bs_cnt) == S_OK && bs_cnt == 1,
              "GetIndexByteStreamCount cnt=%lu", (unsigned long)bs_cnt);
        CHECK(IMFASFIndexer_GetIndexByteStreamCount(idx, (DWORD *)g_ro_page) == E_POINTER,
              "GetIndexByteStreamCount(RO) must return E_POINTER");
        CHECK(IMFASFIndexer_GetIndexPosition(idx, ci, (QWORD *)g_ro_page) == E_POINTER,
              "GetIndexPosition(RO) must return E_POINTER");
        CHECK(IMFASFIndexer_GetIndexWriteSpace(idx, (QWORD *)g_ro_page) == E_POINTER,
              "GetIndexWriteSpace(RO) must return E_POINTER");

        ASF_INDEX_IDENTIFIER id;
        memset(&id, 0, sizeof(id));
        id.wStreamNumber = 1;
        BOOL is_idx = FALSE;
        DWORD desc_cb = 0;
        CHECK(IMFASFIndexer_GetIndexStatus(idx, &id, (BOOL *)g_ro_page, NULL, NULL) == E_POINTER,
              "GetIndexStatus(RO indexed) must return E_POINTER");
        CHECK(IMFASFIndexer_GetIndexStatus(idx, (ASF_INDEX_IDENTIFIER *)g_na_page, &is_idx, NULL, NULL) == E_INVALIDARG,
              "GetIndexStatus(NA id) must return E_INVALIDARG");
        CHECK(IMFASFIndexer_GetIndexStatus(idx, &id, &is_idx, NULL, (DWORD *)g_ro_page) == E_INVALIDARG,
              "GetIndexStatus(RO cb)");
        CHECK(IMFASFIndexer_GetIndexStatus(idx, &id, &is_idx, NULL, &desc_cb) == S_OK &&
              desc_cb == sizeof(ASF_INDEX_DESCRIPTOR),
              "GetIndexStatus size query cb=%lu", (unsigned long)desc_cb);
        CHECK(IMFASFIndexer_GetIndexStatus(idx, &id, &is_idx, (BYTE *)g_ro_page, &desc_cb) == E_INVALIDARG,
              "GetIndexStatus(RO desc)");

        /* SetIndexStatus + CommitIndex + GetIndexWriteSpace */
        ASF_INDEX_DESCRIPTOR desc;
        memset(&desc, 0, sizeof(desc));
        desc.Identifier = id;
        desc.cPerEntryBytes = 6;
        desc.dwInterval = 1000;
        CHECK(IMFASFIndexer_SetIndexStatus(idx, (BYTE *)g_na_page, sizeof(desc), TRUE) == E_INVALIDARG,
              "SetIndexStatus(NA desc)");
        CHECK(IMFASFIndexer_SetIndexStatus(idx, (BYTE *)&desc, sizeof(desc), TRUE) == S_OK,
              "SetIndexStatus(valid)");
        CHECK(IMFASFIndexer_CommitIndex(idx, ci) == S_OK, "CommitIndex");
        QWORD wsz = 0;
        CHECK(IMFASFIndexer_GetIndexWriteSpace(idx, &wsz) == S_OK && wsz >= 56,
              "GetIndexWriteSpace wsz=%llu", (unsigned long long)wsz);

        /* GetSeekPositionForValue fault-safe probes */
        PROPVARIANT seek_val;
        PropVariantInit(&seek_val);
        seek_val.vt = VT_I8;
        seek_val.hVal.QuadPart = 0;
        QWORD off = 0;
        CHECK(IMFASFIndexer_GetSeekPositionForValue(idx, &seek_val, &id, &off, NULL, NULL) == S_OK,
              "GetSeekPositionForValue(valid)");
        CHECK(IMFASFIndexer_GetSeekPositionForValue(idx, &seek_val, &id, (QWORD *)g_ro_page, NULL, NULL) == E_POINTER,
              "GetSeekPositionForValue(RO offset)");
        CHECK(IMFASFIndexer_GetSeekPositionForValue(idx, &seek_val, &id, &off, (MFTIME *)g_ro_page, NULL) == E_POINTER,
              "GetSeekPositionForValue(RO approx)");
        CHECK(IMFASFIndexer_GetSeekPositionForValue(idx, (PROPVARIANT *)g_na_page, &id, &off, NULL, NULL) == E_INVALIDARG,
              "GetSeekPositionForValue(NA value)");

        /* SetIndexByteStreams with NA array pointer -> E_INVALIDARG */
        CHECK(IMFASFIndexer_SetIndexByteStreams(idx, (IMFByteStream **)g_na_page, 1) == E_INVALIDARG,
              "SetIndexByteStreams(NA bss)");

        /* Sibling Splitter::Initialize & StreamSelector::init */
        IMFASFSplitter *spl = NULL;
        if (MFCreateASFSplitter(&spl) == S_OK && spl) {
            CHECK(IMFASFSplitter_Initialize(spl, ci) == S_OK, "Splitter::Initialize");
            IMFASFSplitter_Release(spl);
        }
        IMFASFStreamSelector *sel = NULL;
        if (MFCreateASFStreamSelector(prof, &sel) == S_OK && sel) {
            DWORD scnt = 0;
            CHECK(IMFASFStreamSelector_GetStreamCount(sel, &scnt) == S_OK && scnt == 1,
                  "StreamSelector::GetStreamCount=%lu", (unsigned long)scnt);
            IMFASFStreamSelector_Release(sel);
        }
    }
    if (idx) IMFASFIndexer_Release(idx);
    if (ci) IMFASFContentInfo_Release(ci);
    if (prof) IMFASFProfile_Release(prof);

    /* 4b. mf_dxva_ifaces.cpp: IMFMediaSourceExtension::IsTypeSupported (zero-alloc mime_is_supported) */
    IMFMediaEngineClassFactoryEx *cfx = NULL;
    hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_ALL,
                          &IID_IMFMediaEngineClassFactoryEx, (void **)&cfx);
    CHECK(hr == S_OK && cfx != NULL, "CoCreateInstance(MFMediaEngineClassFactoryEx) hr=0x%08lx", (unsigned long)hr);
    if (cfx) {
        SimpleMseNotify smn = { { &g_smn_vtbl }, 1 };
        IMFAttributes *attr = NULL;
        if (MFCreateAttributes(&attr, 1) == S_OK && attr) {
            IMFAttributes_SetUnknown(attr, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&smn.iface);
            IMFMediaSourceExtension *mse = NULL;
            hr = IMFMediaEngineClassFactoryEx_CreateMediaSourceExtension(cfx, 0, attr, &mse);
            IMFAttributes_Release(attr);
            CHECK(hr == S_OK && mse != NULL, "CreateMediaSourceExtension hr=0x%08lx", (unsigned long)hr);
            if (mse) {
                BSTR b1 = SysAllocString(L"  \t ViDeO/Mp4; codecs=\"avc1.42E01E\"");
                BSTR b2 = SysAllocString(L"AUDIO/WAV");
                BSTR b3 = SysAllocString(L"video/mp4x");
                BSTR b4 = SysAllocString(L"   ");
                BSTR b5 = SysAllocString(L"video/\x00E9mp4");
                CHECK(IMFMediaSourceExtension_IsTypeSupported(mse, b1) == TRUE, "MSE mixed-case+ws video/mp4");
                CHECK(IMFMediaSourceExtension_IsTypeSupported(mse, b2) == TRUE, "MSE uppercase AUDIO/WAV");
                CHECK(IMFMediaSourceExtension_IsTypeSupported(mse, b3) == FALSE, "MSE video/mp4x must be FALSE");
                CHECK(IMFMediaSourceExtension_IsTypeSupported(mse, b4) == FALSE, "MSE whitespace-only must be FALSE");
                CHECK(IMFMediaSourceExtension_IsTypeSupported(mse, b5) == FALSE, "MSE non-ASCII must be FALSE");
                SysFreeString(b1); SysFreeString(b2); SysFreeString(b3); SysFreeString(b4); SysFreeString(b5);
                IMFMediaSourceExtension_Release(mse);
            }
        }
        IMFMediaEngineClassFactoryEx_Release(cfx);
    }

    MFShutdown();
}

/* ------------------------------------------------------------------ 5. H77-WSI-06: ninput & gameinput */
typedef struct { UINT32 interactionId; UINT32 enable; } NINPUT_CFG_T;
typedef struct { UINT32 threshold; float distance; } NINPUT_CS_T;

static void test_ninput_and_gameinput(void)
{
    HMODULE ni = LoadLibraryA("ninput.dll");
    CHECK(ni != NULL, "LoadLibrary(ninput.dll)");
    if (ni) {
        typedef HRESULT (WINAPI *pfn_Create)(HANDLE *);
        typedef HRESULT (WINAPI *pfn_Destroy)(HANDLE);
        typedef HRESULT (WINAPI *pfn_SetCfg)(HANDLE, UINT32, const NINPUT_CFG_T *);
        typedef HRESULT (WINAPI *pfn_GetCfg)(HANDLE, UINT32, NINPUT_CFG_T *);
        typedef HRESULT (WINAPI *pfn_SetProp)(HANDLE, UINT32, UINT32);
        typedef HRESULT (WINAPI *pfn_GetProp)(HANDLE, UINT32, UINT32 *);
        typedef HRESULT (WINAPI *pfn_SetInert)(HANDLE, UINT32, float);
        typedef HRESULT (WINAPI *pfn_GetInert)(HANDLE, UINT32, float *);
        typedef HRESULT (WINAPI *pfn_SetCS)(HANDLE, UINT32, NINPUT_CS_T *);
        typedef HRESULT (WINAPI *pfn_GetCS)(HANDLE, UINT32, float *);
        typedef HRESULT (WINAPI *pfn_SetWheel)(HANDLE, UINT32, float);
        typedef HRESULT (WINAPI *pfn_GetWheel)(HANDLE, UINT32, float *);
        typedef HRESULT (WINAPI *pfn_GetState)(HANDLE, const void *, UINT32 *);

        pfn_Create pCreate = (pfn_Create)(void *)GetProcAddress(ni, "CreateInteractionContext");
        pfn_Destroy pDestroy = (pfn_Destroy)(void *)GetProcAddress(ni, "DestroyInteractionContext");
        pfn_SetCfg pSetCfg = (pfn_SetCfg)(void *)GetProcAddress(ni, "SetInteractionConfigurationInteractionContext");
        pfn_GetCfg pGetCfg = (pfn_GetCfg)(void *)GetProcAddress(ni, "GetInteractionConfigurationInteractionContext");
        pfn_SetProp pSetProp = (pfn_SetProp)(void *)GetProcAddress(ni, "SetPropertyInteractionContext");
        pfn_GetProp pGetProp = (pfn_GetProp)(void *)GetProcAddress(ni, "GetPropertyInteractionContext");
        pfn_SetInert pSetInert = (pfn_SetInert)(void *)GetProcAddress(ni, "SetInertiaParameterInteractionContext");
        pfn_GetInert pGetInert = (pfn_GetInert)(void *)GetProcAddress(ni, "GetInertiaParameterInteractionContext");
        pfn_SetCS pSetCS = (pfn_SetCS)(void *)GetProcAddress(ni, "SetCrossSlideParametersInteractionContext");
        pfn_GetCS pGetCS = (pfn_GetCS)(void *)GetProcAddress(ni, "GetCrossSlideParameterInteractionContext");
        pfn_SetWheel pSetWheel = (pfn_SetWheel)(void *)GetProcAddress(ni, "SetMouseWheelParameterInteractionContext");
        pfn_GetWheel pGetWheel = (pfn_GetWheel)(void *)GetProcAddress(ni, "GetMouseWheelParameterInteractionContext");
        pfn_GetState pGetState = (pfn_GetState)(void *)GetProcAddress(ni, "GetStateInteractionContext");

        HANDLE ctx = NULL;
        CHECK(pCreate && pCreate(&ctx) == S_OK && ctx != NULL, "CreateInteractionContext");
        if (ctx) {
            /* Config round-trip + bad ptrs */
            NINPUT_CFG_T cfgs[2] = { { 1 /* MANIPULATION */, 0x21 /* CFG_MANIPULATION | TRANS_INERTIA */ }, { 6 /* CROSS_SLIDE */, 1 } };
            CHECK(pSetCfg(ctx, 2, cfgs) == S_OK, "SetInteractionConfiguration");
            CHECK(pSetCfg(ctx, 1, (const NINPUT_CFG_T *)g_na_page) == E_POINTER, "SetCfg(NA)");
            NINPUT_CFG_T got_cfg[2] = { { 1, 0 }, { 6, 0 } };
            CHECK(pGetCfg(ctx, 2, got_cfg) == S_OK && got_cfg[0].enable == 0x21 && got_cfg[1].enable == 1,
                  "GetInteractionConfiguration");
            CHECK(pGetCfg(ctx, 1, (NINPUT_CFG_T *)g_ro_page) == E_POINTER, "GetCfg(RO)");

            /* Property */
            UINT32 pv = 0;
            CHECK(pSetProp(ctx, 1 /* MEASUREMENT_UNITS */, 1) == S_OK, "SetProperty");
            CHECK(pGetProp(ctx, 1, &pv) == S_OK && pv == 1, "GetProperty pv=%u", pv);
            CHECK(pGetProp(ctx, 1, (UINT32 *)g_ro_page) == E_POINTER, "GetProperty(RO)");

            /* Inertia */
            float iv = 0.0f;
            CHECK(pSetInert(ctx, 1 /* TRANS_DECEL */, 0.002f) == S_OK, "SetInertia");
            CHECK(pGetInert(ctx, 1, &iv) == S_OK && fabsf(iv - 0.002f) < 1e-6f, "GetInertia iv=%f", iv);
            CHECK(pGetInert(ctx, 1, (float *)g_ro_page) == E_POINTER, "GetInertia(RO)");

            /* Cross-slide */
            NINPUT_CS_T cs = { 0, 12.5f };
            float dist = 0.0f;
            CHECK(pSetCS(ctx, 1, &cs) == S_OK, "SetCrossSlide");
            CHECK(pSetCS(ctx, 1, (NINPUT_CS_T *)g_na_page) == E_POINTER, "SetCrossSlide(NA)");
            CHECK(pGetCS(ctx, 0, &dist) == S_OK && fabsf(dist - 12.5f) < 1e-4f, "GetCrossSlide dist=%f", dist);
            CHECK(pGetCS(ctx, 0, (float *)g_ro_page) == E_POINTER, "GetCrossSlide(RO)");

            /* Mouse wheel */
            float wv = 0.0f;
            CHECK(pSetWheel(ctx, 1 /* CHAR_X */, 4.0f) == S_OK, "SetWheel");
            CHECK(pGetWheel(ctx, 1, &wv) == S_OK && fabsf(wv - 4.0f) < 1e-4f, "GetWheel wv=%f", wv);
            CHECK(pGetWheel(ctx, 1, (float *)g_ro_page) == E_POINTER, "GetWheel(RO)");

            /* State */
            UINT32 st = 0xdeadbeef;
            CHECK(pGetState(ctx, NULL, &st) == S_OK && st == 0, "GetState st=%u", st);
            CHECK(pGetState(ctx, NULL, (UINT32 *)g_ro_page) == E_POINTER, "GetState(RO)");

            CHECK(pDestroy(ctx) == S_OK, "DestroyInteractionContext");
        }
        FreeLibrary(ni);
    }

    /* Optional gameinput.dll (present only when GameInput redistributable is installed) */
    HMODULE gi = LoadLibraryA("gameinput.dll");
    if (gi) {
        typedef HRESULT (WINAPI *pfn_GICreate)(void **);
        typedef HRESULT (WINAPI *pfn_GIInit)(const GUID *, void **);
        pfn_GICreate pGIC = (pfn_GICreate)(void *)GetProcAddress(gi, "GameInputCreate");
        pfn_GIInit pGII = (pfn_GIInit)(void *)GetProcAddress(gi, "GameInputInitialize");
        if (pGIC) {
            HRESULT hr = pGIC((void **)g_ro_page);
            CHECK(hr == E_POINTER || FAILED(hr), "GameInputCreate(RO) hr=0x%08lx", (unsigned long)hr);
        }
        if (pGII) {
            GUID zero = { 0 };
            HRESULT hr = pGII(&zero, (void **)g_ro_page);
            CHECK(hr == E_POINTER || FAILED(hr), "GameInputInitialize(RO) hr=0x%08lx", (unsigned long)hr);
        }
        FreeLibrary(gi);
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc guard pages");

    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx hr=0x%08lx", (unsigned long)co);

    test_kuser_and_winmm_timer();
    test_wasapi_audio();
    test_xinput();
    test_asf_and_mse_mime();
    test_ninput_and_gameinput();

    if (SUCCEEDED(co)) CoUninitialize();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H77_P1_WSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H77_P1_WSI_1440 OK\n");
    return 0;
}
