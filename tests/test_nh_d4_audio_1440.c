/*
 * Non-Graphical Handoffs Domain 4 + NH-52 (Push 188):
 *   Default mode (TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024):
 *     - NH-52: WOW64 registry redirection not re-applied on REG_OPTION_CREATE_LINK targets
 *     - NH-41: WASAPI IAudioSessionManager2::RegisterSessionNotification fires OnSessionCreated
 *     - NH-40: WinMM waveOut*Volume <-> mixer* <-> WASAPI ISimpleAudioVolume/IChannelAudioVolume + L/R balance
 *     - NH-37: ProcessLoopbackClient auto-adds AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
 *     - NH-36: MF Streaming Audio Renderer IMFSimpleAudioVolume & IMFAudioPolicy <-> WASAPI session (no double atten)
 *     - NH-42: MF_MT_AUDIO_CHANNEL_MASK preserved across MF <-> FFmpeg demux/decode/resample/encode/mux
 *     - NH-38: rebind_default_clients() migrates AudioClient::session_ on default device switch
 *     - NH-39 (DSGuid): MMDevice::Activate(IID_IBaseFilter) loads target DSGuid into IPersistPropertyBag
 *     - NH-43: MF AudioRenderer with L"" / DEVINTERFACE_AUDIO_RENDER follows default without MEAudioSessionDeviceRemoved
 *   Late mode ("late", TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024 TITANIA_TEST_AUDIO_MOCK_LATE=1):
 *     - NH-34 (P187-FOLLOWUP-MMDEV): mmdevices_open hotplug refresh, notify_start dirty flush, late-connect NOTPRESENT pruning
 *     - NH-39 (stand-in): MMDevice::Activate resolves means_default_locked() for non-IAudioClient interfaces
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <ocidl.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <functiondiscoverykeys_devpkey.h>
#include <mmsystem.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

static LONGLONG (WINAPI *g_hook)(int);

static const PROPERTYKEY PKEY_AudioEndpoint_GUID_ = {
    { 0x1da5d803, 0xd492, 0x4edd, { 0x8c, 0x23, 0xe0, 0xc0, 0xff, 0xee, 0x7f, 0x0e } }, 4
};
static const GUID T_MR_AUDIO_POLICY_SERVICE = {
    0x911fd737, 0x6775, 0x4ab0, { 0xa6, 0x14, 0x29, 0x78, 0x62, 0xfd, 0xac, 0x88 }
};
static const GUID T_MR_POLICY_VOLUME_SERVICE = {
    0x1abaa2ac, 0x9d3b, 0x47c6, { 0xab, 0x48, 0xc5, 0x95, 0x06, 0xde, 0x78, 0x4d }
};
static const GUID T_IID_IMFSimpleAudioVolume = {
    0x089edf13, 0xcf71, 0x4338, { 0x8d, 0x13, 0x9e, 0x56, 0x9d, 0xbd, 0xc3, 0x19 }
};
static const GUID T_IID_IMFAudioPolicy = {
    0xa0638c2b, 0x6465, 0x4395, { 0x9a, 0xe7, 0xa3, 0x21, 0xa9, 0xfd, 0x28, 0x56 }
};
static const GUID T_MF_AUDIO_RENDERER_ATTRIBUTE_SESSION_ID = {
    0xede4b5e3, 0xf805, 0x4d6c, { 0x99, 0xb3, 0xdb, 0x01, 0xbf, 0x95, 0xdf, 0xab }
};
static const GUID T_MF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ID = {
    0xb10aaec3, 0xef71, 0x4cc3, { 0xb8, 0x73, 0x05, 0xa9, 0xa0, 0x8b, 0x9f, 0x8e }
};
static const GUID T_IID_IBaseFilter = {
    0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 }
};
static const GUID T_IID_IAudioMeterInformation = {
    0xC02216F6, 0x8C67, 0x4B5B, { 0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64 }
};
typedef struct T_IAudioMeterInformation T_IAudioMeterInformation;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAudioMeterInformation *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IAudioMeterInformation *);
    ULONG (WINAPI *Release)(T_IAudioMeterInformation *);
    HRESULT (WINAPI *GetPeakValue)(T_IAudioMeterInformation *, float *);
    HRESULT (WINAPI *GetMeteringChannelCount)(T_IAudioMeterInformation *, UINT *);
    HRESULT (WINAPI *GetChannelsPeakValues)(T_IAudioMeterInformation *, UINT32, float *);
    HRESULT (WINAPI *QueryHardwareSupport)(T_IAudioMeterInformation *, DWORD *);
} T_IAudioMeterInformationVtbl;
struct T_IAudioMeterInformation { const T_IAudioMeterInformationVtbl *lpVtbl; };

typedef struct T_IMFSimpleAudioVolume T_IMFSimpleAudioVolume;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFSimpleAudioVolume *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFSimpleAudioVolume *);
    ULONG (WINAPI *Release)(T_IMFSimpleAudioVolume *);
    HRESULT (WINAPI *SetMasterVolume)(T_IMFSimpleAudioVolume *, float);
    HRESULT (WINAPI *GetMasterVolume)(T_IMFSimpleAudioVolume *, float *);
    HRESULT (WINAPI *SetMute)(T_IMFSimpleAudioVolume *, BOOL);
    HRESULT (WINAPI *GetMute)(T_IMFSimpleAudioVolume *, BOOL *);
} T_IMFSimpleAudioVolumeVtbl;
struct T_IMFSimpleAudioVolume { const T_IMFSimpleAudioVolumeVtbl *lpVtbl; };

typedef struct T_IMFAudioPolicy T_IMFAudioPolicy;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFAudioPolicy *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFAudioPolicy *);
    ULONG (WINAPI *Release)(T_IMFAudioPolicy *);
    HRESULT (WINAPI *SetGroupingParam)(T_IMFAudioPolicy *, REFGUID);
    HRESULT (WINAPI *GetGroupingParam)(T_IMFAudioPolicy *, GUID *);
    HRESULT (WINAPI *SetDisplayName)(T_IMFAudioPolicy *, LPCWSTR);
    HRESULT (WINAPI *GetDisplayName)(T_IMFAudioPolicy *, LPWSTR *);
    HRESULT (WINAPI *SetIconPath)(T_IMFAudioPolicy *, LPCWSTR);
    HRESULT (WINAPI *GetIconPath)(T_IMFAudioPolicy *, LPWSTR *);
} T_IMFAudioPolicyVtbl;
struct T_IMFAudioPolicy { const T_IMFAudioPolicyVtbl *lpVtbl; };

/* ================================================================ 1. NH-52: Registry WOW64 Link */

static void make_reg_link(HKEY root, const WCHAR *sub, REGSAM sam, const WCHAR *target)
{
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(root, sub, 0, NULL, REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE,
                             KEY_ALL_ACCESS | sam, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk, "create link %ls: %ld", sub, r);
    if (hk) {
        r = RegSetValueExW(hk, L"SymbolicLinkValue", 0, REG_LINK,
                           (const BYTE *)target, (DWORD)(wcslen(target) * sizeof(WCHAR)));
        CHECK(r == ERROR_SUCCESS, "set SymbolicLinkValue %ls: %ld", sub, r);
        RegCloseKey(hk);
    }
}

static void delete_reg_link(HKEY root, const WCHAR *sub, REGSAM sam)
{
    typedef LONG (WINAPI *NtDeleteKey_t)(HANDLE);
    NtDeleteKey_t pNtDeleteKey = (NtDeleteKey_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeleteKey");
    HKEY hk = NULL;
    if (RegOpenKeyExW(root, sub, REG_OPTION_OPEN_LINK, DELETE | sam, &hk) == ERROR_SUCCESS) {
        if (pNtDeleteKey) pNtDeleteKey(hk);
        RegCloseKey(hk);
    }
}

static void test_nh52_wow64_reg_link(void)
{
    HKEY k1 = NULL, k2 = NULL;
    DWORD v1 = 0x11223344u, v2 = 0x55667788u, got = 0, cb = sizeof(got), type = 0;

    /* Create 64-bit targets */
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\NH52Shared", 0, NULL, REG_OPTION_VOLATILE,
                          KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k1, NULL) == ERROR_SUCCESS, "create NH52Shared");
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\NH52Target64", 0, NULL, REG_OPTION_VOLATILE,
                          KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k2, NULL) == ERROR_SUCCESS, "create NH52Target64");
    if (k1) { RegSetValueExW(k1, L"Tag", 0, REG_DWORD, (const BYTE *)&v1, sizeof(v1)); RegCloseKey(k1); }
    if (k2) { RegSetValueExW(k2, L"Tag", 0, REG_DWORD, (const BYTE *)&v2, sizeof(v2)); RegCloseKey(k2); }

    /* Create 32-bit view links pointing at 64-bit view targets (same-name & cross-name) */
    make_reg_link(HKEY_LOCAL_MACHINE, L"Software\\NH52Shared", KEY_WOW64_32KEY,
                  L"\\Registry\\Machine\\Software\\NH52Shared");
    make_reg_link(HKEY_LOCAL_MACHINE, L"Software\\NH52Alias", KEY_WOW64_32KEY,
                  L"\\Registry\\Machine\\Software\\NH52Target64");

    /* Opening via KEY_WOW64_32KEY must traverse to 64-bit targets without re-applying WOW64 redirection */
    HKEY r1 = NULL, r2 = NULL;
    LONG rc1 = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\NH52Shared", 0, KEY_READ | KEY_WRITE | KEY_WOW64_32KEY, &r1);
    CHECK(rc1 == ERROR_SUCCESS && r1, "NH-52 same-name 32->64 link open rc=%ld", rc1);
    if (r1) {
        cb = sizeof(got);
        CHECK(RegQueryValueExW(r1, L"Tag", NULL, &type, (BYTE *)&got, &cb) == ERROR_SUCCESS && got == 0x11223344u,
              "NH-52 same-name link value 0x%lx", (unsigned long)got);
        DWORD wr = 0xAABBCCDDu;
        CHECK(RegSetValueExW(r1, L"From32", 0, REG_DWORD, (const BYTE *)&wr, sizeof(wr)) == ERROR_SUCCESS,
              "NH-52 write through link");
        RegCloseKey(r1);
    }
    /* Verify write landed in 64-bit key */
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\NH52Shared", 0, KEY_READ | KEY_WOW64_64KEY, &k1) == ERROR_SUCCESS) {
        cb = sizeof(got); got = 0;
        CHECK(RegQueryValueExW(k1, L"From32", NULL, &type, (BYTE *)&got, &cb) == ERROR_SUCCESS && got == 0xAABBCCDDu,
              "NH-52 64-bit target received write 0x%lx", (unsigned long)got);
        RegCloseKey(k1);
    }

    LONG rc2 = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\NH52Alias", 0, KEY_READ | KEY_WOW64_32KEY, &r2);
    CHECK(rc2 == ERROR_SUCCESS && r2, "NH-52 cross-name 32->64 link open rc=%ld", rc2);
    if (r2) {
        cb = sizeof(got); got = 0;
        CHECK(RegQueryValueExW(r2, L"Tag", NULL, &type, (BYTE *)&got, &cb) == ERROR_SUCCESS && got == 0x55667788u,
              "NH-52 cross-name link value 0x%lx", (unsigned long)got);
        RegCloseKey(r2);
    }

    /* REG_OPTION_OPEN_LINK must still open the link itself in 32-bit view */
    HKEY rlink = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\NH52Shared", REG_OPTION_OPEN_LINK,
                        KEY_READ | KEY_WOW64_32KEY, &rlink) == ERROR_SUCCESS && rlink, "NH-52 OPEN_LINK");
    if (rlink) {
        WCHAR tbuf[128] = {0};
        cb = sizeof(tbuf);
        CHECK(RegQueryValueExW(rlink, L"SymbolicLinkValue", NULL, &type, (BYTE *)tbuf, &cb) == ERROR_SUCCESS &&
              type == REG_LINK, "NH-52 OPEN_LINK reads SymbolicLinkValue");
        RegCloseKey(rlink);
    }

    /* True circular links must still fail ERROR_INVALID_PARAMETER */
    make_reg_link(HKEY_LOCAL_MACHINE, L"Software\\NH52LoopA", KEY_WOW64_32KEY,
                  L"\\Registry\\Machine\\Software\\Wow6432Node\\NH52LoopB");
    make_reg_link(HKEY_LOCAL_MACHINE, L"Software\\NH52LoopB", KEY_WOW64_32KEY,
                  L"\\Registry\\Machine\\Software\\Wow6432Node\\NH52LoopA");
    HKEY rloop = NULL;
    LONG rcl = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\NH52LoopA", 0, KEY_READ | KEY_WOW64_32KEY, &rloop);
    CHECK(rcl == ERROR_INVALID_PARAMETER && !rloop, "NH-52 circular link rc=%ld", rcl);
    if (rloop) RegCloseKey(rloop);

    /* Cleanup */
    delete_reg_link(HKEY_LOCAL_MACHINE, L"Software\\NH52Shared", KEY_WOW64_32KEY);
    delete_reg_link(HKEY_LOCAL_MACHINE, L"Software\\NH52Alias", KEY_WOW64_32KEY);
    delete_reg_link(HKEY_LOCAL_MACHINE, L"Software\\NH52LoopA", KEY_WOW64_32KEY);
    delete_reg_link(HKEY_LOCAL_MACHINE, L"Software\\NH52LoopB", KEY_WOW64_32KEY);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"Software\\NH52Shared", KEY_WOW64_64KEY, 0);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"Software\\NH52Target64", KEY_WOW64_64KEY, 0);
}

/* ================================================================ 2. NH-41: RegisterSessionNotification */

typedef struct {
    IAudioSessionNotification iface;
    volatile LONG count;
    HANDLE ev;
    WCHAR last_id[512];
} SessNotif;

static HRESULT WINAPI sn_qi(IAudioSessionNotification *self, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAudioSessionNotification)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sn_addref(IAudioSessionNotification *self) { (void)self; return 2; }
static ULONG WINAPI sn_release(IAudioSessionNotification *self) { (void)self; return 1; }
static HRESULT WINAPI sn_created(IAudioSessionNotification *self, IAudioSessionControl *ctl)
{
    SessNotif *s = (SessNotif *)self;
    if (ctl) {
        IAudioSessionControl2 *c2 = NULL;
        if (IAudioSessionControl_QueryInterface(ctl, &IID_IAudioSessionControl2, (void **)&c2) == S_OK && c2) {
            LPWSTR id = NULL;
            if (IAudioSessionControl2_GetSessionIdentifier(c2, &id) == S_OK && id) {
                lstrcpynW(s->last_id, id, 512);
                CoTaskMemFree(id);
            }
            IAudioSessionControl2_Release(c2);
        }
    }
    InterlockedIncrement(&s->count);
    SetEvent(s->ev);
    return S_OK;
}
static IAudioSessionNotificationVtbl sn_vtbl = { sn_qi, sn_addref, sn_release, sn_created };

static void test_nh41_session_notification(IMMDeviceEnumerator *en)
{
    IMMDevice *dev = NULL;
    IAudioSessionManager2 *sm2 = NULL;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev, "NH-41 get default");
    if (!dev) return;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm2) == S_OK && sm2, "NH-41 activate sm2");
    if (!sm2) { IMMDevice_Release(dev); return; }

    SessNotif cb = { { &sn_vtbl }, 0, CreateEventW(NULL, FALSE, FALSE, NULL), {0} };
    CHECK(IAudioSessionManager2_RegisterSessionNotification(sm2, &cb.iface) == S_OK, "NH-41 RegisterSessionNotification");

    GUID g1 = { 0x41414141, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };
    IAudioClient *ac = NULL;
    WAVEFORMATEX *mix = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac, "NH-41 activate client");
    if (ac) {
        IAudioClient_GetMixFormat(ac, &mix);
        CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, mix, &g1) == S_OK, "NH-41 init g1");
        CoTaskMemFree(mix);
        CHECK(WaitForSingleObject(cb.ev, 2000) == WAIT_OBJECT_0, "NH-41 OnSessionCreated did not fire");
        CHECK(cb.count == 1, "NH-41 count=%ld", (long)cb.count);
        CHECK(wcsstr(cb.last_id, L"41414141-1234-4567-89AB-CDEF01234567") != NULL ||
              wcsstr(cb.last_id, L"41414141-1234-4567-89ab-cdef01234567") != NULL,
              "NH-41 session id missing guid: %ls", cb.last_id);

        /* Reusing the existing session GUID must NOT fire OnSessionCreated again */
        ISimpleAudioVolume *sv = NULL;
        CHECK(IAudioSessionManager2_GetSimpleAudioVolume(sm2, &g1, 0, &sv) == S_OK && sv, "NH-41 reuse g1");
        if (sv) ISimpleAudioVolume_Release(sv);
        Sleep(50);
        CHECK(cb.count == 1, "NH-41 spurious callback on existing session: %ld", (long)cb.count);
        IAudioClient_Release(ac);
    }

    /* Unregister and verify no further notifications */
    CHECK(IAudioSessionManager2_UnregisterSessionNotification(sm2, &cb.iface) == S_OK, "NH-41 Unregister");
    GUID g2 = { 0x42424242, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };
    ISimpleAudioVolume *sv2 = NULL;
    CHECK(IAudioSessionManager2_GetSimpleAudioVolume(sm2, &g2, 0, &sv2) == S_OK && sv2, "NH-41 create g2");
    if (sv2) ISimpleAudioVolume_Release(sv2);
    Sleep(50);
    CHECK(cb.count == 1, "NH-41 callback fired after unregister: %ld", (long)cb.count);

    CloseHandle(cb.ev);
    IAudioSessionManager2_Release(sm2);
    IMMDevice_Release(dev);
}

/* ================================================================ 3. NH-40: WinMM waveOut*Volume <-> mixer <-> WASAPI */

static DWORD mixer_get_vol(void)
{
    DWORD v = 0xFFFFFFFFu;
    MIXERCONTROLDETAILS d = { sizeof(d), 0, 1, { 0 }, sizeof(v), &v };
    CHECK(mixerGetControlDetailsA((HMIXEROBJ)0, &d, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE) == MMSYSERR_NOERROR,
          "NH-40 mixerGetControlDetails");
    return v;
}
static void mixer_set_vol(DWORD v)
{
    MIXERCONTROLDETAILS d = { sizeof(d), 0, 1, { 0 }, sizeof(v), &v };
    CHECK(mixerSetControlDetails((HMIXEROBJ)0, &d, MIXER_OBJECTF_MIXER | MIXER_SETCONTROLDETAILSF_VALUE) == MMSYSERR_NOERROR,
          "NH-40 mixerSetControlDetails");
}

static void test_nh40_winmm_volume(IMMDeviceEnumerator *en)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    HWAVEOUT h = NULL;
    CHECK(waveOutOpen(&h, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && h, "NH-40 waveOutOpen");
    if (!h) return;

    IMMDevice *dev = NULL;
    IAudioSessionManager *sm = NULL;
    ISimpleAudioVolume *sv = NULL;
    IAudioSessionControl *sc = NULL;
    IChannelAudioVolume *cv = NULL;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev, "NH-40 get default");
    if (dev) {
        CHECK(IMMDevice_Activate(dev, &IID_IAudioSessionManager, CLSCTX_ALL, NULL, (void **)&sm) == S_OK && sm, "NH-40 sm");
        if (sm) {
            IAudioSessionManager_GetSimpleAudioVolume(sm, NULL, FALSE, &sv);
            IAudioSessionManager_GetAudioSessionControl(sm, NULL, FALSE, &sc);
            if (sc) IAudioSessionControl_QueryInterface(sc, &IID_IChannelAudioVolume, (void **)&cv);
        }
    }
    CHECK(sv && cv, "NH-40 WASAPI volume interfaces");

    /* Asymmetric L/R balance via waveOutSetVolume(h): L=0x8000, R=0x2000 */
    DWORD v_h = 0, v_d = 0;
    CHECK(waveOutSetVolume(h, 0x20008000u) == MMSYSERR_NOERROR, "NH-40 set asymmetric");
    CHECK(waveOutGetVolume(h, &v_h) == MMSYSERR_NOERROR && v_h == 0x20008000u, "NH-40 get(h)=0x%08lx", (unsigned long)v_h);
    CHECK(waveOutGetVolume((HWAVEOUT)0, &v_d) == MMSYSERR_NOERROR && v_d == 0x20008000u, "NH-40 get(dev)=0x%08lx", (unsigned long)v_d);
    CHECK(mixer_get_vol() == 0x8000u, "NH-40 mixer=0x%lx", (unsigned long)mixer_get_vol());
    if (sv && cv) {
        float m = 0, c0 = 0, c1 = 0;
        ISimpleAudioVolume_GetMasterVolume(sv, &m);
        IChannelAudioVolume_GetChannelVolume(cv, 0, &c0);
        IChannelAudioVolume_GetChannelVolume(cv, 1, &c1);
        CHECK(fabsf(m - (32768.0f / 65535.0f)) < 0.002f, "NH-40 WASAPI master=%f", m);
        CHECK(fabsf(c0 - 1.0f) < 0.002f && fabsf(c1 - 0.25f) < 0.002f, "NH-40 WASAPI balance c0=%f c1=%f", c0, c1);
    }

    /* Mutate via mixerSetControlDetails -> waveOutGetVolume(h) and (dev) must update immediately (preserving balance) */
    mixer_set_vol(0x4000u);
    CHECK(waveOutGetVolume(h, &v_h) == MMSYSERR_NOERROR && v_h == 0x10004000u, "NH-40 after mixer get(h)=0x%08lx", (unsigned long)v_h);
    CHECK(waveOutGetVolume((HWAVEOUT)0, &v_d) == MMSYSERR_NOERROR && v_d == 0x10004000u, "NH-40 after mixer get(dev)=0x%08lx", (unsigned long)v_d);

    /* Mutate via WASAPI ISimpleAudioVolume + IChannelAudioVolume -> waveOutGetVolume reflects immediately */
    if (sv && cv) {
        float uni[2] = { 1.0f, 1.0f };
        ISimpleAudioVolume_SetMasterVolume(sv, 0.5f, NULL);
        IChannelAudioVolume_SetAllVolumes(cv, 2, uni, NULL);
        CHECK(waveOutGetVolume(h, &v_h) == MMSYSERR_NOERROR, "NH-40 after WASAPI get(h)");
        WORD l = LOWORD(v_h), r = HIWORD(v_h);
        CHECK(abs((int)l - 0x8000) <= 1 && abs((int)r - 0x8000) <= 1, "NH-40 after WASAPI L=%u R=%u", l, r);
    }

    /* Restore unity volume */
    CHECK(waveOutSetVolume((HWAVEOUT)0, 0xFFFFFFFFu) == MMSYSERR_NOERROR, "NH-40 restore");
    CHECK(waveOutGetVolume(h, &v_h) == MMSYSERR_NOERROR && v_h == 0xFFFFFFFFu, "NH-40 restored=0x%08lx", (unsigned long)v_h);

    if (cv) IChannelAudioVolume_Release(cv);
    if (sc) IAudioSessionControl_Release(sc);
    if (sv) ISimpleAudioVolume_Release(sv);
    if (sm) IAudioSessionManager_Release(sm);
    if (dev) IMMDevice_Release(dev);
    waveOutClose(h);
}

/* ================================================================ 4. NH-37: ProcessLoopbackClient AUTOCONVERTPCM */

typedef struct { DWORD TargetProcessId; DWORD ProcessLoopbackMode; } T_PLP;
typedef struct { DWORD ActivationType; T_PLP ProcessLoopbackParams; } T_AAP;
typedef struct T_ActOp T_ActOp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ActOp *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_ActOp *);
    ULONG (WINAPI *Release)(T_ActOp *);
    HRESULT (WINAPI *GetActivateResult)(T_ActOp *, HRESULT *, IUnknown **);
} T_ActOpVtbl;
struct T_ActOp { const T_ActOpVtbl *lpVtbl; };

typedef struct T_ActHandler T_ActHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ActHandler *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_ActHandler *);
    ULONG (WINAPI *Release)(T_ActHandler *);
    HRESULT (WINAPI *ActivateCompleted)(T_ActHandler *, T_ActOp *);
} T_ActHandlerVtbl;
struct T_ActHandler {
    const T_ActHandlerVtbl *lpVtbl;
    HANDLE ev;
    HRESULT hr;
    IUnknown *unk;
};
static HRESULT WINAPI ah_qi(T_ActHandler *s, REFIID iid, void **out)
{
    static const GUID IID_CH = { 0x41d949ab, 0x9862, 0x444a, { 0x80, 0xf6, 0xc2, 0x61, 0x33, 0x4d, 0xa5, 0xeb } };
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_CH)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ah_ref(T_ActHandler *s) { (void)s; return 2; }
static HRESULT WINAPI ah_done(T_ActHandler *s, T_ActOp *op)
{
    op->lpVtbl->GetActivateResult(op, &s->hr, &s->unk);
    SetEvent(s->ev);
    return S_OK;
}
static const T_ActHandlerVtbl ah_vtbl = { ah_qi, ah_ref, ah_ref, ah_done };

static HRESULT activate_process_loopback(IAudioClient **out)
{
    typedef HRESULT (WINAPI *ActivateAsync_t)(LPCWSTR, REFIID, PROPVARIANT *, T_ActHandler *, T_ActOp **);
    ActivateAsync_t fn = (ActivateAsync_t)(void *)GetProcAddress(LoadLibraryA("mmdevapi.dll"), "ActivateAudioInterfaceAsync");
    if (!fn) return E_FAIL;
    T_AAP ap = { 1 /* PROCESS_LOOPBACK */, { GetCurrentProcessId(), 0 /* INCLUDE */ } };
    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_BLOB;
    pv.blob.cbSize = sizeof(ap);
    pv.blob.pBlobData = (BYTE *)&ap;
    T_ActHandler h = { &ah_vtbl, CreateEventW(NULL, FALSE, FALSE, NULL), E_FAIL, NULL };
    T_ActOp *op = NULL;
    HRESULT hr = fn(L"VAD\\Process_Loopback", &IID_IAudioClient, &pv, &h, &op);
    if (SUCCEEDED(hr)) {
        WaitForSingleObject(h.ev, 3000);
        hr = h.hr;
        if (SUCCEEDED(hr) && h.unk) {
            hr = IUnknown_QueryInterface(h.unk, &IID_IAudioClient, (void **)out);
            IUnknown_Release(h.unk);
        }
        if (op) op->lpVtbl->Release(op);
    }
    CloseHandle(h.ev);
    return hr;
}

static void test_nh37_process_loopback(IMMDeviceEnumerator *en)
{
    IAudioClient *lb = NULL;
    CHECK(activate_process_loopback(&lb) == S_OK && lb, "NH-37 activate process loopback");
    if (!lb) return;

    /* Format intentionally differs in rate (44100 vs 48000), channels (1 vs 2), and bits (16 PCM vs 32 float),
     * WITHOUT passing AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM. */
    WAVEFORMATEX req = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HRESULT hr = IAudioClient_Initialize(lb, AUDCLNT_SHAREMODE_SHARED,
                                         AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                                         200000, 0, &req, NULL);
    CHECK(hr == S_OK, "NH-37 Initialize non-mix format without AUTOCONVERTPCM hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        IAudioCaptureClient *cc = NULL;
        CHECK(IAudioClient_SetEventHandle(lb, ev) == S_OK, "NH-37 SetEventHandle");
        CHECK(IAudioClient_GetService(lb, &IID_IAudioCaptureClient, (void **)&cc) == S_OK && cc, "NH-37 GetService capture");
        CHECK(IAudioClient_Start(lb) == S_OK, "NH-37 loopback Start");

        /* Render audio on default render endpoint so loopback captures packets */
        IMMDevice *dev = NULL;
        IAudioClient *ren = NULL;
        IAudioRenderClient *rc = NULL;
        WAVEFORMATEX *mix = NULL;
        if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev) {
            if (IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ren) == S_OK && ren) {
                IAudioClient_GetMixFormat(ren, &mix);
                if (mix && IAudioClient_Initialize(ren, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, mix, NULL) == S_OK) {
                    UINT32 bsz = 0;
                    BYTE *buf = NULL;
                    IAudioClient_GetBufferSize(ren, &bsz);
                    if (IAudioClient_GetService(ren, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc) {
                        UINT32 n = bsz > 2400 ? 2400 : bsz;
                        if (IAudioRenderClient_GetBuffer(rc, n, &buf) == S_OK) {
                            float *f = (float *)buf;
                            for (UINT32 i = 0; i < n * mix->nChannels; i++) f[i] = 0.5f;
                            IAudioRenderClient_ReleaseBuffer(rc, n, 0);
                        }
                        IAudioClient_Start(ren);
                    }
                }
                CoTaskMemFree(mix);
            }
        }
        UINT32 total_frames = 0;
        for (int tries = 0; tries < 25 && total_frames == 0; tries++) {
            WaitForSingleObject(ev, 40);
            UINT32 pkt = 0;
            while (cc && IAudioCaptureClient_GetNextPacketSize(cc, &pkt) == S_OK && pkt > 0) {
                BYTE *data = NULL; UINT32 fr = 0; DWORD fl = 0;
                if (IAudioCaptureClient_GetBuffer(cc, &data, &fr, &fl, NULL, NULL) == S_OK) {
                    total_frames += fr;
                    IAudioCaptureClient_ReleaseBuffer(cc, fr);
                } else break;
            }
        }
        CHECK(total_frames > 0, "NH-37 loopback captured %u frames", total_frames);
        if (ren) { IAudioClient_Stop(ren); IAudioClient_Release(ren); }
        if (rc) IAudioRenderClient_Release(rc);
        if (dev) IMMDevice_Release(dev);
        IAudioClient_Stop(lb);
        if (cc) IAudioCaptureClient_Release(cc);
    }
    CloseHandle(ev);
    IAudioClient_Release(lb);

    /* Exclusive mode must still fail cleanly */
    IAudioClient *lb2 = NULL;
    if (activate_process_loopback(&lb2) == S_OK && lb2) {
        HRESULT ehr = IAudioClient_Initialize(lb2, AUDCLNT_SHAREMODE_EXCLUSIVE, AUDCLNT_STREAMFLAGS_LOOPBACK, 200000, 0, &req, NULL);
        CHECK(ehr == AUDCLNT_E_WRONG_ENDPOINT_TYPE, "NH-37 exclusive loopback hr=0x%08lx", (unsigned long)ehr);
        IAudioClient_Release(lb2);
    }
}

/* ================================================================ 5. NH-36: MF SAR Volume & Policy <-> WASAPI */

typedef struct {
    IAudioSessionEvents iface;
    volatile LONG vol_n, disp_n, icon_n, grp_n;
    float last_vol;
    BOOL last_mute;
    WCHAR last_disp[128];
    WCHAR last_icon[128];
    GUID last_grp;
} SarEvObs;

static HRESULT WINAPI seo_qi(IAudioSessionEvents *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAudioSessionEvents)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI seo_ref(IAudioSessionEvents *s) { (void)s; return 2; }
static HRESULT WINAPI seo_disp(IAudioSessionEvents *s, LPCWSTR n, LPCGUID ctx)
{
    (void)ctx; SarEvObs *o = (SarEvObs *)s;
    lstrcpynW(o->last_disp, n ? n : L"", 128);
    InterlockedIncrement(&o->disp_n);
    return S_OK;
}
static HRESULT WINAPI seo_icon(IAudioSessionEvents *s, LPCWSTR p, LPCGUID ctx)
{
    (void)ctx; SarEvObs *o = (SarEvObs *)s;
    lstrcpynW(o->last_icon, p ? p : L"", 128);
    InterlockedIncrement(&o->icon_n);
    return S_OK;
}
static HRESULT WINAPI seo_vol(IAudioSessionEvents *s, float v, BOOL m, LPCGUID ctx)
{
    (void)ctx; SarEvObs *o = (SarEvObs *)s;
    o->last_vol = v; o->last_mute = m;
    InterlockedIncrement(&o->vol_n);
    return S_OK;
}
static HRESULT WINAPI seo_ch(IAudioSessionEvents *s, DWORD n, float *v, DWORD c, LPCGUID ctx)
{ (void)s; (void)n; (void)v; (void)c; (void)ctx; return S_OK; }
static HRESULT WINAPI seo_grp(IAudioSessionEvents *s, LPCGUID g, LPCGUID ctx)
{
    (void)ctx; SarEvObs *o = (SarEvObs *)s;
    if (g) o->last_grp = *g;
    InterlockedIncrement(&o->grp_n);
    return S_OK;
}
static HRESULT WINAPI seo_st(IAudioSessionEvents *s, AudioSessionState st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI seo_disc(IAudioSessionEvents *s, AudioSessionDisconnectReason r) { (void)s; (void)r; return S_OK; }
static IAudioSessionEventsVtbl seo_vtbl = { seo_qi, seo_ref, seo_ref, seo_disp, seo_icon, seo_vol, seo_ch, seo_grp, seo_st, seo_disc };

static BOOL wait_long_ge(volatile LONG *v, LONG want, DWORD ms)
{
    for (DWORD t0 = GetTickCount(); *v < want; Sleep(5))
        if (GetTickCount() - t0 > ms) return FALSE;
    return TRUE;
}

static void test_nh36_sar_wasapi_session(IMMDeviceEnumerator *en)
{
    GUID sess_id = { 0x36363636, 0xaaaa, 0x4bbb, { 0x8c, 0xcd, 0xde, 0xef, 0x10, 0x20, 0x30, 0x40 } };
    IMFAttributes *a = NULL;
    IMFMediaSink *sar1 = NULL, *sar2 = NULL;
    MFCreateAttributes(&a, 1);
    IMFAttributes_SetGUID(a, &T_MF_AUDIO_RENDERER_ATTRIBUTE_SESSION_ID, &sess_id);
    CHECK(MFCreateAudioRenderer(a, &sar1) == S_OK && sar1, "NH-36 sar1");
    CHECK(MFCreateAudioRenderer(a, &sar2) == S_OK && sar2, "NH-36 sar2");
    IMFAttributes_Release(a);
    if (!sar1 || !sar2) { if (sar1) IMFMediaSink_Release(sar1); if (sar2) IMFMediaSink_Release(sar2); return; }

    T_IMFSimpleAudioVolume *v1 = NULL, *v2 = NULL;
    T_IMFAudioPolicy *p1 = NULL, *p2 = NULL;
    CHECK(MFGetService((IUnknown *)sar1, &T_MR_POLICY_VOLUME_SERVICE, &T_IID_IMFSimpleAudioVolume, (void **)&v1) == S_OK && v1, "NH-36 v1");
    CHECK(MFGetService((IUnknown *)sar2, &T_MR_POLICY_VOLUME_SERVICE, &T_IID_IMFSimpleAudioVolume, (void **)&v2) == S_OK && v2, "NH-36 v2");
    CHECK(MFGetService((IUnknown *)sar1, &T_MR_AUDIO_POLICY_SERVICE, &T_IID_IMFAudioPolicy, (void **)&p1) == S_OK && p1, "NH-36 p1");
    CHECK(IMFMediaSink_QueryInterface(sar2, &T_IID_IMFAudioPolicy, (void **)&p2) == S_OK && p2, "NH-36 p2 QI");

    IMMDevice *dev = NULL;
    IAudioSessionManager *sm = NULL;
    ISimpleAudioVolume *wsv = NULL;
    IAudioSessionControl *wsc = NULL;
    T_IAudioMeterInformation *meter = NULL;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev, "NH-36 def dev");
    if (dev) {
        IMMDevice_Activate(dev, &IID_IAudioSessionManager, CLSCTX_ALL, NULL, (void **)&sm);
        if (sm) {
            IAudioSessionManager_GetSimpleAudioVolume(sm, &sess_id, FALSE, &wsv);
            IAudioSessionManager_GetAudioSessionControl(sm, &sess_id, FALSE, &wsc);
            if (wsc) IAudioSessionControl_QueryInterface(wsc, &T_IID_IAudioMeterInformation, (void **)&meter);
        }
    }
    CHECK(wsv && wsc && meter, "NH-36 WASAPI session controls");

    SarEvObs obs;
    memset(&obs, 0, sizeof(obs));
    obs.iface.lpVtbl = &seo_vtbl;
    if (wsc) CHECK(IAudioSessionControl_RegisterAudioSessionNotification(wsc, &obs.iface) == S_OK, "NH-36 RegisterEvents");

    /* Initial grouping GUID must be non-null and equal WASAPI's */
    if (p1 && wsc) {
        GUID g_sar = {0}, g_was = {0}, zero = {0};
        CHECK(p1->lpVtbl->GetGroupingParam(p1, &g_sar) == S_OK, "NH-36 p1 GetGroupingParam");
        CHECK(IAudioSessionControl_GetGroupingParam(wsc, &g_was) == S_OK, "NH-36 wsc GetGroupingParam");
        CHECK(!IsEqualGUID(&g_sar, &zero) && IsEqualGUID(&g_sar, &g_was), "NH-36 initial grouping GUID matches WASAPI");
    }

    /* Mutate via SAR1 -> SAR2 + WASAPI + events all see it */
    if (v1 && v2 && wsv) {
        float f2 = 0, fw = 0; BOOL m2 = FALSE, mw = FALSE;
        CHECK(v1->lpVtbl->SetMasterVolume(v1, 0.5f) == S_OK, "NH-36 v1 SetMasterVolume");
        CHECK(v1->lpVtbl->SetMute(v1, TRUE) == S_OK, "NH-36 v1 SetMute");
        CHECK(v2->lpVtbl->GetMasterVolume(v2, &f2) == S_OK && fabsf(f2 - 0.5f) < 0.001f, "NH-36 v2 vol=%f", f2);
        CHECK(v2->lpVtbl->GetMute(v2, &m2) == S_OK && m2 == TRUE, "NH-36 v2 mute=%d", m2);
        CHECK(ISimpleAudioVolume_GetMasterVolume(wsv, &fw) == S_OK && fabsf(fw - 0.5f) < 0.001f, "NH-36 wasapi vol=%f", fw);
        CHECK(ISimpleAudioVolume_GetMute(wsv, &mw) == S_OK && mw == TRUE, "NH-36 wasapi mute=%d", mw);
        CHECK(wait_long_ge(&obs.vol_n, 2, 1500) && fabsf(obs.last_vol - 0.5f) < 0.001f && obs.last_mute == TRUE,
              "NH-36 vol event n=%ld v=%f m=%d", (long)obs.vol_n, obs.last_vol, obs.last_mute);

        /* Reverse direction: WASAPI -> SAR1 */
        ISimpleAudioVolume_SetMute(wsv, FALSE, NULL);
        BOOL m1 = TRUE;
        CHECK(v1->lpVtbl->GetMute(v1, &m1) == S_OK && m1 == FALSE, "NH-36 reverse mute=%d", m1);
    }

    if (p1 && p2 && wsc) {
        GUID new_g = { 0x77777777, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66 } };
        CHECK(p1->lpVtbl->SetDisplayName(p1, L"TitaniaSAR") == S_OK, "NH-36 SetDisplayName");
        CHECK(p1->lpVtbl->SetIconPath(p1, L"@shell32.dll,-1") == S_OK, "NH-36 SetIconPath");
        CHECK(p1->lpVtbl->SetGroupingParam(p1, &new_g) == S_OK, "NH-36 SetGroupingParam");
        LPWSTR dn2 = NULL, dnw = NULL, ic2 = NULL, icw = NULL;
        GUID g2 = {0}, gw = {0};
        p2->lpVtbl->GetDisplayName(p2, &dn2);
        IAudioSessionControl_GetDisplayName(wsc, &dnw);
        p2->lpVtbl->GetIconPath(p2, &ic2);
        IAudioSessionControl_GetIconPath(wsc, &icw);
        p2->lpVtbl->GetGroupingParam(p2, &g2);
        IAudioSessionControl_GetGroupingParam(wsc, &gw);
        CHECK(dn2 && dnw && !wcscmp(dn2, L"TitaniaSAR") && !wcscmp(dnw, L"TitaniaSAR"), "NH-36 disp=%ls / %ls", dn2, dnw);
        CHECK(ic2 && icw && !wcscmp(ic2, L"@shell32.dll,-1") && !wcscmp(icw, L"@shell32.dll,-1"), "NH-36 icon=%ls / %ls", ic2, icw);
        CHECK(IsEqualGUID(&g2, &new_g) && IsEqualGUID(&gw, &new_g), "NH-36 grouping sync");
        CHECK(wait_long_ge(&obs.disp_n, 1, 1500) && !wcscmp(obs.last_disp, L"TitaniaSAR"), "NH-36 disp event");
        CHECK(wait_long_ge(&obs.icon_n, 1, 1500) && !wcscmp(obs.last_icon, L"@shell32.dll,-1"), "NH-36 icon event");
        CHECK(wait_long_ge(&obs.grp_n, 1, 1500) && IsEqualGUID(&obs.last_grp, &new_g), "NH-36 grp event");
        CoTaskMemFree(dn2); CoTaskMemFree(dnw); CoTaskMemFree(ic2); CoTaskMemFree(icw);
    }

    /* Verify single (non-double) attenuation: render 0.8f sample at volume 0.5f -> meter ~= 0.4f (NOT 0.2f!) */
    if (meter) {
        IMFStreamSink *ss = NULL;
        IMFMediaTypeHandler *th = NULL;
        IMFMediaType *mt = NULL;
        IMFPresentationClock *clk = NULL;
        IMFPresentationTimeSource *ts = NULL;
        if (IMFMediaSink_GetStreamSinkByIndex(sar1, 0, &ss) == S_OK &&
            IMFStreamSink_GetMediaTypeHandler(ss, &th) == S_OK &&
            IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &mt) == S_OK &&
            IMFMediaTypeHandler_SetCurrentMediaType(th, mt) == S_OK &&
            MFCreatePresentationClock(&clk) == S_OK &&
            IMFMediaSink_QueryInterface(sar1, &IID_IMFPresentationTimeSource, (void **)&ts) == S_OK) {
            UINT32 rate = 48000, ch = 2;
            IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
            IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch);
            IMFPresentationClock_SetTimeSource(clk, ts);
            IMFMediaSink_SetPresentationClock(sar1, clk);
            IMFPresentationClock_Start(clk, 0);
            float peak = 0.0f;
            LONGLONG sent = 0;
            for (int iter = 0; iter < 30 && peak < 0.05f; iter++) {
                IMFMediaEvent *ev = NULL;
                while (IMFStreamSink_GetEvent(ss, MF_EVENT_FLAG_NO_WAIT, &ev) == S_OK) {
                    MediaEventType et = 0;
                    IMFMediaEvent_GetType(ev, &et);
                    IMFMediaEvent_Release(ev);
                    if (et == MEStreamSinkRequestSample) {
                        IMFSample *s = NULL; IMFMediaBuffer *mb = NULL; BYTE *bp = NULL;
                        UINT32 fr = rate / 20;
                        DWORD len = fr * ch * 4;
                        MFCreateSample(&s); MFCreateMemoryBuffer(len, &mb);
                        IMFMediaBuffer_Lock(mb, &bp, NULL, NULL);
                        float *fp = (float *)bp;
                        for (UINT32 i = 0; i < fr * ch; i++) fp[i] = 0.8f;
                        IMFMediaBuffer_Unlock(mb);
                        IMFMediaBuffer_SetCurrentLength(mb, len);
                        IMFSample_AddBuffer(s, mb);
                        IMFSample_SetSampleTime(s, sent);
                        IMFSample_SetSampleDuration(s, 500000);
                        IMFStreamSink_ProcessSample(ss, s);
                        sent += 500000;
                        IMFMediaBuffer_Release(mb); IMFSample_Release(s);
                    }
                }
                Sleep(15);
                meter->lpVtbl->GetPeakValue(meter, &peak);
            }
            CHECK(peak > 0.30f && peak < 0.50f, "NH-36 single attenuation peak=%f (expect ~0.40, double would be ~0.20)", peak);
            IMFPresentationTimeSource_Release(ts);
            IMFPresentationClock_Release(clk);
        }
        if (mt) IMFMediaType_Release(mt);
        if (th) IMFMediaTypeHandler_Release(th);
        if (ss) IMFStreamSink_Release(ss);
    }

    if (wsc) IAudioSessionControl_UnregisterAudioSessionNotification(wsc, &obs.iface);
    if (p1) p1->lpVtbl->Release(p1);
    if (p2) p2->lpVtbl->Release(p2);
    if (v1) v1->lpVtbl->Release(v1);
    if (v2) v2->lpVtbl->Release(v2);
    if (meter) meter->lpVtbl->Release(meter);
    if (wsc) IAudioSessionControl_Release(wsc);
    if (wsv) ISimpleAudioVolume_Release(wsv);
    if (sm) IAudioSessionManager_Release(sm);
    if (dev) IMMDevice_Release(dev);
    IMFMediaSink_Shutdown(sar1); IMFMediaSink_Release(sar1);
    IMFMediaSink_Shutdown(sar2); IMFMediaSink_Release(sar2);
}

/* ================================================================ 6. NH-42: MF_MT_AUDIO_CHANNEL_MASK */

static void write_u16le(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void write_u32le(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static void test_nh42_channel_mask(void)
{
    /* Build a valid 4-channel WAVEFORMATEXTENSIBLE WAV with dwChannelMask = 0x107 (FL|FR|FC|BC, non-default 4.0) */
    const uint32_t kMask = 0x107u;
    const uint32_t rate = 48000, ch = 4, frames = 960;
    const uint32_t data_bytes = frames * ch * 2;
    const uint32_t total = 12 + 8 + 40 + 8 + data_bytes;
    BYTE *wav = (BYTE *)calloc(1, total);
    CHECK(wav != NULL, "NH-42 alloc wav");
    if (!wav) return;
    memcpy(wav + 0, "RIFF", 4); write_u32le(wav + 4, total - 8); memcpy(wav + 8, "WAVE", 4);
    memcpy(wav + 12, "fmt ", 4); write_u32le(wav + 16, 40);
    write_u16le(wav + 20, 0xFFFE);                    /* WAVE_FORMAT_EXTENSIBLE */
    write_u16le(wav + 22, (uint16_t)ch);
    write_u32le(wav + 24, rate);
    write_u32le(wav + 28, rate * ch * 2);
    write_u16le(wav + 32, (uint16_t)(ch * 2));
    write_u16le(wav + 34, 16);
    write_u16le(wav + 36, 22);                        /* cbSize */
    write_u16le(wav + 38, 16);                        /* wValidBitsPerSample */
    write_u32le(wav + 40, kMask);                     /* dwChannelMask = 0x107 */
    memcpy(wav + 44, &MFAudioFormat_PCM, 16);
    memcpy(wav + 60, "data", 4); write_u32le(wav + 64, data_bytes);
    int16_t *pcm = (int16_t *)(wav + 68);
    for (uint32_t i = 0; i < frames; i++) {
        pcm[i * 4 + 0] = 4000;
        pcm[i * 4 + 1] = 8000;
        pcm[i * 4 + 2] = 12000;
        pcm[i * 4 + 3] = 16000;
    }

    WCHAR tmp_dir[MAX_PATH], in_path[MAX_PATH], out_pass[MAX_PATH], out_enc[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(in_path, L"%snh42_in_%lu.wav", tmp_dir, GetCurrentProcessId());
    wsprintfW(out_pass, L"%snh42_pass_%lu.wav", tmp_dir, GetCurrentProcessId());
    wsprintfW(out_enc, L"%snh42_enc_%lu.wav", tmp_dir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(in_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, wav, total, &wr, NULL) && wr == total, "NH-42 write input wav");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    free(wav);

    /* 1. SourceReader demux + decode/convert preserves MF_MT_AUDIO_CHANNEL_MASK == 0x107 */
    IMFSourceReader *sr = NULL;
    CHECK(MFCreateSourceReaderFromURL(in_path, NULL, &sr) == S_OK && sr, "NH-42 SourceReader open");
    if (sr) {
        IMFMediaType *nat = NULL, *req = NULL, *cur = NULL;
        UINT32 mask = 0, nch = 0;
        CHECK(IMFSourceReader_GetNativeMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &nat) == S_OK && nat,
              "NH-42 GetNativeMediaType");
        if (nat) {
            IMFMediaType_GetUINT32(nat, &MF_MT_AUDIO_NUM_CHANNELS, &nch);
            IMFMediaType_GetUINT32(nat, &MF_MT_AUDIO_CHANNEL_MASK, &mask);
            CHECK(nch == 4 && mask == kMask, "NH-42 native ch=%u mask=0x%x", nch, mask);
            IMFMediaType_Release(nat);
        }
        /* Request Float output WITHOUT setting mask -> must inherit 0x107 from native */
        MFCreateMediaType(&req);
        IMFMediaType_SetGUID(req, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(req, &MF_MT_SUBTYPE, &MFAudioFormat_Float);
        CHECK(IMFSourceReader_SetCurrentMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, req) == S_OK,
              "NH-42 SetCurrentMediaType Float");
        IMFMediaType_Release(req);
        mask = 0; nch = 0;
        CHECK(IMFSourceReader_GetCurrentMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, &cur) == S_OK && cur,
              "NH-42 GetCurrentMediaType Float");
        if (cur) {
            IMFMediaType_GetUINT32(cur, &MF_MT_AUDIO_NUM_CHANNELS, &nch);
            IMFMediaType_GetUINT32(cur, &MF_MT_AUDIO_CHANNEL_MASK, &mask);
            CHECK(nch == 4 && mask == kMask, "NH-42 decoded Float ch=%u mask=0x%x", nch, mask);
            IMFMediaType_Release(cur);
        }

        /* 2. SinkWriter: Float -> PCM16 encode/mux preserves 0x107 */
        IMFSinkWriter *sw = NULL;
        DWORD sidx = 0;
        CHECK(MFCreateSinkWriterFromURL(out_enc, NULL, NULL, &sw) == S_OK && sw, "NH-42 SinkWriter enc");
        if (sw) {
            IMFMediaType *mt_out = NULL, *mt_in = NULL;
            MFCreateMediaType(&mt_out);
            IMFMediaType_SetGUID(mt_out, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(mt_out, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
            IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_NUM_CHANNELS, 4);
            IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
            IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
            IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 8);
            IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 48000 * 8);
            IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_CHANNEL_MASK, kMask);

            MFCreateMediaType(&mt_in);
            IMFMediaType_SetGUID(mt_in, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(mt_in, &MF_MT_SUBTYPE, &MFAudioFormat_Float);
            IMFMediaType_SetUINT32(mt_in, &MF_MT_AUDIO_NUM_CHANNELS, 4);
            IMFMediaType_SetUINT32(mt_in, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
            IMFMediaType_SetUINT32(mt_in, &MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
            IMFMediaType_SetUINT32(mt_in, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 16);
            IMFMediaType_SetUINT32(mt_in, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 48000 * 16);
            IMFMediaType_SetUINT32(mt_in, &MF_MT_AUDIO_CHANNEL_MASK, kMask);

            CHECK(IMFSinkWriter_AddStream(sw, mt_out, &sidx) == S_OK, "NH-42 AddStream enc");
            CHECK(IMFSinkWriter_SetInputMediaType(sw, sidx, mt_in, NULL) == S_OK, "NH-42 SetInputMediaType enc");
            CHECK(IMFSinkWriter_BeginWriting(sw) == S_OK, "NH-42 BeginWriting enc");
            IMFMediaType_Release(mt_out);
            IMFMediaType_Release(mt_in);

            int got_samples = 0;
            for (;;) {
                DWORD flags = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
                HRESULT rhr = IMFSourceReader_ReadSample(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, NULL, &flags, &ts, &smp);
                if (FAILED(rhr) || (flags & MF_SOURCE_READERF_ENDOFSTREAM)) { if (smp) IMFSample_Release(smp); break; }
                if (smp) {
                    got_samples++;
                    CHECK(IMFSinkWriter_WriteSample(sw, sidx, smp) == S_OK, "NH-42 WriteSample enc");
                    IMFSample_Release(smp);
                }
            }
            CHECK(got_samples > 0, "NH-42 read %d samples", got_samples);
            CHECK(IMFSinkWriter_Finalize(sw) == S_OK, "NH-42 Finalize enc");
            IMFSinkWriter_Release(sw);
        }
        IMFSourceReader_Release(sr);

        /* Verify re-reading the SinkWriter output preserves MF_MT_AUDIO_CHANNEL_MASK == 0x107 */
        IMFSourceReader *sr2 = NULL;
        CHECK(MFCreateSourceReaderFromURL(out_enc, NULL, &sr2) == S_OK && sr2, "NH-42 reopen enc wav");
        if (sr2) {
            IMFMediaType *nat2 = NULL;
            UINT32 mask2 = 0, nch2 = 0;
            CHECK(IMFSourceReader_GetNativeMediaType(sr2, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &nat2) == S_OK && nat2,
                  "NH-42 enc native type");
            if (nat2) {
                IMFMediaType_GetUINT32(nat2, &MF_MT_AUDIO_NUM_CHANNELS, &nch2);
                IMFMediaType_GetUINT32(nat2, &MF_MT_AUDIO_CHANNEL_MASK, &mask2);
                CHECK(nch2 == 4 && mask2 == kMask, "NH-42 roundtrip enc ch=%u mask=0x%x", nch2, mask2);
                IMFMediaType_Release(nat2);
            }
            IMFSourceReader_Release(sr2);
        }
    }

    /* 3. SinkWriter PCM16 passthrough preserves 0x107 even when only input type specifies mask */
    IMFSinkWriter *swp = NULL;
    if (MFCreateSinkWriterFromURL(out_pass, NULL, NULL, &swp) == S_OK && swp) {
        IMFMediaType *mt_out = NULL, *mt_in = NULL;
        DWORD sidx = 0;
        MFCreateMediaType(&mt_out);
        IMFMediaType_SetGUID(mt_out, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt_out, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_NUM_CHANNELS, 4);
        IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
        IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 8);
        IMFMediaType_SetUINT32(mt_out, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 48000 * 8);

        MFCreateMediaType(&mt_in);
        IMFMediaType_CopyAllItems(mt_out, (IMFAttributes *)mt_in);
        IMFMediaType_SetUINT32(mt_in, &MF_MT_AUDIO_CHANNEL_MASK, kMask);

        CHECK(IMFSinkWriter_AddStream(swp, mt_out, &sidx) == S_OK, "NH-42 AddStream pass");
        CHECK(IMFSinkWriter_SetInputMediaType(swp, sidx, mt_in, NULL) == S_OK, "NH-42 SetInputMediaType pass");
        CHECK(IMFSinkWriter_BeginWriting(swp) == S_OK, "NH-42 BeginWriting pass");
        IMFMediaType_Release(mt_out); IMFMediaType_Release(mt_in);

        IMFSample *s = NULL; IMFMediaBuffer *mb = NULL; BYTE *bp = NULL;
        MFCreateSample(&s); MFCreateMemoryBuffer(480 * 8, &mb);
        IMFMediaBuffer_Lock(mb, &bp, NULL, NULL); memset(bp, 0, 480 * 8); IMFMediaBuffer_Unlock(mb);
        IMFMediaBuffer_SetCurrentLength(mb, 480 * 8);
        IMFSample_AddBuffer(s, mb); IMFSample_SetSampleTime(s, 0); IMFSample_SetSampleDuration(s, 100000);
        CHECK(IMFSinkWriter_WriteSample(swp, sidx, s) == S_OK, "NH-42 WriteSample pass");
        IMFMediaBuffer_Release(mb); IMFSample_Release(s);
        CHECK(IMFSinkWriter_Finalize(swp) == S_OK, "NH-42 Finalize pass");
        IMFSinkWriter_Release(swp);

        IMFSourceReader *srp = NULL;
        if (MFCreateSourceReaderFromURL(out_pass, NULL, &srp) == S_OK && srp) {
            IMFMediaType *natp = NULL; UINT32 maskp = 0;
            if (IMFSourceReader_GetNativeMediaType(srp, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &natp) == S_OK && natp) {
                IMFMediaType_GetUINT32(natp, &MF_MT_AUDIO_CHANNEL_MASK, &maskp);
                CHECK(maskp == kMask, "NH-42 pass roundtrip mask=0x%x", maskp);
                IMFMediaType_Release(natp);
            }
            IMFSourceReader_Release(srp);
        }
    }

    DeleteFileW(in_path);
    DeleteFileW(out_pass);
    DeleteFileW(out_enc);
}

/* ================================================================ 7. NH-39 DSGuid + NH-38 Session Migration + NH-43 SAR Default */

typedef struct {
    IPropertyBag iface;
    WCHAR ds_guid[128];
} CaptureBag;

static HRESULT WINAPI cb_qi(IPropertyBag *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPropertyBag)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cb_ref(IPropertyBag *s) { (void)s; return 2; }
static HRESULT WINAPI cb_read(IPropertyBag *s, LPCOLESTR name, VARIANT *v, IErrorLog *log)
{ (void)s; (void)name; (void)v; (void)log; return E_NOTIMPL; }
static HRESULT WINAPI cb_write(IPropertyBag *s, LPCOLESTR name, VARIANT *v)
{
    CaptureBag *b = (CaptureBag *)s;
    if (name && !lstrcmpiW(name, L"DSGuid") && v && v->vt == VT_BSTR && v->bstrVal)
        lstrcpynW(b->ds_guid, v->bstrVal, 128);
    return S_OK;
}
static IPropertyBagVtbl cb_vtbl = { cb_qi, cb_ref, cb_ref, cb_read, cb_write };

static void get_dev_guid(IMMDevice *dev, WCHAR *out, size_t n)
{
    out[0] = 0;
    IPropertyStore *ps = NULL;
    if (IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps) == S_OK && ps) {
        PROPVARIANT pv;
        PropVariantInit(&pv);
        if (IPropertyStore_GetValue(ps, &PKEY_AudioEndpoint_GUID_, &pv) == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal)
            lstrcpynW(out, pv.pwszVal, (int)n);
        PropVariantClear(&pv);
        IPropertyStore_Release(ps);
    }
}

static void feed_tone(IAudioClient *ac, IAudioRenderClient *rc, UINT32 bsz, UINT32 ch, float amp)
{
    UINT32 pad = 0;
    if (IAudioClient_GetCurrentPadding(ac, &pad) != S_OK || pad >= bsz) return;
    UINT32 n = bsz - pad;
    BYTE *p = NULL;
    if (IAudioRenderClient_GetBuffer(rc, n, &p) == S_OK && p) {
        float *f = (float *)p;
        for (UINT32 i = 0; i < n * ch; i++) f[i] = amp;
        IAudioRenderClient_ReleaseBuffer(rc, n, 0);
    }
}

typedef struct { volatile LONG *stop; } Nh38SwCtx;
static DWORD WINAPI nh38_switch_thread(void *p)
{
    Nh38SwCtx *ctx = (Nh38SwCtx *)p;
    for (int i = 0; !InterlockedCompareExchange(ctx->stop, 0, 0) && i < 60; i++) {
        g_hook(28);
        Sleep(1);
        g_hook(29);
        Sleep(1);
    }
    return 0;
}

static void test_nh38_nh39_nh43_switch(IMMDeviceEnumerator *en)
{
    /* NH-38: play on current default Device A, verify meter & mute, switch default to headset (hook 5),
     * assert Device B's meter, GetSessionEnumerator, and Device B's ISimpleAudioVolume::SetMute(TRUE) work! */
    GUID sess_g = { 0x38383838, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99 } };
    IMMDevice *devA = NULL;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &devA) == S_OK && devA, "NH-38 devA");
    if (!devA) return;
    LPWSTR idA = NULL;
    IMMDevice_GetId(devA, &idA);

    IAudioClient *ac = NULL;
    IAudioRenderClient *rc = NULL;
    T_IAudioMeterInformation *mA = NULL;
    IAudioSessionManager2 *smA = NULL;
    ISimpleAudioVolume *svA = NULL;
    WAVEFORMATEX *mix = NULL;
    UINT32 bsz = 0;
    CHECK(IMMDevice_Activate(devA, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac, "NH-38 ac");
    CHECK(IMMDevice_Activate(devA, &T_IID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&mA) == S_OK && mA, "NH-38 mA");
    CHECK(IMMDevice_Activate(devA, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&smA) == S_OK && smA, "NH-38 smA");
    if (smA) IAudioSessionManager2_GetSimpleAudioVolume(smA, &sess_g, FALSE, &svA);

    if (ac && mA && svA) {
        IAudioClient_GetMixFormat(ac, &mix);
        CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 400000, 0, mix, &sess_g) == S_OK, "NH-38 init");
        IAudioClient_GetBufferSize(ac, &bsz);
        IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
        feed_tone(ac, rc, bsz, mix->nChannels, 0.8f);
        CHECK(IAudioClient_Start(ac) == S_OK, "NH-38 start");

        float pk = 0.0f;
        for (int i = 0; i < 20 && pk < 0.5f; i++) {
            feed_tone(ac, rc, bsz, mix->nChannels, 0.8f);
            Sleep(15);
            mA->lpVtbl->GetPeakValue(mA, &pk);
        }
        CHECK(pk > 0.5f, "NH-38 devA peak before mute=%f", pk);

        /* Mute on devA */
        ISimpleAudioVolume_SetMute(svA, TRUE, NULL);
        for (int i = 0; i < 20; i++) {
            feed_tone(ac, rc, bsz, mix->nChannels, 0.8f);
            Sleep(15);
            mA->lpVtbl->GetPeakValue(mA, &pk);
            if (pk < 0.05f) break;
        }
        CHECK(pk < 0.05f, "NH-38 devA peak muted=%f", pk);
        ISimpleAudioVolume_SetMute(svA, FALSE, NULL);

        /* Add headset & make it the new default (hook 5) */
        CHECK(g_hook(5) == 0, "NH-38 hook(5) headset default");
        IMMDevice *devB = NULL;
        CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &devB) == S_OK && devB, "NH-38 devB");
        LPWSTR idB = NULL;
        if (devB) IMMDevice_GetId(devB, &idB);
        CHECK(idA && idB && wcscmp(idA, idB) != 0, "NH-38 default switched A=%ls B=%ls", idA, idB);

        /* NH-39 DSGuid: devA is now a NON-default render endpoint -> Activate(IID_IBaseFilter) must carry devA's DSGuid! */
        {
            WCHAR want_guid[128];
            get_dev_guid(devA, want_guid, 128);
            IUnknown *flt = NULL;
            CHECK(IMMDevice_Activate(devA, &T_IID_IBaseFilter, CLSCTX_ALL, NULL, (void **)&flt) == S_OK && flt,
                  "NH-39 Activate IID_IBaseFilter");
            if (flt) {
                IPersistPropertyBag *ppb = NULL;
                CHECK(IUnknown_QueryInterface(flt, &IID_IPersistPropertyBag, (void **)&ppb) == S_OK && ppb,
                      "NH-39 QI IPersistPropertyBag");
                if (ppb) {
                    CaptureBag bag = { { &cb_vtbl }, {0} };
                    CHECK(IPersistPropertyBag_Save(ppb, &bag.iface, FALSE, FALSE) == S_OK, "NH-39 Save DSGuid");
                    CHECK(want_guid[0] && !lstrcmpiW(bag.ds_guid, want_guid),
                          "NH-39 DSGuid mismatch got=%ls want=%ls", bag.ds_guid, want_guid);
                    IPersistPropertyBag_Release(ppb);
                }
                IUnknown_Release(flt);
            }
        }

        if (devB) {
            T_IAudioMeterInformation *mB = NULL;
            IAudioSessionManager2 *smB = NULL;
            ISimpleAudioVolume *svB = NULL;
            CHECK(IMMDevice_Activate(devB, &T_IID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&mB) == S_OK && mB, "NH-38 mB");
            CHECK(IMMDevice_Activate(devB, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&smB) == S_OK && smB, "NH-38 smB");
            if (smB) IAudioSessionManager2_GetSimpleAudioVolume(smB, &sess_g, FALSE, &svB);

            /* Device B meter must observe the playing stream */
            float pkB = 0.0f;
            for (int i = 0; i < 25 && pkB < 0.5f; i++) {
                feed_tone(ac, rc, bsz, mix->nChannels, 0.8f);
                Sleep(15);
                if (mB) mB->lpVtbl->GetPeakValue(mB, &pkB);
            }
            CHECK(pkB > 0.5f, "NH-38 devB peak after default switch=%f", pkB);

            /* Device B GetSessionEnumerator must list the migrated session */
            BOOL found_sess = FALSE;
            if (smB) {
                IAudioSessionEnumerator *se = NULL;
                if (IAudioSessionManager2_GetSessionEnumerator(smB, &se) == S_OK && se) {
                    int cnt = 0;
                    IAudioSessionEnumerator_GetCount(se, &cnt);
                    for (int i = 0; i < cnt; i++) {
                        IAudioSessionControl *sc = NULL;
                        if (IAudioSessionEnumerator_GetSession(se, i, &sc) == S_OK && sc) {
                            IAudioSessionControl2 *sc2 = NULL;
                            if (IAudioSessionControl_QueryInterface(sc, &IID_IAudioSessionControl2, (void **)&sc2) == S_OK && sc2) {
                                LPWSTR sid = NULL;
                                if (IAudioSessionControl2_GetSessionIdentifier(sc2, &sid) == S_OK && sid) {
                                    if (wcsstr(sid, L"38383838-1111-4222") || wcsstr(sid, L"38383838-1111-4222"))
                                        found_sess = TRUE;
                                    CoTaskMemFree(sid);
                                }
                                IAudioSessionControl2_Release(sc2);
                            }
                            IAudioSessionControl_Release(sc);
                        }
                    }
                    IAudioSessionEnumerator_Release(se);
                }
            }
            CHECK(found_sess, "NH-38 devB GetSessionEnumerator missing migrated session");

            /* Device B ISimpleAudioVolume::SetMute(TRUE) must silence the migrated stream */
            if (svB && mB) {
                ISimpleAudioVolume_SetMute(svB, TRUE, NULL);
                for (int i = 0; i < 25; i++) {
                    feed_tone(ac, rc, bsz, mix->nChannels, 0.8f);
                    Sleep(15);
                    mB->lpVtbl->GetPeakValue(mB, &pkB);
                    if (pkB < 0.05f) break;
                }
                CHECK(pkB < 0.05f, "NH-38 devB mute failed to silence stream peak=%f", pkB);
                ISimpleAudioVolume_SetMute(svB, FALSE, NULL);
            }

            if (svB) ISimpleAudioVolume_Release(svB);
            if (smB) IAudioSessionManager2_Release(smB);
            if (mB) mB->lpVtbl->Release(mB);
            IMMDevice_Release(devB);
        }
        CoTaskMemFree(idB);
        IAudioClient_Stop(ac);
        CoTaskMemFree(mix);
    }
    if (rc) IAudioRenderClient_Release(rc);
    if (ac) IAudioClient_Release(ac);
    if (svA) ISimpleAudioVolume_Release(svA);
    if (smA) IAudioSessionManager2_Release(smA);
    if (mA) mA->lpVtbl->Release(mA);
    CoTaskMemFree(idA);
    IMMDevice_Release(devA);

    /* NH-38 concurrency stress: rapid TEB-less default switches concurrent with Initialize/Start/Stop/Release
     * (pins zero AB-BA deadlock or self-deadlock on the PipeWire thread loop). */
    {
        volatile LONG stop_switch = 0;
        Nh38SwCtx ctx = { &stop_switch };
        /* Switch defaults via TEB-less hooks 28/29 while main thread churns AudioClients */
        HANDLE th = CreateThread(NULL, 0, nh38_switch_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "NH-38 stress thread");
        for (int iter = 0; iter < 24; iter++) {
            IMMDevice *d = NULL;
            IAudioClient *c = NULL;
            WAVEFORMATEX *w = NULL;
            if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d) == S_OK && d) {
                if (IMMDevice_Activate(d, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&c) == S_OK && c) {
                    if (IAudioClient_GetMixFormat(c, &w) == S_OK && w) {
                        if (IAudioClient_Initialize(c, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, w, NULL) == S_OK) {
                            IAudioClient_Start(c);
                            Sleep(2);
                            IAudioClient_Stop(c);
                        }
                        CoTaskMemFree(w);
                    }
                    IAudioClient_Release(c);
                }
                IMMDevice_Release(d);
            }
        }
        InterlockedExchange(&stop_switch, 1);
        if (th) {
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "NH-38 stress thread deadlocked");
            CloseHandle(th);
        }
        /* Restore headset as default for NH-43 below */
        CHECK(g_hook(5) == 0, "NH-38 restore headset");
    }

    /* NH-43: MF AudioRenderer with ENDPOINT_ID == L"" and DEVINTERFACE_AUDIO_RENDER must follow default
     * when the current default headset is removed (hook 7) instead of raising MEAudioSessionDeviceRemoved! */
    static const WCHAR *const def_ids[2] = { L"", L"{e6327cad-dcec-4949-ae8a-991e976a79d2}" };
    for (int k = 0; k < 2; k++) {
        if (k == 1) CHECK(g_hook(5) == 0, "NH-43 re-add headset");
        IMFAttributes *a = NULL;
        IMFMediaSink *sink = NULL;
        IMFStreamSink *ss = NULL;
        IMFMediaTypeHandler *th = NULL;
        IMFMediaType *mt = NULL;
        IMFPresentationClock *clk = NULL;
        IMFPresentationTimeSource *ts = NULL;
        MFCreateAttributes(&a, 1);
        IMFAttributes_SetString(a, &T_MF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ID, def_ids[k]);
        CHECK(MFCreateAudioRenderer(a, &sink) == S_OK && sink, "NH-43 create SAR %d", k);
        IMFAttributes_Release(a);
        if (!sink) continue;
        UINT32 rate = 48000, ba = 8;
        CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK &&
              IMFStreamSink_GetMediaTypeHandler(ss, &th) == S_OK &&
              IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &mt) == S_OK &&
              IMFMediaTypeHandler_SetCurrentMediaType(th, mt) == S_OK, "NH-43 setup %d", k);
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
        MFCreatePresentationClock(&clk);
        IMFMediaSink_QueryInterface(sink, &IID_IMFPresentationTimeSource, (void **)&ts);
        IMFPresentationClock_SetTimeSource(clk, ts);
        IMFMediaSink_SetPresentationClock(sink, clk);
        IMFPresentationClock_Start(clk, 0);

        int removed = 0, reqs_after = 0;
        LONGLONG sent = 0;
        DWORD t0 = GetTickCount();
        BOOL switched = FALSE;
        while (GetTickCount() - t0 < 450) {
            if (!switched && GetTickCount() - t0 >= 120) {
                switched = TRUE;
                /* Remove current default headset -> default falls back to original sink */
                CHECK(g_hook(7) == 0, "NH-43 hook(7) remove headset %d", k);
            }
            IMFMediaEvent *ev = NULL;
            if (IMFStreamSink_GetEvent(ss, MF_EVENT_FLAG_NO_WAIT, &ev) != S_OK) { Sleep(10); continue; }
            MediaEventType et = 0;
            IMFMediaEvent_GetType(ev, &et);
            IMFMediaEvent_Release(ev);
            if (et == MEAudioSessionDeviceRemoved) removed++;
            if (et == MEStreamSinkRequestSample) {
                if (switched) reqs_after++;
                IMFSample *s = NULL; IMFMediaBuffer *mb = NULL; BYTE *p = NULL;
                DWORD len = (rate / 25) * ba;
                MFCreateSample(&s); MFCreateMemoryBuffer(len, &mb);
                IMFMediaBuffer_Lock(mb, &p, NULL, NULL); memset(p, 0, len); IMFMediaBuffer_Unlock(mb);
                IMFMediaBuffer_SetCurrentLength(mb, len);
                IMFSample_AddBuffer(s, mb); IMFSample_SetSampleTime(s, sent); IMFSample_SetSampleDuration(s, 400000);
                IMFStreamSink_ProcessSample(ss, s);
                sent += 400000;
                IMFMediaBuffer_Release(mb); IMFSample_Release(s);
            }
        }
        CHECK(removed == 0, "NH-43 case %d: unexpected MEAudioSessionDeviceRemoved=%d", k, removed);
        CHECK(reqs_after > 0, "NH-43 case %d: rendering stopped after default switch (reqs_after=%d)", k, reqs_after);
        IMFMediaSink_Shutdown(sink);
        IMFPresentationTimeSource_Release(ts); IMFPresentationClock_Release(clk);
        IMFMediaType_Release(mt); IMFMediaTypeHandler_Release(th);
        IMFStreamSink_Release(ss); IMFMediaSink_Release(sink);
    }
}

/* ================================================================ 8. Late Mode: NH-34 + NH-39 stand-in */

static HRESULT WINAPI ln_qi(IMMNotificationClient *s, REFIID iid, void **out) { (void)iid; *out = s; return S_OK; }
static ULONG WINAPI ln_ref(IMMNotificationClient *s) { (void)s; return 2; }
static HRESULT WINAPI ln_st(IMMNotificationClient *s, LPCWSTR id, DWORD st) { (void)s; (void)id; (void)st; return S_OK; }
static HRESULT WINAPI ln_id(IMMNotificationClient *s, LPCWSTR id) { (void)s; (void)id; return S_OK; }
static HRESULT WINAPI ln_def(IMMNotificationClient *s, EDataFlow f, ERole r, LPCWSTR id) { (void)s; (void)f; (void)r; (void)id; return S_OK; }
static HRESULT WINAPI ln_prop(IMMNotificationClient *s, LPCWSTR id, const PROPERTYKEY k) { (void)s; (void)id; (void)k; return S_OK; }
static const IMMNotificationClientVtbl ln_vtbl = { ln_qi, ln_ref, ln_ref, ln_st, ln_id, ln_id, ln_def, ln_prop };
static IMMNotificationClient g_ln = { (IMMNotificationClientVtbl *)&ln_vtbl };

static DWORD read_reg_devstate(HKEY root, const WCHAR *sub)
{
    HKEY hk = NULL;
    DWORD val = 0xFFFFFFFFu, cb = sizeof(val), type = 0;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
        RegQueryValueExW(hk, L"DeviceState", NULL, &type, (BYTE *)&val, &cb);
        RegCloseKey(hk);
    }
    return val;
}

static void test_late_nh34_nh39(void)
{
    const WCHAR *render_root = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render";
    const WCHAR *stale_guid = L"{11111111-2222-3333-4444-555555555555}";
    const WCHAR *stale_full = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render\\{11111111-2222-3333-4444-555555555555}";

    /* Pre-seed a stale ACTIVE endpoint BEFORE audio backend comes online */
    HKEY hstale = NULL;
    DWORD active = DEVICE_STATE_ACTIVE;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, stale_full, 0, NULL, 0,
                          KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &hstale, NULL) == ERROR_SUCCESS && hstale,
          "NH-34 seed stale key");
    if (hstale) {
        RegSetValueExW(hstale, L"DeviceState", 0, REG_DWORD, (const BYTE *)&active, sizeof(active));
        RegCloseKey(hstale);
    }

    /* Open MMDevices\Audio\Render (NO IMMNotificationClient registered!): triggers mmdevices_open() */
    HKEY hRender = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, render_root, 0, KEY_READ | KEY_WOW64_64KEY, &hRender) == ERROR_SUCCESS && hRender,
          "NH-34 initial open MMDevices\\Audio\\Render");

    /* Cache stand-in default IMMDevice before late connect */
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *standin = NULL;
    WCHAR standin_guid[128] = {0};
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en,
          "NH-34 enumerator");
    if (!en) return;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &standin) == S_OK && standin,
          "NH-34 stand-in endpoint");
    if (standin) get_dev_guid(standin, standin_guid, 128);
    CHECK(standin_guid[0] != 0, "NH-34 standin_guid=%ls", standin_guid);
    CHECK(read_reg_devstate(hRender, standin_guid) == DEVICE_STATE_ACTIVE, "NH-34 stand-in ACTIVE initially");
    /* Offline startup (be.ok == false, online() == false): stale key MUST stay ACTIVE before late connect! */
    CHECK(read_reg_devstate(hRender, stale_guid) == DEVICE_STATE_ACTIVE,
          "NH-34 stale key prematurely pruned while offline: %lu", (unsigned long)read_reg_devstate(hRender, stale_guid));

    /* Late connect on a TEB-less pthread (hook 28): flips online()=true + adds headset without flushing registry! */
    CHECK(g_hook(28) == 0, "NH-34 hook(28) TEB-less late sink");
    /* Verify TEB-less hotplug truly deferred registry sync (stale key still ACTIVE via hRender before mmdevices_open) */
    CHECK(read_reg_devstate(hRender, stale_guid) == DEVICE_STATE_ACTIVE,
          "NH-34 hook(28) flushed synchronously instead of deferring g_reg_sync_dirty");
    IMMDevice *headset = NULL;
    WCHAR headset_guid[128] = {0};
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &headset) == S_OK && headset,
          "NH-34 headset endpoint");
    if (headset) { get_dev_guid(headset, headset_guid, 128); IMMDevice_Release(headset); }
    CHECK(headset_guid[0] && lstrcmpiW(headset_guid, standin_guid) != 0, "NH-34 headset_guid=%ls", headset_guid);

    /* Re-open MMDevices\Audio\Render: mmdevices_open MUST refresh dirty state (no cached done=true!)
     * AND prune stale_guid to NOTPRESENT via live_backend = be.ok || be.impl->online()! */
    HKEY hRender2 = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, render_root, 0, KEY_READ | KEY_WOW64_64KEY, &hRender2) == ERROR_SUCCESS && hRender2,
          "NH-34 re-open MMDevices\\Audio\\Render");
    if (hRender2) {
        DWORD st_headset = read_reg_devstate(hRender2, headset_guid);
        DWORD st_standin = read_reg_devstate(hRender2, standin_guid);
        DWORD st_stale = read_reg_devstate(hRender2, stale_guid);
        CHECK(st_headset == DEVICE_STATE_ACTIVE, "NH-34 headset state=%lu (expect ACTIVE)", (unsigned long)st_headset);
        CHECK(st_standin == DEVICE_STATE_NOTPRESENT, "NH-34 stand-in state=%lu (expect NOTPRESENT)", (unsigned long)st_standin);
        CHECK(st_stale == DEVICE_STATE_NOTPRESENT, "NH-34 stale key state=%lu (expect NOTPRESENT)", (unsigned long)st_stale);
        RegCloseKey(hRender2);
    }

    /* NH-39 stand-in: Activate non-IAudioClient interfaces on the cached NOTPRESENT stand-in IMMDevice ->
     * must resolve means_default_locked() to the live headset! */
    if (standin) {
        T_IAudioMeterInformation *meter = NULL;
        IAudioEndpointVolume *epv = NULL;
        IAudioSessionManager2 *sm2 = NULL;
        CHECK(IMMDevice_Activate(standin, &T_IID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&meter) == S_OK && meter,
              "NH-39 stand-in Activate Meter");
        CHECK(IMMDevice_Activate(standin, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&epv) == S_OK && epv,
              "NH-39 stand-in Activate EndpointVolume");
        CHECK(IMMDevice_Activate(standin, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm2) == S_OK && sm2,
              "NH-39 stand-in Activate SessionManager2");
        if (meter) {
            float pk = -1.0f;
            HRESULT mhr = meter->lpVtbl->GetPeakValue(meter, &pk);
            CHECK(mhr == S_OK && pk >= 0.0f, "NH-39 stand-in Meter::GetPeakValue hr=0x%08lx pk=%f", (unsigned long)mhr, pk);
            meter->lpVtbl->Release(meter);
        }
        if (epv) {
            UINT ch = 0;
            HRESULT ehr = IAudioEndpointVolume_GetChannelCount(epv, &ch);
            CHECK(ehr == S_OK && ch >= 2, "NH-39 stand-in EndpointVolume::GetChannelCount hr=0x%08lx ch=%u", (unsigned long)ehr, ch);
            IAudioEndpointVolume_Release(epv);
        }
        if (sm2) IAudioSessionManager2_Release(sm2);
        IMMDevice_Release(standin);
    }

    /* NH-34 part 2: unplug headset on a TEB-less pthread (hook 29) while still NO notification client ->
     * headset stays ACTIVE in registry until RegisterEndpointNotificationCallback triggers notify_start() flush! */
    CHECK(g_hook(29) == 0, "NH-34 hook(29) TEB-less unplug headset");
    CHECK(read_reg_devstate(hRender, headset_guid) == DEVICE_STATE_ACTIVE,
          "NH-34 hook(29) flushed synchronously instead of deferring g_reg_sync_dirty");
    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &g_ln) == S_OK, "NH-34 late RegisterCallback");
    DWORD st_gone = 0;
    for (int i = 0; i < 40; i++) {
        st_gone = read_reg_devstate(hRender, headset_guid);
        if (st_gone == DEVICE_STATE_NOTPRESENT) break;
        Sleep(15);
    }
    CHECK(st_gone == DEVICE_STATE_NOTPRESENT, "NH-34 notify_start dirty flush: headset state=%lu", (unsigned long)st_gone);
    IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &g_ln);

    if (hRender) RegCloseKey(hRender);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, stale_full, KEY_WOW64_64KEY, 0);
    IMMDeviceEnumerator_Release(en);
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_hook = (LONGLONG (WINAPI *)(int))(void *)GetProcAddress(LoadLibraryA("mmdevapi.dll"), "TitaniaAudioTest");
    if (!g_hook || g_hook(13) == -3) {
        printf("FAIL: requires TITANIA_TEST_HOOKS=1\n");
        return 1;
    }

    if (argc > 1 && !strcmp(argv[1], "late")) {
        test_late_nh34_nh39();
        CoUninitialize();
        if (!g_fails) printf("TEST_NH_D4_AUDIO_1440 late OK\n");
        return g_fails != 0;
    }

    CHECK(MFStartup(MF_VERSION, 0) == S_OK, "MFStartup");
    IMMDeviceEnumerator *en = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en,
          "IMMDeviceEnumerator");

    test_nh52_wow64_reg_link();
    if (en) {
        test_nh41_session_notification(en);
        test_nh40_winmm_volume(en);
        test_nh37_process_loopback(en);
        test_nh36_sar_wasapi_session(en);
        test_nh42_channel_mask();
        test_nh38_nh39_nh43_switch(en);
        IMMDeviceEnumerator_Release(en);
    }

    MFShutdown();
    CoUninitialize();
    if (!g_fails) printf("TEST_NH_D4_AUDIO_1440 OK\n");
    return g_fails != 0;
}
