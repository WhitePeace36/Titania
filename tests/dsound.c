/* DirectSound (src/dsound.cpp) on WASAPI.
 * On the null endpoint (TITANIA_AUDIO=null, real time): the API surface with Windows' error codes,
 * buffers, cursors, looping, notifications, duplicates, the primary buffer and cooperative levels,
 * 3D parameters, effects and the capture/full-duplex failure paths.
 * With TITANIA_TEST_DEVICES=1 (tests/audio_devices.sh --mic-only, a sound server with the
 * "TitaniaTestMic" source playing a 1 kHz tone): the mix is recorded through WASAPI loopback on the
 * default render endpoint to check volume, pan, frequency, 3D panning/attenuation and effects in
 * the signal, and DirectSoundCapture records the test source. */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <dsound.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <dsconf.h>
#include <dmo.h>
#include <medparam.h>
#include <uuids.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(expr, want) do { HRESULT hr_ = (expr); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #expr, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

DEFINE_GUID(GUID_All_Objects_, 0xaa114de5, 0xc262, 0x4169, 0xa1, 0xc8, 0x23, 0xd6, 0x98, 0xcc, 0x73, 0xb5);
DEFINE_GUID(IID_IKsPropertySet_, 0x31efac30, 0x515c, 0x11d0, 0xa9, 0xaa, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93);
DEFINE_GUID(DSPROPSETID_EAX20_ListenerProperties_, 0x306a6a8, 0xb224, 0x11d2, 0x99, 0xe5, 0x0, 0x0, 0xe8, 0xd8, 0xc7, 0x22);
DEFINE_GUID(KSDATAFORMAT_SUBTYPE_PCM_, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
#define E_PROP_ID_UNSUPPORTED_ ((HRESULT)0x80070490)

static int devices_mode;
static HWND hwnd;

static void make_wfx(WAVEFORMATEX *w, WORD tag, DWORD rate, WORD bits, WORD ch)
{
    memset(w, 0, sizeof *w);
    w->wFormatTag = tag; w->nChannels = ch; w->nSamplesPerSec = rate; w->wBitsPerSample = bits;
    w->nBlockAlign = ch * bits / 8; w->nAvgBytesPerSec = rate * w->nBlockAlign;
}

static HRESULT create_buf(IDirectSound8 *ds, DWORD flags, WAVEFORMATEX *w, DWORD bytes, IDirectSoundBuffer **out)
{
    DSBUFFERDESC d;
    memset(&d, 0, sizeof d);
    d.dwSize = sizeof d; d.dwFlags = flags; d.dwBufferBytes = bytes; d.lpwfxFormat = w;
    *out = NULL;
    return IDirectSound8_CreateSoundBuffer(ds, &d, out, NULL);
}

/* a sine of `hz` over the whole buffer (16-bit or float, any channel count), amplitude amp */
static void fill_tone(IDirectSoundBuffer *b, const WAVEFORMATEX *w, double hz, double amp)
{
    void *p1, *p2; DWORD n1, n2;
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 0, &p1, &n1, &p2, &n2, DSBLOCK_ENTIREBUFFER), DS_OK);
    DWORD frames = n1 / w->nBlockAlign;
    for (DWORD i = 0; i < frames; i++) {
        double v = amp * sin(2 * M_PI * hz * i / w->nSamplesPerSec);
        for (int c = 0; c < w->nChannels; c++) {
            if (w->wBitsPerSample == 16) ((short *)p1)[i * w->nChannels + c] = (short)(v * 32767);
            else if (w->wBitsPerSample == 8) ((BYTE *)p1)[i * w->nChannels + c] = (BYTE)(128 + v * 127);
            else if (w->wBitsPerSample == 24) {
                int s = (int)(v * 8388607);
                BYTE *q = (BYTE *)p1 + (i * w->nChannels + c) * 3;
                q[0] = (BYTE)s; q[1] = (BYTE)(s >> 8); q[2] = (BYTE)(s >> 16);
            } else if (w->wFormatTag == WAVE_FORMAT_PCM) ((int *)p1)[i * w->nChannels + c] = (int)(v * 2147483647.0);
            else ((float *)p1)[i * w->nChannels + c] = (float)v;
        }
    }
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, n1, p2, n2), DS_OK);
}

static int wait_status(IDirectSoundBuffer *b, DWORD want, DWORD ms)
{
    DWORD t0 = GetTickCount(), s = 0xFFFF;
    while (GetTickCount() - t0 < ms) { IDirectSoundBuffer_GetStatus(b, &s); if (s == want) return 1; Sleep(5); }
    return s == want;
}

/* ------------------------------------------------------------------ enumeration and creation */

static GUID first_guid;
static int enum_calls, enum_stop_after;
static char first_desc[256], dev_module[256];
static BOOL CALLBACK enum_cb_a(LPGUID guid, LPCSTR desc, LPCSTR module, LPVOID ctx)
{
    CHECK(ctx == (void *)0x1234);
    if (enum_calls == 0) { CHECK(guid == NULL); CHECK(!strcmp(desc, "Primary Sound Driver")); CHECK(module && !module[0]); }
    else if (enum_calls == 1) { CHECK(guid != NULL); if (guid) first_guid = *guid; lstrcpynA(first_desc, desc, sizeof first_desc); lstrcpynA(dev_module, module, sizeof dev_module); }
    enum_calls++;
    return enum_calls != enum_stop_after;
}
static int enum_w_calls;
static BOOL CALLBACK enum_cb_w(LPGUID guid, LPCWSTR desc, LPCWSTR module, LPVOID ctx)
{
    (void)ctx;
    if (enum_w_calls == 0) { CHECK(guid == NULL); CHECK(!lstrcmpW(desc, L"Primary Sound Driver")); CHECK(module && !module[0]); }
    if (enum_w_calls == 1) { CHECK(guid && IsEqualGUID(guid, &first_guid)); CHECK(module && module[0] == '{'); }
    enum_w_calls++;
    return TRUE;
}
static GUID mic_guid;
static int capture_calls, have_mic;
static BOOL CALLBACK cap_enum_cb(LPGUID guid, LPCWSTR desc, LPCWSTR module, LPVOID ctx)
{
    (void)module; (void)ctx;
    if (capture_calls == 0) { CHECK(guid == NULL); CHECK(!lstrcmpW(desc, L"Primary Sound Capture Driver")); }
    else if (guid && !wcsncmp(desc, L"TitaniaTestMic", 14)) { mic_guid = *guid; have_mic = 1; }
    capture_calls++;
    return TRUE;
}

static void test_enumerate(void)
{
    CHECK_HR(DirectSoundEnumerateA(NULL, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(DirectSoundEnumerateW(NULL, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(DirectSoundCaptureEnumerateA(NULL, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(DirectSoundCaptureEnumerateW(NULL, NULL), DSERR_INVALIDPARAM);
    enum_calls = 0; enum_stop_after = -1;
    CHECK_HR(DirectSoundEnumerateA(enum_cb_a, (void *)0x1234), DS_OK);
    CHECK(enum_calls >= 2);   /* the primary driver and at least the default device */
    CHECK(dev_module[0] == '{');   /* the endpoint id, "{0.0.0.00000000}.{guid}" */
    enum_calls = 0; enum_stop_after = 1;   /* the callback stops the enumeration: still DS_OK */
    CHECK_HR(DirectSoundEnumerateA(enum_cb_a, (void *)0x1234), DS_OK);
    CHECK(enum_calls == 1);
    enum_w_calls = 0;
    CHECK_HR(DirectSoundEnumerateW(enum_cb_w, NULL), DS_OK);
    CHECK(enum_w_calls >= 2);
    capture_calls = 0;
    CHECK_HR(DirectSoundCaptureEnumerateW(cap_enum_cb, NULL), DS_OK);
    if (devices_mode) CHECK(have_mic && capture_calls >= 2);
    else CHECK(capture_calls == 0);   /* the null endpoint has no capture devices */

    /* GetDeviceID */
    GUID g;
    CHECK_HR(GetDeviceID(NULL, &g), DSERR_INVALIDPARAM);
    CHECK_HR(GetDeviceID(&DSDEVID_DefaultPlayback, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(GetDeviceID((const GUID *)(ULONG_PTR)1, &g), DSERR_INVALIDPARAM);
    CHECK_HR(GetDeviceID(&DSDEVID_DefaultPlayback, (GUID *)(ULONG_PTR)1), DSERR_INVALIDPARAM);
    memset(&g, 0, sizeof g);
    CHECK_HR(GetDeviceID(&DSDEVID_DefaultPlayback, &g), DS_OK);
    CHECK(IsEqualGUID(&g, &first_guid));   /* the default device is enumerated first */
    CHECK_HR(GetDeviceID(&DSDEVID_DefaultVoicePlayback, &g), DS_OK);
    memset(&g, 0, sizeof g);
    CHECK_HR(GetDeviceID(&first_guid, &g), DS_OK);
    CHECK(IsEqualGUID(&g, &first_guid));   /* real endpoint GUID returned unchanged */
    CHECK_HR(GetDeviceID(&GUID_NULL, &g), DSERR_NODRIVER);
    GUID other = { 0x12345678, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    CHECK_HR(GetDeviceID(&other, &g), DSERR_NODRIVER);
    if (!devices_mode) CHECK_HR(GetDeviceID(&DSDEVID_DefaultCapture, &g), DSERR_NODRIVER);
    else {
        CHECK_HR(GetDeviceID(&DSDEVID_DefaultCapture, &g), DS_OK);
        GUID cap_g = g;
        memset(&g, 0, sizeof g);
        CHECK_HR(GetDeviceID(&cap_g, &g), DS_OK);
        CHECK(IsEqualGUID(&g, &cap_g));
    }
}

/* dsound.dll's DllGetClassObject: NULL out is DSERR_INVALIDPARAM, a class it does not serve
 * CLASS_E_CLASSNOTAVAILABLE with the pointer cleared (Wine's propset.c; bug: REGDB_E_CLASSNOTREG and a
 * stale pointer, which crashed callers that check only for CLASS_E_CLASSNOTAVAILABLE) */
/* a DirectSound object keeps the MTA alive: a thread that never initialized COM is in the implicit
 * MTA meanwhile (Wine's Windows-verified dsound.c; bug: CO_E_NOTINITIALIZED) */
static APTTYPE apt_type; static APTTYPEQUALIFIER apt_qual; static HRESULT apt_hr;
static DWORD WINAPI apt_thread(void *p) { (void)p; apt_hr = CoGetApartmentType(&apt_type, &apt_qual); return 0; }
static void check_apt(void) { HANDLE t = CreateThread(NULL, 0, apt_thread, NULL, 0, NULL); WaitForSingleObject(t, 5000); CloseHandle(t); }
static void test_implicit_mta(void)
{
    IDirectSound8 *ds = NULL;
    check_apt();
    int before = apt_hr == S_OK;   /* the test's main thread may hold an MTA itself */
    CHECK_HR(DirectSoundCreate8(NULL, &ds, NULL), DS_OK);
    check_apt();
    CHECK(!before && apt_hr == S_OK && apt_type == APTTYPE_MTA && apt_qual == APTTYPEQUALIFIER_IMPLICIT_MTA);
    if (ds) IDirectSound8_Release(ds);
}

static void test_dllgetclassobject(void)
{
    HRESULT (WINAPI *gco)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(GetModuleHandleA("dsound.dll"), "DllGetClassObject");
    static const GUID bogus = { 0x12345678, 0x9abc, 0xdef0, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    IClassFactory *cf = (void *)1;
    CHECK(gco != NULL);
    if (!gco) return;
    CHECK_HR(gco(&CLSID_DirectSound, &IID_IClassFactory, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(gco(&bogus, &IID_IClassFactory, (void **)&cf), CLASS_E_CLASSNOTAVAILABLE);
    CHECK(cf == NULL);
    CHECK_HR(gco(&CLSID_DirectSound8, &IID_IClassFactory, (void **)&cf), S_OK);
    if (cf) IClassFactory_Release(cf);
}

/* CLSID_DirectSoundPrivate: not registered (CoCreateInstance fails), but dsound's DllGetClassObject
 * serves it (Wine's Windows-verified dsound.c/dsound8.c/propset.c; bug: CoCreateInstance created it) */
static IKsPropertySet *private_props(void)
{
    HRESULT (WINAPI *gco)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(GetModuleHandleA("dsound.dll"), "DllGetClassObject");
    IClassFactory *cf = NULL;
    IKsPropertySet *ps = (void *)1;
    IUnknown *unk = (void *)1;
    if (!gco) return NULL;
    CHECK_HR(CoCreateInstance(&CLSID_DirectSoundPrivate, NULL, CLSCTX_INPROC_SERVER, &IID_IKsPropertySet_, (void **)&ps), REGDB_E_CLASSNOTREG);
    CHECK_HR(CoCreateInstance(&CLSID_DirectSoundPrivate, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSound, (void **)&unk), REGDB_E_CLASSNOTREG);
    CHECK_HR(gco(&CLSID_DirectSoundPrivate, &IID_IDirectSound, (void **)&unk), E_NOINTERFACE);
    CHECK(unk == NULL);
    CHECK_HR(gco(&CLSID_DirectSoundPrivate, &IID_IClassFactory, (void **)&cf), S_OK);
    if (!cf) return NULL;
    CHECK_HR(IClassFactory_CreateInstance(cf, NULL, &IID_IKsPropertySet_, NULL), DSERR_INVALIDPARAM);
    unk = (void *)1;
    CHECK_HR(IClassFactory_CreateInstance(cf, (IUnknown *)cf, &IID_IKsPropertySet_, (void **)&unk), CLASS_E_NOAGGREGATION);
    CHECK(unk == NULL);
    CHECK_HR(IClassFactory_CreateInstance(cf, NULL, &IID_IDirectSound, (void **)&unk), E_NOINTERFACE);
    CHECK(unk == NULL);
    ps = NULL;
    CHECK_HR(IClassFactory_CreateInstance(cf, NULL, &IID_IKsPropertySet_, (void **)&ps), S_OK);
    IClassFactory_Release(cf);
    return ps;
}

static int penum_calls, penum_stop_after, penum_render, penum_capture;
static GUID penum_first;
static BOOL CALLBACK penum_w(PDSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W_DATA d, void *ctx)
{
    CHECK(ctx == (void *)0x5678);
    CHECK(d->Type == DIRECTSOUNDDEVICE_TYPE_WDM);
    CHECK(d->Description && d->Module && d->Interface && !wcsncmp(d->Interface, L"\\\\?\\SWD#MMDEVAPI#", 17));
    if (d->DataFlow == DIRECTSOUNDDEVICE_DATAFLOW_RENDER) { CHECK(!penum_capture); if (!penum_render++) penum_first = d->DeviceId; }
    else penum_capture++;
    return ++penum_calls != penum_stop_after;
}
static BOOL CALLBACK penum_a(PDSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_A_DATA d, void *ctx)
{
    (void)ctx;
    CHECK(d->Description && d->Module && d->Interface && !strncmp(d->Interface, "\\\\?\\SWD#MMDEVAPI#", 17));
    penum_calls++;
    return TRUE;
}
static BOOL CALLBACK penum_1(PDSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_1_DATA d, void *ctx)
{
    (void)ctx;
    CHECK(d->DescriptionW[0] && d->DescriptionA[0] && d->ModuleW[0] == '{');
    penum_calls++;
    return TRUE;
}

static void test_private(void)
{
    IKsPropertySet *ps = private_props();
    ULONG support = 0xdead, ret;
    if (!ps) return;
    /* QuerySupport: the eight device properties, read only */
    CHECK_HR(IKsPropertySet_QuerySupport(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W, NULL), E_POINTER);
    CHECK_HR(IKsPropertySet_QuerySupport(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W, &support), S_OK);
    CHECK(support == KSPROPERTY_SUPPORT_GET);
    CHECK_HR(IKsPropertySet_QuerySupport(ps, &DSPROPSETID_DirectSoundDevice, 0, &support), E_PROP_ID_UNSUPPORTED_);
    CHECK_HR(IKsPropertySet_QuerySupport(ps, &DSPROPSETID_DirectSoundDevice, 9, &support), E_PROP_ID_UNSUPPORTED_);
    CHECK_HR(IKsPropertySet_QuerySupport(ps, &DSPROPSETID_EAX20_ListenerProperties_, 1, &support), E_PROP_ID_UNSUPPORTED_);
    CHECK_HR(IKsPropertySet_Set(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W, NULL, 0, &support, sizeof support), E_PROP_ID_UNSUPPORTED_);

    /* DESCRIPTION_W: GUID_NULL is the default playback device, the strings stay with the property set */
    DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W_DATA dw;
    memset(&dw, 0, sizeof dw);
    ret = 0;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W, NULL, 0, &dw, sizeof dw - 1, &ret), E_INVALIDARG);
    CHECK(ret == sizeof dw);   /* the size it needs */
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W, NULL, 0, NULL, sizeof dw, &ret), E_INVALIDARG);
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_EAX20_ListenerProperties_, 1, NULL, 0, &dw, sizeof dw, &ret), E_PROP_ID_UNSUPPORTED_);
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W, NULL, 0, &dw, sizeof dw, &ret), S_OK);
    CHECK(ret == sizeof dw);
    CHECK(dw.Type == DIRECTSOUNDDEVICE_TYPE_WDM && dw.DataFlow == DIRECTSOUNDDEVICE_DATAFLOW_RENDER);
    CHECK(IsEqualGUID(&dw.DeviceId, &first_guid));
    CHECK(dw.WaveDeviceId == 0);
    CHECK(dw.Description && dw.Description[0] && dw.Module && dw.Module[0] == '{');
    CHECK(dw.Interface && !wcsncmp(dw.Interface, L"\\\\?\\SWD#MMDEVAPI#{", 18));
    WCHAR *desc_w = dw.Description;
    /* the same device by its GUID and by DSDEVID_DefaultPlayback; an unknown GUID is not a device */
    memset(&dw, 0, sizeof dw);
    dw.DeviceId = DSDEVID_DefaultPlayback;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W, NULL, 0, &dw, sizeof dw, NULL), S_OK);
    CHECK(IsEqualGUID(&dw.DeviceId, &first_guid));
    CHECK(dw.Description == desc_w);   /* the same string again, not another copy per call */
    GUID bogus = { 0xDEADBEEF, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    dw.DeviceId = bogus;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W, NULL, 0, &dw, sizeof dw, NULL), E_PROP_ID_UNSUPPORTED_);
    dw.DeviceId = DSDEVID_DefaultCapture;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_W, NULL, 0, &dw, sizeof dw, NULL),
             devices_mode ? S_OK : E_PROP_ID_UNSUPPORTED_);   /* the null endpoint has no capture device */

    /* DESCRIPTION_A and DESCRIPTION_1: the same device, narrow and inline strings */
    DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_A_DATA da;
    memset(&da, 0, sizeof da);
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_A, NULL, 0, &da, sizeof da, &ret), S_OK);
    CHECK(ret == sizeof da && IsEqualGUID(&da.DeviceId, &first_guid) && da.DataFlow == DIRECTSOUNDDEVICE_DATAFLOW_RENDER);
    CHECK(da.Description && !strcmp(da.Description, first_desc) && da.Module && !strcmp(da.Module, dev_module));
    CHECK(da.Interface && !strncmp(da.Interface, "\\\\?\\SWD#MMDEVAPI#{", 18));
    DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_1_DATA d1;
    memset(&d1, 0xcc, sizeof d1);
    d1.DeviceId = GUID_NULL;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_1, NULL, 0, &d1, sizeof d1 - 1, &ret), E_INVALIDARG);
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_DESCRIPTION_1, NULL, 0, &d1, sizeof d1, &ret), S_OK);
    CHECK(IsEqualGUID(&d1.DeviceId, &first_guid) && !strcmp(d1.DescriptionA, first_desc) && !strcmp(d1.ModuleA, dev_module));
    CHECK(!lstrcmpW(d1.DescriptionW, desc_w) && d1.Type == DIRECTSOUNDDEVICE_TYPE_WDM && d1.WaveDeviceId == 0);

    /* WAVEDEVICEMAPPING_A/W: a waveOut device name (the 31 characters of WAVEOUTCAPS) -> its GUID */
    WAVEOUTCAPSW wc;
    WAVEOUTCAPSA wca;
    CHECK(waveOutGetDevCapsW(0, &wc, sizeof wc) == MMSYSERR_NOERROR);
    CHECK(waveOutGetDevCapsA(0, &wca, sizeof wca) == MMSYSERR_NOERROR);
    DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_W_DATA mw;
    memset(&mw, 0, sizeof mw);
    mw.DeviceName = wc.szPname; mw.DataFlow = DIRECTSOUNDDEVICE_DATAFLOW_RENDER;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_W, NULL, 0, &mw, sizeof mw, &ret), S_OK);
    CHECK(ret == sizeof mw && IsEqualGUID(&mw.DeviceId, &first_guid));
    mw.DeviceId = GUID_NULL;
    mw.DeviceName = desc_w;   /* the full name works too */
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_W, NULL, 0, &mw, sizeof mw, NULL), S_OK);
    CHECK(IsEqualGUID(&mw.DeviceId, &first_guid));
    mw.DeviceId = GUID_NULL;
    mw.DataFlow = DIRECTSOUNDDEVICE_DATAFLOW_CAPTURE;   /* a render device is not a capture device */
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_W, NULL, 0, &mw, sizeof mw, NULL), DSERR_INVALIDPARAM);
    CHECK(IsEqualGUID(&mw.DeviceId, &GUID_NULL));
    mw.DataFlow = 7;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_W, NULL, 0, &mw, sizeof mw, NULL), DSERR_INVALIDPARAM);
    mw.DataFlow = DIRECTSOUNDDEVICE_DATAFLOW_RENDER;
    mw.DeviceName = (WCHAR *)L"No such device";
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_W, NULL, 0, &mw, sizeof mw, NULL), DSERR_INVALIDPARAM);
    mw.DeviceName = NULL;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_W, NULL, 0, &mw, sizeof mw, NULL), DSERR_INVALIDPARAM);
    DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_A_DATA ma;
    memset(&ma, 0, sizeof ma);
    ma.DeviceName = wca.szPname; ma.DataFlow = DIRECTSOUNDDEVICE_DATAFLOW_RENDER;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_A, NULL, 0, &ma, sizeof ma - 1, &ret), E_INVALIDARG);
    CHECK(ret == sizeof ma);
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_A, NULL, 0, &ma, sizeof ma, NULL), S_OK);
    CHECK(IsEqualGUID(&ma.DeviceId, &first_guid));
    ma.DeviceName = NULL;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_WAVEDEVICEMAPPING_A, NULL, 0, &ma, sizeof ma, NULL), DSERR_INVALIDPARAM);

    /* ENUMERATE_W/A/1: render devices first, then capture; FALSE from the callback stops */
    DSPROPERTY_DIRECTSOUNDDEVICE_ENUMERATE_W_DATA ew = { NULL, (void *)0x5678 };
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_ENUMERATE_W, NULL, 0, &ew, sizeof ew, NULL), E_INVALIDARG);
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_ENUMERATE_W, NULL, 0, &ew, sizeof ew - 1, NULL), E_INVALIDARG);
    ew.Callback = penum_w;
    penum_calls = penum_render = penum_capture = 0; penum_stop_after = -1;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_ENUMERATE_W, NULL, 0, &ew, sizeof ew, NULL), S_OK);
    CHECK(penum_render >= 1 && IsEqualGUID(&penum_first, &first_guid));
    CHECK(devices_mode ? penum_capture >= 1 : penum_capture == 0);
    int all = penum_calls;
    penum_calls = penum_render = penum_capture = 0; penum_stop_after = 1;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_ENUMERATE_W, NULL, 0, &ew, sizeof ew, NULL), S_OK);
    CHECK(penum_calls == 1);
    DSPROPERTY_DIRECTSOUNDDEVICE_ENUMERATE_A_DATA ea = { penum_a, NULL };
    penum_calls = 0;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_ENUMERATE_A, NULL, 0, &ea, sizeof ea, NULL), S_OK);
    CHECK(penum_calls == all);
    DSPROPERTY_DIRECTSOUNDDEVICE_ENUMERATE_1_DATA e1 = { penum_1, NULL };
    penum_calls = 0;
    CHECK_HR(IKsPropertySet_Get(ps, &DSPROPSETID_DirectSoundDevice, DSPROPERTY_DIRECTSOUNDDEVICE_ENUMERATE_1, NULL, 0, &e1, sizeof e1, NULL), S_OK);
    CHECK(penum_calls == all);
    CHECK(IKsPropertySet_Release(ps) == 0);
}

/* reference counting as dsound does it (Wine's Windows-verified dsound8.c/duplex.c): IDirectSound and
 * IDirectSound8 share a count, IUnknown has its own, the object lives while either has references
 * (bug: one count for all, so the IUnknown AddRef after QueryInterface said 3 instead of 2) */
typedef struct { IDirectSound8 *ds; volatile LONG go; volatile LONG bad; } RelCtx;
static DWORD WINAPI rel_hammer(void *arg)
{
    RelCtx *c = (RelCtx *)arg;
    while (!c->go) SwitchToThread();
    for (int i = 0; i < 150; i++) {
        ULONG r = IDirectSound8_Release(c->ds);
        if (r > 300) InterlockedIncrement(&c->bad);   /* UINT32_MAX underflow check */
    }
    return 0;
}
static void test_refcount(void)
{
    IDirectSound8 *ds8 = NULL;
    IDirectSound *ds = NULL;
    IUnknown *unk = NULL, *unk2 = NULL;
    DSCAPS caps = { sizeof caps };
    CHECK_HR(DirectSoundCreate8(NULL, &ds8, NULL), DS_OK);
    if (!ds8) return;
    CHECK_HR(IDirectSound8_QueryInterface(ds8, &IID_IUnknown, (void **)&unk), DS_OK);
    CHECK(unk && (void *)unk != (void *)ds8);
    CHECK(IDirectSound8_AddRef(ds8) == 2);
    CHECK(IUnknown_AddRef(unk) == 2);
    CHECK_HR(IDirectSound8_QueryInterface(ds8, &IID_IDirectSound, (void **)&ds), DS_OK);
    CHECK(IDirectSound_AddRef(ds) == 4);   /* IDirectSound and IDirectSound8 together */
    CHECK_HR(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&unk2), DS_OK);
    CHECK(unk2 == unk && IUnknown_Release(unk2) == 2);
    CHECK(IDirectSound_Release(ds) == 3);
    CHECK(IDirectSound_Release(ds) == 2);
    CHECK(IDirectSound8_Release(ds8) == 1);
    CHECK(IDirectSound8_Release(ds8) == 0);
    CHECK(IDirectSound8_Release(ds8) == 0);   /* past zero: no effect, the object is still alive through IUnknown */
    CHECK_HR(IUnknown_QueryInterface(unk, &IID_IDirectSound8, (void **)&ds8), DS_OK);
    CHECK(ds8 && IDirectSound8_GetCaps(ds8, &caps) == DS_OK);
    CHECK(IDirectSound8_Release(ds8) == 0);
    CHECK(IUnknown_Release(unk) == 1);
    CHECK(IUnknown_Release(unk) == 0);   /* the last interface: the object goes */

    /* Concurrent Release() on IDirectSound8 while IUnknown holds the object: atomic CAS prevents underflow */
    {
        IDirectSound8 *rds = NULL;
        IUnknown *runk = NULL;
        CHECK_HR(DirectSoundCreate8(NULL, &rds, NULL), DS_OK);
        if (rds) {
            CHECK_HR(IDirectSound8_QueryInterface(rds, &IID_IUnknown, (void **)&runk), DS_OK);
            for (int k = 0; k < 199; k++) IDirectSound8_AddRef(rds);   /* total 200 refs on rds */
            RelCtx rctx = { rds, 0, 0 };
            HANDLE th[2];
            for (int t = 0; t < 2; t++) th[t] = CreateThread(NULL, 0, rel_hammer, &rctx, 0, NULL);
            rctx.go = 1;
            WaitForMultipleObjects(2, th, TRUE, 5000);
            CloseHandle(th[0]); CloseHandle(th[1]);
            CHECK(rctx.bad == 0);
            CHECK(IDirectSound8_Release(rds) == 0);
            if (runk) CHECK(IUnknown_Release(runk) == 0);
        }
    }
    /* DirectSoundCapture (created without a device: its counts work all the same) */
    IDirectSoundCapture *c = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_DirectSoundCapture, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSoundCapture, (void **)&c), S_OK);
    if (c) {
        CHECK_HR(IDirectSoundCapture_QueryInterface(c, &IID_IUnknown, NULL), E_POINTER);
        CHECK_HR(IDirectSoundCapture_QueryInterface(c, &IID_IUnknown, (void **)&unk), S_OK);
        CHECK(IUnknown_AddRef(unk) == 2 && IDirectSoundCapture_AddRef(c) == 2);
        CHECK(IUnknown_Release(unk) == 1 && IUnknown_Release(unk) == 0);
        CHECK(IDirectSoundCapture_Release(c) == 1 && IDirectSoundCapture_Release(c) == 0);
    }

    /* full duplex: IUnknown and IDirectSoundFullDuplex counted apart */
    IDirectSoundFullDuplex *fd = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_DirectSoundFullDuplex, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSoundFullDuplex, (void **)&fd), S_OK);
    if (fd) {
        CHECK_HR(IDirectSoundFullDuplex_QueryInterface(fd, &IID_IUnknown, (void **)&unk), S_OK);
        CHECK(IDirectSoundFullDuplex_AddRef(fd) == 2);
        CHECK(IUnknown_AddRef(unk) == 2);
        CHECK(IDirectSoundFullDuplex_Release(fd) == 1 && IDirectSoundFullDuplex_Release(fd) == 0);
        CHECK_HR(IUnknown_QueryInterface(unk, &IID_IDirectSoundFullDuplex, (void **)&fd), S_OK);
        CHECK(fd && IDirectSoundFullDuplex_Release(fd) == 0);
        CHECK(IUnknown_Release(unk) == 1 && IUnknown_Release(unk) == 0);
    }
}

static void test_create(void)
{
    IDirectSound *ds7 = (IDirectSound *)1;
    IDirectSound8 *ds8 = (IDirectSound8 *)1;
    IUnknown *unk;
    CHECK_HR(DirectSoundCreate(NULL, NULL, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(DirectSoundCreate8(NULL, NULL, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(DirectSoundCreate8(NULL, &ds8, (IUnknown *)&ds8), DSERR_NOAGGREGATION);
    CHECK(ds8 == NULL);
    CHECK_HR(DirectSoundCreate8(&DSDEVID_DefaultVoiceCapture, &ds8, NULL), DSERR_NODRIVER);
    CHECK_HR(DirectSoundCreate8(&DSDEVID_DefaultCapture, &ds8, NULL), DSERR_NODRIVER);
    GUID bogus = { 0xDEADBEEF, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    CHECK_HR(DirectSoundCreate8(&bogus, &ds8, NULL), DSERR_NODRIVER);   /* no such device */
    CHECK(ds8 == NULL);
    CHECK_HR(DirectSoundCreate8(&first_guid, &ds8, NULL), DS_OK);
    if (ds8) IDirectSound8_Release(ds8);
    CHECK_HR(DirectSoundCreate8(&DSDEVID_DefaultPlayback, &ds8, NULL), DS_OK);
    if (ds8) IDirectSound8_Release(ds8);
    CHECK_HR(DirectSoundCreate(NULL, &ds7, NULL), DS_OK);
    if (ds7) {
        CHECK_HR(IDirectSound_QueryInterface(ds7, &IID_IDirectSound8, (void **)&unk), E_NOINTERFACE);   /* DirectSound 7 object */
        CHECK_HR(IDirectSound_QueryInterface(ds7, &IID_IUnknown, (void **)&unk), DS_OK);
        IUnknown_Release(unk);
        CHECK_HR(IDirectSound_Initialize(ds7, NULL), DSERR_ALREADYINITIALIZED);
        CHECK(IDirectSound_Release(ds7) == 0);
    }

    /* COM activation: uninitialized until Initialize */
    CHECK_HR(CoCreateInstance(&CLSID_DirectSound, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSound8, (void **)&ds8), E_NOINTERFACE);
    CHECK_HR(CoCreateInstance(&CLSID_DirectSound8, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSound8, (void **)&ds8), S_OK);
    if (ds8) {
        DSCAPS caps = { sizeof caps };
        DWORD cfg;
        IDirectSoundBuffer *b;
        DSBUFFERDESC d = { sizeof d, DSBCAPS_PRIMARYBUFFER };
        CHECK_HR(IDirectSound8_GetCaps(ds8, &caps), DSERR_UNINITIALIZED);
        CHECK_HR(IDirectSound8_CreateSoundBuffer(ds8, &d, &b, NULL), DSERR_UNINITIALIZED);
        CHECK_HR(IDirectSound8_Compact(ds8), DSERR_UNINITIALIZED);
        CHECK_HR(IDirectSound8_GetSpeakerConfig(ds8, &cfg), DSERR_UNINITIALIZED);
        CHECK_HR(IDirectSound8_SetCooperativeLevel(ds8, hwnd, DSSCL_PRIORITY), DSERR_UNINITIALIZED);
        CHECK_HR(IDirectSound8_VerifyCertification(ds8, &cfg), DSERR_UNINITIALIZED);
        CHECK_HR(IDirectSound8_Initialize(ds8, &bogus), DSERR_NODRIVER);
        CHECK_HR(IDirectSound8_Initialize(ds8, NULL), DS_OK);
        CHECK_HR(IDirectSound8_Initialize(ds8, NULL), DSERR_ALREADYINITIALIZED);
        CHECK_HR(IDirectSound8_GetCaps(ds8, &caps), DS_OK);
        CHECK(IDirectSound8_Release(ds8) == 0);
    }
    /* the class object through dsound's DllGetClassObject */
    typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
    gco_t gco = (gco_t)GetProcAddress(GetModuleHandleA("dsound.dll"), "DllGetClassObject");
    IClassFactory *cf = NULL;
    CHECK(gco && gco(&CLSID_DirectSound8, &IID_IClassFactory, (void **)&cf) == S_OK && cf);
    if (cf) {
        /* a NULL result pointer: DSERR_INVALIDPARAM (Wine's propset.c; bug: E_POINTER) */
        CHECK_HR(IClassFactory_CreateInstance(cf, NULL, &IID_IDirectSound8, NULL), DSERR_INVALIDPARAM);
        CHECK_HR(IClassFactory_CreateInstance(cf, NULL, &IID_IDirectSound8, (void **)&ds8), S_OK);
        if (ds8) IDirectSound8_Release(ds8);
        IClassFactory_Release(cf);
    }
}

static void test_device(IDirectSound8 *ds)
{
    DSCAPS caps;
    DWORD cfg, cert = 7;
    CHECK_HR(IDirectSound8_GetCaps(ds, NULL), DSERR_INVALIDPARAM);
    memset(&caps, 0, sizeof caps);
    CHECK_HR(IDirectSound8_GetCaps(ds, &caps), DSERR_INVALIDPARAM);   /* dwSize 0 */
    caps.dwSize = sizeof caps;
    CHECK_HR(IDirectSound8_GetCaps(ds, &caps), DS_OK);
    CHECK((caps.dwFlags & (DSCAPS_PRIMARY16BIT | DSCAPS_SECONDARY16BIT | DSCAPS_CONTINUOUSRATE | DSCAPS_CERTIFIED)) ==
          (DSCAPS_PRIMARY16BIT | DSCAPS_SECONDARY16BIT | DSCAPS_CONTINUOUSRATE | DSCAPS_CERTIFIED));
    CHECK(!(caps.dwFlags & DSCAPS_EMULDRIVER));
    CHECK(caps.dwMinSecondarySampleRate == DSBFREQUENCY_MIN && caps.dwMaxSecondarySampleRate == DSBFREQUENCY_MAX);
    CHECK(caps.dwPrimaryBuffers == 1 && caps.dwFreeHw3DAllBuffers == 0 && caps.dwMaxHw3DAllBuffers == 0);
    CHECK_HR(IDirectSound8_Compact(ds), DSERR_PRIOLEVELNEEDED);
    CHECK_HR(IDirectSound8_SetCooperativeLevel(ds, hwnd, 0), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound8_SetCooperativeLevel(ds, hwnd, 5), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound8_SetCooperativeLevel(ds, hwnd, DSSCL_PRIORITY), DS_OK);
    CHECK_HR(IDirectSound8_Compact(ds), DS_OK);
    CHECK_HR(IDirectSound8_GetSpeakerConfig(ds, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound8_GetSpeakerConfig(ds, &cfg), DS_OK);
    if (!devices_mode) CHECK(cfg == DSSPEAKER_COMBINED(DSSPEAKER_STEREO, DSSPEAKER_GEOMETRY_WIDE));   /* the null endpoint is stereo */
    CHECK_HR(IDirectSound8_SetSpeakerConfig(ds, DSSPEAKER_COMBINED(DSSPEAKER_STEREO, DSSPEAKER_GEOMETRY_NARROW)), DS_OK);
    CHECK_HR(IDirectSound8_VerifyCertification(ds, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound8_VerifyCertification(ds, &cert), DS_OK);
    CHECK(cert == DS_CERTIFIED);
    CHECK_HR(IDirectSound8_SetCooperativeLevel(ds, hwnd, DSSCL_NORMAL), DS_OK);
    CHECK_HR(IDirectSound8_Compact(ds), DSERR_PRIOLEVELNEEDED);
}

/* ------------------------------------------------------------------ CreateSoundBuffer */

static void test_create_buffer(IDirectSound8 *ds, IDirectSound *ds7)
{
    IDirectSoundBuffer *b = (IDirectSoundBuffer *)1;
    WAVEFORMATEX w;
    WAVEFORMATEXTENSIBLE x;
    DSBUFFERDESC d;
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 2);
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, NULL, &b, NULL), DSERR_INVALIDPARAM);
    memset(&d, 0, sizeof d);
    d.dwBufferBytes = 4096; d.lpwfxFormat = &w;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);   /* dwSize 0 */
    d.dwSize = sizeof d;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, NULL, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, (IUnknown *)ds), DSERR_NOAGGREGATION);
    CHECK(b == NULL);
    d.dwSize = sizeof(DSBUFFERDESC1);   /* the DirectX 6 description works too */
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DS_OK);
    if (b) IDirectSoundBuffer_Release(b);
    d.dwSize = sizeof d;
    d.lpwfxFormat = NULL;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);   /* secondary needs a format */
    d.lpwfxFormat = &w;
    d.dwBufferBytes = 3;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);   /* below DSBSIZE_MIN */
    d.dwBufferBytes = DSBSIZE_MAX + 1;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);
    d.dwBufferBytes = 4097;   /* rounded up to whole frames */
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DS_OK);
    if (b) {
        DSBCAPS c = { sizeof c };
        CHECK_HR(IDirectSoundBuffer_GetCaps(b, &c), DS_OK);
        CHECK(c.dwBufferBytes == 4100);
        IDirectSoundBuffer_Release(b);
    }
    d.dwBufferBytes = 4096;
    /* formats */
    static const struct { WORD tag, bits, ch, align_delta; DWORD rate; HRESULT want; } fmts[] = {
        { WAVE_FORMAT_PCM, 16, 0, 0, 44100, DSERR_INVALIDPARAM },
        { WAVE_FORMAT_PCM, 0, 2, 0, 44100, DSERR_INVALIDPARAM },
        { WAVE_FORMAT_PCM, 12, 2, 0, 44100, DSERR_INVALIDPARAM },
        { WAVE_FORMAT_PCM, 16, 2, 0, 0, DSERR_INVALIDPARAM },
        { WAVE_FORMAT_PCM, 16, 2, 1, 44100, DSERR_INVALIDPARAM },
        { WAVE_FORMAT_PCM, 16, 4, 0, 44100, DSERR_INVALIDPARAM },   /* more than two channels need WAVEFORMATEXTENSIBLE */
        { WAVE_FORMAT_IEEE_FLOAT, 16, 2, 0, 44100, DSERR_INVALIDPARAM },
        { WAVE_FORMAT_ALAW, 8, 1, 0, 8000, DSERR_BADFORMAT },
        { WAVE_FORMAT_PCM, 8, 1, 0, 8000, DS_OK }, { WAVE_FORMAT_PCM, 24, 2, 0, 96000, DS_OK },
        { WAVE_FORMAT_PCM, 32, 1, 0, 22050, DS_OK }, { WAVE_FORMAT_IEEE_FLOAT, 32, 2, 0, 48000, DS_OK },
    };
    for (unsigned i = 0; i < sizeof fmts / sizeof *fmts; i++) {
        make_wfx(&w, fmts[i].tag, fmts[i].rate, fmts[i].bits, fmts[i].ch);
        w.nBlockAlign += fmts[i].align_delta;
        HRESULT hr = IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL);
        if (hr != fmts[i].want) { printf("FAIL format %u: 0x%08lx\n", i, (unsigned long)hr); fails++; }
        if (hr == DS_OK) IDirectSoundBuffer_Release(b);
    }
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 2);
    w.nAvgBytesPerSec += 1;   /* not checked */
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DS_OK);
    if (b) {
        WAVEFORMATEX got;
        CHECK_HR(IDirectSoundBuffer_GetFormat(b, &got, sizeof got, NULL), DS_OK);
        CHECK(got.nAvgBytesPerSec == 44100 * 4 + 1 && got.nBlockAlign == 4 && got.cbSize == 0);
        IDirectSoundBuffer_Release(b);
    }
    /* WAVEFORMATEXTENSIBLE */
    memset(&x, 0, sizeof x);
    make_wfx(&x.Format, WAVE_FORMAT_EXTENSIBLE, 44100, 16, 6);
    x.Format.cbSize = 22; x.Samples.wValidBitsPerSample = 0; x.dwChannelMask = KSAUDIO_SPEAKER_5POINT1; x.SubFormat = KSDATAFORMAT_SUBTYPE_PCM_;
    d.lpwfxFormat = &x.Format;
    d.dwBufferBytes = 12 * 100;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DS_OK);
    if (b) {
        WAVEFORMATEXTENSIBLE got;
        DWORD n = 0;
        CHECK_HR(IDirectSoundBuffer_GetFormat(b, NULL, 0, &n), DS_OK);
        CHECK(n == sizeof(WAVEFORMATEXTENSIBLE));
        CHECK_HR(IDirectSoundBuffer_GetFormat(b, &got.Format, sizeof got, &n), DS_OK);
        CHECK(got.Samples.wValidBitsPerSample == 16);   /* 0 reads back filled in (Vista+) */
        CHECK(got.dwChannelMask == KSAUDIO_SPEAKER_5POINT1 && IsEqualGUID(&got.SubFormat, &KSDATAFORMAT_SUBTYPE_PCM_));
        IDirectSoundBuffer_Release(b);
    }
    x.Format.cbSize = 21;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);
    x.Format.cbSize = 22;
    x.Samples.wValidBitsPerSample = 17;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);
    x.Samples.wValidBitsPerSample = 16;
    x.SubFormat = GUID_NULL;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);
    x.SubFormat = KSDATAFORMAT_SUBTYPE_PCM_;
    x.Format.cbSize = 23;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_CONTROLUNAVAIL);
    x.Format.cbSize = 22;

    /* control combinations */
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 16, 2);
    d.lpwfxFormat = &w;
    d.dwBufferBytes = 22050 * 4;
    d.dwFlags = DSBCAPS_CTRL3D;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);   /* 3D needs mono (DirectSound 8) */
    if (ds7) {
        CHECK_HR(IDirectSound_CreateSoundBuffer(ds7, &d, &b, NULL), DS_OK);   /* DirectSound 7 accepts it */
        if (b) IDirectSoundBuffer_Release(b);
    }
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 16, 1);
    d.dwFlags = DSBCAPS_CTRL3D | DSBCAPS_CTRLPAN;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);
    d.dwFlags = DSBCAPS_CTRL3D;
    d.guid3DAlgorithm = DS3DALG_HRTF_FULL;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DS_NO_VIRTUALIZATION);   /* created, with plain panning */
    CHECK(b != NULL);
    if (b) IDirectSoundBuffer_Release(b);
    d.guid3DAlgorithm = DS3DALG_NO_VIRTUALIZATION;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DS_OK);
    if (b) IDirectSoundBuffer_Release(b);
    d.guid3DAlgorithm = GUID_NULL;
    d.dwFlags = DSBCAPS_LOCHARDWARE;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_UNSUPPORTED);   /* no hardware buffers since Vista */
    d.dwFlags = DSBCAPS_LOCHARDWARE | DSBCAPS_LOCSOFTWARE;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);
    d.dwFlags = DSBCAPS_LOCDEFER | DSBCAPS_LOCSOFTWARE;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_INVALIDPARAM);
    d.dwFlags = DSBCAPS_CTRLFX;
    d.dwBufferBytes = w.nAvgBytesPerSec / 10;   /* 100 ms: effects need DSBSIZE_FX_MIN (150 ms) */
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DSERR_BUFFERTOOSMALL);
    d.dwBufferBytes = w.nAvgBytesPerSec / 5;
    if (ds7) CHECK_HR(IDirectSound_CreateSoundBuffer(ds7, &d, &b, NULL), DSERR_DS8_REQUIRED);
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL), DS_OK);
    if (b) IDirectSoundBuffer_Release(b);
}

/* ------------------------------------------------------------------ the primary buffer */

static void test_primary(IDirectSound8 *ds)
{
    IDirectSoundBuffer *p = NULL, *p2 = NULL, *dup = (IDirectSoundBuffer *)1;
    DSBUFFERDESC d = { sizeof d, DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLPAN };
    WAVEFORMATEX w, got;
    void *ptr;
    DWORD n, s;
    LONG v;
    make_wfx(&w, WAVE_FORMAT_PCM, 11025, 8, 2);
    d.lpwfxFormat = &w;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &p, NULL), DSERR_INVALIDPARAM);   /* no format for the primary */
    d.lpwfxFormat = NULL;
    d.dwFlags |= DSBCAPS_CTRLFX;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &p, NULL), DSERR_INVALIDPARAM);
    d.dwFlags &= ~DSBCAPS_CTRLFX;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &p, NULL), DS_OK);
    if (!p) return;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &p2, NULL), DS_OK);
    CHECK(p2 == p);   /* there is one primary buffer */
    CHECK(IDirectSoundBuffer_Release(p2) == 1);
    CHECK_HR(IDirectSound8_DuplicateSoundBuffer(ds, p, &dup), DSERR_INVALIDCALL);
    CHECK(dup == NULL);
    CHECK_HR(IDirectSoundBuffer_QueryInterface(p, &IID_IDirectSoundBuffer8, &ptr), E_NOINTERFACE);
    CHECK_HR(IDirectSoundBuffer_QueryInterface(p, &IID_IDirectSoundNotify, &ptr), E_NOINTERFACE);
    CHECK_HR(IDirectSoundBuffer_QueryInterface(p, &IID_IDirectSound3DListener, &ptr), E_NOINTERFACE);   /* no DSBCAPS_CTRL3D */
    CHECK_HR(IDirectSoundBuffer_QueryInterface(p, &IID_IDirectSound3DBuffer, &ptr), E_NOINTERFACE);
    /* format: Windows starts at 22.05 kHz 8-bit stereo; only DSSCL_PRIORITY and above may set it */
    CHECK_HR(IDirectSoundBuffer_GetFormat(p, NULL, 0, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_GetFormat(p, &got, 4, &n), DSERR_INVALIDPARAM);   /* too small */
    CHECK_HR(IDirectSoundBuffer_GetFormat(p, &got, sizeof got, &n), DS_OK);
    CHECK(n == sizeof got && got.wFormatTag == WAVE_FORMAT_PCM && got.nSamplesPerSec == 22050 && got.wBitsPerSample == 8 && got.nChannels == 2);
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 2);
    CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w), DSERR_PRIOLEVELNEEDED);
    CHECK_HR(IDirectSound8_SetCooperativeLevel(ds, hwnd, DSSCL_PRIORITY), DS_OK);
    CHECK_HR(IDirectSoundBuffer_SetFormat(p, NULL), DSERR_INVALIDPARAM);
    w.nBlockAlign = 3;
    CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w), DSERR_INVALIDPARAM);
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 4);
    CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w), DSERR_ALLOCATED);   /* Windows' answer for 4-channel WAVEFORMATEX */
    make_wfx(&w, WAVE_FORMAT_ALAW, 44100, 16, 2);
    CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w), DS_OK);   /* recorded only */
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 2);
    CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetFormat(p, &got, sizeof got, NULL), DS_OK);
    CHECK(got.nSamplesPerSec == 44100 && got.wBitsPerSample == 16);
    /* controls */
    CHECK_HR(IDirectSoundBuffer_GetVolume(p, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_GetVolume(p, &v), DS_OK);
    CHECK(v == 0);
    CHECK_HR(IDirectSoundBuffer_SetVolume(p, 1), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetVolume(p, -600), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetVolume(p, &v), DS_OK);
    CHECK(v == -600);
    CHECK_HR(IDirectSoundBuffer_SetVolume(p, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_SetPan(p, 10001), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetPan(p, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_SetFrequency(p, 22050), DSERR_CONTROLUNAVAIL);
    CHECK_HR(IDirectSoundBuffer_GetFrequency(p, &n), DSERR_CONTROLUNAVAIL);   /* no DSBCAPS_CTRLFREQUENCY */
    CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(p, 0), DSERR_INVALIDCALL);
    CHECK_HR(IDirectSoundBuffer_Initialize(p, (IDirectSound *)ds, &d), DSERR_ALREADYINITIALIZED);
    /* the application may write it only with DSSCL_WRITEPRIMARY */
    CHECK_HR(IDirectSoundBuffer_Lock(p, 0, 4, &ptr, &n, NULL, NULL, 0), DSERR_PRIOLEVELNEEDED);
    CHECK_HR(IDirectSoundBuffer_Play(p, 0, 0, 0), DSERR_INVALIDPARAM);   /* the primary buffer only loops */
    CHECK_HR(IDirectSoundBuffer_Play(p, 0, 0, DSBPLAY_LOOPING), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetStatus(p, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_GetStatus(p, &s), DS_OK);
    CHECK(s == (DSBSTATUS_PLAYING | DSBSTATUS_LOOPING));
    CHECK_HR(IDirectSoundBuffer_Stop(p), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetStatus(p, &s), DS_OK);
    CHECK(s == 0);
    DSBCAPS c = { 4 };
    CHECK_HR(IDirectSoundBuffer_GetCaps(p, &c), DSERR_INVALIDPARAM);
    c.dwSize = sizeof c;
    CHECK_HR(IDirectSoundBuffer_GetCaps(p, &c), DS_OK);
    CHECK((c.dwFlags & DSBCAPS_PRIMARYBUFFER) && (c.dwFlags & DSBCAPS_LOCSOFTWARE) && c.dwBufferBytes > 0);
    CHECK(IDirectSoundBuffer_Release(p) == 0);
    CHECK(IDirectSoundBuffer_Release(p) == 0);   /* the count stops at 0: the device owns it */
    CHECK_HR(IDirectSound8_SetCooperativeLevel(ds, hwnd, DSSCL_NORMAL), DS_OK);
}

/* ------------------------------------------------------------------ secondary buffer methods */

static void test_buffer_methods(IDirectSound8 *ds)
{
    IDirectSoundBuffer *b, *nv;
    IDirectSoundBuffer8 *b8 = NULL;
    WAVEFORMATEX w, got;
    DWORD n, f, s;
    LONG v;
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 16, 1);
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLPAN | DSBCAPS_CTRLFREQUENCY, &w, 22050, &b), DS_OK);
    CHECK_HR(create_buf(ds, 0, &w, 22050, &nv), DS_OK);
    if (!b || !nv) return;
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&b8), DS_OK);
    if (b8) IDirectSoundBuffer8_Release(b8);
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer, NULL), E_INVALIDARG);
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&b8), E_NOINTERFACE);   /* no DSBCAPS_CTRLPOSITIONNOTIFY */
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSound3DBuffer, (void **)&b8), E_NOINTERFACE);
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSound3DListener, (void **)&b8), E_NOINTERFACE);
    /* GetCaps */
    DSBCAPS c = { sizeof c - 1 };
    CHECK_HR(IDirectSoundBuffer_GetCaps(b, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_GetCaps(b, &c), DSERR_INVALIDPARAM);
    c.dwSize = sizeof c;
    CHECK_HR(IDirectSoundBuffer_GetCaps(b, &c), DS_OK);
    CHECK(c.dwFlags == (DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLPAN | DSBCAPS_CTRLFREQUENCY | DSBCAPS_LOCSOFTWARE) && c.dwBufferBytes == 22050);
    CHECK(c.dwUnlockTransferRate == 0 && c.dwPlayCpuOverhead == 0);
    /* GetFormat */
    CHECK_HR(IDirectSoundBuffer_GetFormat(b, NULL, 0, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_GetFormat(b, NULL, 0, &n), DS_OK);
    CHECK(n == sizeof(WAVEFORMATEX));
    CHECK_HR(IDirectSoundBuffer_GetFormat(b, &got, sizeof got - 1, &n), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_GetFormat(b, &got, sizeof got, &n), DS_OK);
    CHECK(!memcmp(&got, &w, sizeof w));
    CHECK_HR(IDirectSoundBuffer_SetFormat(b, &w), DSERR_INVALIDCALL);   /* secondary buffers keep their format */
    /* volume */
    CHECK_HR(IDirectSoundBuffer_GetVolume(nv, &v), DSERR_CONTROLUNAVAIL);
    CHECK_HR(IDirectSoundBuffer_SetVolume(nv, -100), DSERR_CONTROLUNAVAIL);
    CHECK_HR(IDirectSoundBuffer_GetVolume(b, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetVolume(b, DSBVOLUME_MIN - 1), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetVolume(b, DSBVOLUME_MAX + 1), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetVolume(b, -1234), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetVolume(b, &v), DS_OK);
    CHECK(v == -1234);
    /* pan */
    CHECK_HR(IDirectSoundBuffer_GetPan(nv, &v), DSERR_CONTROLUNAVAIL);
    CHECK_HR(IDirectSoundBuffer_SetPan(nv, 0), DSERR_CONTROLUNAVAIL);
    CHECK_HR(IDirectSoundBuffer_SetPan(nv, 10001), DSERR_INVALIDPARAM);   /* the range is checked first */
    CHECK_HR(IDirectSoundBuffer_GetPan(b, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetPan(b, -10001), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetPan(b, 2500), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetPan(b, &v), DS_OK);
    CHECK(v == 2500);
    /* frequency */
    CHECK_HR(IDirectSoundBuffer_GetFrequency(b, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_GetFrequency(nv, &f), DS_OK);   /* readable without the control */
    CHECK(f == 22050);
    CHECK_HR(IDirectSoundBuffer_SetFrequency(nv, 44100), DSERR_CONTROLUNAVAIL);
    CHECK_HR(IDirectSoundBuffer_SetFrequency(b, DSBFREQUENCY_MIN - 1), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetFrequency(b, DSBFREQUENCY_MAX + 1), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetFrequency(b, 44100), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetFrequency(b, &f), DS_OK);
    CHECK(f == 44100);
    CHECK_HR(IDirectSoundBuffer_SetFrequency(b, DSBFREQUENCY_ORIGINAL), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetFrequency(b, &f), DS_OK);
    CHECK(f == 22050);
    /* status and the rest */
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == 0);
    CHECK_HR(IDirectSoundBuffer_Initialize(b, (IDirectSound *)ds, NULL), DSERR_ALREADYINITIALIZED);
    CHECK_HR(IDirectSoundBuffer_Restore(b), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 1, 0), DSERR_INVALIDPARAM);   /* a priority needs DSBCAPS_LOCDEFER */
    CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(b, 22050), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(b, 1001), DS_OK);
    DWORD play = 1, write = 1;
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &play, &write), DS_OK);
    CHECK(play == 1000 && write == 1000);   /* aligned down to a frame; stopped: play == write */
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, NULL, NULL), DS_OK);
    /* IKsPropertySet: present, but no property sets (no EAX) */
    IKsPropertySet *ks = NULL;
    ULONG support = 7;
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IKsPropertySet_, (void **)&ks), DS_OK);
    if (ks) {
        CHECK_HR(IKsPropertySet_QuerySupport(ks, &DSPROPSETID_EAX20_ListenerProperties_, 0, &support), E_PROP_ID_UNSUPPORTED_);
        CHECK(support == 0);
        CHECK_HR(IKsPropertySet_Set(ks, &DSPROPSETID_EAX20_ListenerProperties_, 0, NULL, 0, &support, 4), E_PROP_ID_UNSUPPORTED_);
        CHECK(IKsPropertySet_Release(ks) == 0);   /* separate count per interface */
    }
    CHECK(IDirectSoundBuffer_Release(nv) == 0);
    CHECK(IDirectSoundBuffer_Release(b) == 0);
}

/* ------------------------------------------------------------------ Lock / Unlock */

static void test_lock(IDirectSound8 *ds)
{
    IDirectSoundBuffer *b;
    WAVEFORMATEX w;
    void *p1, *p2;
    DWORD n1, n2;
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 16, 2);
    CHECK_HR(create_buf(ds, 0, &w, 4000, &b), DS_OK);
    if (!b) return;
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 100, &p1, NULL, &p2, &n2, 0), DSERR_INVALIDPARAM);   /* Navyfield passes NULL */
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 100, NULL, &n1, &p2, &n2, 0), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_Lock(b, 4000, 0, &p1, &n1, NULL, NULL, DSBLOCK_ENTIREBUFFER), DSERR_INVALIDPARAM);   /* offset past the end */
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 4001, &p1, &n1, NULL, NULL, 0), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 0, &p1, &n1, &p2, &n2, DSBLOCK_ENTIREBUFFER), DS_OK);
    CHECK(p1 && n1 == 4000 && p2 == NULL && n2 == 0);
    BYTE *base = p1;
    memset(p1, 0x11, n1);
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, n1, NULL, 0), DS_OK);
    /* wrap-around: the second region starts at the beginning */
    CHECK_HR(IDirectSoundBuffer_Lock(b, 3992, 16, &p1, &n1, &p2, &n2, 0), DS_OK);
    CHECK(p1 == base + 3992 && n1 == 8 && p2 == base && n2 == 8);
    CHECK_HR(IDirectSoundBuffer_Unlock(b, &p1, n1, p2, n2), DSERR_INVALIDPARAM);   /* apps that pass &ptr */
    /* Windows ignores the sizes and unlocks the pieces whose start pointers it gets (Wine's
     * Windows-verified test_lock); bug: sizes were checked and nothing was tracked */
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, n1 + 1, p2, n2), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, n1, p2, n2), DSERR_INVALIDPARAM);   /* no longer locked */
    /* a locked piece cannot be locked again; outputs are cleared on failure */
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 0, &p1, &n1, NULL, NULL, DSBLOCK_ENTIREBUFFER), DS_OK);
    void *q1 = (void *)1, *q2 = (void *)1; DWORD m1 = 7, m2 = 7;
    CHECK_HR(IDirectSoundBuffer_Lock(b, 100, 10, &q1, &m1, &q2, &m2, 0), DSERR_INVALIDPARAM);
    CHECK(!q1 && !m1 && !q2 && !m2);
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, 0, NULL, 0), DS_OK);
    q1 = (void *)1;
    q2 = (void *)1; m2 = 7;
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 100, &q1, NULL, &q2, &m2, 0), DSERR_INVALIDPARAM);   /* size missing: only that pointer is cleared */
    CHECK(!q1 && q2 == (void *)1 && m2 == 7);
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 0, &p1, &n1, NULL, NULL, 0), DSERR_INVALIDPARAM);   /* nothing to lock */
    /* separate pieces lock independently; an invalid pointer stops Unlock after the valid ones before it */
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 1000, &p1, &n1, NULL, NULL, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Lock(b, 1000, 1000, &p2, &n2, NULL, NULL, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, 0, base + 5, 0), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p2, 0, p1, 0), DSERR_INVALIDPARAM);   /* p2 freed, p1 was already */
    /* without a second pointer only the first region is returned */
    CHECK_HR(IDirectSoundBuffer_Lock(b, 3992, 16, &p1, &n1, NULL, NULL, 0), DS_OK);
    CHECK(n1 == 8);
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, n1, NULL, 0), DS_OK);
    /* ...and only it is locked: the start of the buffer stays free (a game locking with NULL second
     * outputs every frame would otherwise lock itself out) */
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 8, &p1, &n1, NULL, NULL, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, n1, NULL, 0), DS_OK);
    /* DSBLOCK_FROMWRITECURSOR on a stopped buffer: the current position */
    CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(b, 2000), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Lock(b, 123, 100, &p1, &n1, &p2, &n2, DSBLOCK_FROMWRITECURSOR), DS_OK);
    CHECK(p1 == base + 2000 && n1 == 100 && !p2);
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, n1, p2, n2), DS_OK);
    CHECK(IDirectSoundBuffer_Release(b) == 0);
}

/* ------------------------------------------------------------------ playback, cursors, looping */

static void test_play(IDirectSound8 *ds)
{
    IDirectSoundBuffer *b;
    WAVEFORMATEX w;
    DWORD s, play, write, t0;
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 1);
    DWORD len = 44100 * 2 * 3 / 10;   /* 300 ms */
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLFREQUENCY | DSBCAPS_GETCURRENTPOSITION2, &w, len, &b), DS_OK);
    if (!b) return;
    fill_tone(b, &w, 440, 0.2);
    /* one shot: plays to the end, stops and rewinds */
    t0 = GetTickCount();
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == DSBSTATUS_PLAYING);
    Sleep(100);
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &play, &write), DS_OK);
    DWORD in = GetTickCount() - t0;   /* ~100 ms; a loaded machine sleeps longer */
    CHECK(play % 2 == 0 && write % 2 == 0 && play < len && write < len);
    CHECK(write >= play && write - play <= 44100 * 2 / 10);   /* the write cursor leads by what the device holds (< 100 ms) */
    /* moving and never ahead of the time since Play (the device starts with a latency, 30-80 ms
     * behind on a loaded machine); the end below checks the rate. Checked while the buffer plays. */
    if (getenv("DSDBG") || !(play > 0 && play <= 44100 * 2 * (in + 40) / 1000))
        printf("play cursor %lu ms in after %lu ms\n", (unsigned long)(play / (44100 * 2 / 1000)), (unsigned long)in);
    if (in >= 200) printf("note: play cursor after Play: no verdict, Sleep(100) took %lu ms\n", (unsigned long)in);
    if (in < 200) {
        CHECK(play > 0 && play <= 44100 * 2 * (in + 40) / 1000);
        DWORD play2 = play;
        while (play2 == play && GetTickCount() - t0 < 250) { Sleep(5); CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &play2, &write), DS_OK); }
        CHECK(play2 > play);   /* moves on before the end (a stalled cursor does not) */
    }
    CHECK(wait_status(b, 0, 1000));
    DWORD el = GetTickCount() - t0;
    CHECK(el >= 250 && el < 600);
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &play, &write), DS_OK);
    CHECK(play == 0 && write == 0);   /* rewound after the end */

    /* frequency: twice the rate, half the time */
    CHECK_HR(IDirectSoundBuffer_SetFrequency(b, 88200), DS_OK);
    t0 = GetTickCount();
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DS_OK);
    CHECK(wait_status(b, 0, 1000));
    el = GetTickCount() - t0;
    CHECK(el >= 110 && el < 300);
    CHECK_HR(IDirectSoundBuffer_SetFrequency(b, DSBFREQUENCY_ORIGINAL), DS_OK);

    /* looping: the cursors wrap, Stop leaves play == write at the play cursor, Play resumes there */
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == (DSBSTATUS_PLAYING | DSBSTATUS_LOOPING));
    DWORD wraps = 0, last = 0;
    t0 = GetTickCount();
    while (GetTickCount() - t0 < 800) {
        IDirectSoundBuffer_GetCurrentPosition(b, &play, NULL);
        if (play < last) wraps++;
        last = play;
        Sleep(10);
    }
    CHECK(wraps >= 2 && wraps <= 3);   /* 800 ms over a 300 ms loop */
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == (DSBSTATUS_PLAYING | DSBSTATUS_LOOPING));
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &play, &write), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Stop(b), DS_OK);
    DWORD sp, sw;
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &sp, &sw), DS_OK);
    CHECK(sp == sw);
    CHECK(((sp + len - play) % len) < 44100 * 2 / 20);   /* stopped near where it was playing */
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == 0);
    CHECK_HR(IDirectSoundBuffer_Stop(b), DS_OK);   /* stopping a stopped buffer is fine */
    /* Play on a playing buffer only changes the looping flag */
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == DSBSTATUS_PLAYING);
    CHECK(wait_status(b, 0, 1000));   /* runs out at the end of this pass */
    CHECK(IDirectSoundBuffer_Release(b) == 0);

    /* releasing a playing buffer is allowed */
    CHECK_HR(create_buf(ds, 0, &w, len, &b), DS_OK);
    if (b) { IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING); Sleep(30); CHECK(IDirectSoundBuffer_Release(b) == 0); }

    /* many short buffers at once (a game's sound effects), every format */
    IDirectSoundBuffer *many[24];
    static const WORD bits[] = { 8, 16, 24, 32 };
    for (int i = 0; i < 24; i++) {
        make_wfx(&w, i % 5 == 4 ? WAVE_FORMAT_IEEE_FLOAT : WAVE_FORMAT_PCM, 8000 + i * 4000, i % 5 == 4 ? 32 : bits[i % 4], 1 + i % 2);
        CHECK_HR(create_buf(ds, 0, &w, w.nAvgBytesPerSec / 10, &many[i]), DS_OK);
        if (many[i]) { fill_tone(many[i], &w, 300 + 50 * i, 0.02); IDirectSoundBuffer_Play(many[i], 0, 0, 0); }
    }
    Sleep(250);
    for (int i = 0; i < 24; i++) if (many[i]) {
        DWORD st = 1;
        IDirectSoundBuffer_GetStatus(many[i], &st);
        CHECK(st == 0);   /* 100 ms each: all done */
        IDirectSoundBuffer_Release(many[i]);
    }
}

/* ------------------------------------------------------------------ notifications */

static void test_notify(IDirectSound8 *ds)
{
    IDirectSoundBuffer *b;
    IDirectSoundNotify *n = NULL;
    WAVEFORMATEX w;
    DSBPOSITIONNOTIFY pn[3];
    HANDLE ev[3];
    DWORD s;
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 1);
    DWORD len = 44100;   /* 500 ms */
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLPOSITIONNOTIFY, &w, len, &b), DS_OK);
    if (!b) return;
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&n), DS_OK);
    if (!n) return;
    for (int i = 0; i < 3; i++) ev[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 1, NULL), DSERR_INVALIDPARAM);
    pn[0].dwOffset = len; pn[0].hEventNotify = ev[0];
    CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 1, pn), DSERR_INVALIDPARAM);   /* past the end */
    pn[0].dwOffset = 0; pn[1].dwOffset = len / 2; pn[1].hEventNotify = ev[1];
    pn[2].dwOffset = DSBPN_OFFSETSTOP; pn[2].hEventNotify = ev[2];
    CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 3, pn), DS_OK);
    CHECK(IDirectSoundNotify_Release(n) == 0);   /* the buffer keeps its own count */
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);
    DWORD expect = 0;
    for (int cycle = 0; cycle < 6; cycle++) {   /* 1.5 s: start, half, start, ... in order */
        DWORD r = WaitForMultipleObjects(2, ev, FALSE, 1000);
        CHECK(r == WAIT_OBJECT_0 + expect);
        expect = !expect;
    }
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&n), DS_OK);
    CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 3, pn), DSERR_INVALIDCALL);   /* not while playing */
    CHECK(WaitForSingleObject(ev[2], 0) == WAIT_TIMEOUT);
    CHECK_HR(IDirectSoundBuffer_Stop(b), DS_OK);
    CHECK(WaitForSingleObject(ev[2], 0) == WAIT_OBJECT_0);   /* DSBPN_OFFSETSTOP on Stop, at once */
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == 0);
    /* a one-shot buffer: the last position, then DSBPN_OFFSETSTOP when it ends by itself */
    pn[0].dwOffset = len - 2; pn[0].hEventNotify = ev[0];
    CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 1, pn), DS_OK);
    pn[1].dwOffset = DSBPN_OFFSETSTOP; pn[1].hEventNotify = ev[2];
    CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 2, pn), DS_OK);   /* replaces the set */
    ResetEvent(ev[1]);
    CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(b, len / 2), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DS_OK);
    CHECK(WaitForSingleObject(ev[0], 1000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(ev[2], 1000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(ev[1], 0) == WAIT_TIMEOUT);   /* no longer registered */
    CHECK(wait_status(b, 0, 200));
    CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 0, NULL), DS_OK);   /* clears */
    CHECK(IDirectSoundNotify_Release(n) == 0);
    CHECK(IDirectSoundBuffer_Release(b) == 0);

    /* a one-shot 44.1 kHz buffer of whole 10 ms periods into the 48 kHz endpoint: the resampling step
     * falls a fraction short of the end, the last frame must not linger for another period. The
     * notifications at the last two frames come with the end: the buffer is stopped and
     * DSBPN_OFFSETSTOP is signaled when they arrive (bug: the one at the second-to-last frame came a
     * period early, GetStatus still said playing; Wine's dsound.c notify test) */
    len = 4410 * 2;
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLPOSITIONNOTIFY, &w, len, &b), DS_OK);
    if (b && IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&n) == DS_OK) {
        for (int round = 0; round < 4; round++) {
            pn[0].dwOffset = round & 1 ? len - 4 : len - 2; pn[0].hEventNotify = ev[0];
            pn[1].dwOffset = DSBPN_OFFSETSTOP; pn[1].hEventNotify = ev[2];
            CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 2, pn), DS_OK);
            ResetEvent(ev[0]); ResetEvent(ev[2]);
            CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(b, 0), DS_OK);
            CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DS_OK);
            CHECK(WaitForSingleObject(ev[0], 1000) == WAIT_OBJECT_0);
            CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
            CHECK(s == 0);
            /* DSBPN_OFFSETSTOP is queued with ev[0] in the same mixer pass (GetStatus above already
             * says stopped), but the mixer signals the events one after the other: on a loaded
             * machine this thread can run between the two SetEvent calls */
            CHECK(WaitForSingleObject(ev[2], 500) == WAIT_OBJECT_0);
        }
        IDirectSoundNotify_Release(n);
    }
    if (b) CHECK(IDirectSoundBuffer_Release(b) == 0);
    for (int i = 0; i < 3; i++) CloseHandle(ev[i]);
}

/* DSBNOTIFICATIONS_MAX positions in descending order: sorted into play order (the first and the last fire
 * where they should) and quickly, outside the mixer's device lock (bug: an O(n^2) insertion sort under the
 * lock stalled every buffer of the device for seconds) */
static void test_notify_many(IDirectSound8 *ds)
{
    enum { N = 100000 };
    IDirectSoundBuffer *b = NULL;
    IDirectSoundNotify *n = NULL;
    WAVEFORMATEX w;
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 1);
    DWORD len = 400000;
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLPOSITIONNOTIFY, &w, len, &b), DS_OK);
    if (!b) return;
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&n), DS_OK);
    DSBPOSITIONNOTIFY *pn = calloc(N + 1, sizeof *pn);
    HANDLE first = CreateEventW(NULL, TRUE, FALSE, NULL), last = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE other = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (n && pn) {
        for (DWORD i = 0; i < N; i++) {
            pn[i].dwOffset = len - 1 - 4 * i;   /* len-1 down to 3 */
            pn[i].hEventNotify = i == 0 ? last : i == N - 1 ? first : other;
        }
        CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, N + 1, pn), DSERR_INVALIDPARAM);   /* > DSBNOTIFICATIONS_MAX */
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (noacc) {
            CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 1, noacc), DSERR_INVALIDPARAM);   /* no crash */
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
        ULONGLONG t0 = GetTickCount64();
        CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, N, pn), DS_OK);
        ULONGLONG dt = GetTickCount64() - t0;
        if (dt >= 1000) { printf("FAIL: SetNotificationPositions(%d descending) took %llu ms\n", N, dt); fails++; }
        /* the end of the buffer: the highest position fires, the lowest does not */
        CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(b, len - 64), DS_OK);
        CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DS_OK);
        CHECK(WaitForSingleObject(last, 1000) == WAIT_OBJECT_0);
        CHECK(wait_status(b, 0, 1000));
        CHECK(WaitForSingleObject(first, 0) == WAIT_TIMEOUT);
        /* the start: the lowest position fires */
        CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(b, 0), DS_OK);
        CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DS_OK);
        CHECK(WaitForSingleObject(first, 1000) == WAIT_OBJECT_0);
        CHECK_HR(IDirectSoundBuffer_Stop(b), DS_OK);
        CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 0, NULL), DS_OK);
    }
    if (n) IDirectSoundNotify_Release(n);
    CHECK(IDirectSoundBuffer_Release(b) == 0);
    free(pn);
    CloseHandle(first); CloseHandle(last); CloseHandle(other);
}

/* ------------------------------------------------------------------ duplicates */

static void test_duplicate(IDirectSound8 *ds)
{
    IDirectSoundBuffer *b, *d = (IDirectSoundBuffer *)1, *fx;
    WAVEFORMATEX w, got;
    void *p1;
    DWORD n1, s;
    LONG v;
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 16, 1);
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLVOLUME, &w, 4410, &b), DS_OK);
    if (!b) return;
    CHECK_HR(IDirectSound8_DuplicateSoundBuffer(ds, NULL, &d), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound8_DuplicateSoundBuffer(ds, b, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer_SetVolume(b, -500), DS_OK);
    CHECK_HR(IDirectSound8_DuplicateSoundBuffer(ds, b, &d), DS_OK);
    if (!d) return;
    CHECK(d != b);
    CHECK_HR(IDirectSoundBuffer_GetVolume(d, &v), DS_OK);
    CHECK(v == -500);   /* the settings are copied ... */
    CHECK_HR(IDirectSoundBuffer_SetVolume(d, -100), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetVolume(b, &v), DS_OK);
    CHECK(v == -500);   /* ... and independent afterwards */
    CHECK_HR(IDirectSoundBuffer_GetFormat(d, &got, sizeof got, NULL), DS_OK);
    CHECK(!memcmp(&got, &w, sizeof w));
    /* the sound data is shared */
    CHECK_HR(IDirectSoundBuffer_Lock(b, 100, 2, &p1, &n1, NULL, NULL, 0), DS_OK);
    *(short *)p1 = 0x1234;
    CHECK_HR(IDirectSoundBuffer_Unlock(b, p1, n1, NULL, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Lock(d, 100, 2, &p1, &n1, NULL, NULL, 0), DS_OK);
    CHECK(*(short *)p1 == 0x1234);
    CHECK_HR(IDirectSoundBuffer_Unlock(d, p1, n1, NULL, 0), DS_OK);
    /* positions and play state are its own; the original may go away first */
    CHECK_HR(IDirectSoundBuffer_Play(d, 0, 0, DSBPLAY_LOOPING), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == 0);
    CHECK(IDirectSoundBuffer_Release(b) == 0);
    Sleep(50);
    CHECK_HR(IDirectSoundBuffer_GetStatus(d, &s), DS_OK);
    CHECK(s == (DSBSTATUS_PLAYING | DSBSTATUS_LOOPING));
    CHECK(IDirectSoundBuffer_Release(d) == 0);
    /* buffers with effects cannot be duplicated */
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLFX, &w, 22050 * 2, &fx), DS_OK);
    if (fx) {
        CHECK_HR(IDirectSound8_DuplicateSoundBuffer(ds, fx, &d), DSERR_INVALIDCALL);
        IDirectSoundBuffer_Release(fx);
    }
}

/* ------------------------------------------------------------------ cooperative levels: DSSCL_WRITEPRIMARY */

static void test_writeprimary(IDirectSound8 *ds)
{
    IDirectSoundBuffer *b, *p = NULL;
    DSBUFFERDESC d = { sizeof d, DSBCAPS_PRIMARYBUFFER };
    WAVEFORMATEX w;
    void *p1, *p2;
    DWORD n1, n2, s, play, write;
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 16, 1);
    CHECK_HR(create_buf(ds, 0, &w, 22050, &b), DS_OK);
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &p, NULL), DS_OK);
    if (!b || !p) return;
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);
    CHECK_HR(IDirectSound8_SetCooperativeLevel(ds, hwnd, DSSCL_WRITEPRIMARY), DS_OK);
    /* secondary buffers stop and are lost while the application owns the primary buffer */
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == DSBSTATUS_BUFFERLOST);
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DSERR_BUFFERLOST);
    CHECK_HR(IDirectSoundBuffer_Lock(b, 0, 4, &p1, &n1, NULL, NULL, 0), DSERR_BUFFERLOST);
    CHECK_HR(IDirectSoundBuffer_Restore(b), DSERR_BUFFERLOST);
    /* the primary buffer: written by the application, in its format */
    DSBCAPS c0 = { sizeof c0 }, c1 = { sizeof c1 };
    CHECK_HR(IDirectSoundBuffer_GetCaps(p, &c0), DS_OK);
    make_wfx(&w, WAVE_FORMAT_PCM, 11025, 8, 1);
    CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetCaps(p, &c1), DS_OK);
    CHECK(c1.dwBufferBytes == c0.dwBufferBytes);   /* the primary buffer keeps its size (Wine's ds3d.c; bug: resized) */
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 2);
    CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w), DS_OK);
    make_wfx(&w, WAVE_FORMAT_ALAW, 44100, 8, 2);
    CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w), DSERR_BADFORMAT);   /* it has to be mixable now */
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 2);
    DSBCAPS c = { sizeof c };
    CHECK_HR(IDirectSoundBuffer_GetCaps(p, &c), DS_OK);
    CHECK(c.dwBufferBytes == c0.dwBufferBytes && c.dwBufferBytes >= 4096);
    CHECK_HR(IDirectSoundBuffer_Lock(p, c.dwBufferBytes - 8, 16, &p1, &n1, &p2, &n2, 0), DS_OK);
    CHECK(n1 == 8 && n2 == 8 && p2 != NULL);
    CHECK_HR(IDirectSoundBuffer_Unlock(p, p1, n1, p2, n2), DS_OK);
    /* bug: SetFormat freed the memory a Lock() pointer still pointed into; now it is kept and silenced in place */
    {
        void *q;
        WAVEFORMATEX w8;
        make_wfx(&w8, WAVE_FORMAT_PCM, 22050, 8, 1);
        CHECK_HR(IDirectSoundBuffer_Lock(p, 0, 16, &p1, &n1, NULL, NULL, 0), DS_OK);
        memset(p1, 0x55, n1);
        CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w8), DS_OK);
        CHECK(((BYTE *)p1)[0] == 0x80 && ((BYTE *)p1)[15] == 0x80);   /* 8-bit silence, written where the lock points */
        memset(p1, 0x55, n1);
        CHECK_HR(IDirectSoundBuffer_Unlock(p, p1, n1, NULL, 0), DS_OK);
        CHECK_HR(IDirectSoundBuffer_Lock(p, 0, 16, &q, &n1, NULL, NULL, 0), DS_OK);
        CHECK(q == p1);
        CHECK_HR(IDirectSoundBuffer_Unlock(p, q, n1, NULL, 0), DS_OK);
        CHECK_HR(IDirectSoundBuffer_SetFormat(p, &w), DS_OK);
    }
    CHECK_HR(IDirectSoundBuffer_Lock(p, 0, 0, &p1, &n1, NULL, NULL, DSBLOCK_ENTIREBUFFER), DS_OK);
    for (DWORD i = 0; i < n1 / 2; i++) ((short *)p1)[i] = (short)(3000 * sin(2 * M_PI * 441 * (i / 2) / 44100.0));
    CHECK_HR(IDirectSoundBuffer_Unlock(p, p1, n1, NULL, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Play(p, 0, 0, DSBPLAY_LOOPING), DS_OK);
    DWORD last = 0, moved = 0;
    for (int i = 0; i < 20; i++) {
        CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(p, &play, &write), DS_OK);
        CHECK(play < c.dwBufferBytes && write < c.dwBufferBytes);
        if (play != last) moved++;
        last = play;
        Sleep(10);
    }
    CHECK(moved >= 5);   /* the play cursor moves through the primary buffer */
    CHECK_HR(IDirectSoundBuffer_Stop(p), DS_OK);
    /* back to normal: Restore succeeds and the buffer plays again */
    CHECK_HR(IDirectSound8_SetCooperativeLevel(ds, hwnd, DSSCL_NORMAL), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DSERR_BUFFERLOST);
    CHECK_HR(IDirectSoundBuffer_Restore(b), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &s), DS_OK);
    CHECK(s == 0);
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Stop(b), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Lock(p, 0, 4, &p1, &n1, NULL, NULL, 0), DSERR_PRIOLEVELNEEDED);
    IDirectSoundBuffer_Release(p);
    CHECK(IDirectSoundBuffer_Release(b) == 0);
}

/* ------------------------------------------------------------------ 3D */

static void test_3d(IDirectSound8 *ds)
{
    IDirectSoundBuffer *b, *p = NULL, *p3;
    IDirectSound3DBuffer *b3 = NULL;
    IDirectSound3DListener *l = NULL;
    WAVEFORMATEX w;
    DS3DBUFFER bp;
    DS3DLISTENER lp;
    D3DVECTOR v, v2;
    DWORD in, out, mode;
    LONG vol;
    float f;
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 16, 1);
    CHECK_HR(create_buf(ds, DSBCAPS_CTRL3D | DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLFREQUENCY, &w, 22050, &b), DS_OK);
    if (!b) return;
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSound3DBuffer, (void **)&b3), DS_OK);
    if (!b3) return;
    CHECK_HR(IDirectSoundBuffer_GetPan(b, &vol), DSERR_CONTROLUNAVAIL);
    /* defaults */
    memset(&bp, 0, sizeof bp);
    CHECK_HR(IDirectSound3DBuffer_GetAllParameters(b3, &bp), DSERR_INVALIDPARAM);   /* dwSize */
    CHECK_HR(IDirectSound3DBuffer_GetAllParameters(b3, NULL), DSERR_INVALIDPARAM);
    bp.dwSize = sizeof bp;
    CHECK_HR(IDirectSound3DBuffer_GetAllParameters(b3, &bp), DS_OK);
    CHECK(bp.flMinDistance == DS3D_DEFAULTMINDISTANCE && bp.flMaxDistance == DS3D_DEFAULTMAXDISTANCE);
    CHECK(bp.dwInsideConeAngle == 360 && bp.dwOutsideConeAngle == 360 && bp.lConeOutsideVolume == 0 && bp.dwMode == DS3DMODE_NORMAL);
    CHECK(bp.vConeOrientation.z == 1.0f && bp.vPosition.x == 0 && bp.vVelocity.y == 0);
    /* setters: range checks, then the values read back */
    CHECK_HR(IDirectSound3DBuffer_SetMinDistance(b3, 0.0f, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound3DBuffer_SetMinDistance(b3, -1.0f, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound3DBuffer_SetMinDistance(b3, 2.0f, 7), DSERR_INVALIDPARAM);   /* dwApply */
    CHECK_HR(IDirectSound3DBuffer_SetMinDistance(b3, 2.0f, DS3D_IMMEDIATE), DS_OK);
    CHECK_HR(IDirectSound3DBuffer_GetMinDistance(b3, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound3DBuffer_GetMinDistance(b3, &f), DS_OK);
    CHECK(f == 2.0f);
    CHECK_HR(IDirectSound3DBuffer_SetMaxDistance(b3, 0.0f, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound3DBuffer_SetMaxDistance(b3, 50.0f, DS3D_IMMEDIATE), DS_OK);
    CHECK_HR(IDirectSound3DBuffer_GetMaxDistance(b3, &f), DS_OK);
    CHECK(f == 50.0f);
    CHECK_HR(IDirectSound3DBuffer_SetConeAngles(b3, 361, 361, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound3DBuffer_SetConeAngles(b3, 200, 100, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);   /* inside > outside */
    CHECK_HR(IDirectSound3DBuffer_SetConeAngles(b3, 90, 180, DS3D_IMMEDIATE), DS_OK);
    CHECK_HR(IDirectSound3DBuffer_GetConeAngles(b3, NULL, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound3DBuffer_GetConeAngles(b3, &in, &out), DS_OK);
    CHECK(in == 90 && out == 180);
    CHECK_HR(IDirectSound3DBuffer_SetConeOutsideVolume(b3, -10001, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound3DBuffer_SetConeOutsideVolume(b3, -3000, DS3D_IMMEDIATE), DS_OK);
    CHECK_HR(IDirectSound3DBuffer_GetConeOutsideVolume(b3, &vol), DS_OK);
    CHECK(vol == -3000);
    CHECK_HR(IDirectSound3DBuffer_SetConeOrientation(b3, 1, 0, 0, DS3D_IMMEDIATE), DS_OK);
    CHECK_HR(IDirectSound3DBuffer_GetConeOrientation(b3, &v), DS_OK);
    CHECK(v.x == 1 && v.y == 0 && v.z == 0);
    CHECK_HR(IDirectSound3DBuffer_SetMode(b3, 3, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSound3DBuffer_SetMode(b3, DS3DMODE_HEADRELATIVE, DS3D_IMMEDIATE), DS_OK);
    CHECK_HR(IDirectSound3DBuffer_GetMode(b3, &mode), DS_OK);
    CHECK(mode == DS3DMODE_HEADRELATIVE);
    CHECK_HR(IDirectSound3DBuffer_SetPosition(b3, NAN, NAN, NAN, DS3D_IMMEDIATE), DS_OK);   /* bug: DSERR_INVALIDPARAM */
    CHECK_HR(IDirectSound3DBuffer_GetPosition(b3, &v), DS_OK);
    CHECK(isnan(v.x) && isnan(v.y) && isnan(v.z));
    CHECK_HR(IDirectSound3DBuffer_SetPosition(b3, 1, 2, 3, DS3D_IMMEDIATE), DS_OK);
    CHECK_HR(IDirectSound3DBuffer_GetPosition(b3, &v), DS_OK);
    CHECK(v.x == 1 && v.y == 2 && v.z == 3);
    CHECK_HR(IDirectSound3DBuffer_SetVelocity(b3, 4, 5, 6, DS3D_DEFERRED), DS_OK);   /* deferred values read back too */
    CHECK_HR(IDirectSound3DBuffer_GetVelocity(b3, &v), DS_OK);
    CHECK(v.x == 4 && v.y == 5 && v.z == 6);
    CHECK_HR(IDirectSound3DBuffer_GetVelocity(b3, NULL), DSERR_INVALIDPARAM);
    bp.dwSize = sizeof bp;
    CHECK_HR(IDirectSound3DBuffer_GetAllParameters(b3, &bp), DS_OK);
    bp.flMinDistance = -1;
    CHECK_HR(IDirectSound3DBuffer_SetAllParameters(b3, &bp, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
    bp.flMinDistance = 1;
    bp.dwSize = 0;
    CHECK_HR(IDirectSound3DBuffer_SetAllParameters(b3, &bp, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
    bp.dwSize = sizeof bp;
    bp.dwMode = DS3DMODE_NORMAL;
    CHECK_HR(IDirectSound3DBuffer_SetAllParameters(b3, &bp, DS3D_IMMEDIATE), DS_OK);
    CHECK_HR(IDirectSound3DBuffer_GetMode(b3, &mode), DS_OK);
    CHECK(mode == DS3DMODE_NORMAL);
    CHECK_HR(IDirectSoundBuffer_GetFrequency(b, (DWORD *)&in), DS_OK);
    CHECK(in == 22050);   /* the Doppler shift does not show in GetFrequency */
    /* the listener: on a primary buffer with DSBCAPS_CTRL3D */
    DSBUFFERDESC d = { sizeof d, DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D };
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &d, &p, NULL), DS_OK);
    if (p) CHECK_HR(IDirectSoundBuffer_QueryInterface(p, &IID_IDirectSound3DListener, (void **)&l), DS_OK);
    CHECK_HR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSound3DListener, (void **)&p3), E_NOINTERFACE);
    if (l) {
        memset(&lp, 0, sizeof lp);
        CHECK_HR(IDirectSound3DListener_GetAllParameters(l, &lp), DSERR_INVALIDPARAM);
        lp.dwSize = sizeof lp;
        CHECK_HR(IDirectSound3DListener_GetAllParameters(l, &lp), DS_OK);
        CHECK(lp.flDistanceFactor == 1 && lp.flRolloffFactor == 1 && lp.flDopplerFactor == 1);
        CHECK(lp.vOrientFront.z == 1 && lp.vOrientTop.y == 1 && lp.vPosition.x == 0);
        CHECK_HR(IDirectSound3DListener_SetDistanceFactor(l, 0, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
        CHECK_HR(IDirectSound3DListener_SetDistanceFactor(l, 0.5f, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DListener_GetDistanceFactor(l, &f), DS_OK);
        CHECK(f == 0.5f);
        CHECK_HR(IDirectSound3DListener_SetRolloffFactor(l, 10.5f, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
        CHECK_HR(IDirectSound3DListener_SetRolloffFactor(l, 2, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DListener_GetRolloffFactor(l, &f), DS_OK);
        CHECK(f == 2);
        CHECK_HR(IDirectSound3DListener_SetDopplerFactor(l, -1, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
        CHECK_HR(IDirectSound3DListener_SetDopplerFactor(l, 3, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DListener_GetDopplerFactor(l, &f), DS_OK);
        CHECK(f == 3);
        CHECK_HR(IDirectSound3DListener_SetOrientation(l, 0, 0, 1, 0, 0, 2, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);   /* parallel */
        CHECK_HR(IDirectSound3DListener_SetOrientation(l, 0, 0, 0, 0, 1, 0, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);   /* zero */
        CHECK_HR(IDirectSound3DListener_SetOrientation(l, 1, 0, 0, 0, 1, 0, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DListener_GetOrientation(l, NULL, &v2), DSERR_INVALIDPARAM);
        CHECK_HR(IDirectSound3DListener_GetOrientation(l, &v, &v2), DS_OK);
        CHECK(v.x == 1 && v2.y == 1);
        /* NaN positions are taken and read back (Wine's Windows-verified ds3d.c; bug: DSERR_INVALIDPARAM) */
        CHECK_HR(IDirectSound3DListener_SetPosition(l, NAN, 0, NAN, DS3D_DEFERRED), DS_OK);
        CHECK_HR(IDirectSound3DListener_GetPosition(l, &v), DS_OK);
        CHECK(isnan(v.x) && v.y == 0 && isnan(v.z));
        CHECK_HR(IDirectSound3DListener_SetOrientation(l, NAN, 0, 1, 0, 1, 0, DS3D_DEFERRED), DSERR_INVALIDPARAM);   /* orientation not */
        CHECK_HR(IDirectSound3DListener_SetPosition(l, 7, 8, 9, DS3D_DEFERRED), DS_OK);
        CHECK_HR(IDirectSound3DListener_GetPosition(l, &v), DS_OK);
        CHECK(v.x == 7 && v.y == 8 && v.z == 9);
        CHECK_HR(IDirectSound3DListener_SetVelocity(l, 1, 1, 1, 5), DSERR_INVALIDPARAM);
        CHECK_HR(IDirectSound3DListener_SetVelocity(l, 1, 1, 1, DS3D_DEFERRED), DS_OK);
        CHECK_HR(IDirectSound3DListener_GetVelocity(l, &v), DS_OK);
        CHECK(v.z == 1);
        CHECK_HR(IDirectSound3DListener_CommitDeferredSettings(l), DS_OK);
        lp.dwSize = sizeof lp;
        CHECK_HR(IDirectSound3DListener_GetAllParameters(l, &lp), DS_OK);
        lp.flRolloffFactor = 11;
        CHECK_HR(IDirectSound3DListener_SetAllParameters(l, &lp, DS3D_IMMEDIATE), DSERR_INVALIDPARAM);
        lp = (DS3DLISTENER){ sizeof lp, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 1 }, { 0, 1, 0 }, 1, 1, 1 };
        CHECK_HR(IDirectSound3DListener_SetAllParameters(l, &lp, DS3D_IMMEDIATE), DS_OK);
        /* a playing 3D buffer while everything moves (the mixer recomputes each change) */
        fill_tone(b, &w, 440, 0.1);
        CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);
        for (int i = 0; i < 20; i++) {
            IDirectSound3DBuffer_SetPosition(b3, (float)(i - 10), 0, 2, DS3D_DEFERRED);
            IDirectSound3DBuffer_SetVelocity(b3, 50, 0, 0, DS3D_DEFERRED);
            IDirectSound3DListener_SetPosition(l, 0, 0, (float)i * 0.1f, DS3D_DEFERRED);
            IDirectSound3DListener_CommitDeferredSettings(l);
            Sleep(5);
        }
        IDirectSoundBuffer_Stop(b);
        CHECK(IDirectSound3DListener_Release(l) == 0);
    }
    if (p) IDirectSoundBuffer_Release(p);
    CHECK(IDirectSound3DBuffer_Release(b3) == 0);   /* separate count per interface */
    CHECK(IDirectSoundBuffer_Release(b) == 0);
}

/* ------------------------------------------------------------------ effects */

static void test_fx(IDirectSound8 *ds)
{
    IDirectSoundBuffer *b, *nofx;
    IDirectSoundBuffer8 *b8 = NULL, *n8 = NULL;
    WAVEFORMATEX w;
    DSEFFECTDESC e[2];
    DWORD r[2];
    void *p1, *p2, *obj;
    DWORD n1, n2;
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 16, 1);
    CHECK_HR(create_buf(ds, 0, &w, 22050, &nofx), DS_OK);
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLFX | DSBCAPS_LOCDEFER, &w, 22050, &b), DS_OK);
    if (!b || !nofx) return;
    IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&b8);
    IDirectSoundBuffer_QueryInterface(nofx, &IID_IDirectSoundBuffer8, (void **)&n8);
    memset(e, 0, sizeof e);
    e[0].dwSize = e[1].dwSize = sizeof e[0];
    e[0].guidDSFXClass = GUID_DSFX_STANDARD_PARAMEQ;
    CHECK_HR(IDirectSoundBuffer8_SetFX(n8, 1, e, r), DSERR_CONTROLUNAVAIL);
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 1, NULL, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 0, e, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 0, NULL, r), DSERR_INVALIDPARAM);
    e[0].guidDSFXClass = GUID_NULL;
    r[0] = 0xdeadbeef;
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 1, e, r), REGDB_E_CLASSNOTREG);
    CHECK(r[0] == DSFXR_UNKNOWN);
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_All_Objects_, 0, &IID_IUnknown, NULL), DSERR_INVALIDPARAM);
    obj = (void *)0xdeadbeef;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_NULL, 0, &IID_IUnknown, &obj), DSERR_OBJECTNOTFOUND);
    CHECK(obj == (void *)0xdeadbeef);
    CHECK_HR(IDirectSoundBuffer8_AcquireResources(n8, 0, 0, NULL), DSERR_INVALIDCALL);   /* not DSBCAPS_LOCDEFER */
    /* a deferred buffer has no location until it gets resources (bug: still 0 after AcquireResources,
     * Wine's Windows-verified dsound8.c test_AcquireResources) */
    DWORD st = 0xFFFF;
    CHECK_HR(IDirectSoundBuffer8_GetStatus(b8, &st), DS_OK);
    CHECK(st == 0);
    CHECK_HR(IDirectSoundBuffer8_AcquireResources(b8, 0, 0, NULL), DS_OK);
    CHECK_HR(IDirectSoundBuffer8_GetStatus(b8, &st), DS_OK);
    CHECK(st == DSBSTATUS_LOCSOFTWARE);
    /* not while locked or playing */
    CHECK_HR(IDirectSoundBuffer8_Lock(b8, 0, 0, &p1, &n1, &p2, &n2, DSBLOCK_ENTIREBUFFER), DS_OK);
    e[0].guidDSFXClass = GUID_NULL;
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 1, e, r), DSERR_INVALIDCALL);
    CHECK_HR(IDirectSoundBuffer8_Unlock(b8, p1, n1, p2, n2), DS_OK);
    CHECK_HR(IDirectSoundBuffer8_Play(b8, 0, 0, DSBPLAY_LOOPING), DS_OK);
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 1, e, r), DSERR_INVALIDCALL);
    CHECK_HR(IDirectSoundBuffer8_Stop(b8), DS_OK);
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 0, NULL, NULL), DS_OK);   /* removes all (none) */

    /* all nine standard effects on one buffer */
    static const GUID *const cls[9] = { &GUID_DSFX_STANDARD_GARGLE, &GUID_DSFX_STANDARD_CHORUS, &GUID_DSFX_STANDARD_FLANGER,
        &GUID_DSFX_STANDARD_ECHO, &GUID_DSFX_STANDARD_DISTORTION, &GUID_DSFX_STANDARD_COMPRESSOR, &GUID_DSFX_STANDARD_PARAMEQ,
        &GUID_DSFX_WAVES_REVERB, &GUID_DSFX_STANDARD_I3DL2REVERB };
    DSEFFECTDESC all[9];
    DWORD res[9];
    memset(all, 0, sizeof all);
    for (int i = 0; i < 9; i++) { all[i].dwSize = sizeof all[i]; all[i].guidDSFXClass = *cls[i]; res[i] = 0xdeadbeef; }
    all[2].guidDSFXClass = GUID_NULL;   /* one unknown effect: none are created */
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 9, all, res), REGDB_E_CLASSNOTREG);
    CHECK(res[0] == DSFXR_PRESENT && res[2] == DSFXR_UNKNOWN && res[8] == DSFXR_PRESENT);
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_All_Objects_, 0, &IID_IUnknown, &obj), DSERR_OBJECTNOTFOUND);
    all[2].guidDSFXClass = GUID_DSFX_STANDARD_FLANGER;
    all[1].dwFlags = DSFX_LOCHARDWARE;   /* no hardware effects */
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 9, all, res), DSERR_FXUNAVAILABLE);
    CHECK(res[1] == DSFXR_FAILED && res[0] == DSFXR_PRESENT);
    all[1].dwFlags = 0;
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 9, all, res), DS_OK);
    for (int i = 0; i < 9; i++) CHECK(res[i] == DSFXR_LOCSOFTWARE);
    CHECK_HR(IDirectSoundBuffer8_AcquireResources(b8, 0, 9, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundBuffer8_AcquireResources(b8, 0, 9, res), DS_OK);
    CHECK(res[4] == DSFXR_LOCSOFTWARE);
    obj = (void *)1;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_ECHO, 0, &IID_IDirectSoundFXGargle, &obj), E_NOINTERFACE);
    CHECK(obj == NULL);
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_ECHO, 1, &IID_IDirectSoundFXEcho, &obj), DSERR_OBJECTNOTFOUND);
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_All_Objects_, 9, &IID_IUnknown, &obj), DSERR_OBJECTNOTFOUND);
    /* each parameter interface: defaults, range checks, values read back */
    IDirectSoundFXGargle8 *ga; DSFXGargle gp;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_All_Objects_, 0, &IID_IDirectSoundFXGargle8, (void **)&ga), DS_OK);
    CHECK_HR(IDirectSoundFXGargle_GetAllParameters(ga, NULL), E_POINTER);
    CHECK_HR(IDirectSoundFXGargle_GetAllParameters(ga, &gp), S_OK);
    CHECK(gp.dwRateHz == 20 && gp.dwWaveShape == DSFXGARGLE_WAVE_TRIANGLE);
    gp.dwRateHz = 0;
    CHECK_HR(IDirectSoundFXGargle_SetAllParameters(ga, &gp), E_INVALIDARG);
    gp.dwRateHz = 1001;
    CHECK_HR(IDirectSoundFXGargle_SetAllParameters(ga, &gp), E_INVALIDARG);
    gp.dwRateHz = 100; gp.dwWaveShape = 2;
    CHECK_HR(IDirectSoundFXGargle_SetAllParameters(ga, &gp), E_INVALIDARG);
    gp.dwWaveShape = DSFXGARGLE_WAVE_SQUARE;
    CHECK_HR(IDirectSoundFXGargle_SetAllParameters(ga, NULL), E_POINTER);
    CHECK_HR(IDirectSoundFXGargle_SetAllParameters(ga, &gp), S_OK);
    memset(&gp, 0, sizeof gp);
    CHECK_HR(IDirectSoundFXGargle_GetAllParameters(ga, &gp), S_OK);
    CHECK(gp.dwRateHz == 100 && gp.dwWaveShape == DSFXGARGLE_WAVE_SQUARE);
    IDirectSoundFXGargle_Release(ga);
    IDirectSoundFXChorus8 *ch; DSFXChorus cp;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_CHORUS, 0, &IID_IDirectSoundFXChorus8, (void **)&ch), DS_OK);
    CHECK_HR(IDirectSoundFXChorus_GetAllParameters(ch, &cp), S_OK);
    CHECK(cp.fWetDryMix == 50 && cp.fDepth == 10 && cp.fFeedback == 25 && cp.fDelay == 16 && cp.lPhase == DSFXCHORUS_PHASE_90 && cp.lWaveform == DSFXCHORUS_WAVE_SIN);
    cp.fDelay = 20.5f;
    CHECK_HR(IDirectSoundFXChorus_SetAllParameters(ch, &cp), E_INVALIDARG);
    cp.fDelay = 20; cp.fFeedback = -99.5f;
    CHECK_HR(IDirectSoundFXChorus_SetAllParameters(ch, &cp), E_INVALIDARG);
    cp.fFeedback = -99; cp.lPhase = 5;
    CHECK_HR(IDirectSoundFXChorus_SetAllParameters(ch, &cp), E_INVALIDARG);
    cp.lPhase = DSFXCHORUS_PHASE_180;
    CHECK_HR(IDirectSoundFXChorus_SetAllParameters(ch, &cp), S_OK);
    CHECK_HR(IDirectSoundFXChorus_GetAllParameters(ch, &cp), S_OK);
    CHECK(cp.fDelay == 20 && cp.fFeedback == -99 && cp.lPhase == DSFXCHORUS_PHASE_180);
    IDirectSoundFXChorus_Release(ch);
    IDirectSoundFXFlanger8 *fl; DSFXFlanger fp;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_FLANGER, 0, &IID_IDirectSoundFXFlanger8, (void **)&fl), DS_OK);
    CHECK_HR(IDirectSoundFXFlanger_GetAllParameters(fl, &fp), S_OK);
    CHECK(fp.fDepth == 100 && fp.fFeedback == -50 && fp.fDelay == 2 && fp.lPhase == DSFXFLANGER_PHASE_ZERO);
    fp.fDelay = 5;   /* the flanger's delay ends at 4 ms */
    CHECK_HR(IDirectSoundFXFlanger_SetAllParameters(fl, &fp), E_INVALIDARG);
    fp.fDelay = 4;
    CHECK_HR(IDirectSoundFXFlanger_SetAllParameters(fl, &fp), S_OK);
    IDirectSoundFXFlanger_Release(fl);
    IDirectSoundFXEcho8 *ec; DSFXEcho ep;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_ECHO, 0, &IID_IDirectSoundFXEcho8, (void **)&ec), DS_OK);
    CHECK_HR(IDirectSoundFXEcho_GetAllParameters(ec, &ep), S_OK);
    CHECK(ep.fWetDryMix == 50 && ep.fFeedback == 50 && ep.fLeftDelay == 500 && ep.fRightDelay == 500 && ep.lPanDelay == 0);
    ep.fLeftDelay = 0.5f;
    CHECK_HR(IDirectSoundFXEcho_SetAllParameters(ec, &ep), E_INVALIDARG);
    ep.fLeftDelay = 2000; ep.fRightDelay = 1; ep.lPanDelay = 1;
    CHECK_HR(IDirectSoundFXEcho_SetAllParameters(ec, &ep), S_OK);
    IDirectSoundFXEcho_Release(ec);
    IDirectSoundFXDistortion8 *di; DSFXDistortion dp;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_All_Objects_, 4, &IID_IDirectSoundFXDistortion8, (void **)&di), DS_OK);
    CHECK_HR(IDirectSoundFXDistortion_GetAllParameters(di, &dp), S_OK);
    CHECK(dp.fGain == -18 && dp.fEdge == 15 && dp.fPostEQCenterFrequency == 2400 && dp.fPreLowpassCutoff == 8000);
    dp.fGain = 1;
    CHECK_HR(IDirectSoundFXDistortion_SetAllParameters(di, &dp), E_INVALIDARG);
    dp.fGain = -60; dp.fPreLowpassCutoff = 99;
    CHECK_HR(IDirectSoundFXDistortion_SetAllParameters(di, &dp), E_INVALIDARG);
    dp.fPreLowpassCutoff = 100;
    CHECK_HR(IDirectSoundFXDistortion_SetAllParameters(di, &dp), S_OK);
    IDirectSoundFXDistortion_Release(di);
    IDirectSoundFXCompressor8 *co; DSFXCompressor kp;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_COMPRESSOR, 0, &IID_IDirectSoundFXCompressor8, (void **)&co), DS_OK);
    CHECK_HR(IDirectSoundFXCompressor_GetAllParameters(co, &kp), S_OK);
    CHECK(kp.fGain == 0 && kp.fAttack == 10 && kp.fRelease == 200 && kp.fThreshold == -20 && kp.fRatio == 3 && kp.fPredelay == 4);
    kp.fRatio = 0.5f;
    CHECK_HR(IDirectSoundFXCompressor_SetAllParameters(co, &kp), E_INVALIDARG);
    kp.fRatio = 100; kp.fRelease = 49;
    CHECK_HR(IDirectSoundFXCompressor_SetAllParameters(co, &kp), E_INVALIDARG);
    kp.fRelease = 3000;
    CHECK_HR(IDirectSoundFXCompressor_SetAllParameters(co, &kp), S_OK);
    IDirectSoundFXCompressor_Release(co);
    IDirectSoundFXParamEq8 *eq; DSFXParamEq qp;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_PARAMEQ, 0, &IID_IDirectSoundFXParamEq8, (void **)&eq), DS_OK);
    CHECK_HR(IDirectSoundFXParamEq_GetAllParameters(eq, &qp), S_OK);
    CHECK(qp.fCenter == 8000 && qp.fBandwidth == 12 && qp.fGain == 0);
    qp.fGain = 15.5f;
    CHECK_HR(IDirectSoundFXParamEq_SetAllParameters(eq, &qp), E_INVALIDARG);
    qp.fGain = -15; qp.fCenter = 79;
    CHECK_HR(IDirectSoundFXParamEq_SetAllParameters(eq, &qp), E_INVALIDARG);
    qp.fCenter = 16000;
    CHECK_HR(IDirectSoundFXParamEq_SetAllParameters(eq, &qp), S_OK);
    IDirectSoundFXParamEq_Release(eq);
    IDirectSoundFXWavesReverb8 *wr; DSFXWavesReverb wp;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_WAVES_REVERB, 0, &IID_IDirectSoundFXWavesReverb8, (void **)&wr), DS_OK);
    CHECK_HR(IDirectSoundFXWavesReverb_GetAllParameters(wr, &wp), S_OK);
    CHECK(wp.fInGain == 0 && wp.fReverbMix == 0 && wp.fReverbTime == 1000 && fabsf(wp.fHighFreqRTRatio - 0.001f) < 1e-6f);
    wp.fHighFreqRTRatio = 1;
    CHECK_HR(IDirectSoundFXWavesReverb_SetAllParameters(wr, &wp), E_INVALIDARG);
    wp.fHighFreqRTRatio = 0.5f; wp.fReverbTime = 3000;
    CHECK_HR(IDirectSoundFXWavesReverb_SetAllParameters(wr, &wp), S_OK);
    IDirectSoundFXWavesReverb_Release(wr);
    IDirectSoundFXI3DL2Reverb8 *ir; DSFXI3DL2Reverb ip; DWORD preset; LONG q;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_I3DL2REVERB, 0, &IID_IDirectSoundFXI3DL2Reverb8, (void **)&ir), DS_OK);
    CHECK_HR(IDirectSoundFXI3DL2Reverb_GetAllParameters(ir, &ip), S_OK);
    CHECK(ip.lRoom == DSFX_I3DL2REVERB_ROOM_DEFAULT && ip.lReflections == DSFX_I3DL2REVERB_REFLECTIONS_DEFAULT &&
          fabsf(ip.flDecayTime - DSFX_I3DL2REVERB_DECAYTIME_DEFAULT) < 1e-6f);
    CHECK_HR(IDirectSoundFXI3DL2Reverb_SetPreset(ir, DSFX_I3DL2_ENVIRONMENT_PRESET_PLATE + 1), E_INVALIDARG);
    CHECK_HR(IDirectSoundFXI3DL2Reverb_SetPreset(ir, DSFX_I3DL2_ENVIRONMENT_PRESET_HANGAR), S_OK);
    CHECK_HR(IDirectSoundFXI3DL2Reverb_GetPreset(ir, &preset), S_OK);
    CHECK(preset == DSFX_I3DL2_ENVIRONMENT_PRESET_HANGAR);
    CHECK_HR(IDirectSoundFXI3DL2Reverb_GetAllParameters(ir, &ip), S_OK);
    CHECK(fabsf(ip.flDecayTime - 10.05f) < 1e-4f && ip.lReverb == 198);
    CHECK_HR(ir->lpVtbl->SetQuality(ir, 4), E_INVALIDARG);
    CHECK_HR(ir->lpVtbl->SetQuality(ir, 3), S_OK);
    CHECK_HR(ir->lpVtbl->GetQuality(ir, &q), S_OK);
    CHECK(q == 3);
    ip.flDecayTime = 0.05f;
    CHECK_HR(IDirectSoundFXI3DL2Reverb_SetAllParameters(ir, &ip), E_INVALIDARG);
    ip.flDecayTime = 20;
    CHECK_HR(IDirectSoundFXI3DL2Reverb_SetAllParameters(ir, &ip), S_OK);
    /* the effects run in the mixer; the parameter objects outlive the buffer's chain */
    fill_tone((IDirectSoundBuffer *)b8, &w, 440, 0.3);
    CHECK_HR(IDirectSoundBuffer8_Play(b8, 0, 0, DSBPLAY_LOOPING), DS_OK);
    Sleep(100);
    CHECK_HR(IDirectSoundBuffer8_Stop(b8), DS_OK);
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 0, NULL, NULL), DS_OK);
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_All_Objects_, 0, &IID_IUnknown, &obj), DSERR_OBJECTNOTFOUND);
    CHECK_HR(IDirectSoundFXI3DL2Reverb_SetPreset(ir, DSFX_I3DL2_ENVIRONMENT_PRESET_CAVE), S_OK);   /* detached: still works */
    CHECK(IDirectSoundFXI3DL2Reverb_Release(ir) == 0);
    IDirectSoundBuffer8_Release(n8);
    IDirectSoundBuffer8_Release(b8);
    IDirectSoundBuffer_Release(nofx);
    IDirectSoundBuffer_Release(b);
}

/* ------------------------------------------------------------------ capture and full duplex without devices */

/* ------------------------------------------------------------------ the standard effects as DMOs */
/* a plain IMediaBuffer over a byte array */
typedef struct { IMediaBuffer iface; BYTE *data; DWORD len, max; LONG ref; } membuf;
static HRESULT WINAPI mb_qi(IMediaBuffer *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaBuffer)) { *out = This; IMediaBuffer_AddRef(This); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(IMediaBuffer *This) { return InterlockedIncrement(&((membuf *)This)->ref); }
static ULONG WINAPI mb_release(IMediaBuffer *This) { return InterlockedDecrement(&((membuf *)This)->ref); }
static HRESULT WINAPI mb_setlen(IMediaBuffer *This, DWORD n) { membuf *m = (membuf *)This; if (n > m->max) return E_INVALIDARG; m->len = n; return S_OK; }
static HRESULT WINAPI mb_getmax(IMediaBuffer *This, DWORD *n) { *n = ((membuf *)This)->max; return S_OK; }
static HRESULT WINAPI mb_get(IMediaBuffer *This, BYTE **b, DWORD *n) { membuf *m = (membuf *)This; if (b) *b = m->data; if (n) *n = m->len; return S_OK; }
static IMediaBufferVtbl mb_vtbl = { mb_qi, mb_addref, mb_release, mb_setlen, mb_getmax, mb_get };
static void mb_init(membuf *m, BYTE *d, DWORD len, DWORD max) { m->iface.lpVtbl = &mb_vtbl; m->data = d; m->len = len; m->max = max; m->ref = 1; }

static DMO_MEDIA_TYPE audio_type(WAVEFORMATEX *w, WORD tag, DWORD rate, WORD bits, WORD ch)
{
    make_wfx(w, tag, rate, bits, ch);
    DMO_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Audio;
    mt.subtype = tag == WAVE_FORMAT_IEEE_FLOAT ? MEDIASUBTYPE_IEEE_FLOAT : MEDIASUBTYPE_PCM;
    mt.formattype = FORMAT_WaveFormatEx;
    mt.cbFormat = sizeof *w;
    mt.pbFormat = (BYTE *)w;
    return mt;
}
static int zeros16(const short *x, int n) { int z = 0; for (int i = 0; i < n; i++) z += x[i] == 0; return z; }

/* The nine effects are COM classes and DMOs (dsdmo.dll on Windows; Wine's dsdmo and dsound8 tests):
 * IMediaObject, IMediaObjectInPlace, IMediaParams and IMediaParamInfo next to their parameter
 * interface, PCM 8/16-bit or float, mono or stereo, processed in place (bug: no DMO interfaces, so
 * GetObjectInPath(IID_IMediaObject) failed and the effects could not be created on their own). */
/* IMediaParams in the Windows SDK's method order (mingw-w64's medparam.h lists AddEnvelope and
 * FlushEnvelope first, which is not the order Windows' and Wine's objects have) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaParams *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMediaParams *);
    ULONG (WINAPI *Release)(IMediaParams *);
    HRESULT (WINAPI *GetParam)(IMediaParams *, DWORD, MP_DATA *);
    HRESULT (WINAPI *SetParam)(IMediaParams *, DWORD, MP_DATA);
    HRESULT (WINAPI *AddEnvelope)(IMediaParams *, DWORD, DWORD, MP_ENVELOPE_SEGMENT *);
    HRESULT (WINAPI *FlushEnvelope)(IMediaParams *, DWORD, REFERENCE_TIME, REFERENCE_TIME);
    HRESULT (WINAPI *SetTimeFormat)(IMediaParams *, GUID, MP_TIMEDATA);
} sdk_media_params_vtbl;
#define MPV(p) (*(const sdk_media_params_vtbl **)(p))
#undef IMediaParams_GetParam
#undef IMediaParams_SetParam
#undef IMediaParams_SetTimeFormat
#define IMediaParams_GetParam(p, i, v) MPV(p)->GetParam(p, i, v)
#define IMediaParams_SetParam(p, i, v) MPV(p)->SetParam(p, i, v)
#define IMediaParams_SetTimeFormat(p, g, t) MPV(p)->SetTimeFormat(p, g, t)
DEFINE_GUID(GUID_TIME_REFERENCE, 0x93ad712b, 0xdaa0, 0x4ffe, 0xbc, 0x81, 0xb0, 0xce, 0x50, 0x0f, 0xcd, 0xd9);   /* medparam.h (Windows SDK) */
static void test_dmo(IDirectSound8 *ds)
{
    static const GUID *const cls[9] = { &GUID_DSFX_STANDARD_GARGLE, &GUID_DSFX_STANDARD_CHORUS, &GUID_DSFX_STANDARD_FLANGER,
        &GUID_DSFX_STANDARD_ECHO, &GUID_DSFX_STANDARD_DISTORTION, &GUID_DSFX_STANDARD_COMPRESSOR, &GUID_DSFX_STANDARD_PARAMEQ,
        &GUID_DSFX_WAVES_REVERB, &GUID_DSFX_STANDARD_I3DL2REVERB };
    static const GUID *const iids[9] = { &IID_IDirectSoundFXGargle, &IID_IDirectSoundFXChorus, &IID_IDirectSoundFXFlanger,
        &IID_IDirectSoundFXEcho, &IID_IDirectSoundFXDistortion, &IID_IDirectSoundFXCompressor, &IID_IDirectSoundFXParamEq,
        &IID_IDirectSoundFXWavesReverb, &IID_IDirectSoundFXI3DL2Reverb };
    static const GUID *const dmo_iids[4] = { &IID_IMediaObject, &IID_IMediaObjectInPlace, &IID_IMediaParams, &IID_IMediaParamInfo };
    for (int i = 0; i < 9; i++) {
        IUnknown *u = NULL, *x = NULL, *back = NULL;
        CHECK_HR(CoCreateInstance(cls[i], NULL, CLSCTX_INPROC_SERVER, iids[i], (void **)&u), S_OK);
        if (!u) continue;
        for (int k = 0; k < 4; k++) {
            x = back = NULL;
            CHECK_HR(IUnknown_QueryInterface(u, dmo_iids[k], (void **)&x), S_OK);
            if (x) CHECK_HR(IUnknown_QueryInterface(x, iids[i], (void **)&back), S_OK);
            CHECK(back == u);   /* one object */
            if (back) IUnknown_Release(back);
            if (x) IUnknown_Release(x);
        }
        CHECK(IUnknown_Release(u) == 0);
    }

    /* media types */
    IMediaObject *mo = NULL;
    CHECK_HR(CoCreateInstance(&GUID_DSFX_STANDARD_GARGLE, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject, (void **)&mo), S_OK);
    if (!mo) return;
    WAVEFORMATEX w, w2;
    DMO_MEDIA_TYPE mt = audio_type(&w, WAVE_FORMAT_PCM, 48000, 16, 1), mt2, cur;
    DWORD a, b2, c;
    CHECK_HR(IMediaObject_GetStreamCount(mo, &a, &b2), S_OK);
    CHECK(a == 1 && b2 == 1);
    CHECK_HR(IMediaObject_GetStreamCount(mo, NULL, &b2), E_POINTER);
    CHECK_HR(IMediaObject_SetInputType(mo, 1, &mt, 0), DMO_E_INVALIDSTREAMINDEX);
    CHECK_HR(IMediaObject_SetInputType(mo, 0, NULL, 0), E_POINTER);
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0x80), E_INVALIDARG);
    mt.majortype = MEDIATYPE_Video;
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), DMO_E_TYPE_NOT_ACCEPTED);
    mt.majortype = MEDIATYPE_Audio; mt.formattype = FORMAT_None;
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), DMO_E_TYPE_NOT_ACCEPTED);
    mt.formattype = FORMAT_WaveFormatEx; mt.cbFormat = 10;
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), DMO_E_TYPE_NOT_ACCEPTED);   /* format block too small */
    mt.cbFormat = sizeof w;
    mt2 = audio_type(&w2, WAVE_FORMAT_PCM, 48000, 24, 1);
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt2, 0), DMO_E_TYPE_NOT_ACCEPTED);   /* 24-bit */
    mt2 = audio_type(&w2, WAVE_FORMAT_PCM, 48000, 16, 3);
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt2, 0), DMO_E_TYPE_NOT_ACCEPTED);   /* three channels */
    CHECK_HR(IMediaObject_SetOutputType(mo, 0, &mt, 0), DMO_E_TYPE_NOT_ACCEPTED);   /* no input type yet */
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, DMO_SET_TYPEF_TEST_ONLY), S_OK);
    CHECK_HR(IMediaObject_GetInputCurrentType(mo, 0, &cur), DMO_E_TYPE_NOT_SET);   /* a test sets nothing */
    CHECK_HR(IMediaObject_GetOutputType(mo, 0, 0, &cur), DMO_E_TYPE_NOT_SET);
    CHECK_HR(IMediaObject_GetInputType(mo, 0, 0, &cur), S_OK);
    CHECK(IsEqualGUID(&cur.majortype, &MEDIATYPE_Audio) && IsEqualGUID(&cur.subtype, &MEDIASUBTYPE_PCM) && !cur.pbFormat);
    CHECK_HR(IMediaObject_GetInputType(mo, 0, 2, &cur), DMO_E_NO_MORE_ITEMS);
    BYTE pcm[960];
    IMediaObjectInPlace *ip = NULL;
    IMediaObject_QueryInterface(mo, &IID_IMediaObjectInPlace, (void **)&ip);
    CHECK(ip != NULL);
    if (!ip) { IMediaObject_Release(mo); return; }
    CHECK_HR(IMediaObjectInPlace_Process(ip, sizeof pcm, pcm, 0, 0), DMO_E_TYPE_NOT_SET);
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), S_OK);
    CHECK_HR(IMediaObjectInPlace_Process(ip, sizeof pcm, pcm, 0, 0), DMO_E_TYPE_NOT_SET);   /* no output type */
    mt2 = audio_type(&w2, WAVE_FORMAT_PCM, 44100, 16, 1);
    CHECK_HR(IMediaObject_SetOutputType(mo, 0, &mt2, 0), DMO_E_TYPE_NOT_ACCEPTED);   /* the output is the input format */
    CHECK_HR(IMediaObject_SetOutputType(mo, 0, &mt, 0), S_OK);
    CHECK_HR(IMediaObject_GetInputCurrentType(mo, 0, &cur), S_OK);
    CHECK(cur.cbFormat >= sizeof w && cur.pbFormat && !memcmp(cur.pbFormat, &w, sizeof w));
    CoTaskMemFree(cur.pbFormat);
    CHECK_HR(IMediaObject_GetInputSizeInfo(mo, 0, &a, &b2, &c), S_OK);
    CHECK(a == 2 && b2 == 0 && c == 1);
    REFERENCE_TIME lat = 5;
    CHECK_HR(IMediaObjectInPlace_GetLatency(ip, &lat), S_OK);
    CHECK(lat == 0);
    CHECK_HR(IMediaObjectInPlace_GetLatency(ip, NULL), E_POINTER);

    /* processing in place: a square-wave gargle at 1 kHz on DC silences every other 24 samples */
    IDirectSoundFXGargle *ga = NULL;
    IMediaObject_QueryInterface(mo, &IID_IDirectSoundFXGargle, (void **)&ga);
    DSFXGargle gp = { 1000, DSFXGARGLE_WAVE_SQUARE };
    CHECK(ga && IDirectSoundFXGargle_SetAllParameters(ga, &gp) == S_OK);
    IMediaObjectInPlace *twin = NULL;   /* a clone: same parameters and types, its own state */
    CHECK_HR(IMediaObjectInPlace_Clone(ip, &twin), S_OK);
    CHECK_HR(IMediaObjectInPlace_Clone(ip, NULL), E_POINTER);
    short *s16 = (short *)pcm;
    for (int i = 0; i < 480; i++) s16[i] = 16384;
    CHECK_HR(IMediaObjectInPlace_Process(ip, sizeof pcm, NULL, 0, 0), E_POINTER);
    CHECK_HR(IMediaObjectInPlace_Process(ip, sizeof pcm, pcm, 0, 0x10), E_INVALIDARG);
    CHECK_HR(IMediaObjectInPlace_Process(ip, sizeof pcm, pcm, 0, 0), S_OK);
    int z = zeros16(s16, 480);
    CHECK(z >= 230 && z <= 250 && s16[0] == 16384 && s16[30] == 0);
    if (twin) {
        IDirectSoundFXGargle *tg = NULL;
        DSFXGargle tp = { 0, 0 };
        IMediaObjectInPlace_QueryInterface(twin, &IID_IDirectSoundFXGargle, (void **)&tg);
        CHECK(tg && IDirectSoundFXGargle_GetAllParameters(tg, &tp) == S_OK && tp.dwRateHz == 1000 && tp.dwWaveShape == DSFXGARGLE_WAVE_SQUARE);
        if (tg) IDirectSoundFXGargle_Release(tg);
        /* the same input through ProcessInput/ProcessOutput of the clone gives the same output */
        IMediaObject *tmo = NULL;
        IMediaObjectInPlace_QueryInterface(twin, &IID_IMediaObject, (void **)&tmo);
        BYTE in[960], out[960];
        short *i16 = (short *)in;
        for (int i = 0; i < 480; i++) i16[i] = 16384;
        membuf mi, mo2;
        mb_init(&mi, in, sizeof in, sizeof in);
        mb_init(&mo2, out, 0, 600);   /* too small for all of it */
        DMO_OUTPUT_DATA_BUFFER ob = { &mo2.iface, 0, 0, 0 };
        DWORD status = 7, flags = 0;
        if (tmo) {
            CHECK_HR(IMediaObject_ProcessOutput(tmo, 0, 1, &ob, &status), S_FALSE);   /* nothing given yet */
            CHECK_HR(IMediaObject_ProcessInput(tmo, 1, &mi.iface, 0, 0, 0), DMO_E_INVALIDSTREAMINDEX);
            CHECK_HR(IMediaObject_ProcessInput(tmo, 0, NULL, 0, 0, 0), E_POINTER);
            CHECK_HR(IMediaObject_ProcessInput(tmo, 0, &mi.iface, 0, 0, 0), S_OK);
            CHECK(mi.ref == 2);   /* held */
            CHECK_HR(IMediaObject_ProcessInput(tmo, 0, &mi.iface, 0, 0, 0), DMO_E_NOTACCEPTING);
            CHECK_HR(IMediaObject_GetInputStatus(tmo, 0, &flags), S_OK);
            CHECK(flags == 0);
            CHECK_HR(IMediaObject_ProcessOutput(tmo, 0, 2, &ob, &status), E_INVALIDARG);
            CHECK_HR(IMediaObject_ProcessOutput(tmo, 0, 1, &ob, &status), S_OK);
            CHECK(mo2.len == 600 && (ob.dwStatus & DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE));
            CHECK(!memcmp(out, pcm, 600));
            mb_init(&mo2, out + 600, 0, 600);
            CHECK_HR(IMediaObject_ProcessOutput(tmo, 0, 1, &ob, &status), S_OK);
            CHECK(mo2.len == 360 && !(ob.dwStatus & DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE) && mi.ref == 1);   /* used up, released */
            CHECK(!memcmp(out, pcm, sizeof pcm));
            CHECK_HR(IMediaObject_GetInputStatus(tmo, 0, &flags), S_OK);
            CHECK(flags == DMO_INPUT_STATUSF_ACCEPT_DATA);
            /* Flush drops held input */
            mb_init(&mi, in, sizeof in, sizeof in);
            CHECK_HR(IMediaObject_ProcessInput(tmo, 0, &mi.iface, 0, 0, 0), S_OK);
            CHECK_HR(IMediaObject_Flush(tmo), S_OK);
            CHECK(mi.ref == 1);
            IMediaObject_Release(tmo);
        }
        IMediaObjectInPlace_Release(twin);
    }
    /* float and 8-bit data */
    mt = audio_type(&w, WAVE_FORMAT_IEEE_FLOAT, 48000, 32, 1);
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), S_OK);
    CHECK_HR(IMediaObject_SetOutputType(mo, 0, &mt, 0), S_OK);
    float f32[240];
    for (int i = 0; i < 240; i++) f32[i] = 0.5f;
    CHECK_HR(IMediaObjectInPlace_Process(ip, sizeof f32, (BYTE *)f32, 0, 0), S_OK);
    CHECK(f32[0] == 0.5f && f32[30] == 0.0f);
    mt = audio_type(&w, WAVE_FORMAT_PCM, 48000, 8, 1);
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), S_OK);
    CHECK_HR(IMediaObject_GetOutputCurrentType(mo, 0, &cur), DMO_E_TYPE_NOT_SET);   /* a new input type drops the output type */
    CHECK_HR(IMediaObject_SetOutputType(mo, 0, &mt, 0), S_OK);
    memset(pcm, 192, 240);
    CHECK_HR(IMediaObjectInPlace_Process(ip, 240, pcm, 0, 0), S_OK);
    CHECK(pcm[0] == 192 && pcm[30] == 128);
    CHECK_HR(IMediaObject_SetInputType(mo, 0, NULL, DMO_SET_TYPEF_CLEAR), S_OK);
    CHECK_HR(IMediaObject_GetInputCurrentType(mo, 0, &cur), DMO_E_TYPE_NOT_SET);
    CHECK_HR(IMediaObjectInPlace_Process(ip, 240, pcm, 0, 0), DMO_E_TYPE_NOT_SET);
    if (ga) IDirectSoundFXGargle_Release(ga);
    IMediaObjectInPlace_Release(ip);
    CHECK(IMediaObject_Release(mo) == 0);
    /* Waves reverb takes no 8-bit PCM (documented) */
    CHECK_HR(CoCreateInstance(&GUID_DSFX_WAVES_REVERB, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject, (void **)&mo), S_OK);
    if (mo) {
        mt = audio_type(&w, WAVE_FORMAT_PCM, 48000, 8, 2);
        CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), DMO_E_TYPE_NOT_ACCEPTED);
        mt = audio_type(&w, WAVE_FORMAT_PCM, 48000, 16, 2);
        CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), S_OK);
        IMediaObject_Release(mo);
    }

    /* IMediaParams/IMediaParamInfo: the DSFX structure's members by index */
    IMediaParams *mp = NULL;
    IMediaParamInfo *mpi = NULL;
    IDirectSoundFXEcho *echo = NULL;
    CHECK_HR(CoCreateInstance(&GUID_DSFX_STANDARD_ECHO, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaParams, (void **)&mp), S_OK);
    if (mp) {
        MP_DATA v = 0;
        CHECK_HR(IMediaParams_GetParam(mp, 2, &v), S_OK);
        CHECK(v == 500.0f);   /* fLeftDelay */
        CHECK_HR(IMediaParams_GetParam(mp, 5, &v), E_INVALIDARG);
        CHECK_HR(IMediaParams_GetParam(mp, 0, NULL), E_POINTER);
        CHECK_HR(IMediaParams_SetParam(mp, 2, 3000.0f), E_INVALIDARG);   /* beyond 2000 ms */
        CHECK_HR(IMediaParams_SetParam(mp, 2, 250.0f), S_OK);
        IMediaParams_QueryInterface(mp, &IID_IDirectSoundFXEcho, (void **)&echo);
        DSFXEcho ep;
        CHECK(echo && IDirectSoundFXEcho_GetAllParameters(echo, &ep) == S_OK && ep.fLeftDelay == 250.0f);
        CHECK_HR(IMediaParams_SetParam(mp, 4, 1.0f), S_OK);   /* lPanDelay: a whole number */
        CHECK(echo && IDirectSoundFXEcho_GetAllParameters(echo, &ep) == S_OK && ep.lPanDelay == 1);
        CHECK_HR(IMediaParams_SetTimeFormat(mp, GUID_TIME_REFERENCE, 0), S_OK);
        CHECK_HR(IMediaParams_SetTimeFormat(mp, GUID_NULL, 0), E_INVALIDARG);
        IMediaParams_QueryInterface(mp, &IID_IMediaParamInfo, (void **)&mpi);
        DWORD np = 0;
        MP_PARAMINFO pi;
        CHECK(mpi && IMediaParamInfo_GetParamCount(mpi, &np) == S_OK && np == 5);
        CHECK(mpi && IMediaParamInfo_GetParamInfo(mpi, 0, &pi) == S_OK && pi.mpType == MPT_FLOAT && pi.mpdMinValue == 0 &&
              pi.mpdMaxValue == 100 && pi.mpdNeutralValue == 50 && !lstrcmpW(pi.szLabel, L"WetDryMix"));
        CHECK(mpi && IMediaParamInfo_GetParamInfo(mpi, 5, &pi) == E_INVALIDARG);
        GUID tf;
        CHECK(mpi && IMediaParamInfo_GetSupportedTimeFormat(mpi, 0, &tf) == S_OK && IsEqualGUID(&tf, &GUID_TIME_REFERENCE));
        if (mpi) IMediaParamInfo_Release(mpi);
        if (echo) IDirectSoundFXEcho_Release(echo);
        CHECK(IMediaParams_Release(mp) == 0);
    }
    CHECK_HR(CoCreateInstance(&GUID_DSFX_STANDARD_I3DL2REVERB, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaParams, (void **)&mp), S_OK);
    if (mp) {
        MP_DATA v = 0;
        CHECK_HR(IMediaParams_GetParam(mp, 0, &v), S_OK);
        CHECK(v == -1000.0f);   /* lRoom */
        CHECK_HR(IMediaParams_SetParam(mp, 0, -900.4f), S_OK);
        CHECK_HR(IMediaParams_GetParam(mp, 0, &v), S_OK);
        CHECK(v == -900.0f);
        CHECK_HR(IMediaParams_SetParam(mp, 0, 1.0f), E_INVALIDARG);
        IMediaParams_Release(mp);
    }

}

/* SetParam against SetAllParameters from another thread: no lost update (bug: SetParam's
 * read-modify-write could put back a value SetAllParameters had just changed) */
static IMediaParams *race_mp;
static volatile LONG race_stop;
static DWORD WINAPI race_setparam(void *p)
{
    (void)p;
    for (int i = 0; !race_stop; i++) IMediaParams_SetParam(race_mp, 2, (float)(100 + i % 500));   /* fLeftDelay only */
    return 0;
}
static void test_dmo_races_and_types(void)
{
    IDirectSoundFXEcho *echo = NULL;
    CHECK_HR(CoCreateInstance(&GUID_DSFX_STANDARD_ECHO, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSoundFXEcho, (void **)&echo), S_OK);
    if (!echo) return;
    IDirectSoundFXEcho_QueryInterface(echo, &IID_IMediaParams, (void **)&race_mp);
    race_stop = 0;
    HANDLE t = CreateThread(NULL, 0, race_setparam, NULL, 0, NULL);
    int lost = 0;
    for (int k = 0; k < 20000; k++) {
        DSFXEcho ep;
        IDirectSoundFXEcho_GetAllParameters(echo, &ep);
        ep.fFeedback = (float)(k % 100);
        IDirectSoundFXEcho_SetAllParameters(echo, &ep);
        IDirectSoundFXEcho_GetAllParameters(echo, &ep);
        if (ep.fFeedback != (float)(k % 100)) lost++;   /* only this thread writes fFeedback */
    }
    race_stop = 1;
    WaitForSingleObject(t, 5000);
    CloseHandle(t);
    printf("SetParam vs SetAllParameters: %d lost updates\n", lost);
    CHECK(lost == 0);
    IMediaParams_Release(race_mp);

    /* inconsistent formats are refused (bug: nBlockAlign 0 was taken and ProcessOutput divided by it) */
    IMediaObject *mo = NULL;
    IDirectSoundFXEcho_QueryInterface(echo, &IID_IMediaObject, (void **)&mo);
    WAVEFORMATEX w;
    DMO_MEDIA_TYPE mt = audio_type(&w, WAVE_FORMAT_PCM, 44100, 16, 2);
    w.nBlockAlign = 0;
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), DMO_E_TYPE_NOT_ACCEPTED);
    w.nBlockAlign = 4; w.nAvgBytesPerSec = 1;
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), DMO_E_TYPE_NOT_ACCEPTED);
    w.nAvgBytesPerSec = 44100 * 4;
    CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), S_OK);
    w.nBlockAlign = 0;
    CHECK_HR(IMediaObject_SetOutputType(mo, 0, &mt, 0), DMO_E_TYPE_NOT_ACCEPTED);
    IMediaObject_Release(mo);
    IDirectSoundFXEcho_Release(echo);

    /* DMO_INPLACE_ZERO: the input is silence, whatever the buffer holds (bug: the flag was ignored) */
    IMediaObjectInPlace *ip = NULL;
    CHECK_HR(CoCreateInstance(&GUID_DSFX_STANDARD_PARAMEQ, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObjectInPlace, (void **)&ip), S_OK);
    if (ip) {
        IMediaObjectInPlace_QueryInterface(ip, &IID_IMediaObject, (void **)&mo);
        mt = audio_type(&w, WAVE_FORMAT_PCM, 48000, 16, 1);
        CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), S_OK);
        CHECK_HR(IMediaObject_SetOutputType(mo, 0, &mt, 0), S_OK);
        short x[480];
        for (int i = 0; i < 480; i++) x[i] = 12345;
        CHECK_HR(IMediaObjectInPlace_Process(ip, sizeof x, (BYTE *)x, 0, DMO_INPLACE_ZERO), S_OK);
        int nz = 0;
        for (int i = 0; i < 480; i++) nz += x[i] != 0;
        CHECK(nz == 0);
        IMediaObject_Release(mo);
        IMediaObjectInPlace_Release(ip);
    }
}

/* an effect object the program keeps, used on another thread while its buffer and the last IDirectSound go
 * away (topic 250; bug: a parameter call took the device lock it had read just before the buffer cleared it, and
 * the device was freed in between: a lock of freed memory, which hung or corrupted the heap). The window is a
 * few instructions wide: this stress did not hit it in 3000 rounds without the fix; it pins the contract (the
 * effect keeps working after its buffer and device are gone, from any thread) and runs the path under load. */
static IDirectSoundFXI3DL2Reverb8 *volatile fx_shared;
static volatile LONG fx_stop, fx_calls, fx_bad, fx_idle;
static DWORD WINAPI fx_hammer(void *p)
{
    (void)p;
    DWORD presets[2] = { DSFX_I3DL2_ENVIRONMENT_PRESET_HANGAR, DSFX_I3DL2_ENVIRONMENT_PRESET_PLATE };
    for (unsigned k = 0; !fx_stop; k++) {
        IDirectSoundFXI3DL2Reverb8 *ir = fx_shared;
        if (!ir) { InterlockedIncrement(&fx_idle); SwitchToThread(); continue; }
        DSFXI3DL2Reverb rp;
        if (IDirectSoundFXI3DL2Reverb_SetPreset(ir, presets[k & 1]) != S_OK) InterlockedIncrement(&fx_bad);
        if (IDirectSoundFXI3DL2Reverb_GetAllParameters(ir, &rp) != S_OK) InterlockedIncrement(&fx_bad);
        InterlockedIncrement(&fx_calls);
    }
    return 0;
}
static void test_fx_outlives_device(void)
{
    WAVEFORMATEX w;
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 16, 1);
    DSEFFECTDESC e;
    memset(&e, 0, sizeof e);
    e.dwSize = sizeof e;
    e.guidDSFXClass = GUID_DSFX_STANDARD_I3DL2REVERB;
    fx_stop = fx_calls = fx_bad = fx_idle = 0;
    HANDLE th = CreateThread(NULL, 0, fx_hammer, NULL, 0, NULL);
    int rounds = 0;
    for (int i = 0; i < 150; i++) {
        IDirectSound8 *d = NULL;
        IDirectSoundBuffer *buf = NULL;
        IDirectSoundBuffer8 *b8 = NULL;
        IDirectSoundFXI3DL2Reverb8 *ir = NULL;
        DWORD r = 0;
        if (DirectSoundCreate8(NULL, &d, NULL) != DS_OK || !d) { CHECK(0); break; }
        IDirectSound8_SetCooperativeLevel(d, hwnd, DSSCL_PRIORITY);
        CHECK_HR(create_buf(d, DSBCAPS_CTRLFX, &w, w.nAvgBytesPerSec, &buf), DS_OK);
        if (buf) IDirectSoundBuffer_QueryInterface(buf, &IID_IDirectSoundBuffer8, (void **)&b8);
        if (b8) CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 1, &e, &r), DS_OK);
        if (b8) CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_I3DL2REVERB, 0, &IID_IDirectSoundFXI3DL2Reverb8, (void **)&ir), DS_OK);
        if (ir) {
            LONG c0 = fx_calls;
            fx_shared = ir;
            while (fx_calls - c0 < 3) SwitchToThread();
            rounds++;
        }
        /* the device goes with the buffer: the IDirectSound first, then the buffer, the effect still in use */
        CHECK(IDirectSound8_Release(d) == 0);
        if (b8) IDirectSoundBuffer8_Release(b8);
        if (buf) CHECK(IDirectSoundBuffer_Release(buf) == 0);
        if (ir) {
            LONG c0 = fx_calls;
            while (fx_calls - c0 < 3) SwitchToThread();   /* the effect, detached, still works */
            fx_shared = NULL;
            c0 = fx_idle;
            while (fx_idle == c0) SwitchToThread();   /* the hammer is done with it */
            DSFXI3DL2Reverb rp;
            CHECK_HR(IDirectSoundFXI3DL2Reverb_SetPreset(ir, DSFX_I3DL2_ENVIRONMENT_PRESET_HANGAR), S_OK);
            CHECK_HR(IDirectSoundFXI3DL2Reverb_GetAllParameters(ir, &rp), S_OK);
            CHECK(fabsf(rp.flDecayTime - 10.05f) < 1e-4f);
        }
        if (ir) CHECK(IDirectSoundFXI3DL2Reverb_Release(ir) == 0);
    }
    fx_stop = 1;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CHECK(fx_bad == 0 && rounds == 150);
}

static void test_dmo_buffer(IDirectSound8 *ds)
{
    /* through a buffer: the same IMediaObject by class and by position; a failed SetFX leaves no effects */
    IDirectSoundBuffer *buf = NULL;
    IDirectSoundBuffer8 *b8 = NULL;
    WAVEFORMATEX bw;
    make_wfx(&bw, WAVE_FORMAT_PCM, 11025, 8, 1);
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLFX, &bw, 11025, &buf), DS_OK);
    if (!buf) return;
    IDirectSoundBuffer_QueryInterface(buf, &IID_IDirectSoundBuffer8, (void **)&b8);
    DSEFFECTDESC e[2];
    DWORD r[2];
    memset(e, 0, sizeof e);
    e[0].dwSize = e[1].dwSize = sizeof e[0];
    e[0].guidDSFXClass = GUID_DSFX_STANDARD_PARAMEQ;
    e[1].guidDSFXClass = GUID_DSFX_STANDARD_I3DL2REVERB;
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 2, e, r), DS_OK);
    IMediaObject *m1 = NULL, *m2 = NULL;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_All_Objects_, 1, &IID_IMediaObject, (void **)&m1), DS_OK);
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_I3DL2REVERB, 0, &IID_IMediaObject, (void **)&m2), DS_OK);
    CHECK(m1 && m1 == m2);
    /* attached: the types are the buffer's format, and no other is taken (bug: any type was set,
     * reconfiguring the effect under the mixer) */
    if (m1) {
        DMO_MEDIA_TYPE cur;
        CHECK_HR(IMediaObject_GetInputCurrentType(m1, 0, &cur), S_OK);
        CHECK(cur.pbFormat && !memcmp(cur.pbFormat, &bw, sizeof bw - 2));
        CoTaskMemFree(cur.pbFormat);
        WAVEFORMATEX ow;
        DMO_MEDIA_TYPE omt = audio_type(&ow, WAVE_FORMAT_PCM, 48000, 16, 2);
        CHECK_HR(IMediaObject_SetInputType(m1, 0, &omt, 0), DMO_E_TYPE_NOT_ACCEPTED);
        CHECK_HR(IMediaObject_SetInputType(m1, 0, NULL, DMO_SET_TYPEF_CLEAR), DMO_E_TYPE_NOT_ACCEPTED);
        omt = audio_type(&ow, WAVE_FORMAT_PCM, 11025, 8, 1);
        CHECK_HR(IMediaObject_SetInputType(m1, 0, &omt, 0), S_OK);   /* the buffer's own format */
        CHECK_HR(IMediaObject_Flush(m1), S_OK);                     /* keeps device mixing rate while attached */
    }
    if (m2) IMediaObject_Release(m2);
    e[1].guidDSFXClass = GUID_NULL;
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 2, e, r), REGDB_E_CLASSNOTREG);
    CHECK(r[0] == DSFXR_PRESENT && r[1] == DSFXR_UNKNOWN);
    if (m1) {   /* off the buffer now: no types, any may be set */
        DMO_MEDIA_TYPE cur;
        CHECK_HR(IMediaObject_GetInputCurrentType(m1, 0, &cur), DMO_E_TYPE_NOT_SET);
        WAVEFORMATEX ow;
        DMO_MEDIA_TYPE omt = audio_type(&ow, WAVE_FORMAT_PCM, 48000, 16, 2);
        CHECK_HR(IMediaObject_SetInputType(m1, 0, &omt, 0), S_OK);
        IMediaObject_Release(m1);
    }
    m1 = (IMediaObject *)1;
    CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_All_Objects_, 0, &IID_IUnknown, (void **)&m1), DSERR_OBJECTNOTFOUND);   /* bug: the old effects stayed */
    IDirectSoundBuffer8_Release(b8);
    CHECK(IDirectSoundBuffer_Release(buf) == 0);
}

static void test_capture_nodev(void)
{
    IDirectSoundCapture *c = (IDirectSoundCapture *)1;
    IDirectSoundFullDuplex *fd = (IDirectSoundFullDuplex *)1;
    IDirectSoundCaptureBuffer8 *cb = NULL;
    IDirectSoundBuffer8 *rb = NULL;
    DSCCAPS caps = { sizeof caps };
    WAVEFORMATEX w;
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 1);
    DSCBUFFERDESC cd = { sizeof cd, 0, 44100, 0, &w };
    DSBUFFERDESC rd = { sizeof rd, 0, 44100, 0, &w };
    CHECK_HR(DirectSoundCaptureCreate(NULL, NULL, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(DirectSoundCaptureCreate8(NULL, &c, (IUnknown *)&c), DSERR_NOAGGREGATION);
    CHECK(c == (IDirectSoundCapture *)1);   /* untouched (bug: cleared; Wine's Windows-verified capture.c) */
    CHECK_HR(DirectSoundCaptureCreate(NULL, &c, (IUnknown *)&c), DSERR_NOAGGREGATION);
    CHECK(c == (IDirectSoundCapture *)1);
    CHECK_HR(DirectSoundCaptureCreate(NULL, &c, NULL), DSERR_NODRIVER);
    CHECK_HR(DirectSoundCaptureCreate8(&DSDEVID_DefaultPlayback, &c, NULL), DSERR_NODRIVER);
    CHECK_HR(CoCreateInstance(&CLSID_DirectSoundCapture8, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSoundCapture, (void **)&c), S_OK);
    if (c) {
        IDirectSoundCaptureBuffer *b;
        CHECK_HR(IDirectSoundCapture_GetCaps(c, &caps), DSERR_UNINITIALIZED);
        CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &cd, &b, NULL), DSERR_UNINITIALIZED);
        CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &cd, &b, (IUnknown *)c), DSERR_NOAGGREGATION);
        CHECK_HR(IDirectSoundCapture_Initialize(c, NULL), DSERR_NODRIVER);
        IDirectSoundCapture_Release(c);
    }
    CHECK_HR(DirectSoundFullDuplexCreate(NULL, NULL, &cd, &rd, hwnd, DSSCL_PRIORITY, NULL, &cb, &rb, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(DirectSoundFullDuplexCreate(NULL, NULL, &cd, &rd, hwnd, DSSCL_PRIORITY, &fd, &cb, &rb, NULL), DSERR_NODRIVER);
    CHECK(fd == NULL);
    CHECK_HR(CoCreateInstance(&CLSID_DirectSoundFullDuplex, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSoundFullDuplex, (void **)&fd), S_OK);
    if (fd) {
        IDirectSound8 *ds = NULL;
        CHECK_HR(IDirectSoundFullDuplex_QueryInterface(fd, &IID_IDirectSound8, (void **)&ds), E_NOINTERFACE);   /* not initialized */
        CHECK_HR(IDirectSoundFullDuplex_Initialize(fd, NULL, NULL, NULL, &rd, hwnd, DSSCL_PRIORITY, &cb, &rb), E_INVALIDARG);
        CHECK_HR(IDirectSoundFullDuplex_Initialize(fd, NULL, NULL, &cd, &rd, hwnd, DSSCL_PRIORITY, &cb, &rb), DSERR_NODRIVER);
        IDirectSoundFullDuplex_Release(fd);
    }
}

/* ------------------------------------------------------------------ the mix, recorded through WASAPI loopback */

static double goertzel(const float *x, int n, int stride, double f, double rate)
{
    double k = 2 * cos(2 * M_PI * f / rate), s1 = 0, s2 = 0;
    for (int i = 0; i < n; i++) { double s0 = x[i * stride] + k * s1 - s2; s2 = s1; s1 = s0; }
    return sqrt(fabs(s1 * s1 + s2 * s2 - k * s1 * s2)) / n * 2;   /* the amplitude of that frequency */
}
typedef struct { IAudioClient *c; IAudioCaptureClient *cc; UINT32 rate, ch; float buf[48000 * 8]; UINT32 n; } Rec;
static Rec rec;
static int rec_start(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    WAVEFORMATEX *mf = NULL;
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) != S_OK) return 0;
    HRESULT hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    if (hr == S_OK) hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&rec.c);
    if (hr == S_OK) hr = IAudioClient_GetMixFormat(rec.c, &mf);
    if (hr == S_OK) { rec.rate = mf->nSamplesPerSec; rec.ch = mf->nChannels; }
    if (hr == S_OK) hr = IAudioClient_Initialize(rec.c, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 10000000, 0, mf, NULL);
    if (hr == S_OK) hr = IAudioClient_GetService(rec.c, &IID_IAudioCaptureClient, (void **)&rec.cc);
    if (hr == S_OK) hr = IAudioClient_Start(rec.c);
    CoTaskMemFree(mf);
    if (dev) IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    return hr == S_OK && rec.ch >= 2 && rec.ch <= 8;
}
static void rec_pump(DWORD ms, int keep)   /* records `ms` of the endpoint's output (keep = 0: discard it) */
{
    DWORD t0 = GetTickCount();
    if (keep) rec.n = 0;
    do {
        BYTE *d; UINT32 n; DWORD fl;
        while (IAudioCaptureClient_GetBuffer(rec.cc, &d, &n, &fl, NULL, NULL) == S_OK && n) {
            for (UINT32 i = 0; keep && i < n && (rec.n + 1) * rec.ch <= sizeof rec.buf / sizeof *rec.buf; i++, rec.n++)
                for (UINT32 c = 0; c < rec.ch; c++) rec.buf[rec.n * rec.ch + c] = (fl & AUDCLNT_BUFFERFLAGS_SILENT) ? 0 : ((float *)d)[i * rec.ch + c];
            IAudioCaptureClient_ReleaseBuffer(rec.cc, n);
        }
        Sleep(5);
    } while (GetTickCount() - t0 < ms);
}
/* settles until two 150 ms windows agree within 0.5 dB on both sides (the desktop's sink may run
 * at a large quantum under load, so a change can take longer than a fixed 250 ms to reach the
 * monitor: the test went flaky, the mixer was right), then records three 150 ms windows and takes
 * the median of each side: a dropout of the loaded sound server in one window (a stretch of
 * silence, about -1.6 dB over a 300 ms window) does not move the level. rec.buf keeps the last. */
static double median3(double a, double b, double c) { return a > b ? (b > c ? b : a > c ? c : a) : (a > c ? a : b > c ? c : b); }
static void measure(double f, double *l, double *r)
{
    double pl = -1, pr = -1, wl[3], wr[3];
    rec_pump(150, 0);
    for (int i = 0; i < 12; i++) {
        rec_pump(150, 1);
        double cl = goertzel(rec.buf, rec.n, rec.ch, f, rec.rate), cr = goertzel(rec.buf + 1, rec.n, rec.ch, f, rec.rate);
        double dl = 20 * log10((cl + 1e-4) / (pl + 1e-4)), dr = 20 * log10((cr + 1e-4) / (pr + 1e-4));
        if (pl >= 0 && fabs(dl) < 0.5 && fabs(dr) < 0.5) break;
        pl = cl; pr = cr;
    }
    for (int i = 0; i < 3; i++) {
        rec_pump(150, 1);
        wl[i] = goertzel(rec.buf, rec.n, rec.ch, f, rec.rate);
        wr[i] = goertzel(rec.buf + 1, rec.n, rec.ch, f, rec.rate);
    }
    *l = median3(wl[0], wl[1], wl[2]);
    *r = median3(wr[0], wr[1], wr[2]);
    if (getenv("DSDBG")) printf("measure %.0f Hz: L %.4f R %.4f (windows L %.4f %.4f %.4f)\n", f, *l, *r, wl[0], wl[1], wl[2]);
}
/* a level check on the live mix: measured again (up to three times) when it fails, since a loaded
 * sound server can stall longer than one window; a wrong level fails every time */
#define MEASURE_CHECK(f, pl, pr, c) do { \
    for (int t_ = 0; t_ < 3; t_++) { measure(f, pl, pr); if (c) break; if (t_ < 2) printf("note: line %d measured again: %s\n", __LINE__, #c); } \
    CHECK(c); } while (0)
static double db(double a, double b) { return 20 * log10((a + 1e-9) / (b + 1e-9)); }

static void test_mix_loopback(IDirectSound8 *ds)
{
    IDirectSoundBuffer *b, *b2, *b3d;
    IDirectSound3DBuffer *p3 = NULL;
    WAVEFORMATEX w;
    double l, r, l0, r0;
    if (!rec_start()) { printf("FAIL: no WASAPI loopback recording\n"); fails++; return; }
    /* the loopback records the whole sink: other audio at the test's frequencies (the desktop, a test
     * run that does not share our lock) would decide the checks. Wait up to 10 s for it to end */
    for (int i = 0; ; i++) {
        double q = 0, x, y;
        static const double fq[] = { 1000, 1111, 1500, 2000 };
        rec_pump(300, 1);
        for (int k = 0; k < 4; k++) {
            x = goertzel(rec.buf, rec.n, rec.ch, fq[k], rec.rate); y = goertzel(rec.buf + 1, rec.n, rec.ch, fq[k], rec.rate);
            if (x > q) q = x;
            if (y > q) q = y;
        }
        if (q < 0.003) break;
        if (i == 10) { printf("dsound loopback: no verdict: the sink plays other audio at the test frequencies (%.4f)\n", q); return; }
        Sleep(1000);
    }
    make_wfx(&w, WAVE_FORMAT_PCM, 44100, 16, 1);
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLPAN | DSBCAPS_CTRLFREQUENCY | DSBCAPS_GLOBALFOCUS, &w, 44100 * 2, &b), DS_OK);
    if (!b) return;
    fill_tone(b, &w, 1000, 0.25);
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);
    /* centred: both sides alike */
    measure(1000, &l0, &r0);
    printf("dsound loopback: centre L %.4f R %.4f\n", l0, r0);
    CHECK(l0 > 0.02 && fabs(db(l0, r0)) < 1.5);
    /* pan: full left silences the right side; half right attenuates the left by 25 dB */
    CHECK_HR(IDirectSoundBuffer_SetPan(b, DSBPAN_LEFT), DS_OK);
    MEASURE_CHECK(1000, &l, &r, fabs(db(l, l0)) < 1.5 && db(r, l) < -40);
    CHECK_HR(IDirectSoundBuffer_SetPan(b, 2500), DS_OK);
    MEASURE_CHECK(1000, &l, &r, fabs(db(r, r0)) < 1.5 && fabs(db(l, r) + 25) < 2);
    CHECK_HR(IDirectSoundBuffer_SetPan(b, 0), DS_OK);
    /* volume in hundredths of a dB */
    CHECK_HR(IDirectSoundBuffer_SetVolume(b, -2000), DS_OK);
    MEASURE_CHECK(1000, &l, &r, fabs(db(l, l0) + 20) < 2 && fabs(db(r, r0) + 20) < 2);
    CHECK_HR(IDirectSoundBuffer_SetVolume(b, 0), DS_OK);
    /* frequency: 1 kHz data played at twice the rate is 2 kHz */
    CHECK_HR(IDirectSoundBuffer_SetFrequency(b, 88200), DS_OK);
    MEASURE_CHECK(2000, &l, &r, fabs(db(l, l0)) < 1.5);
    MEASURE_CHECK(1000, &l, &r, db(l, l0) < -30);
    CHECK_HR(IDirectSoundBuffer_SetFrequency(b, DSBFREQUENCY_ORIGINAL), DS_OK);
    /* the primary buffer's volume scales the whole mix */
    DSBUFFERDESC pd = { sizeof pd, DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRLVOLUME | DSBCAPS_CTRL3D };
    IDirectSoundBuffer *prim = NULL;
    IDirectSound3DListener *lis = NULL;
    CHECK_HR(IDirectSound8_CreateSoundBuffer(ds, &pd, &prim, NULL), DS_OK);
    if (prim) {
        CHECK_HR(IDirectSoundBuffer_SetVolume(prim, -1000), DS_OK);
        MEASURE_CHECK(1000, &l, &r, fabs(db(l, l0) + 10) < 2);
        CHECK_HR(IDirectSoundBuffer_SetVolume(prim, 0), DS_OK);
        IDirectSoundBuffer_QueryInterface(prim, &IID_IDirectSound3DListener, (void **)&lis);
    }
    /* two buffers mix: a second tone panned right */
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLPAN, &w, 44100 * 2, &b2), DS_OK);
    if (b2) {
        fill_tone(b2, &w, 1500, 0.25);
        CHECK_HR(IDirectSoundBuffer_SetPan(b, DSBPAN_LEFT), DS_OK);
        CHECK_HR(IDirectSoundBuffer_SetPan(b2, DSBPAN_RIGHT), DS_OK);
        CHECK_HR(IDirectSoundBuffer_Play(b2, 0, 0, DSBPLAY_LOOPING), DS_OK);
        double sl, sr;
        measure(1500, &sl, &sr);   /* settles on the new tone first, then records 300 ms */
        double l1 = goertzel(rec.buf, rec.n, rec.ch, 1000, rec.rate), r1 = goertzel(rec.buf + 1, rec.n, rec.ch, 1000, rec.rate);
        double l2 = goertzel(rec.buf, rec.n, rec.ch, 1500, rec.rate), r2 = goertzel(rec.buf + 1, rec.n, rec.ch, 1500, rec.rate);
        CHECK(fabs(db(l1, l0)) < 1.5 && fabs(db(r2, l0)) < 1.5 && db(r1, l1) < -40 && db(l2, r2) < -40);
        IDirectSoundBuffer_Release(b2);
    }
    IDirectSoundBuffer_Stop(b);
    /* 3D: a source to the right is louder on the right; ten times the minimum distance is 20 dB down */
    CHECK_HR(create_buf(ds, DSBCAPS_CTRL3D, &w, 44100 * 2, &b3d), DS_OK);
    if (b3d && lis) {
        DS3DLISTENER lp = { sizeof lp, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 1 }, { 0, 1, 0 }, 1, 1, 1 };
        CHECK_HR(IDirectSound3DListener_SetAllParameters(lis, &lp, DS3D_IMMEDIATE), DS_OK);   /* test_3d moved it */
        fill_tone(b3d, &w, 1000, 0.25);
        IDirectSoundBuffer_QueryInterface(b3d, &IID_IDirectSound3DBuffer, (void **)&p3);
        CHECK_HR(IDirectSound3DBuffer_SetPosition(p3, 0, 0, 1, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSoundBuffer_Play(b3d, 0, 0, DSBPLAY_LOOPING), DS_OK);
        double fl, fr;
        MEASURE_CHECK(1000, &fl, &fr, fabs(db(fl, fr)) < 1.5 && fl > 0.01);   /* ahead, at the minimum distance */
        CHECK_HR(IDirectSound3DBuffer_SetPosition(p3, 3, 0, 0, DS3D_IMMEDIATE), DS_OK);
        MEASURE_CHECK(1000, &l, &r, db(r, l) > 20);
        CHECK_HR(IDirectSound3DBuffer_SetPosition(p3, -3, 0, 0, DS3D_DEFERRED), DS_OK);   /* deferred: nothing changes yet */
        MEASURE_CHECK(1000, &l, &r, db(r, l) > 20);
        CHECK_HR(IDirectSound3DListener_CommitDeferredSettings(lis), DS_OK);
        MEASURE_CHECK(1000, &l, &r, db(l, r) > 20);
        CHECK_HR(IDirectSound3DBuffer_SetPosition(p3, 0, 0, 10, DS3D_IMMEDIATE), DS_OK);
        MEASURE_CHECK(1000, &l, &r, fabs(db(l, fl) + 20) < 2.5);
        CHECK_HR(IDirectSound3DListener_SetRolloffFactor(lis, 0, DS3D_IMMEDIATE), DS_OK);   /* no rolloff */
        MEASURE_CHECK(1000, &l, &r, fabs(db(l, fl)) < 1.5);
        CHECK_HR(IDirectSound3DListener_SetRolloffFactor(lis, 1, DS3D_IMMEDIATE), DS_OK);
        /* a source behind the listener's back when the listener turns around */
        CHECK_HR(IDirectSound3DBuffer_SetPosition(p3, 2, 0, 0, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DListener_SetOrientation(lis, 0, 0, -1, 0, 1, 0, DS3D_IMMEDIATE), DS_OK);
        measure(1000, &l, &r);
        CHECK(db(l, r) > 20);   /* facing -z, +x is on the left */
        CHECK_HR(IDirectSound3DListener_SetOrientation(lis, 0, 0, 1, 0, 1, 0, DS3D_IMMEDIATE), DS_OK);
        /* the cone: the listener outside a cone pointing away hears the outside volume */
        CHECK_HR(IDirectSound3DBuffer_SetPosition(p3, 0, 0, 1, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DBuffer_SetConeOrientation(p3, 0, 0, 1, DS3D_IMMEDIATE), DS_OK);   /* pointing away */
        CHECK_HR(IDirectSound3DBuffer_SetConeAngles(p3, 30, 60, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DBuffer_SetConeOutsideVolume(p3, -1500, DS3D_IMMEDIATE), DS_OK);
        MEASURE_CHECK(1000, &l, &r, fabs(db(l, fl) + 15) < 2);
        CHECK_HR(IDirectSound3DBuffer_SetConeOrientation(p3, 0, 0, -1, DS3D_IMMEDIATE), DS_OK);   /* towards the listener */
        MEASURE_CHECK(1000, &l, &r, fabs(db(l, fl)) < 1.5);
        /* Doppler: approaching at a tenth of the speed of sound raises the pitch by 1/0.9 */
        CHECK_HR(IDirectSound3DBuffer_SetConeAngles(p3, 360, 360, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DBuffer_SetPosition(p3, 0, 0, 1, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DBuffer_SetVelocity(p3, 0, 0, -34.33f, DS3D_IMMEDIATE), DS_OK);
        MEASURE_CHECK(1000.0 / 0.9, &l, &r, fabs(db(l, fl)) < 2);
        MEASURE_CHECK(1000, &l, &r, db(l, fl) < -20);
        /* head-relative and disabled modes */
        CHECK_HR(IDirectSound3DBuffer_SetVelocity(p3, 0, 0, 0, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DListener_SetPosition(lis, 100, 0, 0, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DBuffer_SetMode(p3, DS3DMODE_HEADRELATIVE, DS3D_IMMEDIATE), DS_OK);
        CHECK_HR(IDirectSound3DBuffer_SetPosition(p3, 3, 0, 0, DS3D_IMMEDIATE), DS_OK);   /* right of the listener, wherever it is */
        MEASURE_CHECK(1000, &l, &r, db(r, l) > 20 && r > fl * 0.2);
        CHECK_HR(IDirectSound3DBuffer_SetMode(p3, DS3DMODE_DISABLE, DS3D_IMMEDIATE), DS_OK);
        measure(1000, &l, &r);
        CHECK(fabs(db(l, r)) < 1.5 && fabs(db(l, l0)) < 1.5);   /* plain 2D playback */
        IDirectSoundBuffer_Stop(b3d);
        IDirectSound3DBuffer_Release(p3);
    }
    if (b3d) IDirectSoundBuffer_Release(b3d);
    if (lis) IDirectSound3DListener_Release(lis);
    /* effects in the signal: parametric EQ boost, gargle (square: half the time silent), compressor */
    IDirectSoundBuffer *fb = NULL;
    IDirectSoundBuffer8 *f8 = NULL;
    CHECK_HR(create_buf(ds, DSBCAPS_CTRLFX, &w, 44100 * 2, &fb), DS_OK);
    if (fb && IDirectSoundBuffer_QueryInterface(fb, &IID_IDirectSoundBuffer8, (void **)&f8) == S_OK) {
        DSEFFECTDESC e = { sizeof e, 0, GUID_DSFX_STANDARD_PARAMEQ };
        DWORD res;
        double base;
        fill_tone(fb, &w, 1000, 0.25);
        CHECK_HR(IDirectSoundBuffer8_Play(f8, 0, 0, DSBPLAY_LOOPING), DS_OK);
        measure(1000, &base, &r);
        IDirectSoundBuffer8_Stop(f8);
        CHECK_HR(IDirectSoundBuffer8_SetFX(f8, 1, &e, &res), DS_OK);
        IDirectSoundFXParamEq8 *eq = NULL;
        CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(f8, &GUID_DSFX_STANDARD_PARAMEQ, 0, &IID_IDirectSoundFXParamEq8, (void **)&eq), DS_OK);
        if (eq) {
            DSFXParamEq p = { 1000, 12, 12 };
            CHECK_HR(IDirectSoundFXParamEq_SetAllParameters(eq, &p), S_OK);
            CHECK_HR(IDirectSoundBuffer8_Play(f8, 0, 0, DSBPLAY_LOOPING), DS_OK);
            MEASURE_CHECK(1000, &l, &r, fabs(db(l, base) - 12) < 1.5);
            p.fGain = -12;   /* while playing */
            CHECK_HR(IDirectSoundFXParamEq_SetAllParameters(eq, &p), S_OK);
            MEASURE_CHECK(1000, &l, &r, fabs(db(l, base) + 12) < 1.5);
            IDirectSoundFXParamEq_Release(eq);
            IDirectSoundBuffer8_Stop(f8);
        }
        e.guidDSFXClass = GUID_DSFX_STANDARD_GARGLE;
        CHECK_HR(IDirectSoundBuffer8_SetFX(f8, 1, &e, &res), DS_OK);
        IDirectSoundFXGargle8 *ga = NULL;
        CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(f8, &GUID_All_Objects_, 0, &IID_IDirectSoundFXGargle8, (void **)&ga), DS_OK);
        if (ga) {
            DSFXGargle p = { 50, DSFXGARGLE_WAVE_SQUARE };
            CHECK_HR(IDirectSoundFXGargle_SetAllParameters(ga, &p), S_OK);
            CHECK_HR(IDirectSoundBuffer8_Play(f8, 0, 0, DSBPLAY_LOOPING), DS_OK);
            MEASURE_CHECK(1000, &l, &r, fabs(db(l, base) + 6) < 1.5);
            IDirectSoundFXGargle_Release(ga);
            IDirectSoundBuffer8_Stop(f8);
        }
        e.guidDSFXClass = GUID_DSFX_STANDARD_COMPRESSOR;
        CHECK_HR(IDirectSoundBuffer8_SetFX(f8, 1, &e, &res), DS_OK);
        IDirectSoundFXCompressor8 *co = NULL;
        CHECK_HR(IDirectSoundBuffer8_GetObjectInPath(f8, &GUID_All_Objects_, 0, &IID_IDirectSoundFXCompressor8, (void **)&co), DS_OK);
        if (co) {
            DSFXCompressor p = { 0, 0.01f, 50, -20, 4, 0 };   /* -12 dBFS in: 8 dB over the threshold, 2 dB out */
            CHECK_HR(IDirectSoundFXCompressor_SetAllParameters(co, &p), S_OK);
            CHECK_HR(IDirectSoundBuffer8_Play(f8, 0, 0, DSBPLAY_LOOPING), DS_OK);
            MEASURE_CHECK(1000, &l, &r, fabs(db(l, base) + 6) < 1.5);
            IDirectSoundFXCompressor_Release(co);
            IDirectSoundBuffer8_Stop(f8);
        }
        IDirectSoundBuffer8_Release(f8);
    }
    if (fb) IDirectSoundBuffer_Release(fb);
    if (prim) IDirectSoundBuffer_Release(prim);
    IDirectSoundBuffer_Release(b);
}

/* ------------------------------------------------------------------ capture of the test source */

static void test_capture(void)
{
    IDirectSoundCapture *c = NULL;
    IDirectSoundCaptureBuffer *cb = NULL;
    IDirectSoundNotify *n = NULL;
    WAVEFORMATEX w, got;
    DSCCAPS caps;
    DSCBCAPS bc;
    DWORD s, cp, rp, sz;
    void *p1, *p2;
    DWORD n1, n2;
    if (!have_mic) { printf("FAIL: no TitaniaTestMic capture device\n"); fails++; return; }
    /* the server may briefly re-create the test source's node (the endpoint is gone meanwhile): look again */
    HRESULT chr;
    for (int i = 0; (chr = DirectSoundCaptureCreate8(&mic_guid, &c, NULL)) == DSERR_NODRIVER && i < 20; i++) {
        if (!i) printf("note: the test source is not an active endpoint right now; waiting\n");
        Sleep(100);
        have_mic = 0; capture_calls = 0;
        DirectSoundCaptureEnumerateW(cap_enum_cb, NULL);
    }
    if (chr != DS_OK) {   /* what the endpoint list says, for the log */
        IMMDeviceEnumerator *en = NULL;
        IMMDeviceCollection *col = NULL;
        UINT n = 0;
        printf("mic GUID {%08lx-...} not found; capture endpoints:\n", (unsigned long)mic_guid.Data1);
        if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK &&
            IMMDeviceEnumerator_EnumAudioEndpoints(en, eCapture, DEVICE_STATEMASK_ALL, &col) == S_OK && IMMDeviceCollection_GetCount(col, &n) == S_OK)
            for (UINT i = 0; i < n; i++) {
                IMMDevice *d = NULL; LPWSTR id = NULL; DWORD st = 0;
                if (IMMDeviceCollection_Item(col, i, &d) != S_OK) continue;
                IMMDevice_GetId(d, &id); IMMDevice_GetState(d, &st);
                printf("  %ls state %lu\n", id ? id : L"?", st);
                CoTaskMemFree(id); IMMDevice_Release(d);
            }
        if (col) IMMDeviceCollection_Release(col);
        if (en) IMMDeviceEnumerator_Release(en);
    }
    CHECK_HR(chr, DS_OK);
    if (!c) return;
    CHECK_HR(IDirectSoundCapture_Initialize(c, NULL), DSERR_ALREADYINITIALIZED);
    caps.dwSize = 0;
    CHECK_HR(IDirectSoundCapture_GetCaps(c, &caps), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundCapture_GetCaps(c, NULL), DSERR_INVALIDPARAM);
    caps.dwSize = sizeof caps;
    CHECK_HR(IDirectSoundCapture_GetCaps(c, &caps), DS_OK);
    CHECK(caps.dwChannels == 2 && (caps.dwFormats & WAVE_FORMAT_4S16));
    make_wfx(&w, WAVE_FORMAT_PCM, 48000, 16, 2);
    DSCBUFFERDESC d = { sizeof d, 0, 48000 * 4, 0, &w };
    CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, NULL, &cb, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &d, NULL, NULL), DSERR_INVALIDPARAM);
    d.dwBufferBytes = 0;
    CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &d, &cb, NULL), DSERR_INVALIDPARAM);
    d.dwBufferBytes = 48000 * 4;
    d.dwSize = 7;
    CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &d, &cb, NULL), DSERR_INVALIDPARAM);
    d.dwSize = sizeof d;
    w.nBlockAlign = 3;
    CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &d, &cb, NULL), DSERR_BADFORMAT);
    w.nBlockAlign = 4;
    DSCEFFECTDESC aec = { sizeof aec, DSCFX_LOCSOFTWARE, GUID_DSCFX_CLASS_AEC, GUID_DSCFX_MS_AEC };
    d.dwFlags = DSCBCAPS_CTRLFX; d.dwFXCount = 1; d.lpDSCFXDesc = &aec;
    CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &d, &cb, NULL), DSERR_FXUNAVAILABLE);   /* no echo cancellation */
    d.dwFlags = 0; d.dwFXCount = 0; d.lpDSCFXDesc = NULL;
    /* 8-bit capture buffer: silence filled with 0x80 and stops cleanly on non-looping completion */
    {
        WAVEFORMATEX w8;
        make_wfx(&w8, WAVE_FORMAT_PCM, 48000, 8, 1);
        DSCBUFFERDESC d8 = { sizeof d8, 0, 4800, 0, &w8 };   /* 100 ms */
        IDirectSoundCaptureBuffer *cb8 = NULL;
        CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &d8, &cb8, NULL), DS_OK);
        if (cb8) {
            void *q1 = NULL; DWORD qn1 = 0;
            CHECK_HR(IDirectSoundCaptureBuffer_Lock(cb8, 0, 4800, &q1, &qn1, NULL, NULL, 0), DS_OK);
            CHECK(q1 && qn1 == 4800 && ((BYTE *)q1)[0] == 0x80 && ((BYTE *)q1)[4799] == 0x80);
            IDirectSoundCaptureBuffer_Unlock(cb8, q1, qn1, NULL, 0);
            CHECK_HR(IDirectSoundCaptureBuffer_Start(cb8, 0), DS_OK);
            DWORD st8 = DSCBSTATUS_CAPTURING;
            for (int tries = 0; tries < 50 && (st8 & DSCBSTATUS_CAPTURING); tries++) {
                Sleep(20);
                IDirectSoundCaptureBuffer_GetStatus(cb8, &st8);
            }
            CHECK(st8 == 0);
            IDirectSoundCaptureBuffer_Release(cb8);
        }
    }
    CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &d, &cb, NULL), DS_OK);
    if (!cb) { IDirectSoundCapture_Release(c); return; }
    /* buffer queries */
    bc.dwSize = 4;
    CHECK_HR(IDirectSoundCaptureBuffer_GetCaps(cb, &bc), DSERR_INVALIDPARAM);
    bc.dwSize = sizeof bc;
    CHECK_HR(IDirectSoundCaptureBuffer_GetCaps(cb, &bc), DS_OK);
    CHECK(bc.dwBufferBytes == 48000 * 4);
    CHECK_HR(IDirectSoundCaptureBuffer_GetFormat(cb, NULL, 0, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundCaptureBuffer_GetFormat(cb, NULL, 0, &sz), DS_OK);
    CHECK(sz == sizeof(WAVEFORMATEX));
    CHECK_HR(IDirectSoundCaptureBuffer_GetFormat(cb, &got, sizeof got, &sz), DS_OK);
    CHECK(sz == sizeof got && got.nSamplesPerSec == 48000 && got.nChannels == 2);
    CHECK_HR(IDirectSoundCaptureBuffer_GetStatus(cb, NULL), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundCaptureBuffer_GetStatus(cb, &s), DS_OK);
    CHECK(s == 0);
    CHECK_HR(IDirectSoundCaptureBuffer_Lock(cb, 0, 100, NULL, &n1, NULL, NULL, 0), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundCaptureBuffer_Lock(cb, 48000 * 4, 100, &p1, &n1, NULL, NULL, 0), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundCaptureBuffer_Lock(cb, 0, 0, &p1, &n1, NULL, NULL, 0), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundCaptureBuffer_Lock(cb, 0, 48000 * 4 + 1, &p1, &n1, NULL, NULL, 0), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundCaptureBuffer_Unlock(cb, NULL, 0, NULL, 0), DSERR_INVALIDPARAM);
    CHECK_HR(IDirectSoundCaptureBuffer_QueryInterface(cb, &IID_IDirectSoundNotify, (void **)&n), DS_OK);
    HANDLE ev[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL) };
    DSBPOSITIONNOTIFY pn[2] = { { 48000 * 2, ev[0] }, { DSBPN_OFFSETSTOP, ev[1] } };
    if (n) {
        pn[0].dwOffset = 48000 * 4;
        CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 1, pn), DSERR_INVALIDPARAM);
        pn[0].dwOffset = 48000 * 2;
        CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 2, pn), DS_OK);
    }
    /* capture: half a second of the 1 kHz test tone */
    CHECK_HR(IDirectSoundCaptureBuffer_Start(cb, DSCBSTART_LOOPING), DS_OK);
    CHECK_HR(IDirectSoundCaptureBuffer_GetStatus(cb, &s), DS_OK);
    CHECK(s == (DSCBSTATUS_CAPTURING | DSCBSTATUS_LOOPING));
    if (n) CHECK_HR(IDirectSoundNotify_SetNotificationPositions(n, 2, pn), DSERR_INVALIDCALL);
    CHECK(WaitForSingleObject(ev[0], 2000) == WAIT_OBJECT_0);   /* the half-way notification */
    CHECK_HR(IDirectSoundCaptureBuffer_GetCurrentPosition(cb, &cp, &rp), DS_OK);
    CHECK(cp >= 48000 * 2 && cp < 48000 * 4 && rp <= cp && cp % 4 == 0);
    CHECK_HR(IDirectSoundCaptureBuffer_Lock(cb, 48000 * 4 - 48000, 48000 * 2, &p1, &n1, &p2, &n2, 0), DS_OK);   /* wraps */
    CHECK(n1 == 48000 && n2 == 48000 && p2 != NULL);
    CHECK_HR(IDirectSoundCaptureBuffer_Unlock(cb, p1, n1, p2, n2), DS_OK);
    /* the quarter second just before the capture cursor holds the tone */
    Sleep(100);
    CHECK_HR(IDirectSoundCaptureBuffer_GetCurrentPosition(cb, &cp, NULL), DS_OK);
    CHECK_HR(IDirectSoundCaptureBuffer_Lock(cb, (cp + 48000 * 4 - 48000) % (48000 * 4), 48000, &p1, &n1, &p2, &n2, 0), DS_OK);
    {
        static float f[12000];
        for (int i = 0; i < 12000; i++) {
            DWORD off = i * 4;
            const short *sm = off < n1 ? (const short *)((BYTE *)p1 + off) : (const short *)((BYTE *)p2 + off - n1);
            f[i] = sm[0] / 32768.0f;   /* the left channel */
        }
        double a = goertzel(f, 12000, 1, 1000, 48000);
        printf("dsound capture: 1 kHz amplitude %.3f\n", a);
        CHECK(a > 0.05);
    }
    CHECK_HR(IDirectSoundCaptureBuffer_Unlock(cb, p1, n1, p2, n2), DS_OK);
    CHECK_HR(IDirectSoundCaptureBuffer_Stop(cb), DS_OK);
    CHECK(WaitForSingleObject(ev[1], 0) == WAIT_OBJECT_0);   /* DSBPN_OFFSETSTOP */
    CHECK_HR(IDirectSoundCaptureBuffer_GetStatus(cb, &s), DS_OK);
    CHECK(s == 0);
    /* a one-shot capture fills the buffer once and stops */
    CHECK_HR(IDirectSoundCaptureBuffer_Start(cb, 0), DS_OK);
    CHECK(WaitForSingleObject(ev[1], 3000) == WAIT_OBJECT_0);
    CHECK_HR(IDirectSoundCaptureBuffer_GetStatus(cb, &s), DS_OK);
    CHECK(s == 0);
    CHECK_HR(IDirectSoundCaptureBuffer8_GetObjectInPath((IDirectSoundCaptureBuffer8 *)cb, &GUID_All_Objects_, 0, &IID_IUnknown, NULL), DSERR_INVALIDPARAM);
    if (n) CHECK(IDirectSoundNotify_Release(n) == 0);
    CHECK(IDirectSoundCaptureBuffer_Release(cb) == 0);
    /* 8-bit mono at 22.05 kHz: the engine converts */
    make_wfx(&w, WAVE_FORMAT_PCM, 22050, 8, 1);
    d.dwBufferBytes = 22050;
    CHECK_HR(IDirectSoundCapture_CreateCaptureBuffer(c, &d, &cb, NULL), DS_OK);
    if (cb) {
        CHECK_HR(IDirectSoundCaptureBuffer_Start(cb, DSCBSTART_LOOPING), DS_OK);
        Sleep(500);
        CHECK_HR(IDirectSoundCaptureBuffer_Stop(cb), DS_OK);
        CHECK_HR(IDirectSoundCaptureBuffer_Lock(cb, 0, 0, &p1, &n1, NULL, NULL, DSCBLOCK_ENTIREBUFFER), DS_OK);
        int lo = 255, hi = 0;
        for (DWORD i = 2205; i < 8820; i++) { int v = ((BYTE *)p1)[i]; if (v < lo) lo = v; if (v > hi) hi = v; }
        CHECK(hi - lo > 20 && lo < 128 && hi > 128);   /* the tone around the 8-bit midpoint */
        IDirectSoundCaptureBuffer_Unlock(cb, p1, n1, NULL, 0);
        IDirectSoundCaptureBuffer_Release(cb);
    }
    IDirectSoundCapture_Release(c);
    CloseHandle(ev[0]); CloseHandle(ev[1]);

    /* full duplex: both directions at once, the objects reachable through QueryInterface */
    IDirectSoundFullDuplex *fd = NULL;
    IDirectSoundCaptureBuffer8 *fcb = NULL;
    IDirectSoundBuffer8 *frb = NULL;
    make_wfx(&w, WAVE_FORMAT_PCM, 48000, 16, 2);
    DSCBUFFERDESC fcd = { sizeof fcd, 0, 48000, 0, &w };
    DSBUFFERDESC frd = { sizeof frd, DSBCAPS_GLOBALFOCUS, 48000, 0, &w };
    CHECK_HR(DirectSoundFullDuplexCreate(&mic_guid, NULL, &fcd, &frd, hwnd, DSSCL_PRIORITY, &fd, &fcb, &frb, NULL), DS_OK);
    if (fd) {
        IDirectSound8 *ds8 = NULL;
        IDirectSoundCapture *dsc = NULL;
        CHECK(fcb && frb);
        CHECK_HR(IDirectSoundFullDuplex_QueryInterface(fd, &IID_IDirectSound8, (void **)&ds8), DS_OK);
        CHECK_HR(IDirectSoundFullDuplex_QueryInterface(fd, &IID_IDirectSoundCapture, (void **)&dsc), DS_OK);
        CHECK_HR(IDirectSoundFullDuplex_Initialize(fd, &mic_guid, NULL, &fcd, &frd, hwnd, DSSCL_PRIORITY, &fcb, &frb), DSERR_ALREADYINITIALIZED);
        /* one object: IUnknown of every part is the duplex object's, each interface keeps its own count,
         * all of it lives while any interface has references (Wine's Windows-verified duplex.c; bug:
         * IDirectSound8's IUnknown was the DirectSound object's, and it had one count for everything) */
        IUnknown *u1 = NULL, *u2 = NULL, *u3 = NULL;
        IDirectSoundFullDuplex *fd2 = NULL;
        CHECK_HR(IDirectSoundFullDuplex_QueryInterface(fd, &IID_IUnknown, (void **)&u1), DS_OK);
        if (ds8) CHECK_HR(IDirectSound8_QueryInterface(ds8, &IID_IUnknown, (void **)&u2), DS_OK);
        if (dsc) CHECK_HR(IDirectSoundCapture_QueryInterface(dsc, &IID_IUnknown, (void **)&u3), DS_OK);
        CHECK(u1 && u1 == u2 && u1 == u3);
        if (ds8) {
            CHECK(IDirectSound8_AddRef(ds8) == 2);
            CHECK(IDirectSound8_Release(ds8) == 1);
            CHECK_HR(IDirectSound8_QueryInterface(ds8, &IID_IDirectSoundFullDuplex, (void **)&fd2), DS_OK);
            CHECK(fd2 == fd && IDirectSoundFullDuplex_Release(fd2) == 1);
        }
        if (dsc) CHECK(IDirectSoundCapture_AddRef(dsc) == 2 && IDirectSoundCapture_Release(dsc) == 1);
        if (u1) { IUnknown_Release(u1); IUnknown_Release(u1); IUnknown_Release(u1); }
        if (ds8) IDirectSound8_Release(ds8);
        if (dsc) IDirectSoundCapture_Release(dsc);
        if (frb) IDirectSoundBuffer8_Release(frb);
        if (fcb) IDirectSoundCaptureBuffer8_Release(fcb);
        IDirectSoundFullDuplex_Release(fd);
    }
}

/* ------------------------------------------------------------------ DirectSoundBufferConfig */

static const GUID CLSID_DirectSoundBufferConfig_t = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x33, 0xc2 } };
static const GUID IID_IDirectMusicObject_t        = { 0xd2ac28b5, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };

typedef struct { DWORD dwVersionMS, dwVersionLS; } DMUS_VERSION_t;
typedef struct {
    DWORD dwSize, dwValidData;
    GUID guidObject, guidClass;
    FILETIME ftDate;
    DMUS_VERSION_t vVersion;
    WCHAR wszName[64], wszCategory[64], wszFileName[260];
    LONGLONG llMemLength;
    BYTE *pbMemData;
    IStream *pStream;
} DMUS_OBJECTDESC_t;

typedef struct IDirectMusicObject_t IDirectMusicObject_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectMusicObject_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDirectMusicObject_t *);
    ULONG (WINAPI *Release)(IDirectMusicObject_t *);
    HRESULT (WINAPI *GetDescriptor)(IDirectMusicObject_t *, DMUS_OBJECTDESC_t *);
    HRESULT (WINAPI *SetDescriptor)(IDirectMusicObject_t *, DMUS_OBJECTDESC_t *);
    HRESULT (WINAPI *ParseDescriptor)(IDirectMusicObject_t *, IStream *, DMUS_OBJECTDESC_t *);
} IDirectMusicObject_t_vtbl;
struct IDirectMusicObject_t { const IDirectMusicObject_t_vtbl *vt; };

static void test_buffer_config(void)
{
    IPersistStream *ps = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_DirectSoundBufferConfig_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps), S_OK);
    CHECK(ps != NULL);
    if (!ps) return;

    GUID clsid = { 0 };
    CHECK_HR(IPersistStream_GetClassID(ps, NULL), E_POINTER);
    CHECK_HR(IPersistStream_GetClassID(ps, &clsid), S_OK);
    CHECK(IsEqualGUID(&clsid, &CLSID_DirectSoundBufferConfig_t));
    CHECK_HR(IPersistStream_IsDirty(ps), S_FALSE);

    /* Load / GetSizeMax / Save roundtrip */
    IStream *in_stm = NULL, *out_stm = NULL;
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &in_stm), S_OK);
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &out_stm), S_OK);
    if (in_stm && out_stm) {
        const BYTE payload[] = { 'R', 'I', 'F', 'F', 8, 0, 0, 0, 'D', 'S', 'B', 'C', 1, 2, 3, 4 };
        ULONG wrote = 0, got = 0;
        LARGE_INTEGER z = { 0 };
        CHECK_HR(IStream_Write(in_stm, payload, sizeof(payload), &wrote), S_OK);
        CHECK_HR(IStream_Seek(in_stm, z, STREAM_SEEK_SET, NULL), S_OK);
        CHECK_HR(IPersistStream_Load(ps, NULL), E_POINTER);
        CHECK_HR(IPersistStream_Load(ps, in_stm), S_OK);
        ULARGE_INTEGER sz = { 0 };
        CHECK_HR(IPersistStream_GetSizeMax(ps, NULL), E_POINTER);
        CHECK_HR(IPersistStream_GetSizeMax(ps, &sz), S_OK);
        CHECK(sz.QuadPart == sizeof(payload));
        CHECK_HR(IPersistStream_Save(ps, NULL, TRUE), E_POINTER);
        CHECK_HR(IPersistStream_Save(ps, out_stm, TRUE), S_OK);
        CHECK_HR(IStream_Seek(out_stm, z, STREAM_SEEK_SET, NULL), S_OK);
        BYTE back[32] = { 0 };
        CHECK_HR(IStream_Read(out_stm, back, sizeof(back), &got), S_OK);
        CHECK(got == sizeof(payload) && memcmp(back, payload, sizeof(payload)) == 0);
    }

    /* IDirectMusicObject descriptor roundtrip */
    IDirectMusicObject_t *dmo = NULL;
    CHECK_HR(IPersistStream_QueryInterface(ps, &IID_IDirectMusicObject_t, (void **)&dmo), S_OK);
    CHECK(dmo != NULL);
    if (dmo) {
        DMUS_OBJECTDESC_t d = { 0 };
        CHECK_HR(dmo->vt->GetDescriptor(dmo, NULL), E_POINTER);
        CHECK_HR(dmo->vt->GetDescriptor(dmo, &d), E_INVALIDARG);   /* dwSize == 0 */
        d.dwSize = sizeof(d);
        CHECK_HR(dmo->vt->GetDescriptor(dmo, &d), S_OK);
        CHECK(IsEqualGUID(&d.guidClass, &CLSID_DirectSoundBufferConfig_t) && (d.dwValidData & 0x002) && (d.dwValidData & 0x200));

        DMUS_OBJECTDESC_t setd = { 0 };
        setd.dwSize = sizeof(setd);
        setd.dwValidData = 0x004 | 0x001;   /* DMUS_OBJ_NAME | DMUS_OBJ_OBJECT */
        setd.guidObject = IID_IDirectMusicObject_t;
        lstrcpyW(setd.wszName, L"BufCfgTest");
        CHECK_HR(dmo->vt->SetDescriptor(dmo, &setd), S_OK);
        CHECK_HR(IPersistStream_IsDirty(ps), S_OK);

        memset(&d, 0, sizeof(d));
        d.dwSize = sizeof(d);
        CHECK_HR(dmo->vt->GetDescriptor(dmo, &d), S_OK);
        CHECK(lstrcmpW(d.wszName, L"BufCfgTest") == 0 && IsEqualGUID(&d.guidObject, &IID_IDirectMusicObject_t));

        if (in_stm) {
            DMUS_OBJECTDESC_t pd = { 0 };
            pd.dwSize = sizeof(pd);
            CHECK_HR(dmo->vt->ParseDescriptor(dmo, in_stm, &pd), S_OK);
            CHECK(IsEqualGUID(&pd.guidClass, &CLSID_DirectSoundBufferConfig_t) && pd.dwValidData == 0x002);
        }
        dmo->vt->Release(dmo);
    }
    if (in_stm) IStream_Release(in_stm);
    if (out_stm) IStream_Release(out_stm);
    IPersistStream_Release(ps);

    /* Also accessible via dsound.dll DllGetClassObject */
    HMODULE dsmod = GetModuleHandleA("dsound.dll");
    HRESULT (WINAPI *pGco)(REFCLSID, REFIID, void **) = dsmod ? (void *)GetProcAddress(dsmod, "DllGetClassObject") : NULL;
    if (pGco) {
        IClassFactory *cf = NULL;
        CHECK_HR(pGco(&CLSID_DirectSoundBufferConfig_t, &IID_IClassFactory, (void **)&cf), S_OK);
        if (cf) {
            IUnknown *u = NULL;
            CHECK_HR(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&u), S_OK);
            if (u) IUnknown_Release(u);
            IClassFactory_Release(cf);
        }
    }
}

/* ------------------------------------------------------------------ main */

/* ------------------------------------------------------------------ the program's calls while the mixer mixes: dsound.exe busy */
static IDirectSoundBuffer *busy_make(IDirectSound8 *ds, DWORD flags, DWORD bytes)
{
    WAVEFORMATEX w;
    IDirectSoundBuffer *b = NULL;
    make_wfx(&w, WAVE_FORMAT_PCM, 48000, 16, 2);
    CHECK_HR(create_buf(ds, flags | DSBCAPS_CTRLVOLUME | DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2, &w, bytes, &b), DS_OK);
    return b;
}

/* An application's effect (tests/wave_833.c has the full check of its interface) whose Process waits for the test: SetFX of
 * another buffer waits meanwhile, and a thread that is ended or suspended in that wait leaves nothing behind for the next. */
DEFINE_GUID(CLSID_WaitFx, 0xd500001, 0x1234, 0x5678, 1, 2, 3, 4, 5, 6, 7, 8);
static HANDLE wfx_in, wfx_go;
static volatile LONG wfx_free;         /* Process does not wait any more */
static volatile DWORD mixer_id;        /* the thread that calls Process: the mixer's */
static HRESULT WINAPI wfx_ok(void) { return S_OK; }
static ULONG WINAPI wfx_ref(void *p) { (void)p; return 2; }
static HRESULT WINAPI wfx_process(void *p, ULONG n, BYTE *d, LONGLONG t, DWORD f)
{
    (void)p; (void)n; (void)d; (void)t; (void)f;
    mixer_id = GetCurrentThreadId();
    SetEvent(wfx_in);
    if (!wfx_free) WaitForSingleObject(wfx_go, 5000);
    return S_FALSE;
}
static HRESULT WINAPI wfx_qi(void *p, REFIID iid, void **out);
static HRESULT WINAPI wfx_create(void *p, IUnknown *o, REFIID iid, void **out) { (void)o; return wfx_qi(p, iid, out); }
/* IMediaObject (the types: any), IMediaObjectInPlace, IClassFactory: one object, never freed */
static void *const wfx_mo[24] = { [0] = (void *)wfx_qi, (void *)wfx_ref, (void *)wfx_ref, [8] = (void *)wfx_ok, (void *)wfx_ok, [17] = (void *)wfx_ok };
static void *const wfx_ip[6] = { (void *)wfx_qi, (void *)wfx_ref, (void *)wfx_ref, (void *)wfx_process };
static void *const wfx_cf[5] = { (void *)wfx_qi, (void *)wfx_ref, (void *)wfx_ref, (void *)wfx_create, (void *)wfx_ok };
static struct { void *const *mo, *const *ip, *const *cf; } wfx = { wfx_mo, wfx_ip, wfx_cf };
static HRESULT WINAPI wfx_qi(void *p, REFIID iid, void **out)
{
    (void)p;
    *out = IsEqualGUID(iid, &IID_IMediaObjectInPlace) ? (void *)&wfx.ip : IsEqualGUID(iid, &IID_IClassFactory) ? (void *)&wfx.cf : (void *)&wfx.mo;
    return S_OK;
}
static volatile LONG setfx_done;
static DWORD WINAPI setfx_thread(void *b8)
{
    HRESULT hr = IDirectSoundBuffer8_SetFX((IDirectSoundBuffer8 *)b8, 0, NULL, NULL);
    InterlockedIncrement(&setfx_done);
    return hr;
}
static void test_setfx_wait(IDirectSound8 *ds)
{
    DSEFFECTDESC e = { sizeof e, 0, CLSID_WaitFx, 0, 0 };
    IDirectSoundBuffer *b[2];
    IDirectSoundBuffer8 *b8[2] = { NULL, NULL };
    HANDLE t[3];
    DWORD cookie, id, r = 0, code;
    wfx_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    wfx_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK_HR(CoRegisterClassObject(&CLSID_WaitFx, (IUnknown *)&wfx.cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);
    for (int i = 0; i < 2; i++) {
        if (!(b[i] = busy_make(ds, DSBCAPS_CTRLFX, 48000 * 4))) return;
        IDirectSoundBuffer_QueryInterface(b[i], &IID_IDirectSoundBuffer8, (void **)&b8[i]);
    }
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8[0], 1, &e, &r), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Play(b[0], 0, 0, DSBPLAY_LOOPING), DS_OK);
    CHECK(WaitForSingleObject(wfx_in, 2000) == WAIT_OBJECT_0);
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, setfx_thread, b8[1], 0, &id);
    Sleep(50);
    CHECK(setfx_done == 0);                       /* all three wait for the effect */
    CHECK(TerminateThread(t[0], 77) && WaitForSingleObject(t[0], 2000) == WAIT_OBJECT_0);
    CHECK(SuspendThread(t[1]) == 0);
    SetEvent(wfx_go);
    CHECK(WaitForSingleObject(t[2], 2000) == WAIT_OBJECT_0 && GetExitCodeThread(t[2], &code) && code == DS_OK);
    CHECK(setfx_done == 1);
    for (int i = 0; i < 10; i++) CHECK(WaitForSingleObject(wfx_in, 2000) == WAIT_OBJECT_0);   /* ten passes later the suspended one goes on */
    CHECK(ResumeThread(t[1]) == 1);
    CHECK_HR(IDirectSoundBuffer_Stop(b[0]), DS_OK);
    CHECK(WaitForSingleObject(t[1], 2000) == WAIT_OBJECT_0 && GetExitCodeThread(t[1], &code) && code == DS_OK);
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    for (int i = 0; i < 2; i++) { IDirectSoundBuffer8_Release(b8[i]); CHECK(IDirectSoundBuffer_Release(b[i]) == 0); }
    CHECK_HR(CoRevokeClassObject(cookie), S_OK);
    CloseHandle(wfx_in);
    CloseHandle(wfx_go);
}

/* Suspends the mixer's thread in the middle of a pass. busy_buf has the effect above, which runs right before each pass, and
 * so many standard effects that the pass takes some 20 ms. Whether the thread stands in a pass is read from the cursors, not
 * from the time, and if not it is tried again: the device has nothing left to play, so the play cursor is where the last
 * finished pass ended, and the write cursor is behind what this pass reads. (Bugs: the mixer held the device lock for the whole
 * pass; the program's calls waited for its end, and so does SuspendThread: never in a pass. Then the lock was dropped, but the
 * write cursor still pointed at the sound being mixed.) start: a buffer to play from this pass on -> the bytes of the pass */
static IDirectSoundBuffer *busy_buf;
static HANDLE mixer;
static DWORD stop_in_pass(IDirectSoundBuffer *start)
{
    DWORD from = 0, play = 0, write = 0;
    for (int i = 0;; i++) {
        CHECK(WaitForSingleObject(wfx_in, 5000) == WAIT_OBJECT_0);
        if (start) CHECK_HR(IDirectSoundBuffer_Play(start, 0, 0, 0), DS_OK);
        CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(busy_buf, NULL, &from), DS_OK);   /* no pass: where the next one begins */
        SetEvent(wfx_go);
        Sleep(5);
        CHECK(SuspendThread(mixer) == 0);
        CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(busy_buf, NULL, &write), DS_OK);
        if (write != from) {
            Sleep(50);   /* had the pass ended, its sound (20 ms) would be played now */
            CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(busy_buf, &play, &write), DS_OK);
            if (play == from) break;
        }
        if (i == 20) { printf("FAIL: the mixer cannot be stopped in the middle of a pass with the write cursor behind it (from %lu, play %lu, write %lu)\n", from, play, write); fails++; return 0; }
        CHECK(ResumeThread(mixer) == 1);
    }
    write = (write + 48000 * 4 - from) % (48000 * 4);
    CHECK(write >= 480 * 4);
    return write;
}
static void end_pass(void)   /* the pass goes on and ends: the mixer's thread is in the effect before the next one */
{
    CHECK(ResumeThread(mixer) == 1);
    CHECK(WaitForSingleObject(wfx_in, 5000) == WAIT_OBJECT_0);
    SetEvent(wfx_in);   /* (stop_in_pass waits for it too) */
}

static void next_pass(void)   /* from that state one whole pass on */
{
    ResetEvent(wfx_in);
    SetEvent(wfx_go);
    CHECK(WaitForSingleObject(wfx_in, 5000) == WAIT_OBJECT_0);
    SetEvent(wfx_in);
}

static int test_busy(void)
{
    enum { NFX = 2000 };
    IDirectSound8 *ds = NULL;
    IDirectSoundBuffer8 *b8 = NULL;
    IDirectSoundNotify *nt = NULL;
    DSBPOSITIONNOTIFY pos[201];
    DWORD st = 0, play = 0, write = 0, n1 = 0, cookie, n, busy;
    void *p0 = NULL, *p1 = NULL;
    setvbuf(stdout, NULL, _IONBF, 0);   /* a call that never comes back: what was found until then */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK_HR(DirectSoundCreate8(NULL, &ds, NULL), DS_OK);
    if (!ds) return 1;
    CHECK_HR(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY), DS_OK);
    test_setfx_wait(ds);
    CHECK((mixer = OpenThread(THREAD_SUSPEND_RESUME, FALSE, mixer_id)) != NULL);
    wfx_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    wfx_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK_HR(CoRegisterClassObject(&CLSID_WaitFx, (IUnknown *)&wfx.cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);
    DSEFFECTDESC *e = calloc(NFX, sizeof *e);
    for (DWORD i = 0; i < NFX; i++) { e[i].dwSize = sizeof *e; e[i].guidDSFXClass = i ? GUID_DSFX_STANDARD_COMPRESSOR : CLSID_WaitFx; }
    busy_buf = busy_make(ds, DSBCAPS_CTRLFX, 48000 * 4);
    IDirectSoundBuffer *b = busy_make(ds, 0, 48000 * 4), *once = busy_make(ds, 0, 100 * 4);
    IDirectSoundBuffer *gone = busy_make(ds, DSBCAPS_CTRLPOSITIONNOTIFY, 48000 * 4);
    if (!busy_buf || !b || !once || !gone) return 1;
    IDirectSoundBuffer_QueryInterface(busy_buf, &IID_IDirectSoundBuffer8, (void **)&b8);
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, NFX, e, NULL), DS_OK);
    HANDLE gone_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IDirectSoundBuffer_QueryInterface(gone, &IID_IDirectSoundNotify, (void **)&nt);
    for (DWORD i = 0; i < 201; i++) { pos[i].dwOffset = i < 200 ? i * 240 * 4 : DSBPN_OFFSETSTOP; pos[i].hEventNotify = gone_ev; }   /* one in every pass */
    CHECK_HR(IDirectSoundNotify_SetNotificationPositions(nt, 201, pos), DS_OK);
    IDirectSoundNotify_Release(nt);
    CHECK_HR(IDirectSoundBuffer_Play(busy_buf, 0, 0, DSBPLAY_LOOPING), DS_OK);

    stop_in_pass(NULL);   /* none of these calls waits for the mixer */
    CHECK_HR(IDirectSoundBuffer_SetVolume(busy_buf, -100), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(busy_buf, &play, &write), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Lock(busy_buf, 0, 4, &p0, &n1, NULL, NULL, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Unlock(busy_buf, p0, n1, NULL, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Lock(busy_buf, 0, 4000, &p1, &n1, NULL, NULL, DSBLOCK_FROMWRITECURSOR), DS_OK);
    CHECK((BYTE *)p1 - (BYTE *)p0 == (ptrdiff_t)write);
    CHECK_HR(IDirectSoundBuffer_Unlock(busy_buf, p1, n1, NULL, 0), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);
    CHECK_HR(IDirectSoundBuffer_Play(gone, 0, 0, DSBPLAY_LOOPING), DS_OK);
    end_pass();
    next_pass();
    /* the next pass mixes these two and one that ends in it (100 frames). In its middle one is moved, one released for good, and
     * the third told to loop: the end of the pass must not take that back, nor set an event of the released one */
    n = stop_in_pass(once);
    CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(b, 24000 * 4), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &play, &write), DS_OK);
    CHECK(play == 24000 * 4 && write == 24000 * 4);
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(once, &play, &write), DS_OK);
    CHECK(play == 0 && write == 0);
    CHECK(WaitForSingleObject(gone_ev, 0) == WAIT_OBJECT_0);   /* it was mixed before */
    CHECK(IDirectSoundBuffer_Release(gone) == 0);
    ResetEvent(gone_ev);
    CHECK_HR(IDirectSoundBuffer_Play(once, 0, 0, DSBPLAY_LOOPING), DS_OK);
    end_pass();
    CHECK(WaitForSingleObject(gone_ev, 0) == WAIT_TIMEOUT);
    CHECK_HR(IDirectSoundBuffer_GetStatus(once, &st), DS_OK);
    CHECK(st == (DSBSTATUS_PLAYING | DSBSTATUS_LOOPING));
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &play, &write), DS_OK);
    CHECK(play == 24000 * 4 && write == 24000 * 4);
    /* a pass of the same length ends exactly at the end of b: its write cursor is at the start then, not behind the last byte */
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(busy_buf, NULL, &busy), DS_OK);
    CHECK_HR(IDirectSoundBuffer_SetCurrentPosition(b, 48000 * 4 - n), DS_OK);
    busy = (48000 * 4 - n + 48000 * 4 - busy) % (48000 * 4);   /* b is so far ahead of busy_buf, whatever passes come */
    stop_in_pass(NULL);
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(busy_buf, NULL, &play), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, NULL, &write), DS_OK);
    CHECK(write == (play + busy) % (48000 * 4));
    CHECK_HR(IDirectSoundBuffer_Stop(b), DS_OK);
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &play, NULL), DS_OK);
    end_pass();
    CHECK_HR(IDirectSoundBuffer_GetStatus(b, &st), DS_OK);
    CHECK(st == 0);
    CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(b, &write, NULL), DS_OK);
    CHECK(write == play);   /* stopped: still where Stop left it */
    CHECK_HR(IDirectSoundBuffer_Stop(busy_buf), DS_OK);
    wfx_free = 1;
    SetEvent(wfx_go);
    CHECK_HR(IDirectSoundBuffer8_SetFX(b8, 0, NULL, NULL), DS_OK);   /* the pass still uses the effects: waits for it */

    IDirectSoundBuffer8_Release(b8);
    CHECK(IDirectSoundBuffer_Release(busy_buf) == 0);
    CHECK(IDirectSoundBuffer_Release(b) == 0);
    CHECK(IDirectSoundBuffer_Release(once) == 0);
    CHECK(IDirectSound8_Release(ds) == 0);
    CHECK_HR(CoRevokeClassObject(cookie), S_OK);
    CloseHandle(mixer);
    CloseHandle(wfx_in);
    CloseHandle(wfx_go);
    CloseHandle(gone_ev);
    free(e);
    CoUninitialize();
    if (!fails) printf("DSOUND BUSY OK\n");
    return fails;
}

int main(int argc, char **argv)
{
    char envbuf[8];
    if (argc > 1 && !strcmp(argv[1], "busy")) return test_busy();
    devices_mode = GetEnvironmentVariableA("TITANIA_TEST_DEVICES", envbuf, sizeof envbuf) > 0;
    test_implicit_mta();   /* before this thread joins the MTA */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    hwnd = GetDesktopWindow();
    test_enumerate();

    test_dllgetclassobject();
    test_buffer_config();
    test_private();
    test_refcount();
    test_create();
    IDirectSound8 *ds = NULL;
    IDirectSound *ds7 = NULL;
    CHECK_HR(DirectSoundCreate8(NULL, &ds, NULL), DS_OK);
    CHECK_HR(DirectSoundCreate(NULL, &ds7, NULL), DS_OK);
    if (ds) {
        test_device(ds);
        test_create_buffer(ds, ds7);
        test_primary(ds);
        test_buffer_methods(ds);
        test_lock(ds);
        test_play(ds);
        test_notify(ds);
        test_notify_many(ds);
        test_duplicate(ds);
        test_writeprimary(ds);
        test_3d(ds);
        test_fx(ds);
        test_dmo_races_and_types();
        test_dmo_buffer(ds);
        test_dmo(ds);
        test_fx_outlives_device();
        if (devices_mode) test_mix_loopback(ds);
        CHECK(IDirectSound8_Release(ds) == 0);
    }
    if (ds7) IDirectSound_Release(ds7);
    if (!devices_mode) test_capture_nodev();
    else test_capture();
    CoUninitialize();
    if (!fails) printf("DSOUND OK\n");
    return fails;
}
