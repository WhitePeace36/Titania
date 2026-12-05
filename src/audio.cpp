/*
 * MMDevAPI + WASAPI on PipeWire (src/audio_pw.cpp; Titania has no PulseAudio or ALSA path).
 * This is the audio path Windows games use directly, and also the one native XAudio2/X3DAudio
 * redistributables, Titania's builtin XAudio2/DirectSound/winmm and middleware (FMOD, Wwise,
 * Unity, Unreal) sit on.
 *
 * Endpoints: render endpoints are the server's sinks, capture endpoints its sources (monitor
 * sources excepted: on Windows those are reached through loopback on the render endpoint). The
 * lists follow the server: devices that appear are added, devices that go away become
 * DEVICE_STATE_NOTPRESENT, and IMMNotificationClient hears about it and about default changes.
 *
 * Render model: every IAudioClient owns the endpoint buffer the application writes into (exactly
 * GetBufferSize frames). A per-stream period thread acts like the hardware: each period (10 ms by
 * default) it hands the server exactly as much as the server requests (the stream's target length
 * is three periods), then signals the event handle in event-driven mode. Because the server's
 * requests follow the sink's clock, there is no drift between the application's view and the
 * speakers. IAudioClock reports the audible position from the server's interpolated timing, like
 * Windows does.
 *
 * Capture model (capture endpoints, and AUDCLNT_STREAMFLAGS_LOOPBACK on a render endpoint, which
 * records the sink's monitor): the period thread moves what the server recorded into the endpoint
 * buffer; IAudioCaptureClient hands it out in packets of one period, like the shared-mode engine.
 * When the application falls behind, the oldest data is dropped and the next packet carries
 * AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY.
 *
 * Volume: session volume (ISimpleAudioVolume, IChannelAudioVolume; shared by all streams of a
 * session) and stream volume (IAudioStreamVolume) are applied in software on the way out, so
 * per-application volume on the desktop stays independent. IAudioEndpointVolume is the device's
 * real volume on the server (what Plasma/pavucontrol show), with change notifications both ways.
 * Notifications run on one notification thread, never on the caller's or the server's thread,
 * like on Windows. IAudioMeterInformation (endpoint and session meters) reports the peaks of the
 * last period of this process's streams.
 *
 * Without a reachable sound server (or TITANIA_AUDIO=null) a null render endpoint consumes audio
 * at real time, so games that require an audio device still run; there are no capture endpoints.
 */
#include "com.h"
#include "audio_be.h"
#include "mmcss.h"
#include <initializer_list>
#include <sys/random.h>
#include <math.h>
#include <string>
#include <vector>
#include <time.h>
#include <unistd.h>

/* Callback interfaces Titania calls on application objects. They must have external linkage: in an
 * anonymous namespace GCC devirtualises calls to __cxa_pure_virtual (CLAUDE.md, "Known gotchas"). */
namespace tt_audio {
struct AUDIO_VOLUME_NOTIFICATION_DATA { GUID guidEventContext; BOOL bMuted; float fMasterVolume; UINT nChannels; float afChannelVolumes[1]; };
struct IAudioEndpointVolumeCallback : tt::IUnknown {
    virtual HRESULT WINAPI OnNotify(AUDIO_VOLUME_NOTIFICATION_DATA *data) = 0;
};
struct IMMNotificationClient : tt::IUnknown {
    virtual HRESULT WINAPI OnDeviceStateChanged(LPCWSTR id, DWORD state) = 0;
    virtual HRESULT WINAPI OnDeviceAdded(LPCWSTR id) = 0;
    virtual HRESULT WINAPI OnDeviceRemoved(LPCWSTR id) = 0;
    virtual HRESULT WINAPI OnDefaultDeviceChanged(int flow, int role, LPCWSTR id) = 0;
    virtual HRESULT WINAPI OnPropertyValueChanged(LPCWSTR id, const PROPERTYKEY key) = 0;
};
struct IAudioSessionEvents : tt::IUnknown {
    virtual HRESULT WINAPI OnDisplayNameChanged(LPCWSTR name, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnIconPathChanged(LPCWSTR path, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnSimpleVolumeChanged(float vol, BOOL mute, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnChannelVolumeChanged(DWORD n, float *vols, DWORD changed, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnGroupingParamChanged(const GUID *g, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnStateChanged(int state) = 0;
    virtual HRESULT WINAPI OnSessionDisconnected(int reason) = 0;
};
struct IAudioSessionNotification : tt::IUnknown {
    virtual HRESULT WINAPI OnSessionCreated(tt::IUnknown *session) = 0;
};
} // namespace tt_audio
using namespace tt_audio;

namespace {

TT_GUID(CLSID_MMDeviceEnumerator, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
TT_GUID(IID_IMMDeviceEnumerator, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
TT_GUID(IID_IMMDevice, 0xD666063F, 0x1587, 0x4E43, 0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F);
TT_GUID(IID_IMMDeviceCollection, 0x0BD7A1BE, 0x7A1A, 0x44DB, 0x83, 0x97, 0xCC, 0x53, 0x92, 0x38, 0x7B, 0x5E);
TT_GUID(IID_IMMEndpoint, 0x1BE09788, 0x6894, 0x4089, 0x85, 0x86, 0x9A, 0x2A, 0x6C, 0x26, 0x5A, 0xC5);
TT_GUID(IID_IPropertyStore, 0x886D8EEB, 0x8CF2, 0x4446, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99);
TT_GUID(IID_IAudioClient, 0x1CB9AD4C, 0xDBFA, 0x4C32, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2);
TT_GUID(IID_IAudioClient2, 0x726778CD, 0xF60A, 0x4EDA, 0x82, 0xDE, 0xE4, 0x76, 0x10, 0xCD, 0x78, 0xAA);
TT_GUID(IID_IAudioClient3, 0x7ED4EE07, 0x8E67, 0x4CD4, 0x8C, 0x1A, 0x2B, 0x7A, 0x59, 0x87, 0xAD, 0x42);
TT_GUID(IID_IAudioRenderClient, 0xF294ACFC, 0x3146, 0x4483, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2);
TT_GUID(IID_IAudioCaptureClient, 0xC8ADBD64, 0xE71E, 0x48A0, 0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17);
TT_GUID(IID_IAudioClock, 0xCD63314F, 0x3FBA, 0x4A1B, 0x81, 0x2C, 0xEF, 0x96, 0x35, 0x87, 0x28, 0xE7);
TT_GUID(IID_IAudioAmbisonicsControl, 0x28724C91, 0xDF35, 0x4856, 0x9F, 0x76, 0xD6, 0xA2, 0x64, 0x13, 0xF3, 0xDF);
TT_GUID(IID_IMMDeviceActivator, 0x3B0D0EA4, 0xD0A9, 0x4B0E, 0x93, 0x5B, 0x09, 0x51, 0x67, 0x46, 0xFA, 0xC0);
TT_GUID(IID_IAudioClockAdjustment, 0xF6E4C0A0, 0x46D9, 0x4FB8, 0xBE, 0x21, 0x57, 0xA3, 0xEF, 0x2B, 0x62, 0x6C);
TT_GUID(IID_IAudioClock2, 0x6F49FF73, 0x6727, 0x49AC, 0xA0, 0x08, 0xD9, 0x8C, 0xF5, 0xE7, 0x00, 0x48);
TT_GUID(IID_ISimpleAudioVolume, 0x87CE5498, 0x68D6, 0x44E5, 0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8);
TT_GUID(IID_IAudioStreamVolume, 0x93014887, 0x242D, 0x4068, 0x8A, 0x15, 0xCF, 0x5E, 0x93, 0xB9, 0x0F, 0xE3);
TT_GUID(IID_IChannelAudioVolume, 0x1C158861, 0xB533, 0x4B30, 0xB1, 0xCF, 0xE8, 0x53, 0xE5, 0x1C, 0x59, 0xB8);
TT_GUID(IID_IAudioSessionControl, 0xF4B1A599, 0x7266, 0x4319, 0xA8, 0xCA, 0xE7, 0x0A, 0xCB, 0x11, 0xE8, 0xCD);
TT_GUID(IID_IAudioSessionControl2, 0xBFB7FF88, 0x7239, 0x4FC9, 0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D);
TT_GUID(IID_IAudioSessionManager, 0xBFA971F1, 0x4D5E, 0x40BB, 0x93, 0x5E, 0x96, 0x70, 0x39, 0xBF, 0xBE, 0xE4);
TT_GUID(IID_IAudioSessionManager2, 0x77AA99A0, 0x1BD6, 0x484F, 0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F);
TT_GUID(IID_IAudioSessionEnumerator, 0xE2F5BB11, 0x0570, 0x40CA, 0xAC, 0xDD, 0x3A, 0xA0, 0x12, 0x77, 0xDE, 0xE8);
TT_GUID(IID_IAudioEndpointVolume, 0x5CDF2C82, 0x841E, 0x4546, 0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A);
TT_GUID(IID_IAudioEndpointVolumeEx, 0x66E11784, 0xF695, 0x4F28, 0xA5, 0x05, 0xA7, 0x08, 0x00, 0x81, 0xA7, 0x8F);
TT_GUID(IID_IAudioMeterInformation, 0xC02216F6, 0x8C67, 0x4B5B, 0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64);
TT_GUID(KSDATAFORMAT_SUBTYPE_PCM, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(FMTID_Device, 0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0);
TT_GUID(FMTID_DeviceInterface, 0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22);
TT_GUID(FMTID_AudioEndpoint, 0x1DA5D803, 0xD492, 0x4EDD, 0x8C, 0x23, 0xE0, 0xC0, 0xFF, 0xEE, 0x7F, 0x0E);
TT_GUID(FMTID_AudioEngine, 0xF19F064D, 0x082C, 0x4E27, 0xBC, 0x73, 0x68, 0x82, 0xA1, 0xBB, 0x8E, 0x4C);
const GUID GUID_NULL_ = {};

const PROPERTYKEY PKEY_Device_FriendlyName = { FMTID_Device, 14 };
const PROPERTYKEY PKEY_Device_DeviceDesc = { FMTID_Device, 2 };
const PROPERTYKEY PKEY_DeviceInterface_FriendlyName = { FMTID_DeviceInterface, 2 };
const PROPERTYKEY PKEY_AudioEndpoint_FormFactor = { FMTID_AudioEndpoint, 0 };
const PROPERTYKEY PKEY_AudioEndpoint_PhysicalSpeakers = { FMTID_AudioEndpoint, 3 };
const PROPERTYKEY PKEY_AudioEndpoint_GUID = { FMTID_AudioEndpoint, 4 };
const PROPERTYKEY PKEY_AudioEngine_DeviceFormat = { FMTID_AudioEngine, 0 };
const PROPERTYKEY *const prop_keys[] = { &PKEY_Device_FriendlyName, &PKEY_Device_DeviceDesc, &PKEY_DeviceInterface_FriendlyName,
    &PKEY_AudioEndpoint_FormFactor, &PKEY_AudioEndpoint_PhysicalSpeakers, &PKEY_AudioEndpoint_GUID, &PKEY_AudioEngine_DeviceFormat };

#define AUDCLNT_E_NOT_INITIALIZED ((HRESULT)0x88890001)
#define AUDCLNT_E_ALREADY_INITIALIZED ((HRESULT)0x88890002)
#define AUDCLNT_E_WRONG_ENDPOINT_TYPE ((HRESULT)0x88890003)
#define AUDCLNT_E_DEVICE_INVALIDATED ((HRESULT)0x88890004)
#define AUDCLNT_E_NOT_STOPPED ((HRESULT)0x88890005)
#define AUDCLNT_E_BUFFER_TOO_LARGE ((HRESULT)0x88890006)
#define AUDCLNT_E_OUT_OF_ORDER ((HRESULT)0x88890007)
#define AUDCLNT_E_UNSUPPORTED_FORMAT ((HRESULT)0x88890008)
#define AUDCLNT_E_INVALID_SIZE ((HRESULT)0x88890009)
#define AUDCLNT_E_BUFFER_OPERATION_PENDING ((HRESULT)0x8889000B)
#define AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED ((HRESULT)0x88890011)
#define AUDCLNT_E_EVENTHANDLE_NOT_SET ((HRESULT)0x88890014)
#define AUDCLNT_E_BUFFER_SIZE_ERROR ((HRESULT)0x88890016)
#define AUDCLNT_E_INVALID_DEVICE_PERIOD ((HRESULT)0x88890020)
#define AUDCLNT_S_BUFFER_EMPTY ((HRESULT)0x08890001)
#define AUDCLNT_E_ENDPOINT_OFFLOAD_NOT_CAPABLE ((HRESULT)0x88890022)
#define STG_E_ACCESSDENIED ((HRESULT)0x80030005)
#define E_UNEXPECTED_ ((HRESULT)0x8000FFFF)
/* HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER): what the session interfaces return for a NULL pointer
 * on Windows (they are RPC proxies there); IAudioStreamVolume and the Get*Name/IconPath strings say E_POINTER */
#define NULL_REF_ ((HRESULT)0x800706F4)

#define AUDCLNT_SHAREMODE_SHARED 0
#define AUDCLNT_STREAMFLAGS_LOOPBACK 0x00020000
#define AUDCLNT_STREAMFLAGS_EVENTCALLBACK 0x00040000
#define AUDCLNT_STREAMFLAGS_RATEADJUST 0x00100000
/* every stream and session flag Windows knows: others fail Initialize with E_INVALIDARG */
#define AUDCLNT_FLAGS_KNOWN 0xF81F0000u   /* CROSSPROCESS LOOPBACK EVENTCALLBACK NOPERSIST RATEADJUST, SRC_DEFAULT_QUALITY,
                                             EXPIREWHENUNOWNED DISPLAY_HIDE DISPLAY_HIDEWHENEXPIRED, AUTOCONVERTPCM */
#define AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY 0x1
#define AUDCLNT_BUFFERFLAGS_SILENT 0x2
#define DEF_PERIOD 100000   /* 10 ms in 100 ns units */
#define MIN_PERIOD 30000    /* 3 ms */
enum { eRender, eCapture, eAll };
enum : DWORD { DEVICE_STATE_ACTIVE = 1, DEVICE_STATE_DISABLED = 2, DEVICE_STATE_NOTPRESENT = 4, DEVICE_STATE_UNPLUGGED = 8, DEVICE_STATEMASK_ALL = 15 };
enum { AudioSessionStateInactive, AudioSessionStateActive, AudioSessionStateExpired };
/* endpoint volume range in dB; the scalar is the server's volume (tt_audio_be::VOL_NORM = 1.0), the dB value
 * the server's software-volume curve (60 * log10(scalar)) */
constexpr float VOL_MIN_DB = -96.0f, VOL_MAX_DB = 0.0f, VOL_INC_DB = 0.5f;
constexpr UINT VOL_STEPS = 101;   /* steps of 1 % */

#pragma pack(push, 1)
struct WAVEFORMATEX { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
struct WAVEFORMATEXTENSIBLE { WAVEFORMATEX Format; WORD wValidBitsPerSample; DWORD dwChannelMask; GUID SubFormat; };
#pragma pack(pop)
static_assert(sizeof(WAVEFORMATEX) == 18 && sizeof(WAVEFORMATEXTENSIBLE) == 40);

/* ------------------------------------------------------------------ format translation */

DWORD default_mask(unsigned ch)
{
    switch (ch) {
    case 1: return 0x4;     /* mono = front center */
    case 2: return 0x3;
    case 3: return 0x7;
    case 4: return 0x33;    /* quad */
    case 5: return 0x37;
    case 6: return 0x3F;    /* 5.1 */
    case 7: return 0x13F;
    case 8: return 0x63F;   /* 7.1 */
    }
    return 0;
}

typedef tt_audio_be::StreamFormat Format;

bool parse_format(const WAVEFORMATEX *wf, Format *f)
{
    WORD tag = wf->wFormatTag, bits = wf->wBitsPerSample, valid = bits;
    DWORD mask = 0;
    if (tag == 0xFFFE) {   /* WAVE_FORMAT_EXTENSIBLE */
        if (wf->cbSize < 22) return false;
        auto *x = (const WAVEFORMATEXTENSIBLE *)wf;
        if (x->SubFormat == KSDATAFORMAT_SUBTYPE_PCM) tag = 1;
        else if (x->SubFormat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT) tag = 3;
        else return false;
        if (x->wValidBitsPerSample) valid = x->wValidBitsPerSample;
        mask = x->dwChannelMask;
    }
    unsigned ch = wf->nChannels;
    if (ch < 1 || ch > 18 || wf->nSamplesPerSec < 8000 || wf->nSamplesPerSec > 384000) return false;
    if (bits % 8 || wf->nBlockAlign != ch * bits / 8 || valid > bits) return false;
    using namespace tt_audio_be;
    SampleFmt sf;
    if (tag == 1 && bits == 8) sf = FMT_U8;
    else if (tag == 1 && bits == 16) sf = FMT_S16;
    else if (tag == 1 && bits == 24) sf = FMT_S24;
    else if (tag == 1 && bits == 32) sf = valid == 24 ? FMT_S24_32 : FMT_S32;
    else if (tag == 3 && bits == 32) sf = FMT_F32;
    else return false;
    f->fmt = sf; f->channels = ch; f->rate = wf->nSamplesPerSec;
    f->block = wf->nBlockAlign;
    if ((unsigned)__builtin_popcount(mask) != ch) mask = default_mask(ch);
    f->mask = mask;   /* 0 (more than 8 channels, no mask): the WAVEFORMATEXTENSIBLE order */
    return true;
}

/* the shared engine's verdict on a format before anything else, as Windows gives it (Wine's
 * Windows-verified validate_fmt, mmdevapi/tests/render.c): malformed headers fail with E_INVALIDARG,
 * well-formed but unusable sample types with AUDCLNT_E_UNSUPPORTED_FORMAT. A valid format the
 * device does not run at (rate, channels) is still accepted: the server converts. */
HRESULT validate_format(const WAVEFORMATEX *wf)
{
    WORD tag = wf->wFormatTag, bits = wf->wBitsPerSample, valid = bits;
    if (tag == 0xFFFE) {
        if (wf->cbSize < 22) return E_INVALIDARG;
        auto *x = (const WAVEFORMATEXTENSIBLE *)wf;
        tag = x->SubFormat == KSDATAFORMAT_SUBTYPE_PCM ? 1 : x->SubFormat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT ? 3 : 0;
        valid = x->wValidBitsPerSample;
    } else if (tag != 1 && tag != 3) return AUDCLNT_E_UNSUPPORTED_FORMAT;
    else if (wf->nChannels > 2) return E_INVALIDARG;   /* more than stereo needs WAVE_FORMAT_EXTENSIBLE */
    if (!wf->nChannels || !wf->nSamplesPerSec) return E_INVALIDARG;
    if (wf->nBlockAlign != wf->nChannels * bits / 8) return E_INVALIDARG;
    if (wf->nAvgBytesPerSec != (DWORD)wf->nBlockAlign * wf->nSamplesPerSec) return E_INVALIDARG;
    if (!valid || valid > bits) return E_INVALIDARG;
    if (tag == 1) {
        if (bits != 8 && bits != 16 && bits != 24 && bits != 32) return E_INVALIDARG;
        if (bits == 32 && valid == 24) return S_OK;
        return valid == bits ? S_OK : AUDCLNT_E_UNSUPPORTED_FORMAT;
    }
    if (tag == 3) {
        if (bits != 32 && bits != 64) return E_INVALIDARG;
        return bits == 32 && valid == 32 ? S_OK : AUDCLNT_E_UNSUPPORTED_FORMAT;
    }
    return AUDCLNT_E_UNSUPPORTED_FORMAT;
}

/* float32 WAVEFORMATEXTENSIBLE, CoTaskMemAlloc'd */
WAVEFORMATEXTENSIBLE *make_float_format(unsigned rate, unsigned ch, DWORD mask)
{
    auto *x = (WAVEFORMATEXTENSIBLE *)calloc(1, sizeof(WAVEFORMATEXTENSIBLE));
    x->Format.wFormatTag = 0xFFFE; x->Format.nChannels = (WORD)ch; x->Format.nSamplesPerSec = rate;
    x->Format.wBitsPerSample = 32; x->Format.nBlockAlign = (WORD)(ch * 4); x->Format.nAvgBytesPerSec = rate * ch * 4;
    x->Format.cbSize = 22; x->wValidBitsPerSample = 32; x->dwChannelMask = mask; x->SubFormat = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;
    return x;
}

/* internal deadlines (CLOCK_MONOTONIC); QPC values for the application come from tt_qpc_100ns */
UINT64 now_100ns() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (UINT64)t.tv_sec * 10000000 + (UINT64)t.tv_nsec / 100; }

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* ------------------------------------------------------------------ notification thread */
/* Jobs posted from any thread (also a backend's native thread: such jobs carry no application
 * pointers); the thread is a Windows thread, so callbacks run with a TEB. */
struct Job { Job *next = nullptr; virtual void run() = 0; virtual ~Job() {} };
template <class F> struct FnJob final : Job { F f; explicit FnJob(F x) : f(x) {} void run() override { f(); } };
struct {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    Job *head, *tail;
    bool started, busy;
} nq;

DWORD WINAPI notify_main(void *)
{
    pthread_mutex_lock(&nq.lock);
    for (;;) {
        while (!nq.head) { nq.busy = false; pthread_cond_broadcast(&nq.cond); pthread_cond_wait(&nq.cond, &nq.lock); }
        Job *j = nq.head;
        nq.head = j->next;
        if (!nq.head) nq.tail = nullptr;
        nq.busy = true;
        pthread_mutex_unlock(&nq.lock);
        j->run();
        delete j;
        pthread_mutex_lock(&nq.lock);
    }
    return 0;
}
/* called from application threads that register a callback (they have a TEB) */
void notify_start()
{
    pthread_mutex_lock(&nq.lock);
    bool start = !nq.started;
    nq.started = true;
    pthread_mutex_unlock(&nq.lock);
    if (!start) return;
    HANDLE h = api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(nullptr, 0, notify_main, nullptr, 0, nullptr);
    if (h) api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(h);
}
template <class F> void notify_post(F f)
{
    Job *j = new FnJob<F>(f);
    pthread_mutex_lock(&nq.lock);
    if (!nq.started) { pthread_mutex_unlock(&nq.lock); delete j; return; }   /* nobody listens */
    if (nq.tail) nq.tail->next = j; else nq.head = j;
    nq.tail = j;
    pthread_cond_broadcast(&nq.cond);
    pthread_mutex_unlock(&nq.lock);
}

/* ------------------------------------------------------------------ devices (fed by the backend) */

using tt_audio_be::Volume;
struct Device {
    int flow = eRender;
    std::string name;      /* the server's device name (PipeWire node.name); empty: null endpoint */
    std::string desc;      /* friendly name */
    std::string id;        /* "{0.0.0.00000000}.{guid}" (render) / "{0.0.1.00000000}.{guid}" (capture), like Windows */
    std::string guid;
    unsigned rate = 48000, channels = 2;
    DWORD mask = 0x3;
    uint32_t index = 0xFFFFFFFF;   /* the backend's object index */
    DWORD state = DEVICE_STATE_ACTIVE;
    /* endpoint volume, guarded by be.vlock */
    Volume vol = {};
    bool mute = false;
    /* the last volume/mute we sent: until the server reports it (or 1 s passes), older reports are
     * stale and must not undo it (PipeWire answers before the node has the new volume); the last
     * ignored report is applied when the window closes */
    Volume want_vol = {}, srv_vol = {};
    bool want_mute = false, srv_mute = false, srv_pending = false;
    UINT64 want_until = 0;
};

struct Backend {
    pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;    /* device lists and callback lists */
    pthread_mutex_t vlock = PTHREAD_MUTEX_INITIALIZER;   /* endpoint volumes */
    pthread_cond_t vcond = PTHREAD_COND_INITIALIZER;     /* a requested volume/mute was confirmed */
    bool inited, ok, ready;
    tt_audio_be::Backend *impl;                          /* the sound server (nullptr: the null endpoint) */
    std::string default_name[2];
    std::vector<Device *> devs[2];                       /* never freed: interfaces keep pointers */
    Device *def[2];
    std::vector<std::pair<Device *, IAudioEndpointVolumeCallback *>> vol_cbs;
    std::vector<IMMNotificationClient *> dev_cbs;
} be;

std::string endpoint_guid(const std::string &name)
{
    uint64_t h1 = 0xcbf29ce484222325ull, h2 = 0x84222325cbf29ce4ull;
    for (unsigned char c : name) { h1 = (h1 ^ c) * 0x100000001b3ull; h2 = (h2 ^ c) * 0x100000001b3ull; h2 ^= h2 >> 29; }
    char b[64];
    snprintf(b, sizeof b, "{%08X-%04X-%04X-%04X-%012llX}", (unsigned)(h1 >> 32), (unsigned)(h1 >> 16) & 0xFFFF, (unsigned)h1 & 0xFFFF,
             (unsigned)(h2 >> 48), (unsigned long long)(h2 & 0xFFFFFFFFFFFFull));
    return b;
}

/* device-list notifications for IMMNotificationClient (no application pointers cross threads here) */
void post_device_event(int kind, const std::string &id, DWORD state, int flow)
{
    notify_post([kind, id, state, flow]() {
        std::vector<IMMNotificationClient *> cbs;
        pthread_mutex_lock(&be.lock);
        for (auto *c : be.dev_cbs) { c->AddRef(); cbs.push_back(c); }
        pthread_mutex_unlock(&be.lock);
        WCHAR *w = id.empty() ? nullptr : tt_u2w(id.c_str(), -1);
        for (auto *c : cbs) {
            switch (kind) {
            case 0: c->OnDeviceAdded(w); break;
            case 1: c->OnDeviceStateChanged(w, state); break;
            case 2: for (int role = 0; role < 3; role++) c->OnDefaultDeviceChanged(flow, role, w); break;
            case 3: c->OnPropertyValueChanged(w, PKEY_AudioEngine_DeviceFormat); break;
            }
            c->Release();
        }
        free(w);
    });
}
void post_volume_event(Device *d, const GUID &ctx);

/* applies a report ignored during an own request's window once the window has closed (vlock held) */
bool reconcile_locked(Device *d)
{
    if (!d->want_until || now_100ns() < d->want_until) return false;
    d->want_until = 0;
    if (!d->srv_pending) return false;
    d->srv_pending = false;
    bool changed = !tt_audio_be::vol_equal(d->vol, d->srv_vol) || d->mute != d->srv_mute;
    d->vol = d->srv_vol; d->mute = d->srv_mute;
    return changed;
}

void pick_defaults_locked()
{
    for (int f = 0; f < 2; f++) {
        Device *def = nullptr;
        for (Device *d : be.devs[f]) if (__atomic_load_n(&d->state, __ATOMIC_RELAXED) == DEVICE_STATE_ACTIVE && d->name == be.default_name[f]) def = d;
        if (!def) for (Device *d : be.devs[f]) if (__atomic_load_n(&d->state, __ATOMIC_RELAXED) == DEVICE_STATE_ACTIVE) { def = d; break; }
        be.def[f] = def;
    }
}

const char *app_name()
{
    return tt_main_module && tt_main_module->name[0] ? tt_main_module->name : "Titania";
}

} // namespace

/* ---- hooks called by the backends (their native threads) */
DWORD be_default_mask(unsigned ch) { return default_mask(ch); }

void be_device_update(int flow, const char *name, const char *desc, uint32_t index, unsigned rate, unsigned channels, DWORD mask,
                      const Volume *volp, bool mute)
{
    unsigned ch = channels > 8 ? 8 : channels ? channels : 2;
    Device *d = nullptr;
    bool added = false, revived = false, def_changed = false;
    std::string def_id;
    pthread_mutex_lock(&be.lock);
    Device *old_def = be.def[flow];
    for (Device *x : be.devs[flow]) if (x->name == name) d = x;
    if (!d) {
        d = new Device();
        d->flow = flow;
        d->name = name;
        d->guid = endpoint_guid(std::string(flow == eRender ? "render:" : "capture:") + name);
        d->id = std::string(flow == eRender ? "{0.0.0.00000000}." : "{0.0.1.00000000}.") + d->guid;
        be.devs[flow].push_back(d);
        added = be.ready;
    } else if (__atomic_load_n(&d->state, __ATOMIC_RELAXED) != DEVICE_STATE_ACTIVE) {
        __atomic_store_n(&d->state, (DWORD)DEVICE_STATE_ACTIVE, __ATOMIC_RELEASE);
        revived = true;
    }
    d->desc = desc && *desc ? desc : name;
    d->index = index;
    unsigned old_rate = d->rate, old_ch = d->channels;
    DWORD old_mask = d->mask;
    if (rate) __atomic_store_n(&d->rate, rate, __ATOMIC_RELEASE);
    DWORD new_mask = mask && (unsigned)__builtin_popcount(mask) == ch ? mask : default_mask(ch);
    __atomic_store_n(&d->channels, ch, __ATOMIC_RELEASE);
    __atomic_store_n(&d->mask, new_mask, __ATOMIC_RELEASE);
    /* the engine format changed (the sink now runs at another rate): apps that cache the mix format re-query */
    bool fmt_changed = !added && be.ready && (d->rate != old_rate || d->channels != old_ch || d->mask != old_mask);
    if (added || revived) {
        pick_defaults_locked();
        def_changed = be.ready && be.def[flow] != old_def;
        if (be.def[flow]) def_id = be.def[flow]->id;
    }
    std::string id = d->id;
    pthread_mutex_unlock(&be.lock);
    bool changed = false;
    if (volp) {
        Volume vol = *volp;
        pthread_mutex_lock(&be.vlock);
        bool stale = false;
        if (d->want_until) {
            if (tt_audio_be::vol_equal(d->want_vol, vol, 1) && d->want_mute == mute) { d->want_until = 0; d->srv_pending = false; pthread_cond_broadcast(&be.vcond); }   /* our request arrived */
            else if (now_100ns() < d->want_until) { stale = true; d->srv_vol = vol; d->srv_mute = mute; d->srv_pending = true; }
            else d->want_until = 0;
        }
        changed = !stale && (!tt_audio_be::vol_equal(d->vol, vol) || d->mute != mute);
        if (!stale) { d->vol = vol; d->mute = mute; }
        pthread_mutex_unlock(&be.vlock);
    }
    if (added) post_device_event(0, id, DEVICE_STATE_ACTIVE, flow);
    if (revived) post_device_event(1, id, DEVICE_STATE_ACTIVE, flow);
    if (def_changed) post_device_event(2, def_id, 0, flow);
    if (fmt_changed) post_device_event(3, id, 0, flow);
    if (changed && be.ready && !added) post_volume_event(d, GUID_NULL_);
}

void be_device_removed(int flow, uint32_t index)
{
    std::string id, def_id;
    bool def_changed = false;
    pthread_mutex_lock(&be.lock);
    Device *old_def = be.def[flow];
    for (Device *d : be.devs[flow])
        if (d->index == index && __atomic_load_n(&d->state, __ATOMIC_RELAXED) == DEVICE_STATE_ACTIVE) {
            __atomic_store_n(&d->state, (DWORD)DEVICE_STATE_NOTPRESENT, __ATOMIC_RELEASE);
            d->index = 0xFFFFFFFF;
            id = d->id;
        }
    if (!id.empty()) {
        pick_defaults_locked();
        def_changed = be.ready && be.def[flow] != old_def;
        if (be.def[flow]) def_id = be.def[flow]->id;
    }
    pthread_mutex_unlock(&be.lock);
    if (!id.empty()) post_device_event(1, id, DEVICE_STATE_NOTPRESENT, flow);
    if (def_changed) post_device_event(2, def_id, 0, flow);
}

void be_defaults(const char *sink, const char *source)
{
    pthread_mutex_lock(&be.lock);
    Device *old[2] = { be.def[0], be.def[1] };
    if (sink) be.default_name[eRender] = sink;
    if (source) be.default_name[eCapture] = source;
    pick_defaults_locked();
    std::string ids[2];
    bool changed[2];
    for (int f = 0; f < 2; f++) { changed[f] = be.ready && be.def[f] != old[f]; if (be.def[f]) ids[f] = be.def[f]->id; }
    pthread_mutex_unlock(&be.lock);
    for (int f = 0; f < 2; f++) if (changed[f]) post_device_event(2, ids[f], 0, f);
}

namespace {

/* PipeWire, else the null endpoint: without a reachable server (or with TITANIA_AUDIO=null) the
 * program still runs, on one silent real-time render endpoint and no capture endpoints. */
void backend_init()
{
    pthread_mutex_lock(&be.init_lock);
    if (be.inited) { pthread_mutex_unlock(&be.init_lock); return; }
    be.inited = true;
    const char *mode = getenv("TITANIA_AUDIO");
    bool want_pw = !mode || strcmp(mode, "null");
    if (mode && *mode && want_pw) tt_log("audio: unknown TITANIA_AUDIO=%s (only \"null\"); using PipeWire\n", mode);
    tt_audio_be::Backend *b = nullptr;
    if (want_pw && !(b = tt_audio_be::make_pipewire_backend())->init()) {
        tt_log("audio: %s; using the null endpoint\n", b->fail ? b->fail : "no PipeWire server reachable");
        delete b; b = nullptr;
        /* devices a server reported before it stopped answering are not reachable (nothing has
         * handed them out yet: this runs before the first enumerator exists) */
        pthread_mutex_lock(&be.lock);
        for (int f = 0; f < 2; f++) { be.devs[f].clear(); be.default_name[f].clear(); }
        pthread_mutex_unlock(&be.lock);
    }
    be.impl = b;
    be.ok = b != nullptr;
    pthread_mutex_lock(&be.lock);
    if (be.devs[eRender].empty()) {
        Device *d = new Device();
        d->desc = "Speakers (High Definition Audio Device)";   /* a Windows-style name (bug: "Titania Null Output") */
        d->guid = endpoint_guid("render:");
        d->id = "{0.0.0.00000000}." + d->guid;
        d->vol.channels = 2; d->vol.v[0] = d->vol.v[1] = tt_audio_be::VOL_NORM;
        be.devs[eRender].push_back(d);
    }
    pick_defaults_locked();
    be.ready = true;
    TT_TRACE("audio: %s backend, %zu render, %zu capture endpoint(s); default '%s'\n", b ? b->name : "null", be.devs[eRender].size(),
           be.devs[eCapture].size(), be.def[eRender] ? be.def[eRender]->desc.c_str() : "-");
    pthread_mutex_unlock(&be.lock);
    pthread_mutex_unlock(&be.init_lock);
}
} // namespace

/* test hook (TITANIA_TEST_HOOKS=1, tests/xaudio2.c, mmdevapi!TitaniaAudioTest): 1 removes the default render
 * endpoint as if the server reported it gone (an unplug), 2 brings that endpoint back; 0 done, -1 nothing to
 * do, -3 without test hooks */
WINAPI int64_t tt_TitaniaAudioTest(int what)
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || strcmp(h, "1")) return -3;
    if (what != 1 && what != 2) return -1;
    backend_init();
    static Device *unplugged;   /* the endpoint hook 1 removed (be.lock); Device objects are never freed */
    pthread_mutex_lock(&be.lock);
    Device *d = what == 1 ? be.def[eRender] : unplugged;
    std::string name = d ? d->name : std::string(), desc = d ? d->desc : std::string();
    uint32_t index = d ? d->index : 0;
    unsigned rate = d ? d->rate : 0, ch = d ? d->channels : 0;
    DWORD mask = d ? d->mask : 0;
    if (what == 1 && d) unplugged = d;
    pthread_mutex_unlock(&be.lock);
    if (!d) return -1;
    if (what == 1) be_device_removed(eRender, index);
    else {
        be_device_update(eRender, name.c_str(), desc.c_str(), index, rate, ch, mask, nullptr, false);
        pthread_mutex_lock(&be.lock);
        pick_defaults_locked();
        pthread_mutex_unlock(&be.lock);
    }
    return 0;
}

namespace {


/* ------------------------------------------------------------------ interfaces (vtable order matters) */

struct IMMDevice;
struct IMMDeviceCollection;
struct IPropertyStore;

struct IMMDeviceEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI EnumAudioEndpoints(int flow, DWORD mask, IMMDeviceCollection **out) = 0;
    virtual HRESULT WINAPI GetDefaultAudioEndpoint(int flow, int role, IMMDevice **out) = 0;
    virtual HRESULT WINAPI GetDevice(LPCWSTR id, IMMDevice **out) = 0;
    virtual HRESULT WINAPI RegisterEndpointNotificationCallback(IMMNotificationClient *cb) = 0;
    virtual HRESULT WINAPI UnregisterEndpointNotificationCallback(IMMNotificationClient *cb) = 0;
};
struct IMMDeviceCollection : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT *n) = 0;
    virtual HRESULT WINAPI Item(UINT i, IMMDevice **out) = 0;
};
struct IMMDevice : tt::IUnknown {
    virtual HRESULT WINAPI Activate(const GUID &iid, DWORD ctx, PROPVARIANT *params, void **out) = 0;
    virtual HRESULT WINAPI OpenPropertyStore(DWORD access, IPropertyStore **out) = 0;
    virtual HRESULT WINAPI GetId(LPWSTR *id) = 0;
    virtual HRESULT WINAPI GetState(DWORD *state) = 0;
};
struct IMMEndpoint : tt::IUnknown {
    virtual HRESULT WINAPI GetDataFlow(int *flow) = 0;
};
struct IPropertyStore : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *key) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY &key, PROPVARIANT *v) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY &key, const PROPVARIANT &v) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};
struct IAudioClient3 : tt::IUnknown {
    /* IAudioClient */
    virtual HRESULT WINAPI Initialize(int mode, DWORD flags, REFERENCE_TIME dur, REFERENCE_TIME period, const WAVEFORMATEX *fmt, const GUID *session) = 0;
    virtual HRESULT WINAPI GetBufferSize(UINT32 *frames) = 0;
    virtual HRESULT WINAPI GetStreamLatency(REFERENCE_TIME *lat) = 0;
    virtual HRESULT WINAPI GetCurrentPadding(UINT32 *frames) = 0;
    virtual HRESULT WINAPI IsFormatSupported(int mode, const WAVEFORMATEX *fmt, WAVEFORMATEX **closest) = 0;
    virtual HRESULT WINAPI GetMixFormat(WAVEFORMATEX **fmt) = 0;
    virtual HRESULT WINAPI GetDevicePeriod(REFERENCE_TIME *def, REFERENCE_TIME *min) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI SetEventHandle(HANDLE ev) = 0;
    virtual HRESULT WINAPI GetService(const GUID &iid, void **out) = 0;
    /* IAudioClient2 */
    virtual HRESULT WINAPI IsOffloadCapable(int category, BOOL *capable) = 0;
    virtual HRESULT WINAPI SetClientProperties(const void *props) = 0;
    virtual HRESULT WINAPI GetBufferSizeLimits(const WAVEFORMATEX *fmt, BOOL event, REFERENCE_TIME *min, REFERENCE_TIME *max) = 0;
    /* IAudioClient3 */
    virtual HRESULT WINAPI GetSharedModeEnginePeriod(const WAVEFORMATEX *fmt, UINT32 *def, UINT32 *fund, UINT32 *min, UINT32 *max) = 0;
    virtual HRESULT WINAPI GetCurrentSharedModeEnginePeriod(WAVEFORMATEX **fmt, UINT32 *period) = 0;
    virtual HRESULT WINAPI InitializeSharedAudioStream(DWORD flags, UINT32 period, const WAVEFORMATEX *fmt, const GUID *session) = 0;
};
struct IAudioRenderClient : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(UINT32 frames, BYTE **data) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames, DWORD flags) = 0;
};
struct IAudioCaptureClient : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpcpos) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames) = 0;
    virtual HRESULT WINAPI GetNextPacketSize(UINT32 *frames) = 0;
};
struct IAudioClock : tt::IUnknown {
    virtual HRESULT WINAPI GetFrequency(UINT64 *f) = 0;
    virtual HRESULT WINAPI GetPosition(UINT64 *pos, UINT64 *qpc) = 0;
    virtual HRESULT WINAPI GetCharacteristics(DWORD *c) = 0;
};
struct IAudioAmbisonicsControl : tt::IUnknown {
    virtual HRESULT WINAPI SetData(const void *params, UINT32 size) = 0;
    virtual HRESULT WINAPI SetHeadTracking(BOOL on) = 0;
    virtual HRESULT WINAPI GetHeadTracking(BOOL *on) = 0;
    virtual HRESULT WINAPI SetRotation(float x, float y, float z, float w) = 0;
};
struct IMMDeviceActivator : tt::IUnknown {
    virtual HRESULT WINAPI Activate(const GUID &iid, IMMDevice *dev, PROPVARIANT *params, void **out) = 0;
};
struct IAudioClockAdjustment : tt::IUnknown {
    virtual HRESULT WINAPI SetSampleRate(float rate) = 0;
};
struct IAudioClock2 : tt::IUnknown {
    virtual HRESULT WINAPI GetDevicePosition(UINT64 *pos, UINT64 *qpc) = 0;
};
struct ISimpleAudioVolume : tt::IUnknown {
    virtual HRESULT WINAPI SetMasterVolume(float v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMasterVolume(float *v) = 0;
    virtual HRESULT WINAPI SetMute(BOOL m, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMute(BOOL *m) = 0;
};
struct IAudioStreamVolume : tt::IUnknown {
    virtual HRESULT WINAPI GetChannelCount(UINT32 *n) = 0;
    virtual HRESULT WINAPI SetChannelVolume(UINT32 i, float v) = 0;
    virtual HRESULT WINAPI GetChannelVolume(UINT32 i, float *v) = 0;
    virtual HRESULT WINAPI SetAllVolumes(UINT32 n, const float *v) = 0;
    virtual HRESULT WINAPI GetAllVolumes(UINT32 n, float *v) = 0;
};
struct IChannelAudioVolume : tt::IUnknown {
    virtual HRESULT WINAPI GetChannelCount(UINT32 *n) = 0;
    virtual HRESULT WINAPI SetChannelVolume(UINT32 i, float v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetChannelVolume(UINT32 i, float *v) = 0;
    virtual HRESULT WINAPI SetAllVolumes(UINT32 n, const float *v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetAllVolumes(UINT32 n, float *v) = 0;
};
struct IAudioSessionControl2 : tt::IUnknown {
    /* IAudioSessionControl */
    virtual HRESULT WINAPI GetState(int *state) = 0;
    virtual HRESULT WINAPI GetDisplayName(LPWSTR *name) = 0;
    virtual HRESULT WINAPI SetDisplayName(LPCWSTR name, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetIconPath(LPWSTR *path) = 0;
    virtual HRESULT WINAPI SetIconPath(LPCWSTR path, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetGroupingParam(GUID *g) = 0;
    virtual HRESULT WINAPI SetGroupingParam(const GUID *g, const GUID *ctx) = 0;
    virtual HRESULT WINAPI RegisterAudioSessionNotification(IAudioSessionEvents *cb) = 0;
    virtual HRESULT WINAPI UnregisterAudioSessionNotification(IAudioSessionEvents *cb) = 0;
    /* IAudioSessionControl2 */
    virtual HRESULT WINAPI GetSessionIdentifier(LPWSTR *id) = 0;
    virtual HRESULT WINAPI GetSessionInstanceIdentifier(LPWSTR *id) = 0;
    virtual HRESULT WINAPI GetProcessId(DWORD *pid) = 0;
    virtual HRESULT WINAPI IsSystemSoundsSession() = 0;
    virtual HRESULT WINAPI SetDuckingPreference(BOOL opt_out) = 0;
};
struct IAudioSessionEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(int *n) = 0;
    virtual HRESULT WINAPI GetSession(int i, IAudioSessionControl2 **out) = 0;
};
struct IAudioSessionManager2 : tt::IUnknown {
    /* IAudioSessionManager */
    virtual HRESULT WINAPI GetAudioSessionControl(const GUID *session, DWORD flags, IAudioSessionControl2 **out) = 0;
    virtual HRESULT WINAPI GetSimpleAudioVolume(const GUID *session, DWORD cross_process, ISimpleAudioVolume **out) = 0;
    /* IAudioSessionManager2 */
    virtual HRESULT WINAPI GetSessionEnumerator(IAudioSessionEnumerator **out) = 0;
    virtual HRESULT WINAPI RegisterSessionNotification(IAudioSessionNotification *cb) = 0;
    virtual HRESULT WINAPI UnregisterSessionNotification(IAudioSessionNotification *cb) = 0;
    virtual HRESULT WINAPI RegisterDuckNotification(LPCWSTR session_id, tt::IUnknown *cb) = 0;
    virtual HRESULT WINAPI UnregisterDuckNotification(tt::IUnknown *cb) = 0;
};
struct IAudioEndpointVolumeEx : tt::IUnknown {
    /* IAudioEndpointVolume */
    virtual HRESULT WINAPI RegisterControlChangeNotify(IAudioEndpointVolumeCallback *cb) = 0;
    virtual HRESULT WINAPI UnregisterControlChangeNotify(IAudioEndpointVolumeCallback *cb) = 0;
    virtual HRESULT WINAPI GetChannelCount(UINT *n) = 0;
    virtual HRESULT WINAPI SetMasterVolumeLevel(float db, const GUID *ctx) = 0;
    virtual HRESULT WINAPI SetMasterVolumeLevelScalar(float v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMasterVolumeLevel(float *db) = 0;
    virtual HRESULT WINAPI GetMasterVolumeLevelScalar(float *v) = 0;
    virtual HRESULT WINAPI SetChannelVolumeLevel(UINT ch, float db, const GUID *ctx) = 0;
    virtual HRESULT WINAPI SetChannelVolumeLevelScalar(UINT ch, float v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetChannelVolumeLevel(UINT ch, float *db) = 0;
    virtual HRESULT WINAPI GetChannelVolumeLevelScalar(UINT ch, float *v) = 0;
    virtual HRESULT WINAPI SetMute(BOOL m, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMute(BOOL *m) = 0;
    virtual HRESULT WINAPI GetVolumeStepInfo(UINT *step, UINT *count) = 0;
    virtual HRESULT WINAPI VolumeStepUp(const GUID *ctx) = 0;
    virtual HRESULT WINAPI VolumeStepDown(const GUID *ctx) = 0;
    virtual HRESULT WINAPI QueryHardwareSupport(DWORD *mask) = 0;
    virtual HRESULT WINAPI GetVolumeRange(float *min, float *max, float *inc) = 0;
    /* IAudioEndpointVolumeEx */
    virtual HRESULT WINAPI GetVolumeRangeChannel(UINT ch, float *min, float *max, float *inc) = 0;
};

struct IAudioMeterInformation : tt::IUnknown {
    virtual HRESULT WINAPI GetPeakValue(float *peak) = 0;
    virtual HRESULT WINAPI GetMeteringChannelCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetChannelsPeakValues(UINT32 n, float *peaks) = 0;
    virtual HRESULT WINAPI QueryHardwareSupport(DWORD *mask) = 0;
};

const WCHAR empty_w[] = { 0 };
bool vol_ok(float v) { return v >= 0.0f && v <= 1.0f; }

/* ------------------------------------------------------------------ sessions */
/* An audio session: the streams of this process on one endpoint that share a session GUID (GUID_NULL
 * and NULL mean the process's default session). Session volume is shared by all its streams.
 * Sessions live as long as the process, like on Windows; they are never freed. */
class AudioClient;
struct Session {
    Device *dev;
    GUID guid;
    float master = 1.0f, chvol[32];
    bool mute = false;
    int state = AudioSessionStateInactive;
    std::u16string display, icon;
    GUID grouping = {};
    std::vector<AudioClient *> clients;          /* guarded by sess_lock */
    std::vector<IAudioSessionEvents *> events;   /* guarded by sess_lock, AddRef'd */
    Session() { for (float &v : chvol) v = 1.0f; }
};
pthread_mutex_t sess_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<Session *> sessions;
std::vector<std::pair<Device *, IAudioSessionNotification *>> sess_cbs;

Session *session_get(Device *d, const GUID *g)
{
    GUID guid = g ? *g : GUID_NULL_;
    tt::ScopedLock l(sess_lock);
    for (Session *s : sessions) if (s->dev == d && s->guid == guid) return s;
    Session *s = new Session();
    s->dev = d; s->guid = guid;
    /* a session starts in a grouping of its own (Windows: a random GUID, never GUID_NULL) */
    if (getrandom(&s->grouping, sizeof s->grouping, 0) != (ssize_t)sizeof s->grouping) s->grouping.d1 = (DWORD)getpid() ^ (DWORD)(uintptr_t)s;
    s->grouping.d3 = (WORD)((s->grouping.d3 & 0x0FFF) | 0x4000);   /* version 4 */
    sessions.push_back(s);
    return s;
}

/* runs the callback on every registered IAudioSessionEvents of s, on the notification thread */
template <class F> void session_notify(Session *s, F f)
{
    {
        tt::ScopedLock l(sess_lock);
        if (s->events.empty()) return;
    }
    notify_post([s, f]() {
        std::vector<IAudioSessionEvents *> cbs;
        pthread_mutex_lock(&sess_lock);
        for (auto *c : s->events) { c->AddRef(); cbs.push_back(c); }
        pthread_mutex_unlock(&sess_lock);
        for (auto *c : cbs) { f(c); c->Release(); }
    });
}
void session_volume_changed(Session *s, const GUID *ctx)
{
    GUID g = ctx ? *ctx : GUID_NULL_;
    float v; bool m;
    { tt::ScopedLock l(sess_lock); v = s->master; m = s->mute; }
    session_notify(s, [v, m, g](IAudioSessionEvents *c) { c->OnSimpleVolumeChanged(v, m, &g); });
}

/* ------------------------------------------------------------------ IAudioClient */

class AudioClient final : public tt::Com<AudioClient, IAudioClient3> {
public:
    AudioClient(Device *d, bool follow_default) : dev_(d), follow_default_(follow_default)
    {
        pthread_mutex_init(&lock_, nullptr);
        pthread_cond_init(&cond_, nullptr);
        for (float &v : chvol_) v = 1.0f;
    }
    ~AudioClient()
    {
        if (thread_started_) {
            pthread_mutex_lock(&lock_); quit_ = true; pthread_cond_signal(&cond_); pthread_mutex_unlock(&lock_);
            pthread_join(thread_, nullptr);
        }
        if (session_) set_session_running(false, true);
        delete stream_;
        if (event_) tt_object_release(event_);
        pthread_cond_destroy(&cond_);
        pthread_mutex_destroy(&lock_);
    }

    /* IAudioClockAdjustment is an interface of the client itself on Windows (one reference count) */
    class ClockAdjust final : public IAudioClockAdjustment {
    public:
        AudioClient *c_;
        explicit ClockAdjust(AudioClient *c) : c_(c) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return c_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return c_->AddRef(); }
        ULONG WINAPI Release() override { return c_->Release(); }
        HRESULT WINAPI SetSampleRate(float rate) override { return c_->set_sample_rate(rate); }
    } adjust_{ this };
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IAudioClockAdjustment) { AddRef(); *out = static_cast<IAudioClockAdjustment *>(&adjust_); return S_OK; }
        return qi(iid, out, { &IID_IAudioClient, &IID_IAudioClient2, &IID_IAudioClient3 });
    }

    HRESULT WINAPI Initialize(int mode, DWORD flags, REFERENCE_TIME dur, REFERENCE_TIME period, const WAVEFORMATEX *wf, const GUID *session) override
    { return init(mode, flags, dur, period, wf, session); }

    HRESULT WINAPI GetBufferSize(UINT32 *frames) override
    {
        if (!frames) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        *frames = bufsize_;
        return S_OK;
    }
    HRESULT WINAPI GetStreamLatency(REFERENCE_TIME *lat) override
    {
        if (!lat) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        *lat = latency_;   /* bug: recomputed on every call, it changed once the stream ran; Windows reports one value */
        return S_OK;
    }
    HRESULT WINAPI GetCurrentPadding(UINT32 *frames) override
    {
        if (!frames) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (gone()) return AUDCLNT_E_DEVICE_INVALIDATED;   /* bug: S_OK forever after an unplug (XAudio2 never noticed) */
        *frames = held_;   /* render: queued for playback; capture: recorded, not yet read */
        return S_OK;
    }
    HRESULT WINAPI IsFormatSupported(int mode, const WAVEFORMATEX *wf, WAVEFORMATEX **closest) override
    {
        if (closest) *closest = nullptr;   /* bug: left untouched on E_POINTER */
        if (!wf || (mode == AUDCLNT_SHAREMODE_SHARED && !closest)) return E_POINTER;
        if (mode != AUDCLNT_SHAREMODE_SHARED && mode != 1 /* EXCLUSIVE */) return E_INVALIDARG;
        /* more than stereo without WAVE_FORMAT_EXTENSIBLE: not supported here, E_INVALIDARG from
         * Initialize (Windows; Wine's render.c test_formats) */
        if ((wf->wFormatTag == 1 || wf->wFormatTag == 3) && wf->nChannels > 2) return AUDCLNT_E_UNSUPPORTED_FORMAT;
        if (HRESULT hr = validate_format(wf)) return hr;   /* bug: malformed formats were accepted */
        Format f;
        if (!parse_format(wf, &f)) return AUDCLNT_E_UNSUPPORTED_FORMAT;
        /* shared mode takes any sample format at the engine's rate and channel count; another rate or
         * channel count is S_FALSE with the mix format as the closest match, as on Windows, so
         * applications that ask pick the format that needs no conversion (bug: S_OK for every
         * format; Wine's render.c test_formats). Initialize still takes them: the server converts,
         * as Windows does with AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM. */
        MixFmt m = mix_format();
        if (mode == AUDCLNT_SHAREMODE_SHARED && (f.rate != m.rate || f.channels != m.channels)) {
            *closest = &make_float_format(m.rate, m.channels, m.mask)->Format;
            return S_FALSE;
        }
        return S_OK;
    }
    /* the device's mix format, one consistent snapshot: the backend thread updates it (the node's
     * negotiated Format) at any time (bug: read without be.lock, a reader could pair a new rate with
     * the old channel count) */
    struct MixFmt { unsigned rate, channels; DWORD mask; };
    MixFmt mix_format() { tt::ScopedLock l(be.lock); return { dev_->rate, dev_->channels, dev_->mask }; }
    HRESULT WINAPI GetMixFormat(WAVEFORMATEX **out) override
    {
        if (!out) return E_POINTER;
        MixFmt m = mix_format();
        *out = &make_float_format(m.rate, m.channels, m.mask)->Format;
        return S_OK;
    }
    HRESULT WINAPI GetDevicePeriod(REFERENCE_TIME *def, REFERENCE_TIME *min) override
    {
        if (!def && !min) return E_POINTER;
        if (def) *def = DEF_PERIOD;
        if (min) *min = MIN_PERIOD;
        return S_OK;
    }
    HRESULT WINAPI Start() override
    {
        {
            tt::ScopedLock l(lock_);
            if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
            if (started_) return AUDCLNT_E_NOT_STOPPED;
            if (event_mode_ && !event_) return AUDCLNT_E_EVENTHANDLE_NOT_SET;
            started_ = true;
            if (capture_ && !was_started_) discont_ = true;   /* Windows flags the first packet a stream ever records */
            was_started_ = true;
            cork(false);
            pthread_cond_signal(&cond_);
        }
        set_session_running(true);
        return S_OK;
    }
    HRESULT WINAPI Stop() override
    {
        {
            tt::ScopedLock l(lock_);
            if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
            if (!started_) return S_FALSE;
            started_ = false;
            if (stream_ && stream_->quantum_frames())
                TT_TRACE("audio: server quantum %u frames for a period of %u frames\n", stream_->quantum_frames(), period_frames_);
            cork(true);
        }
        set_session_running(false);
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (started_) return AUDCLNT_E_NOT_STOPPED;
        if (getbuf_pending_) return AUDCLNT_E_BUFFER_OPERATION_PENDING;
        held_ = 0; consumed_ = 0; last_pos_ = 0; read_pos_ = 0; captured_ = 0; carry_n_ = 0; discont_ = false; pkt_valid_ = false;
        seg_in_ = 0; seg_out_ = 0; phase_ = 0;
        if (stream_) {   /* drop what is queued; the next data starts at position 0 */
            stream_->flush();
            if (!capture_) {
                written_ = played_frames() + device_latency_frames();
                pos_base_ = written_;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI SetEventHandle(HANDLE h) override
    {
        if (!h) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (!event_mode_) return AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
        if (event_) return E_UNEXPECTED_;   /* a second handle: Windows 10 refuses it (older versions ERROR_INVALID_NAME) */
        tt_object *o = tt_handle_get(h, TT_OBJ_EVENT);
        if (!o) return E_INVALIDARG;
        event_ = o;
        return S_OK;
    }
    HRESULT WINAPI GetService(const GUID &iid, void **out) override;

    HRESULT WINAPI IsOffloadCapable(int, BOOL *capable) override { if (!capable) return E_INVALIDARG; *capable = FALSE; return S_OK; }
    /* AudioClientProperties: cbSize 12 (Windows 8) or 16 (8.1: Options); no offload endpoints */
    HRESULT WINAPI SetClientProperties(const void *props) override
    {
        if (!props) return E_POINTER;
        struct ACP { UINT32 cbSize; BOOL bIsOffload; int eCategory; int Options; };
        const ACP *p = (const ACP *)props;
        if (p->cbSize != 12 && p->cbSize != sizeof(ACP)) return E_INVALIDARG;
        if (p->bIsOffload) return AUDCLNT_E_ENDPOINT_OFFLOAD_NOT_CAPABLE;
        tt::ScopedLock l(lock_);
        options_ = p->cbSize == sizeof(ACP) ? p->Options : 0;   /* read by Initialize */
        return S_OK;
    }
    HRESULT WINAPI GetBufferSizeLimits(const WAVEFORMATEX *, BOOL, REFERENCE_TIME *min, REFERENCE_TIME *max) override
    {
        if (!min || !max) return E_POINTER;
        *min = MIN_PERIOD; *max = 20000000;
        return S_OK;
    }
    HRESULT WINAPI GetSharedModeEnginePeriod(const WAVEFORMATEX *wf, UINT32 *def, UINT32 *fund, UINT32 *min, UINT32 *max) override
    {
        if (!wf || !def || !fund || !min || !max) return E_POINTER;
        /* any multiple of 1 ms between 3 ms and 10 ms; the period thread runs at whatever is asked */
        UINT32 ms = wf->nSamplesPerSec / 1000;
        *fund = ms; *min = 3 * ms; *max = *def = (UINT32)((UINT64)wf->nSamplesPerSec * DEF_PERIOD / 10000000);
        return S_OK;
    }
    HRESULT WINAPI GetCurrentSharedModeEnginePeriod(WAVEFORMATEX **wf, UINT32 *period) override
    {
        if (!wf || !period) return E_POINTER;
        MixFmt m = mix_format();
        *wf = &make_float_format(m.rate, m.channels, m.mask)->Format;
        *period = (UINT32)((UINT64)m.rate * DEF_PERIOD / 10000000);
        return S_OK;
    }
    HRESULT WINAPI InitializeSharedAudioStream(DWORD flags, UINT32 period, const WAVEFORMATEX *wf, const GUID *session) override
    {
        if (!wf) return E_POINTER;
        if (!period) return E_INVALIDARG;
        if (HRESULT hr = validate_format(wf)) return hr;
        REFERENCE_TIME p = (REFERENCE_TIME)((UINT64)period * 10000000 / wf->nSamplesPerSec);
        if (p < MIN_PERIOD) return AUDCLNT_E_INVALID_DEVICE_PERIOD;
        return init(AUDCLNT_SHAREMODE_SHARED, flags, 0, p, wf, session, true);
    }

    /* ---- render (IAudioRenderClient) */
    HRESULT get_buffer(UINT32 n, BYTE **data)
    {
        if (!data) return E_POINTER;
        *data = nullptr;
        tt::ScopedLock l(lock_);
        if (gone()) return AUDCLNT_E_DEVICE_INVALIDATED;
        if (getbuf_pending_) return AUDCLNT_E_OUT_OF_ORDER;
        if (n > bufsize_ - held_) return AUDCLNT_E_BUFFER_TOO_LARGE;
        if (!n) return S_OK;
        if (wpos_ + n <= bufsize_) getbuf_ptr_ = ring_.data() + (size_t)wpos_ * fmt_.block;
        else { staging_.resize((size_t)n * fmt_.block); getbuf_ptr_ = staging_.data(); }   /* wraps: hand out a contiguous copy */
        getbuf_pending_ = true; getbuf_frames_ = n;
        *data = getbuf_ptr_;
        return S_OK;
    }
    HRESULT release_buffer(UINT32 n, DWORD flags)
    {
        tt::ScopedLock l(lock_);
        if (!getbuf_pending_) return n ? AUDCLNT_E_OUT_OF_ORDER : S_OK;
        if (n > getbuf_frames_) return AUDCLNT_E_INVALID_SIZE;   /* bug: dropped the buffer; Windows keeps it for the next release */
        getbuf_pending_ = false;
        if (!n) return S_OK;
        if (flags & AUDCLNT_BUFFERFLAGS_SILENT) memset(getbuf_ptr_, silence(), (size_t)n * fmt_.block);
        if (getbuf_ptr_ == staging_.data()) {
            UINT32 first = bufsize_ - wpos_ < n ? bufsize_ - wpos_ : n;
            memcpy(ring_.data() + (size_t)wpos_ * fmt_.block, staging_.data(), (size_t)first * fmt_.block);
            memcpy(ring_.data(), staging_.data() + (size_t)first * fmt_.block, (size_t)(n - first) * fmt_.block);
        }
        wpos_ = (wpos_ + n) % bufsize_;
        held_ += n;
        return S_OK;
    }

    /* ---- capture (IAudioCaptureClient): one packet of a period at a time, like the shared engine */
    HRESULT cap_get_buffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpcpos)
    {
        if (data) *data = nullptr;
        if (!data || !frames || !flags) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (getbuf_pending_) return AUDCLNT_E_OUT_OF_ORDER;   /* outputs other than data stay untouched, like Windows */
        *frames = 0;
        if (held_ < period_frames_) return AUDCLNT_S_BUFFER_EMPTY;
        UINT32 n = period_frames_, rpos = (wpos_ + bufsize_ - held_) % bufsize_;
        if (rpos + n <= bufsize_) getbuf_ptr_ = ring_.data() + (size_t)rpos * fmt_.block;
        else {
            staging_.resize((size_t)n * fmt_.block);
            UINT32 first = bufsize_ - rpos;
            memcpy(staging_.data(), ring_.data() + (size_t)rpos * fmt_.block, (size_t)first * fmt_.block);
            memcpy(staging_.data() + (size_t)first * fmt_.block, ring_.data(), (size_t)(n - first) * fmt_.block);
            getbuf_ptr_ = staging_.data();
        }
        if (!pkt_valid_) {   /* a packet released with 0 frames comes back with the same flags and positions */
            pkt_valid_ = true;
            pkt_flags_ = discont_ ? AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY : 0;
            discont_ = false;
            pkt_qpc_ = tt_qpc_100ns() - (UINT64)held_ * 10000000 / fmt_.rate;   /* when its first frame was recorded, a QPC value */
        }
        getbuf_pending_ = true; getbuf_frames_ = n;
        *data = getbuf_ptr_; *frames = n; *flags = pkt_flags_;
        if (devpos) *devpos = read_pos_;
        if (qpcpos) *qpcpos = pkt_qpc_;
        return S_OK;
    }
    HRESULT cap_release_buffer(UINT32 n)
    {
        tt::ScopedLock l(lock_);
        if (!getbuf_pending_) return n ? AUDCLNT_E_OUT_OF_ORDER : S_OK;
        if (n && n != getbuf_frames_) return AUDCLNT_E_INVALID_SIZE;   /* a packet is released whole or not at all */
        getbuf_pending_ = false;
        if (!n) return S_OK;
        held_ -= n;
        read_pos_ += n;
        pkt_valid_ = false;
        return S_OK;
    }
    HRESULT cap_next_packet(UINT32 *n)
    {
        if (!n) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        *n = held_ >= period_frames_ ? period_frames_ : 0;
        return S_OK;
    }

    UINT64 frequency() const { return shared_ ? (UINT64)fmt_.rate * fmt_.block : fmt_.rate; }
    void position(UINT64 *pos, UINT64 *qpc, bool frames)
    {
        tt::ScopedLock l(lock_);
        UINT64 now = tt_qpc_100ns(), p;   /* the position's QPC time (bug: CLOCK_MONOTONIC, behind QPC after a host suspend) */
        if (capture_) p = captured_;
        else {
            p = consumed_;
            /* audible position: what has left the speakers, sink latency included. A stopped stream
             * reports everything the engine took (Windows: written - padding after Stop; bug: the
             * frames still queued in the server were missing) */
            if (stream_ && started_) {
                UINT64 pl = played_frames();
                p = pl > pos_base_ ? pl - pos_base_ : 0;
                if (ratio_ != 1.0 || seg_out_) {   /* SetSampleRate: output frames -> the application's frames */
                    if (p >= seg_out_) p = seg_in_ + (UINT64)((double)(p - seg_out_) * ratio_);
                    else p = (UINT64)((double)p * seg_in_ / seg_out_);
                }
                if (p > consumed_) p = consumed_;
            }
        }
        if (p < last_pos_) p = last_pos_;
        last_pos_ = p;
        if (pos) *pos = shared_ && !frames ? p * fmt_.block : p;
        if (qpc) *qpc = now;   /* QueryPerformanceCounter runs at 10 MHz */
    }
    unsigned channels() const { return fmt_.channels; }
    bool started() { tt::ScopedLock l(lock_); return started_; }
    bool capture() const { return capture_; }
    bool initialized() { tt::ScopedLock l(lock_); return initialized_; }
    Session *session() const { return session_; }
    float chvol_[32];
    pthread_mutex_t lock_;

private:
    HRESULT init(int mode, DWORD flags, REFERENCE_TIME dur, REFERENCE_TIME period, const WAVEFORMATEX *wf, const GUID *session, bool explicit_period = false)
    {
        if (!wf) return E_POINTER;
        if (mode != AUDCLNT_SHAREMODE_SHARED && mode != 1 /* EXCLUSIVE */) return E_INVALIDARG;   /* bug: initialized as exclusive */
        if (flags & ~AUDCLNT_FLAGS_KNOWN) return E_INVALIDARG;
        if (mode != AUDCLNT_SHAREMODE_SHARED && (flags & 0x80000000u /* AUTOCONVERTPCM */)) return E_INVALIDARG;
        if (HRESULT hr = validate_format(wf)) return hr;   /* bug: malformed formats were accepted */
        tt::ScopedLock l(lock_);
        if (initialized_) return AUDCLNT_E_ALREADY_INITIALIZED;
        if (__atomic_load_n(&dev_->state, __ATOMIC_ACQUIRE) != DEVICE_STATE_ACTIVE) return AUDCLNT_E_DEVICE_INVALIDATED;
        loopback_ = flags & AUDCLNT_STREAMFLAGS_LOOPBACK;
        if (loopback_ && (dev_->flow != eRender || mode != AUDCLNT_SHAREMODE_SHARED)) return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
        capture_ = loopback_ || dev_->flow == eCapture;
        if (!parse_format(wf, &fmt_)) return AUDCLNT_E_UNSUPPORTED_FORMAT;
        shared_ = mode == AUDCLNT_SHAREMODE_SHARED;
        event_mode_ = flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK;
        rate_adjust_ = (flags & AUDCLNT_STREAMFLAGS_RATEADJUST) && shared_ && !capture_;
        /* AUDCLNT_STREAMOPTIONS_AMBISONICS: a float stream of a full 1st-3rd order sound field,
         * decoded to the endpoint's speakers here. Anything else (not float 4/9/16 channels, exclusive,
         * capture) is refused rather than played as a plain multichannel stream (review 213 L5). */
        if (options_ & 4) {
            if (capture_ || !shared_ || fmt_.fmt != tt_audio_be::FMT_F32 ||
                (fmt_.channels != 4 && fmt_.channels != 9 && fmt_.channels != 16))
                return AUDCLNT_E_UNSUPPORTED_FORMAT;
            amb_ = true;
        }
        if (amb_) for (unsigned i = 0; i < 16; i++) amb_map_[i] = i;
        if (shared_) {
            if (!explicit_period) period = DEF_PERIOD;
            if (dur < 3 * period) dur = 3 * period;
        } else {   /* exclusive mode is emulated on top of a shared server stream */
            if (!period) period = DEF_PERIOD;
            if (period < MIN_PERIOD || period > 5000000) return AUDCLNT_E_INVALID_DEVICE_PERIOD;
            if (dur > 20000000) return AUDCLNT_E_BUFFER_SIZE_ERROR;
            if (event_mode_ || dur < period) dur = period;
        }
        UINT64 rate = fmt_.rate;
        period_ = period;
        period_frames_ = (UINT32)((period * rate + 9999999) / 10000000);
        bufsize_ = (UINT32)((dur * rate + 9999999) / 10000000);
        if (bufsize_ < period_frames_) bufsize_ = period_frames_;
        ring_.assign((size_t)bufsize_ * fmt_.block, 0);
        session_ = session_get(dev_, session && !(*session == GUID_NULL_) ? session : nullptr);
        {
            tt::ScopedLock sl(sess_lock);
            session_->clients.push_back(this);
        }
        if (be.impl && !dev_->name.empty()) open_stream();
        {   /* GetStreamLatency: fixed for the stream's life, like Windows */
            UINT64 frames = capture_ ? period_frames_ : stream_ ? stream_->buffered_frames(period_frames_) : 3 * period_frames_;
            latency_ = (REFERENCE_TIME)((frames + device_latency_frames()) * 10000000 / fmt_.rate);
        }
        initialized_ = true;
        thread_started_ = !pthread_create(&thread_, nullptr, [](void *p) -> void * { ((AudioClient *)p)->run(); return nullptr; }, this);
        TT_TRACE("audio: Initialize %s %s %u Hz %u ch fmt %d, buffer %u frames, period %u frames%s\n", shared_ ? "shared" : "exclusive",
                 loopback_ ? "loopback" : capture_ ? "capture" : "render", fmt_.rate, fmt_.channels, fmt_.fmt, bufsize_,
                 period_frames_, event_mode_ ? ", event-driven" : "");
        return S_OK;
    }

    /* session state follows its streams: active while one of them runs */
    void set_session_running(bool run, bool leaving = false)
    {
        Session *s = session_;
        if (!s) return;
        int old, now;
        {
            tt::ScopedLock sl(sess_lock);
            if (leaving) for (size_t i = 0; i < s->clients.size(); i++) if (s->clients[i] == this) { s->clients.erase(s->clients.begin() + i); break; }
            old = s->state;
            bool any = false;   /* other clients' started_ is read racily: a state report, not a decision */
            for (AudioClient *c : s->clients) any = any || (c == this ? run : c->started_);
            now = any ? AudioSessionStateActive : AudioSessionStateInactive;
            s->state = now;
        }
        if (old != now) session_notify(s, [now](IAudioSessionEvents *c) { c->OnStateChanged(now); });
    }

    void open_stream()
    {
        Format f = fmt_;
        if (amb_) {   /* the server gets the decoded speaker feeds */
            MixFmt m = mix_format();
            f.channels = m.channels; f.mask = m.mask; f.block = 4 * f.channels;
            amb_ch_ = f.channels; amb_mask_ = f.mask;
        }
        stream_ = be.impl->open(dev_->name, dev_->flow, follow_default_, loopback_, f, period_frames_, app_name());
        if (!stream_) tt_log("audio: could not open a server stream; this stream runs on the null endpoint\n");
    }
    void cork(bool c) { if (stream_) stream_->set_active(!c); }
    int silence() const { return fmt_.fmt == tt_audio_be::FMT_U8 ? 0x80 : 0; }

    /* session volume x stream channel volume, in software (lock_ held) */
    void apply_volume(BYTE *p, UINT32 frames)
    {
        unsigned ch = fmt_.channels;
        float g[32];
        bool mute;
        {
            tt::ScopedLock sl(sess_lock);
            mute = session_->mute;
            for (unsigned c = 0; c < ch; c++) g[c] = session_->master * session_->chvol[c] * chvol_[c];
        }
        if (mute) { memset(p, silence(), (size_t)frames * fmt_.block); return; }
        bool unity = true;
        for (unsigned c = 0; c < ch && unity; c++) unity = g[c] == 1.0f;
        if (unity) return;
        switch (fmt_.fmt) {
        case tt_audio_be::FMT_F32: {
            float *dst = (float *)p;
            if (ch == 2) {
                float g0 = g[0], g1 = g[1];
                for (UINT32 f = 0; f < frames; f++) { dst[2 * f] *= g0; dst[2 * f + 1] *= g1; }
            } else {
                for (UINT32 f = 0; f < frames; f++, dst += ch) for (unsigned c = 0; c < ch; c++) dst[c] *= g[c];
            }
            break;
        }
        case tt_audio_be::FMT_S16: {
            int16_t *dst = (int16_t *)p;
            if (ch == 2) {
                float g0 = g[0], g1 = g[1];
                for (UINT32 f = 0; f < frames; f++) {
                    dst[2 * f] = (int16_t)(dst[2 * f] * g0);
                    dst[2 * f + 1] = (int16_t)(dst[2 * f + 1] * g1);
                }
            } else {
                for (UINT32 f = 0; f < frames; f++, dst += ch) for (unsigned c = 0; c < ch; c++) dst[c] = (int16_t)(dst[c] * g[c]);
            }
            break;
        }
        case tt_audio_be::FMT_S32: case tt_audio_be::FMT_S24_32: {
            int32_t *dst = (int32_t *)p;
            for (UINT32 f = 0; f < frames; f++, dst += ch) for (unsigned c = 0; c < ch; c++) dst[c] = (int32_t)((double)dst[c] * g[c]);
            break;
        }
        case tt_audio_be::FMT_U8: {
            uint8_t *dst = p;
            for (UINT32 f = 0; f < frames; f++, dst += ch) for (unsigned c = 0; c < ch; c++) dst[c] = (uint8_t)(128 + (int)((dst[c] - 128) * g[c]));
            break;
        }
        case tt_audio_be::FMT_S24: {
            for (UINT32 f = 0; f < frames; f++) {
                BYTE *fp = p + (size_t)f * fmt_.block;
                for (unsigned c = 0; c < ch; c++) {
                    BYTE *b = fp + c * 3;
                    int32_t v = (int32_t)((uint32_t)b[0] << 8 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 24) >> 8;
                    int32_t s = (int32_t)lrint((double)v * g[c]);
                    if (s > 0x7FFFFF) s = 0x7FFFFF;
                    else if (s < -0x800000) s = -0x800000;
                    uint32_t u = (uint32_t)s;
                    b[0] = (BYTE)(u & 0xFF);
                    b[1] = (BYTE)((u >> 8) & 0xFF);
                    b[2] = (BYTE)((u >> 16) & 0xFF);
                }
            }
            break;
        }
        default: break;
        }
    }

    /* frames heard so far, from the server's clock */
    UINT64 played_frames() { return stream_ ? stream_->played_frames() : 0; }
    UINT64 device_latency_frames() { return stream_ ? stream_->latency_frames() : 0; }

    /* recorded frames into the endpoint buffer; src NULL = silence (lock_ held) */
    void put_frames(const BYTE *src, UINT32 n)
    {
        captured_ += n;
        if (getbuf_pending_) {   /* the application reads a packet in the ring: never overwrite it, drop new data */
            UINT32 room = bufsize_ - held_;
            if (n > room) { n = room; discont_ = true; }
        } else {
            if (n > bufsize_) { if (src) src += (size_t)(n - bufsize_) * fmt_.block; read_pos_ += n - bufsize_; n = bufsize_; }
            if (held_ + n > bufsize_) { UINT32 drop = held_ + n - bufsize_; held_ -= drop; read_pos_ += drop; discont_ = true; pkt_valid_ = false; }
        }
        while (n) {
            UINT32 k = bufsize_ - wpos_ < n ? bufsize_ - wpos_ : n;
            BYTE *dst = ring_.data() + (size_t)wpos_ * fmt_.block;
            if (src) { memcpy(dst, src, (size_t)k * fmt_.block); src += (size_t)k * fmt_.block; }
            else memset(dst, silence(), (size_t)k * fmt_.block);
            wpos_ = (wpos_ + k) % bufsize_;
            held_ += k;
            n -= k;
        }
    }
    /* one engine period */
    void tick()
    {
        const bool meter = meter_active();
        if (capture_) {
            if (stream_) {
                /* what the server recorded, up to the free space: a server delivering in quanta larger
                 * than the period (PipeWire's graph may run at 1024 frames) must not overrun the endpoint
                 * buffer; the rest waits in the server stream, which drops data if the reader stalls */
                UINT32 budget = bufsize_ - held_;
                /* a full buffer is an overrun: the oldest period goes and the next packet says so
                 * (bug: the data waited in the server stream, which dropped it unnoticed) */
                if (!budget) budget = period_frames_;
                staging2_.resize((size_t)period_frames_ * fmt_.block);
                float pk[32] = {};
                bool any = false;
                while (budget) {
                    UINT32 want = budget < period_frames_ ? budget : period_frames_;
                    UINT32 got = stream_->read(staging2_.data(), want);
                    if (got) { put_frames(staging2_.data(), got); if (meter) { measure_peaks(staging2_.data(), got, pk); any = true; } }
                    budget -= got;
                    if (got < want) break;
                }
                if (any) store_peaks(pk);   /* servers deliver in quanta larger than the period: keep the last ones until they expire */
            } else { put_frames(nullptr, period_frames_); if (meter) { float pk[32] = {}; store_peaks(pk); } }   /* the null endpoint records silence in real time */
            if (event_mode_ && event_ && held_ >= period_frames_) signal_event();
            return;
        }
        if (ratio_ != 1.0) { tick_resampled(); return; }
        UINT32 n = period_frames_;
        if (stream_) {
            n = stream_->writable();   /* the server's demand paces us to the device clock */
            if (n > held_) n = held_;
            if (n) {
                staging2_.resize((size_t)n * fmt_.block);
                BYTE *dst = staging2_.data();
                UINT32 rpos = (wpos_ + bufsize_ - held_) % bufsize_;
                UINT32 first = bufsize_ - rpos < n ? bufsize_ - rpos : n;
                memcpy(dst, ring_.data() + (size_t)rpos * fmt_.block, (size_t)first * fmt_.block);
                memcpy(dst + (size_t)first * fmt_.block, ring_.data(), (size_t)(n - first) * fmt_.block);
                apply_volume(dst, n);
                out_write(dst, n);
                written_ += n;
            }
            if (n && meter) { float pk[32] = {}; measure_peaks(staging2_.data(), n, pk); store_peaks(pk); }   /* the server takes quanta, not every period */
            if (tt_debug > 2) tt_log("audio tick n=%u held=%u written=%llu played=%llu latency=%llu\n", n, held_, (unsigned long long)written_,
                                     (unsigned long long)played_frames(), (unsigned long long)device_latency_frames());
        } else {
            if (n > held_) n = held_;
            if (null_stalled()) n = 0;   /* test knob: a server that takes nothing for a while */
            /* the null endpoint: what would have gone out, for the meters */
            if (meter) {
                float pk[32] = {};
                if (n) {
                    staging2_.resize((size_t)n * fmt_.block);
                    UINT32 rpos = (wpos_ + bufsize_ - held_) % bufsize_, first = bufsize_ - rpos < n ? bufsize_ - rpos : n;
                    memcpy(staging2_.data(), ring_.data() + (size_t)rpos * fmt_.block, (size_t)first * fmt_.block);
                    memcpy(staging2_.data() + (size_t)first * fmt_.block, ring_.data(), (size_t)(n - first) * fmt_.block);
                    apply_volume(staging2_.data(), n);
                    measure_peaks(staging2_.data(), n, pk);
                }
                store_peaks(pk);
            }
        }
        held_ -= n;
        consumed_ += n;
        if (event_mode_ && event_) signal_event();
    }
    /* one sample as float, and back (the stream's format) */
    float sample_get(const BYTE *f, unsigned c) const
    {
        switch (fmt_.fmt) {
        case tt_audio_be::FMT_F32: return ((const float *)f)[c];
        case tt_audio_be::FMT_S16: return ((const int16_t *)f)[c] / 32768.0f;
        case tt_audio_be::FMT_S32: case tt_audio_be::FMT_S24_32: return (float)((const int32_t *)f)[c] / 2147483648.0f;
        case tt_audio_be::FMT_U8: return (f[c] - 128) / 128.0f;
        default: { const BYTE *b = f + c * 3; return (float)(int32_t)((uint32_t)b[0] << 8 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 24) / 2147483648.0f; }
        }
    }
    void sample_put(BYTE *f, unsigned c, float v) const
    {
        if (v > 1.0f) v = 1.0f;
        if (v < -1.0f) v = -1.0f;
        switch (fmt_.fmt) {
        case tt_audio_be::FMT_F32: ((float *)f)[c] = v; break;
        case tt_audio_be::FMT_S16: ((int16_t *)f)[c] = (int16_t)lrintf(v * 32767.0f); break;
        case tt_audio_be::FMT_S32: case tt_audio_be::FMT_S24_32: {
            int32_t x = (int32_t)lrint((double)v * 2147483647.0);
            if (fmt_.fmt == tt_audio_be::FMT_S24_32) x &= ~0xFF;
            ((int32_t *)f)[c] = x; break;
        }
        case tt_audio_be::FMT_U8: f[c] = (BYTE)(128 + lrintf(v * 127.0f)); break;
        default: { int32_t x = (int32_t)lrint((double)v * 2147483647.0); BYTE *b = f + c * 3; b[0] = (BYTE)(x >> 8); b[1] = (BYTE)(x >> 16); b[2] = (BYTE)(x >> 24); break; }
        }
    }
    /* a render period with IAudioClockAdjustment's rate: the application's frames are consumed at
     * ratio_ per output frame, linearly interpolated, so the device plays them faster or slower */
    void tick_resampled()
    {
        UINT32 want = stream_ ? stream_->writable() : period_frames_, n = 0;
        if (held_ >= 2) {   /* output frame i reads input frames floor(phase + i * ratio) and the next one */
            double fit = ((double)held_ - 2 - phase_) / ratio_;
            UINT32 most = fit < 0 ? 0 : (UINT32)fit + 1;
            n = want < most ? want : most;
        }
        const bool meter = meter_active();
        float pk[32] = {};
        if (n) {
            staging2_.resize((size_t)n * fmt_.block);
            UINT32 rpos = (wpos_ + bufsize_ - held_) % bufsize_;
            for (UINT32 i = 0; i < n; i++) {
                double x = phase_ + i * ratio_;
                UINT32 k = (UINT32)x;
                float fr = (float)(x - k);
                const BYTE *a = ring_.data() + (size_t)((rpos + k) % bufsize_) * fmt_.block;
                const BYTE *b = ring_.data() + (size_t)((rpos + k + 1) % bufsize_) * fmt_.block;
                BYTE *o = staging2_.data() + (size_t)i * fmt_.block;
                for (unsigned c = 0; c < fmt_.channels; c++) { float va = sample_get(a, c); sample_put(o, c, va + (sample_get(b, c) - va) * fr); }
            }
            apply_volume(staging2_.data(), n);
            if (meter) measure_peaks(staging2_.data(), n, pk);
            if (stream_) { out_write(staging2_.data(), n); written_ += n; }
            double end = phase_ + n * ratio_;
            UINT32 adv = (UINT32)end;
            phase_ = end - adv;
            held_ -= adv;
            consumed_ += adv;
        }
        if ((n || !stream_) && meter) store_peaks(pk);
        if (event_mode_ && event_) signal_event();
    }
public:
    HRESULT set_sample_rate(float rate)
    {
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (!rate_adjust_) return E_INVALIDARG;   /* only streams initialized with AUDCLNT_STREAMFLAGS_RATEADJUST */
        double r = (double)rate / fmt_.rate;
        if (!(r >= 0.25 && r <= 4.0)) return E_INVALIDARG;
        seg_in_ = consumed_;
        seg_out_ = stream_ ? written_ - pos_base_ : consumed_;
        ratio_ = r;
        TT_TRACE("audio: SetSampleRate %.1f Hz (stream %u Hz)\n", (double)rate, fmt_.rate);
        return S_OK;
    }
    bool rate_adjust() const { return rate_adjust_; }
    IAudioClockAdjustment *clock_adjust() { AddRef(); return &adjust_; }
    tt::IUnknown *session_ctl_ = nullptr;   /* GetService(IAudioSessionControl): one object per client (lock_) */
private:
    /* per-channel peaks of frames that went to (or came from) the device: IAudioMeterInformation */
    /* Measured while a meter exists and for a grace time after one was last created, read or released:
     * programs poll with short-lived meters (Activate, GetPeakValue, Release), which would otherwise never
     * see a measured period. No cost for programs that never meter (meter_until_ stays 0). */
    static int meter_refs_;
    static UINT64 meter_until_;
    static constexpr UINT64 METER_GRACE = 50000000;   /* 5 s in 100 ns units */
    static inline bool meter_active()
    {
        if (__atomic_load_n(&meter_refs_, __ATOMIC_RELAXED) > 0) return true;
        UINT64 until = __atomic_load_n(&meter_until_, __ATOMIC_RELAXED);
        return until && now_100ns() < until;
    }
public:
    static void meter_touch() { __atomic_store_n(&meter_until_, now_100ns() + METER_GRACE, __ATOMIC_RELAXED); }
    static void meter_add() { __atomic_add_fetch(&meter_refs_, 1, __ATOMIC_RELAXED); meter_touch(); }
    static void meter_sub() { meter_touch(); __atomic_sub_fetch(&meter_refs_, 1, __ATOMIC_RELAXED); }
private:
    void measure_peaks(const BYTE *p, UINT32 frames, float *pk)
    {
        unsigned nch = fmt_.channels, ch = nch < 32 ? nch : 32;
        if (!frames || !ch) return;
        switch (fmt_.fmt) {
        case tt_audio_be::FMT_F32: {
            const float *s = (const float *)p;
            if (nch == 2) {
                float p0 = pk[0], p1 = pk[1];
                for (UINT32 f = 0; f < frames; f++) {
                    float a = fabsf(s[2 * f]), b = fabsf(s[2 * f + 1]);
                    if (a > p0) p0 = a;
                    if (b > p1) p1 = b;
                }
                pk[0] = p0; pk[1] = p1;
            } else {
                for (UINT32 f = 0; f < frames; f++, s += nch)
                    for (unsigned c = 0; c < ch; c++) { float v = fabsf(s[c]); if (v > pk[c]) pk[c] = v; }
            }
            break;
        }
        case tt_audio_be::FMT_S16: {
            const int16_t *s = (const int16_t *)p;
            if (nch == 2) {
                float p0 = pk[0], p1 = pk[1];
                for (UINT32 f = 0; f < frames; f++) {
                    float a = fabsf(s[2 * f] * (1.0f / 32768.0f)), b = fabsf(s[2 * f + 1] * (1.0f / 32768.0f));
                    if (a > p0) p0 = a;
                    if (b > p1) p1 = b;
                }
                pk[0] = p0; pk[1] = p1;
            } else {
                for (UINT32 f = 0; f < frames; f++, s += nch)
                    for (unsigned c = 0; c < ch; c++) { float v = fabsf(s[c] * (1.0f / 32768.0f)); if (v > pk[c]) pk[c] = v; }
            }
            break;
        }
        case tt_audio_be::FMT_S32: case tt_audio_be::FMT_S24_32: {
            const int32_t *s = (const int32_t *)p;
            for (UINT32 f = 0; f < frames; f++, s += nch)
                for (unsigned c = 0; c < ch; c++) { float v = fabsf((float)s[c] * (1.0f / 2147483648.0f)); if (v > pk[c]) pk[c] = v; }
            break;
        }
        case tt_audio_be::FMT_U8: {
            const uint8_t *s = p;
            for (UINT32 f = 0; f < frames; f++, s += nch)
                for (unsigned c = 0; c < ch; c++) { float v = fabsf((s[c] - 128) * (1.0f / 128.0f)); if (v > pk[c]) pk[c] = v; }
            break;
        }
        default: {
            for (UINT32 f = 0; f < frames; f++) {
                const BYTE *fp = p + (size_t)f * fmt_.block;
                for (unsigned c = 0; c < ch; c++) {
                    const BYTE *b = fp + c * 3;
                    float v = fabsf((float)(int32_t)((uint32_t)b[0] << 8 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 24) * (1.0f / 2147483648.0f));
                    if (v > pk[c]) pk[c] = v;
                }
            }
            break;
        }
        }
    }
    void store_peaks(const float *pk)
    {
        for (unsigned c = 0; c < 32; c++) { uint32_t b; memcpy(&b, &pk[c], 4); __atomic_store_n(&peak_bits_[c], b, __ATOMIC_RELAXED); }
        __atomic_store_n(&peak_at_, now_100ns(), __ATOMIC_RELEASE);
    }
public:
    /* the latest period's peaks, while the stream runs (any thread, no lock: the meters read under sess_lock) */
    bool peaks(float *out, unsigned n, UINT64 now)
    {
        UINT64 at = __atomic_load_n(&peak_at_, __ATOMIC_ACQUIRE);
        UINT64 window = (UINT64)period_ * 3 > 1000000 ? (UINT64)period_ * 3 : 1000000;   /* 3 periods, at least 100 ms */
        if (!at || now - at > window) return false;
        for (unsigned c = 0; c < n && c < 32; c++) { uint32_t b = __atomic_load_n(&peak_bits_[c], __ATOMIC_RELAXED); memcpy(&out[c], &b, 4); }
        return true;
    }
    bool loopback() const { return loopback_; }
private:
    uint32_t peak_bits_[32] = {};
    UINT64 peak_at_ = 0;
    void signal_event() { tt_event_set(event_); }   /* the stream thread is native: plain futex code */

    void run()
    {
        tt_mmcss_scope mmcss("Pro Audio");   /* the engine's period thread, like audiodg's on Windows */
        int64_t period_ns = (int64_t)period_ * 100;
        struct timespec next;
        clock_gettime(CLOCK_MONOTONIC, &next);   /* Start() may come before this thread first runs: never sleep on an unset deadline */
        pthread_mutex_lock(&lock_);
        while (!quit_) {
            if (!started_) {
                /* an event-driven stream that ran once keeps signalling its event every period while
                 * stopped (also after Reset), like the Windows engine (bug: the event went quiet) */
                if (!(was_started_ && event_mode_ && event_)) {
                    pthread_cond_wait(&cond_, &lock_);
                    clock_gettime(CLOCK_MONOTONIC, &next);
                    continue;
                }
                signal_event();
            } else tick();
            int64_t ns = (int64_t)next.tv_nsec + period_ns;
            next.tv_sec += (time_t)(ns / 1000000000LL);
            next.tv_nsec = (long)(ns % 1000000000LL);
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (((int64_t)now.tv_sec - (int64_t)next.tv_sec) * 1000000000LL + ((int64_t)now.tv_nsec - (int64_t)next.tv_nsec) > 4 * period_ns) next = now;   /* fell far behind */
            pthread_mutex_unlock(&lock_);
            clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, nullptr);
            pthread_mutex_lock(&lock_);
        }
        pthread_mutex_unlock(&lock_);
    }

    Device *dev_;
    bool follow_default_;
    pthread_cond_t cond_;
    pthread_t thread_;
    bool thread_started_ = false, initialized_ = false, started_ = false, quit_ = false, event_mode_ = false, shared_ = true;
    /* TITANIA_TEST_AUDIO_STALL=start_ms:len_ms: the null endpoint consumes nothing from start_ms to
     * start_ms + len_ms after the stream's creation (tests of what runs above a stalled server) */
    uint64_t created_ = tt_monotonic_100ns();
    /* the endpoint was removed (a stream on the default device that follows it never is); sticky as on
     * Windows: the client stays invalidated when the same endpoint comes back (Device objects are reused) */
    mutable bool invalidated_ = false;
    bool gone() const
    {
        if (__atomic_load_n(&invalidated_, __ATOMIC_RELAXED)) return true;
        if (follow_default_ || __atomic_load_n(&dev_->state, __ATOMIC_ACQUIRE) == DEVICE_STATE_ACTIVE) return false;
        __atomic_store_n(&invalidated_, true, __ATOMIC_RELAXED);
        return true;
    }
    bool null_stalled() const
    {
        const char *v = getenv("TITANIA_TEST_AUDIO_STALL");
        unsigned a, l;
        if (!v || sscanf(v, "%u:%u", &a, &l) != 2) return false;
        uint64_t t = (tt_monotonic_100ns() - created_) / 10000;
        return t >= a && t < (uint64_t)a + l;
    }
    bool capture_ = false, loopback_ = false, discont_ = false, pkt_valid_ = false, was_started_ = false, rate_adjust_ = false;
    REFERENCE_TIME latency_ = 0;
    /* IAudioClockAdjustment: the application's frames per output frame, the interpolation phase, and
     * where the ratio last changed (output frames since pos_base_, application frames) */
    double ratio_ = 1.0, phase_ = 0.0;
    UINT64 seg_out_ = 0, seg_in_ = 0;
    DWORD pkt_flags_ = 0;
    UINT64 pkt_qpc_ = 0;
    Format fmt_ = {};
    REFERENCE_TIME period_ = DEF_PERIOD;
    UINT32 period_frames_ = 0, bufsize_ = 0, wpos_ = 0, held_ = 0, getbuf_frames_ = 0, carry_n_ = 0;
    std::vector<BYTE> ring_, staging_;
    BYTE *getbuf_ptr_ = nullptr;
    BYTE carry_[18 * 4];
    bool getbuf_pending_ = false;
    UINT64 consumed_ = 0, last_pos_ = 0, written_ = 0, pos_base_ = 0, last_played_ = 0, read_pos_ = 0, captured_ = 0;
    tt_object *event_ = nullptr;
    tt_audio_be::Stream *stream_ = nullptr;
    std::vector<BYTE> staging2_;   /* period-thread scratch: never the buffer handed to the application */
    Session *session_ = nullptr;

public:
    /* ambisonics (IAudioAmbisonicsControl; lock_ held) */
    bool amb_ = false, amb_n3d_ = false;
    BOOL amb_head_ = FALSE;
    int options_ = 0;
    unsigned amb_ch_ = 0;
    DWORD amb_mask_ = 0;
    UINT32 amb_map_[16];          /* stream channel -> ACN index */
    float amb_rot_[9] = { 1, 0, 0, 0, 1, 0, 0, 0, 1 };   /* the listener's rotation, applied to the field */
    std::vector<float> amb_out_;
private:
    /* the stream's frames to the server: as they are, or a sound field decoded to the speakers.
     * First-order decode with one virtual cardioid per speaker, pointed at its direction (ACN: W,
     * Y, Z, X; SN3D, N3D scaled down by sqrt(3)); higher orders contribute their first order. */
    void out_write(const BYTE *p, UINT32 n)
    {
        if (!amb_ || !amb_ch_) { stream_->write(p, n); return; }
        static const float az_of[18] = { 30, -30, 0, 0, 110, -110, 15, -15, 180, 90, -90, 0, 30, 0, -30, 110, 180, -110 };
        static const float el_of[18] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 90, 45, 45, 45, 45, 45, 45 };
        float gw[32], gx[32], gy[32], gz[32];
        unsigned oc = amb_ch_;
        int bits[32], nb = 0;
        for (int b = 0; b < 18 && nb < (int)oc; b++) if (amb_mask_ & (1u << b)) bits[nb++] = b;
        for (unsigned c = 0; c < oc; c++) {
            if (c >= (unsigned)nb || bits[c] == 3 /* LFE */) { gw[c] = gx[c] = gy[c] = gz[c] = 0; continue; }
            float az = az_of[bits[c]] * (float)M_PI / 180, el = el_of[bits[c]] * (float)M_PI / 180;
            float dx = cosf(az) * cosf(el), dy = sinf(az) * cosf(el), dz = sinf(el);
            /* the speaker's direction in the field's frame: the rotation's transpose */
            float rx = amb_rot_[0] * dx + amb_rot_[3] * dy + amb_rot_[6] * dz;
            float ry = amb_rot_[1] * dx + amb_rot_[4] * dy + amb_rot_[7] * dz;
            float rz = amb_rot_[2] * dx + amb_rot_[5] * dy + amb_rot_[8] * dz;
            float k = amb_n3d_ ? 0.57735027f : 1.0f;
            gw[c] = 0.5f; gx[c] = 0.5f * k * rx; gy[c] = 0.5f * k * ry; gz[c] = 0.5f * k * rz;
        }
        int iw = -1, ix = -1, iy = -1, iz = -1;   /* stream channels of ACN 0..3 */
        for (unsigned i = 0; i < fmt_.channels; i++) {
            if (amb_map_[i] == 0) iw = (int)i; else if (amb_map_[i] == 1) iy = (int)i;
            else if (amb_map_[i] == 2) iz = (int)i; else if (amb_map_[i] == 3) ix = (int)i;
        }
        amb_out_.resize((size_t)n * oc);
        const float *in = (const float *)p;
        for (UINT32 f = 0; f < n; f++, in += fmt_.channels) {
            float w = iw >= 0 ? in[iw] : 0, x = ix >= 0 ? in[ix] : 0, y = iy >= 0 ? in[iy] : 0, z = iz >= 0 ? in[iz] : 0;
            for (unsigned c = 0; c < oc; c++) amb_out_[(size_t)f * oc + c] = gw[c] * w + gx[c] * x + gy[c] * y + gz[c] * z;
        }
        stream_->write(amb_out_.data(), n);
    }
};

/* service objects keep their client alive */
template <class D, class I> class Service : public tt::Com<D, I> {
protected:
    AudioClient *c_;
public:
    explicit Service(AudioClient *c) : c_(c) { c_->AddRef(); }
    ~Service() { c_->Release(); }
};

class RenderClient final : public Service<RenderClient, IAudioRenderClient> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioRenderClient }); }
    HRESULT WINAPI GetBuffer(UINT32 n, BYTE **data) override { return c_->get_buffer(n, data); }
    HRESULT WINAPI ReleaseBuffer(UINT32 n, DWORD flags) override { return c_->release_buffer(n, flags); }
};

class CaptureClient final : public Service<CaptureClient, IAudioCaptureClient> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioCaptureClient }); }
    HRESULT WINAPI GetBuffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpcpos) override
    { return c_->cap_get_buffer(data, frames, flags, devpos, qpcpos); }
    HRESULT WINAPI ReleaseBuffer(UINT32 n) override { return c_->cap_release_buffer(n); }
    HRESULT WINAPI GetNextPacketSize(UINT32 *n) override { return c_->cap_next_packet(n); }
};

class Clock2 final : public tt::Com<Clock2, IAudioClock2> {
    tt::IUnknown *clock_;
    AudioClient *c_;
public:
    Clock2(tt::IUnknown *clock, AudioClient *c) : clock_(clock), c_(c) { clock_->AddRef(); }
    ~Clock2() { clock_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IAudioClock2) { AddRef(); *out = this; return S_OK; }
        return clock_->QueryInterface(iid, out);
    }
    HRESULT WINAPI GetDevicePosition(UINT64 *pos, UINT64 *qpc) override { if (!pos) return E_POINTER; c_->position(pos, qpc, true); return S_OK; }
};

class Clock final : public Service<Clock, IAudioClock> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IAudioClock2) { *out = static_cast<IAudioClock2 *>(new Clock2(this, c_)); return S_OK; }
        return qi(iid, out, { &IID_IAudioClock });
    }
    HRESULT WINAPI GetFrequency(UINT64 *f) override { if (!f) return E_POINTER; *f = c_->frequency(); return S_OK; }
    HRESULT WINAPI GetPosition(UINT64 *pos, UINT64 *qpc) override { if (!pos) return E_POINTER; c_->position(pos, qpc, false); return S_OK; }
    HRESULT WINAPI GetCharacteristics(DWORD *c) override { if (!c) return E_POINTER; *c = 1; /* AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ */ return S_OK; }
};

/* session volume: from IAudioClient::GetService and IAudioSessionManager::GetSimpleAudioVolume */
class SimpleVolume final : public tt::Com<SimpleVolume, ISimpleAudioVolume> {
    Session *s_;
    AudioClient *owner_;   /* from IAudioClient::GetService: keeps the client alive, like every service */
public:
    explicit SimpleVolume(Session *s, AudioClient *owner = nullptr) : s_(s), owner_(owner) { if (owner_) owner_->AddRef(); }
    ~SimpleVolume() { if (owner_) owner_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISimpleAudioVolume }); }
    HRESULT WINAPI SetMasterVolume(float v, const GUID *ctx) override
    {
        if (!vol_ok(v)) return E_INVALIDARG;
        { tt::ScopedLock l(sess_lock); s_->master = v; }
        session_volume_changed(s_, ctx);
        return S_OK;
    }
    HRESULT WINAPI GetMasterVolume(float *v) override { if (!v) return NULL_REF_; tt::ScopedLock l(sess_lock); *v = s_->master; return S_OK; }
    HRESULT WINAPI SetMute(BOOL m, const GUID *ctx) override
    {
        { tt::ScopedLock l(sess_lock); s_->mute = m; }
        session_volume_changed(s_, ctx);
        return S_OK;
    }
    HRESULT WINAPI GetMute(BOOL *m) override { if (!m) return NULL_REF_; tt::ScopedLock l(sess_lock); *m = s_->mute; return S_OK; }
};

class ChannelVolume final : public Service<ChannelVolume, IChannelAudioVolume> {
    Session *s() { return c_->session(); }
    void changed(DWORD which, const GUID *ctx)
    {
        GUID g = ctx ? *ctx : GUID_NULL_;
        UINT32 n = c_->channels();
        float v[32];
        { tt::ScopedLock l(sess_lock); memcpy(v, s()->chvol, sizeof v); }
        session_notify(s(), [g, n, v, which](IAudioSessionEvents *c) { float t[32]; memcpy(t, v, sizeof t); c->OnChannelVolumeChanged(n, t, which, &g); });
    }
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IChannelAudioVolume }); }
    HRESULT WINAPI GetChannelCount(UINT32 *n) override { if (!n) return NULL_REF_; *n = c_->channels(); return S_OK; }
    HRESULT WINAPI SetChannelVolume(UINT32 i, float v, const GUID *ctx) override
    {
        if (i >= c_->channels() || !vol_ok(v)) return E_INVALIDARG;
        { tt::ScopedLock l(sess_lock); s()->chvol[i] = v; }
        changed(i, ctx);
        return S_OK;
    }
    HRESULT WINAPI GetChannelVolume(UINT32 i, float *v) override
    {
        if (!v) return NULL_REF_;
        if (i >= c_->channels()) return E_INVALIDARG;
        tt::ScopedLock l(sess_lock); *v = s()->chvol[i]; return S_OK;
    }
    HRESULT WINAPI SetAllVolumes(UINT32 n, const float *v, const GUID *ctx) override
    {
        if (!v) return NULL_REF_;
        if (n != c_->channels()) return E_INVALIDARG;
        for (UINT32 i = 0; i < n; i++) if (!vol_ok(v[i])) return E_INVALIDARG;
        { tt::ScopedLock l(sess_lock); memcpy(s()->chvol, v, n * sizeof(float)); }
        changed((DWORD)-1, ctx);
        return S_OK;
    }
    HRESULT WINAPI GetAllVolumes(UINT32 n, float *v) override
    {
        if (!v) return NULL_REF_;
        if (n != c_->channels()) return E_INVALIDARG;
        tt::ScopedLock l(sess_lock); memcpy(v, s()->chvol, n * sizeof(float)); return S_OK;
    }
};

class StreamVolume final : public Service<StreamVolume, IAudioStreamVolume> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioStreamVolume }); }
    HRESULT WINAPI GetChannelCount(UINT32 *n) override { if (!n) return E_POINTER; *n = c_->channels(); return S_OK; }
    HRESULT WINAPI SetChannelVolume(UINT32 i, float v) override
    {
        if (i >= c_->channels() || !vol_ok(v)) return E_INVALIDARG;
        tt::ScopedLock l(c_->lock_); c_->chvol_[i] = v; return S_OK;
    }
    HRESULT WINAPI GetChannelVolume(UINT32 i, float *v) override
    {
        if (!v) return E_POINTER;
        if (i >= c_->channels()) return E_INVALIDARG;
        tt::ScopedLock l(c_->lock_); *v = c_->chvol_[i]; return S_OK;
    }
    HRESULT WINAPI SetAllVolumes(UINT32 n, const float *v) override
    {
        if (!v) return E_POINTER;
        if (n != c_->channels()) return E_INVALIDARG;
        for (UINT32 i = 0; i < n; i++) if (!vol_ok(v[i])) return E_INVALIDARG;
        tt::ScopedLock l(c_->lock_); memcpy(c_->chvol_, v, n * sizeof(float)); return S_OK;
    }
    HRESULT WINAPI GetAllVolumes(UINT32 n, float *v) override
    {
        if (!v) return E_POINTER;
        if (n != c_->channels()) return E_INVALIDARG;
        tt::ScopedLock l(c_->lock_); memcpy(v, c_->chvol_, n * sizeof(float)); return S_OK;
    }
};

WCHAR *co_u16dup(const std::u16string &s) { return tt_co_wcsdup(s.empty() ? empty_w : (const WCHAR *)s.c_str()); }

/* IAudioMeterInformation: the peak sample values of the most recent period of this process's streams on
 * the endpoint (render: after session and stream volume, as they go out; capture: as recorded), for
 * the whole endpoint or one session. Like on Windows a meter reads 0 while no stream runs; other
 * processes' streams are not seen (the server mixes them). */
int AudioClient::meter_refs_ = 0;
UINT64 AudioClient::meter_until_ = 0;

class Meter final : public tt::Com<Meter, IAudioMeterInformation> {
    Device *d_;
    Session *s_;   /* nullptr: every session on the endpoint */
public:
    Meter(Device *d, Session *s) : d_(d), s_(s) { AudioClient::meter_add(); }
    ~Meter() { AudioClient::meter_sub(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioMeterInformation }); }
    unsigned channels() const { return __atomic_load_n(&d_->channels, __ATOMIC_ACQUIRE); }
    HRESULT collect(float *pk, unsigned n)
    {
        for (unsigned c = 0; c < n; c++) pk[c] = 0.0f;
        if (__atomic_load_n(&d_->state, __ATOMIC_ACQUIRE) != DEVICE_STATE_ACTIVE) return AUDCLNT_E_DEVICE_INVALIDATED;
        AudioClient::meter_touch();
        UINT64 now = now_100ns();
        tt::ScopedLock l(sess_lock);
        for (Session *s : sessions) {
            if (s_ ? s != s_ : s->dev != d_) continue;
            for (AudioClient *c : s->clients) {
                if (c->loopback()) continue;   /* loopback reads the endpoint's output, it adds nothing to it */
                float cp[32];
                unsigned cch = c->channels();
                if (!cch || !c->peaks(cp, cch, now)) continue;
                for (unsigned k = 0; k < n; k++) {   /* mono streams play on every channel */
                    float v = cch == 1 ? cp[0] : k < cch ? cp[k] : 0.0f;
                    if (v > pk[k]) pk[k] = v;
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetPeakValue(float *peak) override
    {
        if (!peak) return E_POINTER;
        float pk[32];
        unsigned n = channels();
        HRESULT hr = collect(pk, n);
        *peak = 0.0f;
        for (unsigned c = 0; c < n; c++) if (pk[c] > *peak) *peak = pk[c];
        return hr;
    }
    HRESULT WINAPI GetMeteringChannelCount(UINT *n) override
    {
        if (!n) return E_POINTER;
        *n = channels();
        return __atomic_load_n(&d_->state, __ATOMIC_ACQUIRE) == DEVICE_STATE_ACTIVE ? S_OK : AUDCLNT_E_DEVICE_INVALIDATED;
    }
    HRESULT WINAPI GetChannelsPeakValues(UINT32 n, float *peaks) override
    {
        if (!peaks) return E_POINTER;
        if (n != channels()) return E_INVALIDARG;
        return collect(peaks, n);
    }
    HRESULT WINAPI QueryHardwareSupport(DWORD *mask) override
    {
        if (!mask) return E_POINTER;
        *mask = 0;   /* metered in software */
        return S_OK;
    }
};

class SessionControl final : public tt::Com<SessionControl, IAudioSessionControl2> {
    Session *s_;
    AudioClient *owner_;   /* from IAudioClient::GetService: the client's one session control, which keeps it alive */
    LONG refs_ = 1;
public:
    explicit SessionControl(Session *s, AudioClient *owner = nullptr) : s_(s), owner_(owner) { if (owner_) owner_->AddRef(); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        if (!owner_) {
            LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
            if (!r) delete this;
            return (ULONG)r;
        }
        AudioClient *o = owner_;
        LONG r;
        {   /* the client hands this object out again under its lock: drop it from there first */
            tt::ScopedLock l(o->lock_);
            r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
            if (!r && o->session_ctl_ == this) o->session_ctl_ = nullptr;
        }
        if (!r) { delete this; o->Release(); }
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IAudioMeterInformation) { *out = static_cast<IAudioMeterInformation *>(new Meter(s_->dev, s_)); return S_OK; }
        /* Windows' session control from GetService also answers for the session volumes */
        if (iid == IID_ISimpleAudioVolume) { *out = static_cast<ISimpleAudioVolume *>(new SimpleVolume(s_, owner_)); return S_OK; }
        if (iid == IID_IChannelAudioVolume && owner_) { *out = static_cast<IChannelAudioVolume *>(new ChannelVolume(owner_)); return S_OK; }
        return qi(iid, out, { &IID_IAudioSessionControl, &IID_IAudioSessionControl2 });
    }
    HRESULT WINAPI GetState(int *st) override { if (!st) return NULL_REF_; tt::ScopedLock l(sess_lock); *st = s_->state; return S_OK; }
    HRESULT WINAPI GetDisplayName(LPWSTR *n) override { if (!n) return E_POINTER; tt::ScopedLock l(sess_lock); *n = co_u16dup(s_->display); return S_OK; }
    HRESULT WINAPI SetDisplayName(LPCWSTR n, const GUID *ctx) override
    {
        if (!n) return NULL_REF_;
        std::u16string v((const char16_t *)n);
        { tt::ScopedLock l(sess_lock); s_->display = v; }
        GUID g = ctx ? *ctx : GUID_NULL_;
        session_notify(s_, [v, g](IAudioSessionEvents *c) { c->OnDisplayNameChanged((LPCWSTR)v.c_str(), &g); });
        return S_OK;
    }
    HRESULT WINAPI GetIconPath(LPWSTR *p) override { if (!p) return E_POINTER; tt::ScopedLock l(sess_lock); *p = co_u16dup(s_->icon); return S_OK; }
    HRESULT WINAPI SetIconPath(LPCWSTR p, const GUID *ctx) override
    {
        if (!p) return NULL_REF_;
        std::u16string v((const char16_t *)p);
        { tt::ScopedLock l(sess_lock); s_->icon = v; }
        GUID g = ctx ? *ctx : GUID_NULL_;
        session_notify(s_, [v, g](IAudioSessionEvents *c) { c->OnIconPathChanged((LPCWSTR)v.c_str(), &g); });
        return S_OK;
    }
    HRESULT WINAPI GetGroupingParam(GUID *g) override { if (!g) return NULL_REF_; tt::ScopedLock l(sess_lock); *g = s_->grouping; return S_OK; }
    HRESULT WINAPI SetGroupingParam(const GUID *gp, const GUID *ctx) override
    {
        if (!gp) return NULL_REF_;
        GUID v = *gp, g = ctx ? *ctx : GUID_NULL_;
        { tt::ScopedLock l(sess_lock); s_->grouping = v; }
        session_notify(s_, [v, g](IAudioSessionEvents *c) { c->OnGroupingParamChanged(&v, &g); });
        return S_OK;
    }
    HRESULT WINAPI RegisterAudioSessionNotification(IAudioSessionEvents *cb) override
    {
        if (!cb) return E_POINTER;
        notify_start();
        cb->AddRef();
        tt::ScopedLock l(sess_lock);
        s_->events.push_back(cb);
        return S_OK;
    }
    HRESULT WINAPI UnregisterAudioSessionNotification(IAudioSessionEvents *cb) override
    {
        if (!cb) return E_POINTER;
        IAudioSessionEvents *found = nullptr;
        {
            tt::ScopedLock l(sess_lock);
            for (size_t i = 0; i < s_->events.size(); i++)
                if (s_->events[i] == cb) { found = cb; s_->events.erase(s_->events.begin() + i); break; }
        }
        if (!found) return E_NOTFOUND;
        found->Release();
        return S_OK;
    }
    HRESULT WINAPI GetSessionIdentifier(LPWSTR *id) override { return identifier(id, false); }
    HRESULT WINAPI GetSessionInstanceIdentifier(LPWSTR *id) override { return identifier(id, true); }
    HRESULT WINAPI GetProcessId(DWORD *pid) override { if (!pid) return E_POINTER; *pid = (DWORD)getpid(); return S_OK; }
    HRESULT WINAPI IsSystemSoundsSession() override { return S_FALSE; }
    HRESULT WINAPI SetDuckingPreference(BOOL) override { return S_OK; }
private:
    /* "{device id}|{exe path}%b{session guid}", the shape Windows uses */
    HRESULT identifier(LPWSTR *out, bool instance)
    {
        if (!out) return E_POINTER;
        char b[1600], g[40];
        snprintf(g, sizeof g, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", s_->guid.d1, s_->guid.d2, s_->guid.d3, s_->guid.d4[0], s_->guid.d4[1],
                 s_->guid.d4[2], s_->guid.d4[3], s_->guid.d4[4], s_->guid.d4[5], s_->guid.d4[6], s_->guid.d4[7]);
        /* the program's full path, and for the instance "|1%b<pid>" (Wine's Windows-verified render.c) */
        char *exe = tt_main_module && tt_main_module->win_path ? tt_w2u(tt_main_module->win_path, -1) : nullptr;
        if (instance) snprintf(b, sizeof b, "%s|%s%%b%s|1%%b%u", s_->dev->id.c_str(), exe ? exe : app_name(), g, (unsigned)getpid());
        else snprintf(b, sizeof b, "%s|%s%%b%s", s_->dev->id.c_str(), exe ? exe : app_name(), g);
        free(exe);
        *out = tt_u2w(b, -1);
        return S_OK;
    }
};

/* IAudioAmbisonicsControl: the sound field's layout and the listener's rotation for a stream
 * initialized with AUDCLNT_STREAMOPTIONS_AMBISONICS. No head tracker exists: the setting is kept. */
class AmbisonicsControl final : public Service<AmbisonicsControl, IAudioAmbisonicsControl> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioAmbisonicsControl }); }
    HRESULT WINAPI SetData(const void *params, UINT32 size) override
    {
        struct P { UINT32 size, version, type, ordering, normalization, order, channels; UINT32 *map; };
        if (!params) return E_POINTER;
        const P *p = (const P *)params;
        if (size != sizeof(P) || p->size != sizeof(P) || p->version != 1 /* AMBISONICS_PARAM_VERSION_1 */) return E_INVALIDARG;
        if (p->type != 0 /* FULL3D */ || p->ordering != 0 /* ACN */ || p->normalization > 1 /* SN3D, N3D */) return E_INVALIDARG;
        if (p->order < 1 || p->order > 3 || p->channels != (p->order + 1) * (p->order + 1)) return E_INVALIDARG;
        tt::ScopedLock l(c_->lock_);
        if (p->channels != c_->channels()) return E_INVALIDARG;   /* the stream's channels are the field's */
        UINT32 map[16];
        for (UINT32 i = 0; i < p->channels; i++) {
            map[i] = p->map ? p->map[i] : i;
            if (map[i] >= p->channels) return E_INVALIDARG;
            for (UINT32 j = 0; j < i; j++) if (map[j] == map[i]) return E_INVALIDARG;   /* each ACN index once */
        }
        memcpy(c_->amb_map_, map, p->channels * sizeof *map);
        c_->amb_n3d_ = p->normalization == 1;
        return S_OK;
    }
    HRESULT WINAPI SetHeadTracking(BOOL on) override { tt::ScopedLock l(c_->lock_); c_->amb_head_ = on ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI GetHeadTracking(BOOL *on) override
    {
        if (!on) return E_POINTER;
        tt::ScopedLock l(c_->lock_);
        *on = c_->amb_head_;
        return S_OK;
    }
    /* a quaternion (x, y, z, w); normalized here, one of length zero or not finite is refused */
    HRESULT WINAPI SetRotation(float x, float y, float z, float w) override
    {
        double n = sqrt((double)x * x + (double)y * y + (double)z * z + (double)w * w);
        if (!(n > 1e-6) || !isfinite(n)) return E_INVALIDARG;
        double a = x / n, b = y / n, c = z / n, d = w / n;
        float r[9] = { (float)(1 - 2 * (b * b + c * c)), (float)(2 * (a * b - c * d)), (float)(2 * (a * c + b * d)),
                       (float)(2 * (a * b + c * d)), (float)(1 - 2 * (a * a + c * c)), (float)(2 * (b * c - a * d)),
                       (float)(2 * (a * c - b * d)), (float)(2 * (b * c + a * d)), (float)(1 - 2 * (a * a + b * b)) };
        tt::ScopedLock l(c_->lock_);
        memcpy(c_->amb_rot_, r, sizeof r);
        return S_OK;
    }
};

HRESULT WINAPI AudioClient::GetService(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    {
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
    }
    tt::IUnknown *s = nullptr;
    if (iid == IID_IAudioRenderClient) { if (capture_) return AUDCLNT_E_WRONG_ENDPOINT_TYPE; s = new RenderClient(this); }
    else if (iid == IID_IAudioCaptureClient) { if (!capture_) return AUDCLNT_E_WRONG_ENDPOINT_TYPE; s = new CaptureClient(this); }
    else if (iid == IID_IAudioClock) s = new Clock(this);
    else if (iid == IID_ISimpleAudioVolume) s = new SimpleVolume(session_, this);
    else if (iid == IID_IChannelAudioVolume) s = new ChannelVolume(this);
    else if (iid == IID_IAudioClockAdjustment) {   /* only with AUDCLNT_STREAMFLAGS_RATEADJUST (Windows: E_INVALIDARG) */
        if (!rate_adjust_) return E_INVALIDARG;
        *out = clock_adjust();
        return S_OK;
    }
    else if (iid == IID_IAudioStreamVolume) s = new StreamVolume(this);
    else if (iid == IID_IAudioAmbisonicsControl) {   /* only for an ambisonics stream */
        if (!amb_) return E_NOINTERFACE;
        s = new AmbisonicsControl(this);
    }
    else if (iid == IID_IAudioSessionControl) {   /* the same object every time (IAudioSessionControl2 only through it) */
        tt::ScopedLock l(lock_);
        if (session_ctl_) session_ctl_->AddRef();
        else session_ctl_ = new SessionControl(session_, this);
        *out = session_ctl_;
        return S_OK;
    }
    else {
        TT_TRACE("audio: GetService({%08x-%04x-...}) not supported\n", iid.d1, iid.d2);
        return E_NOINTERFACE;
    }
    *out = s;
    return S_OK;
}

/* ------------------------------------------------------------------ endpoint volume */

typedef uint32_t vol_t;   /* VOL_NORM = 100 % on the desktop's cubic scale */
float scalar_of(vol_t v) { float s = (float)v / tt_audio_be::VOL_NORM; return s > 1.0f ? 1.0f : s; }
float db_of(vol_t v)
{
    if (!v) return VOL_MIN_DB;
    double db = 60.0 * log10((double)v / tt_audio_be::VOL_NORM);   /* the servers' software volume curve */
    return db < VOL_MIN_DB ? VOL_MIN_DB : db > VOL_MAX_DB ? VOL_MAX_DB : (float)db;
}
vol_t from_scalar(float s) { return (vol_t)lrintf(s * tt_audio_be::VOL_NORM); }
vol_t from_db(float db) { return db <= VOL_MIN_DB ? 0 : (vol_t)lrint(tt_audio_be::VOL_NORM * pow(10.0, db / 60.0)); }
vol_t vol_max(const Volume &v) { vol_t m = 0; for (unsigned c = 0; c < v.channels; c++) if (v.v[c] > m) m = v.v[c]; return m; }
void vol_set_all(Volume &v, vol_t x) { for (unsigned c = 0; c < v.channels; c++) v.v[c] = x; }
void vol_scale(Volume &v, vol_t to)   /* keeps the balance */
{
    vol_t m = vol_max(v);
    if (!m) { vol_set_all(v, to); return; }
    for (unsigned c = 0; c < v.channels; c++) v.v[c] = (vol_t)(((uint64_t)v.v[c] * to + m / 2) / m);
}

void post_volume_event(Device *d, const GUID &ctx)
{
    {
        tt::ScopedLock l(be.lock);
        bool any = false;
        for (auto &p : be.vol_cbs) any = any || p.first == d;
        if (!any) return;
    }
    notify_post([d, ctx]() {
        std::vector<IAudioEndpointVolumeCallback *> cbs;
        pthread_mutex_lock(&be.lock);
        for (auto &p : be.vol_cbs) if (p.first == d) { p.second->AddRef(); cbs.push_back(p.second); }
        pthread_mutex_unlock(&be.lock);
        unsigned char buf[sizeof(AUDIO_VOLUME_NOTIFICATION_DATA) + 32 * sizeof(float)];
        auto *n = (AUDIO_VOLUME_NOTIFICATION_DATA *)buf;
        pthread_mutex_lock(&be.vlock);
        n->guidEventContext = ctx;
        n->bMuted = d->mute;
        n->nChannels = d->vol.channels;
        n->fMasterVolume = scalar_of(vol_max(d->vol));
        for (unsigned c = 0; c < d->vol.channels; c++) n->afChannelVolumes[c] = scalar_of(d->vol.v[c]);
        pthread_mutex_unlock(&be.vlock);
        for (auto *c : cbs) { c->OnNotify(n); c->Release(); }
    });
}

pthread_mutex_t vol_send_lock = PTHREAD_MUTEX_INITIALIZER;   /* orders changes and their requests to the server */
constexpr HRESULT CHANGED = 2;

class EndpointVolume final : public tt::Com<EndpointVolume, IAudioEndpointVolumeEx> {
    Device *d_;
    /* a server report held back during our own request is applied once its window has closed */
    void sync()
    {
        bool changed;
        { tt::ScopedLock l(be.vlock); changed = reconcile_locked(d_); }
        if (changed) post_volume_event(d_, GUID_NULL_);
    }
    /* modify() runs under be.vlock and returns CHANGED, or the result for "nothing to do". Only what
     * changed is sent: PipeWire may answer a volume request with the node's previous mute state. */
    template <class F> HRESULT change(bool is_mute, const GUID *ctx, F modify)
    {
        tt::ScopedLock sl(vol_send_lock);
        Volume cv;
        bool mute;
        {
            tt::ScopedLock l(be.vlock);
            /* one request in flight at a time: PipeWire answers a request with the state the node last
             * reported, so mute on + mute off sent back to back would leave the device muted */
            if (be.ok) {
                struct timespec dl;
                clock_gettime(CLOCK_REALTIME, &dl);
                dl.tv_nsec += 250 * 1000000L;
                if (dl.tv_nsec >= 1000000000L) { dl.tv_nsec -= 1000000000L; dl.tv_sec++; }
                while (d_->want_until && now_100ns() < d_->want_until)
                    if (pthread_cond_timedwait(&be.vcond, &be.vlock, &dl)) break;
            }
            HRESULT hr = modify();
            if (hr != CHANGED) return hr;
            cv = d_->vol; mute = d_->mute;
            d_->want_vol = cv; d_->want_mute = mute; d_->want_until = now_100ns() + 10000000;
        }
        if (be.impl && !d_->name.empty() && __atomic_load_n(&d_->state, __ATOMIC_ACQUIRE) == DEVICE_STATE_ACTIVE) {
            if (is_mute) be.impl->set_mute(d_->name, d_->flow, mute);
            else be.impl->set_volume(d_->name, d_->flow, cv);
        }
        post_volume_event(d_, ctx ? *ctx : GUID_NULL_);
        return S_OK;
    }
    HRESULT set_master(vol_t v, const GUID *ctx)
    {
        return change(false, ctx, [&]() -> HRESULT {
            vol_t old = vol_max(d_->vol);
            if (old == v) return S_OK;   /* no change: no notification either, like Windows */
            vol_scale(d_->vol, v);
            return CHANGED;
        });
    }
    HRESULT set_channel(UINT ch, vol_t v, const GUID *ctx)
    {
        return change(false, ctx, [&]() -> HRESULT {
            if (ch >= d_->vol.channels) return E_INVALIDARG;
            if (d_->vol.v[ch] == v) return S_OK;
            d_->vol.v[ch] = v;
            return CHANGED;
        });
    }
public:
    explicit EndpointVolume(Device *d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioEndpointVolume, &IID_IAudioEndpointVolumeEx }); }
    HRESULT WINAPI RegisterControlChangeNotify(IAudioEndpointVolumeCallback *cb) override
    {
        if (!cb) return E_POINTER;
        notify_start();
        cb->AddRef();
        tt::ScopedLock l(be.lock);
        be.vol_cbs.emplace_back(d_, cb);
        return S_OK;
    }
    HRESULT WINAPI UnregisterControlChangeNotify(IAudioEndpointVolumeCallback *cb) override
    {
        if (!cb) return E_POINTER;
        IAudioEndpointVolumeCallback *found = nullptr;
        {
            tt::ScopedLock l(be.lock);
            for (size_t i = 0; i < be.vol_cbs.size(); i++)
                if (be.vol_cbs[i].first == d_ && be.vol_cbs[i].second == cb) { found = cb; be.vol_cbs.erase(be.vol_cbs.begin() + i); break; }
        }
        if (!found) return E_INVALIDARG;
        found->Release();
        return S_OK;
    }
    HRESULT WINAPI GetChannelCount(UINT *n) override { if (!n) return E_POINTER; tt::ScopedLock l(be.vlock); *n = d_->vol.channels; return S_OK; }
    HRESULT WINAPI SetMasterVolumeLevel(float db, const GUID *ctx) override
    {
        if (!(db >= VOL_MIN_DB && db <= VOL_MAX_DB)) return E_INVALIDARG;
        return set_master(from_db(db), ctx);
    }
    HRESULT WINAPI SetMasterVolumeLevelScalar(float v, const GUID *ctx) override
    {
        if (!vol_ok(v)) return E_INVALIDARG;
        return set_master(from_scalar(v), ctx);
    }
    HRESULT WINAPI GetMasterVolumeLevel(float *db) override { sync(); if (!db) return E_POINTER; tt::ScopedLock l(be.vlock); *db = db_of(vol_max(d_->vol)); return S_OK; }
    HRESULT WINAPI GetMasterVolumeLevelScalar(float *v) override { sync(); if (!v) return E_POINTER; tt::ScopedLock l(be.vlock); *v = scalar_of(vol_max(d_->vol)); return S_OK; }
    HRESULT WINAPI SetChannelVolumeLevel(UINT ch, float db, const GUID *ctx) override
    {
        if (!(db >= VOL_MIN_DB && db <= VOL_MAX_DB)) return E_INVALIDARG;
        return set_channel(ch, from_db(db), ctx);
    }
    HRESULT WINAPI SetChannelVolumeLevelScalar(UINT ch, float v, const GUID *ctx) override
    {
        if (!vol_ok(v)) return E_INVALIDARG;
        return set_channel(ch, from_scalar(v), ctx);
    }
    HRESULT WINAPI GetChannelVolumeLevel(UINT ch, float *db) override
    { sync();
        if (!db) return E_POINTER;
        tt::ScopedLock l(be.vlock);
        if (ch >= d_->vol.channels) return E_INVALIDARG;
        *db = db_of(d_->vol.v[ch]);
        return S_OK;
    }
    HRESULT WINAPI GetChannelVolumeLevelScalar(UINT ch, float *v) override
    { sync();
        if (!v) return E_POINTER;
        tt::ScopedLock l(be.vlock);
        if (ch >= d_->vol.channels) return E_INVALIDARG;
        *v = scalar_of(d_->vol.v[ch]);
        return S_OK;
    }
    HRESULT WINAPI SetMute(BOOL m, const GUID *ctx) override
    {
        return change(true, ctx, [&]() -> HRESULT {
            if (d_->mute == !!m) return S_FALSE;   /* Windows: S_FALSE when the state does not change */
            d_->mute = !!m;
            return CHANGED;
        });
    }
    HRESULT WINAPI GetMute(BOOL *m) override { sync(); if (!m) return E_POINTER; tt::ScopedLock l(be.vlock); *m = d_->mute; return S_OK; }
    HRESULT WINAPI GetVolumeStepInfo(UINT *step, UINT *count) override
    {
        if (!step && !count) return E_POINTER;
        tt::ScopedLock l(be.vlock);
        if (step) *step = (UINT)lrintf(scalar_of(vol_max(d_->vol)) * (VOL_STEPS - 1));
        if (count) *count = VOL_STEPS;
        return S_OK;
    }
    HRESULT WINAPI VolumeStepUp(const GUID *ctx) override { return step(1, ctx); }
    HRESULT WINAPI VolumeStepDown(const GUID *ctx) override { return step(-1, ctx); }
    HRESULT WINAPI QueryHardwareSupport(DWORD *mask) override
    {
        if (!mask) return E_POINTER;
        *mask = be.ok && !d_->name.empty() ? 0x3 /* ENDPOINT_HARDWARE_SUPPORT_VOLUME | _MUTE: the server's device volume */ : 0;
        return S_OK;
    }
    HRESULT WINAPI GetVolumeRange(float *min, float *max, float *inc) override
    {
        if (!min || !max || !inc) return E_POINTER;
        *min = VOL_MIN_DB; *max = VOL_MAX_DB; *inc = VOL_INC_DB;
        return S_OK;
    }
    HRESULT WINAPI GetVolumeRangeChannel(UINT ch, float *min, float *max, float *inc) override
    {
        if (!min || !max || !inc) return E_POINTER;
        { tt::ScopedLock l(be.vlock); if (ch >= d_->vol.channels) return E_INVALIDARG; }
        return GetVolumeRange(min, max, inc);
    }
private:
    HRESULT step(int dir, const GUID *ctx)
    {
        return change(false, ctx, [&]() -> HRESULT {
            vol_t old = vol_max(d_->vol);
            long s = lrintf(scalar_of(old) * (VOL_STEPS - 1)) + dir;
            if (s < 0) s = 0;
            if (s > (long)VOL_STEPS - 1) s = VOL_STEPS - 1;
            vol_t v = from_scalar((float)s / (VOL_STEPS - 1));
            if (v == old) return S_OK;
            vol_scale(d_->vol, v);
            return CHANGED;
        });
    }
};

/* ------------------------------------------------------------------ session manager */

class SessionEnumerator final : public tt::Com<SessionEnumerator, IAudioSessionEnumerator> {
    std::vector<Session *> list_;
public:
    explicit SessionEnumerator(std::vector<Session *> l) : list_(std::move(l)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioSessionEnumerator }); }
    HRESULT WINAPI GetCount(int *n) override { if (!n) return E_POINTER; *n = (int)list_.size(); return S_OK; }
    HRESULT WINAPI GetSession(int i, IAudioSessionControl2 **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (i < 0 || (size_t)i >= list_.size()) return E_INVALIDARG;
        *out = new SessionControl(list_[i]);
        return S_OK;
    }
};

class SessionManager final : public tt::Com<SessionManager, IAudioSessionManager2> {
    Device *d_;
public:
    explicit SessionManager(Device *d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioSessionManager, &IID_IAudioSessionManager2 }); }
    HRESULT WINAPI GetAudioSessionControl(const GUID *session, DWORD, IAudioSessionControl2 **out) override
    {
        if (!out) return E_POINTER;
        *out = new SessionControl(session_get(d_, session));
        return S_OK;
    }
    HRESULT WINAPI GetSimpleAudioVolume(const GUID *session, DWORD, ISimpleAudioVolume **out) override
    {
        if (!out) return E_POINTER;
        *out = new SimpleVolume(session_get(d_, session));
        return S_OK;
    }
    HRESULT WINAPI GetSessionEnumerator(IAudioSessionEnumerator **out) override
    {
        if (!out) return E_POINTER;
        std::vector<Session *> l;
        {
            tt::ScopedLock sl(sess_lock);
            for (Session *s : sessions) if (s->dev == d_) l.push_back(s);
        }
        *out = new SessionEnumerator(std::move(l));
        return S_OK;
    }
    HRESULT WINAPI RegisterSessionNotification(IAudioSessionNotification *cb) override
    {
        if (!cb) return E_POINTER;
        notify_start();
        cb->AddRef();
        tt::ScopedLock sl(sess_lock);
        sess_cbs.emplace_back(d_, cb);
        return S_OK;
    }
    HRESULT WINAPI UnregisterSessionNotification(IAudioSessionNotification *cb) override
    {
        if (!cb) return E_POINTER;
        IAudioSessionNotification *found = nullptr;
        {
            tt::ScopedLock sl(sess_lock);
            for (size_t i = 0; i < sess_cbs.size(); i++)
                if (sess_cbs[i].first == d_ && sess_cbs[i].second == cb) { found = cb; sess_cbs.erase(sess_cbs.begin() + i); break; }
        }
        if (!found) return E_INVALIDARG;
        found->Release();
        return S_OK;
    }
    /* ducking (communications streams lowering others) does not exist on the desktop servers */
    HRESULT WINAPI RegisterDuckNotification(LPCWSTR, tt::IUnknown *cb) override { return cb ? S_OK : E_POINTER; }
    HRESULT WINAPI UnregisterDuckNotification(tt::IUnknown *cb) override { return cb ? S_OK : E_POINTER; }
};

/* ------------------------------------------------------------------ devices */

class PropertyStore final : public tt::Com<PropertyStore, IPropertyStore> {
    Device *d_;
public:
    explicit PropertyStore(Device *d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IPropertyStore }); }
    HRESULT WINAPI GetCount(DWORD *n) override { if (!n) return E_POINTER; *n = sizeof prop_keys / sizeof *prop_keys; return S_OK; }
    HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *k) override
    {
        if (!k) return E_POINTER;
        if (i >= sizeof prop_keys / sizeof *prop_keys) return E_INVALIDARG;
        *k = *prop_keys[i];
        return S_OK;
    }
    HRESULT WINAPI GetValue(const PROPERTYKEY &k, PROPVARIANT *v) override
    {
        if (!v) return E_POINTER;
        memset(v, 0, sizeof *v);
        Device d;
        { tt::ScopedLock l(be.lock); d.desc = d_->desc; d.guid = d_->guid; d.rate = d_->rate; d.channels = d_->channels; d.mask = d_->mask; d.flow = d_->flow; }
        if (k == PKEY_Device_FriendlyName || k == PKEY_Device_DeviceDesc || k == PKEY_DeviceInterface_FriendlyName) {
            v->vt = VT_LPWSTR; v->pwszVal = tt_u2w(d.desc.c_str(), -1);
        } else if (k == PKEY_AudioEndpoint_GUID) {
            v->vt = VT_LPWSTR; v->pwszVal = tt_u2w(d.guid.c_str(), -1);
        } else if (k == PKEY_AudioEndpoint_FormFactor) {
            v->vt = VT_UI4; v->ulVal = d.flow == eRender ? 1 /* Speakers */ : 4 /* Microphone */;
        } else if (k == PKEY_AudioEndpoint_PhysicalSpeakers) {
            if (d.flow == eRender) { v->vt = VT_UI4; v->ulVal = d.mask; }
        } else if (k == PKEY_AudioEngine_DeviceFormat) {
            v->vt = VT_BLOB; v->blob.cbSize = sizeof(WAVEFORMATEXTENSIBLE);
            v->blob.pBlobData = (BYTE *)make_float_format(d.rate, d.channels, d.mask);
        }
        return S_OK;   /* unknown keys: VT_EMPTY, like Windows */
    }
    HRESULT WINAPI SetValue(const PROPERTYKEY &, const PROPVARIANT &) override { return STG_E_ACCESSDENIED; }
    HRESULT WINAPI Commit() override { return S_OK; }
};

class Endpoint final : public tt::Com<Endpoint, IMMEndpoint> {
    tt::IUnknown *dev_;
    int flow_;
public:
    Endpoint(tt::IUnknown *d, int flow) : dev_(d), flow_(flow) { dev_->AddRef(); }
    ~Endpoint() { dev_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (iid == IID_IMMEndpoint) { AddRef(); *out = this; return S_OK; }
        return dev_->QueryInterface(iid, out);   /* IUnknown/IMMDevice answer from the device (tear-off) */
    }
    HRESULT WINAPI GetDataFlow(int *flow) override { if (!flow) return E_POINTER; *flow = flow_; return S_OK; }
};

/* IMMDeviceActivator: activates an interface on the endpoint it is given (what IMMDevice::Activate
 * hands to the activator registered for the interface). On Windows these are mmdevapi's internal
 * per-interface objects with no documented way to obtain them; here the endpoint hands one out as a
 * tear-off, like IMMEndpoint: IUnknown and the device's other interfaces answer from the device, so
 * QI stays symmetric and the COM identity is the device's. */
class Activator final : public tt::Com<Activator, IMMDeviceActivator> {
    tt::IUnknown *dev_;
public:
    explicit Activator(tt::IUnknown *d) : dev_(d) { dev_->AddRef(); }
    ~Activator() { dev_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IMMDeviceActivator) { AddRef(); *out = this; return S_OK; }
        return dev_->QueryInterface(iid, out);
    }
    HRESULT WINAPI Activate(const GUID &iid, IMMDevice *dev, PROPVARIANT *params, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!dev) return E_POINTER;
        return dev->Activate(iid, 0x17 /* CLSCTX_ALL */, params, out);
    }
};

class MMDevice final : public tt::Com<MMDevice, IMMDevice> {
    Device *d_;
    bool follow_default_;
public:
    MMDevice(Device *d, bool follow_default) : d_(d), follow_default_(follow_default) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IMMEndpoint) { *out = static_cast<IMMEndpoint *>(new Endpoint(this, d_->flow)); return S_OK; }
        if (out && iid == IID_IMMDeviceActivator) { *out = static_cast<IMMDeviceActivator *>(new Activator(this)); return S_OK; }
        return qi(iid, out, { &IID_IMMDevice });
    }
    HRESULT WINAPI Activate(const GUID &iid, DWORD, PROPVARIANT *, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        tt::IUnknown *o = nullptr;
        if (iid == IID_IAudioClient || iid == IID_IAudioClient2 || iid == IID_IAudioClient3) o = new AudioClient(d_, follow_default_);
        else if (iid == IID_IAudioEndpointVolume || iid == IID_IAudioEndpointVolumeEx) o = new EndpointVolume(d_);
        else if (iid == IID_IAudioSessionManager || iid == IID_IAudioSessionManager2) o = new SessionManager(d_);
        else if (iid == IID_IAudioMeterInformation) o = new Meter(d_, nullptr);
        else {
            TT_TRACE("audio: IMMDevice::Activate({%08x-%04x-...}) not supported\n", iid.d1, iid.d2);
            return E_NOINTERFACE;
        }
        HRESULT hr = o->QueryInterface(iid, out);
        o->Release();
        return hr;
    }
    HRESULT WINAPI OpenPropertyStore(DWORD access, IPropertyStore **out) override
    {
        if (!out) return E_POINTER;
        if (access > 2 /* STGM_READWRITE */) return E_INVALIDARG;   /* *out untouched (Windows; Wine's propstore.c; bug: S_OK) */
        *out = new PropertyStore(d_);
        return S_OK;
    }
    HRESULT WINAPI GetId(LPWSTR *id) override
    {
        if (!id) return E_POINTER;
        *id = tt_u2w(d_->id.c_str(), -1);
        return S_OK;
    }
    HRESULT WINAPI GetState(DWORD *s) override { if (!s) return E_POINTER; tt::ScopedLock l(be.lock); *s = d_->state; return S_OK; }
};

class DeviceCollection final : public tt::Com<DeviceCollection, IMMDeviceCollection> {
    std::vector<Device *> list_;
public:
    explicit DeviceCollection(std::vector<Device *> l) : list_(std::move(l)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMMDeviceCollection }); }
    HRESULT WINAPI GetCount(UINT *n) override { if (!n) return E_POINTER; *n = (UINT)list_.size(); return S_OK; }
    HRESULT WINAPI Item(UINT i, IMMDevice **out) override
    {
        if (!out) return E_POINTER;
        if (i >= list_.size()) { *out = nullptr; return E_INVALIDARG; }
        *out = new MMDevice(list_[i], false);
        return S_OK;
    }
};

class DeviceEnumerator final : public tt::Com<DeviceEnumerator, IMMDeviceEnumerator> {
public:
    DeviceEnumerator() { backend_init(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMMDeviceEnumerator }); }
    HRESULT WINAPI EnumAudioEndpoints(int flow, DWORD mask, IMMDeviceCollection **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (flow < eRender || flow > eAll || !mask || (mask & ~DEVICE_STATEMASK_ALL)) return E_INVALIDARG;
        std::vector<Device *> l;
        {
            tt::ScopedLock lk(be.lock);
            for (int f = 0; f < 2; f++)
                if (flow == eAll || flow == f)
                    for (Device *d : be.devs[f]) if (d->state & mask) l.push_back(d);
        }
        *out = new DeviceCollection(std::move(l));
        return S_OK;
    }
    HRESULT WINAPI GetDefaultAudioEndpoint(int flow, int role, IMMDevice **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (flow == eAll || flow < eRender || flow > eAll || role < 0 || role > 2) return E_INVALIDARG;
        Device *d;
        { tt::ScopedLock lk(be.lock); d = be.def[flow]; }
        if (!d) return E_NOTFOUND;
        *out = new MMDevice(d, true);
        return S_OK;
    }
    HRESULT WINAPI GetDevice(LPCWSTR id, IMMDevice **out) override
    {
        if (!id || !out) return E_POINTER;
        *out = nullptr;
        tt::U8 s(id);
        tt::ScopedLock lk(be.lock);
        for (int f = 0; f < 2; f++)
            for (Device *d : be.devs[f])
                if (!strcasecmp(d->id.c_str(), s.c_str())) { *out = new MMDevice(d, false); return S_OK; }
        /* an endpoint ID ("{0.0.F.00000000}.{GUID}") that is not here: not found; anything else is not
         * an ID at all: E_INVALIDARG (Windows; Wine's mmdevenum.c; bug: E_NOTFOUND for both) */
        const char *p = s.c_str();
        bool idlike = strlen(p) == 55 && !strncmp(p, "{0.0.", 5) && (p[5] == '0' || p[5] == '1') && !strncmp(p + 6, ".00000000}.{", 12) && p[54] == '}';
        return idlike ? E_NOTFOUND : E_INVALIDARG;
    }
    HRESULT WINAPI RegisterEndpointNotificationCallback(IMMNotificationClient *cb) override
    {
        if (!cb) return E_POINTER;
        notify_start();
        cb->AddRef();
        tt::ScopedLock lk(be.lock);
        be.dev_cbs.push_back(cb);
        return S_OK;
    }
    HRESULT WINAPI UnregisterEndpointNotificationCallback(IMMNotificationClient *cb) override
    {
        if (!cb) return E_POINTER;
        IMMNotificationClient *found = nullptr;
        {
            tt::ScopedLock lk(be.lock);
            for (size_t i = 0; i < be.dev_cbs.size(); i++) if (be.dev_cbs[i] == cb) { found = cb; be.dev_cbs.erase(be.dev_cbs.begin() + i); break; }
        }
        if (!found) return E_NOTFOUND;
        found->Release();
        return S_OK;
    }
};

HRESULT create_enumerator(const GUID &iid, void **out)
{
    DeviceEnumerator *e = new DeviceEnumerator();
    HRESULT hr = e->QueryInterface(iid, out);
    e->Release();
    return hr;
}

} // namespace

TT_COM_CLASS(MMDeviceEnumerator, CLSID_MMDeviceEnumerator, create_enumerator)
