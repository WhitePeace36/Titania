/*
 * MMDevAPI + WASAPI on PulseAudio's native protocol, which PipeWire serves through pipewire-pulse.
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
 * like on Windows.
 *
 * Without a reachable sound server (or TITANIA_AUDIO=null) a null render endpoint consumes audio
 * at real time, so games that require an audio device still run; there are no capture endpoints.
 */
#include "com.h"
#include <pulse/pulseaudio.h>
#include <initializer_list>
#include <math.h>
#include <string>
#include <vector>
#include <time.h>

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
#define STG_E_ACCESSDENIED ((HRESULT)0x80030005)

#define AUDCLNT_SHAREMODE_SHARED 0
#define AUDCLNT_STREAMFLAGS_LOOPBACK 0x00020000
#define AUDCLNT_STREAMFLAGS_EVENTCALLBACK 0x00040000
#define AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY 0x1
#define AUDCLNT_BUFFERFLAGS_SILENT 0x2
#define DEF_PERIOD 100000   /* 10 ms in 100 ns units */
#define MIN_PERIOD 30000    /* 3 ms */
enum { eRender, eCapture, eAll };
enum : DWORD { DEVICE_STATE_ACTIVE = 1, DEVICE_STATE_DISABLED = 2, DEVICE_STATE_NOTPRESENT = 4, DEVICE_STATE_UNPLUGGED = 8, DEVICE_STATEMASK_ALL = 15 };
enum { AudioSessionStateInactive, AudioSessionStateActive, AudioSessionStateExpired };
/* endpoint volume range in dB; the scalar is the server's volume (PA_VOLUME_NORM = 1.0), the dB value
 * the server's software-volume curve (60 * log10(scalar)) */
constexpr float VOL_MIN_DB = -96.0f, VOL_MAX_DB = 0.0f, VOL_INC_DB = 0.5f;
constexpr UINT VOL_STEPS = 101;   /* steps of 1 % */

#pragma pack(push, 1)
struct WAVEFORMATEX { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
struct WAVEFORMATEXTENSIBLE { WAVEFORMATEX Format; WORD wValidBitsPerSample; DWORD dwChannelMask; GUID SubFormat; };
#pragma pack(pop)
static_assert(sizeof(WAVEFORMATEX) == 18 && sizeof(WAVEFORMATEXTENSIBLE) == 40);

/* ------------------------------------------------------------------ format translation */

/* Windows speaker bits in order -> PulseAudio positions */
const pa_channel_position_t speaker_pos[] = {
    PA_CHANNEL_POSITION_FRONT_LEFT, PA_CHANNEL_POSITION_FRONT_RIGHT, PA_CHANNEL_POSITION_FRONT_CENTER, PA_CHANNEL_POSITION_LFE,
    PA_CHANNEL_POSITION_REAR_LEFT, PA_CHANNEL_POSITION_REAR_RIGHT, PA_CHANNEL_POSITION_FRONT_LEFT_OF_CENTER,
    PA_CHANNEL_POSITION_FRONT_RIGHT_OF_CENTER, PA_CHANNEL_POSITION_REAR_CENTER, PA_CHANNEL_POSITION_SIDE_LEFT,
    PA_CHANNEL_POSITION_SIDE_RIGHT, PA_CHANNEL_POSITION_TOP_CENTER, PA_CHANNEL_POSITION_TOP_FRONT_LEFT,
    PA_CHANNEL_POSITION_TOP_FRONT_CENTER, PA_CHANNEL_POSITION_TOP_FRONT_RIGHT, PA_CHANNEL_POSITION_TOP_REAR_LEFT,
    PA_CHANNEL_POSITION_TOP_REAR_CENTER, PA_CHANNEL_POSITION_TOP_REAR_RIGHT };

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

struct Format {
    pa_sample_spec ss;
    pa_channel_map map;
    DWORD mask;
    UINT block;
};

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
    pa_sample_format_t sf;
    if (tag == 1 && bits == 8) sf = PA_SAMPLE_U8;
    else if (tag == 1 && bits == 16) sf = PA_SAMPLE_S16LE;
    else if (tag == 1 && bits == 24) sf = PA_SAMPLE_S24LE;
    else if (tag == 1 && bits == 32) sf = valid == 24 ? PA_SAMPLE_S24_32LE : PA_SAMPLE_S32LE;
    else if (tag == 3 && bits == 32) sf = PA_SAMPLE_FLOAT32LE;
    else return false;
    f->ss.format = sf; f->ss.channels = (uint8_t)ch; f->ss.rate = wf->nSamplesPerSec;
    f->block = wf->nBlockAlign;
    if ((unsigned)__builtin_popcount(mask) != ch) mask = default_mask(ch);
    f->mask = mask;
    pa_channel_map_init(&f->map);
    if (mask) {
        f->map.channels = (uint8_t)ch;
        unsigned c = 0;
        for (unsigned b = 0; b < 18 && c < ch; b++) if (mask & (1u << b)) f->map.map[c++] = speaker_pos[b];
        if (c != ch) mask = 0;
    }
    if (!mask) pa_channel_map_init_extend(&f->map, ch, PA_CHANNEL_MAP_WAVEEX);
    return true;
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

UINT64 now_100ns() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (UINT64)t.tv_sec * 10000000 + (UINT64)t.tv_nsec / 100; }

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* ------------------------------------------------------------------ notification thread */
/* Jobs posted from any thread (also the server's native mainloop thread: such jobs carry no
 * application pointers); the thread is a Windows thread, so callbacks run with a TEB. */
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

/* ------------------------------------------------------------------ backend */

struct Device {
    int flow = eRender;
    std::string name;      /* PulseAudio sink/source name; empty for the null endpoint */
    std::string desc;      /* friendly name */
    std::string id;        /* "{0.0.0.00000000}.{guid}" (render) / "{0.0.1.00000000}.{guid}" (capture), like Windows */
    std::string guid;
    unsigned rate = 48000, channels = 2;
    DWORD mask = 0x3;
    uint32_t pa_index = PA_INVALID_INDEX;
    DWORD state = DEVICE_STATE_ACTIVE;
    /* endpoint volume, guarded by be.vlock */
    pa_cvolume vol;
    bool mute = false;
    /* the last volume/mute we sent: until the server reports it (or 1 s passes), older reports are
     * stale and must not undo it (PipeWire acknowledges before the node has the new volume) */
    pa_cvolume want_vol;
    bool want_mute = false;
    UINT64 want_until = 0;
    pa_time_event *recheck = nullptr;   /* mainloop thread only */
};

struct Backend {
    pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;    /* device lists and callback lists */
    pthread_mutex_t vlock = PTHREAD_MUTEX_INITIALIZER;   /* endpoint volumes */
    pthread_cond_t vcond = PTHREAD_COND_INITIALIZER;     /* a requested volume/mute was confirmed */
    bool inited, ok, ready;
    pa_threaded_mainloop *ml;
    pa_context *ctx;
    std::string default_name[2];
    std::vector<Device *> devs[2];                       /* never freed: interfaces keep pointers */
    Device *def[2];
    std::vector<std::pair<Device *, IAudioEndpointVolumeCallback *>> vol_cbs;
    std::vector<IMMNotificationClient *> dev_cbs;
} be;

void ml_signal(void) { pa_threaded_mainloop_signal(be.ml, 0); }
void wait_op(pa_operation *o)
{
    if (!o) return;
    while (pa_operation_get_state(o) == PA_OPERATION_RUNNING) pa_threaded_mainloop_wait(be.ml);
    pa_operation_unref(o);
}
struct MlLock {
    MlLock() { if (be.ml) pa_threaded_mainloop_lock(be.ml); }
    ~MlLock() { if (be.ml) pa_threaded_mainloop_unlock(be.ml); }
};

std::string endpoint_guid(const std::string &name)
{
    uint64_t h1 = 0xcbf29ce484222325ull, h2 = 0x84222325cbf29ce4ull;
    for (unsigned char c : name) { h1 = (h1 ^ c) * 0x100000001b3ull; h2 = (h2 ^ c) * 0x100000001b3ull; h2 ^= h2 >> 29; }
    char b[64];
    snprintf(b, sizeof b, "{%08X-%04X-%04X-%04X-%012llX}", (unsigned)(h1 >> 32), (unsigned)(h1 >> 16) & 0xFFFF, (unsigned)h1 & 0xFFFF,
             (unsigned)(h2 >> 48), (unsigned long long)(h2 & 0xFFFFFFFFFFFFull));
    return b;
}

DWORD map_mask(const pa_channel_map &m, unsigned ch)
{
    DWORD mask = 0;
    for (unsigned c = 0; c < ch && c < m.channels; c++)
        for (unsigned b = 0; b < 18; b++) if (speaker_pos[b] == m.map[c]) mask |= 1u << b;
    if ((unsigned)__builtin_popcount(mask) != ch) mask = default_mask(ch);
    return mask;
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
            }
            c->Release();
        }
        free(w);
    });
}
void post_volume_event(Device *d, const GUID &ctx);

void device_update(int flow, const char *name, const char *desc, uint32_t index, const pa_sample_spec &ss, const pa_channel_map &map,
                   const pa_cvolume &vol, bool mute);
/* asks the server for a device's current state (mainloop locked) */
void device_query(Device *d)
{
    pa_operation *r = d->flow == eRender
        ? pa_context_get_sink_info_by_name(be.ctx, d->name.c_str(), [](pa_context *, const pa_sink_info *i, int eol, void *) {
              if (!eol && i) device_update(eRender, i->name, i->description, i->index, i->sample_spec, i->channel_map, i->volume, i->mute); }, nullptr)
        : pa_context_get_source_info_by_name(be.ctx, d->name.c_str(), [](pa_context *, const pa_source_info *i, int eol, void *) {
              if (!eol && i && i->monitor_of_sink == PA_INVALID_INDEX)
                  device_update(eCapture, i->name, i->description, i->index, i->sample_spec, i->channel_map, i->volume, i->mute); }, nullptr);
    if (r) pa_operation_unref(r);
}

/* a sink or source the server reported (initial list, or a change); mainloop thread, mainloop locked */
void device_update(int flow, const char *name, const char *desc, uint32_t index, const pa_sample_spec &ss, const pa_channel_map &map,
                   const pa_cvolume &vol, bool mute)
{
    unsigned ch = ss.channels > 8 ? 8 : ss.channels;
    Device *d = nullptr;
    bool added = false, revived = false;
    pthread_mutex_lock(&be.lock);
    for (Device *x : be.devs[flow]) if (x->name == name) d = x;
    if (!d) {
        d = new Device();
        d->flow = flow;
        d->name = name;
        d->guid = endpoint_guid(std::string(flow == eRender ? "render:" : "capture:") + name);
        d->id = std::string(flow == eRender ? "{0.0.0.00000000}." : "{0.0.1.00000000}.") + d->guid;
        pa_cvolume_init(&d->vol);
        be.devs[flow].push_back(d);
        added = be.ready;
    } else if (d->state != DEVICE_STATE_ACTIVE) {
        d->state = DEVICE_STATE_ACTIVE;
        revived = true;
    }
    d->desc = desc && *desc ? desc : name;
    d->pa_index = index;
    d->rate = ss.rate; d->channels = ch; d->mask = map_mask(map, ch);
    std::string id = d->id;
    pthread_mutex_unlock(&be.lock);
    pthread_mutex_lock(&be.vlock);
    bool stale = false;
    if (d->want_until) {
        bool same = d->want_vol.channels == vol.channels && d->want_mute == mute;
        for (unsigned c = 0; same && c < vol.channels; c++) same = abs((int)d->want_vol.values[c] - (int)vol.values[c]) <= 1;
        if (same) { d->want_until = 0; pthread_cond_broadcast(&be.vcond); }   /* our request arrived */
        else if (now_100ns() < d->want_until) stale = true;
        else d->want_until = 0;
    }
    bool changed = !stale && (!pa_cvolume_equal(&d->vol, &vol) || d->mute != mute);
    if (!stale) { d->vol = vol; d->mute = mute; }
    pthread_mutex_unlock(&be.vlock);
    if (stale && !d->recheck && be.ml) {   /* ask again when the window closes, so an external change is not lost */
        struct timeval tv;
        pa_gettimeofday(&tv);
        pa_timeval_add(&tv, 1100 * 1000);
        pa_mainloop_api *api = pa_threaded_mainloop_get_api(be.ml);
        d->recheck = api->time_new(api, &tv, [](pa_mainloop_api *a, pa_time_event *e, const struct timeval *, void *ud) {
            Device *d = (Device *)ud;
            a->time_free(e);
            d->recheck = nullptr;
            device_query(d);
        }, d);
    }
    if (added) post_device_event(0, id, DEVICE_STATE_ACTIVE, flow);
    if (revived) post_device_event(1, id, DEVICE_STATE_ACTIVE, flow);
    if (changed && be.ready && !added) post_volume_event(d, GUID_NULL_);
}

void sink_cb(pa_context *, const pa_sink_info *i, int eol, void *)
{
    if (eol) { ml_signal(); return; }
    device_update(eRender, i->name, i->description, i->index, i->sample_spec, i->channel_map, i->volume, i->mute);
}
void source_cb(pa_context *, const pa_source_info *i, int eol, void *)
{
    if (eol) { ml_signal(); return; }
    if (i->monitor_of_sink != PA_INVALID_INDEX) return;   /* monitors are reached through loopback */
    device_update(eCapture, i->name, i->description, i->index, i->sample_spec, i->channel_map, i->volume, i->mute);
}
void pick_defaults_locked()
{
    for (int f = 0; f < 2; f++) {
        Device *def = nullptr;
        for (Device *d : be.devs[f]) if (d->state == DEVICE_STATE_ACTIVE && d->name == be.default_name[f]) def = d;
        if (!def) for (Device *d : be.devs[f]) if (d->state == DEVICE_STATE_ACTIVE) { def = d; break; }
        be.def[f] = def;
    }
}
void server_cb(pa_context *, const pa_server_info *i, void *)
{
    if (i) {
        pthread_mutex_lock(&be.lock);
        Device *old[2] = { be.def[0], be.def[1] };
        if (i->default_sink_name) be.default_name[eRender] = i->default_sink_name;
        if (i->default_source_name) be.default_name[eCapture] = i->default_source_name;
        pick_defaults_locked();
        std::string ids[2];
        bool changed[2];
        for (int f = 0; f < 2; f++) { changed[f] = be.ready && be.def[f] != old[f]; if (be.def[f]) ids[f] = be.def[f]->id; }
        pthread_mutex_unlock(&be.lock);
        for (int f = 0; f < 2; f++) if (changed[f]) post_device_event(2, ids[f], 0, f);
    }
    ml_signal();
}
void device_removed(int flow, uint32_t index)
{
    std::string id;
    pthread_mutex_lock(&be.lock);
    for (Device *d : be.devs[flow])
        if (d->pa_index == index && d->state == DEVICE_STATE_ACTIVE) { d->state = DEVICE_STATE_NOTPRESENT; d->pa_index = PA_INVALID_INDEX; id = d->id; }
    pthread_mutex_unlock(&be.lock);
    if (!id.empty()) post_device_event(1, id, DEVICE_STATE_NOTPRESENT, flow);
}
void subscribe_cb(pa_context *c, pa_subscription_event_type_t t, uint32_t idx, void *)
{
    unsigned fac = t & PA_SUBSCRIPTION_EVENT_FACILITY_MASK, type = t & PA_SUBSCRIPTION_EVENT_TYPE_MASK;
    pa_operation *o = nullptr;
    if (fac == PA_SUBSCRIPTION_EVENT_SINK) {
        if (type == PA_SUBSCRIPTION_EVENT_REMOVE) device_removed(eRender, idx);
        else o = pa_context_get_sink_info_by_index(c, idx, [](pa_context *, const pa_sink_info *i, int eol, void *) {
            if (!eol && i) device_update(eRender, i->name, i->description, i->index, i->sample_spec, i->channel_map, i->volume, i->mute); }, nullptr);
    } else if (fac == PA_SUBSCRIPTION_EVENT_SOURCE) {
        if (type == PA_SUBSCRIPTION_EVENT_REMOVE) device_removed(eCapture, idx);
        else o = pa_context_get_source_info_by_index(c, idx, [](pa_context *, const pa_source_info *i, int eol, void *) {
            if (!eol && i && i->monitor_of_sink == PA_INVALID_INDEX)
                device_update(eCapture, i->name, i->description, i->index, i->sample_spec, i->channel_map, i->volume, i->mute); }, nullptr);
    } else if (fac == PA_SUBSCRIPTION_EVENT_SERVER) {
        o = pa_context_get_server_info(c, server_cb, nullptr);
    }
    if (o) pa_operation_unref(o);
}
void ctx_state_cb(pa_context *, void *) { ml_signal(); }

const char *app_name()
{
    return tt_main_module && tt_main_module->name[0] ? tt_main_module->name : "Titania";
}

void backend_init()
{
    pthread_mutex_lock(&be.init_lock);
    if (be.inited) { pthread_mutex_unlock(&be.init_lock); return; }
    be.inited = true;
    const char *mode = getenv("TITANIA_AUDIO");
    if (!mode || strcmp(mode, "null")) {
        be.ml = pa_threaded_mainloop_new();
        pa_proplist *pl = pa_proplist_new();
        pa_proplist_sets(pl, PA_PROP_APPLICATION_NAME, app_name());
        pa_proplist_sets(pl, PA_PROP_APPLICATION_ICON_NAME, "applications-games");
        be.ctx = pa_context_new_with_proplist(pa_threaded_mainloop_get_api(be.ml), app_name(), pl);
        pa_proplist_free(pl);
        pa_context_set_state_callback(be.ctx, ctx_state_cb, nullptr);
        if (pa_context_connect(be.ctx, nullptr, PA_CONTEXT_NOAUTOSPAWN, nullptr) >= 0) {
            pa_threaded_mainloop_lock(be.ml);
            pa_threaded_mainloop_start(be.ml);
            for (;;) {
                pa_context_state_t st = pa_context_get_state(be.ctx);
                if (st == PA_CONTEXT_READY) { be.ok = true; break; }
                if (!PA_CONTEXT_IS_GOOD(st)) break;
                pa_threaded_mainloop_wait(be.ml);
            }
            if (be.ok) {
                wait_op(pa_context_get_server_info(be.ctx, server_cb, nullptr));
                wait_op(pa_context_get_sink_info_list(be.ctx, sink_cb, nullptr));
                wait_op(pa_context_get_source_info_list(be.ctx, source_cb, nullptr));
                pa_context_set_subscribe_callback(be.ctx, subscribe_cb, nullptr);
                pa_operation *o = pa_context_subscribe(be.ctx, (pa_subscription_mask_t)(PA_SUBSCRIPTION_MASK_SINK | PA_SUBSCRIPTION_MASK_SOURCE |
                                                       PA_SUBSCRIPTION_MASK_SERVER), nullptr, nullptr);
                if (o) pa_operation_unref(o);
            }
            pa_threaded_mainloop_unlock(be.ml);
        }
        if (!be.ok) {
            tt_log("audio: no PulseAudio/PipeWire server reachable (%s); using the null endpoint\n", pa_strerror(pa_context_errno(be.ctx)));
            pa_threaded_mainloop_stop(be.ml);
            pa_context_unref(be.ctx); be.ctx = nullptr;
            pa_threaded_mainloop_free(be.ml); be.ml = nullptr;
        }
    }
    MlLock ml;
    pthread_mutex_lock(&be.lock);
    if (be.devs[eRender].empty()) {
        Device *d = new Device();
        d->desc = "Titania Null Output";
        d->guid = endpoint_guid("render:");
        d->id = "{0.0.0.00000000}." + d->guid;
        pa_cvolume_set(&d->vol, 2, PA_VOLUME_NORM);
        be.devs[eRender].push_back(d);
    }
    pick_defaults_locked();
    be.ready = true;
    TT_TRACE("audio: %zu render, %zu capture endpoint(s); default '%s'\n", be.devs[eRender].size(), be.devs[eCapture].size(),
             be.def[eRender] ? be.def[eRender]->desc.c_str() : "-");
    pthread_mutex_unlock(&be.lock);
    pthread_mutex_unlock(&be.init_lock);
}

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
        if (stream_) {
            pa_threaded_mainloop_lock(be.ml);
            pa_stream_disconnect(stream_);
            pa_stream_unref(stream_);
            pa_threaded_mainloop_unlock(be.ml);
        }
        if (event_) tt_object_release(event_);
        pthread_cond_destroy(&cond_);
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IAudioClient, &IID_IAudioClient2, &IID_IAudioClient3 }); }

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
        *lat = period_ * (capture_ ? 1 : 3) + (REFERENCE_TIME)device_latency_frames() * 10000000 / fmt_.ss.rate;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentPadding(UINT32 *frames) override
    {
        if (!frames) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        *frames = held_;   /* render: queued for playback; capture: recorded, not yet read */
        return S_OK;
    }
    HRESULT WINAPI IsFormatSupported(int mode, const WAVEFORMATEX *wf, WAVEFORMATEX **closest) override
    {
        if (!wf || (mode == AUDCLNT_SHAREMODE_SHARED && !closest)) return E_POINTER;
        if (closest) *closest = nullptr;
        Format f;
        /* the server resamples and remaps, so every well-formed PCM/float format is accepted */
        return parse_format(wf, &f) ? S_OK : AUDCLNT_E_UNSUPPORTED_FORMAT;
    }
    HRESULT WINAPI GetMixFormat(WAVEFORMATEX **out) override
    {
        if (!out) return E_POINTER;
        *out = &make_float_format(dev_->rate, dev_->channels, dev_->mask)->Format;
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
        if (stream_) {   /* drop what is queued; the next data starts at position 0 */
            pa_threaded_mainloop_lock(be.ml);
            wait_op(pa_stream_flush(stream_, [](pa_stream *, int, void *) { ml_signal(); }, nullptr));
            if (!capture_) {
                written_ = played_frames() + device_latency_frames();
                pos_base_ = written_;
            }
            pa_threaded_mainloop_unlock(be.ml);
        }
        return S_OK;
    }
    HRESULT WINAPI SetEventHandle(HANDLE h) override
    {
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (!event_mode_) return AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
        tt_object *o = tt_handle_get(h, TT_OBJ_EVENT);
        if (!o) return E_INVALIDARG;
        if (event_) tt_object_release(event_);
        event_ = o;
        return S_OK;
    }
    HRESULT WINAPI GetService(const GUID &iid, void **out) override;

    HRESULT WINAPI IsOffloadCapable(int, BOOL *capable) override { if (!capable) return E_POINTER; *capable = FALSE; return S_OK; }
    HRESULT WINAPI SetClientProperties(const void *) override { return S_OK; }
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
        *wf = &make_float_format(dev_->rate, dev_->channels, dev_->mask)->Format;
        *period = (UINT32)((UINT64)dev_->rate * DEF_PERIOD / 10000000);
        return S_OK;
    }
    HRESULT WINAPI InitializeSharedAudioStream(DWORD flags, UINT32 period, const WAVEFORMATEX *wf, const GUID *session) override
    {
        if (!wf) return E_POINTER;
        if (!period) return E_INVALIDARG;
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
        getbuf_pending_ = false;
        if (n > getbuf_frames_) return AUDCLNT_E_INVALID_SIZE;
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
            pkt_qpc_ = now_100ns() - (UINT64)held_ * 10000000 / fmt_.ss.rate;   /* when its first frame was recorded */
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

    UINT64 frequency() const { return shared_ ? (UINT64)fmt_.ss.rate * fmt_.block : fmt_.ss.rate; }
    void position(UINT64 *pos, UINT64 *qpc, bool frames)
    {
        tt::ScopedLock l(lock_);
        UINT64 now = now_100ns(), p;
        if (capture_) p = captured_;
        else {
            p = consumed_;
            if (stream_) {   /* audible position: what has left the speakers, sink latency included */
                pa_threaded_mainloop_lock(be.ml);
                UINT64 pl = played_frames();
                pa_threaded_mainloop_unlock(be.ml);
                p = pl > pos_base_ ? pl - pos_base_ : 0;
                if (p > consumed_) p = consumed_;
            }
        }
        if (p < last_pos_) p = last_pos_;
        last_pos_ = p;
        if (pos) *pos = shared_ && !frames ? p * fmt_.block : p;
        if (qpc) *qpc = now;   /* QueryPerformanceCounter runs at 10 MHz */
    }
    unsigned channels() const { return fmt_.ss.channels; }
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
        tt::ScopedLock l(lock_);
        if (initialized_) return AUDCLNT_E_ALREADY_INITIALIZED;
        if (dev_->state != DEVICE_STATE_ACTIVE) return AUDCLNT_E_DEVICE_INVALIDATED;
        loopback_ = flags & AUDCLNT_STREAMFLAGS_LOOPBACK;
        if (loopback_ && (dev_->flow != eRender || mode != AUDCLNT_SHAREMODE_SHARED)) return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
        capture_ = loopback_ || dev_->flow == eCapture;
        if (!parse_format(wf, &fmt_)) return AUDCLNT_E_UNSUPPORTED_FORMAT;
        shared_ = mode == AUDCLNT_SHAREMODE_SHARED;
        event_mode_ = flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK;
        if (shared_) {
            if (!explicit_period) period = DEF_PERIOD;
            if (dur < 3 * period) dur = 3 * period;
        } else {   /* exclusive mode is emulated on top of a shared server stream */
            if (!period) period = DEF_PERIOD;
            if (period < MIN_PERIOD || period > 5000000) return AUDCLNT_E_INVALID_DEVICE_PERIOD;
            if (dur > 20000000) return AUDCLNT_E_BUFFER_SIZE_ERROR;
            if (event_mode_ || dur < period) dur = period;
        }
        UINT64 rate = fmt_.ss.rate;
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
        if (be.ok && !dev_->name.empty()) open_stream();
        initialized_ = true;
        thread_started_ = !pthread_create(&thread_, nullptr, [](void *p) -> void * { ((AudioClient *)p)->run(); return nullptr; }, this);
        TT_TRACE("audio: Initialize %s %s %u Hz %u ch fmt %d, buffer %u frames, period %u frames%s\n", shared_ ? "shared" : "exclusive",
                 loopback_ ? "loopback" : capture_ ? "capture" : "render", fmt_.ss.rate, fmt_.ss.channels, fmt_.ss.format, bufsize_,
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

    static void stream_state_cb(pa_stream *, void *) { ml_signal(); }
    void open_stream()
    {
        pa_threaded_mainloop_lock(be.ml);
        pa_stream *s = pa_stream_new(be.ctx, capture_ ? (loopback_ ? "WASAPI loopback" : "WASAPI capture") : "WASAPI stream", &fmt_.ss, &fmt_.map);
        if (s) {
            pa_stream_set_state_callback(s, stream_state_cb, nullptr);
            pa_buffer_attr a;
            a.maxlength = (uint32_t)-1;
            a.tlength = 3 * period_frames_ * fmt_.block;
            a.prebuf = 2 * period_frames_ * fmt_.block;   /* (re)start once two periods are queued: no data is lost on underrun */
            a.minreq = period_frames_ * fmt_.block;
            a.fragsize = period_frames_ * fmt_.block;
            int fl = PA_STREAM_START_CORKED | PA_STREAM_INTERPOLATE_TIMING | PA_STREAM_AUTO_TIMING_UPDATE;
            int r;
            if (capture_) {
                std::string src;
                const char *dev = nullptr;   /* NULL follows the desktop's default */
                if (loopback_) { src = follow_default_ ? std::string("@DEFAULT_MONITOR@") : dev_->name + ".monitor"; dev = src.c_str(); }
                else if (!follow_default_) dev = dev_->name.c_str();
                r = pa_stream_connect_record(s, dev, &a, (pa_stream_flags_t)(fl | PA_STREAM_ADJUST_LATENCY));
            } else {
                const char *sink = follow_default_ ? nullptr : dev_->name.c_str();
                r = pa_stream_connect_playback(s, sink, &a, (pa_stream_flags_t)fl, nullptr, nullptr);
            }
            if (r >= 0) {
                for (;;) {
                    pa_stream_state_t st = pa_stream_get_state(s);
                    if (st == PA_STREAM_READY) { stream_ = s; break; }
                    if (!PA_STREAM_IS_GOOD(st)) break;
                    pa_threaded_mainloop_wait(be.ml);
                }
            }
            if (!stream_) {
                tt_log("audio: could not open a server stream (%s); this stream runs on the null endpoint\n", pa_strerror(pa_context_errno(be.ctx)));
                pa_stream_unref(s);
            }
        }
        pa_threaded_mainloop_unlock(be.ml);
    }
    void cork(bool c)
    {
        if (!stream_) return;
        pa_threaded_mainloop_lock(be.ml);
        pa_operation *o = pa_stream_cork(stream_, c, nullptr, nullptr);
        if (o) pa_operation_unref(o);
        pa_threaded_mainloop_unlock(be.ml);
    }
    int silence() const { return fmt_.ss.format == PA_SAMPLE_U8 ? 0x80 : 0; }

    /* session volume x stream channel volume, in software (lock_ held) */
    void apply_volume(BYTE *p, UINT32 frames)
    {
        unsigned ch = fmt_.ss.channels;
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
        size_t n = (size_t)frames * ch;
        switch (fmt_.ss.format) {
        case PA_SAMPLE_FLOAT32LE: { float *f = (float *)p; for (size_t i = 0; i < n; i++) f[i] *= g[i % ch]; break; }
        case PA_SAMPLE_S16LE: { int16_t *s = (int16_t *)p; for (size_t i = 0; i < n; i++) s[i] = (int16_t)(s[i] * g[i % ch]); break; }
        case PA_SAMPLE_S32LE: case PA_SAMPLE_S24_32LE: { int32_t *s = (int32_t *)p; for (size_t i = 0; i < n; i++) s[i] = (int32_t)((double)s[i] * g[i % ch]); break; }
        case PA_SAMPLE_U8: { uint8_t *s = p; for (size_t i = 0; i < n; i++) s[i] = (uint8_t)(128 + (int)((s[i] - 128) * g[i % ch])); break; }
        default: break;   /* packed 24-bit: volume left to the server */
        }
    }

    /* frames heard so far, from the server's interpolated clock (mainloop locked) */
    UINT64 played_frames()
    {
        pa_usec_t t;
        if (pa_stream_get_time(stream_, &t) >= 0) last_played_ = t * fmt_.ss.rate / 1000000;
        return last_played_;
    }
    UINT64 device_latency_frames()
    {
        if (!stream_) return 0;
        const pa_timing_info *ti = pa_stream_get_timing_info(stream_);
        if (!ti) return 0;
        return (capture_ ? ti->source_usec : ti->sink_usec) * fmt_.ss.rate / 1000000;
    }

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
    void put_bytes(const BYTE *src, size_t nb)
    {
        UINT32 block = fmt_.block;
        while (nb) {
            if (carry_n_ || nb < block) {   /* a frame split between two fragments */
                size_t k = block - carry_n_ < nb ? block - carry_n_ : nb;
                if (src) memcpy(carry_ + carry_n_, src, k); else memset(carry_ + carry_n_, silence(), k);
                carry_n_ += (UINT32)k; nb -= k; if (src) src += k;
                if (carry_n_ == block) { put_frames(carry_, 1); carry_n_ = 0; }
                continue;
            }
            size_t frames = nb / block;
            put_frames(src, (UINT32)frames);
            nb -= frames * block;
            if (src) src += frames * block;
        }
    }

    /* one engine period */
    void tick()
    {
        if (capture_) {
            if (stream_) {
                pa_threaded_mainloop_lock(be.ml);
                for (;;) {
                    size_t r = pa_stream_readable_size(stream_);
                    if (!r || r == (size_t)-1) break;
                    const void *d = nullptr; size_t nb = 0;
                    if (pa_stream_peek(stream_, &d, &nb) < 0 || !nb) break;
                    put_bytes((const BYTE *)d, nb);   /* d NULL: a hole in the recording, silence */
                    pa_stream_drop(stream_);
                }
                pa_threaded_mainloop_unlock(be.ml);
            } else put_frames(nullptr, period_frames_);   /* the null endpoint records silence in real time */
            if (event_mode_ && event_ && held_ >= period_frames_) signal_event();
            return;
        }
        UINT32 n = period_frames_;
        if (stream_) {
            pa_threaded_mainloop_lock(be.ml);
            size_t w = pa_stream_writable_size(stream_);   /* the server's demand paces us to the sink clock */
            n = w == (size_t)-1 ? 0 : (UINT32)(w / fmt_.block);
            if (n > held_) n = held_;
            if (n) {
                void *dst = nullptr; size_t bytes = (size_t)n * fmt_.block;
                if (pa_stream_begin_write(stream_, &dst, &bytes) >= 0 && dst && bytes >= (size_t)n * fmt_.block) {
                    UINT32 rpos = (wpos_ + bufsize_ - held_) % bufsize_;
                    UINT32 first = bufsize_ - rpos < n ? bufsize_ - rpos : n;
                    memcpy(dst, ring_.data() + (size_t)rpos * fmt_.block, (size_t)first * fmt_.block);
                    memcpy((BYTE *)dst + (size_t)first * fmt_.block, ring_.data(), (size_t)(n - first) * fmt_.block);
                    apply_volume((BYTE *)dst, n);
                    pa_stream_write(stream_, dst, (size_t)n * fmt_.block, nullptr, 0, PA_SEEK_RELATIVE);
                    written_ += n;
                } else {
                    if (dst) pa_stream_cancel_write(stream_);
                    n = 0;
                }
            }
            if (tt_debug > 2) { pa_usec_t t = 0; pa_stream_get_time(stream_, &t); tt_log("audio tick n=%u held=%u written=%llu time=%llu sink=%llu\n", n, held_, (unsigned long long)written_, (unsigned long long)t, (unsigned long long)device_latency_frames()); }
            pa_threaded_mainloop_unlock(be.ml);
        } else if (n > held_) n = held_;
        held_ -= n;
        consumed_ += n;
        if (event_mode_ && event_) signal_event();
    }
    void signal_event()
    {
        pthread_mutex_lock(&tt_sync_lock);
        tt_event_set_locked(event_);
        pthread_mutex_unlock(&tt_sync_lock);
    }

    void run()
    {
        long period_ns = (long)period_ * 100;
        struct timespec next;
        clock_gettime(CLOCK_MONOTONIC, &next);   /* Start() may come before this thread first runs: never sleep on an unset deadline */
        pthread_mutex_lock(&lock_);
        while (!quit_) {
            if (!started_) {
                pthread_cond_wait(&cond_, &lock_);
                clock_gettime(CLOCK_MONOTONIC, &next);
                continue;
            }
            tick();
            next.tv_nsec += period_ns;
            while (next.tv_nsec >= 1000000000L) { next.tv_nsec -= 1000000000L; next.tv_sec++; }
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if ((now.tv_sec - next.tv_sec) * 1000000000L + (now.tv_nsec - next.tv_nsec) > 4 * period_ns) next = now;   /* fell far behind */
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
    bool capture_ = false, loopback_ = false, discont_ = false, pkt_valid_ = false;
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
    pa_stream *stream_ = nullptr;
    Session *session_ = nullptr;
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
public:
    explicit SimpleVolume(Session *s) : s_(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISimpleAudioVolume }); }
    HRESULT WINAPI SetMasterVolume(float v, const GUID *ctx) override
    {
        if (!vol_ok(v)) return E_INVALIDARG;
        { tt::ScopedLock l(sess_lock); s_->master = v; }
        session_volume_changed(s_, ctx);
        return S_OK;
    }
    HRESULT WINAPI GetMasterVolume(float *v) override { if (!v) return E_POINTER; tt::ScopedLock l(sess_lock); *v = s_->master; return S_OK; }
    HRESULT WINAPI SetMute(BOOL m, const GUID *ctx) override
    {
        { tt::ScopedLock l(sess_lock); s_->mute = m; }
        session_volume_changed(s_, ctx);
        return S_OK;
    }
    HRESULT WINAPI GetMute(BOOL *m) override { if (!m) return E_POINTER; tt::ScopedLock l(sess_lock); *m = s_->mute; return S_OK; }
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
    HRESULT WINAPI GetChannelCount(UINT32 *n) override { if (!n) return E_POINTER; *n = c_->channels(); return S_OK; }
    HRESULT WINAPI SetChannelVolume(UINT32 i, float v, const GUID *ctx) override
    {
        if (i >= c_->channels() || !vol_ok(v)) return E_INVALIDARG;
        { tt::ScopedLock l(sess_lock); s()->chvol[i] = v; }
        changed(i, ctx);
        return S_OK;
    }
    HRESULT WINAPI GetChannelVolume(UINT32 i, float *v) override
    {
        if (!v) return E_POINTER;
        if (i >= c_->channels()) return E_INVALIDARG;
        tt::ScopedLock l(sess_lock); *v = s()->chvol[i]; return S_OK;
    }
    HRESULT WINAPI SetAllVolumes(UINT32 n, const float *v, const GUID *ctx) override
    {
        if (!v) return E_POINTER;
        if (n != c_->channels()) return E_INVALIDARG;
        for (UINT32 i = 0; i < n; i++) if (!vol_ok(v[i])) return E_INVALIDARG;
        { tt::ScopedLock l(sess_lock); memcpy(s()->chvol, v, n * sizeof(float)); }
        changed((DWORD)-1, ctx);
        return S_OK;
    }
    HRESULT WINAPI GetAllVolumes(UINT32 n, float *v) override
    {
        if (!v) return E_POINTER;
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

class SessionControl final : public tt::Com<SessionControl, IAudioSessionControl2> {
    Session *s_;
public:
    explicit SessionControl(Session *s) : s_(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioSessionControl, &IID_IAudioSessionControl2 }); }
    HRESULT WINAPI GetState(int *st) override { if (!st) return E_POINTER; tt::ScopedLock l(sess_lock); *st = s_->state; return S_OK; }
    HRESULT WINAPI GetDisplayName(LPWSTR *n) override { if (!n) return E_POINTER; tt::ScopedLock l(sess_lock); *n = co_u16dup(s_->display); return S_OK; }
    HRESULT WINAPI SetDisplayName(LPCWSTR n, const GUID *ctx) override
    {
        if (!n) return E_POINTER;
        std::u16string v((const char16_t *)n);
        { tt::ScopedLock l(sess_lock); s_->display = v; }
        GUID g = ctx ? *ctx : GUID_NULL_;
        session_notify(s_, [v, g](IAudioSessionEvents *c) { c->OnDisplayNameChanged((LPCWSTR)v.c_str(), &g); });
        return S_OK;
    }
    HRESULT WINAPI GetIconPath(LPWSTR *p) override { if (!p) return E_POINTER; tt::ScopedLock l(sess_lock); *p = co_u16dup(s_->icon); return S_OK; }
    HRESULT WINAPI SetIconPath(LPCWSTR p, const GUID *ctx) override
    {
        if (!p) return E_POINTER;
        std::u16string v((const char16_t *)p);
        { tt::ScopedLock l(sess_lock); s_->icon = v; }
        GUID g = ctx ? *ctx : GUID_NULL_;
        session_notify(s_, [v, g](IAudioSessionEvents *c) { c->OnIconPathChanged((LPCWSTR)v.c_str(), &g); });
        return S_OK;
    }
    HRESULT WINAPI GetGroupingParam(GUID *g) override { if (!g) return E_POINTER; tt::ScopedLock l(sess_lock); *g = s_->grouping; return S_OK; }
    HRESULT WINAPI SetGroupingParam(const GUID *gp, const GUID *ctx) override
    {
        if (!gp) return E_POINTER;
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
        char b[512], g[40];
        snprintf(g, sizeof g, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", s_->guid.d1, s_->guid.d2, s_->guid.d3, s_->guid.d4[0], s_->guid.d4[1],
                 s_->guid.d4[2], s_->guid.d4[3], s_->guid.d4[4], s_->guid.d4[5], s_->guid.d4[6], s_->guid.d4[7]);
        if (instance) snprintf(b, sizeof b, "%s|%s%%b%s|%u", s_->dev->id.c_str(), app_name(), g, (unsigned)getpid());
        else snprintf(b, sizeof b, "%s|%s%%b%s", s_->dev->id.c_str(), app_name(), g);
        *out = tt_u2w(b, -1);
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
    else if (iid == IID_ISimpleAudioVolume) s = new SimpleVolume(session_);
    else if (iid == IID_IChannelAudioVolume) s = new ChannelVolume(this);
    else if (iid == IID_IAudioStreamVolume) s = new StreamVolume(this);
    else if (iid == IID_IAudioSessionControl || iid == IID_IAudioSessionControl2) s = new SessionControl(session_);
    else {
        TT_TRACE("audio: GetService({%08x-%04x-...}) not supported\n", iid.d1, iid.d2);
        return E_NOINTERFACE;
    }
    *out = s;
    return S_OK;
}

/* ------------------------------------------------------------------ endpoint volume */

float scalar_of(pa_volume_t v) { float s = (float)v / PA_VOLUME_NORM; return s > 1.0f ? 1.0f : s; }
float db_of(pa_volume_t v)
{
    if (v == PA_VOLUME_MUTED) return VOL_MIN_DB;
    double db = pa_sw_volume_to_dB(v);
    return db < VOL_MIN_DB ? VOL_MIN_DB : db > VOL_MAX_DB ? VOL_MAX_DB : (float)db;
}
pa_volume_t from_scalar(float s) { return (pa_volume_t)lrintf(s * PA_VOLUME_NORM); }
pa_volume_t from_db(float db) { return db <= VOL_MIN_DB ? PA_VOLUME_MUTED : pa_sw_volume_from_dB(db); }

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
        n->fMasterVolume = scalar_of(pa_cvolume_max(&d->vol));
        for (unsigned c = 0; c < d->vol.channels; c++) n->afChannelVolumes[c] = scalar_of(d->vol.values[c]);
        pthread_mutex_unlock(&be.vlock);
        for (auto *c : cbs) { c->OnNotify(n); c->Release(); }
    });
}

pthread_mutex_t vol_send_lock = PTHREAD_MUTEX_INITIALIZER;   /* orders changes and their requests to the server */
constexpr HRESULT CHANGED = 2;

class EndpointVolume final : public tt::Com<EndpointVolume, IAudioEndpointVolumeEx> {
    Device *d_;
    /* modify() runs under be.vlock and returns CHANGED, or the result for "nothing to do". Only what
     * changed is sent: PipeWire may answer a volume request with the node's previous mute state. */
    template <class F> HRESULT change(bool is_mute, const GUID *ctx, F modify)
    {
        tt::ScopedLock sl(vol_send_lock);
        pa_cvolume cv;
        bool mute;
        {
            tt::ScopedLock l(be.vlock);
            /* one request in flight at a time: pipewire-pulse compares a request with the state the node
             * last reported, so mute on + mute off sent back to back would leave the device muted */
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
        if (be.ok && !d_->name.empty() && d_->state == DEVICE_STATE_ACTIVE) {
            MlLock ml;
            const char *name = d_->name.c_str();
            bool render = d_->flow == eRender;
            pa_operation *o;
            if (is_mute) o = render ? pa_context_set_sink_mute_by_name(be.ctx, name, mute, nullptr, nullptr)
                                    : pa_context_set_source_mute_by_name(be.ctx, name, mute, nullptr, nullptr);
            else o = render ? pa_context_set_sink_volume_by_name(be.ctx, name, &cv, nullptr, nullptr)
                            : pa_context_set_source_volume_by_name(be.ctx, name, &cv, nullptr, nullptr);
            if (o) pa_operation_unref(o);
        }
        post_volume_event(d_, ctx ? *ctx : GUID_NULL_);
        return S_OK;
    }
    HRESULT set_master(pa_volume_t v, const GUID *ctx)
    {
        return change(false, ctx, [&]() -> HRESULT {
            pa_volume_t old = pa_cvolume_max(&d_->vol);
            if (old == v) return S_OK;   /* no change: no notification either, like Windows */
            if (old == PA_VOLUME_MUTED) pa_cvolume_set(&d_->vol, d_->vol.channels, v);
            else pa_cvolume_scale(&d_->vol, v);   /* keeps the balance */
            return CHANGED;
        });
    }
    HRESULT set_channel(UINT ch, pa_volume_t v, const GUID *ctx)
    {
        return change(false, ctx, [&]() -> HRESULT {
            if (ch >= d_->vol.channels) return E_INVALIDARG;
            if (d_->vol.values[ch] == v) return S_OK;
            d_->vol.values[ch] = v;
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
    HRESULT WINAPI GetMasterVolumeLevel(float *db) override { if (!db) return E_POINTER; tt::ScopedLock l(be.vlock); *db = db_of(pa_cvolume_max(&d_->vol)); return S_OK; }
    HRESULT WINAPI GetMasterVolumeLevelScalar(float *v) override { if (!v) return E_POINTER; tt::ScopedLock l(be.vlock); *v = scalar_of(pa_cvolume_max(&d_->vol)); return S_OK; }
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
    {
        if (!db) return E_POINTER;
        tt::ScopedLock l(be.vlock);
        if (ch >= d_->vol.channels) return E_INVALIDARG;
        *db = db_of(d_->vol.values[ch]);
        return S_OK;
    }
    HRESULT WINAPI GetChannelVolumeLevelScalar(UINT ch, float *v) override
    {
        if (!v) return E_POINTER;
        tt::ScopedLock l(be.vlock);
        if (ch >= d_->vol.channels) return E_INVALIDARG;
        *v = scalar_of(d_->vol.values[ch]);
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
    HRESULT WINAPI GetMute(BOOL *m) override { if (!m) return E_POINTER; tt::ScopedLock l(be.vlock); *m = d_->mute; return S_OK; }
    HRESULT WINAPI GetVolumeStepInfo(UINT *step, UINT *count) override
    {
        if (!step && !count) return E_POINTER;
        tt::ScopedLock l(be.vlock);
        if (step) *step = (UINT)lrintf(scalar_of(pa_cvolume_max(&d_->vol)) * (VOL_STEPS - 1));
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
            pa_volume_t old = pa_cvolume_max(&d_->vol);
            long s = lrintf(scalar_of(old) * (VOL_STEPS - 1)) + dir;
            if (s < 0) s = 0;
            if (s > (long)VOL_STEPS - 1) s = VOL_STEPS - 1;
            pa_volume_t v = from_scalar((float)s / (VOL_STEPS - 1));
            if (v == old) return S_OK;
            if (old == PA_VOLUME_MUTED) pa_cvolume_set(&d_->vol, d_->vol.channels, v);
            else pa_cvolume_scale(&d_->vol, v);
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

class MMDevice final : public tt::Com<MMDevice, IMMDevice> {
    Device *d_;
    bool follow_default_;
public:
    MMDevice(Device *d, bool follow_default) : d_(d), follow_default_(follow_default) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IMMEndpoint) { *out = static_cast<IMMEndpoint *>(new Endpoint(this, d_->flow)); return S_OK; }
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
        else {
            TT_TRACE("audio: IMMDevice::Activate({%08x-%04x-...}) not supported\n", iid.d1, iid.d2);
            return E_NOINTERFACE;
        }
        HRESULT hr = o->QueryInterface(iid, out);
        o->Release();
        return hr;
    }
    HRESULT WINAPI OpenPropertyStore(DWORD, IPropertyStore **out) override
    {
        if (!out) return E_POINTER;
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
        return E_NOTFOUND;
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

/* ------------------------------------------------------------------ avrt (MMCSS) */
/* Pro Audio / Games thread characteristics: accepted; the period threads above already run
 * independently of the application's scheduling. */
static WINAPI HANDLE tt_AvSetMmThreadCharacteristicsW(LPCWSTR task, DWORD *index) { (void)task; if (index) *index = 1; return (HANDLE)(ULONG_PTR)0x4D4D; }
static WINAPI HANDLE tt_AvSetMmThreadCharacteristicsA(LPCSTR task, DWORD *index) { (void)task; if (index) *index = 1; return (HANDLE)(ULONG_PTR)0x4D4D; }
static WINAPI BOOL tt_AvRevertMmThreadCharacteristics(HANDLE h) { (void)h; return TRUE; }
static WINAPI BOOL tt_AvSetMmThreadPriority(HANDLE h, int prio) { (void)h; (void)prio; return TRUE; }

TT_EXPORTS("avrt", avrt,
    TT_X(AvSetMmThreadCharacteristicsW), TT_X(AvSetMmThreadCharacteristicsA), TT_X(AvRevertMmThreadCharacteristics), TT_X(AvSetMmThreadPriority))
