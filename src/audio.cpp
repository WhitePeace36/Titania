/*
 * MMDevAPI + WASAPI (render) on PulseAudio's native protocol, which PipeWire serves through
 * pipewire-pulse. This is the audio path Windows games use directly, and also the one native
 * XAudio2/X3DAudio redistributables and middleware (FMOD, Wwise, Unity, Unreal) sit on.
 *
 * Model: every IAudioClient owns the endpoint buffer the application writes into (exactly
 * GetBufferSize frames). A per-stream period thread acts like the hardware: each period
 * (10 ms by default) it hands the server exactly as much as the server requests (the stream's
 * target length is three periods), then signals the event handle in event-driven mode.
 * Because the server's requests follow the sink's clock, there is no drift between the
 * application's view and the speakers. IAudioClock reports the audible position from the
 * server's interpolated timing, like Windows does. Volume and mute are applied in software on the way out, so per-app
 * volume in pavucontrol/Plasma keeps working independently.
 *
 * Without a reachable sound server (or TITANIA_AUDIO=null) a null endpoint consumes audio at
 * real time, so games that require an audio device still run.
 *
 * Not yet: capture endpoints, loopback, IAudioEndpointVolume, device-change notifications.
 */
#include "com.h"
#include <pulse/pulseaudio.h>
#include <initializer_list>
#include <string>
#include <vector>
#include <time.h>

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
TT_GUID(IID_IAudioClock, 0xCD63314F, 0x3FBA, 0x4A1B, 0x81, 0x2C, 0xEF, 0x96, 0x35, 0x87, 0x28, 0xE7);
TT_GUID(IID_ISimpleAudioVolume, 0x87CE5498, 0x68D6, 0x44E5, 0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8);
TT_GUID(IID_IAudioStreamVolume, 0x93014887, 0x242D, 0x4068, 0x8A, 0x15, 0xCF, 0x5E, 0x93, 0xB9, 0x0F, 0xE3);
TT_GUID(IID_IAudioSessionControl, 0xF4B1A599, 0x7266, 0x4319, 0xA8, 0xCA, 0xE7, 0x0A, 0xCB, 0x11, 0xE8, 0xCD);
TT_GUID(KSDATAFORMAT_SUBTYPE_PCM, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(FMTID_Device, 0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0);
TT_GUID(FMTID_DeviceInterface, 0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22);
TT_GUID(FMTID_AudioEndpoint, 0x1DA5D803, 0xD492, 0x4EDD, 0x8C, 0x23, 0xE0, 0xC0, 0xFF, 0xEE, 0x7F, 0x0E);
TT_GUID(FMTID_AudioEngine, 0xF19F064D, 0x082C, 0x4E27, 0xBC, 0x73, 0x68, 0x82, 0xA1, 0xBB, 0x8E, 0x4C);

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
#define AUDCLNT_E_NOT_STOPPED ((HRESULT)0x88890005)
#define AUDCLNT_E_BUFFER_TOO_LARGE ((HRESULT)0x88890006)
#define AUDCLNT_E_OUT_OF_ORDER ((HRESULT)0x88890007)
#define AUDCLNT_E_UNSUPPORTED_FORMAT ((HRESULT)0x88890008)
#define AUDCLNT_E_INVALID_SIZE ((HRESULT)0x88890009)
#define AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED ((HRESULT)0x88890011)
#define AUDCLNT_E_EVENTHANDLE_NOT_SET ((HRESULT)0x88890014)
#define AUDCLNT_E_BUFFER_SIZE_ERROR ((HRESULT)0x88890016)
#define AUDCLNT_E_INVALID_DEVICE_PERIOD ((HRESULT)0x88890020)
#define AUDCLNT_S_BUFFER_EMPTY ((HRESULT)0x08890001)
#define STG_E_ACCESSDENIED ((HRESULT)0x80030005)

#define AUDCLNT_SHAREMODE_SHARED 0
#define AUDCLNT_STREAMFLAGS_LOOPBACK 0x00020000
#define AUDCLNT_STREAMFLAGS_EVENTCALLBACK 0x00040000
#define AUDCLNT_BUFFERFLAGS_SILENT 0x2
#define DEF_PERIOD 100000   /* 10 ms in 100 ns units */
#define MIN_PERIOD 30000    /* 3 ms */
enum { eRender, eCapture, eAll };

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

/* ------------------------------------------------------------------ backend */

struct Device {
    std::string sink;      /* PulseAudio sink name; empty for the null endpoint */
    std::string desc;      /* friendly name */
    std::string id;        /* "{0.0.0.00000000}.{guid}" like Windows endpoint ids */
    std::string guid;
    unsigned rate, channels;
    DWORD mask;
};

struct {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    bool inited;
    pa_threaded_mainloop *ml;
    pa_context *ctx;
    bool ok;                     /* connected to a sound server */
    std::string default_sink;
    std::vector<Device> render;
    size_t def;
} be;

void ml_signal(void) { pa_threaded_mainloop_signal(be.ml, 0); }
void wait_op(pa_operation *o)
{
    if (!o) return;
    while (pa_operation_get_state(o) == PA_OPERATION_RUNNING) pa_threaded_mainloop_wait(be.ml);
    pa_operation_unref(o);
}

std::string endpoint_guid(const std::string &name)
{
    uint64_t h1 = 0xcbf29ce484222325ull, h2 = 0x84222325cbf29ce4ull;
    for (unsigned char c : name) { h1 = (h1 ^ c) * 0x100000001b3ull; h2 = (h2 ^ c) * 0x100000001b3ull; h2 ^= h2 >> 29; }
    char b[64];
    snprintf(b, sizeof b, "{%08X-%04X-%04X-%04X-%012llX}", (unsigned)(h1 >> 32), (unsigned)(h1 >> 16) & 0xFFFF, (unsigned)h1 & 0xFFFF,
             (unsigned)(h2 >> 48), (unsigned long long)(h2 & 0xFFFFFFFFFFFFull));
    return b;
}

void add_device(const char *sink, const char *desc, unsigned rate, unsigned ch, DWORD mask)
{
    Device d;
    d.sink = sink; d.desc = desc; d.rate = rate; d.channels = ch; d.mask = mask;
    d.guid = endpoint_guid(std::string("render:") + sink);
    d.id = "{0.0.0.00000000}." + d.guid;
    be.render.push_back(d);
}

void sink_cb(pa_context *, const pa_sink_info *i, int eol, void *)
{
    if (eol) { ml_signal(); return; }
    unsigned ch = i->sample_spec.channels > 8 ? 8 : i->sample_spec.channels;
    DWORD mask = 0;
    for (unsigned c = 0; c < ch && c < i->channel_map.channels; c++)
        for (unsigned b = 0; b < 18; b++) if (speaker_pos[b] == i->channel_map.map[c]) mask |= 1u << b;
    if ((unsigned)__builtin_popcount(mask) != ch) mask = default_mask(ch);
    add_device(i->name, i->description ? i->description : i->name, i->sample_spec.rate, ch, mask);
}
void server_cb(pa_context *, const pa_server_info *i, void *)
{
    if (i && i->default_sink_name) be.default_sink = i->default_sink_name;
    ml_signal();
}
void ctx_state_cb(pa_context *, void *) { ml_signal(); }

const char *app_name()
{
    return tt_main_module && tt_main_module->name[0] ? tt_main_module->name : "Titania";
}

void backend_init()
{
    pthread_mutex_lock(&be.lock);
    if (be.inited) { pthread_mutex_unlock(&be.lock); return; }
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
    if (be.render.empty()) add_device("", "Titania Null Output", 48000, 2, 0x3);
    for (size_t i = 0; i < be.render.size(); i++) if (be.render[i].sink == be.default_sink) be.def = i;
    TT_TRACE("audio: %zu render endpoint(s), default '%s'\n", be.render.size(), be.render[be.def].desc.c_str());
    pthread_mutex_unlock(&be.lock);
}

/* ------------------------------------------------------------------ interfaces (vtable order matters) */

struct IMMDevice;
struct IMMDeviceCollection;
struct IPropertyStore;

struct IMMDeviceEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI EnumAudioEndpoints(int flow, DWORD mask, IMMDeviceCollection **out) = 0;
    virtual HRESULT WINAPI GetDefaultAudioEndpoint(int flow, int role, IMMDevice **out) = 0;
    virtual HRESULT WINAPI GetDevice(LPCWSTR id, IMMDevice **out) = 0;
    virtual HRESULT WINAPI RegisterEndpointNotificationCallback(tt::IUnknown *cb) = 0;
    virtual HRESULT WINAPI UnregisterEndpointNotificationCallback(tt::IUnknown *cb) = 0;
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
struct IAudioClock : tt::IUnknown {
    virtual HRESULT WINAPI GetFrequency(UINT64 *f) = 0;
    virtual HRESULT WINAPI GetPosition(UINT64 *pos, UINT64 *qpc) = 0;
    virtual HRESULT WINAPI GetCharacteristics(DWORD *c) = 0;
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
struct IAudioSessionControl : tt::IUnknown {
    virtual HRESULT WINAPI GetState(int *state) = 0;
    virtual HRESULT WINAPI GetDisplayName(LPWSTR *name) = 0;
    virtual HRESULT WINAPI SetDisplayName(LPCWSTR name, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetIconPath(LPWSTR *path) = 0;
    virtual HRESULT WINAPI SetIconPath(LPCWSTR path, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetGroupingParam(GUID *g) = 0;
    virtual HRESULT WINAPI SetGroupingParam(const GUID *g, const GUID *ctx) = 0;
    virtual HRESULT WINAPI RegisterAudioSessionNotification(tt::IUnknown *cb) = 0;
    virtual HRESULT WINAPI UnregisterAudioSessionNotification(tt::IUnknown *cb) = 0;
};

const WCHAR empty_w[] = { 0 };

/* ------------------------------------------------------------------ IAudioClient */

class AudioClient final : public tt::Com<AudioClient, IAudioClient3> {
public:
    explicit AudioClient(const Device &d, bool follow_default) : dev_(d), follow_default_(follow_default)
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
        *lat = period_ * 3 + (REFERENCE_TIME)sink_latency_frames() * 10000000 / fmt_.ss.rate;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentPadding(UINT32 *frames) override
    {
        if (!frames) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        *frames = held_;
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
        *out = &make_float_format(dev_.rate, dev_.channels, dev_.mask)->Format;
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
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (started_) return AUDCLNT_E_NOT_STOPPED;
        if (event_mode_ && !event_) return AUDCLNT_E_EVENTHANDLE_NOT_SET;
        started_ = true;
        cork(false);
        pthread_cond_signal(&cond_);
        return S_OK;
    }
    HRESULT WINAPI Stop() override
    {
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (!started_) return S_FALSE;
        started_ = false;
        cork(true);
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (started_) return AUDCLNT_E_NOT_STOPPED;
        if (getbuf_pending_) return (HRESULT)0x8889000B;   /* AUDCLNT_E_BUFFER_OPERATION_PENDING */
        held_ = 0; consumed_ = 0; last_pos_ = 0;
        if (stream_) {   /* drop what is queued; the next data starts at position 0 */
            pa_threaded_mainloop_lock(be.ml);
            wait_op(pa_stream_flush(stream_, [](pa_stream *, int, void *) { ml_signal(); }, nullptr));
            written_ = played_frames() + sink_latency_frames();
            pos_base_ = written_;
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
        *wf = &make_float_format(dev_.rate, dev_.channels, dev_.mask)->Format;
        *period = (UINT32)((UINT64)dev_.rate * DEF_PERIOD / 10000000);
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

    /* ---- used by the service objects */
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
    UINT64 frequency() const { return shared_ ? (UINT64)fmt_.ss.rate * fmt_.block : fmt_.ss.rate; }
    void position(UINT64 *pos, UINT64 *qpc)
    {
        tt::ScopedLock l(lock_);
        UINT64 now = now_100ns(), p = consumed_;
        if (stream_) {   /* audible position: what has left the speakers, sink latency included */
            pa_threaded_mainloop_lock(be.ml);
            UINT64 pl = played_frames();
            pa_threaded_mainloop_unlock(be.ml);
            p = pl > pos_base_ ? pl - pos_base_ : 0;
            if (p > consumed_) p = consumed_;
        }
        if (p < last_pos_) p = last_pos_;
        last_pos_ = p;
        if (pos) *pos = shared_ ? p * fmt_.block : p;
        if (qpc) *qpc = now;   /* QueryPerformanceCounter runs at 10 MHz */
    }
    unsigned channels() const { return fmt_.ss.channels; }
    bool started() { tt::ScopedLock l(lock_); return started_; }
    float master_ = 1.0f, chvol_[32];
    bool mute_ = false;
    pthread_mutex_t lock_;

private:
    HRESULT init(int mode, DWORD flags, REFERENCE_TIME dur, REFERENCE_TIME period, const WAVEFORMATEX *wf, const GUID *session, bool explicit_period = false)
    {
        if (!wf) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (initialized_) return AUDCLNT_E_ALREADY_INITIALIZED;
        if (flags & AUDCLNT_STREAMFLAGS_LOOPBACK) { TT_FIXME("WASAPI loopback capture is not implemented\n"); return AUDCLNT_E_WRONG_ENDPOINT_TYPE; }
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
        if (session) session_ = *session;
        if (be.ok) open_stream();
        initialized_ = true;
        thread_started_ = !pthread_create(&thread_, nullptr, [](void *p) -> void * { ((AudioClient *)p)->run(); return nullptr; }, this);
        TT_TRACE("audio: Initialize %s %u Hz %u ch fmt %d, buffer %u frames, period %u frames%s\n", shared_ ? "shared" : "exclusive",
                 fmt_.ss.rate, fmt_.ss.channels, fmt_.ss.format, bufsize_, period_frames_, event_mode_ ? ", event-driven" : "");
        return S_OK;
    }

    static void stream_state_cb(pa_stream *, void *) { ml_signal(); }
    void open_stream()
    {
        pa_threaded_mainloop_lock(be.ml);
        pa_stream *s = pa_stream_new(be.ctx, "WASAPI stream", &fmt_.ss, &fmt_.map);
        if (s) {
            pa_stream_set_state_callback(s, stream_state_cb, nullptr);
            pa_buffer_attr a;
            a.maxlength = (uint32_t)-1;
            a.tlength = 3 * period_frames_ * fmt_.block;
            a.prebuf = 2 * period_frames_ * fmt_.block;   /* (re)start once two periods are queued: no data is lost on underrun */
            a.minreq = period_frames_ * fmt_.block;
            a.fragsize = (uint32_t)-1;
            int fl = PA_STREAM_START_CORKED | PA_STREAM_INTERPOLATE_TIMING | PA_STREAM_AUTO_TIMING_UPDATE;
            const char *sink = follow_default_ || dev_.sink.empty() ? nullptr : dev_.sink.c_str();   /* NULL follows the desktop's default */
            if (pa_stream_connect_playback(s, sink, &a, (pa_stream_flags_t)fl, nullptr, nullptr) >= 0) {
                for (;;) {
                    pa_stream_state_t st = pa_stream_get_state(s);
                    if (st == PA_STREAM_READY) { stream_ = s; break; }
                    if (!PA_STREAM_IS_GOOD(st)) break;
                    pa_threaded_mainloop_wait(be.ml);
                }
            }
            if (!stream_) {
                tt_log("audio: could not open a server stream (%s); this stream plays to the null endpoint\n", pa_strerror(pa_context_errno(be.ctx)));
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

    void apply_volume(BYTE *p, UINT32 frames)
    {
        unsigned ch = fmt_.ss.channels;
        bool unity = !mute_ && master_ == 1.0f;
        for (unsigned c = 0; c < ch && unity; c++) unity = chvol_[c] == 1.0f;
        if (unity) return;
        if (mute_) { memset(p, silence(), (size_t)frames * fmt_.block); return; }
        float g[32];
        for (unsigned c = 0; c < ch; c++) g[c] = master_ * chvol_[c];
        size_t n = (size_t)frames * ch;
        switch (fmt_.ss.format) {
        case PA_SAMPLE_FLOAT32LE: { float *f = (float *)p; for (size_t i = 0; i < n; i++) f[i] *= g[i % ch]; break; }
        case PA_SAMPLE_S16LE: { int16_t *s = (int16_t *)p; for (size_t i = 0; i < n; i++) s[i] = (int16_t)(s[i] * g[i % ch]); break; }
        case PA_SAMPLE_S32LE: case PA_SAMPLE_S24_32LE: { int32_t *s = (int32_t *)p; for (size_t i = 0; i < n; i++) s[i] = (int32_t)((double)s[i] * g[i % ch]); break; }
        default: break;   /* U8 / packed 24-bit: volume left to the server */
        }
    }

    /* frames heard so far, from the server's interpolated clock (mainloop locked) */
    UINT64 played_frames()
    {
        pa_usec_t t;
        if (pa_stream_get_time(stream_, &t) >= 0) last_played_ = t * fmt_.ss.rate / 1000000;
        return last_played_;
    }
    UINT64 sink_latency_frames()
    {
        if (!stream_) return 0;
        const pa_timing_info *ti = pa_stream_get_timing_info(stream_);
        return ti ? ti->sink_usec * fmt_.ss.rate / 1000000 : 0;
    }

    /* one engine period */
    void tick()
    {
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
            if (tt_debug > 2) { pa_usec_t t = 0; pa_stream_get_time(stream_, &t); tt_log("audio tick n=%u held=%u written=%llu time=%llu sink=%llu\n", n, held_, (unsigned long long)written_, (unsigned long long)t, (unsigned long long)sink_latency_frames()); }
            pa_threaded_mainloop_unlock(be.ml);
        } else if (n > held_) n = held_;
        held_ -= n;
        consumed_ += n;
        if (event_mode_ && event_) {
            pthread_mutex_lock(&tt_sync_lock);
            tt_event_set_locked(event_);
            pthread_mutex_unlock(&tt_sync_lock);
        }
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

    Device dev_;
    bool follow_default_;
    pthread_cond_t cond_;
    pthread_t thread_;
    bool thread_started_ = false, initialized_ = false, started_ = false, quit_ = false, event_mode_ = false, shared_ = true;
    Format fmt_ = {};
    REFERENCE_TIME period_ = DEF_PERIOD;
    UINT32 period_frames_ = 0, bufsize_ = 0, wpos_ = 0, held_ = 0, getbuf_frames_ = 0;
    std::vector<BYTE> ring_, staging_;
    BYTE *getbuf_ptr_ = nullptr;
    bool getbuf_pending_ = false;
    UINT64 consumed_ = 0, last_pos_ = 0, written_ = 0, pos_base_ = 0, last_played_ = 0;
    tt_object *event_ = nullptr;
    pa_stream *stream_ = nullptr;
    GUID session_ = {};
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

class Clock final : public Service<Clock, IAudioClock> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioClock }); }
    HRESULT WINAPI GetFrequency(UINT64 *f) override { if (!f) return E_POINTER; *f = c_->frequency(); return S_OK; }
    HRESULT WINAPI GetPosition(UINT64 *pos, UINT64 *qpc) override { if (!pos) return E_POINTER; c_->position(pos, qpc); return S_OK; }
    HRESULT WINAPI GetCharacteristics(DWORD *c) override { if (!c) return E_POINTER; *c = 1; /* AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ */ return S_OK; }
};

class SimpleVolume final : public Service<SimpleVolume, ISimpleAudioVolume> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISimpleAudioVolume }); }
    HRESULT WINAPI SetMasterVolume(float v, const GUID *) override
    { if (!(v >= 0.0f && v <= 1.0f)) return E_INVALIDARG; tt::ScopedLock l(c_->lock_); c_->master_ = v; return S_OK; }
    HRESULT WINAPI GetMasterVolume(float *v) override { if (!v) return E_POINTER; tt::ScopedLock l(c_->lock_); *v = c_->master_; return S_OK; }
    HRESULT WINAPI SetMute(BOOL m, const GUID *) override { tt::ScopedLock l(c_->lock_); c_->mute_ = m; return S_OK; }
    HRESULT WINAPI GetMute(BOOL *m) override { if (!m) return E_POINTER; tt::ScopedLock l(c_->lock_); *m = c_->mute_; return S_OK; }
};

class StreamVolume final : public Service<StreamVolume, IAudioStreamVolume> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioStreamVolume }); }
    HRESULT WINAPI GetChannelCount(UINT32 *n) override { if (!n) return E_POINTER; *n = c_->channels(); return S_OK; }
    HRESULT WINAPI SetChannelVolume(UINT32 i, float v) override
    {
        if (i >= c_->channels() || !(v >= 0.0f && v <= 1.0f)) return E_INVALIDARG;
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
        for (UINT32 i = 0; i < n; i++) if (!(v[i] >= 0.0f && v[i] <= 1.0f)) return E_INVALIDARG;
        tt::ScopedLock l(c_->lock_); memcpy(c_->chvol_, v, n * sizeof(float)); return S_OK;
    }
    HRESULT WINAPI GetAllVolumes(UINT32 n, float *v) override
    {
        if (!v) return E_POINTER;
        if (n != c_->channels()) return E_INVALIDARG;
        tt::ScopedLock l(c_->lock_); memcpy(v, c_->chvol_, n * sizeof(float)); return S_OK;
    }
};

class SessionControl final : public Service<SessionControl, IAudioSessionControl> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioSessionControl }); }
    HRESULT WINAPI GetState(int *s) override { if (!s) return E_POINTER; *s = c_->started() ? 1 : 0; return S_OK; }
    HRESULT WINAPI GetDisplayName(LPWSTR *n) override { if (!n) return E_POINTER; *n = tt_co_wcsdup(empty_w); return S_OK; }
    HRESULT WINAPI SetDisplayName(LPCWSTR, const GUID *) override { return S_OK; }
    HRESULT WINAPI GetIconPath(LPWSTR *p) override { if (!p) return E_POINTER; *p = tt_co_wcsdup(empty_w); return S_OK; }
    HRESULT WINAPI SetIconPath(LPCWSTR, const GUID *) override { return S_OK; }
    HRESULT WINAPI GetGroupingParam(GUID *g) override { if (!g) return E_POINTER; memset(g, 0, sizeof *g); return S_OK; }
    HRESULT WINAPI SetGroupingParam(const GUID *, const GUID *) override { return S_OK; }
    HRESULT WINAPI RegisterAudioSessionNotification(tt::IUnknown *cb) override { return cb ? S_OK : E_POINTER; }
    HRESULT WINAPI UnregisterAudioSessionNotification(tt::IUnknown *cb) override { return cb ? S_OK : E_POINTER; }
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
    if (iid == IID_IAudioRenderClient) s = new RenderClient(this);
    else if (iid == IID_IAudioClock) s = new Clock(this);
    else if (iid == IID_ISimpleAudioVolume) s = new SimpleVolume(this);
    else if (iid == IID_IAudioStreamVolume) s = new StreamVolume(this);
    else if (iid == IID_IAudioSessionControl) s = new SessionControl(this);
    else {
        TT_TRACE("audio: GetService({%08x-%04x-...}) not supported\n", iid.d1, iid.d2);
        return E_NOINTERFACE;
    }
    *out = s;
    return S_OK;
}

/* ------------------------------------------------------------------ devices */

class PropertyStore final : public tt::Com<PropertyStore, IPropertyStore> {
    size_t idx_;
public:
    explicit PropertyStore(size_t i) : idx_(i) {}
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
        const Device &d = be.render[idx_];
        if (k == PKEY_Device_FriendlyName || k == PKEY_Device_DeviceDesc || k == PKEY_DeviceInterface_FriendlyName) {
            v->vt = VT_LPWSTR; v->pwszVal = tt_u2w(d.desc.c_str(), -1);
        } else if (k == PKEY_AudioEndpoint_GUID) {
            v->vt = VT_LPWSTR; v->pwszVal = tt_u2w(d.guid.c_str(), -1);
        } else if (k == PKEY_AudioEndpoint_FormFactor) {
            v->vt = VT_UI4; v->ulVal = 1;   /* Speakers */
        } else if (k == PKEY_AudioEndpoint_PhysicalSpeakers) {
            v->vt = VT_UI4; v->ulVal = d.mask;
        } else if (k == PKEY_AudioEngine_DeviceFormat) {
            v->vt = VT_BLOB; v->blob.cbSize = sizeof(WAVEFORMATEXTENSIBLE);
            v->blob.pBlobData = (BYTE *)make_float_format(d.rate, d.channels, d.mask);
        }
        return S_OK;   /* unknown keys: VT_EMPTY, like Windows */
    }
    HRESULT WINAPI SetValue(const PROPERTYKEY &, const PROPVARIANT &) override { return STG_E_ACCESSDENIED; }
    HRESULT WINAPI Commit() override { return S_OK; }
};

class MMDevice;
class Endpoint final : public tt::Com<Endpoint, IMMEndpoint> {
    tt::IUnknown *dev_;
public:
    explicit Endpoint(tt::IUnknown *d) : dev_(d) { dev_->AddRef(); }
    ~Endpoint() { dev_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (iid == IID_IMMEndpoint) { AddRef(); *out = this; return S_OK; }
        return dev_->QueryInterface(iid, out);   /* IUnknown/IMMDevice answer from the device (tear-off) */
    }
    HRESULT WINAPI GetDataFlow(int *flow) override { if (!flow) return E_POINTER; *flow = eRender; return S_OK; }
};

class MMDevice final : public tt::Com<MMDevice, IMMDevice> {
    size_t idx_;
    bool follow_default_;
public:
    MMDevice(size_t i, bool follow_default) : idx_(i), follow_default_(follow_default) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IMMEndpoint) { *out = static_cast<IMMEndpoint *>(new Endpoint(this)); return S_OK; }
        return qi(iid, out, { &IID_IMMDevice });
    }
    HRESULT WINAPI Activate(const GUID &iid, DWORD, PROPVARIANT *, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid == IID_IAudioClient || iid == IID_IAudioClient2 || iid == IID_IAudioClient3) {
            AudioClient *c = new AudioClient(be.render[idx_], follow_default_);
            HRESULT hr = c->QueryInterface(iid, out);
            c->Release();
            return hr;
        }
        TT_TRACE("audio: IMMDevice::Activate({%08x-%04x-...}) not supported\n", iid.d1, iid.d2);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI OpenPropertyStore(DWORD, IPropertyStore **out) override
    {
        if (!out) return E_POINTER;
        *out = new PropertyStore(idx_);
        return S_OK;
    }
    HRESULT WINAPI GetId(LPWSTR *id) override
    {
        if (!id) return E_POINTER;
        *id = tt_u2w(be.render[idx_].id.c_str(), -1);
        return S_OK;
    }
    HRESULT WINAPI GetState(DWORD *s) override { if (!s) return E_POINTER; *s = 1; /* DEVICE_STATE_ACTIVE */ return S_OK; }
};

class DeviceCollection final : public tt::Com<DeviceCollection, IMMDeviceCollection> {
    UINT count_;
public:
    explicit DeviceCollection(UINT n) : count_(n) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMMDeviceCollection }); }
    HRESULT WINAPI GetCount(UINT *n) override { if (!n) return E_POINTER; *n = count_; return S_OK; }
    HRESULT WINAPI Item(UINT i, IMMDevice **out) override
    {
        if (!out) return E_POINTER;
        if (i >= count_) { *out = nullptr; return E_INVALIDARG; }
        *out = new MMDevice(i, false);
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
        if (flow < eRender || flow > eAll) return E_INVALIDARG;
        bool render = flow != eCapture && (mask & 1 /* DEVICE_STATE_ACTIVE */);
        *out = new DeviceCollection(render ? (UINT)be.render.size() : 0);
        return S_OK;
    }
    HRESULT WINAPI GetDefaultAudioEndpoint(int flow, int role, IMMDevice **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (flow == eAll || flow < eRender || flow > eAll || role < 0 || role > 2) return E_INVALIDARG;
        if (flow == eCapture) return E_NOTFOUND;   /* no capture endpoints yet */
        *out = new MMDevice(be.def, true);
        return S_OK;
    }
    HRESULT WINAPI GetDevice(LPCWSTR id, IMMDevice **out) override
    {
        if (!id || !out) return E_POINTER;
        *out = nullptr;
        tt::U8 s(id);
        for (size_t i = 0; i < be.render.size(); i++)
            if (!strcasecmp(be.render[i].id.c_str(), s.c_str())) { *out = new MMDevice(i, false); return S_OK; }
        return E_NOTFOUND;
    }
    HRESULT WINAPI RegisterEndpointNotificationCallback(tt::IUnknown *cb) override { return cb ? S_OK : E_POINTER; }
    HRESULT WINAPI UnregisterEndpointNotificationCallback(tt::IUnknown *cb) override { return cb ? S_OK : E_POINTER; }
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
