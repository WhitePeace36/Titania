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
 *
 * Registry: the endpoints are mirrored to HKLM\...\MMDevices\Audio, as Windows keeps them (sync_endpoint_registry).
 */
#include "wasapi_com.h"
#include "com.h"
#include "audio_be.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/sysv_lock.h"
#include "util/nested_suspend.h"
#include "util/io_threads.h"
#include "util/leaf.h"
extern void tt_com_mta_retire_drop(bool drain_now);
extern void tt_com_mta_drain_retired(void);
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */
#include "mmcss.h"
#include "com_server.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/random.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/retire_drain.h"
#include "util/win_id.h"
#include <algorithm>
#include <initializer_list>
#include <emmintrin.h>
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <math.h>
#include <new>
#include <string>
#include <unordered_set>
#include <vector>
#include <time.h>
#include <unistd.h>

/* devicetopology.h, as far as an endpoint's topology needs it (EndpointTopology): enumerations are int, interfaces that are never
 * handed out (ISubunit, IControlInterface, IPartsList) or never called (IControlChangeNotify) IUnknown. Not in the anonymous
 * namespace: ConnectTo and GetSignalPath call the program's objects. */
namespace tt_wasapi {
TT_GUID(IID_IDeviceTopology, 0x2A07407E, 0x6497, 0x4A18, 0x97, 0x87, 0x32, 0xF7, 0x9B, 0xD0, 0xD9, 0x8F);
TT_GUID(IID_IConnector, 0x9C2C4058, 0x23F5, 0x41DE, 0x87, 0x7A, 0xDF, 0x3A, 0xF2, 0x36, 0xA0, 0x9E);
TT_GUID(IID_IPart, 0xAE2DE0E4, 0x5BCA, 0x4F2D, 0xAA, 0x46, 0x5D, 0x13, 0xF8, 0xFD, 0xB3, 0xA9);
TT_GUID(KSNODETYPE_SPEAKER_, 0xDFF21CE1, 0xF70F, 0x11D0, 0xB9, 0x17, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96);
TT_GUID(KSNODETYPE_MICROPHONE_, 0xDFF21BE1, 0xF70F, 0x11D0, 0xB9, 0x17, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96);
struct IDeviceTopology;
struct IConnector : tt::IUnknown {
    virtual HRESULT WINAPI GetType(int *type) = 0;
    virtual HRESULT WINAPI GetDataFlow(int *flow) = 0;
    virtual HRESULT WINAPI ConnectTo(IConnector *to) = 0;
    virtual HRESULT WINAPI Disconnect() = 0;
    virtual HRESULT WINAPI IsConnected(BOOL *on) = 0;
    virtual HRESULT WINAPI GetConnectedTo(IConnector **to) = 0;
    virtual HRESULT WINAPI GetConnectorIdConnectedTo(LPWSTR *id) = 0;
    virtual HRESULT WINAPI GetDeviceIdConnectedTo(LPWSTR *id) = 0;
};
struct IPart : tt::IUnknown {
    virtual HRESULT WINAPI GetName(LPWSTR *name) = 0;
    virtual HRESULT WINAPI GetLocalId(UINT *id) = 0;
    virtual HRESULT WINAPI GetGlobalId(LPWSTR *id) = 0;
    virtual HRESULT WINAPI GetPartType(int *type) = 0;
    virtual HRESULT WINAPI GetSubType(GUID *type) = 0;
    virtual HRESULT WINAPI GetControlInterfaceCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetControlInterface(UINT i, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI EnumPartsIncoming(tt::IUnknown **parts) = 0;
    virtual HRESULT WINAPI EnumPartsOutgoing(tt::IUnknown **parts) = 0;
    virtual HRESULT WINAPI GetTopologyObject(IDeviceTopology **out) = 0;
    virtual HRESULT WINAPI Activate(DWORD ctx, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI RegisterControlChangeCallback(const GUID &iid, tt::IUnknown *cb) = 0;
    virtual HRESULT WINAPI UnregisterControlChangeCallback(tt::IUnknown *cb) = 0;
};
struct IDeviceTopology : tt::IUnknown {
    virtual HRESULT WINAPI GetConnectorCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetConnector(UINT i, IConnector **out) = 0;
    virtual HRESULT WINAPI GetSubunitCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetSubunit(UINT i, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI GetPartById(UINT id, IPart **out) = 0;
    virtual HRESULT WINAPI GetDeviceId(LPWSTR *id) = 0;
    virtual HRESULT WINAPI GetSignalPath(IPart *from, IPart *to, BOOL reject_mixed, tt::IUnknown **parts) = 0;
};
struct IPropertyBag_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(LPCWSTR name, PROPVARIANT *var, void *log) = 0;
    virtual HRESULT WINAPI Write(LPCWSTR name, PROPVARIANT *var) = 0;
};
struct IPersistPropertyBag_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *c) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI Load(IPropertyBag_ *bag, void *log) = 0;
    virtual HRESULT WINAPI Save(IPropertyBag_ *bag, BOOL clear, BOOL all) = 0;
};
} // namespace tt_wasapi

extern "C" {
WINAPI uint64_t tt_qpc_fast_100ns(void);
WINAPI uint64_t tt_awake_fast_100ns(void);
WINAPI WCHAR *tt_SysAllocString(const WCHAR *s);
WINAPI void tt_SysFreeString(WCHAR *s);
}
bool tt_audio_ensure_mmdevices_registry();   /* the endpoint store, once per process (below; registry.cpp) */

using namespace tt_wasapi;

namespace {

using tt::StackGuid;
template <typename T>
static inline __attribute__((always_inline)) bool zero_out(T **out)
{
    return tt::com_clear(out);
}
template <typename T>
static inline __attribute__((always_inline)) bool audio_touch_write(T *p)
{
    uintptr_t a = (uintptr_t)p;
    if (__builtin_expect(!a || a + sizeof(T) - 1u < a, 0)) return false;
    return tt_touch_write_byte(p) && (sizeof(T) <= 1 || tt_touch_write_byte((uint8_t *)p + sizeof(T) - 1));
}
static inline __attribute__((always_inline)) bool audio_poke_f32(float *dst, float val)
{
    uint32_t bits;
    memcpy(&bits, &val, sizeof(bits));
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), bits);
}
static inline __attribute__((always_inline)) bool audio_poke_u64(uint64_t *dst, uint64_t val)
{
#if TT_64
    uintptr_t a = (uintptr_t)dst;
    if (__builtin_expect(!a || a + sizeof(uint64_t) - 1u < a, 0)) return false;
    return tt_poke<false>(dst, val);
#else
    return tt_poke_copy_ms(dst, &val, sizeof(val), nullptr);
#endif
}

const GUID GUID_NULL_ = {};
TT_GUID(IID_IDirectSound_, 0x279AFA83, 0x4981, 0x11CE, 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60);
TT_GUID(IID_IDirectSound8_, 0xC50A7E93, 0xF395, 0x4834, 0x9E, 0xF6, 0x7F, 0xA9, 0x9D, 0xE5, 0x09, 0x66);
TT_GUID(IID_IDirectSoundCapture_, 0xB0210781, 0x89CD, 0x11D0, 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16);
TT_GUID(IID_IBaseFilter_, 0x56A86895, 0x0AD4, 0x11CE, 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70);
TT_GUID(CLSID_DSoundRender_, 0x79376820, 0x07D0, 0x11CF, 0xA2, 0x4D, 0x00, 0x20, 0xAF, 0xD7, 0x97, 0x67);
TT_GUID(IID_IPropertyBag_, 0x55272A00, 0x42CB, 0x11CE, 0x81, 0x35, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51);
TT_GUID(IID_IPersistPropertyBag_, 0x37D84F60, 0x42CB, 0x11CE, 0x81, 0x35, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51);
const PROPERTYKEY PKEY_AudioEndpoint_DeviceInterface = {
    { 0x233164c8, 0x1b2c, 0x4c7d, { 0xbc, 0x68, 0xb6, 0x71, 0x68, 0x7a, 0x25, 0x67 } }, 1
};

const PROPERTYKEY *const prop_keys_render[] = {
    &PKEY_Device_FriendlyName, &PKEY_Device_DeviceDesc, &PKEY_Device_EnumeratorName,
    &PKEY_Device_ContainerId, &PKEY_Device_InstanceId, &PKEY_DeviceInterface_FriendlyName,
    &PKEY_AudioEndpoint_FormFactor, &PKEY_AudioEndpoint_Association, &PKEY_AudioEndpoint_PhysicalSpeakers,
    &PKEY_AudioEndpoint_GUID, &PKEY_AudioEndpoint_FullRangeSpeakers, &PKEY_AudioEndpoint_Supports_EventDriven_Mode,
    &PKEY_AudioEndpoint_JackSubType, &PKEY_AudioEndpoint_DeviceInterface,
    &PKEY_AudioEngine_DeviceFormat, &PKEY_AudioEngine_OEMFormat
};
const PROPERTYKEY *const prop_keys_capture[] = {
    &PKEY_Device_FriendlyName, &PKEY_Device_DeviceDesc, &PKEY_Device_EnumeratorName,
    &PKEY_Device_ContainerId, &PKEY_Device_InstanceId, &PKEY_DeviceInterface_FriendlyName,
    &PKEY_AudioEndpoint_FormFactor, &PKEY_AudioEndpoint_Association,
    &PKEY_AudioEndpoint_GUID, &PKEY_AudioEndpoint_Supports_EventDriven_Mode,
    &PKEY_AudioEndpoint_JackSubType, &PKEY_AudioEndpoint_DeviceInterface,
    &PKEY_AudioEngine_DeviceFormat, &PKEY_AudioEngine_OEMFormat
};

#define E_ACCESSDENIED_ ((HRESULT)0x80070005)
#define E_UNEXPECTED_ ((HRESULT)0x8000FFFF)
/* HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER): what the session interfaces return for a NULL pointer
 * on Windows (they are RPC proxies there); IAudioStreamVolume and the Get*Name/IconPath strings say E_POINTER */
#define NULL_REF_ ((HRESULT)0x800706F4)

/* every stream and session flag Windows knows: others fail Initialize with E_INVALIDARG */
#define AUDCLNT_FLAGS_KNOWN 0xF81F0000u   /* CROSSPROCESS LOOPBACK EVENTCALLBACK NOPERSIST RATEADJUST, SRC_DEFAULT_QUALITY,
                                             EXPIREWHENUNOWNED DISPLAY_HIDE DISPLAY_HIDEWHENEXPIRED, AUTOCONVERTPCM */
#define DEF_PERIOD 100000   /* 10 ms in 100 ns units */
#define MIN_PERIOD 30000    /* 3 ms */
/* endpoint volume range in dB; the scalar is the server's volume (tt_audio_be::VOL_NORM = 1.0), the dB value
 * the server's software-volume curve (60 * log10(scalar)) */
constexpr float VOL_MIN_DB = -96.0f, VOL_MAX_DB = 0.0f, VOL_INC_DB = 0.5f;
constexpr UINT VOL_STEPS = 101;   /* steps of 1 % */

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
HRESULT WINAPI validate_format(const WAVEFORMATEX *wf)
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
    auto *x = (WAVEFORMATEXTENSIBLE *)tt_CoTaskMemAlloc(sizeof(WAVEFORMATEXTENSIBLE));
    if (!x) return nullptr;
    memset(x, 0, sizeof(WAVEFORMATEXTENSIBLE));
    x->Format.wFormatTag = 0xFFFE; x->Format.nChannels = (WORD)ch; x->Format.nSamplesPerSec = rate;
    x->Format.wBitsPerSample = 32; x->Format.nBlockAlign = (WORD)(ch * 4); x->Format.nAvgBytesPerSec = rate * ch * 4;
    x->Format.cbSize = 22; x->wValidBitsPerSample = 32; x->dwChannelMask = mask; x->SubFormat = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;
    return x;
}
/* 16-bit integer PCM WAVEFORMATEXTENSIBLE for PKEY_AudioEngine_DeviceFormat/OEMFormat */
WAVEFORMATEXTENSIBLE *make_pcm16_format(unsigned rate, unsigned ch, DWORD mask)
{
    auto *x = (WAVEFORMATEXTENSIBLE *)tt_CoTaskMemAlloc(sizeof(WAVEFORMATEXTENSIBLE));
    if (!x) return nullptr;
    memset(x, 0, sizeof(WAVEFORMATEXTENSIBLE));
    x->Format.wFormatTag = 0xFFFE; x->Format.nChannels = (WORD)ch; x->Format.nSamplesPerSec = rate;
    x->Format.wBitsPerSample = 16; x->Format.nBlockAlign = (WORD)(ch * 2); x->Format.nAvgBytesPerSec = rate * ch * 2;
    x->Format.cbSize = 22; x->wValidBitsPerSample = 16; x->dwChannelMask = mask; x->SubFormat = KSDATAFORMAT_SUBTYPE_PCM;
    return x;
}
bool parse_guid_str(const char *s, GUID *g)
{
    return tt_guid_parse_a(s, g, TT_GUID_BRACED_ONLY);
}

/* internal deadlines (CLOCK_MONOTONIC via invariant-TSC leaf, 0 XMM spills) */
inline UINT64 now_100ns() { return tt_awake_fast_100ns(); }

#define AUD_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

/* ------------------------------------------------------------------ notification thread */
/* Jobs posted from any thread (also a backend's native thread: such jobs carry no application
 * pointers); the thread is a Windows thread, so callbacks run with a TEB. */
struct Job { Job *next = nullptr; virtual void run() = 0; virtual ~Job() {} };
template <class F> struct FnJob final : Job { F f; explicit FnJob(F x) : f(x) {} void run() override { f(); } };
struct {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    pthread_cond_t done_cond = PTHREAD_COND_INITIALIZER;
    Job *head, *tail, *retired;
    bool started, busy, tid_set, crashed;
    pthread_t tid;
    pid_t os_tid;
    uint64_t seq;
    unsigned drain_waiters;
    UINT64 guess_due;   /* when a default that the server has not named is told (tell_guesses), 0: none */
} nq;
void tell_guesses();
bool test_no_thread;   /* hook 21: the next thread cannot be started */
bool test_thread_fails() { return __builtin_expect(__atomic_load_n(&test_no_thread, __ATOMIC_RELAXED), 0) && __atomic_exchange_n(&test_no_thread, false, __ATOMIC_ACQ_REL); }

struct AudioRetireNode {
    AudioRetireNode *next = nullptr;
    void (*cleanup)(AudioRetireNode *) = nullptr;
};
AudioRetireNode *g_audio_retire_items = nullptr;

void nq_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_audio_nq_drain_hook, nq_drain_retired)

void audio_retire_item_at_end(void *p)
{
    if (!tt_unwind_ending || !p) return;
    auto *n = static_cast<AudioRetireNode *>(p);
    AudioRetireNode *h = __atomic_load_n(&g_audio_retire_items, __ATOMIC_RELAXED);
    do { n->next = h; }
    while (!__atomic_compare_exchange_n(&g_audio_retire_items, &h, n, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

/* Host-only job cleanup safe to run from global tt_retire_obj_drain() on arbitrary threads. */
void nq_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&nq.retired, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_audio_nq_drain_hook);
        return;
    }
    tt::UnwindUndo repush_jobs(nullptr, [](void *p) {
        auto *rem = static_cast<Job *>(p);
        if (!rem) return;
        Job *tail = rem;
        while (tail->next) tail = tail->next;
        {
            tt::PlainLock l(nq.lock);
            tail->next = nq.retired;
            __atomic_store_n(&nq.retired, rem, __ATOMIC_RELEASE);
        }
        tt_retire_drain_mark(&g_audio_nq_drain_hook);
    }, /*at_end=*/true);
    Job *ret = nullptr;
    {
        tt::SysvScopedLock l(nq.lock);
        ret = nq.retired;
        __atomic_store_n(&nq.retired, (Job *)nullptr, __ATOMIC_RELAXED);
        repush_jobs.held(ret);
    }
    while (ret) {
        Job *cur = ret;
        {
            tt::NoStop ns;
            ret = cur->next;
            repush_jobs.held(ret);
            cur->next = nullptr;
        }
        delete cur;
    }
    repush_jobs.end();
}

/* Drains retired callback states that invoke guest COM Release(); strictly called from unlocked
 * WASAPI/MMDevice API entry points and notify_main (never from global tt_retire_obj_drain). */
void audio_drain_retired_items(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_audio_retire_items, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush_items(nullptr, [](void *p) {
        auto *rem = static_cast<AudioRetireNode *>(p);
        if (!rem) return;
        AudioRetireNode *tail = rem;
        while (tail->next) tail = tail->next;
        AudioRetireNode *h = __atomic_load_n(&g_audio_retire_items, __ATOMIC_RELAXED);
        do { tail->next = h; }
        while (!__atomic_compare_exchange_n(&g_audio_retire_items, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    AudioRetireNode *items = nullptr;
    {
        tt::NoStop ns;
        items = __atomic_exchange_n(&g_audio_retire_items, (AudioRetireNode *)nullptr, __ATOMIC_ACQ_REL);
        repush_items.held(items);
    }
    while (items) {
        AudioRetireNode *cur = items;
        {
            tt::NoStop ns;
            items = cur->next;
            repush_items.held(items);
            cur->next = nullptr;
        }
        if (cur->cleanup) cur->cleanup(cur);
    }
    repush_items.end();
}

static void audio_mta_defer_drop(void *p)
{
    if (p) tt_com_mta_retire_drop(false);
}
static void notify_thread_exit_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock l(nq.lock);
    nq.busy = false;
    nq.started = false;
    nq.tid_set = false;
    nq.os_tid = 0;
    nq.crashed = true;
    if (nq.drain_waiters) pthread_cond_broadcast(&nq.done_cond);
}
static void notify_start_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock l(nq.lock);
    if (!nq.tid_set) nq.started = false;
}
static void notify_restart_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock l(nq.lock);
    if (!nq.tid_set) {
        nq.started = false;
        nq.crashed = true;
    }
}

DWORD WINAPI notify_main(void *)
{
    tt::UnwindUndo thread_exit_undo((void *)1, notify_thread_exit_unwind, /*at_end=*/true);
    /* callbacks make a new device enumerator; guard MTA hold against SEH unwind & TerminateThread */
    tt::UnwindUndo mta_undo((void *)nullptr, audio_mta_defer_drop, /*at_end=*/true);
    {
        tt::NoStop ns;
        tt_com_mta_usage(1);
        mta_undo.held((void *)1);
    }
    tt::UnwindUndo job_unwind(nullptr, [](void *p) {
        if (!p) return;
        bool defer = (tt_unwind_ending || tt_nosuspend != 0);
        if (defer) {
            tt::PlainLock l(nq.lock);
            auto *j = static_cast<Job *>(p);
            j->next = nq.retired;
            __atomic_store_n(&nq.retired, j, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&g_audio_nq_drain_hook);
        } else {
            delete static_cast<Job *>(p);
        }
    }, true);
    {
        tt::SysvScopedLock l(nq.lock);
        nq.tid = pthread_self();
        nq.os_tid = tt_current()->tid;
        nq.tid_set = true;
    }
    nq_drain_retired();
    audio_drain_retired_items();
    tt_com_mta_drain_retired();
    bool exiting = false;
    for (; !exiting; ) {
        Job *j = nullptr;
        for (;;) {
            bool do_guess = false;
            {
                tt::SysvScopedLock l(nq.lock);
                while (!nq.head) {
                    if (tt_process_only_exiter()) { exiting = true; break; }
                    if (!nq.guess_due) { tt_cond_wait_look(&nq.cond, &nq.lock); continue; }
                    int64_t deadline_ns = (int64_t)nq.guess_due * 100LL;
                    if (tt_cond_wait_look(&nq.cond, &nq.lock, deadline_ns) && now_100ns() < nq.guess_due) continue;
                    nq.guess_due = 0;
                    do_guess = true;
                    break;
                }
                if (exiting) break;
                if (!do_guess) {
                    j = nq.head;
                    nq.head = j->next;
                    if (!nq.head) nq.tail = nullptr;
                    nq.busy = true;
                    nq.seq++;
                    job_unwind.held(j);
                    break;
                }
            }
            if (do_guess) tell_guesses();
        }
        if (exiting) break;
        {
            bool nq_pinned = tt_pin_add(&nq);
            tt::UnwindUndo pin_u(nq_pinned ? (void *)&nq : nullptr, [](void *p) { if (p) tt_pin_drop(p); });
            j->run();
            pin_u.end();
            if (nq_pinned) tt_pin_drop(&nq);
        }
        {
            tt::SysvScopedLock l(nq.lock);
            nq.busy = false;
            job_unwind.held(nullptr);
            if (nq.drain_waiters) pthread_cond_broadcast(&nq.done_cond);
        }
        delete j;
        audio_drain_retired_items();
    }
    {
        tt::SysvScopedLock l(nq.lock);
        nq.started = false;
        nq.tid_set = false;
        nq.os_tid = 0;
        thread_exit_undo.end();
        if (nq.drain_waiters) pthread_cond_broadcast(&nq.done_cond);
    }
    {
        tt::NoStop ns;
        mta_undo.end();
        tt_com_mta_retire_drop(false);
    }
    tt_com_mta_drain_retired();
    return 0;
}
void flush_dirty_endpoint_registry();
/* called from application threads that register a callback (they have a TEB); false: no thread, no callback would ever come */
bool notify_start()
{
    tt::UnwindUndo start_undo(nullptr, notify_start_unwind, /*at_end=*/true);
    bool start = false;
    {
        tt::SysvScopedLock l(nq.lock);
        start = !nq.started;
        if (start) {
            nq.started = true;
            nq.crashed = false;
            start_undo.held((void *)1);
        }
    }
    if (!start) return true;
    HANDLE h = nullptr;
    DWORD err = 0;
    {
        tt::NoStop ns;
        if (!test_thread_fails())
            h = tt_thread_create_internal(0, notify_main, nullptr, 0, nullptr, &err);
        if (h) {
            start_undo.end();
            if (tt::Ref ho = tt::handle(h, TT_OBJ_THREAD)) tt_handle_close_if(h, ho.get());
        }
    }
    if (h) {
        flush_dirty_endpoint_registry();
        return true;
    }
    {
        tt::SysvScopedLock l(nq.lock);
        start_undo.end();
        nq.started = false;
    }
    return false;
}
/* tell_guesses() runs 200 ms from now; false: nobody listens */
bool notify_guess()
{
    tt::SysvScopedLock l(nq.lock);
    if (!nq.started) return false;
    nq.guess_due = now_100ns() + 2000000;
    pthread_cond_signal(&nq.cond);
    return true;
}
bool notify_post_job(Job *j, tt::UnwindUndo *restart_u)
{
    if (tt_audio_exiting()) { delete j; return false; }
    bool need_restart = false, posted = false;
    {
        tt::SysvScopedLock l(nq.lock);
        if (!nq.started) {
            if (!nq.crashed || !restart_u) {
                posted = false;   /* nobody listens, or TEB-less thread cannot restart */
            } else {
                nq.started = true;
                nq.crashed = false;
                need_restart = true;
                posted = true;
                restart_u->held((void *)1);
            }
        } else {
            posted = true;
        }
        if (posted) {
            if (nq.tail) nq.tail->next = j; else nq.head = j;
            nq.tail = j;
            pthread_cond_signal(&nq.cond);
        }
    }
    if (!posted) { delete j; return false; }
    if (need_restart) {
        HANDLE h = nullptr;
        DWORD err = 0;
        {
            tt::NoStop ns;
            if (!test_thread_fails())
                h = tt_thread_create_internal(0, notify_main, nullptr, 0, nullptr, &err);
            if (h) {
                restart_u->end();
                if (tt::Ref ho = tt::handle(h, TT_OBJ_THREAD)) tt_handle_close_if(h, ho.get());
            }
        }
        if (!h) {
            tt::SysvScopedLock l(nq.lock);
            restart_u->end();
            nq.started = false;
            nq.crashed = true;
        }
    }
    return true;
}
template <class F> bool notify_post(F f)
{
    Job *j = new (std::nothrow) FnJob<F>(f);
    if (!j) return false;
    if (tt_thread_has_teb()) {
        tt::UnwindUndo restart_undo(nullptr, notify_restart_unwind, /*at_end=*/true);
        return notify_post_job(j, &restart_undo);
    }
    return notify_post_job(j, nullptr);
}

/* ------------------------------------------------------------------ devices (fed by the backend) */

using tt_audio_be::Volume;
struct Device {
    int flow = eRender;
    std::string name;      /* the server's device name (PipeWire node.name); empty: null endpoint */
    std::string desc;      /* friendly name */
    std::string id;        /* "{0.0.0.00000000}.{guid}" (render) / "{0.0.1.00000000}.{guid}" (capture), like Windows */
    std::string guid;
    GUID container_guid = {};
    unsigned rate = 48000, channels = 2;
    std::vector<unsigned> mix_rates;   /* what GetMixFormat has told (be.lock): Initialize takes these too when the sink's rate has changed since */
    DWORD mask = 0x3;
    uint32_t index = 0xFFFFFFFF;   /* the backend's object index */
    DWORD state = DEVICE_STATE_ACTIVE;
    /* endpoint volume, guarded by be.vlock */
    Volume vol = {};
    bool mute = false;
    bool vol_reported = false;     /* server reported non-empty SPA_PROP_channelVolumes */
    /* the last volume/mute we sent: until the server reports it (or 1 s passes), older reports are
     * stale and must not undo it (PipeWire answers before the node has the new volume); the last
     * ignored report is applied when the window closes */
    Volume want_vol = {}, srv_vol = {};
    bool want_mute = false, srv_mute = false, srv_pending = false;
    UINT64 want_until = 0;
    Volume pre_vol = {};                       /* the state the last request changed */
    bool pre_mute = false, answered = false;   /* answered: the node reported other than pre_* since */
    bool pre_is_mute = false;                  /* the last request changed the mute (else the volume): only that field answers it */
    bool vol_sending = false;                  /* per-device serialization of outbound volume/mute requests under be.vlock */
};

template <class T> void delete_audio_boxes(void *p)
{
    delete static_cast<std::vector<tt::ComBoxNode<T> *> *>(p);
}

template <class T> void drain_audio_boxes(void *p)
{
    auto *v = static_cast<std::vector<tt::ComBoxNode<T> *> *>(p);
    if (!v || tt_unwind_ending) return;
    tt::UnwindUndo self(v, drain_audio_boxes<T>, false);
    while (!v->empty()) {
        tt::ComBoxNode<T> *b = v->back();
        v->pop_back();
        b->release();
    }
    self.end();
}

template <class T> struct AudioCbState : AudioRetireNode {
    std::vector<tt::ComBoxNode<T> *> cbs;
    void *extra1 = nullptr;
    void (*drop1)(void *) = nullptr;
    void *extra2 = nullptr;
    void (*drop2)(void *) = nullptr;
    static void run_cleanup_handoff(AudioRetireNode *rn, tt::UnwindUndo *outer_end, tt::UnwindUndo *outer_undo)
    {
        auto *st = static_cast<AudioCbState<T> *>(rn);
        if (!st || tt_unwind_ending) return;
        tt::UnwindUndo retry(nullptr, [](void *p) { run_cleanup(static_cast<AudioRetireNode *>(p)); }, false);
        tt::UnwindUndo end_u(nullptr, audio_retire_item_at_end, /*at_end=*/true);
        {
            tt::NoStop ns;
            retry.held(st);
            end_u.held(st);
            if (outer_end) outer_end->end();
            if (outer_undo) outer_undo->end();
        }
        drain_audio_boxes<T>(&st->cbs);
        if (void *e2 = st->extra2) {
            auto fn = st->drop2;
            st->extra2 = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (fn) fn(e2);
        }
        if (void *e1 = st->extra1) {
            auto fn = st->drop1;
            st->extra1 = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (fn) fn(e1);
        }
        {
            tt::NoStop ns;
            end_u.end();
            retry.end();
        }
        delete st;
    }
    static void run_cleanup(AudioRetireNode *rn) { run_cleanup_handoff(rn, nullptr, nullptr); }
    static void unwind_cleanup(void *p) { run_cleanup(static_cast<AudioRetireNode *>(p)); }
};

static WCHAR *audio_stage_u16(const std::u16string &s)
{
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *w = (WCHAR *)tt_heap_alloc(bytes, false);
    if (w) memcpy(w, s.c_str(), bytes);
    return w;
}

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
    Device *told[2];                                     /* the default the program knows of (OnDefaultDeviceChanged) */
    bool guess[2];                                       /* def is not told yet: the server may name another one */
    uint32_t def_gen;                                    /* atomic: raised whenever the defaults are picked again */
    alignas(8) uint64_t no_def_since[2];                 /* atomic: when the last device went (100 ns), 0: there is a default */
    /* Raw ComBoxNode* entries so process exit never runs COM Release() from a global destructor. */
    std::vector<std::pair<Device *, tt::ComBoxNode<IAudioEndpointVolumeCallback> *>> vol_cbs;
    std::vector<IMMNotificationClient *> dev_cbs;
} be;

static __attribute__((noinline, cold)) void trace_unsupported_iid(const char *what, const GUID &g)
{
    char s[40];
    tt_guid_format_a(g, s, sizeof s, false, true);
    tt_log("audio: %s(%s) not supported\n", what, s);
}

GUID hash_guid_parts(const char *a, size_t an, const char *b, size_t bn)
{
    uint64_t h1 = TT_FNV1A_64_OFFSET, h2 = 0x84222325cbf29ce4ull;
    auto feed = [&](const char *s, size_t n) {
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)s[i];
            h1 = (h1 ^ c) * TT_FNV1A_64_PRIME;
            h2 = (h2 ^ c) * TT_FNV1A_64_PRIME;
            h2 ^= h2 >> 29;
        }
    };
    feed(a, an);
    feed(b, bn);
    GUID g;
    g.d1 = (DWORD)(h1 >> 32);
    g.d2 = (WORD)((h1 >> 16) & 0xFFFF);
    g.d3 = (WORD)(h1 & 0xFFFF);
    for (int i = 0; i < 8; i++) g.d4[i] = (BYTE)((h2 >> (56 - i * 8)) & 0xFF);
    return g;
}

/* "Speakers (Realtek Audio)" -> device description "Speakers", interface name "Realtek Audio", the whole as friendly name */
bool endpoint_names(const std::string &desc, std::string *dev_desc, std::string *iface, std::string *friendly)
{
    size_t lp = desc.rfind(" (");
    if (lp > 0 && lp != std::string::npos && desc.size() > lp + 3 && desc.back() == ')') {
        const size_t iface_len = desc.size() - lp - 3;
        if ((dev_desc && !tt::try_str_reserve(*dev_desc, lp)) ||
            (iface && !tt::try_str_reserve(*iface, iface_len)) ||
            (friendly && !tt::try_str_reserve(*friendly, desc.size())))
            return false;
        if (dev_desc) dev_desc->assign(desc.data(), lp);
        if (iface) iface->assign(desc.data() + lp + 2, iface_len);
        if (friendly) friendly->assign(desc.data(), desc.size());
    } else {
        static constexpr char kDefIface[] = "High Definition Audio Device";
        constexpr size_t kDefLen = sizeof(kDefIface) - 1;
        size_t f_len = 0;
        if (friendly && !tt::checked_add(desc.size(), 3u + kDefLen, &f_len)) return false;
        if ((dev_desc && !tt::try_str_reserve(*dev_desc, desc.size())) ||
            (iface && !tt::try_str_reserve(*iface, kDefLen)) ||
            (friendly && !tt::try_str_reserve(*friendly, f_len)))
            return false;
        if (dev_desc) dev_desc->assign(desc.data(), desc.size());
        if (iface) iface->assign(kDefIface, kDefLen);
        if (friendly) {
            friendly->assign(desc.data(), desc.size());
            friendly->append(" (", 2);
            friendly->append(kDefIface, kDefLen);
            friendly->push_back(')');
        }
    }
    return true;
}

/* device-list notifications for IMMNotificationClient (no application pointers cross threads here;
 * IMMDeviceEnumerator does not AddRef/Release IMMNotificationClient — UnregisterEndpointNotificationCallback
 * drains any in-flight job on notify_main, and we re-verify registration before each callback so
 * re-entrant unregistration on notify_main cannot cause a UAF). */
void post_device_event(int kind, const std::string &id, DWORD state, int flow)
{
    notify_post([kind, id, state, flow]() {
        auto *cbs = new (std::nothrow) std::vector<IMMNotificationClient *>();
        if (!cbs) return;
        tt::UnwindUndo cbs_undo(cbs, [](void *p) { delete static_cast<std::vector<IMMNotificationClient *> *>(p); });
        {
            tt::SysvScopedLock lk(be.lock);
            if (tt::try_vec_grow(*cbs, be.dev_cbs.size())) *cbs = be.dev_cbs;
        }
        if (cbs->empty()) { cbs_undo.end(); delete cbs; return; }
        auto still_registered = [](IMMNotificationClient *c) {
            tt::SysvScopedLock lk(be.lock);
            for (auto *x : be.dev_cbs) if (x == c) return true;
            return false;
        };
        WCHAR *w = nullptr;
        if (!id.empty()) {
            int n = tt_utf8_to_utf16(id.c_str(), -1, nullptr, 0);
            if (n > 0) {
                w = (WCHAR *)tt_heap_alloc((size_t)n * sizeof(WCHAR), false);
                if (w) tt_utf8_to_utf16(id.c_str(), -1, w, n);
            }
            if (!w) { cbs_undo.end(); delete cbs; return; }
        }
        tt::UnwindUndo w_undo(w, [](void *p) { if (p) tt_heap_free(p); }, false);
        for (auto *c : *cbs) {
            if (!still_registered(c)) continue;
            switch (kind) {
            case 0: { tt::AppCall app; c->OnDeviceAdded(w); break; }
            case 1: { tt::AppCall app; c->OnDeviceStateChanged(w, state); break; }
            case 2:
                for (int role = 0; role < 3; role++) {
                    if (role > 0 && !still_registered(c)) break;
                    tt::AppCall app;
                    c->OnDefaultDeviceChanged(flow, role, w);
                }
                break;
            case 3: { tt::AppCall app; c->OnPropertyValueChanged(w, PKEY_AudioEngine_DeviceFormat); break; }
            }
        }
        w_undo.end();
        if (w) tt_heap_free(w);
        cbs_undo.end();
        delete cbs;
    });
}
[[gnu::noinline, gnu::cold]] void WINAPI post_volume_event(Device *d, const GUID &ctx);
void wake_pinned_clients(Device *removed);
void rebind_default_clients(int flow, Device *new_def);
void lose_all_clients();
void wake_clients(int flow);
void stand_in_follows_default(Device *stand_in);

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
        if (def) __atomic_store_n(&be.no_def_since[f], 0, __ATOMIC_RELEASE);
        else if (!be.no_def_since[f]) { __atomic_store_n(&be.no_def_since[f], now_100ns(), __ATOMIC_RELEASE); wake_clients(f); }
    }
    __atomic_add_fetch(&be.def_gen, 1, __ATOMIC_RELEASE);
}
/* be.lock held, after pick_defaults_locked: is the default to be told now? When the default goes, its successor here is only the
 * first of the rest until the server's session manager names one some ms later: a program that opens the endpoint by its id opened
 * twice and played a moment on the wrong device. Such a guess waits for the name, 200 ms at most. */
bool tell_default_locked(int f)
{
    Device *d = be.def[f];
    if (!be.ready) return false;
    if (d != be.told[f] && d && d->name != be.default_name[f] && be.impl && be.impl->names_defaults() && (be.guess[f] || notify_guess())) {
        be.guess[f] = true;
        return false;
    }
    be.guess[f] = false;
    if (d == be.told[f]) return false;
    be.told[f] = d;
    return true;
}
void tell_guesses()
{
    std::string ids[2];
    bool tell[2];
    {
        tt::SysvScopedLock lk(be.lock);
        for (int f = 0; f < 2; f++) {
            tell[f] = be.guess[f] && be.def[f] != be.told[f];
            be.guess[f] = false;
            if (!tell[f]) continue;
            be.told[f] = be.def[f];
            if (be.def[f]) {
                if (tt::try_str_reserve(ids[f], be.def[f]->id.size()))
                    ids[f].assign(be.def[f]->id);
                else
                    tell[f] = false;
            }
        }
    }
    for (int f = 0; f < 2; f++) if (tell[f]) post_device_event(2, ids[f], 0, f);
}

const char *app_name()
{
    return tt_main_module && tt_main_module->name[0] ? tt_main_module->name : "Titania";
}

void sync_endpoint_registry(bool only_if_dirty = false);
pthread_mutex_t g_reg_sync_mu = PTHREAD_MUTEX_INITIALIZER;
__thread bool g_reg_sync_busy;
bool g_reg_sync_dirty;
bool g_reg_sync_queued;

void schedule_endpoint_registry_sync()
{
    __atomic_store_n(&g_reg_sync_dirty, true, __ATOMIC_SEQ_CST);
    if (__atomic_exchange_n(&g_reg_sync_queued, true, __ATOMIC_SEQ_CST)) return;
    auto job = []() {
        for (;;) {
            sync_endpoint_registry(true);
            __atomic_store_n(&g_reg_sync_queued, false, __ATOMIC_SEQ_CST);
            if (!__atomic_load_n(&g_reg_sync_dirty, __ATOMIC_SEQ_CST)) break;
            if (__atomic_exchange_n(&g_reg_sync_queued, true, __ATOMIC_SEQ_CST)) break;
        }
    };
    if (notify_post(job)) return;
    __atomic_store_n(&g_reg_sync_queued, false, __ATOMIC_SEQ_CST);
    /* No notification client has started notify_main yet (do not call notify_start() here or
     * notify_guess() would arm spurious default-fallback timers before anyone listens): flush
     * synchronously on TEB-bearing threads, and keep g_reg_sync_dirty set on TEB-less backend
     * threads so tt_audio_ensure_mmdevices_registry() refreshes on the next TEB-bearing call. */
    if (tt_thread_has_teb()) sync_endpoint_registry(true);
}
void flush_dirty_endpoint_registry()
{
    if (__atomic_load_n(&g_reg_sync_dirty, __ATOMIC_SEQ_CST))
        schedule_endpoint_registry_sync();
}

} // namespace

/* ---- hooks called by the backends (their native threads) */
DWORD be_default_mask(unsigned ch) { return default_mask(ch); }

void be_device_update(int flow, const char *name, const char *desc, uint32_t index, unsigned rate, unsigned channels, DWORD mask,
                      const Volume *volp, int mute_state)
{
    unsigned ch = channels > 8 ? 8 : channels ? channels : 2;
    const char *desc_s = desc && *desc ? desc : name;
    const size_t name_len = strlen(name), desc_len = strlen(desc_s);
    Device *d = nullptr;
    bool added = false, revived = false, tell = false, have_id = false, fmt_changed = false;
    std::string def_id, id;
    bool do_reg_sync = false;
    Device *new_def = nullptr, *stand_in = nullptr;
    {
        tt::SysvScopedLock lk(be.lock);
        for (Device *x : be.devs[flow]) if (x->name == name) d = x;
        bool desc_changed = false;
        if (!d) {
            if (!tt::try_vec_grow(be.devs[flow], be.devs[flow].size() + 1u)) return;
            d = new (std::nothrow) Device();
            if (!d) return;
            const char *pfx = flow == eRender ? "render:" : "capture:";
            char guid_buf[40], id_buf[64];
            tt_guid_format_a(hash_guid_parts(pfx, strlen(pfx), name, name_len), guid_buf, sizeof guid_buf, true, true);
            const size_t guid_len = strlen(guid_buf);
            const char *id_pfx = flow == eRender ? "{0.0.0.00000000}." : "{0.0.1.00000000}.";
            const size_t id_pfx_len = 17;
            const size_t id_len = id_pfx_len + guid_len;
            memcpy(id_buf, id_pfx, id_pfx_len);
            memcpy(id_buf + id_pfx_len, guid_buf, guid_len + 1);
            if (!tt::try_str_reserve(d->name, name_len) ||
                !tt::try_str_reserve(d->guid, guid_len) ||
                !tt::try_str_reserve(d->id, id_len) ||
                !tt::try_str_reserve(d->desc, desc_len)) {
                delete d;
                return;
            }
            d->flow = flow;
            d->name.assign(name, name_len);
            d->guid.assign(guid_buf, guid_len);
            d->container_guid = hash_guid_parts("container:", 10, name, name_len);
            d->id.assign(id_buf, id_len);
            d->desc.assign(desc_s, desc_len);
            /* Default to unity volume across all channels so fixed-volume PipeWire nodes (e.g. NOS USB DACs
             * without SPA_PROP_channelVolumes) never report GetChannelCount() == 0. */
            d->vol.channels = ch;
            for (unsigned i = 0; i < ch; i++) d->vol.v[i] = tt_audio_be::VOL_NORM;
            d->mute = false;
            be.devs[flow].push_back(d);
            added = be.ready;
        } else {
            if (__atomic_load_n(&d->state, __ATOMIC_RELAXED) != DEVICE_STATE_ACTIVE) {
                __atomic_store_n(&d->state, (DWORD)DEVICE_STATE_ACTIVE, __ATOMIC_RELEASE);
                revived = true;
            }
            if (d->desc.size() != desc_len || memcmp(d->desc.data(), desc_s, desc_len) != 0) {
                if (tt::try_str_reserve(d->desc, desc_len)) {
                    desc_changed = be.ready;
                    d->desc.assign(desc_s, desc_len);
                }
            }
        }
        d->index = index;
        unsigned old_rate = d->rate, old_ch = d->channels;
        DWORD old_mask = d->mask;
        if (rate) __atomic_store_n(&d->rate, rate, __ATOMIC_RELEASE);
        DWORD new_mask = mask && (unsigned)__builtin_popcount(mask) == ch ? mask : default_mask(ch);
        __atomic_store_n(&d->channels, ch, __ATOMIC_RELEASE);
        __atomic_store_n(&d->mask, new_mask, __ATOMIC_RELEASE);
        /* the engine format changed (the sink now runs at another rate): apps that cache the mix format re-query */
        fmt_changed = !added && be.ready && (d->rate != old_rate || d->channels != old_ch || d->mask != old_mask);
        if (added || revived) {
            /* the first sink of the server ends the stand-in endpoint: its name would only play silence from now on */
            if (flow == eRender && *name && be.impl && be.impl->online())
                for (Device *x : be.devs[flow]) if (x->name.empty() && __atomic_load_n(&x->state, __ATOMIC_RELAXED) == DEVICE_STATE_ACTIVE) stand_in = x;
            if (stand_in) {
                stand_in_follows_default(stand_in);   /* before the state: see AudioClient::gone */
                __atomic_store_n(&stand_in->state, (DWORD)DEVICE_STATE_NOTPRESENT, __ATOMIC_RELEASE);
            }
            pick_defaults_locked();
            tell = tell_default_locked(flow);
            if (be.def[flow]) {
                new_def = be.def[flow];
                if (tell) {
                    if (tt::try_str_reserve(def_id, be.def[flow]->id.size()))
                        def_id.assign(be.def[flow]->id);
                    else
                        tell = false;
                }
            }
        }
        if ((added || revived || fmt_changed) && tt::try_str_reserve(id, d->id.size())) {
            id.assign(d->id);
            have_id = true;
        }
        do_reg_sync = be.ready && (added || revived || stand_in != nullptr || desc_changed);
    }
    bool changed = false;
    bool have_vol = volp && volp->channels > 0;
    if (have_vol || mute_state >= 0) {
        tt::SysvScopedLock lk(be.vlock);
        if (!have_vol && !d->vol_reported && d->vol.channels != ch) {
            d->vol.channels = ch;
            for (unsigned i = 0; i < ch; i++) d->vol.v[i] = tt_audio_be::VOL_NORM;
        }
        Volume vol = have_vol ? *volp : d->vol;
        bool mute = mute_state >= 0 ? (mute_state != 0) : d->mute;
        if (have_vol) d->vol_reported = true;
        bool stale = false;
        if (d->want_until) {
            /* the node has the request (perhaps rounded): change() may send the next one */
            if (!d->answered && (d->pre_is_mute ? d->pre_mute != mute : !tt_audio_be::vol_equal(d->pre_vol, vol, 1))) { d->answered = true; pthread_cond_broadcast(&be.vcond); }
            if (tt_audio_be::vol_equal(d->want_vol, vol, 1) && d->want_mute == mute) { d->want_until = 0; d->srv_pending = false; pthread_cond_broadcast(&be.vcond); }   /* our request arrived */
            else if (now_100ns() < d->want_until) { stale = true; d->srv_vol = vol; d->srv_mute = mute; d->srv_pending = true; }
            else d->want_until = 0;
        }
        changed = !stale && (!tt_audio_be::vol_equal(d->vol, vol) || d->mute != mute);
        if (!stale) { d->vol = vol; d->mute = mute; }
    } else {
        tt::SysvScopedLock lk(be.vlock);
        if (!d->vol_reported && d->vol.channels != ch) {
            d->vol.channels = ch;
            for (unsigned i = 0; i < ch; i++) d->vol.v[i] = tt_audio_be::VOL_NORM;
        }
    }
    if (added && have_id) post_device_event(0, id, DEVICE_STATE_ACTIVE, flow);
    if (revived && have_id) post_device_event(1, id, DEVICE_STATE_ACTIVE, flow);
    if (stand_in) post_device_event(1, stand_in->id, DEVICE_STATE_NOTPRESENT, flow);
    if (new_def) rebind_default_clients(flow, new_def);
    if (tell) post_device_event(2, def_id, 0, flow);
    if (fmt_changed && have_id) post_device_event(3, id, 0, flow);
    if (changed && be.ready && !added) post_volume_event(d, GUID_NULL_);
    if (do_reg_sync) schedule_endpoint_registry_sync();
}

void be_device_removed(int flow, uint32_t index)
{
    std::string id, def_id;
    bool tell = false, do_reg_sync = false;
    Device *removed_dev = nullptr, *new_def = nullptr;
    {
        tt::SysvScopedLock lk(be.lock);
        for (Device *d : be.devs[flow])
            if (d->index == index && __atomic_load_n(&d->state, __ATOMIC_RELAXED) == DEVICE_STATE_ACTIVE) {
                __atomic_store_n(&d->state, (DWORD)DEVICE_STATE_NOTPRESENT, __ATOMIC_RELEASE);
                d->index = 0xFFFFFFFF;
                if (tt::try_str_reserve(id, d->id.size())) id.assign(d->id);
                removed_dev = d;
            }
        if (removed_dev) {
            do_reg_sync = be.ready;
            pick_defaults_locked();
            tell = tell_default_locked(flow);
            if (be.def[flow]) {
                new_def = be.def[flow];
                if (tell) {
                    if (tt::try_str_reserve(def_id, be.def[flow]->id.size()))
                        def_id.assign(be.def[flow]->id);
                    else
                        tell = false;
                }
            }
        }
    }
    if (removed_dev) {
        wake_pinned_clients(removed_dev);
        if (new_def) rebind_default_clients(flow, new_def);
    }
    if (!id.empty()) post_device_event(1, id, DEVICE_STATE_NOTPRESENT, flow);
    if (tell) post_device_event(2, def_id, 0, flow);
    if (do_reg_sync) schedule_endpoint_registry_sync();
}

void be_defaults(const char *sink, const char *source)
{
    const size_t sink_len = sink ? strlen(sink) : 0;
    const size_t source_len = source ? strlen(source) : 0;
    std::string ids[2];
    Device *new_defs[2] = {};
    bool tell[2];
    {
        tt::SysvScopedLock lk(be.lock);
        if (sink && tt::try_str_reserve(be.default_name[eRender], sink_len)) be.default_name[eRender].assign(sink, sink_len);
        if (source && tt::try_str_reserve(be.default_name[eCapture], source_len)) be.default_name[eCapture].assign(source, source_len);
        pick_defaults_locked();
        for (int f = 0; f < 2; f++) {
            tell[f] = tell_default_locked(f);
            if (be.def[f]) {
                new_defs[f] = be.def[f];
                if (tell[f]) {
                    if (tt::try_str_reserve(ids[f], be.def[f]->id.size()))
                        ids[f].assign(be.def[f]->id);
                    else
                        tell[f] = false;
                }
            }
        }
    }
    for (int f = 0; f < 2; f++) {
        if (new_defs[f]) rebind_default_clients(f, new_defs[f]);
        if (tell[f]) post_device_event(2, ids[f], 0, f);
    }
}

namespace {

/* Deterministic mock quantum backend for TITANIA_TEST_HOOKS=1 + TITANIA_TEST_AUDIO_MOCK=<q>
 * (tests/audio.c "quantum"): emulates PwStream's lock-free ring, RT quantum consumer, and futex
 * wait_event()/wake() so AudioClient::run() and release_buffer() can be tested across arbitrary
 * PipeWire quanta (256/512/768/1024/2048) without depending on host PipeWire settings.
 * With the virtual clock (hook 0x30001) there is no consumer thread: quanta and wait_event()'s deadlines come at their time on
 * a clock that only the test moves, and only while the stream's thread sleeps (virtual_step): the result does not depend on
 * how late the host wakes a thread. */
class MockAudioStream;
struct MockAudioStats {
    bool virt = false;
    MockAudioStream *virt_stream = nullptr;
    uint32_t quantum = 1024;
    uint32_t early_first_ms = 0;
    uint64_t total_underrun = 0;
    uint64_t first_underrun = 0;
    uint64_t steady_underrun = 0;
    uint64_t rt_quanta = 0;
    uint64_t total_written = 0;
    uint64_t total_taken = 0;     /* the program's frames that went to the device */
    uint32_t latency = 0;         /* of the streams opened from now on: frames until the device plays what it was given, */
    uint32_t per_mille = 1000;    /* and the device's clock against the system's */
    uint32_t last_writable = 0;
    uint32_t last_low_latency = 0;
    bool no_mic = false;      /* the microphone is gone: nothing more is recorded */
    bool refuse = false;      /* the server refuses every stream that is opened without waiting */
    uint32_t late_opens = 0;  /* streams asked for without waiting, */
    uint64_t late_time[8] = {};   /* and when (100 ns) */
    bool online = true;
} mock_audio;

class MockAudioStream final : public tt_audio_be::Stream {
public:
    bool capture_;
    unsigned block_, rate_;
    uint32_t period_, quantum_;
    std::vector<BYTE> ring_;
    uint32_t cap_;
    uint64_t w_ = 0, r_ = 0, drop_to_ = 0;
    uint32_t flush_seq_ = 0, flush_done_ = 0;
    uint32_t wake_seq_ = 0, rt_seq_ = 0, underrun_seq_ = 0, waiters_ = 0;
    bool rest_ = false;
    BYTE silence_;
    bool refused_ = false;
    bool is_invalidated() const override { return refused_; }
    pthread_mutex_t mu_;
    pthread_cond_t cv_;
    pthread_t th_;
    bool th_ok_ = false, quit_ = false, active_ = false;
    uint64_t start_gen_ = 0;
    const bool virt_ = mock_audio.virt;
    const uint32_t lat_ = mock_audio.latency, pm_ = mock_audio.per_mille;
    tt_audio_be::StreamClock clock_;
    uint64_t time() const { return virt_ ? (uint64_t)virtual_ns() / 100 : tt_host_boottime_100ns(); }
    /* mu_, times in ns: the clock (starts an hour ahead: what the stopped stream waits for on the real clock never comes),
     * the first quantum since the start, what the sleeping stream thread waits for */
    int64_t vnow_ = 0, first_q_ = 0, wait_dl_ = 0;
    uint64_t quanta_ = 0;
    bool asleep_ = false;

    MockAudioStream(bool capture, const tt_audio_be::StreamFormat &f, uint32_t period, uint32_t q)
        : capture_(capture), block_(f.block), rate_(f.rate), period_(period), quantum_(q ? q : 1024),
          silence_(f.fmt == tt_audio_be::FMT_U8 ? 0x80 : 0)
    {
        cap_ = 16384;
        while (cap_ < 262144u && ((uint64_t)cap_ < 8ULL * period_ || (uint64_t)cap_ < 4ULL * quantum_)) cap_ *= 2;
        ring_.assign((size_t)cap_ * block_, silence_);
        __atomic_store_n(&mock_audio.total_underrun, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&mock_audio.first_underrun, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&mock_audio.steady_underrun, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&mock_audio.rt_quanta, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&mock_audio.total_written, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&mock_audio.total_taken, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&mock_audio.last_writable, buffered_frames(period_), __ATOMIC_RELEASE);
        pthread_mutex_init(&mu_, nullptr);
        pthread_cond_init(&cv_, nullptr);
        if (virt_) {
            vnow_ = ((int64_t)tt_monotonic_100ns() + 3600 * 10000000LL) * 100;
            mock_audio.virt_stream = this;
            return;
        }
        th_ok_ = !pthread_create(&th_, nullptr, [](void *p) -> void * { ((MockAudioStream *)p)->rt_loop(); return nullptr; }, this);
    }
    void close() override
    {
        if (th_ok_) {
            {
                tt::SysvScopedLock l(mu_);
                quit_ = true;
                pthread_cond_signal(&cv_);
            }
            th_ok_ = false;
            pthread_join(th_, nullptr);
        }
    }
    ~MockAudioStream()
    {
        if (virt_) mock_audio.virt_stream = nullptr;
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&mu_);
    }
    static uint64_t ld(const uint64_t *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
    static void st(uint64_t *p, uint64_t v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }
    static struct timespec add_ns(struct timespec b, int64_t d)
    {
        int64_t ns = (int64_t)b.tv_nsec + d;
        b.tv_sec += (time_t)(ns / 1000000000LL);
        b.tv_nsec = (long)(ns % 1000000000LL);
        if (b.tv_nsec < 0) { b.tv_nsec += 1000000000L; b.tv_sec--; }
        return b;
    }
    void notify_waiter(bool from_rt)
    {
        if (from_rt && __atomic_load_n(&rest_, __ATOMIC_RELAXED)) return;
        if (virt_) {
            auto finish = [&]() {
                if (from_rt) __atomic_add_fetch(&rt_seq_, 1, __ATOMIC_RELEASE);
                __atomic_add_fetch(&wake_seq_, 1, __ATOMIC_SEQ_CST);
                asleep_ = false;
                pthread_cond_broadcast(&cv_);
            };
            if (!from_rt) { tt::ScopedLock l(mu_); finish(); }   /* (a quantum comes from virtual_step) */
            else finish();
            return;
        }
        if (from_rt) __atomic_add_fetch(&rt_seq_, 1, __ATOMIC_RELEASE);
        __atomic_add_fetch(&wake_seq_, 1, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&waiters_, __ATOMIC_SEQ_CST) != 0)
            tt_futex_wake(&wake_seq_, INT_MAX);
    }
    bool settled()   /* mu_ held: the stream's thread sleeps in wait_event and has seen everything */
    {
        struct timespec end;
        clock_gettime(CLOCK_MONOTONIC, &end);
        end.tv_sec += 5;
        while (!asleep_) if (pthread_cond_clockwait(&cv_, &mu_, CLOCK_MONOTONIC, &end) == ETIMEDOUT) return false;
        return true;
    }
    /* moves the virtual clock to the next quantum or deadline, by max_ns at most, and returns when the stream's thread sleeps again */
    bool virtual_step(int64_t max_ns)
    {
        tt::SysvScopedLock l(mu_);
        bool ok = settled();
        if (ok && max_ns) {
            int64_t t = std::min(vnow_ + max_ns, wait_dl_), q = first_q_ + (int64_t)(quanta_ * quantum_ * 1000000000ULL / rate_ * 1000 / pm_);
            if (active_ && q < t) t = q;
            __atomic_store_n(&vnow_, t, __ATOMIC_RELAXED);
            if (active_ && q == t) process_quantum(quanta_++);
            asleep_ = false;
            pthread_cond_broadcast(&cv_);
            ok = settled();
        }
        return ok;
    }
    /* a stopped stream gets one more quantum (the server pauses it a little later), then the clock goes on */
    void late_quantum(int64_t ns)
    {
        tt::SysvScopedLock l(mu_);
        process_quantum(quanta_++);
        __atomic_store_n(&vnow_, vnow_ + ns, __ATOMIC_RELAXED);
    }
    int64_t virtual_ns() const { return __atomic_load_n(&vnow_, __ATOMIC_RELAXED); }
    void now(struct timespec *t) const override
    {
        if (!virt_) { Stream::now(t); return; }
        int64_t v = virtual_ns();
        t->tv_sec = (time_t)(v / 1000000000LL);
        t->tv_nsec = (long)(v % 1000000000LL);
    }
    void rt_loop()
    {
        uint64_t rate_hz = rate_ ? rate_ : 48000;
        uint64_t q_num = (uint64_t)quantum_ * 1000000000ULL;
        int64_t q_ns = (int64_t)(q_num / rate_hz);
        uint64_t q_rem = q_num % rate_hz;
        uint64_t rem_acc = 0, seen_gen = 0, run_quanta = 0;
        struct timespec next = {};
        for (;;) {
            uint64_t qidx = 0;
            {
                tt::SysvScopedLock l(mu_);
                while (!quit_) {
                    if (!active_) {
                        pthread_cond_wait(&cv_, &mu_);
                        continue;
                    }
                    if (seen_gen != start_gen_) {
                        seen_gen = start_gen_;
                        run_quanta = 0;
                        rem_acc = 0;
                        clock_gettime(CLOCK_MONOTONIC, &next);
                        uint32_t early = __atomic_load_n(&mock_audio.early_first_ms, __ATOMIC_ACQUIRE);
                        next = add_ns(next, early ? (int64_t)early * 1000000LL : q_ns);
                    }
                    int r = pthread_cond_clockwait(&cv_, &mu_, CLOCK_MONOTONIC, &next);
                    if (quit_ || !active_ || seen_gen != start_gen_) continue;
                    if (r != ETIMEDOUT) continue;
                    int64_t step = q_ns;
                    rem_acc += q_rem;
                    if (rem_acc >= rate_hz) { rem_acc -= rate_hz; step++; }
                    next = add_ns(next, step);
                    qidx = run_quanta++;
                    break;
                }
                if (quit_) break;
            }
            process_quantum(qidx);
        }
    }
    void process_quantum(uint64_t idx)
    {
        uint32_t n = quantum_;
        if (capture_ && __atomic_load_n(&mock_audio.no_mic, __ATOMIC_ACQUIRE)) return;
        if (!capture_) {
            uint32_t fs = __atomic_load_n(&flush_seq_, __ATOMIC_ACQUIRE);
            if (fs != flush_done_) {
                uint64_t dt = ld(&drop_to_);
                if (dt > r_) st(&r_, dt);
                flush_done_ = fs;
            }
            uint64_t r = r_, avail = ld(&w_) - r;
            uint32_t k = avail < n ? (uint32_t)avail : n;
            uint32_t und = n - k;
            st(&r_, r + k);
            clock_.gave(r, k, n, lat_, time());
            __atomic_add_fetch(&mock_audio.total_taken, k, __ATOMIC_RELEASE);
            if (und) {
                __atomic_add_fetch(&underrun_seq_, 1, __ATOMIC_RELEASE);
                __atomic_add_fetch(&mock_audio.total_underrun, und, __ATOMIC_RELEASE);
                if (idx == 0) __atomic_add_fetch(&mock_audio.first_underrun, und, __ATOMIC_RELEASE);
                else __atomic_add_fetch(&mock_audio.steady_underrun, und, __ATOMIC_RELEASE);
            }
        } else {
            uint64_t w = w_, freef = cap_ - (w - ld(&r_));
            uint32_t k = n < freef ? n : (uint32_t)freef;
            st(&w_, w + k);
            clock_.got(w + k, time());
        }
        __atomic_add_fetch(&mock_audio.rt_quanta, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&mock_audio.last_writable, writable(), __ATOMIC_RELEASE);
        notify_waiter(true);
    }
    void set_active(bool on) override
    {
        tt::SysvScopedLock l(mu_);
        if (on) clock_.start(time());
        if (on && !active_) {
            start_gen_++;
            uint32_t early = __atomic_load_n(&mock_audio.early_first_ms, __ATOMIC_ACQUIRE);
            first_q_ = vnow_ + (early ? early * 1000000LL : quantum_ * 1000000000LL / rate_);
            quanta_ = 0;
        }
        active_ = on;
        pthread_cond_signal(&cv_);
    }
    void flush() override
    {
        if (capture_) { st(&r_, ld(&w_)); return; }
        st(&drop_to_, ld(&w_));
        __atomic_add_fetch(&flush_seq_, 1, __ATOMIC_ACQ_REL);
    }
    uint32_t WINAPI TT_NOSP buffered_frames(uint32_t period) override
    {
        uint32_t q = __atomic_load_n(&quantum_, __ATOMIC_RELAXED);
        return period + (q > period ? q : period);
    }
    uint32_t queued_frames() const override
    {
        uint64_t w = ld(&w_), r = ld(&r_), dt = ld(&drop_to_);
        uint64_t eff_r = dt > r ? dt : r;
        return w > eff_r ? (uint32_t)(w - eff_r) : 0;
    }
    uint32_t underrun_seq() const override { return __atomic_load_n(&underrun_seq_, __ATOMIC_ACQUIRE); }
    uint32_t WINAPI TT_NOSP writable() override
    {
        uint32_t q = __atomic_load_n(&quantum_, __ATOMIC_RELAXED);
        uint64_t target = (uint64_t)period_ + (q > period_ ? q : period_);
        if (target > cap_) target = cap_;
        uint64_t w = ld(&w_), r = ld(&r_), dt = ld(&drop_to_);
        uint64_t eff_r = dt > r ? dt : r;
        uint64_t fill = w > eff_r ? w - eff_r : 0;
        uint64_t want = fill >= target ? 0 : target - fill;
        uint64_t phys_used = w > r ? w - r : 0;
        uint64_t phys_free = cap_ > phys_used ? cap_ - phys_used : 0;
        if (want > phys_free) want = phys_free;
        return (uint32_t)want;
    }
    void write(const void *data, uint32_t frames) override
    {
        uint64_t w = w_, freef = cap_ - (w - ld(&r_));
        if (frames > freef) frames = (uint32_t)freef;
        uint32_t mask = cap_ - 1;
        for (uint32_t done = 0; done < frames;) {
            uint32_t at = (uint32_t)(w + done) & mask, run = cap_ - at < frames - done ? cap_ - at : frames - done;
            memcpy(ring_.data() + (size_t)at * block_, (const BYTE *)data + (size_t)done * block_, (size_t)run * block_);
            done += run;
        }
        st(&w_, w + frames);
        __atomic_add_fetch(&mock_audio.total_written, frames, __ATOMIC_RELEASE);
        __atomic_store_n(&mock_audio.last_writable, writable(), __ATOMIC_RELEASE);
    }
    uint32_t read(void *data, uint32_t max) override
    {
        uint64_t r = r_, avail = ld(&w_) - r;
        uint32_t k = avail < max ? (uint32_t)avail : max;
        if (k) memset(data, silence_, (size_t)k * block_);
        st(&r_, r + k);
        return k;
    }
    WINAPI __attribute__((noinline, cold)) uint64_t heard_virt_ms() { return clock_.heard(time(), rate_, quantum_); }
    uint64_t WINAPI TT_NOSP heard(uint64_t now) override
    {
        if (__builtin_expect(virt_, 0)) return heard_virt_ms();
        return clock_.heard(now, rate_, quantum_);
    }
    uint64_t TT_NOSP total_frames(uint64_t *time) override { return clock_.total_since_start(time); }
    uint64_t TT_NOSP read_time() override
    {
        uint64_t t, n = clock_.total(&t);
        return t + (int64_t)(r_ - n) * 10000000 / (int)rate_;
    }
    uint64_t latency_frames() override { return lat_ ? lat_ : quantum_; }
    uint32_t quantum_frames() override { return __atomic_load_n(&quantum_, __ATOMIC_RELAXED); }
    uint32_t wake_seq() const override { return __atomic_load_n(&wake_seq_, __ATOMIC_ACQUIRE); }
    WINAPI __attribute__((noinline, cold)) void wake_slow_ms() { notify_waiter(false); }
    void WINAPI TT_NOSP wake() override
    {
        if (__builtin_expect(virt_, 0)) { wake_slow_ms(); return; }
        __atomic_add_fetch(&wake_seq_, 1, __ATOMIC_SEQ_CST);
        if (__builtin_expect(__atomic_load_n(&waiters_, __ATOMIC_SEQ_CST) != 0, 0)) wake_slow_ms();
    }
    void rest(bool on) override { __atomic_store_n(&rest_, on, __ATOMIC_RELAXED); }
    int wait_event(uint32_t &last_rt_seq, uint32_t expected_wseq, const struct timespec *abs_mono) override
    {
        if (virt_) {
            tt::SysvScopedLock l(mu_);
            for (wait_dl_ = abs_mono->tv_sec * 1000000000LL + abs_mono->tv_nsec;; pthread_cond_wait(&cv_, &mu_)) {
                asleep_ = false;
                if (rt_seq_ != last_rt_seq) { last_rt_seq = rt_seq_; return 1; }
                if (wake_seq_ != expected_wseq) return -1;
                if (vnow_ >= wait_dl_) return 0;
                asleep_ = true;
                pthread_cond_broadcast(&cv_);
            }
        }
        uint32_t rt = __atomic_load_n(&rt_seq_, __ATOMIC_ACQUIRE);
        if (rt != last_rt_seq) { last_rt_seq = rt; return 1; }
        if (__atomic_load_n(&wake_seq_, __ATOMIC_ACQUIRE) != expected_wseq) return -1;
        __atomic_add_fetch(&waiters_, 1, __ATOMIC_SEQ_CST);
        rt = __atomic_load_n(&rt_seq_, __ATOMIC_SEQ_CST);
        if (rt != last_rt_seq) { __atomic_sub_fetch(&waiters_, 1, __ATOMIC_RELEASE); last_rt_seq = rt; return 1; }
        if (__atomic_load_n(&wake_seq_, __ATOMIC_SEQ_CST) != expected_wseq) { __atomic_sub_fetch(&waiters_, 1, __ATOMIC_RELEASE); return -1; }
#ifdef SYS_futex_time64
        long nr = sizeof(abs_mono->tv_sec) > sizeof(long) ? SYS_futex_time64 : SYS_futex;
#else
        long nr = SYS_futex;
#endif
        long r = syscall(nr, &wake_seq_, FUTEX_WAIT_BITSET_PRIVATE, expected_wseq, abs_mono, nullptr, FUTEX_BITSET_MATCH_ANY);
        int err = r < 0 ? errno : 0;
        __atomic_sub_fetch(&waiters_, 1, __ATOMIC_RELEASE);
        rt = __atomic_load_n(&rt_seq_, __ATOMIC_ACQUIRE);
        if (rt != last_rt_seq) { last_rt_seq = rt; return 1; }
        if (r < 0 && (err == ETIMEDOUT || err == EINVAL)) return 0;
        return -1;
    }
};

class MockAudioBackend final : public tt_audio_be::Backend {
    bool offline_ = false;
public:
    explicit MockAudioBackend(uint32_t q)
    {
        name = "mock-quantum";
        offline_ = getenv("TITANIA_TEST_AUDIO_MOCK_OFFLINE") != nullptr;
        __atomic_store_n(&mock_audio.online, !offline_, __ATOMIC_RELEASE);
        if (q >= 64 && q <= 16384) __atomic_store_n(&mock_audio.quantum, q, __ATOMIC_RELEASE);
    }
    bool keeps_trying() const override { return offline_; }
    bool online() const override { return __atomic_load_n(&mock_audio.online, __ATOMIC_ACQUIRE); }
    bool init() override
    {
        if (offline_) return false;
        tt_audio_be::Volume v = {};
        v.channels = 2; v.v[0] = v.v[1] = tt_audio_be::VOL_NORM;
        if (!getenv("TITANIA_TEST_AUDIO_MOCK_LATE")) {   /* else the first sink comes with hook 5 */
            be_device_update(0, "mock_sink", "Titania Mock Quantum Sink", 1, 48000, 2, 0x3, &v, 0);
            be_defaults("mock_sink", nullptr);
        }
        if (getenv("TITANIA_TEST_AUDIO_MOCK_MIC")) {
            be_device_update(1, "mock_source", "Titania Mock Microphone", 2, 48000, 2, 0x3, &v, 0);
            be_defaults(nullptr, "mock_source");
        }
        return true;
    }
    tt_audio_be::Stream *open(const std::string &, int flow, bool, bool loopback, const tt_audio_be::StreamFormat &f,
                              uint32_t period_frames, const char *, bool low_latency, bool wait) override
    {
        if (!wait) {
            uint32_t n = __atomic_load_n(&mock_audio.late_opens, __ATOMIC_ACQUIRE);
            if (n < 8) __atomic_store_n(&mock_audio.late_time[n], now_100ns(), __ATOMIC_RELEASE);
            if (__atomic_add_fetch(&mock_audio.late_opens, 1, __ATOMIC_ACQ_REL) == 1) return nullptr;   /* the sink is told, the connection is not complete */
        }
        __atomic_store_n(&mock_audio.last_low_latency, low_latency ? 1u : 0u, __ATOMIC_RELEASE);
        uint32_t q = __atomic_load_n(&mock_audio.quantum, __ATOMIC_ACQUIRE);
        auto *s = new (std::nothrow) MockAudioStream(loopback || flow == 1, f, period_frames, q);
        if (!s) return nullptr;
        s->refused_ = !wait && __atomic_load_n(&mock_audio.refuse, __ATOMIC_ACQUIRE);
        if (s->refused_) __atomic_store_n(&s->invalidated_flag_, true, __ATOMIC_RELEASE);
        return s;
    }
    void set_volume(const std::string &, int, const tt_audio_be::Volume &) override {}
    void set_mute(const std::string &, int, bool) override {}
};

/* PipeWire, else the null endpoint: without a reachable server or a sink (or with TITANIA_AUDIO=null) the
 * program still runs, on one silent real-time render endpoint and no capture endpoints. The backend goes on
 * looking for the server; the first sink that comes takes the null endpoint's place (be_device_update). */
void backend_init()
{
    if (__atomic_load_n(&be.inited, __ATOMIC_ACQUIRE)) return;
    tt::UnwindLock ilk(be.init_lock);
    if (be.inited) return;
    const char *hooks = getenv("TITANIA_TEST_HOOKS");
    const char *mock_env = (hooks && !strcmp(hooks, "1")) ? getenv("TITANIA_TEST_AUDIO_MOCK") : nullptr;
    const char *mode = getenv("TITANIA_AUDIO");
    bool want_pw = !mode || strcmp(mode, "null");
    if (mode && *mode && want_pw) tt_log("audio: unknown TITANIA_AUDIO=%s (only \"null\"); using PipeWire\n", mode);
    tt_audio_be::Backend *b = nullptr;
    bool ok = true;
    if (mock_env && *mock_env) {
        b = new (std::nothrow) MockAudioBackend((uint32_t)atoi(mock_env));
        ok = b && b->init();
    } else if (!want_pw) {
        ok = false;
    } else if (!(b = tt_audio_be::make_pipewire_backend())) {
        ok = false;
        tt_log("audio: out of memory allocating PipeWire backend; using the null endpoint\n");
    } else if (!(ok = b->init())) {
        tt_log("audio: %s; using the null endpoint\n", b->fail ? b->fail : "no PipeWire server reachable");
        if (!b->keeps_trying()) { delete b; b = nullptr; }
    }
    {
        tt::SysvScopedLock lk(be.lock);
        be.impl = b;
        be.ok = ok;
        pick_defaults_locked();
        if (!be.def[eRender]) {
            Device *d = new (std::nothrow) Device();
            if (d) {
                static const char kNullDesc[] = "Speakers (High Definition Audio Device)";   /* a Windows-style name (bug: "Titania Null Output") */
                static const char kRenderIdPfx[] = "{0.0.0.00000000}.";
                char guid_buf[40], id_buf[64];
                tt_guid_format_a(hash_guid_parts("render:", 7, "", 0), guid_buf, sizeof guid_buf, true, true);
                const size_t desc_len = sizeof(kNullDesc) - 1;
                const size_t guid_len = strlen(guid_buf);
                const size_t id_pfx_len = sizeof(kRenderIdPfx) - 1;
                const size_t id_len = id_pfx_len + guid_len;
                memcpy(id_buf, kRenderIdPfx, id_pfx_len);
                memcpy(id_buf + id_pfx_len, guid_buf, guid_len + 1);
                if (tt::try_str_reserve(d->desc, desc_len) &&
                    tt::try_str_reserve(d->guid, guid_len) &&
                    tt::try_str_reserve(d->id, id_len) &&
                    tt::try_vec_grow(be.devs[eRender], be.devs[eRender].size() + 1u)) {
                    d->desc.assign(kNullDesc, desc_len);
                    d->guid.assign(guid_buf, guid_len);
                    d->container_guid = hash_guid_parts("container:null", 14, "", 0);
                    d->id.assign(id_buf, id_len);
                    d->vol.channels = 2; d->vol.v[0] = d->vol.v[1] = tt_audio_be::VOL_NORM;
                    be.devs[eRender].push_back(d);
                } else {
                    delete d;
                }
            }
        }
        pick_defaults_locked();
        for (int f = 0; f < 2; f++) be.told[f] = be.def[f];
        be.ready = true;
        TT_TRACE("audio: %s backend, %zu render, %zu capture endpoint(s); default '%s'\n", (ok && b) ? b->name : "null", be.devs[eRender].size(),
               be.devs[eCapture].size(), be.def[eRender] ? be.def[eRender]->desc.c_str() : "-");
    }
    __atomic_store_n(&be.inited, true, __ATOMIC_RELEASE);
}
} // namespace

/* test hook (TITANIA_TEST_HOOKS=1, tests/xaudio2.c, tests/audio.c, mmdevapi!TitaniaAudioTest):
 * 1 removes the default render endpoint as if the server reported it gone (an unplug),
 * 2 brings that endpoint back,
 * 4 injects a fatal PipeWire core_error(-EPIPE) to exercise daemon-restart fault recovery,
 * 5 a headset comes and is the default, 6 another sink is the default again, 7 the headset goes, 8 its rate changes,
 * 9 two sinks more, 22 the server names the second of them the default, 20 that one goes, 19 the mock's microphone goes, 25 it is back,
 * 23 how many streams the mock was asked for without waiting (the first gets none), 0x50000+n when (100 ns, n: 0 to 7), 24 it refuses them from now on,
 * 21 the next thread of a stream or of the callbacks cannot be started,
 * 10..15 / 0x10000+q / 0x20000+ms: query/configure mock quantum backend stats;
 * 18 every open stream is lost, those on the default devices too, as by a restart of the server (the devices are still there);
 * 0x60000+frames: the latency, 0x70000+per mille: the speed of the device of the mock's streams opened from now on; 26 the frames it was given;
 * 0x80000+us: the stopped stream with the virtual clock gets one more quantum, then the clock goes on by us;
 * 0x30000+on: the mock's streams opened from now on have the virtual clock; 17 its time in ns; 0x40000+us: the stream's
 *   thread finishes what it has to do, then the clock goes on to the next thing due, by us at most (0: stands), and that is done too;
 * 0 done, -1 nothing to do, -3 without test hooks */
WINAPI int64_t tt_TitaniaAudioTest(int what)
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || strcmp(h, "1")) return -3;
    if (what == 10) return (int64_t)__atomic_load_n(&mock_audio.total_underrun, __ATOMIC_ACQUIRE);
    if (what == 11) return (int64_t)__atomic_load_n(&mock_audio.first_underrun, __ATOMIC_ACQUIRE);
    if (what == 12) return (int64_t)__atomic_load_n(&mock_audio.steady_underrun, __ATOMIC_ACQUIRE);
    if (what == 13) return (int64_t)__atomic_load_n(&mock_audio.rt_quanta, __ATOMIC_ACQUIRE);
    if (what == 14) return (int64_t)__atomic_load_n(&mock_audio.total_written, __ATOMIC_ACQUIRE);
    if (what == 15) return (int64_t)__atomic_load_n(&mock_audio.last_writable, __ATOMIC_ACQUIRE);
    if (what == 16) return (int64_t)__atomic_load_n(&mock_audio.last_low_latency, __ATOMIC_ACQUIRE);
    if (what >= 0x10000 && what < 0x20000) {
        uint32_t q = (uint32_t)(what & 0xFFFF);
        if (q < 64 || q > 16384) return -1;
        __atomic_store_n(&mock_audio.quantum, q, __ATOMIC_RELEASE);
        return 0;
    }
    if (what >= 0x20000 && what < 0x30000) {
        __atomic_store_n(&mock_audio.early_first_ms, (uint32_t)(what & 0xFFFF), __ATOMIC_RELEASE);
        return 0;
    }
    if (what == 26) return (int64_t)__atomic_load_n(&mock_audio.total_taken, __ATOMIC_ACQUIRE);
    if (what >= 0x60000 && what < 0x70000) { mock_audio.latency = what & 0xFFFF; return 0; }
    if (what >= 0x70000 && what < 0x80000) { mock_audio.per_mille = what & 0xFFFF; return 0; }
    if (what >= 0x80000 && what < 0x90000) { if (!mock_audio.virt_stream) return -1; mock_audio.virt_stream->late_quantum((what & 0xFFFF) * 1000LL); return 0; }
    if (what == 18) { lose_all_clients(); return 0; }
    if (what == 17) return mock_audio.virt_stream ? mock_audio.virt_stream->virtual_ns() : -1;
    if (what >= 0x30000 && what < 0x40000) { mock_audio.virt = what & 1; return 0; }
    if (what >= 0x40000 && what < 0x50000) return mock_audio.virt_stream && mock_audio.virt_stream->virtual_step((what & 0xFFFF) * 1000LL) ? 0 : -1;
    if (what == 4) {
        backend_init();
        return (be.impl && be.impl->simulate_disconnect()) ? 0 : -1;
    }
    if (what == 5) {
        backend_init();
        tt_audio_be::Volume v = { 2, { tt_audio_be::VOL_NORM, tt_audio_be::VOL_NORM } };
        be_device_update(eRender, "titania_hotplug_sink", "Titania Hotplug Headset (USB Audio)", 9001, 48000, 2, 0x3, &v, 0);
        be_defaults("titania_hotplug_sink", nullptr);
        return 0;
    }
    if (what == 6) {
        backend_init();
        std::string primary;
        {
            tt::SysvScopedLock lk(be.lock);
            for (Device *x : be.devs[eRender]) {
                if (x->name != "titania_hotplug_sink" && __atomic_load_n(&x->state, __ATOMIC_ACQUIRE) == DEVICE_STATE_ACTIVE) {
                    primary = x->name;
                    break;
                }
            }
        }
        be_defaults(primary.c_str(), nullptr);
        return 0;
    }
    if (what == 7) {
        backend_init();
        be_device_removed(eRender, 9001);
        return 0;
    }
    if (what == 8) {
        backend_init();
        be_device_update(eRender, "titania_hotplug_sink", "Titania Hotplug Headset (USB Audio)", 9001, 96000, 2, 0x3, nullptr, -1);
        return 0;
    }
    if (what == 27) {
        backend_init();
        be_device_update(eRender, "titania_hotplug_sink", "Titania Hotplug Headset (USB Audio)", 9001, 192000, 2, 0x3, nullptr, -1);
        return 0;
    }
    if (what == 28 || what == 29) {
        /* Dispatch hotplug/unplug from a real TEB-less pthread (matching pw_thread_loop) to exercise NH-34/NH-38. */
        backend_init();
        pthread_t th;
        auto fn = what == 28
            ? +[](void *) -> void * {
                __atomic_store_n(&mock_audio.online, true, __ATOMIC_RELEASE);
                tt_audio_be::Volume v = { 2, { tt_audio_be::VOL_NORM, tt_audio_be::VOL_NORM } };
                be_device_update(eRender, "titania_hotplug_sink", "Titania Hotplug Headset (USB Audio)", 9001, 48000, 2, 0x3, &v, 0);
                be_defaults("titania_hotplug_sink", nullptr);
                return nullptr;
            }
            : +[](void *) -> void * {
                be_device_removed(eRender, 9001);
                return nullptr;
            };
        if (pthread_create(&th, nullptr, fn, nullptr) != 0) return -1;
        pthread_join(th, nullptr);
        return 0;
    }
    if (what == 9) {
        backend_init();
        be_device_update(eRender, "titania_second_sink", "Titania Second Sink", 9002, 48000, 2, 0x3, nullptr, -1);
        be_device_update(eRender, "titania_third_sink", "Titania Third Sink", 9003, 48000, 2, 0x3, nullptr, -1);
        return 0;
    }
    if (what == 22) { be_defaults("titania_third_sink", nullptr); return 0; }
    if (what == 19) {
        __atomic_store_n(&mock_audio.no_mic, true, __ATOMIC_RELEASE);
        be_device_removed(eCapture, 2);
        return 0;
    }
    if (what == 23) return __atomic_load_n(&mock_audio.late_opens, __ATOMIC_ACQUIRE);
    if (what >= 0x50000 && what < 0x50008) return (int64_t)__atomic_load_n(&mock_audio.late_time[what - 0x50000], __ATOMIC_ACQUIRE);
    if (what == 24) { __atomic_store_n(&mock_audio.refuse, true, __ATOMIC_RELEASE); return 0; }
    if (what == 25) {
        __atomic_store_n(&mock_audio.no_mic, false, __ATOMIC_RELEASE);
        be_device_update(eCapture, "mock_source", "Titania Mock Microphone", 2, 48000, 2, 0x3, nullptr, -1);
        return 0;
    }
    if (what == 20) { be_device_removed(eRender, 9003); return 0; }
    if (what == 21) { __atomic_store_n(&test_no_thread, true, __ATOMIC_RELEASE); return 0; }
    if (what != 1 && what != 2) return -1;
    backend_init();
    static Device *unplugged;   /* the endpoint hook 1 removed (be.lock); Device objects are never freed */
    static uint32_t unplugged_index;
    Device *d = nullptr;
    std::string name, desc;
    uint32_t index = 0;
    unsigned rate = 0, ch = 0;
    DWORD mask = 0;
    {
        tt::SysvScopedLock lk(be.lock);
        d = what == 1 ? be.def[eRender] : unplugged;
        if (d) { name = d->name; desc = d->desc; rate = d->rate; ch = d->channels; mask = d->mask; }
        index = what == 1 ? (d ? d->index : 0) : unplugged_index;
        if (what == 1 && d) { unplugged = d; unplugged_index = index; }
    }
    if (!d) return -1;
    if (what == 1) be_device_removed(eRender, index);
    else {
        be_device_update(eRender, name.c_str(), desc.c_str(), index, rate, ch, mask, nullptr, -1);
        tt::SysvScopedLock lk(be.lock);
        pick_defaults_locked();
    }
    return 0;
}

namespace {

const WCHAR empty_w[] = { 0 };
bool vol_ok(float v) { return v >= 0.0f && v <= 1.0f; }

/* ------------------------------------------------------------------ sessions */
/* An audio session: the streams of this process on one endpoint that share a session GUID (GUID_NULL
 * and NULL mean the process's default session). Session volume is shared by all its streams.
 * Sessions live as long as the process, like on Windows; they are never freed. */
class AudioClient;
class SessionControl;
struct Session {
    Device *dev;
    GUID guid;
    LONG refs = 1;
    uint64_t last_used = 0;
    uint32_t vol_gen = 0;      /* seqlock: odd while updating mute/master/chvol under sess_lock */
    uint32_t master_bits = 0x3F800000u; /* atomic mirror of master (1.0f) */
    uint32_t chvol_bits[32];   /* atomic mirror of chvol[] */
    uint8_t mute_a = 0;        /* atomic mirror of mute */
    uint8_t chvol_nonunity = 0;
    float master = 1.0f, chvol[32];
    UINT32 channels = 2;
    bool mute = false;
    int state = AudioSessionStateInactive;
    std::u16string display, icon;
    GUID grouping = {};
    std::vector<AudioClient *> clients;                        /* guarded by sess_lock */
    std::vector<tt::ComBoxNode<IAudioSessionEvents> *> events;    /* guarded by sess_lock, raw boxed */
    Session() { for (unsigned i = 0; i < 32; i++) { chvol[i] = 1.0f; chvol_bits[i] = 0x3F800000u; } }
    void vol_publish_locked()
    {
        uint32_t g = __atomic_load_n(&vol_gen, __ATOMIC_RELAXED);
        __atomic_store_n(&vol_gen, g + 1u, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        uint32_t mb = 0; memcpy(&mb, &master, sizeof mb);
        __atomic_store_n(&master_bits, mb, __ATOMIC_RELAXED);
        __atomic_store_n(&mute_a, mute ? 1u : 0u, __ATOMIC_RELAXED);
        uint8_t nonunity = 0;
        for (unsigned i = 0; i < 32; i++) {
            uint32_t cb = 0; memcpy(&cb, &chvol[i], sizeof cb);
            __atomic_store_n(&chvol_bits[i], cb, __ATOMIC_RELAXED);
            if (chvol[i] != 1.0f) nonunity = 1;
        }
        __atomic_store_n(&chvol_nonunity, nonunity, __ATOMIC_RELAXED);
        __atomic_store_n(&vol_gen, g + 2u, __ATOMIC_RELEASE);
    }
};
[[gnu::noinline, gnu::cold]] void WINAPI session_destroy_cold(Session *s) { delete s; }
inline void session_addref(Session *s) { if (s) __atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL); }
inline void session_release(Session *s) { if (s && __atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0) session_destroy_cold(s); }
struct PlainSessionRef {
    Session *s;
    __attribute__((always_inline)) explicit PlainSessionRef(Session *p = nullptr) : s(p) {}
    __attribute__((always_inline)) ~PlainSessionRef() { session_release(s); }
    Session *operator->() const { return s; }
    operator Session *() const { return s; }
    PlainSessionRef(const PlainSessionRef &) = delete;
    PlainSessionRef &operator=(const PlainSessionRef &) = delete;
};
struct SessionRef {
    Session *s;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit SessionRef(Session *p = nullptr)
        : s(p), undo(p, [](void *q) { session_release(static_cast<Session *>(q)); }) {}
    __attribute__((always_inline)) ~SessionRef() { undo.end(); session_release(s); }
    Session *operator->() const { return s; }
    operator Session *() const { return s; }
    SessionRef(const SessionRef &) = delete;
    SessionRef &operator=(const SessionRef &) = delete;
};
pthread_mutex_t sess_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<Session *> sessions;
uint64_t sess_lru_seq = 0;
constexpr size_t MAX_CACHED_SESSIONS = 256;
/* Raw ComBoxNode* entries so process exit never runs COM Release() from a global destructor. */
std::vector<std::pair<Device *, tt::ComBoxNode<IAudioSessionNotification> *>> sess_cbs;
void notify_session_created(Device *d, Session *s);

/* Caller holds sess_lock. Returns addref'd Session*; caller releases evicted and fires notify_new off sess_lock. */
Session *session_get_locked(Device *d, const GUID &guid, std::vector<Session *> &evicted, bool &notify_new)
{
    notify_new = false;
    for (Session *s : sessions) {
        if (s->dev == d && s->guid == guid) {
            s->last_used = ++sess_lru_seq;
            session_addref(s);
            return s;
        }
    }
    Session *s = new (std::nothrow) Session();
    if (!s) return nullptr;
    s->dev = d; s->guid = guid;
    s->last_used = ++sess_lru_seq;
    s->refs = 2; /* one for sessions cache, one returned to caller */
    /* a session starts in a grouping of its own (Windows: a random GUID, never GUID_NULL) */
    if (!tt_getrandom_full(&s->grouping, sizeof s->grouping))
        s->grouping.d1 = (DWORD)getpid() ^ (DWORD)(uintptr_t)s;
    s->grouping.d3 = (WORD)((s->grouping.d3 & 0x0FFF) | 0x4000);   /* version 4 */
    if (!tt::try_vec_grow(sessions, sessions.size() + 1u)) { delete s; return nullptr; }
    sessions.push_back(s);
    for (const auto &p : sess_cbs) if (p.first == d) { notify_new = true; break; }
    /* Bound idle non-default sessions to prevent unbounded leaks under session-GUID churn. */
    if (sessions.size() > MAX_CACHED_SESSIONS) {
        size_t excess = sessions.size() - MAX_CACHED_SESSIONS;
        if (excess == 1) {
            size_t victim = sessions.size();
            uint64_t oldest = UINT64_MAX;
            for (size_t i = 0; i < sessions.size(); i++) {
                Session *cand = sessions[i];
                if (cand == s || cand->guid == GUID_NULL_) continue;
                if (!cand->clients.empty() || !cand->events.empty()) continue;
                if (__atomic_load_n(&cand->refs, __ATOMIC_ACQUIRE) != 1) continue;
                if (cand->last_used < oldest) { oldest = cand->last_used; victim = i; }
            }
            if (victim < sessions.size() && tt::try_vec_grow(evicted, evicted.size() + 1u)) {
                evicted.push_back(sessions[victim]);
                sessions[victim] = sessions.back();
                sessions.pop_back();
            }
        } else {
            std::vector<size_t> idle;
            for (size_t i = 0; i < sessions.size(); i++) {
                Session *cand = sessions[i];
                if (cand == s || cand->guid == GUID_NULL_) continue;
                if (!cand->clients.empty() || !cand->events.empty()) continue;
                if (__atomic_load_n(&cand->refs, __ATOMIC_ACQUIRE) != 1) continue;
                if (!tt::try_vec_grow(idle, idle.size() + 1u)) break;
                idle.push_back(i);
            }
            size_t drop = idle.size() < excess ? idle.size() : excess;
            if (drop > 0) {
                if (drop < idle.size())
                    std::nth_element(idle.begin(), idle.begin() + (long)drop, idle.end(),
                                     [](size_t a, size_t b) { return sessions[a]->last_used < sessions[b]->last_used; });
                for (size_t k = 0; k < drop; k++) {
                    if (!tt::try_vec_grow(evicted, evicted.size() + 1u)) break;
                    evicted.push_back(sessions[idle[k]]);
                    sessions[idle[k]] = nullptr;
                }
                size_t keep = 0;
                for (size_t i = 0; i < sessions.size(); i++)
                    if (sessions[i]) sessions[keep++] = sessions[i];
                sessions.resize(keep);
            }
        }
    }
    return s;
}

Session *session_get(Device *d, const GUID *g)
{
    GUID guid = g ? *g : GUID_NULL_;
    std::vector<Session *> evicted;
    Session *ret = nullptr;
    bool notify_new = false;
    {
        tt::SysvScopedLock l(sess_lock);
        ret = session_get_locked(d, guid, evicted, notify_new);
    }
    for (Session *e : evicted) session_release(e);
    if (notify_new && ret) notify_session_created(d, ret);
    return ret;
}

/* runs the callback on every registered IAudioSessionEvents of s, on the notification thread */
template <class F> void session_notify(Session *s, F f)
{
    {
        tt::SysvScopedLock l(sess_lock);
        if (s->events.empty()) return;
    }
    session_addref(s);
    if (!notify_post([s, f = std::move(f)]() {
        auto *st = new (std::nothrow) AudioCbState<IAudioSessionEvents>();
        if (!st) { session_release(s); return; }
        st->cleanup = AudioCbState<IAudioSessionEvents>::run_cleanup;
        st->extra1 = s;
        st->drop1 = [](void *p) { session_release(static_cast<Session *>(p)); };
        tt::UnwindUndo st_undo(st, AudioCbState<IAudioSessionEvents>::unwind_cleanup, false);
        tt::UnwindUndo st_end(st, audio_retire_item_at_end, /*at_end=*/true);
        {
            tt::SysvScopedLock l(sess_lock);
            if (tt::try_vec_grow(st->cbs, s->events.size())) {
                for (auto *b : s->events) { b->pin(); st->cbs.push_back(b); }
            }
        }
        for (auto *b : st->cbs) { tt::AppCall app; f(b->ptr); }
        AudioCbState<IAudioSessionEvents>::run_cleanup_handoff(st, &st_end, &st_undo);
    })) session_release(s);
}
[[gnu::noinline]] void WINAPI session_volume_changed(Session *s, const GUID *ctx)
{
    GUID g = ctx ? *ctx : GUID_NULL_;
    float v; bool m;
    { tt::SysvScopedLock l(sess_lock); v = s->master; m = s->mute; }
    session_notify(s, [v, m, g](IAudioSessionEvents *c) { GUID gg = g; c->OnSimpleVolumeChanged(v, m, &gg); });
}

/* ------------------------------------------------------------------ IAudioClient */

/* Active AudioClient registry (strict leaf mutex: NEVER acquire any other lock under g_clients_lock) */
pthread_mutex_t g_clients_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<AudioClient *> g_clients;

struct ClientLock {
    uint32_t w = 0;   /* 0=free, 1=held, 2=contended */
    static WINAPI __attribute__((noinline, cold)) void lock_slow(uint32_t *lk)
    {
        for (int spin = 0; spin < 40; spin++) {
            uint32_t v = __atomic_load_n(lk, __ATOMIC_RELAXED);
            if (v == 0u && __atomic_compare_exchange_n(lk, &v, 2u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return;
            __builtin_ia32_pause();
        }
        for (;;) {
            if (__atomic_exchange_n(lk, 2u, __ATOMIC_ACQUIRE) == 0u) return;
            uintptr_t prev_futex = tt_blocked_futex;
            tt_blocked_futex = (uintptr_t)lk;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_ns_blocked++;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                tt_ns_blocked--;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_blocked_futex = prev_futex;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_nosuspend_leave(); tt_nosuspend_enter();
                continue;
            }
            tt_promote_nested_suspend();
            tt_futex_wait(lk, 2u, NULL);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_ns_blocked--;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_blocked_futex = prev_futex;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
    }
    static WINAPI __attribute__((noinline, cold)) void unlock_wake(uint32_t *lk) { tt_futex_wake(lk, 1); }
    static WINAPI __attribute__((noinline, cold)) void nosuspend_leave_slow(void) { tt_nosuspend_leave_slow(); }
    __attribute__((always_inline)) void lock()
    {
        tt_nosuspend_enter();
        uint32_t z = 0;
        if (__builtin_expect(!__atomic_compare_exchange_n(&w, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
            lock_slow(&w);
    }
    __attribute__((always_inline)) void unlock()
    {
        if (__builtin_expect(__atomic_exchange_n(&w, 0u, __ATOMIC_RELEASE) != 1u, 0))
            unlock_wake(&w);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(--tt_nosuspend == 0, 1)) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0))
                nosuspend_leave_slow();
        }
    }
};
struct ClientGuard {
    ClientLock &l;
    __attribute__((always_inline)) explicit ClientGuard(ClientLock &m) : l(m) { l.lock(); }
    __attribute__((always_inline)) ~ClientGuard() { l.unlock(); }
    ClientGuard(const ClientGuard &) = delete;
    ClientGuard &operator=(const ClientGuard &) = delete;
};

class AudioClient final : public tt::Com<AudioClient, IAudioClient3> {
public:
    AudioClient(Device *d, bool follow_default) : dev_(d), flow_(d->flow), follow_default_(follow_default)
    {
        for (float &v : chvol_) v = 1.0f;
        if (const char *v = getenv("TITANIA_TEST_AUDIO_STALL")) {
            unsigned a, l;
            if (sscanf(v, "%u:%u", &a, &l) == 2) {
                stall_on_ = true;
                stall_start_ms_ = a;
                stall_end_ms_ = (uint64_t)a + l;
            }
        }
        tt::SysvScopedLock cl(g_clients_lock);
        if (tt::try_vec_grow(g_clients, g_clients.size() + 1))
            g_clients.push_back(this);
    }
    LONG ac_refs_ = 1;
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&ac_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&ac_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&ac_refs_, 1, __ATOMIC_ACQ_REL); }
    static TT_COLD_FN uintptr_t release_cold(uintptr_t self_ptr, uintptr_t)
    {
        auto *self = reinterpret_cast<AudioClient *>(self_ptr);
        {
            tt::SysvScopedLock cl(g_clients_lock);
            for (size_t i = 0; i < g_clients.size(); i++)
                if (g_clients[i] == self) { g_clients[i] = g_clients.back(); g_clients.pop_back(); break; }
        }
        if (self->thread_started_) {
            self->lock_.lock();
            self->quit_ = true;
            self->cond_signal();
            if (self->stream_) self->stream_->wake();
            self->lock_.unlock();
            self->thread_started_ = false;
            pthread_join(self->thread_, nullptr);
        }
        session_release(self->run_sess_);
        self->run_sess_ = nullptr;
        self->set_session_running(false, true);
        if (self->late_) { self->late_->close(); delete self->late_; self->late_ = nullptr; }
        tt_audio_be::Stream *st = __atomic_exchange_n(&self->stream_, nullptr, __ATOMIC_ACQ_REL);
        if (st) { st->close(); delete st; }
        free(self->ring_);
        self->ring_ = nullptr;
        tt_object *ev = __atomic_exchange_n(&self->event_, nullptr, __ATOMIC_ACQ_REL);
        if (ev) tt_object_release(ev);
        delete self;
        return 0;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&ac_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
    }
    ~AudioClient() = default;
    Device *device() const { return __atomic_load_n(&dev_, __ATOMIC_ACQUIRE); }
    int flow() const { return flow_; }
    bool follow_default() const { return __atomic_load_n(&follow_default_, __ATOMIC_ACQUIRE); }
    void set_follow_default() { __atomic_store_n(&follow_default_, true, __ATOMIC_RELEASE); }
    void rebind_device(Device *d) { if (follow_default() && d) __atomic_store_n(&dev_, d, __ATOMIC_RELEASE); }
    Session *session_ref()
    {
        tt::ScopedLock sl(sess_lock);
        Session *s = session_;
        session_addref(s);
        return s;
    }
    Session *session_ref_sysv()
    {
        tt::SysvScopedLock sl(sess_lock);
        Session *s = session_;
        session_addref(s);
        return s;
    }
    /* Called strictly under sess_lock by rebind_default_clients(): swaps session_ without taking lock_. */
    Session *swap_session_locked(Session *new_s)
    {
        Session *old_s = session_;
        session_addref(new_s);
        session_ = new_s;
        __atomic_add_fetch(&sess_gen_, 1, __ATOMIC_RELEASE);
        return old_s;
    }
    bool started_atomic() const { return __atomic_load_n(&started_, __ATOMIC_ACQUIRE); }
    /* Called under g_clients_lock (leaf lock, zero nested locks): immediately invalidates and wakes a pinned client */
    void wake_for_invalidation()
    {
        __atomic_store_n(&invalidated_, true, __ATOMIC_SEQ_CST);
        if (tt_audio_be::Stream *s = __atomic_load_n(&stream_, __ATOMIC_ACQUIRE)) s->wake();
        cond_signal();
        if (tt_object *ev = __atomic_load_n(&event_, __ATOMIC_ACQUIRE)) tt_event_set(ev);
    }
    void wake() { if (tt_audio_be::Stream *s = __atomic_load_n(&stream_, __ATOMIC_ACQUIRE)) s->wake(); }   /* under g_clients_lock */
    void set_rests() { ClientGuard l(lock_); rests_ = true; cond_signal(); }   /* tt_audio_client_rests */

    /* IAudioClockAdjustment is an interface of the client itself on Windows (one reference count) */
    class ClockAdjust final : public IAudioClockAdjustment {
    public:
        AudioClient *c_;
        explicit ClockAdjust(AudioClient *c) : c_(c) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return c_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return c_->AddRef(); }
        ULONG WINAPI Release() override { return c_->Release(); }
        HRESULT WINAPI SetSampleRate(float rate) override { return c_->set_sample_rate(rate); }
    } adjust_{ this };
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IAudioClockAdjustment) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IAudioClockAdjustment *>(&adjust_), static_cast<IAudioClient3 *>(this));
        }
        return qi(g, out, { &IID_IAudioClient, &IID_IAudioClient2, &IID_IAudioClient3 });
    }

    HRESULT WINAPI Initialize(int mode, DWORD flags, REFERENCE_TIME dur, REFERENCE_TIME period, const WAVEFORMATEX *wf, const GUID *session) override
    { return init(mode, flags, dur, period, wf, session); }

    HRESULT WINAPI GetBufferSize(UINT32 *frames) override
    {
        if (!frames) return E_POINTER;
        UINT32 sz = 0;
        {
            ClientGuard l(lock_);
            if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
            sz = bufsize_;
        }
        return tt::com_poke_u32_ms(frames, sz) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetStreamLatency(REFERENCE_TIME *lat) override
    {
        if (!lat) return E_POINTER;
        REFERENCE_TIME v = 0;
        {
            ClientGuard l(lock_);
            if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
            v = latency_;   /* bug: recomputed on every call, it changed once the stream ran; Windows reports one value */
        }
        return tt_poke_copy(lat, &v, sizeof(v)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetCurrentPadding(UINT32 *frames) override
    {
        if (__builtin_expect(!frames, 0)) return E_POINTER;
        UINT32 h = 0;
        {
            ClientGuard l(lock_);
            if (__builtin_expect(!initialized_, 0)) return AUDCLNT_E_NOT_INITIALIZED;
            if (__builtin_expect(gone_fast_ms(), 0)) return AUDCLNT_E_DEVICE_INVALIDATED;   /* bug: S_OK forever after an unplug (XAudio2 never noticed) */
            h = held_;   /* render: queued for playback; capture: complete packets ready to read */
            if (__builtin_expect(capture_, 0) && period_frames_)
                h = h < period_frames_ ? 0 : h - h % period_frames_;
        }
        return __builtin_expect(tt_poke(frames, h), 1) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsFormatSupported(int mode, const WAVEFORMATEX *wf, WAVEFORMATEX **closest) override
    {
        if (closest && !tt::com_clear(closest)) return E_POINTER;   /* bug: left untouched on E_POINTER */
        if (!wf || (mode == AUDCLNT_SHAREMODE_SHARED && !closest)) return E_POINTER;
        if (mode != AUDCLNT_SHAREMODE_SHARED && mode != 1 /* EXCLUSIVE */) return E_INVALIDARG;
        WAVEFORMATEXTENSIBLE wx = {};
        if (!snap_waveformat(wf, &wx)) return E_POINTER;
        wf = &wx.Format;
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
        MixFmt m = mix_format_sysv();
        if (mode == AUDCLNT_SHAREMODE_SHARED && (f.rate != m.rate || f.channels != m.channels)) {
            WAVEFORMATEXTENSIBLE *wf = make_float_format(m.rate, m.channels, m.mask);
            if (!wf) return E_OUTOFMEMORY;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(closest), &wf->Format)) { tt_CoTaskMemFree(wf); return E_POINTER; }
            return S_FALSE;
        }
        return S_OK;
    }
    /* the device's mix format, one consistent snapshot: the backend thread updates it (the node's
     * negotiated Format) at any time (bug: read without be.lock, a reader could pair a new rate with
     * the old channel count) */
    struct MixFmt { unsigned rate, channels; DWORD mask; };
    MixFmt mix_format()
    {
        tt::ScopedLock l(be.lock);
        Device *d = device();
        return { d->rate, d->channels, d->mask };
    }
    MixFmt mix_format_sysv()
    {
        tt::SysvScopedLock l(be.lock);
        Device *d = device();
        return { d->rate, d->channels, d->mask };
    }
    bool told_rate(unsigned rate)
    {
        tt::SysvScopedLock l(be.lock);
        const std::vector<unsigned> &v = device()->mix_rates;
        return std::find(v.begin(), v.end(), rate) != v.end();
    }
    [[gnu::noinline]] void record_mix_rate(unsigned rate)
    {
        tt::SysvScopedLock l(be.lock);
        auto &mr = device()->mix_rates;
        if (std::find(mr.begin(), mr.end(), rate) == mr.end() && tt::try_vec_grow(mr, mr.size() + 1u))
            mr.push_back(rate);
    }
    HRESULT WINAPI GetMixFormat(WAVEFORMATEX **out) override
    {
        if (!out || !zero_out(out)) return E_POINTER;
        MixFmt m = mix_format_sysv();
        WAVEFORMATEXTENSIBLE *wf = make_float_format(m.rate, m.channels, m.mask);
        if (!wf) return E_OUTOFMEMORY;
        record_mix_rate(m.rate);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), &wf->Format)) { tt_CoTaskMemFree(wf); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDevicePeriod(REFERENCE_TIME *def, REFERENCE_TIME *min) override
    {
        if (!def && !min) return E_POINTER;
        if ((def && !tt_mem_writable(def, sizeof(*def))) || (min && !tt_mem_writable(min, sizeof(*min)))) return E_POINTER;
        REFERENCE_TIME d = DEF_PERIOD, m = MIN_PERIOD;
        if ((def && !tt_poke_copy(def, &d, sizeof(d))) || (min && !tt_poke_copy(min, &m, sizeof(m)))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Start() override
    {
        {
            ClientGuard l(lock_);
            if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
            if (gone()) return AUDCLNT_E_DEVICE_INVALIDATED;
            if (started_) return AUDCLNT_E_NOT_STOPPED;
            if (event_mode_ && !event_) return AUDCLNT_E_EVENTHANDLE_NOT_SET;
            __atomic_store_n(&started_, true, __ATOMIC_RELEASE);
            start_gen_++;
            empty_ticks_ = 0;
            if (capture_ && !was_started_) discont_ = true;   /* Windows flags the first packet a stream ever records */
            was_started_ = true;
            /* Pump pre-filled render frames into the server ring before uncorking so the first
             * PipeWire RT process() callback never underruns even if it fires immediately. */
            if (!capture_ && stream_ && held_ > 0 && stream_->writable() > 0) tick(false);
            draining_ = false;
            cork(false);
            cond_signal();
            if (stream_) stream_->wake();
        }
        set_session_running(true);
        return S_OK;
    }
    HRESULT WINAPI Stop() override
    {
        bool was_running = false, inv = false;
        {
            ClientGuard l(lock_);
            if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
            inv = gone();
            was_running = started_;
            if (!inv && !started_) return S_FALSE;
            __atomic_store_n(&started_, false, __ATOMIC_RELEASE);
            if (!inv && stream_ && stream_->quantum_frames())
                TT_TRACE("audio: server quantum %u frames for a period of %u frames\n", stream_->quantum_frames(), period_frames_);
            /* all is written out: the server still plays the rest of its ring, then the stream thread pauses it */
            if (!inv && !capture_ && stream_ && !held_ && stream_->queued_frames()) draining_ = true;
            else if (!inv) cork(true);
            if (stream_) stream_->wake();
        }
        if (was_running) set_session_running(false);
        return inv ? AUDCLNT_E_DEVICE_INVALIDATED : S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        ClientGuard l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (gone()) return AUDCLNT_E_DEVICE_INVALIDATED;
        if (started_) return AUDCLNT_E_NOT_STOPPED;
        if (getbuf_pending_) return AUDCLNT_E_BUFFER_OPERATION_PENDING;
        held_ = 0; consumed_ = 0; last_pos_ = 0; read_pos_ = 0; captured_ = 0; carry_n_ = 0; discont_ = false; pkt_valid_ = false; cap_full_ = false;
        rates_ = 0; phase_ = 0;
        if (draining_) { draining_ = false; cork(true); }
        if (stream_) {   /* drop what is queued; the next data starts at position 0 */
            stream_->flush();
            pos_base_ = written_;
            stream_->wake();
        }
        return S_OK;
    }
    HRESULT WINAPI SetEventHandle(HANDLE h) override
    {
        if (!h) return E_INVALIDARG;
        ClientGuard l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (!event_mode_) return AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
        if (event_) return E_UNEXPECTED_;   /* a second handle: Windows 10 refuses it (older versions ERROR_INVALID_NAME) */
        tt_object *o = tt_handle_get(h, TT_OBJ_EVENT);
        if (!o) return E_INVALIDARG;
        __atomic_store_n(&event_, o, __ATOMIC_RELEASE);
        return S_OK;
    }
    HRESULT WINAPI GetService(const GUID &iid, void **out) override;

    HRESULT WINAPI IsOffloadCapable(int, BOOL *capable) override
    {
        if (!capable) return E_INVALIDARG;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(capable), FALSE) ? S_OK : E_POINTER;
    }
    /* AudioClientProperties: cbSize 12 (Windows 8) or 16 (8.1: Options); no offload endpoints */
    HRESULT WINAPI TT_NOSP SetClientProperties(const void *props) override
    {
        if (!props) return E_POINTER;
        struct ACP { UINT32 cbSize; BOOL bIsOffload; int eCategory; int Options; };
        UINT32 cb = 0;
        if (!tt_peek_copy(&cb, props, sizeof(cb))) return E_POINTER;
        if (cb != 12 && cb != sizeof(ACP)) return E_INVALIDARG;
        ACP snap = {};
        if (!tt_peek_copy(&snap, props, cb)) return E_POINTER;
        if (snap.bIsOffload) return AUDCLNT_E_ENDPOINT_OFFLOAD_NOT_CAPABLE;
        int options = cb == sizeof(ACP) ? snap.Options : 0;
        ClientGuard l(lock_);
        options_ = options;   /* read by Initialize */
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetBufferSizeLimits(const WAVEFORMATEX *wf, BOOL, REFERENCE_TIME *min, REFERENCE_TIME *max) override
    {
        if (!wf || !min || !max || !tt_mem_writable(min, sizeof(*min)) || !tt_mem_writable(max, sizeof(*max))) return E_POINTER;
        WAVEFORMATEXTENSIBLE wx;
        if (!snap_waveformat(wf, &wx)) return E_POINTER;
        REFERENCE_TIME lo = MIN_PERIOD, hi = 20000000;
        if (!tt_poke_copy(min, &lo, sizeof(lo)) || !tt_poke_copy(max, &hi, sizeof(hi))) return E_POINTER;
        return S_OK;
    }
    static bool snap_waveformat(const WAVEFORMATEX *wf, WAVEFORMATEXTENSIBLE *out)
    {
        memset(out, 0, sizeof(*out));
        if (!wf || !tt_peek_copy(&out->Format, wf, 16 /* PCMWAVEFORMAT */)) return false;
        if (out->Format.wFormatTag == 0xFFFE) {
            if (!tt_peek_copy(&out->Format.cbSize, &wf->cbSize, sizeof(out->Format.cbSize))) return false;
            if (out->Format.cbSize >= 22)
                return tt_peek_copy((BYTE *)out + sizeof(WAVEFORMATEX),
                                    (const BYTE *)wf + sizeof(WAVEFORMATEX),
                                    sizeof(WAVEFORMATEXTENSIBLE) - sizeof(WAVEFORMATEX));
        }
        return true;
    }
    static bool probe_waveformat(const WAVEFORMATEX *wf, WAVEFORMATEXTENSIBLE *out)
    {
        memset(out, 0, sizeof(*out));
        if (!wf || !tt_peek_copy(&out->Format, wf, sizeof(WAVEFORMATEX))) return false;
        if (out->Format.wFormatTag == 0xFFFE && out->Format.cbSize >= 22)
            return tt_peek_copy((BYTE *)out + sizeof(WAVEFORMATEX),
                                (const BYTE *)wf + sizeof(WAVEFORMATEX),
                                sizeof(WAVEFORMATEXTENSIBLE) - sizeof(WAVEFORMATEX));
        return true;
    }
    static void shared_period_bounds(DWORD rate, UINT32 *def, UINT32 *fund, UINT32 *min, UINT32 *max)
    {
        UINT32 f_unit = (rate % 1000 == 0) ? (rate / 1000) : 1;
        *fund = f_unit;
        *min = (UINT32)(((UINT64)rate * MIN_PERIOD + 9999999) / 10000000);
        *max = *def = (UINT32)((UINT64)rate * DEF_PERIOD / 10000000);
    }
    [[gnu::noinline]] HRESULT WINAPI get_shared_mode_engine_period_impl(const WAVEFORMATEX *wf, UINT32 *def, UINT32 *fund, UINT32 *min, UINT32 *max)
    {
        WAVEFORMATEXTENSIBLE wx;
        if (!probe_waveformat(wf, &wx) ||
            !tt_mem_writable(def, sizeof(*def)) || !tt_mem_writable(fund, sizeof(*fund)) ||
            !tt_mem_writable(min, sizeof(*min)) || !tt_mem_writable(max, sizeof(*max)))
            return E_POINTER;
        if (HRESULT hr = validate_format(&wx.Format)) return hr;
        Format f;
        if (!parse_format(&wx.Format, &f)) return AUDCLNT_E_UNSUPPORTED_FORMAT;
        UINT32 o_def, o_fund, o_min, o_max;
        shared_period_bounds(f.rate, &o_def, &o_fund, &o_min, &o_max);
        if (!tt::com_poke_u32_ms(def, o_def) || !tt::com_poke_u32_ms(fund, o_fund) ||
            !tt::com_poke_u32_ms(min, o_min) || !tt::com_poke_u32_ms(max, o_max))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetSharedModeEnginePeriod(const WAVEFORMATEX *wf, UINT32 *def, UINT32 *fund, UINT32 *min, UINT32 *max) override
    {
        if (!wf || !def || !fund || !min || !max) return E_POINTER;
        return get_shared_mode_engine_period_impl(wf, def, fund, min, max);
    }
    HRESULT WINAPI GetCurrentSharedModeEnginePeriod(WAVEFORMATEX **wf, UINT32 *period) override
    {
        if (!wf || !period || !tt_mem_writable(wf, sizeof(*wf)) || !tt_mem_writable(period, sizeof(*period))) return E_POINTER;
        if (!zero_out(wf)) return E_POINTER;
        MixFmt m = mix_format();
        WAVEFORMATEXTENSIBLE *x = make_float_format(m.rate, m.channels, m.mask);
        if (!x) return E_OUTOFMEMORY;
        UINT32 cur_p = (UINT32)((UINT64)m.rate * DEF_PERIOD / 10000000);
        {
            ClientGuard l(lock_);
            if (initialized_ && shared_ && period_frames_) {
                cur_p = fmt_.rate == m.rate ? period_frames_
                    : (UINT32)(((UINT64)period_frames_ * m.rate + fmt_.rate - 1) / fmt_.rate);
            }
        }
        if (!tt::com_poke_u32_ms(period, cur_p) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(wf), &x->Format)) { tt_CoTaskMemFree(x); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI InitializeSharedAudioStream(DWORD flags, UINT32 period, const WAVEFORMATEX *wf, const GUID *session) override
    {
        WAVEFORMATEXTENSIBLE wx;
        if (!probe_waveformat(wf, &wx)) return E_POINTER;
        if (!period) return E_INVALIDARG;
        if (HRESULT hr = validate_format(&wx.Format)) return hr;
        UINT32 pdef = 0, pfund = 1, pmin = 0, pmax = 0;
        shared_period_bounds(wx.Format.nSamplesPerSec, &pdef, &pfund, &pmin, &pmax);
        if (period < pmin || period > pmax || (pfund && (period % pfund) != 0))
            return AUDCLNT_E_INVALID_DEVICE_PERIOD;
        REFERENCE_TIME p = (REFERENCE_TIME)((UINT64)period * 10000000 / wx.Format.nSamplesPerSec);
        if (p < MIN_PERIOD) p = MIN_PERIOD;
        return init(AUDCLNT_SHAREMODE_SHARED, flags, 0, p, &wx.Format, session, true);
    }

    /* ---- render (IAudioRenderClient) */
    WINAPI __attribute__((noinline, cold)) BYTE *get_buffer_wrap_ms(UINT32 n)
    {
        size_t need = (size_t)n * fmt_.block;
        if (staging_.size() < need) {
            if (!tt::try_vec_grow(staging_, need)) return nullptr;
            staging_.resize(need);
        }
        return staging_.data();
    }
    WINAPI __attribute__((noinline, cold)) void release_buffer_copy_ms(UINT32 n, DWORD flags)
    {
        if (flags & AUDCLNT_BUFFERFLAGS_SILENT) memset(getbuf_ptr_, silence(), (size_t)n * fmt_.block);
        if (getbuf_ptr_ == staging_.data()) {
            UINT32 first = bufsize_ - wpos_ < n ? bufsize_ - wpos_ : n;
            memcpy(ring_ + (size_t)wpos_ * fmt_.block, staging_.data(), (size_t)first * fmt_.block);
            if (n > first) memcpy(ring_, staging_.data() + (size_t)first * fmt_.block, (size_t)(n - first) * fmt_.block);
        }
    }
    static __attribute__((noinline, cold)) void clear_getbuf_pending(void *p)
    {
        auto *c = static_cast<AudioClient *>(p);
        ClientGuard l(c->lock_);
        c->getbuf_pending_ = false;
    }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) get_buffer(UINT32 n, BYTE **data)
    {
        if (__builtin_expect(!data, 0)) return E_POINTER;
        *data = nullptr;
        BYTE *p;
        {
            ClientGuard l(lock_);
            if (__builtin_expect(gone_fast_ms(), 0)) return AUDCLNT_E_DEVICE_INVALIDATED;
            if (__builtin_expect(getbuf_pending_, 0)) return AUDCLNT_E_OUT_OF_ORDER;
            if (__builtin_expect(n > bufsize_ - held_, 0)) return AUDCLNT_E_BUFFER_TOO_LARGE;
            if (__builtin_expect(!n, 0)) return S_OK;
            if (__builtin_expect(wpos_ + n <= bufsize_, 1)) p = ring_ + (size_t)wpos_ * fmt_.block;
            else {
                p = get_buffer_wrap_ms(n);   /* wraps: hand out a contiguous copy */
                if (__builtin_expect(!p, 0)) return E_OUTOFMEMORY;
            }
            getbuf_ptr_ = p;
            getbuf_pending_ = true; getbuf_frames_ = n;
        }
        {
            tt::UnwindUndo pending_undo(this, clear_getbuf_pending);
            *data = p;   /* the program's memory: never under lock_ (a bad pointer must raise an ordinary exception) */
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) release_buffer(UINT32 n, DWORD flags)
    {
        ClientGuard l(lock_);
        if (__builtin_expect(gone_fast_ms(), 0)) { getbuf_pending_ = false; return AUDCLNT_E_DEVICE_INVALIDATED; }
        if (__builtin_expect(!getbuf_pending_, 0)) return n ? AUDCLNT_E_OUT_OF_ORDER : S_OK;
        if (__builtin_expect(n > getbuf_frames_, 0)) return AUDCLNT_E_INVALID_SIZE;   /* bug: dropped the buffer; Windows keeps it for the next release */
        getbuf_pending_ = false;
        if (__builtin_expect(!n, 0)) return S_OK;
        if (__builtin_expect((flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0 || getbuf_ptr_ == staging_.data(), 0))
            release_buffer_copy_ms(n, flags);
        UINT32 nw = wpos_ + n;
        wpos_ = nw >= bufsize_ ? nw - bufsize_ : nw;
        held_ += n;
        if (started_ && !capture_ && stream_ != nullptr && (resting() || stream_->writable() > 0))
            stream_->wake();
        empty_ticks_ = 0;
        return S_OK;
    }

    /* ---- capture (IAudioCaptureClient): one packet of a period at a time, like the shared engine */
    WINAPI __attribute__((noinline, cold)) BYTE *cap_buffer_wrap_ms(UINT32 rpos, UINT32 n)
    {
        size_t need = (size_t)n * fmt_.block;
        if (staging_.size() < need) {
            if (!tt::try_vec_grow(staging_, need)) return nullptr;
            staging_.resize(need);
        }
        UINT32 first = bufsize_ - rpos;
        memcpy(staging_.data(), ring_ + (size_t)rpos * fmt_.block, (size_t)first * fmt_.block);
        memcpy(staging_.data() + (size_t)first * fmt_.block, ring_, (size_t)(n - first) * fmt_.block);
        return staging_.data();
    }
    HRESULT WINAPI TT_NOSP cap_get_buffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpcpos)
    {
        if (data) *data = nullptr;
        if (__builtin_expect(!data || !frames || !flags, 0)) return E_POINTER;
        BYTE *od = nullptr;
        UINT32 ofr = 0;
        DWORD ofl = 0;
        UINT64 odev = 0, oqpc = 0;
        HRESULT hr = S_OK;
        {
            ClientGuard l(lock_);
            if (__builtin_expect(gone_fast_ms(), 0)) hr = AUDCLNT_E_DEVICE_INVALIDATED;
            else if (__builtin_expect(getbuf_pending_, 0)) hr = AUDCLNT_E_OUT_OF_ORDER;
            else if (held_ < period_frames_) hr = AUDCLNT_S_BUFFER_EMPTY;
            else {
                UINT32 n = period_frames_, rpos = (wpos_ + bufsize_ - held_) % bufsize_;
                if (__builtin_expect(rpos + n <= bufsize_, 1)) getbuf_ptr_ = ring_ + (size_t)rpos * fmt_.block;
                else {
                    getbuf_ptr_ = cap_buffer_wrap_ms(rpos, n);
                    if (__builtin_expect(!getbuf_ptr_, 0)) hr = E_OUTOFMEMORY;
                }
                if (hr == S_OK) {
                    if (!pkt_valid_) {   /* a packet released with 0 frames comes back with the same flags and positions */
                        pkt_valid_ = true;
                        pkt_flags_ = discont_ ? AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY : 0;
                        discont_ = false;
                        pkt_qpc_ = cap_end_ - (UINT64)held_ * 10000000 / fmt_.rate;   /* when its first frame was recorded, a QPC value */
                    }
                    getbuf_pending_ = true; getbuf_frames_ = n;
                    od = getbuf_ptr_; ofr = n; ofl = pkt_flags_; odev = read_pos_; oqpc = pkt_qpc_;
                }
            }
        }
        if (__builtin_expect(hr == AUDCLNT_E_OUT_OF_ORDER, 0)) return hr;   /* outputs other than data stay untouched, like Windows */
        if (hr != S_OK) {
            *frames = ofr;
            return hr;
        }
        {
            tt::UnwindUndo pending_undo(this, clear_getbuf_pending);
            *frames = ofr;
            *data = od; *flags = ofl;
            if (devpos) *devpos = odev;
            if (qpcpos) *qpcpos = oqpc;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP cap_release_buffer(UINT32 n)
    {
        ClientGuard l(lock_);
        if (__builtin_expect(gone_fast_ms(), 0)) { getbuf_pending_ = false; return AUDCLNT_E_DEVICE_INVALIDATED; }
        if (__builtin_expect(!getbuf_pending_, 0)) return n ? AUDCLNT_E_OUT_OF_ORDER : S_OK;
        if (__builtin_expect(n && n != getbuf_frames_, 0)) return AUDCLNT_E_INVALID_SIZE;   /* a packet is released whole or not at all */
        getbuf_pending_ = false;
        if (__builtin_expect(!n, 0)) return S_OK;
        held_ -= n;
        cap_full_ = false;
        read_pos_ += n;
        pkt_valid_ = false;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP cap_next_packet(UINT32 *n)
    {
        if (__builtin_expect(!n, 0)) return E_POINTER;
        bool lost;
        UINT32 frames;
        {
            ClientGuard l(lock_);
            if (__builtin_expect(!initialized_, 0)) return AUDCLNT_E_NOT_INITIALIZED;
            lost = gone_fast_ms();
            frames = !lost && held_ >= period_frames_ ? period_frames_ : 0;
        }
        if (__builtin_expect(!tt_poke(n, frames), 0)) return E_POINTER;
        return lost ? AUDCLNT_E_DEVICE_INVALIDATED : S_OK;
    }

    UINT64 frequency() const { return shared_ ? (UINT64)fmt_.rate * fmt_.block : fmt_.rate; }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) position(UINT64 *pos, UINT64 *qpc, bool frames)
    {
        if (__builtin_expect((pos && !audio_touch_write(pos)) || (qpc && !audio_touch_write(qpc)), 0))
            return E_POINTER;
        UINT64 now, p;
        {
            ClientGuard l(lock_);
            if (__builtin_expect(gone_fast_ms(), 0)) return AUDCLNT_E_DEVICE_INVALIDATED;
            now = tt_qpc_fast_100ns();   /* shared monotonic QPC domain (zero vDSO call on invariant TSC) */
            if (capture_) p = captured_;
            else {
                p = consumed_;
                /* audible position: what has left the speakers, sink latency included. A stopped stream
                 * reports everything the engine took (Windows: written - padding after Stop; bug: the
                 * frames still queued in the server were missing). If the program asked for that, the position stays
                 * there after Start until the sound has caught up: nothing is told as heard before it is */
                if (stream_ && started_) {
                    UINT64 h = heard_frames(now);
                    if (h < p) p = h;
                }
            }
            if (p < last_pos_) p = last_pos_;
            last_pos_ = p;
        }
        UINT64 out_pos = shared_ && !frames ? p * fmt_.block : p;
        if (pos && __builtin_expect(!audio_poke_u64(pos, out_pos), 0)) return E_POINTER;
        if (qpc && __builtin_expect(!audio_poke_u64(qpc, now), 0)) return E_POINTER;   /* QueryPerformanceCounter runs at 10 MHz */
        return S_OK;
    }
    unsigned channels() const { return fmt_.channels; }
    bool started() { ClientGuard l(lock_); return started_; }
    bool capture() const { return capture_; }
    bool initialized() { ClientGuard l(lock_); return initialized_; }
    float chvol_[32];
    ClientLock lock_;

private:
    HRESULT init(int mode, DWORD flags, REFERENCE_TIME dur, REFERENCE_TIME period, const WAVEFORMATEX *wf, const GUID *session, bool explicit_period = false)
    {
        WAVEFORMATEXTENSIBLE wx = {};
        bool have_wf = false;
        auto fail = [&](HRESULT hr, const char *why) -> HRESULT {
            TT_TRACE("audio: Initialize failed (%s) hr=0x%08x mode=%d flags=0x%x rate=%u ch=%u bits=%u tag=0x%x\n", why, (unsigned)hr, mode,
                     (unsigned)flags, have_wf ? (unsigned)wx.Format.nSamplesPerSec : 0u, have_wf ? (unsigned)wx.Format.nChannels : 0u,
                     have_wf ? (unsigned)wx.Format.wBitsPerSample : 0u, have_wf ? (unsigned)wx.Format.wFormatTag : 0u);
            return hr;
        };
        if (!wf) return fail(E_POINTER, "null wf");
        if (mode != AUDCLNT_SHAREMODE_SHARED && mode != 1 /* EXCLUSIVE */) return fail(E_INVALIDARG, "bad mode");   /* bug: initialized as exclusive */
        if (flags & ~AUDCLNT_FLAGS_KNOWN) return fail(E_INVALIDARG, "unknown flags");
        if (mode != AUDCLNT_SHAREMODE_SHARED && (flags & 0x80000000u /* AUTOCONVERTPCM */)) return fail(E_INVALIDARG, "exclusive autoconvert");
        if (!snap_waveformat(wf, &wx)) return fail(E_POINTER, "unreadable wf");   /* single snapshot before validation and lock_ */
        have_wf = true;
        wf = &wx.Format;
        if (HRESULT hr = validate_format(wf)) return fail(hr, "validate_format");   /* bug: malformed formats were accepted */
        GUID sess = GUID_NULL_;
        if (session && !tt_peek_copy(&sess, session, sizeof(sess))) return fail(E_POINTER, "unreadable session");
        if (be.impl) be.impl->ensure_connected();
        ClientGuard l(lock_);
        if (initialized_) return fail(AUDCLNT_E_ALREADY_INITIALIZED, "already initialized");
        Device *d = device();
        if (gone() || __atomic_load_n(&d->state, __ATOMIC_ACQUIRE) != DEVICE_STATE_ACTIVE) return fail(AUDCLNT_E_DEVICE_INVALIDATED, "device inactive");
        if (be.impl && !d->name.empty() && be.impl->is_disconnected())
            return tt_audio_exiting() ? AUDCLNT_E_DEVICE_INVALIDATED : fail(AUDCLNT_E_DEVICE_INVALIDATED, "backend disconnected");
        loopback_ = flags & AUDCLNT_STREAMFLAGS_LOOPBACK;
        if (loopback_ && (d->flow != eRender || mode != AUDCLNT_SHAREMODE_SHARED)) return fail(AUDCLNT_E_WRONG_ENDPOINT_TYPE, "bad loopback");
        capture_ = loopback_ || d->flow == eCapture;
        if (!parse_format(wf, &fmt_)) return fail(AUDCLNT_E_UNSUPPORTED_FORMAT, "parse_format");
        shared_ = mode == AUDCLNT_SHAREMODE_SHARED;
        event_mode_ = flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK;
        rate_adjust_ = (flags & AUDCLNT_STREAMFLAGS_RATEADJUST) && shared_ && !capture_;
        /* AUDCLNT_STREAMOPTIONS_AMBISONICS: a float stream of a full 1st-3rd order sound field,
         * decoded to the endpoint's speakers here. Anything else (not float 4/9/16 channels, exclusive,
         * capture) is refused rather than played as a plain multichannel stream (review 213 L5). */
        amb_ = false;
        if (options_ & 4) {
            if (capture_ || !shared_ || fmt_.fmt != tt_audio_be::FMT_F32 ||
                (fmt_.channels != 4 && fmt_.channels != 9 && fmt_.channels != 16))
                return fail(AUDCLNT_E_UNSUPPORTED_FORMAT, "ambisonics");
            amb_ = true;
        }
        /* Windows shared-mode Initialize rejects channel counts different from the mix format
         * (and sample rates different from the mix format without RATEADJUST) unless
         * AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM is requested. */
        if (shared_ && !amb_ && !(flags & 0x80000000u /* AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM */)) {
            MixFmt m = mix_format_sysv();
            if (fmt_.channels != m.channels || (fmt_.rate != m.rate && !rate_adjust_ && !told_rate(fmt_.rate)))
                return fail(AUDCLNT_E_UNSUPPORTED_FORMAT, "mix mismatch");
        }
        if (amb_) for (unsigned i = 0; i < 16; i++) amb_map_[i] = i;
        if (shared_) {
            if (!explicit_period) period = DEF_PERIOD;
            if (period < MIN_PERIOD || period > 5000000) return fail(AUDCLNT_E_INVALID_DEVICE_PERIOD, "period range");
            if (dur < 0 || dur > 200000000LL) return fail(AUDCLNT_E_BUFFER_SIZE_ERROR, "dur range");
            if (dur < 3 * period) dur = 3 * period;
        } else {   /* exclusive mode is emulated on top of a shared server stream */
            if (!period) period = DEF_PERIOD;
            if (period < MIN_PERIOD || period > 5000000) return fail(AUDCLNT_E_INVALID_DEVICE_PERIOD, "period range");
            if (dur < 0 || dur > 20000000) return fail(AUDCLNT_E_BUFFER_SIZE_ERROR, "dur range");
            if (event_mode_ || dur < period) dur = period;
        }
        UINT64 rate = fmt_.rate;
        /* Exclusive mode rounds to nearest frame so the documented Initialize formula (1e7/rate*frames + 0.5)
         * round-trips to exact frame counts (e.g. 512@48k, 1056@44.1k, 1024@96k); shared mode keeps ceiling. */
        UINT64 round = shared_ ? 9999999ULL : 5000000ULL;
        UINT64 pf64 = ((UINT64)period * rate + round) / 10000000;
        UINT64 bf64 = ((UINT64)dur * rate + round) / 10000000;
        if (!pf64) pf64 = 1;
        if (bf64 < pf64) bf64 = pf64;
        UINT64 ring_bytes = bf64 * fmt_.block;
        if (!bf64 || bf64 > UINT32_MAX || (fmt_.block && ring_bytes / fmt_.block != bf64) || ring_bytes > SIZE_MAX)
            return fail(AUDCLNT_E_BUFFER_SIZE_ERROR, "buffer size");
        BYTE *new_ring = (BYTE *)calloc(1, (size_t)ring_bytes);
        if (!new_ring) return fail(E_OUTOFMEMORY, "ring alloc");
        if (!tt::try_vec_grow(staging_, (size_t)ring_bytes) || !tt::try_vec_grow(staging2_, (size_t)ring_bytes)) {
            free(new_ring);
            return fail(E_OUTOFMEMORY, "staging alloc");
        }
        staging_.resize((size_t)ring_bytes);
        staging2_.resize((size_t)ring_bytes);
        free(ring_);
        ring_ = new_ring;
        period_ = period;
        period_frames_ = (UINT32)pf64;
        bufsize_ = (UINT32)bf64;
        low_latency_ = !shared_ || (explicit_period && period < DEF_PERIOD);
        if (be.impl && !d->name.empty()) {
            uint32_t gen = be.impl->generation();
            open_stream();
            if (!stream_ && (be.impl->is_disconnected() || be.impl->generation() != gen)) {
                if (!be.impl->is_disconnected() && __atomic_load_n(&d->state, __ATOMIC_ACQUIRE) == DEVICE_STATE_ACTIVE)
                    open_stream();
                if (!stream_) return fail(AUDCLNT_E_DEVICE_INVALIDATED, "open_stream");
            }
        }
        /* Attach to the session of device() under sess_lock so any concurrent rebind_default_clients()
         * either migrates us cleanly or is already reflected in cur_d. */
        bool attached = false;
        for (int tries = 0; tries < 4; tries++) {
            Device *cur_d = device();
            Session *cand = session_get(cur_d, sess == GUID_NULL_ ? nullptr : &sess);
            if (!cand) break;
            {
                tt::SysvScopedLock sl(sess_lock);
                if (!follow_default() || device() == cur_d || tries == 3) {
                    if (!tt::try_vec_grow(cand->clients, cand->clients.size() + 1)) {
                        sl.unlock();
                        session_release(cand);
                        break;
                    }
                    session_ = cand;
                    __atomic_add_fetch(&sess_gen_, 1, __ATOMIC_RELEASE);
                    cand->clients.push_back(this);
                    if (fmt_.channels >= 1 && fmt_.channels <= 32) cand->channels = fmt_.channels;
                    attached = true;
                    break;
                }
            }
            session_release(cand);
        }
        if (!attached) {
            tt_audio_be::Stream *st;
            {
                tt::SysvScopedLock cl(g_clients_lock);
                st = __atomic_exchange_n(&stream_, nullptr, __ATOMIC_ACQ_REL);
            }
            if (st) { st->close(); delete st; }
            return fail(E_OUTOFMEMORY, "session");
        }
        thread_started_ = !test_thread_fails() && !pthread_create(&thread_, nullptr, [](void *p) -> void * { ((AudioClient *)p)->run(); return nullptr; }, this);
        if (!thread_started_) {
            Session *drop = nullptr;
            {
                tt::SysvScopedLock sl(sess_lock);
                drop = session_;
                session_ = nullptr;
                __atomic_add_fetch(&sess_gen_, 1, __ATOMIC_RELEASE);
                if (drop)
                    for (size_t i = 0; i < drop->clients.size(); i++)
                        if (drop->clients[i] == this) { drop->clients[i] = drop->clients.back(); drop->clients.pop_back(); break; }
            }
            session_release(drop);
            tt_audio_be::Stream *st;
            {
                tt::SysvScopedLock cl(g_clients_lock);
                st = __atomic_exchange_n(&stream_, nullptr, __ATOMIC_ACQ_REL);
            }
            if (st) { st->close(); delete st; }
            return fail(E_OUTOFMEMORY, "stream thread");
        }
        {   /* GetStreamLatency: fixed for the stream's life, like Windows */
            UINT64 frames = capture_ ? period_frames_ : stream_ ? stream_->buffered_frames(period_frames_) : 3 * period_frames_;
            latency_ = (REFERENCE_TIME)((frames + device_latency_frames()) * 10000000 / fmt_.rate);
        }
        initialized_ = true;
        TT_TRACE("audio: Initialize %s %s %u Hz %u ch fmt %d, buffer %u frames, period %u frames%s\n", shared_ ? "shared" : "exclusive",
                 loopback_ ? "loopback" : capture_ ? "capture" : "render", fmt_.rate, fmt_.channels, fmt_.fmt, bufsize_,
                 period_frames_, event_mode_ ? ", event-driven" : "");
        return S_OK;
    }

    /* session state follows its streams: active while one of them runs */
    void set_session_running(bool run, bool leaving = false)
    {
        Session *s = nullptr, *drop = nullptr;
        int old = 0, now = 0;
        {
            tt::SysvScopedLock sl(sess_lock);
            s = session_;
            if (!s) return;
            session_addref(s);
            if (leaving) {
                for (size_t i = 0; i < s->clients.size(); i++)
                    if (s->clients[i] == this) { s->clients[i] = s->clients.back(); s->clients.pop_back(); break; }
                drop = session_;
                session_ = nullptr;
                __atomic_add_fetch(&sess_gen_, 1, __ATOMIC_RELEASE);
            }
            old = s->state;
            bool any = false;
            for (AudioClient *c : s->clients) any = any || (c == this ? run : c->started_atomic());
            now = any ? AudioSessionStateActive : AudioSessionStateInactive;
            s->state = now;
        }
        if (old != now) session_notify(s, [now](IAudioSessionEvents *c) { c->OnStateChanged(now); });
        session_release(s);
        session_release(drop);
    }

    tt_audio_be::Stream *open_server(bool wait)
    {
        Format f = fmt_;
        if (amb_) {   /* the server gets the decoded speaker feeds */
            MixFmt m = mix_format_sysv();
            f.channels = m.channels; f.mask = m.mask; f.block = 4 * f.channels;
            amb_ch_ = f.channels; amb_mask_ = f.mask;
        }
        Device *d = device();
        return be.impl->open(d->name, d->flow, follow_default(), loopback_, f, period_frames_, app_name(), low_latency_, wait);
    }
    void open_stream()
    {
        tt_audio_be::Stream *s = open_server(true);
        __atomic_store_n(&stream_, s, __ATOMIC_RELEASE);
        if (!s) tt_log("audio: could not open a server stream; this stream runs on the null endpoint until it can\n");
    }
    /* A stream on the null endpoint while there is a device: the sink came after the stream, or the server took longer than
     * Initialize waits. The server stream is opened beside the null endpoint's clock and takes over when the server has it
     * (stream thread, lock_ held; stream_ is set nowhere else once the thread runs). */
    void open_late()
    {
        if (!late_) {
            /* another device, or a server that is back: what was refused may go now */
            if (uint32_t g = __atomic_load_n(&be.def_gen, __ATOMIC_ACQUIRE); g != late_gen_) { late_gen_ = g; late_next_ = 0; late_pause_ = 10000000; }
            UINT64 now;
            Device *d = device();
            if (!be.impl || d->name.empty() || __atomic_load_n(&d->state, __ATOMIC_ACQUIRE) != DEVICE_STATE_ACTIVE ||
                (now = now_100ns()) < late_next_) return;
            if (!(late_ = open_server(false))) { late_next_ = now + 200000; return; }   /* the sink is told, the connection is complete in some ms */
        }
        if (late_->is_invalidated()) {   /* refused: again after 1 s, 2 s, then every 4 s */
            late_->close();
            delete late_;
            late_ = nullptr;
            late_next_ = now_100ns() + late_pause_;
            late_pause_ = std::min<UINT64>(late_pause_ * 2, 40000000);
            return;
        }
        if (!late_->ready()) return;
        __atomic_store_n(&stream_, late_, __ATOMIC_RELEASE);
        late_ = nullptr;
        /* its clock starts at 0: position() goes on from here */
        rate_at_[0] = { 0, consumed_ };
        rates_ = 1;
        written_ = pos_base_ = 0;
        if (!started_) return;
        if (!capture_ && held_ > 0) tick(false);   /* as Start */
        cork(false);
    }
    void cork(bool c) { if (stream_) stream_->set_active(!c); }
    int silence() const { return fmt_.fmt == tt_audio_be::FMT_U8 ? 0x80 : 0; }

    /* session volume x stream channel volume, in software (run() thread, lock_ held) */
    void apply_volume(BYTE *p, UINT32 frames)
    {
        uint32_t sg = __atomic_load_n(&sess_gen_, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!run_sess_ || sg != run_sess_gen_, 0)) {
            Session *ns = session_ref_sysv();
            session_release(run_sess_);
            run_sess_ = ns;
            run_sess_gen_ = sg;
        }
        Session *rs = run_sess_;
        if (!rs) return;
        unsigned ch = fmt_.channels;
        float g[32];
        bool mute = false;
        bool got_fast = false;
        for (int tries = 0; tries < 2; tries++) {
            uint32_t g0 = __atomic_load_n(&rs->vol_gen, __ATOMIC_ACQUIRE);
            if (g0 & 1u) continue;
            mute = __atomic_load_n(&rs->mute_a, __ATOMIC_RELAXED) != 0;
            if (!mute) {
                uint32_t mb = __atomic_load_n(&rs->master_bits, __ATOMIC_RELAXED);
                float master = 1.0f; memcpy(&master, &mb, sizeof master);
                if (!__atomic_load_n(&rs->chvol_nonunity, __ATOMIC_RELAXED)) {
                    for (unsigned c = 0; c < ch; c++) g[c] = master * chvol_[c];
                } else {
                    for (unsigned c = 0; c < ch; c++) {
                        uint32_t cb = __atomic_load_n(&rs->chvol_bits[c], __ATOMIC_RELAXED);
                        float cv = 1.0f; memcpy(&cv, &cb, sizeof cv);
                        g[c] = master * cv * chvol_[c];
                    }
                }
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&rs->vol_gen, __ATOMIC_RELAXED) == g0) { got_fast = true; break; }
        }
        if (__builtin_expect(!got_fast, 0)) {
            tt::SysvScopedLock sl(sess_lock);
            mute = rs->mute;
            for (unsigned c = 0; c < ch; c++) g[c] = rs->master * rs->chvol[c] * chvol_[c];
        }
        if (mute) { memset(p, silence(), (size_t)frames * fmt_.block); return; }
        bool unity = true;
        for (unsigned c = 0; c < ch && unity; c++) unity = g[c] == 1.0f;
        if (unity) {
            if (fmt_.fmt == tt_audio_be::FMT_F32) {
                float *dst = (float *)p;
                size_t total = (size_t)frames * ch;
                for (size_t i = 0; i < total; i++) if (!isfinite(dst[i])) dst[i] = 0.0f;
            }
            return;
        }
        switch (fmt_.fmt) {
        case tt_audio_be::FMT_F32: {
            float *dst = (float *)p;
            if (ch == 2) {
                float g0 = g[0], g1 = g[1];
                for (UINT32 f = 0; f < frames; f++) {
                    float a = dst[2 * f] * g0, b = dst[2 * f + 1] * g1;
                    dst[2 * f] = isfinite(a) ? a : 0.0f;
                    dst[2 * f + 1] = isfinite(b) ? b : 0.0f;
                }
            } else {
                for (UINT32 f = 0; f < frames; f++, dst += ch)
                    for (unsigned c = 0; c < ch; c++) {
                        float v = dst[c] * g[c];
                        dst[c] = isfinite(v) ? v : 0.0f;
                    }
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

    /* the application's frames heard since the Reset, by the server's clock: the server counts output frames, IAudioClockAdjustment's
     * rate and a server stream that came late lie between them and the application's */
    WINAPI __attribute__((noinline, cold)) UINT64 heard_frames_scaled_ms(UINT64 out) const
    {
        if (!rates_) return (UINT64)((double)out * ratio_);
        unsigned i = rates_ - 1;
        if (out >= rate_at_[i].out) return rate_at_[i].in + (UINT64)((double)(out - rate_at_[i].out) * ratio_);
        while (out < rate_at_[--i].out) {}
        const RateAt &a = rate_at_[i], &b = rate_at_[i + 1];
        return a.in + (UINT64)((double)(out - a.out) * (double)(b.in - a.in) / (double)(b.out - a.out));
    }
    UINT64 WINAPI TT_NOSP __attribute__((noinline)) heard_frames(UINT64 now)
    {
        if (!stream_) return 0;
        UINT64 out = stream_->heard(now);
        out = out > pos_base_ ? out - pos_base_ : 0;
        if (__builtin_expect(!rates_ && ratio_ == 1.0, 1)) return out;
        return heard_frames_scaled_ms(out);
    }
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
            BYTE *dst = ring_ + (size_t)wpos_ * fmt_.block;
            if (src) { memcpy(dst, src, (size_t)k * fmt_.block); src += (size_t)k * fmt_.block; }
            else memset(dst, silence(), (size_t)k * fmt_.block);
            wpos_ = (wpos_ + k) % bufsize_;
            held_ += k;
            n -= k;
        }
    }
    /* one engine period */
    void tick(bool do_signal, bool periodic = false)
    {
        const bool meter = meter_active();
        if (capture_) {
            if (stream_) {
                /* what the server recorded, up to the free space: a server delivering in quanta larger
                 * than the period (PipeWire's graph may run at 1024/2048 frames) must not overrun the
                 * endpoint buffer; the rest waits in the server stream while the app drains it. Only
                 * force a one-period overrun drop if the buffer stays full across an entire period. */
                UINT32 budget = bufsize_ - held_;
                if (budget) {
                    cap_full_ = false;
                } else if (periodic && cap_full_) {
                    budget = period_frames_;
                } else if (periodic) {
                    cap_full_ = true;
                }
                size_t need = (size_t)period_frames_ * fmt_.block;
                if (staging2_.size() < need) {
                    if (!tt::try_vec_grow(staging2_, need)) return;
                    staging2_.resize(need);
                }
                float pk[32] = {};
                bool any = false, got_any = false;
                while (budget) {
                    UINT32 want = budget < period_frames_ ? budget : period_frames_;
                    UINT32 got = stream_->read(staging2_.data(), want);
                    if (got) { got_any = true; put_frames(staging2_.data(), got); if (meter) { measure_peaks(staging2_.data(), got, pk); any = true; } }
                    budget -= got;
                    if (got < want) break;
                }
                if (got_any) cap_end_ = stream_->read_time();
                if (any) store_peaks(pk);   /* servers deliver in quanta larger than the period: keep the last ones until they expire */
            } else { put_frames(nullptr, period_frames_); cap_end_ = tt_qpc_fast_100ns(); if (meter) { float pk[32] = {}; store_peaks(pk); } }   /* the null endpoint records silence in real time */
            UINT32 unread = getbuf_pending_ && held_ >= getbuf_frames_ ? held_ - getbuf_frames_ : held_;
            if (event_mode_ && event_ && unread >= period_frames_) signal_event();
            return;
        }
        if (ratio_ != 1.0) { tick_resampled(do_signal); return; }
        UINT32 n = period_frames_;
        if (stream_) {
            n = stream_->writable();   /* the server's demand paces us to the device clock */
            if (n > held_) n = held_;
            if (n) {
                size_t need = (size_t)n * fmt_.block;
                if (staging2_.size() < need) {
                    if (!tt::try_vec_grow(staging2_, need)) return;
                    staging2_.resize(need);
                }
                BYTE *dst = staging2_.data();
                UINT32 rpos = (wpos_ + bufsize_ - held_) % bufsize_;
                UINT32 first = bufsize_ - rpos < n ? bufsize_ - rpos : n;
                memcpy(dst, ring_ + (size_t)rpos * fmt_.block, (size_t)first * fmt_.block);
                if (n > first) memcpy(dst + (size_t)first * fmt_.block, ring_, (size_t)(n - first) * fmt_.block);
                apply_volume(dst, n);
                out_write(dst, n);
                written_ += n;
            }
            if (n && meter) { float pk[32] = {}; measure_peaks(staging2_.data(), n, pk); store_peaks(pk); }   /* the server takes quanta, not every period */
            if (__builtin_expect(tt_debug > 2, 0)) tt_log("audio tick n=%u held=%u written=%llu heard=%llu latency=%llu\n", n, held_, (unsigned long long)written_,
                                     (unsigned long long)heard_frames(tt_qpc_fast_100ns()), (unsigned long long)device_latency_frames());
        } else {
            if (n > held_) n = held_;
            if (null_stalled()) n = 0;   /* test knob: a server that takes nothing for a while */
            /* the null endpoint: what would have gone out, for the meters */
            if (meter) {
                float pk[32] = {};
                if (n) {
                    size_t need = (size_t)n * fmt_.block;
                    if (staging2_.size() < need) {
                        if (!tt::try_vec_grow(staging2_, need)) return;
                        staging2_.resize(need);
                    }
                    UINT32 rpos = (wpos_ + bufsize_ - held_) % bufsize_, first = bufsize_ - rpos < n ? bufsize_ - rpos : n;
                    memcpy(staging2_.data(), ring_ + (size_t)rpos * fmt_.block, (size_t)first * fmt_.block);
                    if (n > first) memcpy(staging2_.data() + (size_t)first * fmt_.block, ring_, (size_t)(n - first) * fmt_.block);
                    apply_volume(staging2_.data(), n);
                    measure_peaks(staging2_.data(), n, pk);
                }
                store_peaks(pk);
            }
        }
        held_ -= n;
        consumed_ += n;
        if (do_signal && event_mode_ && event_) signal_event();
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
    static inline float clamp_sample(float s)
    {
        return !(s >= -1.0f) ? (s < -1.0f ? -1.0f : 0.0f) : (s > 1.0f ? 1.0f : s);
    }
    void sample_put(BYTE *f, unsigned c, float v) const
    {
        v = clamp_sample(v);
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
    void tick_resampled(bool do_signal)
    {
        UINT32 want = stream_ ? stream_->writable() : period_frames_, n = 0;
        UINT32 cap_frames = fmt_.block ? (UINT32)(staging2_.size() / fmt_.block) : 0;
        if (want > cap_frames) want = cap_frames;   /* bounded to pre-sized staging2_: zero alloc on period thread */
        if (held_ >= 2) {   /* output frame i reads input frames floor(phase + i * ratio) and the next one */
            double fit = ((double)held_ - 2 - phase_) / ratio_;
            double fit_adv = ((double)held_ - phase_) / ratio_;
            UINT32 most = fit < 0 || fit_adv < 0 ? 0 : std::min((UINT32)fit + 1, (UINT32)fit_adv);
            n = want < most ? want : most;
        }
        const bool meter = meter_active();
        float pk[32] = {};
        if (n) {
            UINT32 rpos = (wpos_ + bufsize_ - held_) % bufsize_;
            if (fmt_.fmt == tt_audio_be::FMT_F32) {
                const float *ring = (const float *)ring_;
                float *out = (float *)staging2_.data();
                unsigned ch = fmt_.channels;
                for (UINT32 i = 0; i < n; i++) {
                    double x = phase_ + i * ratio_;
                    UINT32 k = (UINT32)x;
                    float fr = (float)(x - k);
                    UINT32 ia = (rpos + k) % bufsize_;
                    UINT32 ib = ia + 1 < bufsize_ ? ia + 1 : 0;
                    const float *a = ring + (size_t)ia * ch;
                    const float *b = ring + (size_t)ib * ch;
                    float *o = out + (size_t)i * ch;
                    if (ch == 2) {
                        float v0 = a[0] + (b[0] - a[0]) * fr;
                        float v1 = a[1] + (b[1] - a[1]) * fr;
                        o[0] = clamp_sample(v0);
                        o[1] = clamp_sample(v1);
                    } else {
                        for (unsigned c = 0; c < ch; c++) {
                            float v = a[c] + (b[c] - a[c]) * fr;
                            o[c] = clamp_sample(v);
                        }
                    }
                }
            } else {
                for (UINT32 i = 0; i < n; i++) {
                    double x = phase_ + i * ratio_;
                    UINT32 k = (UINT32)x;
                    float fr = (float)(x - k);
                    const BYTE *a = ring_ + (size_t)((rpos + k) % bufsize_) * fmt_.block;
                    const BYTE *b = ring_ + (size_t)((rpos + k + 1) % bufsize_) * fmt_.block;
                    BYTE *o = staging2_.data() + (size_t)i * fmt_.block;
                    for (unsigned c = 0; c < fmt_.channels; c++) { float va = sample_get(a, c); sample_put(o, c, va + (sample_get(b, c) - va) * fr); }
                }
            }
            apply_volume(staging2_.data(), n);
            if (meter) measure_peaks(staging2_.data(), n, pk);
            if (stream_) { out_write(staging2_.data(), n); written_ += n; }
            double end = phase_ + n * ratio_;
            UINT32 adv = (UINT32)end;
            if (adv >= held_) { adv = held_; phase_ = 0.0; }
            else phase_ = end - adv;
            held_ -= adv;
            consumed_ += adv;
        }
        if ((n || !stream_) && meter) store_peaks(pk);
        if (do_signal && event_mode_ && event_) signal_event();
    }
public:
    HRESULT set_sample_rate(float rate)
    {
        ClientGuard l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
        if (gone()) return AUDCLNT_E_DEVICE_INVALIDATED;
        if (!rate_adjust_) return E_INVALIDARG;   /* only streams initialized with AUDCLNT_STREAMFLAGS_RATEADJUST */
        double r = (double)rate / fmt_.rate;
        if (!(r >= 0.25 && r <= 4.0)) return E_INVALIDARG;
        if (r < 1.0) {
            size_t want_frames = (size_t)ceil((double)bufsize_ / r);
            size_t want_bytes = 0;
            if (!tt::checked_mul(want_frames, (size_t)fmt_.block, &want_bytes)) return E_OUTOFMEMORY;
            if (want_bytes > staging2_.size()) {
                if (!tt::try_vec_grow(staging2_, want_bytes)) return E_OUTOFMEMORY;
                staging2_.resize(want_bytes);
            }
        }
        if (UINT64 out = written_ - pos_base_; stream_) {
            if (!rates_) rate_at_[rates_++] = { 0, 0 };
            if (rate_at_[rates_ - 1].out != out) {
                if (rates_ == RATES) for (rates_ = 1; rates_ < RATES / 2; rates_++) rate_at_[rates_] = rate_at_[2 * rates_];   /* full: every other one stays */
                rate_at_[rates_++] = { out, consumed_ };
            }
        }
        ratio_ = r;
        TT_TRACE("audio: SetSampleRate %.1f Hz (stream %u Hz)\n", (double)rate, fmt_.rate);
        return S_OK;
    }
    bool rate_adjust() const { return rate_adjust_; }
    IAudioClockAdjustment *clock_adjust() { AddRef(); return &adjust_; }
    SessionControl *session_ctl_ = nullptr;   /* GetService(IAudioSessionControl): one object per client (lock_) */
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
        if (!until) return false;
        if (now_100ns() < until) return true;
        __atomic_compare_exchange_n(&meter_until_, &until, 0, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
        return false;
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

    static struct timespec ts_add_ns(struct timespec base, int64_t delta_ns)
    {
        int64_t ns = (int64_t)base.tv_nsec + delta_ns;
        base.tv_sec += (time_t)(ns / 1000000000LL);
        base.tv_nsec = (long)(ns % 1000000000LL);
        if (base.tv_nsec < 0) { base.tv_nsec += 1000000000L; base.tv_sec--; }
        return base;
    }
    static int64_t ts_diff_ns(const struct timespec &a, const struct timespec &b)
    {
        return ((int64_t)a.tv_sec - (int64_t)b.tv_sec) * 1000000000LL + ((int64_t)a.tv_nsec - (int64_t)b.tv_nsec);
    }

    void run()
    {
        tt_mmcss_scope mmcss("Pro Audio");   /* the engine's period thread, like audiodg's on Windows */
        uint64_t rate_hz = fmt_.rate ? fmt_.rate : 48000;
        uint64_t p_num = (uint64_t)period_frames_ * 1000000000ULL;
        int64_t period_ns = (int64_t)(p_num / rate_hz);
        uint64_t period_rem = p_num % rate_hz;
        if (period_ns < 100000) { period_ns = (int64_t)period_ * 100; period_rem = 0; }
        uint64_t rem_acc = 0;
        auto advance_next = [&](struct timespec &ts) {
            int64_t step = period_ns;
            rem_acc += period_rem;
            if (rem_acc >= rate_hz) { rem_acc -= rate_hz; step++; }
            ts = ts_add_ns(ts, step);
        };

        auto clock_now = [&](struct timespec *t) { if (stream_) stream_->now(t); else clock_gettime(CLOCK_MONOTONIC, t); };
        struct timespec next;
        clock_now(&next);   /* Start() may come before this thread first runs: never sleep on an unset deadline */
        uint32_t rt_seq = 0;
        uint32_t last_underrun = 0;
        uint32_t prime_goal = 0;
        uint32_t seen_start_gen = 0;
        bool ev_pending = false;
        bool render_in_flight = false;
        bool prime_grace = false;
        struct timespec prime_ready_at = {};
        /* the server took a quantum: the periods follow its clock, not the system's (bug: gaps or refused periods as soon as the
         * two were a cushion apart), by an eighth of the difference and 3 % of the quantum at most */
        uint64_t pace_frames = 0, pace_time = 0;
        int64_t pace_ahead = 0;   /* ns the device is ahead of the periods */
        auto follow_device = [&]() {
            uint64_t t, f = stream_->total_frames(&t);
            if (!f) return;   /* the last quantum was before Start */
            int64_t took = (int64_t)((f - pace_frames) * 1000000000 / rate_hz), diff = took - (int64_t)(t - pace_time) * 100;
            bool known = pace_frames && diff < took + period_ns && -diff < took + period_ns;   /* else it stood still, or the PC slept */
            pace_frames = f;
            pace_time = t;
            if (!known) return;
            pace_ahead += diff;
            int64_t step = std::clamp(pace_ahead / 8000 * 1000, -took / 32, took / 32);
            pace_ahead -= step;
            next = ts_add_ns(next, -step);
        };
        auto calc_prime_goal = [&](bool full_quantum) -> uint32_t {
            if (!event_mode_ || !event_ || capture_ || !stream_) return 0;
            uint32_t cap_goal = stream_->buffered_frames(period_frames_);
            uint32_t goal;
            if (full_quantum && shared_ && cap_goal > 2u * period_frames_) {
                /* Startup / RT underrun recovery: fill up to one full server quantum while keeping
                 * at least one period writable in the server ring so AudioClient::ring_ never overflows. */
                goal = cap_goal - period_frames_;
                if (goal > bufsize_) goal = bufsize_;
            } else {
                /* Post-quantum low-cushion refill: require strictly > 1 period queued (period + 1)
                 * so 1-period-per-event apps add one cushion period without overflowing a 3-period ring. */
                goal = (shared_ && cap_goal > 2u * period_frames_) ? period_frames_ + 1u : period_frames_;
                if (shared_ && bufsize_ > period_frames_ && goal > bufsize_ - period_frames_)
                    goal = bufsize_ - period_frames_;
            }
            if (goal > cap_goal) goal = cap_goal;
            return goal;
        };
        auto mark_drained = [&]() {
            render_in_flight = false;
            struct timespec t;
            clock_now(&t);
            prime_ready_at = ts_add_ns(t, period_ns / 8);
            prime_grace = true;
        };
        auto drain_render = [&]() {
            if (!capture_ && held_ > 0 && stream_->writable() > 0) {
                UINT64 c0 = consumed_;
                tick(false);
                if (consumed_ > c0) mark_drained();
            }
        };
        /* nothing to do until the owner calls (tt_audio_client_rests) or the device goes; lock_ held */
        auto rest = [&]() {
            uint32_t wseq = stream_->wake_seq();   /* first: who ends the rest changes something and wakes then */
            if (gone()) return;
            uint64_t since = __atomic_load_n(&be.no_def_since[flow_], __ATOMIC_ACQUIRE), gone_for = since ? now_100ns() - since : 0;
            struct timespec until;
            clock_now(&until);
            until = ts_add_ns(until, since && gone_for < NO_DEFAULT_TIME ? (int64_t)(NO_DEFAULT_TIME - gone_for) * 100 + 1000000 : 3600000000000LL);
            stream_->rest(true);
            lock_.unlock();
            stream_->wait_event(rt_seq, wseq, &until);
            lock_.lock();
            stream_->rest(false);
            clock_now(&next);
            rem_acc = 0;
        };
        lock_.lock();
        while (!quit_) {
            if (gone()) {
                if (event_mode_ && event_) signal_event();
                break;
            }
            if (!stream_) open_late();
            if (!started_) {
                ev_pending = false;
                if (draining_ && !stream_->queued_frames()) { draining_ = false; cork(true); }
                if (rests_ && !draining_ && stream_) { rest(); continue; }
                /* an event-driven stream that ran once keeps signalling its event every period while
                 * stopped (also after Reset), like the Windows engine (bug: the event went quiet) */
                if (!(was_started_ && event_mode_ && event_) && !draining_) {
                    uint32_t seq = __atomic_load_n(&cond_seq_, __ATOMIC_SEQ_CST);
                    if (__atomic_load_n(&invalidated_, __ATOMIC_SEQ_CST)) continue;
                    lock_.unlock();
                    syscall(SYS_futex, &cond_seq_, FUTEX_WAIT_PRIVATE, seq, NULL, NULL, 0);
                    lock_.lock();
                    clock_now(&next);
                    rem_acc = 0;
                    continue;
                }
                int rc;
                if (draining_) {
                    uint32_t wseq = stream_->wake_seq();
                    lock_.unlock();
                    rc = stream_->wait_event(rt_seq, wseq, &next) == 0 ? ETIMEDOUT : 0;
                    lock_.lock();
                } else {
                    uint32_t seq = __atomic_load_n(&cond_seq_, __ATOMIC_SEQ_CST);
                    if (__atomic_load_n(&invalidated_, __ATOMIC_SEQ_CST)) continue;
                    lock_.unlock();
                    long fr = syscall(SYS_futex, &cond_seq_, FUTEX_WAIT_BITSET_PRIVATE, seq, &next, NULL, FUTEX_BITSET_MATCH_ANY);
                    rc = (fr < 0 && errno == ETIMEDOUT) ? ETIMEDOUT : 0;
                    lock_.lock();
                }
                if (rc == ETIMEDOUT) {
                    if (event_mode_ && event_ && !rests_) signal_event();
                    advance_next(next);
                    struct timespec now;
                    clock_now(&now);
                    if (ts_diff_ns(now, next) > 4 * period_ns) { next = now; rem_acc = 0; }
                }
                if (started_) {
                    clock_now(&next);
                    rem_acc = 0;
                }
                continue;
            }
            if (!stream_) {
                /* Null endpoint (headless/bwrap/TITANIA_AUDIO=null): monotonic period cadence, woken immediately by cond_signal() */
                tick(!resting());
                count_empty();
                advance_next(next);
                struct timespec now;
                clock_now(&now);
                if (ts_diff_ns(now, next) > 4 * period_ns) { next = now; rem_acc = 0; }   /* fell far behind */
                for (;;) {
                    if (quit_ || !started_ || __atomic_load_n(&invalidated_, __ATOMIC_SEQ_CST)) break;
                    clock_now(&now);
                    if (ts_diff_ns(now, next) >= 0) break;
                    uint32_t seq = __atomic_load_n(&cond_seq_, __ATOMIC_SEQ_CST);
                    lock_.unlock();
                    long fr = syscall(SYS_futex, &cond_seq_, FUTEX_WAIT_BITSET_PRIVATE, seq, &next, NULL, FUTEX_BITSET_MATCH_ANY);
                    lock_.lock();
                    if (fr < 0 && errno == ETIMEDOUT) break;
                }
                continue;
            }

            /* PipeWire-backed stream: decouple RT ring pumping from WASAPI period event pacing.
             * Render drains AudioClient::ring_ -> PwStream::ring_ immediately on Start, RT process()
             * wake (w == 1), ReleaseBuffer() wake (w == -1), or period tick, while WASAPI events fire
             * strictly once per exact period_ns (zero fractional-period loss at any PipeWire quantum).
             * On under-primed startup or after an RT underrun (e.g. PipeWire quantum > WASAPI buffer),
             * deliver 1-2 handshake-paced priming wakeups so a 1-period-per-event app rebuilds the
             * cushion instead of locking into permanent per-quantum underruns. */
            if (resting()) {
                rest();
                if (held_) seen_start_gen = start_gen_ - 1;   /* goes on as after Start */
                continue;
            }
            if (seen_start_gen != start_gen_) {
                seen_start_gen = start_gen_;
                clock_now(&next);
                rem_acc = 0;
                ev_pending = false;
                prime_goal = 0;
                render_in_flight = false;
                prime_grace = false;
                pace_frames = 0;
                pace_ahead = 0;
                last_underrun = stream_->underrun_seq();
                drain_render();
                prime_grace = false;   /* no grace delay needed before Start's initial periodic event */
                if (!capture_ && event_mode_ && event_) {
                    uint32_t g = calc_prime_goal(true);
                    if (g && stream_->queued_frames() < g) prime_goal = g;
                }
            } else {
                drain_render();
            }

            struct timespec now;
            clock_now(&now);
            bool overdue = false, give = false;   /* the event: once lock_ is free (bug: who woke up for it slept again at lock_) */
            if (ts_diff_ns(now, next) >= 0) {
                if (capture_) {
                    tick(true, true);
                } else {
                    UINT64 c0 = consumed_;
                    tick(false);
                    if (consumed_ > c0) mark_drained();
                    if (event_mode_ && event_) {
                        if (!shared_ && bufsize_ - held_ < period_frames_ && !ev_pending) {
                            /* Exclusive mode (bufsize == period): defer briefly until RT drain frees a full period */
                            ev_pending = true;
                        } else {
                            ev_pending = false;
                            render_in_flight = true;
                            prime_grace = false;
                            give = true;
                            count_empty();
                        }
                    }
                }
                advance_next(next);
                if (ts_diff_ns(now, next) > 4 * period_ns) { next = now; rem_acc = 0; advance_next(next); }
                if (ts_diff_ns(now, next) >= 0) overdue = true;
            }
            if (!capture_ && ev_pending && bufsize_ - held_ >= period_frames_) {
                ev_pending = false;
                if (event_mode_ && event_) {
                    render_in_flight = true;
                    prime_grace = false;
                    give = true;
                }
            }
            bool waiting_prime_grace = false;
            if (!capture_ && prime_goal) {
                if (stream_->queued_frames() >= prime_goal) {
                    prime_goal = 0;
                    prime_grace = false;
                } else if (!render_in_flight && event_mode_ && event_ &&
                           stream_->writable() >= period_frames_ &&
                           bufsize_ - held_ >= period_frames_ &&
                           ts_diff_ns(next, now) >= period_ns / 4) {
                    if (prime_grace && ts_diff_ns(prime_ready_at, now) > 0) {
                        waiting_prime_grace = true;
                    } else {
                        render_in_flight = true;
                        prime_grace = false;
                        ev_pending = false;
                        give = true;
                    }
                }
            }

            uint32_t wseq = stream_->wake_seq();
            struct timespec wait_dl = overdue ? ts_add_ns(now, period_ns / 4) : next;
            if (waiting_prime_grace && ts_diff_ns(wait_dl, prime_ready_at) > 0) wait_dl = prime_ready_at;
            lock_.unlock();
            if (give) signal_event();
            int w = stream_->wait_event(rt_seq, wseq, &wait_dl);
            lock_.lock();
            if (quit_) break;
            if (gone()) {
                if (event_mode_ && event_) signal_event();
                break;
            }
            if (!started_) {
                clock_now(&next);
                rem_acc = 0;
                ev_pending = false;
                continue;
            }
            if (w == 1) {
                /* PipeWire RT process() callback: pump/drain immediately without altering `next`. */
                if (capture_) tick(true);
                else {
                    UINT64 c0 = consumed_;
                    tick(false);
                    if (consumed_ > c0) mark_drained();
                    if (event_mode_) follow_device();
                    uint32_t u = stream_->underrun_seq();
                    uint32_t qd = stream_->queued_frames();
                    bool underrun = (u != last_underrun);
                    uint32_t g = calc_prime_goal(underrun);
                    bool low_cushion = shared_ && g > period_frames_ && qd < period_frames_;
                    if (underrun || low_cushion) {
                        last_underrun = u;
                        if (g && qd < g && g > prime_goal) prime_goal = g;
                    }
                }
            } else if (w == -1) {
                /* Control / ReleaseBuffer() wake: drain freshly rendered frames immediately. */
                drain_render();
            }
        }
        lock_.unlock();
    }

    void cond_signal()
    {
        __atomic_add_fetch(&cond_seq_, 1u, __ATOMIC_SEQ_CST);
        syscall(SYS_futex, &cond_seq_, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    }

    Device *dev_;
    int flow_;
    bool follow_default_;
    uint32_t cond_seq_ = 0;
    pthread_t thread_;
    bool thread_started_ = false, initialized_ = false, started_ = false, quit_ = false, event_mode_ = false, shared_ = true, low_latency_ = false, cap_full_ = false;
    /* TITANIA_TEST_AUDIO_STALL=start_ms:len_ms: the null endpoint consumes nothing from start_ms to
     * start_ms + len_ms after the stream's creation (tests of what runs above a stalled server) */
    uint64_t created_ = tt_monotonic_100ns();
    /* the endpoint was removed or the backend stream died (sticky as on Windows: the client stays
     * invalidated even when the same endpoint comes back, since Device objects are reused) */
    mutable bool invalidated_ = false;
    WINAPI __attribute__((noinline, cold)) bool gone_ms() const { return gone(); }
    __attribute__((always_inline)) bool gone_fast_ms() const
    {
        if (__builtin_expect(__atomic_load_n(&invalidated_, __ATOMIC_ACQUIRE), 0)) return true;
        if (__builtin_expect(stream_ != nullptr && __atomic_load_n(&stream_->invalidated_flag_, __ATOMIC_ACQUIRE), 0))
            return gone_ms();
        if (follow_default()) {
            if (__builtin_expect(__atomic_load_n(&be.no_def_since[flow_], __ATOMIC_ACQUIRE) != 0, 0))
                return gone_ms();
        } else if (__builtin_expect(__atomic_load_n(&device()->state, __ATOMIC_ACQUIRE) != DEVICE_STATE_ACTIVE, 0)) {
            return gone_ms();
        }
        return false;
    }
    bool gone() const
    {
        if (__atomic_load_n(&invalidated_, __ATOMIC_ACQUIRE)) return true;
        if (stream_ && stream_->is_invalidated()) {
            __atomic_store_n(&invalidated_, true, __ATOMIC_RELEASE);
            return true;
        }
        bool active = __atomic_load_n(&device()->state, __ATOMIC_ACQUIRE) == DEVICE_STATE_ACTIVE;   /* first: stand_in_follows_default */
        if (follow_default()) {
            /* no device of this direction is left: lost, as documented (AUDCLNT_E_DEVICE_INVALIDATED, "Recovering from an
             * Invalid-Device Error"). Not at once: a Bluetooth headset that changes its profile is away for a second or two, and
             * the server moves the stream back by itself. The stream thread looks every period and sets the event. */
            uint64_t since = __atomic_load_n(&be.no_def_since[flow_], __ATOMIC_ACQUIRE);
            if (!since || now_100ns() - since < NO_DEFAULT_TIME) return false;
        } else if (active) return false;
        __atomic_store_n(&invalidated_, true, __ATOMIC_RELEASE);
        return true;
    }
    static constexpr uint64_t NO_DEFAULT_TIME = 30000000;   /* 3 s */
    /* rests_: tt_audio_client_rests. The stream runs, but was empty when each of the last events was given, and nothing came:
     * the owner knows, there is nothing to tell it until it writes */
    static constexpr uint8_t REST_TICKS = 5;
    bool rests_ = false;
    uint8_t empty_ticks_ = 0;   /* events given with nothing held, since the last ReleaseBuffer or Start */
    void count_empty() { empty_ticks_ = held_ ? 0 : std::min<uint8_t>(empty_ticks_ + 1, REST_TICKS); }
    bool resting() const { return rests_ && !capture_ && !held_ && empty_ticks_ >= REST_TICKS; }
    bool stall_on_ = false;
    uint64_t stall_start_ms_ = 0, stall_end_ms_ = 0;
    bool null_stalled() const
    {
        if (!stall_on_) return false;
        uint64_t t = tt_monotonic_100ns() - created_;
        return t >= stall_start_ms_ * 10000ULL && t < stall_end_ms_ * 10000ULL;
    }
    bool capture_ = false, loopback_ = false, discont_ = false, pkt_valid_ = false, was_started_ = false, rate_adjust_ = false;
    REFERENCE_TIME latency_ = 0;
    /* IAudioClockAdjustment: the application's frames per output frame, the interpolation phase, and
     * where the ratio changed (output frames since pos_base_, application frames; the first entry is where the stream began;
     * none: it never changed) */
    double ratio_ = 1.0, phase_ = 0.0;
    static constexpr unsigned RATES = 32;
    struct RateAt { UINT64 out, in; } rate_at_[RATES];
    unsigned rates_ = 0;
    DWORD pkt_flags_ = 0;
    UINT64 pkt_qpc_ = 0;
    Format fmt_ = {};
    REFERENCE_TIME period_ = DEF_PERIOD;
    UINT32 period_frames_ = 0, bufsize_ = 0, wpos_ = 0, held_ = 0, getbuf_frames_ = 0, carry_n_ = 0;
    uint32_t start_gen_ = 0;
    BYTE *ring_ = nullptr;
    std::vector<BYTE> staging_;
    BYTE *getbuf_ptr_ = nullptr;
    BYTE carry_[18 * 4];
    bool getbuf_pending_ = false;
    UINT64 consumed_ = 0, last_pos_ = 0, written_ = 0, pos_base_ = 0, read_pos_ = 0, captured_ = 0;
    UINT64 cap_end_ = 0;   /* when the last recorded frame in ring_ came in (QPC) */
    bool draining_ = false;   /* stopped, but the server still plays what is in its ring */
    tt_object *event_ = nullptr;
    tt_audio_be::Stream *stream_ = nullptr;
    tt_audio_be::Stream *late_ = nullptr;   /* stream thread: opened, the server has not answered yet (open_late) */
    UINT64 late_next_ = 0, late_pause_ = 10000000;
    uint32_t late_gen_ = 0;   /* be.def_gen at the last look */
    std::vector<BYTE> staging2_;   /* period-thread scratch: never the buffer handed to the application */
    Session *session_ = nullptr;        /* guarded by sess_lock */
    uint32_t sess_gen_ = 0;             /* bumped under sess_lock whenever session_ changes */
    Session *run_sess_ = nullptr;       /* thread-private to run() (released after pthread_join) */
    uint32_t run_sess_gen_ = 0;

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
        size_t amb_need = 0;
        if (!tt::checked_mul((size_t)n, (size_t)oc, &amb_need) || !tt::try_vec_grow(amb_out_, amb_need)) return;
        amb_out_.resize(amb_need);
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
    HRESULT WINAPI TT_NOSP GetBuffer(UINT32 n, BYTE **data) override { return c_->get_buffer(n, data); }
    HRESULT WINAPI TT_NOSP ReleaseBuffer(UINT32 n, DWORD flags) override { return c_->release_buffer(n, flags); }
};

class CaptureClient final : public Service<CaptureClient, IAudioCaptureClient> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioCaptureClient }); }
    HRESULT WINAPI TT_NOSP GetBuffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpcpos) override
    { return c_->cap_get_buffer(data, frames, flags, devpos, qpcpos); }
    HRESULT WINAPI TT_NOSP ReleaseBuffer(UINT32 n) override { return c_->cap_release_buffer(n); }
    HRESULT WINAPI TT_NOSP GetNextPacketSize(UINT32 *n) override { return c_->cap_next_packet(n); }
};

class Clock2 final : public tt::Com<Clock2, IAudioClock2> {
    tt::IUnknown *clock_;
    AudioClient *c_;
public:
    Clock2(tt::IUnknown *clock, AudioClient *c) : clock_(clock), c_(c) { clock_->AddRef(); }
    ~Clock2() { clock_->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IAudioClock2) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<IAudioClock2 *>(this), static_cast<IAudioClock2 *>(this)); }
        return clock_->QueryInterface(g, out);
    }
    HRESULT WINAPI TT_NOSP GetDevicePosition(UINT64 *pos, UINT64 *qpc) override { if (!pos) return E_POINTER; return c_->position(pos, qpc, true); }
};

class Clock final : public Service<Clock, IAudioClock> {
    static HRESULT WINAPI [[gnu::noinline, gnu::cold]] qi_clock2_cold(Clock *self, AudioClient *c, void **out)
    {
        auto *p = new (std::nothrow) Clock2(self, c);
        if (!p) return E_OUTOFMEMORY;
        return tt_com_qi_publish_ref(out, static_cast<IAudioClock2 *>(p), static_cast<IAudioClock2 *>(p));
    }
public:
    using Service::Service;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IAudioClock2) return qi_clock2_cold(this, c_, out);
        return qi(g, out, { &IID_IAudioClock });
    }
    HRESULT WINAPI TT_NOSP GetFrequency(UINT64 *f) override
    {
        if (!f) return E_POINTER;
        UINT64 v = c_->frequency();
        return tt_probe_poke_copy(f, &v, sizeof(v)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetPosition(UINT64 *pos, UINT64 *qpc) override { if (!pos) return E_POINTER; return c_->position(pos, qpc, false); }
    HRESULT WINAPI TT_NOSP GetCharacteristics(DWORD *c) override
    {
        if (!c) return E_POINTER;
        return tt::com_poke_u32_ms(c, 1u /* AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ */) ? S_OK : E_POINTER;
    }
};

/* session volume: from IAudioClient::GetService and IAudioSessionManager::GetSimpleAudioVolume */
class SimpleVolume final : public tt::Com<SimpleVolume, ISimpleAudioVolume> {
    Session *s_;
    AudioClient *owner_;   /* from IAudioClient::GetService: keeps the client alive, like every service */
    Session *cur_session() const
    {
        Session *s = owner_ ? owner_->session_ref() : nullptr;
        if (!s) { session_addref(s_); s = s_; }
        return s;
    }
    [[gnu::noinline]] HRESULT WINAPI TT_NOSP set_master_vol_impl(float v, const GUID *ctx)
    {
        GUID g = GUID_NULL_;
        if (ctx && !tt_peek_copy(&g, ctx, sizeof g)) return E_POINTER;
        PlainSessionRef s(cur_session());
        { tt::ScopedLock l(sess_lock); s->master = v; s->vol_publish_locked(); }
        session_volume_changed(s, &g);
        return S_OK;
    }
    [[gnu::noinline]] HRESULT WINAPI TT_NOSP set_mute_impl(BOOL m, const GUID *ctx)
    {
        GUID g = GUID_NULL_;
        if (ctx && !tt_peek_copy(&g, ctx, sizeof g)) return E_POINTER;
        PlainSessionRef s(cur_session());
        { tt::ScopedLock l(sess_lock); s->mute = m; s->vol_publish_locked(); }
        session_volume_changed(s, &g);
        return S_OK;
    }
public:
    explicit SimpleVolume(Session *s, AudioClient *owner = nullptr) : s_(s), owner_(owner) { session_addref(s_); if (owner_) owner_->AddRef(); }
    ~SimpleVolume() { session_release(s_); if (owner_) owner_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ISimpleAudioVolume }); }
    HRESULT WINAPI SetMasterVolume(float v, const GUID *ctx) override
    {
        if (!vol_ok(v)) return E_INVALIDARG;
        return set_master_vol_impl(v, ctx);
    }
    HRESULT WINAPI GetMasterVolume(float *v) override
    {
        if (!v) return NULL_REF_;
        float val;
        { PlainSessionRef s(cur_session()); tt::ScopedLock l(sess_lock); val = s->master; }
        return audio_poke_f32(v, val) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetMute(BOOL m, const GUID *ctx) override { return set_mute_impl(m, ctx); }
    HRESULT WINAPI GetMute(BOOL *m) override
    {
        if (!m) return NULL_REF_;
        BOOL val;
        { PlainSessionRef s(cur_session()); tt::ScopedLock l(sess_lock); val = s->mute; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(m), (uint32_t)val) ? S_OK : E_POINTER;
    }
};

class ChannelVolume final : public tt::Com<ChannelVolume, IChannelAudioVolume> {
    Session *s_;
    AudioClient *owner_;
    Session *cur_session() const
    {
        Session *s = owner_ ? owner_->session_ref() : nullptr;
        if (!s) { session_addref(s_); s = s_; }
        return s;
    }
    UINT32 ch_count_locked(Session *s) const
    {
        if (owner_) return owner_->channels();
        unsigned dch = s->dev ? __atomic_load_n(&s->dev->channels, __ATOMIC_ACQUIRE) : 0;
        return dch ? dch : (s->channels ? s->channels : 2);
    }
    UINT32 ch_count(Session *s) const
    {
        if (owner_) return owner_->channels();
        tt::ScopedLock l(sess_lock);
        return ch_count_locked(s);
    }
    [[gnu::noinline]] void WINAPI changed(Session *s, DWORD which, const GUID *ctx)
    {
        GUID g = ctx ? *ctx : GUID_NULL_;
        UINT32 n;
        float v[32];
        { tt::SysvScopedLock l(sess_lock); n = ch_count_locked(s); memcpy(v, s->chvol, sizeof v); }
        session_notify(s, [g, n, v, which](IAudioSessionEvents *c) { float t[32]; memcpy(t, v, sizeof t); GUID gg = g; c->OnChannelVolumeChanged(n, t, which, &gg); });
    }
    [[gnu::noinline]] HRESULT WINAPI TT_NOSP set_channel_vol_impl(UINT32 i, float v, const GUID *ctx)
    {
        GUID g = GUID_NULL_;
        if (ctx && !tt_peek_copy(&g, ctx, sizeof g)) return E_POINTER;
        PlainSessionRef s(cur_session());
        {
            tt::ScopedLock l(sess_lock);
            if (i >= ch_count_locked(s)) return E_INVALIDARG;
            s->chvol[i] = v;
            s->vol_publish_locked();
        }
        changed(s, i, &g);
        return S_OK;
    }
    [[gnu::noinline]] HRESULT WINAPI TT_NOSP set_all_vols_impl(UINT32 n, const float *v, const GUID *ctx)
    {
        GUID g = GUID_NULL_;
        if (ctx && !tt_peek_copy(&g, ctx, sizeof g)) return E_POINTER;
        if (n > 32) return E_INVALIDARG;
        {
            PlainSessionRef s(cur_session());
            if (n != ch_count(s)) return E_INVALIDARG;
        }
        float tmp[32];
        if (n && !tt_peek_copy(tmp, v, n * sizeof(float))) return E_POINTER;
        for (UINT32 i = 0; i < n; i++) {
            if (!vol_ok(tmp[i])) return E_INVALIDARG;
        }
        PlainSessionRef s(cur_session());
        {
            tt::ScopedLock l(sess_lock);
            if (n != ch_count_locked(s)) return E_INVALIDARG;
            for (UINT32 i = 0; i < n; i++) s->chvol[i] = tmp[i];
            s->vol_publish_locked();
        }
        changed(s, (DWORD)-1, &g);
        return S_OK;
    }
public:
    explicit ChannelVolume(Session *s, AudioClient *owner = nullptr) : s_(s), owner_(owner) { session_addref(s_); if (owner_) owner_->AddRef(); }
    ~ChannelVolume() { session_release(s_); if (owner_) owner_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IChannelAudioVolume }); }
    HRESULT WINAPI GetChannelCount(UINT32 *n) override
    {
        if (!n) return NULL_REF_;
        UINT32 count = 0;
        {
            PlainSessionRef s(cur_session());
            count = ch_count(s);
        }
        return tt::com_poke_u32_ms(n, count) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetChannelVolume(UINT32 i, float v, const GUID *ctx) override
    {
        if (!vol_ok(v)) return E_INVALIDARG;
        return set_channel_vol_impl(i, v, ctx);
    }
    HRESULT WINAPI GetChannelVolume(UINT32 i, float *v) override
    {
        if (!v) return NULL_REF_;
        if (!audio_touch_write(v)) return E_POINTER;
        float val = 0.0f;
        {
            PlainSessionRef s(cur_session());
            tt::ScopedLock l(sess_lock);
            if (i >= ch_count_locked(s)) return E_INVALIDARG;
            val = s->chvol[i];
        }
        return audio_poke_f32(v, val) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetAllVolumes(UINT32 n, const float *v, const GUID *ctx) override
    {
        if (!v) return NULL_REF_;
        return set_all_vols_impl(n, v, ctx);
    }
    HRESULT WINAPI TT_NOSP GetAllVolumes(UINT32 n, float *v) override
    {
        if (!v) return NULL_REF_;
        float tmp[32];
        {
            PlainSessionRef s(cur_session());
            tt::ScopedLock l(sess_lock);
            if (n != ch_count_locked(s) || n > 32) return E_INVALIDARG;
            for (UINT32 i = 0; i < n; i++) tmp[i] = s->chvol[i];
        }
        if (n && !tt_poke_copy(v, tmp, n * sizeof(float))) return E_POINTER;
        return S_OK;
    }
};

class StreamVolume final : public Service<StreamVolume, IAudioStreamVolume> {
public:
    using Service::Service;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioStreamVolume }); }
    HRESULT WINAPI GetChannelCount(UINT32 *n) override { return n && tt::com_poke_u32_ms(n, c_->channels()) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetChannelVolume(UINT32 i, float v) override
    {
        if (i >= c_->channels() || !vol_ok(v)) return E_INVALIDARG;
        ClientGuard l(c_->lock_); c_->chvol_[i] = v; return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetChannelVolume(UINT32 i, float *v) override
    {
        if (__builtin_expect(!audio_touch_write(v), 0))
            return E_POINTER;
        if (i >= c_->channels()) return E_INVALIDARG;
        float val;
        { ClientGuard l(c_->lock_); val = c_->chvol_[i]; }
        return audio_poke_f32(v, val) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP SetAllVolumes(UINT32 n, const float *v) override
    {
        if (!v) return E_POINTER;
        if (n != c_->channels() || n > 32) return E_INVALIDARG;
        float tmp[32];
        if (n && !tt_peek_copy(tmp, v, n * sizeof(float))) return E_POINTER;
        for (UINT32 i = 0; i < n; i++) {
            if (!vol_ok(tmp[i])) return E_INVALIDARG;
        }
        ClientGuard l(c_->lock_);
        memcpy(c_->chvol_, tmp, n * sizeof(float));
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetAllVolumes(UINT32 n, float *v) override
    {
        if (!v) return E_POINTER;
        if (n != c_->channels() || n > 32) return E_INVALIDARG;
        float tmp[32];
        { ClientGuard l(c_->lock_); memcpy(tmp, c_->chvol_, n * sizeof(float)); }
        if (n && !tt_poke_copy(v, tmp, n * sizeof(float))) return E_POINTER;
        return S_OK;
    }
};

WCHAR *co_u16dup(const std::u16string &s) { return tt_co_wcsdup(s.empty() ? empty_w : (const WCHAR *)s.c_str()); }
WCHAR *co_u8dup(const char *s)
{
    WCHAR *tmp = tt_u2w(s ? s : "", -1);
    if (!tmp) return nullptr;
    WCHAR *out = tt_co_wcsdup(tmp);
    free(tmp);
    return out;
}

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
    Meter(Device *d, Session *s) : d_(d), s_(s) { session_addref(s_); AudioClient::meter_add(); }
    ~Meter() { AudioClient::meter_sub(); session_release(s_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioMeterInformation }); }
    unsigned channels() const { return __atomic_load_n(&d_->channels, __ATOMIC_ACQUIRE); }
    HRESULT collect(float *pk, unsigned n)
    {
        for (unsigned c = 0; c < n; c++) { pk[c] = 0.0f; __asm__("" : "+m"(pk[c])); }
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
    HRESULT WINAPI TT_NOSP GetPeakValue(float *peak) override
    {
        if (!peak) return E_POINTER;
        float pk[32];
        unsigned n = channels();
        if (n > 32) n = 32;
        HRESULT hr = collect(pk, n);
        float best = 0.0f;
        for (unsigned c = 0; c < n; c++) if (pk[c] > best) best = pk[c];
        if (!tt_poke_copy(peak, &best, sizeof best)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI GetMeteringChannelCount(UINT *n) override
    {
        if (!n || !tt::com_poke_u32_ms(n, channels())) return E_POINTER;
        return __atomic_load_n(&d_->state, __ATOMIC_ACQUIRE) == DEVICE_STATE_ACTIVE ? S_OK : AUDCLNT_E_DEVICE_INVALIDATED;
    }
    HRESULT WINAPI TT_NOSP GetChannelsPeakValues(UINT32 n, float *peaks) override
    {
        if (!peaks) return E_POINTER;
        if (n != channels() || n > 32) return E_INVALIDARG;
        float pk[32];
        HRESULT hr = collect(pk, n);
        if (n && !tt_poke_copy(peaks, pk, n * sizeof *pk)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI QueryHardwareSupport(DWORD *mask) override
    {
        return mask && tt::com_poke_u32_ms(mask, 0u /* metered in software */) ? S_OK : E_POINTER;
    }
};

class SessionControl final : public tt::Com<SessionControl, IAudioSessionControl2> {
    Session *s_;
    AudioClient *owner_;   /* from IAudioClient::GetService: the client's one session control, which keeps it alive */
    LONG refs_ = 1;
    Session *cur_session() const
    {
        Session *s = owner_ ? owner_->session_ref_sysv() : nullptr;
        if (!s) { session_addref(s_); s = s_; }
        return s;
    }
public:
    explicit SessionControl(Session *s, AudioClient *owner = nullptr) : s_(s), owner_(owner) { session_addref(s_); if (owner_) owner_->AddRef(); }
    ~SessionControl() { session_release(s_); }
    void addref_internal() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static ULONG WINAPI release_last_owned_cold(SessionControl *self)
    {
        AudioClient *o = self->owner_;
        LONG r;
        {   /* the client hands this object out again under its lock: drop it from there first */
            ClientGuard l(o->lock_);
            r = __atomic_sub_fetch(&self->refs_, 1, __ATOMIC_ACQ_REL);
            if (!r && o->session_ctl_ == self) o->session_ctl_ = nullptr;
        }
        if (!r) { delete self; o->Release(); }
        return (ULONG)r;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        if (!owner_) {
            LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
            if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS();
            return (ULONG)r;
        }
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 1) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(cur - 1);
        }
        return release_last_owned_cold(this);
    }
    [[gnu::noinline, gnu::cold]] static HRESULT WINAPI qi_tearoff_cold(SessionControl *self, int which, void **out)
    {
        SessionRef s(self->cur_session());
        if (which == 0) {
            auto *p = new (std::nothrow) Meter(s->dev, s);
            if (!p) return E_OUTOFMEMORY;
            return tt_com_qi_publish_ref(out, static_cast<IAudioMeterInformation *>(p), static_cast<IAudioMeterInformation *>(p));
        }
        if (which == 1) {
            auto *p = new (std::nothrow) SimpleVolume(s, self->owner_);
            if (!p) return E_OUTOFMEMORY;
            return tt_com_qi_publish_ref(out, static_cast<ISimpleAudioVolume *>(p), static_cast<ISimpleAudioVolume *>(p));
        }
        auto *p = new (std::nothrow) ChannelVolume(s, self->owner_);
        if (!p) return E_OUTOFMEMORY;
        return tt_com_qi_publish_ref(out, static_cast<IChannelAudioVolume *>(p), static_cast<IChannelAudioVolume *>(p));
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (__builtin_expect(g == IID_IAudioMeterInformation, 0)) return qi_tearoff_cold(this, 0, out);
        /* Windows' session control from GetService also answers for the session volumes */
        if (__builtin_expect(g == IID_ISimpleAudioVolume, 0)) return qi_tearoff_cold(this, 1, out);
        if (__builtin_expect(g == IID_IChannelAudioVolume, 0)) return qi_tearoff_cold(this, 2, out);
        return qi(g, out, { &IID_IAudioSessionControl, &IID_IAudioSessionControl2 });
    }
    HRESULT WINAPI GetState(int *st) override
    {
        if (!st) return NULL_REF_;
        SessionRef s(cur_session());
        int v;
        { tt::SysvScopedLock l(sess_lock); v = s->state; }
        return tt_probe_poke_copy(st, &v, sizeof(v)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetDisplayName(LPWSTR *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        SessionRef cs(cur_session());
        std::u16string s;
        {
            tt::SysvScopedLock l(sess_lock);
            if (!tt::try_str_reserve(s, cs->display.size())) return E_OUTOFMEMORY;
            s = cs->display;
        }
        LPWSTR dup = co_u16dup(s);
        if (!dup) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(n), dup)) { tt_CoTaskMemFree(dup); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetDisplayName(LPCWSTR n, const GUID *ctx) override
    {
        if (!n) return NULL_REF_;
        std::u16string v;
        bool oom = false;
        if (!tt_peek_guest_wstr(n, v, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        GUID g = GUID_NULL_;
        if (ctx && !tt_peek_copy(&g, ctx, sizeof g)) return E_POINTER;
        SessionRef s(cur_session());
        {
            tt::SysvScopedLock l(sess_lock);
            if (!tt::try_str_reserve(s->display, v.size())) return E_OUTOFMEMORY;
            s->display = v;
        }
        session_notify(s, [v = std::move(v), g](IAudioSessionEvents *c) {
            WCHAR *gw = audio_stage_u16(v);
            if (!gw) return;
            tt::UnwindUndo wu(gw, [](void *p) { tt_heap_free(p); }, false);
            GUID gg = g;
            c->OnDisplayNameChanged(gw, &gg);
            wu.end();
            tt_heap_free(gw);
        });
        return S_OK;
    }
    HRESULT WINAPI GetIconPath(LPWSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        SessionRef cs(cur_session());
        std::u16string s;
        {
            tt::SysvScopedLock l(sess_lock);
            if (!tt::try_str_reserve(s, cs->icon.size())) return E_OUTOFMEMORY;
            s = cs->icon;
        }
        LPWSTR dup = co_u16dup(s);
        if (!dup) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), dup)) { tt_CoTaskMemFree(dup); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetIconPath(LPCWSTR p, const GUID *ctx) override
    {
        if (!p) return NULL_REF_;
        std::u16string v;
        bool oom = false;
        if (!tt_peek_guest_wstr(p, v, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        GUID g = GUID_NULL_;
        if (ctx && !tt_peek_copy(&g, ctx, sizeof g)) return E_POINTER;
        SessionRef s(cur_session());
        {
            tt::SysvScopedLock l(sess_lock);
            if (!tt::try_str_reserve(s->icon, v.size())) return E_OUTOFMEMORY;
            s->icon = v;
        }
        session_notify(s, [v = std::move(v), g](IAudioSessionEvents *c) {
            WCHAR *gw = audio_stage_u16(v);
            if (!gw) return;
            tt::UnwindUndo wu(gw, [](void *p) { tt_heap_free(p); }, false);
            GUID gg = g;
            c->OnIconPathChanged(gw, &gg);
            wu.end();
            tt_heap_free(gw);
        });
        return S_OK;
    }
    HRESULT WINAPI GetGroupingParam(GUID *g) override
    {
        if (!g) return NULL_REF_;
        SessionRef s(cur_session());
        GUID v;
        { tt::SysvScopedLock l(sess_lock); v = s->grouping; }
        return tt_poke_copy(g, &v, sizeof v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetGroupingParam(const GUID *gp, const GUID *ctx) override
    {
        if (!gp) return NULL_REF_;
        GUID v = {}, g = GUID_NULL_;
        if (!tt_peek_copy(&v, gp, sizeof v)) return E_POINTER;
        if (ctx && !tt_peek_copy(&g, ctx, sizeof g)) return E_POINTER;
        SessionRef s(cur_session());
        { tt::SysvScopedLock l(sess_lock); s->grouping = v; }
        session_notify(s, [v, g](IAudioSessionEvents *c) { GUID gv = v, gg = g; c->OnGroupingParamChanged(&gv, &gg); });
        return S_OK;
    }
    HRESULT WINAPI RegisterAudioSessionNotification(IAudioSessionEvents *cb) override
    {
        if (!cb || !tt_probe_com_slots(cb, { 1, 2, 3, 4, 5, 6, 7, 8, 9 }, false)) return E_POINTER;
        tt::SelfPin<SessionControl> pin(this);
        audio_drain_retired_items();
        if (!notify_start()) return E_OUTOFMEMORY;
        if (!tt::com_addref_safe(cb)) return E_POINTER;
        tt::ComBoxPin<IAudioSessionEvents> box(tt::ComBoxNode<IAudioSessionEvents>::adopt(cb));
        if (!box) return E_OUTOFMEMORY;
        SessionRef s(cur_session());
        bool pushed = false;
        {
            tt::SysvScopedLock l(sess_lock);
            if (tt::try_vec_grow(s->events, s->events.size() + 1)) {
                s->events.push_back(box.detach());
                pushed = true;
            }
        }
        if (!pushed) return E_OUTOFMEMORY;
        return S_OK;
    }
    HRESULT WINAPI UnregisterAudioSessionNotification(IAudioSessionEvents *cb) override
    {
        if (!cb) return E_POINTER;
        tt::SelfPin<SessionControl> pin(this);
        audio_drain_retired_items();
        SessionRef s(cur_session());
        tt::ComBoxNode<IAudioSessionEvents> *found = nullptr;
        {
            tt::SysvScopedLock l(sess_lock);
            auto erase_from = [&](Session *target) {
                for (size_t i = 0; i < target->events.size(); i++)
                    if (target->events[i]->ptr == cb) { found = target->events[i]; if (i + 1 < target->events.size()) target->events[i] = target->events.back(); target->events.pop_back(); break; }
            };
            erase_from(s);
            if (!found && (Session *)s != s_) erase_from(s_);
        }
        if (!found) return E_NOTFOUND;
        found->release();
        return S_OK;
    }
    HRESULT WINAPI GetSessionIdentifier(LPWSTR *id) override { return identifier(id, false); }
    HRESULT WINAPI GetSessionInstanceIdentifier(LPWSTR *id) override { return identifier(id, true); }
    HRESULT WINAPI GetProcessId(DWORD *pid) override { return pid && tt::com_poke_u32_ms(pid, tt_win_id(getpid())) ? S_OK : E_POINTER; }
    HRESULT WINAPI IsSystemSoundsSession() override { return S_FALSE; }
    HRESULT WINAPI SetDuckingPreference(BOOL) override { return S_OK; }
private:
    /* "{device id}|{exe path}%b{session guid}", the shape Windows uses */
    HRESULT identifier(LPWSTR *out, bool instance)
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        SessionRef s(cur_session());
        char g[40];
        tt_guid_format_a(s->guid, g, sizeof g, true, true);
        /* the program's NT image path (\Device\HarddiskVolumeN\...), and for the instance "|1%b<pid>" */
        typedef DWORD (WINAPI *gpifn_t)(HANDLE, WCHAR *, DWORD);
        auto gpifn = AUD_API("kernel32", "K32GetProcessImageFileNameW", gpifn_t);
        char *exe = nullptr;
        if (gpifn) {
            size_t cap = 1024;
            std::vector<WCHAR> ntbuf;
            for (;;) {
                if (!tt::try_vec_grow(ntbuf, cap)) break;
                ntbuf.resize(cap);
                DWORD n = gpifn((HANDLE)(intptr_t)-1, ntbuf.data(), (DWORD)cap);
                if (n == 0) break;
                if (n < cap - 1) {
                    ntbuf[n] = 0;
                    exe = tt_w2u(ntbuf.data(), -1);
                    break;
                }
                if (cap > (size_t)UINT32_MAX / 2) break;
                cap *= 2;
            }
        }
        if (!exe && tt_main_module && tt_main_module->win_path) exe = tt_w2u(tt_main_module->win_path, -1);
        const char *prog = exe ? exe : app_name();
        const size_t prog_len = strlen(prog);
        const size_t g_len = strlen(g);
        char tail[32];
        size_t tail_len = 0;
        if (instance) {
            int tn = snprintf(tail, sizeof tail, "|1%%b%u", tt_win_id(getpid()));
            if (tn > 0) tail_len = (size_t)tn < sizeof tail ? (size_t)tn : sizeof tail - 1;
        }
        size_t need = 0;
        std::string b;
        if (!tt::checked_add(s->dev->id.size(), prog_len, &need) ||
            !tt::checked_add(need, 3u + g_len + tail_len, &need) ||
            !tt::try_str_reserve(b, need)) {
            free(exe);
            return E_OUTOFMEMORY;
        }
        b.assign(s->dev->id);
        b.push_back('|');
        b.append(prog, prog_len);
        b.append("%b", 2);
        b.append(g, g_len);
        if (tail_len) b.append(tail, tail_len);
        free(exe);
        LPWSTR res = co_u8dup(b.c_str());
        if (!res) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), res)) {
            tt_CoTaskMemFree(res);
            return E_POINTER;
        }
        return S_OK;
    }
};

void notify_session_created(Device *d, Session *s)
{
    session_addref(s);
    if (!notify_post([d, s]() {
        auto *st = new (std::nothrow) AudioCbState<IAudioSessionNotification>();
        if (!st) { session_release(s); return; }
        st->cleanup = AudioCbState<IAudioSessionNotification>::run_cleanup;
        st->extra1 = s;
        st->drop1 = [](void *p) { session_release(static_cast<Session *>(p)); };
        st->drop2 = [](void *p) { static_cast<SessionControl *>(p)->Release(); };
        tt::UnwindUndo st_undo(st, AudioCbState<IAudioSessionNotification>::unwind_cleanup, false);
        tt::UnwindUndo st_end(st, audio_retire_item_at_end, /*at_end=*/true);
        {
            tt::SysvScopedLock l(sess_lock);
            size_t want = 0;
            for (const auto &p : sess_cbs) if (p.first == d) want++;
            if (want && tt::try_vec_grow(st->cbs, want)) {
                for (const auto &p : sess_cbs) if (p.first == d) { p.second->pin(); st->cbs.push_back(p.second); }
            }
        }
        if (!st->cbs.empty()) {
            SessionControl *ctl = new (std::nothrow) SessionControl(s);
            if (ctl) {
                st->extra2 = ctl;
                for (auto *b : st->cbs) { tt::AppCall app; b->ptr->OnSessionCreated(static_cast<IAudioSessionControl *>(ctl)); }
            }
        }
        AudioCbState<IAudioSessionNotification>::run_cleanup_handoff(st, &st_end, &st_undo);
    })) session_release(s);
}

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
        P pv = {};
        if (size != sizeof(P)) return E_INVALIDARG;
        if (!tt_peek_copy(&pv, params, sizeof(P))) return E_POINTER;
        if (pv.size != sizeof(P) || pv.version != 1 /* AMBISONICS_PARAM_VERSION_1 */) return E_INVALIDARG;
        if (pv.type != 0 /* FULL3D */ || pv.ordering != 0 /* ACN */ || pv.normalization > 1 /* SN3D, N3D */) return E_INVALIDARG;
        if (pv.order < 1 || pv.order > 3 || pv.channels != (pv.order + 1) * (pv.order + 1)) return E_INVALIDARG;
        UINT32 map[16];
        if (pv.map) {
            if (!tt_peek_copy(map, pv.map, (size_t)pv.channels * sizeof(UINT32))) return E_POINTER;
        } else {
            for (UINT32 i = 0; i < pv.channels; i++) map[i] = i;
        }
        for (UINT32 i = 0; i < pv.channels; i++) {
            if (map[i] >= pv.channels) return E_INVALIDARG;
            for (UINT32 j = 0; j < i; j++) if (map[j] == map[i]) return E_INVALIDARG;   /* each ACN index once */
        }
        ClientGuard l(c_->lock_);
        if (pv.channels != c_->channels()) return E_INVALIDARG;   /* the stream's channels are the field's */
        memcpy(c_->amb_map_, map, pv.channels * sizeof *map);
        c_->amb_n3d_ = pv.normalization == 1;
        return S_OK;
    }
    HRESULT WINAPI SetHeadTracking(BOOL on) override { ClientGuard l(c_->lock_); c_->amb_head_ = on ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI GetHeadTracking(BOOL *on) override
    {
        if (!on) return E_POINTER;
        BOOL val;
        { ClientGuard l(c_->lock_); val = c_->amb_head_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(on), (uint32_t)val) ? S_OK : E_POINTER;
    }
    /* a quaternion (x, y, z, w); normalized here, one of length zero or not finite is refused */
    HRESULT WINAPI TT_NOSP SetRotation(float x, float y, float z, float w) override
    {
        double n = sqrt((double)x * x + (double)y * y + (double)z * z + (double)w * w);
        if (!(n > 1e-6) || !isfinite(n)) return E_INVALIDARG;
        double a = x / n, b = y / n, c = z / n, d = w / n;
        float r[9] = { (float)(1 - 2 * (b * b + c * c)), (float)(2 * (a * b - c * d)), (float)(2 * (a * c + b * d)),
                       (float)(2 * (a * b + c * d)), (float)(1 - 2 * (a * a + c * c)), (float)(2 * (b * c - a * d)),
                       (float)(2 * (a * c - b * d)), (float)(2 * (b * c + a * d)), (float)(1 - 2 * (a * a + b * b)) };
        ClientGuard l(c_->lock_);
        memcpy(c_->amb_rot_, r, sizeof r);
        return S_OK;
    }
};

HRESULT WINAPI AudioClient::GetService(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    GUID riid = {};
    if (!piid || !tt_probe_peek_copy(&riid, piid, sizeof(riid))) return E_POINTER;
    {
        ClientGuard l(lock_);
        if (!initialized_) return AUDCLNT_E_NOT_INITIALIZED;
    }
    tt::IUnknown *s = nullptr;
    if (riid == IID_IAudioRenderClient) { if (capture_) return AUDCLNT_E_WRONG_ENDPOINT_TYPE; s = new (std::nothrow) RenderClient(this); }
    else if (riid == IID_IAudioCaptureClient) { if (!capture_) return AUDCLNT_E_WRONG_ENDPOINT_TYPE; s = new (std::nothrow) CaptureClient(this); }
    else if (riid == IID_IAudioClock) s = new (std::nothrow) Clock(this);
    else if (riid == IID_ISimpleAudioVolume) { SessionRef cur(session_ref_sysv()); if (!cur) return E_OUTOFMEMORY; s = new (std::nothrow) SimpleVolume(cur, this); }
    else if (riid == IID_IChannelAudioVolume) { SessionRef cur(session_ref_sysv()); if (!cur) return E_OUTOFMEMORY; s = new (std::nothrow) ChannelVolume(cur, this); }
    else if (riid == IID_IAudioClockAdjustment) {   /* only with AUDCLNT_STREAMFLAGS_RATEADJUST (Windows: E_INVALIDARG) */
        if (!rate_adjust_) return E_INVALIDARG;
        IAudioClockAdjustment *ca = clock_adjust();
        return tt::com_publish_owned(out, ca);
    }
    else if (riid == IID_IAudioStreamVolume) s = new (std::nothrow) StreamVolume(this);
    else if (riid == IID_IAudioAmbisonicsControl) {   /* only for an ambisonics stream */
        if (!amb_) return E_NOINTERFACE;
        s = new (std::nothrow) AmbisonicsControl(this);
    }
    else if (riid == IID_IAudioSessionControl) {   /* the same object every time (IAudioSessionControl2 only through it) */
        SessionControl *ctl = nullptr;
        {
            ClientGuard l(lock_);
            if (session_ctl_) session_ctl_->addref_internal();
            else {
                SessionRef cur(session_ref_sysv());
                if (!cur) return E_OUTOFMEMORY;
                session_ctl_ = new (std::nothrow) SessionControl(cur, this);
                if (!session_ctl_) return E_OUTOFMEMORY;
            }
            ctl = session_ctl_;
        }
        return tt::com_publish_owned(out, static_cast<IAudioSessionControl2 *>(ctl), ctl);
    }
    else {
        if (__builtin_expect(tt_debug, 0)) trace_unsupported_iid("GetService", riid);
        return E_NOINTERFACE;
    }
    return tt::com_publish_owned(out, s);
}

/* ------------------------------------------------------------------ endpoint volume */

typedef uint32_t vol_t;   /* VOL_NORM = 100 % on the desktop's cubic scale */
float scalar_of(vol_t v) { float s = (float)v / tt_audio_be::VOL_NORM; return s > 1.0f ? 1.0f : s; }
[[gnu::noinline]] float WINAPI db_of_slow_ms(vol_t v)
{
    double db = 60.0 * log10((double)v / tt_audio_be::VOL_NORM);   /* the servers' software volume curve */
    return db < VOL_MIN_DB ? VOL_MIN_DB : db > VOL_MAX_DB ? VOL_MAX_DB : (float)db;
}
inline float db_of(vol_t v)
{
    if (!v) return VOL_MIN_DB;
    if (v >= tt_audio_be::VOL_NORM) return VOL_MAX_DB;
    return db_of_slow_ms(v);
}
[[gnu::noinline]] UINT WINAPI step_of_slow_ms(vol_t raw) { return (UINT)lrintf(scalar_of(raw) * (VOL_STEPS - 1)); }
inline UINT step_of(vol_t raw)
{
    if (!raw) return 0;
    if (raw >= tt_audio_be::VOL_NORM) return VOL_STEPS - 1;
    return step_of_slow_ms(raw);
}
inline vol_t from_scalar(float s) { return (vol_t)lrintf(s * tt_audio_be::VOL_NORM); }
inline vol_t from_db(float db) { return db <= VOL_MIN_DB ? 0 : (vol_t)lrint(tt_audio_be::VOL_NORM * pow(10.0, db / 60.0)); }
vol_t vol_max(const Volume &v) { vol_t m = 0; for (unsigned c = 0; c < v.channels; c++) if (v.v[c] > m) m = v.v[c]; return m; }
void vol_set_all(Volume &v, vol_t x) { for (unsigned c = 0; c < v.channels; c++) v.v[c] = x; }
void vol_scale(Volume &v, vol_t to)   /* keeps the balance */
{
    vol_t m = vol_max(v);
    if (!m) { vol_set_all(v, to); return; }
    for (unsigned c = 0; c < v.channels; c++) v.v[c] = (vol_t)(((uint64_t)v.v[c] * to + m / 2) / m);
}

[[gnu::noinline, gnu::cold]] void WINAPI post_volume_event(Device *d, const GUID &ctx)
{
    {
        tt::SysvScopedLock l(be.lock);
        bool any = false;
        for (auto &p : be.vol_cbs) any = any || p.first == d;
        if (!any) return;
    }
    notify_post([d, ctx]() {
        auto *st = new (std::nothrow) AudioCbState<IAudioEndpointVolumeCallback>();
        if (!st) return;
        st->cleanup = AudioCbState<IAudioEndpointVolumeCallback>::run_cleanup;
        tt::UnwindUndo st_undo(st, AudioCbState<IAudioEndpointVolumeCallback>::unwind_cleanup, false);
        tt::UnwindUndo st_end(st, audio_retire_item_at_end, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(be.lock);
            size_t want = 0;
            for (auto &p : be.vol_cbs) if (p.first == d) want++;
            if (want && tt::try_vec_grow(st->cbs, want)) {
                for (auto &p : be.vol_cbs) if (p.first == d) { p.second->pin(); st->cbs.push_back(p.second); }
            }
        }
        unsigned char buf[sizeof(AUDIO_VOLUME_NOTIFICATION_DATA) + 32 * sizeof(float)];
        memset(buf, 0, sizeof buf);
        auto *n = (AUDIO_VOLUME_NOTIFICATION_DATA *)buf;
        {
            tt::SysvScopedLock lk(be.vlock);
            n->guidEventContext = ctx;
            n->bMuted = d->mute;
            n->nChannels = d->vol.channels;
            n->fMasterVolume = scalar_of(vol_max(d->vol));
            for (unsigned c = 0; c < d->vol.channels; c++) n->afChannelVolumes[c] = scalar_of(d->vol.v[c]);
        }
        for (auto *b : st->cbs) { tt::AppCall app; b->ptr->OnNotify(n); }
        AudioCbState<IAudioEndpointVolumeCallback>::run_cleanup_handoff(st, &st_end, &st_undo);
    });
}

void wake_pinned_clients(Device *removed)
{
    tt::SysvScopedLock cl(g_clients_lock);
    for (AudioClient *c : g_clients)
        if (!c->follow_default() && c->device() == removed)
            c->wake_for_invalidation();
}

void lose_all_clients()
{
    tt::SysvScopedLock cl(g_clients_lock);
    for (AudioClient *c : g_clients) c->wake_for_invalidation();
}
/* be.lock held: a stream that rests looks when it is lost (AudioClient::gone) */
void wake_clients(int flow)
{
    tt::SysvScopedLock cl(g_clients_lock);
    for (AudioClient *c : g_clients) if (c->flow() == flow) c->wake();
}
/* be.lock held: a sink takes the place of the stand-in endpoint. A program that opened that one by its ID or number found it in a
 * list with nothing else in it: its streams go on on the default endpoint as the others do */
void stand_in_follows_default(Device *stand_in)
{
    tt::SysvScopedLock cl(g_clients_lock);
    for (AudioClient *c : g_clients) if (c->device() == stand_in) c->set_follow_default();
}
/* be.lock held: and what such a program opens later through that endpoint is for the default one */
bool means_default_locked(const Device *d)
{ return d->name.empty() && __atomic_load_n(&d->state, __ATOMIC_ACQUIRE) != DEVICE_STATE_ACTIVE && be.def[d->flow]; }

/* May run on PipeWire's pw_thread_loop (holding pw_thread_loop_lock): NEVER acquire AudioClient::lock_
 * or call AudioClient::Release() here; migrate sessions strictly under sess_lock (below both LoopLock & lock_). */
void rebind_default_clients(int flow, Device *new_def)
{
    if (!new_def) return;
    {
        tt::SysvScopedLock cl(g_clients_lock);
        for (AudioClient *c : g_clients)
            if (c->follow_default() && c->flow() == flow)
                c->rebind_device(new_def);
    }
    std::vector<Session *> evicted, new_notifs, to_release;
    std::vector<std::pair<Session *, int>> state_notifs;
    {
        tt::SysvScopedLock sl(sess_lock);
        std::vector<Session *> src;
        for (Session *s : sessions)
            if (s->dev != new_def && s->dev->flow == flow && !s->clients.empty()) {
                if (!tt::try_vec_grow(src, src.size() + 1u)) break;
                src.push_back(s);
            }
        for (Session *old_s : src) {
            bool any_moving = false;
            for (AudioClient *c : old_s->clients)
                if (c->follow_default() && c->device() == new_def) { any_moving = true; break; }
            if (!any_moving) continue;
            if (!tt::try_vec_grow(to_release, to_release.size() + 1u)) continue;
            bool created_new = false;
            Session *new_s = session_get_locked(new_def, old_s->guid, evicted, created_new);
            if (!new_s) continue;
            if (created_new && tt::try_vec_grow(new_notifs, new_notifs.size() + 1u)) {
                session_addref(new_s);
                new_notifs.push_back(new_s);
            }
            bool use_set = (new_s->clients.size() > 16);
            std::unordered_set<AudioClient *> in_new;
            if (use_set) {
                for (AudioClient *x : new_s->clients) {
                    if (!tt::try_hash_insert_probe(in_new)) { use_set = false; in_new.clear(); break; }
                    in_new.insert(x);
                }
            }
            size_t keep = 0;
            for (AudioClient *c : old_s->clients) {
                if (c->follow_default() && c->device() == new_def) {
                    bool already = use_set
                        ? (in_new.find(c) != in_new.end())
                        : (std::find(new_s->clients.begin(), new_s->clients.end(), c) != new_s->clients.end());
                    if ((!already && !tt::try_vec_grow(new_s->clients, new_s->clients.size() + 1u)) ||
                        !tt::try_vec_grow(to_release, to_release.size() + 2u)) {
                        old_s->clients[keep++] = c;
                        continue;
                    }
                    if (!already) {
                        if (use_set) {
                            if (tt::try_hash_insert_probe(in_new)) in_new.insert(c);
                            else { use_set = false; in_new.clear(); }
                        }
                        new_s->clients.push_back(c);
                    }
                    if (c->channels() >= 1 && c->channels() <= 32) new_s->channels = c->channels();
                    to_release.push_back(c->swap_session_locked(new_s));
                } else {
                    old_s->clients[keep++] = c;
                }
            }
            old_s->clients.resize(keep);
            int old_prev = old_s->state;
            bool old_any = false;
            for (AudioClient *c : old_s->clients) old_any = old_any || c->started_atomic();
            int old_now = old_any ? AudioSessionStateActive : AudioSessionStateInactive;
            old_s->state = old_now;
            if (old_prev != old_now && tt::try_vec_grow(state_notifs, state_notifs.size() + 1u)) {
                session_addref(old_s);
                state_notifs.emplace_back(old_s, old_now);
            }

            int new_prev = new_s->state;
            bool new_any = false;
            for (AudioClient *c : new_s->clients) new_any = new_any || c->started_atomic();
            int new_now = new_any ? AudioSessionStateActive : AudioSessionStateInactive;
            new_s->state = new_now;
            if (new_prev != new_now && tt::try_vec_grow(state_notifs, state_notifs.size() + 1u)) {
                session_addref(new_s);
                state_notifs.emplace_back(new_s, new_now);
            }

            to_release.push_back(new_s);   /* caller ref from session_get_locked (slot pre-reserved) */
        }
    }
    for (Session *e : evicted) session_release(e);
    for (Session *s : new_notifs) { notify_session_created(new_def, s); session_release(s); }
    for (auto &sn : state_notifs) {
        session_notify(sn.first, [st = sn.second](IAudioSessionEvents *c) { c->OnStateChanged(st); });
        session_release(sn.first);
    }
    for (Session *o : to_release) session_release(o);
}

} // namespace
void tt_audio_client_rests(IAudioClient *client)
{
    AudioClient *c = nullptr;   /* (the caller has a reference) */
    {
        tt::SysvScopedLock cl(g_clients_lock);
        for (AudioClient *x : g_clients) if (static_cast<IAudioClient *>(x) == client) c = x;
    }
    if (c) c->set_rests();
}
namespace {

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
        GUID g = GUID_NULL_;
        if (ctx && !tt_peek_copy(&g, ctx, sizeof g)) return E_POINTER;
        Volume cv;
        bool mute;
        tt::UnwindUndo send_undo((void *)nullptr, [](void *p) {
            if (!p) return;
            { tt::PlainLock pl(be.vlock); ((Device *)p)->vol_sending = false; }
            pthread_cond_broadcast(&be.vcond);
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock l(be.vlock);
            while (d_->vol_sending && !tt_process_only_exiter())
                tt_cond_wait_look(&be.vcond, &be.vlock);
            if (d_->vol_sending) return (HRESULT)0x80004004 /* E_ABORT */;
            d_->vol_sending = true;
            send_undo.held(d_);
            /* one request in flight at a time per device: PipeWire answers a request with the state the node last
             * reported, so mute on + mute off sent back to back would leave the device muted. A report that
             * shows the change ends the wait, matching or not (a volume it rounds never matched: every call of
             * a slider drag waited the whole 250 ms); its early answer with the old state does not */
            if (!d_->name.empty() && d_->want_until && !d_->answered) {
                struct timespec dl;
                clock_gettime(CLOCK_MONOTONIC, &dl);
                int64_t deadline_ns = (int64_t)dl.tv_sec * 1000000000LL + dl.tv_nsec + 250000000LL;
                while (d_->want_until && now_100ns() < d_->want_until && !d_->answered && !tt_process_only_exiter()) {
                    if (!tt_cond_wait_look(&be.vcond, &be.vlock, deadline_ns)) break;
                }
            }
            Volume pv = d_->vol; bool pm = d_->mute;
            HRESULT hr = modify();
            if (hr != CHANGED) {
                d_->vol_sending = false;
                send_undo.end();
                pthread_cond_broadcast(&be.vcond);
                return hr;
            }
            cv = d_->vol; mute = d_->mute;
            d_->want_vol = cv; d_->want_mute = mute; d_->want_until = now_100ns() + 10000000;
            d_->pre_vol = pv; d_->pre_mute = pm; d_->pre_is_mute = is_mute; d_->answered = false;
        }
        if (be.impl && !d_->name.empty() && __atomic_load_n(&d_->state, __ATOMIC_ACQUIRE) == DEVICE_STATE_ACTIVE) {
            if (is_mute) be.impl->set_mute(d_->name, d_->flow, mute);
            else be.impl->set_volume(d_->name, d_->flow, cv);
        }
        {
            tt::SysvScopedLock l(be.vlock);
            d_->vol_sending = false;
            send_undo.end();
            pthread_cond_broadcast(&be.vcond);
        }
        post_volume_event(d_, g);
        return S_OK;
    }
    [[gnu::noinline]] HRESULT WINAPI set_master(float val, bool is_db, const GUID *ctx)
    {
        vol_t v = is_db ? from_db(val) : from_scalar(val);
        return change(false, ctx, [&]() -> HRESULT {
            vol_t old = vol_max(d_->vol);
            if (old == v) return S_OK;   /* no change: no notification either, like Windows */
            vol_scale(d_->vol, v);
            return CHANGED;
        });
    }
    [[gnu::noinline]] HRESULT WINAPI set_channel(UINT ch, float val, bool is_db, const GUID *ctx)
    {
        vol_t v = is_db ? from_db(val) : from_scalar(val);
        return change(false, ctx, [&]() -> HRESULT {
            if (ch >= d_->vol.channels) return E_INVALIDARG;
            if (d_->vol.v[ch] == v) return S_OK;
            d_->vol.v[ch] = v;
            return CHANGED;
        });
    }
    [[gnu::noinline]] HRESULT WINAPI set_mute_impl(BOOL m, const GUID *ctx)
    {
        return change(true, ctx, [&]() -> HRESULT {
            if (d_->mute == !!m) return S_FALSE;   /* Windows: S_FALSE when the state does not change */
            d_->mute = !!m;
            return CHANGED;
        });
    }
    [[gnu::noinline, gnu::cold]] HRESULT WINAPI register_notify_impl(IAudioEndpointVolumeCallback *cb)
    {
        if (!tt_probe_com_slots(cb, { 1, 2, 3 }, false)) return E_POINTER;
        tt::SelfPin<EndpointVolume> pin(this);
        audio_drain_retired_items();
        if (!notify_start()) return E_OUTOFMEMORY;
        if (!tt::com_addref_safe(cb)) return E_POINTER;
        tt::ComBoxPin<IAudioEndpointVolumeCallback> box(tt::ComBoxNode<IAudioEndpointVolumeCallback>::adopt(cb));
        if (!box) return E_OUTOFMEMORY;
        bool pushed = false;
        {
            tt::SysvScopedLock l(be.lock);
            if (tt::try_vec_grow(be.vol_cbs, be.vol_cbs.size() + 1)) {
                be.vol_cbs.emplace_back(d_, box.detach());
                pushed = true;
            }
        }
        if (!pushed) return E_OUTOFMEMORY;
        return S_OK;
    }
    [[gnu::noinline, gnu::cold]] HRESULT WINAPI unregister_notify_impl(IAudioEndpointVolumeCallback *cb)
    {
        tt::SelfPin<EndpointVolume> pin(this);
        audio_drain_retired_items();
        tt::ComBoxNode<IAudioEndpointVolumeCallback> *found = nullptr;
        {
            tt::SysvScopedLock l(be.lock);
            for (size_t i = 0; i < be.vol_cbs.size(); i++)
                if (be.vol_cbs[i].first == d_ && be.vol_cbs[i].second->ptr == cb) { found = be.vol_cbs[i].second; if (i + 1 < be.vol_cbs.size()) be.vol_cbs[i] = be.vol_cbs.back(); be.vol_cbs.pop_back(); break; }
        }
        if (!found) return E_INVALIDARG;
        found->release();
        return S_OK;
    }
public:
    explicit EndpointVolume(Device *d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioEndpointVolume, &IID_IAudioEndpointVolumeEx }); }
    HRESULT WINAPI RegisterControlChangeNotify(IAudioEndpointVolumeCallback *cb) override
    {
        if (!cb) return E_POINTER;
        return register_notify_impl(cb);
    }
    HRESULT WINAPI UnregisterControlChangeNotify(IAudioEndpointVolumeCallback *cb) override
    {
        if (!cb) return E_POINTER;
        return unregister_notify_impl(cb);
    }
    HRESULT WINAPI GetChannelCount(UINT *n) override
    {
        if (!n) return E_POINTER;
        UINT v;
        { tt::ScopedLock l(be.vlock); v = d_->vol.channels; }
        return tt::com_poke_u32_ms(n, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetMasterVolumeLevel(float db, const GUID *ctx) override
    {
        if (!(db >= VOL_MIN_DB && db <= VOL_MAX_DB)) return E_INVALIDARG;
        return set_master(db, true, ctx);
    }
    HRESULT WINAPI SetMasterVolumeLevelScalar(float v, const GUID *ctx) override
    {
        if (!vol_ok(v)) return E_INVALIDARG;
        return set_master(v, false, ctx);
    }
    HRESULT WINAPI GetMasterVolumeLevel(float *db) override
    {
        sync();
        if (!db) return E_POINTER;
        vol_t raw;
        { tt::ScopedLock l(be.vlock); raw = vol_max(d_->vol); }
        return audio_poke_f32(db, db_of(raw)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMasterVolumeLevelScalar(float *v) override
    {
        sync();
        if (!v) return E_POINTER;
        vol_t raw;
        { tt::ScopedLock l(be.vlock); raw = vol_max(d_->vol); }
        return audio_poke_f32(v, scalar_of(raw)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetChannelVolumeLevel(UINT ch, float db, const GUID *ctx) override
    {
        if (!(db >= VOL_MIN_DB && db <= VOL_MAX_DB)) return E_INVALIDARG;
        return set_channel(ch, db, true, ctx);
    }
    HRESULT WINAPI SetChannelVolumeLevelScalar(UINT ch, float v, const GUID *ctx) override
    {
        if (!vol_ok(v)) return E_INVALIDARG;
        return set_channel(ch, v, false, ctx);
    }
    HRESULT WINAPI GetChannelVolumeLevel(UINT ch, float *db) override
    {
        sync();
        if (!db) return E_POINTER;
        vol_t raw;
        {
            tt::ScopedLock l(be.vlock);
            if (ch >= d_->vol.channels) return E_INVALIDARG;
            raw = d_->vol.v[ch];
        }
        return audio_poke_f32(db, db_of(raw)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetChannelVolumeLevelScalar(UINT ch, float *v) override
    {
        sync();
        if (!v) return E_POINTER;
        vol_t raw;
        {
            tt::ScopedLock l(be.vlock);
            if (ch >= d_->vol.channels) return E_INVALIDARG;
            raw = d_->vol.v[ch];
        }
        return audio_poke_f32(v, scalar_of(raw)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetMute(BOOL m, const GUID *ctx) override { return set_mute_impl(m, ctx); }
    HRESULT WINAPI GetMute(BOOL *m) override
    {
        sync();
        if (!m) return E_POINTER;
        BOOL val;
        { tt::ScopedLock l(be.vlock); val = d_->mute; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(m), (uint32_t)val) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetVolumeStepInfo(UINT *step, UINT *count) override
    {
        if (!step && !count) return E_POINTER;
        if ((step && !tt_mem_writable(step, sizeof(*step))) || (count && !tt_mem_writable(count, sizeof(*count))))
            return E_POINTER;
        vol_t raw = 0;
        if (step) {
            tt::ScopedLock l(be.vlock);
            raw = vol_max(d_->vol);
        }
        if (step && !tt::com_poke_u32_ms(step, step_of(raw))) return E_POINTER;
        if (count && !tt::com_poke_u32_ms(count, VOL_STEPS)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI VolumeStepUp(const GUID *ctx) override { return step(1, ctx); }
    HRESULT WINAPI VolumeStepDown(const GUID *ctx) override { return step(-1, ctx); }
    HRESULT WINAPI QueryHardwareSupport(DWORD *mask) override
    {
        if (!mask) return E_POINTER;
        DWORD val = !d_->name.empty() ? 0x3u /* ENDPOINT_HARDWARE_SUPPORT_VOLUME | _MUTE: the server's device volume */ : 0u;
        return tt::com_poke_u32_ms(mask, val) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetVolumeRange(float *min, float *max, float *inc) override
    {
        if (!min || !max || !inc ||
            !tt_mem_writable(min, sizeof(*min)) || !tt_mem_writable(max, sizeof(*max)) || !tt_mem_writable(inc, sizeof(*inc)))
            return E_POINTER;
        if (!audio_poke_f32(min, VOL_MIN_DB) || !audio_poke_f32(max, VOL_MAX_DB) || !audio_poke_f32(inc, VOL_INC_DB))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetVolumeRangeChannel(UINT ch, float *min, float *max, float *inc) override
    {
        if (!min || !max || !inc ||
            !tt_mem_writable(min, sizeof(*min)) || !tt_mem_writable(max, sizeof(*max)) || !tt_mem_writable(inc, sizeof(*inc)))
            return E_POINTER;
        { tt::ScopedLock l(be.vlock); if (ch >= d_->vol.channels) return E_INVALIDARG; }
        if (!audio_poke_f32(min, VOL_MIN_DB) || !audio_poke_f32(max, VOL_MAX_DB) || !audio_poke_f32(inc, VOL_INC_DB))
            return E_POINTER;
        return S_OK;
    }
private:
    [[gnu::noinline]] HRESULT WINAPI step(int dir, const GUID *ctx)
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
    ~SessionEnumerator() { for (Session *s : list_) session_release(s); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioSessionEnumerator }); }
    HRESULT WINAPI TT_NOSP GetCount(int *n) override { return n && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), (uint32_t)list_.size()) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetSession(int i, IAudioSessionControl **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (i < 0 || (size_t)i >= list_.size()) return E_INVALIDARG;
        IAudioSessionControl *ctrl = new (std::nothrow) SessionControl(list_[i]);
        return tt::com_publish_owned(out, ctrl);
    }
};

class SessionManager final : public tt::Com<SessionManager, IAudioSessionManager2> {
    Device *d_;
public:
    explicit SessionManager(Device *d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioSessionManager, &IID_IAudioSessionManager2 }); }
    HRESULT WINAPI GetAudioSessionControl(const GUID *session, DWORD, IAudioSessionControl **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = GUID_NULL_;
        if (session && !tt_peek_copy(&g, session, sizeof g)) return E_POINTER;
        Session *s = session_get(d_, session ? &g : nullptr);
        if (!s) return E_OUTOFMEMORY;
        IAudioSessionControl *ctrl = new (std::nothrow) SessionControl(s);
        session_release(s);
        return tt::com_publish_owned(out, ctrl);
    }
    HRESULT WINAPI GetSimpleAudioVolume(const GUID *session, DWORD, ISimpleAudioVolume **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = GUID_NULL_;
        if (session && !tt_peek_copy(&g, session, sizeof g)) return E_POINTER;
        Session *s = session_get(d_, session ? &g : nullptr);
        if (!s) return E_OUTOFMEMORY;
        ISimpleAudioVolume *vol = new (std::nothrow) SimpleVolume(s);
        session_release(s);
        return tt::com_publish_owned(out, vol);
    }
    HRESULT WINAPI GetSessionEnumerator(IAudioSessionEnumerator **out) override
    {
        if (!out || !zero_out(out)) return E_POINTER;
        std::vector<Session *> l;
        {
            tt::SysvScopedLock sl(sess_lock);
            size_t want = 0;
            for (Session *s : sessions) if (s->dev == d_) want++;
            if (want && !tt::try_vec_grow(l, want)) return E_OUTOFMEMORY;
            for (Session *s : sessions) if (s->dev == d_) { session_addref(s); l.push_back(s); }
        }
        IAudioSessionEnumerator *obj = new (std::nothrow) SessionEnumerator(std::move(l));
        if (!obj) { for (Session *s : l) session_release(s); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, obj);
    }
    HRESULT WINAPI RegisterSessionNotification(IAudioSessionNotification *cb) override
    {
        if (!cb || !tt_probe_com_slots(cb, { 1, 2, 3 }, false)) return E_POINTER;
        tt::SelfPin<SessionManager> pin(this);
        audio_drain_retired_items();
        if (!notify_start()) return E_OUTOFMEMORY;
        if (!tt::com_addref_safe(cb)) return E_POINTER;
        tt::ComBoxPin<IAudioSessionNotification> box(tt::ComBoxNode<IAudioSessionNotification>::adopt(cb));
        if (!box) return E_OUTOFMEMORY;
        bool pushed = false;
        {
            tt::SysvScopedLock sl(sess_lock);
            if (tt::try_vec_grow(sess_cbs, sess_cbs.size() + 1)) {
                sess_cbs.emplace_back(d_, box.detach());
                pushed = true;
            }
        }
        if (!pushed) return E_OUTOFMEMORY;
        return S_OK;
    }
    HRESULT WINAPI UnregisterSessionNotification(IAudioSessionNotification *cb) override
    {
        if (!cb) return E_POINTER;
        tt::SelfPin<SessionManager> pin(this);
        audio_drain_retired_items();
        tt::ComBoxNode<IAudioSessionNotification> *found = nullptr;
        {
            tt::SysvScopedLock sl(sess_lock);
            for (size_t i = 0; i < sess_cbs.size(); i++)
                if (sess_cbs[i].first == d_ && sess_cbs[i].second->ptr == cb) { found = sess_cbs[i].second; if (i + 1 < sess_cbs.size()) sess_cbs[i] = sess_cbs.back(); sess_cbs.pop_back(); break; }
        }
        if (!found) return E_INVALIDARG;
        found->release();
        return S_OK;
    }
    /* ducking (communications streams lowering others) does not exist on the desktop servers */
    HRESULT WINAPI RegisterDuckNotification(LPCWSTR, tt::IUnknown *cb) override { return cb ? S_OK : E_POINTER; }
    HRESULT WINAPI UnregisterDuckNotification(tt::IUnknown *cb) override { return cb ? S_OK : E_POINTER; }
};

/* ------------------------------------------------------------------ devices */

class PropertyStore final : public tt::Com<PropertyStore, IPropertyStore> {
    Device *d_;
    bool is_render() const { tt::ScopedLock l(be.lock); return d_->flow == eRender; }
public:
    explicit PropertyStore(Device *d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IPropertyStore }); }
    HRESULT WINAPI GetCount(DWORD *n) override
    {
        if (!n) return E_POINTER;
        DWORD cnt = is_render() ? (DWORD)(sizeof prop_keys_render / sizeof *prop_keys_render)
                                : (DWORD)(sizeof prop_keys_capture / sizeof *prop_keys_capture);
        return tt::com_poke_u32_ms(n, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *k) override
    {
        if (!k || !tt_mem_writable(k, sizeof *k)) return E_POINTER;
        bool ren = is_render();
        DWORD cnt = ren ? (DWORD)(sizeof prop_keys_render / sizeof *prop_keys_render)
                        : (DWORD)(sizeof prop_keys_capture / sizeof *prop_keys_capture);
        if (i >= cnt) return E_INVALIDARG;
        const PROPERTYKEY *pk = ren ? prop_keys_render[i] : prop_keys_capture[i];
        return tt_poke_copy(k, pk, sizeof *k) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetValue(const PROPERTYKEY *pk, PROPVARIANT *v) override
    {
        PROPERTYKEY k;
        if (!pk || !v || !tt_peek_copy(&k, pk, sizeof k) || !tt_poke_zero(v, sizeof *v)) return E_POINTER;
        Device d;
        {
            tt::SysvScopedLock l(be.lock);
            if (!tt::try_str_reserve(d.desc, d_->desc.size()) ||
                !tt::try_str_reserve(d.id, d_->id.size()) ||
                !tt::try_str_reserve(d.guid, d_->guid.size()))
                return E_OUTOFMEMORY;
            d.desc = d_->desc; d.id = d_->id; d.guid = d_->guid; d.container_guid = d_->container_guid; d.rate = d_->rate; d.channels = d_->channels; d.mask = d_->mask; d.flow = d_->flow;
        }
        PROPVARIANT out;
        memset(&out, 0, sizeof out);
        void *owned = nullptr;
        if (k == PKEY_Device_FriendlyName || k == PKEY_Device_DeviceDesc || k == PKEY_DeviceInterface_FriendlyName) {
            std::string want;
            bool ok = (k == PKEY_Device_FriendlyName) ? endpoint_names(d.desc, nullptr, nullptr, &want)
                    : (k == PKEY_Device_DeviceDesc) ? endpoint_names(d.desc, &want, nullptr, nullptr)
                    : endpoint_names(d.desc, nullptr, &want, nullptr);
            if (!ok) return E_OUTOFMEMORY;
            WCHAR *ws = co_u8dup(want.c_str());
            if (!ws) return E_OUTOFMEMORY;
            out.vt = VT_LPWSTR; out.pwszVal = ws; owned = ws;
        } else if (k == PKEY_Device_EnumeratorName) {
            WCHAR *ws = co_u8dup("SWD");
            if (!ws) return E_OUTOFMEMORY;
            out.vt = VT_LPWSTR; out.pwszVal = ws; owned = ws;
        } else if (k == PKEY_Device_InstanceId) {
            static constexpr char kInstPfx[] = "SWD\\MMDEVAPI\\";
            std::string inst;
            size_t inst_len = 0;
            if (!tt::checked_add(sizeof(kInstPfx) - 1, d.id.size(), &inst_len) || !tt::try_str_reserve(inst, inst_len))
                return E_OUTOFMEMORY;
            inst.assign(kInstPfx, sizeof(kInstPfx) - 1);
            inst.append(d.id);
            WCHAR *ws = co_u8dup(inst.c_str());
            if (!ws) return E_OUTOFMEMORY;
            out.vt = VT_LPWSTR; out.pwszVal = ws; owned = ws;
        } else if (k == PKEY_Device_ContainerId) {
            GUID *g = (GUID *)tt_CoTaskMemAlloc(sizeof(GUID));
            if (!g) return E_OUTOFMEMORY;
            *g = d.container_guid;
            out.vt = VT_CLSID; out.puuid = g; owned = g;
        } else if (k == PKEY_AudioEndpoint_GUID) {
            WCHAR *ws = co_u8dup(d.guid.c_str());
            if (!ws) return E_OUTOFMEMORY;
            out.vt = VT_LPWSTR; out.pwszVal = ws; owned = ws;
        } else if (k == PKEY_AudioEndpoint_FormFactor) {
            out.vt = VT_UI4; out.ulVal = d.flow == eRender ? 1 /* Speakers */ : 4 /* Microphone */;
        } else if (k == PKEY_AudioEndpoint_PhysicalSpeakers || k == PKEY_AudioEndpoint_FullRangeSpeakers) {
            if (d.flow == eRender) { out.vt = VT_UI4; out.ulVal = d.mask; }
        } else if (k == PKEY_AudioEndpoint_Supports_EventDriven_Mode) {
            out.vt = VT_UI4; out.ulVal = 1;
        } else if (k == PKEY_AudioEndpoint_JackSubType) {
            WCHAR *ws = co_u8dup(d.flow == eRender ? "{DFF21CE1-F70F-11D0-B917-00A0C9223196}" : "{DFF21BE1-F70F-11D0-B917-00A0C9223196}");
            if (!ws) return E_OUTOFMEMORY;
            out.vt = VT_LPWSTR; out.pwszVal = ws; owned = ws;
        } else if (k == PKEY_AudioEndpoint_Association) {
            WCHAR *ws = co_u8dup("{00000000-0000-0000-0000-000000000000}");
            if (!ws) return E_OUTOFMEMORY;
            out.vt = VT_LPWSTR; out.pwszVal = ws; owned = ws;
        } else if (k == PKEY_AudioEndpoint_DeviceInterface) {
            static constexpr char kIfPfx[] = "{2}.\\\\?\\SWD#MMDEVAPI#";
            const char *sfx = d.flow == eRender ? "#{e6327cad-dcec-4949-ae8a-991e976a79d2}" : "#{2eef81be-33fa-4800-9670-1cd474972c3f}";
            const size_t sfx_len = 39;
            size_t need = 0;
            std::string iface;
            if (!tt::checked_add(sizeof(kIfPfx) - 1, d.id.size(), &need) ||
                !tt::checked_add(need, sfx_len, &need) ||
                !tt::try_str_reserve(iface, need))
                return E_OUTOFMEMORY;
            iface.assign(kIfPfx, sizeof(kIfPfx) - 1);
            iface.append(d.id);
            iface.append(sfx, sfx_len);
            WCHAR *ws = co_u8dup(iface.c_str());
            if (!ws) return E_OUTOFMEMORY;
            out.vt = VT_LPWSTR; out.pwszVal = ws; owned = ws;
        } else if (k == PKEY_AudioEngine_DeviceFormat || k == PKEY_AudioEngine_OEMFormat) {
            WAVEFORMATEXTENSIBLE *wf = make_pcm16_format(d.rate, d.channels, d.mask);
            if (!wf) return E_OUTOFMEMORY;
            out.vt = VT_BLOB; out.blob.cbSize = sizeof(WAVEFORMATEXTENSIBLE);
            out.blob.pBlobData = (BYTE *)wf; owned = wf;
        } else if (__builtin_expect(tt_debug, 0)) {
            char g[40];
            tt_guid_format_a(k.fmtid, g, sizeof g, true, true);
            TT_TRACE("audio: PropertyStore::GetValue unknown %s,%u\n", g, (unsigned)k.pid);
        }
        if (!tt_poke_copy(v, &out, sizeof out)) {
            if (owned) tt_CoTaskMemFree(owned);
            return E_POINTER;
        }
        return S_OK;   /* unknown keys: VT_EMPTY, like Windows */
    }
    HRESULT WINAPI SetValue(const PROPERTYKEY *pk, const PROPVARIANT *pv) override
    {
        if (!pk || !pv || !tt_mem_readable(pk, sizeof *pk) || !tt_mem_readable(pv, sizeof *pv)) return E_POINTER;
        return E_ACCESSDENIED_;
    }
    HRESULT WINAPI Commit() override { return E_ACCESSDENIED_; }
};

/* ------------------------------------------------------------------ Spatial Audio (ISpatialAudioClient / 2) */

constexpr UINT32 SPATIAL_MAX_DYNAMIC_OBJECTS = 128;

bool WINAPI TT_NOSP __attribute__((noinline)) spatial_static_pos(UINT32 type, float *x, float *y, float *z)
{
    if (!type || (type & (type - 1u)) != 0 || type == AudioObjectType_Dynamic) return false;
    switch (type) {
    case AudioObjectType_FrontLeft:        *x = -0.5f;        *y =  0.0f;        *z = -0.8660254f; return true;
    case AudioObjectType_FrontRight:       *x =  0.5f;        *y =  0.0f;        *z = -0.8660254f; return true;
    case AudioObjectType_FrontCenter:      *x =  0.0f;        *y =  0.0f;        *z = -1.0f;       return true;
    case AudioObjectType_LowFrequency:     *x =  0.0f;        *y =  0.0f;        *z =  0.0f;       return true;
    case AudioObjectType_SideLeft:         *x = -1.0f;        *y =  0.0f;        *z =  0.0f;       return true;
    case AudioObjectType_SideRight:        *x =  1.0f;        *y =  0.0f;        *z =  0.0f;       return true;
    case AudioObjectType_BackLeft:         *x = -0.7071068f;  *y =  0.0f;        *z =  0.7071068f; return true;
    case AudioObjectType_BackRight:        *x =  0.7071068f;  *y =  0.0f;        *z =  0.7071068f; return true;
    case AudioObjectType_TopFrontLeft:     *x = -0.5f;        *y =  0.7071068f;  *z = -0.5f;       return true;
    case AudioObjectType_TopFrontRight:    *x =  0.5f;        *y =  0.7071068f;  *z = -0.5f;       return true;
    case AudioObjectType_TopBackLeft:      *x = -0.5f;        *y =  0.7071068f;  *z =  0.5f;       return true;
    case AudioObjectType_TopBackRight:     *x =  0.5f;        *y =  0.7071068f;  *z =  0.5f;       return true;
    case AudioObjectType_BottomFrontLeft:  *x = -0.5f;        *y = -0.7071068f;  *z = -0.5f;       return true;
    case AudioObjectType_BottomFrontRight: *x =  0.5f;        *y = -0.7071068f;  *z = -0.5f;       return true;
    case AudioObjectType_BottomBackLeft:   *x = -0.5f;        *y = -0.7071068f;  *z =  0.5f;       return true;
    case AudioObjectType_BottomBackRight:  *x =  0.5f;        *y = -0.7071068f;  *z =  0.5f;       return true;
    case AudioObjectType_BackCenter:       *x =  0.0f;        *y =  0.0f;        *z =  1.0f;       return true;
    default: return false;
    }
}

UINT32 spatial_native_mask(DWORD spk_mask)
{
    UINT32 m = 0;
    if (spk_mask & 0x00001u) m |= AudioObjectType_FrontLeft;
    if (spk_mask & 0x00002u) m |= AudioObjectType_FrontRight;
    if (spk_mask & 0x00004u) m |= AudioObjectType_FrontCenter;
    if (spk_mask & 0x00008u) m |= AudioObjectType_LowFrequency;
    if (spk_mask & 0x00010u) m |= AudioObjectType_BackLeft;
    if (spk_mask & 0x00020u) m |= AudioObjectType_BackRight;
    if (spk_mask & 0x00100u) m |= AudioObjectType_BackCenter;
    if (spk_mask & 0x00200u) m |= AudioObjectType_SideLeft;
    if (spk_mask & 0x00400u) m |= AudioObjectType_SideRight;
    if (spk_mask & 0x01000u) m |= AudioObjectType_TopFrontLeft;
    if (spk_mask & 0x04000u) m |= AudioObjectType_TopFrontRight;
    if (spk_mask & 0x08000u) m |= AudioObjectType_TopBackLeft;
    if (spk_mask & 0x20000u) m |= AudioObjectType_TopBackRight;
    return m ? m : (AudioObjectType_FrontLeft | AudioObjectType_FrontRight);
}

class AudioFormatEnumerator final : public tt::Com<AudioFormatEnumerator, IAudioFormatEnumerator> {
    WAVEFORMATEX fmt_ = {};
public:
    explicit AudioFormatEnumerator(unsigned rate)
    {
        fmt_.wFormatTag = 3; /* WAVE_FORMAT_IEEE_FLOAT */
        fmt_.nChannels = 1;
        fmt_.nSamplesPerSec = rate ? rate : 48000;
        fmt_.wBitsPerSample = 32;
        fmt_.nBlockAlign = 4;
        fmt_.nAvgBytesPerSec = fmt_.nSamplesPerSec * 4;
        fmt_.cbSize = 0;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioFormatEnumerator }); }
    HRESULT WINAPI GetCount(UINT32 *count) override
    {
        return count && tt::com_poke_u32_ms(count, 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetFormat(UINT32 index, WAVEFORMATEX **format) override
    {
        if (!tt::com_clear(format)) return E_POINTER;
        if (index >= 1) return E_INVALIDARG;
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(format), &fmt_) ? S_OK : E_POINTER;
    }
};

class SpatialAudioObject;
struct SpatialStreamState {
    LONG refs = 1;
    ClientLock lock;
    bool destroyed = false;
    bool in_update = false;
    bool started = false;
    UINT32 static_mask = 0;
    UINT32 active_static_mask = 0;
    UINT32 max_dyn = 0;
    UINT32 active_dyn = 0;
    UINT32 max_frames = 480;
    UINT32 cur_frames = 480;
    unsigned out_ch = 2;
    DWORD out_mask = 0x3;
    std::vector<SpatialAudioObject *> objects;
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            delete this;
        }
    }
};

static inline __attribute__((always_inline)) void spatial_zero_floats(float *dst, size_t n)
{
    __m128 z = _mm_setzero_ps();
    size_t i = 0;
    for (; i + 4 <= n; i += 4) { _mm_storeu_ps(dst + i, z); __asm__ volatile("" : : : "memory"); }
    for (; i < n; i++) { dst[i] = 0.0f; __asm__ volatile("" : : : "memory"); }
}

class SpatialAudioObject final : public tt::Com<SpatialAudioObject, ISpatialAudioObject> {
public:
    SpatialStreamState *st_;
    UINT32 type_;
    bool active_ = true;
    bool updated_ = false;
    bool eos_ = false;
    bool registered_ = true;
    UINT32 eos_frames_ = 0;
    float pos_[3] = { 0.0f, 0.0f, -1.0f };
    float vol_ = 1.0f;
    std::vector<float> buf_;

    SpatialAudioObject(SpatialStreamState *st, UINT32 type) : st_(st), type_(type), buf_(st->max_frames, 0.0f)
    {
        st_->addref();
        if (type_ != AudioObjectType_Dynamic)
            spatial_static_pos(type_, &pos_[0], &pos_[1], &pos_[2]);
    }
    ~SpatialAudioObject()
    {
        {
            ClientGuard l(st_->lock);
            if (registered_) {
                for (size_t i = 0; i < st_->objects.size(); i++) {
                    if (st_->objects[i] == this) {
                        st_->objects[i] = st_->objects.back();
                        st_->objects.pop_back();
                        break;
                    }
                }
                if (active_) {
                    if (type_ == AudioObjectType_Dynamic) {
                        if (st_->active_dyn > 0) st_->active_dyn--;
                    } else {
                        st_->active_static_mask &= ~type_;
                    }
                    active_ = false;
                }
                registered_ = false;
            }
        }
        st_->release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ISpatialAudioObject, &IID_ISpatialAudioObjectBase });
    }
    WINAPI __attribute__((noinline, cold)) bool grow_buf(UINT32 frames)
    {
        if (!tt::try_vec_grow(buf_, frames)) return false;
        buf_.resize(frames, 0.0f);
        return true;
    }
    HRESULT WINAPI TT_NOSP GetBuffer(BYTE **buffer, UINT32 *bytes) override
    {
        if (__builtin_expect(!audio_touch_write(buffer) || !audio_touch_write(bytes), 0)) return E_POINTER;
        if (__builtin_expect(!tt_poke(buffer, (BYTE *)nullptr) || !tt_poke(bytes, (UINT32)0), 0)) return E_POINTER;
        BYTE *p;
        UINT32 n;
        {
            ClientGuard l(st_->lock);
            if (__builtin_expect(st_->destroyed, 0)) return SPTLAUDCLNT_E_DESTROYED;
            if (__builtin_expect(!st_->in_update, 0)) return SPTLAUDCLNT_E_OUT_OF_ORDER;
            if (__builtin_expect(!active_, 0)) return SPTLAUDCLNT_E_RESOURCES_INVALIDATED;
            UINT32 frames = st_->cur_frames;
            if (__builtin_expect(buf_.size() < frames, 0) && !grow_buf(frames))
                return E_OUTOFMEMORY;
            if (!updated_) {
                spatial_zero_floats(buf_.data(), frames);
                updated_ = true;
            }
            p = (BYTE *)buf_.data();
            n = frames * (UINT32)sizeof(float);
        }
        if (__builtin_expect(!tt_poke(buffer, p) || !tt_poke(bytes, n), 0)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetEndOfStream(UINT32 frames) override
    {
        ClientGuard l(st_->lock);
        if (st_->destroyed) return SPTLAUDCLNT_E_DESTROYED;
        if (!st_->in_update) return SPTLAUDCLNT_E_OUT_OF_ORDER;
        if (!active_) return SPTLAUDCLNT_E_RESOURCES_INVALIDATED;
        if (frames > st_->cur_frames) return E_INVALIDARG;
        eos_ = true;
        eos_frames_ = frames;
        active_ = false;
        if (type_ == AudioObjectType_Dynamic) {
            if (st_->active_dyn > 0) st_->active_dyn--;
        } else {
            st_->active_static_mask &= ~type_;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP IsActive(BOOL *active) override
    {
        if (__builtin_expect(!audio_touch_write(active), 0)) return E_POINTER;
        BOOL v;
        {
            ClientGuard l(st_->lock);
            if (__builtin_expect(st_->destroyed, 0)) return SPTLAUDCLNT_E_DESTROYED;
            v = active_ ? TRUE : FALSE;
        }
        return tt_poke(active, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetAudioObjectType(UINT32 *type) override
    {
        if (!type || !tt_mem_writable(type, sizeof(*type))) return E_POINTER;
        {
            ClientGuard l(st_->lock);
            if (st_->destroyed) return SPTLAUDCLNT_E_DESTROYED;
        }
        return tt::com_poke_u32_ms(type, type_) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetPosition(float x, float y, float z) override
    {
        if (!(x == x && x - x == 0.0f) || !(y == y && y - y == 0.0f) || !(z == z && z - z == 0.0f))
            return E_INVALIDARG;
        ClientGuard l(st_->lock);
        if (st_->destroyed) return SPTLAUDCLNT_E_DESTROYED;
        if (!active_) return SPTLAUDCLNT_E_RESOURCES_INVALIDATED;
        if (type_ != AudioObjectType_Dynamic) return SPTLAUDCLNT_E_PROPERTY_NOT_SUPPORTED;
        pos_[0] = x; pos_[1] = y; pos_[2] = z;
        return S_OK;
    }
    HRESULT WINAPI SetVolume(float vol) override
    {
        if (!(vol >= 0.0f && vol <= 1.0f)) return E_INVALIDARG;
        ClientGuard l(st_->lock);
        if (st_->destroyed) return SPTLAUDCLNT_E_DESTROYED;
        if (!active_) return SPTLAUDCLNT_E_RESOURCES_INVALIDATED;
        vol_ = vol;
        return S_OK;
    }
};

class SpatialAudioStream final : public tt::Com<SpatialAudioStream, ISpatialAudioObjectRenderStream> {
    LONG own_refs_ = 1;
    AudioClient *ac_;
    SpatialStreamState *st_;
    ISpatialAudioObjectRenderStreamNotify *notify_;
    ClientLock submit_lock_;
    float *mix_buf_ = nullptr;
    size_t mix_cap_ = 0;

    static inline float sqrt_s(float v) { return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(v))); }
    static inline void zero_floats(float *dst, size_t n)
    {
        __m128 z = _mm_setzero_ps();
        size_t i = 0;
        for (; i + 4 <= n; i += 4) { _mm_storeu_ps(dst + i, z); __asm__ volatile("" : : : "memory"); }
        for (; i < n; i++) { dst[i] = 0.0f; __asm__ volatile("" : : : "memory"); }
    }
    static inline void copy_floats(float *dst, const float *src, size_t n)
    {
        size_t i = 0;
        for (; i + 4 <= n; i += 4) { _mm_storeu_ps(dst + i, _mm_loadu_ps(src + i)); __asm__ volatile("" : : : "memory"); }
        for (; i < n; i++) { dst[i] = src[i]; __asm__ volatile("" : : : "memory"); }
    }
    WINAPI TT_NOSP __attribute__((noinline)) void mix_object_multi(const SpatialAudioObject *obj, UINT32 frames, unsigned ch, DWORD mask, float *dst)
    {
        const float *src = obj->buf_.data();
        float x = obj->pos_[0], y = obj->pos_[1], z = obj->pos_[2];
        float d = sqrt_s(x * x + y * y + z * z);
        float dx = 0.0f, dy = 0.0f, dz = -1.0f;
        if (d > 1e-6f) { dx = x / d; dy = y / d; dz = z / d; }
        float atten = obj->vol_;
        if (obj->type_ == AudioObjectType_Dynamic && d > 1.0f) atten /= d;
        float base_g = atten * (dz > 0.0f ? (1.0f - 0.15f * dz) : 1.0f) * (1.0f - 0.10f * fabsf(dy));
        /* Multichannel speaker bed: match static speaker directly if present, else cosine-weight speakers */
        static const UINT32 spk_to_obj[18] = {
            AudioObjectType_FrontLeft, AudioObjectType_FrontRight, AudioObjectType_FrontCenter, AudioObjectType_LowFrequency,
            AudioObjectType_BackLeft, AudioObjectType_BackRight, 0, 0, AudioObjectType_BackCenter,
            AudioObjectType_SideLeft, AudioObjectType_SideRight, 0,
            AudioObjectType_TopFrontLeft, 0, AudioObjectType_TopFrontRight,
            AudioObjectType_TopBackLeft, 0, AudioObjectType_TopBackRight
        };
        float gains[32];
        zero_floats(gains, ch < 32 ? ch : 32);
        float sum2 = 0.0f;
        unsigned ci = 0;
        for (int b = 0; b < 18 && ci < ch && ci < 32; b++) {
            if (!(mask & (1u << b))) continue;
            if (spk_to_obj[b] == obj->type_) {
                for (UINT32 i = 0; i < frames; i++) dst[(size_t)i * ch + ci] += src[i] * obj->vol_;
                return;
            }
            float sx = 0, sy = 0, sz = -1;
            if (spk_to_obj[b] && spk_to_obj[b] != AudioObjectType_LowFrequency && spatial_static_pos(spk_to_obj[b], &sx, &sy, &sz)) {
                float sl = sqrt_s(sx * sx + sy * sy + sz * sz);
                if (sl > 1e-6f) { sx /= sl; sy /= sl; sz /= sl; }
                float dot = dx * sx + dy * sy + dz * sz;
                if (dot > 0.0f) { gains[ci] = dot; sum2 += dot * dot; }
            }
            ci++;
        }
        if (sum2 > 1e-6f) {
            float norm = base_g / sqrt_s(sum2);
            unsigned nch = ch < 32 ? ch : 32;
            for (unsigned c = 0; c < nch; c++) gains[c] *= norm;
            for (UINT32 i = 0; i < frames; i++) {
                float s = src[i];
                for (unsigned c = 0; c < nch; c++)
                    if (gains[c] > 0.0f) dst[(size_t)i * ch + c] += s * gains[c];
            }
        }
    }
    /* Constant-power / spherical-head ILD spatial pan into stereo or multichannel speaker bed (WINAPI: 0 XMM spills) */
    WINAPI TT_NOSP __attribute__((noinline)) void mix_object(const SpatialAudioObject *obj, UINT32 frames, unsigned ch, DWORD mask, float *dst)
    {
        if (!frames || !ch || obj->vol_ <= 0.0f) return;
        const float *src = obj->buf_.data();
        if (obj->type_ == AudioObjectType_LowFrequency) {
            /* Route LFE directly to LFE channel when present, else gentle -6 dB mono sum */
            int lfe_idx = -1;
            if (mask & 0x8u) lfe_idx = (int)((mask & 1u) + ((mask >> 1) & 1u) + ((mask >> 2) & 1u));
            if (lfe_idx >= 0 && (unsigned)lfe_idx < ch) {
                float g = obj->vol_;
                for (UINT32 i = 0; i < frames; i++) dst[(size_t)i * ch + (unsigned)lfe_idx] += src[i] * g;
            } else if (ch >= 2) {
                float g = obj->vol_ * 0.5f;
                for (UINT32 i = 0; i < frames; i++) {
                    float s = src[i] * g;
                    dst[(size_t)i * ch + 0] += s;
                    dst[(size_t)i * ch + 1] += s;
                }
            }
            return;
        }
        if (ch > 2) { mix_object_multi(obj, frames, ch, mask, dst); return; }
        float x = obj->pos_[0], y = obj->pos_[1], z = obj->pos_[2];
        float d = sqrt_s(x * x + y * y + z * z);
        float dx = 0.0f, dy = 0.0f, dz = -1.0f;
        if (d > 1e-6f) { dx = x / d; dy = y / d; dz = z / d; }
        /* Dynamic objects attenuate smoothly beyond 1 m (matches Windows Sonic natural distance curve) */
        float atten = obj->vol_;
        if (obj->type_ == AudioObjectType_Dynamic && d > 1.0f) atten /= d;
        /* Subtle elevation & rear head-shadow shading */
        float base_g = atten * (dz > 0.0f ? (1.0f - 0.15f * dz) : 1.0f) * (1.0f - 0.10f * fabsf(dy));

        if (ch == 1) {
            for (UINT32 i = 0; i < frames; i++) dst[i] += src[i] * base_g;
            return;
        }
        /* Constant-power stereo pan from horizontal azimuth + spherical-head ILD (polynomial on [0, pi/2], <1e-7 err) */
        float pan = dx < -1.0f ? -1.0f : dx > 1.0f ? 1.0f : dx;
        __asm__ volatile("" : "+m"(base_g));
        double a = (double)(pan + 1.0f) * (M_PI * 0.25), a2 = a * a;
        __asm__ volatile("" : "+m"(a), "+m"(a2));
        float gL = (float)(1.0 + a2 * (-0.5 + a2 * (1.0 / 24.0 + a2 * (-1.0 / 720.0 + a2 * (1.0 / 40320.0 - a2 / 3628800.0))))) * base_g;
        __asm__ volatile("" : "+m"(gL));
        float gR = (float)(a * (1.0 + a2 * (-1.0 / 6.0 + a2 * (1.0 / 120.0 + a2 * (-1.0 / 5040.0 + a2 * (1.0 / 362880.0 - a2 / 39916800.0)))))) * base_g;
        for (UINT32 i = 0; i < frames; i++) {
            float s = src[i];
            dst[2 * i + 0] += s * gL;
            dst[2 * i + 1] += s * gR;
        }
    }
    WINAPI __attribute__((noinline, cold)) bool grow_mix_buf(size_t samples)
    {
        size_t bytes = 0;
        if (!tt::checked_mul(samples, sizeof(float), &bytes)) return false;
        float *p = (float *)realloc(mix_buf_, bytes);
        if (!p) return false;
        mix_buf_ = p;
        mix_cap_ = samples;
        return true;
    }

public:
    SpatialAudioStream(AudioClient *ac, SpatialStreamState *st, ISpatialAudioObjectRenderStreamNotify *notify)
        : ac_(ac), st_(st), notify_(notify)
    {
    }
    bool init_mix_buf()
    {
        size_t samples = 0;
        if (!tt::checked_mul((size_t)st_->max_frames, (size_t)st_->out_ch, &samples)) return false;
        if (!samples) return true;
        if (!grow_mix_buf(samples)) return false;
        zero_floats(mix_buf_, samples);
        return true;
    }
    void set_notify(ISpatialAudioObjectRenderStreamNotify *n) { notify_ = n; }
    ~SpatialAudioStream()
    {
        if (st_) {
            {
                ClientGuard l(st_->lock);
                st_->destroyed = true;
                for (SpatialAudioObject *o : st_->objects) {
                    o->active_ = false;
                    o->registered_ = false;
                }
                st_->objects.clear();
                st_->active_dyn = 0;
                st_->active_static_mask = 0;
            }
            st_->release();
            st_ = nullptr;
        }
        if (mix_buf_) {
            free(mix_buf_);
            mix_buf_ = nullptr;
            mix_cap_ = 0;
        }
        if (ac_) { ac_->Stop(); ac_->Release(); ac_ = nullptr; }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SpatialAudioStream *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_) {
            {
                ClientGuard l(self->st_->lock);
                self->st_->destroyed = true;
                for (SpatialAudioObject *o : self->st_->objects) {
                    o->active_ = false;
                    o->registered_ = false;
                }
                self->st_->objects.clear();
                self->st_->active_dyn = 0;
                self->st_->active_static_mask = 0;
            }
            self->st_->release();
            self->st_ = nullptr;
        }
        if (self->mix_buf_) {
            free(self->mix_buf_);
            self->mix_buf_ = nullptr;
            self->mix_cap_ = 0;
        }
        if (self->ac_) { self->ac_->Stop(); self->ac_->Release(); self->ac_ = nullptr; }
        if (ISpatialAudioObjectRenderStreamNotify *n = self->notify_) {
            tt::UnwindUndo retry(self, destroy);
            self->notify_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(n);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ISpatialAudioObjectRenderStream, &IID_ISpatialAudioObjectRenderStreamBase });
    }
    HRESULT WINAPI TT_NOSP GetAvailableDynamicObjectCount(UINT32 *count) override
    {
        if (__builtin_expect(!audio_touch_write(count), 0)) return E_POINTER;
        UINT32 n;
        {
            ClientGuard l(st_->lock);
            n = st_->max_dyn >= st_->active_dyn ? st_->max_dyn - st_->active_dyn : 0;
        }
        return tt_poke(count, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetService(const GUID &riid, void **service) override
    {
        return ac_->GetService(riid, service);
    }
    HRESULT WINAPI Start() override
    {
        HRESULT hr = ac_->Start();
        if (hr == S_OK) {
            ClientGuard l(st_->lock);
            st_->started = true;
        }
        return hr;
    }
    HRESULT WINAPI Stop() override
    {
        HRESULT hr = ac_->Stop();
        {
            ClientGuard l(st_->lock);
            st_->started = false;
        }
        return hr == S_FALSE ? S_OK : hr;
    }
    HRESULT WINAPI Reset() override
    {
        {
            ClientGuard l(st_->lock);
            if (st_->started) return SPTLAUDCLNT_E_STREAM_NOT_STOPPED;
        }
        HRESULT hr = ac_->Reset();
        return hr == AUDCLNT_E_NOT_STOPPED ? SPTLAUDCLNT_E_STREAM_NOT_STOPPED : hr;
    }
    static WINAPI __attribute__((noinline, cold)) void rollback_begin_update_ms(SpatialStreamState *st)
    {
        ClientGuard l(st->lock);
        st->in_update = false;
    }
    HRESULT WINAPI TT_NOSP BeginUpdatingAudioObjects(UINT32 *count, UINT32 *frames) override
    {
        if (__builtin_expect(!audio_touch_write(count) || !audio_touch_write(frames), 0))
            return E_POINTER;
        UINT32 pad = 0;
        HRESULT phr = ac_->GetCurrentPadding(&pad);
        if (__builtin_expect(phr == AUDCLNT_E_DEVICE_INVALIDATED, 0)) return AUDCLNT_E_DEVICE_INVALIDATED;
        UINT32 n, f;
        {
            ClientGuard l(st_->lock);
            if (__builtin_expect(st_->in_update, 0)) return SPTLAUDCLNT_E_OUT_OF_ORDER;
            st_->in_update = true;
            f = st_->cur_frames = st_->max_frames;
            for (SpatialAudioObject *o : st_->objects) o->updated_ = false;
            n = st_->max_dyn >= st_->active_dyn ? st_->max_dyn - st_->active_dyn : 0;
        }
        if (__builtin_expect(!tt_poke(count, n) || !tt_poke(frames, f), 0)) {
            rollback_begin_update_ms(st_);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP EndUpdatingAudioObjects() override
    {
        /* Serialize reusable mix_buf_ + WASAPI submission across concurrent callers without per-quantum heap allocs */
        ClientGuard sl(submit_lock_);
        UINT32 frames = 0;
        unsigned ch = 2;
        DWORD mask = 0x3;
        size_t samples = 0;
        bool any_audio = false;
        {
            ClientGuard l(st_->lock);
            if (__builtin_expect(!st_->in_update, 0)) return SPTLAUDCLNT_E_OUT_OF_ORDER;
            frames = st_->cur_frames;
            ch = st_->out_ch;
            mask = st_->out_mask;
            samples = (size_t)frames * ch;
            if (__builtin_expect(mix_cap_ < samples, 0) && !grow_mix_buf(samples)) {
                for (SpatialAudioObject *o : st_->objects) o->updated_ = false;
                st_->in_update = false;
                return E_OUTOFMEMORY;
            }
            size_t keep = 0, nobjs = st_->objects.size();
            SpatialAudioObject **objs = st_->objects.data();
            for (size_t oi = 0; oi < nobjs; oi++) {
                SpatialAudioObject *o = objs[oi];
                if (o->updated_) {
                    UINT32 mix_n = o->eos_ ? (o->eos_frames_ < frames ? o->eos_frames_ : frames) : frames;
                    if (mix_n > 0 && samples > 0) {
                        if (!any_audio) {
                            zero_floats(mix_buf_, samples);
                            any_audio = true;
                        }
                        mix_object(o, mix_n, ch, mask, mix_buf_);
                    }
                }
                if (o->eos_ || !o->updated_) {
                    if (o->active_) {
                        o->active_ = false;
                        if (o->type_ == AudioObjectType_Dynamic) {
                            if (st_->active_dyn > 0) st_->active_dyn--;
                        } else {
                            st_->active_static_mask &= ~o->type_;
                        }
                    }
                    o->registered_ = false;
                } else {
                    objs[keep++] = o;
                }
            }
            if (keep < st_->objects.size()) st_->objects.erase(st_->objects.begin() + (long)keep, st_->objects.end());
            st_->in_update = false;
        }
        /* Clamp reusable mix buffer off st_->lock and submit to the underlying WASAPI AudioClient */
        if (any_audio) {
            float *mp = mix_buf_;
            for (size_t i = 0; i < samples; i++) {
                float s = mp[i];
                mp[i] = !(s >= -1.0f) ? (s < -1.0f ? -1.0f : 0.0f) : (s > 1.0f ? 1.0f : s);
            }
        }
        UINT32 bufsize = 0, pad = 0;
        HRESULT phr = ac_->GetCurrentPadding(&pad);
        if (phr == AUDCLNT_E_DEVICE_INVALIDATED) return AUDCLNT_E_DEVICE_INVALIDATED;
        if (phr == S_OK && ac_->GetBufferSize(&bufsize) == S_OK && bufsize > pad) {
            UINT32 avail = bufsize - pad;
            UINT32 n = frames < avail ? frames : avail;
            BYTE *dst = nullptr;
            if (n) {
                HRESULT ghr = ac_->get_buffer(n, &dst);
                if (ghr == AUDCLNT_E_DEVICE_INVALIDATED) return AUDCLNT_E_DEVICE_INVALIDATED;
                if (ghr == S_OK && dst) {
                    if (any_audio) copy_floats((float *)dst, mix_buf_, (size_t)n * ch);
                    HRESULT rhr = ac_->release_buffer(n, any_audio ? 0 : AUDCLNT_BUFFERFLAGS_SILENT);
                    if (rhr == AUDCLNT_E_DEVICE_INVALIDATED) return AUDCLNT_E_DEVICE_INVALIDATED;
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI ActivateSpatialAudioObject(UINT32 type, ISpatialAudioObject **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        SpatialAudioObject *obj;
        {
            ClientGuard l(st_->lock);
            if (st_->destroyed) return SPTLAUDCLNT_E_DESTROYED;
            if (type == AudioObjectType_Dynamic) {
                if (st_->active_dyn >= st_->max_dyn) return SPTLAUDCLNT_E_NO_MORE_OBJECTS;
            } else {
                if (!type || (type & (type - 1u)) != 0 || !(type & st_->static_mask))
                    return SPTLAUDCLNT_E_STATIC_OBJECT_NOT_AVAILABLE;
                if (st_->active_static_mask & type)
                    return SPTLAUDCLNT_E_OBJECT_ALREADY_ACTIVE;
            }
            if (!tt::try_vec_grow(st_->objects, st_->objects.size() + 1)) return E_OUTOFMEMORY;
            obj = new (std::nothrow) SpatialAudioObject(st_, type);
            if (!obj) return E_OUTOFMEMORY;
            if (type == AudioObjectType_Dynamic) st_->active_dyn++;
            else st_->active_static_mask |= type;
            st_->objects.push_back(obj);
        }
        return tt::com_publish_owned(out, obj);
    }
};

class SpatialAudioClient final : public tt::Com<SpatialAudioClient, ISpatialAudioClient2> {
    Device *d_;
    int flow_;
    bool follow_default_;
    Device *resolve_device_locked() const
    {
        if ((follow_default_ || means_default_locked(d_)) && be.def[flow_]) return be.def[flow_];
        return d_;
    }
    /* Win11 Windows Sonic / Spatial Audio operates at 48 kHz (480 frames / 10 ms), never at 96/192 kHz
     * (1920 frames exceeds Wwise's 1024-sample frame buffer and triggers an open/close retry storm). */
    static constexpr unsigned SPATIAL_RATE = 48000;
    static HRESULT check_spatial_format(const WAVEFORMATEX *wf)
    {
        if (!wf || (uintptr_t)wf > UINTPTR_MAX - sizeof(WAVEFORMATEX)) return E_POINTER;
        const uint8_t *b = (const uint8_t *)wf;
        uint16_t tag = 0, ch = 0, align = 0, bits = 0, cb = 0;
        uint32_t rate = 0, avg = 0;
        if (!tt_peek_u16(b + 0, &tag) || !tt_peek_u16(b + 2, &ch) ||
            !tt_peek_u32(b + 4, &rate) || !tt_peek_u32(b + 8, &avg) ||
            !tt_peek_u16(b + 12, &align) || !tt_peek_u16(b + 14, &bits) ||
            !tt_peek_u16(b + 16, &cb))
            return E_POINTER;
        (void)avg; (void)align;
        if (tag == 0xFFFE) {
            if (cb < 22) return E_INVALIDARG;
            if ((uintptr_t)wf > UINTPTR_MAX - sizeof(WAVEFORMATEXTENSIBLE)) return E_POINTER;
            uint16_t vbits = 0;
            uint32_t mask = 0, g0 = 0, g1 = 0, g2 = 0, g3 = 0;
            if (!tt_peek_u16(b + 18, &vbits) || !tt_peek_u32(b + 20, &mask) ||
                !tt_peek_u32(b + 24, &g0) || !tt_peek_u32(b + 28, &g1) ||
                !tt_peek_u32(b + 32, &g2) || !tt_peek_u32(b + 36, &g3))
                return E_POINTER;
            (void)vbits; (void)mask;
            constexpr uint32_t sf0 = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d1;
            constexpr uint32_t sf1 = (uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d2 |
                                     ((uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d3 << 16);
            constexpr uint32_t sf2 = (uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d4[0] |
                                     ((uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d4[1] << 8) |
                                     ((uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d4[2] << 16) |
                                     ((uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d4[3] << 24);
            constexpr uint32_t sf3 = (uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d4[4] |
                                     ((uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d4[5] << 8) |
                                     ((uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d4[6] << 16) |
                                     ((uint32_t)KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.d4[7] << 24);
            if (g0 != sf0 || g1 != sf1 || g2 != sf2 || g3 != sf3) return AUDCLNT_E_UNSUPPORTED_FORMAT;
        } else if (tag != 3 /* WAVE_FORMAT_IEEE_FLOAT */) {
            return AUDCLNT_E_UNSUPPORTED_FORMAT;
        }
        if (ch != 1 || bits != 32) return E_INVALIDARG;
        if (rate != SPATIAL_RATE) return AUDCLNT_E_UNSUPPORTED_FORMAT;
        return S_OK;
    }
public:
    SpatialAudioClient(Device *d, bool follow_default) : d_(d), flow_(d->flow), follow_default_(follow_default) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ISpatialAudioClient, &IID_ISpatialAudioClient2 });
    }
    HRESULT WINAPI TT_NOSP GetStaticObjectPosition(UINT32 type, float *x, float *y, float *z) override
    {
        if (!x || !y || !z || !tt_mem_writable(x, sizeof(*x)) || !tt_mem_writable(y, sizeof(*y)) || !tt_mem_writable(z, sizeof(*z)))
            return E_POINTER;
        float px = 0, py = 0, pz = 0;
        if (!spatial_static_pos(type, &px, &py, &pz)) return E_INVALIDARG;
        if (!tt_poke(x, px) || !tt_poke(y, py) || !tt_poke(z, pz)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetNativeStaticObjectTypeMask(UINT32 *mask) override
    {
        if (!mask || !tt_mem_writable(mask, sizeof(*mask))) return E_POINTER;
        DWORD spk = 0x3;
        { tt::ScopedLock l(be.lock); spk = resolve_device_locked()->mask; }
        return tt::com_poke_u32_ms(mask, spatial_native_mask(spk)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMaxDynamicObjectCount(UINT32 *value) override
    {
        return value && tt::com_poke_u32_ms(value, (UINT32)SPATIAL_MAX_DYNAMIC_OBJECTS) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetSupportedAudioObjectFormatEnumerator(IAudioFormatEnumerator **enumerator) override
    {
        if (!tt::com_clear(enumerator)) return E_POINTER;
        IAudioFormatEnumerator *e = new (std::nothrow) AudioFormatEnumerator(SPATIAL_RATE);
        return tt::com_publish_owned(enumerator, e);
    }
    HRESULT WINAPI IsAudioObjectFormatSupported(const WAVEFORMATEX *wf) override
    {
        return check_spatial_format(wf);
    }
    HRESULT WINAPI GetMaxFrameCount(const WAVEFORMATEX *wf, UINT32 *count) override
    {
        if (!wf || !count || !tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        HRESULT hr = check_spatial_format(wf);
        if (hr != S_OK) return hr;
        return tt::com_poke_u32_ms(count, (UINT32)(SPATIAL_RATE / 100)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP IsSpatialAudioStreamAvailable(const GUID &stream_uuid, const PROPVARIANT *info) override
    {
        const GUID *piid = tt_refiid_ptr(stream_uuid);
        GUID g = {};
        if (!piid || !tt_peek_copy(&g, piid, sizeof(g))) return E_POINTER;
        if (info) {
            PROPVARIANT tmp = {};
            if (!tt_peek_copy(&tmp, info, sizeof(tmp))) return E_POINTER;
        }
        if (g == IID_ISpatialAudioObjectRenderStream || g == IID_ISpatialAudioObjectRenderStreamBase)
            return S_OK;
        return SPTLAUDCLNT_E_STREAM_NOT_AVAILABLE;
    }
    HRESULT WINAPI ActivateSpatialAudioStream(const PROPVARIANT *params, const GUID &riid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(riid);
        GUID target_iid = {};
        PROPVARIANT pv = {};
        if (!params || !piid || !tt_peek_copy(&target_iid, piid, sizeof(target_iid)) || !tt_peek_copy(&pv, params, sizeof(pv)))
            return E_POINTER;
        if (!(target_iid == IID_ISpatialAudioObjectRenderStream || target_iid == IID_ISpatialAudioObjectRenderStreamBase || target_iid == IID_IUnknown))
            return E_NOINTERFACE;
        constexpr ULONG sz1 = (ULONG)sizeof(SpatialAudioObjectRenderStreamActivationParams);
        if (pv.vt != VT_BLOB || !pv.blob.pBlobData ||
            (pv.blob.cbSize != sz1 && pv.blob.cbSize != sz1 + 4 && pv.blob.cbSize != sz1 + 8))
            return E_INVALIDARG;
        SpatialAudioObjectRenderStreamActivationParams ap = {};
        if (!tt_peek_copy(&ap, pv.blob.pBlobData, sz1)) return E_POINTER;
        if (!ap.EventHandle) return E_INVALIDARG;
        tt_object *ev_chk = tt_handle_get(ap.EventHandle, TT_OBJ_EVENT);
        if (!ev_chk) return E_INVALIDARG;
        tt_object_release(ev_chk);
        if (!ap.ObjectFormat) return E_INVALIDARG;
        HRESULT fhr = IsAudioObjectFormatSupported(ap.ObjectFormat);
        if (fhr != S_OK) return fhr;
        if ((ap.StaticObjectTypeMask & AudioObjectType_Dynamic) || (ap.StaticObjectTypeMask & ~AudioObjectType_AllStatic))
            return E_INVALIDARG;
        if (ap.MinDynamicObjectCount > ap.MaxDynamicObjectCount) return E_INVALIDARG;
        if (ap.MaxDynamicObjectCount > SPATIAL_MAX_DYNAMIC_OBJECTS) return AUDCLNT_E_UNSUPPORTED_FORMAT;
        if (ap.NotifyObject && !tt_probe_com_slots(ap.NotifyObject, { 1, 2, 3 }, false)) return E_POINTER;
        Device *target_dev = d_;
        AudioClient *ac;
        {
            tt::SysvScopedLock l(be.lock);
            target_dev = resolve_device_locked();
            ac = new (std::nothrow) AudioClient(target_dev, follow_default_ || means_default_locked(d_));
        }
        if (!ac) return E_OUTOFMEMORY;
        WAVEFORMATEX *mix = nullptr;
        HRESULT hr = ac->GetMixFormat(&mix);
        unsigned out_ch = 2;
        DWORD out_mask = 0x3;
        if (hr == S_OK && mix) {
            out_ch = mix->nChannels;
            if (mix->wFormatTag == 0xFFFE && mix->cbSize >= 22)
                out_mask = ((const WAVEFORMATEXTENSIBLE *)mix)->dwChannelMask;
            DWORD flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK;
            if (mix->nSamplesPerSec != SPATIAL_RATE) {
                mix->nSamplesPerSec = SPATIAL_RATE;
                mix->nAvgBytesPerSec = SPATIAL_RATE * mix->nBlockAlign;
                flags |= 0x80000000u /* AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM */
                       | 0x08000000u /* AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY */;
            }
            hr = ac->Initialize(AUDCLNT_SHAREMODE_SHARED, flags, 0, 0, mix, nullptr);
        }
        if (mix) tt_CoTaskMemFree(mix);
        if (hr == S_OK) hr = ac->SetEventHandle(ap.EventHandle);
        if (hr != S_OK) { ac->Release(); return hr; }
        auto *st = new (std::nothrow) SpatialStreamState();
        if (!st) { ac->Release(); return E_OUTOFMEMORY; }
        st->static_mask = ap.StaticObjectTypeMask;
        st->max_dyn = ap.MaxDynamicObjectCount;
        st->max_frames = SPATIAL_RATE / 100;
        st->cur_frames = st->max_frames;
        st->out_ch = out_ch;
        st->out_mask = out_mask;
        auto *stream = new (std::nothrow) SpatialAudioStream(ac, st, nullptr);
        if (!stream) {
            st->release();
            ac->Release();
            return E_OUTOFMEMORY;
        }
        if (!stream->init_mix_buf()) {
            stream->Release();
            return E_OUTOFMEMORY;
        }
        if (ap.NotifyObject) {
            tt::UnwindUndo stream_undo(stream, [](void *p) { ((SpatialAudioStream *)p)->Release(); });
            bool addref_ok = tt::com_addref_safe(ap.NotifyObject);
            stream_undo.end();
            if (!addref_ok) {
                stream->Release();
                return E_POINTER;
            }
            stream->set_notify(ap.NotifyObject);
        }
        void *res = nullptr;
        hr = stream->QueryInterface(target_iid, &res);
        stream->Release();
        if (hr != S_OK) return hr;
        return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(res));
    }
    HRESULT WINAPI IsOffloadCapable(int, BOOL *capable) override
    {
        return capable && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(capable), FALSE) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetMaxFrameCountForCategory(int, BOOL offload, const WAVEFORMATEX *wf, UINT32 *count) override
    {
        if (!wf || !count || !tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        if (offload) return AUDCLNT_E_ENDPOINT_OFFLOAD_NOT_CAPABLE;
        return GetMaxFrameCount(wf, count);
    }
};

/* IDeviceTopology of an endpoint: a placeholder of one connector and no subunit, as Windows makes it for every endpoint
 * ("Device Topologies" in the Core Audio documentation). On Windows a sound card's topology may follow behind the connector;
 * here the sound server does, which has none: the connector is connected, for good, to something that is no device topology.
 * One object: the connector and its part live and count with the topology. */
class EndpointTopology final : public tt::Com<EndpointTopology, IDeviceTopology> {
    static constexpr UINT PART_ID = 0x00010000;   /* the only local ID */
    Device *d_;
    int flow() const { return d_->flow == eRender ? 0 /* In */ : 1 /* Out */; }
    class Connector final : public IConnector {
        EndpointTopology *t_;
    public:
        explicit Connector(EndpointTopology *t) : t_(t) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return t_->part_qi(iid, out); }
        ULONG WINAPI AddRef() override { return t_->AddRef(); }
        ULONG WINAPI Release() override { return t_->Release(); }
        HRESULT WINAPI TT_NOSP GetType(int *type) override { return type && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(type), 0u /* Unknown_Connector */) ? S_OK : E_POINTER; }
        HRESULT WINAPI TT_NOSP GetDataFlow(int *flow) override { return flow && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flow), (uint32_t)t_->flow()) ? S_OK : E_POINTER; }
        HRESULT WINAPI TT_NOSP ConnectTo(IConnector *to) override
        {
            if (!to || !tt_probe_com_slots(to, { 0 }, false)) return E_POINTER;
            tt::SelfPin<EndpointTopology> pin(t_);
            IConnector *c = nullptr;
            StackGuid iid_con(IID_IConnector);
            if (!iid_con) return E_OUTOFMEMORY;
            HRESULT qhr;
            { tt::AppCall app; qhr = to->QueryInterface(iid_con, (void **)&c); }
            if (qhr != S_OK || !c) return E_NOINTERFACE;
            tt::UnwindUndo c_undo(c, [](void *p) { if (p && !tt_unwind_ending) tt_com_release_safe_ms(p); });
            if (!tt_probe_com_slots(c, { 4 }, false)) {
                c_undo.end();
                tt::com_release_safe(c);
                return E_POINTER;
            }
            int flow = -1;
            { tt::AppCall app; c->GetDataFlow(&flow); }
            c_undo.end();
            tt::com_release_safe(c);
            return flow == t_->flow() ? E_INVALIDARG : (HRESULT)0x80070224 /* ERROR_DEVICE_ALREADY_ATTACHED */;
        }
        HRESULT WINAPI Disconnect() override { return (HRESULT)0x80071779; /* ERROR_FILE_READ_ONLY: a permanent connection */ }
        HRESULT WINAPI TT_NOSP IsConnected(BOOL *on) override { return on && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(on), TRUE) ? S_OK : E_POINTER; }
        HRESULT WINAPI TT_NOSP GetConnectedTo(IConnector **to) override { return none(to); }
        HRESULT WINAPI TT_NOSP GetConnectorIdConnectedTo(LPWSTR *id) override { return none(id); }
        HRESULT WINAPI TT_NOSP GetDeviceIdConnectedTo(LPWSTR *id) override { return none(id); }
    } con_{ this };
    class Part final : public IPart {
        EndpointTopology *t_;
    public:
        explicit Part(EndpointTopology *t) : t_(t) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return t_->part_qi(iid, out); }
        ULONG WINAPI AddRef() override { return t_->AddRef(); }
        ULONG WINAPI Release() override { return t_->Release(); }
        HRESULT WINAPI GetName(LPWSTR *name) override
        {
            if (!name || !tt_mem_writable(name, sizeof *name)) return E_POINTER;
            std::string desc, dev;
            {
                tt::SysvScopedLock l(be.lock);
                if (!tt::try_str_reserve(desc, t_->d_->desc.size())) return E_OUTOFMEMORY;
                desc = t_->d_->desc;
            }
            if (!endpoint_names(desc, &dev, nullptr, nullptr)) return E_OUTOFMEMORY;
            return dup(dev, name);
        }
        HRESULT WINAPI TT_NOSP GetLocalId(UINT *id) override { return id && tt::com_poke_u32_ms(id, (UINT)PART_ID) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetGlobalId(LPWSTR *id) override
        {
            if (!id || !tt_mem_writable(id, sizeof *id)) return E_POINTER;
            std::string gid;
            if (!tt::try_str_reserve(gid, t_->d_->id.size() + 9)) return E_OUTOFMEMORY;
            gid = t_->d_->id;
            gid += "/00010000";
            return dup(gid, id);
        }
        HRESULT WINAPI TT_NOSP GetPartType(int *type) override { return type && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(type), 0u /* Connector */) ? S_OK : E_POINTER; }
        HRESULT WINAPI TT_NOSP GetSubType(GUID *g) override
        {
            if (!g) return E_POINTER;
            GUID sub = t_->d_->flow == eRender ? KSNODETYPE_SPEAKER_ : KSNODETYPE_MICROPHONE_;   /* (PKEY_AudioEndpoint_JackSubType) */
            return tt_poke_copy(g, &sub, sizeof sub) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI TT_NOSP GetControlInterfaceCount(UINT *n) override { return n && tt::com_poke_u32_ms(n, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI TT_NOSP GetControlInterface(UINT, tt::IUnknown **out) override { return none(out); }
        HRESULT WINAPI TT_NOSP EnumPartsIncoming(tt::IUnknown **out) override { return none(out); }
        HRESULT WINAPI TT_NOSP EnumPartsOutgoing(tt::IUnknown **out) override { return none(out); }
        HRESULT WINAPI TT_NOSP GetTopologyObject(IDeviceTopology **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            return tt::com_publish(out, static_cast<IDeviceTopology *>(t_), t_);
        }
        HRESULT WINAPI TT_NOSP Activate(DWORD ctx, const GUID &iid, void **out) override
        {
            GUID g{};
            if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
            return ctx & 1 /* CLSCTX_INPROC_SERVER */ ? E_NOINTERFACE : E_INVALIDARG;
        }
        /* no control whose changes could be told */
        HRESULT WINAPI TT_NOSP RegisterControlChangeCallback(const GUID &iid, tt::IUnknown *cb) override
        {
            GUID g{};
            if (!tt_probe_read_guid_ms(tt_refiid_ptr(iid), &g)) return E_POINTER;
            return cb ? E_INVALIDARG : E_POINTER;
        }
        HRESULT WINAPI UnregisterControlChangeCallback(tt::IUnknown *cb) override { return cb ? E_NOTFOUND : E_INVALIDARG; }
    } part_{ this };
    template <class T> static inline __attribute__((always_inline)) HRESULT none(T **out) { return tt::com_clear(out) ? E_NOTFOUND : E_POINTER; }
    static HRESULT dup(const std::string &s, LPWSTR *out)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        LPWSTR res = co_u8dup(s.c_str());
        if (!res) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), res)) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT part_qi(const GUID &iid, void **out)   /* the connector's identity: IConnector and IPart */
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *iface = nullptr;
        if (g == IID_IPart) iface = static_cast<IPart *>(&part_);
        else if (g == IID_IConnector || g == IID_IUnknown) iface = static_cast<IConnector *>(&con_);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<IDeviceTopology *>(this));
    }
public:
    explicit EndpointTopology(Device *d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDeviceTopology }); }
    HRESULT WINAPI TT_NOSP GetConnectorCount(UINT *n) override { return n && tt::com_poke_u32_ms(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI TT_NOSP GetConnector(UINT i, IConnector **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (i) return E_INVALIDARG;
        return tt::com_publish(out, static_cast<IConnector *>(&con_), this);
    }
    HRESULT WINAPI TT_NOSP GetSubunitCount(UINT *n) override { return n && tt::com_poke_u32_ms(n, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI TT_NOSP GetSubunit(UINT, tt::IUnknown **out) override { return tt::com_clear(out) ? E_INVALIDARG : E_POINTER; }
    HRESULT WINAPI TT_NOSP GetPartById(UINT id, IPart **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (id != PART_ID) return E_INVALIDARG;
        return tt::com_publish(out, static_cast<IPart *>(&part_), this);
    }
    HRESULT WINAPI GetDeviceId(LPWSTR *id) override { return id ? dup(d_->id, id) : E_POINTER; }
    HRESULT WINAPI TT_NOSP GetSignalPath(IPart *from, IPart *to, BOOL, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!from || !to || !tt_probe_com_slots(from, { 0 }, false) || !tt_probe_com_slots(to, { 0 }, false))
            return E_POINTER;
        for (IPart *p : { from, to }) {
            IPart *q = nullptr;
            StackGuid iid_part(IID_IPart);
            if (!iid_part) return E_OUTOFMEMORY;
            HRESULT qhr;
            { tt::AppCall app; qhr = p->QueryInterface(iid_part, (void **)&q); }
            if (qhr != S_OK || !q) return E_NOINTERFACE;
            tt::com_release_safe(q);
        }
        return E_NOTFOUND;   /* one part: nothing links it to another */
    }
};

class DSGuidBag final : public tt::Com<DSGuidBag, tt_wasapi::IPropertyBag_> {
    std::string guid_;
public:
    explicit DSGuidBag(std::string g) : guid_(std::move(g)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IPropertyBag_ }); }
    HRESULT WINAPI Read(LPCWSTR name, PROPVARIANT *var, void *) override
    {
        if (!name || !var || !tt_mem_writable(var, sizeof *var)) return E_POINTER;
        std::u16string wname;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, wname, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (!tt_wasapi::wstr_ieq((const WCHAR *)wname.c_str(), u"DSGuid")) return E_INVALIDARG;
        WCHAR *w = tt_u2w(guid_.c_str(), -1);
        if (!w) return E_OUTOFMEMORY;
        WCHAR *bstr = tt_SysAllocString(w);
        free(w);
        if (!bstr) return E_OUTOFMEMORY;
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = VT_BSTR;
        pv.pwszVal = bstr;
        if (!tt_poke_copy(var, &pv, sizeof pv)) { tt_SysFreeString(bstr); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Write(LPCWSTR, PROPVARIANT *) override { return E_NOTIMPL; }
};

class MMDevice final : public tt::Com<MMDevice, IMMDevice> {
    Device *d_;
    bool follow_default_;
    /* IMMEndpoint and IMMDeviceActivator share MMDevice's identity and single refcount (like Windows). */
    class Endpoint final : public IMMEndpoint {
        MMDevice *dev_;
    public:
        explicit Endpoint(MMDevice *d) : dev_(d) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return dev_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return dev_->AddRef(); }
        ULONG WINAPI Release() override { return dev_->Release(); }
        HRESULT WINAPI TT_NOSP GetDataFlow(int *flow) override { return flow && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flow), (uint32_t)dev_->d_->flow) ? S_OK : E_POINTER; }
    } endpoint_{ this };
    class Activator final : public IMMDeviceActivator {
        MMDevice *dev_;
    public:
        explicit Activator(MMDevice *d) : dev_(d) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return dev_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return dev_->AddRef(); }
        ULONG WINAPI Release() override { return dev_->Release(); }
        HRESULT WINAPI Activate(const GUID &iid, IMMDevice *dev, PROPVARIANT *params, void **out) override
        {
            GUID g{};
            if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
            if (!dev || !tt_probe_com_slots(dev, { 3 }, false)) return E_POINTER;
            tt::SelfPin<MMDevice> pin(dev_);
            struct ActStage { GUID iid; void *res; };
            tt::GuestScratch<ActStage> st;
            if (!st) return E_OUTOFMEMORY;
            st->iid = g;
            st->res = nullptr;
            __asm__ volatile("" : "+m"(*st.get()));
            tt::UnwindUndo st_undo(st.heap ? (void *)st.get() : nullptr,
                                   [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
            HRESULT hr;
            { tt::AppCall app; hr = dev->Activate(st->iid, 0x17 /* CLSCTX_ALL */, params, &st->res); }
            if (hr < 0) return hr;
            HRESULT phr = tt::com_publish_guest_owned(out, st->res);
            return phr < 0 ? phr : hr;
        }
    } activator_{ this };
public:
    MMDevice(Device *d, bool follow_default) : d_(d), follow_default_(follow_default) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IMMEndpoint) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<IMMEndpoint *>(&endpoint_), static_cast<IMMDevice *>(this)); }
        if (g == IID_IMMDeviceActivator) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<IMMDeviceActivator *>(&activator_), static_cast<IMMDevice *>(this)); }
        return qi(g, out, { &IID_IMMDevice });
    }
    HRESULT WINAPI Activate(const GUID &iid, DWORD, PROPVARIANT *, void **out) override
    {
        GUID riid{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &riid)) return E_POINTER;
        tt::SelfPin<MMDevice> pin(this);
        audio_drain_retired_items();
        tt::IUnknown *o = nullptr;
        if (riid == IID_IAudioClient || riid == IID_IAudioClient2 || riid == IID_IAudioClient3) {
            tt::SysvScopedLock l(be.lock);   /* a sink that comes now finds the client in g_clients, or is seen here */
            bool def = means_default_locked(d_);
            o = new (std::nothrow) AudioClient(def ? be.def[d_->flow] : d_, def || follow_default_);
        } else {
            Device *target = d_;
            bool def = false;
            {
                tt::SysvScopedLock l(be.lock);
                def = means_default_locked(d_);
                if (def) target = be.def[d_->flow];
            }
            if (riid == IID_ISpatialAudioClient || riid == IID_ISpatialAudioClient2) {
                if (target->flow != eRender) return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
                o = new (std::nothrow) SpatialAudioClient(target, def || follow_default_);
            }
            else if (riid == IID_IAudioEndpointVolume || riid == IID_IAudioEndpointVolumeEx) o = new (std::nothrow) EndpointVolume(target);
            else if (riid == IID_IAudioSessionManager || riid == IID_IAudioSessionManager2) o = new (std::nothrow) SessionManager(target);
            else if (riid == IID_IAudioMeterInformation) o = new (std::nothrow) Meter(target, nullptr);
            else if (riid == IID_IDeviceTopology) o = new (std::nothrow) EndpointTopology(target);
            else if (riid == IID_IDirectSound_ || riid == IID_IDirectSound8_) {
                if (target->flow != eRender) return E_NOINTERFACE;
                if (auto ll = AUD_API("kernel32", "LoadLibraryA", void *(WINAPI *)(const char *))) ll("dsound.dll");
                GUID dg = {};
                const GUID *pg = parse_guid_str(target->guid.c_str(), &dg) ? &dg : nullptr;
                typedef HRESULT (WINAPI *dsc_fn)(const GUID *, void **, void *);
                auto fn = riid == IID_IDirectSound8_
                    ? AUD_API("dsound", "DirectSoundCreate8", dsc_fn)
                    : AUD_API("dsound", "DirectSoundCreate", dsc_fn);
                if (!fn) return E_NOINTERFACE;
                void *ds = nullptr;
                HRESULT hr = fn(pg, &ds, nullptr);
                if (hr < 0) return hr;
                return tt::com_publish_guest_owned(out, ds);
            } else if (riid == IID_IDirectSoundCapture_) {
                if (target->flow != eCapture) return E_NOINTERFACE;
                if (auto ll = AUD_API("kernel32", "LoadLibraryA", void *(WINAPI *)(const char *))) ll("dsound.dll");
                GUID dg = {};
                const GUID *pg = parse_guid_str(target->guid.c_str(), &dg) ? &dg : nullptr;
                typedef HRESULT (WINAPI *dscc_fn)(const GUID *, void **, void *);
                auto fn = AUD_API("dsound", "DirectSoundCaptureCreate", dscc_fn);
                if (!fn) return E_NOINTERFACE;
                void *dsc = nullptr;
                HRESULT hr = fn(pg, &dsc, nullptr);
                if (hr < 0) return hr;
                return tt::com_publish_guest_owned(out, dsc);
            } else if (riid == IID_IBaseFilter_) {
                if (target->flow != eRender) return E_NOINTERFACE;
                if (auto ll = AUD_API("kernel32", "LoadLibraryA", void *(WINAPI *)(const char *))) ll("quartz.dll");
                tt::IUnknown *flt = nullptr;
                HRESULT hr = tt_com_create(CLSID_DSoundRender_, riid, (void **)&flt);
                if (hr < 0 || !flt) return hr;
                tt::UnwindUndo flt_u(flt, [](void *p) { if (p && !tt_unwind_ending) tt_com_release_safe_ms(p); });
                if (!target->guid.empty() && tt_probe_com_slots(flt, { 0 }, false)) {
                    tt_wasapi::IPersistPropertyBag_ *ppb = nullptr;
                    StackGuid iid_ppb(IID_IPersistPropertyBag_);
                    if (iid_ppb && flt->QueryInterface(iid_ppb, (void **)&ppb) == S_OK && ppb) {
                        tt::UnwindUndo ppb_u(ppb, [](void *p) { if (p && !tt_unwind_ending) tt_com_release_safe_ms(p); });
                        if (tt_probe_com_slots(ppb, { 5 }, false)) {
                            if (auto *bag = new (std::nothrow) DSGuidBag(target->guid)) {
                                ppb->Load(bag, nullptr);
                                bag->Release();
                            }
                        }
                        ppb_u.end();
                        tt_com_release_safe_ms(ppb);
                    }
                }
                flt_u.end();
                return tt::com_publish_guest_owned(out, flt);
            } else {
                if (__builtin_expect(tt_debug, 0)) trace_unsupported_iid("IMMDevice::Activate", riid);
                return E_NOINTERFACE;
            }
        }
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = o->QueryInterface(riid, out);
        o->Release();
        return hr;
    }
    HRESULT WINAPI OpenPropertyStore(DWORD access, IPropertyStore **out) override
    {
        if (!out) return E_POINTER;
        if (access > 2 /* STGM_READWRITE */) return E_INVALIDARG;   /* *out untouched (Windows; Wine's propstore.c; bug: S_OK) */
        if (!tt::com_clear(out)) return E_POINTER;
        auto *ps = new (std::nothrow) PropertyStore(d_);
        return tt::com_publish_owned(out, ps);
    }
    HRESULT WINAPI GetId(LPWSTR *id) override
    {
        if (!id || !tt_mem_writable(id, sizeof *id)) return E_POINTER;
        LPWSTR res = co_u8dup(d_->id.c_str());
        if (!res) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(id), res)) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetState(DWORD *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof *s)) return E_POINTER;
        DWORD v;
        { tt::ScopedLock l(be.lock); v = d_->state; }
        return tt::com_poke_u32_ms(s, v) ? S_OK : E_POINTER;
    }
};

class DeviceCollection final : public tt::Com<DeviceCollection, IMMDeviceCollection> {
    std::vector<Device *> list_;
public:
    explicit DeviceCollection(std::vector<Device *> l) : list_(std::move(l)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMMDeviceCollection }); }
    HRESULT WINAPI TT_NOSP GetCount(UINT *n) override { return n && tt::com_poke_u32_ms(n, (UINT)list_.size()) ? S_OK : E_POINTER; }
    HRESULT WINAPI Item(UINT i, IMMDevice **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (i >= list_.size()) return E_INVALIDARG;
        auto *dev = new (std::nothrow) MMDevice(list_[i], false);
        return tt::com_publish_owned(out, dev);
    }
};

/* HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\{Render,Capture}\{guid}: Windows' endpoint store
 * (Audio Endpoint Builder; Wine's mmdevapi keeps it too), which programs read without IMMDeviceEnumerator. Written
 * from the endpoint list (MMDevices is shared by both registry views since Windows 10 2004); an unchanged value is not
 * rewritten (each process start would grow the registry log otherwise). Refreshed on startup and via notification-thread
 * jobs posted from be_device_update / be_device_removed on hotplug and state changes. */
void sync_endpoint_registry_with_undo(bool only_if_dirty, tt::UnwindUndo &busy_u)
{
    if (g_reg_sync_busy) return;
    tt::UnwindLock reg_lk(g_reg_sync_mu);
    if (only_if_dirty && !__atomic_load_n(&g_reg_sync_dirty, __ATOMIC_SEQ_CST)) return;
    __atomic_store_n(&g_reg_sync_dirty, false, __ATOMIC_SEQ_CST);
    struct BusyGuard { tt::UnwindUndo &u; ~BusyGuard() { g_reg_sync_busy = false; u.held(nullptr); } } bg{ busy_u };
    busy_u.held((void *)1);
    g_reg_sync_busy = true;
    tt_reg_system reg_sys_;   /* the Audio Endpoint Builder's own store, also for a filtered token (titania.h) */
    typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);
    typedef LONG (WINAPI *enum_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    auto openk = AUD_API("advapi32", "RegOpenKeyExW", open_t);
    auto enumk = AUD_API("advapi32", "RegEnumKeyExW", enum_t);
    auto create = AUD_API("advapi32", "RegCreateKeyExW", create_t);
    auto query = AUD_API("advapi32", "RegQueryValueExW", query_t);
    auto set = AUD_API("advapi32", "RegSetValueExW", set_t);
    auto close = AUD_API("advapi32", "RegCloseKey", close_t);
    if (!create || !query || !set || !close) return;
    struct Ep { int flow; std::string guid, desc; DWORD state; };
    std::vector<Ep> eps;
    bool live_backend;
    {
        tt::SysvScopedLock l(be.lock);
        live_backend = be.ok || (be.impl && be.impl->online());
        for (int f = 0; f < 2; f++)
            for (Device *d : be.devs[f]) {
                if (!tt::try_vec_grow(eps, eps.size() + 1u)) break;
                Ep ep;
                ep.flow = f;
                ep.state = __atomic_load_n(&d->state, __ATOMIC_RELAXED);
                if (!tt::try_str_reserve(ep.guid, d->guid.size()) || !tt::try_str_reserve(ep.desc, d->desc.size())) break;
                ep.guid = d->guid;
                ep.desc = d->desc;
                eps.push_back(std::move(ep));
            }
    }
    /* value name (UTF-8), type, data; REG_SZ data is UTF-8 here */
    auto put = [&](const std::string &path, const std::vector<std::pair<std::string, std::pair<DWORD, std::string>>> &vals) {
        WCHAR *wp = tt_u2w(path.c_str(), -1);
        HANDLE h = nullptr;
        /* HKEY_LOCAL_MACHINE; KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY */
        LONG r = wp ? create((HANDLE)(LONG_PTR)(LONG)0x80000002, wp, 0, nullptr, 0, 0x103, nullptr, &h, nullptr) : 1;
        free(wp);
        if (r) return;
        for (const auto &v : vals) {
            WCHAR *wn = tt_u2w(v.first.c_str(), -1);
            std::string data = v.second.second;
            if (v.second.first == 1 /* REG_SZ */) {
                WCHAR *ws = tt_u2w(data.c_str(), -1);
                data = ws ? std::string((const char *)ws, (tt_wcslen(ws) + 1) * sizeof(WCHAR)) : std::string();
                free(ws);
            }
            BYTE have[512];
            DWORD type = 0, len = sizeof have;
            bool same = wn && !query(h, wn, nullptr, &type, have, &len) && type == v.second.first && len == data.size() &&
                        !memcmp(have, data.data(), len);
            if (wn && !data.empty() && !same) set(h, wn, 0, v.second.first, (const BYTE *)data.data(), (DWORD)data.size());
            free(wn);
        }
        close(h);
    };
    auto dword = [](DWORD d) { return std::make_pair((DWORD)4 /* REG_DWORD */, std::string((const char *)&d, 4)); };
    auto sz = [](const std::string &s) { return std::make_pair((DWORD)1 /* REG_SZ */, s); };
    static constexpr char kBase[] = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\";
    constexpr size_t kBaseLen = sizeof(kBase) - 1;
    std::string root;
    if (!tt::try_str_reserve(root, kBaseLen + 7u)) return;
    /* endpoints of earlier sessions that are gone (an unplugged headset, a run without a sound server): NOTPRESENT,
     * as Windows keeps them; not from the null fallback, which knows no real endpoints (Windows' stopped audio service
     * leaves the store as it was) */
    if (enumk && openk && live_backend) {
        for (int f = 0; f < 2; f++) {
            root.assign(kBase, kBaseLen);
            root.append(f == eRender ? "Render" : "Capture");
            WCHAR *wr = tt_u2w(root.c_str(), -1);
            HANDLE h = nullptr;
            /* KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY */
            LONG r = wr ? openk((HANDLE)(LONG_PTR)(LONG)0x80000002, wr, 0, 0x108, &h) : 1;
            free(wr);
            if (r) continue;
            std::vector<std::string> gone;
            WCHAR name[64];
            for (DWORD i = 0;; i++) {
                DWORD n = 64;
                LONG er = enumk(h, i, name, &n, nullptr, nullptr, nullptr, nullptr);
                if (er == 234 /* ERROR_MORE_DATA: not an endpoint GUID */) continue;
                if (er) break;
                std::string s;
                if (!tt::try_str_reserve(s, n)) break;
                for (DWORD c = 0; c < n && name[c] < 0x80; c++) s += (char)name[c];
                if (s.size() != n) continue;
                bool live = false;
                for (const Ep &e : eps) live |= e.flow == f && !strcasecmp(e.guid.c_str(), s.c_str());
                if (!live) {
                    std::string full;
                    if (!tt::try_str_reserve(full, root.size() + 1u + s.size()) || !tt::try_vec_grow(gone, gone.size() + 1u))
                        break;
                    full = root;
                    full.push_back('\\');
                    full += s;
                    gone.push_back(std::move(full));
                }
            }
            close(h);
            for (const std::string &g : gone) put(g, { { "DeviceState", dword(DEVICE_STATE_NOTPRESENT) } });
        }
    }
    root.assign(kBase, kBaseLen); root.append("Render", 6);
    put(root, {});    /* both are there on Windows, also with no endpoint of their flow (no microphone) */
    root.assign(kBase, kBaseLen); root.append("Capture", 7);
    put(root, {});
    for (const Ep &e : eps) {
        std::string dev_desc, iface, path;
        if (!endpoint_names(e.desc, &dev_desc, &iface, nullptr)) continue;
        const char *sub = e.flow == eRender ? "Render\\" : "Capture\\";
        const size_t sub_len = e.flow == eRender ? 7u : 8u;
        size_t path_len = 0;
        if (!tt::checked_add(kBaseLen + sub_len, e.guid.size(), &path_len) ||
            !tt::try_str_reserve(path, path_len + 11u))
            continue;
        path.assign(kBase, kBaseLen);
        path.append(sub, sub_len);
        path.append(e.guid);
        put(path, { { "DeviceState", dword(e.state) } });
        path.append("\\Properties", 11);
        put(path, {
            { "{a45c254e-df1c-4efd-8020-67d146a850e0},2", sz(dev_desc) },                  /* PKEY_Device_DeviceDesc */
            { "{b3f8fa53-0004-438e-9003-51a46e139bfc},6", sz(iface) },                     /* PKEY_DeviceInterface_FriendlyName */
            { "{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},0", dword(e.flow == eRender ? 1 : 4) }, /* FormFactor: Speakers / Microphone */
            { "{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},4", sz(e.guid) },                    /* PKEY_AudioEndpoint_GUID */
        });
    }
}
void sync_endpoint_registry(bool only_if_dirty)
{
    if (g_reg_sync_busy) return;
    tt::UnwindUndo busy_u(nullptr, [](void *p) { if (p) g_reg_sync_busy = false; }, false);
    sync_endpoint_registry_with_undo(only_if_dirty, busy_u);
}

class DeviceEnumerator final : public tt::Com<DeviceEnumerator, IMMDeviceEnumerator> {
    LONG sref_ = 1;
public:
    DeviceEnumerator() = default;
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&sref_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG cur = __atomic_load_n(&sref_, __ATOMIC_ACQUIRE);
        while (cur > 1) {
            if (__atomic_compare_exchange_n(&sref_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(cur - 1);
        }
        return 1;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMMDeviceEnumerator) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IMMDeviceEnumerator *>(this), static_cast<IMMDeviceEnumerator *>(this));
        }
        return tt_com_qi_ftm(this, g, out);
    }
    HRESULT WINAPI EnumAudioEndpoints(int flow, DWORD mask, IMMDeviceCollection **out) override
    {
        if (__builtin_expect(!out, 0)) return E_POINTER;
        __asm__("" : "+r"(out));
        if (!zero_out(out)) return E_POINTER;
        if (flow < eRender || flow > eAll || !mask || (mask & ~DEVICE_STATEMASK_ALL)) return E_INVALIDARG;
        audio_drain_retired_items();
        if (be.impl) be.impl->ensure_connected();
        std::vector<Device *> l;
        {
            tt::SysvScopedLock lk(be.lock);
            size_t want = 0;
            for (int f = 0; f < 2; f++)
                if (flow == eAll || flow == f)
                    for (Device *d : be.devs[f]) if (d->state & mask) want++;
            if (want && !tt::try_vec_grow(l, want)) return E_OUTOFMEMORY;
            for (int f = 0; f < 2; f++)
                if (flow == eAll || flow == f)
                    for (Device *d : be.devs[f]) if (d->state & mask) l.push_back(d);
        }
        auto *col = new (std::nothrow) DeviceCollection(std::move(l));
        return tt::com_publish_owned(out, col);
    }
    HRESULT WINAPI GetDefaultAudioEndpoint(int flow, int role, IMMDevice **out) override
    {
        if (!out || !zero_out(out)) return E_POINTER;
        if (flow == eAll || flow < eRender || flow > eAll || role < 0 || role > 2) return E_INVALIDARG;
        audio_drain_retired_items();
        if (be.impl) be.impl->ensure_connected();
        Device *d;
        { tt::SysvScopedLock lk(be.lock); d = be.def[flow]; }
        if (!d) return E_NOTFOUND;
        auto *dev = new (std::nothrow) MMDevice(d, true);
        return tt::com_publish_owned(out, dev);
    }
    HRESULT WINAPI GetDevice(LPCWSTR id, IMMDevice **out) override
    {
        if (!id || !out || !tt::com_clear(out)) return E_POINTER;
        std::u16string id_w;
        bool oom = false;
        if (!tt_peek_guest_wstr(id, id_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        audio_drain_retired_items();
        if (be.impl) be.impl->ensure_connected();
        tt::U8 s((const WCHAR *)id_w.c_str());
        if (!s.c_str()) return E_OUTOFMEMORY;
        Device *found = nullptr;
        {
            tt::SysvScopedLock lk(be.lock);
            for (int f = 0; f < 2 && !found; f++)
                for (Device *d : be.devs[f])
                    if (!strcasecmp(d->id.c_str(), s.c_str())) { found = d; break; }
        }
        if (found) {
            auto *dev = new (std::nothrow) MMDevice(found, false);
            return tt::com_publish_owned(out, dev);
        }
        /* an endpoint ID ("{0.0.F.00000000}.{GUID}") that is not here: not found; anything else is not
         * an ID at all: E_INVALIDARG (Windows; Wine's mmdevenum.c; bug: E_NOTFOUND for both) */
        const char *p = s.c_str();
        bool idlike = strlen(p) == 55 && !strncmp(p, "{0.0.", 5) && (p[5] == '0' || p[5] == '1') && !strncmp(p + 6, ".00000000}.{", 12) && p[54] == '}';
        return idlike ? E_NOTFOUND : E_INVALIDARG;
    }
    HRESULT WINAPI RegisterEndpointNotificationCallback(IMMNotificationClient *cb) override
    {
        if (!cb || !tt_probe_com_slots(cb, { 3, 4, 5, 6, 7 }, false)) return E_POINTER;
        audio_drain_retired_items();
        if (!notify_start()) return E_OUTOFMEMORY;
        /* Windows/MSDN: IMMDeviceEnumerator does NOT AddRef/Release IMMNotificationClient. */
        tt::SysvScopedLock lk(be.lock);
        if (!tt::try_vec_grow(be.dev_cbs, be.dev_cbs.size() + 1)) return E_OUTOFMEMORY;
        be.dev_cbs.push_back(cb);
        return S_OK;
    }
    HRESULT WINAPI UnregisterEndpointNotificationCallback(IMMNotificationClient *cb) override
    {
        if (!cb) return E_POINTER;
        audio_drain_retired_items();
        bool found = false;
        {
            tt::SysvScopedLock lk(be.lock);
            for (size_t i = 0; i < be.dev_cbs.size(); i++) if (be.dev_cbs[i] == cb) { found = true; if (i + 1 < be.dev_cbs.size()) be.dev_cbs[i] = be.dev_cbs.back(); be.dev_cbs.pop_back(); break; }
        }
        if (!found) return E_NOTFOUND;
        /* Wait for any in-flight notify_main job to finish before returning so callers can
         * destroy stack-allocated or non-refcounted IMMNotificationClient objects right away.
         * Never wait when called re-entrantly from notify_main itself. */
        tt_undo_left();
        tt::UnwindUndo drain_undo((void *)nullptr, [](void *p) {
            if (!p) return;
            tt::PlainLock l(nq.lock);
            nq.drain_waiters--;
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock l(nq.lock);
            if (nq.busy && tt_pin_count(&nq) == 0 && (!nq.tid_set || !pthread_equal(pthread_self(), nq.tid))) {
                uint64_t cur = nq.seq;
                nq.drain_waiters++;
                drain_undo.held((void *)1);
                while (nq.busy && nq.seq == cur && !tt_process_only_exiter()) {
                    if (nq.os_tid && tt_thread_tid_stopped(nq.os_tid, false)) {
                        nq.busy = false;
                        nq.started = false;
                        nq.tid_set = false;
                        nq.os_tid = 0;
                        nq.crashed = true;
                        pthread_cond_broadcast(&nq.done_cond);
                        break;
                    }
                    tt_cond_wait_look(&nq.done_cond, &nq.lock);
                }
                nq.drain_waiters--;
                drain_undo.end();
            }
        }
        return S_OK;
    }
};

HRESULT create_enumerator(const GUID &iid, void **out)
{
    audio_drain_retired_items();
    tt_audio_ensure_mmdevices_registry();
    /* Windows MMDeviceEnumerator is a process-wide static singleton starting at ref 1,
     * so the first CoCreateInstance returns ref 2 (Wine mmdevapi:mmdevenum). */
    static DeviceEnumerator singleton;
    return singleton.QueryInterface(iid, out);
}

} // namespace

/* Windows' Audio Endpoint Builder fills the endpoint store at boot: a program reads populated Render/Capture keys without
 * ever making an IMMDeviceEnumerator (AION 2's bb64.dll opens MMDevices\Audio\Render first). Here once per process, at
 * its first enumerator or its first open of an MMDevices key (registry.cpp open_key); false: called from inside the sync
 * (its own registry writes), nothing done */
bool tt_audio_ensure_mmdevices_registry()
{
    static bool done;
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    if (g_reg_sync_busy) return false;
    if (!__atomic_load_n(&done, __ATOMIC_ACQUIRE)) {
        tt::UnwindUndo busy_u(nullptr, [](void *p) { if (p) g_reg_sync_busy = false; }, false);
        tt::UnwindLock lk(mu);
        if (!done) {
            busy_u.held((void *)1);
            g_reg_sync_busy = true;
            backend_init();
            g_reg_sync_busy = false;
            busy_u.held(nullptr);
            sync_endpoint_registry_with_undo(false, busy_u);
            __atomic_store_n(&done, true, __ATOMIC_RELEASE);
        }
    }
    if (__atomic_load_n(&g_reg_sync_dirty, __ATOMIC_SEQ_CST))
        sync_endpoint_registry(true);
    return true;
}

TT_COM_CLASS(MMDeviceEnumerator, CLSID_MMDeviceEnumerator, create_enumerator)
