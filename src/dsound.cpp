/*
 * DirectSound (dsound.dll) on WASAPI.
 *
 * Every IDirectSound object opens one shared-mode WASAPI stream (32-bit float in the endpoint's
 * mix format, event driven, 20 ms buffer) and runs one mixer thread, like dsound does on Windows
 * since Vista: there is no hardware mixing, every buffer is software (DSBCAPS_LOCSOFTWARE).
 *
 * Mixer: each period the thread mixes every playing secondary buffer straight from its memory:
 * PCM 8/16/24/32-bit or float, mono, stereo or WAVEFORMATEXTENSIBLE layouts, converted to float,
 * resampled with 4-point Catmull-Rom interpolation from the buffer's frequency (times the 3D
 * Doppler factor) to the device rate (an exact copy when the rates match), effects applied, and
 * added into a preallocated mix buffer with per-channel gains computed from volume, pan and the
 * 3D model. The mix path never allocates and mixes with the device lock dropped (Device::mix_pass):
 * a call of the program never waits for a mixing pass.
 *
 * Cursors follow Windows: the write cursor is the mix position (everything before it has been
 * handed to the device and must not be rewritten); the play cursor trails it by what the device
 * still holds (Device::lag), converted back to buffer bytes. A stopped buffer reports play == write. Stop keeps
 * the position at the play cursor; a non-looping buffer that reaches its end stops and rewinds to
 * 0. Position notifications fire when the mix position passes their offset (so the data before
 * the offset is safe to overwrite); DSBPN_OFFSETSTOP fires on Stop and at the end of the buffer.
 *
 * 3D (IDirectSound3DBuffer/IDirectSound3DListener): inverse-distance rolloff between the minimum
 * and maximum distance (scaled by the rolloff factor; DSBCAPS_MUTE3DATMAXDISTANCE mutes beyond the
 * maximum), sound cones (gain interpolated in millibels between the inside and outside angles),
 * Doppler shift from the velocities along the source-listener line (distance and Doppler factors),
 * head-relative and disabled modes, and deferred settings applied by CommitDeferredSettings.
 * Direction is rendered by constant-power panning between the device's speakers.
 *
 * Effects (SetFX/GetObjectInPath): the nine standard DirectX effects (gargle, chorus, flanger,
 * echo, distortion, compressor, parametric EQ, Waves reverb and I3DL2 reverb) are builtin DSP with
 * their parameter interfaces and Windows' parameter ranges; they run on the buffer's signal after
 * rate conversion. They are DMOs as in dsdmo.dll (IMediaObject, IMediaObjectInPlace, IMediaParams,
 * IMediaParamInfo; COM classes under their GUIDs, not aggregatable here: Windows' are, for
 * DirectShow's DMO wrapper; parameter envelopes are not supported). Other effect GUIDs are an
 * application's own DMO registered under that CLSID (REGDB_E_CLASSNOTREG/DSFXR_UNKNOWN when there is
 * none): it gets the buffer's format as input and output type and processes the buffer's data in place
 * at the buffer's rate, in a processed copy read by the mixer (Device::run_app_fx, outside the device lock), with
 * Discontinuity on Play. The standard effects attached to a buffer
 * report the buffer's format as their DMO types and take no other while attached.
 *
 * Capture (IDirectSoundCapture/IDirectSoundCaptureBuffer8): a WASAPI capture stream in the
 * buffer's own format feeds the circular capture buffer from a capture thread, with looping,
 * position notifications and DSBPN_OFFSETSTOP. Capture effects (AEC, noise suppression) are not
 * available (DSERR_FXUNAVAILABLE). Full duplex combines both.
 *
 * Buffers keep the device (not the IDirectSound object) alive: releasing the IDirectSound object
 * stops its output, and buffers an application still holds fail cleanly instead of crashing.
 * IKsPropertySet is answered honestly: no property sets (no EAX), as on Windows since Vista.
 */
#include "dsound_internal.h"
#include "util/call_refs.h"
#include "util/clock_sync.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/fiber_tls.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/istream_read.h"
#include "util/muldiv64.h"
#include "util/plain_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <sched.h>
#include <new>
HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);

namespace tt_ds {
namespace {
tt::FiberVal<Device *> t_mixer_dev;   /* this fiber's device if it is a mixer worker (application effects run on it) */
inline void release_fx_ref(FxRef &r)
{
    if (!r) return;
    if (!r->core) {
        FxBox *b = r.b;
        r.b = nullptr;
        if (__atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0) {
            tt::IUnknown *ip = b->inplace;
            tt::IUnknown *ob = b->obj;
            delete b;
            tt_program_call prog;
            tt::UnwindUndo ob_undo(ob, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (ip) tt::com_release_safe(ip);
            ob_undo.end();
            if (ob) tt::com_release_safe(ob);
        }
        return;
    }
    r.reset();
}
struct BufferPin {
    Buffer *b;
    tt::UnwindUndo undo;
    static void rel(void *p) { if (p) static_cast<Buffer *>(p)->iface_down(); }
    __attribute__((always_inline)) explicit BufferPin(Buffer *p) : b(p), undo(nullptr, rel) { b->iface_up(); undo.held(b); }
    __attribute__((always_inline)) ~BufferPin() { undo.back(); undo.end(); b->iface_down(); }
    BufferPin(const BufferPin &) = delete;
    BufferPin &operator=(const BufferPin &) = delete;
};
static void release_fx_vec_unwind(void *p)
{
    auto *v = static_cast<std::vector<FxSlot> *>(p);
    if (!v || tt_unwind_ending) return;
    tt::UnwindUndo undo(v, release_fx_vec_unwind);
    while (!v->empty()) {
        FxRef box = std::move(v->back().box);
        v->pop_back();
        release_fx_ref(box);
    }
    undo.end();
    delete v;
}
static pthread_mutex_t g_fx_drop_lock = PTHREAD_MUTEX_INITIALIZER;
/* at_end, armed for the mixer thread's life: an end between run_app_fx/mix_pass and the end of drop_jobs left fx_inflight
 * set for good (SetFX/Stop/Release waited forever, H48-TER-07). Only the mixer's own state; the jobs' interface
 * references stay (no program call here). A no-op when nothing is in flight. */
static void fx_mixer_unwind(void *p)
{
    Device *d = static_cast<Device *>(p);
    if (!d || !__atomic_load_n(&d->fx_inflight, __ATOMIC_ACQUIRE)) return;
    for (FxJob &j : d->fx_jobs) {
        j.b->pins = 0;
        __atomic_store_n(&j.b->fx_pending, (uint64_t)0, __ATOMIC_RELEASE);
    }
    d->fx_jobs.clear();
    for (Buffer *b = d->mix_jobs; b; b = b->mix_next) b->pins = 0;
    d->mix_jobs = nullptr;
    if (__atomic_exchange_n(&d->fx_inflight, 0u, __ATOMIC_ACQ_REL) == 2u)
        tt_futex_wake(&d->fx_inflight, INT32_MAX);
}
static void fx_guest_unwind(void *p)
{
    Device *d = static_cast<Device *>(p);
    if (!d) return;
    tt::UnwindUndo again(d, fx_guest_unwind);
    for (;;) {
        Buffer *b = nullptr;
        {
            tt::SysvScopedLock l(g_fx_drop_lock);
            b = d->fx_drop_head;
            if (b) {
                d->fx_drop_head = b->fx_drop_next;
                b->fx_drop_next = nullptr;
            }
        }
        if (!b) break;
        b->iface_down();
    }
    again.end();
}
inline void release_fx_slots(std::vector<FxSlot> &v)
{
    if (v.empty()) return;
    auto *heap = new (std::nothrow) std::vector<FxSlot>();
    if (heap) {
        heap->swap(v);
        release_fx_vec_unwind(heap);
        return;
    }
    while (!v.empty()) {
        FxRef box = std::move(v.back().box);
        v.pop_back();
        release_fx_ref(box);
    }
}
}

/* ------------------------------------------------------------------ kernel32 */

static K32 g_k32;
static int g_k32_ready = 0;
static pthread_once_t g_k32_once = PTHREAD_ONCE_INIT;
static void k32_init_once()
{
#define K(dll, n) do { static void *slot_##n = nullptr; g_k32.n = (decltype(g_k32.n))tt_cached_builtin(&slot_##n, "" dll, "" #n); } while (0)
    K("kernel32", CreateEventW); K("kernel32", SetEvent); K("kernel32", CloseHandle); K("kernel32", CreateThread);
    K("kernel32", WaitForMultipleObjects); K("kernel32", WaitForSingleObject); K("kernel32", SetThreadPriority);
    K("kernel32", WideCharToMultiByte); K("kernel32", MultiByteToWideChar); K("ole32", PropVariantClear);
#undef K
    __atomic_store_n(&g_k32_ready, 1, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) void k32_init_slow() { pthread_once(&g_k32_once, k32_init_once); }
const K32 &k32()
{
    if (__builtin_expect(!__atomic_load_n(&g_k32_ready, __ATOMIC_ACQUIRE), 0)) k32_init_slow();
    return g_k32;
}
HANDLE new_event() { return k32().CreateEventW(nullptr, FALSE, FALSE, nullptr); }
HANDLE start_thread(DWORD (WINAPI *fn)(void *), void *arg)
{
    DWORD err = 0;
    HANDLE h = tt_thread_create_native((void *)fn, arg, &err);
    if (h) k32().SetThreadPriority(h, 15 /* THREAD_PRIORITY_TIME_CRITICAL */);
    return h;
}

/* ------------------------------------------------------------------ endpoints */

bool parse_guid(const WCHAR *s, GUID *g)
{
    return tt_guid_parse_w(s, g, TT_GUID_BRACED_ONLY);
}

/* the endpoint's DirectSound GUID (PKEY_AudioEndpoint_GUID) and optionally its friendly name (CoTaskMemAlloc'd) */
bool endpoint_guid(IMMDevice_ *dev, GUID *g, WCHAR **name)
{
    IPropertyStore_ *ps = nullptr;
    if (dev->OpenPropertyStore(0 /* STGM_READ */, &ps) != S_OK) return false;
    PROPVARIANT v = {};
    bool ok = ps->GetValue(&PKEY_AudioEndpoint_GUID_, &v) == S_OK && v.vt == VT_LPWSTR && parse_guid(v.pwszVal, g);
    k32().PropVariantClear(&v);
    if (ok && name) {
        PROPVARIANT n = {};
        *name = ps->GetValue(&PKEY_Device_FriendlyName_, &n) == S_OK && n.vt == VT_LPWSTR ? tt_co_wcsdup(n.pwszVal) : nullptr;
        k32().PropVariantClear(&n);
    }
    ps->Release();
    return ok;
}

IMMDeviceEnumerator_ *enumerator()
{
    IMMDeviceEnumerator_ *en = nullptr;
    tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
    return en;
}

/* the role whose default device a GUID stands for (NULL, GUID_NULL, a DSDEVID_* alias); -1: it names a device */
int default_role(int flow, const GUID *want)
{
    if (!want || *want == GUID_NULL_ || *want == (flow ? DSDEVID_DefaultCapture : DSDEVID_DefaultPlayback)) return 1 /* eMultimedia */;
    return *want == (flow ? DSDEVID_DefaultVoiceCapture : DSDEVID_DefaultVoicePlayback) ? 2 /* eCommunications */ : -1;
}
/* a DirectSound device GUID (a DSDEVID_* alias, NULL or GUID_NULL for the default) -> the active endpoint */
HRESULT find_endpoint(int flow, const GUID *want, IMMDevice_ **out, GUID *resolved)
{
    *out = nullptr;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return DSERR_NODRIVER;
    HRESULT hr = DSERR_NODRIVER;
    const int role = default_role(flow, want);
    if (role < 0 && (*want == DSDEVID_DefaultPlayback || *want == DSDEVID_DefaultVoicePlayback || *want == DSDEVID_DefaultCapture ||
             *want == DSDEVID_DefaultVoiceCapture)) { en->Release(); return DSERR_NODRIVER; }   /* the other direction's default */
    if (role >= 0) {
        IMMDevice_ *d = nullptr;
        if (en->GetDefaultAudioEndpoint(flow, role, &d) == S_OK) {
            GUID g;
            if (endpoint_guid(d, &g, nullptr)) { *out = d; if (resolved) *resolved = g; hr = DS_OK_; }
            else d->Release();
        }
        en->Release();
        return hr;
    }
    IMMDeviceCollection_ *c = nullptr;
    hr = DSERR_NODRIVER;   /* a GUID that names no active endpoint */
    UINT n = 0;
    if (en->EnumAudioEndpoints(flow, 1 /* DEVICE_STATE_ACTIVE */, &c) == S_OK && c->GetCount(&n) == S_OK) {
        for (UINT i = 0; i < n && !*out; i++) {
            IMMDevice_ *d = nullptr;
            GUID g;
            if (c->Item(i, &d) != S_OK) continue;
            if (endpoint_guid(d, &g, nullptr) && g == *want) { *out = d; if (resolved) *resolved = g; hr = DS_OK_; }
            else d->Release();
        }
    }
    if (c) c->Release();
    en->Release();
    return hr;
}

/* ------------------------------------------------------------------ formats */

DWORD default_mask(unsigned ch)
{
    static const DWORD m[] = { 0, 0x4, 0x3, 0x7, 0x33, 0x37, 0x3F, 0x13F, 0x63F };
    return ch < 9 ? m[ch] : 0;
}

/* WAVEFORMATEX checks shared by secondary buffers and the primary format (Windows' rules: the
 * block size must match, nAvgBytesPerSec is not checked against it) */
bool basic_format_ok(const WAVEFORMATEX *w)
{
    return w->wBitsPerSample >= 8 && w->wBitsPerSample % 8 == 0 && w->nChannels && w->nSamplesPerSec && w->nAvgBytesPerSec &&
           w->nBlockAlign == w->nChannels * w->wBitsPerSample / 8;
}

/* a secondary buffer's format -> mixer format; DS_OK or the error CreateSoundBuffer returns */
HRESULT parse_format(const WAVEFORMATEX *w, Fmt *f)
{
    WORD tag = w->wFormatTag;
    if (tag != 1 && tag != 3 && tag != 0xFFFE) return DSERR_BADFORMAT;
    if (!basic_format_ok(w)) return DSERR_INVALIDPARAM;
    if (w->nChannels > 2 && tag != 0xFFFE) return DSERR_INVALIDPARAM;
    f->mask = default_mask(w->nChannels);
    if (tag == 0xFFFE) {
        auto *x = (const WAVEFORMATEXTENSIBLE *)w;
        if (w->cbSize < 22) return DSERR_INVALIDPARAM;
        bool known = x->SubFormat == KSDATAFORMAT_SUBTYPE_PCM_ || x->SubFormat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_;
        if (w->cbSize > 22 && !(known && w->cbSize == sizeof(WAVEFORMATEXTENSIBLE))) return DSERR_CONTROLUNAVAIL;
        if (!known) return DSERR_INVALIDPARAM;
        if (x->wValidBitsPerSample > w->wBitsPerSample) return DSERR_INVALIDPARAM;
        tag = x->SubFormat == KSDATAFORMAT_SUBTYPE_PCM_ ? 1 : 3;
        if ((unsigned)__builtin_popcount(x->dwChannelMask) == w->nChannels) f->mask = x->dwChannelMask;
    }
    if (w->nChannels > MAX_CH) return DSERR_INVALIDPARAM;
    if (tag == 3 && w->wBitsPerSample != 32) return DSERR_INVALIDPARAM;
    if (tag == 1 && w->wBitsPerSample > 32) return DSERR_INVALIDPARAM;
    f->ch = w->nChannels;
    f->bytes = w->wBitsPerSample / 8;
    f->block = w->nBlockAlign;
    f->rate = w->nSamplesPerSec;
    f->kind = tag == 3 ? K_F32 : f->bytes == 1 ? K_U8 : f->bytes == 2 ? K_S16 : f->bytes == 3 ? K_S24 : K_S32;
    return DS_OK_;
}

/* a copy of a WAVEFORMATEX(+cbSize) for internal/already-validated callers; EXTENSIBLE with 0 valid bits reads back filled in (Vista+) */
bool copy_format(const WAVEFORMATEX *w, std::vector<BYTE> &out)
{
    bool no_extra = (w->wFormatTag == 1 || w->wFormatTag == 3);
    size_t n = sizeof(WAVEFORMATEX) + (no_extra ? 0 : w->cbSize);
    out.clear();
    if (!tt::try_vec_grow(out, n)) return false;
    out.assign((const BYTE *)w, (const BYTE *)w + n);
    auto *c = (WAVEFORMATEX *)out.data();
    if (no_extra) c->cbSize = 0;
    if (c->wFormatTag == 0xFFFE && n >= sizeof(WAVEFORMATEXTENSIBLE) && !((WAVEFORMATEXTENSIBLE *)c)->wValidBitsPerSample)
        ((WAVEFORMATEXTENSIBLE *)c)->wValidBitsPerSample = c->wBitsPerSample;
    return true;
}

/* Probe and snapshot a guest WAVEFORMATEX(+extra) once (no TOCTOU, no unbounded cbSize OOB read).
 * PCM (1) and IEEE float (3) ignore/zero cbSize (18 bytes); WAVE_FORMAT_EXTENSIBLE (0xFFFE) reads at most
 * 40 bytes (leaving cbSize intact for parse_format); other tags read 18 + cbSize only when allow_extra is true. */
HRESULT snapshot_format(const WAVEFORMATEX *w, std::vector<BYTE> &out, bool allow_extra)
{
    if (!w) return DSERR_INVALIDPARAM;
    WAVEFORMATEX hdr = {};
    if (!tt_peek_copy(&hdr, w, sizeof(hdr))) return DSERR_INVALIDPARAM;
    if (hdr.wFormatTag == 1 || hdr.wFormatTag == 3) {
        hdr.cbSize = 0;
        out.clear();
        if (!tt::try_vec_grow(out, sizeof(hdr))) return DSERR_OUTOFMEMORY;
        out.assign((const BYTE *)&hdr, (const BYTE *)&hdr + sizeof(hdr));
        return DS_OK_;
    }
    if (hdr.wFormatTag == 0xFFFE) {
        if (hdr.cbSize < 22) {
            out.clear();
            if (!tt::try_vec_grow(out, sizeof(hdr))) return DSERR_OUTOFMEMORY;
            out.assign((const BYTE *)&hdr, (const BYTE *)&hdr + sizeof(hdr));
            return DS_OK_;
        }
        WAVEFORMATEXTENSIBLE ext = {};
        ext.Format = hdr;
        if (!tt_peek_copy((BYTE *)&ext + sizeof(WAVEFORMATEX), (const BYTE *)w + sizeof(WAVEFORMATEX), 22))
            return DSERR_INVALIDPARAM;
        out.clear();
        if (!tt::try_vec_grow(out, sizeof(ext))) return DSERR_OUTOFMEMORY;
        out.assign((const BYTE *)&ext, (const BYTE *)&ext + sizeof(ext));
        return DS_OK_;
    }
    if (!allow_extra || !hdr.cbSize) {
        out.clear();
        if (!tt::try_vec_grow(out, sizeof(hdr))) return DSERR_OUTOFMEMORY;
        out.assign((const BYTE *)&hdr, (const BYTE *)&hdr + sizeof(hdr));
        return DS_OK_;
    }
    const BYTE *extra = (const BYTE *)w + sizeof(WAVEFORMATEX);
    if (!tt_mem_readable(extra, hdr.cbSize)) return DSERR_INVALIDPARAM;
    size_t total = sizeof(WAVEFORMATEX) + (size_t)hdr.cbSize;
    out.clear();
    if (!tt::try_vec_grow(out, total)) return DSERR_OUTOFMEMORY;
    out.resize(total);
    memcpy(out.data(), &hdr, sizeof(hdr));
    if (!tt_peek_copy(out.data() + sizeof(WAVEFORMATEX), extra, hdr.cbSize)) {
        out.clear();
        return DSERR_INVALIDPARAM;
    }
    return DS_OK_;
}

void normalize_format(std::vector<BYTE> &v)
{
    if (v.size() < sizeof(WAVEFORMATEXTENSIBLE)) return;
    auto *c = (WAVEFORMATEX *)v.data();
    if (c->wFormatTag == 0xFFFE) {
        if (c->cbSize > 22) c->cbSize = 22;
        if (!((WAVEFORMATEXTENSIBLE *)c)->wValidBitsPerSample)
            ((WAVEFORMATEXTENSIBLE *)c)->wValidBitsPerSample = c->wBitsPerSample;
    }
}

HRESULT WINAPI TT_NOSP get_format(const BYTE *data, DWORD need, WAVEFORMATEX *out, DWORD size, DWORD *written)
{
    if (out) {
        if (size < need) {
            if (written) {
                DWORD z = 0;
                (void)tt_probe_poke_copy(written, &z, sizeof(z));
            }
            return DSERR_INVALIDPARAM;
        }
        if (written) {
            DWORD prev = 0;
            if (!tt_probe_peek_copy(&prev, written, sizeof(prev)) || !tt_probe_poke_copy(written, &prev, sizeof(prev)))
                return DSERR_INVALIDPARAM;
        }
        if (need && !tt_probe_poke_copy(out, data, need)) return DSERR_INVALIDPARAM;
        if (written && !tt_probe_poke_copy(written, &need, sizeof(need))) return DSERR_INVALIDPARAM;
        return DS_OK_;
    }
    if (!written) return DSERR_INVALIDPARAM;
    if (!tt_probe_poke_copy(written, &need, sizeof(need))) return DSERR_INVALIDPARAM;
    return DS_OK_;
}

template <SampleKind K>
inline float fetch_k(const BYTE *p)
{
    if constexpr (K == K_U8) return ((int)p[0] - 128) * (1.0f / 128.0f);
    else if constexpr (K == K_S16) { int16_t s; memcpy(&s, p, 2); return s * (1.0f / 32768.0f); }
    else if constexpr (K == K_S24) return (float)(int32_t)((uint32_t)p[0] << 8 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 24) * (1.0f / 2147483648.0f);
    else if constexpr (K == K_S32) { int32_t s; memcpy(&s, p, 4); return (float)s * (1.0f / 2147483648.0f); }
    else { float f; memcpy(&f, p, 4); return f; }
}

template <SampleKind K>
static void convert_unity(float *o, const BYTE *s, size_t nsamp)
{
    if constexpr (K == K_F32) {
        memcpy(o, s, nsamp * sizeof(float));
    } else if constexpr (K == K_S16) {
        for (size_t k = 0; k < nsamp; k++) { int16_t v; memcpy(&v, s + k * 2, 2); o[k] = v * (1.0f / 32768.0f); }
    } else if constexpr (K == K_U8) {
        for (size_t k = 0; k < nsamp; k++) o[k] = ((int)s[k] - 128) * (1.0f / 128.0f);
    } else if constexpr (K == K_S24) {
        for (size_t k = 0; k < nsamp; k++) {
            const BYTE *b = s + k * 3;
            o[k] = (float)(int32_t)((uint32_t)b[0] << 8 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 24) * (1.0f / 2147483648.0f);
        }
    } else {
        for (size_t k = 0; k < nsamp; k++) { int32_t v; memcpy(&v, s + k * 4, 4); o[k] = (float)v * (1.0f / 2147483648.0f); }
    }
}

template <SampleKind K, class FramePtr>
static void resample_catmull(float *t, const BYTE *mem, uint64_t n, unsigned ch, unsigned block, unsigned bytes,
                             bool looping, uint64_t step, uint64_t endfp, UINT32 frames,
                             uint64_t &p, uint64_t &unwrapped, UINT32 &produced, bool &ended, FramePtr &&frame_ptr)
{
    for (; produced < frames; produced++) {
        if (p >= endfp) {
            if (!looping) { ended = true; break; }
            uint32_t hi = (uint32_t)(p >> 32), nf = (uint32_t)n;
            hi = (hi - nf < nf) ? hi - nf : hi % nf;
            p = ((uint64_t)hi << 32) | (uint32_t)p;
        }
        uint64_t idx = p >> 32;
        float *o = t + (size_t)produced * ch;
        float fr = (float)(uint32_t)p * (1.0f / 4294967296.0f);
        const BYTE *s0, *s1 = mem + (size_t)idx * block, *s2, *s3;
        if (idx >= 1 && idx + 2 < n) { s0 = s1 - block; s2 = s1 + block; s3 = s2 + block; }
        else { s0 = frame_ptr((int64_t)idx - 1); s2 = frame_ptr((int64_t)idx + 1); s3 = frame_ptr((int64_t)idx + 2); }
        float c0 = ((-0.5f * fr + 1.0f) * fr - 0.5f) * fr, c1 = (1.5f * fr - 2.5f) * fr * fr + 1.0f;
        float c2 = ((-1.5f * fr + 2.0f) * fr + 0.5f) * fr, c3 = (0.5f * fr - 0.5f) * fr * fr;
        for (unsigned c = 0; c < ch; c++) {
            float y0 = s0 ? fetch_k<K>(s0 + c * bytes) : 0.0f, y1 = fetch_k<K>(s1 + c * bytes);
            float y2 = s2 ? fetch_k<K>(s2 + c * bytes) : 0.0f, y3 = s3 ? fetch_k<K>(s3 + c * bytes) : 0.0f;
            o[c] = c0 * y0 + c1 * y1 + c2 * y2 + c3 * y3;
        }
        p += step;
        unwrapped += step;
    }
}




/* constant-power panning of a direction (azimuth in radians, 0 ahead, positive to the right)
 * over the device's speakers; out[] gets per-channel gains */
void pan_direction(const Device *d, float az, float gain, float *out)
{
    for (unsigned c = 0; c < MAX_CH; c++) out[c] = 0.0f;
    if (d->nspk == 0) return;
    if (d->nspk == 1) { out[d->spk_ch[0]] = gain; return; }
    if (d->nspk == 2 && d->fl >= 0 && d->fr >= 0) {   /* stereo: left/right balance from the lateral component */
        float p = sinf(az);
        out[d->fl] = gain * sqrtf((1.0f - p) * 0.5f);
        out[d->fr] = gain * sqrtf((1.0f + p) * 0.5f);
        return;
    }
    const float two_pi = 6.28318530718f;
    while (az < d->spk_az[0]) az += two_pi;
    while (az >= d->spk_az[0] + two_pi) az -= two_pi;
    unsigned i = 0;
    while (i + 1 < d->nspk && az >= d->spk_az[i + 1]) i++;
    unsigned j = (i + 1) % d->nspk;
    float a0 = d->spk_az[i], a1 = j ? d->spk_az[j] : d->spk_az[0] + two_pi;
    float t = a1 > a0 ? (az - a0) / (a1 - a0) : 0.0f;
    out[d->spk_ch[i]] += gain * sqrtf(1.0f - t);
    out[d->spk_ch[j]] += gain * sqrtf(t);
}

/* channel matrix for a 2D buffer: each source channel to its speaker (missing speakers folded to
 * the front pair), pan attenuating the opposite side in millibels as Windows does */
void matrix_2d(const Device *d, const Fmt &f, LONG vol, LONG pan, float m[MAX_CH][MAX_CH])
{
    for (unsigned o = 0; o < MAX_CH; o++) for (unsigned s = 0; s < MAX_CH; s++) m[o][s] = 0.0f;
    float g = mb_gain(vol), gl = mb_gain(vol - (pan > 0 ? pan : 0)), gr = mb_gain(vol + (pan < 0 ? pan : 0));
    unsigned dch = d->ch;
    if (dch == 1) { for (unsigned s = 0; s < f.ch; s++) m[0][s] = (f.ch == 1 ? g : (gl + gr) * 0.5f) / (f.ch > 2 ? f.ch / 2.0f : 1.0f); return; }
    int L = d->fl >= 0 ? d->fl : 0, R = d->fr >= 0 ? d->fr : 1;
    if (f.ch == 1) { m[L][0] = gl; m[R][0] = gr; return; }
    auto pos = [](DWORD mask, DWORD bit) -> int { return mask & bit ? __builtin_popcount(mask & (bit - 1)) : -1; };
    const float h = 0.70710678f;
    for (unsigned s = 0; s < f.ch; s++) {
        DWORD bit = 0;
        for (DWORD b = 1, k = 0; b; b <<= 1) if (f.mask & b) { if (k == s) { bit = b; break; } k++; }
        bool left = bit & (0x1 | 0x10 | 0x40 | 0x200 | 0x800 | 0x1000 | 0x8000), right = bit & (0x2 | 0x20 | 0x80 | 0x400 | 0x4000 | 0x20000);
        float sg = left ? gl : right ? gr : g;
        int o = pos(d->mask, bit);
        if (!bit && f.ch == 2) o = s ? R : L;             /* no mask: plain stereo order */
        if (o >= 0 && (unsigned)o < dch) { m[o][s] = sg; continue; }
        if (bit == 0x8) continue;                          /* LFE without a subwoofer: dropped */
        if (left) m[L][s] = sg * h;
        else if (right) m[R][s] = sg * h;
        else { m[L][s] = gl * h; m[R][s] = gr * h; }      /* centre channels */
    }
}

HRESULT Device::open(IMMDevice_ *dev, int role)
{
    if (dev->Activate(IID_IAudioClient_, 1 /* CLSCTX_INPROC_SERVER */, nullptr, (void **)&client) != S_OK) return DSERR_NODRIVER;
    WAVEFORMATEX *mf = nullptr;
    client->GetMixFormat(&mf);
    ch = mf && mf->nChannels ? mf->nChannels : 2;
    rate = mf && mf->nSamplesPerSec ? mf->nSamplesPerSec : 48000;
    mask = mf && mf->wFormatTag == 0xFFFE ? ((WAVEFORMATEXTENSIBLE *)mf)->dwChannelMask : 0;
    tt_CoTaskMemFree(mf);
    if (ch > MAX_CH) ch = MAX_CH;
    if ((unsigned)__builtin_popcount(mask) != ch) mask = default_mask(ch);
    WAVEFORMATEXTENSIBLE f = {};
    f.Format.wFormatTag = 0xFFFE; f.Format.nChannels = (WORD)ch; f.Format.nSamplesPerSec = rate; f.Format.wBitsPerSample = 32;
    f.Format.nBlockAlign = (WORD)(4 * ch); f.Format.nAvgBytesPerSec = rate * 4 * ch; f.Format.cbSize = 22;
    f.wValidBitsPerSample = 32; f.dwChannelMask = mask; f.SubFormat = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_;
    event = new_event();
    quit = new_event();
    if (!event || !quit) return DSERR_OUTOFMEMORY;
    keep.spec.flags = 0x80040000u /* AUTOCONVERTPCM | EVENTCALLBACK */;
    keep.spec.dur = 200000;   /* 20 ms */
    keep.spec.fmt = f;
    keep.spec.event = event;
    keep.spec.rests = true;
    if (role < 0) { dev->AddRef(); keep.spec.dev = dev; } else keep.spec.role = role;
    HRESULT hr = client->Initialize(0 /* shared */, keep.spec.flags, keep.spec.dur, 0, &f.Format, nullptr);
    if (hr == S_OK) hr = client->SetEventHandle(event);
    if (hr == S_OK) tt_audio_client_rests(client);
    if (hr == S_OK) hr = client->GetBufferSize(&bufsize);
    if (hr == S_OK) hr = client->GetService(IID_IAudioRenderClient_, (void **)&render);
    if (hr != S_OK) { tt_log("dsound: cannot open the WASAPI stream (0x%08x)\n", (unsigned)hr); return DSERR_NODRIVER; }
    size_t mix_n = 0, tmp_n = 0;
    if (!tt::checked_mul((size_t)bufsize, (size_t)ch, &mix_n) ||
        !tt::checked_mul((size_t)bufsize, (size_t)MAX_CH, &tmp_n) ||
        !tt::try_vec_grow(mix, mix_n) || !tt::try_vec_grow(tmp, tmp_n))
        return DSERR_OUTOFMEMORY;
    mix.assign(mix_n, 0.0f);
    tmp.assign(tmp_n, 0.0f);
    /* speaker layout */
    static const struct { DWORD bit; float deg; } spk[] = {
        { 0x1, -30 }, { 0x2, 30 }, { 0x4, 0 }, { 0x10, -110 }, { 0x20, 110 }, { 0x40, -15 }, { 0x80, 15 }, { 0x100, 180 },
        { 0x200, -90 }, { 0x400, 90 },
    };
    nspk = 0;
    for (unsigned c = 0, k = 0; c < 32 && k < ch; c++) {
        DWORD bit = 1u << c;
        if (!(mask & bit)) continue;
        if (bit == 0x1) fl = (int)k;
        if (bit == 0x2) fr = (int)k;
        for (auto &s : spk) if (s.bit == bit) { spk_ch[nspk] = (int)k; spk_az[nspk] = s.deg * 3.14159265f / 180.0f; nspk++; }
        k++;
    }
    if (!nspk) { spk_ch[0] = 0; spk_az[0] = 0; nspk = 1; }
    for (unsigned i = 1; i < nspk; i++)   /* sort by azimuth */
        for (unsigned j = i; j > 0 && spk_az[j - 1] > spk_az[j]; j--) { std::swap(spk_az[j - 1], spk_az[j]); std::swap(spk_ch[j - 1], spk_ch[j]); }
    (void)tt::try_vec_grow(buffers, buffers.size() + 64);
    (void)tt::try_vec_grow(pend, pend.size() + 64);
    (void)tt::try_vec_grow(recalc_jobs, recalc_jobs.size() + 64);
    client->Start();
    addref();   /* the mixer thread's reference, dropped in shutdown() */
    thread = start_thread([](void *p) WINAPI -> DWORD {
        Device *d = (Device *)p;
        t_mixer_dev.set(d);
        tt_mmcss_scope mmcss("Audio");
        HANDLE hs[2] = { d->quit, d->event };
        std::vector<HANDLE> ev_out;
        (void)tt::try_vec_grow(ev_out, ev_out.size() + 64);
        std::vector<Buffer *> recalc_pins;
        (void)tt::try_vec_grow(recalc_pins, recalc_pins.size() + 64);
        tt::UnwindUndo fx_undo(d, fx_mixer_unwind, /*at_end=*/true);
        for (tt_own_thread own;;) {
            if (k32().WaitForMultipleObjects(2, hs, FALSE, d->keep.active() ? 10 : d->rests ? INFINITE : 100) == 0) break;
            /* Run WASAPI GetCurrentPadding off Device::lock (client/render are owned by this thread until shutdown joins it). */
            UINT32 pad = 0;
            HRESULT hr = __atomic_load_n(&d->dead, __ATOMIC_ACQUIRE) ? E_FAIL : d->client->GetCurrentPadding(&pad);
            d->lock.lock();
            if (d->dead) hr = E_FAIL;
            if (hr == S_OK) d->held = pad;
            const bool sounds = d->sounds() || d->watched;
            d->watched = false;
            if (d->rests && sounds) { d->rests = false; d->lead_in = true; d->step_at = d->mixed; d->step_time = tt_qpc_fast_100ns(); }
            UINT32 release_n = 0;
            DWORD release_flags = 0;
            if (hr == S_OK && !d->rests && pad < d->bufsize) {
                UINT32 n = d->bufsize - pad;
                if (pad) d->lead_in = false;
                d->recalc_stale_unlocked(recalc_pins);
                /* Drop recalc buffer pins off-lock BEFORE run_app_fx so a guest DMO unwind cannot leak them
                 * and Buffer::pins stays exact in mix_end. */
                if (!recalc_pins.empty()) {
                    d->lock.unlock();
                    for (Buffer *rb : recalc_pins) rb->iface_down();
                    recalc_pins.clear();
                    d->lock.lock();
                }
                if (!d->dead && !d->lead_in) d->run_app_fx(n);
                bool is_lead_in = d->lead_in;
                d->lock.unlock();
                BYTE *out = nullptr;
                HRESULT gb_hr = !__atomic_load_n(&d->dead, __ATOMIC_ACQUIRE) ? d->render->GetBuffer(n, &out) : E_FAIL;
                if (gb_hr == S_OK && is_lead_in) {
                    d->render->ReleaseBuffer(n, 2 /* AUDCLNT_BUFFERFLAGS_SILENT */);
                    d->lock.lock();
                    d->mixed += n;
                    d->held = pad + n;
                } else {
                    d->lock.lock();
                    if (gb_hr == S_OK && !d->dead) {
                        d->mix_pass((float *)out, n);
                        d->held = pad + n;
                        release_n = n;
                        release_flags = 0;
                    } else if (gb_hr == S_OK) {
                        release_n = n;
                        release_flags = 2 /* AUDCLNT_BUFFERFLAGS_SILENT */;
                    }
                }
                d->silent = sounds ? 0 : d->silent + n;
                d->rests = d->silent >= 2 * d->rate;
            }
            if (d->npend) d->take_events_locked(ev_out);
            const UINT32 left = d->held;
            d->lock.unlock();
            if (release_n) d->render->ReleaseBuffer(release_n, release_flags);
            if (!ev_out.empty()) {
                for (HANDLE eh : ev_out) k32().SetEvent(eh);
                ev_out.clear();
            }
            if (!recalc_pins.empty()) {
                for (Buffer *rb : recalc_pins) rb->iface_down();
                recalc_pins.clear();
            }
            d->drop_jobs();
            if (hr == tt::AUDIO_DEVICE_LOST || d->keep.active()) d->renew(hr == tt::AUDIO_DEVICE_LOST, left);
        }
        fx_undo.end();
        t_mixer_dev.set(nullptr);
        HANDLE self_th = nullptr;
        d->lock.lock();
        if (d->self_shutdown) { self_th = d->thread; d->thread = nullptr; }
        d->lock.unlock();
        if (self_th) {
            k32().CloseHandle(self_th);
            d->release();
        }
        return 0;
    }, this);
    if (!thread) {
        client->Stop();
        release();
        return DSERR_NODRIVER;
    }
    return DS_OK_;
}

bool Device::sounds() const
{
    if (primary && primary->playing) return true;   /* (documented: a playing primary buffer keeps the mixer at work) */
    for (const Buffer *b : buffers) if (b->playing) return true;
    return false;
}

/* The device went away (bug: no sound and a cursor that stood still for the rest of the session), or it may be back. The mix
 * format stays, as the buffers are set up for it. */
void Device::renew(bool lost, UINT32 left)
{
    IAudioClient_ *c = nullptr;
    void *r = nullptr;
    if (!keep.renew(lost, true, left, bufsize, &c, &r)) return;
    if (lost) tt_log("dsound: the audio device went away; opening it again (%u Hz)\n", rate);
    UINT32 size = 0;
    c->GetBufferSize(&size);
    lock.lock();
    std::swap(c, client);
    void *old = render;
    render = (IAudioRenderClient_ *)r;
    bufsize = std::min(size, (UINT32)(mix.size() / ch));
    lock.unlock();
    keep.drop(c, old, 0);
}

void Device::shutdown()
{
    if (thread) {
        if (t_mixer_dev.get() == this) {
            /* final IDirectSound::Release() on this device's mixer thread: cannot join itself;
             * signal quit and let the mixer thread close its handle and drop its ref on exit */
            lock.lock();
            __atomic_store_n(&dead, true, __ATOMIC_RELEASE);
            self_shutdown = true;
            IAudioClient_ *cl = client;
            if (cl) cl->AddRef();
            lock.unlock();
            if (cl) { cl->Stop(); cl->Release(); }
            k32().SetEvent(quit);
            return;
        }
        k32().SetEvent(quit);
        if (tt_process_only_exiter()) {
            /* ExitProcess already terminated the mixer thread; skip join and keep its ref so Device is not freed mid-teardown */
            k32().CloseHandle(thread);
            thread = nullptr;
            return;
        }
        k32().WaitForSingleObject(thread, INFINITE);
        k32().CloseHandle(thread);
        thread = nullptr;
        release();   /* the thread's reference */
    }
    IAudioClient_ *cl = nullptr;
    lock.lock();
    __atomic_store_n(&dead, true, __ATOMIC_RELEASE);
    cl = client;
    lock.unlock();
    if (cl) cl->Stop();
}

/* ------------------------------------------------------------------ buffers */


void fx_unpin(Device *d) { d->release(); }

void Device::release()
{
    if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) return;
    if (render) render->Release();
    if (client) client->Release();
    if (event) k32().CloseHandle(event);
    if (quit) k32().CloseHandle(quit);
    delete this;
}

void DSound::destroy(DSound *s)
{
    if (!s) return;
    DsMtaCookieNode *node = std::exchange(s->mta_node, nullptr);
    void *cookie = std::exchange(s->mta_cookie, nullptr);
    Device *d = std::exchange(s->dev, nullptr);
    delete s;
    if (node) node->cookie = cookie;
    else if (cookie) node = new (std::nothrow) DsMtaCookieNode{ cookie, nullptr };
    auto drop_mta = [](void *c) {
        if (!c) return;
        typedef HRESULT (WINAPI *dec_t)(void *);
        static void *slot = nullptr;
        if (auto dec = (dec_t)tt_cached_builtin(&slot, "ole32", "CoDecrementMTAUsage")) dec(c);
    };
    /* Keep implicit MTA alive until mixer shutdown and buffer/device release complete (SIB-MTA-5). */
    tt::UnwindUndo undo_mta(node, ds_retire_mta_cookie_cb, /*at_end=*/true);
    tt::UnwindUndo undo_mta_oom((!node && cookie) ? cookie : nullptr, +drop_mta);
    if (d) {
        d->shutdown();
        d->lock.lock();
        for (Buffer *b : d->buffers) b->playing = false;
        Buffer *p = d->primary;
        if (p) p->playing = false;
        d->primary = nullptr;
        d->lock.unlock();
        if (p) p->iface_down();   /* drop DSound's owner ref; caller refs keep p and p->dev alive */
        d->release();
    }
    if (node) {
        tt::NoStop ns;
        undo_mta.end();
        ds_retire_mta_cookie_push(node);
    } else {
        undo_mta_oom.end();
        drop_mta(cookie);
    }
}

WINAPI void DSound::iface_up_slow() { duplex_iface_up(owner); }
WINAPI void DSound::iface_down_slow()
{
    if (owner) duplex_iface_down(owner);
    else { DSound::destroy(this); ds_drain_retired_mta_cookies(); }
}

DsMtaCookieNode *g_ds_retired_mta_cookies = nullptr;
/* Drained strictly from unlocked DirectSound entry points (never inside TT_RETIRE_DRAIN_HOOK,
 * as CoDecrementMTAUsage -> tt_com_revoke_apartment(0) invokes guest COM Release / FreeLibrary). */
WINAPI __attribute__((noinline, cold)) void ds_drain_retired_mta_cookies_slow(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_ds_retired_mta_cookies, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo repush(nullptr, [](void *q) {
        ds_retire_mta_cookie_list(static_cast<DsMtaCookieNode *>(q));
    }, /*at_end=*/true);
    DsMtaCookieNode *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_ds_retired_mta_cookies, (DsMtaCookieNode *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    if (!list) { repush.end(); return; }
    typedef HRESULT (WINAPI *dec_t)(void *);
    static void *dec_slot_ = nullptr;
    auto dec = (dec_t)tt_cached_builtin(&dec_slot_, "ole32", "CoDecrementMTAUsage");
    while (list) {
        DsMtaCookieNode *cur = list;
        /* Keep cur at head of repush until dec() returns: CoDecrementMTAUsage tombstones monotonic
         * cookie IDs atomically, so re-driving an already-taken cookie after unwind is an idempotent no-op. */
        if (dec && cur->cookie) dec(cur->cookie);
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}

[[gnu::noinline, gnu::cold]] void Buffer::destroy(void *p)
{
    auto *self = static_cast<Buffer *>(p);
    if (!self || tt_unwind_ending) return;
    if (!self->fx.empty()) {
        {
            tt::SysvScopedLock l(self->dev->dsp_lock);
            for (FxSlot &s : self->fx) if (s.core()) s.core()->set_lock(nullptr);
        }
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->fx.empty()) {
            FxRef box = std::move(self->fx.back().box);
            self->fx.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            release_fx_ref(box);
        }
        retry.end();
    }
    delete self;
}

WINAPI void Buffer::iface_down()
{
    if (__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) return;
    if (!primary) {
        Device *d = dev;
        d->lock.lock();
        for (size_t i = 0; i < d->buffers.size(); i++) if (d->buffers[i] == this) { d->buffers[i] = d->buffers.back(); d->buffers.pop_back(); break; }
        d->lock.unlock();
    }
    if (fxdata) {
        tt_heap_free(fxdata);
        fxdata = nullptr;
    }
    destroy(this);
}

/* Pure 3D/2D matrix + step calculation using the cached listener orthonormal basis (safe to run off-lock). */
static void compute_recalc(const Device *dev, const Listener &lis, bool primary, bool is3d, const DS3DBUFFER &B,
                           LONG vol, LONG pan, DWORD freq, DWORD flags, const Fmt &fmt,
                           float (&mat)[MAX_CH][MAX_CH], uint64_t *out_step, float *out_doppler)
{
    double f = (double)(primary ? fmt.rate : freq);
    float m3[MAX_CH];
    float doppler = 1.0f;
    if (!primary && is3d) {
        const DS3DLISTENER &L = lis.cur;
        bool headrel = B.dwMode == DS3DMODE_HEADRELATIVE;
        V3 rel = headrel ? v3(B.vPosition) : v3(B.vPosition) - v3(L.vPosition);
        float dist = len(rel);
        double mb = vol;
        bool mute = false;
        if (!(dist <= 3.0e38f)) { mute = true; rel = V3{ 0, 0, 1 }; dist = 0; }   /* a NaN/infinite position (allowed) is silent */
        float mind = B.flMinDistance > 1e-9f ? B.flMinDistance : 1e-9f, d = dist;
        if (d > B.flMaxDistance) { if (flags & DSBCAPS_MUTE3DATMAXDISTANCE) mute = true; d = B.flMaxDistance; }
        if (d > mind) mb += 2000.0 * log10(mind / (mind + L.flRolloffFactor * (d - mind)));
        if ((B.dwInsideConeAngle != 360 || B.dwOutsideConeAngle != 360) && dist > 0) {
            V3 cone = norm(v3(B.vConeOrientation));
            if (len(cone) > 0) {
                float c = dot(cone, norm(rel * -1.0f));
                float ang = acosf(c > 1 ? 1 : c < -1 ? -1 : c) * 180.0f / 3.14159265f;
                float in = B.dwInsideConeAngle * 0.5f, out = B.dwOutsideConeAngle * 0.5f;
                if (ang >= out) mb += B.lConeOutsideVolume;
                else if (ang > in && out > in) mb += B.lConeOutsideVolume * (ang - in) / (out - in);
            }
        }
        /* direction in the listener's cached orthonormal frame (left-handed: x right, y up, z ahead) */
        float x, z;
        if (headrel) { x = rel.x; z = rel.z; }
        else { x = dot(rel, lis.right); z = dot(rel, lis.front); }
        float az = (x == 0 && z == 0) ? 0.0f : atan2f(x, z);
        pan_direction(dev, az, mute ? 0.0f : mb_gain(mb), m3);
        if (dist > 0 && L.flDopplerFactor > 0) {
            V3 u = rel * (1.0f / dist);
            float k = L.flDistanceFactor * L.flDopplerFactor, c = SPEED_OF_SOUND;
            float vs = dot(v3(B.vVelocity), u) * k, vl = headrel ? 0.0f : dot(v3(L.vVelocity), u) * k;
            vs = vs > c * 0.5f ? c * 0.5f : vs < -c * 0.5f ? -c * 0.5f : vs;
            vl = vl > c * 0.5f ? c * 0.5f : vl < -c * 0.5f ? -c * 0.5f : vl;
            doppler = (c + vl) / (c + vs);
            if (!__builtin_isfinite(doppler)) doppler = 1.0f;   /* a velocity may be infinite (bug: the sound ended) */
        }
        f *= doppler;
        for (unsigned o = 0; o < MAX_CH; o++) for (unsigned s = 0; s < MAX_CH; s++) mat[o][s] = s < fmt.ch ? m3[o] / fmt.ch : 0.0f;
    } else {
        matrix_2d(dev, fmt, primary ? 0 : vol, primary ? 0 : pan, mat);
    }
    if (f < (double)DSBFREQUENCY_MIN) f = DSBFREQUENCY_MIN;
    if (f > (double)DSBFREQUENCY_MAX) f = DSBFREQUENCY_MAX;
    uint64_t st = (uint64_t)(f / dev->rate * (double)ONE + 0.5);
    if (!st) st = 1;
    *out_step = st;
    *out_doppler = doppler;
}

/* volume, pan, frequency and the 3D model -> step and channel matrix (device lock held) */
void Buffer::recalc()
{
    stale3d = false;
    if (dev->lis.basis_dirty) dev->lis.update_basis();
    compute_recalc(dev, dev->lis, primary, is3d(), cur3d, vol, pan, freq, flags, fmt, mat, &step, &doppler);
}

/* Batch-recompute stale playing buffers off Device::lock so 64-256 3D voices never stall game setters. */
void Device::recalc_stale_unlocked(std::vector<Buffer *> &drop_pins)
{
    recalc_jobs.clear();
    if (lis.basis_dirty) lis.update_basis();
    Listener lis_snap = lis;
    for (Buffer *b : buffers) {
        if (!b->stale3d || !b->playing) continue;
        if (recalc_jobs.size() < recalc_jobs.capacity() || tt::try_vec_grow(recalc_jobs, recalc_jobs.size() + 1)) {
            if (!b->iface_try_up()) continue;
            b->stale3d = false;
            RecalcJob j{};
            j.b = b; j.cur3d = b->cur3d; j.vol = b->vol; j.pan = b->pan;
            j.freq = b->freq; j.flags = b->flags; j.fmt = b->fmt;
            j.primary = b->primary; j.is3d = b->is3d();
            recalc_jobs.push_back(j);
        } else {
            b->recalc();
        }
    }
    if (recalc_jobs.empty()) return;
    lock.unlock();
    for (RecalcJob &j : recalc_jobs)
        compute_recalc(this, lis_snap, j.primary, j.is3d, j.cur3d, j.vol, j.pan, j.freq, j.flags, j.fmt, j.mat, &j.step, &j.doppler);
    lock.lock();
    for (const RecalcJob &j : recalc_jobs) {
        if (!j.b->stale3d) {
            memcpy(j.b->mat, j.mat, sizeof j.mat);
            j.b->step = j.step;
            j.b->doppler = j.doppler;
        }
        if (drop_pins.size() < drop_pins.capacity() || tt::try_vec_grow(drop_pins, drop_pins.size() + 1)) {
            drop_pins.push_back(j.b);
        } else {
            lock.unlock();
            j.b->iface_down();
            lock.lock();
        }
    }
    recalc_jobs.clear();
}

void Device::recalc_3d_all()
{
    for (Buffer *b : buffers) if (b->flags & DSBCAPS_CTRL3D) b->stale3d = true;
}

/* The device's buffer empties in steps, a quantum of the sound server each (usually 1024 frames of 48 kHz, 21.3 ms). From each
 * step on the play position goes forward by the clock, at most 22 ms and never beyond what is mixed: never less than what the
 * server took, or a program that writes up to a lead before the play cursor would have less time. What the server and the card
 * hold is not in it: many programs' buffers are too short for that. */
/* wrap a Q32.32 cursor modulo (nf << 32) without 64-bit libgcc __umoddi3 on i386 */
static inline uint64_t wrap_fp(uint64_t p, uint32_t nf)
{
    uint32_t hi = (uint32_t)(p >> 32);
    if (hi >= nf) hi = (hi - nf < nf) ? hi - nf : hi % nf;
    return ((uint64_t)hi << 32) | (uint32_t)p;
}

WINAPI TT_NOSP __attribute__((optimize("no-devirtualize-speculatively"))) uint64_t Device::lag()
{
    const uint64_t taken = mixed - std::min<uint64_t>(padding(), mixed), now = tt_qpc_fast_100ns();
    if (taken != step_at) { step_at = taken; step_time = now; }
    uint32_t rem;
    const uint64_t gone = now > step_time ? tt_div64_32(std::min<uint64_t>(now - step_time, 220000) * rate, 10000000u, &rem) : 0;
    played = std::max(played, std::min(taken + gone, mixed));
    return mixed - played;
}

WINAPI TT_NOSP DWORD Buffer::play_cursor_locked()
{
    if (!playing) return (DWORD)(pos >> 32);
    uint64_t left = std::min<uint64_t>(dev->lag(), dev_mixed), back = 0, n = (uint64_t)nframes() << 32;
    for (size_t i = 0; left; i++) {   /* the way of the last mixed frames, with the steps they were mixed with */
        const uint64_t k = i + 1 < std::size(steps) ? std::min(left, steps[i].frames) : left;
        back += k * steps[i].step;
        left -= k;
    }
    uint64_t p = pos;
    if (back <= p) p -= back;
    else if (looping && n) { back = wrap_fp(back, nframes()); p = p + n - back; if (p >= n) p -= n; }
    else p = 0;
    return (DWORD)(p >> 32);
}

/* DSBPN_OFFSETSTOP notifications (they sort first) */
static WINAPI __attribute__((noinline, cold)) void fire_stop_ms(Device *d, const std::vector<DSBPOSITIONNOTIFY> &n)
{
    for (const DSBPOSITIONNOTIFY &x : n) { if (x.dwOffset != DSBPN_OFFSETSTOP) break; d->queue_event(x.hEventNotify); }
}

/* notifications with offsets in [from, from + count) bytes, wrapping at len */
void fire_range(Device *d, const std::vector<DSBPOSITIONNOTIFY> &n, DWORD from, uint64_t count, DWORD len)
{
    if (!count || n.empty()) return;
    for (const DSBPOSITIONNOTIFY &x : n) {
        if (x.dwOffset == DSBPN_OFFSETSTOP) continue;
        uint64_t off = x.dwOffset >= from ? x.dwOffset - from : (uint64_t)x.dwOffset + len - from;
        if (count >= len || off < count) d->queue_event(x.hEventNotify);
    }
}

WINAPI TT_NOSP void Buffer::stop_locked(bool to_play_cursor)
{
    if (!playing) return;
    if (to_play_cursor) pos = (uint64_t)play_cursor_locked() << 32;
    playing = false;
    cur_gen++;
    if (__builtin_expect(!notifies.empty(), 0)) fire_stop_ms(dev, notifies);
}

/* Application effects (DMOs) work on the buffer's own data, in its format (Windows): the frames the mixer is about
 * to read are copied to fxdata and processed there in place, each once and in play order, `need` frames from the
 * play position on. A jump (SetCurrentPosition, a new Play) starts over. They are the application's code, so they
 * run with the device lock dropped (Device::run_app_fx): one may call DirectSound from Process.
 * Drops what was played from the processed frames -> how many must be processed from fx_start on to mix. */
uint64_t Buffer::app_fx_want(uint64_t need)
{
    const uint64_t n = nframes(), cur = pos >> 32;
    if (!n || cur >= n) return 0;
    const uint64_t played = cur >= fx_start ? cur - fx_start : cur + n - fx_start;
    fx_count = played > fx_count ? 0 : fx_count - played;
    fx_start = cur;
    if (need > n) need = n;
    if (!looping && need > n - cur) need = n - cur;   /* a one-shot buffer has nothing past its end */
    return need;
}

/* copies the frames still to process into fxdata as job j (at most two pieces: need <= the buffer) -> any? */
bool Buffer::app_fx_queue(uint64_t need, FxJob &j)
{
    const uint64_t n = nframes(), want = app_fx_want(need);
    j = FxJob{ this, fx_gen, 0, { nullptr, nullptr }, { 0, 0 } };
    for (int k = 0; k < 2 && fx_count + j.frames < want; k++) {
        const uint64_t at = (fx_start + fx_count + j.frames) % n, rest = want - fx_count - j.frames;
        const uint64_t len = n - at < rest ? n - at : rest;
        j.p[k] = fxdata + (size_t)at * fmt.block;
        j.bytes[k] = (ULONG)(len * fmt.block);
        memcpy(j.p[k], data->mem + (size_t)at * fmt.block, j.bytes[k]);
        j.frames += len;
    }
    return j.frames != 0;
}

/* Unlock of [off, off + bytes): data written over frames already processed (or in flight) ahead of the play position
 * is processed again from its first frame on (bug: up to the resampler's lookahead of old frames played) */
WINAPI __attribute__((noinline, cold)) void Buffer::app_fx_trim(DWORD off, DWORD bytes)
{
    const uint64_t n = nframes(), done = fx_count + fx_pending;
    if (!n || !done) return;
    const uint64_t rs = off / fmt.block, rl = ((uint64_t)off + bytes + fmt.block - 1) / fmt.block - rs;
    const uint64_t d = (fx_start + n - rs) % n < rl ? 0 : (rs + n - fx_start) % n;   /* 0: it covers fx_start */
    if (d >= done) return;
    if (d < fx_count) fx_count = d;
    fx_gen++;   /* the frames in flight come after d: stale too */
}

/* Under the lock each playing buffer's frames to process are copied and the buffer pinned (fx_inflight keeps SetFX
 * off fx, fxdata and fx_jobs); unlocked the DMOs process them; relocked they count as processed unless they went
 * stale meanwhile (fx_gen). Lock held on entry and return; no allocation (fx_jobs is reserved by SetFX). */
void Device::run_app_fx(UINT32 frames)
{
    if (level == DSSCL_WRITEPRIMARY) return;
    for (Buffer *b : buffers) {
        if (!b->playing || !b->fxdata || fx_jobs.size() == fx_jobs.capacity()) continue;
        FxJob j;
        if (!b->app_fx_queue(b->fx_need(frames), j) || !b->iface_try_up()) continue;
        b->pins++;
        b->fx_pending = j.frames;
        fx_jobs.push_back(j);
    }
    if (fx_jobs.empty()) return;
    auto fx_host_unwind = [](void *p) {
        Device *d = static_cast<Device *>(p);
        if (!d) return;
        if (!tt_unwind_ending) {
            tt::PlainLock pl(g_fx_drop_lock);
            for (FxJob &j : d->fx_jobs) {
                j.b->fx_drop_next = d->fx_drop_head;
                d->fx_drop_head = j.b;
            }
        }
        for (FxJob &j : d->fx_jobs) {
            j.b->pins = 0;
            __atomic_store_n(&j.b->fx_pending, (uint64_t)0, __ATOMIC_RELEASE);
        }
        d->fx_jobs.clear();
        if (__atomic_exchange_n(&d->fx_inflight, 0u, __ATOMIC_ACQ_REL) == 2u)
            tt_futex_wake(&d->fx_inflight, INT32_MAX);
    };
    tt::UnwindUndo guest_undo(this, fx_guest_unwind);
    tt::UnwindUndo inflight_undo(this, fx_host_unwind, /*at_end=*/true);
    __atomic_store_n(&fx_inflight, 1u, __ATOMIC_RELEASE);
    lock.unlock();
    {
        tt_program_call prog;
        for (FxJob &j : fx_jobs)
            for (int k = 0; k < 2 && j.bytes[k]; k++)
                for (FxSlot &s : j.b->fx) if (s.inplace()) app_dmo_process(s.inplace(), j.p[k], j.bytes[k]);
    }
    inflight_undo.end();
    guest_undo.end();
    lock.lock();
    for (FxJob &j : fx_jobs) {
        if (j.gen == j.b->fx_gen) j.b->fx_count += j.frames;
        j.b->fx_pending = 0;
    }
}

/* after the lock is dropped: the last reference deletes a buffer, which takes the lock */
void Device::drop_jobs()
{
    if (!__atomic_load_n(&fx_inflight, __ATOMIC_RELAXED)) return;   /* (only the mixer sets it) */
    /* each job leaves the list before its iface_down, under tt_nosuspend: fx_mixer_unwind never sees a buffer the
     * last reference may have deleted */
    for (Buffer *b;; b->iface_down()) {
        tt_nosuspend_enter();
        if (fx_jobs.empty()) { tt_nosuspend_leave(); break; }
        b = fx_jobs.back().b;
        fx_jobs.pop_back();
        b->pins = 0;
        tt_nosuspend_leave();
    }
    for (Buffer *b;; b->iface_down()) {
        tt_nosuspend_enter();
        if (!(b = mix_jobs)) { tt_nosuspend_leave(); break; }
        mix_jobs = b->mix_next;
        b->pins = 0;
        tt_nosuspend_leave();
    }
    if (__builtin_expect(__atomic_exchange_n(&fx_inflight, 0u, __ATOMIC_ACQ_REL) == 2u, 0))
        tt_futex_wake(&fx_inflight, INT32_MAX);
}

/* lock held: takes down in mx what mix_run needs -> is there something to mix? */
bool Buffer::mix_begin(UINT32 frames)
{
    if (!nframes()) { playing = false; return false; }
    if (stale3d) recalc();
    mx.mem = data->mem;
    if (fxdata) {
        if (fx_count < app_fx_want(fx_need(frames))) return false;   /* not processed yet (started or moved while the effects ran) */
        mx.mem = fxdata;
    }
    mx.start = pos;
    mx.step = step;
    mx.looping = looping;
    mx.gen = cur_gen;
    memcpy(mx.mat, mat, sizeof mat);
    const uint64_t endfp = (uint64_t)nframes() << 32, to = pos + frames * step;
    mx.next = looping ? wrap_fp(to, nframes()) : to + step <= endfp ? to : 0;   /* (as mix_end leaves pos) */
    mx.running = true;
    return true;
}

/* resamples this buffer into dev->tmp (source channels), runs its effects and adds it to acc. Without the lock: of what
 * the program can change it uses only mx (the buffer is pinned, fx_inflight keeps SetFX off fx and fxdata) */
void Buffer::mix_run(float *acc, UINT32 frames)
{
    const uint64_t n = nframes(), step = mx.step;
    const unsigned ch = fmt.ch, block = fmt.block, bytes = fmt.bytes;
    const SampleKind kind = fmt.kind;
    const BYTE *mem = mx.mem;
    const bool looping = mx.looping;
    float *t = dev->tmp.data();
    const uint64_t endfp = n << 32;
    uint64_t p = mx.start, unwrapped = p;
    UINT32 produced = 0;
    bool ended = false;
    auto frame_ptr = [&](int64_t j) -> const BYTE * {   /* nullptr: silence (outside a one-shot buffer) */
        if (j >= 0 && (uint64_t)j < n) return mem + (size_t)j * block;
        if (!looping) return nullptr;
        int32_t nf = (int32_t)n, jj = (int32_t)j;
        if (jj < 0) jj += nf;
        else if (jj >= nf) jj -= nf;
        if (jj < 0 || jj >= nf) { jj %= nf; if (jj < 0) jj += nf; }
        return mem + (size_t)jj * block;
    };
    bool heard = !fx.empty();   /* (an effect goes on with silence) */
    for (unsigned o = 0; o < dev->ch; o++) for (unsigned s = 0; s < ch; s++) heard = heard || mx.mat[o][s] != 0.0f;
    if (!heard) {   /* only the cursor moves, as in the loops below */
        const uint64_t delta = (uint64_t)frames * step;
        if (looping) {
            p = wrap_fp(p + delta, (uint32_t)n);
            unwrapped += delta;
        } else if (p >= endfp || delta >= endfp - p) {
            ended = true;
        } else {
            p += delta;
            unwrapped += delta;
        }
    } else if (step == ONE) {
        while (produced < frames) {
            if (p >= endfp) {
                if (!looping) { ended = true; break; }
                p = wrap_fp(p, (uint32_t)n);
            }
            uint64_t idx = p >> 32;
            uint64_t avail = n - idx;
            UINT32 chunk = avail < (uint64_t)(frames - produced) ? (UINT32)avail : (frames - produced);
            const BYTE *s = mem + (size_t)idx * block;
            float *o = t + (size_t)produced * ch;
            size_t nsamp = (size_t)chunk * ch;
            switch (kind) {
            case K_U8:  convert_unity<K_U8>(o, s, nsamp); break;
            case K_S16: convert_unity<K_S16>(o, s, nsamp); break;
            case K_S24: convert_unity<K_S24>(o, s, nsamp); break;
            case K_S32: convert_unity<K_S32>(o, s, nsamp); break;
            default:    convert_unity<K_F32>(o, s, nsamp); break;
            }
            uint64_t adv = (uint64_t)chunk << 32;
            p += adv;
            unwrapped += adv;
            produced += chunk;
        }
    } else {
        switch (kind) {
        case K_U8:  resample_catmull<K_U8>(t, mem, n, ch, block, bytes, looping, step, endfp, frames, p, unwrapped, produced, ended, frame_ptr); break;
        case K_S16: resample_catmull<K_S16>(t, mem, n, ch, block, bytes, looping, step, endfp, frames, p, unwrapped, produced, ended, frame_ptr); break;
        case K_S24: resample_catmull<K_S24>(t, mem, n, ch, block, bytes, looping, step, endfp, frames, p, unwrapped, produced, ended, frame_ptr); break;
        case K_S32: resample_catmull<K_S32>(t, mem, n, ch, block, bytes, looping, step, endfp, frames, p, unwrapped, produced, ended, frame_ptr); break;
        default:    resample_catmull<K_F32>(t, mem, n, ch, block, bytes, looping, step, endfp, frames, p, unwrapped, produced, ended, frame_ptr); break;
        }
    }
    if (heard && produced < frames) memset(t + (size_t)produced * ch, 0, (size_t)(frames - produced) * ch * sizeof(float));
    if (!fx.empty()) {
        tt::SysvScopedLock l(dev->dsp_lock);
        for (FxSlot &s : fx) if (s.core()) s.core()->process(t, frames);
    }
    for (unsigned o = 0; o < dev->ch; o++) {
        const float *row = mx.mat[o];
        bool any = false;
        for (unsigned s = 0; s < ch; s++) any = any || row[s] != 0.0f;
        if (!any) continue;
        float *a = acc + o;
        const unsigned dch = dev->ch;
        if (ch == 1) { float g = row[0]; for (UINT32 i = 0; i < frames; i++) a[(size_t)i * dch] += g * t[i]; }
        else if (ch == 2) { float g0 = row[0], g1 = row[1]; for (UINT32 i = 0; i < frames; i++) a[(size_t)i * dch] += g0 * t[2 * i] + g1 * t[2 * i + 1]; }
        else for (UINT32 i = 0; i < frames; i++) { float v = 0; for (unsigned s = 0; s < ch; s++) v += row[s] * t[(size_t)i * ch + s]; a[(size_t)i * dch] += v; }
    }
    mx.end = p;
    mx.adv = (unwrapped >> 32) - (mx.start >> 32);
    mx.ended = ended;
}

/* lock held: cursor bookkeeping and notifications of what mix_run mixed; none if the program stopped or moved the buffer
 * meanwhile (its call counts as made before the pass) or released it for good: only the mixer's pins are left, and the
 * program may have closed the events */
void Buffer::mix_end(UINT32 frames)
{
    mx.running = false;
    if (!playing || cur_gen != mx.gen || __atomic_load_n(&ifaces_, __ATOMIC_ACQUIRE) <= pins) return;
    const uint64_t n = nframes(), start = mx.start, step = mx.step, endfp = n << 32;
    const unsigned block = fmt.block;
    const DWORD len = data->len;
    uint64_t p = mx.end;
    auto over = [&] {
        pos = 0;
        if (looping && !mx.looping) { dev_mixed = 0; fx_count = 0; fx_gen++; }   /* Play(DSBPLAY_LOOPING) came during the pass: started again */
        else playing = false;
        fire_stop_ms(dev, notifies);
    };
    if (mx.ended) {
        fire_range(dev, notifies, (DWORD)((start >> 32) * block), (n - (start >> 32)) * block, len);
        over();
        return;
    }
    /* a one-shot buffer whose last frame is all that is left (the fixed-point step falls short of the
     * end by a fraction: 44.1 kHz into 48 kHz ends exactly on a period) ends now, so its last position
     * notifications and the end come together, as on Windows (bug: GetStatus still said playing
     * when the notification at the last frames arrived, Wine's dsound.c notify test) */
    if (!mx.looping && p < endfp && endfp - p < step) {
        fire_range(dev, notifies, (DWORD)((start >> 32) * block), (n - (start >> 32)) * block, len);
        over();
        return;
    }
    fire_range(dev, notifies, (DWORD)((start >> 32) * block), mx.adv * block, len);
    if (p >= endfp && mx.looping) p = wrap_fp(p, (uint32_t)n);
    pos = p;
    if (!mx.looping && pos >= endfp) {   /* consumed exactly to the end */
        over();
        return;
    }
    if (steps[0].step != step) {
        std::copy_backward(std::begin(steps), std::end(steps) - 1, std::end(steps));
        steps[0] = { 0, step };
    }
    steps[0].frames += frames;
    dev_mixed = dev_mixed + frames < dev_mixed ? 0xFFFFFFFFu : dev_mixed + frames;
}

/* One pass: under the lock each playing buffer is pinned and its state taken down (mix_begin), then they are mixed
 * unlocked, and relocked their cursors move (bug: the lock was held throughout, 0.4 ms of each 10 ms with 32 buffers and
 * more with effects, and every Lock, SetVolume or GetCurrentPosition of the program waited). Lock held on entry and
 * return, and from the cursors' move until the caller has given the frames to the device. */
void Device::mix_pass(float *out, UINT32 frames)
{
    float *m = mix.data(), vol[MAX_CH];
    memset(m, 0, (size_t)frames * ch * sizeof(float));
    memcpy(vol, master, sizeof vol);
    Buffer **tail = &mix_jobs;
    if (level == DSSCL_WRITEPRIMARY) {   /* a single buffer whose format may change: under the lock */
        if (primary && primary->playing && primary->mix_begin(frames)) { primary->mix_run(m, frames); primary->mix_end(frames); }
    } else for (Buffer *b : buffers) {
        if (!b->playing || !b->mix_begin(frames) || !b->iface_try_up()) continue;
        b->pins++;
        b->mix_next = nullptr;
        *tail = b;
        tail = &b->mix_next;
    }
    uint32_t idle = 0;   /* (1 or 2 already when run_app_fx had something to do: SetFX's mark must stay) */
    if (mix_jobs) __atomic_compare_exchange_n(&fx_inflight, &idle, 1u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    const bool unlocked = mix_jobs;   /* (bug: the cursor of the primary buffer ran ahead by this pass until `mixed` followed) */
    if (unlocked) lock.unlock();
    for (Buffer *b = mix_jobs; b; b = b->mix_next) b->mix_run(m, frames);
    for (UINT32 i = 0; i < frames; i++)
        for (unsigned c = 0; c < ch; c++) {
            float s = m[(size_t)i * ch + c] * vol[c];
            out[(size_t)i * ch + c] = s > 1.0f ? 1.0f : s < -1.0f ? -1.0f : s;
        }
    if (unlocked) lock.lock();
    for (Buffer *b = mix_jobs; b; b = b->mix_next) b->mix_end(frames);
    mixed += frames;
}

/* ------------------------------------------------------------------ IDirectSoundBuffer8 */

HRESULT WINAPI TT_NOSP Buffer::QueryInterface(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
    tt::IUnknown *r = nullptr;
    if (g == IID_IUnknown || g == IID_IDirectSoundBuffer || (g == IID_IDirectSoundBuffer8 && !primary)) r = this;
    else if (g == IID_IDirectSoundNotify && !primary && (flags & DSBCAPS_CTRLPOSITIONNOTIFY)) r = &notify_if;
    else if (g == IID_IDirectSound3DBuffer && !primary && (flags & DSBCAPS_CTRL3D)) r = &b3d_if;
    else if (g == IID_IDirectSound3DListener && primary && (flags & DSBCAPS_CTRL3D)) r = &lis_if;
    else if (g == IID_IKsPropertySet) r = &ks_if;
    if (!r) return E_NOINTERFACE;
    r->AddRef();
    void *rp = r;
    if (!tt_probe_poke_copy(out, &rp, sizeof(rp))) { r->Release(); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI __attribute__((noinline, cold)) void wake_device_ms(Device *d)
{
    k32().SetEvent(d->event);
}
static WINAPI __attribute__((noinline, cold)) void flush_events_ms(Device *d)
{
    d->flush_events();
}
static WINAPI __attribute__((noinline, cold)) void recalc_master_ms(Device *d)
{
    d->recalc_master();
}
static WINAPI __attribute__((noinline, cold)) bool region_overlaps_extra_ms(const Shared *s, DWORD o, DWORD n)
{
    for (const auto &r : s->extra_regions)
        if ((uint64_t)o < (uint64_t)r.off + r.bytes && (uint64_t)r.off < (uint64_t)o + n) return true;
    return false;
}
static WINAPI __attribute__((noinline, cold)) bool region_push_extra_ms(Shared *s, DWORD o, DWORD n)
{
    if (!tt::try_vec_grow(s->extra_regions, s->extra_regions.size() + 1)) return false;
    s->extra_regions.push_back({ o, n });
    return true;
}
static WINAPI __attribute__((noinline, cold)) void region_pop_extra_ms(Shared *s)
{
    s->extra_regions.pop_back();
}
static WINAPI __attribute__((noinline, cold)) bool region_unlock_extra_ms(Shared *s, const BYTE *p, DWORD *off, DWORD *bytes)
{
    for (size_t i = 0; i < s->extra_regions.size(); i++) {
        if (s->mem + s->extra_regions[i].off == p) {
            *off = s->extra_regions[i].off;
            *bytes = s->extra_regions[i].bytes;
            s->extra_regions[i] = s->extra_regions.back();
            s->extra_regions.pop_back();
            return true;
        }
    }
    return false;
}
static WINAPI __attribute__((noinline, cold)) void play_dmos_and_unlock_ms(Buffer *b)
{
    std::vector<FxBox *> *dmos = nullptr;
    tt::CallRefs refs;
    for (FxSlot &s : b->fx) {
        if (s.inplace() && s.obj() && s.box) {
            if (!dmos) {
                dmos = new (std::nothrow) std::vector<FxBox *>();
                if (!dmos || !tt::try_vec_grow(*dmos, b->fx.size())) {
                    delete dmos;
                    dmos = nullptr;
                    break;
                }
            }
            s.box->pin();
            FxBox *raw = s.box.b;
            refs.hold(raw, [](void *p) { static_cast<FxBox *>(p)->unpin(); });
            dmos->push_back(raw);
        }
    }
    b->fx_lock.unlock();
    if (!dmos) return;
    tt::UnwindUndo dmos_u(dmos, [](void *p) { delete static_cast<std::vector<FxBox *> *>(p); });
    /* application effects: a new Play is a discontinuity; their code runs outside the buffer and device locks */
    for (FxBox *raw : *dmos) app_dmo_discontinuity(raw->obj);
    dmos_u.end();
    delete dmos;
}

HRESULT WINAPI TT_NOSP Buffer::GetCaps(DSBCAPS *caps)
{
    uint32_t sz = 0;
    if (!caps || !tt_mem_writable(caps, sizeof(DSBCAPS)) ||
        !tt_peek_u32(&caps->dwSize, &sz) || sz < sizeof(DSBCAPS))
        return DSERR_INVALIDPARAM;
    DWORD buf_bytes = 0;
    {
        DsGuard l(dev->lock);
        buf_bytes = data ? data->len : 0;
    }
    if (!tt::com_poke_u32_ms(&caps->dwFlags, flags | DSBCAPS_LOCSOFTWARE) ||
        !tt::com_poke_u32_ms(&caps->dwBufferBytes, buf_bytes) ||
        !tt::com_poke_u32_ms(&caps->dwUnlockTransferRate, 0) ||
        !tt::com_poke_u32_ms(&caps->dwPlayCpuOverhead, 0))
        return DSERR_INVALIDPARAM;
    return DS_OK_;
}

HRESULT WINAPI TT_NOSP Buffer::GetCurrentPosition(DWORD *play, DWORD *write)
{
    if ((play && !tt_mem_writable(play, sizeof(*play))) ||
        (write && !tt_mem_writable(write, sizeof(*write))))
        return DSERR_INVALIDPARAM;
    DWORD pc = 0, wc = 0;
    bool wake = false;
    {
        DsGuard l(dev->lock);
        if (__builtin_expect(primary && dev->level != DSSCL_WRITEPRIMARY, 0)) {
            dev->watched = true;
            wake = dev->rests;
            /* the primary buffer as the device plays it: a ring of the primary format's size */
            DWORD len = data ? data->len : 4096, blk = fmt.block ? fmt.block : 1;
            const uint64_t lag = dev->lag();
            uint32_t rem, wr;
            const uint64_t pf = tt_div64_32((dev->mixed - lag) * fmt.rate, dev->rate, &rem);
            tt_div64_32(pf * blk, len, &pc);
            const uint64_t lf = tt_div64_32(lag * fmt.rate, dev->rate, &rem);
            tt_div64_32((uint64_t)pc + lf * blk, len, &wr);
            wc = wr / blk * blk;
        } else {
            wc = write_cursor_locked() * fmt.block;
            pc = play_cursor_locked() * fmt.block;
        }
    }
    if (__builtin_expect(wake, 0)) wake_device_ms(dev);
    if (play && !tt::com_poke_u32_ms(play, pc)) return DSERR_INVALIDPARAM;
    if (write && !tt::com_poke_u32_ms(write, wc)) return DSERR_INVALIDPARAM;
    return DS_OK_;
}

static __attribute__((noinline, cold)) HRESULT WINAPI get_format_large(Buffer *self, WAVEFORMATEX *f, DWORD size, DWORD *written)
{
    std::vector<BYTE> snap;
    {
        DsGuard l(self->dev->lock);
        const std::vector<BYTE> &v = self->primary ? self->dev->primary_fmt : self->wfx;
        if (!tt::try_vec_grow(snap, v.size())) return DSERR_OUTOFMEMORY;
        snap.assign(v.begin(), v.end());
    }
    return get_format(snap.data(), (DWORD)snap.size(), f, size, written);
}

HRESULT WINAPI Buffer::GetFormat(WAVEFORMATEX *f, DWORD size, DWORD *written)
{
    BYTE sbuf[64];
    DWORD need = 0;
    bool large = false;
    {
        DsGuard l(dev->lock);
        const std::vector<BYTE> &v = primary ? dev->primary_fmt : wfx;
        if (__builtin_expect(v.size() > sizeof(sbuf), 0)) {
            large = true;
        } else {
            need = (DWORD)v.size();
            if (need) memcpy(sbuf, v.data(), need);
        }
    }
    if (__builtin_expect(large, 0)) return get_format_large(this, f, size, written);
    return get_format(sbuf, need, f, size, written);
}

HRESULT WINAPI TT_NOSP Buffer::GetVolume(LONG *v)
{
    if (!(flags & DSBCAPS_CTRLVOLUME)) return DSERR_CONTROLUNAVAIL;
    if (!v) return DSERR_INVALIDPARAM;
    LONG val = 0;
    {
        DsGuard l(dev->lock);
        val = primary ? dev->master_vol : vol;
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)val) ? DS_OK_ : DSERR_INVALIDPARAM;
}

HRESULT WINAPI TT_NOSP Buffer::GetPan(LONG *p)
{
    if (!(flags & DSBCAPS_CTRLPAN)) return DSERR_CONTROLUNAVAIL;
    if (!p) return DSERR_INVALIDPARAM;
    LONG val = 0;
    {
        DsGuard l(dev->lock);
        val = primary ? dev->master_pan : pan;
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), (uint32_t)val) ? DS_OK_ : DSERR_INVALIDPARAM;
}

HRESULT WINAPI TT_NOSP Buffer::GetFrequency(DWORD *f)
{
    if (!f) return DSERR_INVALIDPARAM;
    if (primary) {
        if (!(flags & DSBCAPS_CTRLFREQUENCY)) return DSERR_CONTROLUNAVAIL;
        return tt::com_poke_u32_ms(f, dev->rate) ? DS_OK_ : DSERR_INVALIDPARAM;
    }
    DWORD val = 0;
    {
        DsGuard l(dev->lock);
        val = freq;
    }
    return tt::com_poke_u32_ms(f, val) ? DS_OK_ : DSERR_INVALIDPARAM;
}

HRESULT WINAPI TT_NOSP Buffer::GetStatus(DWORD *s)
{
    if (!s) return DSERR_INVALIDPARAM;
    DWORD st = 0;
    {
        DsGuard l(dev->lock);
        if (lost) st |= DSBSTATUS_BUFFERLOST;
        if (primary) {
            if (playing || (dev->level != DSSCL_WRITEPRIMARY && !dev->dead)) {
                for (Buffer *b : dev->buffers) if (b->playing) { st |= DSBSTATUS_PLAYING | DSBSTATUS_LOOPING; break; }
                if (playing) st |= DSBSTATUS_PLAYING | DSBSTATUS_LOOPING;
            }
        } else {
            if (playing) {
                st |= DSBSTATUS_PLAYING;
                if (looping) st |= DSBSTATUS_LOOPING;
            }
            /* a deferred buffer reports where it lives once it has resources (bug: a stopped buffer whose
             * AcquireResources succeeded said 0, Wine's Windows-verified dsound8.c test_AcquireResources) */
            if ((flags & DSBCAPS_LOCDEFER) && (playing || acquired)) st |= DSBSTATUS_LOCSOFTWARE;
        }
    }
    return tt::com_poke_u32_ms(s, st) ? DS_OK_ : DSERR_INVALIDPARAM;
}

static WINAPI TT_NOSP __attribute__((noinline, cold)) void lock_rollback_ms(Buffer *self, void *p1, void *p2)
{
    DsGuard l(self->dev->lock);
    Shared *data = self->data;
    if (!data) return;
    for (int k = 0; k < 2; k++) {
        void *p = k ? p2 : p1;
        if (!p) continue;
        DWORD off = 0, bytes = 0;
        bool found = false;
        for (uint32_t i = 0; i < data->n_inline; i++) {
            if (data->mem + data->inline_regions[i].off == (BYTE *)p) {
                bytes = data->inline_regions[i].bytes;
                data->inline_regions[i] = data->inline_regions[--data->n_inline];
                found = true;
                break;
            }
        }
        if (!found && !data->extra_regions.empty())
            found = region_unlock_extra_ms(data, (const BYTE *)p, &off, &bytes);
        if (found) data->locked -= (LONG)bytes;
    }
    if (data->locked < 0) data->locked = 0;
}

/* Windows tracks every locked piece (Wine's Windows-verified dsound.c test_lock): a piece cannot be
 * locked twice, Unlock frees the pieces whose start pointers it is given (sizes ignored), in order,
 * stopping at the first pointer that starts no locked piece. Bug: any Lock/Unlock went through. */
HRESULT WINAPI TT_NOSP Buffer::Lock(DWORD offset, DWORD bytes, void **p1, DWORD *n1, void **p2, DWORD *n2, DWORD lflags)
{
    if (!p1 || !n1) { if (p1) (void)tt::com_clear(p1); return DSERR_INVALIDPARAM; }   /* only the first pointer is cleared then */
    if (!tt_mem_writable(p1, sizeof(*p1)) || !tt_mem_writable(n1, sizeof(*n1)) ||
        (p2 && !tt_mem_writable(p2, sizeof(*p2))) || (n2 && !tt_mem_writable(n2, sizeof(*n2))))
        return DSERR_INVALIDPARAM;
    if (!tt::com_clear(p1) || !tt::com_poke_u32_ms(n1, 0) ||
        (p2 && !tt::com_clear(p2)) || (n2 && !tt::com_poke_u32_ms(n2, 0)))
        return DSERR_INVALIDPARAM;   /* every output given is cleared on the other errors */
    void *rp1 = nullptr, *rp2 = nullptr;
    DWORD rn1 = 0, rn2 = 0;
    {
        DsGuard l(dev->lock);
        if (primary && dev->level != DSSCL_WRITEPRIMARY) return DSERR_PRIOLEVELNEEDED;
        if (lost) return DSERR_BUFFERLOST;
        DWORD len = data->len;
        if (lflags & DSBLOCK_FROMWRITECURSOR) offset = write_cursor_locked() * fmt.block;
        if (lflags & DSBLOCK_ENTIREBUFFER) bytes = len;
        if (offset >= len || !bytes || bytes > len) return DSERR_INVALIDPARAM;
        DWORD a = bytes, b = 0;
        if (bytes > len - offset) { a = len - offset; b = p2 || n2 ? bytes - a : 0; }   /* without either second output the wrapped part is not locked: the caller could never unlock it */
        auto overlaps = [&](DWORD o, DWORD n) -> bool {
            for (uint32_t i = 0; i < data->n_inline; i++) {
                const auto &r = data->inline_regions[i];
                if ((uint64_t)o < (uint64_t)r.off + r.bytes && (uint64_t)r.off < (uint64_t)o + n) return true;
            }
            if (__builtin_expect(!data->extra_regions.empty(), 0))
                return region_overlaps_extra_ms(data, o, n);
            return false;
        };
        if (overlaps(offset, a) || (b && overlaps(0, b))) return DSERR_INVALIDPARAM;   /* already locked */
        bool a_inline = false;
        if (__builtin_expect(data->n_inline < 4, 1)) {
            data->inline_regions[data->n_inline++] = { offset, a };
            a_inline = true;
        } else if (!region_push_extra_ms(data, offset, a)) {
            return DSERR_OUTOFMEMORY;
        }
        rp1 = data->mem + offset;
        rn1 = a;
        if (b) {
            if (__builtin_expect(data->n_inline < 4, 1)) {
                data->inline_regions[data->n_inline++] = { 0, b };
            } else if (!region_push_extra_ms(data, 0, b)) {
                if (a_inline) data->n_inline--;
                else region_pop_extra_ms(data);
                return DSERR_OUTOFMEMORY;
            }
            rp2 = data->mem;
            rn2 = b;
        }
        data->locked += (LONG)(a + b);
    }
    bool ok = tt::com_poke_ptr_ms(p1, rp1) && tt::com_poke_u32_ms(n1, rn1);
    if (ok && rn2) {
        if (p2) ok = tt::com_poke_ptr_ms(p2, rp2);
        if (ok && n2) ok = tt::com_poke_u32_ms(n2, rn2);
    }
    if (__builtin_expect(!ok, 0)) {
        lock_rollback_ms(this, rp1, rn2 ? rp2 : nullptr);
        (void)tt::com_clear(p1);
        (void)tt::com_poke_u32_ms(n1, 0);
        if (p2) (void)tt::com_clear(p2);
        if (n2) (void)tt::com_poke_u32_ms(n2, 0);
        return DSERR_INVALIDPARAM;
    }
    return DS_OK_;
}

HRESULT WINAPI TT_NOSP Buffer::Unlock(void *p1, DWORD n1, void *p2, DWORD n2)
{
    (void)n1; (void)n2;
    DsGuard l(dev->lock);
    if (primary && dev->level != DSSCL_WRITEPRIMARY) return DSERR_PRIOLEVELNEEDED;
    void *ps[2] = { p1, p2 };
    for (int k = 0; k < 2; k++) {
        void *p = ps[k];
        if (!p) continue;
        DWORD off = 0, bytes = 0;
        bool found = false;
        for (uint32_t i = 0; i < data->n_inline; i++) {
            if (data->mem + data->inline_regions[i].off == (BYTE *)p) {
                off = data->inline_regions[i].off;
                bytes = data->inline_regions[i].bytes;
                data->inline_regions[i] = data->inline_regions[--data->n_inline];
                found = true;
                break;
            }
        }
        if (!found) {
            if (__builtin_expect(data->extra_regions.empty(), 1) ||
                !region_unlock_extra_ms(data, (const BYTE *)p, &off, &bytes))
                return DSERR_INVALIDPARAM;   /* starts no locked piece */
        }
        if (__builtin_expect(fxdata != nullptr, 0)) app_fx_trim(off, bytes);
        data->locked -= (LONG)bytes;
    }
    if (data->locked < 0) data->locked = 0;
    return DS_OK_;
}

HRESULT WINAPI TT_NOSP Buffer::Play(DWORD r1, DWORD prio, DWORD pflags)
{
    (void)r1;
    ds_drain_retired_mta_cookies();
    HRESULT hr = DS_OK_;
    bool started = false, wake;
    fx_lock.lock();
    {
        DsGuard l(dev->lock);
        if (primary) {
            if (!(pflags & DSBPLAY_LOOPING)) hr = DSERR_INVALIDPARAM;
            else playing = looping = true;
        } else if (prio && !(flags & DSBCAPS_LOCDEFER)) hr = DSERR_INVALIDPARAM;
        else if (lost || dev->dead) hr = DSERR_BUFFERLOST;
        else {
            looping = pflags & DSBPLAY_LOOPING;
            if (!playing) {
                playing = true; dev_mixed = 0; fx_count = 0; fx_gen++;
                started = true;
            }
            acquired = true;
        }
        wake = dev->rests;
    }
    if (__builtin_expect(wake, 0)) wake_device_ms(dev);
    if (__builtin_expect(hr == DS_OK_ && started && !fx.empty(), 0)) {
        play_dmos_and_unlock_ms(this);
        return hr;
    }
    fx_lock.unlock();
    return hr;
}

HRESULT WINAPI TT_NOSP Buffer::Stop()
{
    ds_drain_retired_mta_cookies();
    DsGuard l(dev->lock);
    if (primary) { playing = false; return DS_OK_; }
    stop_locked(true);
    if (__builtin_expect(dev->npend != 0, 0)) flush_events_ms(dev);
    return DS_OK_;
}

HRESULT WINAPI TT_NOSP Buffer::SetCurrentPosition(DWORD p)
{
    if (primary) return DSERR_INVALIDCALL;
    DsGuard l(dev->lock);
    if (p >= data->len) return DSERR_INVALIDPARAM;
    pos = (uint64_t)(p / fmt.block) << 32;
    cur_gen++;
    dev_mixed = 0;
    return DS_OK_;
}

HRESULT WINAPI Buffer::SetFormat(const WAVEFORMATEX *f)
{
    if (!primary) return DSERR_INVALIDCALL;
    {
        DsGuard l(dev->lock);
        if (dev->level == DSSCL_NORMAL) return DSERR_PRIOLEVELNEEDED;
    }
    std::vector<BYTE> wf_copy;
    HRESULT sh = snapshot_format(f, wf_copy, true);
    if (sh != DS_OK_) return sh;
    const WAVEFORMATEX *lf = (const WAVEFORMATEX *)wf_copy.data();
    if (!basic_format_ok(lf)) return DSERR_INVALIDPARAM;
    if (lf->wFormatTag == 0xFFFE && (lf->cbSize < 22 || ((const WAVEFORMATEXTENSIBLE *)lf)->wValidBitsPerSample > lf->wBitsPerSample))
        return DSERR_INVALIDPARAM;
    if (lf->nChannels > 2 && lf->wFormatTag != 0xFFFE) return DSERR_ALLOCATED;
    Fmt nf;
    bool mixable = parse_format(lf, &nf) == DS_OK_;
    normalize_format(wf_copy);
    DsGuard l(dev->lock);
    if (dev->level == DSSCL_NORMAL) return DSERR_PRIOLEVELNEEDED;
    /* the primary buffer (written by DSSCL_WRITEPRIMARY applications) is re-created in the format;
     * other levels only record it (since Vista the engine mixes in the endpoint's format) */
    if (dev->level == DSSCL_WRITEPRIMARY && !mixable) return DSERR_BADFORMAT;
    if (mixable) {
        HRESULT hr = alloc_primary(nf);
        if (hr != DS_OK_) return hr;
    }   /* else fmt stays what the memory is mixed as (bug: only rate and block changed, and the mixer read beyond the end) */
    dev->primary_fmt = std::move(wf_copy);
    recalc();
    return DS_OK_;
}

HRESULT WINAPI TT_NOSP Buffer::SetVolume(LONG v)
{
    if (!(flags & DSBCAPS_CTRLVOLUME)) return DSERR_CONTROLUNAVAIL;
    if (v > DSBVOLUME_MAX || v < DSBVOLUME_MIN) return DSERR_INVALIDPARAM;
    DsGuard l(dev->lock);
    if (__builtin_expect(primary, 0)) { dev->master_vol = v; recalc_master_ms(dev); }
    else { vol = v; stale3d = true; }
    return DS_OK_;
}

HRESULT WINAPI TT_NOSP Buffer::SetPan(LONG p)
{
    if (p > DSBPAN_RIGHT || p < DSBPAN_LEFT) return DSERR_INVALIDPARAM;
    if (!(flags & DSBCAPS_CTRLPAN)) return DSERR_CONTROLUNAVAIL;
    DsGuard l(dev->lock);
    if (__builtin_expect(primary, 0)) { dev->master_pan = p; recalc_master_ms(dev); }
    else { pan = p; stale3d = true; }
    return DS_OK_;
}

HRESULT WINAPI TT_NOSP Buffer::SetFrequency(DWORD f)
{
    if (primary || !(flags & DSBCAPS_CTRLFREQUENCY)) return DSERR_CONTROLUNAVAIL;
    if (f == DSBFREQUENCY_ORIGINAL) f = fmt.rate;
    if (f < DSBFREQUENCY_MIN || f > DSBFREQUENCY_MAX) return DSERR_INVALIDPARAM;
    DsGuard l(dev->lock);
    freq = f;
    stale3d = true;
    return DS_OK_;
}

HRESULT WINAPI TT_NOSP Buffer::Restore()
{
    DsGuard l(dev->lock);
    if (!lost) return DS_OK_;
    if (dev->level == DSSCL_WRITEPRIMARY && !primary) return DSERR_BUFFERLOST;   /* the primary buffer is still taken */
    lost = false;
    return DS_OK_;
}

HRESULT WINAPI Buffer::SetFX(DWORD count, DSEFFECTDESC *desc, DWORD *results)
{
    BufferPin pin(this);
    if (primary) return DSERR_CONTROLUNAVAIL;
    if ((count && !desc) || (!count && (desc || results))) return DSERR_INVALIDPARAM;
    if (!(flags & DSBCAPS_CTRLFX)) return DSERR_CONTROLUNAVAIL;
    size_t desc_bytes = 0, res_bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(DSEFFECTDESC), &desc_bytes) ||
        __builtin_mul_overflow((size_t)count, sizeof(DWORD), &res_bytes))
        return DSERR_INVALIDPARAM;
    if (count) {
        if (!tt_mem_readable(desc, desc_bytes)) return DSERR_INVALIDPARAM;
        if (results && !tt_mem_writable(results, res_bytes)) return DSERR_INVALIDPARAM;
    }
    struct FxBuild {
        DSEFFECTDESC *descs = nullptr;
        DWORD *res_buf = nullptr;
        BYTE *copy = nullptr;
        std::vector<FxSlot> slots;
        ~FxBuild() { free(descs); free(res_buf); tt_heap_free(copy); }
        static void drop(void *p)
        {
            auto *b = static_cast<FxBuild *>(p);
            if (!b || tt_unwind_ending) return;
            tt::UnwindUndo again(b, drop);
            while (!b->slots.empty()) {
                FxRef box = std::move(b->slots.back().box);
                b->slots.pop_back();
                release_fx_ref(box);
            }
            again.end();
            delete b;
        }
    };
    auto *st = new (std::nothrow) FxBuild();
    if (!st) return DSERR_OUTOFMEMORY;
    if (count) {
        st->descs = (DSEFFECTDESC *)malloc(desc_bytes);
        st->res_buf = (DWORD *)calloc(count, sizeof(DWORD));
        if (!st->descs || !st->res_buf || !tt::try_vec_grow(st->slots, count)) { delete st; return DSERR_OUTOFMEMORY; }
        if (!tt_probe_peek_copy(st->descs, desc, desc_bytes)) { delete st; return DSERR_INVALIDPARAM; }
        for (DWORD i = 0; i < count; i++)
            if (st->descs[i].dwSize != sizeof(DSEFFECTDESC)) { delete st; return DSERR_INVALIDPARAM; }
    }
    {
        DsGuard l(dev->lock);
        if (playing || data->locked > 0) { delete st; return DSERR_INVALIDCALL; }
    }
    tt::UnwindUndo undo(st, FxBuild::drop);
    auto drain_slots = [&]() {
        while (!st->slots.empty()) {
            FxRef box = std::move(st->slots.back().box);
            st->slots.pop_back();
            release_fx_ref(box);
        }
    };
    auto finish_build = [&](HRESULT ret) -> HRESULT {
        drain_slots();
        undo.end();
        delete st;
        return ret;
    };
    HRESULT hr = DS_OK_;
    for (DWORD i = 0; i < count; i++) {
        tt::IUnknown *obj = nullptr, *inplace = nullptr;
        FxCore *core = nullptr;
        HRESULT r = create_fx(st->descs[i].guidDSFXClass, &obj, &core);
        if (r == REGDB_E_CLASSNOTREG) r = app_dmo_create(st->descs[i].guidDSFXClass, wfx.data(), wfx.size(), &obj, &inplace);
        FxRef box(r == S_OK && obj ? new (std::nothrow) FxBox(obj, core, inplace) : nullptr);
        if (r == S_OK && !box) {
            if (core && core->dmo) dmo_detach(core->dmo);
            if (!core) {
                tt_program_call prog;
                tt::UnwindUndo ob_undo(obj, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                if (inplace) tt::com_release_safe(inplace);
                ob_undo.end();
                if (obj) tt::com_release_safe(obj);
            } else {
                if (inplace) inplace->Release();
                if (obj) obj->Release();
            }
            r = DSERR_OUTOFMEMORY;
        }
        if (r == S_OK && (st->descs[i].dwFlags & 0x1 /* DSFX_LOCHARDWARE */)) { release_fx_ref(box); r = DSERR_FXUNAVAILABLE; }
        if (r == S_OK && core && !core->configure(dev->rate, fmt.ch)) { release_fx_ref(box); r = DSERR_OUTOFMEMORY; }
        if (r != S_OK) {
            if (hr == DS_OK_) hr = r;
            st->res_buf[i] = (r == REGDB_E_CLASSNOTREG || r == (HRESULT)0x80040205 /* DMO_E_TYPE_NOT_ACCEPTED */) ? DSFXR_UNKNOWN : DSFXR_FAILED;
            continue;
        }
        st->res_buf[i] = DSFXR_LOCSOFTWARE;
        st->slots.push_back(FxSlot{ st->descs[i].guidDSFXClass, std::move(box) });
    }
    if (hr != DS_OK_) {
        /* none are created: the effects that would have worked report DSFXR_PRESENT, the failed ones keep their
         * reason; the buffer is left without effects, its previous ones are gone too (Windows; bug: they stayed) */
        for (DWORD i = 0; i < count; i++) if (st->res_buf[i] == DSFXR_LOCSOFTWARE) st->res_buf[i] = DSFXR_PRESENT;
    }
    if (results && count && !tt_probe_poke_copy(results, st->res_buf, res_bytes))
        return finish_build(DSERR_INVALIDPARAM);
    if (hr != DS_OK_) drain_slots();
    for (FxSlot &s : st->slots) {
        if (s.inplace() && !st->copy) {
            st->copy = (BYTE *)tt_heap_alloc(data->len ? data->len : 1u, true);
            if (!st->copy) return finish_build(DSERR_OUTOFMEMORY);
        }
    }
    for (FxSlot &s : st->slots)
        if (s.core() && s.core()->dmo) dmo_attach(s.core()->dmo, wfx.data(), wfx.size(), dev->rate);   /* outside the device lock (lock order) */
    /* fx, fxdata and fx_jobs change only while the mixer runs no effects unlocked. fx_lock keeps Play out until the
     * effects are set (it would start the buffer with them half set); not held while waiting: an effect's Process
     * may call Play. */
    for (;;) {
        fx_lock.lock();
        dev->lock.lock();
        if (!__atomic_load_n(&dev->fx_inflight, __ATOMIC_ACQUIRE)) break;
        dev->lock.unlock();
        fx_lock.unlock();
        if (t_mixer_dev.get() == dev || tt_process_only_exiter())   /* from an effect's own code on the mixer fiber, or process exiting */
            return finish_build(DSERR_INVALIDCALL);
        uint32_t v = 1;   /* (a thread that is ended or stopped in this wait leaves only the mark, which the next wake takes away) */
        if (__atomic_compare_exchange_n(&dev->fx_inflight, &v, 2u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) || v == 2u) {
            if (tt_process_only_exiter()) return finish_build(DSERR_INVALIDCALL);
            tt_futex_wait(&dev->fx_inflight, 2u, NULL);
        }
    }
    if (playing || data->locked > 0) {   /* played or locked since the check above */
        dev->lock.unlock();
        fx_lock.unlock();
        return finish_build(DSERR_INVALIDCALL);
    }
    {
        size_t k = (st->copy != nullptr && fxdata == nullptr) ? 1 : 0;   /* a job per buffer with application effects */
        for (Buffer *b : dev->buffers) k += (b->fxdata != nullptr);
        if (!tt::try_vec_grow(dev->fx_jobs, k)) {
            dev->lock.unlock();
            fx_lock.unlock();
            return finish_build(DSERR_OUTOFMEMORY);
        }
        for (FxSlot &s : st->slots) {
            if (!s.core()) continue;
            if (!s.core()->pin) { dev->addref(); s.core()->pin = dev; }   /* the device outlives every lock read of the core */
            s.core()->set_lock(&dev->dsp_lock);
        }
        st->slots.swap(fx);
        std::swap(fxdata, st->copy);
        fx_count = 0;
        {   /* a parameter change in progress on another thread ends first */
            tt::SysvScopedLock dl(dev->dsp_lock);
            for (FxSlot &s : st->slots) if (s.core()) s.core()->set_lock(nullptr);
        }
        dev->lock.unlock();
    }
    fx_lock.unlock();
    /* unpins old slots and frees old fxdata outside all locks with undo armed across guest Release() */
    return finish_build(hr);
}

HRESULT WINAPI TT_NOSP Buffer::AcquireResources(DWORD aflags, DWORD count, DWORD *results)
{
    (void)aflags;
    if (primary || !(flags & DSBCAPS_LOCDEFER)) return DSERR_INVALIDCALL;
    size_t res_bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(DWORD), &res_bytes)) return DSERR_INVALIDPARAM;
    if (count && (!results || !tt_mem_writable(results, res_bytes))) return DSERR_INVALIDPARAM;
    {
        DsGuard l(dev->lock);
        if (count != fx.size()) return DSERR_INVALIDPARAM;
        acquired = true;
    }
    if (count) {
        DWORD tmp[64];
        for (DWORD k = 0; k < 64 && k < count; k++) tmp[k] = DSFXR_LOCSOFTWARE;
        for (DWORD off = 0; off < count; ) {
            DWORD chunk = count - off > 64 ? 64 : count - off;
            if (!tt_probe_poke_copy(results + off, tmp, (size_t)chunk * sizeof(DWORD)))
                return DSERR_INVALIDPARAM;
            off += chunk;
        }
    }
    return DS_OK_;
}

HRESULT WINAPI Buffer::GetObjectInPath(const GUID &obj, DWORD index, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return DSERR_INVALIDPARAM;
    GUID want{}, giid{};
    if (!tt_probe_read_guid(tt_refiid_ptr(obj), &want) || !tt_probe_read_guid(tt_refiid_ptr(iid), &giid))
        return DSERR_INVALIDPARAM;
    FxBox *raw = nullptr;
    {
        DsGuard l(dev->lock);
        DWORD k = 0;
        for (FxSlot &s : fx)
            if ((want == GUID_All_Objects || s.clsid == want) && k++ == index) {
                if (s.box) { s.box->pin(); raw = s.box.b; }
                break;
            }
    }
    if (!raw || !raw->obj) {
        if (raw) raw->unpin();
        return DSERR_OBJECTNOTFOUND;
    }
    tt::CallRefs refs;
    refs.hold(raw, [](void *p) { static_cast<FxBox *>(p)->unpin(); });
    void *tmp = nullptr;
    HRESULT hr = E_NOINTERFACE;
    if (!raw->core) {
        if (!tt_probe_com_slots(raw->obj, { 0 }, false)) return E_NOINTERFACE;
        { tt::AppCall a; hr = raw->obj->QueryInterface(giid, &tmp); }
        if (hr < 0) return hr;
        if (!tt::com_poke_ptr_ms(out, tmp)) {
            if (tmp) tt_com_release_safe_ms(tmp);
            return DSERR_INVALIDPARAM;
        }
        return hr;
    }
    hr = raw->obj->QueryInterface(giid, &tmp);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(out, tmp)) {
        if (tmp) static_cast<tt::IUnknown *>(tmp)->Release();
        return DSERR_INVALIDPARAM;
    }
    return hr;
}

/* ------------------------------------------------------------------ DirectSoundBufferConfig */

TT_GUID(CLSID_DirectSoundBufferConfig, 0xb2f586d4, 0x5558, 0x49d1, 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x33, 0xc2);
TT_GUID(IID_IPersist_ds,               0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_ds,         0x00000109, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDirectMusicObject_ds,     0xd2ac28b5, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);

struct FILETIME_ds { DWORD dwLowDateTime, dwHighDateTime; };
struct DMUS_VERSION_ds { DWORD dwVersionMS, dwVersionLS; };
struct DMUS_OBJECTDESC_ds {
    DWORD dwSize, dwValidData;
    GUID guidObject, guidClass;
    FILETIME_ds ftDate;
    DMUS_VERSION_ds vVersion;
    WCHAR wszName[64], wszCategory[64], wszFileName[260];
    int64_t llMemLength;
    BYTE *pbMemData;
    void *pStream;
};
static_assert(sizeof(DMUS_OBJECTDESC_ds) == (TT_64 ? 856 : 848));

constexpr DWORD DMUS_OBJ_OBJECT_ = 0x001, DMUS_OBJ_CLASS_ = 0x002, DMUS_OBJ_NAME_ = 0x004, DMUS_OBJ_CATEGORY_ = 0x008,
                DMUS_OBJ_FILENAME_ = 0x010, DMUS_OBJ_VERSION_ = 0x080, DMUS_OBJ_DATE_ = 0x100, DMUS_OBJ_LOADED_ = 0x200;

struct IStream_ds : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};
struct IPersistStream_ds : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_ds *stm) = 0;
    virtual HRESULT WINAPI Save(IStream_ds *stm, BOOL clear_dirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *size) = 0;
};
struct IDirectMusicObject_ds : tt::IUnknown {
    virtual HRESULT WINAPI GetDescriptor(DMUS_OBJECTDESC_ds *desc) = 0;
    virtual HRESULT WINAPI SetDescriptor(DMUS_OBJECTDESC_ds *desc) = 0;
    virtual HRESULT WINAPI ParseDescriptor(IStream_ds *stm, DMUS_OBJECTDESC_ds *desc) = 0;
};

struct BufferConfig;
struct BufferConfigDmObj final : tt::Com<BufferConfigDmObj, IDirectMusicObject_ds> {
    BufferConfig *outer;
    explicit BufferConfigDmObj(BufferConfig *o);
    ~BufferConfigDmObj();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetDescriptor(DMUS_OBJECTDESC_ds *desc) override;
    HRESULT WINAPI SetDescriptor(DMUS_OBJECTDESC_ds *desc) override;
    HRESULT WINAPI ParseDescriptor(IStream_ds *stm, DMUS_OBJECTDESC_ds *desc) override;
};

struct BufferConfig final : tt::Com<BufferConfig, IPersistStream_ds> {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    tt::TryBuf data;
    DMUS_OBJECTDESC_ds desc = {};
    bool dirty = false;

    BufferConfig()
    {
        desc.dwSize = sizeof(desc);
        desc.guidClass = CLSID_DirectSoundBufferConfig;
        desc.dwValidData = DMUS_OBJ_CLASS_;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetClassID(GUID *clsid) override
    {
        if (!clsid || !tt_mem_writable(clsid, sizeof(*clsid))) return E_POINTER;
        return tt_probe_poke_copy(clsid, &CLSID_DirectSoundBufferConfig, sizeof(*clsid)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsDirty() override
    {
        tt::ScopedLock l(lock);
        return dirty ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Load(IStream_ds *stm) override
    {
        if (!stm || !tt_probe_com_slots(stm, { 3 }, false)) return E_POINTER;
        tt::SelfPin<BufferConfig> pin(this);
        tt::Box<tt::TryBuf> loaded;
        if (!loaded) return E_OUTOFMEMORY;
        HRESULT out_hr = tt_istream_read_all(stm, *loaded);
        if (out_hr == S_OK) {
            tt::SysvScopedLock l(lock);
            data.swap(*loaded);
            dirty = false;
            desc.dwValidData |= DMUS_OBJ_LOADED_;
        }
        return out_hr;
    }
    HRESULT WINAPI Save(IStream_ds *stm, BOOL clear_dirty) override
    {
        if (!stm || !tt_probe_com_slots(stm, { 4 }, false)) return E_POINTER;
        tt::SelfPin<BufferConfig> pin(this);
        tt::Box<tt::TryBuf> snap;
        if (!snap) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock);
            if (!snap->append(data.data(), data.size())) return E_OUTOFMEMORY;
        }
        HRESULT out_hr = S_OK;
        if (snap->size() > 0)
            out_hr = tt_istream_write_exact(stm, snap->data(), snap->size(), nullptr, (HRESULT)0x80030070 /* STG_E_MEDIUMFULL */);
        if (out_hr == S_OK && clear_dirty) { tt::SysvScopedLock l(lock); dirty = false; }
        return out_hr;
    }
    HRESULT WINAPI TT_NOSP GetSizeMax(uint64_t *size) override
    {
        if (!size || !tt_mem_writable(size, sizeof(*size))) return E_POINTER;
        uint64_t sz = 0;
        { tt::ScopedLock l(lock); sz = data.size(); }
        return tt_probe_poke_copy(size, &sz, sizeof(*size)) ? S_OK : E_POINTER;
    }
    HRESULT get_desc(DMUS_OBJECTDESC_ds *out)
    {
        DWORD out_sz = 0;
        if (!out || !tt_probe_peek_copy(&out_sz, &out->dwSize, sizeof(out_sz))) return E_POINTER;
        if (out_sz < sizeof(DMUS_OBJECTDESC_ds)) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(DMUS_OBJECTDESC_ds))) return E_POINTER;
        DMUS_OBJECTDESC_ds snap;
        { tt::SysvScopedLock l(lock); snap = desc; }
        snap.dwSize = sizeof(DMUS_OBJECTDESC_ds);
        snap.guidClass = CLSID_DirectSoundBufferConfig;
        snap.dwValidData |= DMUS_OBJ_CLASS_;
        return tt_probe_poke_copy(out, &snap, sizeof(snap)) ? S_OK : E_POINTER;
    }
    HRESULT set_desc(DMUS_OBJECTDESC_ds *in)
    {
        DWORD in_sz = 0;
        if (!in || !tt_probe_peek_copy(&in_sz, &in->dwSize, sizeof(in_sz))) return E_POINTER;
        if (in_sz < sizeof(DMUS_OBJECTDESC_ds)) return E_INVALIDARG;
        DMUS_OBJECTDESC_ds loc{};
        if (!tt_probe_peek_copy(&loc, in, sizeof(loc))) return E_POINTER;
        constexpr DWORD SUPPORTED = DMUS_OBJ_OBJECT_ | DMUS_OBJ_NAME_ | DMUS_OBJ_CATEGORY_ | DMUS_OBJ_FILENAME_ | DMUS_OBJ_VERSION_ | DMUS_OBJ_DATE_;
        DWORD keep = loc.dwValidData & SUPPORTED;
        bool stripped = (loc.dwValidData & ~SUPPORTED) != 0;
        if (stripped && !tt_mem_writable(&in->dwValidData, sizeof(keep))) return E_POINTER;
        {
            tt::SysvScopedLock l(lock);
            if (keep & DMUS_OBJ_OBJECT_)   desc.guidObject = loc.guidObject;
            if (keep & DMUS_OBJ_NAME_)     { memcpy(desc.wszName, loc.wszName, sizeof(desc.wszName)); desc.wszName[63] = 0; }
            if (keep & DMUS_OBJ_CATEGORY_) { memcpy(desc.wszCategory, loc.wszCategory, sizeof(desc.wszCategory)); desc.wszCategory[63] = 0; }
            if (keep & DMUS_OBJ_FILENAME_) { memcpy(desc.wszFileName, loc.wszFileName, sizeof(desc.wszFileName)); desc.wszFileName[259] = 0; }
            if (keep & DMUS_OBJ_VERSION_)  desc.vVersion = loc.vVersion;
            if (keep & DMUS_OBJ_DATE_)     desc.ftDate = loc.ftDate;
            desc.dwValidData |= keep;
            dirty = true;
        }
        if (stripped && !tt_probe_poke_copy(&in->dwValidData, &keep, sizeof(keep))) return E_POINTER;
        return stripped ? S_FALSE : S_OK;
    }
    HRESULT parse_desc(IStream_ds *stm, DMUS_OBJECTDESC_ds *out)
    {
        if (!stm || !out) return E_POINTER;
        DWORD out_sz = 0;
        if (!tt_probe_peek_copy(&out_sz, &out->dwSize, sizeof(out_sz))) return E_POINTER;
        if (out_sz < sizeof(DMUS_OBJECTDESC_ds)) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(DMUS_OBJECTDESC_ds))) return E_POINTER;
        DMUS_OBJECTDESC_ds snap{};
        snap.dwSize = sizeof(DMUS_OBJECTDESC_ds);
        snap.guidClass = CLSID_DirectSoundBufferConfig;
        snap.dwValidData = DMUS_OBJ_CLASS_;
        return tt_probe_poke_copy(out, &snap, sizeof(snap)) ? S_OK : E_POINTER;
    }
};

static HRESULT WINAPI [[gnu::noinline, gnu::cold]] bufcfg_qi_dm_cold(BufferConfig *self, void **out)
{
    auto *dm = new (std::nothrow) BufferConfigDmObj(self);
    if (!dm) return E_OUTOFMEMORY;
    return tt_com_qi_publish_ref(out, static_cast<IDirectMusicObject_ds *>(dm), static_cast<IDirectMusicObject_ds *>(dm));
}

HRESULT WINAPI TT_NOSP BufferConfig::QueryInterface(const GUID &iid, void **out)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    if (g == IID_IDirectMusicObject_ds) return bufcfg_qi_dm_cold(this, out);
    if (g != IID_IUnknown && g != IID_IPersistStream_ds && g != IID_IPersist_ds) return E_NOINTERFACE;
    AddRef();
    return tt_com_qi_publish_ref(out, static_cast<IPersistStream_ds *>(this), static_cast<IPersistStream_ds *>(this));
}

BufferConfigDmObj::BufferConfigDmObj(BufferConfig *o) : outer(o) { outer->AddRef(); }
BufferConfigDmObj::~BufferConfigDmObj() { outer->Release(); }
HRESULT WINAPI TT_NOSP BufferConfigDmObj::QueryInterface(const GUID &iid, void **out)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    if (g == IID_IDirectMusicObject_ds) {
        AddRef();
        return tt_com_qi_publish_ref(out, this, this);
    }
    return outer->QueryInterface(g, out);
}
HRESULT WINAPI BufferConfigDmObj::GetDescriptor(DMUS_OBJECTDESC_ds *d) { return outer->get_desc(d); }
HRESULT WINAPI BufferConfigDmObj::SetDescriptor(DMUS_OBJECTDESC_ds *d) { return outer->set_desc(d); }
HRESULT WINAPI BufferConfigDmObj::ParseDescriptor(IStream_ds *s, DMUS_OBJECTDESC_ds *d) { return outer->parse_desc(s, d); }

static HRESULT create_buf_cfg(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
    BufferConfig *c = new (std::nothrow) BufferConfig();
    if (!c) return E_OUTOFMEMORY;
    HRESULT hr = c->QueryInterface(g, out);
    c->Release();
    return hr;
}

} // namespace tt_ds

TT_COM_CLASS(DirectSoundBufferConfig, tt_ds::CLSID_DirectSoundBufferConfig, tt_ds::create_buf_cfg)
