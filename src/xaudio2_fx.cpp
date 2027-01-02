/* xaudio2_fx.cpp: the builtin XAPOs, xapofx, X3DAudio and the exports (split from xaudio2.cpp) */
#include "xaudio2_internal.h"
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/read_once.h"
#include <cfloat>
#include <new>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace tt_xa2 {

/* ------------------------------------------------------------------ builtin XAPOs */

struct XAUDIO2FX_VOLUMEMETER_LEVELS { float *pPeakLevels, *pRMSLevels; UINT32 ChannelCount; };
#pragma pack(push, 1)
struct XAUDIO2FX_REVERB_PARAMETERS {
    float WetDryMix; UINT32 ReflectionsDelay; BYTE ReverbDelay, RearDelay, SideDelay, PositionLeft, PositionRight, PositionMatrixLeft,
        PositionMatrixRight, EarlyDiffusion, LateDiffusion, LowEQGain, LowEQCutoff, HighEQGain, HighEQCutoff;
    float RoomFilterFreq, RoomFilterMain, RoomFilterHF, ReflectionsGain, ReverbGain, DecayTime, Density, RoomSize;
    BOOL DisableLateField;
};
#pragma pack(pop)
static_assert(sizeof(XAUDIO2FX_REVERB_PARAMETERS) == 57);
static_assert(offsetof(XAUDIO2FX_REVERB_PARAMETERS, SideDelay) == 10);
static_assert(offsetof(XAUDIO2FX_REVERB_PARAMETERS, PositionLeft) == 11);
constexpr UINT32 REVERB_PARAMS_28_SIZE = sizeof(XAUDIO2FX_REVERB_PARAMETERS) - 1;   /* 56: XAudio2 2.8 (no SideDelay) */

inline float clampf(float v, float lo, float hi) { return !(v >= lo) ? lo : v > hi ? hi : v; }
inline float finite_in(float v) { return (v >= -1e6f && v <= 1e6f) ? v : (isfinite(v) ? (v > 0.0f ? 1e6f : -1e6f) : 0.0f); }
inline size_t next_pow2(size_t n) { size_t p = 1; while (p < n && p < (SIZE_MAX >> 1)) p <<= 1; return p; }
inline double sqrt_d(double v) { return _mm_cvtsd_f64(_mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd(v))); }

/* Non-COMDAT WINAPI safe guest probe/copy/poke helpers: 0 COMDAT tt_peek_table relocs & 0 XMM6-15 spills.
 * Non-cold fx_probe_r_pages keeps XAPO/X3DAudio callers in .text (avoiding cold-cloning out of .text). */
static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool fx_probe_r_pages(uintptr_t a, uintptr_t last)
{
    for (;;) {
        uint8_t b;
        if (!tt_peek_u8((const void *)a, &b)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1;
    }
}
static inline bool fx_probe_r(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    return fx_probe_r_pages(a, last);
}
static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool fx_peek_guid(GUID *dst, const GUID *src) { return tt_peek_copy(dst, src, sizeof(GUID)); }
static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool wr_ptr(void *dst, void *val) { return tt_poke_copy(dst, &val, sizeof(val)); }
static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool fx_peek_copy(void *dst, const void *src, size_t n) { return tt_peek_copy(dst, src, n); }
static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool fx_poke_copy(void *dst, const void *src, size_t n) { return tt_poke_copy(dst, src, n); }
static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool fx_poke_u32(UINT32 *dst, UINT32 val) { return tt_poke(dst, val); }
static_assert(sizeof(XAPO_PROCESS_BUFFER_PARAMETERS::BufferFlags) == sizeof(UINT32));
static WINAPI __attribute__((noinline, cold)) void com_release_cold(tt::IUnknown *u) { u->Release(); }

static inline __attribute__((always_inline)) void copy_bytes_inline(void *dst, const void *src, size_t n)
{
    auto *d = (BYTE *)dst;
    const auto *s = (const BYTE *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
        __asm__ volatile("" : : : "memory");
    }
}

/* 0-spill unwind-safe lock guard backed by tt::CallMutex (all inline CAS; WINAPI cold contention wait). */
struct FxLockHold {
    tt::CallMutex *m;
    tt::CallEntry entry;
    static void drop(void *v) { if (v) static_cast<tt::CallMutex *>(v)->unlock(); }
    __attribute__((always_inline)) explicit FxLockHold(tt::CallMutex &x) : m(&x), entry(drop) { entry.lock(m, m); }
    __attribute__((always_inline)) ~FxLockHold() { entry.unlock(m); }
    FxLockHold(const FxLockHold &) = delete;
    FxLockHold &operator=(const FxLockHold &) = delete;
};

static WINAPI TT_NOSP __attribute__((noinline)) bool xapo_float_fmt(const WAVEFORMATEX *f, WAVEFORMATEX *snap = nullptr)
{
    if (__builtin_expect(!f || !fx_probe_r(f, sizeof(WAVEFORMATEX)), 0)) return false;
    WAVEFORMATEX w = {};
    if (__builtin_expect(!fx_peek_copy(&w, f, sizeof(w)), 0)) return false;
    if (w.wBitsPerSample != 32) return false;
    if (w.wFormatTag == 3) { if (snap) *snap = w; return true; }
    if (w.wFormatTag != 0xFFFE || w.cbSize < 22 || !fx_probe_r(f, sizeof(WAVEFORMATEXTENSIBLE))) return false;
    WAVEFORMATEXTENSIBLE ext = {};
    if (__builtin_expect(!fx_peek_copy(&ext, f, sizeof(ext)), 0)) return false;
    if (ext.SubFormat != KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_) return false;
    if (snap) *snap = w;
    return true;
}

/* common XAPO base: registration, format checks, locking; Derived implements process() */
template <class D> class XapoBase : public tt::Com<D, IXAPO> {
protected:
    UINT32 in_ch_ = 0, out_ch_ = 0, rate_ = 0, max_frames_ = 0;
    bool locked_ = false;
    GUID clsid_;
    const char *name_;
    UINT32 flags_;
public:
    XapoBase(const GUID &clsid, const char *name, UINT32 flags) : clsid_(clsid), name_(name), flags_(flags) {}
    HRESULT WINAPI TT_NOSP GetRegistrationProperties(XAPO_REGISTRATION_PROPERTIES **out) override
    {
        if (__builtin_expect(!out || !probe_w(out, sizeof(*out)), 0)) return E_POINTER;
        auto *p = (XAPO_REGISTRATION_PROPERTIES *)tt_CoTaskMemAlloc(sizeof(XAPO_REGISTRATION_PROPERTIES));
        if (!p) { wr_ptr(out, nullptr); return E_OUTOFMEMORY; }
        auto *zb = (BYTE *)p;
        for (size_t i = 0; i < sizeof(*p); i++) { zb[i] = 0; __asm__ volatile("" : : : "memory"); }
        p->clsid = clsid_;
        for (int i = 0; name_[i] && i < 255; i++) p->FriendlyName[i] = (WCHAR)name_[i];
        p->MajorVersion = 1; p->Flags = flags_;
        p->MinInputBufferCount = p->MaxInputBufferCount = p->MinOutputBufferCount = p->MaxOutputBufferCount = 1;
        wr_ptr(out, p);
        return S_OK;
    }
    static bool float_fmt(const WAVEFORMATEX *f, WAVEFORMATEX *snap = nullptr) { return xapo_float_fmt(f, snap); }
    HRESULT WINAPI TT_NOSP IsInputFormatSupported(const WAVEFORMATEX *, const WAVEFORMATEX *in, WAVEFORMATEX **supported) override
    {
        if (supported && (!probe_w(supported, sizeof(*supported)) || !wr_ptr(supported, nullptr))) return E_POINTER;
        return xapo_float_fmt(in) ? S_OK : XAPO_E_FORMAT_UNSUPPORTED;
    }
    HRESULT WINAPI TT_NOSP IsOutputFormatSupported(const WAVEFORMATEX *, const WAVEFORMATEX *out, WAVEFORMATEX **supported) override
    {
        if (supported && (!probe_w(supported, sizeof(*supported)) || !wr_ptr(supported, nullptr))) return E_POINTER;
        return xapo_float_fmt(out) ? S_OK : XAPO_E_FORMAT_UNSUPPORTED;
    }
    HRESULT WINAPI Initialize(const void *, UINT32) override { return S_OK; }
    HRESULT WINAPI TT_NOSP LockForProcess(UINT32 nin, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in, UINT32 nout, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out) override
    {
        if (__builtin_expect(nin != 1 || nout != 1 || !in || !out || !fx_probe_r(in, sizeof(*in)) || !fx_probe_r(out, sizeof(*out)), 0)) return E_INVALIDARG;
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS in_s = {}, out_s = {};
        if (__builtin_expect(!fx_peek_copy(&in_s, in, sizeof(in_s)) || !fx_peek_copy(&out_s, out, sizeof(out_s)), 0)) return E_INVALIDARG;
        WAVEFORMATEX wi = {}, wo = {};
        if (!xapo_float_fmt(in_s.pFormat, &wi) || !xapo_float_fmt(out_s.pFormat, &wo)) return E_INVALIDARG;
        if (wi.nSamplesPerSec != wo.nSamplesPerSec) return E_INVALIDARG;
        if (wi.nSamplesPerSec < XAUDIO2_MIN_SAMPLE_RATE || wi.nSamplesPerSec > XAUDIO2_MAX_SAMPLE_RATE) return E_INVALIDARG;
        UINT32 ich = wi.nChannels, och = wo.nChannels;
        if (ich < 1 || ich > XAUDIO2_MAX_AUDIO_CHANNELS || och < 1 || och > XAUDIO2_MAX_AUDIO_CHANNELS) return E_INVALIDARG;
        if ((flags_ & XAPO_FLAG_CHANNELS_MUST_MATCH) && ich != och) return E_INVALIDARG;
        UINT32 old_in = in_ch_, old_out = out_ch_, old_rate = rate_, old_max = max_frames_;
        bool old_locked = locked_;
        in_ch_ = ich; out_ch_ = och; rate_ = wi.nSamplesPerSec; max_frames_ = in_s.MaxFrameCount;
        if (!static_cast<D *>(this)->locked()) {
            in_ch_ = old_in; out_ch_ = old_out; rate_ = old_rate; max_frames_ = old_max;
            locked_ = old_locked;
            return E_OUTOFMEMORY;
        }
        locked_ = true;
        return S_OK;
    }
    void WINAPI UnlockForProcess() override { locked_ = false; }
    void WINAPI Reset() override { (void)static_cast<D *>(this)->locked(); }
    UINT32 WINAPI CalcInputFrames(UINT32 n) override { return n; }
    UINT32 WINAPI CalcOutputFrames(UINT32 n) override { return n; }
};

/* the IXAPOParameters side of a builtin effect (tear-off) */
template <class D> class XapoParams final : public tt::Com<XapoParams<D>, IXAPOParameters> {
    D *d_;
public:
    explicit XapoParams(D *d) : d_(d) { d_->AddRef(); }
    ~XapoParams() { d_->Release(); }
    static WINAPI __attribute__((noinline, cold)) XapoParams *create(D *d) { return new (std::nothrow) XapoParams(d); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (__builtin_expect(!out || !probe_w(out, sizeof(*out)) || !wr_ptr(out, nullptr), 0)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g;
        if (__builtin_expect(!piid || !fx_probe_r(piid, sizeof(GUID)) || !fx_peek_guid(&g, piid), 0)) return E_POINTER;
        if (g == IID_IXAPOParameters) {
            this->AddRef();
            if (__builtin_expect(!wr_ptr(out, static_cast<IXAPOParameters *>(this)), 0)) { com_release_cold(this); return E_POINTER; }
            return S_OK;
        }
        return d_->QueryInterface(g, out);
    }
    void WINAPI TT_NOSP SetParameters(const void *p, UINT32 n) override { d_->set_params(p, n); }
    void WINAPI TT_NOSP GetParameters(void *p, UINT32 n) override { d_->get_params(p, n); }
};

constexpr UINT32 FX_CHUNK = 256;   /* samples an effect processes per bounce copy (keeps Process stack frames < 4 KiB) */

/* Test-only hook (TITANIA_TEST_HOOKS=1 + TITANIA_TEST_FX_HOLD_MS=<ms>): holds parameter lock_
 * on the game thread inside set_params() to prove RT Process() never blocks on it. Zero cost off. */
static std::atomic<int> g_fx_hold_ms{-1};
static WINAPI __attribute__((noinline, cold)) void fx_test_hold_slow()
{
    int v = g_fx_hold_ms.load(std::memory_order_acquire);
    if (v < 0) {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *m = getenv("TITANIA_TEST_FX_HOLD_MS");
        int parsed = (h && !strcmp(h, "1") && m) ? atoi(m) : 0;
        v = (parsed > 0 && parsed <= 500) ? parsed : 0;
        g_fx_hold_ms.store(v, std::memory_order_release);
    }
    if (v > 0) {
        struct timespec ts = { 0, (long)v * 1000000L };
        nanosleep(&ts, nullptr);
    }
}
static inline __attribute__((always_inline)) void fx_test_hold_if_armed()
{
    if (__builtin_expect(g_fx_hold_ms.load(std::memory_order_relaxed) != 0, 0))
        fx_test_hold_slow();
}

class VolumeMeter final : public XapoBase<VolumeMeter> {
    uint32_t peak_[XAUDIO2_MAX_AUDIO_CHANNELS] = {}, rms_[XAUDIO2_MAX_AUDIO_CHANNELS] = {};
    static uint32_t f2u(float f) { uint32_t u; memcpy(&u, &f, sizeof u); return u; }
    static float u2f(uint32_t u) { float f; memcpy(&f, &u, sizeof f); return f; }
public:
    VolumeMeter(const GUID &clsid) : XapoBase(clsid, "AudioVolumeMeter", XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_FRAMERATE_MUST_MATCH | XAPO_FLAG_INPLACE_REQUIRED) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (__builtin_expect(!out || !probe_w(out, sizeof(*out)) || !wr_ptr(out, nullptr), 0)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g;
        if (__builtin_expect(!piid || !fx_probe_r(piid, sizeof(GUID)) || !fx_peek_guid(&g, piid), 0)) return E_POINTER;
        if (g == IID_IXAPOParameters) {
            auto *p = XapoParams<VolumeMeter>::create(this);
            if (!p) return E_OUTOFMEMORY;
            if (__builtin_expect(!wr_ptr(out, static_cast<IXAPOParameters *>(p)), 0)) { com_release_cold(p); return E_POINTER; }
            return S_OK;
        }
        if (g == IID_IUnknown || g == IID_IXAPO) {
            AddRef();
            if (__builtin_expect(!wr_ptr(out, static_cast<IXAPO *>(this)), 0)) { com_release_cold(this); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    bool locked()
    {
        for (UINT32 c = 0; c < XAUDIO2_MAX_AUDIO_CHANNELS; c++) {
            __atomic_store_n(&peak_[c], 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&rms_[c], 0u, __ATOMIC_RELAXED);
        }
        return true;
    }
    static WINAPI __attribute__((noinline, cold)) void copy_or_zero(void *dst, const void *src, size_t bytes)
    {
        if (src) memcpy(dst, src, bytes);
        else memset(dst, 0, bytes);
    }
    void WINAPI TT_NOSP Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (!in || !probe_r(in, sizeof(*in))) return;
        if (out && !probe_w(out, sizeof(*out))) return;
        XAPO_PROCESS_BUFFER_PARAMETERS in_s = {};
        tt_read_once(in_s, in);
        XAPO_PROCESS_BUFFER_PARAMETERS out_s = {};
        if (out) tt_read_once(out_s, out);
        const bool silent = (in_s.BufferFlags == 0 /* XAPO_BUFFER_SILENT */) || !in_s.pBuffer;
        size_t samples = 0, bytes = 0;
        if (!tt::checked_mul((size_t)in_s.ValidFrameCount, (size_t)in_ch_, &samples) ||
            !tt::checked_mul(samples, sizeof(float), &bytes))
            return;
        if (!silent && bytes && !probe_r(in_s.pBuffer, bytes)) return;
        if (__builtin_expect(out && out_s.pBuffer && out_s.pBuffer != in_s.pBuffer && bytes, 0)) {
            if (!probe_w(out_s.pBuffer, bytes)) return;
            copy_or_zero(out_s.pBuffer, silent ? nullptr : in_s.pBuffer, bytes);
        }
        if (out && (!fx_poke_u32(&out->ValidFrameCount, in_s.ValidFrameCount) ||
                    !fx_poke_u32((UINT32 *)&out->BufferFlags, (UINT32)in_s.BufferFlags)))
            return;
        if (!enabled) return;
        UINT32 n = in_s.ValidFrameCount, ch = in_ch_;
        if (silent || !n) {
            for (UINT32 c = 0; c < ch; c++) {
                __atomic_store_n(&peak_[c], 0u, __ATOMIC_RELAXED);
                __atomic_store_n(&rms_[c], 0u, __ATOMIC_RELAXED);
            }
            return;
        }
        const float *s = (const float *)in_s.pBuffer;
        for (UINT32 c = 0; c < ch; c++) {
            float pk = 0; double e = 0;
            for (UINT32 i = 0; i < n; i++) { float x = fabsf(s[(size_t)i * ch + c]); if (x > pk) pk = x; e += (double)x * x; }
            float rv = (float)sqrt_d(e / n);
            __atomic_store_n(&peak_[c], f2u(pk), __ATOMIC_RELAXED);
            __atomic_store_n(&rms_[c], f2u(rv), __ATOMIC_RELAXED);
        }
    }
    void WINAPI TT_NOSP set_params(const void *, UINT32) {}
    void WINAPI TT_NOSP get_params(void *p, UINT32 n)
    {
        constexpr UINT32 LV_SIZE = TT_64 ? 20u : 12u;   /* the SDK packs XAUDIO2FX_VOLUMEMETER_LEVELS: 20 bytes on x86-64, 12 on x86 */
        if (__builtin_expect(!p || n < LV_SIZE || !fx_probe_r(p, LV_SIZE), 0)) return;
        XAUDIO2FX_VOLUMEMETER_LEVELS lv = {};
        if (__builtin_expect(!fx_peek_copy(&lv, p, LV_SIZE), 0)) return;
        UINT32 ch = lv.ChannelCount < in_ch_ ? lv.ChannelCount : in_ch_;
        float peak[XAUDIO2_MAX_AUDIO_CHANNELS], rms[XAUDIO2_MAX_AUDIO_CHANNELS];
        for (UINT32 c = 0; c < ch; c++) {
            peak[c] = u2f(__atomic_load_n(&peak_[c], __ATOMIC_RELAXED));
            rms[c] = u2f(__atomic_load_n(&rms_[c], __ATOMIC_RELAXED));
        }
        size_t bytes = (size_t)ch * sizeof(float);
        if (lv.pPeakLevels && bytes && probe_w(lv.pPeakLevels, bytes)) fx_poke_copy(lv.pPeakLevels, peak, bytes);
        if (lv.pRMSLevels && bytes && probe_w(lv.pRMSLevels, bytes)) fx_poke_copy(lv.pRMSLevels, rms, bytes);
    }
};

/* Schroeder/Freeverb reverb with documented XAudio2FX parameters: room HF shelf, pre-delay + early
 * reflections (position/matrix/diffusion), optional late field (8 damped combs + 4 allpasses + 2-band
 * shelving EQ + density/room-size read-tap scaling), and rear/side channel delays. All ring buffers
 * are allocated once in locked() so set_params/tune/render never allocate or clear live tails. */
class Reverb final : public XapoBase<Reverb> {
    struct Ring {
        float *p = nullptr;
        size_t cap = 0, mask = 0, w = 0, len = 1;
        float store = 0.0f;
        Ring() = default;
        ~Ring() { free(p); }
        Ring(const Ring &) = delete;
        Ring &operator=(const Ring &) = delete;
        bool alloc(size_t max_len)
        {
            size_t need = next_pow2(max_len + 2);
            if (need != cap) {
                float *q = (float *)calloc(need, sizeof(float));
                if (!q) return false;
                free(p);
                p = q;
                cap = need;
            } else if (p) {
                memset(p, 0, cap * sizeof(float));
            }
            mask = cap - 1;
            w = 0;
            len = max_len ? max_len : 1;
            store = 0.0f;
            return true;
        }
    };
    struct Shelf1 {
        float b0 = 1.0f, b1 = 0.0f, a1 = 0.0f, z = 0.0f;
        bool active = false;
        void set_high(float fc, float db, float rate)
        {
            if (fabsf(db) < 1e-4f) { active = false; b0 = 1.0f; b1 = a1 = 0.0f; return; }
            float f = clampf(fc, 20.0f, rate * 0.45f);
            float t = tanf(3.14159265f * f / rate), g = powf(10.0f, db / 20.0f), a0 = 1.0f + t;
            b0 = (g + t) / a0; b1 = (t - g) / a0; a1 = (t - 1.0f) / a0;
            active = true;
        }
        void set_low(float fc, float db, float rate)
        {
            if (fabsf(db) < 1e-4f) { active = false; b0 = 1.0f; b1 = a1 = 0.0f; return; }
            float f = clampf(fc, 20.0f, rate * 0.45f);
            float t = tanf(3.14159265f * f / rate), g = powf(10.0f, db / 20.0f), a0 = 1.0f + t;
            b0 = (1.0f + g * t) / a0; b1 = (g * t - 1.0f) / a0; a1 = (t - 1.0f) / a0;
            active = true;
        }
        inline float step(float x)
        {
            float y = b0 * x + z;
            z = b1 * x - a1 * y;
            return y;
        }
    };
    Ring pre_[2], early_ap_[2], comb_[2][8], ap_[2][4], out_d_[2];
    Shelf1 rf_[2], low_eq_[2], high_eq_[2];
    XAUDIO2FX_REVERB_PARAMETERS pending_, p_;   /* pending_: under lock_; p_: RT-owned copy */
    size_t er_tap_[2][4] = {}, late_delay_ = 0, rear_delay_ = 0, side_delay_ = 0;
    float fb_[8] = {}, comb_w_[2] = { 1.0f, 1.0f }, damp_ = 0.0f, wet_late_ = 0.0f, dry_ = 1.0f;
    float early_diff_ = 0.5f, late_ap_g_ = 0.4f;
    float er_self_[2] = {}, er_cross_[2] = {}, late_in_gain_[2] = { 1.0f, 1.0f };
    bool disable_late_ = false;
    bool dirty_ = false;   /* atomic: pending_ updated by game thread */
    tt::CallMutex lock_;

    static void clamp_params(XAUDIO2FX_REVERB_PARAMETERS &p)
    {
        p.WetDryMix = clampf(p.WetDryMix, 0.0f, 100.0f);
        if (p.ReflectionsDelay > 300) p.ReflectionsDelay = 300;
        if (p.ReverbDelay > 85) p.ReverbDelay = 85;
        if (p.RearDelay > 5) p.RearDelay = 5;
        if (p.SideDelay > 5) p.SideDelay = 5;
        if (p.PositionLeft > 30) p.PositionLeft = 30;
        if (p.PositionRight > 30) p.PositionRight = 30;
        if (p.PositionMatrixLeft > 30) p.PositionMatrixLeft = 30;
        if (p.PositionMatrixRight > 30) p.PositionMatrixRight = 30;
        if (p.EarlyDiffusion > 15) p.EarlyDiffusion = 15;
        if (p.LateDiffusion > 15) p.LateDiffusion = 15;
        if (p.LowEQGain > 12) p.LowEQGain = 12;
        if (p.LowEQCutoff > 9) p.LowEQCutoff = 9;
        if (p.HighEQGain > 8) p.HighEQGain = 8;
        if (p.HighEQCutoff > 14) p.HighEQCutoff = 14;
        p.RoomFilterFreq = clampf(p.RoomFilterFreq, 20.0f, 20000.0f);
        p.RoomFilterMain = clampf(p.RoomFilterMain, -100.0f, 0.0f);
        p.RoomFilterHF = clampf(p.RoomFilterHF, -100.0f, 0.0f);
        p.ReflectionsGain = clampf(p.ReflectionsGain, -100.0f, 20.0f);
        p.ReverbGain = clampf(p.ReverbGain, -100.0f, 20.0f);
        p.DecayTime = clampf(p.DecayTime, 0.1f, FLT_MAX);
        p.Density = clampf(p.Density, 0.0f, 100.0f);
        p.RoomSize = clampf(p.RoomSize, 0.0f, 100.0f);
    }
    void tune()
    {
        static const int lens[8] = { 1116, 1188, 1277, 1356, 1422, 1491, 1557, 1617 };
        static const int aps[4] = { 556, 441, 341, 225 };
        static const float er_base_ms[4] = { 0.0f, 7.3f, 15.7f, 26.9f };
        float rate = rate_ ? clampf((float)rate_, 1000.0f, 384000.0f) : 44100.0f;
        float scale = rate / 44100.0f;
        float rs = 0.4f + 0.6f * (p_.RoomSize / 100.0f);
        float dens = p_.Density / 100.0f;
        float ap_scale = 0.25f + 0.75f * dens;
        for (int s = 0; s < 2; s++) {
            for (int k = 0; k < 8; k++) {
                size_t n = (size_t)((lens[k] + s * 23) * scale * rs) + 1;
                if (comb_[s][k].mask && n > comb_[s][k].mask) n = comb_[s][k].mask;
                comb_[s][k].len = n ? n : 1;
            }
            for (int k = 0; k < 4; k++) {
                size_t n = (size_t)((aps[k] + s * 23) * scale * ap_scale) + 1;
                if (ap_[s][k].mask && n > ap_[s][k].mask) n = ap_[s][k].mask;
                ap_[s][k].len = n ? n : 1;
            }
        }
        float decay = p_.DecayTime > 1000.0f ? 1000.0f : p_.DecayTime;
        for (int k = 0; k < 8; k++) {
            float f = powf(10.0f, -3.0f * (float)comb_[0][k].len / (rate * decay));
            fb_[k] = f > 0.9999f ? 0.9999f : f;
        }
        comb_w_[0] = 1.0f + 0.85f * (1.0f - dens);
        comb_w_[1] = 0.15f + 0.85f * dens;
        damp_ = (1.0f - powf(10.0f, p_.RoomFilterHF / 20.0f)) * 0.5f;
        if (damp_ > 0.95f) damp_ = 0.95f;
        float mix = p_.WetDryMix / 100.0f;
        float room_gain = powf(10.0f, p_.RoomFilterMain / 20.0f);
        float rev_gain = powf(10.0f, p_.ReverbGain / 20.0f);
        float ref_gain = powf(10.0f, p_.ReflectionsGain / 20.0f);
        wet_late_ = mix * room_gain * rev_gain * 0.06f;
        dry_ = 1.0f - mix;
        early_diff_ = (float)p_.EarlyDiffusion / 15.0f;
        late_ap_g_ = 0.68f * ((float)p_.LateDiffusion / 15.0f);
        disable_late_ = p_.DisableLateField != 0;

        size_t ref_d = (size_t)((double)p_.ReflectionsDelay * rate / 1000.0 + 0.5);
        size_t rev_d = (size_t)((double)(p_.ReflectionsDelay + p_.ReverbDelay) * rate / 1000.0 + 0.5);
        size_t pre_cap = pre_[0].mask ? pre_[0].mask : 1;
        late_delay_ = rev_d < pre_cap ? rev_d : pre_cap;
        size_t out_cap = out_d_[0].mask ? out_d_[0].mask : 1;
        size_t rd = (size_t)((double)p_.RearDelay * rate / 1000.0 + 0.5);
        size_t sd = (size_t)((double)p_.SideDelay * rate / 1000.0 + 0.5);
        rear_delay_ = rd < out_cap ? rd : out_cap;
        side_delay_ = sd < out_cap ? sd : out_cap;

        for (int s = 0; s < 2; s++) {
            float pos = (float)(s == 0 ? p_.PositionLeft : p_.PositionRight) / 30.0f;
            float pm = (float)(s == 0 ? p_.PositionMatrixLeft : p_.PositionMatrixRight) / 30.0f;
            float pos_ms = pos * 8.0f;
            float spread = 0.4f + 0.6f * pm;
            for (int k = 0; k < 4; k++) {
                size_t td = ref_d + (size_t)((double)(pos_ms + er_base_ms[k] * spread) * rate / 1000.0 + 0.5);
                er_tap_[s][k] = td < pre_cap ? td : pre_cap;
            }
            float er_base = mix * room_gain * ref_gain * 0.25f * (1.2f - 0.7f * pos);
            float cross = 0.45f * pm;
            er_self_[s] = er_base * (1.0f - cross);
            er_cross_[s] = er_base * cross;
            late_in_gain_[s] = 0.6f + 0.4f * pos;
            rf_[s].set_high(p_.RoomFilterFreq, p_.RoomFilterHF, rate);
            low_eq_[s].set_low(50.0f + 50.0f * (float)p_.LowEQCutoff, (float)((int)p_.LowEQGain - 8), rate);
            high_eq_[s].set_high(1000.0f + 500.0f * (float)p_.HighEQCutoff, (float)((int)p_.HighEQGain - 8), rate);
        }
    }
public:
    explicit Reverb(const GUID &clsid) : XapoBase(clsid, "AudioReverb", XAPO_FLAG_FRAMERATE_MUST_MATCH)
    {
        memset(&p_, 0, sizeof p_);   /* XAUDIO2FX_REVERB_DEFAULT_* */
        p_.WetDryMix = 100.0f; p_.ReflectionsDelay = 5; p_.ReverbDelay = 5; p_.RearDelay = 5; p_.SideDelay = 5; p_.PositionLeft = 6;
        p_.PositionRight = 6; p_.PositionMatrixLeft = 27; p_.PositionMatrixRight = 27; p_.EarlyDiffusion = 8; p_.LateDiffusion = 8;
        p_.LowEQGain = 8; p_.LowEQCutoff = 4; p_.HighEQGain = 8; p_.HighEQCutoff = 4; p_.RoomFilterFreq = 5000.0f; p_.RoomFilterMain = 0.0f;
        p_.RoomFilterHF = 0.0f; p_.ReflectionsGain = 0.0f; p_.ReverbGain = 0.0f; p_.DecayTime = 1.0f; p_.Density = 100.0f; p_.RoomSize = 100.0f;
        pending_ = p_;
    }
    __attribute__((noinline)) ~Reverb() = default;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (__builtin_expect(!out || !probe_w(out, sizeof(*out)) || !wr_ptr(out, nullptr), 0)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g;
        if (__builtin_expect(!piid || !fx_probe_r(piid, sizeof(GUID)) || !fx_peek_guid(&g, piid), 0)) return E_POINTER;
        if (g == IID_IXAPOParameters) {
            auto *p = XapoParams<Reverb>::create(this);
            if (!p) return E_OUTOFMEMORY;
            if (__builtin_expect(!wr_ptr(out, static_cast<IXAPOParameters *>(p)), 0)) { com_release_cold(p); return E_POINTER; }
            return S_OK;
        }
        if (g == IID_IUnknown || g == IID_IXAPO) {
            AddRef();
            if (__builtin_expect(!wr_ptr(out, static_cast<IXAPO *>(this)), 0)) { com_release_cold(this); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    bool WINAPI __attribute__((noinline)) locked()
    {
        {
            FxLockHold l(lock_);
            p_ = pending_;
            __atomic_store_n(&dirty_, false, __ATOMIC_RELEASE);
        }
        static const int lens[8] = { 1116, 1188, 1277, 1356, 1422, 1491, 1557, 1617 };
        static const int aps[4] = { 556, 441, 341, 225 };
        static const int eaps[2] = { 211, 251 };
        float rate = rate_ ? clampf((float)rate_, 1000.0f, 384000.0f) : 44100.0f;
        float scale = rate / 44100.0f;
        size_t pre_max = (size_t)(rate * 0.45f) + 8;   /* 300ms ReflectionsDelay + 85ms ReverbDelay + early taps */
        size_t out_max = (size_t)(rate * 0.006f) + 4;  /* 5ms RearDelay / SideDelay */
        for (int s = 0; s < 2; s++) {
            if (!pre_[s].alloc(pre_max) ||
                !early_ap_[s].alloc((size_t)(eaps[s] * scale) + 1) ||
                !out_d_[s].alloc(out_max))
                return false;
            for (int k = 0; k < 8; k++) if (!comb_[s][k].alloc((size_t)((lens[k] + s * 23) * scale) + 1)) return false;
            for (int k = 0; k < 4; k++) if (!ap_[s][k].alloc((size_t)((aps[k] + s * 23) * scale) + 1)) return false;
            rf_[s].z = low_eq_[s].z = high_eq_[s].z = 0.0f;
        }
        tune();
        return true;
    }
    WINAPI __attribute__((noinline, cold)) void sync_params_slow()
    {
        /* never wait for the app on the RT audio thread: a busy lock keeps the last parameters */
        bool got = false;
        {
            tt::NoStop ns;
            if (lock_.try_lock()) {
                p_ = pending_;
                __atomic_store_n(&dirty_, false, __ATOMIC_RELEASE);
                lock_.unlock();
                got = true;
            }
        }
        if (got) tune();
    }
    void WINAPI TT_NOSP Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (!in || !out || !this->locked_) return;
        if (!probe_r(in, sizeof(*in)) || !probe_w(out, sizeof(*out))) return;
        XAPO_PROCESS_BUFFER_PARAMETERS in_s = *in;
        XAPO_PROCESS_BUFFER_PARAMETERS out_s = *out;
        const bool valid_in = (in_s.BufferFlags == 1 /* XAPO_BUFFER_VALID */);
        if (!out_s.pBuffer || (valid_in && !in_s.pBuffer)) return;
        UINT32 n = in_s.ValidFrameCount, ich = in_ch_, och = out_ch_;
        uint64_t ib64 = (uint64_t)n * (uint64_t)ich * sizeof(float);
        uint64_t ob64 = (uint64_t)n * (uint64_t)och * sizeof(float);
        if (ib64 > SIZE_MAX || ob64 > SIZE_MAX) return;
        if (valid_in && ib64 && !probe_r(in_s.pBuffer, (size_t)ib64)) return;
        if (ob64 && !probe_w(out_s.pBuffer, (size_t)ob64)) return;
        if (__builtin_expect(__atomic_load_n(&dirty_, __ATOMIC_ACQUIRE), 0)) sync_params_slow();
        const float *s = valid_in ? (const float *)in_s.pBuffer : nullptr;
        float *o = (float *)out_s.pBuffer;
        if (!fx_poke_u32(&out->ValidFrameCount, n) ||
            !fx_poke_u32((UINT32 *)&out->BufferFlags, enabled ? 1u /* XAPO_BUFFER_VALID */ : (UINT32)in_s.BufferFlags))
            return;
        /* a program may call this itself: its samples are copied in and out without the lock */
        if (n) render_buf(s, o, n, ich, och, enabled);
    }
    void WINAPI __attribute__((noinline)) render_buf(const float *s, float *o, UINT32 n, UINT32 ich, UINT32 och, BOOL enabled)
    {
        UINT32 step = FX_CHUNK / (ich > och ? ich : och);
        float si[FX_CHUNK], so[FX_CHUNK];
        for (UINT32 k = 0; k < n; ) {
            UINT32 m = n - k < step ? n - k : step;
            if (s) { copy_floats(si, s, (size_t)m * ich); s += (size_t)m * ich; }
            else zero_floats(si, (size_t)m * ich);
            if (!render(si, so, m, ich, och, enabled)) return;
            copy_floats(o, so, (size_t)m * och);
            k += m;
            o += (size_t)m * och;
        }
    }
    inline __attribute__((always_inline)) bool render(const float *s, float *o, UINT32 n, UINT32 in_ch, UINT32 out_ch, BOOL enabled)
    {
        if (!locked_ || !comb_[0][0].p) return false;
        static const float er_w[4] = { 0.45f, 0.30f, 0.18f, 0.12f };
        for (UINT32 i = 0; i < n; i++) {
            float x0 = finite_in(s[i * in_ch]);
            float x1 = in_ch > 1 ? finite_in(s[i * in_ch + 1]) : x0;
            if (rf_[0].active) x0 = rf_[0].step(x0);
            if (rf_[1].active) x1 = rf_[1].step(x1);
            pre_[0].p[pre_[0].w] = x0;
            pre_[1].p[pre_[1].w] = x1;

            float er_raw[2];
            for (int side = 0; side < 2; side++) {
                const Ring &pr = pre_[side];
                size_t w = pr.w, m = pr.mask;
                float sum = pr.p[(w - er_tap_[side][0]) & m] * er_w[0]
                          + pr.p[(w - er_tap_[side][1]) & m] * er_w[1]
                          + pr.p[(w - er_tap_[side][2]) & m] * er_w[2]
                          + pr.p[(w - er_tap_[side][3]) & m] * er_w[3];
                if (early_diff_ > 0.0f) {
                    Ring &ea = early_ap_[side];
                    float b = ea.p[(ea.w - ea.len) & ea.mask];
                    float v = sum + b * 0.65f;
                    ea.p[ea.w] = v;
                    ea.w = (ea.w + 1) & ea.mask;
                    float ap_y = b - 0.65f * v;
                    sum = sum * (1.0f - early_diff_) + ap_y * early_diff_;
                }
                er_raw[side] = sum;
            }
            float wet[2] = {
                er_raw[0] * er_self_[0] + er_raw[1] * er_cross_[1],
                er_raw[1] * er_self_[1] + er_raw[0] * er_cross_[0],
            };
            if (!disable_late_) {
                float ld0 = pre_[0].p[(pre_[0].w - late_delay_) & pre_[0].mask] * late_in_gain_[0];
                float ld1 = pre_[1].p[(pre_[1].w - late_delay_) & pre_[1].mask] * late_in_gain_[1];
                float mono = (ld0 + ld1) * 0.5f;
                for (int side = 0; side < 2; side++) {
                    float acc = 0.0f;
                    for (int k = 0; k < 8; k++) {
                        Ring &c = comb_[side][k];
                        float y = c.p[(c.w - c.len) & c.mask];
                        c.store = y * (1.0f - damp_) + c.store * damp_;
                        c.p[c.w] = mono + c.store * fb_[k];
                        c.w = (c.w + 1) & c.mask;
                        acc += y * comb_w_[k & 1];
                    }
                    for (int k = 0; k < 4; k++) {
                        Ring &a = ap_[side][k];
                        float b = a.p[(a.w - a.len) & a.mask];
                        float v = acc + b * late_ap_g_;
                        a.p[a.w] = v;
                        a.w = (a.w + 1) & a.mask;
                        acc = b - late_ap_g_ * v;
                    }
                    if (low_eq_[side].active) acc = low_eq_[side].step(acc);
                    if (high_eq_[side].active) acc = high_eq_[side].step(acc);
                    wet[side] += acc * wet_late_;
                }
            }
            pre_[0].w = (pre_[0].w + 1) & pre_[0].mask;
            pre_[1].w = (pre_[1].w + 1) & pre_[1].mask;

            if (out_ch > 4) {
                out_d_[0].p[out_d_[0].w] = wet[0];
                out_d_[1].p[out_d_[1].w] = wet[1];
                for (UINT32 c = 0; c < out_ch; c++) {
                    float dry = c < in_ch ? s[i * in_ch + c] : 0.0f;
                    if (!enabled) { o[i * out_ch + c] = dry; continue; }
                    size_t dly = (c == 4 || c == 5) ? rear_delay_ : (c == 6 || c == 7) ? side_delay_ : 0;
                    const Ring &od = out_d_[c & 1];
                    o[i * out_ch + c] = (dry_ != 0.0f ? dry * dry_ : 0.0f) + od.p[(od.w - dly) & od.mask];
                }
                out_d_[0].w = (out_d_[0].w + 1) & out_d_[0].mask;
                out_d_[1].w = (out_d_[1].w + 1) & out_d_[1].mask;
            } else {
                for (UINT32 c = 0; c < out_ch; c++) {
                    float dry = c < in_ch ? s[i * in_ch + c] : 0.0f;
                    o[i * out_ch + c] = enabled ? ((dry_ != 0.0f ? dry * dry_ : 0.0f) + wet[c & 1]) : dry;
                }
            }
        }
        for (int side = 0; side < 2; side++) {
            if (!isfinite(rf_[side].z)) rf_[side].z = 0.0f;
            if (!isfinite(low_eq_[side].z)) low_eq_[side].z = 0.0f;
            if (!isfinite(high_eq_[side].z)) high_eq_[side].z = 0.0f;
            for (int k = 0; k < 8; k++) if (!isfinite(comb_[side][k].store)) comb_[side][k].store = 0.0f;
        }
        return true;
    }
    void WINAPI TT_NOSP set_params(const void *p, UINT32 n)
    {
        if (__builtin_expect(!p || n < sizeof(XAUDIO2FX_REVERB_PARAMETERS) - sizeof(BOOL), 0)) return;
        UINT32 cp = n < sizeof(XAUDIO2FX_REVERB_PARAMETERS) ? n : (UINT32)sizeof(XAUDIO2FX_REVERB_PARAMETERS);
        if (__builtin_expect(!fx_probe_r(p, cp), 0)) return;
        BYTE raw[sizeof(XAUDIO2FX_REVERB_PARAMETERS)];
        if (__builtin_expect(!fx_peek_copy(raw, p, cp), 0)) return;
        XAUDIO2FX_REVERB_PARAMETERS v = {};
        if (n == REVERB_PARAMS_28_SIZE) {
            copy_bytes_inline(&v, raw, 10);
            v.SideDelay = 5;   /* XAUDIO2FX_REVERB_DEFAULT_7POINT1_SIDE_DELAY */
            copy_bytes_inline((BYTE *)&v + 11, raw + 10, sizeof(v) - 11);
        } else {
            copy_bytes_inline(&v, raw, cp);
        }
        clamp_params(v);
        FxLockHold l(lock_);
        if (n != REVERB_PARAMS_28_SIZE && cp < sizeof(v))
            copy_bytes_inline((BYTE *)&v + cp, (const BYTE *)&pending_ + cp, sizeof(v) - cp);
        pending_ = v;
        __atomic_store_n(&dirty_, true, __ATOMIC_RELEASE);
        fx_test_hold_if_armed();
    }
    void WINAPI TT_NOSP get_params(void *p, UINT32 n)
    {
        if (__builtin_expect(!p || !n, 0)) return;
        UINT32 cp = n < sizeof(XAUDIO2FX_REVERB_PARAMETERS) ? n : (UINT32)sizeof(XAUDIO2FX_REVERB_PARAMETERS);
        if (__builtin_expect(!probe_w(p, cp), 0)) return;
        XAUDIO2FX_REVERB_PARAMETERS v;
        { FxLockHold l(lock_); v = pending_; }
        if (n == REVERB_PARAMS_28_SIZE) {
            BYTE out28[REVERB_PARAMS_28_SIZE];
            copy_bytes_inline(out28, &v, 10);
            copy_bytes_inline(out28 + 10, (const BYTE *)&v + 11, sizeof(v) - 11);
            fx_poke_copy(p, out28, sizeof(out28));
        } else {
            fx_poke_copy(p, &v, cp);
        }
    }
};

/* ------------------------------------------------------------------ xapofx: FXEQ, FXMasteringLimiter, FXReverb, FXEcho */
/* CreateFX's effects (xapofx1_x and xaudio2_8/2_9): in-place XAPOs on float, the parameters of
 * xapofx.h. Out-of-range parameters are clamped to the documented ranges (the SDK only asserts). */
struct FXEQ_PARAMETERS { float FrequencyCenter0, Gain0, Bandwidth0, FrequencyCenter1, Gain1, Bandwidth1, FrequencyCenter2, Gain2, Bandwidth2,
                         FrequencyCenter3, Gain3, Bandwidth3; };
struct FXMASTERINGLIMITER_PARAMETERS { UINT32 Release, Loudness; };
struct FXREVERB_PARAMETERS { float Diffusion, RoomSize; };
struct FXECHO_PARAMETERS { float WetDryMix, Feedback, Delay; };
struct FXECHO_INITDATA { float MaxDelay; };
TT_GUID(CLSID_FXEQ, 0xF5E01117, 0xD6C4, 0x485A, 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA);
TT_GUID(CLSID_FXMasteringLimiter, 0xC4137916, 0x2BE1, 0x46FD, 0x85, 0x99, 0x44, 0x15, 0x36, 0xF4, 0x98, 0x56);
TT_GUID(CLSID_FXReverb, 0x7D9ACA56, 0xCB68, 0x4807, 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96);
TT_GUID(CLSID_FXEcho, 0x5039D740, 0xF736, 0x449A, 0x84, 0xD3, 0xA5, 0x62, 0x02, 0x55, 0x7B, 0x87);

/* parameters staged under lock_ and pulled via trylock on the RT thread; IXAPOParameters tear-off and in-place processing */
template <class D, class P> class FxXapo : public XapoBase<D> {
protected:
    P pending_, p_;   /* pending_: under lock_; p_: RT-owned copy */
    bool dirty_ = false;
    tt::CallMutex lock_;
public:
    FxXapo(const GUID &clsid, const char *name, const P &def)
        : XapoBase<D>(clsid, name, XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_FRAMERATE_MUST_MATCH | XAPO_FLAG_INPLACE_SUPPORTED), pending_(def), p_(def) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (__builtin_expect(!out || !probe_w(out, sizeof(*out)) || !wr_ptr(out, nullptr), 0)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g;
        if (__builtin_expect(!piid || !fx_probe_r(piid, sizeof(GUID)) || !fx_peek_guid(&g, piid), 0)) return E_POINTER;
        if (g == IID_IXAPOParameters) {
            auto *p = XapoParams<D>::create(static_cast<D *>(this));
            if (!p) return E_OUTOFMEMORY;
            if (__builtin_expect(!wr_ptr(out, static_cast<IXAPOParameters *>(p)), 0)) { com_release_cold(p); return E_POINTER; }
            return S_OK;
        }
        if (g == IID_IUnknown || g == IID_IXAPO) {
            this->AddRef();
            if (__builtin_expect(!wr_ptr(out, static_cast<IXAPO *>(this)), 0)) { com_release_cold(this); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    void WINAPI TT_NOSP set_params(const void *p, UINT32 n)
    {
        if (__builtin_expect(!p || n != sizeof(P) || !fx_probe_r(p, sizeof(P)), 0)) return;
        P v;
        if (__builtin_expect(!fx_peek_copy(&v, p, sizeof v), 0)) return;
        FxLockHold l(lock_);
        static_cast<D *>(this)->clamp(v);
        pending_ = v;
        __atomic_store_n(&dirty_, true, __ATOMIC_RELEASE);
        fx_test_hold_if_armed();
    }
    void WINAPI TT_NOSP get_params(void *p, UINT32 n)
    {
        if (__builtin_expect(!p || n != sizeof(P) || !probe_w(p, sizeof(P)), 0)) return;
        P v;
        { FxLockHold l(lock_); v = pending_; }
        fx_poke_copy(p, &v, sizeof v);
    }
    bool idle() { return false; }   /* the effect leaves the samples as they are */
    bool WINAPI __attribute__((noinline)) locked()
    {
        {
            FxLockHold l(lock_);
            p_ = pending_;
            __atomic_store_n(&dirty_, false, __ATOMIC_RELEASE);
        }
        if (!static_cast<D *>(this)->reset_state()) return false;
        static_cast<D *>(this)->tune();
        return true;
    }
    WINAPI __attribute__((noinline, cold)) void sync_params_slow()
    {
        /* never wait for the app on the RT audio thread: a busy lock keeps the last parameters */
        bool got = false;
        {
            tt::NoStop ns;
            if (lock_.try_lock()) {
                p_ = pending_;
                __atomic_store_n(&dirty_, false, __ATOMIC_RELEASE);
                lock_.unlock();
                got = true;
            }
        }
        if (got) static_cast<D *>(this)->tune();
    }
    void WINAPI TT_NOSP Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (!in || !out || !this->locked_) return;
        if (!probe_r(in, sizeof(*in)) || !probe_w(out, sizeof(*out))) return;
        XAPO_PROCESS_BUFFER_PARAMETERS in_s = *in;
        XAPO_PROCESS_BUFFER_PARAMETERS out_s = *out;
        const bool valid_in = (in_s.BufferFlags == 1 /* XAPO_BUFFER_VALID */);
        if (!out_s.pBuffer || (valid_in && !in_s.pBuffer)) return;
        UINT32 n = in_s.ValidFrameCount, ch = this->in_ch_;
        uint64_t bytes64 = (uint64_t)n * (uint64_t)ch * sizeof(float);
        if (bytes64 > SIZE_MAX) return;
        size_t bytes = (size_t)bytes64;
        if (bytes) {
            if (valid_in && !probe_r(in_s.pBuffer, bytes)) return;
            if (!probe_w(out_s.pBuffer, bytes)) return;
            if (valid_in) {
                if (out_s.pBuffer != in_s.pBuffer)
                    copy_floats((float *)out_s.pBuffer, (const float *)in_s.pBuffer, (size_t)n * ch);
            } else {
                zero_floats((float *)out_s.pBuffer, (size_t)n * ch);
            }
        }
        if (!fx_poke_u32(&out->ValidFrameCount, n)) return;
        if (__builtin_expect(__atomic_load_n(&dirty_, __ATOMIC_ACQUIRE), 0)) sync_params_slow();
        if (!enabled || static_cast<D *>(this)->idle()) {
            fx_poke_u32((UINT32 *)&out->BufferFlags, (UINT32)in_s.BufferFlags);
            return;
        }
        if (!fx_poke_u32((UINT32 *)&out->BufferFlags, 1u /* XAPO_BUFFER_VALID */)) return;
        /* a program may call this itself: its samples are copied in and out on the stack */
        float x[FX_CHUNK], *o = (float *)out_s.pBuffer;
        for (UINT32 k = 0, step = FX_CHUNK / ch; k < n; ) {
            UINT32 m = n - k < step ? n - k : step;
            copy_floats(x, o, (size_t)m * ch);
            static_cast<D *>(this)->run(x, m, ch, valid_in);
            copy_floats(o, x, (size_t)m * ch);
            k += m;
            o += (size_t)m * ch;
        }
    }
};

class FXEq final : public FxXapo<FXEq, FXEQ_PARAMETERS> {
    struct Band { float b0 = 1, b1 = 0, b2 = 0, a1 = 0, a2 = 0; float z1[XAUDIO2_MAX_AUDIO_CHANNELS] = {}, z2[XAUDIO2_MAX_AUDIO_CHANNELS] = {}; } band_[4];
public:
    explicit FXEq(const GUID &c) : FxXapo(c, "FXEQ", { 100, 1, 1, 800, 1, 1, 2000, 1, 1, 10000, 1, 1 }) {}
    void clamp(FXEQ_PARAMETERS &p) const
    {
        float *f = &p.FrequencyCenter0;
        for (int b = 0; b < 4; b++) { f[3 * b] = clampf(f[3 * b], 20, 20000); f[3 * b + 1] = clampf(f[3 * b + 1], 0.126f, 7.94f); f[3 * b + 2] = clampf(f[3 * b + 2], 0.1f, 2.0f); }
    }
    static bool flat(const Band &b) { return b.b0 == 1 && b.b1 == b.a1 && b.b2 == b.a2; }   /* unity gain */
    bool idle() const
    {
        for (const Band &b : band_) if (!flat(b)) return false;
        return true;
    }
    bool reset_state() { for (Band &b : band_) { memset(b.z1, 0, sizeof(b.z1)); memset(b.z2, 0, sizeof(b.z2)); } return true; }
    void tune()   /* peaking filters: gain (linear), bandwidth in octaves */
    {
        const float *f = &p_.FrequencyCenter0;
        float rate = rate_ ? (float)rate_ : 48000.0f;
        for (int k = 0; k < 4; k++) {
            float fc = clampf(f[3 * k], 20, rate * 0.45f), A = sqrtf(f[3 * k + 1]), w = 2 * 3.14159265f * fc / rate, s = sinf(w);
            float alpha = s * sinhf(logf(2.0f) / 2 * f[3 * k + 2] * w / s), a0 = 1 + alpha / A;
            Band &b = band_[k];
            b.b0 = (1 + alpha * A) / a0; b.b1 = -2 * cosf(w) / a0; b.b2 = (1 - alpha * A) / a0; b.a1 = b.b1; b.a2 = (1 - alpha / A) / a0;
        }
    }
    void WINAPI TT_NOSP __attribute__((noinline)) run(float *x, UINT32 n, UINT32 ch, bool)
    {
        for (Band &b : band_) {
            if (flat(b)) continue;
            float *z1p = b.z1, *z2p = b.z2;
            UINT32 lim = ch < XAUDIO2_MAX_AUDIO_CHANNELS ? ch : XAUDIO2_MAX_AUDIO_CHANNELS;
            for (UINT32 c = 0; c < lim; c++) {
                float z1 = z1p[c], z2 = z2p[c];
                for (UINT32 i = 0; i < n; i++) {
                    float v = x[i * ch + c], y = b.b0 * v + z1;
                    z1 = b.b1 * v - b.a1 * y + z2;
                    z2 = b.b2 * v - b.a2 * y;
                    x[i * ch + c] = y;
                }
                if (!isfinite(z1) || !isfinite(z2)) { z1 = 0.0f; z2 = 0.0f; }
                z1p[c] = z1; z2p[c] = z2;
            }
        }
    }
};

class FXEcho final : public FxXapo<FXEcho, FXECHO_PARAMETERS> {
    float *line_ = nullptr;
    size_t line_cap_ = 0;
    size_t pos_ = 0, len_ = 1;
    float max_delay_ = 2000;   /* ms, FXECHO_INITDATA */
public:
    explicit FXEcho(const GUID &c) : FxXapo(c, "FXEcho", { 0.5f, 0.5f, 500 }) {}
    ~FXEcho() { free(line_); }
    HRESULT WINAPI TT_NOSP Initialize(const void *data, UINT32 size) override
    {
        if (!data) return S_OK;
        if (size != sizeof(FXECHO_INITDATA)) return E_INVALIDARG;
        if (!fx_probe_r(data, sizeof(FXECHO_INITDATA))) return E_POINTER;
        FXECHO_INITDATA init_d;
        if (!fx_peek_copy(&init_d, data, sizeof(init_d))) return E_POINTER;
        float m = init_d.MaxDelay;
        if (!(m >= 1 && m <= 2000)) return E_INVALIDARG;
        FxLockHold l(lock_);
        max_delay_ = m;
        clamp(pending_);
        __atomic_store_n(&dirty_, true, __ATOMIC_RELEASE);
        return S_OK;
    }
    void clamp(FXECHO_PARAMETERS &p) const { p.WetDryMix = clampf(p.WetDryMix, 0, 1); p.Feedback = clampf(p.Feedback, 0, 1); p.Delay = clampf(p.Delay, 1, max_delay_); }
    bool reset_state()
    {
        size_t new_len = (size_t)((double)(rate_ ? rate_ : 48000) * max_delay_ / 1000.0) + 2;
        size_t need = 0;
        if (!tt::checked_mul(new_len, (size_t)in_ch_, &need) || !need) return false;
        if (need != line_cap_) {
            float *q = (float *)calloc(need, sizeof(float));
            if (!q) return false;
            free(line_);
            line_ = q;
            line_cap_ = need;
        } else if (line_) {
            memset(line_, 0, need * sizeof(float));
        }
        len_ = new_len;
        pos_ = 0;
        return true;
    }
    void tune() {}
    void WINAPI TT_NOSP __attribute__((noinline)) run(float *x, UINT32 n, UINT32 ch, bool)
    {
        size_t need = 0;
        if (!line_ || !tt::checked_mul(len_, (size_t)ch, &need) || line_cap_ < need) return;
        float *lp = line_;
        size_t d = (size_t)(p_.Delay * (rate_ ? rate_ : 48000) / 1000 + 0.5f);
        if (d < 1) d = 1;
        if (d >= len_) d = len_ - 1;
        float wet = p_.WetDryMix, fb = p_.Feedback;
        for (UINT32 i = 0; i < n; i++) {
            size_t rd = (pos_ + len_ - d) % len_;
            for (UINT32 c = 0; c < ch; c++) {
                float v = x[i * ch + c], e = lp[rd * ch + c];
                float nxt = finite_in(v) + fb * e;
                lp[pos_ * ch + c] = isfinite(nxt) ? nxt : 0.0f;
                x[i * ch + c] = v * (1 - wet) + e * wet;
            }
            if (++pos_ == len_) pos_ = 0;
        }
    }
};

/* a peak limiter: the loudness gain, then an instant attack keeps every sample below -0.1 dBFS; the
 * gain recovers with the release time (Release in units of 10 ms) */
class FXLimiter final : public FxXapo<FXLimiter, FXMASTERINGLIMITER_PARAMETERS> {
    float gr_ = 1, rel_ = 0.999f, gain_ = 1;
public:
    explicit FXLimiter(const GUID &c) : FxXapo(c, "FXMasteringLimiter", { 6, 1000 }) {}
    void clamp(FXMASTERINGLIMITER_PARAMETERS &p) const
    {
        p.Release = p.Release < 1 ? 1 : p.Release > 20 ? 20 : p.Release;
        p.Loudness = p.Loudness < 1 ? 1 : p.Loudness > 1800 ? 1800 : p.Loudness;
    }
    bool reset_state() { gr_ = 1; return true; }
    void tune()
    {
        gain_ = p_.Loudness / 1000.0f;
        rel_ = expf(-1.0f / (p_.Release * 0.01f * (rate_ ? rate_ : 48000)));
    }
    void WINAPI TT_NOSP __attribute__((noinline)) run(float *x, UINT32 n, UINT32 ch, bool)
    {
        const float ceiling = 0.98855f;   /* -0.1 dBFS */
        for (UINT32 i = 0; i < n; i++) {
            float peak = 0;
            for (UINT32 c = 0; c < ch; c++) { float a = fabsf(x[i * ch + c] * gain_); if (a > peak) peak = a; }
            float want = peak > ceiling ? ceiling / peak : 1.0f;
            gr_ = want < gr_ ? want : want - (want - gr_) * rel_;
            for (UINT32 c = 0; c < ch; c++) x[i * ch + c] *= gain_ * gr_;
        }
        if (!isfinite(gr_)) gr_ = 1.0f;
    }
};

/* a small reverberator: 4 damped combs into 2 all-passes per channel; the room size sets the decay,
 * the diffusion the all-pass gain; the reverb adds to the dry signal */
class FXReverbFx final : public FxXapo<FXReverbFx, FXREVERB_PARAMETERS> {
    struct Line {
        float *d = nullptr;
        size_t len = 0, i = 0;
        float lp = 0;
        Line() = default;
        ~Line() { free(d); }
        Line(const Line &) = delete;
        Line &operator=(const Line &) = delete;
        bool alloc(size_t n)
        {
            if (n != len) {
                float *q = (float *)calloc(n, sizeof(float));
                if (!q) return false;
                free(d);
                d = q;
                len = n;
            } else if (d) {
                memset(d, 0, n * sizeof(float));
            }
            i = 0; lp = 0;
            return true;
        }
    };
    Line comb_[4 * XAUDIO2_MAX_AUDIO_CHANNELS], ap_[2 * XAUDIO2_MAX_AUDIO_CHANNELS];   /* 4 / 2 per channel */
    UINT32 alloc_ch_ = 0;
    float fb_[4] = {}, apg_ = 0.5f;
public:
    explicit FXReverbFx(const GUID &c) : FxXapo(c, "FXReverb", { 0.9f, 0.6f }) {}
    __attribute__((noinline)) ~FXReverbFx() = default;
    void clamp(FXREVERB_PARAMETERS &p) const { p.Diffusion = clampf(p.Diffusion, 0, 1); p.RoomSize = clampf(p.RoomSize, 0.0001f, 1); }
    bool reset_state()
    {
        static const unsigned cl[4] = { 1557, 1617, 1491, 1422 }, al[2] = { 225, 556 };
        double sc = (double)(rate_ ? rate_ : 48000) / 44100.0;
        if (in_ch_ > XAUDIO2_MAX_AUDIO_CHANNELS) return false;
        for (UINT32 c = 0; c < in_ch_; c++) {
            for (int k = 0; k < 4; k++) if (!comb_[c * 4 + k].alloc((size_t)((cl[k] + 23 * (c & 1)) * sc) + 1)) return false;
            for (int k = 0; k < 2; k++) if (!ap_[c * 2 + k].alloc((size_t)((al[k] + 23 * (c & 1)) * sc) + 1)) return false;
        }
        alloc_ch_ = in_ch_;
        return true;
    }
    void tune()
    {
        float rt = 0.1f + 3.9f * p_.RoomSize, rate = (float)(rate_ ? rate_ : 48000);
        for (int k = 0; k < 4 && alloc_ch_ > 0; k++) fb_[k] = powf(10.0f, -3.0f * comb_[k].len / (rt * rate));
        apg_ = 0.2f + 0.5f * p_.Diffusion;
    }
    void WINAPI TT_NOSP __attribute__((noinline)) run(float *x, UINT32 n, UINT32 ch, bool)
    {
        if (alloc_ch_ < ch) return;
        Line *cp = comb_, *ap = ap_;
        for (UINT32 i = 0; i < n; i++)
            for (UINT32 c = 0; c < ch; c++) {
                float v = x[i * ch + c], sv = finite_in(v), acc = 0;
                for (int k = 0; k < 4; k++) {
                    Line &l = cp[c * 4 + k];
                    float *ld = l.d;
                    float y = ld[l.i];
                    l.lp = y * 0.8f + l.lp * 0.2f;
                    ld[l.i] = sv + l.lp * fb_[k];
                    if (++l.i == l.len) l.i = 0;
                    acc += y;
                }
                acc *= 0.25f;
                for (int k = 0; k < 2; k++) {
                    Line &a = ap[c * 2 + k];
                    float *ad = a.d;
                    float b = ad[a.i];
                    ad[a.i] = acc + apg_ * b;
                    acc = b - apg_ * (acc + apg_ * b);
                    if (++a.i == a.len) a.i = 0;
                }
                x[i * ch + c] = v + acc;
            }
        for (UINT32 c = 0; c < ch; c++)
            for (int k = 0; k < 4; k++)
                if (!isfinite(cp[c * 4 + k].lp)) cp[c * 4 + k].lp = 0.0f;
    }
};

TT_GUID(CLSID_AudioVolumeMeter_29, 0x4FC3B166, 0x972A, 0x40CF, 0xBC, 0x37, 0x7D, 0xB0, 0x3D, 0xB2, 0xFB, 0xA3);
TT_GUID(CLSID_AudioReverb_29, 0xC2633B16, 0x471B, 0x4498, 0xB8, 0xC5, 0x4F, 0x09, 0x59, 0xE2, 0xEC, 0x09);


} // namespace tt_xa2

/* ------------------------------------------------------------------ X3DAudio */

namespace {
struct X3DVEC { float x, y, z; };
struct X3DAUDIO_CONE { float InnerAngle, OuterAngle, InnerVolume, OuterVolume, InnerLPF, OuterLPF, InnerReverb, OuterReverb; };
struct X3DAUDIO_DISTANCE_CURVE_POINT { float Distance, DSPSetting; };
struct X3DAUDIO_DISTANCE_CURVE { X3DAUDIO_DISTANCE_CURVE_POINT *pPoints; UINT32 PointCount; };
struct X3DAUDIO_LISTENER { X3DVEC OrientFront, OrientTop, Position, Velocity; X3DAUDIO_CONE *pCone; };
struct X3DAUDIO_EMITTER {
    X3DAUDIO_CONE *pCone; X3DVEC OrientFront, OrientTop, Position, Velocity;
    float InnerRadius, InnerRadiusAngle; UINT32 ChannelCount; float ChannelRadius; float *pChannelAzimuths;
    X3DAUDIO_DISTANCE_CURVE *pVolumeCurve, *pLFECurve, *pLPFDirectCurve, *pLPFReverbCurve, *pReverbCurve;
    float CurveDistanceScaler, DopplerScaler;
};
struct X3DAUDIO_DSP_SETTINGS {
    float *pMatrixCoefficients, *pDelayTimes; UINT32 SrcChannelCount, DstChannelCount;
    float LPFDirectCoefficient, LPFReverbCoefficient, ReverbLevel, DopplerFactor, EmitterToListenerAngle, EmitterToListenerDistance,
        EmitterVelocityComponent, ListenerVelocityComponent;
};
/* the 20-byte X3DAUDIO_HANDLE */
struct X3DHandle { UINT32 mask; float speed_of_sound; UINT32 channels; float reserved[2]; };
static_assert(sizeof(X3DHandle) == 20);
enum : UINT32 { X3D_MATRIX = 1, X3D_DELAY = 2, X3D_LPF_DIRECT = 4, X3D_LPF_REVERB = 8, X3D_REVERB = 0x10, X3D_DOPPLER = 0x20,
                X3D_EMITTER_ANGLE = 0x40, X3D_ZEROCENTER = 0x10000, X3D_REDIRECT_TO_LFE = 0x20000 };
constexpr float X3D_PI = 3.14159265358979f;

/* libm's sqrtf, sinf, cosf, atan2f and acosf are SysV calls per emitter, channel and frame (H9A-11). Inline: SSE square roots,
 * double polynomials (error < 1e-11 before the rounding to float) */
float sqrt_(float v) { return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(v))); }
double sqrtd(double v) { return _mm_cvtsd_f64(_mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd(v))); }
WINAPI __attribute__((noinline, cold)) void sincos_slow(float x, float *s, float *c) { *s = sinf(x); *c = cosf(x); }
WINAPI TT_NOSP void sincos_(float x, float *s, float *c)
{
    double q = x * 0.63661977236758134, aq = q < 0 ? -q : q;   /* quadrants: x / (pi / 2) */
    if (__builtin_expect(!(aq < 1e9), 0)) { sincos_slow(x, s, c); return; }   /* NaN, infinities, no audio angle */
    int k = (int)(q + (q < 0 ? -0.5 : 0.5));
    double r = (x - k * 1.5707963267948966) - k * 6.123233995736766e-17, r2 = r * r;
    double sn = r * (1 + r2 * (-1.0 / 6 + r2 * (1.0 / 120 + r2 * (-1.0 / 5040 + r2 * (1.0 / 362880 + r2 * (-1.0 / 39916800))))));
    double cs = 1 + r2 * (-0.5 + r2 * (1.0 / 24 + r2 * (-1.0 / 720 + r2 * (1.0 / 40320 + r2 * (-1.0 / 3628800 + r2 * (1.0 / 479001600))))));
    double sv[4] = { sn, cs, -sn, -cs };
    *s = (float)sv[k & 3];
    *c = (float)sv[(k + 1) & 3];
}
/* atan of t >= 0: two halvings (atan t = 2 atan(t / (1 + sqrt(1 + t^2)))) leave t <= tan(pi/16) for the series */
inline double atan_pos(double t)
{
    bool inv = t > 1;
    if (inv) t = 1 / t;
    t = t / (1 + sqrtd(1 + t * t));
    t = t / (1 + sqrtd(1 + t * t));
    double t2 = t * t;
    double a = 4 * t * (1 + t2 * (-1.0 / 3 + t2 * (1.0 / 5 + t2 * (-1.0 / 7 + t2 * (1.0 / 9 + t2 * (-1.0 / 11 + t2 * (1.0 / 13 + t2 * (-1.0 / 15))))))));
    return inv ? 1.5707963267948966 - a : a;
}
/* atan2 with C's signs (atan2(+-0, -0) = +-pi) */
WINAPI TT_NOSP float atan2_(double y, double x)
{
    double ay = y < 0 ? -y : y, ax = x < 0 ? -x : x;
    double a = ax == ay ? (ax == 0 ? 0 : 0.7853981633974483) : atan_pos(ay / ax);   /* (inf, inf): pi/4 */
    if (__builtin_signbit(x)) a = 3.141592653589793 - a;
    return (float)(__builtin_signbit(y) ? -a : a);
}
float acos_(float x) { return atan2_(sqrtd((1.0 - x) * (1.0 + x)), x); }   /* x in [-1, 1] */
float clamp(float v, float lo, float hi) { return !(v < hi) ? hi : v < lo ? lo : v; }   /* NaN: hi, as fmaxf(lo, fminf(hi, v)) */

X3DVEC sub(X3DVEC a, X3DVEC b) { return { a.x - b.x, a.y - b.y, a.z - b.z }; }
float dot(X3DVEC a, X3DVEC b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
X3DVEC cross(X3DVEC a, X3DVEC b) { return { a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x }; }
float len(X3DVEC a) { return sqrt_(dot(a, a)); }
X3DVEC scale(X3DVEC a, float s) { return { a.x * s, a.y * s, a.z * s }; }
X3DVEC norm(X3DVEC a) { float l = len(a); return l > 1e-7f ? scale(a, 1.0f / l) : X3DVEC{ 0, 0, 0 }; }

/* piecewise linear in distance / scaler; the default volume curve is the inverse law */
WINAPI TT_NOSP float curve_pts(const X3DAUDIO_DISTANCE_CURVE_POINT *p, UINT32 n, float nd)
{
    if (!p || !n) return 1.0f;
    if (nd <= p[0].Distance) return p[0].DSPSetting;
    for (UINT32 i = 1; i < n; i++)
        if (nd <= p[i].Distance) {
            float span = p[i].Distance - p[i - 1].Distance;
            if (span <= 0.0f) return p[i].DSPSetting;
            float t = (nd - p[i - 1].Distance) / span;
            return p[i - 1].DSPSetting + t * (p[i].DSPSetting - p[i - 1].DSPSetting);
        }
    return p[n - 1].DSPSetting;
}
/* inner/outer cone interpolation by the angle off the cone's front */
float cone_value(const X3DAUDIO_CONE *c, float angle, float inner, float outer)
{
    float ia = c->InnerAngle * 0.5f, oa = c->OuterAngle * 0.5f;
    if (angle <= ia) return inner;
    if (angle >= oa || oa <= ia) return outer;
    return inner + (outer - inner) * (angle - ia) / (oa - ia);
}
/* speaker azimuths (radians, clockwise from the front) of a channel mask, in channel order */
UINT32 speakers(UINT32 mask, float *az, bool *lfe)
{
    static const float pos[18] = { -X3D_PI / 4, X3D_PI / 4, 0, 0, -3 * X3D_PI / 4, 3 * X3D_PI / 4, -X3D_PI / 8, X3D_PI / 8, X3D_PI,
                                   -X3D_PI / 2, X3D_PI / 2, 0, -X3D_PI / 4, 0, X3D_PI / 4, -3 * X3D_PI / 4, X3D_PI, 3 * X3D_PI / 4 };
    UINT32 n = 0;
    for (int b = 0; b < 18; b++) if (mask & (1u << b)) { az[n] = pos[b]; lfe[n] = b == 3; n++; }
    return n;
}
float wrap(float a) { while (a > X3D_PI) a -= 2 * X3D_PI; while (a < -X3D_PI) a += 2 * X3D_PI; return a; }
/* constant-power pan between the two speakers around azimuth a */
void pan(float a, const float *az, const bool *skip, UINT32 n, float gain, float *out)
{
    int best_l = -1, best_r = -1;
    float dl = 10, dr = 10;
    for (UINT32 i = 0; i < n; i++) {
        if (skip[i]) continue;
        float d = wrap(az[i] - a);   /* > 0: speaker clockwise of the source */
        if (d >= 0 && d < dr) { dr = d; best_r = (int)i; }
        if (d <= 0 && -d < dl) { dl = -d; best_l = (int)i; }
    }
    if (best_l < 0 && best_r < 0) return;
    if (best_l < 0 || best_r < 0 || best_l == best_r) { out[best_l >= 0 ? best_l : best_r] += gain; return; }
    float span = dl + dr, t = span > 0 ? dl / span : 0.5f, s, c;
    sincos_(t * X3D_PI / 2, &s, &c);
    out[best_l] += gain * c;
    out[best_r] += gain * s;
}
} // namespace

static CDECL TT_NOSP HRESULT tt_X3DAudioInitialize(UINT32 mask, float speed, BYTE *handle)
{
    if (__builtin_expect(!handle || !probe_w(handle, sizeof(X3DHandle)) || !(speed >= 0.000001f), 0)) return E_INVALIDARG;   /* FLT_MIN and up */
    UINT32 m = mask & 0x3FFFFu, n = 0;
    for (; m; m &= m - 1) n++;
    if (__builtin_expect(!n, 0)) return E_INVALIDARG;
    X3DHandle h = { mask, speed, n, { 0, 0 } };
    return fx_poke_copy(handle, &h, sizeof h) ? S_OK : E_INVALIDARG;
}

static WINAPI TT_NOSP __attribute__((noinline)) bool x3d_eval_guest_curve(const X3DAUDIO_DISTANCE_CURVE *c, float nd, float *out)
{
    if (!c) return false;
    X3DAUDIO_DISTANCE_CURVE snap = {};
    if (!fx_peek_copy(&snap, c, sizeof(snap))) return false;
    size_t bytes = 0;
    if (!snap.pPoints || !snap.PointCount ||
        !tt::checked_mul((size_t)snap.PointCount, sizeof(X3DAUDIO_DISTANCE_CURVE_POINT), &bytes) ||
        !fx_probe_r(snap.pPoints, bytes))
        return false;
    X3DAUDIO_DISTANCE_CURVE_POINT pts[32], prev = {};
    for (size_t base = 0; base < (size_t)snap.PointCount; ) {
        UINT32 m = (size_t)snap.PointCount - base < 32u ? (UINT32)((size_t)snap.PointCount - base) : 32u;
        if (!fx_peek_copy(pts, snap.pPoints + base, (size_t)m * sizeof(pts[0]))) return false;
        UINT32 start = 0;
        if (base == 0) {
            if (nd <= pts[0].Distance) { *out = pts[0].DSPSetting; return true; }
            prev = pts[0];
            start = 1;
        }
        for (UINT32 j = start; j < m; j++) {
            if (nd <= pts[j].Distance) {
                float span = pts[j].Distance - prev.Distance;
                if (span <= 0.0f) { *out = pts[j].DSPSetting; return true; }
                float t = (nd - prev.Distance) / span;
                *out = prev.DSPSetting + t * (pts[j].DSPSetting - prev.DSPSetting);
                return true;
            }
            prev = pts[j];
        }
        base += m;
    }
    *out = prev.DSPSetting;
    return true;
}

static WINAPI __attribute__((noinline)) void x3d_calculate_body(const BYTE *handle, const X3DAUDIO_LISTENER *l, const X3DAUDIO_EMITTER *e, UINT32 flags, X3DAUDIO_DSP_SETTINGS *dsp)
{
    if (__builtin_expect(!fx_probe_r(handle, sizeof(X3DHandle)) || !fx_probe_r(l, sizeof(*l)) ||
                         !fx_probe_r(e, sizeof(*e)) || !probe_w(dsp, sizeof(*dsp)), 0)) return;
    X3DHandle h;
    X3DAUDIO_LISTENER ls;
    X3DAUDIO_EMITTER es;
    X3DAUDIO_DSP_SETTINGS ds;
    if (__builtin_expect(!fx_peek_copy(&h, handle, sizeof(h)) || !fx_peek_copy(&ls, l, sizeof(ls)) ||
                         !fx_peek_copy(&es, e, sizeof(es)) || !fx_peek_copy(&ds, dsp, sizeof(ds)), 0)) return;
    const UINT32 dst_ch = ds.DstChannelCount;
    float *const mat = ds.pMatrixCoefficients;
    float *const delays = ds.pDelayTimes;
    X3DVEC front = norm(ls.OrientFront), top = norm(ls.OrientTop), right = cross(top, front);   /* left-handed */
    X3DVEC d = sub(es.Position, ls.Position);
    float dist = len(d), scaler = es.CurveDistanceScaler > 0 ? es.CurveDistanceScaler : 1.0f, nd = dist / scaler;
    dsp->EmitterToListenerDistance = dist;
    static const X3DAUDIO_DISTANCE_CURVE_POINT lpf_direct[] = { { 0, 1.0f }, { 1, 0.75f } }, lpf_reverb[] = { { 0, 0.75f }, { 1, 0.75f } },
                                               reverb[] = { { 0, 1.0f }, { 1, 0.0f } };
    float att;
    if (!x3d_eval_guest_curve(es.pVolumeCurve, nd, &att))
        att = nd <= 1.0f ? 1.0f : 1.0f / nd;   /* inverse square law (intensity), as amplitude */
    /* listener and emitter cones */
    X3DVEC to_listener = norm(scale(d, -1.0f)), to_emitter = norm(d);
    float cone_vol = 1, cone_lpf = 1, cone_rev = 1;
    if (es.pCone && fx_probe_r(es.pCone, sizeof(*es.pCone)) && dist > 0) {
        X3DAUDIO_CONE ec;
        if (fx_peek_copy(&ec, es.pCone, sizeof(ec))) {
            float a = acos_(clamp(dot(norm(es.OrientFront), to_listener), -1, 1));
            cone_vol *= cone_value(&ec, a, ec.InnerVolume, ec.OuterVolume);
            cone_lpf *= cone_value(&ec, a, ec.InnerLPF, ec.OuterLPF);
            cone_rev *= cone_value(&ec, a, ec.InnerReverb, ec.OuterReverb);
        }
    }
    if (ls.pCone && fx_probe_r(ls.pCone, sizeof(*ls.pCone)) && dist > 0) {
        X3DAUDIO_CONE lc;
        if (fx_peek_copy(&lc, ls.pCone, sizeof(lc))) {
            float a = acos_(clamp(dot(front, to_emitter), -1, 1));
            cone_vol *= cone_value(&lc, a, lc.InnerVolume, lc.OuterVolume);
            cone_lpf *= cone_value(&lc, a, lc.InnerLPF, lc.OuterLPF);
            cone_rev *= cone_value(&lc, a, lc.InnerReverb, lc.OuterReverb);
        }
    }
    if (flags & X3D_MATRIX && mat) {
        float az[18]; bool lfe[18], skip[18];
        UINT32 n = speakers(h.mask, az, lfe), src = es.ChannelCount ? es.ChannelCount : 1;
        size_t mat_elems = 0, mat_bytes = 0;
        if (src <= XAUDIO2_MAX_AUDIO_CHANNELS && dst_ch <= XAUDIO2_MAX_AUDIO_CHANNELS &&
            tt::checked_mul((size_t)src, (size_t)dst_ch, &mat_elems) &&
            tt::checked_mul(mat_elems, sizeof(float), &mat_bytes) &&
            probe_w(mat, mat_bytes)) {
            for (UINT32 i = 0; i < n; i++) skip[i] = lfe[i] || ((flags & X3D_ZEROCENTER) && az[i] == 0 && (h.mask & 4) && i == (h.mask & 1) + (h.mask >> 1 & 1));
            zero_floats(mat, mat_elems);
            float lfe_gain = att;
            x3d_eval_guest_curve(es.pLFECurve, nd, &lfe_gain);
            X3DVEC etop = norm(es.OrientTop), efront = norm(es.OrientFront), eright = cross(etop, efront);
            bool az_ok = es.pChannelAzimuths && fx_probe_r(es.pChannelAzimuths, (size_t)src * sizeof(float));
            for (UINT32 s = 0; s < src; s++) {
                X3DVEC p = d;
                if (src > 1) {   /* multichannel emitters: channels on a circle around the emitter */
                    float ca = 0, sn, cs;
                    if (az_ok && !fx_peek_copy(&ca, &es.pChannelAzimuths[s], sizeof(ca))) { az_ok = false; ca = 0; }
                    sincos_(ca, &sn, &cs);
                    p = { d.x + (eright.x * sn + efront.x * cs) * es.ChannelRadius, d.y + (eright.y * sn + efront.y * cs) * es.ChannelRadius,
                          d.z + (eright.z * sn + efront.z * cs) * es.ChannelRadius };
                    if (az_ok && ca == 2 * X3D_PI) {   /* X3DAUDIO_2PI: an LFE channel */
                        for (UINT32 k = 0; k < n && k < dst_ch; k++) if (lfe[k]) mat[(size_t)k * src + s] = lfe_gain;
                        continue;
                    }
                }
                float tmp[18] = {}, x = dot(p, right), z = dot(p, front), pl = len(p);
                float a = atan2_(x, z), gain = att * cone_vol;
                float inner = es.InnerRadius > 0 && pl < es.InnerRadius ? 1.0f - pl / es.InnerRadius : 0.0f;   /* inside: spread over all speakers */
                if (pl > 1e-6f) pan(a, az, skip, n, gain * (1.0f - inner), tmp);
                else inner = 1.0f;
                if (inner > 0) {
                    UINT32 cnt = 0;
                    for (UINT32 k = 0; k < n; k++) cnt += !skip[k];
                    for (UINT32 k = 0; k < n; k++) if (!skip[k]) tmp[k] += gain * inner / sqrt_((float)(cnt ? cnt : 1));
                }
                for (UINT32 k = 0; k < n && k < dst_ch; k++) {
                    if (lfe[k] && (flags & X3D_REDIRECT_TO_LFE)) tmp[k] = lfe_gain;
                    mat[(size_t)k * src + s] = tmp[k];
                }
            }
        }
    }
    if (flags & X3D_DELAY && delays && dst_ch <= XAUDIO2_MAX_AUDIO_CHANNELS &&
        probe_w(delays, (size_t)dst_ch * sizeof(float))) {   /* interaural delay, stereo only */
        for (UINT32 i = 0; i < dst_ch; i++) delays[i] = 0;
        if (h.mask == 3 && dist > 0 && dst_ch >= 2 && h.speed_of_sound > 0.0f) {
            float x = dot(d, right) / dist, itd = 1000.0f * 0.0875f * fabsf(x) / h.speed_of_sound;
            delays[x > 0 ? 0 : 1] = isfinite(itd) ? itd : 0.0f;   /* the ear away from the source hears it later */
        }
    }
    if (flags & X3D_LPF_DIRECT) {
        float v;
        if (!x3d_eval_guest_curve(es.pLPFDirectCurve, nd, &v)) v = curve_pts(lpf_direct, 2, nd);
        dsp->LPFDirectCoefficient = v * cone_lpf;
    }
    if (flags & X3D_LPF_REVERB) {
        float v;
        if (!x3d_eval_guest_curve(es.pLPFReverbCurve, nd, &v)) v = curve_pts(lpf_reverb, 2, nd);
        dsp->LPFReverbCoefficient = v * cone_lpf;
    }
    if (flags & X3D_REVERB) {
        float v;
        if (!x3d_eval_guest_curve(es.pReverbCurve, nd, &v)) v = curve_pts(reverb, 2, nd);
        dsp->ReverbLevel = v * cone_rev;
    }
    if (flags & X3D_DOPPLER) {
        float c = h.speed_of_sound;
        float ds_val = es.DopplerScaler >= 0.0f ? es.DopplerScaler : 0.0f;
        float ve = 0.0f, vl = 0.0f;
        if (dist > 0.0f) {
            ve = dot(es.Velocity, to_listener);
            vl = dot(ls.Velocity, to_listener);
        }
        dsp->EmitterVelocityComponent = ve;
        dsp->ListenerVelocityComponent = vl;
        if (ds_val == 0.0f || !isfinite(ds_val) || !(c > 0.0f)) {
            dsp->DopplerFactor = 1.0f;
        } else {
            uint32_t cb;
            float c_lo;   /* nextafterf(c, 0) of a c > 0 */
            memcpy(&cb, &c, sizeof cb);
            cb--;
            memcpy(&c_lo, &cb, sizeof cb);
            float sve = ve * ds_val, svl = vl * ds_val;
            sve = !isfinite(sve) ? (sve > 0.0f ? c_lo : sve < 0.0f ? -c : 0.0f) : clamp(sve, -c, c_lo);
            svl = !isfinite(svl) ? (svl > 0.0f ? c : svl < 0.0f ? -c : 0.0f) : clamp(svl, -c, c);
            dsp->DopplerFactor = (c - svl) / (c - sve);
        }
    }
    if (flags & X3D_EMITTER_ANGLE) dsp->EmitterToListenerAngle = dist > 0 ? acos_(clamp(dot(norm(es.OrientFront), to_listener), -1, 1)) : 0;
}

static CDECL TT_NOSP void tt_X3DAudioCalculate(const BYTE *handle, const X3DAUDIO_LISTENER *l, const X3DAUDIO_EMITTER *e, UINT32 flags, X3DAUDIO_DSP_SETTINGS *dsp)
{
    if (__builtin_expect(!handle || !l || !e || !dsp, 0)) return;
    x3d_calculate_body(handle, l, e, flags, dsp);
}

/* ------------------------------------------------------------------ exports */

static WINAPI HRESULT tt_XAudio2Create(IXAudio2 **out, UINT32 flags, UINT32 processor)
{
    (void)processor;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return XAUDIO2_E_INVALID_CALL;
    return xa2_create(out, flags);
}
static WINAPI HRESULT tt_XAudio2CreateWithVersionInfo(IXAudio2 **out, UINT32 flags, UINT32 processor, DWORD ntddi)
{
    (void)processor; (void)ntddi;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return XAUDIO2_E_INVALID_CALL;
    return xa2_create(out, flags);
}
static WINAPI HRESULT tt_CreateAudioVolumeMeter(tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !wr_ptr(out, nullptr)) return E_POINTER;
    auto *p = new (std::nothrow) VolumeMeter(CLSID_AudioVolumeMeter_29);
    if (!p) return E_OUTOFMEMORY;
    if (!wr_ptr(out, static_cast<tt::IUnknown *>(p))) { p->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_CreateAudioReverb(tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !wr_ptr(out, nullptr)) return E_POINTER;
    auto *p = new (std::nothrow) Reverb(CLSID_AudioReverb_29);
    if (!p) return E_OUTOFMEMORY;
    if (!wr_ptr(out, static_cast<tt::IUnknown *>(p))) { p->Release(); return E_POINTER; }
    return S_OK;
}
/* CreateFX of xaudio2_8/2_9: only the 4 XAPOFX CLSIDs (FXEQ, FXEcho, FXMasteringLimiter, FXReverb).
 * Win11 26100 xaudio2_9!CreateFX returns E_OUTOFMEMORY for any unrecognized CLSID (including AudioVolumeMeter/AudioReverb). */
static CDECL HRESULT tt_CreateFX(const GUID *clsid, tt::IUnknown **out, const void *init, UINT32 size)
{
    if (__builtin_expect(!out, 0)) return E_POINTER;
    if (__builtin_expect(!probe_w(out, sizeof(*out)) || !wr_ptr(out, nullptr), 0)) return E_POINTER;
    if (__builtin_expect(!clsid || !fx_probe_r(clsid, sizeof(*clsid)), 0)) return E_POINTER;
    GUID id;
    if (!fx_peek_guid(&id, clsid)) return E_POINTER;
    tt::IUnknown *x = nullptr;
    if (id == CLSID_FXEQ) x = new (std::nothrow) FXEq(id);
    else if (id == CLSID_FXEcho) x = new (std::nothrow) FXEcho(id);
    else if (id == CLSID_FXMasteringLimiter) x = new (std::nothrow) FXLimiter(id);
    else if (id == CLSID_FXReverb) x = new (std::nothrow) FXReverbFx(id);
    if (!x) return E_OUTOFMEMORY;
    if (init && size) {   /* through the effect's IXAPO */
        IXAPO *xapo = nullptr;
        HRESULT hr = x->QueryInterface(IID_IXAPO, (void **)&xapo);
        if (hr == S_OK) { hr = xapo->Initialize(init, size); xapo->Release(); }
        if (hr != S_OK) { x->Release(); return hr; }
    }
    if (!wr_ptr(out, x)) { x->Release(); return E_POINTER; }
    return S_OK;
}
#define XA2_29_EXPORTS TT_X(XAudio2Create), TT_X(CreateAudioVolumeMeter), TT_X(CreateAudioReverb), TT_X(CreateFX), \
    TT_X(X3DAudioInitialize), TT_X(X3DAudioCalculate), TT_X(XAudio2CreateWithVersionInfo), \
    { "#1", (void *)tt_XAudio2Create }, { "#2", (void *)tt_CreateAudioReverb }, { "#3", (void *)tt_CreateAudioVolumeMeter }, \
    { "#4", (void *)tt_CreateFX }, { "#5", (void *)tt_X3DAudioCalculate }, { "#6", (void *)tt_X3DAudioInitialize }, \
    { "#7", (void *)tt_XAudio2CreateWithVersionInfo }

TT_EXPORTS("xaudio2_9", xaudio2_9, XA2_29_EXPORTS)
TT_EXPORTS("xaudio2_9redist", xaudio2_9redist, XA2_29_EXPORTS)
TT_EXPORTS("xaudio2_8", xaudio2_8, TT_X(XAudio2Create), TT_X(CreateAudioVolumeMeter), TT_X(CreateAudioReverb),
    TT_X(CreateFX), TT_X(X3DAudioInitialize), TT_X(X3DAudioCalculate), { "#1", (void *)tt_XAudio2Create }, { "#2", (void *)tt_CreateAudioReverb },
    { "#3", (void *)tt_CreateAudioVolumeMeter }, { "#4", (void *)tt_CreateFX }, { "#5", (void *)tt_X3DAudioCalculate },
    { "#6", (void *)tt_X3DAudioInitialize })
