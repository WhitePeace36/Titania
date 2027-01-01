/* xaudio2_hrtf.cpp: hrtfapo (CreateHrtfApo), the HRTF XAPO of Windows Sonic for XAudio2 2.9: a mono source
 * rendered to two ears. A generic HRTF (spherical-head model: per-ear interaural delay and head-shadow filter)
 * with the documented distance decay, directivity, gain and room environment. Listener frame: listener at the
 * origin, +x right, +y up, facing -z. Process never allocates or blocks: parameters arrive through a trylock. */
#include "xaudio2_internal.h"
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <new>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */

namespace tt_xa2 {

struct HrtfPosition { float x, y, z; };
struct HrtfOrientation { float element[9]; };   /* row-major rotation, source frame -> listener frame */
enum { HrtfOmniDirectional, HrtfCardioid, HrtfCone };
enum { HrtfEnvSmall, HrtfEnvMedium, HrtfEnvLarge, HrtfEnvOutdoors };
struct HrtfDirectivity { int type; float scaling; };
struct HrtfDirectivityCardioid { HrtfDirectivity directivity; float order; };
struct HrtfDirectivityCone { HrtfDirectivity directivity; float innerAngle, outerAngle; };
struct HrtfDistanceDecay { int type; float maxGain, minGain, unityGainDistance, cutoffDistance; };
struct HrtfApoInit { HrtfDistanceDecay *distanceDecay; HrtfDirectivity *directivity; };

constexpr float HRTF_MAX_GAIN_LIMIT = 12.0f, HRTF_MIN_GAIN_LIMIT = -96.0f, HRTF_MIN_UNITY_GAIN_DISTANCE = 0.05f;

TT_GUID(IID_IXAPOHrtfParameters, 0x15b3cd66, 0xe9de, 0x4464, 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55);
TT_GUID(CLSID_HrtfApo_, 0x7617ad6f, 0x1d94, 0x409c, 0xab, 0x73, 0x80, 0xff, 0x23, 0x0b, 0xfd, 0xcb);

struct IXAPOHrtfParameters : tt::IUnknown {
    virtual HRESULT WINAPI SetSourcePosition(const HrtfPosition *position) = 0;
    virtual HRESULT WINAPI SetSourceOrientation(const HrtfOrientation *orientation) = 0;
    virtual HRESULT WINAPI SetSourceGain(float gain) = 0;
    virtual HRESULT WINAPI SetEnvironment(int environment) = 0;
};

static inline __attribute__((always_inline)) bool finite_(float v) { return v == v && v - v == 0; }
static float clamp_db(float v, float lo, float hi) { return v < lo ? lo : v > hi ? hi : v; }

/* Zero-SysV-call futex lock for per-frame HrtfParams updates (matches audio.cpp ClientLock; 0 XMM6-15 spills). */
struct HrtfLock {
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
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_thread_has_teb()) {
                /* Nested region (tt_nosuspend > 1): promote susp_in 2 -> 4 and ack monotonically. */
                tt_thread *t = tt_current();
                uint32_t two = 2u;
                if (__atomic_compare_exchange_n(&t->susp_in, &two, 4u, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {
                    uint32_t req = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
                    uint32_t ack = __atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE);
                    while ((int32_t)(ack - req) < 0 &&
                           !__atomic_compare_exchange_n(&t->susp_ack, &ack, req, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) { }
                    tt_futex_wake(&t->susp_ack, 0x7FFFFFFF);
                }
            }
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
    __attribute__((always_inline)) bool trylock()
    {
        tt_nosuspend_enter();
        uint32_t z = 0;
        if (__builtin_expect(__atomic_compare_exchange_n(&w, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
            return true;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(--tt_nosuspend == 0, 1)) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0))
                nosuspend_leave_slow();
        }
        return false;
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
struct HrtfGuard {
    HrtfLock &l;
    __attribute__((always_inline)) explicit HrtfGuard(HrtfLock &m) : l(m) { l.lock(); }
    __attribute__((always_inline)) ~HrtfGuard() { l.unlock(); }
    HrtfGuard(const HrtfGuard &) = delete;
    HrtfGuard &operator=(const HrtfGuard &) = delete;
};

class HrtfApo final : public tt::Com<HrtfApo, IXAPO> {
    struct Params { float pos[3] = { 0, 0, 0 }; float rot[9] = { 1, 0, 0, 0, 1, 0, 0, 0, 1 }; float gain_db = 0; int env = HrtfEnvSmall; };
    struct Ear { float delay = 0, gain = 1, b0 = 1, b1 = 0, a1 = 0, x1 = 0, y1 = 0; };
    static constexpr int RING = 512;   /* > the largest interaural delay (0.66 ms) at 384 kHz */
    static constexpr int COMBS = 4;
    /* configuration from CreateHrtfApo */
    HrtfDistanceDecay decay_;
    int dir_type_ = HrtfOmniDirectional;
    float dir_scale_ = 0, dir_order_ = 1, cone_in_ = 0, cone_out_ = 0;
    /* parameters: written under lock_ by the app, taken by Process with a trylock */
    HrtfLock lock_;
public:
    ~HrtfApo() = default;
private:
    Params pending_, cur_;
    bool dirty_ = false;
    /* processing state (the engine thread only) */
    UINT32 rate_ = 48000;
    bool locked_ = false, primed_ = false;
    float ring_[RING] = {};
    unsigned wpos_ = 0;
    Ear ear_[2], target_[2];
    std::vector<float> comb_[COMBS];
    unsigned comb_len_[COMBS] = {}, comb_pos_[COMBS] = {};
    float comb_lp_[COMBS] = {};

    static bool mono_float(const WAVEFORMATEX *f, WORD ch, UINT32 *out_rate = nullptr, UINT32 *raw_rate = nullptr)
    {
        if (!f || !tt_mem_readable(f, sizeof(WAVEFORMATEX))) return false;
        WAVEFORMATEX w = {};
        memcpy(&w, f, sizeof(w));
        if (raw_rate) *raw_rate = w.nSamplesPerSec;
        if (w.wBitsPerSample != 32 || w.nChannels != ch || w.nSamplesPerSec < XAUDIO2_MIN_SAMPLE_RATE || w.nSamplesPerSec > XAUDIO2_MAX_SAMPLE_RATE) return false;
        if (w.wFormatTag == 3) { if (out_rate) *out_rate = w.nSamplesPerSec; return true; }
        if (w.wFormatTag != 0xFFFE || w.cbSize < 22 || !tt_mem_readable(f, sizeof(WAVEFORMATEXTENSIBLE))) return false;
        WAVEFORMATEXTENSIBLE ext = {};
        memcpy(&ext, f, sizeof(ext));
        if (ext.SubFormat != KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_) return false;
        if (out_rate) *out_rate = w.nSamplesPerSec;
        return true;
    }
    float distance_gain(float d) const
    {
        if (d >= decay_.cutoffDistance) return 0.0f;
        float db = 20.0f * log10f(decay_.unityGainDistance / (d > 1e-6f ? d : 1e-6f));
        db = db > decay_.maxGain ? decay_.maxGain : db < decay_.minGain ? decay_.minGain : db;
        return db <= HRTF_MIN_GAIN_LIMIT ? 0.0f : powf(10.0f, db / 20.0f);
    }
    /* cos of the angle between the source's facing direction (its -z axis) and the direction to the listener */
    float directivity(const Params &p, const float *dir) const
    {
        if (dir_type_ == HrtfOmniDirectional || dir_scale_ <= 0) return 1.0f;
        const float *m = p.rot;
        float fx = -m[2], fy = -m[5], fz = -m[8];
        float c = -(fx * dir[0] + fy * dir[1] + fz * dir[2]);
        c = c > 1 ? 1 : c < -1 ? -1 : c;
        if (dir_type_ == HrtfCardioid) return (1 - dir_scale_) + dir_scale_ * powf((1 + c) * 0.5f, dir_order_);
        float a = acosf(c), in = cone_in_ * 0.5f, out = cone_out_ * 0.5f;
        if (a <= in) return 1.0f;
        if (a >= out || out <= in) return 1 - dir_scale_;
        return 1 - dir_scale_ * (a - in) / (out - in);
    }
    /* the target delay (samples), gain and head-shadow filter of each ear for the current parameters */
    void targets(const Params &p, Ear *t) const
    {
        constexpr float a = 0.0875f, c = 343.0f, pi = 3.14159265f, theta_min = 150.0f / 180.0f * pi, alpha_min = 0.1f;
        float d = sqrtf(p.pos[0] * p.pos[0] + p.pos[1] * p.pos[1] + p.pos[2] * p.pos[2]);
        float dir[3] = { 0, 0, -1 };
        if (d > 1e-6f) { dir[0] = p.pos[0] / d; dir[1] = p.pos[1] / d; dir[2] = p.pos[2] / d; }
        /* NaturalDecay: the gain follows the distance; CustomDecay: the app's curve through SetSourceGain (in the limits) */
        float g = decay_.type == 0 ? distance_gain(d)
                : d >= decay_.cutoffDistance ? 0.0f
                : powf(10.0f, clamp_db(p.gain_db, decay_.minGain, decay_.maxGain) / 20.0f);
        g *= directivity(p, dir);
        float beta = (float)rate_ / (c / a);
        for (int e = 0; e < 2; e++) {
            float cs = e ? dir[0] : -dir[0];   /* cos of the angle from this ear's axis */
            cs = cs > 1 ? 1 : cs < -1 ? -1 : cs;
            float th = acosf(cs);
            float itd = th < pi / 2 ? -cs : th - pi / 2;   /* Brown-Duda, plus a/c so it is never negative */
            t[e].delay = (itd + 1.0f) * a / c * (float)rate_;
            float alpha = (1 + alpha_min / 2) + (1 - alpha_min / 2) * cosf(th / theta_min * pi);
            t[e].b0 = (1 + alpha * beta) / (1 + beta);
            t[e].b1 = (1 - alpha * beta) / (1 + beta);
            t[e].a1 = (1 - beta) / (1 + beta);
            t[e].gain = g;
        }
    }
    void tune_room(int env)
    {
        static const float base_ms[COMBS] = { 11.3f, 13.1f, 14.9f, 16.7f }, scale[4] = { 1.0f, 1.8f, 3.0f, 0 };
        for (int i = 0; i < COMBS; i++) {
            unsigned n = (unsigned)(base_ms[i] * scale[env] * (float)rate_ / 1000.0f);
            comb_len_[i] = n < 1 ? 1 : n > comb_[i].size() ? (unsigned)comb_[i].size() : n;
            if (comb_pos_[i] >= comb_len_[i]) comb_pos_[i] = 0;
        }
    }
public:
    HrtfApo(const HrtfDistanceDecay &dd, const HrtfDirectivity *dir) : decay_(dd)
    {
        if (!dir) return;
        dir_type_ = dir->type; dir_scale_ = dir->scaling;
        if (dir->type == HrtfCardioid) dir_order_ = ((const HrtfDirectivityCardioid *)dir)->order;
        if (dir->type == HrtfCone) { cone_in_ = ((const HrtfDirectivityCone *)dir)->innerAngle; cone_out_ = ((const HrtfDirectivityCone *)dir)->outerAngle; }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    /* one parameter change, atomic against other setters */
    template <class F> __attribute__((always_inline)) HRESULT update(F f)
    {
        HrtfGuard l(lock_);
        f(pending_);
        __atomic_store_n(&dirty_, true, __ATOMIC_RELEASE);
        return S_OK;
    }

    HRESULT WINAPI GetRegistrationProperties(XAPO_REGISTRATION_PROPERTIES **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        auto *p = (XAPO_REGISTRATION_PROPERTIES *)tt_CoTaskMemAlloc(sizeof(XAPO_REGISTRATION_PROPERTIES));
        if (!p) return E_OUTOFMEMORY;
        memset(p, 0, sizeof(XAPO_REGISTRATION_PROPERTIES));
        p->clsid = CLSID_HrtfApo_;
        static const char name[] = "HrtfApo";
        for (int i = 0; name[i]; i++) p->FriendlyName[i] = (WCHAR)name[i];
        p->MajorVersion = 1; p->Flags = XAPO_FLAG_FRAMERATE_MUST_MATCH | XAPO_FLAG_BITSPERSAMPLE_MUST_MATCH;
        p->MinInputBufferCount = p->MaxInputBufferCount = p->MinOutputBufferCount = p->MaxOutputBufferCount = 1;
        if (!tt_poke_copy(out, &p, sizeof p)) { tt_CoTaskMemFree(p); return E_POINTER; }
        return S_OK;
    }
    /* as CXAPOBase: a format that does not fit gets the nearest one (float32, this side's channels, the other side's
     * rate when it gives one) */
    static HRESULT check_fmt(const WAVEFORMATEX *other, const WAVEFORMATEX *f, WORD ch, WAVEFORMATEX **supported)
    {
        if (supported && !tt_mem_writable(supported, sizeof(*supported))) return E_POINTER;
        if (supported) *supported = nullptr;
        if (!f || !tt_mem_readable(f, sizeof(WAVEFORMATEX))) return E_POINTER;
        WAVEFORMATEX wo = {};
        if (other) {
            if (!tt_mem_readable(other, sizeof(WAVEFORMATEX))) return E_POINTER;
            memcpy(&wo, other, sizeof(wo));
        }
        UINT32 f_rate = 0, raw_f_rate = 0;
        if (mono_float(f, ch, &f_rate, &raw_f_rate) && (!other || wo.nSamplesPerSec == f_rate)) return S_OK;
        if (supported) {
            auto *n = (WAVEFORMATEX *)tt_CoTaskMemAlloc(sizeof(WAVEFORMATEX));
            if (!n) return E_OUTOFMEMORY;
            memset(n, 0, sizeof(WAVEFORMATEX));
            UINT32 rate = other ? wo.nSamplesPerSec : raw_f_rate;
            if (rate < XAUDIO2_MIN_SAMPLE_RATE || rate > XAUDIO2_MAX_SAMPLE_RATE) rate = 48000;
            n->wFormatTag = 3; n->nChannels = ch; n->nSamplesPerSec = rate; n->wBitsPerSample = 32;
            n->nBlockAlign = (WORD)(4 * ch); n->nAvgBytesPerSec = rate * 4 * ch;
            if (!tt_poke_copy(supported, &n, sizeof(n))) { tt_CoTaskMemFree(n); return E_POINTER; }
        }
        return XAPO_E_FORMAT_UNSUPPORTED;
    }
    HRESULT WINAPI TT_NOSP IsInputFormatSupported(const WAVEFORMATEX *out, const WAVEFORMATEX *in, WAVEFORMATEX **supported) override
    {
        return check_fmt(out, in, 1, supported);
    }
    HRESULT WINAPI TT_NOSP IsOutputFormatSupported(const WAVEFORMATEX *in, const WAVEFORMATEX *out, WAVEFORMATEX **supported) override
    {
        return check_fmt(in, out, 2, supported);
    }
    HRESULT WINAPI Initialize(const void *, UINT32) override { return S_OK; }
    HRESULT WINAPI LockForProcess(UINT32 nin, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in, UINT32 nout, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out) override
    {
        if (nin != 1 || nout != 1 || !in || !out || !tt_mem_readable(in, sizeof(*in)) || !tt_mem_readable(out, sizeof(*out))) return E_INVALIDARG;
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS in_s = {}, out_s = {};
        memcpy(&in_s, in, sizeof(in_s));
        memcpy(&out_s, out, sizeof(out_s));
        UINT32 in_rate = 0, out_rate = 0;
        if (!mono_float(in_s.pFormat, 1, &in_rate) || !mono_float(out_s.pFormat, 2, &out_rate) || in_rate != out_rate)
            return XAPO_E_FORMAT_UNSUPPORTED;
        size_t need = (size_t)(16.7f * 3.0f * (float)in_rate / 1000.0f) + 2u;   /* the Large room */
        for (int i = 0; i < COMBS; i++)
            if (!tt::try_vec_grow(comb_[i], need)) return E_OUTOFMEMORY;
        rate_ = in_rate;
        for (int i = 0; i < COMBS; i++) comb_[i].assign(need, 0.0f);
        {   /* not real time: the current parameters and the room for this rate, before the first Process */
            HrtfGuard l(lock_);
            cur_ = pending_;
            __atomic_store_n(&dirty_, false, __ATOMIC_RELEASE);
        }
        tune_room(cur_.env);
        targets(cur_, target_);
        locked_ = true;
        Reset();
        return S_OK;
    }
    void WINAPI UnlockForProcess() override { locked_ = false; }
    void WINAPI Reset() override
    {
        memset(ring_, 0, sizeof ring_);
        wpos_ = 0;
        primed_ = false;
        for (int i = 0; i < COMBS; i++) { std::fill(comb_[i].begin(), comb_[i].end(), 0.0f); comb_pos_[i] = 0; comb_lp_[i] = 0; }
        for (Ear &e : ear_) e.x1 = e.y1 = 0;
    }
    UINT32 WINAPI CalcInputFrames(UINT32 n) override { return n; }
    UINT32 WINAPI CalcOutputFrames(UINT32 n) override { return n; }
    WINAPI __attribute__((noinline, cold)) void sync_params_slow()
    {
        /* never wait for the app on the RT audio thread: a busy lock keeps the last parameters */
        if (lock_.trylock()) {
            bool changed = __atomic_load_n(&dirty_, __ATOMIC_RELAXED);
            if (changed) {
                cur_ = pending_;
                __atomic_store_n(&dirty_, false, __ATOMIC_RELEASE);
            }
            lock_.unlock();
            if (changed) {
                tune_room(cur_.env);
                targets(cur_, target_);
            }
        }
    }
    WINAPI TT_NOSP __attribute__((noinline)) void render_frames(const float *s, float *o, UINT32 n)
    {
        const Ear *t = target_;
        if (!primed_) { for (int e = 0; e < 2; e++) { ear_[e].delay = t[e].delay; ear_[e].gain = t[e].gain; } primed_ = true; }
        static const float fb[4] = { 0.55f, 0.7f, 0.8f, 0 }, wet[4] = { 0.10f, 0.16f, 0.22f, 0 };
        float rfb = fb[cur_.env], rwet = wet[cur_.env] * 0.5f;
        float inv = n ? 1.0f / (float)n : 0;
        for (int e = 0; e < 2; e++) { ear_[e].b0 = t[e].b0; ear_[e].b1 = t[e].b1; ear_[e].a1 = t[e].a1; }
        for (UINT32 i = 0; i < n; i++) {
            float x = s ? s[i] : 0.0f;
            ring_[wpos_ & (RING - 1)] = x;
            float f = (float)(i + 1) * inv, room_in = 0;
            for (int e = 0; e < 2; e++) {
                Ear &er = ear_[e];
                float d = er.delay + (t[e].delay - er.delay) * f, g = er.gain + (t[e].gain - er.gain) * f;
                float rp = (float)(wpos_ & (RING - 1)) + (float)RING - d;   /* small values: exact after hours of playback */
                int ip = (int)rp;   /* rp > 0 */
                float fr = rp - (float)ip;
                float v = ring_[(unsigned)ip & (RING - 1)] * (1 - fr) + ring_[(unsigned)(ip + 1) & (RING - 1)] * fr;
                float y = er.b0 * v + er.b1 * er.x1 - er.a1 * er.y1;
                er.x1 = v; er.y1 = y;
                o[2 * i + e] = y * g;
                room_in += x * g * 0.5f;
            }
            wpos_++;
            if (rwet > 0) {
                float l = 0, r = 0;
                for (int c = 0; c < COMBS; c++) {
                    if (comb_pos_[c] >= comb_[c].size()) comb_pos_[c] = 0;
                    float *cb = comb_[c].data();
                    if (!cb) continue;
                    float &cell = cb[comb_pos_[c]], y = cell;
                    comb_lp_[c] = y * 0.7f + comb_lp_[c] * 0.3f;   /* damping */
                    float w = room_in + comb_lp_[c] * rfb;
                    cell = fabsf(w) < 1e-15f ? 0.0f : w;   /* no denormals while the tail dies away */
                    if (++comb_pos_[c] >= comb_len_[c]) comb_pos_[c] = 0;
                    (c & 1 ? r : l) += y;
                }
                o[2 * i] += l * rwet; o[2 * i + 1] += r * rwet;
            }
        }
        for (int e = 0; e < 2; e++) { ear_[e].delay = t[e].delay; ear_[e].gain = t[e].gain; }
        /* denormal guard for the filters and combs during silence */
        for (Ear &e : ear_) { if (fabsf(e.y1) < 1e-20f) e.y1 = 0; }
        for (int c = 0; c < COMBS; c++) if (fabsf(comb_lp_[c]) < 1e-20f) comb_lp_[c] = 0;
    }
    void WINAPI TT_NOSP Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (!in || !out) return;
        if (!probe_r(in, sizeof(*in)) || !probe_w(out, sizeof(*out))) return;
        XAPO_PROCESS_BUFFER_PARAMETERS in_s = *in;
        XAPO_PROCESS_BUFFER_PARAMETERS out_s = *out;
        const bool valid_in = (in_s.BufferFlags == 1 /* XAPO_BUFFER_VALID */);
        if (!out_s.pBuffer || (valid_in && !in_s.pBuffer)) return;
        UINT32 n = in_s.ValidFrameCount;
        uint64_t ib64 = (uint64_t)n * sizeof(float);
        uint64_t ob64 = (uint64_t)n * 2u * sizeof(float);
        if (ib64 > SIZE_MAX || ob64 > SIZE_MAX) return;
        if (valid_in && ib64 && !probe_r(in_s.pBuffer, (size_t)ib64)) return;
        if (ob64 && !probe_w(out_s.pBuffer, (size_t)ob64)) return;
        const float *s = valid_in ? (const float *)in_s.pBuffer : nullptr;
        float *o = (float *)out_s.pBuffer;
        out->ValidFrameCount = n;
        out->BufferFlags = 1;
        if (!enabled || !locked_) {   /* the dry source on both ears */
            for (UINT32 i = 0; i < n; i++) o[2 * i] = o[2 * i + 1] = s ? s[i] : 0.0f;
            return;
        }
        if (__builtin_expect(__atomic_load_n(&dirty_, __ATOMIC_ACQUIRE), 0)) sync_params_slow();
        render_frames(s, o, n);
    }
};

/* IXAPOHrtfParameters (tear-off) */
class HrtfParams final : public tt::Com<HrtfParams, IXAPOHrtfParameters> {
    HrtfApo *d_;
public:
    explicit HrtfParams(HrtfApo *d) : d_(d) { d_->AddRef(); }
    ~HrtfParams() { d_->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IXAPOHrtfParameters) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IXAPOHrtfParameters *>(this), static_cast<IXAPOHrtfParameters *>(this));
        }
        return d_->QueryInterface(g, out);
    }
    HRESULT WINAPI SetSourcePosition(const HrtfPosition *p) override;
    HRESULT WINAPI SetSourceOrientation(const HrtfOrientation *o) override;
    HRESULT WINAPI SetSourceGain(float gain) override;
    HRESULT WINAPI SetEnvironment(int env) override;
};

/* Out-of-line non-COMDAT definitions so tt_peek_table entries stay in regular .text (0 XMM6-15 spills, 0 canary). */
HRESULT WINAPI TT_NOSP HrtfParams::SetSourcePosition(const HrtfPosition *p)
{
    if (__builtin_expect(!p, 0)) return E_POINTER;
    uintptr_t a = (uintptr_t)p;
    if (__builtin_expect(a + sizeof(*p) - 1u < a, 0)) return E_POINTER;
    uint32_t u0, u1, u2;
    if (__builtin_expect(!tt_peek_u32(p, &u0) || !tt_peek_u32((const uint32_t *)p + 1, &u1) ||
                         !tt_peek_u32((const uint32_t *)p + 2, &u2), 0)) return E_POINTER;
    float x, y, z;
    memcpy(&x, &u0, 4); memcpy(&y, &u1, 4); memcpy(&z, &u2, 4);
    if (__builtin_expect(!finite_(x) || !finite_(y) || !finite_(z), 0)) return E_INVALIDARG;
    return d_->update([&](auto &v) { v.pos[0] = x; v.pos[1] = y; v.pos[2] = z; });
}
HRESULT WINAPI TT_NOSP HrtfParams::SetSourceOrientation(const HrtfOrientation *o)
{
    if (__builtin_expect(!o, 0)) return E_POINTER;
    uintptr_t a = (uintptr_t)o;
    if (__builtin_expect(a + sizeof(*o) - 1u < a, 0)) return E_POINTER;
    float el[9];
    const uint32_t *src = (const uint32_t *)o;
    for (int i = 0; i < 9; i++) {
        uint32_t u;
        if (__builtin_expect(!tt_peek_u32(src + i, &u), 0)) return E_POINTER;
        memcpy(&el[i], &u, 4);
    }
    for (int i = 0; i < 9; i++)
        if (__builtin_expect(!finite_(el[i]), 0)) return E_INVALIDARG;
    return d_->update([&](auto &v) { for (int i = 0; i < 9; i++) v.rot[i] = el[i]; });
}
HRESULT WINAPI TT_NOSP HrtfParams::SetSourceGain(float gain)
{
    if (__builtin_expect(!(gain >= HRTF_MIN_GAIN_LIMIT && gain <= HRTF_MAX_GAIN_LIMIT), 0)) return E_INVALIDARG;
    return d_->update([&](auto &v) { v.gain_db = gain; });
}
HRESULT WINAPI TT_NOSP HrtfParams::SetEnvironment(int env)
{
    if (__builtin_expect(env < HrtfEnvSmall || env > HrtfEnvOutdoors, 0)) return E_INVALIDARG;
    return d_->update([&](auto &v) { v.env = env; });
}

static HRESULT WINAPI [[gnu::noinline, gnu::cold]] hrtf_qi_params_cold(HrtfApo *self, void **out)
{
    IXAPOHrtfParameters *p = new (std::nothrow) HrtfParams(self);
    if (!p) return E_OUTOFMEMORY;
    return tt_com_qi_publish_ref(out, p, p);
}

HRESULT WINAPI TT_NOSP HrtfApo::QueryInterface(const GUID &iid, void **out)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    if (g == IID_IXAPOHrtfParameters) return hrtf_qi_params_cold(this, out);
    return qi(g, out, { &IID_IXAPO });
}

/* the documented limits; NULL members (or a NULL init) take the defaults: natural decay, +12/-96 dB, unity
 * gain at 1 m, no cutoff; omnidirectional */
static HRESULT WINAPI tt_CreateHrtfApo(const HrtfApoInit *init, IXAPO **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    HrtfDistanceDecay dd = { 0, HRTF_MAX_GAIN_LIMIT, HRTF_MIN_GAIN_LIMIT, 1.0f, 3.402823466e+38f };
    HrtfApoInit init_s = {};
    if (init) {
        if (!tt_mem_readable(init, sizeof(init_s))) return E_POINTER;
        memcpy(&init_s, init, sizeof(init_s));
    }
    if (init_s.distanceDecay) {
        if (!tt_mem_readable(init_s.distanceDecay, sizeof(dd))) return E_POINTER;
        memcpy(&dd, init_s.distanceDecay, sizeof(dd));
        if ((dd.type != 0 && dd.type != 1) || !(dd.maxGain <= HRTF_MAX_GAIN_LIMIT && dd.maxGain >= HRTF_MIN_GAIN_LIMIT) ||
            !(dd.minGain >= HRTF_MIN_GAIN_LIMIT && dd.minGain <= dd.maxGain) || !(dd.unityGainDistance >= HRTF_MIN_UNITY_GAIN_DISTANCE) ||
            !(dd.cutoffDistance > dd.unityGainDistance))
            return E_INVALIDARG;
    }
    union { HrtfDirectivity base; HrtfDirectivityCardioid card; HrtfDirectivityCone cone; } dir_s = {};
    const HrtfDirectivity *dir = nullptr;
    if (init_s.directivity) {
        if (!tt_mem_readable(init_s.directivity, sizeof(HrtfDirectivity))) return E_POINTER;
        memcpy(&dir_s.base, init_s.directivity, sizeof(HrtfDirectivity));
        if (dir_s.base.type < HrtfOmniDirectional || dir_s.base.type > HrtfCone || !(dir_s.base.scaling >= 0 && dir_s.base.scaling <= 1))
            return E_INVALIDARG;
        if (dir_s.base.type == HrtfCardioid) {
            if (!tt_mem_readable(init_s.directivity, sizeof(HrtfDirectivityCardioid))) return E_POINTER;
            memcpy(&dir_s.card, init_s.directivity, sizeof(HrtfDirectivityCardioid));
            if (dir_s.card.directivity.type != HrtfCardioid || !(dir_s.card.directivity.scaling >= 0 && dir_s.card.directivity.scaling <= 1) ||
                !(dir_s.card.order > 0 && dir_s.card.order <= 32))
                return E_INVALIDARG;
        } else if (dir_s.base.type == HrtfCone) {
            if (!tt_mem_readable(init_s.directivity, sizeof(HrtfDirectivityCone))) return E_POINTER;
            memcpy(&dir_s.cone, init_s.directivity, sizeof(HrtfDirectivityCone));
            if (dir_s.cone.directivity.type != HrtfCone || !(dir_s.cone.directivity.scaling >= 0 && dir_s.cone.directivity.scaling <= 1) ||
                !(dir_s.cone.innerAngle >= 0 && dir_s.cone.innerAngle <= dir_s.cone.outerAngle && dir_s.cone.outerAngle <= 6.2831853f))
                return E_INVALIDARG;
        }
        dir = &dir_s.base;
    }
    IXAPO *apo = new (std::nothrow) HrtfApo(dd, dir);
    if (!apo) return E_OUTOFMEMORY;
    if (!tt_poke_copy(out, &apo, sizeof(apo))) { apo->Release(); return E_POINTER; }
    return S_OK;
}

static HRESULT WINAPI tt_CreateHrtfApoWithDatasetType(const HrtfApoInit *init, UINT32 datasetType, IXAPO **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (datasetType > 2) return E_INVALIDARG;
    return tt_CreateHrtfApo(init, out);
}

static UINT32 WINAPI tt_GetHrtfEngineMinFrameCount(void)
{
    return 1024;
}

static BOOL WINAPI tt_IsHrtfApoAvailable(void)
{
    return TRUE;
}

struct IClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

class HrtfEngineFactory final : public tt::Com<HrtfEngineFactory, IClassFactory_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        if (outer) return (HRESULT)0x80040110;   /* CLASS_E_NOAGGREGATION */
        IXAPO *apo = nullptr;
        HRESULT hr = tt_CreateHrtfApo(nullptr, &apo);
        if (hr != S_OK) return hr;
        hr = apo->QueryInterface(iid, out);
        apo->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

static HRESULT WINAPI tt_CreateHrtfEngineFactory(void **factory)
{
    if (!factory || !tt_mem_writable(factory, sizeof(*factory))) return E_POINTER;
    *factory = nullptr;
    HrtfEngineFactory *f = new (std::nothrow) HrtfEngineFactory();
    if (!f) return E_OUTOFMEMORY;
    *factory = static_cast<IClassFactory_ *>(f);
    return S_OK;
}

TT_EXPORTS("hrtfapo", hrtfapo,
    TT_X(CreateHrtfApo), TT_X(CreateHrtfApoWithDatasetType),
    TT_X(CreateHrtfEngineFactory), TT_X(GetHrtfEngineMinFrameCount), TT_X(IsHrtfApoAvailable))

} /* namespace tt_xa2 */
