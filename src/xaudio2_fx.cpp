/* xaudio2_fx.cpp: the builtin XAPOs, xapofx, X3DAudio and the exports (split from xaudio2.cpp) */
#include "xaudio2_internal.h"
#include "util/com_alloc.h"
#include <new>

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
    HRESULT WINAPI GetRegistrationProperties(XAPO_REGISTRATION_PROPERTIES **out) override
    {
        if (!out) return E_POINTER;
        auto *p = (XAPO_REGISTRATION_PROPERTIES *)tt_CoTaskMemAlloc(sizeof(XAPO_REGISTRATION_PROPERTIES));
        if (!p) { *out = nullptr; return E_OUTOFMEMORY; }
        memset(p, 0, sizeof(XAPO_REGISTRATION_PROPERTIES));
        p->clsid = clsid_;
        for (int i = 0; name_[i] && i < 255; i++) p->FriendlyName[i] = (WCHAR)name_[i];
        p->MajorVersion = 1; p->Flags = flags_;
        p->MinInputBufferCount = p->MaxInputBufferCount = p->MinOutputBufferCount = p->MaxOutputBufferCount = 1;
        *out = p;
        return S_OK;
    }
    static bool float_fmt(const WAVEFORMATEX *f)
    {
        if (!f || f->wBitsPerSample != 32) return false;
        if (f->wFormatTag == 3) return true;
        return f->wFormatTag == 0xFFFE && f->cbSize >= 22 && ((const WAVEFORMATEXTENSIBLE *)f)->SubFormat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_;
    }
    HRESULT WINAPI IsInputFormatSupported(const WAVEFORMATEX *, const WAVEFORMATEX *in, WAVEFORMATEX **supported) override
    {
        if (supported) *supported = nullptr;
        return float_fmt(in) ? S_OK : XAPO_E_FORMAT_UNSUPPORTED;
    }
    HRESULT WINAPI IsOutputFormatSupported(const WAVEFORMATEX *, const WAVEFORMATEX *out, WAVEFORMATEX **supported) override
    {
        if (supported) *supported = nullptr;
        return float_fmt(out) ? S_OK : XAPO_E_FORMAT_UNSUPPORTED;
    }
    HRESULT WINAPI Initialize(const void *, UINT32) override { return S_OK; }
    HRESULT WINAPI LockForProcess(UINT32 nin, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in, UINT32 nout, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out) override
    {
        if (nin != 1 || nout != 1 || !in || !out || !float_fmt(in->pFormat) || !float_fmt(out->pFormat)) return E_INVALIDARG;
        if (in->pFormat->nSamplesPerSec != out->pFormat->nSamplesPerSec) return E_INVALIDARG;
        UINT32 ich = in->pFormat->nChannels, och = out->pFormat->nChannels;
        if (ich < 1 || ich > XAUDIO2_MAX_AUDIO_CHANNELS || och < 1 || och > XAUDIO2_MAX_AUDIO_CHANNELS) return E_INVALIDARG;
        if ((flags_ & XAPO_FLAG_CHANNELS_MUST_MATCH) && ich != och) return E_INVALIDARG;
        in_ch_ = ich; out_ch_ = och; rate_ = in->pFormat->nSamplesPerSec; max_frames_ = in->MaxFrameCount;
        locked_ = true;
        static_cast<D *>(this)->locked();
        return S_OK;
    }
    void WINAPI UnlockForProcess() override { locked_ = false; }
    void WINAPI Reset() override { static_cast<D *>(this)->locked(); }
    UINT32 WINAPI CalcInputFrames(UINT32 n) override { return n; }
    UINT32 WINAPI CalcOutputFrames(UINT32 n) override { return n; }
};

/* the IXAPOParameters side of a builtin effect (tear-off) */
template <class D> class XapoParams final : public tt::Com<XapoParams<D>, IXAPOParameters> {
    D *d_;
public:
    explicit XapoParams(D *d) : d_(d) { d_->AddRef(); }
    ~XapoParams() { d_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IXAPOParameters) { this->AddRef(); *out = this; return S_OK; }
        return d_->QueryInterface(*piid, out);
    }
    void WINAPI SetParameters(const void *p, UINT32 n) override { d_->set_params(p, n); }
    void WINAPI GetParameters(void *p, UINT32 n) override { d_->get_params(p, n); }
};

constexpr UINT32 FX_CHUNK = 1024;   /* samples an effect processes per lock hold: a 10 ms stereo period at 48 kHz fits */

class VolumeMeter final : public XapoBase<VolumeMeter> {
    float peak_[XAUDIO2_MAX_AUDIO_CHANNELS] = {}, rms_[XAUDIO2_MAX_AUDIO_CHANNELS] = {};
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
public:
    VolumeMeter(const GUID &clsid) : XapoBase(clsid, "AudioVolumeMeter", XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_FRAMERATE_MUST_MATCH | XAPO_FLAG_INPLACE_REQUIRED) {}
    ~VolumeMeter() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IXAPOParameters) { auto *p = new (std::nothrow) XapoParams<VolumeMeter>(this); if (!p) { *out = nullptr; return E_OUTOFMEMORY; } *out = static_cast<IXAPOParameters *>(p); return S_OK; }
        return qi(*piid, out, { &IID_IXAPO });
    }
    void locked() { tt::ScopedLock l(lock_); memset(peak_, 0, sizeof peak_); memset(rms_, 0, sizeof rms_); }
    void WINAPI Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (!in) return;
        size_t samples = 0, bytes = 0;
        if (!tt::checked_mul((size_t)in->ValidFrameCount, (size_t)in_ch_, &samples) ||
            !tt::checked_mul(samples, sizeof(float), &bytes))
            return;
        if (out && out->pBuffer != in->pBuffer && bytes) memcpy(out->pBuffer, in->pBuffer, bytes);
        if (out) { out->ValidFrameCount = in->ValidFrameCount; out->BufferFlags = in->BufferFlags; }
        if (!enabled || !in->pBuffer) return;
        const float *s = (const float *)in->pBuffer;
        UINT32 n = in->ValidFrameCount, ch = in_ch_;
        float peak[XAUDIO2_MAX_AUDIO_CHANNELS], rms[XAUDIO2_MAX_AUDIO_CHANNELS];   /* a program may call this itself: its samples are read without the lock */
        for (UINT32 c = 0; c < ch; c++) {
            float pk = 0; double e = 0;
            for (UINT32 i = 0; i < n; i++) { float x = fabsf(s[(size_t)i * ch + c]); if (x > pk) pk = x; e += (double)x * x; }
            peak[c] = pk; rms[c] = n ? (float)sqrt(e / n) : 0.0f;
        }
        tt::ScopedLock l(lock_);
        memcpy(peak_, peak, ch * sizeof(float));
        memcpy(rms_, rms, ch * sizeof(float));
    }
    void set_params(const void *, UINT32) {}
    void get_params(void *p, UINT32 n)
    {
        if (!p || n < (TT_64 ? 20u : 12u)) return;   /* the SDK packs XAUDIO2FX_VOLUMEMETER_LEVELS: 20 bytes on x86-64, 12 on x86 */
        auto *lv = (XAUDIO2FX_VOLUMEMETER_LEVELS *)p;
        float peak[XAUDIO2_MAX_AUDIO_CHANNELS], rms[XAUDIO2_MAX_AUDIO_CHANNELS];   /* the program's memory is touched without the lock */
        {
            tt::ScopedLock l(lock_);
            memcpy(peak, peak_, sizeof peak);
            memcpy(rms, rms_, sizeof rms);
        }
        UINT32 ch = lv->ChannelCount < in_ch_ ? lv->ChannelCount : in_ch_;
        if (lv->pPeakLevels) memcpy(lv->pPeakLevels, peak, ch * sizeof(float));
        if (lv->pRMSLevels) memcpy(lv->pRMSLevels, rms, ch * sizeof(float));
    }
};

/* a Schroeder/Freeverb reverb: 8 damped combs and 4 allpasses per output side, tuned by the
 * documented parameters (decay time, room size, diffusion, high-frequency damping, gains, mix) */
class Reverb final : public XapoBase<Reverb> {
    struct Line { std::vector<float> d; size_t i = 0; float store = 0; };
    Line comb_[2][8], ap_[2][4];
    XAUDIO2FX_REVERB_PARAMETERS p_;
    float fb_[8] = {}, damp_ = 0.2f, wet_ = 0.0f, dry_ = 1.0f;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    void tune()
    {
        float rs = 0.4f + 0.6f * (p_.RoomSize > 0 ? (p_.RoomSize > 100 ? 1.0f : p_.RoomSize / 100.0f) : 0.0f);
        static const int lens[8] = { 1116, 1188, 1277, 1356, 1422, 1491, 1557, 1617 }, aps[4] = { 556, 441, 341, 225 };
        float scale = rate_ ? rate_ / 44100.0f : 1.0f;
        for (int s = 0; s < 2; s++) {
            for (int k = 0; k < 8; k++) {
                size_t n = (size_t)((lens[k] + s * 23) * scale * rs) + 1;
                if (comb_[s][k].d.size() != n) { comb_[s][k].d.assign(n, 0.0f); comb_[s][k].i = 0; }
            }
            for (int k = 0; k < 4; k++) {
                size_t n = (size_t)((aps[k] + s * 23) * scale) + 1;
                if (ap_[s][k].d.size() != n) { ap_[s][k].d.assign(n, 0.0f); ap_[s][k].i = 0; }
            }
        }
        float decay = p_.DecayTime < 0.1f ? 0.1f : p_.DecayTime;
        for (int k = 0; k < 8; k++) fb_[k] = powf(10.0f, -3.0f * (float)comb_[0][k].d.size() / ((rate_ ? rate_ : 44100) * decay));
        float hf = p_.RoomFilterHF < -100 ? -100 : p_.RoomFilterHF > 0 ? 0 : p_.RoomFilterHF;   /* dB at the room filter frequency */
        damp_ = 1.0f - powf(10.0f, hf / 20.0f);
        if (damp_ > 0.95f) damp_ = 0.95f;
        float mix = p_.WetDryMix < 0 ? 0 : p_.WetDryMix > 100 ? 1.0f : p_.WetDryMix / 100.0f;
        float level = powf(10.0f, (p_.RoomFilterMain + p_.ReverbGain) / 20.0f);
        wet_ = mix * level * 0.06f;   /* the comb bank's gain is about 16 */
        dry_ = 1.0f - mix;
    }
public:
    explicit Reverb(const GUID &clsid) : XapoBase(clsid, "AudioReverb", XAPO_FLAG_FRAMERATE_MUST_MATCH)
    {
        memset(&p_, 0, sizeof p_);   /* XAUDIO2FX_REVERB_DEFAULT_* */
        p_.WetDryMix = 100.0f; p_.ReflectionsDelay = 5; p_.ReverbDelay = 5; p_.RearDelay = 5; p_.SideDelay = 5; p_.PositionLeft = 6;
        p_.PositionRight = 6; p_.PositionMatrixLeft = 27; p_.PositionMatrixRight = 27; p_.EarlyDiffusion = 8; p_.LateDiffusion = 8;
        p_.LowEQGain = 8; p_.LowEQCutoff = 4; p_.HighEQGain = 8; p_.HighEQCutoff = 4; p_.RoomFilterFreq = 5000.0f; p_.RoomFilterMain = 0.0f;
        p_.RoomFilterHF = 0.0f; p_.ReflectionsGain = 0.0f; p_.ReverbGain = 0.0f; p_.DecayTime = 1.0f; p_.Density = 100.0f; p_.RoomSize = 100.0f;
    }
    ~Reverb() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IXAPOParameters) { auto *p = new (std::nothrow) XapoParams<Reverb>(this); if (!p) { *out = nullptr; return E_OUTOFMEMORY; } *out = static_cast<IXAPOParameters *>(p); return S_OK; }
        return qi(*piid, out, { &IID_IXAPO });
    }
    void locked()
    {
        tt::ScopedLock l(lock_);
        for (auto &s : comb_) for (auto &c : s) { c.d.clear(); c.store = 0; }
        for (auto &s : ap_) for (auto &c : s) c.d.clear();
        tune();
    }
    void WINAPI Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (!in || !out || !this->locked_ || !in->pBuffer || !out->pBuffer) return;
        UINT32 n = in->ValidFrameCount;
        const float *s = (const float *)in->pBuffer;
        float *o = (float *)out->pBuffer;
        out->ValidFrameCount = n;
        out->BufferFlags = 1;
        /* a program may call this itself: its samples are copied in and out without the lock */
        UINT32 ich = in_ch_, och = out_ch_, step = FX_CHUNK / (ich > och ? ich : och);
        float si[FX_CHUNK], so[FX_CHUNK];
        for (UINT32 k = 0; k < n; k += step, s += (size_t)step * ich, o += (size_t)step * och) {
            UINT32 m = n - k < step ? n - k : step;
            memcpy(si, s, (size_t)m * ich * sizeof(float));
            if (!render(si, so, m, ich, och, enabled)) return;
            memcpy(o, so, (size_t)m * och * sizeof(float));
        }
    }
    bool render(const float *s, float *o, UINT32 n, UINT32 in_ch, UINT32 out_ch, BOOL enabled)
    {
        tt::ScopedLock l(lock_);
        if (!locked_ || comb_[0][0].d.empty()) return false;
        for (UINT32 i = 0; i < n; i++) {
            float x[2] = { s[i * in_ch], s[i * in_ch + (in_ch > 1)] }, wet[2];
            float mono = (x[0] + x[1]) * 0.5f;
            for (int side = 0; side < 2; side++) {
                float acc = 0;
                for (int k = 0; k < 8; k++) {
                    Line &c = comb_[side][k];
                    float y = c.d[c.i];
                    c.store = y * (1 - damp_) + c.store * damp_;
                    c.d[c.i] = mono + c.store * fb_[k];
                    if (++c.i == c.d.size()) c.i = 0;
                    acc += y;
                }
                for (int k = 0; k < 4; k++) {
                    Line &a = ap_[side][k];
                    float b = a.d[a.i];
                    a.d[a.i] = acc + b * 0.5f;
                    acc = b - acc;
                    if (++a.i == a.d.size()) a.i = 0;
                }
                wet[side] = acc;
            }
            for (UINT32 c = 0; c < out_ch; c++) {
                float dry = c < in_ch ? s[i * in_ch + c] : 0.0f;
                o[i * out_ch + c] = enabled ? dry * dry_ + wet[c & 1] * wet_ : dry;
            }
        }
        return true;
    }
    void set_params(const void *p, UINT32 n)
    {
        if (!p || n < sizeof(XAUDIO2FX_REVERB_PARAMETERS) - sizeof(BOOL)) return;
        XAUDIO2FX_REVERB_PARAMETERS v;
        n = n < sizeof v ? n : sizeof v;
        memcpy(&v, p, n);
        tt::ScopedLock l(lock_);
        memcpy(&p_, &v, n);
        tune();
    }
    void get_params(void *p, UINT32 n)
    {
        if (!p) return;
        XAUDIO2FX_REVERB_PARAMETERS v;
        { tt::ScopedLock l(lock_); v = p_; }
        memcpy(p, &v, n < sizeof v ? n : sizeof v);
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

inline float clampf(float v, float lo, float hi) { return !(v >= lo) ? lo : v > hi ? hi : v; }

/* parameters behind a lock, the IXAPOParameters tear-off and in-place processing for the four effects */
template <class D, class P> class FxXapo : public XapoBase<D> {
protected:
    P p_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
public:
    FxXapo(const GUID &clsid, const char *name, const P &def)
        : XapoBase<D>(clsid, name, XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_FRAMERATE_MUST_MATCH | XAPO_FLAG_INPLACE_SUPPORTED), p_(def) {}
    ~FxXapo() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IXAPOParameters) { auto *p = new (std::nothrow) XapoParams<D>(static_cast<D *>(this)); if (!p) { *out = nullptr; return E_OUTOFMEMORY; } *out = static_cast<IXAPOParameters *>(p); return S_OK; }
        return this->qi(*piid, out, { &IID_IXAPO });
    }
    void set_params(const void *p, UINT32 n)
    {
        if (!p || n != sizeof(P)) return;
        P v;
        memcpy(&v, p, sizeof v);
        tt::ScopedLock l(lock_);
        p_ = v;
        static_cast<D *>(this)->clamp();
        if (this->locked_) static_cast<D *>(this)->tune();
    }
    void get_params(void *p, UINT32 n)
    {
        if (!p || n != sizeof(P)) return;
        P v;
        { tt::ScopedLock l(lock_); v = p_; }
        memcpy(p, &v, sizeof v);
    }
    bool idle() { return false; }   /* the effect leaves the samples as they are */
    void locked() { tt::ScopedLock l(lock_); static_cast<D *>(this)->reset_state(); static_cast<D *>(this)->tune(); }
    void WINAPI Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (!in || !out || !this->locked_) return;
        if (!tt_mem_readable(in, sizeof(*in)) || !tt_mem_writable(out, sizeof(*out))) return;
        XAPO_PROCESS_BUFFER_PARAMETERS in_s = *in;
        XAPO_PROCESS_BUFFER_PARAMETERS out_s = *out;
        if (!in_s.pBuffer || !out_s.pBuffer) return;
        UINT32 n = in_s.ValidFrameCount, ch = this->in_ch_;
        uint64_t bytes64 = (uint64_t)n * (uint64_t)ch * sizeof(float);
        if (bytes64 > SIZE_MAX) return;
        size_t bytes = (size_t)bytes64;
        if (bytes) {
            if (!tt_mem_readable(in_s.pBuffer, bytes) || !tt_mem_writable(out_s.pBuffer, bytes)) return;
            if (out_s.pBuffer != in_s.pBuffer) memcpy(out_s.pBuffer, in_s.pBuffer, bytes);
        }
        out->ValidFrameCount = n;
        out->BufferFlags = in_s.BufferFlags;
        if (!enabled || static_cast<D *>(this)->idle()) return;
        /* a program may call this itself: its samples are copied in and out without the lock */
        float x[FX_CHUNK], *o = (float *)out_s.pBuffer;
        for (UINT32 k = 0, step = FX_CHUNK / ch; k < n; k += step, o += (size_t)step * ch) {
            UINT32 m = n - k < step ? n - k : step;
            memcpy(x, o, (size_t)m * ch * sizeof(float));
            {
                tt::ScopedLock l(lock_);
                static_cast<D *>(this)->run(x, m, ch, in_s.BufferFlags == 1 /* XAPO_BUFFER_VALID */);
            }
            memcpy(o, x, (size_t)m * ch * sizeof(float));
        }
    }
};

class FXEq final : public FxXapo<FXEq, FXEQ_PARAMETERS> {
    struct Band { float b0 = 1, b1 = 0, b2 = 0, a1 = 0, a2 = 0; std::vector<float> z1, z2; } band_[4];
public:
    explicit FXEq(const GUID &c) : FxXapo(c, "FXEQ", { 100, 1, 1, 800, 1, 1, 2000, 1, 1, 10000, 1, 1 }) {}
    void clamp()
    {
        float *f = &p_.FrequencyCenter0;
        for (int b = 0; b < 4; b++) { f[3 * b] = clampf(f[3 * b], 20, 20000); f[3 * b + 1] = clampf(f[3 * b + 1], 0.126f, 7.94f); f[3 * b + 2] = clampf(f[3 * b + 2], 0.1f, 2.0f); }
    }
    static bool flat(const Band &b) { return b.b0 == 1 && b.b1 == b.a1 && b.b2 == b.a2; }   /* unity gain */
    bool idle()
    {
        tt::ScopedLock l(lock_);
        for (const Band &b : band_) if (!flat(b)) return false;
        return true;
    }
    void reset_state() { for (Band &b : band_) { b.z1.assign(in_ch_, 0.0f); b.z2.assign(in_ch_, 0.0f); } }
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
    void run(float *x, UINT32 n, UINT32 ch, bool)
    {
        for (Band &b : band_) {
            if (flat(b)) continue;
            for (UINT32 c = 0; c < ch && c < b.z1.size(); c++)
                for (UINT32 i = 0; i < n; i++) {
                    float v = x[i * ch + c], y = b.b0 * v + b.z1[c];
                    b.z1[c] = b.b1 * v - b.a1 * y + b.z2[c];
                    b.z2[c] = b.b2 * v - b.a2 * y;
                    x[i * ch + c] = y;
                }
        }
    }
};

class FXEcho final : public FxXapo<FXEcho, FXECHO_PARAMETERS> {
    std::vector<float> line_;
    size_t pos_ = 0, len_ = 1;
    float max_delay_ = 2000;   /* ms, FXECHO_INITDATA */
public:
    explicit FXEcho(const GUID &c) : FxXapo(c, "FXEcho", { 0.5f, 0.5f, 500 }) {}
    HRESULT WINAPI Initialize(const void *data, UINT32 size) override
    {
        if (!data) return S_OK;
        if (size != sizeof(FXECHO_INITDATA)) return E_INVALIDARG;
        float m = ((const FXECHO_INITDATA *)data)->MaxDelay;
        if (!(m >= 1 && m <= 2000)) return E_INVALIDARG;
        max_delay_ = m;
        clamp();
        return S_OK;
    }
    void clamp() { p_.WetDryMix = clampf(p_.WetDryMix, 0, 1); p_.Feedback = clampf(p_.Feedback, 0, 1); p_.Delay = clampf(p_.Delay, 1, max_delay_); }
    void reset_state() { len_ = (size_t)((rate_ ? rate_ : 48000) * max_delay_ / 1000) + 2; line_.assign(len_ * in_ch_, 0.0f); pos_ = 0; }
    void tune() {}
    void run(float *x, UINT32 n, UINT32 ch, bool)
    {
        if (line_.size() < len_ * ch) return;
        size_t d = (size_t)(p_.Delay * (rate_ ? rate_ : 48000) / 1000 + 0.5f);
        if (d < 1) d = 1;
        if (d >= len_) d = len_ - 1;
        float wet = p_.WetDryMix, fb = p_.Feedback;
        for (UINT32 i = 0; i < n; i++) {
            size_t rd = (pos_ + len_ - d) % len_;
            for (UINT32 c = 0; c < ch; c++) {
                float v = x[i * ch + c], e = line_[rd * ch + c];
                line_[pos_ * ch + c] = v + fb * e;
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
    void clamp()
    {
        p_.Release = p_.Release < 1 ? 1 : p_.Release > 20 ? 20 : p_.Release;
        p_.Loudness = p_.Loudness < 1 ? 1 : p_.Loudness > 1800 ? 1800 : p_.Loudness;
    }
    void reset_state() { gr_ = 1; }
    void tune()
    {
        gain_ = p_.Loudness / 1000.0f;
        rel_ = expf(-1.0f / (p_.Release * 0.01f * (rate_ ? rate_ : 48000)));
    }
    void run(float *x, UINT32 n, UINT32 ch, bool)
    {
        const float ceiling = 0.98855f;   /* -0.1 dBFS */
        for (UINT32 i = 0; i < n; i++) {
            float peak = 0;
            for (UINT32 c = 0; c < ch; c++) { float a = fabsf(x[i * ch + c] * gain_); if (a > peak) peak = a; }
            float want = peak > ceiling ? ceiling / peak : 1.0f;
            gr_ = want < gr_ ? want : want - (want - gr_) * rel_;
            for (UINT32 c = 0; c < ch; c++) x[i * ch + c] *= gain_ * gr_;
        }
    }
};

/* a small reverberator: 4 damped combs into 2 all-passes per channel; the room size sets the decay,
 * the diffusion the all-pass gain; the reverb adds to the dry signal */
class FXReverbFx final : public FxXapo<FXReverbFx, FXREVERB_PARAMETERS> {
    struct Line { std::vector<float> d; size_t i = 0; float lp = 0; };
    std::vector<Line> comb_, ap_;   /* 4 / 2 per channel */
    float fb_[4] = {}, apg_ = 0.5f;
public:
    explicit FXReverbFx(const GUID &c) : FxXapo(c, "FXReverb", { 0.9f, 0.6f }) {}
    void clamp() { p_.Diffusion = clampf(p_.Diffusion, 0, 1); p_.RoomSize = clampf(p_.RoomSize, 0.0001f, 1); }
    void reset_state()
    {
        static const unsigned cl[4] = { 1557, 1617, 1491, 1422 }, al[2] = { 225, 556 };
        float sc = (rate_ ? rate_ : 48000) / 44100.0f;
        comb_.assign(4 * in_ch_, Line());
        ap_.assign(2 * in_ch_, Line());
        for (UINT32 c = 0; c < in_ch_; c++) {
            for (int k = 0; k < 4; k++) comb_[c * 4 + k].d.assign((size_t)((cl[k] + 23 * (c & 1)) * sc) + 1, 0.0f);
            for (int k = 0; k < 2; k++) ap_[c * 2 + k].d.assign((size_t)((al[k] + 23 * (c & 1)) * sc) + 1, 0.0f);
        }
    }
    void tune()
    {
        float rt = 0.1f + 3.9f * p_.RoomSize, rate = (float)(rate_ ? rate_ : 48000);
        for (int k = 0; k < 4 && k < (int)comb_.size(); k++) fb_[k] = powf(10.0f, -3.0f * comb_[k].d.size() / (rt * rate));
        apg_ = 0.2f + 0.5f * p_.Diffusion;
    }
    void run(float *x, UINT32 n, UINT32 ch, bool)
    {
        if (comb_.size() < 4 * ch) return;
        for (UINT32 i = 0; i < n; i++)
            for (UINT32 c = 0; c < ch; c++) {
                float v = x[i * ch + c], acc = 0;
                for (int k = 0; k < 4; k++) {
                    Line &l = comb_[c * 4 + k];
                    float y = l.d[l.i];
                    l.lp = y * 0.8f + l.lp * 0.2f;
                    l.d[l.i] = v + l.lp * fb_[k];
                    if (++l.i == l.d.size()) l.i = 0;
                    acc += y;
                }
                acc *= 0.25f;
                for (int k = 0; k < 2; k++) {
                    Line &a = ap_[c * 2 + k];
                    float b = a.d[a.i];
                    a.d[a.i] = acc + apg_ * b;
                    acc = b - apg_ * (acc + apg_ * b);
                    if (++a.i == a.d.size()) a.i = 0;
                }
                x[i * ch + c] = v + acc;
            }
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

X3DVEC sub(X3DVEC a, X3DVEC b) { return { a.x - b.x, a.y - b.y, a.z - b.z }; }
float dot(X3DVEC a, X3DVEC b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
X3DVEC cross(X3DVEC a, X3DVEC b) { return { a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x }; }
float len(X3DVEC a) { return sqrtf(dot(a, a)); }
X3DVEC scale(X3DVEC a, float s) { return { a.x * s, a.y * s, a.z * s }; }
X3DVEC norm(X3DVEC a) { float l = len(a); return l > 1e-7f ? scale(a, 1.0f / l) : X3DVEC{ 0, 0, 0 }; }

/* piecewise linear in distance / scaler; the default volume curve is the inverse law */
float curve(const X3DAUDIO_DISTANCE_CURVE *c, float nd, const X3DAUDIO_DISTANCE_CURVE_POINT *def, UINT32 ndef)
{
    const X3DAUDIO_DISTANCE_CURVE_POINT *p = c && c->pPoints && c->PointCount ? c->pPoints : def;
    UINT32 n = c && c->pPoints && c->PointCount ? c->PointCount : ndef;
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
    float span = dl + dr, t = span > 0 ? dl / span : 0.5f;
    out[best_l] += gain * cosf(t * X3D_PI / 2);
    out[best_r] += gain * sinf(t * X3D_PI / 2);
}
} // namespace

static HRESULT x3d_init(UINT32 mask, float speed, BYTE *handle)
{
    if (!handle || !(speed >= 0.000001f)) return E_INVALIDARG;   /* FLT_MIN and up */
    UINT32 n = __builtin_popcount(mask & 0x3FFFF);
    if (!n) return E_INVALIDARG;
    X3DHandle h = { mask, speed, n, { 0, 0 } };
    memcpy(handle, &h, sizeof h);
    return S_OK;
}
static CDECL HRESULT tt_X3DAudioInitialize(UINT32 mask, float speed, BYTE *handle) { return x3d_init(mask, speed, handle); }

static bool x3d_curve_ok(const X3DAUDIO_DISTANCE_CURVE *c)
{
    size_t bytes = 0;
    return c && tt_mem_readable(c, sizeof(*c)) && c->pPoints && c->PointCount &&
           c->PointCount <= 4096u &&
           tt::checked_mul((size_t)c->PointCount, sizeof(X3DAUDIO_DISTANCE_CURVE_POINT), &bytes) &&
           tt_mem_readable(c->pPoints, bytes);
}

static CDECL void tt_X3DAudioCalculate(const BYTE *handle, const X3DAUDIO_LISTENER *l, const X3DAUDIO_EMITTER *e, UINT32 flags, X3DAUDIO_DSP_SETTINGS *dsp)
{
    if (!handle || !l || !e || !dsp) return;
    if (!tt_mem_readable(handle, sizeof(X3DHandle)) || !tt_mem_readable(l, sizeof(*l)) ||
        !tt_mem_readable(e, sizeof(*e)) || !tt_mem_writable(dsp, sizeof(*dsp))) return;
    X3DHandle h;
    memcpy(&h, handle, sizeof h);
    X3DVEC front = norm(l->OrientFront), top = norm(l->OrientTop), right = cross(top, front);   /* left-handed */
    X3DVEC d = sub(e->Position, l->Position);
    float dist = len(d), scaler = e->CurveDistanceScaler > 0 ? e->CurveDistanceScaler : 1.0f, nd = dist / scaler;
    dsp->EmitterToListenerDistance = dist;
    static const X3DAUDIO_DISTANCE_CURVE_POINT lpf_direct[] = { { 0, 1.0f }, { 1, 0.75f } }, lpf_reverb[] = { { 0, 0.75f }, { 1, 0.75f } },
                                               reverb[] = { { 0, 1.0f }, { 1, 0.0f } };
    float att;
    if (x3d_curve_ok(e->pVolumeCurve)) att = curve(e->pVolumeCurve, nd, nullptr, 0);
    else att = nd <= 1.0f ? 1.0f : 1.0f / nd;   /* inverse square law (intensity), as amplitude */
    /* listener and emitter cones */
    X3DVEC to_listener = norm(scale(d, -1.0f)), to_emitter = norm(d);
    float cone_vol = 1, cone_lpf = 1, cone_rev = 1;
    if (e->pCone && tt_mem_readable(e->pCone, sizeof(*e->pCone)) && dist > 0) {
        float a = acosf(fmaxf(-1, fminf(1, dot(norm(e->OrientFront), to_listener))));
        cone_vol *= cone_value(e->pCone, a, e->pCone->InnerVolume, e->pCone->OuterVolume);
        cone_lpf *= cone_value(e->pCone, a, e->pCone->InnerLPF, e->pCone->OuterLPF);
        cone_rev *= cone_value(e->pCone, a, e->pCone->InnerReverb, e->pCone->OuterReverb);
    }
    if (l->pCone && tt_mem_readable(l->pCone, sizeof(*l->pCone)) && dist > 0) {
        float a = acosf(fmaxf(-1, fminf(1, dot(front, to_emitter))));
        cone_vol *= cone_value(l->pCone, a, l->pCone->InnerVolume, l->pCone->OuterVolume);
        cone_lpf *= cone_value(l->pCone, a, l->pCone->InnerLPF, l->pCone->OuterLPF);
        cone_rev *= cone_value(l->pCone, a, l->pCone->InnerReverb, l->pCone->OuterReverb);
    }
    if (flags & X3D_MATRIX && dsp->pMatrixCoefficients) {
        float az[18]; bool lfe[18], skip[18];
        UINT32 n = speakers(h.mask, az, lfe), src = e->ChannelCount ? e->ChannelCount : 1;
        size_t mat_elems = 0, mat_bytes = 0;
        if (src <= XAUDIO2_MAX_AUDIO_CHANNELS && dsp->DstChannelCount <= XAUDIO2_MAX_AUDIO_CHANNELS &&
            tt::checked_mul((size_t)src, (size_t)dsp->DstChannelCount, &mat_elems) &&
            tt::checked_mul(mat_elems, sizeof(float), &mat_bytes) &&
            tt_mem_writable(dsp->pMatrixCoefficients, mat_bytes)) {
            for (UINT32 i = 0; i < n; i++) skip[i] = lfe[i] || ((flags & X3D_ZEROCENTER) && az[i] == 0 && (h.mask & 4) && i == (UINT32)__builtin_popcount(h.mask & 3));
            float *m = dsp->pMatrixCoefficients;
            memset(m, 0, mat_bytes);
            float lfe_gain = x3d_curve_ok(e->pLFECurve) ? curve(e->pLFECurve, nd, nullptr, 0) : att;
            X3DVEC etop = norm(e->OrientTop), efront = norm(e->OrientFront), eright = cross(etop, efront);
            bool az_ok = e->pChannelAzimuths && tt_mem_readable(e->pChannelAzimuths, (size_t)src * sizeof(float));
            for (UINT32 s = 0; s < src; s++) {
                X3DVEC p = d;
                if (src > 1) {   /* multichannel emitters: channels on a circle around the emitter */
                    float ca = az_ok ? e->pChannelAzimuths[s] : 0;
                    p = { d.x + (eright.x * sinf(ca) + efront.x * cosf(ca)) * e->ChannelRadius, d.y + (eright.y * sinf(ca) + efront.y * cosf(ca)) * e->ChannelRadius,
                          d.z + (eright.z * sinf(ca) + efront.z * cosf(ca)) * e->ChannelRadius };
                    if (az_ok && e->pChannelAzimuths[s] == 2 * X3D_PI) {   /* X3DAUDIO_2PI: an LFE channel */
                        for (UINT32 k = 0; k < n && k < dsp->DstChannelCount; k++) if (lfe[k]) m[(size_t)k * src + s] = lfe_gain;
                        continue;
                    }
                }
                float tmp[18] = {}, x = dot(p, right), z = dot(p, front), pl = len(p);
                float a = atan2f(x, z), gain = att * cone_vol;
                float inner = e->InnerRadius > 0 && pl < e->InnerRadius ? 1.0f - pl / e->InnerRadius : 0.0f;   /* inside: spread over all speakers */
                if (pl > 1e-6f) pan(a, az, skip, n, gain * (1.0f - inner), tmp);
                else inner = 1.0f;
                if (inner > 0) {
                    UINT32 cnt = 0;
                    for (UINT32 k = 0; k < n; k++) cnt += !skip[k];
                    for (UINT32 k = 0; k < n; k++) if (!skip[k]) tmp[k] += gain * inner / sqrtf((float)(cnt ? cnt : 1));
                }
                for (UINT32 k = 0; k < n && k < dsp->DstChannelCount; k++) {
                    if (lfe[k] && (flags & X3D_REDIRECT_TO_LFE)) tmp[k] = lfe_gain;
                    m[(size_t)k * src + s] = tmp[k];
                }
            }
        }
    }
    if (flags & X3D_DELAY && dsp->pDelayTimes && dsp->DstChannelCount <= XAUDIO2_MAX_AUDIO_CHANNELS &&
        tt_mem_writable(dsp->pDelayTimes, (size_t)dsp->DstChannelCount * sizeof(float))) {   /* interaural delay, stereo only */
        for (UINT32 i = 0; i < dsp->DstChannelCount; i++) dsp->pDelayTimes[i] = 0;
        if (h.mask == 3 && dist > 0 && dsp->DstChannelCount >= 2) {
            float x = dot(d, right) / dist, itd = 1000.0f * 0.0875f * fabsf(x) / h.speed_of_sound;
            dsp->pDelayTimes[x > 0 ? 0 : 1] = itd;   /* the ear away from the source hears it later */
        }
    }
    if (flags & X3D_LPF_DIRECT) dsp->LPFDirectCoefficient = curve(x3d_curve_ok(e->pLPFDirectCurve) ? e->pLPFDirectCurve : nullptr, nd, lpf_direct, 2) * cone_lpf;
    if (flags & X3D_LPF_REVERB) dsp->LPFReverbCoefficient = curve(x3d_curve_ok(e->pLPFReverbCurve) ? e->pLPFReverbCurve : nullptr, nd, lpf_reverb, 2) * cone_lpf;
    if (flags & X3D_REVERB) dsp->ReverbLevel = curve(x3d_curve_ok(e->pReverbCurve) ? e->pReverbCurve : nullptr, nd, reverb, 2) * cone_rev;
    if (flags & X3D_DOPPLER) {
        float c = h.speed_of_sound, ds = e->DopplerScaler > 0 ? e->DopplerScaler : 1.0f;
        float ve = 0, vl = 0;
        if (dist > 0) {
            X3DVEC u = to_listener;   /* from the emitter towards the listener */
            ve = dot(e->Velocity, u) * ds;
            vl = dot(l->Velocity, u) * ds;
            float lim = c * 0.5f;   /* keep the factor finite */
            ve = fmaxf(-lim, fminf(lim, ve));
            vl = fmaxf(-lim, fminf(lim, vl));
        }
        dsp->EmitterVelocityComponent = ve;
        dsp->ListenerVelocityComponent = vl;
        dsp->DopplerFactor = (c - vl) / (c - ve);
    }
    if (flags & X3D_EMITTER_ANGLE) dsp->EmitterToListenerAngle = dist > 0 ? acosf(fmaxf(-1, fminf(1, dot(norm(e->OrientFront), to_listener)))) : 0;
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
    if (!out) return E_POINTER;
    auto *p = new (std::nothrow) VolumeMeter(CLSID_AudioVolumeMeter_29);
    if (!p) { *out = nullptr; return E_OUTOFMEMORY; }
    *out = p;
    return S_OK;
}
static WINAPI HRESULT tt_CreateAudioReverb(tt::IUnknown **out)
{
    if (!out) return E_POINTER;
    auto *p = new (std::nothrow) Reverb(CLSID_AudioReverb_29);
    if (!p) { *out = nullptr; return E_OUTOFMEMORY; }
    *out = p;
    return S_OK;
}
/* CreateFX of xaudio2_8/2_9: the xapofx effects and the 2.9 AudioVolumeMeter/AudioReverb by their CLSIDs. The
 * CLSIDs of XAudio 2.0-2.7 and of xapofx1_x are the DirectX runtime's (its DLLs, src/redist.cpp): not known here,
 * as in Windows' xaudio2_9. */
static HRESULT create_fx(const GUID *clsid, tt::IUnknown **out, const void *init, UINT32 size)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid) return E_POINTER;
    tt::IUnknown *x = nullptr;
    if (*clsid == CLSID_FXEQ) x = new FXEq(*clsid);
    else if (*clsid == CLSID_FXEcho) x = new FXEcho(*clsid);
    else if (*clsid == CLSID_FXMasteringLimiter) x = new FXLimiter(*clsid);
    else if (*clsid == CLSID_FXReverb) x = new FXReverbFx(*clsid);
    else if (*clsid == CLSID_AudioVolumeMeter_29) x = new VolumeMeter(*clsid);
    else if (*clsid == CLSID_AudioReverb_29) x = new Reverb(*clsid);
    else return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE: no such effect */
    if (init && size) {   /* through the effect's IXAPO */
        IXAPO *xapo = nullptr;
        HRESULT hr = x->QueryInterface(IID_IXAPO, (void **)&xapo);
        if (hr == S_OK) { hr = xapo->Initialize(init, size); xapo->Release(); }
        if (hr != S_OK) { x->Release(); return hr; }
    }
    *out = x;
    return S_OK;
}
static CDECL HRESULT tt_CreateFX(const GUID *clsid, tt::IUnknown **out, const void *init, UINT32 size) { return create_fx(clsid, out, init, size); }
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
