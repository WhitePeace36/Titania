/* dsound_fx.cpp: the standard effects and the effect DMOs (split from dsound.cpp) */
#include "dsound_internal.h"
#include "com.h"
#include "ole32_storage.h"
#include "util/com_alloc.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/read_once.h"
#include "util/sysv_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/try_alloc.h"
#include <atomic>
#include <new>

namespace tt_ds {

/* ------------------------------------------------------------------ the standard effects */

TT_GUID(GUID_DSFX_STANDARD_GARGLE, 0xDAFD8210, 0x5711, 0x4B91, 0x9F, 0xE3, 0xF7, 0x5B, 0x7A, 0xE2, 0x79, 0xBF);
TT_GUID(GUID_DSFX_STANDARD_CHORUS, 0xEFE6629C, 0x81F7, 0x4281, 0xBD, 0x91, 0xC9, 0xD6, 0x04, 0xA9, 0x5A, 0xF6);
TT_GUID(GUID_DSFX_STANDARD_FLANGER, 0xEFCA3D92, 0xDFD8, 0x4672, 0xA6, 0x03, 0x74, 0x20, 0x89, 0x4B, 0xAD, 0x98);
TT_GUID(GUID_DSFX_STANDARD_ECHO, 0xEF3E932C, 0xD40B, 0x4F51, 0x8C, 0xCF, 0x3F, 0x98, 0xF1, 0xB2, 0x9D, 0x5D);
TT_GUID(GUID_DSFX_STANDARD_DISTORTION, 0xEF114C90, 0xCD1D, 0x484E, 0x96, 0xE5, 0x09, 0xCF, 0xAF, 0x91, 0x2A, 0x21);
TT_GUID(GUID_DSFX_STANDARD_COMPRESSOR, 0xEF011F79, 0x4000, 0x406D, 0x87, 0xAF, 0xBF, 0xFB, 0x3F, 0xC3, 0x9D, 0x57);
TT_GUID(GUID_DSFX_STANDARD_PARAMEQ, 0x120CED89, 0x3BF4, 0x4173, 0xA1, 0x32, 0x3C, 0xB4, 0x06, 0xCF, 0x32, 0x31);
TT_GUID(GUID_DSFX_STANDARD_I3DL2REVERB, 0xEF985E71, 0xD5C7, 0x42D4, 0xBA, 0x4D, 0x2D, 0x07, 0x3E, 0x2E, 0x96, 0xF4);
TT_GUID(GUID_DSFX_WAVES_REVERB, 0x87FC0268, 0x9A55, 0x4360, 0x95, 0xAA, 0x00, 0x4A, 0x1D, 0x9D, 0xE2, 0x6C);
TT_GUID(IID_IDirectSoundFXGargle, 0xD616F352, 0xD622, 0x11CE, 0xAA, 0xC5, 0x00, 0x20, 0xAF, 0x0B, 0x99, 0xA3);
TT_GUID(IID_IDirectSoundFXChorus, 0x880842E3, 0x145F, 0x43E6, 0xA9, 0x34, 0xA7, 0x18, 0x06, 0xE5, 0x05, 0x47);
TT_GUID(IID_IDirectSoundFXFlanger, 0x903E9878, 0x2C92, 0x4072, 0x9B, 0x2C, 0xEA, 0x68, 0xF5, 0x39, 0x67, 0x83);
TT_GUID(IID_IDirectSoundFXEcho, 0x8BD28EDF, 0x50DB, 0x4E92, 0xA2, 0xBD, 0x44, 0x54, 0x88, 0xD1, 0xED, 0x42);
TT_GUID(IID_IDirectSoundFXDistortion, 0x8ECF4326, 0x455F, 0x4D8B, 0xBD, 0xA9, 0x8D, 0x5D, 0x3E, 0x9E, 0x3E, 0x0B);
TT_GUID(IID_IDirectSoundFXCompressor, 0x4BBD1154, 0x62F6, 0x4E2C, 0xA1, 0x5C, 0xD3, 0xB6, 0xC4, 0x17, 0xF7, 0xA0);
TT_GUID(IID_IDirectSoundFXParamEq, 0xC03CA9FE, 0xFE90, 0x4204, 0x80, 0x78, 0x82, 0x33, 0x4C, 0xD1, 0x77, 0xDA);
TT_GUID(IID_IDirectSoundFXI3DL2Reverb, 0x4B166A6A, 0x0D66, 0x43F3, 0x80, 0xE3, 0xEE, 0x62, 0x80, 0xDE, 0xE1, 0xA4);
TT_GUID(IID_IDirectSoundFXWavesReverb, 0x46858C3A, 0x0DC6, 0x45E3, 0xB7, 0x60, 0xD4, 0xEE, 0xF1, 0x6C, 0xB3, 0x25);

constexpr float PI_F = 3.14159265358979f;
inline bool in(float v, float lo, float hi) { return v >= lo && v <= hi; }   /* false for NaN */
inline float db_gain(float db) { return powf(10.0f, db / 20.0f); }

/* RBJ biquads, transposed direct form II, per channel */
struct Biquad {
    float b0 = 1, b1 = 0, b2 = 0, a1 = 0, a2 = 0, z1[MAX_CH] = {}, z2[MAX_CH] = {};
    void peaking(float rate, float f, float octaves, float gain_db)
    {
        float A = powf(10.0f, gain_db / 40.0f), w = 2 * PI_F * f / rate, s = sinf(w);
        float alpha = s * sinhf(logf(2.0f) / 2 * octaves * w / s);
        float a0 = 1 + alpha / A;
        b0 = (1 + alpha * A) / a0; b1 = -2 * cosf(w) / a0; b2 = (1 - alpha * A) / a0; a1 = b1; a2 = (1 - alpha / A) / a0;
    }
    void bandpass(float rate, float f, float q)   /* 0 dB peak gain */
    {
        float w = 2 * PI_F * f / rate, alpha = sinf(w) / (2 * q), a0 = 1 + alpha;
        b0 = alpha / a0; b1 = 0; b2 = -alpha / a0; a1 = -2 * cosf(w) / a0; a2 = (1 - alpha) / a0;
    }
    inline float run(float x, unsigned c)
    {
        float y = b0 * x + z1[c];
        z1[c] = b1 * x - a1 * y + z2[c];
        z2[c] = b2 * x - a2 * y;
        return y;
    }
};
/* a delay line per channel, sized once in configure() */
struct Delay {
    std::vector<float> buf;
    unsigned len = 1, pos = 0, ch = 1;
    bool init(unsigned frames, unsigned c)
    {
        unsigned nlen = frames < 2 ? 2 : frames;
        size_t n = 0;
        if (!tt::checked_mul((size_t)nlen, (size_t)c, &n) || !tt::try_vec_grow(buf, n)) return false;
        len = nlen; ch = c;
        buf.assign(n, 0.0f);
        pos = 0;
        return true;
    }
    inline float tap(float d, unsigned c) const   /* d samples back (fractional), linear interpolation */
    {
        if (d < 1) d = 1;
        if (d > len - 2) d = (float)(len - 2);
        unsigned di = (unsigned)d;
        float fr = d - di;
        unsigned i0 = (pos + len - di) % len, i1 = (i0 + len - 1) % len;
        return buf[(size_t)i0 * ch + c] * (1 - fr) + buf[(size_t)i1 * ch + c] * fr;
    }
    inline void put(float v, unsigned c) { buf[(size_t)pos * ch + c] = v; }
    inline void advance() { if (++pos == len) pos = 0; }
};

struct GargleCore final : FxCore {
    DSFXGargle p = { 20, 0 };
    double phase = 0;
    static bool valid(const DSFXGargle &q) { return q.dwRateHz >= 1 && q.dwRateHz <= 1000 && q.dwWaveShape <= 1; }
    bool configure(unsigned r, unsigned c) override { rate = r; ch = c; phase = 0; return true; }
    bool flush(unsigned r, unsigned c)
    {
        pthread_mutex_t *dl = dev_lock();
        if (dl) pthread_mutex_lock(dl);
        configure(r, c);
        if (dl) pthread_mutex_unlock(dl);
        return true;
    }
    void update() {}
    void process(float *buf, UINT32 frames) override
    {
        double inc = (double)p.dwRateHz / rate;
        for (UINT32 i = 0; i < frames; i++) {
            float m = p.dwWaveShape ? (phase < 0.5 ? 1.0f : 0.0f) : (float)(phase < 0.5 ? 2 * phase : 2 - 2 * phase);
            for (unsigned c = 0; c < ch; c++) buf[i * ch + c] *= m;
            phase += inc;
            if (phase >= 1) phase -= 1;
        }
    }
};

/* chorus and flanger: a delay modulated by a low-frequency oscillator, with feedback */
template <bool Flanger> struct ModCore final : FxCore {
    DSFXChorus p = Flanger ? DSFXChorus{ 50, 100, -50, 0.25f, 1, 2, 2 } : DSFXChorus{ 50, 10, 25, 1.1f, 1, 16, 3 };
    Delay d;
    double phase = 0;
    static bool valid(const DSFXChorus &q)
    {
        return in(q.fWetDryMix, 0, 100) && in(q.fDepth, 0, 100) && in(q.fFeedback, -99, 99) && in(q.fFrequency, 0, 10) &&
               q.lWaveform >= 0 && q.lWaveform <= 1 && in(q.fDelay, 0, Flanger ? 4 : 20) && q.lPhase >= 0 && q.lPhase <= 4;
    }
    bool configure(unsigned r, unsigned c) override
    {
        Delay fresh;
        if (!fresh.init((unsigned)((uint64_t)r * (Flanger ? 10 : 45) / 1000 + 4), c)) return false;
        rate = r; ch = c; phase = 0;
        std::swap(d, fresh);
        return true;
    }
    bool flush(unsigned r, unsigned c)
    {
        Delay fresh;
        if (!fresh.init((unsigned)((uint64_t)r * (Flanger ? 10 : 45) / 1000 + 4), c)) return false;
        pthread_mutex_t *dl = dev_lock();
        if (dl) pthread_mutex_lock(dl);
        rate = r; ch = c; phase = 0;
        std::swap(d, fresh);
        if (dl) pthread_mutex_unlock(dl);
        return true;
    }
    void update() {}
    static inline void fast_sincos(double x, double &s, double &c)
    {
        constexpr double INV_PIO2 = 0.636619772367581343076;
        constexpr double PIO2 = 1.570796326794896619231;
        double qd = x * INV_PIO2 + (x >= 0.0 ? 0.5 : -0.5);
        int64_t q = (int64_t)qd;
        double r = x - (double)q * PIO2;
        double r2 = r * r;
        double sr = r * (1.0 + r2 * (-1.0 / 6.0 + r2 * (1.0 / 120.0 + r2 * (-1.0 / 5040.0 + r2 * (1.0 / 362880.0 - r2 / 39916800.0)))));
        double cr = 1.0 + r2 * (-0.5 + r2 * (1.0 / 24.0 + r2 * (-1.0 / 720.0 + r2 * (1.0 / 40320.0 - r2 / 3628800.0))));
        switch (q & 3) {
        case 0: s = sr; c = cr; break;
        case 1: s = cr; c = -sr; break;
        case 2: s = -sr; c = -cr; break;
        default: s = -cr; c = sr; break;
        }
    }
    void process(float *buf, UINT32 frames) override
    {
        if (!frames) return;
        float mix = p.fWetDryMix / 100, one_m_mix = 1 - mix, fb = p.fFeedback / 100;
        float base = p.fDelay * rate / 1000, half_depth = 0.5f * (p.fDepth / 100);
        double inc = p.fFrequency / rate;
        if (p.lWaveform) {
            constexpr double TWO_PI = 6.283185307179586476925;
            double ang = TWO_PI * phase, step = TWO_PI * inc;
            double s, co, ds, dc;
            fast_sincos(ang, s, co);
            fast_sincos(step, ds, dc);
            LONG ph_mode = p.lPhase;   /* 0:-180, 1:-90, 2:0, 3:+90, 4:+180 deg */
            for (UINT32 i = 0; i < frames; i++) {
                float lfo0 = (float)s;
                float lfo1 = ph_mode == 2 ? lfo0 : ph_mode == 1 ? (float)(-co) : ph_mode == 3 ? (float)co : -lfo0;
                for (unsigned c = 0; c < ch; c++) {
                    float lfo = (c & 1) ? lfo1 : lfo0;
                    float x = buf[i * ch + c], wet = d.tap(base * (1 + half_depth * lfo) + 1, c);
                    d.put(x + fb * wet, c);
                    buf[i * ch + c] = x * one_m_mix + wet * mix;
                }
                d.advance();
                double ns = s * dc + co * ds;
                co = co * dc - s * ds;
                s = ns;
                if ((i & 1023u) == 1023u) {
                    double r = 0.5 * (3.0 - (s * s + co * co));
                    s *= r; co *= r;
                }
            }
            phase += inc * frames;
            if (phase >= 1.0) phase -= (double)(uint64_t)phase;
        } else {
            double off = (p.lPhase - 2) * 0.25;   /* -180 .. +180 degrees between the channels */
            for (UINT32 i = 0; i < frames; i++) {
                float lfo0 = (float)(phase < 0.5 ? 4 * phase - 1 : 3 - 4 * phase);
                float lfo1 = lfo0;
                if (ch > 1 && off != 0) {
                    double ph1 = phase + off;
                    if (ph1 < 0) ph1 += 1;
                    else if (ph1 >= 1) ph1 -= 1;
                    lfo1 = (float)(ph1 < 0.5 ? 4 * ph1 - 1 : 3 - 4 * ph1);
                }
                for (unsigned c = 0; c < ch; c++) {
                    float lfo = (c & 1) ? lfo1 : lfo0;
                    float x = buf[i * ch + c], wet = d.tap(base * (1 + half_depth * lfo) + 1, c);
                    d.put(x + fb * wet, c);
                    buf[i * ch + c] = x * one_m_mix + wet * mix;
                }
                d.advance();
                phase += inc;
                if (phase >= 1) phase -= (int)phase;
            }
        }
    }
};

struct EchoCore final : FxCore {
    DSFXEcho p = { 50, 50, 500, 500, 0 };
    Delay d;
    static bool valid(const DSFXEcho &q)
    {
        return in(q.fWetDryMix, 0, 100) && in(q.fFeedback, 0, 100) && in(q.fLeftDelay, 1, 2000) && in(q.fRightDelay, 1, 2000) &&
               q.lPanDelay >= 0 && q.lPanDelay <= 1;
    }
    bool configure(unsigned r, unsigned c) override
    {
        Delay fresh;
        if (!fresh.init((unsigned)((uint64_t)r * 2 + 4), c)) return false;
        rate = r; ch = c;
        std::swap(d, fresh);
        return true;
    }
    bool flush(unsigned r, unsigned c)
    {
        Delay fresh;
        if (!fresh.init((unsigned)((uint64_t)r * 2 + 4), c)) return false;
        pthread_mutex_t *dl = dev_lock();
        if (dl) pthread_mutex_lock(dl);
        rate = r; ch = c;
        std::swap(d, fresh);
        if (dl) pthread_mutex_unlock(dl);
        return true;
    }
    void update() {}
    void process(float *buf, UINT32 frames) override
    {
        float mix = p.fWetDryMix / 100, fb = p.fFeedback / 100;
        float dl = p.fLeftDelay * rate / 1000, dr = p.fRightDelay * rate / 1000;
        for (UINT32 i = 0; i < frames; i++) {
            float wet[MAX_CH] = {};
            for (unsigned c = 0; c < ch; c++) wet[c] = d.tap(c & 1 ? dr : dl, c);
            for (unsigned c = 0; c < ch; c++) {
                float x = buf[i * ch + c];
                /* pan delay: the echoes alternate between the channels */
                float back = p.lPanDelay && (c ^ 1) < ch ? wet[c ^ 1] : wet[c];
                d.put(x + fb * back, c);
                buf[i * ch + c] = x * (1 - mix) + wet[c] * mix;
            }
            d.advance();
        }
    }
};

struct DistortionCore final : FxCore {
    DSFXDistortion p = { -18, 15, 2400, 2400, 8000 };
    Biquad post;
    float lp[MAX_CH] = {}, lpk = 1, drive = 1, norm = 1, gain = 1;
    static bool valid(const DSFXDistortion &q)
    {
        return in(q.fGain, -60, 0) && in(q.fEdge, 0, 100) && in(q.fPostEQCenterFrequency, 100, 8000) && in(q.fPostEQBandwidth, 100, 8000) &&
               in(q.fPreLowpassCutoff, 100, 8000);
    }
    bool configure(unsigned r, unsigned c) override { rate = r; ch = c; memset(lp, 0, sizeof lp); memset(post.z1, 0, sizeof post.z1); memset(post.z2, 0, sizeof post.z2); update(); return true; }
    bool flush(unsigned r, unsigned c)
    {
        pthread_mutex_t *dl = dev_lock();
        if (dl) pthread_mutex_lock(dl);
        configure(r, c);
        if (dl) pthread_mutex_unlock(dl);
        return true;
    }
    /* Padé [7/6] rational tanh on [-4.9717869, 4.9717869], clamped to +-1 outside (max err < 1e-4, zero libm calls). */
    static inline float fast_tanhf(float x)
    {
        constexpr float kLim = 4.97178686f;
        if (x >= kLim) return 1.0f;
        if (x <= -kLim) return -1.0f;
        float x2 = x * x;
        float num = x * (135135.0f + x2 * (17325.0f + x2 * (378.0f + x2)));
        float den = 135135.0f + x2 * (62370.0f + x2 * (3150.0f + x2 * 28.0f));
        return num / den;
    }
    void update()
    {
        float nyq = rate * 0.45f;
        lpk = 1 - expf(-2 * PI_F * (p.fPreLowpassCutoff < nyq ? p.fPreLowpassCutoff : nyq) / rate);
        drive = 1 + p.fEdge * 0.3f;
        norm = 1 / fast_tanhf(drive);
        float fc = p.fPostEQCenterFrequency < nyq ? p.fPostEQCenterFrequency : nyq;
        post.bandpass((float)rate, fc, fc / p.fPostEQBandwidth);
        gain = db_gain(p.fGain);
    }
    void process(float *buf, UINT32 frames) override
    {
        for (UINT32 i = 0; i < frames; i++)
            for (unsigned c = 0; c < ch; c++) {
                float &x = buf[i * ch + c];
                lp[c] += lpk * (x - lp[c]);
                x = gain * post.run(fast_tanhf(drive * lp[c]) * norm, c);
            }
    }
};

struct CompressorCore final : FxCore {
    DSFXCompressor p = { 0, 10, 200, -20, 3, 4 };
    Delay pre;
    float env = 0, att = 0, rel = 0, makeup = 1, thresh_lin = 0.1f, inv_thresh = 10.0f, slope = -2.0f / 3.0f;
    static bool valid(const DSFXCompressor &q)
    {
        return in(q.fGain, -60, 60) && in(q.fAttack, 0.01f, 500) && in(q.fRelease, 50, 3000) && in(q.fThreshold, -60, 0) &&
               in(q.fRatio, 1, 100) && in(q.fPredelay, 0, 4);
    }
    bool configure(unsigned r, unsigned c) override
    {
        Delay fresh;
        if (!fresh.init((unsigned)((uint64_t)r * 5 / 1000 + 4), c)) return false;
        rate = r; ch = c; env = 0;
        std::swap(pre, fresh);
        update();
        return true;
    }
    bool flush(unsigned r, unsigned c)
    {
        Delay fresh;
        if (!fresh.init((unsigned)((uint64_t)r * 5 / 1000 + 4), c)) return false;
        pthread_mutex_t *dl = dev_lock();
        if (dl) pthread_mutex_lock(dl);
        rate = r; ch = c; env = 0;
        std::swap(pre, fresh);
        update();
        if (dl) pthread_mutex_unlock(dl);
        return true;
    }
    void update()
    {
        att = expf(-1000.0f / (p.fAttack * rate));
        rel = expf(-1000.0f / (p.fRelease * rate));
        makeup = db_gain(p.fGain);
        thresh_lin = db_gain(p.fThreshold);
        inv_thresh = 1.0f / thresh_lin;
        slope = (1.0f / p.fRatio) - 1.0f;
    }
    /* Fast branchless IEEE-754 powf(x, p) = exp2f(p * log2f(x)) for x > 0 (max error < 6e-6 dB, zero libm calls). */
    static inline float fast_log2f(float x)
    {
        uint32_t u;
        memcpy(&u, &x, sizeof u);
        int32_t e = ((int32_t)u - 0x3f3504f3) >> 23;
        uint32_t mu = u - ((uint32_t)e << 23);
        float m;
        memcpy(&m, &mu, sizeof m);
        float t = (m - 1.0f) / (m + 1.0f);
        float t2 = t * t;
        float poly = (((1.0f / 7.0f) * t2 + (1.0f / 5.0f)) * t2 + (1.0f / 3.0f)) * t2 + 1.0f;
        return (float)e + 2.8853900817779268f * (t * poly);
    }
    static inline float fast_exp2f(float y)
    {
        if (y < -126.0f) return 0.0f;
        if (y > 127.0f) y = 127.0f;
        int32_t k = (int32_t)(y >= 0.0f ? (y + 0.5f) : (y - 0.5f));
        float z = (y - (float)k) * 0.6931471805599453f;
        float p = 1.0f + z * (1.0f + z * (0.5f + z * ((1.0f / 6.0f) + z * ((1.0f / 24.0f) + z * ((1.0f / 120.0f) + z * (1.0f / 720.0f))))));
        uint32_t su = (uint32_t)(k + 127) << 23;
        float scale;
        memcpy(&scale, &su, sizeof scale);
        return p * scale;
    }
    void process(float *buf, UINT32 frames) override
    {
        float dly = p.fPredelay * rate / 1000;
        for (UINT32 i = 0; i < frames; i++) {
            float peak = 0;
            for (unsigned c = 0; c < ch; c++) { float a = fabsf(buf[i * ch + c]); if (a > peak) peak = a; }
            env = peak > env ? att * env + (1 - att) * peak : rel * env + (1 - rel) * peak;
            float e = env + 1e-9f;
            float k = (e > thresh_lin && slope != 0.0f) ? fast_exp2f(slope * fast_log2f(e * inv_thresh)) * makeup : makeup;
            for (unsigned c = 0; c < ch; c++) {   /* the gain follows the side chain; the audio lags by the predelay */
                float x = buf[i * ch + c];
                pre.put(x, c);
                buf[i * ch + c] = (dly >= 1 ? pre.tap(dly, c) : x) * k;
            }
            pre.advance();
        }
    }
};

struct ParamEqCore final : FxCore {
    DSFXParamEq p = { 8000, 12, 0 };
    Biquad bq;
    static bool valid(const DSFXParamEq &q) { return in(q.fCenter, 80, 16000) && in(q.fBandwidth, 1, 36) && in(q.fGain, -15, 15); }
    bool configure(unsigned r, unsigned c) override { rate = r; ch = c; memset(bq.z1, 0, sizeof bq.z1); memset(bq.z2, 0, sizeof bq.z2); update(); return true; }
    bool flush(unsigned r, unsigned c)
    {
        pthread_mutex_t *dl = dev_lock();
        if (dl) pthread_mutex_lock(dl);
        configure(r, c);
        if (dl) pthread_mutex_unlock(dl);
        return true;
    }
    void update()
    {
        float f = p.fCenter, lim = rate / 3.0f;   /* the center is limited to a third of the rate, like the DMO */
        bq.peaking((float)rate, f < lim ? f : lim, p.fBandwidth / 12.0f, p.fGain);
    }
    void process(float *buf, UINT32 frames) override
    {
        if (p.fGain == 0) return;
        for (UINT32 i = 0; i < frames; i++) for (unsigned c = 0; c < ch; c++) buf[i * ch + c] = bq.run(buf[i * ch + c], c);
    }
};

/* a Schroeder/Moorer reverberator: parallel damped combs into series all-passes, per channel with
 * a stereo spread; the decay time sets the comb feedback, the HF ratio the damping */
struct ReverbTank {
    static constexpr unsigned NC = 8, NA = 4;
    Delay comb[NC], ap[NA];
    float g[NC] = {}, damp = 0, apg = 0.5f, lpz[NC][MAX_CH] = {};
    unsigned clen[NC] = {}, alen[NA] = {}, ch = 1;
    bool init(unsigned rate, unsigned c, float density)
    {
        static const unsigned cbase[NC] = { 1116, 1188, 1277, 1356, 1422, 1491, 1557, 1617 }, abase[NA] = { 556, 441, 341, 225 };
        double sc = (double)rate / 44100.0 * (0.6 + 0.4 * density);
        for (unsigned i = 0; i < NC; i++) {
            uint64_t cl = (uint64_t)(cbase[i] * sc) + 1;
            if (cl > UINT32_MAX - 32u || !comb[i].init((unsigned)(cl + 32), c)) return false;
            clen[i] = (unsigned)cl;
        }
        for (unsigned i = 0; i < NA; i++) {
            uint64_t al = (uint64_t)abase[i] * rate / 44100 + 1;
            if (al > UINT32_MAX - 32u || !ap[i].init((unsigned)(al + 32), c)) return false;
            alen[i] = (unsigned)al;
        }
        ch = c;
        return true;
    }
    void set(unsigned rate, float rt_s, float hf_ratio, float diffusion)
    {
        if (rt_s < 0.001f) rt_s = 0.001f;
        for (unsigned i = 0; i < NC; i++) g[i] = powf(10.0f, -3.0f * clen[i] / (rt_s * rate));
        float r = hf_ratio >= 1 ? 1.0f : powf(10.0f, -3.0f * clen[0] / (rt_s * rate) * (1 / hf_ratio - 1));   /* HF loop gain / LF loop gain */
        damp = (1 - r) / (1 + r);
        apg = 0.3f + 0.4f * diffusion;
    }
    inline float run(float x, unsigned c)
    {
        float o = 0;
        unsigned sp = c & 1 ? 23 : 0;   /* stereo spread */
        for (unsigned i = 0; i < NC; i++) {
            float y = comb[i].tap((float)(clen[i] + sp), c);
            lpz[i][c] = y * (1 - damp) + lpz[i][c] * damp;
            comb[i].put(x + g[i] * lpz[i][c], c);
            o += y;
        }
        o *= 1.0f / NC;
        for (unsigned i = 0; i < NA; i++) {
            float b = ap[i].tap((float)(alen[i] + sp), c);
            ap[i].put(o + apg * b, c);
            o = b - apg * (o + apg * b);
        }
        return o;
    }
    void advance() { for (auto &d : comb) d.advance(); for (auto &d : ap) d.advance(); }
};

struct WavesCore final : FxCore {
    DSFXWavesReverb p = { 0, 0, 1000, 0.001f };
    ReverbTank t;
    float ing = 1, mix = 1;
    static bool valid(const DSFXWavesReverb &q)
    {
        return in(q.fInGain, -96, 0) && in(q.fReverbMix, -96, 0) && in(q.fReverbTime, 0.001f, 3000) && in(q.fHighFreqRTRatio, 0.001f, 0.999f);
    }
    bool configure(unsigned r, unsigned c) override
    {
        ReverbTank fresh;
        if (!fresh.init(r, c, 1)) return false;
        rate = r; ch = c;
        std::swap(t, fresh);
        update();
        return true;
    }
    bool flush(unsigned r, unsigned c)
    {
        ReverbTank fresh;
        if (!fresh.init(r, c, 1)) return false;
        pthread_mutex_t *dl = dev_lock();
        if (dl) pthread_mutex_lock(dl);
        rate = r; ch = c;
        std::swap(t, fresh);
        update();
        if (dl) pthread_mutex_unlock(dl);
        return true;
    }
    void update() { t.set(rate, p.fReverbTime / 1000, p.fHighFreqRTRatio, 1); ing = db_gain(p.fInGain); mix = db_gain(p.fReverbMix); }
    void process(float *buf, UINT32 frames) override
    {
        for (UINT32 i = 0; i < frames; i++) {
            for (unsigned c = 0; c < ch; c++) { float x = buf[i * ch + c] * ing; buf[i * ch + c] = x + mix * t.run(x, c); }
            t.advance();
        }
    }
};

const DSFXI3DL2Reverb i3dl2_presets[] = {
#define P(r, rh, rf, dt, dh, rl, rd, rv, vd, di, de, hf) { r, rh, rf, dt, dh, rl, rd, rv, vd, di, de, hf }
    P(-1000, -100, 0.0f, 1.49f, 0.83f, -2602, 0.007f, 200, 0.011f, 100.0f, 100.0f, 5000.0f),      /* default */
    P(-1000, -100, 0.0f, 1.49f, 0.83f, -2602, 0.007f, 200, 0.011f, 100.0f, 100.0f, 5000.0f),      /* generic */
    P(-1000, -6000, 0.0f, 0.17f, 0.10f, -1204, 0.001f, 207, 0.002f, 100.0f, 100.0f, 5000.0f),     /* padded cell */
    P(-1000, -454, 0.0f, 0.40f, 0.83f, -1646, 0.002f, 53, 0.003f, 100.0f, 100.0f, 5000.0f),       /* room */
    P(-1000, -1200, 0.0f, 1.49f, 0.54f, -370, 0.007f, 1030, 0.011f, 100.0f, 60.0f, 5000.0f),      /* bathroom */
    P(-1000, -6000, 0.0f, 0.50f, 0.10f, -1376, 0.003f, -1104, 0.004f, 100.0f, 100.0f, 5000.0f),   /* living room */
    P(-1000, -300, 0.0f, 2.31f, 0.64f, -711, 0.012f, 83, 0.017f, 100.0f, 100.0f, 5000.0f),        /* stone room */
    P(-1000, -476, 0.0f, 4.32f, 0.59f, -789, 0.020f, -289, 0.030f, 100.0f, 100.0f, 5000.0f),      /* auditorium */
    P(-1000, -500, 0.0f, 3.92f, 0.70f, -1230, 0.020f, -2, 0.029f, 100.0f, 100.0f, 5000.0f),       /* concert hall */
    P(-1000, 0, 0.0f, 2.91f, 1.30f, -602, 0.015f, -302, 0.022f, 100.0f, 100.0f, 5000.0f),         /* cave */
    P(-1000, -698, 0.0f, 7.24f, 0.33f, -1166, 0.020f, 16, 0.030f, 100.0f, 100.0f, 5000.0f),       /* arena */
    P(-1000, -1000, 0.0f, 10.05f, 0.23f, -602, 0.020f, 198, 0.030f, 100.0f, 100.0f, 5000.0f),     /* hangar */
    P(-1000, -4000, 0.0f, 0.30f, 0.10f, -1831, 0.002f, -1630, 0.030f, 100.0f, 100.0f, 5000.0f),   /* carpeted hallway */
    P(-1000, -300, 0.0f, 1.49f, 0.59f, -1219, 0.007f, 441, 0.011f, 100.0f, 100.0f, 5000.0f),      /* hallway */
    P(-1000, -237, 0.0f, 2.70f, 0.79f, -1214, 0.013f, 395, 0.020f, 100.0f, 100.0f, 5000.0f),      /* stone corridor */
    P(-1000, -270, 0.0f, 1.49f, 0.86f, -1204, 0.007f, -4, 0.011f, 100.0f, 100.0f, 5000.0f),       /* alley */
    P(-1000, -3300, 0.0f, 1.49f, 0.54f, -2560, 0.162f, -613, 0.088f, 79.0f, 100.0f, 5000.0f),     /* forest */
    P(-1000, -800, 0.0f, 1.49f, 0.67f, -2273, 0.007f, 2217, 0.011f, 50.0f, 100.0f, 5000.0f),      /* city */
    P(-1000, -2500, 0.0f, 1.49f, 0.21f, -2780, 0.300f, -2014, 0.100f, 27.0f, 100.0f, 5000.0f),    /* mountains */
    P(-1000, -1000, 0.0f, 1.49f, 0.83f, -10000, 0.061f, 500, 0.025f, 100.0f, 100.0f, 5000.0f),    /* quarry */
    P(-1000, -2000, 0.0f, 1.49f, 0.50f, -2466, 0.179f, -2514, 0.100f, 21.0f, 100.0f, 5000.0f),    /* plain */
    P(-1000, 0, 0.0f, 1.65f, 1.50f, -1363, 0.008f, -1153, 0.012f, 100.0f, 100.0f, 5000.0f),       /* parking lot */
    P(-1000, -1000, 0.0f, 2.81f, 0.14f, 429, 0.014f, 648, 0.011f, 80.0f, 60.0f, 5000.0f),         /* sewer pipe */
    P(-1000, -4000, 0.0f, 1.49f, 0.10f, -449, 0.007f, 1700, 0.011f, 100.0f, 100.0f, 5000.0f),     /* underwater */
    P(-1000, -600, 0.0f, 1.10f, 0.83f, -400, 0.005f, 500, 0.010f, 100.0f, 100.0f, 5000.0f),       /* small room */
    P(-1000, -600, 0.0f, 1.30f, 0.83f, -1000, 0.010f, -200, 0.020f, 100.0f, 100.0f, 5000.0f),     /* medium room */
    P(-1000, -600, 0.0f, 1.50f, 0.83f, -1600, 0.020f, -1000, 0.040f, 100.0f, 100.0f, 5000.0f),    /* large room */
    P(-1000, -600, 0.0f, 1.80f, 0.70f, -1300, 0.015f, -800, 0.030f, 100.0f, 100.0f, 5000.0f),     /* medium hall */
    P(-1000, -600, 0.0f, 1.80f, 0.70f, -2000, 0.030f, -1400, 0.060f, 100.0f, 100.0f, 5000.0f),    /* large hall */
    P(-1000, -200, 0.0f, 1.30f, 0.90f, 0, 0.002f, 0, 0.010f, 100.0f, 75.0f, 5000.0f),             /* plate */
#undef P
};

/* I3DL2: early reflections (a tapped delay) and late reverberation, both after their delays, at
 * the room level, with the room's high-frequency attenuation; the dry signal passes unchanged */
struct I3DL2Core final : FxCore {
    DSFXI3DL2Reverb p = i3dl2_presets[0];
    LONG quality = 2;
    DWORD preset = 0;
    ReverbTank t;
    Delay pre;
    float room = 1, refl = 1, rev = 1, hfk = 1, hfz[MAX_CH] = {};
    static bool valid(const DSFXI3DL2Reverb &q)
    {
        return q.lRoom >= -10000 && q.lRoom <= 0 && q.lRoomHF >= -10000 && q.lRoomHF <= 0 && in(q.flRoomRolloffFactor, 0, 10) &&
               in(q.flDecayTime, 0.1f, 20) && in(q.flDecayHFRatio, 0.1f, 2) && q.lReflections >= -10000 && q.lReflections <= 1000 &&
               in(q.flReflectionsDelay, 0, 0.3f) && q.lReverb >= -10000 && q.lReverb <= 2000 && in(q.flReverbDelay, 0, 0.1f) &&
               in(q.flDiffusion, 0, 100) && in(q.flDensity, 0, 100) && in(q.flHFReference, 20, 20000);
    }
    bool configure(unsigned r, unsigned c) override
    {
        ReverbTank fresh_t;
        Delay fresh_pre;
        if (!fresh_t.init(r, c, p.flDensity / 100) || !fresh_pre.init((unsigned)((uint64_t)r * 57 / 100 + 16), c)) return false;
        rate = r; ch = c;
        std::swap(t, fresh_t);
        std::swap(pre, fresh_pre);
        memset(hfz, 0, sizeof hfz);   /* the last early reflection: 0.3 s * 1.89 */
        update();
        return true;
    }
    bool flush(unsigned r, unsigned c)
    {
        float dens;
        {
            pthread_mutex_t *dl = dev_lock();
            if (dl) pthread_mutex_lock(dl);
            dens = p.flDensity;
            if (dl) pthread_mutex_unlock(dl);
        }
        ReverbTank fresh_t;
        if (!fresh_t.init(r, c, dens / 100)) return false;
        Delay fresh_pre;
        if (!fresh_pre.init((unsigned)((uint64_t)r * 57 / 100 + 16), c)) return false;
        pthread_mutex_t *dl = dev_lock();
        if (dl) pthread_mutex_lock(dl);
        rate = r; ch = c;
        std::swap(t, fresh_t);
        std::swap(pre, fresh_pre);
        memset(hfz, 0, sizeof hfz);
        update();
        if (dl) pthread_mutex_unlock(dl);
        return true;
    }
    void update()
    {
        t.set(rate, p.flDecayTime, p.flDecayHFRatio, p.flDiffusion / 100);
        room = powf(10.0f, p.lRoom / 2000.0f);
        refl = powf(10.0f, p.lReflections / 2000.0f);
        rev = powf(10.0f, p.lReverb / 2000.0f);
        /* room HF: a one-pole low-pass whose gain at the reference frequency is lRoomHF */
        float ghf = powf(10.0f, p.lRoomHF / 2000.0f), w = 2 * PI_F * (p.flHFReference < rate * 0.45f ? p.flHFReference : rate * 0.45f) / rate;
        if (ghf >= 0.999f) hfk = 1;
        else {   /* y += k (x - y): |H(w)|^2 = k^2 / (1 - 2 a cos w + a^2) with a = 1 - k; solved for |H| = ghf */
            float cw = cosf(w), g2 = ghf * ghf, A = 1 - g2, B = 2 - 2 * g2 * cw, disc = B * B - 4 * A * A;
            float a = (B - sqrtf(disc > 0 ? disc : 0)) / (2 * A);
            hfk = 1 - a;
            if (hfk > 1) hfk = 1;
            if (hfk < 0.001f) hfk = 0.001f;
        }
    }
    void process(float *buf, UINT32 frames) override
    {
        static const float taps[4][2] = { { 0.0f, 1.0f }, { 0.31f, 0.7f }, { 0.57f, 0.5f }, { 0.89f, 0.35f } };   /* offsets in reflections-delay units */
        float rd = p.flReflectionsDelay * rate, vd = (p.flReflectionsDelay + p.flReverbDelay) * rate;
        for (UINT32 i = 0; i < frames; i++) {
            for (unsigned c = 0; c < ch; c++) {
                float x = buf[i * ch + c];
                pre.put(x, c);
                float e = 0;
                for (auto &tp : taps) e += tp[1] * pre.tap(rd * (1 + tp[0]) + 1 + (c & 1) * 7, c);
                float late = t.run(pre.tap(vd + 1, c), c);
                float wet = room * (refl * e * 0.4f + rev * late);
                hfz[c] += hfk * (wet - hfz[c]);
                buf[i * ch + c] = x + hfz[c];
            }
            pre.advance();
            t.advance();
        }
    }
};

/* ------------------------------------------------------------------ effects as DMOs */
/* The standard effects are DirectX Media Objects on Windows (dsdmo.dll): besides their parameter
 * interface they answer IMediaObject and IMediaObjectInPlace, which process PCM 8/16-bit or 32-bit
 * float, mono or stereo, in place, in the format set as the input type (the output type must be the
 * same), and IMediaParams/IMediaParamInfo. These are sub-objects of the effect (their IUnknown is the
 * effect's). Lock order: the DMO state lock, then the effects' lock of the device, dsp_lock (never the other way round). */
TT_GUID(IID_IMediaObject_, 0xD8AD0F58, 0x5494, 0x4102, 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4);
TT_GUID(IID_IMediaObjectInPlace_, 0x651B9AD0, 0x0FC7, 0x4AA9, 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41);
TT_GUID(MEDIATYPE_Audio_, 0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(MEDIASUBTYPE_PCM_, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(MEDIASUBTYPE_IEEE_FLOAT_, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(FORMAT_WaveFormatEx_, 0x05589F81, 0xC356, 0x11CE, 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A);
constexpr HRESULT DMO_E_INVALIDSTREAMINDEX = (HRESULT)0x80040201, DMO_E_TYPE_NOT_SET = (HRESULT)0x80040203,
    DMO_E_NOTACCEPTING = (HRESULT)0x80040204, DMO_E_TYPE_NOT_ACCEPTED = (HRESULT)0x80040205, DMO_E_NO_MORE_ITEMS = (HRESULT)0x80040206;
constexpr DWORD DMO_SET_TYPEF_TEST_ONLY = 1, DMO_SET_TYPEF_CLEAR = 2, DMO_INPUT_STATUSF_ACCEPT_DATA = 1,
    DMO_INPUT_DATA_BUFFERF_ALL = 0x7, DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE = 0x01000000, DMO_INPLACE_ZERO = 1;
struct DMO_MEDIA_TYPE { GUID majortype, subtype; BOOL bFixedSizeSamples, bTemporalCompression; ULONG lSampleSize; GUID formattype;
                        tt::IUnknown *pUnk; ULONG cbFormat; BYTE *pbFormat; };
struct DMO_OUTPUT_DATA_BUFFER { IMediaBuffer *pBuffer; DWORD dwStatus; REFERENCE_TIME rtTimestamp, rtTimelength; };
struct IMediaObject : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) = 0;
    virtual HRESULT WINAPI GetInputStreamInfo(DWORD i, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetOutputStreamInfo(DWORD i, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetInputType(DWORD i, DWORD type, DMO_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI GetOutputType(DWORD i, DWORD type, DMO_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI SetInputType(DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags) = 0;
    virtual HRESULT WINAPI SetOutputType(DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags) = 0;
    virtual HRESULT WINAPI GetInputCurrentType(DWORD i, DMO_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI GetOutputCurrentType(DWORD i, DMO_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI GetInputSizeInfo(DWORD i, DWORD *size, DWORD *lookahead, DWORD *align) = 0;
    virtual HRESULT WINAPI GetOutputSizeInfo(DWORD i, DWORD *size, DWORD *align) = 0;
    virtual HRESULT WINAPI GetInputMaxLatency(DWORD i, REFERENCE_TIME *lat) = 0;
    virtual HRESULT WINAPI SetInputMaxLatency(DWORD i, REFERENCE_TIME lat) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI Discontinuity(DWORD i) = 0;
    virtual HRESULT WINAPI AllocateStreamingResources() = 0;
    virtual HRESULT WINAPI FreeStreamingResources() = 0;
    virtual HRESULT WINAPI GetInputStatus(DWORD i, DWORD *flags) = 0;
    virtual HRESULT WINAPI ProcessInput(DWORD i, IMediaBuffer *buf, DWORD flags, REFERENCE_TIME ts, REFERENCE_TIME len) = 0;
    virtual HRESULT WINAPI ProcessOutput(DWORD flags, DWORD count, DMO_OUTPUT_DATA_BUFFER *bufs, DWORD *status) = 0;
    virtual HRESULT WINAPI Lock(LONG lock) = 0;
};
struct IMediaObjectInPlace : tt::IUnknown {
    virtual HRESULT WINAPI Process(ULONG size, BYTE *data, REFERENCE_TIME start, DWORD flags) = 0;
    virtual HRESULT WINAPI Clone(IMediaObjectInPlace **out) = 0;
    virtual HRESULT WINAPI GetLatency(REFERENCE_TIME *lat) = 0;
};

/* IMediaParams/IMediaParamInfo: an effect's parameters by index, in the order of its DSFX
 * structure's members (all four bytes: float, or LONG/DWORD for whole and enumerated values) */
TT_GUID(IID_IMediaParams_, 0x6D6CBB61, 0xA223, 0x44AA, 0x84, 0x2F, 0xA2, 0xF0, 0x67, 0x50, 0xBE, 0x6E);
TT_GUID(IID_IMediaParamInfo_, 0x6D6CBB60, 0xA223, 0x44AA, 0x84, 0x2F, 0xA2, 0xF0, 0x67, 0x50, 0xBE, 0x6D);
TT_GUID(GUID_TIME_REFERENCE_, 0x93AD712B, 0xDAA0, 0x4FFE, 0xBC, 0x81, 0xB0, 0xCE, 0x50, 0x0F, 0xCD, 0xD9);
enum MpType { MPT_INT_ = 0, MPT_FLOAT_ = 1, MPT_BOOL_ = 2, MPT_ENUM_ = 3 };
struct MP_PARAMINFO_ { int mpType; DWORD mopCaps; float mpdMinValue, mpdMaxValue, mpdNeutralValue; WCHAR szUnitText[32], szLabel[32]; };
struct MP_ENVELOPE_SEGMENT_ { REFERENCE_TIME rtStart, rtEnd; float valStart, valEnd; int iCurve; DWORD flags; };
struct ParamDesc { const char *label, *unit; int type; float min, max, def; };
const ParamDesc gargle_params[] = { { "Rate", "Hz", MPT_INT_, 1, 1000, 20 }, { "WaveShape", "", MPT_ENUM_, 0, 1, 0 } };
const ParamDesc chorus_params[] = { { "WetDryMix", "%", MPT_FLOAT_, 0, 100, 50 }, { "Depth", "", MPT_FLOAT_, 0, 100, 10 },
    { "Feedback", "%", MPT_FLOAT_, -99, 99, 25 }, { "Frequency", "Hz", MPT_FLOAT_, 0, 10, 1.1f }, { "WaveShape", "", MPT_ENUM_, 0, 1, 1 },
    { "Delay", "ms", MPT_FLOAT_, 0, 20, 16 }, { "Phase", "", MPT_ENUM_, 0, 4, 3 } };
const ParamDesc flanger_params[] = { { "WetDryMix", "%", MPT_FLOAT_, 0, 100, 50 }, { "Depth", "", MPT_FLOAT_, 0, 100, 100 },
    { "Feedback", "%", MPT_FLOAT_, -99, 99, -50 }, { "Frequency", "Hz", MPT_FLOAT_, 0, 10, 0.25f }, { "WaveShape", "", MPT_ENUM_, 0, 1, 1 },
    { "Delay", "ms", MPT_FLOAT_, 0, 4, 2 }, { "Phase", "", MPT_ENUM_, 0, 4, 2 } };
const ParamDesc echo_params[] = { { "WetDryMix", "%", MPT_FLOAT_, 0, 100, 50 }, { "Feedback", "%", MPT_FLOAT_, 0, 100, 50 },
    { "LeftDelay", "ms", MPT_FLOAT_, 1, 2000, 500 }, { "RightDelay", "ms", MPT_FLOAT_, 1, 2000, 500 }, { "PanDelay", "", MPT_BOOL_, 0, 1, 0 } };
const ParamDesc distortion_params[] = { { "Gain", "dB", MPT_FLOAT_, -60, 0, -18 }, { "Edge", "%", MPT_FLOAT_, 0, 100, 15 },
    { "PostEQCenterFrequency", "Hz", MPT_FLOAT_, 100, 8000, 2400 }, { "PostEQBandwidth", "Hz", MPT_FLOAT_, 100, 8000, 2400 },
    { "PreLowpassCutoff", "Hz", MPT_FLOAT_, 100, 8000, 8000 } };
const ParamDesc compressor_params[] = { { "Gain", "dB", MPT_FLOAT_, -60, 60, 0 }, { "Attack", "ms", MPT_FLOAT_, 0.01f, 500, 10 },
    { "Release", "ms", MPT_FLOAT_, 50, 3000, 200 }, { "Threshold", "dB", MPT_FLOAT_, -60, 0, -20 }, { "Ratio", "", MPT_FLOAT_, 1, 100, 3 },
    { "Predelay", "ms", MPT_FLOAT_, 0, 4, 4 } };
const ParamDesc parameq_params[] = { { "Center", "Hz", MPT_FLOAT_, 80, 16000, 8000 }, { "Bandwidth", "Semitones", MPT_FLOAT_, 1, 36, 12 },
    { "Gain", "dB", MPT_FLOAT_, -15, 15, 0 } };
const ParamDesc waves_params[] = { { "InGain", "dB", MPT_FLOAT_, -96, 0, 0 }, { "ReverbMix", "dB", MPT_FLOAT_, -96, 0, 0 },
    { "ReverbTime", "ms", MPT_FLOAT_, 0.001f, 3000, 1000 }, { "HighFreqRTRatio", "", MPT_FLOAT_, 0.001f, 0.999f, 0.001f } };
const ParamDesc i3dl2_params[] = { { "Room", "mB", MPT_INT_, -10000, 0, -1000 }, { "RoomHF", "mB", MPT_INT_, -10000, 0, -100 },
    { "RoomRolloffFactor", "", MPT_FLOAT_, 0, 10, 0 }, { "DecayTime", "s", MPT_FLOAT_, 0.1f, 20, 1.49f }, { "DecayHFRatio", "", MPT_FLOAT_, 0.1f, 2, 0.83f },
    { "Reflections", "mB", MPT_INT_, -10000, 1000, -2602 }, { "ReflectionsDelay", "s", MPT_FLOAT_, 0, 0.3f, 0.007f },
    { "Reverb", "mB", MPT_INT_, -10000, 2000, 200 }, { "ReverbDelay", "s", MPT_FLOAT_, 0, 0.1f, 0.011f }, { "Diffusion", "%", MPT_FLOAT_, 0, 100, 100 },
    { "Density", "%", MPT_FLOAT_, 0, 100, 100 }, { "HFReference", "Hz", MPT_FLOAT_, 20, 20000, 5000 } };
struct IMediaParams_ : tt::IUnknown {
    virtual HRESULT WINAPI GetParam(DWORD i, float *v) = 0;
    virtual HRESULT WINAPI SetParam(DWORD i, float v) = 0;
    virtual HRESULT WINAPI AddEnvelope(DWORD i, DWORD n, MP_ENVELOPE_SEGMENT_ *seg) = 0;
    virtual HRESULT WINAPI FlushEnvelope(DWORD i, REFERENCE_TIME start, REFERENCE_TIME end) = 0;
    virtual HRESULT WINAPI SetTimeFormat(GUID fmt, DWORD unit) = 0;
};
struct IMediaParamInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetParamCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetParamInfo(DWORD i, MP_PARAMINFO_ *info) = 0;
    virtual HRESULT WINAPI GetParamText(DWORD i, WCHAR **text) = 0;
    virtual HRESULT WINAPI GetNumTimeFormats(DWORD *n) = 0;
    virtual HRESULT WINAPI GetSupportedTimeFormat(DWORD i, GUID *fmt) = 0;
    virtual HRESULT WINAPI GetCurrentTimeFormat(GUID *fmt, DWORD *unit) = 0;
};

/* the DMO state of one effect; `owner` is the effect object (tt::AggCom, which delegates to outer when aggregated) */
struct DmoState {
    tt::IUnknown *owner = nullptr;
    FxCore *core = nullptr;
    GUID clsid = {};
    HRESULT (*clone)(tt::IUnknown *owner, tt::IUnknown **out) = nullptr;   /* a new effect with the same parameters */
    const ParamDesc *params = nullptr;   /* the parameters, in the order of the DSFX structure */
    DWORD nparams = 0;
    tt::IUnknown *inner = nullptr;                                                  /* host non-delegating inner_unknown() for unwind-safe SelfPin */
    void (WINAPI *get)(tt::IUnknown *owner, uint32_t *words) = nullptr;            /* the DSFX structure (caller holds pm) */
    HRESULT (WINAPI *set)(tt::IUnknown *owner, const uint32_t *words) = nullptr;   /* SetAllParameters (caller holds pm) */
    bool (*flush)(FxCore *core, unsigned rate, unsigned ch) = nullptr;      /* allocates delay lines off dev->dsp_lock, swaps under it */
    tt::CallMutex m;   /* fiber-keyed recursive: the effect runs on the program's buffers under it, see UnwindLock */
    WAVEFORMATEX in = {}, out = {};
    bool in_set = false, out_set = false;
    bool in_float = false;   /* IEEE float (tag 3 or WAVEFORMATEXTENSIBLE KSDATAFORMAT_SUBTYPE_IEEE_FLOAT) */
    bool attached = false;   /* on a buffer: the types are the buffer's format and stay */
    unsigned mix_rate = 0;   /* device mixing rate while attached to a buffer */
    DsLock pm;               /* parameter changes: 0-spill lock serializing SetParam/SetAllParameters/GetAllParameters */
    struct HeldPin { uint64_t gen; IMediaBuffer *buf; unsigned pins; bool drop; };
    struct PinTok { DmoState *st = nullptr; uint64_t gen = 0; bool used = false; bool heap = false; };
    IMediaBuffer *held = nullptr;   /* ProcessInput's buffer until ProcessOutput used it up */
    DWORD held_pos = 0;
    uint64_t held_gen = 0, next_held_gen = 0;
    std::vector<HeldPin> held_pins;
    PinTok inline_toks[4];
    struct ScratchBuf { BYTE *p = nullptr; size_t cap = 0; } scratch_pool;
    static constexpr size_t SCRATCH_POOL_MAX = 4u << 20;
    [[gnu::noinline, gnu::cold]] static WINAPI bool scratch_grow(ScratchBuf *b, size_t n)
    {
        if (!tt::try_alloc_probe(n)) return false;
        BYTE *np = (BYTE *)malloc(n);
        if (!np) return false;
        free(b->p);
        b->p = np;
        b->cap = n;
        return true;
    }
    [[gnu::noinline, gnu::cold]] static WINAPI void scratch_free(BYTE *p) { free(p); }
    void return_scratch(ScratchBuf &b)
    {
        if (!b.p) return;
        BYTE *drop = nullptr;
        if (b.cap <= SCRATCH_POOL_MAX) {
            tt::UnwindLock l(m);
            tt::NoStop ns;
            if (b.cap > scratch_pool.cap) {
                drop = scratch_pool.p;
                scratch_pool = b;
            } else {
                drop = b.p;
            }
            b = {};
        } else {
            drop = b.p;
            b = {};
        }
        if (drop) scratch_free(drop);
    }
    PinTok *alloc_pin_tok_locked(uint64_t g)   /* m held */
    {
        for (PinTok &t : inline_toks) {
            if (!t.used) {
                t.st = this; t.gen = g; t.used = true; t.heap = false;
                return &t;
            }
        }
        return new (std::nothrow) PinTok{ this, g, true, true };
    }
    static void free_pin_tok_locked(PinTok *t)   /* m held */
    {
        if (!t) return;
        t->gen = 0;
        t->used = false;
        if (t->heap) delete t;
    }
    void drain_guest()
    {
        if (IMediaBuffer *h = held) {
            held = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(h);
        }
        while (!held_pins.empty()) {
            HeldPin p = held_pins.back();
            held_pins.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (p.drop && p.buf) tt::com_release_safe(p.buf);
        }
    }
    ~DmoState() { free(scratch_pool.p); scratch_pool = {}; }
    bool pin_held_locked()   /* m held, held != nullptr */
    {
        for (HeldPin &p : held_pins) if (p.gen == held_gen) { p.pins++; return true; }
        if (!tt::try_vec_grow(held_pins, held_pins.size() + 1u)) return false;
        held_pins.push_back({ held_gen, held, 1, false });
        return true;
    }
    IMediaBuffer *drop_held_locked()   /* m held: clears held, returns buffer to Release unlocked (or nullptr if pinned) */
    {
        IMediaBuffer *b = held;
        uint64_t g = held_gen;
        __atomic_store_n(&held, (IMediaBuffer *)nullptr, __ATOMIC_RELEASE);
        held_pos = 0; held_gen = 0;
        if (!b) return nullptr;
        for (HeldPin &p : held_pins) if (p.gen == g) { p.drop = true; return nullptr; }
        return b;
    }
    IMediaBuffer *unpin_held_locked(uint64_t g)   /* m held: decrements pin, returns buffer to Release unlocked if dropped */
    {
        for (size_t i = 0; i < held_pins.size(); i++) {
            if (held_pins[i].gen != g) continue;
            if (--held_pins[i].pins) return nullptr;
            IMediaBuffer *b = held_pins[i].drop ? held_pins[i].buf : nullptr;
            held_pins.erase(held_pins.begin() + (ptrdiff_t)i);
            return b;
        }
        return nullptr;
    }
    /* whether wf is a format the effects take (Waves reverb: no 8-bit) */
    bool acceptable(const DMO_MEDIA_TYPE *mt, WAVEFORMATEX *out = nullptr) const
    {
        DMO_MEDIA_TYPE m = {};
        if (!mt || !tt_probe_peek_copy(&m, mt, sizeof(m))) return false;
        if (m.majortype != MEDIATYPE_Audio_ || (m.subtype != MEDIASUBTYPE_PCM_ && m.subtype != MEDIASUBTYPE_IEEE_FLOAT_) ||
            m.formattype != FORMAT_WaveFormatEx_ || !m.pbFormat || m.cbFormat < sizeof(WAVEFORMATEX))
            return false;
        WAVEFORMATEX f = {};
        if (!tt_probe_peek_copy(&f, m.pbFormat, sizeof(f))) return false;
        if (f.wFormatTag == 1 /* PCM */) { if (f.wBitsPerSample != 8 && f.wBitsPerSample != 16) return false; }
        else if (f.wFormatTag == 3 /* IEEE float */) { if (f.wBitsPerSample != 32) return false; }
        else return false;
        if (f.nChannels != 1 && f.nChannels != 2) return false;
        if (!f.nSamplesPerSec || f.nSamplesPerSec > DSBFREQUENCY_MAX) return false;
        /* bug: an nBlockAlign of 0 was taken and ProcessOutput divided by it */
        if (f.nBlockAlign != f.nChannels * f.wBitsPerSample / 8 ||
            (uint64_t)f.nAvgBytesPerSec != (uint64_t)f.nSamplesPerSec * f.nBlockAlign)
            return false;
        if (clsid == GUID_DSFX_WAVES_REVERB && f.wBitsPerSample == 8) return false;   /* documented: no 8-bit PCM */
        if (out) *out = f;
        return true;
    }
    [[gnu::noinline]] static HRESULT WINAPI TT_NOSP fill(DMO_MEDIA_TYPE *mt, const WAVEFORMATEX &f)
    {
        if (!mt || !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
        BYTE *fmt = (BYTE *)tt_CoTaskMemAlloc(sizeof f);   /* CoTaskMemAlloc: MoFreeMediaType frees it */
        if (!fmt) return E_OUTOFMEMORY;
        memcpy(fmt, &f, sizeof f);
        DMO_MEDIA_TYPE local = {};
        local.majortype = MEDIATYPE_Audio_;
        local.subtype = f.wFormatTag == 3 ? MEDIASUBTYPE_IEEE_FLOAT_ : MEDIASUBTYPE_PCM_;
        local.bFixedSizeSamples = TRUE;
        local.lSampleSize = f.nBlockAlign;
        local.formattype = FORMAT_WaveFormatEx_;
        local.cbFormat = sizeof f;
        local.pbFormat = fmt;
        if (!tt_poke_copy(mt, &local, sizeof(local))) {
            tt_CoTaskMemFree(fmt);
            return E_POINTER;
        }
        return S_OK;
    }
    /* runs the effect in place over whole frames of data in the input format (zero: the input is
     * silence, DMO_INPLACE_ZERO) */
    void run(BYTE *data, DWORD bytes, bool zero = false)
    {
        const WAVEFORMATEX &f = in;
        bool is_float = in_float;
        if (!(f.wBitsPerSample == 8 || f.wBitsPerSample == 16 || (f.wBitsPerSample == 32 && is_float))) return;   /* a buffer format the DSP does not read */
        UINT32 bps = f.wBitsPerSample / 8, ch = f.nChannels ? f.nChannels : 1;
        if (ch > MAX_CH) return;
        UINT32 frames = bytes / (bps * ch);
        if (!frames) return;
        float x[64 * MAX_CH];
        pthread_mutex_t *l = core->dev_lock();   /* attached to a buffer: the mixer shares the state */
        for (UINT32 done = 0; done < frames; ) {   /* in slices: the mixer never waits long behind an application's Process */
            UINT32 k = frames - done < 64 ? frames - done : 64;
            size_t n = (size_t)k * ch;
            BYTE *p = data + (size_t)done * ch * bps;
            if (zero) memset(x, 0, n * sizeof(float));
            else if (bps == 1) for (size_t i = 0; i < n; i++) x[i] = (p[i] - 128) / 128.0f;
            else if (bps == 2) for (size_t i = 0; i < n; i++) { int16_t v; memcpy(&v, p + 2 * i, 2); x[i] = v / 32768.0f; }
            else memcpy(x, p, n * 4);
            if (l) {
                tt::SysvScopedLock lg(*l);
                core->process(x, k);
            } else {
                core->process(x, k);
            }
            if (bps == 1) for (size_t i = 0; i < n; i++) { float v = x[i] * 128.0f + 128.0f; p[i] = (BYTE)(v <= 0.0f ? 0 : v >= 255.0f ? 255 : (v == v) ? lrintf(v) : 128); }
            else if (bps == 2) for (size_t i = 0; i < n; i++) { float v = x[i] * 32768.0f; int16_t o = (int16_t)(v <= -32768.0f ? -32768 : v >= 32767.0f ? 32767 : (v == v) ? lrintf(v) : 0); memcpy(p + 2 * i, &o, 2); }
            else memcpy(p, x, n * 4);
            done += k;
        }
    }
};

void dmo_attach(DmoState *d, const BYTE *wfx, size_t n, unsigned mix_rate)
{
    IMediaBuffer *old_held = nullptr;
    {
        tt::UnwindLock l(d->m);
        WAVEFORMATEX f = {};
        memcpy(&f, wfx, n < sizeof f ? n : sizeof f);
        bool is_flt = (f.wFormatTag == 3);
        if (f.wFormatTag == 0xFFFE && n >= 40) {
            GUID sub;
            memcpy(&sub, wfx + 24, sizeof sub);
            is_flt = (sub == MEDIASUBTYPE_IEEE_FLOAT_);
        }
        f.cbSize = 0;
        old_held = d->drop_held_locked();
        d->in = d->out = f;
        d->in_float = is_flt;
        d->mix_rate = mix_rate;
        d->in_set = d->out_set = d->attached = true;
    }
    if (old_held) { tt::AppCall a; old_held->Release(); }
}
void dmo_detach(DmoState *d)
{
    tt::UnwindLock l(d->m);
    d->attached = d->in_set = d->out_set = d->in_float = false;
    d->mix_rate = 0;
    d->in = d->out = {};
}

class DmoObject final : public IMediaObject {
public:
    DmoState *st;
    explicit DmoObject(DmoState *s) : st(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return st->owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return st->owner->AddRef(); }
    ULONG WINAPI Release() override { return st->owner->Release(); }
    HRESULT WINAPI TT_NOSP GetStreamCount(DWORD *in, DWORD *out) override
    {
        if (!in || !out || !tt_mem_writable(in, sizeof(*in)) || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (!tt::com_poke_u32_ms(in, 1u) || !tt::com_poke_u32_ms(out, 1u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetInputStreamInfo(DWORD i, DWORD *flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        return tt::com_poke_u32_ms(flags, 0x1u | 0x4u /* DMO_INPUT_STREAMF_WHOLE_SAMPLES | FIXED_SAMPLE_SIZE */) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetOutputStreamInfo(DWORD i, DWORD *flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        return tt::com_poke_u32_ms(flags, 0x1u | 0x4u /* DMO_OUTPUT_STREAMF_WHOLE_SAMPLES | FIXED_SAMPLE_SIZE */) ? S_OK : E_POINTER;
    }
    /* the preferred types: partial PCM, then partial float (the output: the input type once set) */
    HRESULT WINAPI TT_NOSP GetInputType(DWORD i, DWORD type, DMO_MEDIA_TYPE *mt) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (type >= 2) return DMO_E_NO_MORE_ITEMS;
        if (!mt) return S_OK;
        DMO_MEDIA_TYPE out = {};
        out.majortype = MEDIATYPE_Audio_;
        out.subtype = type ? MEDIASUBTYPE_IEEE_FLOAT_ : MEDIASUBTYPE_PCM_;
        return tt_probe_poke_copy(mt, &out, sizeof(out)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetOutputType(DWORD i, DWORD type, DMO_MEDIA_TYPE *mt) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        WAVEFORMATEX f;
        {
            tt::UnwindLock l(st->m);
            if (!st->in_set) return DMO_E_TYPE_NOT_SET;
            if (type) return DMO_E_NO_MORE_ITEMS;
            if (!mt) return S_OK;
            f = st->in;
        }
        return DmoState::fill(mt, f);
    }
    HRESULT WINAPI SetInputType(DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (flags & ~(DMO_SET_TYPEF_TEST_ONLY | DMO_SET_TYPEF_CLEAR)) return E_INVALIDARG;
        if (flags & DMO_SET_TYPEF_CLEAR) {
            IMediaBuffer *old_held = nullptr;
            {
                tt::UnwindLock l(st->m);
                if (st->attached) return DMO_E_TYPE_NOT_ACCEPTED;   /* a buffer's effect keeps the buffer's format */
                old_held = st->drop_held_locked();
                st->in_set = st->out_set = st->in_float = false;   /* the output type depends on the input type */
                st->in = st->out = {};
            }
            if (old_held) { tt::AppCall a; old_held->Release(); }
            return S_OK;
        }
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        WAVEFORMATEX f = {};
        if (!st->acceptable(mt, &f)) return DMO_E_TYPE_NOT_ACCEPTED;
        f.cbSize = 0;
        IMediaBuffer *old_held = nullptr;
        {
            tt::UnwindLock l(st->m);
            if (st->attached) return memcmp(&f, &st->in, sizeof f) ? DMO_E_TYPE_NOT_ACCEPTED : S_OK;   /* only the buffer's format */
            if (flags & DMO_SET_TYPEF_TEST_ONLY) return S_OK;
            if (!st->flush(st->core, f.nSamplesPerSec, f.nChannels)) return E_OUTOFMEMORY;
            old_held = st->drop_held_locked();
            if (st->out_set && memcmp(&st->out, &f, sizeof f)) { st->out_set = false; st->out = {}; }   /* no longer the same format */
            st->in = f; st->in_float = (f.wFormatTag == 3); st->in_set = true;
        }
        if (old_held) { tt::AppCall a; old_held->Release(); }
        return S_OK;
    }
    HRESULT WINAPI SetOutputType(DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (flags & ~(DMO_SET_TYPEF_TEST_ONLY | DMO_SET_TYPEF_CLEAR)) return E_INVALIDARG;
        if (flags & DMO_SET_TYPEF_CLEAR) {
            tt::UnwindLock l(st->m);
            if (st->attached) return DMO_E_TYPE_NOT_ACCEPTED;
            st->out_set = false; st->out = {};
            return S_OK;
        }
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        WAVEFORMATEX f = {};
        if (!st->acceptable(mt, &f)) return DMO_E_TYPE_NOT_ACCEPTED;
        tt::UnwindLock l(st->m);
        /* in place: the output is the input format exactly */
        if (!st->in_set || f.wFormatTag != st->in.wFormatTag || f.nChannels != st->in.nChannels || f.nSamplesPerSec != st->in.nSamplesPerSec ||
            f.wBitsPerSample != st->in.wBitsPerSample || f.nBlockAlign != st->in.nBlockAlign || f.nAvgBytesPerSec != st->in.nAvgBytesPerSec)
            return DMO_E_TYPE_NOT_ACCEPTED;
        if (flags & DMO_SET_TYPEF_TEST_ONLY) return S_OK;
        st->out = st->in; st->out_set = true;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetInputCurrentType(DWORD i, DMO_MEDIA_TYPE *mt) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!mt) return E_POINTER;
        WAVEFORMATEX f;
        {
            tt::UnwindLock l(st->m);
            if (!st->in_set) return DMO_E_TYPE_NOT_SET;
            f = st->in;
        }
        return DmoState::fill(mt, f);
    }
    HRESULT WINAPI TT_NOSP GetOutputCurrentType(DWORD i, DMO_MEDIA_TYPE *mt) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!mt) return E_POINTER;
        WAVEFORMATEX f;
        {
            tt::UnwindLock l(st->m);
            if (!st->out_set) return DMO_E_TYPE_NOT_SET;
            f = st->out;
        }
        return DmoState::fill(mt, f);
    }
    HRESULT WINAPI GetInputSizeInfo(DWORD i, DWORD *size, DWORD *lookahead, DWORD *align) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!size || !lookahead || !align ||
            !tt_mem_writable(size, sizeof(*size)) || !tt_mem_writable(lookahead, sizeof(*lookahead)) ||
            !tt_mem_writable(align, sizeof(*align)))
            return E_POINTER;
        DWORD sz;
        {
            tt::UnwindLock l(st->m);
            if (!st->in_set) return DMO_E_TYPE_NOT_SET;
            sz = st->in.nBlockAlign;
        }
        if (!tt::com_poke_u32_ms(size, sz) || !tt::com_poke_u32_ms(lookahead, 0u) || !tt::com_poke_u32_ms(align, 1u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetOutputSizeInfo(DWORD i, DWORD *size, DWORD *align) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!size || !align || !tt_mem_writable(size, sizeof(*size)) || !tt_mem_writable(align, sizeof(*align)))
            return E_POINTER;
        DWORD sz;
        {
            tt::UnwindLock l(st->m);
            if (!st->out_set) return DMO_E_TYPE_NOT_SET;
            sz = st->out.nBlockAlign;
        }
        if (!tt::com_poke_u32_ms(size, sz) || !tt::com_poke_u32_ms(align, 1u)) return E_POINTER;
        return S_OK;
    }
    /* no latency to bound: the effects process in place */
    HRESULT WINAPI GetInputMaxLatency(DWORD, REFERENCE_TIME *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetInputMaxLatency(DWORD, REFERENCE_TIME) override { return E_NOTIMPL; }
    HRESULT WINAPI Flush() override
    {
        tt_undo_left();   /* drain any abandoned ProcessOutput pin on this thread before drop_held_locked */
        IMediaBuffer *old_held = nullptr;
        {
            tt::UnwindLock l(st->m);
            if (st->in_set) {   /* drops the effect's tail without allocating under dev->dsp_lock */
                unsigned r = st->attached && st->mix_rate ? st->mix_rate : st->in.nSamplesPerSec;
                if (!st->flush(st->core, r, st->in.nChannels)) return E_OUTOFMEMORY;
            }
            old_held = st->drop_held_locked();
        }
        if (old_held) { tt::AppCall a; old_held->Release(); }
        return S_OK;
    }
    HRESULT WINAPI Discontinuity(DWORD i) override { return i ? DMO_E_INVALIDSTREAMINDEX : S_OK; }
    HRESULT WINAPI AllocateStreamingResources() override { return S_OK; }
    HRESULT WINAPI FreeStreamingResources() override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetInputStatus(DWORD i, DWORD *flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        DWORD f = __atomic_load_n(&st->held, __ATOMIC_ACQUIRE) ? 0u : DMO_INPUT_STATUSF_ACCEPT_DATA;
        return tt::com_poke_u32_ms(flags, f) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI ProcessInput(DWORD i, IMediaBuffer *buf, DWORD flags, REFERENCE_TIME, REFERENCE_TIME) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!buf || !tt_probe_com_iface(buf, 6, true)) return E_POINTER;
        if (flags & ~DMO_INPUT_DATA_BUFFERF_ALL) return E_INVALIDARG;
        {
            tt::UnwindLock l(st->m);
            if (!st->in_set || !st->out_set) return DMO_E_TYPE_NOT_SET;
            if (st->held) return DMO_E_NOTACCEPTING;
        }
        tt::CallRefs refs;
        if (st->inner) { st->inner->AddRef(); refs.hold(st->inner); }
        else { { tt::AppCall a; st->owner->AddRef(); } refs.hold(st->owner, [](void *p) { tt::AppCall a; ((tt::IUnknown *)p)->Release(); }); }
        { tt::AppCall a; buf->AddRef(); }
        refs.hold(buf, [](void *p) { tt::AppCall a; ((IMediaBuffer *)p)->Release(); });
        BYTE *p = nullptr;
        DWORD len = 0;
        HRESULT hr = S_OK;
        HRESULT ghr;
        { tt::AppCall a; ghr = buf->GetBufferAndLength(&p, &len); }
        if (ghr != S_OK || (len && !p)) hr = E_FAIL;
        else if (!len) hr = S_FALSE;   /* nothing to process */
        else {
            tt::UnwindLock l(st->m);
            if (!st->in_set || !st->out_set) hr = DMO_E_TYPE_NOT_SET;
            else if (st->held) hr = DMO_E_NOTACCEPTING;
            else { __atomic_store_n(&st->held, buf, __ATOMIC_RELEASE); st->held_pos = 0; st->held_gen = ++st->next_held_gen; refs.give(buf); }
        }
        return hr;
    }
    /* copies what fits of the held input into the output buffer and processes it there */
    [[gnu::noinline]] HRESULT WINAPI process_output_body(DMO_OUTPUT_DATA_BUFFER *bufs)
    {
        IMediaBuffer *in_buf = nullptr, *out_buf = nullptr;
        if (!tt_probe_peek_copy(&out_buf, &bufs[0].pBuffer, sizeof(out_buf))) return E_POINTER;
        uint64_t gen = 0;
        tt::CallRefs refs;
        if (st->inner) { st->inner->AddRef(); refs.hold(st->inner); }
        else { { tt::AppCall a; st->owner->AddRef(); } refs.hold(st->owner, [](void *p) { tt::AppCall a; ((tt::IUnknown *)p)->Release(); }); }
        auto unpin_tok = [](void *p) {
            auto *t = static_cast<DmoState::PinTok *>(p);
            if (!t) return;
            IMediaBuffer *rel = nullptr;
            {
                tt::UnwindLock l(t->st->m);
                if (t->gen) rel = t->st->unpin_held_locked(t->gen);
                DmoState::free_pin_tok_locked(t);
            }
            if (rel && !tt_unwind_ending) { tt::AppCall a; rel->Release(); }
        };
        tt::UnwindUndo pin_undo(nullptr, unpin_tok);
        struct PinScope {
            DmoState::PinTok *tok;
            tt::UnwindUndo *u;
            void (*fn)(void *);
            ~PinScope() {
                if (tok) {
                    u->end();
                    fn(tok);
                }
            }
        } pin_scope{ nullptr, &pin_undo, unpin_tok };
        {
            tt::UnwindLock l(st->m);
            if (!st->in_set || !st->out_set) return DMO_E_TYPE_NOT_SET;
            if (!st->held) return S_FALSE;   /* no input: no output */
            if (!out_buf) return E_POINTER;
            in_buf = st->held;
            gen = st->held_gen;
            if (!st->pin_held_locked()) return E_OUTOFMEMORY;
            DmoState::PinTok *tok = st->alloc_pin_tok_locked(gen);
            if (!tok) { (void)st->unpin_held_locked(gen); return E_OUTOFMEMORY; }
            pin_undo.held(tok);
            pin_scope.tok = tok;
        }
        if (!tt_probe_com_iface(out_buf, 6, true)) return E_POINTER;
        BYTE *src = nullptr, *dst = nullptr;
        DWORD slen = 0, dlen = 0, dmax = 0;
        HRESULT hr = S_OK;
        {
            tt::AppCall a;
            if (in_buf->GetBufferAndLength(&src, &slen) != S_OK || out_buf->GetBufferAndLength(&dst, &dlen) != S_OK ||
                out_buf->GetMaxLength(&dmax) != S_OK || dmax < dlen || (slen && !src) || (dmax > dlen && !dst))
                hr = E_FAIL;
        }
        bool incomplete = false, set_len = false;
        DWORD new_dlen = dlen, run_n = 0;
        IMediaBuffer *rel_held = nullptr;
        DmoState::ScratchBuf scratch;
        for (;;) {
            DWORD snap_pos = 0, snap_n = 0;
            bool need_copy = false;
            {
                tt::UnwindLock l(st->m);
                if (hr == S_OK) {
                    if (!st->in_set || !st->out_set) hr = DMO_E_TYPE_NOT_SET;
                    else if (st->held != in_buf || st->held_gen != gen) hr = S_FALSE;
                    else {
                        DWORD block = st->in.nBlockAlign;
                        if (!block) hr = E_FAIL;
                        else {
                            DWORD left = slen > st->held_pos ? slen - st->held_pos : 0;
                            DWORD n = dmax - dlen < left ? dmax - dlen : left;
                            n -= n % block;
                            if (!n && left >= block) { incomplete = true; hr = S_FALSE; }   /* no room */
                            else if (n) {
                                snap_pos = st->held_pos; snap_n = n; need_copy = true;
                                if (!scratch.p && st->scratch_pool.p) { tt::NoStop ns; scratch = st->scratch_pool; st->scratch_pool = {}; }
                            } else {
                                st->held_pos += n;
                                if (st->held_pos >= slen || slen - st->held_pos < block) st->drop_held_locked();
                                else incomplete = true;
                                new_dlen = dlen;
                                set_len = true;
                            }
                        }
                    }
                }
                if (!need_copy) {
                    rel_held = st->unpin_held_locked(gen);
                    DmoState::free_pin_tok_locked(pin_scope.tok);
                    pin_scope.tok = nullptr;
                    pin_undo.held(nullptr);
                    pin_undo.end();
                }
            }
            if (!need_copy) break;
            if (!tt_mem_readable(src + snap_pos, snap_n) || !tt_mem_writable(dst + dlen, snap_n)) {
                hr = E_FAIL;
                continue;
            }
            if (scratch.cap < snap_n && !DmoState::scratch_grow(&scratch, snap_n)) { hr = E_OUTOFMEMORY; continue; }
            if (!tt_peek_copy(scratch.p, src + snap_pos, snap_n)) {
                hr = E_FAIL;
                continue;
            }
            bool retry = false;
            {
                tt::UnwindLock l(st->m);
                if (!st->in_set || !st->out_set) hr = DMO_E_TYPE_NOT_SET;
                else if (st->held != in_buf || st->held_gen != gen) hr = S_FALSE;
                else if (st->held_pos != snap_pos || !st->in.nBlockAlign) {
                    retry = true;
                } else {
                    DWORD block = st->in.nBlockAlign;
                    DWORD left = slen > st->held_pos ? slen - st->held_pos : 0;
                    DWORD n = dmax - dlen < left ? dmax - dlen : left;
                    n -= n % block;
                    if (n != snap_n) {
                        retry = true;
                    } else {
                        st->run(scratch.p, n);
                        run_n = n;
                        st->held_pos += n;
                        if (st->held_pos >= slen || slen - st->held_pos < block) st->drop_held_locked();   /* used up (a partial frame is dropped) */
                        else incomplete = true;
                        new_dlen = dlen + n;
                        set_len = true;
                    }
                }
                if (!retry) {
                    rel_held = st->unpin_held_locked(gen);
                    DmoState::free_pin_tok_locked(pin_scope.tok);
                    pin_scope.tok = nullptr;
                    pin_undo.held(nullptr);
                    pin_undo.end();
                }
            }
            if (!retry) break;
        }
        if (run_n && !tt_poke_copy(dst + dlen, scratch.p, run_n)) {
            hr = E_FAIL;
            set_len = false;
        }
        st->return_scratch(scratch);
        if (rel_held) refs.hold(rel_held, [](void *p) { tt::AppCall a; ((IMediaBuffer *)p)->Release(); });
        if (incomplete && !tt::com_poke_u32_ms(&bufs[0].dwStatus, DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE)) return E_POINTER;
        if (set_len) { tt::AppCall a; out_buf->SetLength(new_dlen); }
        return hr;
    }
    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD count, DMO_OUTPUT_DATA_BUFFER *bufs, DWORD *status) override
    {
        (void)flags;
        if (__builtin_expect(!tt::com_poke_u32_ms(status, 0u), 0)) return E_POINTER;
        if (__builtin_expect(count != 1, 0)) return E_INVALIDARG;
        if (__builtin_expect(!bufs || !tt_mem_writable(bufs, sizeof(*bufs)), 0)) return E_POINTER;
        if (__builtin_expect(!tt::com_poke_u32_ms(&bufs[0].dwStatus, 0u), 0)) return E_POINTER;
        return process_output_body(bufs);
    }
    HRESULT WINAPI Lock(LONG) override { return S_OK; }
};

class DmoInPlace final : public IMediaObjectInPlace {
public:
    DmoState *st;
    explicit DmoInPlace(DmoState *s) : st(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return st->owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return st->owner->AddRef(); }
    ULONG WINAPI Release() override { return st->owner->Release(); }
    [[gnu::noinline]] HRESULT WINAPI process_body(ULONG size, BYTE *data, DWORD flags)
    {
        if (!size) {
            tt::UnwindLock l(st->m);
            return (!st->in_set || !st->out_set) ? DMO_E_TYPE_NOT_SET : S_OK;
        }
        DmoState::ScratchBuf tmp;
        {
            tt::UnwindLock l(st->m);
            if (!st->in_set || !st->out_set) return DMO_E_TYPE_NOT_SET;
            if (st->scratch_pool.p) { tt::NoStop ns; tmp = st->scratch_pool; st->scratch_pool = {}; }
        }
        if (tmp.cap < size && !DmoState::scratch_grow(&tmp, size)) {
            st->return_scratch(tmp);
            return E_OUTOFMEMORY;
        }
        if (!(flags & DMO_INPLACE_ZERO) && !tt_peek_copy(tmp.p, data, size)) {
            st->return_scratch(tmp);
            return E_POINTER;
        }
        HRESULT hr = S_OK;
        {
            tt::UnwindLock l(st->m);
            if (!st->in_set || !st->out_set) hr = DMO_E_TYPE_NOT_SET;
            else st->run(tmp.p, size, (flags & DMO_INPLACE_ZERO) != 0);   /* bug: the zero flag was ignored */
        }
        if (hr == S_OK && !tt_poke_copy(data, tmp.p, size)) hr = E_POINTER;
        st->return_scratch(tmp);
        return hr;
    }
    HRESULT WINAPI Process(ULONG size, BYTE *data, REFERENCE_TIME, DWORD flags) override
    {
        if (__builtin_expect(flags & ~DMO_INPLACE_ZERO, 0)) return E_INVALIDARG;
        if (__builtin_expect(size && !data, 0)) return E_POINTER;
        if (__builtin_expect(size && !tt_mem_writable(data, size), 0)) return E_POINTER;
        return process_body(size, data, flags);
    }
    HRESULT WINAPI Clone(IMediaObjectInPlace **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        tt::IUnknown *o = nullptr;
        HRESULT hr = st->clone(st->owner, &o);
        if (hr != S_OK) return hr;
        IMediaObject *mo = nullptr;
        o->QueryInterface(IID_IMediaObject_, (void **)&mo);
        bool in_set, out_set;
        WAVEFORMATEX in_fmt;
        {
            tt::UnwindLock l(st->m);
            in_set = st->in_set; out_set = st->out_set; in_fmt = st->in;
        }
        if (mo && in_set) {   /* the types carry over */
            DMO_MEDIA_TYPE mt;
            if (DmoState::fill(&mt, in_fmt) != S_OK) {
                mo->Release();
                o->Release();
                return E_OUTOFMEMORY;
            }
            HRESULT hr_t = mo->SetInputType(0, &mt, 0);
            if (hr_t == S_OK && out_set) hr_t = mo->SetOutputType(0, &mt, 0);
            tt_CoTaskMemFree(mt.pbFormat);
            if (hr_t != S_OK) {
                mo->Release();
                o->Release();
                return hr_t;
            }
        }
        if (mo) mo->Release();
        IMediaObjectInPlace *cloned = nullptr;
        hr = o->QueryInterface(IID_IMediaObjectInPlace_, (void **)&cloned);
        o->Release();
        if (hr != S_OK) return hr;
        return tt::com_publish_owned(out, cloned);
    }
    HRESULT WINAPI TT_NOSP GetLatency(REFERENCE_TIME *lat) override
    {
        REFERENCE_TIME z = 0;
        if (!tt_probe_write_obj(lat) || !tt_probe_poke_copy(lat, &z, sizeof(z))) return E_POINTER;
        return S_OK;
    }
};

class DmoParams final : public IMediaParams_ {
public:
    DmoState *st;
    explicit DmoParams(DmoState *s) : st(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return st->owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return st->owner->AddRef(); }
    ULONG WINAPI Release() override { return st->owner->Release(); }
    HRESULT WINAPI TT_NOSP GetParam(DWORD i, float *v) override
    {
        if (!v) return E_POINTER;
        if (i >= st->nparams) return E_INVALIDARG;
        uint32_t w[16];
        {
            DsGuard l(st->pm);
            st->get(st->owner, w);
        }
        uint32_t bits;
        if (st->params[i].type == MPT_FLOAT_) {
            bits = w[i];
        } else {
            float fv = (float)(int32_t)w[i];
            memcpy(&bits, &fv, sizeof(bits));
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), bits) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP SetParam(DWORD i, float v) override
    {
        if (i >= st->nparams) return E_INVALIDARG;
        const ParamDesc &d = st->params[i];
        if (!(v >= d.min && v <= d.max)) return E_INVALIDARG;
        uint32_t w[16];
        DsGuard l(st->pm);   /* bug: a SetAllParameters in between was lost */
        st->get(st->owner, w);
        if (d.type == MPT_FLOAT_) memcpy(&w[i], &v, 4);
        else w[i] = (uint32_t)(v >= 0.0f ? (int32_t)(v + 0.5f) : (int32_t)(v - 0.5f));
        return st->set(st->owner, w);
    }
    /* curves over time: not supported by these effects here (parameters change at once with SetParam) */
    HRESULT WINAPI AddEnvelope(DWORD i, DWORD, MP_ENVELOPE_SEGMENT_ *) override { return i >= st->nparams ? E_INVALIDARG : E_NOTIMPL; }
    HRESULT WINAPI FlushEnvelope(DWORD i, REFERENCE_TIME, REFERENCE_TIME) override { return i >= st->nparams && i != 0xFFFFFFFF ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetTimeFormat(GUID fmt, DWORD) override { return fmt == GUID_TIME_REFERENCE_ ? S_OK : E_INVALIDARG; }
};
class DmoParamInfo final : public IMediaParamInfo_ {
public:
    DmoState *st;
    explicit DmoParamInfo(DmoState *s) : st(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return st->owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return st->owner->AddRef(); }
    ULONG WINAPI Release() override { return st->owner->Release(); }
    HRESULT WINAPI TT_NOSP GetParamCount(DWORD *n) override
    {
        return tt::com_poke_u32_ms(n, st->nparams) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetParamInfo(DWORD i, MP_PARAMINFO_ *info) override
    {
        if (!info) return E_POINTER;
        if (i >= st->nparams) return E_INVALIDARG;
        const ParamDesc &d = st->params[i];
        MP_PARAMINFO_ out = {};
        out.mpType = d.type;
        out.mopCaps = 1;   /* MP_CAPS_CURVE_JUMP */
        out.mpdMinValue = d.min; out.mpdMaxValue = d.max; out.mpdNeutralValue = d.def;
        for (int k = 0; d.unit[k] && k < 31; k++) out.szUnitText[k] = (WCHAR)d.unit[k];
        for (int k = 0; d.label[k] && k < 31; k++) out.szLabel[k] = (WCHAR)d.label[k];
        if (!tt_poke_copy(info, &out, sizeof out)) return E_POINTER;
        return S_OK;
    }
    /* "label\0unit\0" (plus the names of enumerated values), CoTaskMemAlloc'd */
    HRESULT WINAPI GetParamText(DWORD i, WCHAR **text) override
    {
        if (!tt::com_clear(text)) return E_POINTER;
        if (i >= st->nparams) return E_INVALIDARG;
        const ParamDesc &d = st->params[i];
        size_t ll = strlen(d.label), ul = strlen(d.unit);
        size_t sz = (ll + ul + 3) * sizeof(WCHAR);
        WCHAR *t = (WCHAR *)tt_CoTaskMemAlloc(sz);
        if (!t) return E_OUTOFMEMORY;
        memset(t, 0, sz);
        for (size_t k = 0; k < ll; k++) t[k] = (WCHAR)d.label[k];
        for (size_t k = 0; k < ul; k++) t[ll + 1 + k] = (WCHAR)d.unit[k];
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(text), t)) {
            tt_CoTaskMemFree(t);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetNumTimeFormats(DWORD *n) override
    {
        return tt::com_poke_u32_ms(n, 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetSupportedTimeFormat(DWORD i, GUID *fmt) override
    {
        if (!fmt) return E_POINTER;
        if (i) return E_INVALIDARG;
        if (!tt_poke_copy(fmt, &GUID_TIME_REFERENCE_, sizeof(GUID))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetCurrentTimeFormat(GUID *fmt, DWORD *unit) override
    {
        if (!fmt || !unit) return E_POINTER;
        if (!tt_mem_writable(fmt, sizeof(GUID)) || !tt_mem_writable(unit, sizeof(DWORD))) return E_POINTER;
        if (!tt_poke_copy(fmt, &GUID_TIME_REFERENCE_, sizeof(GUID)) || !tt::com_poke_u32_ms(unit, 0u)) return E_POINTER;
        return S_OK;
    }
};

struct IPersistStream_ds : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) = 0;
};
TT_GUID(IID_IPersist_ds,       0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_ds, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

class DmoPersistStream final : public IPersistStream_ds {
public:
    DmoState *st;
    explicit DmoPersistStream(DmoState *s) : st(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return st->owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return st->owner->AddRef(); }
    ULONG WINAPI Release() override { return st->owner->Release(); }
    HRESULT WINAPI TT_NOSP GetClassID(GUID *pClassID) override
    {
        return (pClassID && tt_probe_poke_copy(pClassID, &st->clsid, sizeof(GUID))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    /* the parameters as the DSFX structure has them (how dsdmo.dll writes them is not recorded) */
    HRESULT WINAPI Load(void *pStm) override
    {
        if (!pStm) return E_INVALIDARG;
        tt::CallRefs refs;
        if (st->inner) { st->inner->AddRef(); refs.hold(st->inner); }
        else { { tt::AppCall a; st->owner->AddRef(); } refs.hold(st->owner, [](void *p) { tt::AppCall a; ((tt::IUnknown *)p)->Release(); }); }
        uint32_t w[16];
        ULONG size = st->nparams * 4;
        HRESULT hr = tt_istream_read_exact(pStm, w, size, nullptr, E_FAIL, false, true);
        if (hr < 0) return hr;
        DsGuard l(st->pm);
        return st->set(st->owner, w);
    }
    HRESULT WINAPI Save(void *pStm, BOOL) override
    {
        if (!pStm) return E_INVALIDARG;
        uint32_t w[16];
        ULONG size = st->nparams * 4;
        { DsGuard l(st->pm); st->get(st->owner, w); }
        return tt_istream_write_exact(pStm, w, size, nullptr, E_FAIL, false, true);
    }
    HRESULT WINAPI TT_NOSP GetSizeMax(ULONGLONG *pcbSize) override
    {
        ULONGLONG sz = (ULONGLONG)st->nparams * sizeof(uint32_t);
        return (pcbSize && tt_probe_poke_copy(pcbSize, &sz, sizeof(sz))) ? S_OK : E_POINTER;
    }
};

/* the DMO sub-objects of an effect; QueryInterface of the effect hands them out */
struct DmoParts {
    DmoState st;
    DmoObject mo{ &st };
    DmoInPlace mip{ &st };
    DmoParams mp{ &st };
    DmoParamInfo mpi{ &st };
    DmoPersistStream ps{ &st };
    HRESULT WINAPI TT_NOSP answer(const GUID &iid, tt::IUnknown *outer, void **out)
    {
        tt::IUnknown *r = iid == IID_IMediaObject_ ? static_cast<tt::IUnknown *>(&mo) : iid == IID_IMediaObjectInPlace_ ? static_cast<tt::IUnknown *>(&mip)
                        : iid == IID_IMediaParams_ ? static_cast<tt::IUnknown *>(&mp) : iid == IID_IMediaParamInfo_ ? static_cast<tt::IUnknown *>(&mpi)
                        : (iid == IID_IPersist_ds || iid == IID_IPersistStream_ds) ? static_cast<tt::IUnknown *>(&ps) : nullptr;
        if (!r) return E_NOINTERFACE;
        if (outer && !tt::com_outer_slot_ok(outer, 1)) return E_FAIL;
        st.owner->AddRef();
        return tt_com_qi_publish_ref(out, r, st.owner);
    }
};
template <class P> const ParamDesc *param_table(const GUID &clsid, DWORD *n)
{
    struct T { const GUID *c; const ParamDesc *p; DWORD n; };
    static const T t[] = {
        { &GUID_DSFX_STANDARD_GARGLE, gargle_params, 2 }, { &GUID_DSFX_STANDARD_CHORUS, chorus_params, 7 },
        { &GUID_DSFX_STANDARD_FLANGER, flanger_params, 7 }, { &GUID_DSFX_STANDARD_ECHO, echo_params, 5 },
        { &GUID_DSFX_STANDARD_DISTORTION, distortion_params, 5 }, { &GUID_DSFX_STANDARD_COMPRESSOR, compressor_params, 6 },
        { &GUID_DSFX_STANDARD_PARAMEQ, parameq_params, 3 }, { &GUID_DSFX_WAVES_REVERB, waves_params, 4 },
        { &GUID_DSFX_STANDARD_I3DL2REVERB, i3dl2_params, 12 },
    };
    for (const T &e : t) if (*e.c == clsid) { *n = e.n; return e.p; }
    *n = 0;
    return nullptr;
}
HRESULT create_fx(const GUID &clsid, tt::IUnknown **obj, FxCore **core);

/* the COM side: aggregatable inner IUnknown plus the parameter interface */
template <class Core, class P> class FxObj final : public tt::AggCom<FxObj<Core, P>, IDirectSoundFX<P>> {
public:
    Core core;
    const GUID *iid;
    DmoParts dmo;
    FxObj(const GUID *i, const GUID &clsid) : iid(i)
    {
        dmo.st.owner = this; dmo.st.inner = this->inner_unknown(); dmo.st.core = &core; dmo.st.clsid = clsid; core.dmo = &dmo.st;
        static_assert(sizeof(P) % 4 == 0 && sizeof(P) <= 64);
        dmo.st.params = param_table<P>(clsid, &dmo.st.nparams);
        dmo.st.get = [](tt::IUnknown *o, uint32_t *w) WINAPI {
            auto *self = static_cast<FxObj *>(static_cast<IDirectSoundFX<P> *>(o));
            memcpy(w, &self->core.p, sizeof(P));   /* caller holds dmo.st.pm */
        };
        dmo.st.set = dmo_set;
        dmo.st.flush = [](FxCore *c, unsigned r, unsigned ch) -> bool { return static_cast<Core *>(c)->flush(r, ch); };
        dmo.st.clone = [](tt::IUnknown *o, tt::IUnknown **out) -> HRESULT {
            auto *self = static_cast<FxObj *>(static_cast<IDirectSoundFX<P> *>(o));
            FxCore *c;
            HRESULT hr = create_fx(self->dmo.st.clsid, out, &c);
            if (hr == S_OK) { P p; { DsGuard g(self->dmo.st.pm); p = self->core.p; }
                              static_cast<Core *>(c)->p = p; static_cast<Core *>(c)->update(); }
            return hr;
        };
    }
    ~FxObj()
    {
        if (!tt_unwind_ending && (dmo.st.held || !dmo.st.held_pins.empty())) {
            tt::UnwindUndo retry(this, [](void *p) { delete static_cast<FxObj *>(p); });
            dmo.st.drain_guest();
            retry.end();
        }
    }
    HRESULT WINAPI TT_NOSP inner_qi(const GUID &id, void **out)
    {
        GUID g = {};
        if (!tt_com_qi_begin(tt_refiid_ptr(id), out, &g)) return E_POINTER;
        HRESULT hr = dmo.answer(g, this->outer(), out);
        if (hr != E_NOINTERFACE) return hr;
        return this->qi(g, out, { iid });
    }
    static HRESULT WINAPI TT_NOSP dmo_set(tt::IUnknown *o, const uint32_t *w)
    {
        auto *self = static_cast<FxObj *>(static_cast<IDirectSoundFX<P> *>(o));
        P p;
        memcpy(&p, w, sizeof p);
        return self->apply(&p);   /* caller holds dmo.st.pm */
    }
    static WINAPI __attribute__((noinline)) void commit_dsp_ms(Core *c, pthread_mutex_t *l, const P *copy)
    {
        if (l) pthread_mutex_lock(l);
        c->p = *copy;
        c->update();
        if (l) pthread_mutex_unlock(l);
    }
    HRESULT WINAPI TT_NOSP apply(const P *p)
    {
        P copy;
        if (!p || !tt_probe_peek_copy(&copy, p, sizeof(copy))) return E_POINTER;
        if (!Core::valid(copy)) return E_INVALIDARG;
        commit_dsp_ms(&core, core.dev_lock(), &copy);
        return S_OK;
    }
    [[gnu::noinline]] HRESULT WINAPI TT_NOSP set_all_body(const P *p)
    {
        P copy;
        if (__builtin_expect(!tt_probe_peek_copy(&copy, p, sizeof(copy)), 0)) return E_POINTER;
        if (!Core::valid(copy)) return E_INVALIDARG;
        DsGuard g(dmo.st.pm);
        commit_dsp_ms(&core, core.dev_lock(), &copy);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetAllParameters(const P *p) override
    {
        if (__builtin_expect(!p, 0)) return E_POINTER;
        return set_all_body(p);
    }
    HRESULT WINAPI TT_NOSP GetAllParameters(P *p) override
    {
        if (!p) return E_POINTER;
        P copy;
        {
            DsGuard g(dmo.st.pm);
            copy = core.p;
        }
        return tt_probe_poke_copy(p, &copy, sizeof(copy)) ? S_OK : E_POINTER;
    }
};
class I3DL2Obj final : public tt::AggCom<I3DL2Obj, IDirectSoundFXI3DL2Reverb> {
public:
    I3DL2Core core;
    DmoParts dmo;
    I3DL2Obj()
    {
        dmo.st.owner = this; dmo.st.inner = this->inner_unknown(); dmo.st.core = &core; dmo.st.clsid = GUID_DSFX_STANDARD_I3DL2REVERB; core.dmo = &dmo.st;
        dmo.st.params = param_table<DSFXI3DL2Reverb>(GUID_DSFX_STANDARD_I3DL2REVERB, &dmo.st.nparams);
        dmo.st.get = [](tt::IUnknown *o, uint32_t *w) WINAPI {
            auto *self = static_cast<I3DL2Obj *>(static_cast<IDirectSoundFXI3DL2Reverb *>(o));
            memcpy(w, &self->core.p, sizeof(DSFXI3DL2Reverb));   /* caller holds dmo.st.pm */
        };
        dmo.st.set = dmo_set;
        dmo.st.flush = [](FxCore *c, unsigned r, unsigned ch) -> bool { return static_cast<I3DL2Core *>(c)->flush(r, ch); };
        dmo.st.clone = [](tt::IUnknown *o, tt::IUnknown **out) -> HRESULT {
            auto *self = static_cast<I3DL2Obj *>(static_cast<IDirectSoundFXI3DL2Reverb *>(o));
            auto *n = new (std::nothrow) I3DL2Obj();
            if (!n) return E_OUTOFMEMORY;
            { DsGuard g(self->dmo.st.pm); n->core.p = self->core.p; n->core.preset = self->core.preset; }
            n->core.quality = self->core.quality;
            n->core.update();
            *out = n;
            return S_OK;
        };
    }
    ~I3DL2Obj()
    {
        if (!tt_unwind_ending && (dmo.st.held || !dmo.st.held_pins.empty())) {
            tt::UnwindUndo retry(this, [](void *p) { delete static_cast<I3DL2Obj *>(p); });
            dmo.st.drain_guest();
            retry.end();
        }
    }
    HRESULT WINAPI TT_NOSP inner_qi(const GUID &id, void **out)
    {
        GUID g = {};
        if (!tt_com_qi_begin(tt_refiid_ptr(id), out, &g)) return E_POINTER;
        HRESULT hr = dmo.answer(g, outer(), out);
        if (hr != E_NOINTERFACE) return hr;
        return qi(g, out, { &IID_IDirectSoundFXI3DL2Reverb });
    }
    static HRESULT WINAPI TT_NOSP dmo_set(tt::IUnknown *o, const uint32_t *w)
    {
        DSFXI3DL2Reverb p;
        memcpy(&p, w, sizeof p);
        return static_cast<I3DL2Obj *>(static_cast<IDirectSoundFXI3DL2Reverb *>(o))->apply(&p);   /* under dmo.st.pm */
    }
    static WINAPI __attribute__((noinline)) void commit_dsp_ms(I3DL2Core *c, pthread_mutex_t *l, const DSFXI3DL2Reverb *copy, int preset)
    {
        if (l) pthread_mutex_lock(l);
        c->p = *copy;
        if (preset >= 0) c->preset = (DWORD)preset;
        c->update();
        if (l) pthread_mutex_unlock(l);
    }
    HRESULT WINAPI TT_NOSP apply(const DSFXI3DL2Reverb *p)
    {
        DSFXI3DL2Reverb copy;
        if (!p || !tt_probe_peek_copy(&copy, p, sizeof(copy))) return E_POINTER;
        if (!I3DL2Core::valid(copy)) return E_INVALIDARG;
        commit_dsp_ms(&core, core.dev_lock(), &copy, -1);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetAllParameters(const DSFXI3DL2Reverb *p) override
    {
        DSFXI3DL2Reverb copy;
        if (!p || !tt_probe_peek_copy(&copy, p, sizeof(copy))) return E_POINTER;
        if (!I3DL2Core::valid(copy)) return E_INVALIDARG;
        DsGuard g(dmo.st.pm);
        commit_dsp_ms(&core, core.dev_lock(), &copy, -1);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetAllParameters(DSFXI3DL2Reverb *p) override
    {
        if (!p) return E_POINTER;
        DSFXI3DL2Reverb copy;
        {
            DsGuard g(dmo.st.pm);
            copy = core.p;
        }
        return tt_probe_poke_copy(p, &copy, sizeof(copy)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP SetPreset(DWORD preset) override
    {
        if (preset >= sizeof i3dl2_presets / sizeof *i3dl2_presets) return E_INVALIDARG;
        DsGuard g(dmo.st.pm);
        commit_dsp_ms(&core, core.dev_lock(), &i3dl2_presets[preset], (int)preset);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetPreset(DWORD *preset) override
    {
        if (!preset) return E_POINTER;
        DWORD v;
        { DsGuard g(dmo.st.pm); v = core.preset; }
        return tt::com_poke_u32_ms(preset, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetQuality(LONG q) override { if (q < 0 || q > 3) return E_INVALIDARG; core.quality = q; return S_OK; }
    HRESULT WINAPI TT_NOSP GetQuality(LONG *q) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(q), static_cast<uint32_t>(core.quality)) ? S_OK : E_POINTER; }
};

template <class Core, class P> HRESULT make_fx(const GUID *iid, const GUID &clsid, tt::IUnknown **obj, FxCore **core)
{
    auto *o = new (std::nothrow) FxObj<Core, P>(iid, clsid);
    if (!o) return E_OUTOFMEMORY;
    if (obj) *obj = o;
    if (core) *core = &o->core;
    return S_OK;
}

HRESULT create_fx(const GUID &clsid, tt::IUnknown **obj, FxCore **core)
{
    if (obj) *obj = nullptr;
    if (core) *core = nullptr;
    if (clsid == GUID_DSFX_STANDARD_GARGLE) return make_fx<GargleCore, DSFXGargle>(&IID_IDirectSoundFXGargle, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_CHORUS) return make_fx<ModCore<false>, DSFXChorus>(&IID_IDirectSoundFXChorus, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_FLANGER) return make_fx<ModCore<true>, DSFXFlanger>(&IID_IDirectSoundFXFlanger, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_ECHO) return make_fx<EchoCore, DSFXEcho>(&IID_IDirectSoundFXEcho, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_DISTORTION) return make_fx<DistortionCore, DSFXDistortion>(&IID_IDirectSoundFXDistortion, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_COMPRESSOR) return make_fx<CompressorCore, DSFXCompressor>(&IID_IDirectSoundFXCompressor, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_PARAMEQ) return make_fx<ParamEqCore, DSFXParamEq>(&IID_IDirectSoundFXParamEq, clsid, obj, core);
    if (clsid == GUID_DSFX_WAVES_REVERB) return make_fx<WavesCore, DSFXWavesReverb>(&IID_IDirectSoundFXWavesReverb, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_I3DL2REVERB) {
        auto *o = new (std::nothrow) I3DL2Obj();
        if (!o) return E_OUTOFMEMORY;
        if (obj) *obj = o;
        if (core) *core = &o->core;
        return S_OK;
    }
    return REGDB_E_CLASSNOTREG;
}

HRESULT create_fx_com_dispatch(const GUID &clsid, tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g = {};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    if (clsid == GUID_DSFX_STANDARD_GARGLE) return tt::finish_agg(new (std::nothrow) FxObj<GargleCore, DSFXGargle>(&IID_IDirectSoundFXGargle, clsid), outer, g, out);
    if (clsid == GUID_DSFX_STANDARD_CHORUS) return tt::finish_agg(new (std::nothrow) FxObj<ModCore<false>, DSFXChorus>(&IID_IDirectSoundFXChorus, clsid), outer, g, out);
    if (clsid == GUID_DSFX_STANDARD_FLANGER) return tt::finish_agg(new (std::nothrow) FxObj<ModCore<true>, DSFXFlanger>(&IID_IDirectSoundFXFlanger, clsid), outer, g, out);
    if (clsid == GUID_DSFX_STANDARD_ECHO) return tt::finish_agg(new (std::nothrow) FxObj<EchoCore, DSFXEcho>(&IID_IDirectSoundFXEcho, clsid), outer, g, out);
    if (clsid == GUID_DSFX_STANDARD_DISTORTION) return tt::finish_agg(new (std::nothrow) FxObj<DistortionCore, DSFXDistortion>(&IID_IDirectSoundFXDistortion, clsid), outer, g, out);
    if (clsid == GUID_DSFX_STANDARD_COMPRESSOR) return tt::finish_agg(new (std::nothrow) FxObj<CompressorCore, DSFXCompressor>(&IID_IDirectSoundFXCompressor, clsid), outer, g, out);
    if (clsid == GUID_DSFX_STANDARD_PARAMEQ) return tt::finish_agg(new (std::nothrow) FxObj<ParamEqCore, DSFXParamEq>(&IID_IDirectSoundFXParamEq, clsid), outer, g, out);
    if (clsid == GUID_DSFX_WAVES_REVERB) return tt::finish_agg(new (std::nothrow) FxObj<WavesCore, DSFXWavesReverb>(&IID_IDirectSoundFXWavesReverb, clsid), outer, g, out);
    if (clsid == GUID_DSFX_STANDARD_I3DL2REVERB) return tt::finish_agg(new (std::nothrow) I3DL2Obj(), outer, g, out);
    return REGDB_E_CLASSNOTREG;
}

using tt::StackGuid;

/* An application's own effect (Windows): the DMO registered under its CLSID, with the buffer's format as input
 * and output type; DirectSound needs it to process in place (IMediaObjectInPlace) */
HRESULT app_dmo_create(const GUID &clsid, const BYTE *wfx, size_t n, tt::IUnknown **mo_out, tt::IUnknown **ip_out)
{
    *mo_out = *ip_out = nullptr;
    typedef HRESULT (WINAPI *cci_t)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    static void *cci_slot;
    auto cci = (cci_t)tt_cached_builtin(&cci_slot, "ole32", "CoCreateInstance");
    if (!cci || n < sizeof(WAVEFORMATEX) || n > UINT32_MAX) return REGDB_E_CLASSNOTREG;
    IMediaObject *mo = nullptr;
    StackGuid s_clsid(clsid), s_iid_mo(IID_IMediaObject_);
    if (!s_clsid || !s_iid_mo) return E_OUTOFMEMORY;
    HRESULT hr = cci(s_clsid.ptr(), nullptr, 1 /* CLSCTX_INPROC_SERVER */, s_iid_mo.ptr(), (void **)&mo);
    if (hr < 0 || !mo) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_slots(mo, { 0, 2, 8, 9 }, false)) return E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(mo, [](void *p) {
        if (tt_probe_com_slots(p, { 2 }, false)) { tt::AppCall a; ((tt::IUnknown *)p)->Release(); }
    });
    BYTE *fmt_buf = (BYTE *)tt_heap_alloc(n, false);
    if (!fmt_buf) return E_OUTOFMEMORY;
    memcpy(fmt_buf, wfx, n);
    tt::UnwindUndo fmt_undo(fmt_buf, [](void *p) { if (p) tt_heap_free(p); });
    WAVEFORMATEX f;
    memcpy(&f, fmt_buf, sizeof f);
    GUID sub = MEDIASUBTYPE_PCM_;
    if (f.wFormatTag == 0xFFFE /* WAVE_FORMAT_EXTENSIBLE */ && n >= 40) memcpy(&sub, fmt_buf + 24, sizeof sub);
    else sub.d1 = f.wFormatTag;
    DMO_MEDIA_TYPE mt = { MEDIATYPE_Audio_, sub, TRUE, FALSE, f.nBlockAlign, FORMAT_WaveFormatEx_, nullptr,
                          (ULONG)n, fmt_buf };
    { tt::AppCall a; hr = mo->SetInputType(0, &mt, 0); }
    if (hr >= 0) {
        mt.lSampleSize = 1;   /* Windows gives the output type a sample size of 1 (Wine's dsound8.c) */
        tt::AppCall a;
        hr = mo->SetOutputType(0, &mt, 0);
    }
    fmt_undo.end();
    tt_heap_free(fmt_buf);
    IMediaObjectInPlace *ip = nullptr;
    if (hr >= 0) {
        StackGuid s_iid_ip(IID_IMediaObjectInPlace_);
        if (!s_iid_ip) return E_OUTOFMEMORY;
        tt::AppCall a;
        hr = mo->QueryInterface(s_iid_ip, (void **)&ip);
    }
    if (hr < 0 || !ip || !tt_probe_com_slots(ip, { 2, 3 }, false)) return hr < 0 ? hr : E_NOINTERFACE;
    refs.give(mo);
    *mo_out = mo;
    *ip_out = ip;
    return S_OK;
}
void app_dmo_discontinuity(tt::IUnknown *mo)
{
    if (!tt_probe_com_slots(mo, { 17 }, false)) return;
    tt::AppCall a;
    static_cast<IMediaObject *>(mo)->Discontinuity(0);
}
void app_dmo_process(tt::IUnknown *ip, BYTE *data, ULONG bytes)
{
    if (!tt_probe_com_slots(ip, { 3 }, false)) return;
    tt::AppCall a;
    static_cast<IMediaObjectInPlace *>(ip)->Process(bytes, data, 0, 0);
}
} // namespace tt_ds

/* the standard effects as COM classes (dsdmo.dll on Windows: their GUIDs are the CLSIDs) */
template <const GUID &C> HRESULT create_fx_com_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return tt_ds::create_fx_com_dispatch(C, outer, iid, out);
}
TT_COM_CLASS_AGG(DSFX_Gargle, GUID_DSFX_STANDARD_GARGLE, create_fx_com_agg<GUID_DSFX_STANDARD_GARGLE>)
TT_COM_CLASS_AGG(DSFX_Chorus, GUID_DSFX_STANDARD_CHORUS, create_fx_com_agg<GUID_DSFX_STANDARD_CHORUS>)
TT_COM_CLASS_AGG(DSFX_Flanger, GUID_DSFX_STANDARD_FLANGER, create_fx_com_agg<GUID_DSFX_STANDARD_FLANGER>)
TT_COM_CLASS_AGG(DSFX_Echo, GUID_DSFX_STANDARD_ECHO, create_fx_com_agg<GUID_DSFX_STANDARD_ECHO>)
TT_COM_CLASS_AGG(DSFX_Distortion, GUID_DSFX_STANDARD_DISTORTION, create_fx_com_agg<GUID_DSFX_STANDARD_DISTORTION>)
TT_COM_CLASS_AGG(DSFX_Compressor, GUID_DSFX_STANDARD_COMPRESSOR, create_fx_com_agg<GUID_DSFX_STANDARD_COMPRESSOR>)
TT_COM_CLASS_AGG(DSFX_ParamEq, GUID_DSFX_STANDARD_PARAMEQ, create_fx_com_agg<GUID_DSFX_STANDARD_PARAMEQ>)
TT_COM_CLASS_AGG(DSFX_I3DL2Reverb, GUID_DSFX_STANDARD_I3DL2REVERB, create_fx_com_agg<GUID_DSFX_STANDARD_I3DL2REVERB>)
TT_COM_CLASS_AGG(DSFX_WavesReverb, GUID_DSFX_WAVES_REVERB, create_fx_com_agg<GUID_DSFX_WAVES_REVERB>)

extern WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI TT_NOSP HRESULT tt_dsdmo_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID cg = {}, ig = {};
    if (!tt_probe_read_guid(clsid, &cg) || !tt_probe_read_guid(iid, &ig))
        return E_INVALIDARG;
    static const GUID *const kFxClsids[] = {
        &GUID_DSFX_STANDARD_GARGLE, &GUID_DSFX_STANDARD_CHORUS, &GUID_DSFX_STANDARD_FLANGER,
        &GUID_DSFX_STANDARD_ECHO, &GUID_DSFX_STANDARD_DISTORTION, &GUID_DSFX_STANDARD_COMPRESSOR,
        &GUID_DSFX_STANDARD_PARAMEQ, &GUID_DSFX_STANDARD_I3DL2REVERB, &GUID_DSFX_WAVES_REVERB,
    };
    for (const GUID *g : kFxClsids) {
        if (cg == *g) return tt_com_builtin_class_object(cg, ig, out);
    }
    return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}
static WINAPI HRESULT tt_dsdmo_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_dsdmo_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("dsdmo", dsdmo,
    { "DllCanUnloadNow", (void *)tt_dsdmo_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_dsdmo_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_dsdmo_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dsdmo_DllRegisterServer })

