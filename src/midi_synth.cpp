/*
 * Software MIDI synthesis for winmm (see src/midi_synth.h): FluidSynth with a host SoundFont when
 * one is installed, else the builtin GM synthesiser below.
 *
 * Builtin synthesiser: 64 voices. Melodic voices are two-operator FM (a sine carrier phase-modulated
 * by a sine at a per-family frequency ratio, the modulation index decaying for plucked and struck
 * families) with an attack/decay/sustain/release envelope; the 128 GM programs map onto 16 family
 * patches with a few per-program variations. Drum channels (channel 10, GS "use for rhythm part",
 * GM2 bank 120) play a synthesised kit: pitch-swept sines for kicks and toms, filtered noise for
 * snares, hi-hats (open hi-hat choked by the closed and pedal ones) and cymbals, short tones for the
 * Latin percussion. Controllers: bank select, modulation (vibrato), volume, pan, expression,
 * sustain, RPN 0/1/2 (pitch-bend range, fine and coarse tuning), all sound/notes off, reset all
 * controllers; pitch bend. Rendering works in 32-frame blocks; gains ramp across a block.
 */
#include "titania.h"
#include "midi_synth.h"
#include <limits.h>
#include <math.h>
#include <dlfcn.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <new>

namespace tt_midi {
namespace {

constexpr int NV = 64, BLOCK = 32, TAB_BITS = 12;
constexpr float TWO_PI = 6.28318530718f;
float sintab[1 << TAB_BITS];
inline float sinu(uint32_t ph) { return sintab[ph >> (32 - TAB_BITS)]; }

struct Patch { float ratio, index, itime, attack, decay, sustain, release, gain; };
/* the 16 GM instrument families; sustain 0 means a struck/plucked sound that decays away */
const Patch families[16] = {
    { 1.00f, 1.8f, 0.60f, 0.002f, 2.5f, 0.00f, 0.25f, 1.00f },   /* piano */
    { 3.50f, 2.0f, 0.25f, 0.001f, 1.2f, 0.00f, 0.60f, 0.80f },   /* chromatic percussion */
    { 2.00f, 0.9f, 0.00f, 0.006f, 0.1f, 1.00f, 0.06f, 0.55f },   /* organ */
    { 1.00f, 2.2f, 0.35f, 0.002f, 1.8f, 0.00f, 0.20f, 0.90f },   /* guitar */
    { 1.00f, 1.6f, 0.40f, 0.003f, 1.2f, 0.35f, 0.12f, 1.10f },   /* bass */
    { 1.00f, 1.3f, 0.00f, 0.060f, 0.5f, 0.90f, 0.30f, 0.70f },   /* strings */
    { 1.00f, 1.0f, 0.00f, 0.150f, 0.5f, 0.90f, 0.50f, 0.60f },   /* ensemble */
    { 1.00f, 2.6f, 0.00f, 0.030f, 0.3f, 0.80f, 0.15f, 0.70f },   /* brass */
    { 1.00f, 1.6f, 0.00f, 0.020f, 0.3f, 0.85f, 0.12f, 0.70f },   /* reed */
    { 1.00f, 0.35f, 0.00f, 0.040f, 0.3f, 0.90f, 0.12f, 0.80f },  /* pipe */
    { 1.00f, 3.0f, 0.00f, 0.005f, 0.3f, 0.90f, 0.10f, 0.50f },   /* synth lead */
    { 1.00f, 1.2f, 0.00f, 0.300f, 1.0f, 0.85f, 0.90f, 0.55f },   /* synth pad */
    { 1.50f, 2.0f, 0.00f, 0.200f, 1.5f, 0.60f, 1.00f, 0.50f },   /* synth effects */
    { 1.00f, 2.0f, 0.30f, 0.002f, 1.5f, 0.00f, 0.30f, 0.90f },   /* ethnic */
    { 1.41f, 2.5f, 0.10f, 0.001f, 0.5f, 0.00f, 0.20f, 0.90f },   /* percussive */
    { 2.71f, 4.0f, 0.50f, 0.010f, 0.8f, 0.30f, 0.40f, 0.40f },   /* sound effects */
};
Patch patches[128];

/* drum kit: notes 27..87 (GS); kind 0 tone+noise, 1 hi-hat class (choke group) */
struct Drum { float f0, f1, sweep, tone, noise, bright, decay; uint8_t choke; };
Drum kit[128];

void init_tables()
{
    for (int i = 0; i < (1 << TAB_BITS); i++) sintab[i] = sinf(TWO_PI * (float)i / (float)(1 << TAB_BITS));
    for (int p = 0; p < 128; p++) patches[p] = families[p / 8];
    patches[45] = { 1.0f, 1.5f, 0.15f, 0.002f, 0.4f, 0.0f, 0.10f, 0.9f };   /* pizzicato strings */
    patches[46] = { 1.0f, 1.2f, 0.30f, 0.002f, 1.5f, 0.0f, 0.40f, 0.9f };   /* orchestral harp */
    patches[47] = { 1.0f, 1.0f, 0.20f, 0.002f, 1.2f, 0.0f, 0.40f, 1.1f };   /* timpani */
    patches[29].index = patches[30].index = 4.0f;                            /* overdriven/distortion guitar sustain */
    patches[29].itime = patches[30].itime = 0.0f;
    patches[29].sustain = patches[30].sustain = 0.8f;
    patches[52].index = patches[53].index = patches[54].index = 0.5f;       /* choir/voice: soft */
    patches[4].ratio = patches[5].ratio = 1.0f; patches[4].index = patches[5].index = 1.2f;   /* electric pianos */
    patches[11].ratio = 4.0f;                                                /* vibraphone */
    patches[12].ratio = patches[13].ratio = 1.0f;                            /* marimba, xylophone: woody */
    for (auto &d : kit) d = { 200.0f, 200.0f, 0.02f, 0.6f, 0.3f, 0.5f, 0.15f, 0 };
    auto set = [](int lo, int hi, Drum d) { for (int n = lo; n <= hi; n++) kit[n] = d; };
    set(35, 36, { 160.0f, 48.0f, 0.04f, 1.0f, 0.05f, 0.2f, 0.30f, 0 });     /* bass drums */
    set(37, 37, { 600.0f, 500.0f, 0.01f, 0.5f, 0.5f, 0.8f, 0.04f, 0 });     /* side stick */
    set(38, 38, { 220.0f, 180.0f, 0.02f, 0.45f, 0.8f, 0.6f, 0.18f, 0 });    /* snares */
    set(40, 40, { 240.0f, 190.0f, 0.02f, 0.40f, 0.9f, 0.7f, 0.16f, 0 });
    set(39, 39, { 1000.0f, 1000.0f, 0.01f, 0.05f, 1.0f, 0.7f, 0.12f, 0 });  /* hand clap */
    set(42, 42, { 0, 0, 0.01f, 0.0f, 0.7f, 0.97f, 0.05f, 1 });              /* closed hi-hat */
    set(44, 44, { 0, 0, 0.01f, 0.0f, 0.6f, 0.97f, 0.07f, 1 });              /* pedal hi-hat */
    set(46, 46, { 0, 0, 0.01f, 0.0f, 0.7f, 0.97f, 0.45f, 1 });              /* open hi-hat */
    const float toms[6] = { 90.0f, 110.0f, 130.0f, 155.0f, 180.0f, 210.0f };
    const int tom_notes[6] = { 41, 43, 45, 47, 48, 50 };
    for (int i = 0; i < 6; i++) kit[tom_notes[i]] = { toms[i] * 1.6f, toms[i], 0.08f, 0.9f, 0.1f, 0.3f, 0.40f, 0 };
    set(49, 49, { 0, 0, 0.01f, 0.0f, 0.6f, 0.92f, 1.40f, 0 });              /* crash cymbals */
    set(57, 57, { 0, 0, 0.01f, 0.0f, 0.6f, 0.92f, 1.40f, 0 });
    set(52, 52, { 0, 0, 0.01f, 0.0f, 0.6f, 0.90f, 1.20f, 0 });              /* chinese */
    set(55, 55, { 0, 0, 0.01f, 0.0f, 0.5f, 0.95f, 0.60f, 0 });              /* splash */
    set(51, 51, { 3200.0f, 3200.0f, 0.01f, 0.20f, 0.4f, 0.95f, 1.00f, 0 }); /* ride cymbals */
    set(59, 59, { 3200.0f, 3200.0f, 0.01f, 0.20f, 0.4f, 0.95f, 1.00f, 0 });
    set(53, 53, { 2600.0f, 2600.0f, 0.01f, 0.40f, 0.3f, 0.95f, 0.80f, 0 }); /* ride bell */
    set(54, 54, { 0, 0, 0.01f, 0.0f, 0.6f, 0.98f, 0.20f, 0 });              /* tambourine */
    set(56, 56, { 560.0f, 560.0f, 0.01f, 0.8f, 0.0f, 0.5f, 0.12f, 0 });     /* cowbell */
    set(58, 58, { 300.0f, 300.0f, 0.01f, 0.3f, 0.5f, 0.6f, 0.60f, 0 });     /* vibraslap */
    set(60, 61, { 400.0f, 350.0f, 0.02f, 0.9f, 0.05f, 0.5f, 0.15f, 0 });    /* bongos */
    kit[61].f0 = 300.0f; kit[61].f1 = 260.0f;
    set(62, 64, { 260.0f, 220.0f, 0.02f, 0.9f, 0.1f, 0.5f, 0.20f, 0 });     /* congas */
    set(65, 66, { 330.0f, 300.0f, 0.02f, 0.8f, 0.2f, 0.6f, 0.25f, 0 });     /* timbales */
    set(67, 68, { 900.0f, 900.0f, 0.01f, 0.8f, 0.0f, 0.5f, 0.15f, 0 });     /* agogos */
    kit[68].f0 = kit[68].f1 = 700.0f;
    set(69, 70, { 0, 0, 0.01f, 0.0f, 0.6f, 0.95f, 0.08f, 0 });              /* cabasa, maracas */
    set(71, 72, { 2300.0f, 2300.0f, 0.01f, 0.7f, 0.0f, 0.5f, 0.25f, 0 });   /* whistles */
    kit[72].decay = 0.6f;
    set(73, 74, { 0, 0, 0.01f, 0.0f, 0.6f, 0.85f, 0.20f, 0 });              /* guiros */
    set(75, 75, { 2500.0f, 2500.0f, 0.01f, 0.9f, 0.0f, 0.5f, 0.06f, 0 });   /* claves */
    set(76, 77, { 1200.0f, 1200.0f, 0.01f, 0.9f, 0.05f, 0.6f, 0.07f, 0 });  /* wood blocks */
    kit[77].f0 = kit[77].f1 = 900.0f;
    set(78, 79, { 500.0f, 700.0f, 0.10f, 0.8f, 0.05f, 0.5f, 0.20f, 0 });    /* cuicas */
    set(80, 81, { 4500.0f, 4500.0f, 0.01f, 0.6f, 0.0f, 0.5f, 0.30f, 0 });   /* triangles */
    kit[81].decay = 1.2f;
}

struct Chan {
    uint8_t prog, bank, vol, expr, pan, mod, rpn_msb, rpn_lsb;
    bool sustain, drum;
    int bend;                 /* -8192..8191 */
    float bend_range, tune;   /* semitones */
    int coarse, fine_raw;     /* RPN 2 (semitones), RPN 1 (14-bit) */
};

struct Voice {
    bool on, released, held;
    uint8_t ch, note, stage, drum;   /* stage 0 attack, 1 decay/sustain, 2 release */
    float env, atk_inc, dcoef, sus, rcoef, vel;
    uint32_t ph, mph, inc, minc;
    float idx, icoef, ratio, gain, gl, gr;
    float freq, f1, fcoef, tone, noise, hpa, lp;
    uint32_t rng, age;
};

class Builtin final : public Engine {
public:
    explicit Builtin(unsigned rate) : rate_((float)rate) { reset(0); }
    const char *name() const override { return "builtin"; }
    unsigned active_voices() const override { unsigned n = 0; for (auto &v : v_) n += v.on; return n; }

    void reset(int mode) override
    {
        (void)mode;
        for (auto &v : v_) v.on = false;
        for (int c = 0; c < 16; c++) {
            Chan &ch = c_[c];
            ch = {};
            ch.vol = 100; ch.expr = 127; ch.pan = 64; ch.rpn_msb = ch.rpn_lsb = 127;
            ch.bend_range = 2.0f; ch.fine_raw = 8192; ch.drum = c == 9;
        }
    }
    void all_notes_off() override
    {
        for (auto &c : c_) c.sustain = false;
        for (auto &v : v_) if (v.on) release(v, false);
    }
    void short_msg(uint32_t m) override
    {
        unsigned st = m & 0xFF, c = st & 0xF, d1 = (m >> 8) & 0x7F, d2 = (m >> 16) & 0x7F;
        switch (st & 0xF0) {
        case 0x80: note_off(c, d1); break;
        case 0x90: if (d2) note_on(c, d1, d2); else note_off(c, d1); break;
        case 0xB0: control(c, d1, d2); break;
        case 0xC0: program(c, d1); break;
        case 0xE0: c_[c].bend = (int)((d2 << 7) | d1) - 8192; break;
        default: break;   /* aftertouch, system messages */
        }
    }
    void sysex(const uint8_t *d, uint32_t n) override
    {
        /* GS: use for rhythm part, F0 41 dev 42 12 40 1x 15 vv sum F7 */
        if (n >= 11 && d[1] == 0x41 && d[3] == 0x42 && d[4] == 0x12 && d[5] == 0x40 && (d[6] & 0xF0) == 0x10 && d[7] == 0x15) {
            unsigned x = d[6] & 0xF, c = x == 0 ? 9 : x <= 9 ? x - 1 : x;
            c_[c].drum = d[8] != 0;
            for (auto &v : v_) if (v.on && v.ch == c) v.on = false;
        }
    }
    void render(float *out, uint32_t frames) override
    {
        while (frames) {
            uint32_t n = frames < BLOCK ? frames : BLOCK;
            memset(out, 0, (size_t)n * 2 * sizeof(float));
            lfo_ += TWO_PI * 5.5f * (float)n / rate_;
            if (lfo_ > TWO_PI) lfo_ -= TWO_PI;
            for (auto &v : v_) if (v.on) voice_block(v, out, n);
            for (uint32_t i = 0; i < 2 * n; i++) {   /* soft knee above 0.75 */
                float x = out[i], a = fabsf(x);
                if (a > 0.75f) out[i] = copysignf(0.75f + 0.25f * tanhf((a - 0.75f) * 4.0f), x);
            }
            out += 2 * n;
            frames -= n;
        }
    }

private:
    float coef(float seconds) const { return seconds <= 0.0f ? 0.0f : expf(-1.0f / (seconds * rate_)); }
    uint32_t phase_inc(float hz) const { return (uint32_t)(int64_t)(hz / rate_ * 4294967296.0f); }

    void channel_gains(const Chan &c, float *l, float *r) const
    {
        float g = (c.vol / 127.0f) * (c.vol / 127.0f) * (c.expr / 127.0f) * (c.expr / 127.0f);
        float p = c.pan / 127.0f * (TWO_PI / 4.0f);
        *l = g * cosf(p) * 1.41421356f;
        *r = g * sinf(p) * 1.41421356f;
    }
    Voice *alloc()
    {
        Voice *best = nullptr;
        for (auto &v : v_) if (!v.on) return &v;
        for (auto &v : v_) if (v.stage == 2 && (!best || v.env < best->env)) best = &v;   /* quietest released */
        if (best) return best;
        for (auto &v : v_) if (!best || v.age < best->age) best = &v;                     /* oldest */
        return best;
    }
    void release(Voice &v, bool respect_sustain)
    {
        if (v.drum && !v.on) return;
        if (respect_sustain && c_[v.ch].sustain) { v.held = true; return; }
        v.released = true; v.held = false;
        if (!v.drum) v.stage = 2;
    }
    void note_on(unsigned c, unsigned note, unsigned vel)
    {
        Chan &ch = c_[c];
        float velg = (vel / 127.0f) * (vel / 127.0f);
        if (ch.drum) {
            const Drum &d = kit[note];
            if (note < 27 || note > 87) return;
            if (d.choke) for (auto &v : v_) if (v.on && v.drum && v.ch == c && kit[v.note].choke) v.dcoef = coef(0.01f);
            for (auto &v : v_) if (v.on && v.drum && v.ch == c && v.note == note) v.on = false;   /* re-strike */
            Voice &v = *alloc();
            v = {};
            v.on = true; v.drum = 1; v.ch = (uint8_t)c; v.note = (uint8_t)note; v.age = ++age_;
            v.env = 1.0f; v.stage = 1; v.dcoef = coef(d.decay); v.sus = 0.0f; v.vel = velg * 0.9f;
            v.freq = d.f0; v.f1 = d.f1; v.fcoef = expf(-(float)BLOCK / (d.sweep * rate_));
            v.tone = d.tone; v.noise = d.noise; v.hpa = 1.0f - d.bright; v.rng = 0x9E3779B9u ^ (note * 2654435761u) ^ age_;
            v.gain = 1.0f;
            start_gains(v);
            return;
        }
        for (auto &v : v_) if (v.on && !v.drum && v.ch == c && v.note == note && !v.released) { v.released = true; v.stage = 2; v.rcoef = coef(0.015f); }
        const Patch &p = patches[ch.prog];
        Voice &v = *alloc();
        v = {};
        v.on = true; v.ch = (uint8_t)c; v.note = (uint8_t)note; v.age = ++age_;
        v.vel = velg; v.gain = p.gain;
        v.atk_inc = 1.0f / (p.attack * rate_ + 1.0f);
        float scale = exp2f(((float)note - 60.0f) / 24.0f);   /* higher notes decay faster */
        v.dcoef = coef(p.sustain > 0.0f ? p.decay : p.decay / scale);
        v.sus = p.sustain; v.rcoef = coef(p.release);
        v.ratio = p.ratio;
        v.idx = p.index * (1.0f + 0.5f * velg) * (4294967296.0f / TWO_PI);
        v.icoef = p.itime > 0.0f ? coef(p.itime) : 1.0f;
        start_gains(v);
    }
    /* a new voice starts at the gain voice_block ramps to (bug: it started at the bare channel gain,
     * without velocity and the 0.25 headroom, so its first block ramped down from up to 4.4x: a click
     * whose size depended on where the render calls split, which hid drum onsets behind the previous
     * hit's tail) */
    void start_gains(Voice &v) const
    {
        channel_gains(c_[v.ch], &v.gl, &v.gr);
        float g = v.vel * v.gain * 0.25f;
        v.gl *= g; v.gr *= g;
    }
    void note_off(unsigned c, unsigned note)
    {
        for (auto &v : v_) if (v.on && !v.drum && v.ch == c && v.note == note && !v.released && !v.held) release(v, true);
    }
    void control(unsigned c, unsigned cc, unsigned val)
    {
        Chan &ch = c_[c];
        switch (cc) {
        case 0: ch.bank = (uint8_t)val; break;
        case 1: ch.mod = (uint8_t)val; break;
        case 6:   /* data entry MSB */
            if (ch.rpn_msb == 0 && ch.rpn_lsb == 0) ch.bend_range = (float)val + fmodf(ch.bend_range, 1.0f);
            else if (ch.rpn_msb == 0 && ch.rpn_lsb == 1) ch.fine_raw = (int)(val << 7) | (ch.fine_raw & 0x7F);
            else if (ch.rpn_msb == 0 && ch.rpn_lsb == 2) ch.coarse = (int)val - 64;
            break;
        case 38:  /* data entry LSB */
            if (ch.rpn_msb == 0 && ch.rpn_lsb == 0) ch.bend_range = floorf(ch.bend_range) + (float)val / 100.0f;
            else if (ch.rpn_msb == 0 && ch.rpn_lsb == 1) ch.fine_raw = (ch.fine_raw & ~0x7F) | (int)val;
            break;
        case 7: ch.vol = (uint8_t)val; break;
        case 10: ch.pan = (uint8_t)val; break;
        case 11: ch.expr = (uint8_t)val; break;
        case 64:
            ch.sustain = val >= 64;
            if (!ch.sustain) for (auto &v : v_) if (v.on && v.ch == c && v.held) release(v, false);
            break;
        case 98: case 99: ch.rpn_msb = ch.rpn_lsb = 127; break;   /* NRPN: data entry no longer goes to an RPN */
        case 100: ch.rpn_lsb = (uint8_t)val; break;
        case 101: ch.rpn_msb = (uint8_t)val; break;
        case 120: for (auto &v : v_) if (v.on && v.ch == c) v.on = false; break;   /* all sound off */
        case 121:   /* reset all controllers (RP-015) */
            ch.mod = 0; ch.expr = 127; ch.bend = 0; ch.rpn_msb = ch.rpn_lsb = 127;
            if (ch.sustain) { ch.sustain = false; for (auto &v : v_) if (v.on && v.ch == c && v.held) release(v, false); }
            break;
        case 123: case 124: case 125: case 126: case 127:   /* all notes off (and the mode messages that imply it) */
            for (auto &v : v_) if (v.on && !v.drum && v.ch == c && !v.released) release(v, true);
            break;
        default: break;
        }
    }
    void program(unsigned c, unsigned prog)
    {
        Chan &ch = c_[c];
        ch.prog = (uint8_t)prog;
        if (ch.bank == 120) ch.drum = true;            /* GM2 rhythm bank */
        else if (ch.bank == 121) ch.drum = false;      /* GM2 melodic bank */
    }

    void voice_block(Voice &v, float *out, uint32_t n)
    {
        const Chan &ch = c_[v.ch];
        float tl, tr;
        channel_gains(ch, &tl, &tr);
        float g = v.vel * v.gain * 0.25f;
        tl *= g; tr *= g;
        float gl = v.gl, gr = v.gr, dl = (tl - gl) / (float)n, dr = (tr - gr) / (float)n;
        if (v.drum) {
            v.inc = phase_inc(v.freq);
            v.freq = v.f1 + (v.freq - v.f1) * v.fcoef;
            uint32_t rng = v.rng;
            float env = v.env, lp = v.lp;
            for (uint32_t i = 0; i < n; i++) {
                rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
                float x = (float)(int32_t)rng * (1.0f / 2147483648.0f);
                lp += v.hpa * (x - lp);
                float s = (v.tone * sinu(v.ph) + v.noise * (x - lp)) * env;
                v.ph += v.inc;
                env *= v.dcoef;
                gl += dl; gr += dr;
                out[2 * i] += s * gl; out[2 * i + 1] += s * gr;
            }
            v.rng = rng; v.env = env; v.lp = lp;
            if (env < 1e-4f) v.on = false;
        } else {
            float semis = (float)v.note - 69.0f + (float)ch.bend / 8192.0f * ch.bend_range + (float)ch.coarse + ((float)ch.fine_raw - 8192.0f) / 8192.0f;
            if (ch.mod) semis += sinf(lfo_) * 0.5f * (float)ch.mod / 127.0f;
            float hz = 440.0f * exp2f(semis / 12.0f);
            v.inc = phase_inc(hz);
            v.minc = phase_inc(hz * v.ratio);
            float env = v.env, idx = v.idx;
            for (uint32_t i = 0; i < n; i++) {
                float m = sinu(v.mph) * idx;
                v.mph += v.minc;
                float s = sinu(v.ph + (uint32_t)(int64_t)m);
                v.ph += v.inc;
                if (v.stage == 0) { env += v.atk_inc; if (env >= 1.0f) { env = 1.0f; v.stage = 1; } }
                else if (v.stage == 1) env = v.sus + (env - v.sus) * v.dcoef;
                else env *= v.rcoef;
                idx *= v.icoef;
                s *= env;
                gl += dl; gr += dr;
                out[2 * i] += s * gl; out[2 * i + 1] += s * gr;
            }
            v.env = env; v.idx = idx;
            if (env < 1e-4f && (v.stage == 2 || (v.stage == 1 && v.sus == 0.0f))) v.on = false;
        }
        v.gl = tl; v.gr = tr;
    }

    float rate_, lfo_ = 0.0f;
    uint32_t age_ = 0;
    Chan c_[16];
    Voice v_[NV];
};

/* ---------------------------------------------------------------- FluidSynth (optional, dlopen) */
struct FluidApi {
    void *(*new_settings)();
    int (*setnum)(void *, const char *, double);
    int (*setint)(void *, const char *, int);
    void *(*new_synth)(void *);
    int (*sfload)(void *, const char *, int);
    int (*noteon)(void *, int, int, int);
    int (*noteoff)(void *, int, int);
    int (*cc)(void *, int, int, int);
    int (*program_change)(void *, int, int);
    int (*pitch_bend)(void *, int, int);
    int (*channel_pressure)(void *, int, int);
    int (*key_pressure)(void *, int, int, int);
    int (*sysex)(void *, const char *, int, char *, int *, int *, int);
    int (*system_reset)(void *);
    int (*all_notes_off)(void *, int);
    int (*all_sounds_off)(void *, int);
    int (*write_float)(void *, int, void *, int, int, void *, int, int);
    int (*get_active_voice_count)(void *);
    void (*delete_synth)(void *);
    void (*delete_settings)(void *);
};

class Fluid final : public Engine {
public:
    Fluid(const FluidApi &f, void *settings, void *synth) : f_(f), settings_(settings), synth_(synth) {}
    ~Fluid() override { f_.delete_synth(synth_); f_.delete_settings(settings_); }
    const char *name() const override { return "fluidsynth"; }
    /* unknown (an old libfluidsynth): assume something sounds, never skip synthesis */
    unsigned active_voices() const override { return f_.get_active_voice_count ? (unsigned)f_.get_active_voice_count(synth_) : 1; }
    void short_msg(uint32_t m) override
    {
        int st = m & 0xFF, c = st & 0xF, d1 = (m >> 8) & 0x7F, d2 = (m >> 16) & 0x7F;
        switch (st & 0xF0) {
        case 0x80: f_.noteoff(synth_, c, d1); break;
        case 0x90: if (d2) f_.noteon(synth_, c, d1, d2); else f_.noteoff(synth_, c, d1); break;
        case 0xA0: if (f_.key_pressure) f_.key_pressure(synth_, c, d1, d2); break;
        case 0xB0: f_.cc(synth_, c, d1, d2); break;
        case 0xC0: f_.program_change(synth_, c, d1); break;
        case 0xD0: f_.channel_pressure(synth_, c, d1); break;
        case 0xE0: f_.pitch_bend(synth_, c, (d2 << 7) | d1); break;
        default: break;
        }
    }
    void sysex(const uint8_t *d, uint32_t n) override
    {
        /* MIDI Tuning Standard messages make FluidSynth allocate tunings: not on the render thread */
        if (n > 4 && (d[1] == 0x7E || d[1] == 0x7F) && d[3] == 0x08) return;
        if (n > 2 && n <= (uint32_t)INT_MAX) f_.sysex(synth_, (const char *)d + 1, (int)(n - 2), nullptr, nullptr, nullptr, 0);
    }
    void reset(int mode) override
    {
        f_.all_sounds_off(synth_, -1);   /* a system reset only releases sounding voices */
        f_.system_reset(synth_);
        if (mode == 1) { static const uint8_t gs[] = { 0xF0, 0x41, 0x10, 0x42, 0x12, 0x40, 0x00, 0x7F, 0x00, 0x41, 0xF7 }; sysex(gs, sizeof gs); }
    }
    void all_notes_off() override
    {
        for (int c = 0; c < 16; c++) { f_.cc(synth_, c, 64, 0); f_.all_notes_off(synth_, c); }
    }
    void render(float *lr, uint32_t frames) override { f_.write_float(synth_, (int)frames, lr, 0, 2, lr, 1, 2); }

private:
    FluidApi f_;
    void *settings_, *synth_;
};

bool readable(const char *p) { return p && *p && access(p, R_OK) == 0; }

/* a General MIDI SoundFont installed on the host: TITANIA_SOUNDFONT, else the distributions' paths */
const char *find_soundfont()
{
    const char *env = getenv("TITANIA_SOUNDFONT");
    if (env && *env) return readable(env) ? env : nullptr;
    static const char *const paths[] = {
        "/usr/share/soundfonts/default.sf2", "/usr/share/soundfonts/FluidR3_GM.sf2", "/usr/share/soundfonts/FluidR3_GM.sf3",
        "/usr/share/sounds/sf2/default-GM.sf2", "/usr/share/sounds/sf2/FluidR3_GM.sf2", "/usr/share/sounds/sf3/default-GM.sf3",
        "/usr/share/sounds/sf3/MuseScore_General.sf3", "/usr/share/soundfonts/GeneralUser-GS.sf2", "/usr/share/sounds/sf2/TimGM6mb.sf2",
    };
    for (const char *p : paths) if (readable(p)) return p;
    return nullptr;
}

Engine *create_fluid(unsigned rate)
{
    const char *sf = find_soundfont();
    if (!sf) return nullptr;
    void *h = dlopen("libfluidsynth.so.3", RTLD_NOW | RTLD_LOCAL);
    if (!h) h = dlopen("libfluidsynth.so.2", RTLD_NOW | RTLD_LOCAL);
    if (!h) { TT_TRACE("midi: SoundFont %s, but libfluidsynth is not installed\n", sf); return nullptr; }
    FluidApi f = {};
    bool ok = true;
#define SYM(field, nm) do { *(void **)&f.field = dlsym(h, nm); if (!f.field) ok = false; } while (0)
    SYM(new_settings, "new_fluid_settings"); SYM(setnum, "fluid_settings_setnum"); SYM(setint, "fluid_settings_setint");
    SYM(new_synth, "new_fluid_synth"); SYM(sfload, "fluid_synth_sfload"); SYM(noteon, "fluid_synth_noteon");
    SYM(noteoff, "fluid_synth_noteoff"); SYM(cc, "fluid_synth_cc"); SYM(program_change, "fluid_synth_program_change");
    SYM(pitch_bend, "fluid_synth_pitch_bend"); SYM(channel_pressure, "fluid_synth_channel_pressure");
    SYM(sysex, "fluid_synth_sysex"); SYM(system_reset, "fluid_synth_system_reset"); SYM(all_notes_off, "fluid_synth_all_notes_off");
    SYM(all_sounds_off, "fluid_synth_all_sounds_off");
    SYM(write_float, "fluid_synth_write_float"); SYM(delete_synth, "delete_fluid_synth"); SYM(delete_settings, "delete_fluid_settings");
#undef SYM
    *(void **)&f.key_pressure = dlsym(h, "fluid_synth_key_pressure");
    /* Titania renders itself: no audio drivers (registering them probes ALSA/SDL and prints on stderr),
     * and the library's messages go to the debug log */
    if (auto reg = (int (*)(const char **))dlsym(h, "fluid_audio_driver_register")) { static const char *none[] = { nullptr }; reg(none); }
    if (auto setlog = (void *(*)(int, void (*)(int, const char *, void *), void *))dlsym(h, "fluid_set_log_function"))
        for (int level = 0; level <= 4; level++) setlog(level, [](int, const char *msg, void *) { TT_TRACE("midi: fluidsynth: %s\n", msg); }, nullptr);
    *(void **)&f.get_active_voice_count = dlsym(h, "fluid_synth_get_active_voice_count");
    if (!ok) { tt_log("midi: libfluidsynth lacks a needed function; using the builtin synthesiser\n"); dlclose(h); return nullptr; }
    void *s = f.new_settings();
    if (!s) { dlclose(h); return nullptr; }
    /* FluidSynth refuses rates above 96 kHz and would then render at its default 44.1 kHz into the
     * stream (bug: pitch and envelopes 4.35x off at 192 kHz): the builtin engine plays instead */
    if (rate > 96000 || f.setnum(s, "synth.sample-rate", (double)rate) != 0) {
        tt_log("midi: FluidSynth does not run at %u Hz; using the builtin synthesiser\n", rate);
        f.delete_settings(s);
        dlclose(h);
        return nullptr;
    }
    f.setnum(s, "synth.gain", 0.4);
    f.setint(s, "synth.cpu-cores", 1);        /* no worker threads: everything runs on the render thread */
    f.setint(s, "synth.threadsafe-api", 0);   /* one thread drives the synth */
    void *syn = f.new_synth(s);
    if (!syn || f.sfload(syn, sf, 1) < 0) {
        tt_log("midi: FluidSynth could not load %s; using the builtin synthesiser\n", sf);
        if (syn) f.delete_synth(syn);
        f.delete_settings(s);
        dlclose(h);   /* nothing of it stays referenced */
        return nullptr;
    }
    TT_TRACE("midi: FluidSynth with %s at %u Hz\n", sf, rate);
    Engine *e = new (std::nothrow) Fluid(f, s, syn);   /* the library stays loaded for the process */
    if (!e) {
        f.delete_synth(syn);
        f.delete_settings(s);
        dlclose(h);
    }
    return e;
}

} // namespace

Engine *create_engine(unsigned rate)
{
    static pthread_once_t tables_once = PTHREAD_ONCE_INIT;
    pthread_once(&tables_once, init_tables);
    static pthread_mutex_t create_mtx = PTHREAD_MUTEX_INITIALIZER;
    tt::ScopedLock lock(create_mtx);
    const char *want = getenv("TITANIA_MIDI_SYNTH");
    if (!want || strcmp(want, "builtin")) {
        if (Engine *e = create_fluid(rate)) return e;
        if (want && !strcmp(want, "fluidsynth")) tt_log("midi: TITANIA_MIDI_SYNTH=fluidsynth, but FluidSynth with a SoundFont is not available\n");
    }
    return new (std::nothrow) Builtin(rate);
}

} // namespace tt_midi
