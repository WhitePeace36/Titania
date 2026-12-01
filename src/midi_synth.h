/*
 * The software MIDI synthesiser behind winmm's "Microsoft GS Wavetable Synth" (src/winmm_midi.cpp).
 *
 * Two engines with one interface, chosen once per process:
 *   - FluidSynth with a General MIDI SoundFont, when one is installed on the host (libfluidsynth is
 *     loaded with dlopen and only when a SoundFont was found; TITANIA_SOUNDFONT names one);
 *   - a small builtin GM synthesiser (two-operator FM voices per instrument family, synthesised
 *     drum kit), so a program never gets silence or MMSYSERR_NODRIVER.
 * TITANIA_MIDI_SYNTH=builtin|fluidsynth forces one (fluidsynth falls back to builtin when it
 * cannot start).
 *
 * Threads: every method runs on the one render thread (events reach it through a lock-free
 * ring in winmm_midi.cpp); render() never allocates, locks or makes system calls.
 */
#pragma once
#include <stdint.h>

namespace tt_midi {

struct Engine {
    virtual ~Engine() {}
    virtual const char *name() const = 0;
    virtual void short_msg(uint32_t msg) = 0;                    /* status in the low byte, running status resolved */
    virtual void sysex(const uint8_t *data, uint32_t len) = 0;   /* a complete F0 ... F7 message (resets and master volume excluded) */
    virtual void reset(int mode) = 0;                            /* GM (0), GS (1) or XG (2) system reset: every channel to defaults */
    virtual void all_notes_off() = 0;                            /* midiOutReset: notes off, sustain off on every channel */
    virtual void render(float *lr, uint32_t frames) = 0;         /* writes interleaved stereo float */
    virtual unsigned active_voices() const = 0;
};

/* the engine for this process at this sample rate (never nullptr) */
Engine *create_engine(unsigned rate);

} // namespace tt_midi
