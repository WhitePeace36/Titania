/*
 * The sound-server boundary below WASAPI (src/audio.cpp). Two implementations: native PipeWire
 * (src/audio_pw.cpp, libpipewire loaded with dlopen) and PulseAudio's protocol (src/audio_pulse.cpp,
 * also served by pipewire-pulse). Everything above, MMDevAPI/WASAPI and the APIs built on it
 * (winmm, DirectSound, XAudio2), sees only this interface.
 *
 * Threads: backends call the be_* hooks from their own native threads (no TEB): the hooks never
 * call Windows-facing functions there. Stream methods are called from WASAPI's period threads.
 */
#pragma once
#include "titania.h"
#include <string>

namespace tt_audio_be {

enum SampleFmt { FMT_U8, FMT_S16, FMT_S24, FMT_S24_32, FMT_S32, FMT_F32 };
struct StreamFormat {
    SampleFmt fmt;
    unsigned channels, rate;
    DWORD mask;        /* Windows speaker bits, one per channel (0: the default layout) */
    unsigned block;    /* bytes per frame */
};
constexpr uint32_t VOL_NORM = 0x10000;   /* 100 % on the desktop's (cubic) volume scale */
struct Volume { unsigned channels; uint32_t v[32]; };
inline bool vol_equal(const Volume &a, const Volume &b, uint32_t tol = 0)
{
    if (a.channels != b.channels) return false;
    for (unsigned c = 0; c < a.channels; c++) if ((a.v[c] > b.v[c] ? a.v[c] - b.v[c] : b.v[c] - a.v[c]) > tol) return false;
    return true;
}

/* a server stream: render streams take frames, capture streams give them */
struct Stream {
    virtual ~Stream() {}
    virtual void set_active(bool on) = 0;
    virtual void flush() = 0;                                   /* drop what is queued */
    virtual uint32_t writable() = 0;                            /* render: frames the server takes now */
    virtual void write(const void *data, uint32_t frames) = 0;
    virtual uint32_t read(void *data, uint32_t max_frames) = 0; /* capture: frames copied (holes come as silence) */
    virtual uint64_t played_frames() = 0;                       /* render: frames heard so far (audible clock) */
    virtual uint64_t latency_frames() = 0;                      /* the device side's latency */
    virtual uint32_t quantum_frames() { return 0; }             /* the server's processing period, when it has one */
    virtual uint32_t buffered_frames(uint32_t period) { return 3 * period; }   /* render: what is kept queued ahead of the device */
};

struct Backend {
    const char *name;
    virtual ~Backend() {}
    virtual bool init() = 0;   /* connect and report the devices through the hooks; false: no server */
    virtual Stream *open(const std::string &device, int flow, bool follow_default, bool loopback, const StreamFormat &f,
                         uint32_t period_frames, const char *app) = 0;
    virtual void set_volume(const std::string &device, int flow, const Volume &v) = 0;
    virtual void set_mute(const std::string &device, int flow, bool mute) = 0;
};
Backend *make_pulse_backend();
Backend *make_pipewire_backend();   /* nullptr when built without PipeWire headers */

} // namespace tt_audio_be

/* hooks into audio.cpp (any thread; never TEB-touching) */
void be_device_update(int flow, const char *name, const char *desc, uint32_t index, unsigned rate, unsigned channels, DWORD mask,
                      const tt_audio_be::Volume *vol, bool mute);
void be_device_removed(int flow, uint32_t index);
void be_defaults(const char *sink, const char *source);   /* nullptr: unchanged */
DWORD be_default_mask(unsigned channels);
