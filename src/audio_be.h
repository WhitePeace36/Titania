/*
 * The sound-server boundary below WASAPI (src/audio.cpp), implemented by native PipeWire
 * (src/audio_pw.cpp, libpipewire loaded with dlopen). Titania is PipeWire only: no PulseAudio or
 * ALSA path. Everything above, MMDevAPI/WASAPI and the APIs built on it (winmm, DirectSound,
 * XAudio2), sees only this interface.
 *
 * Threads: backends call the be_* hooks from their own native threads (no TEB): the hooks never
 * call Windows-facing functions there. Stream methods are called from WASAPI's period threads.
 */
#pragma once
#include "titania.h"
#include <string>
#include <time.h>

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
    virtual uint32_t queued_frames() const { return 0; }        /* render: frames currently queued in server ring */
    virtual uint32_t underrun_seq() const { return 0; }         /* bumped by RT callback when render underruns */
    virtual bool is_invalidated() const { return false; }       /* true after server disconnect or fatal stream error */
    virtual bool ready() const { return true; }                 /* false: opened without waiting, the server has not answered yet */
    virtual uint32_t wake_seq() const { return 0; }             /* sequence snapshot taken before releasing AudioClient lock */
    /* Wait until a server RT callback fires (returns 1), abs_mono expires (returns 0),
     * or wake()/invalidation interrupts the wait (returns -1). */
    virtual int wait_event(uint32_t &last_rt_seq, uint32_t expected_wseq, const struct timespec *abs_mono)
    { (void)last_rt_seq; (void)expected_wseq; (void)abs_mono; return 0; }
    virtual void wake() {}                                      /* unblock a waiter in wait_event() */
    virtual void now(struct timespec *t) const { clock_gettime(CLOCK_MONOTONIC, t); }   /* wait_event()'s clock (the test's mock has its own) */
    virtual uint64_t rt_frames() const { return 0; }            /* cumulative frames processed by server RT callback */
};

struct Backend {
    const char *name;
    const char *fail = nullptr;   /* why init failed (for the one log line), nullptr: no server reachable */
    virtual ~Backend() {}
    virtual bool init() = 0;   /* connect and report the devices through the hooks; false: no server */
    virtual bool keeps_trying() const { return false; }         /* after a failed init: it looks for the server by itself */
    virtual bool ensure_connected() { return true; }            /* lazy bounded reconnect after server restart */
    virtual bool is_disconnected() const { return false; }      /* true while a connection that worked is dead */
    virtual bool online() const { return true; }                /* the devices reported now are the server's */
    virtual bool names_defaults() const { return true; }        /* the server says which device is the default (after a change: soon) */
    virtual uint32_t generation() const { return 0; }           /* bumped on each fatal disconnect */
    virtual bool simulate_disconnect() { return false; }        /* TITANIA_TEST_HOOKS=1 only: inject fatal core_error */
    /* wait: until the server has the stream (2 s at most), connecting first; else at once, see Stream::ready() */
    virtual Stream *open(const std::string &device, int flow, bool follow_default, bool loopback, const StreamFormat &f,
                         uint32_t period_frames, const char *app, bool low_latency, bool wait) = 0;
    virtual void set_volume(const std::string &device, int flow, const Volume &v) = 0;
    virtual void set_mute(const std::string &device, int flow, bool mute) = 0;
};
Backend *make_pipewire_backend();

} // namespace tt_audio_be

/* hooks into audio.cpp (any thread; never TEB-touching); mute: -1 unknown/unchanged, 0 unmuted, 1 muted */
void be_device_update(int flow, const char *name, const char *desc, uint32_t index, unsigned rate, unsigned channels, DWORD mask,
                      const tt_audio_be::Volume *vol, int mute);
void be_device_removed(int flow, uint32_t index);
void be_defaults(const char *sink, const char *source);   /* nullptr: unchanged */
DWORD be_default_mask(unsigned channels);
