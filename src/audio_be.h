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
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/host_clock.h"
#include "util/muldiv64.h"
#include <algorithm>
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

/* What is heard of a stream, one model for PipeWire and the mock of the tests:
 *  - The device plays everything the server got without a break: total_ counts the program's frames and the silence between them.
 *  - A program's frame has the index it was written with. A Run is frames with indexes and places in total_ that follow each other;
 *    a new one begins after silence and after a flush, which leaves indexes out: what is heard after a Reset is the index
 *    minus the index at the Reset, however much was heard by then.
 *  - gave(), server thread, every quantum: extends the last run or begins one; total_ - delay is what is heard now. It
 *    publishes the time, the index heard then, how long its run goes on, the silence behind it and the next run.
 *  - heard(), under the client's lock: the index at a time, by at most one quantum after the last gave(). Until the server took
 *    something after start() nothing moves.
 *  - Times are QueryPerformanceCounter's (100 ns); the server thread reads the kernel's clock for it, tt_host_boottime_100ns.
 *  - One sequence counter makes the values one set. The writer never waits; a reader it interrupts eight times keeps its last set. */
class StreamClock {
public:
    /* k frames of the program from `index` on, then silence up to n frames; the last of them is heard after `delay` frames */
    void gave(uint64_t index, uint32_t k, uint32_t n, uint64_t delay, uint64_t now)
    {
        Run *u = &runs_[last_ % RUNS];
        if (k) {
            if (u->at + u->n != total_ || u->index + u->n != index) { u = &runs_[++last_ % RUNS]; *u = { total_, index, 0 }; }
            u->n += k;
        }
        total_ += n;
        const int64_t at = (int64_t)(total_ - delay);
        const Run *next = nullptr;
        for (uint32_t i = last_; i && i + RUNS > last_ + 1 && (int64_t)u->at > at; u = &runs_[--i % RUNS]) next = u;
        Set v = { now, total_, u->index, 0, UINT64_MAX, 0, 0 };
        if (at >= (int64_t)u->at) { uint64_t in = std::min((uint64_t)at - u->at, u->n); v.index += in; v.left = u->n - in; }
        else if (u->n) next = u;   /* before the first frame */
        if (next) { v.gap = (uint64_t)((int64_t)next->at - at) - v.left; v.next = next->index; v.next_end = next->index + next->n; }
        publish(v);
    }
    /* recorded: `total` frames came in up to now */
    void got(uint64_t total, uint64_t now) { publish({ now, total, 0, 0, 0, 0, 0 }); }
    void start(uint64_t now) { __atomic_store_n(&start_, now, __ATOMIC_RELEASE); }
    uint64_t TT_NOSP heard(uint64_t now, uint32_t rate, uint32_t quantum)
    {
        const Set &v = read();
        uint64_t go = 0;
        uint32_t rem;
        if (now > v.time && v.time >= __atomic_load_n(&start_, __ATOMIC_ACQUIRE))
            go = std::min<uint64_t>(quantum, tt_div64_32(std::min<uint64_t>(now - v.time, 10000000) * rate, 10000000, &rem));
        if (go <= v.left) return v.index + go;
        go -= v.left;
        return go <= v.gap ? v.index + v.left : std::min(v.next + (go - v.gap), v.next_end);
    }
    /* how many frames the server had taken or recorded, and when */
    uint64_t total(uint64_t *time) { const Set &v = read(); *time = v.time; return v.total; }
    /* the same, 0 while the last quantum was before start() */
    uint64_t total_since_start(uint64_t *time) { uint64_t n = total(time); return *time >= __atomic_load_n(&start_, __ATOMIC_ACQUIRE) ? n : 0; }
private:
    static constexpr uint32_t RUNS = 32;   /* 200 ms of a Bluetooth device with a hole in each quantum of 7 ms */
    struct Run { uint64_t at, index, n; } runs_[RUNS] = {};
    uint32_t last_ = 0;
    uint64_t total_ = 0;
    struct Set { uint64_t time, total, index, left, gap, next, next_end; };
    static constexpr size_t WORDS = sizeof(Set) / 8;
    /* RT writer publishes seq_ + set_ on one 64B line; reader writes seen_ (and start_) on its own line. */
    alignas(64) uint32_t seq_ = 0;   /* odd while the server thread writes */
    alignas(8) uint64_t set_[WORDS] = {};
    alignas(64) Set seen_ = {};      /* the reader's */
    uint64_t start_ = 0;             /* written by client start(), read by client heard()/total_since_start() */
    void publish(const Set &v)
    {
        uint64_t w[WORDS];
        memcpy(w, &v, sizeof w);
        __atomic_store_n(&seq_, seq_ + 1, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        for (size_t i = 0; i < WORDS; i++) __atomic_store_n(&set_[i], w[i], __ATOMIC_RELAXED);
        __atomic_store_n(&seq_, seq_ + 1, __ATOMIC_RELEASE);
    }
    const Set & TT_NOSP read()
    {
        for (int tries = 0; tries < 8; tries++) {
            uint64_t w[WORDS];
            uint32_t s = __atomic_load_n(&seq_, __ATOMIC_ACQUIRE);
            for (size_t i = 0; i < WORDS; i++) w[i] = __atomic_load_n(&set_[i], __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (!(s & 1) && __atomic_load_n(&seq_, __ATOMIC_RELAXED) == s) { memcpy(&seen_, w, sizeof w); break; }
            __builtin_ia32_pause();
        }
        return seen_;
    }
};

/* a server stream: render streams take frames, capture streams give them */
struct Stream {
    bool invalidated_flag_ = false;                             /* atomic mirror of is_invalidated() for 0-spill fast checks */
    virtual ~Stream() {}
    virtual void set_active(bool on) = 0;
    virtual void flush() = 0;                                   /* drop what is queued */
    virtual uint32_t WINAPI writable() = 0;                     /* render: frames the server takes now (WINAPI for 0-spill ReleaseBuffer) */
    virtual void write(const void *data, uint32_t frames) = 0;
    virtual uint32_t read(void *data, uint32_t max_frames) = 0; /* capture: frames copied (holes come as silence) */
    virtual uint64_t WINAPI heard(uint64_t now) = 0;            /* render: how many of the frames written are heard at this QPC time (StreamClock; WINAPI for 0-spill Clock::GetPosition) */
    virtual uint64_t latency_frames() = 0;                      /* the device side's latency */
    virtual uint32_t quantum_frames() { return 0; }             /* the server's processing period, when it has one */
    virtual uint32_t WINAPI buffered_frames(uint32_t period) { return 3 * period; }   /* render: what is kept queued ahead of the device */
    virtual uint32_t queued_frames() const { return 0; }        /* render: frames currently queued in server ring */
    virtual uint32_t underrun_seq() const { return 0; }         /* bumped by RT callback when render underruns */
    virtual bool is_invalidated() const { return false; }       /* true after server disconnect or fatal stream error */
    virtual bool ready() const { return true; }                 /* false: opened without waiting, the server has not answered yet */
    virtual uint32_t wake_seq() const { return 0; }             /* sequence snapshot taken before releasing AudioClient lock */
    /* Wait until a server RT callback fires (returns 1), abs_mono expires (returns 0),
     * or wake()/invalidation interrupts the wait (returns -1). */
    virtual int wait_event(uint32_t &last_rt_seq, uint32_t expected_wseq, const struct timespec *abs_mono)
    { (void)last_rt_seq; (void)expected_wseq; (void)abs_mono; return 0; }
    virtual void WINAPI wake() {}                               /* unblock a waiter in wait_event() (WINAPI for 0-spill ReleaseBuffer) */
    virtual void close() {}                                     /* stop/join any backend worker thread before delete */
    virtual void rest(bool) {}                                  /* true: RT callbacks do not end wait_event(), nothing is to be done for them */
    virtual void now(struct timespec *t) const { clock_gettime(CLOCK_MONOTONIC, t); }   /* wait_event()'s clock (the test's mock has its own) */
    virtual uint64_t total_frames(uint64_t *time) = 0;          /* frames the server took (silence too) or recorded so far, and when it did that last; 0: not since the start */
    virtual uint64_t read_time() = 0;                           /* capture: when the last frame that read() gave was recorded (QPC) */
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
extern "C" bool tt_audio_exiting(void);
