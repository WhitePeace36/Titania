/*
 * winmm MIDI output: the "Microsoft GS Wavetable Synth" (device 0) and the MIDI mapper, as on
 * Windows since Vista, on Titania's software synthesiser (src/midi_synth.h) and WASAPI.
 *
 * Synthesiser: one per process, shared by every open handle; each handle tracks the notes and
 * sustain it has sounding, so closing, resetting, pausing or stopping one ends only its own notes
 * (controller and program state stays shared, as on one GS synth). The first open starts the
 * render thread, the last close stops it. midiOutShortMsg/LongMsg/SetVolume and the stream players
 * only append time-stamped events to a lock-free single-consumer ring (producers serialise on a
 * mutex among themselves); the render thread plays each event a fixed latency after its stamp, at
 * the exact frame (rendering in slices between events), on an event-driven shared-mode stream on
 * the default render endpoint. It queues only as much as the server needs (20 ms, more when the
 * server's quantum is larger) and starts at 50 ms latency, growing it if an event arrives late.
 * When nothing has sounded for 2 s the stream stops until the next event. SysEx GM/GS/XG
 * resets and master volume are handled here (at their frame), other SysEx goes to the engine.
 * midiOutSetVolume scales the output (left/right words, ramped over 5 ms while notes sound); the mapper reports 0xFFFFFFFF
 * until set, as Windows' does. A lost device is reopened on the new default endpoint.
 *
 * midiOutLongMsg is synchronous: the header is DONE (MOM_DONE) when the call returns.
 *
 * Streams (midiStream*): each stream handle has a player thread that walks the queued MIDIHDRs'
 * MIDIEVENTs in time (tempo/time division, PPQN or SMPTE), sends them to the synthesiser, posts
 * MOM_POSITIONCB for MEVT_F_CALLBACK events (dwOffset = the event's offset) and MOM_DONE per header;
 * events carry their due time, so the player's wake-up jitter does not reach the output.
 * The stream clock runs only while playing: a pause holds it (and ends the stream's notes, as
 * Wine's winmm does), midiStreamStop sets it to zero. A tempo of 0 is refused/ignored.
 * Streams open paused, as on Windows.
 *
 * Debug knobs: TITANIA_MIDI_SYNTH=builtin|fluidsynth, TITANIA_SOUNDFONT=path, TITANIA_MIDI_LATENCY_MS=n (fixed latency),
 * TITANIA_MIDI_DUMP=file.wav (writes what the synthesiser renders), TITANIA_MIDI_STATS=1 (render
 * callback times on stderr when the synthesiser stops).
 */
#include "titania.h"
#include "util/endian.h"
#include "com.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/fiber_tls.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/io_threads.h"
#include "util/unwind_lock.h"
#include "util/known_wait.h"
#include "util/retire_drain.h"
#include "util/unwind_undo.h"
extern "C" bool tt_audio_exiting(void);
#include "util/vm_known.h"
#include "util/plain_lock.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "mmcss.h"
#include "winmm_int.h"
#include "midi_synth.h"

HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);
#include <algorithm>
#include <alsa/asoundlib.h>
#include <atomic>
#include <deque>
#include <dlfcn.h>
#include <memory>
#include <new>
#include <optional>
#include <poll.h>
#include <string>
#include <unordered_set>
#include <vector>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

using namespace tt_wmm;

extern WINAPI uint64_t tt_monotonic_100ns_ms(void);

namespace {

#define TT_NOSP __attribute__((no_stack_protector))

typedef UINT MMRESULT;
constexpr MMRESULT MMSYSERR_NOERROR = 0, MMSYSERR_BADDEVICEID = 2, MMSYSERR_NOMEM = 7, MMSYSERR_INVALHANDLE = 5, MMSYSERR_NODRIVER = 6,
    MMSYSERR_NOTSUPPORTED = 8, MMSYSERR_INVALFLAG = 10, MMSYSERR_INVALPARAM = 11, MIDIERR_UNPREPARED = 64, MIDIERR_STILLPLAYING = 65, MIDIERR_NOTREADY = 67;
constexpr DWORD MHDR_DONE = 1, MHDR_PREPARED = 2, MHDR_INQUEUE = 4, MHDR_ISSTRM = 8;
constexpr UINT MIM_OPEN = 0x3C1, MIM_CLOSE = 0x3C2, MIM_DATA = 0x3C3, MIM_LONGDATA = 0x3C4;
constexpr UINT MOM_OPEN = 0x3C7, MOM_CLOSE = 0x3C8, MOM_DONE = 0x3C9, MOM_POSITIONCB = 0x3CA;
constexpr DWORD CALLBACK_NULL = 0, CALLBACK_TYPEMASK = 0x70000, CALLBACK_WINDOW = 0x10000, CALLBACK_THREAD = 0x20000, CALLBACK_FUNCTION = 0x30000,
    CALLBACK_EVENT = 0x50000;
constexpr UINT MIDI_MAPPER = 0xFFFFFFFF;
constexpr DWORD MEVT_F_LONG = 0x80000000, MEVT_F_CALLBACK = 0x40000000;
constexpr BYTE MEVT_SHORTMSG = 0x00, MEVT_TEMPO = 0x01, MEVT_LONGMSG = 0x80;
constexpr DWORD MIDIPROP_SET = 0x80000000, MIDIPROP_GET = 0x40000000, MIDIPROP_TIMEDIV = 1, MIDIPROP_TEMPO = 2;
constexpr UINT TIME_MS = 1, TIME_SMPTE = 8, TIME_MIDI = 0x10, TIME_TICKS = 0x20;

#pragma pack(push, 1)   /* mmsystem.h packs its structures to 1 byte */
struct MIDIHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags; MIDIHDR_ *lpNext; DWORD_PTR reserved; DWORD dwOffset; DWORD_PTR dwReserved[8]; };
struct MIDIOUTCAPSW_ { WORD wMid, wPid; UINT vDriverVersion; WCHAR szPname[32]; WORD wTechnology, wVoices, wNotes, wChannelMask; DWORD dwSupport; };
struct MIDIOUTCAPSA_ { WORD wMid, wPid; UINT vDriverVersion; char szPname[32]; WORD wTechnology, wVoices, wNotes, wChannelMask; DWORD dwSupport; };
struct MIDIINCAPSW_ { WORD wMid, wPid; UINT vDriverVersion; WCHAR szPname[32]; DWORD dwSupport; };
struct MIDIINCAPSA_ { WORD wMid, wPid; UINT vDriverVersion; char szPname[32]; DWORD dwSupport; };
struct MMTIME_ { UINT wType; union { DWORD ms, sample, cb, ticks; struct { BYTE hour, min, sec, frame, fps, dummy, pad[2]; } smpte; struct { DWORD songptrpos; } midi; } u; };
struct MIDIPROP_ { DWORD cbStruct, value; };
#pragma pack(pop)
constexpr UINT HDR_MIN = offsetof(MIDIHDR_, dwOffset);   /* the pre-stream MIDIHDR size Windows still accepts */
static_assert(sizeof(MIDIHDR_) == (sizeof(void *) == 8 ? 112 : 64));
static_assert(sizeof(MIDIINCAPSW_) == 76 && sizeof(MIDIINCAPSA_) == 44);

#define MIDI_API(F, dll, name) ({ static void *midi_slot_ = nullptr; (F)tt_cached_builtin(&midi_slot_, "" dll, "" name); })
using set_event_t = BOOL (WINAPI *)(HANDLE);
void *g_set_event_slot = nullptr;
static inline set_event_t cached_set_event()
{
    return (set_event_t)tt_cached_builtin(&g_set_event_slot, "kernel32", "SetEvent");
}
inline DWORD rd32(const BYTE *p) { return tt_rd32_le(p); }

constexpr const GUID &CLSID_MMDeviceEnumerator_ = tt_wasapi::CLSID_MMDeviceEnumerator;
constexpr const GUID &IID_IMMDeviceEnumerator_ = tt_wasapi::IID_IMMDeviceEnumerator;
constexpr const GUID &IID_IAudioClient_ = tt_wasapi::IID_IAudioClient;
constexpr const GUID &IID_IAudioClient3_ = tt_wasapi::IID_IAudioClient3;
constexpr const GUID &IID_IAudioRenderClient_ = tt_wasapi::IID_IAudioRenderClient;

/* ================================================================ event ring (many producers, one consumer) */
/* Each event carries the 100 ns time it was sent (or, from a stream player, the time it was due).
 * The render thread plays it a fixed latency after that time, at the exact frame, so onsets keep
 * the spacing they were sent with whatever the server's quantum (bug: events applied at the start
 * of whichever callback drained them, 21-43 ms onset jitter on PipeWire for a 37 ms pattern). */
enum : uint8_t { EV_SHORT = 1, EV_SYSEX = 2, EV_NOTES_OFF = 3, EV_VOLUME = 4, EV_RELEASE = 5, EV_SYSEX_BIG = 6 };   /* EV_RELEASE: a handle's notes (bitmap) and sustain */
constexpr uint32_t RING = 1u << 20, RING_SYSEX_MAX = (1u << 16), EV_HDR = 12;   /* inline ring events up to 64 KiB; larger SysEx passes via EV_SYSEX_BIG */
struct BigSysexNode { BigSysexNode *next; uint32_t len; uint8_t data[]; };

struct Synth {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* handle table and producers (never taken by the render thread) */
    pthread_mutex_t life = PTHREAD_MUTEX_INITIALIZER;   /* start/stop of the render thread */
    int users = 0;
    tt_midi::Engine *engine = nullptr;   /* created by the first render thread, kept for the process */
    unsigned rate = 0;
    alignas(64) std::atomic<uint32_t> w{0};
    alignas(64) uint32_t r = 0;   /* atomic + futex word (woken when producers wait on a full ring) */
    alignas(64) uint32_t ring_waiters = 0;
    alignas(64) uint8_t ring[RING];
    std::atomic<BigSysexNode *> big_retire{nullptr};   /* deferred free off RT render_thread */
    std::atomic<uint32_t> volume{0xFFFFFFFF};   /* midiOutSetVolume on the synth */
    uint32_t mapper_volume = 0xFFFFFFFF;        /* what midiOutGetVolume reports for the mapper */
    std::atomic<bool> idle{false};              /* the stream is stopped: producers wake the thread */
    /* render thread */
    HANDLE thread = nullptr, event = nullptr;
    std::atomic<bool> quit{false};
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    bool ready = false;
    pid_t stopper = 0;   /* life: the thread in synth_stop */
    HRESULT init_hr = S_OK;
};
Synth g;

static inline uint32_t ring_load_r(int mo) { return __atomic_load_n(&g.r, mo); }
static inline void ring_advance_r(uint32_t nr)
{
    __atomic_store_n(&g.r, nr, __ATOMIC_SEQ_CST);
    if (__builtin_expect(__atomic_load_n(&g.ring_waiters, __ATOMIC_SEQ_CST) != 0, 0))
        syscall(SYS_futex, &g.r, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}
static void drain_big_retire();
TT_RETIRE_DRAIN_HOOK(g_midi_big_drain_hook, drain_big_retire)
static void repush_big_retire(void *p)
{
    auto *list = static_cast<BigSysexNode *>(p);
    if (!list) return;
    BigSysexNode *tail = list;
    while (tail->next) tail = tail->next;
    BigSysexNode *head = g.big_retire.load(std::memory_order_relaxed);
    do { tail->next = head; }
    while (!g.big_retire.compare_exchange_weak(head, list, std::memory_order_release, std::memory_order_relaxed));
    tt_retire_drain_mark(&g_midi_big_drain_hook);
}
static void drain_big_retire()
{
    if (__builtin_expect(!g.big_retire.load(std::memory_order_acquire), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_midi_big_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_big_retire, /*at_end=*/true);
    BigSysexNode *p = nullptr;
    {
        tt::NoStop ns;
        p = g.big_retire.exchange(nullptr, std::memory_order_acq_rel);
        repush.held(p);
    }
    while (p) {
        BigSysexNode *cur = p;
        {
            tt::NoStop ns;
            p = cur->next;
            repush.held(p);
            cur->next = nullptr;
        }
        free(cur);
    }
    repush.end();
}
static inline void retire_big_sysex_rt(BigSysexNode *node)
{
    BigSysexNode *head = g.big_retire.load(std::memory_order_relaxed);
    do { node->next = head; } while (!g.big_retire.compare_exchange_weak(head, node, std::memory_order_release, std::memory_order_relaxed));
    tt_retire_drain_mark(&g_midi_big_drain_hook);
}

/* Non-blocking single-attempt append under g.lock; returns false if the ring is full. */
static inline void ring_wake_if_idle_locked()
{
    if (__builtin_expect(g.idle.load(std::memory_order_seq_cst) && g.event, 0)) {
        if (auto fn = (set_event_t)__atomic_load_n(&g_set_event_slot, __ATOMIC_ACQUIRE))
            fn(g.event);
    }
}
static inline __attribute__((always_inline)) bool ring_try_push_short_locked(DWORD msg, uint64_t when = 0)
{
    constexpr uint32_t need = EV_HDR + 4u;
    uint32_t w = g.w.load(std::memory_order_relaxed), r = ring_load_r(__ATOMIC_ACQUIRE);
    if (__builtin_expect(RING - (w - r) < need, 0)) return false;
    uint32_t head = ((uint32_t)EV_SHORT << 24) | 4u;
    uint64_t stamp = tt_monotonic_100ns_ms();
    if (when && when < stamp) stamp = when;
    uint32_t s_lo = (uint32_t)stamp, s_hi = (uint32_t)(stamp >> 32);
    memcpy(g.ring + (w & (RING - 1)), &head, 4);
    memcpy(g.ring + ((w + 4u) & (RING - 1)), &s_lo, 4);
    memcpy(g.ring + ((w + 8u) & (RING - 1)), &s_hi, 4);
    memcpy(g.ring + ((w + 12u) & (RING - 1)), &msg, 4);
    g.w.store(w + need, std::memory_order_seq_cst);
    ring_wake_if_idle_locked();
    return true;
}
bool ring_try_push_locked(uint8_t type, const void *data, uint32_t len, uint64_t when = 0)
{
    uint32_t need = EV_HDR + ((len + 3) & ~3u);
    uint32_t w = g.w.load(std::memory_order_relaxed), r = ring_load_r(__ATOMIC_ACQUIRE);
    if (RING - (w - r) < need) return false;
    uint32_t head = ((uint32_t)type << 24) | len;
    uint64_t stamp = tt_monotonic_100ns_ms();
    if (when && when < stamp) stamp = when;   /* a player's due time; never in the future */
    auto put = [&](uint32_t at, const void *src, uint32_t n) {
        uint32_t o = at & (RING - 1), first = n < RING - o ? n : RING - o;
        memcpy(g.ring + o, src, first);
        memcpy(g.ring, (const uint8_t *)src + first, n - first);
    };
    put(w, &head, 4);
    put(w + 4, &stamp, 8);
    if (len) put(w + EV_HDR, data, len);
    g.w.store(w + need, std::memory_order_seq_cst);
    ring_wake_if_idle_locked();
    return true;
}
/* Waits unlocked (zero mutexes held, tt_nosuspend == 0) for room in the ring until deadline_ts. */
bool ring_wait_room(uint32_t need, const struct timespec &deadline_ts)
{
    for (;;) {
        if (tt_process_only_exiter() || g.quit.load(std::memory_order_acquire)) return false;
        struct timespec now{};
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec > deadline_ts.tv_sec || (now.tv_sec == deadline_ts.tv_sec && now.tv_nsec >= deadline_ts.tv_nsec))
            return false;
        tt::UnwindUndo wait_undo(nullptr, [](void *p) {
            if (p) __atomic_fetch_sub(static_cast<uint32_t *>(p), 1, __ATOMIC_SEQ_CST);
        }, /*at_end=*/true);
        {
            tt::NoStop ns;
            __atomic_fetch_add(&g.ring_waiters, 1, __ATOMIC_SEQ_CST);
            wait_undo.held(&g.ring_waiters);
        }
        uint32_t cur_r = ring_load_r(__ATOMIC_SEQ_CST);
        uint32_t cur_w = g.w.load(std::memory_order_acquire);
        bool room = (RING - (cur_w - cur_r) >= need);
        if (!room && !g.quit.load(std::memory_order_acquire) && !tt_process_only_exiter())
            syscall(SYS_futex, &g.r, FUTEX_WAIT_BITSET_PRIVATE, cur_r, &deadline_ts, nullptr, FUTEX_BITSET_MATCH_ANY);
        {
            tt::NoStop ns;
            wait_undo.end();
            __atomic_fetch_sub(&g.ring_waiters, 1, __ATOMIC_SEQ_CST);
        }
        if (room) return true;
        uint32_t r2 = ring_load_r(__ATOMIC_ACQUIRE), w2 = g.w.load(std::memory_order_acquire);
        if (RING - (w2 - r2) >= need) return true;
    }
}
static inline struct timespec ring_deadline_30ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_nsec += 30000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
    return ts;
}
/* Appends one event without holding g.lock across any wait; false when full for 30 ms. */
bool ring_push_unlocked(uint8_t type, const void *data, uint32_t len, uint64_t when = 0, bool need_active = false)
{
    {
        tt::SysvScopedLock l(g.lock);
        if (need_active && (!g.users || !g.event)) return true;
        if (ring_try_push_locked(type, data, len, when)) return true;
    }
    uint32_t need = EV_HDR + ((len + 3) & ~3u);
    struct timespec dl = ring_deadline_30ms();
    for (;;) {
        if (!ring_wait_room(need, dl)) return false;
        tt::SysvScopedLock l(g.lock);
        if (need_active && (!g.users || !g.event)) return true;
        if (ring_try_push_locked(type, data, len, when)) return true;
    }
}

/* ================================================================ the render thread */
struct Stats { uint64_t calls = 0, total = 0, max = 0, frames = 0, synth_max = 0, synth_total = 0, late = 0; };

void apply_sysex(tt_midi::Engine *e, const uint8_t *d, uint32_t n, float *master)
{
    if (n >= 6 && d[1] == 0x7E && d[3] == 0x09) {   /* universal non-realtime: GM system on/off, GM2 on */
        if (d[4] == 0x01 || d[4] == 0x03) { e->reset(0); *master = 1.0f; }
        return;
    }
    if (n >= 8 && d[1] == 0x7F && d[3] == 0x04 && d[4] == 0x01) {   /* universal realtime: master volume */
        *master = (float)((d[6] << 7) | d[5]) / 16383.0f;
        return;
    }
    if (n >= 11 && d[1] == 0x41 && d[3] == 0x42 && d[4] == 0x12 && d[5] == 0x40 && d[6] == 0x00) {   /* GS system parameters */
        if (d[7] == 0x7F) { e->reset(1); *master = 1.0f; return; }            /* GS reset */
        if (d[7] == 0x04) { *master = (float)d[8] / 127.0f; return; }         /* GS master volume */
    }
    if (n >= 9 && d[1] == 0x43 && (d[2] & 0xF0) == 0x10 && d[3] == 0x4C && d[4] == 0 && d[5] == 0 && d[6] == 0x7E) { e->reset(2); *master = 1.0f; return; }   /* XG on */
    e->sysex(d, n);
}

void ring_get(uint32_t at, void *dst, uint32_t n)
{
    uint32_t o = at & (RING - 1), first = n < RING - o ? n : RING - o;
    memcpy(dst, g.ring + o, first);
    memcpy((uint8_t *)dst + first, g.ring, n - first);
}
void drain_ring_big_sysex()
{
    uint32_t dr = ring_load_r(__ATOMIC_RELAXED), dw = g.w.load(std::memory_order_acquire);
    while (dr != dw) {
        uint32_t head; ring_get(dr, &head, 4);
        uint8_t etype = (uint8_t)(head >> 24);
        uint32_t elen = head & 0xFFFFFFu;
        if (etype == EV_SYSEX_BIG && elen == sizeof(BigSysexNode *)) {
            BigSysexNode *node = nullptr; ring_get(dr + EV_HDR, &node, sizeof node); free(node);
        }
        dr += EV_HDR + ((elen + 3) & ~3u);
    }
    ring_advance_r(dw);
    drain_big_retire();
}

/* the session's clock: frame f of the stream belongs to the 100 ns time t0 + f / rate. The server
 * takes data in bursts of a quantum, so single measurements of its consumption are noisy by up to
 * one quantum (21 ms on PipeWire): only their long average (ema) steers the clock, and it moves at
 * most 2 ms per second, so events keep the spacing they were sent with (0.2 % at worst while it
 * settles) while device/QPC drift is followed. A stall (more than 250 ms off) snaps it. */
struct Clock {
    bool valid = false;
    double t0 = 0, ema = 0, fast = 0;   /* fast: a quick average that knows how far a jump has to go */
    uint64_t last = 0;
    /* snap: the smoothed error (frames) beyond which the clock jumps instead of steering, above the
     * server's burst noise (the fill grows past its quantum). An underrun or a short stall leaves the
     * server behind by the lost time for good: steering at 2 ms/s, 150 ms lost took 75 s to leave the
     * latency (bug: events played up to the lost time late for that long) */
    void update(uint64_t now, uint64_t consumed, unsigned rate, double snap)
    {
        double err = valid ? ((double)now - t0) * rate / 1e7 - (double)consumed : 0;   /* frames ahead of the server */
        double stall = rate * 0.25;   /* (not -rate: unsigned) */
        if (!valid || err > stall || err < -stall) {
            t0 = (double)now - (double)consumed * 1e7 / rate; ema = fast = 0; last = now; valid = true;
            return;
        }
        ema += (err - ema) * 0.02;
        fast += (err - fast) * 0.25;
        double max_step = (double)(now - last) * 0.002, band = rate / 1000.0;   /* 2 ms/s, 1 ms */
        last = now;
        if (ema > snap || ema < -snap) {   /* moved for good: jump by the quick average, steer the rest */
            t0 += fast * 1e7 / rate;
            ema = fast = 0;   /* both averages restart from the new clock (review 89 F1: a stale ema made 79 small jumps in ~1 s) */
        } else if (ema > band || ema < -band) {
            double step = ema * 1e7 / rate;   /* 100 ns */
            if (step > max_step) step = max_step;
            if (step < -max_step) step = -max_step;
            t0 += step;
            ema -= step * rate / 1e7;
        }
    }
    double frame_of(uint64_t stamp, unsigned rate) const { return ((double)stamp - t0) * rate / 1e7; }
};

struct Session {
    IAudioClient3_ *client = nullptr;
    IAudioRenderClient_ *render = nullptr;
    UINT32 bufsize = 0;
};
void close_session(Session &ss)
{
    if (ss.render) ss.render->Release();
    if (ss.client) { ss.client->Stop(); ss.client->Release(); }
    ss = Session();
}
HRESULT open_session(Session &ss, bool first)
{
    IMMDeviceEnumerator_ *en = nullptr;
    IMMDevice_ *dev = nullptr;
    HRESULT hr = tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
    if (hr == S_OK) hr = en->GetDefaultAudioEndpoint(0 /* eRender */, 0 /* eConsole */, &dev);
    if (hr == S_OK) hr = dev->Activate(IID_IAudioClient3_, 1, nullptr, (void **)&ss.client);
    if (hr == S_OK && first && !g.engine) {
        WAVEFORMATEX_ *mix = nullptr;
        g.rate = ss.client->GetMixFormat(&mix) == S_OK && mix ? mix->nSamplesPerSec : 48000;
        if (mix) tt_CoTaskMemFree(mix);
        g.engine = tt_midi::create_engine(g.rate);   /* a SoundFont loads here: before the thread is realtime */
        TT_TRACE("midi: %s synthesiser at %u Hz\n", g.engine->name(), g.rate);
    }
    WAVEFORMATEX_ fmt = { 3 /* IEEE float */, 2, g.rate, g.rate * 8, 8, 32, 0 };
    if (hr == S_OK) {
        /* a roomy buffer that the thread fills only as far as the server needs (see fill) */
        hr = ss.client->Initialize(0, 0x80040000u /* AUTOCONVERTPCM | EVENTCALLBACK */, 1500000 /* 150 ms */, 0, &fmt, nullptr);
    }
    if (hr == S_OK) hr = ss.client->SetEventHandle(g.event);
    if (hr == S_OK) tt_audio_client_rests(ss.client);
    if (hr == S_OK) hr = ss.client->GetBufferSize(&ss.bufsize);
    if (hr == S_OK) hr = ss.client->GetService(IID_IAudioRenderClient_, (void **)&ss.render);
    if (dev) dev->Release();
    if (en) en->Release();
    if (hr != S_OK) close_session(ss);
    return hr;
}

DWORD WINAPI render_thread(void *)
{
    MIDI_API(HRESULT (WINAPI *)(void *, DWORD), "ole32", "CoInitializeEx")(nullptr, 0);
    Session ss;
    HRESULT hr = open_session(ss, true);
    if (hr == S_OK) {
        g.engine->reset(0);
        /* render away what an engine still fades out from the previous session (FluidSynth ramps
         * killed voices down instead of cutting them) */
        static float discard[2 * 512];
        for (unsigned done = 0; done < g.rate / 20; done += 512) g.engine->render(discard, 512);
    }
    drain_ring_big_sysex();   /* nothing from an earlier session (even if open_session failed) */
    /* realtime only after the SoundFont load, and before midiOutOpen returns: the scheduling broker
     * (a D-Bus round trip) and the dump file run before midiOutOpen returns, so the notes an
     * application sends right after the open do not wait behind them */
    void *mmcss = hr == S_OK ? tt_mmcss_begin("Pro Audio") : nullptr;
    int dump = -1;
    if (const char *path = hr == S_OK ? getenv("TITANIA_MIDI_DUMP") : nullptr) {
        do { dump = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644); } while (dump < 0 && errno == EINTR);
        if (dump >= 0) {   /* a WAV header with open-ended sizes: float stereo at the stream's rate */
            uint8_t h[44] = { 'R', 'I', 'F', 'F', 0xFF, 0xFF, 0xFF, 0xFF, 'W', 'A', 'V', 'E', 'f', 'm', 't', ' ', 16, 0, 0, 0, 3, 0, 2, 0 };
            memcpy(h + 24, &g.rate, 4);
            uint32_t avg = g.rate * 8; memcpy(h + 28, &avg, 4);
            h[32] = 8; h[34] = 32;
            memcpy(h + 36, "data\xFF\xFF\xFF\xFF", 8);
            if (!tt_write_all_fd(dump, h, 44)) { close(dump); dump = -1; }
        }
    }
    uint32_t vol_cur = g.volume.load();   /* midiOutSetVolume: from here on its events, applied at their frames */
    {
        tt::SysvScopedLock l(g.life);
        g.init_hr = hr;
        g.ready = true;
    }
    pthread_cond_broadcast(&g.cv);
    if (hr != S_OK) return 1;
    /* the dump is a timeline of what is heard: time the server did not take (a stall, an underrun, a
     * process that was not scheduled, a stopped idle stream) is written as silence, so dump frame n is
     * heard n / rate after the session's first block. The server's lag behind the wall clock is
     * measured on its own here (smoothed over its quanta), not taken from the event clock, so the
     * dump also shows when that clock plays events late (bug: lost time was missing, and tests that
     * compare the dump with the times they sent events at failed after any process stall) */
    auto dump_gap = [&](double frames) {
        static const float zero[2 * 512] = {};
        if (frames > g.rate * 60.0) frames = g.rate * 60.0;   /* a long idle stop: at most a minute (a debug file) */
        for (uint64_t left = frames > 0 ? (uint64_t)frames : 0; left && dump >= 0;) {
            uint32_t k = left < 512 ? (uint32_t)left : 512;
            if (!tt_write_all_fd(dump, zero, (size_t)k * 8)) { close(dump); dump = -1; }
            left -= k;
        }
    };
    struct { bool valid = false; double first = 0, lag = 0, inserted = 0; } aud;
    auto dump_track = [&](uint64_t now, uint64_t consumed, bool active) {
        if (dump < 0) return;
        if (!aud.valid) { aud.first = (double)now - (double)consumed * 1e7 / g.rate; aud.lag = aud.inserted = 0; aud.valid = true; return; }
        double raw = ((double)now - aud.first) * g.rate / 1e7 - (double)consumed;   /* wall-clock frames the server did not take */
        bool stall = raw - aud.inserted > g.rate * 0.25;
        if (stall) aud.lag = raw;   /* a stall: at once */
        else aud.lag += (raw - aud.lag) * 0.05;
        /* Defer non-stall EMA lag while voices sound so earlier silence jitter never splices zero
         * frames through the middle of an active hit; flush once voices finish or on a real stall. */
        if (aud.lag - aud.inserted > g.rate / 100 && (!active || stall)) {
            dump_gap(aud.lag - aud.inserted);
            aud.inserted = aud.lag;
        }
    };
    const bool stats_on = tt_debug || getenv("TITANIA_MIDI_STATS");   /* else no clock is read and nothing counted for the line at the end */
    Stats st;
    std::unique_ptr<uint8_t[]> scratch(new (std::nothrow) uint8_t[RING_SYSEX_MAX]);
    float master = 1.0f;
    tt_midi::Engine *e = g.engine;
    const unsigned rate = g.rate;
    /* fill: how far ahead the thread keeps the stream queued. It starts at 20 ms and grows by 5 ms
     * whenever the server drained it completely (a server quantum larger than that: PipeWire's
     * min-quantum 1024 is 21 ms), so it settles just above what the server takes at once.
     * lat: the fixed latency from an event's time to its frame, the fill plus 20 ms of slack for
     * the clock's quantum noise. */
    UINT32 fill = rate / 50;
    int64_t lat = fill + rate * 3 / 100;   /* 50 ms to start with: PipeWire at 1024 frames settles near it */
    const char *fixed_lat = getenv("TITANIA_MIDI_LATENCY_MS");
    if (fixed_lat) lat = (int64_t)atoi(fixed_lat) * rate / 1000;
    uint64_t written = 0, idle_since = 0, quiet_since = 0, noroom_since = 0, last_discard = 0;
    bool reopen_logged = false;
    /* the block being rendered (in_block): output, frames rendered, start of the current gain segment */
    float *out = nullptr;
    uint32_t pos = 0, seg = 0;
    bool in_block = false;
    /* the output gain (midiOutSetVolume x master volume). midiOutSetVolume ramps over 5 ms from its
     * own frame while voices sound (no zipper noise on fades) and steps when nothing sounds; a master
     * volume SysEx steps at its frame. (bug: the ramp ran from the volume event to the end of the
     * render block, so notes sent right after midiOutSetVolume(0) still sounded at up to the old
     * level; the tests only passed when the render thread happened to read the new volume first) */
    struct { float l = 1, r = 1, dl = 0, dr = 0, tl = 1, tr = 1; uint32_t left = 0; } gv;
    auto set_gain = [&](bool ramp) {
        gv.tl = (float)(vol_cur & 0xFFFF) / 65535.0f * master; gv.tr = (float)(vol_cur >> 16) / 65535.0f * master;
        if (ramp && (gv.tl != gv.l || gv.tr != gv.r)) {
            gv.left = rate / 200;
            gv.dl = (gv.tl - gv.l) / gv.left; gv.dr = (gv.tr - gv.r) / gv.left;
        } else { gv.l = gv.tl; gv.r = gv.tr; gv.left = 0; }
    };
    set_gain(false);
    auto gain = [&](uint32_t from, uint32_t to) {
        if (!gv.left && gv.l == 1.0f && gv.r == 1.0f) return;
        for (uint32_t i = from; i < to; i++) {
            if (gv.left) { gv.l += gv.dl; gv.r += gv.dr; if (!--gv.left) { gv.l = gv.tl; gv.r = gv.tr; } }
            out[2 * i] *= gv.l; out[2 * i + 1] *= gv.r;
        }
    };
    auto apply_event = [&](uint8_t type, uint32_t r, uint32_t len) {
        switch (type) {
        case EV_SHORT: { uint32_t m; ring_get(r + EV_HDR, &m, 4); e->short_msg(m); break; }
        case EV_SYSEX: {
            if (scratch && len <= RING_SYSEX_MAX) {
                ring_get(r + EV_HDR, scratch.get(), len);
                float before = master;
                apply_sysex(e, scratch.get(), len, &master);
                if (master != before) {
                    if (in_block) { gain(seg, pos); seg = pos; }
                    set_gain(false);
                }
            }
            break;
        }
        case EV_SYSEX_BIG: {
            BigSysexNode *node = nullptr;
            ring_get(r + EV_HDR, &node, sizeof node);
            if (node) {
                float before = master;
                apply_sysex(e, node->data, node->len, &master);
                retire_big_sysex_rt(node);
                if (master != before) {
                    if (in_block) { gain(seg, pos); seg = pos; }
                    set_gain(false);
                }
            }
            break;
        }
        case EV_NOTES_OFF: e->all_notes_off(); break;
        case EV_VOLUME:
            if (in_block) { gain(seg, pos); seg = pos; }
            ring_get(r + EV_HDR, &vol_cur, 4);
            set_gain(in_block && e->active_voices());
            break;
        case EV_RELEASE: {
            uint8_t bits[16 * 16 + 2];
            ring_get(r + EV_HDR, bits, sizeof bits);
            for (unsigned c = 0; c < 16; c++) {
                for (unsigned n = 0; n < 128; n++) if (bits[c * 16 + (n >> 3)] & (1 << (n & 7))) e->short_msg(0x80 | c | n << 8);
                if ((bits[256] | bits[257] << 8) & (1 << c)) e->short_msg(0xB0 | c | 64 << 8);
            }
            break;
        }
        }
    };
    Clock clk;
    /* the server takes nothing (stalled, suspended, device lost): events still become due. Apply
     * those and render the elapsed time into a block that is thrown away, so the ring drains,
     * producers never wait and the music is where it would have been when the server returns
     * (bug: the ring filled and every midiOutShortMsg then waited a second) */
    static float discard[2 * 512];
    auto discard_due = [&](uint64_t now) {
        uint32_t r = ring_load_r(__ATOMIC_RELAXED), w = g.w.load(std::memory_order_acquire);
        uint64_t lat100 = (uint64_t)lat * 10000000 / rate;
        while (r != w) {
            uint32_t head; uint64_t stamp;
            ring_get(r, &head, 4);
            ring_get(r + 4, &stamp, 8);
            if (stamp + lat100 > now) break;
            uint32_t len = head & 0xFFFFFF;
            apply_event(head >> 24, r, len);
            r += EV_HDR + ((len + 3) & ~3u);
        }
        ring_advance_r(r);
        uint64_t frames = last_discard ? (now - last_discard) * rate / 10000000 : 0;
        if (frames > rate) frames = rate;
        for (uint64_t done = 0; done < frames; done += 512) e->render(discard, 512);
        last_discard = now;
    };
    double last_target = 0;
    auto wait = MIDI_API(DWORD (WINAPI *)(HANDLE, DWORD), "kernel32", "WaitForSingleObject");
    tt_own_thread own;
    ss.client->Start();
    while (!g.quit.load(std::memory_order_acquire) && !tt_audio_exiting()) {
        if (g.idle.load(std::memory_order_acquire)) {   /* stopped: wait for an event, then start again on a fresh clock */
            wait(g.event, 0xFFFFFFFF);
            if (g.quit.load()) break;
            if (ring_load_r(__ATOMIC_RELAXED) == g.w.load(std::memory_order_seq_cst)) continue;
            g.idle.store(false, std::memory_order_release);
            clk.valid = false;
            ss.client->Start();
            dump_gap(((double)tt_monotonic_100ns() - (double)idle_since) * rate / 1e7);   /* idle_since: when it went silent (may be ahead: none) */
            aud.valid = false;
            idle_since = 0;
        } else wait(g.event, 20);
        uint64_t t0 = tt_monotonic_100ns();
        UINT32 pad = 0;
        hr = ss.client->GetCurrentPadding(&pad);
        BYTE *buf = nullptr;
        if (hr == S_OK && !pad && written && fill + rate / 200 <= ss.bufsize) {   /* drained: queue more */
            fill += rate / 200;
            if (!fixed_lat && lat < (int64_t)(fill + rate / 50)) lat = fill + rate / 50;
        }
        UINT32 room = hr == S_OK && fill > pad ? fill - pad : 0;
        if (hr == S_OK && room) hr = ss.render->GetBuffer(room, &buf);
        if (hr != S_OK) {   /* the device went away (AUDCLNT_E_DEVICE_INVALIDATED, ...): reopen on the new default */
            close_session(ss);
            while (!g.quit.load() && !tt_audio_exiting() && open_session(ss, false) != S_OK) {
                if (!reopen_logged) { tt_log("midi: the audio device went away; reopening (%u Hz)\n", rate); reopen_logged = true; }
                discard_due(tt_monotonic_100ns());
                wait(g.event, 200);
            }
            reopen_logged = false;
            if (g.quit.load() || tt_audio_exiting()) break;
            clk.valid = false;
            ss.client->Start();
            continue;
        }
        if (!room) {
            if (!noroom_since) noroom_since = t0;
            else if (t0 - noroom_since > 1000000) discard_due(t0);   /* 100 ms without room: the server stalls */
            continue;
        }
        noroom_since = 0; last_discard = t0;
        clk.update(t0, written - pad, rate, fill + rate / 200.0);
        dump_track(t0, written - pad, e->active_voices() != 0);
        out = (float *)buf;
        pos = 0; seg = 0; in_block = true;
        bool any = false;
        uint64_t s0 = stats_on ? tt_monotonic_100ns() : 0;
        uint32_t r = ring_load_r(__ATOMIC_RELAXED), w = g.w.load(std::memory_order_acquire);
        while (r != w) {
            uint32_t head; uint64_t stamp;
            ring_get(r, &head, 4);
            ring_get(r + 4, &stamp, 8);
            double target = clk.frame_of(stamp, rate) + (double)lat;
            if (target < last_target) target = last_target;   /* never reorder */
            double off = target - (double)written;
            if (off >= room) break;   /* a later block */
            if (off < 0) {   /* late: play it now */
                /* a little late: the server's bursts need more slack, keep more from here on (at most
                 * 200 ms). Much later (an application stalling in a stream callback, a server outage)
                 * is no reason to delay everything after it (bug: the latency grew by the whole
                 * lateness, without a bound) */
                if (off < -1) { if (stats_on) st.late++; if (!fixed_lat && -off < rate / 20) lat = std::min<int64_t>(lat + (int64_t)(-off) + rate / 1000, rate / 5); }
                off = 0;
            }
            last_target = target;
            uint32_t at = (uint32_t)off;
            if (at > pos) { e->render(out + 2 * pos, at - pos); pos = at; }
            uint32_t len = head & 0xFFFFFF;
            apply_event(head >> 24, r, len);
            any = true;
            r += EV_HDR + ((len + 3) & ~3u);
        }
        ring_advance_r(r);
        in_block = false;
        /* nothing sounding: skip synthesis, but only after 2 s, so reverb and chorus tails ring out */
        bool quiet = !any && !e->active_voices();
        if (!quiet) quiet_since = 0; else if (!quiet_since) quiet_since = t0;
        bool silent = quiet && pos == 0 && t0 - quiet_since > 20000000;
        if (!silent) { if (room > pos) e->render(out + 2 * pos, room - pos); }
        uint64_t sdt = stats_on ? tt_monotonic_100ns() - s0 : 0;
        if (!silent) gain(seg, room);
        else set_gain(false);
        if (__builtin_expect(stats_on, 0)) {
            uint64_t dt = tt_monotonic_100ns() - t0;   /* the dump (a debug aid) is not counted */
            st.calls++; st.total += dt; st.frames += room; st.synth_total += sdt;
            if (dt > st.max) st.max = dt;
            if (sdt > st.synth_max) st.synth_max = sdt;
        }
        if (dump >= 0) {
            if (silent) memset(out, 0, (size_t)room * 8);
            if (!tt_write_all_fd(dump, out, (size_t)room * 8)) { close(dump); dump = -1; }
        }
        ss.render->ReleaseBuffer(room, silent && dump < 0 ? 2 /* AUDCLNT_BUFFERFLAGS_SILENT */ : 0);
        written += room;
        /* nothing sounding for 2 s: stop the stream and sleep until the next event */
        if (silent) {
            if (!idle_since) idle_since = t0;
            else if (t0 - idle_since > 20000000) {
                g.idle.store(true, std::memory_order_seq_cst);
                if (ring_load_r(__ATOMIC_RELAXED) != g.w.load(std::memory_order_seq_cst)) g.idle.store(false, std::memory_order_relaxed);   /* an event raced in */
                else { ss.client->Stop(); idle_since = t0 + (uint64_t)pad * 10000000 / rate; }   /* silent from here (dump_gap) */
            }
        } else idle_since = 0;
    }
    close_session(ss);
    if (dump >= 0) close(dump);
    if (__builtin_expect(stats_on, 0))
        tt_log("midi: %s synthesiser: %llu render callbacks, %llu frames, average %.1f us, max %.1f us (synthesis average %.1f us, max %.1f us); latency %.1f ms, %llu late events\n",
               e->name(), (unsigned long long)st.calls, (unsigned long long)st.frames, st.calls ? st.total / 10.0 / st.calls : 0.0, st.max / 10.0,
               st.calls ? st.synth_total / 10.0 / st.calls : 0.0, st.synth_max / 10.0, 1000.0 * lat / rate, (unsigned long long)st.late);
    tt_mmcss_end(mmcss);
    return 0;
}

/* ends the render thread; g.life is held, but not while it waits. Everything stays in place until the thread is over: when the program
 * ends the calling thread in here, the next one does it again (bug: every later midiOutOpen and midiOutClose hung) */
void synth_stop()
{
    g.stopper = tt_current()->tid;
    g.quit = true;
    if (__atomic_load_n(&g.ring_waiters, __ATOMIC_SEQ_CST) != 0)
        syscall(SYS_futex, &g.r, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
    HANDLE th = g.thread, ev = g.event;
    pthread_mutex_unlock(&g.life);
    if (ev) { if (auto fn = cached_set_event()) fn(ev); }
    bool exiting = tt_process_only_exiter();
    if (th && !exiting) MIDI_API(DWORD (WINAPI *)(HANDLE, DWORD), "kernel32", "WaitForSingleObject")(th, 0xFFFFFFFF);   /* no timeout: never free under it */
    pthread_mutex_lock(&g.life);
    {
        tt::SysvScopedLock gl(g.lock);
        g.event = nullptr;
        if (!exiting && g.users == 0) drain_ring_big_sysex();
    }
    g.thread = nullptr;
    g.ready = false;
    g.stopper = 0;
    pthread_cond_broadcast(&g.cv);
    pthread_mutex_unlock(&g.life);
    if (!exiting) {
        auto close_h = MIDI_API(BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle");
        if (th) close_h(th);
        if (ev) close_h(ev);
    }
    pthread_mutex_lock(&g.life);
}
/* g.life held: until no thread is in synth_stop */
void synth_settle()
{
    while (g.stopper) {
        if (tt_process_only_exiter()) { g.stopper = 0; break; }
        if (tt_thread_tid_stopped(g.stopper, false)) synth_stop();
        else tt_cond_wait_look(&g.cv, &g.life);
    }
}
/* every opener waits for the render thread's start and gets its result (bug: a second opener
 * returned while the first was still starting the thread, and kept a handle after a failed start) */
MMRESULT synth_acquire()
{
    tt::UnwindUndo first_u(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock pl(g.life);
        if (!g.thread && !g.ready) {
            g.init_hr = E_FAIL;
            g.ready = true;
            pthread_cond_broadcast(&g.cv);
        }
        tt::PlainLock gl(g.lock);
        if (g.users > 0) g.users--;
    }, /*at_end=*/true);
    tt::SysvScopedLock l(g.life);
    synth_settle();
    if (tt_process_only_exiter()) return MMSYSERR_NODRIVER;
    bool first = false;
    { tt::SysvScopedLock gl(g.lock); first = (g.users++ == 0); }
    if (first) {
        g.quit = false; g.ready = false; g.idle = false;
        first_u.held((void *)1);
        tt_nosuspend_enter();
        (void)cached_set_event();   /* prime cached SetEvent before publishing g.event under g.lock */
        pthread_mutex_unlock(&g.life);
        HANDLE ev = MIDI_API(HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *), "kernel32", "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
        { tt::SysvScopedLock gl(g.lock); g.event = ev; }
        DWORD err;   /* (native: skips DLL_THREAD_ATTACH/DETACH so FreeLibrary teardown cannot deadlock on loader lock) */
        HANDLE th = ev ? tt_thread_create_native((void *)render_thread, nullptr, &err) : nullptr;
        pthread_mutex_lock(&g.life);
        g.thread = th;
        if (!g.thread) { g.init_hr = E_OUTOFMEMORY; g.ready = true; pthread_cond_broadcast(&g.cv); }
        first_u.end();
        tt_nosuspend_leave();
    }
    while (!g.ready) {
        if (tt_process_only_exiter()) {
            g.init_hr = E_FAIL;
            g.ready = true;
            pthread_cond_broadcast(&g.cv);
            break;
        }
        tt::Ref tr = g.thread ? tt::handle(g.thread, TT_OBJ_THREAD) : tt::Ref();
        if (g.thread && (!tr || __atomic_load_n(&tr->u.thread.t->finished, __ATOMIC_ACQUIRE))) {
            g.init_hr = E_FAIL;
            g.ready = true;
            pthread_cond_broadcast(&g.cv);
            break;
        }
        tr = tt::Ref();
        tt_cond_wait_look(&g.cv, &g.life);
    }
    HRESULT hr = g.init_hr;
    if (hr == S_OK) return MMSYSERR_NOERROR;
    bool last = false;
    { tt::SysvScopedLock gl(g.lock); last = (--g.users == 0); }
    if (last) {
        tt_log("midi: no audio stream for the synthesiser (hr %#x)\n", (unsigned)hr);
        synth_stop();
    }
    return hr == E_OUTOFMEMORY ? MMSYSERR_NOMEM : MMSYSERR_NODRIVER;
}
void synth_release()
{
    tt::SysvScopedLock l(g.life);
    synth_settle();
    { tt::SysvScopedLock gl(g.lock); if (--g.users) return; }
    synth_stop();
}

/* ================================================================ MIDI port discovery (GM synth + PipeWire/ALSA seq + virtual loopback) */
enum PortKind { PORT_SYNTH = 0, PORT_VIRTUAL = 1, PORT_ALSA_SEQ = 2 };
struct MidiPort {
    PortKind kind = PORT_SYNTH;
    char name[32] = {};
    int alsa_client = -1;
    int alsa_port = -1;
};

#define ALSA_FUNCS(X) X(snd_seq_open) X(snd_seq_close) X(snd_seq_client_id) X(snd_seq_set_client_name) \
    X(snd_seq_client_info_malloc) X(snd_seq_client_info_free) X(snd_seq_client_info_set_client) \
    X(snd_seq_query_next_client) X(snd_seq_client_info_get_client) X(snd_seq_client_info_get_name) \
    X(snd_seq_port_info_malloc) X(snd_seq_port_info_free) X(snd_seq_port_info_set_client) \
    X(snd_seq_port_info_set_port) X(snd_seq_query_next_port) X(snd_seq_port_info_get_port) \
    X(snd_seq_port_info_get_capability) X(snd_seq_port_info_get_name) \
    X(snd_seq_create_simple_port) X(snd_seq_connect_to) X(snd_seq_connect_from) \
    X(snd_seq_event_output_direct) X(snd_seq_event_input) X(snd_seq_poll_descriptors_count) \
    X(snd_seq_poll_descriptors) X(snd_midi_event_new) X(snd_midi_event_free) \
    X(snd_midi_event_encode) X(snd_midi_event_decode) X(snd_midi_event_reset_encode) X(snd_midi_event_reset_decode) \
    X(snd_midi_event_no_status)
#define ALSA_DECL(n) decltype(&::n) p_##n;
struct AlsaApi {
    bool ok = false;
    ALSA_FUNCS(ALSA_DECL)
};
AlsaApi alsa;
pthread_once_t alsa_once = PTHREAD_ONCE_INIT;

void load_alsa_once()
{
    void *h = dlopen("libasound.so.2", RTLD_NOW | RTLD_LOCAL);
    if (!h) return;
#define ALSA_LOAD(n) if (!(alsa.p_##n = (decltype(alsa.p_##n))dlsym(h, #n))) { dlclose(h); return; }
    ALSA_FUNCS(ALSA_LOAD)
#undef ALSA_LOAD
    alsa.ok = true;
}

bool load_alsa()
{
    pthread_once(&alsa_once, load_alsa_once);
    return alsa.ok;
}

pthread_mutex_t ports_lock = PTHREAD_MUTEX_INITIALIZER;
bool ports_inited = false;
bool virtual_added = false;
std::vector<MidiPort> out_ports;
std::vector<MidiPort> in_ports;

bool virtual_midi_enabled()
{
    if (const char *e = getenv("TITANIA_VIRTUAL_MIDI")) return strcmp(e, "1") == 0;
    auto gev = MIDI_API(DWORD (WINAPI *)(const char *, char *, DWORD), "kernel32", "GetEnvironmentVariableA");
    if (gev) {
        char buf[8] = {};
        if (gev("TITANIA_VIRTUAL_MIDI", buf, sizeof(buf)) == 1 && buf[0] == '1') return true;
    }
    return false;
}

bool alsa_discovery_allowed()
{
    if (const char *pw = getenv("PIPEWIRE_REMOTE"))
        if (!strcmp(pw, "titania-no-such-server")) return false;
    if (const char *au = getenv("TITANIA_AUDIO"))
        if (!strcmp(au, "null")) return false;
    return true;
}

static bool try_push_midi_port(std::vector<MidiPort> &v, PortKind kind, const char *name, int cid, int pid)
{
    if (!tt::try_vec_grow(v, v.size() + 1)) return false;
    MidiPort p{};
    p.kind = kind;
    if (name) {
        size_t len = strlen(name);
        if (len >= sizeof(p.name)) len = sizeof(p.name) - 1;
        memcpy(p.name, name, len);
        p.name[len] = '\0';
    }
    p.alsa_client = cid;
    p.alsa_port = pid;
    v.push_back(p);
    return true;
}

void ensure_ports_locked()
{
    if (!ports_inited) {
        ports_inited = true;
        try_push_midi_port(out_ports, PORT_SYNTH, "Microsoft GS Wavetable Synth", -1, -1);
        if (alsa_discovery_allowed() && load_alsa()) {
            snd_seq_t *seq = nullptr;
            if (alsa.p_snd_seq_open(&seq, "default", SND_SEQ_OPEN_DUPLEX, SND_SEQ_NONBLOCK) == 0 && seq) {
                int self_id = alsa.p_snd_seq_client_id(seq);
                snd_seq_client_info_t *cinfo = nullptr;
                snd_seq_port_info_t *pinfo = nullptr;
                if (alsa.p_snd_seq_client_info_malloc(&cinfo) == 0 && alsa.p_snd_seq_port_info_malloc(&pinfo) == 0) {
                    alsa.p_snd_seq_client_info_set_client(cinfo, -1);
                    while (alsa.p_snd_seq_query_next_client(seq, cinfo) >= 0) {
                        int cid = alsa.p_snd_seq_client_info_get_client(cinfo);
                        if (cid < 16 || cid == self_id) continue;
                        const char *cname = alsa.p_snd_seq_client_info_get_name(cinfo);
                        if (cname && !strncmp(cname, "Midi Through", 12)) continue;
                        alsa.p_snd_seq_port_info_set_client(pinfo, cid);
                        alsa.p_snd_seq_port_info_set_port(pinfo, -1);
                        while (alsa.p_snd_seq_query_next_port(seq, pinfo) >= 0) {
                            unsigned cap = alsa.p_snd_seq_port_info_get_capability(pinfo);
                            if (cap & SND_SEQ_PORT_CAP_NO_EXPORT) continue;
                            int pid = alsa.p_snd_seq_port_info_get_port(pinfo);
                            const char *pname = alsa.p_snd_seq_port_info_get_name(pinfo);
                            const char *label = pname && *pname ? pname : (cname && *cname ? cname : "PipeWire MIDI");
                            if ((cap & (SND_SEQ_PORT_CAP_WRITE | SND_SEQ_PORT_CAP_SUBS_WRITE)) ==
                                (SND_SEQ_PORT_CAP_WRITE | SND_SEQ_PORT_CAP_SUBS_WRITE))
                                try_push_midi_port(out_ports, PORT_ALSA_SEQ, label, cid, pid);
                            if ((cap & (SND_SEQ_PORT_CAP_READ | SND_SEQ_PORT_CAP_SUBS_READ)) ==
                                (SND_SEQ_PORT_CAP_READ | SND_SEQ_PORT_CAP_SUBS_READ))
                                try_push_midi_port(in_ports, PORT_ALSA_SEQ, label, cid, pid);
                        }
                    }
                }
                if (pinfo) alsa.p_snd_seq_port_info_free(pinfo);
                if (cinfo) alsa.p_snd_seq_client_info_free(cinfo);
                alsa.p_snd_seq_close(seq);
            }
        }
    }
    if (!virtual_added && virtual_midi_enabled()) {
        virtual_added = true;
        try_push_midi_port(out_ports, PORT_VIRTUAL, "Titania Virtual MIDI Out", -1, -1);
        try_push_midi_port(in_ports, PORT_VIRTUAL, "Titania Virtual MIDI In", -1, -1);
    }
}

WINAPI __attribute__((noinline)) UINT num_out_devs()
{
    tt::SysvScopedLock l(ports_lock);
    ensure_ports_locked();
    return (UINT)out_ports.size();
}
WINAPI __attribute__((noinline)) UINT num_in_devs()
{
    tt::SysvScopedLock l(ports_lock);
    ensure_ports_locked();
    return (UINT)in_ports.size();
}
bool get_out_port(UINT id, MidiPort *out)
{
    tt::SysvScopedLock l(ports_lock);
    ensure_ports_locked();
    if (id == MIDI_MAPPER) { if (out_ports.empty()) return false; *out = out_ports[0]; return true; }
    if (id >= out_ports.size()) return false;
    *out = out_ports[id];
    return true;
}
bool get_in_port(UINT id, MidiPort *out)
{
    tt::SysvScopedLock l(ports_lock);
    ensure_ports_locked();
    if (id >= in_ports.size()) return false;
    *out = in_ports[id];
    return true;
}

/* ================================================================ handles */
struct Stream;
struct MidiOut {
    uint32_t magic = 0x4D4F5554;   /* 'MOUT' */
    UINT dev = 0;                  /* device index or MIDI_MAPPER, as opened */
    PortKind kind = PORT_SYNTH;
    DWORD cb_type = 0;
    DWORD_PTR cb = 0, inst = 0;
    BYTE running = 0;              /* running status of midiOutShortMsg */
    std::vector<uint8_t> sysex;    /* a SysEx message continued across midiOutLongMsg calls */
    Stream *strm = nullptr;
    pthread_mutex_t alsa_lock = PTHREAD_MUTEX_INITIALIZER;
    snd_seq_t *alsa_seq = nullptr;
    snd_midi_event_t *alsa_enc = nullptr;
    int alsa_port = -1;
    ~MidiOut() { pthread_mutex_destroy(&alsa_lock); }
    /* the notes this handle has sounding and the channels it holds the sustain pedal on: closing,
     * resetting, pausing or stopping it ends only those (bug: every handle shares the synth, and a
     * close or reset of one silenced every other handle's notes) */
    uint8_t on[16][16] = {};
    uint16_t sustain = 0;
    unsigned users = 0;   /* g.lock: in-flight API calls keeping o alive */
    bool closing = false; /* g.lock: close_handle claimed this handle */
};
std::vector<MidiOut *> handles;   /* under g.lock */
pthread_cond_t handles_idle = PTHREAD_COND_INITIALIZER;
MidiOut *find_locked(HANDLE h) { for (auto *o : handles) if ((HANDLE)o == h && !o->closing) return o; return nullptr; }
void midi_out_use_undo(void *p)
{
    if (!p) return;
    MidiOut *o = static_cast<MidiOut *>(p);
    tt_mutex_lock_plain(&g.lock);
    if (o->users) o->users--;
    if (o->closing && o->users == 0) pthread_cond_broadcast(&handles_idle);
    tt_mutex_unlock_plain(&g.lock);
}
template <bool Sysv = false>
struct MidiOutUseT {
    using Lock = std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock>;
    MidiOut *o = nullptr;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit MidiOutUseT(HANDLE h) : undo(nullptr, midi_out_use_undo, /*at_end=*/true)
    {
        Lock l(g.lock);
        if (MidiOut *x = find_locked(h)) {
            o = x;
            o->users++;
            undo.held(o);
        }
    }
    ~MidiOutUseT()
    {
        if (!o) return;
        Lock l(g.lock);
        undo.end();
        if (o->users) o->users--;
        if (o->closing && o->users == 0) pthread_cond_broadcast(&handles_idle);
    }
    MidiOutUseT(const MidiOutUseT &) = delete;
    MidiOutUseT &operator=(const MidiOutUseT &) = delete;
    MidiOut *get() const { return o; }
};
using MidiOutUse = MidiOutUseT<false>;
using MidiOutUseSysv = MidiOutUseT<true>;

struct CbInfo { HANDLE h; DWORD type; DWORD_PTR cb, inst; };
void fire_cb(const CbInfo &c, UINT msg, DWORD_PTR p1, DWORD_PTR p2 = 0)
{
    switch (c.type) {
    case CALLBACK_FUNCTION:
        if (c.cb && tt_code_callable((const void *)c.cb)) {
            tt::AppCall app;
            ((void (WINAPI *)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))c.cb)(c.h, msg, c.inst, p1, p2);
        }
        break;
    case CALLBACK_WINDOW: {   /* a null window gets nothing (Windows; Wine's midi tests) */
        static void *pm_slot = nullptr;
        if (c.cb) ((BOOL (WINAPI *)(HANDLE, UINT, WPARAM, LPARAM))tt_cached_builtin(&pm_slot, "user32", "PostMessageW"))((HANDLE)c.cb, msg, (WPARAM)c.h, (LPARAM)p1);
        break;
    }
    case CALLBACK_THREAD: {
        static void *ptm_slot = nullptr;
        ((BOOL (WINAPI *)(DWORD, UINT, WPARAM, LPARAM))tt_cached_builtin(&ptm_slot, "user32", "PostThreadMessageW"))((DWORD)c.cb, msg, (WPARAM)c.h, (LPARAM)p1);
        break;
    }
    case CALLBACK_EVENT: cached_set_event()((HANDLE)c.cb); break;
    }
}
void callback(MidiOut *o, UINT msg, DWORD_PTR p1)
{
    fire_cb({ (HANDLE)o, o->cb_type, o->cb, o->inst }, msg, p1, 0);
}

/* Forward declarations for virtual MIDI loopback & midiConnect */
void alsa_send_bytes(MidiOut *o, const uint8_t *buf, size_t len);
void deliver_virtual_short(DWORD msg);
void deliver_virtual_long(const uint8_t *data, DWORD len);
WINAPI __attribute__((noinline)) TT_NOSP MMRESULT midi_out_short_impl(HANDLE h, DWORD msg);
struct MidiIn;

/* Updates a handle's tracked notes/sustain after a short message was queued. Called with g.lock held. */
WINAPI TT_NOSP void record_short_state_locked(MidiOut *o, DWORD msg)
{
    unsigned c = msg & 0xF, d1 = (msg >> 8) & 0x7F, d2 = (msg >> 16) & 0x7F;
    switch (msg & 0xF0) {
    case 0x90: if (d2) { o->on[c][d1 >> 3] |= (uint8_t)(1 << (d1 & 7)); break; } [[fallthrough]];
    case 0x80: o->on[c][d1 >> 3] &= (uint8_t)~(1 << (d1 & 7)); break;
    case 0xB0:
        if (d1 == 64) { if (d2 >= 64) o->sustain |= (uint16_t)(1 << c); else o->sustain &= (uint16_t)~(1 << c); }
        else if (d1 == 120 || (d1 >= 123 && d1 <= 127)) memset(o->on[c], 0, 16);
        else if (d1 == 121) o->sustain &= (uint16_t)~(1 << c);
        break;
    }
}
/* Non-blocking fast path under g.lock; returns MIDIERR_NOTREADY if the ring is full without sleeping. */
WINAPI TT_NOSP MMRESULT send_short_try_locked(MidiOut *o, BYTE *running, DWORD msg, uint64_t when = 0)
{
    BYTE st = msg & 0xFF;
    if (st < 0x80) {
        if (!*running) return MMSYSERR_NOERROR;
        msg = (msg << 8) | *running;
    } else if (st < 0xF0) *running = st;
    else {
        if (st < 0xF8) *running = 0;
        return MMSYSERR_NOERROR;
    }
    msg &= 0x7F7FFF;
    if (!ring_try_push_short_locked(msg, when)) return MIDIERR_NOTREADY;
    record_short_state_locked(o, msg);
    return MMSYSERR_NOERROR;
}
/* Short message for a pinned handle (o alive without g.lock); drops g.lock if the ring is full. */
MMRESULT send_short_unlocked(MidiOut *o, BYTE *running, DWORD msg, uint64_t when = 0)
{
    DWORD resolved;
    {
        tt::SysvScopedLock l(g.lock);
        BYTE st = msg & 0xFF;
        if (st < 0x80) {
            if (!*running) return MMSYSERR_NOERROR;
            msg = (msg << 8) | *running;
        } else if (st < 0xF0) *running = st;
        else {
            if (st < 0xF8) *running = 0;
            return MMSYSERR_NOERROR;
        }
        resolved = msg & 0x7F7FFF;
        if (ring_try_push_locked(EV_SHORT, &resolved, 4, when)) {
            record_short_state_locked(o, resolved);
            return MMSYSERR_NOERROR;
        }
    }
    uint32_t need = EV_HDR + 4;
    struct timespec dl = ring_deadline_30ms();
    for (;;) {
        if (!ring_wait_room(need, dl)) return MIDIERR_NOTREADY;
        tt::SysvScopedLock l(g.lock);
        if (ring_try_push_locked(EV_SHORT, &resolved, 4, when)) {
            record_short_state_locked(o, resolved);
            return MMSYSERR_NOERROR;
        }
    }
}
/* note-offs for what this handle has sounding, sustain off where it held the pedal. Caller pins o; no lock held. */
void release_owned_unlocked(MidiOut *o)
{
    uint8_t bits[16 * 16 + 2];
    bool any;
    {
        tt::SysvScopedLock l(g.lock);
        memcpy(bits, o->on, 256);
        bits[256] = (uint8_t)o->sustain; bits[257] = (uint8_t)(o->sustain >> 8);
        any = o->sustain;
        for (unsigned i = 0; i < 256 && !any; i++) any = bits[i];
        o->running = 0;
        if (!any) { memset(o->on, 0, sizeof o->on); o->sustain = 0; return; }
        if (ring_try_push_locked(EV_RELEASE, bits, sizeof bits)) { memset(o->on, 0, sizeof o->on); o->sustain = 0; return; }
    }
    if (ring_push_unlocked(EV_RELEASE, bits, sizeof bits)) {
        tt::SysvScopedLock l(g.lock);
        memset(o->on, 0, sizeof o->on);
        o->sustain = 0;
    }
}
/* raw MIDI bytes of a long message: complete SysEx messages of any size go to the synthesiser, a message cut at
 * the end of the buffer is kept for the next one. Caller pins o; no lock held. */
MMRESULT send_long_unlocked(MidiOut *o, const BYTE *p, DWORD n, uint64_t when = 0)
{
    drain_big_retire();
    for (DWORD i = 0; i < n; ) {
        std::vector<uint8_t> pending_small;
        BigSysexNode *pending_big = nullptr;
        {
            tt::SysvScopedLock l(g.lock);
            for (; i < n; i++) {
                BYTE b = p[i];
                if (b == 0xF0) {
                    o->sysex.clear();
                    if (!tt::try_vec_grow(o->sysex, o->sysex.size() + 1)) return MMSYSERR_NOMEM;
                    o->sysex.push_back(b);
                    continue;
                }
                if (b >= 0xF8) continue;   /* realtime bytes may sit anywhere */
                if (o->sysex.empty()) continue;
                if (b & 0x80 && b != 0xF7) { o->sysex.clear(); continue; }   /* another status byte cuts the message */
                if (!tt::try_vec_grow(o->sysex, o->sysex.size() + 1)) { o->sysex.clear(); return MMSYSERR_NOMEM; }
                o->sysex.push_back(b);
                if (b == 0xF7) {
                    if (o->sysex.size() <= RING_SYSEX_MAX) {
                        if (!ring_try_push_locked(EV_SYSEX, o->sysex.data(), (uint32_t)o->sysex.size(), when)) {
                            pending_small.swap(o->sysex);
                            i++;
                            break;
                        }
                    } else if (o->sysex.size() <= UINT32_MAX - sizeof(BigSysexNode)) {
                        uint32_t slen = (uint32_t)o->sysex.size();
                        BigSysexNode *node = (BigSysexNode *)malloc(sizeof(BigSysexNode) + slen);
                        if (!node) { o->sysex.clear(); return MMSYSERR_NOMEM; }
                        node->next = nullptr;
                        node->len = slen;
                        memcpy(node->data, o->sysex.data(), slen);
                        if (!ring_try_push_locked(EV_SYSEX_BIG, &node, sizeof node, when)) {
                            o->sysex.clear();
                            pending_big = node;
                            i++;
                            break;
                        }
                    }
                    o->sysex.clear();
                }
            }
        }
        if (!pending_small.empty()) {
            if (!ring_push_unlocked(EV_SYSEX, pending_small.data(), (uint32_t)pending_small.size(), when))
                return MIDIERR_NOTREADY;
        } else if (pending_big) {
            if (!ring_push_unlocked(EV_SYSEX_BIG, &pending_big, sizeof pending_big, when)) {
                free(pending_big);
                return MIDIERR_NOTREADY;
            }
        }
    }
    return MMSYSERR_NOERROR;
}

bool check_callback(DWORD_PTR cb, DWORD flags)
{
    return (flags & CALLBACK_TYPEMASK) != CALLBACK_WINDOW || !cb || MIDI_API(BOOL (WINAPI *)(HANDLE), "user32", "IsWindow")((HANDLE)cb);
}

/* the device a handle or device ID stands for; false: neither */
WINAPI __attribute__((noinline)) bool resolve(HANDLE h, UINT *dev)
{
    {
        tt::ScopedLock l(g.lock);
        if (MidiOut *o = find_locked(h)) { *dev = o->dev; return true; }
    }
    UINT_PTR v = (UINT_PTR)h;
    if (v < num_out_devs()) { *dev = (UINT)v; return true; }
    if ((UINT)v == MIDI_MAPPER && (v >> 31 >> 1 == 0 || v == (UINT_PTR)-1)) { *dev = MIDI_MAPPER; return true; }
    return false;
}

/* returns a header to the program, which may have freed it meanwhile */
void hdr_done(MIDIHDR_ *hdr)
{
    uint32_t f;
    if (tt_peek_u32(&hdr->dwFlags, &f)) tt_poke<true>(&hdr->dwFlags, (DWORD)((f & ~MHDR_INQUEUE) | MHDR_DONE));
}

/* ================================================================ streams */
/* The header itself counts while it is queued; the program may also free it or its events: the copy then stands in, and all access
 * is fault-safe, as the player holds the lock. A header whose events are gone counts as played (inferred, Windows not recorded). */
struct StreamBuf { MIDIHDR_ *hdr; const char *data; DWORD len; };
struct Stream {
    MidiOut *out = nullptr;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv;
    std::deque<StreamBuf> q;
    DWORD off = 0;                 /* next event in q.front() */
    bool playing = false, quit = false, idle = true, self_close = false, worker_done = false;
    DWORD tempo = 500000, timediv = 24;
    double base_ticks = 0, base_ms = 0, last_tick = 0;
    uint64_t base_time = 0;
    BYTE running = 0;
    HANDLE thread = nullptr;
    uint64_t worker_fid = 0;

    Stream()
    {
        pthread_condattr_t a;
        pthread_condattr_init(&a);
        pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
        pthread_cond_init(&cv, &a);
        pthread_condattr_destroy(&a);
    }
    ~Stream() { pthread_cond_destroy(&cv); pthread_mutex_destroy(&lock); }
    Stream(const Stream &) = delete;
    Stream &operator=(const Stream &) = delete;

    bool smpte() const { return timediv & 0x8000; }
    double us_per_tick() const   /* tempo is never 0 (MEVT_TEMPO 0 ignored, MIDIPROP_SET 0 refused) */
    {
        if (smpte()) {
            int fps = -(signed char)(timediv >> 8), tpf = timediv & 0xFF;
            double rate = fps == 29 ? 30000.0 / 1001.0 : fps;
            return rate > 0 && tpf ? 1e6 / (rate * tpf) : 1e6;
        }
        return (timediv & 0x7FFF) ? (double)tempo / (timediv & 0x7FFF) : (double)tempo;
    }
    double ticks(uint64_t now) const { return base_ticks + (playing ? (double)(now - base_time) / 10.0 / us_per_tick() : 0.0); }
    double ms(uint64_t now) const { return base_ms + (playing ? (double)(now - base_time) / 10000.0 : 0.0); }
    void rebase(uint64_t now) { base_ticks = ticks(now); base_ms = ms(now); base_time = now; }
    uint64_t wall_of(double tick) const { double d = (tick - base_ticks) * us_per_tick() * 10.0; return base_time + (uint64_t)(d > 0 ? d : 0); }
};

void cond_wait_us(pthread_cond_t *cv, pthread_mutex_t *m, int64_t us)
{
    if (us < 0) us = 0;
    if (us > 1000000000LL) us = 1000000000LL;
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec + us * 1000LL;
    tt_cond_wait_look(cv, m, deadline_ns);
}

DWORD WINAPI player(void *arg)
{
    Stream *s = (Stream *)arg;
    tt::UnwindUndo done_undo(s, [](void *p) {
        auto *st = static_cast<Stream *>(p);
        tt::PlainLock l(st->lock);
        st->worker_done = true;
        pthread_cond_broadcast(&st->cv);
    }, /*at_end=*/true);
    __atomic_store_n(&s->worker_fid, tt_fiber_id(), __ATOMIC_RELEASE);
    tt_mmcss_scope mmcss("Audio");
    bool self = false;
    MidiOut *o = nullptr;
    while (!tt_process_only_exiter()) {
        tt::SysvScopedLock sl(s->lock);
        if (s->quit) break;
        if (!s->playing || s->q.empty()) {
            if (s->q.empty()) s->idle = true;
            tt_cond_wait_look(&s->cv, &s->lock);
            continue;
        }
        if (MIDIHDR_ c; tt_peek_copy(&c, s->q.front().hdr, HDR_MIN)) s->q.front() = { s->q.front().hdr, c.lpData, c.dwBytesRecorded };
        const StreamBuf sb = s->q.front();
        MIDIHDR_ *h = sb.hdr;
        MidiOut *out = s->out;
        BYTE e[12];
        if (sb.len < s->off || sb.len - s->off < 12 || !tt_peek_copy(e, sb.data + s->off, 12)) {   /* the header is played */
            s->q.pop_front();
            s->off = 0;
            hdr_done(h);
            sl.unlock();
            callback(out, MOM_DONE, (DWORD_PTR)h);
            continue;
        }
        DWORD delta = rd32(e), ev = rd32(e + 8);
        uint64_t now = tt_monotonic_100ns();
        double el = s->ticks(now);
        if (s->idle) { if (s->last_tick < el) s->last_tick = el; s->idle = false; }   /* deltas count from when the queue refilled */
        double due = s->last_tick + delta;
        if (el < due) {
            double us = (due - el) * s->us_per_tick();
            cond_wait_us(&s->cv, &s->lock, (int64_t)(us < 1e6 ? us : 1e6) + 1);
            continue;
        }
        s->last_tick = due;
        uint64_t when = s->wall_of(due);   /* the event's own time, not the wake-up's: no player jitter */
        DWORD size = 12 + (ev & MEVT_F_LONG ? ((ev & 0xFFFFFF) + 3) & ~3u : 0), at = s->off;
        bool whole = size <= sb.len - s->off;
        s->off = whole ? s->off + size : sb.len;
        BYTE type = (BYTE)(ev >> 24) & ~0x40;
        if (type == MEVT_SHORTMSG) {
            sl.unlock();
            if (out->kind == PORT_SYNTH) {
                send_short_unlocked(out, &s->running, ev & 0xFFFFFF, when);
            } else if (out->kind == PORT_VIRTUAL) {
                deliver_virtual_short(ev & 0xFFFFFF);
            } else {
                DWORD m = ev & 0xFFFFFF;
                uint8_t b[3] = { (uint8_t)(m & 0xFF), (uint8_t)((m >> 8) & 0x7F), (uint8_t)((m >> 16) & 0x7F) };
                BYTE hi = b[0] & 0xF0;
                size_t nb = (hi == 0xC0 || hi == 0xD0) ? 2 : (b[0] >= 0xF8 ? 1 : 3);
                alsa_send_bytes(out, b, nb);
            }
        } else if (type == MEVT_TEMPO) {
            /* a tempo of 0 is ignored (bug: it made the clock inf/NaN for the rest of the stream) */
            if (ev & 0xFFFFFF) { s->rebase(when > now ? now : when); s->tempo = ev & 0xFFFFFF; }
        } else if (type == MEVT_LONGMSG && whole) {
            DWORD len = ev & 0xFFFFFF;
            std::unique_ptr<uint8_t[]> tmp(len ? new (std::nothrow) uint8_t[len] : nullptr);
            if ((len && !tmp) || !tt_peek_copy(tmp.get(), sb.data + at + 12, len)) {
                s->off = sb.len;
            } else {
                sl.unlock();
                if (out->kind == PORT_SYNTH) {
                    send_long_unlocked(out, tmp.get(), len, when);
                } else if (out->kind == PORT_VIRTUAL) {
                    uint8_t *raw = tmp.release();
                    tt::UnwindUndo tmp_undo(raw, [](void *p) { delete[] (uint8_t *)p; });
                    deliver_virtual_long(raw, len);
                    tmp_undo.end();
                    delete[] raw;
                } else {
                    alsa_send_bytes(out, tmp.get(), len);
                }
            }
        }
        if (ev & MEVT_F_CALLBACK) {
            sl.unlock();
            tt_poke(&h->dwOffset, at);
            callback(out, MOM_POSITIONCB, (DWORD_PTR)h);
        }
    }
    {
        tt::SysvScopedLock sl(s->lock);
        self = s->self_close;
        o = s->out;
        done_undo.end();
        if (!self) {
            s->worker_done = true;
            pthread_cond_broadcast(&s->cv);
        }
    }
    if (self) {
        MIDI_API(BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle")(s->thread);
        delete s;
        if (o->kind == PORT_SYNTH) release_owned_unlocked(o);
        if (o->alsa_enc) { alsa.p_snd_midi_event_free(o->alsa_enc); o->alsa_enc = nullptr; }
        if (o->alsa_seq) { alsa.p_snd_seq_close(o->alsa_seq); o->alsa_seq = nullptr; }
        bool was_synth = o->kind == PORT_SYNTH;
        CbInfo cb = { (HANDLE)o, o->cb_type, o->cb, o->inst };
        tt::kill_magic(o->magic);
        delete o;
        if (was_synth) synth_release();
        fire_cb(cb, MOM_CLOSE, 0);
    }
    return 0;
}

static inline bool try_deque_init_probe() noexcept
{
    constexpr size_t need = sizeof(std::deque<StreamBuf>) + 512u + 8u * sizeof(void *) + 64u;
    return tt::try_alloc_probe(need);
}

/* returns every queued header (DONE, MOM_DONE), the clock to zero, paused; notes off */
void stream_stop(Stream *s, std::deque<StreamBuf> *done_out = nullptr)
{
    std::optional<std::deque<StreamBuf>> local_done;
    if (!done_out && try_deque_init_probe()) local_done.emplace();
    std::deque<StreamBuf> *done = done_out ? done_out : (local_done ? &*local_done : nullptr);
    if (done) {
        {
            tt::SysvScopedLock l(s->lock);
            done->swap(s->q);
            for (auto &b : *done) hdr_done(b.hdr);
            s->off = 0;
            s->playing = false;
            s->base_ticks = s->base_ms = s->last_tick = 0;
            s->idle = true;
        }
        pthread_cond_broadcast(&s->cv);
        if (s->out->kind == PORT_SYNTH) release_owned_unlocked(s->out);
        if (!done_out) for (auto &b : *done) callback(s->out, MOM_DONE, (DWORD_PTR)b.hdr);
        return;
    }
    /* OOM fallback when !done_out: zero-alloc pop one-by-one under s->lock, firing MOM_DONE unlocked. */
    for (;;) {
        MIDIHDR_ *hdr = nullptr;
        {
            tt::SysvScopedLock l(s->lock);
            if (s->q.empty()) {
                s->off = 0;
                s->playing = false;
                s->base_ticks = s->base_ms = s->last_tick = 0;
                s->idle = true;
                break;
            }
            hdr = s->q.front().hdr;
            s->q.pop_front();
            hdr_done(hdr);
            s->off = 0;
            s->playing = false;
            s->base_ticks = s->base_ms = s->last_tick = 0;
            s->idle = true;
        }
        callback(s->out, MOM_DONE, (DWORD_PTR)hdr);
    }
    pthread_cond_broadcast(&s->cv);
    if (s->out->kind == PORT_SYNTH) release_owned_unlocked(s->out);
}

MMRESULT open_handle(HANDLE *out, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags, bool stream)
{
    MidiPort port;
    if (!get_out_port(id, &port)) return MMSYSERR_BADDEVICEID;
    if (stream && tt_process_only_exiter()) return MMSYSERR_NODRIVER;
    if (port.kind == PORT_SYNTH) {
        MMRESULT r = synth_acquire();
        if (r) return r;
    }
    MidiOut *o = new (std::nothrow) MidiOut();
    if (!o) { if (port.kind == PORT_SYNTH) synth_release(); return MMSYSERR_NOMEM; }
    o->dev = id == MIDI_MAPPER ? MIDI_MAPPER : id;
    o->kind = port.kind;
    o->cb_type = flags & CALLBACK_TYPEMASK; o->cb = cb; o->inst = inst;
    if (port.kind == PORT_ALSA_SEQ) {
        if (!load_alsa() || alsa.p_snd_seq_open(&o->alsa_seq, "default", SND_SEQ_OPEN_OUTPUT, SND_SEQ_NONBLOCK) < 0) {
            delete o;
            return MMSYSERR_NODRIVER;
        }
        alsa.p_snd_seq_set_client_name(o->alsa_seq, "Titania MIDI Out");
        o->alsa_port = alsa.p_snd_seq_create_simple_port(o->alsa_seq, "out", SND_SEQ_PORT_CAP_READ, SND_SEQ_PORT_TYPE_MIDI_GENERIC);
        if (o->alsa_port < 0 || alsa.p_snd_seq_connect_to(o->alsa_seq, o->alsa_port, port.alsa_client, port.alsa_port) < 0 ||
            alsa.p_snd_midi_event_new(4096, &o->alsa_enc) < 0) {
            if (o->alsa_enc) alsa.p_snd_midi_event_free(o->alsa_enc);
            alsa.p_snd_seq_close(o->alsa_seq);
            delete o;
            return MMSYSERR_NODRIVER;
        }
    }
    if (stream) {
        constexpr size_t s_chunk = sizeof(StreamBuf) > 512u ? sizeof(StreamBuf) : 512u;
        Stream *s = tt::try_alloc_probe(sizeof(Stream) + s_chunk + 16u * sizeof(void *))
            ? new (std::nothrow) Stream() : nullptr;
        if (!s) {
            if (o->alsa_enc) alsa.p_snd_midi_event_free(o->alsa_enc);
            if (o->alsa_seq) alsa.p_snd_seq_close(o->alsa_seq);
            bool is_synth = o->kind == PORT_SYNTH;
            delete o;
            if (is_synth) synth_release();
            return MMSYSERR_NOMEM;
        }
        s->out = o;
        o->strm = s;
        DWORD err = 0;
        s->thread = tt_thread_create_native((void *)player, s, &err);
        if (!s->thread) {
            delete s;
            if (o->alsa_enc) alsa.p_snd_midi_event_free(o->alsa_enc);
            if (o->alsa_seq) alsa.p_snd_seq_close(o->alsa_seq);
            bool is_synth = o->kind == PORT_SYNTH;
            delete o;
            if (is_synth) synth_release();
            return MMSYSERR_NOMEM;
        }
    }
    bool reg_ok = false;
    {
        tt::SysvScopedLock l(g.lock);
        if (tt::try_vec_grow(handles, handles.size() + 1u)) {
            handles.push_back(o);
            reg_ok = true;
        }
    }
    if (!reg_ok || !tt_poke(out, (HANDLE)o)) {
        bool own = !reg_ok;
        bool exiting = false;
        if (reg_ok) {
            tt::UnwindUndo rb_undo(nullptr, [](void *p) {
                if (!p) return;
                tt::PlainLock l(g.lock);
                static_cast<MidiOut *>(p)->closing = false;
                pthread_cond_broadcast(&handles_idle);
            }, /*at_end=*/true);
            tt::SysvScopedLock l(g.lock);
            auto it = std::find(handles.begin(), handles.end(), o);
            if (it != handles.end() && !o->closing) {
                own = true;
                o->closing = true;
                rb_undo.held(o);
                exiting = tt_process_only_exiter();
                while (!exiting && o->users) {
                    if (tt_process_only_exiter()) { exiting = true; break; }
                    tt_cond_wait_look(&handles_idle, &g.lock);
                }
                rb_undo.end();
                it = std::find(handles.begin(), handles.end(), o);
                if (it != handles.end()) handles.erase(it);
            }
        }
        if (!own) return MMSYSERR_INVALPARAM;
        exiting = exiting || tt_process_only_exiter();
        if (Stream *s = o->strm) {
            { tt::SysvScopedLock l(s->lock); s->quit = true; }
            pthread_cond_broadcast(&s->cv);
            exiting = exiting || tt_process_only_exiter();
            if (!exiting) {
                MIDI_API(DWORD (WINAPI *)(HANDLE, DWORD), "kernel32", "WaitForSingleObject")(s->thread, 0xFFFFFFFF);
                MIDI_API(BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle")(s->thread);
                delete s;
            }
        }
        bool is_synth = o->kind == PORT_SYNTH;
        if (!exiting) {
            if (o->alsa_enc) alsa.p_snd_midi_event_free(o->alsa_enc);
            if (o->alsa_seq) alsa.p_snd_seq_close(o->alsa_seq);
            tt::kill_magic(o->magic);
            delete o;
        }
        if (is_synth) synth_release();
        return reg_ok ? MMSYSERR_INVALPARAM : MMSYSERR_NOMEM;
    }
    callback(o, MOM_OPEN, 0);
    return MMSYSERR_NOERROR;
}

/* Active midiConnect handle pairs (lock order: MidiOutUse ref held before g_midi_conn_lock; never take g.lock under g_midi_conn_lock) */
static pthread_mutex_t g_midi_conn_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<HANDLE, HANDLE>> g_midi_conns;
static std::atomic<size_t> g_midi_conn_count{ 0 };

WINAPI __attribute__((noinline)) MMRESULT close_handle(HANDLE h, bool is_stream = false)
{
    /* Fast path for midiOutClose on a busy stream: avoid transiently setting closing=true
     * while buffers remain queued. */
    if (!is_stream) {
        MidiOutUseSysv u(h);
        MidiOut *chk = u.get();
        if (!chk) return MMSYSERR_INVALHANDLE;
        if (chk->strm) {
            tt::SysvScopedLock sl(chk->strm->lock);
            if (!chk->strm->q.empty()) return MIDIERR_STILLPLAYING;
        }
    }
    tt_undo_left();
    MidiOut *o = nullptr;
    bool exiting = false;
    tt::UnwindUndo close_undo(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(g.lock);
        static_cast<MidiOut *>(p)->closing = false;
        pthread_cond_broadcast(&handles_idle);
    }, /*at_end=*/true);
    {
        tt::SysvScopedLock l(g.lock);
        o = find_locked(h);
        if (!o || (is_stream && !o->strm)) return MMSYSERR_INVALHANDLE;
        o->closing = true;
        close_undo.held(o);
        exiting = tt_process_only_exiter();
        while (!exiting && o->users) {
            if (tt_process_only_exiter()) { exiting = true; break; }
            tt_cond_wait_look(&handles_idle, &g.lock);
        }
    }
    if (o->strm) {   /* lock order: a stream's lock before g.lock (the player sends events holding it) */
        if (is_stream) {
            stream_stop(o->strm);
        } else {
            bool busy = false;
            {
                tt::SysvScopedLock sl(o->strm->lock);
                busy = !o->strm->q.empty();
            }
            if (busy) {
                tt::SysvScopedLock l(g.lock);
                o->closing = false;
                close_undo.end();
                pthread_cond_broadcast(&handles_idle);
                return MIDIERR_STILLPLAYING;
            }
        }
    }
    {
        tt::SysvScopedLock lk(g_midi_conn_lock);
        g_midi_conns.erase(std::remove_if(g_midi_conns.begin(), g_midi_conns.end(),
                                          [h](const std::pair<HANDLE, HANDLE> &p) { return p.first == h || p.second == h; }),
                           g_midi_conns.end());
        g_midi_conn_count.store(g_midi_conns.size(), std::memory_order_release);
    }
    {
        tt::SysvScopedLock l(g.lock);
        close_undo.end();
        auto it = std::find(handles.begin(), handles.end(), o);
        if (it != handles.end()) handles.erase(it);
    }
    if (Stream *s = o->strm) {
        uint64_t sfid = __atomic_load_n(&s->worker_fid, __ATOMIC_ACQUIRE);
        bool self = sfid != 0 && sfid == tt_fiber_id();
        bool done = false;
        {
            tt::SysvScopedLock l(s->lock);
            s->quit = true;
            if (self) s->self_close = true;
            pthread_cond_broadcast(&s->cv);
            if (self) return MMSYSERR_NOERROR;
            while (!s->worker_done && !exiting && !tt_process_only_exiter())
                tt_cond_wait_look(&s->cv, &s->lock);
            done = s->worker_done;
        }
        exiting = exiting || tt_process_only_exiter();
        if (done && !exiting) {
            MIDI_API(BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle")(s->thread);
            delete s;
        }
    }
    if (o->kind == PORT_SYNTH) release_owned_unlocked(o);
    bool was_synth = o->kind == PORT_SYNTH;
    CbInfo cb = { (HANDLE)o, o->cb_type, o->cb, o->inst };
    if (!exiting) {
        if (o->alsa_enc) { alsa.p_snd_midi_event_free(o->alsa_enc); o->alsa_enc = nullptr; }
        if (o->alsa_seq) { alsa.p_snd_seq_close(o->alsa_seq); o->alsa_seq = nullptr; }
        tt::kill_magic(o->magic);
        delete o;
    }
    if (was_synth) synth_release();
    fire_cb(cb, MOM_CLOSE, 0);
    return MMSYSERR_NOERROR;
}

void fill_caps(UINT dev, MIDIOUTCAPSW_ *c)
{
    memset(c, 0, sizeof *c);
    c->wMid = 1;   /* MM_MICROSOFT */
    c->vDriverVersion = 0x0100;
    c->wChannelMask = 0xFFFF;
    const char *label = "";
    MidiPort p{};
    if (dev == MIDI_MAPPER) {
        c->wPid = 1 /* MM_MIDI_MAPPER */;
        c->wTechnology = 5 /* MOD_MAPPER */;
        c->dwSupport = 0x1 | 0x2;   /* MIDICAPS_VOLUME | MIDICAPS_LRVOLUME */
        label = "Microsoft MIDI Mapper";
    } else {
        get_out_port(dev, &p);
        if (p.kind == PORT_SYNTH) {
            c->wPid = 27 /* MM_MSFT_GENERIC_MIDISYNTH */;
            c->wTechnology = 7 /* MOD_SWSYNTH */;
            c->wVoices = c->wNotes = 32;
            c->dwSupport = 0x1 | 0x2;
            label = p.name;
        } else {
            c->wPid = 2;
            c->wTechnology = 1 /* MOD_MIDIPORT */;
            c->dwSupport = 0;
            label = p.name;
        }
    }
    for (size_t i = 0; label[i] && i < 31; i++) c->szPname[i] = (WCHAR)(unsigned char)label[i];
}

struct midi_mbi_t {
    void *base;
    void *alloc_base;
    DWORD alloc_prot;
    SIZE_T region_size;
    DWORD state;
    DWORD protect;
    DWORD type;
};
static_assert(sizeof(midi_mbi_t) == (sizeof(void *) == 8 ? 48 : 28), "MEMORY_BASIC_INFORMATION layout");

static bool midi_vq_walk(uintptr_t cur, uintptr_t end, bool write)
{
    const DWORD mask = write ? 0xCCu /* RW | WC | ERW | EWC */ : 0xFEu /* R..EWC */;
    while (cur < end) {
        midi_mbi_t mbi = {};
        DWORD err = 0;
        if (!tt_virtual_query((const void *)cur, &mbi, sizeof(mbi), &err) || mbi.state != 0x1000u /* MEM_COMMIT */)
            return false;
        if (mbi.protect & 0x100u /* PAGE_GUARD */) {
            bool ok;
            if (write) ok = tt_touch_write_byte((void *)cur);
            else { uint8_t b; ok = tt_peek_u8((const void *)cur, &b); }
            if (!ok) return false;
            uintptr_t next_pg = (cur | 4095u) + 1;
            if (next_pg <= cur || next_pg >= end) break;
            cur = next_pg;
            continue;
        }
        if (!(mbi.protect & mask)) return false;
        uintptr_t next = 0;
        if (!mbi.region_size || __builtin_add_overflow((uintptr_t)mbi.base, (uintptr_t)mbi.region_size, &next) || next <= cur)
            return false;
        cur = next < end ? next : end;
    }
    return true;
}

static WINAPI __attribute__((noinline)) bool midi_buf_writable_slow_ms(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, end = 0;
    if (__builtin_add_overflow(a, n, &end)) return false;
    int w = tt_vm_range_writable(p, n);
    if (w > 0) return true;
    if (w < 0) return tt_mem_writable(p, n);
    return midi_vq_walk(a, end, true);
}

static WINAPI __attribute__((noinline)) bool midi_buf_readable_slow_ms(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, end = 0;
    if (__builtin_add_overflow(a, n, &end)) return false;
    int w = tt_vm_range_writable(p, n);
    if (w > 0) return true;
    if (w < 0) return tt_mem_readable(p, n);
    return midi_vq_walk(a, end, false);
}

static inline __attribute__((always_inline)) bool midi_buf_writable(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    if (tt_vm_known_as(p, n, TT_MEM_WRITABLE)) return true;
    return midi_buf_writable_slow_ms(p, n);
}

static inline __attribute__((always_inline)) bool midi_buf_readable(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    if (tt_vm_known_as(p, n, TT_MEM_WRITABLE)) return true;
    return midi_buf_readable_slow_ms(p, n);
}

MMRESULT check_hdr(MidiOut *o, MIDIHDR_ *h, UINT size)
{
    if (!o) return MMSYSERR_INVALHANDLE;
    if (!h || size < HDR_MIN || !tt_mem_writable(h, HDR_MIN)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}

void alsa_send_bytes(MidiOut *o, const uint8_t *buf, size_t len)
{
    tt::SysvScopedLock al(o->alsa_lock);
    if (!o->alsa_seq || !o->alsa_enc || !len) return;
    snd_seq_event_t ev;
    size_t off = 0;
    while (off < len) {
        snd_seq_ev_clear(&ev);
        long n = alsa.p_snd_midi_event_encode(o->alsa_enc, buf + off, (long)(len - off), &ev);
        if (n <= 0) { alsa.p_snd_midi_event_reset_encode(o->alsa_enc); break; }
        off += (size_t)n;
        if (ev.type != SND_SEQ_EVENT_NONE) {
            snd_seq_ev_set_source(&ev, o->alsa_port);
            snd_seq_ev_set_subs(&ev);
            snd_seq_ev_set_direct(&ev);
            alsa.p_snd_seq_event_output_direct(o->alsa_seq, &ev);
        }
    }
}

/* ================================================================ MIDI Input (virtual loopback + ALSA seq) */
struct MidiIn {
    uint32_t magic = 0x4D494E20;   /* 'MIN ' */
    UINT dev = 0;
    PortKind kind = PORT_VIRTUAL;
    DWORD cb_type = 0, flags = 0;
    DWORD_PTR cb = 0, inst = 0;
    bool running = false;
    uint64_t start_time = 0;
    std::deque<MIDIHDR_ *> queued;
    unsigned users = 0;
    bool closing = false;
    bool self_close = false;
    bool worker_done = false;
    /* ALSA sequencer capture state */
    snd_seq_t *alsa_seq = nullptr;
    snd_midi_event_t *alsa_dec = nullptr;
    int alsa_port = -1;
    int wake_pipe[2] = { -1, -1 };
    HANDLE thread = nullptr;
    uint64_t worker_fid = 0;
    std::atomic<bool> quit{false};
};

pthread_mutex_t in_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t in_handles_idle = PTHREAD_COND_INITIALIZER;
std::vector<MidiIn *> in_handles;

MidiIn *find_in_locked(HANDLE h)
{
    for (auto *m : in_handles) if ((HANDLE)m == h && !m->closing) return m;
    return nullptr;
}
void midi_in_use_undo(void *p)
{
    if (!p) return;
    MidiIn *m = static_cast<MidiIn *>(p);
    tt_mutex_lock_plain(&in_lock);
    if (m->users) m->users--;
    if (m->closing && m->users == 0) pthread_cond_broadcast(&in_handles_idle);
    tt_mutex_unlock_plain(&in_lock);
}
template <bool Sysv = false>
struct MidiInUseT {
    using Lock = std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock>;
    MidiIn *m = nullptr;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit MidiInUseT(HANDLE h) : undo(nullptr, midi_in_use_undo, /*at_end=*/true)
    {
        Lock l(in_lock);
        if (MidiIn *x = find_in_locked(h)) {
            m = x;
            m->users++;
            undo.held(m);
        }
    }
    ~MidiInUseT()
    {
        if (!m) return;
        Lock l(in_lock);
        undo.end();
        if (m->users) m->users--;
        if (m->closing && m->users == 0) pthread_cond_broadcast(&in_handles_idle);
    }
    MidiInUseT(const MidiInUseT &) = delete;
    MidiInUseT &operator=(const MidiInUseT &) = delete;
    MidiIn *get() const { return m; }
};
using MidiInUse = MidiInUseT<false>;
using MidiInUseSysv = MidiInUseT<true>;

MMRESULT midi_out_short_single(HANDLE h, DWORD msg, DWORD *out_resolved, bool *out_is_virtual)
{
    DWORD resolved = msg;
    {
        tt::SysvScopedLock l(g.lock);
        MidiOut *o = find_locked(h);
        if (!o) return MMSYSERR_INVALHANDLE;
        if (o->kind == PORT_SYNTH) {
            BYTE st = (BYTE)(msg & 0xFF);
            if (st < 0x80) resolved = o->running ? ((msg << 8) | o->running) : 0;
            MMRESULT r = send_short_try_locked(o, &o->running, msg);
            if (r == MMSYSERR_NOERROR) {
                if (out_resolved) *out_resolved = resolved;
                if (out_is_virtual) *out_is_virtual = false;
                return r;
            }
        }
    }
    MidiOutUseSysv u(h);
    MidiOut *o = u.get();
    if (!o) return MMSYSERR_INVALHANDLE;
    if (o->kind == PORT_SYNTH) {
        {
            tt::SysvScopedLock l(g.lock);
            BYTE st = (BYTE)(msg & 0xFF);
            if (st < 0x80) resolved = o->running ? ((msg << 8) | o->running) : 0;
        }
        MMRESULT r = send_short_unlocked(o, &o->running, msg);
        if (out_resolved) *out_resolved = resolved;
        if (out_is_virtual) *out_is_virtual = false;
        return r;
    }
    {
        tt::SysvScopedLock l(g.lock);
        BYTE st = (BYTE)(msg & 0xFF);
        if (st < 0x80) {
            if (!o->running) {
                if (out_resolved) *out_resolved = 0;
                if (out_is_virtual) *out_is_virtual = false;
                return MMSYSERR_NOERROR;
            }
            resolved = (msg << 8) | o->running;
        } else if (st < 0xF0) {
            o->running = st;
        } else if (st < 0xF8) {
            o->running = 0;
        }
    }
    if (o->kind == PORT_VIRTUAL) {
        if (out_resolved) *out_resolved = resolved;
        if (out_is_virtual) *out_is_virtual = true;
        return MMSYSERR_NOERROR;
    }
    /* PORT_ALSA_SEQ */
    uint8_t b[3] = { (uint8_t)(resolved & 0xFF), (uint8_t)((resolved >> 8) & 0x7F), (uint8_t)((resolved >> 16) & 0x7F) };
    BYTE hi = b[0] & 0xF0;
    size_t n = (hi == 0xC0 || hi == 0xD0) ? 2 : (b[0] >= 0xF8 ? 1 : 3);
    alsa_send_bytes(o, b, n);
    if (out_resolved) *out_resolved = resolved;
    if (out_is_virtual) *out_is_virtual = false;
    return MMSYSERR_NOERROR;
}

/* Iterative midiConnect & virtual-loopback propagation with visited HMIDIOUT cycle prevention (no depth cap) */
void midi_propagate_short(HANDLE start_in, HANDLE start_out, DWORD msg, bool start_virtual)
{
    struct VirtTarget { HANDLE h; CbInfo cb; DWORD ts; };
    struct FwdState {
        std::unordered_set<HANDLE> visited_outs;
        std::vector<std::pair<HANDLE, DWORD>> pending_outs;
        std::vector<VirtTarget> dsts;
    };
    auto *st = new (std::nothrow) FwdState();
    if (!st) return;
    tt::UnwindUndo st_undo(st, [](void *p) { delete static_cast<FwdState *>(p); });

    auto enqueue_conns = [&](HANDLE src, DWORD m) {
        if (!src || g_midi_conn_count.load(std::memory_order_acquire) == 0) return;
        tt::SysvScopedLock lk(g_midi_conn_lock);
        for (const auto &p : g_midi_conns) {
            if (p.first == src && !st->visited_outs.count(p.second)) {
                if (!tt::try_vec_grow(st->pending_outs, st->pending_outs.size() + 1u)) break;
                if (!tt::try_hash_insert_probe(st->visited_outs)) break;
                st->visited_outs.insert(p.second);
                st->pending_outs.push_back({ p.second, m });
            }
        }
    };
    auto deliver_virt = [&](DWORD m) {
        st->dsts.clear();
        {
            tt::SysvScopedLock l(in_lock);
            uint64_t now = tt_monotonic_100ns();
            for (MidiIn *mi : in_handles) {
                if (!mi->closing && mi->running && mi->kind == PORT_VIRTUAL) {
                    if (!tt::try_vec_grow(st->dsts, st->dsts.size() + 1u)) break;
                    DWORD ts = now >= mi->start_time ? (DWORD)((now - mi->start_time) / 10000ULL) : 0;
                    st->dsts.push_back({ (HANDLE)mi, { (HANDLE)mi, mi->cb_type, mi->cb, mi->inst }, ts });
                }
            }
        }
        /* Deliver with in_lock released and m->users == 0 so re-entrant midiInClose() inside MIM_DATA never deadlocks */
        for (const VirtTarget &t : st->dsts) {
            fire_cb(t.cb, MIM_DATA, (DWORD_PTR)m, (DWORD_PTR)t.ts);
            enqueue_conns(t.h, m);
        }
    };

    if (start_out) {
        if (!tt::try_hash_insert_probe(st->visited_outs)) {
            st_undo.end();
            delete st;
            return;
        }
        st->visited_outs.insert(start_out);
    }
    if (start_in) enqueue_conns(start_in, msg);
    if (start_out) enqueue_conns(start_out, msg);
    if (start_virtual) deliver_virt(msg);

    for (size_t idx = 0; idx < st->pending_outs.size(); idx++) {
        HANDLE out = st->pending_outs[idx].first;
        DWORD omsg = st->pending_outs[idx].second;
        DWORD ores = omsg;
        bool ovirt = false;
        if (midi_out_short_single(out, omsg, &ores, &ovirt) == MMSYSERR_NOERROR && (ores & 0xFFu) >= 0x80u) {
            DWORD clean = ores & 0xFFFFFFu;
            enqueue_conns(out, clean);
            if (ovirt) deliver_virt(clean);
        }
    }
    st_undo.end();
    delete st;
}

void deliver_in_short_unlocked(MidiIn *m, DWORD msg)
{
    CbInfo cb = {};
    DWORD ts = 0;
    {
        tt::SysvScopedLock l(in_lock);
        if (!m->running || m->closing) return;
        cb = { (HANDLE)m, m->cb_type, m->cb, m->inst };
        uint64_t now = tt_monotonic_100ns();
        ts = now >= m->start_time ? (DWORD)((now - m->start_time) / 10000ULL) : 0;
    }
    fire_cb(cb, MIM_DATA, (DWORD_PTR)msg, (DWORD_PTR)ts);
    if (g_midi_conn_count.load(std::memory_order_acquire) != 0)
        midi_propagate_short((HANDLE)m, nullptr, msg, false);
}

/* in_lock held: m's next header leaves the queue with the data in it. In one step, as midiInReset gives back what is queued and the
 * program frees the rest (bug: the data were copied after the lock, into freed memory). nullptr: the header is not writable */
MIDIHDR_ *take_long(MidiIn *m, const uint8_t *data, DWORD len)
{
    MIDIHDR_ *hdr = m->queued.front(), s;
    m->queued.pop_front();
    if (!tt_peek_copy(&s, hdr, HDR_MIN) || !tt_poke(&hdr->dwBytesRecorded, (DWORD)0)) return nullptr;
    DWORD n = len < s.dwBufferLength ? len : s.dwBufferLength;
    if (tt_poke_copy(s.lpData, data, n)) tt_poke(&hdr->dwBytesRecorded, n);
    hdr_done(hdr);
    return hdr;
}

void deliver_in_long_unlocked(MidiIn *m, const uint8_t *data, DWORD len)
{
    if (!data || !len) return;
    MIDIHDR_ *hdr = nullptr;
    CbInfo cb = {};
    DWORD ts = 0;
    {
        tt::SysvScopedLock l(in_lock);
        if (!m->running || m->closing || m->queued.empty()) return;
        hdr = take_long(m, data, len);
        cb = { (HANDLE)m, m->cb_type, m->cb, m->inst };
        uint64_t now = tt_monotonic_100ns();
        ts = now >= m->start_time ? (DWORD)((now - m->start_time) / 10000ULL) : 0;
    }
    if (hdr) fire_cb(cb, MIM_LONGDATA, (DWORD_PTR)hdr, (DWORD_PTR)ts);
}

void deliver_virtual_short(DWORD msg)
{
    midi_propagate_short(nullptr, nullptr, msg, true);
}

void deliver_virtual_long(const uint8_t *data, DWORD len)
{
    if (!data || !len) return;
    struct Target { CbInfo cb; MIDIHDR_ *hdr; DWORD ts; };
    auto *dsts = new (std::nothrow) std::vector<Target>();
    if (!dsts) return;
    tt::UnwindUndo dsts_undo(dsts, [](void *p) { delete static_cast<std::vector<Target> *>(p); });
    {
        tt::SysvScopedLock l(in_lock);
        uint64_t now = tt_monotonic_100ns();
        for (MidiIn *m : in_handles) {
            if (!m->closing && m->running && m->kind == PORT_VIRTUAL && !m->queued.empty()) {
                if (!tt::try_vec_grow(*dsts, dsts->size() + 1u)) break;
                MIDIHDR_ *hdr = take_long(m, data, len);
                DWORD ts = now >= m->start_time ? (DWORD)((now - m->start_time) / 10000ULL) : 0;
                dsts->push_back({ { (HANDLE)m, m->cb_type, m->cb, m->inst }, hdr, ts });
            }
        }
    }
    for (const Target &t : *dsts)
        if (t.hdr) fire_cb(t.cb, MIM_LONGDATA, (DWORD_PTR)t.hdr, (DWORD_PTR)t.ts);
    dsts_undo.end();
    delete dsts;
}

DWORD WINAPI alsa_in_thread(void *arg)
{
    MidiIn *m = (MidiIn *)arg;
    tt::UnwindUndo done_undo(m, [](void *p) {
        auto *mi = static_cast<MidiIn *>(p);
        tt::PlainLock l(in_lock);
        mi->worker_done = true;
        pthread_cond_broadcast(&in_handles_idle);
    }, /*at_end=*/true);
    __atomic_store_n(&m->worker_fid, tt_fiber_id(), __ATOMIC_RELEASE);
    std::vector<uint8_t> sysex;
    std::vector<pollfd> pfds_heap;
    pollfd pfds_sbo[8];
    uint8_t dec[1024];
    while (!m->quit.load(std::memory_order_acquire)) {
        int npfd = alsa.p_snd_seq_poll_descriptors_count(m->alsa_seq, POLLIN);
        size_t nfds = (size_t)(npfd > 0 ? npfd : 0) + 1u;
        pollfd *pfds = pfds_sbo;
        if (nfds > 8u) {
            if (tt::try_vec_grow(pfds_heap, nfds)) {
                pfds_heap.resize(nfds);
                pfds = pfds_heap.data();
            } else {
                nfds = 1u;
            }
        }
        pfds[0].fd = m->wake_pipe[0];
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        if (npfd > 0 && nfds > 1u) alsa.p_snd_seq_poll_descriptors(m->alsa_seq, &pfds[1], (unsigned)npfd, POLLIN);
        int pr;
        do {
            tt_known_wait known;
            pr = poll(pfds, (nfds_t)nfds, -1);   /* (midiInClose writes to wake_pipe) */
        } while (pr < 0 && errno == EINTR && !m->quit.load(std::memory_order_acquire));
        if (pr <= 0) continue;
        if (pfds[0].revents & POLLIN) break;
        snd_seq_event_t *ev = nullptr;
        while (!m->quit.load(std::memory_order_acquire) && alsa.p_snd_seq_event_input(m->alsa_seq, &ev) > 0 && ev) {
            if (ev->type == SND_SEQ_EVENT_SYSEX) {
                const uint8_t *p = (const uint8_t *)ev->data.ext.ptr;
                size_t len = ev->data.ext.len;
                for (size_t i = 0; i < len && !m->quit.load(std::memory_order_acquire); i++) {
                    uint8_t b = p[i];
                    if (b == 0xF0) { sysex.clear(); if (tt::try_vec_grow(sysex, 1)) sysex.push_back(b); continue; }
                    if (b >= 0xF8) continue;
                    if (sysex.empty()) continue;
                    if ((b & 0x80) && b != 0xF7) { sysex.clear(); continue; }
                    if (!tt::try_vec_grow(sysex, sysex.size() + 1)) { sysex.clear(); continue; }
                    sysex.push_back(b);
                    if (b == 0xF7) {
                        if (sysex.size() <= UINT32_MAX)
                            deliver_in_long_unlocked(m, sysex.data(), (DWORD)sysex.size());
                        sysex.clear();
                    }
                }
                continue;
            }
            long n = alsa.p_snd_midi_event_decode(m->alsa_dec, dec, sizeof(dec), ev);
            if (n <= 0) continue;
            if (dec[0] == 0xF0) {
                deliver_in_long_unlocked(m, dec, (DWORD)n);
                continue;
            }
            /* more than one message (bug: dropped): a 14 bit controller or an (N)RPN is up to four controller messages */
            for (long i = 0; i < n; i += 3) {
                DWORD msg = dec[i] | (n > i + 1 ? ((DWORD)dec[i + 1] << 8) : 0) | (n > i + 2 ? ((DWORD)dec[i + 2] << 16) : 0);
                deliver_in_short_unlocked(m, msg);
            }
        }
    }
    bool self = false;
    {
        tt::SysvScopedLock l(in_lock);
        self = m->self_close;
        done_undo.end();
        if (!self) {
            m->worker_done = true;
            pthread_cond_broadcast(&in_handles_idle);
        }
    }
    if (self) {
        MIDI_API(BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle")(m->thread);
        if (m->wake_pipe[0] >= 0) { close(m->wake_pipe[0]); close(m->wake_pipe[1]); }
        if (m->alsa_dec) alsa.p_snd_midi_event_free(m->alsa_dec);
        if (m->alsa_seq) alsa.p_snd_seq_close(m->alsa_seq);
        CbInfo cb = { (HANDLE)m, m->cb_type, m->cb, m->inst };
        tt::kill_magic(m->magic);
        delete m;
        fire_cb(cb, MIM_CLOSE, 0, 0);
    }
    return 0;
}

void fill_in_caps(UINT dev, MIDIINCAPSW_ *c)
{
    memset(c, 0, sizeof *c);
    c->wMid = 1;
    c->wPid = 2;
    c->vDriverVersion = 0x0100;
    c->dwSupport = 0;
    MidiPort p;
    if (get_in_port(dev, &p)) {
        for (size_t i = 0; p.name[i] && i < 31; i++) c->szPname[i] = (WCHAR)(unsigned char)p.name[i];
    }
}

WINAPI __attribute__((noinline)) bool resolve_in(HANDLE h, UINT *dev)
{
    {
        tt::ScopedLock l(in_lock);
        if (MidiIn *m = find_in_locked(h)) { *dev = m->dev; return true; }
    }
    UINT_PTR v = (UINT_PTR)h;
    if (v < num_in_devs()) { *dev = (UINT)v; return true; }
    return false;
}

WINAPI __attribute__((noinline)) bool midi_out_handle_valid(HANDLE h)
{
    tt::ScopedLock l(g.lock);
    return find_locked(h) != nullptr;
}

WINAPI __attribute__((noinline, cold)) void midi_propagate_short_ms(HANDLE start_in, HANDLE start_out, DWORD msg, bool start_virtual)
{
    midi_propagate_short(start_in, start_out, msg, start_virtual);
}

WINAPI __attribute__((noinline, cold)) MMRESULT midi_out_short_slow_ms(HANDLE h, DWORD msg)
{
    DWORD resolved = msg;
    bool is_virtual = false;
    MMRESULT r = midi_out_short_single(h, msg, &resolved, &is_virtual);
    if (r != MMSYSERR_NOERROR) return r;
    if ((resolved & 0xFFu) >= 0x80u && (is_virtual || g_midi_conn_count.load(std::memory_order_acquire) != 0))
        midi_propagate_short(nullptr, h, resolved & 0xFFFFFFu, is_virtual);
    return MMSYSERR_NOERROR;
}

WINAPI __attribute__((noinline)) TT_NOSP MMRESULT midi_out_short_impl(HANDLE h, DWORD msg)
{
    DWORD resolved = msg;
    bool fast_ok = false;
    {
        tt::ScopedLock l(g.lock);
        MidiOut *o = find_locked(h);
        if (__builtin_expect(!o, 0)) return MMSYSERR_INVALHANDLE;
        if (__builtin_expect(o->kind == PORT_SYNTH, 1)) {
            BYTE st = (BYTE)(msg & 0xFF);
            if (st < 0x80) resolved = o->running ? ((msg << 8) | o->running) : 0;
            if (__builtin_expect(send_short_try_locked(o, &o->running, msg) == MMSYSERR_NOERROR, 1))
                fast_ok = true;
        }
    }
    if (__builtin_expect(!fast_ok, 0))
        return midi_out_short_slow_ms(h, msg);
    if (__builtin_expect((resolved & 0xFFu) >= 0x80u && g_midi_conn_count.load(std::memory_order_acquire) != 0, 0))
        midi_propagate_short_ms(nullptr, h, resolved & 0xFFFFFFu, false);
    return MMSYSERR_NOERROR;
}

} // namespace

/* ================================================================ midiOut */

static WINAPI TT_NOSP UINT tt_midiOutGetNumDevs(void) { return num_out_devs(); }
static WINAPI MMRESULT tt_midiOutGetDevCapsW(UINT_PTR id, MIDIOUTCAPSW_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    UINT copy_sz = size < sizeof(MIDIOUTCAPSW_) ? size : sizeof(MIDIOUTCAPSW_);
    if (!caps || !tt_mem_writable(caps, copy_sz)) return MMSYSERR_INVALPARAM;
    UINT dev;
    if (!resolve((HANDLE)id, &dev)) return MMSYSERR_BADDEVICEID;
    MIDIOUTCAPSW_ c;
    fill_caps(dev, &c);
    if (!tt_poke_copy(caps, &c, copy_sz)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiOutGetDevCapsA(UINT_PTR id, MIDIOUTCAPSA_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    UINT copy_sz = size < sizeof(MIDIOUTCAPSA_) ? size : sizeof(MIDIOUTCAPSA_);
    if (!caps || !tt_mem_writable(caps, copy_sz)) return MMSYSERR_INVALPARAM;
    MIDIOUTCAPSW_ w;
    if (MMRESULT r = tt_midiOutGetDevCapsW(id, &w, sizeof w)) return r;
    MIDIOUTCAPSA_ a = {};
    a.wMid = w.wMid; a.wPid = w.wPid; a.vDriverVersion = w.vDriverVersion;
    for (int i = 0; i < 32; i++) a.szPname[i] = (char)w.szPname[i];   /* ASCII names */
    a.wTechnology = w.wTechnology; a.wVoices = w.wVoices; a.wNotes = w.wNotes; a.wChannelMask = w.wChannelMask; a.dwSupport = w.dwSupport;
    if (!tt_poke_copy(caps, &a, copy_sz)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutOpen(HANDLE *out, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    DWORD type = flags & CALLBACK_TYPEMASK;
    if (flags & ~CALLBACK_TYPEMASK) return MMSYSERR_INVALFLAG;
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_FUNCTION && type != CALLBACK_EVENT)
        return MMSYSERR_INVALFLAG;
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (HANDLE)nullptr)) return MMSYSERR_INVALPARAM;
    if (id >= num_out_devs() && id != MIDI_MAPPER) return MMSYSERR_BADDEVICEID;
    if (!check_callback(cb, flags)) return MMSYSERR_INVALPARAM;
    return open_handle(out, id, cb, inst, flags, false);
}
static WINAPI TT_NOSP MMRESULT tt_midiOutClose(HANDLE h) { return close_handle(h); }
static WINAPI TT_NOSP MMRESULT tt_midiOutShortMsg(HANDLE h, DWORD msg)
{
    if (__builtin_expect(!h, 0)) return MMSYSERR_INVALHANDLE;
    return midi_out_short_impl(h, msg);
}
static WINAPI TT_NOSP MMRESULT tt_midiOutPrepareHeader(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (MMRESULT r = check_hdr(o, hdr, size)) return r;
    MIDIHDR_ c;
    if (!tt_peek_copy(&c, hdr, HDR_MIN)) return MMSYSERR_INVALPARAM;
    if (o->strm && c.dwBufferLength > 0x10000) return MMSYSERR_INVALPARAM;   /* a stream buffer holds at most 64 KiB */
    if (c.dwBufferLength && (!c.lpData || !midi_buf_readable(c.lpData, c.dwBufferLength))) return MMSYSERR_INVALPARAM;
    if (!(c.dwFlags & MHDR_PREPARED)) {
        if (!tt_poke<true>(&hdr->dwFlags, (DWORD)((c.dwFlags & ~(MHDR_DONE | MHDR_INQUEUE)) | MHDR_PREPARED)))
            return MMSYSERR_INVALPARAM;
    }
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiOutUnprepareHeader(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (MMRESULT r = check_hdr(o, hdr, size)) return r;
    uint32_t f = 0;
    if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
    if (!(f & MHDR_PREPARED)) return MMSYSERR_NOERROR;   /* not prepared: nothing changes */
    if (f & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
    if (!tt_poke<true>(&hdr->dwFlags, (DWORD)(f & ~MHDR_PREPARED))) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutLongMsg(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    if (!hdr || size < HDR_MIN || !tt_mem_writable(hdr, HDR_MIN)) return MMSYSERR_INVALPARAM;
    MIDIHDR_ c;
    if (!tt_peek_copy(&c, hdr, HDR_MIN)) return MMSYSERR_INVALPARAM;
    DWORD flags = c.dwFlags;
    DWORD buflen = c.dwBufferLength;
    const char *lp = c.lpData;
    if (!(flags & MHDR_PREPARED)) return MIDIERR_UNPREPARED;
    if (flags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
    std::unique_ptr<uint8_t[]> copy;
    if (buflen) {
        if (!lp || !midi_buf_readable(lp, buflen)) return MMSYSERR_INVALPARAM;
        copy.reset(new (std::nothrow) uint8_t[buflen]);
        if (!copy) return MMSYSERR_NOMEM;
        if (!tt_peek_copy(copy.get(), lp, buflen)) return MMSYSERR_INVALPARAM;
    }
    CbInfo cb = {};
    bool is_virtual = false;
    MMRESULT r = MMSYSERR_NOERROR;
    {
        MidiOutUseSysv u(h);
        MidiOut *o = u.get();
        if (!o) return MMSYSERR_INVALHANDLE;
        cb = { (HANDLE)o, o->cb_type, o->cb, o->inst };
        uint32_t cur_f = flags;
        if (!tt_peek_u32(&hdr->dwFlags, &cur_f) ||
            !tt_poke<true>(&hdr->dwFlags, (DWORD)((cur_f & ~MHDR_DONE) | MHDR_INQUEUE)))
            return MMSYSERR_INVALPARAM;
        if (o->kind == PORT_SYNTH) {
            r = send_long_unlocked(o, copy.get(), buflen);
        } else if (o->kind == PORT_VIRTUAL) {
            is_virtual = true;
        } else {
            alsa_send_bytes(o, copy.get(), buflen);
        }
    }
    if (is_virtual) {
        uint8_t *raw = copy.release();
        tt::UnwindUndo copy_undo(raw, [](void *p) { delete[] (uint8_t *)p; });
        deliver_virtual_long(raw, buflen);
        copy_undo.end();
        delete[] raw;
    } else {
        copy.reset();
    }
    uint32_t f = 0;
    if (tt_peek_u32(&hdr->dwFlags, &f))
        tt_poke<true>(&hdr->dwFlags, (DWORD)((f & ~MHDR_INQUEUE) | (r ? 0 : MHDR_DONE)));
    if (r) return r;
    fire_cb(cb, MOM_DONE, (DWORD_PTR)hdr);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutReset(HANDLE h)
{
    auto *done = try_deque_init_probe() ? new (std::nothrow) std::deque<StreamBuf>() : nullptr;
    if (!done) return MMSYSERR_NOMEM;
    tt::UnwindUndo done_undo(done, [](void *p) { delete static_cast<std::deque<StreamBuf> *>(p); });
    CbInfo cb;
    {
        MidiOutUseSysv u(h);
        MidiOut *o = u.get();
        if (!o) { done_undo.end(); delete done; return MMSYSERR_INVALHANDLE; }
        if (o->strm) {
            cb = { (HANDLE)o, o->cb_type, o->cb, o->inst };
            stream_stop(o->strm, done);
        } else {
            bool is_synth = false;
            {
                tt::SysvScopedLock l(g.lock);
                o->sysex.clear();
                is_synth = (o->kind == PORT_SYNTH);
                if (!is_synth) o->running = 0;
            }
            if (is_synth) release_owned_unlocked(o);   /* this handle's notes: other handles keep theirs */
            done_undo.end();
            delete done;
            return MMSYSERR_NOERROR;
        }
    }
    for (auto &b : *done) fire_cb(cb, MOM_DONE, (DWORD_PTR)b.hdr);
    done_undo.end();
    delete done;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutGetVolume(HANDLE h, DWORD *v)
{
    UINT dev;
    if (!resolve(h, &dev)) return MMSYSERR_INVALHANDLE;
    if (!v || !tt_mem_writable(v, sizeof *v)) return MMSYSERR_INVALPARAM;
    MidiPort p;
    if (dev != MIDI_MAPPER && (!get_out_port(dev, &p) || p.kind != PORT_SYNTH)) return MMSYSERR_NOTSUPPORTED;
    DWORD out = 0;
    { tt::SysvScopedLock l(g.lock); out = dev == MIDI_MAPPER ? g.mapper_volume : g.volume.load(); }
    *v = out;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutSetVolume(HANDLE h, DWORD v)
{
    UINT dev;
    if (!resolve(h, &dev)) return MMSYSERR_INVALHANDLE;
    MidiPort p;
    if (dev != MIDI_MAPPER && (!get_out_port(dev, &p) || p.kind != PORT_SYNTH)) return MMSYSERR_NOTSUPPORTED;
    bool push = false;
    {
        tt::SysvScopedLock ul(g.lock);
        if (dev == MIDI_MAPPER) g.mapper_volume = v;   /* the mapper forwards to the synth */
        g.volume.store(v);
        /* in step with the notes around it (it takes effect at the same latency) */
        if (g.users && g.event) {
            if (ring_try_push_locked(EV_VOLUME, &v, 4)) return MMSYSERR_NOERROR;
            push = true;
        }
    }
    if (!push) return MMSYSERR_NOERROR;
    return ring_push_unlocked(EV_VOLUME, &v, 4, 0, true) ? MMSYSERR_NOERROR : MIDIERR_NOTREADY;
}
static WINAPI TT_NOSP MMRESULT tt_midiOutGetID(HANDLE h, UINT *id)
{
    if (!id || !tt_mem_writable(id, sizeof(*id))) return MMSYSERR_INVALPARAM;
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o) return MMSYSERR_INVALHANDLE;
    *id = o->dev;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiOutMessage(HANDLE h, UINT msg, DWORD_PTR a, DWORD_PTR b)
{
    (void)msg; (void)a; (void)b;
    UINT dev;
    if (!resolve(h, &dev)) return MMSYSERR_INVALHANDLE;
    return MMSYSERR_NOTSUPPORTED;   /* no driver-specific messages */
}
/* the synth keeps every patch loaded: no MIDICAPS_CACHE, so caching is not supported (Windows) */
static WINAPI TT_NOSP MMRESULT tt_midiOutCachePatches(HANDLE h, UINT bank, WORD *patches, UINT flags)
{
    (void)bank;
    if (flags > 4 /* MIDI_CACHE_QUERY */) return MMSYSERR_INVALFLAG;
    if (!patches) return MMSYSERR_INVALPARAM;
    return h && midi_out_handle_valid(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE;
}
static WINAPI TT_NOSP MMRESULT tt_midiOutCacheDrumPatches(HANDLE h, UINT patch, WORD *keys, UINT flags)
{
    (void)patch;
    if (flags > 4 /* MIDI_CACHE_QUERY */) return MMSYSERR_INVALFLAG;
    if (!keys) return MMSYSERR_INVALPARAM;
    return h && midi_out_handle_valid(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE;
}
/* MIDI through connections: supports HMIDIIN -> HMIDIOUT and HMIDIOUT -> HMIDIOUT */
static WINAPI MMRESULT tt_midiConnect(HANDLE in, HANDLE out, void *reserved)
{
    if (!in || !out) { tt_set_last_error(0); return MMSYSERR_INVALHANDLE; }
    MidiOutUseSysv u_out(out);
    if (!u_out.get()) return MMSYSERR_INVALHANDLE;
    MidiOutUseSysv u_in_out(in);
    MidiInUseSysv u_in_in(in);
    if (!u_in_out.get() && !u_in_in.get()) return MMSYSERR_INVALHANDLE;
    if (reserved != nullptr) return MMSYSERR_INVALPARAM;
    tt::SysvScopedLock lk(g_midi_conn_lock);
    for (const auto &p : g_midi_conns) {
        if (p.first == in && p.second == out) return MMSYSERR_NOERROR;
    }
    if (!tt::try_vec_grow(g_midi_conns, g_midi_conns.size() + 1u)) return MMSYSERR_NOMEM;
    g_midi_conns.push_back({ in, out });
    g_midi_conn_count.store(g_midi_conns.size(), std::memory_order_release);
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiDisconnect(HANDLE in, HANDLE out, void *reserved)
{
    if (!in || !out) return MMSYSERR_INVALHANDLE;
    MidiOutUse u_out(out);
    if (!u_out.get()) return MMSYSERR_INVALHANDLE;
    MidiOutUse u_in_out(in);
    MidiInUse u_in_in(in);
    if (!u_in_out.get() && !u_in_in.get()) return MMSYSERR_INVALHANDLE;
    if (reserved != nullptr) return MMSYSERR_INVALPARAM;
    tt::ScopedLock lk(g_midi_conn_lock);
    auto it = std::find(g_midi_conns.begin(), g_midi_conns.end(), std::make_pair(in, out));
    if (it == g_midi_conns.end()) return MMSYSERR_INVALHANDLE;
    g_midi_conns.erase(it);
    g_midi_conn_count.store(g_midi_conns.size(), std::memory_order_release);
    return MMSYSERR_NOERROR;
}

/* ================================================================ midiIn */

static WINAPI TT_NOSP UINT tt_midiInGetNumDevs(void) { return num_in_devs(); }
static WINAPI MMRESULT tt_midiInGetDevCapsW(UINT_PTR id, MIDIINCAPSW_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    UINT copy_sz = size < sizeof(MIDIINCAPSW_) ? size : sizeof(MIDIINCAPSW_);
    if (!caps || !tt_mem_writable(caps, copy_sz)) return MMSYSERR_INVALPARAM;
    UINT dev = 0;
    if (!resolve_in((HANDLE)id, &dev)) return MMSYSERR_BADDEVICEID;
    MIDIINCAPSW_ c;
    fill_in_caps(dev, &c);
    if (!tt_poke_copy(caps, &c, copy_sz)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiInGetDevCapsA(UINT_PTR id, MIDIINCAPSA_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    UINT copy_sz = size < sizeof(MIDIINCAPSA_) ? size : sizeof(MIDIINCAPSA_);
    if (!caps || !tt_mem_writable(caps, copy_sz)) return MMSYSERR_INVALPARAM;
    MIDIINCAPSW_ w;
    if (MMRESULT r = tt_midiInGetDevCapsW(id, &w, sizeof w)) return r;
    MIDIINCAPSA_ a = {};
    a.wMid = w.wMid; a.wPid = w.wPid; a.vDriverVersion = w.vDriverVersion; a.dwSupport = w.dwSupport;
    for (int i = 0; i < 32; i++) a.szPname[i] = (char)w.szPname[i];
    if (!tt_poke_copy(caps, &a, copy_sz)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiInOpen(HANDLE *out, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    DWORD type = flags & CALLBACK_TYPEMASK;
    if (flags & ~(CALLBACK_TYPEMASK | 0x20 /* MIDI_IO_STATUS */)) return MMSYSERR_INVALFLAG;
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_FUNCTION && type != CALLBACK_EVENT)
        return MMSYSERR_INVALFLAG;
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (HANDLE)nullptr)) return MMSYSERR_INVALPARAM;
    MidiPort port;
    if (!get_in_port(id, &port)) return MMSYSERR_BADDEVICEID;
    if (!check_callback(cb, flags)) return MMSYSERR_INVALPARAM;
    if (port.kind == PORT_ALSA_SEQ && tt_process_only_exiter()) return MMSYSERR_NODRIVER;
    constexpr size_t m_chunk = sizeof(MIDIHDR_ *) > 512u ? sizeof(MIDIHDR_ *) : 512u;
    MidiIn *m = tt::try_alloc_probe(sizeof(MidiIn) + m_chunk + 16u * sizeof(void *))
        ? new (std::nothrow) MidiIn() : nullptr;
    if (!m) return MMSYSERR_NOMEM;
    m->dev = id;
    m->kind = port.kind;
    m->cb_type = type;
    m->flags = flags;
    m->cb = cb;
    m->inst = inst;
    if (port.kind == PORT_ALSA_SEQ) {
        if (!load_alsa() || alsa.p_snd_seq_open(&m->alsa_seq, "default", SND_SEQ_OPEN_INPUT, SND_SEQ_NONBLOCK) < 0) {
            delete m;
            return MMSYSERR_NODRIVER;
        }
        alsa.p_snd_seq_set_client_name(m->alsa_seq, "Titania MIDI In");
        m->alsa_port = alsa.p_snd_seq_create_simple_port(m->alsa_seq, "in", SND_SEQ_PORT_CAP_WRITE, SND_SEQ_PORT_TYPE_MIDI_GENERIC);
        if (m->alsa_port < 0 || alsa.p_snd_seq_connect_from(m->alsa_seq, m->alsa_port, port.alsa_client, port.alsa_port) < 0 ||
            alsa.p_snd_midi_event_new(4096, &m->alsa_dec) < 0 || pipe2(m->wake_pipe, O_CLOEXEC | O_NONBLOCK) < 0) {
            if (m->wake_pipe[0] >= 0) { close(m->wake_pipe[0]); close(m->wake_pipe[1]); }
            if (m->alsa_dec) alsa.p_snd_midi_event_free(m->alsa_dec);
            alsa.p_snd_seq_close(m->alsa_seq);
            delete m;
            return MMSYSERR_NODRIVER;
        }
        /* every message with its status byte as MIM_DATA has it (learn.microsoft.com: running status is disabled); ALSA leaves out one that repeats */
        alsa.p_snd_midi_event_no_status(m->alsa_dec, 1);
        DWORD err = 0;
        m->thread = tt_thread_create_native((void *)alsa_in_thread, m, &err);
        if (!m->thread) {
            close(m->wake_pipe[0]); close(m->wake_pipe[1]);
            alsa.p_snd_midi_event_free(m->alsa_dec);
            alsa.p_snd_seq_close(m->alsa_seq);
            delete m;
            return MMSYSERR_NOMEM;
        }
    }
    bool reg_ok = false;
    {
        tt::SysvScopedLock l(in_lock);
        if (tt::try_vec_grow(in_handles, in_handles.size() + 1u)) {
            in_handles.push_back(m);
            reg_ok = true;
        }
    }
    if (!reg_ok || !tt_poke(out, (HANDLE)m)) {
        bool own = !reg_ok;
        bool exiting = false;
        if (reg_ok) {
            tt::UnwindUndo rb_undo(nullptr, [](void *p) {
                if (!p) return;
                tt::PlainLock l(in_lock);
                static_cast<MidiIn *>(p)->closing = false;
                pthread_cond_broadcast(&in_handles_idle);
            }, /*at_end=*/true);
            tt::SysvScopedLock l(in_lock);
            auto it = std::find(in_handles.begin(), in_handles.end(), m);
            if (it != in_handles.end() && !m->closing) {
                own = true;
                m->closing = true;
                m->running = false;
                rb_undo.held(m);
                exiting = tt_process_only_exiter();
                while (!exiting && m->users) {
                    if (tt_process_only_exiter()) { exiting = true; break; }
                    tt_cond_wait_look(&in_handles_idle, &in_lock);
                }
                rb_undo.end();
                it = std::find(in_handles.begin(), in_handles.end(), m);
                if (it != in_handles.end()) in_handles.erase(it);
            }
        }
        if (!own) return MMSYSERR_INVALPARAM;
        exiting = exiting || tt_process_only_exiter();
        if (m->thread) {
            m->quit.store(true, std::memory_order_release);
            char b = 1;
            if (m->wake_pipe[1] >= 0) {
                ssize_t r;
                do { r = write(m->wake_pipe[1], &b, 1); } while (r < 0 && errno == EINTR);
                (void)r;
            }
            exiting = exiting || tt_process_only_exiter();
            if (!exiting) {
                MIDI_API(DWORD (WINAPI *)(HANDLE, DWORD), "kernel32", "WaitForSingleObject")(m->thread, 0xFFFFFFFF);
                MIDI_API(BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle")(m->thread);
            }
        }
        if (!exiting) {
            if (m->wake_pipe[0] >= 0) { close(m->wake_pipe[0]); close(m->wake_pipe[1]); }
            if (m->alsa_dec) alsa.p_snd_midi_event_free(m->alsa_dec);
            if (m->alsa_seq) alsa.p_snd_seq_close(m->alsa_seq);
            tt::kill_magic(m->magic);
            delete m;
        }
        return reg_ok ? MMSYSERR_INVALPARAM : MMSYSERR_NOMEM;
    }
    fire_cb({ (HANDLE)m, m->cb_type, m->cb, m->inst }, MIM_OPEN, 0, 0);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiInClose(HANDLE h)
{
    tt_undo_left();
    MidiIn *m = nullptr;
    bool exiting = false;
    tt::UnwindUndo close_undo(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(in_lock);
        static_cast<MidiIn *>(p)->closing = false;
        pthread_cond_broadcast(&in_handles_idle);
    }, /*at_end=*/true);
    {
        tt::SysvScopedLock l(in_lock);
        m = find_in_locked(h);
        if (!m) return MMSYSERR_INVALHANDLE;
        if (!m->queued.empty()) return MIDIERR_STILLPLAYING;
        m->closing = true;
        m->running = false;
        close_undo.held(m);
        exiting = tt_process_only_exiter();
        while (!exiting && m->users) {
            if (tt_process_only_exiter()) { exiting = true; break; }
            tt_cond_wait_look(&in_handles_idle, &in_lock);
        }
        {
            tt::NoStop ns;
            auto it = std::find(in_handles.begin(), in_handles.end(), m);
            if (it != in_handles.end()) in_handles.erase(it);
            close_undo.end();
        }
    }
    {
        tt::SysvScopedLock lk(g_midi_conn_lock);
        g_midi_conns.erase(std::remove_if(g_midi_conns.begin(), g_midi_conns.end(),
                                          [h](const std::pair<HANDLE, HANDLE> &p) { return p.first == h || p.second == h; }),
                           g_midi_conns.end());
        g_midi_conn_count.store(g_midi_conns.size(), std::memory_order_release);
    }
    bool done = true;
    if (m->thread) {
        uint64_t mfid = __atomic_load_n(&m->worker_fid, __ATOMIC_ACQUIRE);
        bool self = mfid != 0 && mfid == tt_fiber_id();
        {
            tt::SysvScopedLock l(in_lock);
            if (self) m->self_close = true;
            m->quit.store(true, std::memory_order_release);
            char b = 1;
            if (m->wake_pipe[1] >= 0) {
                ssize_t r;
                do { r = write(m->wake_pipe[1], &b, 1); } while (r < 0 && errno == EINTR);
                (void)r;
            }
            if (self) return MMSYSERR_NOERROR;
            while (!m->worker_done && !exiting && !tt_process_only_exiter())
                tt_cond_wait_look(&in_handles_idle, &in_lock);
            done = m->worker_done;
        }
        exiting = exiting || tt_process_only_exiter();
        if (done && !exiting) {
            MIDI_API(BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle")(m->thread);
        }
    }
    CbInfo cb = { (HANDLE)m, m->cb_type, m->cb, m->inst };
    if (done && !exiting) {
        if (m->wake_pipe[0] >= 0) { close(m->wake_pipe[0]); close(m->wake_pipe[1]); }
        if (m->alsa_dec) alsa.p_snd_midi_event_free(m->alsa_dec);
        if (m->alsa_seq) alsa.p_snd_seq_close(m->alsa_seq);
        tt::kill_magic(m->magic);
        delete m;
    }
    fire_cb(cb, MIM_CLOSE, 0, 0);
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiInStart(HANDLE h)
{
    MidiInUse u(h);
    MidiIn *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    tt::ScopedLock l(in_lock);
    if (!m->running) {
        m->start_time = tt_monotonic_100ns_ms();
        m->running = true;
    }
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiInStop(HANDLE h)
{
    MidiInUse u(h);
    MidiIn *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    tt::ScopedLock l(in_lock);
    m->running = false;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiInReset(HANDLE h)
{
    auto *drained = new (std::nothrow) std::vector<MIDIHDR_ *>();
    if (!drained) return MMSYSERR_NOMEM;
    tt::UnwindUndo drained_undo(drained, [](void *p) { delete static_cast<std::vector<MIDIHDR_ *> *>(p); });
    CbInfo cb = {};
    DWORD ts = 0;
    {
        MidiInUseSysv u(h);
        MidiIn *m = u.get();
        if (!m) { drained_undo.end(); delete drained; return MMSYSERR_INVALHANDLE; }
        tt::SysvScopedLock l(in_lock);
        if (!tt::try_vec_grow(*drained, m->queued.size())) {
            drained_undo.end();
            delete drained;
            return MMSYSERR_NOMEM;
        }
        m->running = false;
        cb = { (HANDLE)m, m->cb_type, m->cb, m->inst };
        uint64_t now = tt_monotonic_100ns_ms();
        ts = m->start_time && now >= m->start_time ? (DWORD)((now - m->start_time) / 10000ULL) : 0;
        while (!m->queued.empty()) {
            drained->push_back(m->queued.front());
            m->queued.pop_front();
        }
    }
    for (MIDIHDR_ *hdr : *drained) {
        if (hdr && tt_mem_writable(hdr, HDR_MIN)) {
            hdr_done(hdr);
            fire_cb(cb, MIM_LONGDATA, (DWORD_PTR)hdr, (DWORD_PTR)ts);
        }
    }
    drained_undo.end();
    delete drained;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiInPrepareHeader(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MIDIHDR_ c;
    if (!hdr || size < HDR_MIN || !tt_mem_writable(hdr, HDR_MIN) || !tt_peek_copy(&c, hdr, HDR_MIN)) return MMSYSERR_INVALPARAM;
    if (c.dwBufferLength && (!c.lpData || !midi_buf_writable(c.lpData, c.dwBufferLength))) return MMSYSERR_INVALPARAM;
    MidiInUse u(h);
    MidiIn *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    uint32_t f = c.dwFlags;
    if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
    if (!(f & MHDR_PREPARED)) {
        if (!tt_poke<true>(&hdr->dwFlags, (DWORD)((f & ~(MHDR_DONE | MHDR_INQUEUE)) | MHDR_PREPARED)))
            return MMSYSERR_INVALPARAM;
    }
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiInUnprepareHeader(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    if (!hdr || size < HDR_MIN || !tt_mem_writable(hdr, HDR_MIN)) return MMSYSERR_INVALPARAM;
    MidiInUse u(h);
    MidiIn *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    uint32_t f = 0;
    if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
    if (!(f & MHDR_PREPARED)) return MMSYSERR_NOERROR;
    if (f & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
    if (!tt_poke<true>(&hdr->dwFlags, (DWORD)(f & ~MHDR_PREPARED))) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiInAddBuffer(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MIDIHDR_ c;
    if (!hdr || size < HDR_MIN || !tt_mem_writable(hdr, HDR_MIN) || !tt_peek_copy(&c, hdr, HDR_MIN)) return MMSYSERR_INVALPARAM;
    if (!(c.dwFlags & MHDR_PREPARED)) return MIDIERR_UNPREPARED;
    if (c.dwFlags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
    if (c.dwBufferLength && (!c.lpData || !midi_buf_writable(c.lpData, c.dwBufferLength))) return MMSYSERR_INVALPARAM;
    MidiInUseSysv u(h);
    MidiIn *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    {
        tt::SysvScopedLock l(in_lock);
        if (m->closing) return MMSYSERR_INVALHANDLE;
        if (std::find(m->queued.begin(), m->queued.end(), hdr) != m->queued.end()) return MIDIERR_STILLPLAYING;
        uint32_t f;
        if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
        if (!(f & MHDR_PREPARED)) return MIDIERR_UNPREPARED;
        if (f & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
        if (!tt::try_deque_push_ok(m->queued)) return MMSYSERR_NOMEM;
        if (!tt_poke(&hdr->dwBytesRecorded, (DWORD)0) ||
            !tt_poke(&hdr->dwFlags, (DWORD)((f & ~MHDR_DONE) | MHDR_INQUEUE)))
            return MMSYSERR_INVALPARAM;
        m->queued.push_back(hdr);
    }
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiInGetID(HANDLE h, UINT *id)
{
    if (!id || !tt_mem_writable(id, sizeof(*id))) return MMSYSERR_INVALPARAM;
    MidiInUse u(h);
    MidiIn *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    *id = m->dev;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiInMessage(HANDLE h, UINT msg, DWORD_PTR a, DWORD_PTR b)
{
    (void)msg; (void)a; (void)b;
    UINT dev = 0;
    if (!resolve_in(h, &dev)) return MMSYSERR_BADDEVICEID;
    return MMSYSERR_NOTSUPPORTED;
}

/* ================================================================ midiStream */

static WINAPI MMRESULT tt_midiStreamOpen(HANDLE *out, UINT *id, DWORD n, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (HANDLE)nullptr)) return MMSYSERR_INVALPARAM;
    if (!id || n != 1 || !tt_mem_readable(id, sizeof(*id))) return MMSYSERR_INVALPARAM;
    DWORD type = flags & CALLBACK_TYPEMASK;
    if (flags & ~CALLBACK_TYPEMASK) return MMSYSERR_INVALFLAG;
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_FUNCTION && type != CALLBACK_EVENT)
        return MMSYSERR_INVALFLAG;
    if (*id >= num_out_devs() && *id != MIDI_MAPPER) return MMSYSERR_BADDEVICEID;
    if (!check_callback(cb, flags)) return MMSYSERR_INVALPARAM;
    return open_handle(out, *id, cb, inst, flags, true);
}
static WINAPI TT_NOSP MMRESULT tt_midiStreamClose(HANDLE h)
{
    return close_handle(h, true);
}
static WINAPI MMRESULT tt_midiStreamOut(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOutUseSysv u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    MIDIHDR_ c;
    if (!hdr || size < HDR_MIN || !tt_mem_writable(hdr, HDR_MIN) || !tt_peek_copy(&c, hdr, HDR_MIN) || !c.lpData) return MMSYSERR_INVALPARAM;
    if (c.dwBytesRecorded > c.dwBufferLength || c.dwBytesRecorded % 4) return MMSYSERR_INVALPARAM;
    if (c.dwBufferLength && !midi_buf_readable(c.lpData, c.dwBufferLength)) return MMSYSERR_INVALPARAM;
    if (!(c.dwFlags & MHDR_PREPARED)) return MIDIERR_UNPREPARED;
    Stream *s = o->strm;
    {
        tt::SysvScopedLock l(s->lock);
        uint32_t f;
        if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
        if (f & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
        if (!tt::try_deque_push_ok(s->q)) return MMSYSERR_NOMEM;
        if (!tt_poke(&hdr->dwFlags, (DWORD)((f & ~MHDR_DONE) | MHDR_INQUEUE | MHDR_ISSTRM))) return MMSYSERR_INVALPARAM;
        s->q.push_back({ hdr, c.lpData, c.dwBytesRecorded });
    }
    pthread_cond_broadcast(&s->cv);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamPause(HANDLE h)
{
    MidiOutUseSysv u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    bool was_playing = false;
    {
        tt::SysvScopedLock l(o->strm->lock);
        if (o->strm->playing) {
            o->strm->rebase(tt_monotonic_100ns_ms());
            o->strm->playing = false;
            was_playing = true;
        }
    }
    if (was_playing && o->kind == PORT_SYNTH)
        release_owned_unlocked(o);   /* a paused stream must not leave a chord hanging */
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiStreamRestart(HANDLE h)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    {
        tt::ScopedLock l(o->strm->lock);
        if (!o->strm->playing) { o->strm->base_time = tt_monotonic_100ns_ms(); o->strm->playing = true; }
    }
    pthread_cond_broadcast(&o->strm->cv);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamStop(HANDLE h)
{
    auto *done = try_deque_init_probe() ? new (std::nothrow) std::deque<StreamBuf>() : nullptr;
    if (!done) return MMSYSERR_NOMEM;
    tt::UnwindUndo done_undo(done, [](void *p) { delete static_cast<std::deque<StreamBuf> *>(p); });
    CbInfo cb;
    {
        MidiOutUseSysv u(h);
        MidiOut *o = u.get();
        if (!o || !o->strm) { done_undo.end(); delete done; return MMSYSERR_INVALHANDLE; }
        cb = { (HANDLE)o, o->cb_type, o->cb, o->inst };
        stream_stop(o->strm, done);
    }
    for (auto &b : *done) fire_cb(cb, MOM_DONE, (DWORD_PTR)b.hdr);
    done_undo.end();
    delete done;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiStreamPosition(HANDLE h, MMTIME_ *t, UINT size)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    if (!t || size != sizeof(MMTIME_) || !tt_mem_writable(t, sizeof(MMTIME_))) return MMSYSERR_INVALPARAM;
    MMTIME_ local = {};
    if (!tt_peek_copy(&local, t, sizeof local)) return MMSYSERR_INVALPARAM;
    Stream *s = o->strm;
    {
        tt::ScopedLock l(s->lock);
        uint64_t now = tt_monotonic_100ns_ms();
        double ticks = s->ticks(now), ms = s->ms(now);
        switch (local.wType) {
        case TIME_TICKS: local.u.ticks = (DWORD)ticks; break;
        case TIME_MIDI:
            if (!s->smpte() && (s->timediv & 0x7FFF) >= 4) {   /* song position pointer: sixteenth notes, rounded */
                DWORD q = (s->timediv & 0x7FFF) / 4;
                local.u.midi.songptrpos = (DWORD)(((DWORD)ticks + q / 2) / q);
                break;
            }
            local.wType = TIME_MS; local.u.ms = (DWORD)ms;
            break;
        case TIME_SMPTE:
            if (s->smpte()) {
                int fps = -(signed char)(s->timediv >> 8);
                DWORD total = (DWORD)ms;
                local.u.smpte.hour = (BYTE)(total / 3600000); local.u.smpte.min = (BYTE)(total / 60000 % 60); local.u.smpte.sec = (BYTE)(total / 1000 % 60);
                local.u.smpte.frame = (BYTE)(total % 1000 * (DWORD)fps / 1000); local.u.smpte.fps = (BYTE)fps;
                break;
            }
            [[fallthrough]];
        default: local.wType = TIME_MS; local.u.ms = (DWORD)ms; break;
        }
    }
    if (!tt_poke_copy(t, &local, sizeof local)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_midiStreamProperty(HANDLE h, BYTE *data, DWORD prop)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    bool set = prop & MIDIPROP_SET, get = prop & MIDIPROP_GET;
    DWORD what = prop & ~(MIDIPROP_SET | MIDIPROP_GET);
    if (!data || set == get || (what != MIDIPROP_TEMPO && what != MIDIPROP_TIMEDIV)) return MMSYSERR_INVALPARAM;
    MIDIPROP_ local = {};
    if ((get && !tt_mem_writable(data, sizeof(MIDIPROP_))) || !tt_peek_copy(&local, data, sizeof local)) return MMSYSERR_INVALPARAM;
    if (local.cbStruct != sizeof(MIDIPROP_)) return MMSYSERR_INVALPARAM;
    Stream *s = o->strm;
    {
        tt::ScopedLock l(s->lock);
        if (what == MIDIPROP_TEMPO) {
            if (get) local.value = s->tempo;
            else {
                if (!local.value) return MMSYSERR_INVALPARAM;   /* bug: a tempo of 0 made the clock inf/NaN */
                s->rebase(tt_monotonic_100ns_ms()); s->tempo = local.value;
            }
        } else {
            if (get) local.value = s->timediv;
            else {
                if (s->playing || !local.value) return MMSYSERR_INVALPARAM;   /* not while playing (Windows) */
                s->timediv = local.value;
            }
        }
    }
    if (get && !tt_poke_copy(data, &local, sizeof local)) return MMSYSERR_INVALPARAM;
    pthread_cond_broadcast(&s->cv);
    return MMSYSERR_NOERROR;
}

TT_EXPORTS("winmm", winmm_midi,
    TT_X(midiOutGetNumDevs), TT_X(midiOutGetDevCapsW), TT_X(midiOutGetDevCapsA), TT_X(midiOutOpen), TT_X(midiOutClose),
    TT_X(midiOutShortMsg), TT_X(midiOutLongMsg), TT_X(midiOutPrepareHeader), TT_X(midiOutUnprepareHeader), TT_X(midiOutReset),
    TT_X(midiOutGetVolume), TT_X(midiOutSetVolume), TT_X(midiOutGetID), TT_X(midiOutMessage), TT_X(midiOutCachePatches),
    TT_X(midiOutCacheDrumPatches), TT_X(midiConnect), TT_X(midiDisconnect),
    TT_X(midiInGetNumDevs), TT_X(midiInGetDevCapsW), TT_X(midiInGetDevCapsA), TT_X(midiInOpen), TT_X(midiInClose),
    TT_X(midiInReset), TT_X(midiInStart), TT_X(midiInStop), TT_X(midiInPrepareHeader), TT_X(midiInUnprepareHeader),
    TT_X(midiInAddBuffer), TT_X(midiInGetID), TT_X(midiInMessage),
    TT_X(midiStreamOpen), TT_X(midiStreamClose), TT_X(midiStreamOut), TT_X(midiStreamPause), TT_X(midiStreamRestart),
    TT_X(midiStreamStop), TT_X(midiStreamPosition), TT_X(midiStreamProperty))

/* for the MCI sequencer: a short message played at its due time (100 ns, not in the future) */
UINT tt_midi_short_at(HANDLE h, DWORD msg, uint64_t when)
{
    {
        tt::SysvScopedLock l(g.lock);
        MidiOut *o = find_locked(h);
        if (!o) return MMSYSERR_INVALHANDLE;
        MMRESULT r = send_short_try_locked(o, &o->running, msg, when);
        if (r == MMSYSERR_NOERROR) return r;
    }
    MidiOutUseSysv u(h);
    MidiOut *o = u.get();
    if (!o) return MMSYSERR_INVALHANDLE;
    return send_short_unlocked(o, &o->running, msg, when);
}
