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
#include "mmcss.h"
#include "winmm_int.h"
#include "midi_synth.h"
#include <algorithm>
#include <atomic>
#include <deque>
#include <vector>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

using namespace tt_wmm;

namespace {

typedef UINT MMRESULT;
constexpr MMRESULT MMSYSERR_NOERROR = 0, MMSYSERR_BADDEVICEID = 2, MMSYSERR_NOMEM = 7, MMSYSERR_INVALHANDLE = 5, MMSYSERR_NODRIVER = 6,
    MMSYSERR_NOTSUPPORTED = 8, MMSYSERR_INVALFLAG = 10, MMSYSERR_INVALPARAM = 11, MIDIERR_UNPREPARED = 64, MIDIERR_STILLPLAYING = 65, MIDIERR_NOTREADY = 67;
constexpr DWORD MHDR_DONE = 1, MHDR_PREPARED = 2, MHDR_INQUEUE = 4, MHDR_ISSTRM = 8;
constexpr UINT MOM_OPEN = 0x3C7, MOM_CLOSE = 0x3C8, MOM_DONE = 0x3C9, MOM_POSITIONCB = 0x3CA;
constexpr DWORD CALLBACK_NULL = 0, CALLBACK_TYPEMASK = 0x70000, CALLBACK_WINDOW = 0x10000, CALLBACK_THREAD = 0x20000, CALLBACK_FUNCTION = 0x30000,
    CALLBACK_EVENT = 0x50000;
constexpr UINT MIDI_MAPPER = 0xFFFFFFFF, NUM_DEVS = 1;
constexpr DWORD MEVT_F_LONG = 0x80000000, MEVT_F_CALLBACK = 0x40000000;
constexpr BYTE MEVT_SHORTMSG = 0x00, MEVT_TEMPO = 0x01, MEVT_LONGMSG = 0x80;
constexpr DWORD MIDIPROP_SET = 0x80000000, MIDIPROP_GET = 0x40000000, MIDIPROP_TIMEDIV = 1, MIDIPROP_TEMPO = 2;
constexpr UINT TIME_MS = 1, TIME_SMPTE = 8, TIME_MIDI = 0x10, TIME_TICKS = 0x20;

#pragma pack(push, 1)   /* mmsystem.h packs its structures to 1 byte */
struct MIDIHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags; MIDIHDR_ *lpNext; DWORD_PTR reserved; DWORD dwOffset; DWORD_PTR dwReserved[8]; };
struct MIDIOUTCAPSW_ { WORD wMid, wPid; UINT vDriverVersion; WCHAR szPname[32]; WORD wTechnology, wVoices, wNotes, wChannelMask; DWORD dwSupport; };
struct MIDIOUTCAPSA_ { WORD wMid, wPid; UINT vDriverVersion; char szPname[32]; WORD wTechnology, wVoices, wNotes, wChannelMask; DWORD dwSupport; };
struct MMTIME_ { UINT wType; union { DWORD ms, sample, cb, ticks; struct { BYTE hour, min, sec, frame, fps, dummy, pad[2]; } smpte; struct { DWORD songptrpos; } midi; } u; };
struct MIDIPROP_ { DWORD cbStruct, value; };
#pragma pack(pop)
constexpr UINT HDR_MIN = offsetof(MIDIHDR_, dwOffset);   /* the pre-stream MIDIHDR size Windows still accepts */
static_assert(sizeof(MIDIHDR_) == (sizeof(void *) == 8 ? 112 : 64));

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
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
enum : uint8_t { EV_SHORT = 1, EV_SYSEX = 2, EV_NOTES_OFF = 3, EV_VOLUME = 4, EV_RELEASE = 5 };   /* EV_RELEASE: a handle's notes (bitmap) and sustain */
constexpr uint32_t RING = 1u << 20, MAX_SYSEX = 1u << 16, EV_HDR = 12;   /* events wait in it for their frame: room for ~65000 */

struct Synth {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* handle table and producers (never taken by the render thread) */
    pthread_mutex_t life = PTHREAD_MUTEX_INITIALIZER;   /* start/stop of the render thread */
    int users = 0;
    tt_midi::Engine *engine = nullptr;   /* created by the first render thread, kept for the process */
    unsigned rate = 0;
    alignas(64) std::atomic<uint32_t> w{0};
    alignas(64) std::atomic<uint32_t> r{0};
    alignas(64) uint8_t ring[RING];
    std::atomic<uint32_t> volume{0xFFFFFFFF};   /* midiOutSetVolume on the synth */
    uint32_t mapper_volume = 0xFFFFFFFF;        /* what midiOutGetVolume reports for the mapper */
    std::atomic<bool> idle{false};              /* the stream is stopped: producers wake the thread */
    /* render thread */
    HANDLE thread = nullptr, event = nullptr;
    std::atomic<bool> quit{false};
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    bool ready = false;
    bool stopping = false;
    HRESULT init_hr = S_OK;
};
Synth g;

/* appends one event; false when the render thread has not made room within 200 ms. Called with g.lock held. */
bool ring_push(uint8_t type, const void *data, uint32_t len, uint64_t when = 0)
{
    uint32_t need = EV_HDR + ((len + 3) & ~3u);
    for (int tries = 0; ; tries++) {
        uint32_t w = g.w.load(std::memory_order_relaxed), r = g.r.load(std::memory_order_acquire);
        if (RING - (w - r) >= need) {
            uint32_t head = ((uint32_t)type << 24) | len;
            uint64_t stamp = tt_monotonic_100ns();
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
            if (g.idle.load(std::memory_order_seq_cst) && g.event) api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(g.event);
            return true;
        }
        /* full: a flood faster than real time (the render thread drains due events even when the
         * server takes nothing). Windows never blocks here: give up after ~30 ms, holding the lock
         * (bug: up to a second per message, the lock dropped meanwhile) */
        if (tries >= 30) return false;
        api<void (WINAPI *)(DWORD)>("kernel32", "Sleep")(1);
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
        if (mix) api<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree")(mix);
        g.engine = tt_midi::create_engine(g.rate);   /* a SoundFont loads here: before the thread is realtime */
        TT_TRACE("midi: %s synthesiser at %u Hz\n", g.engine->name(), g.rate);
    }
    WAVEFORMATEX_ fmt = { 3 /* IEEE float */, 2, g.rate, g.rate * 8, 8, 32, 0 };
    if (hr == S_OK) {
        /* a roomy buffer that the thread fills only as far as the server needs (see fill) */
        hr = ss.client->Initialize(0, 0x80040000u /* AUTOCONVERTPCM | EVENTCALLBACK */, 1500000 /* 150 ms */, 0, &fmt, nullptr);
    }
    if (hr == S_OK) hr = ss.client->SetEventHandle(g.event);
    if (hr == S_OK) hr = ss.client->GetBufferSize(&ss.bufsize);
    if (hr == S_OK) hr = ss.client->GetService(IID_IAudioRenderClient_, (void **)&ss.render);
    if (dev) dev->Release();
    if (en) en->Release();
    if (hr != S_OK) close_session(ss);
    return hr;
}

DWORD WINAPI render_thread(void *)
{
    api<HRESULT (WINAPI *)(void *, DWORD)>("ole32", "CoInitializeEx")(nullptr, 0);
    Session ss;
    HRESULT hr = open_session(ss, true);
    if (hr == S_OK) {
        g.engine->reset(0);
        /* render away what an engine still fades out from the previous session (FluidSynth ramps
         * killed voices down instead of cutting them) */
        static float discard[2 * 512];
        for (unsigned done = 0; done < g.rate / 20; done += 512) g.engine->render(discard, 512);
        g.r.store(g.w.load());   /* nothing from an earlier session */
    }
    /* realtime only after the SoundFont load, and before midiOutOpen returns: the scheduling broker
     * (a D-Bus round trip) and the dump file run before midiOutOpen returns, so the notes an
     * application sends right after the open do not wait behind them */
    void *mmcss = hr == S_OK ? tt_mmcss_begin("Pro Audio") : nullptr;
    int dump = -1;
    if (const char *path = hr == S_OK ? getenv("TITANIA_MIDI_DUMP") : nullptr) {
        dump = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (dump >= 0) {   /* a WAV header with open-ended sizes: float stereo at the stream's rate */
            uint8_t h[44] = { 'R', 'I', 'F', 'F', 0xFF, 0xFF, 0xFF, 0xFF, 'W', 'A', 'V', 'E', 'f', 'm', 't', ' ', 16, 0, 0, 0, 3, 0, 2, 0 };
            memcpy(h + 24, &g.rate, 4);
            uint32_t avg = g.rate * 8; memcpy(h + 28, &avg, 4);
            h[32] = 8; h[34] = 32;
            memcpy(h + 36, "data\xFF\xFF\xFF\xFF", 8);
            ssize_t w;
            do { w = write(dump, h, 44); } while (w < 0 && errno == EINTR);
            if (w != 44) { close(dump); dump = -1; }
        }
    }
    uint32_t vol_cur = g.volume.load();   /* midiOutSetVolume: from here on its events, applied at their frames */
    {
        tt::ScopedLock l(g.life);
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
            ssize_t w;
            do { w = write(dump, zero, (size_t)k * 8); } while (w < 0 && errno == EINTR);
            if (w < 0) { close(dump); dump = -1; }
            left -= k;
        }
    };
    struct { bool valid = false; double first = 0, lag = 0, inserted = 0; } aud;
    auto dump_track = [&](uint64_t now, uint64_t consumed) {
        if (dump < 0) return;
        if (!aud.valid) { aud.first = (double)now - (double)consumed * 1e7 / g.rate; aud.lag = aud.inserted = 0; aud.valid = true; return; }
        double raw = ((double)now - aud.first) * g.rate / 1e7 - (double)consumed;   /* wall-clock frames the server did not take */
        if (raw - aud.inserted > g.rate * 0.25) aud.lag = raw;   /* a stall: at once */
        else aud.lag += (raw - aud.lag) * 0.05;
        if (aud.lag - aud.inserted > g.rate / 100) { dump_gap(aud.lag - aud.inserted); aud.inserted = aud.lag; }
    };
    bool stats_on = getenv("TITANIA_MIDI_STATS") != nullptr;
    Stats st;
    static uint8_t scratch[MAX_SYSEX];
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
            ring_get(r + EV_HDR, scratch, len);
            float before = master;
            apply_sysex(e, scratch, len, &master);
            if (master != before) {
                if (in_block) { gain(seg, pos); seg = pos; }
                set_gain(false);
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
        uint32_t r = g.r.load(std::memory_order_relaxed), w = g.w.load(std::memory_order_acquire);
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
        g.r.store(r, std::memory_order_release);
        uint64_t frames = last_discard ? (now - last_discard) * rate / 10000000 : 0;
        if (frames > rate) frames = rate;
        for (uint64_t done = 0; done < frames; done += 512) e->render(discard, 512);
        last_discard = now;
    };
    double last_target = 0;
    auto wait = api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
    ss.client->Start();
    while (!g.quit.load(std::memory_order_acquire)) {
        if (g.idle.load(std::memory_order_acquire)) {   /* stopped: wait for an event, then start again on a fresh clock */
            wait(g.event, 0xFFFFFFFF);
            if (g.quit.load()) break;
            if (g.r.load(std::memory_order_relaxed) == g.w.load(std::memory_order_seq_cst)) continue;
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
            while (!g.quit.load() && open_session(ss, false) != S_OK) {
                if (!reopen_logged) { tt_log("midi: the audio device went away; reopening (%u Hz)\n", rate); reopen_logged = true; }
                discard_due(tt_monotonic_100ns());
                wait(g.event, 200);
            }
            reopen_logged = false;
            if (g.quit.load()) break;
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
        dump_track(t0, written - pad);
        out = (float *)buf;
        pos = 0; seg = 0; in_block = true;
        bool any = false;
        uint64_t s0 = tt_monotonic_100ns();
        uint32_t r = g.r.load(std::memory_order_relaxed), w = g.w.load(std::memory_order_acquire);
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
                if (off < -1) { st.late++; if (!fixed_lat && -off < rate / 20) lat = std::min<int64_t>(lat + (int64_t)(-off) + rate / 1000, rate / 5); }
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
        g.r.store(r, std::memory_order_release);
        in_block = false;
        /* nothing sounding: skip synthesis, but only after 2 s, so reverb and chorus tails ring out */
        bool quiet = !any && !e->active_voices();
        if (!quiet) quiet_since = 0; else if (!quiet_since) quiet_since = t0;
        bool silent = quiet && pos == 0 && t0 - quiet_since > 20000000;
        if (!silent) { if (room > pos) e->render(out + 2 * pos, room - pos); }
        uint64_t sdt = tt_monotonic_100ns() - s0;
        if (!silent) gain(seg, room);
        else set_gain(false);
        uint64_t dt = tt_monotonic_100ns() - t0;   /* the dump (a debug aid) is not counted */
        if (dump >= 0) {
            if (silent) memset(out, 0, (size_t)room * 8);
            ssize_t w;
            do { w = write(dump, out, (size_t)room * 8); } while (w < 0 && errno == EINTR);
            if (w < 0) { close(dump); dump = -1; }
        }
        ss.render->ReleaseBuffer(room, silent && dump < 0 ? 2 /* AUDCLNT_BUFFERFLAGS_SILENT */ : 0);
        written += room;
        st.calls++; st.total += dt; st.frames += room; st.synth_total += sdt;
        if (dt > st.max) st.max = dt;
        if (sdt > st.synth_max) st.synth_max = sdt;
        /* nothing sounding for 2 s: stop the stream and sleep until the next event */
        if (silent) {
            if (!idle_since) idle_since = t0;
            else if (t0 - idle_since > 20000000) {
                g.idle.store(true, std::memory_order_seq_cst);
                if (g.r.load(std::memory_order_relaxed) != g.w.load(std::memory_order_seq_cst)) g.idle.store(false, std::memory_order_relaxed);   /* an event raced in */
                else { ss.client->Stop(); idle_since = t0 + (uint64_t)pad * 10000000 / rate; }   /* silent from here (dump_gap) */
            }
        } else idle_since = 0;
    }
    close_session(ss);
    if (dump >= 0) close(dump);
    if (__builtin_expect(stats_on || tt_debug, 0))
        tt_log("midi: %s synthesiser: %llu render callbacks, %llu frames, average %.1f us, max %.1f us (synthesis average %.1f us, max %.1f us); latency %.1f ms, %llu late events\n",
               e->name(), (unsigned long long)st.calls, (unsigned long long)st.frames, st.calls ? st.total / 10.0 / st.calls : 0.0, st.max / 10.0,
               st.calls ? st.synth_total / 10.0 / st.calls : 0.0, st.synth_max / 10.0, 1000.0 * lat / rate, (unsigned long long)st.late);
    tt_mmcss_end(mmcss);
    return 0;
}

/* every opener waits for the render thread's start and gets its result (bug: a second opener
 * returned while the first was still starting the thread, and kept a handle after a failed start) */
MMRESULT synth_acquire()
{
    tt::ScopedLock l(g.life);
    while (g.stopping) pthread_cond_wait(&g.cv, &g.life);
    bool first = false;
    { tt::ScopedLock gl(g.lock); first = (g.users++ == 0); }
    if (first) {
        g.quit = false; g.ready = false; g.idle = false;
        HANDLE ev = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
        { tt::ScopedLock gl(g.lock); g.event = ev; }
        g.thread = ev ? api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(nullptr, 0, render_thread, nullptr, 0, nullptr) : nullptr;
        if (!g.thread) { g.init_hr = E_OUTOFMEMORY; g.ready = true; }
    }
    while (!g.ready) pthread_cond_wait(&g.cv, &g.life);
    HRESULT hr = g.init_hr;
    if (hr == S_OK) return MMSYSERR_NOERROR;
    bool last = false;
    { tt::ScopedLock gl(g.lock); last = (--g.users == 0); }
    if (last) {
        tt_log("midi: no audio stream for the synthesiser (hr %#x)\n", (unsigned)hr);
        HANDLE th = g.thread;
        g.thread = nullptr;
        g.ready = false;
        g.stopping = true;
        l.unlock();
        auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
        if (th) { api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(th, 0xFFFFFFFF); close_h(th); }
        HANDLE ev;
        { tt::ScopedLock gl(g.lock); ev = g.event; g.event = nullptr; }
        if (ev) close_h(ev);
        {
            tt::ScopedLock l2(g.life);
            g.stopping = false;
        }
        pthread_cond_broadcast(&g.cv);
    }
    return hr == E_OUTOFMEMORY ? MMSYSERR_NOMEM : MMSYSERR_NODRIVER;
}
void synth_release()
{
    HANDLE th = nullptr, ev = nullptr;
    {
        tt::ScopedLock l(g.life);
        while (g.stopping) pthread_cond_wait(&g.cv, &g.life);
        {
            tt::ScopedLock gl(g.lock);
            if (--g.users) return;
            ev = g.event;
        }
        g.quit = true;
        th = g.thread;
        g.thread = nullptr;
        g.ready = false;
        g.stopping = true;
    }
    if (ev) api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(ev);
    auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (th) {
        api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(th, 0xFFFFFFFF);   /* no timeout: never free under it */
        close_h(th);
    }
    {
        tt::ScopedLock gl(g.lock);
        ev = g.event;
        g.event = nullptr;
    }
    if (ev) close_h(ev);
    {
        tt::ScopedLock l(g.life);
        g.stopping = false;
    }
    pthread_cond_broadcast(&g.cv);
}

/* ================================================================ handles */
struct Stream;
struct MidiOut {
    uint32_t magic = 0x4D4F5554;   /* 'MOUT' */
    UINT dev = 0;                  /* 0 or MIDI_MAPPER, as opened */
    DWORD cb_type = 0;
    DWORD_PTR cb = 0, inst = 0;
    BYTE running = 0;              /* running status of midiOutShortMsg */
    std::vector<uint8_t> sysex;    /* a SysEx message continued across midiOutLongMsg calls */
    Stream *strm = nullptr;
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
struct MidiOutUse {
    MidiOut *o = nullptr;
    explicit MidiOutUse(HANDLE h)
    {
        tt::ScopedLock l(g.lock);
        if (MidiOut *x = find_locked(h)) { o = x; o->users++; }
    }
    ~MidiOutUse()
    {
        if (!o) return;
        tt::ScopedLock l(g.lock);
        if (!--o->users && o->closing) pthread_cond_broadcast(&handles_idle);
    }
    MidiOutUse(const MidiOutUse &) = delete;
    MidiOutUse &operator=(const MidiOutUse &) = delete;
    MidiOut *get() const { return o; }
};

struct CbInfo { HANDLE h; DWORD type; DWORD_PTR cb, inst; };
void fire_cb(const CbInfo &c, UINT msg, DWORD_PTR p1)
{
    switch (c.type) {
    case CALLBACK_FUNCTION:
        if (c.cb) ((void (WINAPI *)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))c.cb)(c.h, msg, c.inst, p1, 0);
        break;
    case CALLBACK_WINDOW:   /* a null window gets nothing (Windows; Wine's midi tests) */
        if (c.cb) api<BOOL (WINAPI *)(HANDLE, UINT, WPARAM, LPARAM)>("user32", "PostMessageW")((HANDLE)c.cb, msg, (WPARAM)c.h, (LPARAM)p1);
        break;
    case CALLBACK_THREAD: api<BOOL (WINAPI *)(DWORD, UINT, WPARAM, LPARAM)>("user32", "PostThreadMessageW")((DWORD)c.cb, msg, (WPARAM)c.h, (LPARAM)p1); break;
    case CALLBACK_EVENT: api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")((HANDLE)c.cb); break;
    }
}
void callback(MidiOut *o, UINT msg, DWORD_PTR p1)
{
    fire_cb({ (HANDLE)o, o->cb_type, o->cb, o->inst }, msg, p1);
}

/* a short message with running status resolved; system common/realtime messages do nothing on a synth. Called with g.lock held. */
MMRESULT send_short(MidiOut *o, BYTE *running, DWORD msg, uint64_t when = 0)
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
    /* the handle's notes change only once the message is queued (bug: a dropped note-off left the
     * note unreleasable by close/reset) */
    if (!ring_push(EV_SHORT, &msg, 4, when)) return MIDIERR_NOTREADY;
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
    return MMSYSERR_NOERROR;
}
/* note-offs for what this handle has sounding, sustain off where it held the pedal. Called with g.lock held. */
void release_owned(MidiOut *o)
{
    /* one event however many notes (bug: one blocking push per note on close/reset) */
    uint8_t bits[16 * 16 + 2];
    memcpy(bits, o->on, 256);
    bits[256] = (uint8_t)o->sustain; bits[257] = (uint8_t)(o->sustain >> 8);
    bool any = o->sustain;
    for (unsigned i = 0; i < 256 && !any; i++) any = bits[i];
    if (!any || ring_push(EV_RELEASE, bits, sizeof bits)) { memset(o->on, 0, sizeof o->on); o->sustain = 0; }
    o->running = 0;
}
/* raw MIDI bytes of a long message: complete SysEx messages go to the synthesiser, a message cut at
 * the end of the buffer is kept for the next one; SysEx too long for the ring is ignored. Called with g.lock held. */
MMRESULT send_long(MidiOut *o, const BYTE *p, DWORD n, uint64_t when = 0)
{
    for (DWORD i = 0; i < n; i++) {
        BYTE b = p[i];
        if (b == 0xF0) { o->sysex.clear(); o->sysex.push_back(b); continue; }
        if (b >= 0xF8) continue;   /* realtime bytes may sit anywhere */
        if (o->sysex.empty()) continue;
        if (b & 0x80 && b != 0xF7) { o->sysex.clear(); continue; }   /* another status byte cuts the message */
        if (o->sysex.size() < MAX_SYSEX) o->sysex.push_back(b);
        if (b == 0xF7) {
            bool fits = o->sysex.size() < MAX_SYSEX;   /* bug: SysEx too long for the ring answered MIDIERR_NOTREADY */
            bool ok = !fits || ring_push(EV_SYSEX, o->sysex.data(), (uint32_t)o->sysex.size(), when);
            o->sysex.clear();
            if (!ok) return MIDIERR_NOTREADY;
        }
    }
    return MMSYSERR_NOERROR;
}

bool check_callback(DWORD_PTR cb, DWORD flags)
{
    return (flags & CALLBACK_TYPEMASK) != CALLBACK_WINDOW || !cb || api<BOOL (WINAPI *)(HANDLE)>("user32", "IsWindow")((HANDLE)cb);
}

/* the device a handle or device ID stands for: 0 (the synth) or MIDI_MAPPER; false: neither */
bool resolve(HANDLE h, UINT *dev)
{
    {
        tt::ScopedLock l(g.lock);
        if (MidiOut *o = find_locked(h)) { *dev = o->dev; return true; }
    }
    UINT_PTR v = (UINT_PTR)h;
    if (v < NUM_DEVS) { *dev = (UINT)v; return true; }
    if ((UINT)v == MIDI_MAPPER && (v >> 31 >> 1 == 0 || v == (UINT_PTR)-1)) { *dev = MIDI_MAPPER; return true; }
    return false;
}

/* ================================================================ streams */
struct Stream {
    MidiOut *out = nullptr;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv;
    std::deque<MIDIHDR_ *> q;
    DWORD off = 0;                 /* next event in q.front() */
    bool playing = false, quit = false, idle = true, self_close = false;
    DWORD tempo = 500000, timediv = 24;
    double base_ticks = 0, base_ms = 0, last_tick = 0;
    uint64_t base_time = 0;
    BYTE running = 0;
    HANDLE thread = nullptr;
    DWORD tid = 0;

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
    ts.tv_sec += (time_t)(us / 1000000LL);
    ts.tv_nsec += (long)((us % 1000000LL) * 1000LL);
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    pthread_cond_clockwait(cv, m, CLOCK_MONOTONIC, &ts);
}

DWORD WINAPI player(void *arg)
{
    Stream *s = (Stream *)arg;
    tt_mmcss_scope mmcss("Audio");
    pthread_mutex_lock(&s->lock);
    while (!s->quit) {
        if (!s->playing || s->q.empty()) {
            if (s->q.empty()) s->idle = true;
            pthread_cond_wait(&s->cv, &s->lock);
            continue;
        }
        MIDIHDR_ *h = s->q.front();
        if (h->dwBytesRecorded < s->off || h->dwBytesRecorded - s->off < 12) {   /* the header is played */
            s->q.pop_front();
            s->off = 0;
            h->dwFlags = (h->dwFlags & ~MHDR_INQUEUE) | MHDR_DONE;
            pthread_mutex_unlock(&s->lock);
            callback(s->out, MOM_DONE, (DWORD_PTR)h);
            pthread_mutex_lock(&s->lock);
            continue;
        }
        const BYTE *e = (const BYTE *)h->lpData + s->off;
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
        bool whole = size <= h->dwBytesRecorded - s->off;
        s->off = whole ? s->off + size : h->dwBytesRecorded;
        BYTE type = (BYTE)(ev >> 24) & ~0x40;
        if (type == MEVT_SHORTMSG) {
            tt::ScopedLock gl(g.lock);
            send_short(s->out, &s->running, ev & 0xFFFFFF, when);
        } else if (type == MEVT_TEMPO) {
            /* a tempo of 0 is ignored (bug: it made the clock inf/NaN for the rest of the stream) */
            if (ev & 0xFFFFFF) { s->rebase(when > now ? now : when); s->tempo = ev & 0xFFFFFF; }
        } else if (type == MEVT_LONGMSG && whole) {
            tt::ScopedLock gl(g.lock);
            send_long(s->out, e + 12, ev & 0xFFFFFF, when);
        }
        if (ev & MEVT_F_CALLBACK) {
            h->dwOffset = at;
            pthread_mutex_unlock(&s->lock);
            callback(s->out, MOM_POSITIONCB, (DWORD_PTR)h);
            pthread_mutex_lock(&s->lock);
        }
    }
    bool self = s->self_close;
    MidiOut *o = s->out;
    pthread_mutex_unlock(&s->lock);
    if (self) {
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(s->thread);
        delete s;
        {
            tt::ScopedLock gl(g.lock);
            release_owned(o);
        }
        callback(o, MOM_CLOSE, 0);
        tt::kill_magic(o->magic);
        delete o;
        synth_release();
    }
    return 0;
}

/* returns every queued header (DONE, MOM_DONE), the clock to zero, paused; notes off */
void stream_stop(Stream *s, std::vector<MIDIHDR_ *> *done_out = nullptr)
{
    std::vector<MIDIHDR_ *> local_done;
    std::vector<MIDIHDR_ *> &done = done_out ? *done_out : local_done;
    {
        tt::ScopedLock l(s->lock);
        for (auto *h : s->q) { h->dwFlags = (h->dwFlags & ~MHDR_INQUEUE) | MHDR_DONE; done.push_back(h); }
        s->q.clear();
        s->off = 0;
        s->playing = false;
        s->base_ticks = s->base_ms = s->last_tick = 0;
        s->idle = true;
    }
    pthread_cond_broadcast(&s->cv);
    {
        tt::ScopedLock l(g.lock);
        release_owned(s->out);
    }
    if (!done_out) for (auto *h : done) callback(s->out, MOM_DONE, (DWORD_PTR)h);
}

MMRESULT open_handle(HANDLE *out, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags, bool stream)
{
    MMRESULT r = synth_acquire();
    if (r) return r;
    MidiOut *o = new MidiOut();
    o->dev = id == MIDI_MAPPER ? MIDI_MAPPER : 0;
    o->cb_type = flags & CALLBACK_TYPEMASK; o->cb = cb; o->inst = inst;
    if (stream) {
        Stream *s = new Stream();
        s->out = o;
        o->strm = s;
        s->thread = api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(nullptr, 0, player, s, 0, &s->tid);
        if (!s->thread) {
            delete s;
            delete o;
            synth_release();
            return MMSYSERR_NOMEM;
        }
    }
    {
        tt::ScopedLock l(g.lock);
        handles.push_back(o);
    }
    *out = (HANDLE)o;
    callback(o, MOM_OPEN, 0);
    return MMSYSERR_NOERROR;
}

/* Active midiConnect handle pairs (lock order: MidiOutUse ref held before g_midi_conn_lock; never take g.lock under g_midi_conn_lock) */
static pthread_mutex_t g_midi_conn_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<HANDLE, HANDLE>> g_midi_conns;

MMRESULT close_handle(HANDLE h, bool is_stream = false)
{
    /* Fast path for midiOutClose on a busy stream: avoid transiently setting closing=true
     * while buffers remain queued. */
    if (!is_stream) {
        MidiOutUse u(h);
        MidiOut *chk = u.get();
        if (!chk) return MMSYSERR_INVALHANDLE;
        if (chk->strm) {
            tt::ScopedLock sl(chk->strm->lock);
            if (!chk->strm->q.empty()) return MIDIERR_STILLPLAYING;
        }
    }
    MidiOut *o = nullptr;
    {
        tt::ScopedLock l(g.lock);
        o = find_locked(h);
        if (!o || (is_stream && !o->strm)) return MMSYSERR_INVALHANDLE;
        o->closing = true;
        while (o->users != 0) pthread_cond_wait(&handles_idle, &g.lock);
    }
    {
        tt::ScopedLock lk(g_midi_conn_lock);
        g_midi_conns.erase(std::remove_if(g_midi_conns.begin(), g_midi_conns.end(),
                                          [h](const std::pair<HANDLE, HANDLE> &p) { return p.first == h || p.second == h; }),
                           g_midi_conns.end());
    }
    if (o->strm) {   /* lock order: a stream's lock before g.lock (the player sends events holding it) */
        if (is_stream) {
            stream_stop(o->strm);
        } else {
            bool busy = false;
            {
                tt::ScopedLock sl(o->strm->lock);
                busy = !o->strm->q.empty();
            }
            if (busy) {
                tt::ScopedLock l(g.lock);
                o->closing = false;
                return MIDIERR_STILLPLAYING;
            }
        }
    }
    {
        tt::ScopedLock l(g.lock);
        auto it = std::find(handles.begin(), handles.end(), o);
        if (it != handles.end()) handles.erase(it);
    }
    if (Stream *s = o->strm) {
        bool self = api<DWORD (WINAPI *)()>("kernel32", "GetCurrentThreadId")() == s->tid;
        {
            tt::ScopedLock l(s->lock);
            s->quit = true;
            if (self) s->self_close = true;
        }
        pthread_cond_broadcast(&s->cv);
        if (self) return MMSYSERR_NOERROR;
        api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(s->thread, 0xFFFFFFFF);   /* never free under the player */
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(s->thread);
        delete s;
    }
    {
        tt::ScopedLock l(g.lock);
        release_owned(o);
    }
    callback(o, MOM_CLOSE, 0);
    tt::kill_magic(o->magic);
    delete o;
    synth_release();
    return MMSYSERR_NOERROR;
}

void fill_caps(UINT dev, MIDIOUTCAPSW_ *c)
{
    memset(c, 0, sizeof *c);
    c->wMid = 1;   /* MM_MICROSOFT */
    c->vDriverVersion = 0x0100;
    c->wChannelMask = 0xFFFF;
    c->dwSupport = 0x1 | 0x2;   /* MIDICAPS_VOLUME | MIDICAPS_LRVOLUME */
    const char *name;
    if (dev == MIDI_MAPPER) { c->wPid = 1 /* MM_MIDI_MAPPER */; c->wTechnology = 5 /* MOD_MAPPER */; name = "Microsoft MIDI Mapper"; }
    else { c->wPid = 27 /* MM_MSFT_GENERIC_MIDISYNTH */; c->wTechnology = 7 /* MOD_SWSYNTH */; c->wVoices = c->wNotes = 32; name = "Microsoft GS Wavetable Synth"; }
    for (int i = 0; name[i]; i++) c->szPname[i] = (WCHAR)name[i];
}

MMRESULT check_hdr(MidiOut *o, MIDIHDR_ *h, UINT size)
{
    if (!o) return MMSYSERR_INVALHANDLE;
    if (!h || size < HDR_MIN) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}

} // namespace

/* ================================================================ midiOut */

static WINAPI UINT tt_midiOutGetNumDevs(void) { return NUM_DEVS; }
static WINAPI MMRESULT tt_midiOutGetDevCapsW(UINT_PTR id, MIDIOUTCAPSW_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    UINT copy_sz = size < sizeof(MIDIOUTCAPSW_) ? size : sizeof(MIDIOUTCAPSW_);
    if (!caps || !tt_mem_writable(caps, copy_sz)) return MMSYSERR_INVALPARAM;
    UINT dev;
    if (!resolve((HANDLE)id, &dev)) return MMSYSERR_BADDEVICEID;
    MIDIOUTCAPSW_ c;
    fill_caps(dev, &c);
    memcpy(caps, &c, copy_sz);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutGetDevCapsA(UINT_PTR id, MIDIOUTCAPSA_ *caps, UINT size)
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
    memcpy(caps, &a, copy_sz);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutOpen(HANDLE *out, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    DWORD type = flags & CALLBACK_TYPEMASK;
    if (flags & ~CALLBACK_TYPEMASK) return MMSYSERR_INVALFLAG;
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_FUNCTION && type != CALLBACK_EVENT)
        return MMSYSERR_INVALFLAG;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return MMSYSERR_INVALPARAM;
    *out = nullptr;
    if (id >= NUM_DEVS && id != MIDI_MAPPER) return MMSYSERR_BADDEVICEID;
    if (!check_callback(cb, flags)) return MMSYSERR_INVALPARAM;
    return open_handle(out, id, cb, inst, flags, false);
}
static WINAPI MMRESULT tt_midiOutClose(HANDLE h) { return close_handle(h); }
static WINAPI MMRESULT tt_midiOutShortMsg(HANDLE h, DWORD msg)
{
    tt::ScopedLock l(g.lock);
    MidiOut *o = find_locked(h);
    if (!o) return MMSYSERR_INVALHANDLE;
    return send_short(o, &o->running, msg);
}
static WINAPI MMRESULT tt_midiOutPrepareHeader(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (MMRESULT r = check_hdr(o, hdr, size)) return r;
    if (o->strm && hdr->dwBufferLength > 0x10000) return MMSYSERR_INVALPARAM;   /* a stream buffer holds at most 64 KiB */
    if (!(hdr->dwFlags & MHDR_PREPARED)) hdr->dwFlags = (hdr->dwFlags & ~(MHDR_DONE | MHDR_INQUEUE)) | MHDR_PREPARED;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutUnprepareHeader(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (MMRESULT r = check_hdr(o, hdr, size)) return r;
    if (!(hdr->dwFlags & MHDR_PREPARED)) return MMSYSERR_NOERROR;   /* not prepared: nothing changes */
    if (hdr->dwFlags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
    hdr->dwFlags &= ~MHDR_PREPARED;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutLongMsg(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    if (!hdr || size < HDR_MIN || !tt_mem_writable(hdr, HDR_MIN)) return MMSYSERR_INVALPARAM;
    if (!(hdr->dwFlags & MHDR_PREPARED)) return MIDIERR_UNPREPARED;
    CbInfo cb;
    {
        tt::ScopedLock l(g.lock);
        MidiOut *o = find_locked(h);
        if (MMRESULT r = check_hdr(o, hdr, size)) return r;
        if (hdr->dwFlags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
        if (hdr->dwBufferLength && (!hdr->lpData || !tt_mem_readable(hdr->lpData, hdr->dwBufferLength))) return MMSYSERR_INVALPARAM;
        hdr->dwFlags = (hdr->dwFlags & ~MHDR_DONE) | MHDR_INQUEUE;
        MMRESULT r = send_long(o, (const BYTE *)hdr->lpData, hdr->dwBufferLength);
        hdr->dwFlags = (hdr->dwFlags & ~MHDR_INQUEUE) | (r ? 0 : MHDR_DONE);
        if (r) return r;
        cb = { (HANDLE)o, o->cb_type, o->cb, o->inst };
    }
    fire_cb(cb, MOM_DONE, (DWORD_PTR)hdr);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutReset(HANDLE h)
{
    std::vector<MIDIHDR_ *> done;
    CbInfo cb;
    {
        MidiOutUse u(h);
        MidiOut *o = u.get();
        if (!o) return MMSYSERR_INVALHANDLE;
        if (o->strm) {
            cb = { (HANDLE)o, o->cb_type, o->cb, o->inst };
            stream_stop(o->strm, &done);
        } else {
            tt::ScopedLock l(g.lock);
            o->sysex.clear();
            release_owned(o);   /* this handle's notes: other handles keep theirs */
            return MMSYSERR_NOERROR;
        }
    }
    for (auto *hd : done) fire_cb(cb, MOM_DONE, (DWORD_PTR)hd);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutGetVolume(HANDLE h, DWORD *v)
{
    UINT dev;
    if (!resolve(h, &dev)) return MMSYSERR_INVALHANDLE;
    if (!v || !tt_mem_writable(v, sizeof *v)) return MMSYSERR_INVALPARAM;
    DWORD out = 0;
    { tt::ScopedLock l(g.lock); out = dev == MIDI_MAPPER ? g.mapper_volume : g.volume.load(); }
    *v = out;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutSetVolume(HANDLE h, DWORD v)
{
    UINT dev;
    if (!resolve(h, &dev)) return MMSYSERR_INVALHANDLE;
    tt::ScopedLock ul(g.lock);
    if (dev == MIDI_MAPPER) g.mapper_volume = v;   /* the mapper forwards to the synth */
    g.volume.store(v);
    /* in step with the notes around it (it takes effect at the same latency) */
    bool ok = (g.users && g.event) ? ring_push(EV_VOLUME, &v, 4) : true;
    return ok ? MMSYSERR_NOERROR : MIDIERR_NOTREADY;
}
static WINAPI MMRESULT tt_midiOutGetID(HANDLE h, UINT *id)
{
    if (!id || !tt_mem_writable(id, sizeof(*id))) return MMSYSERR_INVALPARAM;
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o) return MMSYSERR_INVALHANDLE;
    *id = o->dev;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutMessage(HANDLE h, UINT msg, DWORD_PTR a, DWORD_PTR b)
{
    UINT dev;
    if (!resolve(h, &dev)) return MMSYSERR_INVALHANDLE;
    return MMSYSERR_NOTSUPPORTED;   /* no driver-specific messages */
}
/* the synth keeps every patch loaded: no MIDICAPS_CACHE, so caching is not supported (Windows) */
static WINAPI MMRESULT tt_midiOutCachePatches(HANDLE h, UINT bank, WORD *patches, UINT flags)
{
    (void)bank;
    if (flags > 4 /* MIDI_CACHE_QUERY */) return MMSYSERR_INVALFLAG;
    if (!patches) return MMSYSERR_INVALPARAM;
    return MidiOutUse(h).get() ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE;
}
static WINAPI MMRESULT tt_midiOutCacheDrumPatches(HANDLE h, UINT patch, WORD *keys, UINT flags)
{
    (void)patch;
    if (flags > 4 /* MIDI_CACHE_QUERY */) return MMSYSERR_INVALFLAG;
    if (!keys) return MMSYSERR_INVALPARAM;
    return MidiOutUse(h).get() ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE;
}
/* MIDI through connections: hold MidiOutUse refs across g_midi_conn_lock to prevent close race */
static WINAPI MMRESULT tt_midiConnect(HANDLE in, HANDLE out, void *reserved)
{
    if (!in || !out) { tt_set_last_error(0); return MMSYSERR_INVALHANDLE; }
    MidiOutUse u_out(out), u_in(in);
    if (!u_out.get() || !u_in.get()) return MMSYSERR_INVALHANDLE;
    if (reserved != nullptr) return MMSYSERR_INVALPARAM;
    tt::ScopedLock lk(g_midi_conn_lock);
    for (const auto &p : g_midi_conns) {
        if (p.first == in && p.second == out) return MMSYSERR_NOERROR;
    }
    g_midi_conns.push_back({ in, out });
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiDisconnect(HANDLE in, HANDLE out, void *reserved)
{
    if (!in || !out) return MMSYSERR_INVALHANDLE;
    MidiOutUse u_out(out), u_in(in);
    if (!u_out.get() || !u_in.get()) return MMSYSERR_INVALHANDLE;
    if (reserved != nullptr) return MMSYSERR_INVALPARAM;
    tt::ScopedLock lk(g_midi_conn_lock);
    auto it = std::find(g_midi_conns.begin(), g_midi_conns.end(), std::make_pair(in, out));
    if (it == g_midi_conns.end()) return MMSYSERR_INVALHANDLE;
    g_midi_conns.erase(it);
    return MMSYSERR_NOERROR;
}

/* ================================================================ midiStream */

static WINAPI MMRESULT tt_midiStreamOpen(HANDLE *out, UINT *id, DWORD n, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return MMSYSERR_INVALPARAM;
    *out = nullptr;
    if (!id || n != 1 || !tt_mem_readable(id, sizeof(*id))) return MMSYSERR_INVALPARAM;
    if (*id >= NUM_DEVS && *id != MIDI_MAPPER) return MMSYSERR_BADDEVICEID;
    if (!check_callback(cb, flags)) return MMSYSERR_INVALPARAM;
    return open_handle(out, *id, cb, inst, flags, true);
}
static WINAPI MMRESULT tt_midiStreamClose(HANDLE h)
{
    return close_handle(h, true);
}
static WINAPI MMRESULT tt_midiStreamOut(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    if (!hdr || size < HDR_MIN || !tt_mem_writable(hdr, HDR_MIN) || !hdr->lpData) return MMSYSERR_INVALPARAM;
    if (hdr->dwBytesRecorded > hdr->dwBufferLength || hdr->dwBytesRecorded % 4) return MMSYSERR_INVALPARAM;
    if (hdr->dwBufferLength && !tt_mem_readable(hdr->lpData, hdr->dwBufferLength)) return MMSYSERR_INVALPARAM;
    if (!(hdr->dwFlags & MHDR_PREPARED)) return MIDIERR_UNPREPARED;
    Stream *s = o->strm;
    {
        tt::ScopedLock l(s->lock);
        if (hdr->dwFlags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
        hdr->dwFlags = (hdr->dwFlags & ~MHDR_DONE) | MHDR_INQUEUE | MHDR_ISSTRM;
        s->q.push_back(hdr);
    }
    pthread_cond_broadcast(&s->cv);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamPause(HANDLE h)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    tt::ScopedLock l(o->strm->lock);
    if (o->strm->playing) {
        o->strm->rebase(tt_monotonic_100ns());
        o->strm->playing = false;
        /* the stream's sounding notes end, as Wine's winmm (which follows Windows' stream player)
         * does: a paused stream must not leave a chord hanging (lock order: stream, then synth) */
        tt::ScopedLock gl(g.lock);
        release_owned(o);
    }
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamRestart(HANDLE h)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    {
        tt::ScopedLock l(o->strm->lock);
        if (!o->strm->playing) { o->strm->base_time = tt_monotonic_100ns(); o->strm->playing = true; }
    }
    pthread_cond_broadcast(&o->strm->cv);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamStop(HANDLE h)
{
    std::vector<MIDIHDR_ *> done;
    CbInfo cb;
    {
        MidiOutUse u(h);
        MidiOut *o = u.get();
        if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
        cb = { (HANDLE)o, o->cb_type, o->cb, o->inst };
        stream_stop(o->strm, &done);
    }
    for (auto *hd : done) fire_cb(cb, MOM_DONE, (DWORD_PTR)hd);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamPosition(HANDLE h, MMTIME_ *t, UINT size)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    if (!t || size != sizeof(MMTIME_) || !tt_mem_writable(t, sizeof(MMTIME_))) return MMSYSERR_INVALPARAM;
    MMTIME_ local = *t;
    Stream *s = o->strm;
    {
        tt::ScopedLock l(s->lock);
        uint64_t now = tt_monotonic_100ns();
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
    *t = local;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamProperty(HANDLE h, BYTE *data, DWORD prop)
{
    MidiOutUse u(h);
    MidiOut *o = u.get();
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    bool set = prop & MIDIPROP_SET, get = prop & MIDIPROP_GET;
    DWORD what = prop & ~(MIDIPROP_SET | MIDIPROP_GET);
    if (!data || set == get || (what != MIDIPROP_TEMPO && what != MIDIPROP_TIMEDIV)) return MMSYSERR_INVALPARAM;
    if (get ? !tt_mem_writable(data, sizeof(MIDIPROP_)) : !tt_mem_readable(data, sizeof(MIDIPROP_))) return MMSYSERR_INVALPARAM;
    MIDIPROP_ local = {};
    memcpy(&local, data, sizeof local);
    if (local.cbStruct != sizeof(MIDIPROP_)) return MMSYSERR_INVALPARAM;
    Stream *s = o->strm;
    {
        tt::ScopedLock l(s->lock);
        if (what == MIDIPROP_TEMPO) {
            if (get) local.value = s->tempo;
            else {
                if (!local.value) return MMSYSERR_INVALPARAM;   /* bug: a tempo of 0 made the clock inf/NaN */
                s->rebase(tt_monotonic_100ns()); s->tempo = local.value;
            }
        } else {
            if (get) local.value = s->timediv;
            else {
                if (s->playing || !local.value) return MMSYSERR_INVALPARAM;   /* not while playing (Windows) */
                s->timediv = local.value;
            }
        }
    }
    if (get) memcpy(data, &local, sizeof local);
    pthread_cond_broadcast(&s->cv);
    return MMSYSERR_NOERROR;
}

TT_EXPORTS("winmm", winmm_midi,
    TT_X(midiOutGetNumDevs), TT_X(midiOutGetDevCapsW), TT_X(midiOutGetDevCapsA), TT_X(midiOutOpen), TT_X(midiOutClose),
    TT_X(midiOutShortMsg), TT_X(midiOutLongMsg), TT_X(midiOutPrepareHeader), TT_X(midiOutUnprepareHeader), TT_X(midiOutReset),
    TT_X(midiOutGetVolume), TT_X(midiOutSetVolume), TT_X(midiOutGetID), TT_X(midiOutMessage), TT_X(midiOutCachePatches),
    TT_X(midiOutCacheDrumPatches), TT_X(midiConnect), TT_X(midiDisconnect),
    TT_X(midiStreamOpen), TT_X(midiStreamClose), TT_X(midiStreamOut), TT_X(midiStreamPause), TT_X(midiStreamRestart),
    TT_X(midiStreamStop), TT_X(midiStreamPosition), TT_X(midiStreamProperty))

/* for the MCI sequencer: a short message played at its due time (100 ns, not in the future) */
UINT tt_midi_short_at(HANDLE h, DWORD msg, uint64_t when)
{
    tt::ScopedLock l(g.lock);
    MidiOut *o = find_locked(h);
    if (!o) return MMSYSERR_INVALHANDLE;
    return send_short(o, &o->running, msg, when);
}
