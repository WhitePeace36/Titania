/*
 * winmm MIDI output: the "Microsoft GS Wavetable Synth" (device 0) and the MIDI mapper, as on
 * Windows since Vista, on Titania's software synthesiser (src/midi_synth.h) and WASAPI.
 *
 * Synthesiser: one per process, shared by every open handle (as the GS synth is). The first open
 * starts its render thread, the last close stops it. midiOutShortMsg/LongMsg and the stream
 * players only append events to a lock-free single-consumer ring (producers serialise on a mutex
 * among themselves); the render thread drains the ring at the start of each period and renders
 * into an event-driven shared-mode stream on the default render endpoint (IAudioClient3, 5 ms
 * period, three periods buffered), so it never waits for an application thread. SysEx GM/GS/XG
 * resets and master volume are handled here, other SysEx goes to the engine. midiOutSetVolume
 * scales the output (left/right words); the mapper reports 0xFFFFFFFF until set, as Windows' does.
 *
 * midiOutLongMsg is synchronous: the header is DONE (MOM_DONE) when the call returns.
 *
 * Streams (midiStream*): each stream handle has a player thread that walks the queued MIDIHDRs'
 * MIDIEVENTs in time (tempo/time division, PPQN or SMPTE), sends them to the synthesiser, posts
 * MOM_POSITIONCB for MEVT_F_CALLBACK events (dwOffset = the event's offset) and MOM_DONE per header.
 * The stream clock runs only while playing: a pause holds it, midiStreamStop sets it to zero.
 * Streams open paused, as on Windows.
 *
 * Debug knobs: TITANIA_MIDI_SYNTH=builtin|fluidsynth, TITANIA_SOUNDFONT=path,
 * TITANIA_MIDI_DUMP=file.wav (writes what the synthesiser renders), TITANIA_MIDI_STATS=1 (render
 * callback times on stderr when the synthesiser stops).
 */
#include "titania.h"
#include "com.h"
#include "mmcss.h"
#include "winmm_int.h"
#include "midi_synth.h"
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <vector>
#include <chrono>
#include <fcntl.h>
#include <unistd.h>

using namespace tt_wmm;

namespace {

typedef UINT MMRESULT;
constexpr MMRESULT MMSYSERR_NOERROR = 0, MMSYSERR_BADDEVICEID = 2, MMSYSERR_INVALHANDLE = 5, MMSYSERR_NODRIVER = 6,
    MMSYSERR_NOTSUPPORTED = 8, MMSYSERR_INVALPARAM = 11, MIDIERR_UNPREPARED = 64, MIDIERR_STILLPLAYING = 65, MIDIERR_NOTREADY = 67;
constexpr DWORD MHDR_DONE = 1, MHDR_PREPARED = 2, MHDR_INQUEUE = 4, MHDR_ISSTRM = 8;
constexpr UINT MOM_OPEN = 0x3C7, MOM_CLOSE = 0x3C8, MOM_DONE = 0x3C9, MOM_POSITIONCB = 0x3CA;
constexpr DWORD CALLBACK_TYPEMASK = 0x70000, CALLBACK_WINDOW = 0x10000, CALLBACK_THREAD = 0x20000, CALLBACK_FUNCTION = 0x30000,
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
inline DWORD rd32(const BYTE *p) { DWORD v; memcpy(&v, p, 4); return v; }

TT_GUID(CLSID_MMDeviceEnumerator_, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
TT_GUID(IID_IMMDeviceEnumerator_, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
TT_GUID(IID_IAudioClient_, 0x1CB9AD4C, 0xDBFA, 0x4C32, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2);
TT_GUID(IID_IAudioClient3_, 0x7ED4EE07, 0x8E67, 0x4CD4, 0x8C, 0x1A, 0x2B, 0x7A, 0x59, 0x87, 0xAD, 0x42);
TT_GUID(IID_IAudioRenderClient_, 0xF294ACFC, 0x3146, 0x4483, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2);

/* ================================================================ event ring (many producers, one consumer) */
enum : uint8_t { EV_SHORT = 1, EV_SYSEX = 2, EV_NOTES_OFF = 3 };
constexpr uint32_t RING = 1u << 16, MAX_SYSEX = RING / 4;

struct Synth {
    std::mutex lock;                     /* handle table and producers (never taken by the render thread) */
    std::mutex life;                     /* start/stop of the render thread */
    int users = 0;
    tt_midi::Engine *engine = nullptr;   /* created by the first render thread, kept for the process */
    unsigned rate = 0;
    alignas(64) std::atomic<uint32_t> w{0};
    alignas(64) std::atomic<uint32_t> r{0};
    alignas(64) uint8_t ring[RING];
    std::atomic<uint32_t> volume{0xFFFFFFFF};   /* midiOutSetVolume on the synth */
    uint32_t mapper_volume = 0xFFFFFFFF;        /* what midiOutGetVolume reports for the mapper */
    /* render thread */
    HANDLE thread = nullptr, event = nullptr;
    std::atomic<bool> quit{false};
    std::condition_variable cv;
    bool ready = false;
    HRESULT init_hr = S_OK;
};
Synth g;

/* appends one event; false when the render thread has not made room within 200 ms. Called with g.lock held. */
bool ring_push(std::unique_lock<std::mutex> &l, uint8_t type, const void *data, uint32_t len)
{
    uint32_t need = 4 + ((len + 3) & ~3u);
    for (int tries = 0; ; tries++) {
        uint32_t w = g.w.load(std::memory_order_relaxed), r = g.r.load(std::memory_order_acquire);
        if (RING - (w - r) >= need) {
            uint32_t head = ((uint32_t)type << 24) | len;
            auto put = [&](uint32_t at, const void *src, uint32_t n) {
                uint32_t o = at & (RING - 1), first = n < RING - o ? n : RING - o;
                memcpy(g.ring + o, src, first);
                memcpy(g.ring, (const uint8_t *)src + first, n - first);
            };
            put(w, &head, 4);
            if (len) put(w + 4, data, len);
            g.w.store(w + need, std::memory_order_release);
            return true;
        }
        if (tries >= 200) return false;
        l.unlock();
        api<void (WINAPI *)(DWORD)>("kernel32", "Sleep")(1);
        l.lock();
    }
}

/* ================================================================ the render thread */
struct Stats { uint64_t calls = 0, total = 0, max = 0, frames = 0, synth_max = 0, synth_total = 0; };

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

/* everything queued so far goes to the engine (render thread; no locks, no allocation) */
void drain(tt_midi::Engine *e, float *master, uint8_t *scratch)
{
    uint32_t r = g.r.load(std::memory_order_relaxed), w = g.w.load(std::memory_order_acquire);
    auto get = [&](uint32_t at, void *dst, uint32_t n) {
        uint32_t o = at & (RING - 1), first = n < RING - o ? n : RING - o;
        memcpy(dst, g.ring + o, first);
        memcpy((uint8_t *)dst + first, g.ring, n - first);
    };
    while (r != w) {
        uint32_t head;
        get(r, &head, 4);
        uint32_t len = head & 0xFFFFFF;
        switch (head >> 24) {
        case EV_SHORT: { uint32_t m; get(r + 4, &m, 4); e->short_msg(m); break; }
        case EV_SYSEX: get(r + 4, scratch, len); apply_sysex(e, scratch, len, master); break;
        case EV_NOTES_OFF: e->all_notes_off(); break;
        }
        r += 4 + ((len + 3) & ~3u);
    }
    g.r.store(r, std::memory_order_release);
}

DWORD WINAPI render_thread(void *)
{
    tt_mmcss_scope mmcss("Pro Audio");
    api<HRESULT (WINAPI *)(void *, DWORD)>("ole32", "CoInitializeEx")(nullptr, 0);
    IMMDeviceEnumerator_ *en = nullptr;
    IMMDevice_ *dev = nullptr;
    IAudioClient3_ *client = nullptr;
    IAudioRenderClient_ *render = nullptr;
    UINT32 bufsize = 0;
    HRESULT hr = tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
    if (hr == S_OK) hr = en->GetDefaultAudioEndpoint(0 /* eRender */, 0 /* eConsole */, &dev);
    if (hr == S_OK) hr = dev->Activate(IID_IAudioClient3_, 1, nullptr, (void **)&client);
    if (hr == S_OK && !g.engine) {
        WAVEFORMATEX_ *mix = nullptr;
        g.rate = client->GetMixFormat(&mix) == S_OK && mix ? mix->nSamplesPerSec : 48000;
        if (mix) api<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree")(mix);
        g.engine = tt_midi::create_engine(g.rate);
        TT_TRACE("midi: %s synthesiser at %u Hz\n", g.engine->name(), g.rate);
    }
    WAVEFORMATEX_ fmt = { 3 /* IEEE float */, 2, g.rate, g.rate * 8, 8, 32, 0 };
    if (hr == S_OK) {
        hr = client->InitializeSharedAudioStream(0x40000 /* EVENTCALLBACK */, g.rate / 200 /* 5 ms */, &fmt, nullptr);
        if (hr != S_OK) hr = client->Initialize(0, 0x40000, 0, 0, &fmt, nullptr);
    }
    if (hr == S_OK) hr = client->SetEventHandle(g.event);
    if (hr == S_OK) hr = client->GetBufferSize(&bufsize);
    if (hr == S_OK) hr = client->GetService(IID_IAudioRenderClient_, (void **)&render);
    if (dev) dev->Release();
    if (en) en->Release();
    if (hr == S_OK) {
        g.engine->reset(0);
        /* render away what an engine still fades out from the previous session (FluidSynth ramps
         * killed voices down instead of cutting them) */
        static float discard[2 * 512];
        for (unsigned done = 0; done < g.rate / 20; done += 512) g.engine->render(discard, 512);
        g.r.store(g.w.load());   /* nothing from an earlier session */
    }
    {
        std::lock_guard<std::mutex> l(g.life);
        g.init_hr = hr;
        g.ready = true;
    }
    g.cv.notify_all();
    if (hr != S_OK) {
        if (client) client->Release();
        return 1;
    }
    int dump = -1;
    if (const char *path = getenv("TITANIA_MIDI_DUMP")) {
        dump = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (dump >= 0) {   /* a WAV header with open-ended sizes: float stereo at the stream's rate */
            uint8_t h[44] = { 'R', 'I', 'F', 'F', 0xFF, 0xFF, 0xFF, 0xFF, 'W', 'A', 'V', 'E', 'f', 'm', 't', ' ', 16, 0, 0, 0, 3, 0, 2, 0 };
            memcpy(h + 24, &g.rate, 4);
            uint32_t avg = g.rate * 8; memcpy(h + 28, &avg, 4);
            h[32] = 8; h[34] = 32;
            memcpy(h + 36, "data\xFF\xFF\xFF\xFF", 8);
            if (write(dump, h, 44) != 44) { close(dump); dump = -1; }
        }
    }
    bool stats_on = getenv("TITANIA_MIDI_STATS") != nullptr;
    Stats st;
    static uint8_t scratch[MAX_SYSEX];
    float master = 1.0f;
    tt_midi::Engine *e = g.engine;
    auto wait = api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
    client->Start();
    while (!g.quit.load(std::memory_order_acquire)) {
        wait(g.event, 20);
        uint64_t t0 = tt_monotonic_100ns();
        drain(e, &master, scratch);
        UINT32 pad = 0;
        if (client->GetCurrentPadding(&pad) != S_OK) continue;
        UINT32 room = bufsize > pad ? bufsize - pad : 0;
        BYTE *buf;
        if (!room || render->GetBuffer(room, &buf) != S_OK) continue;
        float *out = (float *)buf;
        uint64_t s0 = tt_monotonic_100ns();
        e->render(out, room);
        uint64_t sdt = tt_monotonic_100ns() - s0;
        st.synth_total += sdt;
        if (sdt > st.synth_max) st.synth_max = sdt;
        uint32_t vol = g.volume.load(std::memory_order_relaxed);
        float gl = (float)(vol & 0xFFFF) / 65535.0f * master, gr = (float)(vol >> 16) / 65535.0f * master;
        if (gl != 1.0f || gr != 1.0f)
            for (UINT32 i = 0; i < room; i++) { out[2 * i] *= gl; out[2 * i + 1] *= gr; }
        uint64_t dt = tt_monotonic_100ns() - t0;   /* the dump (a debug aid) is not counted */
        if (dump >= 0 && write(dump, out, (size_t)room * 8) < 0) { close(dump); dump = -1; }
        render->ReleaseBuffer(room, 0);
        st.calls++; st.total += dt; st.frames += room;
        if (dt > st.max) st.max = dt;
    }
    client->Stop();
    if (dump >= 0) close(dump);
    if (stats_on || tt_debug)
        tt_log("midi: %s synthesiser: %llu render callbacks, %llu frames, average %.1f us, max %.1f us (synthesis average %.1f us, max %.1f us; period %.1f ms)\n",
               e->name(), (unsigned long long)st.calls, (unsigned long long)st.frames, st.calls ? st.total / 10.0 / st.calls : 0.0, st.max / 10.0,
               st.calls ? st.synth_total / 10.0 / st.calls : 0.0, st.synth_max / 10.0, g.rate ? 1000.0 * bufsize / 3 / g.rate : 0.0);
    render->Release();
    client->Release();
    return 0;
}

MMRESULT synth_acquire()
{
    std::unique_lock<std::mutex> l(g.life);
    if (g.users++) return MMSYSERR_NOERROR;
    g.quit = false; g.ready = false;
    g.event = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
    g.thread = api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(nullptr, 0, render_thread, nullptr, 0, nullptr);
    g.cv.wait(l, [] { return g.ready; });
    if (g.init_hr == S_OK) return MMSYSERR_NOERROR;
    tt_log("midi: no audio stream for the synthesiser (hr %#x)\n", (unsigned)g.init_hr);
    api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(g.thread, 5000);
    auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    close_h(g.thread); close_h(g.event);
    g.thread = g.event = nullptr;
    g.users--;
    return MMSYSERR_NODRIVER;
}
void synth_release()
{
    std::lock_guard<std::mutex> l(g.life);
    if (--g.users) return;
    g.quit = true;
    api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(g.event);
    api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(g.thread, 5000);
    auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    close_h(g.thread); close_h(g.event);
    g.thread = g.event = nullptr;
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
};
std::vector<MidiOut *> handles;   /* under g.lock */
MidiOut *find_locked(HANDLE h) { for (auto *o : handles) if ((HANDLE)o == h) return o; return nullptr; }
MidiOut *find(HANDLE h) { std::lock_guard<std::mutex> l(g.lock); return find_locked(h); }

void callback(MidiOut *o, UINT msg, DWORD_PTR p1)
{
    switch (o->cb_type) {
    case CALLBACK_FUNCTION:
        if (o->cb) ((void (WINAPI *)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))o->cb)((HANDLE)o, msg, o->inst, p1, 0);
        break;
    case CALLBACK_WINDOW:   /* a null window gets nothing (Windows; Wine's midi tests) */
        if (o->cb) api<BOOL (WINAPI *)(HANDLE, UINT, WPARAM, LPARAM)>("user32", "PostMessageW")((HANDLE)o->cb, msg, (WPARAM)o, (LPARAM)p1);
        break;
    case CALLBACK_THREAD: api<BOOL (WINAPI *)(DWORD, UINT, WPARAM, LPARAM)>("user32", "PostThreadMessageW")((DWORD)o->cb, msg, (WPARAM)o, (LPARAM)p1); break;
    case CALLBACK_EVENT: api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")((HANDLE)o->cb); break;
    }
}

/* a short message with running status resolved; system common/realtime messages do nothing on a synth */
MMRESULT send_short(std::unique_lock<std::mutex> &l, BYTE *running, DWORD msg)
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
    return ring_push(l, EV_SHORT, &msg, 4) ? MMSYSERR_NOERROR : MIDIERR_NOTREADY;
}
/* raw MIDI bytes of a long message: complete SysEx messages go to the synthesiser, a message cut at
 * the end of the buffer is kept for the next one */
MMRESULT send_long(std::unique_lock<std::mutex> &l, MidiOut *o, const BYTE *p, DWORD n)
{
    for (DWORD i = 0; i < n; i++) {
        BYTE b = p[i];
        if (b == 0xF0) { o->sysex.clear(); o->sysex.push_back(b); continue; }
        if (b >= 0xF8) continue;   /* realtime bytes may sit anywhere */
        if (o->sysex.empty()) continue;
        if (b & 0x80 && b != 0xF7) { o->sysex.clear(); continue; }   /* another status byte cuts the message */
        if (o->sysex.size() < MAX_SYSEX) o->sysex.push_back(b);
        if (b == 0xF7) {
            bool ok = o->sysex.size() < MAX_SYSEX && ring_push(l, EV_SYSEX, o->sysex.data(), (uint32_t)o->sysex.size());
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
bool resolve(HANDLE h, UINT *dev, MidiOut **obj = nullptr)
{
    if (MidiOut *o = find(h)) { *dev = o->dev; if (obj) *obj = o; return true; }
    if (obj) *obj = nullptr;
    UINT_PTR v = (UINT_PTR)h;
    if (v < NUM_DEVS) { *dev = (UINT)v; return true; }
    if ((UINT)v == MIDI_MAPPER && (v >> 31 >> 1 == 0 || v == (UINT_PTR)-1)) { *dev = MIDI_MAPPER; return true; }
    return false;
}

/* ================================================================ streams */
struct Stream {
    MidiOut *out = nullptr;
    std::mutex lock;
    std::condition_variable cv;
    std::deque<MIDIHDR_ *> q;
    DWORD off = 0;                 /* next event in q.front() */
    bool playing = false, quit = false, idle = true;
    DWORD tempo = 500000, timediv = 24;
    double base_ticks = 0, base_ms = 0, last_tick = 0;
    uint64_t base_time = 0;
    BYTE running = 0;
    HANDLE thread = nullptr;

    bool smpte() const { return timediv & 0x8000; }
    double us_per_tick() const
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
};

DWORD WINAPI player(void *arg)
{
    Stream *s = (Stream *)arg;
    tt_mmcss_scope mmcss("Audio");
    std::unique_lock<std::mutex> l(s->lock);
    while (!s->quit) {
        if (!s->playing || s->q.empty()) {
            if (s->q.empty()) s->idle = true;
            s->cv.wait(l);
            continue;
        }
        MIDIHDR_ *h = s->q.front();
        if (s->off + 12 > h->dwBytesRecorded) {   /* the header is played */
            s->q.pop_front();
            s->off = 0;
            h->dwFlags = (h->dwFlags & ~MHDR_INQUEUE) | MHDR_DONE;
            l.unlock();
            callback(s->out, MOM_DONE, (DWORD_PTR)h);
            l.lock();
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
            s->cv.wait_for(l, std::chrono::microseconds((int64_t)(us < 1e6 ? us : 1e6) + 1));
            continue;
        }
        s->last_tick = due;
        DWORD size = 12 + (ev & MEVT_F_LONG ? ((ev & 0xFFFFFF) + 3) & ~3u : 0), at = s->off;
        bool whole = s->off + size <= h->dwBytesRecorded;
        s->off = whole ? s->off + size : h->dwBytesRecorded;
        BYTE type = (BYTE)(ev >> 24) & ~0x40;
        if (type == MEVT_SHORTMSG) {
            std::unique_lock<std::mutex> gl(g.lock);
            send_short(gl, &s->running, ev & 0xFFFFFF);
        } else if (type == MEVT_TEMPO) {
            s->rebase(now);
            s->tempo = ev & 0xFFFFFF;
        } else if (type == MEVT_LONGMSG && whole) {
            std::unique_lock<std::mutex> gl(g.lock);
            send_long(gl, s->out, e + 12, ev & 0xFFFFFF);
        }
        if (ev & MEVT_F_CALLBACK) {
            h->dwOffset = at;
            l.unlock();
            callback(s->out, MOM_POSITIONCB, (DWORD_PTR)h);
            l.lock();
        }
    }
    return 0;
}

/* returns every queued header (DONE, MOM_DONE), the clock to zero, paused; notes off */
void stream_stop(Stream *s)
{
    std::vector<MIDIHDR_ *> done;
    {
        std::lock_guard<std::mutex> l(s->lock);
        for (auto *h : s->q) { h->dwFlags = (h->dwFlags & ~MHDR_INQUEUE) | MHDR_DONE; done.push_back(h); }
        s->q.clear();
        s->off = 0;
        s->playing = false;
        s->base_ticks = s->base_ms = s->last_tick = 0;
        s->idle = true;
    }
    s->cv.notify_all();
    {
        std::unique_lock<std::mutex> l(g.lock);
        ring_push(l, EV_NOTES_OFF, nullptr, 0);
    }
    for (auto *h : done) callback(s->out, MOM_DONE, (DWORD_PTR)h);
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
        s->thread = api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(nullptr, 0, player, s, 0, nullptr);
    }
    {
        std::lock_guard<std::mutex> l(g.lock);
        handles.push_back(o);
    }
    *out = (HANDLE)o;
    callback(o, MOM_OPEN, 0);
    return MMSYSERR_NOERROR;
}

MMRESULT close_handle(HANDLE h)
{
    MidiOut *o = find(h);
    if (!o) return MMSYSERR_INVALHANDLE;
    if (o->strm) {   /* lock order: a stream's lock before g.lock (the player sends events holding it) */
        std::lock_guard<std::mutex> sl(o->strm->lock);
        if (!o->strm->q.empty()) return MIDIERR_STILLPLAYING;
    }
    {
        std::lock_guard<std::mutex> l(g.lock);
        auto it = std::find(handles.begin(), handles.end(), o);
        if (it == handles.end()) return MMSYSERR_INVALHANDLE;   /* closed by another thread meanwhile */
        handles.erase(it);
    }
    if (Stream *s = o->strm) {
        {
            std::lock_guard<std::mutex> l(s->lock);
            s->quit = true;
        }
        s->cv.notify_all();
        api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(s->thread, 5000);
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(s->thread);
        delete s;
    }
    {
        std::unique_lock<std::mutex> l(g.lock);
        ring_push(l, EV_NOTES_OFF, nullptr, 0);
    }
    callback(o, MOM_CLOSE, 0);
    o->magic = 0;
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
    if (!caps) return MMSYSERR_INVALPARAM;
    UINT dev;
    if (!resolve((HANDLE)id, &dev)) return MMSYSERR_BADDEVICEID;
    MIDIOUTCAPSW_ c;
    fill_caps(dev, &c);
    memcpy(caps, &c, size < sizeof c ? size : sizeof c);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutGetDevCapsA(UINT_PTR id, MIDIOUTCAPSA_ *caps, UINT size)
{
    if (!caps) return MMSYSERR_INVALPARAM;
    MIDIOUTCAPSW_ w;
    if (MMRESULT r = tt_midiOutGetDevCapsW(id, &w, sizeof w)) return r;
    MIDIOUTCAPSA_ a = {};
    a.wMid = w.wMid; a.wPid = w.wPid; a.vDriverVersion = w.vDriverVersion;
    for (int i = 0; i < 32; i++) a.szPname[i] = (char)w.szPname[i];   /* ASCII names */
    a.wTechnology = w.wTechnology; a.wVoices = w.wVoices; a.wNotes = w.wNotes; a.wChannelMask = w.wChannelMask; a.dwSupport = w.dwSupport;
    memcpy(caps, &a, size < sizeof a ? size : sizeof a);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutOpen(HANDLE *out, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    if (!out) return MMSYSERR_INVALPARAM;
    *out = nullptr;
    if (id >= NUM_DEVS && id != MIDI_MAPPER) return MMSYSERR_BADDEVICEID;
    if (!check_callback(cb, flags)) return MMSYSERR_INVALPARAM;
    return open_handle(out, id, cb, inst, flags, false);
}
static WINAPI MMRESULT tt_midiOutClose(HANDLE h) { return close_handle(h); }
static WINAPI MMRESULT tt_midiOutShortMsg(HANDLE h, DWORD msg)
{
    std::unique_lock<std::mutex> l(g.lock);
    MidiOut *o = find_locked(h);
    if (!o) return MMSYSERR_INVALHANDLE;
    return send_short(l, &o->running, msg);
}
static WINAPI MMRESULT tt_midiOutPrepareHeader(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOut *o = find(h);
    if (MMRESULT r = check_hdr(o, hdr, size)) return r;
    if (o->strm && hdr->dwBufferLength > 0x10000) return MMSYSERR_INVALPARAM;   /* a stream buffer holds at most 64 KiB */
    if (!(hdr->dwFlags & MHDR_PREPARED)) hdr->dwFlags = (hdr->dwFlags & ~(MHDR_DONE | MHDR_INQUEUE)) | MHDR_PREPARED;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutUnprepareHeader(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOut *o = find(h);
    if (MMRESULT r = check_hdr(o, hdr, size)) return r;
    if (!(hdr->dwFlags & MHDR_PREPARED)) return MMSYSERR_NOERROR;   /* not prepared: nothing changes */
    if (hdr->dwFlags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
    hdr->dwFlags &= ~MHDR_PREPARED;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutLongMsg(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOut *o;
    {
        std::unique_lock<std::mutex> l(g.lock);
        o = find_locked(h);
        if (MMRESULT r = check_hdr(o, hdr, size)) return r;
        if (!(hdr->dwFlags & MHDR_PREPARED)) return MIDIERR_UNPREPARED;
        if (hdr->dwFlags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
        if (!hdr->lpData && hdr->dwBufferLength) return MMSYSERR_INVALPARAM;
        hdr->dwFlags = (hdr->dwFlags & ~MHDR_DONE) | MHDR_INQUEUE;
        MMRESULT r = send_long(l, o, (const BYTE *)hdr->lpData, hdr->dwBufferLength);
        hdr->dwFlags = (hdr->dwFlags & ~MHDR_INQUEUE) | (r ? 0 : MHDR_DONE);
        if (r) return r;
    }
    callback(o, MOM_DONE, (DWORD_PTR)hdr);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutReset(HANDLE h)
{
    MidiOut *o = find(h);
    if (!o) return MMSYSERR_INVALHANDLE;
    if (o->strm) { stream_stop(o->strm); return MMSYSERR_NOERROR; }
    std::unique_lock<std::mutex> l(g.lock);
    o->running = 0;
    o->sysex.clear();
    return ring_push(l, EV_NOTES_OFF, nullptr, 0) ? MMSYSERR_NOERROR : MIDIERR_NOTREADY;
}
static WINAPI MMRESULT tt_midiOutGetVolume(HANDLE h, DWORD *v)
{
    UINT dev;
    if (!resolve(h, &dev)) return MMSYSERR_INVALHANDLE;
    if (!v) return MMSYSERR_INVALPARAM;
    std::lock_guard<std::mutex> l(g.lock);
    *v = dev == MIDI_MAPPER ? g.mapper_volume : g.volume.load();
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutSetVolume(HANDLE h, DWORD v)
{
    UINT dev;
    if (!resolve(h, &dev)) return MMSYSERR_INVALHANDLE;
    std::lock_guard<std::mutex> l(g.lock);
    if (dev == MIDI_MAPPER) g.mapper_volume = v;   /* the mapper forwards to the synth */
    g.volume.store(v);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiOutGetID(HANDLE h, UINT *id)
{
    MidiOut *o = find(h);
    if (!o) return MMSYSERR_INVALHANDLE;
    if (!id) return MMSYSERR_INVALPARAM;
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
static WINAPI MMRESULT tt_midiOutCachePatches(HANDLE h, UINT bank, WORD *patches, UINT flags) { return find(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_midiOutCacheDrumPatches(HANDLE h, UINT patch, WORD *keys, UINT flags) { return find(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
/* there are no MIDI input devices, so no MIDI input handle to connect */
static WINAPI MMRESULT tt_midiConnect(HANDLE in, HANDLE out, void *reserved) { return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_midiDisconnect(HANDLE in, HANDLE out, void *reserved) { return MMSYSERR_INVALHANDLE; }

/* ================================================================ midiStream */

static WINAPI MMRESULT tt_midiStreamOpen(HANDLE *out, UINT *id, DWORD n, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    if (!out) return MMSYSERR_INVALPARAM;
    *out = nullptr;
    if (!id || n != 1) return MMSYSERR_INVALPARAM;
    if (*id >= NUM_DEVS && *id != MIDI_MAPPER) return MMSYSERR_BADDEVICEID;
    if (!check_callback(cb, flags)) return MMSYSERR_INVALPARAM;
    return open_handle(out, *id, cb, inst, flags, true);
}
static WINAPI MMRESULT tt_midiStreamClose(HANDLE h)
{
    MidiOut *o = find(h);
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    stream_stop(o->strm);
    return close_handle(h);
}
static WINAPI MMRESULT tt_midiStreamOut(HANDLE h, MIDIHDR_ *hdr, UINT size)
{
    MidiOut *o = find(h);
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    if (!hdr || size < HDR_MIN || !hdr->lpData) return MMSYSERR_INVALPARAM;
    if (hdr->dwBytesRecorded > hdr->dwBufferLength || hdr->dwBytesRecorded % 4) return MMSYSERR_INVALPARAM;
    if (!(hdr->dwFlags & MHDR_PREPARED)) return MIDIERR_UNPREPARED;
    Stream *s = o->strm;
    {
        std::lock_guard<std::mutex> l(s->lock);
        if (hdr->dwFlags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
        hdr->dwFlags = (hdr->dwFlags & ~MHDR_DONE) | MHDR_INQUEUE | MHDR_ISSTRM;
        s->q.push_back(hdr);
    }
    s->cv.notify_all();
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamPause(HANDLE h)
{
    MidiOut *o = find(h);
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    std::lock_guard<std::mutex> l(o->strm->lock);
    if (o->strm->playing) { o->strm->rebase(tt_monotonic_100ns()); o->strm->playing = false; }
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamRestart(HANDLE h)
{
    MidiOut *o = find(h);
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    {
        std::lock_guard<std::mutex> l(o->strm->lock);
        if (!o->strm->playing) { o->strm->base_time = tt_monotonic_100ns(); o->strm->playing = true; }
    }
    o->strm->cv.notify_all();
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamStop(HANDLE h)
{
    MidiOut *o = find(h);
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    stream_stop(o->strm);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamPosition(HANDLE h, MMTIME_ *t, UINT size)
{
    MidiOut *o = find(h);
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    if (!t || size != sizeof(MMTIME_)) return MMSYSERR_INVALPARAM;
    Stream *s = o->strm;
    std::lock_guard<std::mutex> l(s->lock);
    uint64_t now = tt_monotonic_100ns();
    double ticks = s->ticks(now), ms = s->ms(now);
    switch (t->wType) {
    case TIME_TICKS: t->u.ticks = (DWORD)ticks; break;
    case TIME_MIDI:
        if (!s->smpte() && (s->timediv & 0x7FFF) >= 4) {   /* song position pointer: sixteenth notes, rounded */
            DWORD q = (s->timediv & 0x7FFF) / 4;
            t->u.midi.songptrpos = (DWORD)(((DWORD)ticks + q / 2) / q);
            break;
        }
        t->wType = TIME_MS; t->u.ms = (DWORD)ms;
        break;
    case TIME_SMPTE:
        if (s->smpte()) {
            int fps = -(signed char)(s->timediv >> 8);
            DWORD total = (DWORD)ms;
            t->u.smpte.hour = (BYTE)(total / 3600000); t->u.smpte.min = (BYTE)(total / 60000 % 60); t->u.smpte.sec = (BYTE)(total / 1000 % 60);
            t->u.smpte.frame = (BYTE)(total % 1000 * (DWORD)fps / 1000); t->u.smpte.fps = (BYTE)fps;
            break;
        }
        [[fallthrough]];
    default: t->wType = TIME_MS; t->u.ms = (DWORD)ms; break;
    }
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_midiStreamProperty(HANDLE h, BYTE *data, DWORD prop)
{
    MidiOut *o = find(h);
    if (!o || !o->strm) return MMSYSERR_INVALHANDLE;
    bool set = prop & MIDIPROP_SET, get = prop & MIDIPROP_GET;
    DWORD what = prop & ~(MIDIPROP_SET | MIDIPROP_GET);
    if (!data || set == get || (what != MIDIPROP_TEMPO && what != MIDIPROP_TIMEDIV)) return MMSYSERR_INVALPARAM;
    MIDIPROP_ *p = (MIDIPROP_ *)data;
    if (p->cbStruct != sizeof(MIDIPROP_)) return MMSYSERR_INVALPARAM;
    Stream *s = o->strm;
    std::lock_guard<std::mutex> l(s->lock);
    if (what == MIDIPROP_TEMPO) {
        if (get) p->value = s->tempo;
        else { s->rebase(tt_monotonic_100ns()); s->tempo = p->value; }
    } else {
        if (get) p->value = s->timediv;
        else {
            if (s->playing || !p->value) return MMSYSERR_INVALPARAM;   /* not while playing (Windows) */
            s->timediv = p->value;
        }
    }
    s->cv.notify_all();
    return MMSYSERR_NOERROR;
}

TT_EXPORTS("winmm", winmm_midi,
    TT_X(midiOutGetNumDevs), TT_X(midiOutGetDevCapsW), TT_X(midiOutGetDevCapsA), TT_X(midiOutOpen), TT_X(midiOutClose),
    TT_X(midiOutShortMsg), TT_X(midiOutLongMsg), TT_X(midiOutPrepareHeader), TT_X(midiOutUnprepareHeader), TT_X(midiOutReset),
    TT_X(midiOutGetVolume), TT_X(midiOutSetVolume), TT_X(midiOutGetID), TT_X(midiOutMessage), TT_X(midiOutCachePatches),
    TT_X(midiOutCacheDrumPatches), TT_X(midiConnect), TT_X(midiDisconnect),
    TT_X(midiStreamOpen), TT_X(midiStreamClose), TT_X(midiStreamOut), TT_X(midiStreamPause), TT_X(midiStreamRestart),
    TT_X(midiStreamStop), TT_X(midiStreamPosition), TT_X(midiStreamProperty))
