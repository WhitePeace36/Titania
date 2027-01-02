/*
 * winmm waveform audio on Titania's WASAPI (src/audio.cpp), as Windows layers it, and honest
 * "no device" answers for MIDI input (MIDI output: src/winmm_midi.cpp).
 *
 * Devices: waveOut device N is the N-th active render endpoint, waveIn device N the N-th active
 * capture endpoint (in IMMDeviceEnumerator order); WAVE_MAPPER is the default endpoint and follows
 * the desktop's default device. Without a sound server there is one waveOut device (the null
 * endpoint) and no waveIn device.
 *
 * waveOut: each open handle owns a shared-mode IAudioClient in the application's own PCM/float
 * format (the sound server converts) and a worker thread that copies queued WAVEHDRs into the
 * endpoint buffer. Headers complete (WHDR_DONE, WOM_DONE) when their last byte has been *played*,
 * not merely copied, so callers that refill on WOM_DONE keep the queue full without gaps. Loops
 * (WHDR_BEGINLOOP/WHDR_ENDLOOP with dwLoops), pause/restart, reset, break-loop, position in bytes,
 * samples or milliseconds, and volume are supported.
 *
 * waveIn: each open handle owns a capture IAudioClient in the application's format; its worker
 * fills the queued headers in order with what was recorded since waveInStart and returns each full
 * one (WHDR_DONE, dwBytesRecorded, WIM_DATA). waveInStop returns the partly filled header,
 * waveInReset all of them.
 *
 * Callbacks: function, window, thread, event. No lock is held while a callback runs, so callbacks
 * may call waveOut/waveIn functions.
 */
#include "titania.h"
#include "util/audio_keep.h"
#include "util/fiber_tls.h"
#include "util/known_wait.h"
#include "util/com_alloc.h"
#include "util/code_ptr.h"
#include "util/vm_probe.h"
#include "util/endian.h"
#include "util/plain_lock.h"
#include "util/unwind_undo.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/host_io.h"
#include "util/io_threads.h"
#include "util/unwind_lock.h"
#include "util/try_alloc.h"
#include "util/win_id.h"

HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);
#include "com.h"
#include "mmcss.h"
#include "acm.h"
#include <deque>
#include <string>
#include <vector>

#include "winmm_int.h"
#ifdef TT_HAVE_FFMPEG
#include "mf_ffmpeg.h"
#include "util/sysv_lock.h"
#endif
#include <algorithm>
#include <unordered_map>
#include <new>
using namespace tt_wmm;

namespace {

typedef UINT MMRESULT;
constexpr MMRESULT MMSYSERR_NOERROR = 0, MMSYSERR_ERROR = 1, MMSYSERR_BADDEVICEID = 2, MMSYSERR_NOTENABLED = 3, MMSYSERR_ALLOCATED = 4,
    MMSYSERR_INVALHANDLE = 5, MMSYSERR_NODRIVER = 6, MMSYSERR_NOMEM = 7, MMSYSERR_NOTSUPPORTED = 8, MMSYSERR_BADERRNUM = 9,
    MMSYSERR_INVALFLAG = 10, MMSYSERR_INVALPARAM = 11, WAVERR_BADFORMAT = 32, WAVERR_STILLPLAYING = 33, WAVERR_UNPREPARED = 34;
constexpr DWORD WHDR_DONE = 1, WHDR_PREPARED = 2, WHDR_BEGINLOOP = 4, WHDR_ENDLOOP = 8, WHDR_INQUEUE = 0x10;
constexpr UINT WOM_OPEN = 0x3BB, WOM_CLOSE = 0x3BC, WOM_DONE = 0x3BD, WIM_OPEN = 0x3BE, WIM_CLOSE = 0x3BF, WIM_DATA = 0x3C0;
constexpr DWORD CALLBACK_TYPEMASK = 0x70000, CALLBACK_NULL = 0, CALLBACK_WINDOW = 0x10000, CALLBACK_THREAD = 0x20000,
    CALLBACK_FUNCTION = 0x30000, CALLBACK_EVENT = 0x50000, WAVE_FORMAT_QUERY = 1, WAVE_ALLOWSYNC = 2, WAVE_MAPPED = 4,
    WAVE_FORMAT_DIRECT = 8;
constexpr UINT WAVE_MAPPER = 0xFFFFFFFF;

struct WAVEHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags, dwLoops; WAVEHDR_ *lpNext; DWORD_PTR reserved; };
struct WAVEOUTCAPSW_ { WORD wMid, wPid; UINT vDriverVersion; WCHAR szPname[32]; DWORD dwFormats; WORD wChannels, wReserved1; DWORD dwSupport; };
struct WAVEOUTCAPSA_ { WORD wMid, wPid; UINT vDriverVersion; char szPname[32]; DWORD dwFormats; WORD wChannels, wReserved1; DWORD dwSupport; };
struct WAVEINCAPSW_ { WORD wMid, wPid; UINT vDriverVersion; WCHAR szPname[32]; DWORD dwFormats; WORD wChannels, wReserved1; };
struct WAVEINCAPSA_ { WORD wMid, wPid; UINT vDriverVersion; char szPname[32]; DWORD dwFormats; WORD wChannels, wReserved1; };
struct MMTIME_ { UINT wType; union { DWORD ms, sample, cb, ticks; struct { BYTE hour, min, sec, frame, fps, dummy, pad[2]; } smpte; DWORD songptrpos; } u; };

constexpr const GUID &CLSID_MMDeviceEnumerator_ = tt_wasapi::CLSID_MMDeviceEnumerator;
constexpr const GUID &IID_IMMDeviceEnumerator_ = tt_wasapi::IID_IMMDeviceEnumerator;
constexpr const GUID &IID_IAudioClient_ = tt_wasapi::IID_IAudioClient;
constexpr const GUID &IID_IAudioRenderClient_ = tt_wasapi::IID_IAudioRenderClient;
constexpr const GUID &IID_ISimpleAudioVolume_ = tt_wasapi::IID_ISimpleAudioVolume;
constexpr const GUID &IID_IChannelAudioVolume_ = tt_wasapi::IID_IChannelAudioVolume;
constexpr const GUID &IID_IAudioCaptureClient_ = tt_wasapi::IID_IAudioCaptureClient;
constexpr const PROPERTYKEY &PKEY_Device_FriendlyName_ = tt_wasapi::PKEY_Device_FriendlyName;
constexpr int eRender_ = tt_wasapi::eRender, eCapture_ = tt_wasapi::eCapture;

#define WAVE_API(dll, name, ...) ({ static void *tt_cb_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
static WINAPI __attribute__((no_stack_protector)) BOOL k32_set_event(HANDLE h) { static void *s = nullptr; return ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s, "kernel32", "SetEvent"))(h); }
BOOL k32_close_handle(HANDLE h) { static void *s = nullptr; return ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s, "kernel32", "CloseHandle"))(h); }
DWORD k32_wait_single(HANDLE h, DWORD ms) { static void *s = nullptr; return ((DWORD (WINAPI *)(HANDLE, DWORD))tt_cached_builtin(&s, "kernel32", "WaitForSingleObject"))(h, ms); }
BOOL u32_post_msg(HANDLE h, UINT m, WPARAM w, LPARAM l) { static void *s = nullptr; return ((BOOL (WINAPI *)(HANDLE, UINT, WPARAM, LPARAM))tt_cached_builtin(&s, "user32", "PostMessageW"))(h, m, w, l); }
BOOL u32_post_thread_msg(DWORD t, UINT m, WPARAM w, LPARAM l) { static void *s = nullptr; return ((BOOL (WINAPI *)(DWORD, UINT, WPARAM, LPARAM))tt_cached_builtin(&s, "user32", "PostThreadMessageW"))(t, m, w, l); }

/* ---- devices: the active endpoints of a direction, in enumeration order */
IMMDeviceEnumerator_ *enumerator()
{
    IMMDeviceEnumerator_ *en = nullptr;
    tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
    return en;
}
UINT num_devs(int flow)
{
    IMMDeviceEnumerator_ *en = enumerator();
    IMMDeviceCollection_ *col = nullptr;
    UINT n = 0;
    if (en && en->EnumAudioEndpoints(flow, 1 /* DEVICE_STATE_ACTIVE */, &col) == S_OK) { col->GetCount(&n); col->Release(); }
    if (en) en->Release();
    return n;
}
/* the endpoint of a device ID (WAVE_MAPPER: the default endpoint); the caller releases it */
IMMDevice_ *get_dev(int flow, UINT id)
{
    IMMDeviceEnumerator_ *en = enumerator();
    IMMDevice_ *d = nullptr;
    if (!en) return nullptr;
    if (id == WAVE_MAPPER) en->GetDefaultAudioEndpoint(flow, 0 /* eConsole */, &d);
    else {
        IMMDeviceCollection_ *col = nullptr;
        if (en->EnumAudioEndpoints(flow, 1, &col) == S_OK) { col->Item(id, &d); col->Release(); }
    }
    en->Release();
    return d;
}
/* the device ID of the default endpoint (what WAVE_MAPPER stands for) */
UINT default_id(int flow)
{
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return 0;
    IMMDevice_ *def = nullptr;
    UINT r = 0;
    if (en->GetDefaultAudioEndpoint(flow, 0 /* eConsole */, &def) == S_OK && def) {
        WCHAR *want = nullptr;
        if (def->GetId(&want) == S_OK && want) {
            size_t want_len = tt_wcslen(want);
            IMMDeviceCollection_ *col = nullptr;
            if (en->EnumAudioEndpoints(flow, 1 /* DEVICE_STATE_ACTIVE */, &col) == S_OK && col) {
                UINT n = 0;
                col->GetCount(&n);
                for (UINT i = 0; i < n; i++) {
                    IMMDevice_ *d = nullptr;
                    if (col->Item(i, &d) == S_OK && d) {
                        WCHAR *id = nullptr;
                        if (d->GetId(&id) == S_OK && id) {
                            bool same = tt_wcslen(id) == want_len && !memcmp(id, want, want_len * sizeof(WCHAR));
                            tt_CoTaskMemFree(id);
                            if (same) { r = i; d->Release(); break; }
                        }
                        d->Release();
                    }
                }
                col->Release();
            }
            tt_CoTaskMemFree(want);
        }
        def->Release();
    }
    en->Release();
    return r;
}
/* the endpoint's friendly name, cut to the 31 characters a caps structure holds */
void dev_name(int flow, UINT id, WCHAR out[32])
{
    out[0] = 0;
    IMMDevice_ *d = get_dev(flow, id);
    IPropertyStore_ *ps = nullptr;
    if (d && d->OpenPropertyStore(0, &ps) == S_OK) {
        PROPVARIANT v = {};
        if (ps->GetValue(&PKEY_Device_FriendlyName_, &v) == S_OK && v.vt == VT_LPWSTR && v.pwszVal) {
            size_t i = 0;
            for (; v.pwszVal[i] && i < 31; i++) out[i] = v.pwszVal[i];
            out[i] = 0;
            tt_CoTaskMemFree(v.pwszVal);
        }
        ps->Release();
    }
    if (d) d->Release();
}

/* A header in flight. The header itself counts: a program may change its loops, flags, data or length while it is queued. It may
 * also free it or the samples: the copy then stands in, and all access is fault-safe, as the workers hold the lock. */
struct queued {
    WAVEHDR_ *hdr;
    char *data;
    DWORD len, flags, loops;
    DWORD rec = 0;   /* waveIn: bytes recorded so far */
};
void hdr_refresh(queued &q)   /* lock held; a freed header keeps its last copy */
{
    WAVEHDR_ s;
    if (tt_peek_copy(&s, q.hdr, sizeof s)) q = { q.hdr, s.lpData, s.dwBufferLength, s.dwFlags, s.dwLoops, s.dwBytesRecorded };
}
/* takes a header for the queue (lock held) */
static inline __attribute__((always_inline)) MMRESULT hdr_take(WAVEHDR_ *hdr, bool in)
{
    uint32_t f;
    if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
    if (!(f & WHDR_PREPARED)) return WAVERR_UNPREPARED;
    if (f & WHDR_INQUEUE) return WAVERR_STILLPLAYING;
    if ((in && !tt_poke(&hdr->dwBytesRecorded, (DWORD)0)) || !tt_poke(&hdr->lpNext, decltype(hdr->lpNext)(nullptr)) ||
        !tt_poke(&hdr->dwFlags, (DWORD)((f & ~WHDR_DONE) | WHDR_INQUEUE)))
        return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
/* Non-clamped fault-safe range probes (0-spill inline tt_peek_table; also safe for host-heap/stack internal callers on non-LAA i386). */
static inline __attribute__((always_inline)) bool wave_probe_writable(void *p, size_t n)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    if (__builtin_expect(!a, 0)) return false;
    uintptr_t last = a + n - 1u;
    if (__builtin_expect(last < a, 0)) return false;
    for (;;) {
        if (__builtin_expect(!tt_touch_write_byte((void *)a), 0)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1u;
    }
}
static inline __attribute__((always_inline)) bool wave_probe_readable(const void *p, size_t n)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    if (__builtin_expect(!a, 0)) return false;
    uintptr_t last = a + n - 1u;
    if (__builtin_expect(last < a, 0)) return false;
    for (;;) {
        uint8_t b;
        if (__builtin_expect(!tt_peek_u8((const void *)a, &b), 0)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1u;
    }
}
/* Dynamically-growing power-of-2 ring for queued wave headers: 0-spill steady-state push_back, cold WINAPI grow. */
struct WaveRing {
    static constexpr size_t INLINE_CAP = 16;
    queued inline_buf[INLINE_CAP];
    queued *buf = inline_buf;
    size_t cap = INLINE_CAP;
    size_t head = 0;
    size_t count = 0;

    WaveRing() = default;
    ~WaveRing() { if (buf != inline_buf) free(buf); }
    WaveRing(const WaveRing &) = delete;
    WaveRing &operator=(const WaveRing &) = delete;

    bool empty() const { return count == 0; }
    size_t size() const { return count; }
    queued &front() { return buf[head]; }
    const queued &front() const { return buf[head]; }
    queued &operator[](size_t i) { return buf[(head + i) & (cap - 1)]; }
    const queued &operator[](size_t i) const { return buf[(head + i) & (cap - 1)]; }

    static WINAPI __attribute__((noinline, cold)) bool grow_slow(WaveRing *r)
    {
        size_t ncap = 0, bytes = 0;
        if (!tt::checked_mul(r->cap, (size_t)2u, &ncap) ||
            !tt::checked_mul(ncap, sizeof(queued), &bytes) ||
            !tt::can_alloc_hw(bytes))
            return false;
        queued *nb = (queued *)malloc(bytes);
        if (!nb) return false;
        const size_t first = r->cap - r->head;
        const size_t n1 = r->count < first ? r->count : first;
        memcpy(nb, r->buf + r->head, n1 * sizeof(queued));
        if (r->count > n1) memcpy(nb + n1, r->buf, (r->count - n1) * sizeof(queued));
        if (r->buf != r->inline_buf) free(r->buf);
        r->buf = nb;
        r->cap = ncap;
        r->head = 0;
        return true;
    }
    __attribute__((always_inline)) bool ensure_one()
    {
        if (__builtin_expect(count < cap, 1)) return true;
        return grow_slow(this);
    }
    __attribute__((always_inline)) void push_back_unchecked(const queued &v)
    {
        buf[(head + count) & (cap - 1)] = v;
        count++;
    }
    void pop_front()
    {
        head = (head + 1) & (cap - 1);
        count--;
    }
    void erase_at(size_t idx)
    {
        if (idx == 0) { pop_front(); return; }
        const size_t mask = cap - 1;
        for (size_t i = idx; i + 1 < count; i++)
            buf[(head + i) & mask] = buf[(head + i + 1) & mask];
        count--;
    }
    void clear() { head = 0; count = 0; }
};
/* returns a header to the program (lock held); one it has freed is still reported with its callback */
void hdr_done(WAVEHDR_ *hdr)
{
    uint32_t f;
    if (tt_peek_u32(&hdr->dwFlags, &f)) tt_poke<true>(&hdr->dwFlags, (DWORD)((f & ~WHDR_INQUEUE) | WHDR_DONE));
}
MMRESULT hdr_unprepare(WAVEHDR_ *hdr)   /* lock held */
{
    uint32_t f;
    if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
    if (f & WHDR_INQUEUE) return WAVERR_STILLPLAYING;
    return tt_poke(&hdr->dwFlags, (DWORD)(f & ~WHDR_PREPARED)) ? MMSYSERR_NOERROR : MMSYSERR_INVALPARAM;
}

struct wave_out {
    uint32_t magic = 0x574F5554;   /* 'WOUT' */
    UINT dev = 0;                  /* device ID as opened (WAVE_MAPPER: the default endpoint) */
    WAVEFORMATEX_ fmt{};
    WFX_EXT wfx{};
    DWORD cb_type = 0;
    DWORD_PTR cb = 0, inst = 0;
    pthread_mutex_t ctrl_lock = PTHREAD_MUTEX_INITIALIZER;   /* serializes WASAPI Start/Stop/Reset; order: ctrl_lock -> lock */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    WaveRing queue;                          /* written, not yet completed (WHDR_INQUEUE) */
    size_t cur = 0;                          /* index into queue of the header being copied */
    DWORD cur_off = 0;                       /* bytes of queue[cur] already copied */
    std::deque<std::pair<WAVEHDR_ *, uint64_t>> pending;   /* fully copied: completes at that byte position */
    size_t loop_start = (size_t)-1;          /* index of the WHDR_BEGINLOOP header of the current loop */
    DWORD loops_left = 0;
    uint64_t loop_copied_start = 0;          /* copied_bytes at start of current loop pass (XAU1-1: break zero-progress loops) */
    bool break_loop = false;
    uint64_t copied_bytes = 0;               /* written to the endpoint since the last reset */
    UINT ep_align = 0;                       /* bytes per endpoint frame: fmt.nBlockAlign, or 16-bit PCM for a codec */
    /* A-law, u-law, IMA/Microsoft ADPCM through the mapper: decoded here to 16-bit PCM (Windows uses ACM) */
    bool codec = false;
    tt_acm::Format acm;
    std::vector<BYTE> raw;                   /* the encoded block being decoded */
    std::vector<int16_t> dec;                /* decoded frames of the current header not yet in the endpoint */
    DWORD dec_pos = 0, dec_frames = 0;
    bool paused = false, quit = false, reset_req = false, self_close = false, worker_done = false;
    bool lost = false;                       /* the device went away: the worker renews the stream */
    UINT32 held = 0;                         /* frames the device had left to play when it was last asked */
    tt::AudioKeep keep;
    IAudioClient_ *client = nullptr;
    IAudioRenderClient_ *render = nullptr;
    UINT32 bufsize = 0;
    HANDLE thread = nullptr, event = nullptr;
    uint64_t worker_fid = 0;
    HRESULT init_hr = S_OK;
    bool ready = false;
    wave_out() = default;
    ~wave_out() { pthread_cond_destroy(&cv); pthread_mutex_destroy(&lock); pthread_mutex_destroy(&ctrl_lock); }
    wave_out(const wave_out &) = delete;
    wave_out &operator=(const wave_out &) = delete;
};

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

pthread_mutex_t handles_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t handles_idle = PTHREAD_COND_INITIALIZER;
constexpr uint32_t WAVE_SLOT_CLOSING = 0x80000000u;
template <class T> struct alignas(64) WaveSlot {
    T *w = nullptr;
    uint32_t refs = 0;   /* low 31 bits: active users; bit 31: WAVE_SLOT_CLOSING */
};
template <class T> struct WaveChunk {
    WaveSlot<T> slots[64];
    uint64_t mask = 0;
    WaveChunk<T> *next = nullptr;   /* append-only under handles_lock -> lock-free reader traversal */
};
template <class T> struct WaveTable {
    WaveChunk<T> first;
};
static WINAPI __attribute__((noinline, cold)) void wave_slot_wake_ms(void)
{
    if (tt_unwind_ending) {
        tt::PlainLock l(handles_lock);
        pthread_cond_broadcast(&handles_idle);
        return;
    }
    tt::SysvScopedLock l(handles_lock);
    pthread_cond_broadcast(&handles_idle);
}
template <class T> static inline __attribute__((always_inline)) void wave_slot_release_inline(WaveSlot<T> *s)
{
    uint32_t prev = __atomic_fetch_sub(&s->refs, 1u, __ATOMIC_ACQ_REL);
    if (__builtin_expect(prev == (WAVE_SLOT_CLOSING | 1u), 0)) wave_slot_wake_ms();
}
template <class T> void wave_slot_release(void *p)
{
    if (!p) return;
    wave_slot_release_inline((WaveSlot<T> *)p);
}
static WINAPI __attribute__((noinline, cold)) void wave_raise_write_fault_ms(void)
{
    tt_raise_guest_fault(true);
}
static inline __attribute__((always_inline)) void wave_touch_hdr(WAVEHDR_ *hdr)
{
    uintptr_t a = (uintptr_t)hdr, last = a + sizeof(WAVEHDR_) - 1;
    if (__builtin_expect(last < a, 0)) last = ~(uintptr_t)0;
    while (__builtin_expect(!tt_touch_write_byte((void *)a), 0)) wave_raise_write_fault_ms();
    if (__builtin_expect((a | 4095u) < last, 0)) {
        uintptr_t p2 = (a | 4095u) + 1;
        while (__builtin_expect(!tt_touch_write_byte((void *)p2), 0)) wave_raise_write_fault_ms();
    }
}
template <class T> bool wave_table_insert_locked(WaveTable<T> &tab, T *w)
{
    WaveChunk<T> *prev = nullptr;
    for (WaveChunk<T> *c = &tab.first; c; prev = c, c = c->next) {
        if (c->mask == ~0ULL) continue;
        for (int i = 0; i < 64; i++) {
            if (!c->slots[i].w) {
                __atomic_store_n(&c->slots[i].w, w, __ATOMIC_RELEASE);
                __atomic_fetch_or(&c->mask, 1ULL << i, __ATOMIC_RELEASE);
                return true;
            }
        }
    }
    WaveChunk<T> *nc = new (std::nothrow) WaveChunk<T>();
    if (!nc) return false;
    __atomic_store_n(&nc->slots[0].w, w, __ATOMIC_RELEASE);
    nc->mask = 1ULL;
    __atomic_store_n(&prev->next, nc, __ATOMIC_RELEASE);
    return true;
}
template <class T> WaveSlot<T> *wave_table_find_closing_locked(WaveTable<T> &tab, HANDLE h, WaveChunk<T> **out_chunk, int *out_idx)
{
    for (WaveChunk<T> *c = &tab.first; c; c = c->next) {
        uint64_t m = c->mask;
        while (m) {
            int i = __builtin_ctzll(m);
            m &= m - 1;
            if (c->slots[i].w == (T *)h && !(__atomic_load_n(&c->slots[i].refs, __ATOMIC_ACQUIRE) & WAVE_SLOT_CLOSING)) {
                *out_chunk = c;
                *out_idx = i;
                return &c->slots[i];
            }
        }
    }
    return nullptr;
}
template <class T> class WaveUse {
    T *w_ = nullptr;
    WaveSlot<T> *slot_ = nullptr;
    tt::CallEntry entry_;
public:
    __attribute__((always_inline)) WaveUse(WaveTable<T> &tab, HANDLE h) : entry_(wave_slot_release<T>)
    {
        if ((ULONG_PTR)h < 64) return;
        for (WaveChunk<T> *c = &tab.first; c; c = __atomic_load_n(&c->next, __ATOMIC_ACQUIRE)) {
            uint64_t m = __atomic_load_n(&c->mask, __ATOMIC_ACQUIRE);
            while (m) {
                int i = __builtin_ctzll(m);
                m &= m - 1;
                WaveSlot<T> &s = c->slots[i];
                if (__atomic_load_n(&s.w, __ATOMIC_ACQUIRE) != (T *)h) continue;
                tt::NoStop ns;
                uint32_t r = __atomic_load_n(&s.refs, __ATOMIC_ACQUIRE);
                for (;;) {
                    if (r & WAVE_SLOT_CLOSING) return;
                    if (__atomic_compare_exchange_n(&s.refs, &r, r + 1u, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
                }
                if (__atomic_load_n(&s.w, __ATOMIC_ACQUIRE) != (T *)h) {
                    wave_slot_release_inline(&s);
                    return;
                }
                slot_ = &s;
                w_ = (T *)h;
                entry_.held(slot_);
                return;
            }
        }
    }
    __attribute__((always_inline)) ~WaveUse()
    {
        if (!slot_) return;
        tt::NoStop ns;
        entry_.pop();
        wave_slot_release_inline(slot_);
    }
    WaveUse(const WaveUse &) = delete;
    WaveUse &operator=(const WaveUse &) = delete;
    T *get() const { return w_; }
};
WaveTable<wave_out> out_tab;
struct WaveOutUse : WaveUse<wave_out> {
    __attribute__((always_inline)) explicit WaveOutUse(HANDLE h) : WaveUse(out_tab, h) {}
};

struct CbInfo { HANDLE h; DWORD type; DWORD_PTR cb, inst; };
void fire_cb(const CbInfo &c, UINT msg, DWORD_PTR p1)
{
    switch (c.type) {
    case CALLBACK_FUNCTION:
        if (c.cb && tt_code_callable((const void *)c.cb)) {
            tt_program_call prog;
            tt::AppCall app;
            ((void (WINAPI *)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))c.cb)(c.h, msg, c.inst, p1, 0);
        }
        break;
    case CALLBACK_WINDOW: u32_post_msg((HANDLE)c.cb, msg, (WPARAM)c.h, (LPARAM)p1); break;
    case CALLBACK_THREAD: u32_post_thread_msg((DWORD)c.cb, msg, (WPARAM)c.h, (LPARAM)p1); break;
    case CALLBACK_EVENT: k32_set_event((HANDLE)c.cb); break;
    }
}
void callback(wave_out *w, UINT msg, DWORD_PTR p1)
{
    fire_cb({ (HANDLE)w, w->cb_type, w->cb, w->inst }, msg, p1);
}

/* the format handed to WASAPI: the application's, completed the way Windows' wave mapper does it
 * (nBlockAlign/nAvgBytesPerSec from the sample layout, more than two channels as
 * WAVE_FORMAT_EXTENSIBLE). Bug: extensible formats were cut to a plain PCM header, so 32-bit float
 * extensible played as integer noise and 5.1/7.1 lost its channel mask. */
void wasapi_format(const WAVEFORMATEX_ *f, WFX_EXT *x)
{
    static const GUID pcm = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    static const GUID flt = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    static const DWORD masks[9] = { 0, 0x4, 0x3, 0x7, 0x33, 0x37, 0x3F, 0x13F, 0x63F };
    memset(x, 0, sizeof *x);
    x->tag = f->wFormatTag; x->ch = f->nChannels; x->rate = f->nSamplesPerSec; x->bits = f->wBitsPerSample;
    x->align = (WORD)(f->nChannels * f->wBitsPerSample / 8);
    x->avg = x->align * f->nSamplesPerSec;
    if (f->wFormatTag == 0xFFFE) {
        memcpy(&x->valid, (const BYTE *)f + 18, 22);
        x->cb = 22;
        if (!x->valid) x->valid = x->bits;
        if ((unsigned)__builtin_popcount(x->mask) != x->ch) x->mask = x->ch <= 8 ? masks[x->ch] : 0;
    } else if (f->nChannels > 2) {
        x->tag = 0xFFFE; x->cb = 22; x->valid = x->bits; x->mask = masks[x->ch <= 8 ? x->ch : 0];
        x->sub = f->wFormatTag == 3 ? flt : pcm;
    }
}

/* Prepare, as Windows does it (Wine's Windows-verified wave.c): a prepared header is left alone;
 * otherwise WHDR_DONE/WHDR_INQUEUE the application left are cleared and it is prepared (bug: a stale
 * WHDR_INQUEUE failed with WAVERR_STILLPLAYING) */
MMRESULT prepare(WAVEHDR_ *hdr)
{
    DWORD f = 0;
    if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
    if (!(f & WHDR_PREPARED)) {
        DWORD nf = (f & ~(WHDR_DONE | WHDR_INQUEUE)) | WHDR_PREPARED;   /* loop flags stay */
        if (!tt_poke(&hdr->dwFlags, nf)) return MMSYSERR_INVALPARAM;
    }
    return MMSYSERR_NOERROR;
}
/* waveOut/waveInGetPosition: a short MMTIME is MMSYSERR_ERROR, and TIME_MS is answered in
 * TIME_BYTES like every other type but samples (Windows; bug: MMSYSERR_INVALPARAM, and milliseconds) */
static inline uint64_t div_u64_u16(uint64_t v, uint16_t d)
{
    if (!d) return 0;
#if TT_64
    return v / d;
#else
    if ((d & (d - 1)) == 0) return v >> __builtin_ctz((unsigned)d);
    uint32_t hi = (uint32_t)(v >> 32), lo = (uint32_t)v;
    uint32_t qh = hi / d, rh = hi % d;
    uint32_t mid = (rh << 16) | (lo >> 16);
    uint32_t qm = mid / d, rm = mid % d;
    uint32_t low = (rm << 16) | (lo & 0xFFFFu);
    return ((uint64_t)qh << 32) | ((uint64_t)qm << 16) | (low / d);
#endif
}
static inline uint64_t div_u64_u32(uint64_t v, uint32_t d)
{
    if (!d) return 0;
#if TT_64
    return v / d;
#else
    int tz = __builtin_ctz(d);
    v >>= tz;
    d >>= tz;
    if (d <= 65535u) return div_u64_u16(v, (uint16_t)d);
    uint32_t hi = (uint32_t)(v >> 32), lo = (uint32_t)v;
    uint32_t qh = hi / d, rem = hi % d, ql = 0;
    for (int i = 31; i >= 0; i--) {
        uint32_t carry = rem >> 31;
        rem = (rem << 1) | ((lo >> i) & 1u);
        if (carry || rem >= d) { rem -= d; ql |= (1u << i); }
    }
    return ((uint64_t)qh << 32) | ql;
#endif
}
MMRESULT fill_position(MMTIME_ *t, UINT size, uint64_t bytes, const WAVEFORMATEX_ &f, uint64_t samples = ~0ull)
{
    if (!t) return MMSYSERR_INVALPARAM;
    if (size < sizeof(MMTIME_)) return MMSYSERR_ERROR;
    if (!tt_mem_writable(t, sizeof(MMTIME_))) return MMSYSERR_INVALPARAM;
    if (t->wType == 2) t->u.sample = (DWORD)(samples != ~0ull ? samples : div_u64_u16(bytes, f.nBlockAlign));   /* TIME_SAMPLES */
    else { t->wType = 4; t->u.cb = (DWORD)bytes; }                     /* TIME_BYTES */
    return MMSYSERR_NOERROR;
}

/* Snapshot guest WAVEFORMATEX (+ extensible/ACM extra bytes) once to prevent TOCTOU. */
MMRESULT snapshot_fmt(const WAVEFORMATEX_ *f, std::vector<BYTE> &out)
{
    if (!f) return MMSYSERR_INVALPARAM;
    WAVEFORMATEX_ hdr{};
    if (!tt_peek_copy(&hdr, f, 16)) return MMSYSERR_INVALPARAM;
    if (hdr.wFormatTag == 1) {
        out.clear();
        if (!tt::try_vec_grow(out, sizeof(WAVEFORMATEX_))) return MMSYSERR_NOMEM;
        out.assign(sizeof(WAVEFORMATEX_), 0);
        memcpy(out.data(), &hdr, 16);
        return MMSYSERR_NOERROR;
    }
    if (!tt_peek_copy(&hdr, f, sizeof hdr)) return MMSYSERR_INVALPARAM;
    WORD tag = hdr.wFormatTag;
    WORD cb = hdr.cbSize;
    size_t need = sizeof(WAVEFORMATEX_);
    if (tag == 0xFFFE && cb >= 22) {
        need = sizeof(WFX_EXT);
    } else if ((tag == tt_acm::TAG_ALAW || tag == tt_acm::TAG_MULAW ||
                tag == tt_acm::TAG_IMA || tag == tt_acm::TAG_MSADPCM) && cb) {
        need = sizeof(WAVEFORMATEX_) + (size_t)cb;
    }
    if (need > sizeof(WAVEFORMATEX_) && !tt_mem_readable(f, need)) return MMSYSERR_INVALPARAM;
    out.clear();
    if (!tt::try_vec_grow(out, need)) return MMSYSERR_NOMEM;
    out.resize(need);
    if (need > sizeof(WAVEFORMATEX_) &&
        !tt_peek_copy(out.data() + sizeof(WAVEFORMATEX_), (const BYTE *)f + sizeof(WAVEFORMATEX_),
                      need - sizeof(WAVEFORMATEX_))) {
        out.clear();
        return MMSYSERR_INVALPARAM;
    }
    /* Preserve snapshotted header fields in case guest raced between probes */
    memcpy(out.data(), &hdr, sizeof hdr);
    return MMSYSERR_NOERROR;
}

/* waveOutOpen/waveInOpen's verdict on a format, as Windows gives it (the validate_fmt of Wine's
 * Windows-verified winmm wave.c): WAVERR_BADFORMAT, or MMSYSERR_INVALPARAM for odd sample sizes and a
 * wrong extensible nAvgBytesPerSec with WAVE_FORMAT_DIRECT. Bug: extensible subformats and valid
 * bits were not checked here (the open failed later with MMSYSERR_NOTENABLED or played garbage),
 * and plain 24/16-bit float came back WAVERR_BADFORMAT instead of MMSYSERR_INVALPARAM.
 * A-law, u-law, IMA ADPCM and Microsoft ADPCM go through the mapper (Windows converts them with
 * ACM; Wine maps them too unless WAVE_FORMAT_DIRECT): a direct open is WAVERR_BADFORMAT. */
MMRESULT check_format(const WAVEFORMATEX_ *f, bool direct)
{
    WAVEFORMATEX_ hdr{};
    memcpy(&hdr, f, 16);
    if (hdr.wFormatTag != 1) memcpy(&hdr, f, sizeof hdr);
    WORD tag = hdr.wFormatTag;
    WORD cb = hdr.cbSize;
    if (tag == tt_acm::TAG_ALAW || tag == tt_acm::TAG_MULAW || tag == tt_acm::TAG_IMA || tag == tt_acm::TAG_MSADPCM) {
        tt_acm::Format a;
        return !direct && tt_acm::parse(f, &a) ? MMSYSERR_NOERROR : WAVERR_BADFORMAT;
    }
    static const GUID pcm = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    static const GUID flt = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    WORD bits = hdr.wBitsPerSample, valid = bits;
    bool ext = tag == 0xFFFE, is_pcm, is_float;
    if (ext) {
        if (cb < 22) return WAVERR_BADFORMAT;
        WFX_EXT x{};
        memcpy(&x, f, sizeof x);
        valid = x.valid;
        is_pcm = x.sub == pcm; is_float = x.sub == flt;
    } else {
        is_pcm = tag == 1; is_float = tag == 3;
        if (!is_pcm && !is_float) return WAVERR_BADFORMAT;
        if (hdr.nChannels > 2) return WAVERR_BADFORMAT;
    }
    if (!hdr.nChannels || !hdr.nSamplesPerSec) return WAVERR_BADFORMAT;
    if (hdr.nBlockAlign != hdr.nChannels * bits / 8) return WAVERR_BADFORMAT;
    if (ext && hdr.nAvgBytesPerSec != (DWORD)hdr.nBlockAlign * hdr.nSamplesPerSec) return direct ? MMSYSERR_INVALPARAM : WAVERR_BADFORMAT;
    if (hdr.nChannels > 18 || hdr.nSamplesPerSec < 1000 || hdr.nSamplesPerSec > 384000) return WAVERR_BADFORMAT;   /* beyond any device */
    if (is_pcm) {
        if (bits % 8 || !bits) return WAVERR_BADFORMAT;
        if (bits == 32 && (!valid || valid > bits)) return WAVERR_BADFORMAT;
        if (bits != 8 && bits != 16 && bits != 24 && bits != 32) return direct ? MMSYSERR_INVALPARAM : WAVERR_BADFORMAT;
        if (bits == 32 && valid == 24) return MMSYSERR_NOERROR;
        return valid == bits ? MMSYSERR_NOERROR : WAVERR_BADFORMAT;
    }
    if (is_float) {
        if (bits % 8 || !bits || !valid || valid > bits) return WAVERR_BADFORMAT;
        if (bits != 32 && bits != 64) return direct ? MMSYSERR_INVALPARAM : WAVERR_BADFORMAT;
        return bits == 32 && valid == 32 ? MMSYSERR_NOERROR : WAVERR_BADFORMAT;
    }
    return WAVERR_BADFORMAT;
}
bool valid_format(const WAVEFORMATEX_ *f) { return check_format(f, false) == MMSYSERR_NOERROR; }

/* how the stream of a handle is opened (the caller sets flow, dur and event) */
HRESULT open_stream(UINT dev, const WFX_EXT &fmt, tt::AudioSpec &spec, IAudioClient_ **client, void **service)
{
    spec.flags = 0x80040000u /* AUTOCONVERTPCM | EVENTCALLBACK */;
    spec.rests = true;
    memcpy(&spec.fmt, &fmt, sizeof spec.fmt);
    if (dev != WAVE_MAPPER && !(spec.dev = get_dev(spec.flow, dev))) return E_FAIL;
    HRESULT hr = spec.open(client, service);
    return hr == S_OK ? (*client)->SetEventHandle(spec.event) : hr;
}
/* the frames written and not yet played (lock held); of a device that went away, as many as it said last */
UINT32 left_to_play(wave_out *w)
{
    UINT32 pad;
    HRESULT hr = w->client->GetCurrentPadding(&pad);
    if (hr == S_OK) w->held = pad;
    else if (hr == tt::AUDIO_DEVICE_LOST) w->lost = true;
    return w->held;
}

template <class D>
static inline bool wave_deque_can_push(const D &d, size_t add = 1u) noexcept
{
    using T = typename D::value_type;
    if (!add) return true;
    const size_t chunk_bytes = sizeof(T) > 512u ? sizeof(T) : 512u;
    const size_t per_chunk = sizeof(T) < 512u ? (512u / sizeof(T)) : 1u;
    const size_t new_chunks = (add - 1u) / per_chunk + 1u;
    size_t chunks = 0, map_slots = 0, chunk_total = 0, map_bytes = 0, need = 0;
    if (!tt::checked_add(d.size() / per_chunk, new_chunks + 1u, &chunks) ||
        !tt::checked_add(chunks, (size_t)8u, &map_slots) ||
        !tt::checked_mul(new_chunks, chunk_bytes, &chunk_total) ||
        !tt::checked_mul(map_slots, (size_t)(4u * sizeof(void *)), &map_bytes) ||
        !tt::checked_add(chunk_total, map_bytes, &need))
        return false;
    return tt::try_alloc_probe(need);
}

/* copy queued data into the endpoint buffer; returns headers that completed (to call back outside the lock) */
void pump(wave_out *w, std::vector<WAVEHDR_ *> &done)
{
    const UINT32 pad = left_to_play(w);
    if (w->lost) return;
    uint64_t pad_bytes = (uint64_t)pad * w->ep_align;
    uint64_t played = w->copied_bytes > pad_bytes ? w->copied_bytes - pad_bytes : 0;
    while (!w->pending.empty() && w->pending.front().second <= played) {
        if (!tt::try_vec_grow(done, done.size() + 1u)) break;
        WAVEHDR_ *h = w->pending.front().first;
        w->pending.pop_front();
        /* pending headers are copied and outside any running loop: they sit before w->cur */
        for (size_t idx = 0; idx < w->queue.size(); idx++) if (w->queue[idx].hdr == h) {
            w->queue.erase_at(idx);
            if (idx < w->cur) w->cur--;
            if (w->loop_start != (size_t)-1 && w->loop_start > idx) w->loop_start--;
            break;
        }
        hdr_done(h);
        done.push_back(h);
    }
    if (w->paused) return;
    UINT32 room = w->bufsize > pad ? w->bufsize - pad : 0;
    while (room && w->cur < w->queue.size()) {
        hdr_refresh(w->queue[w->cur]);
        queued q = w->queue[w->cur];
        if (q.len < w->cur_off) q.len = w->cur_off;   /* shortened while it plays: used up */
        if (w->cur_off == 0 && w->dec_pos == w->dec_frames && (q.flags & WHDR_BEGINLOOP) && w->loop_start != w->cur) { w->loop_start = w->cur; w->loops_left = q.loops; w->loop_copied_start = w->copied_bytes; }
        UINT32 frames = 0;
        DWORD unit = w->fmt.nBlockAlign;   /* less than this left: the header is used up (a partial last frame is dropped) */
        if (!w->codec) {
            DWORD left = q.len - w->cur_off;
            frames = left / w->fmt.nBlockAlign;
            if (frames > room) frames = room;
            if (frames) {
                BYTE *dst;
                HRESULT ghr = w->render->GetBuffer(frames, &dst);
                if (ghr != S_OK) break;   /* lost: the next round notices */
                /* samples the program has freed play as silence (inferred, Windows not recorded): the other headers and the
                 * completions keep their times */
                bool ok = tt_peek_copy(dst, q.data + w->cur_off, (size_t)frames * w->fmt.nBlockAlign);
                if (w->render->ReleaseBuffer(frames, ok ? 0 : 2 /* AUDCLNT_BUFFERFLAGS_SILENT */) == tt::AUDIO_DEVICE_LOST) break;
                w->cur_off += frames * w->fmt.nBlockAlign;
                w->copied_bytes += (uint64_t)frames * w->ep_align;
                w->held += frames;
                room -= frames;
            }
        } else {
            /* decode a block (G.711: up to 1024 frames) at a time; it goes out as the endpoint has room */
            unit = tt_acm::min_unit(w->acm);
            bool block = w->acm.tag == tt_acm::TAG_IMA || w->acm.tag == tt_acm::TAG_MSADPCM;
            if (w->dec_pos == w->dec_frames) {
                DWORD left = q.len - w->cur_off, n = block ? w->acm.align : w->acm.align * 1024u;
                if (n > left) n = left;
                w->dec_pos = w->dec_frames = 0;
                if (n >= unit) {
                    size_t dec_need = 0;
                    if (!tt::checked_mul((size_t)(block ? w->acm.spb : 1024u), (size_t)w->acm.channels, &dec_need) ||
                        !tt::try_vec_grow(w->dec, dec_need) || !tt::try_vec_grow(w->raw, (size_t)n))
                        break;
                    w->dec.resize(dec_need);
                    w->raw.resize(n);
                    if (!tt_peek_copy(w->raw.data(), q.data + w->cur_off, n))   /* freed: silence */
                        memset(w->raw.data(), w->acm.tag == tt_acm::TAG_MULAW ? 0xFF : w->acm.tag == tt_acm::TAG_ALAW ? 0xD5 : 0, n);
                    w->dec_frames = tt_acm::decode(w->acm, w->raw.data(), n, w->dec.data());
                    w->cur_off += block ? n : w->dec_frames * w->acm.align;
                    if (!w->dec_frames) w->cur_off = q.len;
                }
            }
            frames = w->dec_frames - w->dec_pos;
            if (frames > room) frames = room;
            if (frames) {
                BYTE *dst;
                HRESULT ghr = w->render->GetBuffer(frames, &dst);
                if (ghr != S_OK) break;   /* lost: the next round notices */
                memcpy(dst, w->dec.data() + (size_t)w->dec_pos * w->acm.channels, (size_t)frames * w->ep_align);
                if (w->render->ReleaseBuffer(frames, 0) == tt::AUDIO_DEVICE_LOST) break;
                w->dec_pos += frames;
                w->copied_bytes += (uint64_t)frames * w->ep_align;
                w->held += frames;
                room -= frames;
            }
        }
        if (q.len - w->cur_off < unit && w->dec_pos == w->dec_frames) {   /* this header is copied */
            bool in_loop = w->loop_start != (size_t)-1, end_loop = in_loop && (q.flags & WHDR_ENDLOOP);
            if (end_loop && w->loops_left > 1 && !w->break_loop && w->copied_bytes != w->loop_copied_start) { w->cur_off = 0; w->loops_left--; w->loop_copied_start = w->copied_bytes; w->cur = w->loop_start; continue; }
            const size_t pend_add = end_loop ? (w->cur >= w->loop_start ? w->cur - w->loop_start + 1u : 0u) : (!in_loop ? 1u : 0u);
            if (pend_add && !wave_deque_can_push(w->pending, pend_add)) break;
            w->cur_off = 0;
            if (end_loop) {                                  /* the loop's headers complete together, after the last pass */
                for (size_t i = w->loop_start; i <= w->cur; i++) w->pending.emplace_back(w->queue[i].hdr, w->copied_bytes);
                w->loop_start = (size_t)-1; w->break_loop = false;
            } else if (!in_loop) w->pending.emplace_back(q.hdr, w->copied_bytes);
            w->cur++;
        } else if (!frames) break;
    }
}

/* The device went away (bug: every header came back at once, for good, and a program that takes its time from the sound ran
 * 80 times too fast), or it may be back. Without the lock; ctrl_lock keeps the stream started or stopped meanwhile. */
void renew(wave_out *w)
{
    IAudioClient_ *c = nullptr;
    void *r = nullptr;
    bool lost;
    {
        tt::SysvScopedLock cl_guard(w->ctrl_lock);
        UINT32 held;
        { tt::SysvScopedLock l(w->lock); lost = w->lost; held = w->held; }
        if (!w->keep.renew(lost, !w->paused, held, w->bufsize, &c, &r)) return;
        tt::SysvScopedLock l(w->lock);
        w->lost = false;
        std::swap(c, w->client);
        void *old = w->render;
        w->render = (IAudioRenderClient_ *)r;
        r = old;
        w->client->GetBufferSize(&w->bufsize);
    }
    if (lost) tt_log("winmm: the audio device went away; opening it again\n");
    w->keep.drop(c, r, eRender_);
}

DWORD WINAPI worker(void *arg)
{
    wave_out *w = (wave_out *)arg;
    tt::UnwindUndo done_undo(w, [](void *p) {
        auto *wo = static_cast<wave_out *>(p);
        tt::PlainLock l(wo->lock);
        wo->worker_done = true;
        pthread_cond_broadcast(&wo->cv);
    }, /*at_end=*/true);
    tt_mmcss_scope mmcss("Audio");
    HRESULT co_hr = WAVE_API("ole32", "CoInitializeEx", HRESULT (WINAPI *)(void *, DWORD))(nullptr, 0 /* COINIT_MULTITHREADED */);
    w->keep.spec.dur = 1000000;   /* 100 ms */
    w->keep.spec.event = w->event;
    HRESULT hr = open_stream(w->dev, w->wfx, w->keep.spec, &w->client, (void **)&w->render);
    if (hr == S_OK) hr = w->client->GetBufferSize(&w->bufsize);
    if (hr == S_OK) hr = w->client->Start();
    if (hr != S_OK) {
        if (w->render) { w->render->Release(); w->render = nullptr; }
        if (w->client) { w->client->Release(); w->client = nullptr; }
    }
    {
        tt::SysvScopedLock l(w->lock);
        __atomic_store_n(&w->worker_fid, tt_fiber_id(), __ATOMIC_RELEASE);
        w->init_hr = hr;
        w->ready = true;
        if (hr != S_OK) {
            w->worker_done = true;
            done_undo.end();
        }
        pthread_cond_broadcast(&w->cv);
    }
    if (hr != S_OK) {
        if (co_hr == S_OK || co_hr == S_FALSE) WAVE_API("ole32", "CoUninitialize", void (WINAPI *)())();
        return 1;
    }
    std::vector<WAVEHDR_ *> done;
    DWORD ms = 10;
    for (tt_own_thread own;;) {
        k32_wait_single(w->event, w->keep.active() ? 10 : ms);
        bool lost;
        {
            tt::SysvScopedLock cl_guard(w->ctrl_lock);
            tt::SysvScopedLock l(w->lock);
            if (w->quit) break;
            pump(w, done);
            lost = w->lost;
            /* nothing to do: until waveOutWrite, waveOutRestart, waveOutClose or the end of the device. The stream gives an event
             * each period while it holds something; a header without a whole frame gives it nothing and is done in the next round */
            ms = w->paused || w->queue.empty() ? 0xFFFFFFFF : w->held ? 100 : 10;
        }
        for (auto *h : done) callback(w, WOM_DONE, (DWORD_PTR)h);
        done.clear();
        if (lost || w->keep.active()) renew(w);
    }
    w->client->Stop();
    if (w->render) { w->render->Release(); w->render = nullptr; }
    w->client->Release();
    w->client = nullptr;
    bool do_self = false;
    {
        tt::SysvScopedLock l(w->lock);
        do_self = w->self_close;
        done_undo.end();
        if (!do_self) {
            w->worker_done = true;
            pthread_cond_broadcast(&w->cv);
        }
    }
    if (do_self) {
        CbInfo cb = { (HANDLE)w, w->cb_type, w->cb, w->inst };
        k32_close_handle(w->thread); k32_close_handle(w->event);
        tt::kill_magic(w->magic);
        delete w;
        fire_cb(cb, WOM_CLOSE, 0);
    }
    if (co_hr == S_OK || co_hr == S_FALSE) WAVE_API("ole32", "CoUninitialize", void (WINAPI *)())();
    return 0;
}

MMRESULT check_hdr(wave_out *w, WAVEHDR_ *h, UINT size)
{
    if (!h || size < sizeof(WAVEHDR_) || !tt_mem_writable(h, sizeof(WAVEHDR_))) return MMSYSERR_INVALPARAM;
    if (!w) return MMSYSERR_INVALHANDLE;
    return MMSYSERR_NOERROR;
}

template <class C> MMRESULT error_text(MMRESULT e, C *buf, UINT n)
{
    static const struct { MMRESULT e; const char *s; } texts[] = {
        { 0, "The specified command was carried out." }, { 1, "Undefined external error." },
        { 2, "A device ID has been used that is out of range for your system." }, { 3, "The driver was not enabled." },
        { 4, "The specified device is already in use. Wait until it is free, and then try again." },
        { 5, "The specified device handle is invalid." }, { 6, "There is no driver installed on your system." },
        { 7, "There is not enough memory available for this task. Quit one or more applications to increase available memory, and then try again." },
        { 8, "This function is not supported. Use the Capabilities function to determine which functions and messages the driver supports." },
        { 9, "An error number was specified that is not defined in the system." }, { 10, "An invalid flag was passed to a system function." },
        { 11, "An invalid parameter was passed to a system function." },
        /* 12..21 and MIDI 70/71 are known codes on Win11 26100 (MMSYSERR_NOERROR); shortcut: only the start of 1, 20 and 71
         * is verified against Windows' text, upgrade the rest when a full Windows text is at hand */
        { 12, "Handle being used simultaneously on another thread (eg callback)." }, { 13, "Specified alias not found." },
        { 14, "The registry database is corrupt." }, { 15, "The specified registry key was not found." },
        { 16, "The registry could not be read." }, { 17, "The registry could not be written to." },
        { 18, "The registry key could not be deleted." }, { 19, "The registry value was not found." },
        { 20, "The driver does not call DriverCallback." }, { 21, "More data is available." },
        { 32, "The specified format is not supported or cannot be translated. Use the Capabilities function to determine the supported formats." },
        { 33, "Cannot perform this operation while media data is still playing. Reset the device, or wait until the data is finished playing." },
        { 34, "The wave header was not prepared. Use the Prepare function to prepare the header, and then try again." },
        { 64, "The MIDI header was not prepared. Use the Prepare function to prepare the header, and then try again." },
        { 65, "Cannot perform this operation while media data is still playing. Reset the device, or wait until the data is finished playing." },
        { 66, "A MIDI map was not found. There may be a problem with the driver, or the MIDIMAP.CFG file may be corrupt or missing." },
        { 67, "The port is transmitting data to the device. Wait until the data has been transmitted, and then try again." },
        { 68, "The current MIDI Mapper setup refers to a MIDI device that is not installed on the system." },
        { 69, "The current MIDI setup is damaged. Copy the original MIDIMAP.CFG file to the Windows SYSTEM directory, and then try again." },
        { 70, "The operation is not supported in this open mode." }, { 71, "The thru device is consuming a message." },
    };
    if (!n) return MMSYSERR_NOERROR;   /* Win11: a zero-size buffer succeeds first, NULL or not */
    if (!buf) return MMSYSERR_INVALPARAM;
    for (auto &t : texts) if (t.e == e) {
        UINT i = 0;
        for (; t.s[i] && i + 1 < n; i++) buf[i] = (C)t.s[i];
        buf[i] = 0;
        return MMSYSERR_NOERROR;
    }
    buf[0] = 0;
    return MMSYSERR_BADERRNUM;
}

} // namespace

/* ================================================================== waveOut */

namespace {
struct player;
player *ps_orphans;
static WINAPI __attribute__((noinline, cold)) void drain_ps_orphans_slow(void);
static inline void drain_ps_orphans(void)
{
    if (__builtin_expect(__atomic_load_n(&ps_orphans, __ATOMIC_ACQUIRE) != nullptr, 0))
        drain_ps_orphans_slow();
}
}

static WINAPI UINT tt_waveOutGetNumDevs(void) { drain_ps_orphans(); return num_devs(eRender_); }
static WINAPI MMRESULT tt_waveOutGetDevCapsW(UINT_PTR id, WAVEOUTCAPSW_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    { WaveOutUse u((HANDLE)id); if (wave_out *w = u.get()) id = w->dev; }               /* a handle stands for its device */
    if (!caps) return MMSYSERR_INVALPARAM;
    UINT n = num_devs(eRender_);
    if ((UINT)id == WAVE_MAPPER ? !n : (UINT)id >= n) return MMSYSERR_BADDEVICEID;
    UINT copy_sz = size < sizeof(WAVEOUTCAPSW_) ? size : sizeof(WAVEOUTCAPSW_);
    if (!tt_mem_writable(caps, copy_sz)) return MMSYSERR_INVALPARAM;
    WAVEOUTCAPSW_ c = {};
    c.wMid = 0xFF; c.wPid = 0xFFFF;                                                    /* MM_UNMAPPED / MM_PID_UNMAPPED */
    c.vDriverVersion = 0x0100;
    if ((UINT)id == WAVE_MAPPER) { const char *m = "Microsoft Sound Mapper"; for (int i = 0; m[i]; i++) c.szPname[i] = (WCHAR)m[i]; }
    else dev_name(eRender_, (UINT)id, c.szPname);
    c.dwFormats = 0x000FFFFF;                                                          /* WAVE_FORMAT_1M08 ... WAVE_FORMAT_96S16 */
    c.wChannels = 2;
    c.dwSupport = 0x4 | 0x8 | 0x20;                                                    /* VOLUME | LRVOLUME | SAMPLEACCURATE */
    if (!tt_poke_copy(caps, &c, copy_sz)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_waveOutGetDevCapsA(UINT_PTR id, WAVEOUTCAPSA_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    if (!caps) return MMSYSERR_INVALPARAM;
    WAVEOUTCAPSW_ w;
    MMRESULT r = tt_waveOutGetDevCapsW(id, &w, sizeof w);
    if (r) return r;
    UINT copy_sz = size < sizeof(WAVEOUTCAPSA_) ? size : sizeof(WAVEOUTCAPSA_);
    if (!tt_mem_writable(caps, copy_sz)) return MMSYSERR_INVALPARAM;
    WAVEOUTCAPSA_ a = {};
    a.wMid = w.wMid; a.wPid = w.wPid; a.vDriverVersion = w.vDriverVersion;
    tt_utf16_to_acp(w.szPname, -1, a.szPname, 32);
    a.szPname[31] = 0;
    a.dwFormats = w.dwFormats; a.wChannels = w.wChannels; a.dwSupport = w.dwSupport;
    if (!tt_poke_copy(caps, &a, copy_sz)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutOpen(HANDLE *out, UINT id, const WAVEFORMATEX_ *fmt, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    drain_ps_orphans();
    DWORD type = flags & CALLBACK_TYPEMASK;
    /* unknown flag bits are ignored (Windows 11: 0x80000000 opens the mapper like 0) */
    if ((flags & 0x10 /* WAVE_MAPPED_DEFAULT_COMMUNICATION_DEVICE */) && id != WAVE_MAPPER) return MMSYSERR_INVALFLAG;
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_FUNCTION && type != CALLBACK_EVENT)
        return MMSYSERR_INVALFLAG;
    if (!(flags & WAVE_FORMAT_QUERY)) {
        if (!out) return MMSYSERR_INVALPARAM;
        tt_guest_touch(out, sizeof(*out));
    }
    if (!fmt) return MMSYSERR_INVALPARAM;
    tt_guest_need(fmt, 16);
    std::vector<BYTE> fmt_buf;
    if (MMRESULT sr = snapshot_fmt(fmt, fmt_buf)) return sr;
    const WAVEFORMATEX_ *sfmt = (const WAVEFORMATEX_ *)fmt_buf.data();
    if (id == WAVE_MAPPER ? !num_devs(eRender_) : id >= num_devs(eRender_)) return MMSYSERR_BADDEVICEID;   /* no device: no mapper either */
    if (out && !(flags & WAVE_FORMAT_QUERY)) *out = nullptr;   /* cleared on failure (bug: left as it was) */
    if (MMRESULT r = check_format(sfmt, flags & WAVE_FORMAT_DIRECT)) return r;
    if (flags & WAVE_FORMAT_QUERY) return MMSYSERR_NOERROR;
    if (type == CALLBACK_WINDOW && cb && !WAVE_API("user32", "IsWindow", BOOL (WINAPI *)(HANDLE))((HANDLE)cb)) return MMSYSERR_INVALPARAM;
    if (tt_process_only_exiter()) return MMSYSERR_NODRIVER;
    constexpr size_t q_chunk = sizeof(queued) > 512u ? sizeof(queued) : 512u;
    constexpr size_t p_chunk = sizeof(std::pair<WAVEHDR_ *, uint64_t>) > 512u ? sizeof(std::pair<WAVEHDR_ *, uint64_t>) : 512u;
    wave_out *w = tt::try_alloc_probe(sizeof(wave_out) + q_chunk + p_chunk + 32u * sizeof(void *))
        ? new (std::nothrow) wave_out() : nullptr;
    if (!w) return MMSYSERR_NOMEM;
    w->dev = id;
    memcpy(&w->fmt, sfmt, 16);
    w->fmt.cbSize = 0;   /* the plain header for the byte arithmetic; WASAPI gets the full format */
    w->ep_align = sfmt->nBlockAlign;
    if (tt_acm::parse(sfmt, &w->acm) && tt_acm::decodable(w->acm)) {   /* the mapper's conversion: 16-bit PCM */
        w->codec = true;
        bool block = w->acm.tag == tt_acm::TAG_IMA || w->acm.tag == tt_acm::TAG_MSADPCM;
        size_t dec_cap = 0, raw_cap = 0;
        if (!tt::checked_mul((size_t)(block ? w->acm.spb : 1024u), (size_t)w->acm.channels, &dec_cap) ||
            !tt::checked_mul((size_t)w->acm.align, (size_t)(block ? 1u : 1024u), &raw_cap) ||
            !tt::try_vec_grow(w->dec, dec_cap) || !tt::try_vec_grow(w->raw, raw_cap)) {
            delete w;
            return MMSYSERR_NOMEM;
        }
        WAVEFORMATEX_ pcm = { 1, w->acm.channels, w->acm.rate, w->acm.rate * 2u * w->acm.channels, (WORD)(2 * w->acm.channels), 16, 0 };
        w->ep_align = pcm.nBlockAlign;
        wasapi_format(&pcm, &w->wfx);
    } else wasapi_format(sfmt, &w->wfx);
    w->cb_type = type; w->cb = cb; w->inst = inst;
    w->event = WAVE_API("kernel32", "CreateEventW", HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))(nullptr, FALSE, FALSE, nullptr);
    DWORD err = 0;
    w->thread = w->event ? tt_thread_create_native((void *)worker, w, &err) : nullptr;
    if (!w->thread) {
        if (w->event) k32_close_handle(w->event);
        delete w;
        return MMSYSERR_NOMEM;
    }
    bool stopped = false;
    {
        tt::SysvScopedLock l(w->lock);
        while (!w->ready) {
            if (tt_process_only_exiter()) { stopped = true; break; }
            tt::Ref tr = tt::handle(w->thread, TT_OBJ_THREAD);
            if (!tr || __atomic_load_n(&tr->u.thread.t->finished, __ATOMIC_ACQUIRE)) { stopped = true; break; }
            tr = tt::Ref();
            tt_cond_wait_look(&w->cv, &w->lock);
        }
    }
    if (stopped) {
        if (!tt_process_only_exiter()) {
            { tt::SysvScopedLock l(w->lock); w->quit = true; }
            k32_set_event(w->event);
            k32_wait_single(w->thread, 0xFFFFFFFF);
            k32_close_handle(w->thread); k32_close_handle(w->event);
            delete w;
        }
        return MMSYSERR_NODRIVER;
    }
    bool placed = false;
    if (w->init_hr == S_OK) {
        tt::SysvScopedLock l(handles_lock);
        placed = wave_table_insert_locked(out_tab, w);
    }
    if (!placed) {
        MMRESULT r = w->init_hr == S_OK ? MMSYSERR_NOMEM : MMSYSERR_NODRIVER;
        if (!tt_process_only_exiter()) {
            { tt::SysvScopedLock l(w->lock); w->quit = true; }
            k32_set_event(w->event);
            k32_wait_single(w->thread, 0xFFFFFFFF);
            k32_close_handle(w->thread); k32_close_handle(w->event);
            delete w;
        }
        return r;
    }
    *out = (HANDLE)w;
    std::vector<BYTE>().swap(fmt_buf);
    callback(w, WOM_OPEN, 0);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT wave_out_close_impl(HANDLE h)
{
    /* Fast path: avoid transiently flipping WAVE_SLOT_CLOSING (causing concurrent callers to see
     * MMSYSERR_INVALHANDLE) when buffers are visibly still queued. */
    {
        WaveOutUse u(h);
        wave_out *chk = u.get();
        if (!chk) return MMSYSERR_INVALHANDLE;
        tt::SysvScopedLock l(chk->lock);
        if (!chk->queue.empty()) return WAVERR_STILLPLAYING;
    }
    wave_out *w = nullptr;
    WaveChunk<wave_out> *chunk = nullptr;
    WaveSlot<wave_out> *slot = nullptr;
    int slot_idx = -1;
    bool exiting = false;
    tt::UnwindUndo close_undo(nullptr, [](void *p) {
        if (!p) return;
        auto *s = static_cast<WaveSlot<wave_out> *>(p);
        tt::PlainLock l(handles_lock);
        __atomic_fetch_and(&s->refs, ~WAVE_SLOT_CLOSING, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&handles_idle);
    }, /*at_end=*/true);
    {
        tt::SysvScopedLock l(handles_lock);
        slot = wave_table_find_closing_locked(out_tab, h, &chunk, &slot_idx);
        if (!slot) return MMSYSERR_INVALHANDLE;
        w = slot->w;
        __atomic_fetch_or(&slot->refs, WAVE_SLOT_CLOSING, __ATOMIC_ACQ_REL);
        close_undo.held(slot);
        while (__atomic_load_n(&slot->refs, __ATOMIC_ACQUIRE) != WAVE_SLOT_CLOSING) {
            if (tt_process_only_exiter()) { exiting = true; break; }
            tt_cond_wait_look(&handles_idle, &handles_lock);
        }
        if (exiting) {
            __atomic_fetch_and(&chunk->mask, ~(1ULL << slot_idx), __ATOMIC_RELEASE);
            __atomic_store_n(&slot->w, (wave_out *)nullptr, __ATOMIC_RELEASE);
            __atomic_store_n(&slot->refs, 0u, __ATOMIC_RELEASE);
            close_undo.end();
        }
    }
    if (exiting) return MMSYSERR_NOERROR;
    uint64_t wfid = __atomic_load_n(&w->worker_fid, __ATOMIC_ACQUIRE);
    bool self = wfid != 0 && wfid == tt_fiber_id();
    bool busy = false;
    {
        tt::SysvScopedLock l(w->lock);
        if (!w->queue.empty()) busy = true;
    }
    if (busy) {
        tt::SysvScopedLock l(handles_lock);
        __atomic_fetch_and(&slot->refs, ~WAVE_SLOT_CLOSING, __ATOMIC_RELEASE);
        close_undo.end();
        pthread_cond_broadcast(&handles_idle);
        return WAVERR_STILLPLAYING;
    }
    {
        tt::SysvScopedLock l(handles_lock);
        __atomic_fetch_and(&chunk->mask, ~(1ULL << slot_idx), __ATOMIC_RELEASE);
        __atomic_store_n(&slot->w, (wave_out *)nullptr, __ATOMIC_RELEASE);
        __atomic_fetch_and(&slot->refs, ~WAVE_SLOT_CLOSING, __ATOMIC_RELEASE);
        close_undo.end();
    }
    bool done = false;
    {
        tt::SysvScopedLock l(w->lock);
        w->quit = true;
        if (self) w->self_close = true;
        k32_set_event(w->event);
        if (self) return MMSYSERR_NOERROR;
        while (!w->worker_done && !tt_process_only_exiter())
            tt_cond_wait_look(&w->cv, &w->lock);
        done = w->worker_done;
    }
    CbInfo cb = { (HANDLE)w, w->cb_type, w->cb, w->inst };
    if (done && !tt_process_only_exiter()) {
        k32_close_handle(w->thread); k32_close_handle(w->event);
        tt::kill_magic(w->magic);
        delete w;
    }
    fire_cb(cb, WOM_CLOSE, 0);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutClose(HANDLE h)
{
    drain_ps_orphans();
    return wave_out_close_impl(h);
}
static WINAPI TT_NOSP MMRESULT tt_waveOutPrepareHeader(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    if (!hdr || size < sizeof(WAVEHDR_)) return MMSYSERR_INVALPARAM;
    wave_touch_hdr(hdr);
    WaveOutUse u(h);
    if (!u.get()) return MMSYSERR_INVALHANDLE;
    return prepare(hdr);
}
static WINAPI MMRESULT tt_waveOutUnprepareHeader(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    if (!hdr || size < sizeof(WAVEHDR_) || !tt_mem_writable(hdr, sizeof(WAVEHDR_))) return MMSYSERR_INVALPARAM;
    DWORD f = 0;
    if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
    if (!(f & WHDR_PREPARED)) return MMSYSERR_NOERROR;
    WaveOutUse u(h);
    wave_out *w = u.get();
    if (MMRESULT r = check_hdr(w, hdr, size)) return r;
    tt::ScopedLock l(w->lock);
    return hdr_unprepare(hdr);
}
static WINAPI TT_NOSP MMRESULT tt_waveOutWrite(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    if (!hdr || size < sizeof(WAVEHDR_) || !wave_probe_writable(hdr, sizeof(WAVEHDR_))) return MMSYSERR_INVALPARAM;
    WAVEHDR_ s;
    if (!tt_peek_copy(&s, hdr, sizeof s)) return MMSYSERR_INVALPARAM;
    if (!(s.dwFlags & WHDR_PREPARED)) return WAVERR_UNPREPARED;
    WaveOutUse u(h);
    wave_out *w = u.get();
    if (!w) return MMSYSERR_INVALHANDLE;
    if (s.dwBufferLength && (!s.lpData || !wave_probe_readable(s.lpData, s.dwBufferLength))) return MMSYSERR_INVALPARAM;
    {
        tt::ScopedLock l(w->lock);
        if (!w->queue.ensure_one()) return MMSYSERR_NOMEM;
        if (MMRESULT r = hdr_take(hdr, false)) return r;
        w->queue.push_back_unchecked({ hdr, s.lpData, s.dwBufferLength, s.dwFlags, s.dwLoops });
    }
    k32_set_event(w->event);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutPause(HANDLE h)
{
    WaveOutUse u(h);
    wave_out *w = u.get();
    if (!w) return MMSYSERR_INVALHANDLE;
    tt::ScopedLock cl_guard(w->ctrl_lock);
    IAudioClient_ *cl = nullptr;
    {
        tt::ScopedLock l(w->lock);
        if (!w->paused) { w->paused = true; cl = w->client; }
    }
    if (cl) cl->Stop();
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutRestart(HANDLE h)
{
    WaveOutUse u(h);
    wave_out *w = u.get();
    if (!w) return MMSYSERR_INVALHANDLE;
    tt::ScopedLock cl_guard(w->ctrl_lock);
    IAudioClient_ *cl = nullptr;
    {
        tt::ScopedLock l(w->lock);
        if (w->paused) { w->paused = false; cl = w->client; }
    }
    if (cl) { cl->Start(); k32_set_event(w->event); }   /* headers written in the pause */
    return MMSYSERR_NOERROR;
}
/* stop, return every queued header (WHDR_DONE, WOM_DONE) and set the position back to 0 */
static WINAPI MMRESULT wave_out_reset_impl(HANDLE h)
{
    auto *done = new (std::nothrow) std::vector<WAVEHDR_ *>();
    if (!done) return MMSYSERR_NOMEM;
    tt::UnwindUndo done_undo(done, [](void *p) { delete static_cast<std::vector<WAVEHDR_ *> *>(p); });
    CbInfo cb;
    {
        WaveOutUse u(h);
        wave_out *w = u.get();
        if (!w) { done_undo.end(); delete done; return MMSYSERR_INVALHANDLE; }
        cb = { (HANDLE)w, w->cb_type, w->cb, w->inst };
        tt::SysvScopedLock cl_guard(w->ctrl_lock);
        IAudioClient_ *cl = nullptr;
        {
            tt::SysvScopedLock l(w->lock);
            w->paused = true;
            cl = w->client;
        }
        if (cl) { cl->Stop(); cl->Reset(); }
        {
            tt::SysvScopedLock l(w->lock);
            bool done_ok = tt::try_vec_grow(*done, w->queue.size());
            for (size_t i = 0; i < w->queue.size(); i++) { hdr_done(w->queue[i].hdr); if (done_ok) done->push_back(w->queue[i].hdr); }
            w->queue.clear(); w->pending.clear();
            w->cur = 0; w->cur_off = 0; w->copied_bytes = 0; w->held = 0; w->loop_start = (size_t)-1; w->break_loop = false;
            w->dec_pos = w->dec_frames = 0;
            w->paused = false;
        }
        if (cl) cl->Start();
    }
    for (auto *hd : *done) fire_cb(cb, WOM_DONE, (DWORD_PTR)hd);
    done_undo.end();
    delete done;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutReset(HANDLE h)
{
    drain_ps_orphans();
    return wave_out_reset_impl(h);
}
static WINAPI MMRESULT tt_waveOutBreakLoop(HANDLE h)
{
    WaveOutUse u(h);
    wave_out *w = u.get();
    if (!w) return MMSYSERR_INVALHANDLE;
    tt::ScopedLock l(w->lock);
    if (w->loop_start != (size_t)-1) w->break_loop = true;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_waveOutGetPosition(HANDLE h, MMTIME_ *t, UINT size)
{
    if (!t) return MMSYSERR_INVALPARAM;
    WaveOutUse u(h);
    wave_out *w = u.get();
    if (!w) return MMSYSERR_INVALHANDLE;
    if (size < sizeof(MMTIME_)) return MMSYSERR_ERROR;
    uint64_t frames;
    {
        tt::ScopedLock l(w->lock);
        const UINT32 pad = left_to_play(w);
        uint64_t copied_frames = div_u64_u16(w->copied_bytes, (uint16_t)w->ep_align);
        frames = copied_frames > pad ? copied_frames - pad : 0;
    }
    /* a decoded format counts in its own bytes: frames at its average byte rate, as Wine's mapper does */
    uint64_t bytes;
    if (w->codec) {
        uint64_t num = frames * w->fmt.nAvgBytesPerSec;
        bytes = div_u64_u32(num, w->fmt.nSamplesPerSec);
    } else {
        bytes = frames * w->fmt.nBlockAlign;
    }
    return fill_position(t, size, bytes, w->fmt, frames);
}
namespace {
using IChannelAudioVolume_ = tt_wasapi::IChannelAudioVolume;
ISimpleAudioVolume_ *device_session_volume(IMMDevice_ *d, IAudioSessionControl_ **ctl = nullptr, IChannelAudioVolume_ **chv = nullptr);
ISimpleAudioVolume_ *mixer_volume(UINT id, IAudioSessionControl_ **ctl = nullptr, IChannelAudioVolume_ **chv = nullptr);
/* the device number that waveOutGetVolume and waveOutSetVolume were given instead of a handle; -1: a handle, or nothing */
int volume_device(HANDLE h)
{
    if ((ULONG_PTR)h == WAVE_MAPPER) return (int)default_id(eRender_);
    return !h || (ULONG_PTR)h < num_devs(eRender_) ? (int)(ULONG_PTR)h : -1;
}
MMRESULT session_get_volume(ISimpleAudioVolume_ *sv, IChannelAudioVolume_ *cv, DWORD *vol)
{
    if (!sv) { if (cv) cv->Release(); return MMSYSERR_NODRIVER; }
    float master = 1.0f, cl = 1.0f, cr = 1.0f;
    sv->GetMasterVolume(&master);
    if (cv) {
        UINT32 nch = 0;
        if (cv->GetChannelCount(&nch) == S_OK && nch >= 1) {
            cv->GetChannelVolume(0, &cl);
            if (nch >= 2) cv->GetChannelVolume(1, &cr);
            else cr = cl;
        }
        cv->Release();
    }
    sv->Release();
    auto to_u16 = [](float x) -> WORD {
        long v = lrintf(x * 65535.0f);
        return (WORD)(v < 0 ? 0 : v > 65535 ? 65535 : v);
    };
    *vol = (DWORD)to_u16(master * cl) | ((DWORD)to_u16(master * cr) << 16);
    return MMSYSERR_NOERROR;
}
MMRESULT session_set_volume(ISimpleAudioVolume_ *sv, IChannelAudioVolume_ *cv, DWORD vol)
{
    if (!sv) { if (cv) cv->Release(); return MMSYSERR_NODRIVER; }
    float fl = (float)(WORD)vol / 65535.0f;
    float fr = (float)(WORD)(vol >> 16) / 65535.0f;
    float m = fl > fr ? fl : fr;
    sv->SetMasterVolume(m, nullptr);
    if (cv) {
        UINT32 nch = 0;
        if (cv->GetChannelCount(&nch) == S_OK && nch >= 1 && nch <= 32) {
            float cur[32], next[32];
            bool have_cur = cv->GetAllVolumes(nch, cur) == S_OK;
            for (UINT32 i = 0; i < nch; i++) next[i] = 1.0f;
            if (m > 0.0f) {
                next[0] = fl / m > 1.0f ? 1.0f : fl / m;
                if (nch >= 2) next[1] = fr / m > 1.0f ? 1.0f : fr / m;
            }
            bool diff = !have_cur;
            for (UINT32 i = 0; !diff && i < nch; i++) diff = cur[i] != next[i];
            if (diff) cv->SetAllVolumes(nch, next, nullptr);
        }
        cv->Release();
    }
    sv->Release();
    return MMSYSERR_NOERROR;
}
}
static WINAPI MMRESULT tt_waveOutGetVolume(HANDLE h, DWORD *vol)
{
    if (!vol || !tt_mem_writable(vol, sizeof *vol)) return MMSYSERR_INVALPARAM;
    IChannelAudioVolume_ *cv = nullptr;
    if (int d = volume_device(h); d >= 0) {
        ISimpleAudioVolume_ *sv = mixer_volume((UINT)d, nullptr, &cv);
        return session_get_volume(sv, cv, vol);
    }
    WaveOutUse u(h);
    wave_out *w = u.get();
    if (!w) return MMSYSERR_BADDEVICEID;
    ISimpleAudioVolume_ *sv = w->keep.spec.dev
        ? device_session_volume(w->keep.spec.dev, nullptr, &cv)
        : mixer_volume(w->dev == WAVE_MAPPER ? default_id(eRender_) : w->dev, nullptr, &cv);
    return session_get_volume(sv, cv, vol);
}
static WINAPI MMRESULT tt_waveOutSetVolume(HANDLE h, DWORD vol)
{
    IChannelAudioVolume_ *cv = nullptr;
    if (int d = volume_device(h); d >= 0) {
        ISimpleAudioVolume_ *sv = mixer_volume((UINT)d, nullptr, &cv);
        return session_set_volume(sv, cv, vol);
    }
    WaveOutUse u(h);
    wave_out *w = u.get();
    if (!w) return MMSYSERR_INVALHANDLE;
    ISimpleAudioVolume_ *sv = w->keep.spec.dev
        ? device_session_volume(w->keep.spec.dev, nullptr, &cv)
        : mixer_volume(w->dev == WAVE_MAPPER ? default_id(eRender_) : w->dev, nullptr, &cv);
    return session_set_volume(sv, cv, vol);
}
/* a handle opened on WAVE_MAPPER reports WAVE_MAPPER (Windows; Wine's wave.c; bug: the default
 * device's ID) */
static WINAPI TT_NOSP MMRESULT tt_waveOutGetID(HANDLE h, UINT *id)
{
    if (__builtin_expect(!id || !tt_touch_write_byte(id) ||
                         !tt_touch_write_byte((char *)id + sizeof(*id) - 1), 0))
        return MMSYSERR_INVALPARAM;
    WaveOutUse u(h);
    wave_out *w = u.get();
    if (__builtin_expect(!w, 0)) return MMSYSERR_INVALHANDLE;
    if (__builtin_expect(!tt_poke(id, w->dev), 0)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
/* waveOutMessage/waveInMessage on a device ID, WAVE_MAPPER or a handle: the driver messages programs
 * send (bug: MMSYSERR_INVALHANDLE for device IDs and WAVE_MAPPER, MMSYSERR_NOTSUPPORTED otherwise):
 *   DRVM_MAPPER_PREFERRED_GET (WAVE_MAPPER): the preferred device ID (-1 without devices) and flags;
 *   DRV_QUERYFUNCTIONINSTANCEID(SIZE): the MMDevice endpoint ID (how programs and DirectSound match
 *   a winmm device to an IMMDevice); DRV_QUERYDEVICEINTERFACE(SIZE): its device interface path;
 *   DRV_QUERYMAPPABLE: yes. */
MMRESULT dev_message(int flow, UINT dev, UINT m, DWORD_PTR a, DWORD_PTR b)
{
    constexpr UINT DRV_QUERYMAPPABLE = 0x805, DRV_QUERYDEVICEINTERFACE = 0x80C, DRV_QUERYDEVICEINTERFACESIZE = 0x80D,
        DRV_QUERYFUNCTIONINSTANCEID = 0x811, DRV_QUERYFUNCTIONINSTANCEIDSIZE = 0x812,
        DRVM_MAPPER_PREFERRED_GET = 0x2015, DRVM_MAPPER_CONSOLEVOICECOM_GET = 0x2017;
    switch (m) {
    case DRVM_MAPPER_PREFERRED_GET:
    case DRVM_MAPPER_CONSOLEVOICECOM_GET: {
        if (dev != WAVE_MAPPER) return MMSYSERR_NOTSUPPORTED;
        if (!a || !b || !tt_mem_writable((void *)a, sizeof(DWORD)) || !tt_mem_writable((void *)b, sizeof(DWORD))) return MMSYSERR_INVALPARAM;
        UINT n = num_devs(flow);
        *(DWORD *)a = n ? default_id(flow) : 0xFFFFFFFF;
        *(DWORD *)b = 0;
        return n ? MMSYSERR_NOERROR : MMSYSERR_NODRIVER;
    }
    case DRV_QUERYMAPPABLE: return MMSYSERR_NOERROR;
    case DRV_QUERYDEVICEINTERFACE: case DRV_QUERYDEVICEINTERFACESIZE:
    case DRV_QUERYFUNCTIONINSTANCEID: case DRV_QUERYFUNCTIONINSTANCEIDSIZE: {
        if (!a) return MMSYSERR_INVALPARAM;
        bool want_size = m == DRV_QUERYDEVICEINTERFACESIZE || m == DRV_QUERYFUNCTIONINSTANCEIDSIZE;
        if (want_size && !tt_mem_writable((void *)a, sizeof(ULONG))) return MMSYSERR_INVALPARAM;
        IMMDevice_ *d = get_dev(flow, dev);
        WCHAR *id = nullptr;
        if (!d || d->GetId(&id) != S_OK || !id) { if (d) d->Release(); return MMSYSERR_NODRIVER; }
        d->Release();
        bool iface = m == DRV_QUERYDEVICEINTERFACE || m == DRV_QUERYDEVICEINTERFACESIZE;
        const char16_t *pre = iface ? u"\\\\?\\SWD#MMDEVAPI#" : u"";
        const char16_t *suf = iface ? (flow == eRender_ ? u"#{e6327cad-dcec-4949-ae8a-991e976a79d2}"
                                                        : u"#{2eef81be-33fa-4800-9670-1cd474972c3f}") : u"";
        size_t pre_n = std::char_traits<char16_t>::length(pre);
        size_t id_n = std::char_traits<char16_t>::length((const char16_t *)id);
        size_t suf_n = std::char_traits<char16_t>::length(suf);
        size_t total_ch = 0, need_bytes = 0;
        if (!tt::checked_add(pre_n, id_n, &total_ch) || !tt::checked_add(total_ch, suf_n, &total_ch) ||
            !tt::checked_add(total_ch, (size_t)1, &need_bytes) || !tt::checked_mul(need_bytes, sizeof(WCHAR), &need_bytes) ||
            need_bytes > UINT32_MAX) {
            tt_CoTaskMemFree(id);
            return MMSYSERR_NOMEM;
        }
        ULONG need = (ULONG)need_bytes;
        if (want_size) { tt_CoTaskMemFree(id); return tt_poke_copy((void *)a, &need, sizeof need) ? MMSYSERR_NOERROR : MMSYSERR_INVALPARAM; }
        std::u16string s;
        if (!tt::try_str_reserve(s, total_ch)) { tt_CoTaskMemFree(id); return MMSYSERR_NOMEM; }
        if (pre_n) s.append(pre, pre_n);
        if (id_n) s.append((const char16_t *)id, id_n);
        tt_CoTaskMemFree(id);
        if (suf_n) s.append(suf, suf_n);
        if (b < need || !tt_mem_writable((void *)a, need) || !tt_poke_copy((void *)a, s.c_str(), need)) return MMSYSERR_INVALPARAM;
        return MMSYSERR_NOERROR;
    }
    }
    return MMSYSERR_NOTSUPPORTED;
}
static WINAPI TT_NOSP MMRESULT tt_waveOutGetPitch(HANDLE h, DWORD *p) { if (!p) return MMSYSERR_INVALPARAM; return WaveOutUse(h).get() ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI TT_NOSP MMRESULT tt_waveOutSetPitch(HANDLE h, DWORD p) { (void)p; return WaveOutUse(h).get() ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI TT_NOSP MMRESULT tt_waveOutGetPlaybackRate(HANDLE h, DWORD *p) { if (!p) return MMSYSERR_INVALPARAM; return WaveOutUse(h).get() ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI TT_NOSP MMRESULT tt_waveOutSetPlaybackRate(HANDLE h, DWORD p) { (void)p; return WaveOutUse(h).get() ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutMessage(HANDLE h, UINT m, DWORD_PTR a, DWORD_PTR b)
{
    UINT dev;
    bool got = false;
    { WaveOutUse u(h); if (wave_out *w = u.get()) { dev = w->dev; got = true; } }
    if (!got) {
        if ((UINT)(ULONG_PTR)h == WAVE_MAPPER || (ULONG_PTR)h < num_devs(eRender_)) dev = (UINT)(ULONG_PTR)h;
        else return MMSYSERR_INVALHANDLE;
    }
    return dev_message(eRender_, dev, m, a, b);
}
static WINAPI MMRESULT tt_waveOutGetErrorTextW(MMRESULT e, WCHAR *b, UINT n) { return error_text(e, b, n); }
static WINAPI MMRESULT tt_waveOutGetErrorTextA(MMRESULT e, char *b, UINT n) { return error_text(e, b, n); }

/* ================================================================== waveIn */

namespace {
struct wave_in {
    uint32_t magic = 0x5749494E;   /* 'WIIN' */
    UINT dev = 0;
    WORD g711 = 0;                 /* A-law/u-law through the mapper: recorded as 16-bit PCM, encoded here */
    std::vector<BYTE> enc;
    WAVEFORMATEX_ fmt{};
    WFX_EXT wfx{};
    DWORD cb_type = 0;
    DWORD_PTR cb = 0, inst = 0;
    pthread_mutex_t ctrl_lock = PTHREAD_MUTEX_INITIALIZER;   /* serializes WASAPI Start/Stop/Reset; order: ctrl_lock -> lock */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    WaveRing queue;                /* added, not yet returned (WHDR_INQUEUE), filled in order */
    uint64_t bytes = 0;            /* recorded since the last reset (waveInGetPosition) */
    bool started = false, quit = false, self_close = false, worker_done = false;
    bool lost = false;             /* the device went away: the worker renews the stream */
    tt::AudioKeep keep;
    IAudioClient_ *client = nullptr;
    IAudioCaptureClient_ *capture = nullptr;
    HANDLE thread = nullptr, event = nullptr;
    uint64_t worker_fid = 0;
    HRESULT init_hr = S_OK;
    bool ready = false;
    wave_in() = default;
    ~wave_in() { pthread_cond_destroy(&cv); pthread_mutex_destroy(&lock); pthread_mutex_destroy(&ctrl_lock); }
    wave_in(const wave_in &) = delete;
    wave_in &operator=(const wave_in &) = delete;
};
WaveTable<wave_in> in_tab;
struct WaveInUse : WaveUse<wave_in> {
    __attribute__((always_inline)) explicit WaveInUse(HANDLE h) : WaveUse(in_tab, h) {}
};
void in_callback(wave_in *w, UINT msg, DWORD_PTR p1)
{
    fire_cb({ (HANDLE)w, w->cb_type, w->cb, w->inst }, msg, p1);
}
void in_complete(WAVEHDR_ *h, std::vector<WAVEHDR_ *> &done)
{
    hdr_done(h);
    if (tt::try_vec_grow(done, done.size() + 1u)) done.push_back(h);
}
/* moves recorded packets into the queued headers (lock held); data without a header is lost, like
 * on Windows, but still counts for the position */
void in_pump(wave_in *w, std::vector<WAVEHDR_ *> &done)
{
    if (!w->started) return;
    for (;;) {
        UINT32 next = 0;
        HRESULT hr = w->capture->GetNextPacketSize(&next);
        if (hr == tt::AUDIO_DEVICE_LOST) w->lost = true;
        if (hr != S_OK || !next) break;
        BYTE *data = nullptr; UINT32 frames = 0; DWORD flags = 0;
        hr = w->capture->GetBuffer(&data, &frames, &flags, nullptr, nullptr);
        if (hr != S_OK) break;   /* lost: the next round notices */
        size_t n = (size_t)frames * w->fmt.nBlockAlign, off = 0;
        if (w->started && w->g711) {
            if (!tt::try_vec_grow(w->enc, n)) { w->capture->ReleaseBuffer(frames); break; }
            w->enc.resize(n);
            for (size_t i = 0; i < n; i++) {
                int16_t v = flags & 2 ? 0 : (int16_t)(data[2 * i] | data[2 * i + 1] << 8);
                w->enc[i] = w->g711 == tt_acm::TAG_ALAW ? tt_acm::linear_to_alaw(v) : tt_acm::linear_to_ulaw(v);
            }
            data = w->enc.data();
        } else if (w->started && (flags & 2 /* AUDCLNT_BUFFERFLAGS_SILENT */)) {
            if (!tt::try_vec_grow(w->enc, n)) { w->capture->ReleaseBuffer(frames); break; }
            w->enc.assign(n, w->fmt.wBitsPerSample == 8 ? 0x80 : 0);
            data = w->enc.data();
        }
        if (w->started) {
            w->bytes += n;
            while (off < n && !w->queue.empty()) {
                queued &q = w->queue.front();
                hdr_refresh(q);
                size_t room = q.len > q.rec ? q.len - q.rec : 0, k = n - off < room ? n - off : room;
                bool ok = tt_poke_copy(q.data + q.rec, data + off, k, &k);
                if (!ok) { size_t part = (q.rec + k) % w->fmt.nBlockAlign; k -= part < k ? part : k; }   /* whole frames only */
                q.rec += (DWORD)k;
                off += k;
                tt_poke(&q.hdr->dwBytesRecorded, q.rec);
                /* full, or the program has freed its buffer: back with what it holds, the recording goes on in the next one
                 * (inferred, Windows not recorded) */
                if (!ok || q.rec >= q.len) {
                    if (!tt::try_vec_grow(done, done.size() + 1u)) break;
                    WAVEHDR_ *h = q.hdr;
                    w->queue.pop_front();
                    in_complete(h, done);
                }
            }
        }
        w->capture->ReleaseBuffer(frames);
    }
}
/* the device went away (bug: every header came back at once, empty, for good), or it may be back; as renew() above */
void in_renew(wave_in *w)
{
    IAudioClient_ *c = nullptr;
    void *s = nullptr;
    bool lost;
    {
        tt::SysvScopedLock cl_guard(w->ctrl_lock);
        { tt::SysvScopedLock l(w->lock); lost = w->lost; }
        if (!w->keep.renew(lost, w->started, 0, w->wfx.rate / 5 /* 200 ms */, &c, &s)) return;
        tt::SysvScopedLock l(w->lock);
        w->lost = false;
        std::swap(c, w->client);
        void *old = w->capture;
        w->capture = (IAudioCaptureClient_ *)s;
        s = old;
    }
    if (lost) tt_log("winmm: the recording device went away; opening it again\n");
    w->keep.drop(c, s, eCapture_);
}
DWORD WINAPI in_worker(void *arg)
{
    wave_in *w = (wave_in *)arg;
    tt::UnwindUndo done_undo(w, [](void *p) {
        auto *wi = static_cast<wave_in *>(p);
        tt::PlainLock l(wi->lock);
        wi->worker_done = true;
        pthread_cond_broadcast(&wi->cv);
    }, /*at_end=*/true);
    tt_mmcss_scope mmcss("Capture");
    HRESULT co_hr = WAVE_API("ole32", "CoInitializeEx", HRESULT (WINAPI *)(void *, DWORD))(nullptr, 0 /* COINIT_MULTITHREADED */);
    w->keep.spec.flow = eCapture_;
    w->keep.spec.dur = 2000000;   /* 200 ms */
    w->keep.spec.event = w->event;
    HRESULT hr = open_stream(w->dev, w->wfx, w->keep.spec, &w->client, (void **)&w->capture);
    if (hr != S_OK) {
        if (w->capture) { w->capture->Release(); w->capture = nullptr; }
        if (w->client) { w->client->Release(); w->client = nullptr; }
    }
    {
        tt::SysvScopedLock l(w->lock);
        __atomic_store_n(&w->worker_fid, tt_fiber_id(), __ATOMIC_RELEASE);
        w->init_hr = hr;
        w->ready = true;
        if (hr != S_OK) {
            w->worker_done = true;
            done_undo.end();
        }
        pthread_cond_broadcast(&w->cv);
    }
    if (hr != S_OK) {
        if (co_hr == S_OK || co_hr == S_FALSE) WAVE_API("ole32", "CoUninitialize", void (WINAPI *)())();
        return 1;
    }
    std::vector<WAVEHDR_ *> done;
    bool rests = true;   /* until waveInStart, waveInClose or the end of the device */
    for (tt_own_thread own;;) {
        k32_wait_single(w->event, w->keep.active() ? 20 : rests ? 0xFFFFFFFF : 100);   /* the stream gives an event for each packet */
        bool lost;
        {
            tt::SysvScopedLock cl_guard(w->ctrl_lock);
            tt::SysvScopedLock l(w->lock);
            if (w->quit) break;
            in_pump(w, done);
            lost = w->lost;
            rests = !w->started;
        }
        for (auto *h : done) in_callback(w, WIM_DATA, (DWORD_PTR)h);
        done.clear();
        if (lost || w->keep.active()) in_renew(w);
    }
    w->client->Stop();
    w->capture->Release();
    w->capture = nullptr;
    w->client->Release();
    w->client = nullptr;
    bool do_self = false;
    {
        tt::SysvScopedLock l(w->lock);
        do_self = w->self_close;
        done_undo.end();
        if (!do_self) {
            w->worker_done = true;
            pthread_cond_broadcast(&w->cv);
        }
    }
    if (do_self) {
        CbInfo cb = { (HANDLE)w, w->cb_type, w->cb, w->inst };
        k32_close_handle(w->thread); k32_close_handle(w->event);
        tt::kill_magic(w->magic);
        delete w;
        fire_cb(cb, WIM_CLOSE, 0);
    }
    if (co_hr == S_OK || co_hr == S_FALSE) WAVE_API("ole32", "CoUninitialize", void (WINAPI *)())();
    return 0;
}
MMRESULT in_check_hdr(wave_in *w, WAVEHDR_ *h, UINT size)
{
    if (!h || size < sizeof(WAVEHDR_) || !tt_mem_writable(h, sizeof(WAVEHDR_))) return MMSYSERR_INVALPARAM;
    if (!w) return MMSYSERR_INVALHANDLE;
    return MMSYSERR_NOERROR;
}
} // namespace

static WINAPI UINT tt_waveInGetNumDevs(void) { return num_devs(eCapture_); }
static WINAPI MMRESULT tt_waveInGetDevCapsW(UINT_PTR id, WAVEINCAPSW_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    { WaveInUse u((HANDLE)id); if (wave_in *w = u.get()) id = w->dev; }
    if (!caps) return MMSYSERR_INVALPARAM;
    UINT n = num_devs(eCapture_);
    if ((UINT)id == WAVE_MAPPER ? !n : (UINT)id >= n) return MMSYSERR_BADDEVICEID;
    UINT copy_n = size < sizeof(WAVEINCAPSW_) ? size : (UINT)sizeof(WAVEINCAPSW_);
    if (copy_n && !tt_mem_writable(caps, copy_n)) return MMSYSERR_INVALPARAM;
    WAVEINCAPSW_ c = {};
    c.wMid = 0xFF; c.wPid = 0xFFFF;
    c.vDriverVersion = 0x0100;
    if ((UINT)id == WAVE_MAPPER) { const char *m = "Microsoft Sound Mapper"; for (int i = 0; m[i]; i++) c.szPname[i] = (WCHAR)m[i]; }
    else dev_name(eCapture_, (UINT)id, c.szPname);
    c.dwFormats = 0x000FFFFF;                                                          /* WAVE_FORMAT_1M08 ... WAVE_FORMAT_96S16 */
    c.wChannels = 2;
    if (copy_n && !tt_poke_copy(caps, &c, copy_n)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_waveInGetDevCapsA(UINT_PTR id, WAVEINCAPSA_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    if (!caps) return MMSYSERR_INVALPARAM;
    WAVEINCAPSW_ w;
    MMRESULT r = tt_waveInGetDevCapsW(id, &w, sizeof w);
    if (r) return r;
    UINT copy_n = size < sizeof(WAVEINCAPSA_) ? size : (UINT)sizeof(WAVEINCAPSA_);
    if (copy_n && !tt_mem_writable(caps, copy_n)) return MMSYSERR_INVALPARAM;
    WAVEINCAPSA_ a = {};
    a.wMid = w.wMid; a.wPid = w.wPid; a.vDriverVersion = w.vDriverVersion;
    tt_utf16_to_acp(w.szPname, -1, a.szPname, 32);
    a.szPname[31] = 0;
    a.dwFormats = w.dwFormats; a.wChannels = w.wChannels;
    if (copy_n && !tt_poke_copy(caps, &a, copy_n)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInOpen(HANDLE *out, UINT id, const WAVEFORMATEX_ *fmt, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    DWORD type = flags & CALLBACK_TYPEMASK;
    if (flags & ~(CALLBACK_TYPEMASK | WAVE_FORMAT_QUERY | WAVE_ALLOWSYNC | WAVE_MAPPED | WAVE_FORMAT_DIRECT | 0x10)) return MMSYSERR_INVALFLAG;
    if ((flags & 0x10) && id != WAVE_MAPPER) return MMSYSERR_INVALFLAG;
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_FUNCTION && type != CALLBACK_EVENT)
        return MMSYSERR_INVALFLAG;
    if (!(flags & WAVE_FORMAT_QUERY)) {
        if (!out) return MMSYSERR_INVALPARAM;
        tt_guest_touch(out, sizeof(*out));
    }
    if (!fmt) return MMSYSERR_INVALPARAM;
    tt_guest_need(fmt, 16);
    if (out && !(flags & WAVE_FORMAT_QUERY)) *out = nullptr;   /* cleared on failure (bug: left as it was) */
    UINT n = num_devs(eCapture_);
    std::vector<BYTE> fmt_buf;
    if (MMRESULT sr = snapshot_fmt(fmt, fmt_buf)) return sr;
    const WAVEFORMATEX_ *sfmt = (const WAVEFORMATEX_ *)fmt_buf.data();
    if (id == WAVE_MAPPER ? !n : id >= n) return id == WAVE_MAPPER ? MMSYSERR_NODRIVER : MMSYSERR_BADDEVICEID;
    if (MMRESULT r = check_format(sfmt, flags & WAVE_FORMAT_DIRECT)) return r;
    /* recording into ADPCM through the mapper is not available (A-law/u-law are) */
    if (sfmt->wFormatTag == tt_acm::TAG_IMA || sfmt->wFormatTag == tt_acm::TAG_MSADPCM) return WAVERR_BADFORMAT;
    if (flags & WAVE_FORMAT_QUERY) return MMSYSERR_NOERROR;
    if (type == CALLBACK_WINDOW && cb && !WAVE_API("user32", "IsWindow", BOOL (WINAPI *)(HANDLE))((HANDLE)cb)) return MMSYSERR_INVALPARAM;
    if (tt_process_only_exiter()) return MMSYSERR_NODRIVER;
    constexpr size_t q_chunk = sizeof(queued) > 512u ? sizeof(queued) : 512u;
    wave_in *w = tt::try_alloc_probe(sizeof(wave_in) + q_chunk + 16u * sizeof(void *))
        ? new (std::nothrow) wave_in() : nullptr;
    if (!w) return MMSYSERR_NOMEM;
    w->dev = id;
    memcpy(&w->fmt, sfmt, 16);
    w->fmt.cbSize = 0;
    if (sfmt->wFormatTag == tt_acm::TAG_ALAW || sfmt->wFormatTag == tt_acm::TAG_MULAW) {
        w->g711 = sfmt->wFormatTag;
        WAVEFORMATEX_ pcm = { 1, sfmt->nChannels, sfmt->nSamplesPerSec, sfmt->nSamplesPerSec * 2u * sfmt->nChannels, (WORD)(2 * sfmt->nChannels), 16, 0 };
        wasapi_format(&pcm, &w->wfx);
    } else wasapi_format(sfmt, &w->wfx);
    w->cb_type = type; w->cb = cb; w->inst = inst;
    w->event = WAVE_API("kernel32", "CreateEventW", HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))(nullptr, FALSE, FALSE, nullptr);
    DWORD err = 0;
    w->thread = w->event ? tt_thread_create_native((void *)in_worker, w, &err) : nullptr;
    if (!w->thread) {
        if (w->event) k32_close_handle(w->event);
        delete w;
        return MMSYSERR_NOMEM;
    }
    bool stopped = false;
    {
        tt::SysvScopedLock l(w->lock);
        while (!w->ready) {
            if (tt_process_only_exiter()) { stopped = true; break; }
            tt::Ref tr = tt::handle(w->thread, TT_OBJ_THREAD);
            if (!tr || __atomic_load_n(&tr->u.thread.t->finished, __ATOMIC_ACQUIRE)) { stopped = true; break; }
            tr = tt::Ref();
            tt_cond_wait_look(&w->cv, &w->lock);
        }
    }
    if (stopped) {
        if (!tt_process_only_exiter()) {
            { tt::SysvScopedLock l(w->lock); w->quit = true; }
            k32_set_event(w->event);
            k32_wait_single(w->thread, 0xFFFFFFFF);
            k32_close_handle(w->thread); k32_close_handle(w->event);
            delete w;
        }
        return MMSYSERR_NODRIVER;
    }
    bool placed = false;
    if (w->init_hr == S_OK) {
        tt::SysvScopedLock l(handles_lock);
        placed = wave_table_insert_locked(in_tab, w);
    }
    if (!placed) {
        MMRESULT r = w->init_hr == S_OK ? MMSYSERR_NOMEM : MMSYSERR_NODRIVER;
        if (!tt_process_only_exiter()) {
            { tt::SysvScopedLock l(w->lock); w->quit = true; }
            k32_set_event(w->event);
            k32_wait_single(w->thread, 0xFFFFFFFF);
            k32_close_handle(w->thread); k32_close_handle(w->event);
            delete w;
        }
        return r;
    }
    *out = (HANDLE)w;
    std::vector<BYTE>().swap(fmt_buf);
    in_callback(w, WIM_OPEN, 0);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInClose(HANDLE h)
{
    /* Fast path: avoid transiently flipping WAVE_SLOT_CLOSING while buffers are queued. */
    {
        WaveInUse u(h);
        wave_in *chk = u.get();
        if (!chk) return MMSYSERR_INVALHANDLE;
        tt::SysvScopedLock l(chk->lock);
        if (!chk->queue.empty()) return WAVERR_STILLPLAYING;
    }
    wave_in *w = nullptr;
    WaveChunk<wave_in> *chunk = nullptr;
    WaveSlot<wave_in> *slot = nullptr;
    int slot_idx = -1;
    bool exiting = false;
    tt::UnwindUndo close_undo(nullptr, [](void *p) {
        if (!p) return;
        auto *s = static_cast<WaveSlot<wave_in> *>(p);
        tt::PlainLock l(handles_lock);
        __atomic_fetch_and(&s->refs, ~WAVE_SLOT_CLOSING, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&handles_idle);
    }, /*at_end=*/true);
    {
        tt::SysvScopedLock l(handles_lock);
        slot = wave_table_find_closing_locked(in_tab, h, &chunk, &slot_idx);
        if (!slot) return MMSYSERR_INVALHANDLE;
        w = slot->w;
        __atomic_fetch_or(&slot->refs, WAVE_SLOT_CLOSING, __ATOMIC_ACQ_REL);
        close_undo.held(slot);
        while (__atomic_load_n(&slot->refs, __ATOMIC_ACQUIRE) != WAVE_SLOT_CLOSING) {
            if (tt_process_only_exiter()) { exiting = true; break; }
            tt_cond_wait_look(&handles_idle, &handles_lock);
        }
        if (exiting) {
            __atomic_fetch_and(&chunk->mask, ~(1ULL << slot_idx), __ATOMIC_RELEASE);
            __atomic_store_n(&slot->w, (wave_in *)nullptr, __ATOMIC_RELEASE);
            __atomic_store_n(&slot->refs, 0u, __ATOMIC_RELEASE);
            close_undo.end();
        }
    }
    if (exiting) return MMSYSERR_NOERROR;
    uint64_t wfid = __atomic_load_n(&w->worker_fid, __ATOMIC_ACQUIRE);
    bool self = wfid != 0 && wfid == tt_fiber_id();
    bool busy = false;
    {
        tt::SysvScopedLock l(w->lock);
        if (!w->queue.empty()) busy = true;
    }
    if (busy) {
        tt::SysvScopedLock l(handles_lock);
        __atomic_fetch_and(&slot->refs, ~WAVE_SLOT_CLOSING, __ATOMIC_RELEASE);
        close_undo.end();
        pthread_cond_broadcast(&handles_idle);
        return WAVERR_STILLPLAYING;
    }
    {
        tt::SysvScopedLock l(handles_lock);
        __atomic_fetch_and(&chunk->mask, ~(1ULL << slot_idx), __ATOMIC_RELEASE);
        __atomic_store_n(&slot->w, (wave_in *)nullptr, __ATOMIC_RELEASE);
        __atomic_fetch_and(&slot->refs, ~WAVE_SLOT_CLOSING, __ATOMIC_RELEASE);
        close_undo.end();
    }
    bool done = false;
    {
        tt::SysvScopedLock l(w->lock);
        w->quit = true;
        if (self) w->self_close = true;
        k32_set_event(w->event);
        if (self) return MMSYSERR_NOERROR;
        while (!w->worker_done && !tt_process_only_exiter())
            tt_cond_wait_look(&w->cv, &w->lock);
        done = w->worker_done;
    }
    CbInfo cb = { (HANDLE)w, w->cb_type, w->cb, w->inst };
    if (done && !tt_process_only_exiter()) {
        k32_close_handle(w->thread); k32_close_handle(w->event);
        tt::kill_magic(w->magic);
        delete w;
    }
    fire_cb(cb, WIM_CLOSE, 0);
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_waveInPrepareHeader(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    if (!hdr || size < sizeof(WAVEHDR_)) return MMSYSERR_INVALPARAM;
    wave_touch_hdr(hdr);
    WaveInUse u(h);
    if (!u.get()) return MMSYSERR_INVALHANDLE;
    return prepare(hdr);
}
static WINAPI MMRESULT tt_waveInUnprepareHeader(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    if (!hdr || size < sizeof(WAVEHDR_) || !tt_mem_writable(hdr, sizeof(WAVEHDR_))) return MMSYSERR_INVALPARAM;
    DWORD f = 0;
    if (!tt_peek_u32(&hdr->dwFlags, &f)) return MMSYSERR_INVALPARAM;
    if (!(f & WHDR_PREPARED)) return MMSYSERR_NOERROR;
    WaveInUse u(h);
    wave_in *w = u.get();
    if (MMRESULT r = in_check_hdr(w, hdr, size)) return r;
    tt::ScopedLock l(w->lock);
    return hdr_unprepare(hdr);
}
static WINAPI TT_NOSP MMRESULT tt_waveInAddBuffer(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    if (!hdr || size < sizeof(WAVEHDR_) || !wave_probe_writable(hdr, sizeof(WAVEHDR_))) return MMSYSERR_INVALPARAM;
    WAVEHDR_ s;
    if (!tt_peek_copy(&s, hdr, sizeof s)) return MMSYSERR_INVALPARAM;
    if (!(s.dwFlags & WHDR_PREPARED)) return WAVERR_UNPREPARED;
    WaveInUse u(h);
    wave_in *w = u.get();
    if (!w) return MMSYSERR_INVALHANDLE;
    if (s.dwBufferLength && (!s.lpData || !wave_probe_writable(s.lpData, s.dwBufferLength))) return MMSYSERR_INVALPARAM;
    {
        tt::ScopedLock l(w->lock);
        if (!w->queue.ensure_one()) return MMSYSERR_NOMEM;
        if (MMRESULT r = hdr_take(hdr, true)) return r;
        w->queue.push_back_unchecked({ hdr, s.lpData, s.dwBufferLength, s.dwFlags, s.dwLoops });
    }
    k32_set_event(w->event);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInStart(HANDLE h)
{
    WaveInUse u(h);
    wave_in *w = u.get();
    if (!w) return MMSYSERR_INVALHANDLE;
    tt::ScopedLock cl_guard(w->ctrl_lock);
    IAudioClient_ *cl = nullptr;
    {
        tt::ScopedLock l(w->lock);
        if (!w->started) { w->started = true; cl = w->client; }
    }
    if (cl) { cl->Start(); k32_set_event(w->event); }
    return MMSYSERR_NOERROR;
}
/* stops recording; the header being filled is returned with what it holds, empty ones stay queued */
static WINAPI MMRESULT tt_waveInStop(HANDLE h)
{
    auto *done = new (std::nothrow) std::vector<WAVEHDR_ *>();
    if (!done) return MMSYSERR_NOMEM;
    tt::UnwindUndo done_undo(done, [](void *p) { delete static_cast<std::vector<WAVEHDR_ *> *>(p); });
    CbInfo cb;
    {
        WaveInUse u(h);
        wave_in *w = u.get();
        if (!w) { done_undo.end(); delete done; return MMSYSERR_INVALHANDLE; }
        cb = { (HANDLE)w, w->cb_type, w->cb, w->inst };
        tt::SysvScopedLock cl_guard(w->ctrl_lock);
        IAudioClient_ *cl = nullptr;
        {
            tt::SysvScopedLock l(w->lock);
            if (w->started) {
                in_pump(w, *done);
                w->started = false;
                cl = w->client;
            }
            if (!w->queue.empty()) hdr_refresh(w->queue.front());
            if (!w->queue.empty() && w->queue.front().rec) { WAVEHDR_ *f = w->queue.front().hdr; w->queue.pop_front(); in_complete(f, *done); }
        }
        if (cl) cl->Stop();
    }
    for (auto *hd : *done) fire_cb(cb, WIM_DATA, (DWORD_PTR)hd);
    done_undo.end();
    delete done;
    return MMSYSERR_NOERROR;
}
/* stops recording, returns every queued header and sets the position back to 0 */
static WINAPI MMRESULT tt_waveInReset(HANDLE h)
{
    auto *done = new (std::nothrow) std::vector<WAVEHDR_ *>();
    if (!done) return MMSYSERR_NOMEM;
    tt::UnwindUndo done_undo(done, [](void *p) { delete static_cast<std::vector<WAVEHDR_ *> *>(p); });
    CbInfo cb;
    {
        WaveInUse u(h);
        wave_in *w = u.get();
        if (!w) { done_undo.end(); delete done; return MMSYSERR_INVALHANDLE; }
        cb = { (HANDLE)w, w->cb_type, w->cb, w->inst };
        tt::SysvScopedLock cl_guard(w->ctrl_lock);
        IAudioClient_ *cl = nullptr;
        bool need_stop = false;
        {
            tt::SysvScopedLock l(w->lock);
            if (w->started) { in_pump(w, *done); w->started = false; need_stop = true; }
            cl = w->client;
            size_t want = 0;
            if (tt::checked_add(done->size(), w->queue.size(), &want))
                (void)tt::try_vec_grow(*done, want);
            for (size_t i = 0; i < w->queue.size(); i++) in_complete(w->queue[i].hdr, *done);
            w->queue.clear();
            w->bytes = 0;
        }
        if (cl) {
            if (need_stop) cl->Stop();
            cl->Reset();
        }
    }
    for (auto *hd : *done) fire_cb(cb, WIM_DATA, (DWORD_PTR)hd);
    done_undo.end();
    delete done;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInGetPosition(HANDLE h, MMTIME_ *t, UINT size)
{
    if (!t) return MMSYSERR_INVALPARAM;
    WaveInUse u(h);
    wave_in *w = u.get();
    if (!w) return MMSYSERR_INVALHANDLE;
    if (size < sizeof(MMTIME_)) return MMSYSERR_ERROR;
    uint64_t bytes;
    {
        tt::ScopedLock l(w->lock);
        bytes = w->bytes;
    }
    return fill_position(t, size, bytes, w->fmt);
}
static WINAPI TT_NOSP MMRESULT tt_waveInGetID(HANDLE h, UINT *id)
{
    if (__builtin_expect(!id || !tt_touch_write_byte(id) ||
                         !tt_touch_write_byte((char *)id + sizeof(*id) - 1), 0))
        return MMSYSERR_INVALPARAM;
    WaveInUse u(h);
    wave_in *w = u.get();
    if (__builtin_expect(!w, 0)) return MMSYSERR_INVALHANDLE;
    if (__builtin_expect(!tt_poke(id, w->dev), 0)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInMessage(HANDLE h, UINT m, DWORD_PTR a, DWORD_PTR b)
{
    UINT dev;
    bool got = false;
    { WaveInUse u(h); if (wave_in *w = u.get()) { dev = w->dev; got = true; } }
    if (!got) {
        if ((UINT)(ULONG_PTR)h == WAVE_MAPPER || (ULONG_PTR)h < num_devs(eCapture_)) dev = (UINT)(ULONG_PTR)h;
        else return MMSYSERR_BADDEVICEID;
    }
    return dev_message(eCapture_, dev, m, a, b);
}
static WINAPI MMRESULT tt_waveInGetErrorTextW(MMRESULT e, WCHAR *b, UINT n) { return error_text(e, b, n); }
static WINAPI MMRESULT tt_waveInGetErrorTextA(MMRESULT e, char *b, UINT n) { return error_text(e, b, n); }

/* ================================================================== auxiliary audio (MIDI input lives in winmm_midi.cpp) */

namespace {
pthread_mutex_t g_aux_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<DWORD> g_aux_volumes; /* empty on Vista+ WDM audio stack (auxGetNumDevs == 0) */
} // namespace

/* auxiliary audio devices: none on Vista+ WDM drivers, with full parameter & table validation */
static WINAPI UINT tt_auxGetNumDevs(void)
{
    tt::ScopedLock lk(g_aux_lock);
    return (UINT)g_aux_volumes.size();
}
static WINAPI MMRESULT tt_auxGetDevCaps(UINT_PTR id, void *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    if (!caps) return MMSYSERR_INVALPARAM;
    {
        tt::ScopedLock lk(g_aux_lock);
        if (id >= g_aux_volumes.size()) return MMSYSERR_BADDEVICEID;
    }
    if (!tt_mem_writable(caps, size)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_auxGetVolume(UINT id, DWORD *v)
{
    if (!v) return MMSYSERR_INVALPARAM;
    DWORD vol = 0;
    {
        tt::ScopedLock lk(g_aux_lock);
        if (id >= g_aux_volumes.size()) return MMSYSERR_BADDEVICEID;
        vol = g_aux_volumes[id];
    }
    if (!tt_mem_writable(v, sizeof(*v))) return MMSYSERR_INVALPARAM;
    *v = vol;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_auxSetVolume(UINT id, DWORD v)
{
    tt::ScopedLock lk(g_aux_lock);
    if (id >= g_aux_volumes.size()) return MMSYSERR_BADDEVICEID;
    g_aux_volumes[id] = v;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_auxOutMessage(UINT id, UINT msg, DWORD_PTR a, DWORD_PTR b)
{
    (void)b;
    if (msg == 5 /* AUXDM_GETVOLUME */ && (!a || !tt_mem_writable((void *)a, sizeof(DWORD)))) return MMSYSERR_INVALPARAM;
    DWORD vol;
    {
        tt::ScopedLock lk(g_aux_lock);
        if (id >= g_aux_volumes.size()) return MMSYSERR_BADDEVICEID;
        vol = g_aux_volumes[id];
        if (msg == 6 /* AUXDM_SETVOLUME */) { g_aux_volumes[id] = (DWORD)a; return MMSYSERR_NOERROR; }
    }
    if (msg == 5 /* AUXDM_GETVOLUME */) { *(DWORD *)a = vol; return MMSYSERR_NOERROR; }
    return MMSYSERR_NOTSUPPORTED;
}
static WINAPI MMRESULT tt_midiGetErrorTextW(MMRESULT e, WCHAR *b, UINT n) { return error_text(e, b, n); }
static WINAPI MMRESULT tt_midiGetErrorTextA(MMRESULT e, char *b, UINT n) { return error_text(e, b, n); }

/* ================================================================== PlaySound */
/* One sound at a time per process, played through waveOut on the default device: from memory
 * (SND_MEMORY), a WAVE resource (SND_RESOURCE), a file (SND_FILENAME) or a sound-scheme alias
 * (SND_ALIAS/SND_ALIAS_ID: HKCU\AppEvents\Schemes\Apps\.Default\<alias>\.Current). A new sound
 * stops the playing one (SND_NOSTOP: fails instead); PlaySound(NULL) and SND_PURGE stop it. */
namespace {
constexpr DWORD SND_ASYNC = 0x1, SND_NODEFAULT = 0x2, SND_MEMORY = 0x4, SND_LOOP = 0x8, SND_NOSTOP = 0x10, SND_PURGE = 0x40,
    SND_ALIAS = 0x10000, SND_FILENAME = 0x20000, SND_RESOURCE = 0x40004, SND_ALIAS_ID = 0x110000;
struct player {
    tt::TryBuf data;           /* the whole RIFF file (a copy: the caller may free its memory; nothrow on OOM) */
    std::vector<BYTE> fmt_buf; /* aligned copy of WAVEFORMATEX [+ cbSize extra bytes] */
    const WAVEFORMATEX_ *fmt = nullptr;
    const BYTE *pcm = nullptr;
    size_t pcm_len = 0;
    bool loop = false;
    WAVEHDR_ hdr = {};         /* heap-owned header so wave_out never touches play()'s stack on unwind/termination */
    HANDLE stop = nullptr;
    HANDLE wo = nullptr;       /* ps_lock: active waveOut handle for thread-exit cleanup */
    HANDLE done_ev = nullptr;  /* ps_lock: active completion event for thread-exit cleanup */
    pid_t tid = 0;             /* ps_lock: the thread that plays it (spawner tid until play() claims it) */
    bool play_tid_set = false; /* ps_lock: play() has recorded its own tid */
    bool spawning = false;     /* ps_lock: tt_thread_create_native handoff in progress */
    bool aborted = false;      /* ps_lock: spawner unwound before play_thread claimed ps_current */
    int refs = 2;              /* ps_lock: 1 owned by ps_current slot + 1 owned by play() (+1 while spawning) */
    player *next_orphan = nullptr; /* ps_lock: retired players awaiting off-unwind handle close & delete */
};
pthread_mutex_t ps_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t ps_cv = PTHREAD_COND_INITIALIZER;
player *ps_current;

/* Closes active waveOut/event handles once (idempotent under ps_lock) and releases owner ref(s).
 * Keeps p alive across tt_waveOutReset/Close so wave_out never UAFs &p->hdr or p->pcm. */
void player_finish_cleanup(player *p, bool from_play, tt::UnwindUndo *exit_undo = nullptr)
{
    HANDLE wo = nullptr, done = nullptr, stop = nullptr;
    bool del = false;
    {
        tt::SysvScopedLock l(ps_lock);
        wo = p->wo; p->wo = nullptr;
        done = p->done_ev; p->done_ev = nullptr;
        stop = p->stop; p->stop = nullptr;
        int drop = 1;
        if (from_play && ps_current == p) {
            ps_current = nullptr;
            drop = 2;
        }
        p->refs -= drop;
        if (exit_undo) exit_undo->end();
        if (wo) p->refs++;   /* pin p until wave_out worker has drained &p->hdr */
        else del = (p->refs <= 0);
    }
    pthread_cond_broadcast(&ps_cv);
    if (wo) {
        wave_out_reset_impl(wo);
        if (__atomic_load_n(&p->hdr.dwFlags, __ATOMIC_ACQUIRE) & WHDR_PREPARED)
            tt_waveOutUnprepareHeader(wo, &p->hdr, sizeof p->hdr);
        wave_out_close_impl(wo);
    }
    auto close_h = WAVE_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
    if (done) close_h(done);
    if (stop) close_h(stop);
    if (wo) {
        tt::SysvScopedLock l(ps_lock);
        p->refs--;
        del = (p->refs <= 0);
    }
    if (del) delete p;
}
static void ps_repush_orphans(void *arg)
{
    auto *list = static_cast<player *>(arg);
    if (!list) return;
    player *tail = list;
    while (tail->next_orphan) tail = tail->next_orphan;
    {
        tt::PlainLock l(ps_lock);
        tail->next_orphan = ps_orphans;
        __atomic_store_n(&ps_orphans, list, __ATOMIC_RELEASE);
    }
}
static WINAPI __attribute__((noinline, cold)) void drain_ps_orphans_slow(void)
{
    if (__builtin_expect(!__atomic_load_n(&ps_orphans, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo rest_u(nullptr, ps_repush_orphans, /*at_end=*/true);
    player *list = nullptr;
    {
        tt::SysvScopedLock l(ps_lock);
        list = ps_orphans;
        __atomic_store_n(&ps_orphans, (player *)nullptr, __ATOMIC_RELAXED);
        rest_u.held(list);
    }
    while (list) {
        player *q = list;
        {
            tt::NoStop ns;
            list = q->next_orphan;
            q->next_orphan = nullptr;
            rest_u.held(list);
        }
        player_finish_cleanup(q, false);
    }
    rest_u.end();
}

/* finds 'fmt ' and 'data' in a RIFF WAVE image */
bool parse_wave(player *p)
{
    const BYTE *d = reinterpret_cast<const BYTE *>(p->data.data());
    size_t n = p->data.size();
    if (n < 12 || memcmp(d, "RIFF", 4) || memcmp(d + 8, "WAVE", 4)) return false;
    uint32_t csz = tt_rd32_le(d + 4);
    if (csz <= SIZE_MAX - 8) {
        size_t riff = 8 + (size_t)csz;
        if (riff < n) n = riff;
    }
    for (size_t off = 12; off + 8 <= n;) {
        DWORD sz = tt_rd32_le(d + off + 4);
        if (sz > n - off - 8) sz = (DWORD)(n - off - 8);   /* a truncated last chunk plays what is there */
        if (!memcmp(d + off, "fmt ", 4) && sz >= 16) {
            WORD cb = sz >= 18 ? tt_rd16_le(d + off + 24) : 0;
            /* cbSize must fit the chunk (bug: trusted, readers ran past the file copy); else plain 16-byte header */
            if (sz >= 18 && 18u + cb <= sz) {
                if (!tt::try_vec_grow(p->fmt_buf, 18u + cb)) return false;
                p->fmt_buf.resize(18u + cb);
                memcpy(p->fmt_buf.data(), d + off + 8, 18u + cb);
            } else {
                if (!tt::try_vec_grow(p->fmt_buf, sizeof(WAVEFORMATEX_))) return false;
                p->fmt_buf.assign(sizeof(WAVEFORMATEX_), 0);
                memcpy(p->fmt_buf.data(), d + off + 8, 16);
            }
            p->fmt = reinterpret_cast<const WAVEFORMATEX_ *>(p->fmt_buf.data());
        }
        if (!memcmp(d + off, "data", 4)) { p->pcm = d + off + 8; p->pcm_len = sz; }
        size_t step = (size_t)8 + sz + (sz & 1u);
        if (step > n - off) break;
        off += step;
    }
    return p->fmt && p->pcm;
}
#ifdef TT_HAVE_FFMPEG
/* decodes compressed RIFF WAVE formats that Windows PlaySound handles via ACM (GSM 6.10, MPEG/MP2, MP3) */
bool decode_compressed_wave(player *p)
{
    WORD tag = p->fmt->wFormatTag;
    if (tag != 0x0031 /* GSM610 */ && tag != 0x0050 /* MPEG */ && tag != 0x0055 /* MPEGLAYER3 */) return false;
    if (!tt_av_load()) return false;
    struct MemIo { const BYTE *data; size_t len, pos; } mio{ reinterpret_cast<const BYTE *>(p->data.data()), p->data.size(), 0 };
    auto mem_read = [](void *opaque, uint8_t *buf, int sz) -> int {
        MemIo *m = (MemIo *)opaque;
        if (sz <= 0 || m->pos >= m->len) return AVERROR_EOF;
        size_t n = std::min<size_t>((size_t)sz, m->len - m->pos);
        memcpy(buf, m->data + m->pos, n);
        m->pos += n;
        return (int)n;
    };
    auto mem_seek = [](void *opaque, int64_t off, int whence) -> int64_t {
        MemIo *m = (MemIo *)opaque;
        if (whence & AVSEEK_SIZE) return (int64_t)m->len;
        int w = whence & ~AVSEEK_FORCE;
        if (w != SEEK_SET && w != SEEK_CUR && w != SEEK_END) return -1;
        int64_t base = w == SEEK_CUR ? (int64_t)m->pos : w == SEEK_END ? (int64_t)m->len : 0;
        if (off < -base || off > (int64_t)m->len - base) return -1;
        int64_t np = base + off;
        m->pos = (size_t)np;
        return np;
    };
    AVFormatContext *fc = av.avformat_alloc_context();
    unsigned char *iobuf = (unsigned char *)av.av_malloc(4096);
    AVIOContext *io = (fc && iobuf) ? av.avio_alloc_context(iobuf, 4096, 0, &mio, mem_read, nullptr, mem_seek) : nullptr;
    if (!fc || !io) {
        if (io) { av.av_free(io->buffer); av.avio_context_free(&io); }
        else if (iobuf) av.av_free(iobuf);
        if (fc) av.avformat_free_context(fc);
        return false;
    }
    fc->pb = io;
    fc->flags |= AVFMT_FLAG_CUSTOM_IO;
    AVCodecContext *cc = nullptr; SwrContext *swr = nullptr;
    AVPacket *pkt = nullptr; AVFrame *fr = nullptr;
    tt::TryBuf decoded;
    uint8_t *scratch = nullptr;
    size_t scratch_cap = 0;
    int ch = 0, rate = 0;
    bool ok = false, oom = false;
    if (av.avformat_open_input(&fc, nullptr, nullptr, nullptr) >= 0 && av.avformat_find_stream_info(fc, nullptr) >= 0) {
        int si = -1;
        for (unsigned i = 0; i < fc->nb_streams; i++)
            if (fc->streams[i]->codecpar->codec_type == AVMEDIA_TYPE_AUDIO) { si = (int)i; break; }
        if (si >= 0) {
            AVStream *st = fc->streams[si];
            const AVCodec *codec = av.avcodec_find_decoder(st->codecpar->codec_id);
            if (codec && (cc = av.avcodec_alloc_context3(codec)) && av.avcodec_parameters_to_context(cc, st->codecpar) >= 0 &&
                av.avcodec_open2(cc, codec, nullptr) >= 0 && cc->sample_rate >= 1000 && cc->sample_rate <= 384000) {
                ch = cc->ch_layout.nb_channels >= 2 ? 2 : 1;
                rate = cc->sample_rate;
                int swr_in_rate = 0, swr_in_fmt = -1, swr_in_ch = 0, swr_in_order = 0;
                uint64_t swr_in_mask = 0;
                auto make_swr = [&](const AVChannelLayout *in_lay, AVSampleFormat in_fmt, int in_rate) -> bool {
                    if (swr) av.swr_free(&swr);
                    swr_in_rate = 0; swr_in_fmt = -1; swr_in_ch = 0; swr_in_order = 0; swr_in_mask = 0;
                    if (!in_lay || in_lay->nb_channels <= 0 || in_fmt < 0 || in_rate <= 0) return false;
                    AVChannelLayout out_ch = {};
                    av.av_channel_layout_default(&out_ch, ch);
                    bool s_ok = av.swr_alloc_set_opts2(&swr, &out_ch, AV_SAMPLE_FMT_S16, rate, in_lay, in_fmt, in_rate, 0, nullptr) >= 0 &&
                                av.swr_init(swr) >= 0;
                    av.av_channel_layout_uninit(&out_ch);
                    if (!s_ok) { if (swr) av.swr_free(&swr); return false; }
                    swr_in_rate = in_rate;
                    swr_in_fmt = (int)in_fmt;
                    swr_in_ch = in_lay->nb_channels;
                    swr_in_order = (int)in_lay->order;
                    swr_in_mask = in_lay->order == AV_CHANNEL_ORDER_NATIVE ? in_lay->u.mask : 0;
                    return true;
                };
                if ((pkt = av.av_packet_alloc()) && (fr = av.av_frame_alloc())) {
                    auto drain = [&]() {
                        while (!oom && av.avcodec_receive_frame(cc, fr) >= 0) {
                            if (fr->nb_samples <= 0) { av.av_frame_unref(fr); continue; }
                            int in_rate = fr->sample_rate > 0 ? fr->sample_rate : rate;
                            const AVChannelLayout *in_lay = fr->ch_layout.nb_channels > 0 ? &fr->ch_layout : &cc->ch_layout;
                            int in_ch = in_lay->nb_channels;
                            int in_order = (int)in_lay->order;
                            uint64_t in_mask = in_lay->order == AV_CHANNEL_ORDER_NATIVE ? in_lay->u.mask : 0;
                            if (!swr || in_order == AV_CHANNEL_ORDER_CUSTOM || swr_in_rate != in_rate ||
                                swr_in_fmt != fr->format || swr_in_ch != in_ch ||
                                swr_in_order != in_order || swr_in_mask != in_mask) {
                                if (!make_swr(in_lay, (AVSampleFormat)fr->format, in_rate)) {
                                    oom = true;
                                    av.av_frame_unref(fr);
                                    break;
                                }
                            }
                            int max_s = av.swr_get_out_samples(swr, fr->nb_samples);
                            size_t stride = (size_t)(ch * 2);
                            if (max_s > 0) {
                                size_t add = 0;
                                if (!tt::checked_mul((size_t)max_s, stride, &add)) {
                                    oom = true;
                                    av.av_frame_unref(fr);
                                    break;
                                }
                                if (add > scratch_cap) {
                                    uint8_t *q = (uint8_t *)realloc(scratch, add);
                                    if (!q) { oom = true; av.av_frame_unref(fr); break; }
                                    scratch = q;
                                    scratch_cap = add;
                                }
                                uint8_t *dst = scratch;
                                int got = av.swr_convert(swr, &dst, max_s, (const uint8_t **)fr->extended_data, fr->nb_samples);
                                if (got > 0 && !decoded.append(scratch, (size_t)got * stride)) {
                                    oom = true;
                                    av.av_frame_unref(fr);
                                    break;
                                }
                            }
                            av.av_frame_unref(fr);
                        }
                    };
                    while (!oom && av.av_read_frame(fc, pkt) >= 0) {
                        if (pkt->stream_index == si && av.avcodec_send_packet(cc, pkt) >= 0) drain();
                        av.av_packet_unref(pkt);
                    }
                    if (!oom) {
                        av.avcodec_send_packet(cc, nullptr);
                        drain();
                    }
                    ok = !oom && decoded.size() > 0;
                }
            }
        }
    }
    free(scratch);
    if (swr) av.swr_free(&swr);
    if (cc) av.avcodec_free_context(&cc);
    if (fr) av.av_frame_free(&fr);
    if (pkt) av.av_packet_free(&pkt);
    if (fc) av.avformat_close_input(&fc);
    if (io) { av.av_free(io->buffer); av.avio_context_free(&io); }
    if (!ok) return false;
    p->data = std::move(decoded);
    WAVEFORMATEX_ pcm = { 1, (WORD)ch, (DWORD)rate, (DWORD)(rate * ch * 2), (WORD)(ch * 2), 16, 0 };
    if (!tt::try_vec_grow(p->fmt_buf, sizeof pcm)) return false;
    p->fmt_buf.resize(sizeof pcm);
    memcpy(p->fmt_buf.data(), &pcm, sizeof pcm);
    p->fmt = reinterpret_cast<const WAVEFORMATEX_ *>(p->fmt_buf.data());
    p->pcm = reinterpret_cast<const BYTE *>(p->data.data());
    p->pcm_len = p->data.size();
    return true;
}
#endif
bool read_file(const WCHAR *name, tt::TryBuf &out)
{
    out = tt::TryBuf{};
    auto create = WAVE_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    HANDLE h = create(name, 0x80000000 /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(LONG_PTR)-1) {   /* not in the current directory: the search path, like Windows */
        /* a name without an extension gets ".wav" (Windows; Wine's wave.c; bug: not found); one that
         * ends with a dot has an (empty) extension and does not */
        const WCHAR wav[] = { '.', 'w', 'a', 'v', 0 };
        auto search = WAVE_API("kernel32", "SearchPathW", DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **));
        DWORD cap = search(nullptr, name, wav, 0, nullptr, nullptr);
        std::vector<WCHAR> path;
        for (int tries = 0; tries < 4 && cap > 0; tries++) {
            size_t need = (size_t)cap + 1;
            if (need > UINT32_MAX || !tt::try_vec_grow(path, need)) break;
            path.resize(need);
            DWORD n = search(nullptr, name, wav, (DWORD)need, path.data(), nullptr);
            if (n == 0) break;
            if (n < need) {
                h = create(path.data(), 0x80000000, 1, nullptr, 3, 0, nullptr);
                break;
            }
            cap = n;
        }
        if (h == (HANDLE)(LONG_PTR)-1) return false;
    }
    int64_t fsz = 0;
    /* RIFF/WAVE wire format uses 32-bit chunk sizes (< 4 GiB). */
    bool ok = WAVE_API("kernel32", "GetFileSizeEx", BOOL (WINAPI *)(HANDLE, int64_t *))(h, &fsz) &&
              fsz >= 0 && (uint64_t)fsz <= 0xFFFFFFFFull;
    if (ok && fsz > 0) {
        constexpr DWORD kChunk = 65536;
        BYTE *chunk = (BYTE *)malloc(kChunk);
        if (!chunk) {
            ok = false;
        } else {
            uint64_t rem = (uint64_t)fsz;
            while (rem > 0) {
                DWORD want = rem > kChunk ? kChunk : (DWORD)rem;
                DWORD got = 0;
                if (!tt_file_read_host(h, chunk, want, &got, nullptr) || got == 0 || !out.append(chunk, got)) {
                    ok = false;
                    break;
                }
                rem -= got;
            }
            free(chunk);
        }
    }
    WAVE_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
    if (!ok) out = tt::TryBuf{};
    return ok;
}
/* the file the current sound scheme assigns to an alias */
bool read_alias(const WCHAR *alias, tt::TryBuf &out)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    const char *pre = "AppEvents\\Schemes\\Apps\\.Default\\";
    const char *post = "\\.Current";
    size_t pre_len = strlen(pre), alen = tt_wcslen(alias), post_len = strlen(post);
    size_t klen = 0;
    if (!tt::checked_add(pre_len, alen, &klen) || !tt::checked_add(klen, post_len + 1, &klen))
        return false;
    std::vector<WCHAR> key;
    if (!tt::try_vec_grow(key, klen)) return false;
    key.resize(klen);
    size_t k = 0;
    for (size_t i = 0; i < pre_len; i++) key[k++] = (WCHAR)pre[i];
    for (size_t i = 0; i < alen; i++) key[k++] = alias[i];
    for (size_t i = 0; i < post_len; i++) key[k++] = (WCHAR)post[i];
    key[k] = 0;

    auto reg_get = WAVE_API("advapi32", "RegGetValueW", LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
    const HANDLE hkcu = (HANDLE)(LONG_PTR)(LONG)0x80000001; /* HKEY_CURRENT_USER */
    constexpr DWORD kRegFlags = 0x2 | 0x4 | 0x10000000; /* RRF_RT_REG_SZ | EXPAND_SZ | NOEXPAND */
    DWORD cb = 0;
    if (reg_get(hkcu, key.data(), nullptr, kRegFlags, nullptr, nullptr, &cb) != 0 || cb < sizeof(WCHAR))
        return false;
    std::vector<WCHAR> val;
    bool got_val = false;
    for (int tries = 0; tries < 4; tries++) {
        size_t wcap = ((size_t)cb + sizeof(WCHAR) - 1) / sizeof(WCHAR) + 1;
        if (wcap - 1 > UINT32_MAX / sizeof(WCHAR) || !tt::try_vec_grow(val, wcap)) return false;
        val.resize(wcap);
        memset(val.data(), 0, wcap * sizeof(WCHAR));
        DWORD bytes = (DWORD)((wcap - 1) * sizeof(WCHAR));
        LONG rc = reg_get(hkcu, key.data(), nullptr, kRegFlags, nullptr, val.data(), &bytes);
        if (rc == 0) { got_val = val[0] != 0; break; }
        if (rc != 234 /* ERROR_MORE_DATA */ || bytes <= cb) break;
        cb = bytes;
    }
    if (!got_val) return false;

    auto expand = WAVE_API("kernel32", "ExpandEnvironmentStringsW", DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD));
    DWORD need = expand(val.data(), nullptr, 0);
    std::vector<WCHAR> exp;
    for (int tries = 0; tries < 4 && need > 0; tries++) {
        if (!tt::try_vec_grow(exp, need)) return false;
        exp.resize(need);
        DWORD n = expand(val.data(), exp.data(), need);
        if (n == 0) return false;
        if (n <= need) return read_file(exp.data(), out);
        need = n;
    }
    return false;
}
bool copy_guest_range(const BYTE *src, size_t n, tt::TryBuf &out)
{
    if (n && (!src || n > UINTPTR_MAX - (uintptr_t)src)) return false;
    BYTE chunk[4096];
    for (size_t off = 0; off < n; ) {
        size_t step = n - off;
        if (step > sizeof chunk) step = sizeof chunk;
        if (!tt_probe_peek_copy(chunk, src + off, step) || !out.append(chunk, step)) {
            out.reset();
            return false;
        }
        off += step;
    }
    return true;
}
bool load_sound(const WCHAR *name, HMODULE mod, DWORD flags, tt::TryBuf &out)
{
    out = tt::TryBuf{};
    if ((flags & SND_RESOURCE) == SND_RESOURCE) {
        const WCHAR wave[] = { 'W', 'A', 'V', 'E', 0 };
        HANDLE r = WAVE_API("kernel32", "FindResourceW", HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *))(mod, name, wave);
        if (!r) return false;
        HANDLE g = WAVE_API("kernel32", "LoadResource", HANDLE (WINAPI *)(HMODULE, HANDLE))(mod, r);
        const BYTE *d = g ? WAVE_API("kernel32", "LockResource", const BYTE *(WINAPI *)(HANDLE))(g) : nullptr;
        DWORD n = WAVE_API("kernel32", "SizeofResource", DWORD (WINAPI *)(HMODULE, HANDLE))(mod, r);
        if (!d || !n) return false;
        return copy_guest_range(d, n, out);
    }
    if (flags & SND_MEMORY) {
        const BYTE *d = (const BYTE *)name;
        BYTE hdr[12];
        if (!d || !tt_probe_peek_copy(hdr, d, sizeof hdr) || memcmp(hdr, "RIFF", 4)) return false;
        uint32_t csz = tt_rd32_le(hdr + 4);
        if (csz < 4 || csz > SIZE_MAX - 8) return false;
        size_t n = 8 + (size_t)csz;
        if (n > UINTPTR_MAX - (uintptr_t)d) return false;
        if (!out.append(hdr, sizeof hdr)) return false;
        return copy_guest_range(d + sizeof hdr, n - sizeof hdr, out);
    }
    if ((flags & SND_ALIAS_ID) == SND_ALIAS_ID) {
        static const struct { WORD id; const char *name; } ids[] = {   /* sz_SND_ALIAS_* as WORD 'S' | (c << 8) */
            { 'S' | '*' << 8, "SystemAsterisk" }, { 'S' | 'Q' << 8, "SystemQuestion" }, { 'S' | 'H' << 8, "SystemHand" },
            { 'S' | 'E' << 8, "SystemExit" }, { 'S' | 'S' << 8, "SystemStart" }, { 'S' | 'W' << 8, "SystemWelcome" },
            { 'S' | '!' << 8, "SystemExclamation" }, { 'S' | 'D' << 8, "SystemDefault" } };
        for (auto &i : ids) if ((ULONG_PTR)name == i.id) {
            WCHAR a[32]; size_t k = 0;
            for (; i.name[k]; k++) a[k] = (WCHAR)i.name[k];
            a[k] = 0;
            return read_alias(a, out);
        }
        return false;
    }
    if ((ULONG_PTR)name < 0x10000) return false;   /* an id without SND_ALIAS_ID/SND_RESOURCE names nothing (it crashed) */
    if (!tt_safe_cwcsnlen(name, 32768, nullptr)) return false;
    if (flags & SND_ALIAS) return read_alias(name, out) || read_file(name, out);   /* an alias, else a file (Windows; bug: no fallback) */
    if (flags & SND_FILENAME) return read_file(name, out);
    return read_alias(name, out) || read_file(name, out);   /* neither: an alias, else a file name */
}
void ps_play_unwind(void *arg)
{
    if (!arg) return;
    player *q = (player *)arg;
    {
        tt::PlainLock l(ps_lock);
        /* Leave q->wo/done_ev/stop intact and defer cleanup to ps_orphans (off-unwind):
         * wave_out may still reference &q->hdr and q->pcm until tt_waveOutReset/Close runs. */
        if (ps_current == q) {
            ps_current = nullptr;
            q->refs--;   /* drop play()'s ref; transfer ps_current's 1 ref to ps_orphans */
            q->next_orphan = ps_orphans;
            __atomic_store_n(&ps_orphans, q, __ATOMIC_RELEASE);
        } else {
            q->refs--;   /* tt_PlaySoundW already owns ps_current's ref */
            if (q->refs <= 0) {
                q->next_orphan = ps_orphans;
                __atomic_store_n(&ps_orphans, q, __ATOMIC_RELEASE);
            }
        }
    }
    pthread_cond_broadcast(&ps_cv);
}
void ps_spawn_unwind(void *arg)
{
    if (!arg) return;
    player *q = (player *)arg;
    {
        tt::PlainLock l(ps_lock);
        if (!q->spawning) {
            if (ps_current == q) {
                ps_current = nullptr;
                q->refs--;
                q->next_orphan = ps_orphans;
                __atomic_store_n(&ps_orphans, q, __ATOMIC_RELEASE);
            } else {
                q->refs--;
                if (q->refs <= 0) {
                    q->next_orphan = ps_orphans;
                    __atomic_store_n(&ps_orphans, q, __ATOMIC_RELEASE);
                }
            }
        } else {
            q->spawning = false;
            q->refs--;
            if (!q->play_tid_set) {
                q->aborted = true;
                if (ps_current == q) {
                    ps_current = nullptr;
                    q->refs--;
                }
            }
            if (q->refs <= 0) {
                q->next_orphan = ps_orphans;
                __atomic_store_n(&ps_orphans, q, __ATOMIC_RELEASE);
            }
        }
    }
    pthread_cond_broadcast(&ps_cv);
}
/* plays p to the end (or until stopped) on the calling thread, then frees it */
BOOL play(player *p, tt::UnwindUndo *handoff = nullptr)
{
    tt::UnwindUndo exit_undo(nullptr, ps_play_unwind, /*at_end=*/true);
    tt_nosuspend_enter();
    if (handoff) handoff->end();
    exit_undo.held(p);
    tt_nosuspend_leave();
    bool go = true;
    HANDLE stop_ev = nullptr;
    {
        tt::SysvScopedLock l(ps_lock);
        p->tid = tt_current()->tid;
        p->play_tid_set = true;
        stop_ev = p->stop;
        go = !p->aborted && stop_ev != nullptr;
    }
    if (!go) {
        player_finish_cleanup(p, true, &exit_undo);
        return FALSE;
    }
    auto create_event = WAVE_API("kernel32", "CreateEventW", HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *));
    auto wait_multi = WAVE_API("kernel32", "WaitForMultipleObjects", DWORD (WINAPI *)(DWORD, const HANDLE *, BOOL, DWORD));
    HANDLE done = create_event(nullptr, FALSE, FALSE, nullptr), wo = nullptr;
    if (!done) {
        player_finish_cleanup(p, true, &exit_undo);
        return FALSE;
    }
    { tt::SysvScopedLock l(ps_lock); p->done_ev = done; }
    BOOL ok = tt_waveOutOpen(&wo, WAVE_MAPPER, p->fmt, (DWORD_PTR)done, 0, CALLBACK_EVENT) == MMSYSERR_NOERROR;
    if (ok) {
        { tt::SysvScopedLock l(ps_lock); p->wo = wo; }
        size_t total = p->pcm_len - p->pcm_len % p->fmt->nBlockAlign;
        HANDLE hs[2] = { done, stop_ev };
        if (total <= 0x7FFFFFFFu) {
            p->hdr = {};
            p->hdr.lpData = (char *)p->pcm; p->hdr.dwBufferLength = (DWORD)total;
            if (p->loop) { p->hdr.dwFlags = WHDR_BEGINLOOP | WHDR_ENDLOOP; p->hdr.dwLoops = 0xFFFFFFFF; }
            if (tt_waveOutPrepareHeader(wo, &p->hdr, sizeof p->hdr) != MMSYSERR_NOERROR) {
                ok = FALSE;
            } else {
                if (tt_waveOutWrite(wo, &p->hdr, sizeof p->hdr) != MMSYSERR_NOERROR) {
                    ok = FALSE;
                } else {
                    while (!(__atomic_load_n(&p->hdr.dwFlags, __ATOMIC_ACQUIRE) & WHDR_DONE))
                        if (wait_multi(2, hs, FALSE, 0xFFFFFFFF) == 1) { wave_out_reset_impl(wo); break; }
                }
                tt_waveOutUnprepareHeader(wo, &p->hdr, sizeof p->hdr);
            }
        } else {
            size_t max_chunk = 0x40000000u - (0x40000000u % p->fmt->nBlockAlign);
            bool stopped = false;
            do {
                for (size_t off = 0; off < total && !stopped; ) {
                    size_t n = total - off;
                    if (n > max_chunk) n = max_chunk;
                    p->hdr = {};
                    p->hdr.lpData = (char *)(p->pcm + off); p->hdr.dwBufferLength = (DWORD)n;
                    if (tt_waveOutPrepareHeader(wo, &p->hdr, sizeof p->hdr) != MMSYSERR_NOERROR) {
                        ok = FALSE; stopped = true; break;
                    }
                    if (tt_waveOutWrite(wo, &p->hdr, sizeof p->hdr) != MMSYSERR_NOERROR) {
                        tt_waveOutUnprepareHeader(wo, &p->hdr, sizeof p->hdr);
                        ok = FALSE; stopped = true; break;
                    }
                    while (!(__atomic_load_n(&p->hdr.dwFlags, __ATOMIC_ACQUIRE) & WHDR_DONE))
                        if (wait_multi(2, hs, FALSE, 0xFFFFFFFF) == 1) { wave_out_reset_impl(wo); stopped = true; break; }
                    tt_waveOutUnprepareHeader(wo, &p->hdr, sizeof p->hdr);
                    off += n;
                }
            } while (p->loop && !stopped);
        }
    }
    player_finish_cleanup(p, true, &exit_undo);
    return ok;
}
DWORD WINAPI play_thread(void *arg) { play((player *)arg); return 0; }
} // namespace

static WINAPI BOOL tt_PlaySoundW(LPCWSTR name, HMODULE mod, DWORD flags)
{
    drain_ps_orphans();
    constexpr DWORD SND_VALID_FLAGS_ = 0x003F20DFu;
    if (flags & ~SND_VALID_FLAGS_) return FALSE;
    player *p = nullptr;
    const pid_t me = tt_current()->tid;
    if (name && !(flags & SND_PURGE)) {
        p = new (std::nothrow) player();
        if (!p) return FALSE;
        bool found = load_sound(name, mod, flags, p->data);
        if (!found && !(flags & SND_NODEFAULT)) {   /* the default sound, when the scheme has one */
            const WCHAR def[] = { 'S', 'y', 's', 't', 'e', 'm', 'D', 'e', 'f', 'a', 'u', 'l', 't', 0 };
            found = read_alias(def, p->data);
        }
        if (!found || !parse_wave(p) || (!valid_format(p->fmt)
#ifdef TT_HAVE_FFMPEG
            && !decode_compressed_wave(p)
#endif
            )) { delete p; return FALSE; }
        p->loop = (flags & SND_LOOP) && (flags & SND_ASYNC);
        p->stop = WAVE_API("kernel32", "CreateEventW", HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))(nullptr, TRUE, FALSE, nullptr);
        if (!p->stop) { delete p; return FALSE; }
    }
    player *orphan = nullptr;
    tt::UnwindUndo spawn_undo(nullptr, ps_spawn_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(ps_lock);
        if ((flags & SND_NOSTOP) && ps_current) { l.unlock(); drain_ps_orphans(); if (p) { WAVE_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(p->stop); delete p; } return FALSE; }
        while (ps_current) {   /* stop what plays and wait for it to go */
            /* if its thread was ended abruptly without running exit_undo (e.g. ExitProcess), reclaim its waveOut handle */
            if (tt_process_only_exiter() || (ps_current->tid != 0 && tt_thread_tid_stopped(ps_current->tid, false))) {
                orphan = ps_current;
                orphan->aborted = true;
                ps_current = nullptr;
                break;
            }
            WAVE_API("kernel32", "SetEvent", BOOL (WINAPI *)(HANDLE))(ps_current->stop);
            tt_cond_wait_look(&ps_cv, &ps_lock);
        }
        ps_current = p;
        if (p) {
            p->tid = me;
            spawn_undo.held(p);
        }
    }
    if (orphan) player_finish_cleanup(orphan, false);
    drain_ps_orphans();
    if (!p) return TRUE;
    if (!(flags & SND_ASYNC)) return play(p, &spawn_undo);
    HANDLE t = nullptr;
    {
        tt::NoStop ns;
        {
            tt::PlainLock l(ps_lock);
            p->refs++;
            p->spawning = true;
        }
        DWORD err = 0;
        t = tt_thread_create_native((void *)play_thread, p, &err);
        if (!t) {
            tt::PlainLock l(ps_lock);
            p->spawning = false;
            p->refs--;
        }
    }
    if (!t) {
        play(p, &spawn_undo);
        return TRUE;
    }
    DWORD tid = WAVE_API("kernel32", "GetThreadId", DWORD (WINAPI *)(HANDLE))(t);
    bool del = false, wake = false;
    {   /* ExitProcess may end it before it gets to run */
        tt::SysvScopedLock l(ps_lock);
        if (ps_current == p && !p->play_tid_set && tid) {
            p->tid = tt_linux_id(tid);
            wake = true;
        }
        p->spawning = false;
        p->refs--;
        del = (p->refs <= 0);
        spawn_undo.end();
    }
    if (wake) pthread_cond_broadcast(&ps_cv);
    WAVE_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(t);
    if (del) delete p;
    return TRUE;
}

/* ================================================================== mixer
 *
 * Windows Vista+ semantics (and Wine's Windows-verified mixer.c): one mixer per endpoint, render
 * endpoints first (mixer i = waveOut device i), then capture endpoints (mixer nout + j = waveIn j).
 * Each mixer has one destination line (render: "Master Volume", speakers; capture: wave-in) with one
 * source line (render: wave-out; capture: microphone), and each line a Volume and a Mute control.
 * As on Vista, where legacy mixer applications were virtualised to their own audio session, the
 * controls act on this process's default session of the endpoint: the session waveOut/waveIn play
 * in, so a mixer volume change is the same as waveOutSetVolume's. Handles opened with a window,
 * thread or event callback hear about every change of the session's volume or mute
 * (MM_MIXM_CONTROL_CHANGE with the control ID; also changes made elsewhere, e.g. waveOutSetVolume).
 */
namespace {

constexpr const GUID &IID_IAudioSessionManager_ = tt_wasapi::IID_IAudioSessionManager;
constexpr const GUID &IID_IAudioSessionEvents_ = tt_wasapi::IID_IAudioSessionEvents;
constexpr const GUID &IID_IUnknown_ = IID_IUnknown;

constexpr MMRESULT MIXERR_INVALLINE = 1024, MIXERR_INVALCONTROL = 1025;
constexpr DWORD MIXER_OBJECTF_HANDLE = 0x80000000, MIXER_OBJECTF_TYPEMASK = 0x70000000, OBJ_MIXER = 0, OBJ_WAVEOUT = 0x10000000,
    OBJ_WAVEIN = 0x20000000, OBJ_MIDIOUT = 0x30000000, OBJ_MIDIIN = 0x40000000, OBJ_AUX = 0x50000000;
constexpr DWORD LINE_DEST = 0xFFFF0000, LINE_SRC = 0;
constexpr DWORD CT_VOLUME = 0x50030001, CT_MUTE = 0x20010002;
constexpr DWORD DST_SPEAKERS = 4, DST_WAVEIN = 7, SRC_MICROPHONE = 0x1003, SRC_WAVEOUT = 0x1008;
constexpr DWORD TARGET_UNDEFINED = 0, TARGET_WAVEOUT = 1, TARGET_WAVEIN = 2;
constexpr UINT MM_MIXM_CONTROL_CHANGE = 0x3D1;

/* mmsystem.h packs its structures to 1 byte */
#pragma pack(push, 1)
struct MIXERCAPSW_ { WORD wMid, wPid; UINT vDriverVersion; WCHAR szPname[32]; DWORD fdwSupport, cDestinations; };
struct MIXERCAPSA_ { WORD wMid, wPid; UINT vDriverVersion; char szPname[32]; DWORD fdwSupport, cDestinations; };
struct MIXERLINEW_ {
    DWORD cbStruct, dwDestination, dwSource, dwLineID, fdwLine; DWORD_PTR dwUser; DWORD dwComponentType, cChannels, cConnections, cControls;
    WCHAR szShortName[16], szName[64];
    struct { DWORD dwType, dwDeviceID; WORD wMid, wPid; UINT vDriverVersion; WCHAR szPname[32]; } Target;
};
struct MIXERLINEA_ {
    DWORD cbStruct, dwDestination, dwSource, dwLineID, fdwLine; DWORD_PTR dwUser; DWORD dwComponentType, cChannels, cConnections, cControls;
    char szShortName[16], szName[64];
    struct { DWORD dwType, dwDeviceID; WORD wMid, wPid; UINT vDriverVersion; char szPname[32]; } Target;
};
struct MIXERCONTROLW_ {
    DWORD cbStruct, dwControlID, dwControlType, fdwControl, cMultipleItems; WCHAR szShortName[16], szName[64];
    DWORD Bounds[6], Metrics[6];
};
struct MIXERCONTROLA_ {
    DWORD cbStruct, dwControlID, dwControlType, fdwControl, cMultipleItems; char szShortName[16], szName[64];
    DWORD Bounds[6], Metrics[6];
};
struct MIXERLINECONTROLSW_ { DWORD cbStruct, dwLineID, dwControlID /* or dwControlType */, cControls, cbmxctrl; MIXERCONTROLW_ *pamxctrl; };
struct MIXERLINECONTROLSA_ { DWORD cbStruct, dwLineID, dwControlID, cControls, cbmxctrl; MIXERCONTROLA_ *pamxctrl; };
struct MIXERCONTROLDETAILS_ { DWORD cbStruct, dwControlID, cChannels; union { HANDLE hwndOwner; DWORD cMultipleItems; }; DWORD cbDetails; void *paDetails; };
#pragma pack(pop)
static_assert(sizeof(MIXERCONTROLW_) == 228 && sizeof(MIXERCONTROLA_) == 148);
static_assert(sizeof(MIXERLINEW_) == 276 + sizeof(void *) && sizeof(MIXERLINEA_) == 164 + sizeof(void *));
static_assert(sizeof(MIXERLINECONTROLSW_) == 20 + sizeof(void *) && sizeof(MIXERCONTROLDETAILS_) == 16 + 2 * sizeof(void *));

WINAPI void mixer_notify(DWORD type, DWORD_PTR cb, HANDLE hmx, DWORD control)
{
    switch (type) {
    case CALLBACK_WINDOW: u32_post_msg((HANDLE)cb, MM_MIXM_CONTROL_CHANGE, (WPARAM)hmx, control); break;
    case CALLBACK_THREAD: u32_post_thread_msg((DWORD)cb, MM_MIXM_CONTROL_CHANGE, (WPARAM)hmx, control); break;
    case CALLBACK_EVENT: k32_set_event((HANDLE)cb); break;
    }
}
/* session volume/mute changes for a handle with a callback. They come on the audio notification
 * thread, possibly still after mixerClose unregistered them: everything needed is here, and a
 * closed handle posts nothing. */
class MixerEvents final : public IAudioSessionEvents_ {
    LONG ref_ = 1;
public:
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    bool closed = false;
    DWORD cb_type;
    DWORD_PTR cb;
    HANDLE hmx;
    float last_vol = 1.0f;
    BOOL last_mute = FALSE;
    MixerEvents(DWORD t, DWORD_PTR c, HANDLE h) : cb_type(t), cb(c), hmx(h) {}
    ~MixerEvents() { pthread_mutex_destroy(&lock); }
    MixerEvents(const MixerEvents &) = delete;
    MixerEvents &operator=(const MixerEvents &) = delete;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown_ || *piid == IID_IAudioSessionEvents_) { *out = this; AddRef(); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI OnDisplayNameChanged(LPCWSTR, const GUID *) override { return S_OK; }
    HRESULT WINAPI OnIconPathChanged(LPCWSTR, const GUID *) override { return S_OK; }
    HRESULT WINAPI OnSimpleVolumeChanged(float v, BOOL mute, const GUID *ctx) override;
    HRESULT WINAPI OnChannelVolumeChanged(DWORD, float *, DWORD, const GUID *) override { return S_OK; }
    HRESULT WINAPI OnGroupingParamChanged(const GUID *, const GUID *) override { return S_OK; }
    HRESULT WINAPI OnStateChanged(int) override { return S_OK; }
    HRESULT WINAPI OnSessionDisconnected(int) override { return S_OK; }
};

struct mixer {
    uint32_t magic = 0x4D495852;   /* 'MIXR' */
    UINT id = 0;                   /* mixer device ID */
    IAudioSessionControl_ *ctl = nullptr;
    MixerEvents *events = nullptr; /* with a callback */
};
std::vector<mixer *> mixer_handles;
void mixer_destroy(mixer *x)
{
    if (x->events) { tt::SysvScopedLock l(x->events->lock); x->events->closed = true; }
    if (x->ctl) {
        if (x->events) x->ctl->UnregisterAudioSessionNotification(x->events);
        x->ctl->Release();
    }
    if (x->events) x->events->Release();
    delete x;
}
/* the device ID of an open mixer handle, copied under the lock: mixerClose deletes the mixer right after */
template <bool Sysv = false>
bool mixer_handle_id(HANDLE h, UINT *id)
{
    std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(handles_lock);
    for (auto *m : mixer_handles) if ((HANDLE)m == h) { *id = m->id; return true; }
    return false;
}

HRESULT WINAPI MixerEvents::OnSimpleVolumeChanged(float v, BOOL mute, const GUID *)
{
    DWORD type;
    DWORD_PTR cb_val;
    HANDLE h;
    bool vol_changed = false, mute_changed = false;
    {
        tt::ScopedLock l(lock);
        if (closed) return S_OK;
        vol_changed = v != last_vol;
        mute_changed = !mute != !last_mute;
        last_vol = v;
        last_mute = mute;
        type = cb_type;
        cb_val = cb;
        h = hmx;
    }
    /* both lines show the session's volume and mute */
    if (vol_changed) { mixer_notify(type, cb_val, h, 0); mixer_notify(type, cb_val, h, 2); }
    if (mute_changed) { mixer_notify(type, cb_val, h, 1); mixer_notify(type, cb_val, h, 3); }
    return S_OK;
}

UINT mixer_count(UINT *nout) { UINT o = num_devs(eRender_), i = num_devs(eCapture_); if (nout) *nout = o; return o + i; }

/* the mixer device ID an object stands for (MIXER_OBJECTF_*); MMSYSERR_* on failure */
MMRESULT mixer_id(HANDLE obj, DWORD flags, UINT *out)
{
    UINT nout, n = mixer_count(&nout);
    UINT_PTR v = (UINT_PTR)obj;
    switch (flags & (MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK)) {
    case OBJ_MIXER:   /* a device ID, or a mixer handle (Windows accepts both) */
        if (v < n) { *out = (UINT)v; return MMSYSERR_NOERROR; }
        [[fallthrough]];
    case MIXER_OBJECTF_HANDLE | OBJ_MIXER:
        if (mixer_handle_id<true>(obj, out)) return *out < n ? MMSYSERR_NOERROR : MMSYSERR_NODRIVER;
        return (flags & MIXER_OBJECTF_HANDLE) ? MMSYSERR_INVALHANDLE : MMSYSERR_BADDEVICEID;
    case OBJ_WAVEOUT:
        if ((UINT)v == WAVE_MAPPER) v = default_id(eRender_);
        if (v >= nout) return MMSYSERR_BADDEVICEID;
        *out = (UINT)v;
        return MMSYSERR_NOERROR;
    case MIXER_OBJECTF_HANDLE | OBJ_WAVEOUT: {
        WaveOutUse u(obj);
        wave_out *w = u.get();
        if (!w) return MMSYSERR_INVALHANDLE;
        UINT d = w->dev == WAVE_MAPPER ? default_id(eRender_) : w->dev;
        if (d >= nout) return MMSYSERR_NODRIVER;
        *out = d;
        return MMSYSERR_NOERROR;
    }
    case OBJ_WAVEIN:
        if ((UINT)v == WAVE_MAPPER) v = default_id(eCapture_);
        if (v >= n - nout) return MMSYSERR_BADDEVICEID;
        *out = nout + (UINT)v;
        return MMSYSERR_NOERROR;
    case MIXER_OBJECTF_HANDLE | OBJ_WAVEIN: {
        WaveInUse u(obj);
        wave_in *w = u.get();
        if (!w) return MMSYSERR_INVALHANDLE;
        UINT d = w->dev == WAVE_MAPPER ? default_id(eCapture_) : w->dev;
        if (d >= n - nout) return MMSYSERR_NODRIVER;
        *out = nout + d;
        return MMSYSERR_NOERROR;
    }
    case OBJ_MIDIOUT: case OBJ_MIDIIN: case OBJ_AUX:   /* no MIDI/aux devices: no IDs to name */
        return MMSYSERR_BADDEVICEID;
    case MIXER_OBJECTF_HANDLE | OBJ_MIDIOUT: case MIXER_OBJECTF_HANDLE | OBJ_MIDIIN:
        return MMSYSERR_INVALHANDLE;
    }
    return MMSYSERR_INVALFLAG;
}

/* the session volume of an endpoint (works even while the endpoint is unplugged); the caller releases it */
ISimpleAudioVolume_ *device_session_volume(IMMDevice_ *d, IAudioSessionControl_ **ctl, IChannelAudioVolume_ **chv)
{
    IAudioSessionManager_ *sm = nullptr;
    ISimpleAudioVolume_ *v = nullptr;
    if (d && d->Activate(IID_IAudioSessionManager_, 1, nullptr, (void **)&sm) == S_OK) {
        sm->GetSimpleAudioVolume(nullptr, FALSE, &v);   /* the default session: where waveOut/waveIn play */
        if (ctl || chv) {
            IAudioSessionControl_ *sc = nullptr;
            if (sm->GetAudioSessionControl(nullptr, FALSE, &sc) == S_OK && sc) {
                if (chv) sc->QueryInterface(IID_IChannelAudioVolume_, (void **)chv);
                if (ctl) *ctl = sc;
                else sc->Release();
            }
        }
        sm->Release();
    }
    return v;
}
/* the session volume of a mixer's endpoint; the caller releases it */
ISimpleAudioVolume_ *mixer_volume(UINT id, IAudioSessionControl_ **ctl, IChannelAudioVolume_ **chv)
{
    UINT nout;
    if (id >= mixer_count(&nout)) return nullptr;
    IMMDevice_ *d = id < nout ? get_dev(eRender_, id) : get_dev(eCapture_, id - nout);
    ISimpleAudioVolume_ *v = device_session_volume(d, ctl, chv);
    if (d) d->Release();
    return v;
}

void copy_w(WCHAR *dst, const char *s, size_t n) { size_t i = 0; for (; s[i] && i + 1 < n; i++) dst[i] = (WCHAR)s[i]; dst[i] = 0; }
void w_to_a(char *dst, const WCHAR *s, int n) { tt_utf16_to_acp(s, -1, dst, n); dst[n - 1] = 0; }

}   // namespace

static WINAPI UINT tt_mixerGetNumDevs(void) { return mixer_count(nullptr); }

static WINAPI MMRESULT tt_mixerGetDevCapsW(UINT_PTR id, MIXERCAPSW_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    if (!caps) return MMSYSERR_INVALPARAM;
    UINT nout, n = mixer_count(&nout), m;
    if (id < n) m = (UINT)id;
    else if (mixer_handle_id((HANDLE)id, &m)) {}   /* a handle stands for its device */
    else return MMSYSERR_BADDEVICEID;
    if (m >= n) return MMSYSERR_NODRIVER;
    UINT copy_sz = size < sizeof(MIXERCAPSW_) ? size : sizeof(MIXERCAPSW_);
    if (!tt_mem_writable(caps, copy_sz)) return MMSYSERR_INVALPARAM;
    MIXERCAPSW_ c = {};
    c.wMid = 0xFF; c.wPid = 0xFFFF;   /* as waveOut/waveIn: MM_UNMAPPED / MM_PID_UNMAPPED */
    c.vDriverVersion = 0x0100;
    if (m < nout) dev_name(eRender_, m, c.szPname); else dev_name(eCapture_, m - nout, c.szPname);
    c.cDestinations = 1;
    if (!tt_poke_copy(caps, &c, copy_sz)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI TT_NOSP MMRESULT tt_mixerGetDevCapsA(UINT_PTR id, MIXERCAPSA_ *caps, UINT size)
{
    if (!size) return MMSYSERR_NOERROR;
    if (!caps) return MMSYSERR_INVALPARAM;
    MIXERCAPSW_ w;
    if (MMRESULT r = tt_mixerGetDevCapsW(id, &w, sizeof w)) return r;
    UINT copy_sz = size < sizeof(MIXERCAPSA_) ? size : sizeof(MIXERCAPSA_);
    if (!tt_mem_writable(caps, copy_sz)) return MMSYSERR_INVALPARAM;
    MIXERCAPSA_ a = {};
    a.wMid = w.wMid; a.wPid = w.wPid; a.vDriverVersion = w.vDriverVersion;
    w_to_a(a.szPname, w.szPname, 32);
    a.fdwSupport = w.fdwSupport; a.cDestinations = w.cDestinations;
    if (!tt_poke_copy(caps, &a, copy_sz)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}

namespace {
/* mixerOpen takes handles as a UINT: Windows' wave/mixer handles are small values, Titania's are
 * pointers, so a handle is found by its low 32 bits */
HANDLE widen_handle(UINT id, DWORD flags)
{
    if (!(flags & MIXER_OBJECTF_HANDLE)) return (HANDLE)(UINT_PTR)id;
    tt::SysvScopedLock l(handles_lock);
    DWORD type = flags & MIXER_OBJECTF_TYPEMASK;
    if (type == OBJ_WAVEOUT) {
        for (WaveChunk<wave_out> *c = &out_tab.first; c; c = c->next)
            for (auto &s : c->slots)
                if (s.w && !(__atomic_load_n(&s.refs, __ATOMIC_ACQUIRE) & WAVE_SLOT_CLOSING) && (UINT)(UINT_PTR)s.w == id) return (HANDLE)s.w;
    } else if (type == OBJ_WAVEIN) {
        for (WaveChunk<wave_in> *c = &in_tab.first; c; c = c->next)
            for (auto &s : c->slots)
                if (s.w && !(__atomic_load_n(&s.refs, __ATOMIC_ACQUIRE) & WAVE_SLOT_CLOSING) && (UINT)(UINT_PTR)s.w == id) return (HANDLE)s.w;
    }
    else if (type == OBJ_MIXER) { for (auto *m : mixer_handles) if ((UINT)(UINT_PTR)m == id) return (HANDLE)m; }
    return (HANDLE)(UINT_PTR)id;
}
}   // namespace

static WINAPI MMRESULT tt_mixerOpen(HANDLE *out, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    (void)inst;   /* only function callbacks would get it, and mixers have none */
    if (!out) return MMSYSERR_INVALPARAM;
    tt_guest_touch(out, sizeof(*out));
    DWORD type = flags & CALLBACK_TYPEMASK;
    if (flags & ~(CALLBACK_TYPEMASK | MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK)) return MMSYSERR_INVALFLAG;
    if (type == CALLBACK_FUNCTION) return MMSYSERR_INVALFLAG;   /* mixers have no callback function (Windows 2000 on) */
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_EVENT) return MMSYSERR_INVALFLAG;
    if (type == CALLBACK_WINDOW && cb && !WAVE_API("user32", "IsWindow", BOOL (WINAPI *)(HANDLE))((HANDLE)cb)) return MMSYSERR_INVALPARAM;
    UINT m;
    /* the object types of mixerGetID; a plain number is a mixer device ID here, never a handle */
    if (!(flags & (MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK))) {
        if (id >= mixer_count(nullptr)) return MMSYSERR_BADDEVICEID;
        m = id;
    } else if (MMRESULT r = mixer_id(widen_handle(id, flags), flags & (MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK), &m)) return r;
    mixer *x = new (std::nothrow) mixer;
    if (!x) return MMSYSERR_NOMEM;
    x->id = m;
    if (type != CALLBACK_NULL && cb) {   /* listen to the session before publishing the handle */
        x->events = new (std::nothrow) MixerEvents(type, cb, (HANDLE)x);
        if (!x->events) {
            delete x;
            return MMSYSERR_NOMEM;
        }
        if (ISimpleAudioVolume_ *v = mixer_volume(m, &x->ctl)) {
            v->GetMasterVolume(&x->events->last_vol); v->GetMute(&x->events->last_mute);
            v->Release();
        }
        if (x->ctl) x->ctl->RegisterAudioSessionNotification(x->events);
    }
    {
        tt::SysvScopedLock l(handles_lock);
        if (!tt::try_vec_grow(mixer_handles, mixer_handles.size() + 1)) {
            l.unlock();
            mixer_destroy(x);
            return MMSYSERR_NOMEM;
        }
        mixer_handles.push_back(x);
    }
    HANDLE h = (HANDLE)x;
    if (!tt_poke_copy(out, &h, sizeof(h))) {
        bool owned = false;
        {
            tt::SysvScopedLock l(handles_lock);
            auto it = std::find(mixer_handles.begin(), mixer_handles.end(), x);
            if (it != mixer_handles.end()) {
                *it = mixer_handles.back();
                mixer_handles.pop_back();
                owned = true;
            }
        }
        if (owned) mixer_destroy(x);
        return MMSYSERR_INVALPARAM;
    }
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_mixerClose(HANDLE h)
{
    if (!h) return MMSYSERR_INVALHANDLE;
    mixer *x = nullptr;
    {
        tt::SysvScopedLock l(handles_lock);
        for (size_t i = 0; i < mixer_handles.size(); i++) {
            if ((HANDLE)mixer_handles[i] == h) {
                x = mixer_handles[i];
                mixer_handles[i] = mixer_handles.back();
                mixer_handles.pop_back();
                break;
            }
        }
    }
    if (!x) return MMSYSERR_INVALHANDLE;
    mixer_destroy(x);
    return MMSYSERR_NOERROR;
}
static WINAPI __attribute__((noinline)) MMRESULT mixer_id_ms(HANDLE obj, DWORD flags, UINT *out) { return mixer_id(obj, flags, out); }
static WINAPI TT_NOSP MMRESULT tt_mixerGetID(HANDLE obj, UINT *id, DWORD flags)
{
    if (!id) return MMSYSERR_INVALPARAM;
    tt_guest_touch(id, sizeof(*id));
    if (flags & ~(MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK)) return MMSYSERR_INVALFLAG;
    UINT m;
    MMRESULT r = mixer_id_ms(obj, flags, &m);
    if (r == MMSYSERR_NODRIVER) *id = (UINT)-1;   /* documented: -1 when the object has no mixer */
    if (r) return r;
    *id = m;
    return MMSYSERR_NOERROR;
}

namespace {
/* the line of a mixer: destination (LINE_DEST) or its one source (LINE_SRC) */
void fill_line(UINT m, DWORD line, MIXERLINEW_ *l)
{
    UINT nout;
    mixer_count(&nout);
    bool render = m < nout;
    UINT dev = render ? m : m - nout;
    l->dwDestination = 0;
    l->dwLineID = line;
    l->dwUser = 0;
    l->cControls = 2;
    copy_w(l->szShortName, "Volume", 16);
    copy_w(l->szName, "Master Volume", 64);
    l->Target.dwDeviceID = dev;
    l->Target.wMid = 0xFF; l->Target.wPid = 0xFFFF; l->Target.vDriverVersion = 0x0100;
    WCHAR name[32];
    dev_name(render ? eRender_ : eCapture_, dev, name);
    if (line == LINE_DEST) {
        l->dwSource = 0xFFFFFFFF;
        l->fdwLine = 1;   /* MIXERLINE_LINEF_ACTIVE */
        l->cConnections = 1;
        l->dwComponentType = render ? DST_SPEAKERS : DST_WAVEIN;
        l->cChannels = 2;
        if (IMMDevice_ *d = get_dev(render ? eRender_ : eCapture_, dev)) {   /* the endpoint's channel count */
            IAudioClient_ *c = nullptr;
            WAVEFORMATEX_ *f = nullptr;
            if (d->Activate(IID_IAudioClient_, 1, nullptr, (void **)&c) == S_OK && c->GetMixFormat(&f) == S_OK && f) { l->cChannels = f->nChannels; tt_CoTaskMemFree(f); }
            if (c) c->Release();
            d->Release();
        }
        l->Target.dwType = render ? TARGET_UNDEFINED : TARGET_WAVEIN;
        memcpy(l->Target.szPname, render ? (const WCHAR *)u"" : name, render ? sizeof(WCHAR) : sizeof name);
    } else {
        l->dwSource = 0;
        l->fdwLine = 0x80000001;   /* ACTIVE | SOURCE */
        l->cConnections = 0;
        l->cChannels = 1;          /* volume and mute act on all channels */
        l->dwComponentType = render ? SRC_WAVEOUT : SRC_MICROPHONE;
        l->Target.dwType = render ? TARGET_WAVEOUT : TARGET_UNDEFINED;
        memcpy(l->Target.szPname, render ? name : (const WCHAR *)u"", render ? sizeof name : sizeof(WCHAR));
    }
}
/* a line's control (index 0 = Volume, 1 = Mute); control IDs: destination 0/1, source 2/3 */
void fill_control(DWORD line, int which, MIXERCONTROLW_ *c)
{
    memset(c, 0, sizeof *c);
    c->cbStruct = sizeof *c;
    c->dwControlID = (line == LINE_DEST ? 0 : 2) + which;
    c->dwControlType = which ? CT_MUTE : CT_VOLUME;
    c->fdwControl = 1;   /* MIXERCONTROL_CONTROLF_UNIFORM */
    copy_w(c->szShortName, which ? "Mute" : "Volume", 16);
    copy_w(c->szName, which ? "Mute" : "Volume", 64);
    c->Bounds[0] = 0;
    c->Bounds[1] = which ? 1 : 0xFFFF;
    c->Metrics[0] = which ? 0 : 192;
}
}   // namespace

static MMRESULT mixer_get_line_info_w_sysv(HANDLE obj, MIXERLINEW_ *l, DWORD flags)
{
    DWORD query = flags & 0xF;
    tt_guest_touch(l, sizeof *l);
    if (l->cbStruct < sizeof *l) return MMSYSERR_INVALPARAM;
    UINT m, nout;
    if (MMRESULT r = mixer_id(obj, flags & ~0xFu, &m)) return r;
    mixer_count(&nout);
    bool render = m < nout;
    DWORD line;
    switch (query) {
    case 0:   /* MIXER_GETLINEINFOF_DESTINATION */
        if (l->dwDestination != 0) return MIXERR_INVALLINE;
        line = LINE_DEST;
        break;
    case 1:   /* MIXER_GETLINEINFOF_SOURCE */
        if (l->dwDestination != 0 || l->dwSource != 0) return MIXERR_INVALLINE;
        line = LINE_SRC;
        break;
    case 2:   /* MIXER_GETLINEINFOF_LINEID */
        if (l->dwLineID != LINE_DEST && l->dwLineID != LINE_SRC) return MIXERR_INVALLINE;
        line = l->dwLineID;
        break;
    case 3:   /* MIXER_GETLINEINFOF_COMPONENTTYPE */
        if (l->dwComponentType == (render ? DST_SPEAKERS : DST_WAVEIN)) line = LINE_DEST;
        else if (l->dwComponentType == (render ? SRC_WAVEOUT : SRC_MICROPHONE)) line = LINE_SRC;
        else return MIXERR_INVALLINE;
        break;
    default:  /* MIXER_GETLINEINFOF_TARGETTYPE: the line whose target is that kind of device */
        if (render && l->Target.dwType == TARGET_WAVEOUT) line = LINE_SRC;
        else if (!render && l->Target.dwType == TARGET_WAVEIN) line = LINE_DEST;
        else return MIXERR_INVALLINE;
        break;
    }
    fill_line(m, line, l);
    return MMSYSERR_NOERROR;
}
static WINAPI __attribute__((noinline)) MMRESULT mixer_get_line_info_w_ms(HANDLE obj, MIXERLINEW_ *l, DWORD flags)
{
    return mixer_get_line_info_w_sysv(obj, l, flags);
}
static WINAPI TT_NOSP MMRESULT tt_mixerGetLineInfoW(HANDLE obj, MIXERLINEW_ *l, DWORD flags)
{
    if (flags & ~(0xF | MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK)) return MMSYSERR_INVALFLAG;
    if ((flags & 0xF) > 4) return MMSYSERR_INVALFLAG;
    if (!l) return MMSYSERR_INVALPARAM;
    return mixer_get_line_info_w_ms(obj, l, flags);
}
static WINAPI MMRESULT tt_mixerGetLineInfoA(HANDLE obj, MIXERLINEA_ *a, DWORD flags)
{
    if ((flags & ~(0xF | MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK)) || (flags & 0xF) > 4) return MMSYSERR_INVALFLAG;
    if (!a) return MMSYSERR_INVALPARAM;
    tt_guest_touch(a, sizeof *a);
    if (a->cbStruct != sizeof *a) return MMSYSERR_INVALPARAM;
    MIXERLINEW_ w = {};
    w.cbStruct = sizeof w;
    w.dwDestination = a->dwDestination; w.dwSource = a->dwSource; w.dwLineID = a->dwLineID; w.dwComponentType = a->dwComponentType;
    w.Target.dwType = a->Target.dwType;
    if (MMRESULT r = mixer_get_line_info_w_sysv(obj, &w, flags)) return r;
    a->dwDestination = w.dwDestination; a->dwSource = w.dwSource; a->dwLineID = w.dwLineID; a->fdwLine = w.fdwLine; a->dwUser = w.dwUser;
    a->dwComponentType = w.dwComponentType; a->cChannels = w.cChannels; a->cConnections = w.cConnections; a->cControls = w.cControls;
    w_to_a(a->szShortName, w.szShortName, 16);
    w_to_a(a->szName, w.szName, 64);
    a->Target.dwType = w.Target.dwType; a->Target.dwDeviceID = w.Target.dwDeviceID;
    a->Target.wMid = w.Target.wMid; a->Target.wPid = w.Target.wPid; a->Target.vDriverVersion = w.Target.vDriverVersion;
    w_to_a(a->Target.szPname, w.Target.szPname, 32);
    return MMSYSERR_NOERROR;
}

static WINAPI MMRESULT tt_mixerGetLineControlsW(HANDLE obj, MIXERLINECONTROLSW_ *lc, DWORD flags)
{
    if (flags & ~(0xF | MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK)) return MMSYSERR_INVALFLAG;
    DWORD query = flags & 0xF;
    if (query > 2) return MMSYSERR_INVALFLAG;
    if (!lc) return MMSYSERR_INVALPARAM;
    tt_guest_touch(lc, sizeof *lc);
    MIXERLINECONTROLSW_ s;
    if (!tt_peek_copy(&s, lc, sizeof s)) return MMSYSERR_INVALPARAM;
    if (s.cbStruct < sizeof s || !s.pamxctrl || s.cbmxctrl < sizeof(MIXERCONTROLW_)) return MMSYSERR_INVALPARAM;
    UINT m;
    if (MMRESULT r = mixer_id(obj, flags & ~0xFu, &m)) return r;
    switch (query) {
    case 0: {  /* MIXER_GETLINECONTROLSF_ALL */
        if (s.dwLineID != LINE_DEST && s.dwLineID != LINE_SRC) return MIXERR_INVALLINE;
        if (s.cControls != 2) return MMSYSERR_INVALPARAM;
        size_t span = 0;
        if (__builtin_add_overflow((size_t)s.cbmxctrl, sizeof(MIXERCONTROLW_), &span) || !tt_mem_writable(s.pamxctrl, span))
            return MMSYSERR_INVALPARAM;
        for (int i = 0; i < 2; i++) {
            MIXERCONTROLW_ c;
            fill_control(s.dwLineID, i, &c);
            if (!tt_poke_copy((BYTE *)s.pamxctrl + (size_t)i * s.cbmxctrl, &c, sizeof c))
                return MMSYSERR_INVALPARAM;
        }
        return MMSYSERR_NOERROR;
    }
    case 1: {  /* MIXER_GETLINECONTROLSF_ONEBYID: returns the line it belongs to */
        if (s.dwControlID > 3) return MIXERR_INVALCONTROL;
        if (!tt_mem_writable(s.pamxctrl, sizeof(MIXERCONTROLW_))) return MMSYSERR_INVALPARAM;
        DWORD line_id = s.dwControlID < 2 ? LINE_DEST : LINE_SRC;
        MIXERCONTROLW_ c;
        fill_control(line_id, s.dwControlID & 1, &c);
        if (!tt_poke(&lc->dwLineID, line_id) ||
            !tt_poke_copy(s.pamxctrl, &c, sizeof c) ||
            !tt_poke(&lc->cControls, (DWORD)1))
            return MMSYSERR_INVALPARAM;
        return MMSYSERR_NOERROR;
    }
    default:  /* MIXER_GETLINECONTROLSF_ONEBYTYPE */
        if (s.dwLineID != LINE_DEST && s.dwLineID != LINE_SRC) return MIXERR_INVALLINE;
        if (s.dwControlID != CT_VOLUME && s.dwControlID != CT_MUTE) return MIXERR_INVALCONTROL;
        if (!tt_mem_writable(s.pamxctrl, sizeof(MIXERCONTROLW_))) return MMSYSERR_INVALPARAM;
        MIXERCONTROLW_ c;
        fill_control(s.dwLineID, s.dwControlID == CT_MUTE, &c);
        return tt_poke_copy(s.pamxctrl, &c, sizeof c) ? MMSYSERR_NOERROR : MMSYSERR_INVALPARAM;
    }
}
static WINAPI TT_NOSP MMRESULT tt_mixerGetLineControlsA(HANDLE obj, MIXERLINECONTROLSA_ *a, DWORD flags)
{
    if ((flags & ~(0xF | MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK)) || (flags & 0xF) > 2) return MMSYSERR_INVALFLAG;
    if (!a) return MMSYSERR_INVALPARAM;
    tt_guest_touch(a, sizeof *a);
    MIXERLINECONTROLSA_ sa;
    if (!tt_peek_copy(&sa, a, sizeof sa)) return MMSYSERR_INVALPARAM;
    if (sa.cbStruct != sizeof sa || sa.cbmxctrl != sizeof(MIXERCONTROLA_) || !sa.pamxctrl) return MMSYSERR_INVALPARAM;
    /* ONEBYTYPE and ONEBYID answer one control whatever cControls says (Wine: a game relies on it) */
    DWORD query = flags & 0xF;
    DWORD n = query == 1 || query == 2 ? 1 : sa.cControls;
    if (n > 2) n = 3;   /* still a wrong count for ALL: the W call rejects it */
    MIXERCONTROLW_ wc[3];
    MIXERLINECONTROLSW_ w = { sizeof w, sa.dwLineID, sa.dwControlID, n, sizeof(MIXERCONTROLW_), wc };
    if (MMRESULT r = tt_mixerGetLineControlsW(obj, &w, flags)) return r;
    DWORD out_n = query == 0 ? w.cControls : 1;
    size_t need = 0;
    if (__builtin_mul_overflow((size_t)out_n, sizeof(MIXERCONTROLA_), &need) || !tt_mem_writable(sa.pamxctrl, need))
        return MMSYSERR_INVALPARAM;
    if (!tt_poke(&a->dwLineID, w.dwLineID)) return MMSYSERR_INVALPARAM;
    for (DWORD i = 0; i < out_n; i++) {
        MIXERCONTROLA_ c = {};
        c.cbStruct = sizeof c; c.dwControlID = wc[i].dwControlID; c.dwControlType = wc[i].dwControlType;
        c.fdwControl = wc[i].fdwControl; c.cMultipleItems = wc[i].cMultipleItems;
        w_to_a(c.szShortName, wc[i].szShortName, 16);
        w_to_a(c.szName, wc[i].szName, 64);
        memcpy(c.Bounds, wc[i].Bounds, sizeof c.Bounds);
        memcpy(c.Metrics, wc[i].Metrics, sizeof c.Metrics);
        if (!tt_poke_copy(&sa.pamxctrl[i], &c, sizeof c)) return MMSYSERR_INVALPARAM;
    }
    return MMSYSERR_NOERROR;
}

namespace {
/* checks shared by Get/SetControlDetails; the line's channel count bounds cChannels */
MMRESULT check_details(HANDLE obj, const MIXERCONTROLDETAILS_ *d, DWORD flags, UINT *m, bool write_details, MIXERCONTROLDETAILS_ *snap)
{
    if (flags & ~(0xF | MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK)) return MMSYSERR_INVALFLAG;
    if (!d) return MMSYSERR_INVALPARAM;
    tt_guest_need(d, sizeof *d);
    MIXERCONTROLDETAILS_ s;
    if (!tt_peek_copy(&s, d, sizeof s)) return MMSYSERR_INVALPARAM;
    if (s.cbStruct < sizeof s) return MMSYSERR_INVALPARAM;
    if (MMRESULT r = mixer_id(obj, flags & ~0xFu, m)) return r;
    if (s.dwControlID > 3) return MIXERR_INVALCONTROL;
    if (!s.paDetails || s.cbDetails < 4 || s.cMultipleItems) return MMSYSERR_INVALPARAM;
    if (s.cChannels > 1) {   /* uniform controls: one value, or one per channel of the line */
        MIXERLINEW_ l = {};
        fill_line(*m, s.dwControlID < 2 ? LINE_DEST : LINE_SRC, &l);
        if (s.cChannels > l.cChannels) return MMSYSERR_INVALPARAM;
    }
    DWORD nch = s.cChannels ? s.cChannels : 1;
    size_t off = 0, need = 0;
    if (__builtin_mul_overflow((size_t)(nch - 1), (size_t)s.cbDetails, &off) ||
        __builtin_add_overflow(off, sizeof(DWORD), &need) ||
        !(write_details ? tt_mem_writable(s.paDetails, need) : tt_mem_readable(s.paDetails, need)))
        return MMSYSERR_INVALPARAM;
    *snap = s;
    return MMSYSERR_NOERROR;
}
}   // namespace

static WINAPI MMRESULT tt_mixerGetControlDetailsW(HANDLE obj, MIXERCONTROLDETAILS_ *d, DWORD flags)
{
    UINT m;
    MIXERCONTROLDETAILS_ s;
    if (MMRESULT r = check_details(obj, d, flags, &m, true, &s)) return r;
    if ((flags & 0xF) != 0) return (flags & 0xF) == 1 ? MMSYSERR_INVALPARAM /* LISTTEXT: these are not list controls */ : MMSYSERR_INVALFLAG;
    ISimpleAudioVolume_ *v = mixer_volume(m);
    if (!v) return MMSYSERR_NODRIVER;
    float vol = 1.0f;
    BOOL mute = FALSE;
    HRESULT hr = s.dwControlID & 1 ? v->GetMute(&mute) : v->GetMasterVolume(&vol);
    v->Release();
    if (hr != S_OK) return MMSYSERR_ERROR;
    DWORD value = s.dwControlID & 1 ? (mute ? 1 : 0) : (DWORD)(vol * 65535.0f + 0.5f);
    DWORD nch = s.cChannels ? s.cChannels : 1;
    for (DWORD i = 0; i < nch; i++)
        if (!tt_poke_copy((BYTE *)s.paDetails + (size_t)i * s.cbDetails, &value, sizeof(value)))
            return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_mixerGetControlDetailsA(HANDLE obj, MIXERCONTROLDETAILS_ *d, DWORD flags)
{
    if (flags & ~(0xF | MIXER_OBJECTF_HANDLE | MIXER_OBJECTF_TYPEMASK)) return MMSYSERR_INVALFLAG;
    if (!d) return MMSYSERR_INVALPARAM;
    tt_guest_need(d, sizeof *d);
    DWORD cb = 0;
    if (!tt_peek_u32(&d->cbStruct, &cb) || cb != sizeof *d) return MMSYSERR_INVALPARAM;
    return tt_mixerGetControlDetailsW(obj, d, flags);   /* values carry no strings */
}
static WINAPI MMRESULT tt_mixerSetControlDetails(HANDLE obj, MIXERCONTROLDETAILS_ *d, DWORD flags)
{
    if ((flags & 0xF) == 1) return MMSYSERR_NOTSUPPORTED;   /* MIXER_SETCONTROLDETAILSF_CUSTOM: no custom controls */
    UINT m;
    MIXERCONTROLDETAILS_ s;
    if (MMRESULT r = check_details(obj, d, flags, &m, false, &s)) return r;
    if ((flags & 0xF) != 0) return MMSYSERR_INVALFLAG;
    DWORD value = 0;
    if (!tt_peek_copy(&value, s.paDetails, sizeof(value))) return MMSYSERR_INVALPARAM;   /* uniform: the first channel's value */
    if (!(s.dwControlID & 1) && value > 0xFFFF) return MMSYSERR_INVALPARAM;
    ISimpleAudioVolume_ *v = mixer_volume(m);
    if (!v) return MMSYSERR_NODRIVER;
    HRESULT hr = s.dwControlID & 1 ? v->SetMute(value != 0, nullptr) : v->SetMasterVolume(value / 65535.0f, nullptr);
    v->Release();
    return hr == S_OK ? MMSYSERR_NOERROR : MMSYSERR_ERROR;
}
static WINAPI DWORD tt_mixerMessage(HANDLE h, UINT msg, DWORD_PTR a, DWORD_PTR b)
{
    (void)msg; (void)a; (void)b;
    UINT id;
    if (!mixer_handle_id<true>(h, &id) && (UINT_PTR)h >= mixer_count(nullptr)) return MMSYSERR_INVALHANDLE;
    return MMSYSERR_NOTSUPPORTED;   /* no driver-specific messages */
}


TT_EXPORTS("winmm", winmm_wave,
    TT_X(waveOutGetNumDevs), TT_X(waveOutGetDevCapsW), TT_X(waveOutGetDevCapsA), TT_X(waveOutOpen), TT_X(waveOutClose),
    TT_X(waveOutPrepareHeader), TT_X(waveOutUnprepareHeader), TT_X(waveOutWrite), TT_X(waveOutPause), TT_X(waveOutRestart),
    TT_X(waveOutReset), TT_X(waveOutBreakLoop), TT_X(waveOutGetPosition), TT_X(waveOutGetVolume), TT_X(waveOutSetVolume),
    TT_X(waveOutGetID), TT_X(waveOutGetPitch), TT_X(waveOutSetPitch), TT_X(waveOutGetPlaybackRate), TT_X(waveOutSetPlaybackRate),
    TT_X(waveOutMessage), TT_X(waveOutGetErrorTextW), TT_X(waveOutGetErrorTextA), TT_X(PlaySoundW),
    TT_X(waveInGetNumDevs), TT_X(waveInGetDevCapsW), TT_X(waveInGetDevCapsA), TT_X(waveInOpen), TT_X(waveInClose), TT_X(waveInStart),
    TT_X(waveInStop), TT_X(waveInReset), TT_X(waveInPrepareHeader), TT_X(waveInUnprepareHeader), TT_X(waveInAddBuffer),
    TT_X(waveInGetPosition), TT_X(waveInGetID), TT_X(waveInMessage),
    TT_X(waveInGetErrorTextW), TT_X(waveInGetErrorTextA),
    TT_X(mixerGetNumDevs), TT_X(mixerGetDevCapsW), TT_X(mixerGetDevCapsA), TT_X(mixerOpen), TT_X(mixerClose), TT_X(mixerGetID),
    TT_X(mixerGetLineInfoW), TT_X(mixerGetLineInfoA), TT_X(mixerGetLineControlsW), TT_X(mixerGetLineControlsA),
    TT_X(mixerGetControlDetailsW), TT_X(mixerGetControlDetailsA), TT_X(mixerSetControlDetails), TT_X(mixerMessage),
    TT_X(auxGetNumDevs), { "auxGetDevCapsW", (void *)tt_auxGetDevCaps },
    { "auxGetDevCapsA", (void *)tt_auxGetDevCaps }, TT_X(auxGetVolume), TT_X(auxSetVolume), TT_X(auxOutMessage),
    { "midiOutGetErrorTextW", (void *)tt_midiGetErrorTextW }, { "midiOutGetErrorTextA", (void *)tt_midiGetErrorTextA },
    { "midiInGetErrorTextW", (void *)tt_midiGetErrorTextW }, { "midiInGetErrorTextA", (void *)tt_midiGetErrorTextA })
