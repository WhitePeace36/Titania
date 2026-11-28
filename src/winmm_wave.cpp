/*
 * winmm waveform output (waveOut*) on Titania's WASAPI (src/audio.cpp), as Windows layers it, and
 * honest "no device" answers for waveIn* and MIDI.
 *
 * waveOut: one device (the default render endpoint; the null endpoint when no sound server runs).
 * Each open handle owns a shared-mode IAudioClient in the application's own PCM/float format (the
 * sound server converts) and a worker thread that copies queued WAVEHDRs into the endpoint buffer.
 * Headers complete (WHDR_DONE, WOM_DONE) when their last byte has been *played*, not merely
 * copied, so callers that refill on WOM_DONE keep the queue full without gaps. Loops
 * (WHDR_BEGINLOOP/WHDR_ENDLOOP with dwLoops), pause/restart, reset, break-loop, position in bytes,
 * samples or milliseconds, and volume are supported. Callbacks: function, window, thread, event.
 * No lock is held while a callback runs, so callbacks may call waveOut functions.
 *
 * Capture endpoints do not exist yet (audio.cpp), so waveIn has no devices; there is no MIDI
 * synthesiser. Before this file these functions were unimplemented stubs that returned 0
 * (MMSYSERR_NOERROR) with nothing filled in.
 */
#include "titania.h"
#include "com.h"
#include <deque>
#include <mutex>
#include <condition_variable>
#include <vector>

namespace tt_wmm {
struct WAVEFORMATEX_ { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
/* the slices of the WASAPI interfaces used here (vtable order as in the SDK). Outside the anonymous
 * namespace: Titania calls them on objects it did not define here (CLAUDE.md, "Known gotchas"). */
struct IUnk { virtual HRESULT WINAPI QueryInterface(const GUID &, void **) = 0; virtual ULONG WINAPI AddRef() = 0; virtual ULONG WINAPI Release() = 0; };
struct IMMDevice_ : IUnk { virtual HRESULT WINAPI Activate(const GUID &iid, DWORD ctx, void *params, void **out) = 0; };
struct IMMDeviceEnumerator_ : IUnk {
    virtual HRESULT WINAPI EnumAudioEndpoints(int, DWORD, void **) = 0;
    virtual HRESULT WINAPI GetDefaultAudioEndpoint(int flow, int role, IMMDevice_ **out) = 0;
};
struct IAudioClient_ : IUnk {
    virtual HRESULT WINAPI Initialize(int mode, DWORD flags, int64_t dur, int64_t period, const WAVEFORMATEX_ *fmt, const GUID *session) = 0;
    virtual HRESULT WINAPI GetBufferSize(UINT32 *frames) = 0;
    virtual HRESULT WINAPI GetStreamLatency(int64_t *lat) = 0;
    virtual HRESULT WINAPI GetCurrentPadding(UINT32 *frames) = 0;
    virtual HRESULT WINAPI IsFormatSupported(int mode, const WAVEFORMATEX_ *fmt, WAVEFORMATEX_ **closest) = 0;
    virtual HRESULT WINAPI GetMixFormat(WAVEFORMATEX_ **fmt) = 0;
    virtual HRESULT WINAPI GetDevicePeriod(int64_t *def, int64_t *min) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI SetEventHandle(HANDLE ev) = 0;
    virtual HRESULT WINAPI GetService(const GUID &iid, void **out) = 0;
};
struct IAudioRenderClient_ : IUnk {
    virtual HRESULT WINAPI GetBuffer(UINT32 frames, BYTE **data) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames, DWORD flags) = 0;
};
struct ISimpleAudioVolume_ : IUnk { virtual HRESULT WINAPI SetMasterVolume(float v, const GUID *ctx) = 0; };

} // namespace tt_wmm
using namespace tt_wmm;

namespace {

typedef UINT MMRESULT;
constexpr MMRESULT MMSYSERR_NOERROR = 0, MMSYSERR_ERROR = 1, MMSYSERR_BADDEVICEID = 2, MMSYSERR_NOTENABLED = 3, MMSYSERR_ALLOCATED = 4,
    MMSYSERR_INVALHANDLE = 5, MMSYSERR_NODRIVER = 6, MMSYSERR_NOMEM = 7, MMSYSERR_NOTSUPPORTED = 8, MMSYSERR_BADERRNUM = 9,
    MMSYSERR_INVALFLAG = 10, MMSYSERR_INVALPARAM = 11, WAVERR_BADFORMAT = 32, WAVERR_STILLPLAYING = 33, WAVERR_UNPREPARED = 34;
constexpr DWORD WHDR_DONE = 1, WHDR_PREPARED = 2, WHDR_BEGINLOOP = 4, WHDR_ENDLOOP = 8, WHDR_INQUEUE = 0x10;
constexpr UINT WOM_OPEN = 0x3BB, WOM_CLOSE = 0x3BC, WOM_DONE = 0x3BD;
constexpr DWORD CALLBACK_TYPEMASK = 0x70000, CALLBACK_NULL = 0, CALLBACK_WINDOW = 0x10000, CALLBACK_THREAD = 0x20000,
    CALLBACK_FUNCTION = 0x30000, CALLBACK_EVENT = 0x50000, WAVE_FORMAT_QUERY = 1, WAVE_ALLOWSYNC = 2, WAVE_MAPPED = 4,
    WAVE_FORMAT_DIRECT = 8;
constexpr UINT WAVE_MAPPER = 0xFFFFFFFF;

struct WAVEHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags, dwLoops; WAVEHDR_ *lpNext; DWORD_PTR reserved; };
struct WAVEOUTCAPSW_ { WORD wMid, wPid; UINT vDriverVersion; WCHAR szPname[32]; DWORD dwFormats; WORD wChannels, wReserved1; DWORD dwSupport; };
struct WAVEOUTCAPSA_ { WORD wMid, wPid; UINT vDriverVersion; char szPname[32]; DWORD dwFormats; WORD wChannels, wReserved1; DWORD dwSupport; };
struct MMTIME_ { UINT wType; union { DWORD ms, sample, cb, ticks; struct { BYTE hour, min, sec, frame, fps, dummy, pad[2]; } smpte; DWORD songptrpos; } u; };

TT_GUID(CLSID_MMDeviceEnumerator_, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
TT_GUID(IID_IMMDeviceEnumerator_, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
TT_GUID(IID_IAudioClient_, 0x1CB9AD4C, 0xDBFA, 0x4C32, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2);
TT_GUID(IID_IAudioRenderClient_, 0xF294ACFC, 0x3146, 0x4483, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2);
TT_GUID(IID_ISimpleAudioVolume_, 0x87CE5498, 0x68D6, 0x44E5, 0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8);

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* a header in flight: copied up to 'copied'; done once the stream position passes 'end' */
struct queued { WAVEHDR_ *hdr; };

struct wave_out {
    uint32_t magic = 0x574F5554;   /* 'WOUT' */
    WAVEFORMATEX_ fmt{};
    DWORD cb_type = 0;
    DWORD_PTR cb = 0, inst = 0;
    std::mutex lock;
    std::condition_variable cv;
    std::deque<WAVEHDR_ *> queue;            /* written, not yet completed (WHDR_INQUEUE) */
    size_t cur = 0;                          /* index into queue of the header being copied */
    DWORD cur_off = 0;                       /* bytes of queue[cur] already copied */
    std::deque<std::pair<WAVEHDR_ *, uint64_t>> pending;   /* fully copied: completes at that byte position */
    size_t loop_start = (size_t)-1;          /* index of the WHDR_BEGINLOOP header of the current loop */
    DWORD loops_left = 0;
    bool break_loop = false;
    uint64_t copied_bytes = 0;               /* written to the endpoint since the last reset */
    bool paused = false, quit = false, reset_req = false;
    DWORD volume = 0xFFFFFFFF;
    IAudioClient_ *client = nullptr;
    IAudioRenderClient_ *render = nullptr;
    ISimpleAudioVolume_ *simple = nullptr;
    UINT32 bufsize = 0;
    HANDLE thread = nullptr, event = nullptr;
    DWORD tid = 0;
    HRESULT init_hr = S_OK;
    bool ready = false;
};

std::mutex handles_lock;
DWORD device_volume = 0xFFFFFFFF;            /* waveOutSetVolume on the device ID */
wave_out *handles[64];
wave_out *from_handle(HANDLE h)
{
    std::lock_guard<std::mutex> l(handles_lock);
    for (auto *w : handles) if (w && (HANDLE)w == h) return w;
    return nullptr;
}

void callback(wave_out *w, UINT msg, DWORD_PTR p1)
{
    switch (w->cb_type) {
    case CALLBACK_FUNCTION:
        if (w->cb) ((void (WINAPI *)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))w->cb)((HANDLE)w, msg, w->inst, p1, 0);
        break;
    case CALLBACK_WINDOW: api<BOOL (WINAPI *)(HANDLE, UINT, WPARAM, LPARAM)>("user32", "PostMessageW")((HANDLE)w->cb, msg, (WPARAM)w, (LPARAM)p1); break;
    case CALLBACK_THREAD: api<BOOL (WINAPI *)(DWORD, UINT, WPARAM, LPARAM)>("user32", "PostThreadMessageW")((DWORD)w->cb, msg, (WPARAM)w, (LPARAM)p1); break;
    case CALLBACK_EVENT: api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")((HANDLE)w->cb); break;
    }
}

bool valid_format(const WAVEFORMATEX_ *f)
{
    WORD tag = f->wFormatTag;
    if (tag == 0xFFFE) { if (f->cbSize < 22) return false; tag = 1; }        /* extensible: audio.cpp validates the subformat */
    if (tag != 1 && tag != 3) return false;
    if (!f->nChannels || f->nChannels > 8 || f->nSamplesPerSec < 1000 || f->nSamplesPerSec > 384000) return false;
    if (tag == 1 && f->wBitsPerSample != 8 && f->wBitsPerSample != 16 && f->wBitsPerSample != 24 && f->wBitsPerSample != 32) return false;
    if (tag == 3 && f->wBitsPerSample != 32) return false;
    return f->nBlockAlign == f->nChannels * f->wBitsPerSample / 8;
}

/* copy queued data into the endpoint buffer; returns headers that completed (to call back outside the lock) */
void pump(wave_out *w, std::vector<WAVEHDR_ *> &done)
{
    UINT32 pad = 0;
    if (w->client->GetCurrentPadding(&pad) != S_OK) return;
    uint64_t played = w->copied_bytes - (uint64_t)pad * w->fmt.nBlockAlign;
    while (!w->pending.empty() && w->pending.front().second <= played) {
        WAVEHDR_ *h = w->pending.front().first;
        w->pending.pop_front();
        /* pending headers are copied and outside any running loop: they sit before w->cur */
        for (auto it = w->queue.begin(); it != w->queue.end(); ++it) if (*it == h) {
            size_t idx = (size_t)(it - w->queue.begin());
            w->queue.erase(it);
            if (idx < w->cur) w->cur--;
            if (w->loop_start != (size_t)-1 && w->loop_start > idx) w->loop_start--;
            break;
        }
        h->dwFlags = (h->dwFlags & ~WHDR_INQUEUE) | WHDR_DONE;
        done.push_back(h);
    }
    if (w->paused) return;
    UINT32 room = w->bufsize > pad ? w->bufsize - pad : 0;
    while (room && w->cur < w->queue.size()) {
        WAVEHDR_ *h = w->queue[w->cur];
        if (w->cur_off == 0 && (h->dwFlags & WHDR_BEGINLOOP) && w->loop_start != w->cur) { w->loop_start = w->cur; w->loops_left = h->dwLoops; }
        DWORD left = h->dwBufferLength - w->cur_off;
        UINT32 frames = left / w->fmt.nBlockAlign;
        if (frames > room) frames = room;
        if (frames) {
            BYTE *dst;
            if (w->render->GetBuffer(frames, &dst) != S_OK) break;
            memcpy(dst, h->lpData + w->cur_off, (size_t)frames * w->fmt.nBlockAlign);
            w->render->ReleaseBuffer(frames, 0);
            w->cur_off += frames * w->fmt.nBlockAlign;
            w->copied_bytes += (uint64_t)frames * w->fmt.nBlockAlign;
            room -= frames;
        }
        if (h->dwBufferLength - w->cur_off < w->fmt.nBlockAlign) {   /* this header is copied (a partial last frame is dropped) */
            w->cur_off = 0;
            bool in_loop = w->loop_start != (size_t)-1, end_loop = in_loop && (h->dwFlags & WHDR_ENDLOOP);
            if (end_loop && w->loops_left > 1 && !w->break_loop) { w->loops_left--; w->cur = w->loop_start; continue; }
            if (end_loop) {                                  /* the loop's headers complete together, after the last pass */
                for (size_t i = w->loop_start; i <= w->cur; i++) w->pending.emplace_back(w->queue[i], w->copied_bytes);
                w->loop_start = (size_t)-1; w->break_loop = false;
            } else if (!in_loop) w->pending.emplace_back(h, w->copied_bytes);
            w->cur++;
        } else if (!frames) break;
    }
}

DWORD WINAPI worker(void *arg)
{
    wave_out *w = (wave_out *)arg;
    api<HRESULT (WINAPI *)(void *, DWORD)>("ole32", "CoInitializeEx")(nullptr, 0 /* COINIT_MULTITHREADED */);
    IMMDeviceEnumerator_ *en = nullptr;
    IMMDevice_ *dev = nullptr;
    HRESULT hr = api<HRESULT (WINAPI *)(const GUID &, void *, DWORD, const GUID &, void **)>("ole32", "CoCreateInstance")(
        CLSID_MMDeviceEnumerator_, nullptr, 1 /* CLSCTX_INPROC_SERVER */, IID_IMMDeviceEnumerator_, (void **)&en);
    if (hr == S_OK) hr = en->GetDefaultAudioEndpoint(0 /* eRender */, 0 /* eConsole */, &dev);
    if (hr == S_OK) hr = dev->Activate(IID_IAudioClient_, 1, nullptr, (void **)&w->client);
    if (hr == S_OK) hr = w->client->Initialize(0 /* SHARED */, 0x40000 /* EVENTCALLBACK */, 1000000 /* 100 ms */, 0, &w->fmt, nullptr);
    if (hr == S_OK) hr = w->client->SetEventHandle(w->event);
    if (hr == S_OK) hr = w->client->GetBufferSize(&w->bufsize);
    if (hr == S_OK) hr = w->client->GetService(IID_IAudioRenderClient_, (void **)&w->render);
    if (hr == S_OK) w->client->GetService(IID_ISimpleAudioVolume_, (void **)&w->simple);
    if (dev) dev->Release();
    if (en) en->Release();
    {
        std::lock_guard<std::mutex> l(w->lock);
        w->init_hr = hr;
        w->ready = true;
    }
    w->cv.notify_all();
    if (hr != S_OK) return 1;
    w->client->Start();
    auto wait = api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
    std::vector<WAVEHDR_ *> done;
    for (;;) {
        wait(w->event, 10);
        {
            std::lock_guard<std::mutex> l(w->lock);
            if (w->quit) break;
            pump(w, done);
        }
        for (auto *h : done) callback(w, WOM_DONE, (DWORD_PTR)h);
        done.clear();
    }
    w->client->Stop();
    if (w->simple) w->simple->Release();
    if (w->render) w->render->Release();
    w->client->Release();
    return 0;
}

MMRESULT check_hdr(wave_out *w, WAVEHDR_ *h, UINT size)
{
    if (!w) return MMSYSERR_INVALHANDLE;
    if (!h || size < sizeof(WAVEHDR_)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}

template <class C> MMRESULT error_text(MMRESULT e, C *buf, UINT n)
{
    static const struct { MMRESULT e; const char *s; } texts[] = {
        { 0, "The command was carried out." }, { 1, "An undefined external error occurred." },
        { 2, "A device ID has been used that is out of range for your system." }, { 3, "The driver was not enabled." },
        { 4, "The specified device is already in use. Wait until it is free, and then try again." },
        { 5, "The specified device handle is invalid." }, { 6, "There is no driver installed on your system." },
        { 7, "There is not enough memory available for this task. Quit one or more applications to increase available memory, and then try again." },
        { 8, "This function is not supported. Use the Capabilities function to determine which functions and messages the driver supports." },
        { 9, "An error number was specified that is not defined in the system." }, { 10, "An invalid flag was passed to a system function." },
        { 11, "An invalid parameter was passed to a system function." },
        { 32, "The specified format is not supported or cannot be translated. Use the Capabilities function to determine the supported formats." },
        { 33, "Cannot perform this operation while media data is still playing. Reset the device, or wait until the data is finished playing." },
        { 34, "The wave header was not prepared. Use the Prepare function to prepare the header, and then try again." },
    };
    if (!buf || !n) return MMSYSERR_INVALPARAM;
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

static WINAPI UINT tt_waveOutGetNumDevs(void) { return 1; }
static WINAPI MMRESULT tt_waveOutGetDevCapsW(UINT_PTR id, WAVEOUTCAPSW_ *caps, UINT size)
{
    if (wave_out *w = from_handle((HANDLE)id)) { (void)w; id = 0; }                    /* a handle stands for its device */
    if (id != 0 && (UINT)id != WAVE_MAPPER) return MMSYSERR_BADDEVICEID;
    if (!caps) return MMSYSERR_INVALPARAM;
    WAVEOUTCAPSW_ c = {};
    c.wMid = 0xFF; c.wPid = 0xFFFF;                                                    /* MM_UNMAPPED / MM_PID_UNMAPPED */
    c.vDriverVersion = 0x0100;
    const char *name = (UINT)id == WAVE_MAPPER ? "Microsoft Sound Mapper" : "Speakers (Titania)";
    for (int i = 0; name[i] && i < 31; i++) c.szPname[i] = (WCHAR)name[i];
    c.dwFormats = 0x000FFFFF;                                                          /* WAVE_FORMAT_1M08 ... WAVE_FORMAT_96S16 */
    c.wChannels = 2;
    c.dwSupport = 0x4 | 0x8 | 0x20;                                                    /* VOLUME | LRVOLUME | SAMPLEACCURATE */
    memcpy(caps, &c, size < sizeof c ? size : sizeof c);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutGetDevCapsA(UINT_PTR id, WAVEOUTCAPSA_ *caps, UINT size)
{
    WAVEOUTCAPSW_ w;
    MMRESULT r = tt_waveOutGetDevCapsW(id, caps ? &w : nullptr, sizeof w);
    if (r) return r;
    WAVEOUTCAPSA_ a = {};
    a.wMid = w.wMid; a.wPid = w.wPid; a.vDriverVersion = w.vDriverVersion;
    for (int i = 0; i < 32; i++) a.szPname[i] = (char)w.szPname[i];
    a.dwFormats = w.dwFormats; a.wChannels = w.wChannels; a.dwSupport = w.dwSupport;
    memcpy(caps, &a, size < sizeof a ? size : sizeof a);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutOpen(HANDLE *out, UINT id, const WAVEFORMATEX_ *fmt, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    if (id != 0 && id != WAVE_MAPPER) return MMSYSERR_BADDEVICEID;
    if (!fmt) return MMSYSERR_INVALPARAM;
    DWORD type = flags & CALLBACK_TYPEMASK;
    if (flags & ~(CALLBACK_TYPEMASK | WAVE_FORMAT_QUERY | WAVE_ALLOWSYNC | WAVE_MAPPED | WAVE_FORMAT_DIRECT | 0x10 /* WAVE_MAPPED_DEFAULT_COMMUNICATION_DEVICE */))
        return MMSYSERR_INVALFLAG;
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_FUNCTION && type != CALLBACK_EVENT)
        return MMSYSERR_INVALFLAG;
    if (!valid_format(fmt)) return WAVERR_BADFORMAT;
    if (flags & WAVE_FORMAT_QUERY) return MMSYSERR_NOERROR;
    if (!out) return MMSYSERR_INVALPARAM;
    if (type == CALLBACK_WINDOW && cb && !api<BOOL (WINAPI *)(HANDLE)>("user32", "IsWindow")((HANDLE)cb)) return MMSYSERR_INVALPARAM;
    wave_out *w = new wave_out();
    w->fmt = *fmt;
    if (fmt->wFormatTag == 0xFFFE) w->fmt.cbSize = 0, w->fmt.wFormatTag = 1;          /* keep the plain header; PCM is what extensible PCM plays as */
    w->cb_type = type; w->cb = cb; w->inst = inst;
    w->event = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
    w->thread = api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(nullptr, 0, worker, w, 0, &w->tid);
    {
        std::unique_lock<std::mutex> l(w->lock);
        w->cv.wait(l, [&] { return w->ready; });
    }
    auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (w->init_hr != S_OK) {
        api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(w->thread, 5000);
        close_h(w->thread); close_h(w->event);
        delete w;
        return MMSYSERR_NODRIVER;
    }
    {
        std::lock_guard<std::mutex> l(handles_lock);
        bool placed = false;
        for (auto &slot : handles) if (!slot) { slot = w; placed = true; break; }
        if (!placed) { std::lock_guard<std::mutex> l2(w->lock); w->quit = true; }
        if (!placed) return MMSYSERR_ALLOCATED;
    }
    *out = (HANDLE)w;
    callback(w, WOM_OPEN, 0);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutClose(HANDLE h)
{
    wave_out *w = from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    {
        std::lock_guard<std::mutex> l(w->lock);
        if (!w->queue.empty()) return WAVERR_STILLPLAYING;
        w->quit = true;
    }
    api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(w->event);
    api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(w->thread, 5000);
    {
        std::lock_guard<std::mutex> l(handles_lock);
        for (auto &slot : handles) if (slot == w) slot = nullptr;
    }
    callback(w, WOM_CLOSE, 0);
    auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    close_h(w->thread); close_h(w->event);
    w->magic = 0;
    delete w;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutPrepareHeader(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    wave_out *w = from_handle(h);
    if (MMRESULT r = check_hdr(w, hdr, size)) return r;
    if (hdr->dwFlags & WHDR_INQUEUE) return WAVERR_STILLPLAYING;
    hdr->dwFlags |= WHDR_PREPARED;
    hdr->dwFlags &= ~WHDR_DONE;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutUnprepareHeader(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    wave_out *w = from_handle(h);
    if (MMRESULT r = check_hdr(w, hdr, size)) return r;
    if (hdr->dwFlags & WHDR_INQUEUE) return WAVERR_STILLPLAYING;
    hdr->dwFlags &= ~WHDR_PREPARED;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutWrite(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    wave_out *w = from_handle(h);
    if (MMRESULT r = check_hdr(w, hdr, size)) return r;
    if (!(hdr->dwFlags & WHDR_PREPARED)) return WAVERR_UNPREPARED;
    if (hdr->dwFlags & WHDR_INQUEUE) return WAVERR_STILLPLAYING;
    {
        std::lock_guard<std::mutex> l(w->lock);
        hdr->dwFlags = (hdr->dwFlags & ~WHDR_DONE) | WHDR_INQUEUE;
        hdr->lpNext = nullptr;
        w->queue.push_back(hdr);
    }
    api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(w->event);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutPause(HANDLE h)
{
    wave_out *w = from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    std::lock_guard<std::mutex> l(w->lock);
    if (!w->paused) { w->paused = true; w->client->Stop(); }
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutRestart(HANDLE h)
{
    wave_out *w = from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    std::lock_guard<std::mutex> l(w->lock);
    if (w->paused) { w->paused = false; w->client->Start(); }
    return MMSYSERR_NOERROR;
}
/* stop, return every queued header (WHDR_DONE, WOM_DONE) and set the position back to 0 */
static WINAPI MMRESULT tt_waveOutReset(HANDLE h)
{
    wave_out *w = from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    std::vector<WAVEHDR_ *> done;
    {
        std::lock_guard<std::mutex> l(w->lock);
        w->client->Stop();
        w->client->Reset();
        for (auto *hd : w->queue) { hd->dwFlags = (hd->dwFlags & ~WHDR_INQUEUE) | WHDR_DONE; done.push_back(hd); }
        w->queue.clear(); w->pending.clear();
        w->cur = 0; w->cur_off = 0; w->copied_bytes = 0; w->loop_start = (size_t)-1; w->break_loop = false;
        w->paused = false;
        w->client->Start();
    }
    for (auto *hd : done) callback(w, WOM_DONE, (DWORD_PTR)hd);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutBreakLoop(HANDLE h)
{
    wave_out *w = from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    std::lock_guard<std::mutex> l(w->lock);
    if (w->loop_start != (size_t)-1) w->break_loop = true;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutGetPosition(HANDLE h, MMTIME_ *t, UINT size)
{
    wave_out *w = from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    if (!t || size < sizeof(MMTIME_)) return MMSYSERR_INVALPARAM;
    uint64_t bytes;
    {
        std::lock_guard<std::mutex> l(w->lock);
        UINT32 pad = 0;
        w->client->GetCurrentPadding(&pad);
        bytes = w->copied_bytes - (uint64_t)pad * w->fmt.nBlockAlign;
    }
    switch (t->wType) {
    case 1: t->u.ms = (DWORD)(bytes * 1000 / w->fmt.nAvgBytesPerSec); break;                     /* TIME_MS */
    case 2: t->u.sample = (DWORD)(bytes / w->fmt.nBlockAlign); break;                            /* TIME_SAMPLES */
    default: t->wType = 4; t->u.cb = (DWORD)bytes; break;                                        /* TIME_BYTES (also for unsupported types) */
    }
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutGetVolume(HANDLE h, DWORD *vol)
{
    if (!vol) return MMSYSERR_INVALPARAM;
    if ((ULONG_PTR)h == 0 || (ULONG_PTR)h == WAVE_MAPPER) { *vol = device_volume; return MMSYSERR_NOERROR; }
    wave_out *w = from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    *vol = w->volume;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutSetVolume(HANDLE h, DWORD vol)
{
    if ((ULONG_PTR)h == 0 || (ULONG_PTR)h == WAVE_MAPPER) { device_volume = vol; return MMSYSERR_NOERROR; }
    wave_out *w = from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    std::lock_guard<std::mutex> l(w->lock);
    w->volume = vol;
    WORD left = (WORD)vol, right = (WORD)(vol >> 16);
    if (w->simple) w->simple->SetMasterVolume((float)(left > right ? left : right) / 65535.0f, nullptr);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutGetID(HANDLE h, UINT *id)
{
    if (!from_handle(h)) return MMSYSERR_INVALHANDLE;
    if (!id) return MMSYSERR_INVALPARAM;
    *id = 0;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutGetPitch(HANDLE h, DWORD *p) { (void)p; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutSetPitch(HANDLE h, DWORD p) { (void)p; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutGetPlaybackRate(HANDLE h, DWORD *p) { (void)p; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutSetPlaybackRate(HANDLE h, DWORD p) { (void)p; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutMessage(HANDLE h, UINT m, DWORD_PTR a, DWORD_PTR b) { (void)m; (void)a; (void)b; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutGetErrorTextW(MMRESULT e, WCHAR *b, UINT n) { return error_text(e, b, n); }
static WINAPI MMRESULT tt_waveOutGetErrorTextA(MMRESULT e, char *b, UINT n) { return error_text(e, b, n); }

/* ================================================================== waveIn, MIDI: no devices */

static WINAPI UINT tt_waveInGetNumDevs(void) { return 0; }
static WINAPI MMRESULT tt_waveInGetDevCapsW(UINT_PTR id, void *caps, UINT size) { (void)id; (void)size; return caps ? MMSYSERR_BADDEVICEID : MMSYSERR_INVALPARAM; }
static WINAPI MMRESULT tt_waveInGetDevCapsA(UINT_PTR id, void *caps, UINT size) { return tt_waveInGetDevCapsW(id, caps, size); }
static WINAPI MMRESULT tt_waveInOpen(HANDLE *out, UINT id, const WAVEFORMATEX_ *fmt, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    (void)cb; (void)inst; (void)flags;
    if (out) *out = nullptr;
    if (!fmt) return MMSYSERR_INVALPARAM;
    return id == WAVE_MAPPER ? MMSYSERR_NODRIVER : MMSYSERR_BADDEVICEID;
}
static WINAPI MMRESULT tt_waveIn_handle(HANDLE h) { (void)h; return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveIn_hdr(HANDLE h, void *hdr, UINT n) { (void)h; (void)hdr; (void)n; return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveInGetPosition(HANDLE h, MMTIME_ *t, UINT n) { (void)h; (void)t; (void)n; return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveInGetID(HANDLE h, UINT *id) { (void)h; (void)id; return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveInMessage(HANDLE h, UINT m, DWORD_PTR a, DWORD_PTR b) { (void)h; (void)m; (void)a; (void)b; return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveInGetErrorTextW(MMRESULT e, WCHAR *b, UINT n) { return error_text(e, b, n); }
static WINAPI MMRESULT tt_waveInGetErrorTextA(MMRESULT e, char *b, UINT n) { return error_text(e, b, n); }

static WINAPI UINT tt_midiInGetNumDevs(void) { return 0; }
static WINAPI MMRESULT tt_midiGetDevCaps(UINT_PTR id, void *caps, UINT size) { (void)id; (void)size; return caps ? MMSYSERR_BADDEVICEID : MMSYSERR_INVALPARAM; }
static WINAPI MMRESULT tt_midiOpen(HANDLE *out, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    (void)id; (void)cb; (void)inst; (void)flags;
    if (!out) return MMSYSERR_INVALPARAM;
    *out = nullptr;
    return MMSYSERR_BADDEVICEID;
}
static WINAPI MMRESULT tt_midiStreamOpen(HANDLE *out, UINT *id, DWORD n, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    (void)id; (void)n; (void)cb; (void)inst; (void)flags;
    if (!out) return MMSYSERR_INVALPARAM;
    *out = nullptr;
    return MMSYSERR_BADDEVICEID;
}
static WINAPI MMRESULT tt_midi_handle(HANDLE h) { (void)h; return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_midi_msg(HANDLE h, DWORD m) { (void)h; (void)m; return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_midi_hdr(HANDLE h, void *hdr, UINT n) { (void)h; (void)hdr; (void)n; return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_midiOutGetVolume(HANDLE h, DWORD *v) { (void)h; return v ? MMSYSERR_INVALHANDLE : MMSYSERR_INVALPARAM; }
static WINAPI MMRESULT tt_midiOutSetVolume(HANDLE h, DWORD v) { (void)h; (void)v; return MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_midiGetErrorTextW(MMRESULT e, WCHAR *b, UINT n) { return error_text(e, b, n); }
static WINAPI MMRESULT tt_midiGetErrorTextA(MMRESULT e, char *b, UINT n) { return error_text(e, b, n); }

TT_EXPORTS("winmm", winmm_wave,
    TT_X(waveOutGetNumDevs), TT_X(waveOutGetDevCapsW), TT_X(waveOutGetDevCapsA), TT_X(waveOutOpen), TT_X(waveOutClose),
    TT_X(waveOutPrepareHeader), TT_X(waveOutUnprepareHeader), TT_X(waveOutWrite), TT_X(waveOutPause), TT_X(waveOutRestart),
    TT_X(waveOutReset), TT_X(waveOutBreakLoop), TT_X(waveOutGetPosition), TT_X(waveOutGetVolume), TT_X(waveOutSetVolume),
    TT_X(waveOutGetID), TT_X(waveOutGetPitch), TT_X(waveOutSetPitch), TT_X(waveOutGetPlaybackRate), TT_X(waveOutSetPlaybackRate),
    TT_X(waveOutMessage), TT_X(waveOutGetErrorTextW), TT_X(waveOutGetErrorTextA),
    TT_X(waveInGetNumDevs), TT_X(waveInGetDevCapsW), TT_X(waveInGetDevCapsA), TT_X(waveInOpen),
    { "waveInClose", (void *)tt_waveIn_handle }, { "waveInStart", (void *)tt_waveIn_handle }, { "waveInStop", (void *)tt_waveIn_handle },
    { "waveInReset", (void *)tt_waveIn_handle }, { "waveInPrepareHeader", (void *)tt_waveIn_hdr }, { "waveInUnprepareHeader", (void *)tt_waveIn_hdr },
    { "waveInAddBuffer", (void *)tt_waveIn_hdr }, TT_X(waveInGetPosition), TT_X(waveInGetID), TT_X(waveInMessage),
    TT_X(waveInGetErrorTextW), TT_X(waveInGetErrorTextA),
    TT_X(midiInGetNumDevs), { "midiOutGetDevCapsW", (void *)tt_midiGetDevCaps }, { "midiOutGetDevCapsA", (void *)tt_midiGetDevCaps },
    { "midiInGetDevCapsW", (void *)tt_midiGetDevCaps }, { "midiInGetDevCapsA", (void *)tt_midiGetDevCaps },
    { "midiOutOpen", (void *)tt_midiOpen }, { "midiInOpen", (void *)tt_midiOpen }, TT_X(midiStreamOpen),
    { "midiOutClose", (void *)tt_midi_handle }, { "midiInClose", (void *)tt_midi_handle }, { "midiOutReset", (void *)tt_midi_handle },
    { "midiInReset", (void *)tt_midi_handle }, { "midiInStart", (void *)tt_midi_handle }, { "midiInStop", (void *)tt_midi_handle },
    { "midiStreamClose", (void *)tt_midi_handle }, { "midiStreamPause", (void *)tt_midi_handle }, { "midiStreamRestart", (void *)tt_midi_handle },
    { "midiStreamStop", (void *)tt_midi_handle }, { "midiOutShortMsg", (void *)tt_midi_msg },
    { "midiOutLongMsg", (void *)tt_midi_hdr }, { "midiOutPrepareHeader", (void *)tt_midi_hdr }, { "midiOutUnprepareHeader", (void *)tt_midi_hdr },
    { "midiInPrepareHeader", (void *)tt_midi_hdr }, { "midiInUnprepareHeader", (void *)tt_midi_hdr }, { "midiInAddBuffer", (void *)tt_midi_hdr },
    { "midiStreamOut", (void *)tt_midi_hdr }, TT_X(midiOutGetVolume), TT_X(midiOutSetVolume),
    { "midiOutGetErrorTextW", (void *)tt_midiGetErrorTextW }, { "midiOutGetErrorTextA", (void *)tt_midiGetErrorTextA },
    { "midiInGetErrorTextW", (void *)tt_midiGetErrorTextW }, { "midiInGetErrorTextA", (void *)tt_midiGetErrorTextA })
