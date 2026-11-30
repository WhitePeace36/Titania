/*
 * winmm waveform audio on Titania's WASAPI (src/audio.cpp), as Windows layers it, and honest
 * "no device" answers for MIDI.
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
 * may call waveOut/waveIn functions. There is no MIDI synthesiser.
 */
#include "titania.h"
#include "com.h"
#include "mmcss.h"
#include <deque>
#include <mutex>
#include <condition_variable>
#include <vector>

namespace tt_wmm {
struct WAVEFORMATEX_ { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
#pragma pack(push, 1)
struct WFX_EXT { WORD tag, ch; DWORD rate, avg; WORD align, bits, cb, valid; DWORD mask; GUID sub; };   /* WAVEFORMATEXTENSIBLE */
#pragma pack(pop)
static_assert(sizeof(WFX_EXT) == 40);
/* the slices of the WASAPI interfaces used here (vtable order as in the SDK). Outside the anonymous
 * namespace: Titania calls them on objects it did not define here (CLAUDE.md, "Known gotchas"). */
struct IUnk { virtual HRESULT WINAPI QueryInterface(const GUID &, void **) = 0; virtual ULONG WINAPI AddRef() = 0; virtual ULONG WINAPI Release() = 0; };
struct IPropertyStore_ : IUnk {
    virtual HRESULT WINAPI GetCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *key) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY &key, PROPVARIANT *v) = 0;
};
struct IMMDevice_ : IUnk {
    virtual HRESULT WINAPI Activate(const GUID &iid, DWORD ctx, void *params, void **out) = 0;
    virtual HRESULT WINAPI OpenPropertyStore(DWORD access, IPropertyStore_ **out) = 0;
    virtual HRESULT WINAPI GetId(WCHAR **id) = 0;
};
struct IMMDeviceCollection_ : IUnk {
    virtual HRESULT WINAPI GetCount(UINT *n) = 0;
    virtual HRESULT WINAPI Item(UINT i, IMMDevice_ **out) = 0;
};
struct IMMDeviceEnumerator_ : IUnk {
    virtual HRESULT WINAPI EnumAudioEndpoints(int flow, DWORD mask, IMMDeviceCollection_ **out) = 0;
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
struct IAudioCaptureClient_ : IUnk {
    virtual HRESULT WINAPI GetBuffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpcpos) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames) = 0;
    virtual HRESULT WINAPI GetNextPacketSize(UINT32 *frames) = 0;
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

TT_GUID(CLSID_MMDeviceEnumerator_, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
TT_GUID(IID_IMMDeviceEnumerator_, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
TT_GUID(IID_IAudioClient_, 0x1CB9AD4C, 0xDBFA, 0x4C32, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2);
TT_GUID(IID_IAudioRenderClient_, 0xF294ACFC, 0x3146, 0x4483, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2);
TT_GUID(IID_ISimpleAudioVolume_, 0x87CE5498, 0x68D6, 0x44E5, 0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8);
TT_GUID(IID_IAudioCaptureClient_, 0xC8ADBD64, 0xE71E, 0x48A0, 0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17);
TT_GUID(FMTID_Device_, 0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0);
const PROPERTYKEY PKEY_Device_FriendlyName_ = { FMTID_Device_, 14 };
enum { eRender_, eCapture_ };

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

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
    IMMDevice_ *def = get_dev(flow, WAVE_MAPPER);
    UINT r = 0;
    if (!def) return 0;
    WCHAR *want = nullptr;
    def->GetId(&want);
    for (UINT i = 0, n = num_devs(flow); i < n && want; i++) {
        IMMDevice_ *d = get_dev(flow, i);
        WCHAR *id = nullptr;
        if (d && d->GetId(&id) == S_OK && id) {
            bool same = tt_wcslen(id) == tt_wcslen(want) && !memcmp(id, want, tt_wcslen(id) * sizeof(WCHAR));
            free(id);
            if (same) { r = i; d->Release(); break; }
        }
        if (d) d->Release();
    }
    free(want);
    def->Release();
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
        if (ps->GetValue(PKEY_Device_FriendlyName_, &v) == S_OK && v.vt == VT_LPWSTR && v.pwszVal) {
            size_t i = 0;
            for (; v.pwszVal[i] && i < 31; i++) out[i] = v.pwszVal[i];
            out[i] = 0;
            free(v.pwszVal);
        }
        ps->Release();
    }
    if (d) d->Release();
}

/* a header in flight: copied up to 'copied'; done once the stream position passes 'end' */
struct queued { WAVEHDR_ *hdr; };

struct wave_out {
    uint32_t magic = 0x574F5554;   /* 'WOUT' */
    UINT dev = 0;                  /* device ID as opened (WAVE_MAPPER: the default endpoint) */
    WAVEFORMATEX_ fmt{};
    WFX_EXT wfx{};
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
    if (!(hdr->dwFlags & WHDR_PREPARED)) hdr->dwFlags = (hdr->dwFlags & ~(WHDR_DONE | WHDR_INQUEUE)) | WHDR_PREPARED;   /* loop flags stay */
    return MMSYSERR_NOERROR;
}
/* waveOut/waveInGetPosition: a short MMTIME is MMSYSERR_ERROR, and TIME_MS is answered in
 * TIME_BYTES like every other type but samples (Windows; bug: MMSYSERR_INVALPARAM, and milliseconds) */
MMRESULT fill_position(MMTIME_ *t, UINT size, uint64_t bytes, const WAVEFORMATEX_ &f)
{
    if (!t) return MMSYSERR_INVALPARAM;
    if (size < sizeof(MMTIME_)) return MMSYSERR_ERROR;
    if (t->wType == 2) t->u.sample = (DWORD)(bytes / f.nBlockAlign);   /* TIME_SAMPLES */
    else { t->wType = 4; t->u.cb = (DWORD)bytes; }                     /* TIME_BYTES */
    return MMSYSERR_NOERROR;
}

/* waveOutOpen/waveInOpen's verdict on a format, as Windows gives it (the validate_fmt of Wine's
 * Windows-verified winmm wave.c): WAVERR_BADFORMAT, or MMSYSERR_INVALPARAM for odd sample sizes and a
 * wrong extensible nAvgBytesPerSec with WAVE_FORMAT_DIRECT. Bug: extensible subformats and valid
 * bits were not checked here (the open failed later with MMSYSERR_NOTENABLED or played garbage),
 * and plain 24/16-bit float came back WAVERR_BADFORMAT instead of MMSYSERR_INVALPARAM.
 * A-law/mu-law through the mapper (Windows converts them with ACM) are not supported yet. */
MMRESULT check_format(const WAVEFORMATEX_ *f, bool direct)
{
    static const GUID pcm = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    static const GUID flt = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    WORD bits = f->wBitsPerSample, valid = bits;
    bool ext = f->wFormatTag == 0xFFFE, is_pcm, is_float;
    if (ext) {
        if (f->cbSize < 22) return WAVERR_BADFORMAT;
        const WFX_EXT *x = (const WFX_EXT *)f;
        valid = x->valid;
        is_pcm = x->sub == pcm; is_float = x->sub == flt;
    } else {
        is_pcm = f->wFormatTag == 1; is_float = f->wFormatTag == 3;
        if (!is_pcm && !is_float) return WAVERR_BADFORMAT;
        if (f->nChannels > 2) return WAVERR_BADFORMAT;
    }
    if (!f->nChannels || !f->nSamplesPerSec) return WAVERR_BADFORMAT;
    if (f->nBlockAlign != f->nChannels * bits / 8) return WAVERR_BADFORMAT;
    if (ext && f->nAvgBytesPerSec != (DWORD)f->nBlockAlign * f->nSamplesPerSec) return direct ? MMSYSERR_INVALPARAM : WAVERR_BADFORMAT;
    if (f->nChannels > 18 || f->nSamplesPerSec < 1000 || f->nSamplesPerSec > 384000) return WAVERR_BADFORMAT;   /* beyond any device */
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
    tt_mmcss_scope mmcss("Audio");
    api<HRESULT (WINAPI *)(void *, DWORD)>("ole32", "CoInitializeEx")(nullptr, 0 /* COINIT_MULTITHREADED */);
    IMMDevice_ *dev = get_dev(eRender_, w->dev);
    HRESULT hr = dev ? dev->Activate(IID_IAudioClient_, 1, nullptr, (void **)&w->client) : E_FAIL;
    if (hr == S_OK) hr = w->client->Initialize(0 /* SHARED */, 0x40000 /* EVENTCALLBACK */, 1000000 /* 100 ms */, 0, (const WAVEFORMATEX_ *)&w->wfx, nullptr);
    if (hr == S_OK) hr = w->client->SetEventHandle(w->event);
    if (hr == S_OK) hr = w->client->GetBufferSize(&w->bufsize);
    if (hr == S_OK) hr = w->client->GetService(IID_IAudioRenderClient_, (void **)&w->render);
    if (hr == S_OK) w->client->GetService(IID_ISimpleAudioVolume_, (void **)&w->simple);
    if (dev) dev->Release();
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

static WINAPI UINT tt_waveOutGetNumDevs(void) { return num_devs(eRender_); }
static WINAPI MMRESULT tt_waveOutGetDevCapsW(UINT_PTR id, WAVEOUTCAPSW_ *caps, UINT size)
{
    if (wave_out *w = from_handle((HANDLE)id)) id = w->dev;                            /* a handle stands for its device */
    if ((UINT)id != WAVE_MAPPER && (UINT)id >= num_devs(eRender_)) return MMSYSERR_BADDEVICEID;
    if (!caps) return MMSYSERR_INVALPARAM;
    WAVEOUTCAPSW_ c = {};
    c.wMid = 0xFF; c.wPid = 0xFFFF;                                                    /* MM_UNMAPPED / MM_PID_UNMAPPED */
    c.vDriverVersion = 0x0100;
    if ((UINT)id == WAVE_MAPPER) { const char *m = "Microsoft Sound Mapper"; for (int i = 0; m[i]; i++) c.szPname[i] = (WCHAR)m[i]; }
    else dev_name(eRender_, (UINT)id, c.szPname);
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
    tt_utf16_to_utf8(w.szPname, -1, a.szPname, 32);
    a.szPname[31] = 0;
    a.dwFormats = w.dwFormats; a.wChannels = w.wChannels; a.dwSupport = w.dwSupport;
    memcpy(caps, &a, size < sizeof a ? size : sizeof a);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutOpen(HANDLE *out, UINT id, const WAVEFORMATEX_ *fmt, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    if (id != WAVE_MAPPER && id >= num_devs(eRender_)) return MMSYSERR_BADDEVICEID;
    if (!fmt) return MMSYSERR_INVALPARAM;
    DWORD type = flags & CALLBACK_TYPEMASK;
    if (flags & ~(CALLBACK_TYPEMASK | WAVE_FORMAT_QUERY | WAVE_ALLOWSYNC | WAVE_MAPPED | WAVE_FORMAT_DIRECT | 0x10 /* WAVE_MAPPED_DEFAULT_COMMUNICATION_DEVICE */))
        return MMSYSERR_INVALFLAG;
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_FUNCTION && type != CALLBACK_EVENT)
        return MMSYSERR_INVALFLAG;
    if (out && !(flags & WAVE_FORMAT_QUERY)) *out = nullptr;   /* cleared on failure (bug: left as it was) */
    if (MMRESULT r = check_format(fmt, flags & WAVE_FORMAT_DIRECT)) return r;
    if (flags & WAVE_FORMAT_QUERY) return MMSYSERR_NOERROR;
    if (!out) return MMSYSERR_INVALPARAM;
    if (type == CALLBACK_WINDOW && cb && !api<BOOL (WINAPI *)(HANDLE)>("user32", "IsWindow")((HANDLE)cb)) return MMSYSERR_INVALPARAM;
    wave_out *w = new wave_out();
    w->dev = id;
    memcpy(&w->fmt, fmt, 18);
    w->fmt.cbSize = 0;   /* the plain header for the byte arithmetic; WASAPI gets the full format */
    wasapi_format(fmt, &w->wfx);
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
    return prepare(hdr);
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
    if (!t) return MMSYSERR_INVALPARAM;
    if (size < sizeof(MMTIME_)) return MMSYSERR_ERROR;
    uint64_t bytes;
    {
        std::lock_guard<std::mutex> l(w->lock);
        UINT32 pad = 0;
        w->client->GetCurrentPadding(&pad);
        bytes = w->copied_bytes - (uint64_t)pad * w->fmt.nBlockAlign;
    }
    return fill_position(t, size, bytes, w->fmt);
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
    wave_out *w = from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    if (!id) return MMSYSERR_INVALPARAM;
    *id = w->dev == WAVE_MAPPER ? default_id(eRender_) : w->dev;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveOutGetPitch(HANDLE h, DWORD *p) { (void)p; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutSetPitch(HANDLE h, DWORD p) { (void)p; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutGetPlaybackRate(HANDLE h, DWORD *p) { (void)p; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutSetPlaybackRate(HANDLE h, DWORD p) { (void)p; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutMessage(HANDLE h, UINT m, DWORD_PTR a, DWORD_PTR b) { (void)m; (void)a; (void)b; return from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveOutGetErrorTextW(MMRESULT e, WCHAR *b, UINT n) { return error_text(e, b, n); }
static WINAPI MMRESULT tt_waveOutGetErrorTextA(MMRESULT e, char *b, UINT n) { return error_text(e, b, n); }

/* ================================================================== waveIn */

namespace {
struct wave_in {
    uint32_t magic = 0x5749494E;   /* 'WIIN' */
    UINT dev = 0;
    WAVEFORMATEX_ fmt{};
    WFX_EXT wfx{};
    DWORD cb_type = 0;
    DWORD_PTR cb = 0, inst = 0;
    std::mutex lock;
    std::condition_variable cv;
    std::deque<WAVEHDR_ *> queue;  /* added, not yet returned (WHDR_INQUEUE), filled in order */
    uint64_t bytes = 0;            /* recorded since the last reset (waveInGetPosition) */
    bool started = false, quit = false;
    IAudioClient_ *client = nullptr;
    IAudioCaptureClient_ *capture = nullptr;
    HANDLE thread = nullptr, event = nullptr;
    HRESULT init_hr = S_OK;
    bool ready = false;
};
wave_in *in_handles[64];
wave_in *in_from_handle(HANDLE h)
{
    std::lock_guard<std::mutex> l(handles_lock);
    for (auto *w : in_handles) if (w && (HANDLE)w == h) return w;
    return nullptr;
}
void in_callback(wave_in *w, UINT msg, DWORD_PTR p1)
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
void in_complete(WAVEHDR_ *h, std::vector<WAVEHDR_ *> &done)
{
    h->dwFlags = (h->dwFlags & ~WHDR_INQUEUE) | WHDR_DONE;
    done.push_back(h);
}
/* moves recorded packets into the queued headers (lock held); data without a header is lost, like
 * on Windows, but still counts for the position */
void in_pump(wave_in *w, std::vector<WAVEHDR_ *> &done)
{
    UINT32 next = 0;
    while (w->capture->GetNextPacketSize(&next) == S_OK && next) {
        BYTE *data = nullptr; UINT32 frames = 0; DWORD flags = 0;
        if (w->capture->GetBuffer(&data, &frames, &flags, nullptr, nullptr) != S_OK) break;
        size_t n = (size_t)frames * w->fmt.nBlockAlign, off = 0;
        if (w->started) {
            w->bytes += n;
            while (off < n && !w->queue.empty()) {
                WAVEHDR_ *h = w->queue.front();
                size_t room = h->dwBufferLength - h->dwBytesRecorded, k = n - off < room ? n - off : room;
                if (flags & 2 /* AUDCLNT_BUFFERFLAGS_SILENT */) memset(h->lpData + h->dwBytesRecorded, w->fmt.wBitsPerSample == 8 ? 0x80 : 0, k);
                else memcpy(h->lpData + h->dwBytesRecorded, data + off, k);
                h->dwBytesRecorded += (DWORD)k;
                off += k;
                if (h->dwBytesRecorded >= h->dwBufferLength) { w->queue.pop_front(); in_complete(h, done); }
            }
        }
        w->capture->ReleaseBuffer(frames);
    }
}
DWORD WINAPI in_worker(void *arg)
{
    wave_in *w = (wave_in *)arg;
    tt_mmcss_scope mmcss("Capture");
    api<HRESULT (WINAPI *)(void *, DWORD)>("ole32", "CoInitializeEx")(nullptr, 0 /* COINIT_MULTITHREADED */);
    IMMDevice_ *dev = get_dev(eCapture_, w->dev);
    HRESULT hr = dev ? dev->Activate(IID_IAudioClient_, 1, nullptr, (void **)&w->client) : E_FAIL;
    if (hr == S_OK) hr = w->client->Initialize(0 /* SHARED */, 0x40000 /* EVENTCALLBACK */, 2000000 /* 200 ms */, 0, (const WAVEFORMATEX_ *)&w->wfx, nullptr);
    if (hr == S_OK) hr = w->client->SetEventHandle(w->event);
    if (hr == S_OK) hr = w->client->GetService(IID_IAudioCaptureClient_, (void **)&w->capture);
    if (dev) dev->Release();
    {
        std::lock_guard<std::mutex> l(w->lock);
        w->init_hr = hr;
        w->ready = true;
    }
    w->cv.notify_all();
    if (hr != S_OK) return 1;
    auto wait = api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
    std::vector<WAVEHDR_ *> done;
    for (;;) {
        wait(w->event, 20);
        {
            std::lock_guard<std::mutex> l(w->lock);
            if (w->quit) break;
            in_pump(w, done);
        }
        for (auto *h : done) in_callback(w, WIM_DATA, (DWORD_PTR)h);
        done.clear();
    }
    w->client->Stop();
    w->capture->Release();
    w->client->Release();
    return 0;
}
MMRESULT in_check_hdr(wave_in *w, WAVEHDR_ *h, UINT size)
{
    if (!w) return MMSYSERR_INVALHANDLE;
    if (!h || size < sizeof(WAVEHDR_)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}
} // namespace

static WINAPI UINT tt_waveInGetNumDevs(void) { return num_devs(eCapture_); }
static WINAPI MMRESULT tt_waveInGetDevCapsW(UINT_PTR id, WAVEINCAPSW_ *caps, UINT size)
{
    if (wave_in *w = in_from_handle((HANDLE)id)) id = w->dev;
    if (!caps) return MMSYSERR_INVALPARAM;
    UINT n = num_devs(eCapture_);
    if ((UINT)id == WAVE_MAPPER ? !n : (UINT)id >= n) return MMSYSERR_BADDEVICEID;
    WAVEINCAPSW_ c = {};
    c.wMid = 0xFF; c.wPid = 0xFFFF;
    c.vDriverVersion = 0x0100;
    if ((UINT)id == WAVE_MAPPER) { const char *m = "Microsoft Sound Mapper"; for (int i = 0; m[i]; i++) c.szPname[i] = (WCHAR)m[i]; }
    else dev_name(eCapture_, (UINT)id, c.szPname);
    c.dwFormats = 0x000FFFFF;                                                          /* WAVE_FORMAT_1M08 ... WAVE_FORMAT_96S16 */
    c.wChannels = 2;
    memcpy(caps, &c, size < sizeof c ? size : sizeof c);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInGetDevCapsA(UINT_PTR id, WAVEINCAPSA_ *caps, UINT size)
{
    WAVEINCAPSW_ w;
    MMRESULT r = tt_waveInGetDevCapsW(id, caps ? &w : nullptr, sizeof w);
    if (r) return r;
    WAVEINCAPSA_ a = {};
    a.wMid = w.wMid; a.wPid = w.wPid; a.vDriverVersion = w.vDriverVersion;
    tt_utf16_to_utf8(w.szPname, -1, a.szPname, 32);
    a.szPname[31] = 0;
    a.dwFormats = w.dwFormats; a.wChannels = w.wChannels;
    memcpy(caps, &a, size < sizeof a ? size : sizeof a);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInOpen(HANDLE *out, UINT id, const WAVEFORMATEX_ *fmt, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    if (out) *out = nullptr;
    UINT n = num_devs(eCapture_);
    if (!fmt) return MMSYSERR_INVALPARAM;
    if (id == WAVE_MAPPER ? !n : id >= n) return id == WAVE_MAPPER ? MMSYSERR_NODRIVER : MMSYSERR_BADDEVICEID;
    DWORD type = flags & CALLBACK_TYPEMASK;
    if (flags & ~(CALLBACK_TYPEMASK | WAVE_FORMAT_QUERY | WAVE_ALLOWSYNC | WAVE_MAPPED | WAVE_FORMAT_DIRECT | 0x10)) return MMSYSERR_INVALFLAG;
    if (type != CALLBACK_NULL && type != CALLBACK_WINDOW && type != CALLBACK_THREAD && type != CALLBACK_FUNCTION && type != CALLBACK_EVENT)
        return MMSYSERR_INVALFLAG;
    if (out && !(flags & WAVE_FORMAT_QUERY)) *out = nullptr;   /* cleared on failure (bug: left as it was) */
    if (MMRESULT r = check_format(fmt, flags & WAVE_FORMAT_DIRECT)) return r;
    if (flags & WAVE_FORMAT_QUERY) return MMSYSERR_NOERROR;
    if (!out) return MMSYSERR_INVALPARAM;
    if (type == CALLBACK_WINDOW && cb && !api<BOOL (WINAPI *)(HANDLE)>("user32", "IsWindow")((HANDLE)cb)) return MMSYSERR_INVALPARAM;
    wave_in *w = new wave_in();
    w->dev = id;
    memcpy(&w->fmt, fmt, 18);
    w->fmt.cbSize = 0;
    wasapi_format(fmt, &w->wfx);
    w->cb_type = type; w->cb = cb; w->inst = inst;
    w->event = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
    w->thread = api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(nullptr, 0, in_worker, w, 0, nullptr);
    {
        std::unique_lock<std::mutex> l(w->lock);
        w->cv.wait(l, [&] { return w->ready; });
    }
    auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    bool placed = false;
    if (w->init_hr == S_OK) {
        std::lock_guard<std::mutex> l(handles_lock);
        for (auto &slot : in_handles) if (!slot) { slot = w; placed = true; break; }
    }
    if (!placed) {
        MMRESULT r = w->init_hr == S_OK ? MMSYSERR_ALLOCATED : MMSYSERR_NODRIVER;
        { std::lock_guard<std::mutex> l(w->lock); w->quit = true; }
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(w->event);
        api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(w->thread, 5000);
        close_h(w->thread); close_h(w->event);
        delete w;
        return r;
    }
    *out = (HANDLE)w;
    in_callback(w, WIM_OPEN, 0);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInClose(HANDLE h)
{
    wave_in *w = in_from_handle(h);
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
        for (auto &slot : in_handles) if (slot == w) slot = nullptr;
    }
    in_callback(w, WIM_CLOSE, 0);
    auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    close_h(w->thread); close_h(w->event);
    w->magic = 0;
    delete w;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInPrepareHeader(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    wave_in *w = in_from_handle(h);
    if (MMRESULT r = in_check_hdr(w, hdr, size)) return r;
    return prepare(hdr);
}
static WINAPI MMRESULT tt_waveInUnprepareHeader(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    wave_in *w = in_from_handle(h);
    if (MMRESULT r = in_check_hdr(w, hdr, size)) return r;
    if (hdr->dwFlags & WHDR_INQUEUE) return WAVERR_STILLPLAYING;
    hdr->dwFlags &= ~WHDR_PREPARED;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInAddBuffer(HANDLE h, WAVEHDR_ *hdr, UINT size)
{
    wave_in *w = in_from_handle(h);
    if (MMRESULT r = in_check_hdr(w, hdr, size)) return r;
    if (!(hdr->dwFlags & WHDR_PREPARED)) return WAVERR_UNPREPARED;
    if (hdr->dwFlags & WHDR_INQUEUE) return WAVERR_STILLPLAYING;
    std::lock_guard<std::mutex> l(w->lock);
    hdr->dwFlags = (hdr->dwFlags & ~WHDR_DONE) | WHDR_INQUEUE;
    hdr->dwBytesRecorded = 0;
    hdr->lpNext = nullptr;
    w->queue.push_back(hdr);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInStart(HANDLE h)
{
    wave_in *w = in_from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    std::lock_guard<std::mutex> l(w->lock);
    if (!w->started) { w->started = true; w->client->Start(); }
    return MMSYSERR_NOERROR;
}
/* stops recording; the header being filled is returned with what it holds, empty ones stay queued */
static WINAPI MMRESULT tt_waveInStop(HANDLE h)
{
    wave_in *w = in_from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    std::vector<WAVEHDR_ *> done;
    {
        std::lock_guard<std::mutex> l(w->lock);
        if (w->started) {
            in_pump(w, done);
            w->started = false;
            w->client->Stop();
        }
        if (!w->queue.empty() && w->queue.front()->dwBytesRecorded) { WAVEHDR_ *f = w->queue.front(); w->queue.pop_front(); in_complete(f, done); }
    }
    for (auto *hd : done) in_callback(w, WIM_DATA, (DWORD_PTR)hd);
    return MMSYSERR_NOERROR;
}
/* stops recording, returns every queued header and sets the position back to 0 */
static WINAPI MMRESULT tt_waveInReset(HANDLE h)
{
    wave_in *w = in_from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    std::vector<WAVEHDR_ *> done;
    {
        std::lock_guard<std::mutex> l(w->lock);
        if (w->started) { in_pump(w, done); w->started = false; w->client->Stop(); }
        w->client->Reset();
        for (auto *hd : w->queue) in_complete(hd, done);
        w->queue.clear();
        w->bytes = 0;
    }
    for (auto *hd : done) in_callback(w, WIM_DATA, (DWORD_PTR)hd);
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInGetPosition(HANDLE h, MMTIME_ *t, UINT size)
{
    wave_in *w = in_from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    if (!t) return MMSYSERR_INVALPARAM;
    if (size < sizeof(MMTIME_)) return MMSYSERR_ERROR;
    uint64_t bytes;
    {
        std::lock_guard<std::mutex> l(w->lock);
        bytes = w->bytes;
    }
    return fill_position(t, size, bytes, w->fmt);
}
static WINAPI MMRESULT tt_waveInGetID(HANDLE h, UINT *id)
{
    wave_in *w = in_from_handle(h);
    if (!w) return MMSYSERR_INVALHANDLE;
    if (!id) return MMSYSERR_INVALPARAM;
    *id = w->dev == WAVE_MAPPER ? default_id(eCapture_) : w->dev;
    return MMSYSERR_NOERROR;
}
static WINAPI MMRESULT tt_waveInMessage(HANDLE h, UINT m, DWORD_PTR a, DWORD_PTR b) { (void)m; (void)a; (void)b; return in_from_handle(h) ? MMSYSERR_NOTSUPPORTED : MMSYSERR_INVALHANDLE; }
static WINAPI MMRESULT tt_waveInGetErrorTextW(MMRESULT e, WCHAR *b, UINT n) { return error_text(e, b, n); }
static WINAPI MMRESULT tt_waveInGetErrorTextA(MMRESULT e, char *b, UINT n) { return error_text(e, b, n); }

/* ================================================================== MIDI: no devices */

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

/* ================================================================== PlaySound */
/* One sound at a time per process, played through waveOut on the default device: from memory
 * (SND_MEMORY), a WAVE resource (SND_RESOURCE), a file (SND_FILENAME) or a sound-scheme alias
 * (SND_ALIAS/SND_ALIAS_ID: HKCU\AppEvents\Schemes\Apps\.Default\<alias>\.Current). A new sound
 * stops the playing one (SND_NOSTOP: fails instead); PlaySound(NULL) and SND_PURGE stop it. */
namespace {
constexpr DWORD SND_ASYNC = 0x1, SND_NODEFAULT = 0x2, SND_MEMORY = 0x4, SND_LOOP = 0x8, SND_NOSTOP = 0x10, SND_PURGE = 0x40,
    SND_ALIAS = 0x10000, SND_FILENAME = 0x20000, SND_RESOURCE = 0x40004, SND_ALIAS_ID = 0x110000;
struct player {
    std::vector<BYTE> data;   /* the whole RIFF file (a copy: the caller may free its memory) */
    const WAVEFORMATEX_ *fmt = nullptr;
    WAVEFORMATEX_ fmt_copy{};   /* a 16-byte PCMWAVEFORMAT chunk, completed */
    const BYTE *pcm = nullptr;
    DWORD pcm_len = 0;
    bool loop = false;
    HANDLE stop = nullptr;
};
std::mutex ps_lock;
std::condition_variable ps_cv;
player *ps_current;

/* finds 'fmt ' and 'data' in a RIFF WAVE image */
bool parse_wave(player *p)
{
    const BYTE *d = p->data.data();
    size_t n = p->data.size();
    if (n < 12 || memcmp(d, "RIFF", 4) || memcmp(d + 8, "WAVE", 4)) return false;
    size_t riff = 8 + (size_t)(d[4] | d[5] << 8 | d[6] << 16 | (size_t)d[7] << 24);
    if (riff < n) n = riff;
    for (size_t off = 12; off + 8 <= n;) {
        DWORD sz = d[off + 4] | d[off + 5] << 8 | d[off + 6] << 16 | (DWORD)d[off + 7] << 24;
        if (sz > n - off - 8) sz = (DWORD)(n - off - 8);   /* a truncated last chunk plays what is there */
        if (!memcmp(d + off, "fmt ", 4) && sz >= 16) {
            if (sz >= 18) p->fmt = (const WAVEFORMATEX_ *)(d + off + 8);
            else { memcpy(&p->fmt_copy, d + off + 8, 16); p->fmt_copy.cbSize = 0; p->fmt = &p->fmt_copy; }
        }
        if (!memcmp(d + off, "data", 4)) { p->pcm = d + off + 8; p->pcm_len = sz; }
        off += 8 + sz + (sz & 1);
    }
    return p->fmt && p->pcm;
}
bool read_file(const WCHAR *name, std::vector<BYTE> &out)
{
    auto create = api<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("kernel32", "CreateFileW");
    HANDLE h = create(name, 0x80000000 /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(LONG_PTR)-1) {   /* not in the current directory: the search path, like Windows */
        WCHAR path[1024];
        if (!api<DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **)>("kernel32", "SearchPathW")(nullptr, name, nullptr, 1024, path, nullptr))
            return false;
        h = create(path, 0x80000000, 1, nullptr, 3, 0, nullptr);
        if (h == (HANDLE)(LONG_PTR)-1) return false;
    }
    DWORD size = api<DWORD (WINAPI *)(HANDLE, DWORD *)>("kernel32", "GetFileSize")(h, nullptr), got = 0;
    bool ok = size != 0xFFFFFFFF && size <= (256u << 20);
    if (ok) {
        out.resize(size);
        ok = api<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("kernel32", "ReadFile")(h, out.data(), size, &got, nullptr) && got == size;
    }
    api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(h);
    return ok;
}
/* the file the current sound scheme assigns to an alias */
bool read_alias(const WCHAR *alias, std::vector<BYTE> &out)
{
    WCHAR key[256], val[1024], exp[1024];
    const char *pre = "AppEvents\\Schemes\\Apps\\.Default\\";
    size_t k = 0;
    for (; pre[k]; k++) key[k] = (WCHAR)pre[k];
    for (size_t i = 0; alias[i] && k < 240; i++) key[k++] = alias[i];
    const char *post = "\\.Current";
    for (size_t i = 0; post[i]; i++) key[k++] = (WCHAR)post[i];
    key[k] = 0;
    DWORD size = sizeof val;
    if (api<LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)>("advapi32", "RegGetValueW")(
            (HANDLE)(LONG_PTR)(LONG)0x80000001 /* HKEY_CURRENT_USER */, key, nullptr, 0x2 | 0x4 | 0x10000000 /* RRF_RT_REG_SZ | EXPAND_SZ | NOEXPAND */,
            nullptr, val, &size) || !val[0])
        return false;
    if (!api<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("kernel32", "ExpandEnvironmentStringsW")(val, exp, 1024)) return false;
    return read_file(exp, out);
}
bool load_sound(const WCHAR *name, HMODULE mod, DWORD flags, std::vector<BYTE> &out)
{
    if ((flags & SND_RESOURCE) == SND_RESOURCE) {
        const WCHAR wave[] = { 'W', 'A', 'V', 'E', 0 };
        HANDLE r = api<HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *)>("kernel32", "FindResourceW")(mod, name, wave);
        if (!r) return false;
        HANDLE g = api<HANDLE (WINAPI *)(HMODULE, HANDLE)>("kernel32", "LoadResource")(mod, r);
        const BYTE *d = g ? api<const BYTE *(WINAPI *)(HANDLE)>("kernel32", "LockResource")(g) : nullptr;
        DWORD n = api<DWORD (WINAPI *)(HMODULE, HANDLE)>("kernel32", "SizeofResource")(mod, r);
        if (!d || !n) return false;
        out.assign(d, d + n);
        return true;
    }
    if (flags & SND_MEMORY) {
        const BYTE *d = (const BYTE *)name;
        if (!tt_mem_readable(d, 12) || memcmp(d, "RIFF", 4)) return false;
        size_t n = 8 + (size_t)(d[4] | d[5] << 8 | d[6] << 16 | (size_t)d[7] << 24);
        if (!tt_mem_readable(d, n)) return false;
        out.assign(d, d + n);
        return true;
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
    if (flags & SND_ALIAS) return read_alias(name, out);
    if (flags & SND_FILENAME) return read_file(name, out);
    return read_alias(name, out) || read_file(name, out);   /* neither: an alias, else a file name */
}
/* plays p to the end (or until stopped) on the calling thread, then frees it */
BOOL play(player *p)
{
    auto create_event = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW");
    auto wait_multi = api<DWORD (WINAPI *)(DWORD, const HANDLE *, BOOL, DWORD)>("kernel32", "WaitForMultipleObjects");
    auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    HANDLE done = create_event(nullptr, FALSE, FALSE, nullptr), wo = nullptr;
    BOOL ok = tt_waveOutOpen(&wo, WAVE_MAPPER, p->fmt, (DWORD_PTR)done, 0, CALLBACK_EVENT) == MMSYSERR_NOERROR;
    if (ok) {
        WAVEHDR_ h = {};
        h.lpData = (char *)p->pcm; h.dwBufferLength = p->pcm_len - p->pcm_len % p->fmt->nBlockAlign;
        if (p->loop) { h.dwFlags = WHDR_BEGINLOOP | WHDR_ENDLOOP; h.dwLoops = 0xFFFFFFFF; }
        tt_waveOutPrepareHeader(wo, &h, sizeof h);
        tt_waveOutWrite(wo, &h, sizeof h);
        HANDLE hs[2] = { done, p->stop };
        while (!(h.dwFlags & WHDR_DONE))
            if (wait_multi(2, hs, FALSE, 0xFFFFFFFF) == 1) { tt_waveOutReset(wo); break; }
        tt_waveOutUnprepareHeader(wo, &h, sizeof h);
        tt_waveOutClose(wo);
    }
    close_h(done);
    {
        std::lock_guard<std::mutex> l(ps_lock);
        if (ps_current == p) ps_current = nullptr;
    }
    ps_cv.notify_all();
    close_h(p->stop);
    delete p;
    return ok;
}
DWORD WINAPI play_thread(void *arg) { play((player *)arg); return 0; }
} // namespace

static WINAPI BOOL tt_PlaySoundW(LPCWSTR name, HMODULE mod, DWORD flags)
{
    player *p = nullptr;
    if (name && !(flags & SND_PURGE)) {
        p = new player();
        bool found = load_sound(name, mod, flags, p->data);
        if (!found && !(flags & SND_NODEFAULT)) {   /* the default sound, when the scheme has one */
            const WCHAR def[] = { 'S', 'y', 's', 't', 'e', 'm', 'D', 'e', 'f', 'a', 'u', 'l', 't', 0 };
            found = read_alias(def, p->data);
        }
        if (!found || !parse_wave(p) || !valid_format(p->fmt)) { delete p; return FALSE; }
        p->loop = (flags & SND_LOOP) && (flags & SND_ASYNC);
        p->stop = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW")(nullptr, TRUE, FALSE, nullptr);
    }
    {
        std::unique_lock<std::mutex> l(ps_lock);
        if ((flags & SND_NOSTOP) && ps_current) { l.unlock(); if (p) { api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(p->stop); delete p; } return FALSE; }
        while (ps_current) {   /* stop what plays and wait for it to go */
            api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(ps_current->stop);
            ps_cv.wait(l);
        }
        ps_current = p;
    }
    if (!p) return TRUE;
    if (!(flags & SND_ASYNC)) return play(p);
    HANDLE t = api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(nullptr, 0, play_thread, p, 0, nullptr);
    if (!t) { play(p); return TRUE; }
    api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(t);
    return TRUE;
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
